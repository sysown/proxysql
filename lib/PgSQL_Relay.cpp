#include "PgSQL_Relay.h"

#include <arpa/inet.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string_view>
#include <mutex>
#include <random>

#include "SpookyV2.h"
#include "c_tokenizer.h"

#define RELAY_STMT_PREFIX "proxysql_relay_"

namespace {

// Closing a statement that does not exist is not an error: the backend just answers CloseComplete.
const char NO_STATEMENT[] = RELAY_STMT_PREFIX "none";

/// The statements that some client or backend has, by backend name.
struct Statements {
	std::mutex lock;
	std::unordered_map<std::string, std::weak_ptr<const PgSQL_Relay_Stmt>> by_name;
	uint64_t seed1, seed2;
	Statements() {
		std::random_device r;
		seed1 = (static_cast<uint64_t>(r()) << 32) | r();
		seed2 = (static_cast<uint64_t>(r()) << 32) | r();
	}
};
Statements& statements() {
	static Statements* s = new Statements(); // never destroyed: workers can outlive static objects
	return *s;
}

PgSQL_Relay_Stmt_Ptr find_or_create_stmt(const char* body, size_t size, uint64_t settings) {
	Statements& all = statements();
	uint64_t h1 = all.seed1 ^ settings, h2 = all.seed2;
	SpookyHash::Hash128(body, size, &h1, &h2);
	char name[64];
	snprintf(name, sizeof(name), RELAY_STMT_PREFIX "%016llx%016llx",
		static_cast<unsigned long long>(h1), static_cast<unsigned long long>(h2));
	const std::lock_guard<std::mutex> guard(all.lock);
	auto& known = all.by_name[name];
	if (auto stmt = known.lock()) return stmt;
	auto stmt = std::make_shared<PgSQL_Relay_Stmt>();
	stmt->name = name;
	stmt->body.assign(body, size);
	stmt->settings = settings;
	known = stmt;
	return stmt;
}

// The settings of the client can have changed since it prepared the statement. 'other' is only used then.
const PgSQL_Relay_Stmt_Ptr& with_settings(const PgSQL_Relay_Stmt_Ptr& stmt, uint64_t settings, PgSQL_Relay_Stmt_Ptr& other) {
	if (stmt->settings == settings) return stmt;
	other = find_or_create_stmt(stmt->body.data(), stmt->body.size(), settings);
	return other;
}

unsigned message_length(const char* message) {
	uint32_t len;
	memcpy(&len, message + 1, sizeof(len));
	return ntohl(len);
}

void add_header(std::string& out, char type, size_t body) {
	const uint32_t len = htonl(static_cast<uint32_t>(body + 4));
	out += type;
	out.append(reinterpret_cast<const char*>(&len), sizeof(len));
}

void add_close(std::string& out, const char* name) {
	const size_t n = strlen(name) + 1;
	add_header(out, 'C', n + 1);
	out += 'S';
	out.append(name, n);
}

bool tag_is(const char* tag, unsigned size, const char* expected) {
	return size == strlen(expected) + 1 && memcmp(tag, expected, size) == 0;
}

// Whether the query is DISCARD ALL or DEALLOCATE ALL. Only needed for what the client sends before the reply.
bool drops_all_statements(const char* query) {
	const auto word = [&query](const char* expected) {
		const char* const start = pgsql_stmt_skip_lead(query, nullptr);
		if (!pgsql_stmt_first_keyword_is(start, expected)) return false;
		query = start + strlen(expected);
		return true;
	};
	if (word("DEALLOCATE")) word("PREPARE");
	else if (!word("DISCARD")) return false;
	return word("ALL");
}

// Whether a statement in the query starts with one of the words. It can find one in a string or comment too.
bool any_statement_is(const char* query, std::initializer_list<const char*> words) {
	for (const char* p = query; p; p = strchr(p, ';')) {
		const char* const start = pgsql_stmt_skip_lead(*p == ';' ? ++p : p, nullptr);
		for (const char* word : words) {
			if (pgsql_stmt_first_keyword_is(start, word)) return true;
		}
	}
	return false;
}

bool names_any(const char* query, std::initializer_list<const char*> names) {
	for (const char* name : names) {
		if (strcasestr(query, name)) return true;
	}
	return false;
}

// A hash of a query with a SET LOCAL search_path, or 0. PostgreSQL reports search_path from version 18 only.
uint64_t local_search_path(const char* query) {
	if (!names_any(query, { "search_path", "schema" }) || !names_any(query, { "local" }) ||
		!any_statement_is(query, { "SET" })) return 0;
	return std::hash<std::string_view>()(query) | 1;
}

// Whether the query can change one of PgSQL_Relay::parse_settings, other than with a SET LOCAL search_path.
bool sets_parse_setting(const char* query) {
	return any_statement_is(query, { "SET", "RESET" }) && (names_any(query, { "datestyle", "intervalstyle", "zone",
		"client_encoding", "names", "standard_conforming_strings", "all" }) ||
		(names_any(query, { "search_path", "schema" }) && !local_search_path(query)));
}

bool prepares_transaction(const char* query) {
	return any_statement_is(query, { "PREPARE" }) && names_any(query, { "transaction" });
}

// Whether the query can undo a SET: at the end of a transaction, or back to a savepoint.
bool undoes_set(const char* query) {
	return any_statement_is(query, { "COMMIT", "END", "ROLLBACK", "ABORT" }) || prepares_transaction(query);
}

// Whether the search_path after the query is not known, if there is a SET LOCAL search_path in it or before it.
bool search_path_unclear(const char* query) {
	return (any_statement_is(query, { "ROLLBACK" }) && names_any(query, { "to" })) || prepares_transaction(query) ||
		(any_statement_is(query, { "RESET" }) && names_any(query, { "search_path", "all" })) ||
		(any_statement_is(query, { "SET" }) && names_any(query, { "search_path", "schema" }) && !local_search_path(query));
}

bool has_several_statements(const char* query) {
	const char* const end = strchr(query, ';');
	return end && pgsql_stmt_skip_lead(end + 1, nullptr);
}

// The backend refuses a prepared statement because a table changed: "cached plan must not change result type".
bool is_stale_statement(const char* error, unsigned size) {
	while (size && *error) {
		const char* const end = static_cast<const char*>(memchr(error, 0, size));
		if (!end) break;
		const unsigned field = end + 1 - error;
		if (*error == 'R') return tag_is(error + 1, field - 1, "RevalidateCachedQuery");
		error += field;
		size -= field;
	}
	return false;
}

} // namespace

PgSQL_Relay_Stmt::~PgSQL_Relay_Stmt() {
	Statements& all = statements();
	const std::lock_guard<std::mutex> guard(all.lock);
	const auto it = all.by_name.find(name);
	// Another client can have prepared the same text again since the last reference went.
	if (it != all.by_name.end() && it->second.expired()) all.by_name.erase(it);
}

PgSQL_Relay_Backend_Stmts::State PgSQL_Relay_Backend_Stmts::use(const std::string& name) {
	const auto it = by_name.find(name);
	if (it == by_name.end()) return ABSENT;
	const Entry& e = *it->second;
	if (e.state != ABSENT) lru.splice(lru.end(), lru, it->second);
	return e.changed == sent || e.changed <= answered ? e.state : UNSURE;
}

void PgSQL_Relay_Backend_Stmts::prepared(const PgSQL_Relay_Stmt_Ptr& stmt) {
	const auto it = by_name.find(stmt->name);
	if (it == by_name.end()) {
		by_name[stmt->name] = lru.insert(lru.end(), { stmt, PRESENT, sent });
		return;
	}
	Entry& e = *it->second;
	lru.splice(lru.end(), e.state == ABSENT ? closing : lru, it->second);
	e.state = PRESENT;
	e.changed = sent;
}

void PgSQL_Relay_Backend_Stmts::closed(const std::string& name) {
	const auto it = by_name.find(name);
	if (it == by_name.end()) return;
	Entry& e = *it->second;
	closing.splice(closing.end(), e.state == ABSENT ? closing : lru, it->second);
	e.state = ABSENT;
	e.changed = sent;
}

void PgSQL_Relay_Backend_Stmts::skipped(const PgSQL_Relay_Stmt_Ptr& stmt, uint64_t cycle) {
	const auto it = by_name.find(stmt->name);
	if (it == by_name.end()) {
		by_name[stmt->name] = lru.insert(lru.begin(), { stmt, UNSURE, 0 });
		return;
	}
	Entry& e = *it->second;
	if (e.changed != cycle) return; // a later change does not depend on this one
	if (e.state == ABSENT) lru.splice(lru.begin(), closing, it->second); // it was closed as the oldest
	e.state = UNSURE;
	e.changed = 0;
}

void PgSQL_Relay_Backend_Stmts::may_be_gone() {
	for (Entry& e : lru) {
		e.state = UNSURE;
		e.changed = 0;
	}
}

void PgSQL_Relay_Backend_Stmts::settings_changed() {
	for (Entry& e : lru) {
		if (e.changed <= answered) continue;
		e.state = UNSURE;
		e.changed = 0;
	}
}

void PgSQL_Relay_Backend_Stmts::cycle_answered(bool idle) {
	if (idle) answered = sent - 1; // the next cycle has no number yet that anything can have
	else if (answered + 1 < sent) ++answered;
	while (!closing.empty() && closing.front().changed <= answered) {
		by_name.erase(closing.front().stmt->name);
		closing.pop_front();
	}
}

void PgSQL_Relay_Backend_Stmts::clear() {
	by_name.clear();
	lru.clear();
	closing.clear();
}

PgSQL_Relay::Effect* PgSQL_Relay::expect(char reply, Action action, bool effect) {
	expected.push_back({ reply, action, effect ? std::make_unique<Effect>() : nullptr });
	return expected.back().effect.get();
}

// The last message expected prepares or closes a statement of the client.
void PgSQL_Relay::change_client_stmt(const std::string& name, const Client_Stmt& stmt) {
	Effect& effect = *expected.back().effect;
	effect.client_change = ++client_changes;
	effect.client_name = name;
	effect.client_stmt = stmt;
	Client_Name& known = client_stmts[name];
	known.latest = stmt;
	known.pending = client_changes;
}

void PgSQL_Relay::client_change_answered(const Effect& effect, bool done) {
	const auto it = client_stmts.find(effect.client_name);
	if (it == client_stmts.end()) return;
	Client_Name& name = it->second;
	if (done) name.confirmed = effect.client_stmt;
	if (name.pending != effect.client_change) return; // more was sent for this name
	name.pending = 0;
	name.latest = name.confirmed;
	if (!name.latest.stmt) client_stmts.erase(it);
}

void PgSQL_Relay::drop_all_sent(PgSQL_Relay_Backend_Stmts& backend) {
	backend.may_be_gone();
	cycle_dropped = ++client_changes;
	for (auto& [name, known] : client_stmts) {
		known.latest = Client_Stmt();
		known.pending = cycle_dropped;
	}
}

// If the backend did it, all_statements_gone() saw the reply.
void PgSQL_Relay::drop_all_answered(uint64_t change) {
	for (auto it = client_stmts.begin(); it != client_stmts.end();) {
		Client_Name& name = it->second;
		if (name.pending == change) {
			name.pending = 0;
			name.latest = name.confirmed;
		}
		if (!name.pending && !name.latest.stmt) it = client_stmts.erase(it);
		else ++it;
	}
}

void PgSQL_Relay::close(const PgSQL_Relay_Stmt_Ptr& stmt, PgSQL_Relay_Backend_Stmts& backend, std::string& out) {
	add_close(out, stmt->name.c_str());
	Effect* effect = expect('3', DROP, true);
	effect->backend_stmt = stmt;
	effect->backend_cycle = backend.cycle();
	backend.closed(stmt->name);
}

bool PgSQL_Relay::prepare(const PgSQL_Relay_Stmt_Ptr& stmt, Action action, PgSQL_Relay_Backend_Stmts& backend,
	unsigned max_stmts, std::string& out, bool again) {
	const auto state = backend.use(stmt->name);
	if (state == PgSQL_Relay_Backend_Stmts::PRESENT && !again) return false;
	if (state != PgSQL_Relay_Backend_Stmts::ABSENT) close(stmt, backend, out); // not an error if it is not there
	while (backend.size() && backend.size() >= max_stmts) close(backend.oldest(), backend, out);
	add_header(out, 'P', stmt->name.size() + 1 + stmt->body.size());
	out.append(stmt->name.c_str(), stmt->name.size() + 1);
	out += stmt->body;
	Effect* effect = expect('1', action, true);
	effect->backend_stmt = stmt;
	effect->backend_cycle = backend.cycle();
	backend.prepared(stmt);
	return true;
}

uint64_t PgSQL_Relay::unknown_settings() {
	static std::atomic<uint64_t> last { 0 };
	return ++last * 0x9E3779B97F4A7C15; // the factor is odd: each number gives another value
}

void PgSQL_Relay::change_local_path(uint64_t path, bool undoes_set, bool unclear) {
	if ((unclear && (path || local_path)) || (undoes_set && path)) local_path = unknown_settings();
	else if (path || undoes_set) local_path = path;
}

bool PgSQL_Relay::client_messages(const char* data, unsigned size, PgSQL_Relay_Backend_Stmts& backend,
	unsigned max_stmts, const Parse_Changes& parse_changes, std::string& out) {
	bool rewritten = false;
	unsigned copied = 0; // up to here 'data' is in 'out'
	for (unsigned off = 0; off < size && size - off >= 5;) {
		const unsigned len = message_length(data + off);
		if (len < 4 || len >= size - off) break;
		const char type = data[off];
		const char* const body = data + off + 5;
		const unsigned body_size = len - 4;
		const unsigned next = off + len + 1;
		// The message is replaced with what the caller adds to 'out'.
		const auto replace = [&]() {
			if (!rewritten) out.clear();
			rewritten = true;
			out.append(data + copied, off - copied);
			copied = next;
		};
		// The string at 'pos', and the position after it. Null if the message is malformed: the backend will say so.
		const auto string_at = [&](unsigned pos, unsigned& after) -> const char* {
			const void* end = pos < body_size ? memchr(body + pos, 0, body_size - pos) : nullptr;
			if (!end) return nullptr;
			after = static_cast<const char*>(end) - body + 1;
			return body + pos;
		};
		const auto client_stmt = [&](const char* name) -> Client_Stmt* {
			if (!name || !*name || client_stmts.empty()) return nullptr;
			const auto it = client_stmts.find(name);
			return it == client_stmts.end() || !it->second.latest.stmt ? nullptr : &it->second.latest;
		};
		const auto execution_of = [&](const char* query) -> Execution {
			return { parse_changes ? parse_changes(query) : nullptr, drops_all_statements(query),
				sets_parse_setting(query), undoes_set(query), search_path_unclear(query), local_search_path(query) };
		};
		unsigned pos = 0, after = 0;
		bool several = false;
		PgSQL_Relay_Stmt_Ptr other;

		switch (type) {
		case 'P': {
			const char* name = string_at(0, pos);
			const char* query = name ? string_at(pos, after) : nullptr;
			if (!query || !*name) {
				if (query) unnamed = execution_of(query);
				expect('1', KEEP, false);
				break;
			}
			replace();
			if (const Client_Stmt* known = client_stmt(name)) {
				// The name is taken. Preparing it twice gets the client the error of the backend.
				const auto& shared = with_settings(known->stmt, parse_settings ^ local_path, other);
				prepare(shared, DROP, backend, max_stmts, out);
				add_header(out, 'P', shared->name.size() + 1 + shared->body.size());
				out.append(shared->name.c_str(), shared->name.size() + 1);
				out += shared->body;
				expect('1', KEEP, false);
				break;
			}
			const Client_Stmt created { find_or_create_stmt(query, body_size - pos, parse_settings ^ local_path),
				execution_of(query) };
			// Behind a SET that is not answered yet, one that is there can have been read with other settings.
			if (!prepare(created.stmt, KEEP, backend, max_stmts, out, cycle_sets || pending_sets)) {
				// Nothing to do on the backend, but the reply must come in its place.
				add_close(out, NO_STATEMENT);
				expect('3', AS_PARSE_COMPLETE, true);
			}
			change_client_stmt(name, created);
			break;
		}
		case 'B': {
			const char* portal = string_at(0, pos);
			const char* name = portal ? string_at(pos, after) : nullptr;
			const Client_Stmt* stmt = client_stmt(name);
			if (name) {
				const Execution* execution = stmt ? &stmt->execution : *name ? nullptr : &unnamed;
				// A COMMIT too, also if nothing was set yet: that can still come before it is executed.
				if (execution && (execution->changes || execution->drops_all || execution->sets || execution->local_path ||
					execution->undoes_set))
					portals[portal] = *execution;
				else if (!portals.empty()) portals.erase(portal);
			}
			if (!stmt) break;
			replace();
			const auto& shared = with_settings(stmt->stmt, parse_settings ^ local_path, other);
			prepare(shared, DROP, backend, max_stmts, out);
			add_header(out, 'B', pos + shared->name.size() + 1 + body_size - after);
			out.append(portal, pos);
			out.append(shared->name.c_str(), shared->name.size() + 1);
			out.append(body + after, body_size - after);
			break;
		}
		case 'D': {
			const Client_Stmt* stmt = body_size && *body == 'S' ? client_stmt(string_at(1, after)) : nullptr;
			if (!stmt) break;
			replace();
			const auto& shared = with_settings(stmt->stmt, parse_settings ^ local_path, other);
			prepare(shared, DROP, backend, max_stmts, out);
			add_header(out, 'D', 1 + shared->name.size() + 1);
			out += 'S';
			out.append(shared->name.c_str(), shared->name.size() + 1);
			break;
		}
		case 'C': {
			const char* name = body_size && *body == 'S' ? string_at(1, after) : nullptr;
			if (!name || !client_stmts.count(name)) {
				expect('3', KEEP, false);
				break;
			}
			// The statement stays on the backend for the other clients.
			replace();
			add_close(out, NO_STATEMENT);
			expect('3', KEEP, true);
			change_client_stmt(name, Client_Stmt());
			break;
		}
		case 'E':
			if (!portals.empty() && string_at(0, after)) {
				const auto it = portals.find(body);
				if (it == portals.end()) break;
				if (it->second.changes) cycle_changes.push_back(it->second.changes);
				if (it->second.drops_all) drop_all_sent(backend);
				transaction_sets = transaction_sets || it->second.sets;
				cycle_sets = cycle_sets || it->second.sets || (it->second.undoes_set && transaction_sets);
				change_local_path(it->second.local_path, it->second.undoes_set, it->second.path_unclear);
			}
			break;
		case 'Q':
			if (string_at(0, after)) {
				if (drops_all_statements(body)) drop_all_sent(backend);
				const bool query_sets = sets_parse_setting(body);
				transaction_sets = transaction_sets || query_sets;
				const bool undoes = undoes_set(body);
				cycle_sets = cycle_sets || query_sets || (transaction_sets && undoes);
				const uint64_t path = local_search_path(body);
				change_local_path(path, undoes, (path || local_path) && search_path_unclear(body));
				several = executes || has_several_statements(body);
				if (parse_changes) {
					if (auto changes = parse_changes(body)) cycle_changes.push_back(std::move(changes));
				}
			}
			[[fallthrough]];
		case 'S':
		case 'F':
			if (Effect* effect = expect('Z', KEEP, cycle_dropped || cycle_sets || !cycle_changes.empty())) {
				effect->changes = std::move(cycle_changes);
				effect->sets = cycle_sets;
				effect->several = type == 'Q' ? several : executes > 1;
				if (cycle_sets) ++pending_sets;
				effect->all_dropped = cycle_dropped;
			}
			cycle_changes.clear();
			cycle_dropped = 0;
			cycle_sets = false;
			break;
		default: // Flush and COPY data get no reply of their own
			break;
		}

		switch (type) {
		case 'S':
			execute_sync = last_message == 'E' && executes == 1;
			[[fallthrough]];
		case 'Q':
		case 'F':
			if (type != 'S') execute_sync = false;
			++pending_replies;
			backend.cycle_sent();
			unsynced = false;
			executes = 0;
			break;
		case 'H':
			if (len == 4) break;
			unsynced = true; // malformed: the backend answers with an error and then skips everything up to a Sync
			break;
		case 'E':
			++executes;
			[[fallthrough]];
		case 'P':
		case 'B':
		case 'D':
		case 'C':
			unsynced = true;
			break;
		default:
			break;
		}
		last_message = type;
		off = next;
	}
	if (rewritten) out.append(data + copied, size - copied);
	return rewritten;
}

bool PgSQL_Relay::concerns(const char* message, unsigned length) const {
	switch (*message) {
	case '1':
	case '3':
	case 'E':
	case 'G':
		return true;
	case 'C': // CommandComplete: see backend_messages() for the tags that matter
		return copy_sync || (length > 5 && strchr("CDPR", message[5]));
	default:
		return false;
	}
}

PgSQL_Relay::Action PgSQL_Relay::take(char reply) {
	// The backend ignores a Sync while it reads the data of a COPY FROM STDIN.
	size_t i = first;
	while (i < expected.size() && expected[i].reply == 'Z') ++i;
	if (i == expected.size() || expected[i].reply != reply) return KEEP;
	first = i + 1;
	const Effect* effect = expected[i].effect.get();
	if (effect && effect->client_change) client_change_answered(*effect, true);
	return expected[i].action;
}

void PgSQL_Relay::sets_answered(const Effect& effect, PgSQL_Relay_Backend_Stmts& backend) {
	if (!effect.sets) return;
	--pending_sets;
	backend.settings_changed(); // also if nothing was reported: the setting can have its old value again
}

void PgSQL_Relay::cycle_ended(char status, PgSQL_Relay_Backend_Stmts& backend) {
	size_t end = first;
	while (end < expected.size() && expected[end].reply != 'Z') ++end;
	// What was expected before it never came: the backend skipped those messages after an error.
	for (size_t i = first; i < end; ++i) {
		const Effect* skipped = expected[i].effect.get();
		if (!skipped) continue;
		if (skipped->backend_stmt) backend.skipped(skipped->backend_stmt, skipped->backend_cycle);
		if (skipped->client_change) client_change_answered(*skipped, false);
	}
	Effect* effect = end < expected.size() ? expected[end].effect.get() : nullptr;
	if (effect && effect->all_dropped) drop_all_answered(effect->all_dropped);
	if (effect) sets_answered(*effect, backend);
	if ((effect && !effect->changes.empty()) || report_cycles) {
		report_cycles = report_cycles || status != 'I';
		cycles.push_back({ status, error, rollback, commit, effect && effect->several,
			effect ? std::move(effect->changes) : std::vector<PgSQL_Relay_Changes_Ptr>() });
	}
	first = end < expected.size() ? end + 1 : end;
	if (pending_replies) --pending_replies;
	backend.cycle_answered(idle());
	if (first == expected.size()) {
		expected.clear();
		first = 0;
	}
	error = rollback = commit = false;
	if (status == 'I' && idle()) {
		portals.clear(); // they ended with the transaction
		transaction_sets = false;
		local_path = 0;
	}
}

// DISCARD ALL or DEALLOCATE ALL ran. What the client prepared behind it still will be.
void PgSQL_Relay::all_statements_gone(PgSQL_Relay_Backend_Stmts& backend) {
	backend.clear();
	for (auto it = client_stmts.begin(); it != client_stmts.end();) {
		it->second.confirmed = Client_Stmt();
		if (it->second.pending) ++it;
		else it = client_stmts.erase(it);
	}
	for (size_t i = first; i < expected.size(); ++i) {
		const Effect* effect = expected[i].effect.get();
		if (effect && effect->backend_stmt) backend.skipped(effect->backend_stmt, effect->backend_cycle); // may be there
	}
}

void PgSQL_Relay::backend_messages(char* data, unsigned& size, PgSQL_Relay_Backend_Stmts& backend) {
	unsigned kept = 0;
	unsigned off = 0;
	while (off < size && size - off >= 5) {
		const unsigned len = message_length(data + off);
		if (len < 4 || len >= size - off) break;
		const unsigned total = len + 1;
		const char* body = data + off + 5;
		Action action = KEEP;
		switch (data[off]) {
		case '1':
		case '3':
			action = take(data[off]);
			break;
		// For an extended-query COPY FROM STDIN libpq sends two Syncs: one with the Execute, which the backend
		// ignores while it reads the COPY data, and one after the data. Only the second gets a reply. But a COPY
		// can also fail before the backend reads the first one (a BEFORE STATEMENT trigger, a cancel), which
		// then does get a reply. So remember that Sync when the COPY starts, and stop waiting for its reply only
		// when the COPY succeeds: the backend has then read the end of the data, which comes after it. If the
		// COPY fails the count can stay too high, and the backend stays with this client.
		case 'G':
			copy_sync = pending_replies == 1 && execute_sync;
			break;
		case 'C':
			if (copy_sync) {
				copy_sync = false;
				if (--pending_replies == 0) unsynced = true;
				if (first < expected.size() && expected[first].reply == 'Z') {
					if (const Effect* effect = expected[first].effect.get()) sets_answered(*effect, backend);
					++first;
				}
				backend.cycle_answered(false);
			}
			if (*body == 'R') {
				rollback = rollback || tag_is(body, len - 4, "ROLLBACK");
			} else if (*body == 'C' || *body == 'P') {
				commit = commit || tag_is(body, len - 4, "COMMIT") || tag_is(body, len - 4, "PREPARE TRANSACTION");
			} else if (*body == 'D' && (tag_is(body, len - 4, "DISCARD ALL") || tag_is(body, len - 4, "DEALLOCATE ALL"))) {
				all_statements_gone(backend);
			}
			break;
		case 'E':
			copy_sync = false;
			error = true;
			if (is_stale_statement(body, len - 4)) backend.may_be_gone(); // prepare them again
			break;
		case 'Z':
			cycle_ended(len > 4 ? *body : 'I', backend);
			break;
		default:
			break;
		}
		if (action != DROP) {
			if (kept != off) memmove(data + kept, data + off, total);
			if (action == AS_PARSE_COMPLETE) data[kept] = '1';
			kept += total;
		}
		off += total;
	}
	if (kept != off) {
		memmove(data + kept, data + off, size - off);
		size -= off - kept;
	}
}

void PgSQL_Relay::reset() {
	for (size_t i = first; i < expected.size(); ++i) { // none if the backend answered everything
		const Effect* effect = expected[i].effect.get();
		if (effect && effect->client_change) client_change_answered(*effect, false);
		if (effect && effect->all_dropped) drop_all_answered(effect->all_dropped);
	}
	if (cycle_dropped) drop_all_answered(cycle_dropped);
	cycle_dropped = 0;
	cycle_sets = transaction_sets = false;
	local_path = 0;
	expected.clear();
	first = 0;
	cycles.clear();
	report_cycles = false;
	pending_replies = executes = pending_sets = 0;
	unsynced = execute_sync = copy_sync = error = rollback = commit = false;
	last_message = 0;
	portals.clear();
	cycle_changes.clear();
	unnamed = Execution();
}
