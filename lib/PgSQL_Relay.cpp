#include "PgSQL_Relay.h"

#include <arpa/inet.h>
#include <cstring>
#include <mutex>
#include <random>

#include "SpookyV2.h"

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

PgSQL_Relay_Stmt_Ptr find_or_create_stmt(const char* body, size_t size) {
	Statements& all = statements();
	uint64_t h1 = all.seed1, h2 = all.seed2;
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
	known = stmt;
	return stmt;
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
	lru.splice(lru.end(), lru, it->second);
	const Entry& e = *it->second;
	return e.changed == sent || e.changed <= answered ? e.state : UNSURE;
}

void PgSQL_Relay_Backend_Stmts::set(const PgSQL_Relay_Stmt_Ptr& stmt, State state, uint64_t changed) {
	const auto it = by_name.find(stmt->name);
	if (it == by_name.end()) {
		by_name[stmt->name] = lru.insert(lru.end(), { stmt, state, changed });
	} else {
		kept -= it->second->state != ABSENT;
		it->second->state = state;
		it->second->changed = changed;
	}
	kept += state != ABSENT;
}

void PgSQL_Relay_Backend_Stmts::erase(std::list<Entry>::iterator entry) {
	kept -= entry->state != ABSENT;
	by_name.erase(entry->stmt->name);
	lru.erase(entry);
}

void PgSQL_Relay_Backend_Stmts::prepared(const PgSQL_Relay_Stmt_Ptr& stmt) { set(stmt, PRESENT, sent); }

void PgSQL_Relay_Backend_Stmts::closed(const std::string& name) {
	const auto it = by_name.find(name);
	if (it != by_name.end()) set(PgSQL_Relay_Stmt_Ptr(it->second->stmt), ABSENT, sent);
}

void PgSQL_Relay_Backend_Stmts::skipped(const PgSQL_Relay_Stmt_Ptr& stmt, uint64_t cycle) {
	const auto it = by_name.find(stmt->name);
	// A later change does not depend on this one.
	if (it != by_name.end() && it->second->changed != cycle) return;
	set(stmt, UNSURE, 0);
}

PgSQL_Relay_Stmt_Ptr PgSQL_Relay_Backend_Stmts::oldest() const {
	for (const Entry& e : lru) {
		if (e.state != ABSENT) return e.stmt;
	}
	return nullptr;
}

void PgSQL_Relay_Backend_Stmts::cycle_answered(bool idle) {
	if (idle) answered = sent - 1; // the next cycle has no number yet that anything can have
	else if (answered + 1 < sent) ++answered;
	for (auto e = lru.begin(); e != lru.end();) {
		const auto entry = e++;
		if (entry->state != ABSENT) break; // closing takes the oldest first
		if (entry->changed <= answered) erase(entry);
	}
}

void PgSQL_Relay_Backend_Stmts::clear() {
	by_name.clear();
	lru.clear();
	kept = 0;
}

PgSQL_Relay::Undo* PgSQL_Relay::expect(char reply, Action action, bool undo) {
	expected.push_back({ reply, action, undo ? std::make_unique<Undo>() : nullptr });
	return expected.back().undo.get();
}

void PgSQL_Relay::close(const PgSQL_Relay_Stmt_Ptr& stmt, PgSQL_Relay_Backend_Stmts& backend, std::string& out) {
	add_close(out, stmt->name.c_str());
	Undo* undo = expect('3', DROP, true);
	undo->backend_stmt = stmt;
	undo->backend_cycle = backend.cycle();
	backend.closed(stmt->name);
}

bool PgSQL_Relay::prepare(const PgSQL_Relay_Stmt_Ptr& stmt, Action action, PgSQL_Relay_Backend_Stmts& backend,
	unsigned max_stmts, std::string& out) {
	const auto state = backend.use(stmt->name);
	if (state == PgSQL_Relay_Backend_Stmts::PRESENT) return false;
	if (state == PgSQL_Relay_Backend_Stmts::UNSURE) close(stmt, backend, out); // not an error if it is not there
	while (backend.size() && backend.size() >= max_stmts) close(backend.oldest(), backend, out);
	add_header(out, 'P', stmt->name.size() + 1 + stmt->body.size());
	out.append(stmt->name.c_str(), stmt->name.size() + 1);
	out += stmt->body;
	Undo* undo = expect('1', action, true);
	undo->backend_stmt = stmt;
	undo->backend_cycle = backend.cycle();
	backend.prepared(stmt);
	return true;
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
			return it == client_stmts.end() ? nullptr : &it->second;
		};
		unsigned pos = 0, after = 0;

		switch (type) {
		case 'P': {
			const char* name = string_at(0, pos);
			const char* query = name ? string_at(pos, after) : nullptr;
			if (!query || !*name) {
				if (parse_changes) unnamed_changes = query ? parse_changes(query) : nullptr;
				expect('1', KEEP, false);
				break;
			}
			replace();
			if (const Client_Stmt* known = client_stmt(name)) {
				// The name is taken. Preparing it twice gets the client the error of the backend.
				prepare(known->stmt, DROP, backend, max_stmts, out);
				add_header(out, 'P', known->stmt->name.size() + 1 + known->stmt->body.size());
				out.append(known->stmt->name.c_str(), known->stmt->name.size() + 1);
				out += known->stmt->body;
				expect('1', KEEP, false);
				break;
			}
			const Client_Stmt created { find_or_create_stmt(query, body_size - pos),
				parse_changes ? parse_changes(query) : nullptr };
			if (!prepare(created.stmt, KEEP, backend, max_stmts, out)) {
				// Nothing to do on the backend, but the reply must come in its place.
				add_close(out, NO_STATEMENT);
				expect('3', AS_PARSE_COMPLETE, true);
			}
			expected.back().undo->client_name = name;
			expected.back().undo->client_prepared = created;
			client_stmts[name] = created;
			break;
		}
		case 'B': {
			const char* portal = string_at(0, pos);
			const char* name = portal ? string_at(pos, after) : nullptr;
			const Client_Stmt* stmt = client_stmt(name);
			if (parse_changes && name) {
				if (const auto& changes = stmt ? stmt->changes : *name ? nullptr : unnamed_changes)
					bound_changes.push_back(changes);
			}
			if (!stmt) break;
			replace();
			prepare(stmt->stmt, DROP, backend, max_stmts, out);
			add_header(out, 'B', pos + stmt->stmt->name.size() + 1 + body_size - after);
			out.append(portal, pos);
			out.append(stmt->stmt->name.c_str(), stmt->stmt->name.size() + 1);
			out.append(body + after, body_size - after);
			break;
		}
		case 'D': {
			const Client_Stmt* stmt = body_size && *body == 'S' ? client_stmt(string_at(1, after)) : nullptr;
			if (!stmt) break;
			replace();
			prepare(stmt->stmt, DROP, backend, max_stmts, out);
			add_header(out, 'D', 1 + stmt->stmt->name.size() + 1);
			out += 'S';
			out.append(stmt->stmt->name.c_str(), stmt->stmt->name.size() + 1);
			break;
		}
		case 'C': {
			const char* name = body_size && *body == 'S' ? string_at(1, after) : nullptr;
			const Client_Stmt* stmt = client_stmt(name);
			if (!stmt) {
				expect('3', KEEP, false);
				break;
			}
			// The statement stays on the backend for the other clients.
			replace();
			add_close(out, NO_STATEMENT);
			Undo* undo = expect('3', KEEP, true);
			undo->client_name = name;
			undo->client_closed = *stmt;
			client_stmts.erase(undo->client_name);
			break;
		}
		case 'E':
			for (auto& changes : bound_changes) cycle_changes.push_back(std::move(changes));
			bound_changes.clear();
			break;
		case 'Q':
			if (parse_changes && string_at(0, after)) {
				if (auto changes = parse_changes(body)) cycle_changes.push_back(std::move(changes));
			}
			[[fallthrough]];
		case 'S':
		case 'F':
			expect('Z', KEEP, !cycle_changes.empty());
			if (!cycle_changes.empty()) expected.back().undo->changes = std::move(cycle_changes);
			cycle_changes.clear();
			bound_changes.clear();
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
	case 'C': // CommandComplete: of the tags only DISCARD ALL, DEALLOCATE ALL and ROLLBACK matter
		return copy_sync || (length > 5 && (message[5] == 'D' || message[5] == 'R'));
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
	return expected[i].action;
}

void PgSQL_Relay::revert(Undo& undo, PgSQL_Relay_Backend_Stmts& backend) {
	if (undo.backend_stmt) backend.skipped(undo.backend_stmt, undo.backend_cycle);
	if (undo.client_prepared.stmt) client_stmts.erase(undo.client_name);
	if (undo.client_closed.stmt) client_stmts[undo.client_name] = undo.client_closed;
}

void PgSQL_Relay::cycle_ended(char status, PgSQL_Relay_Backend_Stmts& backend) {
	size_t end = first;
	while (end < expected.size() && expected[end].reply != 'Z') ++end;
	// What was expected before it never came: the backend skipped those messages after an error.
	for (size_t i = end; i > first;) {
		if (Undo* undo = expected[--i].undo.get()) revert(*undo, backend);
	}
	Undo* undo = end < expected.size() ? expected[end].undo.get() : nullptr;
	if (undo || report_cycles) {
		report_cycles = report_cycles || status != 'I';
		cycles.push_back({ status, error, rollback, undo ? std::move(undo->changes) : std::vector<PgSQL_Relay_Changes_Ptr>() });
	}
	first = end < expected.size() ? end + 1 : end;
	if (pending_replies) --pending_replies;
	backend.cycle_answered(idle());
	if (first == expected.size()) {
		expected.clear();
		first = 0;
	}
	error = rollback = false;
}

// DISCARD ALL or DEALLOCATE ALL ran. What the client prepared behind it still will be.
void PgSQL_Relay::all_statements_gone(PgSQL_Relay_Backend_Stmts& backend) {
	backend.clear();
	client_stmts.clear();
	for (size_t i = first; i < expected.size(); ++i) {
		const Undo* undo = expected[i].undo.get();
		if (!undo) continue;
		if (undo->backend_stmt) backend.skipped(undo->backend_stmt, undo->backend_cycle); // may be there
		if (undo->client_prepared.stmt) client_stmts[undo->client_name] = undo->client_prepared;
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
				backend.cycle_answered(false);
				if (first < expected.size() && expected[first].reply == 'Z') ++first;
			}
			if (*body == 'R') {
				rollback = rollback || tag_is(body, len - 4, "ROLLBACK");
			} else if (*body == 'D' && (tag_is(body, len - 4, "DISCARD ALL") || tag_is(body, len - 4, "DEALLOCATE ALL"))) {
				all_statements_gone(backend);
			}
			break;
		case 'E':
			copy_sync = false;
			error = true;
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
	expected.clear();
	first = 0;
	cycles.clear();
	report_cycles = false;
	pending_replies = executes = 0;
	unsynced = execute_sync = copy_sync = error = rollback = false;
	last_message = 0;
	bound_changes.clear();
	cycle_changes.clear();
	unnamed_changes.reset();
}
