/**
 * @file pgsql_relay_unit-t.cpp
 * @brief Prepared statements of clients that share backends (PgSQL_Relay).
 *
 * The clients of the relay must see what they would see on a backend of their own. So each random session runs
 * twice: through the relay, on backends that the clients take in turns, and directly on a private backend.
 * The backends are a small model of how PostgreSQL answers, including what it skips after an error.
 */

#include <arpa/inet.h>
#include <cstring>
#include <deque>
#include <map>
#include <random>
#include <set>

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#ifdef PROXYSQL31
#include "PgSQL_Relay.h"

static std::string msg(char type, const std::string& body = "") {
	const uint32_t len = htonl(body.size() + 4);
	return type + std::string(reinterpret_cast<const char*>(&len), 4) + body;
}
static std::string z(const std::string& s) { return s + '\0'; }
static std::string parse(const std::string& name, const std::string& query) { return msg('P', z(name) + z(query) + std::string(2, '\0')); }
static std::string bind(const std::string& name, const std::string& portal = "") { return msg('B', z(portal) + z(name) + std::string(6, '\0')); }
static std::string describe(const std::string& name) { return msg('D', "S" + z(name)); }
static std::string close_stmt(const std::string& name) { return msg('C', "S" + z(name)); }
static std::string execute(const std::string& portal = "") { return msg('E', z(portal) + std::string(4, '\0')); }
static std::string query(const std::string& q) { return msg('Q', z(q)); }
static const std::string SYNC = msg('S');

struct Message { char type; std::string body; };
static std::vector<Message> split(const std::string& data) {
	std::vector<Message> out;
	for (size_t off = 0; off < data.size();) {
		uint32_t len;
		memcpy(&len, data.data() + off + 1, 4);
		len = ntohl(len);
		out.push_back({ data[off], data.substr(off + 5, len - 4) });
		off += len + 1;
	}
	return out;
}

/// A query that starts with BAD fails to parse, one that starts with FAIL fails to execute.
struct Backend {
	std::map<std::string, std::string> stmts;
	std::map<std::string, std::string> portals;
	bool skipping { false };
	char status { 'I' };

	static bool drops_all(const std::string& q) {
		static const std::string DROP = "DEALLOCATE ALL";
		return q == "DISCARD ALL" || (q.size() >= DROP.size() && q.compare(q.size() - DROP.size(), DROP.size(), DROP) == 0);
	}
	std::string error() { skipping = true; return msg('E', z("Merror")); }
	std::string answer(const Message& m) {
		if (m.type == 'S') { skipping = false; return msg('Z', { status }); }
		if (skipping) return "";
		const std::string first = m.body.c_str();
		switch (m.type) {
		case 'P': {
			const std::string q = m.body.c_str() + first.size() + 1;
			if (q.compare(0, 3, "BAD") == 0 || (!first.empty() && stmts.count(first))) return error();
			stmts[first] = q;
			return msg('1');
		}
		case 'B': {
			const std::string name = m.body.c_str() + first.size() + 1;
			if (!stmts.count(name)) return error();
			portals[first] = stmts[name];
			return msg('2');
		}
		case 'D': return stmts.count(first.substr(1)) ? msg('T', stmts[first.substr(1)]) : error();
		case 'C': stmts.erase(first.substr(1)); return msg('3');
		case 'E': {
			const std::string q = portals[first];
			if (drops_all(q)) stmts.clear();
			return q.compare(0, 4, "FAIL") == 0 ? error() :
				msg('D', q) + msg('C', z(drops_all(q) ? "DEALLOCATE ALL" : q == "COMMIT" ? q : "SELECT 1"));
		}
		case 'Q':
			if (drops_all(first)) stmts.clear();
			if (first == "BEGIN") status = 'T';
			if (first == "COMMIT") status = 'I';
			return msg('C', z(first)) + msg('Z', { status });
		default: return "";
		}
	}
	std::string answer(const std::string& data) {
		std::string out;
		for (const Message& m : split(data)) out += answer(m);
		return out;
	}
};

struct Shared_Backend { Backend server; PgSQL_Relay_Backend_Stmts stmts; };

static std::string through(PgSQL_Relay& relay, Shared_Backend& b, const std::string& data, unsigned limit,
	const PgSQL_Relay::Parse_Changes& changes = nullptr) {
	std::string rewritten;
	const std::string sent = relay.client_messages(data.data(), data.size(), b.stmts, limit, changes, rewritten) ? rewritten : data;
	return b.server.answer(sent);
}
static std::string back(PgSQL_Relay& relay, Shared_Backend& b, std::string replies) {
	unsigned size = replies.size();
	relay.backend_messages(&replies[0], size, b.stmts);
	replies.resize(size);
	return replies;
}
static std::string types(const std::string& data) {
	std::string out;
	for (const Message& m : split(data)) out += m.type;
	return out;
}
static bool is(const char* what, const std::string& got, const std::string& expected) {
	if (got != expected) diag("got '%s', expected '%s'", got.c_str(), expected.c_str());
	ok(got == expected, "%s", what);
	return got == expected;
}

static void test_statements() {
	Shared_Backend x, y;
	PgSQL_Relay a, b;
	const auto run = [](PgSQL_Relay& relay, Shared_Backend& on, const std::string& data) {
		return back(relay, on, through(relay, on, data, 20));
	};
	is("unnamed statements are sent as they are", x.server.answer(parse("", "Q") + bind("") + execute() + SYNC),
		through(a, x, parse("", "Q") + bind("") + execute() + SYNC, 20));
	back(a, x, msg('1') + msg('2') + msg('D') + msg('C', z("SELECT 1")) + msg('Z', "I"));
	is("a statement is prepared", types(run(a, x, parse("s", "QA") + SYNC)), "1Z");
	is("another client can use the same name", types(run(b, x, parse("s", "QB") + SYNC)), "1Z");
	is("the first client executes its own", run(a, x, bind("s") + execute() + SYNC),
		msg('2') + msg('D', "QA") + msg('C', z("SELECT 1")) + msg('Z', "I"));
	is("also on a backend that does not have it", run(a, y, bind("s") + execute() + SYNC),
		msg('2') + msg('D', "QA") + msg('C', z("SELECT 1")) + msg('Z', "I"));
	is("the same text under another name", run(b, x, parse("t", "QA") + bind("t") + execute() + SYNC),
		msg('1') + msg('2') + msg('D', "QA") + msg('C', z("SELECT 1")) + msg('Z', "I"));
	ok(x.server.stmts.size() == 3, "a text is prepared once on a backend (two named, one unnamed)");
	is("a name is taken until it is closed", types(run(a, x, parse("s", "QC") + SYNC)), "EZ");
	is("closed", types(run(a, x, close_stmt("s") + SYNC)), "3Z");
	is("gone for the client that closed it", types(run(a, x, bind("s") + SYNC)), "EZ");
	is("and still there for the other", types(run(b, x, bind("s") + execute() + SYNC)), "2DCZ");
	run(a, x, query("DISCARD ALL"));
	is("DISCARD ALL of one client does not take the statements of another", types(run(b, x, bind("s") + execute() + SYNC)), "2DCZ");
	ok(a.idle() && b.idle(), "nothing is left to answer");

	// The replies are read after everything was sent.
	const std::string all_ok = bind("s") + execute() + SYNC;
	std::string replies;
	const auto pipeline = [&](const std::string& first, const std::string& second) {
		replies = through(a, x, first + SYNC, 20);
		replies += through(a, x, second + SYNC, 20);
		return types(back(a, x, replies));
	};
	is("a skipped Parse and then the same name again", pipeline(parse("", "BAD") + parse("s", "Q1"),
		close_stmt("s") + parse("s", "Q2")), "EZ31Z");
	is("the later one stays", run(a, x, all_ok), msg('2') + msg('D', "Q2") + msg('C', z("SELECT 1")) + msg('Z', "I"));
	pipeline(parse("", "BAD") + close_stmt("s"), close_stmt("s"));
	is("a skipped Close and then another one", types(run(a, x, all_ok)), "EZ");
	const std::string drop = parse("", "DEALLOCATE ALL") + bind("") + execute();
	pipeline(drop, parse("s", "Q3") + close_stmt("s"));
	is("a statement closed behind a DEALLOCATE ALL is gone", types(run(a, x, all_ok)), "EZ");
	run(a, x, parse("s", "Q4") + SYNC);
	is("a statement prepared again behind a DEALLOCATE ALL", pipeline(drop, parse("s", "Q4") + bind("s") + execute()), "12DCZ12DCZ");
	is("behind a DEALLOCATE ALL that is skipped the statement cannot be used", pipeline(parse("", "BAD") + drop,
		bind("s") + execute()), "EZEZ");
	is("but after the reply it can", types(run(a, x, all_ok)), "2DCZ");
	is("a DEALLOCATE ALL that is not executed drops nothing", pipeline(parse("", "DEALLOCATE ALL") + bind(""),
		bind("s") + execute()), "12Z2DCZ");
	const std::string again = parse("s", "Q4") + bind("s") + execute();
	is("a statement prepared again behind a DEALLOCATE ALL with a comment", pipeline(parse("", "/* c */ DEALLOCATE ALL") +
		bind("") + execute(), again), "12DCZ12DCZ");
	run(a, x, parse("drop", "DEALLOCATE ALL") + SYNC);
	is("behind a prepared DEALLOCATE ALL", pipeline(bind("drop") + execute(), again), "2DCZ12DCZ");
	run(a, x, query("BEGIN"));
	run(a, x, parse("drop", "DEALLOCATE ALL") + bind("drop", "p") + SYNC);
	is("and behind one that was bound before a Sync", pipeline(execute("p"), again), "DCZ12DCZ");
	run(a, x, query("COMMIT"));
}

static void test_settings() {
	Shared_Backend x;
	PgSQL_Relay a, b, c;
	a.parse_settings = c.parse_settings = 1;
	b.parse_settings = 2;
	const auto run = [&x](PgSQL_Relay& relay, const std::string& data) { return types(back(relay, x, through(relay, x, data, 20))); };
	run(a, parse("s", "Q") + SYNC);
	run(c, parse("s", "Q") + SYNC);
	ok(x.server.stmts.size() == 1, "clients with the same settings share a statement");
	run(b, parse("s", "Q") + SYNC);
	ok(x.server.stmts.size() == 2, "clients with other settings do not");
	a.parse_settings = 2;
	is("a client that changes its settings can still execute it", run(a, bind("s") + execute() + SYNC), "2DCZ");
	ok(x.server.stmts.size() == 2, "and then shares the one for those settings");

	// What the backend gets when the client executes a statement.
	const auto sent_for = [&](const std::string& data) {
		std::string rewritten;
		const bool changed = c.client_messages(data.data(), data.size(), x.stmts, 20, nullptr, rewritten);
		back(c, x, x.server.answer(changed ? rewritten : data));
		return types(changed ? rewritten : data);
	};
	const auto sent = [&](const std::string& name) { return sent_for(bind(name) + execute() + SYNC); };
	const auto simple = [](const std::string& q) { return parse("", q) + bind("") + execute(); };
	const std::string replies = through(c, x, parse("t", "R") + SYNC, 20);
	x.stmts.settings_changed(); // reported before the replies of the cycle are read
	back(c, x, replies);
	is("a statement prepared while the settings changed is prepared again", sent("t"), "CPBES");
	is("only once", sent("t"), "BES");
	is("one that was there before is not", sent("s"), "BES");
	run(c, simple("SET DateStyle=ISO") + parse("u", "U") + SYNC);
	is("nor one that is prepared behind a SET in the same cycle", sent("u"), "CPBES");
	is("which is certain after that", sent("u"), "BES");
	run(c, simple("SET LOCAL app.name=x") + parse("v", "V") + SYNC);
	is("one behind a SET that does not matter to Parse is not", sent("v"), "BES");
	is("a Parse behind a SET is always sent", sent_for(simple("SET DateStyle=ISO") + parse("s2", "Q") + SYNC), "PBECPS");
	run(c, simple("SET DateStyle=ISO") + SYNC);
	is("the SET is over when it is answered", sent_for(parse("s3", "V") + SYNC), "CS");
	run(c, query("BEGIN"));
	run(c, query("SET LOCAL TimeZone=UTC"));
	is("so is a Parse behind the end of a transaction with one", sent_for(simple("COMMIT") + parse("s4", "V") + SYNC), "PBECPS");
	run(c, query("COMMIT"));
	run(c, query("BEGIN"));
	run(c, parse("", "COMMIT") + bind("", "p") + SYNC);
	run(c, query("SET LOCAL TimeZone=UTC"));
	is("also if it was bound before the SET", sent_for(execute("p") + parse("s7", "V") + SYNC), "ECPS");
	const size_t before = x.server.stmts.size();
	run(c, query("BEGIN"));
	run(c, query("SET LOCAL search_path=x"));
	run(c, parse("s5", "V") + SYNC);
	run(c, query("COMMIT"));
	ok(x.server.stmts.size() == before + 1, "a statement for a local search_path is another one");
	const auto prepared_after = [&](std::initializer_list<const char*> queries) {
		run(c, query("BEGIN"));
		for (const char* q : queries) run(c, query(q));
		const std::string messages = sent_for(parse("path", "V") + SYNC);
		run(c, close_stmt("path") + SYNC);
		run(c, query("COMMIT"));
		return messages;
	};
	prepared_after({}); // the SET LOCAL TimeZone above made it uncertain
	is("a rollback to a savepoint without one changes nothing", prepared_after({ "SAVEPOINT s", "ROLLBACK TO s" }), "CS");
	is("which is shared", prepared_after({ "SET LOCAL search_path=x" }), "CS");
	is("not after a rollback to a savepoint", prepared_after({ "SET LOCAL search_path=x", "SAVEPOINT s",
		"SET LOCAL search_path=y", "ROLLBACK TO s" }), "PS");
	is("nor after a RESET", prepared_after({ "SET LOCAL search_path=x", "RESET search_path" }), "PS");
	run(c, query("BEGIN"));
	run(c, query("SET LOCAL search_path=x"));
	is("nor is one behind a PREPARE TRANSACTION", sent_for(simple("PREPARE TRANSACTION 'x'") + parse("s6", "V") + SYNC), "PBEPS");
	run(c, query("COMMIT"));

	back(c, x, msg('E', z("SERROR") + z("C0A000") + z("RRevalidateCachedQuery") + '\0'));
	back(c, x, through(c, x, SYNC, 20));
	is("a statement is prepared again after the backend refused one because a table changed", sent("s"), "CPBES");
	ok(c.idle(), "nothing is left to answer");
}

static void test_cycles() {
	Shared_Backend x;
	PgSQL_Relay a;
	const auto changes = [](const char* q) -> PgSQL_Relay_Changes_Ptr {
		if (strncmp(q, "SET", 3) != 0) return nullptr;
		auto c = std::make_shared<PgSQL_Relay_Changes>();
		c->settings.push_back({ 0, false, q });
		return c;
	};
	const auto run = [&](const std::string& data) {
		a.cycles.clear();
		back(a, x, through(a, x, data, 20, changes));
		std::string out;
		for (const auto& c : a.cycles) {
			out += c.status;
			if (c.error) out += "!";
			if (c.commit) out += "+";
			for (const auto& change : c.changes) out += change->settings.at(0).value + ",";
		}
		return out;
	};
	is("a query that changes nothing is not reported", run(query("SELECT")), "");
	is("a simple SET", run(query("SET a")), "ISET a,");
	is("an extended SET", run(parse("", "SET b") + bind("") + execute() + SYNC), "ISET b,");
	is("a prepared SET is not executed yet", run(parse("s", "SET c") + SYNC), "");
	is("a prepared SET, each time it is executed", run(bind("s") + execute() + SYNC + bind("s") + execute() + SYNC), "ISET c,ISET c,");
	is("a SET in a cycle that failed", run(bind("s") + execute() + parse("", "BAD") + SYNC), "I!SET c,");
	is("a SET that was committed before the cycle failed", run(bind("s") + execute() + parse("", "COMMIT") + bind("") + execute() +
		parse("", "BAD") + SYNC), "I!+SET c,");
	is("a SET that is bound, while another portal is executed", run(parse("", "SELECT") + bind("s", "p") + bind("", "q") +
		execute("q") + SYNC), "");
	run(query("BEGIN"));
	run(bind("s", "p") + SYNC);
	is("a SET bound before a Sync and executed after it", run(execute("p") + SYNC), "TSET c,");
}

static void test_copy() {
	PgSQL_Relay a;
	PgSQL_Relay_Backend_Stmts stmts;
	std::string out;
	const std::string start = parse("", "COPY") + bind("") + execute() + SYNC, end = msg('d', "x") + msg('c') + SYNC;
	const auto reply = [&](std::string r) { unsigned size = r.size(); a.backend_messages(&r[0], size, stmts); };
	a.client_messages(start.data(), start.size(), stmts, 20, nullptr, out);
	reply(msg('1') + msg('2') + msg('G'));
	a.client_messages(end.data(), end.size(), stmts, 20, nullptr, out);
	reply(msg('C', z("COPY 1")));
	ok(!a.idle(), "an extended-query COPY is not over before its ReadyForQuery");
	reply(msg('Z', "I"));
	ok(a.idle(), "the Sync that the backend ignored during the COPY is not waited for");
	const std::string flush = msg('H'), malformed = msg('H', "x");
	a.client_messages(flush.data(), flush.size(), stmts, 20, nullptr, out);
	ok(a.idle(), "a Flush leaves nothing to wait for");
	a.client_messages(malformed.data(), malformed.size(), stmts, 20, nullptr, out);
	ok(!a.idle(), "after a malformed one the backend skips messages up to a Sync");
}

/// Returns the first difference, or an empty string.
static std::string random_sessions(unsigned seed, unsigned limit) {
	std::mt19937 rnd(seed); // NOSONAR(cpp:S2245): a test that must repeat the same sessions for a seed
	const auto pick = [&rnd](unsigned n) { return static_cast<unsigned>(rnd() % n); };
	std::vector<Shared_Backend> shared(2);
	struct Client { PgSQL_Relay relay; Backend own; };
	std::vector<Client> clients(3);
	for (int turn = 0; turn < 60; ++turn) {
		Client& c = clients[pick(clients.size())];
		Shared_Backend& b = shared[pick(shared.size())];
		std::deque<std::string> on_the_way; // replies that the relay has not read yet
		std::string got, expected;
		// A cycle cannot know yet whether one before it failed. So it closes the names that one changed before it
		// uses them.
		std::set<std::string> changed;
		for (unsigned cycle = 0, cycles = 1 + pick(5); cycle < cycles; ++cycle) {
			std::string data;
			std::set<std::string> changes;
			for (unsigned i = 0, n = pick(6); i < n; ++i) {
				const std::string name = "s" + std::to_string(pick(6));
				if (changed.count(name)) {
					data += close_stmt(name);
					if (pick(3)) data += parse(name, "Q" + std::to_string(pick(8))) + bind(name) + execute();
					if (pick(3) == 0) data += close_stmt(name);
					continue;
				}
				switch (pick(9)) {
				case 8:
					data += parse("", "DEALLOCATE ALL");
					if (pick(4)) {
						data += bind("") + execute();
						changes = { "s0", "s1", "s2", "s3", "s4", "s5" };
					}
					break;
				case 0: data += parse("", "FAIL"); data += bind("") + execute(); break;
				case 1: data += parse(name, "BAD"); changes.insert(name); break;
				case 2: data += close_stmt(name); changes.insert(name); break;
				case 3: data += describe(name); break;
				case 4: case 5: data += parse(name, "Q" + std::to_string(pick(8))); changes.insert(name); break;
				default: data += bind(name) + execute(); break;
				}
			}
			if (pick(12)) {
				data += SYNC;
			} else { // on its own: after an error the backend skips a Query too
				data = query(pick(2) ? "SELECT" : "DEALLOCATE ALL");
				changes.clear();
				if (data == query("DEALLOCATE ALL")) changes = { "s0", "s1", "s2", "s3", "s4", "s5" };
			}
			changed.insert(changes.begin(), changes.end());
			expected += c.own.answer(data);
			on_the_way.push_back(through(c.relay, b, data, limit));
			if (pick(3) == 0) {
				for (; !on_the_way.empty(); on_the_way.pop_front()) got += back(c.relay, b, on_the_way.front());
				changed.clear();
			}
		}
		for (; !on_the_way.empty(); on_the_way.pop_front()) got += back(c.relay, b, on_the_way.front());
		if (got != expected) return "turn " + std::to_string(turn) + ": " + types(got) + " instead of " + types(expected);
		if (!c.relay.idle()) return "turn " + std::to_string(turn) + ": not idle";
		c.relay.reset(); // the backend goes back to the pool
	}
	return "";
}

static void test_random() {
	for (const unsigned limit : { 1, 3, 20 }) {
		std::string difference;
		unsigned seed = 0;
		for (; seed < 300 && difference.empty(); ++seed) difference = random_sessions(seed, limit);
		if (!difference.empty()) diag("seed %u: %s", seed - 1, difference.c_str());
		ok(difference.empty(), "clients that share backends see what they would see alone (at most %u statements)", limit);
	}
}

int main() {
	plan(62);
	test_statements();
	test_settings();
	test_cycles();
	test_copy();
	test_random();
	return exit_status();
}
#else
int main() {
	plan(1);
	skip(1, "PostgreSQL transaction pooling is unavailable in this build");
	return exit_status();
}
#endif
