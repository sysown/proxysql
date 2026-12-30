/**
 * @file pgsql-native_extq-t.cpp
 * @brief The extended-query protocol on the native backend path: how units are batched, how
 *        named portals behave, what happens when a unit is refused or fails half-way, and the
 *        crash reproducers found on that path.
 *
 * WHAT IT COVERS
 * --------------
 * Named portals. Each frame is sent through ProxySQL with the native backend protocol and
 * directly to PostgreSQL, and the replies are compared message by message (the libpq path cannot
 * be the reference: it refuses named portals). They pin the client-visible behaviour, not how the
 * frame reaches the backend.
 *
 * Batching. From the first message of a unit bound for the backend, ProxySQL buffers the unit and
 * sends it in one write at the Sync, matching the replies in order. Each scenario runs the same
 * frame with libpq, whose one-message-at-a-time path is the reference, and with the native
 * protocol, compares what the client receives, and checks what only the batch changes: query rule
 * timeouts per statement, rule hits, multiplexing, ProxySQL's own errors inside a unit and inside
 * transactions, units larger than one batch, the events log.
 *
 * COPY FROM STDIN in an extended-query unit. A COPY that reaches the native drive must end with an
 * error (the drive cannot supply CopyData) and leave the session usable, not hang.
 *
 * Orphaned Sync. A frame refused inside ProxySQL must not leave the backend mid-batch, and must not
 * commit what that batch already did. Every route that throws a frame away is checked on both
 * backend paths, together with the guards against discarding too much (healthy frames, frames the
 * backend itself rejects) and the mirror case of a frame whose last message is answered locally
 * with success, where the batch must be concluded instead.
 *
 * Fetch pause. An ErrorResponse that crosses the fetch-pause threshold must still be followed by
 * its ReadyForQuery (issue #6410), once per transport (plain, then TLS on both legs).
 *
 * Framer retention. A result large enough to need many reads with drains in between, so the
 * framer's consumed-byte assertion in PgSQL_Backend_Msg_Framer::feed() really runs.
 *
 * Portal Close after a query cache hit. Close('P', <registered named portal>) as the first routed
 * message after a simple-query cache hit inside a transaction must not abort ProxySQL (#6412).
 * These run LAST, because they kill ProxySQL when the bug is present.
 *
 * Replaces pgsql-native_extq_batch-t, pgsql-native_extq_copy_in_sync-t,
 * pgsql-native_extq_named_portals-t, pgsql-native_extq_orphaned_sync-t,
 * pgsql-native_framer_retention-t, pgsql-native_portal_close_after_cache_hit-t and
 * pgsql-native_error_fetch_pause-t.
 *
 * HOW IT RUNS
 * -----------
 * Every scenario is one entry of a table: a name, the number of assertions it emits, and its body.
 * plan() is the sum of those numbers, and each group's sum is checked against a named constant at
 * compile time. A scenario that cannot set itself up throws ScenarioAbort; its remaining
 * assertions are then reported as failed, with the reason, and the next scenario runs. BAIL_OUT is
 * used only when nothing can run (no admin connection, no ProxySQL log).
 *
 * Only the runtime configuration is changed, never the configuration on disk, and no server row
 * is ever removed: a scenario that needs fresh backend connections drains the pool (OFFLINE_SOFT,
 * wait, ONLINE). The harness reloads the configuration before every test, so nothing is restored
 * at the end; a scenario that changes a variable, a server column or a query rule on purpose puts
 * it back when it ends, so the scenarios after it in this file run under the harness configuration.
 *
 * INFRA: legacy-g1. Hostgroup 0 with one PostgreSQL server, also reachable directly at
 * TAP_PGSQLSERVER_*; an admin user able to edit pgsql_query_rules. Some checks need a DEBUG build
 * (framer retention: the assert is compiled out of release builds, where it is a smoke test).
 */

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

#include "libpq-fe.h"
#include "pg_lite_client.h"  // raw frontend messages (MUST precede utils.h: mysql.h clash)
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "pgsql_raw_client.h"
#include "pgsql_native_tier.h"
#include "pgsql-native_transport.h"
#include "str_ends_with.h"

CommandLine cl;

static const int HG = 0;

static PGConnPtr g_admin_conn { nullptr, &PQfinish };
static PGconn* g_admin = nullptr;       // the ProxySQL PostgreSQL admin interface
static PGConnPtr g_be_conn { nullptr, &PQfinish };
static PGconn* g_be = nullptr;          // PostgreSQL directly, in the client's own database
static std::fstream f_proxysql_log;
static std::string g_tag;               // per run, so statement texts are new to the global statement cache

// =============================================================================================
// Scenario driver
// =============================================================================================

/// Thrown by a scenario that cannot set itself up; its remaining assertions are reported failed.
struct ScenarioAbort : std::runtime_error {
	using std::runtime_error::runtime_error;
};

static void require(bool cond, const std::string& why) {
	if (!cond) throw ScenarioAbort(why);
}

struct Scenario {
	const char* name;
	int checks;      // the ok() lines it emits
	void (*run)();
};

struct ScenarioGroup {
	const char* name;
	void (*setup)();     // may throw ScenarioAbort: every scenario of the group then fails with the reason
	void (*teardown)();  // cleanup outside ProxySQL's configuration; must not throw
	const Scenario* scenarios;
	size_t count;
};

template <size_t N>
static constexpr int group_checks(const Scenario (&s)[N]) {
	int n = 0;
	for (size_t i = 0; i < N; i++) n += s[i].checks;
	return n;
}

static int group_checks(const ScenarioGroup& g) {
	int n = 0;
	for (size_t i = 0; i < g.count; i++) n += g.scenarios[i].checks;
	return n;
}

// The admin connection, reopened when it no longer answers: a crash reproducer may have killed
// ProxySQL, and an admin connection kept open across a crash would only report the crash.
static void ensure_admin() {
	if (g_admin && PQstatus(g_admin) == CONNECTION_OK && pg_scalar(g_admin, "SELECT 1") == "1") return;
	g_admin_conn = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10));
	g_admin = g_admin_conn.get();
	require(g_admin && PQstatus(g_admin) == CONNECTION_OK && pg_scalar(g_admin, "SELECT 1") == "1",
	        "the admin interface does not answer (ProxySQL down?)");
}

static void fail_checks(const char* name, int n, const std::string& why) {
	for (int i = 0; i < n; i++) ok(false, "[%s] not run: %s", name, why.c_str());
}

static void run_scenario(const Scenario& s) {
	diag("---- %s (%d assertions) ----", s.name, s.checks);
	const int start = tests_last();
	std::string why;
	try {
		ensure_admin();
		s.run();
	} catch (const ScenarioAbort& e) {
		why = e.what();
	} catch (const PgException& e) {
		why = std::string("raw client threw: ") + e.what();
	}
	const int emitted = tests_last() - start;
	if (emitted > s.checks) diag("BUG in this test: '%s' emitted %d assertions, %d planned", s.name, emitted, s.checks);
	if (emitted < s.checks) {
		fail_checks(s.name, s.checks - emitted,
			why.empty() ? std::string("the scenario emitted fewer assertions than planned") : why);
	}
}

static void run_group(const ScenarioGroup& g) {
	diag("======== %s: %zu scenarios, %d assertions ========", g.name, g.count, group_checks(g));
	std::string why;
	try {
		ensure_admin();
		if (g.setup) g.setup();
	} catch (const ScenarioAbort& e) {
		why = std::string("group setup failed: ") + e.what();
	} catch (const PgException& e) {
		why = std::string("group setup failed: raw client threw: ") + e.what();
	}
	for (size_t i = 0; i < g.count; i++) {
		if (why.empty()) run_scenario(g.scenarios[i]);
		else fail_checks(g.scenarios[i].name, g.scenarios[i].checks, why);
	}
	if (g.teardown) g.teardown();
}

// =============================================================================================
// Backend mode, pool and configuration helpers
// =============================================================================================

static const char* const MODE_NAME[2] = { "libpq", "native" };

// Puts ProxySQL on the libpq (native=false) or native backend path, with the backend use_ssl of
// the current transport, and drains the hostgroup's pool. Backend connections are pooled, and a
// pooled one keeps the protocol it was opened with: without the drain a scenario could quietly run
// on the other mode's connection, and both modes would measure the same path.
static void phase(bool native) {
	require(native_phase_setup(g_admin, HG, native),
	        std::string("could not switch to the ") + MODE_NAME[native] + " backend path and drain the pool");
	// Read it back off RUNTIME rather than trusting the SET. A flip that silently does not take would
	// make every "native" scenario quietly run on libpq, agree with its libpq twin, and report both
	// paths green while testing one.
	const std::string want = native ? "true" : "false";
	const std::string got = pg_runtime_global_var(g_admin, "pgsql-use_native_backend_protocol");
	require(got == want, "pgsql-use_native_backend_protocol did not take: wanted '" + want + "', runtime says '" + got + "'");
}

// Closes every pooled backend connection, so the next statement opens a new one.
static void drain_pool() {
	require(pg_pool_drain(g_admin, HG) == 0, "the backend pool did not drain");
}

/// Runs f(native, label) on the libpq path, then on the native one, each after phase().
template <typename F>
static void for_each_mode(F f) {
	for (int m = 0; m < 2; m++) {
		phase(m == 1);
		f(m == 1, MODE_NAME[m]);
	}
}

// Runs a client exchange and returns what it reports; an exception of the raw client (a timeout,
// a closed connection) is reported instead of escaping.
template <typename F>
static std::string guarded(F f) {
	try {
		return f();
	} catch (const PgException& e) {
		return std::string("threw: ") + e.what();
	}
}

/// The differential driver: f(native) on the libpq path, then on the native one; [0] is libpq.
template <typename F>
static std::array<std::string, 2> run_differential(F f) {
	std::array<std::string, 2> r;
	for_each_mode([&](bool native, const char*) { r[native ? 1 : 0] = guarded([&] { return f(native); }); });
	return r;
}

/// Sets `SET <name>='<value>'` for each pair, then one LOAD PGSQL VARIABLES TO RUNTIME.
static bool set_vars(const std::vector<std::pair<std::string, std::string>>& vars) {
	for (const auto& v : vars) {
		if (!pg_exec_ok(g_admin, "SET " + v.first + "=" + sql_literal(v.second))) return false;
	}
	return pg_exec_ok(g_admin, "LOAD PGSQL VARIABLES TO RUNTIME");
}

// Variables a scenario changes on purpose. The values they had are read when it starts and put
// back when it ends, so the scenarios after it run under the harness configuration again. Not an
// end-of-test restore: the harness reloads the configuration before the next test anyway.
class ScopedVars {
public:
	explicit ScopedVars(const std::vector<std::string>& names) {
		for (const auto& n : names) saved_.emplace_back(n, pg_global_var(g_admin, n));
	}
	void set(const std::vector<std::pair<std::string, std::string>>& vars) {
		std::string names;
		for (const auto& v : vars) names += (names.empty() ? "" : ", ") + v.first;
		require(set_vars(vars), "could not set " + names);
	}
	~ScopedVars() {
		try {
			std::vector<std::pair<std::string, std::string>> back;
			for (const auto& s : saved_) {
				if (!s.second.empty()) back.push_back(s);
			}
			if (!back.empty() && !set_vars(back)) diag("could not put the scenario's variables back");
		} catch (...) {
			diag("could not put the scenario's variables back: exception");
		}
	}
	ScopedVars(const ScopedVars&) = delete;
	ScopedVars& operator=(const ScopedVars&) = delete;
private:
	std::vector<std::pair<std::string, std::string>> saved_;
};

// A pgsql_query_rules row for one scenario, removed when the scenario ends so the next one starts
// without it. `column`/`value` add one action, e.g. "timeout", "1000"; `value` is raw SQL.
class ScopedRule {
public:
	ScopedRule(int id, const std::string& digest, const std::string& column = "", const std::string& value = "")
		: id_(id) {
		const std::string extra_col = column.empty() ? "" : ", " + column;
		const std::string extra_val = column.empty() ? "" : ", " + value;
		require(pg_exec_ok(g_admin, "INSERT INTO pgsql_query_rules (rule_id, active, match_digest, apply" + extra_col
				+ ") VALUES (" + std::to_string(id) + ", 1, " + sql_literal(digest) + ", 1" + extra_val + ")"),
			"could not add query rule " + std::to_string(id));
		if (!pg_exec_ok(g_admin, "LOAD PGSQL QUERY RULES TO RUNTIME")) {
			remove();
			throw ScenarioAbort("could not load query rule " + std::to_string(id));
		}
	}
	~ScopedRule() { remove(); }
	ScopedRule(const ScopedRule&) = delete;
	ScopedRule& operator=(const ScopedRule&) = delete;
private:
	void remove() {
		pg_exec_ok(g_admin, "DELETE FROM pgsql_query_rules WHERE rule_id=" + std::to_string(id_));
		pg_exec_ok(g_admin, "LOAD PGSQL QUERY RULES TO RUNTIME");
	}
	int id_;
};

// A table made over the direct backend connection, as the server's superuser in Docker, and used
// through the proxy as the test user: without the grant every statement on it fails with 42501.
// Dropped when the scenario ends.
struct ScopedTable {
	std::string name;
	explicit ScopedTable(std::string n) : name(std::move(n)) {
		require(g_be != nullptr, "no direct connection to PostgreSQL");
		require(pg_exec_ok(g_be, "CREATE TABLE " + name + " (a int)"), "could not create table " + name);
		if (!pg_exec_ok(g_be, "GRANT ALL ON " + name + " TO " + std::string(cl.pgsql_username))) {
			pg_exec_ok(g_be, "DROP TABLE IF EXISTS " + name);
			throw ScenarioAbort("could not grant table " + name);
		}
	}
	~ScopedTable() { pg_exec_ok(g_be, "DROP TABLE IF EXISTS " + name); }
	long long rows() const { return pg_scalar_ll(g_be, "SELECT count(*) FROM " + name); }
	ScopedTable(const ScopedTable&) = delete;
	ScopedTable& operator=(const ScopedTable&) = delete;
};

// =============================================================================================
// Raw-wire client helpers (pg_lite_client)
// =============================================================================================

static void connect_client(PgConnection& c) {
	c.connect(cl.pgsql_host, cl.pgsql_port, cl.pgsql_username, cl.pgsql_username, cl.pgsql_password);
}

static std::unique_ptr<PgConnection> client() {
	std::unique_ptr<PgConnection> c(new PgConnection(5000));
	connect_client(*c);
	return c;
}

static PgConnection::Param text(const std::string& v) { return PgConnection::Param{ v, 0 }; }

// What the client receives up to the ReadyForQuery, one token per message: "1 2 T D=1 s Z(T)".
// A DataRow shows its first column, an error only its SQLSTATE (ProxySQL builds some errors
// itself, with other text), a ReadyForQuery its status. Notices and parameter changes are left
// out: they answer no message.
static std::string replies(PgConnection& c) {
	std::string out;
	for (;;) {
		char type = 0;
		std::vector<uint8_t> buf;
		c.readMessage(type, buf);
		if (type == 'N' || type == 'S') continue;
		if (!out.empty()) out += ' ';
		out += type;
		if (type == 'D' && buf.size() >= 6) {
			const int32_t len = (int32_t)((buf[2] << 24) | (buf[3] << 16) | (buf[4] << 8) | buf[5]);
			out += "=" + (len < 0 ? std::string("NULL") : std::string((const char*)buf.data() + 6, len));
		} else if (type == 'E') {
			out += "(" + error_field(buf, 'C') + ")";
		} else if (type == 'Z' && buf.size() >= 1) {
			out += std::string("(") + (char)buf[0] + ")";
			break;
		}
	}
	return out;
}

static std::string simple(PgConnection& c, const std::string& sql) {
	c.sendQuery(sql);
	return replies(c);
}

// Parse + Bind + Execute of one statement, no Sync.
static void pbe(PgConnection& c, const std::string& name, const std::string& sql, const std::vector<PgConnection::Param>& params = {}) {
	c.prepareStatement(name, sql, false);
	c.bindStatement(name, "", params, {}, false);
	c.executePortal("", 0, false);
}

// Sends the Sync and reads the replies; secs gets how long they took.
static std::string sync_replies(PgConnection& c, double& secs) {
	const auto t0 = std::chrono::steady_clock::now();
	c.sendSync();
	const std::string out = replies(c);
	secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
	return out;
}

/// How a unit ended, read up to its ReadyForQuery or for at most `timeout_s`.
struct FrameEnd {
	bool errored = false;               // an ErrorResponse arrived
	std::string sqlstate;               // of the first one
	std::vector<std::string> messages;  // the 'M' field of each
	bool ready = false;                 // a ReadyForQuery arrived
	char status = '?';                  // its transaction-status byte
};

static FrameEnd read_to_ready(PgConnection& c, int timeout_s = 5) {
	FrameEnd f;
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_s);
	while (std::chrono::steady_clock::now() < deadline) {
		char t = 0;
		std::vector<uint8_t> b;
		c.readMessage(t, b);
		if (t == PgConnection::ERROR_RESPONSE) {
			if (!f.errored) f.sqlstate = error_field(b, 'C');
			f.errored = true;
			f.messages.push_back(error_field(b, 'M'));
			continue;
		}
		if (t == PgConnection::READY_FOR_QUERY) {
			f.ready = true;
			if (!b.empty()) f.status = (char)b[0];
			break;
		}
	}
	return f;
}

// Run one simple query on the raw connection and say whether it succeeded, with the SQLSTATE when
// it did not. PgConnection::execute() throws on failure, and here a failure is an expected outcome
// that has to be inspected rather than escaped from.
static bool raw_simple(PgConnection& c, const std::string& sql, std::string& sqlstate) {
	c.sendQuery(sql);
	const FrameEnd e = read_to_ready(c);
	sqlstate = e.sqlstate;
	return e.ready && !e.errored;
}

// =============================================================================================
// libpq client helpers
// =============================================================================================

/// What one command produced.
struct Outcome {
	bool timed_out = false;
	ExecStatusType status = PGRES_FATAL_ERROR;  // of the first error result, else of the last result
	std::string sqlstate;
	std::string message;
	std::string value;                          // first cell of the last tuples result
};

static std::string sqlstate_of(const PGresult* res) {
	const char* s = res ? PQresultErrorField(res, PG_DIAG_SQLSTATE) : nullptr;
	return s ? s : "";
}

/// Every result of the command in flight, in order.
struct Results {
	bool finished = false;   // PQgetResult() returned NULL: the end of the results arrived
	bool timed_out = false;
	std::string failure;     // why the results stopped early: a connection error, or COPY mode
	std::vector<ExecStatusType> statuses;
	std::vector<std::string> sqlstates, messages, values;
};

// Collect every result of the command in flight, never blocking past the deadline. PQgetResult()
// blocks while PQisBusy(), so the socket is polled first: a backend that never sends
// ReadyForQuery shows up as a timeout instead of a hung test.
static Results collect_results(PGconn* c, int timeout_ms) {
	Results out;
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	for (;;) {
		while (PQisBusy(c)) {
			const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
				deadline - std::chrono::steady_clock::now()).count();
			if (left <= 0) { out.timed_out = true; return out; }
			struct pollfd pfd = { PQsocket(c), POLLIN, 0 };
			if (poll(&pfd, 1, (int)left) < 0 || PQconsumeInput(c) == 0) {
				out.failure = PQerrorMessage(c);
				return out;
			}
		}
		PGresult* r = PQgetResult(c);
		if (r == nullptr) { out.finished = true; return out; }
		const ExecStatusType st = PQresultStatus(r);
		out.statuses.push_back(st);
		out.sqlstates.push_back(sqlstate_of(r));
		out.messages.push_back(PQresultErrorMessage(r));
		out.values.push_back(st == PGRES_TUPLES_OK && PQntuples(r) > 0 && !PQgetisnull(r, 0, 0) ? PQgetvalue(r, 0, 0) : "");
		PQclear(r);
		if (st == PGRES_COPY_IN || st == PGRES_COPY_OUT) {
			// Must never happen here: the client is not supposed to enter COPY mode.
			out.failure = "client was put in COPY mode";
			return out;
		}
	}
}

// One Outcome for the whole command: the first error, else the last result.
static Outcome summarize(const Results& r) {
	Outcome o;
	o.status = PGRES_EMPTY_QUERY;
	o.timed_out = r.timed_out;
	bool have_error = false;
	for (size_t i = 0; i < r.statuses.size(); i++) {
		if (r.statuses[i] == PGRES_FATAL_ERROR && !have_error) {
			have_error = true;
			o.status = r.statuses[i];
			o.sqlstate = r.sqlstates[i];
			o.message = r.messages[i];
		} else if (!have_error) {
			o.status = r.statuses[i];
			if (r.statuses[i] == PGRES_TUPLES_OK) o.value = r.values[i];
		}
	}
	if (!r.failure.empty()) {
		const bool copy = !r.statuses.empty() && (r.statuses.back() == PGRES_COPY_IN || r.statuses.back() == PGRES_COPY_OUT);
		o.status = copy ? r.statuses.back() : PGRES_FATAL_ERROR;
		o.message = r.failure;
	}
	return o;
}

// Sends `q` with PQsendQuery and waits for all its results, at most `timeout_ms`.
static Outcome send_and_wait(PGconn* c, const std::string& q, int timeout_ms) {
	if (!PQsendQuery(c, q.c_str())) {
		Outcome o;
		o.message = PQerrorMessage(c);
		return o;
	}
	return summarize(collect_results(c, timeout_ms));
}

// Runs `q` with PQexec and reports its status and SQLSTATE. Error messages can be 40 MiB in the
// fetch-pause scenarios, so only their first bytes are ever printed.
static Outcome exec_query(PGconn* c, const std::string& q) {
	Outcome o;
	PGresult* res = PQexec(c, q.c_str());
	o.status = PQresultStatus(res);
	o.sqlstate = sqlstate_of(res);
	if (o.status == PGRES_TUPLES_OK && PQntuples(res) > 0 && !PQgetisnull(res, 0, 0)) o.value = PQgetvalue(res, 0, 0);
	if (o.status != PGRES_TUPLES_OK && o.status != PGRES_COMMAND_OK) {
		diag("  '%.60s' -> %s sqlstate='%s' msg='%.120s'", q.c_str(), PQresStatus(o.status), o.sqlstate.c_str(),
		     PQerrorMessage(c));
	}
	PQclear(res);
	return o;
}

static Outcome exec_params(PGconn* c, const char* q, int nparams, const char* const* values) {
	Outcome o;
	PGresult* res = PQexecParams(c, q, nparams, nullptr, values, nullptr, nullptr, 0);
	o.status = PQresultStatus(res);
	o.sqlstate = sqlstate_of(res);
	if (o.status == PGRES_TUPLES_OK && PQntuples(res) > 0 && !PQgetisnull(res, 0, 0)) o.value = PQgetvalue(res, 0, 0);
	if (o.status != PGRES_TUPLES_OK && o.status != PGRES_COMMAND_OK) {
		diag("  params '%.60s' -> %s sqlstate='%s' msg='%.120s'", q, PQresStatus(o.status), o.sqlstate.c_str(),
		     PQerrorMessage(c));
	}
	PQclear(res);
	return o;
}

static bool select1_ok(PGconn* c) {
	const Outcome o = exec_query(c, "SELECT 1");
	return o.status == PGRES_TUPLES_OK && o.value == "1";
}

// =============================================================================================
// Named portals: ProxySQL (native) against PostgreSQL itself
// =============================================================================================

// A frame, written once and run on both connections. It returns the replies of every unit it
// sends, separated by " | ".
using Frame = std::function<std::string(PgConnection&)>;

static std::string run_frame(const Frame& f, bool through_proxy) {
	return guarded([&] {
		PgConnection c(5000);
		if (through_proxy) {
			connect_client(c);
		} else {
			c.connect(cl.pgsql_server_host, cl.pgsql_server_port, cl.pgsql_username, cl.pgsql_server_username,
			          cl.pgsql_server_password);
		}
		return f(c);
	});
}

// Two assertions per case: the replies are the ones expected, and they are PostgreSQL's own.
static void check(const char* label, const std::string& expected, const Frame& f) {
	const std::string proxy = run_frame(f, true);
	const std::string direct = run_frame(f, false);
	ok(proxy == expected, "%s: replies [%s] expected [%s]", label, proxy.c_str(), expected.c_str());
	ok(proxy == direct, "%s: same as PostgreSQL [proxy: %s] [PostgreSQL: %s]", label, proxy.c_str(), direct.c_str());
}

static const std::string FIVE = "SELECT g FROM generate_series(1, 5) AS g";

// Pooled libpq connections would not take named portals.
static void named_portals_setup() { phase(true); }

static constexpr Scenario NAMED_PORTAL_SCENARIOS[] = {
	// N1: Bind and Execute of a named portal in one unit.
	{ "N1 named Bind + Execute", 2, [] {
		check("N1 named Bind + Execute", "1 2 D=7 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n1_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N2: a Describe of the portal right before its Execute.
	{ "N2 named Describe folded into Execute", 2, [] {
		check("N2 named Describe folded into Execute", "1 2 T D=7 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n2_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.describePortal("p1", false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N3: the cursor pattern -- a portal opened in one unit and fetched page by page in later ones.
	// N3b: while it is open the connection stays with the session.
	{ "N3 fetch a named portal page by page", 3, [] {
		long long used_while_open = -1;
		check("N3 fetch a named portal page by page",
			"C Z(T) | 1 2 T D=1 D=2 s Z(T) | D=3 D=4 s Z(T) | D=5 C Z(T) | 3 Z(T) | C Z(I)", [&](PgConnection& c) {
			std::string out = simple(c, "BEGIN");
			c.prepareStatement("s", FIVE + " /* n3_" + g_tag + " */", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.describePortal("p1", false);
			c.executePortal("p1", 2, false);
			c.sendSync();
			out += " | " + replies(c);
			if (used_while_open == -1) {   // the proxy run comes first
				usleep(300000);
				used_while_open = pg_pool_sum(g_admin, HG, "ConnUsed");
			}
			for (int i = 0; i < 2; i++) {
				c.executePortal("p1", 2, false);
				c.sendSync();
				out += " | " + replies(c);
			}
			c.closePortal("p1", false);
			c.sendSync();
			out += " | " + replies(c);
			return out + " | " + simple(c, "COMMIT");
		});
		ok(used_while_open == 1, "N3b an open portal keeps the backend connection with the session [ConnUsed=%lld]", used_while_open);
	} },
	// N4: two portals in one unit, their Executes interleaved.
	{ "N4 two named portals, interleaved", 2, [] {
		check("N4 two named portals, interleaved", "1 2 2 D=1 s D=1 s D=2 D=3 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT g FROM generate_series(1, 3) AS g /* n4_" + g_tag + " */", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.bindStatement("s", "p2", {}, {}, false);
			c.executePortal("p1", 1, false);
			c.executePortal("p2", 1, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N5: Close then Execute of the same portal in one unit.
	{ "N5 Execute after Close in the same unit", 2, [] {
		check("N5 Execute after Close in the same unit", "1 2 D=7 C 3 E(34000) Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n5_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.closePortal("p1", false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N6: Binding a name that is already open fails, and the transaction is then aborted.
	{ "N6 re-Bind of an open portal", 2, [] {
		check("N6 re-Bind of an open portal", "C Z(T) | 1 2 D=1 s Z(T) | E(42P03) Z(E) | E(25P02) Z(E) | C Z(I)", [](PgConnection& c) {
			std::string out = simple(c, "BEGIN");
			c.prepareStatement("s", FIVE + " /* n6_" + g_tag + " */", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 1, false);
			c.sendSync();
			out += " | " + replies(c);
			c.bindStatement("s", "p1", {}, {}, false);
			c.sendSync();
			out += " | " + replies(c);
			c.executePortal("p1", 1, false);
			c.sendSync();
			out += " | " + replies(c);
			return out + " | " + simple(c, "ROLLBACK");
		});
	} },
	// N7: a Bind that fails leaves no portal behind.
	{ "N7 failed named Bind registers nothing", 2, [] {
		check("N7 failed named Bind registers nothing", "1 E(08P01) Z(I) | E(34000) Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT $1::int AS n7_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);   // one parameter expected, none given
			c.sendSync();
			std::string out = replies(c);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return out + " | " + replies(c);
		});
	} },
	// N8: a portal does not outlive its transaction.
	{ "N8 portal gone after COMMIT", 2, [] {
		check("N8 portal gone after COMMIT", "C Z(T) | 1 2 Z(T) | C Z(I) | E(34000) Z(I)", [](PgConnection& c) {
			std::string out = simple(c, "BEGIN");
			c.prepareStatement("s", "SELECT 7 AS n8_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.sendSync();
			out += " | " + replies(c);
			out += " | " + simple(c, "COMMIT");
			c.executePortal("p1", 0, false);
			c.sendSync();
			return out + " | " + replies(c);
		});
	} },
	// N9: closing a portal that was never bound.
	{ "N9 Close of an unknown portal", 2, [] {
		check("N9 Close of an unknown portal", "3 Z(I)", [](PgConnection& c) {
			c.closePortal("px", false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N10: an error earlier in the unit skips the named Bind after it, so no portal exists later.
	// random() keeps the division from being folded at Bind: the error must come from Execute.
	{ "N10 error before a named Bind", 2, [] {
		check("N10 error before a named Bind", "1 2 E(22012) Z(I) | E(34000) Z(I)", [](PgConnection& c) {
			c.prepareStatement("s1", "SELECT 1 / (random() * $1::int)::int AS n10_" + g_tag, false);
			c.bindStatement("s1", "", { text("0") }, {}, false);
			c.executePortal("", 0, false);
			c.prepareStatement("s2", "SELECT 7 AS n10b_" + g_tag, false);
			c.bindStatement("s2", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			std::string out = replies(c);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return out + " | " + replies(c);
		});
	} },
	// N11: a statement the global cache knows, on a connection that does not hold it: ProxySQL
	// prepares it there before the named Bind.
	{ "N11 known statement, connection without it", 2, [] {
		const std::string known = "SELECT 7 AS n11_" + g_tag;
		run_frame([&](PgConnection& c) { c.prepareStatement("warm", known, false); c.sendSync(); return replies(c); }, true);
		drain_pool();
		check("N11 known statement, connection without it", "1 2 D=7 C Z(I)", [&](PgConnection& c) {
			c.prepareStatement("s", known, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N12: a SET run through a named portal takes effect for what follows.
	{ "N12 SET through a named portal", 2, [] {
		check("N12 SET through a named portal", "1 2 C Z(I) | T D=3 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SET extra_float_digits TO 3", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			std::string out = replies(c);
			return out + " | " + simple(c, "SELECT current_setting('extra_float_digits')");
		});
	} },
	// N13: a SET Parsed in an earlier unit, then bound and run through a named portal. The SET
	// stops the batch at the Execute; the Bind before it must already count as open.
	{ "N13 SET Parsed earlier, run through a named portal", 2, [] {
		check("N13 SET Parsed earlier, run through a named portal", "1 Z(I) | 2 C Z(I) | T D=3 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SET extra_float_digits TO 3", false);
			c.sendSync();
			std::string out = replies(c);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			out += " | " + replies(c);
			return out + " | " + simple(c, "SELECT current_setting('extra_float_digits')");
		});
	} },
	// N14: closing the statement a portal was bound from leaves the portal open.
	{ "N14 portal outlives its statement's Close", 2, [] {
		check("N14 portal outlives its statement's Close", "1 2 3 D=7 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n14_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.closeStatement("s", false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N15: a Describe of a named portal that no Execute of it follows.
	{ "N15 Describe of a named portal on its own", 2, [] {
		check("N15 Describe of a named portal on its own", "1 2 T 3 Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n15_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.describePortal("p1", false);
			c.closePortal("p1", false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N16: a query rule refuses a statement after a named Bind in the same unit. The replies before
	// it and the error reach the client; the connection holding the unfinished unit is dropped, and
	// the portal with it. ProxySQL only: PostgreSQL has no rules.
	{ "N16 a rule refuses a statement after a named Bind", 1, [] {
		ScopedRule rule(7801, "refused_" + g_tag, "error_msg", "'refused by rule'");
		const std::string got = run_frame([](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n16_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.prepareStatement("r", "SELECT 8 AS refused_" + g_tag, false);
			c.sendSync();
			std::string out = replies(c);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return out + " | " + replies(c);
		}, true);
		ok(got == "1 2 E(42501) Z(I) | E(34000) Z(I)",
		   "N16 a rule refuses a statement after a named Bind: error, then the portal is gone [%s]", got.c_str());
	} },
	// N17: inside a transaction, a later unit runs a portal, closes it and runs it again. PostgreSQL
	// answers 34000 and the transaction is failed until ROLLBACK.
	{ "N17 Close then Execute of an earlier portal, in a transaction", 2, [] {
		check("N17 Close then Execute of an earlier portal, in a transaction",
			"C Z(T) | 1 2 D=1 s Z(T) | D=2 s 3 E(34000) Z(E) | C Z(I)", [](PgConnection& c) {
			std::string out = simple(c, "BEGIN");
			c.prepareStatement("s", FIVE + " /* n17_" + g_tag + " */", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 1, false);
			c.sendSync();
			out += " | " + replies(c);
			c.executePortal("p1", 1, false);
			c.closePortal("p1", false);
			c.executePortal("p1", 1, false);
			c.sendSync();
			out += " | " + replies(c);
			return out + " | " + simple(c, "ROLLBACK");
		});
	} },
	// N18: a named Bind with a text parameter and a binary result column: the Bind goes out as the
	// client sent it, only the statement name changes. The row is int4 42 in binary.
	{ "N18 named Bind with a parameter and a binary result", 2, [] {
		check("N18 named Bind with a parameter and a binary result", "1 2 D=" + std::string("\0\0\0*", 4) + " C Z(I)",
			[](PgConnection& c) {
			c.prepareStatement("s", "SELECT $1::int + 1 AS n18_" + g_tag, false);
			c.bindStatement("s", "p1", { text("41") }, { 1 }, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N19: the backend fails the Execute of a portal opened in the same unit, inside a transaction.
	// The portal exists until ROLLBACK ends the transaction, then it is gone.
	{ "N19 backend error after a named Bind, in a transaction", 2, [] {
		check("N19 backend error after a named Bind, in a transaction",
			"C Z(T) | 1 2 E(22012) Z(E) | C Z(I) | E(34000) Z(I)", [](PgConnection& c) {
			std::string out = simple(c, "BEGIN");
			c.prepareStatement("s", "SELECT 1 / (random() * 0)::int AS n19_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			out += " | " + replies(c);
			out += " | " + simple(c, "ROLLBACK");
			c.executePortal("p1", 0, false);
			c.sendSync();
			return out + " | " + replies(c);
		});
	} },
	// N20: ROLLBACK TO SAVEPOINT destroys a portal opened after the savepoint; PostgreSQL then
	// refuses it and the transaction is failed.
	{ "N20 savepoint rollback destroys a later portal", 2, [] {
		check("N20 savepoint rollback destroys a later portal",
			"C Z(T) | C Z(T) | 1 2 D=1 s Z(T) | C Z(T) | E(34000) Z(E) | C Z(I)", [](PgConnection& c) {
			std::string out = simple(c, "BEGIN");
			out += " | " + simple(c, "SAVEPOINT sp1");
			c.prepareStatement("s", FIVE + " /* n20_" + g_tag + " */", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 1, false);
			c.sendSync();
			out += " | " + replies(c);
			out += " | " + simple(c, "ROLLBACK TO SAVEPOINT sp1");
			c.executePortal("p1", 1, false);
			c.sendSync();
			out += " | " + replies(c);
			return out + " | " + simple(c, "ROLLBACK");
		});
	} },
	// N21: Close and Bind the same name again in one unit.
	{ "N21 Close and re-Bind a name in one unit", 2, [] {
		check("N21 Close and re-Bind a name in one unit", "1 2 D=7 C 3 2 D=7 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n21_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.closePortal("p1", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N22: three units sent back to back without reading in between, the later ones using the
	// portal the first opens.
	{ "N22 pipelined units sharing a portal", 2, [] {
		check("N22 pipelined units sharing a portal", "C Z(T) | 1 2 D=1 s Z(T) | D=2 s Z(T) | 3 Z(T) | C Z(I)",
			[](PgConnection& c) {
			std::string out = simple(c, "BEGIN");
			c.prepareStatement("s", FIVE + " /* n22_" + g_tag + " */", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 1, false);
			c.sendSync();
			c.executePortal("p1", 1, false);
			c.sendSync();
			c.closePortal("p1", false);
			c.sendSync();
			for (int i = 0; i < 3; i++) out += " | " + replies(c);
			return out + " | " + simple(c, "COMMIT");
		});
	} },
	// N23: an empty statement run through a named portal answers EmptyQueryResponse.
	{ "N23 empty statement through a named portal", 2, [] {
		check("N23 empty statement through a named portal", "1 2 I Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N24: a hundred portals opened and run in one unit.
	{ "N24 a hundred named portals in one unit", 2, [] {
		std::string expected = "1";
		for (int i = 0; i < 100; i++) expected += " 2";
		for (int i = 0; i < 100; i++) expected += " D=7 C";
		expected += " Z(I)";
		check("N24 a hundred named portals in one unit", expected, [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n24_" + g_tag, false);
			for (int i = 0; i < 100; i++) c.bindStatement("s", "p" + std::to_string(i), {}, {}, false);
			for (int i = 0; i < 100; i++) c.executePortal("p" + std::to_string(i), 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N25: a Describe of one portal followed by an Execute of another is not folded into it.
	{ "N25 Describe of one portal, Execute of another", 2, [] {
		check("N25 Describe of one portal, Execute of another", "1 2 2 T D=7 C D=7 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n25_" + g_tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.bindStatement("s", "p2", {}, {}, false);
			c.describePortal("p1", false);
			c.executePortal("p2", 0, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N26: the unnamed portal, then a named one, in one unit.
	{ "N26 unnamed then named portal in one unit", 2, [] {
		check("N26 unnamed then named portal in one unit", "1 2 D=7 C 2 D=7 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n26_" + g_tag, false);
			c.bindStatement("s", "", {}, {}, false);
			c.executePortal("", 0, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
	// N27: a named portal run while the unnamed portal is bound and waiting for its own Execute.
	{ "N27 named Execute between the unnamed Bind and its Execute", 2, [] {
		check("N27 named Execute between the unnamed Bind and its Execute", "1 1 2 2 D=7 C D=8 C Z(I)", [](PgConnection& c) {
			c.prepareStatement("s1", "SELECT 7 AS n27_" + g_tag, false);
			c.prepareStatement("s2", "SELECT 8 AS n27b_" + g_tag, false);
			c.bindStatement("s1", "p1", {}, {}, false);
			c.bindStatement("s2", "", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.executePortal("", 0, false);
			c.sendSync();
			return replies(c);
		});
	} },
};
// Was pgsql-native_extq_named_portals-t: 54.
static constexpr int NAMED_PORTAL_CHECKS = 54;
static_assert(group_checks(NAMED_PORTAL_SCENARIOS) == NAMED_PORTAL_CHECKS, "named portal scenario counts");

// =============================================================================================
// Batching: libpq (one message at a time, the reference) against native (one write per unit)
// =============================================================================================

static long long rule_hits(int rule_id) {
	return pg_scalar_ll(g_admin, "SELECT hits FROM stats_pgsql_query_rules WHERE rule_id=" + std::to_string(rule_id));
}

// Hits reach the stats table on the worker's housekeeping pass: wait until they stop moving.
static long long settled_hits(int rule_id, long long before) {
	long long last = rule_hits(rule_id);
	int stable_since = 0;
	for (int i = 0; i < 60; i++) {
		usleep(100000);
		const long long now = rule_hits(rule_id);
		if (now != last) { last = now; stable_since = 0; continue; }
		if (last > before && ++stable_since >= 10) break;
	}
	return last;
}

static long long conn_ok() { return pg_pool_sum(g_admin, HG, "ConnOK"); }

// The processlist command of the backend session running `mark`, read while it runs.
static std::string backend_command(const std::string& mark) {
	const std::string pid = pg_scalar(g_be, "SELECT pid FROM pg_stat_activity WHERE query LIKE '%" + mark
		+ "%' AND pid <> pg_backend_pid()");
	return pid.empty() ? "no backend found" :
		pg_scalar(g_admin, "SELECT command FROM stats_pgsql_processlist WHERE backend_pid=" + pid);
}

static void batch_setup() {
	require(g_be != nullptr, "no direct connection to PostgreSQL");
}

static constexpr Scenario BATCH_SCENARIOS[] = {
	// --- A statement no backend has prepared goes out with its Bind and Execute; the next unit reuses it.
	{ "batch: new statement", 2, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			pbe(*c, "s_new", "SELECT $1::int + 1 AS new_" + g_tag + "_" + MODE_NAME[native], { text("41") });
			c->sendSync();
			std::string out = replies(*c);
			c->bindStatement("s_new", "", { text("1") }, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			return out + " | " + replies(*c);
		});
		ok(r[1] == "1 2 D=42 C Z(I) | 2 D=2 C Z(I)", "new statement: Parse, Bind and Execute in one unit, reused by the next [%s]", r[1].c_str());
		ok(r[0] == r[1], "new statement: same replies as libpq [libpq: %s]", r[0].c_str());
	} },
	// --- The same new text Parsed twice in a unit under two names: one Parse reaches the backend.
	{ "batch: same text Parsed twice", 2, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			const std::string sql = "SELECT $1::int AS dup_" + g_tag + "_" + MODE_NAME[native];
			pbe(*c, "s_d1", sql, { text("5") });
			pbe(*c, "s_d2", sql, { text("6") });
			c->sendSync();
			std::string out = replies(*c);
			c->bindStatement("s_d2", "", { text("7") }, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			return out + " | " + replies(*c);
		});
		ok(r[1] == "1 2 D=5 C 1 2 D=6 C Z(I) | 2 D=7 C Z(I)", "same text Parsed twice: both names usable [%s]", r[1].c_str());
		ok(r[0] == r[1], "same text Parsed twice: same replies as libpq [libpq: %s]", r[0].c_str());
	} },
	// --- ProxySQL's own reply waits for the replies before it: P2 is known, so its ParseComplete is
	// answered locally, yet it must come after E1's rows.
	{ "batch: ordering", 2, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			const std::string known = "SELECT 'b' || $1 AS known_" + g_tag;
			c->prepareStatement("s_warm", known, false); c->sendSync();   // makes the text known
			replies(*c);
			pbe(*c, "s_a", "SELECT 'a' || $1 AS order_" + g_tag + "_" + MODE_NAME[native], { text("1") });
			pbe(*c, "s_b", known, { text("2") });
			c->sendSync();
			return replies(*c);
		});
		ok(r[1] == "1 2 D=a1 C 1 2 D=b2 C Z(I)", "ordering: a local ParseComplete waits for the Execute before it [%s]", r[1].c_str());
		ok(r[0] == r[1], "ordering: same replies as libpq [libpq: %s]", r[0].c_str());
	} },
	// --- An error skips what follows, ProxySQL's own replies included, and commits none of it: the
	// skipped Parse's name is still free afterwards.
	{ "batch: error skips the rest of the unit", 2, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			const std::string known = "SELECT 2 AS late_" + g_tag;
			c->prepareStatement("s_warm2", known, false); c->sendSync();
			replies(*c);
			pbe(*c, "s_err", "SELECT 1 / $1::int AS div_" + g_tag + "_" + MODE_NAME[native], { text("0") });
			pbe(*c, "s_late", known);
			c->sendSync();
			std::string out = replies(*c);
			c->prepareStatement("s_late", "SELECT 3", false); c->sendSync();
			return out + " | " + replies(*c);
		});
		ok(r[1] == "1 2 E(22012) Z(I) | 1 Z(I)", "error: the rest of the unit is skipped and its Parse never took the name [%s]", r[1].c_str());
		ok(r[0] == r[1], "error: same replies as libpq [libpq: %s]", r[0].c_str());
	} },
	// --- A query rule's timeout bounds each statement of a unit: the slow first statement is cancelled
	// at the rule's 1 s, as one statement at a time does. With one deadline for the whole batch, the sum
	// of its statements' (3 s here), the 2.5 s statement would finish.
	{ "batch: timeout rule on a unit", 2, [] {
		double secs[2] = { 0, 0 };
		const auto r = run_differential([&](bool native) {
			ScopedRule rule(7705, "tmo_" + g_tag, "timeout", "1000");
			auto c = client();
			pbe(*c, "", "SELECT pg_sleep(2.5) AS tmo_" + g_tag + "_" + MODE_NAME[native]);
			pbe(*c, "", "SELECT 1 AS tmo_b_" + g_tag);
			pbe(*c, "", "SELECT 2 AS tmo_c_" + g_tag);
			return sync_replies(*c, secs[native]);
		});
		ok(r[1] == "1 2 E(57014) Z(I)" && secs[1] < 2.0,
			"timeout rule on a unit: its slow statement is cancelled at the rule's timeout [%s, %.1f s]", r[1].c_str(), secs[1]);
		ok(r[0] == r[1], "timeout rule on a unit: same replies as libpq [libpq: %s, %.1f s]", r[0].c_str(), secs[0]);
	} },
	// --- The same with the rule on a later statement, reached after the unit started to be batched: it
	// is cancelled at its own 1 s, not at the first statement's deadline plus 1 s.
	{ "batch: timeout rule on a later statement", 2, [] {
		double secs[2] = { 0, 0 };
		const auto r = run_differential([&](bool native) {
			ScopedRule rule(7707, "tmolate_" + g_tag, "timeout", "1000");
			auto c = client();
			pbe(*c, "", "SELECT 1 AS tmofirst_" + g_tag + "_" + MODE_NAME[native]);
			pbe(*c, "", "SELECT pg_sleep(2.5) AS tmolate_" + g_tag + "_" + MODE_NAME[native]);
			pbe(*c, "", "SELECT 2 AS tmolast_" + g_tag);
			return sync_replies(*c, secs[native]);
		});
		ok(r[1] == "1 2 D=1 C 1 2 E(57014) Z(I)" && secs[1] < 2.0,
			"timeout rule on a later statement: it is cancelled at the rule's timeout [%s, %.1f s]", r[1].c_str(), secs[1]);
		ok(r[0] == r[1], "timeout rule on a later statement: same replies as libpq [libpq: %s, %.1f s]", r[0].c_str(), secs[0]);
	} },
	// --- A statement after the timed one gets its usual limit back: the 1 s rule must not cancel the
	// 1.5 s statement that follows the fast timed one.
	{ "batch: timeout rule, then a slow statement without one", 2, [] {
		double secs[2] = { 0, 0 };
		const auto r = run_differential([&](bool native) {
			ScopedRule rule(7708, "tmoafter_" + g_tag, "timeout", "1000");
			auto c = client();
			pbe(*c, "", "SELECT 1 AS tmoafter_" + g_tag + "_" + MODE_NAME[native]);
			pbe(*c, "", "SELECT pg_sleep(1.5) AS tmorest_" + g_tag + "_" + MODE_NAME[native]);
			return sync_replies(*c, secs[native]);
		});
		ok(r[1] == "1 2 D=1 C 1 2 D= C Z(I)" && secs[1] >= 1.4,
			"timeout rule, then a slow statement without one: the slow one completes [%s, %.1f s]", r[1].c_str(), secs[1]);
		ok(r[0] == r[1], "timeout rule, then a slow statement without one: same replies as libpq [libpq: %s, %.1f s]",
			r[0].c_str(), secs[0]);
	} },
	// --- Two statements under the same 1 s rule, 0.7 s each: each gets its own 1 s, so both complete
	// although together they take longer than 1 s.
	{ "batch: two statements under a timeout rule", 2, [] {
		double secs[2] = { 0, 0 };
		const auto r = run_differential([&](bool native) {
			ScopedRule rule(7709, "tmoeach_" + g_tag, "timeout", "1000");
			auto c = client();
			pbe(*c, "", "SELECT pg_sleep(0.7) AS tmoeach_" + g_tag + "_" + MODE_NAME[native] + "_1");
			pbe(*c, "", "SELECT pg_sleep(0.7) AS tmoeach_" + g_tag + "_" + MODE_NAME[native] + "_2");
			return sync_replies(*c, secs[native]);
		});
		ok(r[1] == "1 2 D= C 1 2 D= C Z(I)" && secs[1] >= 1.3,
			"two statements under a timeout rule: each gets its own limit, both complete [%s, %.1f s]", r[1].c_str(), secs[1]);
		ok(r[0] == r[1], "two statements under a timeout rule: same replies as libpq [libpq: %s, %.1f s]", r[0].c_str(), secs[0]);
	} },
	// --- A timeout rule on the Execute of a named portal, after an unnamed statement. libpq refuses
	// named portals, so the expected replies are written out: what PostgreSQL sends for a cancel.
	{ "batch: timeout rule on a named portal's Execute", 1, [] {
		phase(true);
		double secs = 0;
		std::string r;
		{
			ScopedRule rule(7710, "tmoportal_" + g_tag, "timeout", "1000");
			r = guarded([&] {
				auto c = client();
				pbe(*c, "", "SELECT 1 AS tmoportfirst_" + g_tag);
				c->prepareStatement("s_tmop", "SELECT pg_sleep(2.5) AS tmoportal_" + g_tag, false);
				c->bindStatement("s_tmop", "p_tmo", {}, {}, false);
				c->executePortal("p_tmo", 0, false);
				return sync_replies(*c, secs);
			});
		}
		ok(r == "1 2 D=1 C 1 2 E(57014) Z(I)" && secs < 2.0,
			"timeout rule on a named portal's Execute: it is cancelled at the rule's timeout [%s, %.1f s]", r.c_str(), secs);
	} },
	// --- A timed statement in a unit longer than one batch holds (600 INSERTs, then the slow
	// statement): it is in a later batch and is still cancelled at 1 s. The unit is one transaction, so
	// none of the INSERTs stays.
	{ "batch: timeout rule in a unit over several batches", 2, [] {
		double secs[2] = { 0, 0 };
		long long rows[2] = { -1, -1 };
		const auto r = run_differential([&](bool native) {
			ScopedTable t("extq_tchunk_" + g_tag + "_" + MODE_NAME[native]);
			std::string out;
			{
				ScopedRule rule(7711, "tmochunk_" + g_tag, "timeout", "1000");
				out = guarded([&] {
					auto c = client();
					c->prepareStatement("s_tchunk", "INSERT INTO " + t.name + " VALUES ($1::int)", false);
					for (int i = 0; i < 600; i++) {
						c->bindStatement("s_tchunk", "", { text(std::to_string(i)) }, {}, false);
						c->executePortal("", 0, false);
					}
					pbe(*c, "", "SELECT pg_sleep(2.5) AS tmochunk_" + g_tag + "_" + MODE_NAME[native]);
					const std::string all = sync_replies(*c, secs[native]);
					size_t completes = 0;
					for (size_t p = all.find(" C"); p != std::string::npos; p = all.find(" C", p + 1)) completes++;
					const size_t err = all.find("E(");
					return std::to_string(completes) + " " + (err == std::string::npos ? "no error" : all.substr(err));
				});
			}
			rows[native] = t.rows();
			return out;
		});
		ok(r[1] == "600 E(57014) Z(I)" && rows[1] == 0,
			"timeout rule in a unit over several batches: cancelled, none of the unit kept [%s, %.1f s, rows %lld]",
			r[1].c_str(), secs[1], rows[1]);
		ok(r[0] == r[1] && rows[0] == 0, "timeout rule in a unit over several batches: same as libpq [libpq: %s, %.1f s, rows %lld]",
			r[0].c_str(), secs[0], rows[0]);
	} },
	// --- A timed statement inside an explicit transaction, BEGIN and INSERT in the same unit: the
	// cancel fails the transaction, and COMMIT rolls the INSERT back.
	{ "batch: timeout rule inside a transaction", 2, [] {
		double secs[2] = { 0, 0 };
		long long rows[2] = { -1, -1 };
		const auto r = run_differential([&](bool native) {
			ScopedTable t("extq_ttxn_" + g_tag + "_" + MODE_NAME[native]);
			std::string out;
			{
				ScopedRule rule(7712, "tmotxn_" + g_tag, "timeout", "1000");
				out = guarded([&] {
					auto c = client();
					pbe(*c, "", "BEGIN");
					pbe(*c, "", "INSERT INTO " + t.name + " VALUES (1)");
					pbe(*c, "", "SELECT pg_sleep(2.5) AS tmotxn_" + g_tag + "_" + MODE_NAME[native]);
					std::string all = sync_replies(*c, secs[native]);
					c->sendQuery("COMMIT");
					return all + " | " + replies(*c);
				});
			}
			rows[native] = t.rows();
			return out;
		});
		ok(r[1] == "1 2 C 1 2 C 1 2 E(57014) Z(E) | C Z(I)" && secs[1] < 2.0 && rows[1] == 0,
			"timeout rule inside a transaction: cancelled, the transaction fails, COMMIT keeps nothing [%s, %.1f s, rows %lld]",
			r[1].c_str(), secs[1], rows[1]);
		ok(r[0] == r[1] && rows[0] == 0, "timeout rule inside a transaction: same as libpq [libpq: %s, %.1f s, rows %lld]",
			r[0].c_str(), secs[0], rows[0]);
	} },
	// --- A query rule, with or without a timeout, leaves the unit batched: the processlist says
	// "Execute batch" while its slow first statement runs. The client gets the same replies every time.
	{ "batch: a query rule leaves the unit batched", 3, [] {
		phase(true);
		const char* label[3] = { "no rule", "rule without a timeout", "rule with a timeout" };
		for (int k = 0; k < 3; k++) {
			const std::string mark = "batchmode_" + g_tag + "_" + std::to_string(k);
			std::optional<ScopedRule> rule;
			if (k == 1) rule.emplace(7706, mark, "retries", "3");
			if (k == 2) rule.emplace(7706, mark, "timeout", "10000");
			std::string command;
			const std::string out = guarded([&] {
				auto c = client();
				pbe(*c, "", "SELECT pg_sleep(1.5) AS " + mark);
				pbe(*c, "", "SELECT 1 AS " + mark + "_b");
				c->sendSync();
				usleep(600000);
				command = backend_command(mark);
				return replies(*c);
			});
			rule.reset();
			ok(command == "Execute batch" && out == "1 2 D= C 1 2 D=1 C Z(I)",
				"%s: the unit runs as one batch [%s, %s]", label[k], command.c_str(), out.c_str());
		}
	} },
	// --- A statement naming set_config() is kept out of the batch only while set_config()
	// tracking is on (pgsql-set_parser_algorithm=3): with it off nothing records the call.
	{ "batch: set_config() and set_parser_algorithm", 2, [] {
		phase(true);
		ScopedVars vars({ "pgsql-set_parser_algorithm", "pgsql-query_processor_parser" });
		vars.set({ { "pgsql-query_processor_parser", "0" } });
		const char* algo[2] = { "2", "3" };
		for (int k = 0; k < 2; k++) {
			vars.set({ { "pgsql-set_parser_algorithm", algo[k] } });
			const std::string mark = "scbatch_" + g_tag + "_" + algo[k];
			std::string command;
			guarded([&] {
				auto c = client();
				pbe(*c, "", "SELECT pg_sleep(1.5) AS " + mark + ", set_config('extq_batch.flag', 'x', false)");
				pbe(*c, "", "SELECT 1 AS " + mark + "_b");
				c->sendSync();
				usleep(600000);
				command = backend_command(mark);
				return replies(*c);
			});
			if (k == 0) {
				ok(command == "Execute batch", "set_config tracking off: a set_config() statement is batched [%s]", command.c_str());
			} else {
				ok(command == "Execute",
					"set_config tracking on: a set_config() statement runs on its own [%s]", command.c_str());
			}
		}
	} },
	// --- A multiplex=0 rule pins the connection to the session after a batched unit.
	{ "batch: multiplex=0 rule", 2, [] {
		const auto r = run_differential([](bool native) {
			ScopedRule rule(7701, "mux_" + g_tag, "multiplex", "0");
			long long used = -2;
			const std::string out = guarded([&] {
				auto c = client();
				pbe(*c, "s_mux", "SELECT 1 AS mux_" + g_tag + "_" + MODE_NAME[native]);
				c->sendSync();
				const std::string all = replies(*c);
				usleep(300000);
				used = pg_pool_sum(g_admin, HG, "ConnUsed");   // the client is still connected
				return all;
			});
			return out + " used=" + std::to_string(used);
		});
		ok(r[1] == "1 2 D=1 C Z(I) used=1", "multiplex=0 rule: the connection stays with the session [%s]", r[1].c_str());
		ok(r[0] == r[1], "multiplex=0 rule: as with libpq [libpq: %s]", r[0].c_str());
	} },
	// --- Rule hits count each message once, and an OK rule answers its Execute in place.
	{ "batch: rule hits and an OK rule", 3, [] {
		long long hits[2] = { 0, 0 }, ok_hits[2] = { 0, 0 };
		const auto r = run_differential([&](bool native) {
			std::string out;
			{
				ScopedRule rule(7702, "hits_" + g_tag);
				const long long before = rule_hits(7702);
				out = guarded([&] {
					auto c = client();
					pbe(*c, "s_h1", "SELECT 1 AS hits_" + g_tag);
					pbe(*c, "s_h2", "SELECT 2 AS hits_" + g_tag + "_2");
					c->sendSync();
					return replies(*c);
				});
				hits[native] = settled_hits(7702, before) - before;
			}
			{
				ScopedRule rule(7703, "okrule_" + g_tag, "OK_msg", "'okay'");
				const long long ok_before = rule_hits(7703);
				out += " | " + guarded([&] {
					auto c = client();
					pbe(*c, "s_p", "SELECT 5 AS plain_" + g_tag + "_" + MODE_NAME[native]);
					pbe(*c, "s_ok", "SELECT 6 AS okrule_" + g_tag);
					c->sendSync();
					return replies(*c);
				});
				ok_hits[native] = settled_hits(7703, ok_before) - ok_before;
			}
			return out;
		});
		ok(hits[1] > 0 && hits[1] == hits[0], "rule hits: each message counted once, as with libpq [native %lld, libpq %lld]", hits[1], hits[0]);
		ok(ok_hits[1] > 0 && ok_hits[1] == ok_hits[0], "OK rule hits: as with libpq [native %lld, libpq %lld]", ok_hits[1], ok_hits[0]);
		ok(r[1].find(" | 1 2 D=5 C 1 2 C") != std::string::npos, "OK rule: its Execute is answered in place, after the rows before it [%s]", r[1].c_str());
	} },
	// --- A SET in the unit: the statement before it runs under the old value, the next unit under the new.
	{ "batch: SET in a unit", 2, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			pbe(*c, "s_before", "SELECT current_setting('extra_float_digits') AS before_" + g_tag + "_" + MODE_NAME[native]);
			pbe(*c, "s_set", "SET extra_float_digits TO 3");
			c->sendSync();
			std::string out = replies(*c);
			pbe(*c, "s_after", "SELECT current_setting('extra_float_digits') AS after_" + g_tag + "_" + MODE_NAME[native]);
			c->sendSync();
			return out + " | " + replies(*c);
		});
		ok(r[1].rfind("1 2 D=1 C", 0) == 0 && r[1].find(" | 1 2 D=3 C Z(I)") != std::string::npos,
			"SET in a unit: the statement before it sees the old value, the next unit the new [%s]", r[1].c_str());
		ok(r[0] == r[1], "SET in a unit: same replies as libpq [libpq: %s]", r[0].c_str());
	} },
	// --- An error rule after buffered work: the earlier rows, then the error, then ReadyForQuery.
	{ "batch: error rule after buffered work", 2, [] {
		phase(true);
		std::string r;
		long long opened = -1;
		{
			ScopedRule rule(7704, "errrule_" + g_tag, "error_msg", "'refused by rule'");
			const long long ok_before = conn_ok();
			r = guarded([] {
				auto c = client();
				pbe(*c, "s_fine", "SELECT 7 AS fine_" + g_tag);
				pbe(*c, "s_refused", "SELECT 8 AS errrule_" + g_tag);
				c->sendSync();
				std::string out = replies(*c);
				c->sendQuery("SELECT 9");
				return out + " | " + replies(*c);
			});
			opened = conn_ok() - ok_before;
		}
		ok(r == "1 2 D=7 C E(42501) Z(I) | T D=9 C Z(I)", "error rule after buffered work: rows, error, ReadyForQuery, session usable [%s]", r.c_str());
		ok(opened == 1, "error rule after buffered work: the backend fails the work and the connection is kept [opened %lld]", opened);
	} },
	// --- ProxySQL's own error after a BEGIN in the same unit: the BEGIN has not run when the error is
	// found, yet the transaction must fail as on PostgreSQL, so INSERT 2 is refused and COMMIT rolls
	// back. Again with a SET that cuts the unit short first, after which the connection's last status
	// still says idle.
	{ "batch: own error after a BEGIN in the unit", 4, [] {
		for (int cut = 0; cut < 2; cut++) {
			phase(true);
			ScopedTable t("extq_begin_" + g_tag + "_" + std::to_string(cut));
			const std::string r = guarded([&] {
				auto c = client();
				pbe(*c, "", "BEGIN");
				pbe(*c, "", "INSERT INTO " + t.name + " VALUES (1)");
				if (cut) pbe(*c, "", "SET application_name TO 'extq_begin_" + g_tag + "'");
				c->bindStatement("s_missing", "", {}, {}, false);
				c->executePortal("", 0, false);
				c->sendSync();
				std::string out = replies(*c);
				c->sendQuery("INSERT INTO " + t.name + " VALUES (2)");
				out += " | " + replies(*c);
				c->sendQuery("COMMIT");
				return out + " | " + replies(*c);
			});
			const std::string want = std::string(cut ? "1 2 C 1 2 C 1 2 C" : "1 2 C 1 2 C") + " E(26000) Z(E) | E(25P02) Z(E) | C Z(I)";
			ok(r == want, "own error after a BEGIN in the unit%s: failed transaction, COMMIT rolls back [%s]",
				cut ? ", cut short by SET" : "", r.c_str());
			ok(t.rows() == 0, "own error after a BEGIN in the unit%s: nothing committed", cut ? ", cut short by SET" : "");
		}
	} },
	// --- No transaction, a SET cuts the unit short, then ProxySQL's own error: the INSERT before it is
	// rolled back as on PostgreSQL, and the connection that held it is kept for the next statement.
	{ "batch: own error after a SET cut, no transaction", 1, [] {
		phase(true);
		ScopedTable t("extq_cutnotx_" + g_tag);
		const long long ok_before = conn_ok();
		const std::string r = guarded([&] {
			auto c = client();
			pbe(*c, "", "INSERT INTO " + t.name + " VALUES (1)");
			pbe(*c, "", "SET application_name TO 'extq_cutnotx_" + g_tag + "'");
			c->bindStatement("s_missing", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			std::string out = replies(*c);
			c->sendQuery("SELECT 9");
			return out + " | " + replies(*c);
		});
		const long long opened = conn_ok() - ok_before;
		const long long rows = t.rows();
		ok(r == "1 2 C 1 2 C E(26000) Z(I) | T D=9 C Z(I)" && rows == 0 && opened == 1,
			"own error after a SET cut, no transaction: the INSERT is rolled back and the connection kept [%s, rows %lld, opened %lld]",
			r.c_str(), rows, opened);
	} },
	// --- BEGIN, INSERT, SAVEPOINT, INSERT and then ProxySQL's own error, all in one unit, the way pgjdbc
	// sends autosave: ROLLBACK TO SAVEPOINT must keep the INSERT made before the savepoint.
	{ "batch: own error after a SAVEPOINT in the unit", 1, [] {
		phase(true);
		ScopedTable t("extq_sp_" + g_tag);
		const std::string r = guarded([&] {
			auto c = client();
			pbe(*c, "", "BEGIN");
			pbe(*c, "", "INSERT INTO " + t.name + " VALUES (1)");
			pbe(*c, "", "SAVEPOINT sp");
			pbe(*c, "", "INSERT INTO " + t.name + " VALUES (2)");
			c->bindStatement("s_missing", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			std::string out = replies(*c);
			c->sendQuery("ROLLBACK TO SAVEPOINT sp");
			out += " | " + replies(*c);
			c->sendQuery("INSERT INTO " + t.name + " VALUES (3)");
			out += " | " + replies(*c);
			c->sendQuery("COMMIT");
			return out + " | " + replies(*c);
		});
		const std::string kept = pg_scalar(g_be, "SELECT string_agg(a::text, ',' ORDER BY a) FROM " + t.name);
		ok(r == "1 2 C 1 2 C 1 2 C 1 2 C E(26000) Z(E) | C Z(T) | C Z(T) | C Z(I)" && kept == "1,3",
			"own error after a SAVEPOINT in the unit: ROLLBACK TO SAVEPOINT keeps the work before it [%s, rows %s]",
			r.c_str(), kept.c_str());
	} },
	// --- A SET ProxySQL cannot parse pins the session to its hostgroup, and from then on ProxySQL does not
	// track BEGIN and COMMIT itself. Its own error inside the transaction must still fail it.
	{ "batch: own error on a hostgroup-locked session", 1, [] {
		phase(true);
		const std::string lock_on = pg_runtime_global_var(g_admin, "pgsql-set_query_lock_on_hostgroup");
		ScopedTable t("extq_lock_" + g_tag);
		const std::string r = guarded([&] {
			auto c = client();
			c->sendQuery("SET extq_batch.flag = 'x'");
			std::string out = replies(*c);
			c->sendQuery("BEGIN");
			out += " | " + replies(*c);
			c->sendQuery("INSERT INTO " + t.name + " VALUES (1)");
			out += " | " + replies(*c);
			c->bindStatement("s_missing", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			out += " | " + replies(*c);
			c->sendQuery("INSERT INTO " + t.name + " VALUES (2)");
			out += " | " + replies(*c);
			c->sendQuery("COMMIT");
			return out + " | " + replies(*c);
		});
		const long long rows = t.rows();
		ok(lock_on == "1" && r == "C Z(I) | C Z(T) | C Z(T) | E(26000) Z(E) | E(25P02) Z(E) | C Z(I)" && rows == 0,
			"own error in a transaction on a hostgroup-locked session: the transaction fails, nothing committed [lock=%s, %s, rows %lld]",
			lock_on.c_str(), r.c_str(), rows);
	} },
	// --- ProxySQL's own error after buffered work inside a transaction block: the work is rolled
	// back with the connection, and the client is in a failed transaction until it rolls back.
	{ "batch: local error in a transaction", 3, [] {
		phase(true);
		ScopedTable t("extq_batch_" + g_tag);
		const std::string r = guarded([&] {
			auto c = client();
			c->sendQuery("BEGIN");
			std::string out = replies(*c);
			pbe(*c, "s_ins", "INSERT INTO " + t.name + " VALUES (1)");
			c->bindStatement("s_missing", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			out += " | " + replies(*c);
			c->sendQuery("SELECT 1");
			out += " | " + replies(*c);
			c->sendQuery("ROLLBACK");
			out += " | " + replies(*c);
			return out;
		});
		ok(r.find(" | 1 2 C E(26000) Z(E) | ") != std::string::npos,
			"local error in a transaction: the error, then ReadyForQuery 'E' [%s]", r.c_str());
		ok(r.find(" | E(25P02) Z(E) | ") != std::string::npos && ends_with(r, " C Z(I)"),
			"local error in a transaction: the next statement is refused until ROLLBACK, which ends it [%s]", r.c_str());
		ok(t.rows() == 0, "local error in a transaction: the buffered INSERT was rolled back");
	} },
	// --- A unit ProxySQL answers entirely by itself takes no connection.
	{ "batch: cached Parse only", 2, [] {
		const auto r = run_differential([](bool) {
			const std::string known = "SELECT 1 AS cached_" + g_tag;
			std::string out = guarded([&] { auto c = client(); c->prepareStatement("s_c", known, false); c->sendSync(); return replies(*c); });
			drain_pool();
			const long long before = conn_ok();
			out += " | " + guarded([&] { auto c = client(); c->prepareStatement("s_c2", known, false); c->sendSync(); return replies(*c); });
			return out + " opened=" + std::to_string(conn_ok() - before) + " pooled="
				+ std::to_string(pg_pool_sum(g_admin, HG, "ConnUsed+ConnFree"));
		});
		ok(r[1] == "1 Z(I) | 1 Z(I) opened=0 pooled=0", "cached Parse only: answered without a connection [%s]", r[1].c_str());
		ok(r[0] == r[1], "cached Parse only: as with libpq [libpq: %s]", r[0].c_str());
	} },
	// --- Two Executes of the unnamed portal: the second returns no rows, as in PostgreSQL, where the
	// portal stays open until the Sync. libpq mode keeps no portal between messages and answers 34000 (by
	// design), so only native mode is checked.
	{ "batch: Bind Execute Execute", 1, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			c->prepareStatement("s_twice", "SELECT 4 AS twice_" + g_tag + "_" + MODE_NAME[native], false);
			c->bindStatement("s_twice", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->executePortal("", 0, false);
			c->sendSync();
			std::string out = replies(*c);
			c->sendQuery("SELECT 1");
			return out + " | " + replies(*c);
		});
		ok(r[1] == "1 2 D=4 C C Z(I) | T D=1 C Z(I)", "Bind Execute Execute: the second Execute returns no rows, as in PostgreSQL [native: %s] [libpq: %s]",
			r[1].c_str(), r[0].c_str());
	} },
	// --- ProxySQL's own Parse fails (the table is gone): the error belongs to the client's Execute.
	{ "batch: own Parse fails", 2, [] {
		const auto r = run_differential([](bool native) {
			ScopedTable t("extq_gone_" + g_tag + "_" + MODE_NAME[native]);
			auto c = client();
			c->prepareStatement("s_gone", "SELECT a FROM " + t.name, false);
			c->bindStatement("s_gone", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			std::string out = replies(*c);
			pg_exec_ok(g_be, "DROP TABLE " + t.name);
			drain_pool();   // the next connection lacks the statement
			c->bindStatement("s_gone", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			return out + " | " + replies(*c);
		});
		ok(r[1] == "1 2 C Z(I) | 2 E(42P01) Z(I)", "own Parse fails: the client's Execute gets the error [%s]", r[1].c_str());
		ok(r[0] == r[1], "own Parse fails: same replies as libpq [libpq: %s]", r[0].c_str());
	} },
	// --- A connection pooled before the native protocol was turned on is replaced, not used.
	{ "batch: stale libpq connection", 2, [] {
		phase(false);
		const std::string pre = guarded([] { auto c = client(); c->sendQuery("SELECT 1"); return replies(*c); });
		const long long pooled_before = pg_pool_wait(g_admin, HG, "ConnUsed+ConnFree", 1, 5000);
		require(pg_set_native_mode(g_admin, true), "could not turn the native protocol on");   // the libpq connection stays pooled
		const long long ok_before = conn_ok();
		const std::string r = guarded([] {
			auto c = client();
			pbe(*c, "s_stale", "SELECT 3 AS stale_" + g_tag);
			c->sendSync();
			return replies(*c);
		});
		const long long opened = conn_ok() - ok_before;
		ok(pre == "T D=1 C Z(I)" && pooled_before == 1, "stale libpq connection: one is pooled before the switch [%s, pooled %lld]", pre.c_str(), pooled_before);
		ok(r == "1 2 D=3 C Z(I)" && opened == 1,
			"stale libpq connection: the unit opens a native connection instead of using it [%s, opened %lld]", r.c_str(), opened);
	} },
	// --- A client Flush: the same answer as before the batch path existed.
	{ "batch: client Flush", 1, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			pbe(*c, "s_flush", "SELECT 1 AS flush_" + g_tag + "_" + MODE_NAME[native]);
			c->sendMessage('H', {});
			return replies(*c);
		});
		ok(r[0] == r[1], "client Flush: same replies as libpq [native: %s] [libpq: %s]", r[1].c_str(), r[0].c_str());
	} },
	// --- A statement ProxySQL answers itself, reached after a Parse already went to the backend: the
	// batch is cut short there and the rest of the unit runs on the same connection. The session must
	// stay up and answer like libpq.
	{ "batch: special statement after a sent Parse", 2, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			pbe(*c, "s_kill", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid = $1::int AND application_name = $2 /* kill_" + g_tag + "_" + MODE_NAME[native] + " */",
				{ text("2147483647"), text("no_such_application_" + g_tag) });
			c->sendSync();
			std::string out = replies(*c);
			c->sendQuery("SELECT 1");
			return out + " | " + replies(*c);
		});
		ok(r[1].find("threw") == std::string::npos && ends_with(r[1], "T D=1 C Z(I)"),
			"special statement after a sent Parse: the session survives [%s]", r[1].c_str());
		ok(r[0] == r[1], "special statement after a sent Parse: same replies as libpq [native: %s] [libpq: %s]", r[1].c_str(), r[0].c_str());
	} },
	// --- A large unit: a thousand INSERTs, more than one batch holds, all applied in order.
	{ "batch: large unit", 2, [] {
		phase(true);
		ScopedTable t("extq_many_" + g_tag);
		const std::string r = guarded([&] {
			auto c = client();
			c->prepareStatement("s_many", "INSERT INTO " + t.name + " VALUES ($1::int)", false);
			for (int i = 0; i < 1000; i++) {
				c->bindStatement("s_many", "", { text(std::to_string(i)) }, {}, false);
				c->executePortal("", 0, false);
			}
			c->sendSync();
			const std::string out = replies(*c);
			size_t completes = 0;
			for (size_t p = out.find('C'); p != std::string::npos; p = out.find('C', p + 1)) completes++;
			return std::to_string(completes) + " " + out.substr(out.size() - 4);
		});
		ok(r == "1000 Z(I)", "large unit: every Execute answered [%s]", r.c_str());
		ok(t.rows() == 1000 && pg_scalar_ll(g_be, "SELECT sum(a) FROM " + t.name) == 499500,
			"large unit: every row written");
	} },
	// --- A unit several batches long fails in its third: the batches before it end in a Flush, not a
	// Sync, so the whole unit is one transaction and none of it stays, as on PostgreSQL.
	{ "batch: unit over several batches, error in the third", 1, [] {
		phase(true);
		ScopedTable t("extq_chunkerr_" + g_tag);
		require(pg_exec_ok(g_be, "ALTER TABLE " + t.name + " ADD CHECK (a <> 1500)"), "could not add the CHECK constraint");
		const std::string r = guarded([&] {
			auto c = client();
			c->prepareStatement("s_chunk", "INSERT INTO " + t.name + " VALUES ($1::int)", false);
			for (int i = 0; i < 2500; i++) {
				c->bindStatement("s_chunk", "", { text(std::to_string(i)) }, {}, false);
				c->executePortal("", 0, false);
			}
			c->sendSync();
			const std::string out = replies(*c);
			size_t completes = 0;
			for (size_t p = out.find(" C"); p != std::string::npos; p = out.find(" C", p + 1)) completes++;
			const size_t err = out.find("E(");
			std::string tail = err == std::string::npos ? "no error" : out.substr(err);
			c->sendQuery("SELECT 9");
			return std::to_string(completes) + " " + tail + " | " + replies(*c);
		});
		const long long rows = t.rows();
		ok(r == "1500 E(23514) Z(I) | T D=9 C Z(I)" && rows == 0,
			"unit over several batches, error in the third: nothing after it answered, none of it kept [%s, rows %lld]",
			r.c_str(), rows);
	} },
	// --- A large result inside a unit is passed on as it arrives, and the unit after it is unaffected.
	{ "batch: large result", 1, [] {
		phase(true);
		const std::string r = guarded([] {
			auto c = client();
			pbe(*c, "s_big", "SELECT repeat('x', 1000) FROM generate_series(1, 20000) AS big_" + g_tag);
			pbe(*c, "s_after_big", "SELECT 11 AS after_big_" + g_tag);
			c->sendSync();
			const std::string out = replies(*c);
			size_t rows = 0;
			for (size_t p = out.find("D="); p != std::string::npos; p = out.find("D=", p + 1)) rows++;
			const std::string tail = " C 1 2 D=11 C Z(I)";
			const bool tail_ok = ends_with(out, tail);
			return std::to_string(rows) + (tail_ok ? " tail ok" : " tail: " + out.substr(out.size() > 40 ? out.size() - 40 : 0));
		});
		ok(r == "20001 tail ok", "large result: all rows, then the next statement's [%s]", r.c_str());
	} },
	// --- Implicit Sync: a simple Query right after an extended unit without Sync.
	{ "batch: implicit Sync", 2, [] {
		const auto r = run_differential([](bool native) {
			auto c = client();
			pbe(*c, "s_impl", "SELECT 12 AS implicit_" + g_tag + "_" + MODE_NAME[native]);
			c->sendQuery("SELECT 13");
			return replies(*c);
		});
		ok(r[1] == "1 2 D=12 C T D=13 C Z(I)", "implicit Sync: one ReadyForQuery, after the simple Query [%s]", r[1].c_str());
		ok(r[0] == r[1], "implicit Sync: same replies as libpq [libpq: %s]", r[0].c_str());
	} },
	// --- A Describe of the unnamed portal logs the statement it described, though a later Bind in the
	// unit replaces that portal before the Describe's reply arrives.
	{ "batch: unnamed-portal Describe in the events log", 1, [] {
		ScopedVars vars({ "pgsql-eventslog_default_log", "pgsql-eventslog_buffer_history_size" });
		vars.set({ { "pgsql-eventslog_default_log", "1" }, { "pgsql-eventslog_buffer_history_size", "100000" } });
		phase(true);
		const std::string sql = "SELECT 21 AS dsc_a_" + g_tag;
		std::string r = guarded([&] {
			auto c = client();
			c->prepareStatement("s_dsc_a", sql, false);
			c->prepareStatement("s_dsc_b", "SELECT 22 AS dsc_b_" + g_tag, false);
			c->bindStatement("s_dsc_a", "", {}, {}, false);
			c->describePortal("", false);
			c->bindStatement("s_dsc_b", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
			return replies(*c);
		});
		pg_exec_ok(g_admin, "DUMP PGSQL EVENTSLOG FROM BUFFER TO MEMORY");
		// The Parse and the Describe of the first statement, both under its name.
		r += " | " + pg_scalar(g_admin, "SELECT group_concat(client_stmt_name, ' ') FROM (SELECT client_stmt_name "
			"FROM stats_pgsql_query_events WHERE query = " + sql_literal(sql) + " ORDER BY event_type)");
		ok(r == "1 1 2 T 2 D=22 C Z(I) | s_dsc_a s_dsc_a", "unnamed-portal Describe: logged under its own statement [%s]", r.c_str());
	} },
	// --- A named-portal Close sent alone, inside a transaction, logs its statement name. That name points
	// into the portal's Bind, and the Close removes the portal: the Bind must outlive the log record, or
	// the record carries whatever reuses the freed bytes.
	{ "named-portal Close alone in the events log", 1, [] {
		ScopedVars vars({ "pgsql-eventslog_default_log", "pgsql-eventslog_buffer_history_size" });
		vars.set({ { "pgsql-eventslog_default_log", "1" }, { "pgsql-eventslog_buffer_history_size", "100000" } });
		phase(true);
		const std::string stmt = "s_cls_" + g_tag;
		std::string session;
		std::string r = guarded([&] {
			auto c = client();
			// ProxySQL answers SELECT pg_backend_pid() itself, with the session's thread_id in the events log.
			const std::string pid = simple(*c, "SELECT pg_backend_pid()");
			const size_t at = pid.find("D=");
			if (at != std::string::npos) session = pid.substr(at + 2, pid.find(' ', at) - at - 2);
			std::string out = simple(*c, "BEGIN");
			c->prepareStatement(stmt, FIVE + " /* cls_" + g_tag + " */", false);
			c->bindStatement(stmt, "p_cls", {}, {}, false);
			c->executePortal("p_cls", 1, false);
			c->sendSync();
			out += " | " + replies(*c);
			c->closePortal("p_cls", false);
			c->sendSync();
			out += " | " + replies(*c);
			return out + " | " + simple(*c, "COMMIT");
		});
		pg_exec_ok(g_admin, "DUMP PGSQL EVENTSLOG FROM BUFFER TO MEMORY");
		// The statement's Parse, Bind, Execute and Close, each under its name; BEGIN and COMMIT have none.
		const std::string names = session.empty() ? std::string("no session id") :
			pg_scalar(g_admin, "SELECT group_concat(IFNULL(client_stmt_name, '-'), ' ') FROM (SELECT client_stmt_name "
				"FROM stats_pgsql_query_events WHERE thread_id=" + session + " AND query NOT LIKE 'SELECT pg_backend_pid%' ORDER BY id)");
		const std::string expected = "C Z(T) | 1 2 D=1 s Z(T) | 3 Z(T) | C Z(I) | - " + stmt + " " + stmt + " " + stmt + " " + stmt + " -";
		r += " | " + names;
		ok(r == expected, "named-portal Close alone: logged under its statement [%s] [expected %s]", r.c_str(), expected.c_str());
	} },
	// --- The backend dies mid-batch inside a transaction: the session is kept in a failed transaction
	// and the first statement not yet answered, a named Bind, is logged on the way out. A Bind has no
	// text of its own, so the record must carry its statement's, not what the Parse before it left
	// behind (freed by then). Command stats are off: with them on, that leftover is cleared first.
	{ "batch: backend dies mid-batch", 1, [] {
		ScopedVars vars({ "pgsql-eventslog_default_log", "pgsql-eventslog_buffer_history_size", "pgsql-commands_stats" });
		vars.set({ { "pgsql-eventslog_default_log", "1" }, { "pgsql-eventslog_buffer_history_size", "100000" },
		           { "pgsql-commands_stats", "false" } });
		phase(true);
		const std::string known = "SELECT 4 AS failed_bind_" + g_tag;
		const std::string name = "s_fb_" + g_tag;
		const std::string r = guarded([&] {
			auto w = client();
			w->prepareStatement("s_fb_warm", known, false);   // the unit's Parse of this text is then answered locally
			w->sendSync();
			replies(*w);
			auto c = client();
			c->sendQuery("BEGIN");
			std::string out = replies(*c);
			pbe(*c, "", "SELECT pg_sleep(3) AS fb_sleep_" + g_tag);
			c->prepareStatement(name, known, false);
			c->bindStatement(name, "p_fb", {}, {}, false);
			c->sendSync();
			usleep(1000000);
			pg_exec_ok(g_be, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE '%fb_sleep_" + g_tag
				+ "%' AND pid <> pg_backend_pid()");
			return out + " | " + replies(*c);
		});
		pg_exec_ok(g_admin, "DUMP PGSQL EVENTSLOG FROM BUFFER TO MEMORY");
		const std::string failed = "FROM stats_pgsql_query_events WHERE client_stmt_name=" + sql_literal(name) + " AND event_type=0";
		const long long records = pg_scalar_ll(g_admin, "SELECT count(*) " + failed);
		const long long with_text = pg_scalar_ll(g_admin, "SELECT count(*) " + failed + " AND instr(query, 'failed_bind_" + g_tag + "') > 0");
		ok(r == "C Z(T) | E(25P02) Z(E)" && records == 1 && with_text == 1,
			"backend dies mid-batch: the unanswered Bind is logged with its statement's text [%s, records %lld, with text %lld]",
			r.c_str(), records, with_text);
	} },
};
// Was pgsql-native_extq_batch-t: 64, less its end-of-test variable-restore assertion; +1 for the
// named-portal Close in the events log.
static constexpr int BATCH_CHECKS = 64;
static_assert(group_checks(BATCH_SCENARIOS) == BATCH_CHECKS, "batch scenario counts");

// =============================================================================================
// COPY ... FROM STDIN in an extended-query unit on the native drive
// =============================================================================================
//
// COPY ... FROM STDIN is normally recognized by the session and handed to fast_forward. The
// detector is a regex that does not cross a ';', so a ';' inside a quoted identifier hides the
// statement from it: `COPY "a;b" FROM STDIN` reaches the native backend drive. The drive cannot
// supply CopyData, so it answers the CopyInResponse with a CopyFail.
//
// For a simple Query that is enough. For Parse/Bind/Execute/Sync it was not:
//  - PostgreSQL ignores Sync while in copy-in mode, so the Sync that followed the Execute is
//    consumed before the CopyFail arrives;
//  - the CopyFail raises an error during an extended-query message, so the backend then discards
//    everything until the next Sync, and sends no ReadyForQuery;
//  - ProxySQL waited for that ReadyForQuery. Client session and backend connection stayed stuck
//    until the client went away. A query timeout did not help, because the CancelRequest finds the
//    backend idle, waiting for input.
// The drive now sends a Sync right behind the CopyFail on a Sync-terminated extended step, which
// yields exactly one ReadyForQuery.
//
// Each case must return SQLSTATE 57014 (CopyFail) within a few seconds, with the correct
// transaction status, and the same client connection must then answer SELECT 1. Without the fix
// every case times out. A log check confirms the statement really reached the native drive rather
// than fast_forward.

// Generous for a statement that fails at once; before the fix it never returns.
static const int COPY_RESULT_TIMEOUT_MS = 5000;
// The ';' inside the quoted table name is what keeps the session's COPY detector from seeing the
// statement. The table must exist, or the error comes from Bind instead and COPY mode is never
// entered.
static std::string g_copy_table;

enum class CopyShape { UNNAMED, NAMED, UNNAMED_IN_TXN };

static const char* copy_shape_name(CopyShape s) {
	switch (s) {
		case CopyShape::UNNAMED: return "unnamed Parse/Bind/Execute/Sync";
		case CopyShape::NAMED: return "named prepared statement";
		default: return "unnamed, inside BEGIN";
	}
}

// Three assertions.
static void run_copy_case(CopyShape shape) {
	const char* name = copy_shape_name(shape);
	const std::string copy_sql = "COPY " + g_copy_table + " FROM STDIN";
	PGConnPtr conn = native_client_conn();
	require(conn && PQstatus(conn.get()) == CONNECTION_OK,
	        std::string("client connect failed: ") + (conn ? PQerrorMessage(conn.get()) : "null"));
	PGconn* c = conn.get();

	const bool in_txn = (shape == CopyShape::UNNAMED_IN_TXN);
	if (in_txn) {
		const Outcome b = send_and_wait(c, "BEGIN", COPY_RESULT_TIMEOUT_MS);
		if (b.timed_out || b.status != PGRES_COMMAND_OK) diag("[%s] BEGIN failed: %s", name, b.message.c_str());
	}

	int sent = 0;
	if (shape == CopyShape::NAMED) {
		if (PQsendPrepare(c, "n_copy_in_sync", copy_sql.c_str(), 0, nullptr)) {
			const Outcome p = summarize(collect_results(c, COPY_RESULT_TIMEOUT_MS));
			if (p.timed_out || p.status != PGRES_COMMAND_OK)
				diag("[%s] Parse failed: %s", name, p.timed_out ? "timeout" : p.message.c_str());
		}
		sent = PQsendQueryPrepared(c, "n_copy_in_sync", 0, nullptr, nullptr, nullptr, 0);
	} else {
		sent = PQsendQueryParams(c, copy_sql.c_str(), 0, nullptr, nullptr, nullptr, nullptr, 0);
	}
	if (!sent) diag("[%s] send failed: %s", name, PQerrorMessage(c));

	const auto t0 = std::chrono::steady_clock::now();
	Outcome copy;
	copy.status = PGRES_EMPTY_QUERY;
	if (sent) copy = summarize(collect_results(c, COPY_RESULT_TIMEOUT_MS));
	const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
	diag("[%s] COPY outcome after %lld ms: timed_out=%d status=%s sqlstate='%s' msg='%s'",
	     name, ms, copy.timed_out, PQresStatus(copy.status), copy.sqlstate.c_str(), copy.message.c_str());
	ok(sent && !copy.timed_out && copy.status == PGRES_FATAL_ERROR && copy.sqlstate == "57014",
	   "[%s] COPY FROM STDIN fails with SQLSTATE 57014 within %d ms (got '%s'%s)",
	   name, COPY_RESULT_TIMEOUT_MS, copy.sqlstate.c_str(), copy.timed_out ? ", timed out" : "");

	if (copy.timed_out) {
		// The connection is wedged; nothing more can be learned from it.
		ok(false, "[%s] transaction status after the error (connection hung)", name);
		ok(false, "[%s] same connection answers SELECT 1 (connection hung)", name);
		return;
	}

	const PGTransactionStatusType ts = PQtransactionStatus(c);
	const PGTransactionStatusType want = in_txn ? PQTRANS_INERROR : PQTRANS_IDLE;
	ok(ts == want, "[%s] transaction status after the error is %s (got %d)", name, in_txn ? "INERROR" : "IDLE", (int)ts);

	if (in_txn) {
		const Outcome rb = send_and_wait(c, "ROLLBACK", COPY_RESULT_TIMEOUT_MS);
		if (rb.timed_out || rb.status != PGRES_COMMAND_OK) diag("[%s] ROLLBACK failed: %s", name, rb.message.c_str());
	}
	const Outcome sel = send_and_wait(c, "SELECT 1", COPY_RESULT_TIMEOUT_MS);
	ok(!sel.timed_out && sel.status == PGRES_TUPLES_OK && sel.value == "1",
	   "[%s] same connection answers SELECT 1 afterwards (status=%s%s)",
	   name, PQresStatus(sel.status), sel.timed_out ? ", timed out" : "");
}

static void copy_in_sync_setup() {
	phase(true);
	skip_log_to_end(f_proxysql_log);
	g_copy_table = "\"copy_in_sync;" + std::to_string(getpid()) + "\"";
	PGConnPtr c = native_client_conn();
	require(c && PQstatus(c.get()) == CONNECTION_OK, "client connect failed");
	const Outcome mk = send_and_wait(c.get(), "CREATE TABLE " + g_copy_table + " (id int4)", COPY_RESULT_TIMEOUT_MS);
	require(!mk.timed_out && mk.status == PGRES_COMMAND_OK, "cannot create the fixture table: " + mk.message);
}

static void copy_in_sync_teardown() {
	if (g_copy_table.empty()) return;
	PGConnPtr c = native_client_conn();
	if (c && PQstatus(c.get()) == CONNECTION_OK) send_and_wait(c.get(), "DROP TABLE IF EXISTS " + g_copy_table, COPY_RESULT_TIMEOUT_MS);
}

static constexpr Scenario COPY_IN_SYNC_SCENARIOS[] = {
	{ "COPY FROM STDIN: unnamed Parse/Bind/Execute/Sync", 3, [] { run_copy_case(CopyShape::UNNAMED); } },
	{ "COPY FROM STDIN: named prepared statement", 3, [] { run_copy_case(CopyShape::NAMED); } },
	{ "COPY FROM STDIN: unnamed, inside BEGIN", 3, [] { run_copy_case(CopyShape::UNNAMED_IN_TXN); } },
	{ "COPY FROM STDIN: reached the native drive", 1, [] {
		ok(wait_for_log_match(f_proxysql_log, ".*unexpected CopyInResponse/CopyBothResponse.*", 2000, 100),
		   "the COPY reached the native backend drive (not fast_forward)");
	} },
};
// Was pgsql-native_extq_copy_in_sync-t: 10.
static constexpr int COPY_IN_SYNC_CHECKS = 10;
static_assert(group_checks(COPY_IN_SYNC_SCENARIOS) == COPY_IN_SYNC_CHECKS, "COPY scenario counts");

// =============================================================================================
// Orphaned Sync: a frame refused inside ProxySQL
// =============================================================================================
//
// In the extended query protocol a client sends several messages and ends them with a Sync.
// PostgreSQL treats the batch as unfinished until that Sync arrives: it keeps an implicit
// transaction open, holds the locks the statements took, and sends no ReadyForQuery.
//
// ProxySQL queues those messages and works through them one at a time, sending each to the backend
// and waiting for the reply. Every message except the last goes out Flush-terminated ("more is
// coming"); only the last carries the Sync.
//
// Some of them can fail inside ProxySQL without ever reaching PostgreSQL. Describing a prepared
// statement ProxySQL has no record of is the clearest case: it answers the client itself and throws
// the rest of the frame away. When the failing message is the LAST one, the Sync goes with it -- and
// the messages already sent are still sitting on the backend, unfinished.
//
// Every frame here is built so the failing message is the last one:
//
//     Parse / Bind / Execute   -> reach the backend, Flush-terminated, and run
//     Describe(unknown stmt)   -> fails inside ProxySQL; carried the frame's Sync
//
// TWO ORACLES, both read from a DIRECT connection to PostgreSQL rather than through ProxySQL --
// ProxySQL's own view is the thing under test, so asking it would prove nothing.
//
// 1. Is a backend left mid-batch?  Keyed on `xact_start IS NOT NULL`, NOT on the state label.
//    PostgreSQL only moves a session to 'idle' or 'idle in transaction' when it sends
//    ReadyForQuery, which is exactly what a batch missing its Sync never gets -- so a stranded
//    session sits at 'active' and a state-based check walks straight past it.
//
// 2. Is a WRITE from a refused frame made durable?  Closing a batch COMMITS it; it does not abort
//    it. Real PostgreSQL would have discarded the work, because there the failing message reaches
//    the backend and poisons the batch -- here it fails inside ProxySQL and the backend never
//    learns of any error. So "recovering" such a connection by finishing its batch would make the
//    row durable after the client was told the batch failed. The row must be gone.
//
// Each write scenario carries a nextval() as a tripwire. A sequence is not rolled back, so one that
// MOVED proves that scenario's Execute really ran on the backend. Without it, "no row" cannot be
// told apart from "the write never got there", and the assertion would pass while proving nothing.
// That is not hypothetical: two earlier revisions of this test passed for exactly that reason.
//
// The probe table lives in the database the CLIENT connects to, which is named after the user --
// not in 'postgres'. Put it in the wrong one and the Parse fails with "relation does not exist",
// the frame dies at the Parse, and the Execute never runs.
//
// The write oracles are read WHILE THE CLIENT IS STILL CONNECTED. If the client disconnects first,
// ProxySQL tears its session down and the backend connection dies with it, which rolls the write
// back for a reason that has nothing to do with the behaviour under test. A real client stays
// connected after its batch is refused.
//
// THE SCENARIOS RUN ON BOTH BACKEND PATHS. The defect is not native-only: libpq's pipeline sync
// finishes an unterminated batch exactly as a raw Sync does. Running both also makes a failure
// attributable -- if one path fails and the other does not, the frame itself is well-formed and
// the difference is in the backend leg. The pool is drained between scenarios, because a pooled
// connection is not converted when the mode flips and both would otherwise measure the same path.
//
// THE MIRROR IMAGE: the last message is answered locally with SUCCESS (a statement Close, 'S')
// instead of an error. The client is told the frame worked, so the batch must be CONCLUDED by
// sending its Sync, not discarded. Before the fix this crashed the whole proxy in native mode,
// which is why the first assertion of that scenario checks it is still alive.
//
// Any backend session a scenario strands is terminated before the next one runs, because its locks
// would otherwise change what the next scenario measures.

static std::string g_orph_base;                  // marker prefix, per run
static std::vector<std::string> g_orph_stranded; // terminated in teardown

// The backend session this frame stranded, if there is one. Polled until it is GONE, not until it
// appears: discarding a connection closes its socket, and PostgreSQL needs a few milliseconds to
// notice, roll back and leave pg_stat_activity, so a session read one round trip after the client's
// error is still there even when ProxySQL did exactly the right thing. Only one that outlives the
// deadline is stranded; a real one sits there until the pool reuses or drops the connection.
static std::string stranded_backend_pid(const std::string& marker) {
	// Keyed on xact_start, not on the state label. PostgreSQL only moves a session to 'idle' or
	// 'idle in transaction' when it sends ReadyForQuery -- which is exactly what a batch missing its
	// Sync never gets -- so a stranded session sits at 'active' and a state-based check walks right
	// past it. An open transaction is what actually holds the locks, so ask about that instead.
	const std::string q =
		"SELECT pid FROM pg_stat_activity WHERE xact_start IS NOT NULL AND query LIKE '%"
		+ marker + "%' AND query NOT LIKE '%pg_stat_activity%' LIMIT 1";
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
	for (;;) {
		const std::string pid = pg_scalar(g_be, q);
		if (pid.empty()) return "";
		if (std::chrono::steady_clock::now() >= deadline) return pid;
		usleep(100000);
	}
}

// Whether the backend ever saw this frame at all, and in what state it was left. Without this the
// test cannot tell "no bug" from "the frame never reached the backend, so there was nothing to
// strand" -- both show up as no stranded session, and only one of them means anything.
static std::string backend_sightings(const std::string& marker) {
	PGresult* r = PQexec(g_be, ("SELECT a.pid, a.state, (a.xact_start IS NOT NULL) AS in_txn, "
		"(SELECT count(*) FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'relation') AS relocks "
		"FROM pg_stat_activity a WHERE a.query LIKE '%"
		+ marker + "%' AND a.query NOT LIKE '%pg_stat_activity%'").c_str());
	std::string out;
	if (PQresultStatus(r) == PGRES_TUPLES_OK) {
		for (int i = 0; i < PQntuples(r); i++) {
			if (!out.empty()) out += ", ";
			out += std::string(PQgetvalue(r, i, 0)) + " state=" + PQgetvalue(r, i, 1)
				+ " in_txn=" + PQgetvalue(r, i, 2) + " relation_locks=" + PQgetvalue(r, i, 3);
		}
	}
	PQclear(r);
	return out.empty() ? "none" : out;
}

// Does an abandoned frame leave a WRITE behind? The recovery sends a Sync, and in the extended
// protocol a Sync does not abort the implicit transaction -- it COMMITS it. So an Execute that
// already inserted a row could end up durable even though the client was told its batch failed.
// Real PostgreSQL would have rolled it back: there the failing message reaches the backend and
// poisons the batch, while here it fails inside ProxySQL and the backend never learns of an error.
static bool insert_visible(const std::string& marker) {
	return pg_scalar(g_be, "SELECT count(*) FROM orphsync_t WHERE v LIKE '" + marker + "%'") == "1";
}

// A sequence is not rolled back, so one that MOVED across a scenario proves that scenario's Execute
// really ran on the backend. Without it, "no row" cannot be told apart from "the write never got
// there". Read as a value, not is_called: that is one-shot and cannot tell two scenarios apart.
static std::string seq_value() {
	return pg_scalar(g_be, "SELECT last_value::text FROM orphsync_seq");
}

// How many times the commit trigger has killed a backend. Counted off is_called as well as
// last_value, because a sequence's last_value does not move on the FIRST nextval -- reading it
// alone misses the first firing entirely.
static long long kill_count() {
	return pg_scalar_ll(g_be, "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM orphsync_kill_seq");
}

// The client's ReadyForQuery arrives before ProxySQL has necessarily finished with the backend, so
// the resync -- and the commit that fires the trigger -- lands after the frame, not during it.
static bool killed_within(long long before, int seconds) {
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
	for (;;) {
		if (kill_count() > before) return true;
		if (std::chrono::steady_clock::now() >= deadline) return false;
		usleep(100000);
	}
}

// Terminate a session this scenario stranded, as soon as it has been measured. A stranded session
// keeps its locks on the probe table and sequence, so leaving it alive until teardown lets one
// scenario's wreckage change what the next one sees -- which made results swing between runs.
static void clear_stranded(const std::string& pid) {
	if (pid.empty()) return;
	diag("terminating stranded backend pid %s before the next scenario", pid.c_str());
	pg_exec_ok(g_be, "SELECT pg_terminate_backend(" + pid + ")");
	usleep(300000);
}

// ProxySQL's count of backend connections that are up. A gauge, so once every connection a scenario
// made has gone, it has to read what it read before. Same source as pgsql-backend_death_query_retry-t.
static long long connected_gauge() {
	return pg_stat_global(g_admin, "Server_Connections_connected");
}

// A destroyed connection subtracts itself a moment after it leaves the pool, so poll rather than
// read once -- a single read races the reaper and fails for the wrong reason.
static long long connected_gauge_within(long long want, int seconds) {
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
	long long last = -1;
	for (;;) {
		last = connected_gauge();
		if (last == want || std::chrono::steady_clock::now() >= deadline) return last;
		usleep(100000);
	}
}

// What the hostgroup is holding: in use plus idle. Server_Connections_connected does NOT answer
// this -- a connection torn down by a failed resync has already been subtracted from that counter
// while the object itself is still sitting in ConnFree, waiting to be handed to the next client.
static long long pooled_conns_within(long long want, int seconds) {
	return pg_pool_wait(g_admin, HG, "ConnUsed+ConnFree", want, seconds * 1000);
}

static std::string orph_insert_sql(const std::string& marker) {
	return "INSERT INTO orphsync_t (v) VALUES ('" + marker + "' || nextval('orphsync_seq'))";
}

struct Probe {
	bool client_rejected = false;   // ProxySQL answered the bad Describe itself
	std::string stranded_pid;       // backend session left mid-batch; empty if none
	std::string sightings;          // any backend session that ran the marker, with its state
	std::string detail = "not run";
};

// One frame whose LAST message fails inside ProxySQL. Reports what the client saw and whether the
// backend was left waiting, separately: they are different defects and one boolean would hide that.
static Probe run_orphaned_sync_frame(const std::string& marker) {
	Probe p;
	try {
		PgConnection c(5000);
		connect_client(c);
		// Not the last message, so each of these goes out Flush-terminated: the backend answers it
		// and keeps the batch open.
		// nextval() makes this frame's Execute observable the same way the write frame's is: the
		// sequence moves only if the Execute really ran, which is what tells us whether the two
		// frames diverge because of what they do or because of how far they get.
		c.prepareStatement("orphsync_stmt", "SELECT '" + marker + "' || nextval('orphsync_seq')::text", false);
		c.bindStatement("orphsync_stmt", "", {}, {}, false);
		c.executePortal("", 0, false);
		// The last message, so this is the one carrying the frame's Sync. ProxySQL has no record of
		// this statement name, so it answers the client and drops the frame -- Sync included.
		c.describeStatement("orphsync_missing_stmt", false);
		c.sendSync();

		// Read until ProxySQL's error, or until it says it is ready again.
		p.client_rejected = read_to_ready(c).errored;
		p.stranded_pid = stranded_backend_pid(marker);
		p.sightings = backend_sightings(marker);
		p.detail = std::string("client_rejected=") + (p.client_rejected ? "yes" : "no")
			+ ", stranded backend pid=" + (p.stranded_pid.empty() ? "none" : p.stranded_pid)
			+ ", backend sessions that ran the marker (pid=state): " + p.sightings;
	} catch (const PgException& e) {
		// Reported rather than swallowed: the assertions run either way, so a throw shows up as a
		// failure with its reason attached instead of a short plan that hides the whole report.
		p.stranded_pid = stranded_backend_pid(marker);
		p.sightings = backend_sightings(marker);
		p.detail = std::string("frame threw: ") + e.what()
			+ " (stranded backend pid=" + (p.stranded_pid.empty() ? "none" : p.stranded_pid)
			+ ", backend sessions that ran the marker: " + p.sightings + ")";
	}
	return p;
}

// Same frame shape as above, but the Execute writes a row instead of selecting a literal. The
// oracles are read WHILE THE CLIENT IS STILL CONNECTED. That matters: if the client disconnects
// first, ProxySQL tears its session down and the backend connection dies with it, which rolls the
// write back for a reason that has nothing to do with the recovery being tested. A real client
// stays connected after its batch is refused, so that is what this has to model.
static bool run_abandoned_write_frame(const std::string& marker, std::string& detail,
                                      std::string* seq_live, bool* visible_live) {
	bool rejected = false;
	try {
		PgConnection c(5000);
		connect_client(c);
		c.prepareStatement("orphsync_w", orph_insert_sql(marker), false);
		c.bindStatement("orphsync_w", "", {}, {}, false);
		c.executePortal("", 0, false);
		c.describeStatement("orphsync_missing_stmt", false);
		c.sendSync();
		rejected = read_to_ready(c).errored;
		// Still inside the try, so `c` is still open and its session still alive.
		*seq_live = seq_value();
		*visible_live = insert_visible(marker);
	} catch (const PgException& e) {
		detail = std::string("write frame threw: ") + e.what();
		return rejected;
	}
	detail = std::string("client_rejected=") + (rejected ? "yes" : "no");
	return rejected;
}

// One refused frame whose Execute writes a row, on whichever backend path is selected. Both paths
// need this: the fix is not native-only, because libpq's pipeline sync finishes an unterminated
// batch exactly as a raw Sync does, and finishing it means committing it.
struct WriteProbe {
	bool rejected = false;
	bool reached = false;        // this scenario's Execute ran on the backend
	bool visible_live = false;   // row visible while the client is still connected
	bool visible_after = false;  // ... and after it disconnects
	std::string detail = "not run";
};

static WriteProbe run_write_scenario(const std::string& marker, const char* label) {
	WriteProbe w;
	const std::string seq_before = seq_value();
	std::string seq_live = seq_before;
	w.rejected = run_abandoned_write_frame(marker, w.detail, &seq_live, &w.visible_live);
	w.reached = (seq_live != seq_before);
	w.visible_after = insert_visible(marker);
	diag("%s write frame: %s, sequence %s -> %s (moved = its Execute ran)",
	     label, w.detail.c_str(), seq_before.c_str(), seq_live.c_str());
	diag("%s write frame: row visible WHILE the client is still connected=%s; after it disconnects=%s",
	     label, w.visible_live ? "YES" : "no", w.visible_after ? "YES" : "no");
	diag("%s write frame: backend sessions for the marker: %s", label, backend_sightings(marker).c_str());
	return w;
}

static void report_write(const char* label, const WriteProbe& w) {
	ok(w.rejected, "%s: the write frame is rejected at the client [%s]", label, w.detail.c_str());
	ok(w.reached,
	   "%s: the abandoned frame's Execute DID run on the backend -- without this the row being "
	   "absent below would prove nothing [sequence moved=%s]", label, w.reached ? "YES" : "no");
	ok(!w.visible_live,
	   "%s: a row written by a refused frame must NOT be committed -- the client was told the batch "
	   "failed, so recovering the connection must not make its write durable [row visible=%s]",
	   label, w.visible_live ? "YES" : "no");
}

// ---------------------------------------------------------------------------------------------
// Guards against the change being too broad, and against it destroying state the client still owns.
// ---------------------------------------------------------------------------------------------

struct HealthyProbe {
	bool completed = false;      // ran to ReadyForQuery with no ErrorResponse
	bool conn_survived = false;  // a backend session for this marker still exists afterwards
	std::string detail = "not run";
};

// A frame that is NOT refused: Parse / Bind / Execute / Sync, nothing wrong with it. Its connection
// must survive. Without this scenario the change could be discarding a connection after EVERY
// extended query and every other assertion here would still pass.
//
// `refuse_one_first` runs a REFUSED frame first on the same client session. That is the stale-mark
// guard: the "this frame was refused" mark is cleared when the next frame starts, and if it were
// not, every frame after a refused one would discard its connection too.
static HealthyProbe run_healthy_frame(const std::string& marker, bool refuse_one_first) {
	HealthyProbe h;
	try {
		PgConnection c(5000);
		connect_client(c);
		if (refuse_one_first) {
			c.prepareStatement("orphsync_pre", "SELECT 1", false);
			c.describeStatement("orphsync_missing_stmt", false);
			c.sendSync();
			read_to_ready(c);
		}
		c.prepareStatement("orphsync_ok", orph_insert_sql(marker), false);
		c.bindStatement("orphsync_ok", "", {}, {}, false);
		c.executePortal("", 0, false);
		c.sendSync();
		h.completed = !read_to_ready(c).errored;
		// Read while the client is still connected: a backend session still running this marker
		// means the connection was not thrown away.
		h.conn_survived = (backend_sightings(marker) != "none");
		h.detail = std::string("completed=") + (h.completed ? "yes" : "no") + ", backend sessions: " + backend_sightings(marker);
	} catch (const PgException& e) {
		h.detail = std::string("frame threw: ") + e.what();
	}
	return h;
}

// A frame refused INSIDE a client's explicit transaction. Discarding the backend connection
// destroys that transaction, and the client is never told -- it still believes it is inside one.
// The sharp question is what its next statement does: if the transaction is silently gone, an
// INSERT after it autocommits and SURVIVES the client's own ROLLBACK. That is data the client
// explicitly rolled back, left durable.
static bool explicit_txn_not_silently_lost(const std::string& marker, std::string& detail) {
	try {
		PgConnection c(5000);
		connect_client(c);
		c.execute("BEGIN");
		c.waitForReady();

		// Refused frame, inside the transaction.
		c.prepareStatement("orphsync_tx", "SELECT 1", false);
		c.describeStatement("orphsync_missing_stmt", false);
		c.sendSync();
		read_to_ready(c);

		// Now write something and roll it back. Either the write errors (transaction known to be
		// broken) or it is rolled back -- both are fine. What is NOT fine is it quietly surviving.
		std::string post = "not attempted";
		try {
			c.execute("INSERT INTO orphsync_t (v) VALUES ('" + marker + "')");
			c.waitForReady();
			post = "insert accepted";
		} catch (const PgException& ie) {
			post = std::string("insert refused: ") + ie.what();
		}
		try {
			c.execute("ROLLBACK");
			c.waitForReady();
			post += "; rollback accepted";
		} catch (const PgException& re) {
			post += std::string("; rollback refused: ") + re.what();
		}
		const bool durable = (pg_scalar(g_be, "SELECT count(*) FROM orphsync_t WHERE v = '" + marker + "'") == "1");
		detail = post + "; row durable after ROLLBACK=" + (durable ? "YES" : "no");
		return !durable;
	} catch (const PgException& e) {
		detail = std::string("transaction scenario threw: ") + e.what();
		return false;
	}
}

// Put a connection INTO the pool, so the scenario after this runs on a reused one rather than a
// fresh one. Every other scenario here drains the pool to stop them contaminating each other, with
// the side effect that none of them exercises the ordinary production case: a refused frame on a
// connection that has already served somebody.
static void warm_pool(const std::string& marker) {
	try {
		PgConnection c(5000);
		connect_client(c);
		c.execute("SELECT '" + marker + "'::text");
		c.waitForReady();
	} catch (const PgException&) {
		// Warming is best-effort; the scenario still runs, just possibly on a fresh connection.
	}
}

// The harm this bug actually does. A connection left mid-batch goes back into the pool and the NEXT
// client picks it up, inheriting an open transaction it never started. Everything else here checks
// the connection was not LEFT stranded; this checks nobody else can catch it.
//
// The oracle is the bystander's own write. On a clean connection it autocommits and is visible from
// outside immediately. Inherited inside somebody else's still-open transaction it would not be --
// it would sit invisible until that transaction ended. Read while the bystander is still connected,
// so its own disconnect cannot commit or roll anything back and mask the answer.
static bool bystander_unaffected(const std::string& marker, std::string& detail) {
	try {
		PgConnection b(5000);
		connect_client(b);
		b.execute("INSERT INTO orphsync_t (v) VALUES ('" + marker + "')");
		b.waitForReady();
		const bool visible = (pg_scalar(g_be, "SELECT count(*) FROM orphsync_t WHERE v = '" + marker + "'") == "1");
		detail = std::string("bystander write visible immediately=") + (visible ? "yes" : "NO");
		return visible;
	} catch (const PgException& e) {
		detail = std::string("bystander threw: ") + e.what();
		return false;
	}
}

// A frame whose Execute fails AT THE BACKEND. The batch is poisoned, so PostgreSQL discards it when
// the batch is finished -- which means the connection is safe to finish and keep. This is the half of
// the rule that says a Sync is only dangerous when ProxySQL swallowed the error, and without it
// nothing here could tell a correct implementation from one that discards on every failed query.
static HealthyProbe run_backend_error_frame(const std::string& marker) {
	HealthyProbe h;
	try {
		PgConnection c(5000);
		connect_client(c);
		// The division is what fails, and it fails on the server. The marker rides along in the query
		// text so the backend session can be found afterwards.
		c.prepareStatement("orphsync_err", "SELECT '" + marker + "'::text, 1/0", false);
		c.bindStatement("orphsync_err", "", {}, {}, false);
		c.executePortal("", 0, false);
		c.sendSync();
		const bool errored = read_to_ready(c).errored;
		h.completed = errored;   // here an error is the EXPECTED outcome
		h.conn_survived = (backend_sightings(marker) != "none");
		h.detail = std::string("backend errored=") + (errored ? "yes" : "no") + ", backend sessions: " + backend_sightings(marker);
	} catch (const PgException& e) {
		h.detail = std::string("frame threw: ") + e.what();
	}
	return h;
}

struct FlushResyncProbe {
	bool errored = false;            // the client saw an ErrorResponse
	std::string sqlstate;            // and this is whose error it was
	bool got_ready = false;          // a ReadyForQuery arrived -- see the scenario comment
	char rfq_status = '?';           // its transaction-status byte
	bool followup_ok = false;        // a further query on the SAME connection succeeded
	std::string followup_sqlstate;   // or why it did not
	bool rollback_ok = false;        // explicit-transaction runs only
	bool after_rollback_ok = false;
	std::string detail = "not run";
};

// A frame whose PARSE fails on the backend, with Bind/Execute/Sync still queued behind it.
//
// That shape is the whole point. ProxySQL puts the Sync on the frame's LAST message only, so a Parse
// with messages after it goes out Flush-terminated -- and PostgreSQL, after an error on a
// Flush-terminated message, discards everything until it sees a Sync and sends NO ReadyForQuery of
// its own. Somebody has to produce that Sync or the connection is stuck waiting on a message that
// will never come.
//
// Contrast with run_backend_error_frame() above, which fails on 1/0: that is only discovered while
// EXECUTING, and the Execute is the last message, so it carries the client's Sync and PostgreSQL
// answers by itself. Nothing is recovered there, which is why it cannot stand in for this.
static FlushResyncProbe run_flush_terminated_parse_error(const std::string& marker, bool explicit_txn) {
	FlushResyncProbe p;
	try {
		PgConnection c(5000);
		connect_client(c);

		std::string scratch;
		if (explicit_txn && !raw_simple(c, "BEGIN", scratch)) {
			p.detail = "BEGIN failed before the frame could run";
			return p;
		}

		// The table does not exist, so this fails while the backend is still analysing the Parse --
		// before any Bind or Execute. The marker rides in the query text so the backend session can
		// be found afterwards.
		const std::string sql = "SELECT '" + marker + "'::text FROM " + marker + "_missing";
		c.prepareStatement("orphsync_resync", sql, false);
		c.bindStatement("orphsync_resync", "", {}, {}, false);
		c.executePortal("", 0, false);
		c.sendSync();

		const FrameEnd e = read_to_ready(c);
		p.errored = e.errored;
		p.sqlstate = e.sqlstate;
		p.got_ready = e.ready;
		p.rfq_status = e.status;

		if (p.got_ready) {
			p.followup_ok = raw_simple(c, "SELECT 42", p.followup_sqlstate);
			if (explicit_txn) {
				p.rollback_ok = raw_simple(c, "ROLLBACK", scratch);
				p.after_rollback_ok = raw_simple(c, "SELECT 42", scratch);
			}
		}

		p.detail = std::string("errored=") + (p.errored ? "yes" : "no")
			+ " sqlstate=" + (p.sqlstate.empty() ? "-" : p.sqlstate)
			+ " ready=" + (p.got_ready ? "yes" : "NO")
			+ " rfq_status=" + std::string(1, p.rfq_status)
			+ " followup=" + (p.followup_ok ? "ok"
				: ("failed/" + (p.followup_sqlstate.empty() ? std::string("-") : p.followup_sqlstate)))
			+ (explicit_txn ? (std::string(" rollback=") + (p.rollback_ok ? "ok" : "failed")
				+ " after_rollback=" + (p.after_rollback_ok ? "ok" : "failed")) : std::string())
			+ ", backend sessions: " + backend_sightings(marker);
	} catch (const PgException& e) {
		p.detail = std::string("resync frame threw: ") + e.what();
	}
	return p;
}

// A frame abandoned by a DIFFERENT route than the Describe of an unknown statement: a statement
// that cannot run inside an extended-query frame at all. They reach the discard through separate
// code, and each one runs a different amount of session teardown afterwards -- the COPY route in
// particular calls finishQuery straight after the frame is thrown away, on a connection that is no
// longer there. If the discard only works for the Describe route, or leaves anything behind it
// dereferencing a dead connection, these are what say so.
static WriteProbe run_refused_statement_scenario(const std::string& marker, const char* label,
                                                 const char* bad_sql, const char* route) {
	WriteProbe w;
	const std::string seq_before = seq_value();
	std::string seq_live = seq_before;
	try {
		PgConnection c(5000);
		connect_client(c);
		// Real work first, so the backend is genuinely mid-batch when the frame is thrown away.
		c.prepareStatement("orphsync_d", orph_insert_sql(marker), false);
		c.bindStatement("orphsync_d", "", {}, {}, false);
		c.executePortal("", 0, false);
		// The message that fails, and it carries the frame's Sync with it.
		c.prepareStatement("orphsync_d2", bad_sql, false);
		c.bindStatement("orphsync_d2", "", {}, {}, false);
		c.executePortal("", 0, false);
		c.sendSync();
		w.rejected = read_to_ready(c).errored;
		// Read while the client is still connected, for the reason given on run_abandoned_write_frame.
		seq_live = seq_value();
		w.visible_live = insert_visible(marker);
		w.detail = std::string("client_rejected=") + (w.rejected ? "yes" : "no");
	} catch (const PgException& e) {
		w.detail = std::string(route) + "-route frame threw: " + e.what();
	}
	w.reached = (seq_live != seq_before);
	w.visible_after = insert_visible(marker);
	diag("%s %s-route frame: %s, sequence %s -> %s (moved = its Execute ran)",
	     label, route, w.detail.c_str(), seq_before.c_str(), seq_live.c_str());
	diag("%s %s-route frame: backend sessions for the marker: %s", label, route, backend_sightings(marker).c_str());
	return w;
}

struct LockedResetProbe {
	bool right_route = false;    // the refusal came from the startup-mismatch route, not another one
	bool reached = false;        // the Execute before it really ran on the backend
	bool visible_live = false;
	bool visible_after = false;
	std::string detail = "not run";
};

// The fifth route that throws an extended-query frame away, and the only one needing a fixture:
// a RESET sent inside the frame while the session is locked to a hostgroup AND the backend it is
// locked to was started with different startup parameters than this client asked for. ProxySQL
// refuses the RESET because it cannot honour it on a connection whose startup values are not the
// client's.
//
// Two things have to be arranged. A backend connection with a foreign startup DateStyle, made by a
// client that then goes away and leaves it pooled; and max_connections=1 on the server, so the
// client under test cannot open a fresh matching connection and has to take that one. The same
// fixture, inverted, is what pgsql-set_statement_test-t builds for its matching-values case.
//
// The refusal TEXT is what is checked, not merely that a refusal happened: without the lock this
// very RESET ALL is forwarded and runs, as on PostgreSQL. A text that is not the startup-mismatch one
// means the fixture did not hold, and the case fails rather than passing while exercising the wrong route.
static LockedResetProbe run_locked_reset_scenario(const std::string& marker, const char* label) {
	LockedResetProbe r;
	const std::string hg = std::to_string(HG);
	const std::string saved_max = pg_scalar(g_admin, "SELECT max_connections FROM pgsql_servers WHERE hostgroup_id=" + hg + " LIMIT 1");
	if (saved_max.empty()) { r.detail = "could not read max_connections"; return r; }
	if (!pg_exec_ok(g_admin, "UPDATE pgsql_servers SET max_connections=1 WHERE hostgroup_id=" + hg)
	    || !pg_exec_ok(g_admin, "LOAD PGSQL SERVERS TO RUNTIME")) {
		r.detail = "could not pin the pool to one backend connection";
		return r;
	}
	// Put max_connections back however this case ends, including the throwing paths below: the
	// scenarios after it need more than one backend connection.
	struct PutBack {
		std::string hg, mx;
		~PutBack() {
			pg_exec_ok(g_admin, "UPDATE pgsql_servers SET max_connections=" + mx + " WHERE hostgroup_id=" + hg);
			pg_exec_ok(g_admin, "LOAD PGSQL SERVERS TO RUNTIME");
		}
	} put_back { hg, saved_max };

	{
		PGConnPtr stale = pg_connect(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable").options("-c DateStyle=SQL,DMY"));
		if (PQstatus(stale.get()) != CONNECTION_OK || pg_scalar(stale.get(), "SELECT 1") != "1") {
			r.detail = "could not create the stale backend connection";
			return r;
		}
	}
	// Wait for it to land in the pool; taken up again by the client below.
	pooled_conns_within(1, 10);

	const std::string seq_before = seq_value();
	std::string seq_live = seq_before;
	try {
		PgConnection c(5000);
		connect_client(c);
		// ProxySQL cannot parse this SET, so it locks the session to the hostgroup it is on. That
		// lock is the route's precondition, and it is why the client keeps the stale connection.
		std::string sqlstate;
		if (!raw_simple(c, "SET myapp.orphsync_lock = '1'", sqlstate))
			diag("%s: the locking SET was refused (sqlstate %s)", label, sqlstate.c_str());

		// Real work first, so the backend is genuinely mid-batch when the frame is thrown away.
		c.prepareStatement("orphsync_lr", orph_insert_sql(marker), false);
		c.bindStatement("orphsync_lr", "", {}, {}, false);
		c.executePortal("", 0, false);
		// The message that is refused, and it carries the frame's Sync with it.
		c.prepareStatement("orphsync_lr2", "RESET ALL", false);
		c.bindStatement("orphsync_lr2", "", {}, {}, false);
		c.executePortal("", 0, false);
		c.sendSync();

		const FrameEnd e = read_to_ready(c);
		for (const auto& m : e.messages) {
			if (m.find("startup") != std::string::npos) r.right_route = true;
		}
		// Read while the client is still connected, for the reason given on run_abandoned_write_frame.
		seq_live = seq_value();
		r.visible_live = insert_visible(marker);
		r.detail = "error=\"" + (e.messages.empty() ? std::string("none") : e.messages.front()) + "\"";
	} catch (const PgException& e) {
		r.detail = std::string("locked-RESET frame threw: ") + e.what();
	}
	r.reached = (seq_live != seq_before);
	r.visible_after = insert_visible(marker);
	diag("%s locked-RESET frame: %s, sequence %s -> %s (moved = its Execute ran)",
	     label, r.detail.c_str(), seq_before.c_str(), seq_live.c_str());
	return r;
}

// Refused frames destroy their backend connection (libpq) or keep it (native). Losing one on a
// path that runs per query is how pool slots leak, and nothing else here would notice: every other
// assertion is about one frame, and a leak only shows up as a number that never comes back down.
// Several frames in a row, so a leak of one per refusal is unmistakable rather than a rounding
// difference.
static const int DISCARD_LEAK_ROUNDS = 3;

static bool run_leak_rounds(const std::string& base, bool* reached_backend) {
	bool all_rejected = true;
	// The sequence is the tripwire. A gauge that starts at zero and ends at zero also describes
	// rounds that never opened a backend connection at all, and that reading would pass the leak
	// assertion while measuring nothing. A sequence survives rollback, so one that moved on every
	// round proves every round really executed on a backend.
	const std::string seq_before = seq_value();
	for (int i = 0; i < DISCARD_LEAK_ROUNDS; i++) {
		std::string detail;
		std::string seq_live;
		bool visible_live = false;
		if (!run_abandoned_write_frame(base + "_leak" + std::to_string(i), detail, &seq_live, &visible_live)) {
			all_rejected = false;
			diag("leak round %d was not rejected: %s", i, detail.c_str());
		}
	}
	const std::string seq_after = seq_value();
	*reached_backend = (!seq_before.empty() && seq_after != seq_before);
	diag("leak rounds: sequence %s -> %s (moved = every round reached a backend)", seq_before.c_str(), seq_after.c_str());
	return all_rejected;
}

// Mirror image of the scenarios above: the frame's LAST message (a statement Close) is answered
// locally with SUCCESS, not an error. pgjdbc's own frame shape (Parse/Bind/Execute/Close/Sync)
// triggers this: Execute isn't last, so it goes out Flush-terminated with no ReadyForQuery, and
// the trailing Close is answered locally without reaching the backend -- leaving the batch open
// when the frame empties. The client was already told the frame SUCCEEDED, so the fix must
// CONCLUDE the batch by sending the Sync, not discard the connection like the scenarios above.
struct ResyncProbe {
	bool proxy_alive = false;   // a second, unrelated admin query still gets an answer
	bool completed = false;     // this session's own frame ran to ReadyForQuery with no error
	bool stranded = false;      // backend left mid-batch afterwards
	bool seq_moved = false;     // the Execute really ran (tripwire)
	bool row_visible = false;   // the write DID commit -- required, not forbidden, here
	std::string detail = "not run";
};

static ResyncProbe run_locally_closed_sync_frame(const std::string& marker) {
	ResyncProbe r;
	const std::string seq_before = seq_value();
	try {
		PgConnection c(5000);
		connect_client(c);
		// Not the last message: goes out Flush-terminated, backend answers it, batch stays open.
		c.prepareStatement("orphsync_rs", orph_insert_sql(marker), false);
		c.bindStatement("orphsync_rs", "", {}, {}, false);
		c.executePortal("", 0, false);
		// The last message: a statement Close is answered LOCALLY, with success, and never
		// reaches the backend. It carries the frame's Sync.
		c.closeStatement("orphsync_rs", false);
		c.sendSync();
		r.completed = !read_to_ready(c).errored;
		// Polled, not a single check: the row only becomes visible to another connection once the
		// commit is done, and a reader can see that a moment after the client's ReadyForQuery
		// (still inside the try, so `c`'s session is still alive).
		const auto row_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
		while (std::chrono::steady_clock::now() < row_deadline) {
			if (insert_visible(marker)) { r.row_visible = true; break; }
			usleep(50000);
		}
	} catch (const PgException& e) {
		r.detail = std::string("frame threw: ") + e.what();
	}
	const std::string seq_after = seq_value();
	r.seq_moved = (!seq_before.empty() && seq_after != seq_before);
	r.stranded = !stranded_backend_pid(marker).empty();
	// A second, unrelated admin query: before the fix this scenario aborts the whole process,
	// so nothing here would even run.
	r.proxy_alive = pg_exec_ok(g_admin, "SELECT 1");
	if (r.detail == "not run") {
		r.detail = std::string("completed=") + (r.completed ? "yes" : "no")
			+ ", row visible=" + (r.row_visible ? "yes" : "no")
			+ ", sequence moved=" + (r.seq_moved ? "yes" : "no")
			+ ", stranded=" + (r.stranded ? "yes" : "no");
	}
	return r;
}

// The scenario above ends with a resync that SUCCEEDS. This one makes the resync itself fail:
// the backend is killed before the trailing Close (still answered locally either way) triggers
// it, so the Sync the resync tries to send goes to a connection that is already gone. Before
// this fix, `async_perform_resync()`'s ASYNC_RESYNC_END decided success/failure from
// `resync_failed` alone -- a flag set only on two libpq send paths (PQsendPipelineSync/PQflush
// failures) that predate native entirely. Neither native's own failures nor a libpq backend
// dying while the resync waits for its reply ever set that flag, so the resync reported success
// or a rebuilt native connection got pooled anyway, and `push_MyConn_to_pool()` has no liveness
// check of its own -- a dead connection would sit in ConnectionsFree until some later client
// drew it and failed for a completely unrelated reason.
//
// The backend cannot be killed from outside at the right moment. ProxySQL forwards nothing until
// the frame's Sync arrives, so until then there is no backend running this frame to kill; once it
// does arrive, the whole frame -- Execute, local Close and the resync's own Sync -- goes through in
// one pass, and the gap to aim at is microseconds wide. So the backend kills itself instead: the
// row this Execute writes carries a DEFERRABLE INITIALLY DEFERRED constraint trigger, which fires
// when the implicit transaction commits, and that commit is exactly what ProxySQL's resync Sync
// asks for. The backend accepts the Sync and dies without replying -- the DRAIN side of
// `resync_failed || is_error_present()`, deterministic and with no mock backend.
struct ResyncFailureProbe {
	bool insert_ran = false;    // the Execute really reached the backend (tripwire)
	bool kill_fired = false;    // the commit trigger ran, so the resync's Sync DID reach the
	                            // backend and the backend DID die on it -- without this the
	                            // whole scenario passes on an ordinary successful frame
	bool told_failure = false;  // the client got an error or lost its connection: the frame's
	                            // own Sync reaches the backend (native with the rest of the frame,
	                            // libpq after answering the Close itself), so the commit's
	                            // failure reaches the client
	long long gauge_baseline = -1;
	long long gauge_after = -1; // the connected-backend count returns to baseline: nothing was
	                            // left counted as connected
	long long pool_baseline = -1;
	long long pool_live = -1;   // what the hostgroup holds WHILE THE CLIENT IS STILL CONNECTED: a
	                            // resync that fails must DESTROY the connection, not leave a dead
	                            // one in ConnFree for the next client to draw. Read before the
	                            // client goes away, because closing the session destroys the
	                            // connection on its own and hides the difference
	bool bystander_ok = false;  // a fresh client on the same hostgroup gets a healthy connection
	bool row_visible = false;   // reported, not asserted: the backend died mid-commit, so its
	                            // write is gone even though the client was told it succeeded
	std::string detail = "not run";
};

static ResyncFailureProbe run_resync_failure(const std::string& marker) {
	ResyncFailureProbe r;
	r.gauge_baseline = connected_gauge();
	r.pool_baseline = pg_pool_sum(g_admin, HG, "ConnUsed+ConnFree");
	const std::string seq_before = seq_value();
	const long long kill_before = kill_count();
	try {
		PgConnection c(5000);
		connect_client(c);
		// The marker makes this row the one the commit trigger fires on.
		c.prepareStatement("resyncfail_rs", orph_insert_sql(marker), false);
		c.bindStatement("resyncfail_rs", "", {}, {}, false);
		c.executePortal("", 0, false);
		// The last message: a statement Close, answered LOCALLY regardless of backend state. The
		// batch is left open, so ProxySQL concludes it with a Sync of its own -- which commits,
		// which fires the trigger, which kills the backend while the resync waits for the reply.
		c.closeStatement("resyncfail_rs", false);
		c.sendSync();
		r.told_failure = read_to_ready(c).errored;
		// Still connected here on purpose: once this client disconnects, session teardown drops
		// the backend connection whether or not the resync disowned it.
		r.pool_live = pooled_conns_within(r.pool_baseline, 5);
	} catch (const PgException& e) {
		// Only a closed connection tells the client; a read timeout means ProxySQL went silent.
		const std::string what = e.what();
		r.told_failure = what.find("closed by peer") != std::string::npos || what.find("Socket read failed") != std::string::npos;
		r.pool_live = pooled_conns_within(r.pool_baseline, 5);
		r.detail = std::string("frame threw: ") + e.what();
	}
	const std::string seq_after = seq_value();
	r.insert_ran = (!seq_before.empty() && seq_after != seq_before);
	r.kill_fired = killed_within(kill_before, 5);
	r.row_visible = insert_visible(marker);
	r.gauge_after = connected_gauge_within(r.gauge_baseline, 15);

	// Bystander: a fresh client on the same hostgroup must get a healthy connection, not
	// whatever the failed resync would have left behind had it been pooled.
	try {
		PgConnection bystander(5000);
		connect_client(bystander);
		bystander.execute("SELECT 1");
		bystander.waitForReady();
		r.bystander_ok = true;
	} catch (const PgException&) {
		r.bystander_ok = false;
	}

	if (r.detail == "not run") {
		r.detail = std::string("told_failure=") + (r.told_failure ? "yes" : "no")
			+ ", insert_ran=" + (r.insert_ran ? "yes" : "no")
			+ ", kill_fired=" + (r.kill_fired ? "yes" : "no")
			+ ", row_visible=" + (r.row_visible ? "yes" : "no")
			+ ", gauge " + std::to_string(r.gauge_baseline) + " -> " + std::to_string(r.gauge_after)
			+ ", pooled while connected " + std::to_string(r.pool_baseline) + " -> " + std::to_string(r.pool_live)
			+ ", bystander_ok=" + (r.bystander_ok ? "yes" : "no");
	}
	return r;
}

// The client's own frame ends in a message ProxySQL answers itself (a statement Close), after an
// INSERT that breaks a foreign key PostgreSQL only checks at commit. The commit therefore fails at
// the frame's Sync. PostgreSQL itself answers '1 2 C 3 E(23503) Z(I)': one ReadyForQuery, after the
// error, and the connection stays usable. The client must get exactly that, in every backend mode,
// and the row must not exist.
struct DeferredFkProbe {
	std::string replies;   // the frame's reply types
	std::string followup;  // the next simple query on the same connection
	long long rows = -1;   // rows the frame left in the child table
};

// Reply tokens until the connection has been quiet for 500 ms; a CommandComplete shows its tag.
static std::string reply_tokens(PgConnection& c) {
	std::string out;
	for (const auto& m : c.readUntilQuiet(500)) {
		std::string t;
		if (m.first == 'S' || m.first == 'N') continue;
		if (m.first == 'Z') t = std::string("Z(") + (m.second.empty() ? '?' : (char)m.second[0]) + ")";
		else if (m.first == 'E') t = "E(" + error_field(m.second, 'C') + ")";
		else if (m.first == 'C') t = "C(" + std::string(m.second.begin(), m.second.empty() ? m.second.end() : m.second.end() - 1) + ")";
		else t = std::string(1, m.first);
		out += (out.empty() ? "" : " ") + t;
	}
	return out;
}

static DeferredFkProbe run_deferred_fk_commit_frame(const std::string& marker, bool unbatched) {
	DeferredFkProbe p;
	try {
		PgConnection c(5000);
		// An untracked startup option keeps the session's first frame one message at a time.
		if (unbatched) c.setOptions("-c work_mem=4MB");
		connect_client(c);
		const std::string stmt = "orphsync_fk_" + marker;
		c.prepareStatement(stmt, "INSERT INTO orphsync_fk_child (pid, v) VALUES (42, '" + marker + "')", false);
		c.bindStatement(stmt, "", {}, {}, false);
		c.executePortal("", 0, false);
		c.closeStatement(stmt, false);
		c.sendSync();
		p.replies = reply_tokens(c);
		c.sendQuery("SELECT 1");
		p.followup = reply_tokens(c);
	} catch (const PgException& e) {
		p.replies += std::string(" CLOSED:") + e.what();
	}
	p.rows = pg_scalar_ll(g_be, "SELECT count(*) FROM orphsync_fk_child WHERE v = '" + marker + "'");
	return p;
}

static void orphaned_sync_teardown();

static void orphaned_sync_setup() {
	require(g_be != nullptr, "no direct connection to the client's own database");
	g_orph_base = "orphsync_probe_" + std::to_string((long)getpid());

	// The write probe lives in the database the CLIENT connects to, which is named after the user.
	// Created up front because the read frames use its sequence too, to show whether their Execute ran.
	orphaned_sync_teardown();
	require(pg_exec_ok(g_be, "CREATE TABLE orphsync_t (v text)")
	        && pg_exec_ok(g_be, "CREATE SEQUENCE orphsync_seq")
	        && pg_exec_ok(g_be, "CREATE SEQUENCE orphsync_kill_seq"),
	        "could not create the write probe");

	// The resync-failure scenario needs the backend to die at one exact moment: while ProxySQL is
	// waiting on the Sync it sent to conclude the batch. That Sync is what commits the implicit
	// transaction, and a DEFERRABLE INITIALLY DEFERRED constraint trigger runs at commit and
	// nowhere else -- so the backend kills itself from inside the commit, with no timing to race.
	// The kill sequence is bumped first because a sequence is not rolled back: it still says the
	// trigger ran after the aborted transaction has taken everything else with it. SECURITY
	// DEFINER so the frontend user needs no rights of its own. The WHEN clause keeps every other
	// scenario's writes out of it.
	require(pg_exec_ok(g_be, "CREATE OR REPLACE FUNCTION orphsync_selfkill() RETURNS trigger AS $$ BEGIN "
		"PERFORM nextval('orphsync_kill_seq'); "
		"PERFORM pg_terminate_backend(pg_backend_pid()); RETURN NULL; END $$ "
		"LANGUAGE plpgsql SECURITY DEFINER")
	    && pg_exec_ok(g_be, "CREATE CONSTRAINT TRIGGER orphsync_selfkill_trg AFTER INSERT ON orphsync_t "
		"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.v LIKE '%_resyncfail_%') "
		"EXECUTE FUNCTION orphsync_selfkill()"),
		"could not create the resync-failure trigger");
	pg_exec_ok(g_be, std::string("GRANT ALL ON orphsync_t TO ") + cl.pgsql_username);
	require(pg_exec_ok(g_be, "CREATE TABLE orphsync_fk_parent (id int PRIMARY KEY)")
	        && pg_exec_ok(g_be, "CREATE TABLE orphsync_fk_child (pid int REFERENCES orphsync_fk_parent(id) "
		"DEFERRABLE INITIALLY DEFERRED, v text)"),
		"could not create the deferred foreign key probe");
	pg_exec_ok(g_be, std::string("GRANT ALL ON orphsync_fk_parent, orphsync_fk_child TO ") + cl.pgsql_username);
	pg_exec_ok(g_be, std::string("GRANT USAGE ON SEQUENCE orphsync_seq TO ") + cl.pgsql_username);
}

static void orphaned_sync_teardown() {
	if (!g_be) return;
	pg_exec_ok(g_be, "DROP TABLE IF EXISTS orphsync_fk_child");
	pg_exec_ok(g_be, "DROP TABLE IF EXISTS orphsync_fk_parent");
	pg_exec_ok(g_be, "DROP TABLE IF EXISTS orphsync_t");
	pg_exec_ok(g_be, "DROP SEQUENCE IF EXISTS orphsync_seq");
	pg_exec_ok(g_be, "DROP SEQUENCE IF EXISTS orphsync_kill_seq");
	// A stranded session holds its locks until something closes it, so it would block whatever runs
	// next. Terminate it here rather than leaving that for the following test to trip over.
	for (const std::string& pid : g_orph_stranded) {
		diag("terminating stranded backend pid %s", pid.c_str());
		pg_exec_ok(g_be, "SELECT pg_terminate_backend(" + pid + ")");
	}
	g_orph_stranded.clear();
}

static constexpr Scenario ORPHANED_SYNC_SCENARIOS[] = {
	// --- The read frame. The libpq path is the control: it establishes that the frame is well-formed
	// and that failing the Describe locally is the intended answer, so anything the native path does
	// differently is about the backend leg.
	{ "orphaned Sync: read frame refused by an unknown Describe", 4, [] {
		for_each_mode([](bool native, const char* label) {
			const std::string marker = g_orph_base + "_" + label;
			const std::string seq_before = seq_value();
			const Probe p = run_orphaned_sync_frame(marker);
			diag("%s read frame: sequence %s -> %s (moved = its Execute ran on the backend)",
			     label, seq_before.c_str(), seq_value().c_str());
			if (!p.stranded_pid.empty()) g_orph_stranded.push_back(p.stranded_pid);
			diag("%s: %s", label, p.detail.c_str());
			ok(p.client_rejected, "%s: ProxySQL answers the unknown Describe itself [%s]", label, p.detail.c_str());
			clear_stranded(p.stranded_pid);
			ok(p.stranded_pid.empty(),
			   "%s: no backend session is left holding an open transaction after the frame is dropped%s [%s]",
			   label, native ? " -- the discarded Sync must not leave the backend mid-batch with its locks held" : "",
			   p.detail.c_str());
		});
	} },
	// --- Does a refused frame commit a write the client was told had failed? This is where the fix
	// matters most and where getting it wrong is worst: finishing the batch would make the row
	// durable after the client was told the batch failed.
	{ "orphaned Sync: refused write frame", 6, [] {
		for_each_mode([](bool, const char* label) {
			report_write(label, run_write_scenario(g_orph_base + "_write_" + label, label));
		});
	} },
	// --- Ordinary traffic must be untouched.
	{ "orphaned Sync: healthy frame", 4, [] {
		for_each_mode([](bool, const char* label) {
			const HealthyProbe h = run_healthy_frame(g_orph_base + "_ok_" + label, false);
			diag("%s healthy frame: %s", label, h.detail.c_str());
			ok(h.completed, "%s: an ordinary extended-query frame still succeeds [%s]", label, h.detail.c_str());
			ok(h.conn_survived,
			   "%s: an ordinary frame's backend connection is NOT discarded -- the discard must fire only "
			   "on a refused frame, not on every extended query [%s]", label, h.detail.c_str());
		});
	} },
	// --- The refused mark must not leak into the next frame.
	{ "orphaned Sync: healthy frame after a refused one", 4, [] {
		for_each_mode([](bool, const char* label) {
			const HealthyProbe h = run_healthy_frame(g_orph_base + "_after_" + label, true);
			diag("%s healthy-after-refused frame: %s", label, h.detail.c_str());
			ok(h.completed,
			   "%s: a healthy frame sent after a refused one on the same session still succeeds [%s]",
			   label, h.detail.c_str());
			ok(h.conn_survived,
			   "%s: and its connection is NOT discarded -- the refused mark is cleared when the next "
			   "frame starts, or every frame after a refusal would lose its connection [%s]",
			   label, h.detail.c_str());
		});
	} },
	// --- A refused frame inside an explicit transaction.
	{ "orphaned Sync: refused frame in an explicit transaction", 1, [] {
		phase(true);
		std::string tx_detail = "not run";
		const bool tx_ok = explicit_txn_not_silently_lost(g_orph_base + "_tx", tx_detail);
		diag("native explicit-transaction scenario: %s", tx_detail.c_str());
		ok(tx_ok,
		   "native: a client's explicit transaction must not be silently lost by the discard -- a write "
		   "issued after the refused frame must not survive the client's own ROLLBACK [%s]",
		   tx_detail.c_str());
	} },
	// --- A refused frame on a POOLED connection, and the next client after it.
	{ "orphaned Sync: refused frame on a pooled connection, and the next client", 6, [] {
		for_each_mode([](bool, const char* label) {   // the phase drains the pool ...
			warm_pool(g_orph_base + "_warm_" + label);  // ... and this puts one back in it
			const std::string m = g_orph_base + "_pooled_" + label;
			std::string d = "not run";
			const std::string seq_before = seq_value();
			std::string seq_live = seq_before;
			bool visible_live = false;
			const bool rejected = run_abandoned_write_frame(m, d, &seq_live, &visible_live);
			const std::string stranded = stranded_backend_pid(m);
			diag("%s pooled-connection refused frame: %s, sequence %s -> %s, stranded pid=%s",
			     label, d.c_str(), seq_before.c_str(), seq_live.c_str(), stranded.empty() ? "none" : stranded.c_str());
			ok(rejected, "%s: a refused frame on a REUSED pooled connection is still rejected [%s]", label, d.c_str());
			ok(stranded.empty(),
			   "%s: and it leaves no backend holding an open transaction -- every other scenario here "
			   "runs on a fresh connection, so this is the only one covering the ordinary case [stranded=%s]",
			   label, stranded.empty() ? "none" : stranded.c_str());
			clear_stranded(stranded);

			// Now the bystander: whatever that refused frame left behind must not reach the next client.
			std::string bd = "not run";
			const bool bystander_ok = bystander_unaffected(g_orph_base + "_bystander_" + label, bd);
			diag("%s bystander: %s", label, bd.c_str());
			ok(bystander_ok,
			   "%s: the NEXT client does not inherit an open transaction from the refused frame -- its "
			   "own write autocommits and is visible at once, which it would not be inside someone "
			   "else's transaction [%s]", label, bd.c_str());
		});
	} },
	// --- A frame the BACKEND rejects keeps its connection.
	{ "orphaned Sync: frame rejected by the backend", 4, [] {
		for_each_mode([](bool, const char* label) {
			const HealthyProbe h = run_backend_error_frame(g_orph_base + "_bkerr_" + label);
			diag("%s backend-error frame: %s", label, h.detail.c_str());
			ok(h.completed, "%s: the backend rejects the frame, so the error came from PostgreSQL and not "
			   "from ProxySQL [%s]", label, h.detail.c_str());
			ok(h.conn_survived,
			   "%s: and its connection is KEPT, not discarded -- PostgreSQL already poisoned that batch, "
			   "so finishing it rolls back and the connection is still good. Discarding here would throw "
			   "one away on every failed query [%s]", label, h.detail.c_str());
		});
	} },
	// --- A backend error on a FLUSH-terminated step: the injected Sync.
	// The scenario above fails on 1/0, which PostgreSQL only discovers while EXECUTING -- and the
	// Execute is the frame's last message, so it carries the client's Sync and the backend answers
	// with ReadyForQuery by itself. Nothing there has to be recovered.
	//
	// Fail the PARSE instead and the picture changes. Bind and Execute still follow it, so the Parse
	// goes out Flush-terminated, and after an error on a Flush-terminated message PostgreSQL sends no
	// ReadyForQuery at all until it sees a Sync. ProxySQL has to manufacture one.
	//
	// That is why `ready` is the assertion that matters here: on this frame a ReadyForQuery can only
	// exist because ProxySQL injected the Sync that produced it. Both paths are run because the
	// libpq path reaches the same place by a different route, and a difference between them is worth
	// knowing about.
	{ "orphaned Sync: backend error on a Flush-terminated Parse", 6, [] {
		for_each_mode([](bool, const char* label) {
			const FlushResyncProbe p = run_flush_terminated_parse_error(g_orph_base + "_resync_" + label, false);
			diag("%s flush-terminated parse error: %s", label, p.detail.c_str());
			ok(p.errored && p.sqlstate == "42P01",
			   "%s: the Parse fails on the BACKEND (SQLSTATE 42P01) -- an error raised inside ProxySQL "
			   "would never put the backend in the aborted-until-Sync state this scenario is about, and "
			   "the rest of it would prove nothing [%s]", label, p.detail.c_str());
			ok(p.got_ready,
			   "%s: a ReadyForQuery still reaches the client -- PostgreSQL sends none of its own after an "
			   "error on a Flush-terminated message, so this one exists only because ProxySQL injected a "
			   "Sync. Without it the client waits for the query timeout [%s]", label, p.detail.c_str());
			ok(p.followup_ok,
			   "%s: and the SAME connection serves the next query -- resynchronising is only worth doing "
			   "if the connection is usable afterwards, not merely if the client was told something [%s]",
			   label, p.detail.c_str());
		});
	} },
	// --- The same error inside an explicit transaction.
	// Sync concludes the batch; it does NOT close a transaction the client opened with BEGIN.
	// PostgreSQL's protocol documentation says so outright and points at the ReadyForQuery status
	// byte as the way to tell. So the connection comes back synchronised but still inside a
	// transaction, and that transaction is aborted. ProxySQL has to notice: a connection in that
	// state belongs to this client until it ends the transaction, and must never go back to the pool
	// for somebody else to draw.
	{ "orphaned Sync: Flush-terminated Parse error inside a transaction", 4, [] {
		phase(true);
		const FlushResyncProbe p = run_flush_terminated_parse_error(g_orph_base + "_resync_tx", true);
		diag("native flush-terminated parse error inside BEGIN: %s", p.detail.c_str());
		ok(p.errored && p.sqlstate == "42P01",
		   "native/txn: the Parse fails on the backend inside the transaction [%s]", p.detail.c_str());
		ok(p.got_ready && p.rfq_status == 'E',
		   "native/txn: the injected Sync's ReadyForQuery reports a FAILED transaction block ('E') "
		   "rather than idle -- the Sync ended the batch but left the BEGIN open, and that status "
		   "byte is the only thing that says so [%s]", p.detail.c_str());
		ok(!p.followup_ok && p.followup_sqlstate == "25P02",
		   "native/txn: the next statement is refused with 25P02 -- proof the aborted transaction is "
		   "still there and the connection was not quietly reset, nor handed to anyone else [%s]",
		   p.detail.c_str());
		ok(p.rollback_ok && p.after_rollback_ok,
		   "native/txn: ROLLBACK ends it and the connection returns to normal service [%s]", p.detail.c_str());
	} },
	// --- The same discard, reached by other routes.
	// COPY is here because of what runs AFTER the frame is thrown away, not just how it is thrown
	// away: that path calls finishQuery() on the spot, and finishQuery dereferences the backend
	// connection the discard has just destroyed. Without this scenario that is a crash nothing here
	// would see.
	// Each entry is a different statement ProxySQL refuses on its own, inside a frame whose earlier
	// Execute has already run on the backend. They leave by different exits -- some through
	// finishQuery() on the spot, some through RequestEnd with no data stream -- and the point of
	// listing them is that the outcome has to be the same however they leave: the write the client
	// was told failed must not survive.
	{ "orphaned Sync: other refusal routes", 18, [] {
		struct Route { const char* name; const char* sql; };
		static const Route routes[] = {
			{ "discard",  "DISCARD ALL" },
			{ "copy",     "COPY orphsync_t (v) FROM STDIN" },
			// No RESET ALL: an extended one is no longer refused, it runs (B4 of the SET/RESET tracking design).
			{ "badparam", "SET DateStyle TO 'INVALID_STYLE'" },
		};
		for (const Route& r : routes) {
			for_each_mode([&](bool, const char* label) {
				const std::string m = g_orph_base + "_" + r.name + "route_" + label;
				const WriteProbe w = run_refused_statement_scenario(m, label, r.sql, r.name);
				ok(w.rejected, "%s: a frame refused because '%s' cannot run inside it is rejected at the "
				   "client -- a different route into the discard than the rest of this group [%s]",
				   label, r.sql, w.detail.c_str());
				ok(w.reached, "%s: and the %s-route frame's Execute DID run on the backend, so the row "
				   "being absent below means something [sequence moved=%s]",
				   label, r.name, w.reached ? "YES" : "no");
				ok(!w.visible_live && !w.visible_after,
				   "%s: the %s-route frame's write is NOT committed, and the session survived the "
				   "discard -- every route that throws a frame away has to reach the same outcome "
				   "[visible live=%s, after=%s]",
				   label, r.name, w.visible_live ? "YES" : "no", w.visible_after ? "YES" : "no");
				clear_stranded(stranded_backend_pid(m));
			});
		}
	} },
	// --- The refusal route that needs a locked hostgroup and a mismatched backend.
	{ "orphaned Sync: locked RESET route", 6, [] {
		for_each_mode([](bool, const char* label) {
			const std::string m = g_orph_base + "_lockedreset_" + label;
			const LockedResetProbe lr = run_locked_reset_scenario(m, label);
			ok(lr.right_route,
			   "%s: the RESET is refused BY THE STARTUP-MISMATCH ROUTE -- without this the case proves "
			   "nothing, because an unlocked session refuses the same statement elsewhere [%s]",
			   label, lr.detail.c_str());
			ok(lr.reached,
			   "%s: and the frame's Execute DID run on the backend, so the row being absent below means "
			   "something [sequence moved=%s]", label, lr.reached ? "YES" : "no");
			ok(!lr.visible_live && !lr.visible_after,
			   "%s: the locked-RESET frame's write is NOT committed -- the last of the five routes that "
			   "throw a frame away reaches the same outcome as the other four [visible live=%s, after=%s]",
			   label, lr.visible_live ? "YES" : "no", lr.visible_after ? "YES" : "no");
			clear_stranded(stranded_backend_pid(m));
		});
	} },
	// --- Refusing frames must not leak pool slots.
	{ "orphaned Sync: no pool-slot leak", 2, [] {
		for_each_mode([](bool native, const char* label) {   // the phase drains the pool, so the baseline is a clean one
			const long long gauge_baseline = connected_gauge();
			bool reached = false;
			const bool rejected = run_leak_rounds(g_orph_base + "_" + label, &reached);
			// libpq destroys the connection on each refusal. Native makes the backend fail the frame and
			// keeps the connection, so every round reuses the same one: one more, never one per round.
			const long long gauge_want = gauge_baseline + (native ? 1 : 0);
			const long long gauge_end = connected_gauge_within(gauge_want, 15);
			// gauge_baseline >= 0 is not decoration: both reads return -1 if the admin query fails, and
			// -1 == -1 would pass this while measuring nothing at all. `reached` is the other half of
			// that: zero to zero also describes rounds that never opened a backend connection.
			ok(rejected && reached && gauge_baseline >= 0 && gauge_end == gauge_want,
			   "%s: %d refused frames in a row leave the connected-backend count at %s -- "
			   "a connection per refusal is exactly how pool slots leak [baseline=%lld, "
			   "end=%lld, all rejected=%s, reached a backend=%s]",
			   label, DISCARD_LEAK_ROUNDS, native ? "one connection, reused" : "where it started",
			   gauge_baseline, gauge_end, rejected ? "yes" : "no", reached ? "yes" : "no");
		});
	} },
	// --- A SUCCEEDED frame whose Sync never reached the backend (PJ1).
	{ "orphaned Sync: locally closed Sync frame", 10, [] {
		for_each_mode([](bool, const char* label) {
			const std::string m = g_orph_base + "_resync_" + label;
			const ResyncProbe r = run_locally_closed_sync_frame(m);
			diag("%s locally-closed-Sync frame: %s", label, r.detail.c_str());
			ok(r.proxy_alive,
			   "%s: the proxy is still alive after a frame whose trailing Close is answered locally -- "
			   "before the fix, native's resync path aborted the WHOLE PROCESS here [%s]", label, r.detail.c_str());
			ok(r.completed, "%s: the frame itself completes with no error, exactly as the client was told [%s]",
			   label, r.detail.c_str());
			ok(!r.stranded, "%s: and no backend session is left mid-batch afterwards [%s]", label, r.detail.c_str());
			ok(r.seq_moved, "%s: the Execute really ran on the backend -- without this, the row being "
			   "present below would prove nothing [%s]", label, r.detail.c_str());
			ok(r.row_visible,
			   "%s: the write DOES commit -- the client was already told this frame SUCCEEDED "
			   "(CommandComplete, CloseComplete, ReadyForQuery), so concluding the batch is what it "
			   "asked for; discarding the connection instead would roll back a write it believes "
			   "already went through [%s]", label, r.detail.c_str());
			clear_stranded(stranded_backend_pid(m));
		});
	} },
	// --- The resync ITSELF fails: the backend is already gone (PJ1 addendum).
	{ "orphaned Sync: the resync itself fails", 12, [] {
		for_each_mode([](bool, const char* label) {
			const ResyncFailureProbe r = run_resync_failure(g_orph_base + "_resyncfail_" + label);
			diag("%s resync-failure frame: %s", label, r.detail.c_str());
			// Native sends the frame as one batch with its Sync; libpq answers the Close itself and then
			// sends the client's Sync to the backend, holding the ReadyForQuery until its reply. Either
			// way the commit's failure reaches the client, as it would from PostgreSQL itself.
			ok(r.told_failure, "%s: the client is told its frame failed -- it is never told a write "
			   "that was lost succeeded [%s]", label, r.detail.c_str());
			ok(r.insert_ran, "%s: the Execute really ran on the backend before it was killed -- "
			   "without this the rest of this probe would prove nothing [%s]", label, r.detail.c_str());
			ok(r.kill_fired, "%s: the resync's Sync reached the backend and killed it -- the commit "
			   "trigger only runs when the batch is concluded, so without this the whole scenario is "
			   "an ordinary successful frame [%s]", label, r.detail.c_str());
			ok(r.gauge_after == r.gauge_baseline,
			   "%s: the connected-backend count returns to baseline -- a resync that fails must "
			   "destroy the connection, not report success and leave a dead one counted as pooled "
			   "[%s]", label, r.detail.c_str());
			ok(r.pool_live == r.pool_baseline,
			   "%s: and the hostgroup is left holding no connection while the client is still there -- "
			   "a resync that fails must destroy it, not leave a dead one in ConnFree for the next "
			   "client to draw [%s]", label, r.detail.c_str());
			ok(r.bystander_ok, "%s: and a fresh client on the same hostgroup gets a healthy "
			   "connection, not whatever a wrongly-pooled dead one would have handed it [%s]",
			   label, r.detail.c_str());
		});
	} },
	// --- A commit that fails at the frame's Sync, after a locally answered Close.
	{ "orphaned Sync: deferred foreign key fails at the Sync", 9, [] {
		for (int mode = 0; mode <= 2; mode++) {
			const char* label = mode == 0 ? "libpq" : (mode == 1 ? "native" : "native-unbatched");
			phase(mode != 0);
			const DeferredFkProbe p = run_deferred_fk_commit_frame(g_orph_base + "_fk_" + std::to_string(mode), mode == 2);
			ok(p.replies == "1 2 C(INSERT 0 1) 3 E(23503) Z(I)",
			   "%s: a commit failing at the Sync after a locally answered Close reaches the client, with one "
			   "ReadyForQuery after the error [got '%s']", label, p.replies.c_str());
			ok(p.followup == "T D C(SELECT 1) Z(I)",
			   "%s: and the same connection serves the next query [got '%s']", label, p.followup.c_str());
			ok(p.rows == 0, "%s: and the row is not there [rows=%lld]", label, p.rows);
		}
	} },
};
// Was pgsql-native_extq_orphaned_sync-t: 102, less the 6 checks of the RESET ALL route the SET/RESET tracking fix removed.
static constexpr int ORPHANED_SYNC_CHECKS = 96;
static_assert(group_checks(ORPHANED_SYNC_SCENARIOS) == ORPHANED_SYNC_CHECKS, "orphaned Sync scenario counts");

// =============================================================================================
// Fetch pause: an ErrorResponse that crosses the fetch-pause threshold (issue #6410)
// =============================================================================================
//
// The native result drain paused, once enough bytes had moved in one event, before taking the next
// message. The handler then ended the query cycle on any recorded error. When the message that
// crossed the threshold was an ErrorResponse, the drain paused between the 'E' and its 'Z', and
// the cycle ended with the 'Z' still in the framer and a result that was never READY:
//   - single statement: PgSQL_Result_to_PgSQL_wire() hit assert(resultset_completed) and SIGABRTed
//     the whole proxy (asserts stay active in release builds);
//   - multi-statement: the client hung waiting for ReadyForQuery, the connection went back to the
//     pool with the 'Z' unread, and the next client to get it failed with 08P01 "backend answered
//     the query with no command outcome";
//   - extended protocol: the backend still owed a ReadyForQuery, so the connection was judged broken
//     and the client was disconnected.
// PostgreSQL echoes the input into the error text, so the client controls the size of the 'E':
// `SELECT repeat('x', N)::int` makes one as large as it wants, and at the default settings 40 MB
// crosses the 32 MB pause threshold on its own.
//
// CASES (each run once per transport: plain, then TLS on both legs)
//   A. threshold_resultset_size=1024 (pause at 8 KiB): an 8000-byte error (below the threshold,
//      control) and a 9000-byte one (above it) both return 22P02, and the same connection then
//      answers SELECT 1.
//   B. default threshold (4 MiB -> pause at 32 MiB): a 40 MiB error returns 22P02.
//   C. multi-statement at threshold 1024: TUPLES_OK, TUPLES_OK, FATAL_ERROR and then the end of the
//      results within 5 s; afterwards more fresh clients than there are free backend connections
//      each run a query with no 08P01, so no pooled connection was left holding an unread
//      ReadyForQuery.
//   D. throttle (max_bytes_per_second_to_client=1000, ratio=1 -> pause at 100 bytes): a query on a
//      missing table returns 42P01.
//   E. extended protocol at threshold 1024: PQexecParams with a 9000-byte error returns 22P02, the
//      client stays CONNECTION_OK and its next PQexecParams works.
// After every case both the admin interface and a new client must answer SELECT 1, i.e. the proxy
// is still running. Per transport, proxysql.log must contain no assertion failure, no "no command
// outcome", no "Detected a broken connection" and no hit of the fail-safe that replaced the assert.

// Default pgsql-threshold_resultset_size; the fetch pauses past 8x this.
static const char* DEFAULT_THRESHOLD = "4194304";
static const char* THRESHOLD_1024 = "1024";

static PGConnPtr fetch_client() { return native_client_conn(10); }

// The proxy survived: the admin interface still answers, and so does a brand new client. The admin
// check opens its own connection too, because an admin connection kept open across a crash would
// only report the crash, not that the proxy is back.
static void ok_proxy_alive(const std::string& tag) {
	auto admin = pg_connect(pg_admin_opts(cl).connect_timeout(10));
	const bool admin_ok = admin && PQstatus(admin.get()) == CONNECTION_OK && select1_ok(admin.get());
	auto client = fetch_client();
	const bool client_ok = client && PQstatus(client.get()) == CONNECTION_OK && select1_ok(client.get());
	ok(admin_ok && client_ok, "%s: proxy still alive (admin SELECT 1: %s, new client SELECT 1: %s)",
	   tag.c_str(), admin_ok ? "ok" : "FAILED", client_ok ? "ok" : "FAILED");
}

// Four assertions.
static void fetch_case_a(const std::string& tr) {
	const std::string tag = tr + " A (threshold 1024)";
	auto c = fetch_client();
	if (!c || PQstatus(c.get()) != CONNECTION_OK) diag("%s: client connect failed", tag.c_str());
	const Outcome below = exec_query(c.get(), "SELECT repeat('x',8000)::int");
	ok(below.status == PGRES_FATAL_ERROR && below.sqlstate == "22P02",
	   "%s: 8000-byte error, below the pause threshold, returns 22P02 (got %s '%s')",
	   tag.c_str(), PQresStatus(below.status), below.sqlstate.c_str());
	const Outcome above = exec_query(c.get(), "SELECT repeat('x',9000)::int");
	ok(above.status == PGRES_FATAL_ERROR && above.sqlstate == "22P02",
	   "%s: 9000-byte error, above the pause threshold, returns 22P02 (got %s '%s')",
	   tag.c_str(), PQresStatus(above.status), above.sqlstate.c_str());
	ok(select1_ok(c.get()), "%s: the same connection answers SELECT 1 afterwards", tag.c_str());
	c.reset();
	ok_proxy_alive(tag);
}

// Three assertions.
static void fetch_case_b(const std::string& tr) {
	const std::string tag = tr + " B (default threshold, 40 MiB error)";
	auto c = fetch_client();
	if (!c || PQstatus(c.get()) != CONNECTION_OK) diag("%s: client connect failed", tag.c_str());
	const Outcome big = exec_query(c.get(), "SELECT repeat('x',40*1024*1024)::int");
	ok(big.status == PGRES_FATAL_ERROR && big.sqlstate == "22P02",
	   "%s: returns 22P02 (got %s '%s')", tag.c_str(), PQresStatus(big.status), big.sqlstate.c_str());
	ok(select1_ok(c.get()), "%s: the same connection answers SELECT 1 afterwards", tag.c_str());
	c.reset();
	ok_proxy_alive(tag);
}

// Four assertions.
static void fetch_case_c(const std::string& tr) {
	const std::string tag = tr + " C (multi-statement, threshold 1024)";
	auto c = fetch_client();
	if (!c || PQstatus(c.get()) != CONNECTION_OK) diag("%s: client connect failed", tag.c_str());
	Results m;
	if (!PQsendQuery(c.get(), "SELECT 1; SELECT 2; SELECT repeat('x',9000)::int")) {
		diag("  PQsendQuery failed: %s", PQerrorMessage(c.get()));
	} else {
		m = collect_results(c.get(), 5000);
		if (m.timed_out) diag("  no end of results within %d ms", 5000);
		if (!m.failure.empty()) diag("  results stopped early: %s", m.failure.c_str());
	}
	const bool shape = m.finished && m.statuses.size() == 3 &&
		m.statuses[0] == PGRES_TUPLES_OK && m.statuses[1] == PGRES_TUPLES_OK &&
		m.statuses[2] == PGRES_FATAL_ERROR && m.sqlstates[2] == "22P02";
	std::string got;
	for (size_t i = 0; i < m.statuses.size(); i++) {
		got += std::string(i ? ", " : "") + PQresStatus(m.statuses[i]);
		if (!m.sqlstates[i].empty()) got += "(" + m.sqlstates[i] + ")";
	}
	ok(shape, "%s: TUPLES_OK, TUPLES_OK, FATAL_ERROR(22P02), then end of results within 5 s (got [%s]%s)",
	   tag.c_str(), got.c_str(), m.finished ? "" : ", no end of results");
	ok(m.finished && select1_ok(c.get()), "%s: the same connection answers SELECT 1 afterwards", tag.c_str());
	c.reset();

	// Hold every free backend connection at once, plus one, so whichever connection served the
	// multi-statement is handed to a probe. BEGIN binds the backend right away on PostgreSQL, and
	// keeps it until COMMIT.
	usleep(200000);   // pool returns are asynchronous
	const long long free_now = pg_pool_sum(g_admin, HG, "ConnFree");
	const int n_free = free_now < 0 ? 0 : (int)free_now;
	const int n_probes = std::min(n_free + 1, 64);
	std::vector<PGConnPtr> probes;
	int failures = 0;
	std::string first_failure;
	for (int i = 0; i < n_probes; i++) {
		auto p = fetch_client();
		if (!p || PQstatus(p.get()) != CONNECTION_OK) {
			failures++;
			if (first_failure.empty()) first_failure = "connect failed";
			continue;
		}
		const Outcome b = exec_query(p.get(), "BEGIN");
		const Outcome s = exec_query(p.get(), "SELECT 'probe'");
		if (b.status != PGRES_COMMAND_OK || s.status != PGRES_TUPLES_OK || s.value != "probe") {
			failures++;
			if (first_failure.empty())
				first_failure = (b.status != PGRES_COMMAND_OK ? "BEGIN " + b.sqlstate : "SELECT " + s.sqlstate);
		}
		probes.push_back(std::move(p));
	}
	for (auto& p : probes) exec_query(p.get(), "COMMIT");
	probes.clear();
	ok(failures == 0, "%s: %d fresh clients (free backend connections: %d) all succeed, no 08P01 from a "
	   "connection left with an unread ReadyForQuery (%d failed%s%s)",
	   tag.c_str(), n_probes, n_free, failures, first_failure.empty() ? "" : ", first: ", first_failure.c_str());
	ok_proxy_alive(tag);
}

// Three assertions.
static void fetch_case_d(const std::string& tr) {
	const std::string tag = tr + " D (throttle, pause at 100 bytes)";
	auto c = fetch_client();
	if (!c || PQstatus(c.get()) != CONNECTION_OK) diag("%s: client connect failed", tag.c_str());
	const Outcome missing = exec_query(c.get(), "SELECT * FROM no_such_table_t");
	ok(missing.status == PGRES_FATAL_ERROR && missing.sqlstate == "42P01",
	   "%s: returns 42P01 (got %s '%s')", tag.c_str(), PQresStatus(missing.status), missing.sqlstate.c_str());
	ok(select1_ok(c.get()), "%s: the same connection answers SELECT 1 afterwards", tag.c_str());
	c.reset();
	ok_proxy_alive(tag);
}

// Four assertions.
static void fetch_case_e(const std::string& tr) {
	const std::string tag = tr + " E (extended protocol, threshold 1024)";
	auto c = fetch_client();
	if (!c || PQstatus(c.get()) != CONNECTION_OK) diag("%s: client connect failed", tag.c_str());
	const char* params[1] = { "9000" };
	const Outcome err = exec_params(c.get(), "SELECT repeat('x',$1::int)::int", 1, params);
	ok(err.status == PGRES_FATAL_ERROR && err.sqlstate == "22P02",
	   "%s: 9000-byte error returns 22P02 (got %s '%s')", tag.c_str(), PQresStatus(err.status), err.sqlstate.c_str());
	ok(PQstatus(c.get()) == CONNECTION_OK, "%s: the client stays connected", tag.c_str());
	const Outcome one = exec_params(c.get(), "SELECT 1", 0, nullptr);
	ok(one.status == PGRES_TUPLES_OK && one.value == "1",
	   "%s: the next PQexecParams on the same connection succeeds (got %s '%s')",
	   tag.c_str(), PQresStatus(one.status), one.value.c_str());
	c.reset();
	ok_proxy_alive(tag);
}

// One transport's pass: the transport check, cases A to E, and the log check.
static void fetch_pause_pass(size_t t) {
	native_transport_select(t);
	struct BackToPlain { ~BackToPlain() { native_transport_select(0); } } back_to_plain;
	const std::string tr = std::string("[") + native_transport_name() + "]";
	skip_log_to_end(f_proxysql_log);

	ok_native_transport(g_admin, HG, [] { return native_phase_setup(g_admin, HG, true); },
	                    [] { return fetch_client(); }, /*check_client*/ true);

	ScopedVars vars({ "pgsql-threshold_resultset_size", "pgsql-throttle_max_bytes_per_second_to_client",
	                  "pgsql-throttle_ratio_server_to_client" });

	vars.set({ { "pgsql-threshold_resultset_size", THRESHOLD_1024 }, { "pgsql-throttle_max_bytes_per_second_to_client", "0" } });
	fetch_case_a(tr);

	vars.set({ { "pgsql-threshold_resultset_size", DEFAULT_THRESHOLD } });
	fetch_case_b(tr);

	vars.set({ { "pgsql-threshold_resultset_size", THRESHOLD_1024 } });
	fetch_case_c(tr);

	vars.set({ { "pgsql-threshold_resultset_size", DEFAULT_THRESHOLD },
	           { "pgsql-throttle_max_bytes_per_second_to_client", "1000" },
	           { "pgsql-throttle_ratio_server_to_client", "1" } });
	fetch_case_d(tr);

	vars.set({ { "pgsql-threshold_resultset_size", THRESHOLD_1024 }, { "pgsql-throttle_max_bytes_per_second_to_client", "0" } });
	fetch_case_e(tr);

	// Nothing above may have reached an assertion, a bare-ReadyForQuery refusal, a broken-connection
	// teardown or the fail-safe that replaced the assert.
	const auto bad = get_matching_lines(f_proxysql_log,
		"(Assertion|no command outcome|Detected a broken connection|ended without ReadyForQuery)");
	for (size_t i = 0; i < bad.second.size() && i < 5; i++) {
		diag("  log: %.200s", std::get<LINE_MATCH_T::LINE>(bad.second[i]).c_str());
	}
	ok(bad.second.empty(), "%s proxysql.log has no assertion, 'no command outcome', broken-connection "
	   "or fail-safe line (%zu found)", tr.c_str(), bad.second.size());
}

// Per transport: the transport check, cases A 4, B 3, C 4, D 3, E 4, and the log check.
static constexpr int FETCH_PAUSE_CHECKS_PER_TRANSPORT = NATIVE_TRANSPORT_CHECKS + (4 + 3 + 4 + 3 + 4) + 1;
static_assert(NATIVE_TRANSPORT_COUNT == 2, "one fetch-pause scenario per transport");

static constexpr Scenario FETCH_PAUSE_SCENARIOS[] = {
	{ "fetch pause, plain transport", FETCH_PAUSE_CHECKS_PER_TRANSPORT, [] { fetch_pause_pass(0); } },
	{ "fetch pause, TLS on both legs", FETCH_PAUSE_CHECKS_PER_TRANSPORT, [] { fetch_pause_pass(1); } },
};
// Was pgsql-native_error_fetch_pause-t: 40.
static constexpr int FETCH_PAUSE_CHECKS = 40;
static_assert(group_checks(FETCH_PAUSE_SCENARIOS) == FETCH_PAUSE_CHECKS, "fetch pause scenario counts");

// =============================================================================================
// Framer retention: PgSQL_Backend_Msg_Framer::feed() must compact the consumed prefix
// =============================================================================================
//
// feed() must slide the unread tail down and drop the consumed prefix. Without that the prefix
// accumulates for the whole result set. Detection lives in the framer itself, as an invariant that
// holds immediately after the compaction block:
//
//     assert(pos == 0 || pos < len - pos);
//
// It is the exact negation of the compaction condition, so it cannot false-fire, and it trips on
// the first feed after a substantial drain. This scenario's only job is to make sure that code path
// actually RUNS: enable the native protocol, stream a result big enough to need many reads with
// drains in between, and confirm the proxy is still alive and serving afterwards.
//
// So a regression shows up as ProxySQL aborting mid-test, not as a numeric comparison here. The
// first assertion is the liveness check that catches it; the other two then fail as a consequence
// and say so. The assert message in the proxy log names the file, line and expression.
//
// REQUIRES a DEBUG build -- assert() is compiled out of the framer under #ifdef DEBUG, so on a
// release build this degrades to a plain smoke test.

// A DataRow carrying one text column of N chars is 11 + N bytes on the wire. The width is not
// load-bearing here -- it only needs to be wide enough that ~58 MiB streams in a reasonable number
// of rows.
static const int FRAMER_PAYLOAD = 2038;

// Deliberately fixed, not env-tunable. The stream must be large enough to need many reads with
// drains between them, which is what exercises the compaction path the assert guards. Change by
// reviewed edit, not env var.
static const int FRAMER_ROWS = 30000;       // ~58.3 MiB streamed

// Stream one wide result in single-row mode. Single-row mode keeps THIS process small; it does not
// change what ProxySQL does with the backend stream.
static bool stream_wide_result(PGconn* c, long long* out_rows, long long* out_bytes) {
	std::stringstream q;
	// create_new_connection=1 forces a fresh backend connection, which is what the ConnOK check
	// below relies on. Needs query_digests on -- see the scenario. If it ever stops working the
	// query runs on a pooled connection and ConnOK does not move.
	q << "/* create_new_connection=1 */ "
	  << "SELECT repeat('x', " << FRAMER_PAYLOAD << ") FROM generate_series(1," << FRAMER_ROWS << ")";
	if (!PQsendQuery(c, q.str().c_str())) return false;
	PQsetSingleRowMode(c);
	long long rows = 0, bytes = 0;
	bool all_ok = true;
	PGresult* r;
	while ((r = PQgetResult(c)) != nullptr) {
		const ExecStatusType st = PQresultStatus(r);
		if (st == PGRES_SINGLE_TUPLE) { rows++; bytes += PQgetlength(r, 0, 0); }
		else if (st != PGRES_TUPLES_OK) all_ok = false;
		PQclear(r);
	}
	*out_rows = rows;
	*out_bytes = bytes;
	return all_ok;
}

static constexpr Scenario FRAMER_SCENARIOS[] = {
	// native path reachable + volume sanity + proxy survived
	{ "framer retention: stream ~58 MiB on the native path", 3, [] {
		phase(true);
		// Force the whole precondition set, not just the native switch. The create_new_connection
		// hint is parsed from the query's first comment, and first_comment is only extracted inside
		// `if (query_digests)` (Query_Processor.cpp, query_parser_init); first_comment_parsing=0
		// disables annotation parsing outright. With either off the hint silently does nothing. Set
		// here because the harness reloads variables from disk before every test, so a group config
		// could otherwise disarm it.
		ScopedVars vars({ "pgsql-query_digests", "pgsql-query_processor_first_comment_parsing" });
		vars.set({ { "pgsql-query_digests", "true" }, { "pgsql-query_processor_first_comment_parsing", "3" } });

		auto c = native_client_conn(10);
		require(c && PQstatus(c.get()) == CONNECTION_OK,
		        std::string("client connection failed: ") + (c ? PQerrorMessage(c.get()) : "null"));

		const long long conn_ok_before = conn_ok();

		long long rows = 0, bytes = 0;
		const bool streamed = stream_wide_result(c.get(), &rows, &bytes);

		// Liveness FIRST, and it is the headline. If the framer retained consumed bytes, the assert
		// in feed() has already aborted ProxySQL, so a dead proxy here IS the signal -- not an
		// infrastructure problem. Reporting it first matters: the crash also makes the two checks
		// below fail, and without this line those read like a broken query rather than a memory
		// defect.
		auto probe = native_client_conn(10);
		const bool alive = probe && PQstatus(probe.get()) == CONNECTION_OK && pg_scalar(probe.get(), "SELECT 1") == "1";
		probe.reset();

		const long long want_bytes = (long long)FRAMER_ROWS * FRAMER_PAYLOAD;

		if (!alive) {
			diag("ProxySQL is GONE after streaming. The framer invariant "
			     "assert(pos == 0 || pos < len - pos) in PgSQL_Backend_Msg_Framer::feed() "
			     "aborted the process: consumed bytes were not reclaimed.");
			diag("Confirm with: docker logs <proxysql container> | grep Assertion");
			diag("The two checks below could not be evaluated and fail as a consequence, "
			     "not as separate defects.");
		}

		ok(alive,
		   "ProxySQL survived streaming %.1f MiB on the native path "
		   "[feed() must compact the consumed prefix; a crash here means it did not]",
		   (double)want_bytes / (1024.0 * 1024.0));

		// Volume: a query that silently failed streams nothing, leaves the framer untouched, and
		// would make the check above pass for the wrong reason.
		ok(streamed && rows == (long long)FRAMER_ROWS && bytes == want_bytes,
		   "streamed the expected volume: %lld/%d rows, %lld/%lld payload bytes%s",
		   rows, FRAMER_ROWS, bytes, want_bytes,
		   alive ? "" : "  <-- truncated because ProxySQL aborted mid-stream");

		// The stream must have gone through the NATIVE path, or the framer was never fed and the
		// assert had nothing to guard. create_new_connection=1 forces a fresh backend connection,
		// so ConnOK must rise, and native mode was on when it was created, so that connection
		// latched native.
		const long long conn_ok_after = alive ? conn_ok() : -1;
		const std::string how = alive
			? " (ConnOK " + std::to_string(conn_ok_before) + " -> " + std::to_string(conn_ok_after) + "), so the framer was exercised"
			: std::string("  <-- unreadable because ProxySQL aborted; admin is gone");
		ok(alive && conn_ok_before >= 0 && conn_ok_after > conn_ok_before,
		   "stream ran on a NEW backend connection created under native mode%s", how.c_str());
	} },
};
// Was pgsql-native_framer_retention-t: 3.
static constexpr int FRAMER_CHECKS = 3;
static_assert(group_checks(FRAMER_SCENARIOS) == FRAMER_CHECKS, "framer scenario counts");

// =============================================================================================
// Portal Close after a query cache hit (#6412) -- crash reproducers, so they run LAST
// =============================================================================================
//
// BUG UNDER TEST
// Native backend-protocol mode supports protocol-level named portals. The named-portal Close branch
// in PgSQL_Session::handle_post_sync_close_message() routes to the portal's connection via
// `previous_hostgroup` and guards it with
//     assert(previous_hostgroup != -1); // a registered portal implies a prior Bind set this
// That premise is false: `previous_hostgroup` is "hostgroup of the LAST request" (RequestEnd()),
// and a simple-query cache hit with `transaction_persistent_hostgroup == -1` sets
// `current_hostgroup = -1` and then calls RequestEnd(), so `previous_hostgroup` becomes -1 while the
// named portal is still registered (its txn is still open: ReadyForQuery 'T', the portal registry
// is only cleared at an 'I' boundary). include/proxysql.h #undef's NDEBUG, so the assert is live in
// every build: the whole process aborts.
//
// FIX UNDER TEST (#6412, temporary): when previous_hostgroup is -1, or the backend attached there is
// not the connection that bound the portal, the Close evicts the registry entry and synthesizes
// CloseComplete locally (same path as a Close of an unregistered portal) instead of aborting. The
// backend portal itself is not closed by the round-trip; protocol portals are never holdable, so it
// is released when the transaction ends. Routing the Close to the portal's own hostgroup is
// follow-up work; once it lands, case C should also prove that the backend (not the registry)
// answers the later Execute.
//
// Preconditions for the crash (all non-default except native mode):
//   - pgsql-use_native_backend_protocol=true,
//   - pgsql_users.transaction_persistent=0 for the client user,
//   - a pgsql_query_rules row with cache_ttl>0 matching a simple 'Q' statement that the client
//     sends inside the transaction,
//   - Close('P', name) is the FIRST routed message of the cycle after the hit.
//
// CASES (the crash cases run LAST because they kill ProxySQL when the bug is present):
//   A  control, transaction_persistent=1 -- the txn pins the hostgroup, the cache hit leaves
//      current/previous_hostgroup alone. Must pass.
//   B  transaction_persistent=0, resume Execute(C_1) after the cache hit. Goes through the query
//      processor (exec_qp), so it does not hit the assert.
//   C  CRASH REPRO: transaction_persistent=0, standalone Close('P','C_1')+Sync after the cache hit.
//      Expect a local CloseComplete + Z{T}, the proxy alive, the registry entry gone
//      (Execute(C_1) -> 34000) and ROLLBACK -> Z{I}.
//   D  pgJDBC frame shape: Close('P','C_1') + Parse/Bind/Execute(unnamed) + Sync in one frame after
//      the cache hit (same root cause). If case C already killed the proxy, D's checks are reported
//      as failed (swap C and D in the table to exercise D alone against a buggy build).
//
// Every case asserts that the cache hit ACTUALLY happened (stats_pgsql_global.Query_Cache_count_GET_OK
// delta >= 1) so the test cannot pass vacuously, and every crash case checks liveness afterwards
// (fresh admin SELECT 1, ProxySQL_Uptime monotonic, no assertion line in the proxysql log).
//
// Raw wire via pg_lite_client: libpq cannot emit named portals.

static const int PC_RULE_ID = 60001;
static const char* PC_MARKER_QUERY = "SELECT 'proxysql_qc_named_portal_marker' AS v";
static const char* PC_PORTAL_QUERY = "SELECT g FROM generate_series(1,5) g";

static long long cache_hits(PGconn* admin) { return pg_stat_global(admin, "Query_Cache_count_GET_OK"); }
static long long uptime(PGconn* admin) { return pg_stat_global(admin, "ProxySQL_Uptime"); }

static void set_txn_persistent(int v) {
	require(pg_exec_ok(g_admin, "UPDATE pgsql_users SET transaction_persistent=" + std::to_string(v)
			+ " WHERE username=" + sql_literal(cl.pgsql_root_username))
		&& pg_exec_ok(g_admin, "LOAD PGSQL USERS TO RUNTIME"),
		"set transaction_persistent=" + std::to_string(v) + " failed");
}

// A raw client to the proxy; a failure to connect aborts the case.
static std::unique_ptr<PgConnection> pc_connect() {
	try {
		auto c = std::make_unique<PgConnection>(8000);
		c->connect(cl.pgsql_host, cl.pgsql_port, "postgres", cl.pgsql_root_username, cl.pgsql_root_password);
		return c;
	} catch (const PgException& e) {
		throw ScenarioAbort(std::string("cannot connect to proxy (") + e.what() + ")");
	}
}

// Compact message-type trace until (and including) ReadyForQuery: ParameterStatus dropped,
// ErrorResponse -> "E{C=<sqlstate>}", ReadyForQuery -> "Z{<txn status>}", everything else -> its
// type byte.
static std::string collect_types(PgConnection& c) {
	std::string out;
	char type;
	std::vector<uint8_t> buf;
	while (true) {
		c.readMessage(type, buf);
		switch (type) {
		case 'S': break;
		case 'N': break;
		case 'E': out += "E{C=" + error_field(buf, 'C') + "}"; break;
		case 'Z': out += std::string("Z{") + (buf.empty() ? '?' : (char)buf[0]) + "}"; break;
		default: out += type; break;
		}
		if (type == 'Z') break;
	}
	return out;
}

// Run one frame; on exception (EOF/reset/timeout -> proxy died) return "EXC: <what>" so the caller
// records it as a mismatch.
template <typename F>
static std::string pc_frame(PgConnection& c, F send) {
	try {
		send();
		return collect_types(c);
	} catch (const PgException& e) {
		return std::string("EXC: ") + e.what();
	}
}

// Liveness after a (potential) crash: fresh admin SELECT 1, uptime monotonic, no assertion line in
// the proxysql log. 3 ok() calls.
static void liveness_checks(const char* tag, long long uptime_before) {
	PGConnPtr a = pg_connect(pg_admin_opts(cl).connect_timeout(5));
	const bool admin_ok = a && PQstatus(a.get()) == CONNECTION_OK && pg_scalar(a.get(), "SELECT 1") == "1";
	ok(admin_ok, "[%s] liveness: fresh admin connection runs SELECT 1%s%s", tag,
	   admin_ok ? "" : " -- ", admin_ok ? "" : (a ? PQerrorMessage(a.get()) : "null conn"));
	const long long up_after = admin_ok ? uptime(a.get()) : -1;
	ok(admin_ok && uptime_before > 0 && up_after >= uptime_before,
	   "[%s] liveness: ProxySQL_Uptime monotonic (no crash/restart): %lld -> %lld", tag, uptime_before, up_after);
	const std::string re = ".*Assertion.*previous_hostgroup != -1.*";
	std::vector<line_match_t> m = get_matching_lines(f_proxysql_log, re).second;
	if (m.empty()) {
		// give the abort message a moment to be flushed to the log
		usleep(500000);
		m = get_matching_lines(f_proxysql_log, re).second;
	}
	for (const auto& lm : m) diag("[%s] proxysql log: %s", tag, std::get<LINE_MATCH_T::LINE>(lm).c_str());
	ok(m.empty(), "[%s] proxysql log has no 'Assertion ... previous_hostgroup != -1' line (found %zu)", tag, m.size());
}

// F0 (populate cache), F1 BEGIN, F2 Parse s1 / Bind C_1 / Execute(C_1,2) / Sync, F3 marker query
// (cache hit). Emits ONE ok(): the cache-hit precondition + the setup frames' shape.
static void setup_portal_and_cache_hit(PgConnection& c, const char* tag) {
	const std::string f0 = pc_frame(c, [&] { c.execute(PC_MARKER_QUERY); });
	const std::string f1 = pc_frame(c, [&] { c.execute("BEGIN"); });
	const std::string f2 = pc_frame(c, [&] {
		c.prepareStatement("s1", PC_PORTAL_QUERY, false);
		c.bindStatement("s1", "C_1", {}, {}, false);
		c.executePortal("C_1", 2, false);
		c.sendSync();
	});
	const long long hits_before = cache_hits(g_admin);
	const std::string f3 = pc_frame(c, [&] { c.execute(PC_MARKER_QUERY); });
	const long long hits_after = cache_hits(g_admin);
	const bool shape = (f0 == "TDCZ{I}" && f1 == "CZ{T}" && f2 == "12DDsZ{T}" && f3 == "TDCZ{T}");
	const bool hit = (hits_before >= 0 && hits_after >= hits_before + 1);
	ok(shape && hit,
	   "[%s] precondition: named portal C_1 open in txn, then marker query served from cache "
	   "(GET_OK %lld -> %lld) -- F0='%s' F1='%s' F2='%s' F3='%s'",
	   tag, hits_before, hits_after, f0.c_str(), f1.c_str(), f2.c_str(), f3.c_str());
}

// Cleartext frontend auth (pg_lite_client -> proxy), native mode + fresh native pool, caching rule
// on the marker literal only (match_pattern, NOT '^SELECT', so the portal's Parse is not matched).
// This group runs last, so nothing after it depends on these settings.
static void portal_close_setup() {
	require(pg_set_admin_var(g_admin, "pgsql-authentication_method", "1"), "could not set pgsql-authentication_method=1");
	phase(true);
	// The rule id is dedicated to this test; do not delete someone else's rule.
	require(pg_scalar(g_admin, "SELECT COUNT(*) FROM pgsql_query_rules WHERE rule_id=" + std::to_string(PC_RULE_ID)) == "0",
	        "pgsql_query_rules already has rule_id=" + std::to_string(PC_RULE_ID) + "; refusing to overwrite it");
	require(pg_exec_ok(g_admin, "INSERT INTO pgsql_query_rules (rule_id,active,match_pattern,cache_ttl,apply) VALUES ("
			+ std::to_string(PC_RULE_ID) + ",1,'proxysql_qc_named_portal_marker',60000,1)")
		&& pg_exec_ok(g_admin, "LOAD PGSQL QUERY RULES TO RUNTIME")
		&& pg_exec_ok(g_admin, "PROXYSQL FLUSH PGSQL QUERY CACHE"),
		"admin setup failed");
}

static constexpr Scenario PORTAL_CLOSE_SCENARIOS[] = {
	// Case A: control, transaction_persistent=1.
	{ "A persistent=1 Close after cache hit", 4, [] {
		const char* tag = "A persistent=1 Close after cache hit";
		set_txn_persistent(1);
		auto c = pc_connect();
		const long long up0 = uptime(g_admin);
		setup_portal_and_cache_hit(*c, tag);
		const std::string f4 = pc_frame(*c, [&] { c->closePortal("C_1", false); c->sendSync(); });
		ok(f4 == "3Z{T}", "[%s] Close('P','C_1')+Sync -> CloseComplete, Z{T}: got '%s'", tag, f4.c_str());
		const std::string f5 = pc_frame(*c, [&] { c->executePortal("C_1", 0, false); c->sendSync(); });
		const std::string f6 = pc_frame(*c, [&] { c->execute("ROLLBACK"); });
		// SQLSTATE only: the ReadyForQuery status after this locally synthesized registry-miss 34000
		// is a separate issue, #6424 (PostgreSQL reports 'E' inside a txn; ProxySQL's
		// generate_error_packet() always writes 'I'), not this bug.
		if (f5 != "E{C=34000}Z{E}")
			diag("[%s] NOTE: Execute(closed portal) in txn -> '%s' (PostgreSQL would send 'E{C=34000}Z{E}')", tag, f5.c_str());
		ok(f5.rfind("E{C=34000}Z{", 0) == 0 && f6 == "CZ{I}",
		   "[%s] portal really closed (Execute -> 34000) and ROLLBACK -> Z{I}: got '%s' / '%s'", tag, f5.c_str(), f6.c_str());
		const long long up1 = uptime(g_admin);
		ok(up0 > 0 && up1 >= up0, "[%s] ProxySQL_Uptime monotonic: %lld -> %lld", tag, up0, up1);
		try { c->disconnect(); } catch (...) {}
	} },
	// Case B: transaction_persistent=0, resume Execute(C_1) after the cache hit.
	{ "B persistent=0 resume Execute after cache hit", 3, [] {
		const char* tag = "B persistent=0 resume Execute after cache hit";
		set_txn_persistent(0);
		auto c = pc_connect();
		skip_log_to_end(f_proxysql_log);
		const long long up0 = uptime(g_admin);
		setup_portal_and_cache_hit(*c, tag);
		const std::string f4 = pc_frame(*c, [&] { c->executePortal("C_1", 2, false); c->sendSync(); });
		const std::string f5 = pc_frame(*c, [&] { c->execute("ROLLBACK"); });
		ok(f4 == "DDsZ{T}" && f5 == "CZ{I}",
		   "[%s] Execute(C_1,2) resumes rows 3,4 -> 'DDsZ{T}', ROLLBACK -> 'CZ{I}': got '%s' / '%s'", tag, f4.c_str(), f5.c_str());
		const long long up1 = uptime(g_admin);
		ok(up0 > 0 && up1 >= up0, "[%s] ProxySQL_Uptime monotonic: %lld -> %lld", tag, up0, up1);
		try { c->disconnect(); } catch (...) {}
	} },
	// Case C: CRASH REPRO. transaction_persistent=0, standalone Close('P','C_1').
	{ "C persistent=0 standalone Close after cache hit", 7, [] {
		const char* tag = "C persistent=0 standalone Close after cache hit";
		set_txn_persistent(0);
		auto c = pc_connect();
		skip_log_to_end(f_proxysql_log);
		const long long up0 = uptime(g_admin);
		setup_portal_and_cache_hit(*c, tag);
		diag("[%s] sending Close('P','C_1') + Sync (asserts previous_hostgroup != -1 when buggy)", tag);
		const std::string f4 = pc_frame(*c, [&] { c->closePortal("C_1", false); c->sendSync(); });
		ok(f4 == "3Z{T}", "[%s] Close('P','C_1')+Sync -> CloseComplete, Z{T}: got '%s'", tag, f4.c_str());
		liveness_checks(tag, up0);
		const std::string f5 = pc_frame(*c, [&] { c->executePortal("C_1", 0, false); c->sendSync(); });
		// The temporary fix completes this Close locally, so the 34000 comes from the registry
		// miss, not from the backend. SQLSTATE only, see case A.
		ok(f5.rfind("E{C=34000}Z{", 0) == 0, "[%s] portal evicted: Execute(C_1) -> 34000: got '%s'", tag, f5.c_str());
		const std::string f6 = pc_frame(*c, [&] { c->execute("ROLLBACK"); });
		ok(f6 == "CZ{I}", "[%s] ROLLBACK -> 'CZ{I}': got '%s'", tag, f6.c_str());
		try { c->disconnect(); } catch (...) {}
	} },
	// Case D: pgJDBC frame shape. Close('P','C_1') + unnamed Parse/Bind/Execute + Sync. If case C
	// killed the proxy, the driver's admin check reopens the admin connection or fails this case.
	{ "D persistent=0 pgJDBC Close+Parse/Bind/Execute frame after cache hit", 6, [] {
		const char* tag = "D persistent=0 pgJDBC Close+Parse/Bind/Execute frame after cache hit";
		set_txn_persistent(0);
		auto c = pc_connect();
		skip_log_to_end(f_proxysql_log);
		const long long up0 = uptime(g_admin);
		setup_portal_and_cache_hit(*c, tag);
		diag("[%s] sending Close('P','C_1') + Parse/Bind/Execute(unnamed) + Sync", tag);
		const std::string f4 = pc_frame(*c, [&] {
			c->closePortal("C_1", false);
			c->prepareStatement("", "SELECT 1", false);
			c->bindStatement("", "", {}, {}, false);
			c->executePortal("", 0, false);
			c->sendSync();
		});
		ok(f4 == "312DCZ{T}", "[%s] frame -> '312DCZ{T}': got '%s'", tag, f4.c_str());
		liveness_checks(tag, up0);
		const std::string f6 = pc_frame(*c, [&] { c->execute("ROLLBACK"); });
		ok(f6 == "CZ{I}", "[%s] ROLLBACK -> 'CZ{I}': got '%s'", tag, f6.c_str());
		try { c->disconnect(); } catch (...) {}
	} },
};
// Was pgsql-native_portal_close_after_cache_hit-t: A 4, B 3, C 7, D 6.
static constexpr int PORTAL_CLOSE_CHECKS = 20;
static_assert(group_checks(PORTAL_CLOSE_SCENARIOS) == PORTAL_CLOSE_CHECKS, "portal Close scenario counts");

// =============================================================================================
// main
// =============================================================================================

static const ScenarioGroup GROUPS[] = {
	{ "named portals", named_portals_setup, nullptr, NAMED_PORTAL_SCENARIOS, std::size(NAMED_PORTAL_SCENARIOS) },
	{ "batching", batch_setup, nullptr, BATCH_SCENARIOS, std::size(BATCH_SCENARIOS) },
	{ "COPY FROM STDIN in a unit", copy_in_sync_setup, copy_in_sync_teardown, COPY_IN_SYNC_SCENARIOS, std::size(COPY_IN_SYNC_SCENARIOS) },
	{ "orphaned Sync", orphaned_sync_setup, orphaned_sync_teardown, ORPHANED_SYNC_SCENARIOS, std::size(ORPHANED_SYNC_SCENARIOS) },
	{ "fetch pause", nullptr, nullptr, FETCH_PAUSE_SCENARIOS, std::size(FETCH_PAUSE_SCENARIOS) },
	{ "framer retention", nullptr, nullptr, FRAMER_SCENARIOS, std::size(FRAMER_SCENARIOS) },
	// Crash reproducers LAST: they abort ProxySQL while the bug is present.
	{ "portal Close after a cache hit", portal_close_setup, nullptr, PORTAL_CLOSE_SCENARIOS, std::size(PORTAL_CLOSE_SCENARIOS) },
};

static constexpr int TOTAL_CHECKS = NAMED_PORTAL_CHECKS + BATCH_CHECKS + COPY_IN_SYNC_CHECKS + ORPHANED_SYNC_CHECKS
	+ FETCH_PAUSE_CHECKS + FRAMER_CHECKS + PORTAL_CLOSE_CHECKS;

int main(int, char**) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}
	// A crash closes the proxy socket under us; writing to it must surface as a PgException
	// (recorded as a failed check), not kill the test with SIGPIPE.
	signal(SIGPIPE, SIG_IGN);

	int total = 0;
	for (const auto& g : GROUPS) total += group_checks(g);
	if (total != TOTAL_CHECKS) diag("BUG in this test: the groups add up to %d, TOTAL_CHECKS is %d", total, TOTAL_CHECKS);
	plan(total);
	for (const auto& g : GROUPS) diag("plan: %-32s %3d", g.name, group_checks(g));

	g_admin_conn = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10));
	g_admin = g_admin_conn.get();
	if (!g_admin || PQstatus(g_admin) != CONNECTION_OK)
		BAIL_OUT("cannot reach the admin interface: %s", g_admin ? PQerrorMessage(g_admin) : "null");
	// ensure_admin() may replace the admin connection: drain on the one open at exit.
	pg_pool_cleanup_t pool_cleanup([] { return g_admin; }, { 0, 1 });  // final pool cleanup when main() returns

	const std::string log_path = get_env("REGULAR_INFRA_DATADIR") + "/proxysql.log";
	if (open_file_and_seek_end(log_path, f_proxysql_log) != EXIT_SUCCESS)
		BAIL_OUT("cannot open the ProxySQL log at %s", log_path.c_str());

	if (!pgsql_native_supported(g_admin)) {
		skip(total, "native backend protocol is unavailable in this tier");
		return exit_status();
	}

	g_tag = std::to_string(getpid()) + "_" + std::to_string(time(nullptr) % 100000);
	g_be_conn = pg_connect(pg_server_opts(cl).dbname(cl.pgsql_username).sslmode("disable"));
	g_be = g_be_conn.get();
	if (!g_be || PQstatus(g_be) != CONNECTION_OK) {
		diag("no direct connection to PostgreSQL: %s", g_be ? PQerrorMessage(g_be) : "null");
		g_be = nullptr;
	}

	for (const auto& g : GROUPS) run_group(g);

	return exit_status();
}
