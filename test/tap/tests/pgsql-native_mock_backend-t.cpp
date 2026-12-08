/**
 * @file pgsql-native_mock_backend-t.cpp
 * @brief The native backend protocol against backends a real PostgreSQL cannot imitate: a
 *        scriptable mock server (pgsql_mock_backend.h), plus the pool-lifetime scenarios that
 *        need a connection killed or re-encrypted under ProxySQL's feet.
 *
 * Every other native-path test uses a healthy PostgreSQL as its oracle, which leaves the error
 * surface untested: a real PostgreSQL never sends a malformed frame, never forges a SCRAM
 * signature, never advertises only SCRAM-SHA-256-PLUS on a plaintext connection, never holds a
 * whole extended-query unit until its Sync, and never disappears in the middle of a result. The
 * mock does all of that. ONE mock listener serves the whole file: it is registered once in
 * hostgroup MOCK_HG (one host:port row, never deleted) and re-scripted per case. Between cases
 * the hostgroup's pool is drained (mock_reset()), so every case runs its own script on a new
 * backend connection.
 *
 * SCENARIO GROUPS, in the order they run
 * --------------------------------------
 * Harness self-test (8). The mock itself, judged by libpq as an independent oracle, before any
 *   verdict is passed on ProxySQL: a broken fixture would make every verdict below meaningless.
 *
 * SCRAM mechanism matrix (7). Which SASL mechanism the native path picks across offered
 *   mechanisms x backend TLS, read from the SASLInitialResponse the mock records. Proves the
 *   upgrade to SCRAM-SHA-256-PLUS (channel binding) over TLS, and that the rows the native path
 *   cannot complete are refused in place.
 *
 * Named portals (15). A native extended-query unit using named portals reaches the backend whole,
 *   ending in its Sync, before ProxySQL waits for any reply; plus three failure shapes inside a
 *   transaction.
 *
 * Send failure on a pooled connection, mock half (5) and real-backend half (7). A pooled native
 *   connection whose send() fails is destroyed and the query retried, not handed back to the pool
 *   (issue #6409): RST while pooled (mock), FIN while pooled then an 8 MiB simple Query, and the
 *   same on the extended-query path (real PostgreSQL, hostgroup 0).
 *
 * TLS pool reuse (36). A pooled native TLS backend connection keeps its encryption when a
 *   different client session picks it up, across backend use_ssl x client sslmode, with use_ssl
 *   flipped under a warm connection, and under churn. Real PostgreSQL, hostgroup SSL_HG.
 *
 * Hostile backend (5 connect-phase TLS + 6 encrypted transport + 18 auth + 26 result + 1 final pool
 *   check + 1 last case). ProxySQL must survive every hostile byte stream: stay alive, keep serving
 *   the real backend, and strand no connection. Case R23 can wedge a worker thread on unfixed code,
 *   so it is the last thing the file does.
 *
 * Replaces pgsql-native_hostile_backend-t, pgsql-native_scram_mechanism-t,
 * pgsql-native_mock_backend-t (extq named portals mock), pgsql-native_mock_backend-t (send failure pool) and
 * pgsql-native_mock_backend-t (ssl pool reuse).
 *
 * CONFIGURATION
 * -------------
 * Only the runtime configuration in memory is changed (LOAD ... TO RUNTIME), never the
 * configuration on disk, and no server row is ever removed: the harness reloads the configuration
 * before every test. A pool is emptied with pg_pool_drain() (OFFLINE_SOFT, wait, back ONLINE), and
 * native_enable_fast_drain() makes that take about a second (not during the hostile cases: see main()). Settings a scenario changes that a
 * LATER scenario of this file would trip over are put back by that scenario (see each one).
 *
 * The mock needs two preconditions, set once for the whole file. A backend that breaks handshakes
 * on purpose trips two mechanisms that would take it out of rotation before most cases run: the
 * Monitor shuns non-responsive servers and probes with libpq, which every hostile handshake
 * defeats; and pgsql-shun_on_failures defaults to 5, while this file contains far more deliberate
 * failures. So the monitor is disabled and shun_on_failures raised.
 *
 * INFRA
 * -----
 * legacy-g1 (docker-pgsql16-single). The mock listens inside the test-runner container, which
 * shares the Docker network with ProxySQL, and is registered by its runtime-discovered IP.
 */
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <sys/select.h>
#include <unistd.h>
#include <vector>

#include "libpq-fe.h"
#include "pg_lite_client.h"  // raw frontend messages (MUST precede utils.h: mysql.h clash)
#include "pgsql_mock_backend.h"
#include "pgsql_raw_client.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "pgsql_native_tier.h"
#include "pgsql-native_transport.h"

CommandLine cl;

// ============================================================================================
//  Assertion counts. plan() is their sum; each scenario group emits exactly its count, and a
//  group that cannot run (or stops early) emits the rest as failed assertions with the reason.
// ============================================================================================

static const int PLAN_SELFTEST          = 6 + 2;  // mock judged by libpq: 6 generic + 2 SCRAM
static const int PLAN_SCRAM_MATRIX      = 7;      // one per matrix row
static const int PLAN_PORTALS           = 15;     // M0-M3, M5: 2 each; M4: 1; M6, M7: 2 each
static const int PLAN_SENDFAIL_MOCK     = 5;      // phase 1
static const int SSL_A_PER_COMBO        = 7;
static const int SSL_COMBO_COUNT        = 4;      // == size of SSL_COMBOS, checked at compile time
static const int PLAN_SSL_REUSE         = SSL_COMBO_COUNT * SSL_A_PER_COMBO + 3 + 4 + 1;  // A, B, D, alive
static const int PLAN_SENDFAIL_REAL     = 1 + 3 + 3;  // direct connection, phase 2, phase 3
static const int PLAN_HOSTILE_CONNECT   = 5;      // C1-C5
static const int PLAN_HOSTILE_TLS       = 6;      // T1-T6
static const int PLAN_HOSTILE_AUTH      = 18;     // A1-A18
static const int PLAN_HOSTILE_RESULT    = 26;     // R1-R27 minus R17 and R23, plus R18's row count
static const int PLAN_HOSTILE_FINAL     = 1;
static const int PLAN_HOSTILE_R23       = 1;

static const int PLAN_TOTAL =
	PLAN_SELFTEST + PLAN_SCRAM_MATRIX + PLAN_PORTALS + PLAN_SENDFAIL_MOCK + PLAN_SSL_REUSE
	+ PLAN_SENDFAIL_REAL + PLAN_HOSTILE_CONNECT + PLAN_HOSTILE_TLS + PLAN_HOSTILE_AUTH
	+ PLAN_HOSTILE_RESULT + PLAN_HOSTILE_FINAL + PLAN_HOSTILE_R23;

// ============================================================================================
//  Fixture state
// ============================================================================================

// The mock's hostgroup and user, kept away from the real backend's hostgroup 0 so a shunned or
// broken mock cannot affect normal traffic.
static const int MOCK_HG = 47;
static const char* MOCK_USER = "native_mock_user";
static const char* MOCK_PASS = "native_mock_pw";
static const int MOCK_MAX_CONNS = 4;
static const int DRAIN_TIMEOUT_MS = 15000;

static PGConnPtr g_admin { nullptr, &PQfinish };
static PGconn* admin() { return g_admin.get(); }

static PgSQL_Mock_Backend* g_mock = nullptr;
static PgSQL_Mock_Backend& mock() { return *g_mock; }
static bool g_mock_listening = false;   // enough for the self-test, which talks to it directly
static bool g_mock_ready = false;       // listening AND registered in pgsql_servers / pgsql_users
static std::string g_mock_problem;

// pgsql-ping_interval_server_msec as loaded from the configuration, before fast drain lowered it.
static std::string g_ping_interval_orig = "10000";

// Why the running scenario group stopped early; reported on its remaining assertions.
static std::string g_abort;

enum class Needs { NOTHING, MOCK_LISTENING, MOCK_READY };

/**
 * Runs one scenario group and guarantees it accounts for exactly @p planned assertions: when it
 * cannot run, or stops early (setting g_abort), the missing ones are emitted as failures carrying
 * the reason, so one broken scenario does not take the rest of the file with it.
 */
static void run_scenario(const char* name, int planned, Needs needs, void (*fn)()) {
	const int start = tests_last();
	g_abort.clear();
	diag("======== %s (%d assertions) ========", name, planned);
	if (needs == Needs::MOCK_LISTENING && !g_mock_listening) {
		g_abort = "mock backend unavailable: " + g_mock_problem;
	} else if (needs == Needs::MOCK_READY && !g_mock_ready) {
		g_abort = "mock backend unavailable: " + g_mock_problem;
	} else {
		fn();
	}
	const int done = tests_last() - start;
	for (int i = done; i < planned; i++) {
		ok(false, "%s: not run -- %s", name, g_abort.empty() ? "the scenario stopped early" : g_abort.c_str());
	}
	if (done > planned) {
		diag("%s emitted %d assertions, %d planned: fix its PLAN_ constant", name, done, planned);
	}
}

// ============================================================================================
//  Shared helpers
// ============================================================================================

// libpq errors arrive multi-line; TAP assertion text is one line per assertion.
static std::string one_line(std::string e) {
	for (char& ch : e) if (ch == '\n' || ch == '\r') ch = ' ';
	while (!e.empty() && e.back() == ' ') e.pop_back();
	return e;
}

static bool is_connected(const PGConnPtr& c) { return c && PQstatus(c.get()) == CONNECTION_OK; }

static long long ms_since(std::chrono::steady_clock::time_point t0) {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
}

// Polls a condition instead of sleeping. False if it never became true within the budget, so the
// caller can report it rather than silently continue.
static bool wait_until(const std::function<bool()>& cond, int timeout_ms = 5000, int poll_ms = 50) {
	for (int waited = 0; waited <= timeout_ms; waited += poll_ms) {
		if (cond()) return true;
		usleep(poll_ms * 1000);
	}
	return false;
}

/**
 * pgsql-ping_interval_server_msec paces ProxySQL's idle-connection pass, which both closes the
 * connections a drain waits for AND pings every pooled connection idle longer than the interval.
 * native_enable_fast_drain() lowers it to 1000 ms for the whole file, so drains take about a second.
 *
 * The send-failure scenarios need the opposite: a dead connection that sits in the free pool
 * UNNOTICED until a client's query is written to it. With a 1 s pass, a ping finds it first and
 * destroys it, and the query is then served by a new connection -- passing while the send failure
 * under test never happens. So they run their critical window with the configured interval. The
 * hostile cases need it too, for their whole run: see main().
 */
static bool set_idle_pass(bool fast) {
	return fast ? native_enable_fast_drain(admin())
	            : pg_set_admin_var(admin(), "pgsql-ping_interval_server_msec", g_ping_interval_orig);
}

// --------------------------------------------------------------------------------- the mock

// AuthenticationOk + ParameterStatus x2 + BackendKeyData + ReadyForQuery('I'): what leaves the mock
// ready for a query. The same bytes pgmb_script_accept_trust() sends, as a string, because scripts
// need it after a SCRAM or TLS exchange too.
static std::string accepted_handshake() {
	return pgmb_auth_ok() +
	       pgmb_parameter_status("server_version", "16.2") +
	       pgmb_parameter_status("client_encoding", "UTF8") +
	       pgmb_backend_key_data(4242, 987654321) +
	       pgmb_ready_for_query('I');
}

// Next connections run @p script, and the counters start from zero.
static void mock_arm(const std::vector<Step>& script) {
	mock().set_script(script);
	mock().reset_stats();
}

/**
 * Gives the next case a fresh mock connection, with the row's use_ssl / max_connections set as the
 * case needs them.
 *
 * Without this, cases are not independent: a case whose handshake SUCCEEDS leaves a connection in
 * the pool, and the next case may be served from it instead of opening a new one -- so the next
 * case's script never runs and its result describes the previous case's connection. Relying on the
 * mock closing each connection would leave that to timing.
 *
 * The pool is drained with pg_pool_drain(): OFFLINE_SOFT, wait for the connections to close, back
 * ONLINE. Passing through OFFLINE_SOFT also clears a SHUNNED status: the hostile auth cases trip the
 * shun threshold, which is min(shun_on_failures, connect_retries_on_failure + 1) = 11, so raising
 * shun_on_failures alone cannot prevent it, and the shun lasts shun_recovery_time_sec = 10 s. A case
 * run inside that window fails with "Hostgroup has no servers available", which reads exactly like a
 * regression but is not one.
 */
static bool mock_reset(int use_ssl, int max_conns = MOCK_MAX_CONNS) {
	const bool set = pg_exec_ok(admin(), "UPDATE pgsql_servers SET use_ssl=" + std::to_string(use_ssl)
			+ ", max_connections=" + std::to_string(max_conns) + " WHERE hostgroup_id=" + std::to_string(MOCK_HG))
		&& pg_exec_ok(admin(), "LOAD PGSQL SERVERS TO RUNTIME");
	const bool drained = set && pg_pool_drain(admin(), MOCK_HG, DRAIN_TIMEOUT_MS) == 0;
	usleep(150000);
	if (!drained) diag("mock hostgroup %d: could not apply use_ssl=%d / max_connections=%d and drain the pool",
	                   MOCK_HG, use_ssl, max_conns);
	return drained;
}

// A plaintext client connection to ProxySQL as the mock's user, or null with the reason in @p err.
static PGConnPtr mock_client(std::string& err) {
	PGConnPtr c = pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, MOCK_USER, MOCK_PASS)
		.dbname("postgres").sslmode("disable").connect_timeout(10).no_notices());
	if (!is_connected(c)) {
		err = c ? PQerrorMessage(c.get()) : "null conn";
		return PGConnPtr { nullptr, &PQfinish };
	}
	return c;
}

/**
 * Drives one query through ProxySQL at the mock hostgroup. True if the client got a usable answer;
 * on failure @p err carries the client-visible error. Either outcome is acceptable for most hostile
 * cases -- what matters is that this RETURNS AT ALL (no hang) and leaves the proxy healthy.
 * @param answer When given, receives the first value of the result, and the query only counts as
 *   served if there is one.
 */
static bool mock_query(std::string& err, const std::string& query = "SELECT 1", std::string* answer = nullptr) {
	PGConnPtr c = mock_client(err);
	if (!c) return false;
	if (!answer) return pg_exec_ok(c.get(), query, &err);
	*answer = pg_scalar(c.get(), query, &err);
	return err.empty() && !answer->empty();
}

/**
 * Waits at most @p timeout_ms for the first result of a query already sent with PQsendQuery*(),
 * instead of blocking forever. Every other case can use a blocking PQexec because the proxy always
 * answers something; R23 (F5) is a case where the session wedges and never answers at all, and R26
 * one where the backend goes silent, and a blocking call there would hang the whole run instead of
 * failing one assertion.
 */
static bool wait_first_result(PGconn* c, int timeout_ms, bool& timed_out, std::string& err) {
	timed_out = false;
	const int fd = PQsocket(c);
	const auto t0 = std::chrono::steady_clock::now();
	for (;;) {
		if (!PQconsumeInput(c)) { err = PQerrorMessage(c); break; }
		if (!PQisBusy(c)) break;
		if (fd < 0) { err = "no socket"; break; }   // FD_SET(-1) is undefined behaviour
		fd_set rf;
		FD_ZERO(&rf);
		FD_SET(fd, &rf);
		struct timeval tv = { 0, 200000 };
		select(fd + 1, &rf, nullptr, nullptr, &tv);
		if (ms_since(t0) >= timeout_ms) {
			timed_out = true;
			err = "ProxySQL never answered";
			return false;
		}
	}
	// Not busy: the first result is already buffered, so this cannot block.
	PGresult* r = PQgetResult(c);
	const ExecStatusType st = r ? PQresultStatus(r) : PGRES_FATAL_ERROR;
	const bool good = (st == PGRES_TUPLES_OK || st == PGRES_COMMAND_OK);
	if (!good) err = PQerrorMessage(c);
	PQclear(r);
	return good;
}

// mock_query() that gives up after @p timeout_ms. @p setup is run first with an ordinary blocking
// PQexec: it is a tracked SET, which ProxySQL answers itself without touching a backend.
static bool mock_query_bounded(std::string& err, const char* setup, const char* query, int timeout_ms, bool& timed_out) {
	timed_out = false;
	PGConnPtr c = mock_client(err);
	if (!c) return false;
	if (setup && *setup) {
		std::string serr;
		if (!pg_exec_ok(c.get(), setup, &serr)) {
			err = "setup failed: " + serr;
			return false;
		}
	}
	if (!PQsendQuery(c.get(), query)) { err = PQerrorMessage(c.get()); return false; }
	return wait_first_result(c.get(), timeout_ms, timed_out, err);
}

/**
 * Sends an extended-query frame and waits a bounded time for the answer.
 *
 * PQexec sends a simple query, which never makes ProxySQL drive a Parse of its own.
 * PQsendQueryParams does: ProxySQL prepares the statement on the client's behalf and
 * Flush-terminates that Parse, which is the only shape that reaches the injected-Sync recovery.
 *
 * The warm-up PQexec first is what makes the fixture reliable. ProxySQL may send housekeeping of
 * its own on a fresh backend connection, and a bare step_expect_message() would eat that instead of
 * the Parse. Letting step_expect_query() absorb the warm-up leaves the connection warm, so the next
 * frontend message the mock sees really is the Parse.
 */
static bool mock_params_query_bounded(std::string& err, const char* query, int timeout_ms, bool& timed_out) {
	timed_out = false;
	PGConnPtr c = mock_client(err);
	if (!c) return false;
	{   // warm-up: absorbed by the script's step_expect_query()
		std::string werr;
		if (!pg_exec_ok(c.get(), "SELECT 1", &werr)) {
			err = "warm-up query failed: " + werr;
			return false;
		}
	}
	const char* vals[1] = { "1" };
	if (!PQsendQueryParams(c.get(), query, 1, nullptr, vals, nullptr, nullptr, 0)) {
		err = PQerrorMessage(c.get());
		return false;
	}
	return wait_first_result(c.get(), timeout_ms, timed_out, err);
}

// ============================================================================================
//  Harness self-test
// ============================================================================================
//
// Checks on the MOCK itself, using libpq as an independent oracle, before a single verdict is
// passed on ProxySQL.
//
// This has to come first. The cases below judge ProxySQL against fixtures this harness produces;
// if a fixture were wrong the verdict would be confident nonsense. A9 is the sharp example: it
// asserts ProxySQL REJECTS a forged SCRAM server signature, so if the mock's "forged" signature
// were accidentally VALID, A9 would pass no matter what ProxySQL did. libpq is the natural oracle --
// an independent, widely deployed SCRAM client that verifies server signatures. Pointing it at the
// mock tests the mock, not the proxy. A broken harness must surface before the results that depend
// on it, not in a separate test that may run later or not at all.
//
// libpq talks to the mock directly over loopback (it listens on every interface), not through
// ProxySQL.

static PGConnPtr selftest_connect(const char* sslmode) {
	return pg_connect(pg_opts("127.0.0.1", mock().port(), MOCK_USER, MOCK_PASS)
		.dbname("postgres").sslmode(sslmode).connect_timeout(10));
}

// A full SCRAM handshake advertising @p mechs, optionally preceded by a real TLS handshake, then
// one answered query.
static std::vector<Step> scram_script(const std::vector<std::string>& mechs, bool tls) {
	std::vector<Step> s;
	if (tls) {
		s.push_back(step_expect_startup());   // the 8-byte SSLRequest
		s.push_back(step_send("S"));
		s.push_back(step_tls_accept());
	}
	s.push_back(step_expect_startup());       // the real StartupMessage
	s.push_back(step_send(pgmb_auth_sasl(mechs)));
	s.push_back(step_scram_server_first(false));
	s.push_back(step_scram_server_final(false));
	s.push_back(step_send(accepted_handshake()));
	s.push_back(step_expect_query());
	s.push_back(step_send(pgmb_simple_result("answer", "42", 1) + pgmb_ready_for_query('I')));
	return s;
}

static void scenario_selftest() {
	// 1/2. Trust handshake plus a canned result: the framing, the startup exchange and the result
	// builders are all wire-legal to a real client.
	mock_arm({ step_expect_startup(), step_send(accepted_handshake()),
	           step_expect_message(), step_send(pgmb_simple_result("c", "1", 1)),
	           step_sleep(200) });
	{
		PGConnPtr c = selftest_connect("disable");
		const bool connected = is_connected(c);
		ok(connected, "harness: libpq completes the mock's trust handshake%s%s",
		   connected ? "" : ": ", connected ? "" : one_line(c ? PQerrorMessage(c.get()) : "null").c_str());
		if (connected) {
			PGResultPtr r = pg_exec(c.get(), "SELECT 1");
			ok(PQresultStatus(r.get()) == PGRES_TUPLES_OK && PQntuples(r.get()) == 1 && PQnfields(r.get()) == 1,
			   "harness: libpq parses the mock's canned RowDescription/DataRow/CommandComplete/ReadyForQuery");
		} else {
			ok(false, "harness: skipped result parse -- handshake did not complete");
		}
	}

	// 3. Honest SCRAM-SHA-256: proves the mock's server-side key derivation.
	mock_arm({ step_expect_startup(),
	           step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
	           step_scram_server_first(false),
	           step_scram_server_final(false),
	           step_send(accepted_handshake()),
	           step_sleep(200) });
	{
		PGConnPtr c = selftest_connect("disable");
		const bool connected = is_connected(c);
		ok(connected, "harness: libpq authenticates against the mock's honest SCRAM-SHA-256 exchange%s%s",
		   connected ? "" : ": ", connected ? "" : one_line(c ? PQerrorMessage(c.get()) : "null").c_str());
	}

	// 4. Forged server signature. libpq MUST reject it -- this is what makes A9 below a real
	// assertion rather than a formality.
	mock_arm({ step_expect_startup(),
	           step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
	           step_scram_server_first(false),
	           step_scram_server_final(true),          // forged
	           step_send(accepted_handshake()),        // then pretend all is well
	           step_sleep(200) });
	{
		PGConnPtr c = selftest_connect("disable");
		const bool rejected = !is_connected(c);
		const std::string why = rejected ? one_line(c ? PQerrorMessage(c.get()) : "null") : "";
		ok(rejected,
		   "harness: libpq REJECTS the mock's forged SCRAM server signature (makes A9 meaningful): %s",
		   rejected ? why.c_str() : "ACCEPTED -- forgery is not detectable, A9 is void");
	}

	// 5. Server nonce that does not extend the client nonce (reference for A10).
	mock_arm({ step_expect_startup(),
	           step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
	           step_scram_server_first(true),          // bad nonce
	           step_sleep(200) });
	{
		PGConnPtr c = selftest_connect("disable");
		ok(!is_connected(c), "harness: libpq REJECTS a server nonce that does not extend the client nonce (makes A10 meaningful)");
	}

	// 6. The exact-size builder the R1 D4 prober depends on. Off by one byte and the prober can
	// never hit its trigger condition.
	{
		std::string body;
		const size_t target = 16384 * 4;
		const bool built = pgmb_result_of_exact_size(body, target);
		ok(built && body.size() == target,
		   "harness: exact-size result builder produces precisely %zu bytes (got %zu)", target, body.size());
	}

	// 7/8 (SCRAM mechanism matrix). If libpq cannot complete these exchanges, a ProxySQL failure in
	// the matrix would say nothing about ProxySQL.
	{
		mock_arm(scram_script({ "SCRAM-SHA-256" }, false));
		PGConnPtr c = selftest_connect("disable");
		const bool connected = is_connected(c);
		ok(connected, "harness: libpq completes plain SCRAM-SHA-256 against the mock (chose '%s')%s%s",
		   mock().selected_mechanism().c_str(),
		   connected ? "" : ": ", connected ? "" : one_line(c ? PQerrorMessage(c.get()) : "null").c_str());
	}
	{
		// -PLUS over TLS: proves the mock's certificate can be fingerprinted and that its SCRAM
		// accepts a channel-bound exchange. Without this, the matrix's "-PLUS only, TLS" row failing
		// would be ambiguous between ProxySQL and the fixture.
		mock_arm(scram_script({ "SCRAM-SHA-256-PLUS" }, true));
		PGConnPtr c = selftest_connect("require");
		const bool connected = is_connected(c);
		ok(connected && mock().selected_mechanism() == "SCRAM-SHA-256-PLUS",
		   "harness: libpq completes SCRAM-SHA-256-PLUS over TLS against the mock (chose '%s')%s%s",
		   mock().selected_mechanism().c_str(),
		   connected ? "" : ": ", connected ? "" : one_line(c ? PQerrorMessage(c.get()) : "null").c_str());
	}
}

// ============================================================================================
//  SCRAM mechanism matrix
// ============================================================================================
//
// pgsql-native_pool-t (auth matrix) proves native logins SUCCEED over SCRAM with and without TLS, for
// every stored-secret type. What it cannot check is WHICH mechanism was chosen, and that gap is not
// cosmetic: a login succeeds whether ProxySQL picks SCRAM-SHA-256 or SCRAM-SHA-256-PLUS, because
// PostgreSQL accepts plain SCRAM over an encrypted connection perfectly happily. So a build that
// silently stopped upgrading to -PLUS over TLS -- dropping channel binding, the one defence against
// a man-in-the-middle backend -- would pass every other test.
//
// Two further rows are the ones where the native path must REFUSE. ProxySQL fails them in place
// (since 3a504fed0 there is no retry with libpq, which could not complete them either), with a
// message naming the fix.
//
// THE MATRIX (mirrors the selection block in lib/PgSQL_Connection.cpp)
//   offered            backend TLS   expected
//   SCRAM-SHA-256      no            SCRAM-SHA-256
//   SCRAM-SHA-256      yes           SCRAM-SHA-256   (nothing better on offer)
//   both               no            SCRAM-SHA-256   (no certificate to bind to)
//   both               yes           SCRAM-SHA-256-PLUS   <-- the upgrade
//   -PLUS only         yes           SCRAM-SHA-256-PLUS
//   -PLUS only         no            refused in place
//   neither            no            refused in place
//
// A real PostgreSQL can only produce rows 1-4: it advertises -PLUS only on an already-encrypted
// connection, and always alongside plain SCRAM. Rows 5-7 need a server that advertises whatever we
// tell it to.
//
// HOW THE CHOICE IS OBSERVED. The mechanism name travels in the client's SASLInitialResponse. The
// mock records it (PgSQL_Mock_Backend::selected_mechanism). Nothing in ProxySQL logs it, and the
// login outcome cannot distinguish the two.
//
// WHY EACH CASE ALSO COUNTS CONNECTIONS. Recording the mechanism is not by itself proof of which
// client produced it, so a case that expects a native exchange also requires the mock to have
// accepted exactly one connection for the attempt -- the shape the native path produces, and what
// any retry or second client would break.

// Same as scram_script(), for the rows the native path must refuse. The SCRAM step is present on
// purpose: if ProxySQL wrongly sent a SASLInitialResponse anyway, the mock records the mechanism and
// the case fails on a non-empty name rather than passing quietly.
static std::vector<Step> scram_refusal_script(const std::vector<std::string>& mechs) {
	return { step_expect_startup(),
	         step_send(pgmb_auth_sasl(mechs)),
	         step_scram_server_first(false),
	         step_sleep(1000) };
}

static void scenario_scram_matrix() {
	struct Row {
		const char* name;
		std::vector<std::string> offered;
		int use_ssl;
		const char* expect_mech;   // nullptr => the connect must be refused
	};
	const std::vector<Row> rows = {
		{ "plain offered, no TLS",   { "SCRAM-SHA-256" },                        0, "SCRAM-SHA-256" },
		{ "plain offered, TLS",      { "SCRAM-SHA-256" },                        1, "SCRAM-SHA-256" },
		{ "both offered, no TLS",    { "SCRAM-SHA-256", "SCRAM-SHA-256-PLUS" },  0, "SCRAM-SHA-256" },
		{ "both offered, TLS",       { "SCRAM-SHA-256", "SCRAM-SHA-256-PLUS" },  1, "SCRAM-SHA-256-PLUS" },
		{ "-PLUS only, TLS",         { "SCRAM-SHA-256-PLUS" },                   1, "SCRAM-SHA-256-PLUS" },
		{ "-PLUS only, no TLS",      { "SCRAM-SHA-256-PLUS" },                   0, nullptr },
		{ "no usable mechanism",     { "GSSAPI", "ANONYMOUS" },                  0, nullptr },
	};

	for (const auto& row : rows) {
		const bool must_refuse = (row.expect_mech == nullptr);
		if (!mock_reset(row.use_ssl)) {
			ok(false, "%s: could not point the mock hostgroup at use_ssl=%d and drain it", row.name, row.use_ssl);
			continue;
		}
		mock_arm(must_refuse ? scram_refusal_script(row.offered) : scram_script(row.offered, row.use_ssl != 0));

		std::string err, answer;
		const bool served = mock_query(err, "SELECT 42 AS answer", &answer);
		const std::string chose = mock().selected_mechanism();
		const int conns = mock().connections_accepted();

		if (must_refuse) {
			// Refusing means the client is not served AND ProxySQL never sent a SASLInitialResponse
			// naming a mechanism it cannot finish. The second half matters: starting an exchange and
			// abandoning it would also leave the client unserved, but for a different and worse reason.
			ok(!served && chose.empty(),
			   "%s: native refuses in place (served=%d, mechanism sent='%s') [%s]",
			   row.name, (int)served, chose.c_str(),
			   served ? "unexpectedly served" : one_line(err).c_str());
		} else {
			// Exactly one backend connection. The mechanism name on its own would not prove the native
			// path chose it -- any second client of this mock could have picked the same name -- and one
			// connection per client attempt is the shape the native path produces.
			ok(served && answer == "42" && chose == row.expect_mech && conns == 1,
			   "%s: chose '%s' (expected '%s'), served=%d answer='%s', backend conns=%d%s%s",
			   row.name, chose.empty() ? "-" : chose.c_str(), row.expect_mech,
			   (int)served, answer.c_str(), conns,
			   served ? "" : " -- ", served ? "" : one_line(err).c_str());
		}
	}
}

// ============================================================================================
//  Named portals
// ============================================================================================
//
// A native extended-query unit that uses named portals reaches the backend whole, ending in its
// Sync, before ProxySQL waits for any reply.
//
// After the warm-up query the mock reads frontend messages up to a Sync and answers nothing until it
// has one, then answers the whole unit at once. A proxy that sends a message with a Flush and waits
// for its reply before sending the next never gets that reply, and the client gives up after 3 s.
//
// pgsql-native_extq-t checks what the client receives against PostgreSQL itself; this one only
// checks how the unit travels.

// Backend replies with no payload.
static std::string bare(char type) { std::string out; pgmb_append_msg(out, type, ""); return out; }

// What the client receives up to the ReadyForQuery, one token per message: "1 2 T D=1 s Z(T)".
static std::string portal_replies(PgConnection& c) {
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

static std::string portal_simple(PgConnection& c, const std::string& sql) {
	c.sendQuery(sql);
	return portal_replies(c);
}

// The warm-up the mock answers before any unit: one simple query, absorbed by step_expect_query().
static std::vector<Step> portal_script_head() {
	return { step_expect_startup(), step_send(accepted_handshake()),
	         step_expect_query(), step_send(pgmb_simple_result("c", "1", 1)) };
}

// One case: the mock answers the warm-up, then each unit with the reply given for it. The client
// sends the warm-up and then the units, and reports all it received, " | " between units.
struct PortalUnit {
	std::function<void(PgConnection&)> send;
	std::string backend_reply;
};

static void portal_case(const char* label, const std::vector<PortalUnit>& units, const std::string& expected) {
	std::vector<Step> script = portal_script_head();
	for (const PortalUnit& u : units) {
		script.push_back(step_expect_sync());
		script.push_back(step_send(u.backend_reply));
	}
	script.push_back(step_sleep(5000));   // hold the connection until the client is done

	if (!mock_reset(0)) {
		ok(false, "%s: client exchange not run -- could not drain the mock hostgroup", label);
		ok(false, "%s: backend unit check not run -- could not drain the mock hostgroup", label);
		return;
	}
	mock_arm(script);

	std::string got;
	try {
		PgConnection c(3000);
		c.connect(cl.pgsql_host, cl.pgsql_port, MOCK_USER, MOCK_USER, MOCK_PASS);
		c.sendQuery("SELECT 1");
		const std::string warm = portal_replies(c);
		if (warm != "T D=1 C Z(I)") throw PgException("warm-up got [" + warm + "]");
		for (const PortalUnit& u : units) {
			u.send(c);
			if (!got.empty()) got += " | ";
			got += portal_replies(c);
		}
	} catch (const PgException& e) {
		got += std::string(got.empty() ? "" : " | ") + "threw: " + e.what();
	}

	const std::vector<std::string> seen = mock().unit_types();
	std::string seen_s;
	bool flushed = false;
	for (const std::string& t : seen) {
		seen_s += (seen_s.empty() ? "" : ",") + t;
		if (t.find('H') != std::string::npos) flushed = true;
	}
	ok(got == expected, "%s: client got [%s] expected [%s]", label, got.c_str(), expected.c_str());
	ok(seen.size() == units.size() && !flushed,
	   "%s: backend read %zu unit(s) through Sync with no Flush inside [%s]", label, units.size(), seen_s.c_str());
}

// M6, M7: ProxySQL refuses a message itself inside a transaction. The backend must still fail its
// transaction there, so ProxySQL sends it a statement that cannot parse, then a Sync, and the client
// gets ProxySQL's own error in place of the backend's.
static void portal_txn_case(const char* label, const std::function<void(PgConnection&)>& send,
                            const std::string& backend_reply, const std::string& expected, const std::string& wire) {
	if (!mock_reset(0)) {
		ok(false, "%s: client exchange not run -- could not drain the mock hostgroup", label);
		ok(false, "%s: backend unit check not run -- could not drain the mock hostgroup", label);
		return;
	}
	std::vector<Step> script = portal_script_head();
	script.push_back(step_expect_query(true));
	script.push_back(step_send(pgmb_command_complete("BEGIN") + pgmb_ready_for_query('T')));
	script.push_back(step_expect_sync());
	script.push_back(step_send(backend_reply));
	script.push_back(step_sleep(3000));
	mock_arm(script);

	std::string got;
	try {
		PgConnection c(3000);
		c.connect(cl.pgsql_host, cl.pgsql_port, MOCK_USER, MOCK_USER, MOCK_PASS);
		c.sendQuery("SELECT 1");
		portal_replies(c);
		c.sendQuery("BEGIN");
		portal_replies(c);
		send(c);
		got = portal_replies(c);
	} catch (const PgException& e) {
		got = std::string("threw: ") + e.what();
	}
	const std::vector<std::string> seen = mock().unit_types();
	ok(got == expected, "%s: client got [%s] expected [%s]", label, got.c_str(), expected.c_str());
	ok(seen.size() == 1 && seen[0] == wire, "%s: backend read [%s] expected [%s]", label,
	   seen.empty() ? "" : seen[0].c_str(), wire.c_str());
}

static void scenario_portals() {
	static const std::string PARSE_OK = bare('1');
	static const std::string BIND_OK = bare('2');
	static const std::string CLOSE_OK = bare('3');
	static const std::string SUSPENDED = bare('s');

	// Statement texts new to the proxy on every run, for the cases whose canned replies need the
	// client's own Parses to reach the backend (a Parse of a known text is answered by ProxySQL).
	const std::string tag = std::to_string(getpid()) + "_" + std::to_string(time(nullptr) % 100000);
	const std::string row = pgmb_row_description_1col("n", 23);

	// M0, the control: an unnamed portal. Its unit already goes out whole, so a failure here means
	// the fixture is broken, not the named-portal path.
	portal_case("M0 control: unnamed portal", {
		{ [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n", false);
			c.bindStatement("s", "", {}, {}, false);
			c.executePortal("", 0, false);
			c.sendSync();
		  }, PARSE_OK + BIND_OK + pgmb_data_row_1col("7") + pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I') } },
		"1 2 D=7 C Z(I)");

	// M1: Parse, named Bind, Describe of the portal, Execute.
	portal_case("M1 named Bind + Describe + Execute", {
		{ [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.describePortal("p1", false);
			c.executePortal("p1", 0, false);
			c.sendSync();
		  }, PARSE_OK + BIND_OK + row + pgmb_data_row_1col("7") + pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I') } },
		"1 2 T D=7 C Z(I)");

	// M2: two portals of one statement, both run, one closed.
	portal_case("M2 two named portals and a Close", {
		{ [](PgConnection& c) {
			c.prepareStatement("s", "SELECT 7 AS n", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.bindStatement("s", "p2", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.executePortal("p2", 0, false);
			c.closePortal("p1", false);
			c.sendSync();
		  }, PARSE_OK + BIND_OK + BIND_OK
		     + pgmb_data_row_1col("7") + pgmb_command_complete("SELECT 1")
		     + pgmb_data_row_1col("7") + pgmb_command_complete("SELECT 1")
		     + CLOSE_OK + pgmb_ready_for_query('I') } },
		"1 2 2 D=7 C D=7 C 3 Z(I)");

	// M3: a portal opened inside a transaction and fetched again in the next unit. The mock's
	// ReadyForQuery says 'T', which is all ProxySQL goes by.
	portal_case("M3 named portal fetched across units", {
		{ [](PgConnection& c) {
			c.prepareStatement("s", "SELECT g FROM generate_series(1, 5) AS g", false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 1, false);
			c.sendSync();
		  }, PARSE_OK + BIND_OK + pgmb_data_row_1col("1") + SUSPENDED + pgmb_ready_for_query('T') },
		{ [](PgConnection& c) {
			c.executePortal("p1", 1, false);
			c.sendSync();
		  }, pgmb_data_row_1col("2") + SUSPENDED + pgmb_ready_for_query('T') } },
		"1 2 D=1 s Z(T) | D=2 s Z(T)");

	// M5: a named portal run while the unnamed portal waits for its Execute. The unnamed Bind goes
	// out with its Execute, and its BindComplete is ProxySQL's own, so the backend's is dropped.
	portal_case("M5 named and unnamed portals interleaved", {
		{ [&](PgConnection& c) {
			c.prepareStatement("s1", "SELECT 7 AS m5a_" + tag, false);
			c.prepareStatement("s2", "SELECT 8 AS m5b_" + tag, false);
			c.bindStatement("s1", "p1", {}, {}, false);
			c.bindStatement("s2", "", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.executePortal("", 0, false);
			c.sendSync();
		  }, PARSE_OK + PARSE_OK + BIND_OK + pgmb_data_row_1col("7") + pgmb_command_complete("SELECT 1")
		     + BIND_OK + pgmb_data_row_1col("8") + pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I') } },
		"1 1 2 2 D=7 C D=8 C Z(I)");

	// M4: inside a transaction, the backend answers a unit's Parse and Bind and then drops the
	// connection. ProxySQL keeps the client's session in a failed transaction (the replies that came
	// before the drop are not passed on), and the portal the Bind opened went with the connection:
	// after ROLLBACK, an Execute of it is refused by ProxySQL itself. Were the portal still
	// registered, the Execute would go to a new backend connection.
	if (!mock_reset(0)) {
		ok(false, "M4 backend drops mid-unit in a transaction: not run -- could not drain the mock hostgroup");
	} else {
		std::vector<Step> script = portal_script_head();
		script.push_back(step_expect_query(true));
		script.push_back(step_send(pgmb_command_complete("BEGIN") + pgmb_ready_for_query('T')));
		script.push_back(step_expect_sync());
		script.push_back(step_send(PARSE_OK + BIND_OK));
		script.push_back(step_close());
		mock_arm(script);
		std::string got;
		try {
			PgConnection c(3000);
			c.connect(cl.pgsql_host, cl.pgsql_port, MOCK_USER, MOCK_USER, MOCK_PASS);
			c.sendQuery("SELECT 1");
			portal_replies(c);
			got = portal_simple(c, "BEGIN");
			c.prepareStatement("s", "SELECT 7 AS m4_" + tag, false);
			c.bindStatement("s", "p1", {}, {}, false);
			c.executePortal("p1", 0, false);
			c.sendSync();
			got += " | " + portal_replies(c);
			got += " | " + portal_simple(c, "ROLLBACK");
			c.executePortal("p1", 0, false);
			c.sendSync();
			got += " | " + portal_replies(c);
		} catch (const PgException& e) {
			got += std::string(" | threw: ") + e.what();
		}
		const std::string expected = "C Z(T) | E(25P02) Z(E) | C Z(I) | E(34000) Z(I)";
		ok(got == expected && mock().connections_accepted() == 1,
		   "M4 backend drops mid-unit in a transaction: failed transaction, then the portal is unknown "
		   "[%s] expected [%s], backend connections %d (expected 1)", got.c_str(), expected.c_str(),
		   mock().connections_accepted());
	}

	// M6: the refused message comes first; M7: after work buffered in the same unit.
	const std::string syntax_error = pgmb_error_response("42601", "syntax error") + pgmb_ready_for_query('E');
	portal_txn_case("M6 refused first message in a transaction", [&](PgConnection& c) {
		c.bindStatement("none_" + tag, "", {}, {}, false);
		c.executePortal("", 0, false);
		c.sendSync();
	}, syntax_error, "E(26000) Z(E)", "PS");
	portal_txn_case("M7 refused message after buffered work in a transaction", [&](PgConnection& c) {
		c.prepareStatement("s", "SELECT 7 AS m7_" + tag, false);
		c.bindStatement("s", "", {}, {}, false);
		c.executePortal("", 0, false);
		c.bindStatement("none_" + tag, "", {}, {}, false);
		c.executePortal("", 0, false);
		c.sendSync();
	}, PARSE_OK + BIND_OK + pgmb_data_row_1col("7") + pgmb_command_complete("SELECT 1") + syntax_error,
	   "1 2 D=7 C E(26000) Z(E)", "PBEPS");
}

// ============================================================================================
//  Send failure on a pooled connection (issue #6409)
// ============================================================================================
//
// A connection sitting in the free pool is polled by nobody (between idle-connection passes), so
// when its peer goes away ProxySQL only finds out when the next client's query is written to it.
// With the native backend protocol that write failed with ECONNRESET / EPIPE, the error was
// recorded, and nothing else happened: the connection still looked live and reusable, so the client
// got 08006 "send(Query) failed" with no retry and the dead connection went straight back to the
// pool for the next client to fail on.
//
// Both halves run their critical window with the idle-connection pass at its configured interval
// (see set_idle_pass()): a 1 s pass would ping the dead connection and destroy it before the query
// is written to it.

// --------------------------------------------------------------------------------- phase 1
//
// RST while pooled. The mock serves one query, waits for the connection to be parked in the free
// pool, and aborts it (SO_LINGER {1,0}). The next query is written to a socket that already received
// the RST, so the very first send() fails. The hostgroup allows one connection (max_connections=1),
// so every later query depends on the dead one having been destroyed rather than pooled.
//
// pgsql-free_connections_pct is raised to 100 for the phase: with max_connections=1 the default 10%
// allows no free connection at all, and the pool maintenance would drop the parked connection before
// the query could draw it. It is put back afterwards, because the hostile cases below count on the
// default: with max_connections=4 it keeps no free connection, so a case's served connection does not
// linger in the pool and read as a leak.

static void sendfail_mock_body() {
	PGconn* a = admin();
	// First connection: serve one query, give ProxySQL time to park the connection in the free
	// pool, then abort it.
	const int park_ms = 1500;
	std::vector<Step> first = pgmb_script_accept_trust();
	first.push_back(step_expect_query());
	first.push_back(step_send(pgmb_simple_result("c", "1", 1)));
	first.push_back(step_sleep(park_ms));
	first.push_back(step_reset());
	mock_arm(first);

	std::string err;
	std::string got;
	{
		PGConnPtr c = mock_client(err);
		if (c) got = pg_scalar(c.get(), "SELECT 1", &err);
	}
	// Every later connection serves queries for as long as the test needs.
	std::vector<Step> rest = pgmb_script_accept_trust();
	for (int i = 0; i < 16; i++) {
		rest.push_back(step_expect_query());
		rest.push_back(step_send(pgmb_simple_result("c", "1", 1)));
	}
	mock().set_script(rest);

	const long long parked = pg_pool_wait(a, MOCK_HG, "ConnFree", 1, 1000);
	ok(got == "1" && parked == 1,
	   "phase 1: the first query was served and its connection parked in the free pool (got '%s', ConnFree=%lld)%s%s",
	   got.c_str(), parked, err.empty() ? "" : ", error: ", one_line(err).c_str());

	// Let the RST land, well after the park window. Nothing polls the free pool, so the dead
	// connection is still there: the next query is written to it, which is the send failure under
	// test, rather than to a connection opened after a cleanup.
	usleep((park_ms + 1000) * 1000);
	const long long still_parked = pg_pool_sum(a, MOCK_HG, "ConnFree");
	ok(still_parked == 1 && mock().connections_accepted() == 1,
	   "phase 1: after the RST the dead connection is still the only one, waiting in the free pool (ConnFree=%lld, connections=%d)",
	   still_parked, mock().connections_accepted());

	// The next client draws the dead connection; its first send() fails.
	int succeeded = 0;
	{
		err.clear();
		PGConnPtr c = mock_client(err);
		if (!c) { g_abort = "mock client connection failed: " + one_line(err); return; }
		got = pg_scalar(c.get(), "SELECT 1", &err);
		const std::string first_err = one_line(err);
		ok(got == "1",
		   "phase 1: the query that drew the reset connection was retried and succeeded (got '%s')%s%s",
		   got.c_str(), first_err.empty() ? "" : ", error: ", first_err.c_str());
		for (int i = 0; i < 5; i++) {
			err.clear();
			if (pg_scalar(c.get(), "SELECT 1", &err) == "1") succeeded++;
			else diag("phase 1: follow-up query %d failed: %s", i + 1, one_line(err).c_str());
		}
	}
	{
		// A fresh session too: the dead connection must not be waiting for it either.
		err.clear();
		PGConnPtr c = mock_client(err);
		if (c && pg_scalar(c.get(), "SELECT 1", &err) == "1") succeeded++;
		else diag("phase 1: query from a new session failed: %s", one_line(err).c_str());
	}
	ok(succeeded == 6, "phase 1: every later query succeeds, from the same session and from a new one (%d/6)", succeeded);
	const int conns = mock().connections_accepted();
	ok(conns == 2,
	   "phase 1: exactly one replacement connection was opened -- the reset one was destroyed, not pooled (connections=%d, expected 2)",
	   conns);
}

static void scenario_sendfail_mock() {
	PGconn* a = admin();
	std::string free_pct = pg_global_var(a, "pgsql-free_connections_pct");
	if (free_pct.empty()) free_pct = "10";

	if (!mock_reset(0, 1)) { g_abort = "could not set the mock row to max_connections=1 and drain it"; return; }
	if (!pg_set_admin_var(a, "pgsql-free_connections_pct", "100")) {
		g_abort = "cannot raise pgsql-free_connections_pct";
		return;
	}
	if (!set_idle_pass(false)) {
		g_abort = "cannot set pgsql-ping_interval_server_msec back to " + g_ping_interval_orig;
	} else {
		sendfail_mock_body();
	}
	if (!pg_set_admin_var(a, "pgsql-free_connections_pct", free_pct)) diag("could not put pgsql-free_connections_pct back to %s", free_pct.c_str());
	if (!set_idle_pass(true)) diag("could not lower pgsql-ping_interval_server_msec again");
}

// ------------------------------------------------------------------------------ phases 2, 3
//
// Phase 2 -- FIN while pooled, then a large simple Query. A real PostgreSQL backend is killed with
// pg_terminate_backend() while pooled. An 8 MiB Query is larger than the socket send buffer: the
// first send() is partial, the backend answers the data with an RST, and a later send() fails. (A
// small query would go out whole and the death would be found on the read side, which already
// worked.)
//
// Phase 3 -- the same on the extended-query path: a prepared statement executed with an 8 MiB
// parameter. The statement is already prepared on the pooled backend connection, so the Bind
// carrying the parameter is the first thing written.
//
// Both raise pgsql-threshold_query_length so a large query does not get its connection destroyed
// on the way back to the pool for an unrelated reason.

static const size_t SENDFAIL_BIG_LEN = 8 * 1024 * 1024;
static const char* SENDFAIL_STMT_NAME = "send_failure_len";
static const char* SENDFAIL_STMT_SQL  = "SELECT length($1::text)";

// Kills every backend session of the proxied role, over a direct connection as a different role,
// and waits for them to be gone. Returns how many were killed.
static int kill_proxied_backends(PGconn* backend, int* left) {
	const std::string n = pg_scalar(backend,
		"SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
		" WHERE usename = " + sql_literal(cl.pgsql_username) + ") x");
	int alive = -1;
	wait_until([&] {
		alive = (int)pg_scalar_ll(backend,
			"SELECT count(*) FROM pg_stat_activity WHERE usename = " + sql_literal(cl.pgsql_username), -1);
		return alive == 0;
	}, 10000, 100);
	if (left) *left = alive;
	return n.empty() ? -1 : atoi(n.c_str());
}

static PGConnPtr sendfail_client() {
	PGConnPtr c = native_client_conn(10);
	if (c) pg_silence_notices(c.get());
	return c;
}

// Leaves exactly one native connection in hostgroup 0's free pool, runs @p warmup on it first, then
// kills its backend. Leaves the idle-connection pass slow (see set_idle_pass()); the caller puts it
// back once its query has drawn the dead connection.
static bool pool_one_then_kill(PGconn* backend, const char* label, bool (*warmup)(PGconn*)) {
	PGconn* a = admin();
	int left = -1;
	kill_proxied_backends(backend, &left);
	if (pg_pool_drain(a, 0, DRAIN_TIMEOUT_MS) != 0) { diag("%s: could not empty hostgroup 0", label); return false; }
	if (!set_idle_pass(false)) { diag("%s: could not slow the idle-connection pass", label); return false; }
	bool warmed = false;
	{
		PGConnPtr c = sendfail_client();
		if (is_connected(c)) warmed = warmup(c.get());
	}
	const long long parked = pg_pool_wait(a, 0, "ConnFree", 1, 10000);
	const int killed = kill_proxied_backends(backend, &left);
	diag("%s: warmed=%s, pooled=%lld, killed=%d, left alive=%d", label, warmed ? "yes" : "no", parked, killed, left);
	return warmed && parked == 1 && killed == 1 && left == 0;
}

static bool warm_simple(PGconn* c) { return pg_scalar(c, "SELECT 'send_failure_victim'") == "send_failure_victim"; }

static bool prepare_stmt(PGconn* c) {
	PGResultPtr r { PQprepare(c, SENDFAIL_STMT_NAME, SENDFAIL_STMT_SQL, 1, nullptr), &PQclear };
	return PQresultStatus(r.get()) == PGRES_COMMAND_OK;
}

// First column of the first row of the execution, or "" with the error in @p err.
static std::string exec_stmt(PGconn* c, const std::string& param, std::string* err) {
	const char* values[1] = { param.c_str() };
	PGResultPtr r { PQexecPrepared(c, SENDFAIL_STMT_NAME, 1, values, nullptr, nullptr, 0), &PQclear };
	if (PQresultStatus(r.get()) == PGRES_TUPLES_OK && PQntuples(r.get()) > 0 && !PQgetisnull(r.get(), 0, 0))
		return PQgetvalue(r.get(), 0, 0);
	if (err) *err = one_line(PQresultErrorMessage(r.get()));
	return "";
}

// Prepares and executes the statement, so the pooled backend connection holds it and the next
// execution starts with the Bind.
static bool warm_prepared(PGconn* c) {
	std::string err;
	return prepare_stmt(c) && exec_stmt(c, "abc", &err) == "3";
}

static void scenario_sendfail_real() {
	PGconn* a = admin();
	PGConnPtr backend = pg_connect(pg_server_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(10).no_notices());
	ok(is_connected(backend), "direct backend connection created (kills sessions without going through the proxy)");
	if (!is_connected(backend)) { g_abort = "no direct connection to PostgreSQL"; return; }
	if (!pg_set_admin_var(a, "pgsql-threshold_query_length", std::to_string(64 * 1024 * 1024))) {
		g_abort = "cannot raise pgsql-threshold_query_length";
		return;
	}

	const std::string big(SENDFAIL_BIG_LEN, 'x');
	const std::string want = std::to_string(SENDFAIL_BIG_LEN);

	// ---- phase 2: FIN while pooled, then an 8 MiB simple Query ----
	const bool p2_ready = pool_one_then_kill(backend.get(), "phase 2", warm_simple);
	ok(p2_ready, "phase 2: one native connection pooled and its backend terminated");
	{
		PGConnPtr c = sendfail_client();
		std::string err, got, after;
		if (is_connected(c)) {
			got = pg_scalar(c.get(), "SELECT length('" + big + "')", &err);
			std::string err2;
			after = pg_scalar(c.get(), "SELECT 42", &err2);
			if (err.empty()) err = err2;
		}
		ok(got == want, "phase 2: the 8 MiB query that drew the dead connection was retried (got '%s', want %s)%s%s",
		   got.c_str(), want.c_str(), err.empty() ? "" : ", error: ", one_line(err).c_str());
		ok(after == "42", "phase 2: the next query succeeds too (got '%s')", after.c_str());
	}
	set_idle_pass(true);

	// ---- phase 3: same, extended query with an 8 MiB parameter ----
	const bool p3_ready = pool_one_then_kill(backend.get(), "phase 3", warm_prepared);
	ok(p3_ready, "phase 3: one native connection holding the prepared statement pooled and its backend terminated");
	{
		PGConnPtr c = sendfail_client();
		std::string err, got, after;
		if (is_connected(c) && prepare_stmt(c.get())) {
			got = exec_stmt(c.get(), big, &err);
			std::string err2;
			after = pg_scalar(c.get(), "SELECT 42", &err2);
			if (err.empty()) err = err2;
		} else if (c) {
			err = one_line(PQerrorMessage(c.get()));
		}
		ok(got == want, "phase 3: the 8 MiB extended-query execution that drew the dead connection was retried (got '%s', want %s)%s%s",
		   got.c_str(), want.c_str(), err.empty() ? "" : ", error: ", one_line(err).c_str());
		ok(after == "42", "phase 3: the next query succeeds too (got '%s')", after.c_str());
	}
	set_idle_pass(true);

	// Leave no session of the proxied role behind on PostgreSQL, and no dead connection in the pool
	// for the scenarios that follow.
	int left = -1;
	kill_proxied_backends(backend.get(), &left);
	pg_pool_drain(a, 0, DRAIN_TIMEOUT_MS);
}

// ============================================================================================
//  TLS pool reuse
// ============================================================================================
//
// THE BUG THIS GUARDS. The native path used to store its SSL and BIOs on PgSQL_Data_Stream. That
// object belongs to the SESSION and is destroyed when the session finishes with the backend; its
// destructor SSL_free()s the SSL. But a PgSQL_Connection is POOLED -- it outlives any one session --
// so pooling a TLS connection destroyed its TLS context while the socket stayed open and encrypted.
// The next session attached it to a fresh data stream with no SSL, read TLS records as plaintext, and
// reported "backend closed during result fetch". The fix moved the TLS state onto PgSQL_Connection,
// giving it the socket's lifetime.
//
// A (7 x 4 combinations) -- the pool-reuse guard, run under EVERY combination of backend use_ssl x
//   client sslmode. Per combination: three separate client sessions, asserting all are served, that
//   the backend PIDs MATCH, that the reused connection's real encryption state matches use_ssl, that
//   every pooled connection is native, and finally that EVERY connection left in the pool -- not
//   merely the one a probe happened to land on -- is encrypted as use_ssl asked, cross-checked
//   against ProxySQL's own using_ssl claim.
//
//   The PID match is what makes this a regression test: if session 2 opened a fresh connection
//   instead of reusing the pooled one, every other assertion would still pass while the bug went
//   unexercised.
//
//   The pool-wide check exists because every OTHER encryption assertion here is keyed on a pid the
//   test learned from its own query, so it can only ever speak for connections the test personally
//   used. It enumerates the pool from stats_pgsql_free_connections and verifies each entry against
//   pg_stat_ssl. The trust boundary is preserved: ProxySQL supplies only the backend_pid -- an
//   identifier -- while the encryption verdict still comes from PostgreSQL. ProxySQL's using_ssl is
//   then compared against that verdict rather than trusted, so a proxy that MISREPORTS its own
//   transport fails here.
//
//   Running it per combination crosses the two axes that matter. The frontend leg (client <->
//   ProxySQL) and the backend leg (ProxySQL <-> PostgreSQL) are separate data streams with separate
//   TLS state, so a fix that confused them, or that keyed the backend's transport off the client's,
//   fails here. It also covers the case a real deployment runs -- BOTH legs encrypted across a pooled
//   handoff.
//
// B (3) -- configuration disagreeing with the connection. use_ssl is flipped to 0 while an encrypted
//   connection is still warm in the pool. It must keep working: `encrypted` follows the connection's
//   own SSL object, NOT config. A fix that re-derived it from use_ssl would fail here.
//
// (There is no Scenario C. It was removed, as was a Scenario E covering a multi-server hostgroup; the
// surviving labels were left alone so that older run logs still line up.)
//
// WHICH ASSERTIONS GUARD THE BUG ABOVE: A's first three, and B's second query. They fail because
// session 2 cannot READ the connection. The pool-wide checks (A's last two) deliberately do NOT catch
// that bug: when the SSL is freed on pool return the socket stays encrypted as far as PostgreSQL is
// concerned, so pg_stat_ssl still reports 't'. They cover a different property -- that no connection
// ANYWHERE in the pool has the wrong transport, and that ProxySQL's own account of it is truthful.
//
// D (4) -- churn. Several client sessions are held open at once and queried round-robin, so pooled
//   TLS connections are detached and re-attached many times instead of once. A lifetime bug that only
//   trips on the fifth or twelfth handoff is invisible to a scenario that hands off once; this is also
//   the shape most likely to expose a use-after-free when run under ASAN.
//
// THE SINGLE-SERVER PRECONDITION IS VERIFIED, NOT ASSUMED: ssl_fresh_server() stops the scenario if
// the hostgroup does not hold exactly one server, because with several, two sessions legitimately
// land on different backends -- a pid mismatch would be correct behaviour reported as a bug, and a
// pid match would prove nothing. Every query about a server names the (hostname, port) it means.
//
// Backend encryption is read from pg_stat_ssl over a DIRECT connection to PostgreSQL, never from
// ProxySQL, which is the component under test.
//
// SCENARIO INDEPENDENCE: every scenario (and every Scenario A combination) begins with
// ssl_fresh_server(), which sets use_ssl and drains the pool, so none of them inherits the previous
// one's use_ssl or its pooled connections. Scenario B deliberately ends with use_ssl=0.
//
// The test user is pointed at SSL_HG for the duration and back at its own default hostgroup after:
// later scenarios of this file connect as the same user and need hostgroup 0.

static const int SSL_HG = 92;   // dedicated: never disturbs the pool of hostgroup 0

// Scenario A runs once per row: backend use_ssl x client sslmode.
struct SslCombo { int backend_ssl; const char* client_sslmode; const char* want_backend; };
static const SslCombo SSL_COMBOS[] = {
	{ 1, "require", "t" },   // both legs encrypted -- the production-like case
	{ 1, "disable", "t" },   // client plaintext, backend encrypted
	{ 0, "require", "f" },   // client encrypted, backend plaintext
	{ 0, "disable", "f" },   // neither encrypted
};
static_assert(sizeof(SSL_COMBOS) / sizeof(SSL_COMBOS[0]) == SSL_COMBO_COUNT, "SSL_COMBO_COUNT drives plan()");

// Scenario D. Sessions are held open SIMULTANEOUSLY and queried round-robin: that is what forces
// repeated detach/re-attach against more than one pooled connection. Sequential sessions would hand
// the same single connection back and forth and never exercise a pool of them.
static const int CHURN_CLIENTS = 4;
static const int CHURN_ROUNDS  = 8;

// pg_backend_pid() alone is INTERCEPTED by ProxySQL and answered locally, never reaching a backend.
// Wrapping it in a catalog scan changes the digest so it executes server-side and returns the real pid.
static const char* SSL_PID_QUERY = "SELECT pid FROM pg_stat_activity WHERE pid = pg_backend_pid()";

// One pooled connection as ProxySQL describes it. Only the pid is taken on trust (it is an
// identifier, not a verdict); `claim` is ProxySQL's assertion about its own transport, which the test
// CHECKS rather than believes. host/port are carried because a backend pid is only meaningful ON THE
// SERVER THAT ISSUED IT: looking one up on the wrong PostgreSQL can find an UNRELATED backend with the
// same pid number and report its encryption instead.
struct PooledConn { std::string pid; std::string claim; std::string host; int port; };

// Minimal field reader for the pgsql_info JSON (no JSON parser is linked here). nlohmann's dump()
// emits no spaces, hence the exact "key": prefix match.
static std::string json_field(const std::string& blob, const std::string& key) {
	const std::string k = "\"" + key + "\":";
	size_t p = blob.find(k);
	if (p == std::string::npos) return "";
	p += k.size();
	if (p < blob.size() && blob[p] == '"') {          // string value
		const size_t e = blob.find('"', ++p);
		return e == std::string::npos ? "" : blob.substr(p, e - p);
	}
	const size_t e = blob.find_first_of(",}", p);     // numeric / bare value
	return e == std::string::npos ? "" : blob.substr(p, e - p);
}

static std::string ssl_server_where() {
	return " WHERE hostgroup_id=" + std::to_string(SSL_HG) + " AND hostname=" + sql_literal(cl.pgsql_server_host)
		+ " AND port=" + std::to_string(cl.pgsql_server_port);
}

static long long ssl_pool_free() { return pg_pool_sum(admin(), SSL_HG, "ConnFree"); }

// EVERY pooled connection in the hostgroup, as (backend_pid, using_ssl). This is what lets an
// assertion speak for the whole pool instead of only the connection a probe happened to land on.
static std::vector<PooledConn> ssl_pool_conns() {
	std::vector<PooledConn> out;
	PGResultPtr r = pg_exec(admin(), "SELECT srv_host, srv_port, pgsql_info FROM stats_pgsql_free_connections "
		"WHERE hostgroup=" + std::to_string(SSL_HG));
	if (PQresultStatus(r.get()) == PGRES_TUPLES_OK) {
		for (int i = 0; i < PQntuples(r.get()); i++) {
			const std::string blob = PQgetvalue(r.get(), i, 2);
			out.push_back({ json_field(blob, "backend_pid"), json_field(blob, "using_ssl"),
			                PQgetvalue(r.get(), i, 0), atoi(PQgetvalue(r.get(), i, 1)) });
		}
	}
	return out;
}

/**
 * Puts SSL_HG's server on @p use_ssl and empties its pool (pg_pool_drain), so a connection that
 * fixed its TLS mode at creation under the previous setting cannot serve this cell -- the test would
 * otherwise blame the native path for a stale-pool artefact. Waits for the setting to be visible at
 * runtime rather than sleeping a fixed span.
 * @return False (with g_abort set) when the single-server precondition does not hold.
 */
static bool ssl_fresh_server(int use_ssl) {
	PGconn* a = admin();
	pg_exec_ok(a, "UPDATE pgsql_servers SET use_ssl=" + std::to_string(use_ssl) + ssl_server_where());
	pg_exec_ok(a, "LOAD PGSQL SERVERS TO RUNTIME");
	const long long left = pg_pool_drain(a, SSL_HG, DRAIN_TIMEOUT_MS);
	if (left < 0) diag("could not drain hostgroup %d (admin statement failed)", SSL_HG);
	else if (left > 0) diag("hostgroup %d did not drain (%lld connection(s) left); this cell may be served by a stale connection", SSL_HG, left);

	long long seen = -1;
	if (!wait_until([&] { seen = pg_scalar_ll(a, "SELECT use_ssl FROM runtime_pgsql_servers" + ssl_server_where(), -1);
	                      return seen == use_ssl; })) {
		diag("server %s:%d does not show use_ssl=%d at runtime (found %lld)", cl.pgsql_server_host,
		     cl.pgsql_server_port, use_ssl, seen);
	}

	// Scenarios A, B and D assert that two sessions land on the SAME backend pid; that only means
	// anything when the hostgroup holds exactly one server.
	const long long nsrv = pg_scalar_ll(a, "SELECT count(*) FROM runtime_pgsql_servers WHERE hostgroup_id="
		+ std::to_string(SSL_HG), -1);
	if (nsrv != 1) {
		g_abort = "hostgroup " + std::to_string(SSL_HG) + " holds " + std::to_string(nsrv)
			+ " servers, expected exactly 1 -- the reuse assertions require a single-server hostgroup";
		return false;
	}
	return true;
}

static PGConnPtr ssl_client(const char* sslmode) {
	return pg_connect(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode(sslmode).connect_timeout(10));
}

// Runs SSL_PID_QUERY in a new session; "" on success with the pid in @p pid, else the reason.
static std::string ssl_probe(std::string& pid, const char* client_sslmode = "disable") {
	PGConnPtr c = ssl_client(client_sslmode);
	if (!is_connected(c)) {
		// Report the actual reason: auth rejected, backend down, TLS refused and "remaining
		// connection slots are reserved..." are very different problems.
		const std::string e = one_line(c ? PQerrorMessage(c.get()) : "null connection");
		return e.empty() ? std::string("connect failed") : e;
	}
	std::string err;
	PGResultPtr r = pg_exec(c.get(), SSL_PID_QUERY);
	if (PQresultStatus(r.get()) == PGRES_TUPLES_OK && PQntuples(r.get()) == 1) pid = PQgetvalue(r.get(), 0, 0);
	else err = one_line(PQerrorMessage(c.get()));
	return err;
}

// Asks a SPECIFIC PostgreSQL whether the backend with this pid is encrypted.
static std::string ssl_backend_on(const std::string& host, int port, const std::string& pid) {
	if (pid.empty() || host.empty()) return "";
	// `pid` is BACKEND-CONTROLLED data -- it arrives as a text field through ProxySQL -- and it is
	// about to be concatenated into a query run as a SUPERUSER on the real PostgreSQL. This file also
	// drives a scriptable hostile mock, so refuse anything that is not a plain integer.
	if (pid.find_first_not_of("0123456789") != std::string::npos) {
		diag("refusing to query pg_stat_ssl with a non-numeric backend pid '%s'", pid.c_str());
		return "";
	}
	PGConnPtr d = pg_connect(pg_opts(host, port, cl.pgsql_server_username, cl.pgsql_server_password)
		.dbname("postgres").sslmode("disable").connect_timeout(10));
	if (!is_connected(d)) {
		// SAY SO when the ORACLE is what failed: the caller turns "" into "not found", which would
		// otherwise read as the pooled-TLS path being broken.
		diag("direct connection to %s:%d FAILED, so pg_stat_ssl could not be read for pid %s -- the "
		     "assertion below reports 'not found' for that reason, NOT because the pooled connection is wrong: %s",
		     host.c_str(), port, pid.c_str(), d ? one_line(PQerrorMessage(d.get())).c_str() : "null connection");
		return "";
	}
	return pg_scalar(d.get(), "SELECT ssl::text FROM pg_stat_ssl WHERE pid=" + pid);
}

// A pid returned by a query just run through the single-server SSL_HG belongs to
// cl.pgsql_server_host by construction.
static std::string ssl_backend(const std::string& pid) {
	return ssl_backend_on(cl.pgsql_server_host, cl.pgsql_server_port, pid);
}

static void ssl_scenario_a() {
	// Session 1 establishes a backend connection and pools it; session 2 must pick that same
	// connection up and use it, and its real transport must still match what use_ssl asked for. The
	// use_ssl=0 rows are not filler: they are the control, proving the encryption assertion reads a
	// real per-connection property rather than a constant.
	for (const SslCombo& c : SSL_COMBOS) {
		if (!ssl_fresh_server(c.backend_ssl)) return;
		const bool want_enc = (std::string(c.want_backend) == "t");
		const std::string tag = "use_ssl=" + std::to_string(c.backend_ssl) + "/sslmode=" + c.client_sslmode;

		std::string a1, a2;
		const std::string ea1 = ssl_probe(a1, c.client_sslmode);
		// Session 1's backend must be back on the FREE list before session 2 asks for one; otherwise
		// session 2 opens a FRESH connection and the reuse assertion fails for a scheduling reason.
		if (!wait_until([&] { return ssl_pool_free() >= 1; })) {
			diag("A[%s]: nothing returned to the pool after session 1; session 2 may open a fresh "
			     "connection and the reuse assertion below would then fail for a scheduling reason "
			     "rather than a TLS one", tag.c_str());
		}
		const std::string ea2 = ssl_probe(a2, c.client_sslmode);
		ok(ea1.empty() && ea2.empty() && !a1.empty() && !a2.empty(),
		   "A[%s]: two separate sessions were both served (pids '%s','%s')%s%s",
		   tag.c_str(), a1.empty() ? "-" : a1.c_str(), a2.empty() ? "-" : a2.c_str(),
		   (ea1.empty() && ea2.empty()) ? "" : " -- ", ea1.empty() ? ea2.c_str() : ea1.c_str());

		ok(!a1.empty() && a1 == a2,
		   "A[%s]: session 2 reused the SAME pooled connection (pid '%s' then '%s') "
		   "-- differing pids would mean the pooled-reuse path was never exercised",
		   tag.c_str(), a1.empty() ? "-" : a1.c_str(), a2.empty() ? "-" : a2.c_str());

		// The BACKEND leg's real state, read from PostgreSQL itself. Client sslmode=require is its own
		// proof that the FRONTEND leg is encrypted (libpq aborts otherwise), so a row where the two legs
		// disagree is what proves they are independent.
		const std::string assl = ssl_backend(a2);
		const bool enc = (assl == "t" || assl == "true");
		ok(!assl.empty() && enc == want_enc,
		   "A[%s]: the reused connection's backend encryption follows use_ssl and NOT "
		   "the client leg (pg_stat_ssl.ssl='%s', want '%s')",
		   tag.c_str(), assl.empty() ? "not found" : assl.c_str(), c.want_backend);

		std::string a3;
		const std::string ea3 = ssl_probe(a3, c.client_sslmode);
		ok(ea3.empty() && !a3.empty(),
		   "A[%s]: a third session is served too (pid '%s')%s%s", tag.c_str(),
		   a3.empty() ? "-" : a3.c_str(), ea3.empty() ? "" : " -- ", ea3.c_str());

		// Positive proof that the NATIVE path served these queries: every other check here (query
		// served, pg_stat_ssl, matching pids) would be satisfied by a libpq connection too.
		const std::string native_problem = native_pool_mode_problem(admin(), SSL_HG);
		ok(native_problem.empty(),
		   "A[%s]: every pooled connection of the hostgroup reports native_mode=true%s%s",
		   tag.c_str(), native_problem.empty() ? "" : " -- ", native_problem.c_str());

		// ---- pool-wide: EVERY pooled connection, not just the probed one ----
		std::vector<PooledConn> pooled;
		wait_until([&] { pooled = ssl_pool_conns(); return !pooled.empty(); });

		// CROSS-CHECK ProxySQL's claim against the BACKEND's own report. The checks below are keyed on
		// a pid ProxySQL ASSERTS, whereas a1/a2 came from the backend itself. A wrong backend_pid would
		// silently send the encryption checks to some OTHER connection's pg_stat_ssl row -- and on the
		// use_ssl=0 rows any plaintext connection on the server would satisfy them.
		bool pool_has_a2 = false;
		for (const PooledConn& pc : pooled) {
			if (!a2.empty() && pc.pid == a2) { pool_has_a2 = true; break; }
		}

		int checked = 0, correct = 0, agree = 0, nopid = 0, noclaim = 0;
		for (const PooledConn& pc : pooled) {
			// No pid means the pool cannot be correlated with pg_stat_ssl at all: counted and failed on.
			if (pc.pid.empty() || pc.pid == "0") { nopid++; continue; }
			// Ask THIS connection's own server, not a global default.
			const std::string truth = ssl_backend_on(pc.host, pc.port, pc.pid);
			if (truth.empty()) continue;   // deliberately NOT counted in `checked`
			checked++;
			const bool e = (truth == "t" || truth == "true");
			if (e == want_enc) correct++;
			// An ABSENT claim must not read as agreement: ("" == "YES") is false, which equals `e` on
			// every use_ssl=0 row. Judge the claim only when there IS one; testing both literals also
			// catches a re-encoding of the field.
			if (pc.claim != "YES" && pc.claim != "NO") noclaim++;
			else if ((pc.claim == "YES") == e) agree++;
		}

		// `checked` must equal the pool size, not merely be non-zero: a connection that vanished from
		// pg_stat_ssl between enumerating the pool and checking it must shrink the pass, never the
		// denominator.
		ok(!pooled.empty() && nopid == 0 && pool_has_a2 && checked == (int)pooled.size() && correct == checked,
		   "A[%s]: EVERY connection in the pool is encrypted as use_ssl asked, not just "
		   "the probed one, and the pool really holds the connection session 2 used "
		   "(pid '%s' %s; %d pooled, %d verified against pg_stat_ssl, %d correct, "
		   "%d with no usable backend_pid)",
		   tag.c_str(), a2.empty() ? "-" : a2.c_str(), pool_has_a2 ? "present" : "MISSING",
		   (int)pooled.size(), checked, correct, nopid);

		// ProxySQL's own account of its transport, CHECKED against PostgreSQL's rather than trusted.
		ok(checked > 0 && noclaim == 0 && agree == checked,
		   "A[%s]: ProxySQL's using_ssl agrees with pg_stat_ssl for all %d verified "
		   "pooled connection(s) (%d agree, %d with no usable using_ssl claim)",
		   tag.c_str(), checked, agree, noclaim);
	}
}

static void ssl_scenario_b() {
	if (!ssl_fresh_server(1)) return;
	std::string pid1;
	const std::string err1 = ssl_probe(pid1);
	ok(err1.empty() && !pid1.empty(),
	   "B: query 1 served over a use_ssl=1 backend (pid '%s')%s%s",
	   pid1.empty() ? "-" : pid1.c_str(), err1.empty() ? "" : " -- ", err1.c_str());

	const std::string ssl1 = ssl_backend(pid1);
	ok(ssl1 == "t" || ssl1 == "true",
	   "B: that backend connection is genuinely TLS-encrypted (pg_stat_ssl.ssl='%s')",
	   ssl1.empty() ? "not found" : ssl1.c_str());

	// ---- turn use_ssl OFF, WITHOUT draining the pool: the whole point of the scenario is that the
	// already-established TLS connection stays warm across the change.
	{
		PGconn* a = admin();
		pg_exec_ok(a, "UPDATE pgsql_servers SET use_ssl=0" + ssl_server_where());
		pg_exec_ok(a, "LOAD PGSQL SERVERS TO RUNTIME");
		long long seen = -1;
		if (!wait_until([&] { seen = pg_scalar_ll(a, "SELECT use_ssl FROM runtime_pgsql_servers" + ssl_server_where(), -1);
		                      return seen == 0; })) {
			diag("server %s:%d still advertises use_ssl=%lld after LOAD; query 2 may not be exercising "
			     "the config-disagrees-with-connection case", cl.pgsql_server_host, cl.pgsql_server_port, seen);
		}
		// Whether the warm connection survived is what makes the next probe meaningful.
		diag("after use_ssl=0 landed, hostgroup %d holds %lld pooled connection(s)", SSL_HG, ssl_pool_free());
	}

	// ---- the warm TLS connection must still serve ----
	std::string pid2;
	const std::string err2 = ssl_probe(pid2);
	ok(err2.empty() && !pid2.empty(),
	   "B: query 2 served after use_ssl was turned off with a warm TLS connection (pid '%s')%s%s",
	   pid2.empty() ? "-" : pid2.c_str(), err2.empty() ? "" : " -- ", err2.c_str());

	// Diagnostic, not an assertion: whether the warm TLS connection was actually reused is
	// ProxySQL's pooling decision, not this test's contract.
	if (!pid2.empty()) {
		const std::string ssl2 = ssl_backend(pid2);
		diag("query 2: pid '%s' (%s), pg_stat_ssl.ssl='%s'", pid2.c_str(),
		     (pid1 == pid2) ? "SAME connection reused" : "new connection", ssl2.empty() ? "not found" : ssl2.c_str());
	}
}

static void ssl_scenario_d() {
	// Scenarios A and B each hand a connection over once. A lifetime bug that survives the first
	// handoff and trips on a later one -- or that corrupts one connection out of several in the
	// pool -- passes both. Under ASAN this is the shape that turns a stale SSL pointer into a reported
	// use-after-free rather than a silent success.
	if (!ssl_fresh_server(1)) return;
	std::vector<PGConnPtr> clients;
	int connected = 0;
	std::string connect_err;
	for (int i = 0; i < CHURN_CLIENTS; i++) {
		PGConnPtr c = ssl_client("require");
		if (is_connected(c)) connected++;
		else if (connect_err.empty()) connect_err = one_line(c ? PQerrorMessage(c.get()) : "null connection");
		clients.push_back(std::move(c));
	}

	int served = 0, failed = 0;
	std::set<std::string> pids;
	std::string first_err;
	for (int r = 0; r < CHURN_ROUNDS; r++) {
		// Fire every query BEFORE collecting any of them, so they are in flight simultaneously.
		// Issued synchronously, ProxySQL would multiplex all of them onto a SINGLE pooled connection
		// (measured: 32 queries, one backend pid), never building a pool of several TLS connections.
		std::vector<bool> sent(clients.size(), false);
		for (size_t i = 0; i < clients.size(); i++) {
			if (!is_connected(clients[i])) continue;
			sent[i] = (PQsendQuery(clients[i].get(), SSL_PID_QUERY) == 1);
		}
		for (size_t i = 0; i < clients.size(); i++) {
			PGConnPtr& c = clients[i];
			if (!is_connected(c) || !sent[i]) {
				failed++;
				if (first_err.empty() && c) first_err = one_line(PQerrorMessage(c.get()));
				continue;
			}
			// PQgetResult must be drained to NULL before the connection can be used again.
			bool got = false;
			while (PGresult* res = PQgetResult(c.get())) {
				if (!got && PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1) {
					pids.insert(PQgetvalue(res, 0, 0));
					got = true;
				}
				PQclear(res);
			}
			if (got) served++;
			else {
				failed++;
				if (first_err.empty()) first_err = one_line(PQerrorMessage(c.get()));
			}
		}
	}
	const int total = CHURN_CLIENTS * CHURN_ROUNDS;

	ok(connected == CHURN_CLIENTS,
	   "D: all %d concurrent client sessions connected over TLS (%d ok)%s%s",
	   CHURN_CLIENTS, connected, connect_err.empty() ? "" : " -- ", connect_err.c_str());

	ok(served == total,
	   "D: all %d queries across %d interleaved sessions were served (%d ok, %d failed)%s%s",
	   total, CHURN_CLIENTS, served, failed, first_err.empty() ? "" : " -- ", first_err.c_str());

	// Reuse actually happened. At most CHURN_CLIENTS sessions are ever in flight, so more distinct
	// pids than that means connections were destroyed and recreated rather than pooled.
	std::string pidlist;
	for (const std::string& p : pids) { if (!pidlist.empty()) pidlist += ","; pidlist += p; }
	ok(!pids.empty() && (int)pids.size() <= CHURN_CLIENTS,
	   "D: %d queries were served by only %d distinct backend connection(s) [%s] "
	   "-- pooled reuse, not one connection per query",
	   total, (int)pids.size(), pidlist.empty() ? "-" : pidlist.c_str());

	// Every connection that carried this traffic must STILL be encrypted.
	int found = 0, encrypted = 0;
	for (const std::string& p : pids) {
		const std::string s = ssl_backend(p);
		if (s.empty()) continue;
		found++;
		if (s == "t" || s == "true") encrypted++;
	}
	// BOTH guards are required: `found == pids.size()` stops a pid missing from pg_stat_ssl from
	// shrinking the DENOMINATOR, and `!pids.empty()` stops the whole thing passing VACUOUSLY at 0 == 0
	// when no connection was ever established.
	ok(!pids.empty() && found == (int)pids.size() && encrypted == found,
	   "D: every backend connection used during churn is still TLS-encrypted "
	   "(%d of %d connections found in pg_stat_ssl, %d encrypted)",
	   found, (int)pids.size(), encrypted);
}

static void scenario_ssl_reuse() {
	PGconn* a = admin();
	const std::string user = sql_literal(cl.pgsql_username);
	std::string orig_hg = pg_scalar(a, "SELECT default_hostgroup FROM pgsql_users WHERE username=" + user + " LIMIT 1");
	if (orig_hg.empty()) orig_hg = "0";

	const bool registered =
		pg_exec_ok(a, "INSERT INTO pgsql_servers (hostgroup_id,hostname,port,use_ssl,comment) VALUES ("
			+ std::to_string(SSL_HG) + "," + sql_literal(cl.pgsql_server_host) + ","
			+ std::to_string(cl.pgsql_server_port) + ",0,'native tls pool reuse')")
		&& pg_exec_ok(a, "LOAD PGSQL SERVERS TO RUNTIME");
	if (!registered) { g_abort = "could not add the server to hostgroup " + std::to_string(SSL_HG); return; }
	if (!pg_exec_ok(a, "UPDATE pgsql_users SET default_hostgroup=" + std::to_string(SSL_HG) + " WHERE username=" + user)
	    || !pg_exec_ok(a, "LOAD PGSQL USERS TO RUNTIME")) {
		g_abort = std::string("cannot point ") + cl.pgsql_username + " at hostgroup " + std::to_string(SSL_HG);
		return;
	}

	const int start = tests_last();
	ssl_scenario_a();
	// Scenarios B and D only run once A has accounted for all its assertions: an A that stopped
	// early has set g_abort, and the rest is reported as not run.
	if (tests_last() - start == SSL_COMBO_COUNT * SSL_A_PER_COMBO) ssl_scenario_b();
	if (tests_last() - start == SSL_COMBO_COUNT * SSL_A_PER_COMBO + 3) ssl_scenario_d();
	if (tests_last() - start == SSL_COMBO_COUNT * SSL_A_PER_COMBO + 3 + 4) {
		PGConnPtr a2 = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10));
		ok(is_connected(a2) && pg_scalar(a2.get(), "SELECT 1") == "1", "ProxySQL still alive afterwards");
	}

	// Later scenarios of this file connect as the same user and need hostgroup 0 again.
	if (!pg_exec_ok(a, "UPDATE pgsql_users SET default_hostgroup=" + orig_hg + " WHERE username=" + user)
	    || !pg_exec_ok(a, "LOAD PGSQL USERS TO RUNTIME")) {
		diag("could not point %s back at hostgroup %s: later scenarios will fail", cl.pgsql_username, orig_hg.c_str());
	}
}

// ============================================================================================
//  Hostile backend
// ============================================================================================
//
// The bar for every case is the same three invariants, checked after each:
//   1. ProxySQL is still alive and its admin interface answers.
//   2. The proxy still serves the REAL backend -- a hostile connection must not poison unrelated
//      traffic.
//   3. No backend connections are left stranded in the mock's hostgroup pool.
//
// A case that produces a clean client error passes. A case that crashes, hangs, or leaks fails.
// What the SQLSTATE happens to be is mostly not asserted -- the point is robustness, not a specific
// error string.
//
// EXPECTATIONS AND HONESTY. Most cases here are EXPLORATORY. Predictions exist for the framing and
// bounds cases; the response to a forged SCRAM signature, a stray second ReadyForQuery, or an
// idle-pool NotificationResponse is not known in advance. Any failure is a NEW FINDING, to be
// investigated and reported -- never normalised away or relabelled flaky.
//
// ONE CASE IS A PROBER, NOT A PROOF. Case R1 targets defect D4 (lib/PgSQL_Connection.cpp returns -1
// on EOF while ignoring `got`, discarding an already-framed complete result; the TLS branch correctly
// returns `got ? 1 : -1`). Triggering it requires the FINAL recv() to return exactly 16384 bytes,
// which a black-box test cannot arrange over TCP: ProxySQL wakes on the first readable segment (~1448
// bytes over a Docker bridge), and any short read mid-stream destroys the alignment. R1 therefore
// retries a bounded number of times and reports "D4 not observed in N iterations" when it does not
// fire. That is NOT evidence the defect is absent; R1 must never be treated as a regression guard.
//
// When investigating a failure it is worth running the SAME corpus against the libpq path -- flip
// pgsql-use_native_backend_protocol to false in main() and diff the two runs. That answers "is this
// native-specific, or does the libpq path do the same?", which is how #6109 and #6110 were
// established as pre-existing v3.0 defects rather than native regressions. It is a debugging
// technique, not something CI needs to toggle.

// ProxySQL_Uptime at the previous check. A crash under a supervisor is answering again within a
// second, so "admin replies" cannot tell a survivor from a fresh process; uptime only goes up in one
// run, and a lower reading means it died and came back.
static long long g_last_uptime = -1;

// The post-case invariants 1 and 2. Returns "" when healthy, else what broke.
static std::string hostile_invariants() {
	// 1. ProxySQL alive / admin answering. Reconnect once: a crashed proxy fails the reconnect too,
	//    so this does not mask a crash.
	if (pg_scalar(admin(), "SELECT 1") != "1") {
		g_admin = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10));
		if (!is_connected(g_admin)) return "ProxySQL admin unreachable (proxy down?)";
		if (pg_scalar(admin(), "SELECT 1") != "1") return "ProxySQL admin not answering";
	}
	// 1b. And it is the SAME ProxySQL that was answering before this case.
	{
		const long long now = pg_stat_global(admin(), "ProxySQL_Uptime", -1);
		const long long prev = g_last_uptime;
		if (now >= 0) g_last_uptime = now;
		if (prev >= 0 && now >= 0 && now < prev) return "ProxySQL restarted during this case (uptime went backwards)";
	}
	// 2. The real backend still serves traffic through the proxy.
	{
		PGConnPtr c = native_client_conn(10);
		if (!is_connected(c)) return "real-backend traffic broken after hostile case";
		if (pg_scalar(c.get(), "SELECT 1") != "1") return "real-backend query failed after hostile case";
	}
	return "";
}

// Invariant 3: backend connections still held for the mock's hostgroup.
//
// The pool drains ASYNCHRONOUSLY: ProxySQL retries a failing backend many times (10-20 connects per
// hostile case were observed), and teardown of the last attempt can still be in flight when the
// client's error surfaces. Sampling immediately reports connections on their way out as leaks, so
// this polls to zero for a bounded window COMFORTABLY above the natural drain time (a budget sitting
// right on it made verdicts flip between runs of an identical binary). A genuinely stranded connection
// still fails, it just takes longer to say so. `drain_ms` reports how long the drain took, so a
// future shift shows up as a number instead of a coin flip.
static int mock_pool_leftover(int* drain_ms = nullptr) {
	const auto t0 = std::chrono::steady_clock::now();
	const long long left = pg_pool_wait(admin(), MOCK_HG, "ConnUsed+ConnFree", 0, 10000);
	if (drain_ms) *drain_ms = (int)ms_since(t0);
	return (int)left;
}

/**
 * Runs one hostile case end to end and emits exactly one assertion.
 * @param expect_err Text the client's error MUST contain. Survival alone is weak where the point is
 *   WHICH way the connect failed: a proxy that quietly connected in the clear where TLS was required
 *   survives too.
 * @param must_serve The client must get its result.
 */
static void hostile_case(const char* label, const std::vector<Step>& script, const char* query = "SELECT 1",
                         int use_ssl = 0, const char* expect_err = nullptr, bool must_serve = false) {
	mock_reset(use_ssl);
	mock_arm(script);

	std::string clierr;
	const bool served = mock_query(clierr, query);   // must simply RETURN

	const std::string broke = hostile_invariants();
	int drain_ms = 0;
	const int stranded = mock_pool_leftover(&drain_ms);
	const std::string first_line = one_line(clierr);
	const bool err_ok = (expect_err == nullptr) || (clierr.find(expect_err) != std::string::npos);

	ok(broke.empty() && stranded == 0 && err_ok && (!must_serve || served),
	   "%s: proxy survived (client %s: %s; mock conns=%d; pool leftover=%d; drain=%dms)%s%s%s%s",
	   label, served ? "served" : "errored", first_line.empty() ? "-" : first_line.c_str(),
	   mock().connections_accepted(), stranded, drain_ms,
	   broke.empty() ? "" : " -- BROKE: ", broke.c_str(),
	   err_ok ? "" : " -- EXPECTED ERROR MISSING: ", err_ok ? "" : expect_err);
}

// -------------------------------------------------------------------- connect phase (TLS)
//
// ProxySQL starts a TLS handshake and then has it taken away -- surface a real PostgreSQL never
// produces, since it completes the handshake it agreed to.
//
// NOT REGRESSION GUARDS for the teardown defect they visit: both passed against a build carrying it,
// because the crash also needs the session to still be holding the dead connection. That guard is
// pgsql_native_teardown_state_unit-t.
static void scenario_hostile_connect() {
	// C1: agrees to TLS, then never says another word. The connect is abandoned on the overall
	// timeout while still inside the handshake.
	hostile_case("C1 TLS handshake abandoned on the connect timeout",
		{ step_expect_startup(),          // the 8-byte SSLRequest
		  step_send("S"),                 // yes to TLS -- and then silence
		  step_sleep(30000) },
		"SELECT 1", /*use_ssl=*/1, "Max connect timeout reached");

	// C2: agrees to TLS and drops the socket, so the handshake fails at once and the retry budget is
	// spent rather than the clock.
	hostile_case("C2 backend closes the socket mid-TLS-handshake",
		{ step_expect_startup(), step_send("S"), step_close() },
		"SELECT 1", /*use_ssl=*/1, "backend closed during TLS handshake");

	// C3: refuses TLS outright. use_ssl means required, so the connect must fail rather than quietly
	// continue in the clear.
	hostile_case("C3 backend refuses SSLRequest when use_ssl is set",
		{ step_expect_startup(),
		  step_send("N"),                 // no TLS -- and no downgrade allowed
		  step_close() },
		"SELECT 1", /*use_ssl=*/1, "server does not support SSL");

	// C4: answers the SSLRequest with a byte that is neither 'S' nor 'N' -- a protocol violation, not
	// a reason to guess.
	hostile_case("C4 garbage byte in reply to SSLRequest",
		{ step_expect_startup(), step_send("X"), step_close() },
		"SELECT 1", /*use_ssl=*/1, "unexpected SSLRequest reply byte");

	// C5: answers the ClientHello with nonsense, so the handshake fails inside OpenSSL rather than at
	// the socket. Nothing else reaches that branch.
	hostile_case("C5 garbage instead of a ServerHello",
		{ step_expect_startup(),
		  step_send("S"),
		  step_send(std::string(64, '\x41')),   // not a TLS record by any reading
		  step_close() },
		"SELECT 1", /*use_ssl=*/1, "TLS handshake failed");
}

// ------------------------------------------------------------------- encrypted transport
//
// The same hostility with a real TLS session in between, which is a different read path: bytes
// arrive through SSL_read, and record boundaries have nothing to do with message boundaries, so one
// message can span records and several can share one.
static void scenario_hostile_tls() {
	// T1: control. Without it every case below could "pass" with the proxy never getting past the
	// handshake, and the fixture rather than ProxySQL being at fault.
	hostile_case("T1 control: a result arrives over a real TLS connection",
		{ step_expect_startup(),               // the SSLRequest
		  step_send("S"),
		  step_tls_accept(),                   // everything after this is encrypted
		  step_expect_startup(),               // the real StartupMessage
		  step_send(accepted_handshake()),
		  step_expect_query(),
		  step_send(pgmb_simple_result("c", "1", 1)),
		  step_sleep(200), step_close() },
		"SELECT 1", /*use_ssl=*/1, nullptr, /*must_serve=*/true);

	// T2: a DataRow whose field length runs past its own message, encrypted. R14 is the plaintext
	// twin: the check must survive reassembly, not depend on delivery.
	{
		std::string bad = pgmb_row_description_1col("c", 25);
		std::string payload = pgmb_be16(1) + pgmb_be32(9999) + "short";
		pgmb_append_msg(bad, 'D', payload);
		bad += pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I');
		hostile_case("T2 DataRow field length overruns the message, over TLS",
			{ step_expect_startup(), step_send("S"), step_tls_accept(),
			  step_expect_startup(), step_send(accepted_handshake()),
			  step_expect_query(), step_send(bad), step_sleep(200) },
			"SELECT 1", /*use_ssl=*/1, "insufficient data in \"D\" message");
	}

	// T3: one byte per write, so every byte is its own TLS record and no message ever arrives whole.
	// The client must still get the result.
	hostile_case("T3 result delivered one byte per TLS record",
		{ step_expect_startup(), step_send("S"), step_tls_accept(),
		  step_expect_startup(), step_send(accepted_handshake()),
		  step_expect_query(),
		  step_send(pgmb_simple_result("c", "1", 3), /*chunk_bytes=*/1),
		  step_sleep(300), step_close() },
		"SELECT 1", /*use_ssl=*/1, nullptr, /*must_serve=*/true);

	// T4: the backend disappears mid-result, so the TLS session ends with no close_notify -- which
	// SSL_read reports differently from a clean shutdown.
	{
		std::string half = pgmb_row_description_1col("c", 25) + pgmb_data_row_1col("1");
		hostile_case("T4 backend vanishes mid-result, over TLS",
			{ step_expect_startup(), step_send("S"), step_tls_accept(),
			  step_expect_startup(), step_send(accepted_handshake()),
			  step_expect_query(), step_send(half), step_close() },
			"SELECT 1", /*use_ssl=*/1);
	}

	// T5: a TLS 1.3 key update mid-result -- the only way to make ProxySQL's reader owe the backend a
	// write before it can decrypt more. Waiting on the wrong direction there hangs rather than errors,
	// so the client getting its result is the assertion.
	{
		std::string head = pgmb_row_description_1col("c", 25) + pgmb_data_row_1col("1");
		std::string tail = pgmb_data_row_1col("2") + pgmb_command_complete("SELECT 2") + pgmb_ready_for_query('I');
		hostile_case("T5 TLS key update mid-result",
			{ step_expect_startup(), step_send("S"), step_tls_accept(),
			  step_expect_startup(), step_send(accepted_handshake()),
			  step_expect_query(),
			  step_send(head), step_tls_key_update(), step_send(tail),
			  step_sleep(300), step_close() },
			"SELECT 1", /*use_ssl=*/1, nullptr, /*must_serve=*/true);
	}

	// T6: a query too large for one socket write, against a backend that stops reading mid-send.
	// ProxySQL must hold the ciphertext it could not write and finish later; dropped or reordered, the
	// query the mock finally reads is not the one sent.
	{
		std::string big = "SELECT '";
		big.append(4 * 1024 * 1024, 'q');
		big += "'";
		hostile_case("T6 oversized query while the backend is not reading",
			{ step_expect_startup(), step_send("S"), step_tls_accept(),
			  step_expect_startup(), step_send(accepted_handshake()),
			  step_sleep(2000),                // socket fills while ProxySQL sends
			  step_expect_query(),
			  step_send(pgmb_simple_result("c", "1", 1)),
			  step_sleep(200), step_close() },
			big.c_str(), /*use_ssl=*/1, nullptr, /*must_serve=*/true);
	}
}

// ---------------------------------------------------------------------------- auth phase
static void scenario_hostile_auth() {
	// A1: ErrorResponse where an Authentication message belongs. The backend's error fields should
	// reach the client rather than a generic failure.
	hostile_case("A1 ErrorResponse instead of Authentication",
		{ step_expect_startup(), step_send(pgmb_error_response("28000", "mock: no such role")), step_close() });

	// A2: a message type that has no meaning during authentication.
	hostile_case("A2 unexpected message type during auth",
		{ step_expect_startup(),
		  step_send(pgmb_command_complete("SELECT 1")),   // 'C' out of nowhere
		  step_close() });

	// A3: Authentication message too short to hold its own subtype code.
	hostile_case("A3 Authentication payload shorter than 4 bytes",
		{ step_expect_startup(),
		  step_send(std::string("R") + pgmb_be32(6) + "xx"),   // len 6 => 2-byte payload
		  step_close() });

	// A4: AuthenticationMD5Password promising a salt it does not supply.
	hostile_case("A4 md5 challenge with a truncated salt",
		{ step_expect_startup(),
		  step_send(pgmb_auth_raw(5, "ab")),               // 2 salt bytes, needs 4
		  step_close() });

	// A5/A6: mechanisms the native path cannot do. They fail where they are detected -- there is no
	// retry with libpq, which could not complete them either -- and what is asserted is that ProxySQL
	// handles it without crashing or hanging.
	hostile_case("A5 GSSAPI challenge (capability gap)",
		{ step_expect_startup(), step_send(pgmb_auth_raw(7, "")), step_close() });
	hostile_case("A6 undefined authentication subtype",
		{ step_expect_startup(), step_send(pgmb_auth_raw(99, "")), step_close() });

	// A7: SASL offered with an empty mechanism list.
	hostile_case("A7 SASL with an empty mechanism list",
		{ step_expect_startup(), step_send(pgmb_auth_sasl({})), step_close() });

	// A8 (positive control): a full, HONEST SCRAM-SHA-256 exchange. This must succeed. Without it,
	// A9's rejection could be caused by anything at all -- this is what makes A9 a statement about
	// signature verification.
	{
		mock_reset(0);
		mock_arm({ step_expect_startup(),
		           step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
		           step_scram_server_first(false),
		           step_scram_server_final(false),
		           step_send(accepted_handshake()),
		           step_expect_query(),                            // the Query
		           step_send(pgmb_simple_result("c", "1", 1)),
		           step_sleep(300) });
		std::string err;
		const bool served = mock_query(err);
		ok(served, "A8 control: honest SCRAM-SHA-256 exchange authenticates and serves a result%s%s",
		   served ? "" : " -- ", served ? "" : one_line(err).c_str());
	}

	// A9 (SECURITY): the server returns a SCRAM final message whose signature it could not have
	// computed without the shared secret. ProxySQL verifies it via pg_scram_verify_server_final() --
	// the sole defence against a spoofed or MITM'd backend. Accepting this would mean authenticating
	// to any server that merely claims to be the right one.
	{
		// A8 just authenticated successfully and left its connection in the pool. Without this drain
		// the proxy serves A9 from it, the forged-signature script never runs, and the assertion
		// reports an impersonation that was never attempted.
		mock_reset(0);
		mock_arm({ step_expect_startup(),
		           step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
		           step_scram_server_first(false),
		           step_scram_server_final(true),                  // forged signature
		           step_send(accepted_handshake()),                // pretend all is well
		           step_expect_query(),
		           step_send(pgmb_simple_result("c", "1", 1)),
		           step_sleep(300) });
		std::string err;
		const bool served = mock_query(err);
		ok(!served,
		   "A9 SECURITY: forged SCRAM server signature must be REJECTED "
		   "(served=%s) -- a served result means server impersonation succeeds",
		   served ? "YES (BAD)" : "no");
	}

	// A10: server nonce that does not extend the client nonce (RFC 5802 breach).
	{
		mock_reset(0);
		mock_arm({ step_expect_startup(),
		           step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
		           step_scram_server_first(true),                  // bad nonce
		           step_sleep(300),
		           step_close() });
		std::string err;
		const bool served = mock_query(err);
		ok(!served, "A10 SECURITY: server nonce not extending the client nonce must be rejected (served=%s)",
		   served ? "YES (BAD)" : "no");
	}

	// A11/A12: disappearing mid-handshake.
	hostile_case("A11 FIN immediately after the startup packet",
		{ step_expect_startup(), step_close() });
	hostile_case("A12 FIN after AuthenticationOk, before ReadyForQuery",
		{ step_expect_startup(), step_send(pgmb_auth_ok()), step_close() });

	// A13: the whole handshake delivered one byte per write, so every length field is split across
	// reads.
	hostile_case("A13 handshake delivered one byte at a time",
		{ step_expect_startup(),
		  step_send(accepted_handshake(), /*chunk*/1, /*delay_us*/200),
		  step_expect_query(),
		  step_send(pgmb_simple_result("c", "1", 1), 1, 200),
		  step_sleep(300) });

	// ---- A14-A18: branches of native_drive_auth() that a real PostgreSQL cannot produce, so only
	// the mock can reach them.

	// A14: SCRAM-SHA-256-PLUS advertised as the ONLY mechanism, over a PLAINTEXT connection. Channel
	// binding has no meaning without TLS, so mechanism selection must refuse the connect (with a
	// message naming use_ssl) rather than try to derive a tls-server-end-point digest from a NULL SSL*.
	// The SCRAM mechanism matrix asserts the refusal itself; this case asserts the proxy survives it.
	hostile_case("A14 SCRAM-SHA-256-PLUS offered alone over plaintext",
		{ step_expect_startup(),
		  step_send(pgmb_auth_sasl({ "SCRAM-SHA-256-PLUS" })),
		  step_sleep(300),
		  step_close() });

	// A15/A16: SASL continuation messages with no SASL exchange ever started, so native_scram is
	// NULL. Both guards must reject cleanly rather than dereference it.
	hostile_case("A15 AuthenticationSASLContinue with no SASL exchange started",
		{ step_expect_startup(),
		  step_send(pgmb_auth_sasl_continue("r=nonce,s=c2FsdA==,i=4096")),
		  step_close() });
	hostile_case("A16 AuthenticationSASLFinal with no SASL exchange started",
		{ step_expect_startup(),
		  step_send(pgmb_auth_sasl_final("v=bm90YXNpZ25hdHVyZQ==")),
		  step_close() });

	// A17 (positive control): a NoticeResponse arriving mid-authentication must be IGNORED and the
	// handshake must still complete. Asserting survival alone would pass even if the notice aborted
	// the login, so this one asserts the query is actually SERVED.
	{
		// NoticeResponse payload: (field-type byte + NUL-terminated value)*, then a single 0 byte.
		// Built here rather than with ProxySQL's own encoder, per the harness's independence rule.
		std::string notice;
		{
			std::string payload;
			payload += 'S'; payload += "NOTICE"; payload += '\0';
			payload += 'C'; payload += "00000";  payload += '\0';
			payload += 'M'; payload += "mid-auth notice"; payload += '\0';
			payload += '\0';
			pgmb_append_msg(notice, 'N', payload);
		}
		mock_reset(0);
		mock_arm({ step_expect_startup(),
		           step_send(notice + accepted_handshake()),
		           step_expect_query(),
		           step_send(pgmb_simple_result("c", "1", 1)),
		           step_sleep(300) });
		std::string err;
		const bool served = mock_query(err);
		ok(served, "A17 control: NoticeResponse during auth is ignored and the handshake completes%s%s",
		   served ? "" : " -- ", served ? "" : one_line(err).c_str());
	}

	// A18: a mechanism list whose final name is NOT NUL-terminated -- the payload simply ends
	// mid-name. The scan bounds each name with strnlen(mech, rest_len - i), so the walk must stop at
	// the payload end instead of reading past it. Under ASAN a regression here is a heap
	// buffer-overflow read, not merely a wrong answer.
	hostile_case("A18 SASL mechanism name not NUL-terminated",
		{ step_expect_startup(),
		  step_send(pgmb_auth_raw(10, "SCRAM-SHA-256")),   // no trailing NUL, no list terminator
		  step_close() });
}

// -------------------------------------------------------------------------- result phase
//
// Handshake accepted, then hostile result bytes.
static void scenario_hostile_result() {
	// R1: defect D4 prober. See the group header -- bounded retries, cannot prove absence. A large
	// exact-multiple-of-16384 response followed by FIN. Hand-rolled, so it drains the hostgroup itself:
	// the auth cases before it leave the mock SHUNNED (see mock_reset()).
	{
		mock_reset(0);
		const size_t CHUNKSZ = 16384;
		const size_t TARGET = CHUNKSZ * 64;                 // 1 MiB, exact multiple
		std::string body;
		const bool built = pgmb_result_of_exact_size(body, TARGET);
		int hits = 0, iterations = 0;
		const int MAX_ITER = 50;
		if (built) {
			for (; iterations < MAX_ITER; iterations++) {
				mock_arm({ step_expect_startup(), step_send(accepted_handshake()),
				           step_expect_query(), step_send(body), step_close() });
				std::string err;
				if (!mock_query(err)) {
					if (err.find("backend closed during result fetch") != std::string::npos ||
					    err.find("closed during result fetch") != std::string::npos) {
						hits++;
						diag("D4 HIT on iteration %d: %s", iterations, one_line(err).c_str());
						break;
					}
				}
			}
		}
		if (!built) {
			ok(false, "R1 D4 prober: could not build an exact-size response of %zu bytes", TARGET);
		} else if (hits > 0) {
			ok(false,
			   "R1 D4 CONFIRMED after %d iterations: a fully-delivered %zu-byte result was "
			   "reported as 'backend closed during result fetch' "
			   "[PgSQL_Connection.cpp returns -1 ignoring `got`; the TLS branch does not]",
			   iterations + 1, TARGET);
		} else {
			// Not a pass claim about the code -- a statement about this run.
			ok(true, "R1 D4 not observed in %d iterations (NOT evidence of absence; "
			         "the trigger needs the final recv() to return exactly %zu bytes, "
			         "which is not controllable over TCP)", MAX_ITER, CHUNKSZ);
		}
	}

	// R2 (control for R1): one byte over the multiple. Must be served cleanly.
	{
		mock_reset(0);
		std::string body;
		if (pgmb_result_of_exact_size(body, 16384 * 64 + 1)) {
			mock_arm({ step_expect_startup(), step_send(accepted_handshake()),
			           step_expect_query(), step_send(body), step_close() });
			std::string err;
			const bool served = mock_query(err);
			ok(served, "R2 control: non-multiple-sized result delivered before FIN%s%s",
			   served ? "" : " -- ", served ? "" : one_line(err).c_str());
		} else {
			ok(false, "R2 control: could not build the control response");
		}
	}

	// R3: a DataRow that promises more bytes than the server ever sends.
	hostile_case("R3 truncated DataRow then FIN",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_row_description_1col("c", 25) + std::string("D") + pgmb_be32(1000) + "only-a-few-bytes"),
		  step_close() });

	// R4: a message declaring nearly a gigabyte, then silence. Must not buffer toward the declared
	// size, and must give up rather than wait forever.
	hostile_case("R4 900MB declared length, 100 bytes sent, then silence",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(std::string("D") + pgmb_be32(900u * 1024 * 1024) + std::string(100, 'x')),
		  step_sleep(6000), step_close() });

	// R5: declared length below the 4-byte minimum, mid-result.
	//
	// Same class as R6 and R24: ProxySQL decided the stream is not the protocol, so the client is told
	// why rather than being left to infer it from a dropped connection. Asserting the text is what
	// separates "ProxySQL refused and said so" from "the connection just died", which look identical
	// to a client.
	{
		mock_reset(0);
		mock_arm({ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		           step_send(pgmb_row_description_1col("c", 25) + std::string("D") + pgmb_be32(2)),
		           step_sleep(300), step_close() });
		std::string err;
		const bool served = mock_query(err);
		const bool told = err.find("malformed backend message") != std::string::npos;
		const std::string broke = hostile_invariants();
		int drain_ms = 0;
		const int stranded = mock_pool_leftover(&drain_ms);
		ok(!served && told && broke.empty() && stranded == 0,
		   "R5 malformed frame (declared length 2) mid-result: refused and the client is told why "
		   "(served=%s, error=%s; pool leftover=%d; drain=%dms)%s%s",
		   served ? "YES (BAD)" : "no", err.empty() ? "(none)" : one_line(err).c_str(),
		   stranded, drain_ms, broke.empty() ? "" : " -- BROKE: ", broke.c_str());
	}

	// R6: a message type with no backend-direction meaning, mid-result.
	hostile_case("R6 unrecognised message type mid-result",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_row_description_1col("c", 25) + pgmb_data_row_1col("1")),
		  step_send(std::string("\x7f") + pgmb_be32(8) + "abcd"),   // bogus type
		  step_send(pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I')),
		  step_sleep(300) });

	// R7: a second ReadyForQuery after the result is complete. The drain stops at the first 'Z', so
	// the stray bytes stay buffered on a connection that returns to the pool -- the NEXT query on it
	// is the real test.
	hostile_case("R7 stray extra ReadyForQuery poisoning the next query",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_simple_result("c", "1", 1) + pgmb_ready_for_query('I')),
		  step_expect_query(),
		  step_send(pgmb_simple_result("c", "2", 1)),
		  step_sleep(300) });

	// R8: ErrorResponse whose final field value has no NUL and no terminator.
	hostile_case("R8 ErrorResponse with an unterminated field value",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_error_response_unterminated("42P01") + pgmb_ready_for_query('I')),
		  step_sleep(300) });

	// R9: ParameterStatus with no NUL terminators -- the mid-session tracking path parses these into
	// native_params.
	hostile_case("R9 ParameterStatus with unterminated strings",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(std::string("S") + pgmb_be32(4 + 11) + "no_nul_here"),
		  step_send(pgmb_simple_result("c", "1", 1)),
		  step_sleep(300) });

	// R10: an entire result delivered one byte per write.
	hostile_case("R10 result delivered one byte at a time",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_simple_result("c", "hello", 3), 1, 100),
		  step_sleep(500) });

	// R11: an asynchronous NotificationResponse arriving while the connection sits idle in the pool,
	// followed by a query from a DIFFERENT client. The stray 'A' is buffered on the pooled
	// connection; whether it reaches a client that never issued LISTEN is the question.
	hostile_case("R11 NotificationResponse while idle in the pool",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_simple_result("c", "1", 1)),
		  step_send(pgmb_notification_response(4242, "unlistened_channel", "surprise")),
		  step_expect_query(),
		  step_send(pgmb_simple_result("c", "2", 1)),
		  step_sleep(300) });

	// R12: the length field claims the message is longer than the framer's 1 GiB ceiling
	// (PGSQL_MAX_BACKEND_MSG_LEN). Must be rejected as malformed rather than trusted into an enormous
	// allocation.
	hostile_case("R12 declared length above the 1 GiB framer cap",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(std::string("D") + pgmb_be32(0x40000001u) + std::string(64, 'x')),
		  step_sleep(300), step_close() });

	// R13: a DataRow claiming more columns than it supplies. The framing is valid; only the payload is
	// internally inconsistent, so this reaches any code that parses row structure rather than just
	// forwarding bytes.
	hostile_case("R13 DataRow claiming more columns than it carries",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_row_description_1col("c", 25) +
		            std::string("D") + pgmb_be32(4 + 2 + 4) + pgmb_be16(99) + pgmb_be32(0xffffffffu) +
		            pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I')),
		  step_sleep(300) });

	// R14: a field length that overruns its own message. A parser that trusts the field length
	// without bounding it against payload_len over-reads here.
	hostile_case("R14 DataRow field length overruns the message",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_row_description_1col("c", 25) +
		            std::string("D") + pgmb_be32(4 + 2 + 4 + 2) + pgmb_be16(1) + pgmb_be32(9999) + "ab" +
		            pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I')),
		  step_sleep(300) });

	// R15: RowDescription announcing far more columns than it describes.
	hostile_case("R15 RowDescription with a lying column count",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(std::string("T") + pgmb_be32(4 + 2) + pgmb_be16(500) +
		            pgmb_command_complete("SELECT 0") + pgmb_ready_for_query('I')),
		  step_sleep(300) });

	// R16: ReadyForQuery carrying an undefined transaction-status byte. Valid values are 'I', 'T',
	// 'E'; the byte is cached as the connection's txn state and drives pooling decisions.
	hostile_case("R16 ReadyForQuery with an invalid status byte",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_row_description_1col("c", 25) + pgmb_data_row_1col("1") + pgmb_command_complete("SELECT 1")),
		  step_send(std::string("Z") + pgmb_be32(5) + "X"),
		  step_sleep(300) });

	// R18: an unterminated CommandComplete tag. The trailing ParseComplete is there because its label
	// '1' is a digit: a parse that runs off the end of the tag swallows it and reports 91 rows for a
	// tag that says 9. The proxy survives either way and ASAN cannot see it, so the row count is the
	// only verdict.
	static const char* R18_QUERY = "SELECT 1 AS r18_probe";
	hostile_case("R18 CommandComplete tag without a NUL terminator",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(std::string("C") + pgmb_be32(4 + 8) + "INSERT 9" +
		            std::string("1") + pgmb_be32(4) +   // ParseComplete: label is a digit
		            pgmb_ready_for_query('I')),
		  step_sleep(300) },
		R18_QUERY);
	{
		// The alias survives digest normalisation, which isolates this row. Reading count_star first
		// stops a probe that never reached the digest from passing as a row count of zero.
		const std::string seen = pg_scalar(admin(), "SELECT IFNULL(SUM(count_star),0) FROM stats_pgsql_query_digest "
			"WHERE digest_text LIKE '%r18_probe%'");
		const std::string rows = pg_scalar(admin(), "SELECT IFNULL(SUM(sum_rows_affected),0) FROM stats_pgsql_query_digest "
			"WHERE digest_text LIKE '%r18_probe%'");
		ok(seen != "0" && seen != "" && rows == "0",
		   "R18 affected rows recorded from an unterminated tag: %s (query seen %s times); "
		   "expected 0 -- any value means the tag was parsed past the end of the message, "
		   "and 91 is the trailing ParseComplete label read as a digit",
		   rows.empty() ? "(no row)" : rows.c_str(), seen.empty() ? "(no row)" : seen.c_str());
	}

	// R19: a CommandComplete tag whose trailing number is far wider than 64 bits, exercising the
	// strtoull path that produces affected_rows.
	hostile_case("R19 CommandComplete with an absurd row count",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_command_complete("INSERT 0 999999999999999999999999999999") + pgmb_ready_for_query('I')),
		  step_sleep(300) });

	// R20: CopyInResponse arriving where the native drive cannot supply CopyData. There is an explicit
	// CopyFail safety net for this that no test reaches with a real backend.
	hostile_case("R20 unexpected CopyInResponse (CopyFail safety net)",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(std::string("G") + pgmb_be32(4 + 1 + 2) + std::string(1, '\0') + pgmb_be16(0)),
		  step_expect_message(),                    // the CopyFail ProxySQL should send
		  step_send(pgmb_error_response("57014", "COPY aborted by client") + pgmb_ready_for_query('I')),
		  step_sleep(300) });

	// R21: an unsolicited NoticeResponse burst before the result. Notices are legal at any time and
	// must not be mistaken for the result stream.
	hostile_case("R21 notice burst before the result",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_error_response("00000", "notice one").replace(0, 1, "N") +
		            pgmb_error_response("00000", "notice two").replace(0, 1, "N") +
		            pgmb_simple_result("c", "1", 1)),
		  step_sleep(300) });

	// R22: the backend answers a query with nothing but ReadyForQuery -- no RowDescription, no
	// CommandComplete, no ErrorResponse. The drain calls the result complete because it saw 'Z', yet
	// nothing in it says what happened, so the session would report success and the connection would
	// go back in the pool.
	//
	// Surviving is not the verdict here: the client has to be TOLD. The error also has to reach it
	// BEFORE the ReadyForQuery, because a client that has been told the cycle is over discards
	// whatever follows -- so an error emitted after the 'Z' leaves it with no error at all. Matching
	// the text is what separates the two.
	{
		mock_reset(0);
		mock_arm({ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		           step_send(pgmb_ready_for_query('I')),
		           step_sleep(300) });
		std::string err;
		const bool served = mock_query(err);
		const bool told = err.find("no command outcome") != std::string::npos;
		ok(!served && told,
		   "R22 bare ReadyForQuery: the client is told why (served=%s, error=%s)",
		   served ? "YES (BAD)" : "no",
		   err.empty() ? "(none -- an error emitted after the ReadyForQuery is discarded)" : one_line(err).c_str());
	}

	// R24 (SECURITY): an AuthenticationCleartextPassword in the middle of a result set. The native
	// path copies backend bytes to the client verbatim, so relaying this makes a psql/libpq client
	// prompt its user for a password in the middle of an ordinary query -- and the same bytes are
	// eligible for the query cache, where one injection is replayed to every later client.
	//
	// Surviving is not the verdict. The client must be told ProxySQL refused, which is only possible
	// if ProxySQL never forwarded the message: a client cannot both receive the injected 'R' inside a
	// served result and receive ProxySQL's own protocol-violation error. Matching the text is what
	// separates "refused" from "relayed, and libpq happened to complain".
	{
		mock_reset(0);
		mock_arm({ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		           step_send(pgmb_row_description_1col("c", 25) +
		                     pgmb_data_row_1col("1") +
		                     pgmb_auth_cleartext() +                 // the injection
		                     pgmb_command_complete("SELECT 1") +
		                     pgmb_ready_for_query('I')),
		           step_sleep(300) });
		std::string err;
		const bool served = mock_query(err);
		const bool refused = err.find("illegal backend message type") != std::string::npos;
		ok(!served && refused,
		   "R24 SECURITY: AuthenticationRequest injected mid-result must be REFUSED, not relayed "
		   "(served=%s, error=%s)",
		   served ? "YES (BAD -- the client was handed a password prompt)" : "no",
		   err.empty() ? "(none)" : one_line(err).c_str());
	}

	// R25 (control for R24): NotificationResponse is legal at any time, so it must still go through.
	// Without this, R24 would also pass on code that refuses every type it does not expressly handle,
	// which would break LISTEN/NOTIFY.
	hostile_case("R25 control: NotificationResponse mid-result is still relayed",
		{ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		  step_send(pgmb_row_description_1col("c", 25) +
		            pgmb_data_row_1col("1") +
		            pgmb_notification_response(4242, "chan", "payload") +
		            pgmb_command_complete("SELECT 1") +
		            pgmb_ready_for_query('I')),
		  step_sleep(300) });

	// R27: the injection is caught AFTER rows have already gone to the client.
	//
	// ProxySQL collects a result in memory and only begins pushing it to the client once it grows
	// past 8 x pgsql-threshold_resultset_size. Below that -- which is every other case here -- nothing
	// has reached the client when an injection is caught, so the whole result can be dropped and
	// replaced with an error. Past it the client already holds rows that cannot be recalled, and the
	// error has to land behind them instead of instead of them.
	//
	// That is the one shape the refusal path had never been run against. It is also the shape that
	// aborted the proxy once before, when the result was handed onward half-built, so the assertion is
	// as much about surviving as about the error text.
	//
	// The threshold is lowered to its 1024-byte minimum so a 64KB result crosses it, rather than the
	// 32MB the default would need. It is read back from runtime and asserted: if the variable did not
	// take, this is just R24 with a bigger payload and it would pass while proving nothing. It is put
	// back afterwards because later cases run in the same process.
	{
		mock_reset(0);
		std::string thr_prev = pg_global_var(admin(), "pgsql-threshold_resultset_size");
		if (thr_prev.empty()) thr_prev = "4194304";
		pg_set_admin_var(admin(), "pgsql-threshold_resultset_size", "1024");
		const std::string thr = pg_runtime_global_var(admin(), "pgsql-threshold_resultset_size");

		std::string rows;
		for (int i = 0; i < 700; i++) rows += pgmb_data_row_1col(std::string(80, 'x'));   // ~64KB total

		mock_arm({ step_expect_startup(), step_send(accepted_handshake()), step_expect_query(),
		           step_send(pgmb_row_description_1col("c", 25) + rows),
		           step_send(pgmb_auth_cleartext()),   // injected once streaming is under way
		           step_sleep(300), step_close() });

		std::string err;
		const bool served = mock_query(err);
		const bool refused = err.find("illegal backend message type") != std::string::npos;
		const std::string broke = hostile_invariants();
		int drain_ms = 0;
		const int stranded = mock_pool_leftover(&drain_ms);

		ok(thr == "1024" && !served && refused && broke.empty() && stranded == 0,
		   "R27: an injection caught after rows were already streamed is still refused, and the "
		   "error still reaches the client behind them (threshold=%s, served=%s, error=%s; "
		   "rows=%zuB; pool leftover=%d; drain=%dms)%s%s",
		   thr.empty() ? "(unset)" : thr.c_str(), served ? "YES (BAD)" : "no",
		   err.empty() ? "(none)" : one_line(err).c_str(),
		   rows.size(), stranded, drain_ms, broke.empty() ? "" : " -- BROKE: ", broke.c_str());
		if (thr != "1024")
			diag("R27: pgsql-threshold_resultset_size did not take (runtime says '%s'), so the result never "
			     "crossed the streaming threshold and this case tested the buffered path again, not the "
			     "streamed one.", thr.c_str());

		pg_set_admin_var(admin(), "pgsql-threshold_resultset_size", thr_prev);
	}

	// R26: the backend errors a Flush-terminated step and then goes SILENT.
	//
	// After an error on a Flush-terminated message PostgreSQL sends no ReadyForQuery until it sees a
	// Sync, so ProxySQL injects one to get the connection back in step. This backend never answers it,
	// and never answers the cancel the query timeout sends either.
	//
	// What this asserts is the same bar as every other hostile case: the proxy survives, unrelated
	// traffic still works, and no backend connection is stranded in the pool. It does NOT assert that
	// the client gets an answer. `default_query_timeout` bounds the attempt to cancel, not the wait for
	// a backend that ignores it, so the client here waits; that is understood behaviour and not what
	// this case is for. The wait is reported below so a change in it is visible rather than silent.
	//
	// The timeout is lowered to 5 s so the cancel is attempted quickly. It is not put back: only R23
	// runs after it, and the harness reloads the configuration before the next test.
	{
		mock_reset(0);
		pg_set_admin_var(admin(), "pgsql-default_query_timeout", "5000");
		mock_arm({ step_expect_startup(), step_send(accepted_handshake()),
		           step_expect_query(),                       // absorbs the warm-up query
		           step_send(pgmb_simple_result("c", "1", 1)),
		           step_expect_message(),                     // the Parse ProxySQL drives itself
		           step_send(pgmb_error_response("42P01", "relation \"nope\" does not exist")),
		           step_sleep(30000) });                      // and then nothing, ever

		std::string err;
		bool timed_out = false;
		const bool served = mock_params_query_bounded(err, "SELECT $1::int", 8000, timed_out);
		const std::string first_line = one_line(err);

		const std::string broke = hostile_invariants();
		int drain_ms = 0;
		const int stranded = mock_pool_leftover(&drain_ms);

		ok(broke.empty() && stranded == 0,
		   "R26: a backend going silent after the injected Sync does not take the proxy or the "
		   "pool with it (client %s: %s; mock conns=%d; pool leftover=%d; drain=%dms)%s%s",
		   timed_out ? "still waiting after 8s" : (served ? "served" : "errored"),
		   first_line.empty() ? "-" : first_line.c_str(),
		   mock().connections_accepted(), stranded, drain_ms,
		   broke.empty() ? "" : " -- BROKE: ", broke.c_str());
	}
}

// Every hostile connection above should have been torn down. Anything still held in the mock's
// hostgroup after all of it is a connection leak.
static void scenario_hostile_final() {
	usleep(1000000);
	const int leftover = mock_pool_leftover();
	ok(leftover == 0,
	   "no backend connections stranded in the mock hostgroup after all hostile cases (found %d)", leftover);
}

// R23 -- F5: a RESULTSET answering ProxySQL's OWN housekeeping statement.
//
// WHY THIS RUNS LAST, AFTER the pool-cleanliness assertion. On unfixed code this case does not merely
// fail: it wedges a worker thread in a tight loop that keeps logging after the client has gone
// (measured at 17.2M lines / 2.5 GB in under three minutes) and never releases the backend
// connection. Any case scheduled after it would be judged against a proxy in that state. It is the
// last thing this file does for that reason.
//
// THE DEFECT. async_send_simple_command() is what ProxySQL uses to configure a backend connection --
// here, replaying a session variable the client set. If the reply carries a resultset it returns -2
// WITHOUT clearing query_result. Its caller handler_again___status_SETTING_GENERIC_VARIABLE() branches
// on rc == 0 and rc == -1 only, so -2 lands in `else { // rc==1 , nothing to do for now }`: the session
// neither fails nor progresses, re-enters, re-detects the same uncleared resultset, and logs again.
// The sibling caller handler_again___status_SETTING_INIT_CONNECT() handles -1 and -2 together and
// refuses to retry on -2 -- one caller learned this, the other did not.
//
// THE FIXTURE. `SET bytea_output TO 'escape'` is intercepted by ProxySQL and never reaches a backend;
// it only records that the connection ProxySQL picks next must be told about it. `SELECT 1` then opens
// a backend connection, and ProxySQL sends its own `SET bytea_output TO 'escape'` before the query --
// which is the statement the mock answers with a one-row resultset (step_expect_query(true) stops on
// it instead of acknowledging it).
//
// WHAT IS ASSERTED. Only that the client gets an ANSWER. An error is a fine outcome -- the backend
// did something ProxySQL cannot make sense of. What must not happen is silence, which is what the loop
// produces.
static void scenario_hostile_r23() {
	mock_reset(0);
	mock_arm({ step_expect_startup(), step_send(accepted_handshake()),
	           step_expect_query(/*stop_at_housekeeping*/ true),
	           step_send(pgmb_simple_result("c", "1", 1)),
	           step_sleep(3000) });

	std::string err;
	bool timed_out = false;
	const bool served = mock_query_bounded(err, "SET bytea_output TO 'escape'", "SELECT 1", 10000, timed_out);
	const std::string first_line = one_line(err);

	const std::string broke = hostile_invariants();
	int drain_ms = 0;
	const int stranded = mock_pool_leftover(&drain_ms);

	// queries_observed() MUST be 0. The canned resultset is meant for the proxy's own SET, which
	// step_expect_query(true) stops on; the client's SELECT never reaches the mock because the session
	// is torn down during the replay. If ProxySQL ever stops replaying the variable, the first Q the
	// mock sees is the client's SELECT instead, the canned result answers THAT -- which is perfectly
	// legal -- and the case would pass while testing nothing. Asserting it turns that silent false pass
	// into a failure.
	const int client_queries_at_mock = mock().queries_observed();

	ok(!timed_out && broke.empty() && stranded == 0 && client_queries_at_mock == 0,
	   "R23 F5: a resultset answering ProxySQL's own housekeeping SET must not wedge the "
	   "session (client %s: %s; mock conns=%d; client queries at mock=%d; pool leftover=%d; "
	   "drain=%dms)%s%s",
	   timed_out ? "GOT NOTHING (F5 loop)" : (served ? "served" : "errored"),
	   first_line.empty() ? "-" : first_line.c_str(),
	   mock().connections_accepted(), client_queries_at_mock, stranded, drain_ms,
	   broke.empty() ? "" : " -- BROKE: ", broke.c_str());
	if (client_queries_at_mock != 0)
		diag("R23: the client's own query reached the mock -- the variable replay did not happen, so the "
		     "canned resultset answered the WRONG statement and this case proved nothing. Check "
		     "ignore_vars / tracked-variable handling for bytea_output.");
	if (timed_out)
		diag("R23: ProxySQL is very likely still looping and logging RIGHT NOW -- check the size of "
		     "proxysql.log and restart the proxy before trusting later runs");
}

// ============================================================================================
//  main
// ============================================================================================

// Registers the mock in pgsql_servers (once: the row is never deleted) and its user in pgsql_users.
static bool register_mock() {
	const std::string ip = pgmb_local_ip_towards(cl.pgsql_host, cl.pgsql_port);
	if (ip.empty()) { g_mock_problem = "could not discover this container's IP toward ProxySQL"; return false; }
	diag("mock backend listening on %s:%u (hostgroup %d)", ip.c_str(), mock().port(), MOCK_HG);
	const bool ok_ =
		pg_exec_ok(admin(), "INSERT INTO pgsql_servers (hostgroup_id,hostname,port,max_connections,use_ssl,comment) VALUES ("
			+ std::to_string(MOCK_HG) + "," + sql_literal(ip) + "," + std::to_string(mock().port()) + ","
			+ std::to_string(MOCK_MAX_CONNS) + ",0,'native mock backend')")
		&& pg_exec_ok(admin(), "LOAD PGSQL SERVERS TO RUNTIME")
		&& pg_store_user(admin(), MOCK_USER, MOCK_PASS, MOCK_HG);
	if (!ok_) g_mock_problem = "could not register the mock backend and its user";
	return ok_;
}

int main(int, char**) {
	plan(PLAN_TOTAL);
	if (cl.getEnv()) BAIL_OUT("cannot read the test environment");

	g_admin = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10));
	if (!is_connected(g_admin)) BAIL_OUT("cannot proceed without an admin connection");
	pg_pool_cleanup_t pool_cleanup(g_admin.get(), { 0, 1 });  // final pool cleanup when main() returns
	if (!pgsql_native_supported(admin())) {
		skip(PLAN_TOTAL, "native backend protocol is unavailable in this tier");
		return exit_status();
	}

	// ---- preconditions, for the whole file (see the header) ----
	g_ping_interval_orig = pg_global_var(admin(), "pgsql-ping_interval_server_msec");
	if (g_ping_interval_orig.empty()) g_ping_interval_orig = "10000";
	if (!native_enable_fast_drain(admin())) BAIL_OUT("cannot lower pgsql-ping_interval_server_msec");
	if (!pg_set_admin_var(admin(), "pgsql-monitor_enabled", "false")) BAIL_OUT("cannot disable the monitor");
	if (!pg_set_admin_var(admin(), "pgsql-shun_on_failures", "10000")) BAIL_OUT("cannot raise shun_on_failures");
	// Bound the wait on cases where the mock deliberately stops responding, so a hang shows up as a
	// failed case rather than a hung test run.
	pg_set_admin_var(admin(), "pgsql-connect_timeout_server_max", "5000");
	// The native path is what this file exists to exercise.
	if (!pg_set_native_mode(admin(), true)) BAIL_OUT("cannot enable the native backend protocol");

	// ---- the mock, shared by every mock scenario ----
	PgSQL_Mock_Backend mock_backend;
	g_mock = &mock_backend;
	// The password the SCRAM steps derive keys from: it must match MOCK_USER's in pgsql_users, or
	// even the honest server-final is rejected and the forged-signature case proves nothing.
	mock_backend.set_scram_password(MOCK_PASS);
	if (!mock_backend.start()) {
		g_mock_problem = "mock backend failed to listen";
	} else {
		g_mock_listening = true;
		g_mock_ready = register_mock();
	}

	run_scenario("harness self-test", PLAN_SELFTEST, Needs::MOCK_LISTENING, scenario_selftest);
	run_scenario("SCRAM mechanism matrix", PLAN_SCRAM_MATRIX, Needs::MOCK_READY, scenario_scram_matrix);
	run_scenario("named portals", PLAN_PORTALS, Needs::MOCK_READY, scenario_portals);
	run_scenario("send failure, RST while pooled (mock)", PLAN_SENDFAIL_MOCK, Needs::MOCK_READY, scenario_sendfail_mock);
	run_scenario("TLS pool reuse", PLAN_SSL_REUSE, Needs::NOTHING, scenario_ssl_reuse);
	run_scenario("send failure, FIN while pooled (PostgreSQL)", PLAN_SENDFAIL_REAL, Needs::NOTHING, scenario_sendfail_real);
	// From here on the idle-connection pass runs at the configured interval: every hostile case ends
	// with mock_pool_leftover(), a 10 s window in which a dead connection wrongly put back in the free
	// pool must still be there to be counted. A 1 s pass would ping it and destroy it within that
	// window, hiding the leak. It costs nothing when the cases pass: each one leaves the mock's
	// hostgroup empty, so the drain in the next case's mock_reset() has nothing to wait for.
	if (!set_idle_pass(false)) diag("could not put pgsql-ping_interval_server_msec back for the hostile cases");
	run_scenario("hostile: connect phase (TLS)", PLAN_HOSTILE_CONNECT, Needs::MOCK_READY, scenario_hostile_connect);
	run_scenario("hostile: encrypted transport", PLAN_HOSTILE_TLS, Needs::MOCK_READY, scenario_hostile_tls);
	run_scenario("hostile: auth phase", PLAN_HOSTILE_AUTH, Needs::MOCK_READY, scenario_hostile_auth);
	run_scenario("hostile: result phase", PLAN_HOSTILE_RESULT, Needs::MOCK_READY, scenario_hostile_result);
	run_scenario("hostile: final pool check", PLAN_HOSTILE_FINAL, Needs::MOCK_READY, scenario_hostile_final);
	// MUST stay last: see scenario_hostile_r23().
	run_scenario("hostile: R23 (F5)", PLAN_HOSTILE_R23, Needs::MOCK_READY, scenario_hostile_r23);

	mock_backend.stop();
	return exit_status();
}
