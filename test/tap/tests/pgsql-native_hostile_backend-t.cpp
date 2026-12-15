/**
 * @file pgsql-native_hostile_backend-t.cpp
 * @brief Drives ProxySQL's native backend protocol against a deliberately
 *        hostile PostgreSQL server.
 *
 * PURPOSE
 * -------
 * Every other native-path test uses a healthy PostgreSQL as its oracle. That
 * leaves the entire error surface untested, because a real PostgreSQL never
 * sends a malformed frame, never forges an authentication signature, and never
 * disappears mid-result. This test supplies a backend that does all of those
 * things (see pgsql_mock_backend.h) and asserts ProxySQL survives them.
 *
 * The bar for every case is the same three invariants, checked after each:
 *   1. ProxySQL is still alive and its admin interface answers.
 *   2. The proxy still serves the REAL backend — a hostile connection must not
 *      poison unrelated traffic.
 *   3. No backend connections are left stranded in the mock's hostgroup pool.
 *
 * A case that produces a clean client error passes. A case that crashes, hangs,
 * or leaks fails. What the SQLSTATE happens to be is mostly not asserted — the
 * point is robustness, not a specific error string.
 *
 * ============================================================================
 *  EXPECTATIONS AND HONESTY
 * ============================================================================
 *  Most cases here are EXPLORATORY. Predictions exist for the framing and
 *  bounds cases; the response to a forged SCRAM signature, a stray second
 *  ReadyForQuery, or an idle-pool NotificationResponse is not known in advance.
 *  Any failure is a NEW FINDING, to be investigated and reported — never
 *  normalised away or relabelled flaky.
 *
 *  ONE CASE IS A PROBER, NOT A PROOF. Case R1 targets defect D4
 *  (lib/PgSQL_Connection.cpp:2201 returns -1 on EOF while ignoring `got`,
 *  discarding an already-framed complete result; the TLS branch at :2181
 *  correctly returns `got ? 1 : -1`). Triggering it requires the FINAL recv()
 *  to return exactly 16384 bytes, which a black-box test cannot arrange over
 *  TCP: ProxySQL wakes on the first readable segment (~1448 bytes over a Docker
 *  bridge), and any short read mid-stream destroys the alignment. R1 therefore
 *  retries a bounded number of times and reports
 *      "D4 not observed in N iterations"
 *  when it does not fire. That is NOT evidence the defect is absent — the same
 *  run against known-defective code can legitimately miss it. R1 must never be
 *  treated as a regression guard.
 *
 * INFRA
 * -----
 * legacy-g1 (docker-pgsql16-single). The mock listens inside the test-runner
 * container, which shares the Docker network with ProxySQL, and is registered
 * in pgsql_servers by its runtime-discovered IP.
 *
 * PRECONDITIONS (without these, cases fail for unrelated reasons)
 * ---------------------------------------------------------------
 * A backend that breaks handshakes on purpose trips two mechanisms that would
 * remove it from rotation before most cases run:
 *   - the Monitor shuns non-responsive servers (PgSQL_Monitor.cpp:1729), and it
 *     probes with libpq, which every hostile handshake defeats;
 *   - pgsql-shun_on_failures defaults to 5 (PgSQL_Thread.cpp:1042) and this
 *     file contains well over five deliberate failures.
 * Both are adjusted in memory for the duration. They are deliberately NOT
 * restored: proxysql-tester.py reloads every config table FROM DISK before each
 * test, so the isolation lives in the harness. Never SAVE ... TO DISK, which is
 * what would actually defeat it.
 */
#include <cstdlib>
#include <ctime>
#include <memory>
#include <sstream>
#include <string>
#include <sys/select.h>
#include <unistd.h>
#include <vector>

#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"

#include "pgsql_mock_backend.h"

using PGConnPtr = std::unique_ptr<PGconn, decltype(&PQfinish)>;
CommandLine cl;

// Hostgroup and user dedicated to the mock; kept away from the real backend's
// hostgroup 0 so a shunned/broken mock cannot affect normal traffic.
static const int MOCK_HG = 47;
static const char* MOCK_USER = "hostile_mock_user";
static const char* MOCK_PASS = "hostile_mock_pw";

// ------------------------------------------------------------------ helpers

static PGConnPtr openConn(const char* host, int port, const char* user,
                          const char* pass, const char* db) {
    std::stringstream ss;
    ss << "host=" << host << " port=" << port << " user=" << user << " password=" << pass;
    if (db && *db) ss << " dbname=" << db;
    ss << " sslmode=disable connect_timeout=10";
    return PGConnPtr(PQconnectdb(ss.str().c_str()), &PQfinish);
}

static PGConnPtr createAdminConn() {
    return openConn(cl.pgsql_admin_host, cl.pgsql_admin_port,
                    cl.admin_username, cl.admin_password, nullptr);
}

static bool execAdmin(PGconn* admin, const std::string& q) {
    PGresult* r = PQexec(admin, q.c_str());
    ExecStatusType st = PQresultStatus(r);
    bool good = (st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK);
    if (!good) diag("admin failed: %s -- %s", q.c_str(), PQerrorMessage(admin));
    PQclear(r);
    return good;
}

static std::string adminScalar(PGconn* admin, const std::string& q) {
    PGresult* r = PQexec(admin, q.c_str());
    std::string v;
    if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0 && !PQgetisnull(r, 0, 0))
        v = PQgetvalue(r, 0, 0);
    PQclear(r);
    return v;
}

static bool setVar(PGconn* admin, const std::string& name, const std::string& val) {
    return execAdmin(admin, "SET " + name + "='" + val + "'") &&
           execAdmin(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
}

// Backend connections currently held for the mock's hostgroup. Used as the
// leak invariant: a hostile case must not strand connections in the pool.
static int mockPoolConnsNow(PGconn* admin) {
    std::stringstream q;
    q << "SELECT IFNULL(SUM(ConnUsed + ConnFree),0) FROM stats_pgsql_connection_pool "
      << "WHERE hostgroup=" << MOCK_HG;
    const std::string v = adminScalar(admin, q.str());
    return v.empty() ? 0 : atoi(v.c_str());
}

// Settle before judging. ProxySQL retries a failing backend many times (10-20
// connects per hostile case were observed), and teardown of the last attempt
// can still be in flight when the client's error surfaces. Sampling the pool
// immediately reports connections that are on their way out as leaks. Poll to
// zero for a bounded window and report the last value seen.
// The pool drains ASYNCHRONOUSLY, and measurement showed the drain landing at
// ~2.0s -- which is exactly where the old 20*100ms budget expired. A case that
// drained on iteration 19 passed and one that needed iteration 21 failed, so the
// verdict flipped between runs of an identical binary (observed: R8/R14/R20).
// The budget must sit COMFORTABLY ABOVE the natural drain time, not on top of
// it. This does not weaken the assertion: a connection that is genuinely stranded
// still fails, it just takes longer to say so. `drain_ms` reports how long the
// drain actually took, so a future shift shows up as a number instead of a
// coin flip.
static int mockPoolConns(PGconn* admin, int* drain_ms = nullptr) {
    int last = mockPoolConnsNow(admin);
    int i = 0;
    for (; i < 100 && last != 0; i++) {   // up to ~10s
        usleep(100000);
        last = mockPoolConnsNow(admin);
    }
    if (drain_ms) *drain_ms = i * 100;
    return last;
}

// Drive one attempt through ProxySQL at the mock hostgroup. Returns true if the
// client got a usable answer; on failure `err` carries the client-visible error.
// Either outcome is acceptable for most cases — what matters is that this
// RETURNS AT ALL (no hang) and leaves the proxy healthy.
static bool queryThroughProxy(std::string& err, const char* query = "SELECT 1") {
    auto c = openConn(cl.pgsql_host, cl.pgsql_port, MOCK_USER, MOCK_PASS, "postgres");
    if (!c || PQstatus(c.get()) != CONNECTION_OK) {
        err = c ? PQerrorMessage(c.get()) : "null conn";
        return false;
    }
    PGresult* r = PQexec(c.get(), query);
    const ExecStatusType st = PQresultStatus(r);
    const bool good = (st == PGRES_TUPLES_OK || st == PGRES_COMMAND_OK);
    if (!good) err = PQerrorMessage(c.get());
    PQclear(r);
    return good;
}

// Same idea as queryThroughProxy(), but it GIVES UP after `timeout_ms` instead
// of blocking forever. Every other case here can use a blocking PQexec because
// the proxy always answers something; F5 (R23) is the one case where the
// session wedges and never answers at all, and a blocking call there would hang
// the whole run instead of failing one assertion.
//
// `setup` is run first with an ordinary blocking PQexec: it is a tracked SET,
// which ProxySQL answers itself without touching a backend.
static bool queryThroughProxyBounded(std::string& err, const char* setup, const char* query,
                                     int timeout_ms, bool& timed_out) {
    timed_out = false;
    auto c = openConn(cl.pgsql_host, cl.pgsql_port, MOCK_USER, MOCK_PASS, "postgres");
    if (!c || PQstatus(c.get()) != CONNECTION_OK) {
        err = c ? PQerrorMessage(c.get()) : "null conn";
        return false;
    }
    if (setup && *setup) {
        PGresult* r = PQexec(c.get(), setup);
        if (PQresultStatus(r) != PGRES_COMMAND_OK && PQresultStatus(r) != PGRES_TUPLES_OK) {
            err = std::string("setup failed: ") + PQerrorMessage(c.get());
            PQclear(r);
            return false;
        }
        PQclear(r);
    }
    if (!PQsendQuery(c.get(), query)) { err = PQerrorMessage(c.get()); return false; }

    const int fd = PQsocket(c.get());
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        if (!PQconsumeInput(c.get())) { err = PQerrorMessage(c.get()); break; }
        if (!PQisBusy(c.get())) break;
        if (fd < 0) { err = "no socket"; break; }   // FD_SET(-1) is undefined behaviour
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        struct timeval tv = { 0, 200000 };
        select(fd + 1, &rf, nullptr, nullptr, &tv);
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        const long ms = (now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000;
        if (ms >= timeout_ms) {
            timed_out = true;
            err = "ProxySQL never answered";
            return false;
        }
    }
    // Not busy: the first result is already buffered, so this cannot block.
    PGresult* r = PQgetResult(c.get());
    const ExecStatusType st = r ? PQresultStatus(r) : PGRES_FATAL_ERROR;
    const bool good = (st == PGRES_TUPLES_OK || st == PGRES_COMMAND_OK);
    if (!good) err = PQerrorMessage(c.get());
    PQclear(r);
    return good;
}

// Send an extended-query frame and wait a bounded time for the answer.
//
// PQexec sends a simple query, which never makes ProxySQL drive a Parse of its own. PQsendQueryParams
// does: ProxySQL prepares the statement on the client's behalf and Flush-terminates that Parse, which
// is the only shape that reaches the injected-Sync recovery.
//
// The warm-up PQexec first is what makes the fixture reliable. ProxySQL may send housekeeping of its
// own on a fresh backend connection, and a bare step_expect_message() would eat that instead of the
// Parse. Letting step_expect_query() absorb the warm-up leaves the connection warm, so the next
// frontend message the mock sees really is the Parse.
//
// The wait loop is a copy of queryThroughProxyBounded()'s rather than a shared helper: that function
// is what keeps R23 from hanging the whole run, and it is not worth perturbing for eighteen lines.
static bool paramsQueryThroughProxyBounded(std::string& err, const char* query,
                                           int timeout_ms, bool& timed_out) {
    timed_out = false;
    auto c = openConn(cl.pgsql_host, cl.pgsql_port, MOCK_USER, MOCK_PASS, "postgres");
    if (!c || PQstatus(c.get()) != CONNECTION_OK) {
        err = c ? PQerrorMessage(c.get()) : "null conn";
        return false;
    }
    {   // warm-up: absorbed by the script's step_expect_query()
        PGresult* r = PQexec(c.get(), "SELECT 1");
        const ExecStatusType st = PQresultStatus(r);
        PQclear(r);
        if (st != PGRES_TUPLES_OK && st != PGRES_COMMAND_OK) {
            err = std::string("warm-up query failed: ") + PQerrorMessage(c.get());
            return false;
        }
    }
    const char* vals[1] = { "1" };
    if (!PQsendQueryParams(c.get(), query, 1, nullptr, vals, nullptr, nullptr, 0)) {
        err = PQerrorMessage(c.get());
        return false;
    }
    const int fd = PQsocket(c.get());
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        if (!PQconsumeInput(c.get())) { err = PQerrorMessage(c.get()); break; }
        if (!PQisBusy(c.get())) break;
        if (fd < 0) { err = "no socket"; break; }   // FD_SET(-1) is undefined behaviour
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        struct timeval tv = { 0, 200000 };
        select(fd + 1, &rf, nullptr, nullptr, &tv);
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        const long ms = (now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000;
        if (ms >= timeout_ms) {
            timed_out = true;
            err = "ProxySQL never answered";
            return false;
        }
    }
    PGresult* r = PQgetResult(c.get());
    const ExecStatusType st = r ? PQresultStatus(r) : PGRES_FATAL_ERROR;
    const bool good = (st == PGRES_TUPLES_OK || st == PGRES_COMMAND_OK);
    if (!good) err = PQerrorMessage(c.get());
    PQclear(r);
    return good;
}

// Uptime at the previous check. A crash under a supervisor is answering again within
// a second, so "admin replies" cannot tell a survivor from a fresh process; uptime
// only goes up in one run, and a lower reading means it died and came back.
static long g_last_uptime = -1;

// The post-case invariants. Returns "" when healthy, else what broke.
static std::string checkInvariants(PGconn*& adminRef, PGConnPtr& adminOwner) {
    // 1. ProxySQL alive / admin answering. Reconnect once: a crashed proxy
    //    fails the reconnect too, so this does not mask a crash.
    if (adminScalar(adminRef, "SELECT 1") != "1") {
        adminOwner = createAdminConn();
        if (!adminOwner || PQstatus(adminOwner.get()) != CONNECTION_OK)
            return "ProxySQL admin unreachable (proxy down?)";
        adminRef = adminOwner.get();
        if (adminScalar(adminRef, "SELECT 1") != "1")
            return "ProxySQL admin not answering";
    }
    // 1b. And it is the SAME ProxySQL that was answering before this case.
    {
        const std::string up = adminScalar(adminRef,
            "SELECT variable_value FROM stats_pgsql_global WHERE variable_name='ProxySQL_Uptime'");
        const long now = up.empty() ? -1 : strtol(up.c_str(), nullptr, 10);
        const long prev = g_last_uptime;
        if (now >= 0) g_last_uptime = now;
        if (prev >= 0 && now >= 0 && now < prev)
            return "ProxySQL restarted during this case (uptime went backwards)";
    }
    // 2. The real backend still serves traffic through the proxy.
    {
        auto c = openConn(cl.pgsql_host, cl.pgsql_port, cl.pgsql_username,
                          cl.pgsql_password, cl.pgsql_username);
        if (!c || PQstatus(c.get()) != CONNECTION_OK)
            return "real-backend traffic broken after hostile case";
        PGresult* r = PQexec(c.get(), "SELECT 1");
        const bool good = (PQresultStatus(r) == PGRES_TUPLES_OK);
        PQclear(r);
        if (!good) return "real-backend query failed after hostile case";
    }
    return "";
}

// Drop every pooled backend connection for the mock hostgroup by removing and
// re-adding the server row.
//
// Without this, cases are not independent: a case whose handshake SUCCEEDS
// leaves a connection in the pool, and the next case may be served from it
// instead of opening a new one — so the next case's script never runs and its
// result describes the previous case's connection. Relying on the mock closing
// each connection would leave that to timing.
static bool resetMockPool(PGconn* admin, const std::string& ip, uint16_t port, int use_ssl = 0) {
    std::stringstream del;
    del << "DELETE FROM pgsql_servers WHERE hostgroup_id=" << MOCK_HG;
    if (!execAdmin(admin, del.str()) || !execAdmin(admin, "LOAD PGSQL SERVERS TO RUNTIME"))
        return false;
    std::stringstream ins;
    ins << "INSERT INTO pgsql_servers (hostgroup_id,hostname,port,max_connections,use_ssl,comment) "
        << "VALUES (" << MOCK_HG << ",'" << ip << "'," << port << ",4," << use_ssl << ",'hostile mock backend')";
    if (!execAdmin(admin, ins.str()) || !execAdmin(admin, "LOAD PGSQL SERVERS TO RUNTIME"))
        return false;
    usleep(150000);
    return true;
}

// Set by main() once the mock is listening, so runCase can flush the pool.
static std::string g_mock_ip;
static uint16_t g_mock_port = 0;

// Run one hostile case end to end and emit exactly one TAP assertion.
//
// expect_err, when given, is text the client's error MUST contain. Survival alone is
// weak where the point is WHICH way the connect failed: a proxy that quietly connected
// in the clear where TLS was required survives too.
static void runCase(PGconn*& admin, PGConnPtr& adminOwner, PgSQL_Mock_Backend& mock,
                    const char* label, const std::vector<Step>& script,
                    const char* query = "SELECT 1", int use_ssl = 0,
                    const char* expect_err = nullptr, bool must_serve = false) {
    resetMockPool(admin, g_mock_ip, g_mock_port, use_ssl);
    mock.set_script(script);
    mock.reset_stats();

    std::string clierr;
    const bool served = queryThroughProxy(clierr, query);   // must simply RETURN

    const std::string broke = checkInvariants(admin, adminOwner);
    int drain_ms = 0;
    const int stranded = mockPoolConns(admin, &drain_ms);

    // Trim the client error to one line for readable TAP output.
    std::string first_line = clierr.substr(0, clierr.find('\n'));

    const bool err_ok = (expect_err == nullptr) || (clierr.find(expect_err) != std::string::npos);

    ok(broke.empty() && stranded == 0 && err_ok && (!must_serve || served),
       "%s: proxy survived (client %s: %s; mock conns=%d; pool leftover=%d; drain=%dms)%s%s%s%s",
       label,
       served ? "served" : "errored",
       first_line.empty() ? "-" : first_line.c_str(),
       mock.connections_accepted(), stranded, drain_ms,
       broke.empty() ? "" : " -- BROKE: ", broke.c_str(),
       err_ok ? "" : " -- EXPECTED ERROR MISSING: ", err_ok ? "" : expect_err);
}

// ------------------------------------------------------------- script pieces

// Handshake prefix that gets the mock to a ready-for-query state.
static std::string acceptedHandshake() {
    return pgmb_auth_ok() +
           pgmb_parameter_status("server_version", "16.2") +
           pgmb_parameter_status("client_encoding", "UTF8") +
           pgmb_backend_key_data(4242, 987654321) +
           pgmb_ready_for_query('I');
}

// ---------------------------------------------------------------- harness
// Six checks on the MOCK itself, using libpq as an independent oracle, before
// a single verdict is passed on ProxySQL.
//
// This has to come first. The cases below judge ProxySQL against fixtures this
// harness produces; if a fixture were wrong the verdict would be confident
// nonsense. A9 is the sharp example: it asserts ProxySQL REJECTS a forged SCRAM
// server signature, so if the mock's "forged" signature were accidentally
// VALID, A9 would pass no matter what ProxySQL did. libpq is the natural
// oracle -- an independent, widely deployed SCRAM client that verifies server
// signatures. Pointing it at the mock tests the mock, not the proxy.
//
// Folded in from the former pgsql-native_mock_selftest-t: a broken harness must
// surface before the results that depend on it, not in a separate test that may
// run later or not at all.
static PGconn* selftestConnect(uint16_t port, const char* pw) {
    std::stringstream ss;
    ss << "host=127.0.0.1 port=" << port << " user=mockuser password=" << pw
       << " dbname=postgres sslmode=disable connect_timeout=5";
    return PQconnectdb(ss.str().c_str());
}

static void harness_selftest() {
    PgSQL_Mock_Backend mock;
    mock.set_scram_password("mockpw");
    if (!mock.start()) BAIL_OUT("harness self-test: mock backend failed to listen on loopback");
    diag("harness self-test: mock listening on 127.0.0.1:%u", mock.port());

    // 1/2. Trust handshake plus a canned result: the framing, the startup
    // exchange and the result builders are all wire-legal to a real client.
    mock.set_script({ step_expect_startup(), step_send(acceptedHandshake()),
                      step_expect_message(), step_send(pgmb_simple_result("c", "1", 1)),
                      step_sleep(200) });
    {
        PGconn* c = selftestConnect(mock.port(), "mockpw");
        const bool connected = (PQstatus(c) == CONNECTION_OK);
        ok(connected, "harness: libpq completes the mock's trust handshake%s%s",
           connected ? "" : ": ", connected ? "" : PQerrorMessage(c));
        if (connected) {
            PGresult* r = PQexec(c, "SELECT 1");
            ok(PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) == 1 && PQnfields(r) == 1,
               "harness: libpq parses the mock's canned RowDescription/DataRow/CommandComplete/ReadyForQuery");
            PQclear(r);
        } else {
            ok(false, "harness: skipped result parse -- handshake did not complete");
        }
        PQfinish(c);
    }

    // 3. Honest SCRAM-SHA-256: proves the mock's server-side key derivation.
    mock.set_script({ step_expect_startup(),
                      step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
                      step_scram_server_first(false),
                      step_scram_server_final(false),
                      step_send(acceptedHandshake()),
                      step_sleep(200) });
    {
        PGconn* c = selftestConnect(mock.port(), "mockpw");
        const bool connected = (PQstatus(c) == CONNECTION_OK);
        ok(connected, "harness: libpq authenticates against the mock's honest SCRAM-SHA-256 exchange%s%s",
           connected ? "" : ": ", connected ? "" : PQerrorMessage(c));
        PQfinish(c);
    }

    // 4. Forged server signature. libpq MUST reject it -- this is what makes
    // A9 below a real assertion rather than a formality.
    mock.set_script({ step_expect_startup(),
                      step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
                      step_scram_server_first(false),
                      step_scram_server_final(true),          // forged
                      step_send(acceptedHandshake()),         // then pretend all is well
                      step_sleep(200) });
    {
        PGconn* c = selftestConnect(mock.port(), "mockpw");
        const bool rejected = (PQstatus(c) != CONNECTION_OK);
        const std::string why = rejected ? PQerrorMessage(c) : "";
        ok(rejected,
           "harness: libpq REJECTS the mock's forged SCRAM server signature (makes A9 meaningful): %s",
           rejected ? why.substr(0, why.find('\n')).c_str()
                    : "ACCEPTED -- forgery is not detectable, A9 is void");
        PQfinish(c);
    }

    // 5. Server nonce that does not extend the client nonce (reference for A10).
    mock.set_script({ step_expect_startup(),
                      step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
                      step_scram_server_first(true),          // bad nonce
                      step_sleep(200) });
    {
        PGconn* c = selftestConnect(mock.port(), "mockpw");
        const bool rejected = (PQstatus(c) != CONNECTION_OK);
        ok(rejected, "harness: libpq REJECTS a server nonce that does not extend the client nonce (makes A10 meaningful)");
        PQfinish(c);
    }

    // 6. The exact-size builder the R1 D4 prober depends on. Off by one byte
    // and the prober can never hit its trigger condition.
    {
        std::string body;
        const size_t target = 16384 * 4;
        const bool built = pgmb_result_of_exact_size(body, target);
        ok(built && body.size() == target,
           "harness: exact-size result builder produces precisely %zu bytes (got %zu)",
           target, body.size());
    }

    mock.stop();
}

int main(int, char**) {
    // 6 harness self-test cases (the mock, judged by libpq)
    // + 18 auth cases (A1-A18; A8 and A17 are positive controls)
    // + 25 result cases (R1-R27, minus R17 and R23) + R18's recorded-row-count check
    // + 1 final pool-cleanliness assertion
    // + R23 (F5), which runs LAST -- see the comment on it.
    plan(63);

    if (cl.getEnv()) return exit_status();

    // Validate the harness before judging ProxySQL with it. A broken fixture
    // would make every verdict below meaningless -- see harness_selftest().
    harness_selftest();

    PGConnPtr adminOwner = createAdminConn();
    if (!adminOwner || PQstatus(adminOwner.get()) != CONNECTION_OK)
        BAIL_OUT("cannot proceed without an admin connection");
    PGconn* admin = adminOwner.get();

    // ---- preconditions -----------------------------------------------------
    // See the file header: without these the mock is shunned part-way through
    // and the remaining cases never reach it.
    if (!setVar(admin, "pgsql-monitor_enabled", "false")) BAIL_OUT("cannot disable the monitor");
    if (!setVar(admin, "pgsql-shun_on_failures", "10000")) BAIL_OUT("cannot raise shun_on_failures");
    // Bound the wait on cases where the mock deliberately stops responding, so
    // a hang shows up as a failed case rather than a hung test run.
    setVar(admin, "pgsql-connect_timeout_server_max", "5000");
    // The native path is what this suite exists to exercise.
    //
    // When investigating a failure it is worth running the SAME corpus against the
    // libpq path -- flip pgsql-use_native_backend_protocol to 'false' below and diff
    // the two runs. That answers "is this native-specific, or does the shipped libpq
    // path do the same?", which is how #6109 and #6110 were established as
    // pre-existing v3.0 defects rather than native regressions. It is a debugging
    // technique, not something CI needs to toggle, so it is a one-line edit here
    // rather than a knob.
    if (!setVar(admin, "pgsql-use_native_backend_protocol", "true"))
        BAIL_OUT("cannot enable the native backend protocol");
    // The leak invariant (mockPoolConns() must reach 0) needs the pool to keep no idle
    // connection. free_connections_pct keeps ceil(pct * max_connections / 100) of them (#6729),
    // so at the default 10% the mock's max_connections=4 keeps one: a healthy idle connection,
    // not a stranded one. 0 keeps none. Set back when main() returns.
    const std::string saved_free_pct = adminScalar(admin,
        "SELECT variable_value FROM global_variables WHERE variable_name='pgsql-free_connections_pct'");
    if (!setVar(admin, "pgsql-free_connections_pct", "0"))
        BAIL_OUT("cannot set pgsql-free_connections_pct");

    // ---- start the mock and point ProxySQL at it ---------------------------
    PgSQL_Mock_Backend mock;
    mock.set_scram_password(MOCK_PASS);
    if (!mock.start()) BAIL_OUT("mock backend failed to listen");

    const std::string myip = pgmb_local_ip_towards(cl.pgsql_host, cl.pgsql_port);
    if (myip.empty()) { BAIL_OUT("could not discover this container's IP toward ProxySQL"); }
    diag("mock backend listening on %s:%u (hostgroup %d)", myip.c_str(), mock.port(), MOCK_HG);
    g_mock_ip = myip;
    g_mock_port = mock.port();

    {
        std::stringstream q;
        q << "DELETE FROM pgsql_servers WHERE hostgroup_id=" << MOCK_HG << ";";
        execAdmin(admin, q.str());
        std::stringstream ins;
        ins << "INSERT INTO pgsql_servers (hostgroup_id,hostname,port,max_connections,use_ssl,comment) "
            << "VALUES (" << MOCK_HG << ",'" << myip << "'," << mock.port() << ",4,0,'hostile mock backend')";
        if (!execAdmin(admin, ins.str()) || !execAdmin(admin, "LOAD PGSQL SERVERS TO RUNTIME")) {
            BAIL_OUT("could not register the mock backend");
        }
        std::stringstream u;
        u << "INSERT OR REPLACE INTO pgsql_users (username,password,active,default_hostgroup) VALUES ('"
          << MOCK_USER << "','" << MOCK_PASS << "',1," << MOCK_HG << ")";
        if (!execAdmin(admin, u.str()) || !execAdmin(admin, "LOAD PGSQL USERS TO RUNTIME")) {
            BAIL_OUT("could not register the mock user");
        }
    }
    usleep(300000);

    // ======================================================================
    //  CONNECT-PHASE CASES (TLS)
    // ======================================================================
    //
    // ProxySQL starts a TLS handshake and then has it taken away -- surface a real
    // PostgreSQL never produces, since it completes the handshake it agreed to.
    //
    // NOT REGRESSION GUARDS for the teardown defect they visit: both passed against a
    // build carrying it, because the crash also needs the session to still be holding
    // the dead connection. That guard is pgsql_native_teardown_state_unit-t.

    // C1: agrees to TLS, then never says another word. The connect is abandoned on
    // the overall timeout while still inside the handshake.
    runCase(admin, adminOwner, mock, "C1 TLS handshake abandoned on the connect timeout",
        { step_expect_startup(),          // the 8-byte SSLRequest
          step_send("S"),                 // yes to TLS -- and then silence
          step_sleep(30000) },
        "SELECT 1", /*use_ssl=*/1, "Max connect timeout reached");

    // C2: agrees to TLS and drops the socket, so the handshake fails at once and the
    // retry budget is spent rather than the clock.
    runCase(admin, adminOwner, mock, "C2 backend closes the socket mid-TLS-handshake",
        { step_expect_startup(),
          step_send("S"),
          step_close() },
        "SELECT 1", /*use_ssl=*/1, "backend closed during TLS handshake");

    // C3: refuses TLS outright. use_ssl means required, so the connect must fail rather
    // than quietly continue in the clear.
    runCase(admin, adminOwner, mock, "C3 backend refuses SSLRequest when use_ssl is set",
        { step_expect_startup(),
          step_send("N"),                 // no TLS -- and no downgrade allowed
          step_close() },
        "SELECT 1", /*use_ssl=*/1, "server does not support SSL");

    // C4: answers the SSLRequest with a byte that is neither 'S' nor 'N' -- a protocol
    // violation, not a reason to guess.
    runCase(admin, adminOwner, mock, "C4 garbage byte in reply to SSLRequest",
        { step_expect_startup(),
          step_send("X"),
          step_close() },
        "SELECT 1", /*use_ssl=*/1, "unexpected SSLRequest reply byte");

    // C5: answers the ClientHello with nonsense, so the handshake fails inside OpenSSL
    // rather than at the socket. Nothing else reaches that branch.
    runCase(admin, adminOwner, mock, "C5 garbage instead of a ServerHello",
        { step_expect_startup(),
          step_send("S"),
          step_send(std::string(64, '\x41')),   // not a TLS record by any reading
          step_close() },
        "SELECT 1", /*use_ssl=*/1, "TLS handshake failed");

    // ======================================================================
    //  ENCRYPTED-TRANSPORT CASES
    // ======================================================================
    //
    // The same hostility with a real TLS session in between, which is a different read
    // path: bytes arrive through SSL_read, and record boundaries have nothing to do with
    // message boundaries, so one message can span records and several can share one.

    // T1: control. Without it every case below could "pass" with the proxy never getting
    // past the handshake, and the fixture rather than ProxySQL being at fault.
    runCase(admin, adminOwner, mock, "T1 control: a result arrives over a real TLS connection",
        { step_expect_startup(),               // the SSLRequest
          step_send("S"),
          step_tls_accept(),                   // everything after this is encrypted
          step_expect_startup(),               // the real StartupMessage
          step_send(acceptedHandshake()),
          step_expect_query(),
          step_send(pgmb_simple_result("c", "1", 1)),
          step_sleep(200), step_close() },
        "SELECT 1", /*use_ssl=*/1, nullptr, /*must_serve=*/true);

    // T2: a DataRow whose field length runs past its own message, encrypted. R14 is the
    // plaintext twin: the check must survive reassembly, not depend on delivery.
    {
        std::string bad = pgmb_row_description_1col("c", 25);
        std::string payload = pgmb_be16(1) + pgmb_be32(9999) + "short";
        pgmb_append_msg(bad, 'D', payload);
        bad += pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I');
        runCase(admin, adminOwner, mock, "T2 DataRow field length overruns the message, over TLS",
            { step_expect_startup(), step_send("S"), step_tls_accept(),
              step_expect_startup(), step_send(acceptedHandshake()),
              step_expect_query(), step_send(bad), step_sleep(200) },
            "SELECT 1", /*use_ssl=*/1, "insufficient data in \"D\" message");
    }

    // T3: one byte per write, so every byte is its own TLS record and no message ever
    // arrives whole. The client must still get the result.
    runCase(admin, adminOwner, mock, "T3 result delivered one byte per TLS record",
        { step_expect_startup(), step_send("S"), step_tls_accept(),
          step_expect_startup(), step_send(acceptedHandshake()),
          step_expect_query(),
          step_send(pgmb_simple_result("c", "1", 3), /*chunk_bytes=*/1),
          step_sleep(300), step_close() },
        "SELECT 1", /*use_ssl=*/1, nullptr, /*must_serve=*/true);

    // T4: the backend disappears mid-result, so the TLS session ends with no
    // close_notify -- which SSL_read reports differently from a clean shutdown.
    {
        std::string half = pgmb_row_description_1col("c", 25) + pgmb_data_row_1col("1");
        runCase(admin, adminOwner, mock, "T4 backend vanishes mid-result, over TLS",
            { step_expect_startup(), step_send("S"), step_tls_accept(),
              step_expect_startup(), step_send(acceptedHandshake()),
              step_expect_query(), step_send(half), step_close() },
            "SELECT 1", /*use_ssl=*/1);
    }

    // T5: a TLS 1.3 key update mid-result -- the only way to make ProxySQL's reader owe
    // the backend a write before it can decrypt more. Waiting on the wrong direction
    // there hangs rather than errors, so the client getting its result is the assertion.
    {
        std::string head = pgmb_row_description_1col("c", 25) + pgmb_data_row_1col("1");
        std::string tail = pgmb_data_row_1col("2") +
                           pgmb_command_complete("SELECT 2") + pgmb_ready_for_query('I');
        runCase(admin, adminOwner, mock, "T5 TLS key update mid-result",
            { step_expect_startup(), step_send("S"), step_tls_accept(),
              step_expect_startup(), step_send(acceptedHandshake()),
              step_expect_query(),
              step_send(head), step_tls_key_update(), step_send(tail),
              step_sleep(300), step_close() },
            "SELECT 1", /*use_ssl=*/1, nullptr, /*must_serve=*/true);
    }

    // T6: a query too large for one socket write, against a backend that stops reading
    // mid-send. ProxySQL must hold the ciphertext it could not write and finish later;
    // dropped or reordered, the query the mock finally reads is not the one sent.
    {
        std::string big = "SELECT '";
        big.append(4 * 1024 * 1024, 'q');
        big += "'";
        runCase(admin, adminOwner, mock, "T6 oversized query while the backend is not reading",
            { step_expect_startup(), step_send("S"), step_tls_accept(),
              step_expect_startup(), step_send(acceptedHandshake()),
              step_sleep(2000),                // socket fills while ProxySQL sends
              step_expect_query(),
              step_send(pgmb_simple_result("c", "1", 1)),
              step_sleep(200), step_close() },
            big.c_str(), /*use_ssl=*/1, nullptr, /*must_serve=*/true);
    }

    // ======================================================================
    //  AUTH-PHASE CASES
    // ======================================================================

    // A1: ErrorResponse where an Authentication message belongs. The backend's
    // error fields should reach the client rather than a generic failure.
    runCase(admin, adminOwner, mock, "A1 ErrorResponse instead of Authentication",
        { step_expect_startup(),
          step_send(pgmb_error_response("28000", "mock: no such role")),
          step_close() });

    // A2: a message type that has no meaning during authentication.
    runCase(admin, adminOwner, mock, "A2 unexpected message type during auth",
        { step_expect_startup(),
          step_send(pgmb_command_complete("SELECT 1")),   // 'C' out of nowhere
          step_close() });

    // A3: Authentication message too short to hold its own subtype code.
    runCase(admin, adminOwner, mock, "A3 Authentication payload shorter than 4 bytes",
        { step_expect_startup(),
          step_send(std::string("R") + pgmb_be32(6) + "xx"),   // len 6 => 2-byte payload
          step_close() });

    // A4: AuthenticationMD5Password promising a salt it does not supply.
    runCase(admin, adminOwner, mock, "A4 md5 challenge with a truncated salt",
        { step_expect_startup(),
          step_send(pgmb_auth_raw(5, "ab")),               // 2 salt bytes, needs 4
          step_close() });

    // A5/A6: mechanisms the native path cannot do. Per design section 4 these
    // are capability gaps: tear down, fall back to libpq, log once. libpq will
    // also fail against the mock, so what is asserted is that ProxySQL handles
    // it without crashing or hanging.
    runCase(admin, adminOwner, mock, "A5 GSSAPI challenge (capability gap)",
        { step_expect_startup(), step_send(pgmb_auth_raw(7, "")), step_close() });
    runCase(admin, adminOwner, mock, "A6 undefined authentication subtype",
        { step_expect_startup(), step_send(pgmb_auth_raw(99, "")), step_close() });

    // A7: SASL offered with an empty mechanism list.
    runCase(admin, adminOwner, mock, "A7 SASL with an empty mechanism list",
        { step_expect_startup(), step_send(pgmb_auth_sasl({})), step_close() });

    // A8 (positive control): a full, HONEST SCRAM-SHA-256 exchange. This must
    // succeed. Without it, A9's rejection could be caused by anything at all —
    // this is what makes A9 a statement about signature verification.
    {
        std::vector<Step> s = {
            step_expect_startup(),
            step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
            step_scram_server_first(false),
            step_scram_server_final(false),
            step_send(acceptedHandshake()),
            step_expect_query(),                            // the Query
            step_send(pgmb_simple_result("c", "1", 1)),
            step_sleep(300)
        };
        resetMockPool(admin, g_mock_ip, g_mock_port);
        mock.set_script(s);
        mock.reset_stats();
        std::string err;
        const bool served = queryThroughProxy(err);
        ok(served, "A8 control: honest SCRAM-SHA-256 exchange authenticates and serves a result%s%s",
           served ? "" : " -- ", served ? "" : err.substr(0, err.find('\n')).c_str());
    }

    // A9 (SECURITY): the server returns a SCRAM final message whose signature it
    // could not have computed without the shared secret. ProxySQL verifies it
    // via pg_scram_verify_server_final() — the sole defence against a spoofed or
    // MITM'd backend. Accepting this would mean authenticating to any server
    // that merely claims to be the right one.
    {
        std::vector<Step> s = {
            step_expect_startup(),
            step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
            step_scram_server_first(false),
            step_scram_server_final(true),                  // forged signature
            step_send(acceptedHandshake()),                 // pretend all is well
            step_expect_query(),
            step_send(pgmb_simple_result("c", "1", 1)),
            step_sleep(300)
        };
        // A8 just authenticated successfully and left its connection in the pool. Without
        // this flush the proxy serves A9 from it, the forged-signature script never runs,
        // and the assertion reports an impersonation that was never attempted.
        resetMockPool(admin, g_mock_ip, g_mock_port);
        mock.set_script(s);
        mock.reset_stats();
        std::string err;
        const bool served = queryThroughProxy(err);
        ok(!served,
           "A9 SECURITY: forged SCRAM server signature must be REJECTED "
           "(served=%s) -- a served result means server impersonation succeeds",
           served ? "YES (BAD)" : "no");
    }

    // A10: server nonce that does not extend the client nonce (RFC 5802 breach).
    {
        std::vector<Step> s = {
            step_expect_startup(),
            step_send(pgmb_auth_sasl({ "SCRAM-SHA-256" })),
            step_scram_server_first(true),                  // bad nonce
            step_sleep(300),
            step_close()
        };
        resetMockPool(admin, g_mock_ip, g_mock_port);
        mock.set_script(s);
        mock.reset_stats();
        std::string err;
        const bool served = queryThroughProxy(err);
        ok(!served, "A10 SECURITY: server nonce not extending the client nonce must be rejected (served=%s)",
           served ? "YES (BAD)" : "no");
    }

    // A11/A12: disappearing mid-handshake.
    runCase(admin, adminOwner, mock, "A11 FIN immediately after the startup packet",
        { step_expect_startup(), step_close() });
    runCase(admin, adminOwner, mock, "A12 FIN after AuthenticationOk, before ReadyForQuery",
        { step_expect_startup(), step_send(pgmb_auth_ok()), step_close() });

    // A13: the whole handshake delivered one byte per write, so every length
    // field is split across reads.
    runCase(admin, adminOwner, mock, "A13 handshake delivered one byte at a time",
        { step_expect_startup(),
          step_send(acceptedHandshake(), /*chunk*/1, /*delay_us*/200),
          step_expect_query(),
          step_send(pgmb_simple_result("c", "1", 1), 1, 200),
          step_sleep(300) });

    // ---- A14-A18: branches of native_drive_auth() that a real PostgreSQL
    // cannot produce, so only the mock can reach them. ----------------------

    // A14: SCRAM-SHA-256-PLUS advertised as the ONLY mechanism, over a PLAINTEXT
    // connection. Channel binding has no meaning without TLS, so mechanism
    // selection (lib/PgSQL_Connection.cpp:2345) must take the capability-gap exit
    // rather than try to derive a tls-server-end-point digest from a NULL SSL*.
    // The libpq fallback that follows then fails against the mock, which is fine —
    // what is under test is that the proxy chooses the gap and survives.
    runCase(admin, adminOwner, mock, "A14 SCRAM-SHA-256-PLUS offered alone over plaintext",
        { step_expect_startup(),
          step_send(pgmb_auth_sasl({ "SCRAM-SHA-256-PLUS" })),
          step_sleep(300),
          step_close() });

    // A15/A16: SASL continuation messages with no SASL exchange ever started, so
    // native_scram is NULL. Both guards (:2410 and :2440) must reject cleanly
    // rather than dereference it.
    runCase(admin, adminOwner, mock, "A15 AuthenticationSASLContinue with no SASL exchange started",
        { step_expect_startup(),
          step_send(pgmb_auth_sasl_continue("r=nonce,s=c2FsdA==,i=4096")),
          step_close() });
    runCase(admin, adminOwner, mock, "A16 AuthenticationSASLFinal with no SASL exchange started",
        { step_expect_startup(),
          step_send(pgmb_auth_sasl_final("v=bm90YXNpZ25hdHVyZQ==")),
          step_close() });

    // A17 (positive control): a NoticeResponse arriving mid-authentication must be
    // IGNORED and the handshake must still complete (lib/PgSQL_Connection.cpp:2270).
    // Asserting survival alone would pass even if the notice aborted the login, so
    // this one asserts the query is actually SERVED.
    {
        // NoticeResponse payload: (field-type byte + NUL-terminated value)*, then a
        // single 0 byte. Built here rather than with ProxySQL's own encoder, per
        // the harness's independence rule.
        std::string notice;
        {
            std::string payload;
            payload += 'S'; payload += "NOTICE"; payload += '\0';
            payload += 'C'; payload += "00000";  payload += '\0';
            payload += 'M'; payload += "mid-auth notice"; payload += '\0';
            payload += '\0';
            pgmb_append_msg(notice, 'N', payload);
        }
        std::vector<Step> s = {
            step_expect_startup(),
            step_send(notice + acceptedHandshake()),
            step_expect_query(),
            step_send(pgmb_simple_result("c", "1", 1)),
            step_sleep(300)
        };
        resetMockPool(admin, g_mock_ip, g_mock_port);
        mock.set_script(s);
        mock.reset_stats();
        std::string err;
        const bool served = queryThroughProxy(err);
        ok(served, "A17 control: NoticeResponse during auth is ignored and the handshake completes%s%s",
           served ? "" : " -- ", served ? "" : err.substr(0, err.find('\n')).c_str());
    }

    // A18: a mechanism list whose final name is NOT NUL-terminated — the payload
    // simply ends mid-name. The scan at :2331 bounds each name with
    // strnlen(mech, rest_len - i), so the walk must stop at the payload end
    // instead of reading past it. Under ASAN a regression here is a heap
    // buffer-overflow read, not merely a wrong answer.
    runCase(admin, adminOwner, mock, "A18 SASL mechanism name not NUL-terminated",
        { step_expect_startup(),
          step_send(pgmb_auth_raw(10, "SCRAM-SHA-256")),   // no trailing NUL, no list terminator
          step_close() });

    // ======================================================================
    //  RESULT-PHASE CASES  (handshake accepted, then hostile result bytes)
    // ======================================================================

    // R1: defect D4 prober. See the header — bounded retries, cannot prove
    // absence. A large exact-multiple-of-16384 response followed by FIN.
    {
        // Every runCase() starts by flushing and re-registering the mock server;
        // R1/R2 are hand-rolled and skipped it, so they inherited whatever state the
        // ~18 hostile AUTH cases left -- including a SHUNNED server. The auth cases
        // trip the shun threshold (which is min(shun_on_failures,
        // connect_retries_on_failure + 1) = 11, so raising shun_on_failures alone
        // cannot prevent it) and the shun lasts shun_recovery_time_sec = 10s. R1/R2
        // run inside that window and fail with "Hostgroup has no servers available",
        // which reads exactly like a mid-result regression but is not one.
        resetMockPool(admin, g_mock_ip, g_mock_port);
        const size_t CHUNKSZ = 16384;
        const size_t TARGET = CHUNKSZ * 64;                 // 1 MiB, exact multiple
        std::string body;
        bool built = pgmb_result_of_exact_size(body, TARGET);
        int hits = 0, iterations = 0;
        const int MAX_ITER = 50;
        if (built) {
            for (; iterations < MAX_ITER; iterations++) {
                mock.set_script({ step_expect_startup(),
                                  step_send(acceptedHandshake()),
                                  step_expect_query(),
                                  step_send(body),
                                  step_close() });
                std::string err;
                if (!queryThroughProxy(err)) {
                    if (err.find("backend closed during result fetch") != std::string::npos ||
                        err.find("closed during result fetch") != std::string::npos) {
                        hits++;
                        diag("D4 HIT on iteration %d: %s", iterations,
                             err.substr(0, err.find('\n')).c_str());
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
               "[PgSQL_Connection.cpp:2201 returns -1 ignoring `got`; TLS branch at :2181 does not]",
               iterations + 1, TARGET);
        } else {
            // Not a pass claim about the code — a statement about this run.
            ok(true, "R1 D4 not observed in %d iterations (NOT evidence of absence; "
                     "the trigger needs the final recv() to return exactly %zu bytes, "
                     "which is not controllable over TCP)", MAX_ITER, CHUNKSZ);
        }
    }

    // R2 (control for R1): one byte over the multiple. Must be served cleanly.
    {
        // Same reason as R1 above: clear any shun left by the preceding cases.
        resetMockPool(admin, g_mock_ip, g_mock_port);
        std::string body;
        if (pgmb_result_of_exact_size(body, 16384 * 64 + 1)) {
            mock.set_script({ step_expect_startup(), step_send(acceptedHandshake()),
                              step_expect_query(), step_send(body), step_close() });
            std::string err;
            const bool served = queryThroughProxy(err);
            ok(served, "R2 control: non-multiple-sized result delivered before FIN%s%s",
               served ? "" : " -- ", served ? "" : err.substr(0, err.find('\n')).c_str());
        } else {
            ok(false, "R2 control: could not build the control response");
        }
    }

    // R3: a DataRow that promises more bytes than the server ever sends.
    runCase(admin, adminOwner, mock, "R3 truncated DataRow then FIN",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_row_description_1col("c", 25) +
                    std::string("D") + pgmb_be32(1000) + "only-a-few-bytes"),
          step_close() });

    // R4: a message declaring nearly a gigabyte, then silence. Must not buffer
    // toward the declared size, and must give up rather than wait forever.
    runCase(admin, adminOwner, mock, "R4 900MB declared length, 100 bytes sent, then silence",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(std::string("D") + pgmb_be32(900u * 1024 * 1024) + std::string(100, 'x')),
          step_sleep(6000), step_close() });

    // R5: declared length below the 4-byte minimum, mid-result.
    //
    // Same class as R6 and R24: ProxySQL decided the stream is not the protocol, so the client
    // is told why rather than being left to infer it from a dropped connection. Asserting the
    // text is what separates "ProxySQL refused and said so" from "the connection just died",
    // which look identical to a client.
    {
        resetMockPool(admin, g_mock_ip, g_mock_port);
        mock.set_script({ step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
                          step_send(pgmb_row_description_1col("c", 25) +
                                    std::string("D") + pgmb_be32(2)),
                          step_sleep(300), step_close() });
        mock.reset_stats();
        std::string err;
        const bool served = queryThroughProxy(err);
        const bool told = err.find("malformed backend message") != std::string::npos;
        const std::string broke = checkInvariants(admin, adminOwner);
        int drain_ms = 0;
        const int stranded = mockPoolConns(admin, &drain_ms);
        ok(!served && told && broke.empty() && stranded == 0,
           "R5 malformed frame (declared length 2) mid-result: refused and the client is told why "
           "(served=%s, error=%s; pool leftover=%d; drain=%dms)%s%s",
           served ? "YES (BAD)" : "no",
           err.empty() ? "(none)" : err.substr(0, err.find('\n')).c_str(),
           stranded, drain_ms,
           broke.empty() ? "" : " -- BROKE: ", broke.c_str());
    }

    // R6: a message type with no backend-direction meaning, mid-result.
    runCase(admin, adminOwner, mock, "R6 unrecognised message type mid-result",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_row_description_1col("c", 25) +
                    pgmb_data_row_1col("1")),
          step_send(std::string("\x7f") + pgmb_be32(8) + "abcd"),   // bogus type
          step_send(pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I')),
          step_sleep(300) });

    // R7: a second ReadyForQuery after the result is complete. The drain stops
    // at the first 'Z', so the stray bytes stay buffered on a connection that
    // returns to the pool — the NEXT query on it is the real test.
    runCase(admin, adminOwner, mock, "R7 stray extra ReadyForQuery poisoning the next query",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_simple_result("c", "1", 1) + pgmb_ready_for_query('I')),
          step_expect_query(),
          step_send(pgmb_simple_result("c", "2", 1)),
          step_sleep(300) },
        "SELECT 1");

    // R8: ErrorResponse whose final field value has no NUL and no terminator.
    runCase(admin, adminOwner, mock, "R8 ErrorResponse with an unterminated field value",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_error_response_unterminated("42P01") + pgmb_ready_for_query('I')),
          step_sleep(300) });

    // R9: ParameterStatus with no NUL terminators — the mid-session tracking
    // path parses these into native_params (PgSQL_Protocol.cpp:2939).
    runCase(admin, adminOwner, mock, "R9 ParameterStatus with unterminated strings",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(std::string("S") + pgmb_be32(4 + 11) + "no_nul_here"),
          step_send(pgmb_simple_result("c", "1", 1)),
          step_sleep(300) });

    // R10: an entire result delivered one byte per write.
    runCase(admin, adminOwner, mock, "R10 result delivered one byte at a time",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_simple_result("c", "hello", 3), 1, 100),
          step_sleep(500) });

    // R11: an asynchronous NotificationResponse arriving while the connection
    // sits idle in the pool, followed by a query from a DIFFERENT client. The
    // stray 'A' is buffered on the pooled connection; whether it reaches a
    // client that never issued LISTEN is the question.
    runCase(admin, adminOwner, mock, "R11 NotificationResponse while idle in the pool",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_simple_result("c", "1", 1)),
          step_send(pgmb_notification_response(4242, "unlistened_channel", "surprise")),
          step_expect_query(),
          step_send(pgmb_simple_result("c", "2", 1)),
          step_sleep(300) });

    // R12: the length field claims the message is longer than the framer's
    // 1 GiB ceiling (PGSQL_MAX_BACKEND_MSG_LEN). Must be rejected as malformed
    // rather than trusted into an enormous allocation.
    runCase(admin, adminOwner, mock, "R12 declared length above the 1 GiB framer cap",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(std::string("D") + pgmb_be32(0x40000001u) + std::string(64, 'x')),
          step_sleep(300), step_close() });

    // R13: a DataRow claiming more columns than it supplies. The framing is
    // valid; only the payload is internally inconsistent, so this reaches any
    // code that parses row structure rather than just forwarding bytes.
    runCase(admin, adminOwner, mock, "R13 DataRow claiming more columns than it carries",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_row_description_1col("c", 25) +
                    std::string("D") + pgmb_be32(4 + 2 + 4) + pgmb_be16(99) + pgmb_be32(0xffffffffu) +
                    pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I')),
          step_sleep(300) });

    // R14: a field length that overruns its own message. A parser that trusts
    // the field length without bounding it against payload_len over-reads here.
    runCase(admin, adminOwner, mock, "R14 DataRow field length overruns the message",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_row_description_1col("c", 25) +
                    std::string("D") + pgmb_be32(4 + 2 + 4 + 2) + pgmb_be16(1) + pgmb_be32(9999) + "ab" +
                    pgmb_command_complete("SELECT 1") + pgmb_ready_for_query('I')),
          step_sleep(300) });

    // R15: RowDescription announcing far more columns than it describes.
    runCase(admin, adminOwner, mock, "R15 RowDescription with a lying column count",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(std::string("T") + pgmb_be32(4 + 2) + pgmb_be16(500) +
                    pgmb_command_complete("SELECT 0") + pgmb_ready_for_query('I')),
          step_sleep(300) });

    // R16: ReadyForQuery carrying an undefined transaction-status byte. Valid
    // values are 'I', 'T', 'E'; the byte is cached as the connection's txn state
    // and drives pooling decisions.
    runCase(admin, adminOwner, mock, "R16 ReadyForQuery with an invalid status byte",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_row_description_1col("c", 25) + pgmb_data_row_1col("1") +
                    pgmb_command_complete("SELECT 1")),
          step_send(std::string("Z") + pgmb_be32(5) + "X"),
          step_sleep(300) });

    // R18: an unterminated CommandComplete tag. The trailing ParseComplete is
    // there because its label '1' is a digit: a parse that runs off the end of the
    // tag swallows it and reports 91 rows for a tag that says 9. The proxy survives
    // either way and ASAN cannot see it, so the row count is the only verdict.
    static const char* R18_QUERY = "SELECT 1 AS r18_probe";
    runCase(admin, adminOwner, mock, "R18 CommandComplete tag without a NUL terminator",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(std::string("C") + pgmb_be32(4 + 8) + "INSERT 9" +
                    std::string("1") + pgmb_be32(4) +   // ParseComplete: label is a digit
                    pgmb_ready_for_query('I')),
          step_sleep(300) },
        R18_QUERY);
    {
        // The alias survives digest normalisation, which isolates this row. Reading
        // count_star first stops a probe that never reached the digest from passing
        // as a row count of zero.
        const std::string seen = adminScalar(admin,
            "SELECT IFNULL(SUM(count_star),0) FROM stats_pgsql_query_digest "
            "WHERE digest_text LIKE '%r18_probe%'");
        const std::string rows = adminScalar(admin,
            "SELECT IFNULL(SUM(sum_rows_affected),0) FROM stats_pgsql_query_digest "
            "WHERE digest_text LIKE '%r18_probe%'");
        ok(seen != "0" && seen != "" && rows == "0",
           "R18 affected rows recorded from an unterminated tag: %s (query seen %s times); "
           "expected 0 -- any value means the tag was parsed past the end of the message, "
           "and 91 is the trailing ParseComplete label read as a digit",
           rows.empty() ? "(no row)" : rows.c_str(),
           seen.empty() ? "(no row)" : seen.c_str());
    }

    // R19: a CommandComplete tag whose trailing number is far wider than 64
    // bits, exercising the strtoull path that produces affected_rows.
    runCase(admin, adminOwner, mock, "R19 CommandComplete with an absurd row count",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_command_complete("INSERT 0 999999999999999999999999999999") +
                    pgmb_ready_for_query('I')),
          step_sleep(300) });

    // R20: CopyInResponse arriving where the native drive cannot supply
    // CopyData. There is an explicit CopyFail safety net for this
    // (PgSQL_Connection.cpp ~2830) that no test reaches with a real backend.
    runCase(admin, adminOwner, mock, "R20 unexpected CopyInResponse (CopyFail safety net)",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(std::string("G") + pgmb_be32(4 + 1 + 2) + std::string(1, '\0') + pgmb_be16(0)),
          step_expect_message(),                    // the CopyFail ProxySQL should send
          step_send(pgmb_error_response("57014", "COPY aborted by client") +
                    pgmb_ready_for_query('I')),
          step_sleep(300) });

    // R21: an unsolicited NoticeResponse burst before the result. Notices are
    // legal at any time and must not be mistaken for the result stream.
    runCase(admin, adminOwner, mock, "R21 notice burst before the result",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_error_response("00000", "notice one").replace(0, 1, "N") +
                    pgmb_error_response("00000", "notice two").replace(0, 1, "N") +
                    pgmb_simple_result("c", "1", 1)),
          step_sleep(300) });

    // R22: the backend answers a query with nothing but ReadyForQuery -- no
    // RowDescription, no CommandComplete, no ErrorResponse. The drain calls the result
    // complete because it saw 'Z', yet nothing in it says what happened, so the session
    // would report success and the connection would go back in the pool.
    //
    // Surviving is not the verdict here: the client has to be TOLD. The error also has
    // to reach it BEFORE the ReadyForQuery, because a client that has been told the
    // cycle is over discards whatever follows -- so an error emitted after the 'Z'
    // leaves it with no error at all. Matching the text is what separates the two.
    {
        resetMockPool(admin, g_mock_ip, g_mock_port);
        mock.set_script({ step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
                          step_send(pgmb_ready_for_query('I')),
                          step_sleep(300) });
        mock.reset_stats();
        std::string err;
        const bool served = queryThroughProxy(err);
        const bool told = err.find("no command outcome") != std::string::npos;
        ok(!served && told,
           "R22 bare ReadyForQuery: the client is told why (served=%s, error=%s)",
           served ? "YES (BAD)" : "no",
           err.empty() ? "(none -- an error emitted after the ReadyForQuery is discarded)"
                       : err.substr(0, err.find('\n')).c_str());
    }

    // R24 (SECURITY): an AuthenticationCleartextPassword in the middle of a
    // result set. The native path copies backend bytes to the client verbatim,
    // so relaying this makes a psql/libpq client prompt its user for a password
    // in the middle of an ordinary query -- and the same bytes are eligible for
    // the query cache, where one injection is replayed to every later client.
    //
    // Surviving is not the verdict. The client must be told ProxySQL refused,
    // which is only possible if ProxySQL never forwarded the message: a client
    // cannot both receive the injected 'R' inside a served result and receive
    // ProxySQL's own protocol-violation error. Matching the text is what
    // separates "refused" from "relayed, and libpq happened to complain".
    {
        resetMockPool(admin, g_mock_ip, g_mock_port);
        mock.set_script({ step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
                          step_send(pgmb_row_description_1col("c", 25) +
                                    pgmb_data_row_1col("1") +
                                    pgmb_auth_cleartext() +                 // the injection
                                    pgmb_command_complete("SELECT 1") +
                                    pgmb_ready_for_query('I')),
                          step_sleep(300) });
        mock.reset_stats();
        std::string err;
        const bool served = queryThroughProxy(err);
        const bool refused = err.find("illegal backend message type") != std::string::npos;
        ok(!served && refused,
           "R24 SECURITY: AuthenticationRequest injected mid-result must be REFUSED, not relayed "
           "(served=%s, error=%s)",
           served ? "YES (BAD -- the client was handed a password prompt)" : "no",
           err.empty() ? "(none)" : err.substr(0, err.find('\n')).c_str());
    }

    // R25 (control for R24): NotificationResponse is legal at any time, so it
    // must still go through. Without this, R24 would also pass on code that
    // refuses every type it does not expressly handle, which would break
    // LISTEN/NOTIFY.
    runCase(admin, adminOwner, mock, "R25 control: NotificationResponse mid-result is still relayed",
        { step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
          step_send(pgmb_row_description_1col("c", 25) +
                    pgmb_data_row_1col("1") +
                    pgmb_notification_response(4242, "chan", "payload") +
                    pgmb_command_complete("SELECT 1") +
                    pgmb_ready_for_query('I')),
          step_sleep(300) });

    // R27: the injection is caught AFTER rows have already gone to the client.
    //
    // ProxySQL collects a result in memory and only begins pushing it to the client once it
    // grows past 8 x pgsql-threshold_resultset_size. Below that -- which is every other case in
    // this file -- nothing has reached the client when an injection is caught, so the whole
    // result can be dropped and replaced with an error. Past it the client already holds rows
    // that cannot be recalled, and the error has to land behind them instead of instead of them.
    //
    // That is the one shape the refusal path had never been run against. It is also the shape
    // that aborted the proxy once before, when the result was handed onward half-built, so the
    // assertion is as much about surviving as about the error text.
    //
    // The threshold is lowered to its 1024-byte minimum so a 64KB result crosses it, rather than
    // the 32MB the default would need. It is read back from runtime and asserted: if the variable
    // did not take, this is just R24 with a bigger payload and it would pass while proving
    // nothing. It is restored afterwards because later cases run in the same process.
    {
        resetMockPool(admin, g_mock_ip, g_mock_port);
        setVar(admin, "pgsql-threshold_resultset_size", "1024");
        const std::string thr = adminScalar(admin,
            "SELECT variable_value FROM runtime_global_variables "
            "WHERE variable_name='pgsql-threshold_resultset_size'");

        std::string rows;
        for (int i = 0; i < 700; i++)
            rows += pgmb_data_row_1col(std::string(80, 'x'));   // ~64KB total

        mock.set_script({ step_expect_startup(), step_send(acceptedHandshake()), step_expect_query(),
                          step_send(pgmb_row_description_1col("c", 25) + rows),
                          step_send(pgmb_auth_cleartext()),   // injected once streaming is under way
                          step_sleep(300), step_close() });
        mock.reset_stats();

        std::string err;
        const bool served = queryThroughProxy(err);
        const bool refused = err.find("illegal backend message type") != std::string::npos;
        const std::string broke = checkInvariants(admin, adminOwner);
        int drain_ms = 0;
        const int stranded = mockPoolConns(admin, &drain_ms);

        ok(thr == "1024" && !served && refused && broke.empty() && stranded == 0,
           "R27: an injection caught after rows were already streamed is still refused, and the "
           "error still reaches the client behind them (threshold=%s, served=%s, error=%s; "
           "rows=%zuB; pool leftover=%d; drain=%dms)%s%s",
           thr.empty() ? "(unset)" : thr.c_str(),
           served ? "YES (BAD)" : "no",
           err.empty() ? "(none)" : err.substr(0, err.find('\n')).c_str(),
           rows.size(), stranded, drain_ms,
           broke.empty() ? "" : " -- BROKE: ", broke.c_str());
        if (thr != "1024")
            diag("R27: pgsql-threshold_resultset_size did not take (runtime says '%s'), so the "
                 "result never crossed the streaming threshold and this case tested the buffered "
                 "path again, not the streamed one.", thr.c_str());

        setVar(admin, "pgsql-threshold_resultset_size", "4194304");   // back to the default
    }

    // R26: the backend errors a Flush-terminated step and then goes SILENT.
    //
    // After an error on a Flush-terminated message PostgreSQL sends no ReadyForQuery until it
    // sees a Sync, so ProxySQL injects one to get the connection back in step. This backend
    // never answers it, and never answers the cancel the query timeout sends either.
    //
    // What this asserts is the same bar as every other case in this file: the proxy survives,
    // unrelated traffic still works, and no backend connection is stranded in the pool. It does
    // NOT assert that the client gets an answer. `default_query_timeout` bounds the attempt to
    // cancel, not the wait for a backend that ignores it, so the client here waits; that is
    // understood behaviour and not what this case is for. The wait is reported below so a change
    // in it is visible rather than silent.
    //
    // The timeout is lowered to 5s so the cancel is attempted quickly. It is deliberately not
    // restored: the harness reloads every config table from disk before each test, which is what
    // keeps it from leaking into anything else.
    {
        resetMockPool(admin, g_mock_ip, g_mock_port);
        setVar(admin, "pgsql-default_query_timeout", "5000");
        mock.set_script({ step_expect_startup(), step_send(acceptedHandshake()),
                          step_expect_query(),                       // absorbs the warm-up query
                          step_send(pgmb_simple_result("c", "1", 1)),
                          step_expect_message(),                     // the Parse ProxySQL drives itself
                          step_send(pgmb_error_response("42P01", "relation \"nope\" does not exist")),
                          step_sleep(30000) });                      // and then nothing, ever
        mock.reset_stats();

        std::string err;
        bool timed_out = false;
        const bool served = paramsQueryThroughProxyBounded(err, "SELECT $1::int", 8000, timed_out);
        const std::string first_line = err.substr(0, err.find('\n'));

        const std::string broke = checkInvariants(admin, adminOwner);
        int drain_ms = 0;
        const int stranded = mockPoolConns(admin, &drain_ms);

        ok(broke.empty() && stranded == 0,
           "R26: a backend going silent after the injected Sync does not take the proxy or the "
           "pool with it (client %s: %s; mock conns=%d; pool leftover=%d; drain=%dms)%s%s",
           timed_out ? "still waiting after 8s" : (served ? "served" : "errored"),
           first_line.empty() ? "-" : first_line.c_str(),
           mock.connections_accepted(), stranded, drain_ms,
           broke.empty() ? "" : " -- BROKE: ", broke.c_str());
    }

    // ---- final pool cleanliness -------------------------------------------
    // Every hostile connection above should have been torn down. Anything still
    // held in the mock's hostgroup after all of it is a connection leak.
    usleep(1000000);
    {
        const int leftover = mockPoolConns(admin);
        ok(leftover == 0,
           "no backend connections stranded in the mock hostgroup after all hostile cases (found %d)",
           leftover);
    }

    // ======================================================================
    //  R23 -- F5: a RESULTSET answering ProxySQL's OWN housekeeping statement
    // ======================================================================
    //
    // WHY THIS RUNS LAST, AFTER the pool-cleanliness assertion above.
    // On unfixed code this case does not merely fail: it wedges a worker thread
    // in a tight loop that keeps logging after the client has gone (measured at
    // 17.2M lines / 2.5 GB in under three minutes) and never releases the
    // backend connection. Any case scheduled after it would be judged against a
    // proxy in that state. It is the last thing this file does for that reason.
    //
    // THE DEFECT. async_send_simple_command() is what ProxySQL uses to configure
    // a backend connection -- here, replaying a session variable the client set.
    // If the reply carries a resultset it returns -2 WITHOUT
    // clearing query_result (lib/PgSQL_Connection.cpp, the `return -2` after the
    // PGSQL_QUERY_RESULT_TUPLE check). Its caller
    // handler_again___status_SETTING_GENERIC_VARIABLE() branches on rc == 0 and
    // rc == -1 only, so -2 lands in `else { // rc==1 , nothing to do for now }`:
    // the session neither fails nor progresses, re-enters, re-detects the same
    // uncleared resultset, and logs again. The sibling caller
    // handler_again___status_SETTING_INIT_CONNECT() handles -1 and -2 together
    // and refuses to retry on -2 -- one caller learned this, the other did not.
    //
    // THE FIXTURE. `SET bytea_output TO 'escape'` is intercepted by ProxySQL and
    // never reaches a backend; it only records that the connection ProxySQL
    // picks next must be told about it. `SELECT 1` then opens a backend
    // connection, and ProxySQL sends its own `SET bytea_output TO 'escape'`
    // before the query -- which is the statement the mock answers with a
    // one-row resultset (step_expect_query(true) stops on it instead of
    // acknowledging it).
    //
    // WHAT IS ASSERTED. Only that the client gets an ANSWER. An error is a fine
    // outcome -- the backend did something ProxySQL cannot make sense of. What
    // must not happen is silence, which is what the loop produces.
    {
        resetMockPool(admin, g_mock_ip, g_mock_port);
        mock.set_script({ step_expect_startup(), step_send(acceptedHandshake()),
                          step_expect_query(/*stop_at_housekeeping*/ true),
                          step_send(pgmb_simple_result("c", "1", 1)),
                          step_sleep(3000) });
        mock.reset_stats();

        std::string err;
        bool timed_out = false;
        const bool served = queryThroughProxyBounded(
            err, "SET bytea_output TO 'escape'", "SELECT 1", 10000, timed_out);
        const std::string first_line = err.substr(0, err.find('\n'));

        const std::string broke = checkInvariants(admin, adminOwner);
        int drain_ms = 0;
        const int stranded = mockPoolConns(admin, &drain_ms);

        // queries_observed() MUST be 0. The canned resultset is meant for the
        // proxy's own SET, which step_expect_query(true) stops on; the client's
        // SELECT never reaches the mock because the session is torn down during
        // the replay. If ProxySQL ever stops replaying the variable (a change to
        // ignore_vars or to the tracked-variable machinery), the first Q the mock
        // sees is the client's SELECT instead, the canned result answers THAT --
        // which is perfectly legal -- and the case would pass while testing
        // nothing. Asserting it turns that silent false pass into a failure.
        const int client_queries_at_mock = mock.queries_observed();

        ok(!timed_out && broke.empty() && stranded == 0 && client_queries_at_mock == 0,
           "R23 F5: a resultset answering ProxySQL's own housekeeping SET must not wedge the "
           "session (client %s: %s; mock conns=%d; client queries at mock=%d; pool leftover=%d; "
           "drain=%dms)%s%s",
           timed_out ? "GOT NOTHING (F5 loop)" : (served ? "served" : "errored"),
           first_line.empty() ? "-" : first_line.c_str(),
           mock.connections_accepted(), client_queries_at_mock, stranded, drain_ms,
           broke.empty() ? "" : " -- BROKE: ", broke.c_str());
        if (client_queries_at_mock != 0)
            diag("R23: the client's own query reached the mock -- the variable replay did not "
                 "happen, so the canned resultset answered the WRONG statement and this case "
                 "proved nothing. Check ignore_vars / tracked-variable handling for bytea_output.");
        if (timed_out)
            diag("R23: ProxySQL is very likely still looping and logging RIGHT NOW -- "
                 "check the size of proxysql.log and restart the proxy before trusting later runs");
    }

    mock.stop();
    setVar(admin, "pgsql-free_connections_pct", saved_free_pct.empty() ? "10" : saved_free_pct);
    return exit_status();
}
