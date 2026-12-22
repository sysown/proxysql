/**
 * @file pgsql-stale_connect_deadline-t.cpp
 * @brief A connect deadline armed while a query waits for its backend must not refuse a later query of
 *        the same session (a7d74332f, "fix(pgsql): clear stale connect deadline in RequestEnd").
 *
 * The defect needed a connection reset (DISCARD ALL) that failed while the session survived. Since the
 * SET/RESET tracking fix (D1, issue #6749) no client action reaches that reset any more: a non-critical
 * setting the client lacks is unset with SET .. TO DEFAULT instead (session B's first query). So these
 * assertions can no longer catch a revert of a7d74332f (pgsql_txn_state_unit-t guards it: RequestEnd()
 * clears the deadline); they check that the unset replaced the reset, and that a
 * deadline armed while query 1 waited for its backend does not outlive it.
 */
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <vector>
#include <unistd.h>

#include "libpq-fe.h"
#include "command_line.h"
#include "pgsql_utils.h"
#include "tap.h"
#include "pgsql_native_tier.h"

CommandLine cl;

static const int BACKEND_HG = 0;

// The deadline under test. Small enough that the test does not wait on
// it, large enough that nothing legitimate races it: the only real connect it
// can govern here is a localhost backend.
static const int CONNECT_TIMEOUT_MAX_MS = 1000;
// A DISCARD ALL reset would be blocked by the helper's share lock on pg_depend,
// so any value above the statement's startup latency kills it; 100ms leaves
// scheduler jitter room while still returning promptly.
static const int RESET_STATEMENT_TIMEOUT_MS = 100;

static std::string trimmed(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}

// Run one statement through a proxied session; report success, SQLSTATE and
// message so failures can say exactly what the client saw.
static bool runClientQuery(PGconn* c, const char* q, std::string& sqlstate, std::string& msg) {
    PGresult* r = PQexec(c, q);
    const ExecStatusType st = PQresultStatus(r);
    const char* s = PQresultErrorField(r, PG_DIAG_SQLSTATE);
    sqlstate = s ? s : "";
    msg = trimmed(PQresultErrorMessage(r));
    PQclear(r);
    return (st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK);
}

int main(int, char**) {
    plan(9);
    if (cl.getEnv()) return exit_status();

    auto admin = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10).no_notices());
    ok(admin && PQstatus(admin.get()) == CONNECTION_OK, "ADMIN connection created%s",
       admin ? "" : " (null)");
    if (!admin || PQstatus(admin.get()) != CONNECTION_OK) return exit_status();
    pg_pool_cleanup_t pool_cleanup(admin.get(), { 0, 1 });  // final pool cleanup when main() returns

    const bool native_supported = pgsql_native_supported(admin.get());

    // The reset scenario requires an untracked timeout on a pooled connection.
    if (!pg_exec_ok(admin.get(), "SET pgsql-connect_timeout_server_max=" + std::to_string(CONNECT_TIMEOUT_MAX_MS))
        || !pg_exec_ok(admin.get(), "SET pgsql-set_parser_algorithm=2")
        || !pg_exec_ok(admin.get(), "SET pgsql-query_processor_parser=0")
        || !pg_exec_ok(admin.get(), "LOAD PGSQL VARIABLES TO RUNTIME")) {
        BAIL_OUT("cannot configure the legacy parser and connection timeout");
    }
    if (native_supported && !pg_set_native_mode(admin.get(), false)) {
        BAIL_OUT("cannot select the libpq backend protocol");
    }

    // Not BAIL_OUT once the pool is in play: it skips pool_cleanup's drain and leaves this test's libpq
    // connections (session A's poisoned one included) pooled for the next test. Fail the checks left
    // (plan 9) and return, so the destructors run: helper's close releases its lock before the drain.
    const auto fail_rest = [](const char* why, int left) {
        for (int i = 1; i <= left; i++) ok(false, "%s: check %d of the %d left not run", why, i, left);
        return exit_status();
    };

    // Start from an empty pool so the poisoned connection is the only one in
    // it: anything left over would serve the pickup instead.
    const bool flushed = pg_pool_drain(admin.get(), BACKEND_HG) == 0;
    ok(flushed, "hostgroup %d starts with no pooled connection (ConnFree=%lld)",
       BACKEND_HG, pg_pool_sum(admin.get(), BACKEND_HG, "ConnFree"));
    if (!flushed)
        return fail_rest("cannot flush the backend pool", 7);

    // ---- session A: poison exactly one pooled connection -------------------
    // Its backend's PID, to see that session B gets this connection and not a new one. pg_catalog.: ProxySQL
    // answers a plain SELECT pg_backend_pid() itself.
    std::string a_pid;
    {
        auto a = pg_connect(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(10).no_notices());
        if (!a || PQstatus(a.get()) != CONNECTION_OK)
            return fail_rest("session A: client connection failed", 7);
        const bool poisoned =
            pg_exec_ok(a.get(), "SET bytea_output = 'escape'")
            && pg_exec_ok(a.get(), "DO $$ BEGIN EXECUTE format('CREATE TEMP TABLE stale_deadline_t_pad_%s AS SELECT 1', 1); END $$");
        if (!poisoned)
            return fail_rest("session A: could not poison the connection", 7);
        // Read before the 100 ms timeout is armed: a slow CI host could otherwise cancel this query.
        a_pid = pg_scalar(a.get(), "SELECT pg_catalog.pg_backend_pid()");
        if (a_pid.empty())
            return fail_rest("session A: could not read its backend PID", 7);
        if (!pg_exec_ok(a.get(), "SELECT set_config('statement_timeout', '"
                + std::to_string(RESET_STATEMENT_TIMEOUT_MS) + "', false)"))
            return fail_rest("session A: could not set its statement_timeout", 7);
        // The disconnect returns the connection to the pool still carrying the
        // variable, the temp table and the timeout.
    }
    // The pool fills and drains asynchronously: a client disconnect lands some
    // milliseconds after the statement returns, so poll instead of sampling once.
    const long long poisoned_pooled = pg_pool_wait(admin.get(), BACKEND_HG, "ConnFree", 1, 10000);
    ok(poisoned_pooled == 1,
       "session A left exactly one poisoned connection in the pool (ConnFree=%lld)", poisoned_pooled);
    if (poisoned_pooled != 1)
        return fail_rest("the poisoned connection was not pooled; the scenario cannot proceed", 6);

    // ---- helper: the catalog lock a DISCARD ALL reset would block on --------
    // Needs a role allowed to LOCK a system catalog; the harness's direct
    // backend role is that. lock_timeout bounds the wait so an unexpected
    // conflicting holder fails this setup loudly instead of hanging the test.
    auto helper = pg_connect(pg_server_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(10).no_notices());
    bool helper_locked = false;
    std::string lock_state;
    if (helper && PQstatus(helper.get()) == CONNECTION_OK) {
        helper_locked = pg_exec_ok(helper.get(), "BEGIN")
            && pg_exec_ok(helper.get(), "SET LOCAL lock_timeout = '5s'")
            && pg_exec_ok(helper.get(), "LOCK TABLE pg_depend IN SHARE MODE");
        if (helper_locked)
            lock_state = pg_scalar(helper.get(), "SELECT mode || ' granted=' || granted FROM pg_locks"
                " WHERE locktype = 'relation' AND relation = 'pg_depend'::regclass AND pid = pg_backend_pid()");
    }
    ok(helper_locked && lock_state.find("ShareLock") != std::string::npos
           && lock_state.find("granted=t") != std::string::npos,
       "helper holds a share lock on pg_depend in the proxied database (got '%s')",
       lock_state.c_str());
    if (!helper_locked)
        return fail_rest("cannot take the pg_depend share lock", 5);

    // ---- session B, query 1 (issue #6749): the pickup, with no connection reset
    // Session B does not have session A's bytea_output. That used to make the
    // pickup reset the connection (DISCARD ALL), which blocked on the helper's
    // lock, was cancelled by session A's statement timeout and reached the
    // client as 57014. The SET/RESET tracking fix (D1, #6749) unsets a non-critical
    // setting with 'SET bytea_output TO DEFAULT' instead, because the reset also
    // rolled back the client's open transaction. No client-driven trigger of
    // that reset remains:
    // - the fallback after D1's unset loop in handler_again___verify_backend_user_db()
    //   needs a critical setting the client lacks, and a client always has every
    //   critical one;
    // - start_poison_rollback() sends ROLLBACK only, which takes no catalog lock;
    // - create_new_session_and_reset_connection() runs with no client attached.
    // So this checks what replaced the reset: the unset runs, does not touch the
    // locked catalog, and the connection goes back to the pool. Queries 2 and 3
    // still check the deadline armed while query 1 waited for its backend.
    auto b = pg_connect(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(10).no_notices());
    if (!b || PQstatus(b.get()) != CONNECTION_OK)
        return fail_rest("session B: client connection failed", 5);
    // The pickup query reads what the pickup left itself: any other query before query 2 would clear a
    // deadline left armed, and query 2 would then test nothing.
    std::string b1_sqlstate, b1_msg, b1_bytea, b1_pid;
    bool b1_ok = false;
    {
        PGresult* r = PQexec(b.get(), "SELECT current_setting('bytea_output'), pg_catalog.pg_backend_pid()");
        b1_ok = PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) == 1;
        const char* st = PQresultErrorField(r, PG_DIAG_SQLSTATE);
        b1_sqlstate = st ? st : "";
        b1_msg = trimmed(PQresultErrorMessage(r));
        if (b1_ok) {
            b1_bytea = PQgetvalue(r, 0, 0);
            b1_pid = PQgetvalue(r, 0, 1);
        }
        PQclear(r);
    }
    diag("session B, first query: ok=%d sqlstate=%s error='%s' bytea_output='%s' backend pid=%s (session A's %s)",
         (int)b1_ok, b1_sqlstate.c_str(), b1_msg.c_str(), b1_bytea.c_str(), b1_pid.c_str(), a_pid.c_str());
    ok(b1_ok && b1_bytea == "hex",
       "session B's first query succeeds: bytea_output was unset with SET TO DEFAULT, not by a reset blocked on the catalog lock");

    // Nothing failed, so session B ran on session A's connection, and it must be pooled again, not destroyed.
    // A replacement would also show bytea_output 'hex' and one free connection: the PID tells them apart.
    const long long pooled = pg_pool_wait(admin.get(), BACKEND_HG, "ConnFree", 1, 10000);
    ok(pooled == 1 && b1_pid == a_pid, "session A's connection was kept and pooled after the unset (ConnFree=%lld, pid %s, session A's %s)",
       pooled, b1_pid.c_str(), a_pid.c_str());

    // The lock has done its job; the backend is fully healthy from here on.
    pg_exec_ok(helper.get(), "COMMIT");

    // ---- session B, query 2: past the deadline window ----------------------
    // The deadline was armed when query 1 started waiting for its backend, so sleeping past
    // pgsql-connect_timeout_server_max after query 1 puts this query beyond
    // it. Nothing is wrong with the hostgroup, so this must succeed: a
    // deadline left armed would refuse it with
    // "Max connect timeout reached while reaching hostgroup ... after 0ms".
    usleep((CONNECT_TIMEOUT_MAX_MS + 750) * 1000);
    std::string b2_sqlstate, b2_msg;
    const bool b2_ok = runClientQuery(b.get(), "SELECT 'B2'", b2_sqlstate, b2_msg);
    if (!b2_ok)
        diag("session B, second query: sqlstate=%s error='%s'", b2_sqlstate.c_str(), b2_msg.c_str());
    ok(b2_ok, "session B's next query, after the deadline window on a healthy hostgroup, succeeds");

    // ---- session B, query 3: the session must be usable either way -----------
    // The previous query was either served or refused by give_up_waiting(),
    // which clears the deadline on its way out. Either way the session owes
    // its client working queries now.
    std::string b3_sqlstate, b3_msg;
    const bool b3_ok = runClientQuery(b.get(), "SELECT 'B3'", b3_sqlstate, b3_msg);
    if (!b3_ok)
        diag("session B, third query: sqlstate=%s error='%s'", b3_sqlstate.c_str(), b3_msg.c_str());
    ok(b3_ok, "session B works again on the query after the deadline incident");

    // ---- control: the backend and hostgroup were healthy all along -----------
    {
        auto c = pg_connect(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(10).no_notices());
        std::string c_sqlstate, c_msg;
        const bool c_ok = c && PQstatus(c.get()) == CONNECTION_OK
            && runClientQuery(c.get(), "SELECT 'control'", c_sqlstate, c_msg);
        if (!c_ok)
            diag("control session: sqlstate=%s error='%s'", c_sqlstate.c_str(), c_msg.c_str());
        ok(c_ok, "a fresh session works at the same moment, so the hostgroup was healthy");
    }

    return exit_status();
}
