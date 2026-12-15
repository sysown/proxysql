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

// The deadline the defect arms. Small enough that the test does not wait on
// it, large enough that nothing legitimate races it: the only real connect it
// can govern here is a localhost backend.
static const int CONNECT_TIMEOUT_MAX_MS = 1000;
// The reset's DISCARD ALL is blocked by the helper's share lock on pg_depend,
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

    // Start from an empty pool so the poisoned connection is the only one in
    // it: anything left over would serve the pickup instead.
    const bool flushed = pg_pool_drain(admin.get(), BACKEND_HG) == 0;
    ok(flushed, "hostgroup %d starts with no pooled connection (ConnFree=%lld)",
       BACKEND_HG, pg_pool_sum(admin.get(), BACKEND_HG, "ConnFree"));
    if (!flushed)
        BAIL_OUT("cannot flush the backend pool");

    // ---- session A: poison exactly one pooled connection -------------------
    {
        auto a = pg_connect(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(10).no_notices());
        if (!a || PQstatus(a.get()) != CONNECTION_OK)
            BAIL_OUT("session A: client connection failed");
        const bool poisoned =
            pg_exec_ok(a.get(), "SET bytea_output = 'escape'")
            && pg_exec_ok(a.get(), "DO $$ BEGIN EXECUTE format('CREATE TEMP TABLE stale_deadline_t_pad_%s AS SELECT 1', 1); END $$")
            && pg_exec_ok(a.get(), "SELECT set_config('statement_timeout', '"
                  + std::to_string(RESET_STATEMENT_TIMEOUT_MS) + "', false)");
        if (!poisoned)
            BAIL_OUT("session A: could not poison the connection");
        // The disconnect returns the connection to the pool still carrying the
        // variable, the temp table and the timeout.
    }
    // The pool fills and drains asynchronously: a client disconnect lands some
    // milliseconds after the statement returns, so poll instead of sampling once.
    const long long poisoned_pooled = pg_pool_wait(admin.get(), BACKEND_HG, "ConnFree", 1, 10000);
    ok(poisoned_pooled == 1,
       "session A left exactly one poisoned connection in the pool (ConnFree=%lld)", poisoned_pooled);
    if (poisoned_pooled != 1)
        BAIL_OUT("the poisoned connection was not pooled; the scenario cannot proceed");

    // ---- helper: the catalog lock the reset will block on ------------------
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
    if (!helper_locked) {
        // BAIL_OUT exits without running destructors; the socket close rolls
        // the helper's transaction back and releases the lock.
        BAIL_OUT("cannot take the pg_depend share lock");
    }

    // ---- session B, query 1: the pickup and the blocked reset ----------------
    // The reset runs ON this session; its DISCARD ALL blocks on the helper's
    // lock and is cancelled by the statement timeout session A armed. The
    // client seeing that 57014 IS the leak branch: the alternative branch
    // (backend connection unusable) retries on a fresh connection and the
    // client would see a result instead of the cancellation.
    auto b = pg_connect(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(10).no_notices());
    if (!b || PQstatus(b.get()) != CONNECTION_OK)
        BAIL_OUT("session B: client connection failed");
    std::string b1_sqlstate, b1_msg;
    const bool b1_ok = runClientQuery(b.get(), "SELECT 'B1'", b1_sqlstate, b1_msg);
    diag("session B, first query: ok=%d sqlstate=%s error='%s'",
         (int)b1_ok, b1_sqlstate.c_str(), b1_msg.c_str());
    ok(!b1_ok && (b1_sqlstate == "57014"
           || b1_msg.find("canceling statement due to statement timeout") != std::string::npos),
       "session B's first query surfaces the failed connection reset as a 57014 cancellation");

    // The failed reset must not quietly pool the connection again.
    const long long drained = pg_pool_wait(admin.get(), BACKEND_HG, "ConnFree", 0, 10000);
    ok(drained == 0, "the poisoned connection was destroyed, not reset and pooled (ConnFree=%lld)", drained);

    // The lock has done its job; the backend is fully healthy from here on.
    pg_exec_ok(helper.get(), "COMMIT");

    // ---- session B, query 2: past the deadline window ----------------------
    // The deadline was armed when query 1's reset started, so sleeping past
    // pgsql-connect_timeout_server_max after query 1 puts this query beyond
    // it. Nothing is wrong with the hostgroup, so this must succeed: a
    // deadline left armed by the failed reset is refused with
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
