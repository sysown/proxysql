/**
 * @file pgsql-multiplex_status_test-t.cpp
 * @brief TAP test verifying ProxySQL session status flags that control multiplexing behavior, for a
 *   statement sent alone and for every statement of a multi-statement Simple Query.
 *
 */

#include <unistd.h>
#include <string>
#include <vector>
#include <sstream>
#include <chrono>
#include <thread>
#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "json.hpp"

typedef unsigned int Oid;
using nlohmann::json;

CommandLine cl;

// Fatal error if query fails
void check_result(PGresult* res, PGconn* conn) {
    ExecStatusType st = PQresultStatus(res);
    if (st != PGRES_TUPLES_OK && st != PGRES_COMMAND_OK) {
        diag("FATAL: %s",PQerrorMessage(conn));
        PQclear(res);
		throw std::runtime_error("Query execution failed");
    }
}

void executeQuery(PGconn* conn, const std::string& query) {
    diag("Executing: %s", query.c_str());
    if (!pg_exec_ok(conn, query)) {
		throw std::runtime_error("Query execution failed");
    }
}

// Forward declaration for the new has_lock signature
bool has_lock(PGconn* conn, const std::string& locktype, const std::string& mode, Oid reloid = 0, bool granted = true);

// Get OID for a relation by name
Oid get_rel_oid(PGconn* conn, const std::string& relname) {
    std::string q = "SELECT oid FROM pg_class WHERE relname = '" + relname + "';";
    PGresult* res = PQexec(conn, q.c_str());
    check_result(res, conn);
    if (PQntuples(res) == 0) {
        PQclear(res);
        throw std::runtime_error("Relation " + relname + " not found");
    }
    Oid oid = std::stoul(PQgetvalue(res, 0, 0));
    PQclear(res);
    return oid;
}

// Return true if a lock matching criteria exists (with optional relation OID)
bool has_lock(PGconn* conn,
    const std::string& locktype,
    const std::string& mode,
    Oid reloid,
    bool granted)
{
    std::string q =
        "SELECT count(*) FROM pg_locks WHERE pid = pg_backend_pid() "
        "AND locktype = '" + locktype + "' "
        "AND mode = '" + mode + "' "
        "AND granted = " + (granted ? "true" : "false");

    // Add relation filter if valid OID is provided and locktype is relation or tuple
    if (reloid != 0 && (locktype == "relation" || locktype == "tuple")) {
        q += " AND relation = " + std::to_string(reloid);
    }
    q += ";";

    PGresult* res = PQexec(conn, q.c_str());
    check_result(res, conn);
    int count = std::stoi(PQgetvalue(res, 0, 0));
    PQclear(res);
    return count > 0;
}

bool get_proxysql_lock_status(PGconn* conn, const std::string& type) {
    try {
        PGresult* res = PQexec(conn, "PROXYSQL INTERNAL SESSION;");
        check_result(res, conn);
        const std::string json_str = PQgetvalue(res, 0, 0);
        PQclear(res);
        const json& j = json::parse(json_str);

        if (!j.contains("backends") || !j["backends"].is_array() || j["backends"].empty()) {
            return false;
        }

        const auto& backend = j["backends"][0];
        if (!backend.contains("conn") || !backend["conn"].contains("status")) {
            return false;
        }

        const auto& status = backend["conn"]["status"];
        if (!status.contains(type) || !status[type].is_boolean()) {
            return false;
        }

        return status[type].get<bool>();
    }
    catch (...) {
        return false;
    }
}

bool get_proxysql_is_multiplex_disabled(PGconn* conn) {
    try {
        PGresult* res = PQexec(conn, "PROXYSQL INTERNAL SESSION;");
        check_result(res, conn);
        const std::string json_str = PQgetvalue(res, 0, 0);
        PQclear(res);
        const json& j = json::parse(json_str);

        if (!j.contains("backends") || !j["backends"].is_array() || j["backends"].empty()) {
            return false;
        }

        const auto& backend = j["backends"][0];
        if (!backend.contains("conn") || !backend["conn"].contains("MultiplexDisabled")) {
            return false;
        }

        const auto& multiplex = backend["conn"]["MultiplexDisabled"];
        if (!multiplex.is_boolean()) {
            return false;
        }

        return multiplex.get<bool>();
    }
    catch (...) {
        return false;
    }
}

// 1. Table lock modes
void test_table_locks(Oid test_table_oid) {
    const char* modes[] = {
        "ACCESS SHARE",
        "ROW SHARE",
        "ROW EXCLUSIVE",
        "SHARE UPDATE EXCLUSIVE",
        "SHARE",
        "SHARE ROW EXCLUSIVE",
        "EXCLUSIVE",
        "ACCESS EXCLUSIVE"
    };

    PGConnPtr backend_conn = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!backend_conn || PQstatus(backend_conn.get()) != CONNECTION_OK) {
        diag("Error: failed to connect to the database in file %s, line %d", __FILE__, __LINE__);
        return;
    }

    try {
        PGconn* conn = backend_conn.get();
        for (int i = 0; i < 8; ++i) {
            std::string mode_sql = modes[i];
            std::string mode_pg = modes[i];
            // Remove space for pg_locks.mode matching (e.g. "AccessShareLock")
            std::string mode_lock = mode_sql;
            for (auto& c : mode_lock) if (c == ' ') c = '\0';
            // map to the exact mode name used internally:
            // AccessShareLock, RowShareLock, RowExclusiveLock, ShareUpdateExclusiveLock,
            // ShareLock, ShareRowExclusiveLock, ExclusiveLock, AccessExclusiveLock
            static std::string names[] = {
                "AccessShareLock",
                "RowShareLock",
                "RowExclusiveLock",
                "ShareUpdateExclusiveLock",
                "ShareLock",
                "ShareRowExclusiveLock",
                "ExclusiveLock",
                "AccessExclusiveLock"
            };
            executeQuery(conn, "BEGIN;");
            ok(!has_lock(conn, "relation", names[i], test_table_oid),
                "No %s before LOCK TABLE", names[i].c_str());
            ok(!get_proxysql_lock_status(conn, "lock_tables"), "No 'lock_tables' in ProxySQL before LOCK TABLE");
            executeQuery(conn, ("LOCK TABLE test_table IN " + mode_sql + " MODE;").c_str());
            ok(has_lock(conn, "relation", names[i], test_table_oid),
                "%s acquired via LOCK TABLE %s", names[i].c_str(), mode_sql.c_str());
            ok(get_proxysql_lock_status(conn, "lock_tables"), "'lock_tables' in ProxySQL after LOCK TABLE");
            executeQuery(conn, "COMMIT;");
            ok(!has_lock(conn, "relation", names[i], test_table_oid),
                "%s released after COMMIT", names[i].c_str());
            ok(!get_proxysql_lock_status(conn, "lock_tables"), "No 'lock_tables' in ProxySQL after COMMIT");
        }
    }
    catch (const std::exception& e) {
        diag("Exception during table locks test: %s", e.what());
        ok(false, "Table locks test failed");
    }
}

// 2. Advisory locks
void test_advisory_locks() {
    PGConnPtr backend_conn = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!backend_conn || PQstatus(backend_conn.get()) != CONNECTION_OK) {
        diag("Error: failed to connect to the database in file %s, line %d", __FILE__, __LINE__);
        return;
    }

    try {
        PGconn* conn = backend_conn.get();
        // Session advisory
        ok(!get_proxysql_lock_status(conn, "advisory_lock"), "No 'advisory_lock' in ProxySQL");
        executeQuery(conn, "SELECT pg_advisory_lock(111);");
        ok(has_lock(conn, "advisory", "ExclusiveLock"),
            "Session advisory lock 111 acquired");
        ok(get_proxysql_lock_status(conn, "advisory_lock"), "'advisory_lock' in ProxySQL After SELECT pg_advisory_lock(111)");
        executeQuery(conn, "SELECT pg_advisory_unlock(111);");
        ok(!has_lock(conn, "advisory", "ExclusiveLock"),
            "Session advisory lock 111 released");
        ok(get_proxysql_lock_status(conn, "advisory_lock"), "'advisory_lock' in ProxySQL After SELECT pg_advisory_unlock(111)");
        executeQuery(conn, "SELECT pg_advisory_unlock_all();");
        ok(!has_lock(conn, "advisory", "ExclusiveLock"),
            "Session advisory all locks released");
        ok(!get_proxysql_lock_status(conn, "advisory_lock"), "No 'advisory_lock' in ProxySQL After SELECT pg_advisory_unlock_all()");

		// Session advisory 2
        executeQuery(conn, "SELECT pg_advisory_lock(222);");
        ok(has_lock(conn, "advisory", "ExclusiveLock"),
            "Session advisory lock 222 acquired");
        ok(get_proxysql_lock_status(conn, "advisory_lock"), "'advisory_lock' in ProxySQL After SELECT pg_advisory_lock(222)");
        executeQuery(conn, "DISCARD ALL;");
        ok(!has_lock(conn, "advisory", "ExclusiveLock"),
            "Session advisory all locks released");
        ok(!get_proxysql_lock_status(conn, "advisory_lock"), "No 'advisory_lock' in ProxySQL After DISCARD ALL");


        // Xact advisory
        ok(!get_proxysql_lock_status(conn, "advisory_xact_lock"), "No 'advisory_xact_lock' in ProxySQL");
        executeQuery(conn, "BEGIN;");
        executeQuery(conn, "SELECT pg_advisory_xact_lock(222);");
        ok(has_lock(conn, "advisory", "ExclusiveLock"),
            "Xact advisory lock 222 acquired");
        ok(get_proxysql_lock_status(conn, "advisory_xact_lock"), "'advisory_xact_lock' in ProxySQL After SELECT pg_advisory_xact_lock(222)");
        executeQuery(conn, "COMMIT;");
        ok(!has_lock(conn, "advisory", "ExclusiveLock"),
            "Xact advisory lock 222 released after COMMIT");
        ok(!get_proxysql_lock_status(conn, "advisory_xact_lock"), "No 'advisory_xact_lock' in ProxySQL After COMMIT");
    }
    catch (const std::exception& e) {
        diag("Exception during advisory locks test: %s", e.what());
        ok(false, "Advisory locks test failed");
    }
}

// 3. Advisory lock cleanup on session close
void test_advisory_session_cleanup() {

    try {
        {
            PGConnPtr conn = pg_create_connection(cl, ConnType::BACKEND, "", false);
            if (!conn || PQstatus(conn.get()) != CONNECTION_OK) {
                diag("Error: failed to connect to the database in file %s, line %d", __FILE__, __LINE__);
				throw std::runtime_error("Failed to connect for advisory session cleanup test");
            }
            executeQuery(conn.get(), "SELECT pg_advisory_lock(333);");
            ok(has_lock(conn.get(), "advisory", "ExclusiveLock"),
                "Session advisory lock 333 acquired");
			ok(get_proxysql_lock_status(conn.get(), "advisory_lock"), "'advisory_lock' in ProxySQL after SELECT pg_advisory_lock(333)");
        }
        {
            // reconnect and count any lingering advisory locks for this PID
            PGConnPtr conn2 = pg_create_connection(cl, ConnType::BACKEND, "", false);
            if (!conn2 || PQstatus(conn2.get()) != CONNECTION_OK) {
                diag("Error: failed to connect to the database in file %s, line %d", __FILE__, __LINE__);
				throw std::runtime_error("Failed to reconnect for advisory session cleanup test");
            }
            PGresult* r = PQexec(conn2.get(),
                "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted AND pid=pg_backend_pid();");
            check_result(r, conn2.get());
            int cnt = std::stoi(PQgetvalue(r, 0, 0));
            PQclear(r);
            ok(cnt == 0,
                "Session advisory lock 333 auto-released on disconnect");
			ok(!get_proxysql_lock_status(conn2.get(), "advisory_lock"), "No 'advisory_lock' in ProxySQL after session disconnect");
        }
    }
    catch (const std::exception& e) {
        diag("Exception during advisory session cleanup test: %s", e.what());
        ok(false, "Advisory session cleanup test failed");
    }
}

// 4. Temp table lock tracking
void test_temp_table() {
    PGConnPtr backend_conn = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!backend_conn || PQstatus(backend_conn.get()) != CONNECTION_OK) {
        diag("Error: failed to connect for temp table test");
        return;
    }

    try {
        PGconn* conn = backend_conn.get();

        ok(!get_proxysql_lock_status(conn, "temporary_table"), "No 'temporary_table' in ProxySQL before CREATE TEMP TABLE");
        executeQuery(conn, "CREATE TEMP TABLE temp_test(id INT);");
        ok(get_proxysql_lock_status(conn, "temporary_table"), "'temporary_table' in ProxySQL after CREATE TEMP TABLE");

        executeQuery(conn, "DROP TABLE temp_test;");
        ok(get_proxysql_lock_status(conn, "temporary_table"), "'temporary_table' still present after DROP TEMP TABLE");

        executeQuery(conn, "DISCARD TEMP;");
        ok(!get_proxysql_lock_status(conn, "temporary_table"), "'temporary_table' cleared after DISCARD TEMP");

        // Second case: test DISCARD TEMPORARY
        executeQuery(conn, "CREATE TEMP TABLE temp_test2(id INT);");
        ok(get_proxysql_lock_status(conn, "temporary_table"), "'temporary_table' in ProxySQL after second CREATE TEMP TABLE");

        executeQuery(conn, "DISCARD TEMPORARY;");
        ok(!get_proxysql_lock_status(conn, "temporary_table"), "'temporary_table' cleared after DISCARD TEMPORARY");
    }
    catch (const std::exception& e) {
        diag("Exception during temp table lock test: %s", e.what());
        ok(false, "Temp table lock test failed");
    }
}

// 5. Sequence tracking
void test_sequence() {
    PGConnPtr backend_conn = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!backend_conn || PQstatus(backend_conn.get()) != CONNECTION_OK) {
        diag("Error: failed to connect for sequence lock test");
        return;
    }

    try {
        PGconn* conn = backend_conn.get();

        ok(!get_proxysql_lock_status(conn, "has_sequences"), "No 'has_sequences' in ProxySQL before CREATE SEQUENCE");

        executeQuery(conn, "CREATE SEQUENCE test_seq;");
        ok(get_proxysql_lock_status(conn, "has_sequences"), "'has_sequences' in ProxySQL after CREATE SEQUENCE");

        executeQuery(conn, "DROP SEQUENCE test_seq;");
        ok(get_proxysql_lock_status(conn, "has_sequences"), "'has_sequences' still present after DROP SEQUENCE");

        executeQuery(conn, "DISCARD SEQUENCES;");
        ok(!get_proxysql_lock_status(conn, "has_sequences"), "'has_sequences' cleared after DISCARD SEQUENCES");
    }
    catch (const std::exception& e) {
        diag("Exception during sequence lock test: %s", e.what());
        ok(false, "Sequence lock test failed");
    }
}

// 6. Query Rules - Multiplex
void test_query_rules_multiplex() {
    PGConnPtr admin_conn = pg_create_connection(cl, ConnType::ADMIN, "", false);
    if (!admin_conn || PQstatus(admin_conn.get()) != CONNECTION_OK) {
        diag("Error: failed to connect to admin for query rules - multiplex test");
        return;
    }

    PGConnPtr backend_conn = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!backend_conn || PQstatus(backend_conn.get()) != CONNECTION_OK) {
        diag("Error: failed to connect to backend for query rules - multiplex test");
        return;
    }

    try {
        PGconn* admin = admin_conn.get();
        PGconn* backend = backend_conn.get();
        // Clean up any existing rules
        executeQuery(admin, "DELETE FROM pgsql_query_rules WHERE rule_id > 1000;");
        // Add rules to enable/disable multiplexing for SELECT queries
        executeQuery(admin,
            "INSERT INTO pgsql_query_rules (rule_id, active, match_pattern, apply, multiplex) "
            "VALUES (1001, 1, '^SELECT 9998', 1, 0);");
        executeQuery(admin,
            "INSERT INTO pgsql_query_rules (rule_id, active, match_pattern, apply, multiplex) "
            "VALUES (1002, 1, '^SELECT 9999', 1, 1);");
        executeQuery(admin, "LOAD PGSQL QUERY RULES TO RUNTIME;");

		executeQuery(backend, "SELECT 9998");

		ok(get_proxysql_is_multiplex_disabled(backend), "'multiplex' disabled for 'SELECT 9998'");

        executeQuery(backend, "SELECT 9999");

        ok(!get_proxysql_is_multiplex_disabled(backend), "'multiplex' enabled for 'SELECT 9999'");

        // Clean up: remove the rule
        executeQuery(admin, "DELETE FROM pgsql_query_rules WHERE rule_id > 1000;");
        executeQuery(admin, "LOAD PGSQL QUERY RULES TO RUNTIME;");
    }
    catch (const std::exception& e) {
        diag("Exception during query rules - multiplex test: %s", e.what());
        ok(false, "Query rules - multiplex test failed");
    }
}

// 7. WITH HOLD cursor tracking (behaviour is in pgsql-hold_cursor_pinning-t). The cursor outlives
// COMMIT on the backend connection, so the flag has to hold the connection until CLOSE ALL.
void test_hold_cursor() {
    PGConnPtr backend_conn = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!backend_conn || PQstatus(backend_conn.get()) != CONNECTION_OK) {
        diag("Error: failed to connect for hold cursor test");
        return;
    }

    try {
        PGconn* conn = backend_conn.get();

        ok(!get_proxysql_lock_status(conn, "hold_cursor"), "No 'hold_cursor' in ProxySQL before DECLARE");
        executeQuery(conn, "BEGIN");
        executeQuery(conn, "DECLARE hc CURSOR WITH HOLD FOR SELECT generate_series(1,3)");
        executeQuery(conn, "COMMIT");
        ok(get_proxysql_lock_status(conn, "hold_cursor"), "'hold_cursor' in ProxySQL after COMMIT of DECLARE ... WITH HOLD");
        ok(get_proxysql_is_multiplex_disabled(conn), "The connection stays with the session after COMMIT");

        executeQuery(conn, "CLOSE ALL");
        ok(!get_proxysql_lock_status(conn, "hold_cursor"), "'hold_cursor' cleared after CLOSE ALL");

        // DECLARE is not the first statement of this query
        executeQuery(conn, "BEGIN; DECLARE hc2 CURSOR WITH HOLD FOR SELECT 1; COMMIT");
        ok(get_proxysql_lock_status(conn, "hold_cursor"), "'hold_cursor' in ProxySQL after a multi-statement DECLARE ... WITH HOLD");
        executeQuery(conn, "CLOSE ALL");

        executeQuery(conn, "BEGIN");
        executeQuery(conn, "DECLARE hc5 CURSOR WITH HOLD FOR SELECT 1");
        executeQuery(conn, "COMMIT");
        executeQuery(conn, "DISCARD ALL");
        ok(!get_proxysql_lock_status(conn, "hold_cursor"), "'hold_cursor' cleared after DISCARD ALL");

        executeQuery(conn, "BEGIN");
        executeQuery(conn, "DECLARE hc3 CURSOR WITHOUT HOLD FOR SELECT 1");
        executeQuery(conn, "COMMIT");
        ok(!get_proxysql_lock_status(conn, "hold_cursor"), "No 'hold_cursor' after DECLARE ... WITHOUT HOLD");

        // extended query protocol
        executeQuery(conn, "BEGIN");
        const char* param = "7";
        PGresult* res = PQexecParams(conn, "DECLARE hc4 CURSOR WITH HOLD FOR SELECT $1::int", 1, nullptr, &param, nullptr, nullptr, 0);
        check_result(res, conn);
        PQclear(res);
        executeQuery(conn, "COMMIT");
        ok(get_proxysql_lock_status(conn, "hold_cursor"), "'hold_cursor' in ProxySQL after DECLARE ... WITH HOLD over the extended protocol");
        executeQuery(conn, "CLOSE ALL");
    }
    catch (const std::exception& e) {
        diag("Exception during hold cursor test: %s", e.what());
        ok(false, "Hold cursor test failed");
    }
}

// 8. Session state created after the first statement of a Simple Query (found in the review of #6894). The
// flags used to come from the first statement only: "SET ..; CREATE TEMP TABLE t(i int)" returned the backend
// connection to the pool with the table on it. The scan that runs before the query is sent now finds such a
// statement anywhere. Names and lock keys differ per case, so one leaked by a failing case cannot make the next
// one fail, or wait for a lock forever.
struct Multi_Stmt_Case {
    const char* what;
    const char* before;  // run first on the same client, when not null
    std::string query;
    bool succeeds;
    const char* flag;    // key of conn.status; null: check MultiplexDisabled
    bool expected;
};

static const std::vector<Multi_Stmt_Case> MULTI_STMT_CASES = {
    { "SET, then CREATE TEMP TABLE", nullptr, "SET TimeZone TO 'UTC'; CREATE TEMP TABLE ms_t1(i int)", true, "temporary_table", true },
    { "RESET, then CREATE TEMPORARY TABLE", nullptr, "RESET TimeZone; CREATE TEMPORARY TABLE ms_t2(i int)", true, "temporary_table", true },
    { "SET, then PREPARE", nullptr, "SET TimeZone TO 'UTC'; PREPARE ms_p1 AS SELECT 1", true, "prepared_statement", true },
    { "SET, then pg_advisory_lock()", nullptr, "SET TimeZone TO 'UTC'; SELECT pg_advisory_lock(689401)", true, "advisory_lock", true },
    { "SET, then CREATE TEMP SEQUENCE", nullptr, "SET TimeZone TO 'UTC'; CREATE TEMP SEQUENCE ms_s1", true, "has_sequences", true },
    { "SELECT, then CREATE TEMP TABLE", nullptr, "SELECT 1; CREATE TEMP TABLE ms_t3(i int)", true, "temporary_table", true },
    { "third statement, behind a comment", nullptr, "SELECT 1; SELECT 2; /* c */ CREATE TEMP TABLE ms_t4(i int)", true, "temporary_table", true },
    { "DISCARD TEMP, then CREATE TEMP TABLE", nullptr, "DISCARD TEMP; CREATE TEMP TABLE ms_t6(i int)", true, "temporary_table", true },
    // Longer than pgsql-query_digests_max_query_length (65000): the session's digest ends before the CREATE.
    { "a statement past the digest limit", nullptr, "SELECT '" + std::string(70000, 'x') + "'; CREATE TEMP TABLE ms_t5(i int)", true, "temporary_table", true },
    // Created and removed in one query: the scan does not follow the order, so the connection stays. The next
    // DISCARD TEMP or pg_advisory_unlock_all() releases it.
    { "CREATE TEMP TABLE, then DISCARD TEMP", nullptr, "CREATE TEMP TABLE ms_t7(i int); DISCARD TEMP", true, "temporary_table", true },
    { "DISCARD TEMP of an earlier table", "SELECT 1; CREATE TEMP TABLE ms_t16(i int)", "DISCARD TEMP", true, "temporary_table", false },
    { "unlock_all() of an earlier lock", "SELECT 1, pg_advisory_lock(689403)", "SELECT pg_advisory_unlock_all()", true, "advisory_lock", false },
    // A later statement fails. A session-level lock and a prepared statement survive the rollback.
    { "SET, pg_advisory_lock(), then an error", nullptr, "SET TimeZone TO 'UTC'; SELECT pg_advisory_lock(689404); SELECT 1/0", false, "advisory_lock", true },
    { "pg_advisory_lock() first, then an error", nullptr, "SELECT pg_advisory_lock(689405); SELECT 1/0", false, "advisory_lock", true },
    { "PREPARE first, then an error", nullptr, "PREPARE ms_p2 AS SELECT 1; UPDATE ms_missing SET a = 1", false, "prepared_statement", true },
    // The unlock never ran, so it must not release the connection.
    { "an error, then unlock_all()", "SELECT pg_advisory_lock(689406)", "SELECT 1/0; SELECT pg_advisory_unlock_all()", false, "advisory_lock", true },
    // Every kind of temporary object, not only "CREATE TEMP TABLE".
    { "SET, then CREATE TEMP VIEW", nullptr, "SET TimeZone TO 'UTC'; CREATE TEMP VIEW ms_v1 AS SELECT 1", true, "temporary_table", true },
    { "SET, then CREATE OR REPLACE TEMPORARY VIEW", nullptr, "SET TimeZone TO 'UTC'; CREATE OR REPLACE TEMPORARY VIEW ms_v2 AS SELECT 1", true, "temporary_table", true },
    { "SET, then CREATE LOCAL TEMP TABLE", nullptr, "SET TimeZone TO 'UTC'; CREATE LOCAL TEMP TABLE ms_t8(i int)", true, "temporary_table", true },
    { "CREATE TEMP VIEW alone", nullptr, "CREATE TEMP VIEW ms_v3 AS SELECT 1", true, "temporary_table", true },
    // The advisory lock functions anywhere in a statement.
    { "SET, then pg_catalog.pg_advisory_lock()", nullptr, "SET TimeZone TO 'UTC'; SELECT pg_catalog.pg_advisory_lock(689407)", true, "advisory_lock", true },
    { "SET, then the lock as a second column", nullptr, "SET TimeZone TO 'UTC'; SELECT 1, pg_advisory_lock(689408)", true, "advisory_lock", true },
    { "SET, then the lock inside WITH", nullptr, "SET TimeZone TO 'UTC'; WITH x AS (SELECT pg_advisory_lock_shared(689409)) SELECT count(*) FROM x", true, "advisory_lock", true },
    { "pg_catalog.pg_try_advisory_lock() alone", nullptr, "SELECT pg_catalog.pg_try_advisory_lock(689410)", true, "advisory_lock", true },
    { "unlock_all() and a new lock in one statement", "SELECT pg_advisory_lock(689411)", "SELECT pg_advisory_unlock_all(), pg_advisory_lock(689412)", true, "advisory_lock", true },
    // Other whitespace and comments between the words.
    { "CREATE, newline, comment, TEMP TABLE", nullptr, "SELECT 1;\nCREATE\n\t/* c */ TEMP\n TABLE ms_t17(i int)", true, "temporary_table", true },
    // Still pooled: nothing here leaves state on the connection.
    { "a plain CREATE TABLE named temp", nullptr, "SELECT 1; DROP TABLE IF EXISTS ms_temp; CREATE TABLE ms_temp(temp int); DROP TABLE ms_temp", true, nullptr, false },
    { "one CREATE TEMP TABLE that fails", nullptr, "CREATE TEMP TABLE ms_t18(i no_such_type);", false, nullptr, false },
    { "the lock function's name in a literal and a comment", nullptr, "SELECT 'pg_advisory_lock' /* pg_advisory_lock */; SELECT 1", true, nullptr, false },
    { "SET, then SELECT", nullptr, "SET TimeZone TO 'UTC'; SELECT 1", true, nullptr, false },
    { "a ';' inside a quoted name", nullptr, "SELECT 1 AS \"a; CREATE TEMP TABLE ms_x(i int)\"", true, nullptr, false },
    // Which rows ran before the error is not known, so a failed query that names a lock function keeps the connection.
    { "one lock statement that fails", nullptr, "SELECT pg_advisory_lock(1/0);", false, "advisory_lock", true },
    // Fails here (max_prepared_transactions is 0), and where it works it leaves no prepared statement either.
    { "PREPARE TRANSACTION", nullptr, "BEGIN; SELECT 1; PREPARE TRANSACTION 'ms_gid'", false, "prepared_statement", false },
};

// Several queries of one client, each sent on its own; `errors` of them fail.
struct Sequence_Case {
    const char* what;
    std::vector<std::string> queries;
    int errors;
    const char* flag;
    bool expected;
};

static const std::vector<Sequence_Case> SEQUENCE_CASES = {
    // DROP is transactional: a ROLLBACK brings the temporary table back.
    { "DISCARD TEMP rolled back", { "CREATE TEMP TABLE ms_t30(i int)", "BEGIN", "DISCARD TEMP", "ROLLBACK" }, 0, "temporary_table", true },
    { "DISCARD TEMP rolled back to a savepoint", { "CREATE TEMP TABLE ms_t31(i int)", "BEGIN", "SAVEPOINT s", "DISCARD TEMP", "ROLLBACK TO s", "COMMIT" }, 0, "temporary_table", true },
    { "DISCARD TEMP; BEGIN; ROLLBACK in one query", { "CREATE TEMP TABLE ms_t32(i int)", "DISCARD TEMP; BEGIN; ROLLBACK" }, 0, "temporary_table", true },
    { "DISCARD TEMP rolled back, then run again", { "CREATE TEMP TABLE ms_t33(i int)", "BEGIN", "DISCARD TEMP", "ROLLBACK", "DISCARD TEMP" }, 0, "temporary_table", false },
    { "DISCARD TEMPORARY", { "CREATE TEMP TABLE ms_t34(i int)", "discard temporary ;" }, 0, "temporary_table", false },
    // Only a query that runs pg_advisory_unlock_all() releases.
    { "unlock_all() WHERE false", { "SELECT pg_advisory_lock(689430)", "SELECT pg_advisory_unlock_all() WHERE false" }, 0, "advisory_lock", true },
    { "unlock_all() FROM an empty set", { "SELECT pg_advisory_lock(689431)", "SELECT pg_advisory_unlock_all() FROM generate_series(1, 0)" }, 0, "advisory_lock", true },
    { "pg_catalog.pg_advisory_unlock_all()", { "SELECT pg_advisory_lock(689432)", "SELECT pg_catalog.pg_advisory_unlock_all()" }, 0, "advisory_lock", false },
    { "unlock_all() first in a driver's reset query", { "SELECT pg_advisory_lock(689433)", "SELECT pg_advisory_unlock_all(); CLOSE ALL; UNLISTEN *; RESET ALL;" }, 0, "advisory_lock", false },
    // The error comes after the first rows took their lock.
    { "a lock, then an error, in one statement", { "SELECT pg_advisory_lock(g), 1/(689435-g) FROM generate_series(689434, 689436) g" }, 1, "advisory_lock", true },
    { "that lock released", { "SELECT pg_advisory_lock(g), 1/(689438-g) FROM generate_series(689437, 689439) g", "SELECT pg_advisory_unlock_all()" }, 1, "advisory_lock", false },
    // DISCARD SEQUENCES clears cached values only: the temporary sequence stays.
    { "CREATE TEMP SEQUENCE, then DISCARD SEQUENCES", { "CREATE TEMP SEQUENCE ms_s3", "DISCARD SEQUENCES" }, 0, "temporary_table", true },
    { "CREATE TEMP SEQUENCE, then both DISCARDs", { "CREATE TEMP SEQUENCE ms_s4", "DISCARD SEQUENCES", "DISCARD TEMP" }, 0, nullptr, false },
};

void test_query_sequences() {
    for (const Sequence_Case& c : SEQUENCE_CASES) {
        PGConnPtr client = pg_create_connection(cl, ConnType::BACKEND, "", false);
        if (!client) {
            ok(false, "sequence: %s: cannot connect", c.what);
            continue;
        }
        int errors = 0;
        for (const std::string& q : c.queries) errors += pg_exec_ok(client.get(), q) ? 0 : 1;
        const bool actual = c.flag ? get_proxysql_lock_status(client.get(), c.flag) : get_proxysql_is_multiplex_disabled(client.get());
        ok(errors == c.errors && actual == c.expected, "sequence: %s: %s is %s", c.what,
            c.flag ? c.flag : "MultiplexDisabled", c.expected ? "set" : "not set");
        if (actual != c.expected || errors != c.errors) diag("  expected %d, got %d; %d queries failed, expected %d", c.expected, actual, errors, c.errors);
    }
}

// Extended protocol: a batch is one transaction until its Sync, so a later error undoes DISCARD TEMP; a lock stays.
void test_extended_failures() {
    PGConnPtr a = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr b = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!a || !b) {
        ok(false, "extended protocol: DISCARD TEMP undone by a later error: cannot connect");
        ok(false, "extended protocol: a lock, then an error: cannot connect");
        return;
    }
    PGconn* c = a.get();
    bool sent = pg_exec_ok(c, "CREATE TEMP TABLE ms_t35(i int)") && PQenterPipelineMode(c) == 1;
    for (const char* q : { "DISCARD TEMP", "SELECT 1/0" }) sent = sent && PQsendQueryParams(c, q, 0, nullptr, nullptr, nullptr, nullptr, 0) == 1;
    sent = sent && PQpipelineSync(c) == 1;
    int errors = 0;
    for (bool synced = !sent; !synced && PQstatus(c) == CONNECTION_OK;) {
        PGresult* r = PQgetResult(c);
        if (PQresultStatus(r) == PGRES_PIPELINE_SYNC) synced = true;
        else if (r && PQresultStatus(r) == PGRES_FATAL_ERROR) errors++;
        PQclear(r);
    }
    const bool idle = PQexitPipelineMode(c) == 1;
    ok(sent && idle && errors == 1 && get_proxysql_lock_status(c, "temporary_table"),
        "extended protocol: DISCARD TEMP undone by a later error: temporary_table stays set");
    PGResultPtr r(PQexecParams(b.get(), "SELECT pg_advisory_lock(g), 1/(689441-g) FROM generate_series(689440, 689442) g", 0, nullptr, nullptr, nullptr, nullptr, 0), &PQclear);
    ok(PQresultStatus(r.get()) == PGRES_FATAL_ERROR && get_proxysql_lock_status(b.get(), "advisory_lock"),
        "extended protocol: a lock, then an error, in one statement: advisory_lock is set");
}

void test_multi_statement_state() {
    for (const Multi_Stmt_Case& c : MULTI_STMT_CASES) {
        PGConnPtr client = pg_create_connection(cl, ConnType::BACKEND, "", false);
        if (!client) {
            ok(false, "multi-statement: %s: cannot connect", c.what);
            continue;
        }
        const bool before_ok = c.before == nullptr || pg_exec_ok(client.get(), c.before);
        std::string err;
        const bool succeeded = pg_exec_ok(client.get(), c.query, &err);
        const bool actual = c.flag ? get_proxysql_lock_status(client.get(), c.flag) : get_proxysql_is_multiplex_disabled(client.get());
        ok(before_ok && succeeded == c.succeeds && actual == c.expected, "multi-statement: %s: %s is %s", c.what,
            c.flag ? c.flag : "MultiplexDisabled", c.expected ? "set" : "not set");
        if (actual != c.expected) diag("  expected %d, got %d", c.expected, actual);
        if (succeeded != c.succeeds) diag("  the query %s: %s", succeeded ? "succeeded" : "failed", err.c_str());
    }
}

// The extended protocol holds one statement per Parse; the lock function need not come first there either.
void test_extended_advisory_lock() {
    PGConnPtr client = pg_create_connection(cl, ConnType::BACKEND, "", false);
    const char* key = "689414";
    PGResultPtr res(client ? PQexecParams(client.get(), "SELECT pg_catalog.pg_advisory_lock($1::bigint)", 1, nullptr, &key, nullptr, nullptr, 0) : nullptr, &PQclear);
    const bool ran = PQresultStatus(res.get()) == PGRES_TUPLES_OK;
    ok(ran && get_proxysql_lock_status(client.get(), "advisory_lock"),
        "extended protocol: pg_catalog.pg_advisory_lock($1): advisory_lock is set (query %s)", ran ? "succeeded" : "failed");
}

// A prepared statement keeps the scan of its text: every Execute uses it.
void test_prepared_temp_table() {
    PGConnPtr client = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGresult* p = client ? PQprepare(client.get(), "ms_stmt", "CREATE LOCAL TEMP TABLE ms_t19(i int)", 0, nullptr) : nullptr;
    const bool prepared = PQresultStatus(p) == PGRES_COMMAND_OK;
    PQclear(p);
    ok(prepared && !get_proxysql_lock_status(client.get(), "temporary_table"), "prepared: Parse alone does not set temporary_table");
    PGresult* e = client ? PQexecPrepared(client.get(), "ms_stmt", 0, nullptr, nullptr, nullptr, 0) : nullptr;
    const bool ran = PQresultStatus(e) == PGRES_COMMAND_OK;
    PQclear(e);
    ok(ran && get_proxysql_lock_status(client.get(), "temporary_table"), "prepared: Execute sets temporary_table");
}

// COPY .. FROM STDIN switches the session to fast forward until it ends.
void test_copy_after_temp_table() {
    PGConnPtr client = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!client) { ok(false, "COPY: cannot connect"); return; }
    PGconn* c = client.get();
    bool copied = false;
    if (PQsendQuery(c, "CREATE TEMP TABLE ms_t20(i int); COPY ms_t20 FROM STDIN")) {
        while (PGresult* r = PQgetResult(c)) {
            if (PQresultStatus(r) == PGRES_COPY_IN) copied = PQputCopyData(c, "1\n2\n", 4) == 1 && PQputCopyEnd(c, nullptr) == 1;
            PQclear(r);
        }
    }
    ok(copied && get_proxysql_lock_status(c, "temporary_table"), "COPY FROM STDIN after CREATE TEMP TABLE: temporary_table is set");
    const std::string n = pg_scalar(c, "SELECT count(*) FROM ms_t20");
    ok(n == "2", "COPY FROM STDIN after CREATE TEMP TABLE: the client keeps the table and its rows (got '%s')", n.c_str());
}

// A query rule replaces the text: what is sent decides, not what the client wrote.
void test_rewritten_query(PGconn* admin) {
    const bool rules = pg_exec_ok(admin, "INSERT INTO pgsql_query_rules (rule_id, active, match_pattern, replace_pattern, apply) VALUES (6894, 1, '^SELECT 689401$', 'SELECT 1; CREATE TEMP TABLE ms_t21(i int)', 1)")
        && pg_exec_ok(admin, "INSERT INTO pgsql_query_rules (rule_id, active, match_pattern, replace_pattern, apply) VALUES (6895, 1, '^CREATE TEMP TABLE ms_t22.*$', 'SELECT 2', 1)")
        && pg_exec_ok(admin, "INSERT INTO pgsql_query_rules (rule_id, active, match_pattern, replace_pattern, apply) VALUES (6896, 1, '^SELECT 689402$', 'SELECT pg_catalog.pg_advisory_lock(689415)', 1)")
        && pg_exec_ok(admin, "LOAD PGSQL QUERY RULES TO RUNTIME");
    PGConnPtr a = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr b = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr d = pg_create_connection(cl, ConnType::BACKEND, "", false);
    const bool ready = rules && a && b && d;
    ok(ready && pg_exec_ok(a.get(), "SELECT 689401") && get_proxysql_lock_status(a.get(), "temporary_table"),
        "rewrite: a SELECT rewritten to create a temporary table sets temporary_table");
    ok(ready && pg_exec_ok(b.get(), "CREATE TEMP TABLE ms_t22(i int)") && !get_proxysql_is_multiplex_disabled(b.get()),
        "rewrite: a CREATE TEMP TABLE rewritten to a SELECT leaves the connection pooled");
    PGresult* r = ready ? PQexecParams(d.get(), "SELECT 689402", 0, nullptr, nullptr, nullptr, nullptr, 0) : nullptr;
    ok(PQresultStatus(r) == PGRES_TUPLES_OK && get_proxysql_lock_status(d.get(), "advisory_lock"),
        "rewrite, extended protocol: a SELECT rewritten to take an advisory lock sets advisory_lock");
    PQclear(r);
}

// With pgsql-query_digests and pgsql-commands_stats off there is no digest: the scan reads the query itself.
void test_no_digest(PGconn* admin) {
    const bool off = pg_set_admin_var(admin, "pgsql-query_digests", "false") && pg_set_admin_var(admin, "pgsql-commands_stats", "false");
    const struct { const char* query; const char* flag; } cases[] = {
        { "CREATE TEMP TABLE ms_t23(i int)", "temporary_table" },
        { "SET TimeZone TO 'UTC'; CREATE TEMP TABLE ms_t24(i int)", "temporary_table" },
        { "SELECT 1, pg_advisory_lock(689416)", "advisory_lock" },
        { "SELECT 'CREATE TEMP TABLE x(i int)'; SELECT 'pg_advisory_lock'", nullptr },
    };
    for (const auto& c : cases) {
        PGConnPtr client = pg_create_connection(cl, ConnType::BACKEND, "", false);
        const bool ran = off && client && pg_exec_ok(client.get(), c.query);
        const bool held = ran && (c.flag ? get_proxysql_lock_status(client.get(), c.flag) : get_proxysql_is_multiplex_disabled(client.get()));
        ok(ran && held == (c.flag != nullptr), "no digest: %s: the connection is %s", c.query, c.flag ? "kept" : "pooled");
    }
    const struct { const char* take; const char* release; const char* flag; bool held; } releases[] = {
        { "CREATE TEMP TABLE ms_t25(i int)", "/* c */ DISCARD TEMP", "temporary_table", false },
        { "SELECT pg_advisory_lock(689417)", "-- c\nSELECT pg_advisory_unlock_all();", "advisory_lock", false },
        { "SELECT pg_advisory_lock(689418)", "SELECT 'SELECT pg_advisory_unlock_all()'", "advisory_lock", true },
    };
    for (const auto& c : releases) {
        PGConnPtr client = pg_create_connection(cl, ConnType::BACKEND, "", false);
        const bool ran = off && client && pg_exec_ok(client.get(), c.take) && pg_exec_ok(client.get(), c.release);
        ok(ran && get_proxysql_lock_status(client.get(), c.flag) == c.held, "no digest: %s, then %s: the connection is %s", c.take, c.release, c.held ? "kept" : "released");
    }
}

// What the flag is for: the client keeps its temporary table, and the next client does not get it.
void test_multi_statement_no_leak(PGconn* admin) {
    const std::string hg = pg_scalar(admin,
        "SELECT default_hostgroup FROM runtime_pgsql_users WHERE username=" + sql_literal(cl.pgsql_username) + " LIMIT 1");
    // An empty pool: a connection this query gives back is then the only one the second client can get.
    const bool drained = hg.empty() == false && pg_pool_drain(admin, std::stoi(hg)) == 0;
    PGConnPtr a = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr b = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!drained || !a || !b) {
        ok(false, "multi-statement: the next client does not see the temporary table: setup failed (hostgroup '%s')", hg.c_str());
        ok(false, "multi-statement: the client keeps its temporary table: setup failed");
        return;
    }
    const bool created = pg_exec_ok(a.get(), "SET TimeZone TO 'UTC'; CREATE TEMP TABLE ms_leak(i int); INSERT INTO ms_leak VALUES (42)");
    // The transaction keeps the backend connection B got, so A cannot get the same one back below.
    const bool began = pg_exec_ok(b.get(), "BEGIN");
    const std::string seen = pg_scalar(b.get(), "SELECT count(*) FROM pg_catalog.pg_class WHERE relname = 'ms_leak' AND pg_catalog.pg_table_is_visible(oid)");
    ok(created && began && seen == "0", "multi-statement: the next client does not see the temporary table (tables visible: '%s')", seen.c_str());
    std::string err;
    const std::string kept = pg_scalar(a.get(), "SELECT i FROM ms_leak", &err);
    ok(kept == "42", "multi-statement: the client keeps its temporary table (got '%s' %s)", kept.c_str(), err.c_str());
}

int main(int argc, char** argv) {

    if (cl.getEnv())
        return exit_status();

    plan(88 + (int)MULTI_STMT_CASES.size() + (int)SEQUENCE_CASES.size() + 1 + 2 + 2 + 2 + 2 + 3 + 4 + 3);
    
    PGConnPtr conn = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!conn || PQstatus(conn.get()) != CONNECTION_OK) {
        BAIL_OUT("Error: failed to connect to the database in file %s, line %d", __FILE__, __LINE__);
        return exit_status();
    }

    // Setup: create TEMP table in main
    executeQuery(conn.get(), "DROP TABLE IF EXISTS test_table;");
    executeQuery(conn.get(), "CREATE TABLE test_table (id SERIAL PRIMARY KEY, value TEXT);");

    // Get OID of test_table
    Oid test_table_oid = get_rel_oid(conn.get(), "test_table");
    diag("test_table OID: %u", test_table_oid);

    test_table_locks(test_table_oid);
    test_advisory_locks();
    test_advisory_session_cleanup();
	test_temp_table();
	test_sequence();
    test_query_rules_multiplex();
    test_hold_cursor();
    test_multi_statement_state();
    test_query_sequences();
    test_extended_advisory_lock();
    test_extended_failures();
    test_prepared_temp_table();
    test_copy_after_temp_table();
    PGConnPtr admin = pg_create_connection(cl, ConnType::ADMIN);
    if (!admin) BAIL_OUT("cannot connect to the admin interface");
    test_no_digest(admin.get());
    // The cases below need a digest.
    if (!pg_set_admin_var(admin.get(), "pgsql-query_digests", "true") || !pg_set_admin_var(admin.get(), "pgsql-commands_stats", "true"))
        BAIL_OUT("cannot turn the query digests back on");
    test_rewritten_query(admin.get());
    test_multi_statement_no_leak(admin.get());
    executeQuery(conn.get(), "DROP TABLE test_table;");
    return exit_status();
}
