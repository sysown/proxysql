/**
 * @file pgsql_watchdog_test-t.cpp
 * @brief Test ProxySQL watchdog heartbeat for PgSQL threads.
 * @details This test runs ProxySQL's internal test commands:
 *  - PROXYSQLTEST 55 1 → PgSQL watchdog test
 */
#include <string>
#include <sstream>
#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

CommandLine cl;

bool run_watchdog_test(PGconn* conn, int test_arg, const char* label) {
	char query[64];
	snprintf(query, sizeof(query), "PROXYSQLTEST 55 %d", test_arg);

	diag("Running %s watchdog test...", label);

	PGresult* res = PQexec(conn, query);
	if (!res) {
		diag("Null result from libpq: %s", PQerrorMessage(conn));
		ok(false, "Watchdog test %s failed to execute", label);
		return false;
	}

	ExecStatusType status = PQresultStatus(res);
	if (status != PGRES_TUPLES_OK && status != PGRES_COMMAND_OK) {
		std::string msg = PQresultErrorMessage(res);
		if (msg.find("Invalid test") != std::string::npos) {
			ok(true, "ProxySQL is not compiled in Debug mode. Skipping %s watchdog test", label);
		}
		else {
			diag("Error running %s test: %s", label, msg.c_str());
			ok(false, "Watchdog test %s failed", label);
		}
		PQclear(res);
		return false;
	}

	ok(true, "%s watchdog test executed successfully", label);
	PQclear(res);
	return true;
}

int main() {
	if (cl.getEnv()) {
		diag("Failed to get required environment variables");
		return -1;
	}

	plan(1);  // One test for MySQL

	auto admin_conn = pg_create_connection(cl, ConnType::ADMIN, "", false);
	
    if (!admin_conn || PQstatus(admin_conn.get()) != CONNECTION_OK) {
        diag("Error: failed to connect to the database in file %s, line %d", __FILE__, __LINE__);
        return exit_status();
    }

	run_watchdog_test(admin_conn.get(), 1, "PostgreSQL");

	return exit_status();
}
