/**
 * @file pgsql-reg_test_4716_single_semicolon-t.cpp
 * @brief  This test aims to verify that ProxySQL handles a lone semicolon (;) input 
 * crashing. The expected behavior is for ProxySQL to either ignore the input or return an 
 * appropriate error message, rather than crashing or becoming unresponsive.
 */

#include <string>
#include <sstream>

#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

CommandLine cl;

int main(int argc, char** argv) {

    std::vector<const char*> queries = { ";", " ", "", ";  ", "  ;" };

    plan(queries.size() + 1); // Total number of tests planned

    if (cl.getEnv())
        return exit_status();

    PGconn* conn = pg_connect_checked(pg_opts(cl.admin_host, cl.pgsql_admin_port, cl.admin_username, cl.admin_password).sslmode("disable"), "Admin").release();

    if (conn == nullptr)
        return exit_status();

    PGresult* res = nullptr;

    for (const char* query : queries) {
        PGresult* res = PQexec(conn, query);

        ok(PQresultStatus(res) == PGRES_FATAL_ERROR,
            "Error. %s", PQerrorMessage(conn));
        PQclear(res);
    }

    res = PQexec(conn, "SELECT 1");
    ok(PQresultStatus(res) == PGRES_TUPLES_OK,
        "Query executed sucessfully. %s", PQerrorMessage(conn));
    PQclear(res);

    // Close the connection
    PQfinish(conn);

    return exit_status();
}
