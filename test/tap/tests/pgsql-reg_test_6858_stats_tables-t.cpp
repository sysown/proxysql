/**
 * @file pgsql-reg_test_6858_stats_tables-t.cpp
 * @brief Stats tables that showed less than happened (issue #6858), PgSQL and MySQL.
 *
 * - `Frontend_set_client_encoding` counts the client's SET client_encoding / SET NAMES, the
 *   TO DEFAULT forms included (simple and extended query), which are answered as a RESET,
 *   and those in a query of several statements.
 * - A username with a quote has its row in stats_pgsql_users / stats_mysql_users.
 * - stats_pgsql_errors records the errors that end a backend connect: ProxySQL's connect
 *   timeout (08001) and the backend's own login error (28P01).
 */
#include <string>

#include "libpq-fe.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

using std::string;

CommandLine cl;

int main(int, char**) {
	plan(8);
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return exit_status();
	}

	PGConnPtr admin = pg_create_connection(cl, ADMIN);
	if (!admin) BAIL_OUT("cannot connect to the admin interface");
	const string pg_hg = pg_scalar(admin.get(),
		string("SELECT default_hostgroup FROM runtime_pgsql_users WHERE username=") + sql_literal(cl.pgsql_username) + " LIMIT 1");
	if (pg_hg.empty()) BAIL_OUT("no runtime_pgsql_users row for '%s'", cl.pgsql_username);
	const string db = cl.pgsql_username;

	// Frontend_set_client_encoding counts the client's statements.
	{
		PGConnPtr c = pg_connect_checked(pg_client_opts(cl).dbname(db));
		if (!c) BAIL_OUT("cannot connect to ProxySQL's PgSQL port");
		const long long before = pg_stat_global(admin.get(), "Frontend_set_client_encoding");
		const bool sets_ok = pg_exec_ok(c.get(), "SET client_encoding TO 'LATIN1'") && pg_exec_ok(c.get(), "SET NAMES 'UTF8'");
		const long long after = pg_stat_global(admin.get(), "Frontend_set_client_encoding");
		ok(sets_ok && after - before == 2, "Frontend_set_client_encoding +2 after SET client_encoding and SET NAMES (got %lld -> %lld)",
			before, after);

		// The DEFAULT forms take the RESET path; they are SETs all the same. The third goes as an extended query.
		const long long before_default = pg_stat_global(admin.get(), "Frontend_set_client_encoding");
		bool defaults_ok = pg_exec_ok(c.get(), "SET client_encoding TO DEFAULT") && pg_exec_ok(c.get(), "SET NAMES DEFAULT");
		PGresult* r = PQexecParams(c.get(), "SET client_encoding TO DEFAULT", 0, nullptr, nullptr, nullptr, nullptr, 0);
		defaults_ok = defaults_ok && PQresultStatus(r) == PGRES_COMMAND_OK;
		PQclear(r);
		const long long after_default = pg_stat_global(admin.get(), "Frontend_set_client_encoding");
		ok(defaults_ok && after_default - before_default == 3,
			"Frontend_set_client_encoding +3 after SET client_encoding TO DEFAULT, SET NAMES DEFAULT and an extended "
			"SET client_encoding TO DEFAULT (got %lld -> %lld)", before_default, after_default);

		// In a query of several statements, wherever it stands.
		const long long before_multi = pg_stat_global(admin.get(), "Frontend_set_client_encoding");
		const bool multi_ok = pg_exec_ok(c.get(), "SET client_encoding TO 'LATIN1'; SELECT 1") && pg_exec_ok(c.get(), "SELECT 1; SET NAMES 'UTF8'");
		const long long after_multi = pg_stat_global(admin.get(), "Frontend_set_client_encoding");
		ok(multi_ok && after_multi - before_multi == 2,
			"Frontend_set_client_encoding +2 after two queries that hold a SET and a SELECT (got %lld -> %lld)", before_multi, after_multi);
	}

	// A quote in a username must not break its stats_*_users row.
	{
		if (!pg_store_user(admin.get(), "reg6858_o'brien", "pw", 0)) BAIL_OUT("cannot add the PgSQL user reg6858_o'brien");
		const string n = pg_scalar(admin.get(), "SELECT COUNT(*) FROM stats_pgsql_users WHERE username='reg6858_o''brien'");
		ok(n == "1", "stats_pgsql_users has the row of a username with a quote (rows: '%s')", n.c_str());

		pg_exec_ok(admin.get(), "DELETE FROM mysql_users WHERE username='reg6858_o''brien'");
		pg_exec_ok(admin.get(), "INSERT INTO mysql_users (username,password,default_hostgroup) VALUES ('reg6858_o''brien','pw',0)");
		pg_exec_ok(admin.get(), "LOAD MYSQL USERS TO RUNTIME");
		const string m = pg_scalar(admin.get(), "SELECT COUNT(*) FROM stats_mysql_users WHERE username='reg6858_o''brien'");
		ok(m == "1", "stats_mysql_users has the row of a username with a quote (rows: '%s')", m.c_str());
	}

	// Errors that end a backend connect reach stats_pgsql_errors.
	{
		// Reading the _reset table clears the counts, so an earlier run cannot add to count_star.
		pg_scalar(admin.get(), "SELECT COUNT(*) FROM stats_pgsql_errors_reset");

		// The backend's login error: ProxySQL knows the user, the backend does not.
		if (!pg_store_user(admin.get(), "reg6858_nologin", "reg6858_pw", std::stoi(pg_hg))) {
			BAIL_OUT("cannot add the PgSQL user reg6858_nologin");
		}
		PGConnPtr c2 = pg_connect_checked(pg_opts(cl.pgsql_host, cl.pgsql_port, "reg6858_nologin", "reg6858_pw").dbname(db));
		if (!c2) BAIL_OUT("cannot log in to ProxySQL as reg6858_nologin");
		string err;
		pg_exec_ok(c2.get(), "SELECT 1", &err);
		diag("client error: %s", err.c_str());
		const string l = pg_scalar(admin.get(),
			"SELECT count_star FROM stats_pgsql_errors WHERE username='reg6858_nologin' AND sqlstate='28P01'"
			" AND hostname<>'' AND port<>0");
		ok(l == "1", "stats_pgsql_errors records the backend's login error 28P01 with its server (count_star: '%s')", l.c_str());

		// ProxySQL's own timeout: the user's hostgroup has no servers. After the login case, so the
		// short timeout cannot end that one first.
		if (!pg_store_user(admin.get(), "reg6858_tmo", "reg6858_pw", 6858)) BAIL_OUT("cannot add the PgSQL user reg6858_tmo");
		if (!pg_set_admin_var(admin.get(), "pgsql-connect_timeout_server_max", "1000")) {
			BAIL_OUT("cannot set pgsql-connect_timeout_server_max");
		}
		PGConnPtr c = pg_connect_checked(pg_opts(cl.pgsql_host, cl.pgsql_port, "reg6858_tmo", "reg6858_pw").dbname(db));
		if (!c) BAIL_OUT("cannot log in to ProxySQL as reg6858_tmo");
		pg_exec_ok(c.get(), "SELECT 1", &err);
		diag("client error: %s", err.c_str());
		const string t = pg_scalar(admin.get(),
			"SELECT count_star FROM stats_pgsql_errors WHERE username='reg6858_tmo' AND hostgroup=6858 AND sqlstate='08001'");
		ok(t == "1", "stats_pgsql_errors records the connect timeout as 08001 (count_star: '%s')", t.c_str());
	}

	// ProxySQL still serves clients after the failed connects.
	{
		PGConnPtr c = pg_connect_checked(pg_client_opts(cl).dbname(db));
		const string v = c ? pg_scalar(c.get(), "SELECT 1") : "<no connection>";
		ok(v == "1", "a new PgSQL client runs SELECT 1 (got '%s')", v.c_str());
	}

	return exit_status();
}
