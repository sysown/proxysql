/**
 * @file reg_test_6856_connerr_counted_once-t.cpp
 * @brief A failed backend connect is counted once (issue #6856), PgSQL and MySQL.
 *
 * The thread loop runs a connecting stream's handler() itself, and the session's async_connect()
 * then ran the failure state a second time: per failed attempt ConnERR and Server_Connections_aborted
 * grew by 2, the Prometheus error counter by 3, and servers were shunned after half of
 * *-shun_on_failures.
 *
 * A backend login failure (the user exists in ProxySQL, not on the backend) reaches the failure state
 * through poll on every attempt. With *-connect_retries_on_failure=0 one client query makes exactly
 * one attempt, so each counter must grow by 1.
 */
#include <string>

#include "mysql.h"
#include "libpq-fe.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "pgsql_native_tier.h"

using std::string;

CommandLine cl;

// The first column of the first row as a number; -1 on error or no row.
long long admin_ll(MYSQL* admin, const string& q) {
	const ext_val_t<int64_t> v = mysql_query_ext_val(admin, q, int64_t(-1));
	if (v.err) diag("query failed: '%s': %s", q.c_str(), get_ext_val_err(admin, v).c_str());
	return v.val;
}

// Sum of a Prometheus error counter over the series of hostgroup `hg` with error code `code`.
double error_metric(MYSQL* admin, const string& name, const string& hg, const string& code) {
	if (mysql_query(admin, "SHOW PROMETHEUS METRICS\\G")) return -1;
	MYSQL_RES* res = mysql_store_result(admin);
	MYSQL_ROW row = res ? mysql_fetch_row(res) : nullptr;
	const string out = (row && row[0]) ? row[0] : "";
	if (res) mysql_free_result(res);
	double sum = 0;
	for (const auto& kv : parse_prometheus_metrics(out)) {
		const string& k = kv.first;
		if (k.rfind(name + "{", 0) == 0 && k.find("hostgroup=\"" + hg + "\"") != string::npos
			&& k.find("code=\"" + code + "\"") != string::npos) {
			sum += kv.second;
		}
	}
	return sum;
}

// "ConnERR,Server_Connections_aborted,error_total" of one protocol, for before/after deltas.
struct counters_t { long long conn_err; long long aborted; double errors; };

counters_t pg_counters(MYSQL* admin, const string& hg) {
	return {
		admin_ll(admin, "SELECT COALESCE(SUM(ConnERR),0) FROM stats_pgsql_connection_pool WHERE hostgroup=" + hg),
		admin_ll(admin, "SELECT Variable_Value FROM stats_pgsql_global WHERE Variable_Name='Server_Connections_aborted'"),
		error_metric(admin, "pgsql_error_total", hg, "28P01")
	};
}

counters_t my_counters(MYSQL* admin, const string& hg) {
	return {
		admin_ll(admin, "SELECT COALESCE(SUM(ConnERR),0) FROM stats_mysql_connection_pool WHERE hostgroup=" + hg),
		admin_ll(admin, "SELECT Variable_Value FROM stats_mysql_global WHERE Variable_Name='Server_Connections_aborted'"),
		error_metric(admin, "mysql_error_total", hg, "1045")
	};
}

string deltas(const counters_t& b, const counters_t& a) {
	return std::to_string(a.conn_err - b.conn_err) + "," + std::to_string(a.aborted - b.aborted) + ","
		+ std::to_string((long long)(a.errors - b.errors));
}

int main(int, char**) {
	plan(4);
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return exit_status();
	}

	MYSQL* admin = init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
	if (!admin) BAIL_OUT("cannot connect to the admin interface");

	const string pg_hg = std::to_string(admin_ll(admin,
		"SELECT default_hostgroup FROM runtime_pgsql_users WHERE username=" + sql_literal(cl.pgsql_username) + " LIMIT 1"));
	const string my_hg = std::to_string(admin_ll(admin,
		"SELECT default_hostgroup FROM runtime_mysql_users WHERE username=" + sql_literal(cl.username) + " LIMIT 1"));
	if (pg_hg == "-1" || my_hg == "-1") BAIL_OUT("no default hostgroup for the test users (pgsql %s, mysql %s)", pg_hg.c_str(), my_hg.c_str());

	// The loop switches pgsql-use_native_backend_protocol and the reload does not close pooled
	// connections: drain the PgSQL hostgroup at exit, after every client session below is closed.
	PGConnPtr pg_admin = pg_create_connection(cl, ADMIN);
	if (!pg_admin) BAIL_OUT("cannot connect to the PgSQL admin interface");
	pg_pool_cleanup_t pg_cleanup(pg_admin.get(), { std::stoi(pg_hg) });

	// Users ProxySQL accepts and the backends do not know: every backend login fails.
	if (!pg_store_user(pg_admin.get(), "reg6856_pg", "reg6856_pw", std::stoi(pg_hg))) BAIL_OUT("cannot add the PgSQL user reg6856_pg");
	MYSQL_QUERY_T(admin, "DELETE FROM mysql_users WHERE username='reg6856_my'");
	MYSQL_QUERY_T(admin, ("INSERT INTO mysql_users (username,password,default_hostgroup) VALUES ('reg6856_my','reg6856_pw'," + my_hg + ")").c_str());
	MYSQL_QUERY_T(admin, "LOAD MYSQL USERS TO RUNTIME");
	MYSQL_QUERY_T(admin, "SET mysql-connect_retries_on_failure=0");
	MYSQL_QUERY_T(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
	if (!pg_set_admin_var(pg_admin.get(), "pgsql-connect_retries_on_failure", "0")) BAIL_OUT("cannot set pgsql-connect_retries_on_failure");

	// PgSQL, in both backend modes: the double run is in the connect path both share.
	const bool has_native = pgsql_native_supported(pg_admin.get());
	for (const bool on : { false, true }) {
		const char* const native = on ? "true" : "false";
		if (on && !has_native) {
			skip(1, "pgsql-use_native_backend_protocol is not in this build");
			continue;
		}
		if (has_native && !pg_set_native_mode(pg_admin.get(), on)) {
			ok(false, "PgSQL (native=%s): cannot set pgsql-use_native_backend_protocol", native);
			continue;
		}

		const counters_t before = pg_counters(admin, pg_hg);
		PGConnPtr c = pg_connect_checked(pg_opts(cl.pgsql_host, cl.pgsql_port, "reg6856_pg", "reg6856_pw").dbname(cl.pgsql_username));
		// Not BAIL_OUT: it skips the pool cleanup, and the pool may hold this mode's connections.
		if (!c) {
			ok(false, "PgSQL (native=%s): cannot log in to ProxySQL as reg6856_pg", native);
			continue;
		}
		string err;
		pg_exec_ok(c.get(), "SELECT 1", &err);
		diag("client error: %s", err.c_str());
		const string d = deltas(before, pg_counters(admin, pg_hg));
		ok(d == "1,1,1", "PgSQL (native=%s): one failed connect adds 1 to ConnERR, Server_Connections_aborted and "
			"pgsql_error_total (deltas: %s)", native, d.c_str());
	}

	// MySQL.
	{
		const counters_t before = my_counters(admin, my_hg);
		MYSQL* c = init_mysql_conn(cl.host, cl.port, (char*)"reg6856_my", (char*)"reg6856_pw");
		// Not BAIL_OUT: it skips the PgSQL pool cleanup, and the pool may hold native-mode connections.
		if (!c) {
			ok(false, "MySQL: cannot log in to ProxySQL as reg6856_my");
		} else {
			// A new connection, not a pooled one of another user given to reg6856_my with a change of user,
			// which fails without a connect.
			mysql_query(c, "/* create_new_connection=1 */ SELECT 1");
			diag("client error: %d %s", mysql_errno(c), mysql_error(c));
			mysql_close(c);
			const string d = deltas(before, my_counters(admin, my_hg));
			ok(d == "1,1,1", "MySQL: one failed connect adds 1 to ConnERR, Server_Connections_aborted and "
				"mysql_error_total (deltas: %s)", d.c_str());
		}
	}

	// ProxySQL still serves clients after the failed connects.
	{
		PGConnPtr pc = pg_connect_checked(pg_client_opts(cl).dbname(cl.pgsql_username));
		const string pv = pc ? pg_scalar(pc.get(), "SELECT 1") : "<no connection>";
		MYSQL* mc = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
		const bool my_ok = mc && mysql_query(mc, "SELECT 1") == 0;
		if (mc) { MYSQL_RES* r = mysql_store_result(mc); if (r) mysql_free_result(r); mysql_close(mc); }
		ok(pv == "1" && my_ok, "new PgSQL and MySQL clients run SELECT 1 (pgsql '%s', mysql %s)", pv.c_str(), my_ok ? "ok" : "failed");
	}

	mysql_close(admin);
	return exit_status();
}
