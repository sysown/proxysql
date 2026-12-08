/**
 * @file pgsql-backup_weight_threshold-t.cpp
 * @brief Verifies hostgroup_settings.backup_weight_threshold routing and Prometheus counter.
 *
 * @details
 *   The fixture REQUIRES TWO BACKENDS. It builds a dedicated hostgroup 9001
 *   with two ONLINE servers (weight 100 = primary, weight 1 = backup) and
 *   hostgroup_settings
 *   {"backup_weight_threshold":10,"backup_availability":"selectable"}.
 *   The attributes row also sets multiplex=0 on purpose: with multiplexing
 *   enabled a cached frontend/backend connection could be reused as-is and
 *   'get_random_MySrvC()' would never run, hiding the behaviour under test.
 *
 *   Queries use a DO block with a unique comment so infra '^SELECT' rules
 *   cannot pre-empt destination_hostgroup routing. The workload connects as
 *   the 'postgres' role (see connect_backend) because the replica node of the
 *   pgsql17-repl fixture has no 'testuser' role.
 *
 *   Phase 1 (primary ONLINE):     traffic stays on the primary, counter unchanged.
 *   Phase 2 (primary OFFLINE_SOFT):traffic moves to the backup, the counter grows
 *                                  by at least NQUERIES, the primary gets nothing.
 *   Phase 3 (primary ONLINE):     traffic returns to the primary, counter unchanged.
 *
 *   Invalid backup settings are covered by hostgroups_unit-t; the integration
 *   fixture does not submit settings that force a client-visible connection
 *   failure, because that path currently exposes unrelated session-teardown
 *   defects in the PostgreSQL and MySQL frontend handlers.
 *
 *   State touched by this test (not put back: the harness reloads the
 *   configuration before every test):
 *     - pgsql_servers rows for hostgroup 9001 (inserted once, never removed)
 *     - pgsql_hostgroup_attributes row for hostgroup 9001
 *     - pgsql_query_rules row with rule_id 5000101
 *   Nothing outside hostgroup 9001 / rule 5000101 is ever written.
 */

#include "libpq-fe.h"
#include "mysql.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"
#include "pgsql_utils.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using std::map;
using std::string;
using std::vector;

static constexpr int TEST_HG = 9001;
static constexpr int RULE_ID = 5000101;
static constexpr const char* MATCH_PAT = "backup_wt_9001";
static constexpr const char* QUERY = "DO $$ BEGIN PERFORM 1; END $$ /* backup_wt_9001 */";
static constexpr int NQUERIES = 30;

static PGConnPtr connect_backend(CommandLine& cl) {
	// NOTE: this is the *ProxySQL frontend* endpoint, not a backend server.
	// The isolated harness points TAP_PGSQLROOT_HOST/PORT at proxysql:6133
	// (see test/infra/control/env-isolated.bash), and the direct backend is
	// reachable as TAP_PGSQLSERVER_HOST. Workload queries MUST go through the
	// frontend: connecting straight to a backend would skip the query rule and
	// never call get_random_MySrvC(), so stats_pgsql_connection_pool would stay
	// empty and the counter under test would never move.
	//
	// The replica of the pgsql17-repl fixture only has the 'postgres' role:
	// 'testuser' is provisioned on the primary alone, so connecting as
	// testuser would fail authentication on the backup node. Both nodes do
	// have the 'postgres' role, which is registered in pgsql_users by the
	// infrastructure; the fixture query rule routes the query to hostgroup
	// 9001 anyway.
	return pg_connect_checked(
		pg_opts(cl.pgsql_root_host, cl.pgsql_root_port, cl.pgsql_root_username, cl.pgsql_root_password)
			.sslmode("disable"),
		"ProxySQL frontend"
	);
}

/**
 * @brief Scrape Prometheus metrics. Returns false on any failure; a successful
 *        scrape with no sample for our counter is a valid zero.
 */
static bool get_cur_metrics(MYSQL* admin, map<string, double>& metrics_vals) {
	metrics_vals.clear();
	if (mysql_query(admin, "SHOW PROMETHEUS METRICS\\G")) {
		diag("SHOW PROMETHEUS METRICS failed: %s", mysql_error(admin));
		return false;
	}
	MYSQL_RES* res = mysql_store_result(admin);
	if (!res) {
		diag("SHOW PROMETHEUS METRICS returned no resultset: %s", mysql_error(admin));
		return false;
	}
	MYSQL_ROW row = mysql_fetch_row(res);
	if (!row || !row[0] || row[0][0] == '\0') {
		diag("SHOW PROMETHEUS METRICS returned an empty payload");
		mysql_free_result(res);
		return false;
	}
	const string row_value { row[0] };
	mysql_free_result(res);
	try {
		metrics_vals = parse_prometheus_metrics(row_value);
	} catch (const std::exception& e) {
		diag("cannot parse the Prometheus payload: %s", e.what());
		metrics_vals.clear();
		return false;
	}
	return true;
}

static double backup_metric_value(const map<string, double>& metrics) {
	double total = 0;
	for (const auto& kv : metrics) {
		if (kv.first.find("proxysql_pgsql_hostgroup_backup_server_selected_total") == string::npos) {
			continue;
		}
		if (kv.first.find("hostgroup=\"9001\"") == string::npos) {
			continue;
		}
		total += kv.second;
	}
	return total;
}

static int pool_queries(PGconn* admin, const string& host, int port) {
	const string q =
		string("SELECT COALESCE(SUM(Queries),0) FROM stats_pgsql_connection_pool WHERE hostgroup=")
		+ std::to_string(TEST_HG) + " AND srv_host=" + sql_literal(host)
		+ " AND srv_port=" + std::to_string(port);
	const long long out = pg_scalar_ll(admin, q, -1);
	if (out < 0) {
		diag("no scalar for '%s': %s", q.c_str(), PQerrorMessage(admin));
	}
	return static_cast<int>(out);
}

static void dump_pool(PGconn* admin) {
	const string q =
		string("SELECT hostgroup, srv_host, srv_port, status, Queries FROM stats_pgsql_connection_pool WHERE hostgroup=")
		+ std::to_string(TEST_HG);
	PGresult* r = PQexec(admin, q.c_str());
	if (PQresultStatus(r) != PGRES_TUPLES_OK) {
		diag("dump_pool failed: %s", PQerrorMessage(admin));
		PQclear(r);
		return;
	}
	for (int i = 0; i < PQntuples(r); i++) {
		diag("pool hg=%s host=%s port=%s status=%s queries=%s",
			PQgetvalue(r, i, 0),
			PQgetvalue(r, i, 1),
			PQgetvalue(r, i, 2),
			PQgetvalue(r, i, 3),
			PQgetvalue(r, i, 4));
	}
	PQclear(r);
}

static void dump_backup_metric_keys(const map<string, double>& metrics) {
	for (const auto& kv : metrics) {
		if (kv.first.find("backup_server_selected") != string::npos) {
			diag("metric %s = %g", kv.first.c_str(), kv.second);
		}
	}
}

/**
 * @brief Run QUERY n times, each time on a brand new frontend connection.
 *        With multiplex=0 a session keeps its own backend connection for its
 *        whole lifetime, so a single session would select a server only once.
 *        A fresh connection per query makes every single query go through
 *        'get_random_MySrvC()', which is what the counter under test counts.
 */
static bool run_n_queries(CommandLine& cl, int n) {
	for (int i = 0; i < n; i++) {
		PGConnPtr proxy = connect_backend(cl);
		if (PQstatus(proxy.get()) != CONNECTION_OK) {
			return false;
		}
		if (!pg_exec_ok(proxy.get(), QUERY)) {
			diag("query %d failed", i);
			return false;
		}
	}
	return true;
}

static void prefer_primary(PGconn* admin, const string& h100, int p100, const string& h1, int p1, const char* label) {
	const int q100 = pool_queries(admin, h100, p100);
	const int q1 = pool_queries(admin, h1, p1);
	diag("%s: Queries weight-100=%d (%s:%d) weight-1=%d (%s:%d)",
		label, q100, h100.c_str(), p100, q1, h1.c_str(), p1);
	if (q100 <= 0 || q1 != 0) {
		dump_pool(admin);
	}
	ok(q100 > 0, "%s: Queries on weight-100 > 0 (%d)", label, q100);
	ok(q1 == 0, "%s: Queries on weight-1 == 0 (%d)", label, q1);
}

int main(int, char**) {
	CommandLine cl;

	plan(17);

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return exit_status();
	}

	PGConnPtr admin_holder = pg_connect_checked(pg_admin_opts(cl).sslmode("disable"), "admin");
	PGconn* admin = admin_holder.get();
	if (PQstatus(admin) != CONNECTION_OK) {
		return EXIT_FAILURE;
	}

	MYSQL* admin_mysql = mysql_init(NULL);
	if (!mysql_real_connect(admin_mysql, cl.admin_host, cl.admin_username, cl.admin_password,
			NULL, cl.admin_port, NULL, 0)) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(admin_mysql));
		// 'admin' belongs to 'admin_holder': it is released by the holder's
		// destructor, never by an explicit PQfinish() here.
		mysql_close(admin_mysql);
		return EXIT_FAILURE;
	}

	vector<std::pair<string, int>> endpoints;
	{
		const char* q = "SELECT DISTINCT hostname, port FROM runtime_pgsql_servers WHERE status='ONLINE'";
		PGresult* r = PQexec(admin, q);
		if (PQresultStatus(r) != PGRES_TUPLES_OK) {
			fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, PQerrorMessage(admin));
			PQclear(r);
			mysql_close(admin_mysql);
			return EXIT_FAILURE;
		}
		for (int i = 0; i < PQntuples(r); i++) {
			if (!PQgetisnull(r, i, 0) && !PQgetisnull(r, i, 1)) {
				endpoints.emplace_back(PQgetvalue(r, i, 0), atoi(PQgetvalue(r, i, 1)));
			}
		}
		PQclear(r);
	}
	if (endpoints.size() < 2) {
		for (const auto& ep : endpoints) {
			diag("ONLINE pgsql endpoint: %s:%d", ep.first.c_str(), ep.second);
		}
		mysql_close(admin_mysql);
		BAIL_OUT("this test requires two backends: need two distinct ONLINE pgsql endpoints, found %zu", endpoints.size());
	}

	const string host100 = endpoints[0].first;
	const int port100 = endpoints[0].second;
	const string host1 = endpoints[1].first;
	const int port1 = endpoints[1].second;
	diag("primary %s:%d weight 100, backup %s:%d weight 1, hg %d",
		host100.c_str(), port100, host1.c_str(), port1, TEST_HG);

	{
		const string ins =
			string("INSERT INTO pgsql_servers (hostgroup_id, hostname, port, status, weight, max_connections) VALUES (")
			+ std::to_string(TEST_HG) + ", " + sql_literal(host100) + ", " + std::to_string(port100)
			+ ", 'ONLINE', 100, 1000), ("
			+ std::to_string(TEST_HG) + ", " + sql_literal(host1) + ", " + std::to_string(port1)
			+ ", 'ONLINE', 1, 1000)";
		if (!pg_exec_ok(admin, ins.c_str())) {
			BAIL_OUT("cannot insert the two fixture servers");
		}
	}

	if (!pg_exec_ok(admin, (string("DELETE FROM pgsql_hostgroup_attributes WHERE hostgroup_id=") + std::to_string(TEST_HG)).c_str())) {
		BAIL_OUT("cannot clear pgsql_hostgroup_attributes for the fixture");
	}
	{
		// multiplex=0 on purpose: a pooled connection would bypass get_random_MySrvC().
		const string ins_attrs =
			string("INSERT INTO pgsql_hostgroup_attributes (hostgroup_id, multiplex, hostgroup_settings) VALUES (")
			+ std::to_string(TEST_HG)
			+ ", 0, '{\"backup_weight_threshold\":10,\"backup_availability\":\"selectable\"}')";
		if (!pg_exec_ok(admin, ins_attrs.c_str())) {
			BAIL_OUT("cannot insert the fixture hostgroup attributes");
		}
	}

	if (!pg_exec_ok(admin, (string("DELETE FROM pgsql_query_rules WHERE rule_id=") + std::to_string(RULE_ID)).c_str())) {
		BAIL_OUT("cannot clear the fixture query rule");
	}
	{
		const string ins_rule =
			string("INSERT INTO pgsql_query_rules (rule_id, active, match_pattern, destination_hostgroup, apply) VALUES (")
			+ std::to_string(RULE_ID) + ", 1, '" + MATCH_PAT + "', " + std::to_string(TEST_HG) + ", 1)";
		if (!pg_exec_ok(admin, ins_rule.c_str())) {
			BAIL_OUT("cannot insert the fixture query rule");
		}
	}

	if (!pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME")) {
		BAIL_OUT("LOAD PGSQL SERVERS TO RUNTIME failed for the fixture");
	}
	if (!pg_exec_ok(admin, "LOAD PGSQL QUERY RULES TO RUNTIME")) {
		BAIL_OUT("LOAD PGSQL QUERY RULES TO RUNTIME failed for the fixture");
	}
	if (!pg_exec_ok(admin, "SELECT * FROM stats.stats_pgsql_connection_pool_reset")) {
		BAIL_OUT("cannot reset stats_pgsql_connection_pool");
	}

	map<string, double> metrics;
	if (!get_cur_metrics(admin_mysql, metrics)) {
		BAIL_OUT("cannot scrape the Prometheus metrics before phase 1");
	}
	const double metric_before_p1 = backup_metric_value(metrics);
	dump_backup_metric_keys(metrics);
	diag("metric baseline before phase 1: %g", metric_before_p1);
	ok(true, "metric baseline scraped before phase 1: %g", metric_before_p1);

	ok(run_n_queries(cl, NQUERIES), "phase 1: %d queries succeeded", NQUERIES);
	prefer_primary(admin, host100, port100, host1, port1, "phase 1");

	double metric_after_p1 = 0;
	if (get_cur_metrics(admin_mysql, metrics)) {
		metric_after_p1 = backup_metric_value(metrics);
		dump_backup_metric_keys(metrics);
		ok(true, "phase 1: metrics scraped");
		ok(metric_after_p1 == metric_before_p1,
			"phase 1: backup_server_selected_total unchanged (before=%g after=%g)",
			metric_before_p1, metric_after_p1);
	} else {
		ok(false, "phase 1: Prometheus scrape failed");
		ok(false, "phase 1: backup_server_selected_total unchanged (before=%g)", metric_before_p1);
	}

	if (!pg_exec_ok(admin, (string("UPDATE pgsql_servers SET status='OFFLINE_SOFT' WHERE hostgroup_id=")
				+ std::to_string(TEST_HG) + " AND weight=100").c_str())) {
		BAIL_OUT("cannot set the primary OFFLINE_SOFT");
	}
	if (!pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME")) {
		BAIL_OUT("LOAD PGSQL SERVERS TO RUNTIME failed after OFFLINE_SOFT");
	}
	if (!pg_exec_ok(admin, "SELECT * FROM stats.stats_pgsql_connection_pool_reset")) {
		BAIL_OUT("cannot reset stats_pgsql_connection_pool before phase 2");
	}

	double metric_before_p2 = 0;
	double metric_after_p2 = 0;
	if (get_cur_metrics(admin_mysql, metrics)) {
		metric_before_p2 = backup_metric_value(metrics);
		dump_backup_metric_keys(metrics);
		ok(true, "phase 2: metric baseline scraped before the queries (%g)", metric_before_p2);
	} else {
		ok(false, "phase 2: Prometheus scrape failed before the queries");
	}

	ok(run_n_queries(cl, NQUERIES), "phase 2: %d queries succeeded", NQUERIES);
	{
		const int q1 = pool_queries(admin, host1, port1);
		const int q100 = pool_queries(admin, host100, port100);
		diag("phase 2: Queries weight-1=%d weight-100=%d", q1, q100);
		if (q1 <= 0 || q100 != 0) {
			dump_pool(admin);
		}
		ok(q1 > 0, "phase 2: Queries on weight-1 > 0 (%d)", q1);
		ok(q100 == 0, "phase 2: Queries on weight-100 == 0 (%d)", q100);
	}
	{
		if (get_cur_metrics(admin_mysql, metrics)) {
			metric_after_p2 = backup_metric_value(metrics);
			dump_backup_metric_keys(metrics);
			ok(true, "phase 2: metrics scraped");
			ok(metric_after_p2 >= metric_before_p2 + NQUERIES,
				"phase 2: backup_server_selected_total >= baseline+%d (before=%g after=%g)",
				NQUERIES, metric_before_p2, metric_after_p2);
		} else {
			ok(false, "phase 2: Prometheus scrape failed after the queries");
			ok(false, "phase 2: backup_server_selected_total >= baseline+%d (before=%g)", NQUERIES, metric_before_p2);
		}
	}

	if (!pg_exec_ok(admin, (string("UPDATE pgsql_servers SET status='ONLINE', max_connections=1000 WHERE hostgroup_id=")
				+ std::to_string(TEST_HG) + " AND weight=100").c_str())) {
		BAIL_OUT("cannot set the primary ONLINE again");
	}
	if (!pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME")) {
		BAIL_OUT("LOAD PGSQL SERVERS TO RUNTIME failed after the primary came back");
	}
	if (!pg_exec_ok(admin, "SELECT * FROM stats.stats_pgsql_connection_pool_reset")) {
		BAIL_OUT("cannot reset stats_pgsql_connection_pool before phase 3");
	}
	ok(run_n_queries(cl, NQUERIES), "phase 3: %d queries succeeded", NQUERIES);
	prefer_primary(admin, host100, port100, host1, port1, "phase 3");
	double metric_after_p3 = 0;
	if (get_cur_metrics(admin_mysql, metrics)) {
		metric_after_p3 = backup_metric_value(metrics);
		dump_backup_metric_keys(metrics);
		ok(true, "phase 3: metrics scraped");
		ok(metric_after_p3 == metric_after_p2,
			"phase 3: backup_server_selected_total unchanged (phase 2=%g phase 3=%g)",
			metric_after_p2, metric_after_p3);
	} else {
		ok(false, "phase 3: Prometheus scrape failed");
		ok(false, "phase 3: backup_server_selected_total unchanged (phase 2=%g)", metric_after_p2);
	}

	admin_holder.reset();
	mysql_close(admin_mysql);
	return exit_status();
}
