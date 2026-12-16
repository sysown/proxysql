/**
 * @file reg_test_6872_admin_read_only_proxysql_servers-t.cpp
 * @brief Regression test for issue #6872: with 'admin-read_only=true', reading
 *   'runtime_proxysql_servers' concurrently with other Admin queries aborted
 *   ProxySQL.
 *
 * @details
 * Reading 'runtime_proxysql_servers' rewrites that table from the Cluster
 * nodes list (save_proxysql_servers_runtime_to_database()). The Admin SQL lock
 * was released for the whole rewrite, so another Admin session could run its
 * statement meanwhile. With Admin read-only, that statement runs inside
 * 'PRAGMA query_only = ON' on the same SQLite connection, the rewrite failed
 * with SQLITE_READONLY and ASSERT_SQLITE_OK aborted the process.
 *
 * The test sets one 'proxysql_servers' row, switches Admin to read-only and
 * runs four sessions for a few seconds: two read 'runtime_proxysql_servers',
 * two read 'global_variables'. Every query must succeed and Admin must still
 * answer afterwards. Before the fix ProxySQL aborted within about a second.
 *
 * The test restores Admin read-write and 'proxysql_servers' before exiting.
 */

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

#include "mysql.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;

static const int RUN_SECONDS = 10;

struct worker_result_t {
	long queries { 0 };
	long errors { 0 };
	string first_error {};
};

static void worker(const CommandLine& cl, const char* query, std::atomic<bool>& stop, worker_result_t& res) {
	MYSQL* conn = mysql_init(NULL);
	if (!mysql_real_connect(conn, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		res.errors++;
		res.first_error = mysql_error(conn);
		mysql_close(conn);
		return;
	}
	while (!stop.load()) {
		if (mysql_query(conn, query)) {
			res.errors++;
			if (res.first_error.empty()) {
				res.first_error = mysql_error(conn);
			}
			break;
		}
		MYSQL_RES* r = mysql_store_result(conn);
		if (r) {
			mysql_free_result(r);
		}
		res.queries++;
	}
	mysql_close(conn);
}

int main() {
	CommandLine cl;

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(6);

	MYSQL* admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(admin));
		return EXIT_FAILURE;
	}

	// One peer is enough: the rewrite only needs a row to insert. The peer is
	// never contacted unless 'admin-cluster_username' is set.
	MYSQL_QUERY_T(admin, "INSERT OR REPLACE INTO proxysql_servers (hostname, port, weight, comment) VALUES ('127.0.0.1', 26872, 0, 'reg_test_6872')");
	MYSQL_QUERY_T(admin, "LOAD PROXYSQL SERVERS TO RUNTIME");
	MYSQL_QUERY_T(admin, "PROXYSQL READONLY");

	std::atomic<bool> stop { false };
	const std::vector<const char*> queries {
		"SELECT * FROM runtime_proxysql_servers",
		"SELECT * FROM runtime_proxysql_servers",
		"SELECT COUNT(*) FROM global_variables",
		"SELECT COUNT(*) FROM global_variables",
	};
	std::vector<worker_result_t> results(queries.size());
	std::vector<std::thread> threads {};
	for (size_t i = 0; i < queries.size(); i++) {
		threads.emplace_back(worker, std::cref(cl), queries[i], std::ref(stop), std::ref(results[i]));
	}
	std::this_thread::sleep_for(std::chrono::seconds(RUN_SECONDS));
	stop.store(true);
	for (std::thread& t : threads) {
		t.join();
	}

	long servers_queries = 0;
	long other_queries = 0;
	long errors = 0;
	string first_error {};
	for (size_t i = 0; i < results.size(); i++) {
		(i < 2 ? servers_queries : other_queries) += results[i].queries;
		errors += results[i].errors;
		if (first_error.empty()) {
			first_error = results[i].first_error;
		}
	}
	diag("runtime_proxysql_servers queries: %ld, global_variables queries: %ld, errors: %ld",
		servers_queries, other_queries, errors);

	ok(errors == 0, "No Admin query failed while Admin was read-only   errors:%ld first:'%s'",
		errors, first_error.c_str());
	ok(servers_queries > 0 && other_queries > 0,
		"Both kinds of query ran   runtime_proxysql_servers:%ld global_variables:%ld",
		servers_queries, other_queries);

	// A fresh connection proves the process is still up; the old one may have
	// been closed by an abort.
	MYSQL* check = mysql_init(NULL);
	const bool alive = mysql_real_connect(check, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0) != NULL;
	ok(alive, "Admin still accepts connections   %s", alive ? "" : mysql_error(check));

	long rows = -1;
	if (alive && mysql_query(check, "SELECT COUNT(*) FROM runtime_proxysql_servers WHERE comment='reg_test_6872'") == 0) {
		MYSQL_RES* r = mysql_store_result(check);
		MYSQL_ROW row = r ? mysql_fetch_row(r) : NULL;
		rows = (row && row[0]) ? strtol(row[0], NULL, 10) : -1;
		if (r) {
			mysql_free_result(r);
		}
	}
	ok(rows == 1, "runtime_proxysql_servers still holds the configured peer   rows:%ld", rows);

	// Restore
	int rc = alive ? mysql_query(check, "PROXYSQL READWRITE") : -1;
	ok(rc == 0, "Admin restored to read-write");
	if (rc == 0) {
		rc = mysql_query(check, "DELETE FROM proxysql_servers WHERE comment='reg_test_6872'");
		if (rc == 0) {
			rc = mysql_query(check, "LOAD PROXYSQL SERVERS TO RUNTIME");
		}
	}
	ok(rc == 0, "proxysql_servers restored");

	mysql_close(check);
	mysql_close(admin);
	return exit_status();
}
