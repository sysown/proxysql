/**
 * @file test_stats_proxysql_message_metrics-t.cpp
 * @brief This test verifies the behavior of table 'stats_proxysql_message_metrics'.
 * @date 2022-03-23
 */

#include <memory>
#include <vector>
#include <string>
#include <unistd.h>

#include "mysql.h"
#include "mysqld_error.h"

#include "tap.h"
#include "utils.h"

using std::vector;
using std::string;

// RAII handles so every early-return path (including the MYSQL_QUERY macro,
// which returns EXIT_FAILURE from the enclosing function on query failure)
// releases the MYSQL connection and any outstanding result set.
using MysqlConn = std::unique_ptr<MYSQL, decltype(&mysql_close)>;
using MysqlRes = std::unique_ptr<MYSQL_RES, decltype(&mysql_free_result)>;

/**
 * @brief A SET that no parser of ProxySQL reads: it is logged with PMC-10002 and forwarded.
 * @details The session that sent it is locked on its hostgroup, and the SET statements of a
 *   locked session are forwarded without being parsed: a second failure on the same
 *   connection would not be counted. Every call opens a connection of its own.
 */
int induce_set_parsing_failure(const CommandLine& cl) {
	MysqlConn proxy{mysql_init(nullptr), &mysql_close};
	if (!proxy) {
		fprintf(stderr, "File %s, line %d, Error: mysql_init failed for 'proxy'\n", __FILE__, __LINE__);
		return EXIT_FAILURE;
	}
	if (!mysql_real_connect(proxy.get(), cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(proxy.get()));
		return EXIT_FAILURE;
	}

	int rc = mysql_query(proxy.get(), "SET sql_mode =");
	if (rc != EXIT_FAILURE) {
		diag(
			"Invalid query 'SET sql_mode =' should have failed - ErrCode: %d, ErrMsg: %s",
			mysql_errno(proxy.get()), mysql_error(proxy.get())
		);
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}

int test_table_reset(MYSQL* proxy_admin) {
	// Initial reset
	int rc = mysql_query(proxy_admin, "SELECT * FROM stats.stats_proxysql_message_metrics_reset");
	ok(rc == EXIT_SUCCESS, "Successfully queries 'stats.stats_proxysql_message_metrics_reset'");
	MysqlRes reset_res{mysql_store_result(proxy_admin), &mysql_free_result};
	if (rc != EXIT_SUCCESS) { return EXIT_FAILURE; }

	// Query the table again and check it's empty
	MYSQL_QUERY(proxy_admin, "SELECT * FROM stats.stats_proxysql_message_metrics");
	MysqlRes my_res{mysql_store_result(proxy_admin), &mysql_free_result};
	uint64_t num_rows = mysql_num_rows(my_res.get());
	ok(num_rows == 0, "After reset 'stats.stats_proxysql_message_metrics' should be empty");

	return EXIT_SUCCESS;
}

int main(int argc, char** argv) {
	CommandLine cl;

	plan(
		2 + // Table reset and check empty table
		3 + // Initial table population + Update check
		2   // Check proper reset again
	);

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	MysqlConn proxy_admin{mysql_init(nullptr), &mysql_close};

	// Note: mysql_init returns NULL on failure; do not call mysql_error on a NULL handle
	// (undefined behavior).
	if (!proxy_admin) {
		fprintf(stderr, "File %s, line %d, Error: mysql_init failed for 'proxy_admin'\n",
				__FILE__, __LINE__);
		return EXIT_FAILURE;
	}

	if (!mysql_real_connect(proxy_admin.get(), cl.host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(proxy_admin.get()));
		return EXIT_FAILURE;
	}

	// Reset the target table and check it's empty but present in 'stats' db
	{
		if (test_table_reset(proxy_admin.get()) != EXIT_SUCCESS) { return EXIT_FAILURE; }
	}

	// Create failure triggering the intented logging: PMC-10002
	{
		if (induce_set_parsing_failure(cl) != EXIT_SUCCESS) { return EXIT_FAILURE; }
	}

	// Check table is populated
	{
		MYSQL_QUERY(proxy_admin.get(), "SELECT * FROM stats.stats_proxysql_message_metrics");
		MysqlRes my_res{mysql_store_result(proxy_admin.get()), &mysql_free_result};
		uint64_t num_rows = mysql_num_rows(my_res.get());

		// Data expected not to change in a regular basis
		const string exp_msgid { "10002" };
		const string exp_filename { "MySQL_Session.cpp" };
		const string exp_func { "handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_qpo" };
		// Generated data
		uint64_t exp_count_star = 1;
		time_t exp_aprox_first_seen = time(NULL);

		ok(num_rows == 1, "Table has been properly populated and now contains '%ld' rows", num_rows);
		if (num_rows == 1) {
			vector<string> row = extract_mysql_rows(my_res.get())[0];

			const string act_msgid { row[0] };
			const string act_filename { row[1] };
			const uint64_t act_line = std::stoll(row[2]);
			const string act_func { row[3] };

			const uint64_t act_count_star = std::stoll(row[4]);
			const uint64_t act_first_seen = std::stoll(row[5]);
			const uint64_t act_last_seen = std::stoll(row[6]);

			bool first_seen_in_exp_interval =
				(exp_aprox_first_seen + 2) > act_first_seen && (exp_aprox_first_seen - 2) < act_first_seen;

			bool message_id_matches_exp =
				exp_msgid == act_msgid && exp_filename == act_filename && exp_func == act_func && act_line != 0 &&
				first_seen_in_exp_interval && act_first_seen == act_last_seen;

			const char* ok_msg =
				"Message id info matches expected: {"
					"{ exp_msgid: '%s', act_msgid: '%s' }, { exp_filename: '%s', act_filename: '%s' },"
					"{ exp_func: '%s', act_func: '%s' }, { exp_line: '%s', act_line: '%d' },"
					"{ exp_count_star: '%d', act_count_star: '%d' }, { exp_first_seen: '%d'(+/-2), act_first_seen: '%d' },"
					"{ act_first_seen: '%d', act_last_seen: '%d' }"
				" }";

			// Simple data consistency check
			ok(
				message_id_matches_exp, ok_msg, exp_msgid.c_str(), act_msgid.c_str(), exp_filename.c_str(),
				act_filename.c_str(), exp_func.c_str(), act_func.c_str(), "NonZero", act_line, exp_count_star,
				act_count_star, exp_aprox_first_seen, act_first_seen, act_first_seen, act_last_seen
			);

			// Check that values are properly incremented
			usleep(1000*1500);

			if (induce_set_parsing_failure(cl) != EXIT_SUCCESS) { return EXIT_FAILURE; }
			MYSQL_QUERY(proxy_admin.get(), "SELECT * FROM stats.stats_proxysql_message_metrics");
			// unique_ptr::reset() frees the previous result set before taking
			// ownership of the new one.
			my_res.reset(mysql_store_result(proxy_admin.get()));
			vector<vector<string>> refreshed_rows = extract_mysql_rows(my_res.get());
			if (refreshed_rows.empty()) {
				diag("Refreshed 'stats.stats_proxysql_message_metrics' query returned no rows");
				return EXIT_FAILURE;
			}
			row = refreshed_rows[0];

			const uint64_t new_count_star = std::stoll(row[4]);
			const uint64_t new_first_seen = std::stoll(row[5]);
			const uint64_t new_last_seen = std::stoll(row[6]);

			bool vals_updated =
				new_count_star == (act_count_star + 1) &&
				new_first_seen == act_first_seen &&
				new_last_seen > act_last_seen;

			const char* new_ok_msg =
				"Updated values matches expected: {"
					"{ new_count_star: '%d', act_count_star: '%d + 1' }, { new_first_seen: '%d', act_first_seen: '%d' },"
					"{ new_last_seen: '%d' > act_last_seen: '%d' }"
				"}";

			ok(
				vals_updated, new_ok_msg, new_count_star, act_count_star, new_first_seen, act_first_seen,
				new_last_seen, act_last_seen
			);

			// Check table reset again once it's populated
			if (test_table_reset(proxy_admin.get()) != EXIT_SUCCESS) { return EXIT_FAILURE; }
		}
	}

	return EXIT_SUCCESS;
}
