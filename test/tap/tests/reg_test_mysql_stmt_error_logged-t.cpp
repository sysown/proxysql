/**
 * @file reg_test_mysql_stmt_error_logged-t.cpp
 * @brief Checks that a prepared statement that fails on the backend gets a correct time
 *   and is written to the events log.
 *
 * @details For COM_STMT_PREPARE and COM_STMT_EXECUTE, RequestEnd() did not call LogQuery(),
 *   because the success paths call it first. LogQuery() is where the request's end time is
 *   set, so on the error paths the time was computed against the end time of the previous
 *   request: a negative duration. Read as unsigned, it was above mysql-long_query_time
 *   (Slow_queries grew), it went into stats_mysql_query_digest as a negative time, and the
 *   failed statement was missing from the events log.
 *
 *   The test runs a PREPARE that fails (missing table, 1146) and an EXECUTE that fails
 *   (duplicate key, 1062), then checks:
 *   - min_time, max_time and sum_time of both digests are not negative;
 *   - Slow_queries in stats_mysql_global did not grow;
 *   - stats_mysql_query_events has each failed statement once, with its errno, and an
 *     end_time not before its start_time.
 */

#include <cstring>
#include <string>
#include <vector>

#include "mysql.h"
#include "mysqld_error.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

using std::string;
using std::vector;

// The names only occur in this test, so the digests and events below are this test's own.
static const char* Q_MISSING = "SELECT id FROM test.reg_stmt_err_missing WHERE id=?";
static const char* Q_DUP = "INSERT INTO test.reg_stmt_err_dup (id) VALUES (?)";

// Values of 'log_event_type' (include/proxysql_structs.h) in 'event_type'.
static const int EVENT_STMT_EXECUTE = 18;
static const int EVENT_STMT_PREPARE = 19;

/**
 * @brief Reads one integer from the first row of @p query.
 * @return The value, or INT64_MIN on error, with a diag().
 */
static int64_t query_int(MYSQL* conn, const string& query) {
	ext_val_t<int64_t> res = mysql_query_ext_val(conn, query, INT64_MIN);
	if (res.err) {
		diag("Query failed or returned no value  query=\"%s\" err=%d str=\"%s\"",
			query.c_str(), res.err, res.str.c_str());
		return INT64_MIN;
	}
	return res.val;
}

/**
 * @brief Checks that the times of the digests whose text starts with @p prefix are not negative.
 */
static void check_digest_times(MYSQL* admin, const char* prefix, const char* what, long long exp_count) {
	const string query {
		"SELECT SUM(count_star), MIN(min_time), MIN(max_time), MIN(sum_time), MAX(max_time)"
		" FROM stats_mysql_query_digest WHERE digest_text LIKE '" + string(prefix) + "%'"
	};
	auto [err, rows] = mysql_query_ext_rows(admin, query);
	if (err || rows.size() != 1 || rows[0].size() != 5 || rows[0][0].empty()) {
		ok(false, "%s: digest found in stats_mysql_query_digest (err=%d rows=%zu)", what, err, rows.size());
		ok(false, "%s: digest times are not negative (no digest)", what);
		return;
	}
	const long long count = atoll(rows[0][0].c_str());
	const long long min_min = atoll(rows[0][1].c_str());
	const long long min_max = atoll(rows[0][2].c_str());
	const long long min_sum = atoll(rows[0][3].c_str());
	const long long max_max = atoll(rows[0][4].c_str());
	ok(count == exp_count, "%s: digest found in stats_mysql_query_digest (expected count_star=%lld got %lld)",
		what, exp_count, count);
	// An upper bound only: the real duration depends on the backend. A duration computed
	// against the previous request's end time is negative.
	ok(min_min >= 0 && min_max >= 0 && min_sum >= 0 && max_max < 60LL * 1000 * 1000,
		"%s: digest times are not negative and below 60s (min_time=%lld max_time=%lld..%lld sum_time=%lld)",
		what, min_min, min_max, max_max, min_sum);
}

int main(int argc, char** argv) {
	CommandLine cl;

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(10);

	MYSQL* admin = init_mysql_conn(cl.host, cl.admin_port, cl.admin_username, cl.admin_password);
	if (!admin) {
		BAIL_OUT("Failed to connect to the admin interface");
	}

	// LogQuery() logs a statement without a matching 'log=1' query rule only with
	// mysql-eventslog_default_log=1, and keeps it in memory only with a buffer.
	MYSQL_QUERY_T(admin, "SET mysql-eventslog_buffer_history_size=1000");
	MYSQL_QUERY_T(admin, "SET mysql-eventslog_default_log=1");
	MYSQL_QUERY_T(admin, "SET mysql-long_query_time=1000");
	MYSQL_QUERY_T(admin, "SET mysql-query_digests='true'");
	MYSQL_QUERY_T(admin, "LOAD MYSQL VARIABLES TO RUNTIME");

	// Start from an empty buffer and empty digest stats.
	MYSQL_QUERY_T(admin, "DUMP EVENTSLOG FROM BUFFER TO MEMORY");
	const int64_t last_event_id = query_int(admin, "SELECT IFNULL(MAX(id), 0) FROM stats_mysql_query_events");
	if (mysql_query_ext_rows(admin, "SELECT COUNT(*) FROM stats_mysql_query_digest_reset").first) {
		BAIL_OUT("Failed to reset stats_mysql_query_digest: %s", mysql_error(admin));
	}
	const int64_t slow_before = query_int(admin,
		"SELECT variable_value FROM stats_mysql_global WHERE variable_name='Slow_queries'");
	if (last_event_id == INT64_MIN || slow_before == INT64_MIN) {
		BAIL_OUT("Failed to read the starting stats");
	}

	MYSQL* proxy = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	if (!proxy) {
		BAIL_OUT("Failed to connect to ProxySQL");
	}

	MYSQL_QUERY_T(proxy, "DROP TABLE IF EXISTS test.reg_stmt_err_missing");
	MYSQL_QUERY_T(proxy, "DROP TABLE IF EXISTS test.reg_stmt_err_dup");
	MYSQL_QUERY_T(proxy, "CREATE TABLE test.reg_stmt_err_dup (id INT PRIMARY KEY)");
	// Not the digest of Q_DUP: no column list.
	MYSQL_QUERY_T(proxy, "INSERT INTO test.reg_stmt_err_dup VALUES (1)");

	// PREPARE that fails on the backend.
	{
		MYSQL_STMT* stmt = mysql_stmt_init(proxy);
		const int rc = mysql_stmt_prepare(stmt, Q_MISSING, strlen(Q_MISSING));
		const unsigned int err = mysql_stmt_errno(stmt);
		ok(rc != 0 && err == ER_NO_SUCH_TABLE,
			"PREPARE on a missing table fails with %d (rc=%d errno=%u '%s')",
			ER_NO_SUCH_TABLE, rc, err, mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
	}

	// PREPARE that works, EXECUTE that fails on the backend.
	{
		MYSQL_STMT* stmt = mysql_stmt_init(proxy);
		int rc = mysql_stmt_prepare(stmt, Q_DUP, strlen(Q_DUP));
		unsigned int err = mysql_stmt_errno(stmt);
		if (rc == 0) {
			int id = 1;
			MYSQL_BIND bind;
			memset(&bind, 0, sizeof(bind));
			bind.buffer_type = MYSQL_TYPE_LONG;
			bind.buffer = &id;
			if (mysql_stmt_bind_param(stmt, &bind) == 0) {
				rc = mysql_stmt_execute(stmt);
				err = mysql_stmt_errno(stmt);
			} else {
				diag("mysql_stmt_bind_param failed: %s", mysql_stmt_error(stmt));
				rc = 0;
				err = 0;
			}
		} else {
			diag("PREPARE of the INSERT failed: %u '%s'", err, mysql_stmt_error(stmt));
		}
		ok(rc != 0 && err == ER_DUP_ENTRY,
			"EXECUTE of a duplicate key INSERT fails with %d (rc=%d errno=%u '%s')",
			ER_DUP_ENTRY, rc, err, mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
	}

	// The session still works after the errors.
	{
		const int64_t one = query_int(proxy, "SELECT 1");
		ok(one == 1, "The session still answers SELECT 1 after the errors (got %lld)", (long long)one);
	}

	check_digest_times(admin, "SELECT id FROM test.reg_stmt_err_missing", "Failed PREPARE", 1);
	// Its PREPARE and its EXECUTE.
	check_digest_times(admin, "INSERT INTO test.reg_stmt_err_dup (id)", "Failed EXECUTE", 2);

	{
		const int64_t slow_after = query_int(admin,
			"SELECT variable_value FROM stats_mysql_global WHERE variable_name='Slow_queries'");
		ok(slow_after == slow_before,
			"Slow_queries did not grow (before=%lld after=%lld)", (long long)slow_before, (long long)slow_after);
	}

	{
		MYSQL_QUERY_T(admin, "DUMP EVENTSLOG FROM BUFFER TO MEMORY");
		const string query {
			"SELECT event_type, errno, end_time >= start_time FROM stats_mysql_query_events"
			" WHERE id > " + std::to_string(last_event_id) +
			" AND event_type IN (" + std::to_string(EVENT_STMT_EXECUTE) + "," + std::to_string(EVENT_STMT_PREPARE) + ")"
			" AND (query LIKE '%reg_stmt_err_missing%' OR query LIKE '%reg_stmt_err_dup%') ORDER BY id"
		};
		auto [err, rows] = mysql_query_ext_rows(admin, query);
		string got {};
		bool times_ok = true;
		for (const auto& row : rows) {
			got += (got.empty() ? "" : ",") + row[0] + ":" + row[1];
			times_ok = times_ok && row[2] == "1";
		}
		// The failed PREPARE, the PREPARE of the INSERT and its failed EXECUTE, each once.
		const string expected { "19:1146,19:0,18:1062" };
		ok(err == 0 && got == expected,
			"The events log has each prepared statement once, with its errno (expected '%s' got '%s' err=%d)",
			expected.c_str(), got.c_str(), err);
		ok(err == 0 && !rows.empty() && times_ok,
			"The logged prepared statements end after they start (rows=%zu)", rows.size());
	}

	if (mysql_query(proxy, "DROP TABLE IF EXISTS test.reg_stmt_err_dup")) {
		diag("Failed to drop test.reg_stmt_err_dup: %s", mysql_error(proxy));
	}

	mysql_close(proxy);
	mysql_close(admin);

	return exit_status();
}
