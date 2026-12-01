/**
 * @file mysql-autocommit_variable_reads-t.cpp
 * @brief A client with autocommit=0 reads its own autocommit value.
 *
 * @details With 'mysql-enforce_autocommit_on_reads=false' (the default), a
 *   SELECT that is not a locking read is sent to a backend connection in
 *   autocommit mode even when the client set autocommit=0, so that the read
 *   does not open a transaction. A SELECT that reads the autocommit variable
 *   then returned the backend's value: after 'SET autocommit=0',
 *   'SELECT @@autocommit' returned 1. Some connectors read the setting this
 *   way: e.g. 'SET @@session.autocommit = OFF' followed by
 *   'SELECT @@session.autocommit'.
 *
 *   The test checks:
 *   1. each form of the session variable returns the client's value, text and
 *      binary protocol, after 'SET autocommit=0' and 'SET autocommit=1';
 *   2. such a read does not report an open transaction, and keeps (or not) the
 *      backend connection exactly as a read of another session variable does
 *      (any SELECT of a session variable not listed in
 *      mysql-keep_multiplexing_variables keeps the backend connection);
 *   3. reads that do not read the session variable ('@@global.autocommit', the
 *      text '@@autocommit' in a string literal, a column named 'autocommit_x'
 *      next to another '@@' variable) still run with the backend in
 *      autocommit mode, as before (the backend's session value is read
 *      through performance_schema to tell the two apart);
 *   A prepared read that follows such a read runs with the backend's autocommit
 *   switched back on, so it opens no transaction either.
 *   4. with 'mysql-autocommit_false_is_transaction=1' the read does not report
 *      an open transaction and keeps the backend connection as a read of another
 *      session variable does.
 *
 *   The changed global variables are restored at the end.
 */

#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

#include "mysql.h"
#include "json.hpp"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

using nlohmann::json;

static CommandLine cl;

// The backend connection's own session value, read without '@@'.
static const std::string backend_value =
	"(SELECT VARIABLE_VALUE FROM performance_schema.session_variables WHERE VARIABLE_NAME='autocommit')";

static bool exec(MYSQL* conn, const std::string& q) {
	if (mysql_query(conn, q.c_str())) {
		diag("Query failed: '%s' : %s", q.c_str(), mysql_error(conn));
		return false;
	}
	MYSQL_RES* r = mysql_store_result(conn);
	if (r) mysql_free_result(r);
	return true;
}

// Returns the last column of the first row, or "ERROR: ...".
static std::string text_value(MYSQL* conn, const std::string& q) {
	if (mysql_query(conn, q.c_str())) {
		return std::string("ERROR: ") + mysql_error(conn);
	}
	std::string v {};
	MYSQL_RES* r = mysql_store_result(conn);
	if (r) {
		MYSQL_ROW row = mysql_fetch_row(r);
		const unsigned int n = mysql_num_fields(r);
		if (row && n && row[n - 1]) v = row[n - 1];
		mysql_free_result(r);
	}
	return v;
}

// Returns the last column of the first row of a prepared execution, or "ERROR: ...".
static std::string prepared_value(MYSQL* conn, const char* q) {
	MYSQL_STMT* stmt = mysql_stmt_init(conn);
	if (!stmt) return "ERROR: mysql_stmt_init";
	std::string v {};
	if (mysql_stmt_prepare(stmt, q, strlen(q))) {
		v = std::string("ERROR: ") + mysql_stmt_error(stmt);
		mysql_stmt_close(stmt);
		return v;
	}
	const unsigned int columns = mysql_stmt_field_count(stmt);
	std::vector<std::vector<char>> buffers(columns, std::vector<char>(64, 0));
	std::vector<unsigned long> lengths(columns, 0);
	std::vector<MYSQL_BIND> binds(columns);
	for (unsigned int i = 0; i < columns; i++) {
		memset(&binds[i], 0, sizeof(MYSQL_BIND));
		binds[i].buffer_type = MYSQL_TYPE_STRING;
		binds[i].buffer = buffers[i].data();
		binds[i].buffer_length = buffers[i].size() - 1;
		binds[i].length = &lengths[i];
	}
	if (columns == 0 || mysql_stmt_execute(stmt) || mysql_stmt_bind_result(stmt, binds.data()) ||
		mysql_stmt_store_result(stmt) || mysql_stmt_fetch(stmt)) {
		v = std::string("ERROR: ") + mysql_stmt_error(stmt);
	} else {
		v.assign(buffers[columns - 1].data(), lengths[columns - 1]);
	}
	mysql_stmt_close(stmt);
	return v;
}

static MYSQL* connect_proxy() {
	MYSQL* conn = mysql_init(NULL);
	if (!mysql_real_connect(conn, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		diag("Client connect failed: %s", mysql_error(conn));
		mysql_close(conn);
		return nullptr;
	}
	return conn;
}

// True when the session holds a backend connection.
static bool holds_backend(MYSQL* conn) {
	const json j = fetch_internal_session(conn, false);
	if (!j.contains("backends") || !j["backends"].is_array()) return false;
	for (const auto& backend : j["backends"]) {
		if (backend.is_object() && backend.contains("conn")) return true;
	}
	return false;
}

static bool in_transaction(MYSQL* conn) {
	return conn->server_status & SERVER_STATUS_IN_TRANS;
}

struct Observed {
	std::string value;
	bool in_transaction;
	bool holds;
};

/**
 * @brief Runs 'q' on a fresh connection with autocommit=0, once the worker
 *   serving it applies the expected variables. Reports the value, whether a
 *   transaction is reported, and whether the session keeps the backend.
 */
static bool wait_false_is_transaction(MYSQL* conn, bool value);
static bool wait_enforce(MYSQL* conn, bool enforce);
static Observed observe_fresh(const char* q, bool false_is_transaction) {
	Observed o {"ERROR: connect", false, false};
	MYSQL* conn = connect_proxy();
	if (!conn) return o;
	if (!wait_false_is_transaction(conn, false_is_transaction) || !wait_enforce(conn, false)) {
		o.value = "ERROR: variables not applied";
	} else {
		o.value = text_value(conn, q);
		o.in_transaction = in_transaction(conn);
		o.holds = holds_backend(conn);
	}
	mysql_close(conn);
	return o;
}

static bool set_global(MYSQL* admin, const std::string& name, const std::string& value) {
	return exec(admin, "SET mysql-" + name + "='" + value + "'") &&
		exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
}

/**
 * @brief Waits until the worker serving 'conn' uses the given value of
 *   mysql-enforce_autocommit_on_reads. Leaves the session with autocommit=0.
 * @details Workers read a changed variable on their own schedule. With the
 *   variable false a plain read runs with the backend in autocommit mode (ON),
 *   with true it runs with the client's autocommit=0 (OFF).
 */
static bool wait_enforce(MYSQL* conn, bool enforce) {
	if (!exec(conn, "SET autocommit=0")) return false;
	for (int attempt = 0; attempt < 100; attempt++) {
		const std::string v = text_value(conn, "SELECT " + backend_value);
		if (v == (enforce ? "OFF" : "ON")) return true;
		exec(conn, "ROLLBACK");
		usleep(50 * 1000); // bounded polling, at most 5 seconds
	}
	diag("The worker did not apply mysql-enforce_autocommit_on_reads=%d", enforce);
	return false;
}

/**
 * @brief Waits until the worker serving 'conn' uses the given value of
 *   mysql-autocommit_false_is_transaction. Leaves autocommit=1.
 * @details A non-SELECT with autocommit=0 aligns the backend's autocommit;
 *   with the variable true the session then reports an open transaction.
 */
static bool wait_false_is_transaction(MYSQL* conn, bool value) {
	for (int attempt = 0; attempt < 100; attempt++) {
		const bool reported = exec(conn, "SET autocommit=0") && exec(conn, "DO 1") && in_transaction(conn);
		exec(conn, "SET autocommit=1");
		if (reported == value) return true;
		usleep(50 * 1000); // bounded polling, at most 5 seconds
	}
	diag("The worker did not apply mysql-autocommit_false_is_transaction=%d", value);
	return false;
}

int main(int, char**) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	const std::vector<const char*> reads = {
		"SELECT @@autocommit",
		"SELECT @@session.autocommit",
		"SELECT @@local.autocommit",
		"select @@SESSION.AutoCommit + 0",
		"SELECT @@session . autocommit",
		"SELECT 1 AS `client's value`, @@autocommit",
		"SELECT /*!40101 @@autocommit */",
	};
	const std::vector<std::string> not_reads = {
		"SELECT @@global.autocommit, " + backend_value,
		"SELECT '@@autocommit' AS literal, " + backend_value,
		"SELECT 1 AS autocommit_x, @@version_comment AS v, " + backend_value,
		"SELECT 1 AS `@@autocommit`, " + backend_value,
		"SELECT /* @@autocommit */ " + backend_value,
		"SELECT -- @@autocommit\n " + backend_value,
	};
	plan(1 + 2 * 2 * reads.size() + 1 + 2 + not_reads.size() + 1 + 1 + 2 + 1);

	MYSQL* admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		diag("Admin connect failed: %s", mysql_error(admin));
		return exit_status();
	}
	// The runtime and the memory value can differ (a SET not yet loaded).
	const std::vector<std::string> names = {
		"enforce_autocommit_on_reads", "autocommit_false_is_transaction", "autocommit_false_not_reusable"};
	std::vector<std::pair<std::string, std::string>> originals; // runtime, memory
	for (const auto& name : names) {
		const std::string runtime = text_value(admin,
			"SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-" + name + "'");
		const std::string memory = text_value(admin,
			"SELECT variable_value FROM global_variables WHERE variable_name='mysql-" + name + "'");
		diag("Original mysql-%s: runtime=%s memory=%s", name.c_str(), runtime.c_str(), memory.c_str());
		if (runtime.empty() || memory.empty()) BAIL_OUT("Cannot read mysql-%s", name.c_str());
		originals.emplace_back(runtime, memory);
	}

	MYSQL* proxy = connect_proxy();
	if (!proxy) return exit_status();
	ok(set_global(admin, "enforce_autocommit_on_reads", "false") &&
		set_global(admin, "autocommit_false_is_transaction", "false") &&
		set_global(admin, "autocommit_false_not_reusable", "false") &&
		wait_false_is_transaction(proxy, false) && wait_enforce(proxy, false),
		"enforce_autocommit_on_reads, autocommit_false_is_transaction and autocommit_false_not_reusable are false");

	// 1. Each form returns the client's value.
	for (const int autocommit : {0, 1}) {
		exec(proxy, "SET autocommit=" + std::to_string(autocommit));
		const std::string expected = std::to_string(autocommit);
		for (const char* q : reads) {
			const std::string text = text_value(proxy, q);
			ok(text == expected, "autocommit=%d, text '%s' returns '%s'. Got '%s'",
				autocommit, q, expected.c_str(), text.c_str());
			const std::string binary = prepared_value(proxy, q);
			ok(binary == expected, "autocommit=%d, prepared '%s' returns '%s'. Got '%s'",
				autocommit, q, expected.c_str(), binary.c_str());
		}
	}
	// The statements a connector sends for its autocommit setter and getter.
	exec(proxy, "SET @@session.autocommit = OFF");
	const std::string getter = text_value(proxy, "SELECT @@session.autocommit");
	ok(getter == "0", "'SET @@session.autocommit = OFF' then 'SELECT @@session.autocommit' returns 0. Got '%s'",
		getter.c_str());

	// 2. No transaction is reported, and the backend connection is kept exactly as
	// for a read of another session variable, each on a fresh connection.
	{
		const Observed control = observe_fresh("SELECT @@sql_mode", false);
		const Observed read = observe_fresh("SELECT @@autocommit", false);
		ok(read.value == "0" && !read.in_transaction, "autocommit=0, 'SELECT @@autocommit' does not report a "
			"transaction (value '%s')", read.value.c_str());
		ok(read.holds == control.holds, "autocommit=0, 'SELECT @@autocommit' keeps the backend connection as "
			"'SELECT @@sql_mode' does (%d, %d)", read.holds, control.holds);
	}
	exec(proxy, "SET autocommit=0");

	// 3. Other reads still run with the backend in autocommit mode.
	for (const std::string& q : not_reads) {
		const std::string backend = text_value(proxy, q);
		ok(backend == "ON", "autocommit=0, '%s' runs with the backend in autocommit mode. Got '%s'",
			q.c_str(), backend.c_str());
	}

	// A prepared read after the variable was read: the backend's autocommit is
	// switched back on, so the read opens no transaction.
	{
		exec(proxy, "CREATE DATABASE IF NOT EXISTS test");
		exec(proxy, "CREATE TABLE IF NOT EXISTS test.autocommit_variable_reads (id INT PRIMARY KEY) ENGINE=InnoDB");
		exec(proxy, "SET autocommit=0");
		text_value(proxy, "SELECT @@autocommit");
		MYSQL_STMT* stmt = mysql_stmt_init(proxy);
		const char q[] = "SELECT id FROM test.autocommit_variable_reads";
		const bool executed = stmt && !mysql_stmt_prepare(stmt, q, strlen(q)) && !mysql_stmt_execute(stmt) &&
			!mysql_stmt_store_result(stmt);
		ok(executed && !in_transaction(proxy), "autocommit=0, a prepared read after 'SELECT @@autocommit' "
			"does not report a transaction (status %u)", proxy->server_status);
		if (stmt) mysql_stmt_close(stmt);
		exec(proxy, "ROLLBACK");
		exec(proxy, "DROP TABLE IF EXISTS test.autocommit_variable_reads");
		exec(proxy, "SET autocommit=0");
	}

	// Control: a plain read with autocommit=0 still opens no transaction.
	const std::string one = text_value(proxy, "SELECT 1");
	ok(one == "1" && !in_transaction(proxy),
		"control: a plain SELECT with autocommit=0 does not report a transaction (value '%s', status %u)",
		one.c_str(), proxy->server_status);
	exec(proxy, "SET autocommit=1");
	mysql_close(proxy);

	// 4. autocommit_false_is_transaction=1: the read keeps running with the
	// backend in autocommit mode, so it opens no transaction.
	ok(set_global(admin, "autocommit_false_is_transaction", "true"), "mysql-autocommit_false_is_transaction=true");
	{
		const Observed control = observe_fresh("SELECT @@sql_mode", true);
		const Observed read = observe_fresh("SELECT @@autocommit", true);
		ok(read.value.find("ERROR") == std::string::npos && !read.in_transaction && read.holds == control.holds,
			"autocommit_false_is_transaction=true: 'SELECT @@autocommit' reports no transaction and keeps the "
			"backend connection as 'SELECT @@sql_mode' does (value '%s', %d, %d)", read.value.c_str(),
			read.holds, control.holds);
	}

	// Restore the runtime values, then the memory values; every step runs.
	bool restored = true;
	for (size_t i = 0; i < names.size(); i++) {
		restored = exec(admin, "SET mysql-" + names[i] + "='" + originals[i].first + "'") && restored;
	}
	restored = exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME") && restored;
	for (size_t i = 0; i < names.size(); i++) {
		if (originals[i].second != originals[i].first) {
			restored = exec(admin, "SET mysql-" + names[i] + "='" + originals[i].second + "'") && restored;
		}
	}
	ok(restored, "Restored the global variables");
	mysql_close(admin);
	return exit_status();
}
