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
 *      binary protocol, after 'SET autocommit=0' and 'SET autocommit=1',
 *      with comments around the '.' of '@@session.autocommit', and with
 *      NO_BACKSLASH_ESCAPES (a backslash then does not escape a quote);
 *   2. such a read does not report an open transaction, and keeps (or not) the
 *      backend connection exactly as a read of another session variable does
 *      (any SELECT of a session variable not listed in
 *      mysql-keep_multiplexing_variables keeps the backend connection);
 *   3. reads that do not read the session variable ('@@global.autocommit', the
 *      text '@@autocommit' in a string literal or a comment, a column named
 *      'autocommit_x' next to another '@@' variable) still run with the backend in
 *      autocommit mode, as before (the backend's session value is read
 *      through performance_schema to tell the two apart);
 *   A prepared read that follows such a read runs with the backend's autocommit
 *   switched back on, so it opens no transaction either.
 *   4. with 'mysql-autocommit_false_is_transaction=1' the read does not report
 *      an open transaction and keeps the backend connection as a read of another
 *      session variable does.
 *
 *   Every mysql- global variable is saved, runtime and memory, and restored at
 *   the end: changing one with LOAD MYSQL VARIABLES TO RUNTIME also loads any
 *   memory value not loaded yet.
 */

#include <chrono>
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

static const int REPLICATION_TIMEOUT_MS = 60000;

/**
 * @brief Waits until reads through @p conn find the row of @p table.
 * @details The reads go wherever the query rules send a SELECT, the readers here, and each one may
 *   pick another reader: the row must be found by 20 reads in a row, which leaves a reader without
 *   it a negligible chance of being missed. Elapsed time alone says nothing about replication.
 */
static bool wait_row_on_readers(MYSQL* conn, const std::string& table) {
	const std::string q = "SELECT COUNT(*) FROM " + table;
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(REPLICATION_TIMEOUT_MS);
	int in_a_row = 0;
	while (in_a_row < 20) {
		if (std::chrono::steady_clock::now() >= deadline) return false;
		if (text_value(conn, q) == "1") {
			in_a_row++;
		} else {
			in_a_row = 0;
			usleep(100 * 1000);
		}
	}
	return true;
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

// 1 when the session holds a backend connection, 0 when it does not, -1 when
// the session cannot be inspected.
static int holds_backend(MYSQL* conn) {
	const json j = fetch_internal_session(conn, false);
	if (!j.is_object() || !j.contains("thread_session_id")) {
		diag("PROXYSQL INTERNAL SESSION failed or returned no session: %s", mysql_error(conn));
		return -1;
	}
	if (!j.contains("backends")) return 0; // the session never had a backend
	if (!j["backends"].is_array()) {
		diag("PROXYSQL INTERNAL SESSION: 'backends' is not an array");
		return -1;
	}
	for (const auto& backend : j["backends"]) {
		if (backend.is_object() && backend.contains("conn")) return 1;
	}
	return 0;
}

static bool in_transaction(MYSQL* conn) {
	return conn->server_status & SERVER_STATUS_IN_TRANS;
}

struct Observed {
	std::string value;
	bool in_transaction;
	int holds; // see holds_backend()
};

static bool wait_false_is_transaction(MYSQL* conn, bool value);
static bool wait_enforce(MYSQL* conn, bool enforce);

/**
 * @brief Runs 'q' on a fresh connection with autocommit=0, once the worker
 *   serving it applies the expected variables. Reports the value, whether a
 *   transaction is reported, and whether the session keeps the backend.
 */
static Observed observe_fresh(const char* q, bool false_is_transaction) {
	Observed o {"ERROR: connect", false, -1};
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

/**
 * @brief Saves every mysql- global variable, runtime and memory values, in
 *   temporary tables of the admin connection.
 */
static bool save_variables(MYSQL* admin) {
	// Materialize the runtime snapshot before copying it.
	text_value(admin, "SELECT COUNT(*) FROM runtime_global_variables");
	return exec(admin, "CREATE TEMPORARY TABLE autocommit_reads_runtime_vars AS SELECT * FROM "
			"runtime_global_variables WHERE variable_name LIKE 'mysql-%'") &&
		exec(admin, "CREATE TEMPORARY TABLE autocommit_reads_memory_vars AS SELECT * FROM "
			"global_variables WHERE variable_name LIKE 'mysql-%'");
}

/**
 * @brief Restores the runtime values, then the memory values, saved by
 *   save_variables(). Every step runs even if an earlier one failed; the
 *   snapshots are dropped only when everything was restored.
 */
static bool restore_variables(MYSQL* admin) {
	bool runtime = exec(admin, "INSERT OR REPLACE INTO global_variables SELECT * FROM autocommit_reads_runtime_vars");
	bool loaded = false;
	for (int attempt = 0; !loaded && attempt < 3; attempt++) {
		loaded = exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		if (!loaded) usleep(500 * 1000);
	}
	runtime = loaded && runtime;
	const bool memory = exec(admin, "INSERT OR REPLACE INTO global_variables SELECT * FROM autocommit_reads_memory_vars");
	if (!runtime || !memory) {
		diag("Variables not fully restored (runtime: %d, memory: %d)", runtime, memory);
		return false;
	}
	bool dropped = exec(admin, "DROP TABLE autocommit_reads_runtime_vars");
	dropped = exec(admin, "DROP TABLE autocommit_reads_memory_vars") && dropped;
	return dropped;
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
		const bool executed = exec(conn, "SET autocommit=0") && exec(conn, "DO 1");
		const bool reported = executed && in_transaction(conn);
		const bool reset = exec(conn, "SET autocommit=1");
		if (executed && reset && reported == value) return true;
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
		"SELECT @@session/* c */.autocommit",
		"SELECT @@local./* c */autocommit",
		"SELECT 1 /*M! ' */, @@autocommit", // a plain comment on MySQL: its quote does not hide the read
		"SELECT 1*/*'*/@@autocommit", // '*/' that closes no executable comment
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
		"SELECT --\x01 @@autocommit\n " + backend_value, // '--' and a control character start a comment
	};
	plan(1 + 2 * 2 * reads.size() + 1 + 2 + 2 + not_reads.size() + 1 + 1 + 2 + 1);

	MYSQL* admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		diag("Admin connect failed: %s", mysql_error(admin));
		return exit_status();
	}
	if (!save_variables(admin)) BAIL_OUT("Cannot save the global variables");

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

	// With NO_BACKSLASH_ESCAPES a backslash does not escape the quote that follows
	// it: the literal '\' ends there, and the query reads the variable.
	{
		const char q[] = "SELECT '\\', @@autocommit";
		std::string text = "ERROR: connect";
		std::string binary = text;
		MYSQL* conn = connect_proxy();
		if (conn) {
			if (wait_false_is_transaction(conn, false) && exec(conn, "SET sql_mode='NO_BACKSLASH_ESCAPES'") &&
				wait_enforce(conn, false)) {
				text = text_value(conn, q);
				binary = prepared_value(conn, q);
			} else {
				text = binary = "ERROR: setup";
			}
			mysql_close(conn);
		}
		ok(text == "0", "NO_BACKSLASH_ESCAPES, autocommit=0, text '%s' returns '0'. Got '%s'", q, text.c_str());
		ok(binary == "0", "NO_BACKSLASH_ESCAPES, autocommit=0, prepared '%s' returns '0'. Got '%s'", q, binary.c_str());
	}

	// 2. No transaction is reported, and the backend connection is kept exactly as
	// for a read of another session variable, each on a fresh connection.
	{
		const Observed control = observe_fresh("SELECT @@sql_mode", false);
		const Observed read = observe_fresh("SELECT @@autocommit", false);
		ok(read.value == "0" && !read.in_transaction, "autocommit=0, 'SELECT @@autocommit' does not report a "
			"transaction (value '%s')", read.value.c_str());
		ok(control.value.rfind("ERROR: ", 0) != 0 && read.holds >= 0 && read.holds == control.holds,
			"autocommit=0, 'SELECT @@autocommit' keeps the backend "
			"connection as 'SELECT @@sql_mode' does (%d, %d)", read.holds, control.holds);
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
		const std::string table = "test.autocommit_variable_reads_" + std::to_string(getpid());
		exec(proxy, "CREATE DATABASE IF NOT EXISTS test");
		exec(proxy, "SET autocommit=1");
		const bool created = exec(proxy, "CREATE TABLE " + table + " (id INT PRIMARY KEY) ENGINE=InnoDB");
		const bool filled = created && exec(proxy, "INSERT INTO " + table + " VALUES (1)");
		// The prepared read below is a SELECT, which the infra's query rules route to the readers:
		// wait until the row has replicated there, or the read finds no row.
		const bool replicated = filled && wait_row_on_readers(proxy, table);
		if (filled && !replicated) diag("The row did not replicate to the readers within %d ms", REPLICATION_TIMEOUT_MS);
		exec(proxy, "SET autocommit=0");
		// The read aligns the backend's autocommit to the client's 0 first.
		const std::string probe = text_value(proxy, "SELECT @@autocommit");
		// The prepared read reports the backend's own autocommit when it runs.
		const std::string backend = replicated ? prepared_value(proxy, ("SELECT id, " + backend_value + " FROM " + table).c_str())
			: std::string("ERROR: setup");
		const bool no_transaction = !in_transaction(proxy);
		exec(proxy, "ROLLBACK");
		const bool dropped = created && exec(proxy, "DROP TABLE " + table);
		ok(probe == "0" && backend == "ON" && no_transaction && dropped, "autocommit=0, a prepared read after "
			"'SELECT @@autocommit' (which returned '%s') runs with the backend in autocommit mode ('%s') and reports "
			"no transaction (%d); its table is dropped (%d)", probe.c_str(), backend.c_str(), no_transaction, dropped);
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
		ok(read.value.rfind("ERROR: ", 0) != 0 && control.value.rfind("ERROR: ", 0) != 0 &&
			!read.in_transaction && read.holds >= 0 &&
			read.holds == control.holds,
			"autocommit_false_is_transaction=true: 'SELECT @@autocommit' reports no transaction and keeps the "
			"backend connection as 'SELECT @@sql_mode' does (value '%s', %d, %d)", read.value.c_str(),
			read.holds, control.holds);
	}

	ok(restore_variables(admin), "Restored the global variables");
	mysql_close(admin);
	return exit_status();
}
