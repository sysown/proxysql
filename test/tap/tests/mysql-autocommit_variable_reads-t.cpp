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
 *   way (e.g. a getter that runs 'SELECT @@session.autocommit').
 *
 *   The test checks, for the text and the binary protocol, that each form of
 *   the variable returns the client's value after 'SET autocommit=0' and after
 *   'SET autocommit=1'. As a control, a plain SELECT with autocommit=0 still
 *   does not open a transaction.
 */

#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

static bool admin_exec(MYSQL* admin, const std::string& q) {
	if (mysql_query(admin, q.c_str())) {
		diag("Admin query failed: '%s' : %s", q.c_str(), mysql_error(admin));
		return false;
	}
	MYSQL_RES* r = mysql_store_result(admin);
	if (r) mysql_free_result(r);
	return true;
}

static std::string text_value(MYSQL* conn, const char* q) {
	if (mysql_query(conn, q)) {
		return std::string("ERROR: ") + mysql_error(conn);
	}
	std::string v {};
	MYSQL_RES* r = mysql_store_result(conn);
	if (r) {
		MYSQL_ROW row = mysql_fetch_row(r);
		if (row && row[0]) v = row[0];
		mysql_free_result(r);
	}
	return v;
}

static std::string prepared_value(MYSQL* conn, const char* q) {
	MYSQL_STMT* stmt = mysql_stmt_init(conn);
	if (!stmt) return "ERROR: mysql_stmt_init";
	std::string v {};
	char buffer[64] = {0};
	unsigned long length = 0;
	MYSQL_BIND bind;
	memset(&bind, 0, sizeof(bind));
	bind.buffer_type = MYSQL_TYPE_STRING;
	bind.buffer = buffer;
	bind.buffer_length = sizeof(buffer) - 1;
	bind.length = &length;
	if (mysql_stmt_prepare(stmt, q, strlen(q)) || mysql_stmt_execute(stmt) ||
		mysql_stmt_bind_result(stmt, &bind) || mysql_stmt_store_result(stmt) || mysql_stmt_fetch(stmt)) {
		v = std::string("ERROR: ") + mysql_stmt_error(stmt);
	} else {
		v.assign(buffer, length);
	}
	mysql_stmt_close(stmt);
	return v;
}

int main(int, char**) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	const char* reads[] = {
		"SELECT @@autocommit",
		"SELECT @@session.autocommit",
		"SELECT @@local.autocommit",
		"select @@SESSION.AutoCommit + 0",
	};
	const size_t n_reads = sizeof(reads) / sizeof(reads[0]);
	plan(1 + 2 * 2 * n_reads + 2 + 1);

	MYSQL* admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		diag("Admin connect failed: %s", mysql_error(admin));
		return exit_status();
	}
	const std::string orig = text_value(admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='mysql-enforce_autocommit_on_reads'");
	ok(admin_exec(admin, "SET mysql-enforce_autocommit_on_reads='false'") &&
		admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME"),
		"mysql-enforce_autocommit_on_reads=false (was '%s')", orig.c_str());
	// Let the worker threads refresh their variables.
	usleep(500 * 1000);

	MYSQL* proxy = mysql_init(NULL);
	if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		diag("Client connect failed: %s", mysql_error(proxy));
		return exit_status();
	}

	for (const int autocommit : {0, 1}) {
		const std::string set = "SET autocommit=" + std::to_string(autocommit);
		if (mysql_query(proxy, set.c_str())) {
			diag("'%s' failed: %s", set.c_str(), mysql_error(proxy));
		}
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

	// Control: with autocommit=0 a plain read still runs without a transaction.
	MYSQL* control = mysql_init(NULL);
	if (!mysql_real_connect(control, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		diag("Client connect failed: %s", mysql_error(control));
		return exit_status();
	}
	ok(mysql_query(control, "SET autocommit=0") == 0, "control: SET autocommit=0");
	const std::string one = text_value(control, "SELECT 1");
	ok(one == "1" && (control->server_status & SERVER_STATUS_IN_TRANS) == 0,
		"control: a plain SELECT with autocommit=0 does not open a transaction (value '%s', status %u)",
		one.c_str(), control->server_status);
	mysql_close(control);
	mysql_close(proxy);

	ok(admin_exec(admin, "SET mysql-enforce_autocommit_on_reads='" + (orig.empty() ? std::string("false") : orig) + "'") &&
		admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME"), "Restored mysql-enforce_autocommit_on_reads");
	mysql_close(admin);
	return exit_status();
}
