/**
 * @file reg_test_stmt_metadata_column_definition-t.cpp
 * @brief The cached metadata of a prepared statement follows a change of a
 *   column's definition that keeps the column's name.
 *
 * @details ProxySQL answers a COM_STMT_PREPARE from its global statement cache
 *   when another client already prepared the same text. The cached result
 *   metadata is refreshed when a backend returns different metadata for the
 *   statement (on EXECUTE, see issue #1574, or on a new backend PREPARE). That
 *   comparison only looked at the column names, so an ALTER TABLE ... MODIFY
 *   that changes a column's type, length, decimals, character set or flags
 *   left the old descriptor in the cache, and every later PREPARE of the same
 *   text reported it.
 *
 *   For each kind of change the test:
 *     1. prepares and executes a statement on a first connection;
 *     2. changes the column's definition, keeping its name;
 *     3. executes the statement again, so the backend returns the new metadata;
 *     4. prepares the same text on a second connection, which ProxySQL answers
 *        from its cache, and compares the column descriptor with the one of a
 *        control statement that is not cached.
 */

#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>

#include "mysql.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;

namespace {

struct Column {
	enum enum_field_types type;
	unsigned long length;
	unsigned int decimals;
	unsigned int charsetnr;
	unsigned int flags;
};

struct Case {
	const char* label;
	const char* before;
	const char* value;
	const char* after;
};

MYSQL* connect_proxy(const CommandLine& cl) {
	MYSQL* mysql = mysql_init(NULL);
	if (!mysql_real_connect(mysql, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		diag("Connection failed: %s", mysql_error(mysql));
		mysql_close(mysql);
		return nullptr;
	}
	return mysql;
}

bool run(MYSQL* mysql, const string& sql) {
	if (mysql_query(mysql, sql.c_str())) {
		diag("Query failed: '%s': %s", sql.c_str(), mysql_error(mysql));
		return false;
	}
	MYSQL_RES* res = mysql_store_result(mysql);
	if (res) mysql_free_result(res);
	return true;
}

// Prepares 'sql' and reads the descriptor of its first result column.
bool prepare_metadata(MYSQL* mysql, const string& sql, Column& column, MYSQL_STMT** keep = nullptr) {
	MYSQL_STMT* stmt = mysql_stmt_init(mysql);
	if (!stmt || mysql_stmt_prepare(stmt, sql.c_str(), sql.size())) {
		diag("Prepare failed: '%s': %s", sql.c_str(), stmt ? mysql_stmt_error(stmt) : mysql_error(mysql));
		if (stmt) mysql_stmt_close(stmt);
		return false;
	}
	MYSQL_RES* meta = mysql_stmt_result_metadata(stmt);
	if (!meta) {
		diag("No result metadata for '%s'", sql.c_str());
		mysql_stmt_close(stmt);
		return false;
	}
	const MYSQL_FIELD* field = mysql_fetch_field_direct(meta, 0);
	column = {field->type, field->length, field->decimals, field->charsetnr, field->flags};
	mysql_free_result(meta);
	if (keep) {
		*keep = stmt;
	} else {
		mysql_stmt_close(stmt);
	}
	return true;
}

bool execute(MYSQL_STMT* stmt) {
	if (mysql_stmt_execute(stmt) || mysql_stmt_store_result(stmt)) {
		diag("Execute failed: %s", mysql_stmt_error(stmt));
		return false;
	}
	mysql_stmt_free_result(stmt);
	return true;
}

string describe(const Column& c) {
	char buf[160];
	snprintf(buf, sizeof(buf), "type=%d length=%lu decimals=%u charsetnr=%u flags=%u",
		c.type, c.length, c.decimals, c.charsetnr, c.flags);
	return buf;
}

bool same(const Column& a, const Column& b) {
	return a.type == b.type && a.length == b.length && a.decimals == b.decimals &&
		a.charsetnr == b.charsetnr && a.flags == b.flags;
}

} // namespace

int main(int, char**) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	const Case cases[] = {
		{"type", "INT", "1", "BIGINT"},
		{"length", "VARCHAR(10)", "'a'", "VARCHAR(200)"},
		{"decimals", "DECIMAL(10,2)", "1.5", "DECIMAL(10,4)"},
		// The server reports text columns in character_set_results: a binary
		// to text change is what alters the reported character set.
		{"character set", "VARBINARY(10)", "'a'", "VARCHAR(10)"},
		{"flags", "INT NULL", "1", "INT NOT NULL"},
	};
	plan(2 * (sizeof(cases) / sizeof(cases[0])));

	MYSQL* first = connect_proxy(cl);
	MYSQL* second = connect_proxy(cl);
	if (!first || !second) return exit_status();

	if (!run(first, "CREATE DATABASE IF NOT EXISTS test")) return exit_status();

	const string tag = std::to_string(getpid()) + "_" + std::to_string(time(NULL));
	int index = 0;
	for (const Case& c : cases) {
		const string table = "test.reg_stmt_coldef_" + std::to_string(index++);
		// Force the hostgroup to avoid reading a replica that has not applied the DDL.
		const string sql = "SELECT /* ;hostgroup=0," + tag + " */ c FROM " + table;
		const string control = "SELECT /* ;hostgroup=0,control_" + tag + " */ c FROM " + table;

		MYSQL_STMT* stmt = nullptr;
		Column before {}, cached {}, expected {};
		bool done = run(first, "DROP TABLE IF EXISTS " + table) &&
			run(first, "CREATE TABLE " + table + " (id INT PRIMARY KEY, c " + c.before + ")") &&
			run(first, "INSERT INTO " + table + " VALUES (1, " + c.value + ")") &&
			prepare_metadata(first, sql, before, &stmt) && execute(stmt) &&
			run(first, "ALTER TABLE " + table + " MODIFY c " + c.after) &&
			execute(stmt) &&
			prepare_metadata(second, sql, cached) &&
			prepare_metadata(second, control, expected);
		if (stmt) mysql_stmt_close(stmt);

		ok(done && !same(before, expected), "%s: the column definition change alters the descriptor (%s -> %s)",
			c.label, describe(before).c_str(), describe(expected).c_str());
		ok(done && same(cached, expected), "%s: a cached PREPARE reports the new descriptor. Expected '%s', got '%s'",
			c.label, describe(expected).c_str(), describe(cached).c_str());
		run(first, "DROP TABLE IF EXISTS " + table);
	}

	mysql_close(first);
	mysql_close(second);
	return exit_status();
}
