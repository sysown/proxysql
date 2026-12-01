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
 *
 *   A text column is described in the connection's character_set_results, so
 *   clients with different settings receive different descriptors for the same
 *   statement. That is not a definition change: two clients, latin1 and
 *   utf8mb4, alternately execute one statement (a VARCHAR and a LONGTEXT
 *   column), and the ProxySQL log must not
 *   report a metadata refresh for it (a real change on another statement,
 *   logged, marks the end of the checked log range).
 *
 *   With character_set_results=NULL the server reports the length of a TEXT
 *   column in bytes of its own character set, and converted otherwise, even
 *   with the same collation: a NULL client alternating with a utf8mb4 client
 *   over a utf8mb4 TEXT column, or with a latin1 client over a utf32 TEXT
 *   column, does not refresh the statement either.
 *
 *   With character_set_results=NULL the server reports a column's own
 *   collation, here utf8mb4_0900_bin (309), which the client library does not
 *   list (MySQL 8.0 and later; skipped on servers without it). Such a
 *   descriptor is sized as utf8mb4: a client with character_set_results=NULL
 *   and a utf8mb4 client alternately executing one statement do not refresh
 *   it (no refresh logged), and a later length change is still followed.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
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

MYSQL* connect_proxy(const CommandLine& cl, const char* charset = nullptr) {
	MYSQL* mysql = mysql_init(NULL);
	if (charset && mysql_options(mysql, MYSQL_SET_CHARSET_NAME, charset)) {
		diag("Cannot request character set %s", charset);
		mysql_close(mysql);
		return nullptr;
	}
	if (!mysql_real_connect(mysql, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		diag("Connection failed: %s", mysql_error(mysql));
		mysql_close(mysql);
		return nullptr;
	}
	if (charset) {
		// The checks that depend on the character set must not run with another one.
		std::string results {};
		if (mysql_query(mysql, "SELECT @@character_set_results") == 0) {
			MYSQL_RES* res = mysql_store_result(mysql);
			MYSQL_ROW row = res ? mysql_fetch_row(res) : nullptr;
			if (row && row[0]) results = row[0];
			if (res) mysql_free_result(res);
		}
		if (results != charset) {
			diag("Requested character set %s, the session uses '%s'", charset, results.c_str());
			mysql_close(mysql);
			return nullptr;
		}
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
	plan(2 * (sizeof(cases) / sizeof(cases[0])) + 4 + 1 + 2 + 2);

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

	// Clients with different character sets share one cached statement.
	{
		const string table = "test.reg_stmt_coldef_charset";
		const string other = "test.reg_stmt_coldef_charset_ctl";
		// A VARCHAR, and a LONGTEXT whose reported length is capped at 4294967295.
		const string sql = "SELECT /* ;hostgroup=0,charset_" + tag + " */ c, t FROM " + table;
		const string control = "SELECT /* ;hostgroup=0,refreshed_" + tag + " */ c FROM " + other;
		const string log_dir = get_env("REGULAR_INFRA_DATADIR");
		std::fstream log_fence {}, log_scan {};
		const bool have_log = !log_dir.empty() &&
			open_file_and_seek_end(log_dir + "/proxysql.log", log_fence) == 0 &&
			open_file_and_seek_end(log_dir + "/proxysql.log", log_scan) == 0;
		if (!log_dir.empty() && !have_log) {
			diag("REGULAR_INFRA_DATADIR is set but %s/proxysql.log cannot be opened", log_dir.c_str());
		}

		MYSQL* latin1 = connect_proxy(cl, "latin1");
		MYSQL* utf8mb4 = connect_proxy(cl, "utf8mb4");
		MYSQL_STMT* l_stmt = nullptr;
		MYSQL_STMT* u_stmt = nullptr;
		MYSQL_STMT* ctl_stmt = nullptr;
		Column l_col {}, u_col {}, ctl_col {};
		bool done = latin1 && utf8mb4 &&
			run(first, "DROP TABLE IF EXISTS " + table) && run(first, "DROP TABLE IF EXISTS " + other) &&
			run(first, "CREATE TABLE " + table + " (id INT PRIMARY KEY, c VARCHAR(10), t LONGTEXT)") &&
			run(first, "CREATE TABLE " + other + " (id INT PRIMARY KEY, c VARCHAR(10))") &&
			run(first, "INSERT INTO " + table + " VALUES (1, 'a', 'b')") &&
			run(first, "INSERT INTO " + other + " VALUES (1, 'a')") &&
			prepare_metadata(latin1, sql, l_col, &l_stmt) && prepare_metadata(utf8mb4, sql, u_col, &u_stmt);
		for (int i = 0; done && i < 5; i++) {
			done = execute(l_stmt) && execute(u_stmt);
		}
		ok(done, "latin1 and utf8mb4 clients alternately execute one statement");
		// The backend describes the column differently to the two clients (each
		// prepares its own text, not cached): otherwise the check below would pass
		// whatever the comparison does.
		Column l_desc {}, u_desc {};
		const bool described = done &&
			prepare_metadata(latin1, "SELECT /* ;hostgroup=0,desc_latin1_" + tag + " */ c, t FROM " + table, l_desc) &&
			prepare_metadata(utf8mb4, "SELECT /* ;hostgroup=0,desc_utf8mb4_" + tag + " */ c, t FROM " + table, u_desc);
		ok(described && !same(l_desc, u_desc), "the backend describes the column differently to the latin1 and "
			"utf8mb4 clients ('%s', '%s')", describe(l_desc).c_str(), describe(u_desc).c_str());
		// A real definition change on another statement is refreshed and logged.
		const bool control_done = done &&
			prepare_metadata(first, control, ctl_col, &ctl_stmt) && execute(ctl_stmt) &&
			run(first, "ALTER TABLE " + other + " MODIFY c VARCHAR(20)") && execute(ctl_stmt);
		if (have_log) {
			const bool fenced = control_done && wait_for_log_match(log_fence, "Updating metadata.*refreshed_" + tag, 10000);
			ok(fenced, "a definition change on another statement is logged as a metadata refresh");
			const auto& [inspected, lines] = get_matching_lines(log_scan, "Updating metadata.*charset_" + tag);
			for (const auto& line : lines) diag("Logged: %s", std::get<LINE_MATCH_T::LINE>(line).c_str());
			ok(fenced && lines.empty(), "different character sets do not refresh the shared statement "
				"(%zu refreshes logged in %zu lines)", lines.size(), inspected);
		} else if (log_dir.empty()) {
			skip(2, "REGULAR_INFRA_DATADIR is not set: the ProxySQL log is not available");
		} else {
			ok(false, "a definition change on another statement is logged as a metadata refresh (log not readable)");
			ok(false, "different character sets do not refresh the shared statement (log not readable)");
		}
		if (l_stmt) mysql_stmt_close(l_stmt);
		if (u_stmt) mysql_stmt_close(u_stmt);
		if (ctl_stmt) mysql_stmt_close(ctl_stmt);
		if (latin1) mysql_close(latin1);
		if (utf8mb4) mysql_close(utf8mb4);
		run(first, "DROP TABLE IF EXISTS " + table);
		run(first, "DROP TABLE IF EXISTS " + other);
	}

	// A TEXT column: character_set_results=NULL reports its length in bytes of
	// its own character set, another client the converted length, also with the
	// same collation (utf8mb4: 65535 and 262140; utf32 with latin1: 65535 and
	// 16383). Not a definition change.
	const auto text_alternation = [&](const char* label, const string& column, const char* other_charset) {
		const string table = string("test.reg_stmt_coldef_text_") + label;
		const string fence_table = string("test.reg_stmt_coldef_text_fence_") + label;
		const string sql = "SELECT /* ;hostgroup=0,text_" + string(label) + "_" + tag + " */ x FROM " + table;
		const string fence_sql = "SELECT /* ;hostgroup=0,fence_" + string(label) + "_" + tag + " */ c FROM " + fence_table;
		const string log_dir = get_env("REGULAR_INFRA_DATADIR");
		std::fstream log_fence {}, log_scan {};
		const bool have_log = !log_dir.empty() &&
			open_file_and_seek_end(log_dir + "/proxysql.log", log_fence) == 0 &&
			open_file_and_seek_end(log_dir + "/proxysql.log", log_scan) == 0;
		MYSQL* null_results = connect_proxy(cl);
		MYSQL* other = connect_proxy(cl, other_charset);
		MYSQL_STMT* n_stmt = nullptr;
		MYSQL_STMT* o_stmt = nullptr;
		MYSQL_STMT* f_stmt = nullptr;
		Column n_col {}, o_col {}, f_col {};
		bool done = null_results && other && run(null_results, "SET character_set_results=NULL") &&
			run(first, "DROP TABLE IF EXISTS " + table) && run(first, "DROP TABLE IF EXISTS " + fence_table) &&
			run(first, "CREATE TABLE " + table + " (id INT PRIMARY KEY, x " + column + ")") &&
			run(first, "CREATE TABLE " + fence_table + " (id INT PRIMARY KEY, c VARCHAR(10))") &&
			run(first, "INSERT INTO " + table + " VALUES (1, 'a')") &&
			run(first, "INSERT INTO " + fence_table + " VALUES (1, 'a')") &&
			prepare_metadata(null_results, sql, n_col, &n_stmt) && prepare_metadata(other, sql, o_col, &o_stmt);
		for (int i = 0; done && i < 5; i++) {
			done = execute(n_stmt) && execute(o_stmt);
		}
		const bool fence_done = done && prepare_metadata(first, fence_sql, f_col, &f_stmt) && execute(f_stmt) &&
			run(first, "ALTER TABLE " + fence_table + " MODIFY c VARCHAR(20)") && execute(f_stmt);
		if (have_log) {
			const bool fenced = fence_done &&
				wait_for_log_match(log_fence, "Updating metadata.*fence_" + string(label) + "_" + tag, 10000);
			const auto& [inspected, lines] = get_matching_lines(log_scan,
				"Updating metadata.*text_" + string(label) + "_" + tag);
			for (const auto& line : lines) diag("Logged: %s", std::get<LINE_MATCH_T::LINE>(line).c_str());
			ok(fenced && lines.empty(), "character_set_results=NULL and %s clients alternately execute one statement "
				"over a %s column without refreshing it (fence logged: %d, %zu refreshes logged in %zu lines)",
				other_charset, column.c_str(), fenced, lines.size(), inspected);
		} else if (log_dir.empty()) {
			skip(1, "REGULAR_INFRA_DATADIR is not set: the ProxySQL log is not available");
		} else {
			ok(false, "character_set_results=NULL and %s clients over a %s column (log not readable)",
				other_charset, column.c_str());
		}
		if (n_stmt) mysql_stmt_close(n_stmt);
		if (o_stmt) mysql_stmt_close(o_stmt);
		if (f_stmt) mysql_stmt_close(f_stmt);
		if (null_results) mysql_close(null_results);
		if (other) mysql_close(other);
		run(first, "DROP TABLE IF EXISTS " + table);
		run(first, "DROP TABLE IF EXISTS " + fence_table);
	};
	text_alternation("utf8mb4", "TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci", "utf8mb4");
	text_alternation("utf32", "TEXT CHARACTER SET utf32", "latin1");

	// A capped length is a lower bound: MEDIUMTEXT changed to LONGTEXT is still a
	// definition change when the clients use different character sets (the
	// utf8mb4 descriptor of the LONGTEXT reports the capped length).
	{
		const string table = "test.reg_stmt_coldef_capped";
		const string sql = "SELECT /* ;hostgroup=0,capped_" + tag + " */ m FROM " + table;
		const string control = "SELECT /* ;hostgroup=0,capped_control_" + tag + " */ m FROM " + table;
		MYSQL* latin1 = connect_proxy(cl, "latin1");
		MYSQL* utf8mb4 = connect_proxy(cl, "utf8mb4");
		MYSQL* reader = connect_proxy(cl, "utf8mb4");
		MYSQL_STMT* l_stmt = nullptr;
		MYSQL_STMT* u_stmt = nullptr;
		Column l_col {}, u_col {}, cached {}, expected {};
		const bool done = latin1 && utf8mb4 && reader &&
			run(first, "DROP TABLE IF EXISTS " + table) &&
			run(first, "CREATE TABLE " + table + " (id INT PRIMARY KEY, m MEDIUMTEXT CHARACTER SET latin1)") &&
			run(first, "INSERT INTO " + table + " VALUES (1, 'a')") &&
			prepare_metadata(latin1, sql, l_col, &l_stmt) && execute(l_stmt) &&
			run(first, "ALTER TABLE " + table + " MODIFY m LONGTEXT CHARACTER SET latin1") &&
			prepare_metadata(utf8mb4, sql, u_col, &u_stmt) && execute(u_stmt) &&
			prepare_metadata(reader, sql, cached) && prepare_metadata(reader, control, expected);
		ok(done && same(cached, expected), "MEDIUMTEXT to LONGTEXT across character sets: a cached PREPARE "
			"reports the new descriptor. Expected '%s', got '%s'", describe(expected).c_str(), describe(cached).c_str());
		if (l_stmt) mysql_stmt_close(l_stmt);
		if (u_stmt) mysql_stmt_close(u_stmt);
		if (latin1) mysql_close(latin1);
		if (utf8mb4) mysql_close(utf8mb4);
		if (reader) mysql_close(reader);
		run(first, "DROP TABLE IF EXISTS " + table);
	}

	// The cached descriptor is in a collation ProxySQL does not know: a later
	// length change, reported in another character set, still refreshes it.
	{
		const string table = "test.reg_stmt_coldef_unknown";
		const string sql = "SELECT /* ;hostgroup=0,unknown_" + tag + " */ u FROM " + table;
		const string control = "SELECT /* ;hostgroup=0,unknown_control_" + tag + " */ u FROM " + table;
		string id {};
		if (mysql_query(first, "SELECT ID FROM information_schema.COLLATIONS WHERE COLLATION_NAME='utf8mb4_0900_bin'") == 0) {
			MYSQL_RES* res = mysql_store_result(first);
			MYSQL_ROW row = res ? mysql_fetch_row(res) : nullptr;
			if (row && row[0]) id = row[0];
			if (res) mysql_free_result(res);
		}
		if (id.empty()) {
			skip(2, "the server has no utf8mb4_0900_bin collation");
		} else {
			// A character_set_results=NULL client and a utf8mb4 client alternate.
			{
				const string alt_table = "test.reg_stmt_coldef_unknown_alt";
				const string alt_sql = "SELECT /* ;hostgroup=0,unknown_alt_" + tag + " */ u FROM " + alt_table;
				const string fence_table = "test.reg_stmt_coldef_unknown_fence";
				const string fence_sql = "SELECT /* ;hostgroup=0,unknown_fence_" + tag + " */ c FROM " + fence_table;
				const string log_dir = get_env("REGULAR_INFRA_DATADIR");
				std::fstream log_fence {}, log_scan {};
				const bool have_log = !log_dir.empty() &&
					open_file_and_seek_end(log_dir + "/proxysql.log", log_fence) == 0 &&
					open_file_and_seek_end(log_dir + "/proxysql.log", log_scan) == 0;
				MYSQL* null_results = connect_proxy(cl);
				MYSQL* utf8mb4 = connect_proxy(cl, "utf8mb4");
				MYSQL_STMT* n_stmt = nullptr;
				MYSQL_STMT* u_stmt = nullptr;
				MYSQL_STMT* f_stmt = nullptr;
				Column n_col {}, u_col {}, f_col {};
				bool done = null_results && utf8mb4 && run(null_results, "SET character_set_results=NULL") &&
					run(first, "DROP TABLE IF EXISTS " + alt_table) && run(first, "DROP TABLE IF EXISTS " + fence_table) &&
					run(first, "CREATE TABLE " + alt_table + " (id INT PRIMARY KEY, u VARCHAR(10) CHARACTER SET utf8mb4 "
						"COLLATE utf8mb4_0900_bin)") &&
					run(first, "CREATE TABLE " + fence_table + " (id INT PRIMARY KEY, c VARCHAR(10))") &&
					run(first, "INSERT INTO " + alt_table + " VALUES (1, 'a')") &&
					run(first, "INSERT INTO " + fence_table + " VALUES (1, 'a')") &&
					prepare_metadata(null_results, alt_sql, n_col, &n_stmt) && prepare_metadata(utf8mb4, alt_sql, u_col, &u_stmt);
				for (int i = 0; done && i < 5; i++) {
					done = execute(n_stmt) && execute(u_stmt);
				}
				// A real definition change on another statement is refreshed and logged.
				const bool fence_done = done && prepare_metadata(first, fence_sql, f_col, &f_stmt) && execute(f_stmt) &&
					run(first, "ALTER TABLE " + fence_table + " MODIFY c VARCHAR(20)") && execute(f_stmt);
				if (have_log) {
					const bool fenced = fence_done &&
						wait_for_log_match(log_fence, "Updating metadata.*unknown_fence_" + tag, 10000);
					const auto& [inspected, lines] = get_matching_lines(log_scan, "Updating metadata.*unknown_alt_" + tag);
					for (const auto& line : lines) diag("Logged: %s", std::get<LINE_MATCH_T::LINE>(line).c_str());
					ok(fenced && lines.empty(), "character_set_results=NULL (utf8mb4_0900_bin) and utf8mb4 clients "
						"alternately execute one statement without refreshing it (fence logged: %d, %zu refreshes logged "
						"in %zu lines)", fenced, lines.size(), inspected);
				} else if (log_dir.empty()) {
					skip(1, "REGULAR_INFRA_DATADIR is not set: the ProxySQL log is not available");
				} else {
					ok(false, "character_set_results=NULL and utf8mb4 clients do not refresh the statement (log not readable)");
				}
				if (n_stmt) mysql_stmt_close(n_stmt);
				if (u_stmt) mysql_stmt_close(u_stmt);
				if (f_stmt) mysql_stmt_close(f_stmt);
				if (null_results) mysql_close(null_results);
				if (utf8mb4) mysql_close(utf8mb4);
				run(first, "DROP TABLE IF EXISTS " + alt_table);
				run(first, "DROP TABLE IF EXISTS " + fence_table);
			}
			MYSQL* own = connect_proxy(cl);
			MYSQL* latin1 = connect_proxy(cl, "latin1");
			MYSQL* reader = connect_proxy(cl, "latin1");
			MYSQL_STMT* o_stmt = nullptr;
			MYSQL_STMT* l_stmt = nullptr;
			Column o_col {}, l_col {}, cached {}, expected {};
			const bool done = own && latin1 && reader &&
				run(own, "SET character_set_results=NULL") &&
				run(first, "DROP TABLE IF EXISTS " + table) &&
				run(first, "CREATE TABLE " + table + " (id INT PRIMARY KEY, u VARCHAR(10) CHARACTER SET utf8mb4 "
					"COLLATE utf8mb4_0900_bin)") &&
				run(first, "INSERT INTO " + table + " VALUES (1, 'a')") &&
				prepare_metadata(own, sql, o_col, &o_stmt) && execute(o_stmt) &&
				run(first, "ALTER TABLE " + table + " MODIFY u VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin") &&
				prepare_metadata(latin1, sql, l_col, &l_stmt) && execute(l_stmt) &&
				prepare_metadata(reader, sql, cached) && prepare_metadata(reader, control, expected);
			diag("character_set_results=NULL descriptor: %s", describe(o_col).c_str());
			ok(done && o_col.charsetnr == static_cast<unsigned int>(atoi(id.c_str())) && same(cached, expected),
				"VARCHAR(10) to VARCHAR(20) after a descriptor in utf8mb4_0900_bin (%s): a cached PREPARE reports the "
				"new descriptor. Expected '%s', got '%s'", id.c_str(), describe(expected).c_str(), describe(cached).c_str());
			if (o_stmt) mysql_stmt_close(o_stmt);
			if (l_stmt) mysql_stmt_close(l_stmt);
			if (own) mysql_close(own);
			if (latin1) mysql_close(latin1);
			if (reader) mysql_close(reader);
			run(first, "DROP TABLE IF EXISTS " + table);
		}
	}

	mysql_close(first);
	mysql_close(second);
	return exit_status();
}
