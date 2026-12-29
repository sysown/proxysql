#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "mysql.h"
#include "mysqld_error.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

namespace {

struct ExpectedField {
	const char* name;
	enum enum_field_types type;
};

bool execute(MYSQL* mysql, const char* query) {
	if (mysql_query(mysql, query)) {
		diag("Query failed: %s -- %s", query, mysql_error(mysql));
		return false;
	}
	MYSQL_RES* result = mysql_store_result(mysql);
	if (result) {
		mysql_free_result(result);
	}
	return true;
}

// DDL runs on the writer, while field listing can use a replica.
MYSQL_RES* list_fields_when_ready(MYSQL* conn, const char* table, const char* wildcard) {
	auto [rc, result] = wait_for_cond<MYSQL_RES*>([conn, table, wildcard]() -> rc_t<MYSQL_RES*> {
		MYSQL_RES* fields = mysql_list_fields(conn, table, wildcard);
		if (fields) return {1, fields};
		return {mysql_errno(conn) == ER_NO_SUCH_TABLE ? 0 : -1, nullptr};
	}, 10'000'000, 100'000);
	if (rc != 0) {
		diag("mysql_list_fields for %s failed: %s", table, mysql_error(conn));
	}
	return result;
}

long long translated_query_count(MYSQL* admin) {
	const char* query =
		"SELECT COALESCE(SUM(count_star), 0) FROM stats_mysql_query_digest "
		"WHERE digest_text LIKE '%com_field_list_coverage%' "
		"AND digest_text LIKE 'SELECT%'";
	if (mysql_query(admin, query)) {
		diag("Failed to read translated COM_FIELD_LIST digest: %s", mysql_error(admin));
		return -1;
	}

	MYSQL_RES* result = mysql_store_result(admin);
	if (!result) {
		diag("No result while reading translated COM_FIELD_LIST digest: %s", mysql_error(admin));
		return -1;
	}

	MYSQL_ROW row = mysql_fetch_row(result);
	const long long count = row && row[0] ? strtoll(row[0], nullptr, 10) : -1;
	mysql_free_result(result);
	return count;
}

} // namespace

int main(int, char**) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return exit_status();
	}

	plan(16);

	MYSQL* admin = mysql_init(nullptr);
	MYSQL* proxy = mysql_init(nullptr);
	if (!admin || !proxy) {
		diag("mysql_init failed");
		if (admin) mysql_close(admin);
		if (proxy) mysql_close(proxy);
		return exit_status();
	}

	if (!mysql_real_connect(admin, cl.host, cl.admin_username, cl.admin_password, nullptr, cl.admin_port, nullptr, 0)) {
		diag("Admin connection failed: %s", mysql_error(admin));
		mysql_close(proxy);
		mysql_close(admin);
		return exit_status();
	}
	if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, nullptr, cl.port, nullptr, 0)) {
		diag("ProxySQL connection failed: %s", mysql_error(proxy));
		mysql_close(proxy);
		mysql_close(admin);
		return exit_status();
	}

	const bool schema_ready =
		execute(proxy, "CREATE DATABASE IF NOT EXISTS test") &&
		execute(proxy, "DROP TABLE IF EXISTS test.com_field_list_coverage") &&
		execute(proxy,
			"CREATE TABLE test.com_field_list_coverage ("
			"id INT NOT NULL, "
			"label VARCHAR(32) NOT NULL, "
			"amount DECIMAL(10,2) NOT NULL, "
			"created_at TIMESTAMP NULL"
			")");
	ok(schema_ready, "Created table used by COM_FIELD_LIST");
	if (!schema_ready) {
		mysql_close(proxy);
		mysql_close(admin);
		return exit_status();
	}

	const bool selected_schema = mysql_select_db(proxy, "test") == 0;
	ok(selected_schema, "Selected test schema before mysql_list_fields");
	if (!selected_schema) {
		diag("mysql_select_db failed: %s", mysql_error(proxy));
		mysql_close(proxy);
		mysql_close(admin);
		return exit_status();
	}

	if (!execute(admin, "TRUNCATE stats_mysql_query_digest")) {
		mysql_close(proxy);
		mysql_close(admin);
		return exit_status();
	}

	MYSQL_RES* fields = list_fields_when_ready(proxy, "com_field_list_coverage", nullptr);
	ok(fields != nullptr, "mysql_list_fields without wildcard succeeds through ProxySQL");
	if (!fields) {
		diag("mysql_list_fields failed: %s", mysql_error(proxy));
		mysql_close(proxy);
		mysql_close(admin);
		return exit_status();
	}

	const ExpectedField expected_fields[] = {
		{ "id", MYSQL_TYPE_LONG },
		// COM_FIELD_LIST is translated to SELECT * ... WHERE 1=0. MySQL returns
		// VARCHAR metadata for a SELECT as MYSQL_TYPE_VAR_STRING.
		{ "label", MYSQL_TYPE_VAR_STRING },
		{ "amount", MYSQL_TYPE_NEWDECIMAL },
		{ "created_at", MYSQL_TYPE_TIMESTAMP },
	};
	const unsigned int expected_field_count = sizeof(expected_fields) / sizeof(expected_fields[0]);
	const unsigned int field_count = mysql_num_fields(fields);
	ok(field_count == expected_field_count, "COM_FIELD_LIST returns all four table fields");
	MYSQL_FIELD* actual_fields = mysql_fetch_fields(fields);
	for (unsigned int i = 0; i < expected_field_count; ++i) {
		const bool matches = i < field_count &&
			strcmp(actual_fields[i].name, expected_fields[i].name) == 0 &&
			actual_fields[i].type == expected_fields[i].type;
		ok(matches, "COM_FIELD_LIST returns %s with its expected MySQL type", expected_fields[i].name);
	}
	mysql_free_result(fields);

	fields = list_fields_when_ready(proxy, "com_field_list_coverage", "lab%");
	const bool wildcard_matches = fields && mysql_num_fields(fields) == 1 &&
		strcmp(mysql_fetch_fields(fields)[0].name, "label") == 0;
	ok(wildcard_matches, "mysql_list_fields wildcard returns only the matching field");
	if (fields) {
		mysql_free_result(fields);
	}

	ok(
		translated_query_count(admin) >= 2,
		"Both COM_FIELD_LIST calls reached the backend as translated SELECT queries"
	);

	// A table whose name has a backtick: the translated SELECT must quote it.
	const bool tick_table_ready =
		execute(proxy, "DROP TABLE IF EXISTS test.`cfl``tick`") &&
		execute(proxy, "CREATE TABLE test.`cfl``tick` (tick_id INT NOT NULL)");
	ok(tick_table_ready, "Created a table whose name has a backtick");
	fields = tick_table_ready ? list_fields_when_ready(proxy, "cfl`tick", nullptr) : nullptr;
	const bool tick_fields = fields && mysql_num_fields(fields) == 1 &&
		strcmp(mysql_fetch_fields(fields)[0].name, "tick_id") == 0;
	ok(tick_fields, "mysql_list_fields returns the field of a table whose name has a backtick%s%s",
		fields ? "" : ", error: ", fields ? "" : mysql_error(proxy));
	if (fields) {
		mysql_free_result(fields);
	}
	ok(execute(proxy, "DROP TABLE IF EXISTS test.`cfl``tick`"), "Removed the backtick-table fixture");

	// The multibyte case exercises identifier quoting, not replication of DDL in a non-UTF8 encoding.
	// Use the writer for its fixture and field listing; the other cases above still exercise reader routing.
	std::string user;
	for (const char c : std::string(cl.username)) {
		user += c;
		if (c == '\'') user += '\'';
	}
	const auto rule = mysql_query_ext_val<int64_t>(admin,
		"SELECT COALESCE(MIN(rule_id),0)-1 FROM (SELECT rule_id FROM mysql_query_rules UNION ALL "
		"SELECT rule_id FROM runtime_mysql_query_rules)", INT64_MIN);
	const auto writer = mysql_query_ext_val<int64_t>(admin,
		"SELECT default_hostgroup FROM runtime_mysql_users WHERE username='" + user + "' AND frontend=1 AND active=1", -1);
	const bool rule_added = !rule.err && !writer.err && writer.val >= 0 && execute(admin,
		("INSERT INTO mysql_query_rules(rule_id,active,username,destination_hostgroup,apply) VALUES (" +
		std::to_string(rule.val) + ",1,'" + user + "'," + std::to_string(writer.val) + ",1)").c_str());
	const bool routed = rule_added && execute(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");

	// Create and drop the identifier in UTF-8. Send its Big5 encoding in COM_FIELD_LIST, where a
	// valid multibyte character includes a byte equal to the identifier quote.
	const char* mb_table = "cfl_\xA4\x60";
	const char* quoted = "test.`cfl_\xE4\xBA\xA1`";
	const bool mb_ready = routed && mysql_set_character_set(proxy, "utf8mb4", 0) == 0 &&
		execute(proxy, (std::string("DROP TABLE IF EXISTS ") + quoted).c_str()) &&
		execute(proxy, (std::string("CREATE TABLE ") + quoted + " (mb_id INT NOT NULL)").c_str());
	ok(mb_ready, "Created a table with a multibyte identifier on the writer");
	const bool charset_ready = mb_ready && mysql_set_character_set(proxy, "big5", 0) == 0;
	fields = charset_ready ? list_fields_when_ready(proxy, mb_table, nullptr) : nullptr;
	ok(fields && mysql_num_fields(fields) == 1 && strcmp(mysql_fetch_fields(fields)[0].name, "mb_id") == 0,
		"COM_FIELD_LIST preserves a multibyte identifier");
	if (fields) mysql_free_result(fields);
	const bool fixture_removed = routed && mysql_set_character_set(proxy, "utf8mb4", 0) == 0 &&
		execute(proxy, (std::string("DROP TABLE IF EXISTS ") + quoted).c_str());
	const bool rule_removed = rule_added && execute(admin,
		("DELETE FROM mysql_query_rules WHERE rule_id=" + std::to_string(rule.val)).c_str()) &&
		execute(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
	ok(fixture_removed && rule_removed, "Removed the multibyte-table fixture and routing rule");

	mysql_close(proxy);
	mysql_close(admin);
	return exit_status();
}
