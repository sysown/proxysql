/**
 * @file mysql-query_rules_nul_byte-t.cpp
 * @brief Query rules see, and rewrite, the whole SQL text of a query that
 *   contains a NUL byte.
 *
 * A COM_QUERY payload carries its own length, and MySQL accepts a NUL byte
 * inside a string literal. 'match_pattern' was evaluated on the query as a C
 * string, so it stopped at the first NUL byte: a rule could not match text
 * after it. A 'replace_pattern' rewrite started from the same C string, so the
 * rewritten query lost everything after the NUL byte before it was sent to the
 * backend.
 *
 * For the PCRE (1) and RE2 (2) regex engines this test checks that:
 * 1. a rule matches text that follows a NUL byte;
 * 2. a rewrite keeps the bytes that follow a NUL byte;
 * 3. a rule matches text after a NUL byte in a query rewritten by an earlier rule.
 *
 * Each case replaces the runtime rule set; the rules and
 * 'mysql-query_processor_regex' are restored at the end.
 */

#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

CommandLine cl;

static const char rule_error[] = "query_rules_nul_byte blocked";

static bool admin_exec(MYSQL* admin, const std::string& q) {
	if (mysql_query(admin, q.c_str())) {
		diag("Admin query failed: '%s' : %s", q.c_str(), mysql_error(admin));
		return false;
	}
	MYSQL_RES* r = mysql_store_result(admin);
	if (r) mysql_free_result(r);
	return true;
}

static std::string single_value(MYSQL* conn, const std::string& q) {
	std::string v {};
	if (mysql_query(conn, q.c_str())) {
		diag("Query failed: '%s' : %s", q.c_str(), mysql_error(conn));
		return v;
	}
	MYSQL_RES* r = mysql_store_result(conn);
	if (r) {
		MYSQL_ROW row = mysql_fetch_row(r);
		if (row && row[0]) v = row[0];
		mysql_free_result(r);
	}
	return v;
}

static bool set_regex_engine(MYSQL* admin, const std::string& engine) {
	const bool ret = admin_exec(admin, "SET mysql-query_processor_regex=" + engine)
		&& admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
	// Let the worker threads pick up the new thread-local value before the
	// rules are recompiled.
	usleep(500 * 1000);
	return ret;
}

static bool load_rules(MYSQL* admin, const std::vector<std::string>& rules) {
	if (!admin_exec(admin, "DELETE FROM mysql_query_rules")) return false;
	for (const auto& rule : rules) {
		if (!admin_exec(admin, rule)) return false;
	}
	return admin_exec(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
}

/**
 * @brief Runs a query given with its byte length. Returns the first column of
 *   the first row, or "ERROR: <message>".
 */
static std::string run(MYSQL* proxy, const std::string& sql) {
	if (mysql_real_query(proxy, sql.data(), sql.size())) {
		return std::string("ERROR: ") + mysql_error(proxy);
	}
	std::string v {};
	MYSQL_RES* r = mysql_store_result(proxy);
	if (r) {
		MYSQL_ROW row = mysql_fetch_row(r);
		if (row && row[0]) v = row[0];
		mysql_free_result(r);
	}
	return v;
}

// std::string literals so that the embedded NUL byte is kept.
static std::string with_nul(const char* before, const char* after) {
	std::string s(before);
	s.push_back('\0');
	s.append(after);
	return s;
}

static void check_engine(MYSQL* admin, MYSQL* proxy, const char* engine) {
	const std::string error_value = std::string("ERROR: ") + rule_error;

	// 1. A rule that matches text following the NUL byte.
	load_rules(admin, {
		std::string("INSERT INTO mysql_query_rules (rule_id,active,match_pattern,error_msg,apply) "
			"VALUES (1,1,'nul_marker_after','") + rule_error + "',1)"
	});
	std::string got = run(proxy, with_nul("SELECT 'a", "b' AS nul_marker_after"));
	ok(got == error_value, "engine %s: match_pattern matches text after a NUL byte. Got '%s'",
		engine, got.c_str());

	// 2. A rewrite keeps the bytes that follow the NUL byte.
	load_rules(admin, {
		"INSERT INTO mysql_query_rules (rule_id,active,match_pattern,replace_pattern,apply) "
			"VALUES (1,1,'nul_rw','NUL_RW',1)"
	});
	got = run(proxy, with_nul("SELECT HEX('nul_rw", "tail')"));
	ok(got == "4E554C5F5257007461696C",
		"engine %s: replace_pattern keeps the bytes after a NUL byte. Got '%s'", engine, got.c_str());

	// 3. A later rule matches text after the NUL byte of a rewritten query.
	load_rules(admin, {
		"INSERT INTO mysql_query_rules (rule_id,active,match_pattern,replace_pattern,apply) "
			"VALUES (1,1,'nul_first','NUL_FIRST',0)",
		std::string("INSERT INTO mysql_query_rules (rule_id,active,match_pattern,error_msg,apply) "
			"VALUES (2,1,'nul_second_after','") + rule_error + "',1)"
	});
	got = run(proxy, with_nul("SELECT 'nul_first", "x' AS nul_second_after"));
	ok(got == error_value,
		"engine %s: match_pattern matches text after a NUL byte of a rewritten query. Got '%s'",
		engine, got.c_str());

	// Control: without a NUL byte the rules behave as before.
	got = run(proxy, "SELECT 'nul_first' AS c");
	ok(got == "NUL_FIRST", "engine %s: control query without a NUL byte is rewritten. Got '%s'",
		engine, got.c_str());
}

int main(int, char**) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(1 + 2 * 4 + 1);

	MYSQL* admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		diag("Admin connect failed: %s", mysql_error(admin));
		return exit_status();
	}
	MYSQL* proxy = mysql_init(NULL);
	if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		diag("Client connect failed: %s", mysql_error(proxy));
		return exit_status();
	}

	// The backend accepts a NUL byte inside a string literal.
	ok(run(proxy, with_nul("SELECT HEX('a", "b')")) == "610062",
		"the backend returns the bytes of a string literal holding a NUL byte");

	const std::string orig_engine = single_value(admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='mysql-query_processor_regex'");
	diag("Original mysql-query_processor_regex=%s", orig_engine.c_str());

	for (const char* engine : {"1", "2"}) {
		if (!set_regex_engine(admin, engine)) {
			skip(4, "Cannot select regex engine %s", engine);
			continue;
		}
		check_engine(admin, proxy, engine);
	}

	mysql_close(proxy);
	bool restored = load_rules(admin, {});
	restored = set_regex_engine(admin, orig_engine.empty() ? "1" : orig_engine) && restored;
	ok(restored, "Restored the regex engine and cleared the test rules");
	mysql_close(admin);

	return exit_status();
}
