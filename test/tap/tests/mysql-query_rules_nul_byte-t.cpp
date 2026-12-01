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
 * Each case replaces the query rules. The memory and runtime rules and
 * 'mysql-query_processor_regex' are saved first and restored at the end.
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

static bool load_rules(MYSQL* admin, const std::vector<std::string>& rules) {
	if (!admin_exec(admin, "DELETE FROM mysql_query_rules")) return false;
	for (const auto& rule : rules) {
		if (!admin_exec(admin, rule)) return false;
	}
	return admin_exec(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
}

/**
 * @brief Selects a regex engine and waits until the worker serving 'proxy'
 *   compiles rules with it.
 * @details A worker reads the new value of the variable on its own schedule,
 *   and compiles the rules with the value it has at that moment. The wait
 *   reloads a probe rule whose pattern uses a lookahead, valid for PCRE (1) and
 *   PCRE2 (3) but not for RE2 (2), until the probe answers as the requested
 *   engine does: blocked for 1 and 3, not applied for 2.
 */
static bool set_regex_engine(MYSQL* admin, MYSQL* proxy, const std::string& engine) {
	if (!admin_exec(admin, "SET mysql-query_processor_regex=" + engine) ||
		!admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME")) {
		return false;
	}
	const bool lookahead_supported = engine != "2";
	const std::string probe_rule =
		"INSERT INTO mysql_query_rules (rule_id,active,match_pattern,error_msg,apply) "
		"VALUES (1,1,'^SELECT ''nul_probe(?=_x)','nul_probe blocked',1)";
	for (int attempt = 0; attempt < 100; attempt++) {
		if (!load_rules(admin, {probe_rule})) return false;
		const bool blocked = mysql_query(proxy, "SELECT 'nul_probe_x'") != 0;
		if (!blocked) {
			MYSQL_RES* r = mysql_store_result(proxy);
			if (r) mysql_free_result(r);
		}
		if (blocked == lookahead_supported) return true;
		usleep(50 * 1000); // bounded polling, at most 5 seconds
	}
	diag("The worker did not switch to regex engine %s", engine.c_str());
	return false;
}

static const char* saved_tables[][2] = {
	{"nul_byte_memory_rules", "mysql_query_rules"},
	{"nul_byte_runtime_rules", "runtime_mysql_query_rules"},
};

static bool save_rules(MYSQL* admin) {
	// Materialize the runtime snapshot before copying it.
	single_value(admin, "SELECT COUNT(*) FROM runtime_mysql_query_rules");
	for (const auto& t : saved_tables) {
		if (!admin_exec(admin, std::string("CREATE TEMPORARY TABLE ") + t[0] + " AS SELECT * FROM " + t[1])) {
			return false;
		}
	}
	return true;
}

/**
 * @brief Restores the runtime rules, then the memory rules, as they were at the
 *   start. Every step runs even if an earlier one failed; the snapshots are
 *   dropped only when everything was restored.
 */
static bool restore_rules(MYSQL* admin) {
	bool runtime = admin_exec(admin, "DELETE FROM mysql_query_rules");
	runtime = admin_exec(admin, "INSERT INTO mysql_query_rules SELECT * FROM nul_byte_runtime_rules") && runtime;
	runtime = admin_exec(admin, "LOAD MYSQL QUERY RULES TO RUNTIME") && runtime;
	bool memory = admin_exec(admin, "DELETE FROM mysql_query_rules");
	memory = admin_exec(admin, "INSERT INTO mysql_query_rules SELECT * FROM nul_byte_memory_rules") && memory;
	if (!runtime || !memory) {
		diag("Query rules not fully restored (runtime: %d, memory: %d); the snapshots "
			"nul_byte_runtime_rules and nul_byte_memory_rules are kept on this admin connection",
			runtime, memory);
		return false;
	}
	admin_exec(admin, "DROP TABLE nul_byte_runtime_rules");
	admin_exec(admin, "DROP TABLE nul_byte_memory_rules");
	return true;
}

/**
 * @brief Restores mysql-query_processor_regex: the runtime value first (and
 *   waits for the worker serving 'proxy' to use it), then the memory value,
 *   which may differ if it was changed without loading it.
 */
static bool restore_regex_engine(MYSQL* admin, MYSQL* proxy, const std::string& runtime_value,
		const std::string& memory_value);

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

// Reports a failed rule load: the case that follows would run with old rules.
static void load_case_rules(MYSQL* admin, const char* engine, const std::vector<std::string>& rules) {
	if (!load_rules(admin, rules)) {
		diag("engine %s: loading the rules of the next case failed", engine);
	}
}

static void check_engine(MYSQL* admin, MYSQL* proxy, const char* engine) {
	const std::string error_value = std::string("ERROR: ") + rule_error;

	// 1. A rule that matches text following the NUL byte.
	load_case_rules(admin, engine, {
		std::string("INSERT INTO mysql_query_rules (rule_id,active,match_pattern,error_msg,apply) "
			"VALUES (1,1,'nul_marker_after','") + rule_error + "',1)"
	});
	std::string got = run(proxy, with_nul("SELECT 'a", "b' AS nul_marker_after"));
	ok(got == error_value, "engine %s: match_pattern matches text after a NUL byte. Got '%s'",
		engine, got.c_str());

	// 2. A rewrite keeps the bytes that follow the NUL byte.
	load_case_rules(admin, engine, {
		"INSERT INTO mysql_query_rules (rule_id,active,match_pattern,replace_pattern,apply) "
			"VALUES (1,1,'nul_rw','NUL_RW',1)"
	});
	got = run(proxy, with_nul("SELECT HEX('nul_rw", "tail')"));
	ok(got == "4E554C5F5257007461696C",
		"engine %s: replace_pattern keeps the bytes after a NUL byte. Got '%s'", engine, got.c_str());

	// 3. A later rule matches text after the NUL byte of a rewritten query.
	load_case_rules(admin, engine, {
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

	// The runtime and the memory value can differ (a SET not yet loaded).
	const std::string runtime_engine = single_value(admin,
		"SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-query_processor_regex'");
	const std::string memory_engine = single_value(admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='mysql-query_processor_regex'");
	diag("Original mysql-query_processor_regex: runtime=%s memory=%s", runtime_engine.c_str(), memory_engine.c_str());
	if (runtime_engine.empty() || memory_engine.empty()) {
		BAIL_OUT("Cannot read mysql-query_processor_regex");
	}
	if (!save_rules(admin)) {
		BAIL_OUT("Cannot save the query rules");
	}

	for (const char* engine : {"1", "2"}) {
		if (!set_regex_engine(admin, proxy, engine)) {
			// Engines 1 and 2 exist on every build: not being able to select one is a failure.
			for (int i = 0; i < 4; i++) {
				ok(false, "engine %s: cannot select the regex engine", engine);
			}
			continue;
		}
		check_engine(admin, proxy, engine);
	}

	bool restored = restore_regex_engine(admin, proxy, runtime_engine, memory_engine);
	restored = restore_rules(admin) && restored;
	ok(restored, "Restored the regex engine and the query rules");
	mysql_close(proxy);
	mysql_close(admin);

	return exit_status();
}

static bool restore_regex_engine(MYSQL* admin, MYSQL* proxy, const std::string& runtime_value,
		const std::string& memory_value) {
	bool restored = set_regex_engine(admin, proxy, runtime_value);
	if (memory_value != runtime_value) {
		restored = admin_exec(admin, "SET mysql-query_processor_regex=" + memory_value) && restored;
	}
	return restored;
}
