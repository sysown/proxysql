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
 * Each case replaces the query rules. The memory and runtime rules, and every
 * mysql- global variable (runtime and memory: selecting the regex engine with
 * LOAD MYSQL VARIABLES TO RUNTIME also loads any memory value not loaded yet),
 * are saved first and restored at the end.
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
 * @brief Waits until the worker serving 'proxy' compiles rules with the regex
 *   engine 'engine' (the runtime value of mysql-query_processor_regex).
 * @details A worker reads the new value of the variable on its own schedule,
 *   and compiles the rules with the value it has at that moment. The wait
 *   reloads a probe rule whose pattern uses a lookahead, valid for PCRE (1) and
 *   PCRE2 (3) but not for RE2 (2), until the probe answers as the requested
 *   engine does: blocked for 1 and 3, not applied for 2. It replaces the rules.
 */
static bool wait_regex_engine(MYSQL* admin, MYSQL* proxy, const std::string& engine) {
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

// Selects a regex engine, then waits until the worker serving 'proxy' uses it.
static bool set_regex_engine(MYSQL* admin, MYSQL* proxy, const std::string& engine) {
	return admin_exec(admin, "SET mysql-query_processor_regex=" + engine) &&
		admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME") &&
		wait_regex_engine(admin, proxy, engine);
}

/**
 * @brief Saves every mysql- global variable, runtime and memory values, in
 *   temporary tables of the admin connection.
 */
static bool save_variables(MYSQL* admin) {
	// Materialize the runtime snapshot before copying it.
	single_value(admin, "SELECT COUNT(*) FROM runtime_global_variables");
	return admin_exec(admin, "CREATE TEMPORARY TABLE nul_byte_runtime_vars AS SELECT * FROM "
			"runtime_global_variables WHERE variable_name LIKE 'mysql-%'") &&
		admin_exec(admin, "CREATE TEMPORARY TABLE nul_byte_memory_vars AS SELECT * FROM "
			"global_variables WHERE variable_name LIKE 'mysql-%'");
}

/**
 * @brief Restores the runtime values (and waits for the worker serving 'proxy'
 *   to use the regex engine 'runtime_engine'), then the memory values, saved by
 *   save_variables(). Every step runs even if an earlier one failed; the
 *   snapshots are dropped only when everything was restored. Replaces the rules.
 */
static bool restore_variables(MYSQL* admin, MYSQL* proxy, const std::string& runtime_engine) {
	bool runtime = admin_exec(admin, "INSERT OR REPLACE INTO global_variables SELECT * FROM nul_byte_runtime_vars");
	bool loaded = false;
	for (int attempt = 0; !loaded && attempt < 3; attempt++) {
		loaded = admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		if (!loaded) usleep(500 * 1000);
	}
	runtime = loaded && runtime;
	runtime = wait_regex_engine(admin, proxy, runtime_engine) && runtime;
	const bool memory = admin_exec(admin, "INSERT OR REPLACE INTO global_variables SELECT * FROM nul_byte_memory_vars");
	if (!runtime || !memory) {
		diag("Variables not fully restored (runtime: %d, memory: %d)", runtime, memory);
		return false;
	}
	bool dropped = admin_exec(admin, "DROP TABLE nul_byte_runtime_vars");
	dropped = admin_exec(admin, "DROP TABLE nul_byte_memory_vars") && dropped;
	return dropped;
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
	bool dropped = admin_exec(admin, "DROP TABLE nul_byte_runtime_rules");
	dropped = admin_exec(admin, "DROP TABLE nul_byte_memory_rules") && dropped;
	return dropped;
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

// Builds the string with an explicit NUL byte, so that the embedded NUL byte is kept.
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

	const std::string runtime_engine = single_value(admin,
		"SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-query_processor_regex'");
	diag("Original runtime mysql-query_processor_regex: %s", runtime_engine.c_str());
	if (runtime_engine.empty()) {
		BAIL_OUT("Cannot read mysql-query_processor_regex");
	}
	if (!save_variables(admin)) {
		BAIL_OUT("Cannot save the global variables");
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

	// The variables first: waiting for the regex engine replaces the rules.
	bool restored = restore_variables(admin, proxy, runtime_engine);
	restored = restore_rules(admin) && restored;
	ok(restored, "Restored the global variables and the query rules");
	mysql_close(proxy);
	mysql_close(admin);

	return exit_status();
}
