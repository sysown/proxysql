/**
 * @file mysql-character_set_results_collation-t.cpp
 * @brief The backend's character_set_results keeps the client's collation.
 *
 * @details The server reports the collation of character_set_results in the
 *   result set metadata of a text column. After
 *   'SET NAMES utf8mb4 COLLATE utf8mb4_bin', character_set_results is
 *   utf8mb4_bin. When the client then changes another character set variable,
 *   ProxySQL aligns the backend one variable at a time, and sent
 *   'SET character_set_results=<character set name>': the server selected the
 *   character set's default collation, and the metadata no longer matched what
 *   the client set. The other character set variables must keep the values the
 *   client set.
 *
 *   The test sets utf8mb4_bin with SET NAMES, changes character_set_client,
 *   and checks the collation id of a text column through ProxySQL, with
 *   mysql-session_track_variables disabled and enabled (ProxySQL then also
 *   records the variables a backend reports as changed). It runs the same
 *   statements on the backend directly as the reference, when the backend is
 *   reachable. Every mysql- global variable is saved, runtime and memory, and
 *   restored at the end: changing one with LOAD MYSQL VARIABLES TO RUNTIME also
 *   loads any memory value not loaded yet.
 *
 *   It also checks that utf32 and utf16, which cannot be a client character set,
 *   work as character_set_results; that utf8mb4_general_ci is kept also on
 *   MySQL 8.0 and later, where it is not utf8mb4's primary collation; and that a
 *   client collation that is the backend's primary one for its character set
 *   (latin1_swedish_ci) is aligned with a single SET statement (Com_set_option
 *   of the backend connection); and that a client without its own
 *   character_set_connection and collation_connection (after SET CHARACTER SET)
 *   can set character_set_results=utf8mb4 (the session no longer loops on
 *   resetting the backend connection).
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

namespace {

std::string scalar(MYSQL* mysql, const char* sql) {
	if (mysql_query(mysql, sql)) return std::string("ERROR: ") + mysql_error(mysql);
	std::string v {};
	MYSQL_RES* res = mysql_store_result(mysql);
	if (res) {
		MYSQL_ROW row = mysql_fetch_row(res);
		if (row && row[0]) v = row[0];
		mysql_free_result(res);
	}
	return v;
}

// Applies the client's settings and returns the collation id reported for a
// text column, or -1 on error.
long column_collation(MYSQL* mysql) {
	for (const char* sql : {"SET NAMES utf8mb4 COLLATE utf8mb4_bin", "SET character_set_client=latin1"}) {
		if (mysql_query(mysql, sql)) {
			diag("'%s' failed: %s", sql, mysql_error(mysql));
			return -1;
		}
	}
	if (mysql_query(mysql, "SELECT 'a' AS c")) {
		diag("SELECT failed: %s", mysql_error(mysql));
		return -1;
	}
	MYSQL_RES* res = mysql_store_result(mysql);
	if (!res) return -1;
	const long nr = mysql_fetch_field_direct(res, 0)->charsetnr;
	mysql_free_result(res);
	return nr;
}

} // namespace

// The collation id of a text column in the next result.
static long select_collation(MYSQL* mysql) {
	if (mysql_query(mysql, "SELECT 'a' AS c")) {
		diag("SELECT failed: %s", mysql_error(mysql));
		return -1;
	}
	MYSQL_RES* res = mysql_store_result(mysql);
	if (!res) return -1;
	const long nr = mysql_fetch_field_direct(res, 0)->charsetnr;
	mysql_free_result(res);
	return nr;
}

// The backend connection's count of SET statements (Com_set_option), or -1.
static long set_statements(MYSQL* mysql) {
	if (mysql_query(mysql, "SHOW SESSION STATUS LIKE 'Com_set_option'")) return -1;
	long value = -1;
	MYSQL_RES* res = mysql_store_result(mysql);
	if (res) {
		MYSQL_ROW row = mysql_fetch_row(res);
		if (row && row[1]) value = atol(row[1]);
		mysql_free_result(res);
	}
	return value;
}

static bool exec_query(MYSQL* conn, const std::string& q) {
	if (mysql_query(conn, q.c_str())) {
		diag("Query failed: '%s': %s", q.c_str(), mysql_error(conn));
		return false;
	}
	MYSQL_RES* r = mysql_store_result(conn);
	if (r) mysql_free_result(r);
	return true;
}

/**
 * @brief Saves every mysql- global variable, runtime and memory values, in
 *   temporary tables of the admin connection.
 */
static bool save_variables(MYSQL* admin) {
	// Materialize the runtime snapshot before copying it.
	scalar(admin, "SELECT COUNT(*) FROM runtime_global_variables");
	return exec_query(admin, "CREATE TEMPORARY TABLE results_collation_runtime_vars AS SELECT * FROM "
			"runtime_global_variables WHERE variable_name LIKE 'mysql-%'") &&
		exec_query(admin, "CREATE TEMPORARY TABLE results_collation_memory_vars AS SELECT * FROM "
			"global_variables WHERE variable_name LIKE 'mysql-%'");
}

/**
 * @brief Restores the runtime values, then the memory values, saved by
 *   save_variables(). Every step runs even if an earlier one failed; the
 *   snapshots are dropped only when everything was restored.
 */
static bool restore_variables(MYSQL* admin) {
	bool runtime = exec_query(admin, "INSERT OR REPLACE INTO global_variables SELECT * FROM results_collation_runtime_vars");
	bool loaded = false;
	for (int attempt = 0; !loaded && attempt < 3; attempt++) {
		loaded = exec_query(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		if (!loaded) usleep(500 * 1000);
	}
	runtime = loaded && runtime;
	const bool memory = exec_query(admin,
		"INSERT OR REPLACE INTO global_variables SELECT * FROM results_collation_memory_vars");
	if (!runtime || !memory) {
		diag("Variables not fully restored (runtime: %d, memory: %d)", runtime, memory);
		return false;
	}
	bool dropped = exec_query(admin, "DROP TABLE results_collation_runtime_vars");
	dropped = exec_query(admin, "DROP TABLE results_collation_memory_vars") && dropped;
	return dropped;
}

int main(int, char**) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}
	plan(1 + 2 * 4 + 1 + 3 + 1 + 1 + 1);

	MYSQL* admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		diag("Admin connect failed: %s", mysql_error(admin));
		return exit_status();
	}
	if (!save_variables(admin)) {
		BAIL_OUT("Cannot save the global variables");
	}
	const auto restore_tracking = [&]() { return restore_variables(admin); };

	long expected = -1;
	// With mysql-session_track_variables enabled ProxySQL also records the
	// variables the backend reports as changed: the client's collation must
	// survive that too.
	for (const int track : {0, 1}) {
		exec_query(admin, "SET mysql-session_track_variables=" + std::to_string(track));
		exec_query(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		MYSQL* proxy = mysql_init(NULL);
		if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
			diag("Client connect failed: %s", mysql_error(proxy));
			restore_tracking();
			return exit_status();
		}
		if (expected < 0) {
			const std::string bin_id = scalar(proxy,
				"SELECT ID FROM information_schema.COLLATIONS WHERE COLLATION_NAME='utf8mb4_bin'");
			ok(!bin_id.empty() && bin_id.find("ERROR") == std::string::npos,
				"utf8mb4_bin has collation id '%s'", bin_id.c_str());
			expected = atol(bin_id.c_str());
		}
		// Wait until the worker applies the variable: with tracking enabled it
		// configures every backend connection to report all variables.
		bool tracking = false;
		for (int attempt = 0; attempt < 100; attempt++) {
			tracking = scalar(proxy, "SELECT @@session_track_system_variables") == "*";
			if (tracking || track == 0) break;
			usleep(50 * 1000); // bounded polling, at most 5 seconds
		}
		if (track == 1) {
			// Every supported backend (MySQL 5.7+, MariaDB 10.2+) reports all variables.
			ok(tracking, "session_track_variables=1: backend session_track_system_variables is '*'");
		} else {
			// A pooled backend connection may still report variables from an earlier
			// session: check the setting instead.
			const std::string value = scalar(admin,
				"SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-session_track_variables'");
			ok(value == "0", "session_track_variables=0 is applied. Got '%s'", value.c_str());
		}
		const long first = column_collation(proxy);
		ok(first == expected, "session_track_variables=%d: a text column reports utf8mb4_bin through ProxySQL. "
			"Expected %ld, got %ld", track, expected, first);
		const long next = select_collation(proxy);
		ok(next == expected, "session_track_variables=%d: the next query still reports utf8mb4_bin. "
			"Expected %ld, got %ld", track, expected, next);
		// The other variables keep the values the client set.
		const std::string variables = scalar(proxy, "SELECT CONCAT_WS(',', @@character_set_results, "
			"@@character_set_client, @@character_set_connection, @@collation_connection)");
		ok(variables == "utf8mb4,latin1,utf8mb4,utf8mb4_bin", "session_track_variables=%d: results, client, "
			"connection and collation_connection are utf8mb4,latin1,utf8mb4,utf8mb4_bin. Got '%s'",
			track, variables.c_str());
		mysql_close(proxy);
	}

	// Character sets that cannot be a client character set (SET NAMES refuses
	// them) are aligned with 'SET character_set_results=<name>'.
	for (const char* charset : {"utf32", "utf16"}) {
		MYSQL* proxy = mysql_init(NULL);
		if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
			diag("Client connect failed: %s", mysql_error(proxy));
			restore_tracking();
			return exit_status();
		}
		const std::string id = scalar(proxy, (std::string("SELECT ID FROM information_schema.COLLATIONS "
			"WHERE CHARACTER_SET_NAME='") + charset + "' AND IS_DEFAULT='Yes'").c_str());
		const std::string set = std::string("SET character_set_results=") + charset;
		const bool done = exec_query(proxy, "SET NAMES utf8mb4") && exec_query(proxy, set);
		// (Results are now encoded in that character set: the collation of the
		// column is what the client can check.)
		const long nr = done ? select_collation(proxy) : -1;
		ok(done && !id.empty() && nr == atol(id.c_str()), "'%s': a text column reports collation %s. Got %ld",
			set.c_str(), id.c_str(), nr);
		mysql_close(proxy);
	}

	// utf8mb4_general_ci is utf8mb4's primary collation on MySQL 5.7 and
	// MariaDB, not on MySQL 8.0 and later (utf8mb4_0900_ai_ci): the client's
	// collation is kept on every backend.
	{
		MYSQL* proxy = mysql_init(NULL);
		if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
			diag("Client connect failed: %s", mysql_error(proxy));
			restore_tracking();
			return exit_status();
		}
		const std::string id = scalar(proxy,
			"SELECT ID FROM information_schema.COLLATIONS WHERE COLLATION_NAME='utf8mb4_general_ci'");
		const bool done = exec_query(proxy, "SET NAMES utf8mb4 COLLATE utf8mb4_general_ci") &&
			exec_query(proxy, "SET character_set_client=latin1");
		const long nr = done ? select_collation(proxy) : -1;
		ok(done && !id.empty() && nr == atol(id.c_str()), "utf8mb4_general_ci, then character_set_client=latin1: "
			"a text column reports utf8mb4_general_ci (%s). Got %ld", id.c_str(), nr);
		mysql_close(proxy);
	}

	// When the client's collation is the backend's primary collation of the
	// character set (latin1_swedish_ci on every supported server), the backend is
	// aligned with a single SET statement.
	{
		MYSQL* proxy = mysql_init(NULL);
		if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
			diag("Client connect failed: %s", mysql_error(proxy));
			restore_tracking();
			return exit_status();
		}
		// Reading a session variable keeps the backend connection for the session.
		const bool ready = exec_query(proxy, "SET NAMES utf8mb4 COLLATE utf8mb4_bin") &&
			!scalar(proxy, "SELECT @@sql_mode").empty();
		const long before = set_statements(proxy);
		const bool done = ready && exec_query(proxy, "SET character_set_results=latin1") &&
			select_collation(proxy) > 0;
		const long after = set_statements(proxy);
		ok(done && before >= 0 && after - before == 1, "'SET character_set_results=latin1' after SET NAMES ... "
			"COLLATE utf8mb4_bin: the backend receives one SET statement. Got %ld", after - before);
		mysql_close(proxy);
	}

	// After 'SET CHARACTER SET' the client has no value of its own for
	// character_set_connection and collation_connection. Aligning
	// character_set_results must not give the backend one (with
	// 'SET NAMES ... COLLATE ...', which sets them too): the backend connection
	// was then reset to drop them, and needed character_set_results again,
	// endlessly. On MySQL 8.0 and later 'utf8mb4' is recorded as
	// utf8mb4_general_ci, not the primary collation. A read timeout turns that
	// hang into an error.
	{
		MYSQL* proxy = mysql_init(NULL);
		const unsigned int timeout = 10;
		mysql_options(proxy, MYSQL_OPT_READ_TIMEOUT, &timeout);
		if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
			diag("Client connect failed: %s", mysql_error(proxy));
			restore_tracking();
			return exit_status();
		}
		const bool done = exec_query(proxy, "SET CHARACTER SET latin1") &&
			exec_query(proxy, "SET character_set_results=utf8mb4");
		const std::string results = done ? scalar(proxy, "SELECT @@character_set_results") : "";
		ok(results == "utf8mb4", "'SET CHARACTER SET latin1', then 'SET character_set_results=utf8mb4': "
			"the next query returns, character_set_results is utf8mb4. Got '%s'", results.c_str());
		mysql_close(proxy);
	}

	MYSQL* backend = mysql_init(NULL);
	if (mysql_real_connect(backend, cl.mysql_host, cl.mysql_username, cl.mysql_password, NULL, cl.mysql_port, NULL, 0)) {
		const long direct = column_collation(backend);
		ok(direct == expected, "reference: the backend itself reports utf8mb4_bin. Expected %ld, got %ld", expected, direct);
	} else {
		skip(1, "backend not reachable directly: %s", mysql_error(backend));
	}
	mysql_close(backend);

	ok(restore_tracking(), "Restored the global variables");
	mysql_close(admin);
	return exit_status();
}
