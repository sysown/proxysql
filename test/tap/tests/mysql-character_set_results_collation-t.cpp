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
 *   the client set.
 *
 *   The test sets utf8mb4_bin with SET NAMES, changes character_set_client,
 *   and checks the collation id of a text column through ProxySQL. It runs the
 *   same statements on the backend directly as the reference, when the backend
 *   is reachable.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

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

int main(int, char**) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}
	plan(4);

	MYSQL* proxy = mysql_init(NULL);
	if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		diag("Client connect failed: %s", mysql_error(proxy));
		return exit_status();
	}
	const std::string bin_id = scalar(proxy,
		"SELECT ID FROM information_schema.COLLATIONS WHERE COLLATION_NAME='utf8mb4_bin'");
	ok(!bin_id.empty() && bin_id.find("ERROR") == std::string::npos, "utf8mb4_bin has collation id '%s'", bin_id.c_str());
	const long expected = atol(bin_id.c_str());

	const long got = column_collation(proxy);
	ok(got == expected, "a text column reports utf8mb4_bin through ProxySQL. Expected %ld, got %ld", expected, got);
	const std::string results = scalar(proxy, "SELECT @@character_set_results");
	ok(results == "utf8mb4", "@@character_set_results is utf8mb4. Got '%s'", results.c_str());
	mysql_close(proxy);

	MYSQL* backend = mysql_init(NULL);
	if (mysql_real_connect(backend, cl.mysql_host, cl.mysql_username, cl.mysql_password, NULL, cl.mysql_port, NULL, 0)) {
		const long direct = column_collation(backend);
		ok(direct == expected, "reference: the backend itself reports utf8mb4_bin. Expected %ld, got %ld", expected, direct);
	} else {
		skip(1, "backend not reachable directly: %s", mysql_error(backend));
	}
	mysql_close(backend);
	return exit_status();
}
