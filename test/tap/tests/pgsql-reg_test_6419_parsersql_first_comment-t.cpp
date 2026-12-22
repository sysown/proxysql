/**
 * @file pgsql-reg_test_6419_parsersql_first_comment-t.cpp
 * @brief PgSQL first-comment annotations route identically with and without ParserSQL (#6419).
 *
 * With pgsql-query_processor_parser=1, statements fully parsed by ParserSQL
 * lost their first comment, so hostgroup=N annotations in that comment were
 * silently ignored. For each parser mode and each first-comment parsing mode
 * that reads annotations, this test checks that annotated simple-protocol,
 * unnamed extended-protocol and named prepared statements reach a dedicated
 * hostgroup, while the same query without the annotation does not.
 */
#include <cstdio>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include "libpq-fe.h"
#include "mysql.h"
#include "command_line.h"
#include "tap.h"
#include "pgsql_utils.h"

using MySQLConn = std::unique_ptr<MYSQL, decltype(&mysql_close)>;

static bool execute(MYSQL* conn, const std::string& sql) {
	if (mysql_query(conn, sql.c_str())) {
		diag("Admin query failed (%u): %s; SQL: %s", mysql_errno(conn), mysql_error(conn), sql.c_str());
		return false;
	}
	MYSQL_RES* result = mysql_store_result(conn);
	if (result) mysql_free_result(result);
	return true;
}

static std::string scalar(MYSQL* conn, const std::string& sql) {
	if (mysql_query(conn, sql.c_str())) {
		diag("Admin query failed (%u): %s; SQL: %s", mysql_errno(conn), mysql_error(conn), sql.c_str());
		return "";
	}
	MYSQL_RES* result = mysql_store_result(conn);
	if (!result) return "";
	MYSQL_ROW row = mysql_fetch_row(result);
	std::string value = row && row[0] ? row[0] : "";
	mysql_free_result(result);
	return value;
}

// Adds a copy of an ONLINE server in the dedicated hostgroup @p target, removes every query rule
// (so only the annotation routes) and enables digests. Runtime only: the harness reloads the
// configuration before the next test, so nothing is put back here.
static bool configure(MYSQL* admin, int target) {
	return execute(admin, "INSERT INTO pgsql_servers(hostgroup_id,hostname,port,use_ssl) SELECT " +
			std::to_string(target) + ",hostname,port,use_ssl FROM pgsql_servers WHERE status='ONLINE' "
			"ORDER BY hostgroup_id LIMIT 1") &&
		execute(admin, "LOAD PGSQL SERVERS TO RUNTIME") &&
		execute(admin, "DELETE FROM pgsql_query_rules") &&
		execute(admin, "LOAD PGSQL QUERY RULES TO RUNTIME") &&
		execute(admin, "SET pgsql-query_digests='true'");
}

static unsigned long long queries(MYSQL* admin, int hg) {
	const auto count = scalar(admin, "SELECT COALESCE(SUM(Queries),0) FROM stats_pgsql_connection_pool WHERE hostgroup=" +
		std::to_string(hg));
	return count.empty() ? 0ULL : std::stoull(count);
}

static bool returns_value(PGresult* raw, const char* expected) {
	PGResultPtr res(raw, &PQclear);
	if (!res || PQresultStatus(res.get()) != PGRES_TUPLES_OK || PQntuples(res.get()) != 1) {
		diag("Unexpected result: %s", res ? PQresultErrorMessage(res.get()) : "NULL");
		return false;
	}
	return std::strcmp(PQgetvalue(res.get(), 0, 0), expected) == 0;
}

static bool run_checks(const CommandLine& cl, MYSQL* admin, int target, int parser, int parsing) {
	PGConnPtr client = pg_connect_checked(pg_client_opts(cl).sslmode("disable"), "proxy");
	if (!client) return false;
	const std::string version = scalar(admin, "SELECT @@version");
	if (version.empty()) return false;
	const bool v30 = version.rfind("3.0.", 0) == 0;
	const bool expect_annotation = !v30 || parser == 0;
	const std::string annotation = "/* hostgroup=" + std::to_string(target) + " */ ";
	const char* param[] = { "6419" };
	// Prepared statement metadata, including the first comment, is cached per query text;
	// a unique alias keeps one mode from reusing the metadata computed under another.
	const std::string suffix = "_p" + std::to_string(parser) + "_m" + std::to_string(parsing);

	auto before = queries(admin, target);
	ok(returns_value(PQexec(client.get(), "SELECT 1 AS a6419_plain"), "1") && queries(admin, target) == before,
		"parser=%d first_comment_parsing=%d: unannotated query stays off hostgroup %d", parser, parsing, target);

	before = queries(admin, target);
	ok(returns_value(PQexec(client.get(), (annotation + "SELECT 1 AS a6419_simple").c_str()), "1") &&
		(queries(admin, target) > before) == expect_annotation,
		"parser=%d first_comment_parsing=%d: annotated simple query reaches hostgroup %d", parser, parsing, target);

	before = queries(admin, target);
	ok(returns_value(PQexecParams(client.get(), (annotation + "SELECT $1::int AS a6419_unnamed" + suffix).c_str(),
		1, nullptr, param, nullptr, nullptr, 0), "6419") && (queries(admin, target) > before) == expect_annotation,
		"parser=%d first_comment_parsing=%d: annotated unnamed extended query reaches hostgroup %d", parser, parsing, target);

	const std::string name = "s6419" + suffix;
	PGResultPtr prepared(PQprepare(client.get(), name.c_str(), (annotation + "SELECT $1::int AS a6419_named" + suffix).c_str(),
		1, nullptr), &PQclear);
	if (!prepared || PQresultStatus(prepared.get()) != PGRES_COMMAND_OK) {
		diag("Prepare failed: %s", PQerrorMessage(client.get()));
	}
	before = queries(admin, target);
	ok(returns_value(PQexecPrepared(client.get(), name.c_str(), 1, param, nullptr, nullptr, 0), "6419") &&
		(queries(admin, target) > before) == expect_annotation,
		"parser=%d first_comment_parsing=%d: annotated named prepared statement reaches hostgroup %d", parser, parsing, target);
	return true;
}

int main() {
	CommandLine cl;
	if (cl.getEnv()) return EXIT_FAILURE;
	MySQLConn admin(mysql_init(nullptr), &mysql_close);
	if (!admin || !mysql_real_connect(admin.get(), cl.admin_host, cl.admin_username, cl.admin_password,
		nullptr, cl.admin_port, nullptr, 0)) return EXIT_FAILURE;
	const auto max_hg = scalar(admin.get(), "SELECT COALESCE(MAX(hostgroup_id),0) FROM pgsql_servers");
	if (max_hg.empty()) return EXIT_FAILURE;
	const int target = std::stoi(max_hg) + 1;
	if (!configure(admin.get(), target)) return EXIT_FAILURE;

	plan(2 * 2 * 4);
	for (int parser : {0, 1}) {
		for (int parsing : {1, 2}) {
			if (!execute(admin.get(), "SET pgsql-query_processor_parser=" + std::to_string(parser)) ||
				!execute(admin.get(), "SET pgsql-query_processor_first_comment_parsing=" + std::to_string(parsing)) ||
				!execute(admin.get(), "LOAD PGSQL VARIABLES TO RUNTIME")) return EXIT_FAILURE;
			if (!run_checks(cl, admin.get(), target, parser, parsing)) return EXIT_FAILURE;
		}
	}
	return exit_status();
}
