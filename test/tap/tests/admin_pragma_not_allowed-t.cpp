/**
 * @file admin_pragma_not_allowed-t.cpp
 * @brief PRAGMA is not allowed on the Admin interface, for admin and stats users alike.
 * @details Several PRAGMAs change the SQLite connection or the whole process, and SQLite
 *  applies some of them when the statement is prepared, before it is run. Since #6936 the
 *  Admin interface prepares the client's text to find where its first statement ends, so
 *  'PRAGMA query_only=ON; SELECT 1' was refused as two statements and still left the Admin
 *  connection read-only, and a stats user could change the SQLite heap limit of the
 *  process with one statement. PRAGMA is now refused before SQLite sees the text.
 *
 *  For each form of the statement, on the MySQL and on the PgSQL Admin interface:
 *   - an admin user and a stats user get the error;
 *   - on the admin session a write still works afterwards: 'query_only' was not applied.
 *  What ProxySQL builds on PRAGMA itself keeps working: SHOW DATABASES, and the
 *  table-valued functions (pragma_table_info), which are ordinary SELECTs.
 */

#include <string>
#include <vector>

#include "mysql.h"
#include "libpq-fe.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"
#include "pgsql_utils.h"

using std::string;
using std::vector;

CommandLine cl;

static char STATS_USER[] = "pragma_stats";
static const string REFUSED = "PRAGMA is not allowed";
// Fails with 'attempt to write a readonly database' when 'query_only' is on; deletes nothing.
static const string WRITE = "DELETE FROM mysql_query_rules WHERE rule_id=-1";

// Every form in which a client can send a PRAGMA as the statement SQLite would prepare.
static const vector<std::pair<string, string>> FORMS {
	{ "plain",                    "PRAGMA query_only=ON" },
	{ "lower case",               "pragma query_only = on" },
	{ "leading whitespace",       " \t\r\n PRAGMA query_only=ON" },
	{ "leading block comment",    "/* c */ PRAGMA query_only=ON" },
	{ "leading line comment",     "-- c\nPRAGMA query_only=ON" },
	{ "leading empty statement",  "; PRAGMA query_only=ON" },
	{ "leading byte order mark",  "\xEF\xBB\xBFPRAGMA query_only=ON" },
	{ "EXPLAIN",                  "EXPLAIN PRAGMA query_only=ON" },
	{ "EXPLAIN QUERY PLAN",       "explain /* c */ query plan PRAGMA query_only=ON" },
	{ "followed by a statement",  "PRAGMA query_only=ON; SELECT 1" },
	{ "one that only reads",      "PRAGMA table_info('mysql_servers')" },
};

// The error text of a statement ("" when it worked), and the first value of its result.
static string my_exec(MYSQL* c, const string& q, string* first_value = nullptr) {
	const auto res = mysql_query_ext_rows(c, q);
	if (res.first) return mysql_error(c);
	if (first_value && !res.second.empty() && !res.second.front().empty()) *first_value = res.second.front().front();
	return "";
}

static string pg_run(PGconn* c, const string& q, string* first_value = nullptr) {
	PGResultPtr res = pg_exec(c, q);
	if (!pg_result_ok(res.get())) return PQerrorMessage(c);
	if (first_value && PQresultStatus(res.get()) == PGRES_TUPLES_OK && PQntuples(res.get()) > 0)
		*first_value = PQgetvalue(res.get(), 0, 0);
	return "";
}

int main(int argc, char** argv) {
	// 4 sessions per form; then 2 statements that must keep working on each of the 4
	// sessions, and a third on the 2 admin sessions; then a new connection per protocol.
	plan(static_cast<int>(FORMS.size()) * 4 + 2 * 4 + 2 + 2);

	if (cl.getEnv()) {
		BAIL_OUT("failed to get the required environmental variables");
	}
	MYSQL* admin = init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
	if (!admin) BAIL_OUT("cannot connect to the MySQL Admin interface as admin");

	// A stats user of this test: the default one may connect only from localhost.
	// The harness reloads the admin variables before every test file.
	const string credentials = string("SET admin-stats_credentials='stats:stats;") + STATS_USER + ":" + STATS_USER + "'";
	if (!my_exec(admin, credentials).empty() || !my_exec(admin, "LOAD ADMIN VARIABLES TO RUNTIME").empty()) {
		BAIL_OUT("cannot create the stats user: %s", mysql_error(admin));
	}
	MYSQL* stats = init_mysql_conn(cl.admin_host, cl.admin_port, STATS_USER, STATS_USER);
	PGConnPtr pg_admin = pg_create_connection(cl, ADMIN);
	PGConnPtr pg_stats = pg_connect(pg_opts(cl.pgsql_admin_host, cl.pgsql_admin_port, STATS_USER, STATS_USER)
		.dbname("postgres").sslmode("disable").connect_timeout(10).no_notices());
	if (!stats || !pg_admin || PQstatus(pg_stats.get()) != CONNECTION_OK) {
		BAIL_OUT("cannot open the stats and PgSQL Admin sessions");
	}

	for (const auto& form : FORMS) {
		const char* name = form.first.c_str();
		const string& q = form.second;

		string err = my_exec(admin, q);
		string write_err = my_exec(admin, WRITE);
		ok(err.find(REFUSED) != string::npos && write_err.empty(),
			"MySQL Admin, admin user, %s: refused ('%s'), and a write still works ('%s')", name, err.c_str(), write_err.c_str());

		err = my_exec(stats, q);
		ok(err.find(REFUSED) != string::npos, "MySQL Admin, stats user, %s: refused ('%s')", name, err.c_str());

		err = pg_run(pg_admin.get(), q);
		write_err = pg_run(pg_admin.get(), WRITE);
		ok(err.find(REFUSED) != string::npos && write_err.empty(),
			"PgSQL Admin, admin user, %s: refused ('%s'), and a write still works ('%s')", name, err.c_str(), write_err.c_str());

		err = pg_run(pg_stats.get(), q);
		ok(err.find(REFUSED) != string::npos, "PgSQL Admin, stats user, %s: refused ('%s')", name, err.c_str());
	}

	// What must keep working.
	struct session_t { const char* name; MYSQL* my; PGconn* pg; bool is_admin; };
	const vector<session_t> sessions {
		{ "MySQL Admin, admin user", admin, nullptr, true },
		{ "MySQL Admin, stats user", stats, nullptr, false },
		{ "PgSQL Admin, admin user", nullptr, pg_admin.get(), true },
		{ "PgSQL Admin, stats user", nullptr, pg_stats.get(), false },
	};
	for (const auto& s : sessions) {
		auto run = [&](const string& q, string& val) { return s.my ? my_exec(s.my, q, &val) : pg_run(s.pg, q, &val); };
		string val, err;

		// 'hostgroup_id' is the first column of mysql_servers. Admin users only: a stats
		// user's own SQL may not use these functions either, before and after this change.
		if (s.is_admin) {
			err = run("SELECT name FROM pragma_table_info('mysql_servers') ORDER BY cid LIMIT 1", val);
			ok(err.empty() && val == "hostgroup_id", "%s: pragma_table_info() in a SELECT returns the first column of mysql_servers ('%s', error '%s')",
				s.name, val.c_str(), err.c_str());
		}

		val.clear();
		err = run("SELECT 'PRAGMA query_only=ON' /* PRAGMA query_only=ON */", val);
		ok(err.empty() && val == "PRAGMA query_only=ON", "%s: the word in a string or a comment is not a PRAGMA ('%s', error '%s')",
			s.name, val.c_str(), err.c_str());

		val.clear();
		err = run("SHOW DATABASES", val);
		ok(err.empty() && !val.empty(), "%s: SHOW DATABASES, which ProxySQL answers with a PRAGMA of its own, returns rows ('%s', error '%s')",
			s.name, val.c_str(), err.c_str());
	}

	// After the refusals the Admin interface still takes new clients.
	{
		string val;
		MYSQL* fresh = init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
		const string err = fresh ? my_exec(fresh, "SELECT 1", &val) : "cannot connect";
		ok(fresh && err.empty() && val == "1", "MySQL Admin: a new connection runs SELECT 1 after the refusals ('%s', error '%s')",
			val.c_str(), err.c_str());
		if (fresh) mysql_close(fresh);
	}
	{
		string val;
		PGConnPtr fresh = pg_create_connection(cl, ADMIN);
		const string err = fresh ? pg_run(fresh.get(), "SELECT 1", &val) : "cannot connect";
		ok(fresh && err.empty() && val == "1", "PgSQL Admin: a new connection runs SELECT 1 after the refusals ('%s', error '%s')",
			val.c_str(), err.c_str());
	}

	// Only matters when a check above failed: a PRAGMA that got through left the shared
	// Admin connection read-only for every later test. Refused like the others otherwise.
	my_exec(admin, "PRAGMA query_only=OFF");

	mysql_close(stats);
	mysql_close(admin);
	return exit_status();
}
