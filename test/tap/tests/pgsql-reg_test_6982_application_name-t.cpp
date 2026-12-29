/**
 * @file pgsql-reg_test_6982_application_name-t.cpp
 * @brief Each client keeps its own application_name (issue #6982).
 *
 * An extended SET application_name reached the backend and stayed on the pooled connection, so the
 * next client got it; a simple one was answered and dropped. ProxySQL now tracks the name, and
 * pgsql-forward_application_name decides whether PostgreSQL is told.
 *
 * Every client is routed to a hostgroup of this test's own, a copy of the server's row with
 * max_connections=1: all of them share one backend connection, so a name left on it is seen.
 */
#include <regex>
#include <string>
#include <vector>

#include "libpq-fe.h"
#include "json.hpp"
#include "pg_lite_client.h"  // before utils.h: mysql.h defines PROTOCOL_VERSION

#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "sql_text.h"
#include "pgsql_utils.h"
#include "pgsql_native_tier.h"

using nlohmann::json;
using std::string;

CommandLine cl;

static const int HG = 6982;
static const uint32_t WAIT_US = 10 * 1000 * 1000;
static const uint32_t POLL_US = 50 * 1000;
static const char* const PG_LOG = "/var/log/postgresql/postgresql.log";

static PGConnPtr admin(nullptr, &PQfinish);
static PGConnPtr direct(nullptr, &PQfinish);   // the PostgreSQL server itself

// ---- helpers ----

static void is(const string& got, const string& want, const string& what) {
	ok(got == want, "%s", what.c_str());
	if (got != want) diag("  got '%s', expected '%s'", got.c_str(), want.c_str());
}

static bool set_mode(bool forward, bool native) {
	bool good = pg_set_admin_var(admin.get(), "pgsql-forward_application_name", forward ? "true" : "false");
	good = pg_set_native_mode(admin.get(), native) && good;
	// Pooled connections keep the protocol they were opened with.
	return pg_pool_drain(admin.get(), HG) == 0 && good;
}

// A client that logs in with `name`, or without an application_name when it is empty.
static PGConnPtr client(const string& name) {
	pg_conn_opts_t o = pg_root_opts(cl).sslmode("disable").no_notices();
	if (name.empty() == false) o.extra("application_name='" + name + "'");
	PGConnPtr c = pg_connect_checked(o, "ProxySQL");
	if (!c) BAIL_OUT("cannot connect to ProxySQL");
	return c;
}

// The value of the statement's last result, "" for a command, or "ERR <sqlstate>".
static string value_of(PGresult* r) {
	const PGResultPtr res(r, &PQclear);
	if (pg_result_ok(res.get()) == false) {
		const char* state = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
		return string("ERR ") + (state ? state : PQresultErrorMessage(res.get()));
	}
	return PQntuples(res.get()) ? PQgetvalue(res.get(), 0, 0) : "";
}

static string run(PGConnPtr& c, const string& sql, bool extended = false) {
	return value_of(extended ? PQexecParams(c.get(), sql.c_str(), 0, NULL, NULL, NULL, NULL, 0) : PQexec(c.get(), sql.c_str()));
}

static string show(PGConnPtr& c, bool extended = false) { return run(c, "SHOW application_name", extended); }

// Not SELECT pg_backend_pid(): ProxySQL answers that one itself.
static string pid_of(PGConnPtr& c) {
	return run(c, "SELECT pid FROM pg_stat_activity WHERE pid = pg_backend_pid()");
}

static string name_on_server(const string& pid) {
	return pg_scalar(direct.get(), "SELECT application_name FROM pg_stat_activity WHERE pid = " + (pid.empty() ? "0" : pid));
}

static json session(PGConnPtr& c) {
	return json::parse(run(c, "PROXYSQL INTERNAL SESSION"), nullptr, false);
}

static int locked_on(PGConnPtr& c) { return session(c).value("locked_on_hostgroup", -2); }

// The server logs every statement it runs (log_statement=all in the infra's postgresql.conf).
static long long log_end() {
	return pg_scalar_ll(direct.get(), string("SELECT size FROM pg_stat_file('") + PG_LOG + "')");
}

// How many times the server ran a SET or RESET of the name since `from`; -1 when the log cannot be read.
static int sets_in_log(long long from) {
	static int n = 0;
	const string marker = "log_marker_6982_" + std::to_string(++n);
	pg_exec_ok(direct.get(), "SELECT '" + marker + "'");
	// The log collector writes on its own time: what ran before the marker is written before it.
	const rc_t<string> log = wait_for_cond<string>([&] () -> rc_t<string> {
		const string text = pg_scalar(direct.get(), string("SELECT convert_from(pg_read_binary_file('") + PG_LOG + "', " +
			std::to_string(from) + ", 100000000), 'LATIN1')");
		return { text.find(marker) != string::npos ? 1 : 0, text };
	}, WAIT_US, POLL_US);
	if (from < 0 || log.first != 0) {
		diag("the marker did not reach the server's log");
		return -1;
	}
	static const std::regex set_re("(statement|execute [^:]*): *(SET|RESET|SELECT set_config)[^\n]*application_name", std::regex::icase);
	return std::distance(std::sregex_iterator(log.second.begin(), log.second.end(), set_re), std::sregex_iterator());
}

// ---- false: the name stays in ProxySQL ----

static void test_local_simple(const string& m) {
	const long long from = log_end();
	{
		PGConnPtr a = client("login_a");
		PGConnPtr b = client("");
		is(show(a), "login_a", m + "SHOW returns the login name");
		is(show(b), "", m + "SHOW is empty for a client that sent no name");
		run(a, "SET application_name TO 'it''s \\ (a)'");
		is(show(a), "it's \\ (a)", m + "SHOW returns the name that was SET");
		is(session(a)["client"]["conn"].value("application_name", "(none)"), "it's \\ (a)", m + "PROXYSQL INTERNAL SESSION shows it");
		is(show(b), "", m + "the other client does not see it");
		const string pid = pid_of(a);
		is(pid_of(b), pid, m + "both clients use one backend connection");
		is(name_on_server(pid), "proxysql", m + "PostgreSQL is not told the name");

		for (const char* reset : { "RESET application_name", "SET application_name TO DEFAULT", "RESET ALL", "DISCARD ALL" }) {
			run(a, "SET application_name TO 'x'");
			run(a, reset);
			is(show(a), "login_a", m + reset + " returns to the login name");
		}
		run(a, "SET application_name TO ''");
		is(show(a), "", m + "an empty name is a name");
		run(a, "SET application_name TO 'DEFAULT'");
		is(show(a), "DEFAULT", m + "the quoted 'DEFAULT' is a name");
		ok(locked_on(a) == -1, "%snone of it locks the session", m.c_str());
	}
	const int sent = sets_in_log(from);
	ok(sent == 0, "%sPostgreSQL ran no SET of the name (%d)", m.c_str(), sent);

	for (const char* sql : { "SET application_name TO 'm'; SELECT 1", "RESET application_name; SELECT 1", "SET application_name TO E'e'" }) {
		PGConnPtr c = client("login_c");
		const string r = run(c, sql);
		const int locked = locked_on(c);
		ok(r.compare(0, 3, "ERR") != 0 && locked == HG, "%sforwarded, and locks the session: %s (%s, locked on %d)",
			m.c_str(), sql, r.c_str(), locked);
	}
	{
		PGConnPtr next = client("");
		is(name_on_server(pid_of(next)), "proxysql", m + "the locked clients left no name for the next one");
	}
	PGConnPtr a = client("login_a");
	is(run(a, "RESET ALL; SELECT 1"), "1", m + "RESET ALL; SELECT 1 is not refused");
	ok(locked_on(a) == -1, "%sRESET ALL; SELECT 1 does not lock the session", m.c_str());
}

// ProxySQL reads set_config() only with ParserSQL on (pgsql-query_processor_parser).
static void test_local_set_config(const string& m) {
	pg_set_admin_var(admin.get(), "pgsql-query_processor_parser", "1");
	const long long from = log_end();
	PGConnPtr a = client("login_a");
	is(run(a, "SELECT set_config('application_name','cfg',false)"), "cfg", m + "set_config() returns the name");
	is(show(a), "cfg", m + "set_config() sets the name");
	ok(locked_on(a) == -1 && sets_in_log(from) == 0, "%sset_config() is answered by ProxySQL", m.c_str());
	pg_set_admin_var(admin.get(), "pgsql-query_processor_parser", "0");
}

static bool setup() {
	// The row of the server `direct` connects to.
	const string server = "hostname=" + sql_literal(cl.pgsql_server_host) + " AND port=" + std::to_string(cl.pgsql_server_port);
	string row = pg_scalar(admin.get(), "SELECT rowid FROM pgsql_servers WHERE " + server + " ORDER BY hostgroup_id LIMIT 1");
	if (row.empty()) row = pg_scalar(admin.get(), "SELECT rowid FROM pgsql_servers ORDER BY hostgroup_id LIMIT 1");
	return pg_exec_all(admin.get(), {
		"DELETE FROM pgsql_servers WHERE hostgroup_id=" + std::to_string(HG),
		"INSERT INTO pgsql_servers (hostgroup_id,hostname,port,max_connections,use_ssl) SELECT " + std::to_string(HG) +
			",hostname,port,1,use_ssl FROM pgsql_servers WHERE rowid=" + row,
		"LOAD PGSQL SERVERS TO RUNTIME",
		"UPDATE pgsql_query_rules SET active=0",
		"DELETE FROM pgsql_query_rules WHERE rule_id=" + std::to_string(HG),
		"INSERT INTO pgsql_query_rules (rule_id,active,match_digest,destination_hostgroup,apply) VALUES (" +
			std::to_string(HG) + ",1,'.'," + std::to_string(HG) + ",1)",
		"LOAD PGSQL QUERY RULES TO RUNTIME",
	});
}

int main(int, char**) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return exit_status();
	}
	plan(2 * 25);
	unsetenv("PGAPPNAME");   // libpq would send it for a client without a name

	admin = pg_create_connection(cl, ADMIN);
	direct = pg_connect_checked(pg_server_opts(cl), "PostgreSQL");
	if (!admin || !direct) BAIL_OUT("cannot connect to the admin interface or to PostgreSQL");
	if (!setup()) BAIL_OUT("cannot set up hostgroup %d", HG);
	pg_pool_cleanup_t cleanup(admin.get(), { HG });

	for (const bool native : { true, false }) {
		const string proto = native ? "native, " : "libpq, ";
		ok(set_mode(false, native), "%spgsql-forward_application_name=false", proto.c_str());
		test_local_simple(proto + "false: ");
		test_local_set_config(proto + "false: ");
	}
	return exit_status();
}
