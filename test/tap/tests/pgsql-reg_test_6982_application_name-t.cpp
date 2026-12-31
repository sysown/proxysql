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
#include <fstream>
#include <functional>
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
static const char* const CACHED = "/* cache_6982 */";   // a query rule caches the queries with this text
static const char* const PG_LOG = "/var/log/postgresql/postgresql.log";

static PGConnPtr admin(nullptr, &PQfinish);
static PGConnPtr direct(nullptr, &PQfinish);   // the PostgreSQL server itself

// ---- helpers ----

static void is(const string& got, const string& want, const string& what) {
	ok(got == want, "%s", what.c_str());
	if (got != want) diag("  got '%s', expected '%s'", got.c_str(), want.c_str());
}

static bool set_mode(bool forward, bool native) {
	bool good = pg_set_admin_var(admin.get(), "pgsql-forward_application_name", forward ? "1" : "0");
	good = pg_set_native_mode(admin.get(), native) && good;
	// Pooled connections keep the protocol they were opened with.
	return pg_pool_drain(admin.get(), HG) == 0 && good;
}

static string replaced(string text, const string& from, const string& to) {
	for (size_t at = 0; (at = text.find(from, at)) != string::npos; at += to.size()) text.replace(at, from.size(), to);
	return text;
}

// A client that logs in with `name`, or without an application_name when it is empty.
static PGConnPtr client(const string& name, const string& more = "") {
	pg_conn_opts_t o = pg_root_opts(cl).sslmode("disable").no_notices();
	const string quoted = replaced(replaced(name, "\\", "\\\\"), "'", "\\'");
	o.extra((name.empty() ? "" : "application_name='" + quoted + "' ") + more);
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

static string on_server(PGConnPtr& c) { return name_on_server(pid_of(c)); }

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
	static const std::regex set_re("LOG: *(statement|execute [^:]*): *(SET|RESET|SELECT set_config)[^\n]*application_name", std::regex::icase);
	return std::distance(std::sregex_iterator(log.second.begin(), log.second.end(), set_re), std::sregex_iterator());
}

// ---- extended-query frames, message by message ----

static void put(std::vector<uint8_t>& b, const string& text) { b.insert(b.end(), text.c_str(), text.c_str() + text.size() + 1); }
static void put16(std::vector<uint8_t>& b, int v) { b.push_back((v >> 8) & 0xff); b.push_back(v & 0xff); }

struct Raw {
	PgConnection c{ 10000 };
	string told;   // the last application_name ParameterStatus

	explicit Raw(const string& name, const char* user = cl.pgsql_root_username, const char* password = cl.pgsql_root_password) {
		c.setOptions("-c application_name=" + name);
		c.connect(cl.pgsql_host, cl.pgsql_port, cl.pgsql_root_username, user, password);
	}

	// What the client reads, without ParseComplete, BindComplete, notices and settings: DataRow as its first
	// value, CommandComplete as [tag], an error as !SQLSTATE, ReadyForQuery as Z and its state, else the type.
	static string text_of(char type, const std::vector<uint8_t>& b) {
		if (type == '1' || type == '2' || type == 'N' || type == 'S') return "";
		if (type == 'D') return string(b.begin() + 6, b.end());
		if (type == 'C') return "[" + string((const char*)b.data()) + "]";
		if (type == 'Z') return string("Z") + (char)b[0];
		if (type != 'E') return string(1, type);
		for (size_t i = 0; i < b.size() && b[i]; i += 1 + strlen((const char*)&b[i + 1]) + 1) {
			if (b[i] == 'C') return "!" + string((const char*)&b[i + 1]);
		}
		return "!";
	}

	void execute(const string& statement, bool describe = false) {
		std::vector<uint8_t> bind;
		put(bind, "");
		put(bind, statement);
		for (int i = 0; i < 3; i++) put16(bind, 0);
		c.sendMessage('B', bind);
		if (describe) c.sendMessage('D', { 'P', 0 });
		c.sendMessage('E', { 0, 0, 0, 0, 0 });
	}

	string replies(bool until_ready) {
		string got;
		auto add = [&got, this] (char type, const std::vector<uint8_t>& b) {
			static const string NAME("application_name");
			if (type == 'S' && NAME == (const char*)b.data()) told = (const char*)b.data() + NAME.size() + 1;
			const string t = text_of(type, b);
			if (t.empty() == false) got += (got.empty() ? "" : " ") + t;
		};
		if (until_ready == false) {
			for (const auto& m : c.readUntilQuiet(300)) add(m.first, m.second);
			return got;
		}
		char type = 0;
		std::vector<uint8_t> b;
		while (type != 'Z') {
			c.readMessage(type, b);
			add(type, b);
		}
		return got;
	}

	// Parse, Bind, Execute of each statement in one write, ended by a Sync or a Flush.
	string frame(const std::vector<string>& statements, bool sync = true) {
		c.beginBuffering();
		for (const string& sql : statements) {
			c.prepareStatement("", sql, false);
			execute("");
		}
		if (sync) c.sendSync(); else c.sendFlush();
		c.endBuffering();
		return replies(sync);
	}

	string query(const string& sql) { c.sendQuery(sql); return replies(true); }
	string show() { return frame({ "SHOW application_name" }); }
};

// ---- 0: the name stays in ProxySQL ----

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
		run(a, "SET application_name TO 123");
		is(show(a), "123", m + "a name written as a number");
		run(a, "SET application_name TO ''");
		is(show(a), "", m + "an empty name is a name");
		run(a, "SET application_name TO 'DEFAULT'");
		is(show(a), "DEFAULT", m + "the quoted 'DEFAULT' is a name");
		for (const char* sql : { "BEGIN", "SELECT 1", "SET application_name TO 'x'", "ROLLBACK", "SELECT 1" }) run(a, sql);
		is(show(a), "DEFAULT", m + "a ROLLBACK undoes the SET");
		ok(locked_on(a) == -1, "%snone of it locks the session", m.c_str());
	}
	const int sent = sets_in_log(from);
	ok(sent == 0, "%sPostgreSQL ran no SET of the name (%d)", m.c_str(), sent);

	for (const char* sql : { "SET application_name TO 'm'; SELECT 1", "RESET application_name; SELECT 1" }) {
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

// A value ProxySQL cannot read is refused as another setting's is: PostgreSQL, told a name ProxySQL does not know,
// would keep it for the next client.
static void test_unreadable(const string& m, bool forward, bool extended) {
	const string how = m + (extended ? "extended " : "simple ");
	PGConnPtr a = client("login_a");
	for (const char* value : { "E'e'", "$$e$$", "U&'e'", "-1", "1.5", "007" }) {
		const string sql = string("SET application_name TO ") + value;
		const string r = run(a, sql, extended);
		const string msg = string("invalid value for parameter \"application_name\": \"") + value + "\"";
		is(r, "ERR 22023", how + sql + " is refused");
		ok(strstr(PQerrorMessage(a.get()), msg.c_str()) != NULL, "%sthe error says: %s (%s)", how.c_str(), msg.c_str(), PQerrorMessage(a.get()));
	}
	std::fstream log;
	const int opened = open_file_and_seek_end(get_env("REGULAR_INFRA_DATADIR") + "/proxysql.log", log);
	run(a, "SET application_name TO $$x\n6982 forged line$$", extended);
	ok(opened == EXIT_SUCCESS && wait_for_log_match(log, ".*invalid value for parameter \"application_name\": \"\\$\\$x\\\\x0a6982 forged line\\$\\$\".*"),
		"%sa name with a newline is one line in the error log", how.c_str());
	is(show(a, extended), "login_a", how + "the refused SETs leave the name");
	ok(locked_on(a) == -1, "%sthe refused SETs do not lock the session", how.c_str());
	is(on_server(a), forward ? "login_a" : "proxysql", how + "the refused SETs leave the name on the server");

	PGConnPtr off = client("login_o", "options='-c standard_conforming_strings=off'");
	is(run(off, "SET application_name TO 'a\\\\b'", extended), "ERR 22023", how + "a backslash with standard_conforming_strings off is refused");
	is(show(off, extended), "login_o", how + "the refused backslash leaves the name");

	run(a, "BEGIN");
	run(a, "SET application_name TO E'e'", extended);
	is(run(a, "SELECT 1", extended), "ERR 25P02", how + "the refused SET aborts the transaction");
	run(a, "ROLLBACK");
	is(run(a, "SELECT 1", extended) + " " + show(a, extended), "1 login_a", how + "the session goes on after the ROLLBACK");
	if (extended) return;
	is(run(a, "SET application_name TO E'e'; SELECT 1"), "1", how + "in a query of several statements PostgreSQL reads it");
	ok(locked_on(a) == HG, "%s... and the session is locked", how.c_str());
}

// Issue #6982: the extended SET reached the pooled connection.
static void test_local_extended(const string& m) {
	const long long from = log_end();
	PGConnPtr a = client("login_a");
	PGConnPtr b = client("login_b");
	const string pid = pid_of(a);
	is(run(a, "SET application_name TO 'leaked_name'", true), "", m + "extended SET succeeds");
	is(show(a, true), "leaked_name", m + "extended SHOW returns the name that was SET");
	is(name_on_server(pid), "proxysql", m + "PostgreSQL is not told the name of an extended SET");
	is(run(b, "SELECT current_setting('application_name')"), "proxysql", m + "the next client on the connection does not get it");
	is(pid_of(b), pid, m + "the next client was on the same connection");
	for (const char* reset : { "RESET application_name", "SET application_name TO DEFAULT", "RESET ALL", "DISCARD ALL" }) {
		run(a, "SET application_name TO 'x'", true);
		run(a, reset, true);
		is(show(a, true), "login_a", m + "extended " + reset + " returns to the login name");
	}

	// Both clients' statements are one entry in ProxySQL's cache of prepared statements.
	for (PGconn* c : { a.get(), b.get() }) value_of(PQprepare(c, "s", "SET application_name TO 'same_text'", 0, NULL));
	is(value_of(PQexecPrepared(a.get(), "s", 0, NULL, NULL, NULL, 0)), "", m + "a prepared SET succeeds");
	is(show(a), "same_text", m + "a prepared SET sets the name");
	is(show(b), "login_b", m + "the client that only prepared it keeps its name");

	const int sent = sets_in_log(from);
	ok(sent == 0, "%sPostgreSQL ran no SET of the name, extended (%d)", m.c_str(), sent);

	// In an aborted transaction both go to PostgreSQL, which refuses them.
	run(a, "BEGIN");
	run(a, "SELECT 1/0");
	for (const bool extended : { false, true }) {
		const string how = m + (extended ? "extended " : "simple ");
		is(run(a, "SET application_name TO 'x'", extended), "ERR 25P02", how + "SET in an aborted transaction");
		is(show(a, extended), "ERR 25P02", how + "SHOW in an aborted transaction");
	}
	run(a, "ROLLBACK");
	is(show(a), "same_text", m + "the name after the aborted transaction");
	ok(locked_on(a) == -1 && locked_on(b) == -1, "%snone of it locks the session, extended", m.c_str());

	Raw r("login_r");
	is(r.frame({ "SELECT 1", "SET application_name TO 'p'", "SHOW application_name" }),
		"1 [SELECT 1] [SET] p [SHOW] ZI", m + "a SET and a SHOW in a pipeline");
	r.c.prepareStatement("show", "SHOW application_name", false);
	r.c.sendMessage('D', { 'S', 's', 'h', 'o', 'w', 0 });
	r.c.sendSync();
	is(r.replies(true), "t T ZI", m + "Describe of a prepared SHOW");
	r.execute("show");
	r.c.sendSync();
	is(r.replies(true), "p [SHOW] ZI", m + "Execute of a described SHOW sends no RowDescription");
	r.c.prepareStatement("set", "SET application_name TO 'd'", false);
	r.execute("set", true);
	r.c.sendSync();
	is(r.replies(true), "n [SET] ZI", m + "Describe of a SET's portal");
	r.execute("show", true);
	r.c.sendSync();
	is(r.replies(true), "T d [SHOW] ZI", m + "Describe of a SHOW's portal");
}

// The statements before a Sync are one transaction: an error undoes the SETs before it.
static void test_local_implicit_txn(const string& m, bool native) {
	struct Case {
		std::vector<string> frame;
		string reply;
		string name;
	};
	const string x = "SET application_name TO 'x'";
	const std::vector<Case> cases = {
		{ { x, "SELECT 1/0" }, "[SET] !22012 ZI", "before" },
		{ { "INSERT INTO reg_test_6982 VALUES (1)", x, "SELECT 1/0" }, "[INSERT 0 1] [SET] !22012 ZI", "before" },
		{ { x, "SET TimeZone TO 'bad'" }, "[SET] !22023 ZI", "before" },
		{ { x, "SET application_name TO E'e'" }, "[SET] !22023 ZI", "before" },
		{ { "RESET application_name", "SELECT 1/0" }, "[RESET] !22012 ZI", "before" },
		{ { x, "SELECT 1" }, "[SET] 1 [SELECT 1] ZI", "x" },
		{ { "SELECT 1", x }, "1 [SELECT 1] [SET] ZI", "x" },
		{ { "SET application_name TO 'y'", x }, "[SET] [SET] ZI", "x" },
		{ { x }, "[SET] ZI", "x" },
	};
	Raw r("login_r");
	for (const Case& c : cases) {
		string what = m;
		for (const string& sql : c.frame) what += "[" + sql + "]";
		r.frame({ "SET application_name TO 'before'" });
		is(r.frame(c.frame), c.reply, what + " replies");
		is(r.show(), c.name + " [SHOW] ZI", what + " name after it");
		r.frame({ "SELECT 1/0" });
		is(r.show(), c.name + " [SHOW] ZI", what + " name after a later error");
		is(r.told, c.name, what + " ParameterStatus after it");
	}
	is(pg_scalar(direct.get(), "SELECT count(*) FROM reg_test_6982"), "0", m + "the failed frame inserted no row");

	r.frame({ "SET application_name TO 'before'" });
	is(r.frame({ x }, false), "[SET]", m + "a SET ended by a Flush");
	is(r.frame({ "SELECT 1/0" }), "!22012 ZI", m + "an error after the Flush");
	is(r.show(), "before [SHOW] ZI", m + "the error after the Flush undoes the SET");
	r.frame({ x }, false);
	is(r.frame({}), "ZI", m + "a Sync after the Flush");
	r.frame({ "SELECT 1/0" });
	is(r.show(), "x [SHOW] ZI", m + "the Sync after the Flush keeps the SET");

	// A simple Query ends the transaction too, also one that ProxySQL answers.
	r.frame({ "SET application_name TO 'before'" });
	r.frame({ x }, false);
	is(r.query("SHOW application_name"), "T x [SHOW] ZI", m + "a simple SHOW after the Flush");
	r.query("SELECT 1/0");
	is(r.show(), "x [SHOW] ZI", m + "the simple SHOW after the Flush keeps the SET");

	// An error of ProxySQL's own: no connection knows the statement.
	r.frame({ "SET application_name TO 'before'" });
	r.c.prepareStatement("", x, false);
	r.execute("");
	r.execute("no_such_statement");
	r.c.sendSync();
	is(r.replies(true), "[SET] !26000 ZI", m + "a statement ProxySQL refuses after a SET");
	is(r.show(), "before [SHOW] ZI", m + "the refused statement undoes the SET");

	// The Parse of a text no client has prepared goes to PostgreSQL: the Flush finds the connection in use.
	const string unseen = m.substr(0, 3) + std::to_string(time(nullptr));
	r.frame({ "SET application_name TO 'before'" });
	is(r.frame({ "SET application_name TO '" + unseen + "a'" }, false), "[SET]", m + "a SET of a new text ended by a Flush");
	is(r.frame({ "SELECT 1/0" }), "!22012 ZI", m + "an error after that Flush");
	is(r.show(), "before [SHOW] ZI", m + "the error after that Flush undoes the SET");
	is(r.frame({ "SET application_name TO '" + unseen + "b'" }, false), "[SET]", m + "another SET of a new text ended by a Flush");
	is(r.frame({}), "ZI", m + "a Sync after that Flush");
	is(r.show(), unseen + "b [SHOW] ZI", m + "the Sync after that Flush keeps the SET");

	// Nothing of the frame was on the lost connection, so the query is run again on a new one. Over libpq
	// ProxySQL never runs an extended query again.
	if (native) {
		r.frame({ "SET application_name TO 'before'" });
		r.query("SELECT 1");
		is(pg_scalar(direct.get(), "SELECT bool_or(pg_terminate_backend(pid, 5000)) FROM pg_stat_activity WHERE application_name = 'proxysql' "
			"AND query = 'SELECT 1'"), "t", m + "the pooled connection is ended");
		is(r.frame({ x, "SELECT 1" }), "[SET] 1 [SELECT 1] ZI", m + "a SET and a query that is run again");
		is(r.show(), "x [SHOW] ZI", m + "the SET before a query that is run again stays");
	}

	r.frame({ "SET application_name TO 'before'" });
	is(r.frame({ x, "BEGIN" }), "[SET] [BEGIN] ZT", m + "a SET before a BEGIN in the same frame");
	r.query("ROLLBACK");
	is(r.show(), "before [SHOW] ZI", m + "the ROLLBACK undoes the SET before the BEGIN");

	// ProxySQL sends the client's settings before the SELECT, and PostgreSQL refuses this one: no superuser.
	Raw u("login_u", cl.pgsql_username, cl.pgsql_password);
	u.c.prepareStatement("set", x, false);
	u.c.prepareStatement("one", "SELECT 1", false);
	u.c.sendSync();
	u.replies(true);
	u.query("SET allow_in_place_tablespaces TO on");
	u.execute("set");
	u.execute("one");
	u.c.sendSync();
	is(u.replies(true), "[SET] !42501 ZI", m + "a SET and a query whose settings PostgreSQL refuses");
	u.query("RESET allow_in_place_tablespaces");
	is(u.show(), "login_u [SHOW] ZI", m + "the refused settings undo the SET");

	// The temporary table keeps the connection; the zone below is not sent to it yet when the frame fails.
	r.query("CREATE TEMP TABLE reg_test_6982_pin (i int)");
	r.query("SET TimeZone TO 'Asia/Tokyo'");
	is(r.frame({ x, "SET TimeZone TO 'bad'" }), "[SET] !22023 ZI", m + "an error while a connection is kept");
	is(r.query("SELECT current_setting('TimeZone')"), "T Asia/Tokyo [SELECT 1] ZI", m + "the zone set before it still reaches PostgreSQL");
}

// ProxySQL reads set_config() only with ParserSQL on (pgsql-query_processor_parser).
static void test_local_set_config(const string& m) {
	pg_set_admin_var(admin.get(), "pgsql-query_processor_parser", "1");
	const long long from = log_end();
	PGConnPtr a = client("login_a");
	is(run(a, "SELECT set_config('application_name','cfg',false)"), "cfg", m + "set_config() returns the name");
	is(show(a), "cfg", m + "set_config() sets the name");
	ok(locked_on(a) == -1 && sets_in_log(from) == 0, "%sset_config() is answered by ProxySQL", m.c_str());
	is(run(a, "SELECT set_config('application_name','ext',false)", true), "ext", m + "extended set_config() returns the name");
	ok(locked_on(a) == HG, "%sextended set_config() locks the session", m.c_str());
	pg_set_admin_var(admin.get(), "pgsql-query_processor_parser", "0");
}

// ---- both: the client is told the name that SHOW returns ----

static void test_parameter_status(const string& m, bool extended) {
	auto told_and_shown = [&] (PGConnPtr& c, const string& want, const string& what) {
		const char* told = PQparameterStatus(c.get(), "application_name");
		is((told ? told : "<none>") + (" / " + show(c, extended)), want + " / " + want, m + "ParameterStatus and SHOW " + what);
	};
	const std::vector<std::pair<std::vector<string>, string>> steps = {
		{ { "SET application_name TO 'one'" }, "one" },
		{ { "BEGIN", "SET application_name TO 'two'", "SAVEPOINT s", "SET application_name TO 'three'" }, "three" },
		{ { "ROLLBACK TO s" }, "two" },
		{ { "ROLLBACK" }, "one" },
		{ { "RESET application_name" }, "login_a" },
		{ { "SET application_name TO 'x'", "RESET ALL" }, "login_a" },
		{ { "SET application_name TO 'x'", "DISCARD ALL" }, "login_a" },
	};
	PGConnPtr a = client("login_a");
	for (const auto& step : steps) {
		for (const string& sql : step.first) run(a, sql, extended);
		told_and_shown(a, step.second, "after " + step.first.back());
	}
	PGConnPtr c = client("");
	told_and_shown(c, "", "of a client without a name");
	run(c, "SET application_name TO 'x'", extended);
	run(c, "RESET application_name", extended);
	told_and_shown(c, "", "of a client without a name after RESET");
}

// ---- 1: PostgreSQL has the name of the client it works for ----

static void test_forward(const string& m, bool extended) {
	PGConnPtr a = client("login_a");
	PGConnPtr b = client("login_b");
	PGConnPtr c = client("");
	const string pid = pid_of(a);
	is(name_on_server(pid), "login_a", m + "the login name of the first client");
	is(on_server(b), "login_b", m + "the login name of the second client");
	is(on_server(c), "", m + "a client without a name has an empty one, not another's");
	{
		PGConnPtr d = client("");
		const long long from = log_end();
		for (int i = 0; i < 4; i++) run(i % 2 ? c : d, "SELECT 1", extended);
		const int sent = sets_in_log(from);
		ok(sent == 0, "%sbetween clients without a name PostgreSQL runs no SET of it (%d)", m.c_str(), sent);
	}
	ok(pid_of(b) == pid && pid_of(c) == pid, "%sthe three shared one connection", m.c_str());

	std::vector<std::pair<string, string>> statements = {
		{ "SET application_name TO 'one'", "one" },
		{ "RESET application_name", "login_a" },
		{ "SET application_name = 'two'", "two" },
		{ "SET application_name TO DEFAULT", "login_a" },
		{ "SET application_name TO 'three'", "three" },
		{ "RESET ALL", "login_a" },
		{ "SET application_name TO 'four'", "four" },
		{ "SET application_name TO 456", "456" },
		{ "DISCARD ALL", "login_a" },
	};
	if (extended == false) {
		statements.push_back({ "SET application_name TO 'm'; SELECT 1", "m" });
		statements.push_back({ "RESET ALL; SELECT 1", "login_a" });
		statements.push_back({ "SELECT 1; SET application_name TO 'n'", "n" });
		statements.push_back({ "RESET application_name; SELECT 1", "login_a" });
	}
	for (const auto& s : statements) {
		const string r = run(a, s.first, extended);
		is(on_server(a), s.second, m + s.first + ": the name on the server" + (r.compare(0, 3, "ERR") == 0 ? " (" + r + ")" : ""));
		is(show(a, extended), s.second, m + s.first + ": SHOW");
	}
	run(a, "SET application_name TO 'last'", extended);
	is(on_server(b), "login_b", m + "the other client still has its login name");
	is(on_server(c), "", m + "the client without a name still has none");
	is(on_server(a), "last", m + "the first client gets its name back");

	// The same text sent to PostgreSQL directly says what each name must become.
	const string x63(63, 'x');
	for (const string& name : { string("it's"), string("a\\b"), string("(select 1)"), string("@x"), string("CONCAT('a')"), string("\xc3\xa9"),
		x63, x63 + "x", string("x'; CREATE TABLE inj_6982(); --"), string("") }) {
		const string sql = "SET application_name TO '" + replaced(name, "'", "''") + "'";
		pg_exec_ok(direct.get(), sql.c_str());
		const string want = pg_scalar(direct.get(), "SHOW application_name");
		const string set = run(a, sql, extended);
		is(set + on_server(a), want, m + "name on the server after " + sql);
		is(show(a, extended), want, m + "SHOW after " + sql);
		if (extended || name.empty()) continue;
		// ProxySQL's SET must hold with the client's standard_conforming_strings off too.
		PGConnPtr login = client(name, "options='-c standard_conforming_strings=off'");
		is(on_server(login), want, m + "name on the server after a login with it: " + name);
	}
	pg_exec_ok(direct.get(), "RESET application_name");
	is(pg_scalar(direct.get(), "SELECT to_regclass('inj_6982') IS NULL"), "t", m + "no name was run as SQL");
	ok(locked_on(a) == -1 && locked_on(b) == -1 && locked_on(c) == -1, "%snone of it locks a session", m.c_str());
}

// The name in extended-query frames. What may follow a reset in its own frame: test_after_reset().
static void test_forward_frames(const string& m) {
	PGConnPtr b = client("login_b");
	Raw r("login_r");
	is(r.frame({ "SET application_name TO 'p'", "SELECT current_setting('application_name')" }), "[SET] p [SELECT 1] ZI",
		m + "a statement after a SET in its frame has the name");
	is(r.show(), "p [SHOW] ZI", m + "the name after the frame");
	is(r.frame({ "RESET ALL" }), "[RESET] ZI", m + "a RESET ALL");
	is(r.frame({ "SELECT current_setting('application_name')" }), "login_r [SELECT 1] ZI", m + "the login name is back after the frame");
	is(r.frame({ "SET application_name TO 'x'", "SELECT 1/0" }), "[SET] !22012 ZI", m + "an error after a SET in its frame");
	is(r.show(), "login_r [SHOW] ZI", m + "the error undoes the SET");
	is(on_server(b), "login_b", m + "the other client has its own name after the frames");

	PGConnPtr a = client("login_a");
	run(a, "SET application_name TO 'copier'");
	PGResultPtr copy(PQexec(a.get(), "COPY reg_test_6982 FROM STDIN"), &PQclear);
	const bool sent = PQresultStatus(copy.get()) == PGRES_COPY_IN && PQputCopyData(a.get(), "1\n", 2) == 1 && PQputCopyEnd(a.get(), NULL) == 1;
	const string done = value_of(PQgetResult(a.get()));
	while (PGresult* rest = PQgetResult(a.get())) PQclear(rest);
	ok(sent && done == "", "%sCOPY FROM STDIN after a SET (%s)", m.c_str(), done.c_str());
	is(on_server(a), "copier", m + "the name after a COPY");
	is(on_server(b), "login_b", m + "the other client's name after a COPY");
	pg_exec_ok(direct.get(), "TRUNCATE reg_test_6982");

	// The name is not the only login setting a DISCARD ALL must send again.
	PGConnPtr d = client("login_d", "options='-c extra_float_digits=2'");
	run(d, "DISCARD ALL");
	is(run(d, "SELECT current_setting('extra_float_digits')"), "2", m + "DISCARD ALL returns to another login setting");
}

// A connection is opened with the name of the client that needs it. A RESET that PostgreSQL runs itself goes back to that.
static void test_forward_start(const string& m) {
	auto name_at_open = [&m] (PGConnPtr& c) {
		if (pg_pool_drain(admin.get(), HG) != 0) diag("%sthe pool is not empty", m.c_str());
		return run(c, "SELECT current_setting('application_name')");
	};
	{
		// Connected before the role is changed: client() can bail out, and nothing else puts the role back.
		const string names[] = { "", "login_n", "it's \\ a\\' -c x=y" };
		PGConnPtr clients[] = { client(names[0]), client(names[1]), client(names[2]) };
		// What PostgreSQL starts with when it is sent no name.
		const string role = string("ALTER ROLE \"") + cl.pgsql_root_username + "\" ";
		if (!pg_exec_ok(direct.get(), role + "SET application_name TO 'role_name'")) BAIL_OUT("cannot give the role a default name");
		for (size_t i = 0; i < 3; i++) {
			const long long from = log_end();
			is(name_at_open(clients[i]), names[i], m + "a new connection has the client's name: '" + names[i] + "'");
			const int sent = sets_in_log(from);
			ok(sent == 0, "%sit needed no SET of the name (%d)", m.c_str(), sent);
		}
		pg_exec_ok(direct.get(), role + "RESET application_name");
	}
	{
		PGConnPtr o = client("opener");
		name_at_open(o);
	}
	for (const char* reset : { "RESET application_name", "RESET ALL" }) {
		PGConnPtr l = client("login_l");
		run(l, "SET work_mem TO '8MB'");   // not tracked: the session locks
		run(l, reset);
		is(show(l) + "|" + std::to_string(locked_on(l)), "opener|" + std::to_string(HG), m + reset + " in a locked session");
	}
	{
		const long long from = log_end();
		PGConnPtr n = client("opener");
		is(on_server(n), "opener", m + "the name after a locked session");
		const int sent = sets_in_log(from);
		ok(sent == 0, "%sa connection that was reset is known to have its opener's name (%d)", m.c_str(), sent);
	}
}

// A reset puts back the value the server's connection was opened with. Where that is another client's, what follows
// in the same message is refused, for the name as for TimeZone, and the client's own value is back afterwards.
static void test_after_reset(const string& m) {
	struct Case {
		string what, want;
		std::function<string(Raw&, const string&)> run;
	};
	const string POOL_RESET = "SET SESSION AUTHORIZATION DEFAULT;RESET ALL;CLOSE ALL;UNLISTEN *;SELECT pg_advisory_unlock_all()";
	const std::vector<Case> cases = {
		{ "[RESET ALL, SELECT 1]", "[RESET] !0A000 ZI", [] (Raw& r, const string&) { return r.frame({ "RESET ALL", "SELECT 1" }); } },
		{ "[RESET x, SHOW x]", "[RESET] !0A000 ZI", [] (Raw& r, const string& x) { return r.frame({ "RESET " + x, "SHOW " + x }); } },
		{ "[SET x TO DEFAULT, SELECT 1]", "[SET] !0A000 ZI", [] (Raw& r, const string& x) { return r.frame({ "SET " + x + " TO DEFAULT", "SELECT 1" }); } },
		{ "[RESET ALL, Flush], then a simple SET", "[RESET] !0A000 ZI", [] (Raw& r, const string&) {
			const string first = r.frame({ "RESET ALL" }, false);
			return first + " " + r.query("SET DateStyle TO 'ISO, DMY'");
		} },
		{ "[RESET ALL, SAVEPOINT s] in a transaction", "[BEGIN] ZT [RESET] !0A000 ZE !25P02 ZE [ROLLBACK] ZI", [] (Raw& r, const string&) {
			string all = r.query("BEGIN");
			all += " " + r.frame({ "RESET ALL", "SAVEPOINT s" });
			all += " " + r.query("SELECT 1");
			return all + " " + r.query("ROLLBACK");
		} },
		{ "RESET ALL; SELECT 1", "!0A000 ZI", [] (Raw& r, const string&) { return r.query("RESET ALL; SELECT 1"); } },
		{ "RESET x; SHOW x", "!0A000 ZI", [] (Raw& r, const string& x) { return r.query("RESET " + x + "; SHOW " + x); } },
		{ "BEGIN; RESET ALL; COMMIT", "!0A000 ZI", [] (Raw& r, const string&) { return r.query("BEGIN; RESET ALL; COMMIT"); } },
		{ "[RESET ALL]", "[RESET] ZI", [] (Raw& r, const string&) { return r.frame({ "RESET ALL" }); } },
		{ "[RESET x, RESET ALL]", "[RESET] [RESET] ZI", [] (Raw& r, const string& x) { return r.frame({ "RESET " + x, "RESET ALL" }); } },
		{ "a driver's pool reset", "[SET] [RESET] [CLOSE CURSOR ALL] [UNLISTEN] T [SELECT 1] ZI", [&POOL_RESET] (Raw& r, const string&) { return r.query(POOL_RESET); } },
	};
	struct Setting { string name, opener, login, value; };   // the clients' application_name and options, the value
	for (const Setting& x : { Setting { "TimeZone", "same -c TimeZone=Asia/Tokyo", "same -c TimeZone=Europe/Paris", "Europe/Paris" },
		Setting { "application_name", "opener", "login_r", "login_r" } }) {
		for (const Case& c : cases) {
			if (pg_pool_drain(admin.get(), HG) != 0) diag("%sthe pool is not empty", m.c_str());
			{ Raw o(x.opener); o.query("SELECT 1"); }
			Raw r(x.login);
			is(c.run(r, x.name), c.want, m + x.name + " differs, " + c.what);
			is(r.frame({ "SELECT current_setting('" + x.name + "')" }), x.value + " [SELECT 1] ZI", m + x.name + " after " + c.what);
		}
	}
	// On a connection opened with the client's own name nothing is refused.
	if (pg_pool_drain(admin.get(), HG) != 0) diag("%sthe pool is not empty", m.c_str());
	Raw r("login_r");
	r.query("SELECT 1");
	r.query("SET application_name TO 'x'");
	is(r.frame({ "RESET ALL", "SHOW application_name" }), "[RESET] login_r [SHOW] ZI", m + "its own connection, [RESET ALL, SHOW]");
	r.query("SET application_name TO 'x'");
	is(r.query("RESET application_name; SHOW application_name"), "[RESET] T login_r [SHOW] ZI", m + "its own connection, RESET; SHOW");
}

// ProxySQL does not look at a fast_forward session's queries: it has the name its connection was opened with.
static void test_fast_forward(const string& m, const string& want) {
	auto fast_forward = [] (int on) {
		pg_exec_ok(admin.get(), "UPDATE pgsql_users SET fast_forward=" + std::to_string(on) + " WHERE username=" + sql_literal(cl.pgsql_root_username));
		pg_exec_ok(admin.get(), "LOAD PGSQL USERS TO RUNTIME");
	};
	fast_forward(1);
	{
		PGConnPtr f = client("login_f");
		is(run(f, "SELECT current_setting('application_name')"), want, m + "the name of a fast_forward session on the server");
	}
	fast_forward(0);
}

static void test_forward_set_config(const string& m) {
	pg_set_admin_var(admin.get(), "pgsql-query_processor_parser", "1");
	PGConnPtr a = client("login_a");
	PGConnPtr b = client("login_b");
	for (const bool extended : { false, true }) {
		const string how = m + (extended ? "extended " : "simple "), name = extended ? "ext" : "cfg";
		is(run(a, "SELECT set_config('application_name','" + name + "',false)", extended), name, how + "set_config() returns the name");
		is(on_server(a), name, how + "set_config() sets the name on the server");
		is(show(a, extended), name, how + "SHOW after set_config()");
		is(on_server(b), "login_b", how + "set_config() leaves the other client's name alone");
	}
	ok(locked_on(a) == -1, "%sset_config() does not lock the session", m.c_str());
	const char* value = "param";
	is(value_of(PQexecParams(a.get(), "SELECT set_config('application_name',$1,false)", 1, NULL, &value, NULL, NULL, 0)), "param",
		m + "set_config() with a parameter returns the name");
	ok(locked_on(a) == HG, "%sset_config() with a parameter locks the session", m.c_str());
	pg_set_admin_var(admin.get(), "pgsql-query_processor_parser", "0");
}

// ---- both: the name does not split the query cache ----

static void test_query_cache(const string& m, bool extended) {
	const string q = string("SELECT clock_timestamp() ") + CACHED;
	pg_exec_ok(admin.get(), "PROXYSQL FLUSH PGSQL QUERY CACHE");
	PGConnPtr a = client("login_a");
	PGConnPtr b = client("login_b");
	for (PGconn* c : { a.get(), b.get() }) value_of(PQprepare(c, "q", q.c_str(), 0, NULL));
	// The cache serves an extended Execute only of a statement prepared before its frame.
	auto cached = [&] (PGConnPtr& c) { return extended ? value_of(PQexecPrepared(c.get(), "q", 0, NULL, NULL, NULL, 0)) : run(c, q); };
	const string first = cached(a);
	is(cached(b), first, m + "clients with different names share a cached result");
	run(a, "SET application_name TO 'x'");
	is(cached(a), first, m + "a SET of the name does not hide it");
	run(b, "SET TimeZone TO 'Asia/Tokyo'");
	const string other = cached(b);
	ok(other != first && other.compare(0, 3, "ERR") != 0, "%sanother TimeZone does (%s, %s)", m.c_str(), first.c_str(), other.c_str());
	pg_exec_ok(admin.get(), "PROXYSQL FLUSH PGSQL QUERY CACHE");   // the harness does not empty it
}

// ---- pgsql-forward_application_name changes while clients are connected ----

static void forward(bool on) {
	pg_set_admin_var(admin.get(), "pgsql-forward_application_name", on ? "1" : "0");
}

// A value that is not 0 or 1 is refused, not read as 0.
static void test_values(const string& m) {
	forward(true);
	for (const char* value : { "true", "false", "2", "-1", "", "1x" }) {
		pg_set_admin_var(admin.get(), "pgsql-forward_application_name", value);
		is(pg_scalar(admin.get(), "SELECT variable_value FROM runtime_global_variables WHERE variable_name='pgsql-forward_application_name'"), "1",
			m + "the value '" + value + "' is refused");
	}
}

static void test_runtime_change(const string& m) {
	if (pg_pool_drain(admin.get(), HG) != 0) diag("%sthe pool is not empty", m.c_str());
	PGConnPtr a = client("login_a");
	PGConnPtr b = client("login_b");
	const string pid = pid_of(a);
	is(name_on_server(pid), "login_a", m + "before the change the server has the name");

	forward(false);
	const long long from = log_end();
	run(b, "SELECT 1");
	is(name_on_server(pid), "proxysql", m + "1 to 0: the old name is taken off the connection");
	is(show(a) + " " + show(b), "login_a login_b", m + "1 to 0: each client keeps its name");
	PGConnPtr n = client("");
	run(a, "SET application_name TO 'x'");
	for (int i = 0; i < 10; i++) run(i % 2 ? a : b, "SELECT 1", i % 4 > 1);
	const int sent = sets_in_log(from);
	ok(sent == 1, "%s1 to 0: one SET of the name in all, the cleanup (%d)", m.c_str(), sent);
	is(show(a), "x", m + "1 to 0: a SET is kept");
	{
		// The connection was opened with login_a, and a RESET ALL that PostgreSQL runs brings that back.
		Raw r("login_r");
		is(r.frame({ "RESET ALL" }, false), "[RESET]", m + "1 to 0: a RESET ALL ended by a Flush");
		is(r.frame({ "SELECT current_setting('application_name')" }), "login_a [SELECT 1] ZI", m + "1 to 0: the rest of its group runs");
		is(r.frame({ "SELECT current_setting('application_name')" }), "proxysql [SELECT 1] ZI", m + "1 to 0: the old name is taken off again");
	}

	forward(true);
	is(on_server(a), "x", m + "0 to 1: the next query brings the name");
	is(on_server(b), "login_b", m + "0 to 1: and the other client's");
	is(on_server(n), "", m + "0 to 1: and the empty one of a client without a name");

	// A transaction ends in the mode it began in.
	run(a, "RESET application_name");
	run(a, "BEGIN");
	run(a, "SELECT 1");
	forward(false);
	is(on_server(a), "login_a", m + "1 to 0 in a transaction: the name stays until its end");
	run(a, "SET application_name TO 'in_txn'");
	is(on_server(a), "in_txn", m + "1 to 0 in a transaction: a SET is still sent");
	run(a, "ROLLBACK");
	is(run(b, "SELECT current_setting('application_name')"), "proxysql", m + "after its ROLLBACK the next client gets no name");
	is(show(a), "login_a", m + "after its ROLLBACK the client has the name from before it");
	is(on_server(a), "proxysql", m + "after its ROLLBACK the server is not told it");

	// So does a group of extended messages: its connection holds work, so the name waits for the Sync.
	forward(true);
	{
		Raw r("login_r");
		is(r.frame({ "SET application_name TO 'f'", "INSERT INTO reg_test_6982 VALUES (1)" }, false), "[SET] [INSERT 0 1]", m + "a group open at the change");
		forward(false);
		is(r.frame({ "SELECT current_setting('application_name')" }), "f [SELECT 1] ZI", m + "1 to 0 in a group: the rest of it runs");
		is(r.frame({ "SELECT current_setting('application_name')" }), "proxysql [SELECT 1] ZI", m + "1 to 0 in a group: the name is off after it");
		is(r.show(), "f [SHOW] ZI", m + "1 to 0 in a group: the client keeps its name");
		// One that ProxySQL answered so far: brought to a connection now, the name would stay there after the error.
		is(r.frame({ "SET application_name TO 'undone'" }, false), "[SET]", m + "a local group open at the change");
		forward(true);
		is(r.frame({ "SELECT 1/0" }), "!22012 ZI", m + "0 to 1 in a group: an error in the rest of it");
		is(r.frame({ "SELECT current_setting('application_name')" }), "f [SELECT 1] ZI", m + "0 to 1 in a group: the error undoes the SET");
	}
	pg_exec_ok(direct.get(), "TRUNCATE reg_test_6982");

	forward(true);
	run(a, "SET work_mem TO '1MB'");
	ok(locked_on(a) == HG, "%sa SET of an untracked setting locks the session", m.c_str());
	forward(false);
	is(on_server(a), "login_a", m + "1 to 0 in a locked session: the server keeps the name");
	run(a, "SET application_name TO 'raw'");
	is(on_server(a), "raw", m + "1 to 0 in a locked session: PostgreSQL runs its SET");
	is(show(a), "raw", m + "1 to 0 in a locked session: and answers its SHOW");
}

// The name on the server is not the client's when the transaction fails. A SET sent before the client's ROLLBACK
// would be refused, and the ROLLBACK with it.
static void test_failed_txn(const string& m, bool on) {
	// Whether the statements are extended, and whether the ROLLBACK is.
	for (const auto& [extended, rollback_extended] : { std::pair(false, false), std::pair(true, false), std::pair(true, true) }) {
		const string how = m + (extended ? "extended, " : "simple, ") + (rollback_extended ? "extended " : "simple ");
		forward(true);
		if (pg_pool_drain(admin.get(), HG) != 0) diag("%sthe pool is not empty", how.c_str());
		{ PGConnPtr o = client("opener"); run(o, "SELECT 1"); }
		forward(on);
		Raw r("login_r");
		auto rollback = [&, ext = rollback_extended] (const string& sql) { return ext ? r.frame({ sql }) : r.query(sql); };
		auto send = [&, extended = extended] (const std::vector<string>& statements) {
			if (extended) return r.frame(statements);
			string all;
			for (const string& sql : statements) all += (all.empty() ? "" : "; ") + sql;
			return r.query(all);
		};
		// With 1, only another reset may follow a reset in its frame, and a pool cleanup in its simple Query.
		const string failing = on == false ? "SELECT 1/0" : extended ? "RESET nosuch_6982" : "CLOSE nosuch_6982";
		const string error = on == false ? "!22012" : extended ? "!42704" : "!34000";
		send({ "BEGIN" });
		is(send({ "RESET ALL", failing }), "[RESET] " + error + " ZE", how + "an error after a RESET ALL in a transaction");
		is(rollback("ROLLBACK"), "[ROLLBACK] ZI", how + "ROLLBACK after it");
		send({ "BEGIN" });
		send({ "SELECT 1" });
		string savepoint = on ? send({ "RESET ALL" }) + " " : "";
		savepoint += on ? send({ "SAVEPOINT s" }) : send({ "RESET ALL", "SAVEPOINT s" });
		is(savepoint, on ? "[RESET] ZT [SAVEPOINT] ZT" : "[RESET] [SAVEPOINT] ZT", how + "a savepoint after a RESET ALL");
		send({ "SELECT 1" });
		send({ "RESET ALL", failing });
		is(rollback("ROLLBACK TO s"), "[ROLLBACK] ZT", how + "ROLLBACK TO s after an error");
		is(r.frame({ "SELECT current_setting('application_name')" }), string(on ? "login_r" : "proxysql") + " [SELECT 1] ZT", how + "the name after ROLLBACK TO s");
		is(send({ "COMMIT" }), "[COMMIT] ZI", how + "the transaction is kept");
	}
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
		"DELETE FROM pgsql_query_rules WHERE rule_id IN (" + std::to_string(HG - 1) + "," + std::to_string(HG) + ")",
		"INSERT INTO pgsql_query_rules (rule_id,active,match_pattern,destination_hostgroup,cache_ttl,apply) VALUES (" +
			std::to_string(HG - 1) + ",1,'cache_6982'," + std::to_string(HG) + ",60000,1)",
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
	plan(2 * (26 + 2 + 22 + 42 + 1 + 72 + 51 + 11 + 11 + 8 + 4 * 9 + 4 * 3 + 24 + 2 * (21 + 19) + 10 + 3 + 2 + 2 * 18 + 4 + 6 + 2 * 2 * 11 + 2) + 3);
	unsetenv("PGAPPNAME");   // libpq would send it for a client without a name

	admin = pg_create_connection(cl, ADMIN);
	direct = pg_connect_checked(pg_server_opts(cl), "PostgreSQL");
	if (!admin || !direct) BAIL_OUT("cannot connect to the admin interface or to PostgreSQL");
	if (!setup()) BAIL_OUT("cannot set up hostgroup %d", HG);
	pg_exec_ok(direct.get(), "DROP TABLE IF EXISTS reg_test_6982");
	pg_exec_ok(direct.get(), "CREATE TABLE reg_test_6982 (i int)");
	pg_pool_cleanup_t cleanup(admin.get(), { HG });

	for (const bool native : { true, false }) {
		const string proto = native ? "native, " : "libpq, ";
		ok(set_mode(false, native), "%spgsql-forward_application_name=0", proto.c_str());
		test_local_simple(proto + "0: ");
		test_local_set_config(proto + "0: ");
		test_local_extended(proto + "0: ");
		test_unreadable(proto + "0: ", false, false);
		test_unreadable(proto + "0: ", false, true);
		test_local_implicit_txn(proto + "0: ", native);
		test_fast_forward(proto + "0: ", "proxysql");
		test_parameter_status(proto + "0, simple: ", false);
		test_parameter_status(proto + "0, extended: ", true);
		test_query_cache(proto + "0, simple: ", false);
		test_query_cache(proto + "0, extended: ", true);

		ok(set_mode(true, native), "%spgsql-forward_application_name=1", proto.c_str());
		test_forward(proto + "1, simple: ", false);
		test_forward(proto + "1, extended: ", true);
		test_unreadable(proto + "1: ", true, false);
		test_unreadable(proto + "1: ", true, true);
		test_forward_frames(proto + "1: ");
		test_forward_start(proto + "1: ");
		test_after_reset(proto + "1: ");
		test_fast_forward(proto + "1: ", "login_f");
		test_failed_txn(proto + "1: ", true);
		test_forward_set_config(proto + "1: ");
		test_parameter_status(proto + "1, simple: ", false);
		test_parameter_status(proto + "1, extended: ", true);
		test_query_cache(proto + "1, simple: ", false);
		test_query_cache(proto + "1, extended: ", true);
		test_values(proto);
		test_runtime_change(proto + "change: ");
		test_failed_txn(proto + "1 to 0: ", false);
	}
	pg_exec_ok(direct.get(), "DROP TABLE reg_test_6982");
	return exit_status();
}
