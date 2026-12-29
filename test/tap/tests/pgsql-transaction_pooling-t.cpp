/**
 * @file pgsql-transaction_pooling-t.cpp
 * @brief Checks who owns the backend connection in the PostgreSQL transaction pooling modes
 *   ("pooling_mode" in pgsql_hostgroup_attributes.hostgroup_settings, PR #6960).
 *
 * In these modes ProxySQL relays messages without processing them, and releases the backend at an idle
 * ReadyForQuery. Released too early, the next client receives replies that belong to this one. Not
 * released, or a request left in a queue, a client hangs. The hostgroup has a single connection, so
 * both show at once: the clients of a case always share one backend.
 */

#include <cerrno>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "libpq-fe.h"
#include "pg_lite_client.h" // before utils.h, which includes mysql.h
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

CommandLine cl;

static const int HG = 6960;
static const std::string HGS = std::to_string(HG);
// Known to ProxySQL, unknown to the backend: its backend logins fail.
static const char* NO_LOGIN_USER = "tpool_no_backend_role";
static const int REPLY_TIMEOUT_MS = 8000;

static PGConnPtr admin(nullptr, PQfinish);
static PGConnPtr server(nullptr, PQfinish);

static void admin_exec(const std::string& q) {
	std::string err;
	if (!pg_exec_ok(admin.get(), q, &err)) BAIL_OUT("admin query failed: %s: %s", q.c_str(), err.c_str());
}

static void set_mode(const std::string& mode) {
	admin_exec("DELETE FROM pgsql_hostgroup_attributes WHERE hostgroup_id=" + HGS);
	admin_exec("INSERT INTO pgsql_hostgroup_attributes (hostgroup_id, hostgroup_settings) VALUES (" + HGS +
		", '{\"pooling_mode\":\"" + mode + "\"}')");
	admin_exec("LOAD PGSQL SERVERS TO RUNTIME");
}

/// A client that reports replies as text: message types, with the first column of each row and the SQLSTATE of errors.
class Client {
public:
	PgConnection c;
	explicit Client(const std::string& user = cl.pgsql_username, const std::string& pass = cl.pgsql_password,
		const std::string& options = "") : c(REPLY_TIMEOUT_MS) {
		c.setOptions(options);
		c.connect(cl.pgsql_host, cl.pgsql_port, cl.pgsql_username, user, pass);
	}
	/// Reads up to and including a message of type @p last. ParameterStatus and notices are left out.
	std::string until(char last = 'Z') {
		std::string out;
		try {
			for (;;) {
				char type = 0;
				std::vector<uint8_t> b;
				c.readMessage(type, b);
				if (type == 'S' || type == 'N') continue;
				out += type;
				if (type == 'Z') out += static_cast<char>(b.at(0));
				if (type == 'D') {
					BufferReader r(b);
					r.readInt16();
					const auto v = r.readBytes(r.readInt32());
					out += "(" + std::string(v.begin(), v.end()) + ")";
				}
				if (type == 'E') {
					BufferReader r(b);
					while (const char field = static_cast<char>(r.readByte())) {
						const std::string value = r.readString();
						if (field == 'C') out += "(" + value + ")";
					}
				}
				if (type == last) return out;
			}
		} catch (const std::exception&) {
			return out + "<no reply>";
		}
	}
	std::string query(const std::string& q) {
		try {
			c.sendQuery(q);
		} catch (const std::exception&) {
			return "<closed>";
		}
		return until();
	}
	void raw(char type, const std::string& data = "") { c.sendMessage(type, { data.begin(), data.end() }); }
	/// Parse, Bind, Execute of the unnamed statement, without a Sync.
	void extended(const std::string& q) {
		c.prepareStatement("", q, false);
		c.bindStatement("", "", {}, {}, false);
		c.executePortal("", 0, false);
	}
};

static bool conn_used_is(int expected) {
	const auto r = wait_for_cond<long long>([expected]() -> std::pair<int, long long> {
		const long long used = pg_pool_sum(admin.get(), HG, "ConnUsed");
		return { used == expected ? 1 : 0, used };
	}, 10 * 1000 * 1000, 20 * 1000);
	if (r.first != 0) diag("ConnUsed is still %lld, expected %d", r.second, expected);
	return r.first == 0;
}

/// Waits until ProxySQL closes the connection. A FATAL error can come first.
static bool closed_by_proxy(Client& c) {
	const auto r = wait_for_cond<int>([&c]() -> std::pair<int, int> {
		char buf[1024];
		const ssize_t n = recv(c.c.getSocket(), buf, sizeof(buf), MSG_DONTWAIT);
		return { n == 0 || (n < 0 && errno == ECONNRESET), 0 };
	}, 10 * 1000 * 1000, 20 * 1000);
	return r.first == 0;
}

static void is(const std::string& got, const std::string& expected, const std::string& mode, const char* what) {
	const bool match = got == expected;
	if (!match) diag("got '%s', expected '%s'", got.c_str(), expected.c_str());
	ok(match, "%s: %s", mode.c_str(), what);
}

static void test_shared_backend(const std::string& mode) {
	Client a, b;
	is(a.query("SET DateStyle='German'"), "CZI", mode, "SET is accepted");
	is(b.query("SHOW DateStyle"), "TD(ISO, MDY)CZI", mode, "a reported setting does not reach the next client");
	is(a.query("SHOW DateStyle"), "TD(German, DMY)CZI", mode, "the client that made the setting keeps it");
}

static void test_application_name(const std::string& mode) {
	const auto connect = [](const std::string& extra) { return pg_connect_checked(pg_client_opts(cl).extra(extra)); };
	const PGConnPtr a = connect("application_name='it\\'s \\\\ a'"), b = connect("application_name=tpool_b"), none = connect("");
	if (!a || !b || !none) BAIL_OUT("cannot connect to ProxySQL");
	const auto name = [](const PGConnPtr& c) { return pg_scalar(c.get(), "SHOW application_name"); };
	is(name(a), "it's \\ a", mode, "the backend has the application_name of the client");
	is(name(b), "tpool_b", mode, "the next client on that backend has its own application_name");
	is(name(none), "proxysql", mode, "a client that gives no application_name does not get the one of another client");

	const PGResultPtr r(PQexecParams(b.get(), "SHOW application_name", 0, nullptr, nullptr, nullptr, nullptr, 0), PQclear);
	is(PQntuples(r.get()) ? PQgetvalue(r.get(), 0, 0) : PQerrorMessage(b.get()), "tpool_b", mode,
		"the extended query protocol has the application_name of the client too");

	pg_exec_ok(b.get(), "SET application_name='tpool_changed'");
	is(name(a), "it's \\ a", mode, "SET application_name does not reach the next client");
	is(name(b), "tpool_changed", mode, "the client that changed its application_name keeps the change");
	for (const char* q : { "BEGIN", "SET application_name='tpool_undone'", "ROLLBACK" }) pg_exec_ok(b.get(), q);
	name(a);
	is(name(b), "tpool_changed", mode, "a rolled back SET application_name is undone");

	const PGConnPtr e = connect("application_name=caf\xc3\xa9"), u = connect("application_name=caf\xc3\xbc");
	if (!e || !u) BAIL_OUT("cannot connect to ProxySQL");
	name(e);
	is(name(u), "caf\\xc3\\xbc", mode, "names that differ only in characters that are not ASCII are not mixed up");
}

static void test_extended_batch(const std::string& mode) {
	Client a;
	a.query("SELECT 1");
	// One write on a backend that is already open. Only the first message used to be sent on.
	a.c.beginBuffering();
	a.extended("SELECT 'x1'");
	a.c.sendSync();
	a.c.endBuffering();
	is(a.until(), "12D(x1)CZI", mode, "a complete extended-query batch is answered at once");
}

static void test_unsynced_work(const std::string& mode) {
	Client a, b;
	a.c.beginBuffering();
	a.c.sendQuery("SELECT 'a1'");
	a.extended("SELECT 'a2'");
	a.c.sendFlush();
	a.c.endBuffering();
	std::string replies = a.until('Z');
	replies += a.until('C');
	is(replies, "TD(a1)CZI12D(a2)C", mode, "a Query and an extended group with no Sync are answered");
	ok(pg_pool_sum(admin.get(), HG, "ConnUsed") == 1, "%s: work with no Sync keeps its backend", mode.c_str());
	b.c.sendQuery("SELECT 'b1'");
	a.c.sendSync();
	is(a.until(), "ZI", mode, "the Sync reaches the backend that did the work");
	is(b.until(), "TD(b1)CZI", mode, "the waiting client receives only its own replies");
}

/// Parse of a named statement that returns @p tag followed by its parameter.
static void prepare(Client& c, const std::string& name, const std::string& tag) {
	c.c.prepareStatement(name, "SELECT '" + tag + "' || $1::text", false);
}
static void execute(Client& c, const std::string& name, const std::string& value) {
	c.c.bindStatement(name, "", { { value, 0 } }, {}, false);
	c.c.executePortal("", 0, false);
}

static void test_prepared_statements(const std::string& mode) {
	Client a, b;
	prepare(a, "s", "a");
	a.c.sendSync();
	is(a.until(), "1ZI", mode, "a named statement is prepared");
	prepare(b, "s", "b");
	b.c.sendSync();
	is(b.until(), "1ZI", mode, "another client uses the same name on the same backend");
	execute(a, "s", "1");
	a.c.sendSync();
	is(a.until(), "2D(a1)CZI", mode, "the first client executes its own statement");
	execute(b, "s", "2");
	b.c.sendSync();
	is(b.until(), "2D(b2)CZI", mode, "the second client executes its own statement");

	// The backend skips what follows an error, up to the Sync: the second batch cannot rely on the first.
	pg_set_admin_var(admin.get(), "pgsql-max_stmts_per_connection", "1");
	a.c.beginBuffering();
	a.extended("SELECT 1/0");
	execute(a, "s", "3");
	a.c.sendSync();
	execute(a, "s", "4");
	a.c.sendSync();
	a.c.endBuffering();
	is(a.until(), "1E(22012)ZI", mode, "a batch fails before it uses a statement");
	is(a.until(), "2D(a4)CZI", mode, "the batch pipelined behind it can use the statement");
	execute(b, "s", "5");
	b.c.sendSync();
	is(b.until(), "2D(b5)CZI", mode, "a statement closed to make room is prepared again");
	pg_set_admin_var(admin.get(), "pgsql-max_stmts_per_connection", "20");
}

// PostgreSQL reads the literals of a statement when it prepares it.
static void test_prepared_settings(const std::string& mode) {
	const char* const query = "SELECT '01/02/2024'::date::text";
	Client a, b(cl.pgsql_username, cl.pgsql_password, "-c DateStyle=ISO,DMY"), d;
	const auto run = [](Client& c, bool read = true) {
		c.c.bindStatement("date", "", {}, {}, false);
		c.c.executePortal("", 0, false);
		c.c.sendSync();
		return read ? c.until() : "";
	};
	const auto prepare = [&](Client& c, bool read = true) {
		c.c.prepareStatement("date", query, false);
		return run(c, read);
	};
	is(prepare(a), "12D(2024-01-02)CZI", mode, "a prepared statement has the DateStyle of its client");
	is(prepare(b), "12D(2024-02-01)CZI", mode, "the same text of a client with another DateStyle is another statement");
	is(run(a), "2D(2024-01-02)CZI", mode, "the first client still has its own");
	a.c.beginBuffering();
	a.c.sendQuery("DEALLOCATE ALL");
	a.c.sendQuery("SET DateStyle='ISO, DMY'");
	a.c.prepareStatement("date", query, false);
	a.c.sendSync();
	a.c.endBuffering();
	a.until();
	a.until();
	is(a.until(), "1ZI", mode, "a statement is prepared behind a SET that is not answered yet");
	is(prepare(d), "12D(2024-01-02)CZI", mode, "it is not used for a client with the DateStyle from before the SET");
	is(run(a), "2D(2024-02-01)CZI", mode, "and its own client has the new DateStyle");

	const std::string dmy = "-c DateStyle=ISO,DMY";
	for (Client* c : { &a, &b, &d }) c->query("DISCARD ALL");
	Client e(cl.pgsql_username, cl.pgsql_password, dmy);
	e.query("BEGIN");
	e.query("RESET DateStyle");
	is(prepare(e), "12D(2024-01-02)CZT", mode, "a statement prepared after a RESET in a transaction has the default DateStyle");
	e.query("COMMIT");
	is(prepare(b), "12D(2024-02-01)CZI", mode, "it is not used for a client with the DateStyle that its client gave at login");
	d.query("DISCARD ALL");
	d.extended("BEGIN");
	d.extended("SET LOCAL DateStyle='ISO, DMY'");
	d.c.prepareStatement("date", query, false);
	d.extended("COMMIT");
	d.c.sendSync();
	d.until();
	is(prepare(a), "12D(2024-01-02)CZI", mode, "nor is one prepared behind a SET LOCAL in the same batch used for others");

	d.query("DISCARD ALL");
	d.extended("BEGIN");
	d.extended("SET LOCAL DateStyle='ISO, DMY'");
	d.c.prepareStatement("date", query, false);
	d.c.sendQuery("COMMIT");
	d.until();
	Client f;
	is(prepare(f), "12D(2024-01-02)CZI", mode, "also if a simple COMMIT ends the batch");

	Client g, h(cl.pgsql_username, cl.pgsql_password, dmy);
	prepare(h);
	g.query("BEGIN");
	g.c.prepareStatement("commit", "COMMIT", false);
	g.c.bindStatement("commit", "end", {}, {}, false);
	g.c.sendSync();
	g.until();
	g.query("SET LOCAL DateStyle='ISO, DMY'");
	g.c.executePortal("end", 0, false);
	is(prepare(g), "C12D(2024-01-02)CZI", mode, "a COMMIT that was bound before a SET LOCAL ends it");
	a.query("DEALLOCATE ALL");
	prepare(d);
	a.c.beginBuffering();
	a.c.sendQuery("SELECT 1; SET DateStyle='ISO, DMY'");
	prepare(a, false);
	a.c.endBuffering();
	a.until();
	is(a.until(), "12D(2024-02-01)CZI", mode, "a statement prepared behind a SET that is not answered yet has the new DateStyle");
}

static void test_changed_table(const std::string& mode) {
	const auto on_server = [](const std::string& q) {
		if (!pg_exec_ok(server.get(), q)) BAIL_OUT("cannot change the table");
	};
	on_server("DROP TABLE IF EXISTS tpool_shape");
	on_server("CREATE TABLE tpool_shape AS SELECT 'x'::text AS a");
	on_server("GRANT ALL ON tpool_shape TO PUBLIC");
	Client a, b;
	const auto run = [](Client& c, bool parse, const char* name = "shape") {
		if (parse) c.c.prepareStatement(name, "SELECT * FROM tpool_shape", false);
		c.c.bindStatement(name, "", {}, {}, false);
		c.c.executePortal("", 0, false);
		c.c.sendSync();
		return c.until();
	};
	is(run(a, true), "12D(x)CZI", mode, "a statement returns all the columns of a table");
	on_server("ALTER TABLE tpool_shape ADD b int");
	is(run(a, false), "E(0A000)ZI", mode, "PostgreSQL refuses it when the table has another column");
	is(run(a, false), "2D(x)CZI", mode, "it is then prepared again");
	is(run(b, true), "12D(x)CZI", mode, "also for the next client");
	Client c;
	is(c.query("SELECT 'new'"), "TD(new)CZI", mode, "and a new client can connect");
	on_server("DROP TABLE tpool_shape");

	// The same text for another search_path: a table with the same name and another type.
	on_server("DROP SCHEMA IF EXISTS tpool_path CASCADE");
	on_server("CREATE SCHEMA tpool_path");
	on_server("CREATE TABLE tpool_path.tpool_shape AS SELECT 1 AS n");
	on_server("GRANT USAGE ON SCHEMA tpool_path TO PUBLIC");
	on_server("GRANT ALL ON tpool_path.tpool_shape TO PUBLIC");
	on_server("CREATE TABLE tpool_shape AS SELECT 'x'::text AS a");
	on_server("GRANT ALL ON tpool_shape TO PUBLIC");
	const std::string local = "SET LOCAL search_path=tpool_path";
	for (const auto& queries : { std::vector<std::string> { local, "SAVEPOINT s", "SET LOCAL search_path=public", "ROLLBACK TO s" },
		std::vector<std::string> { "SAVEPOINT s", local, "ROLLBACK TO s" },
		std::vector<std::string> { local, "RESET search_path" } }) {
		Client d, e;
		d.query("DISCARD ALL");
		d.query("BEGIN");
		for (const auto& q : queries) d.query(q);
		const std::string what = "a statement prepared after a " + queries.back() + " uses the search_path of then";
		is(run(d, true), queries[1] == "SAVEPOINT s" ? "12D(1)CZT" : "12D(x)CZT", mode, what.c_str());
		d.query("COMMIT");
		const bool reset = queries.back() == "RESET search_path";
		if (reset) {
			e.query("BEGIN");
			e.query(local);
		}
		is(run(e, true), reset ? "12D(1)CZT" : "12D(x)CZI", mode, "it is not used for a client with another search_path");
	}
	if (mode == "transaction_tracked") {
		Client g;
		run(g, true);
		g.query("SET search_path=tpool_path");
		g.extended("RESET ALL");
		g.extended("ROLLBACK");
		g.c.sendSync();
		g.until();
		is(run(g, true, "again"), "12D(1)CZI", mode, "a ROLLBACK in a batch without a BEGIN undoes the RESET before it");
	}
	on_server("DROP SCHEMA tpool_path CASCADE");
	on_server("DROP TABLE tpool_shape");
}

// 'transaction_tracked': a SET of a setting that PostgreSQL does not report.
static void test_tracked_set(const std::string& mode) {
	Client a, b;
	const auto show = [](Client& c) { return c.query("SHOW extra_float_digits"); };
	a.query("SET extra_float_digits=3");
	is(show(b), "TD(1)CZI", mode, "a SET does not reach the next client");
	is(show(a), "TD(3)CZI", mode, "a SET follows its client");
	a.extended("SET extra_float_digits=2");
	a.c.sendSync();
	a.until();
	show(b);
	is(show(a), "TD(2)CZI", mode, "so does one sent with the extended query protocol");
	for (const char* q : { "BEGIN", "SET extra_float_digits=0", "ROLLBACK" }) a.query(q);
	show(b);
	is(show(a), "TD(2)CZI", mode, "a rolled back SET is undone");
	a.query("RESET extra_float_digits");
	show(b);
	is(show(a), "TD(1)CZI", mode, "RESET is followed too");
	ok(conn_used_is(0), "%s: a SET that is tracked does not keep the backend", mode.c_str());

	a.query("SET work_mem='77MB'");
	ok(conn_used_is(1), "%s: a SET that cannot be tracked keeps the backend with its client", mode.c_str());
	is(a.query("SHOW work_mem"), "TD(77MB)CZI", mode, "and its client has the value");
	a.query("RESET ALL");
	ok(conn_used_is(0), "%s: RESET ALL releases the backend", mode.c_str());
	a.query("SET standard_conforming_strings=off");
	is(a.query("SELECT 'it\\'s'; SET work_mem='77MB'"), "TD(it's)CCZI", mode, "a query with an escaped quote and a SET");
	ok(conn_used_is(1), "%s: a SET behind an escaped quote is seen", mode.c_str());
	a.query("DISCARD ALL");
	a.c.beginBuffering();
	a.c.sendQuery("SET standard_conforming_strings=off");
	a.c.sendQuery("SELECT '\\'; SELECT ' ; SET extra_float_digits=3; --'");
	a.c.endBuffering();
	a.until();
	is(a.until(), "TD('; SELECT )CCZI", mode, "a query is pipelined behind SET standard_conforming_strings");
	ok(conn_used_is(1), "%s: and keeps the backend, as it can hold a SET", mode.c_str());
	a.query("DISCARD ALL");
	a.query("SET client_encoding=SJIS; SET standard_conforming_strings=off");
	a.query("SELECT length('\x95\x5c'); SET extra_float_digits=3"); // one character, that ends with a backslash
	ok(conn_used_is(1), "%s: so does one in an encoding where a character can hold a backslash", mode.c_str());
	a.query("DISCARD ALL");
	{
		Client c;
		c.query("SET work_mem='78MB'");
	}
	is(b.query("SELECT (current_setting('work_mem') = '78MB')::text"), "TD(false)CZI", mode, "nothing is left of a client that disconnected");
}

// 'transaction_tracked': which SETs took effect, and in what order.
static void test_tracked_order(const std::string& mode) {
	Client a, b;
	const auto digits = [&] { // on a backend that another client used
		b.query("SHOW extra_float_digits");
		return a.query("SHOW extra_float_digits");
	};
	a.query("BEGIN");
	a.c.prepareStatement("", "SET extra_float_digits=3", false);
	a.c.bindStatement("", "p_set", {}, {}, false);
	a.c.prepareStatement("", "SELECT 'p'", false);
	a.c.bindStatement("", "p_select", {}, {}, false);
	a.c.executePortal("p_select", 0, false);
	a.c.sendSync();
	is(a.until(), "1212D(p)CZT", mode, "of two portals, the one with a SET is not executed");
	a.query("COMMIT");
	is(digits(), "TD(1)CZI", mode, "a SET that is only bound is not applied");
	a.query("BEGIN");
	a.c.prepareStatement("", "SET extra_float_digits=2", false);
	a.c.bindStatement("", "p_set", {}, {}, false);
	a.c.sendSync();
	a.until();
	a.c.executePortal("p_set", 0, false);
	a.c.sendSync();
	a.until();
	a.query("COMMIT");
	is(digits(), "TD(2)CZI", mode, "a SET bound before a Sync and executed after it is followed");

	for (const char* q : { "BEGIN", "SET extra_float_digits=3", "INSERT INTO tpool_deferred VALUES (1), (1)" }) a.query(q);
	is(a.query("COMMIT"), "E(23505)ZI", mode, "a COMMIT fails");
	is(digits(), "TD(2)CZI", mode, "a SET is undone when the COMMIT fails");

	is(a.query("SET extra_float_digits=3; COMMIT; SELECT 1/0"), "CCE(22012)ZI", mode, "a query fails after it committed a SET");
	ok(conn_used_is(1), "%s: a SET committed by a query that then fails keeps the backend", mode.c_str());
	a.query("RESET ALL");

	a.query("SET work_mem='77MB'");
	for (const char* q : { "BEGIN", "RESET ALL", "ROLLBACK" }) a.query(q);
	is(a.query("SHOW work_mem"), "TD(77MB)CZI", mode, "a rolled back RESET ALL keeps the backend");
	for (const char* q : { "BEGIN", "RESET ALL", "COMMIT" }) a.query(q);
	ok(conn_used_is(0), "%s: a RESET ALL in a transaction releases the backend at COMMIT", mode.c_str());

	// RESET ALL does not reset the role.
	const std::string role = "'" + std::string(cl.pgsql_username) + "'";
	for (const std::string& q : { "SET ROLE " + role, "SET \"role\"=" + role, "SET session_authorization=" + role,
		"CREATE FUNCTION pg_temp.f() RETURNS int BEGIN ATOMIC SELECT 1 AS case; END; SET ROLE " + role,
		"SET ROLE " + role + "; COMMIT; SELECT 1/0", "SET ROLE " + role + "; COMMIT; DISCARD ALL" }) {
		a.query(q);
		a.query("RESET ALL");
		ok(conn_used_is(1), "%s: RESET ALL does not release the backend after: %s", mode.c_str(), q.c_str());
		a.query("DISCARD ALL");
	}
	ok(conn_used_is(0), "%s: DISCARD ALL releases it", mode.c_str());
	a.query("BEGIN");
	a.query("SET ROLE " + role + "; SAVEPOINT s; SELECT 1/0");
	a.query("ROLLBACK TO s");
	a.query("COMMIT");
	ok(conn_used_is(1), "%s: a role set before a savepoint in a query that failed keeps the backend", mode.c_str());
	a.query("DISCARD ALL");
	a.query("SET app.role='x'");
	a.query("RESET ALL");
	ok(conn_used_is(0), "%s: RESET ALL releases it after a SET of another setting with 'role' in its name", mode.c_str());

	a.query("RESET ALL; SET TimeZone='Europe/Paris'; SET application_name='tpool_after_reset'");
	b.query("SELECT 1");
	is(a.query("SHOW TimeZone"), "TD(Europe/Paris)CZI", mode, "a reported SET behind a RESET ALL is kept");
	is(a.query("SHOW application_name"), "TD(tpool_after_reset)CZI", mode, "so is SET application_name");
	a.extended("RESET ALL");
	a.extended("SET application_name='tpool_after_reset'");
	a.c.sendSync();
	a.until();
	b.query("SELECT 1");
	is(a.query("SHOW application_name"), "TD(tpool_after_reset)CZI", mode, "also if it is set to what it was before the reset");
	a.query("SET DateStyle='German'");
	for (const char* q : { "BEGIN", "RESET ALL", "ROLLBACK" }) a.query(q);
	b.query("SELECT 1");
	is(a.query("SHOW DateStyle"), "TD(German, DMY)CZI", mode, "a rolled back RESET ALL does not change a reported setting");
}

static void test_quit_during_query(const std::string& mode) {
	Client a, b;
	a.query("SELECT 1");
	a.c.beginBuffering();
	a.c.sendQuery("SELECT 'last'");
	a.raw('X');
	a.c.endBuffering();
	a.until('X'); // until the connection is closed
	is(b.query("SELECT 'b4'"), "TD(b4)CZI", mode, "a client that quits during a query leaves no dead backend in the pool");
}

static void test_malformed_flush(const std::string& mode) {
	{
		Client a;
		a.c.beginBuffering();
		a.c.sendQuery("SELECT 'last'");
		a.raw('H', "x"); // after the error for it, PostgreSQL skips everything up to a Sync
		a.c.endBuffering();
		is(a.until(), "TD(last)CZI", mode, "the query before a malformed Flush is answered");
		is(a.until('E'), "E(08P01)", mode, "the client that sent the malformed Flush gets the error for it");
	}
	Client b;
	is(b.query("SELECT 'b5'"), "TD(b5)CZI", mode, "and the next client is not affected");
}

static void test_login_settings(const std::string& mode, const std::string& other) {
	set_mode(other); // closes the pooled connections
	set_mode(mode);
	const std::string login = "-c search_path=tpool_login -c IntervalStyle=iso_8601";
	Client a(cl.pgsql_username, cl.pgsql_password, login), b, c(cl.pgsql_username, cl.pgsql_password, login);
	const std::string show = "SELECT current_setting('search_path') || '|' || current_setting('IntervalStyle')";
	is(a.query(show), "TD(tpool_login|iso_8601)CZI", mode, "a client has the settings that it gave at login");
	is(b.query("RESET ALL; " + show), "CTD(\"$user\", public|postgres)CZI", mode,
		"RESET does not give a client what another one gave at login");
	is(a.query(show), "TD(tpool_login|iso_8601)CZI", mode, "and the other client still has it");
	for (const std::string reset : { "DISCARD ALL", "RESET ALL", "RESET search_path" }) {
		is(a.query(reset), "CZI", mode, (reset + " is accepted").c_str());
		is(c.query(show), "TD(tpool_login|iso_8601)CZI", mode, (reset + " does not reset the next client").c_str());
		is(a.query(show), "TD(tpool_login|iso_8601)CZI", mode, (reset + " gives a client what it gave at login").c_str());
	}
	a.query("RESET ALL; SET IntervalStyle='sql_standard'");
	c.query(show);
	is(a.query(show), "TD(tpool_login|sql_standard)CZI", mode, "a reported SET behind a RESET ALL is kept");

	a.query("BEGIN; RESET ALL; ROLLBACK; BEGIN");
	a.query("COMMIT");
	ok(conn_used_is(1), "%s: a RESET ALL rolled back in the same query keeps the backend", mode.c_str());
	a.query("RESET ALL");
	is(c.query(show), "TD(tpool_login|iso_8601)CZI", mode, "until the next RESET ALL");
	if (mode == "transaction") {
		a.query("BEGIN; SET ROLE '" + std::string(cl.pgsql_username) + "'; RESET ROLE; ROLLBACK");
		ok(conn_used_is(0), "%s: RESET ROLE does not keep the backend", mode.c_str());
	}
}

static void test_function_call(const std::string& mode) {
	Client a, b;
	const std::string oid = pg_scalar(server.get(), "SELECT to_hex('pg_sleep'::regproc::oid::int)");
	const uint32_t fn = htonl(static_cast<uint32_t>(std::stoul(oid, nullptr, 16)));
	// One text argument, text result.
	std::string call(reinterpret_cast<const char*>(&fn), 4);
	call += std::string("\0\1\0\0\0\1\0\0\0\3" "0.3" "\0\0", 15);
	a.c.beginBuffering();
	a.c.sendQuery("SELECT 'f1'");
	a.raw('F', call);
	a.c.endBuffering();
	is(a.until(), "TD(f1)CZI", mode, "the Query before a FunctionCall is answered");
	b.c.sendQuery("SELECT 'b2'");
	is(a.until(), "VZI", mode, "the FunctionCall reply goes to its caller");
	is(b.until(), "TD(b2)CZI", mode, "the client waiting behind a FunctionCall receives only its own replies");
}

static void test_extended_copy(const std::string& mode) {
	Client a;
	// As libpq does: a Sync with the COPY, which the backend ignores, and another after the data.
	a.c.beginBuffering();
	a.extended("COPY tpool_copy FROM STDIN");
	a.c.sendSync();
	a.c.endBuffering();
	is(a.until('G'), "12G", mode, "an extended-query COPY starts");
	a.raw('d', "7\n");
	a.raw('c');
	a.c.sendSync();
	is(a.until(), "CZI", mode, "an extended-query COPY completes");
	ok(conn_used_is(0), "%s: the backend is released after an extended-query COPY", mode.c_str());
}

static void test_failed_copy(const std::string& mode) {
	Client a, b;
	// The trigger fails the COPY before the backend reads the Sync, which is then answered.
	a.c.beginBuffering();
	a.extended("COPY tpool_copy_refused FROM STDIN");
	a.c.sendSync();
	a.c.endBuffering();
	std::string replies = a.until('G');
	a.c.sendQuery("SELECT 'after' FROM pg_sleep(0.3)");
	b.c.sendQuery("SELECT 'b3'");
	replies += a.until();
	replies += a.until();
	is(replies, "12GE(P0001)ZITD(after)CZI", mode, "a Query sent during a COPY that fails is answered");
	a.c.disconnect();
	is(b.until(), "TD(b3)CZI", mode, "the client waiting behind a failed COPY receives only its own replies");
}

static void test_failed_login(const std::string& mode) {
	Client a(NO_LOGIN_USER, "x");
	is(a.query("SELECT 1"), "E(28P01)ZI", mode, "a failed backend login is reported");
	is(a.query("SELECT 1"), "E(28P01)ZI", mode, "the session is usable after a failed backend login");
	a.c.beginBuffering();
	a.extended("SELECT 1");
	a.c.sendSync();
	a.c.endBuffering();
	std::string replies = a.until();
	replies += a.query("SELECT 1");
	is(replies, "E(28P01)ZIE(28P01)ZI", mode, "a batch that got no backend is answered once");
}

/// The process id of the backend that runs the query, 0 if the query fails.
static int backend_pid(Client& c) {
	const std::string r = c.query("SELECT 0 + pg_backend_pid()");
	int pid = 0;
	char end = 0;
	if (sscanf(r.c_str(), "TD(%d)CZ%c", &pid, &end) != 2 || end != 'I') {
		diag("no backend pid in '%s'", r.c_str());
		return 0;
	}
	return pid;
}

static void test_max_age(const std::string& mode) {
	pg_set_admin_var(admin.get(), "pgsql-connection_max_age_ms", "200");
	Client a;
	const int first = backend_pid(a);
	const auto r = wait_for_cond<int>([&]() -> std::pair<int, int> {
		const int now = backend_pid(a);
		return { !first || !now ? -1 : now != first, now };
	}, 5 * 1000 * 1000, 5 * 1000);
	if (r.first != 0) diag("first backend %d, last backend %d", first, r.second);
	ok(r.first == 0, "%s: a busy backend is retired at pgsql-connection_max_age_ms", mode.c_str());
	pg_set_admin_var(admin.get(), "pgsql-connection_max_age_ms", "0");
}

static void test_idle_transaction(const std::string& mode) {
	pg_set_admin_var(admin.get(), "pgsql-max_transaction_idle_time", "1000");
	Client a;
	is(a.query("BEGIN"), "CZT", mode, "BEGIN is relayed");
	ok(pg_pool_sum(admin.get(), HG, "ConnUsed") == 1, "%s: an open transaction keeps its backend", mode.c_str());
	ok(conn_used_is(0), "%s: pgsql-max_transaction_idle_time ends an idle transaction", mode.c_str());
	ok(closed_by_proxy(a), "%s: the client that left its transaction idle is disconnected", mode.c_str());
	Client b;
	is(b.query("SELECT 'next'"), "TD(next)CZI", mode, "the backend slot is usable after an idle transaction");
	pg_set_admin_var(admin.get(), "pgsql-max_transaction_idle_time", "14400000");
}

static void test_cancel_while_waiting(const std::string& mode) {
	Client a;
	a.query("BEGIN"); // holds the only connection
	PGConnPtr b = pg_connect_checked(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable"));
	std::string sqlstate;
	if (b && PQsendQuery(b.get(), "SELECT 1")) {
		std::unique_ptr<PGcancel, decltype(&PQfreeCancel)> cancel(PQgetCancel(b.get()), PQfreeCancel);
		// The request is ignored if it arrives before the query, so repeat it.
		wait_for_cond<int>([&]() -> std::pair<int, int> {
			char err[256];
			PQcancel(cancel.get(), err, sizeof(err));
			return { PQconsumeInput(b.get()) && !PQisBusy(b.get()), 0 };
		}, 5 * 1000 * 1000, 50 * 1000);
		if (!PQisBusy(b.get())) {
			PGResultPtr r(PQgetResult(b.get()), PQclear);
			const char* code = PQresultErrorField(r.get(), PG_DIAG_SQLSTATE);
			sqlstate = code ? code : "no error";
		}
	}
	is(sqlstate, "57014", mode, "a query that waits for a backend can be cancelled");
	a.query("COMMIT");
}

static void test_cancel_running(const std::string& mode) {
	const PGConnPtr a = pg_connect_checked(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable"));
	if (!a) BAIL_OUT("cannot connect to ProxySQL");
	const std::string first = pg_scalar(a.get(), "SELECT 0 + pg_backend_pid()");
	PQsendQuery(a.get(), "SELECT pg_sleep(20)");
	const std::unique_ptr<PGcancel, decltype(&PQfreeCancel)> cancel(PQgetCancel(a.get()), PQfreeCancel);
	wait_for_cond<int>([&]() -> std::pair<int, int> {
		char err[256];
		PQcancel(cancel.get(), err, sizeof(err));
		return { PQconsumeInput(a.get()) && !PQisBusy(a.get()), 0 };
	}, 10 * 1000 * 1000, 100 * 1000);
	std::string sqlstate = "no error";
	while (const PGResultPtr r { PQgetResult(a.get()), PQclear }) {
		if (const char* code = PQresultErrorField(r.get(), PG_DIAG_SQLSTATE)) sqlstate = code;
	}
	is(sqlstate, "57014", mode, "a query that runs can be cancelled");
	// A cancel can reach the backend late, and then it must not find the query of another client.
	const std::string second = pg_scalar(a.get(), "SELECT 0 + pg_backend_pid()");
	if (first == second) diag("both queries ran on backend %s", first.c_str());
	ok(!first.empty() && !second.empty() && first != second, "%s: a backend that was sent a cancel is not used again", mode.c_str());
}

static void test_mode_change_pinned(const std::string& mode, const std::string& other) {
	Client a;
	a.query("SET work_mem='77MB'");
	ok(conn_used_is(1), "%s: the session keeps a backend", mode.c_str());
	set_mode(other);
	is(a.query("SELECT 1").substr(0, 8), "E(57P01)", mode, "an idle session that keeps a backend is closed when the mode changes");
	set_mode(mode);
}

static void test_mode_change(const std::string& mode, const std::string& other) {
	Client a;
	a.query("BEGIN");
	set_mode(other);
	is(a.query("SELECT 'in'"), "TD(in)CZT", mode, "an open transaction survives a change of the pooling mode");
	is(a.query("COMMIT"), "CZI", mode, "that transaction can commit");
	// The session can be told at any moment from here on, also before it sends the next query.
	is(a.query("SELECT 1").substr(0, 8), "E(57P01)", mode, "the session is then closed with an error");
	Client b;
	is(b.query("SELECT 'new'"), "TD(new)CZI", mode, "a new session uses the new mode");
	set_mode(mode);
}

int main() {
	if (cl.getEnv()) BAIL_OUT("failed to get the environment");
	plan(219);

	admin = pg_create_connection(cl, ADMIN);
	server = pg_connect_checked(pg_server_opts(cl).dbname(cl.pgsql_username));
	if (!admin || !server) BAIL_OUT("cannot connect to ProxySQL Admin or to PostgreSQL");
	if (!pg_exec_all(server.get(), { "DROP TABLE IF EXISTS tpool_copy", "CREATE TABLE tpool_copy (a int)",
		"GRANT ALL ON tpool_copy TO PUBLIC",
		"DROP TABLE IF EXISTS tpool_deferred", "CREATE TABLE tpool_deferred (a int UNIQUE DEFERRABLE INITIALLY DEFERRED)",
		"GRANT ALL ON tpool_deferred TO PUBLIC",
		"DROP TABLE IF EXISTS tpool_copy_refused", "CREATE TABLE tpool_copy_refused (a int)",
		"GRANT ALL ON tpool_copy_refused TO PUBLIC",
		"CREATE OR REPLACE FUNCTION tpool_refuse() RETURNS trigger LANGUAGE plpgsql AS "
			"$$BEGIN PERFORM pg_sleep(0.3); RAISE EXCEPTION 'refused'; END$$",
		"CREATE TRIGGER tpool_refuse BEFORE INSERT ON tpool_copy_refused FOR EACH STATEMENT EXECUTE FUNCTION tpool_refuse()" }))
		BAIL_OUT("cannot create the tables");

	// A hostgroup of its own with one connection: the clients of a case must share it.
	admin_exec("DELETE FROM pgsql_servers WHERE hostgroup_id=" + HGS);
	admin_exec("INSERT INTO pgsql_servers (hostgroup_id, hostname, port, max_connections, use_ssl) SELECT " + HGS +
		", hostname, port, 1, use_ssl FROM pgsql_servers WHERE hostname='" + cl.pgsql_server_host + "' AND port=" +
		std::to_string(cl.pgsql_server_port) + " LIMIT 1");
	admin_exec("UPDATE pgsql_users SET default_hostgroup=" + HGS + " WHERE username='" + cl.pgsql_username + "'");
	if (!pg_store_user(admin.get(), NO_LOGIN_USER, "x", HG)) BAIL_OUT("cannot add the user");
	admin_exec("LOAD PGSQL USERS TO RUNTIME");
	pg_set_native_mode(admin.get(), true); // relaying needs the native backend protocol
	pg_set_admin_var(admin.get(), "pgsql-connect_retries_on_failure", "0");
	pg_set_admin_var(admin.get(), "pgsql-free_connections_pct", "100");
	pg_set_admin_var(admin.get(), "pgsql-default_datestyle", "ISO, MDY");
	pg_set_admin_var(admin.get(), "pgsql-default_intervalstyle", "postgres");
	pg_set_admin_var(admin.get(), "pgsql-default_search_path", "\"$user\", public");

	const std::vector<std::pair<std::string, std::string>> modes {
		{ "transaction", "transaction_tracked" }, { "transaction_tracked", "normal" } };
	for (const auto& [mode, other] : modes) {
		diag("==== pooling_mode: %s ====", mode.c_str());
		set_mode(mode);
		const auto run = [](const std::function<void()>& test) {
			if (!conn_used_is(0)) diag("the previous case still holds the backend");
			try {
				test();
			} catch (const std::exception& e) {
				diag("unexpected client error: %s", e.what());
			}
		};
		run([&] { test_shared_backend(mode); });
		run([&] { test_extended_batch(mode); });
		run([&] { test_unsynced_work(mode); });
		run([&] { test_quit_during_query(mode); });
		run([&] { test_malformed_flush(mode); });
		run([&] { test_login_settings(mode, other); });
		run([&] { test_application_name(mode); });
		run([&] { test_prepared_statements(mode); });
		run([&] { test_prepared_settings(mode); });
		run([&] { test_changed_table(mode); });
		run([&] { test_function_call(mode); });
		run([&] { test_extended_copy(mode); });
		run([&] { test_failed_copy(mode); });
		run([&] { test_failed_login(mode); });
		run([&] { test_max_age(mode); });
		run([&] { test_idle_transaction(mode); });
		run([&] { test_cancel_while_waiting(mode); });
		run([&] { test_cancel_running(mode); });
		run([&] { test_mode_change(mode, other); });
		if (mode == "transaction_tracked") {
			run([&] { test_tracked_set(mode); });
			run([&] { test_tracked_order(mode); });
			run([&] { test_mode_change_pinned(mode, other); });
		}
	}
	pg_exec_ok(server.get(), "DROP TABLE IF EXISTS tpool_copy, tpool_copy_refused, tpool_deferred");
	pg_exec_ok(server.get(), "DROP FUNCTION IF EXISTS tpool_refuse()");
	return exit_status();
}
