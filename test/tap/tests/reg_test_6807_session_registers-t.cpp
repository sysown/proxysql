/**
 * @file reg_test_6807_session_registers-t.cpp
 * @brief A new client session never reads LAST_INSERT_ID(), @@IDENTITY,
 *   FOUND_ROWS() or ROW_COUNT() values set by another client session (#6807).
 *
 * @details These values are per backend connection. With multiplexing, a
 *   backend connection serves several client sessions in turn, and it keeps
 *   the values the previous session left on it.
 *
 *   The test routes the test user to a hostgroup of its own, with one backend
 *   server (mysql_servers.max_connections=1). In each iteration the setting
 *   statements run in SETTER_SESSIONS sessions, one after the other: ProxySQL
 *   keeps backend connections in per-thread caches, so this makes the connections
 *   the reading session can get carry the values of a setting session.
 *
 *   Same session (checked first):
 *   - after SELECT SQL_CALC_FOUND_ROWS, FOUND_ROWS() returns the row count;
 *   - after SELECT LAST_INSERT_ID(600), a text and a prepared
 *     SELECT LAST_INSERT_ID() both return 600 (they run within the
 *     mysql-auto_increment_delay_multiplex window that the statement opens);
 *   - after an INSERT, a prepared SELECT LAST_INSERT_ID() and SELECT @@IDENTITY
 *     return its id.
 *
 *   New session, after other sessions set a value and disconnected (repeated
 *   ITERATIONS times; every read must be clean):
 *   - prepared SELECT LAST_INSERT_ID() and SELECT @@IDENTITY return 0 after
 *     SELECT LAST_INSERT_ID(expr), text or prepared, and so do
 *     SELECT @@session.identity and SELECT @@SESSION.LAST_INSERT_ID;
 *   - SELECT LAST_INSERT_ID() AS id returns 0 after SELECT LAST_INSERT_ID(expr),
 *     also when the new session ran SELECT 1 first (it does not change
 *     LAST_INSERT_ID());
 *   - after an INSERT (with mysql-auto_increment_delay_multiplex=0, so that its
 *     connection goes back to the pool at once): SELECT LAST_INSERT_ID() AS id,
 *     SELECT ... WHERE id=LAST_INSERT_ID() and a prepared SELECT LAST_INSERT_ID(),
 *     with a first SELECT 1, return 0; and after the new session's own INSERT
 *     with an explicit AUTO_INCREMENT value (which does not change
 *     LAST_INSERT_ID()), SELECT LAST_INSERT_ID() AS id and
 *     INSERT ... VALUES (LAST_INSERT_ID()) see 0;
 *   - SELECT FOUND_ROWS() and SELECT ROW_COUNT(), text and prepared, do not
 *     return the row count of another session's SELECT, DESCRIBE or UPDATE, and
 *     SELECT FOUND_ROWS() after a first DO 1 (which does not change it) neither.
 *
 *   Finally two sessions take turns: X updates 1 row, Y 2 rows, X reads
 *   ROW_COUNT(). X never reads 2, and backend connections are created for the
 *   reads that found Y's value (Server_Connections_created grows). The test
 *   reports how many, and how many for 50 reads after X's own statement.
 *
 *   Creates the database reg_6807 on the backend, and the hostgroup 68070 and
 *   the query rule 68 in ProxySQL; removes them at the end.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

namespace {

const int HG = 68070;
// Sorts before the query rules of the test infras, which route SELECTs of the
// test users to the reader hostgroup.
const int RULE_ID = 68;
const int ITERATIONS = 5;
const int SETTER_SESSIONS = 8;
// Values set by the session that runs first. None of them is the value a new
// connection returns.
const long long TABLE_ROWS = 23;
const long long FOUND_ROWS_SET = 17;

CommandLine cl;
MYSQL* admin = nullptr;


bool run(MYSQL* mysql, const std::string& query) {
	if (mysql_query(mysql, query.c_str())) {
		diag("Query '%s' failed: %s", query.c_str(), mysql_error(mysql));
		return false;
	}
	MYSQL_RES* res = mysql_store_result(mysql);
	if (res) mysql_free_result(res);
	return true;
}

// The first column of the first row of a text query.
bool text_value(MYSQL* mysql, const std::string& query, long long& value) {
	if (mysql_query(mysql, query.c_str())) {
		diag("Query '%s' failed: %s", query.c_str(), mysql_error(mysql));
		return false;
	}
	MYSQL_RES* res = mysql_store_result(mysql);
	if (!res) {
		diag("Query '%s' returned no result set", query.c_str());
		return false;
	}
	MYSQL_ROW row = mysql_fetch_row(res);
	const bool found = row && row[0];
	if (found) value = strtoll(row[0], nullptr, 10);
	mysql_free_result(res);
	if (!found) diag("Query '%s' returned no value", query.c_str());
	return found;
}

// The first column of the first row of a prepared statement.
bool stmt_value(MYSQL* mysql, const std::string& query, long long& value) {
	MYSQL_STMT* stmt = mysql_stmt_init(mysql);
	if (!stmt) return false;
	bool ok_ = false;
	long long data = 0;
	my_bool is_null = 0;
	unsigned long length = 0;
	MYSQL_BIND bind;
	memset(&bind, 0, sizeof(bind));
	bind.buffer_type = MYSQL_TYPE_LONGLONG;
	bind.buffer = &data;
	bind.is_null = &is_null;
	bind.length = &length;
	if (mysql_stmt_prepare(stmt, query.c_str(), query.size())) {
		diag("Prepare of '%s' failed: %s", query.c_str(), mysql_stmt_error(stmt));
	} else if (mysql_stmt_execute(stmt)) {
		diag("Execute of '%s' failed: %s", query.c_str(), mysql_stmt_error(stmt));
	} else if (mysql_stmt_bind_result(stmt, &bind) || mysql_stmt_store_result(stmt)) {
		diag("Result of '%s' failed: %s", query.c_str(), mysql_stmt_error(stmt));
	} else if (mysql_stmt_fetch(stmt) != 0 || is_null) {
		diag("Execute of '%s' returned no value", query.c_str());
	} else {
		value = data;
		ok_ = true;
	}
	mysql_stmt_close(stmt);
	return ok_;
}

MYSQL* new_session() {
	MYSQL* mysql = mysql_init(NULL);
	if (!mysql_real_connect(mysql, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		diag("Connection to ProxySQL failed: %s", mysql_error(mysql));
		mysql_close(mysql);
		return nullptr;
	}
	return mysql;
}

// Runs 'setter' in a session that then disconnects, then 'reader' as the
// statements of a new session. Returns the number of iterations in which the
// value read differs from 'expected' (or, when 'leaked' is set, equals it).
struct Case {
	const char* name;
	std::vector<std::string> setter;
	bool setter_prepared;
	std::vector<std::string> reader_before; // run by the new session first
	std::string reader;
	bool reader_prepared;
	long long value; // expected value, or the leaked value when 'leaked' is set
	bool leaked;
};

void check_case(const Case& c) {
	int failures = 0;
	std::string values;
	for (int i = 0; i < ITERATIONS; i++) {
		// The setting statements run in several sessions, one after the other. ProxySQL
		// keeps backend connections in per-thread caches, and a new session may run on any
		// worker thread: this way the connections the reading session can get were last
		// used by a setting session.
		bool setup = true;
		for (int s = 0; s < SETTER_SESSIONS && setup; s++) {
			MYSQL* a = new_session();
			if (!a) { setup = false; break; }
			for (const auto& q : c.setter) {
				long long ignored = 0;
				setup = setup && (c.setter_prepared ? stmt_value(a, q, ignored) : run(a, q));
			}
			mysql_close(a);
		}
		MYSQL* b = new_session();
		if (!setup || !b) {
			failures++;
			if (b) mysql_close(b);
			continue;
		}
		bool read = true;
		for (const auto& q : c.reader_before) read = read && run(b, q);
		long long v = 0;
		read = read && (c.reader_prepared ? stmt_value(b, c.reader, v) : text_value(b, c.reader, v));
		mysql_close(b);
		values += (values.empty() ? "" : ",") + (read ? std::to_string(v) : std::string("error"));
		const bool bad = !read || (c.leaked ? v == c.value : v != c.value);
		if (bad) {
			failures++;
			diag("%s: iteration %d read %lld", c.name, i, v);
		}
	}
	diag("%s: values read: %s", c.name, values.c_str());
	if (c.leaked) {
		ok(failures == 0, "%s: never returns the other session's %lld (%d of %d iterations did)",
			c.name, c.value, failures, ITERATIONS);
	} else {
		ok(failures == 0, "%s: returns %lld (%d of %d iterations did not)",
			c.name, c.value, failures, ITERATIONS);
	}
}

std::string scalar(MYSQL* admin, const std::string& query) {
	std::string value;
	if (mysql_query(admin, query.c_str()) == 0) {
		MYSQL_RES* res = mysql_store_result(admin);
		if (res) {
			MYSQL_ROW row = mysql_fetch_row(res);
			if (row && row[0]) value = row[0];
			mysql_free_result(res);
		}
	} else {
		diag("Admin query '%s' failed: %s", query.c_str(), mysql_error(admin));
	}
	return value;
}

void cleanup(MYSQL* admin) {
	MYSQL* m = new_session();
	if (m) {
		run(m, "DROP DATABASE IF EXISTS reg_6807");
		mysql_close(m);
	}
	run(admin, "DELETE FROM mysql_query_rules WHERE rule_id=" + std::to_string(RULE_ID));
	run(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
	run(admin, "DELETE FROM mysql_servers WHERE hostgroup_id=" + std::to_string(HG));
	run(admin, "LOAD MYSQL SERVERS TO RUNTIME");
}

} // namespace

int main(int, char**) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(1 + 5 + 21 + 2);

	admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		diag("Connection to the ProxySQL Admin failed: %s", mysql_error(admin));
		return exit_status();
	}

	const std::string user = cl.username;
	const std::string default_hg = scalar(admin,
		"SELECT default_hostgroup FROM runtime_mysql_users WHERE username='" + user + "' LIMIT 1");
	const std::string host = scalar(admin, "SELECT hostname FROM runtime_mysql_servers WHERE hostgroup_id=" +
		default_hg + " AND status='ONLINE' ORDER BY hostname, port LIMIT 1");
	const std::string port = scalar(admin, "SELECT port FROM runtime_mysql_servers WHERE hostgroup_id=" +
		default_hg + " AND status='ONLINE' ORDER BY hostname, port LIMIT 1");
	const std::string delay = scalar(admin,
		"SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-auto_increment_delay_multiplex'");
	diag("User '%s', default hostgroup %s, backend %s:%s, mysql-auto_increment_delay_multiplex=%s",
		user.c_str(), default_hg.c_str(), host.c_str(), port.c_str(), delay.c_str());

	// The table is created through the default hostgroup, so the first
	// session of the checks below finds no connection in the test hostgroup.
	bool configured = !host.empty() && !port.empty();
	if (configured) {
		MYSQL* m = new_session();
		std::string rows = "INSERT INTO reg_6807.t (v) VALUES (0)";
		for (int i = 1; i < TABLE_ROWS; i++) rows += ",(0)";
		configured = m &&
			run(m, "CREATE DATABASE IF NOT EXISTS reg_6807") &&
			run(m, "DROP TABLE IF EXISTS reg_6807.t") &&
			run(m, "CREATE TABLE reg_6807.t (id INT AUTO_INCREMENT PRIMARY KEY, v INT NOT NULL)") &&
			run(m, "DROP TABLE IF EXISTS reg_6807.child") &&
			run(m, "CREATE TABLE reg_6807.child (pid BIGINT NOT NULL)") &&
			run(m, rows) &&
			// rows whose ids are the values the LAST_INSERT_ID(expr) cases set, so that
			// SELECT ... WHERE id=LAST_INSERT_ID() finds a row when such a value leaks
			run(m, "INSERT INTO reg_6807.t (id, v) VALUES (500,0),(501,0),(502,0),(503,0),(504,0),(600,0)");
		if (m) mysql_close(m);
	}
	configured = configured &&
		run(admin, "DELETE FROM mysql_servers WHERE hostgroup_id=" + std::to_string(HG)) &&
		run(admin, "INSERT INTO mysql_servers (hostgroup_id, hostname, port, max_connections, comment) VALUES (" +
			std::to_string(HG) + ", '" + host + "', " + port + ", 1, 'reg_test_6807')") &&
		run(admin, "LOAD MYSQL SERVERS TO RUNTIME") &&
		run(admin, "DELETE FROM mysql_query_rules WHERE rule_id=" + std::to_string(RULE_ID)) &&
		run(admin, "INSERT INTO mysql_query_rules (rule_id, active, username, destination_hostgroup, apply, comment) "
			"VALUES (" + std::to_string(RULE_ID) + ", 1, '" + user + "', " + std::to_string(HG) + ", 1, 'reg_test_6807')") &&
		run(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
	ok(configured, "Hostgroup %d with one connection to %s:%s, and table reg_6807.t of %lld rows",
		HG, host.c_str(), port.c_str(), TABLE_ROWS);
	if (!configured) {
		skip(5 + 21 + 2, "setup failed");
		cleanup(admin);
		mysql_close(admin);
		return exit_status();
	}

	// Same session.
	{
		MYSQL* m = new_session();
		long long v = -2;
		bool r = m && run(m, "SELECT SQL_CALC_FOUND_ROWS id FROM reg_6807.t WHERE id <= 23 LIMIT 2") && text_value(m, "SELECT FOUND_ROWS()", v);
		ok(r && v == TABLE_ROWS, "Same session: FOUND_ROWS() after SELECT SQL_CALC_FOUND_ROWS on %lld rows returns %lld", TABLE_ROWS, v);
		if (m) mysql_close(m);
	}
	{
		MYSQL* m = new_session();
		long long t = -1, p = -1;
		bool r = m && run(m, "SELECT LAST_INSERT_ID(600)") && stmt_value(m, "SELECT LAST_INSERT_ID()", p);
		ok(r && p == 600, "Same session: prepared SELECT LAST_INSERT_ID() after SELECT LAST_INSERT_ID(600) returns %lld", p);
		r = m && text_value(m, "SELECT LAST_INSERT_ID()", t);
		ok(r && t == 600, "Same session: SELECT LAST_INSERT_ID() after SELECT LAST_INSERT_ID(600) returns %lld", t);
		if (m) mysql_close(m);
	}
	{
		MYSQL* m = new_session();
		long long id = -1, p = -1, i = -1;
		bool r = m && run(m, "INSERT INTO reg_6807.t (v) VALUES (1)") && text_value(m, "SELECT MAX(id) FROM reg_6807.t", id) &&
			stmt_value(m, "SELECT LAST_INSERT_ID()", p);
		ok(r && p == id, "Same session: prepared SELECT LAST_INSERT_ID() after an INSERT returns %lld, the id %lld", p, id);
		r = m && stmt_value(m, "SELECT @@IDENTITY", i);
		ok(r && i == id, "Same session: prepared SELECT @@IDENTITY after an INSERT returns %lld, the id %lld", i, id);
		if (m) mysql_close(m);
	}

	// New session.
	const std::vector<std::string> insert_then_idle = { "INSERT INTO reg_6807.t (v) VALUES (2)" };

	const std::vector<Case> cases = {
		{"Prepared SELECT LAST_INSERT_ID() after another session's SELECT LAST_INSERT_ID(500)",
			{"SELECT LAST_INSERT_ID(500)"}, false, {}, "SELECT LAST_INSERT_ID()", true, 0, false},
		{"Prepared SELECT LAST_INSERT_ID() after another session's prepared SELECT LAST_INSERT_ID(501)",
			{"SELECT LAST_INSERT_ID(501)"}, true, {}, "SELECT LAST_INSERT_ID()", true, 0, false},
		{"Prepared SELECT @@IDENTITY after another session's SELECT LAST_INSERT_ID(502)",
			{"SELECT LAST_INSERT_ID(502)"}, false, {}, "SELECT @@IDENTITY", true, 0, false},
		{"SELECT LAST_INSERT_ID() AS id after another session's SELECT LAST_INSERT_ID(503)",
			{"SELECT LAST_INSERT_ID(503)"}, false, {}, "SELECT LAST_INSERT_ID() AS id", false, 0, false},
		{"SELECT LAST_INSERT_ID() AS id, after SELECT 1, after another session's SELECT LAST_INSERT_ID(504)",
			{"SELECT LAST_INSERT_ID(504)"}, false, {"SELECT 1"}, "SELECT LAST_INSERT_ID() AS id", false, 0, false},
		{"SELECT LAST_INSERT_ID() AS id after another session's INSERT",
			insert_then_idle, false, {}, "SELECT LAST_INSERT_ID() AS id", false, 0, false},
		{"SELECT FOUND_ROWS() after another session's SELECT of 17 rows",
			{"SELECT id FROM reg_6807.t LIMIT 17"}, false, {}, "SELECT FOUND_ROWS()", false, FOUND_ROWS_SET, true},
		{"Prepared SELECT FOUND_ROWS() after another session's SELECT of 17 rows",
			{"SELECT id FROM reg_6807.t LIMIT 17"}, false, {}, "SELECT FOUND_ROWS()", true, FOUND_ROWS_SET, true},
		{"SELECT ROW_COUNT() after another session's UPDATE",
			{"UPDATE reg_6807.t SET v=v+1 WHERE id <= 23"}, false, {}, "SELECT ROW_COUNT()", false, TABLE_ROWS, true},
		{"Prepared SELECT ROW_COUNT() after another session's UPDATE",
			{"UPDATE reg_6807.t SET v=v+1 WHERE id <= 23"}, false, {}, "SELECT ROW_COUNT()", true, TABLE_ROWS, true},
		// The new session runs a statement first: SELECT 1 does not change LAST_INSERT_ID(),
		// and DO does not change FOUND_ROWS().
		{"SELECT LAST_INSERT_ID() AS id, after SELECT 1, after another session's INSERT",
			insert_then_idle, false, {"SELECT 1"}, "SELECT LAST_INSERT_ID() AS id", false, 0, false},
		{"Prepared SELECT LAST_INSERT_ID() AS id, after SELECT 1, after another session's INSERT",
			insert_then_idle, false, {"SELECT 1"}, "SELECT LAST_INSERT_ID() AS id", true, 0, false},
		{"Prepared SELECT LAST_INSERT_ID(), after SELECT 1, after another session's INSERT",
			insert_then_idle, false, {"SELECT 1"}, "SELECT LAST_INSERT_ID()", true, 0, false},
		{"SELECT ... WHERE id=LAST_INSERT_ID(), after SELECT 1, after another session's INSERT",
			insert_then_idle, false, {"SELECT 1"}, "SELECT COUNT(*) FROM reg_6807.t WHERE id=LAST_INSERT_ID()", false, 0, false},
		{"Prepared SELECT ... WHERE id=LAST_INSERT_ID(), after SELECT 1, after another session's INSERT",
			insert_then_idle, false, {"SELECT 1"}, "SELECT COUNT(*) FROM reg_6807.t WHERE id=LAST_INSERT_ID()", true, 0, false},
		{"SELECT FOUND_ROWS(), after DO 1, after another session's SELECT of 17 rows",
			{"SELECT id FROM reg_6807.t LIMIT 17"}, false, {"DO 1"}, "SELECT FOUND_ROWS()", false, FOUND_ROWS_SET, true},
		// @@SESSION. and @@LOCAL. read the same value as @@IDENTITY and @@LAST_INSERT_ID.
		{"SELECT @@session.identity AS i after another session's SELECT LAST_INSERT_ID(505)",
			{"SELECT LAST_INSERT_ID(505)"}, false, {}, "SELECT @@session.identity AS i", false, 0, false},
		{"Prepared SELECT @@SESSION.LAST_INSERT_ID AS i after another session's SELECT LAST_INSERT_ID(506)",
			{"SELECT LAST_INSERT_ID(506)"}, false, {}, "SELECT @@SESSION.LAST_INSERT_ID AS i", true, 0, false},
		// DESCRIBE is not a SELECT, and sets FOUND_ROWS() to its row count (2 columns).
		{"SELECT FOUND_ROWS() after another session's DESCRIBE",
			{"DESCRIBE reg_6807.t"}, false, {}, "SELECT FOUND_ROWS()", false, 2, true},
		// An INSERT with an explicit AUTO_INCREMENT value reports it in the OK packet but
		// does not change LAST_INSERT_ID(): the connection still holds the other session's id.
		{"SELECT LAST_INSERT_ID() AS id, after an explicit-id INSERT, after another session's INSERT",
			{"INSERT INTO reg_6807.t (v) VALUES (2)"}, false,
			{"INSERT INTO reg_6807.t (id, v) VALUES (700, 0) ON DUPLICATE KEY UPDATE v=v+1"},
			"SELECT LAST_INSERT_ID() AS id", false, 0, false},
		{"INSERT ... VALUES (LAST_INSERT_ID()), after an explicit-id INSERT, after another session's INSERT",
			{"DELETE FROM reg_6807.child", "INSERT INTO reg_6807.t (v) VALUES (2)"}, false,
			{"INSERT INTO reg_6807.t (id, v) VALUES (701, 0) ON DUPLICATE KEY UPDATE v=v+1",
				"INSERT INTO reg_6807.child (pid) VALUES (LAST_INSERT_ID())"},
			"SELECT IFNULL(MAX(pid), 0) FROM reg_6807.child", false, 0, false},
	};
	for (const auto& c : cases) {
		// An INSERT keeps its backend connection for mysql-auto_increment_delay_multiplex
		// statements. With 0, the connection goes back to the pool right after the INSERT,
		// with the id set, as it does once that window has passed.
		bool insert_setter = false;
		for (const auto& q : c.setter) insert_setter = insert_setter || q.rfind("INSERT", 0) == 0;
		for (const auto& q : c.reader_before) insert_setter = insert_setter || q.rfind("INSERT", 0) == 0;
		if (insert_setter) {
			run(admin, "SET mysql-auto_increment_delay_multiplex=0");
			run(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		}
		check_case(c);
		if (insert_setter) {
			run(admin, "SET mysql-auto_increment_delay_multiplex=" + (delay.empty() ? std::string("5") : delay));
			run(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		}
	}

	// Two sessions take turns: X runs an UPDATE of 1 row, Y an UPDATE of 2 rows, then X
	// reads ROW_COUNT(). X must never read Y's 2. Connections are counted with
	// Server_Connections_created: a read that finds Y's value on its connection gets a
	// new one. Then X alone runs the same 50 times.
	{
		const std::string created = "SELECT variable_value FROM stats_mysql_global WHERE variable_name='Server_Connections_created'";
		MYSQL* x = new_session();
		MYSQL* y = new_session();
		const int rounds = 50;
		int leaks = 0;
		std::string values;
		const long long before_alternating = atoll(scalar(admin, created).c_str());
		for (int i = 0; x && y && i < rounds; i++) {
			long long v = 0;
			run(x, "UPDATE reg_6807.t SET v=v+1 WHERE id=1");
			run(y, "UPDATE reg_6807.t SET v=v+1 WHERE id<=2");
			if (text_value(x, "SELECT ROW_COUNT()", v) && v == 2) leaks++;
			if (i < 10) values += (values.empty() ? "" : ",") + std::to_string(v);
		}
		const long long after_alternating = atoll(scalar(admin, created).c_str());
		for (int i = 0; x && i < rounds; i++) {
			long long v = 0;
			run(x, "UPDATE reg_6807.t SET v=v+1 WHERE id=1");
			text_value(x, "SELECT ROW_COUNT()", v);
		}
		const long long after_single = atoll(scalar(admin, created).c_str());
		diag("Alternating sessions: first ROW_COUNT() values read by X: %s", values.c_str());
		diag("Backend connections created: %lld for %d ROW_COUNT() reads after another session's statement,"
			" %lld for %d ROW_COUNT() reads after the session's own statement",
			after_alternating - before_alternating, rounds, after_single - after_alternating, rounds);
		ok(x && y && leaks == 0, "Alternating sessions: X never reads the ROW_COUNT() of Y (%d of %d reads did)",
			leaks, rounds);
		ok(after_alternating - before_alternating > 0,
			"Alternating sessions: reads that found Y's value on their connection got a new one (%lld created)",
			after_alternating - before_alternating);
		if (x) mysql_close(x);
		if (y) mysql_close(y);
	}

	cleanup(admin);
	mysql_close(admin);
	return exit_status();
}
