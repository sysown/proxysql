/**
 * @file reg_test_6815_optimizer_switch_carry-t.cpp
 * @brief A client session's optimizer_switch does not depend on the flags other
 *   sessions set on the pooled backend connection it uses (#6815).
 *
 * @details MySQL applies 'SET optimizer_switch=...' on top of the session's
 *   current value: only the named flags change. ProxySQL tracks the variable per
 *   client session and sets it on the backend connection the session uses. With
 *   multiplexing, that connection may carry the flags another session set. They
 *   must not leak into the new session, nor accumulate over sessions.
 *
 *   The test routes the test user to a hostgroup of its own, with one backend
 *   server and mysql_servers.max_connections=1, so that a new session gets the
 *   backend connection the previous session left in the pool. In each case,
 *   setter sessions first set some flags to off, run SELECT 1 and disconnect.
 *   Then a new session runs its statements and reads @@optimizer_switch. The
 *   value it reads must be the global value with the flags this session set, and
 *   only those, in each of ITERATIONS iterations:
 *   - a session that sets nothing;
 *   - a session that sets another flag (the case of the issue);
 *   - a session that sets two flags in one SET;
 *   - a session that sets a flag after several sessions set one flag each;
 *   - a session that sets two flags in two statements: both apply;
 *   - a session that sets a flag off, then on again;
 *   - a session that sets 'default,<flag>=off', or '<flag>=off,default'
 *     (MySQL applies 'default' first, wherever it is);
 *   - a session that sets a flag, then optimizer_switch=DEFAULT.
 *
 *   Finally, a session that set a flag runs 10 statements: ProxySQL sends no
 *   further SET to the backend (Com_set_option does not grow), so the tracked
 *   value of the connection matches the session's.
 *
 *   Creates the hostgroup 68150 and the query rule 69 in ProxySQL; removes them
 *   at the end.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

namespace {

const int HG = 68150;
// Sorts before the query rules of the test infras, which route SELECTs of the
// test users to the reader hostgroup.
const int RULE_ID = 69;
const int ITERATIONS = 5;

CommandLine cl;

bool run(MYSQL* mysql, const std::string& query) {
	if (mysql_query(mysql, query.c_str())) {
		diag("Query '%s' failed: %s", query.c_str(), mysql_error(mysql));
		return false;
	}
	MYSQL_RES* res = mysql_store_result(mysql);
	if (res) mysql_free_result(res);
	return true;
}

// The given column of the first row of a query.
bool value_of(MYSQL* mysql, const std::string& query, std::string& value, unsigned int column = 0) {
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
	const bool found = row && mysql_num_fields(res) > column && row[column];
	if (found) value = row[column];
	mysql_free_result(res);
	if (!found) diag("Query '%s' returned no value", query.c_str());
	return found;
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

typedef std::map<std::string, std::string> Flags;

Flags parse_flags(const std::string& value) {
	Flags flags;
	size_t start = 0;
	while (start < value.size()) {
		size_t comma = value.find(',', start);
		if (comma == std::string::npos) comma = value.size();
		const std::string element = value.substr(start, comma - start);
		const size_t eq = element.find('=');
		if (eq != std::string::npos) flags[element.substr(0, eq)] = element.substr(eq + 1);
		start = comma + 1;
	}
	return flags;
}

// The flags whose value differs from 'expected', as "flag=read(expected)".
std::string differences(const Flags& read, const Flags& expected) {
	std::string diff;
	for (const auto& f : expected) {
		auto it = read.find(f.first);
		const std::string r = it == read.end() ? std::string("missing") : it->second;
		if (r != f.second) diff += (diff.empty() ? "" : ",") + f.first + "=" + r + "(" + f.second + ")";
	}
	for (const auto& f : read) {
		if (expected.find(f.first) == expected.end()) diff += (diff.empty() ? "" : ",") + f.first + "=" + f.second + "(missing)";
	}
	return diff;
}

Flags global_flags;

struct Case {
	std::string name;
	// Each inner vector is one setter session: the SET statements it runs before
	// it reads @@optimizer_switch and disconnects.
	std::vector<std::vector<std::string>> setters;
	// The statements of the new session, before it reads @@optimizer_switch.
	std::vector<std::string> reader;
	// The flags that differ from the global value for the new session.
	Flags expected_off;
};

void check_case(const Case& c) {
	Flags expected = global_flags;
	for (const auto& f : c.expected_off) expected[f.first] = f.second;
	int failures = 0;
	std::string first_diff;
	for (int i = 0; i < ITERATIONS; i++) {
		bool setup = true;
		for (const auto& setter : c.setters) {
			MYSQL* a = new_session();
			if (!a) { setup = false; break; }
			for (const auto& q : setter) setup = setup && run(a, q);
			// A statement, so that ProxySQL sets the session's value on the backend
			// connection. Not a read of @@optimizer_switch: ProxySQL disables
			// multiplexing for the connection of a session that reads a variable
			// not listed in mysql-keep_multiplexing_variables.
			setup = setup && run(a, "SELECT 1");
			mysql_close(a);
		}
		MYSQL* b = new_session();
		if (!setup || !b) {
			failures++;
			if (b) mysql_close(b);
			continue;
		}
		bool read = true;
		for (const auto& q : c.reader) read = read && run(b, q);
		std::string value;
		std::string thread_id;
		read = read && value_of(b, "SELECT CONNECTION_ID()", thread_id) &&
			value_of(b, "SELECT @@optimizer_switch", value);
		mysql_close(b);
		const std::string diff = read ? differences(parse_flags(value), expected) : std::string("error");
		if (!diff.empty()) {
			failures++;
			diag("%s: iteration %d, backend thread %s, flags read(expected): %s",
				c.name.c_str(), i, thread_id.c_str(), diff.c_str());
			if (first_diff.empty()) first_diff = diff;
		}
	}
	ok(failures == 0, "%s: the session reads the global value with its own flags only (%d of %d iterations did not%s%s)",
		c.name.c_str(), failures, ITERATIONS, first_diff.empty() ? "" : "; first: ", first_diff.c_str());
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
	run(admin, "DELETE FROM mysql_query_rules WHERE rule_id=" + std::to_string(RULE_ID));
	run(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
	run(admin, "DELETE FROM mysql_servers WHERE hostgroup_id=" + std::to_string(HG));
	run(admin, "LOAD MYSQL SERVERS TO RUNTIME");
}

std::string set_off(const std::string& flag) {
	return "SET optimizer_switch='" + flag + "=off'";
}

} // namespace

int main(int, char**) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	const int cases = 9;
	plan(1 + cases + 1);

	MYSQL* admin = mysql_init(NULL);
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
	const std::string multiplexing = scalar(admin,
		"SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-multiplexing'");
	diag("User '%s', default hostgroup %s, backend %s:%s, mysql-multiplexing=%s",
		user.c_str(), default_hg.c_str(), host.c_str(), port.c_str(), multiplexing.c_str());

	bool configured = !host.empty() && !port.empty() &&
		run(admin, "DELETE FROM mysql_servers WHERE hostgroup_id=" + std::to_string(HG)) &&
		run(admin, "INSERT INTO mysql_servers (hostgroup_id, hostname, port, max_connections, comment) VALUES (" +
			std::to_string(HG) + ", '" + host + "', " + port + ", 1, 'reg_test_6815')") &&
		run(admin, "LOAD MYSQL SERVERS TO RUNTIME") &&
		run(admin, "DELETE FROM mysql_query_rules WHERE rule_id=" + std::to_string(RULE_ID)) &&
		run(admin, "INSERT INTO mysql_query_rules (rule_id, active, username, destination_hostgroup, apply, comment) "
			"VALUES (" + std::to_string(RULE_ID) + ", 1, '" + user + "', " + std::to_string(HG) + ", 1, 'reg_test_6815')") &&
		run(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");

	// Flags that exist on MySQL 5.7 and later, and are on in the global value.
	std::vector<std::string> flags;
	std::string global;
	if (configured) {
		MYSQL* m = new_session();
		configured = m && value_of(m, "SELECT @@GLOBAL.optimizer_switch", global);
		if (m) mysql_close(m);
		global_flags = parse_flags(global);
		for (const char* f : { "index_merge", "mrr", "materialization", "semijoin", "derived_merge",
				"index_condition_pushdown", "index_merge_union", "firstmatch" }) {
			auto it = global_flags.find(f);
			if (it != global_flags.end() && it->second == "on") flags.push_back(f);
		}
		diag("Global optimizer_switch: %s", global.c_str());
	}
	configured = configured && flags.size() >= 6;
	ok(configured, "Hostgroup %d with one connection to %s:%s, and %zu flags that are on in the global value",
		HG, host.c_str(), port.c_str(), flags.size());
	if (!configured) {
		skip(cases + 1, "setup failed");
		cleanup(admin);
		mysql_close(admin);
		return exit_status();
	}

	const std::vector<std::string> a_sets_0 = { set_off(flags[0]) };
	const std::vector<Case> all = {
		{"No SET, after another session set " + flags[0] + "=off",
			{ a_sets_0 }, {}, {}},
		{"SET " + flags[1] + "=off, after another session set " + flags[0] + "=off",
			{ a_sets_0 }, { set_off(flags[1]) }, {{flags[1], "off"}}},
		{"SET " + flags[5] + "=off, after 5 sessions set one other flag each",
			{ {set_off(flags[0])}, {set_off(flags[1])}, {set_off(flags[2])}, {set_off(flags[3])}, {set_off(flags[4])} },
			{ set_off(flags[5]) }, {{flags[5], "off"}}},
		{"SET " + flags[1] + "=off, statement, SET " + flags[2] + "=off, after another session set " + flags[0] + "=off",
			{ a_sets_0 }, { set_off(flags[1]), "SELECT 1", set_off(flags[2]) }, {{flags[1], "off"}, {flags[2], "off"}}},
		{"SET " + flags[1] + "=off, statement, SET " + flags[1] + "=on, after another session set " + flags[0] + "=off",
			{ a_sets_0 }, { set_off(flags[1]), "SELECT 1", "SET optimizer_switch='" + flags[1] + "=on'" }, {}},
		{"SET " + flags[1] + "=off, statement, SET 'default," + flags[2] + "=off', after another session set " + flags[0] + "=off",
			{ a_sets_0 }, { set_off(flags[1]), "SELECT 1", "SET optimizer_switch='default," + flags[2] + "=off'" },
			{{flags[2], "off"}}},
		{"SET " + flags[1] + "=off, statement, SET '" + flags[2] + "=off,default', after another session set " + flags[0] + "=off",
			{ a_sets_0 }, { set_off(flags[1]), "SELECT 1", "SET optimizer_switch='" + flags[2] + "=off,default'" },
			{{flags[2], "off"}}},
		{"SET " + flags[1] + "=off, statement, SET optimizer_switch=DEFAULT, after another session set " + flags[0] + "=off",
			{ a_sets_0 }, { set_off(flags[1]), "SELECT 1", "SET optimizer_switch=DEFAULT" }, {}},
		{"SET '" + flags[1] + "=off," + flags[2] + "=off', after another session set " + flags[0] + "=off",
			{ a_sets_0 }, { "SET optimizer_switch='" + flags[1] + "=off," + flags[2] + "=off'" },
			{{flags[1], "off"}, {flags[2], "off"}}},
	};
	for (const auto& c : all) check_case(c);

	// The value set on the connection is tracked with the session's hash: further
	// statements do not set it again.
	{
		MYSQL* m = new_session();
		std::string before, after;
		bool r = m && run(m, set_off(flags[0])) && run(m, "SELECT 1") &&
			value_of(m, "SHOW SESSION STATUS LIKE 'Com_set_option'", before, 1);
		for (int i = 0; r && i < 10; i++) r = run(m, "SELECT 1");
		r = r && value_of(m, "SHOW SESSION STATUS LIKE 'Com_set_option'", after, 1);
		ok(r && before == after, "No SET is sent again for 10 statements after the session's SET (Com_set_option %s, then %s)",
			before.c_str(), after.c_str());
		if (m) mysql_close(m);
	}

	cleanup(admin);
	mysql_close(admin);
	return exit_status();
}
