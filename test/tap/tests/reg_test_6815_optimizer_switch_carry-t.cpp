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
 *   Routes the fixture user to hostgroup 68150 through its default and explicit
 *   routes. Restores the routing after the test.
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
bool value_of(MYSQL* mysql, const std::string& query, std::string& value, unsigned int column = 0,
	std::string* second = nullptr) {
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
	const bool found = row && mysql_num_fields(res) > column && row[column] &&
		(!second || (mysql_num_fields(res) > column + 1 && row[column + 1]));
	if (found) value = row[column];
	if (found && second) *second = row[column + 1];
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

int check_case(const Case& c) {
	Flags expected = global_flags;
	for (const auto& f : c.expected_off) expected[f.first] = f.second;
	int failures = 0;
	int reused = 0;
	std::string first_diff;
	for (int i = 0; i < ITERATIONS; i++) {
		bool setup = true;
		std::string setter_thread_id;
		for (const auto& setter : c.setters) {
			MYSQL* a = new_session();
			if (!a) { setup = false; break; }
			for (const auto& q : setter) setup = setup && run(a, q);
			// A statement, so that ProxySQL sets the session's value on the backend
			// connection. Not a read of @@optimizer_switch: ProxySQL disables
			// multiplexing for the connection of a session that reads a variable
			// not listed in mysql-keep_multiplexing_variables.
			setup = setup && value_of(a, "SELECT CONNECTION_ID(), 1", setter_thread_id);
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
		read = read && value_of(b, "SELECT CONNECTION_ID(), @@optimizer_switch", thread_id, 0, &value);
		mysql_close(b);
		if (read && setter_thread_id == thread_id) ++reused;
		const std::string diff = read ? differences(parse_flags(value), expected) : "error";
		if (!diff.empty()) {
			failures++;
			diag("%s: iteration %d, backend thread %s, flags read(expected): %s",
				c.name.c_str(), i, thread_id.c_str(), diff.c_str());
			if (first_diff.empty()) first_diff = diff;
		}
	}
	ok(failures == 0, "%s: flags match, physical reuse %d/%d, mismatches %d%s%s",
		c.name.c_str(), reused, ITERATIONS, failures, first_diff.empty() ? "" : "; first: ", first_diff.c_str());
	return reused;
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

using RuleDestinations = std::vector<std::pair<std::string, std::string>>;

bool read_rule_destinations(MYSQL* admin, RuleDestinations& rules) {
	const std::string user = cl.username;
	const std::string query = "SELECT rule_id, destination_hostgroup FROM mysql_query_rules "
		"WHERE username='" + user + "' AND destination_hostgroup >= 0";
	if (mysql_query(admin, query.c_str()) != 0) return false;
	MYSQL_RES* result = mysql_store_result(admin);
	if (!result) return false;
	while (MYSQL_ROW row = mysql_fetch_row(result)) rules.emplace_back(row[0], row[1]);
	mysql_free_result(result);
	return true;
}

void cleanup(MYSQL* admin, const std::string& default_hg, const RuleDestinations& rules) {
	for (const auto& entry : rules) {
		run(admin, "UPDATE mysql_query_rules SET destination_hostgroup=" + entry.second +
			" WHERE rule_id=" + entry.first);
	}
	run(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
	if (!default_hg.empty()) {
		run(admin, "UPDATE mysql_users SET default_hostgroup=" + default_hg + " WHERE username='" + cl.username + "'");
		run(admin, "LOAD MYSQL USERS TO RUNTIME");
	}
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
	plan(1 + cases + 10);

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

	RuleDestinations rules;
	bool configured = !host.empty() && !port.empty() && read_rule_destinations(admin, rules) &&
		run(admin, "DELETE FROM mysql_servers WHERE hostgroup_id=" + std::to_string(HG)) &&
		run(admin, "INSERT INTO mysql_servers (hostgroup_id, hostname, port, max_connections, comment) VALUES (" +
			std::to_string(HG) + ", '" + host + "', " + port + ", 1, 'reg_test_6815')") &&
		run(admin, "LOAD MYSQL SERVERS TO RUNTIME") &&
		run(admin, "UPDATE mysql_users SET default_hostgroup=" + std::to_string(HG) + " WHERE username='" + user + "'") &&
		run(admin, "LOAD MYSQL USERS TO RUNTIME") &&
		run(admin, "UPDATE mysql_query_rules SET destination_hostgroup=" + std::to_string(HG) +
			" WHERE username='" + user + "' AND destination_hostgroup >= 0") &&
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
		skip(cases + 10, "setup failed");
		cleanup(admin, default_hg, rules);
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
	int physical_reuse = 0;
	for (const auto& c : all) physical_reuse += check_case(c);
	ok(physical_reuse > 0, "MySQL reported %d cross-frontend reuses of a physical connection",
		physical_reuse);

	for (const auto& value : {std::string("proxy_unknown_optimizer_flag=off"), flags[0] + "=off,"}) {
		MYSQL* m = new_session();
		Flags expected = global_flags;
		expected[flags[1]] = "off";
		expected[flags[2]] = "off";
		const bool setup = m && run(m, set_off(flags[1])) && run(m, "SELECT 1");
		const std::string invalid_set = "SET optimizer_switch='" + value + "'";
		const bool rejected = setup && mysql_query(m, invalid_set.c_str()) != 0 && mysql_errno(m) == 1231;
		std::string observed;
		const bool recovered = setup && run(m, set_off(flags[2])) &&
			value_of(m, "SELECT @@optimizer_switch", observed) && parse_flags(observed) == expected;
		ok(rejected && recovered, "Invalid optimizer_switch value %s is rejected and leaves the previous flags intact",
			value.c_str());
		if (m) mysql_close(m);
	}

	{
		const std::string probe = "SELECT CONNECTION_ID(), @@SESSION.session_track_system_variables";
		MYSQL* baseline = new_session();
		std::string default_id, default_list;
		bool clean = baseline && value_of(baseline, probe, default_id, 0, &default_list);
		if (baseline) mysql_close(baseline);
		int reused = 0;
		for (int i = 0; clean && i < ITERATIONS * 4; ++i) {
			MYSQL* setter = new_session();
			std::string setter_id;
			clean = setter && mysql_query(setter, "SET optimizer_switch='proxy_unknown_optimizer_flag=off'") != 0 &&
				mysql_errno(setter) == 1231 && value_of(setter, "SELECT CONNECTION_ID(), 1", setter_id);
			if (setter) mysql_close(setter);
			MYSQL* reader = new_session();
			std::string reader_id, list;
			clean = clean && reader && value_of(reader, probe, reader_id, 0, &list) && list == default_list;
			if (reader) mysql_close(reader);
			if (clean && setter_id == reader_id) ++reused;
		}
		ok(clean && reused > 0, "A fresh frontend retains default tracking after an invalid SET, clean %d, physical reuse %d",
			clean, reused);
	}

	{
		MYSQL* m = new_session();
		std::string rows;
		const bool checked = m && run(m, "START TRANSACTION") && run(m, set_off(flags[1])) &&
			value_of(m, "SELECT ROW_COUNT()", rows);
		ok(checked && rows == "0", "optimizer_switch SET preserves native ROW_COUNT() (got %s)", rows.c_str());
		if (m) {
			run(m, "ROLLBACK");
			mysql_close(m);
		}
	}

	{
		MYSQL* m = new_session();
		MYSQL_STMT* stmt = m ? mysql_stmt_init(m) : nullptr;
		const std::string sql = "SET optimizer_switch='default," + flags[0] + "=off'";
		const bool prepared = stmt && mysql_stmt_prepare(stmt, sql.c_str(), sql.size()) == 0;
		if (stmt) mysql_stmt_close(stmt);
		std::string observed;
		const bool read = prepared && value_of(m, "SELECT @@optimizer_switch", observed);
		ok(read && parse_flags(observed) == global_flags, "PREPARE alone does not change optimizer_switch");
		if (m) mysql_close(m);
	}

	{
		MYSQL* m = new_session();
		MYSQL_STMT* stmt = m ? mysql_stmt_init(m) : nullptr;
		const std::string sql = "SET optimizer_switch=?";
		MYSQL_BIND bind {};
		const std::string valid = flags[1] + "=off";
		unsigned long length = valid.size();
		bind.buffer = const_cast<char*>(valid.data());
		bind.buffer_length = length;
		bind.length = &length;
		bind.buffer_type = MYSQL_TYPE_STRING;
		const bool setup = stmt && mysql_stmt_prepare(stmt, sql.c_str(), sql.size()) == 0 &&
			mysql_stmt_bind_param(stmt, &bind) == 0 && mysql_stmt_execute(stmt) == 0;
		MYSQL* other = new_session();
		const bool interleaved = other && run(other, set_off(flags[0])) && run(other, "SELECT 1");
		if (other) mysql_close(other);
		const std::string invalid = "proxy_unknown_optimizer_flag=off";
		length = invalid.size();
		bind.buffer = const_cast<char*>(invalid.data());
		bind.buffer_length = length;
		const bool rejected = setup && mysql_stmt_bind_param(stmt, &bind) == 0 &&
			mysql_stmt_execute(stmt) != 0 && mysql_stmt_errno(stmt) == 1231;
		if (stmt) mysql_stmt_close(stmt);
		std::string observed;
		Flags expected = global_flags;
		expected[flags[1]] = "off";
		ok(rejected && interleaved && value_of(m, "SELECT @@optimizer_switch", observed) &&
			parse_flags(observed) == expected, "Prepared EXECUTE applies a valid bind and preserves it when a later bind is invalid");
		if (m) mysql_close(m);
	}

	{
		const std::string digests = scalar(admin, "SELECT variable_value FROM global_variables "
			"WHERE variable_name='mysql-query_digests'");
		bool configured = !digests.empty() && run(admin, "SET mysql-query_digests=false") &&
			run(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		MYSQL* m = configured ? new_session() : nullptr;
		Flags expected = global_flags;
		expected[flags[1]] = "off";
		std::string observed;
		const bool checked = m && run(m, "/*!40101 SET SESSION optimizer_switch='" + flags[1] + "=off' */") &&
			mysql_query(m, "SET optimizer_switch='proxy_unknown_optimizer_flag=off'") != 0 &&
			mysql_errno(m) == 1231 && value_of(m, "SELECT @@optimizer_switch", observed) &&
			parse_flags(observed) == expected;
		if (m) mysql_close(m);
		const bool restored = !digests.empty() && run(admin, "SET mysql-query_digests='" + digests + "'") &&
			run(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		ok(checked && restored, "SET validation and flag capture work without query digests and in executable comments");
	}

	{
		MYSQL* m = new_session();
		Flags expected = global_flags;
		expected[flags[1]] = "off";
		std::string observed, buffer_size;
		const bool checked = m &&
			run(m, "SET optimizer_switch='" + flags[1] + "=off', join_buffer_size=131072") &&
			value_of(m, "SELECT @@optimizer_switch, @@join_buffer_size", observed, 0, &buffer_size);
		ok(checked && parse_flags(observed) == expected && buffer_size == "131072",
			"A mixed SET applies both optimizer_switch and its tracked companion");
		if (m) mysql_close(m);
	}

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

	cleanup(admin, default_hg, rules);
	mysql_close(admin);
	return exit_status();
}
