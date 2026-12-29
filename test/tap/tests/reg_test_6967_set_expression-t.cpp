/**
 * @file reg_test_6967_set_expression-t.cpp
 * @brief A SET whose value is an expression is tracked, and does not lock the session on its
 *   hostgroup (#6967).
 *
 * @details MariaDB Connector/Node.js 3.5.6 sends this statement when it connects:
 *
 *     SET @@session_track_system_variables = IF(... CONCAT_WS(...)), NAMES utf8mb4 COLLATE ...
 *
 *   The regular expression parsers (mysql-set_parser_algorithm 1 and 2, the default) read
 *   literal values only. They got nothing out of this statement, so ProxySQL forwarded it and
 *   locked the session on its hostgroup: the next query routed elsewhere failed with error
 *   9006. With a value like `2048 * 4` and no '@' in the statement the session was not even
 *   locked, and the setting was lost on every other backend connection.
 *
 *   Now a statement that those parsers do not read is given to ParserSQL, and a value that is
 *   an expression is tracked as its text and replayed as it is on the backend connections the
 *   session uses. The session is locked only if the statement cannot be tracked at all.
 *
 *   The test proves tracking through routing: after each SET, a probe that a query rule sends
 *   to a second hostgroup (a copy of the server of the default one, so another backend
 *   connection) must run and must see the value.
 */

#include <string>
#include <unistd.h>

#include "mysql.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;

static const char* CONNECTOR_NODEJS_SET =
	"SET @@session_track_system_variables = IF(@@session_track_system_variables = '*' OR "
	"FIND_IN_SET('character_set_client', @@session_track_system_variables), "
	"@@session_track_system_variables, CONCAT_WS(',', NULLIF(@@session_track_system_variables, ''), "
	"'character_set_client')), NAMES utf8mb4 COLLATE UTF8MB4_GENERAL_CI";

/** A SET with an expression, the variable to read back and the value it must have. */
struct expression_case {
	const char* set;
	const char* variable;
	const char* expected;
};

static const expression_case EXPRESSIONS[] = {
	{ "SET group_concat_max_len = 2048 * 4", "group_concat_max_len", "8192" },
	{ "SET group_concat_max_len = IF(@@autocommit, 6144, 7168)", "group_concat_max_len", "6144" },
	{ "SET time_zone = IF(1 = 1, '+01:00', '+02:00')", "time_zone", "+01:00" },
	{ "SET sql_safe_updates = 2 - 1", "sql_safe_updates", "1" },
	{ "SET sql_mode = CONCAT_WS(',', 'ANSI_QUOTES', 'PIPES_AS_CONCAT')", "sql_mode", "PIPES_AS_CONCAT,ANSI_QUOTES" },
};

/** A SET that cannot be tracked and the error of the backend it is forwarded to. */
struct locking_case {
	const char* set;
	unsigned int backend_errno;
};

static const locking_case LOCKING[] = {
	{ "SET group_concat_max_len = 2048 *", 1064 },    // no parser reads it
	{ "SET no_such_variable_6967 = 1 + 1", 1193 },    // read, but not a variable that is tracked
};

/** The alias of the probes of this run: the query digest statistics outlive a run. */
static string probe_alias;

static MYSQL* connect_client(const CommandLine& cl) {
	MYSQL* client = mysql_init(NULL);
	if (!mysql_real_connect(client, cl.host, cl.username, cl.password, NULL, cl.port, NULL, 0)) {
		BAIL_OUT("Cannot connect to ProxySQL: %s", mysql_error(client));
	}
	return client;
}

/**
 * @brief Reads a session variable through the second hostgroup.
 * @param value The value read, empty on error.
 * @return The errno of the probe: 0, or 9006 if the session is locked on its hostgroup.
 */
static unsigned int probe(MYSQL* client, const char* variable, string& value) {
	const string query = string("SELECT @@") + variable + " AS " + probe_alias;
	value.clear();
	if (mysql_query(client, query.c_str())) {
		return mysql_errno(client);
	}
	MYSQL_RES* res = mysql_store_result(client);
	MYSQL_ROW row = res ? mysql_fetch_row(res) : NULL;
	if (row && row[0]) value = row[0];
	if (res) mysql_free_result(res);
	return 0;
}

int main(int argc, char** argv) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(1 + 3 * 2 + 5 * 2 + 2 * 2 + 1 + 1);
	probe_alias = "probe_6967_" + std::to_string(getpid());

	MYSQL* admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		BAIL_OUT("Cannot connect to the admin interface: %s", mysql_error(admin));
	}

	// A second hostgroup with the server of the default one: a probe sent there takes another
	// backend connection. The harness reloads servers, query rules and variables for each test.
	const string user = cl.username;
	const ext_val_t<int> source = mysql_query_ext_val(admin,
		"SELECT default_hostgroup FROM runtime_mysql_users WHERE username='" + user + "' AND frontend=1 LIMIT 1", -1);
	const ext_val_t<int> destination = mysql_query_ext_val(admin,
		"SELECT MAX(hostgroup_id)+1 FROM (SELECT hostgroup_id FROM mysql_servers UNION SELECT hostgroup_id FROM runtime_mysql_servers)", -1);
	if (source.err || destination.err || source.val < 0 || destination.val < 0) {
		BAIL_OUT("Cannot find the hostgroup of user '%s' and a free one", cl.username);
	}
	const string dest = std::to_string(destination.val);
	MYSQL_QUERY_T(admin,
		("INSERT INTO mysql_servers (hostgroup_id, hostname, port, use_ssl) SELECT " + dest + ", hostname, port, use_ssl"
		" FROM runtime_mysql_servers WHERE status='ONLINE' AND hostgroup_id=" + std::to_string(source.val) + " LIMIT 1").c_str());
	MYSQL_QUERY_T(admin, "LOAD MYSQL SERVERS TO RUNTIME");
	// Only this rule routes: the probes must not depend on the rules of the infra.
	MYSQL_QUERY_T(admin, "UPDATE mysql_query_rules SET active=0");
	MYSQL_QUERY_T(admin,
		("INSERT INTO mysql_query_rules (rule_id, active, match_pattern, destination_hostgroup, apply)"
		" VALUES (69670, 1, '^SELECT @@[a-z_]+ AS " + probe_alias + "$', " + dest + ", 1)").c_str());
	MYSQL_QUERY_T(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
	const ext_val_t<int> servers = mysql_query_ext_val(admin,
		"SELECT COUNT(*) FROM runtime_mysql_servers WHERE hostgroup_id=" + dest, 0);
	ok(servers.err == 0 && servers.val == 1, "Hostgroup %d holds a copy of a server of hostgroup %d, servers: %d",
		destination.val, source.val, servers.val);

	// The statement of the connector, with each parser. The session starts from latin1, so
	// that the collation read through the second hostgroup comes from the NAMES of the statement.
	for (int algorithm : { 1, 2, 3 }) {
		MYSQL_QUERY_T(admin, ("SET mysql-set_parser_algorithm=" + std::to_string(algorithm)).c_str());
		MYSQL_QUERY_T(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		MYSQL* client = connect_client(cl);
		MYSQL_QUERY_T(client, "SET NAMES latin1");
		const int rc = mysql_query(client, CONNECTOR_NODEJS_SET);
		ok(rc == 0, "set_parser_algorithm=%d: the SET of Connector/Node.js is accepted, errno: %u", algorithm, mysql_errno(client));
		string value;
		const unsigned int probe_errno = probe(client, "collation_connection", value);
		ok(probe_errno == 0 && value == "utf8mb4_general_ci",
			"set_parser_algorithm=%d: the session is not locked and the second hostgroup has the collation."
			" Expected errno 0 and 'utf8mb4_general_ci', got errno %u and '%s'", algorithm, probe_errno, value.c_str());
		mysql_close(client);
	}

	// The rest with the default parser.
	MYSQL_QUERY_T(admin, "SET mysql-set_parser_algorithm=2");
	MYSQL_QUERY_T(admin, "LOAD MYSQL VARIABLES TO RUNTIME");

	for (const expression_case& c : EXPRESSIONS) {
		MYSQL* client = connect_client(cl);
		const int rc = mysql_query(client, c.set);
		ok(rc == 0, "'%s' is accepted, errno: %u", c.set, mysql_errno(client));
		string value;
		const unsigned int probe_errno = probe(client, c.variable, value);
		ok(probe_errno == 0 && value == c.expected,
			"'%s': the second hostgroup has the value. Expected errno 0 and '%s', got errno %u and '%s'",
			c.set, c.expected, probe_errno, value.c_str());
		mysql_close(client);
	}

	// A statement that cannot be tracked is forwarded, and the session stays on the hostgroup
	// of the connection that ran it.
	for (const locking_case& c : LOCKING) {
		MYSQL* client = connect_client(cl);
		mysql_query(client, c.set);
		const unsigned int set_errno = mysql_errno(client);
		ok(set_errno == c.backend_errno, "'%s' is forwarded: expected the error %u of the backend, got %u",
			c.set, c.backend_errno, set_errno);
		// After an error of the backend the transaction status of the connection is unknown,
		// and that alone keeps the next query on it. ROLLBACK clears it: what holds the probe
		// back after that is the lock.
		MYSQL_QUERY_T(client, "ROLLBACK");
		string value;
		const unsigned int probe_errno = probe(client, "group_concat_max_len", value);
		ok(probe_errno == 9006, "'%s': the session is locked on its hostgroup. Expected errno 9006, got %u", c.set, probe_errno);
		mysql_close(client);
	}

	// ProxySQL still serves a new session after the refused statements.
	{
		MYSQL* client = connect_client(cl);
		const ext_val_t<int> one = mysql_query_ext_val(client, "SELECT 1", 0);
		ok(one.err == 0 && one.val == 1, "A new session runs a query, errno: %d", one.err);
		mysql_close(client);
	}

	// Every probe that ran, ran in the second hostgroup.
	const ext_val_t<int> elsewhere = mysql_query_ext_val(admin,
		"SELECT COUNT(*) FROM stats_mysql_query_digest WHERE digest_text LIKE '%" + probe_alias + "%' AND hostgroup<>" + dest, -1);
	const ext_val_t<int> there = mysql_query_ext_val(admin,
		"SELECT COUNT(*) FROM stats_mysql_query_digest WHERE digest_text LIKE '%" + probe_alias + "%' AND hostgroup=" + dest, -1);
	ok(elsewhere.err == 0 && elsewhere.val == 0 && there.err == 0 && there.val > 0,
		"The probes ran in hostgroup %d only: digests there %d, digests in other hostgroups %d",
		destination.val, there.val, elsewhere.val);

	mysql_close(admin);
	return exit_status();
}
