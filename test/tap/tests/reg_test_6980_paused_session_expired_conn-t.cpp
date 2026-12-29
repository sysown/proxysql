/**
 * @file reg_test_6980_paused_session_expired_conn-t.cpp
 * @brief A connection that expires while its session is paused is returned to the pool only once.
 * @details After an INSERT that generates an auto-increment id, the session keeps its backend
 *  connection for 'mysql-auto_increment_delay_multiplex_timeout_ms'. If the next query goes to
 *  another hostgroup and can't connect, the session is paused for 'mysql-connect_retries_delay'.
 *  When the held connection expired during that pause, every maintenance loop listed it again, and
 *  ProxySQL crashed returning it a second time (issue #6980).
 */

#include <cstdlib>
#include <string>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

// A hostgroup whose only server refuses connections. No other test uses it, since the server can
// get SHUNNED.
static const int UNREACHABLE_HOSTGROUP = 6999;
// "Max connect timeout reached while reaching hostgroup"
static const unsigned int ER_MAX_CONNECT_TIMEOUT = 9001;

static void require_query(MYSQL* conn, const std::string& query) {
	if (mysql_query_t(conn, query) != 0) {
		BAIL_OUT("Query failed: %s", mysql_error(conn));
	}
}

int main() {
	CommandLine cl;
	if (cl.getEnv()) return EXIT_FAILURE;
	plan(3);

	MYSQL* admin = init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
	if (!admin) BAIL_OUT("Could not connect to ProxySQL Admin");

	require_query(admin, "SET mysql-multiplexing='true'");
	require_query(admin, "SET mysql-auto_increment_delay_multiplex=5");
	// The connection expires 1s into the 5s pause. The maintenance loop runs about once per second,
	// so it sees the expired connection several times before the session resumes.
	require_query(admin, "SET mysql-auto_increment_delay_multiplex_timeout_ms=1000");
	// The connection is held for the longer of this delay and the timeout above
	require_query(admin, "SET mysql-connection_delay_multiplex_ms=0");
	require_query(admin, "SET mysql-connect_retries_delay=5000");
	require_query(admin, "SET mysql-connect_timeout_server_max=4000");
	require_query(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
	require_query(admin, "INSERT INTO mysql_servers (hostgroup_id,hostname,port,comment) VALUES (" +
		std::to_string(UNREACHABLE_HOSTGROUP) + ",'127.0.0.1',13330,'nothing listens here')");
	require_query(admin, "LOAD MYSQL SERVERS TO RUNTIME");
	mysql_close(admin);

	MYSQL* client = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	if (!client) BAIL_OUT("Could not connect to ProxySQL");

	const std::string table = "test.paused_session_expired_conn";
	require_query(client, "CREATE DATABASE IF NOT EXISTS test");
	require_query(client, "DROP TABLE IF EXISTS " + table);
	require_query(client, "CREATE TABLE " + table + " (id INT AUTO_INCREMENT PRIMARY KEY, x INT)");
	require_query(client, "INSERT INTO " + table + " (x) VALUES (1)");

	// If ProxySQL crashes, this fails with 2013 (lost connection) instead
	const std::string query = "SELECT /* ;hostgroup=" + std::to_string(UNREACHABLE_HOSTGROUP) + " */ 1";
	mysql_query_t(client, query);
	const unsigned int err = mysql_errno(client);
	ok(err == ER_MAX_CONNECT_TIMEOUT,
		"A query to an unreachable server times out after an INSERT (expected=%u, actual=%u, error='%s')",
		ER_MAX_CONNECT_TIMEOUT, err, mysql_error(client));

	const int drop_err = mysql_query_t(client, "DROP TABLE " + table);
	ok(drop_err == 0, "The same client connection still works afterwards (error='%s')", mysql_error(client));

	mysql_close(client);

	MYSQL* new_client = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	const bool is_alive = new_client != nullptr && mysql_query_t(new_client, "SELECT 1") == 0;
	ok(is_alive, "ProxySQL still accepts new connections and runs 'SELECT 1' (error='%s')",
		new_client != nullptr ? mysql_error(new_client) : "could not connect");
	if (new_client != nullptr) {
		mysql_free_result(mysql_store_result(new_client));
		mysql_close(new_client);
	}
	return exit_status();
}
