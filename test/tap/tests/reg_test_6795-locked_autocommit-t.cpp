/**
 * @file reg_test_6795-locked_autocommit-t.cpp
 * @brief A hostgroup lock preserves autocommit=0 and allows DML to roll back.
 */

#include <cstdlib>
#include <string>
#include <unistd.h>

#include "mysql.h"

#include "command_line.h"
#include "json.hpp"
#include "tap.h"
#include "utils.h"

static void require_query(MYSQL* conn, const std::string& query) {
	if (mysql_query_t(conn, query) != 0) {
		BAIL_OUT("Query failed: %s", mysql_error(conn));
	}
}

int main() {
	CommandLine cl;
	if (cl.getEnv()) return EXIT_FAILURE;
	plan(3);

	MYSQL* client = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	MYSQL* observer = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	if (!client || !observer) BAIL_OUT("Could not connect to ProxySQL");

	const nlohmann::json initial_session = fetch_internal_session(client);
	const int writer_hostgroup = initial_session.is_object() ? initial_session.value("default_hostgroup", -1) : -1;
	if (writer_hostgroup < 0) BAIL_OUT("Could not find the default hostgroup");
	// CI routes plain SELECTs to replicas. Keep every statement on the writer.
	const std::string select = "SELECT /* ;hostgroup=" + std::to_string(writer_hostgroup) + " */ ";
	const std::string table = "test.autocommit_lock_6795_" + std::to_string(getpid());
	require_query(observer, "CREATE DATABASE IF NOT EXISTS test");
	require_query(observer, "CREATE TABLE " + table + " (id INT PRIMARY KEY) ENGINE=InnoDB");
	require_query(observer, "INSERT INTO " + table + " VALUES (1)");
	require_query(client, "SET autocommit=0");
	require_query(client, select + "id FROM " + table);
	mysql_free_result(mysql_store_result(client));
	ok(!(client->server_status & (SERVER_STATUS_AUTOCOMMIT | SERVER_STATUS_IN_TRANS)),
		"An unlocked autocommit=0 session can read an InnoDB table without starting a transaction");

	require_query(client, "SET @session_var=1");
	require_query(client, select + "1");
	mysql_free_result(mysql_store_result(client));
	const bool client_autocommit = client->server_status & SERVER_STATUS_AUTOCOMMIT;
	const nlohmann::json session = fetch_internal_session(client);
	if (!session.is_object()) BAIL_OUT("Could not inspect the locked session");
	const bool locked = session.value("locked_on_hostgroup", -1) == writer_hostgroup;
	const bool session_autocommit = session.value("autocommit", true);
	ok(locked && !client_autocommit && !session_autocommit,
		"A plain SELECT after the hostgroup is locked preserves autocommit=0 (locked=%d, client=%d, session=%d)",
		locked, client_autocommit, session_autocommit);

	require_query(client, "DELETE FROM " + table + " WHERE id=1");
	const auto deleted = mysql_affected_rows(client);
	require_query(client, "ROLLBACK");
	const auto count = mysql_query_ext_val(observer, select + "COUNT(*) FROM " + table, std::string {});
	ok(locked && deleted == 1 && count.err == 0 && count.val == "1",
		"A separate connection sees the deleted row after ROLLBACK in the locked session (count=%s)", count.val.c_str());

	mysql_close(client);
	mysql_query_t(observer, "DROP TABLE " + table);
	mysql_close(observer);
	return exit_status();
}
