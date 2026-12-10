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
	const bool created = mysql_query_t(observer, "CREATE DATABASE IF NOT EXISTS test") == 0 &&
		mysql_query_t(observer, "CREATE TABLE " + table + " (id INT PRIMARY KEY) ENGINE=InnoDB") == 0;
	const bool inserted = created && mysql_query_t(observer, "INSERT INTO " + table + " VALUES (1)") == 0;
	const bool read_before_lock = inserted && mysql_query_t(client, "SET autocommit=0") == 0 &&
		exec_dql_query(client, select + "id FROM " + table).first == 0;
	ok(read_before_lock && !(client->server_status & (SERVER_STATUS_AUTOCOMMIT | SERVER_STATUS_IN_TRANS)),
		"An unlocked autocommit=0 session can read an InnoDB table without starting a transaction");

	const bool read_after_lock = read_before_lock && mysql_query_t(client, "SET @session_var=1") == 0 &&
		exec_dql_query(client, select + "1").first == 0;
	const bool client_autocommit = client->server_status & SERVER_STATUS_AUTOCOMMIT;
	const nlohmann::json session = read_after_lock ? fetch_internal_session(client) : nlohmann::json {};
	const bool locked = session.is_object() && session.value("locked_on_hostgroup", -1) == writer_hostgroup;
	const bool session_autocommit = !session.is_object() || session.value("autocommit", true);
	ok(locked && !client_autocommit && !session_autocommit,
		"A plain SELECT after the hostgroup is locked preserves autocommit=0 (locked=%d, client=%d, session=%d)",
		locked, client_autocommit, session_autocommit);

	const bool deleted = read_after_lock && mysql_query_t(client, "DELETE FROM " + table + " WHERE id=1") == 0 &&
		mysql_affected_rows(client) == 1;
	const bool rolled_back = mysql_query_t(client, "ROLLBACK") == 0;
	const auto [err, rows] = exec_dql_query(observer, select + "COUNT(*) FROM " + table);
	const std::string count = err == 0 && rows.size() == 1 && rows[0].size() == 1 ? rows[0][0] : "unknown";
	ok(locked && deleted && rolled_back && count == "1",
		"A separate connection sees the deleted row after ROLLBACK in the locked session (count=%s)", count.c_str());

	mysql_close(client);
	if (created) mysql_query_t(observer, "DROP TABLE " + table);
	mysql_close(observer);
	return exit_status();
}
