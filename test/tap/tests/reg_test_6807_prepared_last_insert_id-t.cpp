#include <cstdlib>
#include <memory>
#include <string>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"

namespace {

using Connection = std::unique_ptr<MYSQL, decltype(&mysql_close)>;
using Statement = std::unique_ptr<MYSQL_STMT, decltype(&mysql_stmt_close)>;
using Result = std::unique_ptr<MYSQL_RES, decltype(&mysql_free_result)>;

Connection connect(const char* host, const char* user, const char* password, int port) {
	Connection conn(mysql_init(nullptr), mysql_close);
	if (!conn || !mysql_real_connect(conn.get(), host, user, password, nullptr, port, nullptr, 0)) {
		diag("Connection failed: %s", conn ? mysql_error(conn.get()) : "mysql_init failed");
		conn.reset();
	}
	return conn;
}

bool run(MYSQL* conn, const std::string& sql) {
	if (mysql_query(conn, sql.c_str()) == 0) return true;
	diag("%s failed: %s", sql.c_str(), mysql_error(conn));
	return false;
}

std::string scalar(MYSQL* conn, const std::string& sql) {
	if (!run(conn, sql)) return {};
	Result result(mysql_store_result(conn), mysql_free_result);
	MYSQL_ROW row = result ? mysql_fetch_row(result.get()) : nullptr;
	return row && row[0] ? row[0] : "";
}

bool prepared_id(MYSQL* conn, const std::string& sql, unsigned long long expected) {
	Statement stmt(mysql_stmt_init(conn), mysql_stmt_close);
	if (!stmt) return false;
	unsigned long long value = 0;
	my_bool is_null = 0;
	MYSQL_BIND bind {};
	bind.buffer_type = MYSQL_TYPE_LONGLONG;
	bind.is_unsigned = 1;
	bind.buffer = &value;
	bind.is_null = &is_null;
	if (mysql_stmt_prepare(stmt.get(), sql.c_str(), sql.size()) || mysql_stmt_execute(stmt.get()) ||
		mysql_stmt_bind_result(stmt.get(), &bind) || mysql_stmt_store_result(stmt.get()) ||
		mysql_stmt_fetch(stmt.get()) != 0 || is_null) {
		diag("%s failed: %s", sql.c_str(), mysql_stmt_error(stmt.get()));
		return false;
	}
	diag("%s returned %llu, expected %llu", sql.c_str(), value, expected);
	return value == expected && mysql_stmt_fetch(stmt.get()) == MYSQL_NO_DATA;
}

} // namespace

int main() {
	CommandLine cl;
	if (cl.getEnv()) return EXIT_FAILURE;
	plan(5);

	// Isolate the pool and make reuse of its sole connection observable. The second
	// hostgroup points to the same server but has a separate pool for the transaction.
	auto admin = connect(cl.admin_host, cl.admin_username, cl.admin_password, cl.admin_port);
	const std::string user = cl.username;
	const std::string pool_hg = "68070";
	const std::string transaction_hg = "68071";
	const auto frontend = [&]() { return connect(cl.host, cl.username, cl.password, cl.port); };
	const auto add_backend = [&](const std::string& hg, const std::string& source) {
		return run(admin.get(),
			"INSERT INTO mysql_servers(hostgroup_id,hostname,port,use_ssl,max_connections) SELECT " +
			hg + ",hostname,port,use_ssl,1 FROM runtime_mysql_servers WHERE status='ONLINE' AND "
			"hostgroup_id=" + source + " ORDER BY hostname,port LIMIT 1") && mysql_affected_rows(admin.get()) == 1;
	};

	const std::string source = admin ? scalar(admin.get(),
		"SELECT default_hostgroup FROM runtime_mysql_users WHERE frontend=1 AND transaction_persistent=1 "
		"AND username='" + user + "' LIMIT 1") : "";
	// Rules with lower IDs would take the user's queries before rules 68 and 69: the
	// mysql57 and mysql84 infras route testuser's SELECTs to their three-server reader
	// hostgroup with rule 4. Disable such rules for the test, and restore them after it.
	const std::string shadowing = admin ? scalar(admin.get(),
		"SELECT GROUP_CONCAT(rule_id) FROM mysql_query_rules WHERE active=1 AND "
		"(username IS NULL OR username='" + user + "')") : "";
	const bool configured = !source.empty() && add_backend(pool_hg, source) && add_backend(transaction_hg, source) &&
		run(admin.get(), "LOAD MYSQL SERVERS TO RUNTIME") &&
		(shadowing.empty() || run(admin.get(), "UPDATE mysql_query_rules SET active=0 WHERE rule_id IN (" + shadowing + ")")) &&
		run(admin.get(), "INSERT INTO mysql_query_rules(rule_id,active,username,match_pattern,destination_hostgroup,apply) "
			"VALUES (68,1,'" + user + "','^START TRANSACTION'," + transaction_hg + ",1),"
			"(69,1,'" + user + "',NULL," + pool_hg + ",1)") &&
		run(admin.get(), "LOAD MYSQL QUERY RULES TO RUNTIME");
	ok(configured, "Set up isolated pools and transaction routing");

	if (configured) {
		// The unusual spelling gives @@IDENTITY its own prepared metadata cache entry.
		for (const std::string sql : { "SELECT LAST_INSERT_ID()", "SeLeCt @@IdEnTiTy" }) {
			auto setter = frontend();
			const std::string backend = setter ? scalar(setter.get(), "SELECT CONNECTION_ID(), LAST_INSERT_ID(500)") : "";
			setter.reset();
			auto reader = frontend();
			// A bare SELECT CONNECTION_ID() returns ProxySQL's frontend session ID.
			// Ask MySQL for its connection ID and verify the seeded value is still there.
			const std::string reused_backend = reader ? scalar(reader.get(),
				"SELECT CONNECTION_ID() AS backend_id FROM DUAL WHERE LAST_INSERT_ID() = 500") : "";
			const bool reused = !backend.empty() && reused_backend == backend;
			diag("Seeded backend ID: %s, reused backend with seeded value: %s",
				backend.c_str(), reused_backend.c_str());
			ok(reused && prepared_id(reader.get(), sql, 0), "%s returns 0 after physical backend reuse", sql.c_str());
		}

		auto client = frontend();
		const bool inserted = client && run(client.get(),
			"CREATE TEMPORARY TABLE test.reg_6807_ids(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY)") &&
			run(client.get(), "INSERT INTO test.reg_6807_ids VALUES (NULL)");
		const auto id = inserted ? mysql_insert_id(client.get()) : 0;
		ok(id > 0 && prepared_id(client.get(), "SELECT LAST_INSERT_ID()", id),
			"Prepared read returns the generated ID on the session's writer");

		// The temporary table keeps the prior writer attached. START TRANSACTION is
		// routed to a different hostgroup, whose physical connection has no insert ID.
		const bool started = inserted && run(client.get(), "START TRANSACTION");
		ok(started && prepared_id(client.get(), "SELECT @@IDENTITY", 0) &&
			(client->server_status & SERVER_STATUS_IN_TRANS) && run(client.get(), "ROLLBACK"),
			"Prepared read stays on the transaction's hostgroup with the earlier writer still attached");
	} else {
		skip(4, "pool setup failed");
	}

	if (admin) {
		run(admin.get(), "DELETE FROM mysql_query_rules WHERE rule_id IN (68,69) AND destination_hostgroup IN (68070,68071)");
		if (!shadowing.empty()) {
			run(admin.get(), "UPDATE mysql_query_rules SET active=1 WHERE rule_id IN (" + shadowing + ")");
		}
		run(admin.get(), "LOAD MYSQL QUERY RULES TO RUNTIME");
		run(admin.get(), "DELETE FROM mysql_servers WHERE hostgroup_id IN (68070,68071)");
		run(admin.get(), "LOAD MYSQL SERVERS TO RUNTIME");
	}
	return exit_status();
}
