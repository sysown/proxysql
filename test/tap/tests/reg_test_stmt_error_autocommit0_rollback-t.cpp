/**
 * @file reg_test_stmt_error_autocommit0_rollback-t.cpp
 * @brief Verifies that a failed COM_STMT_EXECUTE keeps the backend connection attached to the session
 *   when the transaction status is unknown, and that the following 'ROLLBACK' reaches the backend.
 * @details With 'autocommit=0' and a server-side prepared statement failing with a server error
 *   (e.g. 1062) as the first statement of the transaction, the backend never reports
 *   'SERVER_STATUS_IN_TRANS' (an ERR packet carries no status flags), yet MySQL keeps the transaction
 *   open with the locks taken by the failed statement. 'mysql_stmt_free_result()' clears the
 *   connection-level error, and ProxySQL used to recompute the 'unknown transaction status' from it after
 *   freeing the statement result: the backend was returned to the connection pool, and the client's
 *   'ROLLBACK' was answered locally ('Com_rollback_filtered'), leaving the transaction open on a pooled
 *   backend connection.
 *
 *   For each of the text and binary protocols the test:
 *    1. Runs 'SET autocommit=0' and a duplicate-key 'INSERT'.
 *    2. Checks via 'PROXYSQL INTERNAL SESSION' that the backend is still attached to the session.
 *    3. Runs 'ROLLBACK' and checks that 'Com_rollback_filtered' did not increase.
 *    4. Checks directly on the backend that its connection has no open transaction left.
 *
 *   Repeat with a successful and a failed COM_STMT_PREPARE between the failed
 *   execution and ROLLBACK. Neither preparation provides a new transaction
 *   verdict. Also check that errors preparing statements on idle sessions do
 *   not attach a backend, including MySQL's unsupported BEGIN preparation.
 */

#include <array>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>
#include <unistd.h>

#include "mysql.h"
#include "mysqld_error.h"

#include "tap.h"
#include "utils.h"
#include "command_line.h"
#include "json.hpp"
#include "sql_text.h"

using std::string;
using nlohmann::json;

const char* TABLE { "test.reg_test_stmt_error_autocommit0_rollback" };

struct backend_t {
	string host {};
	int port { 0 };
	unsigned long thread_id { 0 };
};

using MysqlPtr = std::unique_ptr<MYSQL, decltype(&mysql_close)>;

static void exec_sql(MYSQL* conn, const string& query) {
	if (mysql_query(conn, query.c_str())) {
		throw std::runtime_error("Query '" + query + "' failed: " + mysql_error(conn));
	}
}

static MysqlPtr open_connection(char* host, int port, char* user, char* password) {
	MysqlPtr conn(init_mysql_conn(host, port, user, password), mysql_close);
	if (!conn) throw std::runtime_error("Unable to open test connection");
	return conn;
}

template<class T>
static T read_scalar(MYSQL* admin, const string& query, const T& default_value) {
	const auto result = mysql_query_ext_val(admin, query, default_value);
	if (result.err) throw std::runtime_error("Failed to read '" + query + "': " + get_ext_val_err(admin, result));
	return result.val;
}

static int64_t read_integer(MYSQL* admin, const string& query) {
	return read_scalar(admin, query, int64_t(-1));
}

static int64_t get_stat(MYSQL* admin, const char* name) {
	return read_integer(admin, string("SELECT Variable_Value FROM stats_mysql_global WHERE Variable_Name='") + name + "'");
}

/**
 * @brief Returns the number of attached backend connections, or -1 on failed session inspection.
 */
int attached_backends(MYSQL* proxy, backend_t& backend) {
	json j_session = fetch_internal_session(proxy, false);
	if (j_session.empty()) {
		diag("Failed to inspect client session: %s", mysql_error(proxy));
		return -1;
	}
	int n = 0;
	if (j_session.contains("backends")) {
		for (const auto& b : j_session["backends"]) {
			if (b.contains("conn") && b["conn"].contains("mysql")) {
				if (n == 0) {
					const json& m = b["conn"]["mysql"];
					backend.host = m.value("host", "");
					backend.port = m.value("port", 0);
					backend.thread_id = m.value("thread_id", 0UL);
				}
				n++;
			}
		}
	}
	return n;
}

/**
 * @brief Returns the number of open InnoDB transactions of the supplied backend connection, or -1 on error.
 */
int backend_open_trxs(const CommandLine& cl, const backend_t& backend) {
	MYSQL* mysql = mysql_init(NULL);
	if (!mysql_real_connect(
		mysql, backend.host.c_str(), cl.mysql_username, cl.mysql_password, NULL, backend.port, NULL, 0
	)) {
		diag("Failed to connect to backend %s:%d: %s", backend.host.c_str(), backend.port, mysql_error(mysql));
		mysql_close(mysql);
		return -1;
	}
	// 'information_schema.innodb_trx' is served from a cache refreshed at most every 100ms
	usleep(200 * 1000);
	const string q {
		"SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_mysql_thread_id=" +
		std::to_string(backend.thread_id)
	};
	int n = -1;
	if (mysql_query(mysql, q.c_str()) == 0) {
		MYSQL_RES* res = mysql_store_result(mysql);
		MYSQL_ROW row = res ? mysql_fetch_row(res) : NULL;
		if (row && row[0]) { n = atoi(row[0]); }
		mysql_free_result(res);
	} else {
		diag("Query '%s' failed: %s", q.c_str(), mysql_error(mysql));
	}
	mysql_close(mysql);
	return n;
}

int failing_insert(MYSQL* proxy, bool binary_protocol) {
	const string query { string("INSERT INTO ") + TABLE + " (u) VALUES (1)" };

	if (!binary_protocol) {
		if (mysql_query(proxy, query.c_str()) == 0) {
			diag("Text 'INSERT' unexpectedly succeeded");
			return -1;
		}
		return mysql_errno(proxy);
	}

	MYSQL_STMT* stmt = mysql_stmt_init(proxy);
	if (!stmt) {
		diag("mysql_stmt_init() failed: %s", mysql_error(proxy));
		return -1;
	}
	if (mysql_stmt_prepare(stmt, query.c_str(), query.size())) {
		diag("mysql_stmt_prepare() failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return -1;
	}
	int err = -1;
	if (mysql_stmt_execute(stmt)) {
		err = mysql_stmt_errno(stmt);
	} else {
		diag("Binary 'INSERT' unexpectedly succeeded");
	}
	mysql_stmt_close(stmt);
	return err;
}

static int prepare_and_close(MYSQL* proxy, std::string_view query) {
	MYSQL_STMT* stmt = mysql_stmt_init(proxy);
	if (!stmt) throw std::runtime_error(string("mysql_stmt_init() failed: ") + mysql_error(proxy));
	const int rc = mysql_stmt_prepare(stmt, query.data(), query.size());
	const int err = rc ? mysql_stmt_errno(stmt) : 0;
	if (rc) diag("Preparation returned %d: %s", err, mysql_stmt_error(stmt));
	mysql_stmt_close(stmt);
	return err;
}

static bool same_backend(MYSQL* proxy, const backend_t& original) {
	backend_t current {};
	return attached_backends(proxy, current) == 1 &&
		std::tie(current.host, current.port, current.thread_id) ==
		std::tie(original.host, original.port, original.thread_id);
}

static void test_failed_executions(const CommandLine& cl, MYSQL* admin) {
	enum class PrepareSequence { None, Success, SuccessAndFailure };
	const std::pair<bool, PrepareSequence> cases[] {
		{false, PrepareSequence::None}, {true, PrepareSequence::None},
		{false, PrepareSequence::Success}, {true, PrepareSequence::Success},
		{false, PrepareSequence::SuccessAndFailure}, {true, PrepareSequence::SuccessAndFailure}
	};
	for (const auto& [binary_protocol, prepare_sequence] : cases) {
		const char* proto = binary_protocol ? "binary" : "text";

		auto client = open_connection(cl.host, cl.port, cl.username, cl.password);
		MYSQL* proxy = client.get();
		exec_sql(proxy, "SET autocommit=0");
		const int err = failing_insert(proxy, binary_protocol);
		ok(err == ER_DUP_ENTRY, "Protocol '%s': 'INSERT' failed with duplicate key   err=%d", proto, err);

		backend_t backend {};
		const int backends = attached_backends(proxy, backend);
		ok(backends == 1,
			"Protocol '%s': backend stays attached after the failed 'INSERT'   backends=%d backend=%s:%d thread_id=%lu",
			proto, backends, backend.host.c_str(), backend.port, backend.thread_id);
		if (backends != 1) throw std::runtime_error("Cannot identify the backend with the open transaction");

		if (prepare_sequence != PrepareSequence::None) {
			ok(backend_open_trxs(cl, backend) == 1,
				"Protocol '%s': failed execution has an open backend transaction", proto);
			// Use a distinct statement for each case so the global prepared
			// statement cache cannot answer the prepare locally.
			const string prepare_query = string("COMMIT /* prepare-only-") + proto + "-" +
				std::to_string(static_cast<int>(prepare_sequence)) + "-" + std::to_string(getpid()) + " */";
			ok(prepare_and_close(proxy, prepare_query) == 0,
				"Protocol '%s': preparing COMMIT succeeds without executing it", proto);
			ok(same_backend(proxy, backend),
				"Protocol '%s': successful prepare retains the backend", proto);
			if (prepare_sequence == PrepareSequence::SuccessAndFailure) {
				ok(prepare_and_close(proxy, "BEGIN") == ER_UNSUPPORTED_PS,
					"Protocol '%s': unsupported prepare returns the server error", proto);
				ok(same_backend(proxy, backend),
					"Protocol '%s': failed prepare retains the same backend", proto);
			}
			ok(backend_open_trxs(cl, backend) == 1,
				"Protocol '%s': the transaction is still open after preparation", proto);
		}

		const auto filtered_before = get_stat(admin, "Com_rollback_filtered");
		exec_sql(proxy, "ROLLBACK");
		const auto filtered_after = get_stat(admin, "Com_rollback_filtered");
		ok(filtered_after == filtered_before,
			"Protocol '%s': 'ROLLBACK' is forwarded to the backend   Com_rollback_filtered before=%lld after=%lld",
			proto, static_cast<long long>(filtered_before), static_cast<long long>(filtered_after));

		const int open_trxs = backend_open_trxs(cl, backend);
		ok(open_trxs == 0,
			"Protocol '%s': no transaction left open on the backend connection   thread_id=%lu open_trxs=%d",
			proto, backend.thread_id, open_trxs);

		exec_sql(proxy, "SET autocommit=1");
	}
}

static void test_preparations(const CommandLine& cl, MYSQL* admin) {
	// Hold multiple idle sessions open after failed preparations. Each failure
	// must leave the backend available for another frontend immediately.
	std::vector<MysqlPtr> idle;
	for (unsigned i = 0; i < 2; ++i) {
		idle.push_back(open_connection(cl.host, cl.port, cl.username, cl.password));
		MYSQL* proxy = idle.back().get();
		const std::pair<const char*, int> queries[] {
			{"BEGIN", ER_UNSUPPORTED_PS},
			{"START TRANSACTION", ER_UNSUPPORTED_PS},
			{"SELECT FROM", ER_PARSE_ERROR}
		};
		for (const auto& query : queries) {
			ok(prepare_and_close(proxy, query.first) == query.second,
				"Idle client %u: prepare '%s' returns server error %d", i + 1, query.first, query.second);
			backend_t backend {};
			ok(attached_backends(proxy, backend) == 0,
				"Idle client %u: prepare '%s' releases the backend", i + 1, query.first);
		}
	}

	auto independent = open_connection(cl.host, cl.port, cl.username, cl.password);
	MYSQL* other = independent.get();
	const string independent_query = "SELECT ? /* prepare-transaction-state-" + std::to_string(getpid()) + " */";
	const string pool_queries = "SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=69250";
	const auto queries_before = read_integer(admin, pool_queries);
	ok(prepare_and_close(other, independent_query) == 0,
		"An independent frontend can prepare a valid statement");
	const auto queries_after = read_integer(admin, pool_queries);
	ok(queries_after > queries_before,
		"Independent prepare reaches the two-connection backend pool (queries before=%lld after=%lld)",
		static_cast<long long>(queries_before), static_cast<long long>(queries_after));
	backend_t backend {};
	ok(attached_backends(other, backend) == 0, "Valid parameterized prepare releases its backend");
	idle.clear();

	exec_sql(other, "BEGIN");
	exec_sql(other, string("SELECT u FROM ") + TABLE + " WHERE u=1");
	mysql_free_result(mysql_store_result(other));
	const int active_backends = attached_backends(other, backend);
	ok(active_backends == 1, "Explicit transaction has an attached backend");
	if (active_backends != 1) throw std::runtime_error("Cannot identify the backend for the explicit transaction");
	ok(prepare_and_close(other, "BEGIN") == ER_UNSUPPORTED_PS,
		"Unsupported prepare within explicit transaction returns server error");
	ok(same_backend(other, backend), "Failed prepare preserves an active transaction's backend");
	exec_sql(other, "ROLLBACK");
	ok(backend_open_trxs(cl, backend) == 0,
		"Explicit transaction rolled back on its original backend");
}

// A single two-connection pool must serve every test client. Keep the
// configuration snapshots in the test process so an unsuccessful test cannot
// leave auxiliary tables on the persistent Admin SQLite connection.
class PoolFixture {
	MYSQL* admin;
	const string user;
	const string original_hg;
	const string original_runtime_hg;
	const string original_rules;
	const string original_runtime_rules;
	struct Variable {
		const char* name;
		string memory;
		string runtime;
	};
	std::array<Variable, 3> variables {{
		{"mysql-autocommit_false_is_transaction", {}, {}},
		{"mysql-multiplexing", {}, {}},
		{"mysql-connection_delay_multiplex_ms", {}, {}}
	}};
	bool setup_started = false;

public:
	PoolFixture(MYSQL* conn, const CommandLine& cl)
		: admin(conn), user(sql_literal(cl.username)),
		  original_hg(std::to_string(read_integer(admin, "SELECT default_hostgroup FROM mysql_users WHERE frontend=1 AND username=" + user))),
		  original_runtime_hg(std::to_string(read_integer(admin, "SELECT default_hostgroup FROM runtime_mysql_users WHERE frontend=1 AND username=" + user))),
		  original_rules(read_scalar(admin, "SELECT COALESCE(GROUP_CONCAT(rule_id),'NULL') FROM mysql_query_rules WHERE active=1", string{})),
		  original_runtime_rules(read_scalar(admin, "SELECT COALESCE(GROUP_CONCAT(rule_id),'NULL') FROM runtime_mysql_query_rules WHERE active=1", string{})) {
		if (read_integer(admin, "SELECT COUNT(*) FROM mysql_servers WHERE hostgroup_id=69250") != 0) {
			throw std::runtime_error("Test hostgroup 69250 is already in use");
		}
		for (auto& variable : variables) {
			const string where = " WHERE variable_name=" + sql_literal(variable.name);
			variable.memory = read_scalar(admin, "SELECT variable_value FROM global_variables" + where, string{});
			variable.runtime = read_scalar(admin, "SELECT variable_value FROM runtime_global_variables" + where, string{});
		}
	}

	void configure() {
		setup_started = true;
		exec_sql(admin, "INSERT INTO mysql_servers(hostgroup_id,hostname,port,use_ssl,max_connections) "
			"SELECT 69250,hostname,port,use_ssl,2 FROM runtime_mysql_servers WHERE status='ONLINE' AND hostgroup_id="
			+ original_runtime_hg + " ORDER BY hostname,port LIMIT 1");
		if (mysql_affected_rows(admin) != 1) throw std::runtime_error("Expected one online server in the test user's default hostgroup");
		exec_sql(admin, "LOAD MYSQL SERVERS TO RUNTIME");
		exec_sql(admin, "UPDATE mysql_users SET default_hostgroup=69250 WHERE frontend=1 AND username=" + user);
		exec_sql(admin, "LOAD MYSQL USERS TO RUNTIME");
		exec_sql(admin, "UPDATE mysql_query_rules SET active=0 WHERE active=1");
		exec_sql(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
		exec_sql(admin, "SET mysql-autocommit_false_is_transaction='false'");
		exec_sql(admin, "SET mysql-multiplexing='true'");
		exec_sql(admin, "SET mysql-connection_delay_multiplex_ms=0");
		exec_sql(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
	}

	bool restore() {
		if (!setup_started) return true;
		bool success = true;
		// Attempt every restoration even if an earlier Admin command failed.
		auto run = [&](const string& query) {
			if (mysql_query(admin, query.c_str())) {
				diag("Fixture restoration failed for '%s': %s", query.c_str(), mysql_error(admin));
				success = false;
			}
		};
		// Restore the live routing values first, then put back the originally
		// staged values without loading them to runtime.
		run("UPDATE mysql_users SET default_hostgroup=" + original_runtime_hg + " WHERE frontend=1 AND username=" + user);
		run("LOAD MYSQL USERS TO RUNTIME");
		run("UPDATE mysql_users SET default_hostgroup=" + original_hg + " WHERE frontend=1 AND username=" + user);
		// IN (NULL) matches no rows when there were no active rules to restore.
		run("UPDATE mysql_query_rules SET active=0 WHERE active=1");
		run("UPDATE mysql_query_rules SET active=1 WHERE rule_id IN (" + original_runtime_rules + ")");
		run("LOAD MYSQL QUERY RULES TO RUNTIME");
		run("UPDATE mysql_query_rules SET active=0 WHERE active=1");
		run("UPDATE mysql_query_rules SET active=1 WHERE rule_id IN (" + original_rules + ")");
		for (const auto& variable : variables) {
			run("UPDATE global_variables SET variable_value=" + sql_literal(variable.runtime) +
				" WHERE variable_name=" + sql_literal(variable.name));
		}
		run("LOAD MYSQL VARIABLES TO RUNTIME");
		// Restore staged Admin values as well, even when they had differed from runtime.
		for (const auto& variable : variables) {
			run("UPDATE global_variables SET variable_value=" + sql_literal(variable.memory) +
				" WHERE variable_name=" + sql_literal(variable.name));
		}
		run("DELETE FROM mysql_servers WHERE hostgroup_id=69250");
		run("LOAD MYSQL SERVERS TO RUNTIME");
		return success;
	}
};

static void run_tests(const CommandLine& cl, MYSQL* admin) {
	{
		auto setup = open_connection(cl.host, cl.port, cl.username, cl.password);
		exec_sql(setup.get(), "CREATE DATABASE IF NOT EXISTS test");
		exec_sql(setup.get(), string("DROP TABLE IF EXISTS ") + TABLE);
		exec_sql(setup.get(), string("CREATE TABLE ") + TABLE +
			" (id BIGINT AUTO_INCREMENT PRIMARY KEY, u BIGINT NOT NULL, UNIQUE KEY uk_test_u (u)) ENGINE=InnoDB");
		exec_sql(setup.get(), string("INSERT INTO ") + TABLE + " (u) VALUES (1)");
	}
	test_failed_executions(cl, admin);
	test_preparations(cl, admin);
	// The table isn't dropped: without the fix, the stranded transaction holds a metadata lock on it.
}

int main(int argc, char** argv) {
	CommandLine cl;
	if (cl.getEnv()) return EXIT_FAILURE;

	// Original regression (4 checks per protocol), a successful prepare (8),
	// both a successful and a failed prepare (10), and idle/active prepares.
	plan(2 * (4 + 8 + 10) + 2 * 3 * 2 + 3 + 4);

	try {
		auto admin = open_connection(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
		PoolFixture fixture(admin.get(), cl);
		bool completed = false;
		try {
			fixture.configure();
			run_tests(cl, admin.get());
			completed = true;
		} catch (const std::exception& e) {
			diag("Test failed: %s", e.what());
		}
		const bool restored = fixture.restore();
		if (!completed || !restored) return EXIT_FAILURE;
	} catch (const std::exception& e) {
		diag("Fixture failed: %s", e.what());
		return EXIT_FAILURE;
	}
	return exit_status();
}
