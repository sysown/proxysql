/**
 * @file mysql-backend_address_failover-t.cpp
 * @brief A MySQL backend whose first address refuses the connection.
 *
 * The client library tries the addresses of a host one after the other, each on its own
 * socket. When the first one refuses, it closes that socket and opens another, whose fd can
 * be a different number: any thread may have taken the old one meanwhile. ProxySQL kept
 * polling the closed fd: poll() reported POLLNVAL and the process aborted
 * (Base_Thread::check_for_invalid_fd()).
 *
 * Several clients open new backend connections at the same time, so that the worker threads
 * take each other's fd numbers, through a server whose first address is one of ProxySQL's
 * own loopback addresses, on which nothing listens at the backend's port. Every query must
 * succeed, and ProxySQL must survive.
 */

#include <atomic>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

using std::string;

namespace {

// CLIENTS * QUERIES backend connections in all: fewer than the backend's max_connections
// (MySQL's default is 151), as it can take a while to notice the ones closed by ProxySQL.
constexpr int CLIENTS = 12;
constexpr int QUERIES = 6; // per client, each on a new backend connection

} // namespace

int main() {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}
	plan(3);

	MYSQL* admin = init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
	if (!admin) BAIL_OUT("no admin connection");

	// An own hostgroup, so no other server, monitor role or pooled connection is involved:
	// one above every hostgroup that holds a server or that a monitor table names, in the
	// configuration and at runtime.
	const std::vector<std::pair<string, std::vector<string>>> hostgroup_columns {
		{ "mysql_servers", { "hostgroup_id" } },
		{ "mysql_hostgroup_attributes", { "hostgroup_id" } },
		{ "mysql_replication_hostgroups", { "writer_hostgroup", "reader_hostgroup" } },
		{ "mysql_aws_aurora_hostgroups", { "writer_hostgroup", "reader_hostgroup" } },
		{ "mysql_aws_rds_bgd_hostgroups", { "writer_hostgroup", "reader_hostgroup", "green_writer_hostgroup", "green_reader_hostgroup" } },
		{ "mysql_group_replication_hostgroups", { "writer_hostgroup", "backup_writer_hostgroup", "reader_hostgroup", "offline_hostgroup" } },
		{ "mysql_galera_hostgroups", { "writer_hostgroup", "backup_writer_hostgroup", "reader_hostgroup", "offline_hostgroup" } },
	};
	string used;
	for (const auto& tc : hostgroup_columns) {
		for (const string& column : tc.second) {
			for (const char* scope : { "", "runtime_" }) {
				used += (used.empty() ? "" : " UNION ALL ") + string("SELECT ") + column + " AS hg FROM " + scope + tc.first;
			}
		}
	}
	auto max_hg = mysql_query_ext_val(admin, "SELECT COALESCE(MAX(hg),0) FROM (" + used + ")", int64_t(-1));
	if (max_hg.err || max_hg.val < 0) BAIL_OUT("cannot read the hostgroups in use: %s", mysql_error(admin));
	const string HG = std::to_string(max_hg.val + 100);
	const string host = cl.mysql_host;
	const string port = std::to_string(cl.mysql_port);
	const std::vector<string> setup {
		"INSERT INTO mysql_servers (hostgroup_id, hostname, port, max_connections, use_ssl)"
			" SELECT " + HG + ", '127.0.0.2,' || hostname, port, 200, use_ssl FROM mysql_servers"
			" WHERE hostname='" + host + "' AND port=" + port + " LIMIT 1",
		"LOAD MYSQL SERVERS TO RUNTIME",
		// One failed attempt must fail the query: no retry may hide it.
		"SET mysql-connect_retries_on_failure=0",
		// What the 'hostgroup' and 'create_new_connection' hints of the queries below need:
		// without these the queries would be routed by the rules, not to the server above.
		"SET mysql-query_digests='true'",
		"SET mysql-query_processor_first_comment_parsing=2",
		"LOAD MYSQL VARIABLES TO RUNTIME",
	};
	for (const string& q : setup) {
		if (mysql_query(admin, q.c_str())) BAIL_OUT("admin query failed: '%s': %s", q.c_str(), mysql_error(admin));
	}
	auto servers = mysql_query_ext_val(admin,
		"SELECT COUNT(*) FROM runtime_mysql_servers WHERE hostgroup_id=" + HG, int64_t(-1));
	ok(servers.val == 1, "the server with a refused first address is configured (%ld)", (long)servers.val);

	std::atomic<int> succeeded { 0 };
	std::vector<std::thread> clients;
	for (int c = 0; c < CLIENTS; c++) {
		clients.emplace_back([&, c]() {
			MYSQL* conn = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
			if (!conn) return;
			for (int i = 0; i < QUERIES; i++) {
				const int64_t n = c * QUERIES + i;
				auto r = mysql_query_ext_val(conn,
					"SELECT /* hostgroup=" + HG + ";create_new_connection=1 */ " + std::to_string(n), int64_t(-1));
				if (r.err) {
					diag("client %d query %d: %u %s", c, i, mysql_errno(conn), mysql_error(conn));
					break;
				}
				if (r.val == n) succeeded++;
			}
			mysql_close(conn);
		});
	}
	for (auto& t : clients) t.join();
	ok(succeeded == CLIENTS * QUERIES, "every query succeeds through the second address (%d of %d)",
		succeeded.load(), CLIENTS * QUERIES);

	// Not through the connections above: they are gone if ProxySQL restarted.
	auto uptime = mysql_query_ext_val(admin,
		"SELECT variable_value FROM stats_mysql_global WHERE variable_name='ProxySQL_Uptime'", int64_t(-1));
	ok(uptime.err == 0 && uptime.val >= 0, "ProxySQL is still the same process: the admin session is alive");

	// No restore: the harness reloads servers and variables from disk before every test file.
	mysql_close(admin);
	return exit_status();
}
