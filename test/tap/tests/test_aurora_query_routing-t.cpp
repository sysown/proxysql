/**
 * @file test_aurora_query_routing-t.cpp
 * @brief Exercise Aurora lag-aware server selection with a normal MySQL client query.
 *
 * The cluster simulator is deliberately limited to the monitor control plane: it
 * publishes a writer, a low-lag replica, and a high-lag replica.  The assertion
 * traffic itself is ordinary libmysql traffic through ProxySQL's frontend.
 */

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "json.hpp"
#include "proxysql_utils.h"
#include "tap.h"
#include "utils.h"

namespace {

constexpr const char* kSkippedReplicasStat = "get_aws_aurora_replicas_skipped_during_query";
constexpr const char* kAuroraReplicaVariable = "mysql-aurora_max_lag_ms_only_read_from_replicas";
constexpr const char* kRoutingQuery =
	"SELECT @@version_comment LIMIT 1 /* ;max_lag_ms=10;create_new_connection=1 */";
constexpr const char* kSelectedReader = "host.1.13.aws-test.com";
constexpr const char* kInitiallyHighLagReader = "host.1.14.aws-test.com";
constexpr const char* kCaughtUpReader = "host.1.12.aws-test.com";
constexpr const char* kWriter = "host.1.11.aws-test.com";

struct MySQLCloser {
	void operator()(MYSQL* mysql) const {
		if (mysql != nullptr) {
			mysql_close(mysql);
		}
	}
};

using mysql_ptr = std::unique_ptr<MYSQL, MySQLCloser>;

bool run_simulator_payload(const std::string& simulator, const std::string& payload) {
	std::string stdout_output;
	std::string stderr_output;
	const std::vector<const char*> args { "--mode", "verify", "-f", payload.c_str() };
	const int rc = wexecvp(simulator, args, {}, stdout_output, stderr_output);
	if (rc != EXIT_SUCCESS && (rc / 256) != EXIT_FAILURE) {
		diag("cluster_simulator failed: rc=%d stdout=%s stderr=%s", rc,
			stdout_output.c_str(), stderr_output.c_str());
		return false;
	}

	try {
		const auto result = nlohmann::ordered_json::parse(stdout_output);
		if (result.at("err_type") == "none") {
			return true;
		}
		diag("cluster_simulator verification failed: %s", stdout_output.c_str());
	} catch (const std::exception& error) {
		diag("cluster_simulator returned invalid JSON: %s; stdout=%s stderr=%s", error.what(),
			stdout_output.c_str(), stderr_output.c_str());
	}
	return false;
}

bool scalar_query(MYSQL* mysql, const std::string& query, std::string& value) {
	if (mysql_query(mysql, query.c_str()) != 0) {
		diag("Query failed: errno=%u error=%s query=%s", mysql_errno(mysql), mysql_error(mysql), query.c_str());
		return false;
	}
	MYSQL_RES* result = mysql_store_result(mysql);
	if (result == nullptr) {
		diag("Result retrieval failed: errno=%u error=%s query=%s", mysql_errno(mysql), mysql_error(mysql), query.c_str());
		return false;
	}
	MYSQL_ROW row = mysql_fetch_row(result);
	const bool valid = row != nullptr && row[0] != nullptr && mysql_num_rows(result) == 1;
	if (valid) {
		value = row[0];
	} else {
		diag("Expected exactly one non-NULL row for query=%s", query.c_str());
	}
	mysql_free_result(result);
	return valid;
}

bool get_stat(MYSQL* admin, uint64_t& value) {
	const auto result = mysql_query_ext_val(
		admin,
		"SELECT variable_value FROM stats_mysql_global WHERE variable_name='" +
			std::string(kSkippedReplicasStat) + "'",
		uint64_t { 0 }
	);
	if (result.err != 0) {
		diag("Could not read %s: err=%d", kSkippedReplicasStat, result.err);
		return false;
	}
	value = result.val;
	return true;
}

bool get_pool_queries(MYSQL* admin, const char* hostname, uint64_t& value) {
	const auto result = mysql_query_ext_val(
		admin,
		"SELECT COALESCE(SUM(Queries), 0) FROM stats_mysql_connection_pool "
		"WHERE hostgroup=1272 AND srv_host='" + std::string(hostname) + "'",
		uint64_t { 0 }
	);
	if (result.err != 0) {
		diag("Could not read connection-pool query count for %s: err=%d", hostname, result.err);
		return false;
	}
	value = result.val;
	return true;
}

bool wait_for_reader_lags(MYSQL* admin, unsigned int lag_12, unsigned int lag_13, unsigned int lag_14) {
	const std::string latest_lag =
		"COALESCE((SELECT estimated_lag_ms FROM monitor.mysql_server_aws_aurora_log WHERE server_id=";
	return wait_for_cond(admin,
		"SELECT " + latest_lag + "'host.1.12' ORDER BY time_start_us DESC LIMIT 1), -1)=" + std::to_string(lag_12) +
		" AND " + latest_lag + "'host.1.13' ORDER BY time_start_us DESC LIMIT 1), -1)=" + std::to_string(lag_13) +
		" AND " + latest_lag + "'host.1.14' ORDER BY time_start_us DESC LIMIT 1), -1)=" + std::to_string(lag_14),
		10) == EXIT_SUCCESS;
}

class AuroraVariableRestore {
public:
	explicit AuroraVariableRestore(MYSQL* admin) : admin_(admin) {}

	bool set_replica_minimum(unsigned int minimum) {
		if (!active_ && !save()) return false;
		return load(minimum);
	}

private:
	bool save() {
		std::string previous;
		if (!scalar_query(admin_,
			"SELECT variable_value FROM global_variables WHERE variable_name='" +
				std::string(kAuroraReplicaVariable) + "'", previous)) {
			return false;
		}
		previous_ = previous;
		// From this point on, a partially completed SET/LOAD must be restored
		// too.  Marking the guard active before the mutations covers the case
		// where SET succeeds but LOAD TO RUNTIME fails.
		active_ = true;
		return true;
	}

	bool load(unsigned int minimum) const {
		const std::string query = "SET mysql-aurora_max_lag_ms_only_read_from_replicas=" + std::to_string(minimum);
		if (mysql_query(admin_, query.c_str()) != 0 ||
			mysql_query(admin_, "LOAD MYSQL VARIABLES TO RUNTIME") != 0) {
			diag("Could not set %s: errno=%u error=%s", kAuroraReplicaVariable,
				mysql_errno(admin_), mysql_error(admin_));
			return false;
		}
		return true;
	}

public:
	bool restore() {
		if (!active_) {
			return true;
		}
		const std::string query = "SET mysql-aurora_max_lag_ms_only_read_from_replicas=" + previous_;
		const bool restored = mysql_query(admin_, query.c_str()) == 0 &&
			mysql_query(admin_, "LOAD MYSQL VARIABLES TO RUNTIME") == 0;
		if (!restored) {
			diag("Could not restore %s: errno=%u error=%s", kAuroraReplicaVariable,
				mysql_errno(admin_), mysql_error(admin_));
		}
		active_ = false;
		return restored;
	}

	~AuroraVariableRestore() { (void)restore(); }

private:
	MYSQL* admin_;
	std::string previous_;
	bool active_ = false;
};

bool exec_query(MYSQL* mysql, const char* query) {
	if (mysql_query(mysql, query) == 0) return true;
	diag("Query failed: %s (%s)", mysql_error(mysql), query);
	return false;
}

bool routes_to(MYSQL* admin, MYSQL* proxy, const char* hostname) {
	uint64_t before = 0;
	uint64_t after = 0;
	std::string value;
	return get_pool_queries(admin, hostname, before) && scalar_query(proxy, kRoutingQuery, value) &&
		get_pool_queries(admin, hostname, after) && after > before;
}

void check_lag_expiry(MYSQL* admin, MYSQL* proxy, MYSQL* sqlite, AuroraVariableRestore& restore_variable) {
	constexpr const char* monitor_log = "monitor.mysql_server_aws_aurora_log";
	const std::string reader_log = std::string(monitor_log) + " WHERE server_id='host.1.12'";
	std::string last_check;
	if (!restore_variable.set_replica_minimum(1) ||
		!scalar_query(admin, "SELECT MAX(time_start_us) FROM " + reader_log, last_check)) {
		BAIL_OUT("Could not establish routing and monitor state for lag expiry tests");
	}

	// Override the timestamp in the same statement that refreshes it. A separate UPDATE
	// before installing the trigger lets a monitor poll overwrite the backdated value.
	std::string frozen_timestamp;
	if (!scalar_query(sqlite, "SELECT datetime('now','-30 seconds','localtime')", frozen_timestamp)) {
		BAIL_OUT("Could not establish the frozen Aurora timestamp");
	}
	const std::string freeze_trigger =
		"CREATE TRIGGER freeze_reader_timestamp AFTER UPDATE OF LAST_UPDATE_TIMESTAMP "
		"ON REPLICA_HOST_STATUS WHEN NEW.DOMAIN_NAME='.aws-test.com' AND NEW.SERVER_ID='host.1.12' "
		"AND NEW.LAST_UPDATE_TIMESTAMP <> '" + frozen_timestamp + "' "
		"BEGIN UPDATE REPLICA_HOST_STATUS SET LAST_UPDATE_TIMESTAMP='" + frozen_timestamp + "' "
		"WHERE DOMAIN_NAME=NEW.DOMAIN_NAME AND SERVER_ID=NEW.SERVER_ID; END";
	const bool frozen = exec_query(sqlite, freeze_trigger.c_str());
	// Wait past the expiry window while the monitor continues returning the same low-lag row.
	const bool frozen_polls = frozen && wait_for_cond(admin,
		"SELECT EXISTS(SELECT 1 FROM " + reader_log + " AND time_start_us >= " + last_check +
			" + 4000000 AND replica_lag_in_milliseconds=0 AND error IS NULL "
			"AND last_update_timestamp='" + frozen_timestamp + "')", 10) == EXIT_SUCCESS;
	ok(frozen_polls, "Successful checks continue to report the frozen zero-lag row");
	ok(frozen_polls && routes_to(admin, proxy, kWriter),
		"A frozen zero-lag row expires for capped routing even when polls succeed");
	const bool thawed = exec_query(sqlite, "DROP TRIGGER IF EXISTS freeze_reader_timestamp") &&
		wait_for_cond(admin, "SELECT EXISTS(SELECT 1 FROM " + reader_log +
			" AND time_start_us >= " + last_check +
			" + 4000000 AND last_update_timestamp >= datetime('now','-2 seconds','localtime'))", 10) == EXIT_SUCCESS;
	ok(thawed && routes_to(admin, proxy, kCaughtUpReader), "A fresh row restores replica eligibility");

	if (!thawed || !scalar_query(admin, "SELECT MAX(time_start_us) FROM " + reader_log, last_check)) {
		BAIL_OUT("Could not establish a fresh lag estimate before forcing check failures");
	}
	// The debug command forces monitor timeouts while the backend still serves traffic.
	// Keep ping failures from shunning the reader and masking lag-based routing.
	std::string ping_failures;
	if (!scalar_query(admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='mysql-monitor_ping_max_failures'",
		ping_failures)) {
		BAIL_OUT("Could not save monitor ping settings");
	}
	const bool timeout_enabled = exec_query(admin, "SET mysql-monitor_ping_max_failures=100") &&
		exec_query(admin, "LOAD MYSQL VARIABLES TO RUNTIME") && exec_query(admin, "PROXYSQLTEST 53 1");
	const bool failed_polls = timeout_enabled && wait_for_cond(admin,
		"SELECT EXISTS(SELECT 1 FROM " + std::string(monitor_log) +
			" WHERE hostname LIKE 'host.1.%.aws-test.com' AND error='timeout check' "
			"AND time_start_us >= " + last_check + " + 4000000)", 10) == EXIT_SUCCESS;
	ok(failed_polls, "Aurora checks time out beyond the last valid sample's expiry window");
	ok(failed_polls && routes_to(admin, proxy, kWriter),
		"Failed checks expire the previously published zero-lag estimate");
	const bool timeout_disabled = exec_query(admin, "PROXYSQLTEST 53 0");
	const bool recovered = timeout_disabled && wait_for_cond(admin,
		"SELECT EXISTS(SELECT 1 FROM " + reader_log + " AND time_start_us >= " + last_check +
			" + 4000000 AND error IS NULL)", 10) == EXIT_SUCCESS;
	ok(recovered && routes_to(admin, proxy, kCaughtUpReader), "A successful check restores replica eligibility");

	// Wait for successful pings before restoring the normal shunning threshold.
	const bool pings_recovered = timeout_disabled && wait_for_cond(admin,
		"SELECT COUNT(*) = 4 FROM (SELECT hostname, ping_error, ROW_NUMBER() OVER "
		"(PARTITION BY hostname ORDER BY time_start_us DESC) AS poll FROM monitor.mysql_server_ping_log "
		"WHERE hostname IN ('host.1.11.aws-test.com','host.1.12.aws-test.com',"
		"'host.1.13.aws-test.com','host.1.14.aws-test.com')) WHERE poll=1 AND ping_error IS NULL",
		15) == EXIT_SUCCESS;
	const std::string restore_ping = "SET mysql-monitor_ping_max_failures=" + ping_failures;
	const bool ping_restored = exec_query(admin, restore_ping.c_str()) &&
		exec_query(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
	if (!pings_recovered || !ping_restored) {
		BAIL_OUT("Could not restore the monitor ping settings after the timeout test");
	}
}

bool writer_remains_eligible(MYSQL* admin, MYSQL* proxy) {
	uint64_t before = 0;
	if (!get_pool_queries(admin, kWriter, before)) return false;

	// Fresh connections exercise the weighted global pool selection. Both candidates
	// have positive weight, so give the writer repeated opportunities to be selected.
	for (unsigned int attempt = 0; attempt < 48; ++attempt) {
		std::string value;
		uint64_t after = 0;
		if (!scalar_query(proxy, kRoutingQuery, value) || !get_pool_queries(admin, kWriter, after)) return false;
		if (after > before) return true;
	}
	return false;
}

void check_two_replica_minimum(MYSQL* admin, MYSQL* proxy, AuroraVariableRestore& restore_variable,
	bool caught_up_routing) {
	const bool writer_in_reader_hg = wait_for_cond(admin,
		"SELECT COUNT(*) = 1 FROM runtime_mysql_servers WHERE hostgroup_id=1272 "
		"AND hostname='host.1.11.aws-test.com' AND status='ONLINE' AND weight > 0", 10) == EXIT_SUCCESS;
	ok(writer_in_reader_hg, "Writer is available in the reader hostgroup");
	const bool two_replica_minimum = restore_variable.set_replica_minimum(2);
	ok(two_replica_minimum, "Set a minimum of two eligible replicas for replica-only routing");
	ok(caught_up_routing && writer_in_reader_hg && two_replica_minimum &&
		writer_remains_eligible(admin, proxy),
		"With N=2 and only one eligible replica, the writer remains eligible");
}

} // namespace

int main(int, char**) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to load TAP environment");
		return EXIT_FAILURE;
	}

	const char* simulator_env = std::getenv("CLUSTER_SIM_BINARY_PATH");
	const char* tests_root_env = std::getenv("CLUSTER_SIM_TESTS_ROOT");
	if (simulator_env == nullptr || *simulator_env == '\0' || tests_root_env == nullptr || *tests_root_env == '\0') {
		diag("CLUSTER_SIM_BINARY_PATH and CLUSTER_SIM_TESTS_ROOT are required");
		return EXIT_FAILURE;
	}

	plan(25);
	const std::string payload = std::string(tests_root_env) + "/aurora_traffic_payloads/query_routing.json";
	const bool simulator_ok = run_simulator_payload(simulator_env, payload);
	ok(simulator_ok, "Aurora monitor state is configured by cluster simulator");

	mysql_ptr admin { init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password) };
	if (!admin) {
		BAIL_OUT("Could not connect to ProxySQL Admin");
	}

	const bool initial_lags = simulator_ok && wait_for_reader_lags(admin.get(), 50, 4, 50);
	ok(initial_lags, "Aurora monitor observes the initial replica lags");

	AuroraVariableRestore restore_variable { admin.get() };
	const bool variable_ok = initial_lags && restore_variable.set_replica_minimum(1);
	ok(variable_ok, "Aurora selection excludes the writer when a replica is eligible");

	uint64_t skipped_before = 0;
	const bool before_ok = variable_ok && get_stat(admin.get(), skipped_before);
	ok(before_ok, "Read Aurora replica-skip counter before frontend traffic");

	uint64_t selected_reader_before = 0;
	const bool selected_reader_before_ok = before_ok &&
		get_pool_queries(admin.get(), kSelectedReader, selected_reader_before);
	ok(selected_reader_before_ok, "Read nonzero-lag reader query count before frontend traffic");

	uint64_t caught_up_initial_before = 0;
	const bool caught_up_initial_before_ok = selected_reader_before_ok &&
		get_pool_queries(admin.get(), kCaughtUpReader, caught_up_initial_before);
	ok(caught_up_initial_before_ok, "Read initially lagging reader query count before frontend traffic");

	uint64_t writer_before = 0;
	const bool writer_before_ok = caught_up_initial_before_ok && get_pool_queries(admin.get(), kWriter, writer_before);
	ok(writer_before_ok, "Read writer query count before frontend traffic");

	char aurora_username[] = "aurora1";
	char aurora_password[] = "pass1";
	mysql_ptr proxy { init_mysql_conn(cl.host, cl.port, aurora_username, aurora_password) };
	std::string query_value;
	const bool query_ok = writer_before_ok && proxy && scalar_query(proxy.get(), kRoutingQuery, query_value);
	ok(query_ok, "Normal frontend query with max_lag_ms succeeds");

	uint64_t selected_reader_after = 0;
	uint64_t caught_up_initial_after = 0;
	uint64_t writer_after = 0;
	const bool selected_low_lag_replica = query_ok &&
		get_pool_queries(admin.get(), kSelectedReader, selected_reader_after) &&
		get_pool_queries(admin.get(), kCaughtUpReader, caught_up_initial_after) &&
		get_pool_queries(admin.get(), kWriter, writer_after) &&
		selected_reader_after > selected_reader_before &&
		caught_up_initial_after == caught_up_initial_before && writer_after == writer_before;
	ok(selected_low_lag_replica,
		"Frontend traffic reaches eligible reader %s after excluding lagging %s and writer %s (%llu->%llu, %llu->%llu, %llu->%llu)",
		kSelectedReader, kCaughtUpReader, kWriter,
		static_cast<unsigned long long>(selected_reader_before), static_cast<unsigned long long>(selected_reader_after),
		static_cast<unsigned long long>(caught_up_initial_before), static_cast<unsigned long long>(caught_up_initial_after),
		static_cast<unsigned long long>(writer_before), static_cast<unsigned long long>(writer_after));

	uint64_t skipped_after = 0;
	const bool counter_ok = selected_low_lag_replica && get_stat(admin.get(), skipped_after) &&
		skipped_after > skipped_before;
	ok(counter_ok, "High-lag reader was skipped during query (%llu -> %llu)",
		static_cast<unsigned long long>(skipped_before), static_cast<unsigned long long>(skipped_after));

	// Change only the monitor's input. Reloading the simulator fixture would reset the monitor history.
	char sqlite_hostname_default[] = "127.0.1.11";
	char* sqlite_hostname = std::getenv("AURORA_HOSTNAME");
	const char* sqlite_port = std::getenv("AURORA_PORT");
	mysql_ptr sqlite { init_mysql_conn(sqlite_hostname ? sqlite_hostname : sqlite_hostname_default,
		sqlite_port ? std::atoi(sqlite_port) : 3306, aurora_username, aurora_password) };
	const bool lags_updated = sqlite && mysql_query(sqlite.get(),
		"UPDATE REPLICA_HOST_STATUS SET REPLICA_LAG_IN_MILLISECONDS = "
		"CASE SERVER_ID WHEN 'host.1.13' THEN 50 ELSE 4 END "
		"WHERE DOMAIN_NAME='.aws-test.com' AND SERVER_ID IN ('host.1.13', 'host.1.14')") == 0;
	if (sqlite && !lags_updated) {
		diag("Could not change simulator replica lags: %s", mysql_error(sqlite.get()));
	}
	const bool swapped_lags = lags_updated && wait_for_reader_lags(admin.get(), 50, 50, 4);
	ok(swapped_lags, "Aurora monitor observes one reader slowing down and the other catching up");

	std::string online_reader_count;
	const bool readers_online = swapped_lags && scalar_query(admin.get(),
		"SELECT COUNT(*) FROM runtime_mysql_servers WHERE hostgroup_id=1272 AND status='ONLINE' "
		"AND hostname IN ('host.1.13.aws-test.com', 'host.1.14.aws-test.com')", online_reader_count) &&
		online_reader_count == "2";
	ok(readers_online, "Both readers stay online under the hostgroup lag limit");

	uint64_t recovered_reader_before = 0;
	uint64_t recovered_reader_after = 0;
	uint64_t lagging_reader_after = 0;
	proxy.reset(init_mysql_conn(cl.host, cl.port, aurora_username, aurora_password));
	const bool routed_to_recovered_reader = readers_online && query_ok && proxy &&
		get_pool_queries(admin.get(), kInitiallyHighLagReader, recovered_reader_before) &&
		scalar_query(proxy.get(), kRoutingQuery, query_value) &&
		get_pool_queries(admin.get(), kInitiallyHighLagReader, recovered_reader_after) &&
		get_pool_queries(admin.get(), kSelectedReader, lagging_reader_after) &&
		recovered_reader_after > recovered_reader_before && lagging_reader_after == selected_reader_after;
	ok(routed_to_recovered_reader,
		"The capped query switches to the recovered reader after both lags cross the 10 ms cap (%llu->%llu, %llu->%llu)",
		static_cast<unsigned long long>(recovered_reader_before), static_cast<unsigned long long>(recovered_reader_after),
		static_cast<unsigned long long>(selected_reader_after), static_cast<unsigned long long>(lagging_reader_after));

	uint64_t skipped_after_swap = 0;
	const bool newly_lagging_reader_skipped = routed_to_recovered_reader &&
		get_stat(admin.get(), skipped_after_swap) && skipped_after_swap > skipped_after;
	ok(newly_lagging_reader_skipped, "Reader that crossed above the query cap was skipped (%llu -> %llu)",
		static_cast<unsigned long long>(skipped_after), static_cast<unsigned long long>(skipped_after_swap));

	// Leave one replica below the cap with an estimate of zero. The writer also reports zero.
	const bool caught_up = newly_lagging_reader_skipped && mysql_query(sqlite.get(),
		"UPDATE REPLICA_HOST_STATUS SET REPLICA_LAG_IN_MILLISECONDS = "
		"CASE SERVER_ID WHEN 'host.1.12' THEN 0 ELSE 50 END "
		"WHERE DOMAIN_NAME='.aws-test.com' AND SERVER_ID IN ('host.1.12', 'host.1.14')") == 0 &&
		wait_for_reader_lags(admin.get(), 0, 50, 50);
	ok(caught_up, "Aurora monitor observes the caught-up reader at zero lag");

	uint64_t caught_up_before = 0;
	uint64_t caught_up_after = 0;
	uint64_t writer_final_before = 0;
	uint64_t writer_final_after = 0;
	const bool routed_to_caught_up_reader = caught_up &&
		get_pool_queries(admin.get(), kCaughtUpReader, caught_up_before) &&
		get_pool_queries(admin.get(), kWriter, writer_final_before) &&
		scalar_query(proxy.get(), kRoutingQuery, query_value) &&
		get_pool_queries(admin.get(), kCaughtUpReader, caught_up_after) &&
		get_pool_queries(admin.get(), kWriter, writer_final_after) &&
		caught_up_after > caught_up_before && writer_final_after == writer_final_before;
	ok(routed_to_caught_up_reader, "A zero-lag reader is eligible and the writer is excluded");

	check_two_replica_minimum(admin.get(), proxy.get(), restore_variable, routed_to_caught_up_reader);

	if (!routed_to_caught_up_reader || !sqlite) {
		BAIL_OUT("Could not prepare the lag expiry tests");
	}
	check_lag_expiry(admin.get(), proxy.get(), sqlite.get(), restore_variable);

	const bool restored = restore_variable.restore();
	if (!restored) {
		diag("Aurora variable restoration failed");
	}
	return exit_status() == EXIT_SUCCESS && restored ? EXIT_SUCCESS : EXIT_FAILURE;
}
