/**
 * @file mysql-monitor_cluster_threads_config_change-t.cpp
 * @brief AWS Aurora and Group Replication monitoring restarts after a configuration change that
 *   arrives while the monitoring threads are being started.
 *
 * The Monitor starts one thread per cluster. When the servers or the clusters change, every
 * thread must exit, and the Monitor starts new ones for the new configuration. A thread that
 * took the new configuration for the one it was started with never exited: the Monitor waited
 * for it and no other cluster was monitored until the next change. An Aurora thread whose
 * cluster was gone by then divided by zero.
 *
 * The same happened after a change and its reverse in a row: a thread that saw neither of them did
 * not exit, while the Monitor, which saw the first one, waited for it.
 *
 * Each round loads 100 clusters, waits for the log line that precedes the start of their threads,
 * and applies one of the changes of ROUND_CASES: the Monitor must report that it monitors the
 * number of clusters that are left. Many clusters make the start last long enough for the change
 * to arrive during it; a small delay, different in each round, moves it around. The servers do not
 * exist: only the start and the stop of the threads matter.
 */
#include <fstream>
#include <string>
#include <unistd.h>

#include "mysql.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;

static const int ROUNDS = 21;
static const int DELAY_STEP_US = 300;
static const int BASE_HG = 5000;

// The clusters first .. last, of the 100 configured, stay active after the change.
struct round_case_t {
	int first;
	int last;
	bool reverse;           // a second change makes all the clusters active again
	int monitored;          // the clusters monitored in the end
};

static const round_case_t ROUND_CASES[] {
	{ 0, 98, false, 99 },   // without the last one, whose thread is the most likely to start late
	{ 2, 99, false, 98 },   // without the first two: a late thread still has its cluster
	{ 0, 98, true, 100 },
};

struct module_t {
	const char* name;       // as in the Monitor's log lines
	const char* table;
	const char* columns;
	const char* hostgroups; // the hostgroups of a cluster, from its writer hostgroup 'w'
	const char* options;
	const char* server_hostgroup; // where the Monitor leaves an unreachable server
};

static const module_t MODULES[] {
	{ "AWS Aurora", "mysql_aws_aurora_hostgroups",
		"writer_hostgroup, reader_hostgroup, active, domain_name, check_interval_ms",
		"w, w+1", "1, '.monitor.test', 1000", "w" },
	{ "Group Replication", "mysql_group_replication_hostgroups",
		"writer_hostgroup, backup_writer_hostgroup, reader_hostgroup, offline_hostgroup, active",
		"w, w+1, w+2, w+3", "1", "w+3" },
};

static bool admin_exec(MYSQL* admin, const string& q) {
	const auto res = mysql_query_ext_rows(admin, q);
	if (res.first) diag("Admin query failed: '%s': %s", q.c_str(), mysql_error(admin));
	return res.first == 0;
}

// Clusters 0 .. 99, one server each on its own port.
static bool configure_clusters(MYSQL* admin, const module_t& m) {
	const string clusters { "WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 99)" };
	const string writer_hg { "(SELECT i, " + std::to_string(BASE_HG) + " + i*10 AS w FROM c)" };

	// No other server, attribute or monitor role is involved: the harness reloads all of these.
	for (const char* table : {
		"mysql_servers", "mysql_hostgroup_attributes", "mysql_replication_hostgroups", "mysql_galera_hostgroups",
		"mysql_group_replication_hostgroups", "mysql_aws_aurora_hostgroups", "mysql_aws_rds_bgd_hostgroups"
	}) {
		if (!admin_exec(admin, string("DELETE FROM ") + table)) return false;
	}
	return admin_exec(admin, "INSERT INTO mysql_servers (hostgroup_id, hostname, port) " + clusters
			+ " SELECT " + m.server_hostgroup + ", '127.0.0.1', 1+i FROM " + writer_hg)
		&& admin_exec(admin, string("INSERT INTO ") + m.table + " (" + m.columns + ") " + clusters
			+ " SELECT " + m.hostgroups + ", " + m.options + " FROM " + writer_hg);
}

// Only the clusters first .. last are active.
static bool set_clusters(MYSQL* admin, const module_t& m, int first, int last) {
	return admin_exec(admin, string("UPDATE ") + m.table + " SET active=(writer_hostgroup BETWEEN "
		+ std::to_string(BASE_HG + first*10) + " AND " + std::to_string(BASE_HG + last*10) + ")");
}

static bool load_servers(MYSQL* admin) {
	return admin_exec(admin, "LOAD MYSQL SERVERS TO RUNTIME");
}

static string activating(const module_t& m, int clusters) {
	return "Activating Monitoring of " + std::to_string(clusters) + " " + m.name + " clusters";
}

int main(int, char**) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(2*2 + 1);

	MYSQL* admin = init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
	if (!admin) BAIL_OUT("Failed to connect to Admin");

	const string log_path { get_env("REGULAR_INFRA_DATADIR") + "/proxysql.log" };
	std::fstream log;
	if (open_file_and_seek_end(log_path, log) != EXIT_SUCCESS) BAIL_OUT("Failed to open '%s'", log_path.c_str());

	if (!admin_exec(admin, "SET mysql-monitor_enabled='true'") || !admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME"))
		BAIL_OUT("Failed to enable the Monitor");

	for (const module_t& m : MODULES) {
		skip_log_to_end(log);
		const bool configured = configure_clusters(admin, m) && set_clusters(admin, m, 0, 48)
			&& load_servers(admin);
		ok(configured && wait_for_log_match(log, activating(m, 49), 10000),
			"%s: the clusters are configured and monitored", m.name);

		int round = 0;
		bool restarted = configured;
		for (; restarted && round < ROUNDS; round++) {
			const round_case_t& c = ROUND_CASES[round % 3];
			// A round starts with a number of clusters that no case ends with
			restarted = set_clusters(admin, m, 0, 49) && load_servers(admin)
				&& wait_for_log_match(log, activating(m, 50), 10000, 20);
			skip_log_to_end(log);
			// The second change is written before the wait: only its LOAD is left when the threads start.
			// 10 s: a thread exits as soon as its current check, which has its own timeout, is over.
			restarted = restarted && set_clusters(admin, m, 0, 99) && load_servers(admin)
				&& set_clusters(admin, m, c.first, c.last)
				&& wait_for_log_match(log, activating(m, 100), 10000, 1);
			usleep(round % 10 * DELAY_STEP_US);
			restarted = restarted && load_servers(admin);
			if (c.reverse) restarted = restarted && set_clusters(admin, m, 0, 99) && load_servers(admin);
			restarted = restarted && wait_for_log_match(log, activating(m, c.monitored), 10000, 20);
			if (!restarted) diag("%s: round %d, clusters %d-%d%s: no report of %d monitored clusters", m.name,
				round, c.first, c.last, c.reverse ? " and back" : "", c.monitored);
		}
		ok(restarted, "%s: monitoring restarted after every configuration change (%d of %d rounds)",
			m.name, restarted ? round : round-1, ROUNDS);
	}

	MYSQL* check = init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
	const auto alive = check ? mysql_query_ext_rows(check, "SELECT 1") : rc_t<std::vector<mysql_res_row>> { -1, {} };
	ok(alive.first == 0 && alive.second == std::vector<mysql_res_row> { { "1" } },
		"ProxySQL is alive: a new Admin connection works");

	if (check) mysql_close(check);
	mysql_close(admin);
	return exit_status();
}
