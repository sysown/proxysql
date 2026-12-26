/**
 * @file hgm_servers_table_race_unit-t.cpp
 * @brief The Monitor actions that move servers between hostgroups must never read 'mysql_servers' while
 *   another thread rebuilds it.
 *
 * MyHGM empties and refills its internal 'mysql_servers' table under its own lock, for example each time the
 * runtime servers are dumped. The Aurora, Group Replication and Galera actions read that table without the
 * lock, so they could see it empty or partially filled:
 *   - Aurora took a known server for a newly discovered one, and left the old writer in place: two writers.
 *   - Every action copies the table and commits the copy: the servers missing from the copy were removed,
 *     also those of hostgroups that the action does not manage.
 *
 * Each case switches the writer (or the offline server) of one cluster back and forth, while other threads
 * dump the runtime servers, and compares the servers with a literal list after every step.
 */
#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Monitor.hpp"
#include "ProxySQL_Statistics.hpp"
#include "proxysql_admin.h"

#include <algorithm>
#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using std::string;
using std::vector;

extern MySQL_HostGroups_Manager *MyHGM;
extern ProxySQL_Admin* GloAdmin;
extern ProxySQL_Statistics* GloProxyStats;
extern MySQL_Monitor* GloMyMon;

namespace {

const int ROUNDS = 50;
const int DUMP_THREADS = 2;

std::unique_ptr<SQLite3_result> make_rows(const vector<vector<string>>& rows) {
	auto result = std::make_unique<SQLite3_result>(rows[0].size());
	for (const vector<string>& row : rows) {
		vector<char*> fields;
		for (const string& field : row) { fields.push_back(const_cast<char*>(field.c_str())); }
		result->add_row(fields.data());
	}
	return result;
}

vector<string> server(const char* hg, const char* host) {
	return { hg, host, "3306", "0", "ONLINE", "1", "0", "100", "0", "0", "0", "" };
}

/**
 * @brief Same as LOAD MYSQL SERVERS TO RUNTIME.
 * @param with_writers If false, the configuration does not have the writers 'g1' and 'x1'.
 * @param writer_is_also_reader Value for the Group Replication and Galera clusters.
 */
void install_config(bool with_writers = true, const char* writer_is_also_reader = "0") {
	// Hostgroup 90 belongs to no cluster: no action below may change it.
	vector<vector<string>> rows {
		server("10", "a1.aurora"), server("11", "a2.aurora"), server("22", "g2"), server("32", "x2"),
		server("90", "other1"), server("90", "other2"), server("90", "other3")
	};
	if (with_writers) {
		rows.push_back(server("20", "g1"));
		rows.push_back(server("30", "x1"));
	}
	auto servers = make_rows(rows);
	MyHGM->save_incoming_mysql_table(make_rows({
		{ "10", "11", "1", "3306", ".aurora", "600000", "1000", "800", "0", "1", "0", "0", "1", "3", "" }
	}).release(), "mysql_aws_aurora_hostgroups");
	MyHGM->save_incoming_mysql_table(make_rows({
		{ "20", "21", "22", "23", "1", "1", writer_is_also_reader, "0", "" }
	}).release(), "mysql_group_replication_hostgroups");
	MyHGM->save_incoming_mysql_table(make_rows({
		{ "30", "31", "32", "33", "1", "1", writer_is_also_reader, "0", "" }
	}).release(), "mysql_galera_hostgroups");
	MyHGM->servers_add(servers.get());
	MyHGM->commit({}, {}, false);
}

// The ONLINE servers of the hostgroups [first, last], as "hostgroup:hostname ...", sorted.
string online_servers(int first, int last) {
	std::unique_ptr<SQLite3_result> rows(MyHGM->dump_table_mysql("mysql_servers"));
	vector<string> found;
	for (const SQLite3_row* row : rows->rows) {
		const int hg = atoi(row->fields[0]);
		if (hg >= first && hg <= last && strcmp(row->fields[4], "ONLINE") == 0) {
			found.push_back(string(row->fields[0]) + ":" + row->fields[1]);
		}
	}
	std::sort(found.begin(), found.end());
	string res;
	for (const string& entry : found) { res += (res.empty() ? "" : " ") + entry; }
	return res;
}

struct step_t {
	std::function<void()> action;
	const char* expected;
};

/**
 * @brief Repeats the two steps while other threads dump the runtime servers. Two checks: the servers of the
 *   cluster are as expected after every step, and the servers of hostgroup 90 never change.
 */
void run_case(const char* name, int first_hg, int last_hg, const vector<step_t>& steps) {
	install_config();

	std::atomic<bool> stop { false };
	vector<std::thread> dumpers;
	for (int i = 0; i < DUMP_THREADS; i++) {
		dumpers.emplace_back([&stop]() {
			while (!stop) { delete MyHGM->dump_table_mysql("mysql_servers"); }
		});
	}

	int bad_cluster = 0;
	int bad_other = 0;
	for (int round = 0; round < ROUNDS; round++) {
		for (const step_t& step : steps) {
			step.action();
			const string cluster = online_servers(first_hg, last_hg);
			const string other = online_servers(90, 90);
			if (cluster != step.expected) {
				bad_cluster++;
				diag("%s round %d: expected '%s', found '%s'", name, round, step.expected, cluster.c_str());
			}
			if (other != "90:other1 90:other2 90:other3") {
				bad_other++;
				diag("%s round %d: hostgroup 90 changed to '%s'", name, round, other.c_str());
			}
		}
		if (bad_cluster || bad_other) { break; }
	}

	stop = true;
	for (std::thread& dumper : dumpers) { dumper.join(); }

	ok(bad_cluster == 0, "%s: the servers of the cluster are right after every step", name);
	ok(bad_other == 0, "%s: the servers of an unrelated hostgroup never change", name);
}

char* str(const char* value) { return const_cast<char*>(value); }

/**
 * @brief A check in progress during a LOAD can report a server that the LOAD removed: it must stay removed.
 *   Until the next purge its row is still in 'mysql_servers', as OFFLINE_HARD.
 */
void check_removed_server(const char* name, int first_hg, int last_hg, const step_t& step) {
	install_config();
	install_config(false);
	step.action();
	const string cluster = online_servers(first_hg, last_hg);
	ok(cluster == step.expected, "%s: a server removed by a LOAD stays removed. Expected '%s', found '%s'", name,
		step.expected, cluster.c_str());
}

/**
 * @brief When a Galera cluster has no writer left, a server that the Monitor still sees as healthy is taken as
 *   writer: never one that a LOAD removed.
 */
void check_last_writer_candidate() {
	install_config();
	install_config(false);
	auto node = std::make_unique<Galera_monitor_node>(str("x1"), 3306, 30);
	// Healthy and writable. The time is in the future to be always recent.
	node->add_entry(monotonic_time() + 60000000, 0, 0, true, false, 4, false, false, false, false, nullptr);
	GloMyMon->Galera_Hosts_Map["x1:3306"] = node.get();
	MyHGM->update_galera_set_offline(str("x2"), 3306, 30, str("test"));
	GloMyMon->Galera_Hosts_Map.clear();
	const string cluster = online_servers(30, 33);
	ok(cluster == "33:x2", "Galera, last writer: a server removed by a LOAD stays removed. Expected '33:x2',"
		" found '%s'", cluster.c_str());
}

/**
 * @brief The writer is also a reader, and a LOAD removes it from the readers: the next check must add it again,
 *   also if the removed row is still in 'mysql_servers'.
 */
void check_reader_added_again(const char* name, int first_hg, int last_hg, const step_t& step) {
	install_config(true, "1");
	step.action();
	install_config(true, "1");
	step.action();
	const string cluster = online_servers(first_hg, last_hg);
	ok(cluster == step.expected, "%s: the writer is again a reader after a LOAD. Expected '%s', found '%s'", name,
		step.expected, cluster.c_str());
}

} // namespace

int main() {
	plan(21);
	test_init_minimal();
	test_init_query_processor();
	test_init_hostgroups();
	char stats_memory_db[] = ":memory:";
	GloVars.statsdb_disk = stats_memory_db;
	GloProxyStats = new ProxySQL_Statistics();
	GloMyMon = new MySQL_Monitor();
	MyHGM->gtid_ev_loop = ev_loop_new(0);
	ev_async_init(MyHGM->gtid_ev_async, [](EV_P_ ev_async*, int) {});
	GloAdmin = new ProxySQL_Admin();

	run_case("Aurora, new writer", 10, 11, {
		{ [] { MyHGM->update_aws_aurora_set_writer(10, 11, str("a2"), false); }, "10:a2.aurora 11:a1.aurora" },
		{ [] { MyHGM->update_aws_aurora_set_writer(10, 11, str("a1"), false); }, "10:a1.aurora 11:a2.aurora" }
	});
	run_case("Aurora, writer to reader", 10, 11, {
		{ [] { MyHGM->update_aws_aurora_set_reader(10, 11, str("a1"), false); }, "11:a1.aurora 11:a2.aurora" },
		{ [] { MyHGM->update_aws_aurora_set_writer(10, 11, str("a1"), false); }, "10:a1.aurora 11:a2.aurora" }
	});
	run_case("Group Replication, read_only", 20, 23, {
		{ [] { MyHGM->update_group_replication_set_read_only(str("g1"), 3306, 20, str("test")); }, "22:g1 22:g2" },
		{ [] { MyHGM->update_group_replication_set_writer(str("g1"), 3306, 20); }, "20:g1 22:g2" }
	});
	run_case("Group Replication, offline", 20, 23, {
		{ [] { MyHGM->update_group_replication_set_offline(str("g1"), 3306, 20, str("test")); }, "22:g2 23:g1" },
		{ [] { MyHGM->update_group_replication_set_writer(str("g1"), 3306, 20); }, "20:g1 22:g2" }
	});
	run_case("Galera, read_only", 30, 33, {
		{ [] { MyHGM->update_galera_set_read_only(str("x1"), 3306, 30, str("test")); }, "32:x1 32:x2" },
		{ [] { MyHGM->update_galera_set_writer(str("x1"), 3306, 30); }, "30:x1 32:x2" }
	});
	run_case("Galera, offline", 30, 33, {
		{ [] { MyHGM->update_galera_set_offline(str("x1"), 3306, 30, str("test")); }, "32:x2 33:x1" },
		{ [] { MyHGM->update_galera_set_writer(str("x1"), 3306, 30); }, "30:x1 32:x2" }
	});

	const auto gr_writer = [] { MyHGM->update_group_replication_set_writer(str("g1"), 3306, 20); };
	const auto galera_writer = [] { MyHGM->update_galera_set_writer(str("x1"), 3306, 30); };
	check_removed_server("Group Replication, writer", 20, 23, { gr_writer, "22:g2" });
	check_removed_server("Group Replication, read_only", 20, 23, {
		[] { MyHGM->update_group_replication_set_read_only(str("g1"), 3306, 20, str("test")); }, "22:g2" });
	check_removed_server("Group Replication, offline", 20, 23, {
		[] { MyHGM->update_group_replication_set_offline(str("g1"), 3306, 20, str("test")); }, "22:g2" });
	check_removed_server("Galera, writer", 30, 33, { galera_writer, "32:x2" });
	check_removed_server("Galera, read_only", 30, 33, {
		[] { MyHGM->update_galera_set_read_only(str("x1"), 3306, 30, str("test")); }, "32:x2" });
	check_removed_server("Galera, offline", 30, 33, {
		[] { MyHGM->update_galera_set_offline(str("x1"), 3306, 30, str("test")); }, "32:x2" });
	check_last_writer_candidate();
	check_reader_added_again("Group Replication", 20, 23, { gr_writer, "20:g1 22:g1 22:g2" });
	check_reader_added_again("Galera", 30, 33, { galera_writer, "30:x1 32:x1 32:x2" });

	return exit_status();
}
