#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "proxysql_utils.h"
#include "gen_utils.h"
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#define private public
#include "ProxySQL_Cluster.hpp"
#undef private

namespace {

// A stored one-column result exercises the real checksum/liveness path.
struct ChecksumResult {
	char value[3] = "17";
	char* fields[1] {value};
	MYSQL_ROWS row {};
	MYSQL_DATA data {};
	MYSQL_RES result {};
	MYSQL_RES* reset() {
		row.data = fields;
		row.next = nullptr;
		data.data = &row;
		result.data = &data;
		result.data_cursor = &row;
		result.field_count = 1;
		return &result;
	}
};

} // namespace

int main() {
	plan(0);
	if (test_init_minimal()) BAIL_OUT("minimal initialization failed");
	ProxySQL_Cluster_Nodes nodes;
	char host[] = "127.0.0.1", ip[] = "127.0.0.1", comment[] = "election";
	constexpr uint16_t port = 16032;
	auto node = std::make_unique<ProxySQL_Node_Entry>(host, port, 125, comment, ip);
	nodes.umap_proxy_nodes.emplace(nodes.generate_hash(host, port), node.get());
	auto* saved_uuid = GloVars.uuid;
	GloVars.uuid = const_cast<char*>("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");

	auto candidates = nodes.get_leader_candidates(1000000);
	ok(candidates.size() == 1 && !candidates[0].alive, "a member without a successful poll is not alive");
	ChecksumResult checksum;
	nodes.Update_Global_Checksum(host, port, checksum.reset());
	ok(node->get_last_success_at_us() > 0 && node->get_checks_ok() == 1, "a successful checksum poll records liveness");
	candidates = nodes.get_leader_candidates(1000000);
	ok(cluster_elect_leader(candidates) == -1, "a live member without an identity cannot be elected");
	nodes.Update_Node_UUID(host, port, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
	candidates = nodes.get_leader_candidates(1000000);
	ok(cluster_elect_leader(candidates) == 0, "a live identified member is eligible");
	ok(candidates[0].weight == 125 && candidates[0].port == port, "election candidates preserve runtime membership attributes");
	node->last_success_at_us = monotonic_time() - 2000000;
	ok(!nodes.Update_Global_Checksum(host, port, checksum.reset(), 1234) && node->get_checks_ok() == 2 && nodes.get_leader_candidates(1000000)[0].alive,
		"an unchanged checksum refreshes liveness as well as a changed checksum");
	ok(node->get_metrics_curr()->response_time_us == 1234, "unchanged checksums refresh the measured poll latency");
	auto last_success = node->get_last_success_at_us();
	nodes.Update_Node_Failure(host, port);
	ok(node->get_checks_err() == 1 && node->get_last_success_at_us() == last_success && nodes.get_leader_candidates(1000000)[0].alive,
		"one failed poll does not expire a recently reachable member");
	node->last_success_at_us = monotonic_time() - 2000000;
	ok(!nodes.get_leader_candidates(1000000)[0].alive, "an expired successful poll excludes the peer");
	nodes.Update_Node_UUID(host, port, GloVars.uuid);
	node->last_success_at_us = 0;
	ok(nodes.get_leader_candidates(1000000)[0].alive, "an identified self remains alive without self-poll traffic");
	nodes.Update_Node_UUID(host, port, "");
	node->last_success_at_us = monotonic_time();
	ok(cluster_elect_leader(nodes.get_leader_candidates(1000000)) == -1, "clearing a reconnected endpoint's identity makes it ineligible");
	nodes.Update_Node_UUID(host, port, "cccccccc-cccc-cccc-cccc-cccccccccccc");
	candidates = nodes.get_leader_candidates(1000000);
	ok(candidates[0].uuid == "cccccccc-cccc-cccc-cccc-cccccccccccc" && cluster_elect_leader(candidates) == 0,
		"the refreshed identity replaces the previous endpoint identity");
	node->last_success_at_us = monotonic_time() - 2000000;
	nodes.update_prometheus_nodes_metrics(1000000);
	auto& alive = nodes.metrics.p_proxysql_servers_alive;
	ok(alive.size() == 1 && alive.begin()->second->Value() == 0,
		"node liveness metrics apply the configured short timeout without a cluster singleton");
	nodes.update_prometheus_nodes_metrics(3000000);
	ok(alive.size() == 1 && alive.begin()->second->Value() == 1,
		"node liveness metrics honor a longer timeout for the same last-success age");
	node->last_success_at_us = monotonic_time();

	SQLite3_result membership(4);
	membership.add_column_definition(SQLITE_TEXT, "hostname");
	membership.add_column_definition(SQLITE_TEXT, "port");
	membership.add_column_definition(SQLITE_TEXT, "weight");
	membership.add_column_definition(SQLITE_TEXT, "comment");
	char* fields[] = {host, const_cast<char*>("16032"), const_cast<char*>("4294967296"), comment};
	membership.add_row(fields);
	nodes.load_servers_list(&membership, true);
	ok(nodes.get_leader_candidates(1000000)[0].weight == 4294967296ULL,
		"runtime membership preserves valid weights larger than a 32-bit integer");

	nodes.umap_proxy_nodes.clear();
	ok(nodes.get_leader_candidates(1000000).empty(), "removed members no longer participate in election");
	GloVars.uuid = saved_uuid;
	return exit_status();
}
