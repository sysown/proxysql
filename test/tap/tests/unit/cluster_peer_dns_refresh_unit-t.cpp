/**
 * @file cluster_peer_dns_refresh_unit-t.cpp
 * @brief Cluster pulls must connect to the peer's current DNS-cache address, not the IP snapshot
 *   taken when the peer entry was created.
 *
 * @details A ProxySQL_Node_Entry stores the IP it resolved when it was created or when
 *   proxysql_servers was last loaded. MySQL_Monitor::monitor_dns_cache() keeps refreshing the
 *   shared DNS cache for the proxysql_servers hostnames, but nothing copied that refresh into the
 *   entry. When a peer was rescheduled to a new IP (e.g. a Kubernetes pod), every pull_*_from_peer
 *   kept connecting to the old address (ETIMEDOUT, errno 110) until the next
 *   LOAD PROXYSQL SERVERS TO RUNTIME.
 *
 *   Every pull_*_from_peer selects its peer through
 *   ProxySQL_Cluster_Nodes::get_peer_to_sync_variables_module(), so this test drives the real
 *   selection function with a stale snapshot and a changing DNS cache, and checks the address it
 *   hands to the caller.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "proxysql.h"
#include "cpp.h"
#include "thread.h"
#include "wqueue.h"
#include "ProxySQL_ServerDiscovery.h"
#include "prometheus/counter.h"
#include "prometheus/gauge.h"

#include <cstdlib>
#include <memory>
#include <string>

// Peer selection walks ProxySQL_Cluster_Nodes::umap_proxy_nodes, which is private.
#define private public
#include "ProxySQL_Cluster.hpp"
#undef private

extern MySQL_Monitor* GloMyMon;
extern ProxySQL_Cluster* GloProxyCluster;

namespace {

// Documentation-style fixture addresses; no connection is ever made to them.
char peer_host[] = "proxysql-peer.cluster-dns-refresh.invalid";
char stale_ip[] = "10.0.0.1"; // NOSONAR test fixture, never connected to
char ip_first_move[] = "10.0.0.2"; // NOSONAR test fixture, never connected to
char ip_second_move[] = "10.0.0.3"; // NOSONAR test fixture, never connected to
char ip_configured_host[] = "10.9.9.9"; // NOSONAR test fixture, never connected to
constexpr uint16_t peer_port = 6032;
constexpr uint16_t ip_peer_port = 6033;

/**
 * @brief Makes @p v look like a peer that advertises a newer checksum than ours, with enough
 *   consecutive differences for a sync to be allowed.
 */
void mark_syncable(ProxySQL_Checksum_Value_2& v) {
	v.version = 2;
	v.epoch = 100;
	v.diff_check = 1000;
}

/// What a get_peer_to_sync_*() call handed back; the C strings are copied and released.
struct Selection {
	bool has_host = false;
	bool has_ip = false;
	std::string host;
	std::string ip;
	uint16_t port = 0;
	/// The IP handed to the caller, or "(null)" when the caller would fall back to the hostname.
	std::string ip_or_null() const { return has_ip ? ip : "(null)"; }
};

using c_string = std::unique_ptr<char, decltype(&std::free)>;

/// Runs @p select, which fills the three out-parameters, and takes ownership of the results.
template <typename F>
Selection run_selection(F select) {
	char* host = nullptr;
	char* ip = nullptr;
	Selection r;
	select(&host, &r.port, &ip);
	c_string host_owner(host, &std::free);
	c_string ip_owner(ip, &std::free);
	r.has_host = (host != nullptr);
	r.has_ip = (ip != nullptr);
	if (r.has_host) r.host = host;
	if (r.has_ip) r.ip = ip;
	return r;
}

Selection select_mysql_users(ProxySQL_Cluster_Nodes& nodes) {
	return run_selection([&](char** h, uint16_t* p, char** i) { nodes.get_peer_to_sync_mysql_users(h, p, i); });
}

Selection select_pgsql_users(ProxySQL_Cluster_Nodes& nodes) {
	return run_selection([&](char** h, uint16_t* p, char** i) { nodes.get_peer_to_sync_pgsql_users(h, p, i); });
}

} // namespace

int main() {
	plan(7);
	test_init_minimal();

	// The harness keeps these as process-wide raw pointers, like the other unit tests do.
	GloMyMon = std::make_unique<MySQL_Monitor>().release();
	GloProxyCluster = std::make_unique<ProxySQL_Cluster>().release();

	// Deliberately never destroyed: the node map owns the entries and the process exits right after.
	ProxySQL_Cluster_Nodes* nodes = std::make_unique<ProxySQL_Cluster_Nodes>().release();
	char comment[] = "dns refresh";
	ProxySQL_Node_Entry* node =
		std::make_unique<ProxySQL_Node_Entry>(peer_host, peer_port, 1, comment, stale_ip).release();
	nodes->umap_proxy_nodes.insert({ nodes->generate_hash(peer_host, peer_port), node });
	mark_syncable(node->checksums_values.mysql_users);
	mark_syncable(node->checksums_values.pgsql_users);

	// 1. No cache record for the hostname: the node's own snapshot is what we have.
	Selection sel = select_mysql_users(*nodes);
	ok(sel.has_host && sel.port == peer_port && sel.ip == stale_ip,
		"no DNS cache record: the stored snapshot is kept (got %s)", sel.ip_or_null().c_str());

	// 2. The DNS cache learns the peer's address: it wins over the snapshot.
	GloMyMon->dns_cache->add(peer_host, { ip_first_move });
	sel = select_mysql_users(*nodes);
	ok(sel.ip == ip_first_move, "cache record overrides the stale snapshot (got %s)", sel.ip_or_null().c_str());

	// 3. The peer moves again and the background refresh updates the cache: the next pull follows
	//    it without any LOAD PROXYSQL SERVERS TO RUNTIME and without touching the node entry.
	GloMyMon->dns_cache->add(peer_host, { ip_second_move });
	sel = select_mysql_users(*nodes);
	ok(sel.ip == ip_second_move, "refreshed cache record is picked up on the next pull (got %s)",
		sel.ip_or_null().c_str());
	ok(strcmp(node->get_ipaddress(), stale_ip) == 0,
		"the node entry itself is not modified by peer selection (still %s)", node->get_ipaddress());

	// 4. Other modules share the same selection, including PostgreSQL ones.
	sel = select_pgsql_users(*nodes);
	ok(sel.ip == ip_second_move, "pgsql_users selection uses the cache record too (got %s)",
		sel.ip_or_null().c_str());

	// 5. Cache record disappears (e.g. record removed or cache disabled): fall back to the snapshot
	//    exactly as before this change.
	GloMyMon->dns_cache->remove(peer_host);
	sel = select_mysql_users(*nodes);
	ok(sel.ip == stale_ip, "cache record removed: the stored snapshot is used again (got %s)",
		sel.ip_or_null().c_str());

	// 6. A peer configured by IP never goes through DNS.
	ProxySQL_Node_Entry* ip_node = std::make_unique<ProxySQL_Node_Entry>(
		ip_configured_host, ip_peer_port, 1, comment, ip_configured_host).release();
	node->checksums_values.mysql_users.epoch = 1; // make the IP-configured peer the newest one
	nodes->umap_proxy_nodes.insert({ nodes->generate_hash(ip_configured_host, ip_peer_port), ip_node });
	mark_syncable(ip_node->checksums_values.mysql_users);
	sel = select_mysql_users(*nodes);
	ok(sel.has_host && sel.host == ip_configured_host && sel.ip == ip_configured_host,
		"peer configured by IP keeps its IP (got %s)", sel.ip_or_null().c_str());

	return exit_status();
}
