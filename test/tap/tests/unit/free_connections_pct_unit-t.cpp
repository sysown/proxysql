/**
 * @file free_connections_pct_unit-t.cpp
 * @brief Verify the free_connections_pct target is not rounded down (#6729).
 *
 * The idle-connection sweep keeps free_connections_pct percent of
 * max_connections free per server, and connection warming uses the same
 * target. A non-zero percentage must keep at least one free connection and
 * must round up, so a server with max_connections below 10 does not lose
 * every free connection at the default of 10%. A percentage of 0 still keeps
 * none.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Logger.hpp"
#include "PgSQL_Logger.hpp"
#include "PgSQL_Connection.h"
#include "ConnectionPoolDecision.h"

extern MySQL_HostGroups_Manager *MyHGM;
extern PgSQL_HostGroups_Manager *PgHGM;
extern MySQL_Logger *GloMyLogger;
extern PgSQL_Logger *GloPgSQL_Logger;

static MySrvC *create_mysql_server(unsigned int hostgroup_id, const char *address, int64_t max_conns) {
	srv_info_t info;
	info.addr = address;
	info.port = 3306;
	info.kind = "free-connections-pct-unit";

	srv_opts_t opts;
	opts.weigth = 1;
	opts.max_conns = max_conns;
	opts.use_ssl = 0;

	MyHGM->wrlock();
	int rc = MyHGM->create_new_server_in_hg(hostgroup_id, info, opts);
	MyHGC *hostgroup = MyHGM->MyHGC_find(hostgroup_id);
	MyHGM->wrunlock();

	if (rc != 0 || hostgroup == nullptr || hostgroup->mysrvs->cnt() != 1) {
		BAIL_OUT("failed to create MySQL server for hostgroup %u", hostgroup_id);
	}
	return hostgroup->mysrvs->idx(0);
}

static PgSQL_SrvC *create_pgsql_server(unsigned int hostgroup_id, const char *address, int64_t max_conns) {
	PgSQL_srv_info_t info;
	info.addr = address;
	info.port = 5432;
	info.kind = "free-connections-pct-unit";

	PgSQL_srv_opts_t opts;
	opts.weigth = 1;
	opts.max_conns = max_conns;
	opts.use_ssl = 0;

	PgHGM->wrlock();
	int rc = PgHGM->create_new_server_in_hg(hostgroup_id, info, opts);
	PgSQL_HGC *hostgroup = PgHGM->MyHGC_find(hostgroup_id);
	PgHGM->wrunlock();

	if (rc != 0 || hostgroup == nullptr || hostgroup->mysrvs->cnt() != 1) {
		BAIL_OUT("failed to create PgSQL server for hostgroup %u", hostgroup_id);
	}
	return (PgSQL_SrvC *)hostgroup->mysrvs->idx(0);
}

static void add_mysql_free_connections(MySrvC *server, unsigned int count) {
	for (unsigned int i = 0; i < count; i++) {
		MySQL_Connection *connection = new MySQL_Connection();
		connection->mysql = mysql_init(nullptr);
		if (connection->mysql == nullptr) {
			delete connection;
			BAIL_OUT("mysql_init() failed for unit-test connection");
		}
		connection->parent = server;
		connection->healthy = true;
		connection->reusable = true;
		connection->async_state_machine = ASYNC_IDLE;
		connection->largest_query_length = 0;
		connection->creation_time = monotonic_time();
		server->ConnectionsFree->add(connection);
	}
}

static void add_pgsql_free_connections(PgSQL_SrvC *server, unsigned int count) {
	for (unsigned int i = 0; i < count; i++) {
		PgSQL_Connection *connection = new PgSQL_Connection(false);
		connection->parent = server;
		connection->healthy = true;
		connection->reusable = true;
		connection->async_state_machine = ASYNC_IDLE;
		connection->creation_time = monotonic_time();
		server->ConnectionsFree->add(connection);
	}
}

/**
 * @brief Run the MySQL idle sweep on a server and return how many free
 * connections it keeps.
 */
static unsigned int mysql_sweep(unsigned int hostgroup_id, int64_t max_conns, unsigned int free_conns, int pct) {
	char address[64];
	snprintf(address, sizeof(address), "free-pct-mysql-%u", hostgroup_id);
	MySrvC *server = create_mysql_server(hostgroup_id, address, max_conns);
	add_mysql_free_connections(server, free_conns);

	const int saved_pct = mysql_thread___free_connections_pct;
	const unsigned int saved_max_age = mysql_thread___connection_max_age_ms;
	mysql_thread___free_connections_pct = pct;
	mysql_thread___connection_max_age_ms = 0;

	MyHGM->wrlock();
	MyHGM->drop_all_idle_connections();
	MyHGM->wrunlock();

	mysql_thread___free_connections_pct = saved_pct;
	mysql_thread___connection_max_age_ms = saved_max_age;
	return server->ConnectionsFree->conns_length();
}

/**
 * @brief Run the PgSQL idle sweep on a server and return how many free
 * connections it keeps.
 */
static unsigned int pgsql_sweep(unsigned int hostgroup_id, int64_t max_conns, unsigned int free_conns, int pct) {
	char address[64];
	snprintf(address, sizeof(address), "free-pct-pgsql-%u", hostgroup_id);
	PgSQL_SrvC *server = create_pgsql_server(hostgroup_id, address, max_conns);
	add_pgsql_free_connections(server, free_conns);

	const int saved_pct = pgsql_thread___free_connections_pct;
	const unsigned int saved_max_age = pgsql_thread___connection_max_age_ms;
	pgsql_thread___free_connections_pct = pct;
	pgsql_thread___connection_max_age_ms = 0;

	PgHGM->wrlock();
	PgHGM->drop_all_idle_connections();
	PgHGM->wrunlock();

	pgsql_thread___free_connections_pct = saved_pct;
	pgsql_thread___connection_max_age_ms = saved_max_age;
	return server->ConnectionsFree->conns_length();
}

static void test_mysql_idle_sweep() {
	unsigned int kept;

	kept = mysql_sweep(301, 8, 3, 10);
	ok(kept == 1, "MySQL: max_connections=8, pct=10 keeps 1 free connection (kept=%u)", kept);

	kept = mysql_sweep(302, 1, 1, 10);
	ok(kept == 1, "MySQL: max_connections=1, pct=10 keeps 1 free connection (kept=%u)", kept);

	kept = mysql_sweep(303, 15, 5, 10);
	ok(kept == 2, "MySQL: max_connections=15, pct=10 keeps 2 free connections (kept=%u)", kept);

	kept = mysql_sweep(304, 20, 5, 10);
	ok(kept == 2, "MySQL: max_connections=20, pct=10 keeps 2 free connections (kept=%u)", kept);

	kept = mysql_sweep(305, 8, 3, 0);
	ok(kept == 0, "MySQL: pct=0 keeps no free connection (kept=%u)", kept);

	// max_connections is int64_t; a value above 2^32 must not be truncated.
	kept = mysql_sweep(306, 4294967296LL, 3, 10);
	ok(kept == 3, "MySQL: max_connections=2^32, pct=10 keeps all 3 free connections (kept=%u)", kept);
}

static void test_pgsql_idle_sweep() {
	unsigned int kept;

	kept = pgsql_sweep(311, 8, 3, 10);
	ok(kept == 1, "PgSQL: max_connections=8, pct=10 keeps 1 free connection (kept=%u)", kept);

	kept = pgsql_sweep(312, 1, 1, 10);
	ok(kept == 1, "PgSQL: max_connections=1, pct=10 keeps 1 free connection (kept=%u)", kept);

	kept = pgsql_sweep(313, 15, 5, 10);
	ok(kept == 2, "PgSQL: max_connections=15, pct=10 keeps 2 free connections (kept=%u)", kept);

	kept = pgsql_sweep(314, 20, 5, 10);
	ok(kept == 2, "PgSQL: max_connections=20, pct=10 keeps 2 free connections (kept=%u)", kept);

	kept = pgsql_sweep(315, 8, 3, 0);
	ok(kept == 0, "PgSQL: pct=0 keeps no free connection (kept=%u)", kept);

	kept = pgsql_sweep(316, 4294967296LL, 3, 10);
	ok(kept == 3, "PgSQL: max_connections=2^32, pct=10 keeps all 3 free connections (kept=%u)", kept);
}

static void test_evaluate_pool_state_warming_target() {
	// Warming target as seen by evaluate_pool_state(); the inline warming
	// checks in get_random_MyConn() use the same helper.
	ok(evaluate_pool_state(0, 0, 8, 3, true, 10).needs_warming == true,
		"evaluate_pool_state warming: empty pool with max_connections=8, pct=10 needs warming");
	ok(evaluate_pool_state(1, 0, 8, 3, true, 10).needs_warming == false,
		"evaluate_pool_state warming: one connection reaches the target for max_connections=8, pct=10");
	ok(evaluate_pool_state(0, 0, 8, 3, true, 0).needs_warming == false,
		"evaluate_pool_state warming: pct=0 never needs warming");
	ok(evaluate_pool_state(0, 0, 0, 3, true, 10).needs_warming == false,
		"evaluate_pool_state warming: max_connections=0 never needs warming");
}

// With connection_warming, a server below its free-connection target asks for a new connection.
// If creating one is throttled, an idle connection must be reused instead of returning NULL, and
// that check must not count as a connection attempt. Without throttling, warming still creates.
// max_connections=11 at 10% gives a target of 2, so the one idle connection is below it.
static void test_mysql_warming_throttle() {
	const bool saved_warming = mysql_thread___connection_warming;
	const int saved_pct = mysql_thread___free_connections_pct;
	const int saved_throttle = mysql_thread___throttle_connections_per_sec_to_hostgroup;
	mysql_thread___connection_warming = true;
	mysql_thread___free_connections_pct = 10;

	MySrvC *server = create_mysql_server(321, "free-pct-mysql-warm-throttled", 11);
	add_mysql_free_connections(server, 1);
	MySQL_Connection *idle = (MySQL_Connection *)server->ConnectionsFree->index(0);
	mysql_thread___throttle_connections_per_sec_to_hostgroup = 0;   // every new connection is throttled
	server->myhgc->current_time_now = monotonic_time() / 1000 / 1000;
	server->myhgc->new_connections_now = 0;
	MySQL_Connection *conn = server->ConnectionsFree->get_random_MyConn(nullptr, false, MySQLBackendAuthType::PASSWORD);
	ok(conn == idle && server->ConnectionsFree->conns_length() == 0 && server->myhgc->new_connections_now == 0,
		"MySQL: warming while creation is throttled reuses the idle connection, without counting an attempt (reused=%d, attempts=%u)",
		conn == idle, server->myhgc->new_connections_now);
	delete conn;

	server = create_mysql_server(322, "free-pct-mysql-warm-unthrottled", 11);
	add_mysql_free_connections(server, 1);
	idle = (MySQL_Connection *)server->ConnectionsFree->index(0);
	mysql_thread___throttle_connections_per_sec_to_hostgroup = 1000000;
	conn = server->ConnectionsFree->get_random_MyConn(nullptr, false, MySQLBackendAuthType::PASSWORD);
	ok(conn != nullptr && conn != idle && server->ConnectionsFree->conns_length() == 1,
		"MySQL: warming without throttling creates a new connection and keeps the idle one");
	delete conn;

	mysql_thread___connection_warming = saved_warming;
	mysql_thread___free_connections_pct = saved_pct;
	mysql_thread___throttle_connections_per_sec_to_hostgroup = saved_throttle;
}

static void test_pgsql_warming_throttle() {
	const bool saved_warming = pgsql_thread___connection_warming;
	const int saved_pct = pgsql_thread___free_connections_pct;
	const int saved_throttle = pgsql_thread___throttle_connections_per_sec_to_hostgroup;
	pgsql_thread___connection_warming = true;
	pgsql_thread___free_connections_pct = 10;

	PgSQL_SrvC *server = create_pgsql_server(331, "free-pct-pgsql-warm-throttled", 11);
	add_pgsql_free_connections(server, 1);
	PgSQL_Connection *idle = server->ConnectionsFree->index(0);
	pgsql_thread___throttle_connections_per_sec_to_hostgroup = 0;   // every new connection is throttled
	server->myhgc->current_time_now = monotonic_time() / 1000 / 1000;
	server->myhgc->new_connections_now = 0;
	PgSQL_Connection *conn = server->ConnectionsFree->get_random_MyConn(nullptr, false);
	ok(conn == idle && server->ConnectionsFree->conns_length() == 0 && server->myhgc->new_connections_now == 0,
		"PgSQL: warming while creation is throttled reuses the idle connection, without counting an attempt (reused=%d, attempts=%u)",
		conn == idle, server->myhgc->new_connections_now);
	delete conn;

	server = create_pgsql_server(332, "free-pct-pgsql-warm-unthrottled", 11);
	add_pgsql_free_connections(server, 1);
	idle = server->ConnectionsFree->index(0);
	pgsql_thread___throttle_connections_per_sec_to_hostgroup = 1000000;
	conn = server->ConnectionsFree->get_random_MyConn(nullptr, false);
	ok(conn != nullptr && conn != idle && server->ConnectionsFree->conns_length() == 1,
		"PgSQL: warming without throttling creates a new connection and keeps the idle one");
	delete conn;

	pgsql_thread___connection_warming = saved_warming;
	pgsql_thread___free_connections_pct = saved_pct;
	pgsql_thread___throttle_connections_per_sec_to_hostgroup = saved_throttle;
}

int main() {
	plan(20);

	if (test_init_minimal() != 0) {
		BAIL_OUT("test_init_minimal() failed");
	}
	if (test_init_query_processor() != 0) {
		BAIL_OUT("test_init_query_processor() failed");
	}
	GloMyLogger = new MySQL_Logger();
	GloPgSQL_Logger = new PgSQL_Logger();
	if (test_init_hostgroups() != 0) {
		BAIL_OUT("test_init_hostgroups() failed");
	}

	test_mysql_idle_sweep();   // 6
	test_pgsql_idle_sweep();   // 6
	test_evaluate_pool_state_warming_target(); // 4
	test_mysql_warming_throttle();   // 2
	test_pgsql_warming_throttle();   // 2

	test_cleanup_hostgroups();
	delete GloPgSQL_Logger;
	GloPgSQL_Logger = nullptr;
	delete GloMyLogger;
	GloMyLogger = nullptr;
	test_cleanup_query_processor();
	test_cleanup_minimal();
	return exit_status();
}
