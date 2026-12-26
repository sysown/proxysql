template <typename HGC> class BaseSrvList;
template <typename HGC> class BaseHGC;
template <typename HGC> class Base_HostGroups_Manager;

class MyHGC;
class PgSQL_HGC;
class MySrvC;
class PgSQL_SrvC;
class MySrvList;
class PgSQL_SrvList;

// Forward declaration for WebUI monitoring metrics collector
namespace ProxySQL {
namespace Monitoring {
class MetricsCollector;
}
}

#include "proxysql.h"
#include "cpp.h"
#include "GTID_Server_Data.h"
#ifdef PROXYSQL31
#include "HostgroupPoolStats.h"
#include "PoolFairness.h"
#include "Hostgroup_Strings.h"
#endif
#ifdef PROXYSQL40
#include "Aws_Locality_Types.h"
#endif


#include <atomic>
#include <thread>
#include <iostream>
#include <mutex>
#include <shared_mutex>
#include <string>

// Headers for declaring Prometheus counters
#include "prometheus/counter.h"
#include "prometheus/gauge.h"

#include "thread.h"
#include "wqueue.h"

#include "ev.h"

#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif

#ifndef PROXYJSON
#define PROXYJSON
#include "../deps/json/json_fwd.hpp"
#endif // PROXYJSON

#include <variant>

#ifndef CLASS_BASE_HOSTGROUPS_MANAGER_H
#define CLASS_BASE_HOSTGROUPS_MANAGER_H

#ifdef DEBUG
/* */
//	Enabling STRESSTEST_POOL ProxySQL will do a lot of loops in the connection pool
//	This is for internal testing ONLY!!!!
//#define STRESSTEST_POOL
#endif // DEBUG


template <typename HGC>
class BaseSrvList {	// MySQL Server List
	private:
	HGC *myhgc;
	using TypeSrvC = typename std::conditional<
		 std::is_same_v<HGC, MyHGC>, MySrvC, PgSQL_SrvC
	>::type;
	int find_idx(TypeSrvC *);
	public:
	PtrArray *servers;
	unsigned int cnt() { return servers->len; }
	BaseSrvList(HGC *);
	~BaseSrvList();
	void add(TypeSrvC *);
	void remove(TypeSrvC *);
	TypeSrvC * idx(unsigned int i) {return (TypeSrvC *)servers->index(i); }

	friend class PgSQL_SrvList;
	friend class PgSQL_HGC;

};


template <typename HGC>
class BaseHGC {	// MySQL Host Group Container
	public:
	unsigned int hid;
#ifdef PROXYSQL31
	HostgroupPoolStats pool_stats;
	PoolFairness pool_fairness;
	// Recompute under the manager lock and publish directly to workers.
	void refresh_configured_connections() {
		uint64_t configured_connections = 0;
		for (unsigned i = 0; i < mysrvs->cnt(); ++i) {
			const auto* server = mysrvs->idx(i);
			// Removed servers remain in the container until used connections drain.
			const auto status = [&] {
				if constexpr (std::is_same_v<HGC, MyHGC>) return server->get_status();
				else return server->status;
			}();
			if (status != MYSQL_SERVER_STATUS_OFFLINE_HARD && server->max_connections > 0)
				configured_connections += server->max_connections;
		}
		pool_stats.set_configured_connections(configured_connections);
	}
	// The manager lock protects both lists. Include connections above a
	// recently reduced limit and those on servers being drained.
	uint64_t pool_connection_count() const {
		uint64_t count = 0;
		for (unsigned i = 0; i < mysrvs->cnt(); ++i) {
			const auto* server = mysrvs->idx(i);
			count += static_cast<uint64_t>(server->ConnectionsUsed->conns_length()) +
				server->ConnectionsFree->conns_length();
		}
		return count;
	}
	// Called under the manager lock when a checkout fails. Every server that
	// can be selected is then full, so the connections in use measure the
	// usable capacity. The configured one also counts servers that nobody can
	// use now: shunned, too far, weight 0, backup.
	void note_checkout_miss() {
		uint64_t used = 0;
		for (unsigned i = 0; i < mysrvs->cnt(); ++i)
			used += mysrvs->idx(i)->ConnectionsUsed->conns_length();
		pool_stats.set_contended_connections(used);
	}
#endif
	std::atomic<uint32_t> num_online_servers;
#ifdef PROXYSQL31
	std::atomic<uint64_t> backup_servers_selected;
	// Per-hostgroup throttle for the backup-weight selection warning. A
	// function-local static would be shared by every hostgroup and thread, so
	// one busy hostgroup would silence the warning everywhere else.
	time_t last_log_time_backup_selection;
#endif
	time_t last_log_time_num_online_servers;
	unsigned long long current_time_now;
	uint32_t new_connections_now;
	using TypeSrvList = typename std::conditional<
		std::is_same_v<HGC, MyHGC>, MySrvList, PgSQL_SrvList
	>::type;
	BaseSrvList<HGC> *mysrvs;
	struct { // this is a series of attributes specific for each hostgroup
		char * init_connect;
		char * comment;
		char * ignore_session_variables_text; // this is the original version (text format) of ignore_session_variables
#ifdef PROXYSQL40
		char * aws_iam_region;
#endif // PROXYSQL40
#ifdef PROXYSQL40
		AwsLocalityPolicy aws_locality_policy;
#endif
		uint32_t max_num_online_servers;
		uint32_t throttle_connections_per_sec;
		int32_t monitor_slave_lag_when_null;
		int32_t default_query_timeout;
#ifdef PROXYSQL31
		int64_t backup_weight_threshold;
		int8_t backup_availability;
#endif
		int8_t autocommit;
		int8_t free_connections_pct;
		int8_t handle_warnings;
		bool multiplex;
		bool connection_warming;
		bool configured; // this variable controls if attributes are configured or not. If not configured, they do not apply
		bool initialized; // this variable controls if attributes were ever configured or not. Used by reset_attributes()
		nlohmann::json * ignore_session_variables_json = nullptr; // the JSON format of ignore_session_variables
	} attributes;
	/**
	 * @brief Replace an attribute string. Called by the reload paths and by
	 *   reset_attributes(): under the Hostgroup Manager lock once the hostgroup
	 *   is published, and without it only from the constructor, before any
	 *   other thread can see the hostgroup. Worker threads do not read these
	 *   strings here: they use their own copy (HostgroupStrings).
	 */
	void set_attribute_init_connect(const char* value);
#ifdef PROXYSQL40
	void set_attribute_aws_iam_region(const char* value);
#endif // PROXYSQL40
	struct {
		int64_t weight;
		int64_t max_connections;
		int32_t use_ssl;
	} servers_defaults;
	void reset_attributes();
	inline
	bool handle_warnings_enabled() const {
		return attributes.configured == true && attributes.handle_warnings != -1 ? attributes.handle_warnings : mysql_thread___handle_warnings;
	}
	inline
	int32_t get_monitor_slave_lag_when_null() const {
		return attributes.configured == true && attributes.monitor_slave_lag_when_null != -1 ? attributes.monitor_slave_lag_when_null : mysql_thread___monitor_slave_lag_when_null;
	}
	BaseHGC(int);
	virtual ~BaseHGC();
	using TypeSrvC = typename std::conditional<
		 std::is_same_v<HGC, MyHGC>, MySrvC, PgSQL_SrvC
	>::type;
	using TypeSess = typename std::conditional<
		 std::is_same_v<HGC, MyHGC>, MySQL_Session, PgSQL_Session
	>::type;
#ifdef PROXYSQL31
	// A wake offers a normal retry. Each worker still applies its own
	// routing constraints when it tries to use this capacity.
	bool has_pool_capacity() const {
		for (unsigned i = 0; i < mysrvs->cnt(); ++i) {
			const auto* server = mysrvs->idx(i);
			const auto status = [&] {
				if constexpr (std::is_same_v<HGC, MyHGC>) return server->get_status();
				else return server->status;
			}();
			if (status == MYSQL_SERVER_STATUS_ONLINE && server->weight > 0 &&
				server->ConnectionsUsed->conns_length() < server->max_connections) return true;
		}
		return false;
	}
#endif
	TypeSess *get_random_MySrvC(char * gtid_uuid, uint64_t gtid_trxid, int max_lag_ms, TypeSess *sess);
	void refresh_online_server_count();
	void log_num_online_server_count_error();
	inline
	bool online_servers_within_threshold() const {
		if (num_online_servers.load(std::memory_order_relaxed) <= attributes.max_num_online_servers) return true;
		return false;
	}
};


template <typename HGC>
class Base_HostGroups_Manager {
	private:
	SQLite3DB	*admindb;
	SQLite3DB	*mydb;
	pthread_mutex_t readonly_mutex;
	std::set<std::string> read_only_set1;
	std::set<std::string> read_only_set2;
	pthread_mutex_t lock;

	PtrArray *MyHostGroups;
	std::unordered_map<unsigned int, HGC *>MyHostGroups_map;

	HGC * MyHGC_create(unsigned int);

	public:
	Base_HostGroups_Manager();
	HGC * MyHGC_find(unsigned int);
	HGC * MyHGC_lookup(unsigned int);
	SQLite3_result * execute_query(char *query, char **error);
	SQLite3_result * execute_query_under_lock(const char *query, char **error);
#ifdef PROXYSQL31
	HostgroupPoolStats * get_hostgroup_pool_stats(unsigned int hid);

	// Only the owner unlinks a worker, including on local cache hits,
	// timeouts and disconnects. Other workers inspect the queue under lock.
	void cancel_pool_wait(PoolFairness::Waiter& waiter) {
		wrlock();
		waiter.cancel();
		wrunlock();
	}
	SQLite3_result * SQL3_Hostgroup_Connection_Pool(bool reset);
#endif

	void wrlock();
	void wrunlock();
#ifdef DEBUG
	bool is_locked = false;
#endif

	friend class MySQL_HostGroups_Manager;
	friend class PgSQL_HostGroups_Manager;
	friend class ProxySQL::Monitoring::MetricsCollector;

};

#endif // CLASS_BASE_HOSTGROUPS_MANAGER_H
