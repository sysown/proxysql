#ifndef PROXYSQL_MYSQL_HOSTGROUPS_MANAGER_H
#define PROXYSQL_MYSQL_HOSTGROUPS_MANAGER_H
#include "proxysql.h"
#include "MySQL_Backend_Auth.h"
#include "Session_Scheduler.h"
#ifdef PROXYSQL40
#include "Backend_Pipeline.h"
#include "Aws_Locality_Manager.h"
#include "ProxySQL_Plugin.h"
#endif
#include "cpp.h"
#include "proxysql_gtid.h"

#include <atomic>
#include <thread>
#include <mutex>

#include "ev.h"
#include "wqueue.h"

// Headers for declaring Prometheus counters
#include "prometheus/counter.h"
#include "prometheus/gauge.h"

#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif

#ifndef PROXYJSON
#define PROXYJSON
#include "../deps/json/json_fwd.hpp"
#endif // PROXYJSON

#include "proxysql.h"
#include "cpp.h"
#include "Base_HostGroups_Manager.h"
#include "GTID_Server_Data.h"

#ifdef DEBUG
/* */
//	Enabling STRESSTEST_POOL ProxySQL will do a lot of loops in the connection pool
//	This is for internal testing ONLY!!!!
//#define STRESSTEST_POOL
#endif // DEBUG

// we have 2 versions of the same tables: with (debug) and without (no debug) checks
#ifdef DEBUG
#define MYHGM_MYSQL_SERVERS "CREATE TABLE mysql_servers ( hostgroup_id INT NOT NULL DEFAULT 0 , hostname VARCHAR NOT NULL , port INT NOT NULL DEFAULT 3306 , gtid_port INT NOT NULL DEFAULT 0 , weight INT CHECK (weight >= 0) NOT NULL DEFAULT 1 , status INT CHECK (status IN (0, 1, 2, 3, 4, 5)) NOT NULL DEFAULT 0 , compression INT CHECK (compression >=0 AND compression <= 102400) NOT NULL DEFAULT 0 , max_connections INT CHECK (max_connections >=0) NOT NULL DEFAULT 1000 , max_replication_lag INT CHECK (max_replication_lag >= 0 AND max_replication_lag <= 126144000) NOT NULL DEFAULT 0 , use_ssl INT CHECK (use_ssl IN(0,1)) NOT NULL DEFAULT 0 , max_latency_ms INT UNSIGNED CHECK (max_latency_ms>=0) NOT NULL DEFAULT 0 , comment VARCHAR NOT NULL DEFAULT '' , mem_pointer INT NOT NULL DEFAULT 0 , PRIMARY KEY (hostgroup_id, hostname, port) )"
#define MYHGM_MYSQL_SERVERS_INCOMING "CREATE TABLE mysql_servers_incoming ( hostgroup_id INT NOT NULL DEFAULT 0 , hostname VARCHAR NOT NULL , port INT NOT NULL DEFAULT 3306 , gtid_port INT NOT NULL DEFAULT 0 , weight INT CHECK (weight >= 0) NOT NULL DEFAULT 1 , status INT CHECK (status IN (0, 1, 2, 3, 4, 5)) NOT NULL DEFAULT 0 , compression INT CHECK (compression >=0 AND compression <= 102400) NOT NULL DEFAULT 0 , max_connections INT CHECK (max_connections >=0) NOT NULL DEFAULT 1000 , max_replication_lag INT CHECK (max_replication_lag >= 0 AND max_replication_lag <= 126144000) NOT NULL DEFAULT 0 , use_ssl INT CHECK (use_ssl IN(0,1)) NOT NULL DEFAULT 0 , max_latency_ms INT UNSIGNED CHECK (max_latency_ms>=0) NOT NULL DEFAULT 0 , comment VARCHAR NOT NULL DEFAULT '' , PRIMARY KEY (hostgroup_id, hostname, port))"
#else
#define MYHGM_MYSQL_SERVERS "CREATE TABLE mysql_servers ( hostgroup_id INT NOT NULL DEFAULT 0 , hostname VARCHAR NOT NULL , port INT NOT NULL DEFAULT 3306 , gtid_port INT NOT NULL DEFAULT 0 , weight INT NOT NULL DEFAULT 1 , status INT NOT NULL DEFAULT 0 , compression INT NOT NULL DEFAULT 0 , max_connections INT NOT NULL DEFAULT 1000 , max_replication_lag INT NOT NULL DEFAULT 0 , use_ssl INT NOT NULL DEFAULT 0 , max_latency_ms INT UNSIGNED NOT NULL DEFAULT 0 , comment VARCHAR NOT NULL DEFAULT '' , mem_pointer INT NOT NULL DEFAULT 0 , PRIMARY KEY (hostgroup_id, hostname, port) )"
#define MYHGM_MYSQL_SERVERS_INCOMING "CREATE TABLE mysql_servers_incoming ( hostgroup_id INT NOT NULL DEFAULT 0 , hostname VARCHAR NOT NULL , port INT NOT NULL DEFAULT 3306 , gtid_port INT NOT NULL DEFAULT 0 , weight INT NOT NULL DEFAULT 1 , status INT NOT NULL DEFAULT 0 , compression INT NOT NULL DEFAULT 0 , max_connections INT NOT NULL DEFAULT 1000 , max_replication_lag INT NOT NULL DEFAULT 0 , use_ssl INT NOT NULL DEFAULT 0 , max_latency_ms INT UNSIGNED NOT NULL DEFAULT 0 , comment VARCHAR NOT NULL DEFAULT '' , PRIMARY KEY (hostgroup_id, hostname, port))"
#endif /* DEBUG */
#define MYHGM_MYSQL_REPLICATION_HOSTGROUPS "CREATE TABLE mysql_replication_hostgroups (writer_hostgroup INT CHECK (writer_hostgroup>=0) NOT NULL PRIMARY KEY , reader_hostgroup INT NOT NULL CHECK (reader_hostgroup<>writer_hostgroup AND reader_hostgroup>=0) , check_type VARCHAR CHECK (LOWER(check_type) IN ('read_only','innodb_read_only','super_read_only','read_only|innodb_read_only','read_only&innodb_read_only')) NOT NULL DEFAULT 'read_only' , comment VARCHAR NOT NULL DEFAULT '' , UNIQUE (reader_hostgroup))"

#define MYHGM_MYSQL_GROUP_REPLICATION_HOSTGROUPS "CREATE TABLE mysql_group_replication_hostgroups (writer_hostgroup INT CHECK (writer_hostgroup>=0) NOT NULL PRIMARY KEY , backup_writer_hostgroup INT CHECK (backup_writer_hostgroup>=0 AND backup_writer_hostgroup<>writer_hostgroup) NOT NULL , reader_hostgroup INT NOT NULL CHECK (reader_hostgroup<>writer_hostgroup AND backup_writer_hostgroup<>reader_hostgroup AND reader_hostgroup>0) , offline_hostgroup INT NOT NULL CHECK (offline_hostgroup<>writer_hostgroup AND offline_hostgroup<>reader_hostgroup AND backup_writer_hostgroup<>offline_hostgroup AND offline_hostgroup>=0) , active INT CHECK (active IN (0,1)) NOT NULL DEFAULT 1 , max_writers INT NOT NULL CHECK (max_writers >= 0) DEFAULT 1 , writer_is_also_reader INT CHECK (writer_is_also_reader IN (0,1,2)) NOT NULL DEFAULT 0 , max_transactions_behind INT CHECK (max_transactions_behind>=0) NOT NULL DEFAULT 0 , comment VARCHAR , UNIQUE (reader_hostgroup) , UNIQUE (offline_hostgroup) , UNIQUE (backup_writer_hostgroup))"

#define MYHGM_MYSQL_GALERA_HOSTGROUPS "CREATE TABLE mysql_galera_hostgroups (writer_hostgroup INT CHECK (writer_hostgroup>=0) NOT NULL PRIMARY KEY , backup_writer_hostgroup INT CHECK (backup_writer_hostgroup>=0 AND backup_writer_hostgroup<>writer_hostgroup) NOT NULL , reader_hostgroup INT NOT NULL CHECK (reader_hostgroup<>writer_hostgroup AND backup_writer_hostgroup<>reader_hostgroup AND reader_hostgroup>0) , offline_hostgroup INT NOT NULL CHECK (offline_hostgroup<>writer_hostgroup AND offline_hostgroup<>reader_hostgroup AND backup_writer_hostgroup<>offline_hostgroup AND offline_hostgroup>=0) , active INT CHECK (active IN (0,1)) NOT NULL DEFAULT 1 , max_writers INT NOT NULL CHECK (max_writers >= 0) DEFAULT 1 , writer_is_also_reader INT CHECK (writer_is_also_reader IN (0,1,2)) NOT NULL DEFAULT 0 , max_transactions_behind INT CHECK (max_transactions_behind>=0) NOT NULL DEFAULT 0 , comment VARCHAR , UNIQUE (reader_hostgroup) , UNIQUE (offline_hostgroup) , UNIQUE (backup_writer_hostgroup))"

#define MYHGM_MYSQL_AWS_AURORA_HOSTGROUPS "CREATE TABLE mysql_aws_aurora_hostgroups (writer_hostgroup INT CHECK (writer_hostgroup>=0) NOT NULL PRIMARY KEY , reader_hostgroup INT NOT NULL CHECK (reader_hostgroup<>writer_hostgroup AND reader_hostgroup>0) , " \
										  "active INT CHECK (active IN (0,1)) NOT NULL DEFAULT 1 , aurora_port INT NOT NUlL DEFAULT 3306 , domain_name VARCHAR NOT NULL DEFAULT '' , " \
										  "max_lag_ms INT NOT NULL CHECK (max_lag_ms>= 10 AND max_lag_ms <= 600000) DEFAULT 600000 , " \
										  "check_interval_ms INT NOT NULL CHECK (check_interval_ms >= 100 AND check_interval_ms <= 600000) DEFAULT 1000 , " \
										  "check_timeout_ms INT NOT NULL CHECK (check_timeout_ms >= 80 AND check_timeout_ms <= 3000) DEFAULT 800 , " \
										  "writer_is_also_reader INT CHECK (writer_is_also_reader IN (0,1)) NOT NULL DEFAULT 0 , " \
										  "new_reader_weight INT CHECK (new_reader_weight >= 0 AND new_reader_weight <=10000000) NOT NULL DEFAULT 1 , " \
										  "add_lag_ms INT NOT NULL CHECK (add_lag_ms >= 0 AND add_lag_ms <= 600000) DEFAULT 30 , " \
										  "min_lag_ms INT NOT NULL CHECK (min_lag_ms >= 0 AND min_lag_ms <= 600000) DEFAULT 30 , " \
										  "lag_num_checks INT NOT NULL CHECK (lag_num_checks >= 1 AND lag_num_checks <= 16) DEFAULT 1 , " \
										  "autopurge_missing_checks INT NOT NULL CHECK (autopurge_missing_checks >= 0 AND autopurge_missing_checks <= 100) DEFAULT 0 , " \
										  "comment VARCHAR , UNIQUE (reader_hostgroup))"

#define MYHGM_MYSQL_AWS_RDS_BGD_HOSTGROUPS "CREATE TABLE mysql_aws_rds_bgd_hostgroups ("\
										  "writer_hostgroup INT CHECK (writer_hostgroup>=0) NOT NULL PRIMARY KEY , "\
										  "reader_hostgroup INT NOT NULL CHECK (reader_hostgroup<>writer_hostgroup AND reader_hostgroup>0), " \
										  "green_writer_hostgroup INT DEFAULT NULL CHECK (green_writer_hostgroup IS NULL OR green_writer_hostgroup>=0), " \
										  "green_reader_hostgroup INT DEFAULT NULL CHECK (green_reader_hostgroup IS NULL OR green_reader_hostgroup>=0), " \
										  "active INT CHECK (active IN (0,1)) NOT NULL DEFAULT 1 , " \
										  "writer_is_also_reader INT CHECK (writer_is_also_reader IN (0,1)) NOT NULL DEFAULT 0 , " \
										  "check_interval_ms INT NOT NULL CHECK (check_interval_ms >= 100 AND check_interval_ms <= 600000) DEFAULT 1000, " \
										  "check_timeout_ms INT NOT NULL CHECK (check_timeout_ms >= 80 AND check_timeout_ms <= 3000) DEFAULT 800, " \
										  "comment VARCHAR NOT NULL DEFAULT '', " \
										  "auto_generated INT CHECK (auto_generated IN (0,1)) NOT NULL DEFAULT 0, " \
										  "status INT NOT NULL DEFAULT 0, " \
										  "UNIQUE (reader_hostgroup))"

#define MYHGM_GEN_ADMIN_RUNTIME_SERVERS "SELECT hostgroup_id, hostname, port, gtid_port, CASE status WHEN 0 THEN \"ONLINE\" WHEN 1 THEN \"SHUNNED\" WHEN 2 THEN \"OFFLINE_SOFT\" WHEN 3 THEN \"OFFLINE_HARD\" WHEN 4 THEN \"SHUNNED\" WHEN 5 THEN \"SHUNNED_AWS_BGD\" END status, weight, compression, max_connections, max_replication_lag, use_ssl, max_latency_ms, comment FROM mysql_servers ORDER BY hostgroup_id, hostname, port"

#define MYHGM_MYSQL_HOSTGROUP_ATTRIBUTES "CREATE TABLE mysql_hostgroup_attributes (hostgroup_id INT NOT NULL PRIMARY KEY , max_num_online_servers INT CHECK (max_num_online_servers>=0 AND max_num_online_servers <= 1000000) NOT NULL DEFAULT 1000000 , autocommit INT CHECK (autocommit IN (-1, 0, 1)) NOT NULL DEFAULT -1 , free_connections_pct INT CHECK (free_connections_pct >= 0 AND free_connections_pct <= 100) NOT NULL DEFAULT 10 , init_connect VARCHAR NOT NULL DEFAULT '' , multiplex INT CHECK (multiplex IN (0, 1)) NOT NULL DEFAULT 1 , connection_warming INT CHECK (connection_warming IN (0, 1)) NOT NULL DEFAULT 0 , throttle_connections_per_sec INT CHECK (throttle_connections_per_sec >= 1 AND throttle_connections_per_sec <= 1000000) NOT NULL DEFAULT 1000000 , ignore_session_variables VARCHAR CHECK (JSON_VALID(ignore_session_variables) OR ignore_session_variables = '') NOT NULL DEFAULT '' , hostgroup_settings VARCHAR CHECK (JSON_VALID(hostgroup_settings) OR hostgroup_settings = '') NOT NULL DEFAULT '' , servers_defaults VARCHAR CHECK (JSON_VALID(servers_defaults) OR servers_defaults = '') NOT NULL DEFAULT '' , comment VARCHAR NOT NULL DEFAULT '')"


#define MYHGM_MYSQL_SERVERS_SSL_PARAMS "CREATE TABLE mysql_servers_ssl_params (hostname VARCHAR NOT NULL , port INT CHECK (port >= 0 AND port <= 65535) NOT NULL DEFAULT 3306 , username VARCHAR NOT NULL DEFAULT '' , ssl_ca VARCHAR NOT NULL DEFAULT '' , ssl_cert VARCHAR NOT NULL DEFAULT '' , ssl_key VARCHAR NOT NULL DEFAULT '' , ssl_capath VARCHAR NOT NULL DEFAULT '' , ssl_crl VARCHAR NOT NULL DEFAULT '' , ssl_crlpath VARCHAR NOT NULL DEFAULT '' , ssl_cipher VARCHAR NOT NULL DEFAULT '' , tls_version VARCHAR NOT NULL DEFAULT '' , comment VARCHAR NOT NULL DEFAULT '' , PRIMARY KEY (hostname, port, username) )"

/*
 * @brief Generates the 'runtime_mysql_servers' resultset exposed to other ProxySQL cluster members.
 * @details Makes 'SHUNNED', 'SHUNNED_REPLICATION_LAG' and 'SHUNNED_AWS_BGD' statuses equivalent to 'ONLINE'. 'SHUNNED' states
 *  are by definition local transitory states, this is why a 'mysql_servers' table reconfiguration isn't
 *  normally performed when servers are internally imposed with these statuses. This means, that propagating
 *  this state to other cluster members is undesired behavior, and so it's generating a different checksum,
 *  due to a server having this particular state, that will result in extra unnecessary fetching operations.
 *  The query also filters out 'OFFLINE_HARD' servers, 'OFFLINE_HARD' is a local status which is equivalent to
 *  a server no longer being part of the table (DELETED state). And so, they shouldn't be propagated.
 *
 *  For placing the query into a single line for debugging purposes:
 *  ```
 *  sed 's/^\t\+"//g; s/"\s\\$//g; s/\\"/"/g' /tmp/select.sql | paste -sd ''
 *  ```
 */
#define MYHGM_GEN_CLUSTER_ADMIN_RUNTIME_SERVERS \
	"SELECT " \
		"hostgroup_id, hostname, port, gtid_port," \
		"CASE status" \
		" WHEN 0 THEN \"ONLINE\"" \
		" WHEN 1 THEN \"ONLINE\"" \
		" WHEN 2 THEN \"OFFLINE_SOFT\"" \
		" WHEN 3 THEN \"OFFLINE_HARD\"" \
		" WHEN 4 THEN \"ONLINE\" " \
		" WHEN 5 THEN \"ONLINE\" " \
		"END status," \
		"weight, compression, max_connections, max_replication_lag, use_ssl, max_latency_ms, comment " \
	"FROM mysql_servers " \
	"WHERE status != 3 " \
	"ORDER BY hostgroup_id, hostname, port" \

/**
 * @brief Generates the 'mysql_servers_v2' resultset exposed to other ProxySQL cluster members.
 * @details The generated resultset is used for the checksum computation of the runtime ProxySQL config
 *  ('mysql_servers_v2' checksum), and it's also forwarded to other cluster members when querying the Admin
 *  interface with 'CLUSTER_QUERY_MYSQL_SERVERS_V2'. It makes 'SHUNNED' and 'SHUNNED_AWS_BGD' states equivalent to 'ONLINE', and also
 *  filters out any 'OFFLINE_HARD' entries. This is done because none of the statuses are valid configuration
 *  statuses, they are local, transient status that ProxySQL uses during operation.
 */
#define MYHGM_GEN_CLUSTER_ADMIN_MYSQL_SERVERS \
	"SELECT " \
		"hostgroup_id, hostname, port, gtid_port, " \
		"CASE" \
		" WHEN status=\"SHUNNED\" THEN \"ONLINE\"" \
		" WHEN status=\"SHUNNED_AWS_BGD\" THEN \"ONLINE\"" \
		" ELSE status " \
		"END AS status, " \
		"weight, compression, max_connections, max_replication_lag, use_ssl, max_latency_ms, comment " \
	"FROM main.mysql_servers " \
	"WHERE status != \"OFFLINE_HARD\" " \
	"ORDER BY hostgroup_id, hostname, port"

typedef std::unordered_map<std::uint64_t, void *> umap_mysql_errors;

// Forward declaration for WebUI monitoring metrics collector
namespace ProxySQL {
namespace Monitoring {
class MetricsCollector;
}
}

class MySrvConnList;
class MySrvC;
class MySrvList;
class MyHGC;
class AWS_Aurora_replica_host_status_entry;

struct peer_runtime_mysql_servers_t;
struct peer_mysql_servers_v2_t;



class MySrvConnList {
	private:
	MySrvC *mysrvc;
	int find_idx(MySQL_Connection *c) {
		//for (unsigned int i=0; i<conns_length(); i++) {
		for (unsigned int i=0; i<conns->len; i++) {
			MySQL_Connection *conn = nullptr;
			conn = (MySQL_Connection *)conns->index(i);
			if (conn==c) {
				// 'find_idx' returns an int; cast the unsigned loop index to int
				// to avoid unsigned->signed narrowing warnings and keep the
				// sentinel return value of -1 for "not found".
				return static_cast<int>(i);
			}
		}
		return -1;
	}
	public:
	PtrArray *conns;
	MySrvConnList(MySrvC *);
	~MySrvConnList();
	void add(MySQL_Connection *);
	void remove(MySQL_Connection *c) {
		int i = -1;
		i = find_idx(c);
		assert(i>=0);
		conns->remove_index_fast((unsigned int)i);
	}
	MySQL_Connection *remove(int);
	MySQL_Connection * get_random_MyConn(
		MySQL_Session *sess, bool ff, MySQLBackendAuthType requested_type
#ifdef PROXYSQL31
        , Pool_Acquire_Mode mode = Pool_Acquire_Mode::Normal
#endif
    );
	void get_random_MyConn_inner_search(unsigned int start, unsigned int end, unsigned int& conn_found_idx, unsigned int& connection_quality_level, unsigned int& number_of_matching_session_variables, const MySQL_Connection * client_conn, MySQLBackendAuthType requested_type);
	unsigned int conns_length() { return conns->len; }
	void drop_all_connections();
	void mark_connections_unhealthy();
	MySQL_Connection *index(unsigned int);
};

class MySrvC {	// MySQL Server Container
	public:
	MyHGC *myhgc;
	char *address;
	uint16_t port;
	uint16_t gtid_port;
	uint16_t flags;
	int64_t weight;
	unsigned int compression;
	int64_t max_connections;
#ifdef PROXYSQL31
	uint64_t pool_hold_turn = 0; // Protected by the hostgroup manager lock.
	// max_connections as workers read it without the manager lock.
	std::atomic<int64_t> shared_max_connections {0};
	std::atomic<unsigned> pipeline_leases {0};
#endif
private:
	// Worker-local pools need a coherent lag and deadline without the manager lock.
	// The estimate is at most 1,200,000 ms (600,000 ms measured plus 600,000 ms
	// configured). The remaining bits hold a monotonic millisecond deadline.
	static constexpr unsigned int aurora_lag_bits = 21;
	static constexpr uint64_t aurora_lag_mask = (uint64_t{1} << aurora_lag_bits) - 1;
	static constexpr uint64_t aurora_lag_unmonitored = UINT64_MAX;
	static constexpr uint64_t aurora_lag_writer = UINT64_MAX - 1;
	std::atomic<uint64_t> aws_aurora_lag { aurora_lag_unmonitored };

public:
	bool meets_aws_aurora_lag_limit(unsigned int max_lag_ms, uint64_t now_ms) const {
		const uint64_t sample = aws_aurora_lag.load(std::memory_order_relaxed); // NOSONAR(cpp:S8417): self-contained sample.
		return sample >= aurora_lag_writer ||
			(now_ms < (sample >> aurora_lag_bits) && (sample & aurora_lag_mask) <= max_lag_ms);
	}
	bool is_aws_aurora_writer() const {
		return aws_aurora_lag.load(std::memory_order_relaxed) == aurora_lag_writer; // NOSONAR(cpp:S8417): self-contained sample.
	}
	void set_aws_aurora_lag(unsigned int lag_ms, bool is_writer, uint64_t valid_until_ms) {
		uint64_t sample = 0;
		if (is_writer) {
			sample = aurora_lag_writer;
		} else if (valid_until_ms != 0) {
			sample = (valid_until_ms << aurora_lag_bits) | lag_ms;
		} else {
			const uint64_t previous = aws_aurora_lag.load(std::memory_order_relaxed); // NOSONAR(cpp:S8417): writers hold the manager lock.
			// A stale row cannot replace the last valid replica estimate.
			if (previous < aurora_lag_writer) return;
		}
		aws_aurora_lag.store(sample, std::memory_order_relaxed); // NOSONAR(cpp:S8417): self-contained sample.
	}
	void set_aws_aurora_monitored(bool monitored) {
		if (!monitored) {
			aws_aurora_lag.store(aurora_lag_unmonitored, std::memory_order_relaxed); // NOSONAR(cpp:S8417): self-contained sample.
		} else if (aws_aurora_lag.load(std::memory_order_relaxed) == aurora_lag_unmonitored) { // NOSONAR(cpp:S8417): writers hold the manager lock.
			aws_aurora_lag.store(0, std::memory_order_relaxed); // NOSONAR(cpp:S8417): no valid sample yet.
		}
	}
	unsigned int max_replication_lag;
	unsigned int max_connections_used; // The maximum number of connections that has been opened
	unsigned int connect_OK;
	unsigned int connect_ERR;
	int cur_replication_lag;
	unsigned int cur_replication_lag_count;
	// note that these variables are in microsecond, while user defines max latency in millisecond
	unsigned int current_latency_us;
	unsigned int max_latency_us;
	time_t time_last_detected_error;
	unsigned int connect_ERR_at_time_last_detected_error;
	unsigned long long queries_sent;
	unsigned long long queries_gtid_sync;
	unsigned long long bytes_sent;
	unsigned long long bytes_recv;
	// shunned_automatic acts as a guard for server auto-recovery. When true, the shun recovery path
	// (MyHGC::get_random_MySrvC) brings the server back online after shun_recovery_time; when false,
	// the shun is held until an explicit unshun.
	bool shunned_automatic;
	bool shunned_and_kill_all_connections; // if a serious failure is detected, this will cause all connections to die even if the server is just shunned
	int32_t use_ssl;
	char *comment;

	// 'session_track_backoff_until' stores a monotonic timestamp (in microseconds, matching
	// 'MySQL_Thread::curtime' / 'MySQL_Session::thread->curtime') that prevents the server
	// from being considered for selection by 'MyHGC::get_random_MySrvC()' and
	// 'MySQL_Thread::get_MyConn_local()' until 'curtime' exceeds it.
	//
	// Scope: populated exclusively by 'MySQL_Session::handle_session_track_capabilities()'
	// when 'mysql-session_track_variables' is in ENFORCED mode and the backend lacks the
	// 'CLIENT_SESSION_TRACKING' / 'CLIENT_DEPRECATE_EOF' capabilities required to honor the
	// mode. The name is intentionally feature-specific: if future code needs to exclude
	// servers for an unrelated reason, introduce a separate field or rename this one to a
	// more generic identifier at that point rather than overloading it silently.
	//
	// Reset policy: no explicit reset path; the field ages out naturally once 'curtime'
	// surpasses the stored deadline. Selection sites must read it via 'load()' and may
	// elide the atomic read entirely when 'mysql-session_track_variables' is not ENFORCED
	// (since only that mode ever writes the field), keeping the hot connection-selection
	// path free of atomic loads in default configurations.
	std::atomic<unsigned long long> session_track_backoff_until;

	MySrvConnList *ConnectionsUsed;
	MySrvConnList *ConnectionsFree;
	/**
	 * @brief Constructs a new MySQL Server Container.
	 * @details For 'server_defaults' parameters, if '-1' is supplied, they try to be obtained from
	 *  'servers_defaults' entry from 'mysql_hostgroup_attributes' when adding the server to it's target
	 *  hostgroup(via 'MySQL_HostGroups_Manager::add'), if not found, value is set with 'mysql_servers'
	 *  defaults.
	 * @param addr Address of the server, specified either by IP or hostname.
	 * @param port Server port.
	 * @param gitd_port If non-zero, enables GTID tracking for the server.
	 * @param _weight Server weight. 'server_defaults' param, check @details.
	 * @param _status Initial server status.
	 * @param _compression Enables compression for server connections.
	 * @param _max_connections Max server connections. 'server_defaults' param, check @details.
	 * @param _max_replication_lag If non-zero, enables replication lag checks.
	 * @param _use_ssl Enables SSL for server connections. 'servers_defaults' param, check @details.
	 * @param _max_latency_ms Max ping server latency. When exceeded, server gets excluded from conn-pool.
	 * @param _comment User defined comment.
	 */
	MySrvC(
		char* addr, uint16_t port, uint16_t gitd_port, int64_t _weight, enum MySerStatus _status, unsigned int _compression,
		int64_t _max_connections, unsigned int _max_replication_lag, int32_t _use_ssl, unsigned int	_max_latency_ms,
		char* _comment
	);
	~MySrvC();
	void connect_error(int, bool get_mutex=true);
	void shun_and_killall();
	/**
	 * @brief Update the maximum number of used connections
	 * @return The maximum number of used connections
	 */
	unsigned int update_max_connections_used()
	{
		unsigned int connections_used = ConnectionsUsed->conns_length();
		if (max_connections_used < connections_used)
			max_connections_used = connections_used;
		return max_connections_used;
	}
	void set_status(MySerStatus _status);
	inline
	MySerStatus get_status() const { return status; }
private:
	enum MySerStatus status;
};

class MySrvList: public BaseSrvList<MyHGC> { // MySQL Server List
	public:
	MySrvList(MyHGC* hgc) : BaseSrvList<MyHGC>(hgc) {}
};


class MyHGC: public BaseHGC<MyHGC> {
	public:
#ifdef PROXYSQL31
	// Hostgroup pipeline overrides are copied into the existing worker snapshot.
	backend_pipeline::Settings pipeline_settings;
	std::atomic<int> capture_warnings {-1};
	std::atomic<int> connector_bypass {-1};
	int effective_capture_warnings(int inherited) const {
		const int value = capture_warnings.load();
		return value < 0 ? inherited : value;
	}
	bool connector_bypass_enabled(int inherited) const {
		const int value = connector_bypass.load();
		return value < 0 ? inherited : value;
	}
	backend_pipeline::Policy effective_pipeline_policy(backend_pipeline::Policy policy) const {
		using backend_pipeline::Warnings;
		if (policy.warnings == Warnings::Default)
			policy.warnings = handle_warnings_enabled() ? Warnings::Capture :
				(mysql_thread___log_mysql_warnings_enabled ? Warnings::Disabled : Warnings::Ignore);
		return policy;
	}
#endif
	MyHGC(int _hid) : BaseHGC<MyHGC>(_hid) {}
	MySrvC *get_random_MySrvC(char * gtid_uuid, uint64_t gtid_trxid, int max_lag_ms, MySQL_Session *sess, bool respect_priority = false);
};

class Group_Replication_Info {
	public:
	int writer_hostgroup;
	int backup_writer_hostgroup;
	int reader_hostgroup;
	int offline_hostgroup;
	int max_writers;
	int max_transactions_behind;
	char *comment;
	bool active;
	int writer_is_also_reader;
	bool active_;
	bool need_converge; // this is set to true on LOAD MYSQL SERVERS TO RUNTIME . This ensure that checks wil take an action
	int current_num_writers;
	int current_num_backup_writers;
	int current_num_readers;
	int current_num_offline;
	Group_Replication_Info(int w, int b, int r, int o, int mw, int mtb, bool _a, int _w, char *c);
	bool update(int b, int r, int o, int mw, int mtb, bool _a, int _w, char *c);
	~Group_Replication_Info();
	Group_Replication_Info(const Group_Replication_Info&) = delete;
	Group_Replication_Info& operator=(const Group_Replication_Info&) = delete;
};

class Galera_Info {
	public:
	int writer_hostgroup;
	int backup_writer_hostgroup;
	int reader_hostgroup;
	int offline_hostgroup;
	int max_writers;
	int max_transactions_behind;
	char *comment;
	bool active;
	int writer_is_also_reader;
	bool active_;
	bool need_converge; // this is set to true on LOAD MYSQL SERVERS TO RUNTIME . This ensure that checks wil take an action
	int current_num_writers;
	int current_num_backup_writers;
	int current_num_readers;
	int current_num_offline;
	Galera_Info(int w, int b, int r, int o, int mw, int mtb, bool _a, int _w, char *c);
	bool update(int b, int r, int o, int mw, int mtb, bool _a, int _w, char *c);
	~Galera_Info();
	Galera_Info(const Galera_Info&) = delete;
	Galera_Info& operator=(const Galera_Info&) = delete;
};

class AWS_Aurora_Info {
	public:
	int writer_hostgroup;
	int reader_hostgroup;
	int aurora_port;
	int max_lag_ms;
	int add_lag_ms;
	int min_lag_ms;
	int lag_num_checks;
	int check_interval_ms;
	int check_timeout_ms;
	int writer_is_also_reader;
	int new_reader_weight;
	int autopurge_missing_checks;
	// TODO
	// add intermediary status value, for example the last check time
	char * domain_name;
	char * comment;
	bool active;
	bool active_;
	AWS_Aurora_Info(int w, int r, int _port, char *_end_addr, int maxl, int al, int minl, int lnc, int ci, int ct, bool _a, int wiar, int nrw, int amc, char *c);
	bool update(int r, int _port, char *_end_addr, int maxl, int al, int minl, int lnc, int ci, int ct, bool _a, int wiar, int nrw, int amc, char *c);
	~AWS_Aurora_Info();
	AWS_Aurora_Info(const AWS_Aurora_Info&) = delete;
	AWS_Aurora_Info& operator=(const AWS_Aurora_Info&) = delete;
};

struct p_hg_counter {
	enum metric {
		servers_table_version = 0,
		server_connections_created,
		server_connections_delayed,
		server_connections_aborted,
		client_connections_created,
		client_connections_aborted,
		client_connections_sha2cached,
		com_autocommit,
		com_autocommit_filtered,
		com_rollback,
		com_rollback_filtered,
		com_backend_change_user,
		com_backend_init_db,
		// TODO: https://github.com/sysown/proxysql/issues/2690
		com_backend_set_names,
		com_frontend_init_db,
		com_frontend_set_names,
		com_frontend_use_db,
		com_commit_cnt,
		com_commit_cnt_filtered,
		selects_for_update__autocommit0,
		access_denied_wrong_password,
		access_denied_max_connections,
		access_denied_max_user_connections,
		myhgm_myconnpool_get,
		myhgm_myconnpool_get_ok,
		myhgm_myconnpool_get_ping,
		myhgm_myconnpool_push,
		myhgm_myconnpool_reset,
		myhgm_myconnpool_destroy,
		auto_increment_delay_multiplex,
		SIZE_
	};
};

struct p_hg_gauge {
	enum metric {
		server_connections_connected = 0,
		client_connections_connected,
		client_connections_connected_prim,
		client_connections_connected_addl,
		SIZE_
	};
};

struct p_hg_dyn_counter {
	enum metric : uint8_t {
		conn_pool_bytes_data_recv = 0,
		conn_pool_bytes_data_sent,
		connection_pool_conn_err,
		connection_pool_conn_ok,
		connection_pool_queries,
		gtid_executed,
		proxysql_mysql_error,
		mysql_error,
#ifdef PROXYSQL31
		hostgroup_pool_acquisitions,
		hostgroup_pool_waits,
		hostgroup_pool_wait_time,
		hostgroup_backup_server_selected,
#endif
		SIZE_
	};
};

enum class p_mysql_error_type : uint8_t {
	mysql,
	proxysql
};

struct p_hg_dyn_gauge {
	enum metric : uint8_t {
		connection_pool_conn_free = 0,
		connection_pool_conn_used,
		connection_pool_latency_us,
		connection_pool_status,
#ifdef PROXYSQL31
		hostgroup_pool_waiters,
#endif
		SIZE_
	};
};

struct hg_metrics_map_idx {
	enum index {
		counters = 0,
		gauges,
		dyn_counters,
		dyn_gauges,
	};
};

/**
 * @brief Required server info for the read_only Monitoring actions and replication_lag Monitoring actions.
 */
using hostgroupid_t = int;
using hostname_t = std::string;
using address_t = std::string;
using port_t = unsigned int;
using read_only_t = int;
using current_replication_lag = int;
using override_replication_lag = bool;

using read_only_server_t = std::tuple<hostname_t,port_t,read_only_t>;
using replication_lag_server_t = std::tuple<hostgroupid_t,address_t,port_t,current_replication_lag,override_replication_lag>;

enum READ_ONLY_SERVER_T {
	ROS_HOSTNAME = 0,
	ROS_PORT,
	ROS_READONLY,
	ROS_SIZE_
};

enum REPLICATION_LAG_SERVER_T {
	RLS_HOSTGROUP_ID = 0,
	RLS_ADDRESS,
	RLS_PORT,
	RLS_CURRENT_REPLICATION_LAG,
	RLS_OVERRIDE_REPLICATION_LAG,
	RLS_SIZE_
};

/**
 * @brief Contains the minimal info for server creation.
 */
struct srv_info_t {
	/* @brief Server address */
	string addr;
	/* @brief Server port */
	uint16_t port;
	/* @brief Server type identifier, used for logging, e.g: 'Aurora AWS', 'GR', etc... */
	string kind;
};

/**
 * @brief Contains options to be specified during server creation.
 */
struct srv_opts_t {
	int64_t weigth;
	int64_t max_conns;
	int32_t use_ssl;
};

class MySQL_HostGroups_Manager : public Base_HostGroups_Manager<MyHGC> {
	private:
#if 0
	SQLite3DB	*admindb;
	SQLite3DB	*mydb;
	pthread_mutex_t readonly_mutex;
	std::set<std::string> read_only_set1;
	std::set<std::string> read_only_set2;
	pthread_mutex_t lock;
#endif // 0
	enum HGM_TABLES {
		MYSQL_SERVERS_V2 = 0,
		MYSQL_REPLICATION_HOSTGROUPS,
		MYSQL_GROUP_REPLICATION_HOSTGROUPS,
		MYSQL_GALERA_HOSTGROUPS,
		MYSQL_AWS_AURORA_HOSTGROUPS,
		MYSQL_HOSTGROUP_ATTRIBUTES,
		MYSQL_SERVERS_SSL_PARAMS,
		MYSQL_AWS_RDS_BGD_HOSTGROUPS,
		MYSQL_SERVERS,

		HGM_TABLES_SIZE_
	};

	std::array<uint64_t, HGM_TABLES_SIZE_> table_resultset_checksum { {0} };

	class HostGroup_Server_Mapping {
	public:
		enum Type {
			WRITER = 0,
			READER = 1,

			TYPE_SIZE_
		};

		struct Node {
			MySrvC* srv = nullptr;
			unsigned int reader_hostgroup_id = -1;
			unsigned int writer_hostgroup_id = -1;
			//MySerStatus server_status = MYSQL_SERVER_STATUS_OFFLINE_HARD;
		};

		HostGroup_Server_Mapping(MySQL_HostGroups_Manager* hgm) : readonly_flag(1), myHGM(hgm) { }
		~HostGroup_Server_Mapping() = default;

		/**
		  * @brief Copies all unique nodes from source vector to destination vector.
		  * @details Copies all unique nodes from source vector to destination vector. The source and destination 
		  *   vectors are identified by an input enumeration type, which can be either a reader or a writer. 
		  *	  During the copying process, the function also adds servers to the HostGroup connection container.
		  * @param dest_type Input  Can be reader or writer
		  * @param src_type Input  Can be reader or writer
		*/
		void copy_if_not_exists(Type dest_type, Type src_type);

		/**
		  * @brief Removes node located at the specified index.
		  * @details Node is removed from vector located at the specified index identified by an input enumeration type. 
		  *	  Node that was removed is marked as offline in the HostGroup connection container.
		  * @param dest_type Input  Can be reader or writer
		  * @param index Input  Index of node to be removed
		*/
		void remove(Type type, size_t index);

		/**
		  * @brief Removes all nodes.
		  * @details All nodes are removed from vector, identified by an input enumeration type.
		  *	  Nodes that are removed is marked as offline in the HostGroup connection container.
		  * @param type Input  Can be reader or writer
		*/
		void clear(Type type);

		inline
		const std::vector<Node>& get(Type type) const {
			return mapping[type];
		}

		inline
		void add(Type type, Node& node) {
			mapping[type].push_back(node);
		}

		inline
		void set_readonly_flag(int val) {
			readonly_flag = val;
		}

		inline
		int get_readonly_flag() const {
			return readonly_flag;
		}

	private:
		unsigned int get_hostgroup_id(Type type, const Node& node) const;
		MySrvC* insert_HGM(unsigned int hostgroup_id, const MySrvC* srv);
		void remove_HGM(MySrvC* srv);

		std::array<std::vector<Node>, TYPE_SIZE_> mapping; // index 0 contains reader and 1 contains writer hostgroups
		int readonly_flag;
		MySQL_HostGroups_Manager* myHGM;
	};

	/**
	 * @brief Used by 'MySQL_Monitor::read_only' to hold a mapping between servers and hostgroups.
	 * @details The hostgroup mapping holds the MySrvC for each of the hostgroups in which the servers is
	 *  present, distinguishing between 'READER' and 'WRITER' hostgroups.
	 */
	std::unordered_map<std::string, std::unique_ptr<HostGroup_Server_Mapping>> hostgroup_server_mapping;
#ifdef PROXYSQL40
	std::unique_ptr<MySQLAwsLocalityManager> aws_locality_manager_;
#endif
	/**
	 * @brief Holds the previous computed checksum for 'mysql_servers'.
	 * @details Used to check if the servers checksums has changed during 'commit', if a change is detected,
	 *  the member 'hostgroup_server_mapping' is required to be regenerated.
	 *
	 *  This is only updated during 'read_only_action_v2', since the action itself modifies
	 *  'hostgroup_server_mapping' in case any actions needs to be performed against the servers.
	 */
	uint64_t hgsm_mysql_servers_checksum = 0;
	/**
	 * @brief Holds the previous checksum for the 'MYSQL_REPLICATION_HOSTGROUPS'.
	 * @details Used during 'commit' to determine if config has changed for 'MYSQL_REPLICATION_HOSTGROUPS',
	 *   and 'hostgroup_server_mapping' should be rebuild.
	 */
	uint64_t hgsm_mysql_replication_hostgroups_checksum = 0;
#ifdef PROXYSQL40
	// Exact managed-discovery claims used to invalidate the derived role map.
#endif


#if 0
	PtrArray *MyHostGroups;
	std::unordered_map<unsigned int, MyHGC *>MyHostGroups_map;
#endif // 0
	std::mutex Servers_SSL_Params_map_mutex;
	std::unordered_map<std::string, MySQLServers_SslParams> Servers_SSL_Params_map;
#if 0
	MyHGC * MyHGC_find(unsigned int);
	MyHGC * MyHGC_create(unsigned int);
#endif // 0
	void add(MySrvC *, unsigned int);
	void purge_mysql_servers_table();
	void generate_mysql_servers_table(int *_onlyhg=NULL);
	void generate_mysql_replication_hostgroups_table();
	Galera_Info *get_galera_node_info(int hostgroup);

	/**
	 * @brief This resultset holds the current values for 'runtime_mysql_servers' computed by either latest
	 *  'commit' or fetched from another Cluster node. It's also used by ProxySQL_Admin to respond to the
	 *  intercepted query 'CLUSTER_QUERY_RUNTIME_MYSQL_SERVERS'.
	 * @details This resultset can't right now just contain the value for 'incoming_mysql_servers' as with the
	 *  rest of the intercepted resultset. This is due to 'runtime_mysql_servers' reconfigurations that can be
	 *  triggered by monitoring actions like 'Galera' currently performs. These actions not only trigger status
	 *  changes in the servers, but also re-generate the servers table via 'commit', thus generating a new
	 *  checksum in the process. Because of this potential mismatch, the fetching server wouldn't be able to
	 *  compute the proper checksum for the fetched 'runtime_mysql_servers' config.
	 *
	 *  As previously stated, these reconfigurations are monitoring actions, they can't be packed or performed
	 *  in a single action, since monitoring data is required, which may not be already present. This makes
	 *  this a convergent, but iterative process, that can't be compressed into a single action. Using other
	 *  nodes 'runtime_mysql_servers' while fetching represents a best effort for avoiding these
	 *  reconfigurations in nodes that already holds the same monitoring conditions. If monitoring
	 *  conditions are not the same, circular fetching is still possible due to the previously described
	 *  scenario.
	 */
	SQLite3_result* runtime_mysql_servers;
	/**
	 * @brief These resultset holds the latest values for 'incoming_*' tables used to promoted servers to runtime.
	 * @details All these resultsets are used by 'Cluster' to fetch and promote the same configuration used in the
	 *  node across the whole cluster. For these, the queries:
	 *   - 'CLUSTER_QUERY_MYSQL_REPLICATION_HOSTGROUPS'
	 *   - 'CLUSTER_QUERY_MYSQL_GROUP_REPLICATION_HOSTGROUPS'
	 *   - 'CLUSTER_QUERY_MYSQL_GALERA'
	 *   - 'CLUSTER_QUERY_MYSQL_AWS_AURORA'
	 *   - 'CLUSTER_QUERY_MYSQL_HOSTGROUP_ATTRIBUTES'
	 *  Issued by 'Cluster' are intercepted by 'ProxySQL_Admin' and return the content of these resultsets.
	 */
	SQLite3_result *incoming_replication_hostgroups;

	void generate_mysql_group_replication_hostgroups_table();
	/**
	 * @brief Regenerates the resultset used by 'MySQL_Monitor' containing the servers to be monitored.
	 * @details This function is required to be called after any action that results in the addition of a new
	 * 	server that 'MySQL_Monitor' should be aware of for 'group_replication', i.e. a server added to the
	 * 	hostgroups present in any entry of 'mysql_group_replication_hostgroups'. E.g:
	 * 	  - Inside 'generate_mysql_group_replication_hostgroups_table'.
	 * 	  - Autodiscovery.
	 *
	 * 	NOTE: This is a common pattern for all the clusters monitoring.
	 */
	void generate_mysql_group_replication_hostgroups_monitor_resultset();
	SQLite3_result *incoming_group_replication_hostgroups;

	pthread_mutex_t Group_Replication_Info_mutex;
	std::map<int , Group_Replication_Info *> Group_Replication_Info_Map;

	void generate_mysql_galera_hostgroups_table();
	SQLite3_result *incoming_galera_hostgroups;

	pthread_mutex_t Galera_Info_mutex;
	std::map<int , Galera_Info *> Galera_Info_Map;

	void generate_mysql_aws_aurora_hostgroups_table();
	void configure_aws_aurora_lag(MySrvC* server, unsigned int hostgroup);
	SQLite3_result *incoming_aws_aurora_hostgroups;

	pthread_mutex_t AWS_Aurora_Info_mutex;
	std::map<int , AWS_Aurora_Info *> AWS_Aurora_Info_Map;

	/**
	 * @brief Materializes the runtime `mysql_aws_rds_bgd_hostgroups` table from the staged
	 *   `incoming_aws_rds_bgd_hostgroups` resultset.
	 *
	 * @details Inserts each staged row with `auto_generated=0` (config-loaded entries are
	 *   user-defined) and NULL green hostgroups preserved, then clears the staging resultset.
	 *   No-op when nothing is staged.
	 */
	void generate_mysql_aws_rds_bgd_hostgroups_table();
	SQLite3_result *incoming_aws_rds_bgd_hostgroups;

	void generate_mysql_hostgroup_attributes_table();
	SQLite3_result *incoming_hostgroup_attributes;

	void generate_mysql_servers_ssl_params_table();
	SQLite3_result *incoming_mysql_servers_ssl_params;

	SQLite3_result* incoming_mysql_servers_v2;

	std::thread *HGCU_thread;

	std::thread *GTID_syncer_thread;
	//pthread_t GTID_syncer_thread_id;
	//pthread_t HGCU_thread_id;

	char rand_del[8];
	pthread_mutex_t mysql_errors_mutex;
	umap_mysql_errors mysql_errors_umap;

	/**
	 * @brief Update the prometheus "connection_pool" counters.
	 */
	void p_update_connection_pool();
	/**
	 * @brief Update the "stats_mysql_gtid_executed" counters.
	 */
	void p_update_mysql_gtid_executed();

	void p_update_connection_pool_update_counter(
		const std::string& endpoint_id, const std::map<std::string, std::string>& labels,
		std::map<std::string, prometheus::Counter*>& m_map, unsigned long long value, p_hg_dyn_counter::metric idx
	);
	void p_update_connection_pool_update_gauge(
		const std::string& endpoint_id, const std::map<std::string, std::string>& labels,
		std::map<std::string, prometheus::Gauge*>& m_map, unsigned long long value, p_hg_dyn_gauge::metric idx
	);

	void group_replication_lag_action_set_server_status(MyHGC* myhgc, char* address, int port, int lag_count, bool enable);

	public:
	// Friend declaration for WebUI monitoring metrics collector
	friend class ProxySQL::Monitoring::MetricsCollector;

	std::mutex galera_set_writer_mutex;
	/**
	 * @brief Mutex used to guard 'mysql_servers_to_monitor' resulset.
	 */
	std::mutex mysql_servers_to_monitor_mutex;
	/**
	 * @brief Resulset containing the latest 'mysql_servers' present in 'mydb'.
	 * @details This resulset should be updated via 'update_table_mysql_servers_for_monitor' each time actions
	 *   that modify the 'mysql_servers' table are performed.
	 */
	SQLite3_result* mysql_servers_to_monitor;

	pthread_rwlock_t gtid_rwlock;
	std::unordered_map <string, GTID_Server_Data *> gtid_map;
	struct ev_async * gtid_ev_async;
	struct ev_loop * gtid_ev_loop;
	struct ev_timer * gtid_ev_timer;
	bool gtid_missing_nodes;
	struct {
		unsigned int servers_table_version;
		pthread_mutex_t servers_table_version_lock;
		pthread_cond_t servers_table_version_cond;
		unsigned long client_connections_aborted;
		unsigned long client_connections_created;
		unsigned long client_connections_sha2cached;
		int client_connections;
		int client_connections_prim_pass;
		int client_connections_addl_pass;
		unsigned long server_connections_aborted;
		unsigned long server_connections_created;
		unsigned long server_connections_delayed;
		unsigned long server_connections_connected;
		unsigned long myconnpoll_get;
		unsigned long myconnpoll_get_ok;
		unsigned long myconnpoll_get_ping;
		unsigned long myconnpoll_push;
		unsigned long myconnpoll_reset;
		unsigned long myconnpoll_destroy;
		unsigned long long autocommit_cnt;
		unsigned long long commit_cnt;
		unsigned long long rollback_cnt;
		unsigned long long autocommit_cnt_filtered;
		unsigned long long commit_cnt_filtered;
		unsigned long long rollback_cnt_filtered;
		unsigned long long backend_change_user;
		unsigned long long backend_init_db;
		unsigned long long backend_set_names;
		unsigned long long frontend_init_db;
		unsigned long long frontend_set_names;
		unsigned long long frontend_use_db;
		unsigned long long access_denied_wrong_password;
		unsigned long long access_denied_max_connections;
		unsigned long long access_denied_max_user_connections;
		unsigned long long select_for_update_or_equivalent;
		unsigned long long auto_increment_delay_multiplex;

		//////////////////////////////////////////////////////
		///              Prometheus Metrics                ///
		//////////////////////////////////////////////////////

		/// Prometheus metrics arrays
		std::array<prometheus::Counter*, p_hg_counter::SIZE_> p_counter_array {};
		std::array<prometheus::Gauge*, p_hg_gauge::SIZE_> p_gauge_array {};

		// Prometheus dyn_metrics families arrays
		std::array<prometheus::Family<prometheus::Counter>*, p_hg_dyn_counter::SIZE_> p_dyn_counter_array {};
		std::array<prometheus::Family<prometheus::Gauge>*, p_hg_dyn_gauge::SIZE_> p_dyn_gauge_array {};

		/// Prometheus connection_pool metrics
		std::map<std::string, prometheus::Counter*> p_conn_pool_bytes_data_recv_map {};
		std::map<std::string, prometheus::Counter*> p_conn_pool_bytes_data_sent_map {};
		std::map<std::string, prometheus::Counter*> p_connection_pool_conn_err_map {};
		std::map<std::string, prometheus::Gauge*> p_connection_pool_conn_free_map {};
		std::map<std::string, prometheus::Counter*> p_connection_pool_conn_ok_map {};
		std::map<std::string, prometheus::Gauge*> p_connection_pool_conn_used_map {};
		std::map<std::string, prometheus::Gauge*> p_connection_pool_latency_us_map {};
		std::map<std::string, prometheus::Counter*> p_connection_pool_queries_map {};
		std::map<std::string, prometheus::Gauge*> p_connection_pool_status_map {};
#ifdef PROXYSQL31
		std::map<std::string, prometheus::Counter*> p_hostgroup_pool_acquisitions_map {};
		std::map<std::string, prometheus::Counter*> p_hostgroup_pool_waits_map {};
		std::map<std::string, prometheus::Counter*> p_hostgroup_pool_wait_time_map {};
		std::map<std::string, prometheus::Counter*> p_hostgroup_backup_server_selected_map {};
		std::map<std::string, prometheus::Gauge*> p_hostgroup_pool_waiters_map {};
#endif

		/// Prometheus gtid_executed metrics
		std::map<std::string, prometheus::Counter*> p_gtid_executed_map {};

		/// Prometheus mysql_error metrics
		std::map<std::string, prometheus::Counter*> p_mysql_errors_map {};

		//////////////////////////////////////////////////////
	} status;
	/**
	 * @brief Update the module prometheus metrics.
	 */
	void p_update_metrics();
	/**
	 * @brief Updates the 'mysql_error' counter identified by the 'm_id' parameter,
	 * or creates a new one in case of not existing.
	 *
	 * @param hid The hostgroup identifier.
	 * @param address The connection address that triggered the error.
	 * @param port The port of the connection that triggered the error.
	 * @param errno The error code itself.
	 */
	void p_update_mysql_error_counter(p_mysql_error_type err_type, unsigned int hid, char* address, uint16_t port, unsigned int code);

	wqueue<MySQL_Connection *> queue;
	// has_gtid_port is set to true if *any* of the servers in mysql_servers has gtid_port enabled
	// it is configured during commit()
	// NOTE: this variable is currently NOT used, but in future will be able
	// to deprecate mysql-default_session_track_gtids because proxysql will
	// be automatically able to determine when to enable GTID tracking
	std::atomic<bool> has_gtid_port;
	MySQL_HostGroups_Manager();
	~MySQL_HostGroups_Manager();
	void init();
#ifdef PROXYSQL40
	void refresh_aws_locality_configuration(bool acquire_lock = true);
	void set_aws_locality_awareness_enabled(bool enabled);
	void refresh_aws_locality_stats(SQLite3DB* statsdb) const;
	static bool project_aws_locality_stats(
		SQLite3DB* statsdb,
		const std::vector<AwsLocalitySnapshotEntry>& rows);
	MySQLAwsLocalityManager* aws_locality_manager() const {
		return aws_locality_manager_.get();
	}
#endif
#if 0
	void wrlock();
	void wrunlock();
#ifdef DEBUG
	bool is_locked = false;
#endif
#endif // 0
	int servers_add(SQLite3_result *resultset);
	/**
	 * @brief Generates a new global checksum for module 'mysql_servers_v2' using the provided hash.
	 * @param servers_v2_hash The 'raw_checksum' from 'MYHGM_GEN_CLUSTER_ADMIN_MYSQL_SERVERS' or peer node.
	 * @return Checksum computed using the provided hash, and 'mysql_servers' config tables hashes.
	 */
	std::string gen_global_mysql_servers_v2_checksum(uint64_t servers_v2_hash);
	void refresh_mysql_servers_v2_checksum();
	bool commit();
	/**
	 * @param retained_hostgroups With PROXYSQL40, hostgroups whose live rows (OFFLINE_HARD excluded)
	 *  replace the staged rows, so their servers survive the commit unchanged. Used by server
	 *  reloads for the hostgroups of managed discovery claims.
	 * @param reload_source Names the staged rows in the reload warnings: "configured" or "peer".
	 */
	bool commit(
		const peer_runtime_mysql_servers_t& peer_runtime_mysql_servers,
		const peer_mysql_servers_v2_t& peer_mysql_servers_v2,
		bool only_commit_runtime_mysql_servers = true,
		bool update_version = false,
		bool acquire_lock = true,
		const std::vector<uint32_t>& retained_hostgroups = {},
		const char* reload_source = "configured"
	);
	/**
	 * @brief Extracted from 'commit'. Performs the following actions:
	 *  1. Re-generates the 'myhgm.mysql_servers' table.
	 *  2. If supplied 'runtime_mysql_servers' is 'nullptr':
	 *  	1. Gets the contents of the table via 'MYHGM_GEN_CLUSTER_ADMIN_RUNTIME_SERVERS'.
	 *  	2. Save the resultset into 'this->runtime_mysql_servers'.
	 *  3. If supplied 'runtime_mysql_servers' isn't 'nullptr':
	 *  	1. Updates the 'this->runtime_mysql_servers' with it.
	 *  4. Updates 'HGM_TABLES::MYSQL_SERVERS' with raw checksum from 'this->runtime_mysql_servers'.
	 * @param runtime_mysql_servers If not 'nullptr', used to update 'this->runtime_mysql_servers'.
	 * @return The updated 'MySQL_HostGroups_Manager::runtime_mysql_servers'.
	 */
	uint64_t commit_update_checksum_from_mysql_servers(SQLite3_result* runtime_mysql_servers = nullptr);
	/**
	 * @brief Analogous to 'commit_generate_mysql_servers_table' but for 'incoming_mysql_servers_v2'.
	 */
	uint64_t commit_update_checksum_from_mysql_servers_v2(SQLite3_result* incoming_mysql_servers_v2 = nullptr);
	/**
	 * @brief Update all HGM_TABLES checksums and uses them to update the supplied SpookyHash.
	 * @details Checksums are the checksums for the following tables:
	 *  - mysql_replication_hostgroups
	 *  - mysql_group_replication_hostgroups
	 *  - mysql_galera_hostgroups
	 *  - mysql_aws_aurora_hostgroups
	 *  - mysql_hostgroup_attributes
	 *
	 *  These checksums are used to compute the global checksum for 'mysql_servers_v2'.
	 * @param myhash SpookyHash to be updated with all the computed checksums.
	 * @param init Indicates if the SpookyHash checksum is initialized.
	 */
	void commit_update_checksums_from_tables(SpookyHash& myhash, bool& init);
	/**
	 * @brief Performs the following actions:
	 *  1. Gets the current contents of table 'myhgm.TableName', using 'ColumnName' ordering.
	 *  2. Computes the checksum for that resultset.
	 *  3. Updates the supplied 'raw_checksum' and the supplied 'SpookyHash' with it.
	 * @details Stands for 'commit_update_checksum_from_table_1'.
	 * @param myhash Hash to be updated with the resultset checksum from the selected table.
	 * @param init If the supplied 'SpookyHash' has already being initialized.
	 * @param TableName The tablename from which to obtain the resultset for the 'raw_checksum' computation.
	 * @param ColumnName A column name to use for ordering in the supplied 'TableName'.
	 * @param raw_checksum A 'raw_checksum' to be updated with the obtained resultset.
	 */
	void CUCFT1(
		SpookyHash& myhash, bool& init, const string& TableName, const string& ColumnName, uint64_t& raw_checksum
	);
	/**
	 * @brief Store the resultset for the 'runtime_mysql_servers' table set that have been loaded to runtime.
	 *  The store configuration is later used by Cluster to propagate current config.
	 * @param The resulset to be stored replacing the current one.
	 */
	void save_runtime_mysql_servers(SQLite3_result *);

	/**
	 * @brief Store the resultset for the 'mysql_servers_v2' table.
	 *  The store configuration is later used by Cluster to propagate current config.
	 * @param The resulset to be stored replacing the current one.
	 */
	void save_mysql_servers_v2(SQLite3_result* s);

	/**
	 * @brief These setters/getter functions store and retrieve the currently hold resultset for the
	 *  'incoming_*' table set that have been loaded to runtime. The store configuration is later used by
	 *  Cluster to propagate current config.
	 * @param The resulset to be stored replacing the current one.
	 */

	void save_incoming_mysql_table(SQLite3_result *, const string&);
	SQLite3_result* get_current_mysql_table(const string& name);

	//SQLite3_result * execute_query(char *query, char **error);
	/**
	 * @brief Creates a resultset with the current full content of the target table.
	 * @param string The target table. Valid values are:
	 *   - "mysql_aws_aurora_hostgroups"
	 *   - "mysql_galera_hostgroups"
	 *   - "mysql_group_replication_hostgroups"
	 *   - "mysql_replication_hostgroups"
	 *   - "mysql_hostgroup_attributes"
	 *   - "mysql_servers"
	 *   - "cluster_mysql_servers"
	 *   When targeting 'mysql_servers' table is purged and regenerated.
	 * @return The generated resultset.
	 */
	SQLite3_result* dump_table_mysql(const string&);
#ifdef PROXYSQL40
	bool reconcile_server_desired_set(
		const ProxySQL_ServerDesiredSet& desired_set, std::string& error);
#endif

	/**
	 * @brief Update the public member resulset 'mysql_servers_to_monitor'. This resulset should contain the latest
	 *   'mysql_servers' present in 'MySQL_HostGroups_Manager' db, which are not 'OFFLINE_HARD'. The resulset
	 *   fields match the definition of 'monitor_internal.mysql_servers' table.
	 * @details Several details:
	 *   - Function assumes that 'mysql_servers' table from 'MySQL_HostGroups_Manager' db is ready
	 *     to be consumed, because of this it doesn't perform any of the following operations:
	 *       - Purging 'mysql_servers' table.
	 *       - Regenerating 'mysql_servers' table.
	 *   - Function locks on 'mysql_servers_to_monitor_mutex'.
	 * @param lock When supplied the function calls 'wrlock()' and 'wrunlock()' functions for accessing the db.
	 */
	void update_table_mysql_servers_for_monitor(bool lock=false);
	
	void MyConn_add_to_pool(MySQL_Connection *);
	/**
	 * @brief Creates a new server in the target hostgroup if isn't already present.
	 * @details If the server is found already in the target hostgroup, no action is taken, unless its status
	 *   is 'OFFLINE_HARD'. In case of finding it as 'OFFLINE_HARD':
	 *     1. Server hostgroup attributes are reset to known values, so they can be updated.
	 *     2. Server attributes are updated to either table definition values, or hostgroup 'servers_defaults'.
	 *     3. Server is bring back as 'ONLINE'.
	 * @param hid The hostgroup in which the server is to be created (or to bring it back as 'ONLINE').
	 * @param srv_info Basic server info to be used during creation.
	 * @param srv_opts Server creation options.
	 * @return 0 in case of success, -1 in case of failure.
	 */
	int create_new_server_in_hg(uint32_t hid, const srv_info_t& srv_info, const srv_opts_t& srv_opts);
	/**
	 * @brief Completely removes server from the target hostgroup if found.
	 * @details Several actions are taken if server is found:
	 *   - Set the server as 'OFFLINE_HARD'.
	 *   - Drop all current FREE connections to the server.
	 *   - Delete the server from the 'myhgm.mysql_servers' table.
	 *
	 *   This later step is not required if the caller is already going to perform a full deletion of the
	 *   servers in the target hostgroup. Which is a common operation during table regeneration.
	 * @param hid Target hostgroup id.
	 * @param addr Target server address.
	 * @param port Target server port.
	 * @return 0 in case of success, -1 in case of failure.
	 */
	int remove_server_in_hg(uint32_t hid, const string& addr, uint16_t port);

	MySQL_Connection * get_MyConn_from_pool(unsigned int hid, MySQL_Session *sess, bool ff, char * gtid_uuid, uint64_t gtid_trxid, int max_lag_ms, MySQLBackendAuthType requested_type = MySQLBackendAuthType::PASSWORD
#ifdef PROXYSQL31
        , Pool_Acquire_Mode mode = Pool_Acquire_Mode::Normal
#endif
    );

	void drop_all_idle_connections();
	int get_multiple_idle_connections(int, unsigned long long, MySQL_Connection **, int);
	SQLite3_result * SQL3_Connection_Pool(bool _reset, int *hid = nullptr);
	SQLite3_result * SQL3_Free_Connections();

	void push_MyConn_to_pool(MySQL_Connection *, bool _lock=true);
	void push_MyConn_to_pool_array(MySQL_Connection **, unsigned int);
	void kill_backend_connection(MySQL_Connection *);
	void destroy_MyConn_from_pool(MySQL_Connection *, bool _lock=true);	

	void replication_lag_action_inner(MyHGC *, const char*, unsigned int, int, bool);
	void replication_lag_action(const std::list<replication_lag_server_t>& mysql_servers);
	SQLite3_result* get_read_only_servers(char** error = nullptr);
	/**
	 * @brief Reconcile writer/reader hostgroup placement from read_only monitor results.
	 *
	 * @details New implementation of the read_only_action that does not depend on the admin table.
	 *   Checks each server in the provided list and adjusts writer/reader hostgroup placement
	 *   according to the corresponding read_only value. If any change occurs, the runtime
	 *   mysql_servers table and checksum are regenerated.
	 *
	 * @param mysql_servers Servers and their observed/read-only state.
	 * @param ignore_aws_bgd True to apply the result while BGD switchover is in progress.
	 */
	void read_only_action_v2(const std::list<read_only_server_t>& mysql_servers, bool ignore_aws_bgd = false);
	unsigned int get_servers_table_version();
	/**
	 * @brief servers_table_version read with a relaxed atomic load: cheap
	 *   enough for every worker loop iteration. No ordering is needed: when it
	 *   changed, copy_hostgroup_strings() reads the strings under the Hostgroup
	 *   Manager lock that the reload held when it changed them.
	 */
	unsigned int servers_table_version_relaxed() const {
		return __atomic_load_n(&status.servers_table_version, __ATOMIC_RELAXED);
	}
	/**
	 * @brief Copy the attribute strings worker threads need when they open
	 *   backend connections, under the Hostgroup Manager lock.
	 * @param out Replaced with one entry per hostgroup that has any of them set.
	 * @return The servers table version the copy belongs to.
	 */
	unsigned int copy_hostgroup_strings(HostgroupStringsMap& out);
	void wait_servers_table_version(unsigned, unsigned);
	bool shun_and_killall(char *hostname, int port);
#ifdef PROXYSQL31
	/**
	 * @brief Brings a server the monitor shunned back ONLINE after a successful ping.
	 * @details Only rows SHUNNED automatically are changed, in every hostgroup, and
	 *   only when can_unshun_server() allows it: the same recovery time and connection
	 *   drain rules a query applies in get_random_MySrvC(). Unlike a query's unshun with
	 *   mysql-unshun_algorithm=0, every hostgroup's row of the server comes back: the ping
	 *   checks the server, not one hostgroup. Rows shunned for replication lag (a
	 *   different status) or set OFFLINE by an admin are never changed.
	 * @return true if at least one row was brought back ONLINE.
	 */
	bool unshun_on_monitor_success(char *hostname, int port);
#endif
	void set_server_current_latency_us(char *hostname, int port, unsigned int _current_latency_us);
	void set_Readyset_status(char *hostname, int port, enum MySerStatus status);
	/**
	* @brief Set or clear AWS RDS BGD shun state for a matching server.
	*
	* @details When shunning, transitions an ONLINE server to SHUNNED_AWS_BGD,
	*   enables shun metadata, and drops free connections. When unshunning,
	*   transitions only SHUNNED_AWS_BGD back to ONLINE and clears shun metadata.
	*   Servers in other statuses are left unchanged.
	*
	* @param hostgroup_id Hostgroup to search.
	* @param hostname     Address of the server to match.
	* @param port         Port of the server to match.
	* @param shun         true to shun the server, false to unshun it.
	*
	* @return true if this call changed a server's status.
	*
	* @note Caller must hold wrlock().
	*/
	bool aws_rds_bgd_set_shun_server(unsigned int hostgroup_id, const char *hostname, int port, bool shun);
	/**
	 * @brief Configure the AWS RDS BGD writer's writer/reader hostgroup membership.
	 *
	 * @details Ensures the writer is present in its writer hostgroup, with optional reader
	 *   hostgroup membership controlled by writer_is_also_reader.
	 *
	 * @param hostname Server hostname to configure.
	 * @param port Server port to configure.
	 * @param writer_is_also_reader Whether the writer should also be present in reader hostgroup.
	 *
	 * @return true if hostgroup membership changed.
	 *
	 * @note Caller must hold wrlock().
	 */
	bool aws_rds_bgd_configure_writer(const char *hostname, int port, bool writer_is_also_reader);
	/**
	 * @brief Set AWS RDS BGD switchover status in runtime mysql_aws_rds_bgd_hostgroups table
	 *
	 * @param writer_hg Writer hostgroup identifying the deployment.
	 * @param status    AWS_RDS_BGD_Status underlying value.
	 */
	void aws_rds_bgd_set_runtime_status(unsigned int writer_hg, int status);
	/**
	 * @brief Aligns the runtime 'mysql_servers' table + checksums with the server state in MyHGM.
	 *
	 * @details One-way alignment (in-memory -> runtime): regenerates the runtime 'mysql_servers' table
	 *   from the current in-memory MyHGM state, recomputes/republishes the global checksum, and refreshes
	 *   'mysql_servers_to_monitor' for the regular monitor threads.
	 *
	 * @note Caller must hold wrlock().
	 */
	void publish_mysql_servers_to_runtime();
	/**
	 * @brief Drain existing backend connections for a server in all hostgroups.
	 *
	 * @details Drops free connections immediately and marks used connections as unhealthy and non-reusable,
	 *   so in-flight operations fail on their next backend step and the connection is never pooled again.
	 *
	 * @param hostname     Address of the server to match.
	 * @param port         Port of the server to match.
	 * @return true if a matching server was found.
	 *
	 * @note Caller must hold wrlock().
	 */
	bool drain_server_connections(const char *hostname, int port);

	unsigned long long Get_Memory_Stats();

	void add_discovered_servers_to_mysql_servers_and_replication_hostgroups(const vector<tuple<string, int, int>>& new_servers);

	void update_group_replication_set_offline(char *_hostname, int _port, int _writer_hostgroup, char *error);
	void update_group_replication_set_read_only(char *_hostname, int _port, int _writer_hostgroup, char *error);
	void update_group_replication_set_writer(char *_hostname, int _port, int _writer_hostgroup);
	/**
	 * @brief Tries to add a new server found during GR autodiscovery to the supplied hostgroup.
	 * @details For adding the new server, several actions are performed:
	 *  1. Lookup the target server in the corresponding MyHGC for the supplied hostgroup.
	 *  2. If server is found, and it's status isn't 'OFFLINE_HARD' do nothing. Otherwise:
	 *      - If server is found as 'OFFLINE_HARD', reset the internal values corresponding to
	 *        'servers_defaults' values to '-1', update the defaulted values to the ones in its 'MyHGC', lastly
	 *        re-enable the server and log the action.
	 *      - If server isn't found, create it in the corresponding reader hostgroup of the supplied writer
	 *        hostgroup, setting all 'servers_defaults' params as '-1', log the action.
	 *      - After any of the two previous actions, always regenerate servers data structures.
	 *
	 *  NOTE: Server data structures regeneration requires:
	 *   1. Purging the 'mysql_servers_table' (Lazy removal of 'OFFLINE_HARD' servers.)
	 *   2. Regenerate the actual 'myhgm::mysql_servers' table from memory structures.
	 *   3. Update the 'mysql_servers' resultset used for monitoring. This resultset is used for general
	 *      monitoring actions like 'ping', 'connect'.
	 *   4. Regenerate the specific resultset for 'Group Replication' monitoring. This resultset is the way to
	 *      communicate back to the main monitoring thread that servers config has changed, and a new thread
	 *      shall be created with the new servers config. This same principle is used for Aurora.
	 *
	 * @param _host Server address.
	 * @param _port Server port.
	 * @param _wr_hg Writer hostgroup of the cluster being monitored. Autodiscovered servers are always added
	 *   to the reader hostgroup by default, later monitoring actions will re-position the server is required.
	 */
	void update_group_replication_add_autodiscovered(const std::string& _host, int _port, int _wr_hg);
	void converge_group_replication_config(int _writer_hostgroup);
	/**
	 * @brief Set the supplied server as SHUNNED, this function shall be called
	 *   to 'SHUNNED' those servers which replication lag is bigger than:
	 *     - `mysql_thread___monitor_groupreplication_max_transactions_behind_count`
	 *
	 * @details The function automatically handles the appropriate operation to
	 *   perform on the supplied server, based on the supplied 'enable' flag and
	 *   in 'monitor_groupreplication_max_transaction_behind_for_read_only'
	 *   variable. In case the value of the variable is:
	 *
	 *     * '0' or '2': It's required to search the writer hostgroup for
	 *       finding the supplied server.
	 *     * '1' or '2': It's required to search the reader hostgroup for
	 *       finding the supplied server.
	 *
	 * @param _hid The writer hostgroup.
	 * @param address The server address.
	 * @param port The server port.
	 * @param lag_counts The computed lag for the sever.
	 * @param read_only Boolean specifying the read_only flag value of the server.
	 * @param enable Boolean specifying if the server needs to be disabled / enabled,
	 *   'true' for enabling the server if it's 'SHUNNED', 'false' for disabling it.
	 */
	void group_replication_lag_action(int _hid, char *address, unsigned int port, int lag_counts, bool read_only, bool enable);
	void update_galera_set_offline(char *_hostname, int _port, int _writer_hostgroup, char *error, bool soft=false);
	void update_galera_set_read_only(char *_hostname, int _port, int _writer_hostgroup, char *error);
	void update_galera_set_writer(char *_hostname, int _port, int _writer_hostgroup);
	void converge_galera_config(int _writer_hostgroup);

	// FIXME : add action functions for AWS Aurora
	//void aws_aurora_replication_lag_action(int _whid, int _rhid, char *address, unsigned int port, float current_replication_lag, bool enable, bool verbose=true);
	//bool aws_aurora_replication_lag_action(int _whid, int _rhid, char *address, unsigned int port, unsigned int current_replication_lag_us, bool enable, bool is_writer, bool verbose=true);
	//void update_aws_aurora_set_writer(int _whid, int _rhid, char *address, unsigned int port, bool verbose=true);
	//void update_aws_aurora_set_reader(int _whid, int _rhid, char *_hostname, int _port);
	/**
	 * @brief Publishes the lag estimates from an Aurora monitor poll to query routing.
	 * @param writer_hg The cluster's writer hostgroup.
	 * @param reader_hg The cluster's reader hostgroup.
	 * @param domain_name The domain used by the monitor poll.
	 * @param host_statuses The instances and estimates from the poll.
	 */
	void update_aws_aurora_lag(unsigned int writer_hg, unsigned int reader_hg, const std::string& domain_name,
		const std::vector<AWS_Aurora_replica_host_status_entry*>& host_statuses);
	bool aws_aurora_replication_lag_action(int _whid, int _rhid, char *server_id, unsigned int current_replication_lag_ms, bool enable, bool is_writer, uint64_t valid_until_ms, bool verbose=true);
	void update_aws_aurora_set_writer(int _whid, int _rhid, char *server_id, bool inventory_managed, bool verbose=true);
	void update_aws_aurora_set_reader(int _whid, int _rhid, char *server_id, bool inventory_managed);
	/**
	 * @brief Updates the resultset and corresponding checksum used by Monitor for AWS Aurora.
	 * @details This is required to be called when:
	 *   - The 'mysql_aws_aurora_hostgroups' table is regenerated (via 'commit').
	 *   - When new servers are discovered, and created in already monitored Aurora clusters.
	 *
	 *   The resultset holds the servers that are present in 'mysql_servers' table, and share hostgroups with
	 *   the **active** clusters specified in 'mysql_aws_aurora_hostgroups'. See query
	 *   'SELECT_AWS_AURORA_SERVERS_FOR_MONITOR'.
	 * @param lock Wether if both 'AWS_Aurora_Info_mutex' and 'MySQL_Monitor::aws_aurora_mutex' mutexes should
	 *   be taken or not.
	 */
	void update_aws_aurora_hosts_monitor_resultset(bool lock=true);
	/**
	 * @brief Rebuilds the AWS RDS BGD monitor's host resultset.
	 *
	 * @details Rebuilds `GloMyMon->AWS_RDS_BGD_Hosts_resultset` and publishes both the full BGD hosts
	 *   checksum and one checksum per writer hostgroup.
	 */
	void update_aws_rds_bgd_hosts_monitor_resultset();
	/**
	 * @brief Auto-generate a runtime `mysql_aws_rds_bgd_hostgroups` entry for a server's writer hostgroup.
	 *
	 * @details Called when the read_only monitor detects a blue/green deployment. The writer/reader
	 *   hostgroups are derived from the server's `hostgroup_server_mapping`. Green hostgroups are
	 *   stored NULL with `auto_generated=1`. Idempotent.
	 *
	 * @param hostname    Hostname of the server that exposed the blue/green topology.
	 * @param port        Port of the server.
	 *
	 * @return true if a new entry was added; false otherwise.
	 */
	bool add_aws_rds_bgd_hostgroup_entry(const std::string& hostname, int port);

	SQLite3_result * get_stats_mysql_gtid_executed();
	void generate_mysql_gtid_executed_tables();
	bool gtid_exists(MySrvC *mysrvc, char * gtid_uuid, uint64_t gtid_trxid);
	bool update_gtid_from_ok(MySrvC* mysrvc, const char* gtid);

	SQLite3_result *SQL3_Get_ConnPool_Stats();
	void increase_reset_counter();

	void add_mysql_errors(int hostgroup, char *hostname, int port, char *username, char *address, char *schemaname, int err_no, char *last_error);
	SQLite3_result *get_mysql_errors(bool);

	void shutdown();
	void unshun_server_all_hostgroups(const char * address, uint16_t port, time_t t, int max_wait_sec, unsigned int *skip_hid);
	MySrvC* find_server_in_hg(unsigned int _hid, const std::string& addr, int port);

	MySQLServers_SslParams * get_Server_SSL_Params(char *hostname, int port, char *username);

private:
	SQLite3_result* dump_table_mysql_locked(const string&);
	bool commit_locked(
		const peer_runtime_mysql_servers_t& peer_runtime_mysql_servers,
		const peer_mysql_servers_v2_t& peer_mysql_servers_v2,
		bool only_commit_runtime_mysql_servers, bool update_version,
		const std::vector<uint32_t>& retained_hostgroups = {},
		const char* reload_source = "configured");
	void finish_commit(unsigned long long started_at, bool acquire_lock = true);
	GTID_Server_Data* get_or_create_gtid_server_data(MySrvC* server, const std::string& endpoint);
	void start_gtid_reader_if_needed(MySrvC* server, GTID_Server_Data* gtid_data);
	/**
	 * @brief Rebuilds 'hostgroup_server_mapping' when its inputs changed.
	 * @param commit_context true when called while installing configuration (commit or an
	 *   equivalent table regeneration that refreshed 'table_resultset_checksum'). Only then may the
	 *   'hgsm_*_checksum' members be advanced to the configuration checksums. Monitor actions
	 *   ('read_only_action_v2') pass false: they rebuild only for discovery claim changes and
	 *   leave 'hgsm_*_checksum' untouched, because those actions store the runtime checksum there as
	 *   the signal that runtime diverged from configuration and the next commit must rebuild.
	 */
	bool update_hostgroup_manager_mappings(bool commit_context = true);
	uint64_t get_mysql_servers_checksum(SQLite3_result* runtime_mysql_servers = nullptr);
	uint64_t get_mysql_servers_v2_checksum(SQLite3_result* incoming_mysql_servers_v2 = nullptr);
};


#endif /* PROXYSQL_MYSQL_HOSTGROUPS_MANAGER_H */
