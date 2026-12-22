#ifndef PROXYSQL_ADMIN_H
#define PROXYSQL_ADMIN_H

#include "prometheus/exposer.h"
#include "prometheus/counter.h"
#include "prometheus/gauge.h"

//#include "query_processor.h"
#include "proxy_defines.h"
#include "proxysql.h"
#include "cpp.h"
#include <tuple>
#include <vector>
#include <array>
#ifdef PROXYSQL40
#include <atomic>
#endif /* PROXYSQL40 */
#include <limits>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <string>

// Forward declaration: the REST server header itself pulls in proxysql.h,
// which reaches this header through cpp.h. Including it here creates a
// circular include where AdminRestApiServer's type is not yet declared.
class ProxySQL_RESTAPI_Server;

#include "ProxySQL_Plugin.h"

#include "proxysql_typedefs.h"
#include "query_digest_topk.h"

/**
 * @brief Queue a REST API listener reload on the REST lifecycle worker.
 *
 * TLS reloads can originate from an active REST handler (for example a /sync
 * script that runs PROXYSQL RELOAD TLS). Restarting the listener from that
 * call stack would wait for the very callback that is blocked on the admin
 * reply. The dedicated REST listener lifecycle worker consumes this request
 * off the admin command's call stack; it does not guarantee that reconfiguration
 * has completed when the SQL reply is returned.
 */
void ProxySQL_request_restapi_reload();

#define PROCESSLIST_MAX_QUERY_LEN_DEFAULT    (2 * 1024 * 1024)  //  2 MiB
#define PROCESSLIST_MAX_QUERY_LEN_MIN        (1 * 1024)         //  1 KiB
#define PROCESSLIST_MAX_QUERY_LEN_MAX       (32 * 1024 * 1024)  // 32 MiB

typedef struct { uint32_t hash; uint32_t key; } t_symstruct;
class ProxySQL_Config;
class ProxySQL_Restapi;

enum SERVER_TYPE {
	SERVER_TYPE_MYSQL,
	SERVER_TYPE_PGSQL
#ifdef PROXYSQL40
};

enum admin_ro_mode_t {
	ADMIN_RO_MODE_AUTO = 0,      // read-only iff this node is a cluster follower (leader election)
	ADMIN_RO_MODE_FORCED_RO = 1, // operator-forced read-only (PROXYSQL READONLY)
	ADMIN_RO_MODE_FORCED_RW = 2, // operator-forced read-write (PROXYSQL READWRITE)
#endif /* PROXYSQL40 */
};

class Scheduler_Row {
	public:
	unsigned int id;
	bool is_active;
	unsigned int interval_ms;
	unsigned long long last;
	unsigned long long next;
	char *filename;
	char **args;
	char *comment;
	Scheduler_Row(unsigned int _id, bool _is_active, unsigned int _in, char *_f, char *a1, char *a2, char *a3, char *a4, char *a5, char *_comment);
	~Scheduler_Row();
};

class ProxySQL_External_Scheduler {
	private:
	unsigned long long next_run;
	public:
	unsigned int last_version;
	unsigned int version;
#ifdef PA_PTHREAD_MUTEX
	pthread_rwlock_t rwlock;
#else
	rwlock_t rwlock;
#endif
	std::vector<Scheduler_Row *> Scheduler_Rows;
	ProxySQL_External_Scheduler();
	~ProxySQL_External_Scheduler();
	unsigned long long run_once();
	void update_table(SQLite3_result *result);
};

struct p_admin_counter {
	enum metric : uint8_t {
		uptime = 0,
		jemalloc_allocated,
		SIZE_
	};
};

struct p_admin_gauge {
	enum metric : uint8_t {
		// memory metrics
		connpool_memory_bytes = 0,
		sqlite3_memory_bytes,
		jemalloc_resident,
		jemalloc_active,
		jemalloc_mapped,
		jemalloc_metadata,
		jemalloc_retained,
		query_digest_memory_bytes,
		auth_memory_bytes,
		mysql_query_rules_memory_bytes,
		mysql_firewall_users_table,
		mysql_firewall_users_config,
		mysql_firewall_rules_table,
		mysql_firewall_rules_config,
		stack_memory_mysql_threads,
		stack_memory_admin_threads,
		stack_memory_cluster_threads,
		prepare_stmt_metadata_memory_bytes,
		prepare_stmt_backend_memory_bytes,
		// stmt metrics
		stmt_client_active_total,
		stmt_client_active_unique,
		stmt_server_active_total,
		stmt_server_active_unique,
		stmt_max_stmt_id,
		stmt_cached,
		fds_in_use,
		version_info,
		mysql_listener_paused,
		pgsql_listener_paused,
		SIZE_
	};
};

struct p_admin_dyn_counter {
	enum metric : uint8_t {
		SIZE_
	};
};

struct p_admin_dyn_gauge {
	enum metric : uint8_t {
		proxysql_servers_clients_status_last_seen_at = 0,
		SIZE_
	};
};

struct admin_metrics_map_idx {
	enum index {
		counters = 0,
		gauges,
		dyn_counters,
		dyn_gauges
	};
};

#ifndef PROXYSQL40
/**
 * @brief Holds the retrieved info from the bootstrapping server.
 * @details Used during ProxySQL_Admin initialization.
 */
struct bootstrap_info_t {
	uint32_t server_language;
	std::string server_version;
	MYSQL_RES* servers;
	MYSQL_RES* users;
	std::string mon_user;
	std::string mon_pass;
	bool rand_gen_user;

	~bootstrap_info_t();
};
#else
struct bootstrap_info_t {};
#endif /* PROXYSQL40 */

/**
 * Atomically replaces mysql_users with users returned by the bootstrap query.
 * MySQL field lengths are preserved when binding values to SQLite.
 */
bool import_bootstrap_users(SQLite3DB* db, MYSQL_RES* users, std::string& error);
/// Whether the statement a client sent to the Admin interface is a PRAGMA (see Admin_Handler.cpp).
bool admin_statement_is_pragma(const char* query);

// ProxySQL_Admin shared variables
extern int admin__web_verbosity;

struct incoming_servers_t {
	SQLite3_result* incoming_mysql_servers_v2 = NULL;
	SQLite3_result* incoming_replication_hostgroups = NULL;
	SQLite3_result* incoming_group_replication_hostgroups = NULL;
	SQLite3_result* incoming_galera_hostgroups = NULL;
	SQLite3_result* incoming_aurora_hostgroups = NULL;
	SQLite3_result* incoming_hostgroup_attributes = NULL;
	SQLite3_result* incoming_mysql_servers_ssl_params = NULL;
	SQLite3_result* incoming_aws_rds_bgd_hostgroups = NULL;
	SQLite3_result* runtime_mysql_servers = NULL;

	incoming_servers_t();
	incoming_servers_t(SQLite3_result*, SQLite3_result*, SQLite3_result*, SQLite3_result*, SQLite3_result*, SQLite3_result*, SQLite3_result*, SQLite3_result*, SQLite3_result*);
};

// Separate structs for runtime mysql server and mysql server v2 to avoid human error
struct runtime_mysql_servers_checksum_t {
	std::string value;
	time_t epoch;

	runtime_mysql_servers_checksum_t();
	runtime_mysql_servers_checksum_t(const std::string& value, time_t epoch);
};

struct mysql_servers_v2_checksum_t {
	std::string value;
	time_t epoch;

	mysql_servers_v2_checksum_t();
	mysql_servers_v2_checksum_t(const std::string& value, time_t epoch);
};
//

struct peer_runtime_mysql_servers_t {
	SQLite3_result* resultset { nullptr };
	runtime_mysql_servers_checksum_t checksum {};

	peer_runtime_mysql_servers_t();
	peer_runtime_mysql_servers_t(SQLite3_result*, const runtime_mysql_servers_checksum_t&);
};

#ifdef PROXYSQL40
struct ProxySQL_PluginMysqlConfigPlan;
struct ProxySQL_PluginMysqlConfigResult;
#endif

struct peer_mysql_servers_v2_t {
	SQLite3_result* resultset { nullptr };
	mysql_servers_v2_checksum_t checksum {};

	peer_mysql_servers_v2_t();
	peer_mysql_servers_v2_t(SQLite3_result*, const mysql_servers_v2_checksum_t&);
};


struct incoming_pgsql_servers_t {
	SQLite3_result* incoming_pgsql_servers_v2 = NULL;
	SQLite3_result* incoming_replication_hostgroups = NULL;
	SQLite3_result* incoming_hostgroup_attributes = NULL;
	SQLite3_result* incoming_pgsql_servers_ssl_params = NULL;
	SQLite3_result* runtime_pgsql_servers = NULL;

	incoming_pgsql_servers_t();
	incoming_pgsql_servers_t(SQLite3_result*, SQLite3_result*, SQLite3_result*, SQLite3_result*, SQLite3_result*);
};

// Separate structs for runtime pgsql server and pgsql server v2 to avoid human error
struct runtime_pgsql_servers_checksum_t {
	std::string value;
	time_t epoch;

	runtime_pgsql_servers_checksum_t();
	runtime_pgsql_servers_checksum_t(const std::string& value, time_t epoch);
};

struct pgsql_servers_v2_checksum_t {
	std::string value;
	time_t epoch;

	pgsql_servers_v2_checksum_t();
	pgsql_servers_v2_checksum_t(const std::string& value, time_t epoch);
};
//

struct peer_runtime_pgsql_servers_t {
	SQLite3_result* resultset{ nullptr };
	runtime_pgsql_servers_checksum_t checksum{};

	peer_runtime_pgsql_servers_t();
	peer_runtime_pgsql_servers_t(SQLite3_result*, const runtime_pgsql_servers_checksum_t&);
};

struct peer_pgsql_servers_v2_t {
	SQLite3_result* resultset{ nullptr };
	pgsql_servers_v2_checksum_t checksum{};

	peer_pgsql_servers_v2_t();
	peer_pgsql_servers_v2_t(SQLite3_result*, const pgsql_servers_v2_checksum_t&);
};

/**
 * @brief Sort keys supported by in-memory processlist queries.
 *
 * These keys are intentionally limited to fields that are available for both
 * MySQL and PgSQL processlist rows so callers can use a single contract.
 */
enum class processlist_sort_by_t {
	none,       ///< Keep producer order (no explicit sorting).
	time_ms,    ///< Sort by session runtime in milliseconds.
	session_id, ///< Sort by ProxySQL session id.
	username,   ///< Sort by authenticated username.
	hostgroup,  ///< Sort by current hostgroup id.
	command     ///< Sort by command/status text.
};

/**
 * @brief Typed filtering, ordering, and pagination options for processlist.
 *
 * The options are consumed by `MySQL_Threads_Handler::SQL3_Processlist()` and
 * `PgSQL_Threads_Handler::SQL3_Processlist()` to query live in-memory session
 * state without going through runtime-populated `stats_*_processlist` tables.
 *
 * All string filters are exact matches unless noted otherwise.
 */
struct processlist_query_options_t {
	bool enabled {false};                   ///< Enables query-options processing.
	std::string username {};                ///< Optional exact username filter.
	std::string database {};                ///< Optional exact schema/database filter.
	int hostgroup {-1};                     ///< Optional hostgroup filter (`-1` disables).
	std::string command {};                 ///< Optional exact command/status filter.
	int min_time_ms {-1};                   ///< Optional minimum runtime (`-1` disables).
	bool has_session_id {false};            ///< Whether @ref session_id is active.
	uint32_t session_id {0};                ///< Optional exact session identifier.
	std::string match_info {};              ///< Optional substring filter on `info`.
	bool info_case_sensitive {false};       ///< Case sensitivity mode for @ref match_info.
	processlist_sort_by_t sort_by {processlist_sort_by_t::none}; ///< Optional primary sort key.
	bool sort_desc {true};                  ///< Sort direction for @ref sort_by.
	bool disable_pagination {false};        ///< If true, ignore @ref limit and @ref offset.
	uint32_t limit {std::numeric_limits<uint32_t>::max()}; ///< Page size (defaults to no limit).
	uint32_t offset {0};                    ///< Number of rows to skip before page.
};

/**
 * @brief Processlist extraction configuration.
 *
 * This structure combines legacy processlist rendering controls
 * (`show_extended`, `max_query_length`) with optional query-time filters,
 * ordering, and pagination in @ref query_options.
 */
struct processlist_config_t {
#ifdef IDLE_THREADS
	bool show_idle_session;
#endif
	int show_extended;
	int max_query_length;
	processlist_query_options_t query_options {};
};

/**
 * @brief Refresh all module metrics in the global Prometheus registry.
 *
 * Calls p_update_metrics() on every ProxySQL module so that gauges and
 * counters reflect the current state before the registry is collected.
 */
void update_modules_metrics();

struct FlushVariableStats {
	int records  = 0;
	int updated  = 0;
	int rejected = 0;
	int unknown  = 0;
};

class ProxySQL_Admin {
	friend class TestDiskUpgrade;
	private:
	volatile int main_shutdown;

	std::vector<table_def_t *> *tables_defs_admin;
	std::vector<table_def_t *> *tables_defs_stats;
	std::vector<table_def_t *> *tables_defs_config;

	pthread_t admin_thr;

	int main_poll_nfds;
	struct pollfd *main_poll_fds;
	int *main_callback_func;
	bool admin_threads_shutdown;

	bool registered_prometheus_collectable;

#ifdef PA_PTHREAD_MUTEX
	pthread_rwlock_t rwlock;
#else
	rwlock_t rwlock;
#endif

#ifdef PA_PTHREAD_MUTEX
	pthread_mutex_t mysql_servers_lock;
#else
	rwlock_t mysql_servers_rwlock;
#endif

#ifdef PA_PTHREAD_MUTEX
	pthread_mutex_t pgsql_servers_lock;
#else
	rwlock_t pgsql_servers_rwlock;
#endif

	prometheus::SerialExposer serial_exposer;

#ifdef PROXYSQL40
	std::atomic<int> ro_mode { ADMIN_RO_MODE_AUTO };
	std::atomic<bool> cluster_follower { false };

#endif /* PROXYSQL40 */
	std::mutex proxysql_servers_mutex;

	void wrlock();
	void wrunlock();

	void restapi_worker_loop();
	void apply_restapi_config(bool force_tls_reload);
	static void * restapi_worker_main(void *arg);
	struct RestapiWorkerSettings {
		bool valid { false };
		int port { 0 };
		bool enabled { false };
		bool use_ssl { false };
		bool verify_client { false };
		std::string interface_name {};
		std::string ca_config {};
	};
	RestapiWorkerSettings restapi_worker_applied {};
	pthread_t restapi_worker_thread {};
	bool restapi_worker_started { false };
	std::mutex restapi_queue_mutex;
	std::condition_variable restapi_queue_cv;
	bool restapi_queue_pending { false };
	bool restapi_queue_force_tls { false };
	bool restapi_queue_stop { false };

	struct {
		char *admin_credentials;
		char *stats_credentials;
		int refresh_interval;
		char *mysql_ifaces;
		char *pgsql_ifaces;
		char *telnet_admin_ifaces;
		char *telnet_stats_ifaces;
		bool admin_read_only;
//		bool hash_passwords;
		bool vacuum_stats;
		char * admin_version;
		char * cluster_username;
		char * cluster_password;
		int cluster_check_interval_ms;
#ifdef PROXYSQL40
		bool cluster_leader_election;
		int cluster_leader_node_timeout_ms;
		int cluster_leader_grace_ms;
#endif /* PROXYSQL40 */
		int cluster_check_status_frequency;
		int cluster_mysql_query_rules_diffs_before_sync;
		int cluster_mysql_servers_diffs_before_sync;
		int cluster_mysql_users_diffs_before_sync;
		int cluster_proxysql_servers_diffs_before_sync;
		int cluster_mysql_variables_diffs_before_sync;
		int cluster_admin_variables_diffs_before_sync;
		int cluster_ldap_variables_diffs_before_sync;
		int cluster_pgsql_variables_diffs_before_sync;
		int cluster_pgsql_query_rules_diffs_before_sync;
		int cluster_pgsql_servers_diffs_before_sync;
		int cluster_pgsql_users_diffs_before_sync;
		int cluster_mysql_servers_sync_algorithm;
		bool cluster_mysql_query_rules_save_to_disk;
		bool cluster_mysql_servers_save_to_disk;
		bool cluster_mysql_users_save_to_disk;
		bool cluster_proxysql_servers_save_to_disk;
		bool cluster_mysql_variables_save_to_disk;
		bool cluster_admin_variables_save_to_disk;
		bool cluster_ldap_variables_save_to_disk;
		bool cluster_pgsql_variables_save_to_disk;
		bool cluster_pgsql_query_rules_save_to_disk;
		bool cluster_pgsql_servers_save_to_disk;
		bool cluster_pgsql_users_save_to_disk;
		int stats_mysql_connection_pool;
		int stats_mysql_connections;
		int stats_mysql_query_cache;
		int stats_mysql_query_digest_to_disk;
		int stats_mysql_eventslog_sync_buffer_to_disk;
		/** @brief Periodic disk sync interval (seconds) for PostgreSQL eventslog buffer. */
		int stats_pgsql_eventslog_sync_buffer_to_disk;
		int stats_system_cpu;
		int stats_system_memory;
		bool restapi_enabled;
		bool restapi_enabled_old;
		int restapi_port;
		int restapi_port_old;
		bool restapi_use_ssl;
		bool restapi_ssl_verify_client;
		char* restapi_interface;
		char* restapi_ssl_ca;
		bool web_enabled;
		bool web_enabled_old;
		int web_verbosity;
		int web_port;
		int web_port_old;
		int p_memory_metrics_interval;
#ifdef PROXYSQL31
		/**
		 * @brief Entry count growth, in percent, of a query digest map that triggers a new scan when the
		 *   digest memory metrics are collected (#6673). 0 scans on every collection.
		 */
		int stats_query_digest_memory_refresh_pct;
#endif
#ifdef DEBUG
		bool debug;
#endif /* DEBUG */
		int coredump_generation_interval_ms;
		int coredump_generation_threshold;
		/**
		 * @brief Path to the SSL/TLS key log file for decrypting traffic
		 *
		 * When set, ProxySQL writes TLS secrets to this file in NSS Key Log Format.
		 * This allows tools like Wireshark to decrypt SSL/TLS traffic for debugging.
		 *
		 * Format: "<Label> <ClientRandom> <Secret>\n"
		 *
		 * Path handling:
		 * - Absolute path: used as-is (e.g., "/var/log/proxysql/keylog.txt")
		 * - Relative path: resolved relative to ProxySQL data directory
		 * - Empty string (""): disables key logging (default)
		 *
		 * Security: This file contains cryptographic secrets that can decrypt
		 * all TLS traffic. Access must be tightly restricted. Only enable for debugging.
		 *
		 * @see https://wiki.wireshark.org/TLS#TLS_Decryption
		 * @see https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/Key_Log_Format
		 */
		char* ssl_keylog_file;
		/**
		 *   Processlist configurations are owned by MySQL/PgSQL Threads_Handlers.
		 *   At runtime, ProxySQL_Admin keeps a copy of those variables and uses them
		 *   for collecting stats.
		 */
		processlist_config_t mysql_processlist;
		processlist_config_t pgsql_processlist;
	} variables;

	unsigned long long last_p_memory_metrics_ts;

	struct {
		std::array<prometheus::Counter*, p_admin_counter::SIZE_> p_counter_array {};
		std::array<prometheus::Gauge*, p_admin_gauge::SIZE_> p_gauge_array {};
		std::array<prometheus::Family<prometheus::Gauge>*, p_admin_dyn_gauge::SIZE_> p_dyn_gauge_array {};

		std::map<std::string, prometheus::Gauge*> p_proxysql_servers_clients_status_map {};
	} metrics;

	ProxySQL_External_Scheduler *scheduler;

	void dump_mysql_collations();
	void dump_ssl_ciphers();
	void insert_into_tables_defs(std::vector<table_def_t *> *, const char *table_name, const char *table_def);
	void drop_tables_defs(std::vector<table_def_t *> *tables_defs);
	bool check_and_build_standard_tables(SQLite3DB *db, std::vector<table_def_t *> *tables_defs);
#ifdef PROXYSQL40
	bool restore_plugin_config_runtime_state();
#endif

#ifdef DEBUG
	void flush_debug_levels_runtime_to_database(SQLite3DB *db, bool replace);
	int flush_debug_levels_database_to_runtime(SQLite3DB *db);
	void flush_debug_filters_runtime_to_database(SQLite3DB *db);
	void flush_debug_filters_database_to_runtime(SQLite3DB *db);
#endif /* DEBUG */

	// Coredump Filters
	void dump_coredump_filter_values_table();
	bool flush_coredump_filters_database_to_runtime(SQLite3DB *db);

//	void __insert_or_ignore_maintable_select_disktable(); // commented in 2.3
	void __insert_or_replace_maintable_select_disktable();
//	void __delete_disktable(); // commented in 2.3 , unused
	void __insert_or_replace_disktable_select_maintable();
	void __attach_db(SQLite3DB *db1, SQLite3DB *db2, char *alias);

	/**
	 * @brief Loads to runtime either supplied users via params or users in 'mysql_users' table.
	 * @details If the 'usertype' and 'user' parameters are supplied, it loads the target user to runtime. If
	 *  'user' parameter is not supplied, and 'resulset' param is, it loads the users contained in this
	 *  resultset. If both these params are 'nullptr' current contents of 'mysql_users' table are load to
	 *  runtime. Param 'usertype' is ignored when 'resultset' param is supplied. It always return a
	 *  'SQLite3_result*' with the users that have been loaded to runtime.
	 *
	 *  NOTE: The returned resultset doesn't contains duplicated rows for the 'frontend'/'backend' users,
	 *  instead, contains a single row for representing both. This is by design, and the checksum computation
	 *  in the received end should take this into account.
	 *
	 * @param usertype The target usertype supplied in param 'user' to 'load to runtime'.
	 * @param user The username of the user to LOAD TO RUNTIME.
	 * @param resultset If supplied, must contain all the users to be 'load to runtime'. Typically the
	 *  parameter supplied here is the resultset of query 'CLUSTER_QUERY_MYSQL_USERS'.
	 *
	 * @return A 'SQLite3_result*' containing all the users that have been 'loaded to runtime'. When
	 *  param 'resultset' is supplied, it will match it's value, otherwise it will be a locally created
	 *  'SQLite3_result*' that should be freed.
	 */
	template<enum SERVER_TYPE>
	SQLite3_result* __add_active_users(enum cred_username_type usertype, char *user=NULL, SQLite3_result* resultset = nullptr);
	template<enum SERVER_TYPE>
	void __delete_inactive_users(enum cred_username_type usertype);
	template<enum SERVER_TYPE>
	void add_admin_users();
	bool __refresh_users(std::unique_ptr<SQLite3_result>&& all_users = nullptr,
		const std::string& checksum = "", const time_t epoch = 0,
		std::string* atomic_error = nullptr
#ifdef PROXYSQL40
		, const ProxySQL_PluginMysqlUsersChecksumSnapshot* exact_checksum = nullptr
#endif
	);
	void __add_active_users_ldap();

	void flush_mysql_variables___runtime_to_database(SQLite3DB *db, bool replace, bool del, bool onlyifempty, bool runtime=false, bool use_lock=true);
	FlushVariableStats flush_mysql_variables___database_to_runtime(SQLite3DB *db, bool replace, const std::string& checksum = "", const time_t epoch = 0);

	void flush_GENERIC_variables__checksum__database_to_runtime(const std::string& modname, const std::string& checksum, const time_t epoch);
	bool flush_GENERIC_variables__retrieve__database_to_runtime(const std::string& modname, char* &error, int& cols, int& affected_rows, SQLite3_result* &resultset);
	void flush_mysql_variables___runtime_to_database_unlocked(SQLite3DB *db, bool replace, bool del, bool onlyifempty, bool runtime);
	/**
	 * @brief Apply generic variables from a result set and report per-row statistics.
	 * @param accepted_variables Optional output containing only names successfully applied by this generic pass.
	 */
	FlushVariableStats flush_GENERIC_variables__process__database_to_runtime(
		const std::string& modname, SQLite3DB *db, SQLite3_result* resultset,
		const bool& lock, const bool& replace,
		const std::unordered_set<std::string>& variables_read_only,
		const std::unordered_set<std::string>& variables_to_delete_silently,
		const std::unordered_set<std::string>& variables_deprecated,
		const std::unordered_set<std::string>& variables_special_values,
		std::function<void(const std::string&, const char *, SQLite3DB *)> special_variable_action = nullptr,
		std::unordered_set<std::string>* accepted_variables = nullptr
	);

	char **get_variables_list();
	bool set_variable(char *name, char *value, bool lock = true);
	FlushVariableStats flush_admin_variables___database_to_runtime(SQLite3DB *db, bool replace, const std::string& checksum = "", const time_t epoch = 0, bool lock = true);
	void flush_admin_variables___runtime_to_database(SQLite3DB *db, bool replace, bool del, bool onlyifempty, bool runtime=false);
	void disk_upgrade_mysql_query_rules();
	void disk_upgrade_mysql_servers();
	void disk_upgrade_mysql_users();
	void disk_upgrade_scheduler();
	void disk_upgrade_rest_api_routes();
	void disk_upgrade_pgsql_replication_hostgroups();

#ifdef DEBUG
	template<enum SERVER_TYPE>
	void add_credentials(char *type, char *credentials, int hostgroup_id);
	template<enum SERVER_TYPE>
	void delete_credentials(char *type, char *credentials);
#else
	template<enum SERVER_TYPE>
	void add_credentials(char *credentials, int hostgroup_id);
	template<enum SERVER_TYPE>
	void delete_credentials(char *credentials);
#endif /* DEBUG */

#ifdef PROXYSQLCLICKHOUSE
	// ClickHouse
	void __refresh_clickhouse_users();
	void __add_active_clickhouse_users(char *user=NULL);
	void __delete_inactive_clickhouse_users();
	void flush_clickhouse_variables___runtime_to_database(SQLite3DB *db, bool replace, bool del, bool onlyifempty, bool runtime=false);
	FlushVariableStats flush_clickhouse_variables___database_to_runtime(SQLite3DB *db, bool replace);
#endif /* PROXYSQLCLICKHOUSE */

	// PostgreSQL
	void __refresh_pgsql_users(std::unique_ptr<SQLite3_result>&& pgsql_users_resultset = nullptr, const std::string& checksum = "", const time_t epoch = 0);
	void __refresh_pgsql_users(std::unique_ptr<SQLite3_result>&&, const std::string&, time_t,
		bool local_snapshot);
	//void __add_active_pgsql_users(char* user = NULL);
	//void __delete_inactive_pgsql_users();
	void flush_pgsql_variables___runtime_to_database(SQLite3DB* db, bool replace, bool del, bool onlyifempty, bool runtime = false, bool use_lock = true);
	FlushVariableStats flush_pgsql_variables___database_to_runtime(SQLite3DB* db, bool replace, const std::string& checksum = "", const time_t epoch = 0);
	//

	void flush_sqliteserver_variables___runtime_to_database(SQLite3DB *db, bool replace, bool del, bool onlyifempty, bool runtime=false);
	FlushVariableStats flush_sqliteserver_variables___database_to_runtime(SQLite3DB *db, bool replace);

	// LDAP
	void flush_ldap_variables___runtime_to_database(SQLite3DB *db, bool replace, bool del, bool onlyifempty, bool runtime=false);
	FlushVariableStats flush_ldap_variables___database_to_runtime(SQLite3DB *db, bool replace, const std::string& checksum = "", const time_t epoch = 0);

	public:
	/**
	 * @brief Mutex taken by 'ProxySQL_Admin::admin_session_handler'. It's used prevent multiple
	 *   ProxySQL_Admin 'sessions' from running in parallel, or for preventing collisions between
	 *   modules performing operations over the internal SQLite database and 'ProxySQL_Admin' sessions.
	 */
	pthread_mutex_t sql_query_global_mutex;
	struct {
		void *opt;
		void **re;
	} match_regexes;
	struct {
		bool checksum_mysql_query_rules;
		bool checksum_mysql_servers;
		bool checksum_mysql_users;
		bool checksum_mysql_variables;
		bool checksum_admin_variables;
		bool checksum_ldap_variables;
		bool checksum_pgsql_query_rules;
		bool checksum_pgsql_servers;
		bool checksum_pgsql_users;
		bool checksum_pgsql_variables;
	} checksum_variables;
	template<enum SERVER_TYPE pt>
	void public_add_active_users(enum cred_username_type usertype, char *user=NULL) {
		__add_active_users<pt>(usertype, user);
	}
	// @brief True if all ProxySQL modules have been already started. End of 'phase3'.
	bool all_modules_started;
	ProxySQL_Admin();
	~ProxySQL_Admin();
	// Null until init(): callers such as get_mysql_servers_v2() test
	// `GloAdmin->admindb` before use, which requires a defined value.
	SQLite3DB *admindb {nullptr};	// in memory
	SQLite3DB *statsdb {nullptr};	// in memory
	SQLite3DB *statsdb_reader {nullptr}; // Stats text queries, isolated from refresh writes
	SQLite3DB *configdb {nullptr}; // on disk
	SQLite3DB *monitordb {nullptr};	// in memory
	SQLite3DB *statsdb_disk {nullptr}; // on disk
#ifdef DEBUG
	SQLite3DB *debugdb_disk {nullptr}; // on disk for debug
	int debug_output;
#endif
	int pipefd[2];
	void print_version();
	/**
	 * @brief Initializes the module.
	 * @details Bootstrap info is only used for 'bootstrap mode', i.e. if 'GloVars.global.gr_bootstrap_mode'
	 *   is detected to be 'true'.
	 * @param bootstrap_info Info used to create default config during initialization in bootstrap mode.
	 * @return Always true.
	 */
	bool init(const bootstrap_info_t& bootstrap_info);
	void init_ldap();
	/** @brief Initializes the HTTP server. For safety should be called after 'phase3'. */
	void init_http_server();
	/**
	 * @brief Loads the HTTP server config to runtime if all modules are ready, no-op otherwise.
	 * @details Modules ready when 'all_modules_started=true'. See 'all_modules_started'.
	 */
	void load_http_server();
	/**
	 * @brief Loads the RESTAPI server config to runtime if all modules are ready, no-op otherwise.
	 * @details Modules ready when 'all_modules_started=true'. See 'all_modules_started'.
	 */
	/**
	 * @brief Queue a REST listener (re)configuration on the lifecycle worker.
	 *
	 * Never tears down/starts MHD from the caller: a caller may be a /sync
	 * script waiting for an admin reply. The joinable worker owns
	 * AdminRestApiServer exclusively.
	 */
	void load_restapi_server(bool force_tls_reload = false);
	/** @brief Start the joinable worker that owns REST listener reconfiguration. */
	void start_restapi_worker();
	/** @brief Join the REST lifecycle worker after it destroys its listener. */
	void stop_restapi_worker();
#ifdef PROXYSQL40
	bool effective_read_only() {
		int m = ro_mode.load(std::memory_order_relaxed);
		if (m == ADMIN_RO_MODE_FORCED_RO) return true;
		if (m == ADMIN_RO_MODE_FORCED_RW) return false;
		return cluster_follower.load(std::memory_order_relaxed);
	}
	void set_ro_mode(admin_ro_mode_t m) { ro_mode.store((int)m, std::memory_order_relaxed); }
	admin_ro_mode_t get_ro_mode() { return (admin_ro_mode_t)ro_mode.load(std::memory_order_relaxed); }
	void set_cluster_follower(bool f) { cluster_follower.store(f, std::memory_order_relaxed); }
	bool get_read_only() { return effective_read_only(); }
	bool set_read_only(bool ro) {
		variables.admin_read_only = ro;
		set_ro_mode(ro ? ADMIN_RO_MODE_FORCED_RO : ADMIN_RO_MODE_FORCED_RW);
		return ro;
	}
#else
	bool get_read_only() { return variables.admin_read_only; }
	bool set_read_only(bool ro) { variables.admin_read_only=ro; return variables.admin_read_only; }
#endif /* PROXYSQL40 */
	bool has_variable(const char *name);
	void init_users(std::unique_ptr<SQLite3_result>&& mysql_users_resultset = nullptr, const std::string& checksum = "", const time_t epoch = 0);
#ifdef PROXYSQL40
	bool init_users_under_lock(std::unique_ptr<SQLite3_result>&& mysql_users_resultset, std::string& error,
		const ProxySQL_PluginMysqlUsersChecksumSnapshot* exact_checksum = nullptr);
	ProxySQL_PluginMysqlConfigResult apply_plugin_mysql_config(const ProxySQL_PluginMysqlConfigPlan& plan);
	ProxySQL_PluginMysqlConfigResult apply_plugin_mysql_config_v2(const ProxySQL_PluginMysqlConfigPlanV2& plan);
	/** Apply a validated operational variable under the caller's configuration lock. */
	bool set_managed_variable_locked(const std::string& name, const std::string& value);
	bool commit_managed_admin_variables_locked(std::string& error);
	/** @brief Refresh the engine half of the managed activation: rebuild the
	 *  'runtime_global_variables' projection and the '<engine>_variables'
	 *  checksum from live values. Without this a managed node looks in-sync to
	 *  its Cluster peers while silently diverging, and no pull is triggered. */
	void commit_managed_engine_variables_projection(bool pgsql);
	SQLite3_result* get_mysql_users_snapshot();
	SQLite3_result* get_mysql_servers_snapshot();
	SQLite3_result* get_mysql_group_replication_hostgroups_snapshot();
#endif
	void init_mysql_servers();
	void init_mysql_query_rules();
	void init_mysql_firewall();
	void init_proxysql_servers();
	void save_mysql_users_runtime_to_database(bool _runtime);
	/**
	 * @brief Save the current MySQL servers reported by 'MySQL_HostGroups_Manager', scanning the
	 *   current MySQL servers structures for all hostgroups, into either the
	 *   'main.runtime_mysql_servers' or 'main.mysql_servers' table.
	 * @param _runtime If true the servers reported by 'MySQL_HostGroups_Manager' are stored into
	 *   'main.runtime_mysql_servers', otherwise into 'main.runtime_mysql_servers'.
	 * @details This functions requires the caller to have locked `mysql_servers_wrlock()`, but it
	 *   doesn't start a transaction as other function that perform several operations over the
	 *   database. This is because, it's not required doing so, and also because if a transaction
	 *   was started in the following fashion:
	 *
	 *   ```
	 *   admindb->execute("BEGIN IMMEDIATE");
	 *   ```
	 *
	 *   ProxySQL would lock in 'MySQL_HostGroups_Manager::dump_table_mysql_servers()', or in any
	 *   other operation from 'MySQL_HostGroups_Manager' that would try to modify the database.
	 *   Reason being is that trying to modify an attached database during a transaction. Database
	 *   is only attached for `DEBUG` builds as part of `MySQL_Admin::init()`. Line:
	 *
	 *   ```
	 *   admindb->execute("ATTACH DATABASE 'file:mem_mydb?mode=memory&cache=shared' AS myhgm");
	 *   ```
	 */
	void save_mysql_servers_runtime_to_database(bool _runtime);
	bool save_mysql_servers_runtime_to_database_scoped(
		const std::vector<uint32_t>& hostgroups);
	bool save_mysql_servers_memory_to_disk_scoped(
		const std::vector<uint32_t>& hostgroups);
	size_t drain_server_discovery_updates();
	void shutdown_server_discovery_updates();
	void close_server_discovery_wake_pipe();
	void admin_shutdown();
	void shutdown_threads();
	bool is_command(std::string);

	template <typename S>
	void send_ok_msg_to_client(S* sess, const char *msg, int rows, const char* query);
	template <typename S>
	void send_error_msg_to_client(S* sess, const char *msg, uint16_t mysql_err_code=1045);
#ifdef PROXYSQL40
	std::string read_only_command_error();
	template <typename S>
	bool dispatch_plugin_admin_command(S* sess, const char *sql);
#endif /* PROXYSQL40 */
	#ifdef DEBUG
	// these two following functions used to just call and return one function each
	// this approach was replaced when we introduced debug filters
	//int load_debug_to_runtime() { return flush_debug_levels_database_to_runtime(admindb); }
	//void save_debug_from_runtime() { return flush_debug_levels_runtime_to_database(admindb, true); }
	int load_debug_to_runtime();
	void save_debug_from_runtime();
#endif // DEBUG

	void flush_GENERIC__from_to(const std::string&, const std::string&);

	void flush_mysql_users__from_memory_to_disk();
	void flush_mysql_users__from_disk_to_memory();

//	void flush_mysql_variables__from_disk_to_memory(); // commented in 2.3 because unused
	void flush_mysql_variables__from_memory_to_disk();
//	void flush_admin_variables__from_disk_to_memory(); // commented in 2.3 because unused
	void flush_admin_variables__from_memory_to_disk();
	void flush_ldap_variables__from_memory_to_disk();
	void flush_pgsql_variables__from_memory_to_disk();
	/**
	 * @brief Installs the MySQL server tables in the Hostgroups Manager. Caller holds mysql_servers_wrlock().
	 * @details Never fails and is never partially rejected: an SQLite error on a table is logged and
	 *   that table is skipped. With PROXYSQL40, discovery controllers are notified
	 *   after the installation ('emit_runtime_install') and cannot reject it. With PROXYSQL40 and
	 *   'emit_runtime_install', this function also takes ProxySQL_ServerRuntimeInstallLock itself
	 *   (reentrant per thread); lock order: Admin servers lock -> runtime install -> HGM.
	 *   With PROXYSQL40, the live rows of 'retained_hostgroups' are kept instead of being replaced
	 *   by the loaded rows; nullptr means the hostgroups of the active managed discovery claims.
	 */
	void load_mysql_servers_to_runtime(const incoming_servers_t& incoming_servers = {}, const runtime_mysql_servers_checksum_t& peer_runtime_mysql_server = {},
		const mysql_servers_v2_checksum_t& peer_mysql_server_v2 = {}, bool hgm_acquire_lock = true,
		bool emit_runtime_install = true, const std::vector<uint32_t>* retained_hostgroups = nullptr);
	void save_mysql_servers_from_runtime();
	/**
	 * @brief Performs the load to runtime of the current configuration in 'main' for 'mysql_query_rules' and
	 *  'mysql_query_rules_fast_routing' and computes the 'mysql_query_rules' module checksum.
	 *
	 * @param SQLite3_query_rules_resultset If this parameter is provided, current rows on
	 *  'mysql_query_rules' are not queried, instead, the contents of the resultset are used. Must
	 *  be the outcome of query 'CLUSTER_QUERY_MYSQL_QUERY_RULES', it's UNSAFE to supply other
	 *  resultset to the function.
	 * @param SQLite3_query_rules_fast_routing_resultset If this parameter is provided, current rows on
	 *  'mysql_query_rules_fast_routing' are not queried, instead, the contents of the resultset are used. Must
	 *  be the outcome of query 'CLUSTER_QUERY_MYSQL_QUERY_RULES_FAST_ROUTING', it's UNSAFE to supply other
	 *  resultset to the function.
	 * @param checksum When used, this parameter must match several requirements depending on the other
	 *  supplied parameters:
	 *  - If the previous two resultset parameters are supplied to this function, this parameter MUST BE the
	 *    already computed checksum from both resultsets combined.
	 *  - When used in combination with the epoch parameter, if the checksum computed for the values from
	 *    tables 'mysql_query_rules' and 'mysql_query_rules_fast_routing' matches this supplied checksum, the
	 *    epoch of 'GloVars.checksums_values.mysql_query_rules.epoch' is updated to be the supplied epoch.
	 * @param epoch When 'checksum' parameter is supplied, this is the epoch to which the computed checksum
	 *  is to be updated if it matches 'checksum' parameter.
	 *
	 * @return Error message in case of not being able to perform the operation, 'NULL' otherwise.
	 */
	/**
	 * @brief If non-NULL, receives a summary of the rules skipped during the
	 *   load because of an invalid client_addr/proxy_addr (issue #6426). The
	 *   load itself still succeeds; the caller shows the summary as the OK
	 *   packet's warning message.
	 */
	char* load_mysql_query_rules_to_runtime(SQLite3_result* SQLite3_query_rules_resultset=NULL, SQLite3_result* SQLite3_query_rules_fast_routing_resultset=NULL, const std::string& checksum = "", const time_t epoch = 0, bool acquire_lock = true, std::string* skipped_rules_warning = nullptr);
	void save_mysql_query_rules_from_runtime(bool);
	void save_mysql_query_rules_fast_routing_from_runtime(bool);
	char* load_mysql_firewall_to_runtime();
	void save_mysql_firewall_from_runtime(bool);
	void save_mysql_firewall_whitelist_users_from_runtime(bool, SQLite3_result *);
	void save_mysql_firewall_whitelist_rules_from_runtime(bool, SQLite3_result *);
	void save_mysql_firewall_whitelist_sqli_fingerprints_from_runtime(bool, SQLite3_result *);

	char* load_pgsql_firewall_to_runtime();

	void load_scheduler_to_runtime();
	void save_scheduler_runtime_to_database(bool);

	void load_admin_variables_to_runtime(const std::string& checksum = "", const time_t epoch = 0, bool lock = true) { flush_admin_variables___database_to_runtime(admindb, true, checksum, epoch, lock); }
	void save_admin_variables_from_runtime() { flush_admin_variables___runtime_to_database(admindb, true, true, false); }

#ifdef PROXYSQLTSDB
	// TSDB
	void init_tsdb_variables();
	void flush_tsdb_variables___runtime_to_database(SQLite3DB *db, bool replace, bool del, bool onlyifempty, bool runtime=false);
	FlushVariableStats flush_tsdb_variables___database_to_runtime(SQLite3DB *db, bool replace);
	void load_tsdb_variables_to_runtime() { flush_tsdb_variables___database_to_runtime(admindb, true); }
	void save_tsdb_variables_from_runtime() { flush_tsdb_variables___runtime_to_database(admindb, true, true, false); }
#endif
	void load_or_update_global_settings(SQLite3DB *);

	FlushVariableStats load_mysql_variables_to_runtime(const std::string& checksum = "", const time_t epoch = 0) { return flush_mysql_variables___database_to_runtime(admindb, true, checksum, epoch); }
	void save_mysql_variables_from_runtime() { flush_mysql_variables___runtime_to_database(admindb, true, true, false); }
	
	// Coredump filters
	bool load_coredump_to_runtime() { return flush_coredump_filters_database_to_runtime(admindb); }
	
	void p_update_metrics();
	void stats___mysql_query_rules();
	int stats___save_mysql_query_digest_to_sqlite(
		const bool reset, const bool copy, const SQLite3_result *resultset,
		const umap_query_digest *digest_umap, const umap_query_digest_text *digest_text_umap
	);
	int stats___mysql_query_digests(bool reset, bool copy=false);
	int stats___mysql_query_digests_v2(bool reset, bool copy, bool use_resultset);
	int stats___pgsql_query_digests_v2(bool reset, bool copy, bool use_resultset);
	//void stats___mysql_query_digests_reset();
	void stats___mysql_commands_counters();
	void stats___mysql_processlist();
	void stats___mysql_free_connections();
	void stats___mysql_connection_pool(bool _reset);
#ifdef PROXYSQL31
	void stats___mysql_hostgroup_connection_pool(bool reset);
#endif
	void stats___mysql_errors(bool reset);
	void stats___memory_metrics();
	void stats___mysql_global();
#ifdef PROXYSQLTSDB
	void stats___tsdb();
#endif
	void stats___mysql_users();

	void stats___pgsql_global();
	void stats___pgsql_users();
	void stats___pgsql_free_connections();
	void stats___pgsql_connection_pool(bool _reset);
#ifdef PROXYSQL31
	void stats___pgsql_hostgroup_connection_pool(bool reset);
#endif
	void stats___pgsql_processlist();
	void stats___pgsql_errors(bool reset);
	void stats___pgsql_client_host_cache(bool reset);
	void stats___pgsql_query_rules();
	void stats___pgsql_commands_counters();
	int  stats___save_pgsql_query_digest_to_sqlite(
		const bool reset, const bool copy, const SQLite3_result* resultset,
		const umap_query_digest* digest_umap, const umap_query_digest_text* digest_text_umap
	);
	void stats___pgsql_prepared_statements_info();

	void stats___proxysql_servers_checksums();
	void stats___proxysql_servers_metrics();
#ifdef PROXYSQL40
	void stats___proxysql_servers_status();
#endif /* PROXYSQL40 */
	void stats___proxysql_message_metrics(bool reset);
	void stats___mysql_prepared_statements_info();
	void stats___mysql_gtid_executed();
	void stats___mysql_client_host_cache(bool reset);
	void stats___mysql_passthrough_auth_cache();
	void stats___mysql_passthrough_auth_metrics();
	void stats___mysql_passthrough_auth_lockouts();
	void stats___tls_certificates();
	void stats___proxysql_global();

	// Update prometheus metrics
	void p_stats___memory_metrics();
	void p_update_stmt_metrics();

	ProxySQL_Config& proxysql_config();
	ProxySQL_Restapi& proxysql_restapi();

	static void flush_error_log();
	bool GenericRefreshStatistics(const char *query_no_space, unsigned int query_no_space_length, bool admin);
	SQLite3_result * generate_show_table_status(const char *, char **err);
	SQLite3_result * generate_show_fields_from(const char *tablename, char **err);

	void mysql_servers_wrlock();
	void mysql_servers_wrunlock();

	void pgsql_servers_wrlock();
	void pgsql_servers_wrunlock();

	char *get_variable(char *name);

	// wrapper to call a private function
	unsigned long long scheduler_run_once() { return scheduler->run_once(); }

	void flush_configdb(); // 923
	// Admin command dispatch already holds sql_query_global_mutex.
	void flush_configdb_locked();

	// Cluster
	void load_proxysql_servers_to_runtime(bool _lock=true, const std::string& checksum = "", const time_t epoch = 0);
	void save_proxysql_servers_runtime_to_database(bool);
	void dump_checksums_values_table();

	// LDAP
	void init_ldap_variables();
	FlushVariableStats load_ldap_variables_to_runtime(const std::string& checksum = "", const time_t epoch = 0) { return flush_ldap_variables___database_to_runtime(admindb, true, checksum, epoch); }
	void save_ldap_variables_from_runtime() { flush_ldap_variables___runtime_to_database(admindb, true, true, false); }
	void save_mysql_ldap_mapping_runtime_to_database(bool);

	// SQLite Server
	void init_sqliteserver_variables();
	void load_sqliteserver_variables_to_runtime() { flush_sqliteserver_variables___database_to_runtime(admindb, true); }
	void save_sqliteserver_variables_from_runtime() { flush_sqliteserver_variables___runtime_to_database(admindb, true, true, false); }

	ProxySQL_HTTP_Server *AdminHTTPServer;
	ProxySQL_RESTAPI_Server *AdminRestApiServer;

#ifdef PROXYSQLCLICKHOUSE
	// ClickHouse
	void init_clickhouse_variables();
	void load_clickhouse_variables_to_runtime() { flush_clickhouse_variables___database_to_runtime(admindb, true); }
	void save_clickhouse_variables_from_runtime() { flush_clickhouse_variables___runtime_to_database(admindb, true, true, false); }
	void init_clickhouse_users();
	void flush_clickhouse_users__from_memory_to_disk();
	void flush_clickhouse_users__from_disk_to_memory();
	void save_clickhouse_users_runtime_to_database(bool _runtime);
#endif /* PROXYSQLCLICKHOUSE */

	//PostgreSQL
	void init_pgsql_servers();
	void init_pgsql_query_rules();
	void init_pgsql_firewall();

	void init_pgsql_variables();
	FlushVariableStats load_pgsql_variables_to_runtime(const std::string& checksum = "", const time_t epoch = 0) { return flush_pgsql_variables___database_to_runtime(admindb, true, checksum, epoch); }
	void save_pgsql_variables_from_runtime() { flush_pgsql_variables___runtime_to_database(admindb, true, true, false); }

	void init_pgsql_users(std::unique_ptr<SQLite3_result>&& pgsql_users_resultset = nullptr, const std::string& checksum = "", const time_t epoch = 0);
#ifdef PROXYSQL40
	bool init_pgsql_users_under_lock(std::unique_ptr<SQLite3_result>&&, std::string& error);
#endif
	void flush_pgsql_users__from_memory_to_disk();
	void flush_pgsql_users__from_disk_to_memory();

	void save_pgsql_users_runtime_to_database(bool _runtime);

	/** @brief PostgreSQL counterpart of load_mysql_servers_to_runtime(); never fails. */
	void load_pgsql_servers_to_runtime(const incoming_pgsql_servers_t& incoming_pgsql_servers = {}, const runtime_pgsql_servers_checksum_t& peer_runtime_pgsql_server = {},
		const pgsql_servers_v2_checksum_t& peer_pgsql_server_v2 = {}, bool emit_runtime_install = true,
		const std::vector<uint32_t>* retained_hostgroups = nullptr);

	char* load_pgsql_query_rules_to_runtime(SQLite3_result* SQLite3_query_rules_resultset = NULL, 
		SQLite3_result* SQLite3_query_rules_fast_routing_resultset = NULL, const std::string& checksum = "", const time_t epoch = 0, std::string* skipped_rules_warning = nullptr);

	void save_pgsql_servers_runtime_to_database(bool _runtime);
	bool save_pgsql_servers_runtime_to_database_scoped(
		const std::vector<uint32_t>& hostgroups);
	bool save_pgsql_servers_memory_to_disk_scoped(
		const std::vector<uint32_t>& hostgroups);
	void save_pgsql_firewall_from_runtime(bool);
	void save_pgsql_query_rules_from_runtime(bool);
	void save_pgsql_query_rules_fast_routing_from_runtime(bool);
	void save_pgsql_firewall_whitelist_users_from_runtime(bool, SQLite3_result*);
	void save_pgsql_firewall_whitelist_rules_from_runtime(bool, SQLite3_result*);
	void save_pgsql_firewall_whitelist_sqli_fingerprints_from_runtime(bool, SQLite3_result*);

	void save_pgsql_ldap_mapping_runtime_to_database(bool);
	//

	void vacuum_stats(bool);

	template <enum SERVER_TYPE pt>
	int FlushDigestTableToDisk(SQLite3DB *);
	/**
	 * @brief Return Top-K query digests directly from Query Processor memory.
	 *
	 * This API bypasses runtime-populated `stats.*` tables and is intended for
	 * callers that need fresh in-memory digest statistics (for example MCP tools).
	 *
	 * @tparam pt Protocol selector (`SERVER_TYPE_MYSQL` or `SERVER_TYPE_PGSQL`).
	 * @param filters Row-level filter predicates.
	 * @param sort_by Primary metric used for ordering.
	 * @param limit Requested page size.
	 * @param offset Requested page offset.
	 * @param max_window Optional retained window cap; `0` disables this cap.
	 * @return Aggregated match counters plus paged Top-K rows.
	 */
	template <enum SERVER_TYPE pt>
	query_digest_topk_result_t QueryDigestTopK(
		const query_digest_filter_opts_t& filters,
		query_digest_sort_by_t sort_by,
		uint32_t limit,
		uint32_t offset,
		uint32_t max_window
	);

	bool ProxySQL_Test___Load_MySQL_Whitelist(int *, int *, int, int);
	void map_test_mysql_firewall_whitelist_rules_cleanup();

	template<typename S>
	void ProxySQL_Test_Handler(ProxySQL_Admin *SPA, S* sess, char *query_no_space, bool& run_query);


#ifdef TEST_AURORA
	void enable_aurora_testing();
	void enable_aurora_testing_populate_mysql_servers();
	void enable_aurora_testing_populate_mysql_aurora_hostgroups();
#endif // TEST_AURORA

#ifdef TEST_GALERA
	void enable_galera_testing();
#endif // TEST_GALERA

#ifdef TEST_GROUPREP
	void enable_grouprep_testing();
#endif // TEST_GROUPREP

#ifdef TEST_READONLY
	void enable_readonly_testing();
#endif // TEST_READONLY

#ifdef TEST_REPLICATIONLAG
	void enable_replicationlag_testing();
#endif // TEST_REPLICATIONLAG

	unsigned int ProxySQL_Test___GenerateRandom_mysql_query_rules_fast_routing(unsigned int, bool);
	bool ProxySQL_Test___Verify_mysql_query_rules_fast_routing(int *ret1, int *ret2, int cnt, int dual, int ths, bool lock, bool maps_per_thread);
	void ProxySQL_Test___MySQL_HostGroups_Manager_generate_many_clusters();
	unsigned long long ProxySQL_Test___MySQL_HostGroups_Manager_read_only_action();
#ifdef DEBUG
	unsigned long long ProxySQL_Test___MySQL_HostGroups_Manager_HG_lookup();
	unsigned long long ProxySQL_Test___MySQL_HostGroups_Manager_Balancing_HG5211();
	bool ProxySQL_Test___CA_Certificate_Load_And_Verify(uint64_t* duration, int cnt, const char* cacert, const char* capath);
	bool ProxySQL_Test___WatchDog(int type);
	bool ProxySQL_Test___Verify_QueryDigestTopK(int rounds, int limit_max, int offset_max, int* passed, int* failed);
#endif
	template<typename S>
	friend void admin_session_handler(S* sess, void *_pa, PtrSize_t *pkt);

	// FLUSH LOGS
	void flush_logs();

#ifdef DEBUG
	// FLUSH STATS
	void flush_stats();           // Reset all statistics
	void flush_mysql_stats();     // Reset MySQL statistics only
	void flush_pgsql_stats();     // Reset PostgreSQL statistics only
#endif // DEBUG
};
#endif /* PROXYSQL_ADMIN_H */
