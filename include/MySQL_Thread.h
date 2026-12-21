#ifndef PROXYSQL_MYSQL_THREAD_H
#define PROXYSQL_MYSQL_THREAD_H
#define PROXYSQL_STANDARD_MYSQL_THREAD_H
#include "prometheus/counter.h"
#include "prometheus/gauge.h"

#include "proxysql.h"
#include "MySQL_Backend_Auth.h"
#include "cpp.h"
#include "proxysql_admin.h"

#include "MySQL_Variables.h"
#include "Aws_Iam_Provider.h"
#ifdef PROXYSQL31
#include "MySQL_Server_Version_By_Interface.h"
#endif
#ifdef IDLE_THREADS
#include <sys/epoll.h>
#endif // IDLE_THREADS
#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <unistd.h>

#include "prometheus_helpers.h"

#include "MySQL_Set_Stmt_Parser.h"
#ifdef PROXYSQL31
#include "PgSQL_Waiter_List.h"
#endif // PROXYSQL31

#ifdef PROXYSQL40
#include "ProxySQL_PluginListenerGate.h"
#endif /* PROXYSQL40 */

/*
#define MIN_POLL_LEN 8
#define MIN_POLL_DELETE_RATIO  8
#define MY_EPOLL_THREAD_MAXEVENTS 128
*/

#define ADMIN_HOSTGROUP	(-2)
#define STATS_HOSTGROUP	(-3)
#define SQLITE_HOSTGROUP (-4)


#define MYSQL_DEFAULT_SESSION_TRACK_GTIDS      "OFF"
#define MYSQL_DEFAULT_COLLATION_CONNECTION	""
#define MYSQL_DEFAULT_NET_WRITE_TIMEOUT	"60"
#define MYSQL_DEFAULT_MAX_JOIN_SIZE	"18446744073709551615"

#define SESS_TO_SCAN_idle_thread	256

extern class MySQL_Variables mysql_variables;

#ifdef PROXYSQL40
/**
 * Thread-safe, independently-lived delivery boundary between IAM provider
 * threads and one MySQL worker.  It deliberately owns no session or
 * connection pointer: producers can only enqueue an opaque completion and
 * wake the worker's existing control pipe.
 */
class AwsIamWorkerInbox final : public AwsIamCompletionSink {
private:
	struct BoundedCompletions {
		explicit BoundedCompletions(size_t maximum) : maximum(maximum) {}
		size_t maximum;
		std::deque<AwsIamCompletion> values;
	};

	std::mutex mutex_;
	BoundedCompletions completions_;
	// Set (under mutex_) when completions_ becomes non-empty, cleared by drain().
	// Lets the worker skip the lock and the deque construction on every loop
	// iteration when no IAM completion is pending, which is the common case.
	std::atomic<bool> pending_ { false };
	bool closed_ { false };
	int wake_fd_ { -1 };

public:
	explicit AwsIamWorkerInbox(int worker_write_fd, size_t capacity = 1024)
		: completions_(capacity), wake_fd_(::dup(worker_write_fd)) {
		if (wake_fd_ < 0) closed_ = true;
	}

	~AwsIamWorkerInbox() override { close(); }
	AwsIamWorkerInbox(const AwsIamWorkerInbox&) = delete;
	AwsIamWorkerInbox& operator=(const AwsIamWorkerInbox&) = delete;

	void post(AwsIamCompletion&& completion) override {
		std::lock_guard<std::mutex> guard(mutex_);
		if (closed_ || completions_.values.size() >= completions_.maximum) return;
		const bool wake_worker = completions_.values.empty();
		completions_.values.emplace_back(std::move(completion));
		pending_.store(true, std::memory_order_release);
		if (wake_worker) {
			const unsigned char byte = 0;
			ssize_t ignored = ::write(wake_fd_, &byte, sizeof(byte));
			(void)ignored;
		}
	}

	/** @brief Lock-free check used by the worker loop before calling drain(). */
	bool has_pending() const {
		return pending_.load(std::memory_order_acquire);
	}

	std::deque<AwsIamCompletion> drain() {
		std::lock_guard<std::mutex> guard(mutex_);
		std::deque<AwsIamCompletion> drained;
		drained.swap(completions_.values);
		pending_.store(false, std::memory_order_relaxed);
		return drained;
	}

	bool available() {
		std::lock_guard<std::mutex> guard(mutex_);
		return !closed_ && wake_fd_ >= 0;
	}

	void close() {
		std::lock_guard<std::mutex> guard(mutex_);
		if (closed_) return;
		closed_ = true;
		completions_.values.clear();
		pending_.store(false, std::memory_order_relaxed);
		if (wake_fd_ >= 0) {
			::close(wake_fd_);
			wake_fd_ = -1;
		}
	}
};
#endif // PROXYSQL40

#ifdef PROXYSQL31
class MySQL_Caching_Sha2_RSA;
#endif

/** @brief Outcome details for a staged MySQL-variable commit. */
struct MySQLThreadsCommitResult {
	/** @brief Exact variable names rejected as members of an invalid grouped configuration. */
	std::vector<std::string> rejected_variables;
};

#ifdef IDLE_THREADS
typedef struct __attribute__((aligned(64))) _conn_exchange_t {
	pthread_mutex_t mutex_idles;
	PtrArray *idle_mysql_sessions;
	pthread_mutex_t mutex_resumes;
	PtrArray *resume_mysql_sessions;
} conn_exchange_t;
#endif // IDLE_THREADS

enum MySQL_Thread_status_variable {
	st_var_backend_stmt_prepare,
	st_var_backend_stmt_execute,
	st_var_backend_stmt_close,
	st_var_frontend_stmt_prepare,
	st_var_frontend_stmt_execute,
	st_var_frontend_stmt_close,
	st_var_frontend_ping,
	st_var_queries,
	st_var_queries_slow,
	st_var_queries_gtid,
	st_var_queries_with_max_lag_ms,
	st_var_queries_with_max_lag_ms__delayed,
	st_var_queries_with_max_lag_ms__total_wait_time_us,
	st_var_queries_backends_bytes_sent,
	st_var_queries_backends_bytes_recv,
	st_var_queries_frontends_bytes_sent,
	st_var_queries_frontends_bytes_recv,
	st_var_query_processor_time,
	st_var_backend_query_time,
	st_var_mysql_backend_buffers_bytes,
	st_var_mysql_frontend_buffers_bytes,
	st_var_mysql_session_internal_bytes,
	st_var_ConnPool_get_conn_immediate,
	st_var_ConnPool_get_conn_success,
	st_var_ConnPool_get_conn_failure,
	st_var_ConnPool_get_conn_latency_awareness,
	st_var_gtid_binlog_collected,
	st_var_gtid_session_collected,
	st_var_generated_pkt_err,
	st_var_max_connect_timeout_err,
	st_var_backend_lagging_during_query,
	st_var_backend_offline_during_query,
	st_var_unexpected_com_quit,
	st_var_unexpected_com_ping,
	st_var_unexpected_packet,
	st_var_killed_connections,
	st_var_killed_queries,
	st_var_hostgroup_locked,
	st_var_hostgroup_locked_set_cmds,
	st_var_hostgroup_locked_queries,
	st_var_aws_aurora_replicas_skipped_during_query,
	st_var_automatic_detected_sqli,
	st_var_mysql_whitelisted_sqli_fingerprint,
	// st_var_ai_detected_anomalies / st_var_ai_blocked_queries removed
	// in Step 3 of the GenAI plugin carve-out -- the genai plugin now
	// owns the equivalent counters as Prometheus metrics
	// (proxysql_genai_detected_anomalies_total /
	//  proxysql_genai_blocked_queries_total).
	st_var_client_host_error_killed_connections,
	st_var_set_wait_timeout_commands,
	st_var_timeout_terminated_connections,
	st_var_user_variable_assignments_tracked,
	st_var_user_variable_replay_commands,
	st_var_user_variable_replay_failures,
	st_var_user_variable_fallback_unsupported,
	st_var_user_variable_fallback_limits,
	MY_st_var_END
};

class __attribute__((aligned(64))) MySQL_Thread : public Base_Thread
{
	friend class PgSQL_Thread;
	private:
	unsigned int servers_table_version_previous;
	unsigned int servers_table_version_current;
  unsigned long long last_processing_idles;
	MySQL_Connection **my_idle_conns;
  bool processing_idles;
	//bool maintenance_loop;
	bool retrieve_gtids_required; // if any of the servers has gtid_port enabled, this needs to be turned on too

	PtrArray *cached_connections;
	template<class, class, class, class> friend class Worker_Scheduler;
#ifdef PROXYSQL31
    bool collecting_releases = false;
    std::vector<unsigned> released_hostgroups;
    std::deque<MySQL_Session*> session_continuations;
#endif
#ifdef PROXYSQL31
	uint64_t push_local_counter; // Counts eligible releases during starvation when retention is enabled.
#else
    unsigned int push_local_counter;	// round-robin counter for bounded local caching: cache 1-in-N where N = mysql_threads
#endif // PROXYSQL31
#ifdef PROXYSQL31
	std::shared_ptr<const MySQLServerVersionByInterfaceMap>
		server_version_by_interface_snapshot_ {
			std::make_shared<const MySQLServerVersionByInterfaceMap>()
		};
#endif
#ifdef PROXYSQL40
	struct AwsLocalityCachedCandidate {
		MySrvC* parent;
		unsigned int cached_index;
	};
	// Capacity grows when a connection enters the local cache, never while a
	// query is choosing a backend from that cache.
	std::vector<AwsLocalityCachedCandidate> aws_locality_candidates;
#endif

#ifdef IDLE_THREADS
	struct epoll_event events[MY_EPOLL_THREAD_MAXEVENTS];
	int efd;
	unsigned int mysess_idx;
	std::map<unsigned int, unsigned int> sessmap;
#endif // IDLE_THREADS

	//Session_Regex **match_regexes;

#ifdef IDLE_THREADS
	void worker_thread_assigns_sessions_to_idle_thread(MySQL_Thread *thr);
	void worker_thread_gets_sessions_from_idle_thread();
	void idle_thread_gets_sessions_from_worker_thread();
	/// Hand resumed sessions from this idle thread to a worker.
	void idle_thread_assigns_sessions_to_worker_thread(MySQL_Thread *thr);
	void idle_thread_check_if_worker_thread_has_unprocess_resumed_sessions_and_signal_it(MySQL_Thread *thr);
	void idle_thread_prepares_session_to_send_to_worker_thread(int i);
	void idle_thread_to_kill_idle_sessions();
	//bool move_session_to_idle_mysql_sessions(MySQL_Data_Stream *myds, unsigned int n);
	void run_Handle_epoll_wait(int);
#endif // IDLE_THREADS

	//unsigned int find_session_idx_in_mysql_sessions(MySQL_Session *sess);
	//bool set_backend_to_be_skipped_if_frontend_is_slow(MySQL_Data_Stream *myds, unsigned int n);
	void handle_mirror_queue_mysql_sessions();
	void handle_kill_queues();
	//void check_timing_out_session(unsigned int n);
	//void check_for_invalid_fd(unsigned int n);
	//void read_one_byte_from_pipe(unsigned int n);
	//void tune_timeout_for_myds_needs_pause(MySQL_Data_Stream *myds);
	//void tune_timeout_for_session_needs_pause(MySQL_Data_Stream *myds);
	//void configure_pollout(MySQL_Data_Stream *myds, unsigned int n);

	void run_MoveSessionsBetweenThreads();
	void run_BootstrapListener();
	int run_ComputePollTimeout();
	void run_StopListener();
	//void run_SetAllSession_ToProcess0();


	protected:
	int nfds;

	public:

	void *gen_args;	// this is a generic pointer to create any sort of structure

	ProxySQL_Poll<MySQL_Data_Stream> mypolls;
#ifdef PROXYSQL31
	PgSQL_Waiter_Lists waiter_lists;
	unsigned long long last_b_rearm_us = 0;
#endif // PROXYSQL31
	pthread_t thread_id;
//	unsigned long long curtime;
	unsigned long long pre_poll_time;
	unsigned long long last_maintenance_time;
	//unsigned long long last_move_to_idle_thread_time;
	std::atomic<unsigned long long> atomic_curtime;
	//PtrArray *mysql_sessions;
	PtrArray *mirror_queue_mysql_sessions;
	PtrArray *mirror_queue_mysql_sessions_cache;
#ifdef IDLE_THREADS
	PtrArray *idle_mysql_sessions;
	PtrArray *resume_mysql_sessions;

	conn_exchange_t myexchange;
#endif // IDLE_THREADS

	int pipefd[2];
#ifdef PROXYSQL40
	std::shared_ptr<AwsIamWorkerInbox> aws_iam_inbox;
	std::unordered_map<uint64_t, MySQL_Session*> aws_iam_waiters;
	uint64_t next_aws_iam_waiter_id { 1 };
#endif // PROXYSQL40
//	int shutdown;
	kill_queue_t kq;

	//bool epoll_thread;
	bool poll_timeout_bool;

	// status variables are per thread only
	// in this way, there is no need for atomic operation and there is no cache miss
	// when it is needed a total, all threads are checked
	struct {
		unsigned long long stvar[MY_st_var_END];
		unsigned int active_transactions;
	} status_variables;

	struct {
		int min_num_servers_lantency_awareness;
		int aurora_max_lag_ms_only_read_from_replicas;
		bool stats_time_backend_query;
		bool stats_time_query_processor;
		bool query_cache_stores_empty_result;
	} variables;

	pthread_mutex_t thread_mutex;

	// if set_parser_algorithm == 2 , a single thr_SetParser is used
	MySQL_Set_Stmt_Parser* thr_SetParser;

	MySQL_Thread();
	~MySQL_Thread();
	//MySQL_Session * create_new_session_and_client_data_stream(int _fd);
	bool init();
#ifdef PROXYSQL40
	uint64_t register_aws_iam_waiter(MySQL_Session *session);
	void cancel_aws_iam_waiter(uint64_t opaque_id);
	void drain_aws_iam_completions();
	std::weak_ptr<AwsIamCompletionSink> aws_iam_completion_sink() const {
		return aws_iam_inbox;
	}
#endif // PROXYSQL40
	void run___get_multiple_idle_connections(int& num_idles);
	void run___cleanup_mirror_queue();
  	//void ProcessAllMyDS_BeforePoll();
  	//void ProcessAllMyDS_AfterPoll();
	void run();
#ifdef PROXYSQL_EPOLL_ENGINE
	/**
	 * @brief Worker entry point: runs run() in poll mode and run_epoll() in epoll mode,
	 *        switching between them as the client count crosses the threshold (DESIGN.md §4.0).
	 */
	void run_worker();
	/**
	 * @brief Event-driven worker loop (DESIGN.md §5). Returns with thread_mutex held on
	 *        shutdown or when the thread must return to poll mode.
	 */
	void run_epoll();
#endif // PROXYSQL_EPOLL_ENGINE
  void poll_listener_add(int sock);
  void poll_listener_del(int sock);
  //void register_session(MySQL_Session *, bool up_start=true);
  void unregister_session(int);
#ifdef PROXYSQL31
  void enter_waiter(MySQL_Session *sess, unsigned hid);
  void leave_waiter(MySQL_Session *sess, bool restore_client = true);
    void queue_session_continuation(MySQL_Session *sess);
    void cancel_session_continuation(MySQL_Session *sess);
    void close_scheduled_session(unsigned index);
  void drop_from_poll(MySQL_Data_Stream *ds);
#endif // PROXYSQL31
  struct pollfd * get_pollfd(unsigned int i);
  bool process_data_on_data_stream(MySQL_Data_Stream *myds, unsigned int n);
	//void ProcessAllSessions_SortingSessions();
	void ProcessAllSessions_CompletedMirrorSession(unsigned int& n, MySQL_Session *sess);
	void ProcessAllSessions_MaintenanceLoop(MySQL_Session *sess, unsigned long long sess_time, unsigned int& total_active_transactions_);
	void ProcessAllSessions_Healthy0(MySQL_Session *sess, unsigned int& n);
	void process_all_sessions();
  void refresh_variables();
  void register_session_connection_handler(MySQL_Session *_sess, bool _new=false);
  void unregister_session_connection_handler(int idx, bool _new=false);
  void listener_handle_new_connection(MySQL_Data_Stream *myds, unsigned int n);
	void Get_Memory_Stats();
	MySQL_Connection * get_MyConn_local(unsigned int, MySQL_Session *sess, char *gtid_uuid, uint64_t gtid_trxid, int max_lag_ms, MySQLBackendAuthType requested_type = MySQLBackendAuthType::PASSWORD);
	void push_MyConn_local(MySQL_Connection *
#ifdef PROXYSQL31
        , MySQL_Session *releasing_session = nullptr
#endif
    );
	void return_local_connections();
#ifdef PROXYSQL31
    /** @brief Publish only one hostgroup's cached connections for normal checkout recovery. */
    void return_local_connections(unsigned int hostgroup);
#endif
	void Scan_Sessions_to_Kill(PtrArray *mysess);
	void Scan_Sessions_to_Kill_All();
};


typedef MySQL_Thread * create_MySQL_Thread_t();
typedef void destroy_MySQL_Thread_t(MySQL_Thread *);

class MySQL_Listeners_Manager {
	private:
	PtrArray *ifaces;
	public:
  MySQL_Listeners_Manager();
	~MySQL_Listeners_Manager();
	int add(const char *iface, unsigned int num_threads, int **perthrsocks);
	int find_idx(const char *iface);
	int find_idx(const char *address, int port);
	iface_info * find_iface_from_fd(int fd);
	int get_fd(unsigned int idx);
	void del(unsigned int idx);
};

struct p_th_counter {
	enum metric {
		queries_backends_bytes_sent = 0,
		queries_backends_bytes_recv,
		queries_frontends_bytes_sent,
		queries_frontends_bytes_recv,
		query_processor_time_nsec,
		backend_query_time_nsec,
		com_backend_stmt_prepare,
		com_backend_stmt_execute,
		com_backend_stmt_close,
		com_frontend_stmt_prepare,
		com_frontend_stmt_execute,
		com_frontend_stmt_close,
		com_frontend_ping,
		questions,
		slow_queries,
		gtid_consistent_queries,
		gtid_session_collected,
		connpool_get_conn_latency_awareness,
		connpool_get_conn_immediate,
		connpool_get_conn_success,
		connpool_get_conn_failure,
		generated_error_packets,
		max_connect_timeouts,
		backend_lagging_during_query,
		backend_offline_during_query,
		queries_with_max_lag_ms,
		queries_with_max_lag_ms__delayed,
		queries_with_max_lag_ms__total_wait_time_us,
		mysql_unexpected_frontend_com_quit,
		mysql_unexpected_frontend_com_ping,
		hostgroup_locked_set_cmds,
		hostgroup_locked_queries,
		mysql_unexpected_frontend_packets,
		mysql_set_wait_timeout_commands,
		mysql_timeout_terminated_connections,
		aws_aurora_replicas_skipped_during_query,
		automatic_detected_sql_injection,
		mysql_whitelisted_sqli_fingerprint,
		// ai_detected_anomalies / ai_blocked_queries removed in
		// Step 3 of the GenAI plugin carve-out (see comment near
		// st_var_ai_detected_anomalies above for details).
		mysql_killed_backend_connections,
		mysql_killed_backend_queries,
		client_host_error_killed_connections,
		mysql_user_variable_assignments_tracked,
		mysql_user_variable_replay_commands,
		mysql_user_variable_replay_failures,
		mysql_user_variable_fallback_unsupported,
		mysql_user_variable_fallback_limits,
		SIZE_
	};
};

struct p_th_gauge {
	enum metric {
		active_transactions = 0,
		client_connections_non_idle,
		client_connections_hostgroup_locked,
		mysql_backend_buffers_bytes,
		mysql_frontend_buffers_bytes,
		mysql_session_internal_bytes,
		mirror_concurrency,
		mirror_queue_lengths,
		mysql_thread_workers,
		// global_variables
		mysql_wait_timeout,
		mysql_max_connections,
		mysql_monitor_enabled,
		mysql_monitor_ping_interval,
		mysql_monitor_ping_timeout,
		mysql_monitor_ping_max_failures,
		mysql_monitor_aws_rds_topology_discovery_interval,
		mysql_monitor_read_only_interval,
		mysql_monitor_read_only_timeout,
		mysql_monitor_writer_is_also_reader,
		mysql_monitor_replication_lag_group_by_host,
		mysql_monitor_replication_lag_interval,
		mysql_monitor_replication_lag_timeout,
		mysql_monitor_history,
		SIZE_

	};
};


struct th_metrics_map_idx {
	enum index {
		counters = 0,
		gauges
	};
};

/**
 * @brief Configuration structure for session variable tracking functionality.
 *
 * === PR 5166: Session Variable Tracking Architecture ===
 *
 * This PR introduces comprehensive tracking of session-specific system variables
 * by leveraging MySQL's native session tracking capabilities. The overall workflow
 * consists of three main phases:
 *
 * 1. CONFIGURATION PHASE:
 *    - Global enable/disable via mysql-session_track_variables variable
 *    - Per-connection tracking state managed via flags in MySQL_Connection
 *    - New session states handle configuration of tracking on backends
 *
 * 2. BACKEND SETUP PHASE:
 *    - When enabled, configure session_track_system_variables="*"
 *    - Configure session_track_state_change=ON
 *    - MySQL server then automatically tracks all system variable changes
 *
 * 3. PROCESSING PHASE:
 *    - After each query, check SERVER_SESSION_STATE_CHANGED flag
 *    - Extract variable changes via MySQL's session tracking protocol
 *    - Update both client and server variable maps for state consistency
 *    - Special handling for character set variables (name → ID conversion)
 *
 * BENEFITS:
 * - Captures changes that SQL parsing alone cannot detect (stored procedures, etc.)
 * - Redundant tracking ensures accurate client/backend state synchronization
 * - Leverages MySQL server's native capabilities for reliability
 * - Performance optimized: only processes when session state actually changes
 */
struct session_track_variables {
	enum mode {
		// Disabled; default mode
		DISABLED = 0,
		// Enable session tracking if backend supports it
		OPTIONAL,
		// Enforce session tracking; connection fails if backend does
		// not support CLIENT_DEPRECATE_EOF and CLIENT_SESSION_TRACKING
		ENFORCED
	};
};

/**
 * @brief Structure holding the data for a Client_Host_Cache entry.
 */
typedef struct _MySQL_Client_Host_Cache_Entry {
	/**
	 * @brief Last time the entry was updated.
	 */
	uint64_t updated_at;
	/**
	 * @brief Error count associated with the entry.
	 */
	uint32_t error_count;
} MySQL_Client_Host_Cache_Entry;

class MySQL_Threads_Handler
{
	private:
	int shutdown_;
	/// @brief Number of worker + idle threads that registered before entering MySQL_Thread::run().
	std::atomic<unsigned int> threads_registered;
	/// @brief Number of worker + idle threads that already left MySQL_Thread::run().
	std::atomic<unsigned int> threads_exited_run_loop;
	size_t stacksize;
	pthread_attr_t attr;
	pthread_rwlock_t rwlock;
	PtrArray *bind_fds;
	MySQL_Listeners_Manager *MLM;
	// VariablesPointers_int stores:
	// key: variable name
	// tuple:
	//   variable address
	//   min value
	//   max value
	//   special variable : if true, min and max values are ignored, and further input validation is required
	std::unordered_map<std::string, std::tuple<int *, int, int, bool>> VariablesPointers_int;
	// VariablesPointers_bool stores:
	// key: variable name
	// tuple:
	//   variable address
	//   special variable : if true, further input validation is required
	std::unordered_map<std::string, std::tuple<bool *, bool>> VariablesPointers_bool;
#ifdef PROXYSQL31
	std::unique_ptr<MySQL_Caching_Sha2_RSA> caching_sha2_rsa_manager_;
	bool caching_sha2_rsa_config_initialized_ { false };
	bool caching_sha2_rsa_accepted_auto_generate_ { true };
	std::string caching_sha2_rsa_accepted_private_path_;
	std::string caching_sha2_rsa_accepted_public_path_;
	std::string accepted_server_version_by_interface_ { "{}" };
	std::shared_ptr<const MySQLServerVersionByInterfaceMap>
		server_version_by_interface_snapshot_ {
			std::make_shared<const MySQLServerVersionByInterfaceMap>()
		};
#endif
	/**
	 * @brief Holds the clients host cache. It keeps track of the number of
	 *   errors associated to a specific client:
	 *     - Key: client identifier, based on 'clientaddr'.
	 *     - Value: Structure of type 'MySQL_Client_Host_Cache_Entry' holding
	 *       the last time the entry was updated and the error count associated
	 *       with the client.
	 */
	std::unordered_map<std::string, MySQL_Client_Host_Cache_Entry> client_host_cache;
	/**
	 * @brief Holds the mutex for accessing 'client_host_cache', since every
	 *   access can potentially perform 'read/write' operations, a regular mutex
	 *   is enough.
	 */
	pthread_mutex_t mutex_client_host_cache;

	public:
	struct {
		int monitor_history;
		int monitor_connect_interval;
		int monitor_connect_timeout;
		//! Monitor ping interval. Unit: 'ms'.
		int monitor_ping_interval;
		int monitor_ping_max_failures;
		//! Monitor ping timeout. Unit: 'ms'.
		int monitor_ping_timeout;
		//! Monitor aws rds topology discovery interval. Unit: 'one discovery check per X monitor_read_only checks'.
		int monitor_aws_rds_topology_discovery_interval;
		//! Auto-generate runtime aws_rds_bgd_hostgroups entries when the read_only monitor detects a blue/green deployment.
		int aws_blue_green_deployment_auto_discovery;
		//! Monitor read only timeout. Unit: 'ms'.
		int monitor_read_only_interval;
		//! Monitor read only timeout. Unit: 'ms'.
		int monitor_read_only_timeout;
		int monitor_read_only_max_timeout_count;
		bool monitor_enabled;
		//! ProxySQL session wait timeout. Unit: 'ms'.
		bool monitor_wait_timeout;
		bool monitor_writer_is_also_reader;
#ifdef PROXYSQL31
		bool monitor_unshun_on_ping_success;
#endif
		bool monitor_replication_lag_group_by_host;
		//! How frequently a replication lag check is performed. Unit: 'ms'.
		int monitor_replication_lag_interval;
		//! Read only check timeout. Unit: 'ms'.
		int monitor_replication_lag_timeout;
		int monitor_replication_lag_count;
		int monitor_groupreplication_healthcheck_interval;
		int monitor_groupreplication_healthcheck_timeout;
		int monitor_groupreplication_healthcheck_max_timeout_count;
		int monitor_groupreplication_max_transactions_behind_count;
		int monitor_groupreplication_max_transactions_behind_for_read_only;
		int monitor_galera_healthcheck_interval;
		int monitor_galera_healthcheck_timeout;
		int monitor_galera_healthcheck_max_timeout_count;
		int monitor_query_interval;
		int monitor_query_timeout;
		int monitor_slave_lag_when_null;
		int monitor_threads_min;
		int monitor_threads_max;
		int monitor_threads_queue_maxsize;
		int monitor_local_dns_cache_ttl;
		int monitor_local_dns_cache_refresh_interval;
		int monitor_local_dns_resolver_queue_maxsize;
		char *resolution_family;
		char *monitor_username;
		char *monitor_password;
		char * monitor_replication_lag_use_percona_heartbeat;
		int ping_interval_server_msec;
		int ping_timeout_server;
		int fast_forward_grace_close_ms;
		int shun_on_failures;
		int shun_recovery_time_sec;
		int unshun_algorithm;
		int query_retries_on_failure;
		bool connection_warming;
		int client_host_cache_size;
		int client_host_error_counts;
		int connect_retries_on_failure;
		int connect_retries_delay;
		int connection_delay_multiplex_ms;
		int connection_max_age_ms;
		int connect_timeout_client;
		int connect_timeout_server;
		int connect_timeout_server_max;
		int free_connections_pct;
#ifdef PROXYSQL31
		int local_cache_starvation_factor;
#endif // PROXYSQL31
#ifdef IDLE_THREADS
		int session_idle_ms;
#endif // IDLE_THREADS
#ifdef PROXYSQL40
		int worker_epoll_client_threshold;
		int worker_epoll_switch_interval_ms;
#endif // PROXYSQL40
		bool sessions_sort;
		char *default_schema;
		char *interfaces;
		char *server_version;
#ifdef PROXYSQL31
		char *server_version_by_interface;
#endif
		int select_version_forwarding;
		char *keep_multiplexing_variables;
		char *default_authentication_plugin;
#ifdef PROXYSQL31
		bool caching_sha2_password_auto_generate_rsa_keys;
		char *caching_sha2_password_private_key_path;
		char *caching_sha2_password_public_key_path;
#endif
		char *proxy_protocol_networks;
		//unsigned int default_charset; // removed in 2.0.13 . Obsoleted previously using MySQL_Variables instead
		int handle_unknown_charset;
		int default_authentication_plugin_int;
		// pass-through authentication (see doc/internal/passthrough_authentication.md)
		bool passthrough_auth_enabled;
		bool passthrough_auth_empty_password;
		bool passthrough_auth_unknown_users;
		bool passthrough_auth_require_tls;
#ifdef PROXYSQL40
		bool aws_locality_awareness;
#endif
		int passthrough_default_hg;
		int passthrough_auth_cache_ttl_s;
		int passthrough_auth_max_inflight_probes;
		int passthrough_auth_max_failures_per_user;
		int passthrough_auth_max_failures_per_ip;
		int passthrough_auth_failure_window_s;
		int passthrough_auth_failure_map_cap;
		char *passthrough_default_schema;
		char *passthrough_auth_username_pattern;
		bool servers_stats;
		bool commands_stats;
		bool query_digests;
		bool query_digests_lowercase;
		bool query_digests_replace_null;
		bool query_digests_no_digits;
		bool query_digests_normalize_digest_text;
		bool query_digests_track_hostname;
		bool query_digests_keep_comment;
		int query_digests_grouping_limit;
		int query_digests_groups_grouping_limit;
		bool parse_failure_logs_digest;
		bool default_reconnect;
		bool have_compress;
		int protocol_compression_level;
		int zstd_compression_level;
		bool have_ssl;
		bool multiplexing;
//		bool stmt_multiplexing;
		bool log_unhealthy_connections;
		bool enforce_autocommit_on_reads;
		bool autocommit_false_not_reusable;
		bool autocommit_false_is_transaction;
		bool verbose_query_error;
		int max_allowed_packet;
		bool automatic_detect_sqli;
		bool firewall_whitelist_enabled;
		bool use_tcp_keepalive;
		int tcp_keepalive_time;
		int throttle_connections_per_sec_to_hostgroup;
		int max_transaction_idle_time;
		int max_transaction_time;
		int threshold_query_length;
		int threshold_resultset_size;
		int query_digests_max_digest_length;
		int query_digests_max_query_length;
		int query_rules_fast_routing_algorithm;
		int wait_timeout;
		int throttle_max_bytes_per_second_to_client;
		int throttle_ratio_server_to_client;
		int max_connections;
		int max_stmts_per_connection;
		int max_stmts_cache;
		int mirror_max_concurrency;
		int mirror_max_queue_length;
		int default_max_latency_ms;
		int default_query_delay;
		int default_query_timeout;
		int query_processor_iterations;
		/**
		 * @brief Defines when the first comment of a query needs to be processed.
		 * 0 : comment ignored
		 * 1 : comment processed before the query rules
		 * 2 : comment processed after the query rules (default behavior)
		 * 3 : comment processed before and after the query rules
		 */
		int query_processor_first_comment_parsing;
		int query_processor_regex;
		int query_processor_parser;
		int set_query_lock_on_hostgroup;
		int set_parser_algorithm;
		int user_variable_tracking;
		int reset_connection_algorithm;
		int auto_increment_delay_multiplex;
		int auto_increment_delay_multiplex_timeout_ms;
		int long_query_time;
		int hostgroup_manager_verbose;
		int binlog_reader_connect_retry_msec;
		char *init_connect;
		char *ldap_user_variable;
		char *add_ldap_user_comment;
		char *default_session_track_gtids;
		char *default_variables[SQL_NAME_LAST_LOW_WM];
		char *firewall_whitelist_errormsg;
#ifdef DEBUG
		bool session_debug;
#endif /* DEBUG */
		uint32_t server_capabilities;
		int poll_timeout;
		int poll_timeout_on_failure;
		int connpoll_reset_queue_length;
		char *eventslog_filename;
		int eventslog_filesize;
		int eventslog_buffer_history_size;
		int eventslog_table_memory_size;
		int eventslog_buffer_max_query_length;
		int eventslog_default_log;
		int eventslog_format;
		int eventslog_stmt_parameters;
		int eventslog_flush_timeout;
 		int eventslog_flush_size;
 		int eventslog_rate_limit;
		char *auditlog_filename;
		int auditlog_filesize;
		int auditlog_flush_timeout;
 		int auditlog_flush_size;
		// SSL related, proxy to server
		char * ssl_p2s_ca;
		char * ssl_p2s_capath;
		char * ssl_p2s_cert;
		char * ssl_p2s_key;
		char * ssl_p2s_cipher;
		char * ssl_p2s_crl;
		char * ssl_p2s_crlpath;
		int query_cache_size_MB;
		int query_cache_soft_ttl_pct;
		int query_cache_handle_warnings;
		int min_num_servers_lantency_awareness;
		int aurora_max_lag_ms_only_read_from_replicas;
		bool stats_time_backend_query;
		bool stats_time_query_processor;
		bool query_cache_stores_empty_result;
		bool kill_backend_connection_when_disconnect;
		bool client_session_track_gtid;
		bool update_gtid_from_ok;
		bool enable_client_deprecate_eof;
		bool enable_server_deprecate_eof;
#ifdef PROXYSQL31
		/** @brief Advertise CLIENT_QUERY_ATTRIBUTES to MySQL clients (#6762). */
		bool enable_client_query_attributes;
		/** @brief Request CLIENT_QUERY_ATTRIBUTES on backend connections (#6762). */
		bool enable_server_query_attributes;
#endif
		bool enable_load_data_local_infile;
		bool log_mysql_warnings_enabled;
		int data_packets_history_size;
		int handle_warnings;
		int evaluate_replication_lag_on_servers_load;
		/**
		 *   The processlist variables are logically group under "mysql-" variables
		 *   and they are kept under MySQL_Threads_Handler.
		 *
		 *   Other than configuration load/save or sync activities, these variables
		 *   are not utilized by MTH or MySQL_Thread for any other purpose and hence
		 *   they are not associated with thread-local variables.
		 *
		 *   At runtime, ProxySQL_Admin keeps a copy of these variables and uses them
		 *   when collecting stats for stats_mysql_processlist.
		 */
#ifdef IDLE_THREADS
		bool session_idle_show_processlist;
#endif
		int show_processlist_extended;
		int processlist_max_query_length;

		bool ignore_min_gtid_annotations;
		/**
		 * @brief Controls session variable tracking behavior.
		 *
		 * Enum variants (see session_track_variables enum):
		 * - DISABLED (0): Do not request session tracking from backends. Default.
		 * - OPTIONAL (1): Enable session tracking if backend supports it;
		 *   connection is used even if backend does not support tracking.
		 * - ENFORCED (2): Enforce session tracking; connection fails if backend
		 *   does not support CLIENT_DEPRECATE_EOF and CLIENT_SESSION_TRACKING.
		 *
		 * When enabled, ProxySQL configures backends to track system variable
		 * changes using MySQL's session_track_system_variables and
		 * session_track_state_change capabilities.
		 */
		int session_track_variables;
#ifdef PROXYSQLFFTO
		bool ffto_enabled;
		int ffto_max_buffer_size;
#endif
	} variables;
	struct {
		unsigned int mirror_sessions_current;
		int threads_initialized = 0;
		/// Prometheus metrics arrays
		std::array<prometheus::Counter*, p_th_counter::SIZE_> p_counter_array {};
		std::array<prometheus::Gauge*, p_th_gauge::SIZE_> p_gauge_array {};
	} status_variables;

	std::atomic<bool> bootstrapping_listeners;

	/**
	 * @brief Update the client host cache with the supplied 'client_sockaddr',
	 *   and the supplied 'error' parameter specifying if there was a connection
	 *   error or not.
	 *
	 *   NOTE: This function is not safe, the supplied 'client_sockaddr' should
	 *   have been initialized by 'accept' or 'getpeername'. NULL checks are not
	 *   performed.
	 *
	 * @details The 'client_sockaddr' parameter is inspected, and the
	 *   'client_host_cache' map is only updated in case of:
	 *    - 'address_family' is either 'AF_INET' or 'AF_INET6'.
	 *    - The address obtained from it isn't '127.0.0.1'.
	 *
	 *   In case 'client_sockaddr' matches the previous description, the update
	 *   of the client host cache is performed in the following way:
	 *     1. If the cache is full, the oldest element in the cache is searched.
	 *     In case the oldest element address doesn't match the supplied
	 *     address, the oldest element is removed.
	 *     2. The cache is searched looking for the supplied address, in case of
	 *     being found, the entry is updated, otherwise the entry is inserted in
	 *     the cache.
	 *
	 * @param client_sockaddr A 'sockaddr' holding the required client information
	 *   to update the 'client_host_cache_map'.
	 * @param error 'true' if there was an error in the connection that should be
	 *   register, 'false' otherwise.
	 */
	void update_client_host_cache(struct sockaddr* client_sockaddr, bool error);
	/**
	 * @brief Retrieves the entry of the underlying 'client_host_cache' map for
	 *   the supplied 'client_sockaddr' in case of existing. In case it doesn't
	 *   exist or the supplied 'client_sockaddr' doesn't met the requirements
	 *   for being registered in the map, and zeroed 'MySQL_Client_Host_Cache_Entry'
	 *   is returned.
	 *
	 *   NOTE: This function is not safe, the supplied 'client_sockaddr' should
	 *   have been initialized by 'accept' or 'getpeername'. NULL checks are not
	 *   performed.
	 *
	 * @details The 'client_sockaddr' parameter is inspected, and the
	 *   'client_host_cache' map is only searched in case of:
	 *    - 'address_family' is either 'AF_INET' or 'AF_INET6'.
	 *    - The address obtained from it isn't '127.0.0.1'.
	 *
	 * @param client_sockaddr A 'sockaddr' holding the required client information
	 *   to update the 'client_host_cache_map'.
	 * @return If found, the corresponding entry for the supplied 'client_sockaddr',
	 *   a zeroed 'MySQL_Client_Host_Cache_Entry' otherwise.
	 */
	MySQL_Client_Host_Cache_Entry find_client_host_cache(struct sockaddr* client_sockaddr);
	/**
	 * @brief Delete all the entries in the 'client_host_cache' internal map.
	 */
	void flush_client_host_cache();
	/**
	 * @brief Returns the current entries of 'client_host_cache' in a
	 *   'SQLite3_result'. In case the param 'reset' is specified, the structure
	 *   is cleaned after being queried.
	 *
	 * @param reset If 'true' the entries of the internal structure
	 *   'client_host_cache' will be cleaned after scrapping.
	 *
	 * @return SQLite3_result holding the current entries of the
	 *   'client_host_cache'. In the following format:
	 *
	 *    [ 'client_address', 'error_num', 'last_updated' ]
	 *
	 *    Where 'last_updated' is the last updated time expressed in 'ns'.
	 */
	SQLite3_result* get_client_host_cache(bool reset);
	/**
	 * @brief Callback to update the metrics.
	 */
	void p_update_metrics();
	unsigned int num_threads;
	proxysql_mysql_thread_t *mysql_threads;
#ifdef IDLE_THREADS
	proxysql_mysql_thread_t *mysql_threads_idles;
#endif // IDLE_THREADS
	unsigned int get_global_version();
	void wrlock();
 	void wrunlock();
	void rdlock();
	void rdunlock();
	/** @brief Commit staged variables and report grouped variables that retained prior values. */
	MySQLThreadsCommitResult commit();
	/**
	 * @brief Atomically replace and commit a registered integer variable.
	 *
	 * The previous value is read and the replacement is staged and committed while
	 * holding the handler write lock. The caller must supply a valid value for a
	 * registered integer variable.
	 *
	 * @return The variable value observed before the replacement.
	 */
	int set_int_variable_and_commit(const char* name, const char* value);
	char *get_variable(const char *name);
	bool set_variable(const char *name, const char *value);
	char **get_variables_list();
	bool has_variable(const char * name);
	/** Validate an existing setting without changing live configuration. */
	bool validate_variable(const char* name, const char* value) const;
#ifdef PROXYSQL31
	/** @brief Return the handler-owned RSA snapshot manager; ownership is not transferred. */
	MySQL_Caching_Sha2_RSA* caching_sha2_rsa() const { return caching_sha2_rsa_manager_.get(); }
	/** @brief Return the accepted catalog. Caller holds the handler read or write lock. */
	std::shared_ptr<const MySQLServerVersionByInterfaceMap>
	server_version_by_interface_snapshot() const {
		return server_version_by_interface_snapshot_;
	}
#endif

	MySQL_Threads_Handler();
	~MySQL_Threads_Handler();
	
	char *get_variable_string(char *name);
	uint32_t get_variable_uint32(char *name);
	int get_variable_int(const char *name);
	void print_version();
	void init(unsigned int num=0, size_t stack=0);
	proxysql_mysql_thread_t *create_thread(unsigned int tn, void *(*start_routine) (void *), bool);
	void shutdown_threads();
	/**
	 * @brief Rendezvous for all worker and idle threads before they self-delete.
	 *
	 * Worker and idle threads dereference each other's MySQL_Thread objects:
	 * MySQL_Thread::run_MoveSessionsBetweenThreads() reads
	 * mysql_threads_idles[rand()].worker, and the idle branch of
	 * MySQL_Thread::run() reads mysql_threads[rand()].worker and then locks that
	 * worker's myexchange mutex unconditionally. Because the peer is picked at
	 * random and both directions exist, no pthread_join() ordering in
	 * shutdown_threads() can make self-deletion safe -- each thread destroys its
	 * own MySQL_Thread from its own thread function, which pthread_join() only
	 * observes after the fact.
	 *
	 * Destruction must nevertheless stay on the owning thread, because
	 * ~MySQL_Thread() frees __thread variables (mysql_thread___*) and calls
	 * GloMyQPro->end_thread().
	 *
	 * Every worker and idle thread therefore calls this right after
	 * MySQL_Thread::run() returns and before deleting its own MySQL_Thread (and
	 * before clearing its slot in mysql_threads[], which another thread may still
	 * be about to load). It returns only once all of them have left run(), so no
	 * MySQL_Thread is ever freed while another thread may still reach into it.
	 *
	 * The participant count comes from register_thread_before_run_loop(), not from
	 * num_threads: every thread that registers is exactly a thread that will call
	 * this, so the barrier is self-consistent and does not depend on every slot of
	 * mysql_threads[]/mysql_threads_idles[] being populated. That matters because
	 * the rest of this class deliberately tolerates a NULL worker slot (see
	 * signal_all_threads() and the guards in shutdown_threads()).
	 *
	 * @note The wait is unbounded, but adds no new liveness requirement. A thread
	 *   that never leaves run() still holds a non-NULL slot -- it registers right
	 *   after storing that pointer -- so shutdown_threads() would block forever in
	 *   the pthread_join() it performs under exactly that non-NULL guard. Leaving
	 *   run() strictly precedes the thread exit that join waits for, so any hang
	 *   this barrier can produce is a hang the pre-existing join already produced.
	 *   The wait logs via proxy_error() every THREADS_EXIT_REPORT_INTERVAL_US so a
	 *   stalled shutdown is diagnosable instead of silent; it never aborts.
	 */
	void wait_for_all_threads_to_exit_run_loop();
	/**
	 * @brief Register the calling thread as a participant of the shutdown barrier.
	 *
	 * Must be called by each worker/idle thread function before it releases the
	 * start-up gate (`load_`), so that the count is complete before any thread can
	 * enter MySQL_Thread::run() and therefore before any thread can reach
	 * wait_for_all_threads_to_exit_run_loop().
	 */
	void register_thread_before_run_loop();
	int listener_add(const char *iface);
	int listener_add(const char *address, int port);
	int listener_del(const char *iface);
	int listener_del(const char *address, int port);
	void start_listeners();
	void stop_listeners();
	void signal_all_threads(unsigned char _c=0);
	/**
	 * @brief Build an in-memory processlist snapshot for MySQL sessions.
	 *
	 * The returned resultset always uses the canonical `stats_mysql_processlist`
	 * column layout. When `args.query_options.enabled=true`, the snapshot is
	 * post-processed in memory using typed filters, deterministic sorting, and
	 * pagination controls from `processlist_query_options_t`.
	 *
	 * @param args Processlist rendering options and optional query options.
	 * @return Newly allocated resultset owned by the caller.
	 */
	SQLite3_result * SQL3_Processlist(processlist_config_t args);
	SQLite3_result * SQL3_GlobalStatus(bool _memory);
	bool kill_session(uint32_t _thread_session_id);
	unsigned long long get_total_mirror_queue();
	unsigned long long get_status_variable(enum MySQL_Thread_status_variable v_idx, p_th_counter::metric m_idx, unsigned long long conv = 0);
	unsigned long long get_status_variable(enum MySQL_Thread_status_variable v_idx, p_th_gauge::metric m_idx, unsigned long long conv = 0);
	unsigned int get_active_transations();
#ifdef IDLE_THREADS
	unsigned int get_non_idle_client_connections();
#endif // IDLE_THREADS
	unsigned long long get_mysql_backend_buffers_bytes();
	unsigned long long get_mysql_frontend_buffers_bytes();
	unsigned long long get_mysql_session_internal_bytes();
	iface_info *MLM_find_iface_from_fd(int fd) {
		return MLM->find_iface_from_fd(fd);
	}
	void Get_Memory_Stats();
	void kill_connection_or_query(uint32_t _thread_session_id, bool query, char *username);
private:
	// Keep configured counts when startup permissions suppress actual workers.
	// Append fields to preserve existing member offsets used by plugin readers.
	unsigned int configured_num_threads = 0;
};


#endif /* PROXYSQL_MYSQL_THREAD_H */
