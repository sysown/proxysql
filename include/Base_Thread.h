#ifndef CLASS_BASE_THREAD_H
#define CLASS_BASE_THREAD_H

#include "proxysql.h"
#include "Hostgroup_Strings.h"
#include "HostgroupPoolStats.h"
#include "Worker_Epoll.h"
#include "gen_utils.h"

typedef struct _thr_id_username_t {
	uint32_t id;
	char *username;
} thr_id_usr;

typedef struct _kill_queue_t {
	pthread_mutex_t m;
	std::vector<thr_id_usr *> conn_ids;
	std::vector<thr_id_usr *> query_ids;
} kill_queue_t;

/**
 * @class Session_Regex
 * @brief Encapsulates regex operations for session handling.
 *
 * This class is used for matching patterns in SQL queries, specifically for
 * settings like sql_log_bin, sql_mode, and time_zone.
 * See issues #509 , #815 and #816
 */
class Session_Regex {
private:
	void* opt;
	void* re;
	char* s;
public:
	Session_Regex(const char* p);
	~Session_Regex();
	bool match(const char* m);
};

class MySQL_Thread;
class PgSQL_Thread;
class MyHGC;
class PgSQL_HGC;
class iface_info;

class Base_Thread {
public:
#ifdef DEBUG 
	// This block is only used for Watchdog unit tests:
	// Specifically for PROXYSQLTEST cases 55 0 and 55 1.
	std::atomic<unsigned int> watchdog_test__simulated_delay_ms {0};
	std::atomic<unsigned int> watchdog_test__missed_heartbeats {0};
#endif // DEBUG

private:
	bool maintenance_loop;

	// Partition-gate state. note_pool_attempt() bumps the counters from the
	// get_MyConn_from_pool() call site; update_partition_gate() consumes them
	// once per outer process_all_sessions iteration. Single-threaded per worker.
	unsigned int partition_pool_attempts = 0;
	unsigned int partition_pool_nulls = 0;
#ifdef PROXYSQL31
	// The value update_partition_gate() last consumed. Kept because the live
	// counter is zeroed at the top of every process_all_sessions() pass, so
	// without it the first connection releases of a pass always look
	// contention-free even in the middle of sustained starvation.
	unsigned int partition_pool_nulls_prev = 0;
#endif // PROXYSQL31
	unsigned int partition_streak = 0;
	bool partition_active = false;
#ifdef PROXYSQL31
	// curtime of the last B-band sort, for PARTITION_SORT_MIN_INTERVAL_US.
	unsigned long long last_partition_sort_time = 0;
#endif // PROXYSQL31

public:
	// Gate thresholds: NULL-ratio (NUM/DEN) classifies a tick as "stressed";
	// STREAK is the number of consecutive disagreeing ticks required to flip
	// the gate state (hysteresis filter against transient bursts).
	static constexpr unsigned int PARTITION_GATE_NULL_RATIO_NUM = 1;
	static constexpr unsigned int PARTITION_GATE_NULL_RATIO_DEN = 20;	// 5%
	static constexpr unsigned int PARTITION_GATE_STREAK         = 3;
	// Below this attempt count a tick carries no signal: gate state and
	// streak are left untouched. Avoids "2/2 NULL = 100% stressed" noise.
	static constexpr unsigned int PARTITION_GATE_MIN_ATTEMPTS   = 4;
	static constexpr unsigned int PARTITION_FAIRNESS_MIN_B      = 4;
#ifdef PROXYSQL31
	// Sorting the whole B band by wait time used to run on every iteration and
	// was removed: it cost ~12% throughput at 500 clients / 50-conn pool under
	// SSL. It is rate limited by TIME rather than by iteration count, because
	// iteration count is not a stable unit -- loop frequency depends on session
	// count and load, so a per-N-iterations gate makes a fast worker sort far
	// more often than a slow one, exactly when it can least afford to. A wall
	// clock bound caps the cost at a known number of sorts per second whatever
	// the loop is doing.
	//
	// Ordering decays between sorts but degrades gracefully: max_connect_time
	// is a fixed offset from when a session began waiting, so it is monotonic
	// in arrival order, and the sessions that matter for the tail are the
	// long-waiting ones whose relative order is stable.
	static constexpr unsigned long long PARTITION_SORT_MIN_INTERVAL_US = 50000;	// 50ms
#endif // PROXYSQL31

	// Called by sessions inside this worker at the get_MyConn_from_pool()
	// call site to feed the gate.
	inline void note_pool_attempt(bool was_null) {
		++partition_pool_attempts;
		if (was_null) ++partition_pool_nulls;
	}

#ifdef PROXYSQL31
	/// True when a session failed to get a connection from the pool in this
	/// pass or the one before it, i.e. somebody is waiting for a connection
	/// right now. Cheap proxy for a real waiter count, using counters the
	/// partition gate already maintains.
	inline bool pool_has_waiters() const {
		return partition_pool_nulls > 0 || partition_pool_nulls_prev > 0;
	}

	// Set at worker initialization, when the number of workers is fixed.
	// Ownership is only needed by the cross-worker capacity policy.
	bool track_backend_ownership = false;

private:
	// Keep the first active server inline: a worker talking to one server
	// needs neither hashing nor allocation, even when its count reaches zero.
	// Store only active server identities; an attached connection keeps its
	// server alive. Idle cached connections are counted separately.
	const void* primary_backend_server = nullptr;
	unsigned int primary_backend_count = 0;
	std::unordered_map<const void*, unsigned int> other_attached_backends;

public:
	void account_backend_attach(const void* server) {
		if (primary_backend_server == server || !primary_backend_count) {
			primary_backend_server = server;
			++primary_backend_count;
			return;
		}
		++other_attached_backends[server];
	}
	void account_backend_detach(const void* server) {
		if (primary_backend_server == server) {
			assert(primary_backend_count);
			if (--primary_backend_count) return;
			// Promote a remaining active server, keeping each identity in
			// exactly one place and dropping the old server's pointer.
			primary_backend_server = nullptr;
			if (!other_attached_backends.empty()) {
				auto it = other_attached_backends.begin();
				primary_backend_server = it->first;
				primary_backend_count = it->second;
				other_attached_backends.erase(it);
			}
			return;
		}
		auto it = other_attached_backends.find(server);
		assert(it != other_attached_backends.end() && it->second);
		if (--it->second == 0) other_attached_backends.erase(it);
	}
	uint64_t attached_to(const void* server) const {
		if (primary_backend_server == server) return primary_backend_count;
		const auto it = other_attached_backends.find(server);
		return it == other_attached_backends.end() ? 0 : it->second;
	}
	// True while this worker holds less than its share of a server's connections.
	// Share out each server on its own: a share of the hostgroup would count
	// servers that cannot be selected now (shunned, draining, too far, backup),
	// and one worker could keep every connection that can be used.
	template<class Connection, class Server>
	bool below_server_share(const Server* server, unsigned workers, PtrArray* cache) const {
		if (workers <= 1) return false;
		const int64_t max_connections = server->shared_max_connections.load(std::memory_order_relaxed);
		if (max_connections <= 0) return false;
		const uint64_t share = static_cast<uint64_t>(max_connections) / workers;
		uint64_t owned = attached_to(server);
		for (unsigned i = 0; i < cache->len && owned < share; ++i)
			owned += static_cast<Connection*>(cache->index(i))->parent == server;
		return owned < share;
	}
	// A locally owned share can be pinned. Suppress shared wakes only when every
	// existing connection and configured slot is attached here. A cached connection
	// that the waiter could not use goes to the pool at the end of the pass, and
	// only a subscription reports that. Called under the manager lock.
	template<class Hostgroup>
	bool owns_all_connections(const Hostgroup& hostgroup) const {
		const uint64_t configured = hostgroup.pool_stats.configured_connections();
		uint64_t attached = 0;
		for (unsigned i = 0; i < hostgroup.mysrvs->cnt(); ++i) {
			const auto* server = hostgroup.mysrvs->idx(i);
			const uint64_t mine = attached_to(server);
			// Include connections above a reduced limit or on a draining server.
			if (mine != static_cast<uint64_t>(server->ConnectionsUsed->conns_length()) +
				server->ConnectionsFree->conns_length()) return false;
			attached += mine;
		}
		return configured && attached >= configured;
	}

	// Unused local connections are published at the end of the worker pass.
	// Retain all releases when there is no demand from waiting sessions.
	// During starvation, publish all releases by default, or retain one in
	// workers * starvation_factor releases when explicitly enabled.
	inline bool should_cache_released_connection(unsigned workers, bool has_local_waiters,
		const HostgroupPoolStats& pool_stats, int starvation_factor, uint64_t& release_counter) const {
		if (workers == 1 || (!has_local_waiters && !pool_has_waiters() && !pool_stats.has_global_waiters())) {
			return true;
		}
		return starvation_factor > 0 &&
			(release_counter++ % (static_cast<uint64_t>(workers) * starvation_factor)) == 0;
	}
#endif // PROXYSQL31

	// Runs the hysteresis state machine from per-tick counters, resets them,
	// and returns whether the partition pass should run. MUST be called every
	// outer iteration of process_all_sessions (even when the partition path
	// is otherwise skipped) so the counters don't accumulate stale.
	bool update_partition_gate();

	unsigned long long curtime;
	unsigned long long last_move_to_idle_thread_time;
	bool epoll_thread;
	int shutdown;
	PtrArray *mysql_sessions;
#if PROXYSQL_WORKER_EPOLL
	// Counted in the maintenance loop, read by the status and metrics.
	std::atomic<unsigned int> non_idle_clients {0};
	Worker_Epoll frontend_epoll;
	template<class T, class S> void switch_frontends(bool enable);
	template<class T, class S> void park_idle_frontends(unsigned idle_ms);
	template<class T, class S> bool resume_frontends(unsigned wait_ms);
#endif
	// Called under the worker mutex. Includes parked sessions by default.
	unsigned session_count(bool include_idle = true) const;
	void *session_at(unsigned i) const;

#if defined(PROXYSQL31) && defined(IDLE_THREADS)
	// Active sessions at the last worker loop, plus queued resumptions.
	// Writers hold myexchange.mutex_resumes so a worker snapshot cannot
	// overwrite a concurrent handoff. Readers use only this atomic hint.
	std::atomic<unsigned int> worker_load {0};
#endif // PROXYSQL31 && IDLE_THREADS
	Session_Regex **match_regexes;

	/**
	 * @brief This thread's copy of the hostgroup attribute strings
	 *   (init_connect, aws_iam_region) that sessions need when they open
	 *   backend connections. See refresh_hostgroup_strings().
	 */
	HostgroupStringsMap hostgroup_strings;
#ifdef PROXYSQL31
	backend_pipeline::Settings pipeline_defaults = backend_pipeline::Settings::defaults();
	bool pipeline_mode_overrides = false;
	bool pipeline_override_active = false;
#endif
	/** @brief servers_table_version that 'hostgroup_strings' was copied at. */
	unsigned int hostgroup_strings_version { 0 };
	/**
	 * @brief Re-copy 'hostgroup_strings' if the servers table changed.
	 * @details Called once per event loop iteration. The check is a plain
	 *   atomic load; the copy (under the Hostgroup Manager lock) happens only
	 *   after a LOAD ... SERVERS TO RUNTIME.
	 */
	template<typename HGM>
	void refresh_hostgroup_strings(HGM* hgm) {
		if (hgm == nullptr || hgm->servers_table_version_relaxed() == hostgroup_strings_version) {
			return;
		}
		HostgroupStringsMap fresh;
		hostgroup_strings_version = hgm->copy_hostgroup_strings(fresh);
		hostgroup_strings.swap(fresh);
#ifdef PROXYSQL31
		pipeline_mode_overrides = pipeline_override_active = false;
		for (const auto& entry : hostgroup_strings) {
			pipeline_mode_overrides |= entry.second.pipeline.mode >= 0;
			pipeline_override_active |= entry.second.pipeline.mode > 0;
		}
#endif
	}
	/** @brief This thread's copy of hostgroup 'hid' attribute strings, nullptr if none is set. */
	const HostgroupStrings* hostgroup_strings_for(unsigned int hid) const {
		const auto it = hostgroup_strings.find(hid);
		return it != hostgroup_strings.end() ? &it->second : nullptr;
	}
#ifdef PROXYSQL31
	int pipeline_mode_for(unsigned int hid) const {
		if (pipeline_mode_overrides) {
			const auto* settings = hostgroup_strings_for(hid);
			if (settings && settings->pipeline.mode >= 0) return settings->pipeline.mode;
		}
		return pipeline_defaults.mode;
	}
	backend_pipeline::Settings pipeline_settings_for(unsigned int hid) const {
		const auto* settings = hostgroup_strings_for(hid);
		return settings ? settings->pipeline.effective(pipeline_defaults) : pipeline_defaults;
	}
	backend_pipeline::Policy pipeline_policy_for(unsigned int hid, backend_pipeline::Warnings default_warnings = backend_pipeline::Warnings::Default) const {
		auto policy = pipeline_settings_for(hid).policy();
		if (policy.warnings == backend_pipeline::Warnings::Default) policy.warnings = default_warnings;
		return policy;
	}
#endif
	Base_Thread();
	~Base_Thread();
	template<typename T, typename S>
	S create_new_session_and_client_data_stream(int _fd);
	template<typename T, typename S>
	void register_session(T, S, bool up_start = true);
	template<typename T>
	void check_timing_out_session(unsigned int n);
	template<typename T>
	void check_for_invalid_fd(unsigned int n);
	template<typename S>
	void ProcessAllSessions_Partition();
	static unsigned int listener_accept_batch_limit(unsigned int num_threads, const iface_info* listener);
	template<typename T>
	void ProcessAllMyDS_AfterPoll();
	template<typename T>
	void read_one_byte_from_pipe(unsigned int n);
	template<typename T, typename DS>
	void tune_timeout_for_myds_needs_pause(DS * myds);
	template<typename T, typename DS>
	void tune_timeout_for_session_needs_pause(DS * myds);
	template<typename T, typename DS>
	void configure_pollout(DS * myds, unsigned int n);
	template<typename T, typename DS>
	bool set_backend_to_be_skipped_if_frontend_is_slow(DS * myds, unsigned int n);
#ifdef IDLE_THREADS
	template<typename T, typename DS> bool move_session_to_idle_mysql_sessions(DS * myds, unsigned int n);
#endif // IDLE_THREADS
	template<typename T, typename S> unsigned int find_session_idx_in_mysql_sessions(S * sess);
	template<typename T> void ProcessAllMyDS_BeforePoll();
	template<typename T, typename S> void run_SetAllSession_ToProcess0();


#if ENABLE_TIMER
	// for now this is not accessible via Admin/Prometheus , thus useful only with gdb
	struct {
		TimerCount Sessions_Handlers;
		TimerCount Connections_Handlers;
	} Timers;
#endif // ENABLE_TIMER

	friend class MySQL_Thread;
	friend class PgSQL_Thread;
};

std::string proxysql_session_type_str(enum proxysql_session_type session_type);

#endif // CLASS_BASE_THREAD_H
