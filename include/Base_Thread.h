#ifndef CLASS_BASE_THREAD_H
#define CLASS_BASE_THREAD_H

#include "proxysql.h"
#include "Hostgroup_Strings.h"
#include "HostgroupPoolStats.h"
#include "ProxySQL_Poll.h"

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
class iface_info;

class Base_Thread {
public:
#ifdef PROXYSQL_EPOLL_ENGINE
	/**
	 * @brief Epoll registrations of this worker while it is in epoll mode (DESIGN.md §4.0);
	 *        nullptr in poll mode and for thread objects that never run a worker loop.
	 */
	Worker_Epoll_Set *epoll_set = nullptr;
	/**
	 * @brief Enters epoll mode: registers every poll entry with a new epoll instance.
	 * @return false if epoll is unavailable; the thread then stays in poll mode.
	 */
	template<typename T> bool epoll_engine_start();
	/** @brief Drops the epoll state without syscalls; call before sessions are destroyed. */
	template<typename T> void epoll_engine_stop();
	/** @brief Leaves epoll mode at runtime: removes every registration (DEL), then drops the state. */
	template<typename T> void epoll_engine_leave();
	/** @brief Number of client (frontend) streams registered in this thread's poll set. */
	template<typename T> unsigned int epoll_client_count();
	/**
	 * @brief Epoll-mode decision with hysteresis (DESIGN.md §4.0).
	 * @return true if the thread should run in epoll mode: clients >= threshold to
	 *         enter, clients < threshold*3/4 to leave; threshold 0 means always.
	 */
	template<typename T> bool epoll_mode_wanted();
	/**
	 * @brief Applies the mode decision at the maintenance tick: count band plus time guard
	 *        (`*-worker_epoll_switch_interval_ms` since the last switch, 0 = no guard).
	 * @return true if the mode changed.
	 */
	template<typename T> bool epoll_mode_update();
	/** @brief curtime of the last mode switch (0: never switched). */
	unsigned long long epoll_last_mode_switch = 0;
	/// The kernel refused a registration (ENOSPC, ENOMEM): no return to epoll mode before this time.
	unsigned long long epoll_attach_backoff_until = 0;
	/** @brief Switches from poll mode to epoll mode (read by the stats). */
	std::atomic<unsigned long long> epoll_switches_to_epoll {0};
	/** @brief Switches from epoll mode to poll mode (read by the stats). */
	std::atomic<unsigned long long> epoll_switches_to_poll {0};
	/** @brief Whether this thread is currently in epoll mode (read by the stats). */
	std::atomic<bool> epoll_mode_active {false};

	/**
	 * @brief Session lists, deadline heap and id hash of the event-driven loop (DESIGN.md §5);
	 *        non-null exactly while the thread is in epoll mode.
	 */
	Epoll_Thread_State *epoll_state = nullptr;
	/** @brief Counters of the event-driven loop, readable by the stats from any thread. */
	struct Epoll_Stats {
		std::atomic<unsigned long long> registered_fds {0};  ///< fds in the epoll instance now
		std::atomic<unsigned long long> active_sessions {0}; ///< sessions that are not PARKED now
		std::atomic<unsigned long long> epoll_ctl_calls {0}; ///< total epoll_ctl() calls
		std::atomic<unsigned long long> stale_tokens {0};    ///< total events dropped as stale
		std::atomic<unsigned long long> attach_failures {0}; ///< total ADDs refused by the kernel
		std::atomic<unsigned long long> sweep_rescues {0};   ///< total sessions that progressed only after a sweep
		std::atomic<unsigned long long> fetch_resumes {0};   ///< total paused result fetches resumed in the next iteration
		std::atomic<unsigned long long> poll_idle_sessions {0}; ///< poll mode: sessions an idle thread would hold (last maintenance tick)
	} epoll_stats;
	/** @brief Totals of the epoll-mode periods that already ended (owner thread only). */
	struct {
		unsigned long long epoll_ctl_calls = 0, stale_tokens = 0, attach_failures = 0, sweep_rescues = 0, fetch_resumes = 0;
	} epoll_stats_base;

	/** @brief Builds the session lists, heap and hash on entry to epoll mode (every session READY once). */
	template<typename T, typename S> void epoll_state_build();
	/** @brief Unlinks session @p idx of mysql_sessions before its removal, and fixes the moved index. */
	template<typename T, typename S> void epoll_on_unregister(unsigned int idx);
	/** @brief PARKED predicate (DESIGN.md §6.2). */
	template<typename T, typename S> bool epoll_parked(S *sess);
	/**
	 * @brief Whether an idle thread would hold this session now, when the epoll engine
	 *        replaces idle threads (*_workers_replace_idle_threads()).
	 * @details Epoll mode: the session is PARKED. Poll mode: the conditions under which
	 *          move_session_to_idle_mysql_sessions() moves a session, except its idle time,
	 *          which the caller checks. Call on the owner thread or with thread_mutex held.
	 */
	template<typename T, typename S> bool session_idle_for_idle_threads(S *sess);
	/**
	 * @brief Poll mode, at the maintenance tick: publishes how many sessions an idle thread
	 *        would hold (`epoll_stats.poll_idle_sessions`, for Client_Connections_non_idle).
	 */
	template<typename T, typename S> void poll_publish_idle_sessions();
	/** @brief TOUCHED pass (DESIGN.md §5 step 2): interest, wake-ups, classification and deadlines. */
	template<typename T, typename S> void epoll_touched_pass();
	/** @brief Bounds the wait by READY work, the earliest deadline and the next maintenance tick. */
	template<typename T, typename S> int epoll_compute_ttw(int ttw, unsigned long long last_maintenance);
	/** @brief Opens (true) or closes (false) the 50 ms waiter read window (v3.1 rule, §8). */
	template<typename T, typename S> void epoll_waiter_window(bool open);
	/** @brief Pops due deadlines, re-checks each live and marks the due sessions READY (§7). */
	template<typename T, typename S> void epoll_timers();
	/** @brief Maintenance tick over the ACTIVE sessions only (§6.3). */
	template<typename T, typename S> void epoll_sweep(unsigned int &total_active_transactions);
	/** @brief Touches every session (after a variable refresh: deadlines are recomputed). */
	template<typename T, typename S> void epoll_touch_all();
	/** @brief Starts a READY pass: splits READY into the A/B/C partitions. */
	template<typename T, typename S> void epoll_ready_begin(bool partition_wanted);
	/** @brief Next session of the current READY pass; nullptr ends the pass. */
	Epoll_Session_State *epoll_ready_next();
	/** @brief Gives a session just appended to mysql_sessions its index, and touches it. */
	void epoll_registered(Epoll_Session_State &e);
	/** @brief Snapshots the TOUCHED list into the late list (run_late_epoll). */
	void epoll_late_collect();
	/** @brief Pops the next session of the late list; nullptr when empty. */
	Epoll_Session_State *epoll_late_pop();
	/** @brief Starts measuring whether a sweep-only wake-up made progress. */
	template<typename S> void epoll_probe_begin(S *sess);
	/** @brief Ends the measurement started by epoll_probe_begin(). */
	template<typename S> void epoll_probe_end();
	/** @brief Publishes the counters to epoll_stats. */
	template<typename T> void epoll_publish_stats();
	/**
	 * @brief Kill queue lookup through the id hash (DESIGN.md §6.4).
	 * @details Moves the matching sessions into @p out and marks them READY.
	 */
	template<typename T, typename S> void epoll_kill_candidates(PtrArray &out, const std::vector<uint32_t> &ids);
#ifdef DEBUG
	/** @brief Verifiers V1 (interest), V2 (oracle), V3 (fd identity) and V4 (index/hash); assert on failure. */
	template<typename T, typename S> void epoll_verify(const char *where);
#endif // DEBUG
#endif // PROXYSQL_EPOLL_ENGINE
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

	// Unused local connections are published at the end of the worker pass.
	// Retain all releases when there is no demand from waiting sessions.
	// During starvation, publish all releases by default, or retain one in
	// workers * starvation_factor releases when explicitly enabled.
	inline bool should_cache_released_connection(unsigned workers, bool has_local_waiters,
		const HostgroupPoolStats& pool_stats, int starvation_factor, uint64_t& release_counter) const {
		if (workers == 1 || (!has_local_waiters && !pool_has_waiters() && !pool_stats.has_waiters())) {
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
	}
	/** @brief This thread's copy of hostgroup 'hid' attribute strings, nullptr if none is set. */
	const HostgroupStrings* hostgroup_strings_for(unsigned int hid) const {
		const auto it = hostgroup_strings.find(hid);
		return it != hostgroup_strings.end() ? &it->second : nullptr;
	}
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

#ifdef PROXYSQL_EPOLL_ENGINE
/**
 * @brief Status rows of the worker readiness modes (DESIGN.md §9), summed over @p thrs.
 * @param thrs the worker threads of one protocol.
 * @param engine the configured `*-worker_event_engine`.
 * @return (variable name, value) pairs; names are string literals.
 */
std::vector<std::pair<const char*, std::string>> epoll_status_values(const std::vector<Base_Thread*> &thrs, int engine);
#endif // PROXYSQL_EPOLL_ENGINE

#endif // CLASS_BASE_THREAD_H
