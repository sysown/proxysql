#ifndef __CLASS_WORKER_EPOLL_STATE_H
#define __CLASS_WORKER_EPOLL_STATE_H

/**
 * @file Worker_Epoll_State.h
 * @brief Per-session and per-thread bookkeeping of the event-driven worker loop
 *        (doc/epoll-worker-loop/DESIGN.md §5–§8).
 *
 * A worker in epoll mode keeps intrusive lists of its sessions (READY, TOUCHED, ACTIVE,
 * late), a deadline heap and a `thread_session_id -> session` hash, so that one loop
 * iteration costs O(ready + touched + expired timers) instead of O(all sessions).
 *
 * Everything here exists only with PROXYSQL_EPOLL_ENGINE (v4.0, Linux). The hook macros
 * expand to nothing below that, and are no-ops for threads that are not in epoll mode.
 */

#if defined(PROXYSQL40) && defined(__linux__) && !defined(PROXYSQL_EPOLL_ENGINE)
#define PROXYSQL_EPOLL_ENGINE 1 // as in ProxySQL_Poll.h; this header stays self-contained
#endif

#ifdef PROXYSQL_EPOLL_ENGINE

#include <type_traits>
#include <cstdint>
#include <unordered_map>
#include "Intrusive_List.h"
#include "Session_Timer_Heap.h"

/** @brief Flags of Epoll_Session_State::flags. */
enum Epoll_Session_Flags : uint8_t {
	EPS_SWEEP_ONLY  = 0x01, ///< in READY only because of the ACTIVE maintenance sweep
	EPS_SHUT_SEEN   = 0x02, ///< the client stream was seen shut (active==0) and woken once
	EPS_CANCEL_SEEN = 0x04, ///< a PgSQL cancel_query was seen and woken once
	EPS_FETCH_PAUSED = 0x08, ///< a result fetch stopped before the end of what it had read (Base_Session::result_fetch_paused())
};

/**
 * @brief Epoll-engine bookkeeping of one session; the last member of Base_Session.
 * @details Lists link Epoll_Session_State objects; `self` leads back to the session.
 */
struct Epoll_Session_State {
	void *self = nullptr;                        ///< the owning session (MySQL_Session or PgSQL_Session)
	uint32_t thread_sess_idx = UINT32_MAX;       ///< index in the thread's mysql_sessions (epoll mode only)
	Intrusive_Link<Epoll_Session_State> ready;   ///< READY list, or one of the pass lists A/B/C
	Intrusive_Link<Epoll_Session_State> touched; ///< TOUCHED list
	Intrusive_Link<Epoll_Session_State> active;  ///< ACTIVE list (not PARKED)
	Intrusive_Link<Epoll_Session_State> late;    ///< late/cleanup list of run_late_epoll
	int32_t heap_idx = -1;                       ///< position in the deadline heap (-1: none)
	uint64_t heap_key = 0;                       ///< deadline in the heap (monotonic µs)
	uint64_t watermark = 0;                      ///< deadlines <= watermark are not considered (§7)
	uint64_t idle_watermark = 0;                 ///< as watermark, for the PARKED idle deadline: only a timer moves it (§7)
	uint64_t processed_pass = 0;                 ///< READY pass that last ran this session
	uint64_t last_fired_key = 0;                 ///< V6: last deadline that fired
	uint32_t hashed_id = 0;                      ///< id under which the session is in the hash (0: none)
	uint8_t flags = 0;                           ///< Epoll_Session_Flags
	bool last_fired_parked = false;              ///< V6: that fire found the session PARKED, so it evaluated the idle deadline
};

/** @brief Release-build counters of the event-driven loop of one thread. */
struct Epoll_Thread_Counters {
	uint64_t iterations = 0;     ///< loop iterations in epoll mode
	uint64_t timer_fires = 0;    ///< deadlines popped from the heap
	uint64_t sweep_rescues = 0;  ///< sessions woken only by the ACTIVE sweep that then made progress
	uint64_t fetch_resumes = 0;  ///< paused result fetches the TOUCHED pass queued for the next iteration
};

/**
 * @brief Session lists, deadline heap and id hash of one thread in epoll mode.
 * @details Only the owning worker touches this, always with its thread_mutex held; the admin
 *          thread may call mark_ready() while it holds that mutex (kill_session).
 */
struct Epoll_Thread_State {
	using Ready_List = Intrusive_List<Epoll_Session_State, &Epoll_Session_State::ready>;
	using Touched_List = Intrusive_List<Epoll_Session_State, &Epoll_Session_State::touched>;
	using Active_List = Intrusive_List<Epoll_Session_State, &Epoll_Session_State::active>;
	using Late_List = Intrusive_List<Epoll_Session_State, &Epoll_Session_State::late>;

	Ready_List ready;     ///< sessions to run in the next READY pass
	Ready_List pass_A;    ///< current pass: running with a backend
	Ready_List pass_B;    ///< current pass: acquiring/connecting a backend
	Ready_List pass_C;    ///< current pass: the rest, plus sessions marked ready during the pass
	Touched_List touched; ///< sessions run or changed since the last TOUCHED pass
	Active_List active;   ///< sessions that are not PARKED
	Late_List late;       ///< scratch list of run_late_epoll
	Session_Timer_Heap<Epoll_Session_State> heap;               ///< one deadline per session
	std::unordered_map<uint32_t, Epoll_Session_State*> by_id;  ///< thread_session_id -> session

	bool in_pass = false;            ///< a READY pass is running
	uint64_t pass_id = 0;            ///< id of the current/last READY pass
	bool waiter_window_open = false; ///< the v3.1 waiter 50 ms read window is open (§8)

	/** @brief The session whose sweep rescue is being measured, see Base_Thread::epoll_probe_*. */
	Epoll_Session_State *probe = nullptr;
	bool probe_closed = false;       ///< the probed session was unregistered
	uint64_t probe_sig = 0;          ///< progress signature taken before the probed run

	Epoll_Thread_Counters counters;

	~Epoll_Thread_State() {
		// Leave every session unlinked: sessions outlive this object at teardown.
		ready.clear(); pass_A.clear(); pass_B.clear(); pass_C.clear();
		touched.clear(); active.clear(); late.clear();
		heap.clear();
		for (auto &kv : by_id) kv.second->hashed_id = 0;
		by_id.clear();
	}

	/**
	 * @brief Queues a session for the TOUCHED pass.
	 * @details No-op for a session that is not registered with this thread (for example
	 *          while it is being destroyed after unregister_session()).
	 */
	void touch(Epoll_Session_State &e) {
		if (e.thread_sess_idx == UINT32_MAX) return;
		touched.push_back(e);
	}

	/**
	 * @brief Queues a session for a READY pass (and touches it).
	 * @details During a pass, a session not yet run in it joins the current pass; one already
	 *          run joins the next pass. The caller sets `to_process` when the wake-up needs it.
	 * @param from_sweep true only for the ACTIVE maintenance sweep (sweep-rescue accounting).
	 */
	void mark_ready(Epoll_Session_State &e, bool from_sweep = false) {
		if (e.thread_sess_idx == UINT32_MAX) return;
		touch(e);
		enqueue_ready(e, from_sweep);
	}

	/**
	 * @brief Queues a session for a READY pass without touching it.
	 * @details For the TOUCHED pass itself: the session it is evaluating must not be put
	 *          back on the TOUCHED list, or the pass never ends (a session the READY pass
	 *          must close stays in that state until the READY pass runs). Otherwise as
	 *          mark_ready().
	 * @param from_sweep true only for the ACTIVE maintenance sweep (sweep-rescue accounting).
	 */
	void enqueue_ready(Epoll_Session_State &e, bool from_sweep = false) {
		if (e.thread_sess_idx == UINT32_MAX) return;
		if (e.ready.linked()) {
			if (!from_sweep) e.flags &= ~EPS_SWEEP_ONLY;
			return;
		}
		if (from_sweep) {
			e.flags |= EPS_SWEEP_ONLY;
		} else {
			e.flags &= ~EPS_SWEEP_ONLY;
		}
		if (in_pass && e.processed_pass != pass_id) {
			pass_C.push_back(e);
		} else {
			ready.push_back(e);
		}
	}

	/** @brief Whether the session is queued for a READY pass (next or current). */
	bool is_ready(const Epoll_Session_State &e) const { return e.ready.linked(); }

	/** @brief Records the session under its thread_session_id (id 0 is never recorded). */
	void hash_set(Epoll_Session_State &e, uint32_t id) {
		if (e.hashed_id == id) return;
		hash_erase(e);
		if (id == 0) return;
		by_id[id] = &e;
		e.hashed_id = id;
	}

	/** @brief Removes the session's hash entry if the hash still maps its id to it. */
	void hash_erase(Epoll_Session_State &e) {
		if (e.hashed_id == 0) return;
		auto it = by_id.find(e.hashed_id);
		if (it != by_id.end() && it->second == &e) by_id.erase(it);
		e.hashed_id = 0;
	}

	/** @brief Looks a session up by thread_session_id. */
	Epoll_Session_State *find(uint32_t id) const {
		auto it = by_id.find(id);
		return it == by_id.end() ? nullptr : it->second;
	}

	/** @brief Removes a session from every list, the heap and the hash. Safe if never linked. */
	void unlink(Epoll_Session_State &e) {
		if (e.ready.linked()) {
			if (!ready.remove(e) && !pass_A.remove(e) && !pass_B.remove(e)) pass_C.remove(e);
		}
		touched.remove(e);
		active.remove(e);
		late.remove(e);
		heap.remove(e);
		hash_erase(e);
		if (probe == &e) { probe = nullptr; probe_closed = true; }
		e.flags = 0;
		e.thread_sess_idx = UINT32_MAX;
	}
};

/**
 * @brief Whether Thr and Sess carry the epoll-engine members.
 * @details Mock types in unit tests (e.g. worker_scheduler_cost_unit-t) instantiate
 *          Worker_Scheduler without them; the hooks then compile to nothing.
 */
template<typename Thr, typename Sess, typename = void>
struct epoll_hookable : std::false_type {};
template<typename Thr, typename Sess>
struct epoll_hookable<Thr, Sess, std::void_t<
	decltype(std::declval<Thr&>().epoll_state),
	decltype(std::declval<Sess&>().epoll)>> : std::true_type {};

/** @brief touch() hook; no-op without an epoll-mode state. */
template<typename Thr, typename Sess>
inline void epoll_hook_touch(Thr *thr, Sess *sess) {
	if constexpr (epoll_hookable<Thr, Sess>::value) {
		if (thr != nullptr && thr->epoll_state != nullptr) thr->epoll_state->touch(sess->epoll);
	}
}
/** @brief mark_ready() hook; no-op without an epoll-mode state. */
template<typename Thr, typename Sess>
inline void epoll_hook_mark_ready(Thr *thr, Sess *sess, bool set_to_process) {
	if constexpr (epoll_hookable<Thr, Sess>::value) {
		if (thr != nullptr && thr->epoll_state != nullptr) {
			if (set_to_process) sess->to_process = 1;
			thr->epoll_state->mark_ready(sess->epoll);
		}
	}
}
/** @brief Session-id hash hook; no-op without an epoll-mode state. */
template<typename Thr, typename Sess>
inline void epoll_hook_hash_set(Thr *thr, Sess *sess) {
	if constexpr (epoll_hookable<Thr, Sess>::value) {
		if (thr != nullptr && thr->epoll_state != nullptr)
			thr->epoll_state->hash_set(sess->epoll, sess->thread_session_id);
	}
}

#define EPOLL_TOUCH(thr, sess) epoll_hook_touch((thr), (sess))
#define EPOLL_MARK_READY(thr, sess, set_to_process) epoll_hook_mark_ready((thr), (sess), (set_to_process))
#define EPOLL_HASH_SET(thr, sess) epoll_hook_hash_set((thr), (sess))

#else // PROXYSQL_EPOLL_ENGINE

#define EPOLL_TOUCH(thr, sess) do {} while (0)
#define EPOLL_MARK_READY(thr, sess, set_to_process) do {} while (0)
#define EPOLL_HASH_SET(thr, sess) do {} while (0)

#endif // PROXYSQL_EPOLL_ENGINE
#endif // __CLASS_WORKER_EPOLL_STATE_H
