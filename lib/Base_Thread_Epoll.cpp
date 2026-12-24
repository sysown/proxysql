/**
 * @file Base_Thread_Epoll.cpp
 * @brief Protocol-independent pieces of the event-driven worker loop
 *        (doc/epoll-worker-loop/DESIGN.md §5–§11), as Base_Thread templates.
 *
 * Compiled only with PROXYSQL_EPOLL_ENGINE (v4.0, Linux). The loops themselves are
 * MySQL_Thread::run_epoll() and PgSQL_Thread::run_epoll().
 */

// The whole translation unit, includes too: below v4.0 it must not even add the
// static initializers of the headers it includes (invariant I-2).
#if defined(PROXYSQL40) && defined(__linux__)

#include "Base_Thread.h"

#include <algorithm>
#include <vector>
#include <poll.h>
#include <sys/stat.h>

#include "cpp.h"
#include "PgSQL_Data_Stream.h"
#include "MySQL_Data_Stream.h"
#include "DataStreamOutputPending.h"
#include "Worker_Engine.h"

#ifdef PROXYSQL_EPOLL_ENGINE

#include "Worker_Epoll_Set.h"
#include "Worker_Epoll_State.h"
#include "Worker_Scheduler.h"

#ifdef PROXYSQL_EPOLL_ENGINE
// The hooks compile to nothing for types without the epoll members (unit-test mocks).
// The real worker and session types must always be hookable.
static_assert(epoll_hookable<MySQL_Thread, MySQL_Session>::value, "MySQL epoll hooks must be active");
static_assert(epoll_hookable<PgSQL_Thread, PgSQL_Session>::value, "PgSQL epoll hooks must be active");
#endif // PROXYSQL_EPOLL_ENGINE

namespace {

/** @brief Calls @p fn on every stream of a session: the client and every backend. */
template<typename S, typename F>
inline void for_each_stream(S *sess, F &&fn) {
	if (sess->client_myds) fn(sess->client_myds);
	if (sess->mybes) {
		for (unsigned int i = 0; i < sess->mybes->len; i++) {
			auto *be = static_cast<decltype(sess->mybe)>(sess->mybes->index(i));
			if (be && be->server_myds) fn(be->server_myds);
		}
	}
}

/** @brief Whether a stream is the entry it claims to be in the thread's poll set. */
template<typename T, typename DS>
inline bool stream_in_poll(T *thr, DS *ds) {
	const int idx = ds->poll_fds_idx;
	return idx >= 0 && (unsigned int)idx < thr->mypolls.len && thr->mypolls.myds[idx] == ds;
}

/** @brief Last client activity, as IdleTime() measures it; 0 if the client is not polled. */
template<typename T, typename S>
inline unsigned long long client_last_activity(T *thr, S *sess) {
	auto *c = sess->client_myds;
	if (c == nullptr || !stream_in_poll(thr, c)) return 0;
	const int idx = c->poll_fds_idx;
	return std::max(thr->mypolls.last_recv[idx], thr->mypolls.last_sent[idx]);
}

/** @brief Whether a backend stream has an operation in flight (the handlers' predicate). */
template<typename DS>
inline bool async_in_flight(DS *ds) {
	// MYDS_BACKEND_NOT_CONNECTED: a backend still connecting, whose wait_until is the connect timeout.
	return (ds->myds_type == MYDS_BACKEND || ds->myds_type == MYDS_BACKEND_NOT_CONNECTED) &&
		ds->myconn && ds->myconn->async_state_machine != ASYNC_IDLE;
}

/** @brief Dispatches a frontend event that may still be queued after a full epoll batch. */
template<typename T, typename DS>
bool dispatch_expiring_frontend(T *thr, DS *ds) {
	if (ds == nullptr || !stream_in_poll(thr, ds)) return false;
	const unsigned int idx = ds->poll_fds_idx;
	pollfd p = thr->mypolls.fds[idx];
	int rc;
	do {
		rc = poll(&p, 1, 0);
	} while (rc < 0 && errno == EINTR);
	if (rc <= 0) return false;
	thr->mypolls.fds[idx].revents = p.revents;
	thr->process_data_on_data_stream(ds, idx);
	return true;
}

/** @brief Whether the PgSQL handler can act on a cancel in this state. */
bool pgsql_cancel_ready(const PgSQL_Session *sess, const PgSQL_Data_Stream *ds) {
	if (ds->myconn == nullptr) return false;
	switch (sess->status) {
	case FAST_FORWARD:
		return true;
	case PROCESSING_STMT_PREPARE:
	case PROCESSING_STMT_EXECUTE:
	case PROCESSING_STMT_DESCRIBE:
	case PROCESSING_STMT_BIND:
	case PROCESSING_STMT_CLOSE:
	case PROCESSING_EXTQ_BATCH:
	case PROCESSING_QUERY:
		return ds->myconn->async_state_machine != ASYNC_IDLE;
	default:
		return false;
	}
}

} // namespace

template<typename T, typename S>
void Base_Thread::epoll_state_build() {
	T* thr = static_cast<T*>(this);
	Epoll_Thread_State &st = *epoll_state;
	for (unsigned int i = 0; i < mysql_sessions->len; i++) {
		S *sess = static_cast<S*>(mysql_sessions->index(i));
		sess->epoll.thread_sess_idx = i;
		sess->epoll.watermark = 0;
		sess->epoll.idle_watermark = 0;
		sess->epoll.last_fired_key = 0;
		sess->epoll.last_fired_parked = false;
		sess->epoll.flags = 0;
		st.hash_set(sess->epoll, sess->thread_session_id);
		// Every session is visited once by a READY pass, as a maintenance tick of the
		// poll loop would do: nothing the poll loop left pending is lost by the switch.
		sess->to_process = 1;
		st.mark_ready(sess->epoll);
	}
	(void)thr;
}

template<typename T, typename S>
void Base_Thread::epoll_on_unregister(unsigned int idx) {
	Epoll_Thread_State &st = *epoll_state;
	S *sess = static_cast<S*>(mysql_sessions->index(idx));
	st.unlink(sess->epoll);
	const unsigned int last = mysql_sessions->len - 1;
	if (idx != last) {
		// remove_index_fast() moves the last session into this slot.
		static_cast<S*>(mysql_sessions->index(last))->epoll.thread_sess_idx = idx;
	}
}

template<typename T, typename S>
bool Base_Thread::epoll_parked(S *sess) {
	T* thr = static_cast<T*>(this);
	auto *c = sess->client_myds;
	if (c == nullptr || !stream_in_poll(thr, c)) return false;
	if (c->DSS != STATE_SLEEP || sess->status != WAITING_CLIENT_DATA) return false;
	if (sess->mirror || sess->healthy == 0 || sess->killed) return false;
	if (sess->waiter_node.session || sess->continuation_queued) return false;
	if (epoll_state->is_ready(sess->epoll)) return false;
	if (sess->pause_until > curtime || sess->to_process) return false;
	// A PgSQL error can release its backend before clearing active_transactions.
	// Keep transaction timeout checks in the maintenance sweep.
	if (sess->active_transactions || sess->has_any_backend()) return false;
	if (c->PSarrayIN && c->PSarrayIN->len) return false;
	if (proxysql_stream_output_pending(*c) || c->data_in_rbio()) return false;
	if constexpr (std::is_same_v<T, PgSQL_Thread>) {
		if (c->pending_poll_revents) return false;
	}
	return true;
}

template<typename T, typename S>
bool Base_Thread::session_idle_for_idle_threads(S *sess) {
	if (epoll_state) {
		return !epoll_state->active.contains(sess->epoll) && !epoll_state->is_ready(sess->epoll);
	}
	T* thr = static_cast<T*>(this);
	auto *c = sess->client_myds;
	if (c == nullptr || !stream_in_poll(thr, c)) return false;
	if (c->DSS != STATE_SLEEP || sess->status != WAITING_CLIENT_DATA) return false;
	if (sess->continuation_queued) return false;
	if (proxysql_stream_output_pending(*c) || sess->pause_until > curtime) return false;
	return !sess->has_any_backend();
}

template<typename T, typename S>
void Base_Thread::poll_publish_idle_sessions() {
	bool replace = false;
	unsigned long long idle_us = 0;
	if constexpr (std::is_same_v<T, PgSQL_Thread>) {
		replace = pgsql_workers_replace_idle_threads();
		idle_us = (unsigned long long)pgsql_thread___session_idle_ms * 1000;
	} else {
		replace = mysql_workers_replace_idle_threads();
		idle_us = (unsigned long long)mysql_thread___session_idle_ms * 1000;
	}
	unsigned long long n = 0;
	if (replace) {
		for (unsigned int i = 0; i < mysql_sessions->len; i++) {
			S *sess = static_cast<S*>(mysql_sessions->index(i));
			if (sess->IdleTime() >= idle_us && session_idle_for_idle_threads<T, S>(sess)) n++;
		}
	}
	epoll_stats.poll_idle_sessions.store(n, std::memory_order_relaxed);
}

template<typename T, typename S>
void Base_Thread::epoll_touched_pass() {
	T* thr = static_cast<T*>(this);
	Epoll_Thread_State &st = *epoll_state;
	unsigned long long connect_timeout_client = 0;
	unsigned long long global_wait_timeout = 0;
	unsigned long long grace_ms = 0;
	if constexpr (std::is_same_v<T, PgSQL_Thread>) {
		connect_timeout_client = (unsigned long long)pgsql_thread___connect_timeout_client;
		global_wait_timeout = (unsigned long long)pgsql_thread___wait_timeout;
	} else {
		connect_timeout_client = (unsigned long long)mysql_thread___connect_timeout_client;
		global_wait_timeout = (unsigned long long)mysql_thread___wait_timeout;
		grace_ms = (unsigned long long)mysql_thread___fast_forward_grace_close_ms;
	}
	while (Epoll_Session_State *e = st.touched.pop_front()) {
		S *sess = static_cast<S*>(e->self);
		const bool was_ready = st.is_ready(*e);
		// (g) as run_SetAllSession_ToProcess0(): only a wake-up sets to_process.
		if (!was_ready) sess->to_process = 0;
		// (a) per-stream body of ProcessAllMyDS_BeforePoll()
		bool shut = false;
		for_each_stream(sess, [&](auto *ds) {
			if (!stream_in_poll(thr, ds)) return;
			const unsigned int idx = (unsigned int)ds->poll_fds_idx;
			thr->mypolls.fds[idx].revents = 0;
			ds->revents = 0;
			const bool waiter_window = st.waiter_window_open && ds->myds_type == MYDS_FRONTEND &&
				sess->waiter_node.session;
			if (!waiter_window) {
				configure_pollout<T>(ds, idx);
			}
			thr->mypolls.epoll_publish(idx);
			if (ds->active == 0) shut = true;
		});
		// (b) a stream was shut (e.g. TLS failure in set_pollout): wake the session once.
		if (shut) {
			if ((e->flags & EPS_SHUT_SEEN) == 0) {
				e->flags |= EPS_SHUT_SEEN;
				sess->to_process = 1;
				st.enqueue_ready(*e);
			}
		} else {
			e->flags &= ~EPS_SHUT_SEEN;
		}
		// (c) PgSQL cancel: wake the session once the connection is active.
		if constexpr (std::is_same_v<T, PgSQL_Thread>) {
			auto *bds = sess->mybe ? sess->mybe->server_myds : nullptr;
			if (bds && bds->cancel_query && pgsql_cancel_ready(sess, bds)) {
				// Setup commands can be active without being able to consume the cancel.
				// Wake once when the client statement can act on it.
				if ((e->flags & EPS_CANCEL_SEEN) == 0) {
					e->flags |= EPS_CANCEL_SEEN;
					sess->to_process = 1;
					st.enqueue_ready(*e);
				}
			} else {
				e->flags &= ~EPS_CANCEL_SEEN;
			}
		}
		// (d) finished mirror, and sessions the body must close. enqueue_ready(), not
		// mark_ready(): re-touching the session evaluated here would never end this pass.
		if ((sess->mirror && sess->status == WAITING_CLIENT_DATA) || sess->healthy == 0 || sess->killed) {
			st.enqueue_ready(*e);
		}
		// (h) a result fetch stopped before the end of what its connection had read. No
		// event reports data that is already in user space, so run the session again in
		// the next iteration, unless something else brings it back: output the client has
		// not taken yet (EPOLLOUT), or a throttle pause (its deadline). Evaluated here,
		// after the handler wrote what the client socket would take.
		if (e->flags & EPS_FETCH_PAUSED) {
			e->flags &= ~EPS_FETCH_PAUSED;
			auto *c = sess->client_myds;
			if ((c == nullptr || !proxysql_stream_output_pending(*c)) && sess->pause_until <= curtime) {
				sess->to_process = 1;
				st.enqueue_ready(*e);
				st.counters.fetch_resumes++;
			}
		}
		// kill hash: ids are assigned inside handlers, which touch their session.
		if (e->hashed_id != sess->thread_session_id) {
			st.hash_set(*e, sess->thread_session_id);
		}
		// (f) ACTIVE or PARKED
		const bool parked = epoll_parked<T, S>(sess);
		if (parked) {
			st.active.remove(*e);
		} else {
			st.active.push_back(*e);
		}
		// (e) deadline (§7): candidates strictly above the watermark
		const uint64_t wm = e->watermark;
		uint64_t d = UINT64_MAX;
		auto cand = [&](uint64_t v) { if (v > wm && v < d) d = v; };
		for_each_stream(sess, [&](auto *ds) {
			if (ds->wait_until && async_in_flight(ds)) cand(ds->wait_until);
		});
		if (sess->pause_until) cand(sess->pause_until);
		if constexpr (std::is_same_v<T, MySQL_Thread>) {
			if (sess->backend_closed_in_fast_forward) {
				cand(sess->fast_forward_grace_start_time + grace_ms * 1000 + 1);
			}
		}
		const unsigned long long last = client_last_activity(thr, sess);
		if (last) {
			if (sess->status == CONNECTING_CLIENT) {
				cand(last + (connect_timeout_client + 1) * 1000);
			}
			if (parked) {
				unsigned long long wt = global_wait_timeout;
				if constexpr (std::is_same_v<T, MySQL_Thread>) {
					wt = std::min(wt, (unsigned long long)sess->wait_timeout);
				}
				// The READY pass does not evaluate this deadline, so its watermark does not
				// cover it: a session that ran after the deadline for another reason (the
				// first pass after a switch to epoll mode, a lowered timeout) and parks
				// only now must still be closed. Only a timer that evaluated the deadline
				// moves idle_watermark; a deadline in the past fires in the next iteration.
				const uint64_t idle_deadline = last + (wt + 1) * 1000;
				if (idle_deadline > e->idle_watermark && idle_deadline < d) d = idle_deadline;
			}
		}
		if (d != UINT64_MAX) {
			st.heap.update_if_earlier(*e, d); // lazy re-keying (§7)
		}
	}
	// Every mask of this iteration is published: register the fds attached since the last
	// wait. A refused ADD sets attach_failed, which the caller checks before waiting.
	thr->mypolls.epoll_flush_attach();
}

template<typename T, typename S>
int Base_Thread::epoll_compute_ttw(int ttw, unsigned long long last_maintenance) {
	Epoll_Thread_State &st = *epoll_state;
	if (!st.ready.empty() || epoll_set->batch_full) return 0;
	auto cap = [&](unsigned long long at) {
		if (at <= curtime) { ttw = 0; return; }
		const unsigned long long ms = (at - curtime + 999) / 1000;
		if (ms < (unsigned long long)ttw) ttw = (int)ms;
	};
	if (!st.heap.empty()) cap(st.heap.top_key());
	cap(last_maintenance + 1000000 + 1);
	if (ttw < 0) ttw = 0;
	return ttw;
}

template<typename T, typename S>
void Base_Thread::epoll_waiter_window(bool open) {
	T* thr = static_cast<T*>(this);
	Epoll_Thread_State &st = *epoll_state;
	st.waiter_window_open = open;
	thr->waiter_lists.for_each_hid([&](unsigned, PgSQL_Waiter_Node *head, size_t) {
		for (auto *n = head; n; n = n->next) {
			auto *sess = static_cast<S*>(n->session);
			auto *c = sess->client_myds;
			if (open) {
				// Periodically allow input reads for every waiter. Between these
				// windows only terminal events should wake the worker.
				if (c && c->fd >= 0) {
					const int idx = c->poll_fds_idx;
					const short events = POLLIN | waiter_client_poll_events();
					if (idx < 0) {
						thr->mypolls.add(events, c->fd, c, curtime);
					} else {
						thr->mypolls.fds[idx].events = events;
						thr->mypolls.epoll_publish(idx);
					}
				}
			} else if (c && c->poll_fds_idx >= 0) {
				// End the read window without losing the disconnect watch.
				thr->mypolls.fds[c->poll_fds_idx].events = waiter_client_poll_events();
				thr->mypolls.epoll_publish(c->poll_fds_idx);
			}
		}
	});
}

template<typename T, typename S>
void Base_Thread::epoll_timers() {
	T* thr = static_cast<T*>(this);
	Epoll_Thread_State &st = *epoll_state;
	unsigned long long connect_timeout_client = 0;
	unsigned long long global_wait_timeout = 0;
	unsigned long long grace_ms = 0;
	if constexpr (std::is_same_v<T, PgSQL_Thread>) {
		connect_timeout_client = (unsigned long long)pgsql_thread___connect_timeout_client;
		global_wait_timeout = (unsigned long long)pgsql_thread___wait_timeout;
	} else {
		connect_timeout_client = (unsigned long long)mysql_thread___connect_timeout_client;
		global_wait_timeout = (unsigned long long)mysql_thread___wait_timeout;
		grace_ms = (unsigned long long)mysql_thread___fast_forward_grace_close_ms;
	}
	while (!st.heap.empty() && st.heap.top_key() <= curtime) {
		const uint64_t key = st.heap.top_key();
		Epoll_Session_State *e = st.heap.pop();
		S *sess = static_cast<S*>(e->self);
		st.counters.timer_fires++;
		// The PARKED idle deadline is evaluated below, and only for a PARKED session.
		const bool parked = !st.active.contains(*e);
#ifdef DEBUG
		// V6: a deadline value fires at most once per session (the watermarks exclude it).
		// One case is not a repeat: the value fired while the session was ACTIVE, which
		// did not evaluate the idle deadline, and fires again now that it is PARKED.
		if (e->last_fired_key == key && (e->last_fired_parked || !parked)) {
			proxy_error("epoll engine V6: session %p fired twice for deadline %llu\n", sess, (unsigned long long)key);
			assert(0);
		}
#endif // DEBUG
		e->last_fired_key = key;
		e->last_fired_parked = parked;
		e->watermark = curtime;
		// Only a fire that evaluates the idle deadline moves its watermark. A key left in
		// the heap can fire while the session is ACTIVE: if that moved idle_watermark, a
		// session that parks later with the same last activity would have its idle deadline
		// excluded, and nothing would close it.
		if (parked) {
			e->idle_watermark = curtime;
		}
		// Live re-check of every candidate kind, with the poll engine's comparisons.
		bool due = false;
		for_each_stream(sess, [&](auto *ds) {
			if (ds->wait_until && async_in_flight(ds) && curtime >= ds->wait_until) due = true;
		});
		if (sess->pause_until && curtime >= sess->pause_until) due = true;
		if constexpr (std::is_same_v<T, MySQL_Thread>) {
			if (sess->backend_closed_in_fast_forward &&
				curtime - sess->fast_forward_grace_start_time > grace_ms * 1000) {
				due = true;
			}
		}
		const unsigned long long sess_time = (parked || sess->status == CONNECTING_CLIENT) ? sess->IdleTime() : 0;
		const bool check = sess->status == CONNECTING_CLIENT && sess_time / 1000 > connect_timeout_client;
		unsigned long long wt = global_wait_timeout;
		if constexpr (std::is_same_v<T, MySQL_Thread>) {
			wt = std::min(wt, (unsigned long long)sess->wait_timeout);
		}
		const bool idle_due = parked && sess_time / 1000 > wt;
		// The next batch may contain input from this client. Check only clients
		// about to expire so idle deadlines still fire under continuous load.
		if ((check || idle_due) && epoll_set->batch_full && dispatch_expiring_frontend(thr, sess->client_myds)) {
			st.mark_ready(*e);
			continue;
		}
		if (idle_due) {
			unsigned int unused_total = 0;
			thr->ProcessAllSessions_MaintenanceLoop(sess, sess_time, unused_total);
			due = true;
		}
		if (due) {
			sess->to_process = 1;
			st.mark_ready(*e);
		} else if (check) {
			st.mark_ready(*e);
		} else {
			st.touch(*e); // re-key at the TOUCHED pass
		}
	}
}

template<typename T, typename S>
void Base_Thread::epoll_sweep(unsigned int &total_active_transactions) {
	T* thr = static_cast<T*>(this);
	Epoll_Thread_State &st = *epoll_state;
	for (Epoll_Session_State *e = st.active.front(); e != nullptr; e = Epoll_Thread_State::Active_List::next(*e)) {
		S *sess = static_cast<S*>(e->self);
		thr->ProcessAllSessions_MaintenanceLoop(sess, sess->IdleTime(), total_active_transactions);
		sess->to_process = 1;
		st.mark_ready(*e, true);
	}
}

template<typename T, typename S>
void Base_Thread::epoll_touch_all() {
	Epoll_Thread_State &st = *epoll_state;
	for (unsigned int i = 0; i < mysql_sessions->len; i++) {
		S *sess = static_cast<S*>(mysql_sessions->index(i));
		// A changed timeout moves a deadline either way. Drop the old key, and the watermark
		// with it: a lowered timeout can put the deadline before the session's last run, and
		// it must still fire.
		st.heap.remove(sess->epoll);
		sess->epoll.watermark = 0;
		sess->epoll.idle_watermark = 0;
		sess->epoll.last_fired_key = 0;
		sess->epoll.last_fired_parked = false;
		st.touch(sess->epoll);
	}
}

template<typename T, typename S>
void Base_Thread::epoll_ready_begin(bool partition_wanted) {
	Epoll_Thread_State &st = *epoll_state;
	st.pass_id++;
	st.in_pass = true;
	while (Epoll_Session_State *e = st.ready.pop_front()) {
		if (!partition_wanted) {
			st.pass_C.push_back(*e); // READY order, as the unpartitioned session scan
			continue;
		}
		S *s = static_cast<S*>(e->self);
		// The partition rules of ProcessAllSessions_Partition() (without its B-band sort).
		const bool has_be = (s->mybe && s->mybe->server_myds);
		const unsigned long long mct = has_be ? s->mybe->server_myds->max_connect_time : 0ULL;
		if (mct != 0) {
			st.pass_B.push_back(*e);
		} else if (has_be && s->mybe->server_myds->myconn != nullptr && s->status != WAITING_CLIENT_DATA) {
			st.pass_A.push_back(*e);
		} else {
			st.pass_C.push_back(*e);
		}
	}
}

Epoll_Session_State *Base_Thread::epoll_ready_next() {
	Epoll_Thread_State &st = *epoll_state;
	Epoll_Session_State *e = st.pass_A.pop_front();
	if (e == nullptr) e = st.pass_B.pop_front();
	if (e == nullptr) e = st.pass_C.pop_front();
	if (e == nullptr) {
		st.in_pass = false;
		return nullptr;
	}
	e->processed_pass = st.pass_id;
	e->watermark = curtime;
	st.touch(*e);
	return e;
}

void Base_Thread::epoll_registered(Epoll_Session_State &e) {
	e.thread_sess_idx = mysql_sessions->len - 1;
	e.watermark = 0;
	e.idle_watermark = 0;
	e.last_fired_key = 0;
	e.last_fired_parked = false;
	e.flags = 0;
	epoll_state->touch(e); // the TOUCHED pass computes the rest, including the hash entry
}

void Base_Thread::epoll_late_collect() {
	Epoll_Thread_State &st = *epoll_state;
	for (Epoll_Session_State *e = st.touched.front(); e != nullptr; e = Epoll_Thread_State::Touched_List::next(*e)) {
		st.late.push_back(*e);
	}
}

Epoll_Session_State *Base_Thread::epoll_late_pop() {
	return epoll_state->late.pop_front();
}

namespace {
/** @brief Cheap signature of the observable state of a session, for the sweep-rescue counter. */
template<typename S>
uint64_t progress_signature(S *s) {
	uint64_t h = 1469598103934665603ULL;
	auto mix = [&](uint64_t v) { h ^= v; h *= 1099511628211ULL; };
	mix((uint64_t)s->status);
	mix((uint64_t)s->healthy);
	mix((uint64_t)s->killed);
	if (s->client_myds) {
		auto *c = s->client_myds;
		mix((uint64_t)c->DSS);
		mix(c->PSarrayOUT ? c->PSarrayOUT->len : 0);
		mix(c->PSarrayIN ? c->PSarrayIN->len : 0);
		mix((uint64_t)c->queueOUT.head);
		mix((uint64_t)c->queueOUT.tail);
	}
	if (s->mybe && s->mybe->server_myds) {
		auto *b = s->mybe->server_myds;
		mix((uint64_t)(uintptr_t)b->myconn);
		mix((uint64_t)b->DSS);
		mix(b->PSarrayIN ? b->PSarrayIN->len : 0);
		mix(b->PSarrayOUT ? b->PSarrayOUT->len : 0);
	}
	return h;
}
} // namespace

template<typename S>
void Base_Thread::epoll_probe_begin(S *sess) {
	Epoll_Thread_State &st = *epoll_state;
	epoll_probe_end<S>();
	if ((sess->epoll.flags & EPS_SWEEP_ONLY) == 0) return;
	sess->epoll.flags &= ~EPS_SWEEP_ONLY;
	if (sess->killed || sess->healthy == 0) return; // a maintenance kill is not a rescue
	if constexpr (std::is_same_v<S, PgSQL_Session>) {
		// libpq reads its socket whether or not an event was reported, so a reply that
		// arrived after the last wait lets a swept session progress. The next wait would
		// have reported it: the sweep rescued nothing. (The MySQL client library only acts
		// on reported events.) One poll() per swept backend in use, once per second.
		auto *b = sess->mybe ? sess->mybe->server_myds : nullptr;
		if (b && b->mypolls && b->poll_fds_idx >= 0) {
			pollfd p = b->mypolls->fds[b->poll_fds_idx];
			p.revents = 0;
			if (p.fd > 0 && poll(&p, 1, 0) > 0) return;
		}
	}
	st.probe = &sess->epoll;
	st.probe_closed = false;
	st.probe_sig = progress_signature(sess);
}

template<typename S>
void Base_Thread::epoll_probe_end() {
	Epoll_Thread_State &st = *epoll_state;
	if (st.probe == nullptr) return;
	S *sess = static_cast<S*>(st.probe->self);
	st.probe = nullptr;
	if (progress_signature(sess) != st.probe_sig && !sess->killed) {
		st.counters.sweep_rescues++;
#ifdef DEBUG
		proxy_debug(PROXY_DEBUG_NET, 1, "epoll engine: sweep rescue, session %p status %d\n", sess, (int)sess->status);
#endif // DEBUG
	}
}

template<typename T, typename S>
void Base_Thread::epoll_kill_candidates(PtrArray &out, const std::vector<uint32_t> &ids) {
	Epoll_Thread_State &st = *epoll_state;
	for (const uint32_t id : ids) {
		Epoll_Session_State *e = st.find(id);
		if (e == nullptr) {
			continue; // not on this thread: the hash holds every assigned id (V4)
		}
		bool dup = false;
		for (unsigned int i = 0; i < out.len; i++) {
			if (out.index(i) == e->self) { dup = true; break; }
		}
		if (!dup) {
			out.add(e->self);
		}
		// The original path forces a maintenance tick, which sets to_process on every
		// session; here only the targets are woken.
		static_cast<S*>(e->self)->to_process = 1;
		st.mark_ready(*e);
	}
}

template<typename T>
void Base_Thread::epoll_publish_stats() {
	if (epoll_set == nullptr || epoll_state == nullptr) {
		epoll_stats.registered_fds = 0;
		epoll_stats.active_sessions = 0;
		return;
	}
	const auto &c = epoll_set->reactor.counters();
	epoll_stats.registered_fds = epoll_set->size();
	epoll_stats.active_sessions = epoll_state->active.size();
	epoll_stats.epoll_ctl_calls = epoll_stats_base.epoll_ctl_calls + c.epoll_ctl_calls;
	epoll_stats.stale_tokens = epoll_stats_base.stale_tokens + c.stale_tokens_dropped;
	epoll_stats.attach_failures = epoll_stats_base.attach_failures + epoll_set->attach_failures;
	epoll_stats.sweep_rescues = epoll_stats_base.sweep_rescues + epoll_state->counters.sweep_rescues;
	// After sweep_rescues: a reader that sees a new count of resumes also sees the rescues up to it.
	epoll_stats.fetch_resumes = epoll_stats_base.fetch_resumes + epoll_state->counters.fetch_resumes;
}

std::vector<std::pair<const char*, std::string>> epoll_status_values(const std::vector<Base_Thread*> &thrs, int engine) {
	unsigned long long in_epoll = 0, to_epoll = 0, to_poll = 0, fds = 0, active = 0;
	unsigned long long ctl = 0, stale = 0, addfail = 0, rescues = 0, resumes = 0;
	for (Base_Thread *t : thrs) {
		const auto r = std::memory_order_relaxed;
		in_epoll += t->epoll_mode_active.load(r) ? 1 : 0;
		to_epoll += t->epoll_switches_to_epoll.load(r);
		to_poll += t->epoll_switches_to_poll.load(r);
		fds += t->epoll_stats.registered_fds.load(r);
		active += t->epoll_stats.active_sessions.load(r);
		ctl += t->epoll_stats.epoll_ctl_calls.load(r);
		stale += t->epoll_stats.stale_tokens.load(r);
		addfail += t->epoll_stats.attach_failures.load(r);
		// Before sweep_rescues, the reverse of the order they are published in, and with
		// acquire: a count of resumes read here then comes with the rescues published before it.
		resumes += t->epoll_stats.fetch_resumes.load(std::memory_order_acquire);
		rescues += t->epoll_stats.sweep_rescues.load(r);
	}
	return {
		{ "Worker_event_engine", worker_event_engine_name(worker_event_engine_effective(engine)) },
		{ "Worker_threads_epoll_mode", std::to_string(in_epoll) },
		{ "Worker_mode_switches_to_epoll", std::to_string(to_epoll) },
		{ "Worker_mode_switches_to_poll", std::to_string(to_poll) },
		{ "Worker_epoll_registered_fds", std::to_string(fds) },
		{ "Worker_epoll_active_sessions", std::to_string(active) },
		{ "Worker_epoll_ctl_calls", std::to_string(ctl) },
		{ "Worker_epoll_stale_events", std::to_string(stale) },
		{ "Worker_epoll_add_failures", std::to_string(addfail) },
		{ "Worker_epoll_sweep_rescues", std::to_string(rescues) },
		{ "Worker_epoll_fetch_resumes", std::to_string(resumes) },
	};
}

#ifdef DEBUG
template<typename T, typename S>
void Base_Thread::epoll_verify(const char *where) {
	T* thr = static_cast<T*>(this);
	Epoll_Thread_State &st = *epoll_state;
	// V4: index and hash integrity
	for (unsigned int i = 0; i < mysql_sessions->len; i++) {
		S *sess = static_cast<S*>(mysql_sessions->index(i));
		if (sess->epoll.thread_sess_idx != i) {
			proxy_error("epoll engine V4 (%s): session %p at %u has thread_sess_idx %u\n", where, sess, i, sess->epoll.thread_sess_idx);
			assert(0);
		}
		if (sess->thread_session_id && st.find(sess->thread_session_id) != &sess->epoll) {
			// Two sessions can share an id only if one is not yet past the handshake.
			proxy_error("epoll engine V4 (%s): session %p id %u missing from the hash\n", where, sess, sess->thread_session_id);
			assert(0);
		}
	}
	for (auto &kv : st.by_id) {
		S *sess = static_cast<S*>(kv.second->self);
		const uint32_t idx = kv.second->thread_sess_idx;
		if (sess->thread_session_id != kv.first || idx >= mysql_sessions->len || mysql_sessions->index(idx) != sess) {
			proxy_error("epoll engine V4 (%s): stale hash entry %u -> %p\n", where, kv.first, sess);
			assert(0);
		}
	}
	// V1: published interest equals a fresh configure_pollout().
	for (unsigned int i = 0; i < thr->mypolls.len; i++) {
		auto *ds = thr->mypolls.myds[i];
		if (ds == nullptr || ds->myds_type == MYDS_LISTENER || ds->sess == nullptr) continue;
		if (ds->myds_type == MYDS_FRONTEND && ds->sess->waiter_node.session) continue;
		if (ds->encrypted && ds->ssl && !SSL_is_init_finished(ds->ssl)) continue; // TLS handshake
		const int32_t slot = thr->mypolls.eslot[i];
		if (slot < 0) continue;
		const short saved = thr->mypolls.fds[i].events;
		configure_pollout<T>(ds, i);
		const short fresh = thr->mypolls.fds[i].events;
		thr->mypolls.fds[i].events = saved;
		const Reactor_Slot *rs = epoll_set->reactor.slot_at((uint32_t)slot);
		const uint32_t want = rs ? rs->want : 0;
		if ((uint32_t)(uint16_t)fresh != want) {
			proxy_error("epoll engine V1 (%s): fd %d type %d session %p status %d: published %u, expected %u\n",
				where, thr->mypolls.fds[i].fd, (int)ds->myds_type, ds->sess, (int)ds->sess->status, want, (unsigned)(uint16_t)fresh);
			assert(0);
		}
		if (rs && rs->fd != thr->mypolls.fds[i].fd) {
			proxy_error("epoll engine V3 (%s): slot fd %d, entry fd %d\n", where, rs->fd, thr->mypolls.fds[i].fd);
			assert(0);
		}
		// V3: the fd is still the socket that was registered, not closed nor replaced by
		// another one with the same number (the kernel drops the registration on close).
		struct stat sb {};
		const uint64_t ino = (rs && fstat(rs->fd, &sb) == 0) ? (uint64_t)sb.st_ino : 0;
		if (rs && rs->installed && ((size_t)slot >= epoll_set->slot_ino.size() || epoll_set->slot_ino[slot] != ino)) {
			proxy_error("epoll engine V3 (%s): fd %d type %d session %p status %d: the registered socket was closed or replaced\n",
				where, rs->fd, (int)ds->myds_type, ds->sess, (int)ds->sess->status);
			assert(0);
		}
	}
	// V2: no session that is neither READY nor running carries an unserved wake-up.
	for (unsigned int i = 0; i < mysql_sessions->len; i++) {
		S *sess = static_cast<S*>(mysql_sessions->index(i));
		if (st.is_ready(sess->epoll)) continue;
		const char *why = nullptr;
		if (sess->killed) why = "killed";
		else if (sess->healthy == 0) why = "healthy==0";
		else if (sess->mirror && sess->status == WAITING_CLIENT_DATA) why = "mirror completed";
		if (why == nullptr) {
			bool lost = false;
			for_each_stream(sess, [&](auto *ds) {
				if (ds->wait_until && async_in_flight(ds) && ds->wait_until > sess->epoll.watermark &&
					!st.heap.contains(sess->epoll)) lost = true;
			});
			if (sess->pause_until && sess->pause_until > sess->epoll.watermark && !st.heap.contains(sess->epoll)) lost = true;
			if (lost) why = "deadline without heap entry";
		}
		if (why == nullptr && !st.active.contains(sess->epoll)) {
			// PARKED: nothing but its client and this deadline can wake the session.
			const unsigned long long last = client_last_activity(thr, sess);
			unsigned long long wt = 0;
			if constexpr (std::is_same_v<T, PgSQL_Thread>) {
				wt = (unsigned long long)pgsql_thread___wait_timeout;
			} else {
				wt = std::min((unsigned long long)mysql_thread___wait_timeout, (unsigned long long)sess->wait_timeout);
			}
			if (last && last + (wt + 1) * 1000 > sess->epoll.idle_watermark && !st.heap.contains(sess->epoll)) {
				why = "PARKED without idle deadline";
			}
		}
		if (why) {
			proxy_error("epoll engine V2 (%s): session %p (id %u, status %d) not ready: %s\n",
				where, sess, sess->thread_session_id, (int)sess->status, why);
			assert(0);
		}
	}
}
#endif // DEBUG

template void Base_Thread::epoll_state_build<MySQL_Thread, MySQL_Session>();
template void Base_Thread::epoll_state_build<PgSQL_Thread, PgSQL_Session>();
template void Base_Thread::epoll_on_unregister<MySQL_Thread, MySQL_Session>(unsigned int);
template void Base_Thread::epoll_on_unregister<PgSQL_Thread, PgSQL_Session>(unsigned int);
template bool Base_Thread::epoll_parked<MySQL_Thread, MySQL_Session>(MySQL_Session*);
template bool Base_Thread::epoll_parked<PgSQL_Thread, PgSQL_Session>(PgSQL_Session*);
template bool Base_Thread::session_idle_for_idle_threads<MySQL_Thread, MySQL_Session>(MySQL_Session*);
template bool Base_Thread::session_idle_for_idle_threads<PgSQL_Thread, PgSQL_Session>(PgSQL_Session*);
template void Base_Thread::poll_publish_idle_sessions<MySQL_Thread, MySQL_Session>();
template void Base_Thread::poll_publish_idle_sessions<PgSQL_Thread, PgSQL_Session>();
template void Base_Thread::epoll_touched_pass<MySQL_Thread, MySQL_Session>();
template void Base_Thread::epoll_touched_pass<PgSQL_Thread, PgSQL_Session>();
template int Base_Thread::epoll_compute_ttw<MySQL_Thread, MySQL_Session>(int, unsigned long long);
template int Base_Thread::epoll_compute_ttw<PgSQL_Thread, PgSQL_Session>(int, unsigned long long);
template void Base_Thread::epoll_kill_candidates<MySQL_Thread, MySQL_Session>(PtrArray&, const std::vector<uint32_t>&);
template void Base_Thread::epoll_kill_candidates<PgSQL_Thread, PgSQL_Session>(PtrArray&, const std::vector<uint32_t>&);
template void Base_Thread::epoll_waiter_window<MySQL_Thread, MySQL_Session>(bool);
template void Base_Thread::epoll_waiter_window<PgSQL_Thread, PgSQL_Session>(bool);
template void Base_Thread::epoll_timers<MySQL_Thread, MySQL_Session>();
template void Base_Thread::epoll_timers<PgSQL_Thread, PgSQL_Session>();
template void Base_Thread::epoll_sweep<MySQL_Thread, MySQL_Session>(unsigned int&);
template void Base_Thread::epoll_sweep<PgSQL_Thread, PgSQL_Session>(unsigned int&);
template void Base_Thread::epoll_touch_all<MySQL_Thread, MySQL_Session>();
template void Base_Thread::epoll_touch_all<PgSQL_Thread, PgSQL_Session>();
template void Base_Thread::epoll_ready_begin<MySQL_Thread, MySQL_Session>(bool);
template void Base_Thread::epoll_ready_begin<PgSQL_Thread, PgSQL_Session>(bool);
template void Base_Thread::epoll_probe_begin<MySQL_Session>(MySQL_Session*);
template void Base_Thread::epoll_probe_begin<PgSQL_Session>(PgSQL_Session*);
template void Base_Thread::epoll_probe_end<MySQL_Session>();
template void Base_Thread::epoll_probe_end<PgSQL_Session>();
template void Base_Thread::epoll_publish_stats<MySQL_Thread>();
template void Base_Thread::epoll_publish_stats<PgSQL_Thread>();
#ifdef DEBUG
template void Base_Thread::epoll_verify<MySQL_Thread, MySQL_Session>(const char*);
template void Base_Thread::epoll_verify<PgSQL_Thread, PgSQL_Session>(const char*);
#endif // DEBUG

#endif // PROXYSQL_EPOLL_ENGINE

#endif // PROXYSQL40 && __linux__
