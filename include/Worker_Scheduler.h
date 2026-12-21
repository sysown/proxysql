#ifndef PROXYSQL_WORKER_SCHEDULER_H
#define PROXYSQL_WORKER_SCHEDULER_H

#ifdef PROXYSQL31

// Set to 0 to use response-first dispatch for every worker pass.
#define PROXYSQL_INTERLEAVED_DISPATCH 1

#include <algorithm>
#include <deque>
#include <type_traits>
#include "Session_Scheduler.h"
#include "Worker_Epoll_State.h"

// Definitions stay visible to the worker translation units. Each protocol
// instantiates concrete types; there is no runtime protocol or callback dispatch.
template<class Worker, class Session, class Connection, class Pool>
class Worker_Scheduler {
    Worker &worker;
    bool cleanup_needed = false;
    bool refreshing_waiter_deadlines = false;
#if PROXYSQL_INTERLEAVED_DISPATCH
    bool interleaved_dispatch = false;
#endif

public:
    Worker_Scheduler(Worker &w, Pool &) : worker(w) {
        worker.released_hostgroups.clear();
        worker.collecting_releases = std::is_same_v<Session, PgSQL_Session>;
#if PROXYSQL_INTERLEAVED_DISPATCH
        interleaved_dispatch = worker.waiter_lists.empty() && !worker.pool_has_waiters();
#endif
    }
    ~Worker_Scheduler() {
        worker.collecting_releases = false;
        worker.released_hostgroups.clear();
    }
    Worker_Scheduler(const Worker_Scheduler&) = delete;
    Worker_Scheduler& operator=(const Worker_Scheduler&) = delete;

    bool defer_backendless_session(const Session *sess) {
#if PROXYSQL_INTERLEAVED_DISPATCH
        if (interleaved_dispatch) {
            // A checkout earlier in this pass can create a waiter. Once
            // contention appears, defer new work for the rest of the pass.
            interleaved_dispatch = worker.waiter_lists.empty() && !worker.pool_has_waiters();
            // Killed backendless sessions must reach the late-phase cleanup
            // without executing any more client commands.
            if (interleaved_dispatch && !sess->killed) return false;
        }
#endif
        return !(sess->mybe && sess->mybe->server_myds && sess->mybe->server_myds->myconn);
    }

    Session_Run_Result run_session(Session *sess, Pool_Acquire_Mode mode = Pool_Acquire_Mode::Normal,
                                   bool io_only = false) {
        // MySQL still consumes readiness in its poll scan. PostgreSQL's
        // deferred-I/O handler must also run while query execution is paused.
        if constexpr (std::is_same_v<Session, MySQL_Session>) {
            if (io_only) return Session_Run_Result::WaitIO;
        }
        const auto result = sess->run_step(mode, io_only);
        if (result == Session_Run_Result::Runnable) worker.queue_session_continuation(sess);
        EPOLL_TOUCH(&worker, sess);
        return result;
    }

    size_t serve_waiters(unsigned hid, size_t budget, bool retry_unavailable = false) {
        size_t served = 0;
        bool checkout_blocked = false;
        for (auto *node = worker.waiter_lists.head(hid); node && (retry_unavailable || served < budget);) {
            auto *next = node->next;
            auto *waiting = static_cast<Session*>(node->session);
            if (waiting->killed || waiting->healthy == 0) {
                // Defer deletion to the main scan, whose array indices must
                // remain stable while it is interleaving a different session.
                waiting->healthy = 0;
                cleanup_needed = true;
                worker.leave_waiter(waiting, false);
                node = next;
                continue;
            }
            auto *bds = waiting->mybe ? waiting->mybe->server_myds : nullptr;
            if (retry_unavailable && refreshing_waiter_deadlines)
                worker.waiter_lists.observe_deadline(bds);
            const bool deadline_due = bds && bds->max_connect_time && worker.curtime >= bds->max_connect_time;
            // A failed ordinary checkout can stop further speculative retries,
            // but every expired waiter still needs its timeout state machine.
            if (retry_unavailable && !deadline_due && checkout_blocked) {
                // Removal can leave a conservatively early bound. Refresh
                // unknown or expired bounds by visiting every blocked tail.
                if (!refreshing_waiter_deadlines && worker.curtime < worker.waiter_lists.deadline_hint()) break;
                node = next;
                continue;
            }
            if (waiting->pause_until > worker.curtime && !deadline_due &&
                !worker.waiter_lists.wake_pending(hid, *node)) { node = next; continue; }
            if (deadline_due || waiting->pause_until > worker.curtime) waiting->pause_until = 0;
            waiting->to_process = 1;
            const auto waiting_result = run_session(waiting, retry_unavailable
                ? Pool_Acquire_Mode::Normal : Pool_Acquire_Mode::EstablishedOnly);
            if (waiting_result == Session_Run_Result::Close) {
                waiting->healthy = 0;
                cleanup_needed = true;
                worker.leave_waiter(waiting, false);
                node = next;
                continue;
            }
            if (waiting_result == Session_Run_Result::EstablishedUnavailable) {
                // An expired request can unlink itself and start a buffered
                // command in the same step. It needs a normal checkout even
                // when there is no more frontend I/O to schedule it.
                if (!waiting->waiter_node.session) worker.queue_session_continuation(waiting);
                break;
            }
            const bool got = waiting->mybe && waiting->mybe->server_myds && waiting->mybe->server_myds->myconn;
            if (got) {
                worker.leave_waiter(waiting);
                auto *bds = waiting->mybe->server_myds;
                if (bds->fd >= 0 && bds->poll_fds_idx < 0)
                    worker.mypolls.add(POLLIN | POLLOUT, bds->fd, bds, worker.curtime);
                ++served;
            } else if (waiting->status != CONNECTING_SERVER) {
                worker.leave_waiter(waiting);
            } else if (vanilla_pool_checkout(waiting->last_pool_ff,
                       waiting->last_pool_gtid ? "" : nullptr, waiting->last_pool_max_lag_ms)) {
                if (!retry_unavailable) break;
                checkout_blocked = true;
            }
            node = next;
        }
        return served;
    }

    void dispatch_released() {
        // Immediate local reacquisition can strand another MySQL worker with
        // no backend I/O to wake it. Preserve MySQL's batched waiter phase.
        if constexpr (std::is_same_v<Session, MySQL_Session>) return;
        // A synchronous completion may release again. Bound the chain rather
        // than recurse; remaining availability is retried at the next pass.
        size_t i = 0;
        while (i < worker.released_hostgroups.size() && i < 64) {
            const unsigned hid = worker.released_hostgroups[i++];
            serve_waiters(hid, 1);
        }
        worker.released_hostgroups.clear();
    }

    // Released capacity goes to existing waiters before deferred frontend
    // requests perform ordinary checkouts in this late phase.
    // Keep the phase inline in release builds, as it was before extraction.
    __attribute__((always_inline)) inline void run_late(bool no_backend_loop_needed = false) {
        // BEGIN EPOLL-DUP run_late
        dispatch_released();
        // Recovery and expired deadlines still use ordinary pool acquisition.
        refreshing_waiter_deadlines = worker.waiter_lists.begin_deadline_refresh(worker.curtime);
        worker.waiter_lists.for_each_hid([&](unsigned hid, PgSQL_Waiter_Node*, size_t count) {
            serve_waiters(hid, count, true);
        });
        refreshing_waiter_deadlines = false;
        dispatch_released();
        if (no_backend_loop_needed || cleanup_needed) {
            cleanup_needed = false;
            for (unsigned n = 0; n < worker.mysql_sessions->len; ++n) {
                auto *sess = static_cast<Session*>(worker.mysql_sessions->index(n));
                if (!sess->healthy || sess->killed) {
                    worker.close_scheduled_session(n--);
                    continue;
                }
                if (sess->waiter_node.session || sess->continuation_queued) continue;
                if (sess->mybe && sess->mybe->server_myds && sess->mybe->server_myds->myconn) continue;
                if (sess->to_process == 1 && sess->pause_until <= worker.curtime) {
                    const auto result = run_session(sess);
                    if (result == Session_Run_Result::Close) worker.close_scheduled_session(n--);
                    dispatch_released();
                }
            }
            dispatch_released();
        }
        // Only the starting snapshot is drained. Paused or newly queued work
        // remains durable, without extending this worker pass indefinitely.
        size_t remaining = worker.session_continuations.size();
        while (remaining-- && !worker.session_continuations.empty()) {
            auto *sess = worker.session_continuations.front();
            worker.session_continuations.pop_front();
            sess->continuation_queued = false;
            if (sess->healthy && !sess->killed && sess->pause_until > worker.curtime) {
                worker.queue_session_continuation(sess);
                continue;
            }
            const auto result = (!sess->healthy || sess->killed) ? Session_Run_Result::Close : run_session(sess);
            if (result == Session_Run_Result::Close) {
                sess->healthy = 0;
                cleanup_needed = true;
            }
            dispatch_released();
        }
        // A disconnect burst needs one cleanup traversal, rather than one
        // index search per closing continuation. Deletion may release capacity;
        // drain it and reap any waiters that terminate during that handoff too.
        while (cleanup_needed) {
            cleanup_needed = false;
            for (unsigned n = 0; n < worker.mysql_sessions->len; ++n) {
                auto *sess = static_cast<Session*>(worker.mysql_sessions->index(n));
                if (!sess->healthy || sess->killed)
                    worker.close_scheduled_session(n--);
            }
            dispatch_released();
        }
        // END EPOLL-DUP run_late
    }

#ifdef PROXYSQL_EPOLL_ENGINE
    /**
     * @brief Event-driven twin of run_late() (DESIGN.md §5 step 9).
     * @details The two session scans visit the sessions touched in this iteration (every
     *          session whose to_process, health or kill state changed since the TOUCHED
     *          pass) instead of all sessions. Sessions are closed by their maintained index.
     */
    void run_late_epoll(bool no_backend_loop_needed = false) {
        // BEGIN EPOLL-DUP run_late copy sha=2584c2346ee1
        dispatch_released();
        // Recovery and expired deadlines still use ordinary pool acquisition.
        refreshing_waiter_deadlines = worker.waiter_lists.begin_deadline_refresh(worker.curtime);
        worker.waiter_lists.for_each_hid([&](unsigned hid, PgSQL_Waiter_Node*, size_t count) {
            serve_waiters(hid, count, true);
        });
        refreshing_waiter_deadlines = false;
        dispatch_released();
        if (no_backend_loop_needed || cleanup_needed) {
            cleanup_needed = false;
            worker.epoll_late_collect();
            while (Epoll_Session_State *e = worker.epoll_late_pop()) {
                auto *sess = static_cast<Session*>(e->self);
                if (!sess->healthy || sess->killed) {
                    worker.close_scheduled_session(e->thread_sess_idx);
                    continue;
                }
                if (sess->waiter_node.session || sess->continuation_queued) continue;
                if (sess->mybe && sess->mybe->server_myds && sess->mybe->server_myds->myconn) continue;
                if (sess->to_process == 1 && sess->pause_until <= worker.curtime) {
                    const auto result = run_session(sess);
                    if (result == Session_Run_Result::Close) worker.close_scheduled_session(e->thread_sess_idx);
                    dispatch_released();
                }
            }
            dispatch_released();
        }
        // Only the starting snapshot is drained. Paused or newly queued work
        // remains durable, without extending this worker pass indefinitely.
        size_t remaining = worker.session_continuations.size();
        while (remaining-- && !worker.session_continuations.empty()) {
            auto *sess = worker.session_continuations.front();
            worker.session_continuations.pop_front();
            sess->continuation_queued = false;
            EPOLL_TOUCH(&worker, sess);
            if (sess->healthy && !sess->killed && sess->pause_until > worker.curtime) {
                worker.queue_session_continuation(sess);
                continue;
            }
            const auto result = (!sess->healthy || sess->killed) ? Session_Run_Result::Close : run_session(sess);
            if (result == Session_Run_Result::Close) {
                sess->healthy = 0;
                cleanup_needed = true;
            }
            dispatch_released();
        }
        // A disconnect burst needs one cleanup traversal, rather than one
        // index search per closing continuation. Deletion may release capacity;
        // drain it and reap any waiters that terminate during that handoff too.
        while (cleanup_needed) {
            cleanup_needed = false;
            worker.epoll_late_collect();
            while (Epoll_Session_State *e = worker.epoll_late_pop()) {
                auto *sess = static_cast<Session*>(e->self);
                if (!sess->healthy || sess->killed)
                    worker.close_scheduled_session(e->thread_sess_idx);
            }
            dispatch_released();
        }
        // END EPOLL-DUP run_late copy
    }
#endif // PROXYSQL_EPOLL_ENGINE
};

template<class Session>
void queue_session_work(std::deque<Session*> &queue, Session *sess) {
    if (sess->continuation_queued) return;
    sess->continuation_queued = true;
    queue.push_back(sess);
}

template<class Session>
void cancel_session_work(std::deque<Session*> &queue, Session *sess) {
    if (!sess->continuation_queued) return;
    queue.erase(std::remove(queue.begin(), queue.end(), sess), queue.end());
    sess->continuation_queued = false;
}

template<class Session>
bool tune_queued_work_poll_timeout(const std::deque<Session*> &queue, unsigned long long now, int &timeout) {
    for (const auto *sess : queue) {
        if (!sess->healthy || sess->killed || sess->pause_until <= now) return true;
        const auto remaining = sess->pause_until - now;
        const auto delay_ms = remaining / 1000 + (remaining % 1000 != 0);
        if (delay_ms < static_cast<unsigned long long>(timeout)) timeout = static_cast<int>(delay_ms);
    }
    return false;
}

#endif // PROXYSQL31
#endif // PROXYSQL_WORKER_SCHEDULER_H
