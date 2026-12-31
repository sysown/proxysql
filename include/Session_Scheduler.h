#ifndef PROXYSQL_SESSION_SCHEDULER_H
#define PROXYSQL_SESSION_SCHEDULER_H
#include "PgSQL_Scheduler.h"
// Preserve the PR's enum ABI while giving shared code protocol-neutral names.
using Pool_Acquire_Mode = PgSQL_Pool_Acquire_Mode;
using Session_Run_Result = PgSQL_Session_Run_Result;

#ifdef PROXYSQL31
#include <poll.h>
#include <algorithm>
#include <cerrno>
#include "Worker_Epoll.h"

// Waiters apply input backpressure between their periodic read rearms, but
// disconnects must still wake the owning worker, including behind unread data.
constexpr short waiter_client_poll_events() {
#ifdef POLLRDHUP
    return POLLRDHUP;
#else
    return 0; // poll still reports POLLHUP/POLLERR without requesting them.
#endif
}

inline bool waiter_client_terminal(short revents) {
    return revents & (POLLHUP | POLLERR | POLLNVAL | waiter_client_poll_events());
}

template<class S>
inline bool waiter_frontend_alive(S& session) {
	auto *client_myds = session.client_myds;
	if (session.waiter_node.session && client_myds && client_myds->poll_fds_idx < 0) {
#if PROXYSQL_WORKER_EPOLL
		// The owning worker consumes disconnect events before waiter dispatch.
		// A FIN arriving later is observed on the next event-loop pass.
		if (client_myds->fd > 0 && session.thread && session.thread->frontend_epoll.covers_waiter(
				session.frontend_watch, client_myds->fd))
			return session.healthy && !session.killed;
#endif
		// With only periodic rearming or incomplete epoll coverage, check for
		// a half-close even when unread pipelined bytes precede it.
		pollfd front{client_myds->fd, waiter_client_poll_events(), 0};
		int rc;
		rc = 0;
		if (front.fd > 0)
			do { rc = poll(&front, 1, 0); } while (rc < 0 && errno == EINTR);
		if (front.fd <= 0 || rc < 0 || waiter_client_terminal(front.revents)) {
			if (front.revents & POLLNVAL) {
				client_myds->fd = -1;
				if (client_myds->myconn) client_myds->myconn->fd = -1;
			}
			client_myds->shut_soft();
			session.healthy = false;
			session.to_process = 0;
			return false;
		}
	}
	return true;
}

#if PROXYSQL_WORKER_EPOLL
// Whether the session only waits for its client to send something. The rules for
// parking a client and for showing or counting it as idle are the same.
// Called by the worker, or under its mutex.
template<class S>
inline bool session_awaits_client(S& s, unsigned long long now) {
	if (s.status != WAITING_CLIENT_DATA || !s.healthy || s.killed || s.mirror ||
		!s.client_authenticated || s.active_transactions || s.continuation_queued ||
		s.waiter_node.session || s.pause_until > now) return false;
	auto *ds = s.client_myds;
	auto& polls = s.thread->mypolls;
	if (!ds || ds->DSS != STATE_SLEEP || ds->fd <= 0 || ds->wait_until ||
		ds->pause_until > now || ds->mypolls != &polls) return false;
	const unsigned n = ds->poll_fds_idx;
	return n < polls.len && polls.myds[n] == ds;
}

// Whether the client has been idle for idle_ms. A worker with few sessions does not
// park idle clients, but the processlists and Client_Connections_non_idle must still
// tell them apart.
template<class S>
inline bool session_is_idle(S& s, unsigned long long now, unsigned idle_ms) {
	if (!session_awaits_client(s, now) || proxysql_stream_output_pending(*s.client_myds) ||
		s.has_any_backend()) return false;
	const auto& polls = s.thread->mypolls;
	const unsigned n = s.client_myds->poll_fds_idx;
	return std::max(polls.last_recv[n], polls.last_sent[n]) + 1000ULL * idle_ms < now;
}
#endif
#endif
#endif
