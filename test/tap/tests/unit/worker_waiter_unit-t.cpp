#include "tap.h"

#ifdef __linux__
/**
 * Exercise real worker queue/poll cleanup at the handler boundary. The linked
 * handler doubles supply terminal/error/continued-wait outcomes without a
 * backend; session, stream, poll and worker lifetimes are production code.
 */
#include <any>
#include <sstream>
#include <type_traits>
#include <memory>
#include <future>
#include <thread>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#define private public
#include "cpp.h"
#undef private
#include "MySQL_Data_Stream.h"
#include "PgSQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "PgSQL_Query_Processor.h"
#include "MySQL_Logger.hpp"
#include "PgSQL_Logger.hpp"
#include "Worker_Scheduler.h"

extern PgSQL_Threads_Handler *GloPTH;
extern MySQL_Logger *GloMyLogger;
extern PgSQL_Logger *GloPgSQL_Logger;

enum class Outcome { wait, complete, error, killed };
static void *subject;
static Outcome outcome;
static unsigned other_calls;
static void *release_from;
static bool honor_deadlines;
template<class Session> int handle(Session *sess) {
    if (honor_deadlines && sess->mybe && sess->mybe->server_myds &&
        sess->mybe->server_myds->max_connect_time &&
        sess->thread->curtime >= sess->mybe->server_myds->max_connect_time) {
        if (sess != subject) ++other_calls;
        sess->status = WAITING_CLIENT_DATA;
        return 0;
    }
#ifdef PROXYSQL31
    if (sess == release_from) {
        sess->thread->released_hostgroups.push_back(1);
        release_from = nullptr;
    }
#endif
	if (sess != subject) { ++other_calls; return 0; }
	if (outcome == Outcome::complete) sess->status = WAITING_CLIENT_DATA;
	if (outcome == Outcome::killed) sess->killed = true;
	return outcome == Outcome::error ? -1 : 0;
}
extern "C" int __wrap__ZN13MySQL_Session7handlerEv(MySQL_Session *s) { return handle(s); }
#ifdef PROXYSQL31
extern "C" int __wrap__ZN13PgSQL_Session7handlerEb(PgSQL_Session *s, bool io_only) {
	return io_only ? 0 : handle(s);
}
#else
extern "C" int __wrap__ZN13PgSQL_Session7handlerEv(PgSQL_Session *s) { return handle(s); }
#endif
#ifdef PROXYSQL31
static constexpr unsigned buffered_hid = 994;
static PgSQL_Session *buffered;
static PgSQL_Connection *buffered_conn;
#endif
extern "C" PgSQL_Session_Run_Result __wrap__ZN13PgSQL_Session8run_stepE23PgSQL_Pool_Acquire_Modeb(
	PgSQL_Session *s, PgSQL_Pool_Acquire_Mode mode, bool io_only) {
#ifdef PROXYSQL31
	if (s == buffered) {
		if (mode == Pool_Acquire_Mode::EstablishedOnly) {
			s->RequestEnd(s->mybe->server_myds, true);
			s->mybe = s->find_or_create_backend(buffered_hid);
			s->status = CONNECTING_SERVER;
		}
		buffered_conn = PgHGM->get_MyConn_from_pool(buffered_hid, s, false, nullptr, 0, -1, mode);
		return buffered_conn ? Session_Run_Result::WaitIO : Session_Run_Result::EstablishedUnavailable;
	}
#endif
	if (io_only) return PgSQL_Session_Run_Result::WaitIO;
	const int rc = handle(s);
	s->to_process = 0;
	if (rc == -1 || s->killed) {
		s->healthy = false;
		return PgSQL_Session_Run_Result::Close;
	}
	return s->status == CONNECTING_SERVER ? PgSQL_Session_Run_Result::WaitBackend : PgSQL_Session_Run_Result::WaitIO;
}

extern "C" Session_Run_Result __wrap__ZN13MySQL_Session8run_stepE23PgSQL_Pool_Acquire_Modeb(
    MySQL_Session *s, Pool_Acquire_Mode, bool io_only) {
    if (io_only) return Session_Run_Result::WaitIO;
    const int rc = handle(s);
    s->to_process = 0;
    if (rc == -1 || s->killed) {
        s->healthy = false;
        return Session_Run_Result::Close;
    }
    return s->status == CONNECTING_SERVER ? Session_Run_Result::WaitBackend : Session_Run_Result::WaitIO;
}

static void frontend_sockets(int (&fds)[2], bool tcp) {
	if (!tcp) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	} else {
		int listener = socket(AF_INET, SOCK_STREAM, 0);
		sockaddr_in addr {};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (listener < 0 || bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) || listen(listener, 1))
			BAIL_OUT("loopback listener failed");
		socklen_t len = sizeof(addr);
		if (getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len)) BAIL_OUT("loopback address failed");
		fds[1] = socket(AF_INET, SOCK_STREAM, 0);
		if (fds[1] < 0 || connect(fds[1], reinterpret_cast<sockaddr*>(&addr), sizeof(addr))) BAIL_OUT("loopback connect failed");
		fds[0] = accept(listener, nullptr, nullptr);
		close(listener);
		if (fds[0] < 0) BAIL_OUT("loopback accept failed");
	}
	for (int fd : fds) {
		int flags = fcntl(fd, F_GETFL);
		if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) BAIL_OUT("nonblocking frontend failed");
	}
}

template<class Worker, class Session, class Stream>
Session *new_waiter(Worker& worker, int& peer, unsigned hid = 1, unsigned long long deadline = 0, bool tcp = false) {
	int fds[2];
	frontend_sockets(fds, tcp);
	peer = fds[1];
	auto *sess = new Session();
	sess->connections_handler = true;
	sess->thread = &worker;
	sess->status = CONNECTING_SERVER;
	sess->client_myds = new Stream();
	sess->client_myds->sess = sess;
	sess->client_myds->myds_type = MYDS_FRONTEND;
	sess->client_myds->fd = fds[0];
	sess->client_myds->addr.addr = strdup("unit-client");
#ifdef PROXYSQL31
	sess->last_pool_ff = false;
	sess->last_pool_gtid = false;
	sess->last_pool_max_lag_ms = -1;
#endif
	worker.mysql_sessions->add(sess);
	worker.mypolls.add(POLLIN, fds[0], sess->client_myds, worker.curtime);
#ifdef PROXYSQL31
    if (deadline) {
        sess->mybe = sess->find_or_create_backend(hid);
        sess->mybe->server_myds->max_connect_time = deadline;
    }
    worker.enter_waiter(sess, hid);
#else
	// Exercise invalid-index inspection independently of B-band availability.
	worker.mypolls.remove_index_fast(sess->client_myds->poll_fds_idx);
	sess->client_myds->mypolls = nullptr;
#endif
	return sess;
}

#ifdef PROXYSQL31
template<class Worker, class Session, class Stream>
void test_protocol(const char *name) {
	Worker worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	worker.maintenance_loop = false;
	worker.curtime = 1000000;
	const unsigned baseline_polls = worker.mypolls.len;
	for (Outcome expected : {Outcome::complete, Outcome::error, Outcome::killed, Outcome::wait}) {
		int peer;
		Session *sess = new_waiter<Worker, Session, Stream>(worker, peer);
		subject = sess;
		outcome = expected;
		worker.process_all_sessions();
		const bool terminal = expected == Outcome::error || expected == Outcome::killed;
		const bool waiting = expected == Outcome::wait;
		ok(worker.waiter_lists.empty() != waiting, "%s: outcome %d retains only active checkout waiters", name, int(expected));
		ok(worker.mysql_sessions->len == (terminal ? 0u : 1u), "%s: outcome %d disposes only terminal sessions", name, int(expected));
		ok(worker.mypolls.len == baseline_polls + (terminal ? 0u : 1u), "%s: outcome %d retains polling for every live client", name, int(expected));
		while (worker.mysql_sessions->len) {
			auto *s = static_cast<Session*>(worker.mysql_sessions->index(0));
			worker.unregister_session(0);
			delete s;
		}
		close(peer);
	}
	// A completed head must not block the next live waiter in the same hostgroup.
	for (Outcome expected : {Outcome::complete, Outcome::error, Outcome::wait}) {
		int first_peer, second_peer;
		subject = new_waiter<Worker, Session, Stream>(worker, first_peer);
		new_waiter<Worker, Session, Stream>(worker, second_peer);
		outcome = expected;
		other_calls = 0;
		worker.process_all_sessions();
		ok(other_calls == (expected == Outcome::wait ? 0u : 1u), "%s: head outcome %d advances only after the head finishes", name, int(expected));
		while (worker.mysql_sessions->len) {
			auto *s = static_cast<Session*>(worker.mysql_sessions->index(0));
			worker.unregister_session(0);
			delete s;
		}
		close(first_peer);
		close(second_peer);
	}
	int killed_peer;
	auto *killed = new_waiter<Worker, Session, Stream>(worker, killed_peer);
	killed->pause_until = worker.curtime + 10000000;
	killed->killed = true;
	subject = killed;
	outcome = Outcome::wait;
	worker.process_all_sessions();
	ok(worker.mysql_sessions->len == 0 && worker.waiter_lists.empty(), "%s: kill is honored while a waiter is paused", name);
	close(killed_peer);

	int head_peer, tail_peer;
	subject = new_waiter<Worker, Session, Stream>(worker, head_peer);
	auto *tail = new_waiter<Worker, Session, Stream>(worker, tail_peer);
	tail->killed = true;
	outcome = Outcome::wait;
	worker.process_all_sessions();
	ok(worker.mysql_sessions->len == 1, "%s: a still-starved head cannot prevent cleanup of a killed tail", name);
	while (worker.mysql_sessions->len) {
		auto *s = static_cast<Session*>(worker.mysql_sessions->index(0));
		worker.unregister_session(0);
		delete s;
	}
	close(head_peer);
	close(tail_peer);

	int first_fd, middle_fd, last_fd;
	auto *first = new_waiter<Worker, Session, Stream>(worker, first_fd);
	auto *middle = new_waiter<Worker, Session, Stream>(worker, middle_fd);
	auto *last = new_waiter<Worker, Session, Stream>(worker, last_fd);
	worker.leave_waiter(first);
	worker.leave_waiter(middle);
	worker.leave_waiter(last);
	const int middle_idx = middle->client_myds->poll_fds_idx;
	worker.drop_from_poll(middle->client_myds);
	ok(last->client_myds->poll_fds_idx == middle_idx && worker.mypolls.myds[middle_idx] == last->client_myds,
		"%s: indexed removal preserves the moved stream registration", name);
	worker.drop_from_poll(last->client_myds);
	worker.drop_from_poll(last->client_myds);
	ok(worker.mypolls.len == baseline_polls + 1 && first->client_myds->poll_fds_idx >= 0,
		"%s: removing a swapped or already absent stream preserves its peers", name);
	// Exercise the defensive fallback without removing the stream at the stale index.
	first->client_myds->poll_fds_idx = int(worker.mypolls.len) + 5;
	worker.drop_from_poll(first->client_myds);
	ok(worker.mypolls.len == baseline_polls && first->client_myds->mypolls == nullptr,
		"%s: inconsistent index falls back to safe removal", name);
	while (worker.mysql_sessions->len) {
		auto *s = static_cast<Session*>(worker.mysql_sessions->index(0));
		worker.unregister_session(0);
		delete s;
	}
	close(first_fd);
	close(middle_fd);
	close(last_fd);

	// A stream destructor must remove its poll entry even when the session is
	// deleted directly, as happens during worker shutdown.
	int peer;
	auto *sess = new_waiter<Worker, Session, Stream>(worker, peer);
	worker.mysql_sessions->remove_index_fast(0);
	delete sess;
	ok(worker.mypolls.len == baseline_polls && worker.waiter_lists.empty(), "%s: direct waiter destruction leaves no dangling poll entry", name);
	close(peer);
}

template<class Worker, class Session, class Stream>
void test_waiter_disconnect_poll_unix(const char *name) {
	for (bool buffered : {false, true}) {
		Worker worker;
		if (!worker.init()) BAIL_OUT("worker init failed");
		worker.maintenance_loop = false;
		worker.curtime = 1000000;
		worker.last_b_rearm_us = worker.curtime;
		const unsigned baseline = worker.mypolls.len;
		int head_peer, tail_peer;
		auto *head = new_waiter<Worker, Session, Stream>(worker, head_peer);
		auto *tail = new_waiter<Worker, Session, Stream>(worker, tail_peer);
		subject = head;
		outcome = Outcome::wait;
		tail->pause_until = worker.curtime + 10000000;
		if (send(head_peer, "h", 1, 0) != 1 || (buffered && send(tail_peer, "t", 1, 0) != 1)) BAIL_OUT("queued frontend input failed");
		worker.template ProcessAllMyDS_BeforePoll<Worker>();
		ok(head->client_myds->poll_fds_idx >= 0 && tail->client_myds->poll_fds_idx >= 0,
			"%s: waiters retain disconnect watches between read rearms (buffered=%d)", name, buffered);
		ok(poll(worker.mypolls.fds, worker.mypolls.len, 0) == 0,
			"%s: queued waiter input does not wake the disconnect-only poll (buffered=%d)", name, buffered);
		close(tail_peer);
		ok(poll(worker.mypolls.fds, worker.mypolls.len, 100) > 0,
			"%s: a waiter disconnect wakes poll before the next read rearm (buffered=%d)", name, buffered);
		worker.template run_SetAllSession_ToProcess0<Worker, Session>();
		if constexpr (std::is_same_v<Worker, PgSQL_Thread>) worker.ProcessAllMyDS_AfterPoll();
		else worker.template ProcessAllMyDS_AfterPoll<Worker>();
		worker.process_all_sessions();
		ok(worker.mysql_sessions->len == 1 && worker.waiter_lists.head(1) == &head->waiter_node &&
			worker.mypolls.len == baseline + 1,
			"%s: a paused disconnected tail is reaped behind a still-starved head (buffered=%d)", name, buffered);
		char byte = 0;
		ok(recv(head->client_myds->fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 1 && byte == 'h',
			"%s: disconnect handling does not consume the live waiter's input (buffered=%d)", name, buffered);
		worker.leave_waiter(head);
		const int idx = head->client_myds->poll_fds_idx;
		ok(idx >= 0 && (worker.mypolls.fds[idx].events & POLLIN),
			"%s: leaving the waiter queue restores readable polling (buffered=%d)", name, buffered);
		while (worker.mysql_sessions->len) {
			std::unique_ptr<Session> s(static_cast<Session*>(worker.mysql_sessions->index(0)));
			worker.unregister_session(0);
		}
		close(head_peer);
	}
}

template<class Worker, class Session, class Stream>
void test_waiter_disconnect_poll_tcp(const char *name) {
	for (bool reset : {false, true}) {
		Worker worker;
		if (!worker.init()) BAIL_OUT("worker init failed");
		worker.maintenance_loop = false;
		worker.curtime = 1000000;
		const unsigned baseline = worker.mypolls.len;
		int peer;
		auto *sess = new_waiter<Worker, Session, Stream>(worker, peer, 1, 0, true);
		subject = sess;
		outcome = Outcome::wait;
		sess->pause_until = worker.curtime + 10000000;
		if (send(peer, "pending", 7, 0) != 7) BAIL_OUT("queued TCP input failed");
		if (reset) {
			linger immediate {1, 0};
			if (setsockopt(peer, SOL_SOCKET, SO_LINGER, &immediate, sizeof(immediate))) BAIL_OUT("reset linger failed");
			close(peer);
		} else if (shutdown(peer, SHUT_WR)) BAIL_OUT("TCP half-close failed");
		ok(poll(worker.mypolls.fds, worker.mypolls.len, 1000) > 0,
			"%s: queued TCP input does not hide a waiter's %s", name, reset ? "reset" : "half-close");
		worker.template run_SetAllSession_ToProcess0<Worker, Session>();
		if constexpr (std::is_same_v<Worker, PgSQL_Thread>) worker.ProcessAllMyDS_AfterPoll();
		else worker.template ProcessAllMyDS_AfterPoll<Worker>();
		worker.process_all_sessions();
		ok(worker.mysql_sessions->len == 0 && worker.waiter_lists.empty() && worker.mypolls.len == baseline,
			"%s: a TCP %s removes the paused waiter and its poll entry", name, reset ? "reset" : "half-close");
		while (worker.mysql_sessions->len) {
			std::unique_ptr<Session> s(static_cast<Session*>(worker.mysql_sessions->index(0)));
			worker.unregister_session(0);
		}
		if (!reset) close(peer);
	}
}

template<class Worker, class Session, class Stream>
void test_waiter_invalid_fd(const char *name) {
	Worker worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	worker.maintenance_loop = false;
	worker.curtime = 1000000;
	const unsigned baseline = worker.mypolls.len;
	int peer;
	auto *sess = new_waiter<Worker, Session, Stream>(worker, peer);
	sess->pause_until = worker.curtime + 10000000;
	close(sess->client_myds->fd);
	ok(poll(worker.mypolls.fds, worker.mypolls.len, 0) > 0,
		"%s: an invalid waiter descriptor wakes poll", name);
	worker.template run_SetAllSession_ToProcess0<Worker, Session>();
	if constexpr (std::is_same_v<Worker, PgSQL_Thread>) worker.ProcessAllMyDS_AfterPoll();
	else worker.template ProcessAllMyDS_AfterPoll<Worker>();
	worker.process_all_sessions();
	ok(worker.mysql_sessions->len == 0 && worker.waiter_lists.empty() && worker.mypolls.len == baseline,
		"%s: an invalid descriptor removes the paused waiter and its poll entry", name);
	close(peer);
}

template<class Worker, class Session, class Stream>
static void test_deadline_hint(const char *name) {
    Worker worker;
    if (!worker.init()) BAIL_OUT("worker init failed");
    worker.maintenance_loop = false;
    worker.curtime = 1000000;
    int head_peer, tail_peer;
    auto *head = new_waiter<Worker, Session, Stream>(worker, head_peer);
    auto *tail = new_waiter<Worker, Session, Stream>(worker, tail_peer);
    head->mybe = head->find_or_create_backend(1);
    tail->mybe = tail->find_or_create_backend(1);
    head->mybe->server_myds->max_connect_time = worker.curtime + 1000000;
    tail->mybe->server_myds->max_connect_time = worker.curtime + 100;
    subject = head;
    outcome = Outcome::wait;
    honor_deadlines = true;
    other_calls = 0;
    worker.process_all_sessions();
    ok(worker.waiter_lists.deadline_hint() == tail->mybe->server_myds->max_connect_time && !other_calls,
        "%s: unknown deadline hint is refreshed without retrying an unavailable tail", name);
    worker.curtime += 99;
    worker.process_all_sessions();
    ok(tail->waiter_node.session && !other_calls,
        "%s: a future tail deadline does not bypass blocked ordinary recovery", name);
    ++worker.curtime;
    worker.process_all_sessions();
    ok(!tail->waiter_node.session && head->waiter_node.session && other_calls == 1,
        "%s: the exact earliest deadline services an expired tail behind an unavailable head", name);
    worker.process_all_sessions();
    ok(worker.waiter_lists.deadline_hint() == head->mybe->server_myds->max_connect_time,
        "%s: a removed earliest waiter leaves only a conservative stale hint until refresh", name);
    tail->status = CONNECTING_SERVER;
    tail->mybe->server_myds->max_connect_time = worker.curtime + 100;
    worker.enter_waiter(tail, 1);
    tail->mybe->server_myds->max_connect_time = worker.curtime + 20;
    worker.enter_waiter(tail, 1);
    worker.curtime += 20;
    worker.process_all_sessions();
    ok(!tail->waiter_node.session && head->waiter_node.session,
        "%s: lowering an existing tail deadline invalidates a later future bound", name);
    worker.process_all_sessions();
    int other_peer;
    auto *other = new_waiter<Worker, Session, Stream>(worker, other_peer, 2, worker.curtime + 10);
    ok(worker.waiter_lists.deadline_hint() == other->mybe->server_myds->max_connect_time,
        "%s: an earlier deadline in another hostgroup lowers the global bound", name);
    worker.curtime += 10;
    worker.process_all_sessions();
    ok(!other->waiter_node.session && head->waiter_node.session,
        "%s: an expired second hostgroup progresses while the first remains blocked", name);
    head->mybe->server_myds->max_connect_time = 0;
    worker.enter_waiter(head, 1);
    worker.process_all_sessions();
    ok(worker.waiter_lists.deadline_hint() == ~0ULL && head->waiter_node.session,
        "%s: disabled connect deadlines retain a valid unbounded hint", name);
    tail->status = CONNECTING_SERVER;
    tail->mybe->server_myds->max_connect_time = 0;
    worker.enter_waiter(tail, 1);
    tail->mybe->server_myds->max_connect_time = worker.curtime + 10;
    worker.enter_waiter(tail, 1);
    worker.curtime += 10;
    worker.process_all_sessions();
    ok(!tail->waiter_node.session && head->waiter_node.session,
        "%s: a deadline added to an unbounded waiter still expires behind a blocked head", name);
    honor_deadlines = false;
    while (worker.mysql_sessions->len) {
        auto *sess = static_cast<Session*>(worker.mysql_sessions->index(0));
        worker.unregister_session(0);
        delete sess;
    }
    close(head_peer);
    close(tail_peer);
    close(other_peer);
}

template<class Worker, class Session, class Stream, class Connection, class Pool>
static void test_release_phase(Pool *pool, const char *name) {
    Worker worker;
    if (!worker.init()) BAIL_OUT("worker init failed");
    worker.maintenance_loop = false;
    worker.curtime = 1000000;
    int peer;
    auto *sess = new_waiter<Worker, Session, Stream>(worker, peer);
    subject = sess;
    outcome = Outcome::complete;
    {
        Worker_Scheduler<Worker, Session, Connection, Pool> scheduler(worker, *pool);
        worker.released_hostgroups.push_back(1);
        scheduler.dispatch_released();
        if constexpr (std::is_same_v<Session, MySQL_Session>)
            ok(sess->waiter_node.session != nullptr,
                "MySQL: release dispatch defers waiter execution until the normal waiter phase");
        else
            ok(sess->waiter_node.session == nullptr,
                "PgSQL: release dispatch retains immediate waiter execution");
        scheduler.run_late();
        ok(worker.waiter_lists.empty() && sess->status == WAITING_CLIENT_DATA,
            "%s: the normal waiter phase preserves progress after release dispatch", name);
    }
    worker.unregister_session(0);
    delete sess;
    close(peer);
}

static void test_mysql_backendless_scan() {
    MySQL_Thread worker;
    if (!worker.init()) BAIL_OUT("worker init failed");
    worker.maintenance_loop = false;
    worker.curtime = 1000000;
    int peer;
    auto *ready = new_waiter<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>(worker, peer);
    worker.leave_waiter(ready);
    ready->status = PROCESSING_QUERY;
    ready->to_process = 1;
    subject = ready;
    outcome = Outcome::complete;
    worker.process_all_sessions();
    ok(!ready->to_process && worker.mysql_sessions->len == 1,
        "MySQL: backendless work deferred by the main scan still runs in the late phase");
    worker.unregister_session(0);
    delete ready;
    close(peer);

    int waiter_peer, holder_peer;
    auto *waiter = new_waiter<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>(worker, waiter_peer);
    auto *holder = new_waiter<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>(worker, holder_peer);
    worker.leave_waiter(holder);
    holder->mybe = holder->find_or_create_backend(1);
    auto *conn = new MySQL_Connection();
    holder->mybe->server_myds->myconn = conn;
    holder->status = PROCESSING_QUERY;
    holder->to_process = 1;
    subject = waiter;
    outcome = Outcome::error;
    release_from = holder;
    worker.process_all_sessions();
    ok(worker.mysql_sessions->len == 1 && worker.mysql_sessions->index(0) == holder && worker.waiter_lists.empty(),
        "MySQL: waiter recovery closes a session already visited by the main scan");
    holder->mybe->server_myds->myconn = nullptr;
    delete conn;
    worker.unregister_session(0);
    delete holder;
    close(waiter_peer);
    close(holder_peer);
}

#endif // PROXYSQL31

// A real processlist request must tolerate clients deliberately removed from
// poll, and preserve the timestamp behavior of clients still registered there.
template<class Worker, class Session, class Stream, class Connection, class Manager, class Slot>
void test_processlist(const char *name, Manager *manager, Slot *&slots, unsigned time_column) {
	Worker worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	worker.curtime = 1000000;
	Slot slot {};
	slot.worker = &worker;
	auto *saved_slots = slots;
	auto saved_threads = manager->num_threads;
	slots = &slot;
	manager->num_threads = 1;
	int peer;
	auto *sess = new_waiter<Worker, Session, Stream>(worker, peer);
	if constexpr (std::is_same<Connection, PgSQL_Connection>::value)
		sess->client_myds->myconn = new Connection(true);
	else
		sess->client_myds->myconn = new Connection();
	sess->client_myds->client_addr = static_cast<sockaddr*>(calloc(1, sizeof(sockaddr)));
	sess->client_myds->client_addr->sa_family = AF_UNIX;
#ifdef PROXYSQL31
	// Exercise absent/stale poll metadata separately from the persistent
	// disconnect watch now installed by enter_waiter().
	worker.drop_from_poll(sess->client_myds);
#endif
	sess->start_time = 100000;
	processlist_config_t config {};
	auto check_time = [&](const char *expected, const char *context) {
		auto *rows = manager->SQL3_Processlist(config);
		ok(rows && rows->rows_count == 1 && rows->rows[0]->fields[time_column] &&
			strcmp(rows->rows[0]->fields[time_column], expected) == 0,
			"%s: %s (expected %s ms, got %s)", name, context, expected,
			rows && rows->rows_count == 1 ? rows->rows[0]->fields[time_column] : "missing");
		delete rows;
	};
	check_time("900", "off-poll waiter processlist uses session age");
	sess->client_myds->poll_fds_idx = worker.mypolls.len;
	check_time("900", "out-of-range poll index falls back to session age");
	sess->client_myds->poll_fds_idx = 0; // worker notification pipe, not this client
	check_time("900", "index belonging to another stream cannot supply client timestamps");
	sess->client_myds->poll_fds_idx = -1;
	sess->start_time = 2000000;
	check_time("0", "future session timestamp is clamped");
	sess->start_time = 100000;
	sess->status = WAITING_CLIENT_DATA;
	ok(sess->IdleTime() == 0, "%s: an unregistered frontend has no poll-based idle age", name);
#ifdef PROXYSQL31
	worker.leave_waiter(sess);
#else
	worker.mypolls.add(POLLIN, sess->client_myds->fd, sess->client_myds, worker.curtime);
#endif
	int idx = sess->client_myds->poll_fds_idx;
	worker.mypolls.last_sent[idx] = 700000;
	worker.mypolls.last_recv[idx] = 800000;
	check_time("200", "registered frontend retains last I/O age");
	ok(sess->IdleTime() == 200000, "%s: registered idle age is preserved", name);
	worker.unregister_session(0);
	delete sess;
	close(peer);
	slots = saved_slots;
	manager->num_threads = saved_threads;
}

#ifdef PROXYSQL31
static void test_mysql_timeout() {
	MySQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	mysql_thread___wait_timeout = 10000;
	mysql_thread___poll_timeout = 2000;
	mysql_thread___poll_timeout_on_failure = 10;
	worker.mypolls.poll_timeout = 10000; // configured 10 ms retry, in microseconds
	PgSQL_Waiter_Node node;
	worker.waiter_lists.push_back(node);
	ok(worker.run_ComputePollTimeout() == 10, "MySQL: waiters preserve the configured retry timeout without a throughput signal");
	worker.mypolls.poll_timeout = 0;
	mysql_thread___poll_timeout_on_failure = 10;
	ok(worker.run_ComputePollTimeout() == 10, "MySQL: off-poll waiters keep bounded retries when an unrelated wake clears the timeout");
	worker.mypolls.poll_timeout = 500;
	ok(worker.run_ComputePollTimeout() == 0, "MySQL: an earlier deadline is never extended");
	worker.waiter_lists.unlink(node);
}

static void test_pgsql_timeout() {
	PgSQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	pgsql_thread___poll_timeout = 2000;
	pgsql_thread___poll_timeout_on_failure = 10;
	worker.curtime = 1000000;
	worker.mypolls.poll_timeout = 10000;
	PgSQL_Waiter_Node node;
	worker.waiter_lists.push_back(node);
	ok(worker.run_ComputePollTimeout() == 10, "PgSQL: no throughput preserves the configured failure timeout");
	worker.status_variables.stvar[st_var_queries] += 2000;
	ok(worker.run_ComputePollTimeout() == 10, "PgSQL: unrelated throughput does not shorten waiter retries");
	worker.mypolls.poll_timeout = 500;
	ok(worker.run_ComputePollTimeout() == 0, "PgSQL: throughput never extends an earlier deadline");
	worker.curtime += 2200000;
	worker.mypolls.poll_timeout = 10000;
	ok(worker.run_ComputePollTimeout() == 10, "PgSQL: a quiet hostgroup keeps its bounded recovery timeout");
	worker.mypolls.poll_timeout = 0;
	pgsql_thread___poll_timeout_on_failure = 10;
	ok(worker.run_ComputePollTimeout() == 10, "PgSQL: quiet off-poll waiters keep bounded retries when the timeout resets");
	worker.waiter_lists.unlink(node);
}

// Use a deterministic clock and model the final slot on two servers. The
// scheduler must give an old request a chance without blocking spare capacity.
static void test_pool_fairness() {
	struct Used {
		unsigned count = 1;
		unsigned conns_length() const { return count; }
	} used;
	struct Server {
		Used *ConnectionsUsed;
		unsigned max_connections = 2;
		unsigned weight = 1;
		uint64_t pool_hold_turn = 0;
	} first{&used}, second{&used};
	PoolFairness pool;
	PoolFairness::Waiter a, b;
	uint64_t now = 1000000;
	unsigned clocks = 0;
	const auto no_capacity = [] { return false; };
	auto clock = [&clocks, &now] { ++clocks; return now; };
	PoolFairness::Request first_request, other;
	std::atomic<bool> armed{false};
	ok(!pool.defer(&other, &first, clock) && !clocks, "normal checkout skips the clock");
	pool.subscribe(a, first_request, now, 0, -1, armed);
	ok(a.queued() && !a.wake_pending(), "ordinary miss subscribes even without peer progress");
	pool.released(&first, clock);
	ok(a.wake_pending(), "a release before poll marks the head runnable");
	now += 3000;
	ok(!pool.defer(&other, &first, clock), "the reservation expires from publication before the first competitor");
	pool.acquired(&other, &first, no_capacity);
	pool.released(&first, clock);
	ok(pool.defer(&other, &first, clock), "a new return protects the final slot again");
	ok(!pool.defer(&first_request, &first, clock), "the preferred local head can acquire");
	ok(!pool.defer(&other, &second, clock), "another server remains available");
	used.count = 0;
	ok(!pool.defer(&other, &first, clock), "spare capacity stays available");
	used.count = 1;
	now += 3000;
	ok(!pool.defer(&other, &first, clock), "the grace period expires if the worker cannot run");
	pool.acquired(&other, &first, no_capacity);
	ok(pool.defer(&other, &first, clock), "the next release retries a missed handoff");
	ok(a.queued(), "another session cannot hide a stalled queue head");
	now += 3000;
	pool.acquired(&other, &second, no_capacity);
	Server *candidates[] = {&second, &first};
	unsigned count = 2;
	uint64_t weight = 2;
	pool.filter(other, candidates, count, weight, clock);
	ok(count == 2 && weight == 2, "an unrelated checkout cannot renew an expired hold on the same slot");
	// Once the first server disappears, a survivor can offer a turn.
	count = 1;
	weight = 1;
	pool.filter(other, candidates, count, weight, clock);
	ok(!count && !weight, "a surviving server can offer the next turn after grace expires");
	now += 3000;
	candidates[0] = &first;
	count = 1;
	weight = 1;
	pool.filter(other, candidates, count, weight, clock);
	ok(count == 1 && weight == 1, "a different routing view cannot renew the original hold");
	pool.acquired(&other, &first, no_capacity);
	ok(pool.defer(&other, &first, clock), "the original slot can be held again after use");
	ok(!pool.defer(&other, &second, clock),
		"another server stays available during the new hold");
	pool.acquired(&first_request, &second, no_capacity);
	ok(pool.empty(), "service of the stalled head releases preference");
	pool.subscribe(b, other, now, now, -1, armed);
	ok(pool.empty(), "an expired request never claims a turn");
	pool.subscribe(b, other, now, now + 250000, -1, armed);
	pool.subscribe(a, first_request, now, now + 100000, -1, armed);
	ok(a.queued() && pool.defer(&first_request, &first, clock), "workers are served in subscription order");
	b.cancel();
	ok(!pool.defer(&first_request, &first, clock), "cancelling the head passes preference to the next worker");
	a.cancel();
	ok(pool.empty(), "drained queue stops deferring checkouts");

	// Unlike a disconnect, service of the head consumes the released slot.
	int fds[2];
	if (pipe(fds)) BAIL_OUT("wake pipe failed");
	PoolFairness::Waiter served, waiting;
	armed = true;
	pool.subscribe(served, first_request, now, 0, fds[1], armed);
	pool.subscribe(waiting, other, now, 0, fds[1], armed);
	pool.notify();
	unsigned char wake = 1;
	ok(!armed && read(fds[0], &wake, 1) == 1 && wake == 0, "an armed worker gets a control-pipe wake");
	pool.notify();
	ok(served.wake_pending() && !waiting.wake_pending(), "only the head receives the release");
	pool.acquired(&first_request, &first, no_capacity);
	ok(!served.queued() && waiting.queued() && !waiting.wake_pending(),
		"a successful checkout does not forward the consumed wakeup");
	waiting.cancel();

	pool.subscribe(served, first_request, now, now + 750000, fds[1], armed);
	pool.subscribe(waiting, other, now, 0, fds[1], armed);
	now += 750000;
	ok(served.queued() && !pool.defer(&other, &first, clock),
		"a queued head cannot reserve a slot after its connect deadline");
	pool.notify();
	pool.notify();
	pool.acquired(&first_request, &first, [] { return true; });
	ok(!served.queued() && waiting.queued() && waiting.wake_pending(),
		"coalesced releases wake the successor when capacity remains after checkout");
	waiting.cancel();
	pool.subscribe(served, first_request, now, 0, fds[1], armed);
	pool.subscribe(waiting, other, now, 0, fds[1], armed);
	pool.notify();
	pool.subscribe(served, first_request, now, 0, fds[1], armed);
	ok(!served.wake_pending() && !waiting.wake_pending(), "a failed wake does not create a wakeup loop");
	pool.notify();
	ok(waiting.wake_pending() && !served.wake_pending(), "a failed head yields priority on the next release");
	waiting.cancel();
	served.cancel();
	pollfd fd{fds[0], POLLIN, 0};
	ok(!poll(&fd, 1, 0), "busy workers get readiness without redundant pipe writes");
	close(fds[0]);
	close(fds[1]);
}

template<class Worker, class Session, class Stream, bool spare, class Pool>
static void test_cross_worker_wait(Pool *pool, const char *name) {
	// Keep the second worker parked while the first disconnects. Each
	// worker owns thread-local query processor state.
	constexpr unsigned hid = spare ? 995 : 990;
	pool->wrlock();
	auto *hg = pool->MyHGC_lookup(hid);
	pool->wrunlock();
	auto join_queue = [hg, pool](Worker& worker, int& peer) {
		if (!worker.init()) BAIL_OUT("worker init failed");
		worker.curtime = 1000000;
		auto *s = new_waiter<Worker, Session, Stream>(worker, peer, hid);
		worker.leave_waiter(s);
		s->hostgroup_pool_wait.observe(&hg->pool_stats, worker.curtime, false, hid);
		worker.enter_waiter(s, hid);
		s->scheduler_managed = true;
		hg->pool_stats.record_acquisition();
		hg->pool_stats.record_acquisition();
		worker.curtime += 1000000;
		pool->get_MyConn_from_pool(hid, s, false, nullptr, 0, -1);
		s->scheduler_managed = false;
		return s;
	};
	Worker a;
	int pa;
	join_queue(a, pa);
	ok(!hg->pool_fairness.empty(), "%s: stalled local head registers with the shared pool", name);
	std::promise<int> ready;
	std::promise<void> release;
	auto discard = [pool](auto *conn) {
		if (!conn) return;
		conn->send_quit = false; // checkout only, no backend socket was opened
		pool->destroy_MyConn_from_pool(conn);
	};
	bool granted = false;
	bool successor_pending = false;
	bool signaled = false, retried = false;
	std::thread peer_worker([&join_queue, &ready, &release, &granted, &successor_pending, &signaled, &retried, pool, hg, discard] {
		Worker b;
		int pb;
		auto *s = join_queue(b, pb);
		ready.set_value(b.pipefd[0]);
		release.get_future().wait();
		unsigned char bytes[2];
		signaled = read(b.pipefd[0], bytes, sizeof(bytes)) == 1 && bytes[0] == 0;
		s->pause_until = b.curtime + 50000;
		Worker_Scheduler<Worker, Session, void, Pool> scheduler(b, *pool);
		scheduler.serve_waiters(hid, 1, true);
		retried = !s->pause_until;
		s->scheduler_managed = true;
		auto *conn = pool->get_MyConn_from_pool(hid, s, false, nullptr, 0, -1);
		granted = conn != nullptr;
		successor_pending = !hg->pool_fairness.empty();
		discard(conn);
		b.close_scheduled_session(0);
		close(pb);
	});
	pollfd wake{ready.get_future().get(), POLLIN, 0};
	// Make a slot available before the first worker disconnects.
	pool->wrlock();
	int rc = pool->create_new_server_in_hg(hid, {"handoff", 1234, "unit"}, {1, 1, 0});
	pool->wrunlock();
	if (rc) BAIL_OUT("server init failed");
	// Return capacity while the other worker is parked. The first
	// competing checkout must not send a second wakeup.
	auto *held = pool->get_MyConn_from_pool(hid, nullptr, false, nullptr, 0, -1);
	if (!held) BAIL_OUT("initial checkout failed");
	held->largest_query_length = UINT_MAX;
	held->send_quit = false;
	pool->push_MyConn_to_pool(held);
	pollfd head_wake{a.pipefd[0], POLLIN, 0};
	ok(poll(&head_wake, 1, 0) == 1 && poll(&wake, 1, 0) == 0,
		"%s: release wakes only the first worker", name);
	a.close_scheduled_session(0);
	close(pa);
	ok(!hg->pool_fairness.empty() && poll(&wake, 1, 0) == 1 && (wake.revents & POLLIN),
		"%s: disconnect forwards an outstanding wake to the parked worker", name);
	auto *peer = new_waiter<Worker, Session, Stream>(a, pa, hid);
	peer->scheduler_managed = true;
	auto checkout = [pool, peer] { return pool->get_MyConn_from_pool(hid, peer, false, nullptr, 0, -1); };
	if (spare) {
		pool->wrlock();
		rc = pool->create_new_server_in_hg(hid, {"spare", 1235, "unit"}, {1, 2, 0});
		pool->wrunlock();
		if (rc) BAIL_OUT("second server init failed");
		a.variables.min_num_servers_lantency_awareness = 2;
		hg->mysrvs->idx(0)->current_latency_us = 100;
		hg->mysrvs->idx(1)->current_latency_us = 300;
	}
	auto *conn = checkout();
	if (spare)
		ok(conn && conn->parent->port == 1235, "%s: a peer can use a slower eligible server while the faster one is held", name);
	else
		ok(!conn, "%s: another worker yields the last slot", name);
	discard(conn);
	release.set_value();
	peer_worker.join();
	ok(signaled && retried, "%s: one wakeup lets a paused head retry before the timer expires", name);
	// A competitor that missed the reserved slot subscribed in the same
	// critical section. A competitor using spare capacity did not miss.
	ok(granted && successor_pending == !spare, "%s: checkout leaves only the blocked competitor subscribed", name);
	conn = checkout();
	ok(conn && hg->pool_fairness.empty(), "%s: successor checkout drains the queue after handoff", name);
	discard(conn);
	a.close_scheduled_session(0);
	close(pa);
}

template<class Worker, class Session, class Stream, class Pool>
static void test_wait_subscription(Pool *pool, const char* name) {
	constexpr unsigned hid = 997;
	Worker worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	worker.curtime = 1000000;
	pool->wrlock();
	auto* hg = pool->MyHGC_lookup(hid);
	pool->wrunlock();

	int first_fd, next_fd;
	auto* first = new_waiter<Worker, Session, Stream>(worker, first_fd, hid, 2500000);
	worker.leave_waiter(first);
	first->hostgroup_pool_wait.observe(&hg->pool_stats, worker.curtime, false, hid);
	worker.enter_waiter(first, hid);

	auto* next = new_waiter<Worker, Session, Stream>(worker, next_fd, hid, 3500000);
	next->hostgroup_pool_wait.observe(&hg->pool_stats, worker.curtime, false, hid);
	worker.curtime = 2000000;
	first->scheduler_managed = true;
	pool->get_MyConn_from_pool(hid, first, false, nullptr, 0, -1);
	ok(!hg->pool_fairness.empty(), "%s: first eligible retry subscribes to an empty hostgroup", name);

	auto& lists = worker.waiter_lists;
	ok(!lists.retry_due(hid, worker.curtime + 49999, false) &&
		lists.retry_due(hid, worker.curtime + 50000, false), "%s: no speculative checkouts until fallback", name);
	// A new ordinary arrival can queue behind a runnable local head.
	// Retrying that arrival must still use the real manager.
	int fd;
	auto *arrival = new_waiter<Worker, Session, Stream>(worker, fd, hid, 3500000);
	if constexpr (std::is_same_v<Worker, MySQL_Thread>) {
		// A real checkout resolves the authenticated frontend's backend policy.
		auto *conn = new MySQL_Connection();
		arrival->client_myds->attach_connection(conn);
		char user[] = "worker_waiter", password[] = "", database[] = "unit";
		conn->userinfo->set(user, password, database, nullptr);
		arrival->client_myds->myprot.init(&arrival->client_myds, conn->userinfo, arrival);
	}
	worker.leave_waiter(arrival);
	arrival->scheduler_managed = true;
	arrival->qpo->max_lag_ms = -1;
	auto attempts = [pool] {
		if constexpr (std::is_same_v<Worker, MySQL_Thread>) return pool->status.myconnpoll_get;
		else return pool->status.pgconnpoll_get;
	};
	ok(!lists.ready_queue(hid, arrival), "%s: a sleeping subscription cannot suppress an ordinary checkout", name);
	lists.local_release(hid);
	const auto before = attempts();
	auto get = [arrival] { arrival->handler___client_DSS_QUERY_SENT___server_DSS_NOT_INITIALIZED__get_connection(); };
	get();
	ok(attempts() == before && arrival->waiter_node.prev == &next->waiter_node &&
		arrival->hostgroup_pool_wait.active_stats(hid) == &hg->pool_stats,
		"%s: new ordinary arrivals join the queue without another pool lookup", name);
	const auto queued = attempts();
	get();
	ok(attempts() == queued + 1, "%s: a queued retry still checks the real pool", name);
	worker.leave_waiter(arrival);
	arrival->qpo->create_new_conn = true;
	const auto retry = attempts();
	get();
	ok(attempts() == retry + 1 && !arrival->waiter_node.eligible,
		"%s: a fresh checkout always goes through the pool", name);
	worker.close_scheduled_session(2);
	close(fd);
	lists.retry_due(hid, worker.curtime, false);
	// A release to an unrelated group cannot make the empty one runnable.
	lists.local_release(hid + 1);
	ok(!lists.retry_due(hid, worker.curtime, false), "%s: unrelated releases do not trigger recovery", name);
	lists.local_release(hid);
	ok(lists.retry_due(hid, worker.curtime, false) && !lists.retry_due(hid, worker.curtime, false),
		"%s: a matching local release authorizes one retry", name);
	ok(lists.prepare_poll(worker.curtime, 1000) == 50, "%s: fallback bounds a long configured timeout", name);
	lists.finish_poll();
	auto signal = [pool, hg] {
		pool->wrlock();
		hg->pool_fairness.notify();
		pool->wrunlock();
	};
	// When the worker will run immediately, a peer still publishes the
	// offer but must not wake the worker through its control pipe.
	ok(lists.prepare_poll(worker.curtime, 0) == 0, "%s: nonblocking poll stays nonblocking", name);
	signal();
	pollfd immediate{worker.pipefd[0], POLLIN, 0};
	ok(!poll(&immediate, 1, 0) && lists.wake_pending(hid, first->waiter_node),
		"%s: nonblocking poll preserves the offer without a pipe write", name);
	lists.finish_poll();
	ok(lists.prepare_poll(worker.curtime, 50) == 0 && lists.retry_due(hid, worker.curtime, false),
		"%s: a return before poll prevents sleeping", name);
	lists.finish_poll();
	pool->get_MyConn_from_pool(hid, first, false, nullptr, 0, -1);
	ok(lists.prepare_poll(worker.curtime, 50) == 50, "%s: a failed wake restores bounded sleep", name);
	signal();
	pollfd ready{worker.pipefd[0], POLLIN, 0};
	ok(poll(&ready, 1, 0) == 1, "%s: a return after arming reaches the poll set", name);
	lists.finish_poll();
	pool->get_MyConn_from_pool(hid, first, false, nullptr, 0, -1);
	first->mybe->server_myds->max_connect_time = worker.curtime + 7000;
	lists.observe_deadline(first->mybe->server_myds);
	ok(lists.prepare_poll(worker.curtime, 50) == 7, "%s: an earlier deadline overrides fallback", name);
	lists.finish_poll();
	// The head remains queued locally when enough local backends are held.
	first->mybe->server_myds->max_connect_time = worker.curtime + 500000;
	pool->wrlock();
	lists.observe_miss(hid, first, hg->pool_fairness, true);
	pool->wrunlock();
	ok(hg->pool_fairness.empty() && lists.head(hid) == &first->waiter_node,
		"%s: local capacity cancels shared subscription but preserves FIFO", name);
	ok(!lists.retry_due(hid, worker.curtime + 1, false),
		"%s: local-only waiter does not spin on an absent subscription", name);
	lists.local_release(hid);
	ok(lists.retry_due(hid, worker.curtime + 1, false),
		"%s: local return makes unsubscribed waiter runnable", name);
	pool->wrlock();
	lists.observe_miss(hid, first, hg->pool_fairness, false);
	pool->wrunlock();
	ok(!hg->pool_fairness.empty(), "%s: losing local capacity can restore global subscription", name);
	// Promote a successor after the first subscription.
	worker.leave_waiter(next);
	worker.enter_waiter(next, hid);
	worker.close_scheduled_session(0);
	close(first_fd);
	worker.curtime = 3000000;
	next->scheduler_managed = true;
	pool->get_MyConn_from_pool(hid, next, false, nullptr, 0, -1);
	ok(!hg->pool_fairness.empty(), "%s: a promoted head subscribes on its first retry", name);
	worker.close_scheduled_session(0);
	close(next_fd);
}

template<class Worker, class Session, class Stream, class Pool>
static void test_mixed_waiters(Pool *pool, const char *name) {
	constexpr unsigned hid = 991;
	Worker worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	worker.curtime = 1000000;
	pool->wrlock();
	auto *hg = pool->MyHGC_lookup(hid);
	pool->wrunlock();
	int pa, pb;
	auto *constrained = new_waiter<Worker, Session, Stream>(worker, pa, hid);
	constrained->last_pool_max_lag_ms = 10;
	worker.enter_waiter(constrained, hid);
	auto *ordinary = new_waiter<Worker, Session, Stream>(worker, pb, hid, 5000000);
	ordinary->scheduler_managed = true;
	ordinary->hostgroup_pool_wait.observe(&hg->pool_stats, worker.curtime, false, hid);
	auto retry = [pool, ordinary] { pool->get_MyConn_from_pool(hid, ordinary, false, nullptr, 0, -1); };
	retry();
	hg->pool_stats.record_acquisition();
	hg->pool_stats.record_acquisition();
	worker.curtime += 500000;
	retry();
	ok(!hg->pool_fairness.empty() && worker.waiter_lists.head(hid) == &constrained->waiter_node,
		"%s: the first ordinary waiter can qualify behind a constrained waiter", name);
	constrained->last_pool_max_lag_ms = -1;
	worker.enter_waiter(constrained, hid);
	ok(hg->pool_fairness.empty(), "%s: becoming eligible restores the older waiter's place", name);
	constrained->last_pool_gtid = true;
	worker.enter_waiter(constrained, hid);
	retry();
	ok(!hg->pool_fairness.empty(), "%s: the delayed successor can resume behind a GTID waiter", name);

	// RequestEnd runs before the handler can process the next buffered command.
	if constexpr (std::is_same_v<Session, MySQL_Session>)
		ordinary->RequestEnd(ordinary->mybe->server_myds, 9001, "timeout");
	else
		ordinary->RequestEnd(ordinary->mybe->server_myds, true);
	ok(hg->pool_fairness.empty() && !ordinary->waiter_node.owner && !ordinary->hostgroup_pool_wait.active(),
		"%s: an aborted command gives up its turn before returning to the scheduler", name);
	ordinary->mybe = ordinary->find_or_create_backend(hid + 1);
	worker.enter_waiter(ordinary, hid + 1);
	ok(worker.waiter_lists.head(hid + 1) == &ordinary->waiter_node && !constrained->waiter_node.next,
		"%s: a buffered command waits only in its new hostgroup", name);
	worker.close_scheduled_session(1);
	close(pb);
	worker.close_scheduled_session(0);
	close(pa);
}


// The handler consumes the next command immediately after timing out.
// No new frontend event or backendless scan should be needed to run it.
static void test_buffered_pgsql_retry() {
	PgSQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	worker.curtime = 1000000;
	PgHGM->wrlock();
	int rc = PgHGM->create_new_server_in_hg(buffered_hid, {"buffered", 5432, "unit"}, {1, 1, 0});
	PgHGM->wrunlock();
	if (rc) BAIL_OUT("server init failed");
	int peer;
	buffered = new_waiter<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>(worker, peer, 993, worker.curtime);
	Worker_Scheduler<PgSQL_Thread, PgSQL_Session, PgSQL_Connection, PgSQL_HostGroups_Manager> scheduler(worker, *PgHGM);
	worker.released_hostgroups.push_back(993);
	scheduler.dispatch_released();
	ok(buffered->continuation_queued && worker.waiter_lists.empty() && !buffered_conn,
		"PgSQL: a speculative miss after timeout schedules the next buffered command");
	scheduler.run_late(false);
	ok(buffered_conn && !buffered->continuation_queued && worker.session_continuations.empty(),
		"PgSQL: buffered command gets a normal checkout without another frontend event");
	if (buffered_conn) {
		buffered_conn->send_quit = false;
		PgHGM->destroy_MyConn_from_pool(buffered_conn);
		buffered_conn = nullptr;
	}
	buffered = nullptr;
	worker.close_scheduled_session(0);
	close(peer);
}

// A single worker never needs ownership tracking. Verify the real stream
// attach/detach path and the registration path used by maintenance sessions.
template<class Worker, class Session, class Stream, class Connection, class Pool, class Handler>
static void test_backend_ownership(Pool *pool, Handler *handler, const char *name) {
	const auto saved_threads = handler->num_threads;
	const unsigned hid = 110;
	pool->wrlock();
	const int rc = pool->create_new_server_in_hg(hid, {"ownership-unit", 1234, "unit"}, {1, 2, 0});
	auto *hg = pool->MyHGC_find(hid);
	pool->wrunlock();
	if (rc || !hg || hg->mysrvs->cnt() != 1) BAIL_OUT("server init failed");
	auto *server = hg->mysrvs->idx(0);
	for (unsigned threads : {1u, 2u}) {
		handler->num_threads = threads;
		Worker worker;
		if (!worker.init()) BAIL_OUT("worker init failed");
		auto *session = new Session();
		session->mybe = session->find_or_create_backend(hid);
		auto *stream = session->mybe->server_myds;
		Connection *conn;
		if constexpr (std::is_same_v<Connection, MySQL_Connection>) conn = new MySQL_Connection();
		else conn = new PgSQL_Connection(false);
		conn->parent = server;
		stream->attach_connection(conn);
		worker.register_session_connection_handler(session, true);
		ok(stream->backend_attachment_accounted == (threads > 1) &&
			worker.attached_to(server) == (threads > 1 ? 1u : 0u),
			"%s: %u workers account for a backend attached before registration only when necessary", name, threads);
		stream->detach_connection();
		stream->attach_connection(conn);
		stream->account_backend_attachment();
		ok(stream->backend_attachment_accounted == (threads > 1) &&
			worker.attached_to(server) == (threads > 1 ? 1u : 0u),
			"%s: %u workers account for a reattached backend at most once", name, threads);
		stream->detach_connection();
		ok(!stream->backend_attachment_accounted && worker.attached_to(server) == 0,
			"%s: %u workers have no ownership after detaching", name, threads);
		delete conn;
		worker.unregister_session_connection_handler(0, true);
		delete session;
	}
	handler->num_threads = saved_threads;
}

// A worker that owns every connection of a hostgroup waits only for its own
// releases. Whatever way a connection leaves it, the waiter must run again at
// once rather than at the 50 ms fallback.
template<class Worker, class Session, class Stream, class Connection, class Pool, class Handler>
static void test_local_only_wakeup(Pool *pool, Handler *handler, const char *name) {
	const auto saved_threads = handler->num_threads;
	handler->num_threads = 2;
	enum { returned, destroyed, cached };
	for (int how : {returned, destroyed, cached}) {
		const unsigned hid = 106 + how;
		Worker worker;
		if (!worker.init()) BAIL_OUT("worker init failed");
		worker.curtime = 1000000;
		pool->wrlock();
		int rc = pool->create_new_server_in_hg(hid, {"local-only-unit", 1234, "unit"}, {1, 1, 0});
		auto *hg = pool->MyHGC_find(hid);
		if (hg) hg->refresh_configured_connections();
		pool->wrunlock();
		if (rc || !hg || hg->mysrvs->cnt() != 1) BAIL_OUT("server init failed");
		auto *server = hg->mysrvs->idx(0);
		Connection *conn;
		if constexpr (std::is_same_v<Connection, MySQL_Connection>) {
			conn = new MySQL_Connection();
			conn->mysql = mysql_init(nullptr);
			conn->ret_mysql = conn->mysql;
			conn->mysql->charset = mariadb_get_charset_by_name("utf8mb4");
			conn->healthy = true;
		} else {
			conn = new PgSQL_Connection(false);
		}
		conn->parent = server;
		conn->async_state_machine = ASYNC_IDLE;
		conn->reusable = true;
		conn->largest_query_length = 0;
		server->ConnectionsUsed->add(conn);

		int holder_fd, waiter_fd;
		auto *holder = new_waiter<Worker, Session, Stream>(worker, holder_fd, hid);
		worker.leave_waiter(holder);
		holder->mybe = holder->find_or_create_backend(hid);
		auto *backend = holder->mybe->server_myds;
		if (how == cached) worker.cached_connections->add(conn);
		else backend->attach_connection(conn);
		auto *waiting = new_waiter<Worker, Session, Stream>(worker, waiter_fd, hid);
		waiting->scheduler_managed = true;
		if (pool->get_MyConn_from_pool(hid, waiting, false, nullptr, 0, -1)) BAIL_OUT("expected a saturated pool");
		auto& lists = worker.waiter_lists;
		const uint64_t soon = worker.curtime + 1;
		if (how == cached) {
			ok(!hg->pool_fairness.empty() && !lists.local_only(hid),
				"%s: a cached connection the waiter cannot use keeps it subscribed to the pool", name);
			ok(!lists.retry_due(hid, soon, false), "%s: nothing to retry before the cache is published", name);
			worker.return_local_connections();
			ok(server->ConnectionsFree->conns_length() == 1 && lists.retry_due(hid, soon, false),
				"%s: publishing the cache makes the waiter runnable", name);
		} else {
			ok(hg->pool_fairness.empty() && lists.local_only(hid),
				"%s: owning every connection waits for local releases only", name);
			ok(!lists.retry_due(hid, soon, false), "%s: nothing to retry while the connection is attached", name);
			if (how == returned) backend->return_MySQL_Connection_To_Pool();
			else backend->destroy_MySQL_Connection_From_Pool(false);
			const unsigned free = server->ConnectionsFree->conns_length();
			ok(server->ConnectionsUsed->conns_length() == 0 && free == (how == returned ? 1u : 0u) &&
				lists.retry_due(hid, soon, false),
				"%s: a connection %s makes the waiter runnable", name,
				how == returned ? "returned to the shared pool" : "destroyed on release");
		}
		while (worker.mysql_sessions->len) worker.close_scheduled_session(0);
		close(holder_fd);
		close(waiter_fd);
	}
	handler->num_threads = saved_threads;
}

// The share a worker may keep for its own waiters is a share of each server. A
// server that cannot be selected (shunned, draining, too far, weight 0, backup)
// gives the other workers nothing to use instead.
template<class Worker, class Session, class Stream, class Connection, class Pool, class Handler>
static void test_share_per_server(Pool *pool, Handler *handler, const char *name) {
	const auto saved_threads = handler->num_threads;
	handler->num_threads = 2;
	const unsigned hid = 109;
	Worker worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	worker.curtime = 1000000;
	pool->wrlock();
	int rc = pool->create_new_server_in_hg(hid, {"usable-unit", 1234, "unit"}, {1, 10, 0});
	rc |= pool->create_new_server_in_hg(hid, {"weightless-unit", 1234, "unit"}, {0, 10, 0});
	auto *hg = pool->MyHGC_find(hid);
	pool->wrunlock();
	if (rc || !hg || hg->mysrvs->cnt() != 2) BAIL_OUT("server init failed");
	auto *server = hg->mysrvs->idx(0);
	std::vector<Connection*> conns, draining;
	// Another worker's transactions still hold connections to the other server.
	for (unsigned i = 0; i < 20; ++i) {
		const bool peer = i >= 10;
		Connection *conn;
		if constexpr (std::is_same_v<Connection, MySQL_Connection>) {
			conn = new MySQL_Connection();
			conn->mysql = mysql_init(nullptr);
			conn->ret_mysql = conn->mysql;
			conn->mysql->charset = mariadb_get_charset_by_name("utf8mb4");
			conn->healthy = true;
		} else {
			conn = new PgSQL_Connection(false);
		}
		conn->parent = peer ? hg->mysrvs->idx(1) : server;
		conn->async_state_machine = ASYNC_IDLE;
		conn->reusable = true;
		conn->largest_query_length = 0;
		conn->parent->ConnectionsUsed->add(conn);
		if (!peer) worker.account_backend_attach(server);
		(peer ? draining : conns).push_back(conn);
	}
	int fd;
	auto *waiting = new_waiter<Worker, Session, Stream>(worker, fd, hid);
	waiting->scheduler_managed = true;
	if (pool->get_MyConn_from_pool(hid, waiting, false, nullptr, 0, -1)) BAIL_OUT("expected a saturated pool");
	auto release = [&] {
		worker.account_backend_detach(server);
		worker.push_MyConn_local(conns.back());
		conns.pop_back();
	};
	for (unsigned i = 0; i < 5; ++i) release();
	ok(worker.cached_connections->len == 0 && server->ConnectionsFree->conns_length() == 5,
		"%s: releases above half of the server's 10 connections reach the shared pool (cached=%u, free=%u)",
		name, worker.cached_connections->len, server->ConnectionsFree->conns_length());
	release();
	ok(worker.cached_connections->len == 1 && server->ConnectionsFree->conns_length() == 5,
		"%s: a worker below its share of the server keeps a release", name);
	worker.return_local_connections();
	while (!conns.empty()) {
		worker.account_backend_detach(server);
		pool->push_MyConn_to_pool(conns.back());
		conns.pop_back();
	}
	for (auto *conn : draining) pool->push_MyConn_to_pool(conn);
	worker.close_scheduled_session(0);
	close(fd);
	handler->num_threads = saved_threads;

	// Rediscovering a removed server resets its limit to the default, 1000.
	pool->wrlock();
	rc = pool->remove_server_in_hg(hid, "usable-unit", 1234);
	rc |= pool->create_new_server_in_hg(hid, {"usable-unit", 1234, "unit"}, {1, 10, 0});
	pool->wrunlock();
	ok(!rc && server->shared_max_connections == 1000 && hg->pool_stats.configured_connections() == 1010,
		"%s: a rediscovered server publishes its new limit (%ld, hostgroup %lu)", name,
		(long)server->shared_max_connections, (unsigned long)hg->pool_stats.configured_connections());
}

template<class Worker, class Connection, class Pool, class Handler>
static void test_local_cache(Pool *pool, Handler *handler, int& factor, const char *name) {
	const auto saved_threads = handler->num_threads;
	const int saved_factor = factor;
	handler->num_threads = 2;
	Worker worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	const unsigned hid = 105;
	pool->wrlock();
	int rc = pool->create_new_server_in_hg(hid, {"waiter-cache-unit", 1234, "unit"}, {1, 200, 0});
	auto *hg = pool->MyHGC_find(hid);
	pool->wrunlock();
	if (rc || !hg || hg->mysrvs->cnt() != 1) BAIL_OUT("server init failed");
	auto *server = hg->mysrvs->idx(0);
	auto make_connection = [&](unsigned long largest_query_length) {
		Connection *conn;
		if constexpr (std::is_same_v<Connection, MySQL_Connection>) {
			conn = new MySQL_Connection();
			conn->mysql = mysql_init(nullptr);
			conn->ret_mysql = conn->mysql;
			conn->mysql->charset = mariadb_get_charset_by_name("utf8mb4");
			conn->healthy = true;
		} else {
			conn = new PgSQL_Connection(false);
		}
		conn->parent = server;
		conn->async_state_machine = ASYNC_IDLE;
		conn->reusable = true;
		conn->largest_query_length = largest_query_length;
		server->ConnectionsUsed->add(conn);
		return conn;
	};
	// An attached connection may remain pinned while a peer returns a
	// different connection through the global pool.
	using Session = std::conditional_t<std::is_same_v<Worker, MySQL_Thread>, MySQL_Session, PgSQL_Session>;
	using Stream = std::conditional_t<std::is_same_v<Worker, MySQL_Thread>, MySQL_Data_Stream, PgSQL_Data_Stream>;
	pool->wrlock();
	server->max_connections = 2;
	hg->refresh_configured_connections();
	pool->wrunlock();
	auto *pinned = make_connection(0);
	auto *peer_connection = make_connection(0);
	worker.account_backend_attach(server);
	worker.account_backend_attach(server);
	ok(worker.has_local_capacity(*hg), "%s: all existing and configured connections are local", name);
	worker.account_backend_detach(server);
	pool->wrlock();
	server->max_connections = 1;
	hg->refresh_configured_connections();
	pool->wrunlock();
	ok(!worker.has_local_capacity(*hg), "%s: reducing capacity does not hide a peer's existing connection", name);
	pool->wrlock();
	server->max_connections = 2;
	hg->refresh_configured_connections();
	pool->wrunlock();
	int peer_fd;
	worker.curtime = 1000000;
	auto *waiting = new_waiter<Worker, Session, Stream>(worker, peer_fd, hid);
	waiting->scheduler_managed = true;
	auto *miss = pool->get_MyConn_from_pool(hid, waiting, false, nullptr, 0, -1);
	ok(!miss && !hg->pool_fairness.empty(), "%s: a worker with its share pinned subscribes to global capacity", name);
	if (miss) BAIL_OUT("expected a saturated pool");
	pool->push_MyConn_to_pool(peer_connection);
	ok(server->ConnectionsFree->conns_length() == 1 &&
		worker.waiter_lists.wake_pending(hid, waiting->waiter_node) &&
		worker.waiter_lists.retry_due(hid, worker.curtime, false),
		"%s: publishing a peer connection wakes a pinned worker before fallback", name);
	worker.close_scheduled_session(0);
	close(peer_fd);
	worker.account_backend_detach(server);
	pinned->send_quit = false;
	pool->destroy_MyConn_from_pool(pinned);
	pool->wrlock();
	server->max_connections = 200;
	hg->refresh_configured_connections();
	pool->wrunlock();
	auto release = [&](unsigned count, unsigned expected_local, const char *description, unsigned long largest_query_length = 0) {
		const unsigned free_before = server->ConnectionsFree->conns_length();
		for (unsigned i = 0; i < count; ++i) {
			worker.push_MyConn_local(make_connection(largest_query_length));
		}
		const unsigned used = server->ConnectionsUsed->conns_length();
		const unsigned free = server->ConnectionsFree->conns_length();
		const unsigned expected_free = free_before + count - expected_local;
		const bool retained_as_expected = used == expected_local && free == expected_free;
		ok(retained_as_expected, "%s: %s (%u of %u retained)", name, description, used, count);
		if (!retained_as_expected) {
			diag("Expected used/free %u/%u, observed %u/%u", expected_local, expected_free, used, free);
		}
		worker.return_local_connections();
		const unsigned used_after = server->ConnectionsUsed->conns_length();
		const unsigned free_after = server->ConnectionsFree->conns_length();
		const bool published_as_expected = used_after == 0 && free_after == free_before + count;
		ok(published_as_expected, "%s: %s; unused releases published at pass end", name, description);
		if (!published_as_expected) {
			diag("Expected used/free 0/%u, observed %u/%u", free_before + count, used_after, free_after);
		}
	};
	auto retire_oversized = [&](const char *description) {
		const unsigned saved_threshold = handler->variables.threshold_query_length;
		handler->variables.threshold_query_length = 64;
		const unsigned free_before = server->ConnectionsFree->conns_length();
		const uint64_t counter_before = worker.push_local_counter;
		worker.push_MyConn_local(make_connection(65));
		const unsigned used = server->ConnectionsUsed->conns_length();
		const unsigned free = server->ConnectionsFree->conns_length();
		ok(used == 0 && free == free_before && worker.push_local_counter == counter_before,
			"%s: oversized connection retired %s (used=%u, free=%u, expected free=%u)", name, description, used, free, free_before);
		worker.return_local_connections();
		handler->variables.threshold_query_length = saved_threshold;
	};

	char variable[] = "local_cache_starvation_factor";
	ok(handler->get_variable_int(variable) == 0, "%s: starvation retention defaults to zero", name);
	ok(!handler->set_variable(variable, "-1") && !handler->set_variable(variable, "2147483648") &&
		!handler->set_variable(variable, "4294967296") && !handler->set_variable(variable, "invalid"),
		"%s: invalid starvation factors rejected", name);
	ok(handler->set_variable(variable, "3"), "%s: starvation factor is configurable", name);
	worker.refresh_variables();
	ok(factor == 3, "%s: worker refresh receives starvation factor", name);
	ok(handler->set_variable(variable, "0"), "%s: starvation retention can be disabled again", name);
	worker.refresh_variables();

	factor = 0;
	release(6, 6, "all eligible releases retained without starvation");
	retire_oversized("without starvation");
	release(1, 1, "query at the retirement threshold stays eligible", handler->variables.threshold_query_length);
	PgSQL_Waiter_Node node;
	node.hid = hid;
	worker.waiter_lists.push_back(node);
	release(6, 6, "local waiter retains releases below the worker capacity share");
	const unsigned share = hg->pool_stats.configured_connections() / handler->num_threads;
	for (unsigned i = 0; i < share; ++i) worker.account_backend_attach(server);
	ok(!worker.has_local_capacity(*hg),
		"%s: owning a share alone does not suppress shared capacity notifications", name);
	release(6, 0, "local waiter at its share bypasses the cache by default");
	worker.waiter_lists.unlink(node);
	worker.note_pool_attempt(true);
	release(6, 0, "current pass checkout miss bypasses cache");
	worker.update_partition_gate();
	release(6, 0, "previous pass checkout miss bypasses cache");
	worker.update_partition_gate();

	HostgroupPoolWait peer_wait;
	peer_wait.observe(&hg->pool_stats, 1000000, false, hid);
	release(6, 0, "peer hostgroup waiter bypasses cache by default");
	ok(worker.push_local_counter == 0, "%s: disabled retention and uncontended releases do not advance the counter", name);
	factor = 3;
	retire_oversized("during enabled starvation retention");
	release(12, 2, "factor 3 retains one in six during starvation");
	factor = 5;
	// The counter continues across changes of the tuning variable.
	release(20, 2, "factor 5 retains one in ten during starvation");
	peer_wait.finish(1000001);
	release(6, 6, "all releases retained again after starvation clears");
	ok(worker.push_local_counter == 32, "%s: only releases during enabled starvation retention advance the counter", name);
	handler->num_threads = 4;
	factor = 3;
	worker.waiter_lists.push_back(node);
	release(24, 2, "four workers with factor 3 retain one in twelve during starvation");
	worker.waiter_lists.unlink(node);
	handler->num_threads = 1;
	factor = 0;
	worker.note_pool_attempt(true);
	worker.waiter_lists.push_back(node);
	peer_wait.observe(&hg->pool_stats, 1000002, false, hid);
	release(6, 6, "single-worker caching stays enabled even with waiters");
	peer_wait.cancel();
	worker.waiter_lists.unlink(node);
	for (unsigned i = 0; i < share; ++i) worker.account_backend_detach(server);
	handler->num_threads = saved_threads;
	factor = saved_factor;
}

#else
// The release boundary is a compile-time contract: stable classes must not
// carry the experimental queue or adaptive timeout state.
template<class T, class = void> struct has_waiter_node : std::false_type {};
template<class T> struct has_waiter_node<T, std::void_t<decltype(std::declval<T>().waiter_node)>> : std::true_type {};
template<class T, class = void> struct has_waiter_lists : std::false_type {};
template<class T> struct has_waiter_lists<T, std::void_t<decltype(std::declval<T>().waiter_lists)>> : std::true_type {};
template<class T, class = void> struct has_adaptive_timeout : std::false_type {};
template<class T> struct has_adaptive_timeout<T, std::void_t<decltype(std::declval<T>().apt_window_total)>> : std::true_type {};

static void test_stable_tier() {
	ok(!has_waiter_node<MySQL_Session>::value && !has_waiter_node<PgSQL_Session>::value,
		"3.0 sessions contain no experimental waiter nodes");
	ok(!has_waiter_lists<MySQL_Thread>::value && !has_waiter_lists<PgSQL_Thread>::value,
		"3.0 workers contain no experimental waiter queues");
	ok(!has_adaptive_timeout<PgSQL_Thread>::value, "3.0 has no adaptive PostgreSQL timeout state");
	{
		MySQL_Thread worker;
		if (!worker.init()) BAIL_OUT("worker init failed");
		mysql_thread___wait_timeout = 10000;
		mysql_thread___poll_timeout = 2000;
		mysql_thread___poll_timeout_on_failure = 10;
		worker.mypolls.poll_timeout = 0;
		worker.note_pool_attempt(true);
		ok(worker.run_ComputePollTimeout() == 2000, "3.0 retains its configured MySQL poll timeout after a failed checkout");
	}
	{
		PgSQL_Thread worker;
		if (!worker.init()) BAIL_OUT("worker init failed");
		GloPTH->num_threads = 1;
		PgSQL_srv_info_t info {"stable-cache-unit", 5432, "unit"};
		PgSQL_srv_opts_t opts {1, 100, 0};
		PgHGM->wrlock();
		int rc = PgHGM->create_new_server_in_hg(105, info, opts);
		auto *hg = PgHGM->MyHGC_find(105);
		PgHGM->wrunlock();
		if (rc || !hg || hg->mysrvs->cnt() != 1) BAIL_OUT("server init failed");
		auto *server = hg->mysrvs->idx(0);
		auto *conn = new PgSQL_Connection(false);
		conn->parent = server;
		conn->async_state_machine = ASYNC_IDLE;
		conn->reusable = true;
		conn->largest_query_length = 0;
		server->ConnectionsUsed->add(conn);
		worker.note_pool_attempt(true);
		worker.push_MyConn_local(conn);
		ok(server->ConnectionsUsed->conns_length() == 1 && server->ConnectionsFree->conns_length() == 0,
			"3.0 retains PostgreSQL local caching after a failed checkout");
		worker.return_local_connections();
	}
}
#endif // PROXYSQL31

template<class Worker, class Session, class Stream>
void test_frontend_pollerr(const char *name) {
	Worker worker;
	if (!worker.init()) BAIL_OUT("worker init failed");
	worker.curtime = 1000000;
	int peer;
	auto *sess = new_waiter<Worker, Session, Stream>(worker, peer);
	auto *stream = sess->client_myds;
	stream->pkts_recv = 1;
	if (send(peer, "x", 1, 0) != 1) BAIL_OUT("readable error input failed");
	stream->revents = POLLERR | POLLIN;
	ok(stream->read_from_net() == 1 && stream->active && !stream->net_failure,
		"%s: readable frontend bytes are consumed before a poll error", name);
	stream->revents = POLLERR;
	ok(stream->read_from_net() == -1, "%s: frontend POLLERR without POLLIN is terminal", name);
	ok(!stream->active && stream->net_failure, "%s: frontend POLLERR deactivates the stream rather than only setting a flag", name);
	stream->active = true;
	stream->net_failure = false;
	stream->myds_type = MYDS_BACKEND;
	ok(stream->read_from_net() == 0 && stream->active && !stream->net_failure,
		"%s: backend POLLERR remains owned by its connection state machine", name);
	stream->myds_type = MYDS_FRONTEND;
	std::unique_ptr<Session> cleanup(sess);
	worker.unregister_session(0);
	close(peer);
}

int main() {
#ifdef PROXYSQL31
	plan(353);
#else
	plan(27);
#endif
	if (test_init_minimal() || test_init_auth() || test_init_query_processor() || test_init_hostgroups()) BAIL_OUT("init failed");
	GloMyLogger = new MySQL_Logger();
	GloPgSQL_Logger = new PgSQL_Logger();
#ifdef PROXYSQL31
	test_protocol<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>("MySQL");
	test_protocol<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>("PgSQL");
	test_waiter_invalid_fd<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>("MySQL");
	test_waiter_invalid_fd<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>("PgSQL");
	test_waiter_disconnect_poll_unix<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>("MySQL");
	test_waiter_disconnect_poll_tcp<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>("MySQL");
	test_waiter_disconnect_poll_unix<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>("PgSQL");
	test_waiter_disconnect_poll_tcp<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>("PgSQL");
#endif
	test_frontend_pollerr<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>("MySQL");
	test_frontend_pollerr<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>("PgSQL");
	test_processlist<MySQL_Thread, MySQL_Session, MySQL_Data_Stream, MySQL_Connection>("MySQL", GloMTH, GloMTH->mysql_threads, 12);
	test_processlist<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream, PgSQL_Connection>("PgSQL", GloPTH, GloPTH->pgsql_threads, 14);
#ifdef PROXYSQL31
    test_release_phase<MySQL_Thread, MySQL_Session, MySQL_Data_Stream, MySQL_Connection>(MyHGM, "MySQL");
    test_release_phase<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream, PgSQL_Connection>(PgHGM, "PgSQL");
	test_deadline_hint<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>("MySQL");
	test_deadline_hint<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>("PgSQL");
	test_mysql_backendless_scan();
	test_mysql_timeout();
	test_pgsql_timeout();
	test_pool_fairness();
	test_wait_subscription<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>(MyHGM, "MySQL");
	test_wait_subscription<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>(PgHGM, "PgSQL");
	test_buffered_pgsql_retry();
	test_cross_worker_wait<MySQL_Thread, MySQL_Session, MySQL_Data_Stream, false>(MyHGM, "MySQL");
	test_cross_worker_wait<MySQL_Thread, MySQL_Session, MySQL_Data_Stream, true>(MyHGM, "MySQL");
	test_cross_worker_wait<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream, false>(PgHGM, "PgSQL");
	test_cross_worker_wait<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream, true>(PgHGM, "PgSQL");
	test_mixed_waiters<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>(MyHGM, "MySQL");
	test_mixed_waiters<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>(PgHGM, "PgSQL");
	test_backend_ownership<MySQL_Thread, MySQL_Session, MySQL_Data_Stream, MySQL_Connection>(MyHGM, GloMTH, "MySQL");
	test_backend_ownership<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream, PgSQL_Connection>(PgHGM, GloPTH, "PgSQL");
	test_local_only_wakeup<MySQL_Thread, MySQL_Session, MySQL_Data_Stream, MySQL_Connection>(MyHGM, GloMTH, "MySQL");
	test_local_only_wakeup<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream, PgSQL_Connection>(PgHGM, GloPTH, "PgSQL");
	test_share_per_server<MySQL_Thread, MySQL_Session, MySQL_Data_Stream, MySQL_Connection>(MyHGM, GloMTH, "MySQL");
	test_share_per_server<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream, PgSQL_Connection>(PgHGM, GloPTH, "PgSQL");
	test_local_cache<MySQL_Thread, MySQL_Connection>(MyHGM, GloMTH, mysql_thread___local_cache_starvation_factor, "MySQL");
	test_local_cache<PgSQL_Thread, PgSQL_Connection>(PgHGM, GloPTH, pgsql_thread___local_cache_starvation_factor, "PgSQL");
#else
	test_stable_tier();
#endif
	delete GloPgSQL_Logger; GloPgSQL_Logger = nullptr;
	delete GloMyLogger; GloMyLogger = nullptr;
	test_cleanup_hostgroups();
	test_cleanup_query_processor();
	test_cleanup_auth();
	test_cleanup_minimal();
	return exit_status();
}

#else
int main() {
	plan(1);
	skip(1, "worker waiter test requires Linux linker wrapping");
	return exit_status();
}
#endif
