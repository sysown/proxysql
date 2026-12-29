/** Exercise the real session/pool boundary; no handler or checkout doubles. */
#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include <any>
#include <sstream>
#include <type_traits>
#define private public
#include "cpp.h"
#undef private
#include "PgSQL_Data_Stream.h"
#include "PgSQL_Logger.hpp"
#include "MySQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "MySQL_Logger.hpp"
#include "Session_Scheduler.h"
#include "Worker_Scheduler.h"
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>

extern PgSQL_Threads_Handler* GloPTH;
extern PgSQL_Logger* GloPgSQL_Logger;
extern MySQL_Logger* GloMyLogger;
#ifdef PROXYSQL31

#if PROXYSQL_WORKER_EPOLL
template<class Thread, class Session, class Stream>
static void test_worker_epoll(const char *protocol) {
	Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = monotonic_time();
	worker.maintenance_loop = false;
	auto& engine = worker.frontend_epoll;
	ok(!engine.want(7, worker.curtime) && engine.want(8, worker.curtime),
		"%s enters epoll at the default high watermark", protocol);
	engine.start(worker.curtime);
	ok(engine.want(1, worker.curtime + 999999) && engine.want(6, worker.curtime + 1000000) &&
		!engine.want(5, worker.curtime + 1000000), "%s enforces cooldown and default hysteresis", protocol);
	auto* handler = [] {
		if constexpr (std::is_same_v<Thread, MySQL_Thread>) return GloMTH;
		else return GloPTH;
	}();
	ok(handler->get_variable_int((char*)"worker_epoll_threshold") == 8 &&
		!handler->set_variable("worker_epoll_threshold", "7") &&
		!handler->set_variable("worker_epoll_threshold", "4294967304") &&
		!handler->set_variable("worker_epoll_threshold", "8x"),
		"%s rejects thresholds below 8 or invalid integers", protocol);
	ok(handler->set_variable("worker_epoll_threshold", "128"), "%s accepts a higher threshold", protocol);
	worker.refresh_variables();
	ok(engine.want(96, worker.curtime + 1000000) && !engine.want(95, worker.curtime + 1000000),
		"%s applies the configured low watermark after refresh", protocol);
	if (!handler->set_variable("worker_epoll_threshold", "8")) BAIL_OUT("could not restore epoll threshold");
	worker.refresh_variables();
	if (!worker.frontend_epoll.enabled()) BAIL_OUT("epoll initialization failed");
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	auto *s = new Session();
	s->thread = &worker;
	s->connections_handler = true;
	s->client_authenticated = true;
	s->status = WAITING_CLIENT_DATA;
	auto *front = s->client_myds = new Stream();
	front->init(MYDS_FRONTEND, s, fds[0]);
	if constexpr (std::is_same_v<Thread, MySQL_Thread>)
		front->myconn = new MySQL_Connection();
	else
		front->myconn = new PgSQL_Connection(true);
	front->DSS = STATE_SLEEP;
	worker.mysql_sessions->add(s);
	worker.mypolls.add(POLLIN, fds[0], front, worker.curtime);
	// add() stamps the client with the real time: idle time counts from there, however slow the setup was
	worker.curtime = worker.mypolls.last_recv[front->poll_fds_idx];
	auto park = [&] {
		worker.curtime += 2000;
		worker.template park_idle_frontends<Thread, Session>(1);
	};
	auto resume = [&] { worker.template resume_frontends<Thread, Session>(1000); };
	auto poll_once = [&](int timeout) {
		for (unsigned i = 0; i < worker.mypolls.len; ++i) worker.mypolls.fds[i].revents = 0;
		if (engine.enabled()) engine.prepare(worker.mypolls);
		return engine.wait(worker.mypolls, timeout);
	};
	front->queueOUT.partial = 1;
	park();
	ok(front->poll_fds_idx >= 0, "%s keeps partial output active", protocol);
	front->queueOUT.partial = 0;
	park();
	ok(!worker.session_count(false) && worker.session_count() == 1 && worker.session_at(0) == s &&
		front->poll_fds_idx < 0 && s->IdleTime() >= 1000, "%s idle session leaves active scans and stays visible", protocol);
	if (write(fds[1], "Q", 1) != 1) BAIL_OUT("write failed");
	ok(poll_once(100) > 0, "%s idle input wakes poll through epoll", protocol);
	resume();
	ok(worker.session_count(false) == 1 && !worker.frontend_epoll.idle.len &&
		front->poll_fds_idx >= 0 && (worker.mypolls.fds[front->poll_fds_idx].revents & POLLIN),
		"%s idle input is dispatched in the same pass", protocol);
	char ch;
	if (read(fds[0], &ch, 1) != 1) BAIL_OUT("read failed");
	const auto token = s->frontend_watch.id;
	if (write(fds[1], "AB", 2) != 2) BAIL_OUT("write failed");
	for (unsigned i = 0; i < 2; ++i) {
		ok(poll_once(100) > 0 && engine.ready() && s->frontend_watch.id == token,
			"%s active client keeps its registration across partial reads", protocol);
		resume();
		if (read(fds[0], &ch, 1) != 1) BAIL_OUT("read failed");
	}
	park();
	worker.template switch_frontends<Thread, Session>(false);
	ok(!engine.enabled() && !engine.idle.len && worker.session_count() == 1 &&
		front->poll_fds_idx >= 0 && !s->frontend_watch.id,
		"%s falling below the watermark restores idle poll coverage", protocol);
	worker.template switch_frontends<Thread, Session>(true);
	park();
	worker.maintenance_loop = true;
	worker.curtime += 2000000;
	resume();
	ok(s->killed && front->poll_fds_idx >= 0, "%s idle expiration restores the session for cleanup", protocol);
	s->killed = false;
	worker.maintenance_loop = false;
	s->status = CONNECTING_SERVER;
	worker.enter_waiter(s, 815);
	if (write(fds[1], "Q", 1) != 1) BAIL_OUT("write failed");
	ok(front->poll_fds_idx < 0 && poll_once(100) > 0, "%s queued input is detected once", protocol);
	resume();
	ok(poll_once(0) == 0, "%s queued input stays quiet until checkout", protocol);
	worker.template switch_frontends<Thread, Session>(false);
	ok(front->poll_fds_idx >= 0 && worker.waiter_lists.head(815) == &s->waiter_node,
		"%s fallback restores poll without changing waiter order", protocol);
	worker.drop_from_poll(front);
	worker.template switch_frontends<Thread, Session>(true);
	ok(s->frontend_watch.id && poll_once(0) == 0, "%s switch covers an already parked waiter", protocol);
	ok(engine.covers_waiter(s->frontend_watch, front->fd) &&
		!engine.covers_waiter(s->frontend_watch, fds[1]) && waiter_frontend_alive(*s),
		"%s only trusts a disconnect watch on the current socket", protocol);

	// Saturate one collection with unrelated input. A FIN may be waiting
	// behind these events, so the checkout probe must still be available.
	struct Input {
		struct StreamStub { int fd; } stream;
		StreamStub *client_myds = &stream;
		Worker_Epoll::Watch frontend_watch;
	};
	Input inputs[256];
	int peers[256];
	for (unsigned i = 0; i < 256; ++i) {
		int pair[2];
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) BAIL_OUT("socketpair failed");
		inputs[i].stream.fd = pair[0];
		peers[i] = pair[1];
		if (!engine.watch(&inputs[i], POLLIN) || write(peers[i], "X", 1) != 1)
			BAIL_OUT("failed to fill the epoll batch");
	}
	unsigned ready = 0;
	engine.template collect<Input>([&](Input *, uint32_t) { ++ready; });
	ok(ready == 256 && !engine.covers_waiter(s->frontend_watch, front->fd),
		"%s retains checkout probes after a full epoll batch", protocol);
	for (unsigned i = 0; i < 256; ++i) {
		engine.forget(&inputs[i]);
		close(inputs[i].stream.fd);
		close(peers[i]);
	}
	ok(poll_once(0) == 0 && engine.covers_waiter(s->frontend_watch, front->fd),
		"%s resumes epoll coverage once the backlog clears", protocol);
	if (shutdown(fds[1], SHUT_WR)) BAIL_OUT("shutdown failed");
	ok(poll_once(100) > 0, "%s queued half-close wakes poll behind unread input", protocol);
	resume();
	ok(!s->healthy && !waiter_frontend_alive(*s), "%s disconnected waiter becomes ineligible for checkout", protocol);
	s->client_authenticated = false;
	worker.unregister_session(0);
	ok(!s->frontend_watch.id && worker.waiter_lists.empty(), "%s teardown removes the watch and waiter", protocol);
	delete s;
	close(fds[1]);
}
template<class Thread, class Session, class Stream>
static void test_expiring_frontends(const char *protocol) {
	Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = monotonic_time();
	worker.template switch_frontends<Thread, Session>(true);
	constexpr unsigned count = 260;
	std::vector<Session*> sessions;
	std::vector<int> peers;
	for (unsigned i = 0; i < count; ++i) {
		int fds[2];
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
		auto *s = new Session();
		s->thread = &worker;
		s->connections_handler = true;
		s->client_authenticated = true;
		s->status = WAITING_CLIENT_DATA;
		s->wait_timeout = 1000;
		auto *front = s->client_myds = new Stream();
		front->init(MYDS_FRONTEND, s, fds[0]);
		if constexpr (std::is_same_v<Thread, MySQL_Thread>)
			front->myconn = new MySQL_Connection();
		else
			front->myconn = new PgSQL_Connection(true);
		front->DSS = STATE_SLEEP;
		worker.mysql_sessions->add(s);
		worker.mypolls.add(POLLIN, fds[0], front, worker.curtime);
		sessions.push_back(s);
		peers.push_back(fds[1]);
	}
	// Keep two clients active: a handshake and an idle transaction. Their
	// deadlines must also account for frontend input beyond the first batch.
	sessions[count - 2]->status = CONNECTING_CLIENT;
	sessions[count - 3]->active_transactions = 1;
	auto& connect_timeout = []() -> int& {
		if constexpr (std::is_same_v<Thread, MySQL_Thread>) return mysql_thread___connect_timeout_client;
		else return pgsql_thread___connect_timeout_client;
	}();
	auto& transaction_timeout = []() -> int& {
		if constexpr (std::is_same_v<Thread, MySQL_Thread>) return mysql_thread___max_transaction_idle_time;
		else return pgsql_thread___max_transaction_idle_time;
	}();
	const int saved_connect = connect_timeout;
	const int saved_transaction = transaction_timeout;
	connect_timeout = transaction_timeout = 1000;
	worker.curtime = monotonic_time() + 2000;
	worker.template park_idle_frontends<Thread, Session>(1);
	ok(worker.frontend_epoll.idle.len == count - 2, "%s parks idle clients and keeps active expiry candidates", protocol);
	for (unsigned i = 0; i < count - 1; ++i)
		if (write(peers[i], "Q", 1) != 1) BAIL_OUT("write failed");
	worker.frontend_epoll.prepare(worker.mypolls);
	if (worker.frontend_epoll.wait(worker.mypolls, 100) <= 0) BAIL_OUT("epoll wait failed");
	worker.curtime += 2000000;
	worker.maintenance_loop = true;
	worker.template resume_frontends<Thread, Session>(1000);
	unsigned ready = 0;
	for (unsigned i = 0; i < count - 1; ++i) {
		auto *s = sessions[i];
		const int idx = s->client_myds->poll_fds_idx;
		if (!s->killed && idx >= 0 && (worker.mypolls.fds[idx].revents & POLLIN)) ++ready;
	}
	ok(ready == count - 1 && sessions.back()->killed,
		"%s processes pending input beyond a full batch and expires genuinely idle clients", protocol);
	if constexpr (std::is_same_v<Thread, MySQL_Thread>) {
		// Expiring one client by its session-specific limit must not depend
		// on the much longer global timeout.
		auto *s = sessions.back();
		s->killed = false;
		s->wait_timeout = 1;
		worker.curtime += 2000;
		worker.template park_idle_frontends<Thread, Session>(1);
		worker.template resume_frontends<Thread, Session>(60000);
		ok(s->killed, "MySQL parked client obeys its session wait_timeout");
	}
	worker.template switch_frontends<Thread, Session>(false);
	while (worker.mysql_sessions->len) {
		auto *s = static_cast<Session*>(worker.mysql_sessions->index(0));
		s->client_authenticated = false;
		worker.unregister_session(0);
		delete s;
	}
	for (int fd : peers) close(fd);
	connect_timeout = saved_connect;
	transaction_timeout = saved_transaction;
}
#endif

static PgSQL_Session* new_pgsql_client(PgSQL_Thread& worker, int (&fds)[2], int hid) {
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	auto* sess = new PgSQL_Session();
	sess->thread = &worker;
	sess->status = WAITING_CLIENT_DATA;
	sess->current_hostgroup = sess->default_hostgroup = hid;
	auto* client = sess->client_myds = new PgSQL_Data_Stream();
	client->init(MYDS_FRONTEND, sess, fds[0]);
	client->myconn = new PgSQL_Connection(true);
	char username[] = "scheduler", password[] = "", database[] = "unit";
	client->myconn->userinfo->set(username, password, database, nullptr);
	client->myprot.init(&sess->client_myds, client->myconn->userinfo, sess);
	client->DSS = STATE_SLEEP;
	worker.mysql_sessions->add(sess);
	worker.mypolls.add(POLLIN, fds[0], client, worker.curtime);
	return sess;
}


static void test_checkout_progress() {
	PgSQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = monotonic_time();
	worker.status_variables.stvar[st_var_ConnPool_get_conn_success] = 2000;
	worker.partition_pool_nulls = 1;
	pgsql_thread___poll_timeout = 2000;
	ok(worker.run_ComputePollTimeout() == 2000, "unrelated checkout activity does not trigger short polling");
}

#if PROXYSQL_PGSQL_READY_SESSIONS
static void test_ready_snapshot() {
	PgSQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = monotonic_time();
	int fds[2];
	auto* sess = new_pgsql_client(worker, fds, 816);
	if (fcntl(fds[0], F_SETFL, O_NONBLOCK) < 0) BAIL_OUT("cannot make frontend nonblocking");
	sess->client_myds->pkts_recv = 1; // Startup already completed.
	const auto idx = sess->client_myds->poll_fds_idx;
	sess->to_process = 1;
	const unsigned char terminate[] = {'X', 0, 0, 0, 4};
	if (write(fds[1], terminate, sizeof(terminate)) != sizeof(terminate)) BAIL_OUT("cannot send Terminate");
	worker.mypolls.fds[idx].revents = POLLIN;
	PgSQL_Thread::ReadySessions ready;
	ready.complete = true;
	worker.ProcessAllMyDS_AfterPoll(&ready);
	ok(ready.complete && ready.clients.size() == 1 && ready.clients.front() == sess,
		"a previous runnable flag does not hide a new socket event");
	worker.process_ready_sessions(ready);
	ok(worker.mysql_sessions->len == 0 && worker.session_continuations.empty(),
		"ready dispatch drains the command and removes the closing session");
	close(fds[1]);
}
#endif

static void test_speculative_miss() {
	PgSQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = 1000000;
	PgSQL_srv_info_t info {"127.0.0.1", 1, "scheduler unit"};
	PgSQL_srv_opts_t opts {1, 10, 0};
	PgHGM->wrlock();
	const int rc = PgHGM->create_new_server_in_hg(810, info, opts);
	auto* hg = PgHGM->MyHGC_find(810);
	PgHGM->wrunlock();
	if (rc || !hg) BAIL_OUT("hostgroup initialization failed");
	int fds[2];
	auto* sess = new_pgsql_client(worker, fds, 810);
	sess->connections_handler = true;
	sess->status = CONNECTING_SERVER;
	sess->mybe = sess->find_or_create_backend(810);
	sess->mybe->server_myds->max_connect_time = worker.curtime + 1000000;
	sess->to_process = 1;
	const auto failures = worker.status_variables.stvar[st_var_ConnPool_get_conn_failure];
	const auto created = PgHGM->status.server_connections_created;
	const int poll_index = sess->client_myds->poll_fds_idx;
	const auto result = sess->run_step(PgSQL_Pool_Acquire_Mode::EstablishedOnly);
	ok(result == PgSQL_Session_Run_Result::EstablishedUnavailable && !sess->mybe->server_myds->myconn,
		"speculative checkout reports unavailable without acquiring a backend");
	ok(PgHGM->status.server_connections_created == created,
		"speculative empty-pool checkout never creates a backend");
	ok(!sess->waiter_node.session && worker.waiter_lists.empty(),
		"speculative miss does not park the session as a normal waiter");
	ok(sess->pause_until == 0,
		"speculative miss does not impose a connection retry delay");
	ok(sess->client_myds->poll_fds_idx == poll_index && sess->client_myds->mypolls == &worker.mypolls,
		"speculative miss preserves frontend poll registration");
	ok(worker.status_variables.stvar[st_var_ConnPool_get_conn_failure] == failures &&
		hg->pool_stats.lifetime_snapshot().waiters == 0,
		"speculative miss does not account a normal connection failure or wait episode");
	// An idle free connection for another user must remain untouched. A
	// speculative phase must not evict it or create a replacement.
	auto* server = hg->mysrvs->idx(0);
	auto* incompatible = new PgSQL_Connection(false);
	incompatible->parent = server;
	incompatible->async_state_machine = ASYNC_IDLE;
	char other_username[] = "other_user", password[] = "", database[] = "unit";
	incompatible->userinfo->set(other_username, password, database, nullptr);
	server->ConnectionsFree->add(incompatible);
	const auto incompatible_result = sess->run_step(PgSQL_Pool_Acquire_Mode::EstablishedOnly);
	ok(incompatible_result == PgSQL_Session_Run_Result::EstablishedUnavailable &&
		server->ConnectionsFree->conns_length() == 1 && server->ConnectionsFree->index(0) == incompatible &&
		PgHGM->status.server_connections_created == created,
		"speculative incompatible-pool checkout neither evicts nor creates a connection");
	ok(!sess->waiter_node.session && !sess->pause_until && sess->client_myds->poll_fds_idx == poll_index &&
		worker.status_variables.stvar[st_var_ConnPool_get_conn_failure] == failures,
		"incompatible speculative miss preserves waiter, retry, poll and failure state");
	worker.unregister_session(0);
	delete sess;
	close(fds[1]);
}

// Two simple queries arrive in one read. The first times out during a
// release handoff. The second needs a new connection to another hostgroup.
static void test_buffered_timeout_retry() {
	PgSQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = monotonic_time();
	PgHGM->wrlock();
	auto* empty = PgHGM->MyHGC_lookup(813);
	const int rc = PgHGM->create_new_server_in_hg(814, {"127.0.0.1", 1, "unit"}, {1, 1, 0});
	auto* target = PgHGM->MyHGC_find(814);
	PgHGM->wrunlock();
	if (!empty || rc || !target) BAIL_OUT("hostgroup initialization failed");
	int fds[2];
	auto* sess = new_pgsql_client(worker, fds, 813);
	auto* client = sess->client_myds;
	const char queries[][14] = {"Q\0\0\0\x0dSELECT 1", "Q\0\0\0\x0dSELECT 2"};
	for (const auto& query : queries) {
		void* packet = l_alloc(sizeof(query));
		memcpy(packet, query, sizeof(query));
		client->PSarrayIN->add(packet, sizeof(query));
	}
	const auto first = sess->run_step(Pool_Acquire_Mode::Normal);
	ok(first == Session_Run_Result::WaitBackend && worker.waiter_lists.head(813) && client->PSarrayIN->len == 1,
		"first query waits while the second remains buffered");
	if (!sess->mybe) BAIL_OUT("missing backend");
	sess->mybe->server_myds->max_connect_time = worker.curtime;
	sess->default_hostgroup = 814;
	Worker_Scheduler<PgSQL_Thread, PgSQL_Session, PgSQL_Connection, PgSQL_HostGroups_Manager> scheduler(worker, *PgHGM);
	worker.released_hostgroups.push_back(813);
	scheduler.dispatch_released();
	ok(worker.status_variables.stvar[st_var_max_connect_timeout_err] == 1 && sess->established_checkout_unavailable &&
		worker.waiter_lists.empty() && sess->continuation_queued && !client->PSarrayIN->len &&
		sess->current_hostgroup == 814 && !target->pool_stats.acquisitions(),
		"timeout and speculative miss queue the buffered query without opening a connection");
	scheduler.run_late(false);
	ok(target->pool_stats.acquisitions() == 1 && worker.session_continuations.empty(),
		"normal checkout runs without a new frontend event or a backendless scan");
	if (worker.mysql_sessions->len) worker.close_scheduled_session(0);
	close(fds[1]);
}

static void test_mysql_speculative_miss() {
	MySQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = 1000000;
	srv_info_t info {"127.0.0.1", 1, "scheduler unit"};
	srv_opts_t opts {1, 10, 0};
	MyHGM->wrlock();
	const int rc = MyHGM->create_new_server_in_hg(811, info, opts);
	auto* hg = MyHGM->MyHGC_find(811);
	MyHGM->wrunlock();
	if (rc || !hg) BAIL_OUT("hostgroup initialization failed");
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	auto* sess = new MySQL_Session();
	sess->thread = &worker;
	sess->connections_handler = true;
	sess->status = CONNECTING_SERVER;
	sess->current_hostgroup = sess->default_hostgroup = 811;
	sess->client_myds = new MySQL_Data_Stream();
	sess->client_myds->init(MYDS_FRONTEND, sess, fds[0]);
	sess->client_myds->myconn = new MySQL_Connection();
	char username[] = "scheduler";
	char password[] = "";
	char database[] = "unit";
	sess->client_myds->myconn->userinfo->set(username, password, database, nullptr);
	sess->client_myds->DSS = STATE_SLEEP;
	sess->mybe = sess->find_or_create_backend(811);
	sess->mybe->server_myds->max_connect_time = worker.curtime + 1000000;
	sess->to_process = 1;
	worker.mysql_sessions->add(sess);
	worker.mypolls.add(POLLIN, fds[0], sess->client_myds, worker.curtime);
	const auto failures = worker.status_variables.stvar[st_var_ConnPool_get_conn_failure];
	const auto created = MyHGM->status.server_connections_created;
	const int poll_index = sess->client_myds->poll_fds_idx;
	const auto result = sess->run_step(PgSQL_Pool_Acquire_Mode::EstablishedOnly);
	ok(result == Session_Run_Result::EstablishedUnavailable && !sess->mybe->server_myds->myconn,
		"speculative checkout reports unavailable without acquiring a backend");
	ok(MyHGM->status.server_connections_created == created,
		"speculative empty-pool checkout never creates a backend");
	ok(!sess->waiter_node.session && worker.waiter_lists.empty(),
		"speculative miss does not park the session as a normal waiter");
	ok(sess->pause_until == 0,
		"speculative miss does not impose a connection retry delay");
	ok(sess->client_myds->poll_fds_idx == poll_index && sess->client_myds->mypolls == &worker.mypolls,
		"speculative miss preserves frontend poll registration");
	ok(worker.status_variables.stvar[st_var_ConnPool_get_conn_failure] == failures &&
		hg->pool_stats.lifetime_snapshot().waiters == 0,
		"speculative miss does not account a normal connection failure or wait episode");
	// An idle free connection for another user must remain untouched. A
	// speculative phase must not evict it or create a replacement.
	auto* server = hg->mysrvs->idx(0);
	auto* incompatible = new MySQL_Connection();
	incompatible->parent = server;
	incompatible->async_state_machine = ASYNC_IDLE;
	char other_username[] = "other_user";
	incompatible->userinfo->set(other_username, password, database, nullptr);
	server->ConnectionsFree->add(incompatible);
	const auto incompatible_result = sess->run_step(PgSQL_Pool_Acquire_Mode::EstablishedOnly);
	ok(incompatible_result == Session_Run_Result::EstablishedUnavailable &&
		server->ConnectionsFree->conns_length() == 1 && server->ConnectionsFree->index(0) == incompatible &&
		MyHGM->status.server_connections_created == created,
		"speculative incompatible-pool checkout neither evicts nor creates a connection");
	ok(!sess->waiter_node.session && !sess->pause_until && sess->client_myds->poll_fds_idx == poll_index &&
		worker.status_variables.stvar[st_var_ConnPool_get_conn_failure] == failures,
		"incompatible speculative miss preserves waiter, retry, poll and failure state");
	worker.unregister_session(0);
	delete sess;
	close(fds[1]);
}


static void test_buffered_fetch_resume() {
	PgSQL_Session sess;
	sess.client_myds = new PgSQL_Data_Stream();
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	sess.client_myds->init(MYDS_FRONTEND, &sess, fds[0]);
	sess.client_myds->myconn = new PgSQL_Connection(true);
	PgSQL_Data_Stream backend;
	PgSQL_Connection conn(false);
	backend.myds_type = MYDS_BACKEND;
	backend.sess = &sess;
	backend.myconn = &conn;
	conn.async_state_machine = ASYNC_USE_RESULT_CONT;
	conn.result_fetch_paused = true;
	ok(backend.result_fetch_runnable(1000), "buffered result fetch needs no new socket event");
	sess.client_myds->queueOUT.partial = 1;
	ok(!backend.result_fetch_runnable(1000), "pending client output prevents a busy fetch wake");
	sess.client_myds->queueOUT.partial = 0;
	sess.pause_until = 2000;
	ok(!backend.result_fetch_runnable(1000) && backend.result_fetch_runnable(2000),
		"fetch resumes once throttling expires");
	conn.result_fetch_paused = false;
	ok(!backend.result_fetch_runnable(2000), "a fetch waiting for fresh input does not spin");
	backend.myconn = nullptr;
	backend.sess = nullptr;
	close(fds[1]);
}

static void test_completion_output() {
	PgSQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = 1000000;
	pgsql_thread___poll_timeout = 2000;
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	fcntl(fds[0], F_SETFL, O_NONBLOCK);
	const int small_buffer = 4096;
	setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &small_buffer, sizeof(small_buffer));
	auto* sess = new PgSQL_Session();
	sess->thread = &worker;
	sess->connections_handler = true;
	sess->status = WAITING_CLIENT_DATA;
	sess->client_myds = new PgSQL_Data_Stream();
	sess->client_myds->init(MYDS_FRONTEND, sess, fds[0]);
	sess->client_myds->myconn = new PgSQL_Connection(true);
	sess->client_myds->DSS = STATE_SLEEP;
	worker.mysql_sessions->add(sess);
	worker.mypolls.add(POLLIN, fds[0], sess->client_myds, worker.curtime);
	const std::string expected(65536, 'x');
	void* packet = malloc(expected.size());
	memcpy(packet, expected.data(), expected.size());
	sess->client_myds->PSarrayOUT->add(packet, expected.size());
	// Enter with settled request state and a release notification. The real
	// handler must attempt output before returning, with no next command to run.
	sess->scheduler_managed = true;
	sess->yield_after_release = true;
	sess->to_process = 1;
	const int rc = sess->handler();
	sess->scheduler_managed = false;
	ok(rc == 0 && !sess->continuation_queued,
		"completed request without buffered input needs no completion continuation");
	char first_byte;
	ok(recv(fds[1], &first_byte, 1, MSG_DONTWAIT | MSG_PEEK) == 1 && first_byte == 'x',
		"completed request attempts client output before returning to the scheduler");
	ok(sess->client_myds->available_data_out(), "short client write retains unsent output after completion");
	std::string received;
	for (int attempts = 0; attempts < 100 && worker.mysql_sessions->len && received.size() < expected.size(); ++attempts) {
		char bytes[16384];
		ssize_t n;
		while ((n = recv(fds[1], bytes, sizeof(bytes), MSG_DONTWAIT)) > 0) received.append(bytes, n);
		worker.ProcessAllMyDS_BeforePoll<PgSQL_Thread>();
		poll(worker.mypolls.fds, worker.mypolls.len, 0);
		sess->to_process = 0;
		worker.ProcessAllMyDS_AfterPoll();
		worker.process_all_sessions();
	}
	ok(received == expected && worker.mysql_sessions->len && sess->healthy, "POLLOUT delivers retained bytes exactly once and in order");
	if (worker.mysql_sessions->len) {
		worker.queue_session_continuation(sess);
		worker.unregister_session(0);
		delete sess;
	}
	worker.mypolls.poll_timeout = 0;
	ok(worker.run_ComputePollTimeout() == 2000, "session teardown cancels queued continuation and restores idle polling");
	close(fds[1]);
}
static void test_paused_buffered_work() {
	PgSQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = 1000000;
	pgsql_thread___poll_timeout = 2000;
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	auto* sess = new PgSQL_Session();
	sess->thread = &worker;
	sess->connections_handler = true;
	sess->status = WAITING_CLIENT_DATA;
	sess->client_myds = new PgSQL_Data_Stream();
	sess->client_myds->init(MYDS_FRONTEND, sess, fds[0]);
	sess->client_myds->myconn = new PgSQL_Connection(true);
	sess->client_myds->DSS = STATE_SLEEP;
	worker.mysql_sessions->add(sess);
	worker.mypolls.add(POLLIN, fds[0], sess->client_myds, worker.curtime);
	// Already buffered Terminate proves normal packet processing resumes
	// without another POLLIN event. While paused it must remain untouched.
	const unsigned char terminate[] = {'X', 0, 0, 0, 4};
	void* packet = malloc(sizeof(terminate));
	memcpy(packet, terminate, sizeof(terminate));
	sess->client_myds->PSarrayIN->add(packet, sizeof(terminate));
	sess->pause_until = worker.curtime + 100000;
	sess->to_process = 0;
	worker.queue_session_continuation(sess);
	ok(worker.run_ComputePollTimeout() == 100,
		"paused buffered work uses its deadline instead of spinning poll");
	worker.process_all_sessions();
	ok(worker.mysql_sessions->len == 1,
		"queued next command does not execute before its pause expires");
	worker.curtime += 100000;
    worker.status_variables.stvar[st_var_queries] = 17;
	ok(worker.run_ComputePollTimeout() == 0,
		"buffered work is runnable at its deadline without fresh socket input");
	worker.process_all_sessions();
	ok(worker.mysql_sessions->len == 0 && worker.run_ComputePollTimeout() == 2000,
		"normal handler consumes queued Terminate and removes its runnable entry");
    worker.mypolls.poll_timeout = 500;
	ok(worker.run_ComputePollTimeout() == 0, "an unqueued sub-millisecond timeout is preserved");
	close(fds[1]);
}

// Warming is ordinary acquisition policy: speculation must leave it to the
// normal phase rather than consume every request through existing capacity.
static void test_pgsql_warming_policy() {
    PgSQL_Thread worker;
    if (!worker.init()) BAIL_OUT("worker initialization failed");
    PgSQL_srv_info_t info {"warming-unit", 5432, "warming scheduler unit"};
    PgSQL_srv_opts_t opts {1, 10, 0};
    PgHGM->wrlock();
    const int rc = PgHGM->create_new_server_in_hg(815, info, opts);
    auto *hg = PgHGM->MyHGC_find(815);
    PgHGM->wrunlock();
    if (rc || !hg) BAIL_OUT("warming hostgroup initialization failed rc=%d hg=%p", rc, hg);
    auto *server = hg->mysrvs->idx(0);
    PgSQL_Session session;
    PgSQL_Data_Stream frontend;
    session.connections_handler = true;
    session.client_myds = &frontend;
    frontend.init(MYDS_FRONTEND, &session, -1);
    frontend.myconn = new PgSQL_Connection(true);
    char user[] = "warming", password[] = "", database[] = "unit";
    frontend.myconn->userinfo->set(user, password, database, nullptr);
    auto *connection = new PgSQL_Connection(false);
    connection->parent = server;
    connection->userinfo->set(user, password, database, nullptr);
    connection->fd = open("/dev/null", O_RDONLY);
    if (connection->fd < 0) BAIL_OUT("opening dummy backend descriptor failed");
    connection->native_mode = true;
    connection->native_connected = true;
    connection->set_ready_for_query_status('I');
    connection->async_state_machine = ASYNC_IDLE;
    connection->healthy = connection->reusable = true;
    server->ConnectionsFree->add(connection);
    const auto warming = pgsql_thread___connection_warming;
    const auto free_pct = pgsql_thread___free_connections_pct;
    pgsql_thread___connection_warming = false;
    auto *acquired = server->ConnectionsFree->get_random_MyConn(&session, false, PgSQL_Pool_Acquire_Mode::EstablishedOnly);
    ok(acquired == connection, "PostgreSQL speculation reuses established capacity with warming disabled");
    if (acquired) server->ConnectionsFree->add(acquired);

    pgsql_thread___connection_warming = true;
    pgsql_thread___free_connections_pct = 100;
    const auto created = PgHGM->status.server_connections_created;
    acquired = server->ConnectionsFree->get_random_MyConn(&session, false, PgSQL_Pool_Acquire_Mode::EstablishedOnly);
    ok(!acquired && server->ConnectionsFree->conns_length() == 1 &&
       PgHGM->status.server_connections_created == created,
       "PostgreSQL speculation leaves pool growth to ordinary acquisition without consuming capacity");
    if (acquired) server->ConnectionsFree->add(acquired);
    auto *normal = server->ConnectionsFree->get_random_MyConn(&session, false, PgSQL_Pool_Acquire_Mode::Normal);
    ok(normal && normal != connection && PgHGM->status.server_connections_created == created + 1,
       "ordinary PostgreSQL acquisition creates a connection below the warming target");
    delete normal;

    hg->attributes.configured = true;
    hg->attributes.connection_warming = false;
    acquired = server->ConnectionsFree->get_random_MyConn(&session, false, PgSQL_Pool_Acquire_Mode::EstablishedOnly);
    ok(acquired == connection, "hostgroup disabling warming overrides the PostgreSQL thread setting");
    if (acquired) server->ConnectionsFree->add(acquired);
    pgsql_thread___connection_warming = false;
    hg->attributes.connection_warming = true;
    hg->attributes.free_connections_pct = 100;
    acquired = server->ConnectionsFree->get_random_MyConn(&session, false, PgSQL_Pool_Acquire_Mode::EstablishedOnly);
    ok(!acquired && server->ConnectionsFree->conns_length() == 1,
       "hostgroup enabling warming defers PostgreSQL speculation below its target");
    if (acquired) server->ConnectionsFree->add(acquired);
    hg->attributes.free_connections_pct = 10;
    acquired = server->ConnectionsFree->get_random_MyConn(&session, false, PgSQL_Pool_Acquire_Mode::EstablishedOnly);
    ok(acquired == connection, "PostgreSQL speculation resumes reuse once the warming target is met");
    if (acquired) server->ConnectionsFree->add(acquired);
    pgsql_thread___connection_warming = warming;
    pgsql_thread___free_connections_pct = free_pct;
    session.client_myds = nullptr;
}

static void test_mysql_warming_policy() {
    MySQL_Thread worker;
    if (!worker.init()) BAIL_OUT("worker initialization failed");
    srv_info_t info {"warming-unit", 3306, "warming scheduler unit"};
    srv_opts_t opts {1, 10, 0};
    MyHGM->wrlock();
    const int rc = MyHGM->create_new_server_in_hg(812, info, opts);
    auto *hg = MyHGM->MyHGC_find(812);
    MyHGM->wrunlock();
    if (rc || !hg) BAIL_OUT("warming hostgroup initialization failed rc=%d hg=%p", rc, hg);
    auto *server = hg->mysrvs->idx(0);
    MySQL_Session session;
    MySQL_Data_Stream frontend;
    session.connections_handler = true;
    session.client_myds = &frontend;
    frontend.init(MYDS_FRONTEND, &session, -1);
    frontend.myconn = new MySQL_Connection();
    char user[] = "warming", password[] = "", database[] = "unit";
    frontend.myconn->userinfo->set(user, password, database, nullptr);
    auto *connection = new MySQL_Connection();
    connection->mysql = mysql_init(nullptr);
    connection->ret_mysql = connection->mysql;
    connection->parent = server;
    connection->userinfo->set(user, password, database, nullptr);
    connection->fd = 999999; // Established eligibility without a real backend.
    connection->async_state_machine = ASYNC_IDLE;
    connection->healthy = connection->reusable = true;
    server->ConnectionsFree->add(connection);
    const auto warming = mysql_thread___connection_warming;
    const auto free_pct = mysql_thread___free_connections_pct;
    mysql_thread___connection_warming = false;
    auto *acquired = server->ConnectionsFree->get_random_MyConn(&session, false, MySQLBackendAuthType::PASSWORD, Pool_Acquire_Mode::EstablishedOnly);
    ok(acquired == connection, "MySQL speculative checkout can reuse a compatible established connection");
    if (acquired) server->ConnectionsFree->add(acquired);
    mysql_thread___connection_warming = true;
    mysql_thread___free_connections_pct = 100;
    acquired = server->ConnectionsFree->get_random_MyConn(&session, false, MySQLBackendAuthType::PASSWORD, Pool_Acquire_Mode::EstablishedOnly);
    ok(acquired == nullptr && server->ConnectionsFree->conns_length() == 1,
       "MySQL speculation preserves configured warming for ordinary acquisition");
    if (acquired) server->ConnectionsFree->add(acquired);
    mysql_thread___connection_warming = warming;
    mysql_thread___free_connections_pct = free_pct;
    // Stack-owned stream must not be deleted by the session destructor.
    session.client_myds = nullptr;
}

static void test_mysql_normal_cached_recovery() {
    MySQL_Thread worker;
    if (!worker.init()) BAIL_OUT("worker initialization failed");
    const auto saved_threads = GloMTH->num_threads;
    GloMTH->num_threads = 1;
    worker.curtime = 1000000;
    srv_info_t info {"127.0.0.1", 2, "cached recovery unit"};
    srv_opts_t opts {1, 1, 0};
    MyHGM->wrlock();
    const int rc = MyHGM->create_new_server_in_hg(814, info, opts);
    auto *hg = MyHGM->MyHGC_find(814);
    MyHGM->wrunlock();
    if (rc || !hg) BAIL_OUT("recovery hostgroup initialization failed rc=%d", rc);
    auto *server = hg->mysrvs->idx(0);
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
    auto *session = new MySQL_Session();
    session->thread = &worker;
    session->connections_handler = true;
    session->status = CONNECTING_SERVER;
    session->current_hostgroup = session->default_hostgroup = 814;
    session->client_myds = new MySQL_Data_Stream();
    session->client_myds->init(MYDS_FRONTEND, session, fds[0]);
    session->client_myds->myconn = new MySQL_Connection();
    char user[] = "scheduler", password[] = "", database[] = "unit";
    session->client_myds->myconn->userinfo->set(user, password, database, nullptr);
    session->mybe = session->find_or_create_backend(814);
    session->qpo->create_new_conn = true;
    auto *cached = new MySQL_Connection();
    cached->parent = server;
    cached->mysql = mysql_init(nullptr);
    cached->ret_mysql = cached->mysql;
    cached->mysql->charset = mariadb_get_charset_by_name("utf8mb4");
    cached->userinfo->set(user, password, database, nullptr);
    cached->async_state_machine = ASYNC_IDLE;
    cached->healthy = cached->reusable = true;
    server->ConnectionsUsed->add(cached);
    worker.push_MyConn_local(cached);
    worker.mysql_sessions->add(session);
    const auto misses = worker.status_variables.stvar[st_var_ConnPool_get_conn_failure];
    const auto speculative = session->run_step(Pool_Acquire_Mode::EstablishedOnly);
    ok(speculative == Session_Run_Result::EstablishedUnavailable && server->ConnectionsUsed->conns_length() == 1 && server->ConnectionsFree->conns_length() == 0,
       "speculative fresh checkout leaves cached capacity and normal policy untouched");
    const auto acquired = MyHGM->status.myconnpoll_get_ok;
    session->handler___client_DSS_QUERY_SENT___server_DSS_NOT_INITIALIZED__get_connection();
    ok(MyHGM->status.myconnpoll_get_ok > acquired && worker.status_variables.stvar[st_var_ConnPool_get_conn_failure] == misses,
       "normal fresh checkout can acquire capacity cached by the same worker");
    worker.unregister_session(0);
    delete session;
    close(fds[1]);
    GloMTH->num_threads = saved_threads;
}

static void test_mysql_completion_output() {
	MySQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = 1000000;
	mysql_thread___poll_timeout = 2000;
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	fcntl(fds[0], F_SETFL, O_NONBLOCK);
	const int small_buffer = 4096;
	setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &small_buffer, sizeof(small_buffer));
	auto* sess = new MySQL_Session();
	sess->thread = &worker;
	sess->connections_handler = true;
	sess->status = WAITING_CLIENT_DATA;
	sess->client_myds = new MySQL_Data_Stream();
	sess->client_myds->init(MYDS_FRONTEND, sess, fds[0]);
	sess->client_myds->myconn = new MySQL_Connection();
	sess->client_myds->DSS = STATE_SLEEP;
	worker.mysql_sessions->add(sess);
	worker.mypolls.add(POLLIN, fds[0], sess->client_myds, worker.curtime);
	const std::string expected(65536, 'x');
	void* packet = malloc(expected.size());
	memcpy(packet, expected.data(), expected.size());
	sess->client_myds->PSarrayOUT->add(packet, expected.size());
	// Enter with settled request state and a release notification. The real
	// handler must attempt output before returning, with no next command to run.
	sess->scheduler_managed = true;
	sess->yield_after_release = true;
	sess->to_process = 1;
	const int rc = sess->handler();
	sess->scheduler_managed = false;
	ok(rc == 0 && !sess->continuation_queued,
		"completed request without buffered input needs no completion continuation");
	char first_byte;
	ok(recv(fds[1], &first_byte, 1, MSG_DONTWAIT | MSG_PEEK) == 1 && first_byte == 'x',
		"completed request attempts client output before returning to the scheduler");
	ok(sess->client_myds->available_data_out(), "short client write retains unsent output after completion");
	std::string received;
	for (int attempts = 0; attempts < 100 && worker.mysql_sessions->len && received.size() < expected.size(); ++attempts) {
		char bytes[16384];
		ssize_t n;
		while ((n = recv(fds[1], bytes, sizeof(bytes), MSG_DONTWAIT)) > 0) received.append(bytes, n);
		worker.ProcessAllMyDS_BeforePoll<MySQL_Thread>();
		poll(worker.mypolls.fds, worker.mypolls.len, 0);
		sess->to_process = 0;
		worker.ProcessAllMyDS_AfterPoll<MySQL_Thread>();
		worker.process_all_sessions();
	}
	ok(received == expected && worker.mysql_sessions->len && sess->healthy, "POLLOUT delivers retained bytes exactly once and in order");
	if (worker.mysql_sessions->len) {
		worker.queue_session_continuation(sess);
		worker.unregister_session(0);
		delete sess;
	}
	worker.mypolls.poll_timeout = 0;
	ok(worker.run_ComputePollTimeout() == 2000, "session teardown cancels queued continuation and restores idle polling");
	close(fds[1]);
}
static void test_mysql_paused_buffered_work() {
	MySQL_Thread worker;
	if (!worker.init()) BAIL_OUT("worker initialization failed");
	worker.curtime = 1000000;
	mysql_thread___poll_timeout = 2000;
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) BAIL_OUT("socketpair failed");
	auto* sess = new MySQL_Session();
	sess->thread = &worker;
	sess->connections_handler = true;
	sess->status = WAITING_CLIENT_DATA;
	sess->client_myds = new MySQL_Data_Stream();
	sess->client_myds->init(MYDS_FRONTEND, sess, fds[0]);
	sess->client_myds->myconn = new MySQL_Connection();
	sess->client_myds->DSS = STATE_SLEEP;
	worker.mysql_sessions->add(sess);
	worker.mypolls.add(POLLIN, fds[0], sess->client_myds, worker.curtime);
	// Already buffered COM_QUIT proves normal packet processing resumes
	// without another POLLIN event. While paused it must remain untouched.
	const unsigned char terminate[] = {1, 0, 0, 0, 1};
	void* packet = malloc(sizeof(terminate));
	memcpy(packet, terminate, sizeof(terminate));
	sess->client_myds->PSarrayIN->add(packet, sizeof(terminate));
	sess->pause_until = worker.curtime + 100000;
	sess->to_process = 0;
	worker.queue_session_continuation(sess);
	ok(worker.run_ComputePollTimeout() == 100,
		"paused buffered work uses its deadline instead of spinning poll");
	worker.process_all_sessions();
	ok(worker.mysql_sessions->len == 1,
		"queued next command does not execute before its pause expires");
	worker.curtime += 100000;
	ok(worker.run_ComputePollTimeout() == 0,
		"buffered work is runnable at its deadline without fresh socket input");
	worker.process_all_sessions();
	ok(worker.mysql_sessions->len == 0 && worker.run_ComputePollTimeout() == 2000,
		"normal handler consumes queued COM_QUIT and removes its runnable entry");
	close(fds[1]);
}

#endif

int main() {
#ifdef PROXYSQL31
	int tests = 57;
#if PROXYSQL_WORKER_EPOLL
	tests += 51;
#endif
	++tests;
#if PROXYSQL_PGSQL_READY_SESSIONS
	tests += 2;
#endif
	plan(tests);
	if (test_init_minimal() || test_init_auth() || test_init_query_processor() || test_init_hostgroups())
		BAIL_OUT("scheduler test initialization failed");
	GloPgSQL_Logger = new PgSQL_Logger();
	GloMyLogger = new MySQL_Logger();
	pgsql_thread___connect_retries_delay = 1;
#if PROXYSQL_WORKER_EPOLL
	test_worker_epoll<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>("MySQL");
	test_worker_epoll<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>("PostgreSQL");
	test_expiring_frontends<MySQL_Thread, MySQL_Session, MySQL_Data_Stream>("MySQL");
	test_expiring_frontends<PgSQL_Thread, PgSQL_Session, PgSQL_Data_Stream>("PostgreSQL");
#endif
	{
		Base_Thread worker;
		PtrArray cache;
		char address[] = "share", comment[] = "";
		PgSQL_SrvC server(address, 5432, 1, MYSQL_SERVER_STATUS_ONLINE, 0, 8, 0, 0, 0, comment);
		server.shared_max_connections = 8;
		worker.account_backend_attach(&server);
		ok(worker.below_server_share<PgSQL_Connection>(&server, 4, &cache) && worker.attached_to(&server) == 1,
			"one of 8 connections is below a share of 2 for each of 4 workers");
		server.shared_max_connections = 4;
		const bool reduced = !worker.below_server_share<PgSQL_Connection>(&server, 4, &cache);
		worker.account_backend_detach(&server);
		ok(reduced && worker.attached_to(&server) == 0,
			"a reduced limit applies immediately and detached empty servers are erased");
		int first, second, third;
		worker.account_backend_attach(&first);
		worker.account_backend_attach(&second);
		worker.account_backend_attach(&second);
		worker.account_backend_attach(&third);
		ok(worker.attached_to(&first) == 1 && worker.attached_to(&second) == 2 &&
			worker.attached_to(&third) == 1, "inline and additional servers preserve independent counts");
		worker.account_backend_detach(&first);
		worker.account_backend_attach(&first);
		worker.account_backend_detach(&third);
		worker.account_backend_detach(&second);
		ok(worker.attached_to(&first) == 1 && worker.attached_to(&second) == 1 &&
			worker.attached_to(&third) == 0, "promotion and reuse preserve active server counts");
		worker.account_backend_detach(&second);
		worker.account_backend_detach(&first);
		worker.account_backend_attach(&third);
		worker.account_backend_detach(&third);
		ok(worker.attached_to(&first) == 0 && worker.attached_to(&second) == 0 &&
			worker.attached_to(&third) == 0, "all server counts clear after detachment and reuse");
	}
	test_speculative_miss();
	test_buffered_timeout_retry();
	test_mysql_speculative_miss();
	test_mysql_warming_policy();
	test_pgsql_warming_policy();
	test_mysql_normal_cached_recovery();
	test_buffered_fetch_resume();
	test_completion_output();
	test_mysql_completion_output();
	test_paused_buffered_work();
	test_mysql_paused_buffered_work();
	test_checkout_progress();
#if PROXYSQL_PGSQL_READY_SESSIONS
	test_ready_snapshot();
#endif
	delete GloMyLogger; GloMyLogger = nullptr;
	delete GloPgSQL_Logger;
	GloPgSQL_Logger = nullptr;
	test_cleanup_hostgroups();
	test_cleanup_query_processor();
	test_cleanup_auth();
	test_cleanup_minimal();
#else
	plan(1);
	skip(1, "phased scheduling is a PROXYSQL31 feature");
#endif
	return exit_status();
}
