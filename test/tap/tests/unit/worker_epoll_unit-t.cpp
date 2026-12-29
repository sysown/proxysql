/**
 * @file worker_epoll_unit-t.cpp
 * @brief Worker_Epoll on real sockets: the same checks for epoll (Linux) and kqueue (FreeBSD, macOS).
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "Worker_Epoll.h"

#if PROXYSQL_WORKER_EPOLL
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <vector>

namespace {

struct Session;

struct Stream {
	int fd = -1;
	int myds_type = MYDS_FRONTEND;
	Session* sess = nullptr;
};

struct Session {
	Stream* client_myds = nullptr;
	Worker_Epoll::Watch frontend_watch;
	struct { void* session = nullptr; } waiter_node;
	bool mirror = false;
};

struct Polls {
	std::vector<pollfd> storage;
	std::vector<Stream*> streams;
	pollfd* fds = nullptr;
	Stream** myds = nullptr;
	unsigned len = 0;

	void add(Stream* stream, short events) {
		storage.push_back({stream->fd, events, 0});
		streams.push_back(stream);
		fds = storage.data();
		myds = streams.data();
		len = storage.size();
	}
};

constexpr short hangup = Worker_Epoll::hangup;

/// A TCP connection: `stream.fd` is the end ProxySQL would hold, `peer` the client.
struct Client {
	Session session;
	Stream stream;
	int peer = -1;

	explicit Client(int rcvbuf = 0) {
		sockaddr_in addr{};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		socklen_t len = sizeof(addr);
		const int listener = socket(AF_INET, SOCK_STREAM, 0);
		if (rcvbuf) setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
		peer = socket(AF_INET, SOCK_STREAM, 0);
		if (listener < 0 || peer < 0 || bind(listener, reinterpret_cast<sockaddr*>(&addr), len) ||
			listen(listener, 1) || getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) ||
			connect(peer, reinterpret_cast<sockaddr*>(&addr), len) ||
			(stream.fd = accept(listener, nullptr, nullptr)) < 0)
			BAIL_OUT("could not create a TCP connection: %s", strerror(errno));
		close(listener);
		fcntl(stream.fd, F_SETFL, O_NONBLOCK);
		fcntl(peer, F_SETFL, O_NONBLOCK);
		stream.sess = &session;
		session.client_myds = &stream;
	}
	~Client() {
		if (stream.fd >= 0) close(stream.fd);
		if (peer >= 0) close(peer);
	}
	void send(const char* data) {
		if (write(peer, data, strlen(data)) != static_cast<ssize_t>(strlen(data))) BAIL_OUT("write failed");
	}
	void drain() {
		char buf[65536];
		while (read(stream.fd, buf, sizeof(buf)) > 0) {}
	}
	/// Fills the receive buffer of `stream.fd`.
	void flood() {
		const std::vector<char> data(65536, 'x');
		for (int idle = 0; idle < 10;) {
			if (write(peer, data.data(), data.size()) > 0) idle = 0;
			else { ++idle; usleep(10000); }
		}
	}
	/// Closes with a reset instead of a FIN.
	void reset() {
		const linger now{1, 0};
		setsockopt(peer, SOL_SOCKET, SO_LINGER, &now, sizeof(now));
		close(peer);
		peer = -1;
	}
};

/// What one pass of a worker sees for `client`: the wait, then everything collected.
short pass(Worker_Epoll& engine, Client& client, int timeout_ms) {
	Polls none;
	engine.prepare(none);
	if (engine.wait(none, timeout_ms) <= 0 || !engine.ready()) return 0;
	short seen = 0;
	engine.collect<Session>([&](Session* s, short events) { if (s == &client.session) seen |= events; });
	return seen;
}

constexpr int soon = 2000; // An event is expected: returns as soon as it arrives.
constexpr int quiet = 100; // Nothing is expected.

void test_reads(Worker_Epoll& engine) {
	Client c;
	ok(engine.watch(&c.session, POLLIN | hangup) && !pass(engine, c, quiet), "a quiet client has no event");
	c.send("abc");
	ok(pass(engine, c, soon) == POLLIN, "input is reported");
	char ch;
	const bool one = read(c.stream.fd, &ch, 1) == 1;
	ok(one && pass(engine, c, soon) == POLLIN, "input left unread is reported again");
	c.drain();
	ok(!pass(engine, c, quiet), "nothing is reported once the input is read");
	shutdown(c.peer, SHUT_WR);
	ok(pass(engine, c, soon) == (POLLIN | hangup) && pass(engine, c, soon) == (POLLIN | hangup),
		"a client that stops sending is reported until handled");
	engine.forget(&c.session);
	ok(!c.session.frontend_watch.id && !pass(engine, c, quiet), "a forgotten client is not reported");
}

void test_waiter(Worker_Epoll& engine) {
	Client c;
	c.send("abc");
	ok(engine.watch(&c.session, hangup) && !pass(engine, c, quiet), "input does not wake a worker that only watches for disconnects");
	c.send("def");
	ok(!pass(engine, c, quiet), "more input does not wake it either");
	shutdown(c.peer, SHUT_WR);
	ok(pass(engine, c, soon) & hangup, "a disconnect behind unread input is reported");
	engine.watch(&c.session, POLLIN | hangup);
	ok(pass(engine, c, soon) == (POLLIN | hangup), "the input and the disconnect are reported once reads resume");
	engine.forget(&c.session);

	Client gone;
	shutdown(gone.peer, SHUT_WR);
	usleep(50000);
	engine.watch(&gone.session, hangup);
	ok(pass(engine, gone, soon) & hangup, "a disconnect that happened before the watch is reported");
	engine.forget(&gone.session);

	Client full(4096);
	engine.watch(&full.session, hangup);
	full.flood();
	unsigned wakeups = 0;
	for (unsigned i = 0; i < 20; ++i) {
		Polls none;
		engine.prepare(none);
		if (engine.wait(none, 5) > 0) {
			++wakeups;
			engine.collect<Session>([](Session*, short) {});
		}
	}
	ok(wakeups <= 2, "a full receive buffer does not keep waking the worker (%u of 20 passes)", wakeups);
	shutdown(full.peer, SHUT_WR);
	full.drain();
	engine.watch(&full.session, POLLIN | hangup);
	short seen = 0;
	for (unsigned i = 0; i < 50 && !(seen & hangup); ++i) {
		seen |= pass(engine, full, 100);
		full.drain();
	}
	ok(seen & hangup, "its disconnect is reported after the buffer is read");
	engine.forget(&full.session);
}

void test_writes(Worker_Epoll& engine) {
	Client c;
	engine.watch(&c.session, POLLIN | POLLOUT | hangup);
	ok(pass(engine, c, soon) == POLLOUT, "a writable client is reported");
	c.send("abc");
	usleep(50000);
	ok(pass(engine, c, soon) == (POLLIN | POLLOUT), "input and room to write are both reported in one pass");
	c.drain();
	const std::vector<char> data(65536, 'x');
	for (int idle = 0; idle < 10;) {
		if (write(c.stream.fd, data.data(), data.size()) > 0) idle = 0;
		else { ++idle; usleep(10000); }
	}
	ok(!pass(engine, c, quiet), "a client that does not read is not writable");
	std::vector<char> sink(1 << 20);
	for (int idle = 0; idle < 10;) {
		if (read(c.peer, sink.data(), sink.size()) > 0) idle = 0;
		else { ++idle; usleep(10000); }
	}
	ok(pass(engine, c, soon) == POLLOUT, "it is again once it has read");
	engine.watch(&c.session, POLLIN | hangup);
	ok(!pass(engine, c, quiet), "room to write is not reported when not asked for");

	engine.watch(&c.session, 0);
	shutdown(c.peer, SHUT_WR);
	ok(!pass(engine, c, quiet), "with no interest, a client that stops sending is not reported");
	c.reset();
	ok(pass(engine, c, soon) & (POLLERR | POLLHUP), "with no interest, a connection reset is");
	engine.forget(&c.session);
}

void test_descriptors(Worker_Epoll& engine) {
	Client first;
	engine.watch(&first.session, POLLIN | hangup);
	const int fd = first.stream.fd;
	first.send("old");
	usleep(50000);
	// As a worker does when a client leaves: the watch goes, then the socket.
	Client second;
	engine.forget(&first.session);
	const bool reused = dup2(second.stream.fd, fd) == fd; // closes the old socket
	close(second.stream.fd);
	second.stream.fd = fd;
	first.stream.fd = -1;
	ok(reused, "the descriptor is used again");
	engine.watch(&second.session, POLLIN | hangup);
	ok(!pass(engine, second, quiet), "the event of the old client does not reach the new one");
	second.send("new");
	ok(pass(engine, second, soon) == POLLIN, "the new client's own event does");

	// The poll set of a worker: a waiter that poll() may have no event for, and a backend.
	Client waiter, backend;
	backend.stream.myds_type = MYDS_BACKEND;
	waiter.session.waiter_node.session = &waiter.session;
	Polls polls;
#ifdef POLLRDHUP
	polls.add(&waiter.stream, POLLRDHUP);
#else
	polls.add(&waiter.stream, 0);
#endif
	polls.add(&backend.stream, POLLIN);
	engine.forget(&second.session);
	engine.prepare(polls);
	ok(waiter.session.frontend_watch.interest == hangup && !backend.session.frontend_watch.id &&
		engine.covers_waiter(waiter.session.frontend_watch, waiter.stream.fd),
		"a waiter is watched for disconnects and a backend is left to poll");
	backend.send("reply");
	const int rc = engine.wait(polls, soon);
	ok(rc == 1 && !engine.ready() && (polls.fds[1].revents & POLLIN), "a backend's reply wakes the worker");
	backend.drain();
	shutdown(waiter.peer, SHUT_WR);
	short seen = 0;
	engine.prepare(polls);
	if (engine.wait(polls, soon) > 0)
		engine.collect<Session>([&](Session* s, short events) { if (s == &waiter.session) seen |= events; });
	ok(seen & hangup, "a waiter's disconnect wakes the worker");
	engine.forget(&waiter.session);

	// More events than one collection takes.
	std::vector<std::unique_ptr<Client>> many;
	for (unsigned i = 0; i < 300; ++i) {
		many.emplace_back(new Client());
		engine.watch(&many.back()->session, POLLIN | hangup);
		many.back()->send("x");
	}
	usleep(50000);
	std::vector<Session*> reported;
	bool full = false;
	for (unsigned i = 0; i < 10 && reported.size() < many.size(); ++i) {
		Polls none;
		engine.prepare(none);
		engine.wait(none, soon);
		engine.collect<Session>([&](Session* s, short) {
			s->client_myds->sess = nullptr;
			reported.push_back(s);
			char ch;
			if (read(s->client_myds->fd, &ch, 1) != 1) diag("no input for fd %d", s->client_myds->fd);
		});
		full |= engine.batch_full();
	}
	ok(full && reported.size() == many.size(), "300 ready clients are all reported over several passes (%zu)", reported.size());

	engine.stop<Session>(0);
	ok(!engine.enabled() && !many[0]->session.frontend_watch.id, "stopping drops every watch");
	engine.start(0);
	ok(engine.enabled() && engine.watch(&many[0]->session, POLLIN | hangup), "clients can be watched again after a restart");
	many[0]->send("x");
	ok(pass(engine, *many[0], soon) == POLLIN, "and are reported");
	engine.stop<Session>(0);
}

} // namespace

int main() {
	plan(30);
	if (test_init_minimal()) BAIL_OUT("could not initialize the test harness");
	rlimit files;
	if (!getrlimit(RLIMIT_NOFILE, &files) && files.rlim_cur < 1024) {
		files.rlim_cur = 1024;
		setrlimit(RLIMIT_NOFILE, &files);
	}
	signal(SIGPIPE, SIG_IGN);
	Worker_Epoll engine;
	engine.start(0);
	if (!engine.enabled()) BAIL_OUT("could not start the engine: %s", strerror(errno));
	test_reads(engine);
	test_waiter(engine);
	test_writes(engine);
	test_descriptors(engine);
	test_cleanup_minimal();
	return exit_status();
}
#else
int main() {
	plan(1);
	skip(1, "Worker_Epoll needs ProxySQL 3.1 on Linux, FreeBSD or macOS");
	return exit_status();
}
#endif
