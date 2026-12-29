#pragma once

// A worker owns every watched session. Only the epoll descriptor participates
// in the normal poll loop. No cross-thread delivery or session migration.
// On FreeBSD and macOS the descriptor is a kqueue: "epoll" stands for both.
#include "proxy_defines.h"

#if PROXYSQL_WORKER_EPOLL
#include <cassert>
#ifdef __linux__
#include <sys/epoll.h>
#else
#include <sys/types.h>
#include <sys/event.h>
#undef EV_ERROR // libev has an enumerator with this name
#include <sys/time.h>
#include <fcntl.h>
#include <climits>
#endif
#include <poll.h>
#include <vector>
#include <unistd.h>
#include <cerrno>
#include <cstdint>
#include <unordered_map>
#include "gen_utils.h"
#include "DataStreamOutputPending.h"

class Worker_Epoll {
	int efd = -1;
	uint64_t next_switch = 0;
	bool failed = false;
	bool full_batch = false;
	unsigned prepared = 0;
	std::vector<pollfd> kernel_fds;
	std::vector<unsigned> indices;
	uint64_t next_id = 0;
	std::unordered_map<uint64_t, void*> owners;
	unsigned high_watermark = minimum_threshold;
	unsigned low_watermark = minimum_threshold * 3 / 4;

public:
	// The client closed its sending side. Interests and events use poll()'s bits.
	// macOS has no POLLRDHUP: there the value never reaches poll().
#ifdef POLLRDHUP
	static constexpr short hangup = POLLRDHUP;
#else
	static constexpr short hangup = 0x2000;
#endif

	struct Watch {
		uint64_t id = 0;
		int fd = -1;
		int idle_index = -1;
		short interest = 0;
	};

	PtrArray idle;
	bool check_kills = false;

private:
#ifdef __linux__
	using Event = epoll_event;
	static_assert(EPOLLIN == POLLIN && EPOLLOUT == POLLOUT && EPOLLERR == POLLERR &&
		EPOLLHUP == POLLHUP && EPOLLRDHUP == POLLRDHUP, "epoll and poll events must match");

	static int open_queue() { return epoll_create1(EPOLL_CLOEXEC); }

	bool set_interest(const Watch& w, int fd, uint64_t id, short interest) {
		epoll_event ev{};
		ev.events = interest;
		ev.data.u64 = id;
		return epoll_ctl(efd, w.id ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, fd, &ev) == 0;
	}

	void clear_interest(const Watch& w) { epoll_ctl(efd, EPOLL_CTL_DEL, w.fd, nullptr); }

	int fetch(Event *events, int capacity) { return epoll_wait(efd, events, capacity, 0); }
	static uint64_t event_id(const Event& ev) { return ev.data.u64; }
	static short event_bits(const Event& ev, short) { return static_cast<short>(ev.events); }
#else
	using Event = struct kevent;

	static int open_queue() {
		const int fd = kqueue();
		if (fd >= 0) fcntl(fd, F_SETFD, FD_CLOEXEC);
		return fd;
	}

	// The read filter is always set, as epoll always reports errors. Without POLLIN
	// data must not trigger it, hence a low-water mark that is never reached. macOS
	// lowers that mark to the size of the receive buffer, so a full buffer does
	// trigger it: EV_CLEAR makes that happen once instead of on every pass.
	bool set_interest(const Watch& w, int fd, uint64_t id, short interest) {
		struct kevent ev[3];
		int n = 0;
		void *owner = reinterpret_cast<void*>(static_cast<uintptr_t>(id));
		const short changed = w.interest ^ interest;
		if (!w.id || (changed & (POLLIN | hangup))) {
			// EV_ADD does not change the flags of a filter that exists.
			if (w.id) EV_SET(&ev[n++], fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
			if (interest & POLLIN) EV_SET(&ev[n++], fd, EVFILT_READ, EV_ADD, 0, 0, owner);
			else EV_SET(&ev[n++], fd, EVFILT_READ, EV_ADD | EV_CLEAR, NOTE_LOWAT, INT_MAX, owner);
		}
		if (changed & POLLOUT)
			EV_SET(&ev[n++], fd, EVFILT_WRITE, (interest & POLLOUT) ? EV_ADD : EV_DELETE, 0, 0, owner);
		// All the changes are applied even if the call is interrupted.
		return !n || kevent(efd, ev, n, nullptr, 0, nullptr) == 0 || errno == EINTR;
	}

	void clear_interest(const Watch& w) {
		struct kevent ev[2];
		int n = 0;
		if (w.interest & POLLOUT) EV_SET(&ev[n++], w.fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
		EV_SET(&ev[n++], w.fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
		kevent(efd, ev, n, nullptr, 0, nullptr);
	}

	int fetch(Event *events, int capacity) {
		const timespec now{};
		return kevent(efd, nullptr, 0, events, capacity, &now);
	}
	static uint64_t event_id(const Event& ev) { return reinterpret_cast<uintptr_t>(ev.udata); }
	// 0 when there is nothing the watch asked for. A client can get one event per filter.
	static short event_bits(const Event& ev, short interest) {
		const bool eof = ev.flags & EV_EOF;
		short bits = 0;
		if (ev.filter == EVFILT_WRITE) bits = eof ? POLLOUT | POLLHUP : POLLOUT;
		else bits = interest & (eof ? POLLIN | hangup : POLLIN);
		// At EOF fflags holds the error of the socket, such as a connection reset.
		if (eof && ev.fflags) bits |= POLLERR | POLLHUP;
		return bits;
	}
#endif

public:
	Worker_Epoll() = default;
	Worker_Epoll(const Worker_Epoll&) = delete;
	Worker_Epoll& operator=(const Worker_Epoll&) = delete;
	~Worker_Epoll() { if (efd >= 0) close(efd); }

	bool enabled() const { return efd >= 0; }

	// Per-worker occupancy, including parked clients. No descriptor scan.
	static constexpr unsigned minimum_threshold = 8;
	static constexpr uint64_t cooldown_us = 1000000;

	void set_threshold(unsigned high) {
		assert(high >= minimum_threshold);
		high_watermark = high;
		low_watermark = static_cast<unsigned>(3ULL * high / 4);
	}

	bool want(unsigned sessions, uint64_t now) const {
		if (failed) return false;
		if (now < next_switch) return enabled();
		return sessions >= (enabled() ? low_watermark : high_watermark);
	}

	void start(uint64_t now) {
		if (enabled()) return;
		efd = open_queue();
		next_switch = now + (enabled() ? cooldown_us : 60 * cooldown_us);
	}

	template<class Session>
	void stop(uint64_t now) {
		if (enabled()) close(efd);
		efd = -1;
		full_batch = false;
		next_switch = now + (failed ? 60 * cooldown_us : cooldown_us);
		failed = false;
		// Closing the epoll fd removes all registrations in one operation.
		// The caller restores any parked sessions before leaving this pass.
		for (auto& entry : owners) {
			auto& w = static_cast<Session*>(entry.second)->frontend_watch;
			w.id = 0;
			w.fd = -1;
			w.interest = 0;
		}
		owners.clear();
	}

	// Level triggering preserves short reads and existing stream backpressure.
	// Keep the same registration across requests and only change its mask
	// when the stream actually needs different readiness.
	template<class Session>
	bool watch(Session *s, short interest) {
		auto& w = s->frontend_watch;
		int fd = s->client_myds->fd;
		if (!enabled() || fd <= 0) return false;
		if (w.id && fd != w.fd) forget(s);
		if (w.id && w.interest == interest) return true;
		const uint64_t id = w.id ? w.id : ++next_id;
		if (!set_interest(w, fd, id, interest)) {
			failed = true;
			return false;
		}
		if (!w.id) {
			w.id = id;
			w.fd = fd;
			owners.emplace(w.id, s);
		}
		w.interest = interest;
		return true;
	}

	template<class Session>
	bool watch_waiter(Session *s) {
		auto *front = s->client_myds;
		if (!enabled() || !front || front->fd <= 0 || s->mirror || !front->PSarrayOUT || proxysql_stream_output_pending(*front))
			return false;
		// Keep the read watch until pipelined input actually arrives. A
		// request/response client needs no MOD at checkout or release.
		const auto& w = s->frontend_watch;
		if (w.id && w.fd == front->fd && w.interest == (POLLIN | hangup)) return true;
		return watch(s, hangup);
	}

	// The stream array still owns timestamps and scheduler indices. Build
	// the smaller poll set while the worker holds its mutex. Listeners can
	// be appended during bootstrap before the kernel wait.
	template<class Poll>
	void prepare(Poll& polls) {
		kernel_fds.clear();
		indices.clear();
		kernel_fds.push_back({efd, POLLIN, 0});
		for (unsigned i = 0; i < polls.len; ++i) {
			auto *ds = polls.myds[i];
			if (ds && ds->myds_type == MYDS_FRONTEND && ds->sess && ds == ds->sess->client_myds &&
				ds->fd > 0 && !ds->sess->mirror) {
				short mask = polls.fds[i].events;
				// Without POLLRDHUP a waiter has no event to ask poll() for.
				if ((mask & POLLIN) || ds->sess->waiter_node.session) mask |= hangup;
				if (!watch(ds->sess, mask)) return;
			} else {
				indices.push_back(i);
				kernel_fds.push_back(polls.fds[i]);
			}
		}
		prepared = polls.len;
	}

	template<class Poll>
	int wait(Poll& polls, int timeout) {
		if (!enabled()) return poll(polls.fds, polls.len, timeout);
		for (unsigned i = prepared; i < polls.len; ++i) {
			indices.push_back(i);
			kernel_fds.push_back(polls.fds[i]);
		}
		int rc = poll(kernel_fds.data(), kernel_fds.size(), timeout);
		if (rc >= 0 && !ready()) full_batch = false;
		if (rc > 0) {
			for (unsigned i = 0; i < indices.size(); ++i)
				polls.fds[indices[i]].revents = kernel_fds[i+1].revents;
		}
		return rc;
	}

	bool ready() const {
		return !kernel_fds.empty() && kernel_fds[0].revents;
	}

	bool broken() const { return failed; }
	bool batch_full() const { return full_batch; }

	// A full batch can leave a queued FIN behind unrelated readable clients.
	// Retain the checkout probe in that case, or if coverage was lost.
	bool covers_waiter(const Watch& w, int fd) const {
		return enabled() && !failed && !full_batch && fd > 0 && w.id && w.fd == fd &&
			(w.interest & hangup);
	}

	template<class Session>
	void remove_idle(Session *s) {
		auto& w = s->frontend_watch;
		unsigned i = w.idle_index;
		idle.remove_index_fast(i);
		if (i < idle.len) static_cast<Session*>(idle.index(i))->frontend_watch.idle_index = i;
		w.idle_index = -1;
	}

	template<class Session>
	void forget(Session *s) {
		auto& w = s->frontend_watch;
		if (w.idle_index >= 0) remove_idle(s);
		if (!w.id) return;
		owners.erase(w.id);
		if (enabled() && s->client_myds && w.fd == s->client_myds->fd)
			clear_interest(w);
		w = {};
	}

	template<class Session, class Handler>
	bool collect(Handler handle) {
		// Limit work per pass. The epoll fd stays readable for any remainder.
		constexpr int capacity = 256;
		Event events[capacity];
		int count;
		do { count = fetch(events, capacity); } while (count < 0 && errno == EINTR);
		if (count < 0) { failed = true; return false; }
		full_batch = count == capacity;
		for (int i = 0; i < count; ++i) {
			// A reused fd cannot deliver an old notification to a new client.
			const uint64_t id = event_id(events[i]);
			auto pos = owners.find(id);
			if (pos == owners.end()) continue;
			auto *s = static_cast<Session*>(pos->second);
			const short bits = event_bits(events[i], s->frontend_watch.interest);
			if (bits && s->client_myds && s->client_myds->fd == s->frontend_watch.fd)
				handle(s, bits);
		}
		return true;
	}
};
#endif
