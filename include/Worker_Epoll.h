#pragma once

// A worker owns every watched session. Only the epoll descriptor participates
// in the normal poll loop. No cross-thread delivery or session migration.
#if defined(PROXYSQL31) && defined(__linux__)
#ifndef PROXYSQL_WORKER_EPOLL
#define PROXYSQL_WORKER_EPOLL 1
#endif
#endif

#if PROXYSQL_WORKER_EPOLL
#include <cassert>
#include <sys/epoll.h>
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
	struct Watch {
		uint64_t id = 0;
		int fd = -1;
		int idle_index = -1;
		short interest = 0;
	};

	PtrArray idle;
	bool check_kills = false;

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
		efd = epoll_create1(EPOLL_CLOEXEC);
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
		epoll_event ev{};
		ev.events = interest;
		ev.data.u64 = w.id ? w.id : ++next_id;
		if (epoll_ctl(efd, w.id ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, fd, &ev) != 0) {
			failed = true;
			return false;
		}
		if (!w.id) {
			w.id = ev.data.u64;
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
		if (w.id && w.fd == front->fd && w.interest == (POLLIN | POLLRDHUP)) return true;
		return watch(s, POLLRDHUP);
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
				if (mask & POLLIN) mask |= POLLRDHUP;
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
			(w.interest & POLLRDHUP);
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
			epoll_ctl(efd, EPOLL_CTL_DEL, w.fd, nullptr);
		w = {};
	}

	template<class Session, class Handler>
	bool collect(Handler handle) {
		// Limit work per pass. The epoll fd stays readable for any remainder.
		constexpr int capacity = 256;
		epoll_event events[capacity];
		int count;
		do { count = epoll_wait(efd, events, capacity, 0); } while (count < 0 && errno == EINTR);
		if (count < 0) { failed = true; return false; }
		full_batch = count == capacity;
		for (int i = 0; i < count; ++i) {
			// A reused fd cannot deliver an old notification to a new client.
			const uint64_t id = events[i].data.u64;
			auto pos = owners.find(id);
			if (pos == owners.end()) continue;
			auto *s = static_cast<Session*>(pos->second);
			if (s->client_myds && s->client_myds->fd == s->frontend_watch.fd)
				handle(s, events[i].events);
		}
		return true;
	}
};
#endif
