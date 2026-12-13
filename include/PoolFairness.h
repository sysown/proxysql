#ifndef __CLASS_POOL_FAIRNESS_H
#define __CLASS_POOL_FAIRNESS_H
#ifdef PROXYSQL31

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <unistd.h>
#include <cstdint>
#include <cstddef>
#include "HostgroupPoolStats.h"

// One queue per hostgroup. Only workers that have stopped making progress
// while peers acquire connections join it. All links are protected by the
// existing hostgroup manager lock. No worker calls into a peer's sessions.
class PoolFairness {
	static constexpr uint64_t max_stall_us = 500000;
	static constexpr uint64_t grace_us = 3000;

public:
	struct Request {
		uint64_t admission = 0;
	};

	// Owned by a worker's local hostgroup waiter list. The owner alone
	// changes queue membership and samples local progress.
	class Waiter {
		friend class PoolFairness;
		PoolFairness *queue = nullptr;
		Waiter *prev = nullptr, *next = nullptr;
		const Request *request = nullptr;
		int wake_fd = -1;
		std::atomic<bool> notified{false};
		uint64_t since = 0;
		uint64_t deadline = 0;
		uint64_t checkpoint = 0;
		uint64_t drain_through = 0;
	public:
		Waiter() = default;
		Waiter(const Waiter&) = delete;
		Waiter& operator=(const Waiter&) = delete;
		~Waiter() { assert(!queue); }
		bool queued() const { return queue != nullptr; }

		// Discount this worker's contribution to the shared acquisition
		// counter without allocating a counter per worker in the pool.
		void local_acquisition() {
			if (request) ++checkpoint;
		}

		bool wake_pending() const { return notified.load(); }

		// Record peer progress from the first wait, even if the retry
		// delay leaves only one retry before the connect deadline.
		void start(const Request& candidate, uint64_t acquisitions, uint64_t now) {
			request = &candidate;
			since = now;
			checkpoint = acquisitions;
		}

		void cancel() { unlink(wake_pending()); }

	private:
		void unlink(bool forward_wake) {
			if (!queue) return;
			if (prev) prev->next = next;
			else {
				queue->head = next;
				queue->next_turn();
				if (forward_wake) queue->notify();
			}
			if (next) next->prev = prev;
			else queue->tail = prev;
			queue = nullptr;
			notified.store(false);
		}

	public:
		// The oldest local request left. Do not let an unrelated checkout
		// by this worker hide repeated overtaking of the same head.
		void advance() {
			assert(!queue);
			request = nullptr;
		}
	};

	void observe_miss(Waiter& w, const Request& request, const HostgroupPoolStats& stats,
		uint64_t now, uint64_t started, uint64_t deadline, std::size_t depth,
		uint64_t last_admission, int wake_fd) {
		assert(depth);
		w.deadline = deadline;
		if (w.queued()) {
			// A normal retry consumed the wakeup but lost the slot.
			w.notified.store(false);
			return;
		}
		if (!started || (deadline && now >= deadline)) return;
		// A successor outside the rescued backlog must show a fresh stall.
		if (w.request != &request) w.start(request, stats.acquisitions(), now);
		if (request.admission > w.drain_through) {
			// Limit the stall interval by the time left to serve the local
			// backlog. A long but steadily advancing queue stays local.
			uint64_t threshold = max_stall_us;
			if (deadline) threshold = std::min(threshold, (deadline - now) / (2 * depth));
			if (now < w.since + threshold) return;
			// Two successful peer checkouts while this head cannot advance
			// distinguish starvation from an unavailable hostgroup.
			if (stats.acquisitions() - w.checkpoint < 2) return;
			// Rescue only the backlog present at detection. Once it drains,
			// new requests must establish starvation again.
			// Worker timestamps are shared by all arrivals in a pass.
			w.drain_through = last_admission;
		}

		// Order the affected workers by their oldest request, so that a
		// worker with a deeper queue can catch up.
		w.since = started;
		w.queue = this;
		w.wake_fd = wake_fd;
		auto *prev = tail;
		while (prev && prev->since > started) prev = prev->prev;
		w.prev = prev;
		w.next = prev ? prev->next : head;
		if (prev) prev->next = &w;
		else {
			head = &w;
			next_turn();
			if (w.next && w.next->wake_pending()) notify();
		}
		if (w.next) w.next->prev = &w;
		else tail = &w;
	}

	// The worker's nonblocking control pipe remains open until its waiters
	// are unlinked under the same manager lock. A full pipe already wakes
	// the poll loop. Coalesce releases until the owner retries.
	void notify() {
		if (!head || head->wake_fd < 0 || head->notified.exchange(true)) return;
		const unsigned char wake = 0;
		while (::write(head->wake_fd, &wake, 1) < 0 && errno == EINTR) {}
	}

	template<class Server, class HasCapacity>
	void acquired(const Request *request, Server *server, HasCapacity has_capacity) {
		if (!head) return;
		if (head->request == request) {
			head->unlink(head->next && has_capacity());
		} else if (server->pool_hold_turn == turn) {
			// This checkout consumes the slot. A future return can offer it again.
			server->pool_hold_turn = 0;
			if (preferred_server == reinterpret_cast<uintptr_t>(server)) prefer_until = 0;
		}
	}

	bool empty() const { return !head; }

	// Bound the delay even if the preferred worker is paused or unable
	// to use the selected server. Never reserve another server's slot.
	template<class Server, class Clock>
	bool defer(const Request *request, Server *server, Clock now) {
		if (!head || head->request == request ||
			server->ConnectionsUsed->conns_length() + 1 < server->max_connections) return false;
		if (prefer_until && preferred_server != reinterpret_cast<uintptr_t>(server)) return false;
		const auto t = now();
		if (head->deadline && t >= head->deadline) return false;
		if (!prefer_until) {
			if (server->pool_hold_turn == turn) return false;
			server->pool_hold_turn = turn;
			preferred_server = reinterpret_cast<uintptr_t>(server);
			prefer_until = t + grace_us;
			// Capacity can also appear without a connection return.
			notify();
		}
		return t < prefer_until;
	}

	// Apply priority after routing filters, before the weighted draw. Only
	// one final slot is protected. Other eligible servers remain usable.
	template<class Server, class Clock>
	void filter(const Request& request, Server **servers, unsigned& count, uint64_t& weight, Clock now) {
		if (!head || head->request == &request) return;
		// An expired hold remains spent while its server is still eligible.
		// A different candidate can offer a turn if the old server is absent
		// from this selection. The old server's hold is still spent.
		if (prefer_until && now() >= prefer_until) {
			for (unsigned i = 0; i < count; ++i) {
				if (servers[i]->weight && reinterpret_cast<uintptr_t>(servers[i]) == preferred_server) return;
			}
			prefer_until = 0;
		}
		for (unsigned i = 0; i < count; ++i) {
			auto *server = servers[i];
			if (!server->weight || !defer(&request, server, now)) continue;
			weight -= server->weight;
			servers[i] = servers[--count];
			break;
		}
	}

private:
	void next_turn() {
		++turn;
		prefer_until = 0;
	}

	uint64_t turn = 0;
	Waiter *head = nullptr, *tail = nullptr;
	uintptr_t preferred_server = 0;
	uint64_t prefer_until = 0;
};

#endif
#endif
