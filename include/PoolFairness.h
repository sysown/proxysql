#ifndef PROXYSQL_POOL_FAIRNESS_H
#define PROXYSQL_POOL_FAIRNESS_H
#ifdef PROXYSQL31

#include <algorithm>
#include <cassert>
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
	// Owned by a worker's local hostgroup waiter list. The owner alone
	// changes queue membership and samples local progress.
	class Waiter {
		friend class PoolFairness;
		PoolFairness *queue = nullptr;
		Waiter *prev = nullptr, *next = nullptr;
		const void *session = nullptr;
		uint64_t since = 0;
		uint64_t checkpoint = 0;
		uint64_t drain_before = 0;
	public:
		Waiter() = default;
		Waiter(const Waiter&) = delete;
		Waiter& operator=(const Waiter&) = delete;
		~Waiter() { assert(!queue); }
		bool queued() const { return queue != nullptr; }

		// Discount this worker's contribution to the shared acquisition
		// counter without allocating a counter per worker in the pool.
		void local_acquisition() {
			if (session) ++checkpoint;
		}

		void cancel() {
			if (!queue) return;
			if (prev) prev->next = next;
			else {
				queue->head = next;
				queue->prefer_until = 0;
			}
			if (next) next->prev = prev;
			else queue->tail = prev;
			queue = nullptr;
		}

		// The oldest local request left. Do not let an unrelated checkout
		// by this worker hide repeated overtaking of the same head.
		void advance() {
			assert(!queue);
			session = nullptr;
		}
	};

	void observe_miss(Waiter& w, const void *session, const HostgroupPoolStats& stats,
		uint64_t now, uint64_t started, uint64_t deadline, std::size_t depth) {
		assert(depth);
		if (w.queued() || !started || (deadline && now >= deadline)) return;
		if (w.session != session) {
			w.session = session;
			w.since = now;
			w.checkpoint = stats.acquisitions();
		}
		if (started > w.drain_before) {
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
			w.drain_before = now;
		}

		// Order the affected workers by their oldest request, so that a
		// worker with a deeper queue can catch up. No per-session tickets.
		w.since = started;
		w.queue = this;
		auto *prev = tail;
		while (prev && prev->since > started) prev = prev->prev;
		w.prev = prev;
		w.next = prev ? prev->next : head;
		if (prev) prev->next = &w;
		else head = &w;
		if (w.next) w.next->prev = &w;
		else tail = &w;
	}

	template<class Clock>
	void acquired(const void *session, const void *server, Clock now) {
		if (!head) return;
		if (head->session == session) head->cancel();
		// If the selected server disappears, a peer can only make progress
		// elsewhere. After grace, that checkout must rearm priority too.
		else if (prefer_until && (preferred_server == reinterpret_cast<uintptr_t>(server) ||
			now() >= prefer_until))
			prefer_until = 0;
	}

	bool empty() const { return !head; }

	// Bound the delay even if the preferred worker is paused or unable
	// to use the selected server. Never reserve another server's slot.
	template<class Server, class Clock>
	bool defer(const void *session, Server *server, Clock now) {
		if (!head || head->session == session ||
			server->ConnectionsUsed->conns_length() + 1 < server->max_connections) return false;
		const auto t = now();
		if (!prefer_until) {
			preferred_server = reinterpret_cast<uintptr_t>(server);
			prefer_until = t + grace_us;
		}
		return preferred_server == reinterpret_cast<uintptr_t>(server) && t < prefer_until;
	}

private:
	Waiter *head = nullptr, *tail = nullptr;
	uintptr_t preferred_server = 0;
	uint64_t prefer_until = 0;
};

#endif
#endif
