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

// One FIFO entry per worker and hostgroup, protected by the manager lock.
// Peers only publish readiness. Session ownership stays with the worker.
class PoolFairness {
	static constexpr uint64_t grace_us = 3000;

public:
	// Stable identity of the eligible local head, never dereferenced by peers.
	struct Request {};

	class Waiter {
		friend class PoolFairness;
		std::atomic<PoolFairness*> queue {nullptr};
		Waiter *prev = nullptr, *next = nullptr;
		const Request *request = nullptr;
		int wake_fd = -1;
		std::atomic<bool> notified{false};
		std::atomic<bool> *armed = nullptr;
		uint64_t deadline = 0;
	public:
		Waiter() = default;
		Waiter(const Waiter&) = delete;
		Waiter& operator=(const Waiter&) = delete;
		~Waiter() { assert(!queued()); }
		bool queued() const { return queue.load() != nullptr; }

		bool wake_pending() const { return notified.load(); }

		void cancel() { unlink(wake_pending()); }

	private:
		void unlink(bool forward_wake) {
			auto *owner = queue.load();
			if (!owner) return;
			if (prev) prev->next = next;
			else {
				owner->head = next;
				owner->next_turn();
				if (forward_wake) owner->notify();
			}
			if (next) next->prev = prev;
			else owner->tail = prev;
			queue = nullptr;
			notified.store(false);
		}

	};

	// Check and subscribe under the same lock as publication. A return
	// before registration is visible to this normal checkout. A later one
	// finds the subscription. Never require prior progress by another worker.
	void subscribe(Waiter& w, const Request& request, uint64_t now, uint64_t deadline,
		int wake_fd, std::atomic<bool>& armed) {
		if (deadline && now >= deadline) {
			w.cancel();
			return;
		}
		w.deadline = deadline;
		if (w.queued()) {
			assert(w.queue == this && w.request == &request);
			// A signaled head unable to use the offer goes to the back.
			// Do not circulate a stale wake indefinitely between workers.
			if (!w.wake_pending()) return;
			w.unlink(false);
		}
		w.request = &request;
		w.queue = this;
		w.wake_fd = wake_fd;
		w.armed = &armed;
		w.prev = tail;
		w.next = nullptr;
		if (tail) tail->next = &w;
		else {
			head = &w;
			next_turn();
		}
		tail = &w;
	}

	// The worker's nonblocking control pipe remains open until its waiters
	// are unlinked under the same manager lock. A full pipe already wakes
	// the poll loop. Coalesce releases until the owner retries.
	void notify() {
		if (!head || head->notified.exchange(true)) return;
		// Pair with prepare_poll: either it sees readiness, or we see the
		// armed worker. One pipe byte covers all of its ready hostgroups.
		if (!head->armed->exchange(false) || head->wake_fd < 0) return;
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

	// Start the reservation on publication, even if the worker has been
	// descheduled. Extra slots remain freely available. The filter also
	// covers capacity that appears without a return (e.g. configuration).
	template<class Server, class Clock>
	void released(Server *server, Clock now) {
		if (!head || server->ConnectionsUsed->conns_length() >= server->max_connections) return;
		defer(nullptr, server, now);
		notify();
	}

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
