#ifndef __CLASS_PGSQL_WAITER_LIST_H
#define __CLASS_PGSQL_WAITER_LIST_H

#include <algorithm>
#include <cassert>
#include <map>
#include <vector>
#include "PoolFairness.h"

inline bool vanilla_pool_checkout(bool ff, const char *gtid_uuid, int max_lag_ms) {
	return !ff && gtid_uuid == nullptr && max_lag_ms < 0;
}

class PgSQL_Waiter_Lists;

struct PgSQL_Waiter_Node {
	PgSQL_Waiter_Node *prev = nullptr, *next = nullptr;
	unsigned hid = 0;
#ifdef PROXYSQL31
	PoolFairness::Request request;
	bool eligible = false;
#endif
	void *session = nullptr;
	const PgSQL_Waiter_Lists *owner = nullptr;
};

class PgSQL_Waiter_Lists {
#ifdef PROXYSQL31
	using Cancel = void (*)(PoolFairness::Waiter&);
	Cancel cancel;
	// Shared by this worker's subscriptions. Only set while preparing
	// for or inside poll. Direct users without a poll loop need a wake.
	std::atomic<bool> armed{true};
#endif
	struct List {
		PgSQL_Waiter_Node *head = nullptr, *tail = nullptr;
		size_t size = 0;
#ifdef PROXYSQL31
		PoolFairness::Waiter worker;
		PgSQL_Waiter_Node *first_eligible = nullptr;
		size_t eligible_count = 0;
		uint64_t retry_at = 0;
		bool local_ready = false;
		bool local_only = false;
		bool served = false;

		// Constrained checkouts keep their position in the local list,
		// but cannot represent this worker in the shared queue.
		void select_first(PgSQL_Waiter_Node *n, Cancel cancel) {
			while (n && !n->eligible) n = n->next;
			if (n == first_eligible) return;
			if (worker.queued()) cancel(worker);
			local_ready = n != nullptr;
			local_only = false;
			first_eligible = n;
		}
#endif
	};
	std::map<unsigned, List> by_hid;
	// Lower bound across hostgroups. Zero is unknown, ~0ULL is unbounded.
	unsigned long long earliest = 0;
public:
#ifdef PROXYSQL31
	// Standalone lists can be used without a shared pool. Registering
	// with a pool requires its cancellation callback for every unlink.
	explicit PgSQL_Waiter_Lists(Cancel cancel = nullptr) : cancel(cancel) {}
#endif
	unsigned long long deadline_hint() const { return earliest; }

	template<class Stream>
	void observe_deadline(const Stream *stream) {
		if (!stream) earliest = 0;
		else if (stream->max_connect_time) earliest = std::min(earliest, stream->max_connect_time);
	}

	template<class Stream>
	void admit_deadline(const Stream *stream) {
		if (empty()) earliest = ~0ULL;
		observe_deadline(stream);
	}

	bool begin_deadline_refresh(unsigned long long now) {
		if (empty() || now < earliest) return false;
		earliest = ~0ULL;
		return true;
	}

#ifdef PROXYSQL31
	template<class Session>
	void admit(Session *s) {
		admit_deadline(s->mybe ? s->mybe->server_myds : nullptr);
		auto& n = s->waiter_node;
		const bool eligible = !s->mirror && vanilla_pool_checkout(s->last_pool_ff,
			s->last_pool_gtid ? "" : nullptr, s->last_pool_max_lag_ms);
		if (n.eligible == eligible) return;
		n.eligible = eligible;
		// A retry can change constraints. Recompute the candidate only
		// on that transition, preserving the local queue order.
		if (n.owner == this) {
			auto& list = by_hid.at(n.hid);
			if (eligible) ++list.eligible_count;
			else --list.eligible_count;
			list.select_first(list.head, cancel);
		}
	}

	// Called on a normal retry under the pool lock.
	template<class Session>
	void observe_miss(unsigned hid, Session *s, PoolFairness& pool, bool local_capacity = false) {
		auto it = by_hid.find(hid);
		if (!cancel || it == by_hid.end() || it->second.first_eligible != &s->waiter_node) return;
		auto *stream = s->mybe ? s->mybe->server_myds : nullptr;
		auto& list = it->second;
		list.local_ready = false;
		list.retry_at = s->thread->curtime + 50000;
		list.local_only = local_capacity;
		if (local_capacity) {
			// Already under the manager lock. Cancel without re-entering it.
			list.worker.cancel();
			return;
		}
		pool.subscribe(list.worker, s->waiter_node.request, s->thread->curtime,
			stream ? stream->max_connect_time : 0, s->thread->pipefd[1], armed);
	}

	bool wake_pending(unsigned hid, const PgSQL_Waiter_Node& n) const {
		const auto& list = by_hid.at(hid);
		return list.first_eligible == &n && list.worker.wake_pending();
	}

	bool local_only(unsigned hid) const {
		const auto it = by_hid.find(hid);
		return it != by_hid.end() && it->second.local_only;
	}

	// A local cache hit need not pass through the global pool.
	void local_release(unsigned hid) {
		auto it = by_hid.find(hid);
		if (it != by_hid.end()) it->second.local_ready = true;
	}

	// This worker gave up a backend connection: cached, returned to the pool,
	// destroyed or sent to be reset. A local-only list has no shared
	// subscription, so nothing else would tell it. Any other list is woken by
	// the pool and keeps its turn there.
	void backend_detached(unsigned hid) {
		auto it = by_hid.find(hid);
		if (it != by_hid.end() && it->second.local_only) it->second.local_ready = true;
	}

	// Only queue a new ordinary arrival behind a head that is already
	// runnable. A sleeping subscription alone says nothing about whether
	// this particular client could use another server or connection.
	template<class Session>
	HostgroupPoolStats *ready_queue(unsigned hid, Session *s) const {
		if (by_hid.empty() || !s->scheduler_managed || s->waiter_node.session ||
			s->mirror || s->last_pool_ff || s->last_pool_gtid || s->last_pool_max_lag_ms >= 0)
			return nullptr;
		auto it = by_hid.find(hid);
		if (it == by_hid.end()) return nullptr;
		const auto& list = it->second;
		if (list.size != list.eligible_count || (!list.local_ready && !list.worker.wake_pending()))
			return nullptr;
		auto *head = static_cast<Session*>(list.head->session);
		return head->hostgroup_pool_wait.active_stats(hid);
	}

	// Established-only dispatch already gave a slot to this queue. Do
	// not compete for the next one again during the same worker pass.
	void served(unsigned hid) {
		auto it = by_hid.find(hid);
		if (it != by_hid.end()) it->second.served = true;
	}

	bool retry_due(unsigned hid, uint64_t now, bool force) {
		auto& list = by_hid.at(hid);
		if (list.served && !force && list.local_ready && list.size == list.eligible_count &&
			!list.worker.queued()) return false;
		const bool local = list.local_ready;
		list.local_ready = false;
		return local || force || (!list.local_only && !list.worker.queued()) || list.worker.wake_pending() ||
			list.size != list.eligible_count || now >= list.retry_at;
	}

	int prepare_poll(uint64_t now, int timeout) {
		// Consume all successful dispatches together, including when a
		// deadline or a continuation already requires an immediate poll.
		for (auto& entry : by_hid) {
			auto& list = entry.second;
			if (list.served) {
				list.served = false;
				timeout = 0;
			}
		}
		if (!timeout || (earliest && earliest <= now)) {
			armed.store(false, std::memory_order_relaxed);
			return 0;
		}
		armed.store(true);
		if (earliest && earliest != ~0ULL)
			timeout = std::min<uint64_t>(timeout, (earliest - now + 999) / 1000);
		for (const auto& entry : by_hid) {
			const auto& list = entry.second;
			if (list.local_ready || list.worker.wake_pending()) return 0;
			if (list.worker.queued() || list.local_only) {
				if (list.retry_at <= now) return 0;
				timeout = std::min<uint64_t>(timeout, (list.retry_at - now + 999) / 1000);
			}
		}
		return timeout;
	}

	void finish_poll() { armed.store(false); }
#endif

	void push_back(PgSQL_Waiter_Node& n) {
		List& L = by_hid[n.hid];
		assert(n.owner == nullptr && n.prev == nullptr && n.next == nullptr && L.head != &n);
		n.owner = this;
		n.prev = L.tail;
		n.next = nullptr;
		if (L.tail) {
			L.tail->next = &n;
		} else {
			L.head = &n;
		}
		L.tail = &n;
		L.size++;
#ifdef PROXYSQL31
		if (n.eligible) {
			if (!L.first_eligible) {
				L.first_eligible = &n;
				L.local_ready = true;
			}
			++L.eligible_count;
		}
#endif
	}

	void unlink(PgSQL_Waiter_Node& n) {
		if (n.owner != this) return;
		auto it = by_hid.find(n.hid);
		if (it == by_hid.end()) {
			return;
		}
		List& L = it->second;
		// A copied node has the same owner, but is not linked at this address.
		if ((n.prev ? n.prev->next != &n : L.head != &n) ||
			(n.next ? n.next->prev != &n : L.tail != &n)) return;
#ifdef PROXYSQL31
		if (n.eligible) --L.eligible_count;
		if (L.first_eligible == &n) L.select_first(n.next, cancel);
#endif
		if (n.prev) {
			n.prev->next = n.next;
		} else {
			L.head = n.next;
		}
		if (n.next) {
			n.next->prev = n.prev;
		} else {
			L.tail = n.prev;
		}
		n.prev = nullptr;
		n.next = nullptr;
		n.owner = nullptr;
		if (L.head == nullptr) {
			by_hid.erase(it);
			if (empty()) earliest = 0;
		} else {
			L.size--;
		}
	}

	PgSQL_Waiter_Node *head(unsigned hid) const {
		auto it = by_hid.find(hid);
		return it == by_hid.end() ? nullptr : it->second.head;
	}

	bool empty(unsigned hid) const {
		auto it = by_hid.find(hid);
		return it == by_hid.end() || it->second.head == nullptr;
	}

	bool empty() const { return by_hid.empty(); }

	/** @brief Calls f(hid, head, size) once per non-empty waiter list. 'size' is the
	 *  exact number of waiters in that list: use it to bound a scan so no waiter is
	 *  permanently skipped, instead of a fixed constant that starves the tail once a
	 *  list grows past it. */
	template<class F>
    // The phase bodies call this every pass, including empty queues. Keep
    // the original inline traversal after extracting those bodies to templates.
    __attribute__((always_inline)) inline void for_each_hid(F f) {
		std::vector<unsigned> hids;
		hids.reserve(by_hid.size());
		for (const auto& kv : by_hid) {
			if (kv.second.head) {
				hids.push_back(kv.first);
			}
		}
		for (unsigned hid : hids) {
			auto it = by_hid.find(hid);
			if (it != by_hid.end() && it->second.head) {
				f(hid, it->second.head, it->second.size);
			}
		}
	}
};

#endif // __CLASS_PGSQL_WAITER_LIST_H
