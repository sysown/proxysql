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
#endif
	struct List {
		PgSQL_Waiter_Node *head = nullptr, *tail = nullptr;
		size_t size = 0;
#ifdef PROXYSQL31
		PoolFairness::Waiter worker;
		PgSQL_Waiter_Node *first_eligible = nullptr;
		size_t eligible_count = 0;
		uint64_t admissions = 0;
		const HostgroupPoolStats* stats = nullptr;
		// Last acquisition count seen by pool_turning_over(), and when it changed.
		uint64_t seen_acquisitions = 0;
		uint64_t progress_us = 0;

		// Constrained checkouts keep their position in the local list,
		// but cannot represent this worker in the shared queue.
		void select_first(PgSQL_Waiter_Node *n, Cancel cancel, uint64_t now) {
			while (n && !n->eligible) n = n->next;
			if (n == first_eligible) return;
			if (worker.queued()) cancel(worker);
			worker.advance();
			first_eligible = n;
			if (n && stats && now) worker.start(n->request, stats->acquisitions(), now);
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
			list.select_first(list.head, cancel, s->thread->curtime);
		}
	}

	// Called on a normal retry under the pool lock.
	template<class Session>
	void observe_miss(unsigned hid, Session *s, PoolFairness& pool, const HostgroupPoolStats& stats) {
		auto it = by_hid.find(hid);
		if (!cancel || it == by_hid.end() || it->second.first_eligible != &s->waiter_node) return;
		auto *stream = s->mybe ? s->mybe->server_myds : nullptr;
		pool.observe_miss(it->second.worker, s->waiter_node.request, stats, s->thread->curtime,
			s->hostgroup_pool_wait.started_us(), stream ? stream->max_connect_time : 0,
			it->second.eligible_count, it->second.admissions, s->thread->pipefd[1]);
	}

	bool wake_pending(unsigned hid, const PgSQL_Waiter_Node& n) const {
		const auto& list = by_hid.at(hid);
		return list.first_eligible == &n && list.worker.wake_pending();
	}

	// True while a waited hostgroup's pool is handing out connections: one was
	// checked out within the last window_us. Then a connection returned by another
	// worker is worth re-checking at once; otherwise waiters can sleep until their retry.
	bool pool_turning_over(uint64_t now, uint64_t window_us) {
		bool hot = false;
		for (auto& kv : by_hid) {
			List& L = kv.second;
			if (!L.stats) return true;
			const uint64_t a = L.stats->acquisitions();
			if (a != L.seen_acquisitions) {
				L.seen_acquisitions = a;
				L.progress_us = now;
			}
			if (now - L.progress_us < window_us) hot = true;
		}
		return hot;
	}

	void local_acquisition(unsigned hid) {
		if (empty()) return;
		auto it = by_hid.find(hid);
		if (it != by_hid.end()) it->second.worker.local_acquisition();
	}
#endif

	void push_back(PgSQL_Waiter_Node& n
#ifdef PROXYSQL31
		, const HostgroupPoolWait *wait = nullptr
#endif
	) {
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
		if (wait && wait->active_stats(n.hid)) L.stats = wait->active_stats(n.hid);
		n.request.admission = ++L.admissions;
		if (n.eligible) {
			if (!L.first_eligible) {
				L.first_eligible = &n;
				if (wait && wait->active_stats(n.hid))
					L.worker.start(n.request, wait->started_acquisitions(), wait->started_us());
			}
			++L.eligible_count;
		}
#endif
	}

	void unlink(PgSQL_Waiter_Node& n
#ifdef PROXYSQL31
		, uint64_t now = 0
#endif
	) {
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
		if (L.first_eligible == &n) L.select_first(n.next, cancel, now);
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

#ifdef PROXYSQL31
// Converts the shortest session pause (us) to a poll timeout (ms). Rounded up:
// truncating a pause under 1 ms gives poll(0), and a worker whose sessions wait
// for a pool connection (connect_retries_delay=1) would spin at 100% CPU for the
// whole wait. Polling without sleeping is kept only while the pool is turning
// over, where a connection returned by another worker is worth taking at once.
inline unsigned int poll_timeout_ms(unsigned int pause_us, PgSQL_Waiter_Lists &waiters, unsigned long long now) {
	if (pause_us < 1000 && !waiters.empty() && waiters.pool_turning_over(now, 1000)) return 0;
	return (pause_us + 999) / 1000;
}
#endif // PROXYSQL31

#endif // __CLASS_PGSQL_WAITER_LIST_H
