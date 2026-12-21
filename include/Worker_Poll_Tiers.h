#ifndef __CLASS_WORKER_POLL_TIERS_H
#define __CLASS_WORKER_POLL_TIERS_H

/**
 * @file Worker_Poll_Tiers.h
 * @brief Two-tier readiness state of one epoll-engine worker (DESIGN.md §4.0).
 *
 * Tier P is a compact `struct pollfd` array watched with poll(); its entry 0 is the
 * epoll fd of tier E. Tier E is a Worker_Reactor that holds the long-lived fds: the
 * wake pipe, listeners and streams idle for at least `*-worker_epoll_promote_ms`.
 * ProxySQL_Poll keeps the mapping in both directions (`tref`, `pset_owner`).
 */

#include "ProxySQL_Poll.h"

#ifdef PROXYSQL_EPOLL_ENGINE

#include <vector>
#include <poll.h>
#include <sys/epoll.h>
#include "Worker_Reactor.h"

/** @brief Readiness tiers of one worker thread. */
struct Worker_Poll_Tiers {
	/** @brief Maximum events taken from tier E per wait. */
	static constexpr int MAX_EVENTS = 1024;

	Worker_Reactor reactor;            ///< tier E
	std::vector<struct pollfd> pset;   ///< tier P; entry 0 is the reactor's epoll fd
	std::vector<uint32_t> pset_owner;  ///< ProxySQL_Poll index of each tier-P entry (entry 0 unused)
	std::vector<epoll_event> evs;      ///< tier-E event buffer
	bool batch_full;                   ///< the last tier-E wait filled the buffer: do not block next time

	uint64_t waits_poll;               ///< waits that used poll() on tier P
	uint64_t waits_epoll;              ///< waits that went straight to epoll_wait()
	uint64_t promotions;               ///< entries moved from tier P to tier E
	uint64_t promotion_failures;       ///< promotions refused by the kernel (entry stayed in P)

	Worker_Poll_Tiers() : batch_full(false), waits_poll(0), waits_epoll(0), promotions(0), promotion_failures(0) {}

	/**
	 * @brief Creates the epoll instance and the tier-P head entry.
	 * @return false if epoll could not be created.
	 */
	bool init() {
		if (!reactor.init()) return false;
		pset.clear();
		pset_owner.clear();
		struct pollfd head;
		head.fd = reactor.epoll_fd();
		head.events = POLLIN;
		head.revents = 0;
		pset.push_back(head);
		pset_owner.push_back(UINT32_MAX);
		evs.resize(MAX_EVENTS);
		return true;
	}
	/** @brief Number of fds in tier P, excluding the epoll fd. */
	size_t size_P() const { return pset.empty() ? 0 : pset.size() - 1; }
	/** @brief Number of fds in tier E. */
	size_t size_E() const { return reactor.live_count(); }
};

#endif // PROXYSQL_EPOLL_ENGINE
#endif // __CLASS_WORKER_POLL_TIERS_H
