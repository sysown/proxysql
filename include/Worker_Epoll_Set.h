#ifndef __CLASS_WORKER_EPOLL_SET_H
#define __CLASS_WORKER_EPOLL_SET_H

/**
 * @file Worker_Epoll_Set.h
 * @brief Epoll registrations of one worker thread in epoll mode (DESIGN.md §4.0).
 *
 * A worker is either in poll mode (plain poll() over ProxySQL_Poll, no object of this
 * type) or in epoll mode, where every ProxySQL_Poll entry with a real fd (clients,
 * backends, listeners and the wake pipe) is a Worker_Reactor slot and the wait is a
 * single epoll_wait(). The two are never mixed. The mode is chosen per thread by its
 * client count (`*-worker_epoll_client_threshold`).
 */

#include "ProxySQL_Poll.h"

#ifdef PROXYSQL_EPOLL_ENGINE

#include <vector>
#include <poll.h>
#include <sys/epoll.h>
#include "Worker_Reactor.h"

/** @brief Epoll state of one worker thread. */
struct Worker_Epoll_Set {
	/** @brief Maximum events taken per epoll_wait(). */
	static constexpr int MAX_EVENTS = 1024;

	/** @brief One entry reported ready by the last wait. */
	struct Ready_Entry {
		void *myds;        ///< data stream of the entry when collected (nullptr: wake pipe)
		uint32_t idx;      ///< ProxySQL_Poll index when collected; re-derive from myds at use
		short revents;     ///< reported events, already filtered by the wanted mask
	};

	Worker_Reactor reactor;            ///< the thread's epoll instance
	std::vector<epoll_event> evs;      ///< event buffer
	std::vector<Ready_Entry> ready;    ///< entries reported by the last wait
	/**
	 * @brief Reactor slot + 1 currently registered for each fd number (0: none).
	 * @details Guards DEL: a slot whose fd was closed behind our back (and whose number was
	 *          reused by a newer registration) is released without a DEL, so the newer
	 *          registration is never removed by mistake.
	 */
	std::vector<uint32_t> fd_slot;
	bool batch_full;                   ///< the last wait filled the buffer: do not block next time
	bool attach_failed;                ///< an ADD was refused: the thread must leave epoll mode

	uint64_t waits;                    ///< epoll_wait() calls
	uint64_t attach_failures;          ///< ADDs refused by the kernel

	Worker_Epoll_Set() : batch_full(false), attach_failed(false), waits(0), attach_failures(0) {}

	/**
	 * @brief Creates the epoll instance.
	 * @return false if epoll could not be created.
	 */
	bool init() {
		if (!reactor.init()) return false;
		evs.resize(MAX_EVENTS);
		ready.reserve(MAX_EVENTS);
		return true;
	}
	/** @brief Number of registered fds. */
	size_t size() const { return reactor.live_count(); }
};

#endif // PROXYSQL_EPOLL_ENGINE
#endif // __CLASS_WORKER_EPOLL_SET_H
