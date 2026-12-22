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
		uint64_t token;    ///< reactor token (slot + generation); resolved again at use
		short revents;     ///< reported events, already filtered by the wanted mask
		int32_t bad_idx;   ///< poll entry index for a refused fd (see bad), -1 for a kernel event
		const void *bad_ds;///< data stream of that entry when collected, checked again at use
	};

	/**
	 * @brief A poll entry whose fd the kernel refused to register for a reason of its own
	 *        (EBADF, EPERM, ...), not for lack of resources.
	 * @details poll() would report such an fd (POLLNVAL for a closed one) instead of failing
	 *          the whole wait, so the entry is reported to its stream at every wait, until the
	 *          stream's error path removes it or gives it another fd. Its `eslot` is
	 *          bad_code(index in `bad`).
	 */
	struct Bad_Entry {
		uint32_t idx;      ///< poll entry index, kept current when entries move
		short revents;     ///< events reported for it
		bool delivered;    ///< reported at least once: later waits need not return at once
	};

	/** @brief `eslot` value of the entry recorded as bad[b]. */
	static int32_t bad_code(size_t b) { return -2 - (int32_t)b; }
	/** @brief Index in `bad` of an `eslot` value <= -2. */
	static size_t bad_index(int32_t code) { return (size_t)(-2 - code); }

	Worker_Reactor reactor;            ///< the thread's epoll instance
	std::vector<epoll_event> evs;      ///< event buffer
	std::vector<Ready_Entry> ready;    ///< entries reported by the last wait
	/**
	 * @brief Reactor slot + 1 currently registered for each fd number (0: none).
	 * @details The fd guard: an fd number names at most one live slot. epoll_attach() finds
	 *          a slot still holding the number it is given, and epoll_detach() a slot the
	 *          guard does not hold, only after a bookkeeping bug (an fd closed without its
	 *          entry being removed, a double attach): both log it and abort, in every build.
	 */
	std::vector<uint32_t> fd_slot;
	/**
	 * @brief Tokens of the entries attached since the last wait, not in the kernel yet.
	 * @details ProxySQL_Poll::epoll_flush_attach() installs them with the mask wanted by then.
	 *          An entry removed in the meantime leaves a token that no longer resolves.
	 */
	std::vector<uint64_t> pending_attach;
	std::vector<Bad_Entry> bad;        ///< entries whose fd the kernel refused (not ENOSPC/ENOMEM)
	/** @brief Inode of the socket registered in each reactor slot (DEBUG builds: verifier V3). */
	std::vector<uint64_t> slot_ino;
	bool batch_full;                   ///< the last wait filled the buffer: do not block next time
	bool attach_failed;                ///< an ADD failed for lack of resources: the thread must leave epoll mode
	int attach_errno;                  ///< errno of that ADD
	int attach_fd;                     ///< fd of that ADD

	uint64_t waits;                    ///< epoll_wait() calls
	uint64_t attach_failures;          ///< ADDs refused by the kernel, for any reason

	Worker_Epoll_Set() : batch_full(false), attach_failed(false), attach_errno(0), attach_fd(-1),
		waits(0), attach_failures(0) {}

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
