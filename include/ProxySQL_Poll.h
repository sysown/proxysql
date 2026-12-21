#ifndef PROXYSQL_POLL_H
#define PROXYSQL_POLL_H

//#include "MySQL_Data_Stream.h"

#include <stdint.h>

#if defined(PROXYSQL40) && defined(__linux__)
/**
 * @brief Defined when the event-driven worker engine (doc/epoll-worker-loop/DESIGN.md) is built.
 */
#define PROXYSQL_EPOLL_ENGINE 1
struct Worker_Poll_Tiers;
#endif // PROXYSQL40 && __linux__

class iface_info {
	public:
	char *iface;
	char *address;
	int port;
	int fd;
	iface_info(char *_i, char *_a, int p, int f) {
		iface=strdup(_i);
		address=strdup(_a);
		port=p;
		fd=f;
	}
	~iface_info() {
		free(iface);
		free(address);
		close(fd);
	}
	iface_info(const iface_info&) = delete;
	iface_info& operator=(const iface_info&) = delete;
};

template<class T>
class ProxySQL_Poll {
	private:
	void shrink();
	void expand(unsigned int more);

	public:
	unsigned int len;
	unsigned int size;
	struct pollfd *fds;
	T **myds;
	unsigned long long *last_recv;
	unsigned long long *last_sent;
	volatile int pending_listener_add;
	volatile int pending_listener_del;
	unsigned int poll_timeout;
	unsigned long loops;
	StatCounters *loop_counters;

#ifdef PROXYSQL_EPOLL_ENGINE
	/**
	 * @brief Readiness tiers of the epoll engine; nullptr for the poll engine and for
	 *        thread objects that never run a worker loop. Set only by tiers_enable().
	 */
	Worker_Poll_Tiers *tiers;
	/**
	 * @brief Per entry: tier reference. `> 0` is a position in the tier-P array,
	 *        `<= -2` is reactor slot `-(ref + 2)` (tier E), `-1` is in no tier (fd <= 0).
	 */
	int32_t *tref;

	/** @brief Attaches the tiers and places every existing entry in tier P. */
	void tiers_enable(Worker_Poll_Tiers *t);
	/** @brief Removes every entry from both tiers and detaches them. */
	void tiers_disable();
	/** @brief Copies `fds[idx].events` to the entry's tier. */
	void tiers_publish(unsigned int idx);
	/**
	 * @brief Moves an entry from tier P to tier E.
	 * @return true if the entry is now in tier E; false keeps it in tier P.
	 */
	bool tiers_promote(unsigned int idx);
	/** @brief Whether the entry at idx is in tier E. */
	bool tiers_in_E(unsigned int idx) const { return tref[idx] <= -2; }
	/**
	 * @brief Waits on both tiers and writes the results into `fds[].revents`.
	 * @param timeout_ms as for poll().
	 * @return the number of entries with events, 0 on timeout, -1 on error (errno set).
	 */
	int tiers_wait(int timeout_ms);
	private:
	void tiers_attach_P(unsigned int idx);
	void tiers_detach(unsigned int idx);
	void tiers_moved(unsigned int idx);
	public:
#endif // PROXYSQL_EPOLL_ENGINE

	ProxySQL_Poll();
	~ProxySQL_Poll();
	void add(uint32_t _events, int _fd, T *_myds, unsigned long long sent_time);
	void update_fd_at_index(unsigned int idx, int _fd);
	void remove_index_fast(unsigned int i);
	int find_index(int fd);
};
#endif // __CLASS_PROXYSQL_POLL
