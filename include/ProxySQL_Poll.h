#ifndef PROXYSQL_POLL_H
#define PROXYSQL_POLL_H

//#include "MySQL_Data_Stream.h"

#include <stdint.h>

#if defined(PROXYSQL40) && defined(__linux__)
/**
 * @brief Defined when the event-driven worker engine (doc/epoll-worker-loop/DESIGN.md) is built.
 */
#define PROXYSQL_EPOLL_ENGINE 1
struct Worker_Epoll_Set;
struct Epoll_Thread_State;
struct Epoll_Session_State;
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
	 * @brief Epoll registrations of a thread in epoll mode; nullptr in poll mode and for
	 *        thread objects that never run a worker loop. Set only by epoll_attach_all().
	 */
	Worker_Epoll_Set *epset;
	/** @brief Per entry: reactor slot, or -1 when the entry is not registered (fd <= 0). */
	int32_t *eslot;

	/** @brief Enters epoll mode: registers every entry with a real fd (one ADD each). */
	void epoll_attach_all(Worker_Epoll_Set *e);
	/** @brief Leaves epoll mode: unregisters every entry (one DEL each) and detaches. */
	void epoll_detach_all();
	/** @brief Copies `fds[idx].events` to the entry's registration. */
	void epoll_publish(unsigned int idx);
	/**
	 * @brief Registers (EPOLL_CTL_ADD) the entries attached since the last call.
	 * @details Runs after the masks of this iteration are published and again right before
	 *          the wait, so no entry is ever unwatched during a wait. An fd attached and
	 *          removed between two calls costs no syscall.
	 */
	void epoll_flush_attach();
	/**
	 * @brief Follows the socket of a backend after each step of its asynchronous connect.
	 * @details The client library closes its socket when the connect fails, and moves to a new
	 *          one when the host has another address, usually under the same fd number. Closing
	 *          a socket drops its registration without a trace, so the entry is registered
	 *          again (one DEL and one ADD per iteration, only while connecting), or left
	 *          unregistered if there is no socket: its number may be reused by another entry
	 *          before the session runs and removes this one. No-op in poll mode.
	 * @param idx The poll entry.
	 * @param sock The library's current socket, <= 0 if it has none.
	 */
	void epoll_connect_step(unsigned int idx, int sock);
	/**
	 * @brief One epoll_wait(); the ready entries are collected in `epset->ready`.
	 * @details `fds[].revents` is not written: the caller re-derives each entry's index
	 *          from its data stream at use (DESIGN.md §5 step 6).
	 * @param timeout_ms as for poll().
	 * @return the number of collected entries, 0 on timeout, -1 on error (errno set).
	 */
	int epoll_wait_ready(int timeout_ms);
	/**
	 * @brief Current index of the k-th entry collected by the last wait.
	 * @details The entry may have moved (swap-removal) or gone since the wait:
	 *          the token is resolved again.
	 * @return the index, or -1 if the registration is gone.
	 */
	int epoll_ready_index(size_t k) const;
	private:
	void epoll_attach(unsigned int idx);
	void epoll_install(unsigned int idx);
	void epoll_detach(unsigned int idx);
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
