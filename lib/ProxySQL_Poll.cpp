#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include "StatCounters.h"
#include "MySQL_Data_Stream.h"
#include "PgSQL_Data_Stream.h"
#include "ProxySQL_Poll.h"
#include "proxysql_structs.h"
#include <poll.h>
#include "cpp.h"
#ifdef PROXYSQL_EPOLL_ENGINE
#include <errno.h>
#include <sys/stat.h>
#include "Worker_Epoll_Set.h"
#endif // PROXYSQL_EPOLL_ENGINE

/**
 * @file ProxySQL_Poll.cpp
 *
 * @brief Core I/O Multiplexing Engine for ProxySQL's Event-Driven Architecture
 *
 * The ProxySQL_Poll class is the heart of ProxySQL's event-driven I/O system, managing file descriptors
 * and their associated data streams using the poll() system call. It serves as the central mechanism
 * for handling thousands of concurrent connections efficiently.
 *
 * @section Architecture Integration
 *
 * ProxySQL_Poll is integrated throughout the ProxySQL codebase as follows:
 *
 * - **Thread Classes**: Each MySQL_Thread and PgSQL_Thread contains a ProxySQL_Poll instance
 * - **Data Stream Classes**: MySQL_Data_Stream and PgSQL_Data_Stream maintain pointers to their poll instance
 * - **Main Event Loop**: Forms the core of the poll() loop in both thread types
 *
 * @section Template Specialization
 *
 * ProxySQL_Poll is templated to work with different data stream types:
 * - ProxySQL_Poll<MySQL_Data_Stream> for MySQL protocol connections
 * - ProxySQL_Poll<PgSQL_Data_Stream> for PostgreSQL protocol connections
 *
 * @section Memory Management
 *
 * The class implements sophisticated memory management:
 * - Initial allocation: MIN_POLL_LEN (32) FDs
 * - Dynamic expansion: Uses l_near_pow_2() for power-of-2 sizing
 * - Automatic shrinking: When FD count drops below threshold
 * - Efficient cleanup: Proper deallocation in destructor
 *
 * @section Event Processing Pipeline
 *
 * ProxySQL_Poll integrates into the event processing pipeline:
 * 1. Before Poll: ProcessAllMyDS_BeforePoll() - set up poll events, handle timeouts
 * 2. Poll Execution: poll() system call with dynamic timeout
 * 3. After Poll: ProcessAllMyDS_AfterPoll() - process events, handle new connections
 *
 * @section Key Features
 *
 * - **Scalability**: Efficiently handles thousands of concurrent connections
 * - **Event-Driven**: Non-blocking I/O for high performance
 * - **Bidirectional Integration**: Data streams maintain poll array indices
 * - **Memory Efficiency**: Dynamic resizing optimizes memory usage
 * - **Thread Safety**: Each thread maintains its own poll instance
 *
 * @section Integration with Data Streams
 *
 * Each data stream maintains critical integration fields:
 * - `mypolls`: Pointer to parent ProxySQL_Poll instance
 * - `poll_fds_idx`: Index in poll array for quick lookup
 * - `last_recv/sent`: Timestamps managed by poll system
 *
 * This tight integration enables ProxySQL to achieve high performance by minimizing
 * lookup overhead and maintaining efficient event-driven processing across all connections.
 *
 * For usage patterns and examples, see the documentation in:
 * - MySQL_Thread.cpp
 * - PgSQL_Thread.cpp
 * - MySQL_Data_Stream.cpp
 * - PgSQL_Data_Stream.cpp
 *
 * @see MySQL_Thread
 * @see PgSQL_Thread
 * @see MySQL_Data_Stream
 * @see PgSQL_Data_Stream
 */


/**
 * @brief Shrinks the ProxySQL_Poll object by reallocating memory to fit the current number of elements.
 *
 * This function reduces the size of the ProxySQL_Poll object by reallocating memory to fit the current number of elements.
 * It adjusts the size of internal arrays to a size that is a power of two near the current number of elements.
 *
 * @note Called automatically when FD count drops below MIN_POLL_DELETE_RATIO threshold
 *        (see lib/ProxySQL_Poll.cpp:166 in remove_index_fast())
 */
 template<class T>
void ProxySQL_Poll<T>::shrink() {
	unsigned int new_size=l_near_pow_2(len+1);
	fds=(struct pollfd *)realloc(fds,new_size*sizeof(struct pollfd));
	myds=(T **)realloc(myds,new_size*sizeof(T *));
	last_recv=(unsigned long long *)realloc(last_recv,new_size*sizeof(unsigned long long));
	last_sent=(unsigned long long *)realloc(last_sent,new_size*sizeof(unsigned long long));
#ifdef PROXYSQL_EPOLL_ENGINE
	eslot=(int32_t *)realloc(eslot,new_size*sizeof(int32_t));
#endif // PROXYSQL_EPOLL_ENGINE
	size=new_size;
}

/**
 * @brief Expands the ProxySQL_Poll object to accommodate additional elements.
 *
 * This function expands the ProxySQL_Poll object to accommodate the specified number of additional elements.
 * If the resulting size after expansion exceeds the current size, it reallocates memory to fit the expanded size.
 *
 * @note Called automatically in add() method when current capacity is exhausted
 *        (see lib/ProxySQL_Poll.cpp:114 in add())
 *
 * @param more The number of additional elements to accommodate.
 */
 template<class T>
void ProxySQL_Poll<T>::expand(unsigned int more) {
	if ( (len+more) > size ) {
		unsigned int new_size=l_near_pow_2(len+more);
		fds=(struct pollfd *)realloc(fds,new_size*sizeof(struct pollfd));
		myds=(T **)realloc(myds,new_size*sizeof(T *));
		last_recv=(unsigned long long *)realloc(last_recv,new_size*sizeof(unsigned long long));
		last_sent=(unsigned long long *)realloc(last_sent,new_size*sizeof(unsigned long long));
#ifdef PROXYSQL_EPOLL_ENGINE
		eslot=(int32_t *)realloc(eslot,new_size*sizeof(int32_t));
#endif // PROXYSQL_EPOLL_ENGINE
		size=new_size;
	}
}


/**
 * @brief Constructs a new ProxySQL_Poll object.
 * 
 * This constructor initializes a new ProxySQL_Poll object with default values and allocates memory for internal arrays.
 */
template<class T>
ProxySQL_Poll<T>::ProxySQL_Poll() {
	loop_counters=new StatCounters(15,10);
	poll_timeout=0;
	loops=0;
	len=0;
	pending_listener_add=0;
	pending_listener_del=0;
	size=MIN_POLL_LEN;
	fds=(struct pollfd *)malloc(size*sizeof(struct pollfd));
	myds=(T**)malloc(size*sizeof(T *));
	last_recv=(unsigned long long *)malloc(size*sizeof(unsigned long long));
	last_sent=(unsigned long long *)malloc(size*sizeof(unsigned long long));
#ifdef PROXYSQL_EPOLL_ENGINE
	epset=nullptr;
	eslot=(int32_t *)malloc(size*sizeof(int32_t));
#endif // PROXYSQL_EPOLL_ENGINE
}

/**
 * @brief Destroys the ProxySQL_Poll object and frees allocated memory.
 * 
 * This destructor deallocates memory for internal arrays and releases resources associated with the ProxySQL_Poll object.
 */
template<class T>
ProxySQL_Poll<T>::~ProxySQL_Poll() {
	unsigned int i;
	for (i=0;i<len;i++) {
		if (
			myds[i] && // fix bug #278 . This should be caused by not initialized datastreams used to ping the backend
			myds[i]->myds_type==MYDS_LISTENER) {
				delete myds[i];
		}
	}
	free(myds);
	free(fds);
	free(last_recv);
	free(last_sent);
#ifdef PROXYSQL_EPOLL_ENGINE
	free(eslot);
#endif // PROXYSQL_EPOLL_ENGINE
	delete loop_counters;
}

/**
 * @brief Adds a new file descriptor (FD) and its associated data stream to the ProxySQL_Poll object.
 *
 * This function adds a new file descriptor (FD) along with its associated data stream and relevant metadata
 * to the ProxySQL_Poll object. It automatically expands the internal arrays if needed.
 *
 * @section Integration
 * - Sets up bidirectional relationship: data stream -> poll instance via myds[i]->mypolls=this
 * - Sets up index tracking: data stream -> poll array index via myds[i]->poll_fds_idx=i
 * - Initializes timestamps for connection timeout management
 *
 * @section Usage Patterns
 * Called during:
 * - New client connections (MySQL_Thread.cpp:4518)
 * - New server connections (MySQL_Thread.cpp:3600)
 * - Listener socket registration (MySQL_Thread.cpp:3015)
 * - PostgreSQL session establishment (PgSQL_Session.cpp:1094)
 *
 * @param _events The events to monitor for the FD (POLLIN, POLLOUT, POLLIN|POLLOUT)
 * @param _fd The file descriptor (FD) to add
 * @param _myds The data stream object associated with the FD
 * @param sent_time The timestamp when data was last sent on the FD
 */
template<class T>
void ProxySQL_Poll<T>::add(uint32_t _events, int _fd, T *_myds, unsigned long long sent_time) {
	if (len==size) {
		expand(1);
	}
	myds[len]=_myds;
	fds[len].fd=_fd;
	fds[len].events=_events;
	fds[len].revents=0;
	if (_myds) {
		_myds->mypolls=this;
		_myds->poll_fds_idx=len;  // fix a serious bug
	}
	last_recv[len]=monotonic_time();
	last_sent[len]=sent_time;
#ifdef PROXYSQL_EPOLL_ENGINE
	eslot[len]=-1;
	if (epset) {
		epoll_attach(len);
	}
#endif // PROXYSQL_EPOLL_ENGINE
	len++;
}

/**
 * @brief Updates the file descriptor (FD) at a specific index in the ProxySQL_Poll object.
 *
 * This function updates the file descriptor (FD) at a specific index in the ProxySQL_Poll object.
 * It does not modify any other associated data or metadata.
 *
 * @param idx The index of the file descriptor (FD) to update.
 * @param _fd The new file descriptor (FD) value.
 */
template<class T>
void ProxySQL_Poll<T>::update_fd_at_index(unsigned int idx, int _fd) {
	if ((int)idx == -1 || idx >= len) return;
	fds[idx].fd = _fd;
#ifdef PROXYSQL_EPOLL_ENGINE
	if (epset) {
		// The socket behind this entry changed (PgSQL connect retries the next
		// address): drop the old registration and register the new socket. The
		// slot+generation tokens make late events of the old one harmless.
		epoll_detach(idx);
		epoll_attach(idx);
	}
#endif // PROXYSQL_EPOLL_ENGINE
}

/**
 * @brief Removes a file descriptor (FD) and its associated data stream from the ProxySQL_Poll object.
 *
 * This function removes a file descriptor (FD) along with its associated data stream from the ProxySQL_Poll object.
 * It uses a swap-and-pop technique for efficient removal and may shrink the object if necessary.
 *
 * @section Removal Algorithm
 * 1. Sets data stream's poll_fds_idx to -1 to prevent double-free
 * 2. If not last element, swaps with last element (O(1) removal)
 * 3. Updates swapped element's poll_fds_idx to new position
 * 4. Decrement length and potentially shrink arrays
 *
 * @section Usage Patterns
 * Called during:
 * - Data stream destruction (MySQL_Data_Stream.cpp:337, PgSQL_Data_Stream.cpp:1114)
 * - Thread cleanup operations (MySQL_Thread.cpp:3451)
 * - Connection termination and cleanup
 *
 * @param i The index of the file descriptor (FD) to remove
 */
template<class T>
void ProxySQL_Poll<T>::remove_index_fast(unsigned int i) {
	if ((int)i==-1 || i >= len) return;
	if (myds[i]) myds[i]->poll_fds_idx=-1;
#ifdef PROXYSQL_EPOLL_ENGINE
	if (epset) {
		epoll_detach(i);
	}
#endif // PROXYSQL_EPOLL_ENGINE
	if (i != (len-1)) {
		myds[i]=myds[len-1];
		fds[i].fd=fds[len-1].fd;
		fds[i].events=fds[len-1].events;
		fds[i].revents=fds[len-1].revents;
		if (myds[i]) myds[i]->poll_fds_idx=i;
		last_recv[i]=last_recv[len-1];
		last_sent[i]=last_sent[len-1];
#ifdef PROXYSQL_EPOLL_ENGINE
		eslot[i]=eslot[len-1];
		if (epset && eslot[i] >= 0) {
			epset->reactor.handover((uint32_t)eslot[i], (void *)(uintptr_t)i);
		} else if (epset && eslot[i] <= -2) {
			epset->bad[Worker_Epoll_Set::bad_index(eslot[i])].idx = i;
		}
#endif // PROXYSQL_EPOLL_ENGINE
	}
	len--;
	if ( ( len>MIN_POLL_LEN ) && ( size > len*MIN_POLL_DELETE_RATIO ) ) {
		shrink();
	}
}

/**
 * @brief Finds the index of a file descriptor (FD) in the ProxySQL_Poll object.
 *
 * This function performs a linear search for a file descriptor (FD) in the ProxySQL_Poll object and returns its index if found.
 * If the FD is not found, it returns -1.
 *
 * @section Performance Notes
 * - O(n) complexity where n is number of FDs in poll set
 * - Used for lookup operations where FD is known but poll index is needed
 * - Data streams maintain their own poll_fds_idx for O(1) access in most cases
 *
 * @section Usage Patterns
 * Called during:
 * - Listener socket operations (MySQL_Thread.cpp:3019)
 * - Connection management and lookup (PgSQL_Thread.cpp:2789)
 * - Debugging and diagnostic operations
 *
 * @param fd The file descriptor (FD) to search for
 * @return The index of the file descriptor (FD) if found, otherwise -1
 */
template<class T>
int ProxySQL_Poll<T>::find_index(int fd) {
	unsigned int i;
	for (i=0; i<len; i++) {
		if (fds[i].fd==fd) {
			return i;
		}
	}
	return -1;
}

#ifdef PROXYSQL_EPOLL_ENGINE

/**
 * @brief Stops the process on a registration bookkeeping bug (the caller logged it first).
 * @details Such a bug is serious: a crash and a core are wanted, in every build, rather than
 *          running on. abort() is called directly so the stop does not depend on NDEBUG.
 */
[[noreturn]] static void epoll_bookkeeping_abort() {
	abort();
}

template<class T>
void ProxySQL_Poll<T>::epoll_attach(unsigned int idx) {
	eslot[idx] = -1;
	const int fd = fds[idx].fd;
	if (fd <= 0) {
		return; // sentinels and mirror clients are not registered
	}
	Worker_Epoll_Set &e = *epset;
	if ((size_t)fd >= e.fd_slot.size()) {
		e.fd_slot.resize((size_t)fd + 1024, 0);
	}
	if (e.fd_slot[fd] != 0) {
		// A live slot still names this fd number. Owners remove a stream before closing
		// its fd, and an fd sits at one index of a thread's poll set only, so this is a
		// bookkeeping bug (double attach, attach without detach, close without remove).
		const uint32_t old = e.fd_slot[fd] - 1;
		const Reactor_Slot *rs = e.reactor.slot_at(old);
		proxy_error("epoll engine: bookkeeping bug: fd %d attached at poll index %u while reactor slot %u "
			"(owner poll index %ld, fd %d) still holds it\n", fd, idx, old,
			rs ? (long)(uintptr_t)rs->owner : -1L, rs ? rs->fd : -1);
		epoll_bookkeeping_abort();
	}
	// The ADD waits for epoll_flush_attach(): the mask is usually published once more
	// before the wait (a backend is attached for writing and then only read from), and the
	// entry may be gone by then.
	const uint32_t slot = e.reactor.reserve(fd, (uint16_t)fds[idx].events, (void *)(uintptr_t)idx);
	e.fd_slot[fd] = slot + 1;
	eslot[idx] = (int32_t)slot;
	e.pending_attach.push_back(e.reactor.token(slot));
}

/** @brief The ADD of one reserved entry, with the handling of every refusal. */
template<class T>
void ProxySQL_Poll<T>::epoll_install(unsigned int idx) {
	Worker_Epoll_Set &e = *epset;
	const int fd = fds[idx].fd;
	if (e.reactor.install((uint32_t)eslot[idx])) {
#ifdef DEBUG
		struct stat st {};
		if ((size_t)eslot[idx] >= e.slot_ino.size()) e.slot_ino.resize((size_t)eslot[idx] + 1, 0);
		e.slot_ino[eslot[idx]] = (fstat(fd, &st) == 0) ? (uint64_t)st.st_ino : 0;
#endif // DEBUG
		return;
	}
	const int err = errno;
	// install() freed the slot
	eslot[idx] = -1;
	e.fd_slot[fd] = 0;
	if (err == EEXIST) {
		// The interest list is keyed by (file, fd number): the same open file is still
		// registered under this number, so a DEL was never sent. A bookkeeping bug.
		proxy_error("epoll engine: bookkeeping bug: fd %d attached at poll index %u is already in the "
			"epoll set (EEXIST); no reactor slot holds it\n", fd, idx);
		epoll_bookkeeping_abort();
	}
	e.attach_failures++;
	if (err == ENOSPC || err == ENOMEM) {
		// A resource limit: this fd is not watched. The thread leaves epoll mode
		// before its next wait (see Worker_Epoll_Set::attach_failed).
		e.attach_failed = true;
		e.attach_errno = err;
		e.attach_fd = fd;
		return;
	}
	// This fd only (a closed fd gives EBADF): report it to its stream as poll() would,
	// and stay in epoll mode.
	const short revents = (err == EBADF) ? (POLLNVAL | POLLERR | POLLHUP) : (POLLERR | POLLHUP);
	proxy_warning("epoll engine: epoll_ctl(ADD) failed for fd %d: %s (errno %d); reporting %s to its stream\n",
		fd, strerror(err), err, (err == EBADF) ? "POLLNVAL" : "POLLERR");
	e.bad.push_back(Worker_Epoll_Set::Bad_Entry { idx, revents, false });
	eslot[idx] = Worker_Epoll_Set::bad_code(e.bad.size() - 1);
}

template<class T>
void ProxySQL_Poll<T>::epoll_flush_attach() {
	Worker_Epoll_Set &e = *epset;
	for (const uint64_t token : e.pending_attach) {
		const Reactor_Slot *rs = e.reactor.slot_at(Worker_Reactor::token_slot(token));
		if (rs == nullptr || !rs->live || rs->installed || rs->gen != Worker_Reactor::token_gen(token)) {
			continue; // removed before its first wait
		}
		epoll_install((unsigned int)(uintptr_t)rs->owner); // the owner is the entry's current index
	}
	e.pending_attach.clear();
}

template<class T>
void ProxySQL_Poll<T>::epoll_detach(unsigned int idx) {
	const int32_t slot = eslot[idx];
	eslot[idx] = -1;
	if (slot <= -2) {
		// A refused fd: drop its record (swap-removal, as for the entries).
		Worker_Epoll_Set &e = *epset;
		const size_t b = Worker_Epoll_Set::bad_index(slot);
		const size_t last = e.bad.size() - 1;
		if (b != last) {
			e.bad[b] = e.bad[last];
			eslot[e.bad[b].idx] = Worker_Epoll_Set::bad_code(b);
		}
		e.bad.pop_back();
		return;
	}
	if (slot < 0) {
		return;
	}
	Worker_Epoll_Set &e = *epset;
	const Reactor_Slot *rs = e.reactor.slot_at((uint32_t)slot);
	const int fd = rs ? rs->fd : -1;
	if (fd > 0 && (size_t)fd < e.fd_slot.size() && e.fd_slot[fd] == (uint32_t)slot + 1) {
		e.fd_slot[fd] = 0;
		e.reactor.remove((uint32_t)slot);
	} else {
		// The fd guard no longer names this slot: since attach refuses an fd that is
		// still held, this cannot happen without a bookkeeping bug.
		proxy_error("epoll engine: bookkeeping bug: poll index %u detaches reactor slot %d (fd %d) "
			"that the fd guard does not hold\n", idx, (int)slot, fd);
		epoll_bookkeeping_abort();
	}
}

template<class T>
void ProxySQL_Poll<T>::epoll_connect_step(unsigned int idx, int sock) {
	if (epset == nullptr || (int)idx == -1 || idx >= len) return;
	epoll_detach(idx);
	if (sock > 0) {
		fds[idx].fd = sock;
		epoll_attach(idx);
	}
}

template<class T>
void ProxySQL_Poll<T>::epoll_attach_all(Worker_Epoll_Set *e) {
	epset = e;
	for (unsigned int i = 0; i < len; i++) {
		epoll_attach(i);
	}
	epoll_flush_attach();
}

template<class T>
void ProxySQL_Poll<T>::epoll_detach_all() {
	if (epset == nullptr) return;
	for (unsigned int i = 0; i < len; i++) {
		epoll_detach(i);
	}
	epset->pending_attach.clear();
	epset = nullptr;
}

template<class T>
void ProxySQL_Poll<T>::epoll_publish(unsigned int idx) {
	const int32_t slot = eslot[idx];
	if (slot >= 0) {
		epset->reactor.set_want((uint32_t)slot, (uint16_t)fds[idx].events);
	}
}

template<class T>
int ProxySQL_Poll<T>::epoll_wait_ready(int timeout_ms) {
	Worker_Epoll_Set &e = *epset;
	e.ready.clear();
	epoll_flush_attach();
	if (e.batch_full || e.attach_failed) {
		timeout_ms = 0; // attach_failed: an fd is not watched, the thread must leave epoll mode
	}
	for (const auto &b : e.bad) {
		if (!b.delivered) {
			timeout_ms = 0; // as poll() returns at once for an invalid fd
			break;
		}
	}
	e.batch_full = false;
	e.waits++;
	const int n = e.reactor.wait(e.evs.data(), Worker_Epoll_Set::MAX_EVENTS, timeout_ms);
	if (n < 0) {
		return -1;
	}
	for (const auto &b : e.bad) {
		e.ready.push_back(Worker_Epoll_Set::Ready_Entry { 0, b.revents, (int32_t)b.idx, myds[b.idx] });
	}
	if (n == Worker_Epoll_Set::MAX_EVENTS) {
		e.batch_full = true;
	}
	for (int k = 0; k < n; k++) {
		Reactor_Slot *s = e.reactor.resolve(e.evs[k].data.u64);
		if (s == nullptr) {
			continue; // stale registration
		}
		const uint32_t slot = Worker_Reactor::token_slot(e.evs[k].data.u64);
		const uint32_t ev = e.reactor.filter_event(slot, e.evs[k].events);
		if (ev == 0) {
			continue;
		}
		e.ready.push_back(Worker_Epoll_Set::Ready_Entry { e.evs[k].data.u64, (short)ev, -1, nullptr });
	}
	return (int)e.ready.size();
}

template<class T>
int ProxySQL_Poll<T>::epoll_ready_index(size_t k) const {
	Worker_Epoll_Set &e = *epset;
	const Worker_Epoll_Set::Ready_Entry &r = e.ready[k];
	if (r.bad_idx >= 0) {
		// A refused fd: still the same entry, still refused?
		const unsigned int idx = (unsigned int)r.bad_idx;
		if (idx >= len || eslot[idx] > -2 || (const void *)myds[idx] != r.bad_ds) {
			return -1; // moved or gone since the wait: the next wait reports it again
		}
		e.bad[Worker_Epoll_Set::bad_index(eslot[idx])].delivered = true;
		return (int)idx;
	}
	Reactor_Slot *s = e.reactor.resolve(r.token);
	if (s == nullptr) {
		return -1;
	}
	const unsigned int idx = (unsigned int)(uintptr_t)s->owner;
	if (idx >= len || eslot[idx] != (int32_t)Worker_Reactor::token_slot(e.ready[k].token)) {
		return -1;
	}
	return (int)idx;
}

#endif // PROXYSQL_EPOLL_ENGINE

template class ProxySQL_Poll<PgSQL_Data_Stream>;
template class ProxySQL_Poll<MySQL_Data_Stream>;
