
// If defined then active pthread mutex in ProxySQL_Admin else use the wrlock
#define PA_PTHREAD_MUTEX

#if !defined(__FreeBSD__) && !defined(__APPLE__)
// If enabled, it adds support for auxiliary threads
#define IDLE_THREADS
#endif

// Workers watch their clients with epoll or kqueue instead of polling them all, see Worker_Epoll.h
#if defined(PROXYSQL31) && !defined(PROXYSQL_WORKER_EPOLL) && \
	(defined(__linux__) || ((defined(__FreeBSD__) || defined(__APPLE__)) && defined(__LP64__)))
#define PROXYSQL_WORKER_EPOLL 1
#endif

// Idle clients can leave the poll set of a worker: the session_idle_* variables apply
#if defined(IDLE_THREADS) || PROXYSQL_WORKER_EPOLL
#define PROXYSQL_IDLE_SESSIONS
#endif
