#ifndef PROXYSQL_WORKER_ENGINE_H
#define PROXYSQL_WORKER_ENGINE_H

/**
 * @file Worker_Engine.h
 * @brief Worker event-engine selection and the per-protocol idle-threads accessors.
 *
 * The v4.0 tier can run MySQL and PostgreSQL worker threads with either the
 * classic poll() loop or the event-driven epoll loop
 * (doc/epoll-worker-loop/DESIGN.md). The engine is chosen per protocol by
 * `mysql-worker_event_engine` / `pgsql-worker_event_engine` and is latched when
 * the worker threads are created. Idle threads are used only by the poll engine.
 *
 * Below v4.0 the accessors are exactly `GloVars.global.idle_threads`, so the
 * v3.0 and v3.1 tiers are unchanged (invariant I-2).
 */

#include <strings.h>
#include "proxysql_structs.h"

/** @brief Worker event-loop engines. */
enum Worker_Event_Engine : int {
	WORKER_EVENT_ENGINE_POLL = 0,  ///< classic poll() loop, with optional idle threads
	WORKER_EVENT_ENGINE_EPOLL = 1, ///< event-driven epoll loop above a client threshold (v4.0, Linux)
};

#ifdef PROXYSQL40

/** @brief Engine used by MySQL worker threads; written only before the threads exist. */
extern int glo_mysql_worker_event_engine;
/** @brief Engine used by PostgreSQL worker threads; written only before the threads exist. */
extern int glo_pgsql_worker_event_engine;

/**
 * @brief Parses an engine name.
 * @param value "epoll" or "poll" (case-insensitive).
 * @param engine set to the parsed engine on success.
 * @return true if the value is valid.
 */
static inline bool worker_event_engine_parse(const char *value, int *engine) {
	if (value == nullptr) return false;
	if (strcasecmp(value, "epoll") == 0) { *engine = WORKER_EVENT_ENGINE_EPOLL; return true; }
	if (strcasecmp(value, "poll") == 0) { *engine = WORKER_EVENT_ENGINE_POLL; return true; }
	return false;
}

/**
 * @brief Returns the configuration name of an engine.
 * @param engine a Worker_Event_Engine value.
 * @return "epoll" or "poll".
 */
static inline const char *worker_event_engine_name(int engine) {
	return engine == WORKER_EVENT_ENGINE_EPOLL ? "epoll" : "poll";
}

/**
 * @brief Engine actually used on this platform for a configured engine.
 * @details The epoll engine exists only on Linux; elsewhere `epoll` falls back to `poll`.
 */
static inline int worker_event_engine_effective(int engine) {
#if defined(__linux__)
	return engine;
#else
	(void)engine;
	return WORKER_EVENT_ENGINE_POLL;
#endif
}

/** @brief Default engine: epoll on Linux, poll elsewhere. */
#if defined(__linux__)
#define WORKER_EVENT_ENGINE_DEFAULT WORKER_EVENT_ENGINE_EPOLL
#else
#define WORKER_EVENT_ENGINE_DEFAULT WORKER_EVENT_ENGINE_POLL
#endif

#ifdef IDLE_THREADS
/** @brief Whether MySQL idle threads are in use (only with the poll engine). */
static inline bool mysql_idle_threads_enabled() {
	return GloVars.global.idle_threads && glo_mysql_worker_event_engine == WORKER_EVENT_ENGINE_POLL;
}
/** @brief Whether PostgreSQL idle threads are in use (only with the poll engine). */
static inline bool pgsql_idle_threads_enabled() {
	return GloVars.global.idle_threads && glo_pgsql_worker_event_engine == WORKER_EVENT_ENGINE_POLL;
}
/**
 * @brief Whether the MySQL workers stand in for idle threads: idle threads were requested
 *        but the epoll engine replaces them. Every worker, in poll or in epoll mode, then
 *        hides and counts idle sessions as idle threads did.
 */
static inline bool mysql_workers_replace_idle_threads() {
	return GloVars.global.idle_threads && glo_mysql_worker_event_engine == WORKER_EVENT_ENGINE_EPOLL;
}
/** @brief PostgreSQL counterpart of mysql_workers_replace_idle_threads(). */
static inline bool pgsql_workers_replace_idle_threads() {
	return GloVars.global.idle_threads && glo_pgsql_worker_event_engine == WORKER_EVENT_ENGINE_EPOLL;
}
#else
// This platform has no idle threads.
static inline bool mysql_idle_threads_enabled() { return false; }
static inline bool pgsql_idle_threads_enabled() { return false; }
static inline bool mysql_workers_replace_idle_threads() { return false; }
static inline bool pgsql_workers_replace_idle_threads() { return false; }
#endif // IDLE_THREADS

#else

// Below v4.0 the accessors are macros, not inline functions: the code then reads the
// global exactly as before, so v3.0/v3.1 code is compiled exactly as before (an inline
// function call changed GCC's optimization of PgSQL_Thread::run() at -O2).
/** @brief Whether MySQL idle threads are in use. */
#define mysql_idle_threads_enabled() (GloVars.global.idle_threads)
/** @brief Whether PostgreSQL idle threads are in use. */
#define pgsql_idle_threads_enabled() (GloVars.global.idle_threads)

#endif // PROXYSQL40

#endif // PROXYSQL_WORKER_ENGINE_H
