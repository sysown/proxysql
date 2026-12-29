/**
 * @file thread_refresh_without_handler_unit-t.cpp
 * @brief A thread that refreshes its variables while there is no thread handler must not keep
 *   the mutex that protects the handler.
 *
 * @details MySQL_Thread::refresh_variables() and PgSQL_Thread::refresh_variables() take
 *   'ext_glomth_mutex' / 'ext_glopth_mutex' and return at once when the handler ('GloMTH' /
 *   'GloPTH') is not there, which is the case before it is created and after shutdown deleted
 *   it. They used to return with the mutex still locked: the next thread that refreshed its
 *   variables, or anything else that takes the mutex to look at the handler, blocked forever.
 *
 *   For each protocol the test constructs a thread object with no handler, refreshes the
 *   variables, checks that the mutex is free, and refreshes once more. The mutex is checked
 *   with trylock, so a regression fails the test instead of hanging it.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Thread.h"
#include "PgSQL_Thread.h"

#include <cerrno>
#include <cstring>
#include <pthread.h>

extern MySQL_Threads_Handler* GloMTH;
extern PgSQL_Threads_Handler* GloPTH;

namespace {

/** @brief True if nobody holds 'mutex'. */
bool is_free(pthread_mutex_t* mutex, int& rc) {
	rc = pthread_mutex_trylock(mutex);
	if (rc != 0) return false;
	pthread_mutex_unlock(mutex);
	return true;
}

template<class Thread>
void check_protocol(const char* name, pthread_mutex_t* mutex) {
	int rc = 0;
	Thread thread;
	// init() requires a query processor and allocates session state for a real worker.
	// Exercise refresh_variables() directly while the handler and processor are absent.
	thread.refresh_variables();
	const bool free_after_first_refresh = is_free(mutex, rc);
	ok(free_after_first_refresh, "%s: the handler mutex is free after the first refresh, trylock returned %d (%s)",
		name, rc, strerror(rc));

	// With the mutex still held this call would never return.
	if (free_after_first_refresh) thread.refresh_variables();
	bool free_after_refresh = free_after_first_refresh && is_free(mutex, rc);
	ok(free_after_refresh, "%s: the handler mutex is free after refresh_variables(), trylock returned %d (%s)",
		name, rc, strerror(rc));
}

} // namespace

int main() {
	plan(4);
	test_init_minimal();
	if (GloMTH != nullptr || GloPTH != nullptr) {
		BAIL_OUT("the test needs a process with no thread handler");
	}

	check_protocol<MySQL_Thread>("MySQL", &GloVars.global.ext_glomth_mutex);
	check_protocol<PgSQL_Thread>("PostgreSQL", &GloVars.global.ext_glopth_mutex);

	test_cleanup_minimal();
	return exit_status();
}
