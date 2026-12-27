/**
 * @file query_classification_cache_unit-t.cpp
 * @brief The per-worker caches of what is derived from a digest text must never change a result,
 *   and must not grow the thread-local storage of the process.
 *
 * Query_Classification_Cache remembers, per worker thread, what ProxySQL derives from a digest text:
 * the command type, the facts that decide multiplexing (temporary table, lock, user variable...) and
 * the PostgreSQL digest scan. A cached value is used only when the whole text and its context match,
 * and what depends on the session (transaction state, raw query text) is still evaluated on every
 * query. The cases here cover the cache itself, then each user of it on a miss and on a hit.
 *
 * The last case is about where the caches live. glibc takes the static TLS of the process out of the
 * stack of every thread, so a cache stored inline in a thread_local shrinks all stacks: with the
 * entries inline (428 KiB in total), the 256 KiB threads that kill a query or a connection and the
 * 64 KiB threads that wait for a child process could not be created, and ProxySQL aborted.
 */
#include "tap.h"
#include "query_classification_cache.h"
#include "query_digest_cache.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Query_Processor.h"
#include "PgSQL_Query_Processor.h"
#include "test_globals.h"
#include "test_init.h"
#include <cstdint>
#include <cstring>
#include <pthread.h>
#ifdef __linux__
#include <link.h>
#endif

static void test_cache() {
	Query_Classification_Cache<int, 1, 16> cache;
	int calls = 0;
	auto compute = [&] { return ++calls; };
	ok(cache.get("SELECT ?", 8, 0, compute) == 1, "first lookup computes");
	ok(cache.get("SELECT ?", 8, 0, compute) == 1 && calls == 1, "identical digest hits");
	ok(cache.get("SELECT ?", 8, 1, compute) == 2, "parser context changes the result");
	ok(cache.get("SELECT X", 8, 1, compute) == 3, "colliding key cannot reuse another digest");
	ok(cache.get("SELECT ?", 8, 1, compute) == 4, "evicted key recomputes");
	ok(cache.get("SELECT ? trailing", 17, 1, compute) == 5 &&
		cache.get("SELECT ? trailing", 17, 1, compute) == 6, "oversized keys bypass the cache");
}

static void test_commands() {
	int pass = 0;
	for (int parser : {0, 1, 0}) {
		++pass;
		mysql_thread___query_processor_parser = parser;
		pgsql_thread___query_processor_parser = parser;
		for (int repeat = 0; repeat < 2; ++repeat) {
			SQP_par_t qp {};
			strcpy(qp.buf, "SELECT ?");
			qp.digest_text = qp.buf;
			ok(MySQL_Query_Processor::query_parser_command_type(&qp) == MYSQL_COM_QUERY_SELECT,
				"MySQL SELECT, pass=%d, parser=%d, repeat=%d", pass, parser, repeat);
			ok(PgSQL_Query_Processor::query_parser_command_type(&qp) == PGSQL_QUERY_SELECT,
				"PostgreSQL SELECT, pass=%d, parser=%d, repeat=%d", pass, parser, repeat);
		}
	}
}

static void test_connection_flags() {
	for (int repeat = 0; repeat < 2; ++repeat) {
		MySQL_Connection mysql;
		auto mysql_query = [&](const char* digest) {
			char buffer[128];
			strcpy(buffer, digest);
			mysql.ProcessQueryAndSetStatusFlags(buffer, true);
		};
		mysql_query("CREATE TEMPORARY TABLE t (i INT)");
		mysql_query("SELECT GET_LOCK(?,?)");
		mysql_query("SELECT SQL_CALC_FOUND_ROWS * FROM t");
		mysql_query("LOCK TABLE t WRITE");
		ok(mysql.get_status(STATUS_MYSQL_CONNECTION_TEMPORARY_TABLE) &&
			mysql.get_status(STATUS_MYSQL_CONNECTION_GET_LOCK) &&
			mysql.get_status(STATUS_MYSQL_CONNECTION_FOUND_ROWS) &&
			mysql.get_status(STATUS_MYSQL_CONNECTION_LOCK_TABLES), "MySQL cached pinning facts, repeat=%d", repeat);
		mysql_query("UNLOCK TABLES");
		ok(!mysql.get_status(STATUS_MYSQL_CONNECTION_LOCK_TABLES), "MySQL unlock changes current backend state, repeat=%d", repeat);

		PgSQL_Connection pgsql(false);
		pgsql.native_mode = true;
		pgsql.set_ready_for_query_status('I');
		pgsql.ProcessQueryAndSetStatusFlags("CREATE TEMP TABLE t (i INT)", -1);
		pgsql.ProcessQueryAndSetStatusFlags("SELECT pg_advisory_lock(?)", -1);
		pgsql.ProcessQueryAndSetStatusFlags("DECLARE c CURSOR WITH HOLD FOR SELECT ?", -1);
		ok(pgsql.get_status(STATUS_PGSQL_CONNECTION_TEMPORARY_TABLE) &&
			pgsql.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_LOCK) &&
			pgsql.get_status(STATUS_PGSQL_CONNECTION_HOLD_CURSOR), "PostgreSQL cached pinning facts, repeat=%d", repeat);
		pgsql.ProcessQueryAndSetStatusFlags("DISCARD TEMP", -1);
		pgsql.ProcessQueryAndSetStatusFlags("SELECT pg_advisory_unlock_all()", -1);
		pgsql.ProcessQueryAndSetStatusFlags("CLOSE ALL", -1);
		ok(!pgsql.get_status(STATUS_PGSQL_CONNECTION_TEMPORARY_TABLE) &&
			!pgsql.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_LOCK) &&
			!pgsql.get_status(STATUS_PGSQL_CONNECTION_HOLD_CURSOR), "PostgreSQL cached clearing facts, repeat=%d", repeat);
		pgsql.ProcessQueryAndSetStatusFlags("SELECT pg_advisory_xact_lock(?)", -1);
		ok(!pgsql.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_XACT_LOCK), "outside a transaction the cached lock fact does not pin, repeat=%d", repeat);
		pgsql.set_ready_for_query_status('T');
		pgsql.ProcessQueryAndSetStatusFlags("SELECT pg_advisory_xact_lock(?)", -1);
		ok(pgsql.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_XACT_LOCK), "inside a transaction the same cached lock fact pins, repeat=%d", repeat);
	}
}

static void test_raw_fallback() {
	pgsql_thread___query_digests_max_query_length = 65000;
	const uint32_t targets = PGSQL_SCAN_SET_RESET;
	ok(pgsql_query_scan("SELECT ?", "SELECT 'x'", targets) == 0, "ordinary digest scan creates a cache entry");
	ok(pgsql_query_scan("SELECT ?", "SELECT 'C:\\'; RESET ALL", targets) == targets,
		"same digest still checks raw backslash and later RESET on a hit");
	ok(pgsql_query_scan("SELECT ?", "SELECT 'x'", targets) == 0, "raw fallback did not pollute the digest cache");
}

#ifdef __linux__
// Adds up the TLS segments of ProxySQL's own code: this binary and libproxysql.so. The libraries
// of the system and of a sanitizer have theirs too, and are not what is measured here.
static int proxysql_tls_size(struct dl_phdr_info* info, size_t, void* data) {
	const char* name = info->dlpi_name ? info->dlpi_name : "";
	if (*name != '\0' && strstr(name, "libproxysql") == nullptr) return 0;
	for (int i = 0; i < info->dlpi_phnum; ++i) {
		if (info->dlpi_phdr[i].p_type == PT_TLS) *static_cast<size_t*>(data) += info->dlpi_phdr[i].p_memsz;
	}
	return 0;
}
#endif

static void* thread_ran(void* arg) {
	*static_cast<bool*>(arg) = true;
	return nullptr;
}

static void test_thread_local_storage() {
	// What a thread_local cache adds to every thread of the process: a pointer, not its entries.
	const size_t classification = sizeof(Query_Classification_Cache<uint32_t>);
	const size_t digest = sizeof(Query_Digest_Cache<QUERY_DIGEST_BUF>);
	ok(classification <= 2 * sizeof(void*) && digest <= 2 * sizeof(void*),
		"the caches keep their entries out of thread-local storage: %zu and %zu bytes, at most %zu expected",
		classification, digest, 2 * sizeof(void*));

	// Every user of the caches is loaded in this process (see the cases above). 64 KiB is the
	// smallest stack ProxySQL asks for (the threads that wait for a child process).
	const size_t smallest_stack = 64 * 1024;
#ifdef __linux__
	size_t tls = 0;
	dl_iterate_phdr(proxysql_tls_size, &tls);
	ok(tls > 0 && tls <= smallest_stack / 2,
		"the static TLS of ProxySQL's code leaves room in a 64 KiB stack: %zu bytes, at most %zu expected",
		tls, smallest_stack / 2);
#endif
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, smallest_stack);
	pthread_t thread;
	bool ran = false;
	const int rc = pthread_create(&thread, &attr, thread_ran, &ran);
	if (rc == 0) pthread_join(thread, nullptr);
	pthread_attr_destroy(&attr);
	ok(rc == 0 && ran, "a thread with a 64 KiB stack can be created: pthread_create() returned %d (%s), 0 expected",
		rc, strerror(rc));
}

int main() {
#ifdef __linux__
	plan(36);
#else
	plan(35);
#endif
	if (test_init_minimal() != 0) return EXIT_FAILURE;
	test_cache();
	test_commands();
	test_connection_flags();
	test_raw_fallback();
	test_thread_local_storage();
	test_cleanup_minimal();
	return exit_status();
}
