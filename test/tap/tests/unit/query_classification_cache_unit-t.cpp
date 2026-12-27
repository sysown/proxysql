#include "tap.h"
#include "query_classification_cache.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Query_Processor.h"
#include "PgSQL_Query_Processor.h"
#include "test_globals.h"
#include "test_init.h"
#include <cstring>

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
	for (int parser : {0, 1, 0}) {
		mysql_thread___query_processor_parser = parser;
		pgsql_thread___query_processor_parser = parser;
		for (int repeat = 0; repeat < 2; ++repeat) {
			SQP_par_t qp {};
			strcpy(qp.buf, "SELECT ?");
			qp.digest_text = qp.buf;
			ok(MySQL_Query_Processor::query_parser_command_type(&qp) == MYSQL_COM_QUERY_SELECT,
				"MySQL SELECT, parser=%d, repeat=%d", parser, repeat);
			ok(PgSQL_Query_Processor::query_parser_command_type(&qp) == PGSQL_QUERY_SELECT,
				"PostgreSQL SELECT, parser=%d, repeat=%d", parser, repeat);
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
		ok(!mysql.get_status(STATUS_MYSQL_CONNECTION_LOCK_TABLES), "MySQL unlock changes current backend state");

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
			!pgsql.get_status(STATUS_PGSQL_CONNECTION_HOLD_CURSOR), "PostgreSQL cached clearing facts");
		pgsql.ProcessQueryAndSetStatusFlags("SELECT pg_advisory_xact_lock(?)", -1);
		ok(!pgsql.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_XACT_LOCK), "outside a transaction the cached lock fact does not pin");
		pgsql.set_ready_for_query_status('T');
		pgsql.ProcessQueryAndSetStatusFlags("SELECT pg_advisory_xact_lock(?)", -1);
		ok(pgsql.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_XACT_LOCK), "inside a transaction the same cached lock fact pins");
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

int main() {
	plan(33);
	if (test_init_minimal() != 0) return EXIT_FAILURE;
	test_cache();
	test_commands();
	test_connection_flags();
	test_raw_fallback();
	test_cleanup_minimal();
	return exit_status();
}
