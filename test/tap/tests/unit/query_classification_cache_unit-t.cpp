/**
 * @file query_classification_cache_unit-t.cpp
 * @brief The per-worker cache of what is derived from a digest text must never change a result,
 *   and must not grow the thread-local storage of the process.
 *
 * Query_Classification_Cache remembers, per worker thread and per protocol, what ProxySQL derives
 * from a digest text: the command type, the facts that decide multiplexing (temporary table, lock,
 * user variable...) and the PostgreSQL digest scan. One entry per digest text holds all of them. A
 * cached value is used only when the whole text and its context match, and what depends on the
 * session (transaction state, raw query text) is still evaluated on every query. The cases here
 * cover the cache itself, its two variables, then each user of it on a miss and on a hit.
 *
 * The last case is about where the caches live. glibc takes the static TLS of the process out of the
 * stack of every thread, so a cache stored inline in a thread_local shrinks all stacks: with the
 * entries inline (428 KiB in total), the 256 KiB threads that kill a query or a connection and the
 * 64 KiB threads that wait for a child process could not be created, and ProxySQL aborted.
 */
#include "tap.h"
#include "query_classification_cache.h"
#include "query_digest_cache.h"
#ifdef PROXYSQL31
#include "query_function_cache.h"
#include "Query_Processor_ParserSQL.h"
#endif
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Query_Processor.h"
#include "PgSQL_Query_Processor.h"
#include "MySQL_Logger.hpp"
#include "PgSQL_Logger.hpp"
#include "MySQL_PreparedStatement.h"
#include "PgSQL_PreparedStatement.h"
#include "test_globals.h"
#include "test_init.h"
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <thread>
#ifdef __linux__
#include <link.h>
#endif

extern MySQL_Threads_Handler* GloMTH;
extern PgSQL_Threads_Handler* GloPTH;
extern MySQL_Logger* GloMyLogger;
extern PgSQL_Logger* GloPgSQL_Logger;

static void test_cache() {
	Query_Classification_Cache cache;
	uint32_t calls = 0;
	auto compute = [&]() -> uint32_t { return ++calls; };
	// One slot and keys of at most 16 bytes: every other digest collides.
	cache.configure(1, 16);
	auto get = [&](Query_Classification_Field field, const char* text, uint32_t context) {
		return cache.get(field, text, strlen(text), context, compute);
	};
	ok(get(QC_COMMAND, "SELECT ?", 0) == 1, "first lookup computes");
	ok(get(QC_COMMAND, "SELECT ?", 0) == 1 && calls == 1, "identical digest hits");
	ok(get(QC_CONNECTION_FACTS, "SELECT ?", 0) == 2 && get(QC_DIGEST_SCAN, "SELECT ?", 0) == 3,
		"each field of a digest is computed on its own");
	ok(get(QC_COMMAND, "SELECT ?", 0) == 1 && get(QC_CONNECTION_FACTS, "SELECT ?", 0) == 2 &&
		get(QC_DIGEST_SCAN, "SELECT ?", 0) == 3 && calls == 3, "one entry keeps every field of the digest");
	ok(get(QC_COMMAND, "SELECT ?", 1) == 4, "parser context changes the result");
	ok(get(QC_CONNECTION_FACTS, "SELECT ?", 0) == 2 && calls == 4, "a new context for one field keeps the other fields");
	ok(get(QC_COMMAND, "SELECT X", 1) == 5, "colliding key cannot reuse another digest");
	ok(get(QC_COMMAND, "SELECT ?", 1) == 6, "evicted key recomputes");
	ok(get(QC_CONNECTION_FACTS, "SELECT ?", 0) == 7, "eviction drops every field of the digest");
	ok(get(QC_COMMAND, "SELECT ? trailing", 1) == 8 && get(QC_COMMAND, "SELECT ? trailing", 1) == 9,
		"oversized keys bypass the cache");
	ok(get(QC_COMMAND, "", 0) == 10 && get(QC_COMMAND, "", 0) == 10 && get(QC_COMMAND, "SELECT ?", 1) == 11,
		"an empty digest is a key like any other");

	// A computation that itself uses the cache, here for a digest that takes the same slot.
	auto nested = [&]() -> uint32_t { get(QC_COMMAND, "SELECT Y", 0); return 1000; };
	ok(cache.get(QC_DIGEST_SCAN, "SELECT Z", 8, 0, nested) == 1000 &&
		get(QC_DIGEST_SCAN, "SELECT Z", 0) == 1000, "a computation that uses the cache keeps its own result");
	const uint32_t before = calls;
	ok(get(QC_COMMAND, "SELECT Y", 0) == before + 1, "and does not leave it under the other digest");

	// The query processor gives the hash it has; the other users compute the same one.
	cache.configure(1024, 16);
	calls = 0;
	const uint64_t hash = Query_Classification_Cache::digest_hash("SELECT A", 8);
	ok(cache.get(QC_COMMAND, "SELECT A", 8, hash, 0, compute) == 1 && get(QC_COMMAND, "SELECT B", 0) == 2 &&
		get(QC_COMMAND, "SELECT A", 0) == 1 && get(QC_COMMAND, "SELECT B", 0) == 2 &&
		cache.get(QC_COMMAND, "SELECT A", 8, hash, 0, compute) == 1 && calls == 2,
		"a lookup with the digest hash and one without it find the same entry");
	ok(cache.get(QC_COMMAND, "SELECT B", 8, hash, 0, compute) == 3 &&
		cache.get(QC_COMMAND, "SELECT A", 8, hash, 0, compute) == 1 &&
		cache.get(QC_COMMAND, "SELECT B", 8, hash + 1, 0, compute) == 4 &&
		cache.get(QC_COMMAND, "SELECT B", 8, hash + 1, 0, compute) == 4,
		"a hash that belongs to another digest never returns that digest's value");

	// Use deliberately colliding hashes. The hard limit is three entries,
	// independent of the number of hash buckets allocated.
	cache.configure(3, 32);
	calls = 0;
	auto collision = [&](const char* text) {
		return cache.get(QC_COMMAND, text, strlen(text), 42, 0, compute);
	};
	ok(collision("A") == 1 && collision("B") == 2 && collision("C") == 3 &&
		collision("A") == 1 && collision("B") == 2 && calls == 3,
		"three colliding keys fit within the exact entry limit");
	for (unsigned i = 0; i < 10; ++i) collision("A");
	ok(collision("D") == 4 && collision("A") == 1 && collision("B") == 5,
		"frequency purge preserves the frequently used key and removes low-hit keys");
	// With all counts zero the fallback must free space; counters also reset
	// after a purge, so formerly popular entries can become cold.
	cache.configure(4, 32);
	calls = 0;
	collision("A"); collision("B"); collision("C"); collision("D");
	ok(collision("E") == 5 && collision("F") == 6 && collision("D") == 4,
		"zero-hit full table evicts a batch and preserves other entries");
	cache.configure(2, 2048);
	calls = 0;
	const std::string long_a(256, 'A'), long_b(256, 'B');
	ok(collision(long_a.c_str()) == 1 && collision(long_b.c_str()) == 2 &&
		collision(long_a.c_str()) == 1 && collision(long_b.c_str()) == 2,
		"distinct long keys sharing a hash keep their own results");

	// The settings: what a worker passes when it refreshes its variables.
	calls = 0;
	cache.configure(0, 16);
	ok(get(QC_COMMAND, "SELECT ?", 0) == 1 && get(QC_COMMAND, "SELECT ?", 0) == 2, "size 0 switches the cache off");
	cache.configure(1, 32);
	ok(get(QC_COMMAND, "SELECT ? trailing", 0) == 3 && get(QC_COMMAND, "SELECT ? trailing", 0) == 3,
		"a longer key length admits a longer digest");
	cache.configure(1, 32);
	ok(get(QC_COMMAND, "SELECT ? trailing", 0) == 3, "the same settings again keep the entries");
	cache.configure(1, 64);
	ok(get(QC_COMMAND, "SELECT ? trailing", 0) == 4 && get(QC_COMMAND, "SELECT ? trailing", 0) == 4, "new settings empty the cache");
	// A non-power-of-two entry limit still accepts distinct digests.
	cache.configure(5, 32);
	bool distinct = true;
	char text[16];
	for (uint32_t pass = 0; pass < 2; ++pass) {
		for (uint32_t i = 0; i < 64; ++i) {
			snprintf(text, sizeof(text), "SELECT c%u", i);
			distinct = distinct && cache.get(QC_COMMAND, text, strlen(text), 0, [&]() -> uint32_t { return 5000 + i; }) == 5000 + i;
		}
	}
	ok(distinct, "a size that is not a power of two works, and no digest answers for another");
	calls = 0;
	cache.configure(SIZE_MAX, 32);
	const bool off_for_size = get(QC_COMMAND, "SELECT ?", 0) == 1 && get(QC_COMMAND, "SELECT ?", 0) == 2;
	cache.configure(4, 32);
	cache.configure(4, SIZE_MAX);
	const bool off_for_key = get(QC_COMMAND, "SELECT ?", 0) == 3 && get(QC_COMMAND, "SELECT ?", 0) == 4;
	cache.configure(4, 32);
	ok(off_for_size && off_for_key && get(QC_COMMAND, "SELECT ?", 0) == 5 && get(QC_COMMAND, "SELECT ?", 0) == 5,
		"settings that cannot be allocated leave the cache off until they change");

	// The statistics hash may cover only the first 16 bytes. An intervening
	// lookup must not split the command and connection facts into two slots.
	cache.configure(4096, 2048);
	const char* long_text = "SELECT c FROM t WHERE a=?";
	const auto short_hash = Query_Classification_Cache::digest_hash(long_text, 16);
	const auto full_hash = Query_Classification_Cache::digest_hash(long_text, strlen(long_text));
	calls = 0;
	const auto cmd = cache.get_digest(QC_COMMAND, long_text, short_hash, 16, 0, compute);
	cache.get_text(QC_COMMAND, "SELECT B", 0, compute);
	const auto fact = cache.get_text(QC_CONNECTION_FACTS, long_text, 0, compute);
	cache.get_text(QC_COMMAND, "SELECT B", 0, compute);
	ok(cache.get_text(QC_COMMAND, long_text, 0, compute) == cmd &&
		cache.get(QC_CONNECTION_FACTS, long_text, strlen(long_text), full_hash, 0, compute) == fact && calls == 3,
		"truncated statistics hash and full digest share all classification fields across interleaved lookups");
	cache.configure(1, 16);
	calls = 0;
	ok(cache.get_text(QC_COMMAND, long_text, 0, compute) == 1 &&
		cache.get_digest(QC_COMMAND, long_text, short_hash, 16, 0, compute) == 2,
		"both text APIs bypass oversized keys");
	cache.configure(0, 16);
	ok(cache.get_text(QC_COMMAND, "SELECT ?", 0, compute) == 3 &&
		cache.get_digest(QC_COMMAND, "SELECT ?", short_hash, 16, 0, compute) == 4,
		"both text APIs bypass disabled cache");

	// A thread that never refreshed its variables has the default settings.
	Query_Classification_Cache untouched;
	calls = 0;
	const std::string longest(Query_Classification_Cache::default_key_length, 'x');
	ok(untouched.get(QC_COMMAND, longest.c_str(), longest.size(), 0, compute) == 1 &&
		untouched.get(QC_COMMAND, longest.c_str(), longest.size(), 0, compute) == 1,
		"without settings the defaults apply: a digest of %u bytes is kept", Query_Classification_Cache::default_key_length);
}

#ifdef PROXYSQL31
// The cache is part of the v3.1 tier: the v3.0 tier classifies every query, and has no such variables.
template <typename Worker, typename Handler, bool MySQL>
static void test_variables(Handler* handler, const char* name, Query_Classification_Cache& cache) {
	char size_name[] = "query_classification_cache_size";
	char key_name[] = "query_classification_cache_key_length";
	ok(handler->get_variable_int(size_name) == static_cast<int>(Query_Classification_Cache::default_size) &&
		handler->get_variable_int(key_name) == static_cast<int>(Query_Classification_Cache::default_key_length) &&
		Query_Classification_Cache::default_size == 4096 && Query_Classification_Cache::default_key_length == 16384,
		"%s: 4096 entries with keys of 16384 bytes by default: %d and %d", name,
		handler->get_variable_int(size_name), handler->get_variable_int(key_name));
	ok(!handler->set_variable(size_name, "-1") && !handler->set_variable(size_name, "1048577") &&
		!handler->set_variable(key_name, "15") && !handler->set_variable(key_name, "65537"),
		"%s: values out of range are rejected", name);
	ok(handler->set_variable(size_name, "0") && handler->get_variable_int(size_name) == 0 &&
		handler->set_variable(size_name, "1048576") && handler->set_variable(key_name, "16") &&
		handler->set_variable(key_name, "65536"), "%s: the ends of both ranges are accepted", name);
	ok(handler->set_variable(size_name, "4096") && handler->set_variable(key_name, "16384"), "%s: defaults restored", name);
	char exact_name[] = "query_digest_cache_size";
	ok(handler->get_variable_int(exact_name) == 128 && !handler->set_variable(exact_name, "-1") &&
		!handler->set_variable(exact_name, "1048577"), "%s: exact cache defaults and range", name);
	Worker worker;
	worker.refresh_variables();
	uint32_t calls = 0;
	auto classify = [&](const char* text) {
		return cache.get_text(QC_COMMAND, text, 0, [&] { return ++calls; });
	};
	auto& exact = query_digest_cache<QUERY_DIGEST_BUF, MySQL>();
	Query_Digest_Cache_Context context {};
	unsigned computations = 0;
	auto digest = [&] {
		SQP_par_t qp {};
		exact.get(&qp, "SELECT 1", 8, [&] { return context; }, [&] {
			qp.digest_text = qp.buf;
			strcpy(qp.buf, "SELECT ?");
			qp.digest = ++computations;
		});
		return qp.digest;
	};
	ok(classify("SELECT long_column_name") == 1 && classify("SELECT long_column_name") == 1 &&
		digest() == 1 && digest() == 2 && digest() == 2, "%s: worker starts with both caches enabled", name);
	ok(handler->set_variable(size_name, "0") && handler->set_variable(exact_name, "0"), "%s: disable both caches", name);
	worker.refresh_variables();
	ok(classify("SELECT long_column_name") == 2 && classify("SELECT long_column_name") == 3 &&
		digest() == 3 && digest() == 4, "%s: worker refresh disables warmed caches", name);
	ok(handler->set_variable(size_name, "3") && handler->set_variable(key_name, "16") &&
		handler->set_variable(exact_name, "3"), "%s: configure new sizes and key length", name);
	worker.refresh_variables();
	ok(classify("SELECT long_column_name") == 4 && classify("SELECT long_column_name") == 5 &&
		classify("SELECT ?") == 6 && classify("SELECT ?") == 6 &&
		digest() == 5 && digest() == 6 && digest() == 6, "%s: actual worker refresh installs new cache settings", name);
	worker.refresh_variables();
	ok(classify("SELECT ?") == 6 && digest() == 6, "%s: unrelated refresh retains cache contents", name);
	ok(handler->set_variable(size_name, "4096") && handler->set_variable(key_name, "16384") &&
		handler->set_variable(exact_name, "128"), "%s: restore both cache defaults", name);
	worker.refresh_variables();
	ok(classify("SELECT ?") == 7 && digest() == 7, "%s: resizing clears previously admitted entries", name);

	char function_name[] = "query_processor_function_analysis";
	int& enabled = MySQL ? mysql_thread___query_processor_function_analysis : pgsql_thread___query_processor_function_analysis;
	auto& functions = query_function_cache<MySQL>();
	unsigned analyses = 0;
	auto function = [&] {
		return functions.get("SELECT abs(1)", 0, [&] {
			++analyses;
			return std::make_shared<const sql_parser::FunctionAnalysis>();
		});
	};
	ok(handler->get_variable_int(function_name) == 0 && enabled == 0 && function() != function(),
		"%s: function extraction is disabled by default and cache is inactive", name);
	ok(handler->set_variable(function_name, "1"), "%s: enable function analysis", name);
	ok(!handler->set_variable(function_name, "-1") && !handler->set_variable(function_name, "2") &&
		handler->get_variable_int(function_name) == 1, "%s: function analysis rejects modes outside 0 and 1", name);
	worker.refresh_variables();
	ok(enabled == 1 && function() == function() && analyses == 3, "%s: worker enables function-result caching", name);
	ok(handler->set_variable(size_name, "0"), "%s: disable classification caching", name);
	worker.refresh_variables();
	ok(enabled == 1 && function() != function(), "%s: analysis remains enabled with the cache disabled", name);
	ok(handler->set_variable(size_name, "4096") && handler->set_variable(function_name, "0"),
		"%s: restore function-analysis defaults", name);
	worker.refresh_variables();
	ok(enabled == 0 && function() != function(), "%s: disabling analysis releases the cache", name);

}
#endif // PROXYSQL31

#ifdef PROXYSQL31
static void test_function_analysis() {
	query_function_cache<true>().configure(2, 128);
	query_function_cache<false>().configure(2, 128);
	auto mysql = [](const char* text, uint8_t mode = 0) {
		return parsersql_query_functions_mysql(text, strlen(text), mode);
	};
	auto pg = [](const char* text, uint8_t mode = 0) {
		return parsersql_query_functions_pgsql(text, strlen(text), mode);
	};
	const auto m = mysql("SELECT f(ABS(1)), db.custom_fn(2), abs(3)");
	ok(m && m->complete && m->names == std::vector<std::string>{"F", "ABS", "db.custom_fn"},
		"MySQL extracts unique nested and qualified function names from the original SQL");
	ok(m && mysql("SELECT f(ABS(1)), db.custom_fn(2), abs(3)") == m, "MySQL repeated SQL reuses the immutable result");
	const auto p = pg("SELECT custom(ABS(i)), public.\"Mixed\"(1) FROM generate_series(1,3) AS s(i)");
	ok(p && p->complete && p->names == std::vector<std::string>{"custom", "abs", "public.\"Mixed\"", "generate_series"},
		"PostgreSQL extracts nested, quoted, qualified and table calls");
	ok(p && pg("SELECT custom(ABS(i)), public.\"Mixed\"(1) FROM generate_series(1,3) AS s(i)") == p,
		"PostgreSQL reuses the cached result");
	const auto empty = mysql("SELECT 'f(1)' /* ignored(2) */");
	ok(empty && empty->complete && empty->names.empty(), "literals and comments do not create function calls");
	const auto incomplete = pg("SELECT f(");
	ok(incomplete && !incomplete->complete, "incomplete SQL is explicitly marked");
	const auto opaque = pg("DO $$ BEGIN PERFORM f(); END $$");
	ok(opaque && !opaque->complete, "opaque PostgreSQL function bodies are incomplete");
	const auto batch = mysql("SELECT a(); SELECT b(); SELECT a()");
	ok(batch && batch->complete && batch->names == std::vector<std::string>{"A", "B"}, "batch extraction deduplicates calls across statements");
	ok(m && m->names.size() == 3 && mysql("SELECT f(ABS(1)), db.custom_fn(2), abs(3)") != m,
		"eviction preserves outstanding results and recomputes the evicted key");
	const auto m_case = mysql("SELECT db.Foo(1)");
	const auto m_other = mysql("SELECT db.foo(1)");
	ok(m_case && m_other && m_case->names != m_other->names,
		"raw SQL preserves spelling that a lowercased digest could conflate");
	const auto normal = mysql("SELECT \"CURRENT_TIMESTAMP\"", 0);
	const auto ansi = mysql("SELECT \"CURRENT_TIMESTAMP\"", QF_ANSI_QUOTES);
	ok(normal && ansi && normal != ansi, "MySQL lexical context is part of the cache key");
	ok(mysql_function_lexical_mode(" strict_trans_tables, ANSI, NO_BACKSLASH_ESCAPES ", false) ==
		(QF_ANSI_QUOTES | QF_NO_BACKSLASH_ESCAPES) && mysql_function_lexical_mode(nullptr, true) == QF_NO_BACKSLASH_ESCAPES,
		"MySQL lexical mode snapshots recognize aliases and escape settings");
	const auto pg_normal = pg("SELECT 1", 0);
	const auto pg_legacy = pg("SELECT 1", QF_PG_NONSTANDARD_STRINGS);
	ok(pg_normal && pg_legacy && pg_normal != pg_legacy && pgsql_function_lexical_mode("off") == QF_PG_NONSTANDARD_STRINGS,
		"PostgreSQL lexical context is part of the cache key");
	query_function_cache<true>().configure(2, 8);
	ok(mysql("SELECT f(1)") != mysql("SELECT f(1)"), "oversized SQL is analyzed without caching");
	query_function_cache<false>().configure(0, 128);
	ok(pg("SELECT f(1)") != pg("SELECT f(1)"), "a disabled cache still returns function analysis");
	const std::string large(1024 * 1024 + 1, ' ');
	const auto limited = parsersql_query_functions_mysql(large.data(), large.size(), 0);
	ok(limited && !limited->complete, "input beyond the worker analysis budget is incomplete");
	const std::string embedded("SELECT f()\0SELECT g()", 21);
	const auto invalid = parsersql_query_functions_pgsql(embedded.data(), embedded.size(), 0);
	ok(invalid && !invalid->complete, "embedded NUL cannot certify complete analysis");
	query_function_cache<true>().configure(0, 0);
}
#endif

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

#ifdef PROXYSQL31
static void test_prepared_facts() {
	MYSQL* mysql = mysql_init(nullptr);
	if (!mysql) BAIL_OUT("mysql_init failed");
	MYSQL_STMT* handle = mysql_stmt_init(mysql);
	if (!handle) {
		mysql_close(mysql);
		BAIL_OUT("mysql_stmt_init failed");
	}
	char user[] = "test", db[] = "test", sql[] = "SELECT GET_LOCK(?,?)";
	MySQL_STMT_Global_info stmt(1, user, db, sql, strlen(sql), nullptr, handle, 1);
	stmt.set_digest(sql, 1, MYSQL_COM_QUERY_SELECT);
	MySQL_Connection conn;
	// Use a conflicting cache value so a successful check proves the
	// prepared execution path uses the statement's facts instead.
	mysql_query_classification_cache().configure(1, 2048);
	mysql_query_classification_cache().get_text(QC_CONNECTION_FACTS, sql, 0, [] { return 0u; });
	conn.ProcessQueryAndSetStatusFlags(stmt.digest_text, false, stmt.digest_facts);
	ok(conn.get_status(STATUS_MYSQL_CONNECTION_GET_LOCK), "MySQL prepared statement uses stored lock facts");
	stmt.set_digest("SELECT ?", 2, MYSQL_COM_QUERY_SELECT);
	ok(strcmp(stmt.digest_text, sql) == 0 && stmt.digest == 1, "MySQL published statement digest stays immutable");
	mysql_query_classification_cache().configure(4096, 2048);
	mysql_stmt_close(handle);
	mysql_close(mysql);

	const char* pgsql = "SELECT pg_advisory_xact_lock(?)";
	PgSQL_STMT_Global_info pgstmt(1, user, db, pgsql, strlen(pgsql), Parse_Param_Types{}, nullptr, 1, PgSQL_Parse_Settings{});
	pgstmt.set_digest(pgsql, 1, PGSQL_QUERY_SELECT);
	PgSQL_Connection pgconn(false);
	pgconn.native_mode = true;
	pgsql_query_classification_cache().configure(1, 2048);
	pgsql_query_classification_cache().get_text(QC_CONNECTION_FACTS, pgsql, 0, [] { return 0u; });
	pgconn.set_ready_for_query_status('I');
	pgconn.ProcessQueryAndSetStatusFlags(pgstmt.digest_text, -1, pgstmt.digest_facts);
	ok(!pgconn.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_XACT_LOCK), "PostgreSQL prepared lock facts respect idle transaction state");
	pgconn.set_ready_for_query_status('T');
	pgconn.ProcessQueryAndSetStatusFlags(pgstmt.digest_text, -1, pgstmt.digest_facts);
	ok(pgconn.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_XACT_LOCK), "PostgreSQL prepared execution uses stored lock facts");
	pgconn.set_ready_for_query_status('I');
	pgconn.ProcessQueryAndSetStatusFlags(pgstmt.digest_text, -1, pgstmt.digest_facts);
	ok(!pgconn.get_status(STATUS_PGSQL_CONNECTION_ADVISORY_XACT_LOCK), "PostgreSQL prepared execution clears expired transaction lock");
	pgsql_query_classification_cache().configure(4096, 2048);
}
#endif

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
	const size_t classification = sizeof(Query_Classification_Cache);
	const size_t digest = sizeof(Query_Digest_Cache<QUERY_DIGEST_BUF>);
	ok(classification <= 4 * sizeof(void*) && digest <= 4 * sizeof(void*),
		"the caches keep their entries out of thread-local storage: %zu and %zu bytes, at most %zu and %zu expected",
		classification, digest, 4 * sizeof(void*), 4 * sizeof(void*));

	// Every user of the caches is loaded in this process (see the cases above). 64 KiB is the
	// smallest stack ProxySQL asks for (the threads that wait for a child process).
	const size_t smallest_stack = 64 * 1024;
#ifdef __linux__
	size_t tls = 0;
	dl_iterate_phdr(proxysql_tls_size, &tls);
	ok(tls > 0, "static TLS size measured: %zu bytes", tls);
#endif
	pthread_attr_t attr;
	const int init_rc = pthread_attr_init(&attr);
	if (init_rc != 0) BAIL_OUT("pthread_attr_init failed: %s", strerror(init_rc));
	const int stack_rc = pthread_attr_setstacksize(&attr, smallest_stack);
	pthread_t thread;
	bool ran = false;
	const int rc = stack_rc == 0 ? pthread_create(&thread, &attr, thread_ran, &ran) : stack_rc;
	if (rc == 0) pthread_join(thread, nullptr);
	pthread_attr_destroy(&attr);
	ok(rc == 0 && ran, "a thread with a 64 KiB stack can be created: pthread_create() returned %d (%s), 0 expected",
		rc, strerror(rc));
}

int main() {
	int tests = 59;
#ifdef PROXYSQL31
	tests += 31 + 16 + 17;
#endif
#ifndef __linux__
	--tests;
#endif
	plan(tests);
	if (test_init_minimal() != 0 || test_init_query_processor() != 0) return EXIT_FAILURE;
	test_cache();
#ifdef PROXYSQL31
	GloMyLogger = new MySQL_Logger();
	GloPgSQL_Logger = new PgSQL_Logger();
	// Run refreshes and synthetic cache lookups in their own worker TLS.
	std::thread mysql_worker([] {
		test_variables<MySQL_Thread, MySQL_Threads_Handler, true>(GloMTH, "MySQL", mysql_query_classification_cache());
	});
	mysql_worker.join();
	std::thread pgsql_worker([] {
		test_variables<PgSQL_Thread, PgSQL_Threads_Handler, false>(GloPTH, "PostgreSQL", pgsql_query_classification_cache());
	});
	pgsql_worker.join();
	delete GloPgSQL_Logger; GloPgSQL_Logger = nullptr;
	delete GloMyLogger; GloMyLogger = nullptr;
#endif // PROXYSQL31
	test_commands();
	test_connection_flags();
#ifdef PROXYSQL31
	test_prepared_facts();
	test_function_analysis();
#endif
	test_raw_fallback();
	test_thread_local_storage();
	test_cleanup_query_processor();
	test_cleanup_minimal();
	return exit_status();
}
