/**
 * @file query_cache_unit-t.cpp
 * @brief Unit tests for MySQL_Query_Cache and PgSQL_Query_Cache.
 *
 * Tests the query cache subsystem in isolation without a running
 * ProxySQL instance. Covers:
 *   - Basic set/get cycle (PgSQL — simpler API for core logic testing)
 *   - Cache miss on nonexistent key
 *   - Cache replacement (same key, new value)
 *   - TTL expiration (hard TTL)
 *   - flush() clears all entries
 *   - purgeHash() eviction under memory pressure
 *   - Global stats counter accuracy
 *   - Memory tracking via get_data_size_total()
 *   - Multiple entries across hash buckets
 *   - A replaced entry: the purge keeps the entry that replaced it
 *   - A cache size of 0 stores nothing
 *   - Reported memory and entries, also after flush()
 *
 * PgSQL_Query_Cache is used for most tests because its set()/get()
 * API is simpler (no MySQL protocol parsing). The underlying
 * Query_Cache<T> template logic is identical for both protocols.
 *
 * @note MySQL_Query_Cache::set() requires valid MySQL protocol result
 *       sets (it parses packet boundaries), so MySQL-specific tests
 *       are limited to construction/flush.
 *
 * @see Phase 2.3 of the Unit Testing Framework (GitHub issue #5475)
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "proxysql.h"
#include "MySQL_Query_Cache.h"
#include "PgSQL_Query_Cache.h"
#include <prometheus/registry.h>

#include <cstring>
#include <cstdlib>

// Extern declarations for Glo* pointers (defined in test_globals.cpp)
extern MySQL_Query_Cache *GloMyQC;
extern PgSQL_Query_Cache *GloPgQC;

/**
 * @brief Helper to get the current monotonic time in milliseconds.
 */
static uint64_t now_ms() {
	return monotonic_time() / 1000;
}

static unsigned char *dup_value(const char *text) {
	return reinterpret_cast<unsigned char *>(strdup(text));
}

static uint32_t value_len(const char *text) {
	return static_cast<uint32_t>(strlen(text) + 1);
}

static unsigned char *dup_fill(size_t len, char ch) {
	unsigned char *buf = static_cast<unsigned char *>(malloc(len + 1));
	memset(buf, ch, len);
	buf[len] = '\0';
	return buf;
}

// ============================================================================
// 1. PgSQL Query Cache: Basic set/get
// ============================================================================

/**
 * @brief Test basic set + get cycle with PgSQL cache.
 *
 * Stores a value with a 10-second TTL and retrieves it immediately.
 * Verifies the returned shared_ptr points to the correct data.
 */
static void test_pgsql_set_get() {
	uint64_t user_hash = 12345;
	const unsigned char *key = (const unsigned char *)"SELECT 1";
	uint32_t kl = 8;

	// Create a value buffer — the cache takes ownership of the pointer
	unsigned char *value = dup_value("result_data_001");
	uint32_t vl = value_len("result_data_001");

	uint64_t t = now_ms();
	uint64_t expire = t + 10000;  // 10 seconds from now

	bool set_ok = GloPgQC->set(user_hash, key, kl, value, vl,
		t, t, expire);
	ok(set_ok == true, "PgSQL QC: set() returns true");

	// Get with same key and user_hash
	auto entry = GloPgQC->get(user_hash, key, kl, now_ms(), 10000);
	ok(entry != nullptr, "PgSQL QC: get() returns non-null for cached entry");

	if (entry != nullptr) {
		ok(entry->length == value_len("result_data_001"), "PgSQL QC: retrieved entry has correct length");
		ok(memcmp(entry->value, "result_data_001", value_len("result_data_001")) == 0,
			"PgSQL QC: retrieved entry has correct value");
	} else {
		ok(0, "PgSQL QC: retrieved entry has correct length (skipped)");
		ok(0, "PgSQL QC: retrieved entry has correct value (skipped)");
	}
}

/**
 * @brief Test cache miss — get() on nonexistent key returns nullptr.
 */
static void test_pgsql_cache_miss() {
	uint64_t user_hash = 99999;
	const unsigned char *key = (const unsigned char *)"SELECT nonexistent";
	uint32_t kl = 18;

	auto entry = GloPgQC->get(user_hash, key, kl, now_ms(), 10000);
	ok(entry == nullptr, "PgSQL QC: get() returns null for nonexistent key");
}

/**
 * @brief Test that different user_hash values produce cache misses
 *        even for the same key bytes.
 */
static void test_pgsql_user_hash_isolation() {
	const unsigned char *key = (const unsigned char *)"SELECT shared";
	uint32_t kl = 13;
	uint64_t t = now_ms();

	unsigned char *val1 = dup_value("user_A");
	GloPgQC->set(100, key, kl, val1, value_len("user_A"), t, t, t + 10000);

	// Same key but different user_hash — should miss
	auto entry = GloPgQC->get(200, key, kl, now_ms(), 10000);
	ok(entry == nullptr,
		"PgSQL QC: different user_hash produces cache miss for same key");

	// Same user_hash — should hit
	auto entry2 = GloPgQC->get(100, key, kl, now_ms(), 10000);
	ok(entry2 != nullptr,
		"PgSQL QC: same user_hash produces cache hit");
}

// ============================================================================
// 2. Cache replacement
// ============================================================================

/**
 * @brief Test that set() with the same key replaces the cached value.
 */
static void test_pgsql_replace() {
	uint64_t user_hash = 20000;
	const unsigned char *key = (const unsigned char *)"SELECT replace_me";
	uint32_t kl = 17;
	uint64_t t = now_ms();

	unsigned char *val1 = dup_value("old_v");
	GloPgQC->set(user_hash, key, kl, val1, value_len("old_v"), t, t, t + 10000);

	unsigned char *val2 = dup_value("new_v");
	GloPgQC->set(user_hash, key, kl, val2, value_len("new_v"), t, t, t + 10000);

	auto entry = GloPgQC->get(user_hash, key, kl, now_ms(), 10000);
	ok(entry != nullptr, "PgSQL QC: get() after replace returns non-null");
	if (entry != nullptr) {
		ok(memcmp(entry->value, "new_v", value_len("new_v")) == 0,
			"PgSQL QC: replaced entry has new value");
	} else {
		ok(0, "PgSQL QC: replaced entry has new value (skipped)");
	}
}

// ============================================================================
// 3. TTL expiration
// ============================================================================

/**
 * @brief Test that entries are not returned after their hard TTL expires.
 *
 * Sets an entry with expire_ms in the past, then verifies get()
 * returns nullptr.
 */
static void test_pgsql_ttl_expired() {
	uint64_t user_hash = 30000;
	const unsigned char *key = (const unsigned char *)"SELECT expired";
	uint32_t kl = 14;
	uint64_t t = now_ms();

	// Create entry that expires 1ms before "now"
	unsigned char *val = dup_value("old!");
	GloPgQC->set(user_hash, key, kl, val, value_len("old!"),
		t - 5000,     // created 5 seconds ago
		t - 5000,     // curtime when set
		t - 1);       // expired 1ms ago

	auto entry = GloPgQC->get(user_hash, key, kl, now_ms(), 10000);
	ok(entry == nullptr,
		"PgSQL QC: get() returns null for expired entry (hard TTL)");
}

/**
 * @brief Test that entries are not returned after the soft TTL
 *        (cache_ttl parameter to get()) is exceeded.
 */
static void test_pgsql_soft_ttl() {
	uint64_t user_hash = 31000;
	const unsigned char *key = (const unsigned char *)"SELECT soft_ttl";
	uint32_t kl = 15;
	uint64_t t = now_ms();

	unsigned char *val = dup_value("soft");
	// Hard TTL far in the future, but created 5 seconds ago
	GloPgQC->set(user_hash, key, kl, val, value_len("soft"),
		t - 5000,     // created 5 seconds ago
		t - 5000,
		t + 60000);   // hard TTL 60s from now

	// Get with cache_ttl=2000ms — entry was created 5s ago, so
	// create_ms + cache_ttl < now → soft TTL exceeded
	auto entry = GloPgQC->get(user_hash, key, kl, now_ms(), 2000);
	ok(entry == nullptr,
		"PgSQL QC: get() returns null when soft TTL exceeded");
}

// ============================================================================
// 4. flush()
// ============================================================================

/**
 * @brief Test that flush() removes all entries and returns correct count.
 */
static void test_pgsql_flush() {
	// Ensure clean state before test
	GloPgQC->flush();

	// Add several entries
	uint64_t t = now_ms();
	for (int i = 0; i < 10; i++) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT flush_%d", i);
		unsigned char *val = dup_value("data");
		GloPgQC->set(40000 + i,
			(const unsigned char *)keybuf, strlen(keybuf),
			val, value_len("data"), t, t, t + 60000);
	}

	uint64_t flushed = GloPgQC->flush();
	ok(flushed == 10,
		"PgSQL QC: flush() returns exactly 10");

	// Verify entries are gone
	auto entry = GloPgQC->get(40000,
		(const unsigned char *)"SELECT flush_0", 14, now_ms(), 60000);
	ok(entry == nullptr,
		"PgSQL QC: entries gone after flush()");
}

// ============================================================================
// 5. Memory tracking
// ============================================================================

/**
 * @brief Helper to extract a named stat value from SQL3_getStats().
 * @return The stat value as uint64_t, or 0 if not found.
 */
static uint64_t get_qc_stat(PgSQL_Query_Cache *qc, const char *name) {
	SQLite3_result *result = qc->SQL3_getStats();
	if (result == nullptr) {
		return 0;
	}
	uint64_t val = 0;
	for (auto it = result->rows.begin(); it != result->rows.end(); it++) {
		if (strcmp((*it)->fields[0], name) == 0) {
			val = strtoull((*it)->fields[1], nullptr, 10);
			break;
		}
	}
	delete result;
	return val;
}

/**
 * @brief Test that set() stores data retrievable by get(), and
 *        flush() makes it unretrievable.
 */
static void test_pgsql_set_flush_cycle() {
	GloPgQC->flush();

	uint64_t t = now_ms();
	unsigned char *val = dup_fill(1024, 'A');
	GloPgQC->set(50000,
		(const unsigned char *)"SELECT cycle_test", 17,
		val, 1024, t, t, t + 60000);

	auto entry = GloPgQC->get(50000,
		(const unsigned char *)"SELECT cycle_test", 17, now_ms(), 60000);
	ok(entry != nullptr,
		"PgSQL QC: entry retrievable after set()");

	GloPgQC->flush();
	auto entry2 = GloPgQC->get(50000,
		(const unsigned char *)"SELECT cycle_test", 17, now_ms(), 60000);
	ok(entry2 == nullptr,
		"PgSQL QC: entry unretrievable after flush()");
}

// ============================================================================
// 6. Stats counters
// ============================================================================

/**
 * @brief Test that stats counters increment correctly.
 *
 * Uses SQL3_getStats() to read counter values before and after
 * set/get operations.
 */
static void test_stats_counters() {
	uint64_t set_before = get_qc_stat(GloPgQC, "Query_Cache_count_SET");
	uint64_t get_before = get_qc_stat(GloPgQC, "Query_Cache_count_GET");

	uint64_t t = now_ms();
	unsigned char *val = dup_value("countval");
	GloPgQC->set(60000,
		(const unsigned char *)"SELECT counter", 14,
		val, value_len("countval"), t, t, t + 60000);

	uint64_t set_after = get_qc_stat(GloPgQC, "Query_Cache_count_SET");
	ok(set_after > set_before,
		"PgSQL QC: SET counter increments after set()");

	// Trigger a get (hit)
	GloPgQC->get(60000,
		(const unsigned char *)"SELECT counter", 14, now_ms(), 60000);

	uint64_t get_after = get_qc_stat(GloPgQC, "Query_Cache_count_GET");
	ok(get_after > get_before,
		"PgSQL QC: GET counter increments after get()");
}

// ============================================================================
// 7. SQL3_getStats()
// ============================================================================

/**
 * @brief Test that SQL3_getStats() returns a valid result set.
 */
static void test_sql3_get_stats() {
	SQLite3_result *result = GloPgQC->SQL3_getStats();
	ok(result != nullptr, "PgSQL QC: SQL3_getStats() returns non-null");

	if (result != nullptr) {
		ok(result->columns == 2,
			"PgSQL QC: SQL3_getStats() has 2 columns");
		ok(result->rows_count > 0,
			"PgSQL QC: SQL3_getStats() has rows");
		delete result;
	} else {
		ok(0, "PgSQL QC: SQL3_getStats() has 2 columns (skipped)");
		ok(0, "PgSQL QC: SQL3_getStats() has rows (skipped)");
	}
}

// ============================================================================
// 8. MySQL Query Cache: Construction and flush
// ============================================================================

/**
 * @brief Test MySQL_Query_Cache construction and basic flush.
 *
 * MySQL set() requires valid protocol data so we only test
 * construction and flush here.
 */
static void test_mysql_construction_and_flush() {
	ok(GloMyQC != nullptr,
		"MySQL QC: GloMyQC is initialized");

	// First flush clears any residual entries
	GloMyQC->flush();
	// Second flush on empty cache should return 0
	uint64_t flushed = GloMyQC->flush();
	ok(flushed == 0,
		"MySQL QC: flush() on empty cache returns 0");

	SQLite3_result *result = GloMyQC->SQL3_getStats();
	ok(result != nullptr,
		"MySQL QC: SQL3_getStats() returns non-null");
	if (result != nullptr) {
		delete result;
	}
	GloMyQC->flush();
}

// ============================================================================
// 9. purgeHash() eviction
// ============================================================================

/**
 * @brief Test that purgeHash() removes expired entries.
 *
 * Creates entries with already-expired TTLs, then calls purgeHash()
 * and verifies they are evicted.
 */
static void test_pgsql_purge_expired() {
	GloPgQC->flush();
	uint64_t t = now_ms();

	// Add entries that are already expired
	for (int i = 0; i < 5; i++) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT purge_%d", i);
		unsigned char *val = dup_fill(64, 'X');
		GloPgQC->set(70000 + i,
			(const unsigned char *)keybuf, strlen(keybuf),
			val, 64,
			t - 10000,    // created 10s ago
			t - 10000,
			t - 1);       // expired 1ms ago
	}

	// Add one entry that is NOT expired
	unsigned char *live_val = dup_fill(64, 'L');
	GloPgQC->set(70099,
		(const unsigned char *)"SELECT live", 11,
		live_val, 64, t, t, t + 60000);

	// purgeHash with small max_memory to force eviction logic to run.
	// The threshold is 3% minimum, so use a size smaller than total
	// cached data to ensure the purge path executes.
	GloPgQC->purgeHash(1);

	// Live entry should still be accessible
	auto entry = GloPgQC->get(70099,
		(const unsigned char *)"SELECT live", 11, now_ms(), 60000);
	ok(entry != nullptr,
		"PgSQL QC: live entry survives purgeHash()");

	GloPgQC->flush();
}

// ============================================================================
// 10. Multiple entries across hash buckets
// ============================================================================

/**
 * @brief Test storing and retrieving many entries.
 *
 * Verifies that bulk inserts with unique keys are all retrievable
 * and that flush correctly reports the total count.
 */
static void test_pgsql_many_entries() {
	GloPgQC->flush();
	uint64_t t = now_ms();
	const int N = 100;

	// Insert N entries with unique keys
	for (int i = 0; i < N; i++) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT many_%04d", i);
		char valbuf[8];
		snprintf(valbuf, sizeof(valbuf), "val%04d", i);
		unsigned char *val = dup_value(valbuf);
		GloPgQC->set(80000,
			(const unsigned char *)keybuf, strlen(keybuf),
			val, value_len(valbuf), t, t, t + 60000);
	}

	// Verify a sample of entries are retrievable
	int hits = 0;
	for (int i = 0; i < N; i += 10) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT many_%04d", i);
		auto entry = GloPgQC->get(80000,
			(const unsigned char *)keybuf, strlen(keybuf),
			now_ms(), 60000);
		if (entry != nullptr) {
			hits++;
		}
	}
	ok(hits == 10,
		"PgSQL QC: all sampled entries retrievable from 100 inserts");

	uint64_t flushed = GloPgQC->flush();
	ok(flushed >= (uint64_t)N,
		"PgSQL QC: flush() returns count >= N after bulk insert");
}

// ============================================================================
// 11. Purge after a replace
// ============================================================================

static bool holds_value(const std::shared_ptr<PgSQL_QC_entry_t>& entry, const char *text) {
	return entry != nullptr && entry->length == value_len(text) && memcmp(entry->value, text, value_len(text)) == 0;
}

/**
 * @brief An entry that replaced an older one is still served after the purge
 *        dropped the older one.
 *
 * replace() leaves the replaced entry in the table, marked to be dropped. The
 * purge must drop only that entry: the key now belongs to the newer one.
 *
 * @param max_memory_pct_of_used 0 runs the purge in its "cache is full" mode,
 *        any other value sizes the cache so that the plain mode runs.
 */
static void test_pgsql_purge_after_replace(unsigned int max_memory_pct_of_used, const char *mode) {
	GloPgQC->flush();
	uint64_t t = now_ms();
	const unsigned char *key = (const unsigned char *)"SELECT refreshed";
	const uint32_t kl = 16;

	for (int i = 0; i < 5; i++) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT other_%d", i);
		GloPgQC->set(90000, (const unsigned char *)keybuf, strlen(keybuf),
			dup_value("other"), value_len("other"), t, t, t + 60000);
	}
	GloPgQC->set(90000, key, kl, dup_value("first"), value_len("first"), t, t, t + 60000);
	GloPgQC->set(90000, key, kl, dup_value("second"), value_len("second"), t, t, t + 60000);

	const uint64_t purged_before = get_qc_stat(GloPgQC, "Query_Cache_Purged");
	const uint64_t used = get_qc_stat(GloPgQC, "Query_Cache_Memory_bytes");
	GloPgQC->purgeHash(max_memory_pct_of_used ? used * 100 / max_memory_pct_of_used : 1);

	ok(get_qc_stat(GloPgQC, "Query_Cache_Purged") == purged_before + 1,
		"PgSQL QC: %s purge drops the replaced entry and nothing else", mode);
	ok(holds_value(GloPgQC->get(90000, key, kl, now_ms(), 60000), "second"),
		"PgSQL QC: the entry that replaced it is still served after a %s purge", mode);
	ok(get_qc_stat(GloPgQC, "Query_Cache_Entries") == 6,
		"PgSQL QC: 6 entries left after a %s purge", mode);

	GloPgQC->flush();
}

// ============================================================================
// 12. Cache size 0
// ============================================================================

/**
 * @brief With a cache size of 0 nothing is stored: no entry, no counter moves.
 */
static void test_size_zero_stores_nothing() {
	GloPgQC->flush();
	GloMyQC->flush();
	uint64_t t = now_ms();
	const unsigned char *key = (const unsigned char *)"SELECT size_zero";
	const uint32_t kl = 16;

	const int pgsql_saved = pgsql_thread___query_cache_size_MB;
	const int mysql_saved = mysql_thread___query_cache_size_MB;
	pgsql_thread___query_cache_size_MB = 0;
	mysql_thread___query_cache_size_MB = 0;

	const uint64_t set_before = get_qc_stat(GloPgQC, "Query_Cache_count_SET");
	const uint64_t in_before = get_qc_stat(GloPgQC, "Query_Cache_bytes_IN");
	const bool stored = GloPgQC->set(91000, key, kl, dup_value("zero"), value_len("zero"), t, t, t + 60000);
	ok(stored == false, "PgSQL QC: set() returns false with a cache size of 0");
	ok(GloPgQC->get(91000, key, kl, now_ms(), 60000) == nullptr,
		"PgSQL QC: nothing is served with a cache size of 0");
	ok(get_qc_stat(GloPgQC, "Query_Cache_Entries") == 0 && get_qc_stat(GloPgQC, "Query_Cache_Memory_bytes") == 0,
		"PgSQL QC: no entry and no memory in use with a cache size of 0");
	ok(get_qc_stat(GloPgQC, "Query_Cache_count_SET") == set_before && get_qc_stat(GloPgQC, "Query_Cache_bytes_IN") == in_before,
		"PgSQL QC: SET and bytes_IN counters do not move with a cache size of 0");

	// MySQL refuses before it looks at the value, so any bytes will do here.
	const bool mysql_stored = GloMyQC->set(91000, key, kl, dup_value("zero"), value_len("zero"),
		t, t, t + 60000, false, 1);
	ok(mysql_stored == false && GloMyQC->flush() == 0, "MySQL QC: set() stores nothing with a cache size of 0");

	pgsql_thread___query_cache_size_MB = pgsql_saved;
	mysql_thread___query_cache_size_MB = mysql_saved;

	ok(GloPgQC->set(91000, key, kl, dup_value("zero"), value_len("zero"), t, t, t + 60000) == true
		&& holds_value(GloPgQC->get(91000, key, kl, now_ms(), 60000), "zero"),
		"PgSQL QC: the same entry is stored and served once the size is not 0");

	// Entries stored before the size became 0 do not stay until their TTL:
	// the purge drops them, all with the same access time and none expired.
	for (int i = 0; i < 5; i++) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT size_zero_%d", i);
		GloPgQC->set(91000, (const unsigned char *)keybuf, strlen(keybuf),
			dup_value("kept"), value_len("kept"), t, t, t + 60000);
	}
	const uint64_t purged_before = get_qc_stat(GloPgQC, "Query_Cache_Purged");
	GloPgQC->purgeHash(0);
	ok(get_qc_stat(GloPgQC, "Query_Cache_Purged") == purged_before + 6,
		"PgSQL QC: a purge with a cache size of 0 drops all 6 stored entries");
	ok(GloPgQC->get(91000, key, kl, now_ms(), 60000) == nullptr,
		"PgSQL QC: an entry stored before the size became 0 is no longer served");
	ok(get_qc_stat(GloPgQC, "Query_Cache_Entries") == 0 && get_qc_stat(GloPgQC, "Query_Cache_Memory_bytes") == 0,
		"PgSQL QC: no entry and no memory in use after a purge with a cache size of 0");

	GloPgQC->flush();
}

// ============================================================================
// 13. Memory accounting
// ============================================================================

/**
 * @brief The reported memory is the stored values plus one overhead per entry,
 *        and flush() gives all of it back.
 */
static void test_pgsql_memory_accounting() {
	GloPgQC->flush();
	ok(get_qc_stat(GloPgQC, "Query_Cache_Entries") == 0 && get_qc_stat(GloPgQC, "Query_Cache_Memory_bytes") == 0,
		"PgSQL QC: no entry and no memory reported after flush()");

	uint64_t t = now_ms();
	const uint64_t N = 10;
	const uint64_t value_size = 64;
	for (uint64_t i = 0; i < N; i++) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT accounting_%lu", (unsigned long)i);
		GloPgQC->set(92000, (const unsigned char *)keybuf, strlen(keybuf),
			dup_fill(value_size, 'M'), value_size, t, t, t + 60000);
	}

	// The same per-entry overhead Query_Cache charges: the entry, two pointers
	// and two 64-bit integers.
	const uint64_t per_entry = sizeof(PgSQL_QC_entry_t) + sizeof(void *) * 2 + sizeof(uint64_t) * 2;
	const uint64_t reported = get_qc_stat(GloPgQC, "Query_Cache_Memory_bytes");
	ok(get_qc_stat(GloPgQC, "Query_Cache_Entries") == N, "PgSQL QC: %lu entries reported", (unsigned long)N);
	ok(reported == N * (value_size + per_entry),
		"PgSQL QC: memory is values plus one overhead per entry. Expected: %lu, Actual: %lu",
		(unsigned long)(N * (value_size + per_entry)), (unsigned long)reported);

	ok(GloPgQC->flush() == N, "PgSQL QC: flush() returns %lu", (unsigned long)N);
	ok(get_qc_stat(GloPgQC, "Query_Cache_Entries") == 0 && get_qc_stat(GloPgQC, "Query_Cache_Memory_bytes") == 0,
		"PgSQL QC: flush() gives back every entry and all the memory. Entries: %lu, Memory: %lu",
		(unsigned long)get_qc_stat(GloPgQC, "Query_Cache_Entries"),
		(unsigned long)get_qc_stat(GloPgQC, "Query_Cache_Memory_bytes"));
}

/**
 * @brief Value and type of proxysql_query_cache_entries_total{protocol="pgsql"} in the registry.
 * @return false when the metric is not there.
 */
static bool pgsql_entries_metric(prometheus::MetricType &type, double &value) {
	for (const prometheus::MetricFamily &family : GloVars.prometheus_registry->Collect()) {
		if (family.name != "proxysql_query_cache_entries_total") continue;
		for (const prometheus::ClientMetric &metric : family.metric) {
			for (const prometheus::ClientMetric::Label &label : metric.label) {
				if (label.name == "protocol" && label.value == "pgsql") {
					type = family.type;
					value = (family.type == prometheus::MetricType::Gauge) ? metric.gauge.value : metric.counter.value;
					return true;
				}
			}
		}
	}
	return false;
}

/**
 * @brief The exported number of entries follows the cache down as well as up.
 * @details It was a counter, which ignores a lower value: after a purge or a flush it kept
 *          reporting the highest number of entries the cache had ever held.
 */
static void test_pgsql_entries_metric_follows_the_cache() {
	GloPgQC->flush();
	uint64_t t = now_ms();
	const uint64_t N = 7;
	for (uint64_t i = 0; i < N; i++) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT metric_%lu", (unsigned long)i);
		GloPgQC->set(93000, (const unsigned char *)keybuf, strlen(keybuf), dup_fill(16, 'G'), 16, t, t, t + 60000);
	}
	prometheus::MetricType type = prometheus::MetricType::Untyped;
	double value = -1;
	GloPgQC->p_update_metrics();
	const bool found = pgsql_entries_metric(type, value);
	ok(found && type == prometheus::MetricType::Gauge,
		"PgSQL QC: proxysql_query_cache_entries_total is exported as a gauge (found: %d, type: %d)", found, (int)type);
	ok(value == (double)N, "PgSQL QC: the metric reports the stored entries. Expected: %lu, Actual: %.0f", (unsigned long)N, value);

	GloPgQC->flush();
	GloPgQC->p_update_metrics();
	value = -1;
	pgsql_entries_metric(type, value);
	ok(value == 0, "PgSQL QC: the metric goes back to 0 after flush(). Actual: %.0f", value);

	// A cache that is destroyed (PROXYSQL STOP) stores nothing, and nothing updates its
	// gauge afterwards: it must not keep the last value.
	PgSQL_Query_Cache *stopped = new PgSQL_Query_Cache();
	const uint64_t M = 3;
	for (uint64_t i = 0; i < M; i++) {
		char keybuf[32];
		snprintf(keybuf, sizeof(keybuf), "SELECT stopped_%lu", (unsigned long)i);
		stopped->set(93001, (const unsigned char *)keybuf, strlen(keybuf), dup_fill(16, 'S'), 16, t, t, t + 60000);
	}
	stopped->p_update_metrics();
	value = -1;
	pgsql_entries_metric(type, value);
	ok(value == (double)M, "PgSQL QC: the metric reports the entries of a second cache. Expected: %lu, Actual: %.0f", (unsigned long)M, value);
	delete stopped;
	value = -1;
	pgsql_entries_metric(type, value);
	ok(value == 0, "PgSQL QC: the metric is 0 once the cache is destroyed. Actual: %.0f", value);
}

// ============================================================================
// Main
// ============================================================================

int main() {
	plan(51);

	test_init_minimal();
	test_init_query_cache();

	// PgSQL cache tests (exercises Query_Cache<T> template logic)
	test_pgsql_set_get();               // 4 tests
	test_pgsql_cache_miss();            // 1 test
	test_pgsql_user_hash_isolation();   // 2 tests
	test_pgsql_replace();               // 2 tests
	test_pgsql_ttl_expired();           // 1 test
	test_pgsql_soft_ttl();              // 1 test
	test_pgsql_flush();                 // 2 tests
	test_pgsql_set_flush_cycle();        // 2 tests
	test_stats_counters();              // 2 tests
	test_sql3_get_stats();              // 3 tests
	test_mysql_construction_and_flush();// 3 tests
	test_pgsql_purge_expired();         // 1 test
	test_pgsql_many_entries();          // 2 tests
	test_pgsql_purge_after_replace(0, "full-cache");  // 3 tests
	test_pgsql_purge_after_replace(10, "plain");      // 3 tests
	test_size_zero_stores_nothing();    // 9 tests
	test_pgsql_memory_accounting();     // 5 tests
	test_pgsql_entries_metric_follows_the_cache(); // 5 tests
	// 4+1+2+2+1+1+2+2+2+3+3+1+2 + 3+3+9+5 + 5 = 51

	test_cleanup_query_cache();
	test_cleanup_minimal();

	return exit_status();
}
