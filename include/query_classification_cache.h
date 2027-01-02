#ifndef PROXYSQL_QUERY_CLASSIFICATION_CACHE_H
#define PROXYSQL_QUERY_CLASSIFICATION_CACHE_H

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>

#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif

// What ProxySQL derives from a digest text and nothing else. Each field is a pure function
// of the text (and, for the command type, of the parser in use).
enum Query_Classification_Field : unsigned {
	QC_COMMAND = 0,            // command type, for the commands counters and the session
	QC_CONNECTION_FACTS = 1,   // what decides multiplexing: temporary table, lock, user variable...
	QC_DIGEST_SCAN = 2,        // PostgreSQL: pgsql_digest_scan()
	QC_FIELDS = 3
};

#ifdef PROXYSQL31
#include "sql_parser/classification_cache.h"
struct QueryClassificationHash {
    uint64_t operator()(const char* text, size_t length) const { return SpookyHash::Hash64(text, length, 0); }
};
using Query_Classification_Cache = sql_parser::ClassificationCache<QC_FIELDS, QueryClassificationHash>;
#else
// A bounded, worker-local cache of everything derived from a digest text: one entry per
// text, holding all the fields above. The hash only selects a slot; the complete text (and
// the context of a field) must match to reuse a value. No lock on hits or misses.
//
// One query asks for two or three fields, from different places. They find the same entry,
// and after the first of them the others do not hash the text again: the entry used last is
// tried first. The first of them is the query processor, which has the hash already: the slot
// is selected by the 64-bit digest that query_parser_init() computes for the statistics
// when it covers the complete text. Otherwise all users hash the complete text.
//
// A worker configures an exact entry limit and maximum key length. The hash
// index uses open addressing at <= 50% occupancy, so unrelated digests can
// coexist even if their initial buckets collide. Metadata and short keys live
// in contiguous entries; longer keys allocate storage only as needed. When a
// miss reaches the limit, entries below half the mean hit count are evicted,
// survivor counts are reset, and the index is rebuilt without tombstones.
// A size of zero releases the allocation. Tables are allocated on first use
// and live on the heap, outside the process's static thread-local storage.
class Query_Classification_Cache {
public:
	static constexpr uint32_t default_size = 4096;
	static constexpr uint32_t default_key_length = 2048;

private:
#ifdef PROXYSQL31
	// Unlike classification facts, this is a hint from actual executions.
	struct WarningHistory {
		uint32_t context = 0;
		uint32_t seconds = 0;
		uint8_t recent = 0;
	};
#endif
	struct Entry {
#ifdef PROXYSQL31
		WarningHistory warnings;
#endif
		static constexpr size_t inline_key_length = 128;
		uint64_t hash = 0;
		uint64_t hits = 0;
		uint32_t length_plus_one = 0;
		uint32_t valid = 0; // next free entry (index + 1) while unoccupied
		uint32_t value[QC_FIELDS];
		uint32_t context[QC_FIELDS];
		uint32_t allocated_length = 0;
		std::unique_ptr<char[]> long_key;
		char short_key[inline_key_length];

		const char* key(size_t length) const {
			return length <= inline_key_length ? short_key : long_key.get();
		}

		bool set_key(const char* text, size_t length) {
			if (length <= inline_key_length) {
				memcpy(short_key, text, length);
				return true;
			}
			if (allocated_length < length) {
				std::unique_ptr<char[]> next(new (std::nothrow) char[length]);
				if (!next) return false;
				long_key = std::move(next);
				allocated_length = static_cast<uint32_t>(length);
			}
			memcpy(long_key.get(), text, length);
			return true;
		}
	};

	struct Table {
		std::unique_ptr<Entry[]> entries;
		std::unique_ptr<uint32_t[]> buckets; // zero = empty; otherwise entry index + 1
		uint64_t total_hits = 0;
		uint32_t bucket_mask = 0;
		uint32_t count = 0;
		uint32_t next_unused = 0;
		uint32_t free_head = 0;
	};
	std::unique_ptr<Table> table;
	Entry* last = nullptr;
	uint32_t size = default_size;
	uint32_t key_length = default_key_length;
	bool unavailable = false;

	void release() {
		table.reset();
		last = nullptr;
	}

	bool allocate() {
		if (size == 0 || unavailable) return false;
		size_t buckets = 2;
		while (buckets < static_cast<size_t>(size) * 2) buckets <<= 1;
		std::unique_ptr<Table> next(new (std::nothrow) Table);
		if (next) {
			next->entries.reset(new (std::nothrow) Entry[size]);
			next->buckets.reset(new (std::nothrow) uint32_t[buckets]());
		}
		if (!next || !next->entries || !next->buckets) {
			unavailable = true;
			return false;
		}
		next->bucket_mask = static_cast<uint32_t>(buckets - 1);
		table = std::move(next);
		return true;
	}

	static bool matches(const Entry& entry, const char* text, size_t length) {
		return entry.length_plus_one == length + 1 && memcmp(entry.key(length), text, length) == 0;
	}

	uint32_t find_bucket(uint64_t hash, const char* text, size_t length) const {
		uint32_t bucket = hash & table->bucket_mask;
		while (const uint32_t id = table->buckets[bucket]) {
			const Entry& entry = table->entries[id - 1];
			if (entry.hash == hash && matches(entry, text, length)) break;
			bucket = (bucket + 1) & table->bucket_mask;
		}
		return bucket;
	}

	void index_entry(uint32_t id) {
		uint32_t bucket = table->entries[id - 1].hash & table->bucket_mask;
		while (table->buckets[bucket]) bucket = (bucket + 1) & table->bucket_mask;
		table->buckets[bucket] = id;
	}

	// Full tables have no free entries. Round the fractional threshold up
	// so the strict integer comparison implements hits < average / 2.
	// If nobody qualifies, evict up to half of the least-used entries to
	// guarantee space even when all counters are equal (including zero).
	__attribute__((noinline)) void purge() {
		const uint64_t divisor = static_cast<uint64_t>(table->count) * 2;
		const uint64_t threshold = table->total_hits / divisor + (table->total_hits % divisor != 0);
		uint64_t minimum = UINT64_MAX;
		uint32_t victims = 0;
		for (uint32_t i = 0; i < table->next_unused; ++i) {
			const uint64_t hits = table->entries[i].hits;
			if (hits < minimum) minimum = hits;
			victims += hits < threshold;
		}
		const bool fallback = victims == 0;
		uint32_t fallback_limit = (table->count + 1) / 2;
		last = nullptr;
		memset(table->buckets.get(), 0, (static_cast<size_t>(table->bucket_mask) + 1) * sizeof(uint32_t));
		for (uint32_t i = 0; i < table->next_unused; ++i) {
			Entry& entry = table->entries[i];
			const bool evict = fallback ? (entry.hits == minimum && fallback_limit != 0) : entry.hits < threshold;
			entry.hits = 0;
			if (evict) {
				if (fallback) --fallback_limit;
				entry.length_plus_one = 0;
				entry.valid = table->free_head;
				table->free_head = i + 1;
				--table->count;
			} else {
				index_entry(i + 1);
			}
		}
		table->total_hits = 0;
	}

	__attribute__((noinline)) Entry* find_slot(const char* text, size_t length, const uint64_t* known_hash) {
		if (text == nullptr || length > key_length) return nullptr;
		if (!table && !allocate()) return nullptr;
		const uint64_t hash = known_hash != nullptr ? *known_hash : digest_hash(text, length);
		uint32_t bucket = find_bucket(hash, text, length);
		const uint32_t existing = table->buckets[bucket];
		if (existing) {
			last = &table->entries[existing - 1];
			return last;
		}
		if (table->count == size) {
			purge();
			bucket = find_bucket(hash, text, length);
		}
		const uint32_t id = table->free_head ? table->free_head : table->next_unused + 1;
		Entry& entry = table->entries[id - 1];
		if (!entry.set_key(text, length)) return nullptr;
		if (table->free_head) table->free_head = entry.valid;
		else ++table->next_unused;
#ifdef PROXYSQL31
		entry.warnings = {};
#endif
		entry.hash = hash;
		entry.length_plus_one = static_cast<uint32_t>(length) + 1;
		entry.valid = 0;
		entry.hits = 0;
		table->buckets[bucket] = id;
		++table->count;
		last = &entry;
		return last;
	}

	__attribute__((always_inline)) inline Entry* find(const char* text, size_t length, const uint64_t* known_hash) {
		Entry* e = last;
		if (e != nullptr && text != nullptr && matches(*e, text, length)) return e;
		return find_slot(text, length, known_hash);
	}

	template <typename Compute>
	__attribute__((always_inline)) inline uint32_t lookup(Query_Classification_Field field, const char* text, size_t length,
		const uint64_t* known_hash, uint32_t context, Compute&& compute) {
		const uint32_t bit = 1u << field;
		Entry* e = find(text, length, known_hash);
		if (e != nullptr && (e->valid & bit) && e->context[field] == context) {
			++e->hits;
			++table->total_hits;
			return e->value[field];
		}
		const uint32_t value = compute();
		// A nested lookup may have evicted the entry, so locate it again.
		if (e != nullptr && (e = find(text, length, known_hash)) != nullptr) {
			e->value[field] = value;
			e->context[field] = context;
			e->valid |= bit;
		}
		return value;
	}

public:
#ifdef PROXYSQL31
	// Never retain an entry across I/O. It can be evicted or reconfigured.
	bool warning_prediction(const char* digest, uint32_t context, uint32_t seconds, int observed = -1) {
		if (!digest || !size || unavailable) return false;
		auto* entry = find(digest, strnlen(digest, static_cast<size_t>(key_length) + 1), nullptr);
		if (!entry) return false;
		auto& w = entry->warnings;
		if (w.context != context || seconds - w.seconds >= 60) w = {context, seconds, 0};
		if (observed >= 0) {
			w.recent = (w.recent << 1) | (observed != 0);
			w.seconds = seconds;
		}
		return w.recent != 0; // One warning keeps the next eight executions speculative.
	}
#endif
	Query_Classification_Cache() = default;
	Query_Classification_Cache(const Query_Classification_Cache&) = delete;
	Query_Classification_Cache& operator=(const Query_Classification_Cache&) = delete;
	~Query_Classification_Cache() = default;

	// The number of entries (0: no cache) and the longest text kept. New values empty the
	// cache; the next lookup allocates it again. Values that cannot be used are taken as 0:
	// the variables allow far less than these limits.
	void configure(size_t slots, size_t max_key_length) {
		if (slots > (1u << 30) || max_key_length > (1u << 30)) slots = 0;
		if (slots == size && (max_key_length == key_length || slots == 0)) return;
		release();
		size = static_cast<uint32_t>(slots);
		if (slots != 0) key_length = static_cast<uint32_t>(max_key_length);
		unavailable = false;
	}

	// The production callers have NUL-terminated text. Avoid scanning it at
	// all when disabled, and only inspect enough bytes to determine eligibility.
	template <typename Compute>
	uint32_t get_text(Query_Classification_Field field, const char* text, uint32_t context, Compute&& compute) {
		if (size == 0 || unavailable || text == nullptr) return compute();
		const size_t length = strnlen(text, static_cast<size_t>(key_length) + 1);
		if (length > key_length) return compute();
		return lookup(field, text, length, nullptr, context, compute);
	}

	template <typename Compute>
	uint32_t get_digest(Query_Classification_Field field, const char* text, uint64_t hash, size_t hash_length,
		uint32_t context, Compute&& compute) {
		if (size == 0 || unavailable || text == nullptr) return compute();
		const size_t length = strnlen(text, static_cast<size_t>(key_length) + 1);
		if (length > key_length) return compute();
		// The statistics hash covers at most hash_length bytes. Only reuse
		// it if it covers the whole key, as all other cache users do.
		return lookup(field, text, length, length <= hash_length ? &hash : nullptr, context, compute);
	}

	// 'field' of 'text': the cached value if there is one for this 'context', otherwise what
	// compute() returns, which is then kept.
	template <typename Compute>
	uint32_t get(Query_Classification_Field field, const char* text, size_t length, uint32_t context, Compute&& compute) {
		return lookup(field, text, length, nullptr, context, compute);
	}

	// The hash that selects the slot of a text: the one of SQP_par_t::digest.
	static uint64_t digest_hash(const char* text, size_t length) { return SpookyHash::Hash64(text, length, 0); }

	// The same, for a caller that has digest_hash(text, length) at hand. Another value costs
	// speed, not correctness: the text would live in one slot for this caller and in another
	// for the others.
	template <typename Compute>
	uint32_t get(Query_Classification_Field field, const char* text, size_t length, uint64_t hash, uint32_t context,
		Compute&& compute) {
		return lookup(field, text, length, &hash, context, compute);
	}
};

#endif

// The cache of the calling thread, one per protocol module.
inline Query_Classification_Cache& mysql_query_classification_cache() {
	static thread_local Query_Classification_Cache cache;
	return cache;
}

inline Query_Classification_Cache& pgsql_query_classification_cache() {
	static thread_local Query_Classification_Cache cache;
	return cache;
}

#endif
