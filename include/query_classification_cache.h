#ifndef PROXYSQL_QUERY_CLASSIFICATION_CACHE_H
#define PROXYSQL_QUERY_CLASSIFICATION_CACHE_H

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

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

// A bounded, worker-local cache of everything derived from a digest text: one entry per
// text, holding all the fields above. The hash only selects a slot; the complete text (and
// the context of a field) must match to reuse a value. No lock on hits or misses.
//
// One query asks for two or three fields, from different places. They find the same entry,
// and after the first of them the others do not hash the text again: the entry used last is
// tried first. The first of them is the query processor, which has the hash already: the slot
// is selected by the 64-bit digest that query_parser_init() computes for the statistics, so on
// that path the text is not hashed here at all.
//
// The number of slots and the longest text kept are given on every call, from
// mysql-/pgsql-query_classification_cache_size and _key_length. A size of 0 switches the
// cache off; a change of either empties it. The slots are one allocation of
// slots * (key_length + 32) bytes, made by the first lookup of a thread with calloc(): a
// worker that sees few distinct digests touches few of its pages. A thread that never looks
// anything up pays for the object alone, which is why the entries are not part of it: the
// caches are thread_local, and glibc takes the static TLS of the process out of the stack
// of every thread.
class Query_Classification_Cache {
	struct Entry {
		uint32_t length_plus_one;   // 0: empty slot
		uint32_t valid;             // one bit per field
		uint32_t value[QC_FIELDS];
		uint32_t context[QC_FIELDS];
		// followed by key_length bytes of text
	};
	char* entries = nullptr;
	Entry* last = nullptr;
	uint32_t configured_slots = 0;   // as asked for; the table has the next power of two
	uint32_t mask = 0;
	uint32_t key_length = 0;
	uint32_t stride = 0;

	static char* key(Entry* e) { return reinterpret_cast<char*>(e + 1); }

	bool resize(size_t want_slots, size_t want_key_length) {
		free(entries);
		entries = nullptr;
		last = nullptr;
		configured_slots = mask = key_length = stride = 0;
		// The variables allow far less; this only keeps the arithmetic below in range.
		if (want_slots > (1u << 30) || want_key_length > (1u << 30)) return false;
		size_t slots = 1;
		while (slots < want_slots) slots <<= 1;
		const size_t bytes = (sizeof(Entry) + want_key_length + 7) & ~static_cast<size_t>(7);
		entries = static_cast<char*>(calloc(slots, bytes));
		if (entries == nullptr) return false;
		configured_slots = static_cast<uint32_t>(want_slots);
		mask = static_cast<uint32_t>(slots - 1);
		key_length = static_cast<uint32_t>(want_key_length);
		stride = static_cast<uint32_t>(bytes);
		return true;
	}

	// The slot of 'text', made empty if it held another text. nullptr if 'text' is not cached:
	// no text, longer than the key, cache switched off, or no memory. Out of line: a query
	// comes here once, for the first of its fields.
	__attribute__((noinline)) Entry* find_slot(const char* text, size_t length, size_t want_slots, size_t want_key_length,
		const uint64_t* known_hash) {
		if (text == nullptr || want_slots == 0 || length > want_key_length) return nullptr;
		if ((want_slots != configured_slots || want_key_length != key_length) &&
			resize(want_slots, want_key_length) == false) return nullptr;
		const uint32_t stored = static_cast<uint32_t>(length) + 1;
		const uint64_t hash = known_hash != nullptr ? *known_hash : digest_hash(text, length);
		Entry* e = reinterpret_cast<Entry*>(entries + static_cast<size_t>(hash & mask) * stride);
		if (e->length_plus_one != stored || memcmp(key(e), text, length) != 0) {
			memcpy(key(e), text, length);
			e->length_plus_one = stored;
			e->valid = 0;
		}
		last = e;
		return e;
	}

	// The entry of 'text': the one used last if it is that one, under the same settings.
	__attribute__((always_inline)) inline Entry* find(const char* text, size_t length, size_t want_slots, size_t want_key_length,
		const uint64_t* known_hash) {
		Entry* e = last;
		if (e != nullptr && text != nullptr && e->length_plus_one == length + 1 && want_slots == configured_slots &&
			want_key_length == key_length && memcmp(key(e), text, length) == 0) return e;
		return find_slot(text, length, want_slots, want_key_length, known_hash);
	}

	template <typename Compute>
	__attribute__((always_inline)) inline uint32_t lookup(Query_Classification_Field field, const char* text, size_t length,
		const uint64_t* known_hash, uint32_t context, size_t slots, size_t max_key_length, Compute&& compute) {
		const uint32_t bit = 1u << field;
		Entry* e = find(text, length, slots, max_key_length, known_hash);
		if (e != nullptr && (e->valid & bit) && e->context[field] == context) return e->value[field];
		const uint32_t value = compute();
		// compute() may have looked up another text, and taken this slot for it.
		if (e != nullptr && (e = find(text, length, slots, max_key_length, known_hash)) != nullptr) {
			e->value[field] = value;
			e->context[field] = context;
			e->valid |= bit;
		}
		return value;
	}

public:
	Query_Classification_Cache() = default;
	Query_Classification_Cache(const Query_Classification_Cache&) = delete;
	Query_Classification_Cache& operator=(const Query_Classification_Cache&) = delete;
	~Query_Classification_Cache() { free(entries); }

	// 'field' of 'text': the cached value if there is one for this 'context', otherwise what
	// compute() returns, which is then kept.
	template <typename Compute>
	uint32_t get(Query_Classification_Field field, const char* text, size_t length, uint32_t context,
		size_t slots, size_t max_key_length, Compute&& compute) {
		return lookup(field, text, length, nullptr, context, slots, max_key_length, compute);
	}

	// The hash that selects the slot of a text: the one of SQP_par_t::digest.
	static uint64_t digest_hash(const char* text, size_t length) { return SpookyHash::Hash64(text, length, 0); }

	// The same, for a caller that has digest_hash(text, length) at hand. Another value costs
	// speed, not correctness: the text would live in one slot for this caller and in another
	// for the others.
	template <typename Compute>
	uint32_t get(Query_Classification_Field field, const char* text, size_t length, uint64_t hash, uint32_t context,
		size_t slots, size_t max_key_length, Compute&& compute) {
		return lookup(field, text, length, &hash, context, slots, max_key_length, compute);
	}
};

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
