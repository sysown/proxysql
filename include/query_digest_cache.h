#ifndef PROXYSQL_QUERY_DIGEST_CACHE_H
#define PROXYSQL_QUERY_DIGEST_CACHE_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>

// A deliberately small exact-text cache: it retains only short SQL and digests
// that fit in SQP_par_t's inline buffer. Queries with extracted comments are
// passed through to the tokenizer so comment ownership and annotations stay
// exactly as before (including malformed comments).
struct Query_Digest_Cache_Context {
	bool lowercase;
	bool replace_null;
	bool no_digits;
	bool keep_comment;
	int grouping_limit;
	int groups_grouping_limit;
	int max_query_length;
	int max_digest_length;
	int parser;

	bool operator==(const Query_Digest_Cache_Context& rhs) const {
		return lowercase == rhs.lowercase && replace_null == rhs.replace_null &&
			no_digits == rhs.no_digits && keep_comment == rhs.keep_comment &&
			grouping_limit == rhs.grouping_limit && groups_grouping_limit == rhs.groups_grouping_limit &&
			max_query_length == rhs.max_query_length && max_digest_length == rhs.max_digest_length && parser == rhs.parser;
	}
};

#ifdef PROXYSQL31
#include "sql_parser/exact_digest_cache.h"
template <size_t BufferSize, size_t Slots = 128>
using Query_Digest_Cache = sql_parser::ExactDigestCache<Query_Digest_Cache_Context, BufferSize, Slots>;
#else
// Keep only a cheap candidate fingerprint on the first observation. A
// fingerprint collision may cause an extra admission, but every cache hit
// checks full text and all digest options before using the stored result.
//
// As in Query_Classification_Cache, the entries are allocated on the first
// lookup of a thread: stored in this thread_local object they would be taken
// out of the stack of every thread of the process.
template <size_t BufferSize, size_t Slots = 128>
class Query_Digest_Cache {
public:
	static constexpr uint32_t default_size = Slots;

private:
	static_assert(Slots && (Slots & (Slots - 1)) == 0, "Slots must be a power of two");
	struct Entry {
		uint64_t candidate = 0;
		unsigned length = 0;
		bool ready = false;
		char query[BufferSize];
		char digest[BufferSize];
		size_t digest_length = 0;
		uint64_t hash = 0;
		Query_Digest_Cache_Context context {};
	};
	std::unique_ptr<Entry[]> entries;
	uint32_t size = default_size;
	uint32_t mask = 0;
	bool unavailable = false;

public:
	// Changing the size discards existing entries. Zero releases the table
	// immediately; the next enabled lookup allocates it lazily.
	void configure(size_t slots) {
		if (slots > (1u << 30)) slots = 0;
		if (slots == size) return;
		entries.reset();
		size = static_cast<uint32_t>(slots);
		mask = 0;
		unavailable = false;
	}

	template <typename ParserArgs, typename Context, typename Compute>
	void get(ParserArgs* qp, const char* text, int length, Context&& current, Compute&& compute) {
		if (size == 0 || unavailable || text == nullptr || length <= 0 || static_cast<size_t>(length) >= BufferSize) {
			compute();
			return;
		}
		if (!entries) {
			size_t slots = 1;
			while (slots < size) slots <<= 1;
			entries.reset(new (std::nothrow) Entry[slots]());
			if (!entries) {
				unavailable = true;
				compute();
				return;
			}
			mask = static_cast<uint32_t>(slots - 1);
		}
		// Prefix, suffix and length are enough to select a candidate. Numeric
		// point selects commonly differ near the end. Use bounded loads even
		// when the query buffer is shorter than one machine word.
		uint64_t first = 0, last = 0;
		if (length >= 8) {
			memcpy(&first, text, 8);
			memcpy(&last, text + length - 8, 8);
		} else {
			memcpy(&first, text, length);
		}
		const uint64_t hash = ((first ^ (last * UINT64_C(0x9e3779b97f4a7c15))) * UINT64_C(0xbf58476d1ce4e5b9)) ^ length;
		const size_t index = (hash ^ (hash >> 32)) & mask;
		Entry& entry = entries[index];
		const bool match = entry.length == static_cast<unsigned>(length) && entry.candidate == hash;
		if (match && entry.ready && memcmp(entry.query, text, length) == 0 && entry.context == current()) {
			memcpy(qp->buf, entry.digest, entry.digest_length + 1);
			qp->digest_text = qp->buf;
			qp->digest = entry.hash;
			return;
		}
		compute();
		if (!match) {
			entry.candidate = hash;
			entry.length = length;
			entry.ready = false;
			return;
		}
		// An opening block-comment marker may have failed to allocate its
		// extracted comment. Keep those queries on the tokenizer path.
		bool potential_comment = false;
		const char* end = text + length;
		for (const char* p = text; p < end; ) {
			p = static_cast<const char*>(memchr(p, '/', end - p));
			if (!p) break;
			if (++p < end && *p == '*') {
				potential_comment = true;
				break;
			}
		}
		if (qp->digest_text != qp->buf || qp->first_comment != nullptr ||
			potential_comment || memchr(text, 0, length)) {
			entry.ready = false;
			return;
		}
		memcpy(entry.query, text, length);
		entry.digest_length = strnlen(qp->buf, BufferSize);
		if (entry.digest_length == BufferSize) {
			entry.ready = false;
			return;
		}
		memcpy(entry.digest, qp->buf, entry.digest_length + 1);
		entry.hash = qp->digest;
		entry.context = current();
		entry.ready = true;
	}
};

#endif

// The same worker-local instance is used by refresh_variables() and the
// query processor. Each protocol owns an independent exact-text key space.
template <size_t BufferSize, bool MySQL>
inline Query_Digest_Cache<BufferSize>& query_digest_cache() {
	static thread_local Query_Digest_Cache<BufferSize> cache;
	return cache;
}

#endif
