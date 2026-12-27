#ifndef PROXYSQL_QUERY_DIGEST_CACHE_H
#define PROXYSQL_QUERY_DIGEST_CACHE_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string_view>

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

// Direct mapped to bound memory and lookup cost even for queries whose literal
// values are always different. Only admit a query after it is seen twice in
// succession in its slot, to avoid copying one-off query results into the cache.
template <size_t BufferSize, size_t Slots = 128>
class Query_Digest_Cache {
	static_assert(Slots && (Slots & (Slots - 1)) == 0, "Slots must be a power of two");
	struct Entry {
		size_t length = 0;
		bool occupied = false;
		bool ready = false;
		char query[BufferSize];
		char digest[BufferSize];
		size_t digest_length = 0;
		uint64_t hash = 0;
	};
	Entry entries[Slots] {};
	Query_Digest_Cache_Context context {};

public:
	template <typename ParserArgs, typename Compute>
	void get(ParserArgs* qp, const char* text, int length, const Query_Digest_Cache_Context& current, Compute&& compute) {
		if (text == nullptr || length <= 0 || static_cast<size_t>(length) >= BufferSize) {
			compute();
			return;
		}
		if (!(context == current)) {
			for (auto& entry : entries) entry.occupied = false;
			context = current;
		}
		const size_t hash = std::hash<std::string_view>{}(std::string_view(text, length));
		Entry& entry = entries[hash & (Slots - 1)];
		const bool match = entry.occupied && entry.length == static_cast<size_t>(length) &&
			memcmp(entry.query, text, length) == 0;
		if (match && entry.ready) {
			memcpy(qp->buf, entry.digest, entry.digest_length + 1);
			qp->digest_text = qp->buf;
			qp->digest = entry.hash;
			return;
		}
		compute();
		if (qp->digest_text != qp->buf || qp->first_comment != nullptr ||
			memchr(text, '/', length) != nullptr || memchr(text, 0, length) != nullptr) {
			// A slash may start a comment whose allocation failed. Always
			// leave such input to the original tokenizer.
			if (match) entry.occupied = false;
			return;
		}
		if (match) {
			entry.digest_length = strlen(qp->buf);
			memcpy(entry.digest, qp->buf, entry.digest_length + 1);
			entry.hash = qp->digest;
			entry.ready = true;
		} else {
			memcpy(entry.query, text, length);
			entry.length = length;
			entry.occupied = true;
			entry.ready = false;
		}
	}
};

#endif
