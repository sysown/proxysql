#ifndef PROXYSQL_QUERY_FUNCTION_CACHE_H
#define PROXYSQL_QUERY_FUNCTION_CACHE_H

#ifdef PROXYSQL31
#include "sql_parser/function_analysis.h"
#include <cstdint>
#include <list>
#include <memory>
#include <string_view>
#include <unordered_map>

#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif

// Function analysis describes the original SQL, including identifier spelling
// and lexical context. A normalized digest can lose this information.
enum Query_Function_Lexical_Mode : uint8_t {
	QF_NO_BACKSLASH_ESCAPES = 1,
	QF_ANSI_QUOTES = 2,
	QF_PG_NONSTANDARD_STRINGS = 4
};

using Query_Function_Analysis = std::shared_ptr<const sql_parser::FunctionAnalysis>;

// A bounded worker-local exact SQL cache with LRU eviction. The index borrows
// keys from the list; erase the index entry before destroying its owning key.
// Outputs own an immutable result independently of cache eviction or refresh.
class Query_Function_Cache {
	struct Key {
		std::string_view sql;
		uint8_t mode;
		bool operator==(const Key& other) const { return mode == other.mode && sql == other.sql; }
	};
	struct Hash {
		size_t operator()(const Key& key) const {
			return SpookyHash::Hash64(key.sql.data(), key.sql.size(), key.mode);
		}
	};
	struct Entry {
		std::string sql;
		uint8_t mode;
		Query_Function_Analysis result;
	};
	using Entries = std::list<Entry>;
	Entries entries;
	std::unordered_map<Key, Entries::iterator, Hash> index;
	size_t limit = 0;
	size_t key_length = 0;

public:
	Query_Function_Cache() = default;
	Query_Function_Cache(const Query_Function_Cache&) = delete;
	Query_Function_Cache& operator=(const Query_Function_Cache&) = delete;

	void configure(size_t slots, size_t max_key_length) {
		if (slots == limit && (slots == 0 || max_key_length == key_length)) return;
		decltype(index){}.swap(index);
		entries.clear();
		limit = slots;
		key_length = max_key_length;
	}

	template <typename Compute>
	Query_Function_Analysis get(std::string_view sql, uint8_t mode, Compute&& compute) {
		if (!limit || sql.empty() || sql.size() > key_length) return compute();
		const Key key{sql, mode};
		auto found = index.find(key);
		if (found != index.end()) {
			entries.splice(entries.begin(), entries, found->second);
			return found->second->result;
		}
		auto result = compute();
		if (!result) return result;
		if (entries.size() == limit) {
			const auto& victim = entries.back();
			index.erase(Key{victim.sql, victim.mode});
			entries.pop_back();
		}
		try {
			entries.push_front({std::string(sql), mode, result});
			try {
				index.emplace(Key{entries.front().sql, mode}, entries.begin());
			} catch (...) {
				entries.pop_front();
				throw;
			}
		} catch (const std::bad_alloc&) {
			// The computed result remains usable even if cache admission fails.
		}
		return result;
	}
};

template <bool MySQL>
inline Query_Function_Cache& query_function_cache() {
	static thread_local Query_Function_Cache cache;
	return cache;
}
#endif // PROXYSQL31
#endif // PROXYSQL_QUERY_FUNCTION_CACHE_H
