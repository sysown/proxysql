#ifndef PROXYSQL_QUERY_CLASSIFICATION_CACHE_H
#define PROXYSQL_QUERY_CLASSIFICATION_CACHE_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <new>
#include <string_view>

// A bounded, worker-local cache of pure functions of query text. The hash only
// selects a slot; the complete input and context must match to reuse a value.
// Short keys are stored inline in their entry, with no lock on hits or misses.
//
// The entries are allocated once, on the first lookup of a thread, and are not
// part of the object. The caches are thread_local, and glibc takes the static
// TLS of the process out of the stack of every thread: entries stored in the
// object (72 KiB per cache) left no stack to the 64 KiB and 256 KiB threads
// ProxySQL creates, and pthread_create() failed. A thread that never looks
// anything up pays for one pointer.
template <typename Value, size_t Slots = 256, size_t MaxKey = 256>
class Query_Classification_Cache {
	static_assert(Slots && (Slots & (Slots - 1)) == 0, "Slots must be a power of two");
	struct Entry {
		size_t length = 0;
		uint64_t context = 0;
		bool occupied = false;
		char key[MaxKey];
		Value value {};
	};
	std::unique_ptr<Entry[]> entries;

public:
	template <typename Compute>
	Value get(const char* text, size_t length, uint64_t context, Compute&& compute) {
		if (text == nullptr || length > MaxKey) return compute();
		if (!entries) {
			entries.reset(new (std::nothrow) Entry[Slots]());
			if (!entries) return compute();
		}
		const size_t hash = std::hash<std::string_view>{}(std::string_view(text, length));
		Entry& entry = entries[hash & (Slots - 1)];
		if (entry.occupied && entry.length == length && entry.context == context &&
			memcmp(entry.key, text, length) == 0) return entry.value;
		const Value value = compute();
		memcpy(entry.key, text, length);
		entry.length = length;
		entry.context = context;
		entry.value = value;
		entry.occupied = true;
		return value;
	}
};

#endif
