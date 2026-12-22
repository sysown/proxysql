/**
 * @file session_timer_heap_unit-t.cpp
 * @brief Unit tests for Session_Timer_Heap (epoll engine deadlines, v4.0).
 *
 * Checks basic operations, the heap_idx invariants, removal of arbitrary
 * elements, update_if_earlier() (lazy re-keying, DESIGN.md §7) and a long
 * randomized run against a std::multiset reference.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "Session_Timer_Heap.h"

#ifdef PROXYSQL40

#include <cstdint>
#include <set>
#include <utility>
#include <vector>

namespace {

struct Item {
	int32_t heap_idx = -1;
	uint64_t heap_key = 0;
	int id = 0;
};

/// Accessor policy for an element whose fields have other names.
struct Custom {
	int32_t timer_pos = -1;
	uint64_t deadline = 0;
};
struct Custom_Access {
	static int32_t& idx(Custom& c) { return c.timer_pos; }
	static uint64_t& key(Custom& c) { return c.deadline; }
};

using Heap = Session_Timer_Heap<Item>;

void test_basic() {
	Heap h;
	Item a, b, c, d;
	ok(h.empty() && h.top() == nullptr && h.pop() == nullptr && h.top_key() == UINT64_MAX,
		"an empty heap has no top");
	h.push(a, 30);
	h.push(b, 10);
	h.push(c, 20);
	h.push(d, 40);
	ok(h.size() == 4 && h.top() == &b && h.top_key() == 10, "top is the smallest key");
	ok(h.verify(), "heap order and indexes hold after pushes");
	ok(h.contains(a) && h.contains(d), "contains reports members");

	h.update(d, 5);
	ok(h.top() == &d && h.verify(), "decreasing a key moves it to the top");
	h.update(d, 50);
	ok(h.top() == &b && h.verify(), "increasing a key moves it down");
	h.push(a, 1);
	ok(h.size() == 4 && h.top() == &a, "push of a member re-keys it");

	ok(h.pop() == &a && a.heap_idx == Heap::NOT_IN_HEAP, "pop returns the top and detaches it");
	ok(h.pop() == &b && h.pop() == &c && h.pop() == &d && h.empty(), "pops come out in key order");
	ok(!h.remove(a), "remove of a non-member is a no-op");

	Item e, f;
	h.push(e, 7);
	h.push(f, 8);
	h.clear();
	ok(h.empty() && e.heap_idx == -1 && f.heap_idx == -1, "clear detaches every element");

	Session_Timer_Heap<Custom, Custom_Access> ch;
	Custom x, y;
	ch.push(x, 9);
	ch.push(y, 3);
	ok(ch.top() == &y && y.timer_pos == 0 && x.timer_pos == 1 && ch.verify(),
		"a custom accessor policy maintains its own fields");
}

void test_foreign_index_is_not_membership() {
	Heap h1, h2;
	Item a, b;
	h1.push(a, 1);
	ok(!h2.contains(a), "an element of another heap is not a member");
	ok(!h2.remove(a) && h1.contains(a), "removing it through another heap is a no-op");
	h2.push(b, 2);
	ok(!h2.contains(a), "matching index position still does not imply membership");
}

void test_update_if_earlier() {
	Heap h;
	Item a, b;
	ok(h.update_if_earlier(a, 100) && h.contains(a) && a.heap_key == 100, "absent: inserted");
	ok(!h.update_if_earlier(a, 200) && a.heap_key == 100, "later key: left in place");
	ok(!h.update_if_earlier(a, 100) && a.heap_key == 100, "equal key: unchanged");
	ok(h.update_if_earlier(a, 50) && a.heap_key == 50, "earlier key: re-keyed");
	h.push(b, 60);
	ok(h.top() == &a, "the earlier key stays on top");
	ok(!h.update_if_earlier(a, 70) && h.top() == &a,
		"a later deadline does not move the stale earlier key");
	// The stale key fires: the caller re-checks, pops and re-keys at the real deadline.
	ok(h.pop() == &a && h.update_if_earlier(a, 70) && h.top() == &b && h.verify(),
		"after firing, re-keying inserts at the real deadline");
}

void test_remove_arbitrary() {
	Heap h;
	std::vector<Item> items(64);
	for (size_t i = 0; i < items.size(); i++) {
		items[i].id = static_cast<int>(i);
		// Keys chosen so removals need both sift directions.
		h.push(items[i], (i * 37) % 101);
	}
	bool ok_all = true;
	for (size_t i = 0; i < items.size(); i += 3) {
		ok_all = ok_all && h.remove(items[i]) && items[i].heap_idx == -1 && h.verify();
	}
	ok(ok_all, "removing every third element keeps the heap consistent");
	uint64_t prev = 0;
	bool sorted = true;
	size_t n = 0;
	while (Item* t = h.pop()) {
		sorted = sorted && t->heap_key >= prev && (t->id % 3) != 0;
		prev = t->heap_key;
		n++;
	}
	ok(sorted && n == items.size() - 22, "remaining elements pop in order, removed ones never reappear");

	Item last, other;
	h.push(other, 1);
	h.push(last, 2);
	ok(h.remove(last) && h.size() == 1 && h.verify(), "removing the last slot works");
	ok(h.remove(other) && h.empty(), "removing the only element empties the heap");
}

void test_randomized() {
	const size_t N = 1000;
	const int OPS = 100000;
	// A fixed sequence (xorshift64): every run does the same operations.
	uint64_t rng_state = 0x5e55100eULL;
	const auto rng = [&rng_state]() -> uint64_t {
		rng_state ^= rng_state << 13;
		rng_state ^= rng_state >> 7;
		rng_state ^= rng_state << 17;
		return rng_state;
	};
	std::vector<Item> items(N);
	for (size_t i = 0; i < N; i++) {
		items[i].id = static_cast<int>(i);
	}
	Heap h;
	std::multiset<std::pair<uint64_t, int>> ref;
	std::vector<bool> in(N, false);

	int mismatches = 0;
	int invariant_failures = 0;
	for (int op = 0; op < OPS; op++) {
		const size_t i = rng() % N;
		Item& it = items[i];
		const uint64_t key = rng() % 5000; // small range: plenty of ties
		switch (rng() % 6) {
		case 0:
		case 1: { // push / update
			if (in[i]) {
				ref.erase(ref.find({it.heap_key, it.id}));
			}
			h.update(it, key);
			ref.insert({key, it.id});
			in[i] = true;
			break;
		}
		case 2: { // update_if_earlier
			const bool expect = !in[i] || key < it.heap_key;
			const uint64_t old = it.heap_key;
			const bool got = h.update_if_earlier(it, key);
			if (got != expect) {
				mismatches++;
			}
			if (expect) {
				if (in[i]) {
					ref.erase(ref.find({old, it.id}));
				}
				ref.insert({key, it.id});
				in[i] = true;
			}
			break;
		}
		case 3: { // remove
			const bool got = h.remove(it);
			if (got != in[i]) {
				mismatches++;
			}
			if (in[i]) {
				ref.erase(ref.find({it.heap_key, it.id}));
				in[i] = false;
			}
			if (it.heap_idx != -1) {
				invariant_failures++;
			}
			break;
		}
		case 4: { // pop
			Item* t = h.pop();
			if (ref.empty()) {
				if (t != nullptr) {
					mismatches++;
				}
				break;
			}
			if (t == nullptr || t->heap_key != ref.begin()->first) {
				mismatches++;
				break;
			}
			ref.erase(ref.find({t->heap_key, t->id}));
			in[t->id] = false;
			break;
		}
		default: { // top
			if (h.top_key() != (ref.empty() ? UINT64_MAX : ref.begin()->first)) {
				mismatches++;
			}
			break;
		}
		}
		if (h.size() != ref.size()) {
			mismatches++;
		}
		if (op % 997 == 0 && !h.verify()) {
			invariant_failures++;
		}
	}
	ok(mismatches == 0, "100k randomized ops agree with std::multiset (%d mismatches)", mismatches);
	ok(invariant_failures == 0 && h.verify(), "heap order and heap_idx invariants hold throughout");

	bool membership = true;
	for (size_t i = 0; i < N; i++) {
		membership = membership && (h.contains(items[i]) == in[i])
			&& (in[i] || items[i].heap_idx == -1);
	}
	ok(membership, "heap_idx is -1 exactly for non-members");

	uint64_t prev = 0;
	bool drained = true;
	while (Item* t = h.pop()) {
		if (ref.empty()) {
			drained = false; // the heap holds more than the reference: keep popping, compare nothing
		} else {
			drained = drained && t->heap_key >= prev && t->heap_key == ref.begin()->first;
			ref.erase(ref.begin());
		}
		prev = t->heap_key;
	}
	ok(drained && ref.empty(), "draining yields the reference order");
}

} // namespace

int main() {
	plan(30);
	test_init_minimal();

	test_basic();
	test_foreign_index_is_not_membership();
	test_update_if_earlier();
	test_remove_arbitrary();
	test_randomized();

	test_cleanup_minimal();
	return exit_status();
}

#else /* !PROXYSQL40 */

int main() {
	plan(1);
	skip(1, "Session_Timer_Heap requires PROXYSQL40");
	return exit_status();
}

#endif
