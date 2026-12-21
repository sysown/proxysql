/**
 * @file intrusive_list_unit-t.cpp
 * @brief Unit tests for Intrusive_List (epoll engine, v4.0).
 *
 * Basic operations, removal of elements that are not linked (or linked
 * elsewhere), and pop-based iteration while other elements are removed.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "Intrusive_List.h"

#ifdef PROXYSQL40

#include <vector>

namespace {

struct Node {
	int id = 0;
	Intrusive_Link<Node> ready;
	Intrusive_Link<Node> parked;
};

using Ready_List = Intrusive_List<Node, &Node::ready>;
using Parked_List = Intrusive_List<Node, &Node::parked>;

/**
 * @brief Collect ids front to back.
 * @param l List.
 * @return Ids in order.
 */
std::vector<int> ids(const Ready_List& l) {
	std::vector<int> v;
	for (Node* n = l.front(); n != nullptr; n = Ready_List::next(*n)) {
		v.push_back(n->id);
	}
	return v;
}

void test_basic() {
	Ready_List l;
	Node a, b, c, d;
	a.id = 1; b.id = 2; c.id = 3; d.id = 4;
	ok(l.empty() && l.size() == 0 && l.pop_front() == nullptr, "a new list is empty");
	ok(l.push_back(b) && l.push_back(c) && l.push_front(a) && l.push_back(d), "pushes succeed");
	ok(l.size() == 4 && ids(l) == std::vector<int>({1, 2, 3, 4}), "push_back/push_front order");
	ok(l.front() == &a && l.back() == &d, "front and back");
	ok(!l.push_back(b) && l.size() == 4, "pushing a linked element is a no-op");

	ok(l.remove(c) && ids(l) == std::vector<int>({1, 2, 4}) && !c.ready.linked(), "remove middle");
	ok(l.remove(a) && l.front() == &b && b.ready.prev == nullptr, "remove head");
	ok(l.remove(d) && l.back() == &b && b.ready.next == nullptr, "remove tail");
	ok(l.pop_front() == &b && l.empty() && l.front() == nullptr && l.back() == nullptr,
		"pop the last element");

	l.push_back(a);
	l.push_back(b);
	l.clear();
	ok(l.empty() && !a.ready.linked() && !b.ready.linked(), "clear unlinks everything");
}

void test_remove_not_linked() {
	Ready_List l, other;
	Node a, b, c;
	ok(!l.remove(a) && l.size() == 0, "removing a never-linked element is a no-op");
	l.push_back(a);
	l.push_back(b);
	ok(l.remove(a) && !l.remove(a) && l.size() == 1, "removing twice is a no-op the second time");
	other.push_back(c);
	ok(!l.remove(c) && other.contains(c) && other.size() == 1 && l.size() == 1,
		"removing an element of another list is a no-op");
	ok(!l.push_back(c), "an element linked elsewhere is not pushed");

	// Two independent links: one element in two lists at once.
	Parked_List p;
	ok(p.push_back(b) && l.contains(b) && p.contains(b), "separate links are independent");
	ok(p.remove(b) && l.contains(b) && !p.contains(b), "removing from one list keeps the other");
}

void test_remove_during_pop() {
	Ready_List l;
	std::vector<Node> nodes(10);
	for (int i = 0; i < 10; i++) {
		nodes[i].id = i;
		l.push_back(nodes[i]);
	}
	// While draining, each popped element removes some other element, as a
	// session handler may kill or detach a peer session.
	std::vector<int> seen;
	while (Node* n = l.pop_front()) {
		seen.push_back(n->id);
		if (n->id == 0) {
			l.remove(nodes[1]);  // the next element
			l.remove(nodes[9]);  // the tail
		}
		if (n->id == 2) {
			l.remove(nodes[2]);  // itself, already popped: no-op
			l.remove(nodes[5]);
		}
		if (n->id == 3) {
			l.push_back(nodes[1]); // re-queue a removed element
		}
	}
	ok(seen == std::vector<int>({0, 2, 3, 4, 6, 7, 8, 1}), "pop-based iteration tolerates removals and re-adds");
	bool unlinked = true;
	for (const Node& n : nodes) {
		unlinked = unlinked && !n.ready.linked();
	}
	ok(l.empty() && l.size() == 0 && unlinked, "the list ends empty with every element unlinked");
}

} // namespace

int main() {
	plan(18);
	test_init_minimal();

	test_basic();
	test_remove_not_linked();
	test_remove_during_pop();

	test_cleanup_minimal();
	return exit_status();
}

#else /* !PROXYSQL40 */

int main() {
	plan(1);
	skip(1, "Intrusive_List requires PROXYSQL40");
	return exit_status();
}

#endif
