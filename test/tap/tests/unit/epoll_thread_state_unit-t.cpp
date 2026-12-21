/**
 * @file epoll_thread_state_unit-t.cpp
 * @brief Unit tests for Epoll_Thread_State (epoll engine, v4.0, Linux only).
 *
 * The per-thread session bookkeeping of the event-driven worker loop
 * (doc/epoll-worker-loop/DESIGN.md §5–§7): touching, READY marking inside and
 * outside a pass, the id hash, and unlinking a session from every structure.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "Worker_Epoll_State.h"

#ifdef PROXYSQL_EPOLL_ENGINE

#include <vector>

namespace {

/** @brief Ten registered session states. */
std::vector<Epoll_Session_State> make_sessions() {
	std::vector<Epoll_Session_State> v(10);
	for (uint32_t i = 0; i < v.size(); i++) {
		v[i].thread_sess_idx = i;
	}
	return v;
}

void test_touch_and_ready() {
	auto s = make_sessions();
	Epoll_Thread_State st;
	st.touch(s[0]);
	st.touch(s[0]);
	ok(st.touched.size() == 1, "touching twice queues a session once");
	st.mark_ready(s[1]);
	ok(st.is_ready(s[1]) && st.touched.contains(s[1]), "mark_ready() also touches");
	st.mark_ready(s[1]);
	ok(st.ready.size() == 1, "marking READY twice queues a session once");
	Epoll_Session_State unregistered;
	st.touch(unregistered);
	st.mark_ready(unregistered);
	ok(!unregistered.touched.linked() && !unregistered.ready.linked(), "an unregistered session is never linked");
}

/**
 * @brief The TOUCHED pass queues a session for READY without touching it again.
 * @details A finished mirror (or a session to close) is queued for READY on every visit
 *          until the READY pass closes it: with mark_ready() the pass re-touched the
 *          session it was evaluating and never ended.
 */
void test_enqueue_ready_no_touch() {
	auto s = make_sessions();
	Epoll_Thread_State st;
	st.touch(s[0]);
	st.touch(s[1]);
	unsigned int visits = 0;
	while (Epoll_Session_State *e = st.touched.pop_front()) {
		if (++visits > 10) break;
		st.enqueue_ready(*e);
	}
	ok(visits == 2, "a TOUCHED pass that queues every session for READY visits each once (%u visits)", visits);
	ok(st.is_ready(s[0]) && st.is_ready(s[1]) && st.touched.empty(), "enqueue_ready() queues for READY and does not touch");
	Epoll_Session_State unregistered;
	st.enqueue_ready(unregistered);
	ok(!unregistered.ready.linked(), "enqueue_ready() ignores an unregistered session");
}

void test_mark_ready_during_pass() {
	auto s = make_sessions();
	Epoll_Thread_State st;
	st.mark_ready(s[0]);
	st.mark_ready(s[1]);
	st.pass_id++;
	st.in_pass = true;
	while (Epoll_Session_State *e = st.ready.pop_front()) st.pass_C.push_back(*e);
	Epoll_Session_State *first = st.pass_C.pop_front();
	first->processed_pass = st.pass_id;
	ok(first == &s[0], "the pass runs in READY order");
	st.mark_ready(s[0]);
	ok(st.ready.contains(s[0]), "a session already run in this pass goes to the next pass");
	st.mark_ready(s[2]);
	ok(st.pass_C.contains(s[2]), "a session not yet run joins the current pass");
	st.mark_ready(s[1]);
	ok(st.pass_C.contains(s[1]) && st.pass_C.size() == 2, "a session already in the pass stays there once");
	st.in_pass = false;
}

void test_sweep_flag() {
	auto s = make_sessions();
	Epoll_Thread_State st;
	st.mark_ready(s[0], true);
	ok((s[0].flags & EPS_SWEEP_ONLY) != 0, "a sweep wake-up is flagged");
	st.mark_ready(s[0]);
	ok((s[0].flags & EPS_SWEEP_ONLY) == 0, "a real wake-up clears the sweep flag");
	st.mark_ready(s[1]);
	st.mark_ready(s[1], true);
	ok((s[1].flags & EPS_SWEEP_ONLY) == 0, "a sweep does not flag a session that was already READY");
}

void test_hash() {
	auto s = make_sessions();
	Epoll_Thread_State st;
	st.hash_set(s[0], 0);
	ok(st.by_id.empty() && s[0].hashed_id == 0, "id 0 is never recorded");
	st.hash_set(s[0], 42);
	ok(st.find(42) == &s[0], "a session is found by its id");
	st.hash_set(s[0], 43);
	ok(st.find(42) == nullptr && st.find(43) == &s[0], "a new id replaces the old entry");
	st.hash_set(s[1], 43);
	ok(st.find(43) == &s[1], "a later session with the same id takes the entry");
	st.hash_erase(s[0]);
	ok(st.find(43) == &s[1] && s[0].hashed_id == 0, "erasing a session removes only its own entry");
}

void test_unlink_everywhere() {
	auto s = make_sessions();
	Epoll_Thread_State st;
	Epoll_Session_State &e = s[3];
	st.mark_ready(e);
	st.active.push_back(e);
	st.late.push_back(e);
	st.heap.push(e, 1000);
	st.hash_set(e, 7);
	st.probe = &e;
	st.unlink(e);
	ok(!e.ready.linked() && !e.touched.linked() && !e.active.linked() && !e.late.linked(), "unlink() leaves no list link");
	ok(e.heap_idx < 0 && st.heap.empty(), "unlink() removes the heap entry");
	ok(st.find(7) == nullptr && e.hashed_id == 0, "unlink() removes the hash entry");
	ok(st.probe == nullptr && st.probe_closed, "unlink() ends a sweep-rescue probe");
	ok(e.thread_sess_idx == UINT32_MAX, "an unlinked session is unregistered");
	st.mark_ready(s[4]);
	st.pass_B.push_back(s[5]);
	st.unlink(s[5]);
	ok(st.pass_B.empty() && st.ready.contains(s[4]), "unlink() finds a session in a pass list");
}

void test_destructor_unlinks() {
	auto s = make_sessions();
	{
		Epoll_Thread_State st;
		st.mark_ready(s[0]);
		st.active.push_back(s[1]);
		st.heap.push(s[2], 5);
		st.hash_set(s[3], 9);
	}
	ok(!s[0].ready.linked() && !s[0].touched.linked() && !s[1].active.linked() &&
		s[2].heap_idx < 0 && s[3].hashed_id == 0, "destroying the state leaves every session unlinked");
}

} // namespace

int main() {
	plan(26);
	test_init_minimal();

	test_touch_and_ready();
	test_enqueue_ready_no_touch();
	test_mark_ready_during_pass();
	test_sweep_flag();
	test_hash();
	test_unlink_everywhere();
	test_destructor_unlinks();

	test_cleanup_minimal();
	return exit_status();
}

#else /* !PROXYSQL_EPOLL_ENGINE */

int main() {
	plan(1);
	skip(1, "Epoll_Thread_State requires PROXYSQL40 on Linux");
	return exit_status();
}

#endif
