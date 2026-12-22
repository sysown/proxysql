/**
 * @file worker_reactor_unit-t.cpp
 * @brief Unit tests for Worker_Reactor (epoll engine, v4.0, Linux only).
 *
 * Exercises the reactor with socketpairs: registration and removal,
 * level-triggered re-reporting, ERR/HUP with an empty mask, generation tokens
 * across fd-number reuse, eager widen / lazy narrow, handover without
 * syscalls, removal of an fd that is already closed, and forget() of a slot
 * whose fd number now belongs to a newer registration.
 *
 * See doc/epoll-worker-loop/DESIGN.md §4 and §11.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Data_Stream.h"
#include "ProxySQL_Poll.h"
#include "Worker_Reactor.h"
#include "Worker_Epoll_Set.h"

#if defined(PROXYSQL40) && defined(__linux__)

#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <chrono>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
#include <cstdio>

namespace {

/**
 * @brief Create a non-blocking AF_UNIX stream socketpair or bail out.
 * @param sv Output fds.
 */
void make_pair(int sv[2]) {
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
		BAIL_OUT("socketpair failed: errno %d", errno);
	}
}

/**
 * @brief Write one byte to @p fd or bail out.
 * @param fd Writable fd.
 */
void poke(int fd) {
	const char c = 'x';
	if (write(fd, &c, 1) != 1) {
		BAIL_OUT("write failed: errno %d", errno);
	}
}

/**
 * @brief Drain whatever is readable on @p fd.
 * @param fd Non-blocking fd.
 */
void drain(int fd) {
	char buf[256];
	while (read(fd, buf, sizeof(buf)) > 0) {
	}
}

/**
 * @brief Non-blocking wait.
 * @param r Reactor.
 * @param evs Output array of 8 events.
 * @return Number of events.
 */
int poll_now(Worker_Reactor& r, epoll_event* evs) {
	return r.wait(evs, 8, 0);
}

int owner_a;
int owner_b;

void test_add_remove_and_level_triggering() {
	Worker_Reactor r;
	ok(r.init() && r.epoll_fd() >= 0, "init creates the epoll instance");
	ok(r.init(), "init is idempotent");

	int sv[2];
	make_pair(sv);
	const uint32_t s = r.add(sv[0], POLLIN, &owner_a);
	ok(s != Worker_Reactor::INVALID_SLOT && r.live_count() == 1, "add returns a live slot");
	ok(r.counters().epoll_ctl_calls == 1, "add issues one epoll_ctl");

	epoll_event evs[8];
	ok(poll_now(r, evs) == 0, "no event while nothing is readable");

	poke(sv[1]);
	int n = poll_now(r, evs);
	ok(n == 1 && evs[0].data.u64 == r.token(s) && (evs[0].events & EPOLLIN),
		"readable fd reports POLLIN with its token");
	Reactor_Slot* rs = r.resolve(evs[0].data.u64);
	ok(rs != nullptr && rs->owner == &owner_a && rs->fd == sv[0], "token resolves to the owner");

	n = poll_now(r, evs);
	ok(n == 1 && (evs[0].events & EPOLLIN), "level-triggered: an unread condition is reported again");
	drain(sv[0]);
	ok(poll_now(r, evs) == 0, "no event after the data is consumed");

	r.remove(s);
	ok(r.live_count() == 0 && r.counters().epoll_ctl_calls == 2, "remove issues one DEL and frees the slot");
	poke(sv[1]);
	ok(poll_now(r, evs) == 0, "a removed fd reports nothing");
	ok(r.resolve(r.token(s)) == nullptr, "a removed slot's token is stale");

	const uint32_t s2 = r.add(sv[0], POLLIN, &owner_b);
	ok(s2 == s && r.slot_capacity() == 1, "the free slot is reused");

	close(sv[0]);
	close(sv[1]);
}

void test_add_rejections() {
	Worker_Reactor uninit;
	int sv[2];
	make_pair(sv);
	ok(uninit.add(sv[0], POLLIN, nullptr) == Worker_Reactor::INVALID_SLOT,
		"add before init is rejected");

	Worker_Reactor r;
	r.init();
	ok(r.add(-1, POLLIN, nullptr) == Worker_Reactor::INVALID_SLOT
		&& r.add(0, POLLIN, nullptr) == Worker_Reactor::INVALID_SLOT,
		"fd <= 0 is rejected");
	ok(r.counters().add_failures == 0 && r.counters().epoll_ctl_calls == 0,
		"invalid fds cost no syscall and are not kernel failures");

	// epoll refuses regular files (EPERM): the caller would keep it in tier P.
	// This test's own executable is a regular file that is always there.
	const int file_fd = open("/proc/self/exe", O_RDONLY);
	if (file_fd < 0) {
		BAIL_OUT("cannot open /proc/self/exe: errno %d", errno);
	}
	const uint32_t bad = r.add(file_fd, POLLIN, nullptr);
	ok(bad == Worker_Reactor::INVALID_SLOT && errno == EPERM, "a kernel refusal returns INVALID_SLOT with errno");
	ok(r.counters().add_failures == 1 && r.live_count() == 0, "a kernel refusal counts and leaves no live slot");
	const uint32_t good = r.add(sv[0], POLLIN, nullptr);
	ok(good == 0 && r.slot_capacity() == 1, "the slot of a failed add is reused");

	close(file_fd);
	close(sv[0]);
	close(sv[1]);
}

void test_empty_mask_reports_hup() {
	Worker_Reactor r;
	r.init();
	int sv[2];
	make_pair(sv);
	const uint32_t s = r.add(sv[0], 0, &owner_a);
	epoll_event evs[8];
	poke(sv[1]);
	ok(poll_now(r, evs) == 0, "mask 0 does not report POLLIN");
	close(sv[1]);
	const int n = poll_now(r, evs);
	ok(n == 1 && (evs[0].events & EPOLLHUP), "mask 0 still reports EPOLLHUP after the peer closes");
	const uint64_t calls = r.counters().epoll_ctl_calls;
	const uint32_t f = r.filter_event(s, evs[0].events);
	ok((f & EPOLLHUP) && !(f & EPOLLIN), "filter_event passes HUP and nothing unwanted");
	ok(r.counters().epoll_ctl_calls == calls && r.counters().narrows == 0,
		"HUP alone never triggers a narrowing MOD");
	close(sv[0]);
}

void test_stale_token_after_fd_reuse() {
	Worker_Reactor r;
	r.init();
	int sv[2];
	make_pair(sv);
	const int old_fd = sv[0];
	const uint32_t s = r.add(old_fd, POLLIN, &owner_a);
	poke(sv[1]);
	epoll_event evs[8];
	if (poll_now(r, evs) != 1) {
		BAIL_OUT("expected one event");
	}
	const uint64_t old_token = evs[0].data.u64;
	const uint32_t old_gen = Worker_Reactor::token_gen(old_token);

	// The owner closes the stream (removing it first), and a new socket gets
	// the same fd number before the already-fetched event is dispatched.
	r.remove(s);
	close(sv[0]);
	close(sv[1]);
	int nv[2];
	make_pair(nv);
	if (nv[0] != old_fd) {
		if (dup2(nv[0], old_fd) != old_fd) {
			BAIL_OUT("dup2 failed: errno %d", errno);
		}
		close(nv[0]);
		nv[0] = old_fd;
	}
	ok(nv[0] == old_fd, "the new socket has the old fd number");
	const uint32_t s2 = r.add(nv[0], POLLIN, &owner_b);
	ok(s2 == s, "the new registration reuses the same slot");
	ok(Worker_Reactor::token_gen(r.token(s2)) != old_gen, "the new registration has a new generation");

	const uint64_t dropped = r.counters().stale_tokens_dropped;
	ok(r.resolve(old_token) == nullptr, "the event carrying the old token is rejected");
	ok(r.counters().stale_tokens_dropped == dropped + 1, "the stale token is counted");
	Reactor_Slot* rs = r.resolve(r.token(s2));
	ok(rs != nullptr && rs->owner == &owner_b, "the new token resolves to the new owner");
	ok(r.resolve(Worker_Reactor::make_token(1, 1000)) == nullptr, "an out-of-range slot is rejected");

	poke(nv[1]);
	const int n = poll_now(r, evs);
	ok(n == 1 && evs[0].data.u64 == r.token(s2), "the kernel reports the new token");
	close(nv[0]);
	close(nv[1]);
}

void test_widen_eager_narrow_lazy() {
	Worker_Reactor r;
	r.init();
	int sv[2];
	make_pair(sv);
	const uint32_t s = r.add(sv[0], POLLIN, &owner_a);
	uint64_t calls = r.counters().epoll_ctl_calls;

	ok(r.set_want(s, POLLIN | POLLOUT) && r.counters().epoll_ctl_calls == calls + 1,
		"widening issues a MOD");
	ok(r.slot_at(s)->kernel == (POLLIN | POLLOUT), "the kernel mask follows the widen");
	epoll_event evs[8];
	int n = poll_now(r, evs);
	ok(n == 1 && (evs[0].events & EPOLLOUT), "the widened bit is reported");

	calls = r.counters().epoll_ctl_calls;
	ok(r.set_want(s, POLLIN) && r.counters().epoll_ctl_calls == calls, "narrowing issues no MOD");
	ok(r.slot_at(s)->want == POLLIN && r.slot_at(s)->kernel == (POLLIN | POLLOUT),
		"narrowing updates want only");
	ok(r.set_want(s, POLLIN | POLLOUT) && r.counters().epoll_ctl_calls == calls,
		"re-widening within the kernel mask issues no MOD");
	ok(r.set_want(s, POLLIN | POLLERR | POLLHUP) && r.counters().epoll_ctl_calls == calls,
		"ERR/HUP never need a MOD");

	// The kernel still has POLLOUT: the first unwanted report narrows once.
	n = poll_now(r, evs);
	ok(n == 1 && (evs[0].events & EPOLLOUT), "the stale kernel mask still reports POLLOUT");
	const uint32_t f = r.filter_event(s, evs[0].events);
	ok(f == 0, "filter_event strips the unwanted bit");
	ok(r.counters().narrows == 1 && r.counters().epoll_ctl_calls == calls + 1,
		"filter_event narrows with one MOD");
	ok(r.slot_at(s)->kernel == r.slot_at(s)->want, "the kernel mask now equals want");
	ok(poll_now(r, evs) == 0, "nothing is reported after narrowing");

	ok(!r.set_want(1000, POLLIN), "set_want on an unknown slot fails");
	r.remove(s);
	ok(!r.set_want(s, POLLIN), "set_want on a free slot fails");
	close(sv[0]);
	close(sv[1]);
}

void test_lazy_narrow_then_widen_rereports() {
	Worker_Reactor r;
	r.init();
	int sv[2];
	make_pair(sv);
	const uint32_t s = r.add(sv[0], POLLIN | POLLRDHUP, &owner_a);
	uint64_t calls = r.counters().epoll_ctl_calls;

	// A waiter leaves its read window: want POLLRDHUP only, no syscall.
	ok(r.set_want(s, POLLRDHUP) && r.counters().epoll_ctl_calls == calls, "narrow to RDHUP is free");
	poke(sv[1]);
	epoll_event evs[8];
	int n = poll_now(r, evs);
	ok(n == 1 && (evs[0].events & EPOLLIN), "an unwanted POLLIN fires once");
	ok(r.filter_event(s, evs[0].events) == 0, "the unwanted POLLIN is dropped");
	ok(r.counters().narrows == 1 && r.counters().epoll_ctl_calls == calls + 1, "one narrowing MOD");
	ok(poll_now(r, evs) == 0, "the pending POLLIN is no longer reported");
	ok(r.filter_event(s, EPOLLIN) == 0 && r.counters().narrows == 1,
		"an unwanted bit with kernel == want costs no further MOD");

	// The read window opens again: the pending byte is reported again.
	calls = r.counters().epoll_ctl_calls;
	ok(r.set_want(s, POLLIN | POLLRDHUP) && r.counters().epoll_ctl_calls == calls + 1, "the widen issues a MOD");
	n = poll_now(r, evs);
	ok(n == 1 && (evs[0].events & EPOLLIN), "the widen re-reports the still-pending POLLIN");
	ok(r.filter_event(s, evs[0].events) == EPOLLIN, "a wanted POLLIN passes the filter");

	close(sv[1]);
	n = poll_now(r, evs);
	ok(n == 1 && (evs[0].events & EPOLLRDHUP), "peer close reports POLLRDHUP");
	ok(r.filter_event(1000, evs[0].events) == 0, "filter_event on an unknown slot returns 0");
	close(sv[0]);
}

void test_handover() {
	Worker_Reactor r;
	r.init();
	int sv[2];
	make_pair(sv);
	const uint32_t s = r.add(sv[0], POLLIN, &owner_a);
	const uint64_t tok = r.token(s);
	const uint64_t calls = r.counters().epoll_ctl_calls;
	ok(r.handover(s, &owner_b), "handover of a live slot succeeds");
	ok(r.counters().epoll_ctl_calls == calls, "handover costs no epoll_ctl");
	ok(r.token(s) == tok, "handover keeps the token");
	poke(sv[1]);
	epoll_event evs[8];
	const int n = poll_now(r, evs);
	Reactor_Slot* rs = n == 1 ? r.resolve(evs[0].data.u64) : nullptr;
	ok(rs != nullptr && rs->owner == &owner_b, "events now resolve to the new owner");
	r.remove(s);
	ok(!r.handover(s, &owner_a), "handover of a free slot fails");
	close(sv[0]);
	close(sv[1]);
}

void test_remove_closed_fd() {
	Worker_Reactor r;
	r.init();
	int sv[2];
	make_pair(sv);
	const uint32_t s = r.add(sv[0], POLLIN, &owner_a);
	close(sv[0]);
	r.remove(s);
	ok(r.live_count() == 0, "remove of an already-closed fd frees the slot");
	ok(r.counters().ctl_errors == 0, "EBADF/ENOENT on DEL are not errors");
	r.remove(s);
	r.remove(Worker_Reactor::INVALID_SLOT);
	ok(r.live_count() == 0 && r.slot_capacity() == 1, "removing free or unknown slots is a no-op");

	// The fd number is reused by another file that was never registered here.
	int nv[2];
	make_pair(nv);
	const uint32_t s2 = r.add(nv[0], POLLIN, &owner_b);
	int other[2];
	make_pair(other);
	if (dup2(other[0], nv[0]) != nv[0]) {
		BAIL_OUT("dup2 failed: errno %d", errno);
	}
	// nv[0] now names `other[0]`'s socket, which epoll does not know.
	r.remove(s2);
	ok(r.live_count() == 0 && r.counters().ctl_errors == 0, "remove after the fd number was reused is harmless");
	close(nv[0]);
	close(nv[1]);
	close(other[0]);
	close(other[1]);
	close(sv[1]);
}

/**
 * @brief forget() frees a slot without EPOLL_CTL_DEL, so a newer registration
 *        of the same fd number keeps working (the fd guard of ProxySQL_Poll).
 */
void test_forget_keeps_newer_registration() {
	Worker_Reactor r;
	r.init();
	int sv[2];
	make_pair(sv);
	const int num = sv[0];
	const uint32_t s1 = r.add(sv[0], POLLIN, &owner_a);
	close(sv[0]); // the kernel drops the registration; the slot is still live
	int nv[2];
	make_pair(nv);
	if (nv[0] != num && dup2(nv[0], num) != num) {
		BAIL_OUT("dup2 failed: errno %d", errno);
	}
	const uint32_t s2 = r.add(num, POLLIN, &owner_b);
	ok(s2 != Worker_Reactor::INVALID_SLOT && s2 != s1, "the reused fd number is registered in a new slot");
	const uint64_t ctl_before = r.counters().epoll_ctl_calls;
	r.forget(s1);
	ok(r.counters().epoll_ctl_calls == ctl_before, "forget() issues no epoll_ctl()");
	ok(r.live_count() == 1, "forget() frees the old slot");
	poke(nv[1]);
	epoll_event evs[8];
	const int n = poll_now(r, evs);
	Reactor_Slot* rs = n == 1 ? r.resolve(evs[0].data.u64) : nullptr;
	ok(rs != nullptr && rs->owner == &owner_b, "the newer registration still reports");
	r.forget(s1);
	r.forget(Worker_Reactor::INVALID_SLOT);
	ok(r.live_count() == 1, "forget() of a free or unknown slot is a no-op");
	r.remove(s2);
	if (nv[0] != num) close(nv[0]);
	close(num);
	close(nv[1]);
	close(sv[1]);
}

/**
 * @brief ProxySQL_Poll in epoll mode with fds the kernel refuses: a closed fd is
 *        reported to its entry as POLLNVAL (as poll() would) instead of making the
 *        thread leave epoll mode; ENOSPC/ENOMEM alone set attach_failed.
 */
void test_poll_refused_fds() {
	Worker_Epoll_Set es;
	es.init();
	ProxySQL_Poll<MySQL_Data_Stream> p;
	p.epoll_attach_all(&es);
	// a closed fd number (EBADF)
	int pf[2];
	if (pipe(pf) != 0) BAIL_OUT("pipe failed: errno %d", errno);
	const int closed_fd = pf[0];
	close(pf[0]);
	p.add(POLLIN, closed_fd, nullptr, 0);
	p.epoll_flush_attach();
	ok(p.eslot[0] == Worker_Epoll_Set::bad_code(0) && es.bad.size() == 1 && !es.attach_failed,
		"a closed fd is recorded as refused; the thread stays in epoll mode");
	const auto t0 = std::chrono::steady_clock::now();
	int n = p.epoll_wait_ready(5000);
	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
	ok(n == 1 && ms < 1000, "the wait returns at once for a refused fd not yet reported (%d entries, %lld ms)", n, (long long)ms);
	ok(n == 1 && p.epoll_ready_index(0) == 0 && (es.ready[0].revents & POLLNVAL),
		"the refused closed fd is reported to its entry with POLLNVAL");
	n = p.epoll_wait_ready(0);
	ok(n == 1 && p.epoll_ready_index(0) == 0, "it is reported again at the next wait, as poll() would");
	// a file epoll does not support (EPERM): POLLERR, not POLLNVAL
	FILE *tf = tmpfile();
	if (tf == nullptr) BAIL_OUT("tmpfile failed: errno %d", errno);
	p.add(POLLIN, fileno(tf), nullptr, 0);
	p.epoll_flush_attach();
	ok(p.eslot[1] == Worker_Epoll_Set::bad_code(1) && es.bad.size() == 2,
		"a regular file is recorded as refused");
	// a working socket after them
	int sv[2];
	make_pair(sv);
	p.add(POLLIN, sv[0], nullptr, 0);
	ok(p.eslot[2] >= 0, "a socket is registered");
	// remove the first refused entry: the socket moves to index 0
	p.remove_index_fast(0);
	ok(es.bad.size() == 1 && p.eslot[1] == Worker_Epoll_Set::bad_code(0) && es.bad[0].idx == 1,
		"removing a refused entry drops its record and renumbers the other one");
	ok(p.fds[0].fd == sv[0] && p.eslot[0] >= 0, "the socket moved into the freed index");
	poke(sv[1]);
	n = p.epoll_wait_ready(0);
	bool socket_seen = false, file_seen = false;
	for (int k = 0; k < n; k++) {
		const int idx = p.epoll_ready_index(k);
		if (idx == 0 && (es.ready[k].revents & POLLIN)) socket_seen = true;
		if (idx == 1 && (es.ready[k].revents & POLLERR) && !(es.ready[k].revents & POLLNVAL)) file_seen = true;
	}
	ok(socket_seen && file_seen, "the moved socket and the refused file are both reported at their new indexes");
	int sv2[2];
	make_pair(sv2);
	// Bookkeeping bugs abort the process: an fd already in the epoll set (EEXIST) and an
	// fd still held by a live slot, each attached at a second index.
	for (int which = 0; which < 2; which++) {
		const pid_t pid = fork();
		if (pid == 0) {
			if (which == 0) {
				epoll_event ev {};
				ev.events = EPOLLIN;
				epoll_ctl(es.reactor.epoll_fd(), EPOLL_CTL_ADD, sv2[0], &ev);
				p.add(POLLIN, sv2[0], nullptr, 0);
				p.epoll_flush_attach();
			} else {
				p.add(POLLIN, sv[0], nullptr, 0);
			}
			_exit(0);
		}
		int st = 0;
		waitpid(pid, &st, 0);
		if (which == 0) {
			// the epoll instance is shared with the child: drop its registration
			epoll_ctl(es.reactor.epoll_fd(), EPOLL_CTL_DEL, sv2[0], nullptr);
		}
		ok(WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT, "%s aborts the process",
			which == 0 ? "EEXIST on ADD" : "attaching an fd still held by a slot");
	}
	p.epoll_detach_all();
	ok(es.bad.empty() && es.reactor.live_count() == 0, "leaving epoll mode clears every record");
	fclose(tf);
	close(sv[0]); close(sv[1]);
	close(sv2[0]); close(sv2[1]);
	close(pf[1]);
}

/**
 * @brief The ADD of a new entry waits for epoll_flush_attach() (or the wait itself): it
 *        carries the last published mask, and an entry removed before then costs nothing.
 */
void test_poll_deferred_attach() {
	Worker_Epoll_Set es;
	es.init();
	ProxySQL_Poll<MySQL_Data_Stream> p;
	p.epoll_attach_all(&es);
	const auto calls = [&]() { return (unsigned long long)es.reactor.counters().epoll_ctl_calls; };
	int a[2], b[2], c[2];
	make_pair(a);
	make_pair(b);
	make_pair(c);

	// A backend as a query uses it: attached for writing, only read from by the wait.
	p.add(POLLIN | POLLOUT, a[0], nullptr, 0);
	ok(calls() == 0 && p.eslot[0] >= 0, "add() reserves a slot without a syscall");
	p.fds[0].events = POLLIN;
	p.epoll_publish(0);
	ok(calls() == 0, "publishing a mask before the first wait costs no syscall");
	int n = p.epoll_wait_ready(0);
	ok(n == 0 && calls() == 1, "the wait registers the fd with the last mask: one ADD, no POLLOUT (%d entries, %llu calls)", n, calls());
	poke(a[1]);
	n = p.epoll_wait_ready(1000);
	ok(n == 1 && p.epoll_ready_index(0) == 0 && es.ready[0].revents == POLLIN, "its input is reported");
	p.remove_index_fast(0);
	ok(calls() == 2, "one ADD and one DEL for the whole attachment (%llu calls)", calls());

	// Attached and removed between two waits.
	p.add(POLLIN, a[0], nullptr, 0);
	p.remove_index_fast(0);
	p.epoll_flush_attach();
	ok(calls() == 2 && es.reactor.live_count() == 0, "an entry removed before the wait costs no syscall");

	// Removed and attached again under the same fd number, then moved by a swap-removal.
	p.add(POLLIN, b[0], nullptr, 0);
	p.add(POLLIN, a[0], nullptr, 0);
	p.remove_index_fast(1);
	p.add(POLLIN, a[0], nullptr, 0);
	p.add(POLLIN, c[0], nullptr, 0);
	p.remove_index_fast(0); // c moves to index 0
	p.epoll_flush_attach();
	ok(calls() == 4 && es.reactor.live_count() == 2 && es.pending_attach.empty(),
		"one ADD for each of the two remaining entries (%llu calls)", calls());
	drain(a[0]);
	poke(c[1]);
	n = p.epoll_wait_ready(1000);
	ok(n == 1 && p.epoll_ready_index(0) == 0 && p.fds[0].fd == c[0],
		"an entry moved before its ADD is reported at its new index");

	// Entries still waiting for their ADD when the thread leaves epoll mode.
	p.add(POLLIN, b[0], nullptr, 0);
	const unsigned long long before = calls();
	p.epoll_detach_all();
	ok(calls() == before + 2 && es.reactor.live_count() == 0 && es.pending_attach.empty(),
		"leaving epoll mode sends a DEL only for registered fds");
	for (int *s : { a, b, c }) {
		close(s[0]);
		close(s[1]);
	}
}

} // namespace

int main() {
	plan(91);
	test_init_minimal();

	test_add_remove_and_level_triggering();
	test_add_rejections();
	test_empty_mask_reports_hup();
	test_stale_token_after_fd_reuse();
	test_widen_eager_narrow_lazy();
	test_lazy_narrow_then_widen_rereports();
	test_handover();
	test_remove_closed_fd();
	test_forget_keeps_newer_registration();
	test_poll_refused_fds();
	test_poll_deferred_attach();

	test_cleanup_minimal();
	return exit_status();
}

#else /* !(PROXYSQL40 && __linux__) */

int main() {
	plan(1);
	skip(1, "Worker_Reactor requires PROXYSQL40 on Linux");
	return exit_status();
}

#endif
