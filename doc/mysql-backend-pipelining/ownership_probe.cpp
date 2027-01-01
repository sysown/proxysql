#ifdef PROXYSQL40
#include "policy_model.h"
// Executable design sketch. Build with the v3.1 headers as described in worker-ownership.md.
// PgSQL_Waiter_Lists is also MySQL_Thread's waiter list. This single-threaded
// fixture serializes all pool operations as if under the HGM lock.
#include "PgSQL_Waiter_List.h"

#include <cstdlib>
#include <deque>
#include <iostream>
#include <poll.h>
#include <string>

static void check(bool ok, const char* message) {
	if (!ok) {
		std::cerr << "FAIL " << message << '\n';
		std::exit(1);
	}
}

constexpr unsigned hid = 17;

struct Server {
	struct Used {
		int count = 1;
		int conns_length() const { return count; }
	} used;
	Used* ConnectionsUsed = &used;
	int max_connections = 1;
	uint64_t pool_hold_turn = 0;
};

// One ordinary physical checkout waiter. The owner worker waits locally,
// the peer through the real PoolFairness control-pipe subscription.
struct Waiter {
	struct Stream { unsigned long long max_connect_time = 1000000; } stream;
	struct Backend { Stream* server_myds; } backend{&stream};
	Backend* mybe = &backend;
	struct Worker { uint64_t curtime = 100; int pipefd[2] = {-1, -1}; } worker;
	Worker* thread = &worker;
	bool mirror = false, last_pool_ff = false, last_pool_gtid = false;
	int last_pool_max_lag_ms = -1;
	PgSQL_Waiter_Node waiter_node;
	PgSQL_Waiter_Lists lists{[](PoolFairness::Waiter& w) { w.cancel(); }};

	Waiter(PoolFairness& pool, bool local_only) {
		check(pipe(worker.pipefd) == 0, "control pipe");
		waiter_node.hid = hid;
		waiter_node.session = this;
		lists.admit(this);
		lists.push_back(waiter_node);
		lists.observe_miss(hid, this, pool, local_only);
		check(lists.local_only(hid) == local_only, "waiter scope");
		check(lists.prepare_poll(worker.curtime, 100) > 0, "waiter can sleep");
	}

	bool signaled() const {
		pollfd fd{worker.pipefd[0], POLLIN, 0};
		const int rc = poll(&fd, 1, 0);
		check(rc >= 0, "poll");
		return rc == 1 && (fd.revents & POLLIN);
	}

	~Waiter() {
		lists.finish_poll();
		lists.unlink(waiter_node);
		close(worker.pipefd[0]);
		close(worker.pipefd[1]);
	}
};

// The proposed part. One physical attachment exists before and after transfer.
// Each request gets a unique serial. A sent orphan still consumes a reply.
struct Lease {
	struct Slot { unsigned serial; bool sent = false; bool live = true; };
	enum class State { Exclusive, Shared, Draining, Retired };
	State state = State::Exclusive;
	std::deque<Slot> slots;
	unsigned next_serial = 1;
	Server& server;
	PoolFairness& pool;
	PgSQL_Waiter_Lists& local;

	Lease(Server& s, PoolFairness& p, Waiter& owner) : server(s), pool(p), local(owner.lists) {}
	Lease(const Lease&) = delete;
	Lease& operator=(const Lease&) = delete;

	unsigned submit() {
		if (state != State::Shared || slots.size() == 2) return 0;
		slots.push_back({next_serial++});
		return slots.back().serial;
	}

	void disconnect(unsigned serial) {
		for (auto it = slots.begin(); it != slots.end(); ++it) {
			if (it->serial != serial) continue;
			if (it->sent) it->live = false;
			else slots.erase(it);
			return;
		}
	}

	unsigned reply() {
		check(!slots.empty() && slots.front().sent, "reply without sent command");
		const auto slot = slots.front();
		slots.pop_front();
		return slot.live ? slot.serial : 0;
	}

	bool retire() {
		if (state != State::Draining || !slots.empty()) return false;
		state = State::Retired;
		local.backend_detached(hid);
		--server.used.count; // model HGM removing the connection under its lock
		pool.released(&server, [] { return uint64_t{200}; });
		return true;
	}
};

static void exercise_policy() {
	using namespace pipeline_model;
	Policy p;
	SampleWindow history;
	Candidate c;
	c.approved_read = true;
	c.frontend_autocommit = c.frontend_transaction_free = true;
	c.backend_autocommit = c.backend_transaction_free = true;
	c.backend_status = 2;
	c.ordinary_checks_pass = c.no_setup_required = c.schema_approved = c.route_eligible = true;
	c.requested.known = c.backend_multiplexable = true;
	c.requested.username = "reader";
	c.requested.schema = "fixture";
	c.requested.variables = {{"sql_select_limit", "0"}, {"time_zone", "+02:00"}};
	c.lease = c.requested;
	c.handle_warnings = true;
	bool session_multiplexable = true;
	unsigned pipeline_visits = 0;
	auto choose = [&](Time now, Admission rule) {
		return dispatch(session_multiplexable, [&] {
			++pipeline_visits;
			return history.decide(now, p, rule, c);
		});
	};
	p.warnings = Warnings::Capture;
	check(choose(0, Admission::Allow) == Action::Ordinary, "off by default");
	p.enabled = true;
	p.warnings.reset();
	check(choose(0, Admission::Allow) == Action::Ordinary, "missing warning mode");
	p.warnings = Warnings::Ignore;
	check(choose(0, Admission::Allow) == Action::Ordinary, "incompatible warning settings");
	c.handle_warnings = false;
	c.log_warnings = true;
	check(choose(0, Admission::Allow) == Action::Ordinary, "logging incompatible with ignore");
	c.log_warnings = false;
	check(choose(0, Admission::Allow) == Action::Pipeline, "explicit ignore");
	p.warnings = Warnings::Capture;
	check(choose(0, Admission::Allow) == Action::Ordinary, "capture needs warning handling");
	c.handle_warnings = true;
	check(choose(0, Admission::Allow) == Action::Pipeline, "matching nondefault state");

	c.frontend_autocommit = false;
	history.observe_ordinary(0, 100, true, p, Admission::Learn, c);
	check(history.good == 0, "no training on ineligible traffic");
	c.frontend_autocommit = true;
	for (unsigned i = 0; i < p.samples; ++i) {
		check(choose(i, Admission::Learn) == Action::Ordinary, "cold digest");
		history.observe_ordinary(i, 100, true, p, Admission::Learn, c);
	}
	auto aged = history;
	check(aged.decide(60000000 + p.samples, p, Admission::Learn, c) == Action::Ordinary,
	      "idle digest expires");
	aged.observe_ordinary(60000000 + p.samples, 100, true, p, Admission::Learn, c);
	check(aged.good == 1, "idle digest relearns");
	const Candidate valid = c;
	const unsigned before = pipeline_visits;
	session_multiplexable = false;
	for (bool shadow : {false, true}) {
		p.shadow = shadow;
		check(choose(100, Admission::Allow) == Action::Ordinary, "pinned session ignores allow");
		check(choose(100, Admission::Learn) == Action::Ordinary, "pinned session ignores warm digest");
	}
	check(pipeline_visits == before, "pinned session never enters pipeline selection");
	p.shadow = false;
	session_multiplexable = true;
	check(choose(100, Admission::Learn) == Action::Pipeline && pipeline_visits == before + 1,
	      "selection resumes only after ordinary multiplexing resumes");
	std::cout << "PASS pinned session bypasses pipeline selection and shadow evaluation\n";
	auto veto = [&] {
		check(choose(100, Admission::Allow) == Action::Ordinary, "allow cannot override safety");
		check(choose(100, Admission::Learn) == Action::Ordinary, "warm sample cannot override safety");
		c = valid;
	};
	for (auto flag : {&Candidate::frontend_autocommit, &Candidate::frontend_transaction_free,
	                  &Candidate::backend_autocommit, &Candidate::backend_transaction_free,
	                  &Candidate::backend_multiplexable, &Candidate::ordinary_checks_pass, &Candidate::no_setup_required,
	                  &Candidate::schema_approved, &Candidate::route_eligible}) {
		c.*flag = false;
		veto();
	}
	for (auto side : {&Candidate::requested, &Candidate::lease}) {
		auto& state = c.*side;
		state.username = "other_reader";
		veto();
		state.schema = "other";
		veto();
		state.schema.reset();
		veto();
		state.variables["sql_select_limit"] = "DEFAULT";
		veto();
		state.variables.erase("time_zone");
		veto();
		state.tracked_flags ^= 2; // CLIENT_FOUND_ROWS
		veto();
		state.known = false;
		veto();
	}
	c.requested.variables["time_zone"] = "+00:00";
	check(choose(100, Admission::Allow) == Action::Ordinary, "skip incompatible lease");
	check(c.lease.variables.at("time_zone") == "+02:00", "no reconfiguration");
	c.lease = c.requested; // choose a second, already compatible lease
	check(choose(100, Admission::Allow) == Action::Pipeline, "compatible second lease");
	c = valid;
	std::cout << "PASS as-is reuse, nondefault settings, symmetric mismatches and multiplex vetoes\n";
	for (auto status : {0, 1, 3, 0x2002, 0x2003}) {
		c.backend_status = status;
		veto();
	}
	c.approved_read = false;
	veto();
	std::cout << "PASS independent transaction, autocommit, state, schema and routing vetoes\n";
	p.shadow = true;
	check(choose(100, Admission::Learn) == Action::Shadow, "shadow only");
	p.shadow = false;
	check(choose(100, Admission::Learn) == Action::Pipeline, "warm digest");
	check(choose(100, Admission::Deny) == Action::Ordinary, "explicit denial");
	history.observe_ordinary(2000, p.fast_us + 1, true, p, Admission::Learn, c);
	check(choose(2001, Admission::Allow) == Action::Ordinary, "quarantine overrides allow");
	check(choose(history.resume_at, Admission::Learn) == Action::Ordinary, "must relearn");
	std::cout << "PASS admission, warning policy, shadow, cold start and quarantine\n";

	Head head{0, 0};
	check(head.check(100, p) == Watch::Run, "healthy head");
	check(head.check(p.fast_us, p) == Watch::StopRefill, "soft limit");
	check(head.check(p.stall_us, p) == Watch::Retire, "no progress");
	Head streaming{0, 0};
	for (Time now = 4000; now < p.head_limit_us; now += 4000) {
		check(streaming.check(now, p) == Watch::StopRefill, "no premature stall");
		streaming.last_progress = now;
	}
	check(streaming.check(p.head_limit_us, p) == Watch::Retire, "absolute limit despite progress");

	Request slot{Progress::PossiblySent, 50000};
	auto resolve = [&] { return slot.resolve(10000, p, true, true, true); };
	slot.retries = 1;
	slot.replay_safe = true;
	check(resolve() == Outcome::Fail, "no implicit replay");
	p.replay_reads = true;
	check(resolve() == Outcome::ReplayOnce, "explicit replay");
	check(slot.resolve(10000, p, true, false, true) == Outcome::Fail, "unconfirmed termination");
	check(slot.resolve(10000, p, true, true, false) == Outcome::Fail, "replay budget exhausted");
	check(slot.resolve(10000, p, false, true, true) == Outcome::Fail, "non-watchdog abort");
	check(slot.resolve(slot.deadline, p, true, true, true) == Outcome::Fail, "expired");
	slot.replayed = true;
	check(resolve() == Outcome::Fail, "second replay");
	slot.replayed = false;
	slot.cancelled = true;
	check(resolve() == Outcome::Fail, "cancelled");
	slot.cancelled = false;
	slot.progress = Progress::Unsent;
	check(resolve() == Outcome::NormalCheckout, "unsent fallback");
	slot.progress = Progress::ResponseStarted;
	check(resolve() == Outcome::Fail, "partial backend reply");
	slot.visible = true;
	check(resolve() == Outcome::CloseFrontend, "partial client output");
	slot.progress = Progress::Complete;
	check(resolve() == Outcome::Keep, "committed result");
	std::cout << "PASS watchdog, absolute limit, fallback and replay exclusions\n";
}

int main() {
	exercise_policy();
	PoolFairness pool;
	{
		// Negative control for the tempting detach/reattach implementation.
		Waiter owner(pool, true);
		owner.lists.backend_detached(hid);
		check(owner.lists.retry_due(hid, 101, false), "ordinary detach triggers local retry");
		std::cout << "PASS detach during transfer would trigger a needless checkout\n";
	}

	Server server;
	Waiter owner(pool, true);
	Waiter peer(pool, false);
	Lease lease(server, pool, owner);
	lease.state = Lease::State::Shared;
	const unsigned a = lease.submit(), b = lease.submit();
	check(a && b && !lease.submit(), "bounded admission");
	for (auto& s : lease.slots) s.sent = true;
	lease.disconnect(a);
	check(!lease.submit(), "sent orphan retains credit");
	check(lease.reply() == 0, "discard exactly the orphan reply");
	const unsigned c = lease.submit();
	check(c != 0, "refill before draining");
	lease.disconnect(c);
	const unsigned d = lease.submit();
	check(d && d != c, "unsent removal and fresh identity");
	lease.disconnect(c); // stale cancellation
	lease.slots.back().sent = true;
	lease.state = Lease::State::Draining;
	check(!lease.retire() && lease.reply() == b, "live follower keeps its own reply");
	check(!lease.submit() && lease.reply() == d, "drain refuses refill");
	std::cout << "PASS orphan, unsent withdrawal, stale cancellation and FIFO drain\n";

	check(server.used.count == 1, "one physical checkout");
	check(!owner.lists.retry_due(hid, 199, false), "no local retry on slot completion");
	check(!peer.signaled() && !peer.lists.retry_due(hid, 199, false), "no shared wake");
	check(lease.retire() && !lease.retire() && server.used.count == 0, "exactly one retirement");
	check(owner.lists.retry_due(hid, 200, false), "local-only waiter retries on real detach");
	check(peer.signaled() && peer.lists.retry_due(hid, 200, false), "shared waiter notified");
	check(pool.defer(&owner.waiter_node.request, &server, [] { return uint64_t{201}; }),
		"local retry respects peer's reserved turn");
	check(!pool.defer(&peer.waiter_node.request, &server, [] { return uint64_t{201}; }),
		"peer can acquire published capacity");
	std::cout << "PASS only physical retirement wakes waiters and preserves the peer's turn\n";
}
#endif // PROXYSQL40
