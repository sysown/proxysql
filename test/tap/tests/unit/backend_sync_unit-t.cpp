/**
 * @file backend_sync_unit-t.cpp
 * @brief Unit tests for backend variable sync decisions.
 *
 * @see Phase 3.6 (GitHub issue #5494)
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "BackendSyncDecision.h"
#ifdef PROXYSQL31
#include <array>
#include "Backend_Pipeline_Config.h"

static void test_pipeline_shadow() {
	using namespace backend_pipeline;
	struct Slot { uint64_t deadline; bool recipient = true; uint64_t timeout = 0; };
	std::array<Slot, 4> pending {{{500}, {100}, {300}, {0}}};
	ok(next_deadline(pending, 0) == 100 && next_deadline(pending, 2) == 300 && next_deadline(pending, 3) == 0,
	   "the earliest deadline of a waiting client is not delayed by the running command");
	pending[1].recipient = false;
	ok(next_deadline(pending, 0) == 300 && next_deadline(pending, 1) == 100,
	   "a command without a client has a deadline only while it runs");
	pending[1].timeout = 50;
	pending[2].timeout = 50;
	start_deadline(pending[1], 1000);
	start_deadline(pending[2], 1000);
	ok(pending[1].deadline == 1050 && pending[2].deadline == 300,
	   "an abandoned command may run for its own timeout once it starts");
	ok(earlier_deadline(300, 200) == 200 && earlier_deadline(300, 0) == 300 &&
	   earlier_deadline(0, 200) == 200 && earlier_deadline(0, 0) == 0,
	   "watchdog and query deadlines can each be disabled independently");
	Policy policy;
	Settings overrides;
	auto defaults = Settings::defaults();
	auto config = nlohmann::json::parse(R"({"max_connections_pct":40,"depth":8,"stall_ms":-1})");
	ok(!configure_limits(config, overrides), "invalid stall timeout cannot disable the watchdog");
	config["stall_ms"] = 0u;
	ok(configure_limits(config, overrides) && !overrides.effective(defaults).capacity().stall_ms,
	   "an explicit zero disables the stall timeout");
	config["depth"] = 0u;
	config["cooldown_ms"] = 0u;
	config["max_connections_pct"] = 0u;
	ok(configure_limits(config, overrides) && !overrides.depth && !overrides.cooldown_ms && !overrides.max_connections_pct,
	   "zero depth, percentage and cooldown are valid numeric settings");
	config["enabled"] = false;
	ok(!configure_limits(config, overrides), "retired enable field cannot silently activate a hostgroup");
	config = nlohmann::json::parse(R"({"mode":2,"depth":8})");
	ok(configure_limits(config, overrides), "numeric hostgroup mode is accepted");
	defaults.mode = 0;
	defaults.max_connections_pct = 75;
	defaults.cooldown_ms = 250;
	auto effective = overrides.effective(defaults);
	ok(effective.mode == 2 && effective.depth == 8 && effective.max_connections_pct == 75 && effective.cooldown_ms == 250,
	   "hostgroup overrides inherit other global settings");
	defaults.max_connections_pct = 0;
	effective = overrides.effective(defaults);
	ok(effective.mode == 2 && effective.policy().warnings == Warnings::Disabled && effective.capacity().max_leases(40) == 0,
	   "zero inherited capacity disables admission while the hostgroup mode remains set");
	Selection route;
	route.apply({7, Admission::Allow}, 17, false);
	ok(route.allows(17) && !route.allows(18), "admission follows the selected hostgroup");
	route.apply({0, Admission::Deny}, -1, false);
	route.apply({8, Admission::Allow}, 17, false);
	ok(!route.allows(17), "a denial survives subsequent routing rules");
	route = {};
	route.apply({9, Admission::Learn}, 17, true);
	ok(!route.allows(17), "a rewritten query cannot train the original digest");
	// No variable strings or per-request allocation are needed for timing.
	struct Hostgroup { unsigned hid; } hg {17};
	struct Server { Hostgroup* myhgc; unsigned port; const char* address; } server {&hg, 3306, "localhost"};
	struct Userinfo { uint64_t hash; } userinfo {10};
	struct Connection {
		Server* parent;
		Userinfo* userinfo;
		uint32_t var_hash[3];
	} conn {&server, &userinfo, {1, 2, 0}};
	route = {Admission::Allow, 7, 17};
	const auto key_for = [&](uint64_t digest) {
		return history_key(conn, route, digest, 1, 1, 0, 3, [](int i) { return i == 1; });
	};
	const auto key = key_for(100);
	ok(key == key_for(100) && key != key_for(101), "timing history distinguishes query digests");
	conn.var_hash[1]++;
	ok(key == key_for(100), "non-semantic variable changes do not fragment history");
	conn.var_hash[0]++;
	ok(key != key_for(100), "tracked variable changes produce a separate timing history");
	const auto changed = key_for(100);
	userinfo.hash++;
	ok(changed != key_for(100), "identity and schema hash changes produce a separate timing history");
	History lookups;
	policy.samples = 1;
	lookups.get(key).observe(100, policy, true);
	ok(!lookups.ready(changed, 101, policy, Admission::Learn) &&
	   lookups.ready(changed, 101, policy, Admission::Allow),
	   "a missing timing sample follows the configured admission mode");
	for (uint64_t i = 1; i < 400; ++i)
		lookups.ready(key + i, 101, policy, Admission::Learn);
	ok(lookups.ready(key, 101, policy, Admission::Learn),
	   "checking other keys cannot evict learned timing state");
	Observation obs;
	History samples;
	unsigned long long counts[counter_count] {};
	obs.before_sync();
	obs.start(samples, 17, Admission::Allow, 500, counts);
	obs.elapsed = 50;
	obs.result(true, counts);
	ok(!obs.eligible, "a completed observation cannot promote a later checkout");
	obs.finish(samples, true, true, 550, counts);
	ok(counts[as_is] == 1 && counts[eligible] == 1 && counts[completed] == 1 && counts[post_pin] == 1,
	   "a successful result can still pin the backend");
	ok(counts[cooldown_starts] == 1 && !samples.get(obs.key).ready(551, obs.policy, Admission::Allow),
	   "post-response pinning starts cooldown");
	Observation synced;
	synced.before_sync();
	synced.before_sync();
	synced.start(samples, 17, Admission::Allow, 560, counts);
	ok(counts[as_is] == 1 && counts[setup] == 1,
	   "a second verification pass records ordinary setup without repeating the match");
	Capacity capacity;
	capacity.max_connections_pct = 40;
	ok(capacity.max_leases(40) == 16 && capacity.max_leases(80) == 32,
	   "same hostgroup percentage scales with each server limit");
	ok(capacity.max_leases(9) == 3 && capacity.max_leases(2) == 0,
	   "round down without exceeding the percentage");
	capacity.max_connections_pct = 100;
	ok(capacity.max_leases(40) == 39 && capacity.max_leases(1) == 0 && capacity.max_leases(0) == 0,
	   "keep capacity available for ordinary checkout");
	capacity.max_connections_pct = 101;
	ok(capacity.max_leases(40) == 0 && Capacity{}.max_leases(40) == 16,
	   "invalid percentage cannot allocate leases; default capacity is 40 percent");
	capacity = {};
	capacity.depth = 0;
	ok(capacity.max_leases(40) == 0, "zero depth disables leases");
	capacity = {};
	capacity.max_connections_pct = 0;
	ok(capacity.max_leases(40) == 0, "zero percent disables leases");
	Window w;
	Policy p;
	History history;
	ok(p.fast_us == 500000 && p.cooldown_ms == 1000, "default ceiling 500 ms, cooldown one second");
	history.checkout(1, 10000, 10000);
	history.checkout(1, 10000, 10001);
	ok(history.threshold(1, 10000, p) == 500000, "ignore empty or reversed wait intervals");
	history.checkout(1, 11000, 7000);
	auto dispatched = history.threshold(1, 11000, p);
	ok(dispatched == 4000 && history.threshold(2, 11000, p) == 500000,
	   "wait-derived budget is local to the hostgroup");
	history.checkout(1, 24000, 12000);
	ok(history.threshold(1, 24000, p) == 12000 && dispatched == 4000,
	   "longer waits increase future budgets without retiming in-flight work");
	for (unsigned i = 0; i < 62; ++i) history.checkout(1, 25000, 20000);
	ok(history.threshold(1, 25000, p) == 5000, "p95 drops an isolated long checkout");
	history.checkout(1, 510000, 509000);
	ok(history.threshold(1, 510000, p) == 5000 &&
	   history.threshold(1, 1000000, p) == 1000 &&
	   history.threshold(1, 1500000, p) == p.fast_us, "lower waits replace stale pressure and idle history expires");
	history.checkout(2, 700000, 100000);
	p.fast_us = 3000;
	ok(history.threshold(2, 700000, Policy{}) == 500000 &&
	   history.threshold(2, 700000, p) == 3000, "a long checkout never overrides a configured ceiling");
	ok(!slow_response(4000, 0, dispatched, 500000), "a completion exactly at the budget is fast");
	ok(!slow_response(9000, 6000, dispatched, 500000) && slow_response(11000, 6000, dispatched, 500000),
	   "only the follower's own interval counts toward the adaptive threshold");
	ok(slow_response(9000, 6000, dispatched, 8000), "the ceiling applies even to followers delayed by a prior command");
	p.fast_us = 1000;
	p.samples = 2;
	w = {};
	w.observe(100, p, true);
	ok(!w.ready(101, p, Admission::Learn) && w.ready(101, p, Admission::Allow), "learn starts cold");
	w.observe(200, p, true);
	ok(w.ready(201, p, Admission::Learn) && !w.ready(60000201, p, Admission::Learn), "promotion and expiry");
	ok(w.observe(300, p, !slow_response(1001, 0, 1000, p.fast_us)), "first slow result starts cooldown");
	ok(!w.observe(999999, p, false) && w.resume_at == 1000300,
	   "another slow result during cooldown neither counts nor extends it");
	ok(!w.ready(1000299, p, Admission::Allow) && w.ready(1000300, p, Admission::Allow) &&
	   !w.ready(1000300, p, Admission::Learn),
	   "slow read forces cooldown and relearning");
	w.observe(30000300, p, false);
	ok(!w.ready(30000301, p, Admission::Allow), "failed read forces cooldown");
	w = {};
	p.cooldown_ms = 0;
	w.observe(100, p, true);
	w.observe(200, p, true);
	ok(!w.observe(300, p, false) && w.ready(301, p, Admission::Allow) &&
	   !w.ready(301, p, Admission::Learn), "zero cooldown preserves immediate allow and resets learning");
}
#endif

static void test_no_sync_needed() {
	int a = determine_backend_sync_actions("user", "user", "db", "db", true, true);
	ok(a == SYNC_NONE, "no sync: all match");

	a = determine_backend_sync_actions("user", "user", "db", "db", false, false);
	ok(a == SYNC_NONE, "no sync: autocommit both false");
}

static void test_schema_mismatch() {
	int a = determine_backend_sync_actions("user", "user", "app_db", "other_db", true, true);
	ok((a & SYNC_SCHEMA) != 0, "schema mismatch: SYNC_SCHEMA set");
	ok((a & SYNC_USER) == 0, "schema mismatch: SYNC_USER not set");
}

static void test_user_mismatch() {
	int a = determine_backend_sync_actions("alice", "bob", "db", "db", true, true);
	ok((a & SYNC_USER) != 0, "user mismatch: SYNC_USER set");
	// Schema check skipped when user differs (CHANGE USER handles schema)
	ok((a & SYNC_SCHEMA) == 0, "user mismatch: SYNC_SCHEMA not set (handled by CHANGE USER)");
}

static void test_user_and_schema_mismatch() {
	int a = determine_backend_sync_actions("alice", "bob", "db1", "db2", true, true);
	ok((a & SYNC_USER) != 0, "user+schema: SYNC_USER set");
	ok((a & SYNC_SCHEMA) == 0, "user+schema: schema handled by user change");
}

static void test_autocommit_mismatch() {
	int a = determine_backend_sync_actions("user", "user", "db", "db", true, false);
	ok((a & SYNC_AUTOCOMMIT) != 0, "autocommit mismatch: SYNC_AUTOCOMMIT set");
	ok((a & SYNC_SCHEMA) == 0, "autocommit mismatch: no other sync");
}

static void test_multiple_mismatches() {
	int a = determine_backend_sync_actions("user", "user", "db1", "db2", true, false);
	ok((a & SYNC_SCHEMA) != 0, "multi: SYNC_SCHEMA set");
	ok((a & SYNC_AUTOCOMMIT) != 0, "multi: SYNC_AUTOCOMMIT set");
}

static void test_null_handling() {
	// null users — no crash
	// Asymmetric NULL: one side null, other not → mismatch
	int a = determine_backend_sync_actions(nullptr, "user", "db", "db", true, true);
	ok((a & SYNC_USER) != 0, "null client_user + non-null backend → SYNC_USER");

	a = determine_backend_sync_actions("user", nullptr, "db", "db", true, true);
	ok((a & SYNC_USER) != 0, "non-null client_user + null backend → SYNC_USER");

	// Both null → no mismatch
	a = determine_backend_sync_actions(nullptr, nullptr, "db", "db", true, true);
	ok(a == SYNC_NONE, "both users null → no sync");

	// Schema asymmetric null
	a = determine_backend_sync_actions("user", "user", nullptr, "db", true, true);
	ok((a & SYNC_SCHEMA) != 0, "null client_schema + non-null backend → SYNC_SCHEMA");
}

int main() {
#ifdef PROXYSQL31
	plan(64);
	test_pipeline_shadow();
#else
	plan(17);
#endif
	int rc = test_init_minimal();
	ok(rc == 0, "test_init_minimal() succeeds");

	test_no_sync_needed();           // 2
	test_schema_mismatch();          // 2
	test_user_mismatch();            // 2
	test_user_and_schema_mismatch(); // 2
	test_autocommit_mismatch();      // 2
	test_multiple_mismatches();      // 2
	test_null_handling();            // 4
	// Total: 1+2+2+2+2+2+2+4 = 17

	test_cleanup_minimal();
	return exit_status();
}
