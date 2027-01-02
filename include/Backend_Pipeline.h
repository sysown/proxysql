#ifndef __CLASS_BACKEND_PIPELINE_H
#define __CLASS_BACKEND_PIPELINE_H

#ifdef PROXYSQL31
namespace pgsql_pipeline { struct Lease; }
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <cstdint>
#include <unordered_map>
#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif

// Shared admission, capacity and timing policy.
namespace backend_pipeline {
#ifdef PROXYSQL40
inline constexpr bool enabled_by_default = true;
#else
inline constexpr bool enabled_by_default = false;
#endif
enum class Admission : uint8_t { None, Deny, Allow, Learn };
enum class Warnings : uint8_t { Disabled, Capture, Ignore, InBand, Default };

// Published atomically by the hostgroup reload path.
struct Policy {
	constexpr Policy(Warnings mode = Warnings::Disabled) : warnings(mode) {}
	uint32_t fast_us = 500000; // configured ceiling, clipped locally at dispatch
	uint16_t cooldown_ms = 1000;
	uint8_t samples = 32;
	Warnings warnings = Warnings::Disabled;
};

// A follower's own observed interval starts at the preceding reply.
// The configured ceiling always applies to the full dispatch-to-reply time.
inline bool slow_response(uint64_t elapsed, uint64_t preceding, uint32_t threshold, uint32_t ceiling) {
	return elapsed > ceiling || elapsed - std::min(elapsed, preceding) > threshold;
}

// The hostgroup supplies one percentage. Each server applies it to its
// own current limit, even after a runtime change to the server configuration alone.
struct Capacity {
	uint32_t stall_ms = 0;
	uint8_t max_connections_pct = 40;
	uint8_t depth = 64;

	int64_t max_leases(int64_t connections) const {
		if (connections < 2 || !depth || !max_connections_pct || max_connections_pct > 100) return 0;
		// Floor the percentage and leave an ordinary checkout available.
		// Split the product to avoid overflowing for large server limits.
		if (max_connections_pct == 100) return connections - 1;
		return (connections / 100) * max_connections_pct +
			(connections % 100) * max_connections_pct / 100;
	}
};

// A negative value denotes an inherited hostgroup setting. Global values use
// the existing bounded integer variable interface.
struct Settings {
	int mode = -1;
	int fast_us = -1;
	int samples = -1;
	int cooldown_ms = -1;
	int max_connections_pct = -1;
	int depth = -1;
	int stall_ms = -1;
	int capture_warnings = -1;
	int connector_bypass = -1;
	Warnings warnings = Warnings::Default;

	static Settings defaults() {
		Settings settings;
		settings.mode = enabled_by_default;
		settings.fast_us = Policy{}.fast_us;
		settings.samples = Policy{}.samples;
		settings.cooldown_ms = Policy{}.cooldown_ms;
		settings.max_connections_pct = Capacity{}.max_connections_pct;
		settings.depth = Capacity{}.depth;
		settings.stall_ms = Capacity{}.stall_ms;
		settings.capture_warnings = enabled_by_default ? 2 : 0;
		settings.connector_bypass = enabled_by_default;
		return settings;
	}

	bool overridden() const {
		return mode >= 0 || fast_us >= 0 || samples >= 0 || cooldown_ms >= 0 ||
			max_connections_pct >= 0 || depth >= 0 || stall_ms >= 0 || warnings != Warnings::Default;
	}

	Settings effective(const Settings& defaults) const {
		Settings result = *this;
		const auto inherit = [](int& value, int fallback) { if (value < 0) value = fallback; };
		inherit(result.mode, defaults.mode);
		inherit(result.fast_us, defaults.fast_us);
		inherit(result.samples, defaults.samples);
		inherit(result.cooldown_ms, defaults.cooldown_ms);
		inherit(result.max_connections_pct, defaults.max_connections_pct);
		inherit(result.depth, defaults.depth);
		inherit(result.stall_ms, defaults.stall_ms);
		inherit(result.capture_warnings, defaults.capture_warnings);
		inherit(result.connector_bypass, defaults.connector_bypass);
		return result;
	}

	Policy policy() const {
		Policy result { depth && max_connections_pct ? warnings : Warnings::Disabled };
		result.fast_us = fast_us;
		result.samples = samples;
		result.cooldown_ms = cooldown_ms;
		return result;
	}

	Capacity capacity() const {
		return {static_cast<uint32_t>(stall_ms), static_cast<uint8_t>(max_connections_pct), static_cast<uint8_t>(depth)};
	}
};

// Once sealed, each slot holds the earliest deadline for itself and its
// followers. Advancing the head removes completed commands from the timer.
inline uint64_t earlier_deadline(uint64_t a, uint64_t b) {
	return a && b ? std::min(a, b) : (a ? a : b);
}

// The next deadline that can act. A waiting client has its own, and the running
// command (the head) has one even after its client left. A command still queued for
// a client that left is only drained, so it has none until it starts.
template<class Slots>
uint64_t next_deadline(const Slots& slots, size_t head) {
	uint64_t next = 0;
	for (size_t i = head; i < slots.size(); ++i)
		if (i == head || slots[i].recipient) next = earlier_deadline(next, slots[i].deadline);
	return next;
}

// Called when a command becomes the running one. If its client already left, possibly
// because the deadline passed while it was queued, the command may still run for as
// long as its own timeout allows.
template<class Slot>
void start_deadline(Slot& slot, uint64_t now) {
	if (!slot.recipient && slot.timeout) slot.deadline = now + slot.timeout;
}

// Bound the bytes sent and not answered yet to reduce the chance of both ends
// blocking on writes. A command sent with nothing ahead of it is exempt: the
// server reads all of it before it answers.
inline constexpr size_t send_window = 32 * 1024;

template<typename Worker, typename Clock>
void drive(Worker& worker, bool flush, Clock clock) {
	auto& pipelines = worker.pipelines;
	for (size_t i = 0; i < pipelines.size();) {
		auto* lease = pipelines[i];
		if (!lease->drive(flush)) {
			lease->retire(false);
			delete lease;
			pipelines[i] = pipelines.back();
			pipelines.pop_back();
			continue;
		}
		if (const auto deadline = flush ? lease->expires() : 0) {
			const auto now = clock();
			const auto remaining = deadline > now ? deadline - now : 1;
			if (!worker.mypolls.poll_timeout || remaining < worker.mypolls.poll_timeout)
				worker.mypolls.poll_timeout = std::min<uint64_t>(remaining, UINT32_MAX);
		}
		++i;
	}
}

template<typename Worker>
void shutdown(Worker& worker) {
	auto& pipelines = worker.pipelines;
	for (auto* lease : pipelines) {
		lease->retire(true);
		delete lease;
	}
	pipelines.clear();
}

template<typename Server>
bool reserve(Server* server, const Capacity& capacity) {
	const auto limit = capacity.max_leases(server->shared_max_connections.load());
	auto count = server->pipeline_leases.load();
	do {
		if (count >= limit) return false;
	} while (!server->pipeline_leases.compare_exchange_weak(count, count + 1));
	return true;
}

// One entry per worker, server, rule and tracked state. A miss or
// eviction starts cold. A slow sample affects subsequent requests only.
struct Window {
	uint64_t resume_at = 0;
	uint64_t last_sample = 0;
	unsigned good = 0;

	bool ready(uint64_t now, const Policy& policy, Admission mode) const {
		if (now < resume_at) return false;
		return mode == Admission::Allow ||
			(mode == Admission::Learn && good >= policy.samples && now - last_sample < 60000000);
	}

	// Report only transitions into cooldown, never further observations
	// arriving while this key is already cooling down.
	bool observe(uint64_t now, const Policy& policy, bool fast_success) {
		if (now < resume_at) return false;
		if (now - last_sample >= 60000000) good = 0;
		last_sample = now;
		if (!fast_success) {
			good = 0;
			resume_at = now + uint64_t(policy.cooldown_ms) * 1000;
			return policy.cooldown_ms != 0;
		}
		if (good < policy.samples) ++good;
		return false;
	}
};

// One worker and hostgroup. Only completed waits for a physical checkout
// enter this distribution. Followers never perform a checkout. Retain the
// higher p95 of two adjacent half-second intervals so a burst of successful
// sharing cannot immediately erase the pressure that justified it.
class CheckoutWait {
	static constexpr uint64_t interval_us = 500000;
	uint64_t epoch = 0;
	uint32_t previous = 0, peak = 0, cold = 0;
	uint32_t waits[64] {};
	unsigned used = 0;
public:
	void observe(uint64_t now, uint64_t elapsed) {
		if (!elapsed) return;
		const auto period = now / interval_us;
		if (period != epoch) {
			previous = period == epoch + 1 ? (peak ? peak : cold) : 0;
			epoch = period;
			peak = cold = used = 0;
		}
		const auto sample = static_cast<uint32_t>(std::min<uint64_t>(elapsed, UINT32_MAX));
		waits[used++] = sample;
		if (!peak) cold = std::max(cold, sample);
		if (used == 64) {
			// Nearest-rank p95 of 64 observations is the 61st smallest.
			std::nth_element(waits, waits + 60, waits + 64);
			peak = std::max(peak, waits[60]);
			used = 0;
		}
	}

	uint32_t threshold(uint64_t now, uint32_t ceiling) const {
		const auto period = now / interval_us;
		const auto current = peak ? peak : cold;
		const auto estimate = period == epoch ? std::max(current, previous)
			: period == epoch + 1 ? current : 0;
		return estimate ? std::min(estimate, ceiling) : ceiling;
	}
};

class History {
	std::unordered_map<unsigned, CheckoutWait> waits;
	std::unordered_map<uint64_t, Window> windows;
public:
	void checkout(unsigned hid, uint64_t now, uint64_t started) {
		if (now <= started) return;
		if (waits.size() == 256 && !waits.count(hid)) waits.erase(waits.begin());
		waits[hid].observe(now, now - started);
	}

	uint32_t threshold(unsigned hid, uint64_t now, const Policy& policy) const {
		const auto it = waits.find(hid);
		return it == waits.end() ? policy.fast_us : it->second.threshold(now, policy.fast_us);
	}

	bool ready(uint64_t key, uint64_t now, const Policy& policy, Admission mode) const {
		const auto it = windows.find(key);
		return it == windows.end() ? mode == Admission::Allow : it->second.ready(now, policy, mode);
	}

	Window& get(uint64_t key) {
		auto it = windows.find(key);
		if (it != windows.end()) return it->second;
		if (windows.size() == 256) windows.erase(windows.begin());
		return windows[key];
	}
};

// Query rules use malloc and are copied to each worker. Keep this trivially copyable.
struct Rule {
	uint64_t generation;
	Admission admission;
};

// The same fields feed stats_mysql_global and stats_pgsql_global.
#define BACKEND_PIPELINE_COUNTERS(X) \
	X(evaluated) \
	X(reject_sql) \
	X(reject_policy) \
	X(reject_state) \
	X(ps_hits) \
	X(ps_misses) \
	X(as_is) \
	X(setup) \
	X(ready) \
	X(completed) \
	X(failed) \
	X(elapsed_us) \
	X(post_pin) \
	X(learn_samples) \
	X(eligible) \
	X(slow) \
	X(cooldown_starts) \
	X(threshold_us)
#define PIPELINE_INDEX(name) name,
enum Counter : unsigned { BACKEND_PIPELINE_COUNTERS(PIPELINE_INDEX) counter_count };
#undef PIPELINE_INDEX
#define PIPELINE_NAME(name) "Backend_pipeline_shadow_" #name,
#define BACKEND_PIPELINE_BENCH_COUNTERS(X) \
	X(batches) X(submitted) X(followers) \
	X(delivered) X(orphaned) X(aborted) X(timeouts)
#define BENCH_NAME(name) "Backend_pipeline_bench_" #name,
inline constexpr const char* counter_names[] = {
	BACKEND_PIPELINE_COUNTERS(PIPELINE_NAME)
	BACKEND_PIPELINE_BENCH_COUNTERS(BENCH_NAME)
};
#undef BENCH_NAME
#undef PIPELINE_NAME

struct Observation {
	enum Stage { Inactive, Checkout, Verifying, Running, Finished } stage = Inactive;
	bool eligible = false;
	bool setup = false;
	uint32_t threshold_us = 0;
	uint64_t started = 0;
	uint64_t preceding_us = 0;
	uint64_t elapsed = 0;
	bool success = false;
	bool slow = false;
	uint64_t key = 0;
	Policy policy;
	Admission admission = Admission::None;

	void before_sync() {
		if (stage == Verifying) setup = true;
		stage = Verifying;
	}

	// Decide before an implicit prepare can turn a local miss into a hit.
	bool prepared(bool hit, unsigned long long* counts) {
		++counts[hit ? Counter::ps_hits : Counter::ps_misses];
		if (!hit) *this = {};
		return hit;
	}

	void start(History& history, unsigned hid, Admission mode, uint64_t now, unsigned long long* counts) {
		admission = mode;
		++counts[setup ? Counter::setup : Counter::as_is];
		++counts[Counter::ready];
		eligible = history.ready(key, now, policy, mode);
		if (eligible) ++counts[Counter::eligible];
		stage = Running;
		started = now;
		threshold_us = history.threshold(hid, now, policy);
	}

	void result(bool ok, unsigned long long* counts) {
		stage = Finished;
		eligible = false; // A retry must never reuse the previous checkout decision.
		success = ok;
		if (!ok) {
			++counts[Counter::failed];
			return;
		}
		++counts[Counter::completed];
		counts[Counter::elapsed_us] += elapsed;
		counts[Counter::threshold_us] += threshold_us;
		slow = slow_response(elapsed, preceding_us, threshold_us, policy.fast_us);
		if (slow) ++counts[Counter::slow];
	}

	// Multiplexing flags are final only after the normal response handler runs.
	void finish(History& history, bool pinned, bool reusable, uint64_t now, unsigned long long* counts) {
		if (pinned) ++counts[Counter::post_pin];
		const bool ok = success && !pinned && reusable;
		if (ok && admission == Admission::Learn) ++counts[Counter::learn_samples];
		if (history.get(key).observe(now, policy, ok && !slow))
			++counts[Counter::cooldown_starts];
	}
};

struct Selection {
	Admission admission = Admission::Learn;
	uint64_t generation = 0;
	int hostgroup = -1;

	void apply(Rule rule, int destination, bool rewritten) {
		if (rewritten || rule.admission == Admission::Deny) {
			admission = Admission::Deny;
		} else if (rule.admission != Admission::None && admission != Admission::Deny) {
			*this = {rule.admission, rule.generation, destination};
		}
	}

	bool allows(int destination) const {
		return (admission == Admission::Allow || admission == Admission::Learn) && (hostgroup < 0 || hostgroup == destination);
	}
};

// Timing is a heuristic. Reuse the existing identity and variable hashes;
// this key is never used to decide whether two sessions can share a backend.
template<class Connection, class Skip>
uint64_t history_key(const Connection& conn, const Selection& rule, uint64_t digest,
                     unsigned servers, unsigned variables, uint64_t options, int count, Skip skip) {
	const auto& server = *conn.parent;
	SpookyHash hash;
	hash.Init(conn.userinfo->hash, digest);
	const uint64_t fields[] = {rule.generation, servers, variables, server.myhgc->hid,
		static_cast<uint64_t>(server.port), options};
	hash.Update(fields, sizeof(fields));
	hash.Update(server.address, strlen(server.address) + 1);
	for (int i = 0; i < count; ++i) {
		if (skip(i) || !conn.var_hash[i]) continue;
		const uint32_t entry[] = {static_cast<uint32_t>(i), conn.var_hash[i]};
		hash.Update(entry, sizeof(entry));
	}
	uint64_t key, unused;
	hash.Final(&key, &unused);
	return key;
}
} // namespace backend_pipeline
#endif // PROXYSQL31

#endif // __CLASS_BACKEND_PIPELINE_H
