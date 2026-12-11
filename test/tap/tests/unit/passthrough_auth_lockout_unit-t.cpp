#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "MySQL_Passthrough_Auth_Cache.h"

#include <chrono>
#include <thread>

using Cache = MySQL_Passthrough_Auth_Cache;

int main() {
	plan(16);
	test_init_minimal();
	{
		Cache cache;
		const Cache::failure_policy policy { 2, 3, 60 };
		const std::string user = "operator's  app";
		const std::string ip = "2001:db8::1";
		cache.record_failure(user, ip, 1000, policy);
		cache.record_failure(user, ip, 1000, policy);
		cache.record_failure("other", ip, 1000, policy);

		const auto rows = cache.lockouts_snapshot(policy);
		ok(rows.size() == 2, "only keys at or above their enabled threshold are listed");
		ok(rows.size() == 2 && rows[0].scope == Cache::lockout_scope::USER &&
			rows[0].subject == user && rows[0].failure_count == 2 &&
			rows[0].remaining_us > 0 && rows[0].remaining_us <= 60000001,
			"username, failure count, and monotonic time remaining are reported");
		ok(rows.size() == 2 && rows[1].scope == Cache::lockout_scope::IP &&
			rows[1].subject == ip && rows[1].failure_count == 3,
			"the IP scope uses its own threshold");
		ok(cache.lockouts_snapshot({ 3, 4, 60 }).empty(),
			"higher runtime thresholds hide existing failures");
		ok(cache.lockouts_snapshot({ 0, 3, 60 }).size() == 1 &&
			cache.lockouts_snapshot({ 2, 3, 0 }).empty(),
			"a disabled threshold or window is reflected immediately");
		size_t active_gauges = 0;
		for (const auto& metric : cache.metrics_snapshot(policy)) {
			if (metric.name == "active_lockouts_user" || metric.name == "active_lockouts_ip") {
				active_gauges += metric.value == 1;
			}
		}
		ok(active_gauges == 2, "the metrics include one active lockout per scope");

		cache.bump_lockouts_user();
		cache.bump_lockouts_ip();
		cache.clear();
		ok(cache.lockouts_snapshot(policy).size() == 2, "credential eviction preserves failure state");
		ok(cache.clear_failures(Cache::lockout_scope::USER, user) == 1 &&
			!cache.would_lockout_user(user, policy.max_user, policy.window_s) &&
			cache.would_lockout_ip(ip, policy.max_ip, policy.window_s),
			"clearing a username leaves the IP lockout active");
		ok(cache.clear_failures(Cache::lockout_scope::IP, ip) == 1 &&
			cache.lockouts_snapshot(policy).empty(), "clearing an IP removes its lockout");
		cache.record_failure("other", "", 1000, policy);
		ok(cache.clear_failures() == 1 && cache.lockouts_snapshot(policy).empty(),
			"clearing all removes the remaining failure state");
		const auto metrics = cache.metrics_snapshot(policy);
		bool user_counter = false, ip_counter = false, user_gauge = false, ip_gauge = false;
		for (const auto& metric : metrics) {
			if (metric.name == "lockouts_user") user_counter = metric.value == 1;
			if (metric.name == "lockouts_ip") ip_counter = metric.value == 1;
			if (metric.name == "active_lockouts_user") user_gauge = metric.value == 0;
			if (metric.name == "active_lockouts_ip") ip_gauge = metric.value == 0;
		}
		ok(user_counter && ip_counter && user_gauge && ip_gauge,
			"clearing failure state resets the active gauges and preserves historical counters");

		cache.record_failure(user, ip, 1000, { 0, 1, 60 });
		ok(!cache.would_lockout_user(user, 1, 60) && cache.would_lockout_ip(ip, 1, 60),
			"a username failure is skipped when only the IP limit is enabled");
		cache.clear_failures();
		cache.record_failure(user, ip, 1000, { 1, 0, 60 });
		ok(cache.would_lockout_user(user, 1, 60) && !cache.would_lockout_ip(ip, 1, 60),
			"an IP failure is skipped when only the username limit is enabled");
		cache.clear_failures();
		cache.record_failure(user, ip, 1000, { 1, 1, 0 });
		ok(cache.lockouts_snapshot({ 1, 1, 60 }).empty(), "a disabled window skips both failure records");

		cache.record_failure(user, ip, 1000, { 1, 1, 1 });
		std::this_thread::sleep_for(std::chrono::milliseconds(1050));
		ok(cache.lockouts_snapshot({ 1, 1, 1 }).empty() &&
			!cache.would_lockout_user(user, 1, 1) && !cache.would_lockout_ip(ip, 1, 1),
			"stats and both runtime gates exclude expired failures");

		cache.record_failure(user, ip, 1000, policy);
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
		cache.record_failure(user, ip, 1000, policy);
		cache.record_failure(user, ip, 1000, policy);
		const auto staggered = cache.lockouts_snapshot(policy);
		ok(staggered.size() == 2 && staggered[0].failure_count == 3 &&
			staggered[0].remaining_us > staggered[1].remaining_us,
			"a user above its threshold stays locked after the oldest recorded failure expires");
	}
	test_cleanup_minimal();
	return exit_status();
}
