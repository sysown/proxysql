#include "MySQL_Passthrough_Auth_Cache.h"

#include "gen_utils.h"

#include "re2/re2.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <random>
#include <sys/stat.h>

namespace {

void cleanse_string(std::string& value) {
	if (!value.empty()) {
		OPENSSL_cleanse(value.data(), value.size());
	}
	value.clear();
}

// Standing backend credential for ephemeral sessions. File-scope state (not
// members) so the static accessors work from any thread and regardless of
// the cache object's lifetime.
std::mutex eph_file_lock;
// Serializes re-reads of the credential file, so a slower reader can never
// publish older content over a newer one. Taken before eph_file_lock.
std::mutex eph_reload_lock;
std::string eph_file_path;
std::string eph_file_value;
bool eph_file_loaded = false;
struct timespec eph_file_mtime = {0, 0};
struct timespec eph_file_ctime = {0, 0};
off_t eph_file_size = -1;
ino_t eph_file_ino = 0;

// Whether the cached credential was read from the file state described by
// @p st. Caller holds eph_file_lock.
bool eph_cache_matches(const std::string& path, const struct stat& st) {
	return eph_file_loaded && eph_file_path == path
		&& st.st_mtim.tv_sec == eph_file_mtime.tv_sec
		&& st.st_mtim.tv_nsec == eph_file_mtime.tv_nsec
		&& st.st_ctim.tv_sec == eph_file_ctime.tv_sec
		&& st.st_ctim.tv_nsec == eph_file_ctime.tv_nsec
		&& st.st_size == eph_file_size && st.st_ino == eph_file_ino;
}

std::string make_ephemeral_backend_marker() {
	unsigned char rnd[16];
	if (RAND_bytes(rnd, sizeof(rnd)) != 1) {
		std::random_device rd;
		for (size_t i = 0; i < sizeof(rnd); i++) {
			rnd[i] = static_cast<unsigned char>(rd());
		}
	}
	static const char hex[] = "0123456789abcdef";
	std::string m("\x01proxysql-ephemeral-backend-");
	for (size_t i = 0; i < sizeof(rnd); i++) {
		m.push_back(hex[rnd[i] >> 4]);
		m.push_back(hex[rnd[i] & 0x0f]);
	}
	return m;
}

} // namespace

const char *MySQL_Passthrough_Auth_Cache::ephemeral_backend_marker() {
	static const std::string marker = make_ephemeral_backend_marker();
	return marker.c_str();
}

bool MySQL_Passthrough_Auth_Cache::is_ephemeral_backend_marker(const char *password) {
	return password != NULL && strcmp(password, ephemeral_backend_marker()) == 0;
}

MySQL_Passthrough_Auth_Cache::entry_t::~entry_t() {
	cleanse_string(cleartext_password);
}

MySQL_Passthrough_Auth_Cache::MySQL_Passthrough_Auth_Cache()
	: inflight_probes(0),
	  stat_probes_attempted(0),
	  stat_probes_ok(0),
	  stat_probes_failed_credentials(0),
	  stat_probes_failed_transport(0),
	  stat_lockouts_user(0),
	  stat_lockouts_ip(0),
	  stat_inflight_cap_rejects(0),
	  stat_cache_hits(0),
	  stat_cache_invalidations(0),
	  compiled_pattern(NULL),
	  ephemeral_compiled_pattern(NULL) {}

MySQL_Passthrough_Auth_Cache::~MySQL_Passthrough_Auth_Cache() {
	delete compiled_pattern;
	delete ephemeral_compiled_pattern;
}

bool MySQL_Passthrough_Auth_Cache::lookup(
	const std::string& username, std::string& out_cleartext, uint32_t ttl_s
) {
	cleanse_string(out_cleartext);
	/*
	 * Reader fast-path: cache HIT and entry not expired.
	 *
	 * The cache is read on every passthrough-eligible client connect,
	 * so this is the dominant code path on a busy proxy. Take the
	 * read lock, observe the entry, copy out the cleartext, drop the
	 * lock. Multiple concurrent connects share the read lock and
	 * don't serialize.
	 *
	 * If the entry is missing, we still hold only the read lock --
	 * just return miss. If the entry IS present but expired under
	 * the TTL, we need to evict it (mutates the map) which requires
	 * the write lock; release the read lock and fall through to the
	 * slow path below.
	 */
	{
		const std::shared_lock guard(lock);
		auto it = entries.find(username);
		if (it == entries.end()) {
			return false;
		}
		bool expired = false;
		if (ttl_s > 0) {
			const uint64_t now_us = monotonic_time();
			const uint64_t age_us = now_us - it->second.learned_at_us;
			if (age_us > static_cast<uint64_t>(ttl_s) * 1000000ULL) {
				expired = true;
			}
		}
		if (!expired) {
			out_cleartext = it->second.cleartext_password;
			return true;
		}
	}

	/*
	 * Writer slow-path: the entry was expired. Re-check under the
	 * write lock (between releasing rdlock and acquiring wrlock,
	 * another thread might have already evicted it, or even inserted
	 * a fresh one). Standard double-checked-locking pattern.
	 */
	const std::unique_lock guard(lock);
	auto it = entries.find(username);
	if (it == entries.end()) {
		/* Another thread evicted it; treat as miss. */
		return false;
	}
	if (ttl_s > 0) {
		const uint64_t now_us = monotonic_time();
		const uint64_t age_us = now_us - it->second.learned_at_us;
		if (age_us > static_cast<uint64_t>(ttl_s) * 1000000ULL) {
			entries.erase(it);
			return false;
		}
	}
	/* The entry got refreshed by another thread while we were upgrading;
	 * return its cleartext as a hit. */
	out_cleartext = it->second.cleartext_password;
	return true;
}

void MySQL_Passthrough_Auth_Cache::insert(
	const std::string& username, const char* cleartext, int hostgroup_probed
) {
	const std::unique_lock guard(lock);
	entry_t& e = entries[username];
	cleanse_string(e.cleartext_password);
	e.cleartext_password.assign(cleartext);
	e.learned_at_us = monotonic_time();
	e.hostgroup_probed = hostgroup_probed;
}

bool MySQL_Passthrough_Auth_Cache::evict(const std::string& username) {
	const std::unique_lock guard(lock);
	const bool removed = (entries.erase(username) > 0);
	return removed;
}

void MySQL_Passthrough_Auth_Cache::clear() {
	const std::unique_lock guard(lock);
	entries.clear();
}

size_t MySQL_Passthrough_Auth_Cache::size() const {
	const std::shared_lock guard(lock);
	const size_t n = entries.size();
	return n;
}

std::vector<passthrough_entry_view> MySQL_Passthrough_Auth_Cache::snapshot() const {
	std::vector<passthrough_entry_view> out;
	const std::shared_lock guard(lock);
	out.reserve(entries.size());
	for (const auto& kv : entries) {
		passthrough_entry_view v;
		v.username = kv.first;
		v.learned_at_us = kv.second.learned_at_us;
		v.hostgroup_probed = kv.second.hostgroup_probed;
		out.push_back(std::move(v));
	}
	return out;
}

bool MySQL_Passthrough_Auth_Cache::try_acquire_inflight(int max_inflight) {
	if (max_inflight <= 0) {
		// 0 or negative means "no cap"; succeed without bookkeeping.
		// Practically the variable is bounded to [1, 10000] by the
		// VariablesPointers_int registration, but be defensive.
		inflight_probes.fetch_add(1, std::memory_order_relaxed);
		return true;
	}
	int prev = inflight_probes.fetch_add(1, std::memory_order_relaxed);
	if (prev >= max_inflight) {
		inflight_probes.fetch_sub(1, std::memory_order_relaxed);
		return false;
	}
	return true;
}

void MySQL_Passthrough_Auth_Cache::release_inflight() {
	inflight_probes.fetch_sub(1, std::memory_order_relaxed);
}

int MySQL_Passthrough_Auth_Cache::inflight() const {
	return inflight_probes.load(std::memory_order_relaxed);
}

namespace {
// The endpoints are inclusive: a failure at the cutoff still counts.
uint64_t failure_cutoff(uint64_t now_us, uint64_t window_us) {
	return now_us > window_us ? now_us - window_us : 0;
}

// Drop timestamps older than the window from a deque; return how many
// remain. Caller holds failure_lock.
size_t prune_and_count(std::deque<uint64_t>& dq, uint64_t now_us, uint64_t window_us) {
	const uint64_t cutoff = failure_cutoff(now_us, window_us);
	while (!dq.empty() && dq.front() < cutoff) {
		dq.pop_front();
	}
	return dq.size();
}

/**
 * @brief Erase the map entry when the corresponding deque is empty.
 *
 * Without this, every distinct (username, source-IP) pair that ever
 * triggered a failure stays in the map as an entry with an empty
 * deque after its timestamps expire. An attacker churning random
 * usernames/IPs grows the map at line-rate until the process runs
 * out of memory. Erase on empty so the map size is bounded by the
 * currently-active failure population, not the cumulative history.
 *
 * Caller holds failure_lock.
 */
void erase_if_empty(
	std::unordered_map<std::string, std::deque<uint64_t>>& m,
	std::unordered_map<std::string, std::deque<uint64_t>>::iterator it
) {
	if (it != m.end() && it->second.empty()) {
		m.erase(it);
	}
}

// Hard cap on the failure-map size is operator-tunable; see the
// max_keys parameter to record_failure and the global variable
// mysql-passthrough_auth_failure_map_cap (default 100000).

/**
 * @brief Evict the oldest entry in @p m to bring size under the cap.
 *
 * Linear scan; OK because eviction is rare (only fires when the cap
 * is hit). Caller holds failure_lock.
 *
 * Opportunistic empty-deque sweep: as we walk the map looking for the
 * oldest non-empty deque, we also reclaim every empty-deque "zombie"
 * we encounter. This protects against the failure mode where empty
 * deques accumulate (because would_lockout_* only calls
 * erase_if_empty on the specific key being checked, NOT a global
 * sweep): under sustained-churn workload where each unique
 * username/IP appears exactly once, no would_lockout_* call ever
 * re-touches a given key, so prune_and_count's eviction never gets a
 * chance to run on those zombies. The map fills with empty deques
 * until the hard cap fires, and without this sweep evict_oldest would
 * be forced to choose between the only remaining non-empty deque
 * (i.e. the entry we JUST inserted) -- silently dropping the lockout
 * signal that triggered the cap.
 *
 * The sweep is bounded by the current map size, and we also use a
 * second iterator-safe pass to actually erase: collecting empty
 * iterators during the find pass and erasing them after, so we don't
 * invalidate @c oldest mid-iteration. The "find oldest non-empty +
 * collect empties" is one pass; the erase loop is the second.
 *
 * Worst case stays O(N); attack-time cost unchanged. Best case is
 * better because empties get removed as we go, so subsequent
 * evict_oldest calls walk a smaller map.
 */
void evict_oldest(
	std::unordered_map<std::string, std::deque<uint64_t>>& m
) {
	auto oldest = m.end();
	uint64_t oldest_ts = UINT64_MAX;
	std::vector<std::unordered_map<std::string, std::deque<uint64_t>>::iterator> empties;
	for (auto it = m.begin(); it != m.end(); ++it) {
		if (it->second.empty()) {
			empties.push_back(it);
		} else if (it->second.front() < oldest_ts) {
			oldest_ts = it->second.front();
			oldest = it;
		}
	}
	/* Phase 1: reclaim every empty-deque zombie. This is the work
	 * erase_if_empty would have done lazily on a would_lockout_* call
	 * that never came. */
	for (auto& it : empties) {
		m.erase(it);
	}
	/* Phase 2: drop the oldest real (non-empty) entry.
	 *
	 * Caller invokes evict_oldest only after observing size() > cap,
	 * so an unconditional eviction here is defensible: we were
	 * already over the limit AT the call site. We do NOT re-check
	 * @c m.size() vs the cap here -- evict_oldest doesn't know the
	 * cap (the cap is a per-call parameter at the record_failure
	 * site) -- so this eviction may sometimes be one entry more
	 * aggressive than strictly necessary if the zombie sweep alone
	 * brought us under the cap.
	 *
	 * The trade-off:
	 *   - leave-as-is: every cap-trigger reclaims one real entry
	 *     even if zombies covered it. Bias toward freshness; slight
	 *     over-eviction under attack workloads that happen to leave
	 *     lots of zombies relative to live entries.
	 *   - re-check vs cap: would need to thread the cap into
	 *     evict_oldest. Avoids the over-eviction but adds API
	 *     surface and a second size() call.
	 * Picked leave-as-is for Phase 1 simplicity. A Phase-2 follow-up
	 * could thread the cap through if real-world attack telemetry
	 * shows the over-eviction matters.
	 *
	 * The just-inserted entry by definition has the LATEST timestamp
	 * at its front(), so this never picks it up unless every other
	 * entry has been swept (the degenerate case where the cap was
	 * exceeded only by accumulated zombies).
	 */
	if (oldest != m.end()) {
		m.erase(oldest);
	}
}

// Inspect live failures without pruning them. Reading stats must have no
// effect on later probes, including after a change to the window length.
template <typename Visitor>
void for_each_active_lockout(
	const std::unordered_map<std::string, std::deque<uint64_t>>& failures,
	int max_failures, uint64_t now_us, uint64_t window_us, Visitor visit
) {
	if (max_failures <= 0 || window_us == 0) return;
	const uint64_t cutoff = failure_cutoff(now_us, window_us);
	for (const auto& [subject, timestamps] : failures) {
		const auto first_live = std::lower_bound(timestamps.begin(), timestamps.end(), cutoff);
		const size_t count = timestamps.end() - first_live;
		if (count < static_cast<size_t>(max_failures)) continue;

		// Expiring the oldest failure is only enough to unlock the key
		// when there are exactly max_failures live failures.
		const uint64_t last_lockout_us = timestamps[timestamps.size() - max_failures] + window_us;
		visit(subject, count, last_lockout_us - now_us + 1);
	}
}
} // anonymous namespace

bool MySQL_Passthrough_Auth_Cache::would_lockout_user(
	const std::string& username, int max_failures, uint32_t window_s
) const {
	if (max_failures <= 0 || window_s == 0 || username.empty()) return false;
	const std::lock_guard<std::mutex> guard(failure_lock);
	const uint64_t now_us = monotonic_time();
	const uint64_t window_us = static_cast<uint64_t>(window_s) * 1000000ULL;
	auto it = failures_by_user.find(username);
	bool lockout = false;
	if (it != failures_by_user.end()) {
		lockout = prune_and_count(it->second, now_us, window_us)
			>= static_cast<size_t>(max_failures);
		/* Reclaim the map entry if the prune left an empty deque -- bounds
		 * unconditional map growth from churn (spec §7.2 / B8 follow-up). */
		erase_if_empty(failures_by_user, it);
	}
	return lockout;
}

bool MySQL_Passthrough_Auth_Cache::would_lockout_ip(
	const std::string& ip, int max_failures, uint32_t window_s
) const {
	if (max_failures <= 0 || window_s == 0 || ip.empty()) return false;
	const std::lock_guard<std::mutex> guard(failure_lock);
	const uint64_t now_us = monotonic_time();
	const uint64_t window_us = static_cast<uint64_t>(window_s) * 1000000ULL;
	auto it = failures_by_ip.find(ip);
	bool lockout = false;
	if (it != failures_by_ip.end()) {
		lockout = prune_and_count(it->second, now_us, window_us)
			>= static_cast<size_t>(max_failures);
		erase_if_empty(failures_by_ip, it);
	}
	return lockout;
}

void MySQL_Passthrough_Auth_Cache::record_failure(
	const std::string& username, const std::string& ip, int max_keys,
	failure_policy policy
) {
	if (policy.window_s == 0) return;
	const bool record_user = policy.max_user > 0 && !username.empty();
	const bool record_ip = policy.max_ip > 0 && !ip.empty();
	if (!record_user && !record_ip) return;

	const size_t cap =
		max_keys > 0 ? static_cast<size_t>(max_keys) : SIZE_MAX;
	const std::lock_guard<std::mutex> guard(failure_lock);
	// Take the timestamp under the lock so concurrent probe completions
	// append in chronological order.
	const uint64_t now_us = monotonic_time();
	if (record_user) {
		failures_by_user[username].push_back(now_us);
		/* Defense-in-depth: if attacker is churning usernames faster than
		 * the window expires, evict the oldest entry to keep memory
		 * bounded. We lose lockout state for one historical user; the
		 * alternative is unbounded growth. The cap is operator-tunable
		 * via mysql-passthrough_auth_failure_map_cap. */
		if (failures_by_user.size() > cap) {
			evict_oldest(failures_by_user);
		}
	}
	if (record_ip) {
		failures_by_ip[ip].push_back(now_us);
		if (failures_by_ip.size() > cap) {
			evict_oldest(failures_by_ip);
		}
	}
}

std::vector<MySQL_Passthrough_Auth_Cache::lockout_entry>
MySQL_Passthrough_Auth_Cache::lockouts_snapshot(failure_policy policy) const {
	std::vector<lockout_entry> out;
	const std::lock_guard<std::mutex> guard(failure_lock);
	const uint64_t now_us = monotonic_time();
	const uint64_t window_us = static_cast<uint64_t>(policy.window_s) * 1000000ULL;
	for_each_active_lockout(failures_by_user, policy.max_user, now_us, window_us,
		[&](const std::string& subject, size_t count, uint64_t remaining_us) {
			out.push_back({ lockout_scope::USER, subject, count, remaining_us });
		});
	for_each_active_lockout(failures_by_ip, policy.max_ip, now_us, window_us,
		[&](const std::string& subject, size_t count, uint64_t remaining_us) {
			out.push_back({ lockout_scope::IP, subject, count, remaining_us });
		});
	return out;
}

size_t MySQL_Passthrough_Auth_Cache::clear_failures(lockout_scope scope, const std::string& subject) {
	const std::lock_guard<std::mutex> guard(failure_lock);
	auto& failures = scope == lockout_scope::USER ? failures_by_user : failures_by_ip;
	return failures.erase(subject);
}

size_t MySQL_Passthrough_Auth_Cache::clear_failures() {
	const std::lock_guard<std::mutex> guard(failure_lock);
	const size_t count = failures_by_user.size() + failures_by_ip.size();
	failures_by_user.clear();
	failures_by_ip.clear();
	return count;
}

bool MySQL_Passthrough_Auth_Cache::username_allowed(
	const std::string& username, const std::string& pattern
) {
	/**
	 * @brief Spec §7.1 username allowlist (re2 FullMatch).
	 *
	 * An empty pattern means "allow every username" -- this matches the
	 * variable's default (mysql-passthrough_auth_username_pattern="") and
	 * preserves the pre-fix behavior for operators who haven't opted in.
	 */
	if (pattern.empty()) return true;

	/**
	 * @brief Reader fast-path.
	 *
	 * Steady state: the pattern hasn't changed since the last call. Take
	 * the read lock, observe the cached compiled regex, run FullMatch
	 * (which is documented thread-safe on a const RE2), drop the lock.
	 * Concurrent probes don't serialize through a mutex -- they share
	 * the read lock. This is the dominant path because operators set
	 * the pattern infrequently relative to connect rate.
	 */
	{
		const std::shared_lock guard(pattern_lock);
		if (compiled_pattern != NULL && pattern == compiled_pattern_str) {
			const bool ok = compiled_pattern->ok()
				&& re2::RE2::FullMatch(username, *compiled_pattern);
			return ok;
		}
	}

	/**
	 * @brief Writer slow-path -- compile (or recompile) under the write lock.
	 *
	 * The pattern string didn't match the cached one, so we need a new
	 * compiled RE2. Acquire the write lock. Re-check under the write lock
	 * (between the rdlock drop and wrlock acquire another thread may
	 * have already done the compile we want), and only do the alloc /
	 * destroy / assign work if we're still the one who needs to.
	 *
	 * RE2::Quiet suppresses log spam on operator-supplied bad regexes;
	 * we discover the bad-ness via ok() below and fail-safe deny.
	 */
	const std::unique_lock guard(pattern_lock);
	if (compiled_pattern == NULL || pattern != compiled_pattern_str) {
		if (compiled_pattern) {
			delete compiled_pattern;
			compiled_pattern = NULL;
		}
		re2::RE2::Options opts(re2::RE2::Quiet);
		opts.set_case_sensitive(true);
		compiled_pattern = new re2::RE2(pattern, opts);
		compiled_pattern_str = pattern;
	}

	/**
	 * @brief Fail safe on bad regex.
	 *
	 * If the operator supplies a regex that doesn't compile (typo, unsupported
	 * syntax, ...), RE2::ok() returns false. Treat that as a deny-all rather
	 * than allow-all: a misconfigured allowlist must NOT default to permitting
	 * every username (which would re-open the unknown-user surface that the
	 * pattern exists to gate).
	 */
	const bool ok = compiled_pattern->ok()
		&& re2::RE2::FullMatch(username, *compiled_pattern);

	return ok;
}

bool MySQL_Passthrough_Auth_Cache::credential_is_ephemeral(
	const char *cleartext, const std::string& pattern
) {
	if (cleartext == NULL || pattern.empty()) return false;

	{
		const std::shared_lock guard(ephemeral_pattern_lock);
		if (ephemeral_compiled_pattern != NULL
			&& pattern == ephemeral_compiled_pattern_str) {
			return ephemeral_compiled_pattern->ok()
				&& re2::RE2::FullMatch(cleartext, *ephemeral_compiled_pattern);
		}
	}

	const std::unique_lock guard(ephemeral_pattern_lock);
	if (ephemeral_compiled_pattern == NULL
		|| pattern != ephemeral_compiled_pattern_str) {
		if (ephemeral_compiled_pattern) {
			delete ephemeral_compiled_pattern;
			ephemeral_compiled_pattern = NULL;
		}
		re2::RE2::Options opts(re2::RE2::Quiet);
		opts.set_case_sensitive(true);
		ephemeral_compiled_pattern = new re2::RE2(pattern, opts);
		ephemeral_compiled_pattern_str = pattern;
	}
	return ephemeral_compiled_pattern->ok()
		&& re2::RE2::FullMatch(cleartext, *ephemeral_compiled_pattern);
}

void MySQL_Passthrough_Auth_Cache::set_ephemeral_backend_credential_file(const char *path) {
	const std::string np(path ? path : "");
	const std::lock_guard<std::mutex> guard(eph_file_lock);
	if (np != eph_file_path) {
		eph_file_path = np;
		cleanse_string(eph_file_value);
		eph_file_loaded = false;
	}
}

bool MySQL_Passthrough_Auth_Cache::ephemeral_backend_credential_configured() {
	const std::lock_guard<std::mutex> guard(eph_file_lock);
	return !eph_file_path.empty();
}

bool MySQL_Passthrough_Auth_Cache::read_ephemeral_backend_credential(std::string& out) {
	cleanse_string(out);

	std::string path;
	{
		const std::lock_guard<std::mutex> guard(eph_file_lock);
		path = eph_file_path;
	}
	if (path.empty()) return false;

	// Fast path: the file is unchanged. The cached value is returned only if
	// it was read from exactly the file state this stat() describes.
	struct stat st;
	if (stat(path.c_str(), &st) == 0) {
		const std::lock_guard<std::mutex> guard(eph_file_lock);
		if (eph_cache_matches(path, st)) {
			out = eph_file_value;
			return !out.empty();
		}
	}

	// Slow path: (re)read the file. Re-reads are serialized; the file I/O
	// happens outside eph_file_lock, so unrelated fast-path readers and
	// set_ephemeral_backend_credential_file() are not blocked by it.
	const std::lock_guard<std::mutex> reload_guard(eph_reload_lock);

	// The path may have been changed while this thread waited for the
	// reload lock: read the file that is configured now, not the one that
	// was configured when the wait began.
	{
		const std::lock_guard<std::mutex> guard(eph_file_lock);
		path = eph_file_path;
	}
	if (path.empty()) return false;

	std::string value;
	bool read_ok = false;
	bool reuse = false;
	struct stat fst;
	FILE *f = fopen(path.c_str(), "r");
	if (f && fstat(fileno(f), &fst) == 0) {
		// Another reader may have just loaded this very file state.
		{
			const std::lock_guard<std::mutex> guard(eph_file_lock);
			if (eph_cache_matches(path, fst)) {
				out = eph_file_value;
				reuse = true;
			}
		}
		if (!reuse) {
			char *line = NULL;
			size_t cap = 0;
			const ssize_t n = getline(&line, &cap, f);
			// -1 is both end-of-file (an empty file: remembered as empty) and
			// a read error (not remembered, so the next call reads again).
			const bool read_error = n < 0 && ferror(f) != 0;
			if (n > 0) {
				value.assign(line, static_cast<size_t>(n));
				while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) {
					value.pop_back();
				}
			}
			if (line) {
				OPENSSL_cleanse(line, cap);
				free(line);
			}
			read_ok = !read_error;
		}
	}
	if (f) fclose(f);

	if (!reuse) {
		// Publish what was read together with the metadata of the file it was
		// read from (fstat on the open descriptor, not a separate stat()).
		{
			const std::lock_guard<std::mutex> guard(eph_file_lock);
			if (eph_file_path == path) {
				cleanse_string(eph_file_value);
				eph_file_loaded = read_ok;
				if (read_ok) {
					eph_file_value = value;
					eph_file_mtime = fst.st_mtim;
					eph_file_ctime = fst.st_ctim;
					eph_file_size = fst.st_size;
					eph_file_ino = fst.st_ino;
				}
			}
		}
		if (read_ok) out = value;
		cleanse_string(value);
	}

	return !out.empty();
}

void MySQL_Passthrough_Auth_Cache::bump_probes_attempted() {
	stat_probes_attempted.fetch_add(1, std::memory_order_relaxed);
}
void MySQL_Passthrough_Auth_Cache::bump_probes_ok() {
	stat_probes_ok.fetch_add(1, std::memory_order_relaxed);
}
void MySQL_Passthrough_Auth_Cache::bump_probes_failed_credentials() {
	stat_probes_failed_credentials.fetch_add(1, std::memory_order_relaxed);
}
void MySQL_Passthrough_Auth_Cache::bump_probes_failed_transport() {
	stat_probes_failed_transport.fetch_add(1, std::memory_order_relaxed);
}
void MySQL_Passthrough_Auth_Cache::bump_lockouts_user() {
	stat_lockouts_user.fetch_add(1, std::memory_order_relaxed);
}
void MySQL_Passthrough_Auth_Cache::bump_lockouts_ip() {
	stat_lockouts_ip.fetch_add(1, std::memory_order_relaxed);
}
void MySQL_Passthrough_Auth_Cache::bump_inflight_cap_rejects() {
	stat_inflight_cap_rejects.fetch_add(1, std::memory_order_relaxed);
}
void MySQL_Passthrough_Auth_Cache::bump_cache_hits() {
	stat_cache_hits.fetch_add(1, std::memory_order_relaxed);
}
void MySQL_Passthrough_Auth_Cache::bump_cache_invalidations() {
	stat_cache_invalidations.fetch_add(1, std::memory_order_relaxed);
}

std::vector<MySQL_Passthrough_Auth_Cache::metric_kv>
MySQL_Passthrough_Auth_Cache::metrics_snapshot(failure_policy policy) const {
	/**
	 * @brief Order matters here: this is the order @c
	 * stats_mysql_passthrough_auth_metrics returns to admin clients.
	 * Counters first (monotonic-since-startup), gauges last
	 * (current-state). All values are read with relaxed memory
	 * ordering -- stats are advisory and don't need to synchronize
	 * with the increments.
	 */
	std::vector<metric_kv> out;
	out.reserve(13);
	out.push_back({ "probes_attempted",          stat_probes_attempted.load(std::memory_order_relaxed) });
	out.push_back({ "probes_ok",                 stat_probes_ok.load(std::memory_order_relaxed) });
	out.push_back({ "probes_failed_credentials", stat_probes_failed_credentials.load(std::memory_order_relaxed) });
	out.push_back({ "probes_failed_transport",   stat_probes_failed_transport.load(std::memory_order_relaxed) });
	out.push_back({ "lockouts_user",             stat_lockouts_user.load(std::memory_order_relaxed) });
	out.push_back({ "lockouts_ip",               stat_lockouts_ip.load(std::memory_order_relaxed) });
	out.push_back({ "inflight_cap_rejects",      stat_inflight_cap_rejects.load(std::memory_order_relaxed) });
	out.push_back({ "cache_hits",                stat_cache_hits.load(std::memory_order_relaxed) });
	out.push_back({ "cache_invalidations",       stat_cache_invalidations.load(std::memory_order_relaxed) });
	/* Current-state gauges. Use the public accessors so the locking
	 * lives in one place. */
	out.push_back({ "inflight_probes",           static_cast<uint64_t>(inflight()) });
	out.push_back({ "cache_entries",             static_cast<uint64_t>(size()) });
	uint64_t active_user = 0;
	uint64_t active_ip = 0;
	{
		const std::lock_guard<std::mutex> guard(failure_lock);
		const uint64_t now_us = monotonic_time();
		const uint64_t window_us = static_cast<uint64_t>(policy.window_s) * 1000000ULL;
		for_each_active_lockout(failures_by_user, policy.max_user, now_us, window_us,
			[&](const std::string&, size_t, uint64_t) { ++active_user; });
		for_each_active_lockout(failures_by_ip, policy.max_ip, now_us, window_us,
			[&](const std::string&, size_t, uint64_t) { ++active_ip; });
	}
	out.push_back({ "active_lockouts_user", active_user });
	out.push_back({ "active_lockouts_ip", active_ip });
	return out;
}

void MySQL_Passthrough_Auth_Cache::print_version() {
	fprintf(stderr, "MySQL_Passthrough_Auth_Cache rev. " MYSQL_PASSTHROUGH_AUTH_CACHE_VERSION "\n");
}
