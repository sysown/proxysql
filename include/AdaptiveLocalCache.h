#pragma once

#include <algorithm>
#include <type_traits>

// The worker owns the connections. This policy decides which idle releases
// can stay local across poll calls. Same-pass admission stays in Base_Thread.
// Count passes with successful checkouts (including local hits), not queries
// or poll wakeups. A busy client attached to a backend needs no extra slot.
template<class Connection>
struct AdaptiveLocalCache {
	static constexpr unsigned long long window_us = 10000;
	static constexpr int idle_ms = 1;
	static constexpr unsigned long long idle_us = idle_ms * 1000ULL;
	unsigned long long start = 0;
	unsigned passes = 0;
	bool active = false;

	void observe(unsigned long long now, bool demand) {
		if (!start) start = now;
		const auto elapsed = now - start;
		if (elapsed >= window_us) {
			active = passes * idle_us > elapsed;
			start = now;
			passes = 0;
		}
		passes += demand;
	}

	// A waiter can appear while poll sleeps. Check again before dispatch,
	// including on unrelated socket wakeups that prevent a poll timeout.
	template<class Array>
	bool should_flush(Array &cache, unsigned long long now, bool reset, bool check_age) const {
		if (reset) return true;
		for (unsigned i = 0; i < cache.len; ++i) {
			auto *c = static_cast<Connection*>(cache.index(i));
			if (c->parent->myhgc->pool_stats.has_global_waiters() || !online(c) ||
				now - c->last_time_used >= idle_us || (check_age && c->is_expired(now))) return true;
		}
		return false;
	}

	// Keep at most one connection per hostgroup. Publish the suffix in one
	// batch, including the entire prefix if any hostgroup has a waiter.
	template<class Array, class Manager>
	void retain(Array &cache, Manager *manager, unsigned long long now, bool check_age) {
		// Bound worker-local retained capacity independently of the number of hostgroups.
		constexpr unsigned max_groups = 8;
		unsigned groups[max_groups];
		unsigned keep = 0;
		for (unsigned i = 0; i < cache.len; ++i) {
			auto *c = static_cast<Connection*>(cache.index(i));
			auto *hg = c->parent->myhgc;
			if (hg->pool_stats.has_global_waiters()) {
				*this = {};
				keep = 0;
				break;
			}
			if (keep == max_groups || !online(c) || !c->healthy || !c->reusable ||
				!connected(c) || (check_age && c->is_expired(now)) ||
				std::find(groups, groups + keep, hg->hid) != groups + keep) continue;
			groups[keep] = hg->hid;
			if (i != keep) std::swap(cache.pdata[keep], cache.pdata[i]);
			++keep;
		}
		if (keep < cache.len) {
			manager->push_MyConn_to_pool_array(reinterpret_cast<Connection**>(cache.pdata + keep), cache.len - keep);
			cache.len = keep;
		}
	}

private:
	static bool online(Connection *c) {
		if constexpr (std::is_same_v<Connection, MySQL_Connection>)
			return c->parent->get_status() == MYSQL_SERVER_STATUS_ONLINE;
		else
			return c->parent->status == MYSQL_SERVER_STATUS_ONLINE;
	}

	static bool connected(Connection *c) {
		if constexpr (std::is_same_v<Connection, MySQL_Connection>)
			return c->mysql && c->mysql->net.fd > 0;
		else
			return c->is_connected();
	}
};
