/**
 * @file epoll_engine_mode_switch-t.cpp
 * @brief Per-thread poll/epoll mode switching of the v4.0 epoll worker engine, MySQL and PgSQL.
 *
 * A worker thread runs poll() while it has fewer than `*-worker_epoll_client_threshold`
 * clients, enters epoll mode at or above it, and leaves epoll mode only below 3/4 of it.
 * A thread switches at most once per `*-worker_epoll_switch_interval_ms` (0: no guard).
 * Both are evaluated at the thread's maintenance tick (doc/epoll-worker-loop/DESIGN.md §4.0).
 *
 * The test opens client connections, reads from `stats_*_processlist` which thread each
 * one landed on, and checks, through `Worker_threads_epoll_mode` and the
 * `Worker_mode_switches_to_*` counters of `stats_*_global`, that with a threshold of 8:
 *   - a thread with exactly 8 clients enters epoll mode, and one with fewer does not;
 *   - with 6 clients (3/4 of 8) it stays in epoll mode;
 *   - with 5 clients it returns to poll mode;
 *   - with `*-worker_epoll_switch_interval_ms` = 0 a thread switches again at once;
 *   - with a high interval it does not switch back within the interval, and does at the
 *     next maintenance tick once the interval is 0.
 * Every open client runs a query after each step, and its result is checked.
 *
 * Requires the v4.0 epoll engine (`*-worker_event_engine=epoll`, the default on Linux).
 */

#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unistd.h>
#include <vector>

#include "libpq-fe.h"
#include "mysql.h"

#include "command_line.h"
#include "pgsql_utils.h"
#include "tap.h"
#include "utils.h"

using std::string;

CommandLine cl;

namespace {

constexpr int THRESHOLD = 8;
// Clients a thread keeps in the stay band (3/4 of THRESHOLD) and just below it.
constexpr int STAY = 6;
constexpr int LEAVE = 5;
// Positive waits: several maintenance ticks (1 s each) plus a poll timeout.
constexpr uint32_t WAIT_US = 20 * 1000 * 1000;
// A thread must NOT switch: watch it for this long, i.e. several maintenance ticks.
constexpr uint32_t HOLD_US = 4 * 1000 * 1000;
constexpr uint32_t STEP_US = 200 * 1000;
constexpr int CHECKS_PER_PROTOCOL = 15;

/** One client connection, through either protocol. */
struct client_t {
	uint32_t session_id;
	std::function<bool(int)> query; // runs SELECT <n> and checks that it returns n
	std::function<void()> close;
};

/** What differs between MySQL and PgSQL. */
struct protocol_t {
	string name;   // "mysql" or "pgsql"
	string module;  // admin command noun: "MYSQL" or "PGSQL"
	std::function<std::unique_ptr<client_t>()> connect;
};

MYSQL* admin = nullptr;

bool admin_exec(const string& q) {
	if (mysql_query(admin, q.c_str())) {
		diag("Admin query failed: '%s': %s", q.c_str(), mysql_error(admin));
		return false;
	}
	return true;
}

/** A single value from admin, or "" on error. */
string admin_value(const string& q) {
	auto r = mysql_query_ext_val(admin, q, string(""));
	if (r.err) {
		diag("Admin query failed or returned no row: '%s' (err %d)", q.c_str(), r.err);
		return "";
	}
	return r.val;
}

long long status_value(const protocol_t& p, const string& name) {
	const string v = admin_value("SELECT variable_value FROM stats_" + p.name + "_global WHERE variable_name='" + name + "'");
	return v.empty() ? -1 : atoll(v.c_str());
}

struct worker_mode_t {
	long long in_epoll, to_epoll, to_poll;
};

worker_mode_t mode(const protocol_t& p) {
	return { status_value(p, "Worker_threads_epoll_mode"), status_value(p, "Worker_mode_switches_to_epoll"),
		status_value(p, "Worker_mode_switches_to_poll") };
}

bool set_vars(const protocol_t& p, const std::vector<std::pair<string, string>>& vars) {
	for (const auto& v : vars) {
		if (!admin_exec("SET " + p.name + "-" + v.first + "='" + v.second + "'")) return false;
	}
	return admin_exec("LOAD " + p.module + " VARIABLES TO RUNTIME");
}

/** Thread of each listed session, from the processlist. */
std::map<uint32_t, int> session_threads(const protocol_t& p) {
	std::map<uint32_t, int> res;
	auto rows = exec_dql_query(admin, "SELECT SessionID, ThreadID FROM stats_" + p.name + "_processlist ORDER BY SessionID");
	if (rows.first) return res;
	for (const auto& row : rows.second) {
		res[strtoul(row[0].c_str(), nullptr, 10)] = atoi(row[1].c_str());
	}
	return res;
}

/** The test's open clients, grouped by worker thread. */
struct clients_t {
	std::map<int, std::vector<std::unique_ptr<client_t>>> by_thread;

	size_t on(int thread) const {
		auto it = by_thread.find(thread);
		return it == by_thread.end() ? 0 : it->second.size();
	}
	// Closes clients of `thread` until `keep` remain.
	void trim(int thread, size_t keep) {
		auto& v = by_thread[thread];
		while (v.size() > keep) {
			v.back()->close();
			v.pop_back();
		}
	}
	bool query_all(int base) {
		bool ok_all = true;
		int n = base;
		for (auto& kv : by_thread) {
			for (auto& c : kv.second) {
				if (!c->query(n++)) ok_all = false;
			}
		}
		return ok_all;
	}
	size_t total() const {
		size_t n = 0;
		for (const auto& kv : by_thread) n += kv.second.size();
		return n;
	}
	void close_all() {
		for (auto& kv : by_thread) trim(kv.first, 0);
		by_thread.clear();
	}
};

/**
 * Opens `n` clients and files each under the thread the processlist shows it on.
 * Returns false if a connect fails or a client does not appear in the processlist.
 */
bool open_clients(const protocol_t& p, int n, clients_t& clients) {
	std::vector<std::unique_ptr<client_t>> fresh;
	for (int i = 0; i < n; i++) {
		auto c = p.connect();
		if (!c) return false;
		fresh.push_back(std::move(c));
	}
	std::map<uint32_t, int> where;
	auto listed = wait_for_cond<int>([&]() -> rc_t<int> {
		where = session_threads(p);
		int found = 0;
		for (const auto& c : fresh) found += where.count(c->session_id);
		return { found == n ? 1 : 0, found };
	}, WAIT_US, STEP_US);
	if (listed.first) {
		diag("%s: only %d of %d new clients are in the processlist", p.name.c_str(), listed.second, n);
		return false;
	}
	for (auto& c : fresh) {
		const int thread = where[c->session_id];
		clients.by_thread[thread].push_back(std::move(c));
	}
	return true;
}

/** Waits until the processlist shows exactly the clients the test holds, per thread. */
bool wait_processlist(const protocol_t& p, const clients_t& clients) {
	auto r = wait_for_cond<string>([&]() -> rc_t<string> {
		std::map<int, size_t> count;
		for (const auto& kv : session_threads(p)) count[kv.second]++;
		string seen;
		bool same = true;
		std::set<int> threads;
		for (const auto& kv : count) threads.insert(kv.first);
		for (const auto& kv : clients.by_thread) threads.insert(kv.first);
		for (int t : threads) {
			seen += " t" + std::to_string(t) + "=" + std::to_string(count[t]);
			if (count[t] != clients.on(t)) same = false;
		}
		return { same ? 1 : 0, seen };
	}, WAIT_US, STEP_US);
	if (r.first) diag("%s: processlist still shows%s", p.name.c_str(), r.second.c_str());
	return r.first == 0;
}

/** Threads holding at least THRESHOLD of the test's clients. */
std::set<int> crowded(const clients_t& clients) {
	std::set<int> res;
	for (const auto& kv : clients.by_thread) {
		if ((int)kv.second.size() >= THRESHOLD) res.insert(kv.first);
	}
	return res;
}

/** Waits until `in_epoll` threads are in epoll mode. */
bool wait_in_epoll(const protocol_t& p, long long in_epoll, worker_mode_t& last) {
	auto r = wait_for_cond<worker_mode_t>([&]() -> rc_t<worker_mode_t> {
		worker_mode_t m = mode(p);
		return { m.in_epoll == in_epoll ? 1 : 0, m };
	}, WAIT_US, STEP_US);
	last = r.second;
	if (r.first) {
		diag("%s: %lld threads in epoll mode after %us, expected %lld", p.name.c_str(), last.in_epoll,
			WAIT_US / 1000000, in_epoll);
	}
	return r.first == 0;
}

/** Watches for HOLD_US that nothing switches; returns false at the first change. */
bool holds(const protocol_t& p, const worker_mode_t& expected) {
	for (uint32_t waited = 0; waited < HOLD_US; waited += STEP_US) {
		const worker_mode_t m = mode(p);
		if (m.in_epoll != expected.in_epoll || m.to_epoll != expected.to_epoll || m.to_poll != expected.to_poll) {
			diag("%s: switched after %ums: in_epoll %lld->%lld to_epoll %lld->%lld to_poll %lld->%lld",
				p.name.c_str(), waited / 1000, expected.in_epoll, m.in_epoll, expected.to_epoll, m.to_epoll,
				expected.to_poll, m.to_poll);
			return false;
		}
		usleep(STEP_US);
	}
	return true;
}

string threads_str(const std::set<int>& s) {
	string r;
	for (int t : s) r += (r.empty() ? "" : ",") + std::to_string(t);
	return r;
}

void run_protocol(const protocol_t& p) {
	const string engine = admin_value("SELECT variable_value FROM stats_" + p.name + "_global WHERE variable_name='Worker_event_engine'");
	if (engine != "epoll") {
		skip(CHECKS_PER_PROTOCOL, "%s: worker engine is '%s', not epoll", p.name.c_str(), engine.c_str());
		return;
	}
	const int threads = atoi(admin_value("SELECT variable_value FROM runtime_global_variables WHERE variable_name='" + p.name + "-threads'").c_str());
	diag("%s: %d worker threads; client threshold was %s", p.name.c_str(), threads,
		admin_value("SELECT variable_value FROM runtime_global_variables WHERE variable_name='" + p.name + "-worker_epoll_client_threshold'").c_str());

	clients_t clients;
	int q = 1000;
	worker_mode_t m {};

	// 1. A threshold no thread reaches: every thread is in poll mode. The full processlist
	//    is needed: under epoll it otherwise hides sessions idle for session_idle_ms.
	bool set_ok = set_vars(p, { { "worker_epoll_client_threshold", "1000" },
		{ "worker_epoll_switch_interval_ms", "0" }, { "session_idle_show_processlist", "true" } });
	ok(set_ok && wait_in_epoll(p, 0, m), "%s: with threshold 1000, no thread is in epoll mode", p.name.c_str());

	// 2. 8 clients per thread on average, so at least one thread has 8. Those are cut to
	//    exactly 8; then, with threshold 8, they and only they enter epoll mode.
	const bool opened = open_clients(p, THRESHOLD * threads, clients);
	ok(opened, "%s: %d clients connected and listed in the processlist", p.name.c_str(), THRESHOLD * threads);
	ok(clients.query_all(q), "%s: every client answers a query after connecting", p.name.c_str());
	q += 1000;
	const std::set<int> e1 = crowded(clients);
	for (int t : e1) clients.trim(t, THRESHOLD);
	ok(!e1.empty() && wait_processlist(p, clients), "%s: threads %s have exactly %d clients",
		p.name.c_str(), threads_str(e1).c_str(), THRESHOLD);
	const worker_mode_t base = mode(p);
	bool entered = set_vars(p, { { "worker_epoll_client_threshold", std::to_string(THRESHOLD) } }) && wait_in_epoll(p, e1.size(), m);
	ok(entered, "%s: with threshold %d, exactly the %zu threads with %d clients enter epoll mode",
		p.name.c_str(), THRESHOLD, e1.size(), THRESHOLD);
	ok(m.to_epoll - base.to_epoll == (long long)e1.size() && m.to_poll == base.to_poll,
		"%s: %zu switches to epoll and none to poll are counted (to_epoll +%lld, to_poll +%lld)",
		p.name.c_str(), e1.size(), m.to_epoll - base.to_epoll, m.to_poll - base.to_poll);

	// 3. 6 clients (3/4 of 8): those threads stay in epoll mode.
	for (int t : e1) clients.trim(t, STAY);
	const bool at_stay = wait_processlist(p, clients);
	ok(at_stay && holds(p, m), "%s: threads with %d clients stay in epoll mode for %us", p.name.c_str(), STAY, HOLD_US / 1000000);
	ok(clients.query_all(q), "%s: every client answers a query in the stay band", p.name.c_str());
	q += 1000;

	// 4. 5 clients (below 3/4 of 8): they return to poll mode.
	for (int t : e1) clients.trim(t, LEAVE);
	const worker_mode_t before_leave = mode(p);
	const bool left = wait_processlist(p, clients) && wait_in_epoll(p, 0, m);
	ok(left, "%s: threads with %d clients return to poll mode", p.name.c_str(), LEAVE);
	ok(m.to_poll - before_leave.to_poll == (long long)e1.size() && m.to_epoll == before_leave.to_epoll,
		"%s: %zu switches to poll and none to epoll are counted (to_poll +%lld, to_epoll +%lld)",
		p.name.c_str(), e1.size(), m.to_poll - before_leave.to_poll, m.to_epoll - before_leave.to_epoll);
	ok(clients.query_all(q), "%s: every client answers a query after returning to poll mode", p.name.c_str());
	q += 1000;

	// 5. Interval 0: threads switch again right away, including those that have just left epoll mode.
	const bool reopened = open_clients(p, THRESHOLD * threads, clients);
	const std::set<int> e2 = crowded(clients);
	ok(reopened && !e2.empty() && wait_in_epoll(p, e2.size(), m) && clients.query_all(q),
		"%s: with interval 0, the %zu threads with >= %d clients (threads %s) enter epoll mode again and answer queries",
		p.name.c_str(), e2.size(), THRESHOLD, threads_str(e2).c_str());
	q += 1000;

	// 6. A high interval: the threads that have just entered epoll mode do not leave it within it.
	const bool guard = set_vars(p, { { "worker_epoll_switch_interval_ms", "600000" } });
	for (int t : e2) clients.trim(t, LEAVE);
	const bool trimmed = wait_processlist(p, clients);
	ok(guard && trimmed && holds(p, m), "%s: with interval 600000ms, threads with %d clients stay in epoll mode for %us",
		p.name.c_str(), LEAVE, HOLD_US / 1000000);

	// 7. Back to interval 0: they return to poll mode at the next maintenance tick.
	const worker_mode_t before_release = m;
	const bool released = set_vars(p, { { "worker_epoll_switch_interval_ms", "0" } }) && wait_in_epoll(p, 0, m);
	ok(released && m.to_poll - before_release.to_poll == (long long)e2.size(),
		"%s: with interval 0 again, the %zu threads return to poll mode (to_poll +%lld)",
		p.name.c_str(), e2.size(), m.to_poll - before_release.to_poll);
	ok(clients.total() > 0 && clients.query_all(q), "%s: the remaining %zu clients answer queries at the end",
		p.name.c_str(), clients.total());

	clients.close_all();
}

} // namespace

int main(int argc, char** argv) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}
	plan(2 * CHECKS_PER_PROTOCOL);

	admin = init_mysql_conn(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password);
	if (!admin) {
		BAIL_OUT("Cannot connect to the ProxySQL admin interface");
	}

	const protocol_t mysql_p { "mysql", "MYSQL", []() -> std::unique_ptr<client_t> {
		MYSQL* c = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
		if (!c) return nullptr;
		auto res = std::make_unique<client_t>();
		res->session_id = mysql_thread_id(c);
		res->query = [c](int n) {
			auto v = mysql_query_ext_val(c, "SELECT " + std::to_string(n), -1);
			if (v.err || v.val != n) {
				diag("MySQL client %lu: SELECT %d returned '%s' (err %d): %s", mysql_thread_id(c), n, v.str.c_str(), v.err, mysql_error(c));
				return false;
			}
			return true;
		};
		res->close = [c]() { mysql_close(c); };
		return res;
	} };

	const protocol_t pgsql_p { "pgsql", "PGSQL", []() -> std::unique_ptr<client_t> {
		auto conn = pg_create_connection(cl, BACKEND);
		if (!conn) return nullptr;
		PGconn* c = conn.release();
		auto res = std::make_unique<client_t>();
		res->session_id = (uint32_t)PQbackendPID(c);
		res->query = [c](int n) {
			std::string err;
			const std::string v = pg_scalar(c, "SELECT " + std::to_string(n), &err);
			if (v != std::to_string(n)) {
				diag("PgSQL client %d: SELECT %d returned '%s': %s", PQbackendPID(c), n, v.c_str(), err.c_str());
				return false;
			}
			return true;
		};
		res->close = [c]() { PQfinish(c); };
		return res;
	} };

	run_protocol(mysql_p);
	run_protocol(pgsql_p);

	mysql_close(admin);
	return exit_status();
}
