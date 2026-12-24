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
 * Then, with every MySQL thread in epoll mode, backends that never finish connecting:
 *   - a backend that refuses the login: the client library closes the socket before the
 *     session runs, and another session can get the same fd number. ProxySQL must neither
 *     mix the two up nor abort;
 *   - a backend that accepts the connection and never answers: `mysql-connect_timeout_server`
 *     must wake the session itself. `Worker_epoll_sweep_rescues` counts the sessions that only
 *     the 1 s maintenance sweep woke, which would be a missing wake-up.
 *
 * Also in epoll mode:
 *   - a `*-wait_timeout` lowered at runtime closes a client that is already idle for longer;
 *   - several PostgreSQL cancel requests for one query, sent at once, cancel it;
 *   - a result fetch that pauses on its per-run limit (`*-threshold_resultset_size`) with the
 *     rest of the result already read goes on in the next iteration. No event reports data
 *     that is already in user space, so without a rule for it only the maintenance sweep
 *     would resume the fetch, up to a second later.
 *
 * Requires the v4.0 epoll engine (`*-worker_event_engine=epoll`, the default on Linux).
 */

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <poll.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <thread>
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
constexpr int CHECKS_PER_PROTOCOL = 17;
constexpr int CHECKS_CONNECT_FAULTS = 6;
constexpr int CHECKS_CANCELS = 1;
constexpr int CHECKS_PGSQL_DEADLINES = 2;

/** One client connection, through either protocol. */
struct client_t {
	uint32_t session_id;
	std::function<bool(int)> query; // runs SELECT <n> and checks that it returns n
	std::function<long(const string&)> rows; // runs a query, returns its number of rows, or -1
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
	// client_t does not close its connection when destroyed: on failure, close those opened here.
	const auto close_fresh = [&fresh]() { for (auto& c : fresh) c->close(); };
	for (int i = 0; i < n; i++) {
		auto c = p.connect();
		if (!c) {
			close_fresh();
			return false;
		}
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
		close_fresh();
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

/** The engine in use. A failed read is a broken proxy, not a missing engine. */
string worker_engine(const protocol_t& p) {
	const string engine = admin_value("SELECT variable_value FROM stats_" + p.name + "_global WHERE variable_name='Worker_event_engine'");
	if (engine.empty()) {
		BAIL_OUT("Cannot read Worker_event_engine from stats_%s_global", p.name.c_str());
	}
	return engine;
}

/** A client idle since before its thread entered epoll mode must obey a wait_timeout lowered later. */
void check_lowered_wait_timeout(const protocol_t& p) {
	const string var = "runtime_global_variables WHERE variable_name='" + p.name;
	const string wait_timeout = admin_value("SELECT variable_value FROM " + var + "-wait_timeout'");
	const int threads = atoi(admin_value("SELECT variable_value FROM " + var + "-threads'").c_str());
	worker_mode_t m {};
	bool ready = !wait_timeout.empty() && set_vars(p, { { "worker_epoll_client_threshold", "1000" } }) && wait_in_epoll(p, 0, m);
	auto c = p.connect();
	ready = ready && c && c->query(1);
	usleep(3 * 1000 * 1000); // idle for longer than the timeout set below
	ready = ready && set_vars(p, { { "worker_epoll_client_threshold", "0" } }) && wait_in_epoll(p, threads, m);
	ready = ready && session_threads(p).count(c->session_id) == 1;
	ready = ready && set_vars(p, { { "wait_timeout", "1000" } });
	const auto closed = wait_for_cond<int>([&]() -> rc_t<int> {
		const int listed = c ? session_threads(p).count(c->session_id) : 0;
		return { listed == 0 ? 1 : 0, listed };
	}, WAIT_US, STEP_US);
	ok(ready && closed.first == 0, "%s: in epoll mode, lowering wait_timeout closes a client idle for longer", p.name.c_str());
	if (c) c->close();
	set_vars(p, { { "wait_timeout", wait_timeout } });
}

/**
 * A result fetch that stops on its per-run limit with the rest already read is not left to the sweep.
 * Use enough rows to exceed the per-run fetch limit even when the native PgSQL
 * framer reads the result in multiple chunks.
 */
void check_paused_fetch(const protocol_t& p) {
	const string var = "runtime_global_variables WHERE variable_name='" + p.name;
	const string threshold = admin_value("SELECT variable_value FROM " + var + "-threshold_resultset_size'");
	const int threads = atoi(admin_value("SELECT variable_value FROM " + var + "-threads'").c_str());
	worker_mode_t m {};
	bool ready = !threshold.empty() && set_vars(p, { { "worker_epoll_client_threshold", "0" } }) && wait_in_epoll(p, threads, m)
		&& set_vars(p, { { "threshold_resultset_size", "1024" } });
	auto c = p.connect();
	ready = ready && c && c->query(1);
	const bool mysql = p.name == "mysql";
	const long expected_rows = mysql ? 12 : 64;
	const string q = mysql
		? "SELECT REPEAT('x',1000) FROM (SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6"
			" UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9 UNION ALL SELECT 10 UNION ALL SELECT 11 UNION ALL SELECT 12) t"
		: "SELECT REPEAT('x',1000) FROM generate_series(1," + std::to_string(expected_rows) + ")";
	constexpr int ROUNDS = 6;
	const long long resumes = status_value(p, "Worker_epoll_fetch_resumes");
	const long long rescues = status_value(p, "Worker_epoll_sweep_rescues");
	long worst = 0;
	int complete = 0;
	for (int i = 0; ready && i < ROUNDS; i++) {
		const auto start = std::chrono::steady_clock::now();
		const long rows = c->rows(q);
		const long ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
		if (rows == expected_rows) complete++;
		if (ms > worst) worst = ms;
		diag("%s: round %d: %ld rows in %ld ms", p.name.c_str(), i, rows, ms);
	}
	// Counters, not the clock: the engine must have resumed a paused fetch, and the sweep
	// none. Left to the sweep, each result above takes up to 1000 ms and counts as a rescue.
	// Both counters are published at the maintenance tick, once a second.
	const auto resumed = wait_for_cond<long long>([&]() -> rc_t<long long> {
		const long long n = status_value(p, "Worker_epoll_fetch_resumes") - resumes;
		return { !ready ? -1 : (n >= 1 ? 1 : 0), n }; // nothing to wait for when the setup failed
	}, WAIT_US, STEP_US);
	const long long rescued = status_value(p, "Worker_epoll_sweep_rescues") - rescues;
	ok(ready && complete == ROUNDS && resumes >= 0 && resumed.first == 0 && rescues >= 0 && rescued == 0,
		"%s: in epoll mode, a fetch that pauses with the rest of its result already read is resumed by the engine,"
		" not by the sweep (%d of %d results complete, %lld resumes, %lld sweep rescues, slowest %ld ms)",
		p.name.c_str(), complete, ROUNDS, resumed.second, rescued, worst);
	if (c) c->close();
	if (!threshold.empty()) set_vars(p, { { "threshold_resultset_size", threshold } });
}

void run_protocol(const protocol_t& p) {
	const string engine = worker_engine(p);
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
	const worker_mode_t before_leave = mode(p); // a thread can leave as soon as its clients close
	for (int t : e1) clients.trim(t, LEAVE);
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
	check_lowered_wait_timeout(p);
	check_paused_fetch(p);
}

/** Cancel requests for one query that reach its worker together: one is enough, the others are dropped. */
void run_pgsql_cancels(const protocol_t& p) {
	if (worker_engine(p) != "epoll") {
		skip(CHECKS_CANCELS, "pgsql: the worker engine is not epoll");
		return;
	}
	const int threads = atoi(admin_value("SELECT variable_value FROM runtime_global_variables WHERE variable_name='pgsql-threads'").c_str());
	worker_mode_t m {};
	const bool ready = set_vars(p, { { "worker_epoll_client_threshold", "0" }, { "worker_epoll_switch_interval_ms", "0" } })
		&& wait_in_epoll(p, threads, m);
	auto backend = pg_connect(pg_server_opts(cl).dbname("postgres").connect_timeout(5));
	constexpr int ROUNDS = 10, REQUESTS = 16;
	int cancelled = 0;
	for (int i = 0; ready && backend && i < ROUNDS; i++) {
		// A new frontend and a distinct query identify this round even on a shared backend.
		auto conn = pg_create_connection(cl, BACKEND);
		const string query = "SELECT pg_sleep(30) AS epoll_cancel_" + std::to_string(getpid()) + "_" + std::to_string(i);
		if (!conn || !PQsendQuery(conn.get(), query.c_str())) break;
		// The proxy can report an active backend before PostgreSQL starts the statement.
		const auto running = wait_for_cond<string>([&]() -> rc_t<string> {
			const string n = pg_scalar(backend.get(), "SELECT count(*) FROM pg_stat_activity WHERE query='" + query
				+ "' AND state='active' AND wait_event='PgSleep'");
			return { n == "1" ? 1 : 0, n };
		}, WAIT_US, 20 * 1000);
		if (running.first) {
			diag("pgsql: round %d: the backend did not enter pg_sleep", i);
			break;
		}
		PGcancel* cancel = PQgetCancel(conn.get());
		std::vector<std::thread> senders;
		for (int r = 0; r < REQUESTS; r++) {
			senders.emplace_back([cancel]() { char err[256]; PQcancel(cancel, err, sizeof(err)); });
		}
		for (auto& t : senders) t.join();
		while (PGresult* res = PQgetResult(conn.get())) {
			const char* state = PQresultErrorField(res, PG_DIAG_SQLSTATE);
			if (state && !strcmp(state, "57014")) cancelled++;
			else diag("pgsql: round %d: %s", i, PQresultErrorMessage(res));
			PQclear(res);
		}
		PQfreeCancel(cancel);
	}
	auto fresh = p.connect();
	ok(cancelled == ROUNDS && fresh && fresh->query(1),
		"pgsql: %d simultaneous cancel requests cancel the query (%d of %d rounds) and a new client is served", REQUESTS, cancelled, ROUNDS);
	if (fresh) fresh->close();
}

/** An autocommit SQL error must not make an idle client escape expiry. */
void check_pgsql_error_idle_timeout(const protocol_t& p) {
	const string prefix = "SELECT variable_value FROM runtime_global_variables WHERE variable_name='pgsql-";
	const string wait = admin_value(prefix + "wait_timeout'");
	const string trx = admin_value(prefix + "max_transaction_idle_time'");
	const bool configured = !wait.empty() && !trx.empty() &&
		set_vars(p, { { "wait_timeout", "1000" }, { "max_transaction_idle_time", "3000" } });
	auto conn = configured ? pg_create_connection(cl, BACKEND) : PGConnPtr { nullptr, PQfinish };
	bool query_failed = false;
	bool disconnected = false;
	if (conn) {
		PGresult* result = PQexec(conn.get(), "SELECT 1/0");
		const char* state = PQresultErrorField(result, PG_DIAG_SQLSTATE);
		query_failed = state && std::strcmp(state, "22012") == 0;
		PQclear(result);
		if (query_failed) {
			pollfd fd { PQsocket(conn.get()), POLLIN, 0 };
			// A processlist can hide idle sessions. Verify that the socket was closed.
			disconnected = poll(&fd, 1, 7000) > 0 && PQconsumeInput(conn.get()) == 0;
		}
	}
	ok(configured && query_failed && disconnected, "pgsql: an autocommit SQL error does not prevent idle expiry");
	if (configured) set_vars(p, { { "wait_timeout", wait }, { "max_transaction_idle_time", trx } });
}

/** A cancel received during backend setup must still reach the client statement. */
void check_pgsql_cancel_during_init(const protocol_t& p) {
	const string init = admin_value("SELECT COALESCE(MAX(variable_value),'') FROM runtime_global_variables WHERE variable_name='pgsql-init_connect'");
	const bool configured = set_vars(p, { { "init_connect", "DO $$ BEGIN PERFORM pg_sleep(0.75); END $$" } });
	constexpr int ROUNDS = 6;
	int cancelled = 0;
	for (int i = 0; configured && i < ROUNDS; ++i) {
		auto conn = pg_create_connection(cl, BACKEND);
		if (!conn || PQsendQuery(conn.get(), "SELECT /* create_new_connection=1 */ pg_sleep(0.12)") != 1) break;
		const string sid = std::to_string(PQbackendPID(conn.get()));
		const auto initializing = wait_for_cond<string>([&]() -> rc_t<string> {
			const string n = admin_value("SELECT count(*) FROM stats_pgsql_processlist WHERE SessionID=" + sid
				+ " AND command='Setting init connect' AND backend_state='active'");
			return { n == "1" ? 1 : 0, n };
		}, 5 * 1000 * 1000, 10 * 1000);
		if (initializing.first != 0) break;
		PGcancel* cancel = PQgetCancel(conn.get());
		char error[256] {};
		const bool sent = cancel && PQcancel(cancel, error, sizeof(error)) == 1;
		PQfreeCancel(cancel);
		if (!sent) break;
		bool query_cancelled = false;
		while (PGresult* result = PQgetResult(conn.get())) {
			const char* state = PQresultErrorField(result, PG_DIAG_SQLSTATE);
			query_cancelled |= state && std::strcmp(state, "57014") == 0;
			PQclear(result);
		}
		if (query_cancelled && pg_scalar(conn.get(), "SELECT 42") == "42") ++cancelled;
	}
	ok(cancelled == ROUNDS, "pgsql: cancel during init_connect cancels the client statement and the next query succeeds (%d/%d)",
		cancelled, ROUNDS);
	string escaped;
	for (char ch : init) {
		escaped += ch;
		if (ch == '\'') escaped += ch;
	}
	set_vars(p, { { "init_connect", escaped } });
}

void run_pgsql_deadlines(const protocol_t& p) {
	if (worker_engine(p) != "epoll") {
		skip(CHECKS_PGSQL_DEADLINES, "pgsql: the worker engine is not epoll");
		return;
	}
	worker_mode_t m {};
	const int threads = atoi(admin_value("SELECT variable_value FROM runtime_global_variables WHERE variable_name='pgsql-threads'").c_str());
	if (!set_vars(p, { { "worker_epoll_client_threshold", "0" } }) || !wait_in_epoll(p, threads, m)) {
		for (int i = 0; i < CHECKS_PGSQL_DEADLINES; ++i) ok(false, "pgsql: could not enter epoll mode");
		return;
	}
	check_pgsql_error_idle_timeout(p);
	check_pgsql_cancel_during_init(p);
}

/** The address of this host on the route to ProxySQL, or "" on error. */
string local_ip_towards(char* host, int port) {
	MYSQL* c = init_mysql_conn(host, port, cl.username, cl.password);
	if (!c) return "";
	sockaddr_storage ss {};
	socklen_t len = sizeof(ss);
	char ip[INET6_ADDRSTRLEN] = "";
	if (getsockname(mysql_get_socket(c), (sockaddr*)&ss, &len) == 0) {
		if (ss.ss_family == AF_INET) inet_ntop(AF_INET, &((sockaddr_in*)&ss)->sin_addr, ip, sizeof(ip));
	}
	mysql_close(c);
	return ip;
}

/** Backends that refuse the login or never answer, with every MySQL thread in epoll mode. */
void run_mysql_connect_faults(const protocol_t& p) {
	if (worker_engine(p) != "epoll") {
		skip(CHECKS_CONNECT_FAULTS, "mysql: the worker engine is not epoll");
		return;
	}
	// Own hostgroups: no other server, monitor role or pooled connection is involved.
	const string REFUSED_HG = "5938", SILENT_HG = "5939";
	const int threads = atoi(admin_value("SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-threads'").c_str());
	worker_mode_t m {};
	const bool ready = set_vars(p, { { "worker_epoll_client_threshold", "0" }, { "worker_epoll_switch_interval_ms", "0" } })
		&& wait_in_epoll(p, threads, m);
	ok(ready, "mysql: with threshold 0 every thread is in epoll mode");

	// A user the backend does not know.
	bool configured = admin_exec("DELETE FROM mysql_servers WHERE hostgroup_id IN (" + REFUSED_HG + "," + SILENT_HG + ")")
		&& admin_exec("INSERT INTO mysql_servers (hostgroup_id, hostname, port, max_connections, use_ssl) SELECT " + REFUSED_HG +
			", hostname, port, 500, use_ssl FROM mysql_servers WHERE hostname='" + string(cl.mysql_host) + "' AND port=" +
			std::to_string(cl.mysql_port) + " LIMIT 1")
		&& admin_exec("LOAD MYSQL SERVERS TO RUNTIME")
		&& admin_exec("INSERT OR REPLACE INTO mysql_users (username, password, default_hostgroup) VALUES ('epoll_refused', 'epoll_refused', " + REFUSED_HG + ")")
		&& admin_exec("LOAD MYSQL USERS TO RUNTIME");
	const long long rescues = status_value(p, "Worker_epoll_sweep_rescues");
	constexpr int CLIENTS = 16, QUERIES = 20;
	std::atomic<int> refused { 0 };
	std::vector<std::thread> clients;
	for (int c = 0; c < CLIENTS; c++) {
		clients.emplace_back([&]() {
			MYSQL* conn = init_mysql_conn(cl.host, cl.port, "epoll_refused", "epoll_refused");
			if (!conn) return;
			for (int i = 0; i < QUERIES; i++) {
				if (mysql_query(conn, "SELECT 1") && mysql_errno(conn) == 1045) refused++;
				else mysql_free_result(mysql_store_result(conn));
			}
			mysql_close(conn);
		});
	}
	for (auto& t : clients) t.join();
	ok(configured && refused == CLIENTS * QUERIES, "mysql: every query of a user the backend refuses fails with error 1045 (%d of %d)",
		refused.load(), CLIENTS * QUERIES);

	// A listener that never accepts: the kernel completes the TCP connection, nobody greets.
	const string ip = local_ip_towards(cl.host, cl.port);
	const int lfd = socket(AF_INET, SOCK_STREAM, 0);
	sockaddr_in sa {};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	socklen_t len = sizeof(sa);
	const bool listening = !ip.empty() && lfd >= 0 && bind(lfd, (sockaddr*)&sa, sizeof(sa)) == 0 && listen(lfd, 64) == 0 &&
		getsockname(lfd, (sockaddr*)&sa, &len) == 0;
	configured = listening
		&& admin_exec("INSERT INTO mysql_servers (hostgroup_id, hostname, port) VALUES (" + SILENT_HG + ", '" + ip + "', " +
			std::to_string(ntohs(sa.sin_port)) + ")")
		&& admin_exec("LOAD MYSQL SERVERS TO RUNTIME")
		&& set_vars(p, { { "connect_timeout_server", "300" }, { "connect_retries_on_failure", "0" }, { "shun_on_failures", "1000" } });
	MYSQL* conn = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	int timeouts = 0;
	const string q = "SELECT /* hostgroup=" + SILENT_HG + ";create_new_connection=1 */ 1";
	for (int i = 0; conn && i < 5; i++) {
		if (mysql_query(conn, q.c_str()) && mysql_errno(conn) == 9002) timeouts++;
		else diag("mysql: attempt %d on the silent backend: %u %s", i, mysql_errno(conn), mysql_error(conn));
	}
	ok(configured && timeouts == 5, "mysql: every connect to a backend that never answers times out with error 9002 (%d of 5)", timeouts);
	const long long rescued = status_value(p, "Worker_epoll_sweep_rescues") - rescues;
	ok(rescues >= 0 && rescued == 0, "mysql: no session had to wait for the maintenance sweep (%lld did)", rescued);
	ok(conn && mysql_query_ext_val(conn, "SELECT 1", -1).val == 1, "mysql: the same client still gets answers from a good backend");
	auto fresh = p.connect();
	ok(fresh && fresh->query(1), "mysql: a new client is served by a good backend");
	if (fresh) fresh->close();
	if (conn) mysql_close(conn);
	if (lfd >= 0) close(lfd);
}

} // namespace

int main(int argc, char** argv) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}
	plan(2 * CHECKS_PER_PROTOCOL + CHECKS_CONNECT_FAULTS + CHECKS_CANCELS + CHECKS_PGSQL_DEADLINES);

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
		res->rows = [c](const string& q) -> long {
			if (mysql_query(c, q.c_str())) {
				diag("MySQL client %lu: '%s' failed: %s", mysql_thread_id(c), q.c_str(), mysql_error(c));
				return -1;
			}
			MYSQL_RES* r = mysql_store_result(c);
			const long n = r ? (long)mysql_num_rows(r) : -1;
			mysql_free_result(r);
			return n;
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
		res->rows = [c](const string& q) -> long {
			PGresult* r = PQexec(c, q.c_str());
			long n = -1;
			if (PQresultStatus(r) == PGRES_TUPLES_OK) n = PQntuples(r);
			else diag("PgSQL client %d: '%s' failed: %s", PQbackendPID(c), q.c_str(), PQerrorMessage(c));
			PQclear(r);
			return n;
		};
		res->close = [c]() { PQfinish(c); };
		return res;
	} };

	run_protocol(mysql_p);
	run_protocol(pgsql_p);
	run_mysql_connect_faults(mysql_p);
	run_pgsql_cancels(pgsql_p);
	run_pgsql_deadlines(pgsql_p);

	mysql_close(admin);
	return exit_status();
}
