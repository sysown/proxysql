#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <poll.h>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <unistd.h>

#include "libpq-fe.h"
#include <mysql.h>
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

CommandLine cl;

static std::mutex diagnostic_mutex;
static std::atomic<unsigned> pg_errors{0};

// Keep client-side SCRAM derivation from consuming the connection deadline
// while hundreds of ASAN clients compete for CPU time. This limits
// authentication work, not the number of connected clients or pool waiters.
static std::mutex connect_mutex;
static std::condition_variable connect_cv;
static unsigned connecting = 0;
static constexpr unsigned max_connecting = 32;

static void pg_error(PGconn* c, const char* phase, int client, const char* operation,
                     double elapsed_ms, const char* result_error = nullptr) {
	// A broken proxy during churn can fail thousands of connects. Keep useful
	// examples without flooding the artifact; counters still include every error.
	const unsigned n = pg_errors.fetch_add(1);
	if (n > 20) return;
	std::lock_guard<std::mutex> lock(diagnostic_mutex);
	if (n == 20) {
		diag("further PostgreSQL error examples suppressed after 20 failures");
		return;
	}
	diag("phase=%s client=%d operation=%s elapsed_ms=%.3f host=%s port=%d "
	     "status=%d socket=%d error=%.1024s result_error=%.1024s",
	     phase, client, operation, elapsed_ms, cl.pgsql_host, cl.pgsql_port,
	     c ? static_cast<int>(PQstatus(c)) : -1, c ? PQsocket(c) : -1,
	     c ? PQerrorMessage(c) : "null connection", result_error ? result_error : "");
}

static PGConnPtr mk(const char* phase, int client) {
	const std::string conninfo = pg_conninfo(pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(5));
	std::unique_lock<std::mutex> lock(connect_mutex);
	connect_cv.wait(lock, [] { return connecting < max_connecting; });
	++connecting;
	lock.unlock();
	const auto start = std::chrono::steady_clock::now();
	PGConnPtr c = pg_connect(conninfo);
	const double elapsed_ms = std::chrono::duration<double, std::milli>(
		std::chrono::steady_clock::now() - start).count();
	lock.lock();
	--connecting;
	lock.unlock();
	connect_cv.notify_one();
	if (!c || PQstatus(c.get()) != CONNECTION_OK) {
		pg_error(c.get(), phase, client, "connect", elapsed_ms);
	}
	return c;
}

static bool select1(PGconn* c, const char* phase, int client) {
	if (!c || PQstatus(c) != CONNECTION_OK) return false;
	const auto start = std::chrono::steady_clock::now();
	PGresult* r = PQexec(c, "SELECT 1");
	const bool ok = PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0
		&& std::string(PQgetvalue(r, 0, 0)) == "1";
	if (!ok) {
		pg_error(c, phase, client, "SELECT 1",
			std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count(),
			PQresultErrorMessage(r));
	}
	PQclear(r);
	return ok;
}

static bool wait_query(PGconn* c, const char* query, int timeout_ms,
                       ExecStatusType expected = PGRES_TUPLES_OK) {
	if (!c || PQstatus(c) != CONNECTION_OK) return false;
	if (!PQsendQuery(c, query)) return false;
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	bool matched = false;
	bool failed = false;
	for (;;) {
		if (std::chrono::steady_clock::now() >= deadline || !PQconsumeInput(c)) return false;
		if (PQisBusy(c)) {
			pollfd fd{PQsocket(c), POLLIN, 0};
			poll(&fd, 1, 50);
			continue;
		}
		PGresult* r = PQgetResult(c);
		if (!r) return matched && !failed;
		if (PQresultStatus(r) == expected && (expected == PGRES_COMMAND_OK ||
			(PQntuples(r) == 1 && std::string(PQgetvalue(r, 0, 0)) == "1"))) {
			matched = true;
		} else {
			failed = true;
		}
		PQclear(r);
	}
}

static MYSQL* admin_connect() {
	MYSQL* conn = mysql_init(NULL);
	if (!mysql_real_connect(conn, cl.admin_host, cl.admin_username, cl.admin_password,
	                        NULL, cl.admin_port, NULL, 0)) {
		diag("admin connect failed: %s", mysql_error(conn));
		mysql_close(conn);
		return NULL;
	}
	return conn;
}

static bool admin_exec(MYSQL* a, const char* q) {
	if (mysql_query(a, q)) {
		diag("admin query failed: '%s' : %s", q, mysql_error(a));
		return false;
	}
	MYSQL_RES* r = mysql_store_result(a);
	if (!r && mysql_field_count(a) != 0) {
		diag("admin result failed: '%s' : %s", q, mysql_error(a));
		return false;
	}
	if (r) mysql_free_result(r);
	return true;
}

static std::string admin_scalar(MYSQL* a, const char* q) {
	std::string v;
	if (mysql_query(a, q)) {
		diag("admin query failed: '%s' : %s", q, mysql_error(a));
		return v;
	}
	MYSQL_RES* r = mysql_store_result(a);
	if (r) {
		MYSQL_ROW row = mysql_fetch_row(r);
		if (row && row[0]) v = row[0];
		mysql_free_result(r);
	}
	return v;
}

static std::vector<std::pair<std::string, std::string>> admin_rows2(MYSQL* a, const char* q) {
	std::vector<std::pair<std::string, std::string>> out;
	if (mysql_query(a, q)) {
		diag("admin query failed: '%s' : %s", q, mysql_error(a));
		return out;
	}
	MYSQL_RES* r = mysql_store_result(a);
	if (r) {
		MYSQL_ROW row;
		while ((row = mysql_fetch_row(r))) {
			out.emplace_back(row[0] ? row[0] : "", row[1] ? row[1] : "");
		}
		mysql_free_result(r);
	}
	return out;
}

static void dump_pool_state(MYSQL* admin) {
	for (const char* query : {
		"SELECT Variable_Name,Variable_Value FROM stats_pgsql_global "
		"WHERE Variable_Name LIKE 'Client_Connections_%' OR Variable_Name LIKE 'Server_Connections_%' LIMIT 20",
		"SELECT command,COUNT(*) FROM stats_pgsql_processlist GROUP BY command LIMIT 20",
		"SELECT hostgroup || ':' || srv_host || ':' || srv_port, "
		"'status=' || status || ' used=' || ConnUsed || ' free=' || ConnFree || "
		"'connect_ok=' || ConnOK || 'connect_err=' || ConnERR "
		"FROM stats_pgsql_connection_pool ORDER BY hostgroup,srv_host,srv_port LIMIT 20"
	}) {
		diag("failure snapshot: %s", query);
		for (const auto& row : admin_rows2(admin, query)) {
			diag("  %s = %s", row.first.c_str(), row.second.c_str());
		}
	}
}

template <typename Predicate>
static bool wait_until(Predicate predicate, int timeout_ms = 5000) {
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	do {
		if (predicate()) return true;
		usleep(10 * 1000);
	} while (std::chrono::steady_clock::now() < deadline);
	return false;
}

static bool wait_scalar(MYSQL* admin, const std::string& query, const std::string& expected) {
	std::string value;
	const bool matched = wait_until([&] {
		value = admin_scalar(admin, query.c_str());
		return value.empty() || value == expected;
	});
	if (!matched || value != expected) {
		diag("predicate failed: %s (expected=%s actual=%s)",
			query.c_str(), expected.c_str(), value.c_str());
		return false;
	}
	return true;
}

int main(int argc, char** argv) {
	if (cl.getEnv()) return exit_status();
	plan(17);

	MYSQL* admin = admin_connect();
	ok(admin != nullptr, "admin connected");
	if (admin == nullptr) {
		return exit_status();
	}
	// Stays idle until the waiter checks below: its session is seconds older than its query.
	// ProxySQL answers SELECT pg_backend_pid() itself, with the SessionID of stats_pgsql_processlist.
	PGConnPtr idle_client = mk("idle-client", 0);
	std::string idle_session;
	if (idle_client && PQstatus(idle_client.get()) == CONNECTION_OK) {
		PGresult* r = PQexec(idle_client.get(), "SELECT pg_backend_pid()");
		if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) == 1) idle_session = PQgetvalue(r, 0, 0);
		PQclear(r);
	}

	const std::string hostgroup = admin_scalar(admin,
		("SELECT default_hostgroup FROM runtime_pgsql_users WHERE username=" +
		 sql_literal(cl.pgsql_username) + " AND frontend=1 AND active=1 LIMIT 1").c_str());
	if (hostgroup.empty()) {
		mysql_close(admin);
		BAIL_OUT("cannot find the default hostgroup of '%s'", cl.pgsql_username);
	}
	const bool configured = admin_exec(admin, "SET pgsql-max_connections=20000") &&
		admin_exec(admin, "LOAD PGSQL VARIABLES TO RUNTIME") &&
		admin_exec(admin, "UPDATE pgsql_servers SET max_connections=20") &&
		admin_exec(admin, "LOAD PGSQL SERVERS TO RUNTIME");
	if (!configured) {
		mysql_close(admin);
		BAIL_OUT("test configuration failed");
	}
	const std::string capacity = admin_scalar(admin,
		("SELECT COALESCE(SUM(max_connections),0) FROM runtime_pgsql_servers WHERE hostgroup_id=" +
		 hostgroup + " AND status='ONLINE'").c_str());
	const int holder_count = std::atoi(capacity.c_str());
	if (holder_count <= 0 || holder_count > 400) {
		mysql_close(admin);
		BAIL_OUT("expected 1..400 backend slots in test hostgroup");
	}

	{
		const int nthreads = 400;
		const int nqueries = 10;
		std::atomic<int> oks{0};
		std::atomic<int> errs{0};
		std::atomic<int> connect_errs{0};
		std::atomic<int> query_errs{0};
		std::vector<int> per(nthreads, 0);
		std::atomic<bool> hammer{true};
		std::atomic<int> admin_fail{0};
		std::thread admin_thr([&admin_fail, &hammer] {
			MYSQL* a2 = admin_connect();
			if (!a2) {
				admin_fail++;
				return;
			}
			while (hammer.load()) {
				if (!admin_exec(a2, "SELECT 1")) admin_fail++;
				usleep(50 * 1000);
			}
			mysql_close(a2);
		});
		std::vector<std::thread> ts;
		ts.reserve(nthreads);
		std::mutex ready_mutex;
		std::condition_variable ready_cv;
		int ready = 0;
		for (int i = 0; i < nthreads; i++) {
			ts.emplace_back([&](int i) {
				PGConnPtr c = mk("contention", i);
				// Start the pool workload with all 400 frontends present. Previously
				// early clients could finish before later clients authenticated.
				{
					std::unique_lock<std::mutex> lock(ready_mutex);
					++ready;
					if (ready == nthreads) ready_cv.notify_all();
					ready_cv.wait(lock, [&] { return ready == nthreads; });
				}
				if (!c || PQstatus(c.get()) != CONNECTION_OK) {
					connect_errs++;
					errs++;
					return;
				}
				for (int q = 0; q < nqueries; q++) {
					if (select1(c.get(), "contention", i)) {
						oks++;
						per[i]++;
					} else {
						query_errs++;
						errs++;
					}
				}
			}, i);
		}
		for (auto& t : ts) t.join();
		hammer.store(false);
		admin_thr.join();
		diag("contention failures: connect=%d query=%d (400 clients, max_connecting=%u, connect_timeout=5s)",
			connect_errs.load(), query_errs.load(), max_connecting);
		if (errs.load()) dump_pool_state(admin);
		ok(errs.load() == 0 && oks.load() == nthreads * nqueries,
			"contention: %d clients x %d SELECT 1 max_connections=20 (ok=%d err=%d)",
			nthreads, nqueries, oks.load(), errs.load());
		int starved = 0;
		for (int n : per) if (n == 0) starved++;
		ok(starved == 0, "contention fairness: every client got results (no_results=%d connect_failed=%d)",
			starved, connect_errs.load());
		ok(admin_fail.load() == 0, "admin answered during contention (fails=%d)", admin_fail.load());
	}

	{
		const int nthreads = 400;
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
		std::atomic<int> oks{0};
		std::atomic<int> errs{0};
		std::atomic<int> reconnects{0};
		std::atomic<int> inflight_aborts{0};
		std::vector<std::thread> ts;
		ts.reserve(nthreads);
		for (int i = 0; i < nthreads; i++) {
			ts.emplace_back([deadline, &errs, &reconnects, &oks, &inflight_aborts, i] {
				unsigned rng = 1103515245u * (unsigned)i + 12345u;
				while (std::chrono::steady_clock::now() < deadline) {
					PGConnPtr c = mk("churn", i);
					if (!c || PQstatus(c.get()) != CONNECTION_OK) {
						errs++;
						continue;
					}
					reconnects++;
					const int burst = 4 + (int)((rng / 65536u) % 8);
					rng = rng * 1103515245u + 12345u;
					bool abort_inflight = ((rng / 65536u) % 5) == 0;
					rng = rng * 1103515245u + 12345u;
					for (int q = 0; q < burst; q++) {
						if (select1(c.get(), "churn", i)) oks++;
						else {
							errs++;
							break;
						}
					}
					if (abort_inflight && c && PQstatus(c.get()) == CONNECTION_OK) {
						(void)PQsendQuery(c.get(), "SELECT 1");
						(void)PQflush(c.get());
						inflight_aborts++;
					}
				}
			});
		}
		for (auto& t : ts) t.join();
		if (errs.load()) dump_pool_state(admin);
		ok(errs.load() == 0,
			"churn: 400 clients, 5s, 0 errors (ok=%d reconnects=%d inflight_abort=%d err=%d)",
			oks.load(), reconnects.load(), inflight_aborts.load(), errs.load());
		ok(reconnects.load() > nthreads,
			"churn reconnected more than once per thread (reconnects=%d)", reconnects.load());
	}

	{
		std::atomic<int> holder_ready{0};
		std::atomic<int> holder_ok{0};
		std::atomic<int> waiter_ok{0};
		std::atomic<int> waiter_err{0};
		std::atomic<int> aborted{0};
		std::atomic<bool> release_holders{false};
		std::atomic<bool> abort_waiters{false};
		// Route all participants to the same pool, independent of SELECT routing rules.
		const std::string route = "/* hostgroup=" + hostgroup + " */ ";
		const std::string begin = route + "BEGIN";
		const std::string query = route + "SELECT 1";
		const std::string pool_query =
			"SELECT COALESCE(SUM(ConnUsed),0) FROM stats_pgsql_connection_pool WHERE hostgroup=" + hostgroup;
		// With every backend held, Connect sessions are waiting for a pool connection.
		const std::string waiters_query =
			"SELECT COUNT(*) FROM stats_pgsql_processlist WHERE hostgroup=" + hostgroup +
			" AND user=" + sql_literal(cl.pgsql_username) + " AND command='Connect'";
		const bool initially_drained = wait_scalar(admin, waiters_query, "0");
		std::vector<std::thread> holders;
		for (int i = 0; i < holder_count; i++) {
			holders.emplace_back([&, i] {
				PGConnPtr c = mk("holder", i);
				if (!c || PQstatus(c.get()) != CONNECTION_OK) return;
				if (wait_query(c.get(), begin.c_str(), 5000, PGRES_COMMAND_OK) &&
					wait_query(c.get(), query.c_str(), 5000)) {
					holder_ready++;
					// An open transaction pins the backend until the coordinator releases it.
					const bool released = wait_until([&] { return release_holders.load(); }, 30000);
					if (wait_query(c.get(), "ROLLBACK", 5000, PGRES_COMMAND_OK) && released) holder_ok++;
				}
			});
		}
		const bool ready = wait_until([&] { return holder_ready.load() == holder_count; });
		const bool saturated = initially_drained && ready && wait_scalar(admin, pool_query, capacity);
		ok(saturated, "%d transaction holders saturated hostgroup %s (ready=%d)",
			holder_count, hostgroup.c_str(), holder_ready.load());
		std::vector<std::thread> waiters;
		if (saturated) for (int i = 0; i < 40; i++) {
			const bool abort = i < 20;
			waiters.emplace_back([&, abort, i] {
				PGConnPtr c = mk("waiter", i);
				if (!c || PQstatus(c.get()) != CONNECTION_OK) {
					waiter_err++;
					return;
				}
				if (abort) {
					if (!PQsendQuery(c.get(), query.c_str()) || PQflush(c.get()) != 0) waiter_err++;
					if (!wait_until([&] { return abort_waiters.load(); }, 15000)) waiter_err++;
					c.reset();
					aborted++;
					return;
				}
				if (wait_query(c.get(), query.c_str(), 15000)) waiter_ok++;
				else waiter_err++;
			});
		}
		const bool queued = saturated && wait_scalar(admin, waiters_query, "40");
		ok(queued, "all 40 waiters were queued before aborting any frontend");
		// A queued client can be outside poll(): its processlist time must still count from its
		// query instead of staying near 0. time_ms follows the clock, so the check is a lower bound.
		const std::string min_time_query =
			"SELECT MIN(time_ms) FROM stats_pgsql_processlist WHERE hostgroup=" + hostgroup +
			" AND user=" + sql_literal(cl.pgsql_username) + " AND command='Connect'";
		std::string min_time;
		const bool time_counts = queued && wait_until([&] {
			min_time = admin_scalar(admin, min_time_query.c_str());
			return std::atoll(min_time.c_str()) >= 1000;
		});
		if (queued && !time_counts) diag("queued sessions' MIN(time_ms) was still %s after 5 s", min_time.c_str());
		ok(time_counts, "queued sessions report their waiting time in stats_pgsql_processlist (min time_ms=%s)",
			min_time.c_str());
		abort_waiters.store(true);
		const bool closed = saturated && wait_until([&] { return aborted.load() == 20; });
		const bool survivors_queued = queued && closed && wait_scalar(admin, waiters_query, "20");
		ok(survivors_queued, "20 survivors remained queued after 20 frontends aborted");
		// The client idle since the test started now sends an extended-protocol query that waits. Its
		// own row must count from that query: at least 1000 ms once it has waited a second, and no more
		// than the time since the client sent it (+500 ms for the worker's clock), not the session's age.
		const auto sent_at = std::chrono::steady_clock::now();
		const bool idle_sent = survivors_queued && !idle_session.empty() &&
			PQsendQueryParams(idle_client.get(), query.c_str(), 0, nullptr, nullptr, nullptr, nullptr, 0) &&
			PQflush(idle_client.get()) == 0;
		const std::string idle_time_query = "SELECT time_ms FROM stats_pgsql_processlist WHERE SessionID=" +
			(idle_session.empty() ? std::string("0") : idle_session) + " AND command='Connect'";
		std::string idle_time;
		const bool idle_waited = idle_sent && wait_until([&] {
			idle_time = admin_scalar(admin, idle_time_query.c_str());
			return std::atoll(idle_time.c_str()) >= 1000;
		});
		const long long since_sent = std::chrono::duration_cast<std::chrono::milliseconds>(
			std::chrono::steady_clock::now() - sent_at).count();
		if (idle_sent && !idle_waited) diag("idle client's queued extended query still had time_ms=%s after 5 s", idle_time.c_str());
		ok(idle_waited && std::atoll(idle_time.c_str()) <= since_sent + 500,
			"a client idle before its queued extended query reports the time since that query "
			"(session=%s time_ms=%s ms_since_sent=%lld)", idle_session.c_str(), idle_time.c_str(), since_sent);
		// Always release and join clients, including when a synchronization assertion fails.
		release_holders.store(true);
		for (auto& t : holders) t.join();
		for (auto& t : waiters) t.join();
		// The extended query is answered once the holders release.
		bool idle_done = false;
		if (idle_sent) {
			PGconn* c = idle_client.get();
			const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
			bool failed = false;
			while (std::chrono::steady_clock::now() < deadline && PQconsumeInput(c)) {
				if (PQisBusy(c)) {
					pollfd fd{PQsocket(c), POLLIN, 0};
					poll(&fd, 1, 50);
					continue;
				}
				PGresult* r = PQgetResult(c);
				if (!r) break;
				if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) == 1 && std::string(PQgetvalue(r, 0, 0)) == "1")
					idle_done = true;
				else
					failed = true;
				PQclear(r);
			}
			idle_done = idle_done && !failed;
		}
		idle_client.reset();
		ok(idle_done, "the idle client's queued extended query completes after the holders release");
		ok(holder_ok.load() == holder_count, "%d holders released their transactions (ok=%d)",
			holder_count, holder_ok.load());
		ok(waiter_ok.load() == 20 && waiter_err.load() == 0,
			"20 surviving waiters completed after 20 aborted (ok=%d err=%d)",
			waiter_ok.load(), waiter_err.load());
	}

	ok(admin_exec(admin, "SELECT 1"), "admin still answers after waiter contention and churn");

	{
		PGConnPtr c = mk("post-storm", 0);
		ok(c && PQstatus(c.get()) == CONNECTION_OK && select1(c.get(), "post-storm", 0),
			"new session works after storms");
	}

	bool drained = false;
	std::string q = "SELECT COUNT(*) FROM stats_pgsql_processlist WHERE user=" + sql_literal(cl.pgsql_username);
	for (int i = 0; i < 100; i++) {
		std::string n = admin_scalar(admin, q.c_str());
		if (n == "0") {
			drained = true;
			break;
		}
		usleep(100 * 1000);
	}
	ok(drained, "frontend processlist drained after clients closed");

	mysql_close(admin);
	return exit_status();
}
