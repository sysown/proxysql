/**
 * @file pgsql-native_pool-t.cpp
 * @brief The native PostgreSQL backend protocol and the connection pool: how backend connections
 *   are reset, cancelled, killed, shared, mixed with libpq ones, and authenticated.
 *
 * Every scenario group below drives real clients through ProxySQL against the real PostgreSQL
 * backend of the infra, and most of them compare the native backend protocol with libpq, which
 * is the oracle. A pooled backend connection keeps the protocol (and the TLS mode) it was opened
 * with and never converts, so a phase that switches `pgsql-use_native_backend_protocol` drains
 * the hostgroup's pool first (native_phase_setup() / pool_phase_setup(): OFFLINE_SOFT, wait for
 * the connections to close, back ONLINE); otherwise the "native" phase silently measures pooled
 * libpq connections. native_enable_fast_drain() makes each drain take about a second.
 *
 * pool_reset -- is a pooled connection really reset before the next client reuses it? Client A
 *   leaves state behind (a session variable, an open transaction, a failed transaction) and
 *   disconnects; client B must inherit A's connection (proved by backend pid) and find it clean.
 *   libpq and native must agree. A last check counts the connections opened by 30 clients that
 *   abandon a failed transaction: a reset that does nothing shows up only there.
 *
 * cancel -- a frontend CancelRequest (PQcancel) aborts an in-flight `pg_sleep(30)` with SQLSTATE
 *   57014 within seconds, the session stays usable and the backend query is gone, in both modes.
 *   In native mode the cancel must go through the raw CancelRequest path.
 *
 * portal_kill -- the backend connection holding a suspended NAMED portal is killed from outside
 *   (pg_terminate_backend), while idle and while an Execute is in flight. The client must be told
 *   (no rows), the proxy must survive, the dead portal must not be answered, and a rebind of the
 *   same portal name must work.
 *
 * mixed_pool -- both backend protocols alive at once, which is what turning the native protocol
 *   on at runtime creates: libpq connections parked in the pool while every new one is native.
 *   Statements, transactions, prepared statements and errors must behave whichever kind serves
 *   them, and one session can hold one of each across two hostgroups.
 *
 * concurrency -- 16 workers against a 4-connection native pool: token verification, transactions,
 *   abandoned transactions, session-variable churn, clients vanishing mid-result, and the backend
 *   taken away mid-query. No session may see another's data, and the proxy must survive.
 *
 * auth_matrix -- the native backend authentication matrix (trust, cleartext, md5, SCRAM, reject,
 *   and the verifier / md5-hash pass-through cells) against roles the infra provisions, on a
 *   dedicated hostgroup, with the backend leg plain and TLS, and an overlay with the client leg on
 *   TLS too. libpq runs alongside every cell.
 *
 * Replaces pgsql-native_pool_reset-t, pgsql-native_mixed_pool-t, pgsql-native_portal_backend_kill-t,
 * pgsql-native_cancel-t, pgsql-native_concurrency-t and pgsql-native_auth_matrix-t (issue #6780).
 *
 * The runtime configuration is changed in memory only: the configuration on disk is never read
 * or written, and no server row is ever removed. The harness reloads the configuration before
 * every test, so nothing is put back at the end. Scenarios run in the order above, and each one
 * sets the settings it depends on itself.
 *
 * INFRA: legacy-g1 (docker-pgsql16-single, scram-sha-256, one backend server, hostgroups 0 and 1
 * pointing at it).
 */

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "libpq-fe.h"
#include "pg_lite_client.h"  // MUST precede utils.h: mysql.h defines a PROTOCOL_VERSION macro
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "pgsql-native_transport.h"
#include "pgsql_raw_client.h"

CommandLine cl;

static const int BACKEND_HG = 0;
static const int OTHER_HG = 1;
// A hostgroup of the auth matrix's own, so draining its pool between cells cannot disturb the
// default hostgroup.
static const int AUTH_HG = 91;

static std::fstream f_proxysql_log {};
static bool g_log_open = false;

// =============================================================================================
// Shared helpers
// =============================================================================================

/**
 * One scenario group's assertions. Every ok() of the group goes through check(), which prefixes
 * the description with the group's name and counts it, so a group that stops early (setup
 * failure, proxy death) still emits exactly the number of assertions it was planned for: the
 * missing ones are emitted as failures, with the reason.
 */
class Scenario {
public:
	Scenario(const char* name, int planned) : name_(name), planned_(planned) {
		diag("================ %s (%d assertions) ================", name_, planned_);
	}
	~Scenario() {
		try {
			if (done_ < planned_) fail_rest("assertion not reached");
		} catch (...) {
			diag("%s: could not emit its remaining assertions", name_);
		}
		if (done_ > planned_) diag("BUG: %s emitted %d assertions, planned %d", name_, done_, planned_);
	}
	Scenario(const Scenario&) = delete;
	Scenario& operator=(const Scenario&) = delete;

	__attribute__((format(printf, 3, 4))) void check(bool pass, const char* fmt, ...) {
		va_list ap;
		va_start(ap, fmt);
		va_list ap2;
		va_copy(ap2, ap);
		const int n = vsnprintf(nullptr, 0, fmt, ap);
		va_end(ap);
		std::vector<char> buf(n > 0 ? n + 1 : 1, '\0');
		if (n > 0) vsnprintf(buf.data(), buf.size(), fmt, ap2);
		va_end(ap2);
		ok(pass, "[%s] %s", name_, buf.data());
		done_++;
	}
	/// Emits @p n failed assertions naming @p why.
	void fail_next(int n, const std::string& why) {
		for (int i = 0; i < n; i++) check(false, "not run: %s", why.c_str());
	}
	/// Emits every assertion still owed as a failure naming @p why.
	void fail_rest(const std::string& why) { fail_next(planned_ - done_, why); }

private:
	const char* name_;
	int planned_;
	int done_ = 0;
};

/**
 * @brief pool_phase_setup() with an explicit backend `use_ssl`: native_phase_setup() takes it from
 *   the current transport, the auth matrix sweeps it on its own axis.
 * @details Sets `pgsql-use_native_backend_protocol` to @p native and `use_ssl` of hostgroup @p hg
 *   to @p use_ssl, then drains the hostgroup's pool, so every query of the phase runs on a
 *   connection opened under these settings.
 */
static bool pool_phase_setup(PGconn* admin, int hg, bool native, int use_ssl) {
	return pg_set_native_mode(admin, native)
		&& pg_exec_ok(admin, "UPDATE pgsql_servers SET use_ssl=" + std::to_string(use_ssl)
			+ " WHERE hostgroup_id=" + std::to_string(hg))
		&& pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME")
		&& pg_pool_drain(admin, hg) == 0;
}

/// Sets `max_connections` of hostgroup @p hg's servers and loads the servers to runtime.
static bool set_max_connections(PGconn* admin, int hg, int max_conns) {
	return pg_exec_ok(admin, "UPDATE pgsql_servers SET max_connections=" + std::to_string(max_conns)
			+ " WHERE hostgroup_id=" + std::to_string(hg))
		&& pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME");
}

/// The outcome of a libpq-vs-native run: one result per mode.
template <typename R>
struct Differential {
	R libpq {};
	R native {};
	/// Non-empty when a phase could not be set up; the results are then not meaningful.
	std::string why {};
	bool ready() const { return why.empty(); }
};

/**
 * @brief The family's differential driver: runs @p run once with libpq (the oracle), then once
 *   with the native protocol, each after @p setup(native) prepared ProxySQL for that mode.
 * @details Stops at the first phase whose setup fails, and says which in `why`.
 */
template <typename R, typename SetupFn, typename RunFn>
static Differential<R> run_differential(SetupFn setup, RunFn run) {
	Differential<R> d;
	for (const bool native : { false, true }) {
		const char* mode = native ? "native" : "libpq";
		diag("---- %s phase ----", mode);
		if (!setup(native)) {
			d.why = std::string(mode) + " phase setup failed (protocol switch or pool drain)";
			diag("%s", d.why.c_str());
			return d;
		}
		(native ? d.native : d.libpq) = run(native);
	}
	return d;
}

/// A direct connection to the PostgreSQL backend, bypassing ProxySQL, as `pgsql_server_username`.
static PGConnPtr direct_backend_conn(const std::string& db) {
	return pg_connect(pg_server_opts(cl).dbname(db).sslmode("disable").connect_timeout(10));
}

// DO NOT use a bare `SELECT pg_backend_pid()` through ProxySQL.
//
// ProxySQL INTERCEPTS it (lib/PgSQL_Session.cpp) on a prefix match against the query digest and
// answers it locally with `this->thread_session_id` -- its own session counter, not a backend
// pid. The query never reaches a backend and never causes one to be opened, which would make every
// case appear to reuse a connection that was never touched. Selecting through pg_stat_activity
// evaluates pg_backend_pid() SERVER-side inside a catalog scan, so the digest does not begin with
// "SELECT pg_backend_pid()" and the value returned is the real backend pid.
static const char* PID_QUERY = "SELECT pid FROM pg_stat_activity WHERE pid = pg_backend_pid()";

/// The real pid of the backend connection that serves @p c's next statement ("" on failure).
static std::string real_backend_pid(PGconn* c) {
	return pg_scalar(c, PID_QUERY);
}

/// pg_stat_activity filter for the client backends (other than the caller's) whose query text
/// carries @p marker. Used on a DIRECT backend connection, because pg_backend_pid() through the
/// proxy is intercepted and fabricated: the statement text is the only reliable handle.
static std::string marker_filter(const std::string& marker) {
	return "backend_type='client backend' AND pid <> pg_backend_pid() AND query LIKE '%" + marker + "%'";
}

/**
 * @brief Terminates, from a DIRECT connection to PostgreSQL, every backend running a statement
 *   that carries @p marker.
 * @return The number of backends terminated, or -1 if the direct connection failed. @p why is set
 *   when nothing was terminated.
 */
static int terminate_backends_with_marker(const std::string& marker, std::string& why) {
	PGConnPtr be = direct_backend_conn("postgres");
	if (!be || PQstatus(be.get()) != CONNECTION_OK) {
		why = std::string("direct backend connect failed: ") + (be ? PQerrorMessage(be.get()) : "null");
		return -1;
	}
	PGResultPtr res = pg_exec(be.get(), "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE "
		+ marker_filter(marker));
	const int n = (res && PQresultStatus(res.get()) == PGRES_TUPLES_OK) ? PQntuples(res.get()) : 0;
	if (n == 0) why = "no backend matched the marker";
	return n;
}

/// True if a NEW admin connection can be opened and answers.
static bool proxy_alive() {
	PGConnPtr a = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10));
	return a && PQstatus(a.get()) == CONNECTION_OK && pg_scalar(a.get(), "SELECT 1") == "1";
}

static bool client_ok(const PGConnPtr& c) {
	return c && PQstatus(c.get()) == CONNECTION_OK;
}

// =============================================================================================
// pool_reset -- does a pooled backend connection really get reset before the next client
// reuses it, on the native backend protocol as well as libpq?
//
// ProxySQL resets a pooled connection that carries session state the incoming client never
// asked for. The reset is two commands: ROLLBACK when the connection is inside a transaction,
// DISCARD ALL otherwise -- DISCARD ALL is rejected by the backend inside a transaction block, so
// the order matters.
//
// Each scenario runs twice, once with the libpq backend and once with the native one, and the two
// runs must agree; libpq is the oracle.
//   S1 (DISCARD ALL): client A sets bytea_output, disappears, client B must read back the default.
//   S2 (ROLLBACK): client A opens a transaction, disappears, client B must not find itself inside
//      one.
//   S3 (ROLLBACK, failed transaction): A's statement errors first, so the connection goes back
//      marked 'E' rather than 'T' -- a separate route, since a failed transaction still counts as
//      reusable. B must be outside the transaction AND able to run a statement at all.
//
// A last check counts instead of comparing: a reset that does nothing still leaves each
// connection looking clean, because the broken one is thrown away. Only the number of
// connections opened per client gives that away.
//
// Both assertions are worthless unless B actually inherited A's connection, so every case proves
// it by backend pid (PID_QUERY, never a bare pg_backend_pid()) and retries when it does not.
//
// bytea_output is the variable under test because ProxySQL tracks it as a dynamic variable, and
// that is what makes it hand the connection to the reset path in the first place.
//
// Two things have to be forced or the test silently measures nothing.
//
// A connection is built as either libpq or native once, at creation, and never converts.
// Flipping the variable therefore does nothing to a connection that is already pooled, and the
// "native" run happily reuses a libpq one. So the pool is drained after every switch, and each run
// additionally asserts that its backend pid differs from the previous run's -- equal pids mean the
// drain did not take and the result proves nothing.
//
// The pool also prefers handing out a connection that needs no reset over one that does, so as
// long as a clean connection is available client B will get that one and the reset path is never
// entered. Draining the pool first leaves client A's dirty connection as the only candidate.
//
// This assumes the hostgroup has ONE backend, which is what every group it is registered in
// provides. With several, ProxySQL picks a server before it picks a connection, so client B often
// opens a new connection to a different server instead of inheriting A's; the retries would run
// out and the run would report no verdict rather than a wrong one.
// =============================================================================================
namespace pool_reset {

// S1-S3: libpq ran, native ran, native on a fresh connection, native matches libpq (4 each);
// S3's usability check; the explicit leak statement; the connection budget.
static const int CHECKS = 3 * 4 + 1 + 1 + 1;

// The value client A leaves behind. The PostgreSQL default is 'hex', so seeing 'escape' from
// client B means A's state survived into B's session.
static const char* LEAKED_VALUE = "escape";
static const char* DEFAULT_VALUE = "hex";

// Generous: each attempt is cheap, and a scenario that never establishes its precondition
// produces NO verdict at all -- which is worse than a slow test.
static const int ATTEMPTS = 15;

// Result of one scenario run.
struct Outcome {
	bool ran = false;      // did B actually inherit A's backend connection?
	bool usable = false;   // did B's first statement on it succeed?
	std::string observed;  // what B read back
	std::string a_pid, b_pid;
};

/**
 * S1 -- a plain session variable left behind.
 *
 * Retries until client B lands on the same backend connection client A used. The pool was
 * drained just before, so A's is the only one there to hand out.
 */
static Outcome variable_leak(int max_attempts) {
	Outcome out;
	for (int attempt = 0; attempt < max_attempts; attempt++) {
		std::string a_pid;
		{
			PGConnPtr A = native_client_conn(10);
			if (!client_ok(A)) {
				diag("attempt %d: client A could not connect: %s", attempt,
				     A ? PQerrorMessage(A.get()) : "(null)");
				usleep(200000); continue;
			}
			a_pid = real_backend_pid(A.get());
			if (a_pid.empty())
				diag("attempt %d: client A got no backend pid: %s", attempt, PQerrorMessage(A.get()));
			const bool set_ok = pg_exec_ok(A.get(), std::string("SET bytea_output = '") + LEAKED_VALUE + "'");
			if (!set_ok || a_pid.empty()) { usleep(200000); continue; }
			// Confirm the backend really took it while A is still connected.
			if (pg_scalar(A.get(), "SELECT current_setting('bytea_output')") != LEAKED_VALUE) {
				usleep(200000); continue;
			}
		}   // A disconnects here; its backend connection returns to the pool

		usleep(300000);   // let the connection settle back into the pool

		PGConnPtr B = native_client_conn(10);
		if (!client_ok(B)) { usleep(200000); continue; }
		// Both values in one round trip. Read as two queries, multiplexing can answer them from
		// different backend connections, and the pid check would then vouch for a connection
		// that did not produce the value.
		std::string b_pid, observed;
		{
			PGResultPtr r = pg_exec(B.get(),
				"SELECT (SELECT pid FROM pg_stat_activity WHERE pid = pg_backend_pid()), "
				"current_setting('bytea_output')");
			if (r && PQresultStatus(r.get()) == PGRES_TUPLES_OK && PQntuples(r.get()) > 0) {
				if (!PQgetisnull(r.get(), 0, 0)) b_pid = PQgetvalue(r.get(), 0, 0);
				if (!PQgetisnull(r.get(), 0, 1)) observed = PQgetvalue(r.get(), 0, 1);
			}
		}
		if (b_pid.empty() || b_pid != a_pid) {
			diag("attempt %d: client B landed on backend pid %s, not A's %s; retrying",
			     attempt, b_pid.c_str(), a_pid.c_str());
			usleep(300000);
			continue;
		}
		out.ran = true;
		out.observed = observed;
		out.a_pid = a_pid;
		out.b_pid = b_pid;
		return out;
	}
	return out;
}

/**
 * S2 -- a connection returned while a transaction is still open.
 * S3 -- the same, but the transaction has already failed.
 *
 * A connection handed back with a transaction still open is rolled back before anyone else gets
 * it, so client B must never find itself inside one. Read as B's transaction status: 'I' (idle)
 * is clean, 'T' (in a transaction block) means A's transaction survived into B's session, 'E'
 * means it survived and is broken.
 *
 * abort_txn picks which of the two. It matters because a failed transaction takes a different
 * route: ProxySQL still counts the connection reusable, so it goes to the reset path rather than
 * being destroyed. A reset that reports success without sending anything then pools a connection
 * PostgreSQL will refuse every statement on, and the next client gets it.
 */
static Outcome open_transaction(int max_attempts, bool abort_txn) {
	Outcome out;
	for (int attempt = 0; attempt < max_attempts; attempt++) {
		std::string a_pid;
		{
			PGConnPtr A = native_client_conn(10);
			if (!client_ok(A)) {
				diag("attempt %d: client A could not connect: %s", attempt,
				     A ? PQerrorMessage(A.get()) : "(null)");
				usleep(200000); continue;
			}
			a_pid = real_backend_pid(A.get());
			if (a_pid.empty()) {
				diag("attempt %d: client A got no backend pid: %s", attempt, PQerrorMessage(A.get()));
				usleep(200000); continue;
			}
			if (!pg_exec_ok(A.get(), "BEGIN")) { usleep(200000); continue; }
			if (abort_txn) {
				// Fail on purpose: the backend moves to 'E' and refuses everything until the
				// transaction ends. Division by zero needs no fixture.
				PGResultPtr bad = pg_exec(A.get(), "SELECT 1/0");
				const bool did_fail = bad && PQresultStatus(bad.get()) == PGRES_FATAL_ERROR;
				if (!did_fail) { usleep(200000); continue; }
				if (PQtransactionStatus(A.get()) != PQTRANS_INERROR) { usleep(200000); continue; }
			} else {
				// Do real work inside the transaction so it is genuinely open.
				pg_exec(A.get(), "CREATE TEMP TABLE IF NOT EXISTS pool_reset_probe(x int)");
				pg_exec(A.get(), "INSERT INTO pool_reset_probe VALUES (1)");
			}
		}   // A vanishes mid-transaction

		usleep(400000);

		PGConnPtr B = native_client_conn(10);
		if (!client_ok(B)) { usleep(200000); continue; }
		const std::string b_pid = real_backend_pid(B.get());
		if (b_pid.empty() || b_pid != a_pid) { usleep(300000); continue; }
		// PQtransactionStatus reflects the last ReadyForQuery the client saw.
		PGResultPtr first = pg_exec(B.get(), "SELECT 1");
		const bool first_ok = first && PQresultStatus(first.get()) == PGRES_TUPLES_OK;
		const PGTransactionStatusType ts = PQtransactionStatus(B.get());
		out.ran = true;
		out.usable = first_ok;
		out.observed = (ts == PQTRANS_IDLE) ? "I"
		             : (ts == PQTRANS_INTRANS) ? "T"
		             : (ts == PQTRANS_INERROR) ? "E" : "?";
		out.a_pid = a_pid;
		out.b_pid = b_pid;
		return out;
	}
	return out;
}

// A reset that only claims to have run hands every client a connection stuck in the aborted
// transaction; its first statement is refused and the connection is thrown away, so the cost
// tracks the client count instead of staying flat. Measured: 1-2 connections with the reset
// working, 16 without. ConnOK only ever goes up, so the interesting number is the difference
// across the workload, not the value.
static long long abandon_budget(PGconn* admin, int sessions) {
	const long long before = pg_pool_sum(admin, BACKEND_HG, "ConnOK");
	if (before < 0) return -1;
	for (int i = 0; i < sessions; i++) {
		PGConnPtr A = native_client_conn(10);
		if (!client_ok(A)) continue;
		pg_exec(A.get(), "BEGIN");
		pg_exec(A.get(), "SELECT 1/0");
		// A disconnects here, still inside the failed transaction.
	}
	usleep(500000);   // let the last connection finish going back to the pool
	const long long after = pg_pool_sum(admin, BACKEND_HG, "ConnOK");
	return (after < 0) ? -1 : (after - before);
}

// The four assertions every scenario makes: both runs established their precondition, the native
// run is on a fresh connection, and the two agree.
static void check_differential(Scenario& sc, const char* id, const Differential<Outcome>& d,
                               const char* what, const char* mismatch_means) {
	if (!d.ready()) { sc.fail_next(4, std::string(id) + ": " + d.why); return; }
	const Outcome& l = d.libpq;
	const Outcome& n = d.native;
	sc.check(l.ran, "%s oracle: libpq run reused backend pid %s for both clients", id, l.a_pid.c_str());
	sc.check(n.ran, "%s native: run reused backend pid %s for both clients", id, n.a_pid.c_str());
	sc.check(n.ran && l.ran && n.a_pid != l.a_pid,
	         "%s native run is on a different backend connection than the libpq run "
	         "(libpq pid %s, native pid %s); equal pids mean the pool was not drained "
	         "and the native run measured a libpq connection",
	         id, l.a_pid.c_str(), n.a_pid.c_str());
	sc.check(l.ran && n.ran && l.observed == n.observed,
	         "%s %s: libpq='%s' native='%s' (%s)",
	         id, what, l.observed.c_str(), n.observed.c_str(), mismatch_means);
}

static void run(PGconn* admin) {
	Scenario sc("pool_reset", CHECKS);
	auto setup = [&](bool native) { return native_phase_setup(admin, BACKEND_HG, native); };

	// ---- S1: session variable ----
	const auto var = run_differential<Outcome>(setup, [&](bool) { return variable_leak(ATTEMPTS); });
	check_differential(sc, "S1", var, "bytea_output after connection reuse",
	                   "a mismatch means DISCARD ALL never reached the backend");

	// ---- S2: open transaction ----
	const auto txn = run_differential<Outcome>(setup, [&](bool) { return open_transaction(ATTEMPTS, false); });
	check_differential(sc, "S2", txn, "transaction status inherited by the next client",
	                   "a mismatch means ROLLBACK never reached the backend");

	// ---- S3: aborted transaction ----
	const auto abrt = run_differential<Outcome>(setup, [&](bool) { return open_transaction(ATTEMPTS, true); });
	check_differential(sc, "S3", abrt, "transaction status inherited after an ABORTED transaction",
	                   "a mismatch means the failed transaction was never rolled back");
	if (!abrt.ready()) {
		sc.fail_next(1, "S3: " + abrt.why);
	} else {
		const Outcome& n = abrt.native;
		sc.check(n.ran && n.usable,
		         "S3 native: the next client can actually use the connection it was given%s",
		         (n.ran && !n.usable)
		             ? " -- ITS FIRST STATEMENT WAS REFUSED, the aborted transaction came with it" : "");
	}

	// ---- explicit statement of the leak ----
	// Separate from the differential so a reader sees the concrete claim, not just "two strings
	// differ". The oracle establishes what clean looks like.
	{
		const bool leaked = var.native.ran && var.native.observed == LEAKED_VALUE;
		sc.check(!leaked,
		         "client B must not observe client A's session state: expected '%s', native gave '%s'%s",
		         DEFAULT_VALUE, var.native.observed.c_str(),
		         leaked ? " -- SESSION STATE CROSSED BETWEEN CLIENTS" : "");
	}

	// ---- what the reset costs when it does not happen ----
	// The differential above proves one connection is clean. This proves the pool as a whole is:
	// a reset that silently does nothing still leaves each single connection looking fine after
	// ProxySQL throws it away, and only the count of connections opened gives that away.
	if (!native_phase_setup(admin, BACKEND_HG, true)) {
		sc.fail_next(1, "connection budget: native phase setup failed");
	} else {
		const int SESSIONS = 30;
		const int BUDGET = 10;   // clean runs cost 1-2; a dead reset costs one per session
		const long long used = abandon_budget(admin, SESSIONS);
		sc.check(used >= 0 && used <= BUDGET,
		         "%d clients abandoning a failed transaction opened %lld backend connections "
		         "(budget %d); one per client means every reuse handed over a broken "
		         "connection and it was thrown away",
		         SESSIONS, used, BUDGET);
	}
}

} // namespace pool_reset

// =============================================================================================
// cancel -- differential test for PostgreSQL query cancellation: libpq oracle vs native backend.
//
// The design spec (docs/superpowers/specs/2026-06-11-pgsql-native-protocol-design.md §4)
// requires that in native backend mode ProxySQL cancels an in-flight backend query by opening a
// fresh connection and sending a raw CancelRequest with the stored (pid, secret) from
// BackendKeyData -- matching what libpq's PQcancel does in libpq mode.
//
// An identical client-visible cancellation flow runs in BOTH modes and the outcomes must match:
//   - a long `SELECT pg_sleep(30)` is started through ProxySQL,
//   - a frontend CancelRequest is fired via PQcancel() on the client conn,
//   - the query must abort with SQLSTATE 57014 ("canceling statement due to user request") within
//     a tight time bound (nowhere near 30s),
//   - the client session must remain usable afterwards (SELECT 1 succeeds),
//   - the backend query must actually be gone (checked on a DIRECT connection to the backend via
//     pg_stat_activity).
//
// The libpq phase runs first and establishes the bar. The native phase must match it AND must
// really have run native: every pooled connection of the hostgroup reports native_mode=true, and
// the "Canceled query (native)" line that only the raw-CancelRequest branch logs is present.
//
// Empirical bar (recorded at authoring time):
//   libpq mode  -> 57014, cancelled in ~2s, connection reusable.
//   native mode (pre-fix) -> "Failed to cancel query ... backend PID 0", query ran the full 30s
//                            (the gap this closes).
// =============================================================================================
namespace cancel {

// libpq: 4; native: 5; differential: 1.
static const int CHECKS = 4 + 5 + 1;

// A distinctive marker embedded in the long query so the DIRECT backend check can find it in
// pg_stat_activity.
static const char* SLEEP_MARK = "natcancel_sleep";

struct PhaseResult {
	bool started_ok = false;
	bool canceled_57014 = false;        // query aborted with SQLSTATE 57014
	std::string sqlstate;               // observed sqlstate (empty if none)
	double elapsed_s = 0.0;             // wall time from cancel-fire to query return
	bool conn_usable_after = false;     // SELECT 1 works on the same conn afterwards
	long long backend_active_after = -1;// active marked sleeps on the direct backend
	std::string native_problem = "not checked"; // native phase: native_pool_mode_problem()
	bool native_cancel_logged = false;  // native phase: "Canceled query (native)" logged
};

// Threaded long-query state.
struct QState {
	std::mutex m;
	std::condition_variable cv;
	bool started = false;
	bool done = false;
	ExecStatusType status = PGRES_EMPTY_QUERY;
	std::string sqlstate;
};

static void run_long_query(PGconn* conn, QState* qs) {
	{
		std::lock_guard<std::mutex> lk(qs->m);
		qs->started = true;
	}
	qs->cv.notify_all();
	const std::string q = std::string("SELECT pg_sleep(30) /* ") + SLEEP_MARK + " */";
	PGresult* res = PQexec(conn, q.c_str());
	{
		std::lock_guard<std::mutex> lk(qs->m);
		qs->status = res ? PQresultStatus(res) : PGRES_FATAL_ERROR;
		const char* ss = res ? PQresultErrorField(res, PG_DIAG_SQLSTATE) : nullptr;
		qs->sqlstate = ss ? ss : "";
		qs->done = true;
	}
	if (res) PQclear(res);
	qs->cv.notify_all();
}

// One full cancellation cycle in the mode run_differential() just set up.
static PhaseResult cancel_phase(PGconn* admin, bool native) {
	PhaseResult pr;
	if (g_log_open) skip_log_to_end(f_proxysql_log); // so the log check only sees this phase

	PGConnPtr conn = native_client_conn();
	if (!client_ok(conn)) {
		diag("client connect failed (%s phase): %s", native ? "native" : "libpq",
		     conn ? PQerrorMessage(conn.get()) : "null");
		return pr;
	}

	QState qs;
	std::thread th(run_long_query, conn.get(), &qs);

	// Wait for the query to have started on the wire.
	{
		std::unique_lock<std::mutex> lk(qs.m);
		qs.cv.wait_for(lk, std::chrono::seconds(5), [&] { return qs.started; });
	}
	pr.started_ok = qs.started;
	// Give the backend a moment to actually be executing pg_sleep before cancel.
	usleep(1500000);

	// Fire the frontend CancelRequest (this is exactly PQcancel-over-ProxySQL, the same
	// client-visible path in both modes).
	const auto t0 = std::chrono::steady_clock::now();
	PGcancel* pgcancel = PQgetCancel(conn.get());
	char errbuf[256] = {0};
	const int crc = pgcancel ? PQcancel(pgcancel, errbuf, sizeof(errbuf)) : 0;
	if (pgcancel) PQfreeCancel(pgcancel);
	if (crc != 1) diag("PQcancel returned %d (%s phase): %s", crc, native ? "native" : "libpq", errbuf);

	// Wait for the query to return (bounded well under the 30s sleep).
	{
		std::unique_lock<std::mutex> lk(qs.m);
		qs.cv.wait_for(lk, std::chrono::seconds(15), [&] { return qs.done; });
	}
	const auto t1 = std::chrono::steady_clock::now();
	th.join();

	pr.elapsed_s = std::chrono::duration<double>(t1 - t0).count();
	pr.sqlstate = qs.sqlstate;
	pr.canceled_57014 = (qs.status == PGRES_FATAL_ERROR && qs.sqlstate == "57014");

	// Session must still be usable after a cancel.
	pr.conn_usable_after = pg_scalar(conn.get(), "SELECT 1") == "1";

	// Backend must have released the query. Poll the DIRECT backend briefly. The infra has a
	// single backend server, so it is the only one the query could have landed on.
	PGConnPtr direct = direct_backend_conn("postgres");
	if (client_ok(direct)) {
		const std::string q = "SELECT count(*) FROM pg_stat_activity WHERE state='active' AND "
			+ marker_filter(SLEEP_MARK);
		for (int i = 0; i < 20; i++) { // up to ~2s
			pr.backend_active_after = pg_scalar_ll(direct.get(), q);
			if (pr.backend_active_after == 0) break;
			usleep(100000);
		}
	} else {
		diag("direct backend connect failed: %s", direct ? PQerrorMessage(direct.get()) : "null");
	}

	if (native) {
		// The client's backend connection is back in the pool once the client is gone.
		conn.reset();
		pr.native_problem = native_pool_mode_problem(admin, BACKEND_HG);
		// Positive evidence that the raw-CancelRequest branch ran: PgSQL_backend_kill_thread logs
		// "Canceled query (native) on ... successfully" only from that branch.
		pr.native_cancel_logged = g_log_open && wait_for_log_match(f_proxysql_log,
			".*Canceled query \\(native\\) on .* successfully.*", 2000);
	}
	return pr;
}

static void run(PGconn* admin) {
	Scenario sc("cancel", CHECKS);
	const auto d = run_differential<PhaseResult>(
		[&](bool native) { return native_phase_setup(admin, BACKEND_HG, native); },
		[&](bool native) { return cancel_phase(admin, native); });
	if (!d.ready()) { sc.fail_rest(d.why); return; }
	const PhaseResult& lib = d.libpq;
	const PhaseResult& nat = d.native;

	diag("libpq: started=%d sqlstate=%s elapsed=%.2fs usable=%d backend_active=%lld",
	     lib.started_ok, lib.sqlstate.c_str(), lib.elapsed_s,
	     lib.conn_usable_after, lib.backend_active_after);
	sc.check(lib.canceled_57014,
	         "[libpq] query canceled with SQLSTATE 57014 (bar) — got '%s'", lib.sqlstate.c_str());
	sc.check(lib.started_ok && lib.elapsed_s < 10.0,
	         "[libpq] cancel took effect promptly (%.2fs, well under 30s sleep)", lib.elapsed_s);
	sc.check(lib.conn_usable_after, "[libpq] client session usable after cancel (SELECT 1)");
	sc.check(lib.backend_active_after == 0,
	         "[libpq] backend query gone from pg_stat_activity (active=%lld)", lib.backend_active_after);

	diag("native: started=%d sqlstate=%s elapsed=%.2fs usable=%d backend_active=%lld pool='%s' native_cancel_logged=%d",
	     nat.started_ok, nat.sqlstate.c_str(), nat.elapsed_s, nat.conn_usable_after,
	     nat.backend_active_after, nat.native_problem.c_str(), nat.native_cancel_logged);
	sc.check(nat.canceled_57014,
	         "[native] query canceled with SQLSTATE 57014 — got '%s'", nat.sqlstate.c_str());
	sc.check(nat.started_ok && nat.elapsed_s < 10.0,
	         "[native] cancel took effect promptly (%.2fs, well under 30s sleep)", nat.elapsed_s);
	sc.check(nat.conn_usable_after, "[native] client session usable after cancel (SELECT 1)");
	sc.check(nat.backend_active_after == 0,
	         "[native] backend query gone from pg_stat_activity (active=%lld)", nat.backend_active_after);
	// Folded case result: every pooled connection of the hostgroup is native AND positive evidence
	// that the raw-CancelRequest branch ran ("Canceled query (native)" is logged only from that
	// branch in PgSQL_backend_kill_thread).
	sc.check(nat.native_problem.empty() && nat.native_cancel_logged,
	         "[native] cancel exercised the NATIVE path (pooled connections native_mode=true: %s; "
	         "'Canceled query (native)' logged=%s)",
	         nat.native_problem.empty() ? "yes" : nat.native_problem.c_str(),
	         nat.native_cancel_logged ? "yes" : (g_log_open ? "no" : "no, ProxySQL log not open"));

	// ---- Differential: native must produce the identical client-visible outcome ----
	sc.check(lib.canceled_57014 && nat.canceled_57014 && lib.sqlstate == nat.sqlstate,
	         "[differential] libpq vs native identical cancel outcome (both %s)", nat.sqlstate.c_str());
}

} // namespace cancel

// =============================================================================================
// portal_kill -- what a client is told when the backend connection holding its NAMED PORTAL is
// killed underneath it (native backend protocol).
//
// The session's portal registry is session state describing ONE backend connection. The scenario
// kills that connection from outside -- pg_terminate_backend from a direct connection -- while a
// named portal is open and suspended, then drives the client forward and records what it
// actually receives.
//
// What is asserted, in order of what matters:
//   1. the client is TOLD. No DataRow may come back for a portal whose connection died: silently
//      restarting a half-read result is the failure mode worth catching, an error is not.
//   2. the proxy survives the kill and keeps serving.
//   3. the client can recover -- rebind the portal and read the whole result.
//   4. the registry is not left describing the dead connection: re-executing the dead portal
//      never returns rows.
// =============================================================================================
namespace portal_kill {

static const int CHECKS = 9;
static const int PG_TIMEOUT_MS = 8000;
static const char* MARKER = "portal_kill_marker";

static std::unique_ptr<PgConnection> connect_proxy() {
	auto c = std::make_unique<PgConnection>(PG_TIMEOUT_MS);
	c->connect(cl.pgsql_host, cl.pgsql_port, "postgres", cl.pgsql_root_username, cl.pgsql_root_password);
	return c;
}

// One cycle's messages up to ReadyForQuery, as a compact trace; `closed` is set if the proxy
// dropped the client connection instead of answering.
struct Cycle {
	std::string trace;
	std::string sqlstate;
	int rows = 0;
	bool closed = false;
	// A backend-generated ErrorResponse carries source-location fields ('F' file, 'L' line,
	// 'R' routine); one ProxySQL builds locally does not. That is how a registry miss answered by
	// the proxy is told apart from an Execute that was forwarded to a backend which never had the
	// portal.
	bool err_from_backend = false;
};

static Cycle read_cycle(PgConnection& c) {
	Cycle out;
	try {
		for (;;) {
			char t = 0;
			std::vector<uint8_t> b;
			c.readMessage(t, b);
			if (t == PgConnection::PARAMETER_STATUS) continue;
			if (t == PgConnection::DATA_ROW) out.rows++;
			out.trace += t;
			if (t == PgConnection::ERROR_RESPONSE || t == PgConnection::NOTICE_RESPONSE) {
				const std::string ss = error_field(b, 'C');
				if (t == PgConnection::ERROR_RESPONSE) {
					if (out.sqlstate.empty()) out.sqlstate = ss;
					out.err_from_backend = !error_field(b, 'F').empty() || !error_field(b, 'L').empty()
						|| !error_field(b, 'R').empty();
				}
				out.trace += "{" + ss + "}";
			}
			if (t == PgConnection::READY_FOR_QUERY) {
				if (!b.empty()) out.trace += "(" + std::string(1, (char)b[0]) + ")";
				break;
			}
		}
	} catch (const std::exception&) {
		out.closed = true;
		out.trace += "<connection closed>";
	}
	return out;
}

// Kill the backend serving our portal. pg_backend_pid() through the proxy is intercepted and
// fabricated, so the pid is found by the marker left in the statement text instead.
static bool kill_portal_backend(std::string& why) {
	return terminate_backends_with_marker(MARKER, why) > 0;
}

static void run(PGconn* admin) {
	Scenario sc("portal_kill", CHECKS);
	// Frontend cleartext so pg_lite_client can reach the proxy. Native mode with a drained pool:
	// a warm libpq-mode pool would make the named Bind hit the libpq rejection and test nothing.
	if (!pg_set_admin_var(admin, "pgsql-authentication_method", "1")
	    || !native_phase_setup(admin, BACKEND_HG, true)) {
		sc.fail_rest("setup failed (authentication_method=1, native mode, pool drain)");
		return;
	}

	const std::string q_fast = "SELECT i FROM generate_series(1,5) i /* " + std::string(MARKER) + " */";
	const std::string q_slow = "SELECT i, pg_sleep(1) FROM generate_series(1,5) i /* " + std::string(MARKER) + " */";

	// ---------------------------------------------------------------- case A
	// Backend killed while the session sits IDLE with a suspended portal, which is where a client
	// pauses between reads.
	Cycle a_first, a_after;
	bool a_killed = false;
	std::string a_why;
	try {
		auto c = connect_proxy();
		c->execute("BEGIN");
		c->consumeInputUntilReady();
		c->prepareStatement("stA", q_fast, false);
		c->bindStatement("stA", "pkA", {}, {}, false);
		c->executePortal("pkA", 2, true);
		a_first = read_cycle(*c);

		a_killed = kill_portal_backend(a_why);
		usleep(500000);

		try {
			c->executePortal("pkA", 2, true);
			a_after = read_cycle(*c);
		} catch (const std::exception&) {
			a_after.closed = true;
			a_after.trace += "<send failed: connection closed>";
		}
		if (!a_after.closed) c->disconnect();
	} catch (const std::exception& e) {
		diag("case A exception: %s", e.what());
	}

	// ---------------------------------------------------------------- case B
	// Backend killed while an Execute on the portal is IN FLIGHT. This is the path where ProxySQL
	// can keep the client session alive (25P02), so the portal registry outlives the connection
	// it described -- the case the fix is about.
	Cycle b_first, b_after, b_reread, b_after_rollback, b_recover;
	bool b_killed = false, alive = false;
	std::string b_why;
	try {
		auto c = connect_proxy();
		c->execute("BEGIN");
		c->consumeInputUntilReady();
		c->prepareStatement("stB", q_slow, false);
		c->bindStatement("stB", "pkB", {}, {}, false);
		c->executePortal("pkB", 1, true);   // ~1s: one row, one pg_sleep
		b_first = read_cycle(*c);

		std::thread killer([&] { usleep(800000); b_killed = kill_portal_backend(b_why); });
		try {
			c->executePortal("pkB", 2, true);   // ~2s, killed in the middle
			b_after = read_cycle(*c);
		} catch (const std::exception&) {
			b_after.closed = true;
			b_after.trace += "<send failed: connection closed>";
		}
		killer.join();

		if (!b_after.closed) {
			// Session survived. Ask the dead portal for rows again -- a stale registry entry
			// would make the proxy skip the Bind and execute it on a connection that never had it.
			try {
				c->executePortal("pkB", 2, true);
				b_reread = read_cycle(*c);
			} catch (const std::exception&) {
				b_reread.closed = true;
			}
			if (!b_reread.closed) {
				// Out of the aborted transaction the 25P02 shield is gone, so this Execute
				// reaches the portal registry itself.
				c->execute("ROLLBACK");
				c->consumeInputUntilReady();
				try {
					c->executePortal("pkB", 2, true);
					b_after_rollback = read_cycle(*c);
				} catch (const std::exception&) {
					b_after_rollback.closed = true;
				}
				if (!b_after_rollback.closed) c->disconnect();
			}
		}
	} catch (const std::exception& e) {
		diag("case B exception: %s", e.what());
	}

	// -------------------------------------------------- recovery + liveness
	try {
		auto c2 = connect_proxy();
		c2->prepareStatement("stR", q_fast, false);
		c2->bindStatement("stR", "pkB", {}, {}, false);
		c2->executePortal("pkB", 0, true);
		b_recover = read_cycle(*c2);
		c2->execute("SELECT 42");
		auto r = c2->readResult();
		alive = (r && r->rowCount() == 1);
		c2->disconnect();
	} catch (const std::exception& e) {
		diag("recovery exception: %s", e.what());
	}

	diag("A baseline          : %s (rows=%d)", a_first.trace.c_str(), a_first.rows);
	diag("A after idle kill   : %s (rows=%d, sqlstate='%s', client connection %s)",
	     a_after.trace.c_str(), a_after.rows, a_after.sqlstate.c_str(),
	     a_after.closed ? "DROPPED" : "alive");
	diag("B baseline          : %s (rows=%d)", b_first.trace.c_str(), b_first.rows);
	diag("B after inflight kill: %s (rows=%d, sqlstate='%s', client connection %s)",
	     b_after.trace.c_str(), b_after.rows, b_after.sqlstate.c_str(),
	     b_after.closed ? "DROPPED" : "alive");
	diag("B dead portal reread: %s (rows=%d, sqlstate='%s')",
	     b_reread.trace.c_str(), b_reread.rows, b_reread.sqlstate.c_str());
	diag("B portal after ROLLBACK: %s (rows=%d, sqlstate='%s', error built by %s)",
	     b_after_rollback.trace.c_str(), b_after_rollback.rows, b_after_rollback.sqlstate.c_str(),
	     b_after_rollback.err_from_backend ? "the BACKEND" : "the proxy");
	diag("recovery            : %s (rows=%d)", b_recover.trace.c_str(), b_recover.rows);

	sc.check(a_first.rows == 2 && a_first.trace.find('s') != std::string::npos,
	         "A: named portal returns 2 rows and suspends [%s]", a_first.trace.c_str());
	sc.check(a_killed, "A: the backend holding the portal was terminated %s", a_why.c_str());
	sc.check(a_after.rows == 0 && (a_after.closed || !a_after.sqlstate.empty()),
	         "A: client gets no rows and is told [%s]", a_after.trace.c_str());

	sc.check(b_first.rows == 1 && b_first.trace.find('s') != std::string::npos,
	         "B: named portal returns 1 row and suspends [%s]", b_first.trace.c_str());
	sc.check(b_killed, "B: the backend was terminated while the Execute was in flight %s", b_why.c_str());
	sc.check(b_after.rows == 0 && (b_after.closed || !b_after.sqlstate.empty()),
	         "B: client gets no rows and is told [%s]", b_after.trace.c_str());
	// The fix: nothing may answer for a portal whose connection is gone.
	sc.check(b_reread.rows == 0,
	         "B: re-executing the portal whose backend died returns no rows [%s]", b_reread.trace.c_str());
	// The registry must have dropped the portal with its connection. If it had not, the proxy
	// would treat pkB as still bound, skip the Bind and forward the Execute to a backend that
	// never had it -- which shows up as a BACKEND-generated error instead of the proxy's own
	// undefined-cursor reply.
	sc.check(b_after_rollback.rows == 0 && b_after_rollback.sqlstate == "34000"
	         && b_after_rollback.err_from_backend == false,
	         "B: after ROLLBACK the dead portal is unknown to the proxy itself [%s, built by %s]",
	         b_after_rollback.trace.c_str(), b_after_rollback.err_from_backend ? "BACKEND" : "proxy");
	sc.check(alive && b_recover.rows == 5,
	         "proxy survives and a rebind of the same portal name returns all 5 rows (rows=%d, alive=%d)",
	         b_recover.rows, (int)alive);
}

} // namespace portal_kill

// =============================================================================================
// mixed_pool -- both backend protocols alive at once, which is what an operator creates by
// turning pgsql-use_native_backend_protocol on at runtime.
//
// A pooled connection keeps the protocol it was opened with, so flipping the variable does not
// convert anything: the pool holds libpq connections and every new one is native. Successive
// statements from one client then land on either, and a session can hold one of each at the same
// time across two hostgroups.
//
// Every other native scenario drains the pool after flipping the variable, precisely so this
// cannot happen -- a differential test that skips the drain silently runs libpq twice. That
// leaves the mixed state itself untested, which is what this group covers: it drains only BEFORE
// the libpq warm-up, never after the switch.
//
// Which protocol served a statement is established from PostgreSQL, not from ProxySQL: the pids of
// the connections opened in libpq mode are recorded first, and every later statement is matched
// back to a pid through pg_stat_activity. An assertion that both kinds were used is what stops the
// rest from passing on a uniform pool.
// =============================================================================================
namespace mixed_pool {

static const int MIXED_CHECKS = 4;
static const int ONE_OF_EACH_CHECKS = 2;
static const int CHECKS = MIXED_CHECKS + ONE_OF_EACH_CHECKS;
static const int MAX_CONNS = 6;
static const int RULE_ID = 8851;

// The backend that last ran a statement carrying `marker`, straight from PostgreSQL.
static int backend_pid_for_marker(PGconn* be, const std::string& marker) {
	return pg_scalar_ll(be, "SELECT pid FROM pg_stat_activity WHERE " + marker_filter(marker) + " LIMIT 1");
}

static std::string mark(const std::string& tag) {
	return "mix_" + tag + "_" + std::to_string(getpid());
}

// Runs a marker query on a client and reports which backend served it.
static int run_and_identify(PGconn* be, PGconn* c, const std::string& marker, bool& ok_out) {
	ok_out = pg_scalar(c, "SELECT 42 AS " + marker) == "42";
	return backend_pid_for_marker(be, marker);
}

// The hostgroup's pool emptied in libpq mode, at MAX_CONNS connections, so the phase starts from a
// pool whose protocol is known.
static bool fresh_libpq_pool(PGconn* admin, int hg) {
	return pg_set_native_mode(admin, false)
		&& set_max_connections(admin, hg, MAX_CONNS)
		&& pg_pool_drain(admin, hg) == 0;
}

// ---------------------------------------------------------------------------
// Fill the pool in libpq mode, switch to native without draining, then work through it.
// ---------------------------------------------------------------------------
static void mixed(Scenario& sc, PGconn* admin, PGconn* be) {
	if (!fresh_libpq_pool(admin, BACKEND_HG)) {
		sc.fail_next(MIXED_CHECKS, "mixed pool setup failed");
		return;
	}

	// Two libpq connections held at the same time. Without the transaction the first one returns
	// to the pool before the second client asks for it, and both statements land on one
	// connection -- a pool of one, and nothing to mix later.
	std::set<int> libpq_pids;
	{
		PGConnPtr a = native_client_conn();
		PGConnPtr b = native_client_conn();
		bool oka = false, okb = false;
		if (client_ok(a) && client_ok(b)) {
			pg_exec_ok(a.get(), "BEGIN");
			const int pa = run_and_identify(be, a.get(), mark("warm1"), oka);
			const int pb = run_and_identify(be, b.get(), mark("warm2"), okb);
			pg_exec_ok(a.get(), "COMMIT");
			if (pa > 0) libpq_pids.insert(pa);
			if (pb > 0) libpq_pids.insert(pb);
		}
		if (!oka || !okb || libpq_pids.size() != 2) {
			sc.fail_next(MIXED_CHECKS, "could not warm two libpq connections (got "
				+ std::to_string(libpq_pids.size()) + " pids)");
			return;
		}
	}
	pg_pool_wait(admin, -1, "ConnUsed", 0, 5000);
	diag("libpq connections parked in the pool: %d and %d", *libpq_pids.begin(), *libpq_pids.rbegin());

	// From here every NEW connection is native, while the two above stay libpq.
	if (!pg_set_native_mode(admin, true)) {
		sc.fail_next(MIXED_CHECKS, "could not switch protocol");
		return;
	}

	// Three clients at once against a pool holding two: the third has to open a new connection,
	// which is native, so both kinds are in use at the same moment.
	std::vector<PGConnPtr> clients;
	std::set<int> seen_pids;
	int good = 0;
	for (int i = 0; i < 3; i++) {
		PGConnPtr c = native_client_conn();
		if (!client_ok(c)) continue;
		// Each holds its connection for the duration, so all three are in use together: two of
		// them find the pooled libpq connections, the third has to open a native one.
		pg_exec_ok(c.get(), "BEGIN");
		bool q_ok = false;
		const int pid = run_and_identify(be, c.get(), mark("m" + std::to_string(i)), q_ok);
		if (q_ok) good++;
		if (pid > 0) seen_pids.insert(pid);
		clients.push_back(std::move(c));
	}
	for (auto& c : clients) pg_exec_ok(c.get(), "COMMIT");
	int reused = 0, fresh = 0;
	for (int p : seen_pids) (libpq_pids.count(p) ? reused : fresh)++;

	sc.check(good == 3, "every statement is answered correctly while both protocols were in the pool (%d/3)", good);
	sc.check(reused >= 1 && fresh >= 1,
	         "and both kinds of connection really served traffic (%d pooled libpq, %d new native)",
	         reused, fresh);

	// One session, several statements, landing on whichever connection is free: the results must
	// not depend on which protocol served them.
	PGConnPtr roamer = native_client_conn();
	int roamer_ok = 0;
	if (client_ok(roamer)) {
		for (int i = 0; i < 6; i++) {
			bool q_ok = false;
			run_and_identify(be, roamer.get(), mark("r" + std::to_string(i)), q_ok);
			if (q_ok) roamer_ok++;
		}
	}
	sc.check(roamer_ok == 6, "one session gets the same answer whichever connection serves it (%d/6)", roamer_ok);

	// State that lives on a connection must survive being carried across a mixed pool.
	bool txn_ok = false, stmt_ok = false, err_ok = false;
	if (client_ok(roamer)) {
		txn_ok = pg_exec_ok(roamer.get(), "BEGIN") &&
		         pg_exec_ok(roamer.get(), "CREATE TEMP TABLE mix_t(i int)") &&
		         pg_exec_ok(roamer.get(), "INSERT INTO mix_t VALUES (7)") &&
		         (pg_scalar(roamer.get(), "SELECT sum(i) FROM mix_t") == "7") &&
		         pg_exec_ok(roamer.get(), "COMMIT") &&
		         (pg_scalar(roamer.get(), "SELECT sum(i) FROM mix_t") == "7");

		PGResultPtr pr(PQprepare(roamer.get(), "mix_ps", "SELECT $1::int + 1", 1, NULL), &PQclear);
		const bool prepared = pr && PQresultStatus(pr.get()) == PGRES_COMMAND_OK;
		const char* vals[1] = { "41" };
		PGResultPtr er(PQexecPrepared(roamer.get(), "mix_ps", 1, vals, NULL, NULL, 0), &PQclear);
		stmt_ok = prepared && er && PQresultStatus(er.get()) == PGRES_TUPLES_OK
		          && std::string(PQgetvalue(er.get(), 0, 0)) == "42";

		PGResultPtr bad = pg_exec(roamer.get(), "SELECT * FROM mix_no_such_table");
		const char* ss = bad ? PQresultErrorField(bad.get(), PG_DIAG_SQLSTATE) : nullptr;
		err_ok = bad && PQresultStatus(bad.get()) == PGRES_FATAL_ERROR && ss && std::string(ss) == "42P01";
		err_ok = err_ok && (pg_scalar(roamer.get(), "SELECT 1") == "1");
	}
	sc.check(txn_ok && stmt_ok && err_ok,
	         "transactions, prepared statements and errors behave across a mixed pool"
	         " (txn=%s, prepared=%s, error=%s)",
	         txn_ok ? "ok" : "BAD", stmt_ok ? "ok" : "BAD", err_ok ? "ok" : "BAD");
}

// ---------------------------------------------------------------------------
// One session holding a libpq connection in one hostgroup and a native one in the other.
// ---------------------------------------------------------------------------
static void one_of_each_at_once(Scenario& sc, PGconn* admin, PGconn* be) {
	if (pg_scalar_ll(admin, "SELECT COUNT(*) FROM pgsql_servers WHERE hostgroup_id=" + std::to_string(OTHER_HG)) <= 0
	    || !fresh_libpq_pool(admin, BACKEND_HG)
	    || !fresh_libpq_pool(admin, OTHER_HG)) {
		sc.fail_next(ONE_OF_EACH_CHECKS, "one-of-each setup failed");
		return;
	}

	// hostgroup 0 gets a libpq connection...
	int libpq_pid = -1;
	{
		PGConnPtr warm = native_client_conn();
		bool q_ok = false;
		if (client_ok(warm)) libpq_pid = run_and_identify(be, warm.get(), mark("hg0warm"), q_ok);
	}
	pg_pool_wait(admin, -1, "ConnUsed", 0, 5000);

	// ...and hostgroup 1 will get native ones, because the switch happens before it is used.
	pg_set_native_mode(admin, true);
	const std::string marker = mark("hg1");
	pg_exec_ok(admin, "DELETE FROM pgsql_query_rules WHERE rule_id=" + std::to_string(RULE_ID));
	pg_exec_ok(admin, "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,destination_hostgroup,apply)"
	                  " VALUES (" + std::to_string(RULE_ID) + ",1," + sql_literal("AS " + marker) + ","
	                  + std::to_string(OTHER_HG) + ",1)");
	pg_exec_ok(admin, "LOAD PGSQL QUERY RULES TO RUNTIME");

	PGConnPtr c = native_client_conn();
	bool hg0_ok = false, hg1_ok = false;
	int hg0_pid = -1, hg1_pid = -1;
	if (client_ok(c)) {
		hg0_pid = run_and_identify(be, c.get(), mark("hg0"), hg0_ok);   // pooled libpq
		hg1_pid = run_and_identify(be, c.get(), marker, hg1_ok);        // routed to hostgroup 1
	}
	const long long hg1_queries = pg_pool_sum(admin, OTHER_HG, "Queries");
	sc.check(hg0_ok && hg1_ok && hg0_pid > 0 && hg1_pid > 0 && hg0_pid != hg1_pid,
	         "one session is served by two different backends, one per hostgroup (pids %d and %d)",
	         hg0_pid, hg1_pid);
	sc.check(hg0_pid == libpq_pid && hg1_queries > 0,
	         "the first is the connection opened in libpq mode, the second is a native one"
	         " (libpq pid %d reused=%s, hostgroup %d queries=%lld)",
	         libpq_pid, hg0_pid == libpq_pid ? "yes" : "no", OTHER_HG, hg1_queries);
}

static void run(PGconn* admin) {
	Scenario sc("mixed_pool", CHECKS);
	PGConnPtr be = direct_backend_conn("postgres");
	if (!client_ok(be)) {
		sc.fail_rest(std::string("direct backend connect failed: ") + (be ? PQerrorMessage(be.get()) : "null"));
		return;
	}
	// The scenarios cap the server at 6 connections. At the default 10%, a worker's idle round may
	// keep no free connection, and closes the libpq connections parked for the switch.
	if (!pg_set_admin_var(admin, "pgsql-multiplexing", "true")
	    || !pg_set_admin_var(admin, "pgsql-free_connections_pct", "100")) {
		sc.fail_rest("could not set pgsql-multiplexing / pgsql-free_connections_pct");
		return;
	}
	mixed(sc, admin, be.get());
	one_of_each_at_once(sc, admin, be.get());
}

} // namespace mixed_pool

// =============================================================================================
// concurrency -- concurrent sessions competing for a small pool, plus abrupt client and backend
// disappearance.
//
// Everything else written for the native backend protocol drives ONE session at a time. That
// leaves the pool itself untested: connections being handed between sessions, reset between
// users, returned mid-transaction, and reclaimed while another session is waiting for one.
//
// That gap matters because of finding F2
// (docs/superpowers/specs/2026-08-03-pgsql-native-protocol-findings.md): ProxySQL aborted at
// PgSQL_Connection.cpp:1075 -- the "not implemented yet" default arm of the connection state
// machine -- reached through CONNECTING_SERVER -> get_connection(), i.e. while picking a POOLED
// connection for a new query. It was seen twice and could not be reproduced from any single
// sequential case, which points at concurrent sessions sharing the pool. This group is the
// deliberate attempt to reproduce it.
//
// It also covers the mirror image of finding F1. F1 is the BACKEND vanishing mid-result, which
// crashes the proxy. Nothing has ever tested the CLIENT vanishing while the backend is still
// streaming.
//
// Robustness is necessary but not sufficient here, so correctness is checked too. Every worker
// thread stamps a value unique to itself, reads it back on the same connection, and fails if it
// sees anyone else's. A pool that hands a connection to the wrong session, or replays state across
// sessions, shows up as a token mismatch rather than as a vague "something broke".
//   1. no crash, and the admin interface still answers at the end
//   2. every worker sees its OWN data, never another worker's
//   3. queries either succeed or fail cleanly (no truncated/garbled results)
//   4. the pool returns to a sane size afterwards (no stranded connections)
//   5. the proxy still serves normal traffic when it is all over
//
// PHASES
//   P1 concurrent simple queries with per-thread token verification
//   P2 concurrent transactions (BEGIN/INSERT/COMMIT and BEGIN/INSERT/ROLLBACK)
//   P3 sessions abandoned mid-transaction (disconnect without COMMIT/ROLLBACK)
//   P4 concurrent session-variable churn, which forces RESETTING_CONNECTION and is the path
//      finding F6 concerns
//   P5 clients that disappear mid-result (the F1 mirror)
//   P6 the backend taken OFFLINE_HARD while queries are in flight. This is the event under test
//      (connections dropped during traffic), so it is the one place this file uses OFFLINE_HARD; the
//      server is set back ONLINE right after, and the harness reloads the configuration anyway.
//
// The pool is deliberately smaller than the worker count so that sessions must queue for and
// reuse each other's connections; with a pool large enough for everyone, none of the interesting
// paths are taken. The pool is drained after enabling the native protocol, so every connection
// the phases use is native.
//
// Exploratory: if F2 reproduces here it shows as the proxy dying partway through, and the phase
// that was running localises it.
// =============================================================================================
namespace concurrency {

static const int PHASES = 5;
// P1-P5 x (workload ran, no wrong data, proxy alive) + P6 + final pool size + final traffic.
static const int CHECKS = PHASES * 3 + 1 + 1 + 1;

static const int POOL_SIZE  = 4;     // deliberately smaller than WORKERS
static const int WORKERS    = 16;
static const int ITERATIONS = 25;

// The fixture table, created directly on PostgreSQL (and dropped at the end).
static std::string g_ctab;

// Shared failure accounting across worker threads.
struct Tally {
	std::atomic<int> ok {0};
	std::atomic<int> conn_fail {0};
	std::atomic<int> query_fail {0};
	std::atomic<int> wrong_data {0};   // the serious one: someone else's value
	std::mutex mtx;
	std::string first_wrong;
	void wrong(const std::string& what) {
		wrong_data.fetch_add(1);
		std::lock_guard<std::mutex> g(mtx);
		if (first_wrong.empty()) first_wrong = what;
	}
};

// P1: each worker writes a token only it uses, then reads it back.
static void worker_tokens(int id, Tally& t) {
	for (int i = 0; i < ITERATIONS; i++) {
		PGConnPtr c = native_client_conn(10);
		if (!client_ok(c)) { t.conn_fail.fetch_add(1); continue; }
		const std::string tok = "w" + std::to_string(id) + "_i" + std::to_string(i);
		const std::string got = pg_scalar(c.get(), "SELECT " + sql_literal(tok) + "::text");
		if (got.empty()) { t.query_fail.fetch_add(1); continue; }
		if (got != tok) { t.wrong("expected " + tok + " got " + got); continue; }
		t.ok.fetch_add(1);
	}
}

// Row keys: P2 uses id * 100000 + i (at most 1500024 with 16 workers) and keeps the committed rows;
// P3 starts above that, so its INSERTs can never collide with them.
static const int P3_KEY_BASE = 10000000;

// P2: transactions that commit or roll back, each row tagged by worker.
static void worker_txn(int id, Tally& t) {
	for (int i = 0; i < ITERATIONS; i++) {
		PGConnPtr c = native_client_conn(10);
		if (!client_ok(c)) { t.conn_fail.fetch_add(1); continue; }
		const bool commit = (i % 2) == 0;
		const int key = id * 100000 + i;
		if (!pg_exec_ok(c.get(), "BEGIN")) { t.query_fail.fetch_add(1); continue; }
		if (!pg_exec_ok(c.get(), "INSERT INTO " + g_ctab + " (id, owner) VALUES (" + std::to_string(key)
		                         + ", " + std::to_string(id) + ")")) {
			t.query_fail.fetch_add(1);
			pg_exec(c.get(), "ROLLBACK");
			continue;
		}
		// Inside the transaction the row must be visible to US and tagged with OUR id; anything
		// else means the session landed on foreign state.
		const std::string owner = pg_scalar(c.get(), "SELECT owner FROM " + g_ctab + " WHERE id=" + std::to_string(key));
		if (owner != std::to_string(id)) {
			t.wrong("txn row owner expected " + std::to_string(id) + " got '" + owner + "'");
		}
		if (!pg_exec_ok(c.get(), commit ? "COMMIT" : "ROLLBACK")) { t.query_fail.fetch_add(1); continue; }
		t.ok.fetch_add(1);
	}
}

// P3: disconnect while a transaction is still open, without COMMIT or ROLLBACK.
static void worker_abandon_txn(int id, Tally& t) {
	for (int i = 0; i < ITERATIONS; i++) {
		PGConnPtr c = native_client_conn(10);
		if (!client_ok(c)) { t.conn_fail.fetch_add(1); continue; }
		// Without BEGIN the INSERT would commit on its own and nothing would be abandoned.
		if (!pg_exec_ok(c.get(), "BEGIN")) { t.query_fail.fetch_add(1); continue; }
		// F2 needs a LIVE transaction abandoned, not an already-aborted one. Without this check a
		// failing INSERT still counted as ok and the phase silently tested nothing.
		if (!pg_exec_ok(c.get(), "INSERT INTO " + g_ctab + " (id, owner) VALUES ("
		                         + std::to_string(P3_KEY_BASE + id * 1000 + i) + ", " + std::to_string(id) + ")")) {
			t.query_fail.fetch_add(1);
			continue;
		}
		t.ok.fetch_add(1);
		// fall out of scope -> PQfinish mid-transaction
	}
}

// P4: session-variable churn. Different clients ask for different values, which is what drives
// requires_RESETTING_CONNECTION() and the reset path of F6.
static void worker_vars(int id, Tally& t) {
	static const char* vals[] = { "hex", "escape" };
	for (int i = 0; i < ITERATIONS; i++) {
		PGConnPtr c = native_client_conn(10);
		if (!client_ok(c)) { t.conn_fail.fetch_add(1); continue; }
		const char* want = vals[(id + i) % 2];
		if (!pg_exec_ok(c.get(), std::string("SET bytea_output = '") + want + "'")) {
			t.query_fail.fetch_add(1);
			continue;
		}
		const std::string got = pg_scalar(c.get(), "SELECT current_setting('bytea_output')");
		if (got != want) {
			t.wrong(std::string("bytea_output expected ") + want + " got '" + got + "'");
			continue;
		}
		t.ok.fetch_add(1);
	}
}

// P5: start a large result, then vanish without reading it (the F1 mirror).
static void worker_abort_midresult(int id, Tally& t) {
	for (int i = 0; i < ITERATIONS; i++) {
		PGConnPtr c = native_client_conn(10);
		if (!client_ok(c)) { t.conn_fail.fetch_add(1); continue; }
		// Ask for a big result and deliberately do NOT drain it.
		if (PQsendQuery(c.get(), "SELECT g, repeat('x', 500) FROM generate_series(1,20000) g") == 0) {
			t.query_fail.fetch_add(1);
			continue;
		}
		PQconsumeInput(c.get());       // pull a little, then abandon
		usleep(1000 * ((id % 5) + 1)); // stagger the abort point across workers
		t.ok.fetch_add(1);
		// PQfinish() mid-stream via scope exit
	}
}

static void run_workers(const char* label, void (*fn)(int, Tally&), Tally& t) {
	std::vector<std::thread> th;
	th.reserve(WORKERS);
	for (int i = 0; i < WORKERS; i++) th.emplace_back(fn, i, std::ref(t));
	for (auto& x : th) x.join();
	diag("%s: ok=%d conn_fail=%d query_fail=%d wrong_data=%d",
	     label, t.ok.load(), t.conn_fail.load(), t.query_fail.load(), t.wrong_data.load());
}

static void run(PGconn* admin) {
	Scenario sc("concurrency", CHECKS);

	// fixture
	g_ctab = native_table_name("native_concurrency_tab");
	{
		// Must be the SAME database the workers reach through ProxySQL (native_client_conn() uses
		// dbname=cl.pgsql_username): a table in `postgres` is invisible to them.
		PGConnPtr be = direct_backend_conn(cl.pgsql_username);
		if (!client_ok(be)
		    || !pg_exec_ok(be.get(), "CREATE TABLE " + g_ctab + " (id bigint primary key, owner int)")
		    || !pg_exec_ok(be.get(), "GRANT ALL ON " + g_ctab + " TO PUBLIC")) {
			sc.fail_rest("could not create the fixture table " + g_ctab + " on the backend");
			return;
		}
	}
	auto drop_fixture = [&]() {
		PGConnPtr be = direct_backend_conn(cl.pgsql_username);
		if (client_ok(be)) pg_exec_ok(be.get(), "DROP TABLE IF EXISTS " + g_ctab);
	};

	// Squeeze the pool so sessions must share and reuse connections, then make it native.
	if (!set_max_connections(admin, BACKEND_HG, POOL_SIZE) || !native_phase_setup(admin, BACKEND_HG, true)) {
		sc.fail_rest("could not shrink the pool / enable the native backend protocol");
		drop_fixture();
		return;
	}
	diag("pool pinned to %d connections, %d workers, %d iterations each", POOL_SIZE, WORKERS, ITERATIONS);

	const struct { const char* label; void (*fn)(int, Tally&); } phases[PHASES] = {
		{ "P1 concurrent simple queries",   worker_tokens },
		{ "P2 concurrent transactions",     worker_txn },
		{ "P3 abandoned transactions",      worker_abandon_txn },
		{ "P4 session-variable churn",      worker_vars },
		{ "P5 clients aborting mid-result", worker_abort_midresult },
	};

	for (const auto& ph : phases) {
		Tally t;
		run_workers(ph.label, ph.fn, t);
		// A phase only proves something if its workload ran: every iteration of every worker must
		// have connected and completed its statements.
		sc.check(t.ok.load() == WORKERS * ITERATIONS && t.conn_fail.load() == 0 && t.query_fail.load() == 0,
		         "%s: the whole workload ran (ok=%d of %d, conn_fail=%d, query_fail=%d)",
		         ph.label, t.ok.load(), WORKERS * ITERATIONS, t.conn_fail.load(), t.query_fail.load());
		sc.check(t.wrong_data.load() == 0,
		         "%s: no session saw another session's data (%d violations%s%s)",
		         ph.label, t.wrong_data.load(),
		         t.first_wrong.empty() ? "" : "; first: ", t.first_wrong.c_str());
		const bool alive = proxy_alive();
		sc.check(alive, "%s: ProxySQL still alive afterwards", ph.label);
		if (!alive) {
			diag("ProxySQL died during %s -- this is where to look for F2", ph.label);
			sc.fail_rest(std::string("ProxySQL died during ") + ph.label);
			drop_fixture();
			return;
		}
	}

	// P6: take the backend away while queries are in flight. OFFLINE_HARD is deliberate here: what is
	// under test is ProxySQL dropping the connections of queries still running.
	{
		std::atomic<bool> stop {false};
		std::atomic<int> completed {0}, failed {0};
		std::vector<std::thread> th;
		const std::string q = "SELECT count(*) FROM generate_series(1,50000)";
		for (int i = 0; i < 4; i++) {
			th.emplace_back([&]() {
				while (!stop.load()) {
					PGConnPtr c = native_client_conn(10);
					if (!client_ok(c)) { failed.fetch_add(1); continue; }
					PGResultPtr r = pg_exec(c.get(), q);
					if (r && PQresultStatus(r.get()) == PGRES_TUPLES_OK) completed.fetch_add(1);
					else failed.fetch_add(1);
				}
			});
		}
		usleep(400000);
		const std::string where = " WHERE hostgroup_id=" + std::to_string(BACKEND_HG);
		pg_exec_ok(admin, "UPDATE pgsql_servers SET status='OFFLINE_HARD'" + where);
		pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME");
		usleep(600000);
		pg_exec_ok(admin, "UPDATE pgsql_servers SET status='ONLINE'" + where);
		pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME");
		usleep(400000);
		stop.store(true);
		for (auto& x : th) x.join();
		diag("P6 backend removal: completed=%d failed=%d", completed.load(), failed.load());
		sc.check(proxy_alive(), "P6: ProxySQL survived the backend being taken OFFLINE_HARD mid-query");
	}

	// Settle, then check the pool is not left holding connections it cannot use.
	usleep(2000000);
	{
		PGConnPtr a2 = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10));
		const bool alive = client_ok(a2);
		const long long left = alive ? pg_pool_sum(a2.get(), BACKEND_HG, "ConnUsed+ConnFree") : -1;
		sc.check(alive && left >= 0 && left <= POOL_SIZE,
		         "pool holds no more than its %d-connection limit afterwards (found %lld)", POOL_SIZE, left);
	}

	// And normal traffic still works.
	{
		PGConnPtr c = native_client_conn(10);
		const bool served = client_ok(c) && pg_scalar(c.get(), "SELECT 1") == "1";
		sc.check(served, "normal traffic still served after all concurrency phases");
	}

	drop_fixture();
}

} // namespace concurrency

// =============================================================================================
// auth_matrix -- the native PostgreSQL backend protocol's authentication matrix, against a REAL
// backend.
//
// `native_drive_auth()` (lib/PgSQL_Connection.cpp) implements four ways of authenticating to a
// PostgreSQL backend without libpq:
//
//     case 0        AuthenticationOk                 (pg_hba `trust`)
//     case 3        AuthenticationCleartextPassword  (pg_hba `password`, also ldap/pam/radius)
//     case 5        AuthenticationMD5Password        (pg_hba `md5`)
//     case 10/11/12 SASL / SCRAM-SHA-256(-PLUS)      (pg_hba `scram-sha-256`)
//
// The shared pgsql16 infra used to produce only one of them: its pg_hba.conf offered
// `scram-sha-256` to every role except `md5user`, and the one md5 test (pgsql-md5_passthrough-t)
// runs the LIBPQ path. The infra now provisions a role per method -- `authtrust`, `authpw`,
// `authreject`, `authscram` (test/infra/docker-pgsql16-single/bin/docker-pgsql-post.bash) with
// username-scoped pg_hba rules above the scram-sha-256 catch-alls (conf/pgsql/pgsql1/pg_hba.conf)
// -- plus the pre-existing `md5user`. This group drives each of them through ProxySQL on the
// native path.
//
// THE AXIS THAT ACTUALLY MATTERS: HOW THE SECRET IS STORED
// ProxySQL can hold a user's credential in `pgsql_users.password` three ways: the plaintext, a
// SCRAM verifier ("SCRAM-SHA-256$<iters>:<salt>$<stored>:<server>"), or an md5 hash
// ("md5"+32hex). The LIBPQ path handles all three -- it passes the harvested keys down as the
// patched conninfo params `scram_client_key` / `scram_server_key` / `md5_secret`, gated on
// `userinfo->has_scram_keys`.
//
// The NATIVE path used to have no equivalent: it read `userinfo->password` and treated it as a
// plaintext password unconditionally at all three call sites, so a verifier STRING went through
// PBKDF2 as if it were the password and an md5-stored hash was hashed a second time. Both produced
// a wrong credential and the backend rejected the login. Native now mirrors the libpq policy in
// native_drive_auth(): a stored md5 secret is reused as the inner hash (pg_build_md5_from_secret),
// and a verifier-stored user's backend SASL exchange runs off the ClientKey harvested during that
// user's FRONTEND login plus the verifier's ServerKey (pg_scram_set_keys), skipping SASLprep +
// PBKDF2 entirely.
//
// That is the point of this group. Cells `scram-verifier` and `md5-hash` are the pass-through
// regression: they assert it works, AND that the connection which served them reported
// native_mode=true, so a silent fallback to libpq cannot make them pass. `cleartext-vs-md5hash` is
// the complement -- a credential that genuinely cannot answer the method the backend demands must
// fail cleanly on BOTH paths rather than send a hash where a password belongs.
//
// The libpq leg is run alongside every cell and reported, so any native-vs-libpq divergence is
// visible in the output rather than merely asserted.
//
// PROVING THE NATIVE PATH WAS ACTUALLY USED
// A test like this passes trivially if ProxySQL quietly served the request over libpq. Grepping
// the proxy log for the capability-gap warning is NOT reliable: native_capability_gap() guards it
// with `static thread_local bool warned`, so only the FIRST gap per worker thread is ever logged.
// So we assert positively instead: `stats_pgsql_free_connections.pgsql_info` carries a
// per-connection `"native_mode":true|false`. After each successful cell we read it back for the
// hostgroup (native_pool_mode_problem()) and require every pooled connection to be native. The
// hostgroup's pool is drained before every leg, so the connections there are this cell's.
//
// Backend TLS is confirmed from OUTSIDE ProxySQL: capture the real backend pid through the proxy
// (PID_QUERY), then read pg_stat_ssl for that pid from a DIRECT superuser connection. A native path
// that silently downgraded to plaintext would otherwise look identical.
//
// THE MATRIX
// The base cells (backend method x stored-secret type) x backend use_ssl {0,1}, plus an overlay
// of the base cells at use_ssl=1 with the CLIENT leg on TLS too. Frontend TLS is orthogonal to
// backend authentication -- it changes nothing about which Authentication message the backend
// sends -- so it gets an overlay rather than a full cross product; the overlay's job is to prove
// both legs can be encrypted at once.
//
// `pgsql-authentication_method` (the frontend floor) is NOT a free axis: it is fixed per cell by
// the stored secret type, because pgsql_reconcile_auth_method() (lib/PgSQL_Protocol.cpp) makes a
// verifier satisfy any floor, an md5 hash REJECT at floor 3, and plaintext take the floor's own
// method. Setting it correctly per cell is therefore mandatory, and it means the frontend leg gets
// covered across cleartext/md5/scram challenges as a side effect.
//
// ISOLATION
// Everything runs on a dedicated hostgroup (AUTH_HG) so the default hostgroup's pool is never
// disturbed. `authscram` exists as its own role rather than reusing `testuser` precisely because
// this group rewrites each role's pgsql_users row and `testuser` is used by every other scenario.
//
// The monitor is disabled and shun_on_failures raised: several cells fail their backend connect
// BY DESIGN, and without this the hostgroup would be shunned part-way through and later cells
// would fail for the wrong reason.
// =============================================================================================
namespace auth_matrix {

// Collapse a libpq error blob to a single line so TAP output stays readable.
static std::string one_line(std::string s) {
	for (char& ch : s) if (ch == '\n' || ch == '\r' || ch == '\t') ch = ' ';
	while (!s.empty() && s.back() == ' ') s.pop_back();
	if (s.size() > 160) s = s.substr(0, 157) + "...";
	return s;
}

enum class Secret { PLAINTEXT, VERIFIER, MD5HASH };

struct Cell {
	const char* id;
	const char* role;       // PG role == ProxySQL username == that role's database
	const char* password;   // the plaintext the client presents
	Secret      secret;     // how pgsql_users stores it
	const char* floor;      // pgsql-authentication_method for this cell
	bool        expect_ok;  // is the NATIVE path expected to serve a query?
	const char* rationale;
	// Substring the NATIVE failure must contain, for expect_ok=false cells whose green depends on
	// failing for one specific reason. Without it a cell that fails because the infra role is
	// missing, or the database does not exist, is indistinguishable from a cell that fails because
	// the credential genuinely cannot answer the method -- the pass would prove nothing.
	// nullptr = any failure is acceptable evidence.
	const char* expect_err_substr = nullptr;
	// Database to connect to. Defaults to the role, which is how the infra provisions every
	// per-method role -- except the ones created solely to exercise a pg_hba method, which own no
	// database. Those name an existing one here so a cell's outcome is decided by authentication
	// and never by a missing database.
	const char* db = nullptr;
};

static const Cell BASE[] = {
	{ "trust", "authtrust", "deliberately-wrong-password", Secret::PLAINTEXT, "3", true,
	  "pg_hba trust: the backend sends AuthenticationOk with no challenge, so even a "
	  "wrong password connects -- which is exactly what proves no credential was exchanged (native case 0)" },

	{ "cleartext", "authpw", "authpw", Secret::PLAINTEXT, "1", true,
	  "pg_hba password: AuthenticationCleartextPassword, answered from the stored plaintext (native case 3)" },

	{ "md5", "md5user", "md5user", Secret::PLAINTEXT, "2", true,
	  "pg_hba md5: AuthenticationMD5Password, answered by pg_build_md5() over the stored plaintext (native case 5)" },

	{ "scram", "authscram", "authscram", Secret::PLAINTEXT, "3", true,
	  "pg_hba scram-sha-256: full SASL exchange derived from the stored plaintext (native cases 10/11/12)" },

	{ "reject", "authreject", "authreject", Secret::PLAINTEXT, "3", false,
	  "pg_hba reject: the backend sends ErrorResponse where an Authentication message belongs; "
	  "native must surface it as a clean client error and not crash or hang" },

	{ "scram-verifier", "authscram", "authscram", Secret::VERIFIER, "3", true,
	  "verifier pass-through: with no plaintext to derive from, the backend SASL exchange runs "
	  "off the ClientKey harvested during the frontend login plus the verifier's ServerKey "
	  "(pg_scram_set_keys). Previously the verifier STRING went through PBKDF2 instead" },

	{ "md5-hash", "md5user", "md5user", Secret::MD5HASH, "2", true,
	  "md5 pass-through: the stored hash IS the inner md5(password+user), so only the outer "
	  "hash over (inner||salt) is computed (pg_build_md5_from_secret). Previously "
	  "pg_build_md5() hashed the stored hash a second time" },

	{ "cleartext-vs-md5hash", "cleartextuser", "cleartextuser", Secret::MD5HASH, "2", false,
	  "an md5 hash cannot answer AuthenticationCleartextPassword -- the backend wants the "
	  "password itself and a hash is not invertible. Must fail cleanly on BOTH paths: sending "
	  "the hash verbatim would authenticate as whatever that literal text hashes to, and on the "
	  "libpq path this exact combination once reached strlen(NULL) and killed the process",
	  "not a plaintext password", "postgres" },

	{ "scram-vs-md5hash", "authscram", "authscram", Secret::MD5HASH, "2", false,
	  "the other half of the same rule, on the third call site: an md5 hash shares no "
	  "derivation with SCRAM, so there is nothing to reuse. Reachable because a role's "
	  "FRONTEND auth-method floor and its backend pg_hba method are chosen independently -- "
	  "here the floor is md5 while pg_hba's catch-all demands scram-sha-256. Native must say "
	  "so rather than run PBKDF2 over the hash TEXT and report an opaque auth failure",
	  "stored credential is an md5 hash" },
};
static const size_t NBASE = sizeof(BASE) / sizeof(BASE[0]);

struct Run {
	const Cell* cell;
	int  use_ssl;       // backend leg
	bool frontend_tls;  // client leg
};

// Cells run in natural matrix order, expect-ok and expect-fail INTERLEAVED.
//
// This previously had to be ordered expect-ok-first: a backend auth failure poisoned the
// connection it left behind and the next connect aborted the whole process, so the suite lost
// every assertion after the first failing cell. That is fixed -- is_connection_in_reusable_state()
// now refuses to call a torn-down native connection reusable, so it is destroyed instead of
// re-pooled. Interleaving is the regression check: if that ever returns, the reject cell poisons
// the next one and the run dies there rather than at the very end.
static std::vector<Run> runs() {
	std::vector<Run> out;
	for (int ssl = 0; ssl <= 1; ssl++)
		for (size_t i = 0; i < NBASE; i++) out.push_back({ &BASE[i], ssl, false });
	for (size_t i = 0; i < NBASE; i++) out.push_back({ &BASE[i], 1, true });
	return out;
}

// Derived from the run list, never hand-counted.
static int checks_for(const Run& r) {
	int n = 1;                                              // outcome vs expectation
	if (r.cell->expect_ok) n += 2;                          // native_mode + same-connection reuse
	else                   n += 1;                          // no connection stranded in the pool
	if (!r.cell->expect_ok && r.cell->expect_err_substr) n += 1;   // failed for the RIGHT reason
	if (r.cell->expect_ok && r.use_ssl) n += 1;             // backend really encrypted
	return n;
}

static int checks() {
	int n = 1;                                              // the final proxy-still-alive assertion
	for (const Run& r : runs()) n += checks_for(r);
	return n;
}

struct Probe {
	bool conn_ok = false;
	bool query_ok = false;
	std::string err;
	std::string backend_pid;   // from the FIRST query
	std::string backend_pid2;  // from the SECOND query (must match the first)
};

// "Served" means the whole path worked: the client authenticated to ProxySQL AND a query
// round-tripped to the backend. The distinction matters because ProxySQL authenticates the client
// first and only opens the backend connection lazily on the first query -- so every backend-auth
// failure in this group surfaces at query time, with PQconnectdb having already returned
// CONNECTION_OK.
static Probe probe_through_proxy(const Cell& c, bool frontend_tls) {
	Probe p;
	PGConnPtr conn = pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, c.role, c.password)
		.dbname(c.db ? c.db : c.role).sslmode(frontend_tls ? "require" : "disable").connect_timeout(10));
	if (!client_ok(conn)) {
		p.err = one_line(conn ? PQerrorMessage(conn.get()) : "null connection");
		return p;
	}
	p.conn_ok = true;

	// Run PID_QUERY TWICE on the same client session. Both round-trip to the backend, so the first
	// proves the path works and the second is exactly the query that the pooled-TLS bug used to
	// break -- the one served after the connection has been detached and re-attached. Comparing
	// the two backend PIDs proves the second query really was served by the SAME pooled backend
	// connection rather than a freshly opened one, which is what makes this a regression test by
	// construction instead of by luck.
	for (int i = 0; i < 2; i++) {
		std::string err;
		const std::string pid = pg_scalar(conn.get(), PID_QUERY, &err);
		if (pid.empty()) {
			if (p.err.empty()) p.err = one_line(err.empty() ? PQerrorMessage(conn.get()) : err);
			return p;
		}
		(i == 0 ? p.backend_pid : p.backend_pid2) = pid;
	}
	p.query_ok = true;
	return p;
}

// Pooled connections for this role. Used after a cell whose backend auth FAILED: a connection that
// never authenticated must not be left in the pool. That was first reported against the mock
// backend; this checks it against a REAL PostgreSQL, using the per-method roles the infra
// provisions, which is the more trustworthy signal.
static long long pool_count(PGconn* admin, const char* role) {
	usleep(500000);   // allow any return-to-pool to land before we look
	return pg_scalar_ll(admin, "SELECT count(*) FROM stats_pgsql_free_connections WHERE hostgroup="
		+ std::to_string(AUTH_HG) + " AND user=" + sql_literal(role));
}

// Write this cell's user row: the same plaintext password, stored in whichever form the cell is
// exercising. Verifier and md5 hash are generated at runtime (never hardcoded).
static bool write_user(PGconn* admin, const Cell& c) {
	std::string secret = c.password;
	if (c.secret == Secret::VERIFIER) {
		// A SCRAM verifier carries a RANDOM SALT, so generating one here would produce a verifier
		// that does not match the backend's pg_authid.rolpassword and the backend leg could never
		// succeed no matter how pass-through is implemented (that mismatch is what
		// pgsql-verifier_passthrough-t asserts as its negative case). Pass-through requires the two
		// to be byte-identical, so read the backend's own row.
		PGConnPtr be = direct_backend_conn("postgres");
		if (!client_ok(be)) {
			diag("cannot read rolpassword for '%s': no direct backend connection", c.role);
			return false;
		}
		secret = pg_scalar(be.get(), "SELECT rolpassword FROM pg_authid WHERE rolname=" + sql_literal(c.role));
		if (secret.rfind("SCRAM-SHA-256$", 0) != 0) {
			diag("backend role '%s' has no SCRAM verifier (rolpassword='%s')", c.role, secret.c_str());
			return false;
		}
	} else if (c.secret == Secret::MD5HASH) {
		// md5 has no salt: "md5"+hex(md5(password+role)) is deterministic, so the value generated
		// here is byte-identical to the backend's stored hash.
		char* enc = PQencryptPasswordConn(admin, c.password, c.role, "md5");
		if (enc == nullptr) {
			diag("PQencryptPasswordConn(%s,md5) failed: %s", c.role, PQerrorMessage(admin));
			return false;
		}
		secret = enc;
		PQfreemem(enc);
	}
	return pg_store_user(admin, c.role, secret, AUTH_HG);
}

// What the native leg of a cell observed. Everything here is sampled while only the native leg
// has run.
struct NativeLeg {
	Probe probe;
	std::string native_mode;     // "true", or what native_pool_mode_problem() found
	std::string ssl_detail = "not checked";
	bool ssl_confirmed = false;
	long long stranded = 0;      // expect-fail cells: connections left in the pool
};

static NativeLeg native_leg(PGconn* admin, const Run& run) {
	const Cell& c = *run.cell;
	NativeLeg n;
	n.probe = probe_through_proxy(c, run.frontend_tls);
	const bool served = n.probe.conn_ok && n.probe.query_ok;
	if (served) {
		const std::string problem = native_pool_mode_problem(admin, AUTH_HG);
		n.native_mode = problem.empty() ? "true" : problem;
	}

	// Confirm the backend leg was genuinely encrypted, from OUTSIDE ProxySQL.
	if (served && run.use_ssl) {
		if (n.probe.backend_pid.empty()) {
			n.ssl_detail = "backend pid not captured";
		} else {
			PGConnPtr direct = direct_backend_conn("postgres");
			if (client_ok(direct)) {
				const std::string v = pg_scalar(direct.get(),
					"SELECT ssl::text FROM pg_stat_ssl WHERE pid=" + n.probe.backend_pid);
				if (v.empty()) {
					n.ssl_detail = "pid " + n.probe.backend_pid + " absent from pg_stat_ssl";
				} else {
					n.ssl_confirmed = (v == "t" || v == "true");
					n.ssl_detail = "pg_stat_ssl.ssl=" + v + " for pid " + n.probe.backend_pid;
				}
			} else {
				n.ssl_detail = "no direct backend connection available";
			}
		}
	}

	// Sample the pool NOW, while only the native leg has run since the drain. A libpq leg
	// legitimately pools the connection it opens when it serves a cell native cannot, and that
	// connection must not be reported as a stranded native one.
	if (!c.expect_ok) n.stranded = pool_count(admin, c.role);
	return n;
}

static void run(PGconn* admin) {
	const std::vector<Run> all = runs();
	Scenario sc("auth_matrix", checks());

	// Several base cells fail their backend connect by design. Without these two settings the
	// hostgroup gets shunned part-way through the matrix and every later cell fails for the wrong
	// reason.
	if (!pg_set_admin_var(admin, "pgsql-monitor_enabled", "false")
	    || !pg_set_admin_var(admin, "pgsql-shun_on_failures", "10000")) {
		sc.fail_rest("cannot disable the monitor / raise shun_on_failures");
		return;
	}
	// A hang becomes a failed cell, not a hung run.
	pg_set_admin_var(admin, "pgsql-connect_timeout_server_max", "5000");

	// The dedicated hostgroup, pointed at the real pgsql16 backend. Inserted once; each leg changes
	// its use_ssl and drains its pool.
	if (!pg_exec_ok(admin, "INSERT OR IGNORE INTO pgsql_servers (hostgroup_id,hostname,port,use_ssl) VALUES ("
	                       + std::to_string(AUTH_HG) + "," + sql_literal(cl.pgsql_server_host) + ","
	                       + std::to_string(cl.pgsql_server_port) + ",0)")
	    || !pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME")) {
		sc.fail_rest("could not create the dedicated auth hostgroup " + std::to_string(AUTH_HG));
		return;
	}

	for (const Run& run : all) {
		const Cell& c = *run.cell;
		std::stringstream lbl;
		lbl << c.id << " [backend_ssl=" << run.use_ssl << " frontend_tls=" << (run.frontend_tls ? 1 : 0) << "]";
		const std::string label = lbl.str();

		if (!pg_set_admin_var(admin, "pgsql-authentication_method", c.floor) || !write_user(admin, c)) {
			diag("%s: setup failed, the cell's assertions will fail", label.c_str());
		}

		// Each leg sets the mode and this cell's use_ssl, then drains the hostgroup's pool.
		// Mandatory between legs: a connection picks native-vs-libpq AND its TLS mode at creation
		// and never switches, so a survivor from the previous leg silently serves the next one in
		// the wrong mode. The drain waits until the hostgroup has no connection left: an earlier
		// revision that only flipped the server status without waiting saw cells assert
		// pg_stat_ssl.ssl=false while a direct check on a freshly created pool showed native
		// use_ssl=1 negotiating TLSv1.3 correctly -- an artefact of plaintext connections
		// surviving from the preceding use_ssl=0 cell.
		NativeLeg nat;
		Probe lpq;
		const auto d = run_differential<bool>(
			[&](bool native) { return pool_phase_setup(admin, AUTH_HG, native, run.use_ssl); },
			[&](bool native) {
				if (native) nat = native_leg(admin, run);
				else lpq = probe_through_proxy(c, run.frontend_tls);
				return true;
			});
		if (!d.ready()) {
			sc.fail_next(checks_for(run), label + ": " + d.why);
			continue;
		}
		const bool nat_served = nat.probe.conn_ok && nat.probe.query_ok;
		const bool lpq_served = lpq.conn_ok && lpq.query_ok;

		// -------- assertions --------
		sc.check(nat_served == c.expect_ok,
		         "%s: native %s, expected %s | libpq %s | %s",
		         label.c_str(),
		         nat_served ? "SERVED" : "FAILED",
		         c.expect_ok ? "SERVED" : "FAILED",
		         lpq_served ? "SERVED" : "FAILED",
		         nat_served ? "-" : nat.probe.err.c_str());

		if (nat_served != lpq_served) {
			diag("  DIVERGENCE %s: native=%s libpq=%s -- %s",
			     label.c_str(), nat_served ? "served" : "failed",
			     lpq_served ? "served" : "failed", c.rationale);
			if (!nat.probe.err.empty()) diag("  native error: %s", nat.probe.err.c_str());
			if (!lpq.err.empty()) diag("  libpq  error: %s", lpq.err.c_str());
		}

		if (c.expect_ok) {
			sc.check(nat.native_mode == "true",
			         "%s: the pooled backend connection reports native_mode=true (got '%s')",
			         label.c_str(), nat.native_mode.empty() ? "no free connection recorded" : nat.native_mode.c_str());

			// Pooled-TLS regression guard. Both queries ran on one client session; if the second
			// was served by the same backend PID then the connection really was detached and
			// re-attached between them -- the path on which a native TLS connection used to lose
			// myds->encrypted and be read as plaintext. Different PIDs would mean a fresh connect
			// served query 2 and the regression would go undetected.
			sc.check(!nat.probe.backend_pid.empty() && nat.probe.backend_pid == nat.probe.backend_pid2,
			         "%s: both queries served by the same pooled backend connection (pid '%s' then '%s')",
			         label.c_str(),
			         nat.probe.backend_pid.empty()  ? "-" : nat.probe.backend_pid.c_str(),
			         nat.probe.backend_pid2.empty() ? "-" : nat.probe.backend_pid2.c_str());

			if (run.use_ssl) {
				sc.check(nat.ssl_confirmed,
				         "%s: backend leg genuinely TLS-encrypted (%s)%s",
				         label.c_str(), nat.ssl_detail.c_str(),
				         (c.secret == Secret::PLAINTEXT && strcmp(c.id, "scram") == 0)
				             ? " -- also proves SCRAM-SHA-256-PLUS channel binding, since a wrong "
				               "tls-server-end-point digest would have failed the login"
				             : "");
			}
		} else {
			// Failing is not enough: it has to fail for the reason the cell is about. A missing
			// infra role or database fails too, and would turn this cell green while exercising
			// nothing.
			if (c.expect_err_substr) {
				sc.check(!nat_served && nat.probe.err.find(c.expect_err_substr) != std::string::npos,
				         "%s: native failed for the expected reason (looking for '%s' in: %s)",
				         label.c_str(), c.expect_err_substr,
				         nat.probe.err.empty() ? "(no error text)" : nat.probe.err.c_str());
			}
			// The backend auth failed by design. A connection that never authenticated must be
			// destroyed, not returned to the pool -- a stranded one is both a leak and, before
			// that fix, the object that aborted the process on the next connect.
			sc.check(nat.stranded == 0,
			         "%s: failed auth left NO connection in the pool (found %lld)", label.c_str(), nat.stranded);
		}

		// Stop the moment the proxy dies. Without this the remaining cells emit a cascade of
		// "no connection to the server" noise that buries the one fact that matters: WHICH cell
		// killed it.
		if (pg_scalar(admin, "SELECT 1") != "1") {
			BAIL_OUT("ProxySQL died during cell '%s' -- expect the assert at "
			         "lib/PgSQL_Connection.cpp (async_state_machine==ASYNC_IDLE) "
			         "in proxysql.log. That signature means a connection left behind "
			         "by a failed backend authentication was reused instead of "
			         "destroyed.", label.c_str());
		}
	}

	// ---- the proxy survived the whole matrix ----
	// Several cells drive deliberate backend auth failures; one of them is a backend that answers
	// an Authentication request with ErrorResponse. A crash there would take the process down
	// mid-run, so prove it is still answering.
	sc.check(proxy_alive(), "ProxySQL still alive and answering admin queries after the full auth matrix");
}

} // namespace auth_matrix

// =============================================================================================

int main(int, char**) {
	plan(pool_reset::CHECKS + cancel::CHECKS + portal_kill::CHECKS + mixed_pool::CHECKS
	     + concurrency::CHECKS + auth_matrix::checks());

	if (cl.getEnv()) { diag("Failed to get the required environment variables"); return -1; }
	// The proxy closes the client socket on some portal_kill paths; a write that lands after that
	// must surface as an error, not kill the test process.
	signal(SIGPIPE, SIG_IGN);

	PGConnPtr admin_conn = pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10));
	if (!client_ok(admin_conn)) BAIL_OUT("cannot proceed without an admin connection");
	PGconn* admin = admin_conn.get();
	pg_pool_cleanup_t pool_cleanup(admin, { 0, 1 });  // final pool cleanup when main() returns

	// Only the cancel scenario reads the log, so a missing log fails that one assertion only.
	const std::string log_path = get_env("REGULAR_INFRA_DATADIR") + "/proxysql.log";
	g_log_open = open_file_and_seek_end(log_path, f_proxysql_log) == EXIT_SUCCESS;
	if (!g_log_open) diag("cannot open the ProxySQL log at %s", log_path.c_str());

	if (!native_enable_fast_drain(admin)) diag("could not lower pgsql-ping_interval_server_msec; drains will be slow");

	pool_reset::run(admin);
	cancel::run(admin);
	portal_kill::run(admin);
	mixed_pool::run(admin);
	concurrency::run(admin);
	auth_matrix::run(admin);

	return exit_status();
}
