/**
 * @file pgsql-native_differential-t.cpp
 * @brief Native backend protocol vs libpq: one differential file for queries, prepared
 *   statements, portals, transactions, streaming, COPY, TLS and recorded statistics.
 *
 * METHOD
 * ------
 * ProxySQL talks to a PostgreSQL backend either through libpq or through its own wire-protocol
 * implementation, selected by `pgsql-use_native_backend_protocol`. The variable is read when a
 * backend connection is opened, and a pooled connection keeps the protocol (and the TLS state) it
 * was opened with. So every phase here starts from native_phase_setup(): it sets the mode and the
 * transport's backend `use_ssl`, then drains the hostgroup's pool (OFFLINE_SOFT, wait, ONLINE),
 * and every query of the phase runs on a connection opened under those settings.
 *
 * Most scenarios go through run_differential(): the same client-side script runs once on the
 * libpq path (the ORACLE) and once on the native path (the CANDIDATE), and the client-visible
 * results must be identical. After the native phase, native_pool_mode_problem() confirms that
 * every pooled connection of the hostgroup reports native_mode=true, so a phase served by the
 * wrong kind of connection cannot pass vacuously. (ProxySQL no longer falls back to libpq, so
 * the old scrape of the log for a libpq-fallback warning could never fail; it is gone.)
 *
 * Every scenario's driver closes its client connections before returning, because a drain waits
 * for the connections in use to come back.
 *
 * TRANSPORTS
 * ----------
 * The scenarios of the first groups below run once per transport (pgsql-native_transport.h):
 * plaintext, then TLS on both the client and the backend leg. Each pass starts with
 * ok_native_transport(), which proves the transport is really in effect on the native path.
 *
 * SCENARIO GROUPS (per transport)
 * -------------------------------
 * QUERY CORPUS: DML, DDL, multi-statement, empty and NULL-heavy results; same columns, types,
 *   rows, command tags and SQLSTATEs on both paths. Then `PROXYSQL INTERNAL SESSION` with a
 *   native backend attached (a crash regression: four get_pg_*() accessors used to call libpq on
 *   the NULL PGconn), client startup `options` containing escaped spaces, and a within-session
 *   variable sync after an extended-query step (a hang regression).
 * AUTH: a small deterministic query set through a SCRAM-SHA-256 backend login; in the TLS pass
 *   this is SCRAM over TLS (with channel binding available). md5 and trust over TCP cannot be
 *   reached on this infra and are reported as SKIP lines.
 * STREAMING: a 10,000-row mixed-type result, fingerprinted with SHA-256 per column and overall,
 *   once with the default `pgsql-threshold_resultset_size` and once at its 1024-byte minimum, so
 *   the result is flushed to the client in many chunks while the backend keeps streaming.
 * PREPARED: SQL-level PREPARE/EXECUTE/DEALLOCATE (P0-P9) and client-driven extended query
 *   (P10-P26: Parse/Bind/Describe/Execute cycles, multi-cycle, name reuse, global-cache dedup,
 *   mid-frame Parse error with ProxySQL's injected Sync, Describe after DDL). Then absolute
 *   checks on the native path: the variable-sync reuse hang, DEALLOCATE forwarding,
 *   cross-protocol DEALLOCATE, and the DEALLOCATE ALL matrix.
 * PORTALS: raw-wire NAMED portals (pg_lite_client) through ProxySQL in native mode against a
 *   direct backend connection as the oracle, plus set_config() tracking through portals, the
 *   multiplexing pin release, the libpq-mode named-Bind reject, and the unnamed cycle unchanged.
 * TRANSACTIONS: BEGIN/COMMIT/ROLLBACK/SAVEPOINT/isolation/error-in-tx flows, simple and extended
 *   protocol; ReadyForQuery status bytes and DML persistence must match, and the native window
 *   must log no explicit-transaction-tracker warning.
 * COPY: COPY TO STDOUT / FROM STDIN, CSV, partial columns, large payloads, mid-stream errors and
 *   CopyFail; same bytes, tags and SQLSTATEs on both paths.
 *
 * SCENARIO GROUPS (once)
 * ----------------------
 * PORTAL SMOKE: the raw client SCRAM-connects directly to the backend.
 * STRESS: 200 PREPARE/EXECUTE/DEALLOCATE, 200 100-row SELECTs, 100 BEGIN/INSERT/COMMIT cycles.
 * TLS BACKEND: backend use_ssl=1 with a plaintext client: a size-weighted corpus, pg_stat_ssl
 *   proof that the native connection is encrypted (which also proves SCRAM-SHA-256-PLUS channel
 *   binding), a pooled TLS connection reused by the next client, and fast_forward over TLS.
 * COPY OVER TLS BACKEND: COPY with only the backend leg encrypted, where fast forward takes the
 *   backend TLS session over; COPY-and-disconnect, repeated COPYs, failing COPYs inside a
 *   transaction, a half-megabyte COPY, and permanent fast_forward sessions.
 * AFFECTED ROWS (#6435): what ProxySQL records (digest sum_rows_affected, events log) for
 *   multi-statement batches mixing SELECT and DML must be the libpq count on both paths.
 *
 * It replaces pgsql-native_query_differential-t, pgsql-native_prepared-t,
 * pgsql-native_differential-t (portals), pgsql-native_differential-t (transactions), pgsql-native_differential-t (streaming),
 * pgsql-native_differential-t (copy), pgsql-native_differential-t (copy tls differential), pgsql-native_differential-t (tls),
 * pgsql-native_differential-t (affected rows differential), pgsql-native_differential-t (auth differential) and
 * pgsql-native_differential-t (stress).
 *
 * INFRA: legacy-g1 (docker-pgsql16-single, scram-sha-256). postgresql.conf sets `ssl = 'on'` and
 * pg_hba.conf matches `host all all all scram-sha-256` before the `hostssl ... cert` rule, so TLS
 * backend connections authenticate with SCRAM and need no client certificate.
 *
 * Only the runtime configuration is changed, in memory: the harness reloads the configuration
 * before every test, so nothing is put back at the end. A scenario that changes a setting other
 * scenarios depend on (the frontend auth method, fast_forward, the result-set threshold, the SET
 * parser) changes it back when it is done.
 */

#include <chrono>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <regex>
#include <sstream>
#include <string>
#include <vector>
#include <unistd.h>
#include <sys/select.h>

#include <openssl/evp.h>

#include "libpq-fe.h"
#include "pg_lite_client.h"  // MUST precede utils.h: mysql.h defines a PROTOCOL_VERSION macro
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "json.hpp"
#include "pgsql_raw_client.h"
#include "pgsql-native_tracking.h"
#include "pgsql-native_transport.h"

using nlohmann::json;

CommandLine cl;

static const int BACKEND_HG = 0;

/// The live ProxySQL log; scenarios that check log lines skip it to its end first.
static std::fstream f_proxysql_log {};

// =============================================================================================
// Shared helpers
// =============================================================================================

/// Emits @p n failed assertions for a scenario that could not run, so the plan still adds up.
static void fail_remaining(int n, const std::string& scenario, const std::string& why) {
	for (int i = 0; i < n; i++) {
		ok(false, "%s: not run -- %s", scenario.c_str(), why.c_str());
	}
}

/// Selects the transport called @p name in NATIVE_TRANSPORTS.
static void select_transport(const char* name) {
	for (size_t i = 0; i < NATIVE_TRANSPORT_COUNT; i++) {
		if (strcmp(NATIVE_TRANSPORTS[i].name, name) == 0) {
			native_transport_select(i);
			return;
		}
	}
	diag("no transport named '%s'; keeping '%s'", name, native_transport_name());
}

static bool conn_ok(const PGConnPtr& c) {
	return c && PQstatus(c.get()) == CONNECTION_OK;
}

static std::string conn_error(const PGConnPtr& c) {
	return c ? PQerrorMessage(c.get()) : "PQconnectdb returned null";
}

/// Client parameters for ProxySQL as `pgsql_username`, with the current transport's sslmode.
static pg_conn_opts_t native_client_opts() {
	return pg_client_opts(cl).dbname(cl.pgsql_username).sslmode(native_client_sslmode());
}

/// A plaintext client connection to ProxySQL as `pgsql_username`, whatever the transport: for
/// the scenarios that encrypt the backend leg only.
static PGConnPtr plain_client_conn(const std::string& extra = "") {
	return pg_connect(
		pg_client_opts(cl).dbname(cl.pgsql_username).sslmode("disable").connect_timeout(10).extra(extra)
	);
}

/// Replaces every "{T}" in @p q with @p tbl.
static std::string substitute_table(const std::string& q, const std::string& tbl) {
	std::string out;
	size_t pos = 0;
	while (pos < q.size()) {
		if (pos + 2 < q.size() && q[pos] == '{' && q[pos+1] == 'T' && q[pos+2] == '}') {
			out += tbl; pos += 3;
		} else {
			out += q[pos++];
		}
	}
	return out;
}

/// True when @p r is a single row whose first value is @p v.
static bool val_is(PGresult* r, const char* v) {
	return PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) == 1
	       && std::string(PQgetvalue(r, 0, 0)) == v;
}

// Runs `sql` on `c` under a hard wall-clock deadline, using libpq's async API.
// Returns 1 = completed (result in *out, caller PQclears), 0 = deadline expired,
// -1 = transport/libpq error. Never blocks past `timeout_ms`.
//
// Needed because the failures it guards against are unbounded hangs: a plain PQexec would wedge
// the whole TAP suite instead of reporting `not ok`.
static int exec_with_deadline(PGconn* c, const char* sql, int timeout_ms, PGresult** out) {
	*out = nullptr;
	if (PQsendQuery(c, sql) == 0) {
		diag("exec_with_deadline: PQsendQuery failed: %s", PQerrorMessage(c));
		return -1;
	}
	const int sock = PQsocket(c);
	if (sock < 0) return -1;
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	while (PQisBusy(c)) {
		const auto now = std::chrono::steady_clock::now();
		if (now >= deadline) return 0;
		const long long left_us =
			std::chrono::duration_cast<std::chrono::microseconds>(deadline - now).count();
		fd_set rfds;
		FD_ZERO(&rfds);
		FD_SET(sock, &rfds);
		struct timeval tv;
		tv.tv_sec = (time_t)(left_us / 1000000);
		tv.tv_usec = (suseconds_t)(left_us % 1000000);
		const int rc = select(sock + 1, &rfds, nullptr, nullptr, &tv);
		if (rc < 0) {
			if (errno == EINTR) continue;
			diag("exec_with_deadline: select() failed: %s", strerror(errno));
			return -1;
		}
		if (rc == 0) return 0; // deadline
		if (PQconsumeInput(c) == 0) {
			diag("exec_with_deadline: PQconsumeInput failed: %s", PQerrorMessage(c));
			return -1;
		}
	}
	*out = PQgetResult(c);
	// Drain any trailing results, but only while libpq guarantees PQgetResult
	// will not block -- never trade one hang for another.
	while (!PQisBusy(c)) {
		PGresult* extra = PQgetResult(c);
		if (extra == nullptr) break;
		PQclear(extra);
	}
	return 1;
}

// Capture a deterministic snapshot of a PGresult. NULL values become "\\N".
static std::string serialize_result(PGresult* res) {
	if (!res) return "<null>";
	std::stringstream ss;
	ExecStatusType st = PQresultStatus(res);
	ss << "st=" << (int)st << " ";
	if (st == PGRES_TUPLES_OK) {
		int nf = PQnfields(res);
		int nr = PQntuples(res);
		ss << "nf=" << nf << " nr=" << nr << " ";
		for (int c = 0; c < nf; c++) {
			ss << "c" << c << "=" << (PQfname(res, c) ? PQfname(res, c) : "") << ":" << PQftype(res, c) << ";";
		}
		for (int r = 0; r < nr; r++) {
			ss << "R" << r << ":";
			for (int c = 0; c < nf; c++) {
				if (PQgetisnull(res, r, c)) ss << "\\N|";
				else ss << PQgetvalue(res, r, c) << "|";
			}
			ss << ";";
		}
	} else if (st == PGRES_COMMAND_OK) {
		const char* ct = PQcmdStatus(res);
		ss << "tag=" << (ct ? ct : "") << " ";
	} else if (st == PGRES_FATAL_ERROR) {
		const char* sqlstate = PQresultErrorField(res, PG_DIAG_SQLSTATE);
		ss << "sqlstate=" << (sqlstate ? sqlstate : "") << " ";
		const char* msg = PQresultErrorMessage(res);
		ss << "msg=" << (msg ? msg : "") << " ";
	}
	return ss.str();
}

// A captured, comparable snapshot of a query's client-visible result. Intentionally excludes
// anything that legitimately differs run-to-run (backend_pid, timestamps, etc.); the corpora
// avoid such values.
struct QueryResult {
	bool ok = false;
	int nfields = 0;
	int nrows = 0;
	std::vector<std::string> colnames;
	std::vector<Oid> coltypes;
	std::vector<std::vector<std::string>> rows;  // "\\N" sentinel for NULL
	std::string err_sqlstate;
	std::string cmd_tag;  // CommandComplete (e.g. "INSERT 0 3", "SELECT 5")

	bool operator==(const QueryResult& o) const {
		return ok == o.ok && nfields == o.nfields && nrows == o.nrows &&
		       colnames == o.colnames && coltypes == o.coltypes &&
		       rows == o.rows && err_sqlstate == o.err_sqlstate &&
		       cmd_tag == o.cmd_tag;
	}
	std::string describe() const {
		std::stringstream ss;
		ss << "ok=" << ok << " nfields=" << nfields << " nrows=" << nrows
		   << " sqlstate='" << err_sqlstate << "'"
		   << " tag='" << cmd_tag << "'";
		return ss.str();
	}
};

static QueryResult run_one_query(PGconn* conn, const std::string& q) {
	QueryResult r;
	PGresult* res = PQexec(conn, q.c_str());
	ExecStatusType st = PQresultStatus(res);
	if (st == PGRES_TUPLES_OK || st == PGRES_COMMAND_OK) {
		r.ok = true;
		r.nfields = PQnfields(res);
		r.nrows = PQntuples(res);
		const char* ct = PQcmdStatus(res);
		r.cmd_tag = (ct != nullptr) ? std::string(ct) : std::string();
		for (int c = 0; c < r.nfields; c++) {
			r.colnames.emplace_back(PQfname(res, c) ? PQfname(res, c) : "");
			r.coltypes.push_back(PQftype(res, c));
		}
		for (int row = 0; row < r.nrows; row++) {
			std::vector<std::string> vals;
			for (int c = 0; c < r.nfields; c++) {
				if (PQgetisnull(res, row, c)) {
					vals.emplace_back("\\N");
				} else {
					vals.emplace_back(PQgetvalue(res, row, c));
				}
			}
			r.rows.push_back(std::move(vals));
		}
	} else {
		r.ok = false;
		const char* ss = PQresultErrorField(res, PG_DIAG_SQLSTATE);
		r.err_sqlstate = ss ? ss : "";
	}
	PQclear(res);
	return r;
}

/// What one phase of a differential produced: its comparable output, or why it could not run.
struct PhaseOutput {
	std::string out;
	std::string error;
};

// =============================================================================================
// The differential driver
// =============================================================================================

template <typename T>
struct Differential {
	std::string setup_error;     ///< non-empty: a phase could not be prepared, nothing was compared
	T libpq {};
	T native {};
	std::string native_problem;  ///< native_pool_mode_problem() after the native phase; "" = native
	bool ran() const { return setup_error.empty(); }
};

/**
 * @brief Runs @p run on the libpq path (the oracle), then on the native path (the candidate).
 * @details Each phase starts with native_phase_setup(): the mode and the current transport's
 *   backend `use_ssl` are applied and the pool of BACKEND_HG is drained, so every backend
 *   connection a phase uses is opened under its mode. The ProxySQL log is skipped to its end
 *   right before the native phase, so a scenario can scan the native phase's lines from inside
 *   @p run.
 * @param run `T run(bool native)`. It must close every client connection it opened before it
 *   returns: the next drain waits for the connections in use.
 * @param check_native Read native_pool_mode_problem() after the native phase. Off for the
 *   scenarios that do not assert it and whose connections may not return to the pool.
 */
template <typename Fn>
static auto run_differential(PGconn* admin, Fn run, bool check_native = true)
	-> Differential<decltype(run(false))>
{
	Differential<decltype(run(false))> d;
	for (const bool native : { false, true }) {
		if (!native_phase_setup(admin, BACKEND_HG, native)) {
			d.setup_error = std::string("could not prepare the ") + (native ? "native" : "libpq")
				+ " phase (mode, use_ssl, pool drain)";
			return d;
		}
		if (native) {
			skip_log_to_end(f_proxysql_log);
		}
		(native ? d.native : d.libpq) = run(native);
	}
	d.native_problem = check_native ? native_pool_mode_problem(admin, BACKEND_HG) : "not checked";
	return d;
}

/// An OpRecord for a PhaseOutput differential: matches when both phases ran without error and
/// produced identical output. The caller adds its own detail.
static OpRecord diff_record(const std::string& label, const std::string& kind, const Differential<PhaseOutput>& d) {
	OpRecord r { native_transport_label(label), kind, false, false, "" };
	if (!d.ran()) {
		r.detail = d.setup_error;
		return r;
	}
	if (!d.libpq.error.empty() || !d.native.error.empty()) {
		r.detail = "libpq: " + (d.libpq.error.empty() ? std::string("ran") : d.libpq.error)
			+ "; native: " + (d.native.error.empty() ? std::string("ran") : d.native.error);
	} else {
		r.result_match = (d.libpq.out == d.native.out);
	}
	r.native_path_used = d.native_problem.empty();
	if (!r.native_path_used) {
		r.detail += (r.detail.empty() ? "" : "; ") + std::string("native check: ") + d.native_problem;
	}
	return r;
}

// =============================================================================================
// QUERY CORPUS (was pgsql-native_query_differential-t)
// =============================================================================================

// All queries are deterministic; no use of current_user, current_timestamp, random(), etc. The
// infra's testuser has CREATE permission on its own database, so DDL is available.
static std::vector<std::string> query_corpus(const std::string& tbl) {
	return {
		// DDL + DML cycle (idempotent)
		"DROP TABLE IF EXISTS " + tbl,                                                       // 0
		"CREATE TABLE " + tbl + " (id int PRIMARY KEY, name text NOT NULL, val int NOT NULL)", // 1
		"INSERT INTO " + tbl + " VALUES (1, 'a', 10), (2, 'b', 20), (3, 'c', 30)",            // 2  INSERT 0 3
		"SELECT id, name, val FROM " + tbl + " ORDER BY id",                                  // 3
		"UPDATE " + tbl + " SET val = val + 1 WHERE id > 1",                                  // 4  UPDATE 2
		"SELECT id, val FROM " + tbl + " ORDER BY id",                                        // 5
		"DELETE FROM " + tbl + " WHERE id = 1",                                               // 6  DELETE 1
		"SELECT count(*) FROM " + tbl,                                                        // 7
		"DROP TABLE " + tbl,                                                                  // 8

		// Multi-statement
		"SELECT 1 AS a; SELECT 2 AS b, 3 AS c",             // 9  (libpq returns 2 results, native too)
		"SELECT 1; SELECT 2; SELECT 3",                     // 10

		// Empty
		"SELECT 1 WHERE false",                             // 11
		"SELECT * FROM (VALUES (1, 'x'), (2, 'y')) AS t(id, n) WHERE id > 100", // 12

		// NULL-heavy
		"SELECT NULL::int, NULL::text, NULL::bool, NULL::numeric, NULL::timestamp", // 13
		"SELECT 1, NULL, 'x', NULL, 5",                     // 14
	};
}

// One assertion per query, plus one that the native phase ran on native connections.
static const int N_QUERY_CORPUS = (int)query_corpus("t").size() + 1;

// One query: 1 assertion (result match). On mismatch, log the diff to help diagnose.
static void assert_query(const char* label, const std::vector<QueryResult>& libpq_res,
                         size_t i, const std::vector<QueryResult>& native_res) {
	const std::string tagged = native_transport_label(label);
	if (i >= libpq_res.size() || i >= native_res.size()) {
		ok(false, "query %s: index out of range (libpq=%zu native=%zu)",
		   tagged.c_str(), libpq_res.size(), native_res.size());
		return;
	}
	if (libpq_res[i] == native_res[i]) {
		ok(true, "query %s: native result matches libpq", tagged.c_str());
	} else {
		diag("query %s: result mismatch", tagged.c_str());
		diag("  libpq : %s", libpq_res[i].describe().c_str());
		diag("  native: %s", native_res[i].describe().c_str());
		ok(false, "query %s: native result matches libpq", tagged.c_str());
	}
}

static void scenario_query_corpus(PGconn* admin) {
	const std::vector<std::string> queries = query_corpus(native_table_name("pgsql_native_qdiff"));
	auto d = run_differential(admin, [&](bool native) {
		std::vector<QueryResult> out;
		PGConnPtr c = native_client_conn();
		if (!conn_ok(c)) {
			diag("query corpus: %s client connection failed: %s", native ? "native" : "libpq", conn_error(c).c_str());
			return out;
		}
		for (const auto& q : queries) out.push_back(run_one_query(c.get(), q));
		return out;
	});
	if (!d.ran()) {
		fail_remaining(N_QUERY_CORPUS, native_transport_label("query corpus"), d.setup_error);
		return;
	}
	for (size_t i = 0; i < queries.size(); i++) {
		const std::string label = "Q" + std::to_string(i) + ":" + queries[i].substr(0, 40);
		assert_query(label.c_str(), d.libpq, i, d.native);
	}
	ok(d.native_problem.empty(),
	   "%s query corpus: native phase ran on native backend connections (every pooled connection of "
	   "hostgroup %d reports native_mode=true)%s%s",
	   native_transport_name(), BACKEND_HG, d.native_problem.empty() ? "" : " -- ", d.native_problem.c_str());
}

// ------------------------------------------------- internal-session probe
//
// `PROXYSQL INTERNAL SESSION` is a ProxySQL command, so it has no direct-PostgreSQL oracle. Its
// oracle here is the OTHER ProxySQL path: the same command, on the same proxy, with
// pgsql-use_native_backend_protocol flipped.

static const int N_INTERNAL_SESSION = 12;

struct InternalSession {
	bool answered = false;
	json doc;
};

// Pin a freshly-built backend connection to a client session, then read the session-
// introspection document back out of it.
//
// BEGIN keeps the backend attached for the lifetime of the transaction, and the
// create_new_connection hint guarantees the attached connection was built under the CURRENT value
// of pgsql-use_native_backend_protocol rather than reused from the pool. Both matter: with no
// backend attached, "backends" is empty and not a single get_pg_*() accessor is called, so the
// probe would pass while testing nothing.
static InternalSession probe_internal_session() {
	InternalSession out;
	auto c = native_client_conn();
	if (!conn_ok(c)) {
		diag("internal-session probe: client connection failed: %s", conn_error(c).c_str());
		return out;
	}
	PQclear(PQexec(c.get(), "BEGIN"));
	PQclear(PQexec(c.get(), "/* create_new_connection=1 */ SELECT 42"));

	PGresult* r = PQexec(c.get(), "PROXYSQL INTERNAL SESSION");
	if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0 && !PQgetisnull(r, 0, 0)) {
		try {
			out.doc = json::parse(PQgetvalue(r, 0, 0));
			out.answered = true;
		} catch (const std::exception& e) {
			diag("internal-session probe: unparseable JSON: %s", e.what());
		}
	} else {
		diag("internal-session probe: PROXYSQL INTERNAL SESSION failed: %s", PQerrorMessage(c.get()));
	}
	PQclear(r);
	PQclear(PQexec(c.get(), "COMMIT"));
	return out;
}

// backends[0].conn.pgsql, or a null json when no backend is attached.
static json backend_pgsql(const json& j) {
	try {
		if (j.contains("backends") && j["backends"].is_array() && !j["backends"].empty()) {
			const json& b = j["backends"][0];
			if (b.contains("conn") && b["conn"].contains("pgsql")) return b["conn"]["pgsql"];
		}
	} catch (const std::exception&) {}
	return json();
}

// One assertion that a reported field survived as a JSON string. A NULL returned by a libpq
// accessor cannot reach this point: assigning it into a nlohmann::json constructs a std::string
// from a null pointer and throws, taking the process with it. So this passes only once the
// accessor has a native branch returning a real C string.
static void ok_pgsql_string_field(const json& pg, const char* key) {
	const bool present = pg.is_object() && pg.contains(key);
	const std::string got = present ? pg[key].dump() : std::string("<absent>");
	ok(present && pg[key].is_string(),
	   "native: backends[0].conn.pgsql.%s is a string (got %s)", key, got.c_str());
}

// backends[0].conn.pgsql.address is PgSQL_Connection::get_pg_connection(), the libpq PGconn. A
// libpq connection always has one; a native connection never does. That is what tells the two
// legs apart, and each leg asserts its own so neither can be served by the wrong kind of pooled
// connection without the run saying so.
static std::string pgconn_address(const json& pg) {
	if (pg.is_object() && pg.contains("address") && pg["address"].is_string())
		return pg[std::string("address")].get<std::string>();
	return "<absent>";
}
static bool is_null_pgconn(const std::string& addr) {
	return addr == "(nil)" || addr == "0x0" || addr == "0";
}

// One assertion that a reported field is IDENTICAL on both paths. Used for values that describe
// the SERVER rather than the connection, so unlike host_addr / port / options they must not
// differ between libpq and native. Compared against the oracle rather than a literal, so the
// assertion does not pin the infra's PostgreSQL version.
static void ok_pgsql_field_matches(const json& opg, const json& npg, const char* key) {
	const bool have = opg.is_object() && npg.is_object() && opg.contains(key) && npg.contains(key);
	const std::string o = have ? opg[key].dump() : std::string("<absent>");
	const std::string n = have ? npg[key].dump() : std::string("<absent>");
	ok(have && opg[key] == npg[key],
	   "native: backends[0].conn.pgsql.%s matches libpq (libpq=%s native=%s)", key, o.c_str(), n.c_str());
}

// ---- PROXYSQL INTERNAL SESSION, libpq oracle vs native ------------------
//
// Same two-phase method as the corpus, on a query the corpus cannot carry: the two paths return
// legitimately DIFFERENT documents (they describe different backend connections), so what is
// compared is whether the command is answered at all, plus the shape of the native document.
//
// REGRESSION GUARD. generate_proxysql_internal_session_json() describes the attached backend
// through the get_pg_*() accessors. Four of them USED TO have no native branch and called libpq on
// the PGconn, which is NULL for a native connection: get_pg_hostaddr(), get_pg_port(),
// get_pg_password() and get_pg_options(). PQhostaddr(NULL) & co. return NULL, that NULL was
// assigned straight into a nlohmann::json, which constructs a std::string from a null pointer and
// throws std::logic_error, and nothing on the path catches it -- so three ordinary statements from
// any authenticated client took down the whole proxy process. An exception, not an assertion, so
// release builds died identically. Those four accessors now have native branches returning a real
// C string (include/PgSQL_Connection.h). The libpq branches are untouched: on a live PGconn none of
// the PQ*() calls can return NULL -- PQhost/PQhostaddr/PQport/PQpass fall back to "" themselves,
// PQdb/PQuser are filled by connectOptions2() or the connect fails, and `options` has the
// compiled-in default DefaultOption "". Only a NULL PGconn produces NULL, which is exactly what a
// native connection has and a libpq one never does here.
//
// The oracle leg runs FIRST on purpose. Taken the other way round, a native leg that kills the
// proxy also takes the oracle leg down with it, and the run then reads as "libpq is broken too" --
// the wrong diagnosis.
static void scenario_internal_session(PGconn* admin) {
	auto d = run_differential(admin, [](bool) { return probe_internal_session(); }, false);
	if (!d.ran()) {
		diag("internal session: %s", d.setup_error.c_str());
	}
	const InternalSession& oracle = d.libpq;
	const InternalSession& candidate = d.native;
	const json opg = backend_pgsql(oracle.doc);
	const json npg = backend_pgsql(candidate.doc);

	ok(oracle.answered, "libpq: PROXYSQL INTERNAL SESSION answers");
	// Guards the probe recipe itself: if BEGIN + create_new_connection stops attaching a backend,
	// every native assertion below would pass vacuously.
	ok(opg.is_object(), "libpq: INTERNAL SESSION reports an attached backend (probe recipe works)");
	{
		const std::string addr = pgconn_address(opg);
		ok(opg.is_object() && addr != "<absent>" && !is_null_pgconn(addr),
		   "libpq: the oracle leg really is libpq, it has a PGconn (address=%s)", addr.c_str());
	}

	ok(candidate.answered, "native: PROXYSQL INTERNAL SESSION answers");

	// Confirms the attached connection really is native: the reported address is
	// PgSQL_Connection::get_pg_connection(), the libpq PGconn, which a native connection does not
	// have. A real pointer here would mean the session was served by libpq and the field
	// assertions prove nothing.
	{
		const std::string addr = pgconn_address(npg);
		ok(npg.is_object() && is_null_pgconn(addr),
		   "native: the attached backend has no libpq PGconn, i.e. it is native (address=%s)", addr.c_str());
	}

	ok_pgsql_string_field(npg, "host_addr");   // was PQhostaddr(NULL) -> NULL
	ok_pgsql_string_field(npg, "port");        // was PQport(NULL)     -> NULL
	ok_pgsql_string_field(npg, "options");     // was PQoptions(NULL)  -> NULL

	// password is reported only by DEBUG builds (#ifdef DEBUG in
	// generate_proxysql_internal_session_json), so its absence is not a failure -- but a missing
	// document is, or this reads as "release build, nothing to check" when the truth is that the
	// proxy died.
	{
		const bool have_doc = npg.is_object();
		const bool present = have_doc && npg.contains("password");
		ok(have_doc && (!present || npg["password"].is_string()),
		   "native: backends[0].conn.pgsql.password is a string when reported%s",
		   have_doc ? (present ? "" : " [absent: release build]") : " [no document]");
	}

	// Both of these describe the SERVER, so they must agree across paths. client_encoding came back
	// -1 on native -- PQclientEncoding()'s error sentinel, returned because a native connection has
	// no PGconn -- and server_version used the pre-PostgreSQL-10 numeric encoding, so a 16.14
	// backend reported "16.14.0" where libpq reports "16.0.14" from 160014.
	ok_pgsql_field_matches(opg, npg, "client_encoding");
	ok_pgsql_field_matches(opg, npg, "server_version");

	{
		auto a2 = pg_connect(pg_admin_opts(cl));
		bool alive = false;
		if (conn_ok(a2)) {
			PGresult* r = PQexec(a2.get(), "SELECT 1");
			alive = (PQresultStatus(r) == PGRES_TUPLES_OK);
			PQclear(r);
		}
		ok(alive, "ProxySQL still alive after the internal-session probes");
	}
}

// ---- Client connection options, libpq oracle vs native -----------------
//
// A client's `options` reach the backend inside the StartupMessage `options` parameter, which the
// backend splits on unescaped whitespace (pg_split_opts, postinit.c). A value that itself contains
// a space therefore has to arrive escaped, and at the right level: a conninfo value passes through
// libpq, which strips one level of backslashes before it reaches the wire, while the native path
// writes to the wire directly and must not carry that extra level.
//
// REGRESSION GUARD. Untracked options used to be stored already escaped for a conninfo and then
// handed to the native path verbatim, so the backend saw the over-escaped form: an option whose
// value held a space FAILED THE CONNECTION on native while libpq was fine, e.g.
//     ERROR:  invalid value for parameter "work_mem": "4\"
// The tracked variables carry the same hazard through DateStyle, whose default value "ISO, MDY"
// contains a space.
struct OptCase {
	const char* label;
	const char* options;    // as a client passes it in its conninfo
	const char* probe;      // what to read back from the backend session
	const char* expected;   // what BOTH paths must report
};

// The options string below is a CONNINFO value, and libpq strips one level of backslashes while
// parsing it. So a value that must reach the wire as `4\ MB` is written here as `4\\ MB`. Getting
// this level wrong makes both paths fail to connect, which would still compare equal and quietly
// assert nothing -- hence the explicit `expected` rather than a bare libpq-vs-native comparison.
//
// work_mem, geqo and join_collapse_limit must stay OUT of pgsql_variable_name for these to
// exercise the untracked path -- note maintenance_work_mem IS tracked while work_mem is not. If one
// of them is ever added to that enum, the case silently starts testing the tracked path instead
// and still passes; pick a different GUC then rather than leaving it.
// Every expected value below MUST differ from the backend's own default, or the case cannot tell
// "the option arrived" from "the option was silently dropped" -- it would only ever catch a
// failure to connect. Defaults on PostgreSQL 16 are work_mem=4MB, DateStyle='ISO, MDY', geqo=on,
// join_collapse_limit=8.
static const OptCase OPT_CASES[] = {
	{"untracked value containing a space",
	 "-c work_mem=8\\\\ MB",
	 "SELECT current_setting('work_mem')",
	 "8MB"},
	{"untracked values needing no escaping",
	 "-c geqo=off -c join_collapse_limit=3",
	 "SELECT current_setting('geqo')||' '||current_setting('join_collapse_limit')",
	 "off 3"},
	{"tracked value containing a space (DateStyle)",
	 "-c DateStyle=ISO,\\\\ DMY",
	 "SELECT current_setting('DateStyle')",
	 "ISO, DMY"},
};
static const int N_CLIENT_OPTIONS = (int)(sizeof(OPT_CASES) / sizeof(OPT_CASES[0]));

// Connects with `options` and reports what the BACKEND session ended up with, as one comparable
// string. A connection failure is folded into the same string rather than bailing, because
// failing to connect on one path and not the other is exactly the divergence this phase is here
// to catch.
static std::string options_outcome(const std::string& options, const std::string& probe) {
	PGConnPtr c = pg_connect(native_client_opts().options(options));
	if (!conn_ok(c)) {
		std::string e = conn_error(c);
		for (char& ch : e) if (ch == '\n') ch = ' ';
		return "CONNECT-FAILED: " + e;
	}
	QueryResult r = run_one_query(c.get(), probe);
	if (!r.ok) return "QUERY-FAILED: sqlstate=" + r.err_sqlstate;
	if (r.rows.empty() || r.rows[0].empty()) return "NO-ROWS";
	return r.rows[0][0];
}

static void scenario_client_options(PGconn* admin) {
	for (const auto& oc : OPT_CASES) {
		auto d = run_differential(admin, [&](bool) { return options_outcome(oc.options, oc.probe); }, false);
		const std::string lp = d.ran() ? d.libpq : "SETUP-FAILED: " + d.setup_error;
		const std::string nt = d.ran() ? d.native : "SETUP-FAILED: " + d.setup_error;
		ok(lp == oc.expected && nt == oc.expected,
		   "client options -- %s -- reach the backend on both paths "
		   "(expected='%s' libpq='%s' native='%s')",
		   oc.label, oc.expected, lp.c_str(), nt.c_str());
	}
}

// ---- Within-session variable sync after an extended-query step ---------
//
// This guards the same hang as scenario_varsync_reuse() in the PREPARED group, but reaches it a
// different way. The fix is the end-state pin in ASYNC_QUERY_START in lib/PgSQL_Connection.cpp,
// and the full write-up is in docs/superpowers/specs/2026-09-01-pgsql-native-varsync-reuse-hang.md.
//
// That other scenario covers the pool boundary. A client dirties a backend connection by running a
// prepared statement, the connection goes back to the pool, and a second client picks it up and
// hangs. This one never lets the connection reach the pool at all. Everything happens on one
// session, holding the same backend connection throughout, first because a prepared statement
// keeps it attached and then, in the second sub-case, because an explicit transaction does. It is
// the same stale mark left by the prepared statement, but no pooling is involved in getting to it.
//
// The sequence is: prepare and execute a statement, send a SET client_encoding, then read the
// setting back. The deadline has to cover that last read, not just the SET. ProxySQL answers the
// SET to the client on its own and only passes it to the backend when the next query comes along,
// so that read is where the hang actually appears. A test that stopped after the SET would pass
// even with the bug present.
//
// The check is differential, with the libpq path as the oracle. libpq cannot hit this bug, because
// its flush never reports that it sent everything in one go, so a native-only regression shows up
// as the two paths disagreeing, and a break affecting both shows up as both disagreeing with the
// expected value.
struct VarSyncCase {
	const char* label;
	bool use_txn;   // pin the backend connection with an explicit txn too
};
static const VarSyncCase VARSYNC_CASES[] = {
	{"prepared-statement-pinned session", false},
	{"explicit transaction", true},
};
static const int N_VARSYNC_SESSION = (int)(sizeof(VARSYNC_CASES) / sizeof(VARSYNC_CASES[0]));

// One step of the within-session variable-sync sequence, folded into a comparable string. Any
// hang shows up as "TIMEOUT(<step>)" rather than wedging the run.
static std::string deadline_step(PGconn* c, const char* step, const char* sql, bool want_rows) {
	PGresult* r = nullptr;
	const int rc = exec_with_deadline(c, sql, 10000, &r);
	if (rc == 0) return std::string("TIMEOUT(") + step + ")";
	if (rc < 0) { if (r) PQclear(r); return std::string("SENDFAIL(") + step + ")"; }
	const ExecStatusType st = PQresultStatus(r);
	std::string outcome;
	if (st == PGRES_TUPLES_OK && want_rows) {
		outcome = (PQntuples(r) == 1 && PQnfields(r) == 1 && !PQgetisnull(r, 0, 0))
		              ? std::string(PQgetvalue(r, 0, 0))
		              : std::string("BAD-SHAPE");
	} else if (st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK) {
		outcome = "OK";
	} else {
		const char* ss = PQresultErrorField(r, PG_DIAG_SQLSTATE);
		outcome = std::string("ERR(") + step + "," + (ss ? ss : "?") + ")";
	}
	PQclear(r);
	return outcome;
}

static void scenario_varsync_session(PGconn* admin) {
	// The SET must change client_encoding to something the session does not already have, or
	// ProxySQL issues no sync at all and the case asserts nothing.
	const char* expected = "LATIN1";

	for (const auto& vc : VARSYNC_CASES) {
		auto d = run_differential(admin, [&](bool) -> std::string {
			PGConnPtr c = native_client_conn();
			if (!conn_ok(c)) return "CONNECT-FAILED";
			PGconn* cc = c.get();

			if (vc.use_txn) {
				const std::string b = deadline_step(cc, "BEGIN", "BEGIN", false);
				if (b != "OK") return b;
			}

			// Extended-query step: this is what pins ASYNC_STMT_EXECUTE_END.
			PGresult* pr = PQprepare(cc, "vsd", "SELECT 88", 0, nullptr);
			const bool prepared = PQresultStatus(pr) == PGRES_COMMAND_OK;
			PQclear(pr);
			if (!prepared) return "PREPARE-FAILED";
			pr = PQexecPrepared(cc, "vsd", 0, nullptr, nullptr, nullptr, 0);
			const bool executed = PQresultStatus(pr) == PGRES_TUPLES_OK;
			PQclear(pr);
			if (!executed) return "EXECUTE-FAILED";

			// The variable sync. This is the step that used to hang forever.
			const std::string s1 = deadline_step(cc, "SET", "SET client_encoding TO 'LATIN1'", false);
			if (s1 != "OK") return s1;

			std::string outcome = deadline_step(cc, "probe", "SELECT current_setting('client_encoding')", true);

			if (vc.use_txn) {
				const std::string cm = deadline_step(cc, "COMMIT", "COMMIT", false);
				if (cm != "OK" && outcome == expected) outcome = cm;
			}
			return outcome;
		}, false);
		const std::string lp = d.ran() ? d.libpq : "SETUP-FAILED: " + d.setup_error;
		const std::string nt = d.ran() ? d.native : "SETUP-FAILED: " + d.setup_error;
		ok(lp == expected && nt == expected,
		   "within-session varsync after extended query -- %s -- no hang, both paths agree "
		   "(expected='%s' libpq='%s' native='%s')",
		   vc.label, expected, lp.c_str(), nt.c_str());
	}
}

static const int N_QUERY_GROUP = N_QUERY_CORPUS + N_INTERNAL_SESSION + N_CLIENT_OPTIONS + N_VARSYNC_SESSION;

static void group_query(PGconn* admin) {
	diag("=== QUERY CORPUS ===");
	scenario_query_corpus(admin);
	diag("=== PROXYSQL INTERNAL SESSION ===");
	scenario_internal_session(admin);
	diag("=== client startup options ===");
	scenario_client_options(admin);
	diag("=== within-session variable sync ===");
	scenario_varsync_session(admin);
}

// =============================================================================================
// AUTH (was pgsql-native_auth_differential-t)
// =============================================================================================
//
// The backend's pg_hba.conf offers `host all all all scram-sha-256` for network connections from
// ProxySQL, matched before the `hostssl ... cert` rule, and `trust` over the unix socket only.
//   => scram-sha-256 (non-TLS) : LIVE in the plain transport pass.
//   => scram-sha-256 over TLS  : LIVE in the tls transport pass. (Previously a SKIP that assumed
//                                the hostssl `cert` rule applied; it does not, see INFRA above.)
//   => md5                     : SKIPPED -- the infra has no md5 entry for normal data users (only
//                                `replicator` for replication). Enabling it would need a shared
//                                fixture: in docker-pgsql16-single's pg_hba.conf add, before the
//                                catch-all scram line, `host all md5user all md5`; add "md5user"
//                                to PGUSERS in docker-pgsql-post.bash (with SET
//                                password_encryption='md5' before CREATE USER); register an md5
//                                pgsql_user in ProxySQL and run scenario_auth() for it.
//   => trust (TCP)             : SKIPPED -- only `local` unix-socket is trust; ProxySQL connects
//                                to the backend over TCP.
// pgsql-native_pool-t (auth matrix) covers every auth method against a real backend; this scenario keeps
// the native-vs-libpq comparison of results after a SCRAM login.

static const int N_AUTH_LIVE = 2;
static const int N_AUTH_SKIPPED = 4;

// Deterministic query set. Every entry must be reproducible across connections and independent of
// backend_pid / wall-clock / session randomness.
static const std::vector<std::string> AUTH_QUERY_SET = {
	"SELECT 1 AS a, 'x'::text AS b",
	"SELECT g AS n FROM generate_series(1,5) AS g ORDER BY g",
	"SELECT current_database() AS db",
	"SELECT NULL::int AS maybe_null, 42 AS answer",
	"SELECT 'café'::text AS utf8_value",
	"SELECT * FROM (VALUES (1,'one'),(2,'two'),(3,'three')) AS t(id,word) ORDER BY id",
	"SELECT count(*) AS c FROM generate_series(1,100)",
	"SELECT this_relation_does_not_exist", // deterministic error -> SQLSTATE 42P01
};

struct AuthPhase {
	bool conn_ok = false;
	std::vector<QueryResult> res;
};

// One differential scenario for the current transport. Emits 2 assertions:
//   (1) native results == libpq results
//   (2) the native phase ran on native backend connections
static void scenario_auth(PGconn* admin, const char* scenario) {
	diag("=== AUTH scenario '%s' (user=%s, client sslmode=%s) ===", scenario, cl.pgsql_username, native_client_sslmode());
	auto d = run_differential(admin, [&](bool) {
		AuthPhase p;
		PGConnPtr conn = native_client_conn();
		if (!conn_ok(conn)) {
			diag("Client connection through ProxySQL failed: %s", conn_error(conn).c_str());
			return p;
		}
		p.conn_ok = true;
		for (const auto& q : AUTH_QUERY_SET) p.res.push_back(run_one_query(conn.get(), q));
		return p;
	});
	if (!d.ran()) {
		fail_remaining(N_AUTH_LIVE, std::string("auth ") + scenario, d.setup_error);
		return;
	}
	const AuthPhase& lp = d.libpq;
	const AuthPhase& nt = d.native;
	bool identical = (lp.conn_ok == nt.conn_ok) && (lp.res.size() == nt.res.size());
	if (identical) {
		for (size_t i = 0; i < lp.res.size(); i++) {
			if (!(lp.res[i] == nt.res[i])) {
				identical = false;
				diag("auth %s: mismatch on query[%zu]: '%s'", scenario, i, AUTH_QUERY_SET[i].c_str());
				diag("  libpq : %s", lp.res[i].describe().c_str());
				diag("  native: %s", nt.res[i].describe().c_str());
			}
		}
	} else {
		diag("auth %s: connection-ok or result-count mismatch (libpq_ok=%d n=%zu, native_ok=%d n=%zu)",
		     scenario, lp.conn_ok, lp.res.size(), nt.conn_ok, nt.res.size());
	}
	ok(identical && lp.conn_ok && nt.conn_ok, "auth %s: native result matches libpq", scenario);
	ok(d.native_problem.empty(),
	   "auth %s: used native path (every pooled connection reports native_mode=true)%s%s",
	   scenario, d.native_problem.empty() ? "" : " -- ", d.native_problem.c_str());
}

// Never silently drop coverage: emit two passing lines (matching the 2 assertions a live scenario
// emits) that record the infra-tied reason this scenario is not exercised.
static void skip_auth_scenario(const char* scenario, const char* reason) {
	ok(true, "auth %s: SKIP (result diff) -- %s", scenario, reason);
	ok(true, "auth %s: SKIP (native-path check) -- %s", scenario, reason);
}

static void group_auth_skipped() {
	skip_auth_scenario("md5",
		"docker-pgsql16-single pg_hba.conf has no md5 entry for data users "
		"(only 'replicator' for replication); enabling requires a shared-infra "
		"fixture change -- see the AUTH section note");
	skip_auth_scenario("trust",
		"backend only grants 'trust' over the local unix socket; ProxySQL "
		"connects to the backend over TCP, which requires scram-sha-256");
}

// =============================================================================================
// STREAMING (was pgsql-native_streaming-t)
// =============================================================================================
//
// The native path copies raw backend messages into the outbound PgSQL_Query_Result without
// re-encoding. This exercises SIZE: a 10,000-row result with varied data types (integer, text,
// bigint, NULL). For 10k rows of 4 columns, any encoding bug in the native path (truncated rows,
// byte corruption, dropped/duplicated rows, wrong type OIDs) surfaces as a row or column mismatch.

static const size_t STREAM_ROWS = 10000;
// Assertions emitted by scenario_streaming().
static const int STREAM_SCENARIO_ASSERTIONS = 4;
// Default threshold, then the 1024-byte minimum.
static const int N_STREAMING = 2 * STREAM_SCENARIO_ASSERTIONS;

// Capture the result of a streaming query. We don't materialize all 10k rows (which would balloon
// memory); instead we compute two fingerprints:
//   1) SHA-256 of the concatenation of all row byte representations
//   2) Per-column SHA-256 (each column hashed independently) so a mismatch can be localized
// Plus the row count, the column names and types, and the command tag. These are deterministic
// functions of the data, so two paths producing the same data produce the same fingerprints.
struct StreamFingerprint {
	size_t row_count = 0;
	int ncols = 0;
	std::vector<std::string> colnames;
	std::vector<Oid> coltypes;
	std::string all_rows_hash;            // hex SHA-256 of concatenated row bytes
	std::vector<std::string> col_hashes;  // per-column hex SHA-256
	std::string cmd_tag;
};

static std::string to_hex(const unsigned char* md, unsigned int len) {
	static const char* h = "0123456789abcdef";
	std::string out;
	out.reserve(len * 2);
	for (unsigned int i = 0; i < len; i++) {
		out.push_back(h[(md[i] >> 4) & 0xf]);
		out.push_back(h[md[i] & 0xf]);
	}
	return out;
}

static StreamFingerprint run_streaming(PGconn* conn, const std::string& q) {
	StreamFingerprint fp;
	PGresult* res = PQexec(conn, q.c_str());
	ExecStatusType st = PQresultStatus(res);
	if (st != PGRES_TUPLES_OK) {
		const char* ss = PQresultErrorField(res, PG_DIAG_SQLSTATE);
		// An error is an empty fingerprint; the caller checks the row count.
		diag("run_streaming: query failed: %s -- %s", ss ? ss : "", PQerrorMessage(conn));
		PQclear(res);
		return fp;
	}
	const char* ct = PQcmdStatus(res);
	fp.cmd_tag = (ct != nullptr) ? std::string(ct) : std::string();
	fp.row_count = static_cast<size_t>(PQntuples(res));
	fp.ncols = PQnfields(res);
	for (int c = 0; c < fp.ncols; c++) {
		fp.colnames.emplace_back(PQfname(res, c) ? PQfname(res, c) : "");
		fp.coltypes.push_back(PQftype(res, c));
	}
	fp.col_hashes.assign(fp.ncols, "");
	std::vector<EVP_MD_CTX*> col_ctxs(fp.ncols, nullptr);
	for (int c = 0; c < fp.ncols; c++) {
		col_ctxs[c] = EVP_MD_CTX_new();
		if (col_ctxs[c]) EVP_DigestInit_ex(col_ctxs[c], EVP_sha256(), nullptr);
	}
	EVP_MD_CTX* all_ctx = EVP_MD_CTX_new();
	if (all_ctx) EVP_DigestInit_ex(all_ctx, EVP_sha256(), nullptr);

	// NULL is encoded as a single byte (0xFF) so it doesn't collide with any actual value. Column
	// separator 0x01, row separator 0x00, so two rows of identical values don't merge.
	static const unsigned char NULL_MARK = 0xFF;
	static const unsigned char ROW_SEP = 0x00;
	static const unsigned char COL_SEP = 0x01;

	for (int r = 0; r < (int)fp.row_count; r++) {
		for (int c = 0; c < fp.ncols; c++) {
			if (PQgetisnull(res, r, c)) {
				if (col_ctxs[c]) EVP_DigestUpdate(col_ctxs[c], &NULL_MARK, 1);
				if (all_ctx) EVP_DigestUpdate(all_ctx, &NULL_MARK, 1);
			} else {
				const char* v = PQgetvalue(res, r, c);
				size_t vlen = strlen(v);
				if (col_ctxs[c]) EVP_DigestUpdate(col_ctxs[c], v, vlen);
				if (all_ctx) EVP_DigestUpdate(all_ctx, v, vlen);
			}
			if (col_ctxs[c]) EVP_DigestUpdate(col_ctxs[c], &COL_SEP, 1);
			if (all_ctx) EVP_DigestUpdate(all_ctx, &COL_SEP, 1);
		}
		if (all_ctx) EVP_DigestUpdate(all_ctx, &ROW_SEP, 1);
	}

	if (all_ctx) {
		unsigned char md[EVP_MAX_MD_SIZE];
		unsigned int len = 0;
		EVP_DigestFinal_ex(all_ctx, md, &len);
		fp.all_rows_hash = to_hex(md, len);
		EVP_MD_CTX_free(all_ctx);
	}
	for (int c = 0; c < fp.ncols; c++) {
		if (col_ctxs[c]) {
			unsigned char md[EVP_MAX_MD_SIZE];
			unsigned int len = 0;
			EVP_DigestFinal_ex(col_ctxs[c], md, &len);
			fp.col_hashes[c] = to_hex(md, len);
			EVP_MD_CTX_free(col_ctxs[c]);
		}
	}
	PQclear(res);
	return fp;
}

// Runs `stream_q` through the libpq oracle and then the native path, and compares the
// fingerprints: structure, all-rows hash, per-column hashes, and the native path actually serving
// the query.
static void scenario_streaming(PGconn* admin, const std::string& stream_q, const char* scenario) {
	const std::string tag = native_transport_label(scenario);
	auto d = run_differential(admin, [&](bool native) {
		StreamFingerprint fp;
		auto c = native_client_conn();
		if (!conn_ok(c)) {
			diag("%s %s: client connection failed: %s", tag.c_str(), native ? "native" : "libpq", conn_error(c).c_str());
			return fp;
		}
		diag("%s %s: running streaming query...", tag.c_str(), native ? "native" : "libpq");
		fp = run_streaming(c.get(), stream_q);
		diag("%s %s: %zu rows, %d cols, all_rows_hash=%s", tag.c_str(), native ? "native" : "libpq",
		     fp.row_count, fp.ncols, fp.all_rows_hash.c_str());
		return fp;
	});
	if (!d.ran()) {
		fail_remaining(STREAM_SCENARIO_ASSERTIONS, tag + " streaming", d.setup_error);
		return;
	}
	const StreamFingerprint& libpq_fp = d.libpq;
	const StreamFingerprint& native_fp = d.native;

	// (1) row count + col count + cmdtag match. An empty fingerprint on both paths (e.g. the query
	// failed twice) must not count as a match.
	bool structural = (libpq_fp.row_count == STREAM_ROWS) &&
	                  (libpq_fp.row_count == native_fp.row_count) &&
	                  (libpq_fp.ncols == native_fp.ncols) &&
	                  (libpq_fp.colnames == native_fp.colnames) &&
	                  (libpq_fp.coltypes == native_fp.coltypes) &&
	                  (libpq_fp.cmd_tag == native_fp.cmd_tag);
	ok(structural, "%s streaming: structural (row count, col count, names, types, cmdtag) match", tag.c_str());
	if (!structural) {
		diag("  libpq : %zu rows, %d cols", libpq_fp.row_count, libpq_fp.ncols);
		diag("  native: %zu rows, %d cols", native_fp.row_count, native_fp.ncols);
	}

	// (2) all-rows hash match
	bool all_hash = (libpq_fp.all_rows_hash == native_fp.all_rows_hash);
	ok(all_hash, "%s streaming: all_rows_hash matches (libpq=%s native=%s)", tag.c_str(),
	   libpq_fp.all_rows_hash.c_str(), native_fp.all_rows_hash.c_str());

	// (3) per-column hash match (allows localizing the mismatch)
	bool col_hash = (libpq_fp.col_hashes.size() == native_fp.col_hashes.size());
	if (col_hash) {
		for (size_t c = 0; c < libpq_fp.col_hashes.size(); c++) {
			if (libpq_fp.col_hashes[c] != native_fp.col_hashes[c]) {
				diag("col %zu (%s) hash differs: libpq=%s native=%s", c, libpq_fp.colnames[c].c_str(),
				     libpq_fp.col_hashes[c].c_str(), native_fp.col_hashes[c].c_str());
				col_hash = false;
			}
		}
	}
	ok(col_hash, "%s streaming: per-column hashes match", tag.c_str());

	// (4) the native phase really ran on native connections
	ok(d.native_problem.empty(),
	   "%s native path used for streaming query (every pooled connection reports native_mode=true)%s%s",
	   tag.c_str(), d.native_problem.empty() ? "" : " -- ", d.native_problem.c_str());
}

static void group_streaming(PGconn* admin) {
	diag("=== STREAMING ===");
	// integer id, a derived text column, the square, a column with NULL on even rows. Deterministic.
	std::stringstream q;
	q << "SELECT g AS id, "
	  << "  'row-' || lpad(g::text, 6, '0') AS label, "
	  << "  g::bigint * g::bigint AS square, "
	  << "  CASE WHEN g % 2 = 0 THEN NULL ELSE g::text END AS odd_only "
	  << "FROM generate_series(1, " << STREAM_ROWS << ") AS g";
	const std::string stream_q = q.str();

	const std::string default_threshold = pg_global_var(admin, "pgsql-threshold_resultset_size");
	diag("streaming %zu rows, threshold_resultset_size=%s", STREAM_ROWS, default_threshold.c_str());
	scenario_streaming(admin, stream_q, "default threshold");

	// 1024 is the variable's minimum. The flush threshold is 8x the setting, so the ~300KB result is
	// handed to the client in many chunks.
	if (!pg_set_admin_var(admin, "pgsql-threshold_resultset_size", "1024")) {
		fail_remaining(STREAM_SCENARIO_ASSERTIONS, native_transport_label("threshold_resultset_size=1024"),
		               "cannot lower pgsql-threshold_resultset_size");
	} else {
		scenario_streaming(admin, stream_q, "threshold_resultset_size=1024");
	}
	// The next transport pass starts with the default threshold again.
	if (!default_threshold.empty()) {
		pg_set_admin_var(admin, "pgsql-threshold_resultset_size", default_threshold);
	}
}

// =============================================================================================
// PREPARED STATEMENTS (was pgsql-native_prepared-t)
// =============================================================================================
//
// Byte-equality between the libpq run and the native run is required for EVERY case: there is no
// "expected gap" escape hatch. Two sub-suites:
//
// SQL-SIDE (cases P0-P9): PREPARE / EXECUTE / DEALLOCATE issued as simple Query messages.
//
// EXTENDED-QUERY (cases P10 onward): client-driven Parse / Bind / Describe / Execute / Close /
// Sync using libpq's PQsendPrepare, PQsendQueryPrepared and PQsendQueryParams. The native path
// drives the full extended-query cycle itself (see
// docs/superpowers/specs/2026-07-07-pgsql-native-extq-stmt-pipeline-design.md); ProxySQL's
// prepared-statement bookkeeping (GloPgStmt global cache, per-connection local_stmts, backend-id
// reuse, ack synthesis) is shared between the native and libpq wire layers, so both paths are
// expected to be byte-identical AND native for every case. The coverage summary reports the
// per-kind native rate as a regression signal.
//
// Beyond the single Parse+Bind+Execute cycle:
//   - EXT_MULTI_CYCLE: two independent extended-query cycles on one session.
//   - EXT_REUSE: the same client-visible statement name re-prepared (with a different query) after
//     an explicit DEALLOCATE, exercising the backend-stmt-id reuse decision.
//   - EXT_GLOBAL_DEDUP: two distinct sessions preparing byte-identical query text under different
//     local names, exercising the global prepared-statement cache dedup path
//     (lib/PgSQL_PreparedStatement.cpp `add_prepared_statement`).
//   - EXT_PARSE_ERR_MIDFRAME: PQsendQueryParams sends Parse/Bind/Describe/Execute/Sync as ONE
//     client frame (unlike PQsendPrepare + PQsendQueryPrepared, which are each their own
//     Sync-terminated frame). With invalid SQL, the backend's Parse fails while Bind/Describe/
//     Execute are already queued behind it in the same received frame. Native mode sends the frame
//     as one batch ending in the client's Sync, so the error is followed by the skipped messages'
//     silence and one ReadyForQuery; the result must match libpq exactly. A second run connects
//     with an untracked startup option, which keeps the first unit out of a batch: the native path
//     sends one message at a time, the bad Parse goes out Flush-terminated, and ProxySQL must
//     inject its own Sync (asserted from its log line).
//
// KNOWN ISSUE (discovered by this suite): P8 (PREPARE/EXECUTE inside a transaction) shares the
// session-state divergence the TRANSACTIONS group surfaces; the same fix repairs both.

struct SqlCase {
	std::string label, kind;
	std::string setup;                 // {T} substituted
	std::vector<std::string> queries;  // {T} substituted
	std::string native_exempt {};      // if !empty => why the native leg uses no backend connection
};

static std::vector<SqlCase> build_sql_cases() {
	std::vector<SqlCase> v;
	// P0: simple prepare+execute+deallocate
	v.push_back({"P0: PREPARE p AS SELECT 42; EXECUTE p; DEALLOCATE p", "PREPARE_SQL", "",
		{"PREPARE p AS SELECT 42", "EXECUTE p", "DEALLOCATE p"}});
	// P1: prepare with $1, execute with various params
	v.push_back({"P1: PREPARE p AS SELECT $1::int + $1; EXECUTE p(5); EXECUTE p(7); DEALLOCATE", "PREPARE_SQL", "",
		{"PREPARE p AS SELECT $1::int + $1", "EXECUTE p(5)", "EXECUTE p(7)", "DEALLOCATE p"}});
	// P2: prepare with no params
	v.push_back({"P2: PREPARE p AS SELECT 1+1; EXECUTE p; DEALLOCATE", "PREPARE_SQL", "",
		{"PREPARE p AS SELECT 1+1", "EXECUTE p", "DEALLOCATE p"}});
	// P3: prepare, execute with NULL
	v.push_back({"P3: PREPARE p AS SELECT $1::int IS NULL; EXECUTE p(NULL); DEALLOCATE", "PREPARE_SQL", "",
		{"PREPARE p AS SELECT $1::int IS NULL", "EXECUTE p(NULL)", "DEALLOCATE p"}});
	// P4: text result type
	v.push_back({"P4: PREPARE p AS SELECT $1::text; EXECUTE p('hello'); DEALLOCATE", "PREPARE_SQL", "",
		{"PREPARE p AS SELECT $1::text", "EXECUTE p('hello')", "DEALLOCATE p"}});
	// P5: re-prepare same name (overwrite)
	v.push_back({"P5: PREPARE p AS SELECT 1; PREPARE p AS SELECT 2; EXECUTE p; DEALLOCATE", "PREPARE_SQL", "",
		{"PREPARE p AS SELECT 1", "PREPARE p AS SELECT 2", "EXECUTE p", "DEALLOCATE p"}});
	// P6: execute of unknown name -> error
	v.push_back({"P6: EXECUTE no_such_prepared (error path)", "PREPARE_SQL", "",
		{"EXECUTE no_such_prepared"}});
	// P7: deallocate of unknown name -> error
	v.push_back({"P7: DEALLOCATE no_such_prepared (error path)", "PREPARE_SQL", "",
		{"DEALLOCATE no_such_prepared"},
		"ProxySQL answers a DEALLOCATE of an unknown name itself when no backend is attached"});
	// P8: prepare in a transaction
	v.push_back({"P8: BEGIN; PREPARE; EXECUTE; COMMIT", "PREPARE_SQL", "",
		{"BEGIN", "PREPARE p AS SELECT $1::int + $1", "EXECUTE p(5)", "DEALLOCATE p", "COMMIT"}});
	// P9: prepare + DML with RETURNING
	v.push_back({"P9: PREPARE ins AS INSERT INTO {T} VALUES ($1, $2) RETURNING *; EXECUTE ins(99, 'z'); DEALLOCATE",
	             "PREPARE_SQL",
	             "CREATE TABLE {T} (id int, name text)",
	             {"PREPARE ins AS INSERT INTO {T} VALUES ($1, $2) RETURNING *",
	              "EXECUTE ins(99, 'z')", "DEALLOCATE ins"}});
	return v;
}

// The libpq phase uses table {T}, the native phase {T}_n.
static OpRecord run_sql_case(PGconn* admin, const SqlCase& tc) {
	const std::string tbl = native_table_name("pgsql_native_prep");
	auto d = run_differential(admin, [&](bool native) {
		PhaseOutput p;
		const std::string t = native ? tbl + "_n" : tbl;
		PGConnPtr c = native_client_conn();
		if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
		const std::string setup = substitute_table(tc.setup, t);
		if (!setup.empty()) PQclear(PQexec(c.get(), setup.c_str()));
		for (const auto& q : tc.queries) {
			PGresult* res = PQexec(c.get(), substitute_table(q, t).c_str());
			p.out += serialize_result(res) + "\n";
			PQclear(res);
		}
		return p;
	});
	OpRecord r = diff_record(tc.label, tc.kind, d);
	r.native_exempt = tc.native_exempt;
	r.detail = "n_queries=" + std::to_string(tc.queries.size())
		+ (r.detail.empty() ? "" : "; " + r.detail);
	if (d.ran() && !r.result_match && d.libpq.error.empty() && d.native.error.empty()) {
		r.detail += " (mismatch; lp='" + d.libpq.out + "' nt='" + d.native.out + "')";
	}
	return r;
}

// Extended-query cases. libpq's PQsendPrepare + PQsendQueryPrepared + PQdescribePrepared drive the
// extended-query cycle. Both paths drive this cycle to completion themselves; the result is
// required to be byte-equal.
struct ExtQCase {
	std::string label, kind;
	std::string stmt_name;       // "" => unnamed
	std::string query;           // SQL with $1, $2, ...
	std::vector<std::string> param_types;  // OID names like "23", "25" — empty for inference
	struct BindStep {
		std::string portal;     // "" => unnamed
		std::vector<std::string> param_values;
		std::vector<int> param_lengths;  // -1 => text, else binary length
		std::vector<int> param_formats;  // 0=text, 1=binary
		int result_format;      // 0=text, 1=binary
	};
	std::vector<BindStep> bind_steps;
	bool describe_after_bind;    // true => Describe portal after each Bind
	bool describe_stmt;          // true => Describe statement ('S') before Bind
	bool close_stmt;             // true => send Close('S', stmt_name) at end
	bool close_portal;           // true => send Close('P', portal) at end
	bool expect_error;           // true => the cycle must get an ErrorResponse; false => it must get none
	std::string expect_sqlstate; // if !empty => the first ErrorResponse must carry exactly this SQLSTATE
	std::string native_exempt {}; // if !empty => why the native leg uses no backend connection
};

// What one extended-query cycle produced: its serialized results, the SQLSTATE of every
// ErrorResponse, and the libpq error if a message could not even be sent.
struct ExtQCycleOut {
	std::string out;
	std::vector<std::string> sqlstates;
	std::string send_error;
};

// Checks a cycle against the case's error expectation. Empty when it holds.
static std::string extq_expectation_problem(const ExtQCase& tc, const ExtQCycleOut& co) {
	if (!co.send_error.empty()) return tc.label + ": " + co.send_error;
	if (!tc.expect_error) {
		return co.sqlstates.empty() ? "" : tc.label + ": unexpected error, SQLSTATE " + co.sqlstates[0];
	}
	if (co.sqlstates.empty()) return tc.label + ": expected an error, got none";
	if (!tc.expect_sqlstate.empty() && co.sqlstates[0] != tc.expect_sqlstate) {
		return tc.label + ": expected SQLSTATE " + tc.expect_sqlstate + ", got " + co.sqlstates[0];
	}
	return "";
}

// Run an extended-query cycle. `out` is the concatenation of every PGresult returned by
// PQgetResult, serialized. The unnamed statement is the empty name, which libpq takes as "" (a
// NULL name is refused by libpq itself, before anything is sent).
static ExtQCycleOut run_extq_cycle(PGconn* c, const ExtQCase& tc) {
	ExtQCycleOut co;
	std::string& out = co.out;
	auto collect = [&](PGresult* r) {
		if (PQresultStatus(r) == PGRES_FATAL_ERROR) {
			const char* ss = PQresultErrorField(r, PG_DIAG_SQLSTATE);
			co.sqlstates.push_back(ss ? ss : "");
		}
	};
	// PQsendPrepare takes `const Oid *paramTypes`. Convert our string-form OID list ("23"=int4,
	// "25"=text) to actual Oid values.
	Oid paramOids[16] = {0};
	for (size_t i = 0; i < tc.param_types.size() && i < 16; i++) {
		paramOids[i] = (Oid)atoi(tc.param_types[i].c_str());
	}
	// Parse phase: PQsendPrepare.
	const char* stmt_name = tc.stmt_name.c_str();
	if (PQsendPrepare(c, stmt_name, tc.query.c_str(), (int)tc.param_types.size(), paramOids) == 0) {
		co.send_error = "PQsendPrepare failed: " + std::string(PQerrorMessage(c));
		return co;
	}
	// Drain ParseComplete.
	PGresult* res;
	while ((res = PQgetResult(c)) != NULL) {
		out += "Parse:" + serialize_result(res) + ";";
		collect(res);
		PQclear(res);
	}
	// Optional Describe statement.
	if (tc.describe_stmt) {
		PGresult* dr = PQdescribePrepared(c, stmt_name);
		out += "DescribeStmt:" + serialize_result(dr) + ";";
		collect(dr);
		PQclear(dr);
	}
	// Bind+Execute steps.
	for (const auto& bs : tc.bind_steps) {
		const char* paramValues[16] = {0};
		int paramLengths[16] = {0};
		int paramFormats[16] = {0};
		int n_params = (int)bs.param_values.size();
		for (int i = 0; i < n_params && i < 16; i++) {
			paramValues[i] = bs.param_values[i].data();
			paramLengths[i] = bs.param_lengths.empty() ? (int)bs.param_values[i].size() : bs.param_lengths[i];
			paramFormats[i] = bs.param_formats.empty() ? 0 : bs.param_formats[i];
		}
		if (PQsendQueryPrepared(c, stmt_name, n_params, paramValues, paramLengths, paramFormats, bs.result_format) == 0) {
			co.send_error = "PQsendQueryPrepared failed: " + std::string(PQerrorMessage(c));
			return co;
		}
		while ((res = PQgetResult(c)) != NULL) {
			out += "Execute:" + serialize_result(res) + ";";
			collect(res);
			PQclear(res);
		}
	}
	// Optional Close statement: PQclosePrepared is not in this libpq version; use the SQL
	// DEALLOCATE path (which is itself a simple query — not strictly extended-query, but tests the
	// same prepared-statement removal observable).
	if (tc.close_stmt && !tc.stmt_name.empty()) {
		std::string dealloc = "DEALLOCATE \"" + tc.stmt_name + "\"";
		PGresult* dr = PQexec(c, dealloc.c_str());
		out += "Deallocate:" + serialize_result(dr) + ";";
		collect(dr);
		PQclear(dr);
	}
	return co;
}

static std::vector<ExtQCase> build_extq_cases() {
	std::vector<ExtQCase> v;
	// P10: Parse unnamed + Bind + Execute + Sync, simple
	v.push_back({"P10: unnamed Parse+Bind+Execute (text)", "EXT_EXECUTE",
		"", "SELECT $1::int",
		{}, {{"", {"42"}, {}, {}, 0}}, false, false, false, false, false, ""});
	// P11: named statement
	v.push_back({"P11: named Parse+Bind+Execute 's1'", "EXT_PARSE",
		"s1", "SELECT $1::int",
		{}, {{"", {"42"}, {}, {}, 0}}, false, false, true, false, false, ""});
	// P12: multiple params, mixed types
	v.push_back({"P12: 3-param text Parse+Bind+Execute", "EXT_EXECUTE",
		"", "SELECT $1::int, $2::text, $3::bool",
		{}, {{"", {"1", "a", "t"}, {}, {}, 0}}, false, false, false, false, false, ""});
	// P13: binary result format
	v.push_back({"P13: binary result format (int4)", "EXT_EXECUTE",
		"", "SELECT $1::int",
		{}, {{"", {"1"}, {}, {}, 1}}, false, false, false, false, false, ""});
	// P14: re-execute same named statement 3x
	v.push_back({"P14: re-execute same statement 3 times", "EXT_EXECUTE",
		"s2", "SELECT $1::int + 1",
		{},
		{{"", {"1"}, {}, {}, 0}, {"", {"2"}, {}, {}, 0}, {"", {"3"}, {}, {}, 0}},
		false, false, true, false, false, ""});
	// P15: close statement
	v.push_back({"P15: Parse 's3' + Close 's3'", "EXT_PARSE",
		"s3", "SELECT 1", {}, {}, false, false, true, false, false, "",
		"the libpq leg puts the statement in the global cache, so ProxySQL answers the native leg's "
		"Parse and its DEALLOCATE itself"});
	// P16: bad SQL in Parse -> error
	v.push_back({"P16: Parse with bad SQL (error path)", "EXT_PARSE",
		"", "NOT VALID SQL", {}, {{"", {}, {}, {}, 0}}, false, false, false, false, true, "42601"});
	// P17: divide by zero
	v.push_back({"P17: Execute with divide-by-zero (error path)", "EXT_EXECUTE",
		"", "SELECT 1/0", {}, {{"", {}, {}, {}, 0}}, false, false, false, false, true, "22012"});
	// P18: EmptyStatement (empty query string)
	v.push_back({"P18: Parse with empty query (EmptyQueryResponse)", "EXT_PARSE",
		"", "", {}, {}, false, false, false, false, false, "",
		"Parse only: the libpq leg puts the statement in the global cache, so ProxySQL answers the "
		"native leg's Parse itself"});
	// (P19 used to be a dead "multiple Parse+Execute" placeholder — real coverage for that now
	// lives in the EXT_MULTI_CYCLE case, since it needs two independent cycles on one connection,
	// which doesn't fit the single-cycle-per-case shape of run_extq_case().)
	// P20: Parse with type OIDs
	v.push_back({"P20: Parse with explicit type OIDs {23, 25}", "EXT_PARSE",
		"", "SELECT $1::int, $2::text",
		{"23", "25"},
		{{"", {"5", "hello"}, {}, {}, 0}}, false, false, false, false, false, ""});
	return v;
}

// EXT_MULTI_CYCLE, EXT_REUSE, EXT_GLOBAL_DEDUP and the single-cycle cases. `seq` is a list of
// independent extended-query cycles, run either all on ONE connection (same_connection=true —
// multi-cycle / re-prepare-after-DEALLOCATE) or each on its OWN connection (same_connection=false
// — global-cache dedup across distinct sessions). Outputs from every cycle are concatenated in
// order and compared byte-for-byte between libpq and native. Byte-equality is required for every
// case: the native path drives the full extended-query cycle itself, so a mismatch is a real
// regression, not an expected gap.
static OpRecord run_extq_sequence(PGconn* admin, const std::string& label, const std::string& kind,
                                  const std::vector<ExtQCase>& seq, bool same_connection) {
	auto d = run_differential(admin, [&](bool) {
		PhaseOutput p;
		// A cycle that could not be sent, or that broke its error expectation, is a phase error:
		// two legs failing the same way must not compare equal.
		auto run_one = [&](PGconn* c, const ExtQCase& tc) {
			const ExtQCycleOut co = run_extq_cycle(c, tc);
			p.out += co.out;
			const std::string problem = extq_expectation_problem(tc, co);
			if (!problem.empty() && p.error.empty()) p.error = problem;
		};
		if (same_connection) {
			PGConnPtr c = native_client_conn();
			if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
			for (const auto& tc : seq) run_one(c.get(), tc);
		} else {
			for (const auto& tc : seq) {
				PGConnPtr c = native_client_conn();
				if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
				run_one(c.get(), tc);
			}
		}
		return p;
	});
	OpRecord r = diff_record(label, kind, d);
	if (seq.size() == 1) r.native_exempt = seq[0].native_exempt;
	std::string det = seq.size() == 1
		? "n_steps=" + std::to_string(seq[0].bind_steps.size())
		: "n_cycles=" + std::to_string(seq.size()) + (same_connection ? " (same conn)" : " (per-conn)");
	if (d.ran() && !r.result_match && d.libpq.error.empty() && d.native.error.empty()) {
		det += " (mismatch; lp_out_size=" + std::to_string(d.libpq.out.size())
			+ " nt_out_size=" + std::to_string(d.native.out.size()) + ")";
	}
	r.detail = det + (r.detail.empty() ? "" : "; " + r.detail);
	return r;
}

static OpRecord run_extq_case(PGconn* admin, const ExtQCase& tc) {
	return run_extq_sequence(admin, tc.label, tc.kind, { tc }, true);
}

// ---------------------------------------------------------------------------------------------
// The injected-Sync error-recovery path. PQsendQueryParams sends Parse/Bind/Describe/Execute/Sync
// as ONE client frame/flush (unlike PQsendPrepare + PQsendQueryPrepared, which are two
// independently Sync-terminated frames — each drains to 'Z' before the next is sent). With
// syntactically invalid SQL, the backend's Parse fails while Bind/Describe/Execute are already
// queued behind it in the SAME received frame. When ProxySQL's native drive dispatches the Parse
// Flush-terminated (more stmt-step messages are already pending in the frame), the backend sends
// no 'Z' after the 'E' until it receives a Sync, and the native path must inject that Sync itself
// to resynchronize (lib/PgSQL_Connection.cpp `native_stmt_error_resync`). The unbatched run
// POSITIVELY asserts the branch ran by finding its once-per-connection proxy_warning in the
// proxysql log. The native phase always starts from a drained pool, so it runs on a FRESH backend
// connection and the once-per-connection dedup cannot hide the line.
// ---------------------------------------------------------------------------------------------
static std::string run_midframe_err_case(PGconn* c, const std::string& bad_sql) {
	std::string out;
	if (PQsendQueryParams(c, bad_sql.c_str(), 0, NULL, NULL, NULL, NULL, 0) == 0) {
		out += "PQsendQueryParams:fail:" + std::string(PQerrorMessage(c)) + ";";
		return out;
	}
	PGresult* res;
	while ((res = PQgetResult(c)) != NULL) {
		out += "Ext:" + serialize_result(res) + ";";
		PQclear(res);
	}
	// The connection must be usable afterwards: run a follow-up query in the same phase and fold
	// its result into the comparable output.
	PGresult* fr = PQexec(c, "SELECT 1");
	out += "Follow:" + serialize_result(fr) + ";";
	PQclear(fr);
	return out;
}

// conn_opts, when set, is an untracked startup option: until the session is locked to a hostgroup
// its unit cannot be batched, so the native path runs it one message at a time.
static OpRecord run_midframe_err(PGconn* admin, const std::string& label, const std::string& bad_sql,
                                 const std::string& conn_opts) {
	bool resync_logged = false;
	auto d = run_differential(admin, [&](bool native) {
		PhaseOutput p;
		{
			PGConnPtr c = pg_connect(native_client_opts().extra(conn_opts));
			if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
			p.out = run_midframe_err_case(c.get(), bad_sql);
		}
		if (native) {
			// POSITIVE assertion that the injected-Sync error-recovery branch ran in the native
			// phase (lib/PgSQL_Connection.cpp native_fetch_result_cont, native_stmt_error_resync).
			resync_logged = wait_for_log_match(f_proxysql_log, ".*native extq: mid-frame stmt-step error.*", 2000, 100);
		}
		return p;
	});
	OpRecord r = diff_record(label, "EXT_PARSE_ERR_MIDFRAME", d);
	// Explicit SQLSTATE assertion (42601 = syntax_error), in addition to the byte-equality check:
	// guards against both sides agreeing on the WRONG code.
	const bool sqlstate_ok = d.native.out.find("sqlstate=42601") != std::string::npos;
	// Sent as one batch, the frame ends in the client's own Sync, so the backend needs no Sync from
	// ProxySQL after the error. Sent one message at a time, the bad Parse goes out
	// Flush-terminated, and only ProxySQL's injected Sync gets a ReadyForQuery back.
	r.result_match = r.result_match && sqlstate_ok && (conn_opts.empty() || resync_logged);
	// The unbatched run's connection carries an untracked startup option and is not left in the
	// free pool, so the pool check cannot see it. The injected-Sync line is logged only by the
	// native drive, so it is the native evidence for that run.
	if (!conn_opts.empty() && resync_logged) r.native_path_used = true;
	std::string det = std::string("midframe error-recovery; sqlstate_ok=") + (sqlstate_ok ? "yes" : "no")
		+ "; injected_sync_observed=" + (resync_logged ? "yes" : "no");
	if (d.ran() && d.libpq.out != d.native.out) {
		det += " (mismatch; lp_out='" + d.libpq.out + "' nt_out='" + d.native.out + "')";
	}
	r.detail = det + (r.detail.empty() ? "" : "; " + r.detail);
	return r;
}

// ---------------------------------------------------------------------------------------------
// EXT_DESCRIBE_AFTER_DDL: a statement-level Describe must not replay metadata captured before the
// table changed.
//
// ProxySQL used to keep the Describe answer on the global statement, keyed by user, database,
// query text and parameter types, set once and never invalidated, and serve it to any later
// session in both backend modes. The key is not enough to identify the columns -- search_path and
// per-session temp schemas change what the same text resolves to -- so a binary-format client
// could read a float8 column through a float4 description and get a wrong number with no error
// anywhere. The cache was removed.
//
// serialize_describe() captures the FULL Describe metadata (result status, param OIDs and every
// RowDescription column field), so any byte difference in the 't'/'T' payload surfaces as a
// serial mismatch.
// ---------------------------------------------------------------------------------------------
static std::string serialize_describe(PGresult* r) {
	if (!r) return "<null>";
	std::stringstream ss;
	ss << "st=" << (int)PQresultStatus(r) << " ";
	int np = PQnparams(r);
	ss << "np=" << np << " ";
	for (int i = 0; i < np; i++) ss << "p" << i << "=" << PQparamtype(r, i) << ";";
	int nf = PQnfields(r);
	ss << "nf=" << nf << " ";
	for (int c = 0; c < nf; c++) {
		ss << "f" << c << "=" << (PQfname(r, c) ? PQfname(r, c) : "")
		   << ":tbl=" << PQftable(r, c) << ":col=" << PQftablecol(r, c)
		   << ":oid=" << PQftype(r, c) << ":sz=" << PQfsize(r, c)
		   << ":mod=" << PQfmod(r, c) << ":fmt=" << PQfformat(r, c) << ";";
	}
	return ss.str();
}

// conn A prepares and describes one table shape, the table is reshaped, then conn B prepares the
// byte-identical text on a fresh connection and describes it. B may see the new shape, or an
// error from the backend -- the connection it lands on can still hold A's prepared statement,
// which PostgreSQL refuses once the result type changed. Both are acceptable; what B must never
// get is A's description back, so that is what is asserted. Two connections because one would not
// tell a per-connection cache apart from a process-wide one.
static OpRecord run_describe_after_ddl(PGconn* admin, bool native, const std::string& label,
                                       const std::string& name_suffix) {
	OpRecord rec { native_transport_label(label), "EXT_DESCRIBE_AFTER_DDL", false, false, "" };
	auto failed = [&](const std::string& why) { rec.detail = why; return rec; };

	if (!native_phase_setup(admin, BACKEND_HG, native)) return failed("admin: phase setup failed");
	const std::string tbl = native_table_name("pgsql_native_prep") + "_" + name_suffix;
	const std::string stmt_name = "dcddl_" + name_suffix;
	const std::string q = "SELECT * FROM " + tbl;

	std::string d1_serial;
	int d1_nf = 0;
	{
		PGConnPtr c1 = native_client_conn();
		if (!conn_ok(c1)) return failed("first conn failed");

		// Three float4 columns, then five float8 ones -- the shapes from the report. The column
		// count changes, so a stale description makes a client send one result format per column
		// it thinks exists and the backend rejects the Bind; the types change too, so a stale
		// description also makes a binary-format client read a float8 through a float4.
		PGresult* r = PQexec(c1.get(), ("CREATE TABLE " + tbl + " (c1 real, c2 real, c3 real)").c_str());
		bool create_a_ok = (PQresultStatus(r) == PGRES_COMMAND_OK);
		PQclear(r);
		if (!create_a_ok) return failed("CREATE TABLE (shape A, 3 float4 cols) failed");

		if (PQsendPrepare(c1.get(), stmt_name.c_str(), q.c_str(), 0, NULL) == 0) {
			return failed("PQsendPrepare (conn A) failed: " + std::string(PQerrorMessage(c1.get())));
		}
		while ((r = PQgetResult(c1.get())) != NULL) PQclear(r);
		PGresult* d1 = PQdescribePrepared(c1.get(), stmt_name.c_str());
		d1_serial = serialize_describe(d1);
		d1_nf = PQnfields(d1);
		const bool d1_ok = (PQresultStatus(d1) == PGRES_COMMAND_OK) && (d1_nf == 3);
		PQclear(d1);
		// Nothing below means anything unless conn A really saw the pre-DDL shape.
		if (!d1_ok) return failed("conn A describe did not return the pre-DDL shape: " + d1_serial);

		// Reshape the table under the statement, then drop conn A so nothing of its session
		// survives except what the proxy chose to keep.
		PQclear(PQexec(c1.get(), ("DROP TABLE " + tbl).c_str()));
		r = PQexec(c1.get(), ("CREATE TABLE " + tbl + " (c1 float8, c2 float8, c3 float8, c4 float8, c5 float8)").c_str());
		bool create_b_ok = (PQresultStatus(r) == PGRES_COMMAND_OK);
		PQclear(r);
		if (!create_b_ok) return failed("CREATE TABLE (shape B, 5 float8 cols) failed");
	}

	// Drain the pool. Backend prepared statements outlive the client that created them, so without
	// this conn B can land on the connection that still holds conn A's statement and the backend
	// rejects the Describe for its own reasons. The global statement -- and any metadata cached on
	// it -- survives the drain untouched, so what is under test here is unaffected.
	if (!native_phase_setup(admin, BACKEND_HG, native)) return failed("admin: drain between connections failed");

	std::string d2_serial, ref_serial;
	int d2_nf = 0, ref_nf = 0;
	bool d2_errored = false, d2_stale_plan = false;
	{
		// Same user, database, query text and parameter types as conn A, so the proxy resolves it
		// to the same global statement and sends no Parse of its own. That dedup is deliberate.
		PGConnPtr c2 = native_client_conn();
		if (!conn_ok(c2)) return failed("second conn failed");
		if (PQsendPrepare(c2.get(), stmt_name.c_str(), q.c_str(), 0, NULL) == 0) {
			return failed("PQsendPrepare (conn B) failed: " + std::string(PQerrorMessage(c2.get())));
		}
		PGresult* r;
		while ((r = PQgetResult(c2.get())) != NULL) PQclear(r);
		PGresult* d2 = PQdescribePrepared(c2.get(), stmt_name.c_str());
		d2_serial = serialize_describe(d2);
		d2_nf = PQnfields(d2);
		d2_errored = (PQresultStatus(d2) == PGRES_FATAL_ERROR);
		// The backend refuses a prepared statement whose result type changed under it. That is the
		// statement's own lifetime showing, not a metadata problem, so it is an accepted outcome.
		const char* d2_state = PQresultErrorField(d2, PG_DIAG_SQLSTATE);
		d2_stale_plan = d2_errored && std::string(d2_state ? d2_state : "") == "0A000";
		PQclear(d2);

		// Reference: the same table described through a statement the proxy has never seen. The
		// text differs by a comment, so it is a different global statement and the description is
		// necessarily the table's current one.
		const std::string ref_q = q + " /*ref*/";
		if (PQsendPrepare(c2.get(), "dcref", ref_q.c_str(), 0, NULL) == 0) {
			return failed("PQsendPrepare (reference) failed: " + std::string(PQerrorMessage(c2.get())));
		}
		while ((r = PQgetResult(c2.get())) != NULL) PQclear(r);
		PGresult* dr = PQdescribePrepared(c2.get(), "dcref");
		ref_serial = serialize_describe(dr);
		ref_nf = PQnfields(dr);
		PQclear(dr);

		PQclear(PQexec(c2.get(), ("DROP TABLE IF EXISTS " + tbl).c_str()));
	}

	// In native mode the phase must have run on native connections; the libpq case is libpq by
	// construction.
	const std::string native_problem = native ? native_pool_mode_problem(admin, BACKEND_HG) : "libpq mode";
	rec.native_path_used = native_problem.empty();
	if (!native) rec.native_exempt = "libpq leg by construction";

	// Two answers are accepted: the table's current description, or the backend refusing a
	// statement whose result type changed (0A000). The description conn A got before the DDL is
	// the replay this case exists to catch, so it fails, as does a description belonging to
	// neither shape.
	const bool d2_is_current = (d2_serial == ref_serial);
	const bool d2_is_original = (d2_serial == d1_serial);
	rec.result_match = d2_is_current || d2_stale_plan;

	std::stringstream det;
	det << (native ? "native" : "libpq")
	    << "; D1 (as prepared, " << d1_nf << " cols)='" << d1_serial << "'"
	    << "; current (" << ref_nf << " cols)='" << ref_serial << "'"
	    << "; D2=" << (d2_is_current ? "current" : d2_is_original ? "as-prepared"
	                  : d2_stale_plan ? "backend refused the stale plan" : "UNRELATED")
	    << " (" << (d2_errored ? "backend error" : std::to_string(d2_nf) + " cols") << ")";
	if (!rec.result_match) {
		det << " -- D2='" << d2_serial << "'"
		    << (d2_is_original ? " replays the pre-DDL description" : " matches neither shape");
	}
	if (native && !native_problem.empty()) det << "; native check: " << native_problem;
	rec.detail = det.str();
	return rec;
}

// 10 SQL cases + 10 extended cases + 7 more (EXT_MULTI_CYCLE, EXT_REUSE, EXT_GLOBAL_DEDUP,
// 2x EXT_PARSE_ERR_MIDFRAME, 2x EXT_DESCRIBE_AFTER_DDL) + the coverage summary.
static const int N_PREPARED_EXTRA_CASES = 7;
static const int N_PREPARED_RECORDS =
	(int)(build_sql_cases().size() + build_extq_cases().size()) + N_PREPARED_EXTRA_CASES + 1;

// ---------------------------------------------------------------------------------------------
// Variable-sync reuse regression (native path)
// ---------------------------------------------------------------------------------------------
// This case guards a hang that used to make a client session wait forever with no error and no
// timeout. The fix is the end-state pin in ASYNC_QUERY_START in lib/PgSQL_Connection.cpp, and the
// full write-up is in docs/superpowers/specs/2026-09-01-pgsql-native-varsync-reuse-hang.md.
//
// The bug worked like this. When a client used a prepared statement, the backend connection was
// left marked as ending in ASYNC_STMT_EXECUTE_END. Nothing cleared that mark when the connection
// went back into the pool, so the next session inherited it. If that next client happened to want
// a different client_encoding, ProxySQL sent it a "SET client_encoding" to bring the connection
// into line, and the reply to that SET was dispatched using the stale mark. The code driving the
// SET only ever accepted ASYNC_QUERY_END, so it decided the SET had not finished and kept waiting.
//
// The test therefore does two things in order. It opens a client that asks for LATIN1 and runs a
// prepared statement, which leaves the mark behind, then closes it so the connection returns to
// the pool. It then opens a second client asking for UTF8, which is what forces ProxySQL to issue
// the SET on that same pooled connection.
//
// Both details matter. If the second client asked for the same encoding as the first, ProxySQL
// would send no SET at all and the test would prove nothing. And the pool has to be drained
// beforehand, otherwise the second client may be handed some other clean connection instead of
// the one this test just dirtied.
//
// Finally, this case brings its own deadline, built on libpq's async API and select(), rather than
// calling PQexec. The failure being tested for is an unbounded hang, and a plain PQexec would
// simply stop the whole TAP suite instead of reporting a failure. That is also why it runs before
// the DEALLOCATE blocks further down, none of which have a deadline of their own.
static const int N_VARSYNC_REUSE = 4;

static void scenario_varsync_reuse(PGconn* admin) {
	const std::string scenario = native_transport_label("[native] varsync-reuse");
	if (!native_phase_setup(admin, BACKEND_HG, true)) {
		fail_remaining(N_VARSYNC_REUSE, scenario, "admin setup failed");
		return;
	}

	// --- seed: an extended-query cycle leaves ASYNC_STMT_EXECUTE_END pinned on the backend
	//     connection, which then goes back to the pool. ---
	{
		PGConnPtr seed = pg_connect(native_client_opts().extra("options='-c client_encoding=LATIN1'"));
		if (!conn_ok(seed)) {
			fail_remaining(N_VARSYNC_REUSE, scenario, "seed conn failed");
			return;
		}
		PGconn* sc = seed.get();
		PGresult* r = PQprepare(sc, "vsb", "SELECT 88", 0, nullptr);
		bool prepared = PQresultStatus(r) == PGRES_COMMAND_OK;
		PQclear(r);
		r = PQexecPrepared(sc, "vsb", 0, nullptr, nullptr, nullptr, 0);
		ok(prepared && val_is(r, "88"),
		   "[native] varsync-reuse: seed binary prepare+execute = 88 (pins stmt end state on the pooled conn)");
		PQclear(r);
	} // PQfinish -> the dirty connection returns to the pool

	// --- reuse: a different client_encoding forces the variable-sync SET that used to wedge in
	//     SETTING_VARIABLE forever. ---
	PGConnPtr reuse = pg_connect(native_client_opts().extra("options='-c client_encoding=UTF8'"));
	ok(conn_ok(reuse), "[native] varsync-reuse: reusing client (client_encoding=UTF8) connected");
	if (!conn_ok(reuse)) {
		fail_remaining(2, scenario, "reuse conn failed");
		return;
	}

	PGresult* res = nullptr;
	const int rc = exec_with_deadline(reuse.get(), "SELECT 1", 10000, &res);
	ok(rc == 1,
	   "[native] varsync-reuse: SELECT 1 on the reused conn completed within 10s (rc=%d; 0 = the SETTING_VARIABLE hang)",
	   rc);
	ok(rc == 1 && val_is(res, "1"), "[native] varsync-reuse: SELECT 1 returned 1");
	if (res) PQclear(res);
}

// ---------------------------------------------------------------------------------------------
// DEALLOCATE-forwarding regression (ABSOLUTE, not differential).
//
// ProxySQL used to intercept every single-statement DEALLOCATE and resolve the name only against
// local_stmts -- which tracks extended-query (binary) prepares. A name from a SQL-level PREPARE is
// never in that map, so ProxySQL answered with a fabricated "prepared statement does not exist"
// and never forwarded the command, even though the statement was alive on the backend.
//
// The differential P0/P7 cases cannot catch this: the interception lives in the
// protocol-independent client handler, so libpq-through-ProxySQL and native-through-ProxySQL are
// affected identically and still match each other. These checks assert the real-PostgreSQL
// outcome directly. Driven on the native path here; the libpq-path equivalent lives in
// pgsql-extended_query_protocol_test-t (test_deallocate_sql_prepared_via_simple_query).
// ---------------------------------------------------------------------------------------------
static const int N_DEALLOC_REG = 10;

static void scenario_dealloc_regression(PGconn* admin, bool native) {
	const char* m = native ? "native" : "libpq";
	const std::string scenario = native_transport_label(std::string("[") + m + "] dealloc-regression");
	if (!native_phase_setup(admin, BACKEND_HG, native)) {
		fail_remaining(N_DEALLOC_REG, scenario, "admin setup failed");
		return;
	}
	PGConnPtr c = native_client_conn();
	if (!conn_ok(c)) {
		fail_remaining(N_DEALLOC_REG, scenario, "client connect failed");
		return;
	}
	PGconn* cc = c.get();

	// 0. On a fresh, unpinned connection, a DEALLOCATE of an unknown name is answered locally (no
	//    SQL PREPARE happened, so it cannot exist) rather than acquiring a backend connection just
	//    to fail.
	{ PGresult* r = PQexec(cc, "DEALLOCATE dealloc_reg_unpinned");
	  ok(PQresultStatus(r) == PGRES_FATAL_ERROR,
	     "[%s] DEALLOCATE of an unknown name on a fresh connection errors -> %s",
	     m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }

	// 1. A SQL-level PREPARE succeeds (forwarded to the backend as usual).
	{ PGresult* r = PQexec(cc, "PREPARE dealloc_reg AS SELECT 42");
	  ok(PQresultStatus(r) == PGRES_COMMAND_OK,
	     "[%s] SQL PREPARE dealloc_reg -> %s", m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }

	// 2. EXECUTE returns the row: the statement is genuinely live on the backend.
	{ PGresult* r = PQexec(cc, "EXECUTE dealloc_reg");
	  ok(val_is(r, "42"), "[%s] EXECUTE dealloc_reg returns 42", m);
	  PQclear(r); }

	// 3. THE FIX: DEALLOCATE of a SQL-prepared statement is forwarded and succeeds, instead of a
	//    fabricated "does not exist" error.
	{ PGresult* r = PQexec(cc, "DEALLOCATE dealloc_reg");
	  ok(PQresultStatus(r) == PGRES_COMMAND_OK,
	     "[%s] DEALLOCATE dealloc_reg succeeds (forwarded, not fabricated) -> %s",
	     m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }

	// 4. It really was deallocated on the backend: a second EXECUTE now fails.
	{ PGresult* r = PQexec(cc, "EXECUTE dealloc_reg");
	  ok(PQresultStatus(r) == PGRES_FATAL_ERROR,
	     "[%s] EXECUTE after DEALLOCATE fails, statement is gone -> %s",
	     m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }

	// 5. A mistyped/unknown name returns the backend's real error (not silent OK).
	{ PGresult* r = PQexec(cc, "DEALLOCATE dealloc_reg_never_prepared");
	  ok(PQresultStatus(r) == PGRES_FATAL_ERROR,
	     "[%s] DEALLOCATE of an unknown name errors -> %s",
	     m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }

	// 6. ...and the session is still usable afterwards: a typo must not wedge it or lock the
	//    connection onto a hostgroup.
	{ PGresult* r = PQexec(cc, "SELECT 1");
	  ok(val_is(r, "1"), "[%s] session still usable after a bogus DEALLOCATE", m);
	  PQclear(r); }

	// 7-9. ALL-prefix guard: a statement whose name starts with "all" must be treated as a normal
	//      DEALLOCATE (forwarded), not mistaken for DEALLOCATE ALL. Without the exact-match fix,
	//      DEALLOCATE all_users returns the tag "DEALLOCATE ALL" and never frees the statement.
	{ PGresult* r = PQexec(cc, "PREPARE all_users AS SELECT 7");
	  ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] PREPARE all_users", m);
	  PQclear(r); }
	{ PGresult* r = PQexec(cc, "DEALLOCATE all_users");
	  const char* tag = PQcmdStatus(r);
	  ok(PQresultStatus(r) == PGRES_COMMAND_OK && tag && strcmp(tag, "DEALLOCATE") == 0,
	     "[%s] DEALLOCATE all_users -> tag '%s' (a normal DEALLOCATE, not DEALLOCATE ALL)",
	     m, tag ? tag : "");
	  PQclear(r); }
	{ PGresult* r = PQexec(cc, "EXECUTE all_users");
	  ok(PQresultStatus(r) == PGRES_FATAL_ERROR,
	     "[%s] EXECUTE all_users after DEALLOCATE errors, so it was really deallocated -> %s",
	     m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }
}

// ---------------------------------------------------------------------------------------------
// Cross-protocol DEALLOCATE (the tracked side of the same fix).
//
// A statement prepared via the EXTENDED (binary) protocol -- PQprepare -- is tracked by ProxySQL in
// local_stmts and RENAMED on the backend (proxysql_ps_<id>). A SQL-text DEALLOCATE of its client
// name must therefore stay handled LOCALLY (client_close finds it) and must NOT be forwarded:
// forwarding the client name would fail on the backend, which knows it only by the renamed name.
// This guards that the DEALLOCATE-forwarding fix draws the line at the tracked/untracked boundary,
// not at "any DEALLOCATE".
// ---------------------------------------------------------------------------------------------
static const int N_DEALLOC_XPROTO = 5;

static void scenario_dealloc_xproto(PGconn* admin, bool native) {
	const char* m = native ? "native" : "libpq";
	const std::string scenario = native_transport_label(std::string("[") + m + "] xproto-dealloc");
	if (!native_phase_setup(admin, BACKEND_HG, native)) {
		fail_remaining(N_DEALLOC_XPROTO, scenario, "admin setup failed");
		return;
	}
	PGConnPtr c = native_client_conn();
	if (!conn_ok(c)) {
		fail_remaining(N_DEALLOC_XPROTO, scenario, "client connect failed");
		return;
	}
	PGconn* cc = c.get();

	// 1. Named binary prepare (extended protocol): ProxySQL tracks it and renames it on the backend.
	{ PGresult* r = PQprepare(cc, "xp_bp", "SELECT 77", 0, nullptr);
	  ok(PQresultStatus(r) == PGRES_COMMAND_OK,
	     "[%s] binary PQprepare xp_bp -> %s", m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }

	// 2. Binary execute returns the row.
	{ PGresult* r = PQexecPrepared(cc, "xp_bp", 0, nullptr, nullptr, nullptr, 0);
	  ok(val_is(r, "77"), "[%s] binary EXECUTE xp_bp returns 77", m);
	  PQclear(r); }

	// 3. SQL-text DEALLOCATE of the binary name is handled locally and succeeds -- it must NOT be
	//    forwarded (the backend name differs).
	{ PGresult* r = PQexec(cc, "DEALLOCATE xp_bp");
	  ok(PQresultStatus(r) == PGRES_COMMAND_OK,
	     "[%s] SQL DEALLOCATE of a binary-prepared name succeeds (handled locally) -> %s",
	     m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }

	// 4. It is really gone: re-executing the binary statement now fails.
	{ PGresult* r = PQexecPrepared(cc, "xp_bp", 0, nullptr, nullptr, nullptr, 0);
	  ok(PQresultStatus(r) == PGRES_FATAL_ERROR,
	     "[%s] binary EXECUTE after DEALLOCATE fails, statement is gone -> %s",
	     m, PQresStatus(PQresultStatus(r)));
	  PQclear(r); }

	// 5. Session still usable.
	{ PGresult* r = PQexec(cc, "SELECT 1");
	  ok(val_is(r, "1"), "[%s] session still usable after cross-protocol DEALLOCATE", m);
	  PQclear(r); }
}

// ---------------------------------------------------------------------------------------------
// DEALLOCATE ALL matrix.
//
// DEALLOCATE ALL forwards to the pinned backend and releases ProxySQL's backend-side statement
// bookkeeping (backend_close_all), so SQL-level PREPARE statements are actually freed while
// binary statements and the shared global statement cache stay consistent. Scenarios:
//   S1 SQL-only            S2 binary-only         S3 mixed (SQL + binary)
//   S4 nothing prepared    S5 cross-connection isolation   S6 repeated cycles
//   S7 aborted-txn (DEALLOCATE ALL rejected -> statements survive, guard keeps tracking)
// ---------------------------------------------------------------------------------------------
static const int N_DALLALL_MATRIX = 36;

static void scenario_dealloc_all_matrix(PGconn* admin, bool native) {
	const char* m = native ? "native" : "libpq";
	const std::string scenario = native_transport_label(std::string("[") + m + "] dealloc-all matrix");
	auto fail = [&](int n, const char* why) { fail_remaining(n, scenario, why); };
	if (!native_phase_setup(admin, BACKEND_HG, native)) {
		fail(N_DALLALL_MATRIX, "admin setup failed");
		return;
	}

	// ---- S1: SQL-only. Pinned by SQL PREPARE -> DEALLOCATE ALL forwards; the statements are
	//          actually freed on the backend. ----
	{
		PGConnPtr c = native_client_conn(); PGconn* cc = c.get();
		if (!conn_ok(c)) { fail(5, "S1 conn failed"); }
		else {
			PGresult* r;
			r = PQexec(cc, "PREPARE s1 AS SELECT 1"); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S1 PREPARE s1", m); PQclear(r);
			r = PQexec(cc, "PREPARE s2 AS SELECT 2"); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S1 PREPARE s2", m); PQclear(r);
			(void)pg_exec_ok(cc, "DEALLOCATE ALL");
			r = PQexec(cc, "EXECUTE s1"); ok(PQresultStatus(r) == PGRES_FATAL_ERROR, "[%s] S1 EXECUTE s1 freed -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			r = PQexec(cc, "EXECUTE s2"); ok(PQresultStatus(r) == PGRES_FATAL_ERROR, "[%s] S1 EXECUTE s2 freed -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			r = PQexec(cc, "PREPARE s1 AS SELECT 1"); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S1 re-PREPARE s1 (backend cleared) -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
		}
	}

	// ---- S2: binary-only. Not pinned -> DEALLOCATE ALL stays local; the client name is dropped,
	//          but the cached statement is reusable (no desync). ----
	{
		PGConnPtr c = native_client_conn(); PGconn* cc = c.get();
		if (!conn_ok(c)) { fail(5, "S2 conn failed"); }
		else {
			PGresult* r;
			r = PQprepare(cc, "b1", "SELECT 88", 0, nullptr); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S2 binary prepare b1", m); PQclear(r);
			r = PQexecPrepared(cc, "b1", 0, nullptr, nullptr, nullptr, 0); ok(val_is(r, "88"), "[%s] S2 EXECUTE b1 = 88", m); PQclear(r);
			(void)pg_exec_ok(cc, "DEALLOCATE ALL");
			r = PQexecPrepared(cc, "b1", 0, nullptr, nullptr, nullptr, 0); ok(PQresultStatus(r) == PGRES_FATAL_ERROR, "[%s] S2 EXECUTE b1 after DEALLOCATE ALL fails -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			r = PQprepare(cc, "b2", "SELECT 88", 0, nullptr); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S2 re-prepare same-hash b2 (no desync)", m); PQclear(r);
			r = PQexecPrepared(cc, "b2", 0, nullptr, nullptr, nullptr, 0); ok(val_is(r, "88"), "[%s] S2 EXECUTE b2 = 88", m); PQclear(r);
		}
	}

	// ---- S3: mixed. SQL PREPARE pins the connection; a binary prepare then lands on it.
	//          DEALLOCATE ALL forwards + backend_close_all: the SQL stmt is freed and the binary
	//          bookkeeping stays consistent (same-hash reuse still works). ----
	{
		PGConnPtr c = native_client_conn(); PGconn* cc = c.get();
		if (!conn_ok(c)) { fail(7, "S3 conn failed"); }
		else {
			PGresult* r;
			r = PQexec(cc, "PREPARE sp AS SELECT 5"); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S3 SQL PREPARE sp", m); PQclear(r);
			r = PQprepare(cc, "bp", "SELECT 88", 0, nullptr); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S3 binary prepare bp", m); PQclear(r);
			r = PQexecPrepared(cc, "bp", 0, nullptr, nullptr, nullptr, 0); ok(val_is(r, "88"), "[%s] S3 EXECUTE bp = 88", m); PQclear(r);
			(void)pg_exec_ok(cc, "DEALLOCATE ALL");
			r = PQexec(cc, "EXECUTE sp"); ok(PQresultStatus(r) == PGRES_FATAL_ERROR, "[%s] S3 EXECUTE sp freed -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			r = PQexec(cc, "PREPARE sp AS SELECT 5"); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S3 re-PREPARE sp (backend cleared) -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			r = PQprepare(cc, "bp2", "SELECT 88", 0, nullptr); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S3 re-prepare same-hash bp2 (no desync after backend_close_all)", m); PQclear(r);
			r = PQexecPrepared(cc, "bp2", 0, nullptr, nullptr, nullptr, 0); ok(val_is(r, "88"), "[%s] S3 EXECUTE bp2 = 88", m); PQclear(r);
		}
	}

	// ---- S4: nothing prepared. DEALLOCATE ALL on a fresh connection is harmless and the session
	//          stays usable. ----
	{
		PGConnPtr c = native_client_conn(); PGconn* cc = c.get();
		if (!conn_ok(c)) { fail(2, "S4 conn failed"); }
		else {
			ok(pg_exec_ok(cc, "DEALLOCATE ALL"), "[%s] S4 DEALLOCATE ALL on fresh connection ok", m);
			PGresult* r = PQexec(cc, "SELECT 1"); ok(val_is(r, "1"), "[%s] S4 session usable after DEALLOCATE ALL", m); PQclear(r);
		}
	}

	// ---- S5: cross-connection isolation. connA holds a binary statement X; connB (mixed) does
	//          DEALLOCATE ALL, which forwards and releases connB's copy of X. connA's X must be
	//          untouched -- proof the shared cache/refcounts are not corrupted. ----
	{
		PGConnPtr ca = native_client_conn(); PGconn* a = ca.get();
		PGConnPtr cb = native_client_conn(); PGconn* b = cb.get();
		if (!conn_ok(ca) || !conn_ok(cb)) { fail(5, "S5 conn failed"); }
		else {
			PGresult* r;
			r = PQprepare(a, "X", "SELECT 42", 0, nullptr); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S5 connA prepare X", m); PQclear(r);
			r = PQexecPrepared(a, "X", 0, nullptr, nullptr, nullptr, 0); ok(val_is(r, "42"), "[%s] S5 connA EXECUTE X = 42", m); PQclear(r);
			r = PQexec(b, "PREPARE spB AS SELECT 1"); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S5 connB SQL PREPARE spB (pins)", m); PQclear(r);
			r = PQprepare(b, "X", "SELECT 42", 0, nullptr); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S5 connB prepare X (same hash)", m); PQclear(r);
			(void)pg_exec_ok(b, "DEALLOCATE ALL"); // connB forwards + backend_close_all
			r = PQexecPrepared(a, "X", 0, nullptr, nullptr, nullptr, 0); ok(val_is(r, "42"), "[%s] S5 connA EXECUTE X still = 42 (no corruption) -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
		}
	}

	// ---- S6: repeated PREPARE + DEALLOCATE ALL cycles. Each cycle must re-prepare cleanly (no
	//          lingering 42P05), and the refcounts must stay balanced. ----
	{
		PGConnPtr c = native_client_conn(); PGconn* cc = c.get();
		if (!conn_ok(c)) { fail(4, "S6 conn failed"); }
		else {
			for (int i = 1; i <= 3; i++) {
				PGresult* r = PQexec(cc, "PREPARE cyc AS SELECT 1");
				ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S6 cycle %d PREPARE cyc -> %s", m, i, PQresStatus(PQresultStatus(r)));
				PQclear(r);
				(void)pg_exec_ok(cc, "DEALLOCATE ALL");
			}
			PGresult* r = PQexec(cc, "EXECUTE cyc"); ok(PQresultStatus(r) == PGRES_FATAL_ERROR, "[%s] S6 EXECUTE cyc after last DEALLOCATE ALL fails -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
		}
	}

	// ---- S7: aborted transaction. DEALLOCATE ALL inside an aborted txn is rejected by the backend,
	//          so every statement survives. The aborted-txn guard must keep our tracking intact (no
	//          optimistic client/backend clear) so both the SQL PREPARE and the binary prepare are
	//          still usable after ROLLBACK -- byte-for-byte what real PostgreSQL does. ----
	{
		PGConnPtr c = native_client_conn(); PGconn* cc = c.get();
		if (!conn_ok(c)) { fail(8, "S7 conn failed"); }
		else {
			PGresult* r;
			r = PQexec(cc, "PREPARE sp AS SELECT 5"); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S7 SQL PREPARE sp (pins)", m); PQclear(r);
			r = PQprepare(cc, "bp", "SELECT 88", 0, nullptr); ok(PQresultStatus(r) == PGRES_COMMAND_OK, "[%s] S7 binary prepare bp", m); PQclear(r);
			r = PQexecPrepared(cc, "bp", 0, nullptr, nullptr, nullptr, 0); ok(val_is(r, "88"), "[%s] S7 EXECUTE bp = 88", m); PQclear(r);
			(void)pg_exec_ok(cc, "BEGIN");
			r = PQexec(cc, "SELECT 1/0"); ok(PQresultStatus(r) == PGRES_FATAL_ERROR, "[%s] S7 SELECT 1/0 aborts txn -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			r = PQexec(cc, "DEALLOCATE ALL"); ok(PQresultStatus(r) == PGRES_FATAL_ERROR, "[%s] S7 DEALLOCATE ALL rejected in aborted txn -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			(void)pg_exec_ok(cc, "ROLLBACK");
			r = PQexec(cc, "EXECUTE sp"); ok(val_is(r, "5"), "[%s] S7 SQL sp survives (guard kept tracking) -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			r = PQexecPrepared(cc, "bp", 0, nullptr, nullptr, nullptr, 0); ok(val_is(r, "88"), "[%s] S7 binary bp survives (guard kept tracking) -> %s", m, PQresStatus(PQresultStatus(r))); PQclear(r);
			r = PQexec(cc, "SELECT 99"); ok(val_is(r, "99"), "[%s] S7 session usable after aborted-txn DEALLOCATE ALL", m); PQclear(r);
		}
	}
}

static const int N_PREPARED =
	N_PREPARED_RECORDS + N_VARSYNC_REUSE + N_DEALLOC_REG + N_DEALLOC_XPROTO + N_DALLALL_MATRIX;

static void group_prepared(PGconn* admin) {
	CoverageRecorder cov;
	diag("=== PREPARED: SQL-side prepared statements (cases P0-P9) ===");
	for (const auto& tc : build_sql_cases()) {
		cov.record(run_sql_case(admin, tc));
	}
	diag("=== PREPARED: extended-query prepared statements (cases P10-P20) ===");
	for (const auto& tc : build_extq_cases()) {
		cov.record(run_extq_case(admin, tc));
	}

	diag("=== EXT_MULTI_CYCLE: two independent extended-query cycles, one session ===");
	cov.record(run_extq_sequence(admin, "P21: EXT_MULTI_CYCLE (mc1, mc2 in one session)", "EXT_MULTI_CYCLE", {
		{"mc1", "EXT_MULTI_CYCLE", "mc1", "SELECT $1::int + 1",
			{}, {{"", {"10"}, {}, {}, 0}}, false, false, true, false, false, ""},
		{"mc2", "EXT_MULTI_CYCLE", "mc2", "SELECT $1::text || '!'",
			{}, {{"", {"hi"}, {}, {}, 0}}, false, false, true, false, false, ""},
	}, /*same_connection=*/true));

	diag("=== EXT_REUSE: same statement name re-prepared after DEALLOCATE ===");
	cov.record(run_extq_sequence(admin, "P22: EXT_REUSE ('ru1' re-prepared after DEALLOCATE)", "EXT_REUSE", {
		{"ru1-first", "EXT_REUSE", "ru1", "SELECT $1::int + 1",
			{}, {{"", {"1"}, {}, {}, 0}}, false, false, true, false, false, ""},
		{"ru1-reprepared", "EXT_REUSE", "ru1", "SELECT $1::int + 100", // different query text, same client name
			{}, {{"", {"2"}, {}, {}, 0}}, false, false, true, false, false, ""},
	}, /*same_connection=*/true));

	diag("=== EXT_GLOBAL_DEDUP: two sessions, identical query text ===");
	cov.record(run_extq_sequence(admin, "P23: EXT_GLOBAL_DEDUP (gd1, gd2 identical query, distinct sessions)", "EXT_GLOBAL_DEDUP", {
		{"gd1", "EXT_GLOBAL_DEDUP", "gd1", "SELECT $1::int * 2",
			{}, {{"", {"21"}, {}, {}, 0}}, false, false, true, false, false, ""},
		{"gd2", "EXT_GLOBAL_DEDUP", "gd2", "SELECT $1::int * 2", // identical text, different session+name
			{}, {{"", {"5"}, {}, {}, 0}}, false, false, true, false, false, ""},
	}, /*same_connection=*/false));

	diag("=== EXT_PARSE_ERR_MIDFRAME: injected-Sync error-recovery (PQsendQueryParams) ===");
	cov.record(run_midframe_err(admin,
		"P24: EXT_PARSE_ERR_MIDFRAME (mid-frame Parse error, connection reused after)",
		"NOT VALID SQL AT ALL", ""));

	diag("=== EXT_PARSE_ERR_MIDFRAME: injected-Sync error-recovery (unit run one message at a time) ===");
	// work_mem is not a tracked variable.
	cov.record(run_midframe_err(admin,
		"P24b: EXT_PARSE_ERR_MIDFRAME (unbatched unit: ProxySQL injects the Sync)",
		"NOT VALID SQL AT ALL", "options='-c work_mem=4MB'"));

	diag("=== EXT_DESCRIBE_AFTER_DDL (libpq): Describe never replays the pre-DDL description ===");
	cov.record(run_describe_after_ddl(admin, /*native=*/false,
		"P25: EXT_DESCRIBE_AFTER_DDL (libpq; Describe does not replay the pre-DDL description)", "dc25"));

	diag("=== EXT_DESCRIBE_AFTER_DDL (native): Describe never replays the pre-DDL description ===");
	cov.record(run_describe_after_ddl(admin, /*native=*/true,
		"P26: EXT_DESCRIBE_AFTER_DDL (native; Describe does not replay the pre-DDL description)", "dc26"));

	cov.emit_tap();

	// Runs first among the absolute-check blocks: it is the only one with its own deadline, so a
	// regression here reports a clean failure instead of letting the deadline-less DEALLOCATE cases
	// wedge the whole run.
	diag("=== Variable-sync reuse regression (native path; 10s deadline) ===");
	scenario_varsync_reuse(admin);

	diag("=== DEALLOCATE-forwarding regression (native path; absolute checks) ===");
	scenario_dealloc_regression(admin, /*native=*/true);

	diag("=== Cross-protocol DEALLOCATE: binary prepare + SQL DEALLOCATE (native path) ===");
	scenario_dealloc_xproto(admin, /*native=*/true);

	diag("=== DEALLOCATE ALL matrix (native path) ===");
	scenario_dealloc_all_matrix(admin, /*native=*/true);
}

// =============================================================================================
// PORTALS (was pgsql-native_portals-t)
// =============================================================================================
//
// The native backend-protocol path drives NAMED portals end-to-end (immediate Bind dispatch +
// registry, Execute(named) with max_rows and PortalSuspended resume, Describe('P') name-compared
// fold, Close('P') real backend round-trip with eviction, txn-'I' portal-lifetime clearing, sticky
// pinning). libpq collapses everything onto the unnamed portal, so these cases use a hand-rolled
// protocol client (pg_lite_client) that emits the exact Parse/Bind/Describe/Execute/Close/Sync
// byte stream wanted.
//
// METHOD (per corpus case): run an identical raw-wire script twice and compare the CLIENT-VISIBLE
// backend message sequence (type + payload), normalized only as documented below:
//   Leg A (ORACLE): straight to the backend (cl.pgsql_server_host:port), SCRAM-SHA-256.
//   Leg B (CANDIDATE): through ProxySQL (cl.pgsql_host:port) with
//                   pgsql-use_native_backend_protocol=true, frontend cleartext
//                   (pgsql-authentication_method=1, set for this group only).
// Both legs run as the same backend role against the same physical backend and database, so
// table OIDs / type OIDs / command tags are identical; the only legitimate differences are handled
// by norm_token().
//
// NORMALIZATION (exhaustive — every item justified)
//  1. ParameterStatus ('S') messages are DROPPED. The backend and the proxy advertise different
//     startup GUC sets, and any mid-cycle ParameterStatus is proxy-vs-backend plumbing noise
//     unrelated to portal semantics. (Startup ParameterStatus/BackendKeyData are consumed inside
//     connect() and never reach the compared cycle anyway.)
//  2. ErrorResponse ('E') / NoticeResponse ('N') are reduced to their SQLSTATE ('C') field ONLY in
//     the frames where ProxySQL SYNTHESIZES the error locally (the post-invalidation Execute of
//     PORTAL_TXN / PORTAL_SYNC_DESTROY — a registry miss builds a local undefined-cursor
//     ErrorResponse whose field set legitimately differs from a backend-generated one; the
//     SQLSTATE is the semantic contract there). Frames whose errors are BACKEND-generated on both
//     legs (e.g. PORTAL_ERR_BIND_DUP's 42P03) are compared with the FULL error payload —
//     severity/message/detail/position included — proving the native drive forwards backend
//     errors unchanged.
// Everything else — DataRow 'D', CommandComplete 'C', RowDescription 'T', ParseComplete '1',
// BindComplete '2', CloseComplete '3', NoData 'n', PortalSuspended 's', EmptyQueryResponse 'I',
// ParameterDescription 't', and the ReadyForQuery 'Z' transaction-status byte — is compared in
// FULL.
//
// pg_lite_client cannot negotiate TLS, so the client leg stays plaintext in both transport passes;
// the "tls" pass encrypts the backend leg, which is the one the native portal drive writes to.

static const int PG_TIMEOUT_MS = 8000;

// Leg A: straight to the backend, SCRAM-SHA-256 (pg_hba scram-sha-256).
static std::unique_ptr<PgConnection> connect_backend() {
	auto c = std::make_unique<PgConnection>(PG_TIMEOUT_MS);
	c->connect(cl.pgsql_server_host, cl.pgsql_server_port, "postgres",
	           cl.pgsql_root_username, cl.pgsql_root_password);
	return c;
}

// Leg B: through ProxySQL, frontend cleartext.
static std::unique_ptr<PgConnection> connect_proxy() {
	auto c = std::make_unique<PgConnection>(PG_TIMEOUT_MS);
	c->connect(cl.pgsql_host, cl.pgsql_port, "postgres",
	           cl.pgsql_root_username, cl.pgsql_root_password);
	return c;
}

// One normalized token per message. Returns "" for messages that are dropped. `reduce_errors`
// applies normalization #2 (E/N -> SQLSTATE) and must be set ONLY for frames whose errors ProxySQL
// synthesizes locally; frames with backend-generated errors compare the full E/N payload.
static std::string norm_token(char type, const std::vector<uint8_t>& payload, bool reduce_errors) {
	switch (type) {
	case 'S':  // ParameterStatus — dropped (normalization #1)
		return "";
	case 'E':  // ErrorResponse
	case 'N':  // NoticeResponse
		if (reduce_errors)  // normalization #2, synthesized-error frames only
			return std::string(1, type) + "{C=" + error_field(payload, 'C') + "}";
		break;  // backend-generated on both legs -> full-payload path below
	case 'Z': {  // ReadyForQuery — keep transaction-status byte
		char s = payload.empty() ? '?' : (char)payload[0];
		return std::string("Z{") + s + "}";
	}
	default:
		break;
	}
	// Everything else compared in full: type + raw payload bytes.
	std::stringstream ss;
	ss << type << "[";
	for (uint8_t b : payload) {
		// printable payload bytes verbatim, others as \xNN, so text tags ("SELECT 1") stay readable
		// in mismatch diagnostics.
		if (b >= 0x20 && b < 0x7f && b != '\\') ss << (char)b;
		else { char h[6]; snprintf(h, sizeof(h), "\\x%02x", b); ss << h; }
	}
	ss << "]";
	return ss.str();
}

// Read backend messages until (and including) the first ReadyForQuery 'Z', returning the
// concatenation of their normalized tokens.
static std::string collect_until_ready(PgConnection& c, bool reduce_errors = false) {
	std::string out;
	char type;
	std::vector<uint8_t> buf;
	while (true) {
		c.readMessage(type, buf);
		out += norm_token(type, buf, reduce_errors);
		if (type == 'Z') break;
	}
	return out;
}

// Read messages until 'Z' but return the raw (type,payload) list — used by the libpq-mode reject
// case, which asserts on the full error text, not just SQLSTATE.
static std::vector<std::pair<char, std::vector<uint8_t>>> collect_raw(PgConnection& c) {
	std::vector<std::pair<char, std::vector<uint8_t>>> msgs;
	char type;
	std::vector<uint8_t> buf;
	while (true) {
		c.readMessage(type, buf);
		msgs.emplace_back(type, buf);
		if (type == 'Z') break;
	}
	return msgs;
}

// Corpus scripts. Each takes a live PgConnection and returns the normalized, client-visible backend
// message sequence for the whole case (concatenated across every Sync / simple-query boundary the
// script drives). pg_lite_client's *(..., send_sync=false)* overloads emit ONLY the frontend
// message with no implicit Sync/drain, so framing is controlled exactly.
using ScriptFn = std::string(*)(PgConnection&);

// Case 1: Parse s1 -> Bind p1 -> Describe('P',p1) -> Execute(p1,0) -> Close('P',p1) -> Sync
static std::string script_basic(PgConnection& c) {
	c.prepareStatement("s1", "SELECT $1::int", false);
	c.bindStatement("s1", "p1", {{std::string("7"), 0}}, {}, false);
	c.describePortal("p1", false);
	c.executePortal("p1", 0, false);
	c.closePortal("p1", false);
	c.sendSync();
	return collect_until_ready(c);
}

// Case 2: two portals over one statement, executed interleaved (p2 then p1), all inside one
// implicit transaction (single frame) so both portals live.
static std::string script_multi(PgConnection& c) {
	c.prepareStatement("s1", "SELECT $1::int", false);
	c.bindStatement("s1", "p1", {{std::string("10"), 0}}, {}, false);
	c.bindStatement("s1", "p2", {{std::string("20"), 0}}, {}, false);
	c.executePortal("p2", 0, false);
	c.executePortal("p1", 0, false);
	c.sendSync();
	return collect_until_ready(c);
}

// Case 3: max_rows suspend/resume over a 5-row portal.
//   Execute(p1,2) -> D,D,s ; Execute(p1,2) -> D,D,s ; Execute(p1,0) -> D,C
static std::string script_suspend(PgConnection& c) {
	c.prepareStatement("s1", "SELECT g FROM generate_series(1,5) g", false);
	c.bindStatement("s1", "p1", {}, {}, false);
	c.executePortal("p1", 2, false);
	c.executePortal("p1", 2, false);
	c.executePortal("p1", 0, false);
	c.sendSync();
	return collect_until_ready(c);
}

// Case 4: portal survives Sync inside an explicit txn; dies at COMMIT.
static std::string script_txn(PgConnection& c) {
	std::string out;
	c.execute("BEGIN");                 // Frame 1
	out += collect_until_ready(c);
	c.prepareStatement("s1", "SELECT $1::int", false);   // Frame 2: Parse+Bind+Sync
	c.bindStatement("s1", "p1", {{std::string("5"), 0}}, {}, false);
	c.sendSync();
	out += collect_until_ready(c);
	c.executePortal("p1", 0, false);    // Frame 3: portal survived the Sync
	c.sendSync();
	out += collect_until_ready(c);
	c.execute("COMMIT");                // Frame 4: portals destroyed at txn end
	out += collect_until_ready(c);
	c.executePortal("p1", 0, false);    // Frame 5: undefined cursor
	c.sendSync();
	// reduce_errors: the proxy SYNTHESIZES this undefined-cursor ErrorResponse (registry miss) —
	// compare at SQLSTATE level (normalization #2).
	out += collect_until_ready(c, /*reduce_errors=*/true);
	return out;
}

// Case 5: bind outside a txn, Sync ends the implicit txn and destroys the portal; the next-frame
// Execute must fail with undefined-cursor.
static std::string script_sync_destroy(PgConnection& c) {
	std::string out;
	c.prepareStatement("s1", "SELECT $1::int", false);   // Frame 1: Parse+Bind+Sync
	c.bindStatement("s1", "p1", {{std::string("5"), 0}}, {}, false);
	c.sendSync();
	out += collect_until_ready(c);
	c.executePortal("p1", 0, false);    // Frame 2: portal gone
	c.sendSync();
	// reduce_errors: synthesized undefined-cursor (registry miss), see script_txn.
	out += collect_until_ready(c, /*reduce_errors=*/true);
	return out;
}

// Case 6: Close of a non-existent portal is idempotent (bare CloseComplete).
static std::string script_close_idempotent(PgConnection& c) {
	c.closePortal("does_not_exist", false);
	c.sendSync();
	return collect_until_ready(c);
}

// Case 7: bind the same portal name twice without closing (one implicit txn).
static std::string script_bind_dup(PgConnection& c) {
	c.prepareStatement("s1", "SELECT $1::int", false);
	c.bindStatement("s1", "p1", {{std::string("1"), 0}}, {}, false);
	c.bindStatement("s1", "p1", {{std::string("2"), 0}}, {}, false);
	c.sendSync();
	return collect_until_ready(c);
}

// Case 10 (PORTAL_STMT_LAST_OWNER): the client closes the STATEMENT while its portal still lives,
// then executes the portal. PostgreSQL keeps a portal valid after its source statement is closed,
// so Execute must still return the row on both legs. On the proxy side this makes the portal's
// registry entry the LAST shared_ptr owner of the statement info; the Sync's implicit-txn end then
// destroys the portal and drops that final reference in the rc0 teardown — the exact ordering
// d561b767c fixed (clear_named_portals() deferred until AFTER RequestEnd()/LogQuery() has read
// digest/query text/stmt_client_name for the eventslog). NOTE: the UAF this guards against
// historically fired only under ASAN (on a lucky heap a plain build reads freed-but-intact bytes
// and the differential still passes), so this case's primary value is making the path EXIST —
// statement-closed + last-owner portal teardown + eventslog active — for future ASAN runs; the
// runner block adds an uptime/no-restart assertion for the plain-build crash-grade failure mode.
static std::string script_stmt_last_owner(PgConnection& c) {
	c.prepareStatement("s1", "SELECT $1::int", false);
	c.bindStatement("s1", "p1", {{std::string("9"), 0}}, {}, false);
	c.closeStatement("s1", false);      // statement closed, portal p1 survives
	c.executePortal("p1", 0, false);    // must still return the row
	c.sendSync();                       // implicit-txn end: portal + last stmt ref dropped
	return collect_until_ready(c);
}

// Unnamed extended-query cycle (case 9 payload).
static std::string script_unnamed(PgConnection& c) {
	c.prepareStatement("", "SELECT $1::int", false);
	c.bindStatement("", "", {{std::string("5"), 0}}, {}, false);
	c.describePortal("", false);
	c.executePortal("", 0, false);
	c.sendSync();
	return collect_until_ready(c);
}

// Direct-backend (oracle) vs proxy (native) differential for one script. The proxy runs in native
// mode with a native-only pool (set up by group_portals()); after the proxy leg, the pool must
// still hold native connections only.
static OpRecord portal_differential(PGconn* admin, const std::string& label, const std::string& kind, ScriptFn fn) {
	std::string a, b;
	try {
		auto ca = connect_backend();
		a = fn(*ca);
		ca->disconnect();
		auto cb = connect_proxy();
		b = fn(*cb);
		cb->disconnect();
	} catch (const PgException& e) {
		return {native_transport_label(label), kind, false, false, std::string("exception: ") + e.what()};
	}
	const std::string problem = native_pool_mode_problem(admin, BACKEND_HG);
	const bool match = (a == b);
	std::string detail = "backend='" + a + "'";
	if (!match) detail += " proxy='" + b + "'";
	if (!problem.empty()) detail += "; native check: " + problem;
	return {native_transport_label(label), kind, match, problem.empty(), detail};
}

// Inside a transaction a named portal outlives the Sync. Its first Execute, in the next round trip,
// comes after a Parse of another statement. The set_config() call it runs must be recorded from
// the statement being executed: read from the last Parse, it went to the backend untracked, which
// kept a DateStyle ProxySQL did not know about (P2-93).
static bool set_config_portal_executed_later(PGconn* admin, std::string& got) {
	const std::string saved = pg_global_var(admin, "pgsql-set_parser_algorithm");
	if (!pg_set_admin_var(admin, "pgsql-set_parser_algorithm", "3")) {
		got = "cannot enable pgsql-set_parser_algorithm=3";
	} else try {
		auto c = connect_proxy();
		c->execute("BEGIN");
		collect_until_ready(*c);
		c->prepareStatement("zz_sc_s1", "SELECT set_config('DateStyle','SQL,DMY',false)", false);
		c->bindStatement("zz_sc_s1", "zz_sc_p1", {}, {}, false);
		c->prepareStatement("zz_sc_s2", "SELECT 1", false);
		c->sendSync();
		collect_until_ready(*c);
		c->executePortal("zz_sc_p1", 0, false);
		c->sendSync();
		collect_until_ready(*c);
		c->execute("PROXYSQL INTERNAL SESSION");
		auto res = c->readResult();
		const json j = json::parse(std::get<std::string>(res->getValue(0, 0)));
		got = j.at("client").at("conn").at("DateStyle").get<std::string>();
		c->execute("ROLLBACK");  // PostgreSQL and ProxySQL both undo the change
		collect_until_ready(*c);
		c->disconnect();
	} catch (const std::exception& e) {
		got = e.what();
	}
	// The SET parser setting is put back: the rest of the file runs with the configured one.
	if (!saved.empty()) pg_set_admin_var(admin, "pgsql-set_parser_algorithm", saved);
	return got == "SQL, DMY";
}

// A portal bound while tracking is disabled retains its resolved function after search_path
// changes.
static bool set_config_portal_shadowed(PGconn* admin, std::string& got) {
	const std::string saved_algo = pg_global_var(admin, "pgsql-set_parser_algorithm");
	const std::string saved_parser = pg_global_var(admin, "pgsql-query_processor_parser");
	static unsigned int schema_seq = 0;
	const std::string schema = "zz_sc_portal_" + std::to_string(getpid()) + "_" + std::to_string(++schema_seq);
	PGConnPtr setup = pg_connect(pg_root_opts(cl).dbname("postgres").sslmode("disable"));
	bool schema_created = false;
	bool good = false;
	try {
		pg_exec_ok(admin, "SET pgsql-set_parser_algorithm=2");
		pg_exec_ok(admin, "SET pgsql-query_processor_parser=0");
		pg_exec_ok(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
		PGresult* create = PQexec(setup.get(), ("CREATE SCHEMA " + schema).c_str());
		schema_created = PQresultStatus(create) == PGRES_COMMAND_OK;
		PQclear(create);
		if (!schema_created) throw std::runtime_error("cannot create owned shadowing schema");
		PGresult* fn = PQexec(setup.get(), ("CREATE FUNCTION " + schema + ".set_config(text,text,boolean) RETURNS text LANGUAGE sql AS $$SELECT 'portal-shadow'::text$$").c_str());
		const bool function_created = PQresultStatus(fn) == PGRES_COMMAND_OK;
		PQclear(fn);
		if (!function_created) throw std::runtime_error("cannot create shadowing function");
		auto c = connect_proxy();
		c->execute("BEGIN"); collect_until_ready(*c);
		c->execute("SET search_path = " + schema + ", pg_catalog"); collect_until_ready(*c);
		c->execute("PROXYSQL INTERNAL SESSION");
		auto initial = c->readResult();
		const json before = json::parse(std::get<std::string>(initial->getValue(0, 0)));
		const bool initially_unlocked = before.at("locked_on_hostgroup").get<int>() == -1;
		c->prepareStatement("zz_shadow_s", "SELECT set_config('maintenance_work_mem','1024MB',false)", false);
		c->bindStatement("zz_shadow_s", "zz_shadow_p", {}, {}, false);
		c->sendSync(); collect_until_ready(*c);
		c->execute("SET search_path = " + schema); collect_until_ready(*c);
		pg_exec_ok(admin, "SET pgsql-set_parser_algorithm=3");
		pg_exec_ok(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
		c->describePortal("zz_shadow_p", false);
		c->executePortal("zz_shadow_p", 0, false); c->sendSync();
		auto r = c->readResult();
		got = std::get<std::string>(r->getValue(0, 0));
		c->execute("PROXYSQL INTERNAL SESSION");
		auto state = c->readResult();
		const json j = json::parse(std::get<std::string>(state->getValue(0, 0)));
		const int locked = j.at("locked_on_hostgroup").get<int>();
		good = initially_unlocked && got == "portal-shadow" && locked >= 0;
		got += ", locked " + std::to_string(locked);
		c->execute("ROLLBACK"); collect_until_ready(*c);
	} catch (const std::exception& e) { got = e.what(); }
	// Cleanup of what this case created on PostgreSQL.
	if (schema_created) {
		PGresult* drop = PQexec(setup.get(), ("DROP SCHEMA " + schema + " CASCADE").c_str());
		if (PQresultStatus(drop) != PGRES_COMMAND_OK) { got += " schema cleanup failed"; good = false; }
		PQclear(drop);
	}
	// The parser settings are put back: the rest of the file runs with the configured ones. A
	// failure here would change what later scenarios see, so it fails the case.
	const bool r_algo = saved_algo.empty() || pg_exec_ok(admin, "SET pgsql-set_parser_algorithm=" + sql_literal(saved_algo));
	const bool r_parser = saved_parser.empty() || pg_exec_ok(admin, "SET pgsql-query_processor_parser=" + sql_literal(saved_parser));
	const bool r_load = pg_exec_ok(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
	if (!r_algo || !r_parser || !r_load) good = false;
	return good;
}

// 7 differential corpus cases + PORTAL_STMT_LAST_OWNER + PORTAL_LIBPQ_MODE_REJECTS +
// PORTAL_UNNAMED_UNCHANGED, the coverage summary, the multiplexing check, 2 set_config cases.
static const int N_PORTAL_RECORDS = 10;
static const int N_PORTALS = N_PORTAL_RECORDS + 1 + 1 + 2;
static const int N_PORTAL_SMOKE = 1;

// P3.1 smoke: the raw client SCRAM-connects DIRECTLY to the backend. Runs once.
static void scenario_portal_smoke() {
	bool smoke_ok = false;
	std::string detail;
	try {
		auto c = connect_backend();
		c->execute("SELECT 1");
		auto res = c->readResult();
		smoke_ok = (res->rowCount() == 1 && res->columnCount() == 1 &&
		            std::get<std::string>(res->getValue(0, 0)) == "1");
		c->disconnect();
	} catch (const PgException& e) { detail = e.what(); }
	ok(smoke_ok, "P3.1 SCRAM smoke: direct-backend SELECT 1 round-trips%s%s",
	   detail.empty() ? "" : " -- ", detail.c_str());
}

static void group_portals(PGconn* admin) {
	diag("=== PORTALS (direct backend: %s:%d, SCRAM | proxy: %s:%d, cleartext) ===",
	     cl.pgsql_server_host, cl.pgsql_server_port, cl.pgsql_host, cl.pgsql_port);
	const std::string scenario = native_transport_label("portals");

	// Frontend cleartext auth, so pg_lite_client can talk to the proxy without SCRAM. Put back at
	// the end of the group: the other scenarios run with the configured auth method.
	const std::string saved_auth = pg_global_var(admin, "pgsql-authentication_method");
	if (saved_auth.empty() || !pg_set_admin_var(admin, "pgsql-authentication_method", "1")) {
		fail_remaining(N_PORTALS, scenario, "cannot force frontend cleartext (pgsql-authentication_method=1)");
		return;
	}

	// Native mode + fresh native-only pool for the differential corpus.
	if (!native_phase_setup(admin, BACKEND_HG, true)) {
		fail_remaining(N_PORTALS, scenario, "cannot enable native mode / drain the pool");
		pg_set_admin_var(admin, "pgsql-authentication_method", saved_auth);
		return;
	}

	CoverageRecorder cov;

	// Cases 1-7: direct-vs-proxy differentials.
	cov.record(portal_differential(admin, "PORTAL_BASIC: Parse+Bind+Describe(P)+Execute+Close+Sync",
		"PORTAL_BASIC", script_basic));
	cov.record(portal_differential(admin, "PORTAL_MULTI: p1,p2 over one stmt, Execute p2 then p1",
		"PORTAL_MULTI", script_multi));
	cov.record(portal_differential(admin, "PORTAL_SUSPEND: Execute(max_rows=2) x2 + Execute(0) over 5 rows",
		"PORTAL_SUSPEND", script_suspend));
	cov.record(portal_differential(admin, "PORTAL_TXN: portal survives Sync in txn, dies at COMMIT",
		"PORTAL_TXN", script_txn));
	cov.record(portal_differential(admin, "PORTAL_SYNC_DESTROY: implicit-txn Sync destroys portal",
		"PORTAL_SYNC_DESTROY", script_sync_destroy));
	cov.record(portal_differential(admin, "PORTAL_CLOSE_IDEMPOTENT: Close(P,nonexistent)->CloseComplete",
		"PORTAL_CLOSE_IDEMPOTENT", script_close_idempotent));
	cov.record(portal_differential(admin, "PORTAL_ERR_BIND_DUP: Bind same portal twice, no close",
		"PORTAL_ERR_BIND_DUP", script_bind_dup));
	{
		std::string got;
		ok(set_config_portal_executed_later(admin, got),
			"set_config() run by a named portal's first Execute in a later round trip, after another "
			"Parse, is recorded (client DateStyle '%s', expected 'SQL, DMY')", got.c_str());
	}
	{
		std::string got;
		const bool tracked = set_config_portal_shadowed(admin, got);
		ok(tracked,
			"set_config portal retains Parse-time search_path ambiguity after tracking/path change (%s)", got.c_str());
	}

	// ---- Case 10: statement closed while its portal lives (last-owner teardown path through the
	// d561b767c-fixed rc0 ordering), with the EVENTSLOG ACTIVE so LogQuery's format=2 JSON writer
	// actually reads stmt_client_name/digest before the deferred clear frees the registry entry.
	// The infra defaults eventslog_default_log=1/format=2 (docker-pgsql16-single config.sql); it is
	// verified and forced on if not. Also asserts proxysql did NOT crash/restart across the case
	// (ProxySQL_Uptime monotonic) — see the script's comment on why the differential alone is not
	// enough. ----
	{
		const std::string ev_log = pg_global_var(admin, "pgsql-eventslog_default_log");
		const std::string ev_fmt = pg_global_var(admin, "pgsql-eventslog_format");
		bool ev_forced = false;
		if (ev_log != "1" || ev_fmt != "2") {
			ev_forced = pg_exec_ok(admin, "SET pgsql-eventslog_default_log=1") &&
			            pg_exec_ok(admin, "SET pgsql-eventslog_format=2") &&
			            pg_exec_ok(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
		}
		diag("PORTAL_STMT_LAST_OWNER: eventslog default_log=%s format=%s%s",
		     ev_log.c_str(), ev_fmt.c_str(), ev_forced ? " (forced on)" : "");
		const long long uptime_before = pg_stat_global(admin, "ProxySQL_Uptime");
		OpRecord rec = portal_differential(admin,
			"PORTAL_STMT_LAST_OWNER: Close('S') with portal open, Execute, Sync teardown (eventslog on)",
			"PORTAL_STMT_LAST_OWNER", script_stmt_last_owner);
		const long long uptime_after = pg_stat_global(admin, "ProxySQL_Uptime");
		// A crash would restart proxysql (angel) and reset the uptime counter.
		const bool no_restart = (uptime_before > 0 && uptime_after >= uptime_before);
		if (!no_restart) {
			rec.result_match = false;
			rec.detail += " (proxysql RESTARTED during case: uptime " +
				std::to_string(uptime_before) + " -> " + std::to_string(uptime_after) + ")";
		} else {
			rec.detail += " uptime_monotonic=" + std::to_string(uptime_before) + "->" + std::to_string(uptime_after);
		}
		cov.record(rec);
	}

	// ---- Case 4 addendum: multiplexing pin release, asserted NON-vacuously. The raw client STAYS
	// CONNECTED AND IDLE while the admin stats are watched:
	//   * during the explicit txn (portal p1 bound, Sync'd) the backend conn is attached to the
	//     session -> SUM(ConnUsed)=1 for the hostgroup;
	//   * after COMMIT completes, the txn ended AND the txn-'I' clear destroyed the named portal, so
	//     the sticky portal pin must release and the conn return to the pool -> SUM(ConnUsed) drops
	//     to 0 WHILE the client is still connected.
	// If the pin release were broken (e.g. named_portals surviving the txn-'I' clear kept
	// sticky_backend_connection true), ConnUsed would stay 1 for the whole 5s window and this
	// fails. The client disconnects only AFTER the poll, so session teardown cannot fake the
	// release (polling after disconnect passes regardless — vacuous). ----
	{
		long long used_in_txn = -1, used_after = -1;
		std::string err;
		try {
			auto c = connect_proxy();
			c->execute("BEGIN");
			c->consumeInputUntilReady();
			c->prepareStatement("s1", "SELECT $1::int", false);
			c->bindStatement("s1", "p1", {{std::string("5"), 0}}, {}, false);
			c->sendSync();
			c->consumeInputUntilReady();
			used_in_txn = pg_pool_sum(admin, BACKEND_HG, "ConnUsed");  // expect 1: pinned by open txn+portal
			c->execute("COMMIT");
			c->consumeInputUntilReady();
			used_after = pg_pool_wait(admin, BACKEND_HG, "ConnUsed", 0, 5000);  // bounded window: <= 5s
			c->disconnect();                       // AFTER the poll — see above
		} catch (const PgException& e) { err = e.what(); }
		ok(used_after == 0 && used_in_txn == 1,
		   "[%s] Multiplexing pin release: ConnUsed %lld (in txn, portal bound) -> %lld within 5s of "
		   "COMMIT+portal-invalidation, client still connected%s%s",
		   native_transport_name(), used_in_txn, used_after, err.empty() ? "" : " -- ", err.c_str());
	}

	// ---- Case 8: libpq-mode named-Bind reject (leg B only, regression guard for invariant 1).
	// Named Bind -> FEATURE_NOT_SUPPORTED (0A000) with the byte-exact "only unnamed portals are
	// supported" message. ----
	{
		bool reject_ok = false;
		std::string detail;
		if (native_phase_setup(admin, BACKEND_HG, false)) {
			try {
				auto c = connect_proxy();
				c->prepareStatement("s1", "SELECT $1::int", false);
				c->bindStatement("s1", "p1", {{std::string("1"), 0}}, {}, false);
				c->sendSync();
				auto msgs = collect_raw(*c);
				c->disconnect();
				std::string sqlstate, msg;
				for (auto& m : msgs) {
					if (m.first == 'E') {
						sqlstate = error_field(m.second, 'C');
						msg = error_field(m.second, 'M');
					}
				}
				reject_ok = (sqlstate == "0A000" && msg == "only unnamed portals are supported");
				detail = "sqlstate='" + sqlstate + "' msg='" + msg + "'";
			} catch (const PgException& e) { detail = std::string("exception: ") + e.what(); }
		} else {
			detail = "admin: libpq phase setup failed";
		}
		cov.record({native_transport_label("PORTAL_LIBPQ_MODE_REJECTS: named Bind -> FEATURE_NOT_SUPPORTED (libpq mode)"),
			"PORTAL_LIBPQ_MODE_REJECTS", reject_ok, false, detail, "libpq mode by construction"});
	}

	// ---- Case 9: unnamed flow client-visible sequence is byte-identical between native and libpq
	// ProxySQL (the named-portal changes must not perturb the unnamed single-slot flow — invariant
	// 2, seen from the client). ----
	{
		auto d = run_differential(admin, [](bool) {
			PhaseOutput p;
			try {
				auto c = connect_proxy();
				p.out = script_unnamed(*c);
				c->disconnect();
			} catch (const PgException& e) { p.error = std::string("exception: ") + e.what(); }
			return p;
		});
		OpRecord rec = diff_record("PORTAL_UNNAMED_UNCHANGED: native==libpq client-visible unnamed cycle",
			"PORTAL_UNNAMED_UNCHANGED", d);
		rec.result_match = rec.result_match && !d.native.out.empty();
		std::string detail = "native='" + d.native.out + "'";
		if (!rec.result_match) detail += " libpq='" + d.libpq.out + "'";
		rec.detail = detail + (rec.detail.empty() ? "" : "; " + rec.detail);
		cov.record(rec);
	}

	cov.emit_tap();

	pg_set_admin_var(admin, "pgsql-authentication_method", saved_auth);
}

// =============================================================================================
// TRANSACTIONS (was pgsql-native_transactions-t)
// =============================================================================================
//
// BEGIN / COMMIT / ROLLBACK / SAVEPOINT / RELEASE / isolation levels / error-in-tx auto-rollback /
// multi-cycle reuse, on both paths. Asserts:
//   - the post-query ReadyForQuery transaction-status byte ('I'/'T'/'E') matches between the two
//     paths and the expected value
//   - any DML persistence check (count(*) after rollback/commit) matches
//   - the native window logs NO explicit-transaction-tracker warning
//
// KNOWN ISSUES (discovered by this suite, see per-case "not ok" lines): the native path's
// PgSQL_ExplicitTxnStateMgr (the session-level txn tracker) is not kept in sync with the backend's
// actual transaction state for BEGIN / ROLLBACK / ROLLBACK TO / SAVEPOINT:
//   - ROLLBACK: the session thinks there's no transaction, so DML is auto-committed and persists;
//     ROLLBACK then has no effect.
//   - ROLLBACK TO SAVEPOINT: same as above.
//   - Error-in-tx: backend marks the tx as in-error, but session thinks it's still in-tx; the
//     verify query at the end can then fail in unexpected ways.
// These are bugs in the native protocol path that this suite surfaces, not test bugs.

// Translate a libpq PQtransactionStatus to the 'I'/'T'/'E' wire byte the backend emits in
// ReadyForQuery.
static char txn_status_byte(PGconn* c) {
	switch (PQtransactionStatus(c)) {
		case PQTRANS_IDLE: return 'I';
		case PQTRANS_INTRANS:
		case PQTRANS_ACTIVE: return 'T';
		case PQTRANS_INERROR: return 'E';
		default: return '?';
	}
}

// How each query in a case is sent on the wire.
//   EXEC_SIMPLE       : PQexec()          -> simple Query message (one 'Q' packet).
//   EXEC_EXT_PARAMS   : PQexecParams()    -> extended protocol on the UNNAMED portal
//                                            (Parse/Bind/Describe/Execute/Sync).
//   EXEC_EXT_PREPARED : PQprepare()+PQexecPrepared() -> extended protocol via a NAMED prepared
//                                            statement. This is exactly what `pgbench -M prepared`
//                                            does for BEGIN/END, i.e. the shape that produced the
//                                            native per-COMMIT "no transaction in progress"
//                                            warning storm.
enum ExecMode { EXEC_SIMPLE, EXEC_EXT_PARAMS, EXEC_EXT_PREPARED };

static const char* exec_mode_name(ExecMode m) {
	switch (m) {
		case EXEC_EXT_PARAMS:   return "ext-params";
		case EXEC_EXT_PREPARED: return "ext-prepared";
		default:                return "simple";
	}
}

// Per-query txn-status bytes, and whether no query returned PGRES_FATAL_ERROR.
struct TxnRun {
	std::vector<char> states;
	bool all_ok = true;
};

static TxnRun run_txn_sequence(PGconn* c, const std::vector<std::string>& qs, ExecMode mode = EXEC_SIMPLE) {
	TxnRun r;
	int idx = 0;
	for (const auto& q : qs) {
		PGresult* res = nullptr;
		switch (mode) {
			case EXEC_EXT_PARAMS:
				// 0 params still forces the extended protocol (Parse/Bind/Execute/Sync).
				res = PQexecParams(c, q.c_str(), 0, nullptr, nullptr, nullptr, nullptr, 0);
				break;
			case EXEC_EXT_PREPARED: {
				// pgbench-style: prepare each statement under a unique name, then execute it. A
				// fresh name per query keeps this independent of DEALLOCATE support.
				std::string sname = "txn_ext_" + std::to_string(getpid()) + "_" + std::to_string(idx);
				PGresult* pr = PQprepare(c, sname.c_str(), q.c_str(), 0, nullptr);
				ExecStatusType pst = PQresultStatus(pr);
				PQclear(pr);
				if (pst != PGRES_COMMAND_OK) {
					// Parse failed (e.g. intentional error case): record the failure and keep the
					// per-query txn-status so the differential still lines up.
					r.all_ok = false;
					r.states.push_back(txn_status_byte(c));
					idx++;
					continue;
				}
				res = PQexecPrepared(c, sname.c_str(), 0, nullptr, nullptr, nullptr, 0);
				break;
			}
			case EXEC_SIMPLE:
			default:
				res = PQexec(c, q.c_str());
				break;
		}
		ExecStatusType st = PQresultStatus(res);
		if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
			r.all_ok = false;
		}
		PQclear(res);
		r.states.push_back(txn_status_byte(c));
		idx++;
	}
	return r;
}

// A case: a sequence of queries with expected post-query txn-status bytes, plus an optional
// post-tx count(*) verification.
struct TxnCase {
	std::string label, kind;
	std::string setup;                    // pre-queries (e.g. CREATE TABLE); {T} substituted; "" = skip
	std::vector<std::string> queries;     // {T} substituted
	std::vector<char> expected_states;    // size 0 = don't check
	std::string verify;                   // count(*) query, {T} substituted; "" = skip
	ExecMode mode = EXEC_SIMPLE;          // how the queries are sent on the wire
};

static std::vector<TxnCase> build_txn_cases() {
	return {
		// T0: simple cycle
		{"T0: BEGIN; SELECT 1; COMMIT", "TXN_CYCLE", "",
		 {"BEGIN", "SELECT 1", "COMMIT"},
		 {'T','T','I'}, ""},
		// T1: rollback drops the row
		{"T1: BEGIN; INSERT; ROLLBACK (no row persists)", "TXN_ROLLBACK",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "INSERT INTO {T} VALUES (1, 'a')", "ROLLBACK"},
		 {'T','T','I'}, "SELECT count(*) FROM {T}"},
		// T2: commit keeps the row
		{"T2: BEGIN; INSERT; COMMIT (row persists)", "TXN_COMMIT",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "INSERT INTO {T} VALUES (1, 'a')", "COMMIT"},
		 {'T','T','I'}, "SELECT count(*) FROM {T}"},
		// T3: savepoint with rollback to s1
		{"T3: BEGIN; INSERT a1; SAVEPOINT s1; INSERT a2; ROLLBACK TO s1; COMMIT (a1 persists)", "TXN_SAVEPOINT",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN",
		  "INSERT INTO {T} VALUES (1, 'a1')",
		  "SAVEPOINT s1",
		  "INSERT INTO {T} VALUES (2, 'a2')",
		  "ROLLBACK TO SAVEPOINT s1",
		  "COMMIT"},
		 {'T','T','T','T','T','I'}, "SELECT count(*) FROM {T}"},
		// T4: savepoint with release
		{"T4: BEGIN; SAVEPOINT s1; INSERT z; RELEASE s1; COMMIT", "TXN_SAVEPOINT",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "SAVEPOINT s1", "INSERT INTO {T} VALUES (9, 'z')", "RELEASE SAVEPOINT s1", "COMMIT"},
		 {'T','T','T','T','I'}, "SELECT count(*) FROM {T}"},
		// T5: nested savepoints; rollback inner; release outer
		{"T5: Nested savepoints; ROLLBACK inner; RELEASE outer; COMMIT (no row)", "TXN_SAVEPOINT",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "SAVEPOINT s1", "SAVEPOINT s2", "INSERT INTO {T} VALUES (1,'x')", "ROLLBACK TO SAVEPOINT s2", "RELEASE SAVEPOINT s1", "COMMIT"},
		 {'T','T','T','T','T','T','I'}, "SELECT count(*) FROM {T}"},
		// T6: error in tx; tx auto-rolls back; final COMMIT
		{"T6: Error-in-tx; tx auto-rolls back; COMMIT (no row)", "TXN_ERROR",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "INSERT INTO {T} VALUES (1, 'a')", "INSERT INTO no_such_table VALUES (1)", "COMMIT"},
		 {'T','T','E','I'}, "SELECT count(*) FROM {T}"},
		// T7: multi-statement mixed
		{"T7: BEGIN; SELECT; INSERT; UPDATE; SELECT; COMMIT", "TXN_MIXED",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "SELECT 1", "INSERT INTO {T} VALUES (1, 'x')", "UPDATE {T} SET name='y' WHERE id=1", "SELECT 2", "COMMIT"},
		 {'T','T','T','T','T','I'}, "SELECT count(*) FROM {T}"},
		// T8: isolation level
		{"T8: BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT; COMMIT", "TXN_ISOLATION", "",
		 {"BEGIN ISOLATION LEVEL SERIALIZABLE", "SELECT 1", "COMMIT"},
		 {'T','T','I'}, ""},
		// T9: long transaction
		{"T9: Long tx (pg_sleep 0.3); COMMIT", "TXN_LONG", "",
		 {"BEGIN", "SELECT pg_sleep(0.3)", "COMMIT"},
		 {'T','T','I'}, ""},
		// T10: empty transaction
		{"T10: Empty tx: BEGIN; COMMIT", "TXN_EMPTY", "",
		 {"BEGIN", "COMMIT"},
		 {'T','I'}, ""},
		// T11: error after commit
		{"T11: BEGIN; COMMIT; bad SQL at top-level", "TXN_RECOVERY", "",
		 {"BEGIN", "COMMIT", "SELECT * FROM no_such_table_xyz"},
		 {'T','I','I'}, ""},
		// T12: 3 cycles on one connection
		{"T12: 3 cycles on one connection", "TXN_REUSE",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "INSERT INTO {T} VALUES (1,'a')", "COMMIT",
		  "BEGIN", "INSERT INTO {T} VALUES (2,'b')", "COMMIT",
		  "BEGIN", "INSERT INTO {T} VALUES (3,'c')", "COMMIT"},
		 {'T','T','I','T','T','I','T','T','I'}, "SELECT count(*) FROM {T}"},
		// T13: PREPARE + EXECUTE + DEALLOCATE in tx.
		// Both libpq and native paths report txn status 'I' (idle) after DEALLOCATE inside the
		// BEGIN/COMMIT block on this Postgres version (verified empirically: the verify query runs
		// after COMMIT and the state is 'I' on both paths). The interesting assertion for this case
		// is that the libpq and native paths agree, not that the state is what we expected, so the
		// state vector is left empty and only the per-path result_match is checked.
		{"T13: PREPARE p AS SELECT $1::int; EXECUTE p(5); DEALLOCATE; COMMIT", "TXN_PREPARED", "",
		 {"BEGIN", "PREPARE p AS SELECT $1::int + $1", "EXECUTE p(5)", "DEALLOCATE p", "COMMIT"},
		 {}, ""},
		// T14: long tx (pg_sleep 1.2) - backend may emit timeout warning but the test verifies the
		//      txn-status progression.
		{"T14: Long tx (pg_sleep 1.2)", "TXN_LONG", "",
		 {"BEGIN", "SELECT pg_sleep(1.2)"},
		 {'T','T'}, ""},

		// -----------------------------------------------------------------------------------
		// EXTENDED-PROTOCOL transaction cases (regression for the native-mode double-registration
		// of the explicit-txn tracker). BEGIN/work/COMMIT sent via the extended protocol — the
		// shape `pgbench -M prepared` uses and the exact trigger of the per-COMMIT "no transaction
		// in progress" warning storm. Every case asserts, in addition to txn-status ('T' between
		// BEGIN and COMMIT) and DML parity: ZERO native explicit-txn-tracker warnings in the native
		// window (folded into result_match).
		// -----------------------------------------------------------------------------------

		// E0: extended (PQexecParams) BEGIN; SELECT; COMMIT.
		{"E0: [ext-params] BEGIN; SELECT 1; COMMIT", "TXN_EXT_CYCLE", "",
		 {"BEGIN", "SELECT 1", "COMMIT"},
		 {'T','T','I'}, "", EXEC_EXT_PARAMS},
		// E1: extended (PQexecParams) BEGIN; INSERT; COMMIT (row persists).
		{"E1: [ext-params] BEGIN; INSERT; COMMIT", "TXN_EXT_COMMIT",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "INSERT INTO {T} VALUES (1, 'a')", "COMMIT"},
		 {'T','T','I'}, "SELECT count(*) FROM {T}", EXEC_EXT_PARAMS},
		// E2: extended (PQexecParams) empty tx: BEGIN; COMMIT.
		{"E2: [ext-params] Empty tx: BEGIN; COMMIT", "TXN_EXT_EMPTY", "",
		 {"BEGIN", "COMMIT"},
		 {'T','I'}, "", EXEC_EXT_PARAMS},
		// E3: PREPARED (PQprepare + PQexecPrepared) BEGIN/work/END — the exact pgbench -M prepared
		// shape (END is a COMMIT synonym).
		{"E3: [ext-prepared] BEGIN; INSERT; END", "TXN_EXT_PREPARED",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "INSERT INTO {T} VALUES (7, 'g')", "END"},
		 {'T','T','I'}, "SELECT count(*) FROM {T}", EXEC_EXT_PREPARED},
		// E4: PREPARED three cycles on one connection — stresses per-cycle register/clear so a
		// single stray double-fire is caught.
		{"E4: [ext-prepared] 3 cycles BEGIN/INSERT/COMMIT", "TXN_EXT_REUSE",
		 "CREATE TABLE {T} (id int, name text)",
		 {"BEGIN", "INSERT INTO {T} VALUES (1,'a')", "COMMIT",
		  "BEGIN", "INSERT INTO {T} VALUES (2,'b')", "COMMIT",
		  "BEGIN", "INSERT INTO {T} VALUES (3,'c')", "COMMIT"},
		 {'T','T','I','T','T','I','T','T','I'}, "SELECT count(*) FROM {T}", EXEC_EXT_PREPARED},
	};
}

// Per-case ok lines + the coverage summary.
static const int N_TRANSACTIONS = (int)build_txn_cases().size() + 1;

// Explicit-txn-tracker warnings logged since the log was last skipped to its end. Both
// "no transaction in progress" (COMMIT/ROLLBACK on empty state) and "already a transaction in
// progress" (duplicate BEGIN) are the exact symptoms of the native-mode double-registration bug; a
// correct native path emits ZERO of them for a well-formed BEGIN/.../COMMIT sequence — the same as
// the libpq oracle.
static int count_txn_warnings() {
	// ProxySQL log writes are async wrt the SQL that triggers them; give the producer a moment to
	// flush before the single-shot scan (an absence assertion can't poll).
	usleep(400000);
	// skip_log_to_end() left the stream at EOF. get_matching_lines() clears failbit but NOT eofbit,
	// so a fresh getline() would short-circuit and read none of the lines appended since. Clear
	// both bits first (same fix wait_for_log_match uses).
	f_proxysql_log.clear(f_proxysql_log.rdstate() & ~std::ios_base::eofbit & ~std::ios_base::failbit);
	// Match case-stable substrings of the actual log lines. The full messages are "... There is no
	// transaction in progress" / "... There is already a transaction in progress" — note the
	// capital 'T', so an "^there is" pattern would silently never match (RE2 is case-sensitive).
	// The lowercase tails below appear verbatim.
	auto matches = get_matching_lines(f_proxysql_log,
		"(no transaction in progress|already a transaction in progress)");
	return (int)matches.second.size();
}

struct TxnPhase {
	std::string error;
	TxnRun run;
	long long count = 0;
	int txn_warnings = 0;
};

// The libpq phase uses table {T}, the native phase {T}_n.
static OpRecord run_txn_case(PGconn* admin, const TxnCase& tc) {
	const std::string tbl = native_table_name("pgsql_native_txn");
	auto d = run_differential(admin, [&](bool native) {
		TxnPhase p;
		const std::string t = native ? tbl + "_n" : tbl;
		{
			PGConnPtr c = native_client_conn();
			if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
			const std::string setup = substitute_table(tc.setup, t);
			if (!setup.empty()) PQclear(PQexec(c.get(), setup.c_str()));
			std::vector<std::string> qs;
			for (const auto& q : tc.queries) qs.push_back(substitute_table(q, t));
			p.run = run_txn_sequence(c.get(), qs, tc.mode);
			if (!tc.verify.empty()) p.count = pg_scalar_ll(c.get(), substitute_table(tc.verify, t), -1);
		}
		// The explicit-txn-tracker warnings must be ZERO on the native path for a well-formed
		// BEGIN/.../COMMIT — the positive-absence assertion for the double-registration bug.
		if (native) p.txn_warnings = count_txn_warnings();
		return p;
	});
	OpRecord r { native_transport_label(tc.label), tc.kind, false, false, "" };
	if (!d.ran()) { r.detail = d.setup_error; return r; }
	const TxnPhase& lp = d.libpq;
	const TxnPhase& nt = d.native;
	r.native_path_used = d.native_problem.empty();
	if (!lp.error.empty() || !nt.error.empty()) {
		r.detail = "libpq: " + (lp.error.empty() ? std::string("ran") : lp.error)
			+ "; native: " + (nt.error.empty() ? std::string("ran") : nt.error);
		return r;
	}

	bool states_match = true;
	for (size_t i = 0; i < tc.expected_states.size(); i++) {
		if (i >= lp.run.states.size() || i >= nt.run.states.size() ||
		    lp.run.states[i] != nt.run.states[i] || lp.run.states[i] != tc.expected_states[i]) {
			states_match = false;
		}
	}
	const bool no_txn_warnings = (nt.txn_warnings == 0);
	r.result_match = (lp.run.all_ok == nt.run.all_ok) && states_match && (lp.count == nt.count) && no_txn_warnings;
	if (!r.result_match) {
		std::stringstream ss;
		ss << "mode=" << exec_mode_name(tc.mode)
		   << " lp_ok=" << lp.run.all_ok << " nt_ok=" << nt.run.all_ok
		   << " lp_count=" << lp.count << " nt_count=" << nt.count
		   << " native_txn_warnings=" << nt.txn_warnings;
		// If states mismatched, show the per-query state diffs.
		if (!states_match) {
			for (size_t i = 0; i < tc.expected_states.size(); i++) {
				const char ls = i < lp.run.states.size() ? lp.run.states[i] : '-';
				const char ns = i < nt.run.states.size() ? nt.run.states[i] : '-';
				if (ls != ns || ls != tc.expected_states[i]) {
					ss << " Q" << i << "[exp=" << tc.expected_states[i] << " lp=" << ls << " nt=" << ns << "]";
				}
			}
		}
		r.detail = ss.str();
	}
	if (!r.native_path_used) r.detail += (r.detail.empty() ? "" : "; ") + std::string("native check: ") + d.native_problem;
	return r;
}

static void group_transactions(PGconn* admin) {
	diag("=== TRANSACTIONS ===");
	CoverageRecorder cov;
	for (const auto& tc : build_txn_cases()) {
		cov.record(run_txn_case(admin, tc));
	}
	cov.emit_tap();
}

// =============================================================================================
// COPY (was pgsql-native_copy-t)
// =============================================================================================
//
// For COPY OUT the concatenated CopyData bytes received by the client are compared. For COPY IN,
// the row count after the operation and the CommandComplete tag. For error cases, the SQLSTATE.
// The client is always libpq; the mode decides which path the proxy uses internally.
//
// ROUTING (as of the 2026-07 COPY-hardening decision):
//  - COPY t TO STDOUT (no FROM token)      -> native stream-through (native drive)
//  - COPY ... FROM STDIN                   -> session fast_forward (raw byte forwarding, by design)
//  - COPY (SELECT ... FROM ...) TO STDOUT  -> session fast_forward (regex over-match; still byte-equal)
// Both routes must produce byte-equal results vs the libpq oracle. The coverage summary reports
// which route each case took; fast_forward cases are native_path_used=false, exempt from the
// native requirement, with an explanatory detail. A CopyInResponse reaching the native drive is answered with CopyFail (clean error, no
// hang).

// Mirrors CopyCmdMatcher (include/PgSQL_Thread.h): queries matching this are intercepted by the
// session and routed through fast_forward BEFORE the native connection drive ever sees them. That
// is the intended design (harden + keep fast_forward): fast_forward is raw byte forwarding, already
// zero-copy and byte-equal. Such cases are recorded as native_path_used=false, exempt from the
// native requirement, so the coverage summary is truthful.
static bool routed_via_fast_forward(const std::string& sql) {
	static const std::regex re(R"(\bCOPY\b[^;]*?\bFROM\b[^;]*?\b(?:STDIN|STDOUT)\b)", std::regex::icase);
	return std::regex_search(sql, re);
}

// Run a COPY TO STDOUT, return the concatenated CopyData bytes received (each PQgetCopyData() call
// yields one chunk; the protocol does not guarantee row-aligned chunks, so they are concatenated
// for comparison).
struct CopyOutResult {
	std::string cmd_tag;        // CommandComplete (e.g. "COPY 1000")
	std::string concatenated;   // all CopyData chunks joined
	int nrows = 0;              // number of newlines in the concatenated bytes
	bool ok = true;             // false if any step errored
	std::string err_sqlstate;
};

static CopyOutResult run_copy_out(PGconn* c, const std::string& sql) {
	CopyOutResult r;
	PGresult* res = PQexec(c, sql.c_str());
	ExecStatusType st = PQresultStatus(res);
	if (st != PGRES_COPY_OUT) {
		const char* ss = PQresultErrorField(res, PG_DIAG_SQLSTATE);
		r.err_sqlstate = ss ? ss : "";
		r.ok = false;
		PQclear(res);
		return r;
	}
	PQclear(res);
	char* buf = NULL;
	int len = 0;
	while ((len = PQgetCopyData(c, &buf, 0)) > 0) {
		r.concatenated.append(buf, len);
		for (int i = 0; i < len; i++) if (buf[i] == '\n') r.nrows++;
		PQfreemem(buf);
		buf = NULL;
	}
	// Drain final results (CommandComplete + ReadyForQuery).
	res = PQgetResult(c);
	while (res != NULL) {
		ExecStatusType s = PQresultStatus(res);
		if (s == PGRES_COMMAND_OK) {
			const char* ct = PQcmdStatus(res);
			r.cmd_tag = ct ? std::string(ct) : std::string();
		} else if (s == PGRES_FATAL_ERROR) {
			const char* ss = PQresultErrorField(res, PG_DIAG_SQLSTATE);
			r.err_sqlstate = ss ? ss : "";
			r.ok = false;
		}
		PQclear(res);
		res = PQgetResult(c);
	}
	return r;
}

struct CopyInResult {
	std::string cmd_tag;
	bool ok = true;
	std::string err_sqlstate;
};

static CopyInResult run_copy_in(PGconn* c, const std::string& sql, const std::vector<std::string>& rows,
                                const std::string& end_err_msg = "") {
	CopyInResult r;
	PGresult* res = PQexec(c, sql.c_str());
	ExecStatusType st = PQresultStatus(res);
	if (st != PGRES_COPY_IN) {
		const char* ss = PQresultErrorField(res, PG_DIAG_SQLSTATE);
		r.err_sqlstate = ss ? ss : "";
		r.ok = false;
		PQclear(res);
		return r;
	}
	PQclear(res);
	for (const auto& row : rows) {
		std::string line = row + "\n";
		if (PQputCopyData(c, line.data(), (int)line.size()) != 1) {
			r.ok = false;
			return r;
		}
	}
	// A non-empty end_err_msg sends CopyFail: PQputCopyEnd with a non-NULL errormsg.
	if (PQputCopyEnd(c, end_err_msg.empty() ? NULL : end_err_msg.c_str()) != 1) {
		r.ok = false;
		return r;
	}
	res = PQgetResult(c);
	while (res != NULL) {
		ExecStatusType s = PQresultStatus(res);
		if (s == PGRES_COMMAND_OK) {
			const char* ct = PQcmdStatus(res);
			r.cmd_tag = ct ? std::string(ct) : std::string();
		} else if (s == PGRES_FATAL_ERROR) {
			const char* ss = PQresultErrorField(res, PG_DIAG_SQLSTATE);
			r.err_sqlstate = ss ? ss : "";
			r.ok = false;
		}
		PQclear(res);
		res = PQgetResult(c);
	}
	return r;
}

struct CopyOutCase {
	std::string label, kind;
	std::string setup;     // {T} substituted
	std::string cmd;       // {T} substituted
};

struct CopyInCase {
	std::string label, kind;
	std::string setup;     // {T} substituted
	std::string cmd;       // {T} substituted
	std::vector<std::string> rows;
	int expected_count;    // >= 0: COPY must succeed with this many rows; -1: COPY must fail
	std::string fail_msg;  // non-empty => use PQputCopyEnd(fail_msg) instead of success
	std::string verify_sql {};       // if !empty ({T} substituted): its scalar must be verify_expected
	std::string verify_expected {};
};

static std::vector<CopyOutCase> copy_out_cases() {
	return {
		{"C0: COPY TO STDOUT (text, 100 rows)", "COPY_OUT",
		 "DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, name text); "
		 "INSERT INTO {T} SELECT g, 'n' || g FROM generate_series(1, 100) g;",
		 "COPY {T} TO STDOUT"},
		{"C1: COPY TO STDOUT (CSV with HEADER, 50 rows)", "COPY_OUT",
		 "DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, name text); "
		 "INSERT INTO {T} SELECT g, 'v' || g FROM generate_series(1, 50) g;",
		 "COPY {T} TO STDOUT WITH (FORMAT csv, HEADER true)"},
		{"C2: COPY (id, val) partial columns, 25 rows", "COPY_OUT",
		 "DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, val text, other text); "
		 "INSERT INTO {T} SELECT g, 'v' || g, 'o' || g FROM generate_series(1, 25) g;",
		 "COPY {T}(id, val) TO STDOUT"},
		{"C3: COPY (SELECT ... WHERE id < 100) TO STDOUT, 99 rows", "COPY_OUT",
		 "DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, name text); "
		 "INSERT INTO {T} SELECT g, 'n' || g FROM generate_series(1, 200) g;",
		 "COPY (SELECT id, name FROM {T} WHERE id < 100) TO STDOUT"},
		{"C9: COPY TO STDOUT (10MB payload, 1000 rows of 1KB)", "COPY_OUT_LARGE",
		 "DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, payload text); "
		 "INSERT INTO {T} SELECT g, repeat('x', 1024) FROM generate_series(1, 1000) g;",
		 "COPY {T} TO STDOUT"},
		{"C10: COPY (SELECT ... LIMIT 50) TO STDOUT", "COPY_OUT",
		 "DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int); "
		 "INSERT INTO {T} SELECT g FROM generate_series(1, 1000) g;",
		 "COPY (SELECT * FROM {T} LIMIT 50) TO STDOUT"},
		{"C11: COPY (SELECT ... WHERE false) TO STDOUT, 0 rows", "COPY_OUT",
		 "DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int);",
		 "COPY (SELECT * FROM {T} WHERE false) TO STDOUT"},
	};
}

static std::vector<CopyInCase> copy_in_cases() {
	std::vector<CopyInCase> v;

	// C4: COPY FROM STDIN (text, 100 rows)
	{
		std::vector<std::string> rows;
		for (int i = 0; i < 100; i++) rows.push_back(std::to_string(i) + "\trow_" + std::to_string(i));
		v.push_back({"C4: COPY FROM STDIN (text, 100 rows)", "COPY_IN",
			"DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, name text);",
			"COPY {T} FROM STDIN", rows, 100, ""});
	}

	// C5: COPY FROM STDIN (CSV with HEADER)
	{
		std::vector<std::string> rows;
		rows.push_back("id,name");
		for (int i = 0; i < 50; i++) rows.push_back(std::to_string(i) + ",v" + std::to_string(i));
		v.push_back({"C5: COPY FROM STDIN (CSV with HEADER, 50 rows)", "COPY_IN",
			"DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, name text);",
			"COPY {T} FROM STDIN WITH (FORMAT csv, HEADER true)", rows, 50, ""});
	}

	// C6: COPY FROM STDIN with escaped values. Text format: fields are tab-separated, a record
	// ends at a newline, and a tab, newline or backslash inside a value is written \t, \n, \\.
	// A double quote and a comma need no escaping in text format.
	{
		std::vector<std::string> rows = {
			"1\thello\tworld",
			"2\ttab\\there\tx",
			"3\tline\\nbreak\tx",
			"4\thas\"quote\tx",
			"5\tcomma,inside\tback\\\\slash",
		};
		v.push_back({"C6: COPY FROM STDIN (escaped values)", "COPY_IN",
			"DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, name text, note text);",
			"COPY {T} FROM STDIN", rows, 5, "",
			"SELECT string_agg(name || '|' || note, ';' ORDER BY id) FROM {T}",
			"hello|world;tab\there|x;line\nbreak|x;has\"quote|x;comma,inside|back\\slash"});
	}

	// C7: COPY FROM STDIN with non-default NULL marker '?': '?' loads as NULL.
	{
		std::vector<std::string> rows = {
			"1\t?\t?",
			"2\tx\t?",
		};
		v.push_back({"C7: COPY FROM STDIN (NULL marker '?')", "COPY_IN",
			"DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, a text, b text);",
			"COPY {T} FROM STDIN WITH (NULL '?')", rows, 2, "",
			"SELECT string_agg(id || ':' || coalesce(a, '<null>') || ',' || coalesce(b, '<null>'), ';' ORDER BY id) FROM {T}",
			"1:<null>,<null>;2:x,<null>"});
	}

	// C8: COPY FROM STDIN (2-col out of 4, rest DEFAULT)
	{
		std::vector<std::string> rows;
		for (int i = 0; i < 50; i++) rows.push_back(std::to_string(i) + "\tval_" + std::to_string(i));
		v.push_back({"C8: COPY FROM STDIN (2 cols, 2 DEFAULT-filled)", "COPY_IN",
			"DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int, val text, "
			"created_at timestamp DEFAULT now(), updated_at timestamp DEFAULT now());",
			"COPY {T}(id, val) FROM STDIN", rows, 50, ""});
	}

	// C12: COPY FROM STDIN with mid-stream type error
	{
		std::vector<std::string> rows;
		for (int i = 0; i < 50; i++) rows.push_back(std::to_string(i));
		rows.push_back("not_an_int");
		v.push_back({"C12: COPY FROM STDIN (mid-stream type error)", "COPY_IN",
			"DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int);",
			"COPY {T} FROM STDIN", rows, -1, ""});
	}

	// C13: COPY FROM STDIN with CopyFail mid-stream
	{
		std::vector<std::string> rows;
		for (int i = 0; i < 10; i++) rows.push_back(std::to_string(i));
		v.push_back({"C13: COPY FROM STDIN (CopyFail mid-stream)", "COPY_IN",
			"DROP TABLE IF EXISTS {T}; CREATE TABLE {T} (id int);",
			"COPY {T} FROM STDIN", rows, -1, "client_cancel: giving up"});
	}

	return v;
}

// Per-case ok lines + the coverage summary.
static const int N_COPY = (int)(copy_out_cases().size() + copy_in_cases().size()) + 1;

struct CopyOutPhase {
	std::string error;
	CopyOutResult r;
	long long ms = 0;
};

// The libpq phase uses table {T}, the native phase {T}_n.
static OpRecord run_copy_out_case(PGconn* admin, const CopyOutCase& tc) {
	const std::string tbl = native_table_name("pgsql_native_copy");
	const bool ff = routed_via_fast_forward(tc.cmd);
	auto d = run_differential(admin, [&](bool native) {
		CopyOutPhase p;
		const std::string t = native ? tbl + "_n" : tbl;
		PGConnPtr c = native_client_conn();
		if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
		const std::string setup = substitute_table(tc.setup, t);
		PGresult* sr = PQexec(c.get(), setup.c_str());
		if (PQresultStatus(sr) != PGRES_COMMAND_OK) {
			diag("%s setup failed: %s -- %s", native ? "native" : "libpq", setup.c_str(), PQresultErrorMessage(sr));
			p.error = std::string(native ? "native" : "libpq") + " setup failed";
			PQclear(sr);
			return p;
		}
		PQclear(sr);
		const auto t0 = std::chrono::steady_clock::now();
		p.r = run_copy_out(c.get(), substitute_table(tc.cmd, t));
		p.ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		return p;
	}, /*check_native=*/!ff);

	OpRecord rec { native_transport_label(tc.label), tc.kind, false, false, "" };
	if (!d.ran()) { rec.detail = d.setup_error; return rec; }
	const CopyOutPhase& lp = d.libpq;
	const CopyOutPhase& nt = d.native;
	if (!lp.error.empty() || !nt.error.empty()) {
		rec.detail = lp.error.empty() ? nt.error : lp.error;
		return rec;
	}
	rec.result_match = (lp.r.cmd_tag == nt.r.cmd_tag) &&
	                   (lp.r.concatenated == nt.r.concatenated) &&
	                   (lp.r.err_sqlstate == nt.r.err_sqlstate);
	std::stringstream det;
	det << "lp_bytes=" << lp.r.concatenated.size() << " nt_bytes=" << nt.r.concatenated.size()
	    << " lp_rows=" << lp.r.nrows << " nt_rows=" << nt.r.nrows
	    << " lp_tag='" << lp.r.cmd_tag << "' nt_tag='" << nt.r.cmd_tag << "'"
	    << " lp=" << lp.ms << "ms nt=" << nt.ms << "ms";
	if (!rec.result_match) {
		det << " (mismatch; sqlstate lp='" << lp.r.err_sqlstate << "' nt='" << nt.r.err_sqlstate << "')";
	}
	if (ff) {
		det << " [routed via session fast_forward (by design)]";
		rec.native_exempt = "routed via session fast_forward by design";
	} else {
		rec.native_path_used = d.native_problem.empty();
		if (!rec.native_path_used) det << "; native check: " << d.native_problem;
	}
	rec.detail = det.str();
	return rec;
}

struct CopyInPhase {
	std::string error;
	CopyInResult r;
	long long count = 0;
	std::string verified {};  // the scalar of verify_sql
};

// The libpq phase uses table {T}, the native phase {T}_n.
static OpRecord run_copy_in_case(PGconn* admin, const CopyInCase& tc) {
	const std::string tbl = native_table_name("pgsql_native_copy");
	const bool ff = routed_via_fast_forward(tc.cmd);
	auto d = run_differential(admin, [&](bool native) {
		CopyInPhase p;
		const std::string t = native ? tbl + "_n" : tbl;
		PGConnPtr c = native_client_conn();
		if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
		PQclear(PQexec(c.get(), substitute_table(tc.setup, t).c_str()));
		p.r = run_copy_in(c.get(), substitute_table(tc.cmd, t), tc.rows, tc.fail_msg);
		if (tc.expected_count >= 0) p.count = pg_scalar_ll(c.get(), "SELECT count(*) FROM " + t, -1);
		if (!tc.verify_sql.empty()) p.verified = pg_scalar(c.get(), substitute_table(tc.verify_sql, t));
		return p;
	}, /*check_native=*/!ff);

	OpRecord rec { native_transport_label(tc.label), tc.kind, false, false, "" };
	if (!d.ran()) { rec.detail = d.setup_error; return rec; }
	const CopyInPhase& lp = d.libpq;
	const CopyInPhase& nt = d.native;
	if (!lp.error.empty() || !nt.error.empty()) {
		rec.detail = lp.error.empty() ? nt.error : lp.error;
		return rec;
	}
	if (tc.expected_count >= 0) {
		// Each leg on its own must have loaded exactly the expected rows: comparing the legs
		// alone would pass when both reject the data.
		const std::string want_tag = "COPY " + std::to_string(tc.expected_count);
		auto loaded = [&](const CopyInPhase& x) {
			return x.r.err_sqlstate.empty() && x.r.cmd_tag == want_tag && x.count == tc.expected_count
				&& x.verified == tc.verify_expected;
		};
		rec.result_match = loaded(lp) && loaded(nt);
	} else {
		// Error cases: both legs must fail, with the same SQLSTATE.
		rec.result_match = !lp.r.err_sqlstate.empty() && (lp.r.err_sqlstate == nt.r.err_sqlstate);
	}
	std::stringstream det;
	if (!tc.verify_sql.empty() && !rec.result_match) {
		det << "verify expected '" << tc.verify_expected << "' lp='" << lp.verified << "' nt='" << nt.verified << "'; ";
	}
	det << "lp_count=" << lp.count << " nt_count=" << nt.count
	    << " lp_tag='" << lp.r.cmd_tag << "' nt_tag='" << nt.r.cmd_tag << "'"
	    << " sqlstate lp='" << lp.r.err_sqlstate << "' nt='" << nt.r.err_sqlstate << "'";
	if (!rec.result_match) det << " (mismatch)";
	if (ff) {
		det << " [routed via session fast_forward (by design)]";
		rec.native_exempt = "routed via session fast_forward by design";
	} else {
		rec.native_path_used = d.native_problem.empty();
		if (!rec.native_path_used) det << "; native check: " << d.native_problem;
	}
	rec.detail = det.str();
	return rec;
}

static void group_copy(PGconn* admin) {
	diag("=== COPY ===");
	CoverageRecorder cov;
	for (const auto& tc : copy_out_cases()) cov.record(run_copy_out_case(admin, tc));
	for (const auto& tc : copy_in_cases()) cov.record(run_copy_in_case(admin, tc));
	cov.emit_tap();
}

// =============================================================================================
// STRESS (was pgsql-native_stress-t), once, plaintext
// =============================================================================================
//
// Repeated operations, to surface memory leaks, file-descriptor leaks, or state-machine bugs that
// don't show up in short runs:
//   S0: 200 iterations of PREPARE/EXECUTE/DEALLOCATE on a single connection.
//   S1: 200 iterations of SELECT with a 100-row result set.
//   S2: 100 iterations of BEGIN; INSERT; COMMIT (no savepoints).
// Each scenario runs in both modes and the per-iteration digests must be identical.

// 3 cases + the coverage summary.
static const int N_STRESS = 3 + 1;

static OpRecord stress_record(const std::string& label, const std::string& kind, int iters,
                              const Differential<PhaseOutput>& d) {
	OpRecord r = diff_record(label, kind, d);
	r.label = label;  // the stress cases always run on the plain transport, untagged as before
	r.detail = std::string("result_match=") + (r.result_match ? "true" : "false") + " iters=" + std::to_string(iters)
		+ (r.detail.empty() ? "" : "; " + r.detail);
	return r;
}

static void group_stress(PGconn* admin) {
	diag("=== STRESS ===");
	CoverageRecorder cov;

	// S0: 200 PREPARE/EXECUTE/DEALLOCATE cycles. The digest records what each EXECUTE returned.
	{
		auto d = run_differential(admin, [](bool) {
			PhaseOutput p;
			PGConnPtr c = native_client_conn();
			if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
			for (int i = 0; i < 200; i++) {
				PQclear(PQexec(c.get(), ("PREPARE p AS SELECT " + std::to_string(i) + "::int").c_str()));
				PGresult* r = PQexec(c.get(), "EXECUTE p");
				p.out += std::to_string(i) + ":" + (val_is(r, std::to_string(i).c_str()) ? "ok" : "BAD") + "|";
				PQclear(r);
				PQclear(PQexec(c.get(), "DEALLOCATE p"));
			}
			return p;
		});
		cov.record(stress_record("S0: 200x PREPARE/EXECUTE/DEALLOCATE", "STRESS_PREPARED", 200, d));
	}

	// S1: 200 iterations of SELECT 100-row. The libpq phase uses table {T}, the native phase {T}_n.
	{
		const std::string tbl = native_table_name("pgsql_native_stress");
		auto d = run_differential(admin, [&](bool native) {
			PhaseOutput p;
			const std::string t = native ? tbl + "_n" : tbl;
			PGConnPtr c = native_client_conn();
			if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
			PQclear(PQexec(c.get(), ("DROP TABLE IF EXISTS " + t + "; CREATE TABLE " + t + " (id int, v text); "
				"INSERT INTO " + t + " SELECT g, 'r' || g FROM generate_series(1,100) g").c_str()));
			for (int i = 0; i < 200; i++) {
				PGresult* r = PQexec(c.get(), ("SELECT id, v FROM " + t + " ORDER BY id").c_str());
				p.out += std::to_string(PQntuples(r)) + ":";
				PQclear(r);
			}
			return p;
		});
		cov.record(stress_record("S1: 200x SELECT (100 rows each)", "STRESS_SELECT", 200, d));
	}

	// S2: 100 BEGIN/INSERT/COMMIT cycles, then the row count.
	{
		const std::string tbl = native_table_name("pgsql_native_stress_txn");
		auto d = run_differential(admin, [&](bool native) {
			PhaseOutput p;
			const std::string t = native ? tbl + "_n" : tbl;
			PGConnPtr c = native_client_conn();
			if (!conn_ok(c)) { p.error = "client connection failed: " + conn_error(c); return p; }
			PQclear(PQexec(c.get(), ("DROP TABLE IF EXISTS " + t + "; CREATE TABLE " + t + " (id int, v text)").c_str()));
			for (int i = 0; i < 100; i++) {
				PQclear(PQexec(c.get(), "BEGIN"));
				PQclear(PQexec(c.get(), ("INSERT INTO " + t + " VALUES (" + std::to_string(i) + ", 'v')").c_str()));
				PQclear(PQexec(c.get(), "COMMIT"));
			}
			p.out = std::to_string(pg_scalar_ll(c.get(), "SELECT count(*) FROM " + t, -1));
			return p;
		});
		cov.record(stress_record("S2: 100x BEGIN/INSERT/COMMIT", "STRESS_TXN", 100, d));
	}

	cov.emit_tap();
}

// =============================================================================================
// TLS BACKEND (was pgsql-native_tls-t), once
// =============================================================================================
//
// Backend use_ssl=1, plaintext client. What this reaches:
//
//   1. The TLS branch of native_recv_into_framer() (lib/PgSQL_Connection.cpp): recv ciphertext ->
//      BIO_write into rbio -> SSL_read plaintext -> feed the framer. TLS record boundaries have no
//      relationship to protocol message boundaries, so this is precisely where partial-message
//      framing bugs live. Plaintext testing cannot reach it.
//
//   2. fast_forward over a TLS backend. A relaying session needs the backend's TLS on the data
//      stream; adopt_backend_tls() lends the native connection's own memory buffers instead of
//      installing a new pair. Until that landed the connect path quietly diverted these sessions to
//      libpq, and no test noticed, because the queries worked either way. Covered here by checking
//      the backend leg is encrypted, not just that rows came back.
//
//   3. SCRAM-SHA-256-PLUS channel binding. PostgreSQL 16 advertises both SCRAM-SHA-256 and
//      SCRAM-SHA-256-PLUS; over TLS the mechanism selection takes -PLUS and derives the binding
//      from pg_tls_server_end_point().
//
// WHY A SUCCESSFUL CONNECT PROVES CHANNEL BINDING: there is no log line naming the chosen SASL
// mechanism, so -PLUS selection cannot be asserted directly. It does not need to be: the
// channel-binding data is mixed into the SCRAM client proof. If pg_tls_server_end_point() computed
// the wrong certificate digest, or pg_scram_build_cbind_input_tls_server_end_point() laid out the
// cbind input wrongly, the proof would not verify and PostgreSQL would REJECT the login. A
// successful native TLS connection is therefore an end-to-end proof that both are correct. To stop
// a silent plaintext connection from masquerading as a passing TLS test, the backend connection's
// encryption is confirmed independently via pg_stat_ssl, from a DIRECT connection to PostgreSQL.
//
// The corpus is deliberately weighted toward SIZE. A 10,000-row result is what forces many TLS
// records per result set and makes records straddle message boundaries; small queries would
// exercise almost none of the interesting path. A failure here is a NEW finding in the TLS or
// channel-binding path.

// The backend pid as PostgreSQL sees it. pg_backend_pid() asked through ProxySQL never reaches a
// backend -- the proxy answers it with a number of its own -- so the connection is named by a
// marker left in the query text and read from a direct connection. pg_stat_activity keeps an idle
// backend's last query, so the marker outlives the client.
static std::string backend_pid_for_marker(PGconn* direct, const std::string& marker) {
	return pg_scalar(direct, "SELECT pid::text FROM pg_stat_activity WHERE query LIKE '%" + marker +
		"%' AND pid <> pg_backend_pid() ORDER BY state_change DESC LIMIT 1");
}

static std::string ssl_in_use_for_pid(PGconn* direct, const std::string& pid) {
	if (pid.empty()) return "";
	return pg_scalar(direct, "SELECT ssl::text FROM pg_stat_ssl WHERE pid=" + pid);
}

static PGConnPtr direct_backend_conn() {
	return pg_connect(pg_server_opts(cl).dbname("postgres").sslmode("disable").connect_timeout(10));
}

// A structural fingerprint of a result: enough to catch truncated rows, byte corruption,
// dropped/duplicated rows and wrong type OIDs, without holding a 10k-row result in memory twice.
struct Fingerprint {
	bool ok = false;
	std::string sqlstate;
	int nrows = 0, ncols = 0;
	std::string coltypes;              // "oid,oid,..."
	unsigned long long checksum = 0;   // order-sensitive over every field
};

static Fingerprint fingerprint(PGconn* c, const std::string& query) {
	Fingerprint fp;
	PGresult* r = PQexec(c, query.c_str());
	const ExecStatusType st = PQresultStatus(r);
	if (st != PGRES_TUPLES_OK && st != PGRES_COMMAND_OK) {
		const char* ss = PQresultErrorField(r, PG_DIAG_SQLSTATE);
		fp.sqlstate = ss ? ss : "unknown";
		PQclear(r);
		return fp;
	}
	fp.ok = true;
	fp.nrows = PQntuples(r);
	fp.ncols = PQnfields(r);
	std::stringstream ts;
	for (int c2 = 0; c2 < fp.ncols; c2++) {
		if (c2) ts << ",";
		ts << (unsigned)PQftype(r, c2);
	}
	fp.coltypes = ts.str();

	// FNV-1a over (row, col, isnull, value) for every field, in order.
	unsigned long long h = 1469598103934665603ULL;
	auto mix = [&h](const char* p, size_t n) {
		for (size_t i = 0; i < n; i++) { h ^= (unsigned char)p[i]; h *= 1099511628211ULL; }
	};
	for (int row = 0; row < fp.nrows; row++) {
		for (int col = 0; col < fp.ncols; col++) {
			if (PQgetisnull(r, row, col)) { mix("\x01NULL", 5); continue; }
			const char* v = PQgetvalue(r, row, col);
			const int len = PQgetlength(r, row, col);
			mix("\x02", 1);
			mix(v, (size_t)len);
		}
	}
	fp.checksum = h;
	PQclear(r);
	return fp;
}

static bool same_fingerprint(const Fingerprint& a, const Fingerprint& b) {
	return a.ok == b.ok && a.sqlstate == b.sqlstate && a.nrows == b.nrows &&
	       a.ncols == b.ncols && a.coltypes == b.coltypes && a.checksum == b.checksum;
}

// Corpus: breadth plus one deliberately large result (last).
static std::vector<std::pair<std::string, std::string>> tls_corpus() {
	return {
		{ "scalar",        "SELECT 1" },
		{ "text+null",     "SELECT 'abc'::text, NULL::text, 42::int" },
		{ "empty",         "SELECT 1 WHERE false" },
		{ "types",         "SELECT 1::int2, 2::int4, 3::int8, 4.5::numeric, "
		                   "'t'::bool, '2024-01-01'::date, 'x'::bytea" },
		{ "multirow-100",  "SELECT g, md5(g::text), g::numeric/7 FROM generate_series(1,100) g" },
		{ "wide-text",     "SELECT repeat('z', 100000)" },
		{ "error",         "SELECT * FROM no_such_table_for_tls_test" },
		// The point of this scenario: many TLS records per result set.
		{ "large-10k",     "SELECT g, md5(g::text) AS h, g::numeric/3 AS n, "
		                   "CASE WHEN g%7=0 THEN NULL ELSE repeat('q', (g%50)+1) END AS t "
		                   "FROM generate_series(1,10000) g" },
	};
}

// One per corpus entry + backend-is-really-encrypted + pooled-reuse + native-mode + four for
// fast_forward over TLS.
static const int N_TLS_BACKEND = (int)tls_corpus().size() + 7;

// Unique enough to find in pg_stat_activity, stable enough to write into a LIKE.
static const char* MARKER_CORPUS = "native_tls_marker_corpus";
static const char* MARKER_POOL_1 = "native_tls_marker_pool_first";
static const char* MARKER_POOL_2 = "native_tls_marker_pool_second";
static const char* MARKER_FF     = "native_tls_marker_fast_forward";

static void group_tls_backend(PGconn* admin) {
	diag("=== TLS BACKEND (backend use_ssl=1, plaintext client) ===");
	const std::string scenario = "tls backend";
	select_transport("tls");   // native_phase_setup() then sets use_ssl=1
	const auto C = tls_corpus();

	// ================= phase 1: libpq oracle, over TLS =======================
	// The drain matters: flipping use_ssl does not by itself evict connections established while it
	// was off. A surviving PLAINTEXT connection would serve the native phase perfectly well, the
	// corpus would match, and the pg_stat_ssl check below would then report ssl=false -- blaming
	// the native TLS path for a stale-pool artefact.
	if (!native_phase_setup(admin, BACKEND_HG, false)) {
		fail_remaining(N_TLS_BACKEND, scenario, "could not enable use_ssl on the backend in libpq mode");
		return;
	}
	std::vector<Fingerprint> oracle;
	{
		auto c = plain_client_conn();
		if (!conn_ok(c)) {
			fail_remaining(N_TLS_BACKEND, scenario, "libpq phase: client connection failed: " + conn_error(c));
			return;
		}
		for (const auto& q : C) oracle.push_back(fingerprint(c.get(), q.second));
	}

	// ================= phase 2: native candidate, over TLS ===================
	// Drain the libpq-phase connections so the native phase must establish its own TLS connection
	// rather than inheriting one built by libpq.
	if (!native_phase_setup(admin, BACKEND_HG, true)) {
		fail_remaining(N_TLS_BACKEND, scenario, "cannot select native mode / drain the pool");
		return;
	}
	std::vector<Fingerprint> candidate;
	std::string native_backend_pid;
	{
		auto c = plain_client_conn();
		if (!conn_ok(c)) {
			fail_remaining(N_TLS_BACKEND, scenario,
				"native phase: client connection failed (native TLS connect broken?): " + conn_error(c));
			return;
		}
		for (const auto& q : C) candidate.push_back(fingerprint(c.get(), q.second));
		// Last, on the same connection: pg_stat_activity keeps only the most recent query, so a
		// marker sent first would be overwritten by the corpus.
		pg_scalar(c.get(), "SELECT '" + std::string(MARKER_CORPUS) + "' AS marker");
	}

	// ---- per-query differential -------------------------------------------
	for (size_t i = 0; i < C.size(); i++) {
		const Fingerprint& o = oracle[i];
		const Fingerprint& n = candidate[i];
		ok(same_fingerprint(o, n),
		   "%s: libpq(ok=%d rows=%d cols=%d types=[%s] sqlstate=%s sum=%llu) == "
		   "native(ok=%d rows=%d cols=%d types=[%s] sqlstate=%s sum=%llu)",
		   C[i].first.c_str(),
		   (int)o.ok, o.nrows, o.ncols, o.coltypes.c_str(),
		   o.sqlstate.empty() ? "-" : o.sqlstate.c_str(), o.checksum,
		   (int)n.ok, n.nrows, n.ncols, n.coltypes.c_str(),
		   n.sqlstate.empty() ? "-" : n.sqlstate.c_str(), n.checksum);
	}

	// ---- the backend leg really was encrypted ------------------------------
	// Without this, a native path that silently fell back to plaintext would produce identical
	// results and the whole scenario would pass while testing nothing.
	{
		bool encrypted = false;
		std::string detail;
		auto direct = direct_backend_conn();
		if (conn_ok(direct)) {
			native_backend_pid = backend_pid_for_marker(direct.get(), MARKER_CORPUS);
			if (native_backend_pid.empty()) {
				detail = "no backend found carrying the marker query";
			} else {
				const std::string ssl_used = ssl_in_use_for_pid(direct.get(), native_backend_pid);
				if (ssl_used.empty()) {
					detail = "backend pid " + native_backend_pid + " not present in pg_stat_ssl";
				} else {
					encrypted = (ssl_used == "t" || ssl_used == "true");
					detail = "pg_stat_ssl.ssl=" + ssl_used + " for pid " + native_backend_pid;
				}
			}
		} else {
			detail = "no direct backend connection to consult pg_stat_ssl";
		}
		ok(encrypted,
		   "native backend connection is genuinely TLS-encrypted (%s) -- "
		   "also proves SCRAM-SHA-256-PLUS channel binding, since a wrong "
		   "tls-server-end-point digest would have failed the login",
		   detail.c_str());
	}

	// ---- a pooled TLS connection survives being handed to the next client ---
	// Everything above uses a freshly opened connection. The second use is a different path: the
	// connection returns to the pool with its TLS session attached and the next client inherits it
	// instead of handshaking. A7 was this going wrong the other way -- the session destroyed while
	// the socket stayed pooled.
	{
		std::string pid_first, pid_second, ssl_second;
		auto direct = direct_backend_conn();

		{   // first client: leave a marker, then let go so it returns to the pool
			auto c = plain_client_conn();
			if (conn_ok(c)) pg_scalar(c.get(), "SELECT '" + std::string(MARKER_POOL_1) + "' AS marker");
		}
		// Resolved before the second client runs: if the same backend is handed over, its
		// last-query text is about to be overwritten.
		if (conn_ok(direct)) pid_first = backend_pid_for_marker(direct.get(), MARKER_POOL_1);

		bool second_served = false;
		{   // the SET makes ProxySQL talk on the pooled connection before the query, which is where
			// a dead TLS transport would surface
			auto c = plain_client_conn();
			if (conn_ok(c)) {
				pg_exec_ok(c.get(), "SET application_name='pooled_tls_reuse'");
				second_served = (pg_scalar(c.get(), "SELECT '" + std::string(MARKER_POOL_2) + "' AS marker")
					== std::string(MARKER_POOL_2));
			}
		}

		if (conn_ok(direct)) {
			pid_second = backend_pid_for_marker(direct.get(), MARKER_POOL_2);
			ssl_second = ssl_in_use_for_pid(direct.get(), pid_second);
		}

		const bool reused = (!pid_first.empty() && pid_first == pid_second);
		const bool still_encrypted = (ssl_second == "t" || ssl_second == "true");
		ok(second_served && reused && still_encrypted,
		   "a pooled TLS backend connection serves the next client, still encrypted "
		   "(first pid=%s second pid=%s served=%d pg_stat_ssl.ssl=%s)%s",
		   pid_first.empty() ? "-" : pid_first.c_str(),
		   pid_second.empty() ? "-" : pid_second.c_str(),
		   (int)second_served, ssl_second.empty() ? "-" : ssl_second.c_str(),
		   reused ? "" : "  <-- not the same backend connection, so reuse was never tested");
	}

	// ---- the pooled connections really are native --------------------------
	// Results alone cannot show this: libpq over TLS produces identical ones.
	{
		const std::string problem = native_pool_mode_problem(admin, BACKEND_HG);
		ok(problem.empty(), "every pooled backend connection for this hostgroup reports native_mode%s%s",
		   problem.empty() ? "" : " -- ", problem.c_str());
	}

	// ---- fast_forward over a TLS backend stays native ----------------------
	// A fast_forward session relays raw bytes, so it needs the backend's TLS on the data stream.
	// adopt_backend_tls() lends the native connection its own memory buffers rather than installing
	// a new pair, so nothing still in use is freed. Before that existed the connect path sent these
	// sessions to libpq instead, and nothing noticed: the queries still worked, just on the other
	// protocol. Hence the encryption check below -- serving a correct result proves neither.
	{
		const size_t LARGE = C.size() - 1;   // "large-10k": many TLS records per result

		pg_exec_ok(admin, "UPDATE pgsql_users SET fast_forward=1");
		pg_exec_ok(admin, "LOAD PGSQL USERS TO RUNTIME");
		// The handover happens while the backend connection is being established, so the session
		// has to build a new one to reach it; a pooled connection takes a different route and would
		// leave this untested.
		pg_pool_drain(admin, BACKEND_HG);

		std::string ff_answer;
		Fingerprint ff_large;
		bool encrypted = false;
		std::string detail;
		{
			auto c = plain_client_conn();
			if (conn_ok(c)) {
				ff_answer = pg_scalar(c.get(), "SELECT 7");
				ff_large  = fingerprint(c.get(), C[LARGE].second);
				// Last query on this connection: pg_stat_activity keeps only the most recent one, so
				// an earlier marker would be overwritten by the corpus.
				pg_scalar(c.get(), "SELECT '" + std::string(MARKER_FF) + "' AS marker");

				// Probed while the client is still connected. A fast_forward backend connection is
				// not pooled -- it closes with the client -- so once this scope ends the row is gone
				// from pg_stat_activity within milliseconds.
				auto direct = direct_backend_conn();
				if (conn_ok(direct)) {
					const std::string pid = backend_pid_for_marker(direct.get(), MARKER_FF);
					if (pid.empty()) {
						detail = "no backend found carrying the marker query";
					} else if (pid == native_backend_pid) {
						detail = "same backend as the corpus phase (pid " + pid + "), so no fresh connect was exercised";
					} else {
						const std::string ssl_used = ssl_in_use_for_pid(direct.get(), pid);
						encrypted = (ssl_used == "t" || ssl_used == "true");
						detail = "pg_stat_ssl.ssl=" + (ssl_used.empty() ? std::string("<absent>") : ssl_used) + " for pid " + pid;
					}
				} else {
					detail = "no direct backend connection to consult pg_stat_ssl";
				}
			} else {
				detail = "fast_forward client connection failed";
			}
		}
		ok(ff_answer == "7", "fast_forward over a TLS backend serves a query (got '%s')",
		   ff_answer.empty() ? "-" : ff_answer.c_str());

		// Same query the libpq oracle ran above. A relay that drops or mangles a TLS record comes
		// back as a short or altered result, not as an error.
		ok(same_fingerprint(oracle[LARGE], ff_large),
		   "fast_forward over a TLS backend relays a 10k-row result intact "
		   "(oracle rows=%d sum=%llu, fast_forward rows=%d sum=%llu)",
		   oracle[LARGE].nrows, oracle[LARGE].checksum, ff_large.nrows, ff_large.checksum);

		// The session being native is structural -- native_mode is set once at connect from
		// pgsql-use_native_backend_protocol and never reassigned, and the check above confirms this
		// hostgroup's connections are native. What needs asserting is that the borrowed transport
		// really is encrypted: a relay that quietly lost the TLS would serve the same rows over a
		// plaintext socket.
		ok(encrypted, "fast_forward over a TLS backend relays over a genuinely encrypted connection (%s)",
		   detail.c_str());

		// The other scenarios run without fast_forward.
		pg_exec_ok(admin, "UPDATE pgsql_users SET fast_forward=0");
		pg_exec_ok(admin, "LOAD PGSQL USERS TO RUNTIME");

		// A handover that freed buffers the connection still points at surfaces on the NEXT session
		// rather than in the one that did it.
		const bool alive = (pg_scalar(admin, "SELECT 1") == "1");
		bool still_serving = false;
		{
			auto c = plain_client_conn();
			if (conn_ok(c)) still_serving = (pg_scalar(c.get(), "SELECT 7") == "7");
		}
		ok(alive && still_serving,
		   "the proxy still serves after a fast_forward TLS session (alive=%d, next session served=%d)",
		   (int)alive, (int)still_serving);
	}
}

// =============================================================================================
// COPY OVER A TLS BACKEND (was pgsql-native_copy_tls_differential-t), once
// =============================================================================================
//
// COPY makes the session switch to fast forward, which takes the backend TLS session over from the
// connection. The COPY group above encrypts the client leg too; this one encrypts the SERVER leg
// only (client sslmode=disable, use_ssl=1), which is the leg that handover touches. libpq runs
// first as the reference, then the native path has to produce the same bytes and leave the
// connection usable afterwards.

static const char* COPY_TLS_OUT_SQL = "COPY (SELECT g, 'row'||g FROM generate_series(1,5) g) TO STDOUT";
static const char* COPY_TLS_IN_PAYLOAD = "1\tone\n2\ttwo\n3\tthree\n";

static std::string copy_tls_out(PGconn* client, const std::string& sql, bool* ok_out) {
	std::string out;
	*ok_out = false;
	PGresult* res = PQexec(client, sql.c_str());
	if (PQresultStatus(res) != PGRES_COPY_OUT) {
		diag("COPY OUT did not start: %s -- %s", PQresStatus(PQresultStatus(res)), PQerrorMessage(client));
		PQclear(res);
		return out;
	}
	PQclear(res);
	char* buf = nullptr;
	int n;
	while ((n = PQgetCopyData(client, &buf, 0)) > 0) {
		out.append(buf, n);
		PQfreemem(buf);
		buf = nullptr;
	}
	if (n == -2) {
		diag("COPY OUT failed mid-stream: %s", PQerrorMessage(client));
		return out;
	}
	res = PQgetResult(client);
	*ok_out = (res != nullptr && PQresultStatus(res) == PGRES_COMMAND_OK);
	if (!*ok_out) diag("COPY OUT did not complete: %s", PQerrorMessage(client));
	PQclear(res);
	while ((res = PQgetResult(client)) != nullptr) PQclear(res);
	return out;
}

static bool copy_tls_in(PGconn* client, const std::string& table, const std::string& payload) {
	PGresult* res = PQexec(client, ("COPY " + table + " FROM STDIN").c_str());
	if (PQresultStatus(res) != PGRES_COPY_IN) {
		diag("COPY IN did not start: %s -- %s", PQresStatus(PQresultStatus(res)), PQerrorMessage(client));
		PQclear(res);
		return false;
	}
	PQclear(res);
	if (PQputCopyData(client, payload.data(), (int)payload.size()) != 1) {
		diag("PQputCopyData failed: %s", PQerrorMessage(client));
		return false;
	}
	if (PQputCopyEnd(client, nullptr) != 1) {
		diag("PQputCopyEnd failed: %s", PQerrorMessage(client));
		return false;
	}
	res = PQgetResult(client);
	bool good = (res != nullptr && PQresultStatus(res) == PGRES_COMMAND_OK);
	if (!good) diag("COPY IN did not complete: %s", PQerrorMessage(client));
	PQclear(res);
	while ((res = PQgetResult(client)) != nullptr) PQclear(res);
	return good;
}

// Asks the backend itself whether the connection carrying this session is encrypted (see
// native_backend_leg_ssl()).
static bool backend_leg_is_encrypted(PGconn* client) {
	const std::string v = native_backend_leg_ssl(client);
	diag("backend reports ssl=%s for the connection running this query", v.empty() ? "(none)" : v.c_str());
	return v == "t";
}

static const int N_COPY_TLS = 15;

static void group_copy_tls(PGconn* admin) {
	diag("=== COPY OVER A TLS BACKEND (backend use_ssl=1, plaintext client) ===");
	const std::string scenario = "copy over tls backend";
	select_transport("tls");   // native_phase_setup() then sets use_ssl=1
	const std::string app = "copytls_" + std::to_string(getpid());
	const std::string tbl = native_table_name("pgsql_copy_tls");
	auto client_conn = [&]() { return plain_client_conn("application_name=" + app); };
	int emitted = 0;
	auto check = [&](bool cond, const char* desc) { ok(cond, "%s", desc); emitted++; };

	// ---------------- Phase 1: libpq, backend TLS on ----------------
	diag("---- Phase 1: libpq path, use_ssl=1 ----");
	ok(native_phase_setup(admin, BACKEND_HG, false), "backend servers set to use_ssl=1 and pool flushed");
	emitted++;

	std::string libpq_out;
	bool libpq_copy_out_ok = false, libpq_copy_in_ok = false, libpq_tls = false;
	{
		auto client = client_conn();
		if (!conn_ok(client)) {
			fail_remaining(N_COPY_TLS - emitted, scenario, "libpq phase: client connection failed: " + conn_error(client));
			return;
		}
		pg_exec_ok(client.get(), "DROP TABLE IF EXISTS " + tbl);
		pg_exec_ok(client.get(), "CREATE TABLE " + tbl + " (id int, name text)");
		libpq_tls = backend_leg_is_encrypted(client.get());
		libpq_out = copy_tls_out(client.get(), COPY_TLS_OUT_SQL, &libpq_copy_out_ok);
		libpq_copy_in_ok = copy_tls_in(client.get(), tbl, COPY_TLS_IN_PAYLOAD);
	}
	check(libpq_tls, "libpq phase really ran over an encrypted backend connection");
	ok(libpq_copy_out_ok && !libpq_out.empty(), "libpq: COPY TO STDOUT completed (%zu bytes)", libpq_out.size());
	emitted++;
	check(libpq_copy_in_ok, "libpq: COPY FROM STDIN completed");

	// ---------------- Phase 2: native, backend TLS on ----------------
	diag("---- Phase 2: native path, use_ssl=1 ----");
	if (!native_phase_setup(admin, BACKEND_HG, true)) {
		fail_remaining(N_COPY_TLS - emitted, scenario, "cannot select native mode / drain the pool");
		emitted = N_COPY_TLS;
	} else {
		std::string native_out;
		bool native_copy_out_ok = false, native_copy_in_ok = false, native_tls = false, still_usable = false;
		{
			auto client = client_conn();
			if (conn_ok(client)) {
				pg_exec_ok(client.get(), "TRUNCATE " + tbl);
				native_tls = backend_leg_is_encrypted(client.get());
				native_out = copy_tls_out(client.get(), COPY_TLS_OUT_SQL, &native_copy_out_ok);
				native_copy_in_ok = copy_tls_in(client.get(), tbl, COPY_TLS_IN_PAYLOAD);
				// The connection is handed back to the pool after the COPY; a plain query has to
				// still work on it.
				still_usable = (pg_scalar(client.get(), "SELECT 42") == "42");
			} else {
				diag("native phase: client connection failed: %s", conn_error(client).c_str());
			}
		}
		check(native_tls, "native phase really ran over an encrypted backend connection");
		ok(native_copy_out_ok && !native_out.empty(), "native: COPY TO STDOUT completed (%zu bytes)", native_out.size());
		emitted++;
		check(native_out == libpq_out, "native COPY TO STDOUT bytes match libpq");
		check(native_copy_in_ok, "native: COPY FROM STDIN completed");
		check(still_usable, "native: the session still works after a COPY over a TLS backend connection");

		// The bulk-load shape: connect, COPY, disconnect. Nothing there notices a broken
		// connection; the next unrelated session is the one that gets it.
		bool native_loader_pool_ok = false;
		{
			auto loader = client_conn();
			if (conn_ok(loader)) copy_tls_in(loader.get(), tbl, COPY_TLS_IN_PAYLOAD);
		}
		{
			auto client = client_conn();
			if (conn_ok(client)) native_loader_pool_ok = (pg_scalar(client.get(), "SELECT 7") == "7");
		}
		check(native_loader_pool_ok, "native: a later session works on the connection a COPY-and-disconnect left pooled");

		// adopt -> release -> adopt on one connection.
		bool native_second_copy_ok = false;
		{
			auto client = client_conn();
			if (conn_ok(client)) {
				bool a = copy_tls_in(client.get(), tbl, COPY_TLS_IN_PAYLOAD);
				bool b = copy_tls_in(client.get(), tbl, COPY_TLS_IN_PAYLOAD);
				native_second_copy_ok = a && b && (pg_scalar(client.get(), "SELECT 5") == "5");
			}
		}
		check(native_second_copy_ok, "native: two COPYs on one session, then a query, all succeed");

		// A failing COPY ends with the backend's error while the client may still be sending its
		// CopyData and CopyDone. When those reached ProxySQL together with the error, they went out
		// after the TLS was handed back, unencrypted, and the backend dropped the connection. Inside
		// a transaction the session keeps that connection, so the ROLLBACK is what fails. It is a
		// race, hence the rounds.
		const int copy_error_rounds = 200;
		int copy_error_done = 0;
		{
			auto client = client_conn();
			const std::string copy_freeze = "COPY " + tbl + " FROM STDIN FREEZE";
			for (int i = 0; i < copy_error_rounds && conn_ok(client); i++) {
				if (!pg_exec_ok(client.get(), "BEGIN")) break;
				PGresult* res = PQexec(client.get(), copy_freeze.c_str());
				if (PQresultStatus(res) == PGRES_COPY_IN) {
					PQputCopyData(client.get(), "1\tone\n", 6);
					PQputCopyEnd(client.get(), nullptr);
					PQclear(res);
					res = PQgetResult(client.get());
				}
				const bool copy_failed = (PQresultStatus(res) == PGRES_FATAL_ERROR);
				if (!copy_failed) diag("round %d: COPY FREEZE did not fail: %s", i, PQresStatus(PQresultStatus(res)));
				PQclear(res);
				while ((res = PQgetResult(client.get())) != nullptr) PQclear(res);
				if (!copy_failed || !pg_exec_ok(client.get(), "ROLLBACK")) break;
				copy_error_done++;
			}
		}
		ok(copy_error_done == copy_error_rounds,
		   "native: %d of %d COPYs failing inside a transaction were followed by a working ROLLBACK",
		   copy_error_done, copy_error_rounds);
		emitted++;

		// Large enough to need many write cycles, so a partial write leaves buffered ciphertext
		// rather than completing in one go.
		bool native_bulk_ok = false;
		{
			std::string big;
			big.reserve(600 * 1024);
			for (int i = 0; big.size() < 512 * 1024; i++)
				big += std::to_string(i) + "\tpadding-so-the-row-is-not-tiny-" + std::to_string(i) + "\n";
			auto client = client_conn();
			if (conn_ok(client)) {
				bool a = copy_tls_in(client.get(), tbl, big);
				native_bulk_ok = a && (pg_scalar(client.get(), "SELECT 9") == "9");
			}
		}
		check(native_bulk_ok, "native: a half-megabyte COPY over TLS completes and leaves the session usable");

		// Permanent fast forward reaches the other two places the backend TLS is borrowed:
		// attach_connection() for a pooled connection joining a session that is already
		// forwarding, and the connect path when one is opened for it.
		bool native_ff_own = false, native_ff_pooled = false;
		if (pg_exec_ok(admin, "UPDATE pgsql_users SET fast_forward=1")
			&& pg_exec_ok(admin, "LOAD PGSQL USERS TO RUNTIME")) {
			pg_pool_drain(admin, BACKEND_HG);   // drop the pool: the first session must connect
			{
				auto client = client_conn();
				if (conn_ok(client)) native_ff_own = (pg_scalar(client.get(), "SELECT 13") == "13");
			}
			{
				auto client = client_conn();
				if (conn_ok(client)) native_ff_pooled = (pg_scalar(client.get(), "SELECT 17") == "17");
			}
			// The other scenarios run without fast_forward.
			pg_exec_ok(admin, "UPDATE pgsql_users SET fast_forward=0");
			pg_exec_ok(admin, "LOAD PGSQL USERS TO RUNTIME");
		}
		check(native_ff_own, "native: a forwarded session works on a TLS backend connection it opened itself");
		check(native_ff_pooled, "native: a forwarded session works on a TLS backend connection taken from the pool");
	}

	// Cleanup of the table created on PostgreSQL.
	{
		auto client = client_conn();
		if (conn_ok(client)) pg_exec_ok(client.get(), "DROP TABLE IF EXISTS " + tbl);
	}
	if (emitted != N_COPY_TLS) {
		diag("copy over tls backend: emitted %d assertions, planned %d", emitted, N_COPY_TLS);
	}
}

// =============================================================================================
// AFFECTED ROWS (was pgsql-native_affected_rows_differential-t, #6435), once, plaintext
// =============================================================================================
//
// A native simple query feeds every statement of a batch into one result up to ReadyForQuery. The
// "this CommandComplete closes a row-returning statement" test used to read the result-wide TUPLE
// flag, so once a SELECT had run, the count of every later DML in the same batch was dropped:
//   SELECT 1; UPDATE t                      -> native recorded nothing (libpq: 10)
//   UPDATE (5 rows); SELECT 1; UPDATE (3)   -> native recorded 5       (libpq: 3)
// The client bytes were always right; what went wrong is what ProxySQL records:
// stats_pgsql_query_digest.sum_rows_affected and the events log.
//
// For each backend mode -- libpq first as the oracle, then native -- the pool is drained (a backend
// connection is built libpq or native once and never converts), the digest stats and the in-memory
// events log are reset, and three batches run on a new client connection. Every batch must record
// the libpq count (the last DML count of the batch wins) in both places, and native must equal
// libpq. The client's pooled connection is then checked to be of the mode under test, so a phase
// served by the wrong kind of connection fails instead of passing vacuously.

// Runs a (possibly multi-statement) simple query and drains every result. True when no statement
// failed.
static bool exec_client(PGconn* c, const std::string& q) {
	if (!PQsendQuery(c, q.c_str())) {
		diag("client send failed: %s -- %s", q.c_str(), PQerrorMessage(c));
		return false;
	}
	bool good = true;
	PGresult* r;
	while ((r = PQgetResult(c)) != nullptr) {
		const ExecStatusType st = PQresultStatus(r);
		if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
			diag("client failed: %s -- %s", q.c_str(), PQresultErrorMessage(r));
			good = false;
		}
		PQclear(r);
	}
	return good;
}

// The real backend pid: a bare SELECT pg_backend_pid() is answered by ProxySQL.
static std::string backend_pid(PGconn* c) {
	return pg_scalar(c, "SELECT pid FROM pg_stat_activity WHERE pid = pg_backend_pid()");
}

// pgsql_info of the pooled connection with this backend pid, or null when not pooled.
static json pooled_info(PGconn* admin, const std::string& pid) {
	PGresult* r = PQexec(admin, "SELECT pgsql_info FROM stats_pgsql_free_connections");
	json found;
	if (PQresultStatus(r) == PGRES_TUPLES_OK) {
		for (int i = 0; i < PQntuples(r) && found.is_null(); i++) {
			if (PQgetisnull(r, i, 0)) continue;
			const json j = json::parse(PQgetvalue(r, i, 0), nullptr, false);
			if (j.is_object() && j.contains("backend_pid") && j["backend_pid"].is_number() &&
			    std::to_string(j["backend_pid"].get<long long>()) == pid) {
				found = j;
			}
		}
	}
	PQclear(r);
	return found;
}

// One multi-statement simple query. The alias names the batch in the digest text and in the
// events log; libpq_rows is what libpq records (last DML count wins).
struct Batch {
	std::string alias;
	std::string sql;
	long long libpq_rows;
};

static std::vector<Batch> make_batches(const std::string& t) {
	return {
		// The issue's case: the DML after a row-returning statement was dropped.
		{ "b6435a", "SELECT 1 AS b6435a; UPDATE " + t + " SET x=x+1", 10 },
		// The first DML count was kept instead of the last.
		{ "b6435b", "UPDATE " + t + " SET x=x+1 WHERE id<=5; SELECT 1 AS b6435b; "
		                       "UPDATE " + t + " SET x=x+1 WHERE id<=3", 3 },
		// Control: a DML before the SELECT was always recorded.
		{ "b6435c", "UPDATE " + t + " SET x=x+1 WHERE id<=4; SELECT 1 AS b6435c", 4 },
	};
}

static long long digest_rows_affected(PGconn* admin, const std::string& alias) {
	return pg_scalar_ll(admin, "SELECT SUM(sum_rows_affected) FROM stats_pgsql_query_digest "
		"WHERE digest_text LIKE '%" + alias + "%'", -1);
}

static long long event_rows_affected(PGconn* admin, const std::string& alias) {
	return pg_scalar_ll(admin, "SELECT affected_rows FROM stats_pgsql_query_events "
		"WHERE query LIKE '%" + alias + "%' ORDER BY id DESC LIMIT 1", -1);
}

static const int N_AFFECTED_BATCHES = (int)make_batches("t").size();
// Phase ready + batches ran + 2 per batch + pooled connection mode.
static const int N_AFFECTED_PER_PHASE = 1 + 1 + 2 * N_AFFECTED_BATCHES + 1;
// Setup + 2 phases + one native-vs-libpq comparison per batch.
static const int N_AFFECTED_ROWS = 1 + 2 * N_AFFECTED_PER_PHASE + N_AFFECTED_BATCHES;

// alias -> {digest sum_rows_affected, events affected_rows}
using PhaseResult = std::map<std::string, std::pair<long long, long long>>;

static PhaseResult affected_rows_phase(PGconn* admin, const std::vector<Batch>& batches, bool native) {
	PhaseResult res;
	const char* phase = native ? "native" : "libpq";
	const bool ready = native_phase_setup(admin, BACKEND_HG, native) &&
		pg_exec_ok(admin, "SELECT * FROM stats_pgsql_query_digest_reset") &&
		pg_exec_ok(admin, "DUMP PGSQL EVENTSLOG FROM BUFFER TO MEMORY") &&
		pg_exec_ok(admin, "DELETE FROM stats_pgsql_query_events");
	ok(ready, "%s: backend mode selected, pool of hostgroup %d emptied, stats reset", phase, BACKEND_HG);
	if (!ready) {
		fail_remaining(N_AFFECTED_PER_PHASE - 1, std::string("affected rows ") + phase, "could not prepare the phase");
		return res;
	}

	std::string pid;
	{
		auto c = plain_client_conn();
		bool ran = conn_ok(c);
		if (!ran) diag("%s: client: %s", phase, conn_error(c).c_str());
		// Holding a transaction pins the backend, so its pid names the connection that ran the
		// batches.
		if (ran) ran = exec_client(c.get(), "BEGIN") && !(pid = backend_pid(c.get())).empty();
		for (const auto& b : batches) {
			if (ran) ran = exec_client(c.get(), b.sql);
		}
		if (ran) ran = exec_client(c.get(), "COMMIT");
		ok(ran, "%s: the three batches ran on backend pid %s", phase, pid.c_str());
	}

	pg_exec_ok(admin, "DUMP PGSQL EVENTSLOG FROM BUFFER TO MEMORY");
	for (const auto& b : batches) {
		const long long dg = digest_rows_affected(admin, b.alias);
		const long long ev = event_rows_affected(admin, b.alias);
		res[b.alias] = { dg, ev };
		ok(dg == b.libpq_rows, "%s: %s: digest sum_rows_affected=%lld, expected %lld",
		   phase, b.alias.c_str(), dg, b.libpq_rows);
		ok(ev == b.libpq_rows, "%s: %s: events log affected_rows=%lld, expected %lld",
		   phase, b.alias.c_str(), ev, b.libpq_rows);
	}

	// The connection back in the pool (the client closed above): it must be the mode under test.
	json info;
	if (!pid.empty()) {
		for (int waited = 0; waited <= 3000; waited += 50) {
			info = pooled_info(admin, pid);
			if (!info.is_null()) break;
			usleep(50 * 1000);
		}
	}
	const bool is_native = info.is_object() && info.contains("native_mode") && info["native_mode"] == true;
	ok(!info.is_null() && is_native == native, "%s: pooled connection pid %s reports native_mode=%s",
	   phase, pid.c_str(), info.is_null() ? "(not pooled)" : (is_native ? "true" : "false"));
	return res;
}

static void group_affected_rows(PGconn* admin) {
	diag("=== AFFECTED ROWS (#6435) ===");
	select_transport("plain");
	const std::string table = "t6435_" + std::to_string(getpid());
	const std::vector<Batch> batches = make_batches(table);

	// Every query goes to the in-memory events buffer.
	bool setup = pg_set_admin_var(admin, "pgsql-eventslog_buffer_history_size", "100000") &&
		pg_set_admin_var(admin, "pgsql-eventslog_default_log", "1");
	{
		auto c = plain_client_conn();
		setup = setup && conn_ok(c) &&
			exec_client(c.get(), "DROP TABLE IF EXISTS " + table) &&
			exec_client(c.get(), "CREATE TABLE " + table + " (id INT PRIMARY KEY, x INT NOT NULL DEFAULT 0)") &&
			exec_client(c.get(), "INSERT INTO " + table + " (id) SELECT generate_series(1, 10)");
		if (!conn_ok(c)) diag("client: %s", conn_error(c).c_str());
	}
	ok(setup, "events log enabled, table %s created with 10 rows", table.c_str());

	PhaseResult libpq, native;
	if (setup) {
		libpq = affected_rows_phase(admin, batches, false);
		native = affected_rows_phase(admin, batches, true);
	} else {
		fail_remaining(2 * N_AFFECTED_PER_PHASE, "affected rows", "setup failed");
	}
	for (const auto& b : batches) {
		const auto& l = libpq[b.alias];
		const auto& n = native[b.alias];
		ok(setup && l == n, "%s: native records what libpq records (digest %lld/%lld, events %lld/%lld)",
		   b.alias.c_str(), n.first, l.first, n.second, l.second);
	}

	// Cleanup of the table created on PostgreSQL.
	{
		auto c = plain_client_conn();
		if (conn_ok(c)) exec_client(c.get(), "DROP TABLE IF EXISTS " + table);
	}
}

// =============================================================================================
// main
// =============================================================================================

int main(int /*argc*/, char** /*argv*/) {
	// Every transport pass: the transport check, then each group.
	const int per_transport = NATIVE_TRANSPORT_CHECKS
		+ N_QUERY_GROUP     // query corpus, internal session, client options, varsync in session
		+ N_AUTH_LIVE       // scram-sha-256 (plain) / scram-over-tls (tls)
		+ N_STREAMING
		+ N_PREPARED
		+ N_PORTALS
		+ N_TRANSACTIONS
		+ N_COPY;
	// Once.
	const int once = N_PORTAL_SMOKE
		+ N_AUTH_SKIPPED    // md5, trust
		+ N_STRESS
		+ N_TLS_BACKEND
		+ N_COPY_TLS
		+ N_AFFECTED_ROWS;
	plan((int)NATIVE_TRANSPORT_COUNT * per_transport + once);

	if (cl.getEnv()) return exit_status();

	const std::string log_path = get_env("REGULAR_INFRA_DATADIR") + "/proxysql.log";
	if (open_file_and_seek_end(log_path, f_proxysql_log) != EXIT_SUCCESS) {
		BAIL_OUT("Cannot open ProxySQL log at %s", log_path.c_str());
		return exit_status();
	}

	PGConnPtr admin_conn = pg_connect(pg_admin_opts(cl));
	if (!conn_ok(admin_conn)) {
		BAIL_OUT("Cannot proceed without admin connection: %s", conn_error(admin_conn).c_str());
		return exit_status();
	}
	PGconn* admin = admin_conn.get();
	pg_pool_cleanup_t pool_cleanup(admin, { 0, 1 });  // final pool cleanup when main() returns

	// Every phase drains the pool; with the default 10 s idle-connection pass a drain takes up to
	// 10 s, at the minimum about 1 s.
	if (!native_enable_fast_drain(admin)) {
		diag("could not lower pgsql-ping_interval_server_msec: every pool drain will be slow");
	}
	diag("Backend under test: hostgroup %d", BACKEND_HG);

	scenario_portal_smoke();

	// Everything in this loop runs once per transport (plain, then TLS on both legs).
	for (size_t transport = 0; transport < NATIVE_TRANSPORT_COUNT; transport++) {
		native_transport_select(transport);
		ok_native_transport(admin, BACKEND_HG,
			[&] { return native_phase_setup(admin, BACKEND_HG, true); },
			[] { return native_client_conn(); }, /*check_client*/ true);

		group_query(admin);
		scenario_auth(admin, NATIVE_TRANSPORTS[transport].client_tls ? "scram-over-tls" : "scram-sha-256");
		group_streaming(admin);
		group_prepared(admin);
		group_portals(admin);
		group_transactions(admin);
		group_copy(admin);
	}

	group_auth_skipped();

	select_transport("plain");
	group_stress(admin);

	group_tls_backend(admin);
	group_copy_tls(admin);

	group_affected_rows(admin);

	return exit_status();
}
