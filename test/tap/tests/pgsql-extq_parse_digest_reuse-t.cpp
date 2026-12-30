/**
 * @file pgsql-extq_parse_digest_reuse-t.cpp
 * @brief A statement run with the extended protocol is counted once per execution in the digest and
 * command stats, whether its Parse missed or hit the statement cache, and a cached text is matched
 * by query rules the same as the first Parse of that text.
 *
 * The text is run with the unnamed statement, so every query sends a Parse: the first one misses
 * the statement cache, the next ones on the same connection hit the client's own entry, and the
 * first one on a second connection hits the global cache. A Parse is not an execution: it used to
 * be counted as well, so each query counted twice. A named statement is parsed once and executed
 * several times; a Parse that fails is counted once, as a failed simple query is. A Describe of a
 * statement or a portal, a Bind of a named portal and a Close are not executions either. Each case runs
 * with the libpq backend protocol and, where the tier has it, the native one (other code paths).
 */

#include <unistd.h>
#include <ctime>
#include <cstring>
#include <string>
#include <vector>
#include "libpq-fe.h"
#include "pg_lite_client.h"  // MUST precede utils.h (mysql.h clash)
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "pgsql_native_tier.h"

CommandLine cl;

static const int HG = 0;

static long long admin_value(PGconn* admin, const std::string& q) {
	std::string err;
	const std::string v = pg_scalar(admin, q, &err);
	if (!err.empty()) diag("Admin query '%s' failed: %s", q.c_str(), err.c_str());
	return v.empty() ? -1 : atoll(v.c_str());
}

// Letters only: pgsql-query_digests_no_digits would turn digits in the alias into '?'.
static std::string unique_marker(const std::string& tag) {
	unsigned long long n = (unsigned long long)time(nullptr) * 100000ULL + (unsigned long long)getpid();
	std::string s = "digest_reuse_" + tag + "_";
	do { s += char('a' + n % 26); n /= 26; } while (n);
	return s;
}

// Runs the probe with the unnamed statement (Parse, Bind, Describe, Execute, Sync).
// Returns the error text, or "" when the row came back as expected.
static std::string run_probe(PGconn* conn, const std::string& query) {
	const char* val = "7";
	PGresult* res = PQexecParams(conn, query.c_str(), 1, nullptr, &val, nullptr, nullptr, 0);
	std::string err;
	if (PQresultStatus(res) != PGRES_TUPLES_OK) {
		err = PQresultErrorMessage(res);
		if (err.empty()) err = "no error text";
	} else if (PQntuples(res) != 1 || strcmp(PQgetvalue(res, 0, 0), "7") != 0) {
		err = "unexpected result";
	}
	PQclear(res);
	return err;
}

static bool run_probes(PGconn* conn, const std::string& query, int n) {
	for (int i = 0; i < n; i++) {
		const std::string err = run_probe(conn, query);
		if (!err.empty()) {
			diag("Probe %d failed: %s", i, err.c_str());
			return false;
		}
	}
	return true;
}

static std::string digest_where(const std::string& marker) {
	return " FROM stats_pgsql_query_digest WHERE digest_text LIKE '%" + marker + "%'";
}

static long long count_star(PGconn* admin, const std::string& marker) {
	return admin_value(admin, "SELECT COALESCE(SUM(count_star),0)" + digest_where(marker));
}

// A query is counted when ProxySQL finishes it, which can trail the client seeing the reply: wait
// until the count reaches the target. A count that goes past it is there by then, since every
// count of these queries comes from messages the client has had its replies to.
static long long wait_count(PGconn* admin, const std::string& marker, long long target) {
	const auto r = wait_for_cond<long long>([&]() -> rc_t<long long> {
		const long long v = count_star(admin, marker);
		return { v < 0 ? -1 : (v >= target ? 1 : 0), v };
	}, 5000000, 50000);
	return r.second;
}

static long long select_cnt(PGconn* admin) {
	return admin_value(admin, "SELECT Total_cnt FROM stats_pgsql_commands_counters WHERE Command='SELECT'");
}

// Each worker thread adds its command counts to the admin table only in its maintenance pass, once a
// second at most and only when its loop runs, each thread at its own time. With pgsql-poll_timeout
// at 100 ms (set in main) a value that has not changed for 1.8 s has every count made before the wait.
static long long settled_select_cnt(PGconn* admin) {
	long long last = -2;
	int same = 0;
	const auto r = wait_for_cond<long long>([&]() -> rc_t<long long> {
		const long long v = select_cnt(admin);
		same = (v == last) ? same + 1 : 0;
		last = v;
		return { v < 0 ? -1 : (same >= 6 ? 1 : 0), v };
	}, 15000000, 300000);
	if (r.first != 0) diag("SELECT counter did not settle in 15 s, last value %lld", r.second);
	return r.second;
}

static bool set_native(PGconn* admin, bool native) {
	if (!pg_set_admin_var(admin, "pgsql-use_native_backend_protocol", native ? "true" : "false")) return false;
	// Pooled connections keep the protocol they were opened with.
	const long long left = pg_pool_drain(admin, HG);
	if (left != 0) BAIL_OUT("hostgroup %d pool did not drain (%lld connections left, -1 = admin error)", HG, left);
	return pg_runtime_global_var(admin, "pgsql-use_native_backend_protocol") == (native ? "true" : "false");
}

// Reads the replies up to the ReadyForQuery that ends a Sync. False, with the error text, on an ErrorResponse.
static bool read_to_ready(PgConnection& c, const char* mode, const char* step) {
	bool error = false;
	char type;
	std::vector<uint8_t> buf;
	do {
		c.readMessage(type, buf);
		if (type == PgConnection::ERROR_RESPONSE) {
			std::string text;
			for (size_t i = 0; i + 1 < buf.size();) {
				const char code = (char)buf[i++];
				const std::string v((const char*)buf.data() + i);
				i += v.size() + 1;
				if (code == 'M') text = v;
			}
			diag("[%s] %s: ErrorResponse '%s'", mode, step, text.c_str());
			error = true;
		}
	} while (type != PgConnection::READY_FOR_QUERY);
	return !error;
}

// The message under test is sent 3 times and the statement is executed once: the digest count and
// the SELECT command counter must both go up by 1. Those messages carry the statement but not its
// digest text, so only the command counter can show them counted.
enum class Repeated { DESCRIBE_STATEMENT, BIND_PORTAL, DESCRIBE_PORTAL, CLOSE_PORTAL };

static void run_repeated(PGconn* admin, const char* mode, Repeated what) {
	const char* name = what == Repeated::DESCRIBE_STATEMENT ? "describe_s" : what == Repeated::BIND_PORTAL ? "bind" :
		what == Repeated::DESCRIBE_PORTAL ? "describe_p" : "close";
	const std::string marker = unique_marker(std::string(mode) + "_" + name);
	const std::string query = "SELECT $1::int AS " + marker + " ORDER BY " + marker;
	const std::vector<PgConnection::Param> param { { std::string("7"), 0 } };
	bool replies_ok = false;
	const long long select_before = settled_select_cnt(admin);
	try {
		PgConnection c(5000);
		c.connect(cl.pgsql_host, cl.pgsql_port, cl.pgsql_username, cl.pgsql_username, cl.pgsql_password);
		// A named portal lasts past the Sync only inside a transaction.
		c.execute("BEGIN");
		replies_ok = read_to_ready(c, mode, "BEGIN");
		c.prepareStatement("st", query, false);
		c.sendSync();
		replies_ok = read_to_ready(c, mode, "Parse") && replies_ok;
		for (int i = 0; i < 3; i++) {
			// Each client call only sends; the Sync is sent here and its replies read below.
			if (what == Repeated::DESCRIBE_STATEMENT) {
				c.describeStatement("st", false);
			} else if (what == Repeated::BIND_PORTAL) {
				c.bindStatement("st", "p" + std::to_string(i), param, {}, false);
			} else if (what == Repeated::DESCRIBE_PORTAL) {
				if (i == 0) c.bindStatement("st", "p", param, {}, false);
				c.describePortal("p", false);
			} else {
				if (i == 0) for (int k = 0; k < 4; k++) c.bindStatement("st", "p" + std::to_string(k), param, {}, false);
				c.closePortal("p" + std::to_string(i), false);
			}
			c.sendSync();
			replies_ok = read_to_ready(c, mode, name) && replies_ok;
		}
		if (what == Repeated::DESCRIBE_STATEMENT) {
			c.bindStatement("st", "", param, {}, false);
			c.executePortal("", 0, false);
		} else {
			c.executePortal(what == Repeated::BIND_PORTAL ? "p2" : what == Repeated::DESCRIBE_PORTAL ? "p" : "p3", 0, false);
		}
		c.sendSync();
		replies_ok = read_to_ready(c, mode, "Execute") && replies_ok;
		c.execute("COMMIT");
		replies_ok = read_to_ready(c, mode, "COMMIT") && replies_ok;
	} catch (const PgException& e) {
		diag("[%s] %s: %s", mode, name, e.what());
		replies_ok = false;
	}
	const long long n = wait_count(admin, marker, 1);
	ok(replies_ok && n == 1, "[%s] %s sent 3 times, then one execution: digest count %lld, expected 1", mode, name, n);
	const long long select_delta = settled_select_cnt(admin) - select_before;
	ok(select_delta == 1, "[%s] %s sent 3 times, then one execution: SELECT counter +%lld, expected +1",
		mode, name, select_delta);
}

static const int CHECKS_PER_MODE = 18;

static void run_mode(PGconn* admin, const char* mode, bool native, bool switch_mode) {
	ok(switch_mode == false || set_native(admin, native), "[%s] backend protocol set", mode);

	// 1) The unnamed statement: cache miss, then the connection's own entry, then the global cache.
	const std::string marker = unique_marker(mode);
	// v3.0's ParserSQL digest omits SELECT aliases. Keep the marker in an
	// expression too, so both digest implementations can identify this probe.
	const std::string query = "SELECT $1::int AS " + marker + " ORDER BY " + marker;
	diag("[%s] probe query: %s", mode, query.c_str());
	PGConnPtr conn1 = pg_create_connection(cl, BACKEND);
	PGConnPtr conn2 = pg_create_connection(cl, BACKEND);
	if (!conn1 || !conn2) {
		BAIL_OUT("Failed to connect to ProxySQL");
		return;
	}
	const long long select_before = settled_select_cnt(admin);
	const bool first_ok = run_probes(conn1.get(), query, 1);
	const long long one = wait_count(admin, marker, 1);
	ok(first_ok && one == 1, "[%s] first run (cache miss) counted once in the digest: %lld", mode, one);
	ok(run_probes(conn1.get(), query, 4), "[%s] 4 runs that hit the connection's own cached statement succeed", mode);
	ok(run_probes(conn2.get(), query, 5), "[%s] 5 runs on a second connection (global cache hit, then own) succeed", mode);
	const long long ten = wait_count(admin, marker, 10);
	ok(ten == 10, "[%s] digest count after 10 runs: %lld, expected 10", mode, ten);
	const long long rows = admin_value(admin, "SELECT COUNT(*)" + digest_where(marker));
	ok(rows == 1, "[%s] all runs share one digest row: %lld row(s)", mode, rows);
	// The counter is proxy-wide: exact only because nothing else runs SELECTs through ProxySQL meanwhile.
	const long long select_delta = settled_select_cnt(admin) - select_before;
	ok(select_delta == 10, "[%s] SELECT counter after 10 runs: +%lld, expected +10", mode, select_delta);

	// 2) A named statement: one Parse, five executions.
	const std::string named_marker = unique_marker(std::string(mode) + "_named");
	const std::string named_query = "SELECT $1::int AS " + named_marker + " ORDER BY " + named_marker;
	PGresult* prep = PQprepare(conn1.get(), "digest_named", named_query.c_str(), 1, nullptr);
	const bool prep_ok = PQresultStatus(prep) == PGRES_COMMAND_OK;
	if (!prep_ok) diag("[%s] prepare failed: %s", mode, PQresultErrorMessage(prep));
	PQclear(prep);
	bool exec_ok = prep_ok;
	for (int i = 0; exec_ok && i < 5; i++) {
		const char* val = "7";
		PGresult* res = PQexecPrepared(conn1.get(), "digest_named", 1, &val, nullptr, nullptr, 0);
		exec_ok = PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1;
		if (!exec_ok) diag("[%s] execute %d failed: %s", mode, i, PQresultErrorMessage(res));
		PQclear(res);
	}
	ok(exec_ok, "[%s] named statement prepared once and executed 5 times", mode);
	const long long named = wait_count(admin, named_marker, 5);
	ok(named == 5, "[%s] named statement counted once per execution: %lld, expected 5", mode, named);

	// 3) A Parse the backend rejects is counted once, as a failed simple query is.
	const std::string bad_marker = unique_marker(std::string(mode) + "_bad");
	const std::string bad_query = "SELECT $1::int AS " + bad_marker + " FROM " + bad_marker;
	const char* val = "7";
	PGresult* bad = PQexecParams(conn2.get(), bad_query.c_str(), 1, nullptr, &val, nullptr, nullptr, 0);
	const char* sqlstate = PQresultErrorField(bad, PG_DIAG_SQLSTATE);
	const std::string state = sqlstate ? sqlstate : "";
	PQclear(bad);
	const long long failed = wait_count(admin, bad_marker, 1);
	ok(state == "42P01" && failed == 1, "[%s] failed Parse (SQLSTATE %s, expected 42P01) counted once: %lld",
		mode, state.c_str(), failed);

	// 4) Describe, a named-portal Bind and Close, which libpq cannot send alone.
	run_repeated(admin, mode, Repeated::DESCRIBE_STATEMENT);
	if (native == false) {
		skip(6, "[%s] named portals: the libpq backend protocol supports only the unnamed portal", mode);
		return;
	}
	run_repeated(admin, mode, Repeated::BIND_PORTAL);
	run_repeated(admin, mode, Repeated::DESCRIBE_PORTAL);
	run_repeated(admin, mode, Repeated::CLOSE_PORTAL);
}

int main(int argc, char** argv) {
	if (cl.getEnv())
		return exit_status();

	PGConnPtr admin = pg_create_connection(cl, ADMIN);
	if (!admin) {
		BAIL_OUT("Failed to connect to the admin interface");
		return exit_status();
	}
	const bool native_supported = pgsql_native_supported(admin.get());
	plan(CHECKS_PER_MODE * (native_supported ? 2 : 1) + 1);
	// The protocol switch drains the pool; drain it again at the end.
	pg_pool_cleanup_t pool_cleanup(admin.get(), { HG });

	// Runtime only: the harness reloads variables from disk before the next test.
	if (!pg_exec_ok(admin.get(), "SET pgsql-query_digests='true'") ||
		!pg_exec_ok(admin.get(), "SET pgsql-commands_stats='true'") ||
		!pg_exec_ok(admin.get(), "SET pgsql-poll_timeout=100") ||
		!pg_exec_ok(admin.get(), "LOAD PGSQL VARIABLES TO RUNTIME")) {
		BAIL_OUT("Failed to enable digests and command stats");
		return exit_status();
	}

	run_mode(admin.get(), "libpq", false, native_supported);
	if (native_supported) run_mode(admin.get(), "native", true, true);

	// A rule added after the text is cached must still match its digest on the next Parse.
	const std::string marker = unique_marker("rule");
	const std::string query = "SELECT $1::int AS " + marker + " ORDER BY " + marker;
	PGConnPtr conn = pg_create_connection(cl, BACKEND);
	if (!conn) {
		BAIL_OUT("Failed to connect to ProxySQL");
		return exit_status();
	}
	run_probes(conn.get(), query, 2);
	const int rule_id = 9731;
	pg_exec_ok(admin.get(), "DELETE FROM pgsql_query_rules WHERE rule_id=" + std::to_string(rule_id));
	pg_exec_ok(admin.get(), "INSERT INTO pgsql_query_rules (rule_id, active, match_digest, error_msg, apply) VALUES (" +
		std::to_string(rule_id) + ",1,'" + marker + "','digest reuse probe blocked',1)");
	pg_exec_ok(admin.get(), "LOAD PGSQL QUERY RULES TO RUNTIME");
	const std::string err = run_probe(conn.get(), query);
	ok(err.find("digest reuse probe blocked") != std::string::npos,
		"A match_digest rule blocks the cached text: '%s'", err.c_str());
	pg_exec_ok(admin.get(), "DELETE FROM pgsql_query_rules WHERE rule_id=" + std::to_string(rule_id));
	pg_exec_ok(admin.get(), "LOAD PGSQL QUERY RULES TO RUNTIME");

	return exit_status();
}
