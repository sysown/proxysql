#include "pgsql_utils.h"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <sstream>

#include <chrono>
#include <thread>

#include "tap.h"

using std::string;

pg_conn_opts_t pg_opts(const string& host, int port, const string& user, const string& pass) {
	pg_conn_opts_t o {};
	o.host = host;
	o.port = port;
	o.user = user;
	o.password = pass;
	return o;
}

pg_conn_opts_t pg_admin_opts(const CommandLine& cl) {
	return pg_opts(cl.pgsql_admin_host, cl.pgsql_admin_port, cl.admin_username, cl.admin_password);
}

pg_conn_opts_t pg_client_opts(const CommandLine& cl) {
	return pg_opts(cl.pgsql_host, cl.pgsql_port, cl.pgsql_username, cl.pgsql_password);
}

pg_conn_opts_t pg_root_opts(const CommandLine& cl) {
	return pg_opts(cl.pgsql_host, cl.pgsql_port, cl.pgsql_root_username, cl.pgsql_root_password);
}

pg_conn_opts_t pg_server_opts(const CommandLine& cl) {
	return pg_opts(
		cl.pgsql_server_host, cl.pgsql_server_port, cl.pgsql_server_username, cl.pgsql_server_password
	);
}

pg_conn_opts_t pg_opts_for(const CommandLine& cl, ConnType type) {
	switch (type) {
		case ADMIN: return pg_admin_opts(cl);
		case BACKEND_ROOT: return pg_root_opts(cl);
		case BACKEND:
		default: return pg_client_opts(cl);
	}
}

/**
 * @brief Renders a conninfo value, quoting it only when libpq would otherwise misparse it.
 * @details Plain values (no whitespace, quote or backslash, not empty) are emitted as-is, so the
 *   conninfo of ordinary credentials is unchanged. Others are single-quoted with `'` and `\`
 *   backslash-escaped, as libpq's conninfo grammar requires.
 */
static string conninfo_value(const string& v) {
	const bool plain = !v.empty() && v.find_first_of(" \t\n\r\f\v'\\") == string::npos;
	if (plain) {
		return v;
	}
	string q = "'";
	for (const char c : v) {
		if (c == '\'' || c == '\\') { q += '\\'; }
		q += c;
	}
	return q + "'";
}

string pg_conninfo(const pg_conn_opts_t& o) {
	std::stringstream ss;
	ss << "host=" << conninfo_value(o.host) << " port=" << o.port
		<< " user=" << conninfo_value(o.user) << " password=" << conninfo_value(o.password);
	if (!o.db.empty()) { ss << " dbname=" << conninfo_value(o.db); }
	if (!o.ssl.empty()) { ss << " sslmode=" << conninfo_value(o.ssl); }
	if (o.timeout > 0) { ss << " connect_timeout=" << o.timeout; }
	// Verbatim inside single quotes, NOT escaped: tests write options already escaped for this
	// form (e.g. "-c DateStyle=ISO,\\ DMY" for an escaped space inside one -c argument).
	if (!o.opts.empty()) { ss << " options='" << o.opts << "'"; }
	if (!o.raw.empty()) { ss << " " << o.raw; }
	return ss.str();
}

PGConnPtr pg_connect(const string& conninfo) {
	return PGConnPtr(PQconnectdb(conninfo.c_str()), &PQfinish);
}

PGConnPtr pg_connect(const pg_conn_opts_t& o) {
	PGConnPtr conn = pg_connect(pg_conninfo(o));
	if (o.quiet) {
		pg_silence_notices(conn.get());
	}
	return conn;
}

static const char* conn_type_label(ConnType type) {
	switch (type) {
		case ADMIN: return "Admin";
		case BACKEND_ROOT: return "Backend (root)";
		case BACKEND:
		default: return "Backend";
	}
}

PGConnPtr pg_connect_checked(const pg_conn_opts_t& o, const string& label) {
	PGConnPtr conn = pg_connect(o);

	if (PQstatus(conn.get()) != CONNECTION_OK) {
		string err = conn ? PQerrorMessage(conn.get()) : "PQconnectdb returned null";
		while (!err.empty() && (err.back() == '\n' || err.back() == '\r')) { err.pop_back(); }
		diag("Connection failed to '%s' (%s:%d): %s", label.c_str(), o.host.c_str(), o.port, err.c_str());
		return PGConnPtr(nullptr, &PQfinish);
	}

	return conn;
}

PGConnPtr pg_create_connection(const CommandLine& cl, ConnType type, const string& options, bool with_ssl) {
	return pg_connect_checked(
		pg_opts_for(cl, type).sslmode(with_ssl ? "require" : "disable").options(options), conn_type_label(type)
	);
}

PGResultPtr pg_exec(PGconn* conn, const string& q) {
	return PGResultPtr(PQexec(conn, q.c_str()), &PQclear);
}

bool pg_result_ok(const PGresult* res) {
	const ExecStatusType st = PQresultStatus(res);
	return st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK;
}

/**
 * @brief Error text for a failed statement.
 * @details Prefers PQerrorMessage(conn), as the per-test helpers this replaces did: libpq
 *   accumulates it over the whole PQexec() call, so an ErrorResponse followed by a disconnect
 *   reports both, while the last PGresult only carries the final error. Falls back to the
 *   result's own message when the connection has none. Trailing newlines are trimmed.
 */
static string pg_error_of(PGconn* conn, const PGresult* res) {
	const char* msg = PQerrorMessage(conn);
	if ((msg == nullptr || *msg == '\0') && res) {
		msg = PQresultErrorMessage(res);
	}
	string s = msg ? msg : "";
	while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) { s.pop_back(); }
	return s;
}

bool pg_exec_ok(PGconn* conn, const string& q, string* err) {
	PGResultPtr res = pg_exec(conn, q);
	const bool good = pg_result_ok(res.get());

	if (!good) {
		const string msg = pg_error_of(conn, res.get());
		if (err) {
			*err = msg;
		} else {
			diag("Query failed: '%s' -- %s", q.c_str(), msg.c_str());
		}
	}

	return good;
}

bool pg_exec_expect(PGconn* conn, const string& q, ExecStatusType expected) {
	PGResultPtr res = pg_exec(conn, q);
	const ExecStatusType st = PQresultStatus(res.get());

	if (st != expected) {
		diag(
			"Query '%s' returned %s, expected %s -- %s", q.c_str(), PQresStatus(st), PQresStatus(expected),
			pg_error_of(conn, res.get()).c_str()
		);
		return false;
	}

	return true;
}

bool pg_exec_all(PGconn* conn, const std::vector<string>& queries) {
	for (const string& q : queries) {
		diag("Running: %s", q.c_str());
		if (!pg_exec_ok(conn, q)) {
			return false;
		}
	}
	return true;
}

string pg_scalar(PGconn* conn, const string& q, string* err) {
	PGResultPtr res = pg_exec(conn, q);
	string v {};

	if (PQresultStatus(res.get()) == PGRES_TUPLES_OK) {
		if (PQntuples(res.get()) > 0 && !PQgetisnull(res.get(), 0, 0)) {
			v = PQgetvalue(res.get(), 0, 0);
		}
		if (err) { err->clear(); }
	} else if (err) {
		*err = pg_error_of(conn, res.get());
	} else {
		diag("Query failed: '%s' -- %s", q.c_str(), pg_error_of(conn, res.get()).c_str());
	}

	return v;
}

long long pg_scalar_ll(PGconn* conn, const string& q, long long def) {
	string err {};
	const string v = pg_scalar(conn, q, &err);

	if (!err.empty() || v.empty()) {
		return def;
	}

	char* end = nullptr;
	errno = 0;
	const long long n = strtoll(v.c_str(), &end, 10);

	return (errno != 0 || end == v.c_str() || *end != '\0') ? def : n;
}

bool pg_set_admin_var(PGconn* admin, const string& name, const string& value) {
	return pg_exec_ok(admin, "SET " + name + "='" + value + "'")
		&& pg_exec_ok(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
}

bool pg_set_native_mode(PGconn* admin, bool on) {
	return pg_set_admin_var(admin, "pgsql-use_native_backend_protocol", on ? "true" : "false");
}

static void discard_notice(void*, const char*) {}

void pg_silence_notices(PGconn* conn) {
	if (conn) {
		PQsetNoticeProcessor(conn, &discard_notice, nullptr);
	}
}

// ---------------------------------------------------------------------------------------------
// Admin fixtures
// ---------------------------------------------------------------------------------------------

string pg_global_var(PGconn* admin, const string& name) {
	return pg_scalar(admin, "SELECT variable_value FROM global_variables WHERE variable_name=" + sql_literal(name));
}

string pg_runtime_global_var(PGconn* admin, const string& name) {
	return pg_scalar(
		admin, "SELECT variable_value FROM runtime_global_variables WHERE variable_name=" + sql_literal(name)
	);
}

long long pg_stat_global(PGconn* admin, const string& name, long long def) {
	return pg_scalar_ll(
		admin, "SELECT Variable_Value FROM stats_pgsql_global WHERE Variable_Name=" + sql_literal(name), def
	);
}

bool pg_store_user(PGconn* admin, const string& user, const string& password, int default_hg) {
	return pg_exec_ok(admin, "DELETE FROM pgsql_users WHERE username=" + sql_literal(user))
		&& pg_exec_ok(
			admin,
			"INSERT INTO pgsql_users (username,password,active,default_hostgroup) VALUES ("
				+ sql_literal(user) + "," + sql_literal(password) + ",1," + std::to_string(default_hg) + ")"
		)
		&& pg_exec_ok(admin, "LOAD PGSQL USERS TO RUNTIME");
}

long long pg_pool_sum(PGconn* admin, int hg, const string& expr) {
	const string where = hg < 0 ? string() : " WHERE hostgroup=" + std::to_string(hg);
	return pg_scalar_ll(admin, "SELECT COALESCE(SUM(" + expr + "),0) FROM stats_pgsql_connection_pool" + where, -1);
}

long long pg_pool_wait(PGconn* admin, int hg, const string& expr, long long want, int timeout_ms, int poll_ms) {
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	long long v = pg_pool_sum(admin, hg, expr);

	while (v != want && std::chrono::steady_clock::now() < deadline) {
		std::this_thread::sleep_for(std::chrono::milliseconds(poll_ms));
		v = pg_pool_sum(admin, hg, expr);
	}

	return v;
}

/// Sets the status of every server of hostgroup @p hg and loads the servers to runtime.
static bool set_hostgroup_status(PGconn* admin, int hg, const char* status) {
	return pg_exec_ok(
		admin,
		string("UPDATE pgsql_servers SET status='") + status + "' WHERE hostgroup_id=" + std::to_string(hg)
	) && pg_exec_ok(admin, "LOAD PGSQL SERVERS TO RUNTIME");
}

/// Connections of hostgroup @p hg beyond @p keep_in_use in use: every idle one, plus the in-use
/// ones above @p keep_in_use. -1 if the stats cannot be read.
static long long pool_excess(PGconn* admin, int hg, int keep_in_use) {
	const long long free_conns = pg_pool_sum(admin, hg, "ConnFree");
	const long long used_conns = pg_pool_sum(admin, hg, "ConnUsed");
	if (free_conns < 0 || used_conns < 0) { return -1; }
	return free_conns + std::max(0LL, used_conns - keep_in_use);
}

long long pg_pool_drain(PGconn* admin, int hg, int timeout_ms, int keep_in_use) {
	if (!set_hostgroup_status(admin, hg, "OFFLINE_SOFT")) {
		// The UPDATE may have applied without the LOAD: do not leave the servers OFFLINE_SOFT.
		set_hostgroup_status(admin, hg, "ONLINE");
		return -1;
	}

	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	long long left = pool_excess(admin, hg, keep_in_use);
	while (left != 0 && std::chrono::steady_clock::now() < deadline) {
		std::this_thread::sleep_for(std::chrono::milliseconds(100));
		left = pool_excess(admin, hg, keep_in_use);
	}
	if (left != 0) {
		diag(
			"Hostgroup %d did not drain in %d ms: %lld connections left beyond the %d kept in use",
			hg, timeout_ms, left, keep_in_use
		);
	}

	if (!set_hostgroup_status(admin, hg, "ONLINE")) {
		// As above: retry once, so a transient failure does not leave the servers OFFLINE_SOFT.
		set_hostgroup_status(admin, hg, "ONLINE");
		return -1;
	}

	return left;
}

pg_pool_cleanup_t::~pg_pool_cleanup_t() {
	// A destructor must not throw: an exception from the drain (e.g. std::bad_alloc) would
	// terminate the test instead of letting it report its result.
	for (const int hg : hostgroups_) {
		try {
			PGconn* const admin = admin_ ? admin_() : nullptr;
			if (admin && pg_pool_drain(admin, hg) != 0) {
				diag("Final pool cleanup: hostgroup %d not drained", hg);
			}
		} catch (...) {
			diag("Final pool cleanup: hostgroup %d: drain threw an exception", hg);
		}
	}
}
