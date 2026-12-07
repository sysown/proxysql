#include "pgsql_utils.h"

#include <cerrno>
#include <cstdlib>
#include <sstream>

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

string pg_conninfo(const pg_conn_opts_t& o) {
	std::stringstream ss;
	ss << "host=" << o.host << " port=" << o.port << " user=" << o.user << " password=" << o.password;
	if (!o.db.empty()) { ss << " dbname=" << o.db; }
	if (!o.ssl.empty()) { ss << " sslmode=" << o.ssl; }
	if (o.timeout > 0) { ss << " connect_timeout=" << o.timeout; }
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

/// Error text for a failed statement: the result's message, or the connection's if there is none.
static string pg_error_of(PGconn* conn, const PGresult* res) {
	const char* msg = res ? PQresultErrorMessage(res) : nullptr;
	if (msg == nullptr || *msg == '\0') {
		msg = PQerrorMessage(conn);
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
