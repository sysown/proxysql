/**
 * @file pgsql_set_reset_harness.h
 * @brief Differential harness for tracked PostgreSQL settings: the same frames run straight at
 *        PostgreSQL and through ProxySQL, and the client-visible replies must be the same.
 *
 * ProxySQL keeps two copies of each tracked setting (what the client should have, what the backend
 * connection has) and syncs them lazily. A SET / RESET / ROLLBACK / savepoint that ProxySQL models
 * wrongly leaves the copies different from what PostgreSQL holds; the client then sees wrong values
 * and the next client on the same backend inherits them. These checks catch both:
 *
 *  - every frame's replies, normalised to one token per message, equal PostgreSQL's
 *    (ParameterStatus compared as a separate list, so its position does not matter);
 *  - the tracked client copy (`PROXYSQL INTERNAL SESSION`) equals what SHOW prints at the end;
 *  - a second client that lands on the same backend (the pool is pinned to one connection) sees
 *    its own login values.
 *
 * The backend is opened on purpose by another client, either with different start values
 * (OTHER_OPTS, so RESET / DEFAULT go back to values that are not this client's) or with the case
 * client's own login values (SAME). The PostgreSQL reference always runs with LOGIN_OPTS.
 *
 * Everything is header-only and lives in namespace srt. The including test defines `cl`.
 */
#ifndef PGSQL_SET_RESET_HARNESS_H
#define PGSQL_SET_RESET_HARNESS_H

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <strings.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "libpq-fe.h"
#include "pg_lite_client.h"  // MUST precede utils.h: mysql.h defines a PROTOCOL_VERSION macro
#include "command_line.h"
#include "tap.h"
#include "json.hpp"
#include "pgsql_native_tier.h"

extern CommandLine cl;

namespace srt {

// A reply that takes longer than this is treated as lost: the frame fails instead of hanging the test.
inline constexpr int READ_TIMEOUT_MS = 5000;

// ------------------------------------------------------------------ frame DSL

enum class K { C, CD, CP, EXECP, DESCP, CLOSEP, FLUSH, PARSE, EXEC, DESCS, BINDV, BINDN, CLOSES, Q };
struct Item { K k; std::string a, b, c; int n = 0; };
using Frame = std::vector<Item>;

// Parse a named statement srt_<frame>_<n>, Bind the unnamed portal, Execute.
inline Item C(const std::string& sql) { return Item{K::C, sql}; }
// As C, plus Describe portal "" before Execute.
inline Item CD(const std::string& sql) { return Item{K::CD, sql}; }
// Parse a named statement, Bind `portal`, Execute it with `max_rows`.
inline Item CP(const std::string& portal, const std::string& sql, int max_rows) { return Item{K::CP, portal, sql, "", max_rows}; }
inline Item EXECP(const std::string& portal, int max_rows) { return Item{K::EXECP, portal, "", "", max_rows}; }
inline Item DESCP(const std::string& portal) { return Item{K::DESCP, portal}; }
inline Item CLOSEP(const std::string& portal) { return Item{K::CLOSEP, portal}; }
inline Item FLUSH() { return Item{K::FLUSH}; }
inline Item PARSE(const std::string& name, const std::string& sql) { return Item{K::PARSE, name, sql}; }
// Bind the unnamed portal to statement `name`, Execute.
inline Item EXEC(const std::string& name) { return Item{K::EXEC, name}; }
// Describe statement.
inline Item DESCS(const std::string& name) { return Item{K::DESCS, name}; }
// Bind `portal` to `stmt` with one text parameter.
inline Item BINDV(const std::string& portal, const std::string& stmt, const std::string& text) { return Item{K::BINDV, portal, stmt, text}; }
inline Item BINDN(const std::string& portal, const std::string& stmt) { return Item{K::BINDN, portal, stmt}; }
inline Item CLOSES(const std::string& name) { return Item{K::CLOSES, name}; }
// A simple Query. A frame holding only Q items is sent as simple Query messages, without Sync.
inline Item Q(const std::string& sql) { return Item{K::Q, sql}; }

inline const Frame SHOWS = {
	C("SHOW TimeZone"), C("SHOW search_path"), C("SHOW DateStyle"), C("SHOW IntervalStyle"),
	C("SHOW standard_conforming_strings"), C("SHOW client_encoding"), C("SHOW extra_float_digits"),
	C("SHOW enable_seqscan"),
};
inline const Frame SH = { C("SHOW TimeZone") };

// The case client's login options, on both legs.
inline const std::string LOGIN_OPTS =
	"-c TimeZone=UTC -c search_path=\"$user\",\\ public -c DateStyle=ISO,\\ MDY -c IntervalStyle=postgres "
	"-c standard_conforming_strings=on -c client_encoding=UTF8 -c extra_float_digits=3";
// The start values of a backend opened by another client.
inline const std::string OTHER_OPTS =
	"-c TimeZone=Asia/Tokyo -c search_path=sa -c DateStyle=SQL,\\ DMY -c IntervalStyle=sql_standard "
	"-c standard_conforming_strings=off -c client_encoding=LATIN1";
// What SHOWS prints for LOGIN_OPTS (enable_seqscan is not a login option: the server default).
inline const std::vector<std::string> LOGIN_SHOWS = {
	"UTC", "\"$user\", public", "ISO, MDY", "postgres", "on", "UTF8", "3", "on",
};

enum class Backend { OTHER, SAME };

// ext_refuse: 0 = every frame matches PostgreSQL; N = frame N (1-based) is refused (0A000).
// simple_refuse: -1 = no simple variant; otherwise the same meaning for the simple variant.
struct Case { const char* name; Backend backend; int ext_refuse; int simple_refuse; std::vector<Frame> frames; };

struct Reply {
	std::vector<std::string> msgs;                               // one token per message, N dropped
	std::vector<std::pair<std::string, std::string>> params;     // ParameterStatus, in arrival order
	char status = 0;                                              // last ReadyForQuery status
	std::string first_error;                                      // SQLSTATE of the first ErrorResponse
};

// ------------------------------------------------------- message normalisation

inline int16_t be16(const std::vector<uint8_t>& b, size_t pos) {
	if (pos + 2 > b.size()) throw PgException("short message");
	return (int16_t)(((uint16_t)b[pos] << 8) | b[pos + 1]);
}

inline int32_t be32(const std::vector<uint8_t>& b, size_t pos) {
	if (pos + 4 > b.size()) throw PgException("short message");
	return (int32_t)(((uint32_t)b[pos] << 24) | ((uint32_t)b[pos + 1] << 16) | ((uint32_t)b[pos + 2] << 8) | b[pos + 3]);
}

inline std::string cstr(const std::vector<uint8_t>& b, size_t& pos) {
	size_t e = pos;
	while (e < b.size() && b[e] != 0) e++;
	std::string s(b.begin() + pos, b.begin() + e);
	pos = (e < b.size()) ? e + 1 : e;
	return s;
}

// SQLSTATE (field 'C') of an ErrorResponse.
inline std::string sqlstate(const std::vector<uint8_t>& b) {
	size_t pos = 0;
	while (pos < b.size() && b[pos] != 0) {
		const char f = (char)b[pos++];
		std::string v = cstr(b, pos);
		if (f == 'C') return v;
	}
	return "?";
}

inline std::string token(char type, const std::vector<uint8_t>& b) {
	switch (type) {
	case '1': case '2': case '3': case 'n': case 's': case 'I':
		return std::string(1, type);
	case 'C': { size_t p = 0; return "C(" + cstr(b, p) + ")"; }
	case 'D': {
		std::string s = "D(";
		const int n = be16(b, 0);
		size_t pos = 2;
		for (int i = 0; i < n; i++) {
			const int32_t len = be32(b, pos);
			pos += 4;
			if (i) s += "|";
			if (len < 0) { s += "NULL"; continue; }
			if (pos + (size_t)len > b.size()) throw PgException("short DataRow");
			s.append(b.begin() + pos, b.begin() + pos + len);
			pos += len;
		}
		return s + ")";
	}
	case 'T': {
		std::string s = "T(";
		const int n = be16(b, 0);
		size_t pos = 2;
		for (int i = 0; i < n; i++) {
			if (i) s += ",";
			s += cstr(b, pos);
			pos += 18;  // table oid, attnum, type oid, typlen, typmod, format
		}
		return s + ")";
	}
	case 't': return "t(" + std::to_string(be16(b, 0)) + ")";
	case 'E': return "E(" + sqlstate(b) + ")";
	case 'Z': return std::string("Z(") + (b.empty() ? '?' : (char)b[0]) + ")";
	default: return std::string("?") + type;
	}
}

// Adds one backend message to a reply. Returns true for ReadyForQuery.
inline bool add_message(Reply& r, char type, const std::vector<uint8_t>& b) {
	// libpq mode does not forward every notice, and notices are not what these tests are about.
	if (type == 'N') return false;
	if (type == 'S') {
		size_t p = 0;
		std::string name = cstr(b, p);
		std::string value = cstr(b, p);
		r.params.emplace_back(std::move(name), std::move(value));
		return false;
	}
	if (type == 'E' && r.first_error.empty()) r.first_error = sqlstate(b);
	if (type == 'Z') r.status = b.empty() ? '?' : (char)b[0];
	r.msgs.push_back(token(type, b));
	return type == 'Z';
}

inline Reply read_reply(PgConnection& c, int n_ready) {
	Reply r;
	int seen = 0;
	while (seen < n_ready) {
		char type = 0;
		std::vector<uint8_t> buf;
		c.readMessage(type, buf);
		if (add_message(r, type, buf)) seen++;
	}
	return r;
}

// Everything that arrives until the connection has been quiet for `quiet_ms`, for frames whose
// number of ReadyForQuery messages through ProxySQL is not known in advance.
inline Reply read_quiet(PgConnection& c, int quiet_ms) {
	Reply r;
	for (auto& m : c.readUntilQuiet(quiet_ms)) add_message(r, m.first, m.second);
	return r;
}

// ------------------------------------------------------------------ frame runner

inline bool is_simple_frame(const Frame& f) {
	return !f.empty() && std::all_of(f.begin(), f.end(), [](const Item& i) { return i.k == K::Q; });
}

// Writes the frame's messages (Sync last for an extended frame) and returns how many ReadyForQuery
// messages PostgreSQL answers them with. A Q inside an extended frame gets its own.
inline int emit_frame(PgConnection& c, const Frame& f, int frame_no) {
	int n_ready = 0;
	bool extended = false;
	for (size_t i = 0; i < f.size(); i++) {
		const Item& it = f[i];
		const std::string sn = "srt_" + std::to_string(frame_no) + "_" + std::to_string(i + 1);
		switch (it.k) {
		case K::Q: c.sendQuery(it.a); n_ready++; continue;
		case K::C:
			c.prepareStatement(sn, it.a, false);
			c.bindStatement(sn, "", {});
			c.executePortal("", 0, false);
			break;
		case K::CD:
			c.prepareStatement(sn, it.a, false);
			c.bindStatement(sn, "", {});
			c.describePortal("", false);
			c.executePortal("", 0, false);
			break;
		case K::CP:
			c.prepareStatement(sn, it.b, false);
			c.bindStatement(sn, it.a, {});
			c.executePortal(it.a, it.n, false);
			break;
		case K::EXECP: c.executePortal(it.a, it.n, false); break;
		case K::DESCP: c.describePortal(it.a, false); break;
		case K::CLOSEP: c.closePortal(it.a, false); break;
		case K::FLUSH: c.sendFlush(); break;
		case K::PARSE: c.prepareStatement(it.a, it.b, false); break;
		case K::EXEC:
			c.bindStatement(it.a, "", {});
			c.executePortal("", 0, false);
			break;
		case K::DESCS: c.describeStatement(it.a, false); break;
		case K::BINDV: c.bindStatement(it.b, it.a, { PgConnection::Param{ std::string(it.c), 0 } }); break;
		case K::BINDN: c.bindStatement(it.b, it.a, {}); break;
		case K::CLOSES: c.closeStatement(it.a, false); break;
		}
		extended = true;
	}
	if (extended) { c.sendSync(); n_ready++; }
	return n_ready;
}

// Sends the whole frame in one write and reads its replies up to the last ReadyForQuery.
inline Reply run_frame(PgConnection& c, const Frame& f, int frame_no) {
	c.beginBuffering();
	const int n_ready = emit_frame(c, f, frame_no);
	c.endBuffering();
	return read_reply(c, n_ready);
}

// The cases' error statement. In extended mode it must fail at Execute: PostgreSQL folds `1/0`
// while planning at Bind, where ProxySQL answers the unnamed portal's BindComplete itself. Simple
// variants keep `1/0`: it fails before the RowDescription, which libpq backend mode drops when a
// run-time error follows it.
inline const std::string EXT_ERROR = "SELECT 1/(random()*0)::int";
inline const std::string SIMPLE_ERROR = "SELECT 1/0";

// Every frame made only of C/CD items becomes one simple Query joining their SQL with "; ".
inline bool to_simple(const Case& in, Case& out) {
	if (in.simple_refuse == -1) return false;
	out = in;
	out.ext_refuse = in.simple_refuse;
	out.simple_refuse = -1;
	for (auto& f : out.frames) {
		const bool only_c = !f.empty() &&
			std::all_of(f.begin(), f.end(), [](const Item& i) { return i.k == K::C || i.k == K::CD; });
		if (!only_c) continue;
		std::string q;
		for (size_t i = 0; i < f.size(); i++) {
			if (i) q += "; ";
			q += (f[i].a == EXT_ERROR) ? SIMPLE_ERROR : f[i].a;
		}
		f = Frame{ Q(q) };
	}
	return true;
}

// libpq backend mode rejects named portals and LISTEN by design (0A000 from ProxySQL itself).
inline bool native_only(const Case& k) {
	auto is_listen = [](const std::string& sql) { return strncasecmp(sql.c_str(), "LISTEN ", 7) == 0; };
	for (const auto& f : k.frames)
		for (const auto& it : f)
			switch (it.k) {
			case K::CP: case K::EXECP: case K::DESCP: case K::CLOSEP: case K::BINDV: case K::BINDN:
				if (!it.a.empty()) return true;
				break;
			case K::C: case K::CD: case K::Q:
				if (is_listen(it.a)) return true;
				break;
			default: break;
			}
	return false;
}

// ------------------------------------------------------------------ comparison

// search_path is left out of the ParameterStatus comparison: PG 18 reports it and PG 16/17 do
// not, and ProxySQL may write one with the client's own value (accepted by the spec). It is checked
// on its own instead (run_case). Sorted: the protocol sets no order for the ParameterStatus of one
// reply, and a client reads each one alone (ProxySQL writes restored settings in its own order).
inline std::vector<std::pair<std::string, std::string>> compared_params(const Reply& r) {
	std::vector<std::pair<std::string, std::string>> v;
	for (const auto& p : r.params)
		if (p.first != "search_path") v.push_back(p);
	std::sort(v.begin(), v.end());
	return v;
}

inline std::string fmt(const Reply& r) {
	std::string s;
	for (const auto& m : r.msgs) { if (!s.empty()) s += ' '; s += m; }
	for (const auto& p : r.params) s += " S(" + p.first + "=" + p.second + ")";
	return s;
}

inline std::string fmt_msgs(const Reply& r) {
	std::string s;
	for (const auto& m : r.msgs) { if (!s.empty()) s += ' '; s += m; }
	return s;
}

// Empty when equal, else the first differing frame.
inline std::string diff(const std::vector<Reply>& ref, const std::vector<Reply>& px) {
	const size_t n = std::max(ref.size(), px.size());
	for (size_t i = 0; i < n; i++) {
		const std::string rs = i < ref.size() ? fmt(ref[i]) : "(missing)";
		const std::string ps = i < px.size() ? fmt(px[i]) : "(missing)";
		const bool same = i < ref.size() && i < px.size() && ref[i].msgs == px[i].msgs &&
			compared_params(ref[i]) == compared_params(px[i]);
		if (!same) return "frame " + std::to_string(i + 1) + ": REF <" + rs + "> / PROXY <" + ps + ">";
	}
	return "";
}

// Lowercased, without spaces and quotes: "$user", public == $user,public. Single quotes go too:
// ProxySQL keeps a search_path value as the SQL literal it was SET with ('x'), PostgreSQL shows x.
inline std::string norm(const std::string& v) {
	std::string s;
	for (char ch : v)
		if (ch != ' ' && ch != '"' && ch != '\'') s.push_back((char)std::tolower((unsigned char)ch));
	return s;
}

// The DataRow values of a reply, in order (SHOWS prints one per SHOW).
inline std::vector<std::string> shows_values(const Reply& r) {
	std::vector<std::string> v;
	for (const auto& m : r.msgs)
		if (m.size() >= 3 && m[0] == 'D' && m[1] == '(') v.push_back(m.substr(2, m.size() - 3));
	return v;
}

// ------------------------------------------------------------------ connections

inline std::unique_ptr<PgConnection> connect_to(bool proxy, const std::string& opts) {
	auto c = std::make_unique<PgConnection>(READ_TIMEOUT_MS);
	c->setOptions(opts);
	if (proxy)
		c->connect(cl.pgsql_host, cl.pgsql_port, "postgres", cl.pgsql_root_username, cl.pgsql_root_password);
	else
		c->connect(cl.pgsql_server_host, cl.pgsql_server_port, "postgres", cl.pgsql_root_username, cl.pgsql_root_password);
	return c;
}

// A plain libpq connection straight to PostgreSQL, for fixtures and for reading what PostgreSQL kept.
inline std::unique_ptr<PGconn, decltype(&PQfinish)> backend_libpq() {
	std::stringstream ss;
	ss << "host=" << cl.pgsql_server_host << " port=" << cl.pgsql_server_port
	   << " user=" << cl.pgsql_root_username << " password=" << cl.pgsql_root_password
	   << " dbname=postgres sslmode=disable";
	std::unique_ptr<PGconn, decltype(&PQfinish)> be(PQconnectdb(ss.str().c_str()), &PQfinish);
	// DROP TABLE IF EXISTS notices would land in the TAP output.
	if (be) PQsetNoticeProcessor(be.get(), [](void*, const char*) {}, nullptr);
	return be;
}

// Runs `q` straight on PostgreSQL. Returns false on any error.
inline bool backend_exec(const std::string& q) {
	auto be = backend_libpq();
	if (!be || PQstatus(be.get()) != CONNECTION_OK) return false;
	PGresult* r = PQexec(be.get(), q.c_str());
	const ExecStatusType st = PQresultStatus(r);
	PQclear(r);
	return st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK;
}

// First column of the first row of `q`, straight on PostgreSQL; `fallback` on error or no row.
inline std::string backend_scalar(const std::string& q, const std::string& fallback = "") {
	auto be = backend_libpq();
	if (!be || PQstatus(be.get()) != CONNECTION_OK) return fallback;
	PGresult* r = PQexec(be.get(), q.c_str());
	std::string v = fallback;
	if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0)
		v = PQgetisnull(r, 0, 0) ? "" : PQgetvalue(r, 0, 0);
	PQclear(r);
	return v;
}

// `PROXYSQL INTERNAL SESSION` on this client connection.
inline bool internal_session(PgConnection& c, nlohmann::json& j, std::string& why) {
	const Reply r = run_frame(c, { Q("PROXYSQL INTERNAL SESSION") }, 903);
	const std::vector<std::string> v = shows_values(r);
	if (!r.first_error.empty() || v.size() != 1) {
		why = "PROXYSQL INTERNAL SESSION: " + fmt_msgs(r).substr(0, 200);
		return false;
	}
	try {
		j = nlohmann::json::parse(v[0]);
	} catch (const std::exception& e) {
		why = std::string("PROXYSQL INTERNAL SESSION: bad JSON: ") + e.what();
		return false;
	}
	return true;
}

// ------------------------------------------------------------------ admin + pool

inline bool execAdmin(PGconn* admin, const std::string& q) {
	PGresult* r = PQexec(admin, q.c_str());
	ExecStatusType st = PQresultStatus(r);
	bool good = (st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK);
	if (!good) diag("admin failed: %s -- %s", q.c_str(), PQerrorMessage(admin));
	PQclear(r);
	return good;
}

inline std::string adminScalar(PGconn* admin, const std::string& q) {
	PGresult* r = PQexec(admin, q.c_str());
	std::string v;
	if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0 && !PQgetisnull(r, 0, 0))
		v = PQgetvalue(r, 0, 0);
	PQclear(r);
	return v;
}

inline bool setNativeMode(PGconn* admin, bool on) {
	return execAdmin(admin, std::string("SET pgsql-use_native_backend_protocol='") +
	                        (on ? "true" : "false") + "'") &&
	       execAdmin(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
}

// RAII: force frontend cleartext so pg_lite_client can drive the proxy leg.
// BAIL_OUT() is exit(255) and skips destructors, so every exit path after
// construction must call restore() explicitly. restore() is idempotent.
struct AuthMethodScope {
	PGconn* admin;
	std::string saved;
	bool ok = false, restored = false;
	explicit AuthMethodScope(PGconn* a) : admin(a) {
		saved = adminScalar(admin,
			"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-authentication_method'");
		if (saved.empty()) { diag("cannot read pgsql-authentication_method"); return; }
		ok = execAdmin(admin, "SET pgsql-authentication_method=1") &&
		     execAdmin(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
	}
	void restore() {
		if (restored) return;
		restored = true;
		if (saved.empty()) return;
		execAdmin(admin, "SET pgsql-authentication_method=" + saved);
		execAdmin(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
	}
	~AuthMethodScope() { restore(); }
	AuthMethodScope(const AuthMethodScope&) = delete;
	AuthMethodScope& operator=(const AuthMethodScope&) = delete;
};

// Re-inserting the server rows drops every pooled backend connection with them.
struct ServerRow { std::string hostname, port, max_connections, comment; };

inline std::vector<ServerRow> readServers(PGconn* admin, int hg) {
	std::vector<ServerRow> rows;
	std::stringstream q;
	q << "SELECT hostname, port, max_connections, comment FROM pgsql_servers WHERE hostgroup_id=" << hg;
	PGresult* res = PQexec(admin, q.str().c_str());
	if (PQresultStatus(res) == PGRES_TUPLES_OK) {
		for (int i = 0; i < PQntuples(res); i++) {
			ServerRow r;
			r.hostname = PQgetvalue(res, i, 0);
			r.port = PQgetvalue(res, i, 1);
			r.max_connections = PQgetvalue(res, i, 2);
			r.comment = PQgetisnull(res, i, 3) ? "" : PQgetvalue(res, i, 3);
			rows.push_back(std::move(r));
		}
	} else {
		diag("readServers failed: %s", PQerrorMessage(admin));
	}
	PQclear(res);
	return rows;
}

inline bool flushBackendPool(PGconn* admin, int hg, const std::vector<ServerRow>& saved) {
	if (saved.empty()) return false;
	std::stringstream del;
	del << "DELETE FROM pgsql_servers WHERE hostgroup_id=" << hg;
	if (!execAdmin(admin, del.str())) return false;
	if (!execAdmin(admin, "LOAD PGSQL SERVERS TO RUNTIME")) return false;
	for (const auto& r : saved) {
		std::stringstream ins;
		ins << "INSERT INTO pgsql_servers (hostgroup_id,hostname,port,max_connections,comment) VALUES ("
		    << hg << ",'" << r.hostname << "'," << r.port << ","
		    << (r.max_connections.empty() ? std::string("1000") : r.max_connections)
		    << ",'" << r.comment << "')";
		if (!execAdmin(admin, ins.str())) return false;
	}
	if (!execAdmin(admin, "LOAD PGSQL SERVERS TO RUNTIME")) return false;
	usleep(200000);
	return true;
}

// The backend pool of the case client's hostgroup, pinned to one connection so that a second
// client lands on the backend the first one used.
struct Env {
	PGconn* admin = nullptr;
	int hg = -1;
	std::vector<ServerRow> saved;
	// With max_connections=1, the default free_connections_pct (10) leaves room for 0 idle
	// connections, and the periodic idle sweep would close the pinned one between two clients.
	std::string saved_free_pct;

	bool init(PGconn* a) {
		admin = a;
		const std::string h = adminScalar(admin, std::string("SELECT default_hostgroup FROM pgsql_users WHERE username='") +
		                                         cl.pgsql_root_username + "' LIMIT 1");
		if (h.empty()) { diag("no pgsql_users row for %s", cl.pgsql_root_username); return false; }
		hg = atoi(h.c_str());
		saved = readServers(admin, hg);
		if (saved.empty()) { diag("no pgsql_servers rows for hostgroup %d", hg); return false; }
		if (saved.size() != 1)
			diag("hostgroup %d has %zu servers: max_connections=1 pins one connection per server, not one in all", hg, saved.size());
		saved_free_pct = adminScalar(admin,
			"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-free_connections_pct'");
		return execAdmin(admin, "SET pgsql-free_connections_pct=100") &&
		       execAdmin(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
	}

	std::vector<ServerRow> pinned() const {
		std::vector<ServerRow> rows = saved;
		for (auto& r : rows) r.max_connections = "1";
		return rows;
	}

	// Flushes only: the case client opens the backend itself, with its own start values.
	bool open_backend_fresh() { return flushBackendPool(admin, hg, pinned()); }

	// The backend is opened by another client with `opts` and left in the pool for the case client.
	bool open_backend_as(const std::string& opts) {
		if (!open_backend_fresh()) return false;
		try {
			auto o = connect_to(true, opts);
			const Reply r = run_frame(*o, { Q("SELECT 1") }, 1);
			if (!r.first_error.empty()) { diag("open_backend_as: SELECT 1 failed: %s", fmt(r).c_str()); return false; }
		} catch (const std::exception& e) {
			diag("open_backend_as: %s", e.what());
			return false;
		}
		return true;
	}

	void restore() {
		if (!admin) return;
		if (!saved.empty()) flushBackendPool(admin, hg, saved);
		if (!saved_free_pct.empty()) {
			execAdmin(admin, "SET pgsql-free_connections_pct=" + saved_free_pct);
			execAdmin(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
		}
	}
};

// ------------------------------------------------------------------ case runner

// SHOW search_path on the reference, through a named statement and a named portal, both closed:
// it leaves the unnamed portal, the transaction and the replies of the case untouched. In an
// aborted transaction it fails and the last known value stands.
inline std::string probe_search_path(PgConnection& c, const std::string& last) {
	c.beginBuffering();
	c.prepareStatement("srt_probe_s", "SHOW search_path", false);
	c.bindStatement("srt_probe_s", "srt_probe_p", {});
	c.executePortal("srt_probe_p", 0, false);
	c.closePortal("srt_probe_p", false);
	c.closeStatement("srt_probe_s", false);
	c.sendSync();
	c.endBuffering();
	const Reply r = read_reply(c, 1);
	const std::vector<std::string> v = shows_values(r);
	return (r.first_error.empty() && v.size() == 1) ? v[0] : last;
}

// The tracked client copy must equal what the session's final SHOWS printed (spec section 8).
inline bool check_tracked(PgConnection& p, const std::vector<std::string>& shows, std::string& why) {
	static const char* NAMES[] = { "TimeZone", "search_path", "DateStyle", "IntervalStyle",
	                               "standard_conforming_strings", "client_encoding", "extra_float_digits" };
	if (shows.size() != 8) {
		why = "tracked copy: the final SHOWS printed " + std::to_string(shows.size()) + " values, not 8";
		return false;
	}
	nlohmann::json j;
	if (!internal_session(p, j, why)) return false;
	const nlohmann::json& cc = j["client"]["conn"];
	auto value = [&](const char* name, bool& present) -> std::string {
		present = cc.is_object() && cc.contains(name) && cc[name].is_string();
		return present ? cc[name].get<std::string>() : std::string();
	};
	bool good = true;
	for (int i = 0; i < 7; i++) {
		bool present = false;
		const std::string v = value(NAMES[i], present);
		if (!present || norm(v) != norm(shows[i])) {
			why += std::string(why.empty() ? "" : "; ") + "tracked " + NAMES[i] + "=" +
			       (present ? "'" + v + "'" : std::string("(absent)")) + ", SHOW " + shows[i];
			good = false;
		}
	}
	bool present = false;
	const std::string es = value("enable_seqscan", present);
	const bool es_ok = es.empty() ? (shows[7] == "on") : (norm(es) == norm(shows[7]));
	if (!es_ok) {
		why += std::string(why.empty() ? "" : "; ") + "tracked enable_seqscan='" + es + "', SHOW " + shows[7];
		good = false;
	}
	return good;
}

inline std::string upper_trimmed(const std::string& sql) {
	size_t b = sql.find_first_not_of(" \t\n");
	std::string s = b == std::string::npos ? "" : sql.substr(b);
	for (auto& ch : s) ch = (char)std::toupper((unsigned char)ch);
	return s;
}

inline bool is_reset_form(const std::string& sql) {
	const std::string s = upper_trimmed(sql);
	auto ends_with = [&](const char* t) { const size_t n = strlen(t); return s.size() >= n && s.compare(s.size() - n, n, t) == 0; };
	return s.compare(0, 5, "RESET") == 0 ||
	       (s.compare(0, 4, "SET ") == 0 && (ends_with("DEFAULT") || s.find("TIME ZONE LOCAL") != std::string::npos ||
	                                         s.compare(0, 9, "SET NAMES") == 0));
}

// Whether the refused message arrives inside a transaction: the state after the earlier frames
// (`before`, a ReadyForQuery status), then, in an extended frame, the transaction control that ran
// before its first reset form ([BEGIN, RESET, COMMIT]: the COMMIT is refused inside the BEGIN's
// transaction). A simple Query is refused before any of its statements runs (D8).
inline bool in_txn_at_refusal(char before, const Frame& f) {
	bool in_txn = before == 'T' || before == 'E';
	if (is_simple_frame(f)) return in_txn;
	for (const Item& it : f) {
		if (it.k != K::C && it.k != K::CD && it.k != K::CP) continue;
		const std::string& sql = it.k == K::CP ? it.b : it.a;
		if (is_reset_form(sql)) break;
		const std::string s = upper_trimmed(sql);
		auto starts = [&](const char* t) { return s.compare(0, strlen(t), t) == 0; };
		if (starts("BEGIN") || starts("START TRANSACTION")) in_txn = true;
		else if (s.find("AND CHAIN") != std::string::npos && s.find("NO CHAIN") == std::string::npos) continue;
		else if (starts("COMMIT") || starts("END") || starts("ABORT") || starts("PREPARE TRANSACTION") ||
		         (starts("ROLLBACK") && !starts("ROLLBACK TO") && !starts("ROLLBACK TRANSACTION TO"))) in_txn = false;
	}
	return in_txn;
}

// A case whose frames assertion is skipped while its frames still run and its leak check stays.
// mode: "libpq" or "native" to skip it in that backend mode only; nullptr for both.
struct FramesException { const char* case_name; const char* reason; const char* mode = nullptr; };

// Emits exactly 2 TAP assertions: "<mode> | <case> | frames" and "<mode> | <case> | next client".
// With `skip_frames_reason` the first one is a skip instead.
inline void run_case(Env& env, const Case& k, const char* mode_name, const char* skip_frames_reason = nullptr) {
	std::string why;
	bool frames_ok = true;
	auto fail = [&](const std::string& w) {
		why += (why.empty() ? "" : "; ") + w;
		frames_ok = false;
	};
	const int nf = (int)k.frames.size();
	const int N = k.ext_refuse;

	// 1. Reference: the same frames straight at PostgreSQL.
	std::vector<Reply> ref;
	std::vector<std::string> ref_sp;  // PostgreSQL's search_path after each frame
	try {
		auto r = connect_to(false, LOGIN_OPTS);
		std::string sp = probe_search_path(*r, LOGIN_SHOWS[1]);
		for (int i = 0; i < nf; i++) {
			ref.push_back(run_frame(*r, k.frames[i], i + 1));
			sp = probe_search_path(*r, sp);
			// PostgreSQL 18 reports search_path itself, also where SHOW cannot run: an error in a transaction
			// undoes its SETs at once and reports the restored value, but the probe keeps the last one it read.
			for (const auto& prm : ref.back().params)
				if (prm.first == "search_path") sp = prm.second;
			ref_sp.push_back(sp);
		}
	} catch (const std::exception& e) {
		fail(std::string("reference: ") + e.what());
	}

	// 2. Proxy.
	// SAME is not left to the case client's first frame: ProxySQL opens a backend with the client's values
	// of that moment, and a simple variant's first frame (a SET) is answered without one.
	const bool opened = env.open_backend_as(k.backend == Backend::OTHER ? OTHER_OPTS : LOGIN_OPTS);
	if (!opened) fail("could not open the backend");
	std::unique_ptr<PgConnection> p;
	std::vector<Reply> px;        // frames compared or refused
	std::vector<Reply> extra;     // replies after the refusal
	bool proxy_ran = false;
	if (frames_ok) {
		try {
			p = connect_to(true, LOGIN_OPTS);
			const int upto = N > 0 ? std::min(N, nf) : nf;
			for (int i = 0; i < upto; i++) px.push_back(run_frame(*p, k.frames[i], i + 1));
			proxy_ran = true;
		} catch (const std::exception& e) {
			fail("proxy frame " + std::to_string(px.size() + 1) + ": " + e.what() +
			     (px.empty() ? "" : " (after " + fmt(px.back()) + ")"));
		}
	}
	if (proxy_ran) {
		try {
			std::vector<std::string> final_shows;
			if (N == 0) {
				const std::string d = diff(ref, px);
				if (!d.empty()) fail(d);
				if (!px.empty()) final_shows = shows_values(px.back());
			} else {
				const std::vector<Reply> ref_head(ref.begin(), ref.begin() + std::min((size_t)(N - 1), ref.size()));
				const std::vector<Reply> px_head(px.begin(), px.begin() + (N - 1));
				const std::string d = diff(ref_head, px_head);
				if (!d.empty()) fail(d);
				// What PostgreSQL holds when the refused frame never ran and its transaction was
				// rolled back: frames 1..N-1, then ROLLBACK if the refusal hit a transaction.
				auto r2 = connect_to(false, LOGIN_OPTS);
				Reply last;
				last.status = 'I';
				for (int i = 0; i < N - 1; i++) last = run_frame(*r2, k.frames[i], i + 1);
				const char expected = in_txn_at_refusal(last.status, k.frames[N - 1]) ? 'E' : 'I';
				// At 'I' (the transaction was begun inside the refused frame) this ROLLBACK changes nothing.
				const Reply r2_rollback = expected == 'E' ? run_frame(*r2, { Q("ROLLBACK") }, 901) : Reply();
				const Reply rs = run_frame(*r2, SHOWS, 902);

				const Reply& rf = px[N - 1];
				const bool ends_in_z = !rf.msgs.empty() && rf.msgs.back().compare(0, 2, "Z(") == 0;
				if (rf.first_error != "0A000" || !ends_in_z)
					fail("frame " + std::to_string(N) + ": expected a refusal E(0A000) ... Z, PROXY <" + fmt(rf) + ">");
				// Inside a transaction the refusal must leave it failed, never quietly rolled back;
				// outside one it must not invent one.
				if (rf.status != expected)
					fail("frame " + std::to_string(N) + ": the refusal must end in Z(" + std::string(1, expected) + "), PROXY <" + fmt(rf) + ">");
				// The refused frame is rolled back, so nothing it did may be reported.
				if (!compared_params(rf).empty())
					fail("frame " + std::to_string(N) + ": the refused frame reports ParameterStatus, PROXY <" + fmt(rf) + ">");
				// Probed only on a failed transaction, as before: the status check above already
				// fails a refusal that left the wrong state, and probing a live one would change it.
				if (rf.status == 'E') {
					const Reply a = run_frame(*p, { C("SELECT 1") }, 900);
					if (fmt_msgs(a) != "E(25P02) Z(E)" || !compared_params(a).empty())
						fail("after the refusal, SELECT 1: expected E(25P02) Z(E), got <" + fmt(a) + ">");
					const Reply b = run_frame(*p, { Q("ROLLBACK") }, 901);
					if (expected == 'E') {
						// The ROLLBACK must report what it restored, as PostgreSQL's does.
						const std::string db = diff({ r2_rollback }, { b });
						if (!db.empty()) fail("after the refusal, ROLLBACK: " + db);
					} else if (fmt_msgs(b) != "C(ROLLBACK) Z(I)") {
						fail("after the refusal, ROLLBACK: expected C(ROLLBACK) Z(I), got <" + fmt(b) + ">");
					}
					extra.push_back(a);
					extra.push_back(b);
				}
				const Reply ps = run_frame(*p, SHOWS, 902);
				extra.push_back(ps);
				const std::string d2 = diff({ rs }, { ps });
				if (!d2.empty()) fail("SHOWS after the refusal: " + d2);
				final_shows = shows_values(ps);
			}
			// The client must never be told a start value; on compared frames S(search_path) must
			// be the value PostgreSQL holds for this client after that frame.
			// On the refused frame (rolled back) it may only be the value from before that frame.
			const size_t compared = N > 0 ? (size_t)(N - 1) : px.size();
			const std::string before_refused = N > 1 && (size_t)(N - 2) < ref_sp.size() ? ref_sp[N - 2] : LOGIN_SHOWS[1];
			for (size_t i = 0; i < px.size(); i++)
				for (const auto& prm : px[i].params) {
					if (prm.first != "search_path") continue;
					if (norm(prm.second) == "sa")
						fail("frame " + std::to_string(i + 1) + ": S(search_path=sa) is the backend's start value");
					else if (i < compared && i < ref_sp.size() && norm(prm.second) != norm(ref_sp[i]))
						fail("frame " + std::to_string(i + 1) + ": S(search_path=" + prm.second + "), PostgreSQL has " + ref_sp[i]);
					else if (N > 0 && i == (size_t)(N - 1) && norm(prm.second) != norm(before_refused))
						fail("frame " + std::to_string(i + 1) + ": the refused frame reports S(search_path=" + prm.second +
							"), the value before it is " + before_refused);
				}
			// Where PostgreSQL reports search_path (PG 18), ProxySQL must report it too, with the same value.
			for (size_t i = 0; i < compared && i < ref.size() && i < px.size(); i++)
				for (const auto& prm : ref[i].params) {
					if (prm.first != "search_path") continue;
					const bool reported = std::any_of(px[i].params.begin(), px[i].params.end(), [&](const auto& q) {
						return q.first == "search_path" && norm(q.second) == norm(prm.second);
					});
					if (!reported)
						fail("frame " + std::to_string(i + 1) + ": PostgreSQL reports S(search_path=" + prm.second + "), PROXY <" + fmt(px[i]) + ">");
				}
			for (const auto& e : extra)
				for (const auto& prm : e.params)
					if (prm.first == "search_path" && norm(prm.second) == "sa")
						fail("after the refusal: S(search_path=sa) is the backend's start value");
			std::string twhy;
			if (!check_tracked(*p, final_shows, twhy)) fail(twhy);
		} catch (const std::exception& e) {
			fail(std::string("proxy, after the frames: ") + e.what());
		}
	}
	if (skip_frames_reason) {
		diag("%s | %s | frames: skipped (%s)", mode_name, k.name, frames_ok ? "would pass" : why.c_str());
		skip(1, "%s", skip_frames_reason);
	} else {
		ok(frames_ok, "%s | %s | frames", mode_name, k.name);
		if (!frames_ok) diag("    %s", why.c_str());
	}

	// 3. Leak check: the next client on the same backend sees its own login values.
	p.reset();
	std::string lwhy;
	try {
		auto p2 = connect_to(true, LOGIN_OPTS);
		const Reply a = run_frame(*p2, SHOWS, 1);
		auto r3 = connect_to(false, LOGIN_OPTS);
		const Reply b = run_frame(*r3, SHOWS, 1);
		lwhy = diff({ b }, { a });
	} catch (const std::exception& e) {
		lwhy = std::string("next client: ") + e.what();
	}
	ok(lwhy.empty(), "%s | %s | next client", mode_name, k.name);
	if (!lwhy.empty()) diag("    %s", lwhy.c_str());
}

// ------------------------------------------------------------------ harness self-check

// Rows (name, reset_val) of the self-check query, keyed by name.
inline std::map<std::string, std::string> name_value_rows(const Reply& r) {
	std::map<std::string, std::string> m;
	for (const std::string& v : shows_values(r)) {
		const size_t bar = v.find('|');
		if (bar != std::string::npos) m[v.substr(0, bar)] = v.substr(bar + 1);
	}
	return m;
}

inline bool reset_vals_are(Env& env, bool other, const std::string& ds, const std::string& tz, const std::string& sp, std::string& got) {
	static const char* QRY =
		"SELECT name, reset_val FROM pg_settings WHERE name IN ('TimeZone','search_path','DateStyle') ORDER BY name";
	try {
		if (!(other ? env.open_backend_as(OTHER_OPTS) : env.open_backend_fresh())) { got = "could not open the backend"; return false; }
		auto c = connect_to(true, LOGIN_OPTS);
		const Reply r = run_frame(*c, { Q(QRY) }, 1);
		auto m = name_value_rows(r);
		got = "DateStyle=" + m["DateStyle"] + " TimeZone=" + m["TimeZone"] + " search_path=" + m["search_path"];
		return norm(m["DateStyle"]) == norm(ds) && m["TimeZone"] == tz && norm(m["search_path"]) == norm(sp);
	} catch (const std::exception& e) {
		got = e.what();
		return false;
	}
}

// Three assertions that prove the harness itself: the pool is pinned to the backend another client
// opened, a flush gives a backend the case client opens, and the reference starts at LOGIN_OPTS.
inline void self_check(Env& env) {
	std::string got;
	bool good = reset_vals_are(env, true, "SQL, DMY", "Asia/Tokyo", "sa", got);
	ok(good, "self-check: after open_backend_as(OTHER_OPTS) the case client runs on the backend the other client opened");
	if (!good) diag("    reset_val: %s", got.c_str());

	got.clear();
	good = reset_vals_are(env, false, "ISO, MDY", "UTC", "\"$user\", public", got);
	ok(good, "self-check: after open_backend_fresh() the case client opens the backend with its login values");
	if (!good) diag("    reset_val: %s", got.c_str());

	std::string shown;
	good = false;
	try {
		auto r = connect_to(false, LOGIN_OPTS);
		const std::vector<std::string> v = shows_values(run_frame(*r, SHOWS, 1));
		good = v.size() == LOGIN_SHOWS.size();
		for (size_t i = 0; good && i < v.size(); i++) good = norm(v[i]) == norm(LOGIN_SHOWS[i]);
		for (const auto& s : v) shown += s + " | ";
	} catch (const std::exception& e) {
		shown = e.what();
	}
	ok(good, "self-check: the PostgreSQL reference's SHOWS equals LOGIN_OPTS");
	if (!good) diag("    SHOWS: %s", shown.c_str());
}

// ------------------------------------------------------------------ differential driver

// With max_prepared_transactions > 0 these succeed on PostgreSQL and leave a prepared transaction behind.
inline bool needs_prepared_txn_off(const char* name) {
	const std::string n = name;
	for (const std::string s : { "PREPARE TRANSACTION that fails (disabled)", "follower in txn: PREPARE TRANSACTION 'srt_g'" })
		if (n.size() >= s.size() && n.compare(n.size() - s.size(), s.size(), s) == 0) return true;
	return false;
}

// The whole differential test: self-check, then every case and its simple variant in libpq and
// native backend mode. Two assertions per case run, three for the self-check. `exceptions` name the
// cases (extended variant only) whose frames assertion is skipped.
inline int differential_main(const std::vector<Case>& cases, const std::vector<FramesException>& exceptions = {}) {
	int runs = 0;
	for (const auto& k : cases) {
		Case v;
		runs += to_simple(k, v) ? 2 : 1;
	}
	plan(3 + 2 * runs * 2);
	if (cl.getEnv()) return exit_status();
	diag("%zu cases, %d runs per backend mode", cases.size(), runs);

	std::unique_ptr<PGconn, decltype(&PQfinish)> admin_owner(nullptr, &PQfinish);
	{
		std::stringstream ss;
		ss << "host=" << cl.pgsql_admin_host << " port=" << cl.pgsql_admin_port
		   << " user=" << cl.admin_username << " password=" << cl.admin_password << " sslmode=disable";
		admin_owner.reset(PQconnectdb(ss.str().c_str()));
	}
	if (!admin_owner || PQstatus(admin_owner.get()) != CONNECTION_OK)
		BAIL_OUT("cannot proceed without an admin connection");
	PGconn* admin = admin_owner.get();
	const bool native_supported = pgsql_native_supported(admin);
	const std::string saved_native = adminScalar(admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-use_native_backend_protocol'");

	AuthMethodScope auth(admin);
	Env env;
	const bool env_ok = env.init(admin);
	auto cleanup = [&]() {
		if (native_supported && !saved_native.empty())
			setNativeMode(admin, saved_native == "true" || saved_native == "1");
		env.restore();
		auth.restore();
	};
	if (!auth.ok) { cleanup(); BAIL_OUT("failed to force frontend cleartext auth"); }
	if (!env_ok) { cleanup(); BAIL_OUT("cannot set up the backend pool"); }

	// Fixture for "COMMIT that fails (deferred unique)", made on PostgreSQL: a TEMP table would pin the session.
	if (!backend_exec("DROP TABLE IF EXISTS srt_du") ||
	    !backend_exec("CREATE TABLE srt_du (x int UNIQUE DEFERRABLE INITIALLY DEFERRED)")) {
		cleanup();
		BAIL_OUT("cannot create the srt_du fixture on the backend");
	}
	const std::string max_prepared = backend_scalar("SHOW max_prepared_transactions", "?");

	if (native_supported && !setNativeMode(admin, false)) { cleanup(); BAIL_OUT("cannot set the backend protocol"); }
	self_check(env);

	static const char* MODE_NAME[2] = { "libpq", "native" };
	for (int mode = 0; mode < 2; mode++) {
		const bool native = (mode == 1);
		if (native && !native_supported) {
			skip(2 * runs, "native backend protocol is unavailable");
			continue;
		}
		if (native_supported && !setNativeMode(admin, native)) { cleanup(); BAIL_OUT("cannot set the backend protocol"); }
		// Pooled connections keep the protocol they were opened with.
		if (!env.open_backend_fresh()) { cleanup(); BAIL_OUT("cannot flush the backend pool"); }
		const time_t started = time(nullptr);
		auto run = [&](const Case& k) {
			if (needs_prepared_txn_off(k.name) && max_prepared != "0") {
				diag("%s | %s: skipped", MODE_NAME[mode], k.name);
				skip(2, "needs max_prepared_transactions=0");
			} else if (!native && native_only(k)) {
				diag("%s | %s: skipped", MODE_NAME[mode], k.name);
				skip(2, "libpq mode rejects named portals and LISTEN");
			} else {
				// Exact name: the simple variant ("simple variant: ...") is not covered.
				const char* reason = nullptr;
				for (const FramesException& e : exceptions)
					if (strcmp(k.name, e.case_name) == 0 && (e.mode == nullptr || strcmp(e.mode, MODE_NAME[mode]) == 0))
						reason = e.reason;
				run_case(env, k, MODE_NAME[mode], reason);
			}
		};
		for (const auto& k : cases) {
			run(k);
			Case v;
			if (to_simple(k, v)) {
				const std::string name = std::string("simple variant: ") + k.name;
				v.name = name.c_str();
				run(v);
			}
		}
		diag("%s mode took %ld s", MODE_NAME[mode], (long)(time(nullptr) - started));
	}

	backend_exec("DROP TABLE IF EXISTS srt_du");
	cleanup();
	return exit_status();
}

} // namespace srt

#endif // PGSQL_SET_RESET_HARNESS_H
