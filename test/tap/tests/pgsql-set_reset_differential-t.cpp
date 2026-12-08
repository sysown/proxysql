/**
 * @file pgsql-set_reset_differential-t.cpp
 * @brief Tracked PostgreSQL settings after SET / RESET / transaction control: ProxySQL against PostgreSQL.
 *
 * ProxySQL keeps two copies of each tracked setting (what the client should have, what the backend
 * connection has) and syncs them lazily. A SET / RESET / ROLLBACK / savepoint that ProxySQL models
 * wrongly leaves the copies different from what PostgreSQL holds; the client then sees wrong values
 * and the next client on the same backend inherits them.
 *
 * Differential cases (CASES): the same frames run straight at PostgreSQL and through ProxySQL, on a
 * backend opened by another client with other start values (Backend::OTHER) or with the case client's
 * login values (Backend::SAME), in libpq and native backend mode, in extended and (where it exists)
 * simple protocol. Each case checks:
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
 * The case tables come from a PostgreSQL 16 model of the fixed design (spec
 * 2026-11-23-pgsql-set-reset-tracking-design.md, sections D2 and 8). `ext_refuse` / `simple_refuse`
 * name the frame the design refuses with 0A000; every other frame must match PostgreSQL.
 *
 * Scenarios (scenario_*): checks that are not a message-for-message comparison with PostgreSQL.
 * Data loss on the backend (B1), one SET per extended SET (B8), prepared transactions (B11),
 * refusals and the poisoned transaction after one (D2), pipelined frames in one write, PG 18
 * search_path reporting, a long pool-reset query and the hostgroup lock (D8), an extended RESET ALL whose
 * backend dies or whose session is locked (B4), a frame a query rule fails after its SET and
 * an error read before the client's Sync (B6). The comment above each scenario names the task of the
 * SET/RESET tracking plan that makes it pass. They run after the differential cases, in libpq and
 * native backend mode, on the same pinned pool.
 *
 * INFRA: legacy-g4. Runtime state restored in memory only -- never SAVE ... TO DISK.
 */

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

CommandLine cl;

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

// Whether `e` is the frontend closing or breaking the connection, as pg_lite_client reports it. A read timeout is
// not: a frontend that stays connected but stops replying must not pass for a closed one.
inline bool connection_closed(const std::exception& e) {
	const std::string m = e.what();
	return m.find("closed by peer") != std::string::npos || m.find("Socket read failed") != std::string::npos ||
		m.find("Write failed") != std::string::npos;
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

// The hostgroup's pgsql_servers rows, whole, in two admin temp tables: the memory rows and the runtime rows. Only
// max_connections changes while the test runs; everything else is put back as it was.
struct ServerSnapshot {
	std::string mem, rt;   // temp table names
	int rows = 0;
};

inline bool takeServerSnapshot(PGconn* admin, int hg, ServerSnapshot& s) {
	const std::string base = "temp.srt_servers_" + std::to_string(getpid());
	const std::string where = " WHERE hostgroup_id=" + std::to_string(hg);
	s.mem = base + "_mem";
	s.rt = base + "_rt";
	execAdmin(admin, "DROP TABLE IF EXISTS " + s.mem);
	execAdmin(admin, "DROP TABLE IF EXISTS " + s.rt);
	if (!execAdmin(admin, "CREATE TEMP TABLE " + s.mem + " AS SELECT * FROM pgsql_servers" + where) ||
	    !execAdmin(admin, "CREATE TEMP TABLE " + s.rt + " AS SELECT * FROM runtime_pgsql_servers" + where)) {
		return false;
	}
	s.rows = atoi(adminScalar(admin, "SELECT count(*) FROM " + s.mem).c_str());
	return true;
}

// Reloads the hostgroup from the snapshot table `from`, with max_connections=1 when `pin`. Re-inserting the rows
// drops every pooled backend connection with them.
inline bool flushBackendPool(PGconn* admin, int hg, const std::string& from, bool pin) {
	const std::string where = " WHERE hostgroup_id=" + std::to_string(hg);
	if (!execAdmin(admin, "DELETE FROM pgsql_servers" + where)) return false;
	if (!execAdmin(admin, "LOAD PGSQL SERVERS TO RUNTIME")) return false;
	if (!execAdmin(admin, "INSERT INTO pgsql_servers SELECT * FROM " + from)) return false;
	if (pin && !execAdmin(admin, "UPDATE pgsql_servers SET max_connections=1" + where)) return false;
	if (!execAdmin(admin, "LOAD PGSQL SERVERS TO RUNTIME")) return false;
	usleep(200000);
	return true;
}

// The backend pool of the case client's hostgroup, pinned to one connection so that a second
// client lands on the backend the first one used.
struct Env {
	PGconn* admin = nullptr;
	int hg = -1;
	ServerSnapshot saved;
	// With max_connections=1, the default free_connections_pct (10) leaves room for 0 idle
	// connections, and the periodic idle sweep would close the pinned one between two clients.
	std::string saved_free_pct;

	bool init(PGconn* a) {
		admin = a;
		const std::string h = adminScalar(admin, std::string("SELECT default_hostgroup FROM pgsql_users WHERE username='") +
		                                         cl.pgsql_root_username + "' LIMIT 1");
		if (h.empty()) { diag("no pgsql_users row for %s", cl.pgsql_root_username); return false; }
		hg = atoi(h.c_str());
		if (!takeServerSnapshot(admin, hg, saved)) { diag("cannot snapshot pgsql_servers"); return false; }
		if (saved.rows == 0) { diag("no pgsql_servers rows for hostgroup %d", hg); return false; }
		if (saved.rows != 1)
			diag("hostgroup %d has %d servers: max_connections=1 pins one connection per server, not one in all", hg, saved.rows);
		saved_free_pct = adminScalar(admin,
			"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-free_connections_pct'");
		return execAdmin(admin, "SET pgsql-free_connections_pct=100") &&
		       execAdmin(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
	}

	// Flushes only: the case client opens the backend itself, with its own start values.
	bool open_backend_fresh() { return flushBackendPool(admin, hg, saved.mem, true); }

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

	// The runtime rows go back to runtime, then the memory rows to memory, without a LOAD: as they were.
	void restore() {
		if (!admin) return;
		if (saved.rows > 0) {
			if (!flushBackendPool(admin, hg, saved.rt, false)) diag("cannot restore the runtime pgsql_servers rows");
			if (!execAdmin(admin, "DELETE FROM pgsql_servers WHERE hostgroup_id=" + std::to_string(hg)) ||
			    !execAdmin(admin, "INSERT INTO pgsql_servers SELECT * FROM " + saved.mem)) {
				diag("cannot restore the pgsql_servers rows in memory");
			}
		}
		if (!saved.mem.empty()) {
			execAdmin(admin, "DROP TABLE IF EXISTS " + saved.mem);
			execAdmin(admin, "DROP TABLE IF EXISTS " + saved.rt);
		}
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

// Leak check: the next client on the one pooled backend sees its own login values. "" when it does.
inline std::string next_client_diff() {
	try {
		auto p2 = connect_to(true, LOGIN_OPTS);
		const Reply a = run_frame(*p2, SHOWS, 1);
		auto r = connect_to(false, LOGIN_OPTS);
		return diff({ run_frame(*r, SHOWS, 1) }, { a });
	} catch (const std::exception& e) {
		return std::string("next client: ") + e.what();
	}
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
	const std::string lwhy = next_client_diff();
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
	for (const std::string s : { "PREPARE TRANSACTION that fails (disabled)", "follower in txn: PREPARE TRANSACTION 'srt_g'",
	                             "q: PREPARE TRANSACTION E'' with an escaped quote in the query" })
		if (n.size() >= s.size() && n.compare(n.size() - s.size(), s.size(), s) == 0) return true;
	return false;
}

} // namespace srt

using namespace srt;
using nlohmann::json;

// B5: Europe/Paris before BEGIN, America/New_York inside it, then an error: the transaction is aborted and
// PostgreSQL has put Europe/Paris back. `tail` follows, one frame per entry.
static std::vector<Frame> aborted_then(std::vector<Frame> tail) {
    std::vector<Frame> f = { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C(EXT_ERROR) } };
    f.insert(f.end(), tail.begin(), tail.end());
    return f;
}

// As aborted_then(), with savepoint a (Asia/Tokyo inside it) before the error.
static std::vector<Frame> aborted_in_savepoint_then(std::vector<Frame> tail) {
    std::vector<Frame> f = { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") },
        { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Tokyo'") }, { C(EXT_ERROR) } };
    f.insert(f.end(), tail.begin(), tail.end());
    return f;
}

static const std::vector<Case> CASES = {
    // ================= Appendix A: simulator cases =================
    // ---- base ----
    { "jdbc style P B D E S, alone", Backend::OTHER, 0, 0, { { CD("RESET TimeZone") }, SHOWS } },
    { "named portal re-created over frames (a new Parse each frame)", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { CP("p", "RESET TimeZone", 0) }, SH, { C("SET TimeZone TO 'Europe/Paris'") }, { CP("p", "RESET TimeZone", 0) }, SHOWS } },
    { "RESET ALL alone", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET search_path TO public"), C("SET extra_float_digits TO 1"), C("SET enable_seqscan TO off") }, { CD("RESET ALL") }, SHOWS } },
    { "SET TIME ZONE LOCAL / RESET TIME ZONE", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TIME ZONE LOCAL") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TIME ZONE") }, SHOWS } },
    { "RESET extra_float_digits (login-sent non-critical)", Backend::OTHER, 0, 0, { { C("SET extra_float_digits TO 1") }, { C("RESET extra_float_digits") }, SHOWS } },
    { "RESET enable_seqscan (not at login: plain forward)", Backend::OTHER, 0, 0, { { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan"), C("SHOW enable_seqscan") }, SHOWS } },
    { "RESET last after other statements", Backend::OTHER, 0, 0, { { C("SELECT 1"), C("SET TimeZone TO 'Europe/Paris'"), C("RESET TimeZone") }, SHOWS } },
    { "SET then RESET same frame (ParameterStatus net)", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("RESET TimeZone") }, SHOWS } },
    { "earlier statement fails", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SELECT 1/(random()*0)::int"), C("RESET TimeZone") }, SHOWS } },
    { "txn: BEGIN / RESET / SHOW / COMMIT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, SH, { C("COMMIT") }, SHOWS } },
    { "txn: BEGIN + RESET in one frame", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("RESET TimeZone") }, SH, { C("COMMIT") }, SHOWS } },
    { "txn rollback undoes RESET", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, SH, { C("ROLLBACK") }, SHOWS } },
    { "txn: RESET then error then ROLLBACK", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("SELECT 1/(random()*0)::int") }, { C("ROLLBACK") }, SHOWS } },
    { "txn: RESET then COMMIT in aborted txn", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET ALL") }, { C("SELECT 1/(random()*0)::int") }, { C("COMMIT") }, SHOWS } },
    { "savepoint: RESET rolled back to savepoint", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone") }, SH, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "savepoint: RESET kept after RELEASE", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone") }, { C("RELEASE a") }, { C("COMMIT") }, SHOWS } },
    { "aborted txn: RESET gets 25P02", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SELECT 1/(random()*0)::int") }, { C("RESET TimeZone") }, { C("ROLLBACK") }, SHOWS } },
    // ---- B4: a RESET ALL the backend never runs (aborted txn, or skipped after an error) must change nothing ----
    { "aborted txn: RESET ALL gets 25P02", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET enable_seqscan TO off") }, { C("BEGIN") }, { C(EXT_ERROR) }, { C("RESET ALL") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: aborted txn: RESET ALL gets 25P02", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET enable_seqscan TO off") }, { C("BEGIN") }, { C(EXT_ERROR) }, { C("RESET ALL") }, { C("ROLLBACK") }, SHOWS } },
    { "aborted txn: RESET ALL gets 25P02, ROLLBACK TO restores the savepoint's values", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C(EXT_ERROR) }, { C("RESET ALL") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "earlier statement fails, RESET ALL later in the frame is skipped", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET enable_seqscan TO off") }, { C(EXT_ERROR), C("RESET ALL") }, SHOWS } },
    { "named portal: Describe and re-Execute later in txn", Backend::OTHER, 0, 0, { { C("BEGIN") }, { CP("c1", "RESET TimeZone", 0) }, { DESCP("c1") }, { EXECP("c1", 0) }, { C("ROLLBACK") }, SHOWS } },
    { "named portal: Close and rebind later in txn", Backend::OTHER, 0, 0, { { C("BEGIN") }, { CP("c1", "RESET TimeZone", 0) }, { CLOSEP("c1"), CP("c1", "SELECT 1", 0) }, { C("COMMIT") }, SHOWS } },
    { "suspended unnamed portal + named RESET", Backend::OTHER, 2, 2, { { C("BEGIN"), C("SET TimeZone TO 'Europe/Paris'"), CP("", "SELECT g::text FROM generate_series(1,5) g", 2) }, { CP("c1", "RESET TimeZone", 0) }, { EXECP("", 2) }, { C("COMMIT") }, SHOWS } },
    { "sqlx framing: B E(RESET) Close(portal) S", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { CP("", "RESET TimeZone", 0), CLOSEP("") }, SHOWS } },
    { "executemany of the same reset (asyncpg, psycopg 3)", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("RESET TimeZone") }, SHOWS } },
    { "RESET ALL then SET in one frame", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET search_path TO public") }, { C("RESET ALL"), C("SET TimeZone TO 'Asia/Kolkata'") }, SHOWS } },
    { "SET DEFAULT then RESET in one frame", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET search_path TO DEFAULT"), C("RESET TimeZone") }, SHOWS } },
    { "pgJDBC setSchema(null)", Backend::OTHER, 0, 0, { { C("SET SESSION search_path TO 'public'") }, { CD("SET SESSION search_path TO DEFAULT") }, SHOWS } },
    { "asyncpg pool reset", Backend::OTHER, 0, 0, { { Q("SET TimeZone TO 'Europe/Paris'") }, { Q("SELECT pg_advisory_unlock_all();\nCLOSE ALL;\nUNLISTEN *;\nRESET ALL;") }, SHOWS } },
    { "Npgsql pool reset", Backend::OTHER, 0, 0, { { Q("SET TimeZone TO 'Europe/Paris'") }, { Q("SET SESSION AUTHORIZATION DEFAULT;RESET ALL;CLOSE ALL;UNLISTEN *;SELECT pg_advisory_unlock_all();DISCARD SEQUENCES;DISCARD TEMP") }, SHOWS } },
    { "PHP 8.6 persistent reset", Backend::OTHER, 0, 0, { { Q("SET TimeZone TO 'Europe/Paris'") }, { Q("CLOSE ALL; SET SESSION AUTHORIZATION DEFAULT; RESET ALL; UNLISTEN *; SELECT pg_advisory_unlock_all(); DISCARD TEMP; DISCARD SEQUENCES") }, SHOWS } },
    { "psycopg2 reset (RESET ALL, SET SESSION AUTHORIZATION DEFAULT)", Backend::OTHER, 0, 0, { { Q("SET TimeZone TO 'Europe/Paris'") }, { Q("RESET ALL") }, { Q("SET SESSION AUTHORIZATION DEFAULT") }, SHOWS } },
    { "simple: several SETs and resets in one query", Backend::OTHER, 0, 0, { { Q("SET TimeZone TO 'Europe/Paris'; SET search_path TO public; RESET search_path; SET extra_float_digits TO 1") }, SHOWS } },
    { "simple: reset query inside a transaction, rolled back", Backend::OTHER, 0, 0, { { Q("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN") }, { Q("SELECT pg_advisory_unlock_all(); RESET ALL") }, { Q("SHOW TimeZone") }, { Q("ROLLBACK") }, SHOWS } },
    { "simple: reset query that fails part way", Backend::OTHER, 0, 0, { { Q("SET TimeZone TO 'Europe/Paris'") }, { Q("RESET ALL; CLOSE nosuchcursor") }, SHOWS } },
    { "simple: RESET ALL then a statement that reads settings", Backend::OTHER, 2, 2, { { Q("SET TimeZone TO 'Europe/Paris'") }, { Q("RESET ALL; SELECT now()::text") }, SHOWS } },
    // ---- pipeline ----
    { "flush: SET H RESET H Sync", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), FLUSH(), C("RESET TimeZone"), FLUSH() }, SHOWS } },
    // The simple Query ends the open group; ProxySQL answers the RESET itself, and the batch that carries only the
    // group's Sync must not unset enable_seqscan inside it (the next statement does).
    { "flush: [SET enable_seqscan, Flush, Query RESET enable_seqscan]", Backend::OTHER, 0, -1, { { C("SET enable_seqscan TO off"), FLUSH(), Q("RESET enable_seqscan") }, SHOWS } },
    { "flush: RESET H SHOW Sync (must refuse)", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), FLUSH(), C("SHOW TimeZone") }, SHOWS } },
    { "BEGIN, RESET, COMMIT in one frame (psycopg 3 pipeline)", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("RESET TimeZone"), C("COMMIT") }, SHOWS } },
    { "BEGIN, RESET, ROLLBACK in one frame", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("RESET TimeZone"), C("ROLLBACK") }, SHOWS } },
    { "SAVEPOINT, RESET ALL, ROLLBACK TO in one frame", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a"), C("RESET ALL"), C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "SAVEPOINT, RESET, RELEASE, COMMIT in one frame", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a"), C("RESET TimeZone"), C("RELEASE a"), C("COMMIT") }, SHOWS } },
    { "RESET then BEGIN in one frame, later ROLLBACK (RESET is part of the txn)", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("BEGIN") }, SH, { C("ROLLBACK") }, SHOWS } },
    { "RESET then BEGIN in one frame, later COMMIT", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("BEGIN") }, SH, { C("COMMIT") }, SHOWS } },
    { "SET, COMMIT, RESET in one frame", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET TimeZone TO 'Europe/Paris'"), C("COMMIT"), C("RESET TimeZone") }, SHOWS } },
    { "RESET then a failing safe statement in the same frame", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("CLOSE nosuchcursor") }, SHOWS } },
    { "error frame between the RESET frame and the next", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone") }, { C("SELECT 1/(random()*0)::int") }, SHOWS } },
    { "error frame then RESET ALL frame", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SELECT 1/(random()*0)::int") }, { C("RESET ALL") }, SHOWS } },
    { "aborted txn, ROLLBACK TO, then RESET", Backend::OTHER, 0, 0, { { C("BEGIN"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("SELECT 1/(random()*0)::int") }, { C("ROLLBACK TO a") }, { C("RESET TimeZone") }, SH, { C("COMMIT") }, SHOWS } },
    { "BEGIN, RESET, error, COMMIT in one frame", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("RESET TimeZone"), C("CLOSE nosuch"), C("COMMIT") }, { C("ROLLBACK") }, SHOWS } },
    { "four resets of different settings in one frame", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET search_path TO public"), C("SET extra_float_digits TO 1"), C("SET enable_seqscan TO off") }, { C("RESET TimeZone"), C("RESET search_path"), C("SET extra_float_digits TO DEFAULT"), C("RESET enable_seqscan") }, SHOWS } },
    { "RESET, SET, RESET ALL, SET in one frame", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET TimeZone TO 'Asia/Kolkata'"), C("RESET ALL"), C("SET search_path TO public") }, SHOWS } },
    { "five frames back to back", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone") }, SH, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("RESET ALL") }, SH, SHOWS } },
    { "named RESET ALL prepared once, executed in later frames with SETs between", Backend::OTHER, 0, 0, { { PARSE("s_reset", "RESET ALL"), PARSE("s_set", "SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_set") }, { EXEC("s_reset") }, SH, { EXEC("s_set"), EXEC("s_reset") }, SHOWS } },
    { "named RESET executed twice in one frame (executemany)", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { PARSE("s_r1", "RESET TimeZone"), EXEC("s_r1"), EXEC("s_r1") }, SHOWS } },
    { "Describe statement of a later SELECT after the reset (must refuse)", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), PARSE("s_q", "SELECT now()"), DESCS("s_q") }, SHOWS } },
    { "RESET followed by Describe/Close of its own portal", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { CP("c9", "RESET TimeZone", 0), DESCP("c9"), CLOSEP("c9") }, SHOWS } },
    // ---- same ----
    { "same-values backend: RESET search_path then SELECT in one frame", Backend::SAME, 0, 0, { { C("SET search_path TO public") }, { C("RESET search_path"), C("SHOW search_path") }, SHOWS } },
    { "same-values backend: RESET ALL then SHOW (extra_float_digits sent at login, never a startup option)", Backend::SAME, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET ALL"), C("SHOW TimeZone") }, SHOWS } },
    { "same-values backend: RESET ALL alone", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET extra_float_digits TO 1") }, { C("RESET ALL") }, SHOWS } },
    // ---- bind ----
    { "RESET, then Bind with a text timestamptz parameter (statement prepared earlier)", Backend::OTHER, 3, 3, { { PARSE("s_ts", "SELECT $1::timestamptz::text") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), BINDV("", "s_ts", "2024-01-01 10:00"), EXECP("", 0) }, SHOWS } },
    { "RESET, then Bind with a text date parameter after RESET DateStyle", Backend::OTHER, 3, 3, { { PARSE("s_d", "SELECT $1::date::text") }, { C("SET DateStyle TO 'SQL, DMY'") }, { C("RESET DateStyle"), BINDV("", "s_d", "02/03/2024"), EXECP("", 0) }, SHOWS } },
    { "portal bound before the RESET, executed after it", Backend::OTHER, 3, 3, { { PARSE("s_n", "SELECT '2024-01-01 10:00+00'::timestamptz::text") }, { C("SET TimeZone TO 'Europe/Paris'") }, { BINDN("p1", "s_n"), C("RESET TimeZone"), EXECP("p1", 0) }, SHOWS } },
    { "suspended portal from an earlier frame, fetched after a RESET (in a txn)", Backend::OTHER, 2, 2, { { C("BEGIN"), C("SET TimeZone TO 'Europe/Paris'"), PARSE("s_g", "SELECT ('2024-01-01 10:00+00'::timestamptz + g * interval '1 hour')::text FROM generate_series(1,4) g"), BINDN("pg", "s_g"), EXECP("pg", 2) }, { C("RESET TimeZone"), EXECP("pg", 2) }, { C("COMMIT") }, SHOWS } },
    { "RESET, then Bind/Execute of the RESET statement again (safe)", Backend::OTHER, 0, 0, { { PARSE("s_rr", "RESET TimeZone") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_rr"), EXEC("s_rr") }, SHOWS } },
    { "RESET, then Close of another statement (safe)", Backend::OTHER, 0, 0, { { PARSE("s_x", "SELECT '2024-01-01 10:00+00'::timestamptz::text") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), CLOSES("s_x") }, SHOWS } },
    // ---- rollback ext ----
    { "ROLLBACK after RESET", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("ROLLBACK") }, SHOWS } },
    { "ABORT after RESET", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("ABORT") }, SHOWS } },
    { "START TRANSACTION / ROLLBACK WORK", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("START TRANSACTION") }, { C("RESET ALL") }, { C("ROLLBACK WORK") }, SHOWS } },
    { "ROLLBACK TRANSACTION in the reset frame", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("ROLLBACK TRANSACTION") }, SHOWS } },
    { "ROLLBACK AND CHAIN, then reset + ROLLBACK", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("ROLLBACK AND CHAIN") }, SH, { C("RESET TimeZone") }, SH, { C("ROLLBACK") }, SHOWS } },
    { "ABORT AND CHAIN in the reset frame", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("ABORT AND CHAIN") }, SH, { C("COMMIT") }, SHOWS } },
    { "ROLLBACK AND NO CHAIN", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("ROLLBACK AND NO CHAIN") }, SHOWS } },
    { "COMMIT AND CHAIN after reset, then ROLLBACK", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("COMMIT AND CHAIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS } },
    { "END in aborted txn", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("SELECT 1/(random()*0)::int") }, { C("END") }, SHOWS } },
    { "COMMIT AND CHAIN in aborted txn", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("SELECT 1/(random()*0)::int") }, { C("COMMIT AND CHAIN") }, SH, { C("COMMIT") }, SHOWS } },
    { "PREPARE TRANSACTION in aborted txn", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("SELECT 1/(random()*0)::int") }, { C("PREPARE TRANSACTION 'g1'") }, SHOWS } },
    { "PREPARE TRANSACTION that fails (disabled)", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("PREPARE TRANSACTION 'g1'") }, SHOWS } },
    { "COMMIT that fails (deferred unique)", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("INSERT INTO srt_du VALUES (1)") }, { C("INSERT INTO srt_du VALUES (1)") }, { C("COMMIT") }, SHOWS } },
    { "SAVEPOINT after RESET in one frame, then ROLLBACK TO", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("SAVEPOINT a") }, { C("SELECT 1") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "[RESET, BEGIN, SAVEPOINT] then ROLLBACK TO, ROLLBACK", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("BEGIN"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO a") }, SH, { C("ROLLBACK") }, SHOWS } },
    { "RESET ALL + SAVEPOINT, error, ROLLBACK TO SAVEPOINT, COMMIT", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET search_path TO public") }, { C("BEGIN") }, { C("RESET ALL"), C("SAVEPOINT a") }, { C("SELECT 1/(random()*0)::int") }, { C("ROLLBACK TO SAVEPOINT a") }, SHOWS, { C("COMMIT") }, SHOWS } },
    { "[BEGIN, RESET, SAVEPOINT, SET, ROLLBACK TO] one frame", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("RESET TimeZone"), C("SAVEPOINT a"), C("SET TimeZone TO 'America/New_York'"), C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "ROLLBACK TRANSACTION TO SAVEPOINT / RELEASE SAVEPOINT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone") }, { C("ROLLBACK TRANSACTION TO SAVEPOINT a") }, SH, { C("RESET TimeZone") }, { C("RELEASE SAVEPOINT a") }, { C("COMMIT") }, SHOWS } },
    { "nested savepoints, ROLLBACK TO outer", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("SAVEPOINT b") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO b") }, SH, { C("ROLLBACK TO a") }, SH, { C("RELEASE a") }, { C("COMMIT") }, SHOWS } },
    { "duplicate savepoint names, ROLLBACK TO twice", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO a") }, SH, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO a") }, SH, { C("RELEASE a") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "error in savepoint after RESET, ROLLBACK TO, COMMIT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SELECT 1/(random()*0)::int") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "RELEASE then ROLLBACK (all undone)", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone") }, { C("RELEASE a") }, { C("ROLLBACK") }, SHOWS } },
    { "ROLLBACK TO unknown savepoint (error), ROLLBACK", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone") }, { C("ROLLBACK TO nosuch") }, { C("ROLLBACK") }, SHOWS } },
    { "[BEGIN] then [RESET, COMMIT, BEGIN], ROLLBACK", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("COMMIT"), C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS } },
    { "[RESET, COMMIT AND CHAIN] then ROLLBACK", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("COMMIT AND CHAIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS } },
    { "[RESET, SAVEPOINT], later [ROLLBACK TO, SHOW] one frame", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO a"), C("SHOW TimeZone") }, { C("COMMIT") }, SHOWS } },
    { "[BEGIN] then [RESET, COMMIT, SET, CLOSE nosuch]", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("COMMIT"), C("SET TimeZone TO 'America/New_York'"), C("CLOSE nosuch") }, SHOWS } },
    { "[BEGIN] then [RESET, COMMIT, CLOSE nosuch]", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("COMMIT"), C("CLOSE nosuch") }, SHOWS } },
    { "[BEGIN] then [RESET, ROLLBACK, SET]", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET TimeZone"), C("ROLLBACK"), C("SET TimeZone TO 'America/New_York'") }, SHOWS } },
    { "SET TO DEFAULT + savepoint + ROLLBACK TO", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("SET TimeZone TO DEFAULT"), C("SAVEPOINT b") }, { C("ROLLBACK TO b") }, SH, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    // ---- rollback simple ----
    { "q: BEGIN; RESET TimeZone; ROLLBACK", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; RESET TimeZone; ROLLBACK") }, SHOWS } },
    { "q: BEGIN; RESET ALL; COMMIT", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; RESET ALL; COMMIT") }, SHOWS } },
    { "q: BEGIN; RESET; SAVEPOINT; SET; ROLLBACK TO; COMMIT", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; RESET TimeZone; SAVEPOINT a; SET TimeZone TO 'America/New_York'; ROLLBACK TO a; COMMIT") }, SHOWS } },
    { "q: BEGIN; SAVEPOINT; RESET; ROLLBACK TO; RELEASE; COMMIT", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; SAVEPOINT a; RESET TimeZone; ROLLBACK TO a; RELEASE a; COMMIT") }, SHOWS } },
    { "q: BEGIN; RESET; COMMIT; CLOSE nosuch (error after commit)", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; RESET TimeZone; COMMIT; CLOSE nosuch") }, SHOWS } },
    { "q: SET; BEGIN; RESET; CLOSE nosuch, then ROLLBACK", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("SET TimeZone TO 'America/New_York'; BEGIN; RESET TimeZone; CLOSE nosuch") }, { C("ROLLBACK") }, SHOWS } },
    { "q: RESET; BEGIN; CLOSE nosuch, then ROLLBACK", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("RESET TimeZone; BEGIN; CLOSE nosuch") }, { C("ROLLBACK") }, SHOWS } },
    { "q: BEGIN; RESET (left open), ROLLBACK", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; RESET TimeZone") }, SH, { C("ROLLBACK") }, SHOWS } },
    { "q: BEGIN; RESET (left open), COMMIT", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; RESET TimeZone") }, { C("COMMIT") }, SHOWS } },
    { "q: ROLLBACK AND CHAIN in the query", Backend::OTHER, 3, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { Q("RESET TimeZone; ROLLBACK AND CHAIN") }, SH, { C("COMMIT") }, SHOWS } },
    { "q: ROLLBACK TO unknown savepoint in aborted txn inside the query", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SELECT 1/(random()*0)::int") }, { Q("ROLLBACK TO nosuch; RESET TimeZone") }, { C("ROLLBACK") }, SHOWS } },
    // A comment between the words of a transaction statement: the tracker reads its digest, not its text. Read as
    // a plain ROLLBACK it would restore BEGIN's Paris instead of the savepoint's Kolkata.
    { "q: comment inside ROLLBACK TO in the query", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; SET TimeZone TO 'Asia/Kolkata'; SAVEPOINT a; SET TimeZone TO 'America/New_York'; ROLLBACK /* c */ TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "q: line comment inside ROLLBACK TO in the query", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; SET TimeZone TO 'Asia/Kolkata'; SAVEPOINT a; SET TimeZone TO 'America/New_York'; ROLLBACK -- c\nTO a") }, SH, { C("COMMIT") }, SHOWS } },
    // No comment: the tracker reads the statement as written. Tabs, newlines and a quoted name with a space.
    { "q: ROLLBACK TO a quoted savepoint across lines in the query", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; SET TimeZone TO 'Asia/Kolkata'; SAVEPOINT \"a b\"; SET TimeZone TO 'America/New_York'; ROLLBACK\n\tTO SAVEPOINT \"a b\"") }, SH, { C("COMMIT") }, SHOWS } },
    // "--" inside a quoted name sends the statement to the digest path; the name is still read from the text.
    { "q: savepoint name holding -- in the query", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; SET TimeZone TO 'Asia/Kolkata'; SAVEPOINT \"a--b\"; SET TimeZone TO 'America/New_York'; ROLLBACK TO \"a--b\"") }, SH, { C("COMMIT") }, SHOWS } },
    // An escaped quote in an E'' literal of a transaction statement (prepared transactions are disabled: it fails
    // and rolls the transaction back).
    { "q: PREPARE TRANSACTION E'' with an escaped quote in the query", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN; SET TimeZone TO 'America/New_York'; PREPARE TRANSACTION E'g\\'1'") }, SHOWS } },
    { "asyncpg pool reset inside BEGIN, ROLLBACK", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { Q("SELECT pg_advisory_unlock_all(); CLOSE ALL; UNLISTEN *; RESET ALL") }, { C("ROLLBACK") }, SHOWS } },
    { "q single: BEGIN / RESET / SAVEPOINT / SET / ROLLBACK TO / ROLLBACK", Backend::OTHER, 0, -1, { { Q("SET TimeZone TO 'Europe/Paris'") }, { Q("BEGIN") }, { Q("RESET TimeZone") }, { Q("SAVEPOINT a") }, { Q("SET TimeZone TO 'America/New_York'") }, { Q("ROLLBACK TO a") }, { Q("SHOW TimeZone") }, { Q("ROLLBACK") }, SHOWS } },
    // D8 splits the query as PostgreSQL does (statement counts from PostgreSQL 16, psql -c).
    { "q split: a backslash before a quote ends a literal (standard_conforming_strings on)", Backend::OTHER, 0, -1, { { Q("SET search_path TO app; SELECT 'C:\\'; SET search_path TO other") }, SHOWS } },
    { "q split: a backslash escapes a quote with standard_conforming_strings off", Backend::OTHER, 0, -1, { { C("SET standard_conforming_strings TO off") }, { Q("SET search_path TO app; SELECT 'C:\\'; SET search_path TO other'") }, SHOWS } },
    { "q split: a backslash escapes a quote inside E''", Backend::OTHER, 0, -1, { { Q("SET search_path TO app; SELECT E'C:\\''; SET search_path TO other") }, SHOWS } },
    { "q split: a BEGIN ATOMIC body is part of CREATE FUNCTION", Backend::OTHER, 0, -1, { { Q("BEGIN; SET search_path TO app; CREATE FUNCTION public.srt_f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END; ROLLBACK") }, SHOWS } },
    { "q split: a dollar-quote tag with a non-ASCII letter", Backend::OTHER, 0, -1, { { Q("SET search_path TO app; SELECT $\xc3\xa9$;$\xc3\xa9$; SET search_path TO other") }, SHOWS } },
    { "q split: an E'' literal continued past a -- comment", Backend::OTHER, 0, -1, { { Q("SET TimeZone TO 'Europe/Paris'; SELECT E'a' -- c\n'b\\'; RESET TimeZone; SELECT '; SET search_path TO other; SELECT 1") }, SHOWS } },
    { "same-values backend: q split: an E'' literal continued past a -- comment", Backend::SAME, 0, -1, { { Q("SET TimeZone TO 'Europe/Paris'; SELECT E'a' -- c\n'b\\'; RESET TimeZone; SELECT '; SET search_path TO other; SELECT 1") }, SHOWS } },
    // The digest reads '..' as PostgreSQL does (standard_conforming_strings on): 'C:\' ends at its quote.
    { "q backslash: SET search_path TO 'C:\\'; SELECT 42 tracks the SET", Backend::OTHER, 0, -1, { { Q("SET search_path TO 'C:\\'; SELECT 42") }, SHOWS } },
    { "q backslash: ARRAY['C:\\'] does not hide the SET after it", Backend::OTHER, 0, -1, { { Q("SET search_path TO app; SELECT ARRAY['C:\\']; SET search_path TO other") }, SHOWS } },
    { "q backslash: a RESET after 'C:\\' past the digest limit", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { Q("SELECT '" + std::string(65100, 'x') + "', 'C:\\'; RESET TimeZone") }, SHOWS } },
    { "q backslash: standard_conforming_strings off, 'a\\'b' does not hide the RESET after it", Backend::OTHER, 0, -1, { { C("SET standard_conforming_strings TO off") }, { C("SET TimeZone TO 'Europe/Paris'") }, { Q("SELECT 'a\\'b'; RESET TimeZone") }, SHOWS } },
    { "q backslash: failed transaction, PREPARE TRANSACTION 'C:\\'; SET", Backend::OTHER, 0, -1, aborted_then({ { Q("PREPARE TRANSACTION 'C:\\'; SET TimeZone TO 'Asia/Shanghai'") }, SHOWS }) },
    // COMMIT or ROLLBACK with no transaction in progress (PostgreSQL warns): the query's implicit transaction.
    { "q: SELECT 1; COMMIT without BEGIN", Backend::OTHER, 0, -1, { { Q("SELECT 1; COMMIT") }, SHOWS } },
    { "q: SET; COMMIT without BEGIN keeps the SET", Backend::OTHER, 0, -1, { { Q("SET TimeZone TO 'Europe/Paris'; COMMIT") }, SHOWS } },
    { "q: SET; ROLLBACK without BEGIN undoes the SET", Backend::OTHER, 0, -1, { { Q("SET TimeZone TO 'Europe/Paris'; ROLLBACK") }, SHOWS } },
    // DEFAULT inside a DateStyle list is a value the backend reads as its own start value (final review I4).
    { "DateStyle: SET = 'DEFAULT' on another client's backend", Backend::OTHER, 0, 0, { { C("SET DateStyle TO 'German'") }, { C("SET DateStyle = 'DEFAULT'") }, SHOWS } },
    { "DateStyle: SET = 'DEFAULT', then a reader in the same frame (strict rule)", Backend::OTHER, 2, 2, { { C("SET DateStyle TO 'German'") }, { C("SET DateStyle = 'DEFAULT'"), C("SELECT now()::date::text") }, SHOWS } },
    { "same-values backend: DateStyle: SET = 'DEFAULT', then a reader in the same frame", Backend::SAME, 0, 0, { { C("SET DateStyle TO 'German'") }, { C("SET DateStyle = 'DEFAULT'"), C("SELECT now()::date::text") }, SHOWS } },
    // ================= Appendix B: extra patterns =================
    // ---- extras, backend opened by another client ----
    { "B7 stack: duplicate names, ROLLBACK TO twice, RELEASE, outer", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO a") }, SH, { C("ROLLBACK TO a") }, SH, { C("RELEASE a") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    // Separate frames, one statement each: the client copy after a failed COMMIT (D4) and D6's savepoint stack.
    { "COMMIT that fails (deferred unique), SET in txn, no RESET", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'America/New_York'") }, { C("BEGIN") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("INSERT INTO srt_du VALUES (1)") }, { C("INSERT INTO srt_du VALUES (1)") }, { C("COMMIT") }, SHOWS } },
    { "D6 frames: duplicate names, ROLLBACK TO twice, RELEASE, outer", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO a") }, SH, { C("ROLLBACK TO a") }, SH, { C("RELEASE a") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "D6 frames: abort after ROLLBACK TO, abort again, ROLLBACK TO", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("SELECT 1/(random()*0)::int") }, { C("ROLLBACK TO a") }, SH, { C("SET TimeZone TO 'UTC'") }, { C("SELECT 1/(random()*0)::int") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 quoted name does not match folded name", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT \"Sp\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO sp") }, { C("ROLLBACK") }, SHOWS } },
    { "B7 quoted name matches itself", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT \"Sp\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO \"Sp\"") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 unquoted names fold to lowercase", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT Sp") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO sp") }, SH, { C("COMMIT") }, SHOWS } },
    // ---- B7 edges, one statement per frame. Where the old stack goes wrong it is left holding UTC, the next
    // client's login value, so the next-client check sees the leak too.
    { "B7 ROLLBACK TO twice keeps the savepoint", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'UTC'") }, { C("ROLLBACK TO a") }, SH, { C("SET TimeZone TO 'UTC'") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    // search_path is not reported on PG 16/17: no ParameterStatus can hide or show the stack.
    { "B7 ROLLBACK TO twice keeps the savepoint, search_path", Backend::OTHER, 0, 0, { { C("SET search_path TO public") }, { C("BEGIN") }, { C("SAVEPOINT a") }, { C("SET search_path TO \"$user\", public") }, { C("ROLLBACK TO a") }, { C("SET search_path TO \"$user\", public") }, { C("ROLLBACK TO a") }, { C("COMMIT") }, SHOWS } },
    { "B7 reused name: ROLLBACK TO uses the newest", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 reused name: RELEASE the newest, ROLLBACK TO the older", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("RELEASE a") }, SH, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 quoted \"A\" and unquoted a are two savepoints", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SAVEPOINT \"A\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 doubled quote inside a quoted name", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SAVEPOINT \"x\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT \"x\"\"y\"") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO \"x\"\"y\"") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 names past comments, SAVEPOINT as a name", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT /* c */ savepoint") }, { C("SET TimeZone TO 'America/New_York'") }, { C("/* lead */ SAVEPOINT -- c\n b") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK /* x */ TO -- y\n b") }, SH, { C("ROLLBACK TO savepoint") }, SH, { C("RELEASE SAVEPOINT savepoint") }, { C("COMMIT") }, SHOWS } },
    { "B7 names with digits", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT sp1") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT sp2") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO sp2") }, SH, { C("ROLLBACK TO sp1") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 no space before a quoted name", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SAVEPOINT\"a\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT\"b\"") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO\"b\"") }, SH, { C("RELEASE\"b\"") }, { C("COMMIT") }, SHOWS } },
    { "B7 U&\"a\\0062\" is the name ab", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT U&\"a\\0062\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO ab") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 U&\"a!0062\" UESCAPE '!' is the name ab", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT ab") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO U&\"a!0062\" UESCAPE '!'") }, SH, { C("COMMIT") }, SHOWS } },
    { "B7 U&\"c\" is the name c", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT U&\"c\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT c") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO U&\"c\"") }, SH, { C("COMMIT") }, SHOWS } },
    // PostgreSQL cuts both names to the same 63 bytes, so the second is a reuse of the first.
    { "B7 names over 63 bytes are cut", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT " + std::string(63, 'x') + "1") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT " + std::string(63, 'x') + "2") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO " + std::string(63, 'x') + "1") }, SH, { C("COMMIT") }, SHOWS } },
    // One frame (native: per-statement settling; simple variant: one multi-statement Query).
    { "B7 one frame: ROLLBACK TO twice", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a"), C("SET TimeZone TO 'UTC'"), C("ROLLBACK TO a"), C("SET TimeZone TO 'UTC'"), C("ROLLBACK TO a"), C("SHOW TimeZone") }, { C("COMMIT") }, SHOWS } },
    // A prepared statement run twice: its text is the statement's, not the frame's.
    { "B7 prepared ROLLBACK TO run twice", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'UTC'") }, { PARSE("srt_rt", "ROLLBACK TO a"), EXEC("srt_rt") }, SH, { C("SET TimeZone TO 'UTC'") }, { EXEC("srt_rt") }, SH, { C("COMMIT") }, SHOWS } },
    { "B5 COMMIT after error, search_path", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET search_path TO public") }, { C("SELECT 1/(random()*0)::int") }, { C("COMMIT") }, SHOWS } },
    { "B5 END after error", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SELECT 1/(random()*0)::int") }, { C("END") }, SHOWS } },
    { "B5 COMMIT AND CHAIN after error", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SELECT 1/(random()*0)::int") }, { C("COMMIT AND CHAIN") }, SH, { C("COMMIT") }, SHOWS } },
    // ---- B5: every spelling of a transaction end in an aborted transaction ----
    // The COMMIT kind: PostgreSQL answers ROLLBACK (AND CHAIN opens the next transaction at the values of BEGIN).
    { "B5 aborted: COMMIT WORK", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT WORK") }, SHOWS }) },
    { "B5 aborted: COMMIT TRANSACTION", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT TRANSACTION") }, SHOWS }) },
    { "B5 aborted: END WORK", Backend::OTHER, 0, 0, aborted_then({ { C("END WORK") }, SHOWS }) },
    { "B5 aborted: END TRANSACTION", Backend::OTHER, 0, 0, aborted_then({ { C("END TRANSACTION") }, SHOWS }) },
    { "B5 aborted: COMMIT AND NO CHAIN", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT AND NO CHAIN") }, SHOWS }) },
    { "B5 aborted: END AND NO CHAIN", Backend::OTHER, 0, 0, aborted_then({ { C("END AND NO CHAIN") }, SHOWS }) },
    { "B5 aborted: END AND CHAIN, then SET and ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("END AND CHAIN") }, SH, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK") }, SHOWS }) },
    { "B5 aborted: COMMIT WORK AND CHAIN, then SET and COMMIT", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT WORK AND CHAIN") }, SH, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted: COMMIT AND CHAIN, then SET and ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT AND CHAIN") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK") }, SHOWS }) },
    { "same-values backend: B5 aborted: COMMIT WORK", Backend::SAME, 0, 0, aborted_then({ { C("COMMIT WORK") }, SHOWS }) },
    // The ROLLBACK kind.
    { "B5 aborted: ABORT", Backend::OTHER, 0, 0, aborted_then({ { C("ABORT") }, SHOWS }) },
    { "B5 aborted: ABORT WORK", Backend::OTHER, 0, 0, aborted_then({ { C("ABORT WORK") }, SHOWS }) },
    { "B5 aborted: ROLLBACK WORK", Backend::OTHER, 0, 0, aborted_then({ { C("ROLLBACK WORK") }, SHOWS }) },
    { "B5 aborted: ROLLBACK TRANSACTION", Backend::OTHER, 0, 0, aborted_then({ { C("ROLLBACK TRANSACTION") }, SHOWS }) },
    { "B5 aborted: ROLLBACK AND NO CHAIN", Backend::OTHER, 0, 0, aborted_then({ { C("ROLLBACK AND NO CHAIN") }, SHOWS }) },
    { "B5 aborted: ROLLBACK AND CHAIN, then SET and COMMIT", Backend::OTHER, 0, 0, aborted_then({ { C("ROLLBACK AND CHAIN") }, SH, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted: ABORT AND CHAIN, then SET and ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("ABORT AND CHAIN") }, SH, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK") }, SHOWS }) },
    { "same-values backend: B5 aborted: ABORT AND CHAIN, then SET and ROLLBACK", Backend::SAME, 0, 0, aborted_then({ { C("ABORT AND CHAIN") }, SH, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK") }, SHOWS }) },
    // Spellings: case, comments, semicolon.
    { "B5 aborted: commit /* c */", Backend::OTHER, 0, 0, aborted_then({ { C("commit /* c */") }, SHOWS }) },
    { "B5 aborted: /* lead */ End Transaction;", Backend::OTHER, 0, 0, aborted_then({ { C("/* lead */ End Transaction;") }, SHOWS }) },
    { "B5 aborted: COMMIT -- c (line comment)", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT -- c\n") }, SHOWS }) },
    { "B5 aborted: rollback/*c*/work", Backend::OTHER, 0, 0, aborted_then({ { C("rollback/*c*/work") }, SHOWS }) },
    // Savepoints: the abort puts back the savepoint's values; a COMMIT still ends it all as ROLLBACK.
    { "B5 aborted in savepoint: COMMIT gives the values of BEGIN", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("COMMIT") }, SHOWS }) },
    { "B5 aborted in savepoint: ROLLBACK gives the values of BEGIN", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("ROLLBACK") }, SHOWS }) },
    { "B5 aborted in savepoint: ROLLBACK WORK TO SAVEPOINT, COMMIT", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("ROLLBACK WORK TO SAVEPOINT a") }, SH, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted in savepoint: ROLLBACK TRANSACTION TO a, COMMIT", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("ROLLBACK TRANSACTION TO a") }, SH, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted in nested savepoints: COMMIT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Tokyo'") }, { C("SAVEPOINT b") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C(EXT_ERROR) }, { C("COMMIT") }, SHOWS } },
    { "B5 aborted after RELEASE: COMMIT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Tokyo'") }, { C("RELEASE a") }, { C(EXT_ERROR) }, { C("COMMIT") }, SHOWS } },
    { "B5 aborted, ROLLBACK TO, aborted again: COMMIT", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("ROLLBACK TO a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C(EXT_ERROR) }, { C("COMMIT") }, SHOWS }) },
    // Statements PostgreSQL refuses in an aborted transaction (25P02 / 3B001): nothing changes, it stays aborted.
    { "B5 aborted: RELEASE refused, ROLLBACK TO, COMMIT", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("RELEASE a") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted: SAVEPOINT refused, ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("SAVEPOINT b") }, { C("ROLLBACK TO b") }, { C("ROLLBACK") }, SHOWS }) },
    { "B5 aborted: ROLLBACK TO unknown savepoint, COMMIT", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("ROLLBACK TO nosuch") }, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted: BEGIN refused, COMMIT", Backend::OTHER, 0, 0, aborted_then({ { C("BEGIN") }, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted: SET refused, COMMIT", Backend::OTHER, 0, 0, aborted_then({ { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted: COMMIT PREPARED refused, ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT PREPARED 'srt_nosuch'") }, { C("ROLLBACK") }, SHOWS }) },
    // The end in the same frame as the error: PostgreSQL skips it, the transaction stays aborted.
    { "B5 [SET, error, COMMIT] in one frame, then COMMIT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'"), C(EXT_ERROR), C("COMMIT") }, { C("COMMIT") }, SHOWS } },
    { "B5 [error, ROLLBACK] in one frame, then ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C(EXT_ERROR), C("ROLLBACK") }, { C("ROLLBACK") }, SHOWS }) },
    { "B5 [error] then [COMMIT, SET] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT"), C("SET TimeZone TO 'Asia/Kolkata'") }, SHOWS }) },
    // A setting changed after the end, in the same frame or Query: it runs outside the failed transaction and stays.
    { "B5 aborted: [ROLLBACK, SET] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("ROLLBACK"), C("SET TimeZone TO 'Asia/Kolkata'") }, SHOWS }) },
    { "same-values backend: B5 aborted: [ROLLBACK, SET] in one frame", Backend::SAME, 0, 0, aborted_then({ { C("ROLLBACK"), C("SET TimeZone TO 'Asia/Kolkata'") }, SHOWS }) },
    { "B5 aborted: [ABORT, SET search_path] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("ABORT"), C("SET search_path TO public") }, SHOWS }) },
    { "B5 aborted: [COMMIT, RESET TimeZone] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT"), C("RESET TimeZone") }, SHOWS }) },
    { "B5 aborted: [COMMIT, RESET ALL] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT"), C("RESET ALL") }, SHOWS }) },
    { "B5 aborted: [COMMIT AND CHAIN, SET] in one frame, then ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT AND CHAIN"), C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK") }, SHOWS }) },
    { "B5 aborted in savepoint: [ROLLBACK TO a, SET] in one frame, then COMMIT", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("ROLLBACK TO a"), C("SET TimeZone TO 'Asia/Kolkata'") }, { C("COMMIT") }, SHOWS }) },
    // Several SETs after the end, in the same frame or Query.
    { "B5 aborted: [ROLLBACK, SET, SET] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("ROLLBACK"), C("SET TimeZone TO 'Asia/Kolkata'"), C("SET search_path TO public") }, SHOWS }) },
    { "same-values backend: B5 aborted: [ROLLBACK, SET, SET] in one frame", Backend::SAME, 0, 0, aborted_then({ { C("ROLLBACK"), C("SET TimeZone TO 'Asia/Kolkata'"), C("SET search_path TO public") }, SHOWS }) },
    { "B5 aborted: [COMMIT, SET critical x2, SET non-critical] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT"), C("SET TimeZone TO 'Asia/Kolkata'"), C("SET DateStyle TO 'SQL, DMY'"), C("SET enable_seqscan TO off") }, SHOWS }) },
    { "B5 aborted: [COMMIT, SET TimeZone twice] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT"), C("SET TimeZone TO 'Asia/Kolkata'"), C("SET TimeZone TO 'Asia/Tokyo'") }, SHOWS }) },
    { "B5 aborted: [COMMIT, SET, RESET] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT"), C("SET search_path TO public"), C("RESET TimeZone") }, SHOWS }) },
    { "B5 aborted: [COMMIT, SET, error, SET] in one frame", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT"), C("SET TimeZone TO 'Asia/Kolkata'"), C(EXT_ERROR), C("SET search_path TO public") }, SHOWS }) },
    { "B5 aborted: [ROLLBACK, SET, BEGIN, SET] in one frame, then ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("ROLLBACK"), C("SET TimeZone TO 'Asia/Kolkata'"), C("BEGIN"), C("SET search_path TO public") }, { C("ROLLBACK") }, SHOWS }) },
    { "B5 aborted: [COMMIT AND CHAIN, SET, SET] in one frame, then ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT AND CHAIN"), C("SET TimeZone TO 'Asia/Kolkata'"), C("SET search_path TO public") }, { C("ROLLBACK") }, SHOWS }) },
    { "B5 aborted: [COMMIT AND CHAIN, SET, SET] in one frame, then COMMIT", Backend::OTHER, 0, 0, aborted_then({ { C("COMMIT AND CHAIN"), C("SET TimeZone TO 'Asia/Kolkata'"), C("SET search_path TO public") }, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted in savepoint: [ROLLBACK TO a, SET, SET] in one frame, then COMMIT", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("ROLLBACK TO a"), C("SET TimeZone TO 'Asia/Kolkata'"), C("SET search_path TO public") }, { C("COMMIT") }, SHOWS }) },
    { "B5 aborted in savepoint: [ROLLBACK TO a, SET, SET] in one frame, then ROLLBACK", Backend::OTHER, 0, 0, aborted_in_savepoint_then({ { C("ROLLBACK TO a"), C("SET TimeZone TO 'Asia/Kolkata'"), C("SET search_path TO public") }, { C("ROLLBACK") }, SHOWS }) },
    // Several SETs with no end first: PostgreSQL refuses the first and skips the rest.
    { "B5 aborted: [SET, SET] refused, then ROLLBACK", Backend::OTHER, 0, 0, aborted_then({ { C("SET TimeZone TO 'Asia/Kolkata'"), C("SET search_path TO public") }, { C("ROLLBACK") }, SHOWS }) },
    { "B5 aborted: [SET, SET] refused, then COMMIT", Backend::OTHER, 0, 0, aborted_then({ { C("SET TimeZone TO 'Asia/Kolkata'"), C("SET search_path TO public") }, { C("COMMIT") }, SHOWS }) },
    { "B6 [SET, error]", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SELECT 1/(random()*0)::int") }, SHOWS } },
    { "B6 [BEGIN, SET, error] then COMMIT", Backend::OTHER, 0, 0, { { C("BEGIN"), C("SET TimeZone TO 'Europe/Paris'"), C("SELECT 1/(random()*0)::int") }, { C("COMMIT") }, SHOWS } },
    { "B6 [SET a, BEGIN, COMMIT, SET b, error]", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("BEGIN"), C("COMMIT"), C("SET TimeZone TO 'America/New_York'"), C("SELECT 1/(random()*0)::int") }, SHOWS } },
    { "B6 [RESET, error]", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SELECT 1/(random()*0)::int") }, SHOWS } },
    // ---- B6: what the frame's implicit transaction undoes, and what it keeps ----
    { "B6 [SET critical x3, SET non-critical, error]", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET search_path TO public"), C("SET DateStyle TO 'German'"), C("SET enable_seqscan TO off"), C(EXT_ERROR) }, SHOWS } },
    { "same-values backend: B6 [SET critical x3, SET non-critical, error]", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET search_path TO public"), C("SET DateStyle TO 'German'"), C("SET enable_seqscan TO off"), C(EXT_ERROR) }, SHOWS } },
    { "B6 [SET a login option, error]", Backend::OTHER, 0, 0, { { C("SET extra_float_digits TO 1"), C(EXT_ERROR) }, SHOWS } },
    { "B6 [SET client_encoding, error]", Backend::OTHER, 0, 0, { { C("SET client_encoding TO 'LATIN1'"), C(EXT_ERROR) }, SHOWS } },
    { "B6 [SET TimeZone twice, error]", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET TimeZone TO 'America/New_York'"), C(EXT_ERROR) }, SHOWS } },
    { "B6 [SET a, error, SET b]: b is skipped", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C(EXT_ERROR), C("SET search_path TO public") }, SHOWS } },
    { "B6 [error, SET]: the SET never runs", Backend::OTHER, 0, 0, { { C(EXT_ERROR), C("SET TimeZone TO 'Europe/Paris'") }, SHOWS } },
    { "B6 [SET, ok] then [error]: the committed SET stays", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SELECT 1") }, { C(EXT_ERROR) }, SHOWS } },
    // The snapshot must not outlive its frame: a later transaction starts from the frame's outcome.
    { "B6 [SET, ok], then BEGIN, SET, ROLLBACK", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SELECT 1") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS } },
    { "B6 [SET, error], then BEGIN, SET, ROLLBACK", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C(EXT_ERROR) }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS } },
    // ROLLBACK or COMMIT with no BEGIN ends the frame's implicit transaction (PostgreSQL warns).
    { "B6 [SET, ROLLBACK] with no BEGIN undoes the SET", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("ROLLBACK") }, SHOWS } },
    { "B6 [SET, COMMIT] with no BEGIN keeps the SET", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("COMMIT") }, SHOWS } },
    { "B6 [SET a, ROLLBACK, SET b, error]", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("ROLLBACK"), C("SET search_path TO public"), C(EXT_ERROR) }, SHOWS } },
    // A BEGIN after the SET makes the SET part of the explicit transaction.
    { "B6 [SET, BEGIN] then [error] then ROLLBACK", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("BEGIN") }, { C(EXT_ERROR) }, { C("ROLLBACK") }, SHOWS } },
    { "B6 [SET, BEGIN] then COMMIT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("BEGIN") }, { C("COMMIT") }, SHOWS } },
    { "B6 [BEGIN, SET a, COMMIT, SET b, error]", Backend::OTHER, 0, 0, { { C("BEGIN"), C("SET TimeZone TO 'Europe/Paris'"), C("COMMIT"), C("SET TimeZone TO 'America/New_York'"), C(EXT_ERROR) }, SHOWS } },
    // Where the frame fails: at Parse, at Bind, or at its implicit commit (a deferred constraint, at Sync).
    { "B6 [SET, Parse error]", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SELEC 1") }, SHOWS } },
    { "B6 [SET, Bind error] (named portal)", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'"), PARSE("s_b6", "SELECT $1::int"), BINDV("p_b6", "s_b6", "abc"), EXECP("p_b6", 0) }, SHOWS } },
    { "B6 [SET, deferred constraint fails at the frame's commit]", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("INSERT INTO srt_du VALUES (1), (1)") }, SHOWS } },
    // A frame the client splits with Flush is still one implicit transaction.
    { "B6 [SET, Flush, error]", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'"), FLUSH(), C(EXT_ERROR) }, SHOWS } },
    { "B6 [SET, Flush, error, Flush]: the error ends a Flush segment, Sync comes after", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'"), FLUSH(), C(EXT_ERROR), FLUSH() }, SHOWS } },
    { "same-values backend: B6 [SET, Flush, error, Flush]", Backend::SAME, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'"), FLUSH(), C(EXT_ERROR), FLUSH() }, SHOWS } },
    // A named SET prepared earlier, executed in a failing frame, then alone.
    { "B6 named SET in a failing frame, then alone", Backend::OTHER, 0, -1, { { PARSE("s_b6set", "SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_b6set"), C(EXT_ERROR) }, SH, { EXEC("s_b6set") }, SHOWS } },
    // A reset form undone by the frame's error (not refused where the start values are the client's).
    { "same-values backend: B6 [RESET, error]", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C(EXT_ERROR) }, SHOWS } },
    // A refused frame is rolled back on the backend: a SET earlier in it is undone on both copies.
    { "B6 [SET, RESET, reader] refused: the SET before the reset is undone", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET search_path TO public"), C("RESET TimeZone"), C("SELECT 1") }, SHOWS } },
    { "B8 bogus TimeZone", Backend::OTHER, 0, -1, { { C("SET TimeZone TO 'Bogus/Zone'") }, SHOWS } },
    // B8 edges. A DateStyle with only an order or only a format keeps the other part from the DateStyle the
    // backend holds: after a reset in the same frame that is the backend's start value, not the client's.
    // Extended mode refuses a value SET after such a reset (strict rule); the simple variant (one Query) runs it,
    // and the next statement's sync gives the backend the client's value.
    { "B8 edge: [RESET DateStyle, SET DateStyle TO 'YMD']", Backend::OTHER, 1, 0, { { C("RESET DateStyle"), C("SET DateStyle TO 'YMD'") }, SHOWS } },
    { "B8 edge: [RESET DateStyle, SET DateStyle TO 'Postgres']", Backend::OTHER, 1, 0, { { C("RESET DateStyle"), C("SET DateStyle TO 'Postgres'") }, SHOWS } },
    { "B8 edge: [SET DateStyle = 'DEFAULT', SET DateStyle TO 'YMD']", Backend::OTHER, 1, 0, { { C("SET DateStyle = 'DEFAULT'"), C("SET DateStyle TO 'YMD'") }, SHOWS } },
    { "B8 edge: [RESET ALL, SET DateStyle TO 'YMD']", Backend::OTHER, 1, 0, { { C("RESET ALL"), C("SET DateStyle TO 'YMD'") }, SHOWS } },
    { "B8 edge: [RESET DateStyle, SET DateStyle TO a whole value]", Backend::OTHER, 1, 0, { { C("RESET DateStyle"), C("SET DateStyle TO 'ISO, YMD'") }, SHOWS } },
    { "B8 edge: [SET DateStyle TO 'SQL', RESET DateStyle, SET DateStyle TO 'YMD']", Backend::OTHER, 1, 0, { { C("SET DateStyle TO 'SQL'"), C("RESET DateStyle"), C("SET DateStyle TO 'YMD'") }, SHOWS } },
    { "same-values backend: B8 edge: [RESET DateStyle, SET DateStyle TO 'YMD']", Backend::SAME, 0, 0, { { C("RESET DateStyle"), C("SET DateStyle TO 'YMD'") }, SHOWS } },
    // Each SET reads the setting the one before it left (the simple variant is one Query).
    { "B8 edge: [SET DateStyle TO 'SQL', SET DateStyle TO 'YMD']", Backend::OTHER, 0, 0, { { C("SET DateStyle TO 'SQL'"), C("SET DateStyle TO 'YMD'") }, SHOWS } },
    { "B8 edge: [SET DateStyle TO 'SQL', SET DateStyle TO 'YMD', SET DateStyle TO 'Postgres']", Backend::OTHER, 0, 0, { { C("SET DateStyle TO 'SQL'"), C("SET DateStyle TO 'YMD'"), C("SET DateStyle TO 'Postgres'") }, SHOWS } },
    { "B8 edge: [SET TimeZone, SET TimeZone back to the login value]", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SET TimeZone TO 'UTC'") }, SHOWS } },
    // A transaction statement can undo a DateStyle the statements before it set: a partial DateStyle after it is
    // not filled from the value it undid. The single SET 'YMD' after it reads what ProxySQL recorded. Their simple
    // variants lock (D8 cannot know the undone value): scenario_datestyle_after_txn_locks() runs them.
    { "B8 txn: in a txn [SET DateStyle TO 'Postgres', ROLLBACK, SET DateStyle TO 'DMY']", Backend::OTHER, 0, -1, { { C("BEGIN") }, { C("SET DateStyle TO 'Postgres'"), C("ROLLBACK"), C("SET DateStyle TO 'DMY'") }, { C("SET DateStyle TO 'YMD'") }, SHOWS } },
    { "B8 txn: SET DateStyle in a txn, then [ROLLBACK, SET DateStyle TO 'DMY']", Backend::OTHER, 0, -1, { { C("BEGIN") }, { C("SET DateStyle TO 'Postgres'") }, { C("ROLLBACK"), C("SET DateStyle TO 'DMY'") }, { C("SET DateStyle TO 'YMD'") }, SHOWS } },
    { "B8 txn: [SAVEPOINT a, SET DateStyle TO 'Postgres', ROLLBACK TO a, SET DateStyle TO 'DMY']", Backend::OTHER, 0, -1, { { C("BEGIN") }, { C("SAVEPOINT a"), C("SET DateStyle TO 'Postgres'"), C("ROLLBACK TO a"), C("SET DateStyle TO 'DMY'") }, { C("COMMIT") }, { C("SET DateStyle TO 'YMD'") }, SHOWS } },
    // DEFAULT reads the login value, not the one the ROLLBACK undid: its simple variant is tracked, no lock.
    { "B8 edge: in a txn [SET DateStyle TO 'Postgres', ROLLBACK, SET DateStyle TO 'DEFAULT']", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET DateStyle TO 'Postgres'"), C("ROLLBACK"), C("SET DateStyle TO 'DEFAULT'") }, { C("SET DateStyle TO 'YMD'") }, SHOWS } },
    { "B8 edge: IntervalStyle in upper case", Backend::OTHER, 0, 0, { { C("SET IntervalStyle TO 'ISO_8601'") }, SHOWS } },
    { "B9 ROLLBACK restores and reports", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS } },
    { "B9 ROLLBACK TO restores and reports", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    // One ROLLBACK undoes two settings, changed in either order. ParameterStatus is compared without its order:
    // PostgreSQL reports in the order the settings changed, ProxySQL in a fixed one, and neither order is defined.
    { "B9 ROLLBACK restores two settings (TimeZone, then DateStyle)", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SET DateStyle TO 'SQL, DMY'") }, { C("ROLLBACK") }, SHOWS } },
    { "B9 ROLLBACK restores two settings (DateStyle, then TimeZone)", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET DateStyle TO 'SQL, DMY'") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS } },
    // pgJDBC reads standard_conforming_strings from ParameterStatus alone.
    { "B9 ROLLBACK restores standard_conforming_strings", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET standard_conforming_strings TO off") }, { C("ROLLBACK") }, SHOWS } },
    { "B9 ROLLBACK restores client_encoding", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET client_encoding TO 'LATIN2'") }, { C("ROLLBACK") }, SHOWS } },
    // The value the client was last told is back in place: PostgreSQL reports nothing.
    { "B9 ROLLBACK after a SET to the same value reports nothing", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("ROLLBACK") }, SHOWS } },
    { "B9 ROLLBACK after a SET away and back reports nothing", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("ROLLBACK") }, SHOWS } },
    { "B2 [SET, RESET, SHOW] non-critical", Backend::OTHER, 0, 0, { { C("SET enable_seqscan TO off"), C("RESET enable_seqscan"), C("SHOW enable_seqscan") }, { C("SELECT 1") }, SHOWS } },
    { "B2 inside BEGIN", Backend::OTHER, 0, 0, { { C("BEGIN"), C("SET enable_seqscan TO off"), C("RESET enable_seqscan"), C("SHOW enable_seqscan") }, { C("COMMIT") }, SHOWS } },
    // One statement per frame: the simple variant is then one Query per statement, not a multi-statement Query.
    { "B2 one statement per frame", Backend::OTHER, 0, 0, { { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C("SHOW enable_seqscan") }, SHOWS } },
    { "B2 one statement per frame, inside BEGIN", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C("SHOW enable_seqscan") }, { C("COMMIT") }, SHOWS } },
    { "encoding: RESET ALL then SET with a backslash", Backend::OTHER, 1, 0, { { C("RESET ALL"), C("SET search_path TO 'x\\y'") }, SHOWS } },
    { "encoding: RESET ALL then SET with a non-ASCII value", Backend::OTHER, 1, 0, { { C("RESET ALL"), C("SET search_path TO 'schéma'") }, SHOWS } },
    { "follower: SET search_path TO 'x'", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET search_path TO 'x'") }, SHOWS } },
    { "follower: SET work_mem TO '1MB'", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET work_mem TO '1MB'") }, SHOWS } },
    { "follower: SET ROLE NONE", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET ROLE NONE") }, SHOWS } },
    { "follower: SET SESSION AUTHORIZATION DEFAULT", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET SESSION AUTHORIZATION DEFAULT") }, SHOWS } },
    { "follower: CLOSE ALL", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("CLOSE ALL") }, SHOWS } },
    { "follower: UNLISTEN *", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("UNLISTEN *") }, SHOWS } },
    { "follower: DISCARD PLANS", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("DISCARD PLANS") }, SHOWS } },
    { "follower: DISCARD SEQUENCES", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("DISCARD SEQUENCES") }, SHOWS } },
    { "follower: DEALLOCATE ALL", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("DEALLOCATE ALL") }, SHOWS } },
    { "follower: SELECT pg_advisory_unlock_all()", Backend::OTHER, 2, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SELECT pg_advisory_unlock_all()") }, SHOWS } },
    { "follower: BEGIN", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("BEGIN") }, SHOWS } },
    { "follower: START TRANSACTION", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("START TRANSACTION") }, SHOWS } },
    { "follower: COMMIT", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("COMMIT") }, SHOWS } },
    { "follower: END", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("END") }, SHOWS } },
    { "follower: ROLLBACK", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("ROLLBACK") }, SHOWS } },
    { "follower: ABORT", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("ABORT") }, SHOWS } },
    { "follower: LISTEN srt_ch", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("LISTEN srt_ch") }, SHOWS } },
    { "follower: NOTIFY srt_ch", Backend::OTHER, 2, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("NOTIFY srt_ch") }, SHOWS } },
    { "follower: SELECT 1", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SELECT 1") }, SHOWS } },
    { "follower: SHOW TimeZone", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SHOW TimeZone") }, SHOWS } },
    { "follower: DISCARD ALL", Backend::OTHER, 2, 2, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("DISCARD ALL") }, SHOWS } },
    { "follower: RESET search_path", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("RESET search_path") }, SHOWS } },
    { "follower: RESET ALL", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("RESET ALL") }, SHOWS } },
    { "follower: SET search_path TO DEFAULT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET search_path TO DEFAULT") }, SHOWS } },
    { "follower: SET TIME ZONE LOCAL", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET TIME ZONE LOCAL") }, SHOWS } },
    { "follower: SET TIME ZONE DEFAULT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET TIME ZONE DEFAULT") }, SHOWS } },
    { "follower: RESET TIME ZONE", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("RESET TIME ZONE") }, SHOWS } },
    { "follower: SET NAMES DEFAULT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET NAMES DEFAULT") }, SHOWS } },
    { "follower: SET DateStyle = DEFAULT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET DateStyle = DEFAULT") }, SHOWS } },
    { "follower in txn: SET LOCAL TimeZone TO 'UTC'", Backend::OTHER, 3, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("SET LOCAL TimeZone TO 'UTC'") }, { C("ROLLBACK") }, SHOWS } },
    { "follower in txn: SAVEPOINT b", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("SAVEPOINT b") }, { C("ROLLBACK") }, SHOWS } },
    { "follower in txn: RELEASE a", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("RELEASE a") }, { C("ROLLBACK") }, SHOWS } },
    { "follower in txn: ROLLBACK TO a", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("ROLLBACK TO a") }, { C("ROLLBACK") }, SHOWS } },
    { "follower in txn: COMMIT AND CHAIN", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("COMMIT AND CHAIN") }, { C("ROLLBACK") }, SHOWS } },
    { "follower in txn: ROLLBACK AND CHAIN", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("ROLLBACK AND CHAIN") }, { C("ROLLBACK") }, SHOWS } },
    { "follower in txn: PREPARE TRANSACTION 'srt_g'", Backend::OTHER, 3, 3, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("PREPARE TRANSACTION 'srt_g'") }, { C("ROLLBACK") }, SHOWS } },
    { "follower: Close of another statement", Backend::OTHER, 0, 0, { { PARSE("s_o", "SELECT 1") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), CLOSES("s_o") }, SHOWS } },
    { "follower: Flush then Sync", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), FLUSH() }, SHOWS } },
    { "form: RESET TimeZone", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone") }, SHOWS } },
    { "form, named, twice: RESET TimeZone", Backend::OTHER, 0, 0, { { PARSE("s_f", "RESET TimeZone"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "form: RESET search_path", Backend::OTHER, 0, 0, { { C("SET search_path TO public") }, { C("RESET search_path") }, SHOWS } },
    { "form, named, twice: RESET search_path", Backend::OTHER, 0, 0, { { PARSE("s_f", "RESET search_path"), C("SET search_path TO public") }, { EXEC("s_f") }, { C("SET search_path TO public") }, { EXEC("s_f") }, SHOWS } },
    { "form: RESET DateStyle", Backend::OTHER, 0, 0, { { C("SET DateStyle TO 'German'") }, { C("RESET DateStyle") }, SHOWS } },
    { "form, named, twice: RESET DateStyle", Backend::OTHER, 0, 0, { { PARSE("s_f", "RESET DateStyle"), C("SET DateStyle TO 'German'") }, { EXEC("s_f") }, { C("SET DateStyle TO 'German'") }, { EXEC("s_f") }, SHOWS } },
    { "form: RESET IntervalStyle", Backend::OTHER, 0, 0, { { C("SET IntervalStyle TO 'iso_8601'") }, { C("RESET IntervalStyle") }, SHOWS } },
    { "form, named, twice: RESET IntervalStyle", Backend::OTHER, 0, 0, { { PARSE("s_f", "RESET IntervalStyle"), C("SET IntervalStyle TO 'iso_8601'") }, { EXEC("s_f") }, { C("SET IntervalStyle TO 'iso_8601'") }, { EXEC("s_f") }, SHOWS } },
    { "form: RESET standard_conforming_strings", Backend::OTHER, 0, 0, { { C("SET standard_conforming_strings TO off") }, { C("RESET standard_conforming_strings") }, SHOWS } },
    { "form, named, twice: RESET standard_conforming_strings", Backend::OTHER, 0, 0, { { PARSE("s_f", "RESET standard_conforming_strings"), C("SET standard_conforming_strings TO off") }, { EXEC("s_f") }, { C("SET standard_conforming_strings TO off") }, { EXEC("s_f") }, SHOWS } },
    { "form: RESET client_encoding", Backend::OTHER, 0, 0, { { C("SET client_encoding TO 'LATIN2'") }, { C("RESET client_encoding") }, SHOWS } },
    { "form, named, twice: RESET client_encoding", Backend::OTHER, 0, 0, { { PARSE("s_f", "RESET client_encoding"), C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, { C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, SHOWS } },
    { "form: RESET TIME ZONE", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TIME ZONE") }, SHOWS } },
    { "form, named, twice: RESET TIME ZONE", Backend::OTHER, 0, 0, { { PARSE("s_f", "RESET TIME ZONE"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET TimeZone TO DEFAULT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TimeZone TO DEFAULT") }, SHOWS } },
    { "form, named, twice: SET TimeZone TO DEFAULT", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET TimeZone TO DEFAULT"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET TimeZone = DEFAULT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TimeZone = DEFAULT") }, SHOWS } },
    { "form, named, twice: SET TimeZone = DEFAULT", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET TimeZone = DEFAULT"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET SESSION TimeZone TO DEFAULT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET SESSION TimeZone TO DEFAULT") }, SHOWS } },
    { "form, named, twice: SET SESSION TimeZone TO DEFAULT", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET SESSION TimeZone TO DEFAULT"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET TIME ZONE DEFAULT", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TIME ZONE DEFAULT") }, SHOWS } },
    { "form, named, twice: SET TIME ZONE DEFAULT", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET TIME ZONE DEFAULT"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET TIME ZONE LOCAL", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TIME ZONE LOCAL") }, SHOWS } },
    { "form, named, twice: SET TIME ZONE LOCAL", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET TIME ZONE LOCAL"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET NAMES DEFAULT", Backend::OTHER, 0, 0, { { C("SET client_encoding TO 'LATIN2'") }, { C("SET NAMES DEFAULT") }, SHOWS } },
    { "form, named, twice: SET NAMES DEFAULT", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET NAMES DEFAULT"), C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, { C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET NAMES", Backend::OTHER, 0, 0, { { C("SET client_encoding TO 'LATIN2'") }, { C("SET NAMES") }, SHOWS } },
    { "form, named, twice: SET NAMES", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET NAMES"), C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, { C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET search_path TO DEFAULT", Backend::OTHER, 0, 0, { { C("SET search_path TO public") }, { C("SET search_path TO DEFAULT") }, SHOWS } },
    { "form, named, twice: SET search_path TO DEFAULT", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET search_path TO DEFAULT"), C("SET search_path TO public") }, { EXEC("s_f") }, { C("SET search_path TO public") }, { EXEC("s_f") }, SHOWS } },
    { "form: SET extra_float_digits TO DEFAULT", Backend::OTHER, 0, 0, { { C("SET extra_float_digits TO 1") }, { C("SET extra_float_digits TO DEFAULT") }, SHOWS } },
    { "form, named, twice: SET extra_float_digits TO DEFAULT", Backend::OTHER, 0, 0, { { PARSE("s_f", "SET extra_float_digits TO DEFAULT"), C("SET extra_float_digits TO 1") }, { EXEC("s_f") }, { C("SET extra_float_digits TO 1") }, { EXEC("s_f") }, SHOWS } },
    { "form: RESET ALL", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET ALL") }, SHOWS } },
    { "form, named, twice: RESET ALL", Backend::OTHER, 0, 0, { { PARSE("s_f", "RESET ALL"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    // ---- extras, same-values backend ----
    { "same-values backend: B7 stack: duplicate names, ROLLBACK TO twice, RELEASE, outer", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO a") }, SH, { C("ROLLBACK TO a") }, SH, { C("RELEASE a") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "same-values backend: COMMIT that fails (deferred unique), SET in txn, no RESET", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'America/New_York'") }, { C("BEGIN") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("INSERT INTO srt_du VALUES (1)") }, { C("INSERT INTO srt_du VALUES (1)") }, { C("COMMIT") }, SHOWS } },
    { "same-values backend: D6 frames: duplicate names, ROLLBACK TO twice, RELEASE, outer", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("ROLLBACK TO a") }, SH, { C("ROLLBACK TO a") }, SH, { C("RELEASE a") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "same-values backend: D6 frames: abort after ROLLBACK TO, abort again, ROLLBACK TO", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SAVEPOINT a") }, { C("SET TimeZone TO 'Asia/Kolkata'") }, { C("SELECT 1/(random()*0)::int") }, { C("ROLLBACK TO a") }, SH, { C("SET TimeZone TO 'UTC'") }, { C("SELECT 1/(random()*0)::int") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "same-values backend: B7 quoted name does not match folded name", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT \"Sp\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO sp") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: B7 quoted name matches itself", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT \"Sp\"") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO \"Sp\"") }, SH, { C("COMMIT") }, SHOWS } },
    { "same-values backend: B7 unquoted names fold to lowercase", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT Sp") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO sp") }, SH, { C("COMMIT") }, SHOWS } },
    { "same-values backend: B5 COMMIT after error, search_path", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET search_path TO public") }, { C("SELECT 1/(random()*0)::int") }, { C("COMMIT") }, SHOWS } },
    { "same-values backend: B5 END after error", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SELECT 1/(random()*0)::int") }, { C("END") }, SHOWS } },
    { "same-values backend: B5 COMMIT AND CHAIN after error", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("SELECT 1/(random()*0)::int") }, { C("COMMIT AND CHAIN") }, SH, { C("COMMIT") }, SHOWS } },
    { "same-values backend: B6 [SET, error]", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("SELECT 1/(random()*0)::int") }, SHOWS } },
    { "same-values backend: B6 [BEGIN, SET, error] then COMMIT", Backend::SAME, 0, 0, { { C("BEGIN"), C("SET TimeZone TO 'Europe/Paris'"), C("SELECT 1/(random()*0)::int") }, { C("COMMIT") }, SHOWS } },
    { "same-values backend: B6 [SET a, BEGIN, COMMIT, SET b, error]", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'"), C("BEGIN"), C("COMMIT"), C("SET TimeZone TO 'America/New_York'"), C("SELECT 1/(random()*0)::int") }, SHOWS } },
    { "same-values backend: B8 bogus TimeZone", Backend::SAME, 0, -1, { { C("SET TimeZone TO 'Bogus/Zone'") }, SHOWS } },
    { "same-values backend: B9 ROLLBACK restores and reports", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: B9 ROLLBACK TO restores and reports", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK TO a") }, SH, { C("COMMIT") }, SHOWS } },
    { "same-values backend: B2 [SET, RESET, SHOW] non-critical", Backend::SAME, 0, 0, { { C("SET enable_seqscan TO off"), C("RESET enable_seqscan"), C("SHOW enable_seqscan") }, { C("SELECT 1") }, SHOWS } },
    { "same-values backend: B2 inside BEGIN", Backend::SAME, 0, 0, { { C("BEGIN"), C("SET enable_seqscan TO off"), C("RESET enable_seqscan"), C("SHOW enable_seqscan") }, { C("COMMIT") }, SHOWS } },
    { "same-values backend: B2 one statement per frame", Backend::SAME, 0, 0, { { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C("SHOW enable_seqscan") }, SHOWS } },
    { "same-values backend: B2 one statement per frame, inside BEGIN", Backend::SAME, 0, 0, { { C("BEGIN") }, { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C("SHOW enable_seqscan") }, { C("COMMIT") }, SHOWS } },
    { "same-values backend: encoding: RESET ALL then SET with a backslash", Backend::SAME, 1, 0, { { C("RESET ALL"), C("SET search_path TO 'x\\y'") }, SHOWS } },
    { "same-values backend: encoding: RESET ALL then SET with a non-ASCII value", Backend::SAME, 1, 0, { { C("RESET ALL"), C("SET search_path TO 'schéma'") }, SHOWS } },
    { "same-values backend: follower: SET search_path TO 'x'", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET search_path TO 'x'") }, SHOWS } },
    { "same-values backend: follower: SET work_mem TO '1MB'", Backend::SAME, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET work_mem TO '1MB'") }, SHOWS } },
    { "same-values backend: follower: SET ROLE NONE", Backend::SAME, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET ROLE NONE") }, SHOWS } },
    { "same-values backend: follower: SET SESSION AUTHORIZATION DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET SESSION AUTHORIZATION DEFAULT") }, SHOWS } },
    { "same-values backend: follower: CLOSE ALL", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("CLOSE ALL") }, SHOWS } },
    { "same-values backend: follower: UNLISTEN *", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("UNLISTEN *") }, SHOWS } },
    { "same-values backend: follower: DISCARD PLANS", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("DISCARD PLANS") }, SHOWS } },
    { "same-values backend: follower: DISCARD SEQUENCES", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("DISCARD SEQUENCES") }, SHOWS } },
    { "same-values backend: follower: DEALLOCATE ALL", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("DEALLOCATE ALL") }, SHOWS } },
    { "same-values backend: follower: SELECT pg_advisory_unlock_all()", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SELECT pg_advisory_unlock_all()") }, SHOWS } },
    { "same-values backend: follower: BEGIN", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("BEGIN") }, SHOWS } },
    { "same-values backend: follower: START TRANSACTION", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("START TRANSACTION") }, SHOWS } },
    { "same-values backend: follower: COMMIT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("COMMIT") }, SHOWS } },
    { "same-values backend: follower: END", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("END") }, SHOWS } },
    { "same-values backend: follower: ROLLBACK", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("ROLLBACK") }, SHOWS } },
    { "same-values backend: follower: ABORT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("ABORT") }, SHOWS } },
    { "same-values backend: follower: LISTEN srt_ch", Backend::SAME, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("LISTEN srt_ch") }, SHOWS } },
    { "same-values backend: follower: NOTIFY srt_ch", Backend::SAME, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("NOTIFY srt_ch") }, SHOWS } },
    { "same-values backend: follower: SELECT 1", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SELECT 1") }, SHOWS } },
    { "same-values backend: follower: SHOW TimeZone", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SHOW TimeZone") }, SHOWS } },
    { "same-values backend: follower: DISCARD ALL", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("DISCARD ALL") }, SHOWS } },
    { "same-values backend: follower: RESET search_path", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("RESET search_path") }, SHOWS } },
    { "same-values backend: follower: RESET ALL", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("RESET ALL") }, SHOWS } },
    { "same-values backend: follower: SET search_path TO DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET search_path TO DEFAULT") }, SHOWS } },
    { "same-values backend: follower: SET TIME ZONE LOCAL", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET TIME ZONE LOCAL") }, SHOWS } },
    { "same-values backend: follower: SET TIME ZONE DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET TIME ZONE DEFAULT") }, SHOWS } },
    { "same-values backend: follower: RESET TIME ZONE", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("RESET TIME ZONE") }, SHOWS } },
    { "same-values backend: follower: SET NAMES DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET NAMES DEFAULT") }, SHOWS } },
    { "same-values backend: follower: SET DateStyle = DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), C("SET DateStyle = DEFAULT") }, SHOWS } },
    { "same-values backend: follower in txn: SET LOCAL TimeZone TO 'UTC'", Backend::SAME, 0, -1, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("SET LOCAL TimeZone TO 'UTC'") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: follower in txn: SAVEPOINT b", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("SAVEPOINT b") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: follower in txn: RELEASE a", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("RELEASE a") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: follower in txn: ROLLBACK TO a", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("ROLLBACK TO a") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: follower in txn: COMMIT AND CHAIN", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("COMMIT AND CHAIN") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: follower in txn: ROLLBACK AND CHAIN", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("ROLLBACK AND CHAIN") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: follower in txn: PREPARE TRANSACTION 'srt_g'", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN"), C("SAVEPOINT a") }, { C("RESET TimeZone"), C("PREPARE TRANSACTION 'srt_g'") }, { C("ROLLBACK") }, SHOWS } },
    { "same-values backend: follower: Close of another statement", Backend::SAME, 0, 0, { { PARSE("s_o", "SELECT 1") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), CLOSES("s_o") }, SHOWS } },
    { "same-values backend: follower: Flush then Sync", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone"), FLUSH() }, SHOWS } },
    { "same-values backend: form: RESET TimeZone", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TimeZone") }, SHOWS } },
    { "same-values backend: form, named, twice: RESET TimeZone", Backend::SAME, 0, 0, { { PARSE("s_f", "RESET TimeZone"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: RESET search_path", Backend::SAME, 0, 0, { { C("SET search_path TO public") }, { C("RESET search_path") }, SHOWS } },
    { "same-values backend: form, named, twice: RESET search_path", Backend::SAME, 0, 0, { { PARSE("s_f", "RESET search_path"), C("SET search_path TO public") }, { EXEC("s_f") }, { C("SET search_path TO public") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: RESET DateStyle", Backend::SAME, 0, 0, { { C("SET DateStyle TO 'German'") }, { C("RESET DateStyle") }, SHOWS } },
    { "same-values backend: form, named, twice: RESET DateStyle", Backend::SAME, 0, 0, { { PARSE("s_f", "RESET DateStyle"), C("SET DateStyle TO 'German'") }, { EXEC("s_f") }, { C("SET DateStyle TO 'German'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: RESET IntervalStyle", Backend::SAME, 0, 0, { { C("SET IntervalStyle TO 'iso_8601'") }, { C("RESET IntervalStyle") }, SHOWS } },
    { "same-values backend: form, named, twice: RESET IntervalStyle", Backend::SAME, 0, 0, { { PARSE("s_f", "RESET IntervalStyle"), C("SET IntervalStyle TO 'iso_8601'") }, { EXEC("s_f") }, { C("SET IntervalStyle TO 'iso_8601'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: RESET standard_conforming_strings", Backend::SAME, 0, 0, { { C("SET standard_conforming_strings TO off") }, { C("RESET standard_conforming_strings") }, SHOWS } },
    { "same-values backend: form, named, twice: RESET standard_conforming_strings", Backend::SAME, 0, 0, { { PARSE("s_f", "RESET standard_conforming_strings"), C("SET standard_conforming_strings TO off") }, { EXEC("s_f") }, { C("SET standard_conforming_strings TO off") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: RESET client_encoding", Backend::SAME, 0, 0, { { C("SET client_encoding TO 'LATIN2'") }, { C("RESET client_encoding") }, SHOWS } },
    { "same-values backend: form, named, twice: RESET client_encoding", Backend::SAME, 0, 0, { { PARSE("s_f", "RESET client_encoding"), C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, { C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: RESET TIME ZONE", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET TIME ZONE") }, SHOWS } },
    { "same-values backend: form, named, twice: RESET TIME ZONE", Backend::SAME, 0, 0, { { PARSE("s_f", "RESET TIME ZONE"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET TimeZone TO DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TimeZone TO DEFAULT") }, SHOWS } },
    { "same-values backend: form, named, twice: SET TimeZone TO DEFAULT", Backend::SAME, 0, 0, { { PARSE("s_f", "SET TimeZone TO DEFAULT"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET TimeZone = DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TimeZone = DEFAULT") }, SHOWS } },
    { "same-values backend: form, named, twice: SET TimeZone = DEFAULT", Backend::SAME, 0, 0, { { PARSE("s_f", "SET TimeZone = DEFAULT"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET SESSION TimeZone TO DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET SESSION TimeZone TO DEFAULT") }, SHOWS } },
    { "same-values backend: form, named, twice: SET SESSION TimeZone TO DEFAULT", Backend::SAME, 0, 0, { { PARSE("s_f", "SET SESSION TimeZone TO DEFAULT"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET TIME ZONE DEFAULT", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TIME ZONE DEFAULT") }, SHOWS } },
    { "same-values backend: form, named, twice: SET TIME ZONE DEFAULT", Backend::SAME, 0, 0, { { PARSE("s_f", "SET TIME ZONE DEFAULT"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET TIME ZONE LOCAL", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET TIME ZONE LOCAL") }, SHOWS } },
    { "same-values backend: form, named, twice: SET TIME ZONE LOCAL", Backend::SAME, 0, 0, { { PARSE("s_f", "SET TIME ZONE LOCAL"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET NAMES DEFAULT", Backend::SAME, 0, 0, { { C("SET client_encoding TO 'LATIN2'") }, { C("SET NAMES DEFAULT") }, SHOWS } },
    { "same-values backend: form, named, twice: SET NAMES DEFAULT", Backend::SAME, 0, 0, { { PARSE("s_f", "SET NAMES DEFAULT"), C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, { C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET NAMES", Backend::SAME, 0, 0, { { C("SET client_encoding TO 'LATIN2'") }, { C("SET NAMES") }, SHOWS } },
    { "same-values backend: form, named, twice: SET NAMES", Backend::SAME, 0, 0, { { PARSE("s_f", "SET NAMES"), C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, { C("SET client_encoding TO 'LATIN2'") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET search_path TO DEFAULT", Backend::SAME, 0, 0, { { C("SET search_path TO public") }, { C("SET search_path TO DEFAULT") }, SHOWS } },
    { "same-values backend: form, named, twice: SET search_path TO DEFAULT", Backend::SAME, 0, 0, { { PARSE("s_f", "SET search_path TO DEFAULT"), C("SET search_path TO public") }, { EXEC("s_f") }, { C("SET search_path TO public") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: SET extra_float_digits TO DEFAULT", Backend::SAME, 0, 0, { { C("SET extra_float_digits TO 1") }, { C("SET extra_float_digits TO DEFAULT") }, SHOWS } },
    { "same-values backend: form, named, twice: SET extra_float_digits TO DEFAULT", Backend::SAME, 0, 0, { { PARSE("s_f", "SET extra_float_digits TO DEFAULT"), C("SET extra_float_digits TO 1") }, { EXEC("s_f") }, { C("SET extra_float_digits TO 1") }, { EXEC("s_f") }, SHOWS } },
    { "same-values backend: form: RESET ALL", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET ALL") }, SHOWS } },
    { "same-values backend: form, named, twice: RESET ALL", Backend::SAME, 0, 0, { { PARSE("s_f", "RESET ALL"), C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, { C("SET TimeZone TO 'Europe/Paris'") }, { EXEC("s_f") }, SHOWS } },
    // ================= Appendix C: spellings of reset forms =================
    { "form spelling: lower case, trailing semicolon", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("reset timezone;") }, SHOWS } },
    { "form spelling: comment and extra spaces", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("/* x */ RESET   TimeZone") }, SHOWS } },
    { "form spelling: quoted name", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET \"TimeZone\"") }, SHOWS } },
    { "form spelling: SET TIME ZONE LOCAL, spaces and case", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET  time  zone  local") }, SHOWS } },
    { "form spelling: mixed case SET = Default", Backend::OTHER, 0, 0, { { C("SET search_path TO public") }, { C("Set Search_Path = Default") }, SHOWS } },
    { "form spelling: leading line comment, RESET ALL", Backend::OTHER, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("-- c\nRESET ALL") }, SHOWS } },
    { "same-values backend: form spelling: lower case, trailing semicolon", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("reset timezone;") }, SHOWS } },
    { "same-values backend: form spelling: comment and extra spaces", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("/* x */ RESET   TimeZone") }, SHOWS } },
    { "same-values backend: form spelling: quoted name", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET \"TimeZone\"") }, SHOWS } },
    { "same-values backend: form spelling: SET TIME ZONE LOCAL, spaces and case", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SET  time  zone  local") }, SHOWS } },
    { "same-values backend: form spelling: mixed case SET = Default", Backend::SAME, 0, 0, { { C("SET search_path TO public") }, { C("Set Search_Path = Default") }, SHOWS } },
    { "same-values backend: form spelling: leading line comment, RESET ALL", Backend::SAME, 0, 0, { { C("SET TimeZone TO 'Europe/Paris'") }, { C("-- c\nRESET ALL") }, SHOWS } },
    // ---- unset loop (B1): the backend holds non-critical settings the client reset; each is unset with DEFAULT ----
    { "unset loop: two non-critical settings unset one after the other", Backend::OTHER, 0, 0, { { C("SET enable_seqscan TO off") }, { C("SET enable_hashjoin TO off") }, { C("RESET enable_seqscan") }, { C("RESET enable_hashjoin") }, { C("SELECT 1") }, SHOWS } },
    { "unset loop: same, same-values backend", Backend::SAME, 0, 0, { { C("SET enable_seqscan TO off") }, { C("SET enable_hashjoin TO off") }, { C("RESET enable_seqscan") }, { C("RESET enable_hashjoin") }, { C("SELECT 1") }, SHOWS } },
    { "unset loop: in txn, ROLLBACK restores the setting", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C("SELECT 1") }, { C("ROLLBACK") }, SHOWS } },
    { "unset loop: in txn, ROLLBACK restores, same-values backend", Backend::SAME, 0, 0, { { C("BEGIN") }, { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C("SELECT 1") }, { C("ROLLBACK") }, SHOWS } },
    { "unset loop: in txn, COMMIT keeps the unset", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C("SELECT 1") }, { C("COMMIT") }, SHOWS } },
    { "unset loop: savepoint, ROLLBACK TO restores", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SAVEPOINT a") }, { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C("SELECT 1") }, { C("ROLLBACK TO a") }, { C("SELECT 1") }, { C("COMMIT") }, SHOWS } },
    { "unset loop: RESET ALL with non-critical and critical changes", Backend::OTHER, 0, 0, { { C("SET enable_seqscan TO off") }, { C("SET enable_hashjoin TO off") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET ALL") }, { C("SELECT 1") }, SHOWS } },
    { "unset loop: in txn, error, then ROLLBACK", Backend::OTHER, 0, 0, { { C("BEGIN") }, { C("SET enable_seqscan TO off") }, { C("RESET enable_seqscan") }, { C(EXT_ERROR) }, { C("ROLLBACK") }, SHOWS } },
    // ---- unset loop with RESET ALL: every non-critical setting the backend holds is unset, enable_hashjoin too ----
    { "unset loop: RESET ALL with non-critical and critical changes, same-values backend", Backend::SAME, 0, 0, { { C("SET enable_seqscan TO off") }, { C("SET enable_hashjoin TO off") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET ALL") }, { C("SELECT 1") }, { C("SHOW enable_hashjoin") }, SHOWS } },
    { "unset loop: SETs and RESET ALL in one frame", Backend::OTHER, 0, 0, { { C("SET enable_seqscan TO off"), C("SET enable_hashjoin TO off"), C("RESET ALL") }, { C("SELECT 1") }, { C("SHOW enable_hashjoin") }, SHOWS } },
    { "unset loop: RESET ALL in txn, ROLLBACK restores the earlier SETs", Backend::OTHER, 0, 0, { { C("SET enable_seqscan TO off"), C("SET enable_hashjoin TO off"), C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET ALL") }, { C("SELECT 1") }, { C("ROLLBACK") }, { C("SELECT 1") }, { C("SHOW enable_hashjoin") }, SHOWS } },
    { "unset loop: RESET ALL in txn, COMMIT keeps it", Backend::OTHER, 0, 0, { { C("SET enable_seqscan TO off"), C("SET enable_hashjoin TO off"), C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("RESET ALL") }, { C("SELECT 1") }, { C("COMMIT") }, { C("SELECT 1") }, { C("SHOW enable_hashjoin") }, SHOWS } },
};

// Extended DISCARD PLANS: ProxySQL answers with CommandComplete tag "DISCARD", PostgreSQL with
// "DISCARD PLANS". Pre-existing and reported separately, so only this case's extended frames
// assertion is skipped; its frames still run and its next-client check stays. The simple variant
// gets the right tag and is compared as usual.
//
// SET LOCAL locks the hostgroup, and locked sessions are deferred (spec section 4): in native mode the
// ROLLBACK after it goes as a batch whose boundary does not see the statement, so the tracker keeps the
// client copy. Its frames assertion is skipped in native mode only; libpq passes and keeps it.
static const std::vector<FramesException> EXCEPTIONS = {
    { "same-values backend: follower: DISCARD PLANS",
      "pre-existing: extended DISCARD PLANS CommandComplete tag (separate issue)" },
    { "same-values backend: follower in txn: SET LOCAL TimeZone TO 'UTC'",
      "locked session (SET LOCAL locks the hostgroup): deferred, spec non-goal", "native" },
};

static const char* MODE = "";

// Assertions per backend mode, one term per scenario in the order main() runs them.
static const int B1_CHECKS = 3 * 2 * 2;
static const int CHECKS_PER_MODE =
	  B1_CHECKS   // scenario_b1
	+ 1           // scenario_b8_one_set
	+ 2           // scenario_b11_enabled
	+ 4           // scenario_q_mid_group
	+ 3           // scenario_poisoned_after_refusal
	+ 1           // scenario_pipelined_frames_one_write
	+ 1           // scenario_pg18_search_path
	+ 1           // scenario_long_reset_query
	+ 4 * 2       // scenario_split_disagrees
	+ 9           // scenario_d8_locks
	+ 1           // scenario_copy_switch_refused
	+ 1 + 3       // scenario_atomic_body
	+ 2           // scenario_flush_segment_then_sync
	+ 3 * 2       // scenario_reset_all_backend_death
	+ 2 * 2       // scenario_locked_reset_all
	              // scenario_set_config_after_abort: SET_CONFIG_CHECKS
	+ 2 * 2       // scenario_rule_error_after_set
	+ 2 * 2       // scenario_error_in_flush_segment
	+ 2           // scenario_reset_error_in_flush_segment
	+ 3           // scenario_pid_then_reset
	+ 3           // scenario_comment_led_set_reset
	+ 3 * 2;      // scenario_datestyle_after_txn_locks: DATESTYLE_AFTER_TXN_CASES x (frames, next client)

static std::string rows_of(const std::string& table) {
	return backend_scalar("SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM " + table, "?");
}

// The tag of the first CommandComplete of a reply, "" when there is none.
static std::string tag_of(const Reply& r) {
	for (const auto& m : r.msgs)
		if (m.size() > 3 && m[0] == 'C' && m[1] == '(') return m.substr(2, m.size() - 3);
	return "";
}

static int locked_on_hostgroup(PgConnection& c, std::string& why) {
	json j;
	if (!internal_session(c, j, why)) return -2;
	if (!j.contains("locked_on_hostgroup") || !j["locked_on_hostgroup"].is_number_integer()) {
		why = "no locked_on_hostgroup in PROXYSQL INTERNAL SESSION";
		return -2;
	}
	return j["locked_on_hostgroup"].get<int>();
}

// Task 2 (B1, D1). Table srt_b1(id int) made directly on PG. For form x protocol:
//   BEGIN; INSERT INTO srt_b1 VALUES (1); SET enable_seqscan TO off; SELECT 1; <form>; INSERT INTO srt_b1 VALUES (2); COMMIT
static void scenario_b1(Env& env) {
	for (const char* form : { "RESET enable_seqscan", "SET enable_seqscan TO DEFAULT", "RESET ALL" }) {
		for (const bool ext : { false, true }) {
			const char* proto = ext ? "extended" : "simple";
			std::string rows_on_backend = "?";
			char status_after_form = '?';
			std::string trace;
			try {
				if (!backend_exec("TRUNCATE srt_b1")) throw PgException("cannot truncate srt_b1");
				if (!env.open_backend_fresh()) throw PgException("cannot flush the pool");
				auto p = connect_to(true, LOGIN_OPTS);
				const std::vector<std::string> stmts = { "BEGIN", "INSERT INTO srt_b1 VALUES (1)", "SET enable_seqscan TO off",
					"SELECT 1", form, "INSERT INTO srt_b1 VALUES (2)", "COMMIT" };
				for (size_t i = 0; i < stmts.size(); i++) {
					const Reply r = run_frame(*p, { ext ? C(stmts[i]) : Q(stmts[i]) }, (int)i + 1);
					trace += "[" + fmt(r) + "] ";
					if (i == 4) status_after_form = r.status;
				}
				p.reset();
				rows_on_backend = rows_of("srt_b1");
			} catch (const std::exception& e) {
				trace += std::string("exception: ") + e.what();
			}
			ok(rows_on_backend == "1,2", "%s | B1 %s %s keeps both rows", MODE, form, proto);
			ok(status_after_form == 'T', "%s | B1 %s %s stays in the transaction", MODE, form, proto);
			if (rows_on_backend != "1,2" || status_after_form != 'T')
				diag("    rows on the backend '%s', status after the form '%c': %s", rows_on_backend.c_str(), status_after_form, trace.c_str());
		}
	}
}

// Task 3 (B8): one SET reaches the backend per extended SET. The Queries column of
// stats_pgsql_connection_pool counts every statement ProxySQL sends the backend, its own sync SETs
// included, and the pool is pinned to one connection that only this client uses. An extended SET that
// changes TimeZone must cost exactly what one that leaves it as it is costs: the same messages, and no
// sync SET before it or after it (a deferred sync would run before the SELECT 1 that follows each).
static long pool_queries(Env& env) {
	const std::string v = adminScalar(env.admin,
		"SELECT COALESCE(SUM(Queries),0) FROM stats.stats_pgsql_connection_pool WHERE hostgroup=" + std::to_string(env.hg));
	return v.empty() ? -1 : atol(v.c_str());
}

static void scenario_b8_one_set(Env& env) {
	// Per window: the statements the first frame sends, then those the SELECT 1 after it sends.
	std::pair<long, long> control = { -1, -1 }, unchanged = { -1, -1 }, changed = { -1, -1 };
	std::string why;
	try {
		if (!env.open_backend_fresh()) throw PgException("cannot flush the pool");
		auto p = connect_to(true, LOGIN_OPTS);
		run_frame(*p, { C("SELECT 1") }, 1);   // opens the backend and prepares SELECT 1 on it
		auto cost = [&](const std::string& first, int n) {
			const long q0 = pool_queries(env);
			why += "[" + fmt(run_frame(*p, { C(first) }, n)) + "] ";
			const long q1 = pool_queries(env);
			run_frame(*p, { C("SELECT 1") }, n + 1);
			return std::make_pair(q1 - q0, pool_queries(env) - q1);
		};
		// No SET: what the SELECT 1 costs. A SET frame itself costs more in native mode (one message at a
		// time), so it is compared only with the other SET frame.
		control = cost("SELECT 2", 2);
		unchanged = cost("SET TimeZone TO 'UTC'", 4);   // the login value: nothing to sync either way
		changed = cost("SET TimeZone TO 'Europe/Paris'", 6);
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	// A sync SET deferred to the next statement raises the SELECT 1 after the SET above the control's, even when
	// it is sent in both SET windows alike. A frame that sends exactly one SET costs what the SELECT 2 frame costs
	// in libpq mode, and one more in native mode (a SET goes one message at a time): an extra SET sent inside both
	// SET frames shows there.
	const long one_set = control.first + (strcmp(MODE, "native") == 0 ? 1 : 0);
	const bool good = control.second > 0 && unchanged.second == control.second && changed.second == control.second &&
		control.first > 0 && unchanged.first == one_set && changed.first == one_set;
	ok(good, "%s | B8 one SET reaches the backend per extended SET", MODE);
	diag("    statements sent (frame, then SELECT 1): SELECT 2 %ld+%ld, SET to the same value %ld+%ld, SET to a new value %ld+%ld%s%s",
		control.first, control.second, unchanged.first, unchanged.second, changed.first, changed.second,
		good ? "" : ": ", good ? "" : why.c_str());
}

// Task 5 (B11): only if max_prepared_transactions > 0 (skip otherwise); gid 'srt_b11'; ROLLBACK PREPARED at the end.
static void scenario_b11_enabled(Env& env) {
	const std::string mpt = backend_scalar("SHOW max_prepared_transactions", "0");
	if (mpt == "0") {
		skip(2, "needs max_prepared_transactions > 0");
		return;
	}
	backend_exec("ROLLBACK PREPARED 'srt_b11'");  // a leftover from an earlier run, if any
	std::string show_tz_after_prepare = "?", show_tz_after_commit_prepared = "?", trace;
	Reply prepare, commit_prepared;
	try {
		if (!env.open_backend_fresh()) throw PgException("cannot flush the pool");
		auto p = connect_to(true, LOGIN_OPTS);
		const std::vector<Frame> frames = { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") },
			{ C("SET TimeZone TO 'America/New_York'") }, { C("PREPARE TRANSACTION 'srt_b11'") } };
		int n = 1;
		for (const auto& f : frames) {
			prepare = run_frame(*p, f, n++);   // the last frame's reply is the PREPARE TRANSACTION's
			trace += "[" + fmt(prepare) + "] ";
		}
		auto v = shows_values(run_frame(*p, SH, n++));
		if (v.size() == 1) show_tz_after_prepare = v[0];
		commit_prepared = run_frame(*p, { C("COMMIT PREPARED 'srt_b11'") }, n++);
		trace += "[" + fmt(commit_prepared) + "] ";
		v = shows_values(run_frame(*p, SH, n++));
		if (v.size() == 1) show_tz_after_commit_prepared = v[0];
	} catch (const std::exception& e) {
		trace += std::string("exception: ") + e.what();
	}
	backend_exec("ROLLBACK PREPARED 'srt_b11'");
	// The SHOW after COMMIT PREPARED prints the same value whether it succeeded or not: its reply is checked too.
	const bool prepared = prepare.first_error.empty() && tag_of(prepare) == "PREPARE TRANSACTION";
	const bool committed = commit_prepared.first_error.empty() && tag_of(commit_prepared) == "COMMIT PREPARED";
	ok(prepared && show_tz_after_prepare == "America/New_York", "%s | B11 PREPARE TRANSACTION outside an aborted txn keeps the SET", MODE);
	ok(committed && show_tz_after_commit_prepared == "America/New_York", "%s | B11 COMMIT PREPARED changes no setting", MODE);
	if (!prepared || !committed || show_tz_after_prepare != "America/New_York" || show_tz_after_commit_prepared != "America/New_York")
		diag("    after PREPARE '%s', after COMMIT PREPARED '%s': %s", show_tz_after_prepare.c_str(),
		     show_tz_after_commit_prepared.c_str(), trace.c_str());
}

// Task 7 (D2): a simple Query before the Sync of a group that holds a reset is refused, and the
// group is rolled back.
static void scenario_q_mid_group(Env& env) {
	for (const char* q : { "SET TimeZone TO 'UTC'", "SELECT 1" }) {
		std::string err = "?", why;
		char z = '?';
		bool shows_match_pre_group = false;
		try {
			auto r = connect_to(false, LOGIN_OPTS);
			run_frame(*r, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
			const Reply pre = run_frame(*r, SHOWS, 3);

			if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
			// [Parse Bind Execute(RESET TimeZone)] Query(q) Sync, in one write.
			p->beginBuffering();
			emit_frame(*p, { C("RESET TimeZone"), Q(q) }, 2);
			p->endBuffering();
			const Reply g = read_quiet(*p, 1000);
			why = "group <" + fmt(g) + ">";
			err = g.first_error;
			z = g.status;
			const Reply post = run_frame(*p, SHOWS, 3);
			const std::string d = diff({ pre }, { post });
			shows_match_pre_group = d.empty();
			if (!d.empty()) why += "; SHOWS " + d;
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(err == "0A000" && z == 'I', "%s | simple Query before Sync after a reset is refused: %s", MODE, q);
		ok(shows_match_pre_group, "%s | state after the refused group equals the state before it: %s", MODE, q);
		if (err != "0A000" || z != 'I' || !shows_match_pre_group) diag("    %s", why.c_str());
	}
}

// Task 7 (D2), Review Focus 1: after a refusal inside an explicit transaction nothing autocommits.
// Task 8 (D7): ProxySQL ends that transaction itself, so its ROLLBACK reports the TimeZone of BEGIN.
static void scenario_poisoned_after_refusal(Env& env) {
	std::string err1 = "?", err2 = "?", commit_tag = "?", rows_on_backend = "?", commit_tz = "(none)", trace;
	try {
		if (!backend_exec("TRUNCATE srt_poison")) throw PgException("cannot truncate srt_poison");
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		trace += "[" + fmt(run_frame(*p, { C("BEGIN"), C("SET TimeZone TO 'Europe/Paris'") }, 1)) + "] ";
		trace += "[" + fmt(run_frame(*p, { C("INSERT INTO srt_poison VALUES (1)") }, 2)) + "] ";
		const Reply r3 = run_frame(*p, { C("RESET TimeZone"), C("SELECT 1") }, 3);
		const Reply r4 = run_frame(*p, { C("INSERT INTO srt_poison VALUES (2)") }, 4);
		const Reply r5 = run_frame(*p, { C("COMMIT") }, 5);
		trace += "[" + fmt(r3) + "] [" + fmt(r4) + "] [" + fmt(r5) + "]";
		err1 = r3.first_error;
		err2 = r4.first_error;
		commit_tag = tag_of(r5);
		for (const auto& prm : r5.params)
			if (prm.first == "TimeZone") commit_tz = prm.second;
		p.reset();
		rows_on_backend = rows_of("srt_poison");
	} catch (const std::exception& e) {
		trace += std::string(" exception: ") + e.what();
	}
	ok(err1 == "0A000" && err2 == "25P02", "%s | poisoned: refusal, then 25P02", MODE);
	ok(commit_tag == "ROLLBACK" && rows_on_backend == "", "%s | poisoned: COMMIT ends as ROLLBACK, nothing committed", MODE);
	ok(commit_tz == "UTC", "%s | poisoned: that ROLLBACK reports S(TimeZone=UTC), the value at BEGIN", MODE);
	if (err1 != "0A000" || err2 != "25P02" || commit_tag != "ROLLBACK" || rows_on_backend != "" || commit_tz != "UTC")
		diag("    rows on the backend '%s': %s", rows_on_backend.c_str(), trace.c_str());
}

// Task 7 (D2), Review Focus 2: back-to-back Sync-terminated frames in one write (node-postgres
// pipeline:true, tokio-postgres). The sync must run between them.
static void scenario_pipelined_frames_one_write(Env& env) {
	std::string why;
	auto run = [](PgConnection& c) {
		std::vector<Reply> out;
		run_frame(c, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
		c.beginBuffering();
		const int n1 = emit_frame(c, { C("RESET TimeZone") }, 2);
		const int n2 = emit_frame(c, SH, 3);
		c.endBuffering();
		out.push_back(read_reply(c, n1));
		out.push_back(read_reply(c, n2));
		return out;
	};
	try {
		auto r = connect_to(false, LOGIN_OPTS);
		const std::vector<Reply> ref = run(*r);
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		const std::vector<Reply> px = run(*p);
		why = diff(ref, px);
	} catch (const std::exception& e) {
		why = e.what();
	}
	ok(why.empty(), "%s | pipelined [RESET TimeZone] S [SHOW TimeZone] S in one write", MODE);
	if (!why.empty()) diag("    %s", why.c_str());
}

// Task 7 (D2): PostgreSQL 18 reports search_path; the backend's start value must not reach the client.
static void scenario_pg18_search_path(Env& env) {
	const std::string ver = backend_scalar("SHOW server_version_num", "0");
	if (atoi(ver.c_str()) < 180000) {
		skip(1, "needs PostgreSQL 18 (server_version_num %s)", ver.c_str());
		return;
	}
	bool no_start_value_reported = false;
	std::string trace;
	try {
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		no_start_value_reported = true;
		const std::vector<Frame> frames = { { C("SET search_path TO public") }, { C("RESET search_path") }, SHOWS };
		for (size_t i = 0; i < frames.size(); i++) {
			const Reply r = run_frame(*p, frames[i], (int)i + 1);
			trace += "[" + fmt(r) + "] ";
			// A failed SET or RESET reports nothing either: it would pass without testing anything.
			if (!r.first_error.empty()) no_start_value_reported = false;
			for (const auto& prm : r.params)
				if (prm.first == "search_path" && norm(prm.second) == "sa") no_start_value_reported = false;
			if (i + 1 < frames.size()) continue;
			// The last frame is SHOWS: search_path must be the login value again.
			const auto v = shows_values(r);
			if (v.size() != 8 || norm(v[1]) != norm(LOGIN_SHOWS[1])) no_start_value_reported = false;
		}
	} catch (const std::exception& e) {
		no_start_value_reported = false;
		trace += std::string("exception: ") + e.what();
	}
	ok(no_start_value_reported, "%s | PG18: no S(search_path=sa) after RESET search_path", MODE);
	if (!no_start_value_reported) diag("    %s", trace.c_str());
}

// Task 9 (D8), Review Focus 4: a pool-reset query longer than query_digests_max_query_length.
static void scenario_long_reset_query(Env& env) {
	std::string why;
	try {
		const std::string len = adminScalar(env.admin,
			"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-query_digests_max_query_length'");
		const size_t max_len = len.empty() ? 65000 : (size_t)atol(len.c_str());
		// The padding comes first, so the reset form sits past the digest limit.
		const std::string q = "SELECT '" + std::string(max_len + 64, 'x') + "';\n"
			"SELECT pg_advisory_unlock_all();\nCLOSE ALL;\nUNLISTEN *;\nRESET ALL;";
		auto run = [&](PgConnection& c) {
			run_frame(c, { Q("SET TimeZone TO 'Europe/Paris'") }, 1);
			run_frame(c, { Q(q) }, 2);
			return run_frame(c, SHOWS, 3);
		};
		auto r = connect_to(false, LOGIN_OPTS);
		const Reply ref = run(*r);
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		const Reply px = run(*p);
		why = diff({ ref }, { px });
	} catch (const std::exception& e) {
		why = e.what();
	}
	ok(why.empty(), "%s | asyncpg reset padded past query_digests_max_query_length gives the login value", MODE);
	if (!why.empty()) diag("    %s", why.c_str());
}

// D8, final review I1: the statements PostgreSQL ran must be the ones the split saw, or nothing can be
// applied. Each query below locks the session instead: the backend is then authoritative, nothing is applied,
// the client sees PostgreSQL's values, and the next client on that backend sees its own.
// - A BEGIN ATOMIC body (Ruling 34): the split ends one by counting CASE and END words, which a body may use as
//   column labels. Here one body ends early ("AS end") and one late ("AS case"), so the split keeps
//   PostgreSQL 16's count of 6 while it hides the RESET TimeZone. Nothing is applied, and it locks after its
//   ReadyForQuery: PostgreSQL completed 6 statements (Ruling 35).
// The count guard after the ReadyForQuery has no input left that reaches it (none is known that the split reads
// with another count than PostgreSQL): pgsql_txn_state_unit-t checks it.
// - 0x95 0x5C is one SJIS character (U+8868) that ends in a backslash byte, so byte for byte E'<it>' does
//   not end. PostgreSQL converts to UTF8 first and runs 3 statements. In a client-only encoding such text is
//   not split at all. The query is built so that a byte-for-byte split also finds 3 statements (the "--"
//   comment, which it reads outside the comment, closes the literal and adds a ';'): the count guard cannot catch
//   it, it would miss SET TimeZone, and only the encoding check locks.
static void scenario_split_disagrees(Env& env) {
	// PostgreSQL: SELECT E'<U+8868>' | SET TimeZone TO 'Asia/Tokyo' | SET search_path TO other.
	// Byte for byte: SELECT E'..; SET TimeZone TO 'Asia/Tokyo' -- ' | SELECT 2 | SET search_path TO other.
	static const char* const SJIS_SPLIT_Q =
		"SELECT E'\x95\x5c'; SET TimeZone TO 'Asia/Tokyo' -- ' ; SELECT 2\n; SET search_path TO other";
	std::string sjis_opts = LOGIN_OPTS;
	sjis_opts.replace(sjis_opts.find("client_encoding=UTF8"), strlen("client_encoding=UTF8"), "client_encoding=SJIS");
	const struct { const char* name; std::string opts; std::string q; std::vector<std::string> shows;
		std::vector<std::string> pre = {}; } cases[] = {
		{ "BEGIN ATOMIC bodies with columns labelled end and case", LOGIN_OPTS,
		  "SET TimeZone TO 'Europe/Paris'; CREATE OR REPLACE FUNCTION public.srt_b() RETURNS int LANGUAGE sql "
		  "BEGIN ATOMIC SELECT 1 AS end; SELECT 2 AS end; END; CREATE OR REPLACE FUNCTION public.srt_a() RETURNS int "
		  "LANGUAGE sql BEGIN ATOMIC SELECT 1 AS case; END; RESET TimeZone; SELECT 1 AS end; SET search_path TO other",
		  { "UTC", "other" } },
		{ "SJIS text ending in a backslash byte", sjis_opts, SJIS_SPLIT_Q, { "Asia/Tokyo", "other" } },
		// 0x83 0x5C is one SJIS character: the digest reads its 0x5C as an escape in E'..' and hides the RESET.
		{ "SJIS E'' text ending in a backslash byte, then RESET", sjis_opts, "SELECT E'\x83\x5c'; RESET TimeZone",
		  { "UTC", "\"$user\", public" }, { "SET TimeZone TO 'Europe/Paris'" } },
		// The client-only check is cached per client_encoding: a UTF8 multi-statement query first, then SJIS.
		{ "SJIS text ending in a backslash byte, after a switch from UTF8", LOGIN_OPTS, SJIS_SPLIT_Q,
		  { "Asia/Tokyo", "other" }, { "SET TimeZone TO 'UTC'; SELECT 1", "SET client_encoding TO 'SJIS'" } },
	};
	for (const auto& k : cases) {
		int hg = -2;
		std::vector<std::string> shown;
		std::string why, lwhy;
		try {
			if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, k.opts);
			for (const std::string& s : k.pre) why += fmt(run_frame(*p, { Q(s) }, 1));
			why += fmt(run_frame(*p, { Q(k.q) }, 1));
			shown = shows_values(run_frame(*p, { Q("SHOW TimeZone"), Q("SHOW search_path") }, 2));
			hg = locked_on_hostgroup(*p, why);
			p.reset();
			auto p2 = connect_to(true, LOGIN_OPTS);
			const Reply a = run_frame(*p2, SHOWS, 1);
			auto r = connect_to(false, LOGIN_OPTS);
			lwhy = diff({ run_frame(*r, SHOWS, 1) }, { a });
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
			lwhy = "not reached";
		}
		const bool good = hg >= 0 && shown == k.shows;
		ok(good, "%s | split disagrees (%s): locks, the client sees PostgreSQL's values", MODE, k.name);
		if (!good) diag("    locked_on_hostgroup %d, SHOW %s / %s: %s", hg, shown.size() > 0 ? shown[0].c_str() : "?",
			shown.size() > 1 ? shown[1].c_str() : "?", why.c_str());
		ok(lwhy.empty(), "%s | split disagrees (%s): the next client on that backend sees its own values", MODE, k.name);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	}
}

// Ruling 35: a query with a BEGIN ATOMIC body applies nothing, and after its ReadyForQuery locks unless it starts
// with CREATE and PostgreSQL completed at most 1 statement. Run inside BEGIN .. ROLLBACK, so the functions and
// the SET never stay on the pooled backend.
// - A CREATE FUNCTION alone (its "; END" makes D8 read it): no lock, the next statement runs, the session stays
//   unpinned.
// - A SET after the body: PostgreSQL ran 2 statements, so it locks; the client sees PostgreSQL's values inside
//   the transaction and after its ROLLBACK, and the next client on that backend sees its own.
// Ruling 36: the switch to fast forward for a COPY .. FROM .. STDIN match (it also takes a column named copy and
// a table aliased stdin; RE2 \b also splits `x$copy`) ends the request without its ReadyForQuery: a D8 query
// locks there, the same way.
static void scenario_atomic_body(Env& env) {
	{
		int hg = -2;
		std::string why;
		Reply c, s;
		try {
			if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			run_frame(*p, { Q("BEGIN") }, 1);
			c = run_frame(*p, { Q("CREATE FUNCTION public.srt_atomic1() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END") }, 2);
			s = run_frame(*p, { Q("SELECT 1") }, 3);
			run_frame(*p, { Q("ROLLBACK") }, 4);
			why = fmt(c) + " / " + fmt(s);
			hg = locked_on_hostgroup(*p, why);
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		const bool good = c.first_error.empty() && s.first_error.empty() && s.status == 'T' && hg == -1;
		ok(good, "%s | BEGIN ATOMIC: a lone CREATE FUNCTION does not lock, the next statement runs", MODE);
		if (!good) diag("    locked_on_hostgroup %d: %s", hg, why.c_str());
	}
	const struct { const char* name; const char* q; } locks[] = {
		{ "BEGIN ATOMIC: CREATE FUNCTION then SET locks", "CREATE FUNCTION public.srt_atomic2() RETURNS int LANGUAGE sql "
		  "BEGIN ATOMIC SELECT 1 AS case; END; SET search_path TO other" },
		{ "fast forward: BEGIN ATOMIC, then a COPY match through x$copy, then SET locks", "CREATE FUNCTION public.srt_rv_cp() "
		  "RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END; SELECT 1 AS x$copy FROM (SELECT 1) AS stdin; SET search_path TO other" },
		{ "fast forward: SET, then a COPY match (a column named copy) locks",
		  "SET search_path TO other; SELECT 1 AS copy FROM (SELECT 1) AS stdin" },
	};
	for (const auto& k : locks) {
		int hg = -2;
		std::string why, lwhy, sp_in = "?", sp_after = "?";
		try {
			if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			run_frame(*p, { Q("BEGIN") }, 1);
			why = fmt(run_frame(*p, { Q(k.q) }, 2));
			hg = locked_on_hostgroup(*p, why);
			const auto in = shows_values(run_frame(*p, { Q("SHOW search_path") }, 3));
			run_frame(*p, { Q("ROLLBACK") }, 4);
			const auto after = shows_values(run_frame(*p, { Q("SHOW search_path") }, 5));
			if (in.size() == 1) sp_in = in[0];
			if (after.size() == 1) sp_after = after[0];
			p.reset();
			auto p2 = connect_to(true, LOGIN_OPTS);
			const Reply a = run_frame(*p2, SHOWS, 1);
			auto r = connect_to(false, LOGIN_OPTS);
			lwhy = diff({ run_frame(*r, SHOWS, 1) }, { a });
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
			lwhy = "not reached";
		}
		const bool good = hg >= 0 && sp_in == "other" && sp_after == LOGIN_SHOWS[1] && lwhy.empty();
		ok(good, "%s | %s, the client sees PostgreSQL's values, the next client its own", MODE, k.name);
		if (!good) diag("    locked_on_hostgroup %d, search_path in the transaction '%s', after ROLLBACK '%s': %s; next client: %s",
			hg, sp_in.c_str(), sp_after.c_str(), why.c_str(), lwhy.c_str());
	}
}

// A simple Query holding COPY .. FROM STDIN: `rows` go after its CopyInResponse.
static Reply run_copy_in(PgConnection& c, const std::string& q, const std::string& rows) {
	c.sendQuery(q);
	Reply r;
	for (;;) {
		char type = 0;
		std::vector<uint8_t> buf;
		c.readMessage(type, buf);
		if (type == 'G') {
			c.sendMessage('d', std::vector<uint8_t>(rows.begin(), rows.end()));
			c.sendMessage('c', {});
		}
		if (add_message(r, type, buf)) return r;
	}
}

// D8, final review I3 and M6: which multi-statement queries lock the hostgroup. COPY without a SET or reset
// form goes on as before D8 (it never locked); with one it locks, as `RESET ..; COPY` did. An untracked SET
// found only by the scan (the query does not start with SET) and a SET whose value the validator refuses lock
// too: the backend then has the say.
// Task 9 (D8), on a backend another client opened: an untracked SET after a reset in one Query still locks, and
// the Npgsql pool reset gives the login value and does not lock.
static void scenario_d8_locks(Env& env) {
	// tz: the SHOW TimeZone after the query, nullptr not checked. other: the backend is opened with OTHER_OPTS.
	// pre: a Query the client runs first.
	const struct { const char* name; const char* q; bool copy; bool locks; const char* tz; const char* error;
		bool other = false; const char* pre = nullptr; } cases[] = {
		{ "BEGIN; COPY .. FROM STDIN; COMMIT does not lock", "BEGIN; COPY srt_copy FROM STDIN; COMMIT", true, false, "UTC", "" },
		{ "SET; COPY .. FROM STDIN locks", "SET TimeZone TO 'Europe/Paris'; COPY srt_copy FROM STDIN", true, true, "Europe/Paris", "" },
		{ "SELECT 1; SET work_mem TO '1MB' locks (scan bit only)", "SELECT 1; SET work_mem TO '1MB'", false, true, "UTC", "" },
		{ "SELECT 1; SET DateStyle TO 'bogus' locks (refused by the validator)", "SELECT 1; SET DateStyle TO 'bogus'", false, true, "UTC", "22023" },
		// Ruling 35/36: COPY takes the session to fast forward, where the count after the ReadyForQuery is never read:
		// it locks at the switch.
		{ "CREATE FUNCTION .. BEGIN ATOMIC ..; COPY .. FROM STDIN locks", "CREATE OR REPLACE FUNCTION public.srt_c() RETURNS int "
		  "LANGUAGE sql BEGIN ATOMIC SELECT 1; END; COPY srt_copy FROM STDIN", true, true, "UTC", "" },
		{ "RESET ALL; SET work_mem TO '1MB' still locks", "RESET ALL; SET work_mem TO '1MB'", false, true, nullptr, "", true },
		{ "Npgsql reset (SET SESSION AUTHORIZATION DEFAULT;RESET ALL;...) does not lock",
		  "SET SESSION AUTHORIZATION DEFAULT;RESET ALL;CLOSE ALL;UNLISTEN *;SELECT pg_advisory_unlock_all();DISCARD SEQUENCES;"
		  "DISCARD TEMP", false, false, "UTC", "", true, "SET TimeZone TO 'Europe/Paris'" },
		// ProxySQL answers an ignored setting alone and never sends it. In a query of more it reaches the backend: the
		// lock keeps that connection from the pool, or the next client would carry this name.
		{ "SET application_name ..; SELECT 1 locks (ignored setting)", "SET application_name TO 'srt_app'; SELECT 1", false, true, "UTC", "" },
		{ "SELECT 1; SET application_name .. locks (ignored setting)", "SELECT 1; SET application_name TO 'srt_app'", false, true, "UTC", "" },
	};
	for (const auto& k : cases) {
		int hg = -2;
		std::string tz = "?", rows = "?", why;
		Reply r;
		try {
			if (!backend_exec("TRUNCATE srt_copy")) throw PgException("cannot truncate srt_copy");
			if (!env.open_backend_as(k.other ? OTHER_OPTS : LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			if (k.pre) run_frame(*p, { Q(k.pre) }, 1);
			r = k.copy ? run_copy_in(*p, k.q, "1\n") : run_frame(*p, { Q(k.q) }, 1);
			why = fmt(r);
			const auto v = shows_values(run_frame(*p, { Q("SHOW TimeZone") }, 2));
			if (v.size() == 1) tz = v[0];
			hg = locked_on_hostgroup(*p, why);
			rows = rows_of("srt_copy");
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		const bool good = (k.locks ? hg >= 0 : hg == -1) && (!k.tz || tz == k.tz) && r.first_error == k.error && r.status == 'I' &&
			(!k.copy || rows == "1");
		ok(good, "%s | D8 %s", MODE, k.name);
		if (!good) diag("    locked_on_hostgroup %d, TimeZone '%s', rows '%s': %s", hg, tz.c_str(), rows.c_str(), why.c_str());
	}
}

// A COPY that cannot switch to fast forward (the client's next query came in the same write) is refused before
// it reaches the backend: the D8 batch it ends ran nothing, so it must not leave the session locked.
static void scenario_copy_switch_refused(Env& env) {
	int hg = -2;
	std::string why;
	Reply r;
	try {
		if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		p->beginBuffering();
		p->sendQuery("CREATE OR REPLACE FUNCTION public.srt_c() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END; "
			"COPY srt_copy FROM STDIN");
		p->sendQuery("SELECT 1");
		p->endBuffering();
		r = read_reply(*p, 2);
		why = fmt(r);
		hg = locked_on_hostgroup(*p, why);
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	const bool good = r.first_error == "08P01" && hg == -1;
	ok(good, "%s | a COPY refused at the switch to fast forward leaves the session unlocked", MODE);
	if (!good) diag("    locked_on_hostgroup %d: %s", hg, why.c_str());
}

// Task 7 fix round 1 (D2: no reset, nothing refused). A segment the client ends with Flush can leave the
// group open on no connection: ProxySQL answered it itself (the Parse of a statement already in the
// global cache), or it only parsed and described and its connection went back to the pool. The next
// segment's first message then runs on a pooled backend, and a setting that differs there is an ordinary
// sync, not a stale reset. postgres.js sends Parse, Describe, Flush for every query with an untyped
// parameter. In the released variant another client uses the one pooled connection in between and puts
// enable_seqscan back to its default there.
static void scenario_flush_segment_then_sync(Env& env) {
	static unsigned int seq = 0;
	for (const bool released : { false, true }) {
		std::string why;
		bool good = false;
		try {
			if (!env.open_backend_fresh()) throw PgException("cannot flush the pool");
			const std::string sql = "SELECT " + std::to_string(released ? 4343 : 4242) + " AS srt_flushprobe_" +
				std::to_string(getpid()) + "_" + std::to_string(++seq);
			if (released == false) {
				auto a = connect_to(true, LOGIN_OPTS);
				a->prepareStatement("srt_fp_a", sql, true);   // into the global statement cache; reads to ReadyForQuery
			}
			auto b = connect_to(true, LOGIN_OPTS);
			const Reply set = run_frame(*b, { Q("SET enable_seqscan TO off") }, 1);
			b->beginBuffering();
			b->prepareStatement("srt_fp_b", sql, false);
			if (released) b->describeStatement("srt_fp_b", false);
			b->sendFlush();
			b->endBuffering();
			// ParseComplete; with the Describe also ParameterDescription and RowDescription. No ReadyForQuery.
			Reply seg;
			for (const char want : released ? std::string("1tT") : std::string("1")) {
				char type = 0;
				std::vector<uint8_t> buf;
				b->readMessage(type, buf);
				add_message(seg, type, buf);
				if (type != want) throw PgException("first segment: got '" + std::string(1, type) + "' <" + fmt(seg) + ">");
			}
			if (released) {
				auto c = connect_to(true, LOGIN_OPTS);
				const Reply other = run_frame(*c, { Q("SELECT 1") }, 1);
				if (!other.first_error.empty()) throw PgException("other client: " + fmt(other));
			}
			b->beginBuffering();
			b->bindStatement("srt_fp_b", "", {});
			b->describePortal("", false);
			b->executePortal("", 0, false);
			b->sendSync();
			b->endBuffering();
			const Reply r = read_reply(*b, 1);
			const Reply sh = run_frame(*b, { C("SHOW enable_seqscan") }, 2);
			const std::string row = std::string("D(") + (released ? "4343" : "4242") + ")";
			good = set.first_error.empty() && r.first_error.empty() && r.status == 'I' &&
				std::find(r.msgs.begin(), r.msgs.end(), row) != r.msgs.end() && shows_values(sh) == std::vector<std::string>{ "off" };
			why = "segment <" + fmt(seg) + ">, frame <" + fmt(r) + ">, SHOW <" + fmt(sh) + ">";
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(good, "%s | Flush segment %s, then a frame on a pooled backend with another enable_seqscan: synced, not refused",
			MODE, released ? "that only parsed and described, released" : "answered locally (cached Parse)");
		if (!good) diag("    %s", why.c_str());
	}
}

// Whether the client was told a start value of the OTHER backend.
static bool reports_start_value(const Reply& r) {
	for (const auto& prm : r.params)
		if ((prm.first == "TimeZone" && prm.second == "Asia/Tokyo") || (prm.first == "search_path" && norm(prm.second) == "sa"))
			return true;
	return false;
}

// B4 (D2 + D5): the backend dies after the frame's RESET ALL ran. Outside a transaction ProxySQL ends the
// client's session, as PostgreSQL's FATAL does: either when the error reaches a statement (no retry with
// unsynced work held), or when the held backend breaks while the client is idle (PgSQL_Thread, "broken idle
// connection"). Inside one, pgsql-preserve_client_on_broken_backend_in_tx (default on) keeps the client: the
// transaction is poisoned, and its ROLLBACK must leave the values of BEGIN, as on PostgreSQL.
// The client of the two self-terminating cases logs in without extra_float_digits: it is never a startup
// option, so after RESET ALL the backend would hold the server default and the strict rule would refuse the
// statement after it. Without it the copies stay equal on a backend opened with the client's values.
static void scenario_reset_all_backend_death(Env& env) {
	std::string opts = LOGIN_OPTS;
	opts.erase(opts.find(" -c extra_float_digits=3"));
	const Frame kill_after_reset = { C("RESET ALL"), C("SELECT pg_terminate_backend(pg_backend_pid())") };
	auto report = [](bool good, const char* label, const std::string& why) {
		ok(good, "%s | B4 backend dies (%s)", MODE, label);
		if (!good) diag("    %s", why.c_str());
		const std::string lwhy = next_client_diff();
		ok(lwhy.empty(), "%s | B4 backend dies (%s): the next client sees its own values", MODE, label);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	};
	{
		const char* label = "in a transaction, by the statement after RESET ALL: poisoned, ROLLBACK gives the values of BEGIN";
		std::string why, told = "(none)", tracked = "?";
		bool good = false;
		try {
			if (!env.open_backend_as(opts)) throw PgException("cannot open the backend");
			auto p = connect_to(true, opts);
			std::vector<Reply> rs;
			rs.push_back(run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'") }, 1));
			rs.push_back(run_frame(*p, { C("BEGIN") }, 2));
			p->beginBuffering();
			emit_frame(*p, kill_after_reset, 3);
			p->endBuffering();
			rs.push_back(read_quiet(*p, 1500));
			rs.push_back(run_frame(*p, { Q("ROLLBACK") }, 4));
			const Reply sh = run_frame(*p, SH, 5);
			const Reply& died = rs[2];
			const Reply& rb = rs[3];
			// The last TimeZone the client was told must be the one it has.
			for (const auto& r : rs)
				for (const auto& prm : r.params)
					if (prm.first == "TimeZone") told = prm.second;
			json j;
			if (internal_session(*p, j, why) && j["client"]["conn"].contains("TimeZone")) tracked = j["client"]["conn"]["TimeZone"];
			// 0A000 would be the strict rule: then the backend never died.
			good = !died.first_error.empty() && died.first_error != "0A000" && died.status == 'E' && rb.status == 'I' &&
				shows_values(sh) == std::vector<std::string>{ "Europe/Paris" } && told == "Europe/Paris" && tracked == "Europe/Paris";
			why += "died <" + fmt(died) + ">, ROLLBACK <" + fmt(rb) + ">, SHOW <" + fmt(sh) + ">, last told TimeZone '" + told +
				"', tracked '" + tracked + "'";
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		report(good, label, why);
	}
	{
		const char* label = "outside a transaction, by the statement after RESET ALL: the client loses its connection";
		std::string why;
		bool closed = false;
		try {
			if (!env.open_backend_as(opts)) throw PgException("cannot open the backend");
			auto p = connect_to(true, opts);
			const Reply set = run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
			if (!set.first_error.empty()) throw PgException("SET: " + fmt(set));
			try {
				p->beginBuffering();
				emit_frame(*p, kill_after_reset, 2);
				p->endBuffering();
				why = "frame <" + fmt(read_quiet(*p, 1500)) + ">";
				why += ", then SHOW <" + fmt(run_frame(*p, SH, 3)) + ">";
			} catch (const std::exception& e) {
				closed = connection_closed(e);
				if (!closed) why += std::string(" not closed: ") + e.what();
			}
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		report(closed, label, why);
	}
	{
		const char* label = "between RESET ALL + Flush and Sync, killed from outside: the client loses its connection";
		std::string why, before_kill = "?";
		bool good = false;
		try {
			if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			const Reply set = run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
			if (!set.first_error.empty()) throw PgException("SET: " + fmt(set));
			// Schema-qualified: ProxySQL answers a query that starts with "SELECT pg_backend_pid()" itself.
			const std::vector<std::string> pid = shows_values(run_frame(*p, { C("SELECT pg_catalog.pg_backend_pid()") }, 2));
			if (pid.size() != 1) throw PgException("no backend pid");
			p->beginBuffering();
			p->prepareStatement("srt_bd", "RESET ALL", false);
			p->bindStatement("srt_bd", "", {});
			p->executePortal("", 0, false);
			p->sendFlush();
			p->endBuffering();
			Reply seg;
			for (char type = 0; type != 'C';) {
				std::vector<uint8_t> buf;
				p->readMessage(type, buf);
				add_message(seg, type, buf);
				if (type == 'E' || type == 'Z') throw PgException("RESET ALL segment: <" + fmt(seg) + ">");
			}
			// The frame must still be open there: the RESET ALL ran in its implicit transaction. The state is
			// 'active', not 'idle in transaction': PostgreSQL goes idle only when it sends ReadyForQuery.
			before_kill = backend_scalar("SELECT state || ', in a transaction: ' || (xact_start IS NOT NULL) "
			                             "FROM pg_stat_activity WHERE pid = " + pid[0], "(gone)");
			if (!backend_exec("SELECT pg_terminate_backend(" + pid[0] + ")")) throw PgException("cannot kill the backend");
			for (int i = 0; i < 50 && backend_scalar("SELECT count(*) FROM pg_stat_activity WHERE pid = " + pid[0], "?") != "0"; i++)
				usleep(100 * 1000);
			Reply after;
			bool closed = false;
			try {
				p->sendSync();
				after = read_quiet(*p, 1500);
				after = run_frame(*p, SH, 3);
			} catch (const std::exception& e) {
				closed = connection_closed(e);
				if (!closed) why += std::string("not closed: ") + e.what() + ", ";
			}
			// Before the connection went, the client must not have been told the backend's start values.
			good = before_kill == "active, in a transaction: true" && closed && !reports_start_value(seg) && !reports_start_value(after);
			why += "backend before the kill '" + before_kill + "', closed " + (closed ? "yes" : "no") + ", segment <" + fmt(seg) +
				">, after the kill <" + fmt(after) + ">";
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		report(good, label, why);
	}
}

// B4 in a locked session: SET work_mem locks the hostgroup, and nothing syncs the backend after that.
// - other start values: an extended RESET ALL would leave the backend at them, so it is refused (0A000)
//   and changes nothing.
// - the client's own start values: it runs, and every reply has PostgreSQL's messages.
// ParameterStatus is not compared: in libpq backend mode a locked session relays none (the SET is not tracked
// there, so D7 has nothing to report). That predates this change; locked sessions are deferred (spec section 4).
static void scenario_locked_reset_all(Env& env) {
	auto msgs_diff = [](const std::vector<Reply>& ref, const std::vector<Reply>& px) -> std::string {
		for (size_t i = 0; i < ref.size() || i < px.size(); i++)
			if (i >= ref.size() || i >= px.size() || ref[i].msgs != px[i].msgs)
				return "frame " + std::to_string(i + 1) + ": REF <" + (i < ref.size() ? fmt(ref[i]) : "(missing)") +
				       "> / PROXY <" + (i < px.size() ? fmt(px[i]) : "(missing)") + ">";
		return "";
	};
	const std::vector<Frame> frames = {
		{ C("SET work_mem TO '1MB'") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET ALL") },
		{ C("SHOW TimeZone"), C("SHOW work_mem") },
	};
	for (const bool same : { false, true }) {
		const char* label = same ? "same-values backend: runs as on PostgreSQL" : "other start values: refused, nothing changes";
		int hg = -2;
		std::string why;
		bool good = false;
		try {
			if (!env.open_backend_as(same ? LOGIN_OPTS : OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			std::vector<Reply> px, ref;
			px.push_back(run_frame(*p, frames[0], 1));
			hg = locked_on_hostgroup(*p, why);
			for (size_t i = 1; i < frames.size(); i++) px.push_back(run_frame(*p, frames[i], (int)i + 1));
			auto r = connect_to(false, LOGIN_OPTS);
			for (size_t i = 0; i < frames.size(); i++) ref.push_back(run_frame(*r, frames[i], (int)i + 1));
			if (same) {
				const std::string d = msgs_diff(ref, px);
				why += " " + d;
				good = hg >= 0 && d.empty();
			} else {
				const std::string d = msgs_diff({ ref[0], ref[1] }, { px[0], px[1] });
				good = hg >= 0 && d.empty() && px[2].first_error == "0A000" && px[2].status == 'I' &&
					compared_params(px[2]).empty() && shows_values(px[3]) == std::vector<std::string>{ "Europe/Paris", "1MB" };
				why += " " + d + " refused frame <" + fmt(px[2]) + ">, SHOW <" + fmt(px[3]) + ">";
			}
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(good, "%s | B4 locked session, extended RESET ALL, %s", MODE, label);
		if (!good) diag("    locked_on_hostgroup %d:%s", hg, why.c_str());
		const std::string lwhy = next_client_diff();
		ok(lwhy.empty(), "%s | B4 locked session, extended RESET ALL, %s: the next client sees its own values", MODE, label);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	}
}

// B5 with set_config(), tracked only with pgsql-set_parser_algorithm=3 (a TimeZone one always locks, so
// search_path, DateStyle and IntervalStyle). After an aborted transaction, a set_config() that runs after the
// frame's or the Query's COMMIT / ROLLBACK / ROLLBACK TO is tracked as a SET is; one inside the failed
// transaction is refused by PostgreSQL and changes nothing. Each case runs against PostgreSQL (run_case()).
static std::vector<Frame> sc_aborted_then(std::vector<Frame> tail, bool in_savepoint = false) {
	std::vector<Frame> f = { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET search_path TO public") } };
	if (in_savepoint) {
		f.push_back({ C("SAVEPOINT a") });
		f.push_back({ C("SET search_path TO sb") });
	}
	f.push_back({ C(EXT_ERROR) });
	f.insert(f.end(), tail.begin(), tail.end());
	return f;
}

static const std::vector<Case>& set_config_cases() {
	static const std::vector<Case> v = {
		{ "set_config: aborted, [ROLLBACK, set_config(search_path)]", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("ROLLBACK"), C("SELECT set_config('search_path', 'sc', false)") }, SHOWS }) },
		{ "set_config: same-values backend: aborted, [ROLLBACK, set_config(search_path)]", Backend::SAME, 0, 0,
		  sc_aborted_then({ { C("ROLLBACK"), C("SELECT set_config('search_path', 'sc', false)") }, SHOWS }) },
		{ "set_config: aborted, [COMMIT, set_config(DateStyle)]", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("COMMIT"), C("SELECT set_config('DateStyle', 'German', false)") }, SHOWS }) },
		{ "set_config: aborted, [ABORT, set_config(IntervalStyle)]", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("ABORT"), C("SELECT set_config('IntervalStyle', 'iso_8601', false)") }, SHOWS }) },
		{ "set_config: aborted in savepoint, [ROLLBACK TO a, set_config(search_path)], COMMIT", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("ROLLBACK TO a"), C("SELECT set_config('search_path', 'sc', false)") }, { C("COMMIT") }, SHOWS }, true) },
		{ "set_config: aborted, [COMMIT AND CHAIN, set_config(search_path)], ROLLBACK", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("COMMIT AND CHAIN"), C("SELECT set_config('search_path', 'sc', false)") }, { C("ROLLBACK") }, SHOWS }) },
		{ "set_config: aborted, set_config refused, ROLLBACK", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("SELECT set_config('search_path', 'sc', false)") }, { C("ROLLBACK") }, SHOWS }) },
		{ "set_config: aborted, [ROLLBACK, set_config(search_path, is_local)]", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("ROLLBACK"), C("SELECT set_config('search_path', 'sc', true)") }, SHOWS }) },
		// Control: the same shape in a healthy session.
		{ "set_config: healthy, [SELECT 1, set_config(search_path)]", Backend::OTHER, 0, 0,
		  { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SELECT 1"), C("SELECT set_config('search_path', 'sc', false)") }, SHOWS } },
		// B6: the frame's error undoes a set_config() in it, as it undoes a SET.
		{ "set_config: B6 [set_config(search_path), error]", Backend::OTHER, 0, 0,
		  { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SELECT set_config('search_path', 'sc', false)"), C(EXT_ERROR) }, SHOWS } },
		{ "set_config: B6 [SET TimeZone, set_config(DateStyle), error]", Backend::OTHER, 0, 0,
		  { { C("SET TimeZone TO 'Europe/Paris'"), C("SELECT set_config('DateStyle', 'German', false)"), C(EXT_ERROR) }, SHOWS } },
	};
	return v;
}
static const int SET_CONFIG_CHECKS = 11 * 2 * 2;   // cases x (extended, simple) x (frames, next client)

// A simple Query of more than one statement holding set_config() locks the session, in a failed transaction as
// in a healthy one: ParserSQL cannot follow it. The backend is then authoritative: replies and SHOW values are
// PostgreSQL's. A locked session keeps no tracked copy and, in libpq backend mode, relays no ParameterStatus
// (locked sessions are deferred, spec section 4), so neither is compared.
static bool simple_set_config_multi(const Case& k) {
	for (const auto& f : k.frames)
		for (const auto& it : f)
			if (it.k == K::Q && it.a.find("set_config") != std::string::npos && it.a.find(';') != std::string::npos) return true;
	return false;
}

static void run_locked_case(Env& env, const Case& k) {
	std::string why;
	bool good = false;
	int hg = -2;
	try {
		auto r = connect_to(false, LOGIN_OPTS);
		std::vector<Reply> ref, px;
		for (size_t i = 0; i < k.frames.size(); i++) ref.push_back(run_frame(*r, k.frames[i], (int)i + 1));
		if (!env.open_backend_as(k.backend == Backend::OTHER ? OTHER_OPTS : LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		for (size_t i = 0; i < k.frames.size(); i++) px.push_back(run_frame(*p, k.frames[i], (int)i + 1));
		hg = locked_on_hostgroup(*p, why);
		std::string d;
		for (size_t i = 0; i < ref.size() && d.empty(); i++)
			if (ref[i].msgs != px[i].msgs) d = "frame " + std::to_string(i + 1) + ": REF <" + fmt(ref[i]) + "> / PROXY <" + fmt(px[i]) + ">";
		good = hg >= 0 && d.empty();
		why += " " + d;
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	ok(good, "%s | %s | locks, replies as on PostgreSQL", MODE, k.name);
	if (!good) diag("    locked_on_hostgroup %d:%s", hg, why.c_str());
	const std::string lwhy = next_client_diff();
	ok(lwhy.empty(), "%s | %s | next client", MODE, k.name);
	if (!lwhy.empty()) diag("    %s", lwhy.c_str());
}

// D8: in one Query, a partial DateStyle SET after a transaction statement locks (classify_multi_set()): that
// statement may have undone the DateStyle it would be filled from. The simple variants of the "B8 txn:" cases.
static const int DATESTYLE_AFTER_TXN_CASES = 3;

static void scenario_datestyle_after_txn_locks(Env& env) {
	int n = 0;
	for (const Case& k : CASES) {
		if (strncmp(k.name, "B8 txn: ", 8) != 0) continue;
		Case in = k, v;
		in.simple_refuse = 0;
		to_simple(in, v);
		const std::string name = std::string("simple variant: ") + k.name;
		v.name = name.c_str();
		run_locked_case(env, v);
		n++;
	}
	if (n != DATESTYLE_AFTER_TXN_CASES) BAIL_OUT("%d \"B8 txn:\" cases, the plan counts %d", n, DATESTYLE_AFTER_TXN_CASES);
}

static void scenario_set_config_after_abort(Env& env) {
	std::string saved = adminScalar(env.admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-set_parser_algorithm'");
	if (saved.empty()) saved = "2";
	if (!execAdmin(env.admin, "SET pgsql-set_parser_algorithm=3") || !execAdmin(env.admin, "LOAD PGSQL VARIABLES TO RUNTIME")) {
		// A SET that worked before a failed LOAD stays staged: the next mode would read it as the saved value.
		execAdmin(env.admin, "SET pgsql-set_parser_algorithm=" + saved);
		skip(SET_CONFIG_CHECKS, "cannot turn set_config() tracking on");
		return;
	}
	for (const Case& k : set_config_cases()) {
		run_case(env, k, MODE);
		Case v;
		if (to_simple(k, v)) {
			const std::string name = std::string("simple variant: ") + k.name;
			v.name = name.c_str();
			if (simple_set_config_multi(v)) run_locked_case(env, v);
			else run_case(env, v, MODE);
		}
	}
	execAdmin(env.admin, "SET pgsql-set_parser_algorithm=" + saved);
	execAdmin(env.admin, "LOAD PGSQL VARIABLES TO RUNTIME");
}

// B6 when ProxySQL fails the frame itself: a query rule's error_msg refuses a statement after a SET in the same
// frame. PostgreSQL rolls a frame's implicit transaction back when one of its statements fails, and ProxySQL
// drops the backend that ran the SET (reset_extended_query_frame()). The client must end up as after
// [SET, SELECT 1/0] on PostgreSQL: the SET undone, no ParameterStatus for it, and no snapshot left behind for a
// later transaction (BEGIN, SET, ROLLBACK must come back to the values before the frame).
static void scenario_rule_error_after_set(Env& env) {
	const std::string marker = "srt_b6_rule_blocked";
	const std::string rule_id = "9661";
	// A rule this test did not insert (the INSERT fails on its id) is never deleted.
	if (!execAdmin(env.admin, "INSERT INTO pgsql_query_rules (rule_id, active, match_pattern, error_msg, apply) VALUES (" +
	        rule_id + ",1,'" + marker + "','blocked by rule',1)")) {
		skip(4, "cannot add the query rule");
		return;
	}
	if (!execAdmin(env.admin, "LOAD PGSQL QUERY RULES TO RUNTIME")) {
		execAdmin(env.admin, "DELETE FROM pgsql_query_rules WHERE rule_id=" + rule_id);
		skip(4, "cannot load the query rule");
		return;
	}
	const std::vector<Frame> tail = { { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS };
	for (const bool same : { false, true }) {
		const char* label = same ? "same-values backend" : "other start values";
		std::string why;
		bool good = false;
		try {
			auto r = connect_to(false, LOGIN_OPTS);
			std::vector<Reply> ref;
			ref.push_back(run_frame(*r, { C("SET TimeZone TO 'Europe/Paris'"), C(EXT_ERROR) }, 1));
			for (size_t i = 0; i < tail.size(); i++) ref.push_back(run_frame(*r, tail[i], (int)i + 2));
			if (!env.open_backend_as(same ? LOGIN_OPTS : OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			std::vector<Reply> px;
			px.push_back(run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'"), C("SELECT '" + marker + "'") }, 1));
			for (size_t i = 0; i < tail.size(); i++) px.push_back(run_frame(*p, tail[i], (int)i + 2));
			const Reply& blocked = px[0];
			// 42501: the rule's error_msg (handler_WCD_SS_MCQ_qpo_error_msg()), not a backend error.
			const bool blocked_ok = blocked.first_error == "42501" && blocked.status == 'I' && compared_params(blocked).empty();
			const std::string d = diff(std::vector<Reply>(ref.begin() + 1, ref.end()), std::vector<Reply>(px.begin() + 1, px.end()));
			good = blocked_ok && d.empty();
			why = "blocked frame <" + fmt(blocked) + ">" + (d.empty() ? "" : ", then " + d);
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(good, "%s | B6 a query rule fails the frame after its SET, %s: the SET is undone", MODE, label);
		if (!good) diag("    %s", why.c_str());
		const std::string lwhy = next_client_diff();
		ok(lwhy.empty(), "%s | B6 a query rule fails the frame after its SET, %s: the next client sees its own values", MODE, label);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	}
	execAdmin(env.admin, "DELETE FROM pgsql_query_rules WHERE rule_id=" + rule_id);
	execAdmin(env.admin, "LOAD PGSQL QUERY RULES TO RUNTIME");
}

// B6 with the error in a Flush segment: the client sends [SET, error, Flush] and reads the error before it
// sends Sync. PostgreSQL's frame is not over until the Sync, and the SET must still be undone. In libpq backend
// mode the error is handled after the connection has left pipeline mode, and the tracker resolves the frame's
// snapshot there. In native mode the error goes to reset_extended_query_frame(), and the snapshot is resolved
// at the Sync's ReadyForQuery. Everything is compared with the same sequence sent straight to PostgreSQL: the
// segment, the Sync's reply and the values after it.
static void scenario_error_in_flush_segment(Env& env) {
	auto run = [](PgConnection& c) {
		std::vector<Reply> out;
		c.beginBuffering();
		c.prepareStatement("srt_b6f_set", "SET TimeZone TO 'Europe/Paris'", false);
		c.bindStatement("srt_b6f_set", "", {});
		c.executePortal("", 0, false);
		c.prepareStatement("srt_b6f_err", EXT_ERROR, false);
		c.bindStatement("srt_b6f_err", "", {});
		c.executePortal("", 0, false);
		c.sendFlush();
		c.endBuffering();
		Reply seg;
		for (char type = 0; type != 'E';) {
			std::vector<uint8_t> buf;
			c.readMessage(type, buf);
			add_message(seg, type, buf);
			if (type == 'Z') throw PgException("ReadyForQuery before the error: <" + fmt(seg) + ">");
		}
		out.push_back(seg);
		c.sendSync();
		out.push_back(read_reply(c, 1));
		out.push_back(run_frame(c, SHOWS, 3));
		return out;
	};
	for (const bool same : { false, true }) {
		const char* label = same ? "same-values backend" : "other start values";
		std::string why;
		bool good = false;
		try {
			auto r = connect_to(false, LOGIN_OPTS);
			const std::vector<Reply> ref = run(*r);
			if (!env.open_backend_as(same ? LOGIN_OPTS : OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			const std::vector<Reply> px = run(*p);
			why = diff(ref, px);
			good = why.empty();
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(good, "%s | B6 [SET, error, Flush], Sync after the error is read, %s: as on PostgreSQL", MODE, label);
		if (!good) diag("    %s", why.c_str());
		const std::string lwhy = next_client_diff();
		ok(lwhy.empty(), "%s | B6 [SET, error, Flush], Sync after the error is read, %s: the next client sees its own values", MODE, label);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	}
}

// The reset of a Flush segment that then fails: PostgreSQL ignores the rest until the Sync, and ProxySQL answers
// that Sync itself. The reset's filter on the backend's ParameterStatus ends with the group, so the frames after
// it report their settings as PostgreSQL does. Same-values backend: on another one the strict rule refuses the
// error statement after the reset. Compared with the same sequence sent straight to PostgreSQL.
static void scenario_reset_error_in_flush_segment(Env& env) {
	auto run = [](PgConnection& c) {
		std::vector<Reply> out;
		out.push_back(run_frame(c, { C("SET TimeZone TO 'Europe/Paris'") }, 1));
		c.beginBuffering();
		c.prepareStatement("srt_rf_reset", "RESET TimeZone", false);
		c.bindStatement("srt_rf_reset", "", {});
		c.executePortal("", 0, false);
		c.prepareStatement("srt_rf_err", EXT_ERROR, false);
		c.bindStatement("srt_rf_err", "", {});
		c.executePortal("", 0, false);
		c.sendFlush();
		c.endBuffering();
		Reply seg;
		for (char type = 0; type != 'E';) {
			std::vector<uint8_t> buf;
			c.readMessage(type, buf);
			add_message(seg, type, buf);
			if (type == 'Z') throw PgException("ReadyForQuery before the error: <" + fmt(seg) + ">");
		}
		out.push_back(seg);
		c.sendSync();
		out.push_back(read_reply(c, 1));
		out.push_back(run_frame(c, { C("SET TimeZone TO 'Asia/Tokyo'") }, 4));
		out.push_back(run_frame(c, { Q("SET TimeZone TO 'Europe/Madrid'") }, 5));
		out.push_back(run_frame(c, { C("RESET TimeZone") }, 6));
		out.push_back(run_frame(c, SHOWS, 7));
		return out;
	};
	std::string why;
	bool good = false;
	try {
		auto r = connect_to(false, LOGIN_OPTS);
		const std::vector<Reply> ref = run(*r);
		if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		const std::vector<Reply> px = run(*p);
		why = diff(ref, px);
		good = why.empty();
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	ok(good, "%s | [RESET, error, Flush], Sync, then more frames: ParameterStatus as on PostgreSQL", MODE);
	if (!good) diag("    %s", why.c_str());
	const std::string lwhy = next_client_diff();
	ok(lwhy.empty(), "%s | [RESET, error, Flush], Sync, then more frames: the next client sees its own values", MODE);
	if (!lwhy.empty()) diag("    %s", lwhy.c_str());
}

// SELECT pg_backend_pid() is answered by ProxySQL, but only as a statement alone: a query with more statements
// goes to the backend, and its RESET runs and is tracked.
static void scenario_pid_then_reset(Env& env) {
	std::string tz = "?", why;
	Reply r;
	// The second: 'C:\' ends at its quote (standard_conforming_strings on), so the digest holds the RESET too.
	for (const char* q : { "SELECT pg_backend_pid(); RESET TimeZone", "SELECT pg_backend_pid(), 'C:\\'; RESET TimeZone" }) {
		tz = "?", why.clear();
		r = Reply{};
		try {
			if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			run_frame(*p, { Q("SET TimeZone TO 'Europe/Paris'") }, 1);
			r = run_frame(*p, { Q(q) }, 2);
			why = fmt(r);
			const auto v = shows_values(run_frame(*p, { Q("SHOW TimeZone") }, 3));
			if (v.size() == 1) tz = v[0];
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		const bool good = r.first_error.empty() && std::count(r.msgs.begin(), r.msgs.end(), "C(RESET)") == 1 && tz == "UTC";
		ok(good, "%s | %s runs the RESET", MODE, q);
		if (!good) diag("    TimeZone '%s': %s", tz.c_str(), why.c_str());
	}

	// The same with the ';' past query_digests_max_query_length: the digest is cut before it, the query is not.
	tz = "?", why.clear();
	r = Reply{};
	try {
		const std::string len = adminScalar(env.admin,
			"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-query_digests_max_query_length'");
		const size_t max_len = len.empty() ? 65000 : (size_t)atol(len.c_str());
		// A quoted alias stays in the digest. PostgreSQL cuts it to 63 bytes, with a NOTICE the reply drops.
		const std::string q = "SELECT pg_backend_pid() AS \"" + std::string(max_len + 64, 'x') + "\"; RESET TimeZone";
		if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		run_frame(*p, { Q("SET TimeZone TO 'Europe/Paris'") }, 1);
		r = run_frame(*p, { Q(q) }, 2);
		why = fmt(r);
		const auto v = shows_values(run_frame(*p, { Q("SHOW TimeZone") }, 3));
		if (v.size() == 1) tz = v[0];
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	const bool long_good = r.first_error.empty() && std::count(r.msgs.begin(), r.msgs.end(), "C(RESET)") == 1 && tz == "UTC";
	ok(long_good, "%s | SELECT pg_backend_pid() AS <alias past the digest limit>; RESET TimeZone runs the RESET", MODE);
	if (!long_good) diag("    TimeZone '%s': %s", tz.c_str(), why.substr(0, 400).c_str());
}

// pgsql-query_digests_keep_comment keeps a leading block comment in the digest: a SET or RESET behind one is
// tracked as without it.
static void scenario_comment_led_set_reset(Env& env) {
	const std::string saved = adminScalar(env.admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-query_digests_keep_comment'");
	// Without keep_comment on, the three checks below would pass without testing it.
	const bool set_up = saved.empty() == false && execAdmin(env.admin, "SET pgsql-query_digests_keep_comment='true'") &&
		execAdmin(env.admin, "LOAD PGSQL VARIABLES TO RUNTIME");
	auto tracked_tz = [](PgConnection& c, std::string& why) {
		nlohmann::json j;
		if (!internal_session(c, j, why)) return std::string("?");
		const nlohmann::json& cc = j["client"]["conn"];
		return (cc.is_object() && cc.contains("TimeZone") && cc["TimeZone"].is_string()) ? cc["TimeZone"].get<std::string>() : std::string("(absent)");
	};
	std::string after_set = "?", after_reset = "?", after_long = "?", why;
	try {
		if (!set_up) throw PgException("cannot turn pgsql-query_digests_keep_comment on");
		if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		why += fmt(run_frame(*p, { Q("/* c */ SET TimeZone TO 'Europe/Paris'") }, 1));
		after_set = tracked_tz(*p, why);
		why += " | " + fmt(run_frame(*p, { Q("SET TimeZone TO 'Asia/Tokyo'") }, 2));
		why += " | " + fmt(run_frame(*p, { Q("/* c */ RESET TimeZone") }, 3));
		after_reset = tracked_tz(*p, why);
		// A comment over FIRST_COMMENT_MAX_LENGTH loses its "*/" in the digest: the RESET after it is still found.
		why += " | " + fmt(run_frame(*p, { Q("SET TimeZone TO 'Asia/Tokyo'") }, 4));
		why += " | " + fmt(run_frame(*p, { Q("SELECT 1; /*" + std::string(1100, 'x') + "*/ RESET TimeZone") }, 5));
		after_long = tracked_tz(*p, why);
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	if (!execAdmin(env.admin, "SET pgsql-query_digests_keep_comment='" + (saved.empty() ? std::string("false") : saved) + "'") ||
	    !execAdmin(env.admin, "LOAD PGSQL VARIABLES TO RUNTIME")) {
		// The later checks would run with keep_comment still on.
		after_long = "?";
		why += " | cannot restore pgsql-query_digests_keep_comment";
	}
	ok(norm(after_set) == "europe/paris", "%s | keep_comment: /* c */ SET TimeZone is tracked", MODE);
	ok(after_reset == "UTC", "%s | keep_comment: /* c */ RESET TimeZone is tracked", MODE);
	ok(after_long == "UTC", "%s | keep_comment: SELECT 1; /* long comment */ RESET TimeZone is tracked", MODE);
	if (norm(after_set) != "europe/paris" || after_reset != "UTC" || after_long != "UTC")
		diag("    tracked after the SET '%s', after the RESET '%s', after the long-comment RESET '%s': %s",
			after_set.c_str(), after_reset.c_str(), after_long.c_str(), why.c_str());
}

int main(int, char**) {
	int runs = 0;
	for (const auto& k : CASES) {
		Case v;
		runs += to_simple(k, v) ? 2 : 1;
	}
	// Differential: 3 for the self-check, 2 per case run in each backend mode. Scenarios: per backend mode.
	plan(3 + 2 * runs * 2 + (CHECKS_PER_MODE + SET_CONFIG_CHECKS) * 2);
	if (cl.getEnv()) return exit_status();
	diag("%zu cases, %d runs per backend mode", CASES.size(), runs);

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

	// Fixtures on PostgreSQL itself: a TEMP table would pin the session. srt_du is for "COMMIT that fails
	// (deferred unique)", the others for the scenarios.
	if (!backend_exec("DROP TABLE IF EXISTS srt_du") ||
	    !backend_exec("CREATE TABLE srt_du (x int UNIQUE DEFERRABLE INITIALLY DEFERRED)") ||
	    !backend_exec("DROP TABLE IF EXISTS srt_b1") || !backend_exec("CREATE TABLE srt_b1 (id int)") ||
	    !backend_exec("DROP TABLE IF EXISTS srt_poison") || !backend_exec("CREATE TABLE srt_poison (id int)") ||
	    !backend_exec("DROP TABLE IF EXISTS srt_copy") || !backend_exec("CREATE TABLE srt_copy (id int)")) {
		cleanup();
		BAIL_OUT("cannot create the fixture tables on the backend");
	}
	const std::string max_prepared = backend_scalar("SHOW max_prepared_transactions", "?");

	if (native_supported && !setNativeMode(admin, false)) { cleanup(); BAIL_OUT("cannot set the backend protocol"); }
	self_check(env);

	static const char* MODE_NAME[2] = { "libpq", "native" };
	// A case or scenario catches its own errors; anything that still escapes must not skip the cleanup.
	try {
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
				for (const FramesException& e : EXCEPTIONS)
					if (strcmp(k.name, e.case_name) == 0 && (e.mode == nullptr || strcmp(e.mode, MODE_NAME[mode]) == 0))
						reason = e.reason;
				run_case(env, k, MODE_NAME[mode], reason);
			}
		};
		for (const auto& k : CASES) {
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

	// The scenarios, after every differential case.
	for (int mode = 0; mode < 2; mode++) {
		const bool native = (mode == 1);
		if (native && !native_supported) {
			skip(CHECKS_PER_MODE + SET_CONFIG_CHECKS, "native backend protocol is unavailable");
			continue;
		}
		if (native_supported && !setNativeMode(admin, native)) { cleanup(); BAIL_OUT("cannot set the backend protocol"); }
		if (!env.open_backend_fresh()) { cleanup(); BAIL_OUT("cannot flush the backend pool"); }
		MODE = MODE_NAME[mode];
		scenario_b1(env);
		scenario_b8_one_set(env);
		scenario_b11_enabled(env);
		scenario_q_mid_group(env);
		scenario_poisoned_after_refusal(env);
		scenario_pipelined_frames_one_write(env);
		scenario_pg18_search_path(env);
		scenario_long_reset_query(env);
		scenario_split_disagrees(env);
		scenario_d8_locks(env);
		scenario_copy_switch_refused(env);
		scenario_atomic_body(env);
		scenario_flush_segment_then_sync(env);
		scenario_reset_all_backend_death(env);
		scenario_locked_reset_all(env);
		scenario_set_config_after_abort(env);
		scenario_rule_error_after_set(env);
		scenario_error_in_flush_segment(env);
		scenario_reset_error_in_flush_segment(env);
		scenario_pid_then_reset(env);
		scenario_comment_led_set_reset(env);
		scenario_datestyle_after_txn_locks(env);
	}
	} catch (const std::exception& e) {
		cleanup();
		BAIL_OUT("unexpected exception: %s", e.what());
	}

	// A fixture left behind stays on the shared PostgreSQL: say so.
	for (const char* drop : { "DROP TABLE IF EXISTS srt_du", "DROP TABLE IF EXISTS srt_b1", "DROP TABLE IF EXISTS srt_poison",
	                          "DROP TABLE IF EXISTS srt_copy", "DROP FUNCTION IF EXISTS public.srt_a()",
	                          "DROP FUNCTION IF EXISTS public.srt_b()", "DROP FUNCTION IF EXISTS public.srt_c()",
	                          "DROP FUNCTION IF EXISTS public.srt_atomic1()", "DROP FUNCTION IF EXISTS public.srt_atomic2()",
	                          "DROP FUNCTION IF EXISTS public.srt_rv_cp()" })
		if (!backend_exec(drop)) diag("cleanup failed: %s", drop);
	cleanup();
	return exit_status();
}
