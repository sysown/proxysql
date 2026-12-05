/**
 * @file reg_test_6758_stmt_call_out_params-t.cpp
 * @brief The OUT parameters of a prepared CALL reach the client (#6758).
 *
 * @details A CALL executed with COM_STMT_EXECUTE returns the values of its OUT
 *   and INOUT parameters as an extra result set, flagged SERVER_PS_OUT_PARAMS,
 *   before the final OK. The server sends it only to clients that set
 *   CLIENT_PS_MULTI_RESULTS. ProxySQL advertises the capability but did not
 *   request it on backend connections, so the client received only the final OK.
 *
 *   For every backend of the group (the writer of each replication hostgroup,
 *   e.g. MySQL and MariaDB on the legacy infra), the test executes prepared
 *   CALLs directly on the backend and through ProxySQL, and compares, for every
 *   result: the column count, names and types, the values, and the
 *   SERVER_PS_OUT_PARAMS and SERVER_MORE_RESULTS_EXIST flags the client library
 *   reports after the execute and after reading the rows; for the final OK, its
 *   flags and affected rows. Each comparison is repeated:
 *   - with backend connections that use CLIENT_DEPRECATE_EOF and with backend
 *     connections that do not (mysql-enable_server_deprecate_eof);
 *   - for clients with and without CLIENT_DEPRECATE_EOF, and with and without
 *     CLIENT_PS_MULTI_RESULTS (a client without it receives no OUT parameter
 *     result set, through ProxySQL as directly). Client modes alternate, so a
 *     client without the capability runs after backend connections were
 *     created for a client with it.
 *   The procedures cover an OUT parameter, an INOUT parameter, OUT parameters
 *   of several types (one of them NULL), result sets followed by OUT
 *   parameters, a CALL without OUT parameters, an error raised after an OUT
 *   parameter was set, and an OUT parameter bound to a user variable.
 *   A legacy EOF client also checks the metadata status of two results larger
 *   than mysql-threshold_resultset_size before an OUT parameter result.
 *
 *   Connection reuse: for each backend EOF setting, with one backend connection
 *   allowed in the hostgroup, two clients with CLIENT_PS_MULTI_RESULTS execute
 *   the CALL in turns on the same backend connection (ConnOK does not grow).
 *   Then a client without it is served without the OUT parameter result set,
 *   followed by the first clients again.
 *
 *   Query cache: under a query rule with cache_ttl, three executes of a prepared
 *   CALL with an OUT parameter return three different values (the response of a
 *   prepared CALL is never cached).
 *
 *   Built twice: with the MariaDB client library and, as
 *   reg_test_6758_stmt_call_out_params_libmysql-t, with libmysqlclient (which
 *   always uses CLIENT_DEPRECATE_EOF and CLIENT_PS_MULTI_RESULTS).
 *
 *   Creates the database reg_6758 on each backend, and the query rule 67580 and
 *   the hostgroups 67580 to 67599 in ProxySQL; removes them at the end.
 */

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

namespace {

#ifdef LIBMYSQL_HELPER8
// libmysqlclient spells it SERVER_MORE_RESULTS_EXISTS.
#define SERVER_MORE_RESULTS_EXIST SERVER_MORE_RESULTS_EXISTS
#endif

// Flags compared between the backend and ProxySQL.
const unsigned int STATUS_MASK = SERVER_PS_OUT_PARAMS | SERVER_MORE_RESULTS_EXIST;

const int HG_BASE = 67580;

#ifdef LIBMYSQL_HELPER8
typedef bool null_flag_t;
#else
typedef my_bool null_flag_t;
#endif

struct ClientMode {
	const char* name;
	bool deprecate_eof;
	bool ps_multi_results;
};

#ifdef LIBMYSQL_HELPER8
// libmysqlclient always requests CLIENT_DEPRECATE_EOF and CLIENT_PS_MULTI_RESULTS.
const std::vector<ClientMode> client_modes = {
	{"libmysql", true, true},
};
#else
const std::vector<ClientMode> client_modes = {
	{"EOF+PS_MULTI_RESULTS", false, true},
	{"EOF", false, false},
	{"DEPRECATE_EOF+PS_MULTI_RESULTS", true, true},
	{"DEPRECATE_EOF", true, false},
};
#endif

struct Call {
	const char* label;
	const char* sql;
	// Statements to run on the same connection after the CALL, as text queries.
	const char* after;
	bool count_rows = false;
};

const std::vector<Call> calls = {
	{"OUT parameter", "CALL reg_6758.out_one(?, ?)", nullptr},
	{"INOUT parameter", "CALL reg_6758.inout_one(?)", nullptr},
	{"OUT parameters of several types", "CALL reg_6758.out_types(?, ?, ?, ?, ?, ?)", nullptr},
	{"result sets, then OUT parameters", "CALL reg_6758.out_after_results(?, ?)", nullptr},
	{"no OUT parameter", "CALL reg_6758.no_out(?)", nullptr},
	{"error after an OUT parameter is set", "CALL reg_6758.out_error(?)", nullptr},
	{"OUT parameter bound to a user variable", "CALL reg_6758.out_one(?, @reg_6758_v)", "SELECT @reg_6758_v"},
};

#ifndef LIBMYSQL_HELPER8
const Call large_call = {
	"large results, then OUT parameters", "CALL reg_6758.out_after_large_results(?)", nullptr, true,
};
#endif

const std::vector<const char*> setup_sql = {
#ifndef LIBMYSQL_HELPER8
	"CREATE TABLE reg_6758.digits (n INT)",
	"INSERT INTO reg_6758.digits VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9)",
	// Each result is over the default 4 MiB streaming threshold.
	"CREATE PROCEDURE reg_6758.out_after_large_results(OUT b INT) BEGIN "
		"SELECT REPEAT('x', 1000) AS r1 FROM reg_6758.digits a, reg_6758.digits b, reg_6758.digits c, reg_6758.digits d; "
		"SELECT REPEAT('y', 1000) AS r2 FROM reg_6758.digits a, reg_6758.digits b, reg_6758.digits c, reg_6758.digits d; "
		"SET b = 42; END",
#endif
	"CREATE TABLE reg_6758.counter (n INT)",
	"INSERT INTO reg_6758.counter VALUES (0)",
	"CREATE PROCEDURE reg_6758.out_counter(OUT b INT) BEGIN UPDATE reg_6758.counter SET n = n + 1; "
		"SELECT n INTO b FROM reg_6758.counter; END",
	"CREATE PROCEDURE reg_6758.out_one(IN a INT, OUT b INT) BEGIN SET b = a * 2; END",
	"CREATE PROCEDURE reg_6758.inout_one(INOUT a INT) BEGIN SET a = a + 100; END",
	"CREATE PROCEDURE reg_6758.out_types(IN a INT, OUT s VARCHAR(32), OUT d DECIMAL(10,2), "
		"OUT t DATETIME, OUT n INT, OUT big BIGINT) BEGIN SET s = CONCAT('value-', a); SET d = a / 4; "
		"SET t = '2024-02-29 12:34:56'; SET n = NULL; SET big = 9007199254740993; END",
	"CREATE PROCEDURE reg_6758.out_after_results(IN a INT, OUT b INT) BEGIN SELECT a AS r1; "
		"SELECT a + 1 AS r2, 'x' AS r3; SET b = a * 3; END",
	"CREATE PROCEDURE reg_6758.no_out(IN a INT) BEGIN SELECT a AS r1; END",
	"CREATE PROCEDURE reg_6758.out_error(OUT b INT) BEGIN SET b = 1; "
		"SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reg_6758 error'; END",
};

MYSQL* connect_to(const char* host, int port, const char* user, const char* password, const ClientMode& mode) {
	MYSQL* mysql = mysql_init(nullptr);
	// A broken response leaves the client waiting for packets that never come.
	unsigned int timeout = 10;
	mysql_options(mysql, MYSQL_OPT_READ_TIMEOUT, &timeout);
	unsigned long flags = CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS;
#ifndef LIBMYSQL_HELPER8
	mysql->options.client_flag &= ~(CLIENT_DEPRECATE_EOF | CLIENT_PS_MULTI_RESULTS);
	if (mode.deprecate_eof) flags |= CLIENT_DEPRECATE_EOF;
	if (mode.ps_multi_results) flags |= CLIENT_PS_MULTI_RESULTS;
#else
	(void)mode;
#endif
	if (!mysql_real_connect(mysql, host, user, password, nullptr, port, nullptr, flags)) {
		diag("Connect to %s:%d as %s failed: %s", host, port, user, mysql_error(mysql));
		mysql_close(mysql);
		return nullptr;
	}
	return mysql;
}

bool run(MYSQL* mysql, const std::string& sql) {
	if (mysql_query(mysql, sql.c_str())) {
		diag("Query failed: '%s': %s", sql.c_str(), mysql_error(mysql));
		return false;
	}
	do {
		MYSQL_RES* res = mysql_store_result(mysql);
		if (res) mysql_free_result(res);
	} while (mysql_next_result(mysql) == 0);
	return mysql_errno(mysql) == 0;
}

std::vector<std::vector<std::string>> rows_of(MYSQL* mysql, const std::string& sql) {
	std::vector<std::vector<std::string>> out;
	if (mysql_query(mysql, sql.c_str())) {
		diag("Query failed: '%s': %s", sql.c_str(), mysql_error(mysql));
		return out;
	}
	MYSQL_RES* res = mysql_store_result(mysql);
	if (!res) return out;
	const unsigned int n = mysql_num_fields(res);
	while (MYSQL_ROW row = mysql_fetch_row(res)) {
		std::vector<std::string> r;
		for (unsigned int i = 0; i < n; i++) r.emplace_back(row[i] ? row[i] : "NULL");
		out.push_back(r);
	}
	mysql_free_result(res);
	return out;
}

std::string scalar(MYSQL* mysql, const std::string& sql) {
	const auto rows = rows_of(mysql, sql);
	return rows.empty() || rows[0].empty() ? std::string {} : rows[0][0];
}

std::string hex(unsigned int v) {
	char buf[16];
	snprintf(buf, sizeof(buf), "0x%x", v);
	return buf;
}

/**
 * @brief Prepares and executes a CALL, binding 21 to every parameter, and
 *   describes every result:
 *   "R fields=N status=S [name:type,...] stored=S rows=[v,...]" for a result
 *   set (S: the compared flags after the execute or next result, then after
 *   the rows were read), "OK status=S affected=N" for an OK, "ERR message" for
 *   an error. The statements in 'after' then run as text queries.
 */
std::vector<std::string> describe_call(MYSQL* mysql, const Call& call) {
	std::vector<std::string> out;
	MYSQL_STMT* stmt = mysql_stmt_init(mysql);
	if (!stmt || mysql_stmt_prepare(stmt, call.sql, strlen(call.sql))) {
		out.push_back(std::string("PREPARE ") + (stmt ? mysql_stmt_error(stmt) : mysql_error(mysql)));
		if (stmt) mysql_stmt_close(stmt);
		return out;
	}
	const unsigned long params = mysql_stmt_param_count(stmt);
	std::vector<MYSQL_BIND> binds(params);
	std::vector<int> values(params, 21);
	for (unsigned long i = 0; i < params; i++) {
		memset(&binds[i], 0, sizeof(MYSQL_BIND));
		binds[i].buffer_type = MYSQL_TYPE_LONG;
		binds[i].buffer = &values[i];
	}
	if (params && mysql_stmt_bind_param(stmt, binds.data())) {
		out.push_back(std::string("BIND ") + mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return out;
	}
	if (mysql_stmt_execute(stmt)) {
		out.push_back(std::string("ERR ") + mysql_stmt_error(stmt));
	} else {
		for (int guard = 0; guard < 16; guard++) {
			const unsigned int columns = mysql_stmt_field_count(stmt);
			if (columns) {
				std::string d = "R fields=" + std::to_string(columns) + " status=" + hex(mysql->server_status & STATUS_MASK) + " [";
				MYSQL_RES* meta = mysql_stmt_result_metadata(stmt);
				for (unsigned int i = 0; i < columns; i++) {
					const MYSQL_FIELD* f = meta ? mysql_fetch_field_direct(meta, i) : nullptr;
					d += (i ? "," : "") + std::string(f ? f->name : "?") + ":" + std::to_string(f ? (int)f->type : -1);
				}
				if (meta) mysql_free_result(meta);
				std::vector<MYSQL_BIND> rb(columns);
				std::vector<std::vector<char>> buf(columns, std::vector<char>(256));
				std::vector<unsigned long> len(columns);
				std::unique_ptr<null_flag_t[]> nul(new null_flag_t[columns]());
				for (unsigned int i = 0; i < columns; i++) {
					memset(&rb[i], 0, sizeof(MYSQL_BIND));
					rb[i].buffer_type = MYSQL_TYPE_STRING;
					rb[i].buffer = buf[i].data();
					rb[i].buffer_length = buf[i].size();
					rb[i].length = &len[i];
					rb[i].is_null = &nul[i];
				}
				if (mysql_stmt_bind_result(stmt, rb.data()) || mysql_stmt_store_result(stmt)) {
					out.push_back(d + "] ERR " + mysql_stmt_error(stmt));
					break;
				}
				d += "] stored=" + hex(mysql->server_status & STATUS_MASK) + " rows=[";
				int fetched = MYSQL_NO_DATA;
				int nrows = 0;
				if (call.count_rows && mysql_stmt_num_rows(stmt) > 1) {
					d += std::to_string(mysql_stmt_num_rows(stmt)) + " rows";
				} else {
					while ((fetched = mysql_stmt_fetch(stmt)) == 0 || fetched == MYSQL_DATA_TRUNCATED) {
						d += nrows++ ? ";" : "";
						for (unsigned int i = 0; i < columns; i++) {
							const bool is_null = nul[i];
							d += (i ? "," : "") + (is_null ? std::string("NULL") : std::string(buf[i].data(), std::min<size_t>(len[i], buf[i].size())));
						}
					}
				}
				d += "]";
				if (fetched != MYSQL_NO_DATA) d += " FETCH " + std::to_string(fetched) + " " + mysql_stmt_error(stmt);
				out.push_back(d);
				mysql_stmt_free_result(stmt);
			} else {
				out.push_back("OK status=" + hex(mysql->server_status & STATUS_MASK) +
					" affected=" + std::to_string((long long)mysql_stmt_affected_rows(stmt)));
			}
			const int rc = mysql_stmt_next_result(stmt);
			if (rc == -1) break;
			if (rc > 0) {
				out.push_back(std::string("ERR ") + mysql_stmt_error(stmt));
				break;
			}
		}
	}
	mysql_stmt_close(stmt);
	if (call.after) {
		const auto rows = rows_of(mysql, call.after);
		out.push_back(std::string(call.after) + " = " + (rows.empty() || rows[0].empty() ? "<none>" : rows[0][0]));
	}
	return out;
}

std::string join(const std::vector<std::string>& v) {
	std::string s;
	for (const auto& e : v) s += (s.empty() ? "" : " | ") + e;
	return s;
}

struct Backend {
	std::string host;
	int port;
	std::string version;
	bool schema_created = false;
	bool ready = false;
};

bool configure_hostgroup(MYSQL* admin, const Backend& b, int hg, bool server_deprecate_eof, int max_connections) {
	const std::string hostgroup = std::to_string(hg);
	return run(admin, std::string("SET mysql-enable_server_deprecate_eof='") + (server_deprecate_eof ? "true" : "false") + "'") &&
		run(admin, "LOAD MYSQL VARIABLES TO RUNTIME") &&
		run(admin, "DELETE FROM mysql_servers WHERE hostgroup_id=" + hostgroup) &&
		run(admin, "INSERT INTO mysql_servers (hostgroup_id, hostname, port, max_connections, comment) VALUES (" +
			hostgroup + ", '" + b.host + "', " + std::to_string(b.port) + ", " + std::to_string(max_connections) +
			", 'reg_test_6758')") &&
		run(admin, "LOAD MYSQL SERVERS TO RUNTIME");
}

} // namespace

int main() {
	CommandLine cl;
	if (cl.getEnv()) return EXIT_FAILURE;

	MYSQL* admin = mysql_init(nullptr);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, nullptr, cl.admin_port, nullptr, 0)) {
		diag("Admin connect failed: %s", mysql_error(admin));
		plan(1);
		ok(false, "connect to the admin interface");
		return exit_status();
	}

	// The backends: the first server of every writer hostgroup, and of the default
	// hostgroup of the test user. Only backends reachable directly are tested.
	std::vector<std::string> hostgroups;
	for (const auto& r : rows_of(admin, "SELECT DISTINCT writer_hostgroup FROM runtime_mysql_replication_hostgroups")) {
		hostgroups.push_back(r[0]);
	}
	hostgroups.push_back(scalar(admin, std::string("SELECT default_hostgroup FROM runtime_mysql_users WHERE username='") +
		cl.username + "' LIMIT 1"));
	std::vector<Backend> backends;
	for (const auto& hg : hostgroups) {
		if (hg.empty()) continue;
		const auto rows = rows_of(admin, "SELECT hostname, port FROM runtime_mysql_servers WHERE hostgroup_id=" + hg +
			" AND status='ONLINE' ORDER BY hostname, port LIMIT 1");
		if (rows.empty()) continue;
		Backend b {rows[0][0], atoi(rows[0][1].c_str()), ""};
		bool known = false;
		for (const auto& e : backends) known = known || (e.host == b.host && e.port == b.port);
		if (known) continue;
		MYSQL* direct = connect_to(b.host.c_str(), b.port, cl.username, cl.password, client_modes[0]);
		if (!direct) continue;
		b.version = scalar(direct, "SELECT VERSION()");
		// Only modify and clean up a schema created by this run.
		b.schema_created = run(direct, "CREATE DATABASE reg_6758");
		b.ready = b.schema_created;
		for (const char* sql : setup_sql) b.ready = b.ready && run(direct, sql);
		mysql_close(direct);
		backends.push_back(b);
	}

	const size_t ready_count = std::count_if(backends.begin(), backends.end(), [](const Backend& b) { return b.ready; });
	const size_t cleanup_count = std::count_if(backends.begin(), backends.end(), [](const Backend& b) { return b.schema_created; });
	const size_t matrix_checks = client_modes.size() * calls.size();
	const size_t matrix = ready_count * 2 * (1 + matrix_checks);
	const size_t reuse_checks = 7;
	const size_t reuse = ready_count * 2 * (1 + reuse_checks);
#ifdef LIBMYSQL_HELPER8
	const size_t streaming_checks = 0;
#else
	const size_t streaming_checks = 1;
#endif
	plan(1 + backends.size() + matrix + reuse + ready_count * streaming_checks + cleanup_count);
	ok(!backends.empty(), "at least one backend is reachable directly (%zu)", backends.size());
	for (const Backend& b : backends) {
		ok(b.ready, "prepare the fixture on %s:%d (%s)", b.host.c_str(), b.port, b.version.c_str());
	}

	const std::string saved_deprecate_eof = scalar(admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='mysql-enable_server_deprecate_eof'");

	for (size_t bi = 0; bi < backends.size(); bi++) {
		const Backend& b = backends[bi];
		if (!b.ready) continue;
		diag("Backend %s:%d, version %s", b.host.c_str(), b.port, b.version.c_str());
		for (const bool server_deprecate_eof : {true, false}) {
			// A hostgroup of its own for each backend and backend mode: its
			// connections are created with the mysql-enable_server_deprecate_eof
			// value set just before.
			const int hg = HG_BASE + (int)(bi * 4) + (server_deprecate_eof ? 0 : 1);
			const std::string backend_mode = server_deprecate_eof ? "backend DEPRECATE_EOF" : "backend EOF";
			const bool configured = configure_hostgroup(admin, b, hg, server_deprecate_eof, 10);
			ok(configured, "%s %s: configure matrix hostgroup %d", b.version.c_str(), backend_mode.c_str(), hg);
			if (!configured) {
				skip(matrix_checks + (server_deprecate_eof ? streaming_checks : 0), "matrix hostgroup setup failed");
				continue;
			}
			// Let the worker threads pick up the new variable value.
			usleep(500 * 1000);
			for (const ClientMode& mode : client_modes) {
				MYSQL* direct = connect_to(b.host.c_str(), b.port, cl.username, cl.password, mode);
				MYSQL* proxy = connect_to(cl.host, cl.port, cl.username, cl.password, mode);
				for (const Call& call : calls) {
					// Route the CALL (and the text queries after it) to the test hostgroup.
					Call routed = call;
					std::string sql = call.sql;
					sql.insert(4, " /* ;hostgroup=" + std::to_string(hg) + " */");
					routed.sql = sql.c_str();
					std::string after;
					if (call.after) {
						after = call.after;
						after.insert(6, " /* ;hostgroup=" + std::to_string(hg) + " */");
						routed.after = after.c_str();
					}
					const auto expected = direct ? describe_call(direct, routed) : std::vector<std::string> {"<no backend>"};
					const auto got = proxy ? describe_call(proxy, routed) : std::vector<std::string> {"<no proxy>"};
					// The text after the CALL carries the hostgroup comment; compare the values only.
					ok(expected == got, "%s %s, %s, client %s: %s", b.version.c_str(), backend_mode.c_str(), call.label,
						mode.name, join(got).c_str());
					if (expected != got) diag("Backend directly: %s", join(expected).c_str());
				}
#ifndef LIBMYSQL_HELPER8
				if (server_deprecate_eof && !mode.deprecate_eof && mode.ps_multi_results) {
					Call routed = large_call;
					std::string sql = routed.sql;
					sql.insert(4, " /* ;hostgroup=" + std::to_string(hg) + " */");
					routed.sql = sql.c_str();
					const auto expected = direct ? describe_call(direct, routed) : std::vector<std::string> {};
					const auto got = proxy ? describe_call(proxy, routed) : std::vector<std::string> {};
					ok(expected.size() == 4 && expected == got, "%s large prepared CALL results with legacy EOF: %s",
						b.version.c_str(), join(got).c_str());
					if (expected != got) diag("Backend directly: %s", join(expected).c_str());
				}
#endif
				if (direct) mysql_close(direct);
				if (proxy) mysql_close(proxy);
			}
		}

		// Each mode starts with a fresh hostgroup limited to one backend connection.
		for (const bool server_deprecate_eof : {true, false}) {
			const int hg = HG_BASE + (int)(bi * 4) + (server_deprecate_eof ? 2 : 3);
			const std::string backend_mode = b.version + (server_deprecate_eof ? " backend DEPRECATE_EOF" : " backend EOF");
			const bool configured = configure_hostgroup(admin, b, hg, server_deprecate_eof, 1);
			ok(configured, "%s reuse: configure hostgroup %d", backend_mode.c_str(), hg);
			if (!configured) {
				skip(reuse_checks, "reuse hostgroup setup failed");
				continue;
			}
			// Let the worker threads pick up the new variable value.
			usleep(500 * 1000);
			const std::string conn_ok_sql = "SELECT IFNULL(SUM(ConnOK),0) FROM stats_mysql_connection_pool WHERE hostgroup=" +
				std::to_string(hg);
			Call call = calls[0];
			std::string sql = call.sql;
			sql.insert(4, " /* ;hostgroup=" + std::to_string(hg) + " */");
			call.sql = sql.c_str();
			ClientMode with_ps = client_modes[0];
			ClientMode without_ps = client_modes[0];
#ifndef LIBMYSQL_HELPER8
			without_ps = client_modes[1];
#endif
			MYSQL* direct_ps = connect_to(b.host.c_str(), b.port, cl.username, cl.password, with_ps);
			MYSQL* direct_no_ps = connect_to(b.host.c_str(), b.port, cl.username, cl.password, without_ps);
			const auto expected_ps = direct_ps ? describe_call(direct_ps, call) : std::vector<std::string> {"<no backend>"};
			const auto expected_no_ps = direct_no_ps ? describe_call(direct_no_ps, call) : std::vector<std::string> {"<no backend>"};
			if (direct_ps) mysql_close(direct_ps);
			if (direct_no_ps) mysql_close(direct_no_ps);
			MYSQL* a = connect_to(cl.host, cl.port, cl.username, cl.password, with_ps);
			MYSQL* c = connect_to(cl.host, cl.port, cl.username, cl.password, with_ps);
			bool same = true;
			std::string last;
			for (int i = 0; i < 6 && a && c; i++) {
				const auto got = describe_call(i % 2 ? c : a, call);
				same = same && got == expected_ps;
				last = join(got);
			}
			const std::string conn_ok_1 = scalar(admin, conn_ok_sql);
			ok(same && a && c, "%s reuse: two clients with CLIENT_PS_MULTI_RESULTS in turns: %s", backend_mode.c_str(), last.c_str());
			ok(conn_ok_1 == "1", "%s reuse: one backend connection served them (ConnOK %s)", backend_mode.c_str(), conn_ok_1.c_str());
#ifndef LIBMYSQL_HELPER8
			MYSQL* n = connect_to(cl.host, cl.port, cl.username, cl.password, without_ps);
			const auto got_no_ps = n ? describe_call(n, call) : std::vector<std::string> {"<no proxy>"};
			ok(got_no_ps == expected_no_ps, "%s reuse: a client without CLIENT_PS_MULTI_RESULTS gets no OUT parameter "
				"result set: %s", backend_mode.c_str(), join(got_no_ps).c_str());
			if (n) mysql_close(n);
#else
			ok(expected_ps.size() == 2, "%s reuse: the backend returns the OUT parameter result set and the OK (%s)",
				backend_mode.c_str(), join(expected_ps).c_str());
#endif
			same = true;
			for (int i = 0; i < 4 && a && c; i++) {
				const auto got = describe_call(i % 2 ? c : a, call);
				same = same && got == expected_ps;
				last = join(got);
			}
			ok(same && a && c, "%s reuse: the clients with CLIENT_PS_MULTI_RESULTS again: %s", backend_mode.c_str(), last.c_str());
			const std::string text = a ? scalar(a, "SELECT /* ;hostgroup=" + std::to_string(hg) + " */ 6758") : "";
			ok(text == "6758", "%s reuse: a text query follows on the same client ('%s')", backend_mode.c_str(), text.c_str());

			// A query rule with cache_ttl matching the CALL: the result sets of a prepared
			// CALL are never cached, so every execute returns the next counter value.
			const bool rule_loaded = run(admin, "DELETE FROM mysql_query_rules WHERE rule_id=67580") &&
				run(admin, "INSERT INTO mysql_query_rules (rule_id, active, match_pattern, destination_hostgroup, cache_ttl, apply) "
					"VALUES (67580, 1, 'reg_6758\\.out_counter', " + std::to_string(hg) + ", 60000, 1)") &&
				run(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
			ok(rule_loaded, "%s install the cache_ttl rule before executing the prepared CALL", backend_mode.c_str());
			const Call counter = {"cached", "CALL reg_6758.out_counter(?)", nullptr};
			std::vector<std::string> counted;
			bool shaped = a != nullptr;
			for (int i = 0; i < 3 && a && rule_loaded; i++) {
				const auto got = describe_call(a, counter);
				const std::string first = got.empty() ? "" : got[0];
				const size_t pos = first.find("rows=[");
				shaped = shaped && got.size() == 2 && pos != std::string::npos && got[1].compare(0, 3, "OK ") == 0;
				counted.push_back(pos == std::string::npos ? join(got) : first.substr(pos));
			}
			run(admin, "DELETE FROM mysql_query_rules WHERE rule_id=67580");
			run(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
			if (rule_loaded) {
				ok(shaped && counted.size() == 3 && counted[0] != counted[1] && counted[1] != counted[2],
					"%s a prepared CALL under a cache_ttl rule returns fresh OUT parameters: %s / %s / %s", backend_mode.c_str(),
					counted.size() > 0 ? counted[0].c_str() : "", counted.size() > 1 ? counted[1].c_str() : "",
					counted.size() > 2 ? counted[2].c_str() : "");
			} else {
				skip(1, "cache_ttl rule setup failed");
			}
			if (a) mysql_close(a);
			if (c) mysql_close(c);
		}
	}

	if (ready_count != 0) {
		run(admin, "SET mysql-enable_server_deprecate_eof='" + saved_deprecate_eof + "'");
		run(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		run(admin, "DELETE FROM mysql_servers WHERE comment='reg_test_6758'");
		run(admin, "LOAD MYSQL SERVERS TO RUNTIME");
	}
	for (const Backend& b : backends) {
		if (!b.schema_created) continue;
		MYSQL* direct = connect_to(b.host.c_str(), b.port, cl.username, cl.password, client_modes[0]);
		ok(direct && run(direct, "DROP DATABASE IF EXISTS reg_6758"), "clean up the fixture on %s:%d", b.host.c_str(), b.port);
		if (direct) mysql_close(direct);
	}
	mysql_close(admin);
	return exit_status();
}
