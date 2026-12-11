/**
 * @file reg_test_6779_stmt_execute_without_types-t.cpp
 * @brief COM_STMT_EXECUTE with new_params_bound_flag=0 on a statement's first execution (#6779).
 *
 * A client may send a statement's first COM_STMT_EXECUTE without parameter types
 * (new_params_bound_flag=0). MySQL Connector/J does this when every parameter is bound with
 * setNull(). ProxySQL 3.0.11 forwarded it; 3.0.12 and later reply ERROR 1210 "Missing
 * COM_STMT_EXECUTE parameter types".
 *
 * Every case is run twice, on a new statement each time: straight against the MySQL backend and
 * through ProxySQL.
 *   - All parameters NULL: no value needs a type, and MySQL 5.7 and 8.4 both execute it. ProxySQL
 *     must give the same answer as the backend: the same value and column type. The column type of
 *     `SELECT ?` shows the parameter type the backend used: MySQL 5.7 takes it from the execution
 *     (VAR_STRING when none is sent), MySQL 8.4 from the prepare.
 *   - A non-NULL parameter without types: ProxySQL cannot decode the value. MySQL 8.4 refuses it
 *     with ERROR 1210 ("Incorrect arguments to mysqld_stmt_execute"); MySQL 5.7 executes it with
 *     the value read as NULL. ProxySQL must refuse it with ERROR 1210 whatever the backend does: it
 *     never runs a query with a value other than the one the client sent.
 *
 * The client library always sends the types on the first execution after
 * mysql_stmt_bind_param(); clearing MYSQL_STMT::send_types_to_server makes it send
 * new_params_bound_flag=0 instead, as Connector/J does.
 */

#include <cstring>
#include <string>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

using std::string;
using std::vector;

CommandLine cl;

// One parameter value: NULL, a string, or a 32-bit integer.
struct Param {
	enum Kind { NUL, STR, INT } kind;
	string s;
	int32_t i;
	static Param null() { return { NUL, "", 0 }; }
	static Param str(const string& v) { return { STR, v, 0 }; }
	static Param num(int32_t v) { return { INT, "", v }; }
};

// One execution: its parameters, and whether the types are sent (new_params_bound_flag).
struct Exec {
	vector<Param> params;
	bool send_types;
	bool must_refuse = false;  // no types, a non-NULL value: ProxySQL must reply ERROR 1210
};

struct Case {
	const char* name;
	const char* sql;
	vector<Exec> execs;
};

// What one execution returned.
struct Outcome {
	unsigned int err = 0;     // 0 on success
	string msg;
	bool is_null = false;
	string value;
	int col_type = -1;
	string str() const {
		if (err) return "ERROR " + std::to_string(err) + ": " + msg;
		return string("value=") + (is_null ? "NULL" : "'" + value + "'") + " column_type=" + std::to_string(col_type);
	}
	bool same(const Outcome& o) const {
		return err == o.err && (err || (is_null == o.is_null && value == o.value && col_type == o.col_type));
	}
};

static vector<Outcome> run_case(MYSQL* conn, const Case& c) {
	vector<Outcome> out;
	MYSQL_STMT* st = mysql_stmt_init(conn);
	if (mysql_stmt_prepare(st, c.sql, strlen(c.sql))) {
		Outcome o; o.err = mysql_stmt_errno(st); o.msg = string("prepare: ") + mysql_stmt_error(st);
		out.push_back(o);
		mysql_stmt_close(st);
		return out;
	}
	const unsigned n = mysql_stmt_param_count(st);
	vector<MYSQL_BIND> binds(n);
	vector<my_bool> nulls(n);
	vector<unsigned long> lens(n);
	vector<string> sbuf(n);
	vector<int32_t> ibuf(n);
	bool bound = false;
	for (const Exec& e : c.execs) {
		Outcome o;
		for (unsigned k = 0; k < n; k++) {
			const Param& p = e.params[k];
			MYSQL_BIND& b = binds[k];
			memset(&b, 0, sizeof(b));
			nulls[k] = p.kind == Param::NUL;
			b.is_null = &nulls[k];
			if (p.kind == Param::INT) {
				ibuf[k] = p.i;
				b.buffer_type = MYSQL_TYPE_LONG;
				b.buffer = &ibuf[k];
			} else {
				sbuf[k] = p.s;
				lens[k] = sbuf[k].size();
				b.buffer_type = MYSQL_TYPE_STRING;
				b.buffer = (void*)sbuf[k].data();
				b.buffer_length = lens[k];
				b.length = &lens[k];
			}
		}
		// Rebinding is what makes the library send the types; without it, it reuses the
		// previous binding and sends new_params_bound_flag=0.
		if (e.send_types || !bound) {
			if (n && mysql_stmt_bind_param(st, binds.data())) {
				o.err = mysql_stmt_errno(st); o.msg = string("bind: ") + mysql_stmt_error(st);
				out.push_back(o);
				continue;
			}
			bound = true;
		}
		st->send_types_to_server = e.send_types ? 1 : 0;
		if (mysql_stmt_execute(st)) {
			o.err = mysql_stmt_errno(st); o.msg = mysql_stmt_error(st);
			out.push_back(o);
			continue;
		}
		MYSQL_RES* meta = mysql_stmt_result_metadata(st);
		if (meta) {
			o.col_type = mysql_fetch_field_direct(meta, 0)->type;
			mysql_free_result(meta);
		}
		char rbuf[256] = {0};
		unsigned long rlen = 0;
		my_bool rnull = 0;
		MYSQL_BIND rb;
		memset(&rb, 0, sizeof(rb));
		rb.buffer_type = MYSQL_TYPE_STRING;
		rb.buffer = rbuf;
		rb.buffer_length = sizeof(rbuf) - 1;
		rb.length = &rlen;
		rb.is_null = &rnull;
		if (mysql_stmt_bind_result(st, &rb) || mysql_stmt_store_result(st)) {
			o.err = mysql_stmt_errno(st); o.msg = string("result: ") + mysql_stmt_error(st);
		} else if (mysql_stmt_fetch(st) == 0) {
			o.is_null = rnull;
			o.value.assign(rbuf, rlen);
		}
		mysql_stmt_free_result(st);
		out.push_back(o);
	}
	mysql_stmt_close(st);
	return out;
}

static MYSQL* connect_to(const char* what, const char* host, int port, const char* user, const char* pass) {
	MYSQL* c = mysql_init(nullptr);
	if (!mysql_real_connect(c, host, user, pass, nullptr, port, nullptr, 0)) {
		diag("%s: connect to %s:%d failed: %s", what, host, port, mysql_error(c));
		mysql_close(c);
		return nullptr;
	}
	return c;
}

int main(int, char**) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	// Two rows, 'a' and 'b', without needing a table.
	const char* FILTER = "SELECT COUNT(*) FROM (SELECT 'a' AS name UNION ALL SELECT 'b') t WHERE (? IS NULL OR name = ?)";
	const Param N = Param::null();
	const vector<Case> cases = {
		// The reported case: Connector/J, every parameter set with setNull() on the first execution.
		{ "all NULL, no types, then typed 'a', then all NULL without types", FILTER,
			{ { { N, N }, false }, { { Param::str("a"), Param::str("a") }, true }, { { N, N }, false } } },
		{ "SELECT ? with NULL, no types", "SELECT ?", { { { N }, false } } },
		{ "string parameter, no types", "SELECT ?", { { { Param::str("abc") }, false, true } } },
		{ "integer parameter, no types", "SELECT ?", { { { Param::num(42) }, false, true } } },
		{ "one NULL and one string, no types", FILTER, { { { N, Param::str("a") }, false, true } } },
		{ "typed 'a' first, then all NULL without types", FILTER,
			{ { { Param::str("a"), Param::str("a") }, true }, { { N, N }, false } } },
	};

	size_t total = 0;
	for (const auto& c : cases) total += c.execs.size();
	plan(total);

	MYSQL* direct = connect_to("backend", cl.mysql_host, cl.mysql_port, cl.mysql_username, cl.mysql_password);
	MYSQL* proxy = connect_to("proxysql", cl.host, cl.port, cl.username, cl.password);
	if (!direct || !proxy) return exit_status();
	diag("backend %s:%d version %s", cl.mysql_host, cl.mysql_port, mysql_get_server_info(direct));

	for (const auto& c : cases) {
		const vector<Outcome> d = run_case(direct, c);
		const vector<Outcome> p = run_case(proxy, c);
		for (size_t k = 0; k < c.execs.size(); k++) {
			const Outcome od = k < d.size() ? d[k] : Outcome{1, "missing"};
			const Outcome op = k < p.size() ? p[k] : Outcome{1, "missing"};
			if (c.execs[k].must_refuse) {
				ok(op.err == 1210, "%s, execution %zu: proxysql refuses it { %s } (backend { %s })",
					c.name, k + 1, op.str().c_str(), od.str().c_str());
			} else {
				ok(od.same(op), "%s, execution %zu: backend { %s } proxysql { %s }",
					c.name, k + 1, od.str().c_str(), op.str().c_str());
			}
		}
	}

	mysql_close(direct);
	mysql_close(proxy);
	return exit_status();
}
