/**
 * @file reg_test_stmt_execute_call_multi_result-t.cpp
 * @brief A prepared CALL returns every result set of the procedure.
 *
 * @details A CALL to a procedure that returns result sets answers a
 *   COM_STMT_EXECUTE with each result set and a final OK packet, all flagged
 *   SERVER_MORE_RESULTS_EXIST but the last one (CLIENT_PS_MULTI_RESULTS, which
 *   ProxySQL advertises). ProxySQL read only the first result set from the
 *   backend: the client then waited for results that were never forwarded, and
 *   the backend connection was left with unread packets.
 *
 *   With and without CLIENT_DEPRECATE_EOF, the test prepares CALLs to
 *   procedures returning:
 *   - two, one and no result sets (each executed three times);
 *   - a result set, then an error raised with SIGNAL;
 *   - two result sets with the same number of columns but other names and types;
 *   - an empty result set between two others;
 *   - a result set larger than mysql-threshold_resultset_size between two small ones.
 *   It checks every result (column name and type, first value, row count), the
 *   final OK or the error, that the connection then serves text and prepared
 *   queries, and, when a writable backend is reachable directly, that the backend
 *   returns the same, also for a CALL executed with CURSOR_TYPE_READ_ONLY.
 *
 *   It also checks that an execute following a multi-result execute on the same
 *   session updates the statement's metadata again (num_columns after an ALTER).
 *
 *   OUT parameters: the OUT parameter result set (flagged SERVER_PS_OUT_PARAMS)
 *   is returned before the final OK, as by the backend directly (#6758, covered
 *   in detail by reg_test_6758_stmt_call_out_params-t).
 *
 *   Creates separate per-run databases for the ProxySQL and direct backend
 *   fixtures and drops each database created by the test at the end.
 */

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <unistd.h>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

namespace {

MYSQL* connect_to(const char* host, const char* user, const char* password, int port, bool deprecate_eof) {
	MYSQL* mysql = mysql_init(nullptr);
	// A broken response leaves the client waiting for packets that never come.
	unsigned int timeout = 10;
	mysql_options(mysql, MYSQL_OPT_READ_TIMEOUT, &timeout);
	mysql->options.client_flag &= ~CLIENT_DEPRECATE_EOF;
	unsigned long flags = CLIENT_MULTI_STATEMENTS | CLIENT_PS_MULTI_RESULTS;
	if (deprecate_eof) flags |= CLIENT_DEPRECATE_EOF;
	if (!mysql_real_connect(mysql, host, user, password, nullptr, port, nullptr, flags)) {
		diag("Connect to %s:%d failed: %s", host, port, mysql_error(mysql));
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

/**
 * @brief Executes the statement and describes every result: the first value,
 *   or, with 'detailed', "[OUT ]name:type:first#rows"; "<ok>" for the final OK;
 *   "ERROR: message" for an error.
 */
std::vector<std::string> execute(MYSQL_STMT* stmt, bool detailed = false) {
	std::vector<std::string> out;
	if (mysql_stmt_execute(stmt)) {
		return {std::string("ERROR: ") + mysql_stmt_error(stmt)};
	}
	for (;;) {
		const unsigned int columns = mysql_stmt_field_count(stmt);
		if (columns) {
			const bool out_params = stmt->mysql->server_status & SERVER_PS_OUT_PARAMS;
			unsigned long length = 0;
			std::vector<MYSQL_BIND> binds(columns);
			std::vector<std::array<char, 4096>> values(columns);
			for (unsigned int i = 0; i < columns; ++i) {
				memset(&binds[i], 0, sizeof(MYSQL_BIND));
				binds[i].buffer_type = MYSQL_TYPE_STRING;
				binds[i].buffer = values[i].data();
				binds[i].buffer_length = values[i].size();
			}
			binds[0].length = &length;
			if (mysql_stmt_bind_result(stmt, binds.data()) || mysql_stmt_store_result(stmt)) {
				out.push_back(std::string("ERROR: ") + mysql_stmt_error(stmt));
				return out;
			}
			std::string description;
			if (detailed) {
				MYSQL_RES* meta = mysql_stmt_result_metadata(stmt);
				const MYSQL_FIELD* field = meta ? mysql_fetch_field_direct(meta, 0) : nullptr;
				description = std::string(out_params ? "OUT " : "") + (field ? field->name : "?") + ":" +
					std::to_string(field ? field->type : -1) + ":";
				if (meta) mysql_free_result(meta);
			}
			int fetched = mysql_stmt_fetch(stmt);
			unsigned long long rows = 0;
			if (fetched == 0 || fetched == MYSQL_DATA_TRUNCATED) {
				description += std::string(values[0].data(), std::min<size_t>(length, values[0].size()));
				rows = 1;
				while ((fetched = mysql_stmt_fetch(stmt)) == 0 || fetched == MYSQL_DATA_TRUNCATED) rows++;
			}
			// MYSQL_NO_DATA ends the rows (an empty result set has none); anything else is an error.
			if (fetched != MYSQL_NO_DATA) {
				out.push_back("FETCH " + std::to_string(fetched) + ": " + mysql_stmt_error(stmt));
				mysql_stmt_free_result(stmt);
				return out;
			}
			if (detailed) {
				description += "#" + std::to_string(rows);
			}
			out.push_back(description);
			mysql_stmt_free_result(stmt);
		} else {
			out.emplace_back("<ok>");
		}
		const int rc = mysql_stmt_next_result(stmt);
		if (rc == -1) return out;
		if (rc > 0) {
			out.push_back(std::string("ERROR: ") + mysql_stmt_error(stmt));
			return out;
		}
	}
}

std::string describe(const std::vector<std::string>& v) {
	std::string s = "[";
	for (size_t i = 0; i < v.size(); i++) {
		if (i) s += ", ";
		s += v[i].size() > 40 ? v[i].substr(0, 40) + "...(" + std::to_string(v[i].size()) + " bytes)" : v[i];
	}
	return s + "]";
}

std::string text_scalar(MYSQL* mysql, const char* sql) {
	if (mysql_query(mysql, sql)) return std::string("ERROR: ") + mysql_error(mysql);
	std::string v {};
	MYSQL_RES* res = mysql_store_result(mysql);
	if (res) {
		MYSQL_ROW row = mysql_fetch_row(res);
		if (row && row[0]) v = row[0];
		mysql_free_result(res);
	}
	return v;
}

struct Call {
	const char* label;
	const char* sql;
	std::vector<std::string> expected;
};

// A CALL checked once, with the detailed description of its results.
struct Detailed {
	const char* label;
	const char* sql;
	bool cursor;
	std::function<bool(const std::vector<std::string>&)> check;
};

std::vector<std::string> run_detailed(MYSQL* mysql, const Detailed& d, const std::string& schema) {
	const std::string sql = replace_str(d.sql, "reg_stmt_call", schema);
	MYSQL_STMT* stmt = mysql_stmt_init(mysql);
	if (!stmt || mysql_stmt_prepare(stmt, sql.c_str(), sql.size())) {
		std::vector<std::string> err = {std::string("PREPARE: ") + (stmt ? mysql_stmt_error(stmt) : mysql_error(mysql))};
		if (stmt) mysql_stmt_close(stmt);
		return err;
	}
	if (d.cursor) {
		unsigned long type = CURSOR_TYPE_READ_ONLY;
		mysql_stmt_attr_set(stmt, STMT_ATTR_CURSOR_TYPE, &type);
	}
	// Every parameter is an INT: IN parameters get 21, OUT parameters are ignored.
	const unsigned long params = mysql_stmt_param_count(stmt);
	std::vector<MYSQL_BIND> binds(params);
	std::vector<int> values(params, 21);
	for (unsigned long i = 0; i < params; i++) {
		memset(&binds[i], 0, sizeof(MYSQL_BIND));
		binds[i].buffer_type = MYSQL_TYPE_LONG;
		binds[i].buffer = &values[i];
	}
	if (params && mysql_stmt_bind_param(stmt, binds.data())) {
		std::vector<std::string> err = {std::string("BIND: ") + mysql_stmt_error(stmt)};
		mysql_stmt_close(stmt);
		return err;
	}
	auto got = execute(stmt, true);
	mysql_stmt_close(stmt);
	return got;
}

bool ends_with(const std::string& s, const std::string& suffix) {
	return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string name_of(const std::string& d) {
	const std::string s = d.compare(0, 4, "OUT ") == 0 ? d.substr(4) : d;
	return s.substr(0, s.find(':'));
}

std::string type_of(const std::string& d) {
	const size_t a = d.find(':');
	const size_t b = a == std::string::npos ? a : d.find(':', a + 1);
	return a == std::string::npos || b == std::string::npos ? "" : d.substr(a + 1, b - a - 1);
}

} // namespace

int main() {
	CommandLine cl;
	if (cl.getEnv()) return EXIT_FAILURE;

	const std::string run_id = std::to_string(getpid()) + "_" + std::to_string(monotonic_time());
	const std::string proxy_schema = "reg_stmt_call_" + run_id;
	const std::string direct_schema = proxy_schema + "_direct";
	const std::string wide(3000, 'x');
	const std::vector<Call> calls = {
		{"two result sets", "CALL reg_stmt_call.two_results()", {wide, "7001", "<ok>"}},
		{"one result set", "CALL reg_stmt_call.one_result()", {"7002", "<ok>"}},
		{"no result set", "CALL reg_stmt_call.no_result()", {"<ok>"}},
	};
	const std::vector<Detailed> detailed = {
		// The OUT parameter result set (b = 2 * 21), then the final OK. With
		// CLIENT_DEPRECATE_EOF, SERVER_PS_OUT_PARAMS is reported only once the
		// rows were read, so the "OUT " prefix is not checked here.
		{"OUT parameters", "CALL reg_stmt_call.out_params(?, ?)", false, [](const std::vector<std::string>& r) {
			return r.size() == 2 && name_of(r[0]) == "b" && ends_with(r[0], ":42#1") && r[1] == "<ok>";
		}},
		{"error after a result set", "CALL reg_stmt_call.error_after_result()", false, [](const std::vector<std::string>& r) {
			return r.size() == 2 && ends_with(r[0], ":7101#1") && r[1] == "ERROR: error_after_result";
		}},
		{"same column count, other names and types", "CALL reg_stmt_call.two_shapes()", false,
			[](const std::vector<std::string>& r) {
			return r.size() == 3 && name_of(r[0]) == "a" && name_of(r[1]) == "b" &&
				type_of(r[0]) != type_of(r[1]) && ends_with(r[0], ":1#1") && ends_with(r[1], ":x#1") && r[2] == "<ok>";
		}},
		{"empty result set between two others", "CALL reg_stmt_call.empty_result()", false,
			[](const std::vector<std::string>& r) {
			return r.size() == 4 && ends_with(r[0], ":7201#1") && name_of(r[1]) == "b" && ends_with(r[1], ":#0") &&
				ends_with(r[2], ":7202#1") && r[3] == "<ok>";
		}},
		{"large result set between small ones", "CALL reg_stmt_call.large_result()", false,
			[](const std::vector<std::string>& r) {
			return r.size() == 4 && ends_with(r[0], ":1#1") && ends_with(r[1], std::string(1000, 'y') + "#8192") &&
				ends_with(r[2], ":2#1") && r[3] == "<ok>";
		}},
	};
	// Compared with the backend only, each on a fresh connection: the client
	// library reports an error for a CALL with a cursor, as the backend directly.
	const std::vector<Detailed> reference = {
		detailed[0], detailed[1], detailed[2], detailed[3], detailed[4],
		{"two result sets with CURSOR_TYPE_READ_ONLY", "CALL reg_stmt_call.two_results()", true, nullptr},
	};
	plan(2 * (calls.size() * 3 + detailed.size() + 2) + 1 + reference.size() + 3);

	// Use separate schemas even when both connections reach the same server.
	const auto create_fixture = [](MYSQL* conn, const std::string& schema) {
		for (const char* sql : {
			"CREATE PROCEDURE reg_stmt_call.empty_result() BEGIN SELECT 7201 AS a; "
				"SELECT 1 AS b FROM DUAL WHERE 1 = 0; SELECT 7202 AS c; END",
			"CREATE TABLE reg_stmt_call.columns (id INT PRIMARY KEY)",
			"INSERT INTO reg_stmt_call.columns VALUES (1)",
			"CREATE PROCEDURE reg_stmt_call.two_results() BEGIN "
				"SELECT REPEAT('x',3000) AS c1, 1 AS c2; SELECT 7001 AS c3; END",
			"CREATE PROCEDURE reg_stmt_call.one_result() BEGIN SELECT 7002 AS c1; END",
			"CREATE PROCEDURE reg_stmt_call.no_result() BEGIN DO 1; END",
			"CREATE PROCEDURE reg_stmt_call.out_params(IN a INT, OUT b INT) BEGIN SET b = a * 2; END",
			"CREATE PROCEDURE reg_stmt_call.error_after_result() BEGIN SELECT 7101 AS a; "
				"SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'error_after_result'; END",
			"CREATE PROCEDURE reg_stmt_call.two_shapes() BEGIN SELECT 1 AS a; SELECT 'x' AS b; END",
			// 8192 rows of 1000 bytes: more than the default 4 MB mysql-threshold_resultset_size.
			"CREATE TABLE reg_stmt_call.numbers (id INT AUTO_INCREMENT PRIMARY KEY, n INT)",
			"INSERT INTO reg_stmt_call.numbers (n) VALUES (1)",
			"CREATE PROCEDURE reg_stmt_call.large_result() BEGIN SELECT 1 AS a; "
				"SELECT REPEAT('y',1000) AS c FROM reg_stmt_call.numbers; SELECT 2 AS z; END"}) {
			if (!run(conn, replace_str(sql, "reg_stmt_call", schema))) return false;
		}
		const std::string insert = replace_str("INSERT INTO reg_stmt_call.numbers (n) SELECT n FROM reg_stmt_call.numbers",
			"reg_stmt_call", schema);
		for (int i = 0; i < 13; i++) {
			if (!run(conn, insert)) return false;
		}
		return true;
	};
	MYSQL* setup = connect_to(cl.host, cl.username, cl.password, cl.port, false);
	if (!setup || !run(setup, "CREATE DATABASE " + proxy_schema)) {
		if (setup) mysql_close(setup);
		BAIL_OUT("cannot create the ProxySQL fixture database");
	}
	if (!create_fixture(setup, proxy_schema)) {
		const bool cleaned = run(setup, "DROP DATABASE IF EXISTS " + proxy_schema);
		mysql_close(setup);
		BAIL_OUT("cannot prepare the ProxySQL fixture%s", cleaned ? "" : "; cleanup failed");
	}
	mysql_close(setup);

	MYSQL* direct_setup = connect_to(cl.mysql_host, cl.mysql_username, cl.mysql_password, cl.mysql_port, false);
	bool direct_schema_created = false;
	bool direct_fixture_ready = false;
	if (!direct_setup) {
		skip(1, "direct backend is not reachable");
	} else if (text_scalar(direct_setup, "SELECT @@global.read_only") == "1") {
		skip(1, "direct backend is read-only");
	} else {
		direct_schema_created = run(direct_setup, "CREATE DATABASE " + direct_schema);
		direct_fixture_ready = direct_schema_created && create_fixture(direct_setup, direct_schema);
		ok(direct_fixture_ready, "prepare the direct backend fixture");
	}
	if (direct_setup) mysql_close(direct_setup);

	for (const bool deprecate_eof : {false, true}) {
		const char* mode = deprecate_eof ? "CLIENT_DEPRECATE_EOF" : "EOF";
		MYSQL* mysql = connect_to(cl.host, cl.username, cl.password, cl.port, deprecate_eof);
		if (!mysql) {
			BAIL_OUT("%s: cannot connect to ProxySQL", mode);
		}
		for (const Call& call : calls) {
			const std::string sql = replace_str(call.sql, "reg_stmt_call", proxy_schema);
			MYSQL_STMT* stmt = mysql_stmt_init(mysql);
			if (!stmt || mysql_stmt_prepare(stmt, sql.c_str(), sql.size())) {
				diag("Prepare failed: %s", stmt ? mysql_stmt_error(stmt) : mysql_error(mysql));
				for (int i = 0; i < 3; i++) ok(false, "%s %s: cannot prepare", mode, call.label);
				if (stmt) mysql_stmt_close(stmt);
				continue;
			}
			for (unsigned execution = 1; execution <= 3; ++execution) {
				const auto got = execute(stmt);
				ok(got == call.expected, "%s, %s, execution %u: every result set and the final OK",
					mode, call.label, execution);
				if (got != call.expected) {
					diag("Expected %s, got %s", describe(call.expected).c_str(), describe(got).c_str());
				}
			}
			mysql_stmt_close(stmt);
		}
		for (const Detailed& d : detailed) {
			const auto got = run_detailed(mysql, d, proxy_schema);
			ok(d.check(got), "%s, %s: %s", mode, d.label, describe(got).c_str());
		}
		// The connection still serves both protocols after the prepared CALLs.
		const std::string text = text_scalar(mysql, "SELECT 7003");
		ok(text == "7003", "%s: a text query follows the prepared CALLs. Got '%s'", mode, text.c_str());
		MYSQL_STMT* stmt = mysql_stmt_init(mysql);
		const char select[] = "SELECT 7004";
		const std::vector<std::string> expected = {"7004"};
		std::vector<std::string> got = {"ERROR: prepare"};
		if (stmt && !mysql_stmt_prepare(stmt, select, strlen(select))) got = execute(stmt);
		ok(got == expected, "%s: a prepared SELECT follows the prepared CALLs. Got %s", mode, describe(got).c_str());
		if (stmt) mysql_stmt_close(stmt);
		mysql_close(mysql);
	}

	// After a multi-result execute, the next execute on the session updates the
	// statement metadata again: the flag a multi-result execute sets does not
	// stay set for later executes. Both statements are prepared first, and the
	// ALTER runs on another connection: a text query or a PREPARE on the tested
	// session would clear the flag on its own.
	{
		MYSQL* mysql = connect_to(cl.host, cl.username, cl.password, cl.port, true);
		MYSQL* other = connect_to(cl.host, cl.username, cl.password, cl.port, false);
		MYSQL* admin = mysql_init(nullptr);
		if (!mysql || !other || !mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password,
				nullptr, cl.admin_port, nullptr, 0)) {
			BAIL_OUT("Cannot connect to ProxySQL");
		}
		const std::string select = "SELECT /* ;hostgroup=0,multi_result_reset */ * FROM " + proxy_schema + ".columns";
		MYSQL_STMT* call = mysql_stmt_init(mysql);
		MYSQL_STMT* stmt = mysql_stmt_init(mysql);
		const std::string two = "CALL " + proxy_schema + ".two_results()";
		const bool done = call && stmt && !mysql_stmt_prepare(call, two.c_str(), two.size()) &&
			!mysql_stmt_prepare(stmt, select.c_str(), select.size()) && execute(stmt).size() == 1 &&
			execute(call).size() == 3 &&
			run(other, "ALTER TABLE " + proxy_schema + ".columns ADD COLUMN c2 INT") && execute(stmt).size() == 1;
		const std::string columns = text_scalar(admin, ("SELECT num_columns FROM stats_mysql_prepared_statements_info "
			"WHERE query='" + select + "'").c_str());
		ok(done && columns == "2", "an execute after a multi-result execute updates the statement metadata "
			"(num_columns '%s')", columns.c_str());
		if (call) mysql_stmt_close(call);
		if (stmt) mysql_stmt_close(stmt);
		mysql_close(mysql);
		mysql_close(other);
		mysql_close(admin);
	}

	// Reference: the backend itself returns the same results.
	for (const Detailed& d : reference) {
		if (!direct_fixture_ready) {
			skip(1, "%s: no direct backend fixture", d.label);
			continue;
		}
		MYSQL* direct = connect_to(cl.mysql_host, cl.mysql_username, cl.mysql_password, cl.mysql_port, true);
		MYSQL* proxy = connect_to(cl.host, cl.username, cl.password, cl.port, true);
		if (!proxy) {
			BAIL_OUT("Cannot connect to ProxySQL");
		}
		if (!direct) {
			ok(false, "reference, %s: cannot reconnect to the direct backend", d.label);
		} else {
			const auto backend = run_detailed(direct, d, direct_schema);
			const auto through_proxy = run_detailed(proxy, d, proxy_schema);
			ok(backend == through_proxy, "reference, %s: the backend returns %s, ProxySQL %s", d.label,
				describe(backend).c_str(), describe(through_proxy).c_str());
		}
		if (direct) mysql_close(direct);
		if (proxy) mysql_close(proxy);
	}

	MYSQL* teardown = connect_to(cl.host, cl.username, cl.password, cl.port, false);
	ok(teardown && run(teardown, "DROP DATABASE IF EXISTS " + proxy_schema), "ProxySQL still serves clients; cleanup");
	if (teardown) mysql_close(teardown);
	if (direct_schema_created) {
		MYSQL* direct_teardown = connect_to(cl.mysql_host, cl.mysql_username, cl.mysql_password, cl.mysql_port, false);
		ok(direct_teardown && run(direct_teardown, "DROP DATABASE IF EXISTS " + direct_schema), "direct backend cleanup");
		if (direct_teardown) mysql_close(direct_teardown);
	} else {
		skip(1, "no direct backend fixture to clean up");
	}
	return exit_status();
}
