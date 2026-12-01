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
 *   The test prepares a CALL to procedures returning two result sets, one
 *   result set, and none (only the final OK), executes each three times with
 *   and without CLIENT_DEPRECATE_EOF, and checks every result set, the final
 *   OK, and that the connection then serves text and prepared queries.
 *
 *   Creates the backend database reg_stmt_call (holding the procedures) and
 *   drops it at the end.
 */

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

namespace {

MYSQL* connect_proxy(const CommandLine& cl, bool deprecate_eof) {
	MYSQL* mysql = mysql_init(nullptr);
	// A broken response leaves the client waiting for packets that never come.
	unsigned int timeout = 10;
	mysql_options(mysql, MYSQL_OPT_READ_TIMEOUT, &timeout);
	mysql->options.client_flag &= ~CLIENT_DEPRECATE_EOF;
	unsigned long flags = CLIENT_MULTI_STATEMENTS | CLIENT_PS_MULTI_RESULTS;
	if (deprecate_eof) flags |= CLIENT_DEPRECATE_EOF;
	if (!mysql_real_connect(mysql, cl.host, cl.username, cl.password, nullptr, cl.port, nullptr, flags)) {
		diag("Connect failed: %s", mysql_error(mysql));
		mysql_close(mysql);
		return nullptr;
	}
	return mysql;
}

bool run(MYSQL* mysql, const char* sql) {
	if (mysql_query(mysql, sql)) {
		diag("Query failed: '%s': %s", sql, mysql_error(mysql));
		return false;
	}
	do {
		MYSQL_RES* res = mysql_store_result(mysql);
		if (res) mysql_free_result(res);
	} while (mysql_next_result(mysql) == 0);
	return mysql_errno(mysql) == 0;
}

// Executes the statement and returns the first column of the first row of
// every result set, "<ok>" for the final OK, or an error description.
std::vector<std::string> execute(MYSQL_STMT* stmt) {
	std::vector<std::string> out;
	if (mysql_stmt_execute(stmt)) {
		return {std::string("ERROR: ") + mysql_stmt_error(stmt)};
	}
	for (;;) {
		const unsigned int columns = mysql_stmt_field_count(stmt);
		if (columns) {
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
			const int fetched = mysql_stmt_fetch(stmt);
			if (fetched) {
				out.push_back("FETCH " + std::to_string(fetched) + ": " + mysql_stmt_error(stmt));
				mysql_stmt_free_result(stmt);
				return out;
			}
			out.emplace_back(values[0].data(), length);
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

} // namespace

int main() {
	CommandLine cl;
	if (cl.getEnv()) return EXIT_FAILURE;

	const std::string wide(3000, 'x');
	const std::vector<Call> calls = {
		{"two result sets", "CALL reg_stmt_call.two_results()", {wide, "7001", "<ok>"}},
		{"one result set", "CALL reg_stmt_call.one_result()", {"7002", "<ok>"}},
		{"no result set", "CALL reg_stmt_call.no_result()", {"<ok>"}},
	};
	plan(2 * (calls.size() * 3 + 2) + 1);

	MYSQL* setup = connect_proxy(cl, false);
	if (!setup) return exit_status();
	if (!run(setup, "CREATE DATABASE IF NOT EXISTS reg_stmt_call") ||
		!run(setup, "DROP PROCEDURE IF EXISTS reg_stmt_call.two_results") ||
		!run(setup, "DROP PROCEDURE IF EXISTS reg_stmt_call.one_result") ||
		!run(setup, "DROP PROCEDURE IF EXISTS reg_stmt_call.no_result") ||
		!run(setup, "CREATE PROCEDURE reg_stmt_call.two_results() BEGIN "
			"SELECT REPEAT('x',3000) AS c1, 1 AS c2; SELECT 7001 AS c3; END") ||
		!run(setup, "CREATE PROCEDURE reg_stmt_call.one_result() BEGIN SELECT 7002 AS c1; END") ||
		!run(setup, "CREATE PROCEDURE reg_stmt_call.no_result() BEGIN DO 1; END")) {
		return exit_status();
	}
	mysql_close(setup);

	for (const bool deprecate_eof : {false, true}) {
		const char* mode = deprecate_eof ? "CLIENT_DEPRECATE_EOF" : "EOF";
		MYSQL* mysql = connect_proxy(cl, deprecate_eof);
		if (!mysql) {
			skip(calls.size() * 3 + 2, "%s: cannot connect", mode);
			continue;
		}
		for (const Call& call : calls) {
			MYSQL_STMT* stmt = mysql_stmt_init(mysql);
			if (!stmt || mysql_stmt_prepare(stmt, call.sql, strlen(call.sql))) {
				diag("Prepare failed: %s", stmt ? mysql_stmt_error(stmt) : mysql_error(mysql));
				skip(3, "%s %s: cannot prepare", mode, call.label);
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

	MYSQL* teardown = connect_proxy(cl, false);
	ok(teardown && run(teardown, "DROP DATABASE IF EXISTS reg_stmt_call"), "ProxySQL still serves clients; cleanup");
	if (teardown) mysql_close(teardown);
	return exit_status();
}
