#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "mysql.h"

#include "tap.h"
#include "utils.h"
#include "command_line.h"

namespace {

const char* QUERY = "SELECT COALESCE(?, ?, 'all-null')";

struct Param {
	std::string value;
	my_bool is_null;
	unsigned long length;
};

MYSQL* connect_to(const char* host, int port, const char* user, const char* pass) {
	MYSQL* mysql = mysql_init(nullptr);
	if (mysql == nullptr) {
		return nullptr;
	}
	if (!mysql_real_connect(mysql, host, user, pass, nullptr, port, nullptr, 0)) {
		diag("mysql_real_connect to %s:%d failed: %s", host, port, mysql_error(mysql));
		mysql_close(mysql);
		return nullptr;
	}
	return mysql;
}

MYSQL_STMT* prepare(MYSQL* mysql) {
	MYSQL_STMT* stmt = mysql_stmt_init(mysql);
	if (stmt != nullptr && mysql_stmt_prepare(stmt, QUERY, strlen(QUERY))) {
		diag("mysql_stmt_prepare failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		stmt = nullptr;
	}
	return stmt;
}

std::string execute(MYSQL_STMT* stmt, std::vector<Param> params, bool send_types, unsigned int* error = nullptr) {
	if (error) *error = 0;
	MYSQL_BIND binds[2] {};
	for (size_t i = 0; i < 2; i++) {
		params[i].length = params[i].value.size();
		binds[i].buffer_type = MYSQL_TYPE_STRING;
		binds[i].buffer = const_cast<char*>(params[i].value.data());
		binds[i].buffer_length = params[i].length;
		binds[i].length = &params[i].length;
		binds[i].is_null = &params[i].is_null;
	}
	if (mysql_stmt_bind_param(stmt, binds)) {
		return std::string("ERROR bind: ") + mysql_stmt_error(stmt);
	}
	stmt->send_types_to_server = send_types;
	if (mysql_stmt_execute(stmt)) {
		if (error) *error = mysql_stmt_errno(stmt);
		return std::string("ERROR execute: ") + mysql_stmt_error(stmt);
	}
	char value[64] = { 0 };
	unsigned long value_len = 0;
	my_bool is_null = 0;
	MYSQL_BIND result {};
	result.buffer_type = MYSQL_TYPE_STRING;
	result.buffer = value;
	result.buffer_length = sizeof(value);
	result.length = &value_len;
	result.is_null = &is_null;
	if (mysql_stmt_bind_result(stmt, &result) || mysql_stmt_store_result(stmt)) {
		return std::string("ERROR result: ") + mysql_stmt_error(stmt);
	}
	std::string ret;
	if (mysql_stmt_fetch(stmt) == 0) {
		ret = is_null ? "NULL" : std::string(value, value_len);
	} else {
		ret = std::string("ERROR fetch: ") + mysql_stmt_error(stmt);
	}
	mysql_stmt_free_result(stmt);
	return ret;
}

const std::vector<Param> ALL_NULL { { "", 1, 0 }, { "", 1, 0 } };
const std::vector<Param> VALUES { { "a", 0, 0 }, { "b", 0, 0 } };
const std::vector<Param> MIXED { { "", 1, 0 }, { "b", 0, 0 } };

std::vector<std::string> run_sequence(MYSQL* mysql) {
	std::vector<std::string> results;
	MYSQL_STMT* stmt = prepare(mysql);
	if (stmt == nullptr) {
		return results;
	}
	results.push_back(execute(stmt, ALL_NULL, false));
	results.push_back(execute(stmt, VALUES, true));
	results.push_back(execute(stmt, ALL_NULL, false));
	results.push_back(execute(stmt, ALL_NULL, true));
	mysql_stmt_close(stmt);
	return results;
}

} // namespace

int main(int /*argc*/, char** /*argv*/) {
	CommandLine cl;

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(8);

	MYSQL* proxy = connect_to(cl.host, cl.port, cl.username, cl.password);
	MYSQL* backend = connect_to(cl.mysql_host, cl.mysql_port, cl.mysql_username, cl.mysql_password);
	if (proxy == nullptr || backend == nullptr) {
		BAIL_OUT("Cannot connect to ProxySQL or to the backend");
	}

	const std::vector<std::string> expected { "all-null", "a", "all-null", "all-null" };
	const std::vector<std::string> on_backend = run_sequence(backend);
	const std::vector<std::string> on_proxy = run_sequence(proxy);
	ok(on_backend == expected, "Backend accepts a first execute without types when every parameter is NULL");
	const char* labels[] = {
		"first execute, every parameter NULL, types omitted",
		"execute with values and types",
		"later execute, every parameter NULL, types omitted",
		"execute, every parameter NULL, types sent",
	};
	for (size_t i = 0; i < expected.size(); i++) {
		const std::string got = i < on_proxy.size() ? on_proxy[i] : "missing";
		ok(got == expected[i], "ProxySQL %s: expected '%s', got '%s'", labels[i], expected[i].c_str(), got.c_str());
	}

	MYSQL_STMT* stmt = prepare(proxy);
	unsigned int error = 0;
	std::string got = stmt ? execute(stmt, MIXED, false, &error) : "prepare failed";
	ok(error == 1210, "ProxySQL rejects a first execute without types for a non-NULL parameter: %s", got.c_str());
	got = stmt ? execute(stmt, ALL_NULL, false) : "prepare failed";
	ok(got == "all-null", "ProxySQL accepts the same statement once every parameter is NULL: %s", got.c_str());
	got = stmt ? execute(stmt, VALUES, false, &error) : "prepare failed";
	ok(error == 1210, "A NULL-only execute does not retain types for a later non-NULL execute: %s", got.c_str());
	if (stmt) mysql_stmt_close(stmt);

	mysql_close(proxy);
	mysql_close(backend);

	return exit_status();
}
