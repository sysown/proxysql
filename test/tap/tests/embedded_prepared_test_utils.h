#ifndef EMBEDDED_PREPARED_TEST_UTILS_H
#define EMBEDDED_PREPARED_TEST_UTILS_H
// Admin and client helpers shared by the owned prepared-statement fixture and its tests.
#include "mysql.h"
#include "tap.h"
#include "command_line.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#ifndef PROXYSQL_TEST_BINARY
#define PROXYSQL_TEST_BINARY "../../../src/proxysql"
#endif

namespace embedded_prepared_test {
using Rows = std::vector<std::vector<std::string>>;
inline MYSQL* connect(const char* host, int port, const char* user, const char* password) {
	MYSQL* c = mysql_init(nullptr);
	unsigned timeout = 2, read_timeout = 30;
	mysql_options(c, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
	mysql_options(c, MYSQL_OPT_READ_TIMEOUT, &read_timeout);
	if (!mysql_real_connect(c, host, user, password, nullptr, port, nullptr, 0)) {
		mysql_close(c);
		return nullptr;
	}
	fcntl(mysql_get_socket(c), F_SETFD, FD_CLOEXEC);
	return c;
}
inline bool query(MYSQL* c, const std::string& sql, Rows* rows = nullptr) {
	if (!c || mysql_query(c, sql.c_str())) {
		// Statements can contain credentials; print only the server error.
		if (c)
			diag("query error %u: %s", mysql_errno(c), mysql_error(c));
		return false;
	}
	MYSQL_RES* r = mysql_store_result(c);
	if (!r)
		return rows == nullptr && mysql_errno(c) == 0;
	if (rows) {
		rows->clear();
		while (MYSQL_ROW row = mysql_fetch_row(r)) {
			auto lengths = mysql_fetch_lengths(r);
			std::vector<std::string> cells;
			for (unsigned i = 0; i < mysql_num_fields(r); ++i)
				cells.push_back(row[i] ? std::string(row[i], lengths[i]) : "<NULL>");
			rows->push_back(std::move(cells));
		}
	}
	mysql_free_result(r);
	return mysql_errno(c) == 0;
}
inline std::string cell(MYSQL* c, const std::string& sql) {
	Rows rows;
	return query(c, sql, &rows) && rows.size() == 1 && !rows[0].empty() ? rows[0][0] : "";
}
inline bool wait_for(const std::function<bool()>& predicate, int seconds = 45) {
	auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
	do {
		if (predicate())
			return true;
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
	} while (std::chrono::steady_clock::now() < end);
	return false;
}
} // namespace embedded_prepared_test
#endif
