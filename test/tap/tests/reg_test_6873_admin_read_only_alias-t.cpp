/**
 * @file reg_test_6873_admin_read_only_alias-t.cpp
 * @brief Regression test for issue #6873: Admin answered
 *   'SELECT @@global.read_only <alias>' with a column always named
 *   '@@global.read_only', ignoring the alias.
 *
 * @details
 * The Monitor checks read_only with 'SELECT @@global.read_only read_only' and
 * reads the column named 'read_only'. Without it, the Monitor keeps its default
 * of read_only=1, so a 'mysql_replication_hostgroups' pair whose server is an
 * Admin endpoint always moved that server to the reader hostgroup.
 *
 * The test checks:
 *  - the column name and value of the plain query (unchanged) and of the
 *    aliased forms, with Admin read-write and read-only;
 *  - the Monitor itself, with the Admin endpoint as the only server of a
 *    replication hostgroups pair: with Admin read-write the server stays in
 *    the writer hostgroup, with Admin read-only it moves to the reader one.
 *
 * The Monitor connects to Admin on 127.0.0.1 with the configured
 * 'mysql-monitor_*' credential, which Admin accepts from local connections.
 *
 * The test uses hostgroups 6873 and 6874, which no other test uses. Before
 * exiting it removes its servers and hostgroups and puts Admin back in the
 * read-only state it found: read-only, or read-write (on v4.0 builds, under
 * the control of the cluster leader election, the default).
 */

#include <chrono>
#include <cstdlib>
#include <string>
#include <thread>

#include "mysql.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;

static const int WRITER_HG = 6873;
static const int READER_HG = 6874;

struct answer_t {
	bool ok { false };
	string name {};
	enum enum_field_types type { MYSQL_TYPE_NULL };
	string value {};
};

static answer_t run_query(MYSQL* admin, const char* query) {
	answer_t a {};
	if (mysql_query(admin, query)) {
		diag("Query '%s' failed: %s", query, mysql_error(admin));
		return a;
	}
	MYSQL_RES* r = mysql_store_result(admin);
	if (r == NULL) {
		return a;
	}
	MYSQL_FIELD* f = mysql_fetch_field(r);
	MYSQL_ROW row = mysql_fetch_row(r);
	if (mysql_num_fields(r) == 1 && f && row && row[0]) {
		a.ok = true;
		a.name = f->name;
		a.type = f->type;
		a.value = row[0];
	}
	mysql_free_result(r);
	return a;
}

static void check_answer(MYSQL* admin, const char* query, const char* exp_name, const char* exp_value) {
	const answer_t a = run_query(admin, query);
	ok(a.ok && a.name == exp_name && a.type == MYSQL_TYPE_LONGLONG && a.value == exp_value,
		"'%s' -> column:'%s' type:%d value:'%s'   expected column:'%s' type:%d value:'%s'",
		query, a.name.c_str(), a.type, a.value.c_str(), exp_name, MYSQL_TYPE_LONGLONG, exp_value);
}

static long count_rows(MYSQL* admin, const string& query) {
	if (mysql_query(admin, query.c_str())) {
		diag("Query '%s' failed: %s", query.c_str(), mysql_error(admin));
		return -1;
	}
	MYSQL_RES* r = mysql_store_result(admin);
	MYSQL_ROW row = r ? mysql_fetch_row(r) : NULL;
	const long n = (row && row[0]) ? strtol(row[0], NULL, 10) : -1;
	if (r) {
		mysql_free_result(r);
	}
	return n;
}

// Waits until the Monitor has placed the Admin endpoint: in the writer
// hostgroup when 'writer' is true, otherwise in the reader hostgroup and no
// longer in the writer one. With 'mysql-monitor_writer_is_also_reader' a
// writer may also be in the reader hostgroup.
static bool wait_for_placement(MYSQL* admin, int port, bool writer, int timeout_s) {
	const string base {
		"SELECT COUNT(*) FROM runtime_mysql_servers WHERE hostname='127.0.0.1' AND port=" +
		std::to_string(port) + " AND hostgroup_id="
	};
	for (int i = 0; i < timeout_s * 10; i++) {
		const long in_writer = count_rows(admin, base + std::to_string(WRITER_HG));
		const long in_reader = count_rows(admin, base + std::to_string(READER_HG));
		if (writer ? in_writer == 1 : (in_reader == 1 && in_writer == 0)) {
			return true;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(100));
	}
	return false;
}

// The port Admin listens on inside the ProxySQL host, from 'admin-mysql_ifaces'.
static int admin_listen_port(MYSQL* admin) {
	if (mysql_query(admin, "SELECT variable_value FROM global_variables WHERE variable_name='admin-mysql_ifaces'")) {
		return -1;
	}
	MYSQL_RES* r = mysql_store_result(admin);
	MYSQL_ROW row = r ? mysql_fetch_row(r) : NULL;
	int port = -1;
	if (row && row[0]) {
		const string ifaces { row[0] };
		const string first { ifaces.substr(0, ifaces.find(';')) };
		const size_t colon = first.rfind(':');
		if (colon != string::npos) {
			port = atoi(first.c_str() + colon + 1);
		}
	}
	if (r) {
		mysql_free_result(r);
	}
	return port;
}

int main() {
	CommandLine cl;

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(16);

	MYSQL* admin = mysql_init(NULL);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(admin));
		return EXIT_FAILURE;
	}

	const answer_t initial = run_query(admin, "SELECT @@global.read_only");
	const bool initial_ro = initial.ok && initial.value == "1";

	// --- Column name and value ------------------------------------------------
	MYSQL_QUERY_T(admin, "PROXYSQL READWRITE");
	check_answer(admin, "SELECT @@global.read_only", "@@global.read_only", "0");
	check_answer(admin, "SELECT @@global.read_only read_only", "read_only", "0");
	check_answer(admin, "SELECT @@global.read_only AS ro", "ro", "0");
	check_answer(admin, "SELECT @@global.read_only `ro_quoted`", "ro_quoted", "0");
	check_answer(admin, "SELECT @@global.read_only AS `read only`", "read only", "0");
	// No alias after AS, and a quoted alias with an escaped quote: the column
	// keeps its default name.
	check_answer(admin, "SELECT @@global.read_only AS", "@@global.read_only", "0");
	check_answer(admin, "SELECT @@global.read_only `a``b`", "@@global.read_only", "0");

	MYSQL_QUERY_T(admin, "PROXYSQL READONLY");
	check_answer(admin, "SELECT @@global.read_only", "@@global.read_only", "1");
	check_answer(admin, "SELECT @@global.read_only read_only", "read_only", "1");
	check_answer(admin, "SELECT @@global.read_only AS ro", "ro", "1");
	MYSQL_QUERY_T(admin, "PROXYSQL READWRITE");

	// --- Monitor --------------------------------------------------------------
	const int port = admin_listen_port(admin);
	ok(port > 0, "Admin listen port from admin-mysql_ifaces   port:%d", port);

	const string hgs { std::to_string(WRITER_HG) + "," + std::to_string(READER_HG) };
	MYSQL_QUERY_T(admin, ("DELETE FROM mysql_servers WHERE hostgroup_id IN (" + hgs + ")").c_str());
	MYSQL_QUERY_T(admin, ("DELETE FROM mysql_replication_hostgroups WHERE writer_hostgroup=" + std::to_string(WRITER_HG)).c_str());
	MYSQL_QUERY_T(admin, ("INSERT INTO mysql_replication_hostgroups (writer_hostgroup, reader_hostgroup, check_type, comment) VALUES (" +
		hgs + ", 'read_only', 'reg_test_6873')").c_str());
	MYSQL_QUERY_T(admin, ("INSERT INTO mysql_servers (hostgroup_id, hostname, port, comment) VALUES (" +
		std::to_string(WRITER_HG) + ", '127.0.0.1', " + std::to_string(port) + ", 'reg_test_6873')").c_str());
	MYSQL_QUERY_T(admin, "LOAD MYSQL SERVERS TO RUNTIME");

	// Several read_only checks must have run; the default interval is 1.5s.
	std::this_thread::sleep_for(std::chrono::seconds(5));
	const bool writer = wait_for_placement(admin, port, true, 1);
	ok(writer, "Admin read-write: the Monitor keeps the Admin endpoint in the writer hostgroup %d", WRITER_HG);
	const long ro_zero = count_rows(admin,
		"SELECT COUNT(*) FROM monitor.mysql_server_read_only_log WHERE hostname='127.0.0.1' AND port=" +
		std::to_string(port) + " AND read_only=0 AND error IS NULL");
	ok(ro_zero > 0, "Admin read-write: the Monitor logged read_only=0   rows:%ld", ro_zero);

	MYSQL_QUERY_T(admin, "PROXYSQL READONLY");
	const bool reader = wait_for_placement(admin, port, false, 20);
	ok(reader, "Admin read-only: the Monitor moves the Admin endpoint to the reader hostgroup %d", READER_HG);
	MYSQL_QUERY_T(admin, "PROXYSQL READWRITE");
	const bool back = wait_for_placement(admin, port, true, 20);
	ok(back, "Admin read-write again: the Monitor moves the Admin endpoint back to the writer hostgroup %d", WRITER_HG);

	// --- Restore --------------------------------------------------------------
	// Every step runs, whatever the previous one returned.
	bool restored = true;
	const auto restore = [&](const string& q) {
		if (mysql_query(admin, q.c_str())) {
			diag("Restore query '%s' failed: %s", q.c_str(), mysql_error(admin));
			restored = false;
		}
	};
	restore("DELETE FROM mysql_servers WHERE hostgroup_id IN (" + hgs + ")");
	restore("DELETE FROM mysql_replication_hostgroups WHERE writer_hostgroup=" + std::to_string(WRITER_HG));
	restore("LOAD MYSQL SERVERS TO RUNTIME");
	if (initial_ro) {
		restore("PROXYSQL READONLY");
	} else if (mysql_query(admin, "PROXYSQL READONLY AUTO")) {
		// Not a v4.0 build: read-write is the plain read-write mode.
		restore("PROXYSQL READWRITE");
	}
	ok(restored, "Servers and replication hostgroups removed, Admin read-only state restored   read_only:%d", initial_ro);

	mysql_close(admin);
	return exit_status();
}
