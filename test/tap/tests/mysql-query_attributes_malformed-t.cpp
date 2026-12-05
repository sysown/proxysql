/**
 * @file mysql-query_attributes_malformed-t.cpp
 * @brief Malformed and hand-built query attribute blocks sent to ProxySQL (issue #6762, v3.1+).
 *
 * A real client library never sends a malformed parameter block, so this test builds the bytes
 * itself and sends them with the bundled connector: mariadb_set_query_attributes() attaches an
 * arbitrary block to the next COM_QUERY of a connection that negotiated CLIENT_QUERY_ATTRIBUTES.
 * (The end-to-end behaviour with a real MySQL client is in mysql_query_attributes.cpp.)
 *
 * Every malformed command carries an INSERT. The checks are:
 *   - the client gets ER_MALFORMED_PACKET (1835);
 *   - the INSERT never reaches the backend: the table stays empty;
 *   - the connection stays usable and in sync, also after a malformed command of 17MB that
 *     spans two protocol packets;
 *   - well-formed blocks built the same way are accepted, and the SQL after them is executed,
 *     including a block of 17MB, larger than one protocol packet;
 *   - a client that does not request the capability keeps the legacy COM_QUERY layout while
 *     the variable is enabled;
 *   - prepared statements sent by the bundled connector in the CLIENT_QUERY_ATTRIBUTES layout
 *     (parameter count, empty parameter names) are executed.
 *
 * Every mysql- variable is restored at the end in both scopes, runtime and memory, each to the
 * value it had: the test's LOAD MYSQL VARIABLES TO RUNTIME loads them all, not only the two it
 * sets. Nothing is saved to disk.
 */

#include <cstring>
#include <string>
#include <vector>

#include "mysql.h"
#include "mysql_variables_snapshot.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;
using std::vector;

namespace {

CommandLine cl;

const unsigned int MALFORMED = 1835; // ER_MALFORMED_PACKET

string query_value(MYSQL* m, const string& q) {
	if (mysql_real_query(m, q.data(), q.size())) {
		return string("ERROR ") + std::to_string(mysql_errno(m)) + ": " + mysql_error(m);
	}
	MYSQL_RES* res = mysql_store_result(m);
	if (res == nullptr) return mysql_errno(m) ? string("ERROR ") + mysql_error(m) : "<no result>";
	string v = "<no rows>";
	if (MYSQL_ROW row = mysql_fetch_row(res)) v = row[0] ? row[0] : "<NULL>";
	mysql_free_result(res);
	return v;
}

bool exec(MYSQL* m, const string& q) {
	if (mysql_real_query(m, q.data(), q.size())) {
		diag("query failed: %.100s -- %s", q.c_str(), mysql_error(m));
		return false;
	}
	MYSQL_RES* res = mysql_store_result(m);
	if (res) mysql_free_result(res);
	return true;
}

MYSQL* connect_to(const char* host, int port, const char* user, const char* pass, unsigned long flags) {
	MYSQL* m = mysql_init(nullptr);
	if (m == nullptr) return nullptr;
	if (!mysql_real_connect(m, host, user, pass, nullptr, port, nullptr, flags)) {
		diag("connection to %s:%d as '%s' failed: %s", host, port, user, mysql_error(m));
		mysql_close(m);
		return nullptr;
	}
	return m;
}

/** One string attribute named 'a' with value 'v': a well-formed block. */
string valid_block() {
	string b;
	b += '\x01';             // parameter_count
	b += '\x01';             // parameter_set_count
	b += '\x00';             // NULL bitmap
	b += '\x01';             // new_params_bind_flag
	b += '\xfe';             // MYSQL_TYPE_STRING
	b += '\x00';             // not unsigned
	b += "\x01" "a";         // name
	b += "\x01" "v";         // value
	return b;
}

struct Malformed {
	const char* what;
	string block;
};

vector<Malformed> malformed_blocks() {
	vector<Malformed> v;
	v.push_back({ "parameter_set_count is 2", string("\x00\x02", 2) });
	v.push_back({ "parameter_set_count is 0", string("\x00\x00", 2) });
	// Only the count: the first byte of the SQL is then read as parameter_set_count.
	v.push_back({ "nothing after parameter_count", string("\x01", 1) });
	v.push_back({ "0xfb as parameter_count", string("\xfb\x01", 2) });
	v.push_back({ "0xff as parameter_count", string("\xff\x01", 2) });
	v.push_back({ "parameter_count 2^64-1", string("\xfe\xff\xff\xff\xff\xff\xff\xff\xff\x01", 10) });
	v.push_back({ "parameter_count 65535 in a short command", string("\xfc\xff\xff\x01", 4) });
	{
		string b = valid_block();
		b[3] = '\x00';
		v.push_back({ "new_params_bind_flag is 0", b });
	}
	{
		string b = valid_block();
		b[4] = '\xf4'; // MYSQL_TYPE_BOOL: not a parameter type
		v.push_back({ "a parameter type with no defined encoding", b });
	}
	{
		string b = valid_block();
		b.resize(b.size() - 2);
		b += string("\xfd\xff\xff\xff", 4); // a value of 16MB-1 in a command of a few bytes
		v.push_back({ "a value longer than the command", b });
	}
	{
		string b = valid_block();
		b.resize(b.size() - 4);
		b += string("\xfc\xff\xff", 3); // a name of 65535 bytes
		v.push_back({ "a name longer than the command", b });
	}
	{
		string b = valid_block();
		b.resize(b.size() - 2);
		b += string("\xfe\xf0\xff\xff\xff\xff\xff\xff\xff", 9); // a 64-bit value length
		v.push_back({ "a 64-bit value length", b });
	}
	return v;
}

} // namespace

int main(int argc, char** argv) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}
	const vector<Malformed> cases = malformed_blocks();

	plan(4 + 2 * static_cast<int>(cases.size()) + 1 + 3 + 2 + 2 + 3 + 1);

	MYSQL* admin = connect_to(cl.admin_host, cl.admin_port, cl.admin_username, cl.admin_password, 0);
	MYSQL* direct = connect_to(cl.mysql_host, cl.mysql_port, cl.mysql_username, cl.mysql_password, 0);
	if (admin == nullptr || direct == nullptr) {
		BAIL_OUT("cannot connect to ProxySQL admin or to MySQL");
	}
	const string writer_hostgroup = query_value(admin, "SELECT default_hostgroup FROM runtime_mysql_users WHERE username="
		+ mysql_vars::quoted(cl.username) + " AND frontend=1");
	if (writer_hostgroup.empty() || writer_hostgroup.find_first_not_of("0123456789") != string::npos) {
		BAIL_OUT("cannot read the test user's writer hostgroup: %s", writer_hostgroup.c_str());
	}
	const mysql_vars::Snapshot saved_vars = mysql_vars::take(admin);
	const string orig_client = mysql_vars::runtime_of(saved_vars, "mysql-enable_client_query_attributes");
	if (orig_client != "true" && orig_client != "false") {
		BAIL_OUT("mysql-enable_client_query_attributes is not available: %s", orig_client.c_str());
	}
	// Puts back what the test changes: used at the end, and before aborting once the variables
	// were touched. Runtime first, then the memory values, which may have differed from it (no
	// LOAD after them).
	bool component_installed = false;
	auto restore = [&]() -> bool {
		const bool restored = mysql_vars::restore(admin, saved_vars);
		const bool dropped = exec(direct, "DROP TABLE IF EXISTS test.qa_malformed");
		const bool uninstalled = !component_installed || exec(direct, "UNINSTALL COMPONENT 'file://component_query_attributes'");
		return restored && dropped && uninstalled;
	};
	const bool enabled = mysql_vars::restore_memory(admin, saved_vars, saved_vars, true)
		&& exec(admin, "SET mysql-enable_client_query_attributes='true'")
		&& exec(admin, "SET mysql-enable_server_query_attributes='true'")
		&& exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
	const bool table = exec(direct, "CREATE DATABASE IF NOT EXISTS test")
		&& exec(direct, "DROP TABLE IF EXISTS test.qa_malformed")
		&& exec(direct, "CREATE TABLE test.qa_malformed (id INT PRIMARY KEY)");
	const string component_count = query_value(direct,
		"SELECT COUNT(*) FROM mysql.component WHERE component_urn='file://component_query_attributes'");
	if (component_count == "0") {
		component_installed = exec(direct, "INSTALL COMPONENT 'file://component_query_attributes'");
	}
	if (!enabled || !table || (component_count != "1" && !component_installed)) {
		const bool restored = restore();
		BAIL_OUT("cannot prepare the test%s", restored ? "" : "; cleanup failed");
	}

	MYSQL* proxy = connect_to(cl.host, cl.port, cl.username, cl.password, CLIENT_QUERY_ATTRIBUTES);
	MYSQL* legacy = connect_to(cl.host, cl.port, cl.username, cl.password, 0);
	if (proxy == nullptr || legacy == nullptr) {
		const bool restored = restore();
		BAIL_OUT("cannot connect to ProxySQL%s", restored ? "" : "; cleanup failed");
	}
	ok(mariadb_query_attributes_negotiated(proxy), "a client requesting CLIENT_QUERY_ATTRIBUTES negotiates it");
	ok(!mariadb_query_attributes_negotiated(legacy), "a client not requesting it does not");
	ok(query_value(legacy, "SELECT 41") == "41", "the legacy client's COM_QUERY is read with the legacy layout");
	ok(query_value(proxy, "SELECT 42") == "42", "a COM_QUERY with zero attributes is executed");

	int id = 0;
	for (const Malformed& c : cases) {
		id++;
		const string q = "INSERT INTO test.qa_malformed (id) VALUES (" + std::to_string(id) + ")";
		mariadb_set_query_attributes(proxy, c.block.data(), c.block.size());
		const int rc = mysql_real_query(proxy, q.data(), q.size());
		ok(rc != 0 && mysql_errno(proxy) == MALFORMED, "%s: error %u (got %u: %s)", c.what, MALFORMED,
			mysql_errno(proxy), mysql_error(proxy));
		const string next = query_value(proxy, "SELECT " + std::to_string(1000 + id));
		ok(next == std::to_string(1000 + id), "%s: the connection is usable and in sync (%s)", c.what, next.c_str());
	}
	ok(query_value(direct, "SELECT COUNT(*) FROM test.qa_malformed") == "0", "no malformed command reached the backend");

	// A malformed command of 17MB: two protocol packets, reassembled before it is parsed.
	{
		const string block = string("\x00\x02", 2);
		const string q = "INSERT INTO test.qa_malformed (id) VALUES (500) /* " + string(17 * 1024 * 1024, 'x') + " */";
		mariadb_set_query_attributes(proxy, block.data(), block.size());
		const int rc = mysql_real_query(proxy, q.data(), q.size());
		ok(rc != 0 && mysql_errno(proxy) == MALFORMED, "malformed 17MB command: error %u (got %u: %s)", MALFORMED,
			mysql_errno(proxy), mysql_error(proxy));
		ok(query_value(proxy, "SELECT 1500") == "1500", "the connection is in sync after the 17MB command");
		ok(query_value(direct, "SELECT COUNT(*) FROM test.qa_malformed") == "0", "the 17MB command did not reach the backend");
	}

	// Well-formed blocks built the same way are accepted.
	{
		const string block = valid_block();
		mariadb_set_query_attributes(proxy, block.data(), block.size());
		const string v = query_value(proxy, "SELECT 43");
		ok(v == "43", "a well-formed block is accepted and the SQL after it is executed (%s)", v.c_str());
		mariadb_set_query_attributes(proxy, block.data(), block.size());
		const bool inserted = exec(proxy, "INSERT INTO test.qa_malformed (id) VALUES (600)");
		ok(inserted && query_value(direct, "SELECT COUNT(*) FROM test.qa_malformed WHERE id=600") == "1",
			"an INSERT with a well-formed block reaches the backend");
	}

	// A well-formed block of 17MB: it spans two protocol packets from the client, and again
	// from ProxySQL to the backend, which must accept the command.
	{
		const size_t big = 17 * 1024 * 1024;
		string block("\x02\x01\x00\x01", 4); // two attributes, one set, neither NULL, new types
		block.append("\xfe\x00\x01" "a" "\xfe\x00\x01" "b", 8); // types and names
		block += '\xfe';
		for (int i = 0; i < 8; i++) block += static_cast<char>((static_cast<uint64_t>(big) >> (8 * i)) & 0xff);
		const string prefix = "17MB-attr";
		block += prefix;
		block.append(big - prefix.size(), 'v');
		block += "\x06" "marker";
		mariadb_set_query_attributes(proxy, block.data(), block.size());
		// The query-attributes component is installed locally on the writer.
		const string v = query_value(proxy,
			"SELECT /* hostgroup=" + writer_hostgroup + " */ "
			"CONCAT(LEFT(mysql_query_attribute_string('a'), 9), ':', mysql_query_attribute_string('b'))");
		ok(v == prefix + ":marker", "MySQL sees the 17MB attribute's prefix and the attribute after it (%s)", v.c_str());
		const string next = query_value(proxy, "SELECT 45");
		ok(next == "45", "the connection is in sync after it (%s)", next.c_str());
	}

	// Prepared statements in the CLIENT_QUERY_ATTRIBUTES layout, as the bundled connector sends them.
	{
		MYSQL_STMT* stmt = mysql_stmt_init(proxy);
		const string q = "INSERT INTO test.qa_malformed (id) VALUES (?)";
		int value = 0;
		MYSQL_BIND b[1];
		memset(b, 0, sizeof(b));
		b[0].buffer_type = MYSQL_TYPE_LONG;
		b[0].buffer = &value;
		bool good = stmt && mysql_stmt_prepare(stmt, q.data(), q.size()) == 0 && mysql_stmt_bind_param(stmt, b) == 0;
		for (int i = 0; i < 3 && good; i++) {
			value = 700 + i;
			good = mysql_stmt_execute(stmt) == 0;
		}
		if (!good && stmt) diag("prepared INSERT: %s", mysql_stmt_error(stmt));
		ok(good, "a prepared statement with a placeholder executes 3 times on the negotiated connection");
		if (stmt) mysql_stmt_close(stmt);

		stmt = mysql_stmt_init(proxy);
		const string q0 = "INSERT INTO test.qa_malformed (id) VALUES (710)";
		good = stmt && mysql_stmt_prepare(stmt, q0.data(), q0.size()) == 0 && mysql_stmt_execute(stmt) == 0;
		if (!good && stmt) diag("prepared INSERT without placeholders: %s", mysql_stmt_error(stmt));
		ok(good, "a prepared statement without placeholders executes on the negotiated connection");
		if (stmt) mysql_stmt_close(stmt);

		const string ids = query_value(direct, "SELECT GROUP_CONCAT(id ORDER BY id) FROM test.qa_malformed");
		ok(ids == "600,700,701,702,710", "the backend received exactly the accepted statements (%s)", ids.c_str());
	}

	ok(restore(), "table and installed component removed, and variables restored in runtime and memory");

	mysql_close(proxy);
	mysql_close(legacy);
	mysql_close(direct);
	mysql_close(admin);
	return exit_status();
}
