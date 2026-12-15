/**
 * @file eof_packet_mixed_queries-t.cpp
 * @brief This test performs a generic load in both TEXT and binary protocol. It can be cross-compiled between
 *   different versions of libmariadbclient with and without support for 'deprecate_eof'.
 * @details The test is compiled twice, once with support for 'DEPRECATE_EOF' and another time without. Since
 *   the test performs a generic traffic test, is used by `eof_mixed_flags_queries-t` to check multiple different
 *   configurations. These are:
 *     - 'mysql-enable_client_deprecate_eof'
 *     - 'mysql-enable_server_deprecate_eof'
 *     - Compression for frontend and backend connections.
 *     - Fast forward
 */

#include <unistd.h>
#include <sys/stat.h>
#include <cstdlib>
#include <vector>
#include <string>
#include <string.h>
#include <stdio.h>

#include "mysql.h"
#include "mysqld_error.h"

#include "proxysql_utils.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::pair;
using std::string;
using std::vector;

constexpr const char* text_table = "test.eof_mixed_queries_text";
constexpr const char* stmt_table = "test.eof_mixed_queries_stmt";
// Every matrix case exercises the same command paths. Keep enough rows for
// repeated reads and writes while bounding the number of serial round trips.
constexpr size_t rows_per_protocol = 64;

struct test_row {
	uint32_t id;
	string c;
	string pad;
};

int reset_test_table(MYSQL* proxy, const char* table) {
	// Keep the table and its AUTO_INCREMENT sequence. The workload records
	// the ID returned by each insert, so it only addresses rows from this run.
	const string clear = string("DELETE FROM ") + table;
	if (mysql_query(proxy, clear.c_str()) == 0) {
		return EXIT_SUCCESS;
	}
	if (mysql_errno(proxy) != ER_NO_SUCH_TABLE && mysql_errno(proxy) != ER_BAD_DB_ERROR) {
		diag("Could not clear %s: %s", table, mysql_error(proxy));
		return EXIT_FAILURE;
	}
	const string create = string("CREATE TABLE IF NOT EXISTS ") + table +
		" (id INTEGER NOT NULL AUTO_INCREMENT PRIMARY KEY, c VARCHAR(255), pad CHAR(60))";
	MYSQL_QUERY(proxy, "CREATE DATABASE IF NOT EXISTS test");
	MYSQL_QUERY(proxy, create.c_str());
	MYSQL_QUERY(proxy, clear.c_str());
	return EXIT_SUCCESS;
}

bool check_backend_compression(MYSQL* proxy, const char* expected) {
	if (mysql_query(proxy, "SHOW SESSION STATUS LIKE 'Compression'") != 0) {
		diag("Could not read backend session compression: %s", mysql_error(proxy));
		return false;
	}
	MYSQL_RES* result = mysql_store_result(proxy);
	if (result == nullptr) {
		diag("Could not read backend session compression result: %s", mysql_error(proxy));
		return false;
	}
	MYSQL_ROW row = mysql_fetch_row(result);
	const bool matched = row && row[1] && strcmp(row[1], expected) == 0;
	diag("Backend session compression is %s, expected %s", row && row[1] ? row[1] : "unknown", expected);
	mysql_free_result(result);
	return matched;
}

std::vector<std::string> queries {
	string("SELECT * FROM ") + text_table + " WHERE id=%u",
	string("INSERT INTO ") + text_table + " (c, pad) VALUES ('%s', '%s')",
	string("UPDATE ") + text_table + " SET c='%s', pad='%s' WHERE id=%u"
};

std::vector<std::string> stmt_queries {
	string("SELECT id,c,pad FROM ") + stmt_table + " WHERE id=?",
	string("INSERT INTO ") + stmt_table + " (c, pad) VALUES (?, ?)",
	string("UPDATE ") + stmt_table + " SET c=?, pad=? WHERE id=?"
};

pair<uint32_t,string> perform_stmt_insert_query(
	MYSQL_STMT* stmti, vector<test_row>& rows
) {
	string err_msg {};

	const string rnd_c = random_string(rand() % 80);
	const string rnd_pad = random_string(rand() % 15);

	string insert_query {};

	uint64_t c_length = rnd_c.size();
	uint64_t pad_length = rnd_pad.size();

	MYSQL_BIND bindsi[2];
	memset(bindsi, 0, sizeof(bindsi));

	bindsi[0].buffer_type = MYSQL_TYPE_VAR_STRING;
	bindsi[0].buffer = const_cast<char*>(rnd_c.c_str());
	bindsi[0].buffer_length = rnd_c.size();
	bindsi[0].is_null = 0;
	bindsi[0].length = &c_length;

	bindsi[1].buffer_type = MYSQL_TYPE_VAR_STRING;
	bindsi[1].buffer = const_cast<char*>(rnd_pad.c_str());
	bindsi[1].buffer_length = rnd_pad.size();
	bindsi[1].is_null = 0;
	bindsi[1].length = &pad_length;

	if (mysql_stmt_bind_param(stmti, bindsi)) {
		string_format("'mysql_stmt_bind_param' at line %d failed: %s", err_msg, __LINE__, mysql_stmt_error(stmti));
		return { EXIT_FAILURE, err_msg };
	}

	if (mysql_stmt_execute(stmti)) {
		string_format("'mysql_stmt_execute' at line %d failed: %s", err_msg, __LINE__, mysql_stmt_error(stmti));
		return { EXIT_FAILURE, err_msg };
	}
	rows.push_back({ static_cast<uint32_t>(mysql_stmt_insert_id(stmti)), rnd_c, rnd_pad });
	return { EXIT_SUCCESS, "" };
}

pair<uint32_t,string> perform_stmt_select_query(
	MYSQL* mysql_server, MYSQL_STMT* stmts, const test_row& expected
) {
	string err_msg {};

	// select binds
	MYSQL_BIND p_binds[1];
	MYSQL_BIND r_binds[3];

	// result values
	char is_null[3];
	uint64_t length[3];
	char error[3];

	// result buffers
	char b_c[255] = { 0 };
	char b_pad[60] = { 0 };
	uint32_t b_id = 0;
	uint32_t id = expected.id;

	memset(p_binds, 0, sizeof(p_binds));
	memset(r_binds, 0, sizeof(r_binds));

	p_binds[0].buffer_type = MYSQL_TYPE_LONG;
	p_binds[0].buffer = reinterpret_cast<char*>(&id);
	p_binds[0].is_null = 0;
	p_binds[0].length = 0;

	int myerr = 0;

	if ((myerr = mysql_stmt_bind_param(stmts, p_binds))) {
		string_format("'mysql_stmt_bind_param' at line %d failed with error %d", err_msg, __LINE__, myerr);
		return { EXIT_FAILURE, err_msg };
	}

	if ((myerr = mysql_stmt_execute(stmts))) {
		string_format("'mysql_stmt_execute' at line %d failed: %s", err_msg, __LINE__, mysql_stmt_error(stmts));
		return { EXIT_FAILURE, err_msg };
	}

	/* id COLUMN */
	r_binds[0].buffer_type= MYSQL_TYPE_LONG;
	r_binds[0].buffer= reinterpret_cast<char*>(&b_id);
	r_binds[0].is_null= &is_null[0];
	r_binds[0].length= &length[0];
	r_binds[0].error= &error[0];

	/* c COLUMN */
	r_binds[1].buffer_type= MYSQL_TYPE_STRING;
	r_binds[1].buffer= b_c;
	r_binds[1].buffer_length= 255;
	r_binds[1].is_null= &is_null[1];
	r_binds[1].length= &length[1];
	r_binds[1].error= &error[1];

	/* pad COLUMN */
	r_binds[2].buffer_type= MYSQL_TYPE_STRING;
	r_binds[2].buffer= b_pad;
	r_binds[2].buffer_length= 60;
	r_binds[2].is_null= &is_null[2];
	r_binds[2].length= &length[2];
	r_binds[2].error= &error[2];

	if ((myerr = mysql_stmt_bind_result(stmts, r_binds))) {
		string_format("'mysql_stmt_bind_result' at line %d failed with error %d", err_msg, __LINE__, myerr);
		return { EXIT_FAILURE, err_msg };
	}

	if ((myerr = mysql_stmt_store_result(stmts)) || mysql_errno(mysql_server) != EXIT_SUCCESS) {
		string_format("'mysql_stmt_store_result' at line %d failed with error %d", err_msg, __LINE__, myerr);
		return { EXIT_FAILURE, err_msg };
	}

	if ((myerr = mysql_stmt_fetch(stmts))) {
		string_format("'mysql_stmt_fetch' at line %d failed with error %d", err_msg, __LINE__, myerr);
		return { EXIT_FAILURE, err_msg };
	}

	bool same_c = expected.c == b_c;
	bool same_pad = expected.pad == b_pad;

	if (same_c == false || same_pad == false) {
		string_format(
			"Received 'c' and 'pad' matches expected values. 'c': (Act: %s, Exp: %s), 'pad': (Act: %s, Exp: %s)",
			err_msg, b_c, expected.c.c_str(), b_pad, expected.pad.c_str()
		);
		return { EXIT_FAILURE, err_msg };
	}

	return { EXIT_SUCCESS, "" };
}


pair<uint32_t,string> perform_select_query(
	MYSQL* mysql_server, const test_row& expected
) {
	const std::string& t_select_query = queries[0];
	std::string select_query {};
	string_format(t_select_query, select_query, expected.id);

	MYSQL_RES* select_res = nullptr;
	string err_msg {};

	int s_res = mysql_query(mysql_server, select_query.c_str());
	if (s_res != 0) {
		string_format(
			"Select query failed. ErrCode: %d, ErrMsg: %s", err_msg,
			mysql_errno(mysql_server), mysql_error(mysql_server)
		);
		goto cleanup;
	}

	{
		// Check that the SELECT resultset isn't illformed
		select_res = mysql_store_result(mysql_server);
		if (select_res == nullptr || mysql_errno(mysql_server) != EXIT_SUCCESS) {
			string_format("'mysql_store_result' at line %d failed: %s", err_msg, __LINE__, mysql_error(mysql_server));
			goto cleanup;
		}

		int field_count = mysql_field_count(mysql_server);
		int row_count = mysql_num_rows(select_res);

		if (field_count != 3 || row_count != 1) {
			string_format(
				"Received resulset should have: 'field_count': (Act: %d, Exp: 3), 'row_count': (Act: %d, Exp: 1)",
				err_msg, field_count, row_count
			);
			goto cleanup;
		}

		MYSQL_ROW row = mysql_fetch_row(select_res);
		bool same_c = expected.c == row[1];
		bool same_pad = expected.pad == row[2];

		if (same_c == false || same_pad == false) {
			const string t_select_err_str {
				"Received 'c' and 'pad' matches expected values."
				" ('c': %s) == ('exp_c': %s), ('pad': %s) == ('exp_pad': %s)",
			};
			string_format(
				t_select_err_str, err_msg, row[1], expected.c.c_str(),
				row[2], expected.pad.c_str()
			);
			goto cleanup;
		}
	}

cleanup:
	mysql_free_result(select_res);

	int err_code = err_msg.empty() == true ? EXIT_SUCCESS : EXIT_FAILURE;
	return { err_code, err_msg };
}

pair<uint32_t,string> perform_stmt_update_query(
	MYSQL_STMT* stmtu, const test_row& target
) {
	string err_msg {};

	MYSQL_BIND bindsu[3];
	memset(bindsu, 0, sizeof(bindsu));

	std::string rnd_c = random_string(rand() % 100);
	std::string rnd_pad = random_string(rand() % 60);

	uint64_t c_length = rnd_c.size();
	uint64_t pad_length = rnd_pad.size();

	bindsu[0].buffer_type = MYSQL_TYPE_VAR_STRING;
	bindsu[0].buffer = const_cast<char*>(rnd_c.c_str());
	bindsu[0].buffer_length = rnd_c.size();
	bindsu[0].is_null = 0;
	bindsu[0].length = &c_length;

	bindsu[1].buffer_type = MYSQL_TYPE_VAR_STRING;
	bindsu[1].buffer = const_cast<char*>(rnd_pad.c_str());
	bindsu[1].buffer_length = rnd_pad.size();
	bindsu[1].is_null = 0;
	bindsu[1].length = &pad_length;

	bindsu[2].buffer_type = MYSQL_TYPE_LONG;
	uint32_t id = target.id;
	bindsu[2].buffer = reinterpret_cast<char*>(&id);
	bindsu[2].is_null = 0;
	bindsu[2].length = 0;

	int myerr = 0;

	if ((myerr=mysql_stmt_bind_param(stmtu, bindsu))) {
		string_format("'mysql_stmt_bind_param' at line %d failed with error %d", err_msg, __LINE__, myerr);
		return { EXIT_FAILURE, err_msg };
	}

	if (mysql_stmt_execute(stmtu)) {
		string_format("'mysql_stmt_execute' at line %d failed: %s", err_msg, __LINE__, mysql_stmt_error(stmtu));
		return { EXIT_FAILURE, err_msg };
	} else {
		return { EXIT_SUCCESS, err_msg };
	}
}

pair<uint32_t,string> perform_update_query(
	MYSQL* mysql_server, const test_row& target
) {
	std::string rnd_c = random_string(rand() % 100);
	std::string rnd_pad = random_string(rand() % 60);

	const std::string& t_update_query = queries[2];
	std::string update_query {};

	string_format(t_update_query, update_query, rnd_c.c_str(), rnd_pad.c_str(), target.id);
	int u_res = mysql_query(mysql_server, update_query.c_str());
	string update_err_str {};

	if (u_res != EXIT_SUCCESS) {
		const string t_update_err_str { "Update queries should be executed correctly. ErrCode: %d, ErrMsg: %s" };
		string_format(t_update_err_str, update_err_str, mysql_errno(mysql_server), mysql_error(mysql_server));
	}

	return { u_res, update_err_str };
}

int test_target_stmt_queries(MYSQL* proxy) {
	int c_err = reset_test_table(proxy, stmt_table);
	ok(c_err == 0, "Test table setup should succeed. ErrCode: %d", c_err);

	if (c_err != 0) {
		std::string error = mysql_error(proxy);
		diag("Table creation failed with error: '%s'", error.c_str());

		return EXIT_FAILURE;
	}

	vector<test_row> rows;
	rows.reserve(rows_per_protocol);
	srand(time(NULL));

	MYSQL_STMT* stmti = mysql_stmt_init(proxy);
	if (mysql_stmt_prepare(stmti, stmt_queries[1].c_str(), stmt_queries[1].size())) {
		diag("'mysql_stmt_prepare' failed with error: '%s'", mysql_stmt_error(stmti));
		return EXIT_FAILURE;
	}

	pair<uint32_t,string> op_res {};

	for (size_t i = 0; i < rows_per_protocol; i++) {
		op_res = perform_stmt_insert_query(stmti, rows);
		if (op_res.first != EXIT_SUCCESS) { break; }
	}

	mysql_stmt_close(stmti);

	if (op_res.first == EXIT_SUCCESS) {
		MYSQL_STMT* stmts = mysql_stmt_init(proxy);

		if (mysql_stmt_prepare(stmts, stmt_queries[0].c_str(), stmt_queries[0].size())) {
			diag("'mysql_stmt_prepare' at line %d failed: %s", __LINE__, mysql_stmt_error(stmts));
			return EXIT_FAILURE;
		}

		MYSQL_STMT* stmtu = mysql_stmt_init(proxy);
		if (mysql_stmt_prepare(stmtu, stmt_queries[2].c_str(), stmt_queries[2].size())) {
			diag("'mysql_stmt_prepare' at line %d failed: %s", __LINE__, mysql_stmt_error(stmtu));
			return EXIT_FAILURE;
		}

		for (size_t i = 0; i < rows.size(); i++) {
			if (i % 2 == 0) {
				op_res = perform_stmt_select_query(proxy, stmts, rows[i]);
				if (op_res.first != EXIT_SUCCESS) { break; }
			} else {
				op_res = perform_stmt_update_query(stmtu, rows[i]);
				if (op_res.first != EXIT_SUCCESS) { break; }
			}
		}

		mysql_stmt_close(stmts);
		mysql_stmt_close(stmtu);
	}

	ok(
		op_res.first == EXIT_SUCCESS, "All 'INSERT/SELECT/UPDATE' operations should succeed: '%s'",
		op_res.second.c_str()
	);

	return !(op_res.first == EXIT_SUCCESS);
}

int test_target_queries(MYSQL* proxy) {
	int c_err = reset_test_table(proxy, text_table);
	ok(c_err == 0, "Test table setup should succeed. ErrCode: %d", c_err);

	if (c_err) {
		std::string error = mysql_error(proxy);
		diag("MySQL Error: '%s'", error.c_str());
		return EXIT_FAILURE;
	}

	vector<test_row> rows;
	rows.reserve(rows_per_protocol);
	srand(time(NULL));

	string insert_error {};
	uint32_t i_err = 0;
	string i_err_str {};

	for (size_t i = 0; i < rows_per_protocol; i++) {
		const string rnd_c = random_string(rand() % 80);
		const string rnd_pad = random_string(rand() % 15);
		const string& t_insert_query = queries[1];
		string insert_query {};

		// Execute the INSERT queries
		string_format(t_insert_query, insert_query, rnd_c.c_str(), rnd_pad.c_str());
		int i_res = mysql_query(proxy, insert_query.c_str());
		i_err = mysql_errno(proxy);

		if (i_err != 0) {
			i_err_str = mysql_error(proxy);
			break;
		}
		rows.push_back({ static_cast<uint32_t>(mysql_insert_id(proxy)), rnd_c, rnd_pad });
	}

	ok(i_err == 0, "Insert queries should be executed correctly. ErrCode: %d, ErrMsg: %s", i_err, i_err_str.c_str());
	if (i_err != 0) {
		return EXIT_FAILURE;
	}

	pair<uint32_t,string> op_res {};

	for (size_t i = 0; i < rows.size(); i++) {
		if (i % 2 == 0) {
			op_res = perform_select_query(proxy, rows[i]);
			if (op_res.first != EXIT_SUCCESS) { break; }
		} else {
			op_res = perform_update_query(proxy, rows[i]);
			if (op_res.first != EXIT_SUCCESS) { break; }
		}
	}

	ok(
		op_res.first == EXIT_SUCCESS, "All 'INSERT/SELECT/UPDATE' operations should succeed: '%s'",
		op_res.second.c_str()
	);

	return !(op_res.first == EXIT_SUCCESS);
}

int main(int argc, char** argv) {
	CommandLine cl;

	const char* expected_compression = std::getenv("TAP_EOF_EXPECT_BACKEND_COMPRESSION");
	plan(3 + 2 + (expected_compression ? 1 : 0));

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	// Verbose test header
	diag("================================================================================");
	diag("Test: eof_packet_mixed_queries-t");
	diag("================================================================================");
	diag("This test performs generic load in both TEXT and BINARY protocols.");
	diag("It is cross-compiled with/without support for 'deprecate_eof'.");
	diag(" ");
	diag("Test scenarios:");
	diag("  - TEXT protocol: INSERT, SELECT, UPDATE operations");
	diag("  - BINARY protocol: Prepared statements for INSERT, SELECT, UPDATE");
	diag(" ");
	diag("Connection parameters:");
	diag("  - Host: %s", cl.host);
	diag("  - Port: %d", cl.port);
	diag("  - Admin Port: %d", cl.admin_port);
	diag("  - Workdir: %s", cl.workdir);
#ifdef NON_EOF_SUPPORT
	diag("  - Build: NON_EOF_SUPPORT (no CLIENT_DEPRECATE_EOF)");
#else
	diag("  - Build: EOF_SUPPORT (with CLIENT_DEPRECATE_EOF)");
#endif
	diag("================================================================================");
	diag(" ");

	MYSQL* admin = mysql_init(NULL);
	if (!admin) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(admin));
		return EXIT_FAILURE;
	}

	if (!mysql_real_connect(admin, cl.host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(admin));
		return EXIT_FAILURE;
	}

	// Change default query rules to avoid replication issues; This test only requires the default hostgroup
	MYSQL_QUERY(admin, "UPDATE mysql_query_rules SET active=0");
	MYSQL_QUERY(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");

	MYSQL* proxy = mysql_init(NULL);
	// Initialize connections
	if (!proxy) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(proxy));
		return EXIT_FAILURE;
	}

	#ifdef NON_EOF_SUPPORT
		std::string mdb_plugins_dir = std::string(cl.workdir) + "../deps/mariadb-connector-c";
		diag("DEBUG: NON_EOF_SUPPORT build - checking MariaDB plugins dir: '%s'", mdb_plugins_dir.c_str());

		// Check if the plugins directory exists
		struct stat st;
		if (stat(mdb_plugins_dir.c_str(), &st) != 0) {
			diag("WARNING: MariaDB plugins directory does not exist: '%s'", mdb_plugins_dir.c_str());
			diag("WARNING: This may cause connection failures due to missing auth plugins");
		} else {
			diag("DEBUG: MariaDB plugins directory exists");
		}
		mysql_options(proxy, MYSQL_PLUGIN_DIR, mdb_plugins_dir.c_str());
	#else
		// Ensure that we make the connection with ProxySQL with 'DEPRECATED_EOF' support
		proxy->options.client_flag |= CLIENT_DEPRECATE_EOF;
	#endif

	bool eof_support = proxy->options.client_flag & (1UL << 24);
	diag("DEBUG: eof_support flag: %d", eof_support);

	// Perform the connection
	diag("DEBUG: Attempting connection to %s:%d with user '%s', flags=%lu", cl.host, cl.port, cl.username, cl.client_flags);
	if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, NULL, cl.port, NULL, cl.client_flags)) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(proxy));
		return EXIT_FAILURE;
	}
	diag("DEBUG: Connection established successfully");

	diag(
		"Testing 'TEXT PROTOCOL' with: { 'eof_support': %d, 'user': '%s', 'client_flags': %lu }",
		eof_support, cl.username, cl.client_flags
	);
	int rc = test_target_queries(proxy);
	if (rc) {
		diag("'TEXT PROTOCOL' queries failed to be executed, aborting further testing");
		mysql_close(proxy);
		goto cleanup;
	}

	diag(
		"Testing 'BINARY PROTOCOL' with: { 'eof_support': %d, 'user': '%s', 'client_flags': %lu }",
		eof_support, cl.username, cl.client_flags
	);
	rc = test_target_stmt_queries(proxy);
	if (rc) {
		diag("'BINARY PROTOCOL' queries failed to be executed, aborting further testing");
		mysql_close(proxy);
		goto cleanup;
	}

	if (expected_compression) {
		ok(check_backend_compression(proxy, expected_compression), "Backend session negotiated the expected compression");
	}
	mysql_close(proxy);

cleanup:

	// Recover default query rules
	MYSQL_QUERY(admin, "UPDATE mysql_query_rules SET active=1");
	MYSQL_QUERY(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");

	mysql_close(admin);

	return exit_status();
}
