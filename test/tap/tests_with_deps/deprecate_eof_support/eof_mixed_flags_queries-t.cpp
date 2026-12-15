/**
 * @file eof_mixed_flags_queries-t.cpp
 * @brief This test verifies that ProxySQL handles properly any combination of:
 *   - 'mysql-enable_client_deprecate_eof'
 *   - 'mysql-enable_server_deprecate_eof'
 *   - Compression for frontend and backend connections.
 *   - Fast forward
 *
 *   For both TEXT and BINARY protocols. The test also performs all the checks over fresh/reused backend
 *   connections.
 */

#include <algorithm>
#include <utility>
#include <vector>
#include <string>
#include <stdio.h>
#include <unistd.h>
#include <iostream>

#include "mysql.h"
#include "mysqld_error.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;
using std::vector;

vector<conn_cnf_t> gen_all_configs(const string& ff_user) {
	vector<vector<bool>> all_bin_vec { get_all_bin_vec(5) };
	std::sort(all_bin_vec.begin(), all_bin_vec.end());

	vector<conn_cnf_t> all_test_cnfs {};

	for (const vector<bool>& bin_vec : all_bin_vec) {
		all_test_cnfs.push_back({ bin_vec[4], bin_vec[3], bin_vec[2], bin_vec[1], bin_vec[0], ff_user });
	}
	return all_test_cnfs;
}

int main(int argc, char** argv) {
	CommandLine cl;

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	// Verbose test header
	diag("================================================================================");
	diag("Test: eof_mixed_flags_queries-t");
	diag("================================================================================");
	diag("This test verifies ProxySQL handles combinations of:");
	diag("  - mysql-enable_client_deprecate_eof");
	diag("  - mysql-enable_server_deprecate_eof");
	diag("  - Compression (frontend and backend)");
	diag("  - Fast forward");
	diag(" ");
	diag("For both TEXT and BINARY protocols over fresh/reused backend connections.");
	diag(" ");
	diag("Connection parameters:");
	diag("  - Host: %s", cl.host);
	diag("  - Port: %d", cl.port);
	diag("  - Admin Port: %d", cl.admin_port);
	diag("  - Workdir: %s", cl.workdir);
	diag("================================================================================");
	diag(" ");

	const string FF_USER { cl.username };

	MYSQL* admin = mysql_init(NULL);
	if (!admin) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(admin));
		return EXIT_FAILURE;
	}
	if (!mysql_real_connect(admin, cl.host, cl.admin_username, cl.admin_password, NULL, cl.admin_port, NULL, 0)) {
		fprintf(stderr, "File %s, line %d, Error: %s\n", __FILE__, __LINE__, mysql_error(admin));
		return EXIT_FAILURE;
	}

	const vector<conn_cnf_t> all_test_confs { gen_all_configs(FF_USER) };
	const vector<string> test_files { "eof_packet_mixed_queries-t", "ok_packet_mixed_queries-t" };
	plan(2 * all_test_confs.size() * test_files.size());

	const auto reset_backend_pool = [admin]() -> int {
		MYSQL_QUERY_T(admin, "UPDATE mysql_servers SET max_connections=0");
		MYSQL_QUERY_T(admin, "LOAD MYSQL SERVERS TO RUNTIME");
		const int wait_res = wait_for_cond(admin,
			"SELECT COALESCE(SUM(ConnFree), 0)=0 FROM stats_mysql_connection_pool", 5);
		// Restore limits even if waiting for the pool to drain failed.
		MYSQL_QUERY_T(admin, "LOAD MYSQL SERVERS FROM DISK");
		MYSQL_QUERY_T(admin, "LOAD MYSQL SERVERS TO RUNTIME");
		if (wait_res != EXIT_SUCCESS) {
			diag("Error waiting for ProxySQL to close idle backend connections");
			return EXIT_FAILURE;
		}
		return EXIT_SUCCESS;
	};

	const auto run_configurations = [&](const string& test_file) -> int {
		for (const conn_cnf_t& cnf : all_test_confs) {
			// Fast forward follows the frontend's negotiated compression.
			const bool backend_compression = cnf.fast_forward ? cnf.f_conn_compr : cnf.b_conn_compr;
			if (setenv("TAP_EOF_EXPECT_BACKEND_COMPRESSION", backend_compression ? "ON" : "OFF", 1) != 0) {
				diag("Could not set the expected backend compression");
				return EXIT_FAILURE;
			}
			// Negotiate this configuration on fresh connections before attempting reuse.
			// A connection left by a different case can have different backend capabilities.
			const string cnf_str { to_string(cnf) };
			diag("Executing test '%s' in FRESH backend conns with config '%s'", test_file.c_str(), cnf_str.c_str());
			if (reset_backend_pool() != EXIT_SUCCESS || execute_eof_test(cl, admin, test_file, cnf) != 0) {
				return EXIT_FAILURE;
			}
			diag("Executing test '%s' REUSING backend conns with config '%s'", test_file.c_str(), cnf_str.c_str());
			if (execute_eof_test(cl, admin, test_file, cnf) != 0) {
				return EXIT_FAILURE;
			}
		}
		return EXIT_SUCCESS;
	};

	int rc = EXIT_SUCCESS;
	for (const string& test_file : test_files) {
		rc = run_configurations(test_file);
		if (rc != EXIT_SUCCESS) {
			break;
		}
	}
	const int restored = reset_backend_pool();
	mysql_close(admin);

	return rc == EXIT_SUCCESS && restored == EXIT_SUCCESS ? exit_status() : EXIT_FAILURE;
}
