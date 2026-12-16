/**
 * @file reg_test_stmt_resultset_err_no_rows_php-t.cpp
 * @brief Checks handling of STMT binary resultsets with errors by means of PHP test
 *   'reg_test_stmt_resultset_err_no_rows.php'.
 */

#include <iostream>
#include <utility>
#include <vector>

#include "mysql.h"
#include "mysqld_error.h"

#include "proxysql_utils.h"
#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;

int main(int argc, char** argv) {
	plan(1);

	CommandLine cl {};

	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	string php_stdout {};
	string php_stderr {};
	const string php_path { string{ cl.workdir } + "./reg_test_stmt_resultset_err_no_rows.php" };

	// Include interpreter startup and both database connections in the deadline.
	const to_opts_t opts {10 * 1000 * 1000, 0, 0, 0};
	int exec_res = wexecvp(php_path, {}, opts, php_stdout, php_stderr);

	diag("Output from executed test: '%s'", php_path.c_str());
	diag("========================================================================");

	std::cout << php_stdout;
	if (exec_res == ETIME) {
		diag("PHP test timed out after %u seconds", opts.timeout_us / 1000000);
	}
	if (exec_res != EXIT_SUCCESS && !php_stderr.empty()) {
		diag("PHP stderr: %s", php_stderr.c_str());
	}

	diag("========================================================================");

	ok(exec_res == EXIT_SUCCESS, "Test exited with code '%d'", exec_res);

	return exit_status();
}
