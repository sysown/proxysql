#ifndef UTILS_H
#define UTILS_H

#include <algorithm>
#include <functional>
#include <string>
#include <thread>
#include <vector>
#include <fstream>
#include <unistd.h>
#include <utility>
#include <time.h>

#include "curl/curl.h"
#include "mysql.h"
#include "sqlite3db.h"
#include "json_fwd.hpp"

#include "command_line.h"
#include "sql_text.h"
#include "mysql.h"

#ifdef CLOCK_MONOTONIC_RAW
#define PROXYSQL_CLOCK_MONOTONIC CLOCK_MONOTONIC_RAW
#else
#define PROXYSQL_CLOCK_MONOTONIC CLOCK_MONOTONIC
#endif

template <typename T>
using rc_t = std::pair<int,T>;

#define _S(s) ( std::string {s} )
#define _TO_S(s) ( std::to_string(s) )

// Improve dependency failure compilation error
#ifndef DISABLE_WARNING_COUNT_LOGGING

extern "C" {

/* We are overriding some of the mariadb APIs to extract the warning count and print it in the log. 
   This override will apply to all TAP tests, except when the TAP test is linked with the MySQL client library (LIBMYSQL_HELPER defined).
*/
static MYSQL* (*real_mysql_init)(MYSQL* mysql) = &mysql_init;
static int (*real_mysql_query)(MYSQL* mysql, const char* query) = &mysql_query;
static MYSQL_RES* (*real_mysql_store_result)(MYSQL* mysql) = &mysql_store_result;
static void (*real_mysql_close)(MYSQL* mysql) = &mysql_close;
static MYSQL_STMT* (*real_mysql_stmt_init)(MYSQL* mysql) = &mysql_stmt_init;
static int (*real_mysql_stmt_prepare)(MYSQL_STMT* stmt, const char* stmt_str, unsigned long length) = &mysql_stmt_prepare;
static int (*real_mysql_stmt_execute)(MYSQL_STMT* stmt) = &mysql_stmt_execute;
static int (*real_mysql_stmt_store_result)(MYSQL_STMT* stmt) = &mysql_stmt_store_result;
static my_bool (*real_mysql_stmt_close)(MYSQL_STMT* stmt) = &mysql_stmt_close;

MYSQL* mysql_init_override(MYSQL* mysql, const char* file, int line);
int mysql_query_override(MYSQL* mysql, const char* query, const char* file, int line);
MYSQL_RES* mysql_store_result_override(MYSQL* mysql, const char* file, int line);
void mysql_close_override(MYSQL* mysql, const char* file, int line);
MYSQL_STMT* mysql_stmt_init_override(MYSQL* mysql, const char* file, int line);
int mysql_stmt_prepare_override(MYSQL_STMT* stmt, const char* stmt_str, unsigned long length, const char* file, int line);
int mysql_stmt_execute_override(MYSQL_STMT* stmt, const char* file, int line);
int mysql_stmt_store_result_override(MYSQL_STMT* stmt, const char* file, int line);
my_bool mysql_stmt_close_override(MYSQL_STMT* stmt, const char* file, int line);

#define mysql_init(mysql) mysql_init_override(mysql,__FILE__,__LINE__)
#define mysql_query(mysql,query) mysql_query_override(mysql,query,__FILE__,__LINE__)
#define mysql_store_result(mysql) mysql_store_result_override(mysql,__FILE__,__LINE__)
#define mysql_close(mysql) mysql_close_override(mysql,__FILE__,__LINE__)
#define mysql_stmt_init(mysql) mysql_stmt_init_override(mysql,__FILE__,__LINE__)
#define mysql_stmt_prepare(stmt,stmt_str,length) mysql_stmt_prepare_override(stmt,stmt_str,length,__FILE__,__LINE__)
#define mysql_stmt_execute(stmt) mysql_stmt_execute_override(stmt,__FILE__,__LINE__)
#define mysql_stmt_store_result(stmt) mysql_stmt_store_result_override(stmt,__FILE__,__LINE__)
#define mysql_stmt_close(stmt) mysql_stmt_close_override(stmt,__FILE__,__LINE__)

}

static inline int mysql_query_override(MYSQL* mysql, const std::string& query, const char* file, int line) {
	return mysql_query_override(mysql, query.c_str(), file, line);
}

#else
static inline int mysql_query(MYSQL* mysql, const std::string& query) {
	return mysql_query(mysql, query.c_str());
}
#endif 

/**
 * @brief Simple macro to use with 'mysql_query' versions.
 * @details E.g: `mysql_query_ext_val(admin, SELECT_RUNTIME_VAR"'mysql-eventslog_filename'", "")`.
 */
#define SELECT_RUNTIME_VAR "SELECT variable_value FROM runtime_global_variables WHERE variable_name="

/**
 * @brief Computes the binomial coefficient C(n, k)
 */
long long binom_coeff(int n, int k);

/**
 * @brief Computes the probability for all buckets has at least one elem.
 * @param N Number of elements to place.
 * @param M Number of buckets to fill.
 * @return The computed probability.
 */
long double prob_filled(int N, int M);

/**
 * @brief Computes the inverse of 'prob_filled', finding the min number of elements so the target
 *  probability is reached.
 * @details NOTE: The inverse of 'prob_filled' isn't trivial to compute, due to this, this method
 *  computes it numerically using a simple binary search. The search isn't optimized or built to work
 *  with a generic M, yet it reasonably fits its current use cases for small M values.
 * @param tg_prob The target probability for which to find the number of elements.
 * @param M The number of buckets in which to place the elements.
 * @return Number of elements necessary to achieve the target probability.
 */
int find_min_elems(double tg_prob, int M);

/**
 * @brief Returns the string representation of an std::thread
 * @param id Thread id to be converted to string.
 * @return The string representation of the thread::id.
 */
std::string to_string(std::thread::id id);

/**
 * @brief Replaces all occurrences of a substring in a given string with another substring.
 * @param str The string which matches are to be replaced.
 * @param match The string which occurrences shall be replaced.
 * @param repl The string used to replace 'match' occurrences.
 * @return A new string with all 'match' occurrences replaced by 'repl'.
 */
std::string replace_str(const std::string& str, const std::string& match, const std::string& repl);

/**
 * @brief Helper function to disable Core nodes scheduler from ProxySQL Cluster nodes.
 * @details In the CI environment, 'Scheduler' is used to induce extra load via Admin interface on
 *  all the cluster nodes. Disabling this allows for more accurate measurements on the primary.
 * @param cl CommandLine arguments supplied to the test.
 * @param admin Already opened Admin conn to the primary instance.
 * @return On success, the opened Admin connections to the Core nodes used to change their config,
 *  these conns should later be used to restore their original config. On failure, a pair of shape
 *  '{ EXIT_FAILURE, {} }'.
 */
std::pair<int,std::vector<MYSQL*>> disable_core_nodes_scheduler(CommandLine& cl, MYSQL* admin);

/**
 * @brief Wrapper for 'mysql_query' with logging for convenience.
 * @details Should be used through 'mysql_query_t' macro.
 * @return Result of calling 'mysql_query'.
 */
int mysql_query_t__(MYSQL* mysql, const char* query, const char* f, int ln, const char* fn);
inline static int mysql_query_t__(MYSQL* mysql, const std::string& query, const char* f, int ln, const char* fn) {
	return mysql_query_t__(mysql, query.c_str(), f, ln, fn);
}

/**
 * @brief Convenience macro with query logging.
 */
#define mysql_query_t(mysql, query)\
	mysql_query_t__(mysql, query, __FILE__, __LINE__, __func__)

/**
 * @brief Dump hostgroup diagnostic info when a connection/query fails.
 * @details Queries runtime_mysql_servers and stats_mysql_connection_pool
 *   for the given hostgroup, printing results via diag(). Requires an
 *   admin connection. Safe to call with NULL admin (no-op).
 */
void dump_hostgroup_debug(MYSQL* admin, int hostgroup);

#define MYSQL_QUERY(mysql, query) \
	do { \
		if (mysql_query(mysql, query)) { \
			fprintf(stderr, "File %s, line %d, Error: %s\n", \
					__FILE__, __LINE__, mysql_error(mysql)); \
			return EXIT_FAILURE; \
		} \
	} while(0)

#define MYSQL_QUERY_err(mysql, query) \
	do { \
		if (mysql_query(mysql, query)) { \
			fprintf(stderr, "File %s, line %d, Error: %s\n", \
					__FILE__, __LINE__, mysql_error(mysql)); \
		} \
	} while(0)

#define MYSQL_QUERY_T(mysql, query) \
	do { \
		if (mysql_query_t(mysql, query)) { \
			fprintf(stderr, "File %s, line %d, Error: %d - %s\n", __FILE__, __LINE__, mysql_errno(mysql), mysql_error(mysql)); \
			return EXIT_FAILURE; \
		} \
	} while(0)

int show_variable(MYSQL *mysql, const std::string& var_name, std::string& var_value, bool new_connection=false);
int show_admin_global_variable(MYSQL *mysql, const std::string& var_name, std::string& var_value);
int set_admin_global_variable(MYSQL *mysql, const std::string& var_name, const std::string& var_value);
int get_server_version(MYSQL *mysql, std::string& version);
int select_config_file(MYSQL* mysql, std::string& resultset);

/*
 * @return int Zero in case of success, or the errno returned by `execvp` in case of failure.
 */
int execvp(const std::string& file, const std::vector<const char*>& argv, std::string& result);

/**
 * @brief Executes a command using popen and returns the output in the string supplied as second parameter.
 *
 * @param cmd The command to be executed.
 * @param result String with the output of the executed command.
 * @return int The error code returned by popen.
 */
int exec(const std::string& cmd, std::string& result);

// create table test.sbtest1 with num_rows rows
int create_table_test_sbtest1(int num_rows, MYSQL *mysql);
int create_table_test_sqlite_sbtest1(int num_rows, MYSQL *mysql); // as above, but for SQLite3 server
int add_more_rows_test_sbtest1(int num_rows, MYSQL *mysql, bool sqlite=false);

/**
 * @brief Returns the current monotonic time by 'clock_gettime'.
 * @return Current monotonic time in microseconds (us).
 */
unsigned long long monotonic_time();

using mysql_res_row = std::vector<std::string>;

/**
 * @brief Function that extracts the provided 'MYSQL_RES' into a vector of vector of
 *   strings.
 * @param my_res The 'MYSQL_RES' for which to extract the values. In case of
 *   being NULL an empty vector is returned.
 * @return The extracted values of all the rows present in the resultset.
 */
std::vector<mysql_res_row> extract_mysql_rows(MYSQL_RES* my_res);
/**
 * @brief Executes the given query and returns the received resultset, if any.
 * @param mysql Already oppened MYSQL connection.
 * @param query The query to be executed.
 * @return A pair of kind {err_code, results}; 'results' is left empty if either:
 *   * Query produces no resulset.
 *   * An error takes place during query execution or resultset retrieval.
 */
rc_t<std::vector<mysql_res_row>> mysql_query_ext_rows(MYSQL* mysql, const std::string& query);

using sq3_col_def_t = std::string;
using sq3_row_t = std::vector<std::string>;
using sq3_err_t = int;
using sq3_res_t = std::tuple<std::vector<sq3_col_def_t>,std::vector<sq3_row_t>,int64_t,sq3_err_t>;

enum SQ3_RES_T {
	SQ3_COLUMNS_DEF,
	SQ3_ROWS,
	SQ3_AFFECTED_ROWS,
	SQ3_ERR
};

/**
 * @brief Executes the provided query in the supplied sqlite3 db object.
 * @param db Already initialized 'sqlite3' handler.
 * @param query The query to be executed.
 * @return An 'sq3_result_t' object holding the result, depending on the type of query and result, different
 *  fields will be populated, in case of success:
 *   - For DQL stmts COLUMN_DEF and ROWS will hold the columns definitions and the rows from the resultset.
 *   - For DML stmts the AFFECTED_ROWS will show the number of modified rows.
 *  In case of failure, ERR field will be populated and others will remain empty.
 */
sq3_res_t sqlite3_execute_stmt(sqlite3* db, const std::string& query);

/**
 * @brief Utility one-liner macro to check for query failure on a 'ext_val_t<T>'.
 * @param val The 'ext_val_t<T>' to be checked.
 * @return In case of failure, 'EXIT_FAILURE' after logging the error, continues otherwise.
 */
#define CHECK_EXT_VAL(conn, val)\
	do {\
		if (val.err) {\
			diag("%s:%d: Query failed   err=\"%s\"", __func__, __LINE__, get_ext_val_err(conn, val).c_str());\
			return EXIT_FAILURE;\
		}\
	} while(0)

/**
 * @brief Utility one-liner macro to check for query failure on a 'ext_val_t<T>'.
 * @param val The 'ext_val_t<T>' to be checked.
 * @return In case of failure, 'EXIT_FAILURE' after logging the error, continues otherwise.
 */
#define SQ3_CHECK_EXT_VAL(val)\
	do {\
		if (val.err) {\
			diag("%s:%d: Query failed   err=\"%s\"", __func__, __LINE__, sq3_get_ext_val_err(val).c_str());\
			return EXIT_FAILURE;\
		}\
	} while(0)

/**
 * @brief Holds the result of an `mysql_query_ext_val` operation.
 */
template <typename T>
struct ext_val_t {
	// @brief Error that took place during query exuction or value extraction.
	int err;
	// @brief Final value extracted from resultset and parsed.
	// @details In case of error filled with 'def_val' param for 'mysql_query_ext_val'.
	T val;
	// @brief String representation of the received value.
	// @details Useful in case of parsing error.
	std::string str;
};

/**
 * @brief Specializations of function 'ext_single_row_val' for different types.
 * @details These functions serve as the extension point for `mysql_query_ext_val`. A new specialization of
 *  the function is required for each type that `mysql_query_ext_val` should support for the default value.
 * @param row The row from which the first value is going to be extracted and parsed.
 * @param def_val The default value to use in case of failure to extract.
 * @return An `ext_val_t<T>` where T is the type of the provided default value.
 */
ext_val_t<std::string> ext_single_row_val(const mysql_res_row& row, const std::string& def_val);
ext_val_t<int32_t> ext_single_row_val(const mysql_res_row& row, const int32_t& def_val);
ext_val_t<uint32_t> ext_single_row_val(const mysql_res_row& row, const uint32_t& def_val);
ext_val_t<int64_t> ext_single_row_val(const mysql_res_row& row, const int64_t& def_val);
ext_val_t<uint64_t> ext_single_row_val(const mysql_res_row& row, const uint64_t& def_val);

/**
 * @brief Helper function that executed a query and extracts a single value from the resultset.
 * @details Example use case:
 *  ```
 *  ext_val_t<uint64_t> cur_conns {
 *      mysql_query_ext_val(admin,
 *          "SELECT SUM(ConnUsed + ConnFree) FROM stats.stats_mysql_connection_pool", uint64_t(0)
 *      )
 *  };
 *
 *  if (cur_conns.err) {
 *      const string err { get_ext_val_err(admin, cur_conns) };
 *      diag("Fetching conn count from pool failed   err:'%s'", err.c_str());
 *  }
 *  ```
 *  Provides a single line way of handling a value extraction + boilerplate error handling. The casting of the
 *  second supplied integer isn't optional, this way there can be disambiguation based on parameter type.
 *
 * @param mysql Already oppened MYSQL connection.
 * @param query The query to be executed.
 * @param def_val Default value to be used in case of extraction failure.
 * @return An `ext_val_t<T>` where T is the type of the provided default value.
 */
template <typename T>
ext_val_t<T> mysql_query_ext_val(MYSQL* mysql, const std::string& query, const T& def_val) {
	 const auto rows { mysql_query_ext_rows(mysql, query) };

	 if (rows.first) {
		return { static_cast<int>(rows.first), def_val };
	 } else if (rows.second.empty()) {
		return { -1, def_val };
	 } else {
		 return ext_single_row_val(rows.second.front(), def_val);
	 }
}

template <typename T>
ext_val_t<T> sq3_query_ext_val(sqlite3* db, const std::string& query, const T& def_val) {
	const auto& sq3_res { sqlite3_execute_stmt(db, query) };
	const auto& sq3_err { std::get<SQ3_RES_T::SQ3_ERR>(sq3_res) };
	const auto& sq3_rows { std::get<SQ3_RES_T::SQ3_ROWS>(sq3_res) };

	if (sq3_err) {
		return { sq3_err, def_val };
	} else if (sq3_rows.empty()) {
		return { -1, def_val };
	} else {
		return ext_single_row_val(sq3_rows.front(), def_val);
	}
}

template <typename T>
std::string sq3_get_ext_val_err(const ext_val_t<T>& ext_val) {
	if (ext_val.err == -1) {
		return "Received invalid empty resultset/row";
	} else if (ext_val.err == -2) {
		return "Failed to parse response value '" + ext_val.str + "'";
	} else {
		return std::string { sqlite3_errstr(ext_val.err) };
	}
}

/**
 * @brief Extract the error from a `ext_val_t<T>`.
 * @param mysql Already oppened MYSQL connection.
 * @param res A value extraction result that failed.
 * @return The string message for the error hold in the supplied `ext_val_t`.
 */
template <typename T>
std::string get_ext_val_err(MYSQL* mysql, const ext_val_t<T>& ext_val) {
	if (ext_val.err == -1) {
		return "Received invalid empty resultset/row";
	} else if (ext_val.err == -2) {
		return "Failed to parse response value '" + ext_val.str + "'";
	} else {
		return std::string { mysql_error(mysql) };
	}
}

/**
 * @brief Waits until the provided endpoint is ready to be used or the
 *   timeout period expired. For this checks the return code of
 *   'perform_simple_post' which only fails in case the 'CURL' request couldn't
 *   be performed, which is interpreted as endpoint not being yet ready.
 *
 * @param endpoint The endpoint to be queried.
 * @param post_params The required params to be supplied for the 'POST' endpoint
 *   call.
 * @param timeout The max time to wait before declaring a timeout, and
 *   returning '-1'.
 * @param delay The delay specified in 'ms' to be waited between retries.
 *
 * @return '0' in case the endpoint became available before the timeout, or
 *   '-1' in case the timeout expired.
 */
int wait_post_enpoint_ready(
	std::string endpoint, std::string post_params, uint32_t timeout, uint32_t delay=100
);

int wait_get_enpoint_ready(
	std::string endpoint, uint32_t timeout, uint32_t delay=100, const std::string& userpwd=""
);

/**
 * @brief Perform a simple POST query to the specified endpoint using the supplied
 *  'post_params'.
 *
 * @param endpoint The endpoint to be exercised by the POST.
 * @param post_params The post parameters to be supplied to the script.
 * @param curl_out_err A uint64_t reference returning the result code of the
 *   query in case it has been performed. In case the query couldn't be
 *   performed, this value is never initialized.
 * @param curl_res_err A string reference to collect the error as a string reported
 *   by 'libcurl' in case of failure.
 *
 * @return The response code of the query in case of the query.
 */
CURLcode perform_simple_post(
	const std::string& endpoint, const std::string& params, uint64_t& curl_res_code, std::string& curl_res_data
);

CURLcode perform_simple_get(const std::string& endpoint, uint64_t& curl_res_code, std::string& curl_res_data, const std::string& userpwd = "");

/**
 * @brief Generates a random string of the length of the provider 'strSize'
 *  parameter.
 *
 * @param strSize The size of the string to be generated.
 * @return A random string.
 */
std::string random_string(std::size_t strSize);

/**
 * @brief Helper function to wait for replication to complete,
 *   performs a simple supplied queried until it succeed or the
 *   timeout expires.
 *
 * @param proxy A already opened MYSQL connection to ProxySQL.
 * @param proxy_admin A already opened MYSQL connection to ProxySQL Admin interface.
 * @param check Query to perform until timeout expires. The query is expected to produce
 *   a result with only one ROW and one FIELD containing non-case sensitive strings "TRUE"
 *   or "FALSE". "TRUE" meaning that the replication check succeed.
 * @param timeout The timeout in seconds to retry the query.
 * @param reader_hg The current 'reader hostgroup' for which
 *   servers replication needs to be waited.
 *
 * @return EXIT_SUCCESS in case of success, EXIT_FAILURE
 *   otherwise.
 */
int wait_for_replication(
	MYSQL* proxy, MYSQL* proxy_admin, const std::string& check, uint32_t timeout, uint32_t reader_hg
);

/**
 * NOTE: This is a duplicate of 'proxysql_find_charset_collate' in 'MySQL_Variables.h'. Including
 * 'MySQL_Variables' is not a easy task due to its interdependeces with other ProxySQL modules.
 */
/*
#ifdef LIBMYSQL_HELPER
MY_CHARSET_INFO * proxysqlTap_find_charset_collate(const char *collatename);
#else
MARIADB_CHARSET_INFO * proxysqlTap_find_charset_collate(const char *collatename);
#endif
*/
/**
 * @brief Creates the new supplied user in ProxySQL with the provided
 *   attributes.
 *
 * @param proxysql_admin An already opened connection to ProxySQL Admin.
 * @param user The username of the user to be created.
 * @param pass The password of the user to be created.
 * @param attributes The 'attributes' value for the 'attributes' column
 *   for the user to be created.
 *
 * @return EXIT_SUCCESS in case of success, EXIT_FAILURE otherwise.
 */
int create_proxysql_user(
	MYSQL* proxysql_admin, const std::string& user, const std::string& pass, const std::string& attributes
);

/**
 * @brief Create a MySQL user for testing purposes in the server determined
 *  by supplied *already established* MySQL connection.
 *
 * @param mysql_server An already opened connection to a MySQL server.
 * @param user The name of the user to be created.
 * @param pass The password for the user to be created.
 *
 * @return EXIT_SUCCESS in case of success, EXIT_FAILURE otherwise.
 */
int create_mysql_user(MYSQL* mysql_server, const std::string& user, const std::string& pass);

using user_config = std::tuple<std::string, std::string, std::string>;

/**
 * @brief Create the extra required users for the test in
 *   both MYSQL and ProxySQL.
 *
 * @param proxysql_admin An already opened connection to ProxySQL admin
 *   interface.
 * @param mysql_server An already opened connection to a backend MySQL
 *   server.
 * @param user_attributes The user attributes whose should  be part of user
 *   configuration in ProxySQL side.
 *
 * @return EXIT_SUCCESS in case of success, EXIT_FAILURE otherwise.
 */
int create_extra_users(
	MYSQL* proxysql_admin, MYSQL* mysql_server, const std::vector<user_config>& users_config
);

/**
 * @brief Returns ProxySQL cpu usage in ms.
 * @details The parameter intv, determines the duration of the measuring interval, and by such,
 *  determines the execution time of the function.
 * @param cpu_usage Output holding ProxySQL CPU usage ('ms') in the interval.
 * @param intv The interval in which the CPU usage is going to be measured. ProxySQL internal stats
 *  tables are used for performing the measurement, this parameter modifies 'admin-stats_system_cpu',
 *  modifying internal refresh-interval. The special value UINT32_MAX allows to use the current value
 *  for 'admin-stats_system_cpu', thus not changing current ProxySQL internal measuring interval.
 *  This is the default value, since testing environments use max resolution anyway.
 * @return 0 if success, -1 in case of error.
 */
int get_proxysql_cpu_usage(const CommandLine& cl, double& cpu_usage, uint32_t intv=UINT32_MAX);

/**
 * @brief Helper struct holding connection options for helper functions creating MySQL connections.
 */
struct conn_opts_t {
	std::string host;
	std::string user;
	std::string pass;
	int port;
	uint64_t client_flags;
};

/**
 * @brief Helper function for waiting until ProxySQL is replying to client connections.
 *
 * @param opts The options to be used for performing the MySQL connection.
 * @param timeout Timeout for the wait.
 *
 * @return An opened MySQL* connection in case a connection could be created before timeout expired,
 *  'nullptr' otherwise.
 */
MYSQL* wait_for_proxysql(const conn_opts_t& opts, int timeout);

/**
 * @brief Probe a set of ProxySQL admin endpoints and wait until every one of
 *  them accepts a plain (no SSL, no compression) admin login.
 *
 * @details Useful for cluster-style tests where multiple ProxySQL instances are
 *  expected to be up before the test starts issuing real queries. The probe
 *  is intentionally cheap — it opens a connection, observes that login
 *  succeeds, closes the connection. It does not exercise SSL, compression,
 *  or any query path; those are left to the real test connections.
 *
 *  Endpoints are probed round-robin. Each attempt uses a short connect
 *  timeout (2s). Endpoints that respond are removed from the pending set;
 *  endpoints that fail keep their last 'mysql_error' for diagnostics. The
 *  loop sleeps 'poll_interval_s' between rounds until either every
 *  endpoint has responded or the overall 'timeout_s' deadline expires.
 *
 *  On deadline expiry the function emits a single diag() line per still-
 *  unresponsive endpoint with its last observed error, so the test fails
 *  with an actionable message rather than a cryptic EINPROGRESS later.
 *
 * @param nodes Vector of (host, admin_port) pairs to probe.
 * @param admin_user Admin username for login.
 * @param admin_password Admin password for login.
 * @param timeout_s Overall wall-clock budget in seconds. Default 60.
 * @param poll_interval_s Sleep between rounds, in seconds. Default 2.
 * @return 0 if every endpoint responded within the deadline; 1 otherwise.
 */
int wait_for_proxysql_cluster(
	const std::vector<std::pair<std::string,int>>& nodes,
	const std::string& admin_user,
	const std::string& admin_password,
	int timeout_s = 60,
	int poll_interval_s = 2);

/**
 * @brief Convenience overload: probe a list of ports on a single host.
 *
 * @details Builds the {host, port} vector internally and delegates to the
 *  pair-based overload. Default values for timeout_s / poll_interval_s match.
 */
int wait_for_proxysql_cluster(
	const std::string& host,
	const std::vector<int>& ports,
	const std::string& admin_user,
	const std::string& admin_password,
	int timeout_s = 60,
	int poll_interval_s = 2);

/**
 * @brief Extract the current value for a given 'variable_name' from
 *   ProxySQL current configuration, either MEMORY or RUNTIME.
 * @param proxysql_admin An already opened connection to ProxySQL Admin.
 * @param variable_name The name of the variable to be retrieved from ProxySQL
 *   config.
 * @param variable_value Reference to string acting as output parameter which
 *   will content the value of the specified variable.
 * @return EXIT_SUCCESS, or one of the following error codes:
 *   - EINVAL if supplied 'proxysql_admin' is NULL.
 *   - '-1' in case of ProxySQL returns an 'NULL' row for the query selecting
 *     the variable 'sqliteserver-read_only'.
 *   - EXIT_FAILURE in case other operation failed.
 */
int get_variable_value(
	MYSQL* proxysql_admin, const std::string& variable_name, std::string& variable_value, bool runtime=false
);

/**
 * @brief Returns all the possible permutations of the supplied generic 'std::vector<T>'.
 *   This methods holds as long as the generic <T> holds the type requirements for
 *   'std::next_permutation'.
 * @param elem_set An 'std::vector<T>' from which to generate all the possible permutations.
 * @return All the possible permutations of the supplied vector.
 */
template <typename T>
std::vector<std::vector<T>> get_permutations(const std::vector<T>& elem_set) {
	std::vector<std::vector<T>> result {};

	std::vector<T> c_elem_set(elem_set.begin(), elem_set.end());
	std::sort(c_elem_set.begin(), c_elem_set.end());

	do {
		result.push_back(c_elem_set);
	} while (std::next_permutation(c_elem_set.begin(), c_elem_set.end()));

	return result;
}

/**
 * @brief Generates permutations of binary vectors of the specified size.
 * @param tg_size The target size of the binary vectors.
 * @return The generated permutations.
 */
std::vector<std::vector<bool>> get_all_bin_vec(size_t tg_size);

/**
 * @brief Struct holding options on how to performs connections for 'EOF' tests.
 */
struct conn_cnf_t {
	bool f_conn_eof;
	bool b_conn_eof;
	bool f_conn_compr;
	bool b_conn_compr;
	bool fast_forward;
	std::string fast_forward_user;
};

/**
 * @brief Helper function to serialize 'conn_cnf_t' structs.
 * @return The string representation of the provided 'conn_cnf_t'.
 */
std::string to_string(const conn_cnf_t& cnf);

/**
 * @brief Execute the test 'deprecate_eof_cache-t' with the 'mysql-variables'
 *  'mysql-enable_client_deprecate_eof' and 'mysql-enable_server_deprecate_eof'
 *  with the values suppplied in the parameters.
 *
 * @param cl CommandLine arguments supplied to the test.
 * @param mysql A MYSQL* initialized againt ProxySQL admin interface.
 * @param test File test name to be executed.
 * @param cl_depr_eof Bool to set to 'mysql-enable_client_deprecate_eof'
 * @param srv_depr_eof Bool to set to 'mysql-enable_server_deprecate_eof'
 *
 * @return The error code from executing 'deprecate_eof_cache-t' via system, or
 *  '0' in case of success.
 */
int execute_eof_test(
	const CommandLine& cl, MYSQL* mysql, const std::string& test, bool cl_depr_eof, bool srv_depr_eof
);
int execute_eof_test(const CommandLine& cl, MYSQL* mysql, const std::string& test, const conn_cnf_t&);

/**
 * @brief Queries 'stats_mysql_connection_pool' and retrieves the number of connections of the specified type.
 *
 * @param proxy_admin An already oppened connection to ProxySQL Admin.
 * @param conn_type The type of backend connections to filter from 'stats_mysql_connection' pool. Possible
 *   values are: 'ConnUsed', 'ConnFree', 'ConnOK', 'ConnERR'.
 * @param found_conn_num The current number of connections of the specified type.
 *
 * @return EXIT_SUCCESS in case the conns number was properly retrieved, EXIT_FAILURE and error logged
 *   otherwise.
 */
int get_cur_backend_conns(MYSQL* proxy_admin, const std::string& conn_type, uint32_t& found_conn_num);

/**
 * @brief Join two string paths. Appends '/' to the first supplied string if doesn't already finish with one.
 * @param p1 First part of the path to be joined.
 * @param p2 Second string to append to the first path.
 * @return A string holding at least one '/' between the two previously supplied strings.
 */
std::string join_path(const std::string& p1, const std::string& p2);

/**
 * @brief Holds the required info for the definition of a RESTAPI endpoint.
 */
struct ept_info_t {
	std::string name;
	std::string file;
	std::string method;
	uint64_t timeout;
};

/**
 * @brief Represents a RESTAPI endpoint request expected to succeed.
 */
struct honest_req_t {
	ept_info_t ept_info;
	std::vector<std::string> params;
};

/**
 * @brief Holds the test payload information for faulty requests.
 */
struct ept_pl_t {
	/* @brief Params to be issued in the request against the endpoint */
	std::string params;
	/* @brief Expected code to be returned by CURL */
	uint64_t curl_rc;
	/* @brief Expected response output returned by CURL */
	uint64_t script_err;
};

/**
 * @brief Represents a RESTAPI endpoint request expected to fail.
 */
struct faulty_req_t {
	ept_info_t ept_info;
	std::vector<ept_pl_t> ept_pls;
};

/**
 * @brief Configure the supplied endpoints using the provided information
 *
 * @param admin Opened connection to ProxySQL admin interface.
 * @param script_base_path Common base path for the scripts location.
 * @param epts_info Information of the endpoints to be configured.
 * @param dummy_ept Dummy endpoint used to check when interface is ready.
 * @param prevent_dups Prevent duplicates when inserting the provided info.
 *
 * @return EXIT_SUCCESS in case of success, EXIT_FAILURE otherwise. Errors are logged.
 */
int configure_endpoints(
	MYSQL* admin,
	const std::string& script_base_path,
	const std::vector<ept_info_t>& epts_info,
	const ept_info_t& dummy_ept,
	bool prevent_dups = true
);

/**
 * @brief Returns the matches found of the 'substr' provided in the provided string.
 *
 * @param str String from which to count the matches.
 * @param substr The substring which matches needs to be counted.
 *
 * @return Number of matches of the 'substr' in the provided string.
 */
std::size_t count_matches(const std::string& str, const std::string& substr);

/**
 * @brief Extracts the current 'sqliteserver-mysql_ifaces' from ProxySQL config.
 * @param proxysql_admin An already opened connection to ProxySQL Admin.
 * @param host_port Output param to hold the host and port of the current 'sqliteserver-mysql_ifaces'.
 * @return EXIT_SUCCESS for success, EXIT_FAILURE otherwise. Error cause is logged.
 */
int extract_sqlite3_host_port(MYSQL* admin, std::pair<std::string, int>& host_port);

/**
 * @brief Split the supplied string with the supplied delimiter.
 * @param s The string to be split.
 * @param delimiter The delimiter to use for splitting the string.
 * @return String splits.
 */
std::vector<std::string> split(const std::string& s, char delim);

/**
 * @brief Joins the supplied list of words using the supplied delim.
 */
std::string join(std::string delim, const std::vector<std::string>& words);

/**
 * @brief Gets the supplied environmental variable as a std::string.
 * @param var The variable to value to extract.
 * @return The variable value if present, an empty string if not found.
 */
std::string get_env(const std::string& var);

/**
 * @brief Opens the file in the supplied path in the provided stream, and seeks the end of it.
 * @param f_path Path to the file to open.
 * @param f_logfile Output parameter with the stream to be updated with the opened file.
 * @return EXIT_SUCCESS in case of success, EXIT_FAILURE otherwise. Error cause is logged.
 */
int open_file_and_seek_end(const std::string& f_path, std::fstream& f_stream);

using line_match_t = std::tuple<std::fstream::pos_type, std::string, std::string>;
enum LINE_MATCH_T { POS, LINE, MATCH };

/**
 * @brief Extracts the lines matching the regex from the supplied stream till reaching EOF.
 * @param f_stream The stream to be matched with the regex.
 * @param regex The regex used to match the stream line-by-line.
 * @param get_matches If matched patterns should be returned (LINE_MATCH_T::MATCH). If supplied, the regex
 *  should contain at least one sub-pattern, or be a complete sub-pattern, otherwise it will fail to match.
 *  For example, regex '\d+' should become '(\d+)'.
 * @return All the lines found matching the regex.
 */
std::pair<size_t,std::vector<line_match_t>> get_matching_lines(
	std::fstream& f_stream, const std::string& regex, bool get_matches=false
);


/**
 * @brief Consumes everything currently in the log stream, so the next scan only sees lines
 *   written after this call.
 * @details Use it before an action whose log output a test then checks, so that lines left by
 *   earlier steps cannot satisfy the check.
 */
void skip_log_to_end(std::fstream& f_stream);

/**
 * @brief Poll a log stream for a regex match, retrying until a match appears or the
 *        timeout elapses. Handles the EOF sticky state that a single-shot
 *        `get_matching_lines()` leaves behind after exhausting the stream.
 *
 * Use this in place of single-shot `get_matching_lines()` calls that check whether
 * a log line was emitted as a consequence of an earlier action: ProxySQL's writes
 * to its log are asynchronous with respect to the SQL that triggers them, so a
 * single scan immediately after the SQL completes is racy. Retrying gives the
 * producer time to flush; when the match is already present the first iteration
 * returns immediately.
 *
 * @param f_stream Log stream (opened with `open_file_and_seek_end` or similar). On
 *                 match, the stream position is advanced past the last match (same
 *                 semantics as `get_matching_lines`); on no-match, the stream is
 *                 rewound to its position at entry.
 * @param regex Pattern to search for.
 * @param timeout_ms Maximum wall time to wait for the first match. Defaults to
 *                   2000 ms (20 attempts of 100 ms), which is the same budget used
 *                   by admin_set_credentials_logging-t.
 * @param poll_interval_ms Delay between scans when no match has appeared yet.
 *                         Defaults to 100 ms.
 * @return true if at least one matching line was observed within the budget.
 */
bool wait_for_log_match(
	std::fstream& f_stream,
	const std::string& regex,
	uint32_t timeout_ms = 2000,
	uint32_t poll_interval_ms = 100
);


/**
 * @brief Scan last N lines from a file and find lines matching a regex pattern.
 *
 * This function provides memory-efficient scanning of log files by processing only
 * the last N lines instead of loading the entire file into memory. It uses a queue-based
 * approach to maintain the most recent lines and applies regex matching to identify
 * lines containing specific patterns.
 *
 * This is particularly useful for TAP tests that need to verify log messages were
 * written during test execution, allowing efficient examination of recent log entries
 * without loading entire log files that may be very large.
 *
 * @param filename Path to the file to scan
 * @param regex Regular expression pattern to match against line content
 * @param get_matches If true, capture and return the matched substrings; if false, only track matching lines
 * @param max_lines Maximum number of lines from end of file to examine (controls memory usage and focus)
 *
 * @return std::pair<size_t, std::vector<line_match_t>> where:
 *         - first: Number of matches found
 *         - second: Vector of line_match_t tuples containing match information:
 *                  * POS: File position (placeholder 0 for this implementation)
 *                  * LINE: Complete line content that matched the pattern
 *                  * MATCH: Matched substring if get_matches=true, empty string otherwise
 *
 * @note This function avoids stream sharing issues by opening its own file handle,
 *       making it safe for multiple concurrent calls within the same test.
 *
 * @warning This function reads the entire file to extract the last max_lines, so
 *          very large files will still incur I/O overhead, but memory usage is bounded.
 *
 * @example
 * // Find TCP keepalive warnings in last 10 lines of ProxySQL log
 * auto [match_count, matches] = get_matching_lines_from_filename(
 *     "/var/log/proxysql.log",
 *     ".*WARNING.*tcp_keepalive.*",
 *     true,
 *     10
 * );
 * if (match_count > 0) {
 *     // Found TCP keepalive warnings
 *     for (const auto& match : matches) {
 *         const string& line = std::get<LINE>(match);
 *         printf("Warning: %s\n", line.c_str());
 *     }
 * }
 */
std::pair<size_t,std::vector<line_match_t>> get_matching_lines_from_filename(
	const std::string& filename, const std::string& regex, bool get_matches, size_t max_lines
);

/**
 * @brief Row entries from 'debug_log' table, from debug database.
 */
struct debug_entry_t {
	uint64_t id;
	time_t time;
	uint64_t lapse;
	uint64_t thread;
	std::string file;
	uint64_t line;
	std::string funct;
	uint64_t modnum;
	std::string modname;
	uint64_t verbosity;
	std::string message;
	std::string note;
};

/**
 * @brief Opens a sqlite3 db file located in the supplied path with the provided flags.
 * @param f_path Path to the 'db' file.
 * @param db Output parameter to the sqlite3 object to be opened.
 * @param flags The flags used to open the file.
 * @return EXIT_SUCCESS in case of success, EXIT_FAILURE otherwise. Error cause is logged.
 */
int open_sqlite3_db(const std::string& f_path, sqlite3** db, int flags);
/**
 * @brief Builds a debug_entry_t from an sq3_row_t from 'debug_log' table.
 * @param row The row to map to a 'debug_entry_t' struct.
 * @return A pair of kind `{err_code, debug_entry_t}`.
 */
rc_t<debug_entry_t> build_debug_entry(const sq3_row_t& row);
/**
 * @brief Retrieves a list of debug entries matching the supplied conditions.
 * @param db An already opened connection to a 'SQLite3' database.
 * @param conds Conditions for the WHERE clause for row filtering, no filtering if empty. E.g: 'id >
 *  $timestamp AND file="foo.cpp"'.
 * @return A pair of kind `{err_code, matched_rows}`.
 */
rc_t<std::vector<debug_entry_t>> sq3_get_debug_entries(sqlite3* db, const std::string& conds);

/**
 * @brief If found returns the element index, -1 otherwise.
 */
template <typename T>
int64_t get_elem_idx(const T& e, const std::vector<T>& v) {
	const auto& it = std::find(v.begin(), v.end(), e);

	if (it == v.end()) {
		return -1;
	} else {
		return it - v.begin();
	}
}

/**
 * @brief Returns a 'JSON' object holding 'PROXYSQL INTERNAL SESSION' contents.
 * @param proxy And already openned connection to ProxySQL.
 * @param verbose Wether to log or not the issued queries.
 */
nlohmann::json fetch_internal_session(MYSQL* proxy, bool verbose=true);

/**
 * @brief Extract the metrics values from the output of:
 *   - The admin command 'SHOW PROMETHEUS METRICS'.
 *   - Querying the RESTAPI metrics endpoint.
 * @param s ProxySQL prometheus exporter output.
 * @return A map of metrics identifiers and values.
 */
std::map<std::string, double> parse_prometheus_metrics(const std::string& s);

/**
 * @brief Returns a string table representation of the supplied resultset.
 */
std::string dump_as_table(MYSQL_RES* result);

using mysql_row_t = std::vector<std::string>;

/**
 * @brief Executes a DQL query and returns the contents of its resultset.
 * @param conn An already opened MYSQL connection.
 * @param query The DQL query to be executed.
 * @param dump_res Wether or not to dump the resultset contents as a table to 'stderr'.
 * @return A pair with the shape {err_code, contents}.
 */
std::pair<int,std::vector<mysql_row_t>> exec_dql_query(MYSQL* conn, const std::string& query, bool dump_res=false);

struct POOL_STATS_IDX {
	enum {
		HOSTGROUP,
		CONN_USED,
		CONN_FREE,
		CONN_OK,
		CONN_ERR,
		MAX_CONN_USED,
		QUERIES,
	};
};

struct hg_pool_st_t {
	uint32_t hostgroup;
	uint32_t conn_used;
	uint32_t conn_free;
	uint32_t conn_ok;
	uint32_t conn_err;
	uint32_t max_conn_used;
	uint32_t queries;
};

/**
 * @brief A more complex type specialization of 'ext_single_row_val'.
 * @details For internal use of function 'get_conn_pool_hg_stats'.
 * @param row The row from which the first value is going to be extracted and parsed.
 * @param def_val The default value to use in case of failure to extract.
 * @return An `ext_val_t<T>` where T is the type of the provided default value.
 */
ext_val_t<hg_pool_st_t> ext_single_row_val(const mysql_res_row& row, const hg_pool_st_t& def_val);
/**
 * @brief Fetches the stats from a particular hostgroup.
 * @param admin An already opened connection to MySQL admin.
 * @return An `ext_val_t` wrapping the extracted values.
 */
ext_val_t<hg_pool_st_t> get_conn_pool_hg_stats(MYSQL* admin, uint32_t hg);

/**
 * @brief Dumps a resultset with fields from the supplied hgs from 'stats_mysql_connection_pool'.
 * @details The fetched fields are 'hostgroup,ConnUsed,ConnFree,ConnOk,ConnERR,MaxConnUsed,Queries'.
 */
int dump_conn_stats(MYSQL* admin, const std::vector<uint32_t> hgs);

using pool_state_t = std::map<uint32_t,mysql_row_t>;

/**
 * @brief Fetches several fields from table 'stats_mysql_connection_pool' for supplied hostgroups.
 * @details The fetched fields are 'hostgroup,ConnUsed,ConnFree,ConnOk,ConnERR,MaxConnUsed,Queries'.
 * @param admin An already opened connection to Admin.
 * @param hgs The hostgroups from which to fetch several fields.
 * @return A pair of the shape {err_code, pool_state_t}.
 */
std::pair<int,pool_state_t> fetch_conn_stats(MYSQL* admin, const std::vector<uint32_t> hgs);

/**
 * @brief Fetches GTID info for a backend from the gtid_executed set.
 * @param admin An already opened connection to ProxySQL admin interface.
 * @param backend_host The hostname of the backend server.
 * @param backend_port The port of the backend server.
 * @param server_uuid Output: the UUID of the first GTID entry in gtid_executed set, with dashes stripped.
 * @param max_trxid Output: the maximum transaction ID found in the first GTID entry.
 * @return 0 on success, -1 on failure (query error, missing UUID, parse error).
 */
int get_backend_gtid_position(
	MYSQL* admin,
	const std::string& backend_host,
	uint32_t backend_port,
	std::string& server_uuid,
	uint64_t& max_trxid
);

/**
 * @brief Waits for a generic condition.
 * @details Wait finishes by a non-zero return code by the condition or by timeout.
 * @param cond Condition to be evaluated at each wait interval.
 * @param to_us Timeout at which to stop the wait, in microseconds.
 * @param delay_us Delay between wait intervals, in microseconds.
 * @return 0 for success, non-zero return code from 'cond' for failure, or INT_MIN for timeout.
 */
template <typename T>
rc_t<T> wait_for_cond(const std::function<rc_t<T>()>& cond, uint32_t to_us, uint32_t delay_us) {
	int rc { 0 };
	T res {};
	uint32_t waited { 0 };

	while (waited < to_us) {
		std::tie(rc, res) = cond();

		if (rc == 0) {
			usleep(delay_us);
			waited += delay_us;
		} else if (rc < 0) {
			break;
		} else {
			return { 0, res };
		}
	}

	return { INT_MIN, res };
}

/**
 * @brief Waits until the condition specified by the 'query' holds, or 'timeout' is reached.
 * @details Several details about the function impl:
 *   - Sleeps of 500ms are performed between each check.
 *   - The time and check being performed is always logged ahead.
 *   - If query execution fails, reason is logged, wait aborted and EXIT_FAILURE returned.
 * @param mysql And already opened conn to ProxySQL in which the query is to be executed.
 * @param query Query with the condition check, it's expected to return 'TRUE' when the check succeeds.
 * @param timeout A timeout specified in seconds.
 * @return EXIT_SUCCESS if the checks holds before the timeout, EXIT_FAILURE otherwise.
 */
int wait_for_cond(MYSQL* mysql, const std::string& query, uint32_t timeout);

/**
 * @brief Waits for multiple conditions to take place before returning.
 * @param mysql Already oppened connection in which to execute the queries.
 * @param qs Conditions represented as queries; must pass 'check_cond' requirements.
 * @param to Timeout in which all the conditions should be accomplished.
 * @return Vector of pairs of shape '{err, check}'.
 */
std::vector<rc_t<std::string>> wait_for_conds(MYSQL* mysql, const std::vector<std::string>& qs, uint32_t to);

/**
 * @brief Reduces a vector of 'check_res_t' to either success or failure.
 * @param chks Vector to be fold into single value.
 * @return -1 in case a check failed to execute, 1 if any check timedout, 0 for success.
 */
int proc_wait_checks(const std::vector<std::pair<int,std::string>>& chks);

/**
 * @brief Encapsulates a server address.
 */
struct srv_addr_t {
	const std::string host;
	const int port;
};

// Helpers using 'wait_for_cond' on 'stats_mysql_connection'
void check_conn_count(MYSQL* admin, const std::string& conn_type, uint32_t conn_num, int32_t hg=-1);
void check_query_count(MYSQL* admin, uint32_t queries, uint32_t hg=-1);
void check_query_count(MYSQL* admin, std::vector<uint32_t> queries, uint32_t hg=-1);

/**
 * @brief Fetches the ProxySQL nodes configured in the supplied instance.
 * @param cl Parameters for performing the connection to the instance.
 * @return Pair of shape '{err, {srv_addr}}'.
 */
std::pair<int,std::vector<srv_addr_t>> fetch_cluster_nodes(MYSQL* admin, bool dump_fetch=false);

/**
 * @brief Helper function that waits for a check in all the supplied nodes.
 * @param cl Used for credentials to open conns to the nodes.
 * @param nodes The nodes addresses in which to perform the checks.
 * @param check The check itself to be performed in all the nodes. Must pass 'check_cond' requirements.
 * @param to Timeout for synchronization to take place.
 * @return 0 in case of success, 1 in case of timeout, and -1 in case of check failure.
 */
int check_nodes_sync(
	const CommandLine& cl, const std::vector<srv_addr_t>& nodes, const std::string& check, uint32_t to
);

/**
 * @brief fetches and converts env var value to str/int/bool if possible otherwise uses default
 * @details helper function for fetching str/int/bool from env
 * @param envname - name for the env variable
 * @param envdefault - default value to use
 * @return str/int/bool value or default
 */
const char* get_env_str(const char* envname, const char* envdefault);
int get_env_int(const char* envname, int envdefault);
bool get_env_bool(const char* envname, bool envdefault);

MYSQL* init_mysql_conn(char* host, int port, char* user, char* pass, bool ssl=false, bool cmp=false);
int run_q(MYSQL *mysql, const char *q);

/**
 * @brief Spawns a background noise tool if noise is enabled in CommandLine.
 * @param cl The CommandLine object containing configuration.
 * @param tool_path Path to the executable tool.
 * @param args Vector of arguments to pass to the tool.
 */
void spawn_noise(const CommandLine& cl, const std::string& tool_path, const std::vector<std::string>& args);

/**
 * @brief Stops all background noise tools spawned by spawn_noise.
 * @details This is intended to be called at the end of a TAP test.
 */
extern "C" void stop_noise_tools();

/**
 * @brief Returns the number of background noise tools currently running.
 */
extern "C" int get_noise_tools_count();

#endif // #define UTILS_H
