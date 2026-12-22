/**
 * @file pgsql-query_cache_test-t.cpp
 * @brief This test validates the functionality and performance of PostgreSQL's query caching mechanism.
 *        It tests various scenarios including multi-threaded query execution, basic cache operations,
 *        data manipulation queries (INSERT, UPDATE, DELETE), and transaction behavior. The goal is to
 *        ensure that query results are cached, retrieved, and purged according to specified caching rules,
 *        while verifying cache-related metrics for correctness.
 */

#include <unistd.h>
#include <string>
#include <sstream>
#include <chrono>
#include <thread>
#include "libpq-fe.h"
#include "command_line.h"
#include "noise_utils.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

CommandLine cl;

#define NUM_THREADS 3
#define PGSLEEP_QUERY "SELECT PG_SLEEP(1)"

class TestMetrics {
public:
    std::map<std::string,int> before;
    std::map<std::string,int> after;

    void swap() { 
        before.swap(after); 
    }
};

TestMetrics metrics;

void printQueryCacheMetrics() {
	diag("Before: Query Cache Metrics");
	for (const auto& obj : metrics.before)
		diag("%s : %d", obj.first.c_str(), obj.second);
	diag("===========================");

	diag("After: Query Cache Metrics");
	for (const auto& obj : metrics.after)
		diag("%s : %d", obj.first.c_str(), obj.second);
	diag("===========================");
}

class Timer {
public:
    Timer() : lastTime(std::chrono::high_resolution_clock::now()) {}

    double elapsed() {
        auto currentTime = std::chrono::high_resolution_clock::now();
        double deltaTime = std::chrono::duration<double>(currentTime - lastTime).count();
        lastTime = currentTime;
        return deltaTime;
    }

private:
    std::chrono::time_point<std::chrono::high_resolution_clock> lastTime;
};

bool prepareAndExec(PGconn* conn,
    const char* stmtName,
    const char* query,
    int nParams = 0,
    const Oid* paramTypes = nullptr,
    int nExecParams = 0,
    const char* const* execValues = nullptr)
{
    // Prepare
    diag("Preparing statement '%s': %s", stmtName, query);
    PGresult* res = PQprepare(conn, stmtName, query, nParams, paramTypes);
    if (!res) {
        diag("PQprepare returned NULL: %s", PQerrorMessage(conn));
        return false;
    }
    bool ok = PQresultStatus(res) == PGRES_COMMAND_OK;
    if (!ok) {
        diag("PQprepare failed for '%s': %s", stmtName, PQerrorMessage(conn));
        PQclear(res);
        return false;
    }
    PQclear(res);

    // Execute prepared
    diag("Executing prepared statement '%s'", stmtName);
    res = PQexecPrepared(conn, stmtName, nExecParams, execValues, /*paramLengths*/ nullptr,
        /*paramFormats*/ nullptr, /*resultFormat*/ 0);
    if (!res) {
        diag("PQexecPrepared returned NULL: %s", PQerrorMessage(conn));
        return false;
    }
    ok = PQresultStatus(res) == PGRES_TUPLES_OK || PQresultStatus(res) == PGRES_COMMAND_OK;
    if (!ok) {
        diag("PQexecPrepared failed for '%s': %s", stmtName, PQerrorMessage(conn));
        PQclear(res);
        return false;
    }
    PQclear(res);

    return true;
}

void run_pgsleep_thread(double* timer_result) {
    PGConnPtr pg_conn = pg_create_connection(cl, ConnType::BACKEND, "", false);

    if (!pg_conn) {
        *timer_result = -1.0;
        return;
    }

    for (int i = 0; i < NUM_THREADS; i++) {
        // execute the query at 1.4 , 2.8 and 4.2 second
        // Running 3 queries we verify:
        // 1. the cache before the threshold
        // 2. the cache after the threshold
        // 3. that the cache has been refreshed
        usleep(1400000);  // Sleep for 1.4 seconds

        Timer stopwatch;
        if (!pg_exec_all(pg_conn.get(), { PGSLEEP_QUERY })) {
            *timer_result = -1.0;
            return;
        }
        *timer_result += stopwatch.elapsed();
    }
}

template<class BinaryOp>
bool checkMetricDelta(const std::string& metric_name, int expected, BinaryOp op) {
	if (metrics.before.find(metric_name) == metrics.before.end() ||
        metrics.after.find(metric_name) == metrics.after.end()) {
        BAIL_OUT("Metric '%s' not found", metric_name.c_str());
		return false;
	}

    int delta = metrics.after[metric_name] - metrics.before[metric_name];
    bool result = op(std::max(0, delta), expected);

    std::string bin_op_name = typeid(BinaryOp).name();
    bin_op_name = bin_op_name.substr(3, bin_op_name.size() - 6);

    ok(result, "Metric `%s` should be '%s' %d. Actual %d", metric_name.c_str(), bin_op_name.c_str(), expected, delta);
	return result;
}

std::map<std::string, int> getQueryCacheMetrics(PGconn* proxy_admin) {
	const char* query = "SELECT Variable_Name, Variable_Value FROM stats_pgsql_global WHERE Variable_Name LIKE 'Query_Cache%';";
    diag("Running: %s", query);
    PGresult* res = PQexec(proxy_admin, query);
    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        diag("Failed to execute query `%s`: %s", query, PQerrorMessage(proxy_admin));
        PQclear(res);
        return {};
    }

    std::map<std::string, int> metrics{};
    int nRows = PQntuples(res);
    for (int i = 0; i < nRows; i++) {
		const std::string& name = PQgetvalue(res, i, 0);
        metrics[name] = atoi(PQgetvalue(res, i, 1));
    }
    PQclear(res);
    return metrics;
}


void execute_multi_threaded_test(PGconn* admin_conn, PGconn* conn) {
    double timer_results[NUM_THREADS];
    std::vector<std::thread> mythreads(NUM_THREADS);

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME",
        })) 
        return;

    if (!pg_exec_all(conn, { PGSLEEP_QUERY }))
        return;
    
    for (unsigned int i = 0; i < NUM_THREADS; i++) {
        mythreads[i] = std::thread(run_pgsleep_thread, &timer_results[i]);
    }

    for (auto& thread : mythreads) {
        thread.join();
    }

    for (unsigned int i = 0; i < NUM_THREADS; i++) {
        if (timer_results[i] == -1.0) {
            fprintf(stderr, "Error: one or more threads finished with errors in file %s, line %d\n", __FILE__, __LINE__);
            return;
        }
    }

    // Calculate the number of clients that took more than 1 second to execute the query
    int num_slow_clients = 0;
    for (unsigned int i = 0; i < NUM_THREADS; i++) {
        num_slow_clients += static_cast<int>(timer_results[i]);
    }

    int expected_num_slow_clients = 3;
    ok(num_slow_clients == expected_num_slow_clients,
        "3 clients should take 1 second to execute the query. "
        "Expected: '%d', Actual: '%d'", expected_num_slow_clients, num_slow_clients);

    pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=256 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME" }
    );
}

void execute_multi_threaded_purge_test(PGconn* admin_conn, PGconn* conn) {
    double timer_results[NUM_THREADS];
    std::vector<std::thread> mythreads(NUM_THREADS);

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    if (!pg_exec_all(conn, { PGSLEEP_QUERY }))
        return;

    usleep(5000000);

    metrics.before = getQueryCacheMetrics(admin_conn);

    for (unsigned int i = 0; i < NUM_THREADS; i++) {
        mythreads[i] = std::thread(run_pgsleep_thread, &timer_results[i]);
    }

    for (auto& thread : mythreads) {
        thread.join();
    }

    for (unsigned int i = 0; i < NUM_THREADS; i++) {
        if (timer_results[i] == -1.0) {
            fprintf(stderr, "Error: one or more threads finished with errors in file %s, line %d\n", __FILE__, __LINE__);
            return;
        }
    }

    usleep(5000000);
    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    // A cache size of 0 holds nothing: every query looks the cache up, none is
    // stored, so none is served from it and there is nothing to purge.
    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 9, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    // The purge drops the entries that were replaced, and only those. Three
    // clients miss the same query at the same time and each stores its result:
    // two of the three entries are replaced at once. The purge thread works on
    // a cache that is at least 3% full, hence the 1 MB cache and the 64 KB entry.
    // A failed step ends the case; what follows it restores the configuration.
    const auto replaced_key_case = [&]() -> bool {
        if (!pg_exec_all(admin_conn, {
            "UPDATE pgsql_query_rules SET cache_ttl=60000 WHERE rule_id=2",
            "LOAD PGSQL QUERY RULES TO RUNTIME",
            "UPDATE global_variables SET variable_value=1 WHERE variable_name='pgsql-query_cache_size_MB'",
            "LOAD PGSQL VARIABLES TO RUNTIME"
            }))
            return false;

        const char* replaced_query = "SELECT PG_SLEEP(1), 'replaced'";
        std::vector<PGConnPtr> clients;
        for (unsigned int i = 0; i < NUM_THREADS; i++) {
            clients.push_back(pg_create_connection(cl, ConnType::BACKEND, "", false));
            if (!clients.back()) {
                fprintf(stderr, "Error: failed to connect to the database in file %s, line %d\n", __FILE__, __LINE__);
                return false;
            }
        }

        if (!pg_exec_all(conn, { "SELECT REPEAT('x', 65536)" }))
            return false;

        metrics.before = getQueryCacheMetrics(admin_conn);

        bool client_ok[NUM_THREADS];
        for (unsigned int i = 0; i < NUM_THREADS; i++) {
            mythreads[i] = std::thread([&clients, &client_ok, replaced_query, i]() {
                client_ok[i] = pg_exec_all(clients[i].get(), { replaced_query });
            });
        }

        for (auto& thread : mythreads) {
            thread.join();
        }

        for (unsigned int i = 0; i < NUM_THREADS; i++) {
            if (!client_ok[i]) {
                fprintf(stderr, "Error: one or more threads finished with errors in file %s, line %d\n", __FILE__, __LINE__);
                return false;
            }
        }

        // The purge thread runs on its own schedule: wait for it to drop the two
        // replaced entries. The checks below then show that it dropped no more.
        const auto purged = wait_for_cond<int>([&]() -> rc_t<int> {
            metrics.after = getQueryCacheMetrics(admin_conn);
            if (metrics.after.find("Query_Cache_Purged") == metrics.after.end()) return { -1, 0 };
            const int delta = metrics.after["Query_Cache_Purged"] - metrics.before["Query_Cache_Purged"];
            return { delta >= 2 ? 1 : 0, delta };
        }, 10 * 1000 * 1000, 100 * 1000);
        if (purged.first != 0) {
            diag("The purge dropped %d entries in 10s, 2 were expected", purged.second);
        }

        printQueryCacheMetrics();

        checkMetricDelta<>("Query_Cache_count_GET", 3, std::equal_to<int>());
        checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
        checkMetricDelta<>("Query_Cache_count_SET", 3, std::equal_to<int>());
        checkMetricDelta<>("Query_Cache_Purged", 2, std::equal_to<int>());
        checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());

        metrics.swap();

        // The entry that replaced the other two is still the one the key leads to.
        Timer stopwatch;
        if (!pg_exec_all(conn, { replaced_query }))
            return false;
        const double elapsed = stopwatch.elapsed();

        metrics.after = getQueryCacheMetrics(admin_conn);

        printQueryCacheMetrics();

        checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
        checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
        checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
        ok(elapsed < 1.0, "The query is answered from the cache after the purge. Elapsed: %f", elapsed);
        return true;
    };
    if (!replaced_key_case()) {
        diag("The replaced key case did not run to its end");
    }

    // Leave no 64 KB entry behind: the tests that follow count what is purged.
    pg_exec_all(admin_conn, {
        "PROXYSQL FLUSH PGSQL QUERY CACHE",
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=4194304 WHERE variable_name='pgsql-threshold_resultset_size'",
        "UPDATE global_variables SET variable_value=256 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME" 
    });
}

void execute_basic_test(PGconn* admin_conn, PGconn* conn) {

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    metrics.before = getQueryCacheMetrics(admin_conn);

    if (!pg_exec_all(conn, { "SELECT 1" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

	// difference query cache metrics
    checkMetricDelta<>("Query_Cache_Memory_bytes", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(conn, { "SELECT 1" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    metrics.swap();

	usleep(4000000);

    if (!pg_exec_all(conn, { "SELECT 1" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(admin_conn, {
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    usleep(5000000);

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 2, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=256 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME",
        }))
        return;
}

void execute_data_manipulation_test(PGconn* admin_conn, PGconn* conn) {

    // Create query rules for INSERT, DELETE, and UPDATE statements
    if (!pg_exec_all(admin_conn, {
		"DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (3,1,'^INSERT',4000)",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (4,1,'^DELETE',4000)",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (5,1,'^UPDATE',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        }))
        return;

    // Create test table
    if (!pg_exec_all(conn, { "CREATE TABLE IF NOT EXISTS test_table(id INT PRIMARY KEY, name TEXT);" }))
        return;

    metrics.before = getQueryCacheMetrics(admin_conn);

    // INSERT
    if (!pg_exec_all(conn, { "INSERT INTO test_table(id, name) VALUES (1, 'test')" }))
        return;

    // DELETE
    if (!pg_exec_all(conn, { "DELETE FROM test_table WHERE id = 1" }))
        return;

    // UPDATE
    if (!pg_exec_all(conn, { "UPDATE test_table SET name = 'updated' WHERE id = 1" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    // Validate that no cache entries were created for DML operations
    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 3, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    // Clean up test table
    if (!pg_exec_all(conn, { "DROP TABLE IF EXISTS test_table;" }))
        return;

	// Clean up query rules
    if (!pg_exec_all(admin_conn, {
       "DELETE FROM pgsql_query_rules",
       "LOAD PGSQL QUERY RULES TO RUNTIME"
        }))
        return;
}

void execute_threshold_resultset_size_test(PGconn* admin_conn, PGconn* conn) {

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=1024 WHERE variable_name='pgsql-threshold_resultset_size'",
        "UPDATE global_variables SET variable_value=1 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME",
        }))
        return;

    metrics.before = getQueryCacheMetrics(admin_conn);

    if (!pg_exec_all(conn, { "SELECT REPEAT('X', 8197)" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    // difference query cache metrics
    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());


    if (!pg_exec_all(admin_conn, {
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME"
        }))
        return;

    metrics.swap();

    if (!pg_exec_all(conn, { "SELECT REPEAT('X', 8197)" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    // difference query cache metrics
    checkMetricDelta<>("Query_Cache_Memory_bytes", 8197, std::greater<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 8197, std::greater<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(conn, { "SELECT REPEAT('X', 8197)" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    // difference query cache metrics
    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 8197, std::greater<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=4194304 WHERE variable_name='pgsql-threshold_resultset_size'",
        "UPDATE global_variables SET variable_value=256 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;
}

void execute_multi_statement_test(PGconn* admin_conn, PGconn* conn) {

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    metrics.before = getQueryCacheMetrics(admin_conn);

    if (!pg_exec_all(conn, { "SELECT 1; SELECT 2; SELECT 3;" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    // difference query cache metrics
    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(conn, { "SELECT 1; SELECT 2; SELECT 3;" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=256 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;
}

void execute_transaction_status_test(PGconn* admin_conn, PGconn* conn) {

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',10000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    metrics.before = getQueryCacheMetrics(admin_conn);

    if (!pg_exec_all(conn, { "SELECT 1" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(conn, { "SELECT 1" }))
        return;
    
    ok(PQtransactionStatus(conn) == PQTRANS_IDLE, "Connection is in IDLE state, Exp:%d : Act:%d", 
        PQTRANS_IDLE, PQtransactionStatus(conn));

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(conn, { "BEGIN" }))
        return;

    ok(PQtransactionStatus(conn) == PQTRANS_INTRANS, "Connection is in TRANSACTION STATE BEFORE CACHE HIT, Exp:%d : Act:%d",
        PQTRANS_INTRANS, PQtransactionStatus(conn));

    if (!pg_exec_all(conn, { "SELECT 1" }))
        return;

    ok(PQtransactionStatus(conn) == PQTRANS_INTRANS, "Connection is in TRANSACTION STATE AFTER CACHE HIT, Exp:%d : Act:%d",
        PQTRANS_INTRANS, PQtransactionStatus(conn));

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    if (!pg_exec_all(conn, { "ROLLBACK" }))
        return;

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=256 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;
}

void execute_query_cache_store_empty_result_test(PGconn* admin_conn, PGconn* conn) {

	if (!pg_exec_all(admin_conn, {
		"DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl,cache_empty_result) VALUES (2,1,'^SELECT',4000,0)",
		"LOAD PGSQL QUERY RULES TO RUNTIME",
		"UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_stores_empty_result'",
		"LOAD PGSQL VARIABLES TO RUNTIME"
		}))
		return;

	metrics.before = getQueryCacheMetrics(admin_conn);

	if (!pg_exec_all(conn, {"SELECT 1 WHERE 1!=1"}))
		return;

	metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

	checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl,cache_empty_result) VALUES (3,1,'^SELECT',4000,1)",
        "LOAD PGSQL QUERY RULES TO RUNTIME"
        }))
        return;

	if (!pg_exec_all(conn, { "SELECT 1 WHERE 1!=1" }))
		return;

	metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

	checkMetricDelta<>("Query_Cache_Memory_bytes", 1, std::greater<int>());
	checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_bytes_IN", 1, std::greater<int>());
	checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());

    metrics.swap();

	if (!pg_exec_all(conn, { "SELECT 1 WHERE 1!=1" }))
		return;

	metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    usleep(5000000);  // Sleep for 5 seconds

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (4,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME"
        }))
        return;

    metrics.before = getQueryCacheMetrics(admin_conn);

    if (!pg_exec_all(conn, { "SELECT 1 WHERE 1!=1" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(admin_conn, {
        "UPDATE global_variables SET variable_value=1 WHERE variable_name='pgsql-query_cache_stores_empty_result'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    if (!pg_exec_all(conn, { "SELECT 1 WHERE 1!=1" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());

	metrics.swap();

	if (!pg_exec_all(conn, { "SELECT 1 WHERE 1!=1" }))
		return;

	metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

	checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_bytes_OUT", 1, std::greater<int>());
	checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
	checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());


	if (!pg_exec_all(admin_conn, {
		"DELETE FROM pgsql_query_rules",
		"LOAD PGSQL QUERY RULES TO RUNTIME",
		}))
		return;
}

void execute_query_cache_notice_test(PGconn* admin_conn, PGconn* conn) {

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    const char* create_function_query =
        "CREATE OR REPLACE FUNCTION select_and_warn() RETURNS integer AS $$"
        "DECLARE "
        "    result integer; "
        "BEGIN "
        "    SELECT 1 INTO result; "
        "    RAISE WARNING 'This is a warning message'; "
        "    RETURN result; "
        "END; "
        "$$ LANGUAGE plpgsql;";

	if (!pg_exec_all(conn, { create_function_query }))
		return;

    metrics.before = getQueryCacheMetrics(admin_conn);

    if (!pg_exec_all(conn, { "SELECT select_and_warn()" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    // difference query cache metrics
    checkMetricDelta<>("Query_Cache_Memory_bytes", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());

    metrics.swap();

    if (!pg_exec_all(conn, { "SELECT select_and_warn()" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    metrics.swap();

    usleep(4000000);

    if (!pg_exec_all(conn, { "SELECT select_and_warn()" }))
        return;

    metrics.after = getQueryCacheMetrics(admin_conn);

    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_count_GET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 1, std::greater<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());


    pg_exec_all(conn, { "DROP FUNCTION IF EXISTS select_and_warn()" });

    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=256 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME",
        }))
        return;
}

void execute_prepared_test(PGconn* admin_conn, PGconn* conn) {
    PGresult* version = PQexec(admin_conn,
        "SELECT variable_value FROM global_variables WHERE variable_name='admin-version'");
    int major = 0, minor = 0;
    if (PQresultStatus(version) != PGRES_TUPLES_OK || PQntuples(version) != 1 ||
        sscanf(PQgetvalue(version, 0, 0), "%d.%d", &major, &minor) != 2)
        BAIL_OUT("Cannot determine ProxySQL build tier from admin-version");
    PQclear(version);
    const bool extended_cache = major > 3 || (major == 3 && minor >= 1);
    const auto cache_growth = [extended_cache](int actual, int expected) {
        return extended_cache ? actual > expected : actual == expected;
    };
    // 1) Simple SELECT caching is available on every tier; extended caching
    // requires PROXYSQL31. Determine the server tier, not the TAP build flags.
    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        })) {
        return;
    }

    // Collect baseline metrics
    metrics.before = getQueryCacheMetrics(admin_conn);

    // 2) Separate preparation followed by Bind/Describe/Execute/Sync populates
    // the extended-protocol cache only on PROXYSQL31 builds.
    if (!prepareAndExec(conn, "ps_select_1", "SELECT 1")) {
        // attempt cleanup before returning
        pg_exec_all(admin_conn, { "DELETE FROM pgsql_query_rules", "LOAD PGSQL QUERY RULES TO RUNTIME" });
        return;
    }

    // Read metrics after extended-query run
    metrics.after = getQueryCacheMetrics(admin_conn);
    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, cache_growth);
    checkMetricDelta<>("Query_Cache_count_GET", extended_cache ? 1 : 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", extended_cache ? 1 : 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, cache_growth);
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", extended_cache ? 1 : 0, std::equal_to<int>());

    metrics.swap();

    pg_exec_all(conn, { "DEALLOCATE ps_select_1" });
    // 3) Re-prepare and execute identical SQL: client statement lifecycle
    // does not change the result key, so this execution hits on PROXYSQL31.
    if (!prepareAndExec(conn, "ps_select_1", "SELECT 1")) {
        // cleanup below
    }

    metrics.after = getQueryCacheMetrics(admin_conn);
    printQueryCacheMetrics();

    checkMetricDelta<>("Query_Cache_Memory_bytes", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET", extended_cache ? 1 : 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_GET_OK", extended_cache ? 1 : 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_IN", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_bytes_OUT", 0, cache_growth);
    checkMetricDelta<>("Query_Cache_Purged", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_Entries", 0, std::equal_to<int>());

    metrics.swap();

    // 4) test that a simple (non-prepared) SELECT would create a cache entry here
    //    (verifies rule is active).
    
    if (!pg_exec_all(conn, { "SELECT 1" }))
        return;
    metrics.after = getQueryCacheMetrics(admin_conn);
    printQueryCacheMetrics();
    checkMetricDelta<>("Query_Cache_Entries", 1, std::equal_to<int>());
    metrics.swap();
    

    // 5) Cleanup: remove rules and restore variables as in basic test
    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=256 WHERE variable_name='pgsql-query_cache_size_MB'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        })) {
        return;
    }

    // 6) Deallocate prepared statement on connection (best-effort; ignore failure)
    pg_exec_all(conn, { "DEALLOCATE ps_select_1" });
}

// Escapes control and non-ASCII bytes, so a LATIN1 result does not reach the log raw.
static std::string show(const std::string& s) {
    std::string out;
    char buf[5];
    for (unsigned char ch : s) {
        if (ch >= 0x20 && ch < 0x7f) out += ch;
        else { snprintf(buf, sizeof(buf), "\\x%02x", ch); out += buf; }
    }
    return out;
}

// The single value a query returns, or the error text.
static std::string single_value(PGconn* conn, const char* query) {
    PGresult* res = PQexec(conn, query);
    std::string v = (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1) ?
        PQgetvalue(res, 0, 0) : PQerrorMessage(conn);
    PQclear(res);
    return v;
}

// Runs one SELECT under two values of a setting. The second value must get its own
// result, not the one cached under the first; the first must then still hit the cache.
static void check_setting_in_cache_key(PGconn* admin_conn, PGconn* conn, const char* set1,
    const char* set2, const char* query, const std::string& exp1, const std::string& exp2) {
    // A rejected SET would otherwise read as a cache failure in the checks below.
    const auto run = [&](const char* set) {
        if (!pg_exec_all(conn, { set })) return std::string("<SET failed>");
        return single_value(conn, query);
    };

    std::string v = run(set1);
    ok(v == exp1, "[%s] %s returns '%s'. Got '%s'", set1, query, show(exp1).c_str(), show(v).c_str());
    v = run(set2);
    ok(v == exp2, "[%s] %s is not served the result cached under [%s]. Expected '%s', got '%s'",
        set2, query, set1, show(exp2).c_str(), show(v).c_str());

    metrics.before = getQueryCacheMetrics(admin_conn);
    v = run(set1);
    metrics.after = getQueryCacheMetrics(admin_conn);
    ok(v == exp1, "[%s] again: %s returns '%s'. Got '%s'", set1, query, show(exp1).c_str(), show(v).c_str());
    checkMetricDelta<>("Query_Cache_count_GET_OK", 1, std::equal_to<int>());
    metrics.swap();
}

// The same SELECT text under two search_paths reads two different tables. The cache
// key must include search_path, or the second read gets the first schema's row.
void execute_search_path_test(PGconn* admin_conn, PGconn* conn) {
    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    if (!pg_exec_all(conn, {
        "DROP SCHEMA IF EXISTS qc_sp_a CASCADE",
        "DROP SCHEMA IF EXISTS qc_sp_b CASCADE",
        "CREATE SCHEMA qc_sp_a",
        "CREATE SCHEMA qc_sp_b",
        "CREATE TABLE qc_sp_a.t (v TEXT)",
        "CREATE TABLE qc_sp_b.t (v TEXT)",
        "INSERT INTO qc_sp_a.t VALUES ('a')",
        "INSERT INTO qc_sp_b.t VALUES ('b')"
        }))
        return;

    check_setting_in_cache_key(admin_conn, conn, "SET search_path TO qc_sp_a",
        "SET search_path TO qc_sp_b", "SELECT v FROM t", "a", "b");

    pg_exec_all(conn, {
        "SET search_path TO \"$user\", public",
        "DROP SCHEMA IF EXISTS qc_sp_a CASCADE",
        "DROP SCHEMA IF EXISTS qc_sp_b CASCADE"
        });
    pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME"
        });
}

// Each setting below changes the bytes a SELECT returns, so each must be part of the
// cache key. Every case ends on its first value, which is the PostgreSQL default.
void execute_result_settings_test(PGconn* admin_conn, PGconn* conn) {
    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        }))
        return;

    struct Case { const char* set1; const char* set2; const char* query; const char* exp1; const char* exp2; };
    const Case cases[] = {
        // the server converts the result to the client's encoding: e-acute is 2 bytes in UTF8, 1 in LATIN1
        { "SET client_encoding TO UTF8", "SET client_encoding TO LATIN1",
          "SELECT chr(233)", "\xc3\xa9", "\xe9" },
        { "SET DateStyle TO 'ISO, MDY'", "SET DateStyle TO 'SQL, DMY'",
          "SELECT DATE '2026-11-05'", "2026-11-05", "05/11/2026" },
        { "SET IntervalStyle TO postgres", "SET IntervalStyle TO iso_8601",
          "SELECT INTERVAL '1 day 2 hours'", "1 day 02:00:00", "P1DT2H" },
        // with standard_conforming_strings off, \t in an ordinary literal is a TAB
        { "SET standard_conforming_strings TO on", "SET standard_conforming_strings TO off",
          "SELECT 'a\\tb'", "a\\tb", "a\tb" },
        { "SET TimeZone TO 'UTC'", "SET TimeZone TO 'Asia/Kolkata'",
          "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00'", "2026-11-05 10:00:00+00", "2026-11-05 15:30:00+05:30" },
        { "SET bytea_output TO hex", "SET bytea_output TO escape",
          "SELECT 'ab'::bytea", "\\x6162", "ab" },
        { "SET extra_float_digits TO 1", "SET extra_float_digits TO 0",
          "SELECT 0.1::float8 + 0.2::float8", "0.30000000000000004", "0.3" },
    };
    for (const auto& c : cases)
        check_setting_in_cache_key(admin_conn, conn, c.set1, c.set2, c.query, c.exp1, c.exp2);

    pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME"
        });
}

// Runs query on conn and checks both its value and how many cache hits it took.
static void check_value_hits(PGconn* admin_conn, PGconn* conn, const char* query,
    const std::string& expected, int hits, const char* what) {
    metrics.before = getQueryCacheMetrics(admin_conn);
    const std::string v = single_value(conn, query);
    metrics.after = getQueryCacheMetrics(admin_conn);
    ok(v == expected, "%s: %s returns '%s'. Got '%s'", what, query, show(expected).c_str(), show(v).c_str());
    checkMetricDelta<>("Query_Cache_count_GET_OK", hits, std::equal_to<int>());
    metrics.swap();
}

// Edge cases of the settings in the cache key: values sent at connect time, the ways a
// setting goes back to its default, transactions, SET aliases, and clients that differ
// from the start. Each case uses its own query text, so no case can hit another's entry.
void execute_settings_edge_test(PGconn* admin_conn, PGconn*) {
    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME",
        "PROXYSQL FLUSH PGSQL QUERY CACHE"
        }))
        return;

    const char* utc = "2026-11-05 10:00:00+00";
    const char* kol = "2026-11-05 15:30:00+05:30";
    const char* kol_opt = "-c TimeZone=Asia/Kolkata";
    PGConnPtr plain = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr start = pg_create_connection(cl, ConnType::BACKEND, kol_opt, false);
    PGConnPtr start2 = pg_create_connection(cl, ConnType::BACKEND, kol_opt, false);
    PGConnPtr c = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!plain || !start || !start2 || !c)
        return;

    // TimeZone sent at connect time is part of the key, and is shared by clients that sent the same.
    const char* q1 = "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS e1";
    check_value_hits(admin_conn, start.get(), q1, kol, 0, "connect-time TimeZone");
    check_value_hits(admin_conn, plain.get(), q1, utc, 0, "plain client after a connect-time TimeZone");
    check_value_hits(admin_conn, start2.get(), q1, kol, 1, "second client with the same connect-time TimeZone");

    // SET away from the connect-time value, then RESET back to it.
    pg_exec_all(start.get(), { "SET TimeZone TO 'UTC'" });
    check_value_hits(admin_conn, start.get(), q1, utc, 0, "SET away from the connect-time TimeZone");
    pg_exec_all(start.get(), { "RESET TimeZone" });
    check_value_hits(admin_conn, start.get(), q1, kol, 1, "RESET back to the connect-time TimeZone");

    // Every way back to the default reaches the plain client's key again.
    const char* q3 = "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS e3";
    check_value_hits(admin_conn, plain.get(), q3, utc, 0, "plain client");
    for (const char* back : { "SET TimeZone TO DEFAULT", "RESET TimeZone", "RESET ALL", "DISCARD ALL" }) {
        pg_exec_all(c.get(), { "SET TimeZone TO 'Asia/Kolkata'", back });
        check_value_hits(admin_conn, c.get(), q3, utc, 1, back);
    }

    // A SET undone by ROLLBACK or ROLLBACK TO SAVEPOINT takes the key back with it.
    pg_exec_all(c.get(), { "BEGIN", "SET TimeZone TO 'Asia/Kolkata'", "ROLLBACK" });
    check_value_hits(admin_conn, c.get(), q3, utc, 1, "SET then ROLLBACK");
    check_value_hits(admin_conn, c.get(), "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS rollback_uncached", utc, 0, "backend after ROLLBACK");
    pg_exec_all(c.get(), { "BEGIN", "SAVEPOINT s", "SET TimeZone TO 'Asia/Kolkata'", "ROLLBACK TO SAVEPOINT s" });
    check_value_hits(admin_conn, c.get(), q3, utc, 1, "SET then ROLLBACK TO SAVEPOINT, inside the transaction");
    check_value_hits(admin_conn, c.get(), "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS savepoint_uncached", utc, 0, "backend after ROLLBACK TO SAVEPOINT");
    pg_exec_all(c.get(), { "COMMIT" });

    // Other spellings of a tracked SET change the key too.
    const char* q5a = "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS e5a";
    const char* q5b = "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS e5b";
    const char* q5c = "SELECT chr(233) AS e5c";
    check_value_hits(admin_conn, plain.get(), q5a, utc, 0, "plain client");
    check_value_hits(admin_conn, plain.get(), q5b, utc, 0, "plain client");
    check_value_hits(admin_conn, plain.get(), q5c, "\xc3\xa9", 0, "plain client");
    {
        PGConnPtr a1 = pg_create_connection(cl, ConnType::BACKEND, "", false);
        PGConnPtr a2 = pg_create_connection(cl, ConnType::BACKEND, "", false);
        PGConnPtr a3 = pg_create_connection(cl, ConnType::BACKEND, "", false);
        pg_exec_all(a1.get(), { "SET TIME ZONE 'Asia/Kolkata'" });
        check_value_hits(admin_conn, a1.get(), q5a, kol, 0, "SET TIME ZONE");
        pg_exec_all(a2.get(), { "SET SESSION timezone = 'Asia/Kolkata'" });
        check_value_hits(admin_conn, a2.get(), q5b, kol, 0, "SET SESSION timezone =");
        pg_exec_all(a3.get(), { "SET NAMES 'LATIN1'" });
        check_value_hits(admin_conn, a3.get(), q5c, "\xe9", 0, "SET NAMES");
    }

    // Two clients that differ from their first query on.
    const char* q6 = "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS e6";
    {
        PGConnPtr ny = pg_create_connection(cl, ConnType::BACKEND, "", false);
        PGConnPtr in = pg_create_connection(cl, ConnType::BACKEND, "", false);
        pg_exec_all(ny.get(), { "SET TimeZone TO 'America/New_York'" });
        pg_exec_all(in.get(), { "SET TimeZone TO 'Asia/Kolkata'" });
        check_value_hits(admin_conn, ny.get(), q6, "2026-11-05 05:00:00-05", 0, "New York client");
        check_value_hits(admin_conn, in.get(), q6, kol, 0, "Kolkata client");
        check_value_hits(admin_conn, plain.get(), q6, utc, 0, "plain client");
    }

    // Value-only check, where a cache miss is acceptable and only the result matters.
    const auto check_value = [](PGconn* conn, const char* query, const std::string& expected, const char* what) {
        const std::string v = single_value(conn, query);
        ok(v == expected, "%s: %s returns '%s'. Got '%s'", what, query, show(expected).c_str(), show(v).c_str());
    };

    // A setting in the startup packet itself (the client_encoding conninfo keyword), not via options.
    const char* s1 = "SELECT chr(233) AS s1";
    {
        PGConnPtr enc = pg_connect_checked(pg_client_opts(cl).sslmode("disable").extra("client_encoding=LATIN1"), "Backend");
        PGConnPtr enc2 = pg_connect_checked(pg_client_opts(cl).sslmode("disable").extra("client_encoding=LATIN1"), "Backend");
        check_value_hits(admin_conn, plain.get(), s1, "\xc3\xa9", 0, "plain client");
        check_value_hits(admin_conn, enc.get(), s1, "\xe9", 0, "startup client_encoding=LATIN1");
        check_value_hits(admin_conn, plain.get(), s1, "\xc3\xa9", 1, "plain client again");
        check_value_hits(admin_conn, enc2.get(), s1, "\xe9", 1, "second client with startup client_encoding=LATIN1");
    }

    // Settings above PGSQL_NAME_LAST_LOW_WM given at connect time.
    const char* s2a = "SELECT 'ab'::bytea AS s2a";
    const char* s2b = "SELECT 0.1::float8 + 0.2::float8 AS s2b";
    {
        PGConnPtr bo = pg_create_connection(cl, ConnType::BACKEND, "-c bytea_output=escape", false);
        PGConnPtr fd = pg_create_connection(cl, ConnType::BACKEND, "-c extra_float_digits=0", false);
        check_value_hits(admin_conn, plain.get(), s2a, "\\x6162", 0, "plain client");
        check_value_hits(admin_conn, bo.get(), s2a, "ab", 0, "connect-time bytea_output=escape");
        check_value_hits(admin_conn, plain.get(), s2a, "\\x6162", 1, "plain client again");
        check_value_hits(admin_conn, plain.get(), s2b, "0.30000000000000004", 0, "plain client");
        check_value_hits(admin_conn, fd.get(), s2b, "0.3", 0, "connect-time extra_float_digits=0");
        check_value_hits(admin_conn, plain.get(), s2b, "0.30000000000000004", 1, "plain client again");
    }

    // A setting above PGSQL_NAME_LAST_LOW_WM that was never set, set to its default, set and
    // then RESET. RESET with no connect-time value makes it "never set" again: plain's entry.
    const char* s3 = "SELECT 'ab'::bytea AS s3";
    {
        PGConnPtr x = pg_create_connection(cl, ConnType::BACKEND, "", false);
        PGConnPtr y = pg_create_connection(cl, ConnType::BACKEND, "", false);
        check_value_hits(admin_conn, plain.get(), s3, "\\x6162", 0, "plain client, bytea_output never set");
        pg_exec_all(x.get(), { "SET bytea_output TO hex" });
        check_value(x.get(), s3, "\\x6162", "bytea_output set to its default");
        pg_exec_all(y.get(), { "SET bytea_output TO escape" });
        check_value_hits(admin_conn, y.get(), s3, "ab", 0, "bytea_output set to escape");
        pg_exec_all(y.get(), { "RESET bytea_output" });
        check_value_hits(admin_conn, y.get(), s3, "\\x6162", 1, "bytea_output RESET with no connect-time value");
    }

    // The same value given at connect time or set later: both correct.
    const char* s5 = "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS s5";
    {
        PGConnPtr z = pg_create_connection(cl, ConnType::BACKEND, "-c TimeZone=Asia/Tokyo", false);
        PGConnPtr w = pg_create_connection(cl, ConnType::BACKEND, "", false);
        pg_exec_all(w.get(), { "SET TimeZone TO 'Asia/Tokyo'" });
        check_value(z.get(), s5, "2026-11-05 19:00:00+09", "connect-time TimeZone=Asia/Tokyo");
        check_value(w.get(), s5, "2026-11-05 19:00:00+09", "TimeZone set to Asia/Tokyo after connecting");
    }

    pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME"
        });
}

// plain runs query first and caches its result. locked must then read its own value without
// a cache lookup or store, and plain's entry must still answer plain.
static void check_locked_session(PGconn* admin_conn, PGconn* locked, PGconn* plain,
    const char* query, const std::string& own, const char* what) {
    const std::string pv = single_value(plain, query);
    ok(pv != own, "%s: plain client reads another value ('%s'), so a wrong hit would show", what, pv.c_str());
    metrics.before = getQueryCacheMetrics(admin_conn);
    const std::string v = single_value(locked, query);
    metrics.after = getQueryCacheMetrics(admin_conn);
    ok(v == own, "%s: locked session reads its own value '%s'. Got '%s'", what, own.c_str(), v.c_str());
    checkMetricDelta<>("Query_Cache_count_GET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    metrics.swap();
    const std::string v2 = single_value(plain, query);
    ok(v2 == pv, "%s: plain client still reads '%s'. Got '%s'", what, pv.c_str(), v2.c_str());
}

// A session locked on a hostgroup ran a change ProxySQL does not track, so the cache key does
// not describe its settings. Its results must not be cached, and it must not get cached entries.
void execute_locked_session_test(PGconn* admin_conn, PGconn*) {
    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "LOAD PGSQL VARIABLES TO RUNTIME",
        "PROXYSQL FLUSH PGSQL QUERY CACHE"
        }))
        return;

    PGConnPtr locked = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr plain = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr multi = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (!locked || !plain || !multi)
        return;

    // SET SCHEMA is the search_path alias ProxySQL does not track: it locks the session.
    if (!pg_exec_all(locked.get(), { "CREATE SCHEMA IF NOT EXISTS qc_lk", "SET SCHEMA 'qc_lk'" }))
        return;
    const char* q = "SELECT current_schema()";

    metrics.before = getQueryCacheMetrics(admin_conn);
    std::string v = single_value(locked.get(), q);
    metrics.after = getQueryCacheMetrics(admin_conn);
    ok(v == "qc_lk", "Locked session reads its own schema. Expected 'qc_lk', got '%s'", v.c_str());
    checkMetricDelta<>("Query_Cache_count_GET", 0, std::equal_to<int>());
    checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
    metrics.swap();

    v = single_value(plain.get(), q);
    metrics.after = getQueryCacheMetrics(admin_conn);
    ok(v == "public", "Plain session is not served the locked session's result. Expected 'public', got '%s'", v.c_str());
    checkMetricDelta<>("Query_Cache_count_SET", 1, std::equal_to<int>());
    metrics.swap();

    // The plain session's result is cached now: the locked session must not be served it.
    v = single_value(locked.get(), q);
    metrics.after = getQueryCacheMetrics(admin_conn);
    ok(v == "qc_lk", "Locked session is not served the cached plain result. Expected 'qc_lk', got '%s'", v.c_str());
    checkMetricDelta<>("Query_Cache_count_GET", 0, std::equal_to<int>());
    metrics.swap();

    // A SET inside a multi-statement query is not tracked either and locks the session.
    const char* ts = "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00'";
    pg_exec_all(multi.get(), { "SET TimeZone TO 'Asia/Kolkata'; SELECT 1" });
    v = single_value(multi.get(), ts);
    ok(v == "2026-11-05 15:30:00+05:30", "Session with a multi-statement SET reads its own TimeZone. Expected '2026-11-05 15:30:00+05:30', got '%s'", v.c_str());
    v = single_value(plain.get(), ts);
    ok(v == "2026-11-05 10:00:00+00", "Plain session is not served the multi-statement session's result. Expected '2026-11-05 10:00:00+00', got '%s'", v.c_str());

    // Other changes that lock: SET LOCAL, a SET of a setting ProxySQL does not track, and an
    // unknown connect option. The last one is checked on the session's first query: the lock
    // is only applied after that query's cache lookup.
    {
        PGConnPtr sl = pg_create_connection(cl, ConnType::BACKEND, "", false);
        PGConnPtr us = pg_create_connection(cl, ConnType::BACKEND, "", false);
        PGConnPtr uo = pg_create_connection(cl, ConnType::BACKEND, "-c work_mem=16MB", false);
        pg_exec_all(sl.get(), { "BEGIN", "SET LOCAL TimeZone TO 'Asia/Kolkata'" });
        check_locked_session(admin_conn, sl.get(), plain.get(),
            "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS l1", "2026-11-05 15:30:00+05:30", "SET LOCAL");
        pg_exec_all(sl.get(), { "COMMIT" });
        pg_exec_all(us.get(), { "SET work_mem TO '8MB'" });
        check_locked_session(admin_conn, us.get(), plain.get(),
            "SELECT current_setting('work_mem') AS l2", "8MB", "SET of an untracked setting");
        check_locked_session(admin_conn, uo.get(), plain.get(),
            "SELECT current_setting('work_mem') AS l3", "16MB", "unknown connect option");
    }

    pg_exec_all(plain.get(), { "DROP SCHEMA IF EXISTS qc_lk" });
    pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME"
        });
}

// set_config() changes a setting in the cache key like SET does. With the ParserSQL SET parser
// it is tracked, so later SELECTs key on the new value; the call itself is never cached, and a
// set_config() ProxySQL does not record locks the session, which then skips the cache. The call
// that locks skips it too: the lock is taken after the query is handled, the cache check before.
#define SC_ALGO "3" // the ParserSQL SET parser: the only one that tracks set_config()
void execute_set_config_test(PGconn* admin_conn, PGconn*) {
    const std::string saved_algo = single_value(admin_conn,
        "SELECT variable_value FROM global_variables WHERE variable_name='pgsql-set_parser_algorithm'");
    if (!pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "INSERT INTO pgsql_query_rules (rule_id,active,match_digest,cache_ttl) VALUES (2,1,'^SELECT',4000)",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=0 WHERE variable_name='pgsql-query_cache_soft_ttl_pct'",
        "UPDATE global_variables SET variable_value=" SC_ALGO " WHERE variable_name='pgsql-set_parser_algorithm'",
        "LOAD PGSQL VARIABLES TO RUNTIME",
        "PROXYSQL FLUSH PGSQL QUERY CACHE"
        }))
        return;

    const char* utc = "2026-11-05 10:00:00+00";
    const char* q = "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS sc1";
    PGConnPtr a = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr b = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr locked = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr c = pg_create_connection(cl, ConnType::BACKEND, "", false);
    PGConnPtr d = pg_create_connection(cl, ConnType::BACKEND, "", false);
    if (a && b && locked && c && d) {
        // Recorded: C's later SELECTs key on the new DateStyle, so C reads and stores its own entry.
        const char* qd = "SELECT DATE '2026-11-05' AS sc3";
        check_value_hits(admin_conn, c.get(), qd, "2026-11-05", 0, "set_config DateStyle: client C before the call");
        metrics.before = getQueryCacheMetrics(admin_conn);
        const std::string vd = single_value(c.get(), "SELECT set_config('DateStyle','SQL, DMY',false)");
        metrics.after = getQueryCacheMetrics(admin_conn);
        ok(vd == "SQL, DMY", "set_config DateStyle: the call returns 'SQL, DMY'. Got '%s'", vd.c_str());
        checkMetricDelta<>("Query_Cache_count_GET", 0, std::equal_to<int>());
        checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
        metrics.swap();
        check_value_hits(admin_conn, c.get(), qd, "05/11/2026", 0, "set_config DateStyle: client C after the call");
        check_value_hits(admin_conn, c.get(), qd, "05/11/2026", 1, "set_config DateStyle: client C hits its new entry");
        check_value_hits(admin_conn, d.get(), qd, "2026-11-05", 1, "set_config DateStyle: client D keeps its own entry");

        // TimeZone is not recorded (ProxySQL cannot prove a zone exists): the bare call is
        // forwarded and locks A, so the call itself must not look in the cache either.
        check_value_hits(admin_conn, a.get(), q, utc, 0, "set_config: client A before the call");
        metrics.before = getQueryCacheMetrics(admin_conn);
        const std::string v = single_value(a.get(), "SELECT set_config('TimeZone','Asia/Tokyo',false)");
        metrics.after = getQueryCacheMetrics(admin_conn);
        ok(v == "Asia/Tokyo", "set_config: the call returns 'Asia/Tokyo'. Got '%s'", v.c_str());
        checkMetricDelta<>("Query_Cache_count_GET", 0, std::equal_to<int>());
        checkMetricDelta<>("Query_Cache_count_SET", 0, std::equal_to<int>());
        metrics.swap();
        check_value_hits(admin_conn, a.get(), q, "2026-11-05 19:00:00+09", 0, "set_config: client A after the call");
        check_value_hits(admin_conn, b.get(), q, utc, 1, "set_config: client B keeps its own entry");

        // Not the bare call: the session is locked and must neither read nor store entries.
        pg_exec_all(locked.get(), { "SELECT set_config('TimeZone','Asia/Kolkata',false), 1" });
        check_locked_session(admin_conn, locked.get(), b.get(),
            "SELECT TIMESTAMPTZ '2026-11-05 10:00:00+00' AS sc2", "2026-11-05 15:30:00+05:30", "locked set_config");
    }

    pg_exec_all(admin_conn, {
        "DELETE FROM pgsql_query_rules",
        "LOAD PGSQL QUERY RULES TO RUNTIME",
        "UPDATE global_variables SET variable_value=" + saved_algo + " WHERE variable_name='pgsql-set_parser_algorithm'",
        "LOAD PGSQL VARIABLES TO RUNTIME"
        });
}

std::vector<std::pair<std::string, void (*)(PGconn*, PGconn*)>> tests = {
	{ "Basic Test", execute_basic_test },
	{ "Data Manipulation Test", execute_data_manipulation_test },
	{ "Multi Statement Test", execute_multi_statement_test },
	{ "Threshold Resultset Size Test", execute_threshold_resultset_size_test },
	{ "Multi Threaded Test", execute_multi_threaded_test },
	{ "Multi Threaded Purge Test", execute_multi_threaded_purge_test },
	{ "Transaction Status Test", execute_transaction_status_test },
    { "Query Cache Store Empty Result Test", execute_query_cache_store_empty_result_test },
    { "Query Cache Store Notice Result Test", execute_query_cache_notice_test },
	{ "Prepared Statement Test", execute_prepared_test },
	{ "Search Path Test", execute_search_path_test },
	{ "Result Settings Test", execute_result_settings_test },
	{ "Settings Edge Test", execute_settings_edge_test },
	{ "Locked Session Test", execute_locked_session_test },
	{ "Set Config Test", execute_set_config_test },
};

void execute_tests(bool with_ssl, bool diff_conn) {

    if (diff_conn == false) {
        PGConnPtr admin_conn = pg_create_connection(cl, ConnType::ADMIN, "", with_ssl);
        PGConnPtr backend_conn = pg_create_connection(cl, ConnType::BACKEND, "", with_ssl);

        if (!admin_conn || !backend_conn) {
            fprintf(stderr, "Error: failed to connect to the database in file %s, line %d\n", __FILE__, __LINE__);
            return;
        }

        if (!pg_exec_all(admin_conn.get(), { "PROXYSQL FLUSH PGSQL QUERY CACHE" }))
            return;

		for (const auto& test : tests) {
			diag(">>>> Running %s - Shared Connection: %s <<<<", test.first.c_str(), !diff_conn ? "True" : "False");
			test.second(admin_conn.get(), backend_conn.get());
            diag(">>>> Done <<<<");
		}
    } else {

        PGConnPtr admin_conn = pg_create_connection(cl, ConnType::ADMIN, "", with_ssl);
        if (!pg_exec_all(admin_conn.get(), { "PROXYSQL FLUSH PGSQL QUERY CACHE" }))
            return;

        for (const auto& test : tests) {
            diag(">>>> Running %s - Shared Connection: %s <<<<", test.first.c_str(), diff_conn ? "False" : "True");

            PGConnPtr admin_conn = pg_create_connection(cl, ConnType::ADMIN, "", with_ssl);
            PGConnPtr backend_conn = pg_create_connection(cl, ConnType::BACKEND, "", with_ssl);

            if (!admin_conn || !backend_conn) {
                fprintf(stderr, "Error: failed to connect to the database in file %s, line %d\n", __FILE__, __LINE__);
                return;
            }

            test.second(admin_conn.get(), backend_conn.get());
            diag(">>>> Done <<<<");
        }
    }
}

int main(int argc, char** argv) {
    if (cl.getEnv())
        return exit_status();

	spawn_internal_noise(cl, internal_noise_mysql_traffic_v2, {{"num_connections", "100"}, {"reconnect_interval", "100"}, {"avg_delay_ms", "300"}});
	spawn_internal_noise(cl, internal_noise_prometheus_poller);
	spawn_internal_noise(cl, internal_noise_rest_prometheus_poller, {{"enable_rest_api", "true"}});

	if (cl.use_noise) {
		plan(371*2 + 3);
	} else {
		plan(371*2);
	}

    execute_tests(false, false);
	execute_tests(false, true);

    return exit_status();
}
