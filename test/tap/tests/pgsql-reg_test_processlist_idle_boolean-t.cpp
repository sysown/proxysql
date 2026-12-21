/**
 * @file pgsql-reg_test_processlist_idle_boolean-t.cpp
 * @brief PostgreSQL counterpart of reg_test_processlist_idle_boolean-t.
 *
 * With pgsql-session_idle_show_processlist=false an idle client session is hidden from
 * stats_pgsql_processlist; with true it is listed again. The admin copy of the variable was
 * parsed with atoi(), so "false" read as 0 and "true" also read as 0 (#6932). In v4.0 the
 * epoll engine replaces idle threads, and every worker hides idle sessions whether it is in
 * poll or in epoll mode (its mode depends on its client count).
 */
#include <cstdlib>
#include <functional>
#include <string>

#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

/** @brief Rows of stats_pgsql_processlist for @p session_id, -1 on error. */
static long long processlist_count(PGconn* admin, int session_id) {
	return pg_scalar_ll(admin,
		"SELECT COUNT(*) FROM stats_pgsql_processlist WHERE SessionID=" + std::to_string(session_id));
}

int main(int, char**) {
	CommandLine cl;
	plan(2);
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	PGConnPtr admin = pg_create_connection(cl, ADMIN);
	if (!admin) return EXIT_FAILURE;
	if (!pg_set_admin_var(admin.get(), "pgsql-session_idle_ms", "1") ||
		!pg_set_admin_var(admin.get(), "pgsql-session_idle_show_processlist", "false")) {
		return EXIT_FAILURE;
	}

	PGConnPtr client = pg_create_connection(cl, BACKEND);
	if (!client) return EXIT_FAILURE;
	// ProxySQL sends its session id as the BackendKeyData process id.
	const int session_id = PQbackendPID(client.get());

	// The session is hidden once it is idle for session_idle_ms (1 ms) and the worker
	// treats it as an idle thread would.
	const auto hidden = wait_for_cond<long long>([&]() -> rc_t<long long> {
		const long long n = processlist_count(admin.get(), session_id);
		if (n < 0) return { -1, n };
		return { n == 0 ? 1 : 0, n };
	}, 5000000, 10000);
	ok(hidden.first == 0 && hidden.second == 0,
		"Idle session %d is hidden from processlist when false (count: %lld)", session_id, hidden.second);

	if (!pg_set_admin_var(admin.get(), "pgsql-session_idle_show_processlist", "true")) {
		return EXIT_FAILURE;
	}
	const long long shown = processlist_count(admin.get(), session_id);
	ok(shown == 1, "Idle session %d is visible in processlist when true (count: %lld)", session_id, shown);

	return exit_status();
}
