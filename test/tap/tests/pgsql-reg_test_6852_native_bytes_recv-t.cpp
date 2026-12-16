/**
 * @file pgsql-reg_test_6852_native_bytes_recv-t.cpp
 * @brief Bytes_data_recv counts the backend's reply in native mode too (issue #6852).
 *
 * The native result loop never called update_bytes_recv(), so Bytes_data_recv in
 * stats_pgsql_connection_pool stayed 0 with pgsql-use_native_backend_protocol on. Both backend modes
 * must count the same bytes: SELECT 1 is answered with RowDescription (34 bytes: 1 type + 4 length +
 * 2 field count + 27 for the "?column?" field), DataRow (12), CommandComplete "SELECT 1" (14) and
 * ReadyForQuery (6), 66 bytes in all.
 */
#include <string>

#include "libpq-fe.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "pgsql_native_tier.h"

using std::string;

CommandLine cl;

int main(int, char**) {
	plan(2);
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return exit_status();
	}

	PGConnPtr admin = pg_create_connection(cl, ADMIN);
	if (!admin) BAIL_OUT("cannot connect to the admin interface");
	const string hg_s = pg_scalar(admin.get(),
		"SELECT default_hostgroup FROM runtime_pgsql_users WHERE username=" + sql_literal(cl.pgsql_username) + " LIMIT 1");
	if (hg_s.empty()) BAIL_OUT("no runtime_pgsql_users row for '%s'", cl.pgsql_username);
	const int hg = std::stoi(hg_s);
	const bool has_native = pgsql_native_supported(admin.get());

	// The bytes are counted on hg, the user's default hostgroup: with no active query rule every
	// statement runs there.
	if (!pg_exec_ok(admin.get(), "UPDATE pgsql_query_rules SET active=0")
		|| !pg_exec_ok(admin.get(), "LOAD PGSQL QUERY RULES TO RUNTIME")) {
		BAIL_OUT("cannot deactivate the PgSQL query rules");
	}

	// The pool keeps connections in the mode they were opened with: drain it when the test ends.
	pg_pool_cleanup_t cleanup(admin.get(), { hg });

	for (const bool native : { true, false }) {
		if (native && !has_native) {
			skip(1, "pgsql-use_native_backend_protocol is not in this build");
			continue;
		}
		const char* const mode = native ? "native" : "libpq";
		// Without the mode set or the pool drained, the check would run on a connection of the other mode.
		if (has_native && !pg_set_native_mode(admin.get(), native)) {
			ok(false, "%s mode: cannot set pgsql-use_native_backend_protocol", mode);
			continue;
		}
		// A new backend connection, opened in this mode.
		const long long left = pg_pool_drain(admin.get(), hg);
		if (left != 0) {
			ok(false, "%s mode: hostgroup %d not drained before the check (pg_pool_drain returned %lld)", mode, hg, left);
			continue;
		}

		PGConnPtr c = pg_connect_checked(pg_client_opts(cl).dbname(cl.pgsql_username));
		// Not BAIL_OUT: it skips the pool cleanup, and the pool may hold this mode's connections.
		if (!c) {
			ok(false, "%s mode: cannot connect to ProxySQL's PgSQL port", mode);
			continue;
		}
		// Inside a transaction the backend connection is already set up: only SELECT 1 is read.
		if (!pg_exec_ok(c.get(), "BEGIN")) {
			ok(false, "%s mode: BEGIN failed, Bytes_data_recv not checked", mode);
			continue;
		}
		const long long before = pg_pool_sum(admin.get(), hg, "Bytes_data_recv");
		const string v = pg_scalar(c.get(), "SELECT 1");
		const long long after = pg_pool_sum(admin.get(), hg, "Bytes_data_recv");
		const bool committed = pg_exec_ok(c.get(), "COMMIT");
		ok(committed && v == "1" && after - before == 66,
			"%s mode: Bytes_data_recv +66 for the reply to SELECT 1 (got %lld -> %lld, result '%s', COMMIT %s)",
			mode, before, after, v.c_str(), committed ? "ok" : "failed");
	}

	return exit_status();
}
