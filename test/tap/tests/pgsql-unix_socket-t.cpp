/**
 * @file pgsql-unix_socket-t.cpp
 * @brief Regression test for sysown/proxysql#5837.
 *
 * Validates that when pgsql_servers has port=0 (meaning "hostname is a
 * Unix-domain socket path"), ProxySQL's client-side connect path AND
 * the pgsql monitor both build a libpq conninfo string that omits
 * `port=`. libpq would otherwise reject "port=0" with the error
 *
 *     invalid port number: "0"
 *
 * seen in the original issue. The test runs in the dedicated
 * `pgsql-socket` TAP group, whose setup-infras.bash replaces the
 * default TCP pgsql_servers rows with socket-path rows, and whose
 * env.sh mounts the pgdb1 socket directory into the ProxySQL
 * container at /var/run/postgresql-shared.
 */

#include <unistd.h>
#include <memory>
#include <string>
#include <sstream>
#include <vector>
#include "libpq-fe.h"
#include "command_line.h"
#include "pgsql_utils.h"
#include "tap.h"
#include "pgsql_native_tier.h"

CommandLine cl;

static long readMonitorCounter(PGConnPtr& admin, const char* var) {
	std::stringstream q;
	q << "SELECT Variable_Value FROM stats_pgsql_global "
	     "WHERE Variable_Name='" << var << "';";
	PGresult* res = PQexec(admin.get(), q.str().c_str());
	long v = -1;
	if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1) {
		v = atol(PQgetvalue(res, 0, 0));
	}
	PQclear(res);
	return v;
}

static long readGlobalVar(PGConnPtr& admin, const char* var, long fallback) {
	std::stringstream q;
	q << "SELECT Variable_Value FROM global_variables "
	     "WHERE Variable_Name='" << var << "';";
	PGresult* res = PQexec(admin.get(), q.str().c_str());
	long v = fallback;
	if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1) {
		v = atol(PQgetvalue(res, 0, 0));
	}
	PQclear(res);
	return v;
}

int main(int argc, char** argv) {
	plan(10);

	if (cl.getEnv()) return exit_status();

	auto admin = pg_create_connection(cl, ADMIN);
	ok(admin != nullptr, "ADMIN connection created");

	if (admin == nullptr) {
		diag("Cannot continue without admin connection");
		return exit_status();
	}
	const bool native_supported = pgsql_native_supported(admin.get());

	// -----------------------------------------------------------------
	// 1. Confirm pgsql_servers is set up the way the group expects:
	//    hostname='/var/run/postgresql-shared', port=0
	// -----------------------------------------------------------------
	{
		PGresult* res = PQexec(admin.get(),
			"SELECT hostname, port FROM pgsql_servers "
			"WHERE hostname='/var/run/postgresql-shared' AND port=0 "
			"ORDER BY hostgroup_id");
		bool found = (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) >= 1);
		ok(found,
			"pgsql_servers has at least one row with hostname=/var/run/postgresql-shared, port=0");
		if (!found) {
			diag("Run this test via TAP_GROUP=pgsql-socket so setup-infras.bash can configure the socket rows");
		}
		PQclear(res);
	}

	// -----------------------------------------------------------------
	// 2. Client-side path: a SELECT through the proxy must succeed.
	//    Before the fix this failed at PQconnectdb with
	//    "invalid port number: \"0\"".
	// -----------------------------------------------------------------
	if (native_supported) {
		bool native_on = pg_exec_expect(admin.get(), "SET pgsql-use_native_backend_protocol='true'", PGRES_COMMAND_OK) &&
			pg_exec_expect(admin.get(), "LOAD PGSQL VARIABLES TO RUNTIME", PGRES_COMMAND_OK);
		ok(native_on, "Native backend protocol enabled for the Unix-socket query");
		auto backend = pg_create_connection(cl, BACKEND);
		ok(backend != nullptr, "Native-enabled client connection via Unix-socket backend succeeds");

		if (backend != nullptr) {
			PGresult* res = PQexec(backend.get(), "SELECT 1 AS one");
			bool ok_q = (PQresultStatus(res) == PGRES_TUPLES_OK
				&& PQntuples(res) == 1
				&& strcmp(PQgetvalue(res, 0, 0), "1") == 0);
			ok(ok_q, "SELECT 1 through the native-enabled proxy returns the expected result");
			if (!ok_q) {
				diag("PQresultStatus=%d, ntuples=%d, value=%s, error=%s",
					PQresultStatus(res), PQntuples(res),
					PQntuples(res) > 0 ? PQgetvalue(res, 0, 0) : "(none)",
					PQerrorMessage(backend.get()));
			}
			PQclear(res);
		} else {
			ok(0, "SELECT 1 through the native-enabled proxy returns the expected result");
		}
		backend.reset();
	} else {
		skip(3, "native backend protocol is unavailable in v3.0");
	}
	bool native_off = !native_supported ||
		(pg_exec_expect(admin.get(), "SET pgsql-use_native_backend_protocol='false'", PGRES_COMMAND_OK) &&
		 pg_exec_expect(admin.get(), "LOAD PGSQL VARIABLES TO RUNTIME", PGRES_COMMAND_OK));
	ok(native_off, "Native backend protocol restored after the Unix-socket query");
	auto libpq_backend = pg_create_connection(cl, BACKEND);
	ok(libpq_backend != nullptr, "Libpq-mode client connection via Unix-socket backend succeeds");
	if (libpq_backend != nullptr) {
		PGresult* res = PQexec(libpq_backend.get(), "SELECT 1 AS one");
		ok(PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1 &&
			strcmp(PQgetvalue(res, 0, 0), "1") == 0,
			"SELECT 1 through the libpq-mode proxy returns the expected result");
		PQclear(res);
	} else {
		ok(0, "SELECT 1 through the libpq-mode proxy returns the expected result");
	}

	// -----------------------------------------------------------------
	// 3. Monitor path: pgsql monitor's "connect_check_OK" must
	//    increase. Before the fix every monitor attempt logged
	//    "Monitor connect failed ... invalid port number: \"0\"" and
	//    "connect_check_ERR" increased instead.
	//
	//    The monitor runs at its configured connect_interval (default
	//    2000ms in this test infra). We sample twice with a 3-second
	//    gap so the test always sees at least one cycle.
	// -----------------------------------------------------------------
	long before_ok  = readMonitorCounter(admin, "PgSQL_Monitor_connect_check_OK");
	long before_err = readMonitorCounter(admin, "PgSQL_Monitor_connect_check_ERR");
	diag("Baseline: connect_check_OK=%ld connect_check_ERR=%ld", before_ok, before_err);

	usleep(3000 * 1000);

	long after_ok  = readMonitorCounter(admin, "PgSQL_Monitor_connect_check_OK");
	long after_err = readMonitorCounter(admin, "PgSQL_Monitor_connect_check_ERR");
	diag("After wait: connect_check_OK=%ld connect_check_ERR=%ld", after_ok, after_err);

	ok(after_ok > before_ok,
		"PgSQL_Monitor_connect_check_OK increases when port=0 socket path is configured");
	ok(after_err == before_err,
		"PgSQL_Monitor_connect_check_ERR stays at baseline (no 'invalid port number' errors)");

	return exit_status();
}
