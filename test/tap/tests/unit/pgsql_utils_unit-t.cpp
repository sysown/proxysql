/**
 * @file pgsql_utils_unit-t.cpp
 * @brief Unit tests for the libpq helpers shared by the PostgreSQL TAP tests (tap/pgsql_utils.h).
 *
 * Every migrated PostgreSQL TAP test builds its connection string through pg_conninfo(), so a
 * rendering mistake would silently change the connection parameters of all of them. These checks
 * pin the exact conninfo text, and the failure behaviour of the connect helpers, without needing
 * a running server.
 */

#include <string>

#include "pgsql_utils.h"
#include "tap.h"

using std::string;

static void test_conninfo_rendering() {
	const pg_conn_opts_t base = pg_opts("127.0.0.1", 6133, "user1", "pw1");
	ok(
		pg_conninfo(base) == "host=127.0.0.1 port=6133 user=user1 password=pw1",
		"conninfo: only endpoint and credentials when nothing else is set"
	);

	pg_conn_opts_t o = base;
	o.dbname("db1").sslmode("disable").connect_timeout(10).options("-c DateStyle=ISO").extra("application_name=t");
	ok(
		pg_conninfo(o) == "host=127.0.0.1 port=6133 user=user1 password=pw1 dbname=db1 sslmode=disable "
			"connect_timeout=10 options='-c DateStyle=ISO' application_name=t",
		"conninfo: every optional parameter rendered, in a fixed order"
	);

	pg_conn_opts_t n = base;
	n.dbname(static_cast<const char*>(nullptr)).sslmode("").connect_timeout(0).options("").extra("");
	ok(pg_conninfo(n) == pg_conninfo(base), "conninfo: null/empty/zero values leave the parameter out");

	pg_conn_opts_t d = base;
	d.dbname(nullptr);
	ok(d.db.empty(), "dbname(nullptr) leaves dbname unset");

	const string s = "from_std_string";
	pg_conn_opts_t e = base;
	e.dbname(s).sslmode(string("require"));
	ok(e.db == s && e.ssl == "require", "std::string setters store the value");
}

static void test_failed_connect() {
	// Port 1 on loopback: nothing listens there, so the connect fails fast and deterministically.
	const pg_conn_opts_t dead = pg_opts("127.0.0.1", 1, "nouser", "nopass").sslmode("disable").connect_timeout(2);

	PGConnPtr raw = pg_connect(dead);
	ok(raw != nullptr, "pg_connect returns the handle even when the connection fails");
	ok(PQstatus(raw.get()) == CONNECTION_BAD, "the failed handle reports CONNECTION_BAD");

	PGConnPtr checked = pg_connect_checked(dead, "dead endpoint");
	ok(checked == nullptr, "pg_connect_checked returns null when the connection fails");
}

static void test_null_connection_helpers() {
	// The helpers must not crash when a test passes the null handle of a failed connect.
	string err {};
	ok(!pg_exec_ok(nullptr, "SELECT 1", &err) && !err.empty(), "pg_exec_ok on a null connection fails with an error");
	ok(pg_scalar(nullptr, "SELECT 1", &err).empty() && !err.empty(), "pg_scalar on a null connection returns empty with an error");
	ok(pg_scalar_ll(nullptr, "SELECT 1", -7) == -7, "pg_scalar_ll on a null connection returns the default");
	ok(!pg_result_ok(nullptr), "pg_result_ok(nullptr) is false");
}

int main() {
	plan(12);

	test_conninfo_rendering();
	test_failed_connect();
	test_null_connection_helpers();

	return exit_status();
}
