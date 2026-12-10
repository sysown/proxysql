/**
 * @file pgsql-verifier_passthrough-t.cpp
 * @brief Integration test: PostgreSQL BACKEND SCRAM pass-through authentication.
 *
 * Proves ProxySQL authenticates to the REAL backend without a plaintext password: the ClientKey
 * harvested during the client's frontend SCRAM login + the stored verifier's ServerKey are
 * injected into libpq (scram_client_key/scram_server_key), skipping PBKDF2 on the backend leg.
 *
 * Precondition: the verifier stored in ProxySQL must be byte-identical to the backend's
 * pg_authid.rolpassword (same salt). The test generates a verifier in Admin and installs it
 * in both PostgreSQL and pgsql_users, then runs a real query — a SELECT succeeding proves the
 * backend leg authenticated via the harvested key, not a password.
 *
 * md5 backend pass-through (md5_secret injection) is implemented in libpq + PgSQL_Connection but
 * is NOT exercised here: the test backend's pg_hba.conf requires scram-sha-256 for all host
 * connections, so an md5-rolpassword role cannot authenticate to it at all. Testing md5 backend
 * pass-through needs a backend whose pg_hba allows md5 (out of scope for the legacy-g4 infra).
 *
 * Per project rule: only LOAD ... TO RUNTIME is used (never SAVE ... TO DISK); runtime state is
 * restored at the end and backend roles dropped.
 */
#include <string>
#include <fstream>
#include <memory>
#include <cstdlib>
#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"

using PGConnPtr = std::unique_ptr<PGconn, decltype(&PQfinish)>;
CommandLine cl;

static PGConnPtr openConn(const char* host, int port, const char* user, const char* pass, const char* db) {
	const std::string port_string = std::to_string(port);
	const char* keywords[] = { "host", "port", "user", "password", "dbname", "sslmode", nullptr };
	const char* values[] = { host, port_string.c_str(), user, pass, db, "disable", nullptr };
	return PGConnPtr(PQconnectdbParams(keywords, values, 0), &PQfinish);
}
static bool execOk(PGconn* c, const std::string& q) {
	PGresult* r = PQexec(c, q.c_str());
	bool okk = (PQresultStatus(r) == PGRES_COMMAND_OK || PQresultStatus(r) == PGRES_TUPLES_OK);
	if (!okk) diag("query failed: %s -- %s", q.c_str(), PQerrorMessage(c));
	PQclear(r);
	return okk;
}
static std::string execScalar(PGconn* c, const std::string& q) {
	PGresult* r = PQexec(c, q.c_str());
	std::string v = (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0 && !PQgetisnull(r, 0, 0))
		? PQgetvalue(r, 0, 0) : "";
	PQclear(r);
	return v;
}
static void storeUser(PGconn* admin, const char* user, const std::string& secret) {
	// BAIL_OUT on setup failure: a stale row from an aborted prior run makes the INSERT fail on the
	// (username,backend) primary key, and the LOAD would then activate the stale verifier — the
	// pass-through scenario would run against the wrong material while still reporting pass.
	if (!execOk(admin, std::string("INSERT INTO pgsql_users (username,password,active,default_hostgroup) "
	                               "VALUES ('") + user + "','" + secret + "',1,0)") ||
	    !execOk(admin, "LOAD PGSQL USERS TO RUNTIME"))
		BAIL_OUT("storeUser('%s') failed", user);
}
// Open a FRESH ProxySQL frontend connection as user/pass and return true iff `SELECT 1` returns 1
// (which requires the BACKEND leg to authenticate — that is the pass-through under test).
static bool select1ThroughProxySQL(const char* user, const char* pass) {
	auto c = openConn(cl.pgsql_host, cl.pgsql_port, user, pass, "postgres");
	if (!c || PQstatus(c.get()) != CONNECTION_OK) {
		diag("frontend connect failed for '%s': %s", user, c ? PQerrorMessage(c.get()) : "(null)");
		return false;
	}
	return execScalar(c.get(), "SELECT 1") == "1";
}
// Negative pass-through case: the FRONTEND leg must authenticate (CONNECTION_OK), then `SELECT 1`
// must FAIL on the backend leg — so a frontend-SCRAM regression can't masquerade as a (correct)
// backend rejection. Returns true iff frontend connected AND `SELECT 1` did NOT return "1".
static bool frontendOkButSelect1Fails(const char* user, const char* pass) {
	auto c = openConn(cl.pgsql_host, cl.pgsql_port, user, pass, "postgres");
	if (!c || PQstatus(c.get()) != CONNECTION_OK) {
		diag("frontend connect failed for '%s' (expected OK): %s", user, c ? PQerrorMessage(c.get()) : "(null)");
		return false;
	}
	return execScalar(c.get(), "SELECT 1") != "1";
}

int main(int, char**) {
	plan(12);
	if (cl.getEnv()) return exit_status();

	auto admin = openConn(cl.pgsql_admin_host, cl.pgsql_admin_port, cl.admin_username, cl.admin_password, nullptr);
	if (!admin || PQstatus(admin.get()) != CONNECTION_OK) BAIL_OUT("no admin connection");
	auto be = openConn(cl.pgsql_server_host, cl.pgsql_server_port,
	                   cl.pgsql_server_username, cl.pgsql_server_password, "postgres");
	if (!be || PQstatus(be.get()) != CONNECTION_OK) BAIL_OUT("no backend connection");

	const char* P = "passthrough_pw_1";
	execOk(be.get(), "SET password_encryption TO 'scram-sha-256'");

	const std::string password = "scram-admin-test only";
	const char* datadir = getenv("REGULAR_INFRA_DATADIR");
	if (!datadir) BAIL_OUT("REGULAR_INFRA_DATADIR is required to check ProxySQL logs");
	std::ifstream log(std::string(datadir) + "/proxysql.log", std::ios::ate);
	if (!log) BAIL_OUT("could not read ProxySQL log");

	// PostgreSQL SASLprep maps the non-breaking space to an ASCII space.
	const std::string generate = "SELECT SCRAM_SHA_256('scram-admin-test\u00a0only'";
	const std::string default_verifier = execScalar(admin.get(), generate + ") AS verifier");
	ok(default_verifier.rfind("SCRAM-SHA-256$4096:", 0) == 0, "Admin generates a SCRAM verifier with the default iteration count");
	const std::string second_verifier = execScalar(admin.get(), generate + ") AS verifier");
	ok(!second_verifier.empty() && default_verifier != second_verifier, "Repeated calls use fresh salts");
	const std::string V = execScalar(admin.get(), generate + ", 8192) AS verifier");
	ok(V.rfind("SCRAM-SHA-256$8192:", 0) == 0, "Admin generates a SCRAM verifier with a custom iteration count");

	const char* invalid_arguments[] = {
		"NULL", "''", "CAST(X'610062' AS TEXT)", "'scram-rejected-test-password', 4095",
		"'scram-rejected-test-password', 9223372036854775807", "'scram-rejected-test-password', '8192'",
	};
	for (size_t i = 0; i < sizeof(invalid_arguments) / sizeof(*invalid_arguments); ++i) {
		const std::string query = std::string("SELECT SCRAM_SHA_256(") + invalid_arguments[i] + ") AS verifier";
		PGresult* result = PQexec(admin.get(), query.c_str());
		const std::string error = PQerrorMessage(admin.get());
		ok(PQresultStatus(result) == PGRES_FATAL_ERROR && error.find("Invalid SCRAM") != std::string::npos &&
		   error.find("scram-rejected-test-password") == std::string::npos,
		   "Invalid argument case %zu fails without echoing the password", i + 1);
		PQclear(result);
	}
	std::string log_line;
	bool password_logged = false;
	while (std::getline(log, log_line)) {
		if (log_line.find("scram-admin-test") != std::string::npos ||
		    log_line.find("scram-rejected-test-password") != std::string::npos) {
			password_logged = true;
			break;
		}
	}
	ok(!password_logged && !log.bad(), "Successful and rejected SCRAM calls do not log plaintext passwords");
	if (V.rfind("SCRAM-SHA-256$8192:", 0) != 0) BAIL_OUT("Admin did not generate the required verifier");

	// (1) Create the backend role with the verifier generated in Admin.
	execOk(be.get(), "DROP ROLE IF EXISTS pt_scram");
	if (!execOk(be.get(), "CREATE ROLE pt_scram LOGIN PASSWORD '" + V + "'"))
		BAIL_OUT("could not create backend role with Admin-generated verifier");

	// (2) The core proof: store that exact verifier, then a query reaches the backend.
	storeUser(admin.get(), "pt_scram", V);
	ok(select1ThroughProxySQL("pt_scram", password.c_str()),
	   "The same Admin-generated verifier authenticates both legs with the normalized password");

	// (3) Negative: a FRESH role (no pooled backend connection) whose ProxySQL-stored verifier does
	// NOT match the backend's (same password, different salt). Frontend auth still succeeds, but the
	// harvested ClientKey is for the wrong salt, so the fresh backend leg must reject it — proving the
	// byte-identical-verifier precondition (and that the backend really is authenticating the key).
	execOk(be.get(), "DROP ROLE IF EXISTS pt_bad");
	execOk(be.get(), std::string("CREATE ROLE pt_bad LOGIN PASSWORD '") + P + "'");
	char* mismatch = PQencryptPasswordConn(be.get(), P, "pt_bad", "scram-sha-256"); // fresh random salt
	// Fail closed: if the mismatched verifier can't be generated, storing "" would let the negative
	// assertion pass for the wrong reason (frontend auth failing on an empty secret), never exercising
	// the salt-mismatch backend path.
	if (!mismatch || std::string(mismatch).rfind("SCRAM-SHA-256$", 0) != 0)
		BAIL_OUT("failed to generate mismatched SCRAM verifier");
	storeUser(admin.get(), "pt_bad", mismatch);
	ok(frontendOkButSelect1Fails("pt_bad", P),
	   "salt-mismatch verifier: frontend SCRAM ok but backend rejects the wrong ClientKey (pass-through needs the exact verifier)");
	PQfreemem(mismatch);

	// --- restore runtime + drop backend roles ---
	execOk(admin.get(), "DELETE FROM pgsql_users WHERE username IN ('pt_scram','pt_bad')");
	execOk(admin.get(), "LOAD PGSQL USERS TO RUNTIME");
	execOk(be.get(), "DROP ROLE IF EXISTS pt_scram");
	execOk(be.get(), "DROP ROLE IF EXISTS pt_bad");
	return exit_status();
}
