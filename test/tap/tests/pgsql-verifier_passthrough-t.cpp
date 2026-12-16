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
 * Only the runtime configuration is changed (never the configuration on disk) and it is not put
 * back: the harness reloads the configuration before every test. The backend roles are dropped.
 */
#include <string>
#include <fstream>
#include <iterator>
#include <cstdlib>
#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

CommandLine cl;

// Open a FRESH ProxySQL frontend connection as user/pass and return true iff `SELECT 1` returns 1
// (which requires the BACKEND leg to authenticate — that is the pass-through under test).
static bool select1ThroughProxySQL(const char* user, const char* pass) {
	auto c = pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, user, pass).dbname("postgres").sslmode("disable"));
	if (!c || PQstatus(c.get()) != CONNECTION_OK) {
		diag("frontend connect failed for '%s': %s", user, c ? PQerrorMessage(c.get()) : "(null)");
		return false;
	}
	return pg_scalar(c.get(), "SELECT 1") == "1";
}
// Negative pass-through case: the FRONTEND leg must authenticate (CONNECTION_OK), then `SELECT 1`
// must FAIL on the backend leg — so a frontend-SCRAM regression can't masquerade as a (correct)
// backend rejection. Returns true iff frontend connected AND `SELECT 1` did NOT return "1".
static bool frontendOkButSelect1Fails(const char* user, const char* pass) {
	auto c = pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, user, pass).dbname("postgres").sslmode("disable"));
	if (!c || PQstatus(c.get()) != CONNECTION_OK) {
		diag("frontend connect failed for '%s' (expected OK): %s", user, c ? PQerrorMessage(c.get()) : "(null)");
		return false;
	}
	return pg_scalar(c.get(), "SELECT 1") != "1";
}

int main(int, char**) {
	plan(13);
	if (cl.getEnv()) return exit_status();

	auto admin = pg_connect(pg_admin_opts(cl).sslmode("disable"));
	if (!admin || PQstatus(admin.get()) != CONNECTION_OK) BAIL_OUT("no admin connection");
	auto be = pg_connect(pg_server_opts(cl).dbname("postgres").sslmode("disable"));
	if (!be || PQstatus(be.get()) != CONNECTION_OK) BAIL_OUT("no backend connection");

	const std::string token = random_string(20);
	const std::string password = token + " only";
	const std::string invalid_input = random_string(20);
	const char* datadir = getenv("REGULAR_INFRA_DATADIR");
	if (!datadir) BAIL_OUT("REGULAR_INFRA_DATADIR is required to check ProxySQL logs");
	std::ifstream log(std::string(datadir) + "/proxysql.log", std::ios::ate);
	if (!log) BAIL_OUT("could not read ProxySQL log");

	// PostgreSQL SASLprep maps the non-breaking space to an ASCII space.
	const std::string generate = "SELECT SCRAM_SHA_256('" + token + "\u00a0only'";
	// Suppress the shared helper's SQL diagnostic for queries containing the test password.
	std::string generation_error;
	const std::string default_verifier = pg_scalar(admin.get(), generate + ") AS verifier", &generation_error);
	ok(default_verifier.rfind("SCRAM-SHA-256$4096:", 0) == 0, "Admin generates a SCRAM verifier with the default iteration count");
	const std::string second_verifier = pg_scalar(admin.get(), generate + ") AS verifier", &generation_error);
	ok(!second_verifier.empty() && default_verifier != second_verifier, "Repeated calls use fresh salts");
	const std::string V = pg_scalar(admin.get(), generate + ", 8192) AS verifier", &generation_error);
	ok(V.rfind("SCRAM-SHA-256$8192:", 0) == 0, "Admin generates a SCRAM verifier with a custom iteration count");

	const std::string invalid_arguments[] = {
		"NULL", "''", "123456", "CAST(X'610062' AS TEXT)",
		"'" + invalid_input + "', 4095", "'" + invalid_input + "', 9223372036854775807",
		"'" + invalid_input + "', '8192'",
	};
	for (size_t i = 0; i < std::size(invalid_arguments); ++i) {
		const std::string query = std::string("SELECT SCRAM_SHA_256(") + invalid_arguments[i] + ") AS verifier";
		PGresult* result = PQexec(admin.get(), query.c_str());
		const std::string error = PQerrorMessage(admin.get());
		ok(PQresultStatus(result) == PGRES_FATAL_ERROR && error.find("Invalid SCRAM") != std::string::npos &&
		   error.find(invalid_input) == std::string::npos,
		   "Invalid argument case %zu fails without echoing the password", i + 1);
		PQclear(result);
	}
	std::string log_line;
	bool password_logged = false;
	while (std::getline(log, log_line)) {
		if (log_line.find(token) != std::string::npos || log_line.find(invalid_input) != std::string::npos) {
			password_logged = true;
			break;
		}
	}
	ok(!password_logged && !log.bad(), "Successful and rejected SCRAM calls do not log plaintext passwords");
	if (V.rfind("SCRAM-SHA-256$8192:", 0) != 0) BAIL_OUT("Admin did not generate the required verifier");
	if (default_verifier.rfind("SCRAM-SHA-256$4096:", 0) != 0 ||
	    second_verifier.rfind("SCRAM-SHA-256$4096:", 0) != 0 || default_verifier == second_verifier)
		BAIL_OUT("Admin did not generate two independently salted verifiers");

	// (1) Create the backend role with the verifier generated in Admin.
	pg_exec_ok(be.get(), "DROP ROLE IF EXISTS pt_scram");
	if (!pg_exec_ok(be.get(), "CREATE ROLE pt_scram LOGIN PASSWORD '" + V + "'"))
		BAIL_OUT("could not create backend role with Admin-generated verifier");

	// (2) The core proof: store that exact verifier, then a query reaches the backend.
	if (!pg_store_user(admin.get(), "pt_scram", V, 0)) BAIL_OUT("pg_store_user('pt_scram') failed");
	ok(select1ThroughProxySQL("pt_scram", password.c_str()),
	   "The same Admin-generated verifier authenticates both legs with the normalized password");

	// (3) Negative: a FRESH role (no pooled backend connection) whose ProxySQL-stored verifier does
	// NOT match the backend's (same password, different salt). Frontend auth still succeeds, but the
	// harvested ClientKey is for the wrong salt, so the fresh backend leg must reject it — proving the
	// byte-identical-verifier precondition (and that the backend really is authenticating the key).
	pg_exec_ok(be.get(), "DROP ROLE IF EXISTS pt_bad");
	if (!pg_exec_ok(be.get(), "CREATE ROLE pt_bad LOGIN PASSWORD '" + default_verifier + "'"))
		BAIL_OUT("could not create backend role for salt-mismatch test");
	if (!pg_store_user(admin.get(), "pt_bad", second_verifier, 0)) BAIL_OUT("pg_store_user('pt_bad') failed");
	ok(frontendOkButSelect1Fails("pt_bad", password.c_str()),
	   "salt-mismatch verifier: frontend SCRAM ok but backend rejects the wrong ClientKey (pass-through needs the exact verifier)");

	// --- drop backend roles ---
	pg_exec_ok(be.get(), "DROP ROLE IF EXISTS pt_scram");
	pg_exec_ok(be.get(), "DROP ROLE IF EXISTS pt_bad");
	return exit_status();
}
