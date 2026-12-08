/**
 * @file pgsql-reg_test_6793_client_cert_verify-t.cpp
 * @brief Regression #6793: a PgSQL client certificate from an untrusted CA completed the TLS handshake.
 *
 * ProxySQL asked every TLS client for a certificate but accepted any certificate it got, even one
 * signed by a CA it does not trust. PostgreSQL with ssl_ca_file set ends the handshake on such a
 * certificate (alert unknown_ca). On v3.1+ ProxySQL now does the same for PgSQL clients and logs
 * the refusal. Clients that send no certificate still connect.
 *
 * The test connects with libpq over TLS: without a certificate, with one signed by ProxySQL's CA
 * (skipped when a custom CA has no key to sign with), and with a self-signed one, which must be
 * refused and logged in proxysql.log. Direct TLS takes the same code path but is not driven here:
 * libpq 16 cannot do it.
 */

#include <fstream>
#include <string>

#include "libpq-fe.h"

#include "tap.h"
#include "command_line.h"
#include "frontend_x509_test_utils.h"
#include "utils.h"

using std::string;

/** Connects with sslmode=require, sending the certificate in cert/key (none if the file does not exist). */
static PGconn* pg_connect(const CommandLine& cl, const string& cert, const string& key) {
	const string conninfo {
		string("host=") + cl.pgsql_host + " port=" + std::to_string(cl.pgsql_port) +
		" user=" + cl.pgsql_username + " password=" + cl.pgsql_password +
		" sslmode=require connect_timeout=10 sslcert=" + cert + " sslkey=" + key
	};
	return PQconnectdb(conninfo.c_str());
}

/** True when the connection is up, uses TLS and answers SELECT 1. */
static bool connects(const CommandLine& cl, const string& cert, const string& key) {
	PGconn* conn = pg_connect(cl, cert, key);
	bool up = PQstatus(conn) == CONNECTION_OK && PQsslInUse(conn) == 1;
	if (up) {
		PGresult* res = PQexec(conn, "SELECT 1");
		up = PQresultStatus(res) == PGRES_TUPLES_OK;
		PQclear(res);
	}
	if (!up) diag("connection failed: %s", PQerrorMessage(conn));
	PQfinish(conn);
	return up;
}

int main() {
	CommandLine cl;

	const char* const datadir_env = getenv("REGULAR_INFRA_DATADIR");
	if (!datadir_env || !*datadir_env) {
		diag("SKIP: REGULAR_INFRA_DATADIR is unset; run through the isolated TAP runner, which mounts /var/lib/proxysql.");
		plan(0);
		return exit_status();
	}
	const string datadir { datadir_env };
	const string ca { datadir + "/proxysql-ca.pem" };
	const string ca_key { datadir + "/proxysql-key.pem" };
	if (!file_is_readable(ca) || !file_is_readable(ca_key)) {
		diag("SKIP: this test needs the standard ProxySQL certificate fixture in REGULAR_INFRA_DATADIR.");
		plan(0);
		return exit_status();
	}
	if (cl.getEnv()) {
		diag("Failed to get the required TAP connection environmental variables.");
		return EXIT_FAILURE;
	}

	plan(7);

	std::fstream proxysql_log {};
	const bool log_open = open_file_and_seek_end(datadir + "/proxysql.log", proxysql_log) == EXIT_SUCCESS;
	if (!log_open) diag("cannot open %s/proxysql.log", datadir.c_str());

	temporary_certificate_directory dir { datadir };
	client_tls_material trusted, untrusted;
	const bool trusted_ready = dir.valid() && create_trusted_client_certificate(dir, ca, ca_key, trusted);
	if (trusted_ready || !dir.valid()) {
		ok(trusted_ready, "Trusted client certificate generated and verified");
	} else {
		ok(true, "Trusted client certificate generated and verified # SKIP custom CA cannot sign the test client certificate");
	}
	const bool untrusted_ready = dir.valid() && create_untrusted_client_certificate(dir, ca, untrusted);
	ok(untrusted_ready, "Untrusted self-signed client certificate generated");

	// A path that does not exist: libpq then sends no certificate, not even one from ~/.postgresql.
	const string no_cert { dir.path() + "/no-such-client.pem" };

	ok(connects(cl, no_cert, no_cert), "No client certificate: connects over TLS");

	SKIP_BLOCK_IF(!trusted_ready, 1, "custom CA cannot sign the test client certificate")
	{
		ok(connects(cl, trusted.cert, trusted.key), "Certificate signed by ProxySQL's CA: connects");
	}

	if (untrusted_ready) {
		PGconn* conn = pg_connect(cl, untrusted.cert, untrusted.key);
		const bool refused = PQstatus(conn) != CONNECTION_OK;
		diag("untrusted certificate: status %d, error: %s", (int)PQstatus(conn), PQerrorMessage(conn));
		PQfinish(conn);
		ok(refused, "Untrusted self-signed certificate: connection refused, as PostgreSQL does");
	} else {
		ok(false, "Untrusted self-signed certificate: connection refused (fixture unavailable)");
	}
	// The operator must see why: the client alone gets the alert.
	ok(log_open && untrusted_ready && wait_for_log_match(proxysql_log, "X509 client SSL certificate verify error"),
		"The refusal is logged in proxysql.log");

	ok(connects(cl, no_cert, no_cert), "After the refusal: a client without a certificate still connects");

	return exit_status();
}
