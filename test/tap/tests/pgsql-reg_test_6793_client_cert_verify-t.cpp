/**
 * @file pgsql-reg_test_6793_client_cert_verify-t.cpp
 * @brief Regression #6793: a PgSQL client certificate from an untrusted CA completed the TLS handshake.
 *
 * ProxySQL asked every TLS client for a certificate but accepted any certificate it got, even one
 * signed by a CA it does not trust. PostgreSQL with ssl_ca_file set ends the handshake on such a
 * certificate (alert unknown_ca). On v3.1+ ProxySQL now does the same for PgSQL clients and logs
 * the refusal. Clients that send no certificate still connect.
 *
 * The test connects with libpq over TLS: without a certificate, with one signed by ProxySQL's CA,
 * and with a self-signed one, which must be refused and logged in proxysql.log. Direct TLS takes
 * the same code path but is not driven here: libpq 16 cannot do it.
 *
 * pgsql-ssl_verify_client=false stops ProxySQL asking for a certificate, as PostgreSQL without
 * ssl_ca_file: the self-signed certificate then connects. Set back to true, it is refused again.
 */

#include <fstream>
#include <optional>
#include <string>

#include "libpq-fe.h"

#include "tap.h"
#include "command_line.h"
#include "frontend_x509_test_utils.h"
#include "pgsql_utils.h"
#include "utils.h"

using std::string;

/** A libpq conninfo value, single-quoted with ' and \ escaped: pg_conninfo() writes extra() verbatim. */
static string conninfo_quote(const string& v) {
	string q = "'";
	for (const char c : v) {
		if (c == '\'' || c == '\\') q += '\\';
		q += c;
	}
	return q + "'";
}

/** ProxySQL's PgSQL port over TLS (sslmode=require), sending cert/key (none if the file does not exist). */
static pg_conn_opts_t tls_opts(const CommandLine& cl, const string& cert, const string& key) {
	return pg_client_opts(cl).sslmode("require").connect_timeout(10)
		.extra("sslcert=" + conninfo_quote(cert) + " sslkey=" + conninfo_quote(key));
}

/** True when the connection is up, uses TLS and answers SELECT 1. */
static bool connects(const CommandLine& cl, const string& cert, const string& key) {
	PGConnPtr conn = pg_connect_checked(tls_opts(cl, cert, key), "ProxySQL over TLS");
	if (!conn) return false;
	if (PQsslInUse(conn.get()) != 1) {
		diag("connected without TLS");
		return false;
	}
	return pg_scalar(conn.get(), "SELECT 1") == "1";
}

/** True when the TLS connection is refused; the status and the client's error are logged with diag(). */
static bool refused(const CommandLine& cl, const string& cert, const string& key) {
	PGConnPtr conn = pg_connect(tls_opts(cl, cert, key));
	diag("untrusted certificate: status %d, error: %s", (int)PQstatus(conn.get()), PQerrorMessage(conn.get()));
	return PQstatus(conn.get()) != CONNECTION_OK;
}

int main() {
	CommandLine cl;

	const char* const datadir_env = getenv("REGULAR_INFRA_DATADIR");
	if (!datadir_env || !*datadir_env) {
		BAIL_OUT("REGULAR_INFRA_DATADIR is unset; run through the isolated TAP runner, which mounts /var/lib/proxysql");
	}
	const string datadir { datadir_env };
	const string ca { datadir + "/proxysql-ca.pem" };
	const string ca_key { datadir + "/proxysql-key.pem" };
	if (!file_is_readable(ca) || !file_is_readable(ca_key)) {
		BAIL_OUT("the standard ProxySQL certificate fixture is missing in %s", datadir.c_str());
	}
	if (cl.getEnv()) {
		diag("Failed to get the required TAP connection environmental variables.");
		return EXIT_FAILURE;
	}

	plan(11);

	std::fstream proxysql_log {};
	if (open_file_and_seek_end(datadir + "/proxysql.log", proxysql_log) != EXIT_SUCCESS) {
		BAIL_OUT("cannot open %s/proxysql.log", datadir.c_str());
	}

	PGConnPtr admin = pg_create_connection(cl, ADMIN);
	if (!admin) BAIL_OUT("cannot connect to the PgSQL admin interface");
	// The refusal checks need ProxySQL to ask for a client certificate: set it, do not rely on the default.
	if (!pg_set_admin_var(admin.get(), "pgsql-ssl_verify_client", "true")) {
		BAIL_OUT("cannot set pgsql-ssl_verify_client=true");
	}

	// Created last: BAIL_OUT runs no destructor, so the directory is reset by hand before it.
	std::optional<temporary_certificate_directory> dir { std::in_place, datadir };
	client_tls_material trusted, untrusted;
	if (!dir->valid() || !create_trusted_client_certificate(*dir, ca, ca_key, trusted)
		|| !create_untrusted_client_certificate(*dir, ca, untrusted)) {
		dir.reset();
		BAIL_OUT("cannot create the test client certificates below %s", datadir.c_str());
	}

	// A path that does not exist: libpq then sends no certificate, not even one from ~/.postgresql.
	const string no_cert { dir->path() + "/no-such-client.pem" };

	ok(connects(cl, no_cert, no_cert), "No client certificate: connects over TLS");
	ok(connects(cl, trusted.cert, trusted.key), "Certificate signed by ProxySQL's CA: connects");

	skip_log_to_end(proxysql_log);
	ok(refused(cl, untrusted.cert, untrusted.key),
		"Untrusted self-signed certificate: connection refused, as PostgreSQL does");
	// The operator must see why: the client alone gets the alert.
	ok(wait_for_log_match(proxysql_log, "X509 client SSL certificate verify error"),
		"The refusal is logged in proxysql.log");

	ok(connects(cl, no_cert, no_cert), "After the refusal: a client without a certificate still connects");

	// pgsql-ssl_verify_client=false: as PostgreSQL without ssl_ca_file, no certificate is asked for.
	ok(pg_set_admin_var(admin.get(), "pgsql-ssl_verify_client", "false"), "pgsql-ssl_verify_client set to false");
	ok(connects(cl, untrusted.cert, untrusted.key),
		"pgsql-ssl_verify_client=false: the untrusted certificate is not asked for, so the client connects");
	ok(pg_set_admin_var(admin.get(), "pgsql-ssl_verify_client", "true"), "pgsql-ssl_verify_client set back to true");

	skip_log_to_end(proxysql_log);
	ok(refused(cl, untrusted.cert, untrusted.key),
		"pgsql-ssl_verify_client=true again: the untrusted certificate is refused");
	ok(wait_for_log_match(proxysql_log, "X509 client SSL certificate verify error"),
		"The second refusal is logged in proxysql.log, so it is the certificate check that refused it");

	ok(connects(cl, no_cert, no_cert), "After the second refusal: a client without a certificate still connects");

	return exit_status();
}
