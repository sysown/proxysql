/**
 * @file pgsql-verifier_auth-t.cpp
 * @brief Integration test: PostgreSQL frontend auth from stored verifier/md5 secrets +
 *        anti-enumeration.
 *
 * Drives a real libpq client through ProxySQL. Verifiers/hashes are generated at runtime
 * with PQencryptPasswordConn (nothing hardcoded). Mostly FRONTEND auth (connect
 * succeeds/fails); the SCRAM-SHA-256-PLUS block (10) also runs queries to show the proxy
 * still serves and that a PLUS login reaches PostgreSQL. Only LOAD ... TO RUNTIME is used
 * (never SAVE ... TO DISK), and runtime state is restored at the end.
 */
#include <string>
#include <sstream>
#include <memory>
#include <fstream>
#include <openssl/evp.h>
#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"
#include "pgsql_raw_client.h"
#include "pgsql_native_tier.h"

CommandLine cl;

static PGConnPtr frontendConn(const char* user, const char* pass) {
	return pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, user, pass).dbname(cl.pgsql_username).sslmode("disable"));
}
// TLS connection with libpq's channel_binding set to `cb` (require / prefer / disable).
static PGConnPtr tlsConn(const char* user, const char* pass, const char* cb) {
	return pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, user, pass).dbname(cl.pgsql_username)
		.sslmode("require").extra(std::string("channel_binding=") + cb));
}
// The client-visible login failure must be ProxySQL's generic denial, the one a wrong
// password gets, so an unknown or too-weak user cannot be told apart.
static bool deniedLikeWrongPassword(PGconn* c, const char* user) {
	if (c == nullptr || PQstatus(c) == CONNECTION_OK) return false;
	const std::string e = PQerrorMessage(c);
	const std::string prefix = std::string("ProxySQL Error: Access denied for user '") + user + "'@'";
	return e.find(prefix) != std::string::npos && e.find("(using password: YES)") != std::string::npos;
}

// Raw-protocol SCRAM attempts for what libpq never sends: a wrong channel binding and a 'y' flag.
static bool sendTyped(int sock, SSL* tls, char type, const std::string& payload) {
	std::vector<uint8_t> m{ (uint8_t)type };
	put_uint32(m, payload.size() + 4);
	m.insert(m.end(), payload.begin(), payload.end());
	return send_exact(sock, m.data(), m.size(), tls);
}
static std::string b64(const std::string& in) {
	std::string out(4 * ((in.size() + 2) / 3) + 1, '\0');
	int n = EVP_EncodeBlock((unsigned char*)&out[0], (const unsigned char*)in.data(), in.size());
	out.resize(n);
	return out;
}
// Over TLS: sends SASLInitialResponse(mech, client_first). When the server answers with its
// server-first and `bad_final` is set, answers with a client-final whose c= binds to a different
// certificate (32 zero bytes) and a dummy proof. Returns the first ErrorResponse's SQLSTATE and
// message, or false when none came.
static bool rawScram(const char* user, const char* mech, const std::string& client_first, bool bad_final,
                     std::string& sqlstate, std::string& message) {
	int sock = create_raw_connection(cl.pgsql_host, cl.pgsql_port);
	if (sock < 0) return false;
	SSL_CTX* ctx = nullptr;
	SSL* tls = raw_tls_connect(sock, &ctx);
	bool got_error = false;
	if (tls) {
		const std::vector<uint8_t> sp = startup_packet(196608, user, cl.pgsql_username);
		bool sent = send_exact(sock, sp.data(), sp.size(), tls);
		char type = 0;
		std::vector<uint8_t> body;
		while (sent && read_message(sock, type, body, tls)) {
			if (type == 'E') {
				sqlstate = error_field(body, 'C');
				message = error_field(body, 'M');
				got_error = true;
				break;
			}
			if (type != 'R' || body.size() < 4) break;
			const uint32_t auth = get_uint32(body, 0);
			if (auth == 10) {  // AuthenticationSASL: answer with the chosen mechanism
				std::string p = std::string(mech) + '\0';
				std::vector<uint8_t> len;
				put_uint32(len, client_first.size());
				p.append(len.begin(), len.end());
				p += client_first;
				sent = sendTyped(sock, tls, 'p', p);
			} else if (auth == 11 && bad_final) {  // server-first: reply with a mismatching binding
				const std::string sf(body.begin() + 4, body.end());
				const size_t r = sf.find("r="), end = sf.find(',', r);
				const std::string nonce = (r == std::string::npos) ? "" : sf.substr(r + 2, end - r - 2);
				const std::string other_cert = std::string("p=tls-server-end-point,,") + std::string(32, '\0');
				sent = sendTyped(sock, tls, 'p',
					"c=" + b64(other_cert) + ",r=" + nonce + ",p=" + b64(std::string(32, '\0')));
			} else {
				break;
			}
		}
		SSL_free(tls);
		SSL_CTX_free(ctx);
	}
	close(sock);
	return got_error;
}
static bool addUser(PGconn* a, const char* user, const char* secret) {
	std::stringstream q;
	q << "INSERT INTO pgsql_users (username,password,active,default_hostgroup) VALUES ('"
	  << user << "','" << secret << "',1,0)";
	// BAIL_OUT on setup failure: a swallowed INSERT/LOAD would make a later auth assertion fail for the
	// wrong reason and stop the test being diagnostic.
	if (!pg_exec_ok(a, q.str()) || !pg_exec_ok(a, "LOAD PGSQL USERS TO RUNTIME"))
		BAIL_OUT("addUser('%s') failed", user);
	return true;
}
static void delUser(PGconn* a, const char* user) {
	std::stringstream q; q << "DELETE FROM pgsql_users WHERE username='" << user << "'";
	if (!pg_exec_ok(a, q.str()) || !pg_exec_ok(a, "LOAD PGSQL USERS TO RUNTIME"))
		BAIL_OUT("delUser('%s') failed", user);
}
static void setFloor(PGconn* a, const char* v) { // 1=cleartext,2=md5,3=scram
	if (!pg_set_admin_var(a, "pgsql-authentication_method", v))
		BAIL_OUT("setFloor('%s') failed", v);
}
// Mask the echoed username in a denial error so only the invariant template remains. The
// client-visible error is "…Access denied for user '<name>'@'<ip>' (using password: YES)"; <name> is
// the username the client sent, so it legitimately varies. The anti-enumeration property is that
// everything ELSE is identical whether or not the user exists — so we compare with <name> masked out.
static std::string maskUser(std::string s) {
	const std::string a = "for user '";
	size_t i = s.find(a);
	if (i != std::string::npos) {
		size_t j = s.find("'@", i + a.size());
		if (j != std::string::npos) s.replace(i + a.size(), j - (i + a.size()), "*");
	}
	return s;
}

int main(int, char**) {
	plan(21);
	if (cl.getEnv()) return exit_status();

	auto admin = pg_connect(pg_admin_opts(cl));
	if (!admin || PQstatus(admin.get()) != CONNECTION_OK) BAIL_OUT("no admin connection");

	// Suite isolation: remember the floor we started with and restore exactly that at the end
	// (the suite default is not guaranteed to be 3).
	std::string orig_floor;
	orig_floor = pg_scalar(admin.get(),
		"SELECT variable_value FROM runtime_global_variables WHERE variable_name='pgsql-authentication_method'");
	if (orig_floor.empty()) BAIL_OUT("could not read original pgsql-authentication_method (empty)");

	const char* P = "verifierpass123";

	// Generate a SCRAM verifier and an md5 hash for the same password (computed locally by libpq).
	char* scram = PQencryptPasswordConn(admin.get(), P, "scram_user", "scram-sha-256");
	char* md5   = PQencryptPasswordConn(admin.get(), P, "md5_user",   "md5");
	ok(scram && strncmp(scram, "SCRAM-SHA-256$", 14) == 0, "generated SCRAM verifier: %s", scram ? scram : "(null)");
	ok(md5 && strncmp(md5, "md5", 3) == 0, "generated md5 hash: %s", md5 ? md5 : "(null)");

	// (1) SCRAM-verifier user authenticates via SCRAM (default floor = scram-sha-256).
	if (scram) addUser(admin.get(), "scram_user", scram);
	{
		auto c = frontendConn("scram_user", P);
		ok(c && PQstatus(c.get()) == CONNECTION_OK, "verifier-stored user authenticates via SCRAM");
	}
	// (2) Wrong password rejected. Capture the client-visible failure as the anti-enumeration baseline:
	// the unknown-user and too-weak-secret rejections below (all under the SCRAM floor) must match this
	// error's template (identical except the echoed username), so a client can't tell "wrong password" /
	// "no such user" / "secret too weak" apart.
	std::string deniedBaseline;
	{
		auto c = frontendConn("scram_user", "totally-wrong");
		deniedBaseline = (c ? PQerrorMessage(c.get()) : "");
		ok(c && PQstatus(c.get()) != CONNECTION_OK, "verifier-stored user rejects wrong password");
	}
	// (3) A SCRAM verifier is NOT downgraded under a lower floor: with the floor at cleartext the
	// verifier-stored user is still challenged with SCRAM (the floor is a minimum, not a cap).
	setFloor(admin.get(), "1"); // cleartext
	{
		auto c = frontendConn("scram_user", P);
		ok(c && PQstatus(c.get()) == CONNECTION_OK, "verifier-stored user uses SCRAM even under a cleartext floor (no downgrade)");
	}
	setFloor(admin.get(), orig_floor.c_str()); // restore original floor (needed so the anti-enumeration
	                                            // baseline below stays comparable to the floor it was captured under)
	delUser(admin.get(), "scram_user");

	// (4) Anti-enumeration: an unknown user must fail with the SAME client-visible error TEMPLATE as a
	// wrong password. The error echoes the client-supplied username (which legitimately differs), so we
	// compare with that username masked out — everything else must be byte-identical.
	{
		auto c = frontendConn("user_does_not_exist_xyz", P);
		std::string e = (c ? PQerrorMessage(c.get()) : "");
		ok(c && PQstatus(c.get()) != CONNECTION_OK && maskUser(e) == maskUser(deniedBaseline),
		   "unknown user fails identically to a wrong password (no enumeration leak): got '%s' vs baseline '%s'",
		   maskUser(e).c_str(), maskUser(deniedBaseline).c_str());
	}

	// (5) md5-hash user under an md5 floor authenticates via md5.
	setFloor(admin.get(), "2"); // md5
	if (md5) addUser(admin.get(), "md5_user", md5);
	{
		auto c = frontendConn("md5_user", P);
		ok(c && PQstatus(c.get()) == CONNECTION_OK, "md5-hash-stored user authenticates via md5");
	}
	// (6) Same md5 user under a SCRAM floor is REJECTED even with the correct password: an md5 secret
	// cannot satisfy a SCRAM challenge and the floor forbids downgrading to md5, so the connect fails
	// generically (the B-floor reject -> anti-enumeration mock-fail path).
	setFloor(admin.get(), "3"); // raise floor to scram-sha-256
	// Re-capture the wrong-password baseline UNDER FLOOR 3. deniedBaseline was taken at the top
	// while the floor was still orig_floor, and this file states above that orig_floor is not
	// guaranteed to be 3. Comparing errors produced under two different floors would fail this
	// assertion for a configuration reason rather than an enumeration leak, so the comparison
	// below uses a baseline captured under the same floor it is judging.
	// scram_user was deleted at the (4) block above, so it must be re-loaded first: connecting as
	// a NON-EXISTENT user would capture the unknown-user error, not the wrong-password error this
	// baseline is supposed to represent. The two are deliberately identical today (that is what (4)
	// asserts), so the mistake would not fail anything -- it would just stop this assertion from
	// testing what it claims.
	std::string deniedBaselineFloor3;
	if (scram) addUser(admin.get(), "scram_user", scram);
	{
		auto c = frontendConn("scram_user", "totally-wrong");
		deniedBaselineFloor3 = (c ? PQerrorMessage(c.get()) : "");
	}
	delUser(admin.get(), "scram_user");
	{
		auto c = frontendConn("md5_user", P); // correct password, but the md5 secret is below the SCRAM floor
		std::string e = (c ? PQerrorMessage(c.get()) : "");
		ok(c && PQstatus(c.get()) != CONNECTION_OK && maskUser(e) == maskUser(deniedBaselineFloor3),
		   "md5 secret under SCRAM floor rejected identically to a wrong password (no enumeration leak): got '%s' vs baseline '%s'",
		   maskUser(e).c_str(), maskUser(deniedBaselineFloor3).c_str());
	}
	delUser(admin.get(), "md5_user");

	// (7) A plaintext-stored credential authenticates under a SCRAM floor: ProxySQL derives the SCRAM
	// exchange from the stored plaintext on the fly (plaintext follows the floor's method).
	addUser(admin.get(), "plain_user", P); // store the literal password (no md5/SCRAM prefix)
	{
		auto c = frontendConn("plain_user", P);
		ok(c && PQstatus(c.get()) == CONNECTION_OK, "plaintext-stored user authenticates via SCRAM under a SCRAM floor");
	}
	delUser(admin.get(), "plain_user");

	// (8) SCRAM-SHA-256-PLUS (=4) stays unselectable (channel binding out of scope).
	setFloor(admin.get(), "4");
	{
		// proxysql clamps out-of-range values (4 = SCRAM-SHA-256-PLUS) at LOAD TO RUNTIME, keeping the
		// prior value (3). Read the effective runtime value and confirm it did not stick at 4.
		PGresult* r = PQexec(admin.get(),
			"SELECT variable_value FROM runtime_global_variables WHERE variable_name='pgsql-authentication_method'");
		std::string v;
		if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0)
			v = PQgetvalue(r, 0, 0);
		PQclear(r);
		ok(!v.empty() && v != "4",
		   "SCRAM-SHA-256-PLUS (4) not selectable; runtime value clamped to 1..3 (got '%s')", v.c_str());
	}
	setFloor(admin.get(), orig_floor.c_str()); // restore original floor

	// (9) Load-time validation: a malformed SCRAM verifier is rejected at LOAD (not silently stored
	// as plaintext) — so it must NOT appear in the runtime user set. addUser() BAIL_OUTs if the admin
	// INSERT/LOAD themselves fail, so the count-0 assertion below cannot pass vacuously.
	addUser(admin.get(), "bad_verifier_user", "SCRAM-SHA-256$notavalidverifier");
	{
		PGresult* r = PQexec(admin.get(),
			"SELECT count(*) FROM runtime_pgsql_users WHERE username='bad_verifier_user'");
		std::string cnt = (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0) ? PQgetvalue(r, 0, 0) : "?";
		PQclear(r);
		ok(cnt == "0", "malformed SCRAM verifier rejected at load (runtime count=%s, want 0)", cnt.c_str());
	}
	pg_exec_ok(admin.get(), "DELETE FROM pgsql_users WHERE username='bad_verifier_user'");
	pg_exec_ok(admin.get(), "LOAD PGSQL USERS TO RUNTIME");

	// (10) SCRAM-SHA-256-PLUS (channel binding) for clients on TLS (#6889). ProxySQL offers it next to plain
	// SCRAM on every TLS connection, as PostgreSQL does, and checks the binding against its own
	// certificate. Every case below is on TLS, so client TLS is turned on explicitly.
	// The PLUS offer and pgsql-use_native_backend_protocol are both v3.1-only: the variable marks the tier.
	if (!pgsql_native_supported(admin.get())) {
		skip(10, "SCRAM-SHA-256-PLUS needs the v3.1 tier");
	} else {
		if (!pg_set_admin_var(admin.get(), "pgsql-have_ssl", "true")) BAIL_OUT("could not enable pgsql-have_ssl");
		auto be = pg_connect_checked(pg_server_opts(cl).dbname("postgres").sslmode("disable"));
		if (!be) BAIL_OUT("no direct backend connection");
		// Store the backend's exact verifier, so the backend login can reuse the client's keys.
		if (!pg_exec_ok(be.get(), "SET password_encryption TO 'scram-sha-256'") ||
		    !pg_exec_ok(be.get(), "DROP ROLE IF EXISTS cb_scram") ||
		    !pg_exec_ok(be.get(), std::string("CREATE ROLE cb_scram LOGIN PASSWORD '") + P + "'"))
			BAIL_OUT("could not create backend role cb_scram");
		const std::string V = pg_scalar(be.get(), "SELECT rolpassword FROM pg_authid WHERE rolname='cb_scram'");
		if (V.rfind("SCRAM-SHA-256$", 0) != 0) BAIL_OUT("cb_scram is not stored as a SCRAM verifier: '%s'", V.c_str());

		// cb_scram gets its own hostgroup holding only the server the role was created on (the
		// direct backend, matched by host and port), and the infra's query rules are deactivated, so
		// T5's backend login and SELECT current_user run there, cb_scram's default hostgroup, and not
		// wherever the infra's hostgroups or query rules would send them.
		const int CB_HG = 9271;
		if (pg_scalar(admin.get(), "SELECT COUNT(*) FROM runtime_pgsql_servers WHERE hostgroup_id=" + std::to_string(CB_HG)) != "0")
			BAIL_OUT("hostgroup %d is already in use", CB_HG);
		const std::string copy_row = "INSERT INTO pgsql_servers (hostgroup_id,hostname,port,use_ssl) SELECT " +
			std::to_string(CB_HG) + ",hostname,port,use_ssl FROM pgsql_servers WHERE hostname='" +
			cl.pgsql_server_host + "' AND port=" + std::to_string(cl.pgsql_server_port) + " LIMIT 1";
		if (!pg_exec_ok(admin.get(), copy_row) || !pg_exec_ok(admin.get(), "LOAD PGSQL SERVERS TO RUNTIME") ||
		    pg_scalar(admin.get(), "SELECT COUNT(*) FROM runtime_pgsql_servers WHERE hostgroup_id=" + std::to_string(CB_HG)) != "1")
			BAIL_OUT("could not copy the %s:%d row to hostgroup %d", cl.pgsql_server_host, cl.pgsql_server_port, CB_HG);
		if (!pg_store_user(admin.get(), "cb_scram", V, CB_HG)) BAIL_OUT("pg_store_user('cb_scram') failed");
		if (!pg_exec_ok(admin.get(), "UPDATE pgsql_query_rules SET active=0")
		    || !pg_exec_ok(admin.get(), "LOAD PGSQL QUERY RULES TO RUNTIME"))
			BAIL_OUT("could not deactivate the PgSQL query rules");
		setFloor(admin.get(), "3");

		// T1: a client that requires channel binding logs in. Fails if PLUS is not offered, or if
		// ProxySQL hashes a different certificate than the one libpq saw.
		{
			auto c = tlsConn("cb_scram", P, "require");
			ok(c && PQstatus(c.get()) == CONNECTION_OK,
			   "channel_binding=require logs in over TLS (err='%s')", c ? PQerrorMessage(c.get()) : "(null)");
		}
		// T2: a client that refuses channel binding still gets plain SCRAM while PLUS is offered.
		{
			auto c = tlsConn("cb_scram", P, "disable");
			ok(c && PQstatus(c.get()) == CONNECTION_OK,
			   "channel_binding=disable logs in over TLS with plain SCRAM (err='%s')", c ? PQerrorMessage(c.get()) : "(null)");
		}
		// T3: an unknown user requiring channel binding fails exactly like a wrong password.
		{
			auto c = tlsConn("cb_nouser", P, "require");
			ok(deniedLikeWrongPassword(c.get(), "cb_nouser"),
			   "unknown user with channel_binding=require gets the generic denial (err='%s')", c ? PQerrorMessage(c.get()) : "(null)");
		}
		// T4: under a cleartext floor a SCRAM-verifier user is still challenged with SCRAM, so PLUS
		// must still be offered. Fails if the offer depends on the floor instead of the method.
		setFloor(admin.get(), "1");
		{
			auto c = tlsConn("cb_scram", P, "require");
			ok(c && PQstatus(c.get()) == CONNECTION_OK,
			   "channel_binding=require logs in under a cleartext floor (err='%s')", c ? PQerrorMessage(c.get()) : "(null)");
		}
		setFloor(admin.get(), "3");
		// T5: after a PLUS login, a NEW backend connection authenticates with the keys taken from the
		// client's proof. The native and libpq backend paths pass those keys differently, so both run.
		// Drain after each switch: pooled connections keep the mode they were opened with.
		for (const bool on : { true, false }) {
			const char* const native = on ? "true" : "false";
			if (!pg_set_native_mode(admin.get(), on))
				BAIL_OUT("could not set pgsql-use_native_backend_protocol=%s", native);
			long long left = pg_pool_drain(admin.get(), CB_HG);
			// ConnOK of CB_HG must grow by exactly 1: the login opened a new backend connection there.
			const long long opened_before = pg_pool_sum(admin.get(), CB_HG, "ConnOK");
			auto c = tlsConn("cb_scram", P, "require");
			std::string who = (c && PQstatus(c.get()) == CONNECTION_OK) ? pg_scalar(c.get(), "SELECT current_user") : "";
			const long long opened = pg_pool_sum(admin.get(), CB_HG, "ConnOK") - opened_before;
			ok(left == 0 && who == "cb_scram" && opened == 1,
			   "PLUS login reaches PostgreSQL on a fresh backend connection, native=%s (drain left=%lld, current_user='%s', new connections=%lld, err='%s')",
			   native, left, who.c_str(), opened, c ? PQerrorMessage(c.get()) : "(null)");
		}
		// T6: an md5-stored user under a SCRAM floor, over TLS, takes the anti-enumeration mock path
		// and must fail exactly like a wrong password, not early with a different error.
		{
			char* md5s = PQencryptPasswordConn(admin.get(), P, "cb_md5", "md5");
			if (!md5s || !pg_store_user(admin.get(), "cb_md5", md5s)) BAIL_OUT("could not store cb_md5");
			PQfreemem(md5s);
			auto c = tlsConn("cb_md5", P, "prefer");
			ok(deniedLikeWrongPassword(c.get(), "cb_md5"),
			   "md5 secret under a SCRAM floor over TLS gets the generic denial (err='%s')", c ? PQerrorMessage(c.get()) : "(null)");
		}
		// T7, T8: a rejected SCRAM message is logged with libscram's reason, so a binding mismatch
		// (e.g. a TLS middlebox between client and ProxySQL) is visible in proxysql.log; the client
		// still gets only the generic error. #6889
		std::fstream proxysql_log;
		if (open_file_and_seek_end(get_env("REGULAR_INFRA_DATADIR") + "/proxysql.log", proxysql_log) != EXIT_SUCCESS)
			BAIL_OUT("cannot open proxysql.log");
		// T7: PLUS with a binding to another certificate gets the wrong-password denial.
		{
			std::string code, msg;
			bool got = rawScram("cb_scram", "SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,n=,r=cbT7nonce", true, code, msg);
			bool logged = wait_for_log_match(proxysql_log, "SCRAM client-final-message rejected: SCRAM channel binding check failed");
			ok(got && code == "28P01" && msg.find("Access denied for user 'cb_scram'") != std::string::npos && logged,
			   "binding to another certificate is denied (28P01) and logged (got=%d code='%s' msg='%s' logged=%d)",
			   got, code.c_str(), msg.c_str(), logged);
		}
		// T8: flag 'y' while PLUS is offered is a downgrade and is refused at client-first.
		{
			std::string code, msg;
			bool got = rawScram("cb_scram", "SCRAM-SHA-256", "y,,n=,r=cbT8nonce", false, code, msg);
			bool logged = wait_for_log_match(proxysql_log, "SCRAM client-first-message rejected: SCRAM channel binding negotiation error");
			ok(got && code == "08P01" && logged,
			   "flag 'y' with PLUS offered is refused as a downgrade (08P01) and logged (got=%d code='%s' msg='%s' logged=%d)",
			   got, code.c_str(), msg.c_str(), logged);
		}
		// The proxy is still serving after the failed logins (T3, T6, T7, T8).
		{
			auto c = frontendConn("cb_scram", P);
			std::string one = c ? pg_scalar(c.get(), "SELECT 1") : "";
			ok(one == "1", "proxy still serves after the failed PLUS, mock and raw logins (SELECT 1 -> '%s')", one.c_str());
		}
		// Backend roles are not reset between tests; ProxySQL users and servers are reloaded.
		pg_exec_ok(be.get(), "DROP ROLE IF EXISTS cb_scram");
	}

	// Unconditional final restore: guarantee the suite-wide floor is left exactly as found,
	// regardless of the scenario sequence above.
	if (!orig_floor.empty()) setFloor(admin.get(), orig_floor.c_str());

	if (scram) PQfreemem(scram);
	if (md5) PQfreemem(md5);
	return exit_status();
}
