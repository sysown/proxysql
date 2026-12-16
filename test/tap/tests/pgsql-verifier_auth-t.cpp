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
#include "libpq-fe.h"
#include "command_line.h"
#include "tap.h"
#include "utils.h"
#include "pgsql_utils.h"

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
	plan(19);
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

	// (10) SCRAM-SHA-256-PLUS (channel binding) for clients on TLS. ProxySQL offers it next to plain
	// SCRAM on every TLS connection, as PostgreSQL does, and checks the binding against its own
	// certificate. Every case below is on TLS, so client TLS is turned on explicitly.
	{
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
		// direct backend, matched by host and port), so T5's backend login happens there and not
		// wherever the infra's hostgroups or query rules would send it.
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
		for (const char* native : { "true", "false" }) {
			if (!pg_set_admin_var(admin.get(), "pgsql-use_native_backend_protocol", native))
				BAIL_OUT("could not set pgsql-use_native_backend_protocol=%s", native);
			long long left = pg_pool_drain(admin.get(), CB_HG);
			auto c = tlsConn("cb_scram", P, "require");
			std::string who = (c && PQstatus(c.get()) == CONNECTION_OK) ? pg_scalar(c.get(), "SELECT current_user") : "";
			ok(left == 0 && who == "cb_scram",
			   "PLUS login reaches PostgreSQL on a fresh backend connection, native=%s (drain left=%lld, current_user='%s', err='%s')",
			   native, left, who.c_str(), c ? PQerrorMessage(c.get()) : "(null)");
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
		// The proxy is still serving after the failed logins (T3, T6).
		{
			auto c = frontendConn("cb_scram", P);
			std::string one = c ? pg_scalar(c.get(), "SELECT 1") : "";
			ok(one == "1", "proxy still serves after the failed PLUS and mock logins (SELECT 1 -> '%s')", one.c_str());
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
