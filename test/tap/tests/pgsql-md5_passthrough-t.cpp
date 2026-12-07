/**
 * @file pgsql-md5_passthrough-t.cpp
 * @brief Regression (PR #5865 review ask #4): direct md5 BACKEND pass-through.
 *
 * Proves ProxySQL authenticates to a REAL md5-auth backend without a plaintext password: for a
 * user stored ONLY as an 'md5<hex>' hash (pg_authid.rolpassword, = 'md5'||md5(password||user)),
 * ProxySQL injects that hash into libpq via the patched 'md5_secret' conninfo param
 * (PgSQL_Connection.cpp: append_conninfo_param(conninfo,"md5_secret",userinfo->password)), so the
 * backend leg completes an md5 handshake with no plaintext. A SELECT round-tripping to the backend
 * is the proof.
 *
 * This requires an md5-capable backend: the docker-pgsql16-single infra provisions role 'md5user'
 * (password_encryption='md5', plaintext 'md5user') and a pg_hba.conf 'host all md5user <cidr> md5'
 * rule above the scram-sha-256 catch-all (added for this test). The frontend leg also needs the
 * auth-method floor lowered to md5 (pgsql-authentication_method=2): an md5 secret cannot satisfy a
 * SCRAM floor (see pgsql_reconcile_auth_method in PgSQL_Protocol.cpp), so under the default floor=3
 * an md5-stored user is rejected on the FRONTEND before any backend leg. The floor is restored.
 *
 * Assertions 3-4 cover the inverse mismatch: an md5-only stored secret against a backend that
 * demands a CLEARTEXT password (infra role 'cleartextuser', pg_hba method 'password'). ProxySQL sends
 * md5_secret and NO password, so libpq reaches pg_fe_sendauth() with password == NULL; upstream
 * shares one "no password supplied" guard between AUTH_REQ_MD5 and AUTH_REQ_PASSWORD, which the
 * patch relaxed on md5_secret alone, so the cleartext branch ran strlen(NULL) and crashed the whole
 * proxy. Assertion 4 is the crash detector.
 *
 * Self-gates: if the backend does not permit md5 for md5user (e.g. an older infra without the
 * pg_hba/role additions), the whole test skips cleanly rather than failing the suite; the
 * cleartext-password pair skips independently if 'cleartextuser' is absent.
 *
 * Per project rule: only LOAD ... TO RUNTIME (never SAVE ... TO DISK); runtime state (the injected
 * pgsql_user and the auth-method floor) is restored at the end. The infra-owned 'md5user' backend
 * role is left intact.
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

// Store ONLY the md5 hash (no plaintext) in pgsql_users. DELETE-then-INSERT so a pre-existing
// runtime entry for the user cannot cause a UNIQUE conflict.
// BAIL_OUT rather than ignore failures: if the INSERT or LOAD silently fails the user is absent
// from ProxySQL, every later connect fails at the FRONTEND, and the negative assertions below pass
// for the wrong reason -- a green run that proves nothing.
static void storeUser(PGconn* admin, const char* user, const std::string& secret) {
	pg_exec_ok(admin, std::string("DELETE FROM pgsql_users WHERE username='") + user + "'");
	if (!pg_exec_ok(admin, std::string("INSERT INTO pgsql_users (username,password,active,default_hostgroup) "
	                               "VALUES ('") + user + "','" + secret + "',1,0)") ||
	    !pg_exec_ok(admin, "LOAD PGSQL USERS TO RUNTIME"))
		BAIL_OUT("could not store pgsql_users['%s'] in ProxySQL", user);
}
// Open a FRESH ProxySQL frontend connection as user/pass and return true iff `SELECT 1` returns 1 --
// which requires the BACKEND leg to authenticate (md5_secret pass-through), the property under test.
static bool select_reaches_backend(const char* user, const char* pass) {
	auto c = pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, user, pass).dbname("postgres").sslmode("disable"));
	if (!c || PQstatus(c.get()) != CONNECTION_OK) {
		diag("frontend connect failed for '%s': %s", user, c ? PQerrorMessage(c.get()) : "(null)");
		return false;
	}
	return pg_scalar(c.get(), "SELECT 1") == "1";
}

int main(int, char**) {
	plan(4);
	if (cl.getEnv()) return exit_status();

	auto admin = pg_connect(pg_admin_opts(cl).sslmode("disable"));
	if (!admin || PQstatus(admin.get()) != CONNECTION_OK) BAIL_OUT("no admin connection");
	auto be = pg_connect(pg_server_opts(cl).dbname("postgres").sslmode("disable"));
	if (!be || PQstatus(be.get()) != CONNECTION_OK) BAIL_OUT("no backend connection");

	// The infra-provisioned md5 user: plaintext == username ('md5user'), stored md5 in the backend.
	const char* U = "md5user";
	const char* P = "md5user";

	// Read the backend's stored md5 hash (what ProxySQL will store and inject as md5_secret).
	std::string M = pg_scalar(be.get(), std::string("SELECT rolpassword FROM pg_authid WHERE rolname='") + U + "'");

	// Gate: can we auth DIRECTLY to the backend with md5? If the role is missing or its rolpassword
	// isn't an md5 hash, or pg_hba forbids md5 (older infra without the #5865 additions), skip cleanly.
	bool md5_backend_ok = false;
	if (M.rfind("md5", 0) == 0) {
		auto probe = pg_connect(pg_opts(cl.pgsql_server_host, cl.pgsql_server_port, U, P).dbname("postgres").sslmode("disable"));
		md5_backend_ok = probe && PQstatus(probe.get()) == CONNECTION_OK;
	}
	if (!md5_backend_ok) {
		skip(4, "backend does not permit md5 auth for '%s' (rolpassword='%.4s', probe %s) -- "
		        "md5 pass-through not exercised; infra needs the #5865 md5user + pg_hba md5 rule",
		     U, M.empty() ? "(none)" : M.c_str(), M.rfind("md5", 0) == 0 ? "failed" : "skipped");
		return exit_status();
	}

	// Lower the FRONTEND auth-method floor to md5 (an md5 secret is below a SCRAM floor and would be
	// rejected before any backend leg). Snapshot the original FIRST and require it non-empty BEFORE any
	// mutation: if we can't read it we must not touch the floor, else a silently-skipped restore would
	// leave the global floor at MD5 and weaken auth for every subsequent legacy-g4 pgsql test.
	std::string orig_floor = pg_scalar(admin.get(), "SELECT variable_value FROM runtime_global_variables WHERE variable_name='pgsql-authentication_method'");
	if (orig_floor.empty())
		BAIL_OUT("could not read original pgsql-authentication_method -- refusing to mutate the floor");
	diag("original pgsql-authentication_method = '%s'", orig_floor.c_str());
	pg_exec_ok(admin.get(), "SET pgsql-authentication_method='2'"); // 2 = MD5
	pg_exec_ok(admin.get(), "LOAD PGSQL VARIABLES TO RUNTIME");

	// Store ONLY the md5 hash (no plaintext); a query must reach the backend via md5_secret pass-through.
	storeUser(admin.get(), U, M);
	ok(select_reaches_backend(U, P),
	   "md5-only stored user '%s': SELECT 1 reaches the backend via md5_secret pass-through (no plaintext)", U);

	// Wrong password: the FRONTEND md5 handshake must fail, so the connection is rejected.
	{
		auto c = pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, U, "wrong-pw").dbname("postgres").sslmode("disable"));
		ok(!c || PQstatus(c.get()) != CONNECTION_OK,
		   "md5-only stored user '%s': wrong password rejected at the frontend", U);
	}

	// ---------------------------------------------------------------------------------------------
	// (3)+(4) REGRESSION: md5-only stored secret vs a backend that demands a CLEARTEXT password.
	//
	// pgsql_append_conninfo_credentials() emits md5_secret='md5…' and NO password= at all, so libpq
	// reaches pg_fe_sendauth() with password == NULL. Upstream fe-auth.c shares ONE "no password
	// supplied" guard between `case AUTH_REQ_MD5:` and `case AUTH_REQ_PASSWORD:`, and
	// deps/postgresql/scram_verifier_auth.patch relaxed that guard on md5_secret alone. The CLEARTEXT
	// request therefore also proceeds with NULL, and pg_password_sendauth() does
	//     case AUTH_REQ_PASSWORD: pwd_to_send = password;   /* NULL */
	//     ... pqPacketSend(conn, 'p', pwd_to_send, strlen(pwd_to_send) + 1);
	// -> strlen(NULL) -> SIGSEGV, taking the whole ProxySQL process down (not just the query).
	//
	// The fix restricts the exception to the request it was written for:
	//     !(areq == AUTH_REQ_MD5 && conn->md5_secret && conn->md5_secret[0])
	//
	// Assertion 3 is the behavioural contract (the login must NOT succeed -- ProxySQL holds a hash
	// and genuinely cannot answer a cleartext challenge). Assertion 4 is the crash detector, and is
	// the one that goes red on the unfixed build: after a SIGSEGV there is no admin port to talk to.
	const char* PWU = "cleartextuser";
	const char* PWP = "cleartextuser";
	std::string MPW = pg_scalar(be.get(), std::string("SELECT rolpassword FROM pg_authid WHERE rolname='") + PWU + "'");
	// The stored secret alone is not enough: if the pg_hba rule for this role were absent or
	// changed, the role would fall through to the scram-sha-256 catch-all, ProxySQL could not
	// satisfy SCRAM with an md5 hash, the connect would fail anyway, and BOTH assertions below
	// would pass without ever reaching AuthenticationCleartextPassword. Ask the server which
	// method it will actually use.
	const std::string ct_method = pg_scalar(be.get(), std::string("SELECT auth_method FROM pg_hba_file_rules WHERE '") + PWU +
		"'=ANY(user_name) ORDER BY line_number LIMIT 1");
	if (MPW.rfind("md5", 0) != 0 || ct_method != "password") {
		skip(2, "infra cannot exercise a CLEARTEXT backend challenge for '%s' "
		        "(rolpassword='%.4s', pg_hba auth_method='%s'; need md5-stored + 'password') -- "
		        "add the role and the 'host all %s all password' rule in docker-pgsql-post.bash",
		     PWU, MPW.empty() ? "(none)" : MPW.c_str(),
		     ct_method.empty() ? "(no rule)" : ct_method.c_str(), PWU);
	} else {
		storeUser(admin.get(), PWU, MPW);
		{
			auto c = pg_connect(pg_opts(cl.pgsql_host, cl.pgsql_port, PWU, PWP).dbname("postgres").sslmode("disable"));
			const bool connected = c && PQstatus(c.get()) == CONNECTION_OK;
			const std::string got = connected ? pg_scalar(c.get(), "SELECT 1") : std::string("");
			diag("cleartext-backend attempt: connected=%s result='%s' err='%s'",
			     connected ? "yes" : "no", got.c_str(),
			     c ? PQerrorMessage(c.get()) : "(null)");
			ok(got != "1",
			   "md5-only stored user '%s' cannot satisfy a backend CLEARTEXT password challenge "
			   "(must fail cleanly, not authenticate)", PWU);
		}
		// Crash detector: a FRESH admin connection. If libpq segfaulted in the worker thread the
		// whole process is gone and this cannot connect.
		{
			auto probe = pg_connect(pg_admin_opts(cl).sslmode("disable"));
			const bool alive = probe && PQstatus(probe.get()) == CONNECTION_OK
			                   && pg_scalar(probe.get(), "SELECT 1") == "1";
			if (!alive)
				diag("admin port unreachable after the cleartext challenge: %s",
				     probe ? PQerrorMessage(probe.get()) : "(no conn)");
			ok(alive,
			   "ProxySQL SURVIVED md5_secret + AuthenticationCleartextPassword "
			   "(dead admin port == the strlen(NULL) crash in pg_password_sendauth)");
		}
		pg_exec_ok(admin.get(), std::string("DELETE FROM pgsql_users WHERE username='") + PWU + "'");
		pg_exec_ok(admin.get(), "LOAD PGSQL USERS TO RUNTIME");
	}

	// --- restore runtime (user + floor); leave the infra-owned backend role intact ---
	pg_exec_ok(admin.get(), std::string("DELETE FROM pgsql_users WHERE username='") + U + "'");
	pg_exec_ok(admin.get(), "LOAD PGSQL USERS TO RUNTIME");
	if (!orig_floor.empty()) {
		pg_exec_ok(admin.get(), std::string("SET pgsql-authentication_method='") + orig_floor + "'");
		pg_exec_ok(admin.get(), "LOAD PGSQL VARIABLES TO RUNTIME");
	}
	return exit_status();
}
