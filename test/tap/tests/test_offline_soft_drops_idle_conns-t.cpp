/**
 * @file test_offline_soft_drops_idle_conns-t.cpp
 * @brief Setting a server OFFLINE_SOFT closes its idle pooled connections as soon as
 *        `LOAD ... SERVERS TO RUNTIME` returns, for MySQL and PostgreSQL (#6792).
 *
 * Before #6792 they stayed open until the next idle-connection pass, which each worker thread runs
 * every `mysql-ping_interval_server_msec` / `pgsql-ping_interval_server_msec` (10 s by default). The
 * test leaves those intervals at their defaults, so a check passing within CLOSE_DEADLINE_MS shows
 * the connections were closed by the status change and not by that pass.
 *
 * Reading stats_mysql_connection_pool / stats_pgsql_connection_pool closes the idle connections of
 * every server that is not ONLINE (SQL3_Connection_Pool()), and so does
 * stats_*_free_connections. Between the status change and the check, the test reads only
 * Server_Connections_connected from stats_*_global: it counts open backend connections and reading
 * it closes nothing.
 *
 * For each protocol, on the default hostgroup of the test user:
 *   1. Fill the pool with idle connections (NCONNS concurrent transactions, then commit).
 *   2. Hold one more connection in use, inside an open transaction.
 *   3. Set every server of the hostgroup OFFLINE_SOFT and load the servers to runtime.
 *   4. The idle connections must be closed within CLOSE_DEADLINE_MS; the one in use must not be.
 *   5. The open transaction keeps working and commits; its connection is then closed too.
 *   6. Back to ONLINE: new queries work. The pool is emptied again before the test exits.
 *
 * Only the `status` of the servers in that hostgroup is changed, and only in memory and runtime.
 * Nothing is saved to or loaded from disk, and no server is removed.
 */

#include <chrono>
#include <memory>
#include <string>
#include <vector>
#include <unistd.h>

#include "libpq-fe.h"
#include "mysql.h"

#include "command_line.h"
#include "tap.h"
#include "utils.h"

using std::string;
using std::vector;

CommandLine cl;

static constexpr int NCONNS = 4;            // below free_connections_pct (10%) of every legacy server's max_connections
// With the fix the connections are closed before LOAD returns. Kept short so that an idle pass of
// one of the worker threads (each runs one per ping interval) rarely lands inside the window.
static constexpr int CLOSE_DEADLINE_MS = 200;
static constexpr int FREE_DEADLINE_MS = 1000;
static constexpr int MIN_PING_INTERVAL_MS = 5000;

static MYSQL* admin = nullptr;

static bool admin_exec(const string& q) {
	if (mysql_query(admin, q.c_str())) {
		diag("admin query failed: '%s' : %s", q.c_str(), mysql_error(admin));
		return false;
	}
	MYSQL_RES* r = mysql_store_result(admin);
	if (r) mysql_free_result(r);
	return true;
}

static long admin_long(const string& q) {
	if (mysql_query(admin, q.c_str())) {
		diag("admin query failed: '%s' : %s", q.c_str(), mysql_error(admin));
		return -1;
	}
	MYSQL_RES* r = mysql_store_result(admin);
	long v = -1;
	if (r) {
		MYSQL_ROW row = mysql_fetch_row(r);
		if (row && row[0]) v = atol(row[0]);
		mysql_free_result(r);
	}
	return v;
}

static long ms_since(std::chrono::steady_clock::time_point t0) {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
}

// A frontend client of one protocol. The queries never start with SELECT for MySQL, so the legacy
// read/write-split rules (^SELECT to the reader hostgroup) leave them in the default hostgroup.
struct Client {
	virtual ~Client() {}
	virtual bool ok() const = 0;
	virtual bool exec(const char* q) = 0;
};

struct MyClient : Client {
	MYSQL* c = nullptr;
	MyClient() {
		c = mysql_init(nullptr);
		if (!mysql_real_connect(c, cl.host, cl.username, cl.password, nullptr, cl.port, nullptr, 0)) {
			diag("mysql connect failed: %s", mysql_error(c));
			mysql_close(c);
			c = nullptr;
		}
	}
	~MyClient() override { if (c) mysql_close(c); }
	bool ok() const override { return c != nullptr; }
	bool exec(const char* q) override {
		if (mysql_query(c, q)) { diag("mysql query failed: '%s' : %s", q, mysql_error(c)); return false; }
		MYSQL_RES* r = mysql_store_result(c);
		if (r) mysql_free_result(r);
		return true;
	}
};

struct PgClient : Client {
	PGconn* c = nullptr;
	PgClient() {
		const string dsn = string("host=") + cl.pgsql_host + " port=" + std::to_string(cl.pgsql_port)
			+ " user=" + cl.pgsql_username + " password=" + cl.pgsql_password + " sslmode=disable";
		c = PQconnectdb(dsn.c_str());
		if (PQstatus(c) != CONNECTION_OK) {
			diag("pgsql connect failed: %s", PQerrorMessage(c));
			PQfinish(c);
			c = nullptr;
		}
	}
	~PgClient() override { if (c) PQfinish(c); }
	bool ok() const override { return c != nullptr; }
	bool exec(const char* q) override {
		PGresult* r = PQexec(c, q);
		const bool good = PQresultStatus(r) == PGRES_COMMAND_OK || PQresultStatus(r) == PGRES_TUPLES_OK;
		if (!good) diag("pgsql query failed: '%s' : %s", q, PQerrorMessage(c));
		PQclear(r);
		return good;
	}
};

struct Proto {
	const char* name;     // "mysql" / "pgsql": prefix of the admin tables and commands
	const char* user;
	const char* query;    // a query that needs a backend connection and stays in the default hostgroup
	std::unique_ptr<Client> (*connect)();
};

static long pool_sum(const Proto& p, int hg, const char* col) {
	return admin_long(string("SELECT COALESCE(SUM(") + col + "),0) FROM stats_" + p.name
		+ "_connection_pool WHERE hostgroup=" + std::to_string(hg));
}

// Open backend connections of the protocol, all hostgroups. Reading it closes nothing.
static long connected(const Proto& p) {
	return admin_long(string("SELECT Variable_Value FROM stats_") + p.name
		+ "_global WHERE Variable_Name='Server_Connections_connected'");
}

// Polls until `cond` holds or `timeout_ms` passes; returns the elapsed ms, or -1 on timeout.
template <typename F>
static long wait_for(F cond, long timeout_ms) {
	const auto t0 = std::chrono::steady_clock::now();
	for (;;) {
		if (cond()) return ms_since(t0);
		if (ms_since(t0) >= timeout_ms) return -1;
		usleep(20000);
	}
}

static bool set_status(const Proto& p, int hg, const char* status) {
	const string up = string(p.name) == "mysql" ? "MYSQL" : "PGSQL";
	return admin_exec(string("UPDATE ") + p.name + "_servers SET status='" + status + "' WHERE hostgroup_id=" + std::to_string(hg))
		&& admin_exec("LOAD " + up + " SERVERS TO RUNTIME");
}

static constexpr int CHECKS_PER_PROTO = 10;

static void run(const Proto& p) {
	diag("=== %s ===", p.name);
	const int hg = admin_long(string("SELECT default_hostgroup FROM runtime_") + p.name
		+ "_users WHERE frontend=1 AND username='" + p.user + "'");
	const long servers = admin_long(string("SELECT COUNT(*) FROM runtime_") + p.name + "_servers WHERE hostgroup_id=" + std::to_string(hg));
	const long not_online = admin_long(string("SELECT COUNT(*) FROM runtime_") + p.name
		+ "_servers WHERE status<>'ONLINE' AND hostgroup_id=" + std::to_string(hg));
	const long ping = admin_long(string("SELECT variable_value FROM runtime_global_variables WHERE variable_name='")
		+ p.name + "-ping_interval_server_msec'");
	diag("%s: user '%s', hostgroup %d, %ld servers, ping interval %ld ms", p.name, p.user, hg, servers, ping);

	ok(hg >= 0 && servers > 0 && not_online == 0 && ping >= MIN_PING_INTERVAL_MS,
		"%s: preconditions: hostgroup %d has %ld servers, all ONLINE (%ld not), ping interval %ld ms >= %d ms",
		p.name, hg, servers, not_online, ping, MIN_PING_INTERVAL_MS);
	if (hg < 0 || servers <= 0 || not_online != 0) {
		skip(CHECKS_PER_PROTO - 1, "%s: preconditions not met", p.name);
		return;
	}

	// 1. Idle connections: NCONNS transactions open at once need NCONNS backend connections; they
	// all go back to the free pool on COMMIT.
	{
		vector<std::unique_ptr<Client>> cs;
		bool good = true;
		for (int i = 0; i < NCONNS && good; i++) {
			cs.push_back(p.connect());
			good = cs.back()->ok() && cs.back()->exec("BEGIN") && cs.back()->exec(p.query);
		}
		for (auto& c : cs) good = good && c->exec("COMMIT");
		const long waited = wait_for([&] { return pool_sum(p, hg, "ConnFree") >= NCONNS && pool_sum(p, hg, "ConnUsed") == 0; }, 5000);
		ok(good && waited >= 0, "%s: %d idle connections in the pool (ConnFree=%ld, ConnUsed=%ld)",
			p.name, NCONNS, pool_sum(p, hg, "ConnFree"), pool_sum(p, hg, "ConnUsed"));
	}

	// 2. One connection in use, inside an open transaction.
	std::unique_ptr<Client> holder = p.connect();
	const bool held = holder->ok() && holder->exec("BEGIN") && holder->exec(p.query);
	ok(held && wait_for([&] { return pool_sum(p, hg, "ConnUsed") == 1; }, 2000) >= 0,
		"%s: one connection in use inside a transaction (ConnUsed=%ld)", p.name, pool_sum(p, hg, "ConnUsed"));

	// 3-4. OFFLINE_SOFT closes the idle connections at once. Until the check below, nothing reads the
	// connection pool stats: that read would close them itself (see the file comment).
	const long free_before = pool_sum(p, hg, "ConnFree");
	const long open_before = connected(p);
	const bool offline = set_status(p, hg, "OFFLINE_SOFT");
	long open_after = open_before;
	const long took = wait_for([&] { open_after = connected(p); return open_after <= open_before - free_before; }, CLOSE_DEADLINE_MS);
	ok(offline && free_before > 0 && took >= 0,
		"%s: OFFLINE_SOFT closed the %ld idle connections within %d ms (took %ld ms; backend connections %ld -> %ld)",
		p.name, free_before, CLOSE_DEADLINE_MS, took, open_before, open_after);
	ok(pool_sum(p, hg, "ConnUsed") == 1 && pool_sum(p, hg, "ConnFree") == 0,
		"%s: the connection in use is still open (ConnUsed=%ld, ConnFree=%ld)",
		p.name, pool_sum(p, hg, "ConnUsed"), pool_sum(p, hg, "ConnFree"));

	// 5. The open transaction keeps working until its session releases the connection.
	ok(held && holder->exec(p.query), "%s: the open transaction still runs queries on the OFFLINE_SOFT server", p.name);
	ok(held && holder->exec("COMMIT"), "%s: the open transaction commits", p.name);
	const long released = wait_for([&] { return pool_sum(p, hg, "ConnUsed") + pool_sum(p, hg, "ConnFree") == 0; }, FREE_DEADLINE_MS);
	ok(released >= 0, "%s: the released connection is closed, not pooled (ConnUsed=%ld, ConnFree=%ld)",
		p.name, pool_sum(p, hg, "ConnUsed"), pool_sum(p, hg, "ConnFree"));
	holder.reset();

	// 6. Back ONLINE.
	const bool online = set_status(p, hg, "ONLINE");
	std::unique_ptr<Client> c = p.connect();
	ok(online && c->ok() && c->exec(p.query), "%s: back ONLINE, new queries work", p.name);
	c.reset();

	// Final cleanup: leave the pool empty, the way the status change itself now does it.
	const bool drained = set_status(p, hg, "OFFLINE_SOFT")
		&& wait_for([&] { return pool_sum(p, hg, "ConnUsed") + pool_sum(p, hg, "ConnFree") == 0; }, 5000) >= 0;
	const bool restored = set_status(p, hg, "ONLINE");
	ok(drained && restored, "%s: cleanup: pool emptied and servers back ONLINE", p.name);
}

int main(int, char**) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(2 * CHECKS_PER_PROTO);

	admin = mysql_init(nullptr);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, nullptr, cl.admin_port, nullptr, 0)) {
		diag("admin connect failed: %s", mysql_error(admin));
		return exit_status();
	}

	const Proto protos[] = {
		{ "mysql", cl.username, "DO 1", [] { return std::unique_ptr<Client>(new MyClient()); } },
		{ "pgsql", cl.pgsql_username, "SELECT 1", [] { return std::unique_ptr<Client>(new PgClient()); } },
	};
	for (const auto& p : protos) run(p);

	mysql_close(admin);
	return exit_status();
}
