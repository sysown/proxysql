/**
 * @file pgsql_utils.h
 * @brief Shared libpq helpers for the PostgreSQL TAP tests.
 *
 * Every PostgreSQL TAP test needs the same handful of primitives: open a connection to the
 * ProxySQL PostgreSQL admin or client interface, run a statement and check it succeeded, read
 * a single value back, flip a `pgsql-*` admin variable. These used to be copy-pasted into each
 * `pgsql-*-t.cpp` file (see https://github.com/sysown/proxysql/issues/6780). Add new shared
 * PostgreSQL helpers here instead of in individual tests.
 */

#ifndef __TAP_PGSQL_UTILS_H
#define __TAP_PGSQL_UTILS_H

#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "libpq-fe.h"

#include "command_line.h"
#include "sql_text.h"

/// Owning handle for a libpq connection; closes it with PQfinish().
using PGConnPtr = std::unique_ptr<PGconn, decltype(&PQfinish)>;
/// Owning handle for a libpq result; frees it with PQclear().
using PGResultPtr = std::unique_ptr<PGresult, decltype(&PQclear)>;

/// ProxySQL PostgreSQL endpoint and credentials used by pg_create_connection().
enum ConnType {
	ADMIN,        ///< Admin interface: pgsql_admin_host:pgsql_admin_port as admin_username.
	BACKEND,      ///< Client interface: pgsql_host:pgsql_port as pgsql_username.
	BACKEND_ROOT, ///< Client interface: pgsql_host:pgsql_port as pgsql_root_username.
};

/**
 * @brief libpq connection parameters, rendered by pg_conninfo().
 * @details Optional parameters are left out of the conninfo string when unset, so libpq applies
 *   its own default (for `sslmode` that is `prefer`). The setters return `*this`, so options can
 *   be chained: `pg_connect(pg_admin_opts(cl).sslmode("disable").connect_timeout(10))`.
 */
struct pg_conn_opts_t {
	std::string host {};
	int port = 0;
	std::string user {};
	std::string password {};
	/// `dbname`; omitted when empty.
	std::string db {};
	/// `sslmode`; omitted when empty.
	std::string ssl {};
	/// `connect_timeout` in seconds; omitted when 0.
	int timeout = 0;
	/// Startup `options`, rendered verbatim as `options='<value>'` (NOT escaped: pass the value
	/// already escaped for libpq: the C literal `"-c DateStyle=ISO,\\\\ DMY"`, for an escaped space
	/// inside one `-c` argument); omitted when empty.
	std::string opts {};
	/// Raw conninfo fragment appended verbatim (e.g. `"application_name=foo"`).
	std::string raw {};
	/// Discard server NOTICE messages on the new connection (see pg_silence_notices()).
	bool quiet = false;

	// Setters. The `const char*` overloads accept null, which leaves the parameter unset.
	pg_conn_opts_t& dbname(const std::string& v) { db = v; return *this; }
	pg_conn_opts_t& dbname(const char* v) { db = v ? v : ""; return *this; }
	pg_conn_opts_t& sslmode(const std::string& v) { ssl = v; return *this; }
	pg_conn_opts_t& sslmode(const char* v) { ssl = v ? v : ""; return *this; }
	pg_conn_opts_t& connect_timeout(int v) { timeout = v; return *this; }
	pg_conn_opts_t& options(const std::string& v) { opts = v; return *this; }
	pg_conn_opts_t& options(const char* v) { opts = v ? v : ""; return *this; }
	pg_conn_opts_t& extra(const std::string& v) { raw = v; return *this; }
	pg_conn_opts_t& extra(const char* v) { raw = v ? v : ""; return *this; }
	pg_conn_opts_t& no_notices(bool v = true) { quiet = v; return *this; }
};

/// Parameters for an arbitrary endpoint.
pg_conn_opts_t pg_opts(const std::string& host, int port, const std::string& user, const std::string& pass);
/// Parameters for the ProxySQL PostgreSQL admin interface.
pg_conn_opts_t pg_admin_opts(const CommandLine& cl);
/// Parameters for the ProxySQL PostgreSQL client interface, as `pgsql_username`.
pg_conn_opts_t pg_client_opts(const CommandLine& cl);
/// Parameters for the ProxySQL PostgreSQL client interface, as `pgsql_root_username`.
pg_conn_opts_t pg_root_opts(const CommandLine& cl);
/// Parameters for the PostgreSQL server behind ProxySQL (direct, bypassing ProxySQL), as
/// `pgsql_server_username`.
pg_conn_opts_t pg_server_opts(const CommandLine& cl);
/// Parameters for the endpoint and credentials selected by @p type.
pg_conn_opts_t pg_opts_for(const CommandLine& cl, ConnType type);

/// Renders @p o as a libpq conninfo string. host/user/password/dbname/sslmode values that are
/// empty or contain whitespace, `'` or `\` are single-quoted and escaped; plain values are emitted
/// verbatim. `options` and `extra` are always emitted verbatim (see their field docs).
std::string pg_conninfo(const pg_conn_opts_t& o);

/**
 * @brief Opens a connection with PQconnectdb().
 * @return The connection handle, also when the connection failed: check it with PQstatus(), and
 *   read the reason with PQerrorMessage(). It is null only if libpq could not allocate one.
 */
PGConnPtr pg_connect(const std::string& conninfo);
/// @copydoc pg_connect(const std::string&)
PGConnPtr pg_connect(const pg_conn_opts_t& o);

/**
 * @brief Opens a connection, or returns null if it cannot be established.
 * @details On failure the reason is reported with diag(), naming @p label and the endpoint.
 */
PGConnPtr pg_connect_checked(const pg_conn_opts_t& o, const std::string& label = "PostgreSQL");

/**
 * @brief Opens a connection to the endpoint selected by @p type, or returns null.
 * @param options Startup `options` (e.g. `"-c DateStyle=ISO"`); omitted when empty.
 * @param with_ssl `sslmode=require` when true, `sslmode=disable` when false.
 * @return The connection, or a null handle when it could not be established. The failure
 *   reason is reported with diag().
 */
PGConnPtr pg_create_connection(
	const CommandLine& cl, ConnType type, const std::string& options = "", bool with_ssl = false
);

/// Runs @p q with PQexec() and returns the owned result (possibly null).
PGResultPtr pg_exec(PGconn* conn, const std::string& q);

/// True if @p res is a successful result: PGRES_COMMAND_OK or PGRES_TUPLES_OK.
bool pg_result_ok(const PGresult* res);

/**
 * @brief Runs @p q and reports whether it succeeded (PGRES_COMMAND_OK or PGRES_TUPLES_OK).
 * @param err When not null, receives the error message on failure, and nothing is logged.
 *   When null, a failure is logged with diag().
 */
bool pg_exec_ok(PGconn* conn, const std::string& q, std::string* err = nullptr);

/**
 * @brief Runs @p q and reports whether its result status is @p expected.
 * @details A mismatch is logged with diag(), with the actual status and error message.
 */
bool pg_exec_expect(PGconn* conn, const std::string& q, ExecStatusType expected);

/**
 * @brief Runs each statement in order with pg_exec_ok(), logging each with diag() first.
 * @return False at the first statement that fails.
 */
bool pg_exec_all(PGconn* conn, const std::vector<std::string>& queries);

/**
 * @brief Returns the first column of the first row of @p q.
 * @return The value, or an empty string when the query fails, returns no rows, or the value is
 *   NULL. Use @p err to tell a failure apart from an empty value.
 * @param err When not null, receives the error message if the query fails, and is cleared
 *   otherwise. When null, a failure is logged with diag().
 */
std::string pg_scalar(PGconn* conn, const std::string& q, std::string* err = nullptr);

/**
 * @brief Returns the first column of the first row of @p q as an integer.
 * @return The value, or @p def when the query fails, returns no rows, the value is NULL, or it
 *   is not an integer.
 */
long long pg_scalar_ll(PGconn* conn, const std::string& q, long long def = -1);

/**
 * @brief Sets a `pgsql-*` (or `admin-*`) global variable through the admin interface and loads
 *   it to runtime.
 * @details Runs `SET <name>='<value>'` followed by `LOAD PGSQL VARIABLES TO RUNTIME`. Failures
 *   are logged with diag().
 */
bool pg_set_admin_var(PGconn* admin, const std::string& name, const std::string& value);

/// Sets `pgsql-use_native_backend_protocol` to @p on and loads it to runtime.
bool pg_set_native_mode(PGconn* admin, bool on);

/// Installs a notice processor that discards server NOTICE messages on @p conn.
void pg_silence_notices(PGconn* conn);

// ---------------------------------------------------------------------------------------------
// Admin fixtures. All of these take a connection to the ProxySQL PostgreSQL admin interface.
//
// They only change the runtime configuration in memory: none of them reads or writes the
// configuration on disk, and none removes a server. The harness reloads the configuration from
// disk before every test, so a test does not need to put back what it changed.
// ---------------------------------------------------------------------------------------------

/// `variable_value` of @p name in `global_variables`; empty when the variable does not exist.
std::string pg_global_var(PGconn* admin, const std::string& name);
/// `variable_value` of @p name in `runtime_global_variables`; empty when it does not exist.
std::string pg_runtime_global_var(PGconn* admin, const std::string& name);
/// `Variable_Value` of @p name in `stats_pgsql_global` as an integer, or @p def when the row is
/// missing or not an integer.
long long pg_stat_global(PGconn* admin, const std::string& name, long long def = -1);

/**
 * @brief Stores @p user in `pgsql_users` and loads the users to runtime.
 * @details Any existing row for @p user is deleted first, so a row left by an earlier run cannot
 *   shadow the new password. The row is `(username, password, active=1, default_hostgroup)`.
 * @param password The column as stored: cleartext, or an MD5/SCRAM verifier.
 */
bool pg_store_user(PGconn* admin, const std::string& user, const std::string& password, int default_hg = 0);

/**
 * @brief `SUM(<expr>)` over the `stats_pgsql_connection_pool` rows of hostgroup @p hg.
 * @param hg The hostgroup, or a negative value for every hostgroup.
 * @param expr A column or expression of the table, e.g. `"ConnUsed"` or `"ConnUsed+ConnFree"`.
 * @return The sum (0 when there are no rows), or -1 if the query fails.
 */
long long pg_pool_sum(PGconn* admin, int hg, const std::string& expr);

/**
 * @brief Polls pg_pool_sum() every @p poll_ms until it equals @p want or @p timeout_ms elapse.
 * @return The last value read: @p want on success.
 */
long long pg_pool_wait(
	PGconn* admin, int hg, const std::string& expr, long long want, int timeout_ms, int poll_ms = 100
);

/**
 * @brief Closes the pooled backend connections of hostgroup @p hg, so the next session that needs one
 *   opens a new one.
 * @details Sets the hostgroup's servers to OFFLINE_SOFT and loads the servers to runtime: no new
 *   connection is handed out, a connection in use is closed when its session returns it, and the
 *   idle ones are closed by the next idle-connection pass, which runs every
 *   `pgsql-ping_interval_server_msec` (10 s by default). Waits up to @p timeout_ms until the hostgroup has no idle connection and at most
 *   @p keep_in_use connections in use, then sets the servers back to ONLINE and loads them to
 *   runtime.
 *
 *   Use it whenever a test needs fresh backend connections: after changing
 *   `pgsql-use_native_backend_protocol` (pooled connections keep the protocol they were opened
 *   with) or a server's `use_ssl` / `max_connections`.
 * @param keep_in_use Connections that sessions the caller deliberately keeps open hold for their
 *   whole life (e.g. a setup session whose CREATE SEQUENCE or advisory lock pins its backend
 *   connection). Those connections are not handed to other sessions while held, so they need not
 *   be closed; with the default 0 the drain waits for every connection to go.
 * @return The connections beyond @p keep_in_use left when the wait ended (0 = drained), or -1 if an
 *   admin statement failed. Both are reported with diag(). The servers are set back to ONLINE
 *   whenever they were set to OFFLINE_SOFT.
 */
long long pg_pool_drain(PGconn* admin, int hg, int timeout_ms = 30000, int keep_in_use = 0);

/**
 * @brief The final pool cleanup of a test: drains the given hostgroups when it goes out of scope.
 * @details The harness reloads the configuration before every test, but reloading identical server
 *   rows does not close pooled connections: a connection opened under a protocol or TLS setting
 *   the test changed (`pgsql-use_native_backend_protocol`, `use_ssl`) would be handed to the next
 *   test, which would then run on it while the setting says otherwise. A test that changes such a
 *   setting on a hostgroup of the configuration on disk declares one, right after its admin
 *   connection and before any client session: locals are destroyed in reverse order, so every
 *   session declared after it is closed (and gives its connection back) before the drain runs, on
 *   every return path. `BAIL_OUT()` exits without running destructors, so a bailed test does not
 *   clean up.
 *
 *   A test that may replace its admin connection (reconnecting after a crash case, for example)
 *   passes a function returning the current connection instead of the pointer: the drain then runs
 *   on the connection open at exit, never on one already freed.
 */
class pg_pool_cleanup_t {
public:
	pg_pool_cleanup_t(PGconn* admin, std::vector<int> hostgroups)
		: admin_([admin] { return admin; }), hostgroups_(std::move(hostgroups)) {}
	pg_pool_cleanup_t(std::function<PGconn*()> admin, std::vector<int> hostgroups)
		: admin_(std::move(admin)), hostgroups_(std::move(hostgroups)) {}
	~pg_pool_cleanup_t();
	pg_pool_cleanup_t(const pg_pool_cleanup_t&) = delete;
	pg_pool_cleanup_t& operator=(const pg_pool_cleanup_t&) = delete;
private:
	std::function<PGconn*()> admin_;
	std::vector<int> hostgroups_;
};

#endif // __TAP_PGSQL_UTILS_H
