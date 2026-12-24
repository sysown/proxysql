#ifndef PROXYSQL_PLUGIN_H
#define PROXYSQL_PLUGIN_H

// Plugin chassis is a v4.0 feature.  Including this header from a v3.x
// (no PROXYSQL40) translation unit yields no declarations -- v3.0/v3.1
// have no plugin concept whatsoever.  Plugins built for PROXYSQL40 set
// abi_version to PROXYSQL_PLUGIN_ABI_VERSION; the loader rejects
// abi_version values it doesn't understand.
#ifdef PROXYSQL40

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "ProxySQL_PluginSecrets.h"
#include "ProxySQL_PluginListenerGate.h"
#include "ProxySQL_PluginConfig.h"

#include "ProxySQL_ServerDiscovery.h"
#include "ProxySQL_ManagedConfiguration.h"
#include "ProxySQL_ManagedRuntime.h"
#include "ProxySQL_ConfigurationAccess.h"
#include "ProxySQL_PluginRawBackend.h"

class SQLite3DB;
class SQLite3_result;
class AwsIamTokenSource;
class AwsMetadataProvider;
namespace prometheus { class Registry; }

// Descriptor ABI version the plugin was compiled for.  Plugins set
// `abi_version` on their ProxySQL_PluginDescriptor literal to this macro
// so the core loader can detect layout skew between plugin and loader
// builds.
//
//   ABI 1: original 6-field descriptor (name, abi_version, init, start,
//          stop, status_json). Pre-chassis build.
//   ABI 2: appends `register_schemas` (four-phase lifecycle, PROXYSQL40).
//   ABI 3: same descriptor layout as ABI 2; ProxySQL_PluginServices grows
//          a `register_runtime_view` field at the end so plugins can
//          declare admin-side projections of module state. Plugins that
//          stay on ABI 2 keep working — they simply don't see the new
//          field in their compiled-against struct, and core never
//          dereferences past the ABI-2 layout for them.
//   ABI 4: ProxySQL_PluginRuntimeView gains a `db_kind` field at the
//          end of the struct. The chassis passes the matching DB handle
//          (admindb/configdb/statsdb) to the refresh callback instead of
//          always passing admindb. ABI-3 plugins that initialize the
//          struct with {table_name, refresh, opaque} automatically get
//          db_kind = admin_db (value 0) via zero-initialization of the
//          trailing field — matching the pre-ABI-4 behaviour.
//   ABI 5: ProxySQL_PluginCommandContext appends optional Admin global-mutex
//          handoff callbacks. Plugins use them only around work that can wait
//          for another Admin consumer; older plugins continue to use the
//          unchanged three DB-handle prefix.
//   ABI 6: appends early CLI-option registration and early-action callbacks.
//          The loader invokes option registration after discovery has loaded
//          every requested module and before the one definitive core
//          command-line parse. It invokes early actions after Admin is live
//          and before plugin init/start.
//   ABI 7: appends authenticated encrypted secret-store services.
//   ABI 8: appends runtime readiness and listener-gate services, followed by
//          the reserved scoped-MySQL-publication service slot.
//   ABI 9: appends a V2 scoped-MySQL-publication service. Its plan carries
//          query-rule attributes separately so every ABI-8 row and callback
//          remains byte-for-byte compatible.
//   ABI 10: appends with_admin_db_lock, which runs a plugin callback under
//          Admin's global SQL mutex so plugin-owned threads can run
//          transactions on the shared admindb/statsdb connections without
//          interleaving with Admin sessions (issue #6354).
//   ABI 11/12: reserved for incompatible pre-integration AWS branch layouts;
//              the loader rejects these versions.
//   ABI 13: ProxySQL_PluginServices appends the AWS integration services:
//          IAM token-source install/uninstall and waiter sizing, the general
//          AWS metadata-provider install used by locality discovery, and the
//          MySQL-owned AWS-locality stats projection callback.
//   ABI 14: ProxySQL_PluginServices appends provider-neutral server discovery
//          module/controller registration and desired-set submission. Server
//          modules were later removed: register_server_module is a reserved
//          slot whose stub always fails.
//
//   ABI 15: appends the managed configuration service descriptor accessor
//          and configuration-lock/runtime adapter service callbacks.
//   ABI 16: changes server-discovery claims to select a native role monitor
//          and removes plugin role-forcing metadata from desired server rows.
//          Because ABI 14 already exposed the desired-set callback by value,
//          ABI 14 and 15 binaries cannot be converted safely and are rejected
//          by an ABI-16 core. Generic layouts 1-10 and 13 retain compatible
//          prefixes and remain loadable; reserved layouts 11 and 12 do not.
//
//   ABI 17: appends the versioned embedded execution service getter to
//          ProxySQL_PluginServices. The ABI-16 prefix remains unchanged.
//          Normal services expose the getter; phase B returns nullptr.
//
//   ABI 18: appends the generic core listener reservation validation service
//          after the ABI-17 embedded execution getter. Generic layouts 1-10,
//          13, 16, and 17 retain compatible prefixes and remain loadable;
//          reserved layouts 11 and 12 and incompatible layouts 14 and 15 stay
//          rejected.
//   ABI 19: appends the raw TCP backend service getter after the ABI-18
//          listener validator. Every ABI-18 service offset is unchanged, so
//          generic layouts 1-10, 13, 16, 17, and 18 remain loadable.
//   ABI 20: descriptor and services layouts are unchanged; the core object
//          layout changes. On Linux, v4.0 Base_Session gains the event-driven
//          worker's per-session state (Epoll_Session_State) as its last member,
//          so every MySQL_Session/PgSQL_Session member declared after the
//          Base_Session subobject moves, and Base_Thread/ProxySQL_Poll gain
//          epoll-mode members (doc/epoll-worker-loop/DESIGN.md). Plugins that
//          only use the descriptor and services remain loadable at layouts
//          1-10, 13 and 16-19. The in-tree plugins that use session or thread
//          objects directly ("duckdb", "genai") must be layout 20 or newer.
//
// DEBUG-tier tagging (do not remove -- see the certainty breakdown below):
//
// A handful of core headers add fields ONLY under `#ifdef DEBUG` --
// notably MySQL_Protocol.h's `bool dump_pkt;` and PgSQL_Session.h's
// `PgSQL_Connection* dbg_extended_query_backend_conn;`. MySQL_Data_Stream
// holds a `MySQL_Protocol myprot;` member BY VALUE (not by pointer), so
// `dump_pkt` changes `sizeof(MySQL_Protocol)`, which shifts the byte
// offset of every MySQL_Data_Stream field declared after `myprot` --
// including `DSS`, the wire-protocol send-state enum -- by
// sizeof(bool) (padded) bytes between a `-DDEBUG` and a non-`-DDEBUG`
// build. PgSQL_Session has the identical pattern around
// `dbg_extended_query_backend_conn` shifting `handler_function` and
// everything after it.
//
// A plugin built without -DDEBUG, loaded into a core built with
// -DDEBUG (or vice versa), silently disagrees with the core about these
// offsets while still reporting a numerically "compatible" abi_version
// under the plain ABI 1..20 scheme above (e.g. a release plugin's
// abi_version=18 is <= a debug core's max=20, so the ordinary
// forward-compatibility range check does not catch it).
//
// What is PROVEN (measured, both ways, against MySQL_Data_Stream.h):
// sizeof(MySQL_Protocol) is 80 bytes release / 88 bytes -DDEBUG, and
// offsetof(MySQL_Data_Stream, DSS) is 768 / 776 respectively -- release
// offset 768 is debug offset connect_retries_on_failure.
//
// What was OBSERVED when a mismatched plugin was deliberately loaded
// into a mismatched core: an indefinite per-connection hang, not a
// crash. Every connection through the mismatched plugin's MySQL
// listener authenticated but then never received a response to any
// query, and the process never aborted. A debugger breakpoint on the
// plugin's own query-dispatch entry point was never hit -- confirming
// only that the hang precedes any query, not by itself identifying which
// write caused it.
//
// What is INFERRED (from the proven offsets plus that negative
// debugging result, not from directly inspecting the corrupted memory):
// the responsible write is duckdb_listener.cpp's fill_client_addr(),
// which touches the same post-`myprot` field region as `DSS` on every
// accepted connection, before any query is read -- consistent with a
// hang that precedes query dispatch.
//
// What is PLAUSIBLE but NOT reproduced: that a corrupted DSS write
// specifically (e.g. duckdb_send_mysql_error() setting
// STATE_QUERY_SENT_DS landing on connect_retries_on_failure instead)
// would leave the real DSS at its construction-time default
// (STATE_SLEEP), driving generate_pkt_ERR()'s state-machine switch
// (lib/MySQL_Protocol.cpp) into `default: assert(0)` and aborting the
// entire process (Admin port included) the next time that plugin's
// error path runs. This is a plausible consequence of the same
// offset-shift mechanism, but reproduction produced the hang above, not
// this abort -- see plugins/duckdb/README.md's Limitations section for
// the full account, including why two real aborts recorded during that
// plugin's development are not conclusively attributed to this
// mechanism. The guard below does not depend on that question: it closes
// the proven offset-shift hazard regardless of which symptom a given
// mismatch happens to produce.
//
// PROXYSQL_PLUGIN_ABI_DEBUG_BIT reserves a high bit that is either set
// (this build has -DDEBUG) or clear (it doesn't) in `abi_version`, kept
// in a numeric space (bit 30) the plain layout-version numbers (1..20,
// and unlikely to reach 2^30 for a long time) never touch, so a
// DEBUG-tagged and a non-DEBUG-tagged abi_version can never compare as
// "compatible" via ordinary integer range comparison -- the loader
// checks this bit for an EXACT match, as a step separate from (and in
// addition to) the ABI 1..20 forward-compatibility range check below.
constexpr unsigned int PROXYSQL_PLUGIN_ABI_DEBUG_BIT = 0x40000000u;

constexpr unsigned int PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION = 20u;
constexpr unsigned int PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION_MAX = 20u;

#ifdef DEBUG
constexpr unsigned int PROXYSQL_PLUGIN_ABI_VERSION = PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION | PROXYSQL_PLUGIN_ABI_DEBUG_BIT;
#else
constexpr unsigned int PROXYSQL_PLUGIN_ABI_VERSION = PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION;
#endif
// Layout-only ceiling used for the ABI 1..20 range check. Callers must mask
// off PROXYSQL_PLUGIN_ABI_DEBUG_BIT before comparing a raw abi_version
// against this constant -- see lib/ProxySQL_PluginManager.cpp.
constexpr unsigned int PROXYSQL_PLUGIN_ABI_VERSION_MAX = PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION_MAX;

struct ProxySQL_PluginCLIOptionDef {
	const char* short_name;
	const char* long_name;
	uint8_t value_count;
	bool required;
	const char* help;
};

struct ProxySQL_PluginCLIRegistry {
	void* opaque;
	bool (*add)(void* opaque, const ProxySQL_PluginCLIOptionDef& option,
		const char** error);
};

using proxysql_plugin_register_cli_options_cb =
	bool (*)(ProxySQL_PluginCLIRegistry*);

#ifdef PROXYSQL40
#include "ProxySQL_EmbeddedExecution.h"
#endif
struct ProxySQL_PluginServices;

struct ProxySQL_PluginRuntimeContext {
	ProxySQL_PluginServices* services;
	uint64_t startup_monotonic_us;
};

using proxysql_plugin_runtime_ready_cb =
	bool (*)(ProxySQL_PluginRuntimeContext*);

enum class ProxySQL_PluginEarlyActionResult : uint8_t {
	not_requested = 0,
	continue_startup = 1,
	exit_success = 2,
	exit_failure = 3,
};

// The core owns option_context and it is valid only for the early_action
// callback. Plugins may read only the options they registered through these
// callbacks; they must not retain option_context or any pointer derived from
// it. The underlying ezOptionParser is intentionally not part of this ABI.
struct ProxySQL_PluginEarlyActionContext {
	void* option_context;
	bool (*is_set)(void*, const char* long_name);
	bool (*get_string)(void*, const char* long_name, std::string& value);
	const char* config_file;
	const char* datadir;
	ProxySQL_PluginServices* services;
};

using proxysql_plugin_early_action_cb =
	ProxySQL_PluginEarlyActionResult (*)(const ProxySQL_PluginEarlyActionContext&);

enum class ProxySQL_PluginDBKind : uint8_t {
	admin_db = 0,
	config_db = 1,
	stats_db = 2
};

// The manager deep-copies table_name and table_def; the plugin need not keep
// the pointed-to strings alive after register_table returns.
struct ProxySQL_PluginTableDef {
	ProxySQL_PluginDBKind db_kind;
	const char *table_name;
	const char *table_def;
};

// Borrowed DB handles valid for the duration of the admin command callback.
// Must not be stored beyond the callback invocation.
struct ProxySQL_PluginCommandContext {
	SQLite3DB *admindb;
	SQLite3DB *configdb;
	SQLite3DB *statsdb;

	// Optional handoff for commands that must wait for work which can itself
	// enter the Admin interface.  Admin_Handler holds its global query mutex
	// while dispatching plugin commands; a callback that drains worker threads
	// while retaining that mutex can deadlock with a worker already waiting for
	// Admin.  Such callbacks may release the mutex for the blocking portion and
	// must reacquire it before returning.  Direct/unit-test dispatchers leave
	// these null, in which case the callback must not attempt a handoff.
	void *admin_mutex_context { nullptr };
	void (*release_admin_mutex)(void *) { nullptr };
	void (*acquire_admin_mutex)(void *) { nullptr };
};

// NOTE: ProxySQL_PluginCommandResult contains std::string. Plugins MUST
// be compiled with the same C++ standard library (same compiler, same
// -std= flag, same libstdc++/libc++ version) as the ProxySQL core.
// This is guaranteed when plugins are built within the ProxySQL build
// tree. Third-party plugins must match the core's build environment.
struct ProxySQL_PluginCommandResult {
	int error_code;
	uint64_t rows_affected;
	std::string message;
};

using proxysql_plugin_admin_command_cb =
	ProxySQL_PluginCommandResult (*)(const ProxySQL_PluginCommandContext &, const char *);

using proxysql_plugin_register_table_cb =
	void (*)(const ProxySQL_PluginTableDef &);

using proxysql_plugin_register_command_cb =
	void (*)(const char *, proxysql_plugin_admin_command_cb);

#ifdef PROXYSQL40
// Register an alternative spelling (alias) of an already-registered command.
// The `canonical` argument MUST match the exact SQL passed to a prior
// `register_command()` call (after whitespace normalization). Plugins use
// this to publish user-friendly spellings — "LOAD MYSQLX USERS FROM MEMORY"
// vs "LOAD MYSQLX USERS TO RUNTIME" — without replicating the canonical
// callback. Core's admin dispatcher consults the alias table to resolve
// incoming SQL to the canonical form before invoking the registered
// callback.
//
// No-op if `canonical` isn't registered yet (plugins should register the
// command BEFORE its aliases). Silently skips duplicate aliases.
using proxysql_plugin_register_command_alias_cb =
	void (*)(const char *canonical, const char *alias);
#endif /* PROXYSQL40 */

using proxysql_plugin_snapshot_cb =
	SQLite3_result *(*)();

using proxysql_plugin_db_handle_cb =
	SQLite3DB *(*)();

using proxysql_plugin_log_message_cb =
	void (*)(int, const char *);

#ifdef PROXYSQL40
// Pre-execution query hook (Step 2 ABI extension).
//
// STATUS (chassis ABI 2 — initial baseline): the registration and
// dispatch path are wired through ProxySQL_PluginManager and the
// chassis fast-path probe (proxysql_has_configured_plugin_query_hook),
// and unit tests exercise the dispatch surface end-to-end. However,
// the production data plane (MySQL_Session::handler___status_WAITING_
// CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_qpo and the matching
// PgSQL_Session COM_QUERY entry) does NOT yet call the dispatch
// helper. Plugins that register a query hook today will see the
// callback invoked from unit tests but not from real client traffic.
// Wiring the production fast-path is a deliberate follow-up — search
// for "TODO(plugin-query-hook)" in lib/MySQL_Session.cpp and
// lib/PgSQL_Session.cpp for the precise injection points.
//
// Wire protocol the hook is being invoked for.  A plugin can register
// independently for each protocol; one hook per protocol per plugin.
enum class ProxySQL_PluginProtocol : uint8_t {
	mysql = 0,
	pgsql = 1
};

// Payload handed to a query-hook callback.  All pointers are owned by
// core and remain valid only for the duration of the callback.  The
// callback must not retain them or mutate the underlying buffers.
//
// query_text is the SQL the client sent, NOT NUL-terminated; query_len
// is its length in bytes.  user / client_ip / schema are NUL-terminated
// C strings and may be empty (never NULL).
struct ProxySQL_PluginQueryHookPayload {
	const char *user;
	const char *client_ip;
	const char *schema;
	const char *query_text;
	uint32_t    query_len;
};

// Outcome of a query hook.  ALLOW lets the query proceed to the
// backend.  DENY returns an error to the client and the query never
// dispatches; the message is copied by core, the plugin need not keep
// it alive after the callback returns.
//
// NOTE: same std::string ABI coupling caveat as
// ProxySQL_PluginCommandResult applies.
enum class ProxySQL_PluginQueryHookAction : uint8_t {
	allow = 0,
	deny  = 1
};

struct ProxySQL_PluginQueryHookResult {
	ProxySQL_PluginQueryHookAction action;
	std::string message;
};

using proxysql_plugin_query_hook_cb =
	ProxySQL_PluginQueryHookResult (*)(const ProxySQL_PluginQueryHookPayload &);

// register_query_hook(proto, cb).  Returns true on success, false if a
// hook for that protocol is already registered.  Valid only during the
// init callback (same lifetime rule as register_table / register_command).
using proxysql_plugin_register_query_hook_cb =
	bool (*)(ProxySQL_PluginProtocol, proxysql_plugin_query_hook_cb);

// Returns the prometheus::Registry* that core uses for its own metrics.
// Plugins register their counters / gauges / histograms against this
// shared registry using prometheus-cpp directly; their metrics then
// surface at the same /metrics endpoint scrapers already poll.
//
// NOTE: prometheus-cpp is a C++ library with C++ ABI surface.  Same
// build-environment caveat applies as to std::string in this header:
// plugins must be compiled in the ProxySQL build tree (or at least
// against a matching prometheus-cpp version + matching libstdc++).
//
// Lifetime: the registry is constructed before plugins are loaded. Each
// plugin manager retains shared ownership through stop callbacks and dlclose,
// including std::exit after the global owner has been destroyed. The borrowed
// pointer remains valid for the plugin lifecycle; plugins must join all metric
// users and remove owned metric objects before stop() returns. Plugins may
// register metrics in init() if they want them scraped immediately.
using proxysql_plugin_get_prometheus_registry_cb =
	prometheus::Registry* (*)();

// Runtime-view projection (ABI 3 extension).
//
// Mirrors the canonical mysql_users / runtime_mysql_users pattern: Admin
// owns the editable table (e.g. mysqlx_users), the plugin module owns
// the runtime state (e.g. MysqlxConfigStore::identities_), and the
// runtime_<table> in admin_db is an Admin-side *view* projected on
// demand from the module. The view holds no persistent rows — it is
// wiped and refilled by the plugin's refresh callback before any admin
// SELECT touches it.
//
// Plugins call register_runtime_view(view) during register_schemas or
// init. Each registration ties an admin-db table name (e.g.
// "runtime_mysqlx_users") to a refresh callback. Admin's pre-SELECT
// hook walks every registered view and invokes the callback for any
// that the SQL references.
//
// The refresh callback receives a borrowed DB handle matching the
// registered db_kind (admin_db → admindb, config_db → configdb,
// stats_db → statsdb) and is expected to do (typically) `BEGIN;
// DELETE FROM <table>; INSERT/REPLACE INTO <table> ...; COMMIT;`
// from the module's in-memory state.
//
// Lifetime: the chassis deep-copies `table_name`, so the plugin need
// not keep the pointed-to string alive. The callback pointer itself
// must point at a function with static lifetime (typically a free
// function in the plugin .so). `opaque` is plugin-owned; it is passed
// back unchanged on each invocation. Plugins that don't need it should
// pass nullptr.
//
// Returns true on successful registration, false if `table_name` is
// already registered (by this or another plugin) or if `refresh` is
// nullptr.
struct ProxySQL_PluginRuntimeView {
	const char *table_name;
	void (*refresh)(SQLite3DB *db, void *opaque);
	void *opaque;
	ProxySQL_PluginDBKind db_kind;  // ABI 4: at tail, defaults to admin_db (0)
};

using proxysql_plugin_register_runtime_view_cb =
	bool (*)(const ProxySQL_PluginRuntimeView &);

// ABI-13 extension for optional external IAM database-authentication providers.
// The source is owned by core after successful installation; `module_handle`
// is a retained dlopen() reference released only after all session leases drain.
using proxysql_plugin_install_aws_iam_token_source_cb =
	bool (*)(AwsIamTokenSource *, void (*)(AwsIamTokenSource *), void *module_handle);

using proxysql_plugin_uninstall_aws_iam_token_source_cb =
	bool (*)(AwsIamTokenSource *expected_source);

using proxysql_plugin_get_aws_iam_limits_cb =
	void (*)(size_t *max_total_waiters, size_t *max_waiters_per_key);

using proxysql_plugin_install_aws_metadata_provider_cb =
	bool (*)(AwsMetadataProvider *, void (*)(AwsMetadataProvider *), void *module_handle);

using proxysql_plugin_refresh_mysql_aws_locality_stats_cb =
	void (*)(SQLite3DB *);
#endif /* PROXYSQL40 */

// Services provided to plugins across the six-phase lifecycle.
//
// Availability by phase:
//   * register_schemas (Phase B, optional, run between load() and init()):
//       - register_table:            LIVE (writes to pending-tables list)
//       - register_command:          LIVE (orthogonal to schema, OK here)
//       - log_message:               LIVE
//       - get_prometheus_registry:   LIVE (registry is constructed at startup)
//       - get_admindb/get_configdb/get_statsdb: RETURN nullptr (admin module
//         has not yet materialized the schema).  Plugins using this callback
//         MUST NOT touch DB handles here; save that work for init().
//       - register_query_hook:       RETURNS false (not yet wired).
//       - snapshots:                 RETURN nullptr (see below).
//   * early_action (Phase D): gets full services through
//     ProxySQL_PluginEarlyActionContext::services after Admin is live.
//   * init (Phase E): register_*, log_message, get_*db and
//     get_prometheus_registry are LIVE, except persistent config_db table
//     registration is rejected because automatic disk restoration has
//     already run. Snapshot getters remain stubs — see the note below.
//   * start (Phase F) and beyond: get_*db, log_message,
//     get_prometheus_registry remain valid; register_* are no-ops (ignored
//     with a warning — schemas must be declared before start).
//
// NOTE ON SNAPSHOT GETTERS (`get_mysql_users_snapshot`, etc.):
// Phase B returns nullptr because runtime modules do not exist yet. From
// Phase D onward, each callback returns a caller-owned SQLite3_result copied
// while the corresponding runtime lock is held. The caller deletes it.
struct ProxySQL_PluginServices {
	proxysql_plugin_register_table_cb register_table;
	proxysql_plugin_register_command_cb register_command;
	proxysql_plugin_snapshot_cb get_mysql_users_snapshot;
	proxysql_plugin_snapshot_cb get_mysql_servers_snapshot;
	proxysql_plugin_snapshot_cb get_mysql_group_replication_hostgroups_snapshot;
	proxysql_plugin_log_message_cb log_message;
	proxysql_plugin_db_handle_cb get_admindb;
	proxysql_plugin_db_handle_cb get_configdb;
	proxysql_plugin_db_handle_cb get_statsdb;
#ifdef PROXYSQL40
	// Step 2 ABI extensions.  Both fields are additive at the end of
	// the struct -- older plugins that were built against the previous
	// layout don't read past the previous member; new plugins must
	// check non-null before calling.
	proxysql_plugin_register_query_hook_cb register_query_hook;
	proxysql_plugin_get_prometheus_registry_cb get_prometheus_registry;
	// Step 2.5 extension: register a user-friendly alias for a command
	// already registered via register_command.  Admin's dispatcher
	// resolves aliases to canonical before invoking the callback, so
	// plugins avoid the MYSQLX-specific hardcoded alias ladder that
	// previously lived in lib/Admin_Handler.cpp.
	proxysql_plugin_register_command_alias_cb register_command_alias;

	// ABI-3 extension: declare an admin-side view of module state
	// (canonical pattern, mirrors Admin's own runtime_mysql_users /
	// save_mysql_users_runtime_to_database flow).  See the contract
	// next to ProxySQL_PluginRuntimeView above.  May be nullptr in
	// services_phase_b_ — register_runtime_view is live both during
	// register_schemas() and init(); plugins typically register views
	// at the same point they register their tables, so the callback
	// is wired in both phases.
	proxysql_plugin_register_runtime_view_cb register_runtime_view;

	// ABI-7 encrypted secret storage.  Phase B exposes rejecting stubs because
	// configdb does not exist yet; early_action, init, start, and runtime use
	// the core-owned live configdb store.
	// These callbacks acquire the Admin SQL mutex. Callers already holding it
	// use ProxySQL_PluginSecrets::*_locked on configdb_locked() instead.
	ProxySQL_PluginSecretResult (*put_secret)(const char* owner, const char* name,
		const uint8_t* bytes, size_t length);
	ProxySQL_PluginSecretResult (*get_secret)(const char* owner, const char* name,
		std::vector<uint8_t>& plaintext);
	ProxySQL_PluginSecretResult (*erase_secret)(const char* owner, const char* name);

	// ABI-8 listener readiness. Available after Admin is live; Phase B gets a
	// rejecting stub. Gates are copied by core and remain in effect until their
	// owner replaces/removes them or its manager tears down.
	bool (*set_listener_gate)(const ProxySQL_PluginListenerGate& gate);

	// ABI-8 reserved final tail: Task 6 replaces this rejecting stub with the
	// generic scoped MySQL configuration publisher without another ABI bump.
	ProxySQL_PluginMysqlConfigResult (*apply_mysql_config)(
		const ProxySQL_PluginMysqlConfigPlan& plan);

	// ABI-9 tail. ABI-8 plugins retain their original service-table
	// prefix and continue publishing through apply_mysql_config.
	ProxySQL_PluginMysqlConfigResult (*apply_mysql_config_v2)(
		const ProxySQL_PluginMysqlConfigPlanV2& plan);

	// ABI-10 tail. Runs `body(opaque)` while holding Admin's global SQL
	// mutex -- the lock every Admin session holds while it executes statements
	// on admindb/statsdb -- and returns body's result. admindb and statsdb are
	// single SQLite connections shared with Admin, so transaction state is
	// shared too: a plugin-owned thread that runs BEGIN...COMMIT on them must do
	// so inside this callback, or its transaction can absorb or roll back an
	// Admin session's statements (issue #6354). Returns false without calling
	// body when Admin is unavailable (Phase B stub). body must not throw, and
	// the caller must not already hold the mutex: Admin command handlers must
	// first release it through ProxySQL_PluginCommandContext.
	bool (*with_admin_db_lock)(bool (*body)(void* opaque), void* opaque);

	// ABI-13 AWS integration tail. The IAM token-source and metadata-provider
	// callbacks are null outside normal plugin init(); the locality stats
	// callback is live in Phase B and normal init and performs no I/O.
	// uninstall_aws_iam_token_source is intended only for rollback of the same
	// plugin's partially installed IAM provider.
	proxysql_plugin_install_aws_iam_token_source_cb install_aws_iam_token_source;
	proxysql_plugin_get_aws_iam_limits_cb get_aws_iam_limits;
	proxysql_plugin_install_aws_metadata_provider_cb install_aws_metadata_provider;
	proxysql_plugin_refresh_mysql_aws_locality_stats_cb refresh_mysql_aws_locality_stats;
	proxysql_plugin_uninstall_aws_iam_token_source_cb uninstall_aws_iam_token_source;
	// ABI-14 extension. Discovery controllers install only during normal init.
	// Uninstall is live during normal init and the owning plugin's stop()
	// callback so its installed controller can synchronously drain and be
	// destroyed before stop returns. A plugin cannot uninstall another
	// plugin's controller. A plugin may retain post_server_desired_set and call
	// it from start or steady-state workers. The callback pins the active
	// manager through the synchronous acknowledgement and fails closed after
	// manager unpublication.
	//
	// register_server_module is RESERVED: server modules (plugin-owned server
	// tables) are no longer supported. The slot is kept so the offsets of every
	// later field stay unchanged. It always points to a stub that logs a
	// warning once and returns false without touching its arguments.
	proxysql_plugin_register_server_module_cb register_server_module;
	proxysql_plugin_install_server_discovery_controller_cb install_server_discovery_controller;
	proxysql_plugin_uninstall_server_discovery_controller_cb uninstall_server_discovery_controller;
	proxysql_plugin_post_server_desired_set_cb post_server_desired_set;
	// ABI 15: caller-held Admin mutex and thin existing-runtime adapters.
	// No network calls or plugin transactions inside these operations.
	void (*lock_configuration)();
	void (*unlock_configuration)() noexcept;
	SQLite3DB* (*configdb_locked)();
	bool (*prepare_managed_runtime_locked)(const ManagedRuntimePlan&,
		ManagedPreparedRuntime**, std::string&);
	ManagedRuntimeResult (*activate_managed_runtime_locked)(ManagedPreparedRuntime&, uint64_t);
	void (*destroy_managed_prepared_runtime)(ManagedPreparedRuntime*) noexcept;
	const ProxySQL_Embedded_ServiceV1* (*get_embedded_execution_service)() noexcept;
	// ABI 18: validate numeric candidate listener interfaces against the owned
	// snapshot of enabled core listeners. `owner` is diagnostic only and never
	// suppresses a conflict. Empty `interfaces` means zero listeners. Phase B
	// gets a rejecting stub; normal init/start and Admin LOAD use the live
	// callback. No SQL, DNS, or core listener mutation occurs in this service.
	bool (*validate_listener_interfaces)(const char* owner, const char* interfaces,
		std::string& error);
	// ABI 19: borrow the frozen raw TCP backend V2 table. The getter itself is
	// always callable when present; Phase B returns nullptr because the HGM and
	// protocol handlers are not live yet. Normal init/start and later return a
	// process-resident service whose handles must all be destroyed before the
	// owning plugin's stop() returns.
	const ProxySQL_RawBackendServiceV2* (*get_raw_backend_service)();
#endif /* PROXYSQL40 */
};

using proxysql_plugin_init_cb =
	bool (*)(ProxySQL_PluginServices *);

using proxysql_plugin_start_cb =
	bool (*)();

// stop() pairs with init() for teardown, not with start().  The loader
// guarantees that every plugin whose init() returned true will get stop()
// called exactly once -- even if its own start() returned false, and even
// if a later plugin's start() caused shutdown mid-startup.  Plugins must
// therefore be able to tear down resources they allocated in init (config
// stores, caches, worker pools not yet spawned, ...) without having seen
// a matching start().  A plugin whose init() returned false never sees
// stop().
using proxysql_plugin_stop_cb =
	bool (*)();

// Returned pointer must have static storage duration (string literal or static
// buffer). The caller does not free it.  A static buffer may be rewritten by
// the next status_json() call: the pointed-to text is only guaranteed until
// then, so a caller copies it before calling again and does not call one
// plugin's status_json() concurrently from several threads.
using proxysql_plugin_status_json_cb =
	const char *(*)();

#ifdef PROXYSQL40
// Phase B entry point: "declare your schema before admin bootstrap."
//
// Six-phase plugin lifecycle:
//   Phase A: discover/register CLI -- dlopen the .so and register options
//   Phase B: register_schemas() -- optional; plugin returns its table defs
//   Phase C: admin module init  -- core materializes SQLite schema from the
//                                  plugin-registered defs (merge_plugin_tables
//                                  code path -- first-boot == reload)
//   Phase D: early_action()     -- one-shot action with full services
//   Phase E: init()             -- plugin runs startup logic with full services
//   Phase F: start()            -- plugin launches its threads / accept loops
//
// This callback is optional (may be nullptr) for plugins without persistent
// config_db tables. Plugins that own such tables must provide it and register an
// identical same-name admin_db definition: after Phase C, config_db registration
// from init() is rejected because Admin cannot restore it.
using proxysql_plugin_register_schemas_cb =
	bool (*)(ProxySQL_PluginServices *);
#endif /* PROXYSQL40 */

struct ProxySQL_PluginDescriptor {
	const char *name;
	uint32_t abi_version;
	proxysql_plugin_init_cb init;
	proxysql_plugin_start_cb start;
	proxysql_plugin_stop_cb stop;
	proxysql_plugin_status_json_cb status_json;
#ifdef PROXYSQL40
	/* Optional: called between load() and init().
	 * `services` will have register_table available but DB handle getters
	 * (get_admindb/get_configdb/get_statsdb) will return nullptr. Plugins
	 * that use this callback MUST NOT touch DB handles here; they can in
	 * init() after admin module bootstrap materializes schema. Plugins that
	 * leave this field null keep the pre-existing two-phase behavior. */
	proxysql_plugin_register_schemas_cb register_schemas;
	// ABI 6: optional early command-line option registration.  The core reads
	// this tail field only for descriptors whose abi_version is at least 6.
	proxysql_plugin_register_cli_options_cb register_cli_options;
	// ABI 6: optional one-shot action after Admin is live and before init().
	// The core reads this tail field only for descriptors whose abi_version is
	// at least 6.
	proxysql_plugin_early_action_cb early_action;
	// ABI 8: invoked after core runtime dependencies exist and immediately
	// before listener validation/start. Core reads this tail only for ABI >= 8.
	proxysql_plugin_runtime_ready_cb runtime_ready;
	// ABI 15: only the management provider supplies this accessor. Core reads
	// this tail only for ABI >= 15, after successful init(). Required when
	// aws_managed is enabled; service lifetime is the plugin lifetime.
	const ProxySQL_ManagedConfigurationServiceV1* (*managed_configuration_service)();
#endif /* PROXYSQL40 */
};

using proxysql_plugin_descriptor_v1_t = const ProxySQL_PluginDescriptor *(*)();

// ---------------------------------------------------------------------------
// Build identity: a plugin loads only into the ProxySQL it was built with.
//
// Besides proxysql_plugin_descriptor_v1, a plugin exports
//
//     extern "C" const char *proxysql_plugin_build_id_v1();
//
// which returns the build identity it was compiled with: the version string
// of the commit, with `_DEBUG` appended for a debug build
// (include/ProxySQL_Build_Id.h). The loader calls it first, before the
// descriptor, and refuses the plugin when the symbol is missing or the string
// is not its own. The headers a plugin compiles against (this one, and the
// core classes behind the services) change between commits and between debug
// and release, and a plugin built against other ones reads them at the wrong
// offsets.
//
// A plugin does not write this function: its Makefile includes
// plugins/plugin_build_id.mk, which compiles plugins/plugin_build_id.cpp into
// it. See doc/PLUGIN_API.md, "Build identity".
// ---------------------------------------------------------------------------
#define PROXYSQL_PLUGIN_BUILD_ID_SYMBOL "proxysql_plugin_build_id_v1"
using proxysql_plugin_build_id_v1_t = const char *(*)();

// ---------------------------------------------------------------------------
// ABI guidance: separation of duties between Admin and the plugin module.
//
// Admin owns the editable, persistent configuration tables (e.g.
// mysqlx_users, mysqlx_routes). The plugin module owns the runtime
// state — typically an in-memory snapshot kept under its own mutex.
// The runtime_<table> in admin_db is NOT module storage; it is an
// Admin-side *view* of module state, projected on demand.
//
// LOAD <X> TO RUNTIME callbacks should:
//   - read the editable admin table directly,
//   - hand the rows to the module via a typed install API that swaps
//     state under the module's own lock,
//   - NOT touch runtime_<X> at all.
//
// SAVE <X> [FROM RUNTIME] TO MEMORY callbacks should:
//   - dump the module's in-memory state,
//   - REPLACE INTO the editable admin table,
//   - NOT read runtime_<X>.
//
// The runtime_<X> view is repopulated by a refresh callback registered
// via services.register_runtime_view(...). Admin invokes the callback
// before any SELECT against the registered table; the callback wipes
// the table and re-projects from the module's in-memory state. This
// matches the canonical MySQL_Authentication / runtime_mysql_users
// pattern in core (lib/ProxySQL_Admin.cpp::save_mysql_users_runtime_to_
// database). It does duplicate the data briefly (in module + in the
// projected admin table during a query), and that is the point: the
// module is isolated from Admin's persistence, and operators see a
// faithful snapshot whenever they query.
//
// Disk-tier copies (LOAD X FROM DISK, SAVE X TO DISK) DO copy between
// configdb and admindb persistent tables and remain a plain
// BEGIN/DELETE/INSERT/COMMIT — there is no module involvement and no
// view projection on that path. For those copies, the empty-source-
// must-still-clear-destination rule still applies (see PR #5643): run
// the DELETE+INSERT unconditionally inside a single transaction and
// check each execute() return.
// ---------------------------------------------------------------------------

#endif /* PROXYSQL40 (file-wide) */
#endif /* PROXYSQL_PLUGIN_H */
