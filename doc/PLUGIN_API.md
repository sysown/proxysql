# ProxySQL Plugin API

ProxySQL supports dynamically loaded plugins via `.so` shared libraries. A plugin
can extend ProxySQL with new protocols, admin tables, admin commands, or any
other functionality by registering itself through a well-defined C++ ABI.

## Overview

- Plugins are loaded at startup from paths specified in `proxysql.cnf`.
- Each plugin is a shared library (`.so`) that exports two C entry points: its
  descriptor and its build identity.
- ProxySQL calls the plugin's lifecycle hooks (`init`, `start`, `stop`) in order.
- During `init`, the plugin receives a services struct with callbacks it can use
  to register tables, commands, access databases, and log messages.
- ProxySQL does not know or care what a plugin does — the plugin self-registers
  everything it needs.

## Loading a Plugin

Add the plugin path to `proxysql.cnf`:

```
plugins = (
    "/path/to/my_plugin.so"
)
```

Multiple plugins can be listed:

```
plugins = (
    "/path/to/protocol_a.so",
    "/path/to/protocol_b.so"
)
```

The `plugins` directive is read from the configuration **file** only. It is not
persisted to the ProxySQL admin database. If the database exists when ProxySQL
starts, other settings are loaded from the database instead of the config file,
but the `plugins` list is always read from the config file (parsed in an early
startup phase before the database takes precedence).

### Startup Sequence

ProxySQL uses an ordered six-phase plugin lifecycle. Schema registration is
optional via the `register_schemas` descriptor field and is enabled only when
the plugin declares ABI version 2 or higher.

1. **Phase A — discover and register CLI.**  ProxySQL parses `proxysql.cnf`,
   loads and validates each plugin, then invokes `register_cli_options` (ABI
   6+) before the one definitive command-line parse.
2. **Phase B — register_schemas (optional, ABI 2+).**  If the
   descriptor wires `register_schemas`, the loader invokes it with a
   `ProxySQL_PluginServices` whose `register_table` /
   `register_command` / `register_command_alias` /
   `register_runtime_view` (ABI 3+) entries are LIVE but whose
   DB-handle getters (`get_admindb`, `get_configdb`, `get_statsdb`)
   are non-null stubs that return `nullptr`.  The plugin declares the
   tables it owns, its admin commands, and any admin-side runtime
   views it wants the chassis to project from module state; it MUST
   NOT touch DB handles here.  Plugins that leave `register_schemas`
   null (or that declare ABI 1) skip this phase entirely. Such plugins
   cannot declare persistent `config_db` tables; plugins that do must use
   ABI 2+ and `register_schemas`. Other setup remains valid in Phase E.
3. **Phase C — admin materialization.**  The admin module initializes
   and materializes the SQLite schemas collected during Phase B
   (`merge_plugin_tables` + `CREATE TABLE`).  On DDL failure ProxySQL
   aborts startup.
4. **Phase D — early action (ABI 6+).**  After Admin is live, ProxySQL invokes
   `early_action` once. It may continue normal startup or request a successful
   or failed process exit (for example after bootstrap).
5. **Phase E — init.**  The plugin's `init()` callback receives fully live
   services. Commands, hooks, runtime callbacks, and non-persistent tables may
   be registered here, but `config_db` table registration is rejected because
   disk restoration has already run. Plugins that used Phase B finish their
   context setup here.
6. **Phase F — start.**  The plugin's `start()` callback starts plugin-owned
   workers and other active resources. After core runtime dependencies exist,
   ABI-8 plugins also receive `runtime_ready()` immediately before listener
   validation/start.

### Shutdown Sequence

1. The plugin's `stop()` callback is called.
2. The plugin should stop its threads, close sockets, and release resources.
3. ProxySQL unloads the `.so`.

## The Plugin Contract

A plugin must:

1. Be compiled as a shared library (`.so`) with the same C++17 toolchain as the
   ProxySQL core.
2. Export an `extern "C"` function named `proxysql_plugin_descriptor_v1`, which
   returns a pointer to a static `ProxySQL_PluginDescriptor` struct.
3. Export an `extern "C"` function named `proxysql_plugin_build_id_v1`, which
   returns the build identity of the ProxySQL it was built with. See
   [Build identity](#build-identity): a plugin loads only into that ProxySQL.

### ABI Header

All types are defined in `include/ProxySQL_Plugin.h`:

```cpp
#include "ProxySQL_Plugin.h"
```

### The Descriptor

```cpp
struct ProxySQL_PluginDescriptor {
    const char *name;                         // Human-readable plugin name
    uint32_t abi_version;                     // PROXYSQL_PLUGIN_ABI_VERSION (currently 20)
    proxysql_plugin_init_cb init;             // bool (*)(ProxySQL_PluginServices *)
    proxysql_plugin_start_cb start;           // bool (*)()
    proxysql_plugin_stop_cb stop;             // bool (*)()
    proxysql_plugin_status_json_cb status_json;  // const char *(*)()
    proxysql_plugin_register_schemas_cb register_schemas; // ABI 2+, optional
    proxysql_plugin_register_cli_options_cb register_cli_options; // ABI 6+, optional
    proxysql_plugin_early_action_cb early_action; // ABI 6+, optional
    proxysql_plugin_runtime_ready_cb runtime_ready; // ABI 8+, optional
};
```

| Field              | Type          | Description                                               |
|--------------------|---------------|-----------------------------------------------------------|
| `name`             | `const char*` | Plugin identifier, used in logging.                        |
| `abi_version`      | `uint32_t`    | Set from `PROXYSQL_PLUGIN_ABI_VERSION`. An ABI-20 core accepts generic plugin layouts 1–10, 13, 16, 17, 18, 19, and 20; a plugin that uses session or worker-thread objects directly must be layout 20. Layouts 11 and 12 are reserved and rejected. Layouts 14 and 15 are rejected because their by-value discovery payload is incompatible with ABI 16. The plugin's DEBUG tag must also match the core. See the ABI reference for the per-version matrix. |
| `init`             | callback      | Phase E — called with live services; register commands, hooks, and non-persistent tables here. Persistent `config_db` tables must have been declared through `register_schemas` in Phase B. |
| `start`            | callback      | Phase F — start threads, open sockets, load config.        |
| `stop`             | callback      | Called on shutdown.  Pairs with `init`, not `start`: if `init` returned true and `start` later failed, `stop` is still called so the plugin can release resources it allocated in `init`. |
| `status_json`      | callback      | Return a static JSON string describing plugin status. A static buffer may be rewritten by the next call: copy the text before calling again, and do not call it concurrently. |
| `register_schemas` | callback      | Phase B (ABI 2+).  Optional; leave null to skip Phase B entirely.  Services passed here have `register_table` / `register_command` / `register_command_alias` / `register_runtime_view` LIVE but DB-handle getters returning `nullptr`. |
| `register_cli_options` | callback | ABI 6+. Registers options before the one definitive core parse. |
| `early_action` | callback | ABI 6+. Runs once after Admin is live and may continue startup or request process exit. |
| `runtime_ready` | callback | ABI 8+. Runs after core runtime dependencies exist and before listener validation. |

Lifecycle and registration callbacks return `bool` (except `status_json`,
which returns `const char*`). `early_action` instead returns
`ProxySQL_PluginEarlyActionResult`: `continue_startup`, `exit_success`, or
`exit_failure`. Return `true` on success and `false` on failure from boolean
callbacks. A `false` return from `register_schemas`, `init`, or `start` causes
ProxySQL to exit.

#### ABI version

The checks in this section come after the [build identity](#build-identity)
check, so only a plugin built with this very ProxySQL reaches them.

`include/ProxySQL_Plugin.h` exposes a layout version and a build-mode tag:

- `PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION` is currently `20`.
- `PROXYSQL_PLUGIN_ABI_DEBUG_BIT` is bit 30. It is set when the plugin is
  compiled with `-DDEBUG` and clear otherwise.
- `PROXYSQL_PLUGIN_ABI_VERSION` combines those values. Its raw value is
therefore `20` in a release build and `0x40000014` in a DEBUG build.

Plugins MUST assign `abi_version` from `PROXYSQL_PLUGIN_ABI_VERSION` rather
than hard-coding either raw value. The loader first requires the DEBUG bit to
match the running core exactly, because DEBUG-only fields change core object
layouts. It then masks that bit. An ABI-20 core accepts generic plugin layouts
1–10, 13, 16, 17, 18, 19, and 20. Layouts 11 and 12 are reserved and rejected. Layouts 14 and
15 are rejected because their by-value discovery payload is incompatible with
ABI 16. A release plugin cannot load into a DEBUG core, or
vice versa, even when both use layout version 20.

ABI 20 changes no descriptor or services layout. It marks a change of the
core object layouts: on Linux, sessions and worker threads carry the state of
the event-driven worker loop (`doc/epoll-worker-loop/DESIGN.md`), which moves
the members declared after it. A plugin that only uses the descriptor and the
services is not affected and still loads at an older accepted layout. A plugin
that reads session or worker-thread objects directly must be rebuilt against
the ABI-20 headers: the loader enforces this for the in-tree plugins that do
so, `duckdb` and `genai`, and rejects them below layout 20. It cannot detect
it for other plugins.

The plugin named `aws` requires layout 16 or newer. Pre-integration AWS
binaries used conflicting layouts 10, 11, and 12, and ABI-14/15 builds use an
incompatible discovery payload. They must be rebuilt.
Upstream ABI-10 plugins retain their original `with_admin_db_lock` offset;
AWS services are appended at ABI 13 and discovery services at ABI 14.

Pre-chassis builds do not expose this API. Their legacy six-field descriptor
uses `abi_version = 1`. Accepted layouts through ABI 13 (1–10 and 13) remain
prefix-compatible.
ABI 16 intentionally rejects ABI 14 and 15 because their by-value discovery
payload cannot be converted safely through the unversioned callback. See
`ProxySQL_Plugin.h` for the exact rules.

### The Entry Point

```cpp
extern "C" const ProxySQL_PluginDescriptor *proxysql_plugin_descriptor_v1() {
    return &my_descriptor;
}
```

### Build identity

A plugin loads only into the ProxySQL it was built with: the same commit, and
the same choice of debug or release. There is no compatibility between builds.
A plugin compiles against the core's headers, which change from one commit to
the next and between debug and release; one built against other headers would
read the descriptor, the services and the core's objects at the wrong offsets.

The build identity is the version string of the commit, with `_DEBUG` appended
in a debug build. For example `4.0.9-152-g31ed9cc` and
`4.0.9-152-g31ed9cc_DEBUG`. It is what `proxysql --version` prints in a build
from scratch, such as a package. In a tree that is rebuilt after each commit,
`--version` can be some commits behind, because most objects are not rebuilt
at a new commit; the build identity always is.

A plugin reports the identity it was built with through a second exported
function:

```cpp
extern "C" const char *proxysql_plugin_build_id_v1();
```

A plugin does not write this function. It compiles
`plugins/plugin_build_id.cpp` into its shared library, with the same
`-DGITVERSION` and `-DDEBUG` as the core. The plugins in `plugins/` do so by
including `plugins/plugin_build_id.mk` in their Makefile, which also rebuilds
that one object at every new commit.

The loader calls `proxysql_plugin_build_id_v1()` first, before the descriptor,
and refuses the plugin when:

| Case | Error |
|------|-------|
| The string is not the core's | `plugin was built with ProxySQL <plugin's>, this is ProxySQL <core's>. ...` |
| The symbol is missing | `plugin does not say which ProxySQL build it belongs to (no proxysql_plugin_build_id_v1): ...` |

ProxySQL does not start with a configured plugin it refuses.

Consequences:

- Core and plugins are built together, by the same `PROXYSQL40=1 make` of the
  top-level Makefile, and are installed and upgraded together. A plain `make`
  builds no plugin.
- After a new commit, rebuild both. `PROXYSQL40=1 make` does so: the core's
  identity (`lib/ProxySQL_Build_Id.cpp`) and each plugin's are recompiled, then
  `proxysql` and the plugins are linked again. The unit tests carry the core's
  identity too and are linked again by their own target
  (`PROXYSQL40=1 make build_tap_tests`, or `PROXYSQL40=1 make build_tap_test_debug`).
- `make` run inside a plugin's directory (`make -C plugins/tcp_proxy PROXYSQL40=1`)
  takes the version for the identity from the top-level Makefile
  (`plugins/plugin_build_id.mk`). The plugin then loads into the core built from
  the top level at the same commit, when it gets the same debug/release flags.
- The identity covers the commit and debug/release. It does not cover changes
  that are not committed: after editing a core header, rebuild the plugins.

## Services Available to Plugins

During `init()`, the plugin receives a `ProxySQL_PluginServices` struct
containing function pointers the plugin can call:

```cpp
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
    // ABI 2 (PROXYSQL40) tail extensions:
    proxysql_plugin_register_query_hook_cb register_query_hook;
    proxysql_plugin_get_prometheus_registry_cb get_prometheus_registry;
    proxysql_plugin_register_command_alias_cb register_command_alias;
    // ABI 3 tail extension:
    proxysql_plugin_register_runtime_view_cb register_runtime_view;
    // ABI 7 tail extension:
    ProxySQL_PluginSecretResult (*put_secret)(...);
    ProxySQL_PluginSecretResult (*get_secret)(...);
    ProxySQL_PluginSecretResult (*erase_secret)(...);
    // ABI 8 tail extensions:
    bool (*set_listener_gate)(const ProxySQL_PluginListenerGate&);
    ProxySQL_PluginMysqlConfigResult (*apply_mysql_config)(
        const ProxySQL_PluginMysqlConfigPlan&);
    // ABI 9 tail extension:
    ProxySQL_PluginMysqlConfigResult (*apply_mysql_config_v2)(
        const ProxySQL_PluginMysqlConfigPlanV2&);
    // ABI 10 tail:
    bool (*with_admin_db_lock)(bool (*body)(void* opaque), void* opaque);
    // ABI 13 tail extensions (AWS integration):
    // live only while init() is running:
    proxysql_plugin_install_aws_iam_token_source_cb install_aws_iam_token_source;
    proxysql_plugin_get_aws_iam_limits_cb get_aws_iam_limits;
    proxysql_plugin_install_aws_metadata_provider_cb install_aws_metadata_provider;
    // live during register_schemas() and init():
    proxysql_plugin_refresh_mysql_aws_locality_stats_cb refresh_mysql_aws_locality_stats;
    // live only while init() is running:
    proxysql_plugin_uninstall_aws_iam_token_source_cb uninstall_aws_iam_token_source;
    // ABI 14 tail extensions (provider-neutral server discovery):
    // reserved: server modules are no longer supported; always returns false
    proxysql_plugin_register_server_module_cb register_server_module;
    proxysql_plugin_install_server_discovery_controller_cb install_server_discovery_controller;
    proxysql_plugin_uninstall_server_discovery_controller_cb uninstall_server_discovery_controller;
    proxysql_plugin_post_server_desired_set_cb post_server_desired_set;
    // ABI 15 managed-configuration callbacks omitted here; see the header.
    // ABI 17 tail extension (embedded execution, see the header):
    const ProxySQL_Embedded_ServiceV1* (*get_embedded_execution_service)() noexcept;
    // ABI 18 tail extension:
    bool (*validate_listener_interfaces)(const char* owner, const char* interfaces,
        std::string& error);
    // ABI 19 tail extension (raw table version is independently 2):
    const ProxySQL_RawBackendServiceV2* (*get_raw_backend_service)();
};
```

#### Managed configuration (ABI 15)

ABI 15 introduced the management-provider descriptor accessor and the configuration
lock/database/runtime callbacks declared in `ProxySQL_Plugin.h`. The complete
ABI-14 service prefix remains unchanged. Core reads the descriptor accessor only
for compatible layouts that include this tail; the separate
`ProxySQL_ManagedConfigurationServiceV1` contract stays at version 1. This is
layout history, not a statement that ABI-15 binaries can load into an ABI-16
core. Rebuild both plugins against the matching core headers and DEBUG setting.

Managed configuration does not include listener addresses or ports. Listener
configuration remains part of ordinary ProxySQL startup configuration; the
management adapter does not rebind, stage, persist, or restart listeners.

#### Typed server-discovery claims (ABI 16)

ABI 16 changes the server-discovery payload shared by a discovery controller
and core. `ProxySQL_ServerHostgroupClaim` now contains a typed native role
monitor configuration. Core materializes that claim in the corresponding
native topology table. The plugin owns endpoint inventory and attributes; the
native monitor owns writer/reader placement, failover, lag, health, and
shunning.

`ProxySQL_ServerRow` no longer contains `topology_role_epoch` or
`force_topology_role`. For an existing endpoint in a monitored pair, a desired
set updates inventory attributes but preserves the native monitor's current
hostgroup placement. The desired set supplies initial placement for a new
endpoint. A claim with monitor kind `none` leaves placement under plugin
control. In both cases, core preserves the effective runtime status of an
existing endpoint. The desired row status initializes only a new endpoint.
A runtime row in `OFFLINE_HARD` belongs to a server being removed (it lingers
until its used connections end) and counts as absent: its status and placement
are not preserved, and it is not kept in other claims. An endpoint live only
as `OFFLINE_HARD` takes the desired row and status.

An installed discovery controller with active claims owns the complete runtime
server inventory for its protocol. A desired set replaces its selected claimed
pair, preserves rows in other active claims, and removes runtime rows outside
all active claims. This convergence changes runtime only; it does not remove
rows from Admin MEMORY or disk.

A server reload follows the same ownership rule from the other side.
`LOAD MYSQL|PGSQL SERVERS TO RUNTIME`, a plugin configuration publication and
a Cluster pull keep the live runtime rows of hostgroups held by active claims
(except `OFFLINE_HARD` rows) and ignore configuration or peer rows in those
hostgroups. Kept servers are not re-created, their status and connection pools
survive, and the controller does not need to republish them. Hostgroups
outside every claim are still replaced by the reload. If keeping the live rows
fails, the change is rolled back, the error is logged and the reload replaces
the claimed hostgroups as it does for unclaimed ones.

The reload never rejects ignored rows (#6448). For each claimed hostgroup
with at least one ignored row it logs one warning with two counts, naming the
rows "configured" (Admin LOAD, managed install, plugin publication) or "peer"
(Cluster pull): servers that are not live, and live servers whose weight,
compression, max_connections, max_replication_lag, use_ssl, max_latency_ms,
comment, `gtid_port` (MySQL) or `OFFLINE_SOFT` / `OFFLINE_HARD` status differ.
A claimed hostgroup without ignored rows logs nothing. Such operator edits, for example
`UPDATE mysql_servers SET status='OFFLINE_SOFT'` followed by `LOAD`, have no
effect on a claimed hostgroup; ONLINE/SHUNNED differences belong to the
monitors and are not counted.

The reload of a managed discovery install keeps only the claims that the
install leaves unchanged: same hostgroups (including the blue/green pair),
role monitor kind, `writer_is_also_reader`, and for Aurora claims
`domain_name` and `aurora_port`. Fields of another monitor kind are ignored,
as claim validation ignores them. A removed or changed claim keeps nothing; a change of monitor
tuning alone keeps the rows. Releasing the claims keeps nothing. Core cannot
see that an unchanged claim now points at another database cluster: a
controller that re-targets the same hostgroups must release or change the claim
in a separate install, or accept that the old servers stay until its next
desired set replaces them.

The runtime snapshot published to the controller still carries the
configuration rows only; the live rows are not exposed through the plugin
service table. It is the accepted configuration/policy projection, not a live
health or inventory view: a deliberate configuration-only snapshot may differ
from the effective Hostgroups Manager retained managed inventory.

A save from runtime into Admin MEMORY follows the same rule: discovered
servers are runtime state, never configuration. `SAVE MYSQL|PGSQL SERVERS FROM
RUNTIME` and the save that follows a Cluster v1 or v2 pull (with
`cluster_mysql_servers_save_to_disk` / `cluster_pgsql_servers_save_to_disk`)
leave the `mysql_servers` / `pgsql_servers` rows of hostgroups held by the
active manager's claims, or by a retiring manager's claims until its
controllers release them, as they are, and save the runtime rows of every
other hostgroup. A SAVE in the retirement window therefore preserves those
rows, while a reload in that same window keeps nothing. After a
v1 pull those hostgroups keep the node's own rows; after a v2 pull they keep the
peer's configuration rows, which the pull wrote before loading. The
`runtime_mysql_servers` / `runtime_pgsql_servers` tables still show the live
rows. The scoped save of a desired set with `memory` or `memory_and_disk`
persistence is a separate path and still writes the rows it materializes.

Limits of this rule:

- Cluster: a node that installs a ready-made runtime resultset (Cluster v1 and
  v2 pulls, plugin configuration publication and restore) still stores and
  serves that resultset to its peers, with its checksum, although its runtime
  differs in claimed hostgroups. A peer without an active claim that pulls from
  it installs those rows, which are the source rows of that pull, not the live
  rows of the node it pulls from. The served rows are not rebuilt from the live
  table on purpose: a pulling peer installs them only if they hash to the
  advertised checksum, and changing that checksum restarts the epoch-driven
  pulls between nodes whose claimed rows differ.
- Startup: the boot-time load runs before plugins start, so it installs the
  saved configuration rows, as before. A controller that restarts while
  discovery fails therefore serves the saved rows of its hostgroups, if any;
  with runtime-only discovery they stay empty until the first desired set, as
  before this rule.
- Manager retirement: the active manager is unpublished before its controllers
  release their claims. A reload in that window keeps nothing, which the
  release that follows would also do.

These structures changed layout, so core accepts server-discovery controller
registration only from compatible plugins with layout 16 or newer. Build the controller and core from
matching headers and with the same DEBUG setting.

#### Listener validation (ABI 18)

`validate_listener_interfaces(owner, interfaces, error)` validates a semicolon-
separated list of numeric IPv4/IPv6 listener interfaces against the core-owned
snapshot of enabled core listeners and against other candidates in the list.
The owner is diagnostic only and never exempts a conflict. Empty interfaces
mean zero listeners. The service performs no SQL, DNS, bind, or listener mutation.
Phase B exposes a rejecting stub; normal init/start and Admin LOAD use the live
callback. Validation does not reserve ports or replace the final bind check.

#### Raw TCP backend service (ABI 19)

`get_raw_backend_service()` appends one service slot after the ABI-18 listener
validator, preserving every earlier offset. The getter is callable when present;
Phase B returns `nullptr`, while normal init/start and later return a borrowed,
process-resident `ProxySQL_RawBackendServiceV2` table with `version == 2`.
The raw table is independently versioned; chassis ABI 19 does not mean raw
service version 19. See `include/ProxySQL_PluginRawBackend.h` for the frozen V2
signatures.

`acquire` selects an actual MySQL/PgSQL HGM connection and returns one owned
handle plus a numeric endpoint from the existing DNS cache. The plugin owns the
socket; the core wrapper has no connected fd and remains in ConnectionsUsed
until `destroy`. Report exactly one connect outcome per attempt with
`connect_result` (zero for success, otherwise socket errno), and successful
backend wire bytes with `account_io`. `offline_hard` tests the sticky HARD latch;
other status changes do not terminate established streams. `destroy` retires and
destroys the handle exactly once and returns its final HARD latch; true forbids
retrying that accepted stream on another backend. Connections are never reused.
Only `acquire` may throw; callers must contain exceptions. Serialize calls for
one handle; different handles may run concurrently. Stop/join callers and
destroy all handles before the plugin's `stop()` returns.

#### `apply_mysql_config_v2` (ABI 9)

ABI 9 preserves the complete ABI-8 `ProxySQL_PluginMysqlConfigPlan` and rule
row. `ProxySQL_PluginMysqlConfigPlanV2` embeds that base plan and adds a
separate array of `{rule_id, attributes}` rows. Attributes must be JSON objects
and every ID must refer to one base-plan rule.

The callback is synchronous: the plugin owns the plan arrays and strings only
until the call returns. Core copies and validates them before taking locks, then
publishes storage and live MySQL state as one generation. Validation failure,
runtime failure, or transaction failure leaves the previous generation active.
Interfaces are the exception to live publication: they are merged into
`mysql-interfaces` in main and disk, but core never opens or closes MySQL
listeners at runtime. They take effect at the next startup, and core logs a
warning when the staged value differs from the active listeners.
Phase B provides a rejecting stub. ABI-8 plugins continue using the unchanged
V1 callback; ABI-9 plugins that require attributes should fail closed rather
than falling back and losing behavior.

The publisher takes Admin's global SQL mutex before its own locks. Do not call
it from an Admin command handler while that mutex is held. Release it first
through `ProxySQL_PluginCommandContext::release_admin_mutex`, as
`MYSQL ROUTER RECONCILE` does.

#### `with_admin_db_lock` (ABI 10)

`get_admindb()` and `get_statsdb()` return the same SQLite connections Admin
sessions use, and SQLite transaction state belongs to the connection. A plugin
thread that runs `BEGIN ... COMMIT` on those handles must run it inside
`with_admin_db_lock(body, opaque)`. The service holds Admin's global SQL mutex
while `body(opaque)` runs and returns its result. Otherwise the plugin's
transaction can absorb or roll back statements from a concurrent Admin session.
The callback must not throw, and it must not be called while the mutex is
already held, for example from an Admin command that has not released it.
Phase B provides a stub that returns false.

#### AWS integration services (ABI 13)

`install_aws_iam_token_source` allows an optional external provider to supply
IAM database-authentication tokens. The provider passes a newly allocated
source, a destroy callback, and an extra `dlopen()` handle. Core retains that
handle until all session leases drain, then destroys the source and closes the
module. A plugin must not call this callback outside `init()` or retain the
service pointer after initialization. Without an installed provider, IAM
authentication remains available as a policy but fails closed.

`install_aws_metadata_provider` installs an optional external asynchronous
metadata provider for MySQL locality selection. Core owns the retained lease
registry: new leases are rejected during shutdown, active manager/callback
leases drain, the provider's `shutdown()` and destroy callback run, and the
extra module handle closes last. Without an installed provider, locality uses
configured weights and reports the fixed `provider_unavailable` category.

`refresh_mysql_aws_locality_stats` projects the current MySQL-owned immutable
locality snapshot into a schema supplied by the calling plugin. It performs no
provider or network I/O and is live during `register_schemas()` so an external
provider can register its stats table and runtime-view callback together.
Public core deliberately registers no locality table on its own.

`uninstall_aws_iam_token_source` lets the same plugin roll back its IAM source
when a later initialization step fails. It rejects a null or different source,
stops new leases, drains active leases, destroys the source, and releases the
retained module handle before returning.

### Service Callbacks

#### `register_table`

```cpp
void register_table(const ProxySQL_PluginTableDef &def);
```

Register a SQLite table in one of ProxySQL's databases. Tables are created
automatically before `start()` is called. Persistent `config_db` registrations
are accepted only during Phase B `register_schemas`; calls from `init()` are
rejected because automatic disk restoration has already run.

```cpp
struct ProxySQL_PluginTableDef {
    ProxySQL_PluginDBKind db_kind;   // Which database: admin_db, config_db, or stats_db
    const char *table_name;          // Table name (e.g., "my_plugin_config")
    const char *table_def;           // CREATE TABLE statement
};
```

`ProxySQL_PluginDBKind` values:

| Value       | Database   | Purpose                                              |
|-------------|------------|------------------------------------------------------|
| `admin_db`  | In-memory  | Runtime/admin tables, queryable via admin interface  |
| `config_db` | On-disk    | Persistent configuration (survives restarts)         |
| `stats_db`  | In-memory  | Statistics/metrics tables                            |

**Requirement**: Every `config_db` table participates in automatic disk-to-memory
restore via `SELECT *` and must therefore have a same-name `admin_db` destination
with an identical table definition. Register the editable table in **both**
`admin_db` and `config_db`. Register a separate `runtime_`-prefixed
table in `admin_db` only — but treat it as an admin-side **projection**,
not as a tier the plugin maintains: declare it via `register_table`,
then declare a refresh callback for it via `register_runtime_view` (ABI
3+). The callback is invoked by the chassis before any admin SELECT
against the table. This mirrors the canonical core pattern (`mysql_users`
+ `runtime_mysql_users`, where `runtime_mysql_users` is repopulated from
the in-memory `MySQL_Authentication` state on demand).

#### `register_command`

```cpp
void register_command(const char *sql, proxysql_plugin_admin_command_cb cb);
```

Register an admin command handler. When a user issues the given SQL command
through the admin interface, ProxySQL calls the registered callback.

```cpp
ProxySQL_PluginCommandResult my_command(
    const ProxySQL_PluginCommandContext &ctx,
    const char *sql
);
```

**Important**: Command matching is case-insensitive with whitespace normalization.
Only register the canonical form (e.g., `"LOAD MYPLUGIN USERS TO RUNTIME"`).
Alias resolution (e.g., `"TO RUN"` → `"TO RUNTIME"`) must be handled in
`Admin_Handler.cpp` in the ProxySQL core — plugins only see the canonical form.

#### `log_message`

```cpp
void log_message(int level, const char *message);
```

Log a message through ProxySQL's logging system. The numeric levels match
ProxySQL's internal `proxy_*` severity scheme — anything other than 3 or 4 is
emitted as info:

| Level | Meaning |
|-------|---------|
| 3     | Error   |
| 4     | Warning |
| any other value | Info |

#### `get_admindb`, `get_configdb`, `get_statsdb`

```cpp
SQLite3DB *get_admindb();
SQLite3DB *get_configdb();
SQLite3DB *get_statsdb();
```

Return a pointer to the respective SQLite database. Use these to query and
modify plugin tables at runtime. These are valid only during `start()` and later
(not during `init()`).

#### `get_mysql_users_snapshot`, `get_mysql_servers_snapshot`, `get_mysql_group_replication_hostgroups_snapshot`

```cpp
SQLite3_result *get_mysql_users_snapshot();
SQLite3_result *get_mysql_servers_snapshot();
SQLite3_result *get_mysql_group_replication_hostgroups_snapshot();
```

Return a snapshot of ProxySQL's internal MySQL topology state. These allow a
plugin to access the current user list, server list, or group replication
hostgroups without directly coupling to internal data structures.

#### `register_runtime_view` (ABI 4+)

```cpp
struct ProxySQL_PluginRuntimeView {
    const char *table_name;
    void (*refresh)(SQLite3DB *db, void *opaque);
    void *opaque;
    ProxySQL_PluginDBKind db_kind;  // ABI 4: at tail, defaults to admin_db (0)
};

bool register_runtime_view(const ProxySQL_PluginRuntimeView &view);
```

Declare an admin-side **view** of plugin-module state. The named
`table_name` typically lives in `admin_db` (for `runtime_<something>`)
or `stats_db` (for `stats_<something>`), depending on `db_kind`. The
table holds no persistent rows — the chassis invokes `refresh(db,
opaque)` before any admin `SELECT` that references the table as a
whole identifier, passing the DB handle matching `db_kind`. The match
is case-insensitive but identifier-aware:
a query against `runtime_<table>_extra` (longer suffix) or
`stats_runtime_<table>` (longer prefix) does NOT trigger the refresh
for `runtime_<table>`. The refresh callback is expected to do
(typically) `BEGIN; DELETE FROM <table>; INSERT/REPLACE INTO
<table> ...; COMMIT;` from the module's own in-memory state.

The chassis deep-copies `table_name` so the plugin need not keep the
pointed-to string alive after registration. The callback pointer must
have static lifetime (typically a free function in the plugin `.so`).
`opaque` is plugin-owned and passed back unchanged on each invocation;
plugins that don't need it should pass `nullptr`.

Returns `true` on successful registration, `false` if `table_name` is
already registered (by this or another plugin) or if `refresh` is
`nullptr`.

`register_runtime_view` is live both during `register_schemas` (Phase B)
and `init` (Phase E). Plugins typically register views alongside the
editable tables they project. See the separation-of-duties contract
under [Admin Integration Patterns](#admin-integration-patterns) below
for why this exists.

## Admin Command Context and Result

### Context

```cpp
struct ProxySQL_PluginCommandContext {
    SQLite3DB *admindb;
    SQLite3DB *configdb;
    SQLite3DB *statsdb;
    void *admin_mutex_context;                 // ABI 5, optional
    void (*release_admin_mutex)(void *);       // ABI 5, optional
    void (*acquire_admin_mutex)(void *);       // ABI 5, optional
};
```

Passed to every command callback. Provides direct access to the three databases.
Commands that can wait for another Admin-interface consumer may use the three
ABI-5 fields to release the Admin global mutex for the blocking interval. Such
commands must call `acquire_admin_mutex(admin_mutex_context)` before returning.
The callbacks are null outside production Admin dispatch and must be checked as
a complete triplet. Ordinary commands should leave them unused.

### Result

```cpp
struct ProxySQL_PluginCommandResult {
    int error_code;       // 0 = success, non-zero = error
    uint64_t rows_affected;
    std::string message;  // Optional message (empty = no message)
};
```

Return a result from your command callback:
- `error_code == 0`: ProxySQL sends an OK packet to the client.
- `error_code != 0`: ProxySQL sends an error packet with the message.

## Minimal Plugin Example

This is a complete, minimal plugin that registers one table and one command:

```cpp
// my_plugin.cpp
#include "ProxySQL_Plugin.h"
#include <cstdio>

namespace {

ProxySQL_PluginServices* g_services = nullptr;

ProxySQL_PluginCommandResult handle_ping(const ProxySQL_PluginCommandContext&, const char*) {
    return {0, 0, "pong"};
}

bool my_init(ProxySQL_PluginServices *services) {
    g_services = services;

    // Register a configuration table
    ProxySQL_PluginTableDef table {
        ProxySQL_PluginDBKind::admin_db,
        "my_plugin_config",
        "CREATE TABLE my_plugin_config ("
        "  key VARCHAR NOT NULL PRIMARY KEY,"
        "  value VARCHAR NOT NULL DEFAULT ''"
        ")"
    };
    services->register_table(table);

    // Register an admin command
    services->register_command("MYPLUGIN PING", &handle_ping);

    return true;
}

bool my_start() {
    // Start threads, open sockets, etc.
    return true;
}

bool my_stop() {
    // Stop threads, close sockets, etc.
    return true;
}

const char* my_status_json() {
    return "{\"name\":\"my_plugin\",\"state\":\"running\"}";
}

const ProxySQL_PluginDescriptor my_descriptor = {
    "my_plugin",        // name
    1,                  // abi_version
    &my_init,           // init
    &my_start,          // start
    &my_stop,           // stop
    &my_status_json     // status_json
};

} // namespace

extern "C" const ProxySQL_PluginDescriptor *proxysql_plugin_descriptor_v1() {
    return &my_descriptor;
}
```

## Build Requirements

### Compiler Compatibility

Plugins **must** be compiled with the same C++ compiler and standard library as
the ProxySQL core. This is because `ProxySQL_PluginCommandResult` contains
`std::string`, which has an ABI that varies between compilers and standard
library versions. The safest approach is to build plugins within the ProxySQL
build tree.

### Example Makefile

```makefile
CXX      = g++
CXXFLAGS = -std=c++17 -shared -fPIC -O2
INCLUDES = -I$(PROXYSQL_SRC)/include
# The build identity of the ProxySQL this plugin is for: see "Build identity".
BUILD_ID = $(PROXYSQL_SRC)/plugins/plugin_build_id.cpp -DGITVERSION=\"$(GIT_VERSION)\"

my_plugin.so: my_plugin.cpp .build_version
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $< $(BUILD_ID)

# Rewritten only when the version string or the compiler flags change: the plugin is
# then built again, so that it never keeps the identity of an earlier commit, or of a
# release build after `-DDEBUG` was added.
.build_version: FORCE
	@printf '%s\n' '$(GIT_VERSION) $(CXXFLAGS)' | cmp -s - $@ || printf '%s\n' '$(GIT_VERSION) $(CXXFLAGS)' > $@
FORCE:

clean:
	rm -f my_plugin.so .build_version
```

Build, from the source tree of the ProxySQL the plugin is for, at the same
commit, with the version string that ProxySQL was built with (add `-DDEBUG` to
`CXXFLAGS` for a debug ProxySQL):

```bash
make PROXYSQL_SRC=/path/to/proxysql \
     GIT_VERSION="$(PROXYSQL40=1 make -s -C /path/to/proxysql print-build-version)"
```

### Linking

Plugins are loaded with `RTLD_NOW | RTLD_LOCAL`. They should not link against
`libproxysql.a` or any ProxySQL internal libraries. The plugin communicates
with ProxySQL exclusively through the callbacks in `ProxySQL_PluginServices`.

If a plugin needs SQLite3DB functionality (querying tables), it accesses it
through the `get_admindb()` / `get_configdb()` / `get_statsdb()` service
callbacks, not by linking against ProxySQL's SQLite wrapper.

## Admin Integration Patterns

### Separation of duties: Admin, the module, and the runtime view

ProxySQL's three-tier configuration model is, in storage terms:

```text
DISK (config_db)  ↔  MEMORY (admin_db editable tables)  ↔  RUNTIME (in-module state)
```

The crucial point is that **only the first two are persistent SQLite tables**.
"RUNTIME" is the plugin module's in-memory state — typically an object
guarded by its own mutex (e.g. `MysqlxConfigStore`). The
`runtime_<X>` table you register in `admin_db` is **not** module
storage; it is an admin-side **view** of module state, projected on
demand.

Therefore the canonical division of work is:

- **Admin** owns the editable tables (`<X>` in both `admin_db` and `config_db`).
- **The plugin module** owns the runtime state (an in-memory object).
- The `runtime_<X>` table in `admin_db` is repopulated by the plugin's
  refresh callback registered via `services.register_runtime_view(...)`.

Concretely:

| Command | What it does |
|---------|--------------|
| `LOAD <X> TO RUNTIME`   | Plugin reads the editable `admin_db.<X>` and hands rows to its module via a typed install API that swaps state under the module's lock. **Does not touch `runtime_<X>`.** |
| `SAVE <X> [FROM RUNTIME] TO MEMORY` | Plugin dumps its in-memory state and `REPLACE INTO`s the editable `admin_db.<X>`. **Does not read `runtime_<X>`.** |
| `LOAD <X> FROM DISK` / `SAVE <X> TO DISK` | Plain `BEGIN/DELETE/INSERT/COMMIT` between `config_db.<X>` and `admin_db.<X>`. No module involvement. |
| `SELECT ... FROM runtime_<X>` (admin port) | Chassis fires the registered refresh callback, which wipes `runtime_<X>` and re-projects the module's current state. |

This mirrors the core's own `MySQL_Authentication` / `runtime_mysql_users`
pattern (see `lib/ProxySQL_Admin.cpp::save_mysql_users_runtime_to_database`).

#### Disk-tier sync invariant

The disk-tier copies (LOAD/SAVE FROM/TO DISK) are still subject to the
**empty-source-must-still-clear-destination** rule. Run the
`DELETE`+`INSERT` unconditionally inside a single transaction and check
each `execute()` return; an empty source means "no rows", not "leave the
destination alone". PR #5643 fixed an early implementation that had
this wrong on the disk path.

The runtime path does not need this discipline because the module-side
install API is a typed swap, not a copy: replacing the in-memory state
with an empty set is a single atomic operation.

### Registering Admin Commands

Commands are registered with the canonical form. Aliases (e.g., `TO
RUN` for `TO RUNTIME`, `FROM MEM` for `FROM MEMORY`) are registered by
the plugin via `register_command_alias` (ABI 2+); the chassis resolves
incoming admin SQL to the canonical form before invoking the plugin's
callback. There is no longer a hardcoded alias ladder in
`Admin_Handler.cpp`.

### Table and view Registration Patterns

```cpp
// Editable configuration table: visible in both admin and config databases.
void register_config_table(ProxySQL_PluginServices& services,
                           const char* name, const char* def) {
    services.register_table({ProxySQL_PluginDBKind::admin_db, name, def});
    services.register_table({ProxySQL_PluginDBKind::config_db, name, def});
}

// Admin-side projection of module state. Declare the empty table in
// admin_db, then wire a refresh callback that reprojects from the
// module before any admin SELECT.
void register_runtime_view_table(ProxySQL_PluginServices& services,
                                 const char* name, const char* def,
                                 void (*refresh)(SQLite3DB*, void*),
                                 void* opaque) {
    services.register_table({ProxySQL_PluginDBKind::admin_db, name, def});
    services.register_runtime_view({name, refresh, opaque});
}

// Stats table: stats database only.
void register_stats_table(ProxySQL_PluginServices& services,
                          const char* name, const char* def) {
    services.register_table({ProxySQL_PluginDBKind::stats_db, name, def});
}
```

## Limitations

- **No hot-loading**: Plugins can only be loaded at startup. There is no
  `LOAD PLUGIN` command to load a plugin at runtime. ProxySQL must be restarted
  to add or remove plugins.
- **No dependency resolution**: Plugins are loaded in the order listed in
  `proxysql.cnf`. If one plugin depends on another, the dependency must be
  listed first.
- **Same build only**: A plugin loads only into the ProxySQL it was built
  with, same commit and same debug/release. See
  [Build identity](#build-identity).
- **ABI compatibility**: An ABI-20 core accepts generic plugin layouts 1–10,
  13, 16, 17, 18, 19, and 20. A plugin that uses session or worker-thread
  objects directly must be rebuilt at layout 20; the loader checks this only
  for `duckdb` and `genai`. Layouts 11 and 12 are reserved and rejected. Layouts 14 and 15
  are rejected because their by-value discovery payload is incompatible with
  ABI 16. The core also requires the `PROXYSQL_PLUGIN_ABI_DEBUG_BIT` setting to
  match exactly. Newly built plugins must set
  `abi_version = PROXYSQL_PLUGIN_ABI_VERSION`.
- **Compiler coupling**: Plugins must match the ProxySQL core's C++ compiler
  and standard library due to `std::string` in `ProxySQL_PluginCommandResult`.

## Reference Implementation

The MySQL X Protocol plugin (`plugins/mysqlx/`) is the reference implementation
of a full ProxySQL plugin. It demonstrates:

- Multi-file plugin structure with separate headers/sources
- Custom `Makefile` within the ProxySQL build tree
- Admin table registration (config + runtime + stats tables)
- Admin command handlers with the three-tier model
- Plugin-owned threads with listener sockets
- TLS integration via ProxySQL's global SSL context
- Connection pooling for backend connections
- A standalone test suite using a custom test harness

Key files:
- `plugins/mysqlx/src/mysqlx_plugin.cpp` — Plugin entry point and lifecycle
- `plugins/mysqlx/src/mysqlx_admin_schema.cpp` — Table and command registration
- `plugins/mysqlx/Makefile` — Build configuration
