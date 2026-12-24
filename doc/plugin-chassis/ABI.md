# Plugin Chassis ABI Contract

This document is the canonical reference for what the chassis ABI promises to plugin authors and to the proxysql core. **Read this before reasoning about plugin-vs-core compatibility.** If anything here drifts from `include/ProxySQL_Plugin.h`, the header wins and this document is wrong — file an issue.

For the reviewer's guide that situates this in the larger PR, see [`REVIEW_GUIDE.md`](./REVIEW_GUIDE.md). For the API a plugin author writes against, see [`../PLUGIN_API.md`](../PLUGIN_API.md).

---

## 1. The two surfaces

The chassis exposes two ABI surfaces:

1. **Descriptor surface** — what a plugin's `.so` exports. Defined in `include/ProxySQL_Plugin.h`. Stable across feature tiers. Tail-extensible.
2. **Services surface** — what the chassis injects into the plugin (function pointers the plugin calls back through). Also defined in `include/ProxySQL_Plugin.h`. Also tail-extensible.

**A plugin loads only into the ProxySQL it was built with: the same commit and
the same choice of debug or release.** The loader checks this first, through
the plugin's `proxysql_plugin_build_id_v1()` (see "Build identity" in
[`../PLUGIN_API.md`](../PLUGIN_API.md)). There is no compatibility between
builds, so the layout rules below never decide whether a plugin from another
build loads: such a plugin does not reach them. They describe how the two
structs are laid out and read within one build, and they are what a plugin
of the same build is still checked against.

A plugin compiled against an accepted ABI layout version N is loadable by a
chassis of the same build that supports `PROXYSQL_PLUGIN_ABI_VERSION_MAX >= N`
and was built with the same `-DDEBUG` setting. Reserved and incompatible layouts are rejected as
described below. The reverse — a future plugin against an older chassis — is
rejected at load time.

---

## 2. The descriptor surface

The plugin exports two symbols. The first is its build identity, which the
loader checks before anything else. The plugin does not write it: it compiles
`plugins/plugin_build_id.cpp` into its `.so` (see "Build identity" in
[`../PLUGIN_API.md`](../PLUGIN_API.md)):

```c
extern "C" const char* proxysql_plugin_build_id_v1();
```

The second is the descriptor entry point, the one symbol the plugin's own code
defines:

```c
extern "C" const ProxySQL_PluginDescriptor* proxysql_plugin_descriptor_v1();
```

The function's return value is a pointer to a static `ProxySQL_PluginDescriptor` whose lifetime is tied to the `.so`'s lifetime. The chassis dereferences this pointer once the build identity has matched.

### `ProxySQL_PluginDescriptor` fields, in order

| Field | Type | Required? | Read by chassis when |
|---|---|---|---|
| `name` | `const char*` (non-null, non-empty) | yes | always |
| `abi_version` | `uint32_t` (`PROXYSQL_PLUGIN_ABI_VERSION`: layout plus DEBUG tag) | yes | always |
| `init` | function pointer | NULL allowed | Phase D |
| `start` | function pointer | NULL allowed | Phase E |
| `stop` | function pointer | NULL allowed | shutdown |
| `status_json` | function pointer | NULL allowed | when `SHOW PLUGIN STATUS` is implemented (not yet) |
| `register_schemas` | function pointer | NULL allowed | Phase B, **only when the masked layout version is >= 2** |
| `register_cli_options` | function pointer | NULL allowed | discovery, **only when the masked layout version is >= 6** |
| `early_action` | function pointer | NULL allowed | after Admin materialization, **only when the masked layout version is >= 6** |
| `runtime_ready` | function pointer | NULL allowed | immediately before listener validation, **only when the masked layout version is >= 8** |

**Rules:**

- The fields must appear in the order above. Reordering breaks ABI.
- Fields can only be **appended** in future ABI versions, never inserted in the middle.
- A NULL function pointer means "the plugin opts out of this phase". For example, a plugin with `start = nullptr` still loads and inits, but never spawns its own threads.
- The chassis MUST NOT read past the last field defined for the masked layout
  version. ABI-1 plugins do not have `register_schemas`; reading it would be an
  out-of-bounds access.

### Validation at load time

The chassis (`lib/ProxySQL_PluginManager.cpp:324–383`) enforces:

- `dlsym` resolves `proxysql_plugin_build_id_v1`, and the string it returns is
  the core's own build identity (`proxysql_core_build_id()`). Else: load fails,
  before anything else of the plugin is used. The error names both builds.
- `dlsym` resolves `proxysql_plugin_descriptor_v1`. Else: load fails.
- The function returns non-null. Else: load fails.
- `descriptor->name` is non-null and non-empty. Else: load fails.
- `descriptor->abi_version` has its `PROXYSQL_PLUGIN_ABI_DEBUG_BIT` masked.
  An ABI-20 core accepts generic plugin layouts 1–10, 13, 16, 17, 18, 19, and 20. Layouts 11
  and 12 are reserved and rejected. Layouts 14 and 15 are rejected because
  their by-value discovery payload is incompatible with ABI 16. Otherwise,
  loading fails with "unsupported plugin ABI version".
- The plugin named `aws` must use layout 16 or newer. Older AWS binaries used
  incompatible discovery payloads or conflicting service offsets and must be
  rebuilt before loading.
- The plugins named `duckdb` and `genai` must use layout 20 or newer: they use
  session and worker-thread objects directly, whose layouts changed in ABI 20.
- The descriptor's DEBUG tag must exactly match the running core. A release
  plugin cannot load into a DEBUG core, or vice versa.
- `descriptor->register_schemas`, if read at all, is read only when the
  masked layout version is at least `2u`.

### Current ABI version

```cpp
constexpr unsigned int PROXYSQL_PLUGIN_ABI_DEBUG_BIT = 0x40000000u;
constexpr unsigned int PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION = 20u;
constexpr unsigned int PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION_MAX = 20u;

#ifdef DEBUG
constexpr unsigned int PROXYSQL_PLUGIN_ABI_VERSION =
    PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION | PROXYSQL_PLUGIN_ABI_DEBUG_BIT;
#else
constexpr unsigned int PROXYSQL_PLUGIN_ABI_VERSION =
    PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION;
#endif
constexpr unsigned int PROXYSQL_PLUGIN_ABI_VERSION_MAX =
    PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION_MAX;
```

`PROXYSQL_PLUGIN_ABI_VERSION` is therefore `20` in a release build and
`0x40000014` in a DEBUG build. Plugins must use that constant rather than a
literal so the loader can validate both the layout and build mode.

ABI evolution so far:

- **ABI 1 → ABI 2:** appends `register_schemas` to the descriptor (four-phase lifecycle). ABI-1 plugins skip Phase B entirely.
- **ABI 2 → ABI 3:** descriptor layout is **unchanged**. The single addition is a `register_runtime_view` callback at the **tail of `ProxySQL_PluginServices`** (see §3 below). ABI-2 plugins keep loading on an ABI-3 core: their compiled-against `ProxySQL_PluginServices` simply ends one field earlier, and core never dereferences the trailing field for them. The accept range remains `[1, PROXYSQL_PLUGIN_ABI_VERSION_MAX]`.
- **ABI 3 → ABI 4:** `ProxySQL_PluginDescriptor` and `ProxySQL_PluginServices` layouts are **unchanged**. The change is in `ProxySQL_PluginRuntimeView`, which gains a `db_kind` field (`ProxySQL_PluginDBKind`) **appended at the tail** of the struct. The chassis now dispatches the correct DB handle (admindb/configdb/statsdb) to the refresh callback based on `db_kind`. ABI-3 plugins that initialize `ProxySQL_PluginRuntimeView` with `{table_name, refresh, opaque}` (3-field aggregate init) automatically get `db_kind = admin_db` (value 0) via zero-initialization of the trailing field — matching the pre-ABI-4 behaviour without any detection code.
- **ABI 4 → ABI 5:** `ProxySQL_PluginCommandContext` appends three optional
  Admin global-mutex handoff fields. A command that can wait for another Admin
  consumer may release the mutex during that wait and reacquire it before
  returning. ABI-4 plugins see the unchanged `{admindb, configdb, statsdb}`
  prefix and continue to load without using the new callbacks.
- **ABI 5 → ABI 6:** appends descriptor callbacks for CLI registration and a
  one-shot early action. The early action receives the definitive parsed option
  context after Admin is live.
- **ABI 6 → ABI 7:** appends encrypted put/get/erase secret callbacks to the
  services table. Phase B exposes rejecting stubs; later phases use the
  core-owned encrypted config store.
- **ABI 7 → ABI 8:** appends `runtime_ready` to the descriptor and listener-gate
  plus scoped MySQL configuration services to the services table. The ABI-8
  MySQL rule row, base plan, and `apply_mysql_config` callback are frozen.
- **ABI 8 → ABI 9:** appends `apply_mysql_config_v2` to the services table. Its
  V2 plan wraps the unchanged ABI-8 plan and carries query-rule attributes in a
  separate rule-ID-indexed array.
- **ABI 9 → ABI 10:** appends `with_admin_db_lock` to the services table. It
  runs a plugin callback under Admin's global SQL mutex. admindb and statsdb
  are single SQLite connections shared with Admin sessions, so a plugin thread
  must run any `BEGIN ... COMMIT` on them inside this callback (issue #6354).
  Scoped MySQL publication takes the same mutex internally.
- **ABI 11 and ABI 12:** reserved and rejected. Earlier AWS branch builds used
  these numbers for a services layout incompatible with upstream ABI 10.
- **ABI 10 → ABI 13:** appends the AWS integration services to the services
  table: IAM token-source install/uninstall and waiter sizing, the AWS
  metadata-provider install used by locality discovery, and the MySQL-owned
  AWS-locality statistics projection callback.
- **ABI 13 → ABI 14:** appends the provider-neutral server discovery
  services: `register_server_module`, discovery-controller install/uninstall,
  and desired-set submission. A controller is notified with a runtime
  snapshot after core has installed `LOAD MYSQL|PGSQL SERVERS TO RUNTIME`
  (or a Cluster pull); it observes the installation and can never reject or
  fail it (issue #6448).
  Server modules (plugin-owned server tables) were later removed because no
  plugin used them. `register_server_module` is now a **reserved slot**: it
  keeps its place so every later field keeps its offset, and it always points
  to a stub that logs a warning once and returns false without touching its
  arguments or calling the destroy callback. Called from `register_schemas` or
  `init`, the rejection also fails that phase, like any rejected registration.
- **ABI 14 → ABI 15:** appends the managed-configuration descriptor accessor
  and caller-held configuration lock, database and runtime-adapter callbacks.
  Descriptor accessor reads require layout 15 or newer. The separate managed
  service descriptor remains version 1.
- **ABI 15 → ABI 16:** changes the provider-neutral server-discovery payload.
  A hostgroup claim now selects a native role monitor and supplies that
  monitor's typed parameters. `ProxySQL_ServerRow` no longer carries
  `topology_role_epoch` or `force_topology_role`; desired sets publish server
  inventory, while the selected native monitor owns writer/reader placement.
  Because these are payload-layout changes rather than tail additions, core
  rejects ABI-14 and ABI-15 plugins at load time. Their services table already
  exposes the by-value desired-set callback, so allowing them to load would
  permit old-layout rows to cross the ABI boundary. ABI-13 and older plugins
  do not expose that callback and retain their compatible prefix.

- **ABI 16 → ABI 17:** appends `get_embedded_execution_service`, the versioned
  embedded execution service getter. Phase B returns `nullptr`; init/start and
  later return the `ProxySQL_Embedded_ServiceV1` descriptor. See
  [the embedded execution contract](../embedded-execution-plugin-contract.md).
- **ABI 17 → ABI 18:** appends `validate_listener_interfaces`, a read-only numeric
  listener conflict validator against the core reservation snapshot. The owner
  string is diagnostic only; it never exempts conflicts. Empty interfaces mean
  zero listeners. Phase B rejects calls; init/start and Admin LOAD use the live
  callback. It performs no SQL, DNS, bind, or core listener mutation.
- **ABI 18 → ABI 19:** appends `get_raw_backend_service` after the listener
  validator without changing any earlier offset. Phase B returns `nullptr`;
  init/start and later borrow the process-resident raw backend V2 service table
  (`version == 2`). The plugin owns sockets and one handle per acquired actual
  HGM connection, reports connect outcomes and wire bytes, and destroys each
  handle exactly once. Only acquire may throw. Calls on one handle are serialized.
  OFFLINE_HARD is sticky; destroy returns the final HARD latch, which forbids
  retry of that accepted stream. Join callers and destroy handles before stop
  returns. See [the raw service contract](../PLUGIN_API.md#raw-tcp-backend-service-abi-19)
  and `include/ProxySQL_PluginRawBackend.h` for the full frozen V2 signatures.
- **ABI 19 → ABI 20:** no descriptor or services change. The core object layout
  changes: on Linux, v4.0 `Base_Session` gains `Epoll_Session_State` as its last
  member (moving every `MySQL_Session`/`PgSQL_Session` member after the base
  subobject), and `Base_Thread`/`ProxySQL_Poll` gain epoll-mode members (see
  `doc/epoll-worker-loop/DESIGN.md`). Descriptor-and-services-only plugins stay
  loadable at older layouts; `duckdb` and `genai`, which use those objects
  directly, must be layout 20.

Future ABI versions append fields. The chassis bumps the layout/version
constants and gates each new field's read on the masked layout version being
at least N.

---

## 3. The services surface

When the chassis calls into the plugin (Phase B `register_schemas`, Phase D `init`, Phase E `start`, shutdown `stop`), it passes a `const ProxySQL_PluginServices*`. The plugin uses this to call back into the core: registering tables/commands, registering query hooks, getting DB handles, logging.

### Phase-availability matrix

The services struct is the **same shape** in every phase, but some function pointers behave differently depending on which phase the plugin is in. This is the single most surprising thing about the chassis; get it wrong and you get a phantom-success that breaks at runtime.

| Service field | Phase B (`register_schemas`) | Phase D (`init`) | Phase E (`start`) | Steady state |
|---|---|---|---|---|
| `register_table` | live | live | n/a | n/a |
| `register_command` | live | live | n/a | n/a |
| `register_command_alias` | live | live | n/a | n/a |
| `log_message` | live | live | live | live |
| `get_admindb` | **returns nullptr** | live | live | live |
| `get_configdb` | **returns nullptr** | live | live | live |
| `get_statsdb` | **returns nullptr** | live | live | live |
| `register_query_hook` | **returns false (warn)** | live | n/a | n/a |
| `get_prometheus_registry` | live | live | live | live |
| `register_runtime_view` (ABI 3+) | live | live | n/a | n/a |
| encrypted secret callbacks (ABI 7+) | rejecting stubs | live | live | live |
| `set_listener_gate` (ABI 8+) | rejecting stub | live | live | live |
| `apply_mysql_config` (ABI 8+) | rejecting stub | live | live | live |
| `apply_mysql_config_v2` (ABI 9+) | rejecting stub | live | live | live |
| `with_admin_db_lock` (ABI 10+) | rejecting stub (returns false) | live | live | live |
| `get_embedded_execution_service` (ABI 17+) | returns nullptr | V1 descriptor | V1 descriptor | V1 descriptor |
| `validate_listener_interfaces` (ABI 18+) | rejecting stub | live | live | live |
| `get_raw_backend_service` (ABI 19+) | returns nullptr | V2 table | V2 table | V2 table |

Reasons:

- **DB handles in Phase B** — the admin module hasn't initialized yet, so the SQLite handles don't exist. Returning a nullptr from a stub is safer than not installing the function pointer (a misbehaving plugin sees a nullptr return instead of crashing on a null function pointer call).
- **`register_query_hook` in Phase B** — query hooks are registered in `commands_` / `mysql_query_hook_` / `pgsql_query_hook_`, which Phase D writes and workers read lock-free. Phase B is too early; the plugin is told "no" and warned.
- **`register_runtime_view` in Phase B** — runtime views are typically declared alongside the editable tables they project, so the callback is wired live in BOTH `services_phase_b_` and `services_` (Phase D). Plugins may also register from `init`.
- **Registration after Phase D** — the chassis does not currently support live registration. Once Phase D returns, `register_table` / `register_command` / `register_runtime_view` are not called by anyone. This is by design — see §6 for the worker-thread visibility argument.

### Field stability

The services struct is **tail-extensible**. The chassis fills the struct in declaration order and the plugin reads what it knows about. A plugin compiled against ABI 2 still loads on the current chassis: its compiled-against `ProxySQL_PluginServices` ends at `register_command_alias` and the chassis simply doesn't dereference the trailing `register_runtime_view` for that plugin. Same rule applies for any future ABI-N additions.

The reverse — a future plugin trying to call a field that doesn't exist on the
current chassis — would crash. The chassis prevents this by rejecting plugins
whose masked layout version exceeds `PROXYSQL_PLUGIN_ABI_VERSION_MAX`.

### ABI-9 scoped MySQL publication

`ProxySQL_PluginMysqlConfigPlanV2` embeds a complete, byte-for-byte unchanged
`ProxySQL_PluginMysqlConfigPlan` and adds an array of
`ProxySQL_PluginMysqlRuleAttributesRow { rule_id, attributes }`. Every rule ID
must identify exactly one rule in the base plan. Duplicate or unknown IDs, null
values, and attributes that are not valid JSON objects are rejected before any
publication lock is acquired.

The plan and every pointed-to string are borrowed only for the synchronous
callback. Core deep-copies and validates them before locking. Successful
publication applies the base rows and attributes as one generation to Admin
memory, config disk, and live MySQL runtime. Any staging, commit, or runtime
failure restores the previous complete runtime and storage state. Operator
objects outside the caller's ownership ledger are preserved.

ABI-8 plugins continue to call `apply_mysql_config`; their rule attributes are
empty and their compiled row stride is unchanged. An ABI-9 plugin that requires
attributes must check `apply_mysql_config_v2` and fail closed when it is absent;
it must not silently fall back to V1.

---

## 4. C++ ABI coupling — read this carefully

The chassis ABI is **not pure C**. It uses `std::string` and `prometheus::Registry*` in callback signatures (specifically `ProxySQL_PluginQueryHookPayload`, `ProxySQL_PluginCommandResult`, `get_prometheus_registry`). This means:

> **Plugins MUST be compiled with the same C++ standard library and the same prometheus-cpp version as the proxysql core.**

In practice, this means a plugin .so should be:
- Compiled with the same `-std=c++17` flag.
- Linked against the same libstdc++ ABI.
- Compiled with the same prometheus-cpp headers (the chassis vendors prometheus-cpp under `deps/prometheus-cpp`; plugins should source from the same).
- Compiled with **matching feature-tier flags** (`-DPROXYSQL40 -DPROXYSQL31 -DPROXYSQLFFTO -DPROXYSQLTSDB -DPROXYSQLGENAI`). Mismatched tier flags silently change struct layouts in `ProxySQL_PluginDescriptor` / `ProxySQL_PluginServices` because some inline `#ifdef` blocks add fields. The mysqlx plugin Makefile pulls these from the environment and propagates them; the top-level Makefile sets them from the build flag.

The mysqlx plugin Makefile (`plugins/mysqlx/Makefile:56–61`) carries an explicit comment about this. The CI workflow `.github/workflows/CI-mysqlx.yml` passes the flags explicitly to the sub-make.

### Hidden-visibility hardening

The mysqlx plugin is built with `-fvisibility=hidden -fvisibility-inlines-hidden`. Only `proxysql_plugin_descriptor_v1` is exported (it's `extern "C"`). This:

- Prevents ODR collisions with the proxysql core.
- Avoids leaking template instantiations across the dlopen boundary.
- Makes RTLD_LOCAL meaningful — without hidden visibility, the plugin's symbols are still in the .so's dynsym table even if dlopen says they're local.

Plugin authors should follow the same pattern.

### `dlopen` mode

The chassis loads with `RTLD_NOW | RTLD_LOCAL`. This means:

- `RTLD_NOW`: all symbols are resolved at load time. A plugin with unresolved symbols fails to load (rather than crashing on first use).
- `RTLD_LOCAL`: the plugin's symbols are not added to the global namespace. Two plugins that happen to define the same symbol name don't collide. But: this also means the plugin cannot rely on transitive dependencies of the proxysql binary being visible — if the plugin needs `libzstd`, it must link `libzstd` itself (statically is recommended; the mysqlx plugin does this).

---

## 5. Separation of duties between Admin and the plugin module

This is the central behavioural contract for chassis-driven LOAD/SAVE commands. It is documented in full at the bottom of `include/ProxySQL_Plugin.h` and at length in `doc/PLUGIN_API.md`. Briefly:

- **Admin** owns the editable, persistent configuration tables (e.g. `mysqlx_users`, `mysqlx_routes`).
- The **plugin module** owns the runtime state — typically an in-memory snapshot kept under its own mutex (e.g. `MysqlxConfigStore`).
- The `runtime_<X>` table in `admin_db` is **not module storage**; it is an admin-side **view** of module state, projected on demand by a callback the plugin registers via `services.register_runtime_view(...)`.

Therefore:

- `LOAD <X> TO RUNTIME` reads the editable admin table and hands the rows to the module via a typed install API that swaps state under the module's own lock. It MUST NOT touch `runtime_<X>`.
- `SAVE <X> [FROM RUNTIME] TO MEMORY` dumps the module's in-memory state and `REPLACE INTO`s the editable admin table. It MUST NOT read `runtime_<X>`.
- `runtime_<X>` is repopulated by the registered refresh callback before any admin SELECT touches it. Admin's pre-SELECT hook walks every registered view and invokes the callback for any view whose table name is referenced as a whole identifier in the SQL query (case-insensitive; identifier-aware, so `runtime_<X>_extra` or `stats_runtime_<X>` do not match `runtime_<X>`).

Disk-tier copies (`LOAD <X> FROM DISK`, `SAVE <X> TO DISK`) are the exception: those DO copy between configdb and admindb persistent tables, and they remain plain `BEGIN/DELETE/INSERT/COMMIT` with checked rollback. For those, the **empty-source-must-still-clear-destination** rule still applies — a `DELETE FROM mysqlx_users; SAVE MYSQLX USERS TO DISK;` must leave the disk table empty, not preserve the previous rows. PR #5643 fixed an early mysqlx implementation that omitted the unconditional DELETE on the disk path.

The reference for the runtime-view path is `plugins/mysqlx/src/mysqlx_admin_schema.cpp` (each `load_<X>_to_runtime` callback calls `MysqlxConfigStore::install_<X>_from_admin`; each `save_<X>_from_runtime` calls `save_<X>_to_admin_table`; four free `refresh_<X>_runtime_view` callbacks are wired via `services.register_runtime_view`).

---

## 6. Concurrency model and lifecycle invariants

The chassis is single-threaded during startup and shutdown but multi-threaded during steady-state. The boundary is:

- Phase A → B → C → D → E run **on the main thread**, in order, with no concurrent access to `commands_`, `mysql_query_hook_`, `pgsql_query_hook_`, or `tables_` on the manager.
- After Phase E returns, **the main thread is done**. Worker threads (created by `start`) take over.
- Workers read `commands_` and `*_query_hook_` via `proxysql_dispatch_configured_plugin_*` and `proxysql_has_configured_plugin_query_hook`. The first goes through `g_active_plugin_manager_mutex` (a `std::shared_mutex` — readers share, writers take unique). The second is plain atomic load and is documented to allow false positives.

**The single load-bearing invariant:** Phase D must finish before any worker thread takes the lock-free read path. If it didn't — if `start` returned and workers began running before Phase D's writes to `commands_` settled — workers' plain reads would race the manager's plain writes from Phase D. The chassis enforces this by not calling `start_all` until `init_all` has returned.

`stop` runs on the main thread again, after worker threads have been signaled to exit. Plugins must ensure their `stop` callback waits for any threads it spawned in `start`.

### Lifecycle pairing

Critical: **`stop` pairs with `init`, not with `start`.** Concretely:

- If a plugin's `init` succeeds and `start` then fails, `stop` STILL runs.
- If a plugin's `init` fails, `stop` does NOT run.
- If a plugin's `init` fails for plugin B in a multi-plugin load, plugin A's `stop` still runs (because A's init succeeded).

This is the only correct teardown discipline — `start` failures must release whatever `init` acquired.

Verified by `test/tap/tests/unit/plugin_manager_unit-t.cpp:test_multi_plugin_start_failure_stops_started`.

---

## 7. ABI versioning rules

The chassis follows these rules for ABI evolution:

1. **Increment `PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION` and its maximum for any descriptor or services change.**
2. **Append, never insert.** New fields go at the end of the relevant struct.
3. **Gate every new field's read.** Compare N with the masked layout version,
   never the raw DEBUG-tagged `abi_version`.
4. **Plugins set their own `abi_version` to whatever their compile-time header had.** This is the contract for "what fields I have". The chassis's `PROXYSQL_PLUGIN_ABI_VERSION_MAX` is the contract for "what fields I know how to read".
5. **A future ABI N must not change the layout of fields that exist at ABI N-1.** Otherwise an older plugin stops being loadable.

The current public API surface (`ProxySQL_PluginDescriptor` + `ProxySQL_PluginServices` + the query-hook payload/result/action types) is **not yet versioned individually**. A future change might (e.g.) add a `ProxySQL_PluginServices_v3` for the second wave of services. The chassis is structured so this addition is a tail-append on the descriptor (`new_services` field) rather than a new struct.

### What can the chassis do, but plugins should not?

The chassis can:
- Pass `nullptr` as a service pointer to indicate "this service is unavailable in this phase". Plugin code must null-check.
- Reject a plugin whose layout version or DEBUG tag is unrecognised. Plugins
  must accept this and exit cleanly.
- Tear down a plugin (`stop` + `dlclose`) at any time after `init` succeeded.

Plugins must NOT:
- Cache `services` pointers across phases. The struct may differ between phases (Phase B vs Phase D services are two distinct objects in the chassis; they happen to be ABI-compatible but the function pointers differ).
- Hold references to `SQLite3DB*` past `stop`. After `stop` returns, the admin module may tear down the DB.
- Spawn threads outside `start`. The chassis only signals workers via the worker-shutdown path triggered by `stop`; threads created elsewhere have no clean shutdown.
- Modify their own descriptor at runtime. The chassis caches the pointer.

---

## 8. Reference: minimal plugin skeleton

```cpp
#include "ProxySQL_Plugin.h"
#include <atomic>

static std::atomic<bool> g_running{false};

static bool my_init(const ProxySQL_PluginServices* services) {
    services->log_message(0, "my_plugin: init");
    // ... acquire resources, register query hooks, etc.
    return true;
}

static bool my_register_schemas(const ProxySQL_PluginServices* services) {
    static const char* my_table_ddl =
        "CREATE TABLE IF NOT EXISTS my_plugin_config ("
        "  name TEXT PRIMARY KEY, value TEXT)";
    ProxySQL_PluginTableDef def{"my_plugin_config", my_table_ddl, ProxySQL_PluginDBKind::admin_db};
    services->register_table(def);
    return true;
}

static bool my_start(const ProxySQL_PluginServices* services) {
    g_running.store(true);
    // spawn whatever threads/listeners the plugin needs
    return true;
}

static bool my_stop(const ProxySQL_PluginServices* services) {
    g_running.store(false);
    // join threads, close listeners
    return true;
}

static const ProxySQL_PluginDescriptor descriptor = {
    "my_plugin",                          // name
    PROXYSQL_PLUGIN_ABI_VERSION,          // 20 release, 0x40000014 DEBUG
    my_init,                              // init   (Phase D)
    my_start,                             // start  (Phase E)
    my_stop,                              // stop
    nullptr,                              // status_json (not yet implemented)
    my_register_schemas                   // register_schemas (Phase B)
};

extern "C" const ProxySQL_PluginDescriptor* proxysql_plugin_descriptor_v1() {
    return &descriptor;
}
```

That's the minimum source of a chassis-aware plugin. Its build also compiles
`plugins/plugin_build_id.cpp` into the `.so`, as every plugin Makefile in the tree
does by including `plugins/plugin_build_id.mk`: without it the loader refuses the
plugin. The mysqlx plugin is the reference for how this scales up — see [`REVIEW_GUIDE.md`](./REVIEW_GUIDE.md) §5 and [`FILE_CHANGES.md`](./FILE_CHANGES.md) areas A–L.

---

## 9. Versioning discipline going forward

Anyone extending the chassis ABI in the future must:

1. Bump `PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION` and
   `PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION_MAX` in `include/ProxySQL_Plugin.h`.
2. Append the new field at the END of the relevant struct.
3. Gate every read of the new field on the masked layout version being at
   least `NEW_VERSION`.
4. Update [`PLUGIN_API.md`](../PLUGIN_API.md) with the new field's contract.
5. Update this document's §2 (descriptor) or §3 (services) to add a row for the new field.
6. Add a unit test in `test/tap/tests/unit/plugin_lifecycle_unit-t.cpp` (or wherever appropriate) that exercises (a) a plugin compiled at the previous ABI version still loads and runs, and (b) the new field is reachable when set.

If a future change ever needs to break ABI compatibility — i.e., it cannot be expressed as a tail-append — that's a hard rebuild for every shipped plugin and should be deferred until a major version bump.
