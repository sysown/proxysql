# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

ProxySQL is a high-performance, protocol-aware proxy for MySQL (and forks like MariaDB, Percona Server) and PostgreSQL. Written in C++17, it provides connection pooling, query routing, caching, and monitoring. Licensed under GPL.

## Build Commands

The build system is GNU Make-based with a three-stage pipeline: `deps` → `lib` → `src`.

```bash
# Full release build (auto-detects -j based on nproc/hw.ncpu)
make

# Debug build (-O0, -ggdb, -DDEBUG)
make debug

# Build with ASAN (requires no jemalloc)
NOJEMALLOC=1 WITHASAN=1 make build_deps_debug && make debug && make build_tap_test_debug

# Build TAP tests (requires proxysql binary built first)
make build_tap_tests          # release
make build_tap_test_debug     # debug

# Clean
make clean                    # clean src/lib
make cleanall                 # clean everything including deps

# Build packages
make packages
```

### Feature Tiers

The same codebase produces three product tiers via feature flags:

| Tier | Flag | Version | Adds |
|------|------|---------|------|
| Stable | (default) | v3.0.x | Core proxy |
| Innovative | `PROXYSQL31=1` | v3.1.x | FFTO, TSDB |
| Plugin Chassis | `PROXYSQL40=1` | v4.0.x | Plugin loader + ABI (lifecycle, query-hook, shared Prometheus); builds and packages all v4.0 plugins including mysqlx and genai/MCP |

**`PROXYSQL40=1` implies `PROXYSQL31=1` which implies `PROXYSQLFFTO=1` and `PROXYSQLTSDB=1`.**
There is no separate `PROXYSQLGENAI` flag — `PROXYSQL40=1` builds and packages all v4.0 plugins (mysqlx, genai/MCP, anomaly detection). GenAI services live in `plugins/genai/` and load as a `.so` at runtime. The v4.0 core also links `sqlite-vec` and registers its SQLite extension independently of plugin selection.

### Building a tier — pass the flag on EVERY make, and clean when switching (IMPORTANT)

**CI never builds the bare default.** Every CI package/test build sets a tier flag: `PROXYSQL31=1` (v3.1) or `PROXYSQL40=1` (v4.0/genai) — see `.github/workflows/CI-*.yml`. Build with the tier you are targeting. **Bare `make` compiles the Stable tier with FFTO and TSDB left OUT** (`MySQLFFTO.cpp`/`PgSQLFFTO.cpp` are excluded and the `#ifdef PROXYSQLFFTO` symbols like `*_thread___ffto_max_buffer_size` are not defined). For most work, build `PROXYSQL31=1` (or `PROXYSQL40=1` if touching plugins/genai).

**The `deps` tree does NOT track the tier flag between invocations.** `lib/` and `src/` now do (see below), but dependency libraries produced under one tier are silently reused when you next build under a different tier (or against a tree someone else built under a different tier). The classic symptom is a link failure:

```
undefined reference to `mysql_thread___ffto_max_buffer_size'
undefined reference to `pgsql_thread___ffto_max_buffer_size'
```

This is **not** a real breakage and **not** a bug in the default build — it is a stale-object *tier mismatch* (e.g. an FFTO-enabled `libproxysql.a` linked against a `main.o` compiled without `PROXYSQLFFTO`). Do **not** "fix" it by dropping the tier flag.

`lib/Makefile` and `src/Makefile` now record the effective flag set in `obj/.build_flags` and
make every object depend on it, so a tier change forces a rebuild of `lib/` and `src/` rather
than reusing mismatched objects; `lib/Makefile` also recreates `libproxysql.a` from scratch, so
the objects dropped by a tier change do not linger in the archive. **The deps tree still carries
no such guard**: switching tier with `PROXYSQL31=1` set also needs `make cleanall`, otherwise the
dep libraries keep their old configuration.

Fix / avoid it by cleaning `deps` when the tier changes (`lib/` and `src/` now self-invalidate), and by passing the SAME tier flag on every make in a session:

```bash
# Switching tiers (or unsure what the tree was last built with): clean first.
make clean                       # clears lib/ + src/ objects and libproxysql.a
PROXYSQL31=1 make -j$(nproc)      # then build the tier you want, consistently
# If deps were built under a different tier, also: make cleanall  (rebuilds deps — slow)
```

### Never compile a single translation unit on its own (IMPORTANT)

The top-level `Makefile` does not export build flags to `lib/` as make variables. It passes them as **environment variables on the recursive make command line**:

```make
build_lib_debug_default:
	cd lib && OPTZ="${O0} -ggdb -DDEBUG" PROXYSQLCLICKHOUSE=1 PROXYSQLFFTO=... ${MAKE}
```

So a targeted invocation such as

```bash
make -C lib obj/MySQL_Protocol.oo     # WRONG — inherits none of the above
```

compiles that one file with the **release** flags (`-Wall -DENABLE_EPOLL`, no `-DDEBUG`) and drops the result into `lib/obj/`. On its own that is harmless — it is caught here:

```bash
make -C lib obj/MySQL_Protocol.oo                       # bad, but harmless
```

`lib/Makefile` and `src/Makefile` now write the effective flag set to a stamp file
(`obj/.build_flags`) that every object depends on, so the next real build sees the flag
change and rebuilds the whole object set instead of linking the poisoned object. The same
guard covers the `PROXYSQL31`/`PROXYSQL40` tier mismatch described above.

Without that guard, make would decide staleness by timestamp alone, and the mixed binary
would silently break because several central classes have `#ifdef`-conditional members and therefore **different layouts** depending on the flags: `MySQL_Protocol` (`#ifdef DEBUG bool dump_pkt`, `#ifdef PROXYSQL31 std::shared_ptr<...> caching_sha2_rsa_snapshot_`), `MySQL_Data_Stream`, and others. Every field after the first conditional one is then read at the wrong offset.

Observed symptom: SIGSEGV on **every** client connect, in the initial handshake.

```
Error: signal 11:
MySQL_Protocol::generate_pkt_initial_handshake(bool, void**, unsigned int*, unsigned int*, bool)
MySQL_Thread::listener_handle_new_connection(MySQL_Data_Stream*, unsigned int)
```

because `sess->client_myds->myprot.myds` resolves to a garbage pointer and
`(*myds)->myconn->scramble_buff[i] = c` (MySQL_Protocol.cpp) writes through it. A core dump
confirms it: faulting address `0x410`, base register `0`.

It is **not** a code bug, and chasing it as one wastes a lot of time. Recover with:

```bash
rm -rf lib/obj src/obj lib/libproxysql.a && make debug -j$(nproc)
```

Rule of thumb: to check that a file compiles, run the real target (`make debug`) or at minimum
pass the same environment the top-level Makefile would (`cd lib && OPTZ="${O0} -ggdb -DDEBUG" PROXYSQLCLICKHOUSE=1 make obj/Foo.oo`) — never a bare `make -C lib`. If a segfault appears in code you did not touch, check for flag mismatch before reading the code.

### Build Flags

- `NOJEMALLOC=1` — disable jemalloc
- `WITHASAN=1` — enable AddressSanitizer (requires `NOJEMALLOC=1`)
- `WITHGCOV=1` — enable code coverage
- `PROXYSQLCLICKHOUSE=1` — enabled by default in current builds

## Testing

Tests use TAP (Test Anything Protocol) with Docker-based backend infrastructure.

### Running TAP tests — DO NOT manually set up Docker containers

**ALWAYS use `run-tests-isolated.bash`**. It handles infrastructure setup, ProxySQL start, test execution, and cleanup. Never manually create Docker networks, start containers, or run init scripts — the runner does all of that.

**The proxysql binary under test must be a DEBUG build.** The isolated harness (`proxysql-tester.py`) issues debug-only admin commands (`LOAD DEBUG FROM DISK`, the `admin-debug` variable — both `#ifdef DEBUG`), so a release binary fails to (re)configure with errors like `Unknown global variable: 'admin-debug'` or `near "LOAD": syntax error`. Build with `make debug`, and pass the tier flag consistently (e.g. `PROXYSQL31=1 make debug`). The ProxySQL container runs the workspace-built binary, so after rebuilding, re-run `test/infra/control/start-proxysql-isolated.bash` to recreate **only** the ProxySQL container on the new binary (it leaves the backends up). A plain `ensure-infras.bash` will NOT pick up a rebuilt binary if ProxySQL is already running, and `docker restart` is not the supported mechanism.

```bash
# Set up infrastructure (backends + ProxySQL container)
WORKSPACE=$(pwd) INFRA_ID=dev-$USER TAP_GROUP=mysql84-g1 test/infra/control/ensure-infras.bash

# Run all tests for a TAP group
WORKSPACE=$(pwd) INFRA_ID=dev-$USER TAP_GROUP=mysql84-g1 test/infra/control/run-tests-isolated.bash

# Run a SINGLE test within a group — use the TEST_PY_TAP_INCL regex filter.
# DO NOT create a throwaway group to isolate one test; the test still lives in its
# real group and you just filter. (See test/infra/SKILL.md and test/infra/README.md.)
WORKSPACE=$(pwd) INFRA_ID=dev-$USER TAP_GROUP=legacy-g4 \
  TEST_PY_TAP_INCL="pgsql-reg_test_5866_result_format-t" \
  test/infra/control/run-tests-isolated.bash

# Swap in a rebuilt binary without tearing down backends
WORKSPACE=$(pwd) INFRA_ID=dev-$USER TAP_GROUP=mysql84-g1 test/infra/control/start-proxysql-isolated.bash

# Build test binaries first (requires proxysql binary)
make build_tap_tests          # release
make build_tap_test_debug     # debug
```

Available TAP groups are defined in `test/tap/groups/groups.json`. Group names follow the pattern `<infra>-g<N>` (e.g., `mysql84-g1`, `legacy-g2`, `pgsql16-g1`). `TEST_PY_TAP_INCL` is a regex matched against test names in the group — the documented way to run one test.

### DO NOT

- **DO NOT** manually create Docker networks (`docker network create`)
- **DO NOT** manually start containers (`docker start`, `docker run`)
- **DO NOT** run `docker-compose-init.bash` directly — use `ensure-infras.bash`
- **DO NOT** symlink build artifacts between worktrees — build in each worktree separately
- **DO NOT** copy source files between worktrees or repos
- **DO NOT** run `cd test/tap/tests && make` and expect tests to pass without infrastructure

### Test file conventions

Test files follow the naming pattern `test_*.cpp` or `*-t.cpp` in `test/tap/tests/`.

Test binaries are built via a pattern rule in `test/tap/tests/Makefile`: `make <testname>-t` compiles `<testname>-t.cpp` into `<testname>-t`. No special Makefile target is needed for new tests — just add the `.cpp` file and register it in `groups.json`.

### Reporting CI/test failures

**Test quality is paramount on this project. Never dismiss a CI failure as "pre-existing" or "flaky".** Those words are observations, not analyses, and using them as a conclusion lets real bugs survive.

When CI fails on a branch or PR:

1. **Read the actual failure.** Open the failing test log, the proxysql server log it produced, and the test source. Identify the specific assertion, timeout, crash, or non-zero exit. Quote the relevant lines in your report.
2. **State the root cause, not the symptom.** "Test X failed" is a symptom. The root cause is *why* — a race condition, a stale fixture, a resource leak, a protocol regression, an env mismatch, etc.
3. **Separate two distinct questions** and answer both with evidence:
   - *Did the current change cause this failure?* — answer via commit-by-commit reasoning and code-path analysis, not just by comparing baseline pass/fail rates.
   - *Is this test broken regardless of the current change?* — independent question. A failure that pre-dates the change is still a problem to fix or file, not a reason to merge over.
4. **If the root cause cannot be determined within the session**, say so explicitly and recommend the next investigation step (re-run with logs, instrument the test, file a tracking issue). Do not paper over uncertainty with "flaky".
5. **A repeatedly failing test is a higher-priority bug, not a lower one.** Recurrence is evidence that the failure mode is reproducible — that is exactly what makes it fixable.

## Architecture

### Build Pipeline

```
deps/          → builds 25+ vendored dependencies as static libraries
lib/           → compiles ~121 .cpp files into libproxysql.a
src/main.cpp   → links against libproxysql.a to produce the proxysql binary
```

### Dual-Protocol Design

MySQL and PostgreSQL share parallel class hierarchies with the same architecture but protocol-specific implementations:

| Layer | MySQL | PostgreSQL |
|-------|-------|------------|
| Protocol | `MySQL_Protocol` | `PgSQL_Protocol` |
| Session | `MySQL_Session` | `PgSQL_Session` |
| Thread | `MySQL_Thread` | `PgSQL_Thread` |
| HostGroups | `MySQL_HostGroups_Manager` | `PgSQL_HostGroups_Manager` |
| Monitor | `MySQL_Monitor` | `PgSQL_Monitor` |
| Query Processor | `MySQL_Query_Processor` | `PgSQL_Query_Processor` |
| Logger | `MySQL_Logger` | `PgSQL_Logger` |

### Core Components

- **Admin Interface** (`ProxySQL_Admin.cpp`, `Admin_Handler.cpp`) — SQL-based configuration via SQLite3 backend. Supports runtime config changes without restart. Schema versions tracked in `ProxySQL_Admin_Tables_Definitions.h`.
- **HostGroups Manager** — Routes connections based on hostgroup assignments. Supports master-slave, Galera, Group Replication, and Aurora topologies.
- **Query Processor** — Parses queries, matches against routing rules, handles query caching via `Query_Cache`.
- **Monitor** — Health-checks backends for replication lag, read-only status, and connectivity.
- **Threading** — Event-driven protocol workers use `poll()` with conditional `epoll` paths for idle handling; background services can use other mechanisms, including libev. `Base_Thread` provides shared worker infrastructure. See `doc/architecture.md` for execution contexts and ownership.
- **HTTP/REST** (`ProxySQL_HTTP_Server`, `ProxySQL_RESTAPI_Server`) — Metrics and management endpoints.

### Key Dependencies (in deps/)

- `jemalloc` — memory allocator
- `sqlite3` — admin config storage
- `mariadb-client-library` — MySQL protocol
- `postgresql` — PostgreSQL protocol
- `re2`, `pcre` — regex engines
- `libev` — event loop
- `libinjection` — SQL injection detection
- `lz4`, `zstd` — compression
- `curl`, `libmicrohttpd`, `libhttpserver` — HTTP
- `prometheus-cpp` — metrics
- `libscram` — SCRAM authentication

### Conditional Components

- **FFTO** (Fast Forward Traffic Observer) — `MySQLFFTO.cpp`, `PgSQLFFTO.cpp`
- **TSDB** — Time-series metrics with embedded dashboard
- **ClickHouse** — Native ClickHouse protocol support
- **GenAI / MCP / RAG / LLM services** — Implemented in `plugins/genai/` and
  loaded via `dlopen` when `plugins = ("genai")` is configured in `proxysql.cnf`.
  The service implementations are outside `libproxysql.a`; v4.0 builds also link
  the supporting `sqlite-vec` object into the executable and register it in core
  Admin initialization, even when the GenAI plugin is not selected. See
  [`src/Makefile`](src/Makefile#L188) and
  [`Admin_Bootstrap.cpp`](lib/Admin_Bootstrap.cpp#L775).

## Code Layout

- `include/` — All headers (.h/.hpp). Include guards use `#ifndef __CLASS_*_H`.
- `lib/` — Core library sources (~121 files). One class per file typically.
- `src/main.cpp` — Entry point, daemon init, thread spawning (~95K lines).
- `test/tap/` — TAP test framework and tests.
- `test/infra/` — Docker-based test environments.
- `.github/workflows/` — CI/CD pipelines (selftests, TAP tests, package builds, CodeQL). **See `doc/GH-Actions/README.md` for the architecture overview** — ProxySQL uses a two-branch caller/reusable split (`CI-*.yml` on the release branches, where GitHub runs the default branch's copy, `v3.1`; `ci-*.yml` on the `GH-Actions` branch) and the doc is the authoritative reference for how it fits together.

## Agent Guidelines

See `doc/agents/` for detailed guidance on working with AI coding agents:

- `doc/agents/invariants.md` — **Read first.** Product contracts (e.g. LOAD ... SERVERS TO RUNTIME never fails; Stable unchanged by v3.1/v4.0 work). Touching one is a design change that needs a maintainer decision — never a `fix(...)`.
- `doc/architecture.md` — Read before implementation or review; entry point to the module, execution, state-ownership and lifecycle references, with source and protocol/tier qualifications.
- `doc/agents/project-conventions.md` — ProxySQL-specific rules (directories, build, test harness, git workflow)
- `doc/agents/task-assignment-template.md` — Template for writing issues assignable to AI agents
- `doc/agents/common-mistakes.md` — Known agent failure patterns with prevention and detection

### Unit Test Harness

Unit tests live in `test/tap/tests/unit/` and link against `libproxysql.a` via a custom test harness. Tests must use `test_globals.h` and `test_init.h` — see `doc/agents/project-conventions.md` for the full pattern.

## Coding Conventions

- Class names: `PascalCase` with protocol prefixes (`MySQL_`, `PgSQL_`, `ProxySQL_`)
- Member variables: `snake_case`
- Constants/macros: `UPPER_SNAKE_CASE`
- C++17 required; conditional compilation via `#ifdef PROXYSQL31`, `#ifdef PROXYSQL40`, `#ifdef PROXYSQLFFTO`, `#ifdef PROXYSQLTSDB`, `#ifdef PROXYSQLCLICKHOUSE`. (`PROXYSQLGENAI` no longer guards any core code as of Step 7 of the GenAI plugin carve-out — it lives only inside `plugins/genai/` now.)
- Performance-critical code — consider implications of changes to hot paths
- RAII for resource management; jemalloc for allocation
- Pthread mutexes for synchronization; `std::atomic<>` for counters

## Agent skills

### Issue tracker

Issues and specs live in GitHub Issues for `sysown/proxysql`.
Before ticket operations, read `doc/agents/issue-tracker.md`.

### Triage labels

Use the five default triage labels.
Before triaging, read `doc/agents/triage-labels.md`.

### Domain docs

Use a single-context layout.
Before exploring the codebase, read `doc/agents/domain.md`.
