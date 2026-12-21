# ProxySQL Unified CI Infrastructure

This directory contains the self-contained infrastructure configurations and control scripts for the ProxySQL **Unified CI System**. It enables high-concurrency, isolated test environments using **Docker-outside-of-Docker (DooD)** and **Pure Network Isolation**.

---

## 0. Pre-requirement: Building the CI Base Image

The ProxySQL control plane and test runner use a standardized toolbelt image: `proxysql-ci-base:latest`. This image **must be built locally** before starting any infrastructure:

```bash
cd test/infra/docker-base
docker build --network host -t proxysql-ci-base:latest .
cd ../../../
```

**Note:** Using `--network host` is recommended if you encounter DNS resolution hangs during the build process.

---

## 0.1. Building ProxySQL (Debug Mode)

Some tests require ProxySQL to be compiled in debug mode (e.g., for `LOAD DEBUG FROM DISK` support). If you encounter errors like `near "LOAD": syntax error` when the test runner tries to execute `LOAD DEBUG FROM DISK`, you need to rebuild ProxySQL in debug mode:

```bash
export PROXYSQLGENAI=1
make -j$(nproc) build_deps && make -j$(nproc) debug && make -j$(nproc) build_deps && make -j$(nproc) build_tap_test_debug
```

This will:
1. Build all dependencies
2. Compile ProxySQL with debug symbols and the DEBUG module enabled
3. Rebuild dependencies (if needed for debug mode)
4. Build TAP test executables in debug mode

**Note:** After rebuilding, restart your infrastructure with a fresh `INFRA_ID` to use the new binary.

---

## 0.2. Simulator-backed TAP groups

Groups whose name starts with `cluster_sim_` exercise simulator-specific
ProxySQL paths gated by compile-time `#ifdef` flags. State is driven either by
the in-repo `test/deps/cluster_simulator` process or directly by TAP helpers
through SQLite3-server, as in RDS BGD. The ProxySQL binary **must** be built with
the matching flag or state mutations become no-ops and tests fail silently.

| Simulator group             | Required build target     |
|-----------------------------|---------------------------|
| `cluster_sim_aurora-g<N>`   | `make testaurora`         |
| `cluster_sim_galera-g<N>`   | `make testgalera`         |
| `cluster_sim_group_repl-g<N>` | `make testgrouprep`       |
| `cluster_sim_read_only-g<N>` | `make testreadonly`       |
| `cluster_sim_repl_lag-g<N>` | `make testreplicationlag` |
| `cluster_sim_rds_bgd-g<N>` | `make test_rds_bgd`        |

Each target sets the corresponding `-DTEST_<FAMILY>` flag on the ProxySQL src
and lib builds and builds the TAP artifacts. Targets backed by
`test/deps/cluster_simulator` build that process as well. A plain `make` is
**not sufficient** for these groups.

---
## 1. Core Concepts

The Unified CI system is designed around three pillars:
1.  **Isolation**: Every test run uses a unique `INFRA_ID`. This ID namespaces all Docker containers and networks, allowing multiple developers or CI jobs to run on the same host without port collisions.
2.  **Parity**: The exact same scripts and configurations are used in Jenkins, local development, and by AI agents.
3.  **Automation**: Provisioning of backends (MySQL, MariaDB, etc.) and their registration into ProxySQL is fully scripted via dynamic SQL templates.

---

## 2. Manual Execution Guide

The infrastructure management and test execution are strictly separated.

### Step 1: Global Setup

**IMPORTANT:** `INFRA_ID` must be unique for each test run to avoid conflicts. Use a timestamp to ensure uniqueness:

```bash
export WORKSPACE=$(pwd)
export INFRA_ID="test-$(date +%s)"   # Unique ID using timestamp
export TAP_GROUP="mysql84-g1"
source test/infra/common/env.sh
```

**Why unique INFRA_ID?**
- Prevents port collisions when multiple tests run on the same host
- Ensures clean isolation between test environments
- Avoids conflicts with existing Docker containers and networks

### Step 2: Start ProxySQL & Backends
You can use the helper script to automatically start all required components for a group:
```bash
./test/infra/control/ensure-infras.bash
```
*This script will start ProxySQL and then iterate through the `infras.lst` of the specified group.*

### Step 3: Run TAP Tests
The test runner script will **verify** that all required containers are running before starting. 

```bash
./test/infra/control/run-tests-isolated.bash
```

### Step 4: Teardown
Destroy ProxySQL and the backends of the group, with `INFRA_ID` and `TAP_GROUP` still exported from Step 1:
```bash
./test/infra/control/destroy-infras.bash
```

Destroying keeps the log and data directories under `ci_infra_logs/`, so they can still be read (CI uploads them as artifacts after this step). This is why Step 1 uses a new `INFRA_ID` for every run, as CI does. To reuse an `INFRA_ID` instead, remove its directories first. Do this only after the destroy printed no `WARNING` and `docker ps --filter "name=${INFRA_ID}"` lists no container: a backend that is still running keeps using them. Some files belong to container users, hence `sudo`:
```bash
[ -n "${INFRA_ID}" ] && {
	sudo rm -rf "ci_infra_logs/${INFRA_ID}"
	for infra in test/infra/*/; do sudo rm -rf "ci_infra_logs/$(basename "${infra}")-${INFRA_ID}"; done
}
```
If you set `INFRA_LOGS_PATH`, the backends keep their `<infra>-${INFRA_ID}` directories there, so use it in place of `ci_infra_logs` in the loop; ProxySQL's own `${INFRA_ID}` directory stays under `ci_infra_logs/`.
The `[ -n "${INFRA_ID}" ]` check matters: with an empty `INFRA_ID` the first command would remove all of `ci_infra_logs/`.
The loop removes the per-backend directories by their exact names (`<infra>-${INFRA_ID}`, e.g. `docker-pgsql16-single-dev-alice`), so the directories of other runs are not touched, even when their `INFRA_ID` ends with yours.

`infra-pgsql17-repl` also mounts `test/infra/infra-pgsql17-repl/log/pgsql1` and `log/pgsql2`, which every `INFRA_ID` shares. If one of them is reported as not empty, make sure no other run uses that infrastructure, then remove its contents with `sudo`.

To move to a group that needs different backends, destroy the current group first, even with the same `INFRA_ID`: configuring a second set of backends into a ProxySQL that still has the first one fails, e.g. with `UNIQUE constraint failed: mysql_query_rules.rule_id`.

---

## 3. Test Runner & Infrastructure Verification

The `run-tests-isolated.bash` script acts as a validator and execution orchestrator.

### The `infras.lst` Mechanism
Every TAP test group (in `test/tap/groups/<group_name>`) defines its required backend environments using an `infras.lst` file.

*   **Who reads it?**: Both `ensure-infras.bash` (to start them) and `run-tests-isolated.bash` (to verify them).
*   **Order Importance**: In multi-infrastructure groups, the **order of entries is critical**. Shared ProxySQL users (e.g., `testuser`, `root`) are registered using `INSERT OR IGNORE`. The **first** infrastructure in the list that defines a shared user will set its `default_hostgroup`.
*   **Subgroups**: If a group has a suffix (e.g., `legacy-g1`), the system automatically strips it to find the base group definition (`legacy`).

`ensure-infras.bash` installs the MySQL `query_attributes` component on each MySQL 8.4 and 9.x test server, including replicas. The component is available before TAP starts and stays installed for the lifetime of the infrastructure.

### Safety-First Initialization
The `docker-compose-init.bash` scripts implement a strict **non-destructive policy**:
*   They will **refuse to start** if the target data or log directories on the host are not empty.
*   This prevents accidental data loss or inconsistent test states.
*   Destroying an infrastructure keeps these directories. Before re-initializing with the same `INFRA_ID`, remove them as described in [Step 4: Teardown](#step-4-teardown).

---

## 4. Environment Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `INFRA_ID` | `dev-$USER` | **Required**. Unique namespace for Docker containers/networks. **Must be unique** - use a timestamp for isolation: `export INFRA_ID="test-$(date +%s)"` |
| `WORKSPACE` | Repo Root | Root path of the ProxySQL repository. |
| `TAP_GROUP` | (none) | Run a specific group defined in `test/tap/groups/groups.json`. |
| `TEST_PY_TAP_INCL` | (none) | Filter tests within the group (regex matching test names). |
| `SKIP_CLUSTER_START`| `0` | Set to `1` to bypass starting additional ProxySQL nodes. |
| `SKIP_PROXYSQL` | `0` | Set to `1` in a group's `env.sh` to skip ProxySQL and all backend infrastructure. When enabled, `ensure-infras.bash` exits immediately and `run-tests-isolated.bash` runs tests directly on the host without Docker. Used by the `unit-tests` group. |
| `PROXY_DATA_DIR_HOST`| (dynamic) | Host path for ProxySQL persistent data. |
| `COVERAGE` | `0` | Enable code coverage collection. |
| `TAP_USE_NOISE` | `0` | Enable noise injection for race condition testing. |
| `CI_WORKER_ENGINE` | (none) | `epoll`: run the group with every worker thread in epoll mode (v4.0 only). See [10.1](#101-epoll-worker-engine-runs-ci_worker_engineepoll). |

---

## 5. Examples & Use Cases

### Example 1: Run a single test in a MySQL 8.4 environment
If you are developing a fix and only want to run one specific test:
```bash
export INFRA_ID="fix-123-$(date +%s)"  # Unique ID with timestamp
export TAP_GROUP="mysql84-g1"
export TEST_PY_TAP_INCL="admin_various_commands-t"
export SKIP_CLUSTER_START=1

./test/infra/control/ensure-infras.bash
./test/infra/control/run-tests-isolated.bash
```

### Example 2: Run all MariaDB 10 tests in parallel with another run
```bash
export INFRA_ID="mariadb-test-$(date +%s)"  # Unique ID with timestamp
export TAP_GROUP="mariadb10-g1"
./test/infra/control/ensure-infras.bash
./test/infra/control/run-tests-isolated.bash
```

### Example 3: Debugging a failing PostgreSQL test in the Legacy group
```bash
export INFRA_ID="debug-legacy-$(date +%s)"  # Unique ID with timestamp
export TAP_GROUP="legacy-g1"
export TEST_PY_TAP_INCL="pgsql-.*" # Run only PGSQL tests in legacy
./test/infra/control/ensure-infras.bash
./test/infra/control/run-tests-isolated.bash
```

---

## 6. Advanced: Custom Test Groups

For rapid iteration, you can create a temporary subgroup to target exactly the infrastructure and tests you need.

### How to create a custom subgroup (e.g., `mysql84-g5`)
1.  **Define Infrastructure**: The system will look for `test/tap/groups/mysql84/infras.lst` (because it strips the `-g5` suffix).
2.  **Add Tests to groups.json**: Add your specific tests to the new group in `test/tap/groups/groups.json`:
    ```json
    "my_new_test-t": [ "mysql84-g5" ]
    ```
3.  **Run**:
    ```bash
    export TAP_GROUP="mysql84-g5"
    ./test/infra/control/ensure-infras.bash
    ./test/infra/control/run-tests-isolated.bash
    ```

---

## 6.1. Infrastructure-Free Groups (Unit Tests)

Some test groups do not require ProxySQL or any backend infrastructure. These groups set `SKIP_PROXYSQL=1` in their `env.sh`, which causes:

- `ensure-infras.bash` to exit immediately (no Docker containers started)
- `run-tests-isolated.bash` to run tests directly on the host (no Docker test runner)

The `unit-tests` group is the primary example. Unit tests link against `libproxysql.a` with stub globals and run as standalone binaries.

### Running Unit Tests

```bash
# Build unit tests
cd test/tap/tests/unit && make && cd -

# Run via the multi-group runner (recommended)
TAP_GROUPS="unit-tests-g1" ./test/infra/control/run-multi-group.bash

# Or run directly
export TAP_GROUP="unit-tests-g1"
./test/infra/control/ensure-infras.bash   # exits immediately (SKIP_PROXYSQL=1)
./test/infra/control/run-tests-isolated.bash
```

### Creating Your Own Infrastructure-Free Group

1. Create a group directory: `test/tap/groups/my-group/`
2. Add `env.sh` with `export SKIP_PROXYSQL=1`
3. Add your tests to `groups.json` under `my-group-g1`
4. No `infras.lst` needed

---

## 7. ProxySQL Cluster Management

By default, the infrastructure starts the primary ProxySQL instance and six
additional peers in the same container (seven instances total). Set
`PROXYSQL_CLUSTER_NODES` before starting to override the peer count, or set
`SKIP_CLUSTER_START=1` to start only the primary.

### Starting a Cluster
```bash
# Optional override: three additional peers (four instances total)
export PROXYSQL_CLUSTER_NODES=3

# Start the primary and configured peers, then initialize the cluster
./test/infra/control/start-proxysql-isolated.bash
```

---

## 8. Multi-Group Parallel Execution

The `run-multi-group.bash` script enables running multiple TAP groups in parallel with proper isolation and resource management.

### Basic Usage
```bash
RUN_ID="test-$(date +%s)" \
TAP_GROUPS="legacy-g1 legacy-g2 mysql84-g3 mysql84-g1" \
./test/infra/control/run-multi-group.bash
```

### Configuration Options

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RUN_ID` | (timestamp) | Unique identifier for the multi-group run. |
| `TAP_GROUPS` | (required) | Space-separated list of TAP groups to run. |
| `PARALLEL_JOBS` | `2` | Maximum number of groups running in parallel. |
| `TIMEOUT_MINUTES` | `60` | Hard timeout per group in minutes. |
| `EXIT_ON_FIRST_FAIL` | `0` | Stop all groups on first failure if set to `1`. |
| `AUTO_CLEANUP` | `0` | Automatically cleanup successful groups if set to `1`. |
| `STAGGER_DELAY` | `5` | Seconds between group startups to prevent resource contention. |
| `COVERAGE` | `0` | Enable code coverage collection if set to `1`. |
| `TAP_USE_NOISE` | `0` | Enable noise injection for race condition testing if set to `1`. |

### Output Location
- Individual group logs: `ci_infra_logs/multi-group-{RUN_ID}/{group}.log`
- Combined coverage report: `ci_infra_logs/multi-group-{RUN_ID}/coverage-report/`

---

## 9. Code Coverage Collection

When running tests with `COVERAGE=1`, the system collects code coverage data from ProxySQL.

### Requirements
- ProxySQL must be compiled with `COVERAGE=1` (adds `--coverage` flags)
- `fastcov` and `genhtml` must be available in the `proxysql-ci-base` container

### Usage
```bash
# Single group with coverage
COVERAGE=1 ./test/infra/control/run-tests-isolated.bash

# Multi-group with coverage (reports are combined)
COVERAGE=1 RUN_ID="cov-$(date +%s)" TAP_GROUPS="legacy-g1 legacy-g2" ./test/infra/control/run-multi-group.bash
```

### Output
- Individual reports: `ci_infra_logs/{INFRA_ID}/coverage-report/`
- Combined report: `ci_infra_logs/multi-group-{RUN_ID}/coverage-report/`

---

## 10. Noise Injection Testing

Noise injection helps detect race conditions and deadlocks by introducing random delays and stress during test execution.

### Usage
```bash
# Enable noise injection for a single group
TAP_USE_NOISE=1 ./test/infra/control/run-tests-isolated.bash

# Enable noise injection for multi-group run
TAP_USE_NOISE=1 RUN_ID="noise-$(date +%s)" TAP_GROUPS="legacy-g1 legacy-g2" ./test/infra/control/run-multi-group.bash
```

For more details, see `test/tap/NOISE_TESTING.md`.

---

## 10.1. Epoll worker engine runs (`CI_WORKER_ENGINE=epoll`)

The v4.0 tier chooses, per worker thread, between poll() and epoll() by client count
(`mysql-worker_epoll_client_threshold` and `pgsql-worker_epoll_client_threshold`, default
1000; see `doc/epoll-worker-loop/DESIGN.md`). Most TAP tests open few clients, so they
run in poll mode. `CI_WORKER_ENGINE=epoll` runs a whole group in epoll mode. CI sets it on
the extra v4.0 TAP run that the `ci:epoll` PR label adds.

```bash
export CI_WORKER_ENGINE=epoll
WORKSPACE=$(pwd) INFRA_ID=epoll-$(date +%s) TAP_GROUP=mysql84-g1 test/infra/control/ensure-infras.bash
WORKSPACE=$(pwd) INFRA_ID=<same> TAP_GROUP=mysql84-g1 test/infra/control/run-tests-isolated.bash
```

Export it for both scripts: `ensure-infras.bash` starts ProxySQL with the override,
and `run-tests-isolated.bash` checks it. The logic is in `test/infra/control/worker-engine.bash`:

- **Tier.** The tier comes from `src/ci-tier.json` (written by CI) or, without it, from
  `src/proxysql --version`. On a v3.0 or v3.1 binary the harness prints that the variable is
  ignored and changes nothing. Any value other than `epoll` is an error.
- **Override.** `start-proxysql-isolated.bash` starts ProxySQL from a copy of its config
  (`proxysql-ci.cnf`, or the group's `PROXYSQL_CONFIG_OVERRIDE`) with
  `worker_epoll_client_threshold=0` in `mysql_variables` and `pgsql_variables`, written to
  `ci_infra_logs/${INFRA_ID}/proxysql-epoll.cnf`. The shared config is not changed. The value
  is on disk, so the reload before every test keeps it.
- **Start check.** After ProxySQL starts, and again before the tests run, both runtime
  thresholds must be 0. Otherwise the run fails. This also catches infrastructure that was
  started without the variable.
- **End check.** After the group, the harness reloads the variables from disk, as before
  every test, and checks both thresholds again. Then, for MySQL and PgSQL, `stats_*_global` must show
  `Worker_event_engine=epoll`, `Worker_threads_epoll_mode` equal to `*-threads`, and a non-zero
  `Worker_mode_switches_to_epoll`. Otherwise a run whose tests passed fails, because it did not prove
  that epoll was used.

Without the variable, nothing changes.

---

## 11. Troubleshooting

*   **"Directory Not Empty"**: The `INFRA_ID` still has the directories of an earlier run. Run `destroy-infras.bash`, then remove the run's directories as shown in [Step 4: Teardown](#step-4-teardown), or use a new `INFRA_ID`. If the reported path is under `test/infra/infra-pgsql17-repl/log/`, it is shared by every `INFRA_ID`; see the same step. `stop-proxysql-isolated.bash` does not remove them.
*   **Permission Denied**: The system uses `sudo` for log directory management. Ensure your user has sudo privileges.
*   **Container Crash**: Check logs in `ci_infra_logs/${INFRA_ID}/${COMPOSE_PROJECT}/${CONTAINER_NAME}/`.
