# Writing TAP tests

Rules for any agent that writes or changes a test in `test/tap/tests/`.
Every rule applies to MySQL and PgSQL tests alike.
Unit tests (`unit/`) are not covered here yet: see `doc/agents/project-conventions.md`.
How to start the infra and run tests: root `CLAUDE.md`, section "Testing".

## 1. Before writing

1. **Pick the cheapest level.** Unless the issue names a file (step 3.1), pure logic
   (parsers, digest, SET parsing, transaction tracking) gets a unit test in `unit/`. Write
   a TAP test only when the case needs the wire protocol, a session or a backend.
2. **Search for existing coverage first.** Grep `test/tap/tests/` for the module's
   variables, admin tables, commands and error text. If another test already checks it,
   do not add the check again: say which test covers it.
3. **Choose the file, in this order** (every new file must be built, registered and run,
   so it costs disk and CI time):
   1. The issue names the exact test file: use it.
   2. A bug in pure logic (no running ProxySQL needed): a case in the module's unit test,
      with the issue number in a comment.
   3. A bug present in a released version, with a filed issue, whether that behaviour
      ever worked or not: a new file, `reg_test_<issue>_<what>-t.cpp` for MySQL,
      `pgsql-reg_test_<issue>_<what>-t.cpp` for PgSQL.
   4. A bug found while building a feature, that no release has: a case in the feature's
      own test file.
   5. Anything else: a case in the file that already tests the module or feature. A new
      file only when no file covers the module yet, or the case needs setup the existing
      file cannot share (mock backend, its own infra group).
4. **Offer edge cases, do not add them silently.** From the checklist in section 4, list
   the cases that could break this change, one line each on why, and let the user choose.

## 2. Reuse the shared helpers

Use these instead of writing your own connect, exec or wait helper. A small wrapper inside
the test around one of them is fine; a new general-purpose helper goes in the shared header:

| Need | Use |
|------|-----|
| MySQL connect, query, values, waits | `test/tap/tap/utils.h`: `init_mysql_conn`, `MYSQL_QUERY_T` (returns from the function on error: not while holding changed state), `mysql_query_ext_val`, `exec_dql_query`, `wait_for_cond`, `set_admin_global_variable` (UPDATE only, no LOAD), `get_conn_pool_hg_stats` |
| PgSQL through libpq | `test/tap/tap/pgsql_utils.h` (built into libtap): `pg_create_connection(cl, ADMIN / BACKEND / BACKEND_ROOT)` (null on failure; `BACKEND` is ProxySQL's client port, not the PostgreSQL server), `pg_exec` (keeps the result), `pg_exec_ok`, `pg_scalar` (`""` on error, no rows or NULL: pass `err` to tell them apart), `pg_set_admin_var` (loads PGSQL VARIABLES only), `pg_store_user`, `pg_pool_drain`, `pg_pool_cleanup_t` |
| Waiting with a deadline (MySQL and PgSQL) | `utils.h`: `wait_for_cond<T>(cond, timeout_us, delay_us)`. `cond` returns `{0, v}` to keep waiting, `{1, v}` when the condition holds, `{-1, v}` to give up. The result's `.first` is 0 when it held, `INT_MIN` on timeout or give-up; `.second` is the last value seen |
| PgSQL paths libpq cannot drive (client Flush, manual Sync, buffered pipelines, stepwise SASL) | `pg_lite_client.h`: `PgConnection(timeout_ms)`, then `connect(host, port, dbname, user, password)` (database third); options via `setOptions()`; throws `PgException`; no TLS, so use libpq for anything over TLS |
| A hostile or scripted PgSQL backend | `pgsql_mock_backend.h` |
| Raw PgSQL startup or TLS bytes | `pgsql_raw_client.h` |
| Native vs libpq backend mode | `pgsql_native_tier.h` |
| Reading the ProxySQL log | `utils.h`: `open_file_and_seek_end`, `get_matching_lines`, `wait_for_log_match` |

## 3. Writing rules

**Structure**
- Start a new file with a header comment: what it tests, why, and the issue number. A case
  added for an issue gets a one-line comment above it with the issue number.
- Take hosts, ports and users from `CommandLine cl` (`cl.getEnv()`); never hardcode them.
- `plan(N)` must equal the real number of checks.
- Print only with `diag()`. A line on stdout that starts with `ok` breaks the TAP output.
- Expected values come from a literal in the test or from the backend directly (see
  Assertions), never from a loop or calculation in the test: it would share the code's bug.
  Looping over a hand-written table of input / expected rows is fine.
- A listener the test starts (mock backend, fake server) binds port 0; never a fixed port.
- Keep tests short: a regression test is the minimum that shows the bug; add no waits or
  steps the case does not need.

**State**
- Once per test file, not between cases (each case sets the values it relies on), the
  harness reloads from disk and loads to runtime: MySQL and PgSQL variables, users,
  servers and query rules, ProxySQL (cluster) servers, admin variables and debug settings
  (`reconfigure_proxysql()` in `test/scripts/bin/proxysql-tester.py`).
  Do not add restore code for those. Everything else the test changes is not reloaded and
  must be put back on every exit path: other config tables (scheduler, firewall, REST API,
  plugin settings) and live state (`PROXYSQL PAUSE` / `STOP`, query cache contents, files).
- If a reviewer or review bot asks you to restore reloaded config, reply that
  `reconfigure_proxysql()` reloads it before every test; do not add restore code.
- Avoid `SAVE ... TO DISK`: a disk write survives that reload and changes every later test.
  If a case really needs it: back up every table the SAVE writes into a backup table (drop
  any old one first; backup tables stay until ProxySQL restarts), check the backup
  matches, run the case, restore on every exit path, check the disk matches again, and
  drop the backup. Explain why in a comment and flag it in the PR.
- While the test holds changed state (between SAVE and restore, or after `PROXYSQL PAUSE`
  / `STOP`), never `BAIL_OUT` or return early: record `ok(false, ...)` and restore.
- The backend is not reset between tests. Use your own table names, run
  `DROP ... IF EXISTS` first, and do not assume an empty pool or state from another test.
- To get fresh backend connections, drain the pool: PgSQL `pg_pool_drain(admin, hg)`; MySQL
  by hand (`OFFLINE_SOFT` + LOAD, wait until `ConnUsed + ConnFree` is 0 in
  `stats_mysql_connection_pool`, `ONLINE` + LOAD). Close your own client sessions first, or
  pass `keep_in_use`. Do not delete a server or use `OFFLINE_HARD` for this (deleting loses
  columns you don't copy back; `OFFLINE_HARD` kills other sessions' connections) unless that
  is what the test checks. The reload does not close pooled connections: a test that changes
  the backend protocol or a server's `use_ssl` drains at the end (`pg_pool_cleanup_t`).
- Send one statement per admin call. A multi-statement string can set the wrong variables.

**Backends and multiplexing**
- One client connection is not one backend connection. With multiplexing on (the
  default), ProxySQL returns the backend connection to the pool after each statement,
  and the next one can take another. It keeps the connection while a transaction or a
  PgSQL extended-query batch (until Sync) is open, while it sees state that needs it
  (an SQL lock, a temporary table, a user variable, ...), for
  `*-connection_delay_multiplex_ms` (default 0) after each statement, and on MySQL up
  to 10 s after an INSERT that generates an auto-increment id
  (`mysql-auto_increment_delay_multiplex*`).
  Otherwise an idle client holds none (it is not in `ConnUsed`), a backend id read by one
  statement can belong to another client by the next, and untracked backend state can be
  missing on the next statement and reach the next client. `fast_forward=1` users keep
  one backend connection for the whole session, with no query rules.
- A hostgroup can hold several servers, and query rules can send each statement to a
  different hostgroup. When a check depends on which server runs a statement, set the
  routing it needs (below); do not rely on the infra's rules, default hostgroups or
  servers, which can change.
- To pin one backend connection, run the case between `BEGIN` and `COMMIT` / `ROLLBACK`,
  or turn multiplexing off (`*-multiplexing=false`, or a rule with `multiplex=0`, which
  pins only from the first statement it matches: make it match the case's first
  statement). A pin does not choose the server: ProxySQL still picks a random server of
  the hostgroup.
  - Transaction: `transaction_persistent=1` (the `*_users` column default; set it when
    the check depends on it) keeps every statement in the hostgroup where `BEGIN` ran by
    ignoring the rules' destination hostgroup; other rule actions still apply (a
    `cache_ttl` rule can answer from the cache). With 0, a statement routed elsewhere
    runs outside the transaction. The pin ends when the transaction does: on MySQL also
    by DDL, `LOCK TABLES`, `SET autocommit=1` or a second `BEGIN` (implicit commit) and
    by a deadlock (rollback); on PgSQL only by `COMMIT` / `ROLLBACK` (DDL is
    transactional, and an error leaves the transaction aborted but open).
  - Multiplexing off: query rules still route each statement, so the session can hold
    one connection per hostgroup.
- To run a statement on a new backend connection, not one from the pool, start it with
  `/* create_new_connection=1 */`. ProxySQL reads it only with `*-query_digests=1` (the default).
- An untracked `SET` pins too (`*-set_query_lock_on_hostgroup=1`, the default): a later
  statement routed to another hostgroup fails with `connection is locked to hostgroup X
  but trying to reach hostgroup Y`. Set only what the check needs, or route the whole case
  to one hostgroup.
- When a check needs a known server (the primary for a direct-backend compare, per-server
  stats) or spans several client connections, make that server the only one ProxySQL can
  pick, before opening those connections. Offer the user both ways, with their pros and
  cons, and recommend one:
  - Own hostgroup: copy the server's row to an unused `hostgroup_id` (check
    `runtime_*_servers`) with `INSERT ... SELECT`, so `use_ssl` and the rest match, and
    route there. Nothing else drains or reassigns it and its pool starts empty, but
    hostgroup settings and monitor roles do not apply. Best for data or connection checks
    (direct-backend compare, replica lag, state leak, pool counts).
  - `OFFLINE_SOFT` on the other servers, then LOAD. Keeps the real hostgroup and needs no
    routing, but a drain of that hostgroup (`pg_pool_drain()`, the MySQL drain in State)
    sets them back to `ONLINE`: drain first, then isolate. Best for checks of the
    hostgroup's own behaviour.

  A rule the test adds needs `apply=1` and the infra's rules deactivated (`active=0`),
  then LOAD; check where statements ran (`hits` in `stats_*_query_rules`, `hostgroup` in
  `stats_*_query_digest`). The harness reloads servers and rules per file: no restore
  code. Say in a comment why the case is pinned or isolated.
- A case that makes a server unreachable on purpose (a closed mock backend, a dead port)
  can get that row SHUNNED for `*-shun_recovery_time_sec`, failing later cases on the
  same hostgroup: give it a hostgroup no other case uses. Wrong credentials and bad
  settings do not shun.

**Timing**
- Never use `sleep` to wait for something. Poll until a deadline (`wait_for_cond`).
  A dying backend connection can linger for a while: wait for the condition, do not fail
  on the first look. When a wait times out, `diag()` the last value seen (e.g. "pool still
  had 3 connections after 10s"), not just "timeout".
- A read on a replica can miss a fresh write (replication lag): read from the primary, or
  wait for the value (`wait_for_cond`) and check it in that same read, since the next
  read can land on another replica that still lags.
- Stats move with background work: check a before/after change, or wait until it holds.
- Use `ORDER BY` in every check that reads more than one row.
- Set what a check depends on explicitly: session settings (`TimeZone`, `client_encoding`,
  `DateStyle`, `search_path`) and ProxySQL variables (e.g. `pgsql-free_connections_pct` for
  pool counts). Defaults differ between machines and tiers.

**Assertions**
- For every check, know which bug in ProxySQL would make it fail. A check that can only
  fail when someone changes something on purpose (e.g. a constant's value) catches no
  bugs: leave it out.
- Never take the expected value from ProxySQL itself. Use a literal written in the test,
  or the result of the same query run directly on the backend, bypassing ProxySQL:
  PgSQL `pg_connect_checked(pg_server_opts(cl))`; MySQL
  `init_mysql_conn(cl.mysql_host, cl.mysql_port, cl.mysql_username, cl.mysql_password)`.
  That direct connection reaches one server, the primary (`cl.mysql_host`:`cl.mysql_port`,
  `cl.pgsql_server_host`:`cl.pgsql_server_port`; match ProxySQL's rows by host and port).
  When the result can differ between servers (fresh rows, `@@server_id`), first make it
  the only server ProxySQL can pick (see Backends and multiplexing).
  A before/after check is fine: the expected change (e.g. +1) is a literal; the starting
  value read from ProxySQL is not an expected value.
- Check exact values when the result is deterministic, not just "no error". Use a lower or
  upper bound only for counters driven by timers, retries or background work, and say why
  in a comment.
- Check errors by code: SQLSTATE (`PQresultErrorField(res.get(), PG_DIAG_SQLSTATE)` on the
  result of `pg_exec`) or MySQL errno. Check the message text only when ProxySQL's own
  message is what is under test.
- After a negative case, prove the proxy is still alive: new connection, `SELECT 1`.
- Give every `ok()` a unique message, and `diag()` expected vs actual when it fails.
- Skip only for a missing capability (tier, version), with `skip()` or `SKIP_BLOCK_IF` and
  a reason. A failed connection or broken infra is a failure (`BAIL_OUT`), never a skip.
- A check that fails because of what looks like a real ProxySQL bug stays failing: report
  the bug with evidence. Never mark it `todo_start()` or skip it; only a maintainer decides.
- Never probe the backend with `SELECT CONNECTION_ID()` (MySQL, that exact text) or
  `SELECT pg_backend_pid()` (PgSQL, any query starting with it, aliases and comments
  included): ProxySQL answers them with its own session id. Other spellings reach the
  backend but read only the connection that ran that one statement.

## 4. Edge-case checklist

For each behaviour the change touches, ask which of these could break it:

- the normal case, and the error case with its exact SQLSTATE or errno;
- both settings of any `pgsql-*` / `mysql-*` variable that controls the changed code;
- simple query and extended query (Parse/Bind/Execute; prepared statements for MySQL);
- autocommit, inside a transaction, inside an aborted transaction;
- state leaking to the next client on the same pooled backend connection (check with a
  second client);
- PgSQL native and libpq backend modes (pooled connections keep their old mode);
- MySQL text and binary protocol (prepared statements), compression on/off,
  `CLIENT_DEPRECATE_EOF` on/off, `COM_CHANGE_USER` / `COM_RESET_CONNECTION`, auth plugins
  (`mysql_native_password`, `caching_sha2_password`);
- TLS and plain connections, where the I/O path differs;
- pipelined or batched requests, and multi-statement queries;
- cancel, query timeout, backend killed mid-query;
- MySQL and PgSQL, when the code is shared;
- inputs: empty, NULL, max length, quotes, escaped quotes, comments, multibyte, `$$` (PgSQL);
- ProxySQL features in the path: query rules, query cache, multiplexing,
  `transaction_persistent`, fast_forward.

## 5. Register and build

- Name a new file `<what>-t.cpp` (MySQL) or `pgsql-<what>-t.cpp` (PgSQL). Without the
  `-t.cpp` ending it is never built or run.
- Add the test to `test/tap/groups/groups.json`, then sort and check it:
  ```bash
  python3 test/tap/groups/lint_groups_json.py --fix
  python3 test/tap/groups/lint_groups_json.py      # must print OK
  ```
  A test that needs v3.1 gets `"@proxysql_min_version:3.1.0"` in its list, a test that
  needs v4.0 gets `"@proxysql_min_version:4.0"`; the runner skips it on older versions.
- Pick the group by what the test needs: `test/tap/groups/<base>/infras.lst` must provide
  it (`legacy` has one PgSQL server, no replica; PgSQL replication is only in
  `pgsql17-repl`, which CI does not run today; `mysql84` has no PgSQL). Prefer a group CI
  runs (`python3 test/tap/groups/lint_group_coverage.py` lists groups with no workflow),
  and among those a lighter one (shorter total run time; the number of tests is only a
  rough guide). Do not create a new group.
- A test that uses only libpq needs no compile list. A test that needs extra files
  compiled in goes in a list: pg_lite_client in `PG_LITE_CLIENT_TESTS`, the mock backend
  in `PGSQL_MOCK_BACKEND_TESTS`, both in `PG_LITE_CLIENT_MOCK_BACKEND_TESTS`.
- Any test that includes a header-only helper from this folder (`pgsql_native_tier.h`,
  `pgsql_raw_client.h`, ...) goes on that header's dependency line in `Makefile` (add the
  line if the header has none), so it is rebuilt when the header changes.
- Build one test with the same flags as `make build_tap_test_debug`, from the repo root. In a
  fresh tree build libtap first (use the tree's tier flag).
  ```bash
  OPTZ="-O0 -ggdb -DDEBUG" PROXYSQL31=1 make -C test/tap tap   # fresh tree only
  make -C test/tap/tests OPT='$(DEBUG_OPT)' <name>-t
  ```
  In a v4.0 tree (from the repo root, `nm lib/libproxysql.a | grep -c
  invoke_register_schemas_phase` prints more than 0), put `PROXYSQL40=1` in front, or a
  test that uses ProxySQL's global variables overwrites memory.

## 6. Done means

- It fails without the change (fix or feature) and passes with it. Report both. A test of
  existing behaviour has no change to remove: the mutation check shows each check can fail.
- Mutation check: imagine small bugs in the changed code (wrong `if` branch, missing state
  update, default return value, skipped check for bad input): at least one check fails for each.
- The final version passes 5 runs in a row locally, each through `run-tests-isolated.bash`
  (it reloads the configuration before every run; running the binary directly does not).
  Only the new or changed test; CI runs it once. If one run takes over about 2 minutes, 3
  runs are enough: say so in the report.
- It was run with `TEST_PY_TAP_INCL` = the full test name (matched as `^name$`) and
  `TAP_GROUP` = its group (`grep -n '"<name>-t"' test/tap/groups/groups.json`). The summary
  must show `PASS 1/...`, not a skip for every test (a partial name matches nothing).
- The report shows the command, the `ok` / `not ok` lines and the summary. The test's lines
  are in `ci_infra_logs/<INFRA_ID>/tests/proxysql-tester.py/tests/<name>-t.log` (or `.log.gz`:
  check the timestamps, one of them can be from an older run).
- If the infra cannot start (e.g. Docker is unavailable), stop and report the error; never
  start containers by hand.
- After the runs, empty the ProxySQL log, never `rm` it (it is held open):
  `docker exec proxysql.<INFRA_ID> sh -c ': > /var/lib/proxysql/proxysql.log'`. Delete the
  per-test logs under `ci_infra_logs/<INFRA_ID>/tests/` if you can; leave root-owned ones.
  Never start a container to delete files.
