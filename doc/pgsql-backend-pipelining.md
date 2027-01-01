# PostgreSQL backend pipelining draft

The normal 4.0 build measures which reads could share a backend across frontend sessions. The isolated experiment also executes independent reads from multiple clients on one worker-owned PostgreSQL connection. Existing native extended-query batching for one frontend remains independent.

**Use only disposable test clusters with trusted queries for the execution experiment.** There is no production enablement. The SELECT classifier lacks function metadata, so even an admitted read can change backend state or depend on a prior client. A post-execution check cannot undo side effects or protect commands that already followed it.

## Run shadow mode

The default is `off`. The normal 4.0 build accepts only `off` and `shadow` for PostgreSQL. The [isolated benchmark build](mysql-backend-pipelining/driver.md) adds `benchmark` for each protocol separately. The normal 3.1 build exposes neither the setting nor the counters. Each protocol has its own global mode, rule table, hostgroup settings, worker history and statistics. Hostgroup settings opt a hostgroup in or out and configure its limits. They cannot enable a mode disabled globally.

For a test fixture with a reader in hostgroup 17, merge these attributes with any existing settings. This example assumes new rows.

```sql
INSERT INTO pgsql_hostgroup_attributes(hostgroup_id, hostgroup_settings)
VALUES (17, '{"backend_pipeline":{"max_connections_pct":40,"depth":64,"samples":32,"fast_us":500000,"cooldown_ms":1000}}');
LOAD PGSQL SERVERS TO RUNTIME;

INSERT INTO pgsql_query_rules(rule_id,active,username,destination_hostgroup,attributes,apply)
VALUES (10,1,'reader',17,'{"backend_pipeline":{"admission":"allow"}}',1);
LOAD PGSQL QUERY RULES TO RUNTIME;

SET pgsql-backend_pipeline_mode='shadow';
LOAD PGSQL VARIABLES TO RUNTIME;

SELECT Variable_Name, Variable_Value FROM stats_pgsql_global
WHERE Variable_Name LIKE 'Backend_pipeline_shadow_%';
```

As in MySQL, a terminating rule can specify `allow` or `learn`. A matching `deny` or rewrite vetoes admission. Removing the hostgroup setting disables observation on that hostgroup. Both protocols validate the same capacity and timing fields. Shadow mode does not reserve capacity or require waiters. PostgreSQL notices travel with the response, so there is no MySQL warning setting.

## Code shared with MySQL

| Responsibility | Implementation |
|---|---|
| Rule publication, limits and defaults | [Backend_Pipeline_Config.h](../include/Backend_Pipeline_Config.h) |
| Applying matching rules | [Query_Processor.cpp](../lib/Query_Processor.cpp) and [Selection](../include/Backend_Pipeline.h) |
| History keys, prepared hits and misses | [Backend_Pipeline.h](../include/Backend_Pipeline.h) |
| Attached backends | Existing [Base_Session::has_any_backend()](../lib/Base_Session.cpp) |
| Exact backend compatibility | [PgSQL_Thread.cpp](../lib/PgSQL_Thread.cpp) and [MySQL_Thread.cpp](../lib/MySQL_Thread.cpp) |
| Checkout timing, learning, per-worker cooldown, failure and pin handling | [Observation and History](../include/Backend_Pipeline.h) |
| Counter names and offsets | [Thread_Status_Variables.h](../include/Thread_Status_Variables.h) and [Backend_Pipeline.h](../include/Backend_Pipeline.h) |

The PostgreSQL adapter lives in [PgSQL_Session.cpp](../lib/PgSQL_Session.cpp). It reuses the query command, digest, scan flags and nonlocking SELECT check from the extended-query cache. There is no new SQL parser. A missing command classification or digest cannot establish eligibility. For reproducible coverage enable `pgsql-commands_stats` and `pgsql-query_digests` before preparing statements. The digest checks remain approximate. Function classification is still outstanding.

The observation starts only for an unpinned multiplexable frontend. A request requiring a fresh connection or a lag-constrained checkout stays on the ordinary path. A PostgreSQL read must be outside an active or failed transaction. At dispatch, the worker applies the exact local-cache matching predicate, including role, database, tracked variables such as `search_path` and reset requirements. The pipeline also requires idle transaction status and ordinary multiplexing eligibility. It records any intervening setup transitions. An attached backend already excludes session-local state. There is no separate temporary-table test.

The shadow unit is a simple Query or an independent prepared Execute concluded by Sync. A client group with outstanding work, an open portal or an unfinished Flush stays with that session. An existing native batch with several operations does not count as several independently shareable reads. The ordinary statement path reports a miss before implicit prepare. Native rendering reports a miss when it had to generate a Parse for the Execute. Neither path adds a parameter-type gate.

Read counter deltas over a workload. `as_is` counts compatible connections requiring no ordinary setup transition, `setup` counts matches after normal synchronization, and `ready` includes both. Only an as-is match can immediately join an existing pipeline. `eligible` applies timing and learning to ready reads. These counts measure admission potential on the selected backend. Only driver counters measure actual batches. The same [timing policy](mysql-backend-pipelining/shadow.md#adaptive-slow-query-threshold) and [cooldown experiment](mysql-backend-pipelining/bench/cooldown.md) inform both designs. Automatic severe-saturation switching is unimplemented.

## Cross-session execution experiment

Build with both `PROXYSQL40` and `PROXYSQL_PIPELINE_BENCHMARK`. Use the same hostgroup and allow rule as above. Enable the native PostgreSQL transport and use a TCP backend. The libpq transport keeps ordinary execution.

```sql
SET pgsql-use_native_backend_protocol='true';
SET pgsql-backend_pipeline_mode='benchmark';
LOAD PGSQL VARIABLES TO RUNTIME;
SELECT Variable_Name, Variable_Value FROM stats_pgsql_global
WHERE Variable_Name LIKE 'Backend_pipeline_bench_%';
```

The worker opens a batch only when its hostgroup has queued clients. The first request whose checkout fails enters admission when it joins the queue. It takes an eligible checked-out connection, including its backend ownership charge, and registers a worker-owned stream in the poll set. The shared [worker helpers](../include/Backend_Pipeline.h) reserve a percentage of the server limit across workers, drive collection and I/O, schedule timeouts and retire leases. The percentage rounds down and leaves at least one ordinary backend. A 40% limit with ten backends permits four concurrent leases. Each collects up to the configured depth during the same scheduling pass. No timer holds a batch open to collect more work.

The [PostgreSQL adapter](../lib/PgSQL_Pipeline.cpp) appends complete simple Query packets or an independently synced prepared execution. Each follower must already match the leased connection. A prepared follower needs that connection's local statement id. Its Bind bytes are copied with the existing statement-name substitution, preserving parameter formats, values and result formats. An optional portal Describe, Execute and a separate Sync follow. The native connection owns TLS and partial writes. No pipeline code reads or writes a socket directly.

The native framer splits incoming bytes. An ErrorResponse and any notices stay with their command until the corresponding idle ReadyForQuery. A frontend that has already received a synthetic BindComplete gets no duplicate. Only a completed response is queued for delivery. RequestEnd uses a synchronous view of the connection and the worker retains the poll registration. A disconnected recipient leaves its position in the queue until drained. Cancellation is local and can take until the reply arrives. It cannot cancel an unrelated command on the physical backend. Only unresolved requests contribute to the earliest query deadline. An expired deadline, optional `stall_ms` without a completed response, protocol failure, unexpected state change, COPY or lost connection retires the lease and fails unresolved requests. There is no replay of potentially executed commands.

Measure `submitted` after complete native writes. `followers` counts commands behind a batch head. `submitted / batches` estimates depth, including singletons. `delivered` includes routed SQL errors. Check `aborted`, `orphaned` and `timeouts` separately. Snapshot boundaries can bisect a batch. Admission counters alone cannot prove execution.

The prototype buffers a full response at a time per lease. It bypasses parts of ordinary result conversion, cache population, logging metadata and accounting. Large results, slow frontends, fairness, cancellation latency and recovery from unexpected state changes need further work. Gains include these processing differences. The test driver leaves adaptive cooldown enabled and measures followers from the previous completion, retaining the configured ceiling on total time.

## Verification

Run the [integration probe](mysql-backend-pipelining/pgsql_shadow_probe.py) as an unprivileged user with PostgreSQL server tools available via `pg_config`, psycopg2 and PyMySQL. It creates private temporary clusters and uses both PostgreSQL backend implementations.

```sh
python3 -B doc/mysql-backend-pipelining/pgsql_shadow_probe.py ./src/proxysql
```

The probe checks off and shadow behavior, normal reads, row locks, multi-statements, transactions, error recovery, prepared hits and misses after a pool drain, learning, rule reloads, hostgroup opt-out and a changed search path.

For the isolated build, also run the [cross-session probe](mysql-backend-pipelining/pgsql_driver_probe.py). It locks the target table, verifies that followers were submitted before any reply, then releases the lock and checks a different result for each client. Plaintext and TLS runs cover simple and prepared executions, mixed batches with two SQL errors, a canceled command, a disconnected client and a stalled lease. The timeout case holds the lock for longer than 750 ms, verifies a single failure per outstanding pipelined request and checks that every surviving frontend can issue a fresh read.

```sh
python3 -B doc/mysql-backend-pipelining/pgsql_driver_probe.py ./src/proxysql
```
