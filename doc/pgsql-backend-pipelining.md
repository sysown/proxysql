# PostgreSQL backend pipelining

Both normal product builds can execute independent reads from multiple frontends on a worker-owned PostgreSQL connection. Existing native extended-query batching for one frontend remains independent.

The pipeline reuses ordinary multiplexing, backend matching and the existing query digest and classification. General function filtering is deferred until the existing parser provides the function list. Use a deny policy for functions and database-defined objects whose session-dependent side effects fall outside the existing classification.

## Run shadow mode

The global mode defaults to 0 (off) in 3.1 and 1 (on) in 4.0. Both support integer modes 0 (off), 1 (on) and 2 (shadow). Live sharing uses the native transport and default learning policy. Each protocol has its own global mode, rule table, hostgroup settings, worker history and statistics. The default policy learns digests without special hostgroup settings. Each hostgroup inherits the current global numeric mode and policy defaults, and can override any of them independently.

For a test fixture with a reader in hostgroup 17, merge these attributes with any existing settings. This example assumes new rows.

```sql
INSERT INTO pgsql_hostgroup_attributes(hostgroup_id, hostgroup_settings)
VALUES (17, '{"backend_pipeline":{"max_connections_pct":40,"depth":64,"samples":32,"fast_us":500000,"cooldown_ms":1000}}');
LOAD PGSQL SERVERS TO RUNTIME;

INSERT INTO pgsql_query_rules(rule_id,active,username,destination_hostgroup,attributes,apply)
VALUES (10,1,'reader',17,'{"backend_pipeline":{"admission":"allow"}}',1);
LOAD PGSQL QUERY RULES TO RUNTIME;

SET pgsql-backend_pipeline_mode=2;
LOAD PGSQL VARIABLES TO RUNTIME;

SELECT Variable_Name, Variable_Value FROM stats_pgsql_global
WHERE Variable_Name LIKE 'Backend_pipeline_shadow_%';
```

As in MySQL, a terminating rule can specify `allow` or `learn`. A matching `deny` or rewrite vetoes admission. Set `backend_pipeline.depth` or `backend_pipeline.max_connections_pct` to 0 to disable admission on that hostgroup. Set `backend_pipeline.cooldown_ms` to 0 to disable the timed cooldown. Both protocols validate the same global capacity and timing fields and their hostgroup overrides. Shadow mode does not reserve capacity or require waiters. PostgreSQL notices travel with the response, so there is no MySQL warning setting.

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

The PostgreSQL adapter lives in [PgSQL_Session.cpp](../lib/PgSQL_Session.cpp). It reuses the query command, digest, scan flags and nonlocking SELECT check from the extended-query cache. There is no new SQL parser. A missing command classification or digest cannot establish eligibility. For reproducible coverage enable `pgsql-commands_stats` and `pgsql-query_digests` before preparing statements. General function filtering remains deferred.

The observation starts only for an unpinned multiplexable frontend. A request requiring a fresh connection or a lag-constrained checkout stays on the ordinary path. A PostgreSQL read must be outside an active or failed transaction. At dispatch, the worker applies the exact local-cache matching predicate, including role, database, tracked variables such as `search_path` and reset requirements. The pipeline also requires idle transaction status and ordinary multiplexing eligibility. It records any intervening setup transitions. An attached backend already excludes session-local state. There is no separate temporary-table test.

The shadow unit is a simple Query or an independent prepared Execute concluded by Sync. A client group with outstanding work, an open portal or an unfinished Flush stays with that session. An existing native batch with several operations does not count as several independently shareable reads. The ordinary statement path reports a miss before implicit prepare. Native rendering reports a miss when it had to generate a Parse for the Execute. Neither path adds a parameter-type gate.

Read counter deltas over a workload. `as_is` counts compatible connections requiring no ordinary setup transition, `setup` counts matches after normal synchronization, and `ready` includes both. Only an as-is match can immediately join an existing pipeline. `eligible` applies timing and learning to ready reads. These counts measure admission potential on the selected backend. Only driver counters measure actual batches. Both protocols share the [timing policy](mysql-backend-pipelining/shadow.md#adaptive-slow-query-threshold). Automatic severe-saturation switching is unimplemented.

## Cross-session execution

Use the normal build for either tier. The default hostgroup policy learns eligible reads without a specific rule. Enable the native PostgreSQL transport (the default) and use a TCP backend. The libpq transport keeps ordinary execution.

```sql
SET pgsql-use_native_backend_protocol='true';
SET pgsql-backend_pipeline_mode=1;
LOAD PGSQL VARIABLES TO RUNTIME;
SELECT Variable_Name, Variable_Value FROM stats_pgsql_global
WHERE Variable_Name LIKE 'Backend_pipeline_bench_%';
```

The worker opens a batch only when its hostgroup has queued clients. The first request whose checkout fails enters admission when it joins the queue. It takes an eligible checked-out connection, including its backend ownership charge, and registers a worker-owned stream in the poll set. The shared [worker helpers](../include/Backend_Pipeline.h) reserve a percentage of the server limit across workers, drive collection and I/O, schedule timeouts and retire leases. The percentage rounds down and leaves at least one ordinary backend. A 40% limit with ten backends permits four concurrent leases. Each collects up to the configured depth during the same scheduling pass. No timer holds a batch open to collect more work.

The [PostgreSQL adapter](../lib/PgSQL_Pipeline.cpp) appends complete simple Query packets or an independently synced prepared execution. Each follower must already match the leased connection. A prepared follower needs that connection's local statement id. Its Bind bytes are copied with the existing statement-name substitution, preserving parameter formats, values and result formats. An optional portal Describe, Execute and a separate Sync follow. The native connection owns TLS and partial writes. No pipeline code reads or writes a socket directly.

The native framer splits incoming bytes. An ErrorResponse and any notices stay with their command until the corresponding idle ReadyForQuery. A frontend that has already received a synthetic BindComplete gets no duplicate. Only a completed response is queued for delivery. RequestEnd uses a synchronous view of the connection and the worker retains the poll registration. A disconnected recipient leaves its position in the queue until drained. A failure belongs to one client, as in [MySQL](mysql-backend-pipelining/driver.md#failure-handling-and-remaining-limits). A cancel request or timeout of a waiting client is answered at once with 57014, and its reply is discarded later. If that client's command is running, ProxySQL terminates the backend and sends the other clients to an ordinary checkout. The same happens after `stall_ms` without a completed response, a protocol failure or COPY, where the running client receives 08006. After a lost connection or an error 57P01, 57P02 or 57P03 every unresolved request goes to an ordinary checkout, and only the running one uses a retry. Only this case needs a positive retry budget. A request displaced by another client's failure always goes back. `OFFLINE_SOFT` lets the batch finish.

A ParameterStatus can arrive at any point and is handled as in ordinary execution. When a prepared statement's plan is stale, ProxySQL removes the stale backend handle. If the running request can be redispatched, ordinary checkout prepares the statement again. Otherwise the running client receives the error. Later executions of the stale handle in the batch go to ordinary checkout. Failures reach `stats_pgsql_errors` and the error counters.

Measure `submitted` after complete native writes. `followers` counts commands behind a batch head. `submitted / batches` estimates depth, including singletons. `delivered` includes routed SQL errors. Check `aborted`, `orphaned` and `timeouts` separately. Snapshot boundaries can bisect a batch. Admission counters alone cannot prove execution.

The worker buffers one full response at a time using the existing native result builder. It hands each completed response to the ordinary session result and request-completion handlers, preserving row counts, logging, and simple and prepared query-cache insertion. Slow frontends and fairness need further work. The driver uses the configured cooldown duration and measures followers from the previous completion, retaining the configured ceiling on total time.

## Verification

Run the [integration probe](mysql-backend-pipelining/pgsql_shadow_probe.py) as an unprivileged user with PostgreSQL server tools available via `pg_config`, psycopg2 and PyMySQL. It creates private temporary clusters and uses both PostgreSQL backend implementations.

```sh
python3 -B doc/mysql-backend-pipelining/pgsql_shadow_probe.py ./src/proxysql
```

The probe checks off and shadow behavior, normal reads, row locks, multi-statements, transactions, error recovery, prepared hits and misses after a pool drain, learning, rule reloads, hostgroup opt-out and a changed search path.

Also run the [cross-session probe](mysql-backend-pipelining/pgsql_driver_probe.py). It requires the `openssl` executable for its TLS fixture. It locks the target table, verifies that followers were submitted before any reply, then releases the lock and checks a different result for each client. Plaintext and TLS runs cover simple and prepared executions, mixed batches with two SQL errors, a canceled command, a disconnected client and a stalled lease. The timeout case holds the lock for longer than 750 ms, verifies that only the running request fails and checks that every surviving frontend can issue a fresh read. Other cases check that a cancel, a terminated backend, `OFFLINE_SOFT`, a changed server setting and a stale prepared statement do not reach the other clients of the batch.

```sh
python3 -B doc/mysql-backend-pipelining/pgsql_driver_probe.py ./src/proxysql
```
