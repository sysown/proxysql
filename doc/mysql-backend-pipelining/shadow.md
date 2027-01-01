# MySQL backend pipeline shadow mode

The normal 4.0 build on v3.1 observes both `COM_QUERY` and `COM_STMT_EXECUTE`. It can estimate how many approved requests reached a compatible backend, how often setup was necessary and how many met the speed policy. **Every command still follows the ordinary session state machine.** No shared connections, companion commands, replay, extra checkouts or worker I/O changes. The default 3.1 build has no pipeline variable, counters or hooks.

See the separate [benchmark-only build](driver.md) for experiments with actual shared backend traffic.

## Try it locally

Build with `make PROXYSQL40=1`. Run the [integration probe](shadow_probe.py) as a non-root user with PyMySQL and MySQL 8.0 `mysqld` on PATH. It launches private ProxySQL and MySQL instances with temporary directories and Unix sockets. Optionally supply a second binary built from the same source with the default 3.1 profile to check isolation.

```sh
python3 -B doc/mysql-backend-pipelining/shadow_probe.py ./src/proxysql
```

The account requires SSL. The probe checks the server's session cipher and MySQL general log, exercises setup and immediate reuse, checks transaction bypass, verifies cold and warm decisions, reloads rules and hostgroup policy, and turns observation back off.

## Configure an experiment

**The global mode is a master switch.** With `mysql-backend_pipeline_mode=off`, hostgroups cannot turn observation on. With `shadow`, an approved query still needs a compatible hostgroup policy and a matching query rule. The hostgroup parser ignores a nested `"mode"` key, including `"mode":"off"`. To exclude one hostgroup, remove just `backend_pipeline` from its `hostgroup_settings` and load MySQL servers to runtime. The global `evaluated` counter can still advance before the hostgroup check.

Use an existing, audited read hostgroup. Merge the following example into its `mysql_hostgroup_attributes.hostgroup_settings`. Choose a warning policy compatible with existing behavior. Shadow mode never changes the warning count or sends SHOW WARNINGS on its own.

```json
{
  "backend_pipeline": {
    "warnings": "capture",
    "max_connections_pct": 40,
    "depth": 2,
    "samples": 32,
    "fast_us": 500000,
    "cooldown_ms": 1000
  }
}
```

Require effective `handle_warnings=1` and query digests for `capture`. For `ignore` require effective `handle_warnings=0` and disabled warning logging. Require depth 1–64 and an integer `max_connections_pct` from 1 through 100. Replace the earlier experimental `max_connections_per_server` key when upgrading a test configuration. The old absolute value alone no longer enables admission. Shadow mode reserves no capacity and simulates no queue. The final three settings above show their defaults. Their supported ranges are 1–255, 1–60,000,000 µs and 1–65,535 ms respectively.

In the benchmark driver, each server's cap is the smaller of `floor(max_connections × max_connections_pct / 100)` and `max_connections − 1`, with a lower bound of zero. The limit is shared across workers. The driver uses the current server limit at each new batch, so changing only `mysql_servers.max_connections` and loading it to runtime also changes the cap. A reduction allows existing batches to drain. It does not kill a running batch. At 40%, servers limited to 40 and 80 allow 16 and 32 shared connections respectively. A server limited to 2 allows none at 40%.

Add this attribute to an existing final MySQL routing rule with `apply=1`, explicit `destination_hostgroup` and effective retries zero. Keep the existing route. Adding or changing a routing rule, retry count or warning setting can itself change ordinary query behavior.

```json
{"backend_pipeline":{"admission":"learn"}}
```

Use ordinary query rule fields such as `digest`, `match_digest`, `username` and `schemaname` to choose traffic. Pipeline admission no longer reads a SQL template. **Review old rules before enabling shadow.** A previously narrow rule may now cover every SELECT matching its ordinary query rule criteria.

The session requires an existing digest, uses `Query_Info::is_select_NOT_for_update()` and reuses the multiplexing classifier’s cached facts for variable references, `GET_LOCK` and `SQL_CALC_FOUND_ROWS`. It does no additional SQL parsing. There is no pipeline-specific restriction on identifiers, formatting, projections, literals, joins or predicates.

**Function filtering is deferred in shadow mode.** The current digest metadata does not enumerate function calls. A SELECT invoking a function, including a stored function, may be counted. Reintroduce the function policy when the parser supplies that information. The counters estimate candidates and cannot establish the safety of live sharing.

- `allow` skips warm-up. `learn` requires consecutive fast successes. A matching `deny`, invalid pipeline attribute or rewrite vetoes the request. Unapproved statements follow ordinary execution.
- Pinned sessions bypass shadow classification. Only fresh requests can qualify. Keep normal multiplexing and routing restrictions, autocommit on both sides, no transaction uncertainty and no pending next-transaction options. Tracked user variables participate in ordinary backend matching, and init-connect runs through ordinary setup. Requests with unknown user-variable state, ignored session variables, unsupported identities, mirrors, query attributes, cache, delays, forced fresh connections and lag or GTID constraints stay on the ordinary path.
- Hostgroup, server, rule or variable changes can invalidate history. Each worker retains up to 256 timing windows. The 64-bit timing key includes the query digest, rule generation, server and configuration versions, hostgroup, address, port, backend flags and existing connection identity and tracked variable hashes. Different digests under one rule have independent histories. Queries with different literals that normalize to the same digest share history when the other key fields match. Existing backend compatibility checks govern connection sharing independently of this timing key. Learned windows expire after 60 seconds without samples. A failed, newly pinned or slow result resets learning and starts cooldown. Timing includes backend execution and transfer through the terminal reply. It excludes pool wait and setup. The cost of a future warning companion is unmeasured.

### Adaptive slow-query threshold

The hostgroup's `fast_us` is a hard ceiling on dispatch-to-reply time for slow-query classification. It defaults to 500 ms. A success above the threshold, an error or a newly pinned backend starts a cooldown of `cooldown_ms` (default 1 second) for the corresponding digest and backend state. The cooldown affects future eligibility. It does not kill a running request or replace the query deadline or batch stall watchdog.

Each worker samples positive waits from the existing checkout timer for ordinary, unconstrained waiters that acquire a physical backend in this hostgroup. This includes waiters whose SQL is ineligible for sharing. A waiter joining a batch, a cancellation and an immediate acquisition supply no checkout sample. This estimates current checkout pressure while the driver is running. It cannot directly measure the wait clients would have experienced with sharing disabled.

The worker tracks at most 256 hostgroups and computes the nearest-rank p95 for each group of 64 waits. It keeps the highest such p95 from the current and previous half-second intervals. During the first partial group in each interval it uses the largest available wait. This retains a recent busy period while allowing the estimate to fall within a second as the queue subsides. At dispatch, the worker takes the smaller of this estimate and `fast_us`. Without a recent estimate it uses the configured ceiling. Requests already in flight retain their original thresholds.

Ordinary requests and batch heads use dispatch-to-reply time. For a follower the benchmark driver compares the gap from the preceding complete reply with the adaptive threshold. The configured ceiling still applies to the follower's entire dispatch-to-reply time. See [the timing comparison](bench/followers.md).

### Prepared execution

Both protocols use the same rule, session, backend compatibility and timing checks. For an execution, the digest, digest facts and nonlocking SELECT decision come from `CurrentQuery.stmt_info`. The usual client statement mapping and binding path remains responsible for parameters. Shadow does no additional SQL parsing or parameter type comparison.

The one additional check uses the result of the existing `find_backend_stmt_by_global_id()` lookup on the selected connection. A global entry alone cannot satisfy it. A miss ends observation for this request. ProxySQL still prepares and executes it normally. A subsequent request can hit. A client `COM_STMT_PREPARE` or an internal prepare is never a separate sample.

### Enable observation

After reviewing any other pending admin changes, load the corresponding server and rule configuration and enable observation on the test node.

```sql
LOAD MYSQL SERVERS TO RUNTIME;
LOAD MYSQL QUERY RULES TO RUNTIME;
SET mysql-backend_pipeline_mode='shadow';
LOAD MYSQL VARIABLES TO RUNTIME;

SELECT Variable_Name, Variable_Value FROM stats_mysql_global
WHERE Variable_Name LIKE 'Backend_pipeline_shadow_%'
ORDER BY Variable_Name;
```

Use `SET mysql-backend_pipeline_mode='off'` followed by `LOAD MYSQL VARIABLES TO RUNTIME` to stop new observations. In-flight measurements can still finish. There is no live mode.

## Read the counters

Use differences over the same interval. All counters are cumulative across workers with the prefix `Backend_pipeline_shadow_`.

| Suffix | Meaning |
|---|---|
| `evaluated` | Fresh backend-bound text queries and prepared executions after the session binding check. Excludes local answers and pinned work. |
| `reject_policy`, `reject_sql`, `reject_state` | Policy or route exclusion, missing digest or excluded read, or incompatible state respectively. An early backend acquisition failure may never reach a final classification. |
| `ps_hits` | Prepared executions passing the common compatibility checks with a statement already present on that backend. Counted before the timing decision. |
| `ps_misses` | Otherwise compatible executions missing the statement on that backend. Counted once, excluded from `ready`, `eligible` and learning. |
| `ready` | Approved requests reaching ordinary dispatch with compatible state. Equals `as_is + setup`. |
| `as_is` | The selected connection passed the ordinary exact checkout predicate at dispatch without a setup transition. |
| `setup` | The selected connection matched only after ordinary verification or a setup transition. This could create capacity in a future implementation. |
| `eligible` | Ready requests passing the timing policy at dispatch, including possible promotion after setup. |
| `completed`, `elapsed_us` | Successful results and aggregate dispatch-to-result time. Row count, byte size and streaming do not disqualify a successful result. |
| `cooldown_starts` | Transitions into cooldown from slow, failed or newly pinned results. Repeated observations while cooling down neither increment this counter nor extend the deadline. |
| `threshold_us` | Sum of the adaptive thresholds captured at dispatch for successful completions. Divide its delta by the delta of `completed` to obtain the mean effective threshold in microseconds. |
| `failed`, `slow`, `post_pin` | Unsuitable results or execution failures, successful samples over budget, and observed pinning at request end. These may overlap. |
| `learn_samples` | Successful, unpinned observations for learn rules, including slow samples. |

The prepared statement hit rate is `ps_hits / (ps_hits + ps_misses)` when the denominator is nonzero. Requests rejected before the statement check contribute to neither counter. Hits can still be cold or in cooldown. Measure binary reply size and row count after the connector's rows have populated the result set.

**The immediate-match fraction is `as_is / ready`.** It describes the backend chosen by normal checkout. It cannot establish how often another compatible request was concurrently waiting, whether an existing pipeline had capacity, or how much throughput would improve.

## Transport

There is no new file descriptor I/O. The standard `RunQuery` and `MySQL_Connection::async_query` path uses the 4.0 build's patched MariaDB Connector/C 3.4.11. Its `ma_pvio_read` and `ma_pvio_write` dispatch through the negotiated TLS context when present. Its NET layer handles compressed packet framing.

For live sharing the proposed [transport adapter](README.md#one-transport-owner) must integrate with the connector's async scheduling. Plain descriptor reads or writes would bypass TLS and connector buffering. Calling synchronous PVIO functions from the worker can block. Live TLS support still requires independent read and write state, retry buffers, readiness in either direction, pending plaintext and compression sequence handling.
