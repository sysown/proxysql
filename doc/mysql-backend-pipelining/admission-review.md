# MySQL pipeline admission reference

The [shadow mode](shadow.md) counters measure requests that could share a backend under the current policy. An excluded request follows ordinary processing. Only the [benchmark driver](driver.md) can transfer a connection to a worker.

## Request and checkout

| Stage | Checks | Effect on measurement |
|---|---|---|
| Session | Normal MySQL session with multiplexing enabled, no attached backend, no sticky or locked routing, no transaction affinity, no mirror or fast-forward and an idle server stream | Pinned requests bypass `evaluated`. The usual multiplexing flags cover temporary tables. |
| Routing | Final rule with `apply=1`, a matching explicit destination and `allow` or `learn`. A matching denial, malformed policy or rewrite vetoes the rule chain. | Default routing alone cannot qualify. |
| Execution policy | Zero effective retries, no forced fresh connection, GTID or lag constraint, delay, mirror target, query attributes or field list | The default retry setting can exclude an otherwise approved query. Changing retries affects ordinary error handling too. |
| Identity | Resolved password authentication, a valid default hostgroup and no LDAP or passthrough credentials | TLS, compression and negotiated EOF framing do not disqualify an identity. |
| Session state | Autocommit, no active transaction, no pending tracked SET or transaction options, and known user-variable state | Tracked user variables are compared by the ordinary checkout predicate. A query referencing variables is excluded. |
| SQL | Existing digest, nonlocking SELECT classification and cached multiplexing facts for variable references, GET_LOCK and SQL_CALC_FOUND_ROWS | No extra SQL parser, template, qualification, projection, type, predicate or row-count requirement. Function metadata remains incomplete. |
| Hostgroup | Configured, multiplexable hostgroup with valid limits and compatible warning policy, no ignored session variables, ONLINE server | Shadow measures compatibility independently of lease capacity. The global mode takes precedence. |
| Backend | Initialized, healthy, reusable, multiplexable, in autocommit and outside a transaction | The worker's exact [local-cache matching predicate](../../lib/MySQL_Thread.cpp) also checks session-tracking backoff, tracked options, change-user requirements, schema and variable matching. |
| Prepared execution | The selected connection already has the mapped statement | A miss follows normal lazy preparation. The [probe](shadow_probe.py) exercises cold and warm handles. Parameter types introduce no extra admission check. |

The query digest cannot establish that an arbitrary function, view or generated expression is independent of session state. Production execution remains blocked pending parser support and validation of the remaining [driver limitations](driver.md#limits-of-this-experiment).

## Interpreting eligibility

A backend that passes the ordinary exact checkout predicate at dispatch counts as `as_is` if no setup transition intervened. A backend that becomes compatible after synchronization counts as `setup`. Both contribute to `ready`. Only an as-is match can immediately join a collecting batch. A synchronized backend can start a new batch.

The worker keys timing by rule generation, digest, configuration versions, server, flags and existing identity and tracked variable hashes. It keeps up to 256 windows with fixed-size keys. Backend compatibility is checked independently. The [timing policy](shadow.md#adaptive-slow-query-threshold) applies to both categories of ready requests. The counters do not report the intersection of `as_is` and `eligible`.

The isolated driver also needs checkout pressure on the same worker and hostgroup, explicit compatible warning mode `capture` or `ignore` and capacity for a new lease or an open slot on a compatible lease. Use `Backend_pipeline_bench_followers` to count commands actually submitted behind another command.
