# MySQL pipeline admission reference

The [shadow mode](shadow.md) counters measure requests that could share a backend under the current policy. An excluded request follows ordinary processing. Only [live execution](driver.md) can transfer a connection to a worker.

## Request and checkout

| Stage | Checks | Effect on measurement |
|---|---|---|
| Session | Normal MySQL session with multiplexing enabled, no attached backend, no sticky or locked routing, no transaction affinity, no mirror or fast-forward and an idle server stream | Pinned requests bypass `evaluated`. The usual multiplexing flags cover temporary tables. |
| Routing | Default learning for ordinary routing. An optional final rule with a matching destination can allow or learn, and any matching denial, malformed policy or rewrite vetoes the rule chain. | Unruled safe queries train the default policy. |
| Execution policy | No forced fresh connection, GTID or lag constraint, delay, mirror target, query attributes or field list | An unresolved read may use the ordinary retry budget on a lost transport. |
| Identity | Resolved password authentication, a valid default hostgroup and no LDAP or passthrough credentials | TLS, compression and negotiated EOF framing do not disqualify an identity. |
| Session state | Autocommit, no active transaction, no pending tracked SET or transaction options, and known user-variable state | Tracked user variables are compared by the ordinary checkout predicate. A query referencing variables is excluded. |
| SQL | Existing digest, nonlocking SELECT classification and cached multiplexing facts | No template, qualification, projection, predicate or row-count requirement. General function filtering is deferred until the existing parser provides the function list. |
| Hostgroup | Multiplexable hostgroup with valid limits and compatible warning policy, no ignored session variables, ONLINE server | Shadow measures compatibility independently of lease capacity. The hostgroup inherits each global setting unless it overrides it. |
| Backend | Initialized, healthy, reusable, multiplexable, in autocommit and outside a transaction | The worker's exact [local-cache matching predicate](../../lib/MySQL_Thread.cpp) also checks session-tracking backoff, tracked options, change-user requirements, schema and variable matching. |
| Prepared execution | The selected connection already has the mapped statement | A miss follows normal lazy preparation. The [probe](shadow_probe.py) exercises cold and warm handles. Parameter types introduce no extra admission check. |

The current admission gate does not classify function calls beyond existing digest facts. Use a deny policy for calls and database-defined objects that depend on or change session state outside those facts. The planned parser metadata will supply the function list for the shared admission policy. See [driver limitations](driver.md#failure-handling-and-remaining-limits).

## Interpreting eligibility

A backend that passes the ordinary exact checkout predicate at dispatch counts as `as_is` if no setup transition intervened. A backend that becomes compatible after synchronization counts as `setup`. Both contribute to `ready`. Only an as-is match can immediately join a collecting batch. A synchronized backend can start a new batch.

The worker keys timing by rule generation, digest, configuration versions, server, flags and existing identity and tracked variable hashes. It keeps up to 256 windows with fixed-size keys. Backend compatibility is checked independently. The [timing policy](shadow.md#adaptive-slow-query-threshold) applies to both categories of ready requests. The counters do not report the intersection of `as_is` and `eligible`.

Live execution also needs checkout pressure on the same worker and hostgroup, explicit compatible warning mode `capture` or `ignore` and capacity for a new lease or an open slot on a compatible lease. Use `Backend_pipeline_bench_followers` to count commands actually submitted behind another command.
