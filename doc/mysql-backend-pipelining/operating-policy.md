# Operating policy for experimental MySQL backend pipelining

> Historical design proposal. The [current runtime behavior](README.md) and [driver](driver.md) supersede earlier rollout, retry and compile-time recommendations.

**Recommendation for 4.0** — compile the whole experiment under `PROXYSQL40`, ship it off and start with shadow observations. Require a hostgroup budget, a query rule and the [semantic safety checks](#mandatory-admission-checks) before sharing. Learn **speed** only after establishing **safety**. Use a stall watchdog even for explicitly allowed reads. A pipeline timeout and a client query timeout have different meanings.

This document supersedes the earlier rollout and warning recommendations. [Worker ownership](worker-ownership.md) describes the connection lifecycle. See [implemented shadow mode](shadow.md) for the subset available in the 4.0 build. The [benchmark-only driver](driver.md) implements finite batches, worker ownership and a stall watchdog. The rest of this document describes the target policy.

## Build and activation

Use [the v3.1 source tree at 5e5c7299f](https://github.com/sysown/proxysql/blob/5e5c7299f/Makefile#L36-L70) with `make PROXYSQL40=1`. Its [tier definitions](https://github.com/sysown/proxysql/blob/5e5c7299f/include/proxysql_tier.mk) enable `PROXYSQL31` in both profiles. Guarding with that macro alone would ship the experiment in 3.1. The [4.0 connector](https://github.com/sysown/proxysql/blob/5e5c7299f/common_mk/mariadb_connector.mk) is 3.4.11. Verify the packet adapter against that version.

- Compile new sources only for 4.0. Guard the registry, poll metadata, enum additions, session fields, query-rule output, settings, counters, connector hooks and all call sites. Preserve 3.1 enum values, object sizes, hot paths and admin schema. A runtime flag alone cannot provide this isolation.
- Global `mysql-backend_pipeline_mode` accepts `off` (default) and `shadow`. A future live version could add `on`. Shadow runs ordinary queries once and records hypothetical eligibility and isolated timings. No duplicate execution, companion SQL, new backend connection or reservation. For live sharing, moving back to off must also drain existing work and retain already published session diagnostics until normal invalidation.
- Parse the proposed hostgroup policy in [hostgroup_settings](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_HostGroups_Manager.cpp#L7214-L7226) and the query policy in [mysql_query_rules.attributes](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Query_Processor.cpp#L840-L852). Validate on load, copy into worker rules and carry the final result through the query processor. An explicit deny anywhere in the matching rule chain wins. Require affirmative permission on the final applicable route. Missing, invalid or conflicting settings disable sharing. Revalidate on reload and invalidate learned entries for changed policy generations.

Example hostgroup policy for an experiment on a low-latency network. These are starting values to sweep, not universal thresholds.

```json
{
  "handle_warnings": 1,
  "backend_pipeline": {
    "max_connections_pct": 50,
    "depth": 2,
    "warnings": "capture",
    "samples": 32,
    "fast_us": 500000,
    "cooldown_ms": 1000,
    "stall_ms": 5,
    "head_limit_ms": 20,
    "replay_reads": false
  }
}
```

Example attributes on an approved routing rule with the existing `retries` column set to zero.

```json
{
  "backend_pipeline": {
    "admission": "learn"
  }
}
```

Select workloads with the existing MySQL query rules. [Shadow admission](shadow.md) reuses the digest already produced by the session.

Keep the global switch local to each node during rollout. Avoid depending on older cluster members to interpret new JSON attributes. Treat the classification ceiling and watchdog as separate controls. For a future absolute deadline require the active stall timeout to fit inside the head deadline. Validate conversions before constructing monotonic deadlines. Keep the existing per-server connection ceiling, ordinary capacity reserve, memory budget and route checks.

## Warning contracts

Require **exactly one** of `capture` or `ignore` on each enabled hostgroup. No implicit default. Report a missing or invalid mode at configuration load and disable sharing for that hostgroup. Ordinary execution retains its existing warning behavior. Once B is submitted behind A, it can replace A's diagnostics before the worker gets a chance to pin the connection. Freeze the selected mode for each lease and drain on policy change.

| Mode | Wire behavior | Frontend behavior |
|---|---|---|
| `capture` | Send a separate `COM_QUERY SHOW WARNINGS` immediately after **every** primary, in the same output batch | Retain the count and rows by logical session, serve diagnostics locally and satisfy logging from the same snapshot. Require effective warning handling, digest support and an approved diagnostic contract. |
| `ignore` | No companion | Suppress warning counts in rendered terminals and expose empty warning rows and zero count. Require effective `handle_warnings=0` and warning logging off. Preserve primary errors and all other status information. |

Conflicting policies take the ordinary path. Never silently turn off existing logging. For the first shared canary use a dedicated hostgroup already configured to ignore warnings. Qualify capture separately.

### Capture protocol

```text
logical depth 2    [    A    ] [    B    ]
wire FIFO          [ A ][ WA ] [ B ][ WB ]
session ready              ↑           ↑
```

Reserve both commands together, including response space. Depth limits logical reads. The wire queue must fit twice that many commands in capture mode. Each command starts its own sequence. A prepared execute still uses a text companion. Encoding two independent commands avoids enabling multi-statements. Encode the negotiated attribute prefix for the companion when required.

The primary and companion are inseparable after either has entered the transport. If A disconnects, consume both replies and drop the snapshot. Even a primary ERR leaves WA in the FIFO. Preserve that ERR, including SQLSTATE and message. A diagnostic failure cannot turn it into a success. If the primary succeeded but WA is missing or invalid, fail the buffered request and retire the lease. Do not fetch diagnostics from another backend, replay the completed primary or allow B's reply to become WA.

The benchmark capture path encodes the primary result before reading the companion, and keeps the original session request active until the companion has completed. Only then may a deferred client command execute. The companion has no independent client digest, query rules, cache, logging recursion or retry. Include the companion in backend byte and query accounting and in the pipeline timing observation. Apply the same effective warning policy to both metadata and final packets.

Store an owned snapshot with session generation, request serial, character set, primary count, diagnostic rows and validity. Keep counts independent of row count. [MySQL's warning semantics](https://dev.mysql.com/doc/refman/8.0/en/show-warnings.html) allow `max_error_count` to limit retained messages while the total continues to grow. The primary terminal's count is 16 bits and ERR has no count. For a primary ERR the experimental implementation reports the retained condition count, and reports capture failure if the companion cannot be consumed. An exact untruncated count would require an additional `SHOW COUNT(*) WARNINGS` companion for every primary.

- Replace the snapshot on the next nondiagnostic command, including a clean read, cache hit or ordinary execution. Clear it on reset, change-user or teardown. Repeated SHOW and COUNT do not consume it. Handle `SHOW WARNINGS LIMIT offset,count` by slicing the retained rows. Rebuild packets for the requesting frontend.
- Add a distinct snapshot state alongside [the current warning_in_hg path](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Session.cpp#L9456-L9520). A detached session cannot truthfully point to a pinned backend. Route every supported diagnostics form through the snapshot before generic forwarding, including the [no-digest special case](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Session.cpp#L2231-L2270). `SELECT @@warning_count` consumes the previous diagnostics according to MySQL's SELECT semantics. Cover SHOW ERRORS, prepared diagnostics and GET DIAGNOSTICS explicitly before claiming full compatibility. While a snapshot owns diagnostics, fail unsupported diagnostic access explicitly. Never forward it to a random pooled connection. Exclude clients needing unsupported forms from sharing up front.
- Bound retained bytes per request, session and worker. Retain the charge until invalidation, even while the frontend is idle. Reject admission when reservations are unavailable. On unexpected overflow, fail closed before any success is sent. Never silently shorten the server's diagnostic list. If the application contract cannot be checked, keep ordinary execution.

## Mandatory admission checks

**Ordinary multiplexing decides whether the pipeline path is reachable.** A pinned session runs on its existing backend. Skip pipeline classification, lease lookup, promotion, shadow evaluation and learning. Resume consideration only when ordinary session handling permits multiplexing again.

Use the existing [session binding and release policy](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Session.cpp#L12187-L12259) and [backend multiplexing decision](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/mysql_connection.cpp#L3067-L3078). Consume their outcome without copying the list of reasons into pipeline code. A backend must remain multiplexable at promotion and on every join.

**Only share a read if it is safe for the server to execute the next client's command immediately.** Check the frontend and final SQL before looking for a lease. Check the physical state at promotion and on every join. Recheck mutable state and generations before committing bytes. A miss takes the ordinary path once. Neither `allow`, a warm `learn` entry nor a forced multiplex setting can bypass these checks. Train only on ordinary samples that passed the same semantic checks at dispatch.

### Can this session use this backend as-is?

**If this exact backend were idle now, could ordinary ProxySQL give it to this session and run this command immediately, without changing anything?** Require a definite yes for each session and lease pair. Ignore only the fact that earlier approved reads occupy the wire. Retain all ordinary routing, authorization, reuse and multiplexing restrictions. The pipeline adds stricter transaction, statement, warning and resource limits.

1. Apply the [worker's local checkout criteria](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Thread.cpp#L7536-L7567). Require a healthy, reusable connection on an eligible server, matching tracked options, the same username and current schema, no `requires_CHANGE_USER` and zero mismatched variables. Even a fully qualified query requires the same current schema.
2. Use the ordinary exact checkout predicate for effective session state, including charset, collation, SQL mode, time zone, transaction settings and [sql_select_limit](https://github.com/sysown/proxysql/blob/5e5c7299f/include/proxysql_structs.h#L2021). A backend-only variable can require a reset and a frontend-only variable can require a SET. Reuse the existing variable matching, reset and identity decisions in both checkout and pipeline admission.
3. Require the complete [pre-execution verification chain](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Session.cpp#L7986-L8048) to need no action. Extract its decisions as side-effect-free predicates shared with ordinary execution. Include init-connect, identity setup, autocommit, negotiated options, session tracking, SET NAMES, variable synchronization and any required prepare. Never run mutating handlers on a live lease. [BackendSyncDecision](https://github.com/sysown/proxysql/blob/5e5c7299f/include/BackendSyncDecision.h) covers only username, schema and autocommit.

**State is fixed per lease.** A new backend can synchronize normally while exclusive. At promotion freeze its verified state. For every join compare the requesting session to that snapshot, independently of the first session's lifetime. Filter before ranking by queue length. On mismatch try another compatible lease or continue ordinary checkout. Never reconfigure a shared connection for a join. An incompatible request leaves the lease usable by others. Unexpected drift of the lease itself stops admission and invalidates affected work.

| Requested state | Lease state | Decision assuming other gates pass |
|---|---|---|
| `reader`, `fixture`, `sql_select_limit=0` | Same | Admit. The expected lookup result is empty. |
| Same user and schema, default limit | Limit 0 | Skip this lease. |
| Different username or current schema | Otherwise identical | Skip this lease. |

In shadow mode evaluate the predicate on the selected backend **before** ordinary synchronization and compare its prediction with actual setup actions. Recheck after synchronization to measure promotion opportunities separately. Record mismatch reasons and distinct compatible state counts per worker. A high rate of safe queries may still yield few joins when many different users or schemas share a hostgroup.

### Autocommit and transaction state

| Evidence required | Reason to decline |
|---|---|
| Frontend `MySQL_Session::autocommit == true` and consistent client state | [Ordinary read handling](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Session.cpp#L3595-L3649) can allow a frontend with autocommit off to use a backend with it on. The pipeline forbids this exception. |
| No active or uncertain transaction anywhere in the session | An explicit `START TRANSACTION` can leave autocommit on. Reject transaction affinity, savepoints, XA, outstanding SET, next-transaction characteristics and other held backends. Check all hostgroups. |
| Live backend with a trustworthy last status, `IsAutoCommit()` true, `IsActiveTransaction()` false and multiplexing allowed | Require `SERVER_STATUS_AUTOCOMMIT` and neither `IN_TRANS` nor `IN_TRANS_READONLY`. Reject unknown status or disagreement. [IsAutoCommit()](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/mysql_connection.cpp#L3016-L3078) can infer true after reset without a confirmed status bit. |
| Clean connection history and [as-is compatibility](#can-this-session-use-this-backend-as-is) | Apply the [session, policy, server and synchronization checks](README.md#admission-is-a-correctness-decision). Require known state with no pending synchronization. Never issue SET or reset between slots. |

On success verify the status again for both the primary and any companion. A transaction flag, loss of autocommit, unexpected session change or loss of certainty stops writes and invalidates the lease. Apply the [failure policy](README.md#failure-policy) to affected requests. An ERR has no status bits. Keep the primary error and honor any resulting transaction uncertainty even if a companion succeeds. Post-execution checks cannot protect followers that already ran.

### Session digest and function policy

The session’s nonlocking SELECT check and existing multiplexing facts supply the read classification. The pipeline has no separate SQL grammar. The query processor chooses the rule. Learning and cooldown use the session’s digest together with the server, schema and effective session state.

For now shadow mode applies no general function filter. Once the parser supplies the functions used by a statement, use that metadata to reinstate the policy for known functions and exclude unknown calls. Until then a shadow hit cannot certify independence from session state. The original request still executes on its ordinary backend.

### Implicit session dependencies

Different leases can serve different nondefault settings. The [database controls](#evidence-and-release-gates) illustrate why the limit must match. A limit of zero is valid when both sides agree. If the tracker lacks evidence, keep the request exclusive.

A SELECT also updates implicit diagnostics. Keep workloads relying on later `FOUND_ROWS()`, `ROW_COUNT()` or other unmodeled connection history exclusive from the start. Rejecting that later statement alone cannot recover a prior backend's state. The warning companion is an internal command. It never authorizes client diagnostic SQL on a shared lease.

## Slow-query admission

| Rule | Behavior after semantic validation |
|---|---|
| Missing or `deny` | Ordinary execution. |
| `allow` | Admit without learning warm-up. Still subject to queue budgets, quarantine, deadlines and all safety checks. |
| `learn` | Observe ordinary executions first. Promote only after a full run of fast, small, successful independent samples. |

Use a bounded worker-local table keyed by server identity and generation, hostgroup, backend principal, schema, query digest, protocol, effective session state and policy generation. A digest narrows lookup. It cannot grant permission. On eviction, stale statistics, DDL or a server change start cold. Avoid logging literal values or using SQL strings as metric labels.

The [adaptive threshold](shadow.md#adaptive-slow-query-threshold) follows physical checkout waits in each worker and hostgroup. For a first test require 32 consecutive ordinary executions within that budget. Measure from dispatch on a ready backend through the full terminal, excluding pool wait, initial setup and frontend drain. Include the expected companion cost in capture-mode admission. Establish that cost on isolated depth-one capture trials before increasing depth. Continue to route a small sample, for example 1 in 128, to ordinary execution instead of duplicating reads. The threshold includes backend RTT. A recent maximum over 32 reads is a conservative heuristic, not evidence of a particular p99.

**Do not train on a follower's total latency.** B may spend 20 ms behind A and execute in 50 µs. A stalled head stops refill and triggers cooldown for the suspected digest on that server. Relearn using ordinary samples after cooldown. With simultaneous slowdowns on multiple digests, back off the server and reduce depth. Do not mark every follower slow. A slow client draining output needs the existing backpressure path and cannot establish a slow SQL sample.

Among compatible leases choose the earliest projected finish. Reject admission when the estimated remaining head time plus the budgets of predecessors and this request would consume its remaining deadline. Depth two is the initial cap. Avoid sharing across very different latency classes. Keep ordinary capacity for cold, rejected and replayed work.

## Three clocks and bounded recovery

1. **Request deadline.** Retain [rule, hostgroup, global priority](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Session.cpp#L7116-L7145). Start once on admission and include queue time. Preserve acquisition limits separately. An expired or explicitly cancelled command cannot be replayed.
2. **No-progress timer.** For a submitted head start at the later of becoming head and transport submission. Reset only on validated backend response progress for that head. A follower write, unrelated socket wakeup or a few incomplete header bytes do not count. Use a separate write deadline for output blocked before submission. Distinguish intentional read pauses for frontend backpressure.
3. **Absolute head limit.** Starts with that head's timer and spans the primary and its companion. Never reset it on partial results. A continuously productive pipeline has no fixed lifetime timeout beyond normal connection expiry. A single trickling result cannot occupy it indefinitely.

For a future sliding window stop refill at the adaptive threshold. If the head completes before a hard limit, honor valid replies and reassess eligibility. On a stall or absolute limit, quarantine the lease, invalidate readiness, freeze writes and classify **every** slot. Queue the earliest deadline across all live and orphaned requests in the worker poll timeout. Use the same one-shot outcome transition for completion, cancellation and expiry.

| State at a watchdog abort | Action |
|---|---|
| Terminal outcome already committed | Keep it. Never replay. |
| Recipient gone | Release its resources without a response. |
| Deadline expired or cancelled | Report the ordinary timeout or cancellation if possible. No retry. |
| Provably unsent and live | Withdraw the request and do normal checkout once, bypassing pipelines. |
| Possibly sent, no response observed | Fail by default. Allow one ordinary replay only under the contract below. |
| Any response started, including primary complete with companion pending | Do not replay. Preserve a known primary ERR. Fail an incomplete buffered success. Close a frontend if partial output prevents valid completion. |

**Optional replay contract.** Require the hostgroup flag, explicit rule `replay_safe=true`, a positive existing query retry budget and a validated deterministic, side-effect-free autocommit text lookup. The operator must accept that a read can execute twice and return newer data. Reject causal reads, stateful queries, partial results and prepared executes initially. Revalidate route, authorization, generation, remaining time and capacity at reissue. Consume one retry, mark the request permanently ineligible for sharing and never reset its deadline or run rules and logging twice. Use a bounded per-server retry budget. Prioritize eligible followers ahead of the suspected slow head to avoid recreating the queue. When the budget is exhausted fail remaining ambiguous work.

Retire the **whole** physical connection. Never issue KILL QUERY against the backend thread ID for a particular slot. Closing a socket alone does not establish that the server has stopped. For the opt-in experiment require reliable termination confirmation on the original server before replay of possibly sent work. A separate bounded control path may kill the leased connection while its identity is still held. Never issue a late kill by a recycled ID or across a failover. If confirmation is unavailable, the deadline expires or the server is overloaded, fail rather than amplify load. Do not block the worker waiting for confirmation. Confirmation cannot undo an already executed SELECT.

## Evidence and release gates

Run `python3 -B doc/mysql-backend-pipelining/policy_probe.py` with the [wire probe prerequisites](README.md#reproducible-backend-experiment). It uses only a disposable local MySQL server. On 8.0.46 the paired controls passed all 12 TLS, compression and EOF combinations. They retained distinct A and B messages, consumed the companion after error 1064, cleared diagnostics after a clean table lookup and observed **two warnings with one stored row** at `max_error_count=1`.

On the same server all six example projections passed. The OK for `START TRANSACTION READ ONLY` carried both AUTOCOMMIT and IN_TRANS, while an idle `SET autocommit=0` carried neither. The identical SQL `SELECT n FROM fixture.fast WHERE id=1` returned 12 normally, no row under `sql_select_limit=0` and 99 with a same-name temporary table. After a one-row lookup, `FOUND_ROWS()` returned 1 both immediately and after an empty `SHOW WARNINGS`, but 0 with a missing-key lookup interposed instead. These are direct database controls. The probe deliberately sends otherwise ineligible SQL to set up and test state.

Measured classic-protocol bytes per successful warning-free lookup, including headers, at depth eight without TLS or compression.

| EOF mode | Primary request + reply | With SHOW request + reply | Extra bytes per lookup |
|---|---:|---:|---:|
| Classic | 42 + 73 = 115 | 60 + 190 = 250 | 135 |
| Deprecated | 42 + 66 = 108 | 60 + 176 = 236 | 128 |

The additional server command and metadata have a cost even when the diagnostic result is empty. This measures wire volume for one tiny result, not a throughput penalty.

A controlled table lock blocked a point lookup and its unrelated follower for the 25 ms observation window. An independent backend returned the follower immediately during the lock. Releasing the lock preserved FIFO. In a separate run the fixture killed its own blocked connection, confirmed disappearance, released the lock and repeated both reads on the ordinary connection. Another control obtained 11 from an unread original response and 12 on a later execution after an intervening update. No live ProxySQL retry path was exercised.

The [C++ model](policy_model.h) and [ownership probe](ownership_probe.cpp) exercise policy choices with a synthetic clock and real v3.1 fairness headers. See [build instructions](worker-ownership.md#first-implementation-and-tests). The probe compiles to an empty translation unit without `PROXYSQL40`. It does not establish binary parity for a future production integration.

Before rollout run both full build profiles, differential TAP tests with the feature off, shadow and depth one, then depth two with allow versus learn and capture versus ignore. Inject rare lock waits, slow clients, trickling results, a stalled companion, limit changes, reconnects and simultaneous aborts. Track follower wait separately from head time, admission reasons, quarantines, retained warning bytes, companion overhead, abort fan-out, replays and ordinary pool p99. Keep replay disabled until the controlled failure suite passes and fixed-rate tests show bounded tail latency and retry load.
