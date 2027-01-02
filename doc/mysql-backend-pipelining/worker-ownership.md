# Worker ownership of MySQL backends

> Historical design proposal. The [current runtime behavior](README.md) and [driver](driver.md) supersede earlier rollout, retry and compile-time recommendations.

Target the **4.0 build** of [the v3.1 branch at 5e5c7299f](https://github.com/sysown/proxysql/tree/5e5c7299f58a0a415a716c203c6110c051b88664), with `PROXYSQL40=1`. See the [operating policy](operating-policy.md) for build isolation, warning capture, slow-query controls and replay. This is the core integration proposal for the [pipeline design](README.md). It supersedes the tag-specific integration notes there. The proposed types and transitions below are design work. The [benchmark-only implementation](driver.md) exercises the transfer with fixed batches and the existing connector.

## The architectural decision

**Schedule the physical connection independently of the session that submitted the first command.** The worker drives the socket to the end of its work even if that session has disappeared. The session still decides what a successful command means for the client. The hostgroup manager (HGM) still decides where physical capacity exists.

There are three independent questions for each backend.

| Question | Authority | Lifetime |
|---|---|---|
| Which server paid for the connection? | HGM, `ConnectionsUsed`, server limits, routing and fairness | Physical checkout to return or destruction |
| Who may operate the wire? | One worker, through exactly one active driver | From acquisition through the last read and cleanup |
| Whose state must remain on it? | Exclusive session binding, or a fixed compatible state with one recipient per command | Possibly many commands for a transaction, one request per participant in a shared window |

A transaction needs **exclusive affinity**. It does not need its frontend to own the socket's lifetime. Conversely, worker ownership alone gives no permission to share a transaction. Long term, use one worker-owned backend abstraction for both modes. Keep the existing session driver for exclusive traffic during migration.

The decisive test is to disconnect A after the worker has sent A and B on one connection. A's frontend and query storage must be reclaimable immediately. The worker must still consume A's response, honor its status, deliver only B's reply to B, and retire the backend even if B disappears too. A synthetic session standing in for A leaves the same lifetime problem hidden in the driver.

## What changed since 3.1.14

I applied 0001 through 0004 in order in a disposable export of `v3.1.14`. All four applied. On the v3.1 branch the series already conflicts at 0001 in the scheduler, HGM and worker. Port the pipeline semantics separately. The independent throughput reproduction reported by the maintainer supports pursuing the idea. It does not isolate the effect of each worker change on this newer revision.

| Patch | What the branch does | Decision |
|---|---|---|
| 0001, failed PREPARE | [e61dacd51](https://github.com/sysown/proxysql/commit/e61dacd51) preserves prior transaction uncertainty across successful and failed prepares. | Keep head. A prepare cannot establish that an uncertain connection is clean. |
| 0001, pool wake and waiter gate | [PoolFairness](https://github.com/sysown/proxysql/blob/5e5c7299f/include/PoolFairness.h) subscribes a worker's eligible head, coalesces notifications and protects a turn. [PgSQL_Waiter_Lists](https://github.com/sysown/proxysql/blob/5e5c7299f/include/PgSQL_Waiter_List.h) also serves MySQL and handles local releases, retries and deadlines. | Preserve those policies. Broadcasting every slot completion to waiting workers would be incorrect. |
| 0001 fast lane and 0003 priority batch | [Worker_Scheduler](https://github.com/sysown/proxysql/blob/5e5c7299f/include/Worker_Scheduler.h) interleaves under low pressure and defers backendless sessions under contention. MySQL batches waiter handling in `run_late`. This differs from repeated zero-timeout polls. | Give ready backends a bounded turn. Evaluate extra polling only if traces show scheduling delay. |
| 0002, general epoll backend | [Worker_Epoll::prepare/wait](https://github.com/sysown/proxysql/blob/5e5c7299f/include/Worker_Epoll.h#L225-L255) watches frontends via epoll or kqueue. Other descriptors go into the smaller poll set. The worker can switch to plain poll. | Keep both paths. A pipeline backend belongs with the other backend descriptors. |
| 0003, io_uring and multishot receive | Separate experimental I/O mechanism. Current worker ownership and continuation queues do not require it. | Leave out of the pipeline changes. No liburing build dependency. |
| 0004, adoption at `push_MyConn_local` | [Current local release](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Thread.cpp#L7758-L7812) follows stream detachment. [AdaptiveLocalCache](https://github.com/sysown/proxysql/blob/5e5c7299f/include/AdaptiveLocalCache.h) may retain idle capacity across passes. | Promote at a verified command boundary **before** detachment. A busy lease is never a cached connection. |

Also preserve [Connector/C's wait-before-read optimization](https://github.com/sysown/proxysql/commit/edb7f5754) on the normal path. A shared driver should wait for readiness when it needs new bytes, but first process buffered TLS, decompression or parser data. Use the current branch as the baseline.

## Replace one implicit ownership chain

Today the same chain serves routing history, I/O, lifetime, timeouts and logging.

```text
MySQL_Session → MySQL_Backend[hostgroup] → server_myds ⇄ MySQL_Connection
                                               │              │
                                               └─ sess        └─ MYSQL, NET, TLS, local_stmts
```

[MySQL_Backend](https://github.com/sysown/proxysql/blob/5e5c7299f/include/mysql_backend.h) contains per-session hostgroup history, including GTIDs. Keep it session-local. Extract the right to drive the physical connection from that history.

```text
MySQL_Thread
    backend registry[backend index, generation]
        └─ BackendLease ── one checked-out MySQL_Connection
             ├─ poll registration, transport, codec, expiry, server accounting
             ├─ exclusive binding  OR  fixed shared state
             └─ ordered slots [request A, request B, …]
                                      │
                  completed result + request identity
                                      ▼
    live request registry ──→ owning MySQL_Session ──→ frontend output
```

Use a move-only lease with a single release authority. A worker can own many leases. A session can have several exclusive bindings in different hostgroups as it can today. A session using a shared slot has no such bindings and at most one outstanding logical command. In capture mode a logical slot includes a primary and its diagnostic companion, with a separate response boundary for each. A slot never owns a session or holds a raw pointer to its query buffer.

| Proposed object | Contents | Explicitly excluded |
|---|---|---|
| `BackendLease` | Physical connection, stable server identity while checked out, accounting token, transport, poll key, deadline index, driver mode, FIFO, immutable state snapshot | A current frontend, client query rules or a borrowed session pointer |
| `RequestHandle` | Worker-local session index and generation plus monotonically increasing request serial | FD, position in the swappable session array or processlist ID as sole identity |
| `CommandSlot` | Handle or orphan marker, send progress, owned encoded bytes, deadline, statement reference, decode progress, remaining byte reservation | `qpo`, `CurrentQuery*`, client-owned parameter storage |
| `BackendCompletion` | Owned result pages, backend identity copied by value, error and status summary, timing, row and byte counts | References into a lease that can be retired or reused before the continuation runs |

The worker owns the registry. HGM may publish server status or a drain request via existing synchronization. Peers must never walk a live FIFO. Resolve request handles only on the owning worker. On generation mismatch release the completion's resources and skip delivery.

### A transfer is different from a release

Head already [counts attached connections by server](https://github.com/sysown/proxysql/blob/5e5c7299f/include/Base_Thread.h#L120-L197) to implement `below_server_share()` and `owns_all_connections()`. That is capacity bookkeeping. It may be disabled on a single worker. The registry and I/O lifetime must still work when `track_backend_ownership` is false.

[Stream detach](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/mysql_data_stream.cpp#L2179-L2195) decrements the count and calls `waiter_lists.backend_detached(hid)`. A local-only waiter can then retry. Inserting a pipeline after that step loses accounting and can trigger a needless checkout. Reattaching immediately cannot retract that wake.

Extract a move-only attachment token from `backend_attachment_accounted`. For an accounted stream, move the obligation to call `account_backend_detach` and `backend_detached` to the lease, retaining the same worker, server and hostgroup. Preserve balanced per-stream and per-connection get/put statistics separately. No call to ordinary `detach_connection()` during promotion.

| Event | HGM used | Worker attached if tracked | Shared window | Wake |
|---|---:|---:|---:|---|
| HGM checkout and ordinary attach | +1 | +1 | 0 | Existing acquisition policy |
| Promote the synchronized connection with first request | 0 | 0 | +1 | None |
| Admit an additional request | 0 | 0 | +1 | None |
| Complete or discard one reply | 0 | 0 | −1 | Live recipient only |
| Last reply while still accepting | 0 | 0 | −1 | Live recipient only |
| Retire and destroy an empty lease | −1 | −1 | 0 | Local detach and HGM publication where eligible |

Deltas apply to distinct events. The last reply is a special case of completing one reply. A local-cache checkout already has an HGM used entry. Reattaching it adds only the worker attachment. Slot operations do not increment pool acquisitions or feed `note_pool_attempt`. Count physical checkouts, logical requests and queued bytes separately.

## Proposed state machine

Ordinary session routing runs first. When multiplexing is disabled the session keeps its backend and bypasses this entire state machine. Only multiplexable requests reach join or promotion. Do not duplicate the reasons for pinning in the worker.

```text
ordinary checkout → exclusive synchronization → ordinary execution
                                │
                         commit promotion
                                ▼
                           accepting ───────→ draining ─────→ retired
                                │                 │              ▲
                                └──── wire or state failure ────┘
```

1. **Join.** After routing and admission checks, before physical checkout, a fresh request may join only a lease it can [use as-is](operating-policy.md#can-this-session-use-this-backend-as-is). Compare the session to each lease before ranking candidates. Skip mismatches without changing the lease. Reserve its slot, immutable output, recipient and response budget together. A miss continues the existing checkout. No simultaneous waiter node and slot. The initial prototype never converts a session already queued for a physical connection.
2. **Promote.** After ordinary checkout, all synchronization and statement lookup, immediately before `RunQuery`, require an idle, clean connector and an unpinned request. Preallocate the lease, slot, poll identity and accounting permit. Recheck server and policy generation. Before commit any failure leaves the exclusive path untouched. Commit with no allocations, callbacks or yield. Transfer attachment, clear both stream/connection back-pointers, disarm the old stream's FD and poll index, install the new poll owner, and set the session to `WAITING_PIPELINE`. Keep request storage needed for logging until logical completion. The session's stream shell must no longer own anything capable of closing that backend.
3. **Run.** Only the lease may send or receive. A sent command without a recipient still occupies a slot. The worker applies physical status before reclaiming a credit. On state drift stop sending and discard uncertain followers according to the [failure policy](README.md#failure-policy). A valid completion is committed once, independently of frontend write progress.
4. **Drain.** Disable admission, withdraw provably unsent slots and finish submitted work within a deadline. Process deadlines even without socket events. For the first shared implementation use one-way retirement. A future return to exclusive use requires an empty wire, restored connector state and a proven transfer back. Never rebind a live shared FIFO to a session that suddenly requires affinity.
5. **Retire.** Invalidate backend readiness and timers, unregister once, settle slots, detach accounting while the server is alive and release exactly once through HGM. [`destroy_MyConn_from_pool`](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_HostGroups_Manager.cpp#L3129-L3236) can queue a healthy idle connection for reset. Use a guaranteed no-recycle path for packet mode, with `send_quit=false` and explicit audit of statement and connector cleanup. Hold the server permit through actual removal. Never touch the server pointer after the last reference is released.

### Capacity under sustained load

Do not turn every eligible pool miss into another queue. Initially use a **hard per-server ceiling** on shared physical connections, with at least one ordinary slot protected. Acquire the permit under HGM synchronization only when promoting. No HGM lock on each refill. For a server limit of 40, a 40% ceiling of 16 leaves 24 slots outside the shared budget across all workers. With four evenly loaded workers, four leases each is a possible distribution, never a guaranteed allocation. If the limit is one, skip sharing under this policy.

Avoid two opposite failures. Blindly refilling every connection can starve ordinary queries. Draining every busy pipeline on any pool miss can disable pipelining precisely when demand exceeds the window. Under contention, honor existing physical checkout priority, refuse expansion, retire idle or excess leases first, and keep productive leases within their budget. If ordinary wait age breaches a configured service target, shrink the active budget and stop refilling selected leases until they drain. Reopen gradually after recovery. Recheck pressure on a bounded timer, including on idle leases. Do not rely on a response or on a fresh checkout to notice a waiting peer.

A concrete stress case is 500 clients, 16 leases, depth eight. At most 128 commands fit. Measure how often overflow traffic enters normal checkout and how many old waiters remain there while compatible credits reopen. If this dominates, extend the **existing** worker waiter list with a bounded compatible-head opportunity before fresh admissions. The winner must relinquish its physical subscription, finish its wait timer without recording a physical acquisition and restore its frontend watch exactly once. Preserve ordinary waiters' physical turn. Defer that optimization until the simple policy has measurements.

## Changes in the worker loop

| Integration point on v3.1 | Required change |
|---|---|
| [`ProxySQL_Poll`](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/ProxySQL_Poll.cpp#L190-L257) and [`Base_Thread`](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/Base_Thread.cpp#L681-L712) | Give each registration a kind and a stable backend key. Reuse its array index at promotion when possible. Maintain the reverse index on swap-remove, including a moved lease. Clear stale events on rebinding. Handle before the null-stream control-pipe branch. Keep the PostgreSQL specialization unchanged. |
| [`MySQL_Thread::run`](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Thread.cpp#L4453-L4740) | Collect readiness during the scan. After the scan drive queued leases within byte and completion budgets, then run sessions and flush dirty leases once. A flush failure queues completions for the next turn. Merge the earliest lease deadline and runnable work into `run_ComputePollTimeout` before waiter arming. Never sleep with runnable buffered work or spin on an output blocked by EAGAIN. |
| [`Worker_Scheduler::run_late`](https://github.com/sysown/proxysql/blob/5e5c7299f/include/Worker_Scheduler.h) | Use the existing continuation queue for resolved requests. The session has no attached backend and must not rely on `defer_backendless_session` to detect a response. While waiting it may service frontend I/O and cancellation but cannot dispatch the next command. Avoid relying on `to_process` surviving the next pass. |
| [`MySQL_Connection`](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/mysql_connection.cpp) | Current query execution reaches into `myds->sess` for attributes, timing, result construction, pressure and statistics. Keep it exclusive until those dependencies have explicit inputs and a result sink. Enforce mutually exclusive driver modes even if the connector still says `ASYNC_IDLE`. |
| [Session completion](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Session.cpp#L11835-L11960) | Split logical completion from connection cleanup. Run the same session semantics for ordinary and shared outcomes, preserving failed prepared statement logging. Only the lease can release transport resources. |
| [Kill queues](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/MySQL_Thread.cpp#L7916-L7956) | After normal authorization translate the target to a live request handle. Marking a detached stream's `wait_until` cannot wake the lease. A sent query kill follows the abort policy. A frontend disconnect removes the recipient and lets other work continue. Never issue a per-client KILL against the shared server thread ID. |
| Maintenance and shutdown | Session offline scans cannot discover worker leases. Independently visit leases for status, age, drain and orphan deadlines. Invalidate request handles in unregister, reset and destructor paths. At worker shutdown stop admission, settle leases while HGM and session registries exist, cancel continuations and remove watches before deleting sessions. |

For the first prototype leave shared waiters on the ordinary active frontend path. `WAITING_PIPELINE` prevents idle parking via `session_awaits_client`. Keep disconnect detection and output draining when throttling input. Do not use `enter_waiter()` to suppress input, since it registers a physical checkout wait. Record server identity, slot age and execution state in processlist without exposing a shared backend as an exclusively killable thread.

## First implementation and tests

The first core change should establish **worker ownership at depth one**. Use the same lease, poll registration, completion and shutdown code that depth two will use. Keep the default path untouched. The separate connector row-forwarding experiment in the original proposal remains useful for profiling, but it does not exercise ownership. After a depth-one lease survives disconnects, compare it with a two-slot window using the same codec and eligibility rules.

[ownership_probe.cpp](ownership_probe.cpp) models the proposed lease and uses the actual v3.1 waiter and fairness headers with a one-connection fixture. This deliberately saturated fixture tests the wake contract independently of the admission ceiling. Run from the repository root, even if the current worktree predates the branch.

```sh
(
  set -eu
  scratch=$(mktemp -d)
  trap 'rm -rf -- "$scratch"' EXIT
  git archive 5e5c7299f include/PgSQL_Waiter_List.h include/PoolFairness.h include/HostgroupPoolStats.h \
      include/BackendSyncDecision.h lib/BackendSyncDecision.cpp | tar -xf - -C "$scratch"
  c++ -std=c++17 -DPROXYSQL31 -c doc/mysql-backend-pipelining/ownership_probe.cpp -o "$scratch/31.o"
  nm --defined-only "$scratch/31.o" > "$scratch/31.symbols"
  test ! -s "$scratch/31.symbols"
  c++ -std=c++17 -DPROXYSQL31 -DPROXYSQL40 -I"$scratch/include" -Wall -Wextra -Werror \
      doc/mysql-backend-pipelining/ownership_probe.cpp "$scratch/lib/BackendSyncDecision.cpp" -o "$scratch/probe"
  "$scratch/probe"
)
```

The 3.1-only compile checks that the model defines no symbols. The 4.0 run tests the warning, admission, watchdog and replay decisions in [policy_model.h](policy_model.h). The fixture links the branch's `determine_backend_sync_actions()` for username, schema and autocommit. It models remaining ordinary checks with explicit inputs and compares owned variable maps for equality. It exercises compatible nondefault values, mismatches in both directions, a second compatible lease and the ordinary backend multiplexing decision. A visit counter verifies that pinned sessions bypass pipeline selection even in shadow mode. The negative control demonstrates the extra retry produced by ordinary detach. The other cases check FIFO alignment after a sent disconnect, removal of an unsent command, stale cancellation, drain, local-only and peer notification, and preservation of the peer's reserved turn. The fixture serializes events. Real socket transfer, scheduling races and HGM destruction still need production tests.

Next add tests alongside `worker_waiter_unit-t.cpp` and `worker_epoll_unit-t.cpp`. Cover transfer rollback before the first byte, FD and session index reuse after swap-remove, cancellation between decode and continuation, all clients gone with no fresh I/O, global pressure on an idle lease, single-worker accounting disabled, poll/epoll switching, limit reduction, hard offline and shutdown with buffered TLS writes. Compare ordinary and shared paths for identical client-visible results and accounting. Require zero leaked leases, stale deliveries, duplicate completions or phantom physical acquisitions.
