# Event-driven worker loop (epoll engine) — design

Status: **r5 (final)**. r5 adds the two round-3 fixes to r4 (§15). History:
- r1 was reviewed by 3 independent reviewers.
- r2 fixed every BLOCKER and MAJOR finding from round 1.
- r3 added two-tier readiness, at the maintainer's request.
- r4 fixes every BLOCKER and MAJOR finding from round 2. Dispositions are in §15.

Tier: **v4.0 only** (`#ifdef PROXYSQL40`). v3.0 and v3.1 builds are unchanged (invariant I-2).
Scope: MySQL and PostgreSQL worker threads, together.

## 0. Maintainer decisions (2026-12-21)

These will be recorded in the tracking issue and cited in commits (invariants.md, common-mistakes §19).

| # | Decision |
|---|---|
| D1 | v4.0 tier only. |
| D2 | One startup engine switch per protocol. The default is `epoll`, and the poll loop is kept as a fallback. |
| D3 | MySQL and PostgreSQL are converted together. |
| D4 | Idle threads are disabled for a protocol that runs the epoll engine. `--idle-threads` is ignored for that protocol. |
| D5 | Sessions are sticky to the worker that accepted them; there is no idle-thread rebalancing. This is ProxySQL's original design, and it avoids cross-thread handoffs. |
| D6 | The per-session loop body and `run_late` are duplicated under `PROXYSQL40`, inside marked blocks, with a CI lint that compares the copies. They are not refactored out of the v3.0/v3.1 hot path. |
| D7 | No per-query syscalls are added. Each fd is placed in a readiness tier by how long it lives (§4.0). |

## 1. Problem

A worker's cost per loop iteration is O(all fds + all sessions), not O(active):

| Per-iteration work | Cost |
|---|---|
| `ProcessAllMyDS_BeforePoll`: reset `revents`, recompute `events` for every fd, tune the timeout | O(fds) |
| `poll()` | O(fds) |
| `run_SetAllSession_ToProcess0` | O(sessions) |
| `ProcessAllMyDS_AfterPoll` | O(fds) |
| `ProcessAllSessions_Partition` + `process_all_sessions` | O(sessions) |
| v3.1 `run_late` backend-less and cleanup scans | O(sessions), in almost every multiplexed iteration |
| 1 s maintenance: `to_process=1` on every session, plus timeout checks | O(sessions) per second |
| Kill/cancel: a scan on every thread, plus a forced maintenance sweep | O(sessions) per kill |

Idle threads only help sessions that have no backend (`Base_Thread.cpp:679`). Sessions that hold a backend (multiplexing off, transactions, temp tables, locks) stay O(n) today.

Goal: the cost per iteration should be O(ready fds + ready sessions + expired timers + touched sessions). An idle connection should cost one kernel registration and one heap entry, whether or not a backend is attached.

## 2. Requirements

- **R1 — Tier gating (I-2).**
  - All new code is under `#ifdef PROXYSQL40`. Hooks in shared code are macros or inline functions that expand to nothing below v4.0.
  - Proof, for v3.0 and v3.1 builds: normalized disassembly is identical before and after for `run`, `process_all_sessions`, `ProcessAllMyDS_*`, `ProxySQL_Poll::*`, `register_session`/`unregister_session`, `kill_session`, `Scan_Sessions_to_Kill` and `run_late`. Plus a v3.1 sysbench run before and after.
- **R2 — Engine switch.**
  - Variables `mysql-worker_event_engine` and `pgsql-worker_event_engine`, with values `epoll` or `poll`. The default is `epoll` on Linux and `poll` elsewhere. On other platforms the epoll engine is not compiled; `epoll` is accepted and logged as falling back.
  - The semantics copy `mysql-threads` exactly:
    - The value can only change before the worker threads exist. After that, `set_variable` returns false and Admin resets the row with a warning (`Admin_FlushVariables.cpp:983-994`).
    - The value is latched in `init()`, and the effective engine is exposed as a status variable.
    - A saved change applies on restart, including `PROXYSQL RESTART` and STOP/START.
    - Both variables are excluded from the Cluster checksum, pull and delete filters, for both protocols.
  - The runtime-changeable variable `*-worker_epoll_promote_ms` (default 1000) sets the tier-promotion age (§4.0).
- **R3 — Idle threads off under epoll (D4).** This is per protocol; mixed configurations are allowed.
- **R4 — Behavioural equivalence with the poll engine.** This covers protocol, timeouts, kills, cancels, stats, processlist, LOAD … TO RUNTIME (I-1), listener add/del, PROXYSQL STOP/START/PAUSE/RESUME/RESTART and shutdown. Documented exceptions:
  - Timers are more precise.
  - There is no PgSQL `cancel_query` busy-wake (`Base_Thread.cpp:765`); readiness drives the cancel instead (§6.1 row 3).
  - There is no worker migration (D5).
- **R5 — No lost wake-ups.** Covered by the §6 inventory, the debug oracle (§11), and a sweep-rescue counter that is also present in release builds.
- **R6 — Level-triggered only.** No `EPOLLET`, `EPOLLONESHOT` or `EPOLLEXCLUSIVE`.

## 3. Overview

```
   tier P: ppoll(compact pollfd array ∪ efd)  ─┐
   tier E: epoll_wait(0) if efd readable      ─┴─► dispatch ─► mark_ready(sess)
   (tier P empty: epoll_wait(ttw) directly)

   Session_Timer_Heap ─ expired → live re-check ──────────► mark_ready(sess)
   1 s maintenance sweep over ACTIVE sessions ────────────► mark_ready(sess)
   kill / cancel (O(1) lookup) / IAM / waiter service ────► mark_ready(sess)

   READY pass (A, B, C order) runs the duplicated per-session body
        └─ anything that runs or changes a session calls touch(sess)
   TOUCHED pass (mutex held, last step before unlock):
        per-stream BeforePoll body → publish mask to its tier,
        deadline, ACTIVE/PARKED, mirror reap
   1 s promotion scan of tier P (O(|P|)) moves fds idle ≥ promote_ms to tier E
```

The pieces:
1. **Two-tier registry:** `ProxySQL_Poll` plus a compact `pset`.
2. **`Worker_Reactor`:** epoll, with slot+generation tokens and lazy mask narrowing.
3. **`Session_Timer_Heap`:** an intrusive indexed min-heap with one entry per session.
4. **Session lists:** intrusive READY, TOUCHED, ACTIVE and late lists, plus a per-thread `thread_session_id → session` hash.
5. **`run_epoll()` loops.**

`ProxySQL_Poll` stays as the per-thread registry. Every existing reader is unchanged: processlist, `IdleTime()`, `last_recv`/`last_sent`, stats, and data streams through `poll_fds_idx`.

**Hooks are keyed to the thread object, not to the engine variable.** Admin, ClickHouse, the SQLite3 server and the duckdb/mysqlx plugins create `MySQL_Thread`/`PgSQL_Thread` objects that never run a worker loop. Every hook checks `mypolls.reactor != nullptr`, and `reactor` is set only inside `run_epoll()`. A unit test runs register/unregister on a bare thread object in a v4.0 build.

## 4.0 Two-tier readiness (D7)

### Why not pure epoll

Pure epoll would add an `ADD` and a `DEL` per query whenever a backend connection is attached for one query and then goes back to the **global** pool. Any worker may pick that connection up next, so the registration must be removed before it is published.

How often a connection avoids the global pool is set by the pool policy:
- The thread-local cache serves acquisitions within the same pass.
  - Today `push_MyConn_local` keeps only 1 release in N (N = number of workers).
  - #6919 proposes keeping every eligible release when there is no starvation.
  - #6920 proposes keeping a bounded fraction during starvation.
  - #6927 (interleaved dispatch, #6926) runs releasing and acquiring sessions in the same pass.
  - Together they make same-pass reuse common.
- Anything still cached is published at the end of every pass (`return_local_connections()`, `MySQL_Thread.cpp:7629`). A registration therefore cannot be carried across passes unless the pool policy changes.

### Tiers

The tier model makes the syscall count independent of the pool policy, and it still takes advantage of reuse for registered fds (deferred DEL, below):

| Tier | Watched by | Holds | Syscall cost |
|---|---|---|---|
| **P** | `ppoll()` on a compact `struct pollfd pset[]` (plus `efd`) | New clients, newly attached backends and connecting streams: everything young or short-lived | None. Add, remove and interest changes are array writes. |
| **E** | The thread's epoll instance | The wake pipe and listeners, which live as long as the thread. Any non-connecting stream that has had no event for ≥ `promote_ms`, whether client or held backend. | 1 `ADD` on promotion and 1 `DEL` on removal. `MOD` only when the mask widens (lazy narrowing, §4). |

### Waiting
- If tier P is empty: `epoll_wait(efd, …, ttw)`, one syscall.
- Otherwise: `ppoll(pset ∪ efd, ttw)`, followed by `epoll_wait(efd, …, 0)` only if `efd` is readable.
- With one client this is 2 waits per query, as today: an `epoll_wait` while the idle client sits in E, then `ppoll(backend, efd)` while its query runs.
- `ppoll` gives µs timer precision, and so does `epoll_pwait2` where available. Otherwise the timeout is rounded up to ms.

### Promotion by age, not by session state
- Once per maintenance tick, an O(|P|) scan moves every tier-P stream that is not connecting and has had no event for ≥ `promote_ms` (`now - max(last_recv, last_sent)`) into tier E.
- Promotion is one-way: an fd stays in E until it leaves `mypolls`.
- This covers sessions that hold a backend: both the client fd and the backend fd are promoted, and their mask is `POLLIN` in both tiers (`Base_Thread.cpp:529-536`).
- Short-lived connections (connect/query/quit storms) never leave P, so they cost 0 `epoll_ctl`.

### Cost per query

| Case | Cost |
|---|---|
| Multiplexed query | 0 `epoll_ctl`; the backend never leaves P |
| Held connection | About 0 `epoll_ctl`; one ADD and one DEL over the whole attachment |
| Client | One ADD and one DEL over its whole life, and only if it was ever idle for ≥ `promote_ms` |
| Extra wait | `epoll_wait(0)` only in iterations where a tier-E fd is ready, amortized over the batch |

A thread with few clients therefore behaves like `poll()`, without the O(n) scans. A thread with many idle connections keeps them in E at no per-iteration cost. This is the per-fd form of "switch engine on a client-count threshold": there is no global threshold, no hysteresis and no mass migration.

### Registry
- Each `ProxySQL_Poll` entry gains `tier`, `pset_pos` and a reactor `slot`.
- Swap-removal in `ProxySQL_Poll` carries these fields. `pset` swap-removal fixes the moved entry's `pset_pos`. Both carry `revents`.
- The TOUCHED pass copies `fds[idx].events` into `pset[pos].events` for tier P, or into the reactor for tier E.

### Deferred DEL for tier-E backends
- **Defer only into the thread-local cache.** A `DEL` is deferred only when a promoted backend is returned into **this thread's local cache**, that is, on the `cached_connections->add(c)` branch of `push_MyConn_local`. A 40-only flag carrying the connection is set before `unplug_backend`, which clears `myconn`. The queue entry is keyed by the connection object.
- **Every other unplug issues the `DEL` immediately:**
  - destroy;
  - the reset-queue hand-off;
  - PgSQL `native_teardown`;
  - direct publication to the global pool.

  On these paths the fd can be closed, and its number and the object's address reused, within the same pass.
- **Handover.** The registration passes to a new session only when `get_MyConn_local` takes that connection out of the local cache while its queue entry is still live. It is never matched by pointer or fd in `mypolls.add`. Handover costs no syscall.
- **Cleanup.** The queue entry is dropped, with a `DEL`, whenever a cached connection is destroyed or published. Before `return_local_connections()` the whole queue is flushed.
- A registration therefore never outlives the worker's ownership of the connection.
- If the pool policy later keeps connections thread-local across passes, the same mechanism keeps their registration across queries.

### POLLNVAL
Tier P reports it exactly as today (`check_for_invalid_fd`). Only tier-E fds lose it (§4).

## 4. `Worker_Reactor` (`include/Worker_Reactor.h`, `lib/Worker_Reactor.cpp`)

The reactor is standalone (no ProxySQL headers) and is unit-tested with socketpairs.

```cpp
struct Reactor_Slot { int fd; void* owner; uint32_t gen; uint32_t want; uint32_t kernel; bool live; };
class Worker_Reactor {
  int efd; std::vector<Reactor_Slot> slots; std::vector<uint32_t> free_slots;  // O(own fds)
public:
  bool     init();                                      // epoll_create1(EPOLL_CLOEXEC)
  uint32_t add(int fd, uint32_t want, void* owner);     // EPOLL_CTL_ADD, returns slot; new gen
  void     set_want(uint32_t slot, uint32_t want);      // widen → MOD now; narrow → lazy
  void     remove(uint32_t slot);                       // EPOLL_CTL_DEL, free the slot
  void     handover(uint32_t slot, void* new_owner);    // deferred-DEL reuse
  int      wait(epoll_event* evs, int max, int timeout_ms);
  Reactor_Slot* resolve(uint64_t token);                // nullptr if stale
};
```

### Tokens
- `epoll_event.data.u64 = gen << 32 | slot`, and every `add` assigns a new `gen`.
- The dispatcher resolves the token at the point of use. The event is dropped, before any pointer is touched, if the slot is not live or the `gen` differs.
- Stale registrations are therefore harmless, including a file description that outlives `close()` (the scheduler `fork()` window, `ProxySQL_Admin_Scheduler.cpp:170-176`).

### Lazy narrowing
- `want` is the user-space mask and `kernel` is what the kernel holds.
- Widening (a bit in `want` that is not in `kernel`) issues a `MOD` immediately.
- Narrowing only updates `want`. If an event later arrives with bits outside `want`, the reactor narrows the kernel mask with one `MOD` and drops those bits. Because epoll is level-triggered, nothing is lost: the condition is reported again after a later widen.
- Consumers always filter by `want`. PgSQL `pending_poll_events` records `want`.
- As a result, entering or leaving the waiter state, throttle toggles and slow-frontend toggles cost 0 syscalls unless an unwanted event actually fires.

### No fallbacks
- There is no `ENOENT → ADD` and no `EEXIST → MOD`.
- Tier-E fds never change number or socket: connecting streams are never promoted, and every owner-initiated close removes the stream first (`unplug_backend`, `~DataStream`).
- If `ADD` fails (`ENOSPC` from `max_user_watches`, or `ENOMEM`), the fd simply stays in tier P, which always works, and a counter is incremented.

### Other rules
- **Bits:** a `static_assert` checks that `EPOLL{IN,PRI,OUT,ERR,HUP,RDHUP}` equal `POLL{…}`. A mask of 0 still reports `ERR|HUP`, as `poll()` does.
- **fd ≤ 0** (sentinels, mirror clients) stays in `mypolls` but in neither tier.
- **POLLNVAL:** for tier-E fds the waiter POLLNVAL terminal paths are unreachable. A library-closed fd stops producing events, and verifier V3 catches it in TAP runs.
- **Failures:** if `epoll_create1` fails, the thread logs it and runs the poll loop (idle threads stay off).
- **Teardown:** the thread nulls `mypolls.reactor` before it destroys sessions and listeners.

### `ProxySQL_Poll` hooks (40-only, when `reactor != nullptr`)

| Method | Hook |
|---|---|
| `add(ev, fd, myds, t)` | Append to `pset` (tier P) if `fd > 0`. |
| `remove_index_fast(i)` | Before the registry swap. Tier P: swap-remove from `pset`. Tier E: `reactor->remove(slot)`, or queue a deferred DEL for an unplugged backend. |
| `update_fd_at_index(idx, fd)` | The only caller is the PgSQL connect fd change (`PgSQL_Session.cpp:1821`), and that stream is always in tier P. So it sets `pset[pset_pos].fd = fd`. Tier E is asserted unreachable. |
| promotion (1 s scan) | Swap-remove from `pset`, then `reactor->add`. Never for connecting streams or fd ≤ 0. |

`events` writes (`configure_pollout`, `set_pollout`, `remove_pollout`, waiter code) are not hooked. The TOUCHED pass publishes them.

## 5. The epoll-engine iteration

`MySQL_Thread::run_epoll()` and `PgSQL_Thread::run_epoll()` are selected once at thread start, and `run()` is untouched. The shared pieces are `Base_Thread` templates in `lib/Base_Thread_Epoll.cpp` (40-only).

The lock windows match `run()`:
- `thread_mutex` is released before `BootstrapListener` and the logger flush, and re-taken after the wait.
- `run_StopListener` stays in the same post-wait unlocked slot, guarded by `maintenance_loop` as today.
- The wait is capped by the next maintenance tick, so PAUSE and STOP latency is unchanged.

**Mutex held:**

1. Idle-connection ping sessions, then the mirror queue. Both `touch()` the sessions they create or run.
2. **Waiter re-arm at the 50 ms tick (§8).** In `run()` this block runs unlocked. Here it runs locked, so the registry is only changed under the mutex.
3. **TOUCHED pass.** For each touched session:
   a. For each of its streams in `mypolls` (the client and every backend in `mybes`), run the BeforePoll per-fd body:
      - set `fds[idx].revents=0` and `myds->revents=0`;
      - run `configure_pollout<T>(myds, idx)`, except for waiter clients while the window is open;
      - publish the mask: `pset[pos].events` in tier P, or `reactor->set_want` in tier E.
   b. If `configure_pollout` caused `shut_soft()` (a TLS handshake failure inside `set_pollout`), call `mark_ready(sess)`.
   c. If PgSQL `cancel_query` is set and the connection has become active, call `mark_ready(sess, TO_PROCESS)`. This replaces the 1 ms busy-wake; the handler consumes the flag.
   d. If this is a mirror session in `WAITING_CLIENT_DATA`, call `mark_ready` so the body reaps it next pass. This matches the poll engine's next-iteration reap and keeps `mirror_sessions_current` correct.
   e. Update the deadline (§7).
   f. Classify the session as ACTIVE or PARKED.
   g. Set `to_process = 0` unless the session is in READY.
4. **Compute `ttw` while the mutex is still held**, so there is no data race with `kill_session` on READY.
   - `ttw = 0` if READY is non-empty, the previous epoll batch was full, or `tune_queued_work_poll_timeout` reports runnable work.
   - Otherwise it is the minimum of:
     - the heap top;
     - the next maintenance tick;
     - `mypolls.poll_timeout` (`poll_timeout_on_failure`);
     - the v3.1 waiter cap;
     - PgSQL APT;
     - `*_thread___poll_timeout`.
   - The `wait_timeout==0` cap applies as today.

**Mutex released:** `BootstrapListener` (listeners go to tier E), logger flush, the wait (§4.0), and listener deletion as today. Then the mutex is re-taken, and shutdown and EINTR are handled as today.

**Mutex held:**

5. **Housekeeping.** Update `curtime` and the maintenance flag, then run `refresh_hostgroup_strings`, `handle_kill_queues`, the stats and `refresh_variables`, with the same calls as `run()`. Under epoll:
   - `handle_kill_queues` does **not** force `maintenance_loop`; the kill scan marks its targets ready.
   - `Scan_Sessions_to_Kill` looks each queued id up in the per-thread `thread_session_id` hash, which is O(queue) instead of O(sessions × queue).
     - **When entries are added.** `thread_session_id` is assigned after registration, so the hash is filled where the id is assigned, never at registration:
       - MySQL: after `generate_pkt_initial_handshake` in the listener (`MySQL_Thread.cpp:5889`);
       - PgSQL: after the startup packet (`PgSQL_Session.cpp:4746`);
       - mirror sessions: at registration, because their id is set earlier (`MySQL_Session.cpp:2352`).
     - Id 0 is never inserted. Ping and reset sessions keep id 0 and cannot be kill targets.
     - **Safety net.** If a queued id is not found in the hash, the old linear scan runs for that id.
   - If `refresh_variables` changed a variable that `configure_pollout` or a deadline reads, `touch()` every session. That is O(n), and only on such a change. The variables are `wait_timeout`, `connect_timeout_client`, `threshold_resultset_size`, `throttle_ratio_server_to_client`, `fast_forward_grace_close_ms`, `max_transaction_*` and `poll_timeout`.
6. **Dispatch.**
   - First collect `(myds*, revents)` pairs:
     - from tier P, by walking `pset`, taking entries with non-zero `revents`, zeroing them, and handling the `efd` entry separately;
     - from tier E, by resolving each token and filtering by `want`.
   - Then handle each pair:
     - Re-derive `idx = myds->poll_fds_idx`. If it is -1, skip the pair: the stream was removed earlier in the same batch.
     - Otherwise write `fds[idx].revents`.
   - No `Session` or stream referenced by a collected pair is freed during dispatch.
   - **MySQL**, in collection order:
     - pipe → `read_one_byte_from_pipe` (called only on a real event, so `c` is always initialized);
     - listener → `listener_handle_new_connection`;
     - stream → `process_data_on_data_stream(myds, idx)` (unchanged), then `mark_ready(sess, TO_PROCESS)` and `touch(sess)`.
   - **PgSQL** keeps the v3.1 order: record readiness for all streams first, then the pipe, then the listeners.
   - Then the waiter de-arm (§8).
7. **Timers.** Pop the heap entries whose `deadline <= curtime`. For each, re-check every candidate kind live (§7), apply the poll engine's action for every kind that is due, call `mark_ready`, and set the watermark.
8. **AWS IAM drain (40),** before the session pass, as today.
9. **Maintenance tick.** This runs every 1 s, or when a servers-table change forces it.
   - For every ACTIVE session: run `ProcessAllSessions_MaintenanceLoop`, call `mark_ready`, then call `touch`.
   - PARKED sessions are skipped (§6.2).
   - `active_transactions` is accumulated over the ACTIVE sessions.
   - The tier-P promotion scan (§4.0) also runs here.
10. **READY pass.**
    - Split READY into three intrusive lists by the partition rules:
      - A: running with a backend.
      - B: connecting. When the partition gate is active, B is sorted by `max_connect_time` through a temporary array. No handler runs during the sort.
      - C: the rest.
    - Pop from A, then B, then C, and run the **duplicated per-session body** (D6). It deletes sessions with `unregister_session(sess->thread_sess_idx)`.
    - A session marked ready during the pass is appended to the current pass if it has not yet been processed in it, and to the next pass otherwise.
    - The body defers some sessions to the intrusive `late` list:
      - backend-less sessions;
      - killed and paused sessions (`MySQL_Thread.cpp:5385-5389`, `PgSQL_Thread.cpp:4498-4502`).
    - Sessions that must be closed go to the `cleanup` list:
      - sessions set to `healthy=0` by `serve_waiters`;
      - continuations that returned `Close`.
    - Then **`run_late_epoll(late, cleanup)`** runs. It is a 40-only copy of `run_late`, covered by the D6 lint. It serves waiters, drains continuations, runs `late`, and closes `cleanup` through the same `close_scheduled_session` path, by `thread_sess_idx`, so the logs match. The v3.1 `run_late` stays byte-identical.
    - `ProcessAllSessions_Partition` is never called, because it reorders `pdata`.
11. Flush the deferred DELs, then call `return_local_connections()`.

### `touch()` call sites

`touch()` is called by anything that runs or changes a session outside the READY pass:
- dispatch, the READY pass, timers and the maintenance sweep;
- `Worker_Scheduler::run_session`, which covers `serve_waiters`, the continuation drain and `dispatch_released`;
- `enter_waiter`, `leave_waiter` and `drop_from_poll`;
- `register_session` and `register_session_connection_handler`;
- mirror creation and the mirror queue, ping sessions, and `create_new_session_and_reset_connection`;
- `listener_handle_new_connection`;
- the kill scans and `kill_session`.

All of these use one macro, `EPOLL_TOUCH(thr, sess)`. It is empty below v4.0, and a no-op when the thread has no reactor.

### Per-session bookkeeping

The fields are 40-only, in one sub-struct at the end of `Base_Session`. The plugin ABI layout version is bumped.

```cpp
struct Epoll_Session_State {
  uint32_t thread_sess_idx;                  // maintained by every register/unregister variant + destructor drain
  Intrusive_Link ready, touched, active, late;
  int32_t heap_idx; uint64_t heap_key, watermark;
  uint8_t flags;                             // in_ready, ready_pass, in_touched, parked, in_late, in_cleanup
};
```

`unregister_session` (all variants) does the following before the existing removal:
- unlinks the session from every list and the heap, and erases its hash entry if `map[id] == sess`;
- fixes `thread_sess_idx` of the session swapped into its slot.

A session that was never linked anywhere is handled.

## 6. Wake-up sources (R5)

### 6.1 Inventory

`mark_ready(sess, TO_PROCESS)` sets `to_process=1`. `mark_ready(sess, CHECK)` does not; the body's `to_process==0 && killed` branch then applies, exactly as in the poll engine.

| # | Poll-engine trigger | Epoll-engine source |
|---|---|---|
| 1 | `revents` on a session stream | Dispatch (`TO_PROCESS`). |
| 2 | `wait_until` expires while an operation is in flight (`myconn && async_state_machine != ASYNC_IDLE`, the predicate the handlers use, `MySQL_Session.cpp:7620`, `PgSQL_Session.cpp:3874`) | Heap deadline (`TO_PROCESS`). |
| 3 | KILL QUERY (`wait_until=curtime`, `kill_type=1`) or PgSQL `cancel_query` | The kill scan marks the session `TO_PROCESS` directly; cancel is also re-checked in TOUCHED step 3c. Never a heap deadline. |
| 4 | `pause_until` expires (throttle, connect-retry delay, query delay, IAM wake) | Heap deadline (`TO_PROCESS`). |
| 5 | 1 s maintenance over all sessions | 1 s sweep over ACTIVE sessions. |
| 6 | Servers-table change → `SetEventInOfflineBackends`, or fast-forward kill | The ACTIVE sweep. These sessions have a backend, so they are never PARKED. |
| 7 | Kill queue → `killed=true` | Kill scan through the hash (`TO_PROCESS`). |
| 8 | `kill_session` from the admin thread, which holds the worker's `thread_mutex` | `mark_ready(CHECK)` under that mutex, then a `0` byte to the worker's pipe after unlocking. |
| 9 | wait_timeout, max_transaction_idle_time, max_transaction_time | ACTIVE: the sweep, unchanged. PARKED: the idle deadline in the heap, re-checked live. |
| 10 | `connect_timeout_client` | Heap deadline at last activity + timeout + 1 ms, re-checked live (`IdleTime()` semantics). |
| 11–12 | v3.1 continuation queue, waiter service | Unchanged; `run_session` → `touch`. |
| 13 | PoolFairness notify (pipe byte) | Pipe event → iteration → waiter service. |
| 14 | AWS IAM completion | Drain (`TO_PROCESS`). |
| 15 | Direct `handler()` calls (ping, mirror, reset-connection) | Unchanged; `touch`. |
| 16 | New client | `mypolls.add(POLLIN\|POLLOUT)` → tier P → the next `ppoll` reports `POLLOUT`, as today. |
| 17 | Fast-forward grace close (events=0 during the window) | Heap deadline at the end of the grace period. |
| 18 | MariaDB/libpq fetch paused with no wait events; TLS ciphertext left in the rbio while `queueIN` is full | The client's `POLLOUT` or the ACTIVE sweep, as today. The sweep-rescue counter shows whether these states need a deadline. |
| 19 | Pipelined packets in `PSarrayIN` | Inside `handler()`, as today. |
| 20 | `poll_timeout_on_failure` | In `ttw`. |
| 21 | A relevant variable changes | `touch()` all (step 5). |
| 22 | Waiter 50 ms read window | §8. |
| 23 | Mirror finished | TOUCHED step 3d. |

### 6.2 PARKED sessions

A session is PARKED after a TOUCHED pass if and only if all of the following hold:
- its client stream is in `mypolls`;
- `DSS == STATE_SLEEP` and `status == WAITING_CLIENT_DATA`;
- `!has_any_backend()`;
- no output is pending and `!data_in_rbio()`;
- `PSarrayIN->len == 0`;
- PgSQL: `pending_poll_revents == 0`;
- `pause_until <= curtime` and `to_process == 0`;
- it is not a mirror session, it is healthy, not killed, not a waiter, not continuation-queued, and not in READY.

Skipping the 1 s handler call for these sessions is safe. For an idle `WAITING_CLIENT_DATA` session with an empty `PSarrayIN`, the handlers only run `writeout()`/`set_pollout()`. Housekeeping needs `hgs_expired_conns`, which needs a backend (`MySQL_Session.cpp:7781-7796`, `:7525`; `PgSQL_Session.cpp:3552`). Of the maintenance checks, only wait_timeout applies without a backend, and that becomes the idle deadline. The DEBUG build checks this claim continuously (V5).

PARKED is a classification of the session. Tier placement is by fd idle age (§4.0), so a session can be PARKED with its client still in tier P, or ACTIVE with its fds in tier E.

## 7. Deadlines

`compute_deadline(sess)` is the minimum over candidates **strictly greater than `sess->watermark`**:
- **Async `wait_until`:** each backend stream's `wait_until`, while `myconn && async_state_machine != ASYNC_IDLE`.
  - A multiplex-delay `wait_until` is set on idle connections, so it is excluded.
  - The ACTIVE sweep consumes it via `update_expired_conns`, with today's ≤1 s latency.
- **Fast-forward grace:** the end of the grace period, if `backend_closed_in_fast_forward`.
- **Pause:** `pause_until`.
- **`CONNECTING_CLIENT`:** last activity + `connect_timeout_client` + 1 ms.
- **PARKED:** last activity + `min(wait_timeout, sess->wait_timeout)` + 1 ms. For PgSQL, the global `wait_timeout`.

The watermark is set to `curtime` whenever the session runs (for any reason) or a deadline fires. A value left in the past after it expired is therefore considered at most once, and there is no busy loop.

**Lazy re-keying.**
- The heap key is updated only when the new deadline is **earlier** than the current key, or when there is no key.
- A later deadline, such as a PARKED idle deadline after each query, leaves the stale earlier key in place.
- When that stale key fires, the live re-check finds nothing due and re-keys the session.
- So the heap work per query is at most one re-key per `wait_timeout`, not one O(log n) update per query.

**On fire, every candidate kind is re-checked live**, with the poll engine's comparisons:
- `wait_until`/`pause_until`: `to_process=1`.
- Idle: if `IdleTime()` still exceeds the *current* timeout, `killed=true` and `timeout_terminated_connections++`.
- `CONNECTING_CLIENT`: if the condition still holds, `healthy=0` plus the client host-cache update.

Then the session is marked ready if anything was due, and re-keyed.

`Session_Timer_Heap` is header-only and intrusive: O(log n) update and remove, O(1) top. It is unit-tested against `std::multiset`.

## 8. Waiters (v3.1) and the 50 ms read window

- Outside the window, a waiter client wants `POLLRDHUP` only (set by `configure_pollout`).
- At the 50 ms tick (§5 step 2), `want = POLLIN|POLLRDHUP`. In tier P this is an array write. In tier E it is `set_want`, which costs a `MOD` only if the kernel mask had been narrowed.
- After dispatch, `want = POLLRDHUP`. In tier P this is an array write. In tier E it is a lazy narrow: no syscall unless an unwanted `POLLIN` later fires.
- `configure_pollout` is skipped for these streams while the window is open.
- A waiter that sends nothing costs 0 syscalls in steady state.

## 9. Idle threads, admin and stats

- **Per-protocol accessor.** `mysql_idle_threads_enabled()` and `pgsql_idle_threads_enabled()` are static inline free functions.
  - Below v4.0 they return `GloVars.global.idle_threads`. In v4.0 they return `GloVars.global.idle_threads && engine == poll`.
  - They are not `GloMTH` members, because unit tests stub `GloMTH` and a member call would add a load to v3.x builds.
  - All protocol-specific readers use them: thread creation, the watchdog, `init()` allocations, the idle exchange, the BeforePoll move check, kill fan-out, processlist, status sums and `Get_Memory_Stats`.
  - `glovars.idle_threads` is recomputed after latching. The startup warning reads "idle threads not used: epoll engine".
- **Processlist.** `session_idle_show_processlist=false` hides PARKED sessions with `IdleTime() ≥ session_idle_ms`. This matches when idle threads hide sessions today, and `reg_test_processlist_idle_boolean-t` still holds.
- **Stats.**
  - `Client_Connections_non_idle` is the ACTIVE count.
  - New status variables: effective engine, tier P and E sizes, `epoll_ctl` count, stale tokens dropped, promotion failures and sweep rescues.
  - Memory stats include the reactor slot table.
- **Thread count.** v4.0 with `--idle-threads` runs N threads per protocol instead of 2N. This is documented.

## 10. Not changed

- `ProxySQL_Poll` arrays and their readers.
- Session handlers, data streams and connection state machines.
- The MariaDB and libpq integration.
- `Worker_Scheduler`. v3.1's `run_late` stays byte-identical; the epoll engine uses its own 40-only copy (D6).
- Waiter lists and `PoolFairness`, except for the `touch` hook.
- The `run()` loops.
- The pipe protocol, the listener CAS handshakes and the shutdown barrier.

## 11. Verification

### Unit tests (`test/tap/tests/unit/`)
- **Two-tier registry:** `pset_pos`, `slot`, `tier` and `revents` stay consistent under randomized add, remove, swap and promote.
- **`worker_reactor_unit-t`:**
  - tokens and stale-token drop after fd-number reuse;
  - lazy narrowing (narrow once on an unwanted event; a widen re-reports it);
  - LT re-reporting;
  - a mask of 0 reports HUP;
  - `handover`.
- **`session_timer_heap_unit-t`:** randomized against `std::multiset`, including lazy re-keying.
- **Bare thread:** hooks on a bare thread object are no-ops.
- **PARKED predicate:** table test.

### Debug verifiers (`#ifdef DEBUG`, epoll engine)

They run every maintenance tick, and every N iterations (N is set by a debug variable).

- **V1, interest.** For every stream not in a waiter window: save `fds[idx].events`, run `configure_pollout`, compare with the published `want` (`pset[pos].events` in tier P), then restore. Skip streams in the middle of a TLS handshake. At a low rate, also check that the kernel mask, read from `/proc/self/fdinfo/<efd>`, is a superset of `want`.
- **V2, oracle.** For every session that is neither READY nor running, assert that none of these holds:
  - an async-state `wait_until` or a `pause_until` is due and above the watermark, but the session has no heap entry;
  - `killed`;
  - `healthy==0`;
  - mirror completed;
  - `PSarrayIN->len>0` while in `WAITING_CLIENT_DATA`;
  - continuation-queued but not in the deque.
- **V3, fd identity.** Every live tier-E slot's fd is open and matches its owner's current fd. Every tier-P `pset` entry matches `fds[idx].fd`.
- **V4, index integrity.** `pdata[thread_sess_idx] == sess`. The hash is consistent, and every registered session with a non-zero id is in it.
- **V5, PARKED claim.** On a sample of PARKED sessions, run the handler with `to_process=1` and assert that no observable state changed.
- **V6, fire-once.** The same session firing twice for the same deadline value is a bug.
- **Sweep-rescue counter (also in release).** Counts sessions woken only by the ACTIVE sweep whose handler then made progress. In DEBUG it also logs the session state.

### TAP
- **Engine coverage.** The CI harness passes `--idle-threads`. Under v4.0 the epoll engine ignores it, so every v4.0 group runs on epoll.
- **Poll-engine coverage.** For one MySQL, one PgSQL and one legacy group, a group `env.sh` sets `PROXYSQL_CONFIG_OVERRIDE`: a copy of `proxysql-ci.cnf` with `*-worker_event_engine="poll"`, plus a fresh datadir. These run under the `ci:poll-engine` label and nightly, which needs workflow entries on the GH-Actions branch.
- **Tests to adapt:**
  - `reg_test_4556-ssl_error_queue-t` and `reg_test_6421_parsersql_kill-t`, for their idle-thread assumptions;
  - `test_cluster_sync-t`, for the new exclusions.
- **New tests:**
  - 20k idle clients with active load: wait_timeout precision, a LOAD that lowers wait_timeout, KILL on a parked session, and KILL QUERY on an active session and on an idle one (no spin).
  - Held-connection sessions (multiplexing off) going idle and being promoted.
  - PgSQL CancelRequest and `pg_cancel_backend`.
  - Listener add/del, with and without `reuseport`.
  - PAUSE, RESUME, STOP, START and RESTART.
  - Backend fd churn with multiplexing.
  - PgSQL dual-stack `localhost` failover.
  - Mirroring under load, checking that mirror slots are reclaimed.
  - Mixed engines.

### Recommended CI change (outside this PR)
v3.0 PRs never build v4.0. A path filter should make v3.0 PRs that touch `*Thread*`, `*Session*`, `Base_Thread*` or data streams also build v4.0 and run an epoll smoke group.

### D6 lint
A CI script normalizes the poll and epoll copies of the per-session body and of `run_late` (between `BEGIN`/`END` markers). It fails on any divergence that is not on an allow-list.

### Benchmarks (in the PR)
- **Workloads,** for sysbench `point_select` and `oltp_read_only`, and for pgbench:
  - 1 client;
  - 32 clients with multiplexing;
  - 256 active clients plus 0, 10k or 50k idle;
  - multiplexing off with 10k held connections;
  - a connect/disconnect storm;
  - TLS;
  - fast-forward with large results;
  - a burst of wait_timeout expiries;
  - skewed accept;
  - with and without the #6919 cache policy.
- **Engines:** poll with `--idle-threads`, poll without, and epoll.
- **Metrics:** QPS, p50/p99, worker CPU, `epoll_ctl` per second, tier sizes and sweep rescues.
- **I-2 checks:** the v3.1 before/after run and the disassembly comparison.

## 12. Implementation order (one branch, stacked reviewable commits)

0. Baselines: disassembly and benchmarks.
1. Variables, latching, Cluster exclusions, the idle-threads accessor, and `run()`/`run_epoll()` selection.
2. `Worker_Reactor`, `Session_Timer_Heap` and the two-tier registry, with unit tests.
3. `run_epoll()` with tiers, dispatch and the TOUCHED pass, **keeping the full session scan** as a correctness baseline. V1, V3, V4. TAP.
4. READY/ACTIVE/PARKED, deadlines, the ACTIVE sweep, `run_late_epoll`, the kill hash, and removal of the full scans. V2, V5, V6, and the sweep-rescue counter. TAP.
5. PgSQL-specific paths: dispatch order, the cancel re-check, APT and the waiter window.
6. Admin and stats, test adaptations, new tests, the lint, docs and benchmarks.

## 13. Risks

| Risk | Mitigation |
|---|---|
| A missed wake-up leaves a session hung | The §6 inventory; the ACTIVE sweep as backstop (same as today); V2; the sweep-rescue counter; the poll engine as runtime rollback. |
| Interest is changed outside a touched session | `touch()` at every site; V1. |
| An fd is closed or reused behind epoll's back | Slot+gen tokens; tier-E fds never connect or rebind; V3. |
| Spinning on past deadlines | Watermark, the async-state rule and the live re-check; V6. |
| `epoll_ctl` cost | Age-based tiers, lazy narrowing and deferred DEL; measured. |
| A large tier P (many simultaneously active fds) | That is the work poll() already does for them; measured. |
| Load skew across workers (D5) | Accepted. Made visible by the benchmark and per-thread counts. |
| The duplicated body drifts | Markers and the CI lint. |

## 14. Open items (not blocking)

- (a) An io_uring engine in the future. It is the only model with no per-change syscalls, but it is often disabled by sysctl or seccomp.
- (b) Move the transaction limits and the multiplex expiry from the ACTIVE sweep to deadlines.
- (c) Route kills to the owning thread only, through a global id→thread map, instead of fanning them out.
- (d) If the pool policy (#6687, #6919, #6920) ever keeps connections thread-local across passes, deferred DEL already keeps their tier-E registration.

## 15. Review dispositions

### Round 1 (on r1)

| Finding | Resolution |
|---|---|
| Same-number socket replacement on PgSQL connect failover (BLOCKER) | Connecting streams are in tier P, where poll watches fd numbers, and `update_fd_at_index` updates `pset`. |
| Past deadlines busy-loop (BLOCKER) | §7 watermark, the async-state predicate and the live re-check; V6. |
| Waiter window never reaches the kernel (BLOCKER) | §8 and §5 step 2. |
| `data.ptr` can't validate stale events | Slot+gen tokens, resolved at the point of use. |
| `revents` / `to_process` never reset | §5 steps 3a and 3g; non-session entries are zeroed at collection. |
| Sessions run outside READY are not touched | The `touch()` call sites (§5). |
| Interest sync ordered before mirror/ping | The TOUCHED pass is the last step before unlock. |
| Dangling pointers in snapshots and lists | Intrusive lists, a pop-based pass, and dispatch from collected pairs. |
| Deadlines frozen at old variable values | `touch()` all on a relevant change, plus the live re-check. |
| Wrong start time for `CONNECTING_CLIENT` | Uses last activity. |
| Hooks fire on Admin/plugin thread objects | `reactor != nullptr` per thread. |
| Register/unregister variants bypass bookkeeping | All variants covered. |
| Mutex windows; `run_StopListener` missing | The `run()` windows are kept. |
| Engine variable semantics and Cluster | R2. |
| Idle-thread rebalancing lost | D5. |
| `epoll_ctl` cost per query | D7 and §4.0. |
| Verifiers too weak | V1–V6 and the sweep-rescue counter. |
| `ENOENT→ADD` fallback | Removed. |
| Test plan not runnable | §11. |
| Accessor design | Static inline free function. |
| Plugin ABI | Sub-struct at the end, plus a layout version bump. |
| PgSQL dispatch order, PARKED gaps, IAM order, cancel, failures, teardown, non-Linux default | §5, §6.2, §4 and R2. |
| Pre-existing: `F_SETFL(FD_CLOEXEC)` is a no-op | Out of scope; a separate fix for all tiers. |

### Round 2 (on r3)

| Finding | Resolution |
|---|---|
| `update_fd_at_index` does not update `pset` (BLOCKER) | §4 hook table. The fstat identity rule is dropped. |
| Promote-on-PARKED never covers sessions with a backend (BLOCKER) | Promotion is by fd idle age (§4.0). |
| Promote-on-first-park costs ADD+DEL on connection storms, and 3 waits per query at low concurrency | Promotion by age; the pipe and listeners are in tier E; `epoll_wait` directly when tier P is empty. |
| Waiters in tier E churn `epoll_ctl` under pool starvation | Lazy narrowing (§4, §8). |
| Kill/cancel is O(all) per thread, plus a forced sweep | Per-thread hash; no forced sweep under epoll (§5 step 5). |
| The heap is re-keyed on every query | Lazy re-keying (§7). |
| Finished mirror sessions have no wake-up | TOUCHED step 3d. |
| `run_late` still scans, and the `late` list is underspecified | `run_late_epoll` with `late` and `cleanup` lists, covering killed and paused sessions and continuation `Close`; D6 lint. |
| Dispatch races with swap-removal | Collected pairs, `idx` re-derived at use, and `revents` carried on swaps. |
| Waiter window incomplete in tier P | §8 covers both tiers. |
| The async-state test includes `STATE_MARIADB_GENERIC` | Uses `myconn && async_state_machine != ASYNC_IDLE`. |
| A fire must re-check every candidate kind | §7. |
| Promotion failure | The fd stays in tier P. |
| `ttw` race on READY | Computed under the mutex. |
| Processlist hides sessions too early | Hides only PARKED sessions with `IdleTime() ≥ session_idle_ms`. |
| Stale `revents` on the pipe/listener; uninitialized `c` | Zeroed at collection; the pipe is read only on a real event. |
| TOUCHED pass must cover every backend | All of `mybes`. |
| Wasted `fstat`; fd-indexed `regs` | Both dropped; the slot table is O(own fds). |
| Cancel waits up to 1 s when set before the connection is active | TOUCHED step 3c. |
| `touch()`-all on every LOAD | Only on relevant variable changes. |
| µs timer precision | `ppoll` and `epoll_pwait2`. |
| Stale r2 text | Rewritten. |
### Round 3 (on r4): no BLOCKERs, 2 MAJOR

| Finding | Resolution |
|---|---|
| The kill hash cannot be keyed at registration, because `thread_session_id` is assigned later (kills and cancels would be silent no-ops) | Entries are added where the id is assigned. Id 0 is never inserted. Erase is guarded. A linear scan runs if an id is missing. V4 is extended. |
| Deferred-DEL handover can match a new connection that reuses the same address and fd after a destroy (connect hang) | Deferral happens only on the local-cache return path. Handover is decided by `get_MyConn_local`. Every other unplug issues `DEL` immediately. |

| (Maintainer input) connection-cache reuse | §4.0 cites #6919, #6920, #6927 and #6687; deferred DEL; benchmark with and without #6919. |
