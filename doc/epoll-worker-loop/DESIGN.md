# Event-driven worker loop (epoll engine) — design

Status: **r5 (final)**. r5 adds the two round-3 fixes to r4 (§15). History:
- r1 was reviewed by 3 independent reviewers.
- r2 fixed every BLOCKER and MAJOR finding from round 1.
- r3 added two-tier readiness, at the maintainer's request (replaced by D7, §4.0).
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
| D7 | Per thread, poll() or epoll() is chosen by client-connection count with hysteresis; never mixed. Below `*-worker_epoll_client_threshold` clients the thread runs the poll loop unchanged; at or above it every fd of the thread (clients, backends, listeners, pipe) is in epoll. Back to poll below 3/4 of the threshold; at most one switch per `*-worker_epoll_switch_interval_ms`; checked at the maintenance tick (§4.0). Replaces the r5 two-tier readiness and age-based promotion. |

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
  - The runtime-changeable variable `*-worker_epoll_client_threshold` (default 1000, `0` = always) sets the client count at which a worker enters epoll mode (§4.0). Below it the worker runs the poll loop unchanged.
  - The runtime-changeable variable `*-worker_epoll_switch_interval_ms` (default 1000, `0` = none) is the minimum time between two mode switches of a thread (§4.0).
- **R3 — Idle threads off under epoll (D4).** This is per protocol; mixed configurations are allowed.
- **R4 — Behavioural equivalence with the poll engine.** This covers protocol, timeouts, kills, cancels, stats, processlist, LOAD … TO RUNTIME (I-1), listener add/del, PROXYSQL STOP/START/PAUSE/RESUME/RESTART and shutdown. Documented exceptions:
  - Timers are more precise.
  - There is no PgSQL `cancel_query` busy-wake (`Base_Thread.cpp:765`); readiness drives the cancel instead (§6.1 row 3).
  - There is no worker migration (D5).
- **R5 — No lost wake-ups.** Covered by the §6 inventory, the debug oracle (§11), and a sweep-rescue counter that is also present in release builds.
- **R6 — Level-triggered only.** No `EPOLLET`, `EPOLLONESHOT` or `EPOLLEXCLUSIVE`.

## 3. Overview

```
   epoll mode (clients ≥ threshold): epoll_wait(ttw) ─► dispatch ─► mark_ready(sess)
   poll mode  (clients < threshold×3/4): the classic run() loop, unchanged

   Session_Timer_Heap ─ expired → live re-check ──────────► mark_ready(sess)
   1 s maintenance sweep over ACTIVE sessions ────────────► mark_ready(sess)
   kill / cancel (O(1) lookup) / IAM / waiter service ────► mark_ready(sess)

   READY pass (A, B, C order) runs the duplicated per-session body
        └─ anything that runs or changes a session calls touch(sess)
   TOUCHED pass (mutex held, last step before unlock):
        per-stream BeforePoll body → publish mask to the reactor,
        deadline, ACTIVE/PARKED, mirror reap
   1 s mode check: clients ≥ threshold → epoll mode; < threshold×3/4 → poll mode
```

The pieces:
1. **Registry:** `ProxySQL_Poll` plus a reactor slot per entry (epoll mode only).
2. **`Worker_Reactor`:** epoll, with slot+generation tokens and lazy mask narrowing.
3. **`Session_Timer_Heap`:** an intrusive indexed min-heap with one entry per session.
4. **Session lists:** intrusive READY, TOUCHED, ACTIVE and late lists, plus a per-thread `thread_session_id → session` hash.
5. **`run_epoll()` loops.**

`ProxySQL_Poll` stays as the per-thread registry. Every existing reader is unchanged: processlist, `IdleTime()`, `last_recv`/`last_sent`, stats, and data streams through `poll_fds_idx`.

**Hooks are keyed to the thread object, not to the engine variable.** Admin, ClickHouse, the SQLite3 server and the duckdb/mysqlx plugins create `MySQL_Thread`/`PgSQL_Thread` objects that never run a worker loop. Every hook checks `mypolls.reactor != nullptr`, and `reactor` is set only inside `run_epoll()`. A unit test runs register/unregister on a bare thread object in a v4.0 build.

## 4.0 Readiness modes by client count (D7)

Maintainer decision D7 (2026-12-21, after r5) replaces the two-tier readiness and the
age-based promotion of r3–r5: **per thread, poll() or epoll() is chosen by the number of
client connections, with hysteresis; the two are never mixed.** Backends are not counted.

### Modes

| Mode | When | Loop | Wait |
|---|---|---|---|
| **Poll** | clients < `*-worker_epoll_client_threshold` | the classic `run()`, unchanged | `poll()` over `mypolls.fds` |
| **Epoll** | clients ≥ `*-worker_epoll_client_threshold` | `run_epoll()` (§5) | one `epoll_wait()` |

- In epoll mode every `mypolls` entry with a real fd is a reactor slot: clients (including
  pre-handshake ones), backends, listeners and the wake pipe. There is no `poll()` array.
  Rationale: on large systems hundreds or thousands of backends can sit in long-running
  queries, and a poll array would be scanned for nothing.
- A stream costs one `ADD` when it is added to `mypolls` and one `DEL` when it is removed.
  For a backend that is once per attachment (returned to the global pool or destroyed).
- **Follow-up (not in this change):** keep a backend's registration while its connection is
  in this thread's local cache (`push_MyConn_local` → `cached_connections` →
  `get_MyConn_local`), with the round-3 rule: defer only on the local-cache return path,
  hand over in `get_MyConn_local`, and DEL before the connection is published to the global
  pool or destroyed.
- A connecting backend whose socket changes (PgSQL `update_fd_at_index`) is re-registered:
  the old slot is removed (DEL if its fd is still ours, otherwise the slot is just dropped),
  then the new fd is added. Slot+generation tokens make late events of the old one harmless.
- `*-worker_epoll_client_threshold` is runtime-changeable, default 1000. `0` means always
  epoll mode. `*-worker_event_engine=poll` means the thread never enters epoll mode.
- If the kernel refuses an `ADD` for lack of resources (`ENOSPC` from `max_user_watches`,
  `ENOMEM`), the thread returns to poll mode before its next wait. Any other refusal concerns
  that fd only and is reported to its stream as poll() would (§4.0 rules).

### Hysteresis and switching
- **Count band:** switch to epoll mode when clients ≥ threshold; back to poll mode when
  clients < threshold × 3/4.
- **Time guard:** a thread switches mode at most once per
  `*-worker_epoll_switch_interval_ms` (runtime-changeable, default 1000, range 0..3600000,
  `0` = no time guard), measured from its last switch.
- Both are evaluated only at the maintenance tick (once per second). A refused `ADD`
  bypasses the time guard: the thread leaves epoll mode at once.
- **Counters:** each thread counts its switches to epoll mode and to poll mode; the stats
  expose them next to the current mode (§9).
- The switch happens between iterations, with `thread_mutex` held. `run()` and
  `run_epoll()` return to a small dispatcher loop, which checks the mode.
  - Into epoll mode: every entry is registered (one O(n) migration), then every session is
    touched once, which builds the session lists, the heap and the hash.
  - Back to poll mode: the lists, heap and hash are torn down, then every registration is
    removed with `DEL`. `run()` then runs as before.
- `run()`'s body stays as in v3.1, apart from an `#ifdef`'d return hook at the end of an
  iteration.

### Registry
- Each `ProxySQL_Poll` entry gains a reactor slot (`eslot`, -1 if the entry has fd ≤ 0).
- Swap-removal in `ProxySQL_Poll` carries it and hands the slot over to the new index.
- The TOUCHED pass copies `fds[idx].events` into the reactor (`set_want`, lazy narrowing).
- A per-fd guard (`fd_slot`) records which live slot holds each fd number. Attaching an fd
  number that a live slot still holds is a bookkeeping bug that aborts (see No fallbacks),
  never a reason to release the old slot.

### POLLNVAL
Epoll does not report it. An `ADD` refused with `EBADF` (an fd already closed when it is
attached) is reported to its stream as `POLLNVAL` (No fallbacks). An fd closed behind our back
whose number is then attached again is a bookkeeping bug that the fd guard detects (abort); verifier V3
catches a slot whose fd differs from its entry in TAP runs.

## 4. `Worker_Reactor` (`include/Worker_Reactor.h`, `lib/Worker_Reactor.cpp`)

The reactor is standalone (no ProxySQL headers) and is unit-tested with socketpairs.

```cpp
struct Reactor_Slot { int fd; void* owner; uint32_t gen; uint32_t want; uint32_t kernel; bool live; bool installed; };
class Worker_Reactor {
  int efd; std::vector<Reactor_Slot> slots; std::vector<uint32_t> free_slots;  // O(own fds)
public:
  bool     init();                                      // epoll_create1(EPOLL_CLOEXEC)
  uint32_t reserve(int fd, uint32_t want, void* owner); // takes a slot, no syscall; new gen
  bool     install(uint32_t slot);                      // EPOLL_CTL_ADD with the current want
  uint32_t add(int fd, uint32_t want, void* owner);     // reserve + install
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

### Deferred ADD
- `ProxySQL_Poll::add()` only reserves the slot. `epoll_flush_attach()` sends the `ADD`: at the
  end of the TOUCHED pass, when every mask is published, and again right before the wait for
  entries attached in between (waiter window, listeners).
- A backend is attached while its query is being written and is only read from by the time of
  the wait. Registering at `add()` put `EPOLLOUT` in the kernel mask, which fired at once and cost
  a narrowing `MOD`: three `epoll_ctl` per multiplexed query. Deferred, it is one `ADD` and one `DEL`.
- An entry attached and removed within one iteration costs no syscall.
- The fd guard still acts at `add()`; `EEXIST` is detected at the `ADD`. Both abort.

### No fallbacks
- There is no `ENOENT → ADD` and no `EEXIST → MOD`, and no retry. The interest list is keyed
  by (file, fd number). `EEXIST` on `ADD` means the same open file is still registered under
  that number, so a `DEL` was never sent; the fd guard naming a live slot for the number being
  attached means the same. In a correct program neither happens: owners remove the stream
  before closing it, and an fd sits at only one index of a thread's poll set. (The scheduler
  `fork()` window leaves a stale (old file, fd) entry, but a reused number refers to a
  different file, so it cannot cause `EEXIST`.) Both, and a detach whose slot the fd guard
  does not hold, are serious bookkeeping bugs: a `proxy_error` names the fd, the poll index and
  the old slot (its owner index and fd), then the process calls `abort()` in every build, for
  a crash and a core rather than a silent fallback. The stop does not depend on `NDEBUG`.
- Owner-initiated closes remove the stream first (`unplug_backend`, `~DataStream`).
- **Connecting backends** are the exception: the client library owns the socket. It closes it when
  the connect fails, which the dispatch can see before the session runs, and moves to a new one when
  the host has another address, usually under the same number. `epoll_connect_step()` runs after
  every connect step (MySQL `sync_connecting_fd()`; PgSQL `CONNECTING_SERVER` and
  `consume_data_stream_readiness()`): it registers the current socket again, or leaves the entry
  unregistered when there is none.
- If `ADD` fails (`ENOSPC` from `max_user_watches`, or `ENOMEM`), a counter is incremented and the thread returns to poll mode before its next wait. The warning names the fd and errno.
  The thread then stays in poll mode for 60 s: the limit does not go away in a second, and each attempt costs an `ADD` and a `DEL` per fd.
- Any other `ADD` refusal concerns one fd and does not change the mode. poll() would report such an fd instead of failing the wait, so the entry is recorded in `Worker_Epoll_Set::bad` (its `eslot` is `-2 - index`) and reported to its stream at every wait: `POLLNVAL|POLLERR|POLLHUP` for a closed fd (`EBADF`), `POLLERR|POLLHUP` otherwise (`EPERM`, a file epoll does not support). The stream's error path then closes it. The wait returns at once only until the entry has been reported once. The record follows the entry through swap-removal and is dropped when the entry is removed or gets another fd.

### Other rules
- **Bits:** a `static_assert` checks that `EPOLL{IN,PRI,OUT,ERR,HUP,RDHUP}` equal `POLL{…}`. A mask of 0 still reports `ERR|HUP`, as `poll()` does.
- **fd ≤ 0** (sentinels, mirror clients) stays in `mypolls` but is not registered.
- **POLLNVAL:** in epoll mode the waiter POLLNVAL terminal paths are unreachable. A library-closed fd stops producing events, and verifier V3 catches it in TAP runs.
- **Failures:** if `epoll_create1` fails, the thread logs it and runs the poll loop (idle threads stay off).
- **Teardown:** the thread nulls `mypolls.reactor` before it destroys sessions and listeners.

### `ProxySQL_Poll` hooks (40-only, when `reactor != nullptr`)

| Method | Hook |
|---|---|
| `add(ev, fd, myds, t)` | `reactor->reserve` if `fd > 0`; the `ADD` is sent by `epoll_flush_attach()` (Deferred ADD). |
| `remove_index_fast(i)` | Before the registry swap: `reactor->remove(slot)` (DEL). A slot the fd guard does not hold is a bookkeeping bug and aborts (No fallbacks). |
| `update_fd_at_index(idx, fd)` | The only caller is the PgSQL connect fd change (`PgSQL_Session.cpp:1821`): remove the old slot, add the new fd. |
| mode switch | `epoll_attach_all` / `epoll_detach_all` (§4.0). |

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
      - publish the mask with `reactor->set_want`.
   b. If `configure_pollout` caused `shut_soft()` (a TLS handshake failure inside `set_pollout`), call `mark_ready(sess)`.
   c. If PgSQL `cancel_query` is set, queue the session once the client statement is active or the session is in fast forward. When `init_connect` finishes with a cancellation pending, report the error before sending the client statement.
   d. If this is a mirror session in `WAITING_CLIENT_DATA`, call `mark_ready` so the body reaps it next pass. This matches the poll engine's next-iteration reap and keeps `mirror_sessions_current` correct.
   e. Update the deadline (§7).
   f. Classify the session as ACTIVE or PARKED.
   In b–d the pass queues the session for READY without touching it again (`enqueue_ready`): `mark_ready` would put the session being evaluated back on the TOUCHED list, and a session that stays in a b–d state until the READY pass runs (a finished mirror, `healthy==0`, `killed`) would keep this pass from ending.
   g. Set `to_process = 0` unless the session is in READY.
   h. If a result fetch of the session paused in the run that touched it (`EPS_FETCH_PAUSED`, set by `Base_Session::result_fetch_paused()` at every "we temporarily pause" of the MySQL and PgSQL connection handlers), clear the flag and queue the session for the next READY pass with `to_process=1`, unless the client still has output to take or `pause_until` is in the future. What the connection read and did not process is in user space, where no event reports it. Pending client output brings the session back through `EPOLLOUT`, a throttle pause through its deadline; with neither, nothing would before the sweep. In the code this step runs right after step d, before the session is classified in step f, so that a resumed session is in READY when steps f and g look at it. Each session queued here counts in `Worker_epoll_fetch_resumes`.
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

**Mutex released:** `BootstrapListener` (listeners are registered on add), logger flush, the wait (§4.0), and listener deletion as today. Then the mutex is re-taken, and shutdown and EINTR are handled as today.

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
     - by resolving each token and filtering by `want`; there is no O(fds) scan.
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
   - The epoll/poll mode check (§4.0) also runs here, at the end of the iteration.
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
11. Call `return_local_connections()`.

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
| 16 | New client | `mypolls.add(POLLIN\|POLLOUT)` → `ADD` → the next `epoll_wait` reports `POLLOUT`, as `poll()` does today. |
| 17 | Fast-forward grace close (events=0 during the window) | Heap deadline at the end of the grace period. |
| 18 | MariaDB/libpq fetch paused with no wait events; TLS ciphertext left in the rbio while `queueIN` is full | Paused fetch: the client's `POLLOUT`, the `pause_until` deadline, or TOUCHED step 3h when neither applies. The poll engine resumes it when its wait times out (`poll_timeout`); here it is the next iteration. TLS ciphertext: the client's `POLLOUT` or the ACTIVE sweep, as today. |
| 19 | Pipelined packets in `PSarrayIN` | Inside `handler()`, as today. |
| 20 | `poll_timeout_on_failure` | In `ttw`. |
| 21 | A relevant variable changes | `touch()` all (step 5). |
| 22 | Waiter 50 ms read window | §8. |
| 23 | Mirror finished | TOUCHED step 3d. |

### 6.2 PARKED sessions

A session is PARKED after a TOUCHED pass if and only if all of the following hold:
- its client stream is in `mypolls`;
- `DSS == STATE_SLEEP` and `status == WAITING_CLIENT_DATA`;
- `!has_any_backend()` and `active_transactions == 0`;
- no output is pending and `!data_in_rbio()`;
- `PSarrayIN->len == 0`;
- PgSQL: `pending_poll_revents == 0`;
- `pause_until <= curtime` and `to_process == 0`;
- it is not a mirror session, it is healthy, not killed, not a waiter, not continuation-queued, and not in READY.

Skipping the 1 s handler call for these sessions is safe. For an idle `WAITING_CLIENT_DATA` session with an empty `PSarrayIN`, the handlers only run `writeout()`/`set_pollout()`. Housekeeping needs `hgs_expired_conns`, which needs a backend (`MySQL_Session.cpp:7781-7796`, `:7525`; `PgSQL_Session.cpp:3552`). Only `wait_timeout` applies to a parked session. A PostgreSQL session can release its backend after an error while still carrying transaction state, so it remains on the maintenance sweep. The DEBUG build checks this claim continuously (V5).

After a full epoll batch, check the frontend of a client about to expire. Pending input can still be queued for the next batch, even when the idle deadline is due. Clients with no pending events still expire in the current pass.

PARKED is a classification of the session. In epoll mode every stream is registered, whether its session is PARKED or ACTIVE (§4.0).

## 7. Deadlines

`compute_deadline(sess)` is the minimum over candidates **strictly greater than `sess->watermark`**:
- **Async `wait_until`:** each backend stream's `wait_until`, while `myconn && async_state_machine != ASYNC_IDLE`.
  This includes a backend still connecting (`MYDS_BACKEND_NOT_CONNECTED`), for the connect timeout.
  - A multiplex-delay `wait_until` is set on idle connections, so it is excluded.
  - The ACTIVE sweep consumes it via `update_expired_conns`, with today's ≤1 s latency.
- **Fast-forward grace:** the end of the grace period, if `backend_closed_in_fast_forward`.
- **Pause:** `pause_until`.
- **`CONNECTING_CLIENT`:** last activity + `connect_timeout_client` + 1 ms.
- **PARKED:** last activity + `min(wait_timeout, sess->wait_timeout)` + 1 ms. For PgSQL, the global `wait_timeout`.
  This candidate is compared with `sess->idle_watermark` instead (see below).

The watermark is set to `curtime` whenever the session runs (for any reason) or a deadline fires. A value left in the past after it expired is therefore considered at most once, and there is no busy loop.
A variable refresh resets it to 0, because a lowered timeout can put the deadline before the session's last run.

The PARKED idle deadline has its own watermark, `idle_watermark`, which only a timer that found the session PARKED
sets: that is the only place where the idle deadline is evaluated. A key left in the heap can fire while the session is
ACTIVE; that fire evaluates nothing about idleness and leaves `idle_watermark` alone, otherwise a session that parks
later with the same last activity would have its idle deadline excluded for good. The session handler acts on
`wait_until` and `pause_until` when the session runs, so a run may cover them; nothing in a run evaluates the idle
deadline. A session that runs after its idle deadline and parks afterwards would otherwise have no key and, being
PARKED, no sweep: it would stay open until its client next acted. This happens in the first READY pass after a
switch to epoll mode (every session runs once, at a time later than the last maintenance check of the poll loop),
and after a lowered `wait_timeout`. An idle deadline in the past gets a key in the past: it fires in the next
iteration, the live re-check closes the session, and the timer moves `idle_watermark`, so it does not fire twice.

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
- At the 50 ms tick (§5 step 2), `want = POLLIN|POLLRDHUP` through `set_want`, which costs a `MOD` only if the kernel mask had been narrowed.
- After dispatch, `want = POLLRDHUP`: a lazy narrow, no syscall unless an unwanted `POLLIN` later fires.
- `configure_pollout` is skipped for these streams while the window is open.
- A waiter that sends nothing costs 0 syscalls in steady state.

## 9. Idle threads, admin and stats

- **Per-protocol accessor.** `mysql_idle_threads_enabled()` and `pgsql_idle_threads_enabled()` are static inline free functions.
  - Below v4.0 they return `GloVars.global.idle_threads`. In v4.0 they return `GloVars.global.idle_threads && engine == poll`.
  - They are not `GloMTH` members, because unit tests stub `GloMTH` and a member call would add a load to v3.x builds.
  - All protocol-specific readers use them: thread creation, the watchdog, `init()` allocations, the idle exchange, the BeforePoll move check, kill fan-out, processlist, status sums and `Get_Memory_Stats`.
  - `GloVars.global.idle_threads` keeps the value requested on the command line; it is not changed when the engine is latched, because the workers use it to decide whether to stand in for idle threads (next item). At startup an info line per protocol reports that idle threads are not used with the epoll engine.
- **Workers replace idle threads.** When idle threads are requested (`--idle-threads`) and the engine is epoll (`*_workers_replace_idle_threads()`), every worker, in poll mode as well as in epoll mode, treats as idle the sessions an idle thread would hold: `Base_Thread::session_idle_for_idle_threads()` is PARKED in epoll mode, and in poll mode the move conditions of `move_session_to_idle_mysql_sessions()` (frontend in `STATE_SLEEP`, `WAITING_CLIENT_DATA`, no continuation, no pending output, not paused, no backend). Without `--idle-threads` nothing is hidden, as before.
- **Processlist.** `session_idle_show_processlist=false` hides those sessions once `IdleTime() ≥ session_idle_ms`. This matches when idle threads hide sessions today; `reg_test_processlist_idle_boolean-t` and `pgsql-reg_test_processlist_idle_boolean-t` check it. A visible idle session reports its worker as `ThreadID`, where an idle thread reported `num_threads + i`.
- **Stats.**
  - `Client_Connections_non_idle`, when the workers replace idle threads: the ACTIVE count in epoll mode; in poll mode the sessions minus those found idle at the last maintenance tick (an O(sessions) count once per second, `epoll_stats.poll_idle_sessions`).
  - New status variables: effective engine, threads in epoll mode, mode switches to epoll and to poll, registered fds, `epoll_ctl` count, stale tokens dropped, ADD failures and sweep rescues.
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
- **Registry:** `eslot` and the fd guard stay consistent under randomized add, remove and swap.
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

- **V1, interest.** For every stream not in a waiter window: save `fds[idx].events`, run `configure_pollout`, compare with the published `want` (the reactor slot), then restore. Skip streams in the middle of a TLS handshake. At a low rate, also check that the kernel mask, read from `/proc/self/fdinfo/<efd>`, is a superset of `want`.
- **V2, oracle.** For every session that is neither READY nor running, assert that none of these holds:
  - an async-state `wait_until` or a `pause_until` is due and above the watermark, but the session has no heap entry;
  - the session is PARKED and its idle deadline is above `idle_watermark`, but the session has no heap entry;
  - `killed`;
  - `healthy==0`;
  - mirror completed;
  - `PSarrayIN->len>0` while in `WAITING_CLIENT_DATA`;
  - continuation-queued but not in the deque.
- **V3, fd identity.** Every live slot's fd matches its owner's current `fds[idx].fd` and is still the socket that was registered (same inode).
- **V4, index integrity.** `pdata[thread_sess_idx] == sess`. The hash is consistent, and every registered session with a non-zero id is in it.
- **V5, PARKED claim.** On a sample of PARKED sessions, run the handler with `to_process=1` and assert that no observable state changed.
- **V6, fire-once.** The same session firing twice for the same deadline value is a bug. One sequence is not a repeat: the value fired while the session was ACTIVE, which did not evaluate the idle deadline, and fires once more after the session parked.
- **Sweep-rescue counter (also in release).** Counts sessions woken only by the ACTIVE sweep whose handler then made progress. In DEBUG it also logs the session state. A PgSQL backend whose socket is already readable when its swept session runs is not counted: libpq reads without waiting for an event, and the next wait would have reported it.

### TAP
- **Engine coverage.** The CI harness passes `--idle-threads`, which the epoll engine ignores. Workers below the client threshold still use poll(), so most groups run mostly in poll mode. `CI_WORKER_ENGINE=epoll` sets both client thresholds to 0 and fails the group unless every worker ran in epoll mode (`test/infra/README.md`).
- **Poll-engine coverage.** For one MySQL, one PgSQL and one legacy group, a group `env.sh` sets `PROXYSQL_CONFIG_OVERRIDE`: a copy of `proxysql-ci.cnf` with `*-worker_event_engine="poll"`, plus a fresh datadir. These run under the `ci:poll-engine` label and nightly, which needs workflow entries on the GH-Actions branch.
- **Tests to adapt:**
  - `reg_test_4556-ssl_error_queue-t` and `reg_test_6421_parsersql_kill-t`, for their idle-thread assumptions;
  - `test_cluster_sync-t`, for the new exclusions.
- **New tests:**
  - 20k idle clients with active load: wait_timeout precision, a LOAD that lowers wait_timeout, KILL on a parked session, and KILL QUERY on an active session and on an idle one (no spin).
  - Threads crossing the client threshold in both directions under load.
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
- **Metrics:** QPS, p50/p99, worker CPU, `epoll_ctl` per second, threads in epoll mode and sweep rescues.
- **I-2 checks:** the v3.1 before/after run and the disassembly comparison.

## 12. Implementation order (one branch, stacked reviewable commits)

0. Baselines: disassembly and benchmarks.
1. Variables, latching, Cluster exclusions, the idle-threads accessor, and `run()`/`run_epoll()` selection.
2. `Worker_Reactor`, `Session_Timer_Heap` and the epoll registry, with unit tests.
3. `run_epoll()` with epoll mode, dispatch and the TOUCHED pass, **keeping the full session scan** as a correctness baseline. V1, V3, V4. TAP.
4. READY/ACTIVE/PARKED, deadlines, the ACTIVE sweep, `run_late_epoll`, the kill hash, and removal of the full scans. V2, V5, V6, and the sweep-rescue counter. TAP.
5. PgSQL-specific paths: dispatch order, the cancel re-check, APT and the waiter window.
6. Admin and stats, test adaptations, new tests, the lint, docs and benchmarks.

## 13. Risks

| Risk | Mitigation |
|---|---|
| A missed wake-up leaves a session hung | The §6 inventory; the ACTIVE sweep as backstop (same as today); V2; the sweep-rescue counter; the poll engine as runtime rollback. |
| Interest is changed outside a touched session | `touch()` at every site; V1. |
| An fd is closed or reused behind epoll's back | Slot+gen tokens; the fd guard detects it as a bookkeeping bug (error, then abort); re-registration on connect failover; V3. |
| Spinning on past deadlines | Watermark, the async-state rule and the live re-check; V6. |
| `epoll_ctl` cost | Poll mode below the client threshold; deferred `ADD`; lazy narrowing; measured. |
| ADD/DEL per backend attachment | Local-cache handover as a follow-up (§4.0); measured. |
| Load skew across workers (D5) | Accepted. Made visible by the benchmark and per-thread counts. |
| The duplicated body drifts | Markers and the CI lint. |

## 14. Open items (not blocking)

- (a) An io_uring engine in the future. It is the only model with no per-change syscalls, but it is often disabled by sysctl or seccomp.
- (b) Move the transaction limits and the multiplex expiry from the ACTIVE sweep to deadlines.
- (c) Route kills to the owning thread only, through a global id→thread map, instead of fanning them out.
- (d) The local-cache registration handover for backends (§4.0 follow-up).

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

The tier P/E resolutions below are historical: D7 (§4.0) replaced the two tiers.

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
| Processlist hides sessions too early | Hides only sessions an idle thread would hold (PARKED in epoll mode) with `IdleTime() ≥ session_idle_ms`. |
| Stale `revents` on the pipe/listener; uninitialized `c` | Zeroed at collection; the pipe is read only on a real event. |
| TOUCHED pass must cover every backend | All of `mybes`. |
| Wasted `fstat`; fd-indexed `regs` | Both dropped; the slot table is O(own fds). |
| Cancel waits up to 1 s when set before the connection is active | TOUCHED step 3c. |
| `touch()`-all on every LOAD | Only on relevant variable changes. |
| µs timer precision | `epoll_pwait2` where available; otherwise ms (superseded by D7). |
| Stale r2 text | Rewritten. |
### Round 3 (on r4): no BLOCKERs, 2 MAJOR

| Finding | Resolution |
|---|---|
| The kill hash cannot be keyed at registration, because `thread_session_id` is assigned later (kills and cancels would be silent no-ops) | Entries are added where the id is assigned. Id 0 is never inserted. Erase is guarded. A linear scan runs if an id is missing. V4 is extended. |
| Deferred-DEL handover can match a new connection that reuses the same address and fd after a destroy (connect hang) | Deferral happens only on the local-cache return path. Handover is decided by `get_MyConn_local`. Every other unplug issues `DEL` immediately. |

| (Maintainer input) connection-cache reuse | §4.0 cites #6919, #6920, #6927 and #6687; deferred DEL; benchmark with and without #6919. |

### Maintainer decision D7 (after r5)

| Change | Resolution |
|---|---|
| Two-tier readiness, age-based promotion (`*-worker_epoll_promote_ms`) and deferred DEL | Replaced: per thread, poll() or epoll() chosen by client-connection count with hysteresis; never mixed (`*-worker_epoll_client_threshold`, count band 3/4, time guard `*-worker_epoll_switch_interval_ms`, maintenance tick, per-thread switch counters). In epoll mode every fd is registered; backends ADD/DEL per attachment, with the local-cache handover as a follow-up (§4.0). |

## 16. Implementation notes (steps 4 and 5)

Where the implementation differs from the text above, and why.

| Topic | As implemented |
|---|---|
| Kill hash fallback | The hash is authoritative: it is synced in every TOUCHED pass, which precedes `handle_kill_queues()`, and V4 checks it. Kill queues are sent to every thread, so a linear fallback would cost O(sessions) on every non-owner thread for every kill. There is no fallback in release builds; DEBUG builds assert that no queued id matches a session after the hash lookup. |
| Hash maintenance | Instead of a hook at each id assignment, the TOUCHED pass re-syncs a touched session's entry when its `thread_session_id` changed. Every assignment happens in a handler or at registration, both of which touch the session. |
| READY partition | A/B/C split as `ProcessAllSessions_Partition()`, without its time-limited sort of the B band. Unpartitioned passes run in READY order. |
| Client count for the mode decision | An O(fds) count of frontend entries, once per maintenance tick. |
| Status | Per protocol, summed over its workers: `Worker_event_engine`, `Worker_threads_epoll_mode`, `Worker_mode_switches_to_epoll`, `Worker_mode_switches_to_poll`, `Worker_epoll_registered_fds`, `Worker_epoll_active_sessions`, `Worker_epoll_ctl_calls`, `Worker_epoll_stale_events`, `Worker_epoll_add_failures`, `Worker_epoll_sweep_rescues`, `Worker_epoll_fetch_resumes`. |
| Sweep rescues | Counted when a session woken only by the ACTIVE sweep changes a state signature (status, health, queue lengths, backend connection) while it runs. |
| Paused result fetch | First left to the sweep (row 18 of §6.1). The first complete `ci:epoll` run of `legacy-g1` showed one sweep rescue for every fetch that paused with the rest of its result already read (`pgsql-copy_to_test-t`), up to a second late. TOUCHED step 3h resumes it in the next iteration and counts it (`Worker_epoll_fetch_resumes`); `EpollNet.tla` has the state and the invariant `FetchResumes`. The tests assert on the two counters, not on elapsed time. |
| Verifiers | V1 also checks V3 (slot fd equals entry fd). V2 checks killed, unhealthy and finished-mirror sessions, and deadlines without a heap entry; it does not check continuation-queue membership. V6 asserts that a deadline value never fires twice for a session. They run before the wait at every maintenance tick and every 1024 iterations. |
| Sessions after unregister | Only registered sessions can be linked: touches of a session being destroyed are ignored, and `~Base_Session` unlinks and asserts if one is still linked. |
| `pgsql-session_idle_show_processlist` | The admin copy was parsed with `atoi()`, so it was always false; with the epoll filter that hid every PARKED PostgreSQL session. Fixed upstream in every tier (#6932), together with the `Base_Session::thread = nullptr` initialization. |
| Accept batching (#6922) | Unchanged in epoll mode: a reported listener runs `listener_handle_new_connection()`, which accepts up to `listener_accept_batch_limit()` connections (32 on a TCP `SO_REUSEPORT` queue or with one worker, otherwise 1) and stops at the first failed `accept()`. The listener is level-triggered, so a backlog larger than the batch is reported again by the next `epoll_wait()`; READY sessions run between batches. Each accepted connection costs one `ADD`; registration touches its session, so the next TOUCHED pass sets its interest and classification. |
| Interleaved dispatch (#6927, killed backendless sessions) | The READY-pass copy calls `Worker_Scheduler::defer_backendless_session()` like the original, an O(1) check of the waiter lists. Deferred sessions (backendless with waiters present, or killed) were made READY, so they are in the touched list that `run_late_epoll()` walks; the killed ones are closed there. |
| Local cache retention (#6931, oversized retirement) | `return_local_connections()` still runs once per iteration, so retained connections reach peer workers after one epoll iteration, usually sooner than after a full poll pass. Without the handover below, a backend still costs one `ADD` and one `DEL` per attachment whether it comes from the local cache or the global pool; more local reuse makes the handover more useful but does not add `epoll_ctl` calls. Connections retired for `threshold_query_length` take the global-pool path, which `DEL`s immediately; that is the handover's existing rule. |
| Plugin ABI | `Base_Session` grows by `Epoll_Session_State` at its end in v4.0, and `Base_Thread`/`ProxySQL_Poll` gain epoll-mode members. `PROXYSQL_PLUGIN_ABI_LAYOUT_VERSION` is bumped to 20 (descriptor and services unchanged). The loader requires layout 20 for `duckdb` and `genai`, the in-tree plugins that use session or thread objects directly; other plugins stay loadable at their older layouts. |
| Local-cache registration handover | Not implemented: one `ADD` and one `DEL` per backend attachment (§4.0 follow-up). |
| D6 lint | `scripts/lint/epoll_dup_lint.py` (run by `run-ci-lint.bash`). The copy's `BEGIN` marker carries a hash of the whitespace-normalized original block; any change to the original fails the lint until the copy is reviewed and the hash updated. This replaces the normalize-and-diff with an allow-list: the copies legitimately differ (no maintenance block, list iteration, closes by maintained index). |
