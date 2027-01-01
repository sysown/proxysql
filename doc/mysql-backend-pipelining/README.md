# Experimental backend pipelining for ProxySQL 4.0

See the [PostgreSQL experiment](../pgsql-backend-pipelining.md) for shared admission, timing, worker ownership and PostgreSQL execution tests.

**Implemented in this branch** — shadow admission for MySQL and PostgreSQL text/simple queries and prepared executions in 4.0. Each mode defaults to off. Separate benchmark-only drivers send real batches on worker-owned connections. Live use is blocked pending function classification and further validation. [MySQL configuration](shadow.md) · [MySQL driver](driver.md) · [PostgreSQL configuration and driver](../pgsql-backend-pipelining.md)

The benchmark driver starts sharing only when this worker has sessions waiting for a backend in the target hostgroup. Shadow mode continues to observe ordinary traffic at any load. See the [cooldown experiment](bench/cooldown.md), [adaptive follower timing comparison](bench/followers.md), [earlier measurements](bench/results.md), [benchmark harness](bench/README.md) and [historical measurements](bench/previous.md). The historical runs predate prepared execution support.

See the [4.0 operating policy](operating-policy.md) for warning modes, admission, slow-query controls, bounded replay and [database experiments](policy_probe.py). See [worker ownership](worker-ownership.md) for the core redesign and patch comparison. Target the `PROXYSQL40=1` build of `5e5c7299f` on the v3.1 branch. Keep the experiment out of the default 3.1 build.

This document retains the protocol analysis and original source references against Vitor's base, `v3.1.14` (`31ed9cc97`, `PROXYSQL31`). The [wire probe](probe.py) exercises a real MySQL server directly. The [shadow integration probe](shadow_probe.py) exercises ProxySQL itself.

## Current architecture

The implementation shares admission, timing, capacity, deadlines and worker ownership between MySQL and PostgreSQL. Protocol-specific drivers handle command encoding and response delivery. [Shared policy and worker helpers](../../include/Backend_Pipeline.h) · [MySQL driver source](../../lib/MySQL_Pipeline.cpp) · [PostgreSQL driver source](../../lib/PgSQL_Pipeline.cpp)

1. The session uses the normal query processor, routing rule, digest and multiplexing decision. An attached backend stays with its session, including all ordinary transaction and temporary-table pins.
2. Shadow mode runs the ordinary checkout and synchronization path. At dispatch, it uses the same exact local-cache matching predicate as ordinary checkout and records whether setup was required. Shadow uses no extra backend or SQL command. [MySQL worker](../../lib/MySQL_Thread.cpp) · [PostgreSQL worker](../../lib/PgSQL_Thread.cpp)
3. In the experimental execution mode, an eligible request can join a compatible batch only while it is collecting work on the same worker. Otherwise it opens a batch using a connection that has completed ordinary setup, provided the worker has waiters for the hostgroup and the server has available pipeline capacity.
4. The worker takes responsibility for the physical connection, poll registration and existing pool accounting. It keeps an ordered queue of logical requests. The session retains its frontend and request completion state.
5. At the end of the worker scheduling pass, the batch is sealed. MySQL uses its connector's asynchronous interfaces and PostgreSQL uses its native backend transport. Both send complete commands and consume the resulting replies in order.
6. Completed replies are delivered to their sessions, including normal protocol conversion. An orphaned request still occupies its position until its reply is drained. After the last reply, the backend returns through the existing cache and pool. An unsafe or interrupted batch retires the physical connection.

This is a fixed-batch implementation. The longer-lived sliding window, incremental result streaming and independent refill scheduling described in the original proposal remain future work.

### Current activation and restrictions

| Area | Current behavior |
|---|---|
| Build and runtime | `PROXYSQL40` exposes off and shadow modes, with off as the default. Actual batching requires the additional experimental `PROXYSQL_PIPELINE_BENCHMARK` build define. Each protocol has its own global mode. Hostgroup settings and final query rules opt traffic in or out within that mode. They cannot enable a globally disabled mode. |
| Session and query | Normal multiplexing must permit sharing. Reads must be outside a transaction, and MySQL must be in autocommit. The existing digest classification excludes locking reads and known session-dependent operations. Prepared execution requires the statement to be present on the selected backend. PostgreSQL requires an independent Execute with Sync and no held portal or unfinished protocol group. |
| Backend matching | The worker uses the same exact local-cache predicate as ordinary checkout, including identity, database/schema, tracked variables and required reset decisions. The MySQL predicate also respects capability backoff. Each follower matches the leased backend as-is. |
| Authentication | The MySQL execution experiment is limited to resolved password authentication. LDAP and passthrough credentials remain with ordinary execution. |
| Routing | Fresh-connection and replication-lag constraints remain on ordinary checkout. MySQL GTID constraints, query attributes, mirrors, query delays and requests requiring retries also use the ordinary path. Cache lookup and result insertion use the existing paths, including pipelined cache misses. The head uses normal routing and checkout. Followers share a compatible connection in the selected hostgroup. |
| Warnings and protocol | MySQL experimental batches support explicit warning capture or ignore. Capture pairs each read with `SHOW WARNINGS` and retains diagnostics in the recipient session. PostgreSQL uses its native TCP backend and carries notices with the reply. TLS uses the existing transport in both drivers. MySQL's experimental connector has been exercised with TLS, zlib and both EOF modes. |
| Capacity and timing | Only live execution requires local checkout pressure. A per-server percentage limits concurrent leases and leaves at least one ordinary checkout available. Depth bounds outstanding commands per batch. Shadow records compatibility independently of those live capacity checks. Learning and cooldown use the adaptive checkout-wait threshold and the configured hard ceiling. |
| Failures and limits | Result bytes are buffered per active lease. Unexpected state or protocol boundaries, connection loss, request deadlines and the optional stall watchdog can retire a batch. There is no automatic replay. Function classification is incomplete, so live execution remains limited to trusted, disposable test workloads. |

Use the detailed [MySQL admission reference](admission-review.md), [MySQL driver](driver.md), [PostgreSQL driver](../pgsql-backend-pipelining.md) and [configuration and counters](shadow.md) for the implemented behavior. The [worker ownership design](worker-ownership.md) and [operating policy](operating-policy.md) describe the architectural evolution and remaining work.

Admission uses the existing parsed query metadata. There is no additional SQL parser, SQL template, identifier qualification, projection-type, row-count or result-size gate.

## Original design proposal

Keep Vitor Oliveira's idea of a **sliding window of independent commands on one backend connection**. Keep each frontend in the normal request lifecycle. Give a worker exclusive ownership of the physical connection for a bounded time. Each participating session owns one outstanding logical request. Only the worker reads the backend. Only the session completes its request.

Build and measure two optimizations separately.

1. **Packet forwarding at depth one.** Reuse row payloads and construct the frontend envelopes and control packets. This can save CPU even when there is no network delay. With one outstanding command the backend is still available for any required follow-up.
2. **Sharing at depth greater than one.** Refill a slot as soon as its reply finishes. This overlaps network travel and backend work. The server still executes serially. Only share when executing B before ProxySQL has seen the result of A is safe.

The second condition is stronger than ordinary multiplexing. With ordinary checkout, ProxySQL can decide *after* A whether to pin, reset, retry or release the connection. In a pipeline B may already have executed. A result parser cannot undo that decision.

The original staged deployment plan began with a dedicated read hostgroup and explicitly approved queries. The current experiment supports text and prepared executions and imposes no fixed projection or result-size gate. Start with shadow mode, then validate worker ownership before testing real batches. Ordinary processing handles misses.

## Evidence and limits

Vitor's patch and the accompanying *ProxySQL backend pipelining* PDF report 500 closed-loop clients, four workers, a 40-connection cap, 16 pipeline connections and depth 64. The table shows his means of two runs on MySQL 8.4.13.

| Workload | No added delay, off → on | 500 µs added RTT, off → on |
|---|---:|---:|
| Prepared point lookup | 307,973 → 698,479 q/s | 75,443 → 325,263 q/s |
| Text point lookup | 283,853 → 639,236 q/s | 74,942 → 328,025 q/s |
| Prepared read-only mix | 220,412 → 465,244 q/s | 73,525 → 277,933 q/s |

At 500 µs, 40 connections with one outstanding request each have an optimistic network-only limit of 80,000 q/s. The reported baseline is close. At 325,263 q/s, the added delay alone accounts for about 163 outstanding commands, or **10.2 per connection** if all that traffic used the 16 pipes. That is a lower bound under that assumption. It excludes execution, existing RTT and imbalance. It does not establish that depth 64 is necessary. At zero added delay the reported 12.5 → 5.7 µs of proxy CPU per prepared lookup makes the depth-one experiment particularly attractive.

Patches 0001 through 0004 apply in order to the clean tag. The maintainer reports an independent reproduction of the throughput gains. The worker poll changes, pool wakeups, waiter gate and fast lane are separate variables in the experiment. The [branch comparison](worker-ownership.md#what-changed-since-3114) explains which mechanisms already exist on v3.1.

### Reproducible backend experiment

Run as a non-root user with Python 3 and a local MySQL 8.0 `mysqld` on PATH. The four zstd cases also require the `zstd` CLI and print a skip message if it is missing.

```sh
python3 doc/mysql-backend-pipelining/probe.py
```

The script initializes a fresh private temporary data directory, uses a Unix socket with TCP and MySQL X disabled, then stops the child and removes the directory. It uses the instance's generated CA for TLS. It does not connect to an existing database.

On MySQL **8.0.46**, all 12 combinations of TLS on/off, compression off/zlib/zstd and `CLIENT_DEPRECATE_EOF` on/off passed.

- Each connection prepared a statement, then sent 64 independent commands in one application write before reading. The replies included 32 distinct text rows, 31 distinct binary rows and a deliberate 1064/42000 error at position 32. The following reply still belonged to position 33.
- A warning-producing read followed immediately by `SHOW WARNINGS` returned one diagnostic. Inserting a successful table read before `SHOW WARNINGS` left zero. Both original reads reported one warning. This is the reason to gate sharing on warning policy.
- A separate two-result control followed by a new command checked `MORE_RESULTS`, an empty string, NULL and command boundaries. For this fixture, translating each EOF mode into the other and resequencing produced the same classic packets as an uncompressed native capture in the target mode.
- With zlib and zstd the second result in that control began at inner sequence **2**, versus **6** for uncompressed classic EOF and **5** for uncompressed deprecated EOF. MySQL flushed between results and synchronized the inner counter with the compressed counter. A single monotonically increasing inner counter rejected a valid reply.

These checks establish feasibility on one server build and fixed inputs. They do not measure throughput, test ProxySQL's event loop or establish a portable pipelining contract. In particular, the probe negotiates compression directly over a local socket. The tag disables compression for ordinary Unix-socket connections in [mysql_connection.cpp](https://github.com/sysown/proxysql/blob/v3.1.14/lib/mysql_connection.cpp#L1246-L1249), so run the ProxySQL compression tests over TCP and assert the negotiated mode. Qualify specific backend versions and intermediaries before enabling sharing. Never infer support from the greeting alone.

## What to retain and what to change in the patch

| Area | Observation in patch 4/4 | Design action |
|---|---|---|
| Scheduling | `px_pipelined` leaves the session in `WAITING_CLIENT_DATA`. The tag's `handler()` loops while this is true and `PSarrayIN` has data. Deferring the same packet without changing status can spin. | Use a real busy state and resume through the worker scheduler. |
| Ownership | `px_pipeline_dispatch` frees the input packet. `Query_Info::init` can leave `QueryPointer` pointing into it through logging. The poll callback runs `RequestEnd(NULL)`. | Retain request storage through completion. Separate physical connection cleanup from logical request completion. |
| Routing | `px_pipe_choose` picks the least occupied connection before matching state, tests only nonzero frontend hashes, and misses constraints such as `min_gtid` and `create_new_conn`. | Filter by the real selection and synchronization policies first. Choose among compatible candidates only. |
| EOF and errors | Matching EOF modes are supported. The patch forwards some ERR packets, and generates 2013 for a dead pipe. It sets status to zero for a deprecated-EOF terminator, accepts a first OK as final, and counts down metadata without validating its kind. | Validate packet boundaries and status for every legal terminal. A false completion can deliver A's next result to B. |
| Transport and memory | Adoption excludes backend TLS/compression and selection excludes compressed frontends. A whole reply is copied into `cur`. A maximum-sized physical packet kills the pipe after dispatch. | Keep the ordinary frontend stream. Introduce exclusive backend packet I/O, bounded buffering and an overrun policy. A total result size cannot be screened from SQL text. |
| Prepared statements | Rebuilding the statement ID and resending effective types are good ideas. The private map lacks the global manager's reference lifecycle. | Reuse managed, already prepared handles first. Avoid speculative prepares on busy connections. |

## Ownership and state transitions

Proposed names below denote new code. Existing symbols refer to the tag.

```text
session A     PROCESSING_QUERY ──→ WAITING_PIPELINE ──→ complete A ──→ WAITING_CLIENT_DATA
session B     PROCESSING_QUERY ──→ WAITING_PIPELINE ─────────────────→ complete B
                                       │     │                           ↑
worker                                 ▼     ▼                           │
backend lease    verified idle ──→ [ A | B | ... ] ──→ [ B | ... ] ──→ empty
                                      ↑ head only          ↑ head only
```

A **lease** is one checked-out `MySQL_Connection`, a worker-owned I/O registration, a fixed compatibility snapshot, a bounded FIFO and a send cursor. It is counted as used by the HostGroups Manager (HGM). No client owns its descriptor. No session puts it into `mybe->server_myds->myconn` while shared. There is one reader, one writer and one protocol decoder per lease.

A **slot** contains a worker-local session token with a generation and request serial, the command kind, original start time, absolute deadline, encoded byte range, send state, reply state, and any statement reference. It owns any bytes still needed by the transport independently of session lifetime. A disconnected sent slot loses its recipient but retains its position. A **completion** owns the original server identity, result buffers and a summary of rows, bytes, timings, status, warnings, session changes and full error details. It must survive lease destruction.

### Integration with the released state machine

1. **Classify once.** In [MySQL_Session.cpp](https://github.com/sysown/proxysql/blob/v3.1.14/lib/MySQL_Session.cpp), keep the ordinary query processor, local handling, routing, cache decisions, packet ownership and query-sent frontend DSS transition. For text, use the prepared `mysql_real_query` storage. For execute, validate the packet and effective types before considering a lease. Preserve the original processing kind. Do not restart the session's query timer.
2. **Try a matching lease before checkout.** In the `PROCESSING_QUERY` or `PROCESSING_STMT_EXECUTE` branch, before the `STATE_NOT_INITIALIZED` transition to `CONNECTING_SERVER`, try once if this is a fresh eligible request. On a miss use normal acquisition, synchronization and `RunQuery`. Never rerun query rules or leave a pending adoption flag on the session. Do not steal a pool waiter's place.
3. **Create capacity through ordinary acquisition.** When demand justifies another lease, the first eligible request checks out and synchronizes a backend normally. Immediately before `RunQuery`, verify the full policy again and transfer the idle connection and its pool accounting atomically to the worker. Reserve the first slot and all resources *before* detaching. If the transfer cannot be committed, run normally. A later request joins only if synchronization would do nothing. No SET, CHANGE USER, ping, reset or prepare may interleave with queued reads.
4. **Park.** Append `WAITING_PIPELINE` before the sentinel in [proxysql_structs.h](https://github.com/sysown/proxysql/blob/v3.1.14/include/proxysql_structs.h). In `handler_pass()`, handle it separately from the branch that invokes `handler_KillConnectionIfNeeded()`. Return `WaitIO` from `run_step()` while pending. The existing `client_pkts_must_be_deferred()` default now defers subsequent commands. Keep frontend disconnect detection, input limits and output draining active. Exclude these sessions from idle migration, ordinary pool waits, backend pings and idle timeouts. Expose the busy state, server and queue age in processlist.
5. **Drive I/O.** Use a typed registration in [ProxySQL_Poll](https://github.com/sysown/proxysql/blob/v3.1.14/include/ProxySQL_Poll.h) for a lease alongside ordinary streams and the worker wakeup. Update add, swap-remove, resize and both poll scans together. Use a generation to reject stale readiness after descriptor reuse. Collect readiness, then process bounded work outside the poll-array traversal. Read and flush in the same pass, flush new work before sleeping, and schedule remaining buffered work without awaiting a new edge. No recursive session handlers from poll callbacks.
6. **Resume.** Validate the token, store the completion and call `queue_session_continuation()` once. [Worker_Scheduler::run_late](https://github.com/sysown/proxysql/blob/v3.1.14/include/Worker_Scheduler.h) resumes the session. The busy branch consumes the completion once and runs the shared logical end path. The usual `handler()` loop can now consume deferred client commands. Reset, unregister and destruction invalidate tokens and cancel queued continuations. Detached slots never dereference the old session.

### Split completion before adding concurrency

Extract a result summary and two operations from the success, error, `RequestEnd()` and `finishQuery()` paths. First run the ordinary path through these operations with regression tests.

| Logical completion, once per client request | Physical completion, once per backend command or lease |
|---|---|
| Use the original command kind and timestamps. Apply session-visible status, GTID and variable policy, update rows, digest and error counters, log with backend identity, handle deferred pings, free QP output, attributes, binds and the packet in the correct order. End `CurrentQuery` and return to idle once. | Record server traffic, timing and health. Check warnings, transaction and multiplex flags before accepting the next result. Release per-command resources. Only the owner may reset, return or destroy the connection when the lease ends. |

Today `RequestEnd(myds)` calls `async_free_result()` and frees query storage. `RequestEnd(NULL)` skips connection-dependent work, and execute logging normally happens earlier in `handler_rc0_PROCESSING_STMT_EXECUTE()`. Neither call alone is the new interface. Do not fabricate a session-owned backend or temporarily attach a shared connection for logging. For a disconnected request, finalize ownership and backend accounting without generating a client response.

## Admission is a correctness decision

**Pinned sessions bypass the pipeline entirely.** Ordinary multiplexing policy owns this decision. Keep the existing binding and skip even shadow evaluation.

**Every eligible session must be able to use that exact backend [as-is](operating-policy.md#can-this-session-use-this-backend-as-is).** Apply all ordinary multiplexing gates and require identical username, current schema and session state with zero setup work. Matching nondefault values qualify. A mismatch skips that lease.

The first shadow implementation has several [additional restrictions](admission-review.md). An explicit hostgroup opt-in and an approved query rule must **both** match. The shadow implementation reads `mysql_hostgroup_attributes.hostgroup_settings` and the matching rule attribute. Stale, unsupported or absent policy means ordinary execution.

- **Statement.** Use the session’s existing digest, nonlocking SELECT decision and multiplexing facts. The pipeline does no SQL parsing. Function filtering is temporarily suspended for shadow measurement until the parser reports function calls. An eligible shadow observation cannot authorize a live command.
- **Session.** Authenticated normal MySQL session, multiplexing allowed, autocommit on both sides, no transaction, pending SET, next-transaction override, user variables, long data or cursor. Rely on normal session handling for all pinning decisions. Exclude passthrough and identity modes that cannot be represented completely.
- **Policy.** No mirror, rewrite, delay, fast-forward, fresh-connection requirement, lag/GTID constraint, unsupported query attributes or routing plugin requiring per-checkout decisions. Cache misses use the ordinary result insertion logic. Preserve logging. Use the actual effective retry policy. The tag defaults to one query retry for text, so require a rule with `retries=0` for the first shared cohort. Leave other queries on the existing path.
- **Server.** Select an eligible server with the same HGM policy and weights used by normal traffic. Validate ONLINE, role, lag, health, age, capacity, TLS requirements and current configuration generation at admission and again before committing bytes. Start with a single-server read hostgroup until weighted selection is shared. Never use hostgroup ID alone as permission to send.
- **State.** Factor a side-effect-free `would_sync` decision from the existing verification chain around `RunQuery`. Include effective backend principal and auth generation, schema, init-connect effects, autocommit, charset/collation, SQL mode, time zone, tracked variables including defaults and unset values, transaction characteristics, multi-statement settings, GTID/session tracking and relevant negotiated capabilities. Reject unknown state. Use a hash to find candidates and exact equality to confirm. `BackendSyncDecision.h` covers only a subset. Run the same decision against ordinary verification in shadow mode to detect disagreements.

### The warning problem

[MySQL_Connection::ProcessQueryAndSetStatusFlags_Warnings](https://github.com/sysown/proxysql/blob/v3.1.14/lib/mysql_connection.cpp) can set `warning_in_hg` and prevent multiplexing. The session may also issue its own `SHOW WARNINGS` for logging. `handle_warnings` defaults to enabled in the tag and can be overridden per hostgroup.

For the first shared canary in `ignore` mode require effective `handle_warnings_enabled() == false` **and** warning logging off. Apply the existing warning-count policy to frontend packets even then. Do not change these settings automatically. Require explicit `ignore` or `capture` for every pipeline. Missing or incompatible settings leave the request on the ordinary path with its existing warning behavior.

`capture` pairs every primary with its own `SHOW WARNINGS` command and stores the buffered diagnostics in the logical session. The [worker driver](driver.md#warning-capture) implements the pairing in the benchmark build. In capture mode FIFO completion and the request deadline apply to the entire pair.

Ordinary MySQL execution also supports an independent opt-in `capture_warnings` hostgroup setting in the 4.0 build. See [ordinary warning capture and transport reuse](ordinary-warnings.md) for its lifecycle, cache behavior and the proposed learned companion optimization.

## Wire path

### Low-risk depth-one experiment

Start inside the existing `ASYNC_USE_RESULT_CONT` branch in [mysql_connection.cpp](https://github.com/sysown/proxysql/blob/v3.1.14/lib/mysql_connection.cpp#L2084-L2157). Today a text row passes through `mysql_fetch_row_start/cont`, field splitting, `mysql_fetch_lengths` and row generation. Add an opt-in Connector/C async fetch variant returning a borrowed encoded row after the library distinguishes data from ERR and EOF/OK, **before** `mthd_my_read_one_row` mutates the field boundaries. Copy the span once into owned result pages before the next fetch. Keep metadata, terminators, warning handling, transport, throttling and connection release on their normal paths. Internal consumers such as warning logging still need decoded fields.

This experiment does not require the shared transport below. Prepared rows already have a length-aware binary path in `MySQL_ResultSet::add_row(MYSQL_ROWS*)` and `add_row2`. Profile their buffering and copies separately. Also benchmark the full worker-owned transport at depth one, using the same admission policy as depth two. That comparison isolates the value of the second outstanding command.

### One transport owner

Use the existing Connector/C connection setup for authentication, TLS verification, negotiated capabilities and session synchronization. Add an explicit packet mode to `MySQL_Connection`. Enter only at `ASYNC_IDLE` with no live result, pending async continuation, unread connector/PVIO data, pending TLS bytes or unfinished output. Leave the connector object alive. While in this mode prohibit ordinary `async_query`, automatic reconnect, statement operations and idle-pool activity.

Prototype a narrow, nonblocking Connector/C adapter that owns reads, writes and pending-byte reporting on the existing transport. It must expose progress, want-read, want-write, clean close and fatal error. The 3.1 build uses the patched 3.3.8 library. Its `ma_multi_command` and `net_add_multi_command` show how to buffer commands, but share one NET buffer and counters. They do not provide independent in-flight response state or cancellation. Check the underlying async context before using PVIO functions. A blocking call in the worker is a release blocker.

```text
outbound   command → classic packets → per-command compression frames → write batch → TLS/socket
inbound    TLS/socket → compression frames → classic packets → logical payload → FIFO head
frontend   payload spans + rebuilt control packets → normal MySQL_Data_Stream → client
```

- **TLS.** Preserve the negotiated TLS object and its I/O ownership. Never mix raw socket reads with TLS reads. A write may need read readiness and vice versa. Keep the same immutable slice alive for a pending TLS retry, service decrypted buffered input before sleeping, and bound work per turn. If an adapter cannot meet this contract, use the normal path before admission. Do not downgrade TLS.
- **Compression.** Treat each leg independently. Encode each command in its own compressed frame sequence and batch the resulting bytes. Handle uncompressed bodies inside the seven-byte envelope, arbitrary splits, several classic packets per frame and bounded inflation. Track outer and inner counters separately, including the observed flush synchronization. Only accept synchronization at verified protocol boundaries for a qualified backend. Reject unknown variants. Gate zlib and zstd independently on actual negotiation and tests. See [MySQL compressed packets](https://dev.mysql.com/doc/dev/mysql-server/8.4.13/page_protocol_basic_compression_packet.html).
- **Lifecycle.** Initially make shared packet mode one-way. Drain and destroy through HGM on retirement. Suppress QUIT and any connector cleanup writes on a broken transport. This costs connection churn and must be measured. Returning a connection to ordinary use later requires a proven empty boundary, restored connector state, reset and statement invalidation. An empty FIFO alone is insufficient. A depth-one path that must support pinning needs a reversible connector integration before it can serve those sessions.

### Frame the response, then render it for the client

Do not rely on equal capability masks. Extract strict parsing primitives alongside [MySQLProtocolUtils.cpp](https://github.com/sysown/proxysql/blob/v3.1.14/lib/MySQLProtocolUtils.cpp). The tag's [MySQLResultsetFramer](https://github.com/sysown/proxysql/blob/v3.1.14/lib/MySQLResultsetFramer.cpp) is useful prior work for observation, but `looks_like_ok_terminator()` tests for `0x00`. A forwarding decision needs a strict `0xfe` result terminator in deprecated-EOF mode and an explicit invalid event. Preserve existing observer behavior until its tests are migrated.

1. Validate [physical packet lengths and sequence IDs](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_basic_packets.html) modulo 256 against the head's request. A `0xffffff` payload continues, including a zero-length last packet for exact multiples. Classify the logical payload once. Never interpret a continuation byte as a new control packet.
2. Parse first packet, exact column count, definitions, optional metadata EOF, rows and terminal separately. Reject unsupported optional metadata, LOCAL INFILE, invalid length encodings, premature EOF, unexpected cursors and unsolicited data. In rows, `0x00` can start an empty text field or a binary row, `0xfb` can be NULL, and a long text field can start with `0xfe`. Use phase, negotiated mode, logical size and strict field parsing. See [text results](https://dev.mysql.com/doc/dev/mysql-server/9.7.4/page_protocol_com_query_response_text_resultset.html) and [EOF deprecation](https://dev.mysql.com/worklog/task/?id=7766).
3. Parse a legal ERR including errno, SQLSTATE and message even after rows. For OK parse both length-encoded integers, status, warnings, info and negotiated session tracking. Check `SERVER_MORE_RESULTS_EXIST` on every final OK or EOF, including an OK without rows. **Never pop on MORE.** A generic decoder returns to first packet for the same slot. In the initial single-result policy, an unexpected MORE invalidates the lease before any subsequent delivery.
4. Use the same status, warning, metadata and session-track policy as [MySQL_ResultSet::add_eof](https://github.com/sysown/proxysql/blob/v3.1.14/lib/MySQL_ResultSet.cpp) and [MySQL_Protocol](https://github.com/sysown/proxysql/blob/v3.1.14/lib/MySQL_Protocol.cpp). Regenerate control packets even when modes match. Reuse row and compatible column payloads, with independent frontend packet headers starting at the last client request sequence plus one. For a synthesized metadata EOF follow the existing warning suppression and status rules. Buffer a small result when final status is needed. Never copy backend-only tracking data to the client.

| Backend → frontend | End of definitions | End of rows |
|---|---|---|
| Classic → classic | Validate and emit EOF | Emit EOF |
| Classic → deprecated | Consume EOF | Emit `0xfe` OK |
| Deprecated → classic | Insert EOF | Emit EOF |
| Deprecated → deprecated | None | Emit `0xfe` OK |

### Prepared statements

Keep client PREPARE, CLOSE, RESET, long data and cursor operations on their existing paths. For the first shared execute, require that `local_stmts->find_backend_stmt_by_global_id()` already resolves to a valid handle **on this connection**. A normal prepare and execute can warm the connection before promotion. On a miss use normal checkout. Avoid a pipe-local, unreferenced ID cache. [MySQL_PreparedStatement.cpp](https://github.com/sysown/proxysql/blob/v3.1.14/lib/MySQL_PreparedStatement.cpp) permits global ID reuse after references disappear.

Validate client ID, iteration count, flags, NULL bitmap, types and values with the ordinary execute parser. Obtain omitted types from the correct client statement, then always send the effective types including signedness with the backend ID. Encode the negotiated query-attributes layout even when there are no attributes. Pin statement references through the final reply, including orphaned slots. Use the binary result grammar. Require metadata parity with the ordinary execute path. On reprepare, invalidation or metadata change retire affected handles, stop sharing and quarantine uncertain followers. Test alternating clients binding different types to the same statement before enabling this stage.

## Failure policy

This table describes the default policy with replay disabled. A separate [watchdog abort policy](operating-policy.md#three-clocks-and-bounded-recovery) permits a single opt-in read replay under strict conditions. Explicit cancellation, request expiry, transport failures and protocol errors never grant that permission.

A command is **unsent** only if it can still be removed completely from all output. Track byte ranges across short writes. For TLS, mark every slot covered by a submitted immutable buffer as possibly sent even on WANT_READ or WANT_WRITE. Observe all input to a stateful codec the same way unless removal can be proven safe. A result becomes **visible** when any part is committed to frontend output. Neither clock expiry nor client departure removes a sent slot from the FIFO.

| Event | Action |
|---|---|
| Admission miss or full window | Continue existing checkout with the same QP output, original storage and deadlines. Do not wait in a second queue. |
| Unsent cancellation, expiry or lease retirement | Remove the entire command. Report the ordinary cancellation or timeout, or resume normal checkout if still authorized and live. Mark this attempt ineligible for another lease. |
| Ordinary SQL error such as 1064 | Deliver the actual error to the head and account for it. Stop refill. If the error leaves [transaction status uncertain](https://github.com/sysown/proxysql/blob/5e5c7299f/lib/mysql_connection.cpp#L295-L316), retire the lease and fail ambiguous followers. Consume the paired diagnostic if possible before retirement. Distinguish fatal shutdown, offline and transport errors using the existing error policy. |
| Sent client disconnect | Remove the recipient, finish any partially written frame or close the lease, parse and discard that complete reply, including status. Keep its deadline and byte budget. |
| Sent timeout or query kill | Never send KILL QUERY against a shared connection ID. The server may already be executing B. In the first version abort the lease, report the normal interruption to the target, fail other possibly sent slots, and reroute only provably unsent slots. A socket close cannot guarantee immediate server-side cancellation. Exclude workloads requiring that guarantee. |
| EOF, broken TLS, corrupt compression, framing mismatch, unexpected transaction or session change | Stop writes. Preserve already validated completions. Discard ambiguous bytes and destroy the connection. For unresolved possibly sent slots use a lost-backend error such as 2013 if no output is visible. Close a frontend with a partial response if no valid terminal can be emitted. Never replay a possibly sent command. |
| Runtime disable, server drain, credential or configuration change | Stop admission immediately on observing the new generation, withdraw unsent work, drain authorized in-flight work to a deadline. Abort on hard offline, revoked authorization or shutdown deadline. Release references and HGM accounting exactly once. |

For example, A has completed, B is still awaiting a reply, C is half written and D is untouched. A retains its success, B and C fail on a disconnect, D can take the ordinary path. If C and D were in the same pending TLS write both fail. This is also why a depth limit is a failure-isolation limit.

Use the same timeout priority as `SetQueryTimeout()` (rule, hostgroup, global). Start an absolute monotonic deadline at admission, include queue time, and schedule the earliest deadline **across all slots** in the poll timeout. Preserve the existing connection acquisition budget separately. Define deterministic ordering for a timer racing a completion on the owning worker. Once a terminal outcome is committed ignore late callbacks.

## Capacity, head-of-line blocking and memory

- Cap leases **across workers per server** within `max_connections`. Reserve ordinary capacity and respect existing pool waiters. Use an atomic permit on lease creation and release it on every exit. Do not reserve a fixed number on every worker at startup. When another worker needs ordinary connections, stop refilling and retire idle leases first. Respect maximum age, idle expiry, statement limits and soft/hard offline transitions.
- Prefer the compatible lease with the earliest estimated finish. Start with outstanding count for a single digest. Flush once per worker turn without a fill timer. Do not wait for a batch to drain. Limit both bytes and completions per turn so a hot server cannot monopolize a worker.
- Start at depth two. Measure RTT with independent samples and service cost from unqueued observations. A first estimate for a homogeneous serial backend is `ceil(1 + RTT / service_time)`, capped by client demand, memory, acceptable queue time and the operator's maximum. Increase one slot at a time only while throughput improves within the latency budget. Halve on queue inflation. Stop refilling an overdue head. Quarantine slow digests and sample them on ordinary connections before readmission. A rare lock wait can still block every follower.
- Reserve per-slot request and response bytes plus per-lease codec scratch against a worker budget before admission. Charge retained frontend output until released. For example, 4 leases × 8 slots × 64 KiB is 2 MiB per worker for reply reservations alone. Budget compressed and expanded bytes separately. Enforce frontend high and low watermarks and a hard worker ceiling.
- On unexpected result growth stop admission and switch the head to bounded streaming through the ordinary frontend output path. Pause backend reads when that client stalls and resume with capacity. If a valid stream cannot be maintained within the deadline or hard limits, use the failure table. Never reissue a large result on another connection. Disable the offending digest. Keep whole-result buffering only for the small, explicitly reserved case.

## Delivery and release criteria

| Increment | Evidence required to proceed |
|---|---|
| 0. Shadow admission | Count eligibility and each exclusion without changing routing. Compare predicted no-sync decisions to actual verification and post-query pinning. Investigate every disagreement. |
| 1. Worker-owned packet path at depth one | Prove lifetime, handoff, shutdown and accounting before sharing. Match ordinary ProxySQL results, status, warnings, logging and digests. Benchmark connector-only row forwarding separately. |
| 2. Bounded text sharing | One read hostgroup and query rule, depth two. Verify FIFO, cancellation, backpressure, fairness, pool recovery and live disable. Require each negotiated transport to pass independently before enabling it. |
| 3. Warm prepared executes | Prove parameter, metadata, handle lifetime and accounting parity under client churn, eviction and DDL. |
| 4. Wider use | Qualify more server versions, query patterns, warning strategies and adaptive sizes only on measured evidence. Keep an immediate admission-off switch and bounded drain. |

Add deterministic C++ tests under `test/tap/tests/unit` for every split of a header and terminal, coalesced replies, sequence wrap, maximum-packet continuations, ERR after rows, MORE on both OK forms, short writes, TLS retries and cancellation at each send offset. Add a scripted backend for delayed replies, close after any packet, stale readiness, session reuse and shutdown. Assert that no client receives another request's row, no request completes twice, and pool counts and memory return to baseline. Run with ASan and UBSan.

Add TAP comparisons against **ordinary ProxySQL** as the client-visible oracle, plus direct MySQL as a wire control. Cross frontend and backend TLS, compression and EOF independently. Include session tracking, server role changes, warning settings, GTID constraints, prepared types omitted after first execute, concurrent client CLOSE, buffered client commands, slow readers and ordinary transactions competing for the last connection. Include a negative control proving the intended queries actually took the shared path.

Expose per-hostgroup counters for eligible, admitted, declined by bounded reason, lease opens/drains, aborts, orphaned replies, lost siblings, bytes, occupancy and high-water marks. Record queue age, first byte, completion latency and ordinary pool wait separately. Avoid per-SQL metric labels.

Repeat the PDF workloads at 0/100/500 µs with the same worker changes in both arms. Compare stock, worker changes alone, connector row forwarding, worker-owned packet mode at depth one, then depths 2/4/8/16/32/64 with the same pool cap. Also compare equal **active** connection counts. Record versions, actual traffic split, server and proxy CPU/query, writes/query and memory. Run fixed-rate tests below saturation for p50/p95/p99/p99.9 including queue time, then saturation sweeps. Inject occasional long reads and mixed ordinary traffic. Report distributions over repeated alternating runs. A throughput win that misses the agreed tail-latency or ordinary-pool budget is a reason to shrink the window or disable sharing.

If depth one captures most of the local CPU gain, evaluate it independently in the 4.0 profile once it meets parity. Reserve sharing for deployments where backend RTT and connection limits justify its larger failure scope.
