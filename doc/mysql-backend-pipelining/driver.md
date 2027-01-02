# Worker-owned MySQL backend batches

Both tiers support `mysql-backend_pipeline_mode` with integer values `0` (off), `1` (on) and `2` (shadow). On mode shares compatible connections under local checkout pressure. See [runtime defaults](shadow.md) and the [admission reference](admission-review.md).

## Build and verify

Use the normal 3.1 or 4.0 build with the corresponding connector. From the repository root, the integration target tests both protocols.

```sh
make -C test mysql-pipeline pgsql-pipeline
```

The [probe](pipeline_probe.py) starts its own MySQL 8.0 server using `mysqld` from `PATH`. Run as a non-root user with Python 3.10 or later, PyMySQL and the `openssl` executable installed. The fixture generates its own credentials and a certificate for localhost. It creates private frontend and admin sockets and a temporary loopback MySQL listener. ProxySQL disables compression over a Unix backend socket, so the probe checks the actual TLS cipher and compression status over TCP. It compares unique values across clients, including alternating integer and string binds and omitted bind types on later executions. It also checks a disconnect during a locked batch, error propagation, multiple rows and a watchdog timeout. A locked-table regression checks that a successful head with a short deadline cannot interrupt a slower follower. The [benchmark instructions](bench/README.md) cover the full comparison.

## Saturation trigger

The worker uses its existing per-hostgroup checkout queue as the pressure signal. With no local waiter, on mode skips admission before the session and digest checks. The first request whose checkout fails gets evaluated as it enters the queue. A queue on a different worker or for a different hostgroup cannot activate sharing here.

The worker checks the queue again after checkout and synchronization. If no one else is waiting, it dispatches normally. Active batches finish when pressure clears. This signal detects contention for checkout, which can include a transient pool miss. It measures neither MySQL CPU nor the fraction of busy server connections. The hostgroup percentage limits how many connections can carry batches. It does not activate the driver.

Shadow mode observes requests even with an empty queue so operators can measure eligibility independently. In on mode, use `evaluated / Questions` to see how much traffic reached admission under pressure.

## Timing consecutive replies

The driver measures each complete reply when Connector/C finishes buffering it, before the frontend encoder handles it. An orphaned slot advances this timestamp too. The first request uses its dispatch time. Each follower uses the previous reply as the start of its interval for the [adaptive threshold](shadow.md#adaptive-slow-query-threshold). For example, if two commands finish 8 ms and 8.2 ms after dispatch, the second is charged 0.2 ms against a 4 ms adaptive threshold. A configured 7 ms hard ceiling would still classify both as slow.

The gap can include response decoding, encoding the preceding response, network and scheduling delays. Responses may already be buffered together. It estimates incremental time observed at ProxySQL. The server's execution duration cannot be inferred exactly from it. Both `elapsed_us` and the configured `fast_us` ceiling still use the full dispatch-to-reply time. Client latency, watchdog and request deadlines retain their original clocks.

The [benchmark harness](bench/README.md) can compare the two timing methods.

## Comparing cooldown policies

Set `backend_pipeline.cooldown_ms` to 0 in hostgroup settings to disable the timed cooldown in MySQL and PostgreSQL. The default is 1000 ms. Slow or unsuccessful observations still reset learned fast-query history. The configured ceiling, query deadlines, backend ownership checks and the no-progress watchdog remain in effect.

The [benchmark harness](bench/README.md#cooldown-sweep) compares the default duration with zero cooldown. Automatic severe-saturation detection is not implemented.

## Where the backend changes hands

1. `MySQL_Session::pipeline_shadow_begin` applies the same routing, session and digest checks in both modes. A pinned session bypasses the path. A prepared execution uses its existing digest and digest facts. General function filtering is deferred until the parser exposes the function list.
2. Before checkout a fresh request can join a compatible batch still forming on its worker. The worker checks the same effective backend state and timing history needed by the first request. A prepared execution needs the existing statement handle on that particular connection. A miss can try another batch or use ordinary checkout and lazy preparation. No parameter-type comparison is involved.

   A session already waiting for capacity gets the same opportunity when the existing scheduler selects it for a retry, after the connect timeout check. A successful join unlinks the waiter, restores frontend monitoring, ends pool wait timing without recording a physical acquisition and restores the original request state. A miss continues the ordinary checkout. There is no separate scan of the waiter queue.
3. Otherwise the normal state machine acquires and synchronizes a backend. Immediately before ordinary dispatch an eligible request can start a batch. A per-server atomic counter enforces [the hostgroup percentage](shadow.md#configure-an-experiment) across workers and reserves at least one physical slot for ordinary checkout. The worker retains the HGM checkout and takes the attachment accounting obligation before unplugging the session stream. This avoids publishing an early release to the waiter list.
4. The [worker driver](../../lib/MySQL_Pipeline.cpp) owns the poll registration, the connection and the ordered commands. A session stays in its current processing state with a pending recipient link. It cannot dispatch a second command. Slot addresses are stable for the batch. Session reset or destruction clears the corresponding link. The worker still consumes the response for an orphan. Neither the session array index nor a file descriptor identifies a recipient.
5. The end of a scheduler pass seals each new batch. It sends commands while their unanswered bytes fit the fixed 32 KiB send window, and sends the rest as replies arrive. Without this limit the server could block writing a large reply while the driver blocks writing the next command. A command with nothing unanswered ahead of it has no size limit. The driver accepts no new requests during this phase. Once the final reply has been consumed and the connector is clean, it releases the physical connection through the worker's existing cache and pool machinery.

## Transport and completion

[The adapter](../../lib/MySQL_Pipeline_Connector.cpp) uses the shared coroutine and command interfaces in patched MariaDB Connector/C 3.3.8 and 3.4.11. The connector owns TLS, its buffers and compression, including correct logical payload lengths for compressed rows ending at exact maximum-packet boundaries. The worker requests the socket readiness that the coroutine returns. It never uses plain descriptor reads or writes for MySQL packets. A prepared slot owns the encoded execute payload generated from the existing binds and local statement. Each slot records its own packet sequence state.

For plain framing, Connector/C can buffer multiple commands in one NET write. With compression or a negotiated query-attributes capability, the driver issues separate connector writes before reading. This preserves the frame boundary for each compressed command and the connector's query header handling.

The driver buffers a result and gives the recipient's normal result encoder a synchronous view of the connection during completion. Text and binary results use the existing frontend EOF handling, statement metadata updates, query-cache insertion, logging, digest accounting and `RequestEnd`. Cache hits are served by the existing cache lookup before any backend checkout. The session never owns the poll registration during that callback.

With `connector_bypass=1`, the worker uses the same connector metadata hook, encoded-column writer, bounded row validation and result writer as ordinary execution. The lease owns the staged frontend result across coroutine suspension, and callbacks check recipient ownership before accessing the frontend. A disconnected recipient's response is drained without constructing more packets. Standard text results avoid allocating or copying into a connector row array. Extended metadata fallback, prepared replies and warning companions retain the connector decoder. The normal session completion handles cache insertion and diagnostics.

This avoids simultaneously retaining a complete decoded connector result and an encoded frontend result. It still retains the complete frontend result until its terminal packet. Incremental worker delivery would require coordinating frontend backpressure, partial-response errors, timeouts and cache insertion across ownership boundaries.

## Warning capture

The hostgroup selects `warnings=capture` with effective warning handling and query digests enabled, or `warnings=ignore` with effective warning handling and warning logging disabled. The mode is fixed when the worker collects a lease. Capture places an independent text `SHOW WARNINGS` immediately after each original text query or prepared execute in the wire queue. Both commands have their own packet and compression sequence. Depth and submitted/follower counters count original client commands. Backend query and byte counters include the companion work (received bytes use the existing result-size accounting convention).

The original result encoder uses the primary's warning count before the connector reads its companion. The session remains in its processing state until the companion has been fully consumed. A successful primary result can reach the frontend while its companion is pending. The next client command waits until the snapshot is ready. The slow-query observation includes the companion, and a follower's interval begins after the previous pair completes. The original query log retains its primary-response timing.

The connector's buffered warning result owns its rows and field metadata independently of the connection. When the primary reports warnings, the worker transfers that result to the recipient session. Subsequent `SHOW WARNINGS` uses the ordinary MySQL result encoder with the original field types. `SHOW COUNT(*) WARNINGS` reports the primary count, including when the server retains fewer warning rows. Repeated diagnostics preserve the snapshot. A subsequent ordinary statement or session reset discards it. Warning logging uses the same row logger as ordinary execution and the original query's digest. Orphaned responses and their companions are drained without retaining a snapshot. Ignore mode sends no companion.

A complete server ERR still permits draining its already submitted companion. The original error is forwarded with its code, message and SQLSTATE, and the companion rows are retained by the session. The batch continues with the next command, because the companion's reply carries the transaction status that an ERR lacks. A primary ERR has no wire warning count, so its count is the number of retained conditions returned by `SHOW WARNINGS`. If the server truncates the diagnostics using `max_error_count`, this count may be smaller than the actual total. An exact total for every primary ERR would require another command for every pair.

If a companion fails, the connection is retired and the original response stands. For a successful primary, the known count remains available and `SHOW WARNINGS` reports an interruption when the count is nonzero and rows could not be captured. For a primary ERR with a failed companion, both diagnostic commands report the interruption. Each primary has one terminal response. The supported diagnostic forms are `SHOW WARNINGS` and `SHOW COUNT(*) WARNINGS`. The [fault probe](warning_failure_probe.py) exercises companion SQL error, timeout, cancellation and disconnect, including a failed companion following a primary ERR. The [pipeline probe](pipeline_probe.py) tests errors from text and prepared queries. Other diagnostic forms and retained-warning memory accounting need further review before production use.

See [ordinary warning capture and transport reuse](ordinary-warnings.md) for the independent hostgroup controls and the transport design.

## Failure handling and remaining limits

- A failure belongs to one client. The others in the batch keep their results.

  | Event | Affected client | Other clients |
  |---|---|---|
  | Server error | Receives it | The batch continues. Without a warning companion the connection is closed after the last reply if that reply was an ERR. |
  | Timeout or `KILL QUERY` while waiting behind another command | Receives the ordinary error (1907 or 1317) at once. Its command stays in the batch and its reply is discarded. | The batch continues |
  | Timeout or `KILL QUERY` of the running command | Receives the ordinary error | The backend connection is killed and they are redispatched |
  | `backend_pipeline.stall_ms` without a complete response, or an invalid response | Receives 1158 | The backend connection is killed and they are redispatched |
  | Lost connection, or error 1047 or 1053 | Redispatched if the retry budget permits, consuming one retry for a sent command | Unsent commands are redispatched. Sent commands require a positive budget, without consuming a retry. |
  | Server set to `OFFLINE_SOFT` | | The batch finishes. A batch that was not sent yet is redispatched. |
  | Server offline as in `IsServerOffline()` | Redispatched if the retry budget permits, consuming one retry for a sent command | Unsent commands are redispatched. Sent commands require a positive budget, without consuming a retry. |

- Redispatch returns a read to an ordinary checkout before any of its response was sent, never to another pipeline. A request displaced by another client's failure always goes back, whatever its retry budget. So does one that was not sent. After a lost connection or an offline server a sent command needs a positive budget (`mysql_query_rules.retries` or `mysql-query_retries_on_failure`), as in ordinary execution. Without one its client receives 1158. The request keeps its frontend, and its timeout starts again as for any ordinary retry.
- A waiting client has its own deadline. A command whose client left has one only while it runs, and it lasts as long as the command's timeout. `stall_ms` is an extra watchdog, disabled by zero or omission. Invalid values disable admission on the hostgroup.
- Failures reach `stats_mysql_errors`, the error counters and the log as in ordinary execution. A retired batch logs the reason and the number of unanswered requests. `submitted` equals `delivered + aborted + orphaned` plus the sent commands that were redispatched.
- Text that may hold several statements never enters a batch. This applies to clients that negotiated `CLIENT_MULTI_STATEMENTS`, including when the digest was cut at a length limit.
- This is a fixed batch. The proposed [sliding window and long-lived lease](worker-ownership.md) still need independent send and receive scheduling. A slow command can delay all following clients. Outstanding work on a connection can also prevent a fresh request from finding an open batch.
- The driver buffers one full result per active lease and sessions can retain their warning snapshots. Depth limits logical command count. Result bytes are unbounded by the pipeline depth. Large results remain eligible, and ordinary execution retains its existing incremental streaming and backpressure. GTID-constrained requests follow ordinary checkout.
- The transport depends on private Connector/C interfaces. Revalidate it when changing connector versions. The current checks cover ordinary TLS, zlib, legacy and deprecated backend EOF framing, and legacy frontend EOF. There is no claim of exhaustive protocol coverage.

## Counters

Inspect `stats_mysql_global` counters prefixed with `Backend_pipeline_bench_`. Use deltas over a common interval.

| Counter | Meaning |
|---|---|
| `batches` | Physical batches sealed for writing |
| `submitted` | Commands accepted by the connector, including batch heads |
| `followers` | Submitted commands after the first in each batch |
| `delivered` | Completed results handed to a live recipient |
| `orphaned` | Slots whose recipient went away |
| `aborted` | Failed live recipients, including server errors |
| `timeouts` | Batches expired by the watchdog or a request deadline |

Use `submitted / batches` for mean batch depth and `followers / Questions` for the fraction of all commands placed behind another command. The existing shadow counters continue to describe the common admission decision. Eligible commands can take the ordinary path when there is no capacity. In-flight work at the sampling boundaries can cause small differences between submissions and deliveries.
