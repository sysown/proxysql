# Capturing warnings during ordinary execution

Configure `mysql_hostgroup_attributes.hostgroup_settings` with `{"handle_warnings": 1, "capture_warnings": true}` in a `PROXYSQL40` build. The new setting is independent of the global backend pipeline mode and its hostgroup policy. It defaults to false. Effective warning handling and query digests supply the warning count through the existing connector path.

When a normally executed query or prepared execution actually reports warnings, ProxySQL retains the count from the primary response, runs its existing result encoder and completes the original request's accounting and session-state transitions. The session keeps the backend attached while the existing `SHOW_WARNINGS` state invokes the asynchronous connector to retrieve a buffered `SHOW WARNINGS` result. The ordinary session remains the connection's owner. Only the warning-induced pin is avoided, using the existing multiplexing state and `finishQuery()` for the release decision. A transaction, temporary table, routing restriction or other existing pin still applies.

The buffered result belongs to the logical session and uses the same diagnostic snapshot encoding as a pipeline companion. Warning logging uses the captured rows. Repeated `SHOW WARNINGS` and `SHOW COUNT(*) WARNINGS` can be served after another client has reused the backend. The next ordinary command or session reset discards the snapshot. In reactive mode no companion is sent for a clean primary response. Primary error handling on the ordinary path follows the existing retry and state-machine rules, since ERR does not carry a warning count. The current ordinary capture trigger is successful execution with a reported warning count.

A companion consumes the remaining original request timeout budget. Cancellation or an incomplete companion retires the backend and retains the primary count. The original response has already been sent, so a later `SHOW WARNINGS` reports the missing snapshot. If the original command required the physical backend for other session state, the affected session is closed on an uncertain companion failure. The [ordinary probe](ordinary_warning_probe.py) tests the single-connection pool, text and prepared warning queries, DML, transaction ownership, logging, the cache, metadata refresh following ALTER TABLE and diagnostic failure recovery, including query cancellation. The [companion failure probe](warning_failure_probe.py) tests the worker path independently.

## Transport reuse

The worker driver uses the connector's internal command writer and response reader with its asynchronous coroutine context. It has separate writes and reads, tracks per-command packet sequences and retains the connector's TLS, compression, authentication, query-attributes and prepared metadata operations. The ordinary path continues to use the normal `MySQL_Connection` execution state machine and its original result delivery logic. Both paths use the normal text and binary encoders, query-cache insertion and prepared metadata updates. The worker driver buffers the primary result. Ordinary execution streams rows and provides backpressure, processes multiple result sets, performs ordinary retry and timeout handling, and tracks backend session-state changes.

The query cache lookup precedes checkout. A cache miss can populate the existing cache. When caching warning-bearing results is explicitly enabled, the cache clears the terminal warning count in the stored wire result. Cached responses have no diagnostic snapshot. The [pipeline probe](pipeline_probe.py) covers text and prepared cache hits and metadata refresh on a shared backend.

## Benchmark-only experiments

The following two hostgroup settings require both `PROXYSQL40` and `PROXYSQL_PIPELINE_BENCHMARK`. They are independent opt-ins, both default to false, and work with `mysql-backend_pipeline_mode=off`. Each command remains under the ordinary session's ownership. No other session can join the connection. In a combined test, requests handed to the worker driver continue to use its own warning policy.

```json
{
  "handle_warnings": 1,
  "capture_warnings": true,
  "learn_warnings": true,
  "direct_text_rows": true
}
```

### Learning warning frequency

`learn_warnings` uses the worker's [classification cache](../../include/query_classification_cache.h). A digest's warning history is an observation about recent outcomes. It is separate from the immutable command and multiplexing facts and has no effect on admission. There is no new SQL parsing, global digest-table lookup or lock.

* ProxySQL looks up the existing digest text on dispatch and again when a successful primary completes. A prepared execution uses the digest from `stmt_info`. No pointer into the cache survives a yield. A disabled cache, a key too long for the cache or an allocation failure leaves ordinary reactive capture in place.
* Each cache entry holds the last eight successful executions as eight bits. At least seven ones trigger an early companion. Two successive clean results therefore stop prediction even for a previously consistent digest. The experiment clears history on entry replacement, after 60 idle seconds, or when the context changes. A short fingerprint of the existing user and schema hash, hostgroup and SQL mode identifies the most recent context. Alternating contexts can keep a digest cold. Other state or values can change warning likelihood. A collision or an incorrect prediction changes work performed, never which client's diagnostics are used.
* Effective warning handling, digest collection and ordinary capture must be enabled. When local infile transfers are enabled, prediction stays reactive because an interactive exchange can require client data before the next command. Preparing a statement, cache hits, mirrors and diagnostic reads do not trigger speculative companions.
* For a prediction the [connector adapter](../../lib/MySQL_Pipeline_Connector.cpp) writes two independently framed commands, the original and `SHOW WARNINGS`. It restores each command's sequence before reading its response. Plain framing can combine writes. Compression and query-attribute negotiation use individual writes as in the worker driver. The adapter returns control to the existing session after the primary header. Its ordinary row streaming, multi-result handling, metadata refresh, cache insertion, timeout and query cancellation still run.
* A miss with actual warnings triggers reactive capture. A false positive drains and discards the companion before release. A queued companion must also be resolved after a hostgroup reload or primary server error. The original error is forwarded through the ordinary error path. For a completed server ERR, the companion supplies the number of retained conditions, which can undercount if the server truncates them. A failed companion leaves that count unknown. A failed send or ambiguous transport boundary requires connection retirement. No extra retry policy is introduced.

### Direct text rows

`direct_text_rows` operates independently of warning handling. ProxySQL still uses Connector/C for authentication, commands, column metadata, TLS, compression, error processing and EOF/OK status, including session tracking. It bypasses `mysql_fetch_row`, per-field decoding, fetching field lengths and re-encoding text fields. After ordinary metadata handling, the [connection reader](../../lib/mysql_connection.cpp) consumes complete row payloads through `ma_net_safe_read`. The existing result writer copies each payload and applies the frontend sequence and packet framing. The read loop runs until NET would block, the usual byte or throttle budget is reached, or the result terminates. Byte accounting is aggregated once per return to the session. The frontend queue check and streaming handoff stay in the regular state machine.

Prepared rows already use the binary result writer. They continue to use the normal statement result path, including metadata refresh after ALTER TABLE. The text optimization also leaves mirror processing and the internal warning logger on the ordinary decoded path. It changes no SQL eligibility criteria.

This is a partial bypass. Raw payload forwarding skips the connector's per-field bounds checks for text rows. It assumes well-formed rows from a trusted backend and still copies each row. Connector internals, malformed rows, cancellation races, large-result memory use and backpressure under sustained slow clients need further qualification before production use.

### Observability and tests

| Counter in `stats_mysql_global` | What it counts |
|---|---|
| `Backend_warning_predictions` | Dispatches that requested an early companion |
| `Backend_warning_prediction_hits` | Successful predicted primaries with warnings |
| `Backend_warning_reactive` | Successful warning-producing primaries without a prediction while learning was active |
| `Backend_direct_text_rows` | Rows delivered through the direct text reader |

A prediction minus a hit can also mean a primary error or an in-flight request. Use a quiet boundary or allow for requests crossing a sample boundary.

```sh
python3 -B doc/mysql-backend-pipelining/ordinary_warning_probe.py ./src/proxysql --experiment
```

The probe exercises cold and warm histories, the same digest with changed values, disabled classification caching, primary errors, failed companions, text and prepared execution, an ALTER TABLE before a predicted execution, a timeout of a predicted primary, query caching, transaction pins, multiple results and a streamed response with packet sequence wrap. It checks TLS with both backend EOF modes and with and without zlib. See [measurements and reproduction](bench/ordinary-experiments.md) and [the earlier reactive comparison](bench/ordinary-warnings.md).
