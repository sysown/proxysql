# Capturing warnings during ordinary execution

Configure `mysql_hostgroup_attributes.hostgroup_settings` with `{"handle_warnings": 1, "capture_warnings": 1}` in either product tier. The global `mysql-capture_warnings` variable defaults to 0 in 3.1 and 2 in 4.0. Hostgroups inherit it unless they specify their own numeric value. It is independent of the global backend pipeline mode and its hostgroup policy. Effective warning handling and query digests supply the warning count through the existing connector path.

When a normally executed query or prepared execution actually reports warnings, ProxySQL retains the count from the primary response, runs its existing result encoder and completes the original request's accounting and session-state transitions. The session keeps the backend attached while the existing `SHOW_WARNINGS` state invokes the asynchronous connector to retrieve a buffered `SHOW WARNINGS` result. The ordinary session remains the connection's owner. Only the warning-induced pin is avoided, using the existing multiplexing state and `finishQuery()` for the release decision. A transaction, temporary table, routing restriction or other existing pin still applies. A session with such a pin runs its next statement on the same backend, so ProxySQL neither captures nor sends a companion for it: `SHOW WARNINGS` works there, and an extra statement would change what `ROW_COUNT()` returns. `mysql-log_mysql_warnings_enabled` still runs its own `SHOW WARNINGS`.

The buffered result belongs to the logical session and uses the same diagnostic snapshot encoding as a pipeline companion. Warning logging uses the captured rows. Repeated `SHOW WARNINGS` and `SHOW COUNT(*) WARNINGS` can be served after another client has reused the backend. The next ordinary command or session reset discards the snapshot. In reactive mode no companion is sent for a clean primary response. Primary error handling on the ordinary path follows the existing retry and state-machine rules, since ERR does not carry a warning count. The current ordinary capture trigger is successful execution with a reported warning count.

A companion consumes the remaining original request timeout budget. Cancellation or an incomplete companion retires the backend and retains the primary count. The original response has already been sent, so a later `SHOW WARNINGS` reports the missing snapshot. If the original command required the physical backend for other session state, the affected session is closed on an uncertain companion failure. The [ordinary probe](ordinary_warning_probe.py) tests the single-connection pool, text and prepared warning queries, DML, transaction ownership, logging, the cache, metadata refresh following ALTER TABLE and diagnostic failure recovery, including query cancellation. The [companion failure probe](warning_failure_probe.py) tests the worker path independently.

## Transport reuse

The worker driver uses the connector's internal command writer and response reader with its asynchronous coroutine context. It has separate writes and reads, tracks per-command packet sequences and retains the connector's TLS, compression, authentication, query-attributes and prepared metadata operations. The ordinary path continues to use the normal `MySQL_Connection` execution state machine and its original result delivery logic. Both paths use the normal text and binary encoders, query-cache insertion and prepared metadata updates. The worker driver buffers the primary result. Ordinary execution streams rows and provides backpressure, processes multiple result sets, performs ordinary retry and timeout handling, and tracks backend session-state changes.

The query cache lookup precedes checkout. A cache miss can populate the existing cache. When caching warning-bearing results is explicitly enabled, the cache clears the terminal warning count in the stored wire result. Cached responses have no diagnostic snapshot. The [pipeline probe](pipeline_probe.py) covers text and prepared cache hits and metadata refresh on a shared backend.

## Prediction and direct text forwarding

Both versions expose `mysql-capture_warnings` for ordinary execution and `mysql-connector_bypass` for ordinary and pipelined text forwarding. The corresponding hostgroup attributes override the current global values. Pipeline warning capture is controlled by `backend_pipeline.warnings`.

| Setting | Values | Default 3.1 | Default 4.0 |
|---|---|---:|---:|
| `capture_warnings` | 0 = disabled, 1 = reactive capture, 2 = reactive capture with prediction | 0 | 2 |
| `connector_bypass` | 0 = decoded results, 1 = forward validated wire-format rows and column definitions | 0 | 1 |

Ordinary capture and Connector/C bypass work independently of the global backend pipeline mode.

```json
{
  "handle_warnings": 1,
  "capture_warnings": 2,
  "connector_bypass": 1
}
```

### Learning warning frequency

`capture_warnings=2` uses the worker's [classification cache](../../include/query_classification_cache.h). A digest's warning history is an observation about recent outcomes. It is separate from the immutable command and multiplexing facts and has no effect on admission. There is no new SQL parsing, global digest-table lookup or lock.

* ProxySQL looks up the existing digest text on dispatch and again when a successful primary completes. A prepared execution uses the digest from `stmt_info`. No pointer into the cache survives a yield. A disabled cache, a key too long for the cache or an allocation failure leaves ordinary reactive capture in place.
* Each cache entry holds the last eight successful executions as eight bits. A single warning in those eight samples triggers an early companion on the next execution. Eight consecutive clean completions turn prediction off. A new warning restarts that window. The experiment clears history on entry replacement, after 60 idle seconds, or when the context changes. A short fingerprint of the existing user and schema hash, hostgroup and SQL mode identifies the most recent context. Alternating contexts can keep a digest cold. Other state or values can change warning likelihood. A collision or an incorrect prediction changes work performed, never which client's diagnostics are used.
* Effective warning handling, digest collection and ordinary capture must be enabled. When local infile transfers are enabled, prediction stays reactive because an interactive exchange can require client data before the next command. Preparing a statement, cache hits, mirrors and diagnostic reads do not trigger speculative companions.
* For a prediction the [connector adapter](../../lib/MySQL_Pipeline_Connector.cpp) writes two independently framed commands, the original and `SHOW WARNINGS`. It restores each command's sequence before reading its response. Plain framing can combine writes. Compression and query-attribute negotiation use individual writes as in the worker driver. The adapter returns control to the existing session after the primary header. Its ordinary row streaming, multi-result handling, metadata refresh, cache insertion, timeout and query cancellation still run.
* A miss with actual warnings triggers reactive capture. A false positive drains and discards the companion before release. A queued companion must also be resolved after a hostgroup reload or primary server error. The original error is forwarded through the ordinary error path. For a completed server ERR, the companion supplies the number of retained conditions, which can undercount if the server truncates them. A failed companion leaves that count unknown. A failed send or ambiguous transport boundary requires connection retirement. No extra retry policy is introduced.

### Direct text rows

`connector_bypass=1` operates independently of warning handling. It keeps Connector/C for authentication, commands, TLS, compression, error processing and EOF/OK status, including session tracking. It bypasses `mysql_fetch_row`, per-field decoding, fetching field lengths and re-encoding text fields. After ordinary metadata handling, the [connection reader](../../lib/mysql_connection.cpp) consumes complete row payloads through `ma_net_safe_read`. The existing result writer copies each payload and applies the frontend sequence and packet framing. The read loop runs until NET would block, the usual byte or throttle budget is reached, or the result terminates. Byte accounting is aggregated once per return to the session. The frontend queue check and streaming handoff stay in the regular state machine.

Prepared rows already use the binary result writer. They continue to use the normal statement result path, including metadata refresh after ALTER TABLE. The text optimization also leaves mirror processing and the internal warning logger on the ordinary decoded path. It changes no SQL eligibility criteria.

The raw path validates the complete length-encoded row with the same bounded checker as the native result framer. It verifies the advertised field count and lengths, handles NULL and rejects trailing bytes. It neither creates field arrays nor decodes and re-encodes values. A malformed row terminates the result with a connector error. Ordinary retry and backend retirement follow the existing error path.

### Direct text metadata

Set `{"connector_bypass":1}` in the hostgroup to bypass both decoding steps. The worker pipeline uses the same direct forwarding. Prepared statements, mirrors, internal warning queries and filtered `COM_FIELD_LIST` requests keep their existing metadata paths. There is no new SQL classification.

1. Before an ordinary text query or next result, [MySQL_Connection](../../lib/mysql_connection.cpp) selects the reader once for the result. The [adapter](../../lib/MySQL_Pipeline_Connector.cpp) arms a private hook on the physical connection. The [3.4.11 patch](../../deps/mariadb-client-library/patches-3.4.11/direct_text_metadata.patch) and [3.3.8 backport](../../deps/mariadb-client-library/pipeline_3.3.8.patch) consumes it at the start of one header, even for an OK or ERR. This prevents a pending diagnostic companion from inheriting it.
2. Connector/C retains the column-count limit, NET reads, TLS, compression and metadata terminator processing. For standard ColumnDefinition41 it validates six length-encoded strings and the 12-byte fixed section, normalizes `NUM_FLAG` like `unpack_field` and clears the two filler bytes. Extended type information selects the original decoder before reading the first column. Malformed standard definitions produce a connector error.
3. The callback copies each definition once into the reusable [result buffer](../../lib/MySQL_ResultSet.cpp) using the existing packet writer and frontend sequence numbers. No NET pointer survives a read. Only a complete header is published to the session. A partial header is discarded on error and the ordinary retry rules apply. EOF conversion runs after the backend status and warning count are available.
4. A fully forwarded result needs no `MYSQL_RES`. The connector stays in `MYSQL_STATUS_USE_RESULT` across a pause and returns to `MYSQL_STATUS_READY` at EOF or error. ProxySQL counts rows in its result buffer. A result that still uses the connector to decode metadata retains its normal descriptor. The existing row reader, byte limits, backpressure, cache insertion, deadlines, cancellation and warning handling continue to operate. This optimization does not cache definitions across queries. A changed definition is read on each backend result.

The [benchmark harness](bench/README.md) compares the ordinary execution paths.

### Observability and tests

| Counter in `stats_mysql_global` | What it counts |
|---|---|
| `Backend_warning_predictions` | Dispatches that requested an early companion |
| `Backend_warning_prediction_hits` | Successful predicted primaries with warnings |
| `Backend_warning_reactive` | Successful warning-producing primaries without a prediction while learning was active |
| `Backend_direct_text_rows` | Rows delivered through the direct text reader |
| `Backend_direct_text_metadata` | Column definitions in successfully forwarded headers, including empty results |

A prediction minus a hit can also mean a primary error or an in-flight request. Use a quiet boundary or allow for requests crossing a sample boundary.

```sh
python3 -B doc/mysql-backend-pipelining/ordinary_warning_probe.py ./src/proxysql --experiment
```

The probe exercises cold and warm histories, the same digest with changed values, disabled classification caching, primary errors, failed companions, text and prepared execution, an ALTER TABLE before a predicted execution, a timeout of a predicted primary, query caching, transaction pins, multiple results and a streamed response with packet sequence wrap. It compares frontend packets for both EOF modes against both backend modes over TLS, with and without zlib. It also checks wide headers, a filtered field list and a disconnect between two column definitions. See the [benchmark harness](bench/README.md) for workload reproduction.

## Prepared execution

Binary rows already arrive encoded. On an ordinary or pipelined execution, [the execute handler](../../lib/MySQL_Session.cpp) refreshes the [shared metadata](../../lib/MySQL_PreparedStatement.cpp) from the backend statement after a single result. The final result of a multi-result call cannot describe the prepared statement as a whole. A digest hit provides no information about changes to the underlying columns.

The existing lock order and charset-aware comparison remain in place. The ordinary probe warms eight physical handles with four workers, changes a column from INT to BIGINT and back, and checks both binary rows and cached PREPARE responses.

## Automated integration tests

The experimental 4.0 core has a dedicated ASAN test target. Run it as a
non-root user with local MySQL 8.0 (`mysqld` on PATH), Python 3 and PyMySQL.
Install the `zstd` CLI to exercise the optional compressed transport cases.

```sh
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=1 \
  make -C test mysql-pipeline MYSQL_PIPELINE_BINARY=/path/to/experimental/proxysql
```

The [CI workflow](../../.github/workflows/CI-mysql-pipeline.yml) builds the
experimental core from source and invokes the same target on relevant pull
requests and manual runs. The target starts disposable MySQL and ProxySQL
instances. It verifies clean ProxySQL shutdown along with the individual
assertions.

The [direct-result probe](direct_result_probe.py) exercises buffered and
streamed responses using standard decoding and combined direct row and
metadata forwarding. It checks retries after a disconnect during a buffered
row, connection retirement when a result has already started streaming,
frontend disconnects and recovery with a second session. It also checks
server errors, killed queries and query timeouts after 300 rows have
streamed over TLS, with and without backend compression. The tests verify
packet sequences, returned data, query counts and direct forwarding counters.
Concurrent 1,000-row reads across four workers and a cached 100-row result
cover ordinary result ownership and caching.

The target also runs the wire protocol, ordinary warning, companion failure
and worker pipeline integration probes. These cover EOF conversion, warning
capture, prepared statement metadata changes, multi-result commands, and
backend and recipient failures. Leak detection is disabled for this ASAN
target.
