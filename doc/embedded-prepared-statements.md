# Embedded prepared execution

The core C++17 framework provides shared prepared execution for the native MySQL and PostgreSQL listeners of embedded-engine plugins; no such plugin ships in the v3.0 tier. Trusted plugins (v4.0 tier) can register through the [V1 public execution contract](embedded-execution-plugin-contract.md), exposed by PluginServices ABI 17. The complete #6298 acceptance scope remains unfinished. One adapter instance is bound to one engine connection and must outlive its session. The session is neither copyable nor thread-safe. Destroy it before the adapter or connection. It owns statement IDs and finalizes each acquired handle on close or destruction, including a handle supplied with a failed prepare or metadata description. Failed prepare does not consume statement capacity. IDs are never reused during a session. Metadata and values are owned copies; bind must not retain references. Rows returned by fetch are owned by the caller.

The endpoint policy is mandatory and must use the actual endpoint's authorization rules. It is called before native prepare and before every execute and fetch. The caller must arrange any required lock or guard across native operations and the complete lifetime of a live result; these callbacks do not supply one. The adapter and policy must enforce single-statement admission and reject unsupported SQL. Embedded NUL is rejected by the registry. Describing metadata must never execute SQL. Unknown and dynamic metadata are explicit; no wire type mapping is implied.

The session defaults to 128 statements and passes a 64 MiB row-payload budget to the adapter. The adapter must fail before returning a row with payload exceeding that budget; this counts value payloads, not vector capacity or allocator overhead. NULL has zero payload, text, bytes and decimal count their length, and numeric values count eight bytes and Boolean values count one byte. The registry checks the same budget after fetch; this does not bound engine internal materialization or process RSS. Fetch is not streaming-memory protection (#6287). Core Session handles, retained SQL and metadata share process-wide quotas; the MySQL and PostgreSQL frontends also charge retained copies, long-data/bind buffers and private response/portal storage to that pool. MySQL conservatively reserves its configured private response limit before execution. Ordinary network output queues, native engine allocations, temporary scratch and allocator capacity are excluded. The read-only PostgreSQL controller buffers portals as described below; MySQL cursor capabilities remain unimplemented. The MySQL controller supplies bounded long data, parameter type reuse and the protocol limits described below. Cursor requests are explicitly rejected.

Null, Boolean, signed and unsigned integers, floating point, text, bytes and exact decimal are distinct. Text and bytes carry explicit lengths, including empty values and embedded NUL. Temporal values are unsupported until their units and timezone semantics are defined. Adapters must reject unsupported values and overflow instead of coercing or truncating them. Decimal syntax and precision validation remain adapter/integration responsibilities.

Each explicit execute validates arity and obtains policy authorization, then resets the native statement before binding and executing. A reset error stops the operation and is returned unchanged. Native reset must release prior results and bindings without replaying SQL or committing or rolling back. Reset clears execution state and asks the adapter to release results and bindings; it does not end a transaction. Failed execute is never automatically replayed and cannot be fetched. Transaction and autocommit ownership remain with the endpoint; adapters do not implicitly commit or roll back. Structured errors retain native information. The MySQL controller validates SQLSTATE and maps ErrorKind into MySQL error codes instead of exposing engine-native codes as protocol codes; detailed vendor-specific mappings remain pending. The PostgreSQL frontend preserves structured SQLSTATE values and maps unclassified engine errors by ErrorKind. Exceptions propagate to the caller; acquired statement handles remain owned and are finalized during unwinding. Integration must establish where exceptions are translated to protocol errors.

The public callback tables use versioned C-shaped POD layouts and are copied during registration; opaque contexts remain borrowed until successful owner-thread unregister. Core session teardown unregisters before releasing the provider. PluginServices ABI 17 appends the service getter without changing older supported prefixes; Phase B returns no descriptor. The core library and unit targets are wired into the standard Makefiles. Dedicated real-client tests cover the integrated listeners.

The MySQL bind decoder is now shared through
`MySQL_Protocol::decode_stmt_execute`, taking explicit parameter count, long-data
storage and cached types. The proxy path calls the same implementation. A cache
with a different parameter count and a first execution without types are rejected
before array access. Packet and temporal-buffer ownership remain the existing
protocol contract; embedded consumers must copy values and release those resources
before native execution. This extraction supplies no endpoint dispatch or new
protocol parser. Independent validation passed 13 direct decoder checks and the
existing 9 short-packet and 8 long-data type checks.

The prepare-response encoder also accepts explicit metadata through a shared
`generate_STMT_PREPARE_RESPONSE` overload. It uses the existing field and EOF
encoders and checks descriptor pointers before queuing any output. Callers supply
transaction status and keep all NUL-terminated field strings alive through the
synchronous call. The proxy wrapper still holds its metadata lock and uses the
same existing status calculation. All 18 direct metadata-packet checks pass.
Default per-session controller limits are 128 statements; 1 MiB SQL per statement
and 16 MiB SQL total; 16 MiB long data per statement and session; 1,024 long-data
parameter entries per statement; 4,096 parameters and result columns per
statement; 8 MiB metadata; and 64 MiB response payload including packet framing.
Metadata/row response errors discard privately buffered packets before sending
ERR. A conservative maximum OK-packet size is reserved before executing DML.
These are transport payload limits, not bounds on engine RSS. Error packets are
sent even when the configured success-response budget cannot fit them. The public versioned registration ABI and shared frontend accounting are integrated; core global quotas are described below.

Shared connections can now supply an optional operation-guard factory. Core holds
the returned RAII guard through native preparation, execution, all row fetching
and response buffering, and through reset/close/finalization. The factory receives
an operation kind and, for a known execute, a synchronously borrowed original SQL
pointer. It runs outside the registry mutex. Factory failures or exceptions become
operation errors; failed executes consume their pending long data while retaining
client type bindings. Disconnect cleanup must acquire its guard successfully;
violating that provider contract terminates rather than leaving callback/native
handles attached to a destroyed borrowed connection.
Independent controller validation now passes 63 checks, including guard lifetime,
throwing factories, rejected-execute stale-data cleanup and malformed execution.


## PostgreSQL codec prerequisites

The internal PostgreSQL datum and result codecs are implemented separately from
packet framing. The extended-query controller uses these helpers;
codec support does not imply that an endpoint admits every corresponding SQL type.

Parameters support BOOL, INT2/INT4/INT8, FLOAT4/FLOAT8, UTF-8 TEXT/VARCHAR/BPCHAR and BYTEA
in text and binary formats. Finite fixed-point NUMERIC is accepted in text format
as an exact Decimal. Other NUMERIC forms, binary NUMERIC, temporals and
other OIDs return `0A000`. Invalid UTF-8 and embedded text NUL are refused;
BYTEA preserves arbitrary bytes, empty values and NULL distinctly. Integer text
includes PostgreSQL's base prefixes and digit separators. Floating-point parsing
uses locale-independent conversion. Each datum has an explicit payload budget.

Result metadata maps Boolean values to BOOL, signed integers to INT8, doubles to FLOAT8, text and dynamic
values to TEXT, bytes to BYTEA, and exact decimal/unsigned values to NUMERIC.
Binary NUMERIC is explicitly refused during format negotiation. A dynamic TEXT
column cannot represent arbitrary BLOB bytes and refuses them. Field encoders
produce payloads only; the frontend must enforce signed 32-bit framing lengths
and aggregate response limits.

Native parameter-position metadata maps each engine bind slot to an original
positive `$n` position without rewriting SQL. A provider reports its native numeric
identities. The PostgreSQL frontend refuses unknown identities.

Independent validation on 2026-11-16 passed 308 parameter-codec assertions and 47
result-codec assertions. Both PostgreSQL codecs also passed ASan/UBSan. These are
component checks; the endpoint acceptance results are recorded below.


## PostgreSQL read-only controller components

The internal controller implements named and unnamed statements, independent
bound portals, metadata-only Parse/Describe/Bind, one native execution per portal,
and buffered row pagination. An exact row-limit boundary suspends the portal;
a subsequent Execute observes exhaustion. CommandComplete counts rows from that
Execute, following PostgreSQL's PortalRunSelect behavior. Unknown Close names
succeed. Sync clears failed-cycle state and closes implicit-cycle portals;
a simple query also drops the unnamed statement while retaining named ones.

This controller requires a policy that admits only read-only SQL. It supports
implicit cycles; explicit transaction ownership is pending. One operation guard
covers execution and complete native fetch, then releases before the next client
packet. Encoded rows are transferred to the caller without copying their field
payloads. Failures discard partial output, poison the cycle and prevent replay.

Limits default to 128 statements and 128 portals, 4,096 parameters and columns,
1 KiB names, 1 MiB SQL per statement, 16 MiB aggregate owned SQL and bind payload,
8 MiB metadata and 64 MiB encoded results. Injected limits can lower these caps.
Accounting includes conservative container and framing charges, but excludes
native/adapter/Session allocations before metadata reaches the controller and
engine internal memory. Callers release each transferred response before asking
for another to retain the stated response bound. Frontend bind/result buffers also participate in shared global accounting.

MySQL exception hardening now owns decoded bind metadata and temporary prepared
handles, resets active native results before an exception releases its guard, and
publishes prepare success only after statement registration. Its focused tests
pass 81 assertions. The legacy metadata wrapper uses the signed no-transaction
sentinel; the response test passes 26 assertions, including active hostgroup zero.


## Boolean values and core global quotas

Boolean values now have an explicit shared tag. MySQL fixed descriptors use TINY
and one-byte 0/1 binary values; PostgreSQL uses BOOL with `t`/`f` text or a binary
byte. PostgreSQL input follows its documented prefixes and treats any nonzero
binary byte as true. Temporal values remain unsupported.

Core Sessions share limits of 4,096 native prepared handles, 64 MiB retained SQL
and 64 MiB owned metadata. Handle/SQL reservations precede native prepare;
metadata refusal finalizes the new native handle and releases all reservations.
Reset retains reservations; close and destruction release them. Tests can inject
a smaller shared pool. The shared pool also accounts for 256 MiB bind and 512 MiB result
categories used by frontend accounting. These limits count
logical retained state and exclude allocator overhead, engine memory and transient
adapter allocations; they do not bound process RSS or output network queues.

Independent checks pass 13 quota assertions, 95 lifecycle assertions, 308
PostgreSQL parameter assertions, 47 PostgreSQL field assertions, 65 MySQL field
assertions and 66 portal controller assertions.
The quota helper also passes ASan/UBSan.


## Owned-fixture acceptance clients

The Admin prepared-statement acceptance clients
(`test_embedded_prepared_admin_mysql-t`, `test_embedded_prepared_admin_pgsql-t`
and `test_embedded_prepared_admin_cluster-t`, v4.0 tier) share an owned fixture.
It reserves loopback ports, creates a private data directory, starts its own
ProxySQL child and configures test-only users. It cleans up the child and
directory on normal return and TAP bailout. `TAP_PROXYSQL_BINARY` overrides the
compiled binary path; no listener credentials are required in the default
owned-fixture mode. For the MySQL and PostgreSQL clients, set
`TAP_EMBEDDED_PREPARED_EXTERNAL=1` with the endpoint's TAP variables to test
existing dedicated endpoints instead. The cluster client needs two ProxySQL
processes it owns, so it bails out in external mode.
