# ProxySQL's vendored MariaDB Connector/C

The connector is selected at build time. Stable and standalone v3.1 use the
existing 3.3.8 archive and the `mariadb_client` symlink. Builds with
`PROXYSQL40=1` use 3.4.11 and its own extracted tree. The separate 3.1.9
compatibility client under `test/deps` retains its independent pin.

The selection is shared by the dependency, core, daemon, plugin, and test
Makefiles. The v4.0 build tracks archive, checksum, patch files, OpenSSL and
build settings as prerequisites. The dependency artifact store does not
publish a standalone Connector/C bundle. CI's built products are bound to
the source revision and product tier.

The [upstream 3.4.11 tag](https://github.com/mariadb-corporation/mariadb-connector-c/releases/tag/v3.4.11)
points to `be67a4fc1e0493913732df90e562f122bff9dfe3`. The
[official source archive](https://archive.mariadb.org/connector-c-3.4.11/mariadb-connector-c-3.4.11-src.tar.gz)
is verified before extraction using the adjacent SHA-256 file, which matches
the [published checksum](https://downloads.mariadb.org/rest-api/connector-c/3.4.11/mariadb-connector-c-3.4.11-src.tar.gz/checksum/).
The source archives carry the upstream license notices.

## Patch disposition

`build-3.4.mk` is the ordered manifest. It applies every selected patch with
zero fuzz. All 3.3.8 patches stay in place for lower tiers.

| Area | 3.4.11 disposition |
| --- | --- |
| Build and plugins | Replace `plugin_auth_CMakeLists.txt.patch` with upstream static options for Ed25519, caching SHA-2, SHA-256 and cleartext. Add `ed25519_visibility.patch` to preserve the core's access to the keypair and verification symbols when it is linked as a shared TAP library. Replace `cmakelists.txt.patch` with explicit charset and warnings settings. Replace `mariadb_asan.patch` with upstream `WITH_ASAN`, which instruments the actual RelWithDebInfo target. |
| Compiler portability | Upstream guards its C23 `bool` typedef and fixes the bundled zlib prototypes and old `fdopen` stubs. The candidate omits `bool_keyword.patch`, `zutil.c.patch` and `zutil.h.patch`. The separate allocator and zlib overflow guards are retained. |
| Async and connection lifecycle | Retain `mariadb_lib.c.patch`, `mariadb_async.c.patch`, `mysql.h.patch`, `ma_priv.h.patch`, and conditional `ma_context.h.patch`. Use upstream nonblocking socket and TLS I/O. Rename `mariadb_lib.c.ipv6_fix.patch` to `mariadb_lib.c.proxy_header.patch` and handle short writes. Preserve the close-without-command API. `async_auth_reply_cleanup.patch` gives the async context ownership of a pending authentication reply until the send finishes or the connection closes. |
| Charsets, allocation and password handling | Retain `ma_charset.c.patch`, `ma_alloc.c.patch`, `ma_array.c-multiplication-overflow.patch`, `mariadb_dyncol.c-multiplication-overflow.patch`, and `zutil.c-multiplication-overflow.patch`. The connection recovery patch preserves the default charset and limits precomputed native-password hashes to explicit ProxySQL callers. Adapt the `unittest_basic-t.c.patch` and `unittest_charset.c.patch` test callers to the patched charset interface. |
| Prepared statements and wire protocol | Retain `mariadb_stmt.c.patch`, `cr_new_stmt_metadata_removal.patch`, `ps_buffer_stmt_read_all_rows.patch`, `mariadb_lib.c.metadata_column_check.patch`, `client_deprecate_eof.patch` and `mariadb_com.h.patch`. Preserve upstream metadata bounds checks and allow explicit EOF negotiation. Track the start of each result set when flushing unread results under deprecated EOF. In both connector versions, `empty_split_compress_packet.patch` strips the terminal zero-length continuation header from the logical payload of an exact-multiple compressed packet while preserving any subsequent packet. This preserves the row length required by direct forwarding and the connector's saved-character handling (`reg_test_compression_split_packets-t`). Close the transport if the prepared row reader cannot consume the response. |
| Query attributes | Apply `query_attributes.patch` to preserve ProxySQL negotiation and forwarding for query and prepared-statement attributes. |
| Reply wait | Apply `wait_before_read.patch`: a non-blocking call can wait for the socket before its first read of a reply. Off by default; ProxySQL enables it on its connections to the backends, except those of the Monitor. |
| TLS | Retain `tls_server_name.patch`, `sslkeylogfile.patch`, and `x509cache.patch`. Place ProxySQL's TLS options after upstream's latest option range. Use vendored OpenSSL and explicitly retain the 3.3.8 certificate verification default. Preserve chain verification when a CA is configured and peer name verification when requested. |
| Replication | Retain `mariadb_rpl.patch` and `mariadb_rpl_rows.patch` for heartbeat and rows-query events, row decoding and binlog rotation. DuckDB uses 3.4.11's typed timestamp values without changing the resulting SQL representation. |

## Verification and rollback

Run `bash test/infra/control/test-mariadb-connector-selection.bash --linked`
to build and link probes across v3.1, v4.0, and v3.1 again in one checkout. The
probe checks both the compile-time and linked version. It also checks that
switching tiers preserves both archives. The lightweight form also verifies
standalone TAP tier inference and the shared TAP library objects invalidated
when Connector/C headers change. `CI-mariadb-connector-v40` runs the linked
bidirectional switch on Linux for every connector change.

Run `PROXYSQL40=1 WITHASAN=1 make -C deps mariadb_client_regressions` to
build the focused upstream regressions. With `MARIADB_CC_TEST=1` and the
standard `MYSQL_TEST_*` connection variables set, run `ps_new` and `async`
from the extracted tree's `unittest/libmariadb` directory. They cover
deprecated-EOF resynchronization after unread prepared-statement results and
cleanup when an async authentication coroutine is cancelled. The v4.0
connector workflow runs both under AddressSanitizer against MySQL 8.4.

Run `PROXYSQL40=1 test/infra/control/test-mariadb-default-trust-store.bash`
after building the production connector to exercise its CA trust and cache
lifetime behavior. The legacy invocation still tests 3.3.8. For release
validation, use the ProxySQL CI tier matrix and applicable package builds.
Cover TLS/auth, async connect and pool behavior, prepared statements,
compression and EOF negotiation, binlog, and DuckDB replication.

For an operational rollback, redeploy the previous v4.0 binary and its
matching plugins together. To revert from source, revert the upgrade as a
unit, including DuckDB's typed timestamp changes and the build selection.
Rebuild the previous v4.0 artifacts and rerun the linked-version and
applicable smoke tests.
