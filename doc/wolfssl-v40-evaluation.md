# wolfSSL evaluation for ProxySQL 4.0

Build on Linux in a fresh checkout. `TLS_PROVIDER` selects one provider per executable. OpenSSL is the default, and `aws-lc` and `wolfssl` require `PROXYSQL40=1`. The wolfSSL port uses the provider selection introduced in the AWS-LC work. [PR #6899](https://github.com/sysown/proxysql/pull/6899)

```bash
make -j8 PROXYSQL40=1 TLS_PROVIDER=wolfssl
```

The build checks the SHA-256 of the vendored [wolfSSL 5.9.4 source archive](https://github.com/wolfSSL/wolfssl/releases/tag/v5.9.4-stable), then builds and links `libwolfssl.a`. Connector/C, libpq, libscram, and curl use the same provider. The daemon exports its wolfSSL symbols to the in-tree plugins. The REST HTTPS listener uses GnuTLS. `OpenSSL_Version` reports the linked provider at runtime.

On amd64, `WOLFSSL_SP_ASM=1` is the default. It enables single-precision (SP) assembly for common RSA key sizes and keeps generic math available for other sizes. Set `WOLFSSL_SP_ASM=0` to reproduce the generic wolfSSL benchmark. Both amd64 modes enable AES-NI and wolfSSL's Intel assembly optimizations. Changing the setting rebuilds the provider and its consumers. [wolfSSL build options](https://www.wolfssl.com/documentation/manuals/wolfssl/chapter02.html)

```bash
make -j8 PROXYSQL40=1 TLS_PROVIDER=wolfssl WOLFSSL_SP_ASM=0
```

## Compatibility

- The Connector/C port loads CA files directly into wolfSSL contexts. The OpenSSL CA cache is provider-specific.
- Both PostgreSQL backend implementations can use SCRAM channel binding with certificate signature algorithms that map directly to a digest. The wolfSSL port derives the channel-binding digest from the certificate signature OID. RSA-PSS certificates encode the digest in parameters and remain outside the verified scope.
- MySQL RSA authentication uses the wolfSSL private-key check and structural public-key checks. Full parity with the OpenSSL key checks remains unverified.
- This evaluation covers Ubuntu 24.04 amd64 with the in-tree plugins. Release packages and other platforms are outside the evaluation.

## TLS connection benchmark

The loopback workload used the same saved OpenSSL 3.5.10 and AWS-LC 5.18.0 binaries as the [AWS-LC evaluation](aws-lc-v40-evaluation.md). All builds used the Ubuntu 24.04 amd64 packaging toolchain. The server used four MySQL workers pinned to four physical cores of the AMD Ryzen 9 5950X. The same load generator ran on the other physical cores.

Each client opened a fresh TCP connection, verified the RSA-2048 certificate, completed a full TLS 1.3 handshake with X25519 and `TLS_AES_128_GCM_SHA256`, authenticated with `mysql_native_password`, and sent `COM_QUIT`. The generic wolfSSL, OpenSSL, and AWS-LC trials ran in rotating order. The assembly build ran afterward with the same certificate and client. Each result is the median of three six-second measured trials after a two-second warmup.

| Concurrent clients | OpenSSL conn/s | AWS-LC conn/s | wolfSSL generic conn/s | wolfSSL SP assembly conn/s |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 5,041 | 6,065 | 2,000 | 6,471 |
| 256 | 5,102 | 6,146 | 2,010 | 6,556 |
| 1,024 | 4,984 | 6,051 | 1,884 | 6,470 |

Across 36 timed trials, 1,058,010 connections completed with zero errors, SQL queries, or backend connections. At 1,024 clients, the median run's p95 latency was 266 ms for OpenSSL, 258 ms for AWS-LC, and 225 ms for wolfSSL with assembly. The assembly build completed 28–30% more connections per second than OpenSSL and about 7% more than AWS-LC on this workload.

## Runtime checks

The Ubuntu build generated its own TLS CA and server certificate, rotated to a new certificate with `PROXYSQL RELOAD TLS`, and served verified MySQL TLS 1.2 and 1.3. Checks also covered MySQL `caching_sha2_password` RSA authentication and PostgreSQL TLS through both the native backend and libpq. All five plugins loaded. The executable exports wolfSSL symbols, and the executable and plugin dependency trees contain no shared OpenSSL or wolfSSL libraries.

A fast `SIGTERM` shutdown with all five plugins loaded reproduced a jemalloc crash on the OpenSSL, AWS-LC, and wolfSSL builds. `PROXYSQL SHUTDOWN SLOW` exited cleanly on all three.

Seven focused TAP cases passed all 231 assertions. They cover the linked provider version, MySQL RSA authentication and TLS write retries, MySQL X frontend and backend TLS, and PostgreSQL SCRAM, native TLS, and verification modes.
