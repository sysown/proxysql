# AWS-LC evaluation for ProxySQL 4.0

[Issue #6898](https://github.com/sysown/proxysql/issues/6898) evaluates whether
AWS-LC can serve as an alternative TLS and cryptography library. The current
4.0 series builds from `v3.1` with `PROXYSQL40=1`. The prototype is a
standalone command under `test/infra/awslc/` and requires that flag. Normal
builds and release packages continue to use their existing dependencies.

## Findings

The initial evaluation used Ubuntu 24.04 amd64, OpenSSL 3.5.10 as the
comparison, and [AWS-LC 5.18.0](https://github.com/aws/aws-lc/releases/tag/v5.18.0)
at commit `aab3ef02096e74352532e22ed1664588d65aad90`. AWS-LC targets the
OpenSSL 1.1.1 API with selected additions. Both API availability and behavior
need to be checked. [AWS-LC porting guide](https://github.com/aws/aws-lc/blob/v5.18.0/PORTING.md)

| Area | Evidence and remaining work |
| --- | --- |
| MySQL and PostgreSQL frontend TLS | The isolated probe verified TLS 1.2 and 1.3 handshakes, cipher selection, a rejected hostname mismatch, partial writes, `WANT_WRITE`, pending plaintext and `close_notify`. The frontends use separate memory BIOs and their own socket and polling code. Full daemon tests must cover backpressure, TLS handoff/reload, certificate policy and the existing disabled-resumption policy. |
| TLS bootstrap and reload | `src/proxy_tls.cpp` uses OpenSSL 3's `EVP_PKEY_CTX_new_from_name` and `EVP_PKEY_generate` for automatic certificates. Both were absent from the evaluated headers. The `SSL_CTX_set_dh_auto()` compatibility function returned zero in the probe, which the daemon treats as a startup or reload failure. Decide the finite-field DHE policy explicitly and test it before changing this call. |
| PostgreSQL TLS and authentication | The vendored libpq 19.0 and libscram built against AWS-LC. The existing `pgsql_scram_client_final_unit-t` passed all 10 assertions with the rebuilt archives. A client linked against the rebuilt libpq connected directly to PostgreSQL 17 with TLS 1.3, `sslmode=verify-full` and `channel_binding=require`. The native daemon path has its own BIO and error handling. Its backend auth unit also has two certificate fixtures using the OpenSSL 3 key-generation APIs above. |
| Hashes and HMAC | libscram uses SHA-256, HMAC and PBKDF2 key derivation in `deps/libscram/src/scram_hmac_cached.c`. The SCRAM unit exercises the rebuilt implementation. The wider audit includes protocol-required legacy MD5, SHA-1 in the MySQL RSA exchange, and certificate digests used for channel binding. |
| MySQL backend and authentication | The v4.0 MariaDB Connector/C 3.4.11 static archive built, but linking a client failed because the CA-cache patch calls `ERR_raise`. The daemon's `caching_sha2_password` RSA code also uses `openssl/types.h`, `EVP_PKEY_private_check` and `EVP_PKEY_pairwise_check`, which were absent. Port these paths while preserving certificate and key validation, then run the connector TLS/auth tests and `caching_sha2_rsa_unit-t`. |
| MySQL X Protocol plugin | TLS setup calls `SSL_set_ssl_method`, which was absent. The alternative must preserve role selection and TLS configuration across reset. Run the existing MySQL X TLS tests against the rebuilt plugin. |
| HTTPS | The inbound REST HTTPS path uses GnuTLS through libmicrohttpd/libhttpserver. Outbound HTTPS uses the vendored libcurl. The rebuilt curl reported `AWS-LC/5.18.0` and verified a local HTTPS origin over both TLS 1.2 and 1.3. Keep inbound HTTPS and its client certificate verification in the daemon regression matrix. [curl TLS build options](https://curl.se/docs/install.html#with-openssl) |
| libusual | Its test executable failed to link. Its compatibility implementation of `SSL_CTX_set_dh_auto` duplicates AWS-LC's symbol, and the OCSP implementation references `X509_STORE_CTX_get_obj_by_subject`, which AWS-LC did not export. Port and test the compatibility and certificate-store paths before linking a full build. |

The probe exercises AWS-LC and real rebuilt dependencies in isolation. The
next stage needs a daemon build to exercise the frontend and backend TLS
state machines. Tests include `mysql_tls_write_retry_unit-t`,
`pgsql_native_tls_handover_unit-t`, `pgsql-tls_poll_large_results-t`,
`pgsql-tls_negotiation-t`, `pgsql-auth_method_matrix-t`,
`mysqlx_tls_unit-t` and `reg_test_6552-restapi_tls-t`.
In the OpenSSL control, the existing MySQL RSA and PostgreSQL backend auth
units passed 48 and 29 assertions respectively.

## Linking, packaging and maintenance

The regular build links the same vendored static SSL and crypto archives
into the core and uses that selection to build libpq, Connector/C, libcurl,
and libusual. A replacement needs the whole in-process dependency and
plugin set built with matching headers. Use a distinct dependency-artifact
identity and fresh build directories for each provider. Mixing unprefixed
static libraries can resolve identically named symbols to the wrong
implementation. Provider-specific objects such as `SSL*` and `X509*`
belong to the library that created them.

A separate Linux process linked OpenSSL 3.5.10 and AWS-LC 5.18.0 built with
`BORINGSSL_PREFIX=PROXYSQL_AWSLC`. Each translation unit used its own
provider's headers and created an SSL context with the expected version.
This demonstrates symbol isolation for those calls. A split-provider
ProxySQL build would also need an audited object boundary and runtime
symbol inspection through the plugin loader. AWS-LC's shared library
version namespaces and cohabiting install layout are other options for
investigation. [AWS-LC build and packaging options](https://github.com/aws/aws-lc/blob/v5.18.0/BUILDING.md)

Before considering a published build, verify static links and plugin
loading on Ubuntu amd64 and arm64, then check the other supported distro
toolchains and macOS packages. Include the provider and version in build
metadata, SBOMs and package notices. New AWS-LC files are offered under
Apache-2.0 or ISC, and inherited components retain their licenses. Preserve the
[upstream notices](https://github.com/aws/aws-lc/blob/v5.18.0/LICENSE) and track
[AWS-LC security advisories](https://github.com/aws/aws-lc/security/advisories)
alongside any retained OpenSSL dependency. Select a supported upstream line
with an update owner and a tested rebuild procedure. FIPS deployments
require a separately selected validated module, build configuration and
operating environment. The prototype uses an ordinary non-FIPS build.
[AWS-LC version and support policy](https://github.com/aws/aws-lc/blob/v5.18.0/VERSIONING.md),
[AWS-LC FIPS documentation](https://github.com/aws/aws-lc/blob/v5.18.0/crypto/fipsmodule/FIPS.md)

## Reproduce the prototype

Use the Ubuntu 24.04 build toolchain, including CMake, GCC, flex, bison,
autotools and the `openssl` command for generating temporary test
certificates.

```bash
git clone --depth 1 --branch v5.18.0 https://github.com/aws/aws-lc.git /tmp/awslc-6898
cmake -S /tmp/awslc-6898 -B /tmp/awslc-6898-build \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=OFF -DDISABLE_GO=ON \
    -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX=/tmp/awslc-6898-install
cmake --build /tmp/awslc-6898-build -j8
cmake --install /tmp/awslc-6898-build
PROXYSQL40=1 JOBS=8 bash test/infra/awslc/run.bash /tmp/awslc-6898-install
```

The command creates a scratch copy of the exact committed dependency
recipes and compiles the three clients plus libscram. It runs the TLS probe
and the existing SCRAM unit without installing either provider on the host.
The output also reports the known Connector/C and libusual link blockers.

## Recommendation

Keep AWS-LC as a 4.0-only evaluation for now. Consider an opt-in provider
after the bootstrap, key-validation, MySQL X and libusual blockers are
resolved and the TLS and authentication matrix passes. The current results
support continuing the investigation. A default-provider change would
require successful dependency, package and platform validation.
