# Vendored OpenSSL

ProxySQL vendors OpenSSL 3.5.10 from the official release asset:

<https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz>

The published SHA-256 is:

```text
809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
```

The source archive is vendored directly in git (like every other
dependency under `deps/`). No Git LFS, no extra fetch step — a plain
`git clone` contains the full archive. Verify it before building:

```bash
deps/libssl/verify-source.bash
```

The verifier rejects missing files, checksum mismatches, invalid gzip
data, unsafe archive paths, and unexpected archive layouts before
extraction.

The default `DEPS_MODE=auto` may restore a verified ProxySQL-produced build of
this exact dependency. `DEPS_MODE=source` requires source-origin outputs;
`DEPS_MODE=prebuilt` requires a registered compatible artifact. Generated headers,
static libraries, and the tracked `openssl` symlink retain their current paths.
See [compiled dependency reuse](../../doc/dependency-artifacts.md) for publishing
and registering artifacts. The source recipe is in `deps/libssl/build.mk`.

OpenSSL updates stay on the 3.5 LTS series through 8 April 2030. Selecting a
successor requires a separately reviewed design. Follow the authoritative
[vendored OpenSSL maintenance guide](../../doc/vendored_openssl.md) to verify
official signatures and digests, update every version-coupled file atomically,
and run the upstream and ProxySQL acceptance matrices for issue #6115.

Static vendoring is not a FIPS claim. Building and operating an exactly
qualified FIPS provider/core combination is separate future work tracked by
[GitHub issue #6116](https://github.com/sysown/proxysql/issues/6116).
