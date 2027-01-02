# Vendored AWS-LC

`aws-lc-5.18.0.tar.xz` comes from
[AWS-LC v5.18.0](https://github.com/aws/aws-lc/releases/tag/v5.18.0) at commit
`aab3ef02096e74352532e22ed1664588d65aad90`. The archive retains the upstream
`LICENSE` and `NOTICE`. It omits bulky data for upstream tests, fuzzing, and
ACVP test inputs. ProxySQL builds the non-FIPS static `libssl` and `libcrypto`
libraries with CMake.

Builds with `PROXYSQL40=1 TLS_PROVIDER=aws-lc` verify the checked-in SHA-256
before extraction. For a maintenance update, run this from `deps/aws-lc`
with the upstream Git checkout available at the path passed to `git -C`.
Update the version in `build.mk` and document the new upstream commit.

```bash
set -o pipefail
git -C /path/to/aws-lc archive --format=tar --prefix=aws-lc-5.18.0/ \
    aab3ef02096e74352532e22ed1664588d65aad90 -- . \
    ':(exclude)fuzz' \
    ':(exclude)generated-src/crypto_test_data.cc.tar.bz2' \
    ':(exclude)third_party/vectors' \
    ':(exclude)third_party/wycheproof_testvectors' \
    ':(exclude)util/fipstools/acvp/acvptool/test' \
    | xz -T1 -6 > aws-lc-5.18.0.tar.xz
sha256sum aws-lc-5.18.0.tar.xz > aws-lc-5.18.0.tar.xz.sha256
```
