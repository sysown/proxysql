#!/usr/bin/env bash
# Standalone experiment for #6898. Uses a scratch build of the committed checkout.
set -euo pipefail

if [[ ${PROXYSQL40:-0} != 1 || $# != 1 ]]; then
    printf 'Usage: PROXYSQL40=1 %s AWS_LC_INSTALL_PREFIX\n' "$0" >&2
    exit 2
fi

probe=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$probe" rev-parse --show-toplevel)
prefix=$(cd "$1" && pwd)
ssl=("$prefix/lib/libssl.a" "$prefix/lib/libcrypto.a")
if [[ ! -f $prefix/include/openssl/base.h || ! -f ${ssl[0]} || ! -f ${ssl[1]} ]]; then
    printf 'An AWS-LC install with headers and static libraries in lib/ is required.\n' >&2
    exit 2
fi
if ! grep -q '^#define OPENSSL_IS_AWSLC$' "$prefix/include/openssl/base.h"; then
    printf 'The supplied headers are not from AWS-LC.\n' >&2
    exit 2
fi

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
compiler=${CXX:-c++}
compile=(-std=c++17 -DPROXYSQL40=1 -pthread -I"$prefix/include")
"$compiler" "${compile[@]}" "$probe/tls_probe.cpp" "${ssl[@]}" -ldl -o "$scratch/tls_probe"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -sha256 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout "$scratch/key.pem" -out "$scratch/cert.pem" \
    >"$scratch/certificate.log" 2>&1 || { cat "$scratch/certificate.log"; exit 1; }
"$scratch/tls_probe" "$scratch/cert.pem" "$scratch/key.pem"

revision=$(git -C "$repo" rev-parse HEAD)
printf 'Building TLS consumers at %s\n' "$revision"
git -C "$repo" archive "$revision" common_mk include/makefiles_vars.mk src/proxysql_global.cpp \
    deps/Makefile deps/libssl/build.mk deps/duckdb/build.mk deps/postgresql deps/libscram \
    deps/curl deps/mariadb-client-library deps/libusual \
    test/tap/tap/tap.cpp test/tap/tap/tap.h test/tap/test_helpers/test_globals.h \
    test/tap/test_helpers/test_init.h test/tap/tests/unit/pgsql_scram_client_final_unit-t.cpp |
    tar -xf - -C "$scratch"

# Supply all paths together so consumers use one set of headers and archives.
build=(make -C "$scratch/deps" -j"${JOBS:-4}" PROXYSQL40=1 DEPS_MODE=source
       OPENSSL_BUILD_STAMP= SSL_PATH="$prefix" SSL_IDIR="$prefix/include" SSL_LDIR="$prefix/lib"
       LIB_SSL_PATH="${ssl[0]}" LIB_CRYPTO_PATH="${ssl[1]}")
"${build[@]}" \
    postgresql libscram mariadb_client curl >"$scratch/build.log" 2>&1 ||
    { tail -100 "$scratch/build.log"; exit 1; }

# TAP's standalone test support does not load the optional noise tools.
cat > "$scratch/tap_stubs.cpp" <<'STUBS'
#include <mutex>
#include <string>
#include <vector>

std::vector<std::string> noise_failures;
std::mutex noise_failure_mutex;
extern "C" {
void stop_noise_tools() {}
int get_noise_tools_count() { return 0; }
}
STUBS
pg="$scratch/deps/postgresql/postgresql/src"
tap="$scratch/test/tap"
"$compiler" "${compile[@]}" -I"$tap/tap" -I"$tap/test_helpers" -I"$scratch/deps/libscram/include" \
    "$tap/tests/unit/pgsql_scram_client_final_unit-t.cpp" "$tap/tap/tap.cpp" "$scratch/tap_stubs.cpp" \
    "$scratch/deps/libscram/lib/libscram.a" "$pg/common/libpgcommon_shlib.a" "$pg/port/libpgport_shlib.a" \
    "${ssl[@]}" -ldl -o "$scratch/scram-test"
"$scratch/scram-test"
curl_version=$("$scratch/deps/curl/curl/src/curl" --version)
printf '%s\n' "${curl_version%%$'\n'*}"
if [[ $curl_version != *AWS-LC/* ]]; then
    printf 'curl did not select AWS-LC.\n' >&2
    exit 1
fi

# Archive creation does not resolve references. Report the known link blockers
# separately from the checks that can run with these archives today.
connector=$(find "$scratch/deps/mariadb-client-library" -name libmariadbclient.a -print -quit)
if nm -u "$connector" | awk '$NF == "ERR_raise" { found = 1 } END { exit !found }' &&
   ! nm -g --defined-only "${ssl[@]}" | awk '$NF == "ERR_raise" { found = 1 } END { exit !found }'; then
    printf 'Connector/C link blocker: ERR_raise is unresolved with AWS-LC.\n'
fi
if "${build[@]}" libusual >"$scratch/libusual.log" 2>&1; then
    printf 'libusual compiled and linked.\n'
else
    grep -E 'multiple definition.*SSL_CTX_set_dh_auto|undefined reference.*X509_STORE_CTX_get_obj_by_subject' \
        "$scratch/libusual.log" || { tail -100 "$scratch/libusual.log"; exit 1; }
fi
