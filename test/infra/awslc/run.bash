#!/usr/bin/env bash
# Standalone checks for #6898. Uses a scratch build of the committed checkout.
set -euo pipefail

if [[ ${PROXYSQL40:-0} != 1 || $# != 0 ]]; then
    printf 'Usage: PROXYSQL40=1 %s\n' "$0" >&2
    exit 2
fi

probe=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$probe" rev-parse --show-toplevel)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

revision=$(git -C "$repo" rev-parse HEAD)
printf 'Building AWS-LC and TLS consumers at %s\n' "$revision"
git -C "$repo" archive "$revision" common_mk include/makefiles_vars.mk src/proxysql_global.cpp \
    deps/Makefile deps/aws-lc deps/duckdb/build.mk deps/postgresql deps/libscram \
    deps/curl deps/mariadb-client-library deps/libusual \
    test/tap/tap/tap.cpp test/tap/tap/tap.h test/tap/test_helpers/test_globals.h \
    test/tap/test_helpers/test_init.h test/tap/tests/unit/pgsql_scram_client_final_unit-t.cpp |
    tar -xf - -C "$scratch"

jobs=${JOBS:-4}
make -C "$scratch/deps" -j"$jobs" NPROCS="$jobs" PROXYSQL40=1 DEPS_MODE=source \
    TLS_PROVIDER=aws-lc libssl postgresql libscram mariadb_client curl libusual >"$scratch/build.log" 2>&1 ||
    { tail -100 "$scratch/build.log"; exit 1; }

prefix="$scratch/deps/aws-lc/install"
ssl=("$prefix/lib/libssl.a" "$prefix/lib/libcrypto.a")
compiler=${CXX:-c++}
compile=(-std=c++17 -DPROXYSQL40=1 -pthread -I"$prefix/include")
"$compiler" "${compile[@]}" "$probe/tls_probe.cpp" "${ssl[@]}" -ldl -o "$scratch/tls_probe"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -sha256 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout "$scratch/key.pem" -out "$scratch/cert.pem" \
    >"$scratch/certificate.log" 2>&1 || { cat "$scratch/certificate.log"; exit 1; }
"$scratch/tls_probe" "$scratch/cert.pem" "$scratch/key.pem"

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

# Catch the CA-cache error API mismatch before the full daemon link.
connector=$(find "$scratch/deps/mariadb-client-library" -name libmariadbclient.a -print -quit)
test -s "$connector"
if nm -u "$connector" | awk '$NF == "ERR_raise" { found = 1 } END { exit !found }'; then
    printf 'Connector/C still references the OpenSSL 3 error API.\n' >&2
    exit 1
fi
