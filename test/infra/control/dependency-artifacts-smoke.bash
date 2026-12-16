#!/usr/bin/env bash
set -euo pipefail
dependency=${1:?dependency}
tree=$(CDPATH='' cd -- "${2:?restored tree}" && pwd)
repo_root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT
read -r -a compiler <<< "${CXX:-g++}"
system_libraries=(-lm -lpthread)
[[ $(uname -s) == Darwin ]] || system_libraries+=(-ldl)
case "$dependency" in
    openssl)
        cat > "$temporary/probe.cpp" <<'CPP'
#include <openssl/opensslv.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
int main() {
    if (OpenSSL_version_num() != OPENSSL_VERSION_NUMBER) return 1;
    SSL_CTX *context = SSL_CTX_new(TLS_method());
    if (!context) return 2;
    SSL_CTX_free(context);
    return 0;
}
CPP
        "${compiler[@]}" -I"$tree/include" "$temporary/probe.cpp" "$tree/libssl.a" "$tree/libcrypto.a" \
            "${system_libraries[@]}" -o "$temporary/probe"
        ;;
    *) echo 'Unknown smoke dependency' >&2; exit 1;;
esac
"$temporary/probe"
echo "$dependency relocated compile/link/runtime smoke passed"
