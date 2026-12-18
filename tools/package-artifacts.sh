#!/usr/bin/env bash
# The runtime filename defines the matching build's companion artifacts.
set -euo pipefail

mode=${1:-}
if [[ "$mode" == --runtime ]]; then
    shopt -s nullglob
    packages=("$2"/proxysql_*.deb "$2"/proxysql-[0-9]*.rpm "$2"/proxysql-[0-9]*-linux-*.tar.gz)
    if [[ ${#packages[@]} -ne 1 ]]; then
        echo "Expected exactly one runtime package in $2" >&2
        exit 1
    fi
    printf '%s\n' "${packages[0]}"
    exit 0
fi

runtime=$2
directory=${runtime%/*}
name=${runtime##*/}
prefix=""
if [[ "$directory" != "$runtime" ]]; then prefix="$directory/"; fi
case "$name" in
    proxysql_*.deb) symbols="${prefix}proxysql-dbgsym_${name#proxysql_}" ;;
    proxysql-[0-9]*.rpm) symbols="${prefix}proxysql-debuginfo-${name#proxysql-}" ;;
    proxysql-[0-9]*-linux-*.tar.gz) symbols="${runtime%.tar.gz}-symbols.tar.xz" ;;
    *) echo "Unknown runtime package: $runtime" >&2; exit 1 ;;
esac

case "$mode" in
    --symbols) printf '%s\n' "$symbols" ;;
    --build|--release)
        printf '%s\n' "$symbols"
        if [[ "$runtime" == *.tar.gz ]]; then
            printf '%s\n' "$symbols.sha256" "$runtime.sha256"
        elif [[ "$mode" == --build ]]; then
            # Release-kraken aggregates the per-build ID hashes into one release manifest.
            printf '%s\n' "${runtime%.*}.id-hash"
        fi
        printf '%s\n' "$runtime"
        ;;
    *) echo "Usage: $0 --runtime DIRECTORY | --symbols|--build|--release RUNTIME" >&2; exit 1 ;;
esac
