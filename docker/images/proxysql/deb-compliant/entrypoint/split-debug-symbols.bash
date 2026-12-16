#!/bin/bash
# Usage: split-debug-symbols.bash ARCHIVE STAGED_ELF...
# Modifies the staged ELF files in place. The original build outputs stay intact.
set -euo pipefail

archive=$1
shift
symbols=$(mktemp -d)
trap 'rm -rf "$symbols"' EXIT

for elf in "$@"; do
    notes=$(LC_ALL=C readelf --notes "$elf")
    build_id=$(awk '/Build ID:/ {print $3}' <<< "$notes")
    if [[ ! "$build_id" =~ ^[0-9a-f]{2}([0-9a-f]{2})+$ ]]; then
        echo "ERROR: expected one ELF build ID in $elf" >&2
        exit 1
    fi

    debug_file="$symbols/usr/lib/debug/.build-id/${build_id:0:2}/${build_id:2}.debug"
    if [[ -e "$debug_file" ]]; then
        echo "ERROR: duplicate ELF build ID $build_id in $elf" >&2
        exit 1
    fi

    mkdir -p "$(dirname "$debug_file")"
    objcopy --only-keep-debug "$elf" "$debug_file"
    objcopy --strip-debug --add-gnu-debuglink="$debug_file" "$elf"
done

tar --sort=name --mtime="@${SOURCE_DATE_EPOCH:?}" --owner=0 --group=0 --numeric-owner \
    -cJf "$archive" -C "$symbols" usr
