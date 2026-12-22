#!/usr/bin/env bash
# Split the staged ELFs in place, keeping symbols in a separate package root.
set -euo pipefail
export LC_ALL=C

symbols=$1
shift
if [[ $# -eq 0 ]]; then echo "No ELF files to split" >&2; exit 1; fi

for elf in "$@"; do
    elf_info=$(readelf --notes --sections --wide "$elf")
    build_id=$(awk '/Build ID:/ {print $NF}' <<< "$elf_info")
    if [[ ! "$build_id" =~ ^[0-9a-f]{2}([0-9a-f]{2})+$ ]] || ! grep -Eq '\.z?debug_info[[:space:]]' <<< "$elf_info"; then
        echo "Expected an ELF build ID and DWARF in $elf" >&2
        exit 1
    fi
    debug_file="$symbols/usr/lib/debug/.build-id/${build_id:0:2}/${build_id:2}.debug"
    if [[ -e "$debug_file" ]]; then echo "Duplicate ELF build ID $build_id in $elf" >&2; exit 1; fi
    mkdir -p "$(dirname "$debug_file")"
    objcopy --only-keep-debug "$elf" "$debug_file"
    objcopy --strip-debug --add-gnu-debuglink="$debug_file" "$elf"
    chmod 0644 "$debug_file"
done
