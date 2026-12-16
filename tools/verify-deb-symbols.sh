#!/bin/bash
# Verify the symbols archive and ID hash produced alongside a runtime DEB.
set -euo pipefail
export LC_ALL=C

if [[ $# != 1 || "$1" != *.deb ]]; then
    echo "Usage: $0 PACKAGE.deb" >&2
    exit 1
fi

package=$1
archive="${package%.deb}-symbols.tar.xz"
id_hash="${package%.deb}.id-hash"
for artifact in "$package" "$archive" "$id_hash"; do
    if [[ ! -s "$artifact" ]]; then
        echo "ERROR: missing or empty artifact $artifact" >&2
        exit 1
    fi
done

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
dpkg-deb --extract "$package" "$scratch/runtime"
mkdir "$scratch/symbols"
tar -xJf "$archive" -C "$scratch/symbols"

runtime="$scratch/runtime"
debug_dir="$scratch/symbols/usr/lib/debug"
daemon="$runtime/usr/bin/proxysql"
id_hash=$(realpath "$id_hash")
(cd "$runtime/usr/bin" && sha1sum --check --strict "$id_hash")

shopt -s nullglob
runtime_elfs=("$daemon" "$runtime/usr/lib/proxysql/"*.so)
debug_files=("$debug_dir/.build-id/"*/*.debug)
if [[ ${#runtime_elfs[@]} != "${#debug_files[@]}" ]]; then
    echo "ERROR: expected ${#runtime_elfs[@]} debug files, found ${#debug_files[@]}" >&2
    exit 1
fi

for elf in "${runtime_elfs[@]}"; do
    elf_info=$(readelf --notes --sections --wide "$elf")
    build_id=$(awk '/Build ID:/ {print $NF}' <<< "$elf_info")
    if [[ ! "$build_id" =~ ^[0-9a-f]{2}([0-9a-f]{2})+$ ]]; then
        echo "ERROR: expected one ELF build ID in $elf" >&2
        exit 1
    fi

    debug_file="$debug_dir/.build-id/${build_id:0:2}/${build_id:2}.debug"
    if [[ ! -s "$debug_file" ]]; then
        echo "ERROR: missing debug symbols for $elf (build ID $build_id)" >&2
        exit 1
    fi
    # Detached executables can retain a program header for the removed
    # interpreter section. Only show readelf's diagnostics when it fails.
    if ! debug_info=$(readelf --notes --sections --wide "$debug_file" 2>"$scratch/readelf.stderr"); then
        echo "ERROR: could not read detached symbols from $debug_file" >&2
        cat "$scratch/readelf.stderr" >&2
        exit 1
    fi
    if [[ $(awk '/Build ID:/ {print $NF}' <<< "$debug_info") != "$build_id" ]]; then
        echo "ERROR: build ID mismatch for $elf" >&2
        exit 1
    fi

    if grep -Eq '\.z?debug_[^[:space:]]+[[:space:]]' <<< "$elf_info" ||
        ! grep -Eq '\.z?debug_info[[:space:]]' <<< "$debug_info"; then
        echo "ERROR: expected detached DWARF for $elf" >&2
        exit 1
    fi

    debug_link=$(readelf --string-dump=.gnu_debuglink "$elf")
    if ! awk -v file="${debug_file##*/}" '$NF == file {found = 1} END {exit !found}' <<< "$debug_link"; then
        echo "ERROR: invalid debug link for $elf" >&2
        exit 1
    fi
    echo "Verified ${elf#"$runtime"/} and build ID $build_id"
done

# Use only the companion archive for GDB's separate debug-file lookup.
source_line=$(DEBUGINFOD_URLS='' gdb -nx -batch \
    -iex 'set auto-load off' -iex "set debug-file-directory $debug_dir" \
    -ex 'info line main' "$daemon")
if ! grep -Eq '^Line [0-9]+ of "[^"]*main\.cpp" starts at address' <<< "$source_line"; then
    echo "ERROR: GDB did not resolve proxysql main to a source line: $source_line" >&2
    exit 1
fi
echo "$source_line"
