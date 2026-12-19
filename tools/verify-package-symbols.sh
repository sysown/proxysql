#!/bin/bash
# Verify the native symbol package or archive paired with a runtime artifact.
set -euo pipefail
export LC_ALL=C

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 RUNTIME_PACKAGE_OR_TARBALL" >&2
    exit 1
fi

package=$(realpath "$1")
tools_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
archive=$(bash "$tools_dir/package-artifacts.sh" --symbols "$package")
for artifact in "$package" "$archive"; do
    if [[ ! -s "$artifact" ]]; then
        echo "ERROR: missing or empty artifact $artifact" >&2
        exit 1
    fi
done

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/runtime" "$scratch/symbols"
runtime="$scratch/runtime"
debug_dir="$scratch/symbols/usr/lib/debug"
plugin_dir="$runtime/usr/lib/proxysql"
daemon="$runtime/usr/bin/proxysql"
case "$package" in
    *.deb)
        dpkg-deb --extract "$package" "$runtime"
        dpkg-deb --extract "$archive" "$scratch/symbols"
        test "$(dpkg-deb -f "$package" Version Architecture)" = "$(dpkg-deb -f "$archive" Version Architecture)"
        [[ $(dpkg-deb -f "$archive" Package) == proxysql-dbgsym* ]]
        ;;
    *.rpm)
        (cd "$runtime" && rpm2cpio "$package" | cpio -idm --quiet)
        (cd "$scratch/symbols" && rpm2cpio "$archive" | cpio -idm --quiet)
        test "$(rpm -qp --qf '%{VERSION}-%{RELEASE} %{ARCH}' "$package")" = "$(rpm -qp --qf '%{VERSION}-%{RELEASE} %{ARCH}' "$archive")"
        [[ $(rpm -qp --qf '%{NAME}' "$archive") == proxysql-debuginfo* ]]
        ;;
    *.tar.gz)
        (cd "$(dirname "$package")" && sha256sum --check --strict "${package}.sha256" "${archive}.sha256")
        tar -xzf "$package" -C "$runtime"
        tar -xJf "$archive" -C "$scratch/symbols"
        runtime="$runtime/$(basename "$package" .tar.gz)"
        daemon="$runtime/bin/proxysql.bin"
        plugin_dir="$runtime/lib/proxysql"
        ;;
    *) echo "Unsupported runtime artifact: $package" >&2; exit 1 ;;
esac

if [[ "$package" != *.tar.gz ]]; then
    (cd "$runtime/usr/bin" && sha256sum --check --strict "${package%.*}.id-hash")
fi

shopt -s nullglob
case "${package##*/}" in
    proxysql_4.*|proxysql-4.*)
        for plugin in ProxySQL_MySQLX_Plugin.so ProxySQL_GenAI_Plugin.so proxysql_tcp_proxy.so; do
            if [[ ! -s "$plugin_dir/$plugin" ]]; then echo "ERROR: missing packaged plugin $plugin" >&2; exit 1; fi
        done
        ;;
esac
runtime_elfs=("$daemon" "$plugin_dir/"*.so)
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
    if [[ "$elf" == "$daemon" ]]; then symbol=main; else symbol=proxysql_plugin_descriptor_v1; fi
    source_line=$(DEBUGINFOD_URLS='' gdb -nx -batch \
        -iex 'set auto-load off' -iex "set debug-file-directory $debug_dir" \
        -ex "info line $symbol" "$elf")
    if ! grep -Eq '^Line [0-9]+ of "[^"]+" starts at address' <<< "$source_line"; then
        echo "ERROR: GDB did not resolve $symbol in $elf: $source_line" >&2
        exit 1
    fi
    echo "Verified ${elf#"$runtime"/} and build ID $build_id"
    echo "$source_line"
done
