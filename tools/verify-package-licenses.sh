#!/usr/bin/env bash
# Verify the actual packaged license documents against the staged files.
set -euo pipefail

if [[ $# != 3 ]]; then
    echo "Usage: $0 PACKAGE ARCHIVE_DIRECTORY STAGED_DIRECTORY" >&2
    exit 1
fi
package=$1
directory=$2
staged=$3

for name in LICENSE THIRD_PARTY_NOTICES SOURCE; do
    [[ -s "$staged/$name" ]]
    path="$directory/$name"
    case "$package" in
        *.deb) dpkg-deb --fsys-tarfile "$package" | tar -xOf - "./$path" ;;
        *.rpm) rpm2cpio "$package" | cpio -i --quiet --to-stdout "./$path" ;;
        *.tar.gz|*.tar.xz) tar -xOf "$package" "$path" ;;
        *) echo "Unsupported package: $package" >&2; exit 1 ;;
    esac | cmp - "$staged/$name"
done
echo "License documents verified in $(basename "$package")"
