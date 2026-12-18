#!/usr/bin/env bash
# The hosted Linux runners may lack the tools needed to inspect RPM contents.
set -euo pipefail
package=$1
missing=()
command -v gdb >/dev/null || missing+=(gdb)
if [[ "$package" == *.rpm ]]; then
    command -v rpm >/dev/null || missing+=(rpm)
    command -v rpm2cpio >/dev/null || missing+=(rpm2cpio)
    command -v cpio >/dev/null || missing+=(cpio)
fi
if (( ${#missing[@]} )); then
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends "${missing[@]}"
fi
exec bash "$(dirname "$0")/verify-package-symbols.sh" "$package"
