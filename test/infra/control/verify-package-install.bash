#!/bin/bash
# verify-package-install.bash
#
# Install a just-built ProxySQL package on a clean Docker image of the target
# distro and run smoke tests.  Catches:
#  - Missing runtime dependencies (the binary or plugins can't load)
#  - File conflicts / incorrect paths
#  - Binary startup failures
#  - Missing plugin .so files (belt-and-braces beyond the entrypoint check)
#
# Usage:
#   verify-package-install.bash <path-to-package>
#
# The distro is extracted from the package filename (e.g.
# "proxysql_2.6.0-ubuntu24_arm64.deb" => ubuntu24 => ubuntu:24.04).
#
# The script auto-detects whether the package contains plugins (mysqlx, genai)
# by inspecting the package metadata, and adjusts the verification accordingly.

set -euo pipefail

PKG_PATH="${1:-}"
if [[ -z "$PKG_PATH" || ! -f "$PKG_PATH" ]]; then
    echo "Usage: $0 <package-file>" >&2
    exit 1
fi
PKG_PATH="$(realpath "$PKG_PATH")"
PKG_FILE="$(basename "$PKG_PATH")"
TOOLS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../tools" && pwd)

# ---- Detect package type and extract distro ----
if [[ "$PKG_FILE" == *.deb ]]; then
    PKG_TYPE=deb
elif [[ "$PKG_FILE" == *.rpm ]]; then
    PKG_TYPE=rpm
else
    echo "ERROR: unknown package type (not .deb or .rpm): $PKG_FILE" >&2
    exit 1
fi

# Extract distro from filename after removing the extension, architecture,
# and optional compiler suffix.
# DEB: proxysql_<vers>-<distro>[-clang]_<arch>.deb  => ubuntu24
# RPM: proxysql-<vers>-1-<distro>[-clang].<arch>.rpm => centos9
PKG_STEM="${PKG_FILE%.deb}"
PKG_STEM="${PKG_STEM%.rpm}"
PKG_STEM="${PKG_STEM%_amd64}"
PKG_STEM="${PKG_STEM%_arm64}"
PKG_STEM="${PKG_STEM%.x86_64}"
PKG_STEM="${PKG_STEM%.aarch64}"
PKG_STEM="${PKG_STEM%-clang}"
DISTRO="${PKG_STEM##*-}"
if [[ -z "$DISTRO" ]]; then
    echo "ERROR: could not extract distro from filename: $PKG_FILE" >&2
    echo "  Expected: proxysql_<vers>-<distro>[-clang]_<arch>.deb or proxysql-<vers>-1-<distro>[-clang].<arch>.rpm" >&2
    exit 1
fi

# Release packages have a companion built from the same staged ELF files.
SYMBOL_PKG=$(bash "$TOOLS_DIR/package-artifacts.sh" --symbols "$PKG_PATH")
HAS_SYMBOLS=false
if [[ "${PROXYSQL_PACKAGE_SYMBOLS:-0}" == 1 || -f "$SYMBOL_PKG" ]]; then
    if [[ ! -s "$SYMBOL_PKG" ]]; then
        echo "ERROR: missing or empty symbol package $SYMBOL_PKG" >&2
        exit 1
    fi
    HAS_SYMBOLS=true
fi

# ---- Detect whether this package ships plugins ----
# Check the package metadata for .so files under /usr/lib/proxysql/.
# Check the listing command's result before looking for plugins.
if [[ "$PKG_TYPE" == deb ]]; then
    listing=$(dpkg -c "$PKG_PATH")
else
    listing=$(rpm -qpl "$PKG_PATH")
fi
HAS_PLUGINS=false
if grep -q '/usr/lib/proxysql/.*\.so' <<< "$listing"; then
    HAS_PLUGINS=true
fi

# ---- Map distro name to a clean Docker image ----
# A case table also works with macOS's /bin/bash 3.2 (no associative arrays).
case "$DISTRO" in
    ubuntu22) IMAGE="ubuntu:22.04" ;;
    ubuntu24) IMAGE="ubuntu:24.04" ;;
    ubuntu26) IMAGE="ubuntu:26.04" ;;
    debian12) IMAGE="debian:bookworm-slim" ;;
    debian13) IMAGE="debian:trixie-slim" ;;
    centos9) IMAGE="quay.io/centos/centos:stream9" ;;
    centos10) IMAGE="quay.io/centos/centos:stream10" ;;
    almalinux8) IMAGE="almalinux:8" ;;
    almalinux9) IMAGE="almalinux:9" ;;
    almalinux10) IMAGE="almalinux:10" ;;
    fedora42) IMAGE="fedora:42" ;;
    fedora43) IMAGE="fedora:43" ;;
    fedora44) IMAGE="fedora:44" ;;
    opensuse16) IMAGE="opensuse/leap:16.0" ;;
    *) IMAGE="" ;;
esac
if [[ -z "$IMAGE" ]]; then
    echo "ERROR: unknown distro '$DISTRO' — add it to the image mapping in $0" >&2
    exit 1
fi

echo "==> Verifying package: $PKG_FILE"
echo "==> Distro: $DISTRO  =>  Image: $IMAGE"
echo "==> Plugins detected: $HAS_PLUGINS"
echo ""

# ---- Pull the clean distro image ----
echo "==> Pulling $IMAGE ..."
if ! docker pull "$IMAGE" >/dev/null 2>&1; then
    echo "ERROR: could not pull $IMAGE" >&2
    exit 1
fi
echo ""

# ---- Prepare the test script that runs inside the container ----
# read avoids Bash 3.2's command-substitution/heredoc parser limitations.
IFS= read -r -d '' TEST_SCRIPT << 'SCRIPT_BODY' || true
#!/bin/bash
set -euo pipefail
PKG_TYPE="$1"
HAS_PLUGINS="$2"
HAS_SYMBOLS="$3"
install_args=("/tmp/pkg.$PKG_TYPE")
if [[ "$HAS_SYMBOLS" == true ]]; then
    install_args+=("/tmp/symbols.$PKG_TYPE" gdb)
fi

# Portable ELF check — minimal base images (debian-slim, etc.) may not ship
# `file` or `which`, so validate the ELF magic bytes (7f 45 4c 46) directly.
is_elf() { [ "$(head -c4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "7f454c46" ]; }

echo "==> Installing package: /tmp/pkg.$PKG_TYPE"
case "$PKG_TYPE" in
    deb)
        apt-get -o Acquire::http::No-Cache=true -o APT::Update::Error-Mode=any update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${install_args[@]}" 2>&1
        ;;
    rpm)
        if command -v dnf &>/dev/null; then
            dnf install -y -q "${install_args[@]}" 2>&1
        elif command -v yum &>/dev/null; then
            yum install -y -q "${install_args[@]}" 2>&1
        elif command -v zypper &>/dev/null; then
            # Release-build RPMs are intentionally unsigned until the
            # release-kraken signing step.  Keep dependency resolution and
            # installation strict while deferring only the signature gate.
            zypper --non-interactive --no-gpg-checks install -y "${install_args[@]}" 2>&1
        else
            echo "ERROR: no supported package manager (dnf/yum/zypper)" >&2
            exit 1
        fi
        ;;
esac
echo ""

echo "==> Binary smoke test (proxysql --version)"
proxysql --version 2>&1 | head -5
echo ""

echo "==> Plugin .so presence check"
ALL_OK=0
if [[ "$HAS_PLUGINS" == "true" ]]; then
    for plugin in ProxySQL_MySQLX_Plugin.so ProxySQL_GenAI_Plugin.so; do
        path="/usr/lib/proxysql/${plugin}"
        if [[ -f "$path" ]]; then
            echo "  OK   ${plugin} (exists)"
            if is_elf "$path"; then
                echo "  OK   ${plugin} (valid ELF)"
            else
                echo "  FAIL ${plugin} (not a valid ELF file)" >&2
                ALL_OK=1
            fi
        else
            echo "  FAIL ${plugin} (not found at ${path})" >&2
            ALL_OK=1
        fi
    done
else
    echo "  SKIP  (no plugins in this package)"
fi

# Binary sanity check
if is_elf "$(command -v proxysql)"; then
    echo "  OK   proxysql binary (valid ELF)"
else
    echo "  FAIL proxysql binary (not a valid ELF file)" >&2
    ALL_OK=1
fi

if [[ "$ALL_OK" != "0" ]]; then
    echo "" >&2
    echo "==> Package verification FAILED" >&2
    exit 1
fi
echo ""
if [[ "$HAS_SYMBOLS" == true ]]; then
    echo "==> Verifying installed debug symbols"
    shopt -s nullglob
    for elf in /usr/bin/proxysql /usr/lib/proxysql/*.so; do
        symbol=proxysql_plugin_descriptor_v1
        if [[ "$elf" == /usr/bin/proxysql ]]; then symbol=main; fi
        source_line=$(DEBUGINFOD_URLS='' gdb -nx -batch -iex 'set auto-load off' \
            -iex 'set debug-file-directory /usr/lib/debug' -ex "info line $symbol" "$elf")
        if ! grep -Eq '^Line [0-9]+ of "[^"]+" starts at address' <<< "$source_line"; then
            echo "ERROR: installed symbols did not resolve $symbol in $elf: $source_line" >&2
            exit 1
        fi
        echo "$source_line"
    done
fi
echo "==> Package verification PASSED"
SCRIPT_BODY

# ---- Run verification in clean distro container ----
CID="proxysql-verify-$$"
cleanup() {
    docker kill "$CID" >/dev/null 2>&1 || true
    docker rm "$CID" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Starting clean container from $IMAGE ..."
# Allow slow installs while bounding the lifetime if the EXIT trap cannot run.
if ! docker run --rm -d --name "$CID" "$IMAGE" sleep 3600 >/dev/null 2>&1; then
    echo "ERROR: could not start container from $IMAGE" >&2
    exit 1
fi

# Copy package into container
docker cp "$PKG_PATH" "$CID:/tmp/pkg.$PKG_TYPE"
if [[ "$HAS_SYMBOLS" == true ]]; then
    docker cp "$SYMBOL_PKG" "$CID:/tmp/symbols.$PKG_TYPE"
fi

# Run the test script inside the container
if docker exec -i "$CID" bash -s "$PKG_TYPE" "$HAS_PLUGINS" "$HAS_SYMBOLS" <<< "$TEST_SCRIPT"; then
    echo ""
    echo "==> Package verification PASSED for $PKG_FILE"
    exit 0
else
    EXIT_CODE=$?
    echo ""
    echo "==> Package verification FAILED for $PKG_FILE (exit code $EXIT_CODE)" >&2
    exit $EXIT_CODE
fi
