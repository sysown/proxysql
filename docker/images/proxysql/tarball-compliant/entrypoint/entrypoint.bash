#!/bin/bash
set -eu

# CURVER, MAKE, MAKEOPT, PROXYSQL31/PROXYSQL40 are passed in from the outer
# `make` via the docker-compose `_build` environment passthrough. CURVER
# already reflects the tier (v3.0: 3.0.x, PROXYSQL31 -> 3.1.x, PROXYSQL40
# -> 4.0.x), so the three tier tarballs get distinct, self-describing names.
ARCH=$(uname -m)
REL_ARCH=$(echo "${ARCH}" | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
DIR_NAME="proxysql-${CURVER}-linux-${REL_ARCH}"
TARBALL_FILE="proxysql-${CURVER}-linux-${REL_ARCH}.tar.gz"
SYMBOL_FILE="proxysql-${CURVER}-linux-${REL_ARCH}-symbols.tar.xz"

echo "==> Build environment (tier-relevant):"
env | grep -E '^(CURVER|PROXYSQL(31|40|FFTO|TSDB|_BUILD_TYPE)|MAKE|MAKEOPT)=' || true

echo "==> Cleaning staging directories"
rm -rf "/opt/proxysql/binaries/${TARBALL_FILE}" "/opt/proxysql/binaries/${TARBALL_FILE}.sha256" \
    "/opt/proxysql/binaries/${SYMBOL_FILE}" "/opt/proxysql/binaries/${SYMBOL_FILE}.sha256" "/opt/proxysql/pkgroot" || true

echo "==> Building ProxySQL"
cd /opt/proxysql
git config --system --add safe.directory '/opt/proxysql'
echo "==> ProxySQL '$(git describe --long --abbrev=7 --tags)'  (tier CURVER=${CURVER})"
export SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)"

# Pass the chassis tier flag explicitly on the make command line (matches
# the deb/rpm entrypoints and is override-safe). CURVER above is computed
# by the outer make with the same flag, so the artifact name stays in sync.
EXTRA=""
[[ "${PROXYSQL40:-}" == "1" ]] && EXTRA="${EXTRA} PROXYSQL40=1"
[[ "${PROXYSQL31:-}" == "1" ]] && EXTRA="${EXTRA} PROXYSQL31=1"

deps_target="build_deps_clickhouse"
build_target="clickhouse"

${MAKE} ${MAKEOPT} ${EXTRA} ${deps_target}
${MAKE} ${MAKEOPT} ${EXTRA} ${build_target}

echo "==> Staging Tarball Files"
mkdir -p "pkgroot/${DIR_NAME}/bin"
mkdir -p "pkgroot/${DIR_NAME}/lib"
mkdir -p "pkgroot/${DIR_NAME}/etc/logrotate.d"
mkdir -p "pkgroot/${DIR_NAME}/share/proxysql/tools"
mkdir -p "pkgroot/${DIR_NAME}/systemd/system"

cp src/proxysql "pkgroot/${DIR_NAME}/bin/proxysql.bin"
cat > "pkgroot/${DIR_NAME}/bin/proxysql" <<'EOF'
#!/bin/sh
set -eu

LAUNCHER=$(readlink -f -- "$0")
BIN_DIR=$(CDPATH= cd -- "$(dirname -- "${LAUNCHER}")" && pwd)
export LD_LIBRARY_PATH="${BIN_DIR}/../lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
exec "${BIN_DIR}/proxysql.bin" "$@"
EOF
chmod 0755 "pkgroot/${DIR_NAME}/bin/proxysql"

cp etc/proxysql.cnf "pkgroot/${DIR_NAME}/etc/"
cp etc/logrotate.d/proxysql "pkgroot/${DIR_NAME}/etc/logrotate.d/"
cp tools/proxysql_galera_checker.sh tools/proxysql_galera_writer.pl "pkgroot/${DIR_NAME}/share/proxysql/tools/"
cp systemd/system/proxysql.service systemd/system/proxysql-initial.service "pkgroot/${DIR_NAME}/systemd/system/"
cp README.md "pkgroot/${DIR_NAME}/"
python3 tools/stage-package-licenses.py "pkgroot/${DIR_NAME}" --v40 "${PROXYSQL40:-0}" --clickhouse "${PROXYSQLCLICKHOUSE:-1}"

# v4.0 chassis: bundle the plugin .so artefacts. The proxysql binary is the
# loader; runtime features (mysqlx, genai/MCP) ship as separate .so files.
# Under PROXYSQL40=1 the Makefile builds them, so fail-fast if any is missing
# rather than ship an incomplete tarball.
if [[ "${PROXYSQL40:-}" == "1" ]]; then
    mkdir -p "pkgroot/${DIR_NAME}/lib/proxysql"
    for plugin in plugins/mysqlx/ProxySQL_MySQLX_Plugin.so plugins/genai/ProxySQL_GenAI_Plugin.so plugins/tcp_proxy/proxysql_tcp_proxy.so; do
        if [[ ! -f "${plugin}" ]]; then
            echo "ERROR: PROXYSQL40=1 build but '${plugin}' is missing" >&2
            exit 1
        fi
        cp "${plugin}" "pkgroot/${DIR_NAME}/lib/proxysql/"
    done
fi

echo "==> Compressing Tarball"
mkdir -p /opt/proxysql/binaries
if [[ "${PROXYSQL_PACKAGE_SYMBOLS:-1}" == 1 ]]; then
    shopt -s nullglob
    PACKAGE_ELFS=("pkgroot/${DIR_NAME}/bin/proxysql.bin" "pkgroot/${DIR_NAME}/lib/proxysql/"*.so)
    bash tools/split-debug-symbols.sh pkgroot/symbols "${PACKAGE_ELFS[@]}"
    mkdir -p pkgroot/symbols/usr/share/licenses/proxysql
    cp "pkgroot/${DIR_NAME}/"{LICENSE,THIRD_PARTY_NOTICES,SOURCE} pkgroot/symbols/usr/share/licenses/proxysql/
    tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
        -cJf "binaries/${SYMBOL_FILE}" -C pkgroot/symbols usr
fi
cd pkgroot
tar -czf "../binaries/${TARBALL_FILE}" "${DIR_NAME}"
bash ../tools/verify-package-licenses.sh "../binaries/${TARBALL_FILE}" "${DIR_NAME}" "${DIR_NAME}"
if [[ "${PROXYSQL_PACKAGE_SYMBOLS:-1}" == 1 ]]; then
    bash ../tools/verify-package-licenses.sh "../binaries/${SYMBOL_FILE}" usr/share/licenses/proxysql "${DIR_NAME}"
fi

# Generate SHA256 sum file
cd ../binaries
sha256sum "${TARBALL_FILE}" > "${TARBALL_FILE}.sha256"
if [[ "${PROXYSQL_PACKAGE_SYMBOLS:-1}" == 1 ]]; then
    sha256sum "${SYMBOL_FILE}" > "${SYMBOL_FILE}.sha256"
fi

# Clean up staging (the repo root is bind-mounted, so leftover root-owned
# pkgroot/ would pollute the host git working tree).
rm -rf /opt/proxysql/pkgroot || true

echo "==> Tarball build successfully completed: ${TARBALL_FILE}"
