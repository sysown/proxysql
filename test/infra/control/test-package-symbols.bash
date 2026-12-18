#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$scratch"

mkdir -p runtime/usr/bin runtime/usr/lib/proxysql runtime/DEBIAN symbols/DEBIAN
cat > main.c <<'EOF'
int main(void) { return 0; }
EOF
cat > plugin.c <<'EOF'
void *proxysql_plugin_descriptor_v1(void) { return 0; }
EOF
cc -g -O2 -Wl,--build-id main.c -o runtime/usr/bin/proxysql
cc -g -O2 -Wl,--build-id -shared -fPIC plugin.c -o runtime/usr/lib/proxysql/fixture.so
bash "$root/tools/split-debug-symbols.sh" symbols runtime/usr/bin/proxysql runtime/usr/lib/proxysql/fixture.so
arch=$(dpkg --print-architecture)
version=3.1.14
package="proxysql_${version}-debian12_${arch}.deb"
companion="proxysql-dbgsym_${version}-debian12_${arch}.deb"
for item in runtime symbols; do
    name=proxysql
    [[ "$item" == runtime ]] || name=proxysql-dbgsym
    cat > "$item/DEBIAN/control" <<EOF
Package: $name
Version: $version
Architecture: $arch
Maintainer: ProxySQL <info@proxysql.com>
Description: Symbol verification fixture
EOF
done
dpkg-deb --root-owner-group -Zxz --build runtime "$package"
dpkg-deb --root-owner-group -Zxz --build symbols "$companion"
(cd runtime/usr/bin && sha256sum proxysql) > "${package%.deb}.id-hash"
bash "$root/tools/verify-package-symbols.sh" "$package"

tarball="proxysql-${version}-linux-${arch}"
mkdir -p "$tarball/bin" "$tarball/lib/proxysql"
cp runtime/usr/bin/proxysql "$tarball/bin/proxysql.bin"
cp runtime/usr/lib/proxysql/fixture.so "$tarball/lib/proxysql/"
tar -czf "$tarball.tar.gz" "$tarball"
tar -cJf "$tarball-symbols.tar.xz" -C symbols usr
sha256sum "$tarball.tar.gz" > "$tarball.tar.gz.sha256"
sha256sum "$tarball-symbols.tar.xz" > "$tarball-symbols.tar.xz.sha256"
bash "$root/tools/verify-package-symbols.sh" "$tarball.tar.gz"

mv "$companion" "$companion.missing"
if bash "$root/tools/verify-package-symbols.sh" "$package"; then
    echo "Missing companion was accepted" >&2
    exit 1
fi
mv "$companion.missing" "$companion"
printf '%064d  proxysql\n' 0 > "${package%.deb}.id-hash"
if bash "$root/tools/verify-package-symbols.sh" "$package"; then
    echo "Incorrect producer executable checksum was accepted" >&2
    exit 1
fi
(cd runtime/usr/bin && sha256sum proxysql) > "${package%.deb}.id-hash"
printf '%064d  %s\n' 0 "$tarball-symbols.tar.xz" > "$tarball-symbols.tar.xz.sha256"
if bash "$root/tools/verify-package-symbols.sh" "$tarball.tar.gz"; then
    echo "Incorrect symbol checksum was accepted" >&2
    exit 1
fi
daemon_id=$(readelf --notes runtime/usr/bin/proxysql | awk '/Build ID:/ {print $NF}')
plugin_id=$(readelf --notes runtime/usr/lib/proxysql/fixture.so | awk '/Build ID:/ {print $NF}')
cp "symbols/usr/lib/debug/.build-id/${plugin_id:0:2}/${plugin_id:2}.debug" \
    "symbols/usr/lib/debug/.build-id/${daemon_id:0:2}/${daemon_id:2}.debug"
dpkg-deb --root-owner-group -Zxz --build symbols "$companion"
if bash "$root/tools/verify-package-symbols.sh" "$package"; then
    echo "Mismatched ELF build ID was accepted" >&2
    exit 1
fi
echo 'Native DEB and tarball symbol verification: PASS'
