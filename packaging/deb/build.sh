#!/usr/bin/env bash
# Build the nido .deb for this machine's architecture into dist/.
#
#   packaging/deb/build.sh
#
# The version comes from Cargo.toml; a prerelease such as 0.0.1-alpha becomes 0.0.1~alpha,
# which Debian sorts before 0.0.1.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/packaging/deb"
cd "$ROOT"

VERSION=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
DEB_VERSION=${VERSION/-/\~}
ARCH=$(dpkg --print-architecture)

cargo build --release --locked

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/nido"
install -D -m 0755 target/release/neutrino "$PKG/usr/bin/nido"
install -D -m 0644 "$HERE/nido.service" "$PKG/lib/systemd/system/nido.service"
install -D -m 0644 "$HERE/nido.default" "$PKG/etc/default/nido"
install -D -m 0644 LICENSE "$PKG/usr/share/doc/nido/copyright"
install -D -m 0644 THIRD-PARTY-LICENSES.txt "$PKG/usr/share/doc/nido/THIRD-PARTY-LICENSES.txt"
install -d "$PKG/DEBIAN"
for script in postinst prerm postrm; do
    install -m 0755 "$HERE/$script" "$PKG/DEBIAN/$script"
done
echo /etc/default/nido > "$PKG/DEBIAN/conffiles"
# The newest glibc symbol the binary uses is the oldest glibc it runs on.
GLIBC=$(objdump -T "$PKG/usr/bin/nido" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/GLIBC_//' | sort -V | tail -1)
cat > "$PKG/DEBIAN/control" <<EOF
Package: nido
Version: $DEB_VERSION
Architecture: $ARCH
Maintainer: Nido <noreply@semillabitcoin.com>
Depends: libc6 (>= $GLIBC), adduser, systemd
Section: net
Priority: optional
Installed-Size: $(du -sk "$PKG" | cut -f1)
Description: Bitcoin Core RPC for Sparrow over compact block filters
 Nido lets Sparrow Wallet sync as if it were connected to Bitcoin Core, using
 BIP157/158 compact block filters from the peer-to-peer network instead of a
 full node. It runs as the nido service, with a web interface on its RPC port.
EOF

mkdir -p dist
OUT="dist/nido_${DEB_VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG" "$OUT" >/dev/null
echo "$OUT"
