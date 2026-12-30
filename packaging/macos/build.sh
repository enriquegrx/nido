#!/usr/bin/env bash
# Build NIDO ++.app and its .dmg into dist/, on macOS, from an already built nido binary
# (universal, so it runs on Apple Silicon and Intel):
#
#   packaging/macos/build.sh path/to/nido
#
# The app is signed ad hoc, not by a developer: macOS asks for confirmation the first time.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/packaging/macos"
BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$ROOT"

VERSION=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
SHORT_VERSION=${VERSION%%-*}

APP="dist/NIDO ++.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
install -m 0755 "$BIN" "$APP/Contents/MacOS/nido"
install -m 0755 "$HERE/launch" "$APP/Contents/MacOS/launch"
install -m 0644 "$HERE/Nido.icns" "$APP/Contents/Resources/Nido.icns"
install -m 0644 "$HERE/../../LICENSE" "$HERE/../../THIRD-PARTY-LICENSES.txt" "$APP/Contents/Resources/"
sed -e "s/@VERSION@/$VERSION/" -e "s/@SHORT_VERSION@/$SHORT_VERSION/" "$HERE/Info.plist" > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" >/dev/null
codesign --force --sign - "$APP/Contents/MacOS/nido"
codesign --force --sign - "$APP"

# The disk image: the app next to a link to Applications, to drag it there.
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
OUT="dist/nidoplusplus-$VERSION.dmg"
hdiutil create -quiet -volname "NIDO ++" -srcfolder "$STAGE" -ov -format UDZO "$OUT"
echo "$OUT"
