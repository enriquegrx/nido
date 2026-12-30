#!/usr/bin/env bash
# Build the arm64 update channel locally. This command never pushes to GitHub.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${KEY:?Specify a private Ed25519 PEM file outside the repository}"
: "${OUT:?Specify an absolute staging directory outside the repository}"
test "$(uname -m)" = arm64
test -f "$KEY"
test ! -L "$KEY"
test "$(stat -f %u "$KEY")" = "$(id -u)"
test "$(stat -f %Lp "$KEY")" = 600
[[ "$KEY" = /* && "$OUT" = /* ]]
python3 - "$KEY" "$OUT" <<'PY'
from pathlib import Path
import sys
key, out = (Path(arg).resolve() for arg in sys.argv[1:])
if any(Path.cwd() in p.parents or p == Path.cwd() for p in (key,out)) or out in key.parents:
    raise SystemExit("Keep the key, repository and staging directory separate.")
PY
export OPENSSL="${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}"
NIDOPLUSPLUS_UPDATE_PUBLIC_KEY=$("$OPENSSL" pkey -in "$KEY" -pubout -outform DER | tail -c 32 | xxd -p -c 64)
test "${#NIDOPLUSPLUS_UPDATE_PUBLIC_KEY}" = 64
export NIDOPLUSPLUS_UPDATE_PUBLIC_KEY
export NIDOPLUSPLUS_UPDATE_FEED="https://raw.githubusercontent.com/enriquegrx/nido/updates-macos-arm64"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/home/builder"
cargo build --locked --release --bin neutrino
mkdir -p app/binaries
cp target/release/neutrino app/binaries/nido-aarch64-apple-darwin
(cd app && npx --yes @tauri-apps/cli@2.12.6 build --ci --bundles app -- --locked)
app="app/target/release/bundle/macos/NIDO ++.app"
codesign --verify --deep --strict "$app"
version=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
tmp=$(mktemp -d)
trap 'rm -f "$tmp/update.zip"; rmdir "$tmp"' EXIT
ditto -c -k --keepParent "$app" "$tmp/update.zip"
test "$(stat -f %z "$tmp/update.zip")" -lt 104857600
python3 scripts/nido-update.py publish --key "$KEY" --version "$version" --archive "$tmp/update.zip" --out "$OUT"
python3 scripts/nido-update.py verify --public-key "$NIDOPLUSPLUS_UPDATE_PUBLIC_KEY" --dir "$OUT"
