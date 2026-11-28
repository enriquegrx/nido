#!/usr/bin/env bash
#
# Builds Nido.app and its .dmg on a Mac, as the macOS job of .github/workflows/app.yml does:
# nido for both architectures, joined into a universal sidecar, then the Tauri bundle.
# Needs rustup, Node.js (npx) and the Xcode command line tools. The .dmg is unsigned.
#
#   scripts/build-macos-dmg.sh
#
# Output: app/target/universal-apple-darwin/release/bundle/dmg/*.dmg
set -euo pipefail
cd "$(dirname "$0")/.."
TAURI_CLI="@tauri-apps/cli@2.12.6"
# Rust embeds the source paths of every crate (panic messages): without this the binaries
# carry the builder's home folder, and with it their macOS user name.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/home/builder --remap-path-prefix=$PWD=/src"

rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --locked --target aarch64-apple-darwin
cargo build --release --locked --target x86_64-apple-darwin
mkdir -p app/binaries
# The universal build compiles each architecture apart, and each looks for its own.
for arch in aarch64 x86_64; do
  cp "target/$arch-apple-darwin/release/neutrino" "app/binaries/nido-$arch-apple-darwin"
done
lipo -create -output app/binaries/nido-universal-apple-darwin \
  target/aarch64-apple-darwin/release/neutrino \
  target/x86_64-apple-darwin/release/neutrino
(cd app && npx --yes "$TAURI_CLI" build --ci --target universal-apple-darwin --bundles app,dmg -- --locked)
ls -la app/target/universal-apple-darwin/release/bundle/dmg/
