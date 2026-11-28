#!/usr/bin/env bash
# Run the public upstream SSH test vectors against the sources shipped by Nido.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
version=0.6.7
name=ssh-key-fork-arti
checksum=433782176b73ea7907763dc314c4a17438a231864d4aa683ba47c07c1cf0a388
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive="$work/upstream.crate"
curl -fsSL --retry 2 "https://static.crates.io/crates/$name/$name-$version.crate" -o "$archive"
printf '%s  %s\n' "$checksum" "$archive" | shasum -a 256 -c -
mkdir "$work/crate"
cp -R "$root/vendor/$name/." "$work/crate/"
tar -xzf "$archive" -C "$work" "$name-$version/tests" "$name-$version/src/signature.rs"
cp -R "$work/$name-$version/tests/." "$work/crate/tests/"
# This upstream unit-test module contains private test vectors. Append only that
# module in the temporary copy to exercise the local signature implementation.
awk '/^#\[cfg\(test\)\]$/ {tests=1} tests {print} END {if (!tests) exit 1}' \
  "$work/$name-$version/src/signature.rs" >> "$work/crate/src/signature.rs"
cargo test --manifest-path "$work/crate/Cargo.toml" --all-features
