#!/usr/bin/env bash
# Regenerate THIRD-PARTY-LICENSES.txt: the license notices of every crate built into Nido
# (the nido binary and the desktop app). Run it after changing dependencies and commit the
# result; the builds only copy the file, so they do not need cargo-about.
# Needs: cargo install --locked cargo-about --features cli
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CFG="$ROOT/tools/licencias"
OUT="$ROOT/THIRD-PARTY-LICENSES.txt"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
for part in nido:Cargo.toml app:app/Cargo.toml; do
  name=${part%%:*}; manifest=$ROOT/${part#*:}
  cargo about generate --frozen --fail -c "$CFG/about.toml" -m "$manifest" -o "$TMP/$name.txt" "$CFG/about.hbs"
done
{
  echo "Nido includes third-party software. Their licenses and notices follow."
  echo "Nido itself is MIT licensed: see LICENSE."
  cat "$CFG/geoip-data.txt"
  echo
  cat "$CFG/circle-flags.txt"
  echo
  echo "================================================================================"
  echo "nido (the RPC server)"
  echo "================================================================================"
  cat "$TMP/nido.txt"
  echo
  echo "================================================================================"
  echo "Nido Desktop (the app around it)"
  echo "================================================================================"
  cat "$TMP/app.txt"
} | sed -e 's/&quot;/"/g' -e "s/&#x27;/'/g" -e 's/&lt;/</g' -e 's/&gt;/>/g' -e 's/&#x3D;/=/g' -e 's/&#x60;/`/g' -e 's/&amp;/\&/g' > "$OUT"
echo "$OUT: $(wc -l < "$OUT") lines"
