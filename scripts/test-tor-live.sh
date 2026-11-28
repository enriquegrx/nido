#!/usr/bin/env bash
# Exercise Nido's embedded Arti over the public Tor network, with a fresh and a reused cache.
# Requires curl, lsof and python3. The public checks need Internet access.
set -euo pipefail

binary=${NEUTRINO_BIN:-target/debug/neutrino}
[[ -x "$binary" ]] || { echo "Nido executable missing: $binary" >&2; exit 1; }
umask 077
work=$(mktemp -d)
pid=
cleanup() {
  if [[ -n "$pid" ]]; then
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
rpc_password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
printf 'user = "nido:%s"\n' "$rpc_password" > "$work/rpc.curl"

rpc() {
  curl -q -fsS --noproxy '*' --max-time 5 --config "$work/rpc.curl" \
    -H 'Content-Type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[]}" \
    "http://127.0.0.1:$rpc_port/"
}

for start in fresh reopened; do
  if [[ "$start" == reopened && ! -s "$work/nido/arti/cache/dir.sqlite3" ]]; then
    echo "Tor did not persist its directory cache" >&2
    exit 1
  fi
  rpc_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
  NIDO_RPC_PASSWORD="$rpc_password" "$binary" --no-browser --tor --network regtest --peers 127.0.0.1 \
    --data-dir "$work/nido" --listen-port "$rpc_port" >"$work/service.log" 2>&1 &
  pid=$!
  state=starting
  deadline=$((SECONDS + 240))
  while (( SECONDS < deadline )); do
    kill -0 "$pid" 2>/dev/null || { echo "Nido exited during $start bootstrap" >&2; exit 1; }
    if info=$(rpc getappinfo 2>/dev/null); then
      state=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["tor"]["state"])' <<< "$info")
      [[ "$state" == ready ]] && break
      [[ "$state" != failed ]] || { echo "Tor bootstrap failed ($start)" >&2; exit 1; }
    fi
    sleep 2
  done
  [[ "$state" == ready ]] || { echo "Timed out waiting for Tor ($start)" >&2; exit 1; }
  echo "Tor bootstrap ready ($start)"

  # This isolated service listens on loopback for RPC and the embedded SOCKS proxy.
  proxy=$(lsof -nP -a -p "$pid" -iTCP -sTCP:LISTEN -Fn |
    awk -v rpc="127.0.0.1:$rpc_port" '/^n127\.0\.0\.1:/ {addr=substr($0,2); if(addr!=rpc) print addr}')
  [[ "$proxy" =~ ^127\.0\.0\.1:[0-9]+$ ]] || { echo "Cannot identify Nido's SOCKS listener" >&2; exit 1; }
  tor_curl=(curl -q -fsS --noproxy '' --socks5-hostname "$proxy" --max-time 90 --retry 1)
  "${tor_curl[@]}" https://check.torproject.org/api/ip |
    python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("IsTor") is True else 1)'
  onion=http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/
  http_status=$("${tor_curl[@]}" -o /dev/null -w '%{http_code}' "$onion")
  [[ "$http_status" =~ ^(200|301|302|307|308)$ ]] || { echo "Unexpected onion HTTP $http_status" >&2; exit 1; }
  rpc stop >/dev/null
  deadline=$((SECONDS + 15))
  while kill -0 "$pid" 2>/dev/null; do
    (( SECONDS < deadline )) || { echo "Nido did not stop ($start)" >&2; exit 1; }
    sleep 1
  done
  wait "$pid"
  pid=
  echo "PASS $start Tor bootstrap, HTTPS IsTor=true, Tor Project onion HTTP $http_status"
done
