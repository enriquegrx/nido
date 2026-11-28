#!/usr/bin/env bash
#
# Scenario "send without an engine": Nido runs, but no wallet was imported, so no engine (no
# Kyoto node) is talking to peers. A signed tx sent with sendrawtransaction must fail with
# Core's -9 (not connected) instead of returning a txid for a tx that was never broadcast.
# Exit 0 = pass, non-zero = fail.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"; TDIR="$ROOT/test-regtest"; SRV_PORT=18560
RPC_USER=test RPC_PASS=test

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -s --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }
SRV_PID=""; cleanup(){ [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; BCLI stop >/dev/null 2>&1; sleep 1; }
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }

echo "### 1. regtest y una tx firmada sin emitir"
rm -rf "$TDIR"; mkdir -p "$TDIR"
cat > "$TDIR/bitcoin.conf" <<CONF
regtest=1
server=1
blockfilterindex=1
peerblockfilters=1
fallbackfee=0.0001
[regtest]
bind=127.0.0.1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcport=18443
rpcuser=$RPC_USER
rpcpassword=$RPC_PASS
CONF
"$BD" -datadir="$TDIR" -daemon >/dev/null 2>&1
for i in $(seq 1 30); do BCLI getblockchaininfo >/dev/null 2>&1 && break; sleep 1; done
BCLI -named createwallet wallet_name=miner descriptors=true >/dev/null 2>&1
MADDR=$(BCLI -rpcwallet=miner getnewaddress); BCLI generatetoaddress 101 "$MADDR" >/dev/null
DEST=$(BCLI -rpcwallet=miner getnewaddress)
read -r HEX TXID < <(BCLI -rpcwallet=miner -named send outputs="{\"$DEST\":0.1}" add_to_wallet=false \
  | python3 -I -c "import sys,json;d=json.load(sys.stdin);print(d['hex'], d.get('txid',''))")
[ -n "$HEX" ] || fail "bitcoind no creó la tx firmada"

echo "### 2. Nido arrancado sin importar ninguna wallet"
"$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 > "$TDIR/neutrino.log" 2>&1 & SRV_PID=$!
for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done
SRV / '{"id":1,"method":"getblockchaininfo","params":[]}' | grep -q '"result"' || fail "Nido no responde sin wallet"

echo "### 3. sendrawtransaction sin motor"
R=$(SRV / "{\"id\":1,\"method\":\"sendrawtransaction\",\"params\":[\"$HEX\"]}")
CODE=$(echo "$R" | python3 -I -c "import sys,json;e=json.load(sys.stdin).get('error') or {};print(e.get('code',''))")
[ "$CODE" = "-9" ] || fail "esperaba el error -9 (no conectado), Nido respondió: $R"
BCLI getmempoolentry "$TXID" >/dev/null 2>&1 && fail "la tx llegó al mempool sin motor"
R=$(SRV / '{"id":1,"method":"sendrawtransaction","params":["zz"]}')
CODE=$(echo "$R" | python3 -I -c "import sys,json;e=json.load(sys.stdin).get('error') or {};print(e.get('code',''))")
[ "$CODE" = "-22" ] || fail "esperaba -22 con hex inválido, Nido respondió: $R"

echo
echo "PASS envío sin motor: error -9, la tx no salió a la red, hex inválido da -22"
exit 0
