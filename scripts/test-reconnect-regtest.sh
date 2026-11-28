#!/usr/bin/env bash
#
# Scenario "reconnect another day": a wallet synced in run 1 comes back after Nido was stopped
# while blocks were mined, one of them paying the wallet.
#
# Run 1: recover the wallet from scratch and persist it.
# Offline: mine blocks, pay the wallet in one of them, mine more on top.
# Run 2 (same --data-dir) must:
#   - load the state from disk ("estado cargado de disco");
#   - download filters only from its checkpoint, not from the birthday
#     ("filtros desde la altura N" with N past the history of run 1);
#   - show the new tx with the right confirmations.
# Exit 0 = pass, non-zero = fail.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"; TDIR="$ROOT/test-regtest"; DATADIR="$TDIR/data"; SRV_PORT=18560
RPC_USER=test RPC_PASS=test
TPUB="tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G"
DESC_EXT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/0/*)"
DESC_INT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/1/*)"
OFFLINE_BEFORE=40; OFFLINE_AFTER=30

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -s --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }
SRV_PID=""; cleanup(){ [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; BCLI stop >/dev/null 2>&1; sleep 1; }
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }
cks(){ BCLI getdescriptorinfo "$1" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['checksum'])"; }
addr(){ BCLI deriveaddresses "$DESC_EXT#$CS" "[$1,$1]" | python3 -I -c "import sys,json;print(json.load(sys.stdin)[0])"; }
# Import the descriptors (as Sparrow does on every connection) and wait for $2 receive txs.
# Leaves N (txs), BTC (balance) and NEW_CONF (confirmations of the tx paying $3, if given).
import_and_wait(){ # $1 = max seconds, $2 = expected receive-tx count, $3 = address of the new tx
  SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
  SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$DESC_EXT\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$DESC_INT\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null
  for i in $(seq 1 "$1"); do
    read -r N BTC NEW_CONF < <(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try:
  ts=json.load(sys.stdin)['result']['transactions']
  rec=[t for t in ts if t['category']=='receive']
  new=[t.get('confirmations',0) for t in rec if t.get('address')=='${3:-}']
  print(len(rec), round(sum(t['amount'] for t in rec),8), new[0] if new else 0)
except: print('0 0 0')")
    [ "$N" -ge "$2" ] && break; sleep 1
  done
}
launch(){ "$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 --data-dir "$DATADIR" > "$1" 2>&1 & SRV_PID=$!
  for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done; }
first_filter(){ sed -n 's/.*filtros desde la altura \([0-9]*\).*/\1/p' "$1" | head -1; }

echo "### 1. regtest con filtros y dos pagos a la wallet"
rm -rf "$TDIR"; mkdir -p "$DATADIR"
cat > "$TDIR/bitcoin.conf" <<CONF
regtest=1
server=1
txindex=1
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
CS=$(cks "$DESC_EXT")
for i in 0 1; do
  BCLI -rpcwallet=miner sendtoaddress "$(addr $i)" 0.5 >/dev/null; BCLI generatetoaddress 6 "$MADDR" >/dev/null
done
H1=$(BCLI getblockcount)

echo "### 2. RUN 1: recuperar de cero y persistir (tip $H1)"
launch "$TDIR/neutrino1.log"
import_and_wait 40 2
[ "$N" -ge 2 ] || fail "run 1 no sincronizó ($N txs)"
echo "  run 1: $N txs, balance=$BTC, filtros desde $(first_filter "$TDIR/neutrino1.log")"
kill "$SRV_PID" 2>/dev/null; SRV_PID=""; sleep 2

echo "### 3. Nido parado: $OFFLINE_BEFORE bloques, un pago a la wallet, $OFFLINE_AFTER bloques más"
BCLI generatetoaddress "$OFFLINE_BEFORE" "$MADDR" >/dev/null
NEW_ADDR=$(addr 2)
BCLI -rpcwallet=miner sendtoaddress "$NEW_ADDR" 0.25 >/dev/null; BCLI generatetoaddress 1 "$MADDR" >/dev/null
BCLI generatetoaddress "$OFFLINE_AFTER" "$MADDR" >/dev/null
H2=$(BCLI getblockcount); EXPECT_CONF=$((OFFLINE_AFTER + 1))

echo "### 4. RUN 2: reconectar otro día hasta el tip $H2"
START=$(date +%s.%N)
launch "$TDIR/neutrino2.log"
import_and_wait 40 3 "$NEW_ADDR"
ELAPSED=$(python3 -I -c "import time;print(round(time.time()-$START,1))")
grep -q "estado cargado de disco" "$TDIR/neutrino2.log" || fail "run 2 no cargó el estado del disco"
[ "$N" -ge 3 ] || fail "run 2 no vio la tx recibida con Nido parado ($N txs)"
python3 -I -c "exit(0 if abs(float('$BTC')-1.25)<1e-8 else 1)" || fail "run 2 balance=$BTC, esperaba 1.25"
[ "$NEW_CONF" = "$EXPECT_CONF" ] || fail "la tx nueva tiene $NEW_CONF confirmaciones, esperaba $EXPECT_CONF"
FROM=$(first_filter "$TDIR/neutrino2.log")
[ -n "$FROM" ] || fail "run 2 no registró desde qué altura bajó filtros"
# The history of run 1 ends at $H1; a resume starts near there, a rescan from the birthday far below.
[ "$FROM" -ge $((H1 - 6)) ] || fail "run 2 bajó filtros desde $FROM: reescaneó en vez de seguir desde el checkpoint ($H1)"

echo
echo "PASS reconexión: run 2 cargó del disco, filtros desde $FROM (tip anterior $H1, tip $H2), tx nueva con $NEW_CONF confirmaciones, balance=$BTC, ${ELAPSED}s"
exit 0
