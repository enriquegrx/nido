#!/usr/bin/env bash
#
# Scenario "wallets in different states": wallet A is already synced and only needs to reach
# the tip, while wallet B is imported later with a birthday below A's checkpoint, so Nido has
# to download filters again from B's height.
#
# Run 1: recover A from scratch and persist it. B was funded early, but is not imported yet.
# Offline: mine blocks and pay A.
# Run 2 (same --data-dir):
#   - A loads from disk and resumes from its checkpoint, seeing the offline tx;
#   - B is imported with birthday 0: its engine downloads filters from below its funding
#     height and finds B's tx;
#   - A is paid once more while B rescans, and A keeps every tx.
# Exit 0 = pass, non-zero = fail.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"; TDIR="$ROOT/test-regtest"; DATADIR="$TDIR/data"; SRV_PORT=18560
RPC_USER=test RPC_PASS=test
TPUB="tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G"
A_EXT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/0/*)"
A_INT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/1/*)"

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -s --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }
SRV_PID=""; cleanup(){ [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; BCLI stop >/dev/null 2>&1; sleep 1; }
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }
cks(){ BCLI getdescriptorinfo "$1" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['checksum'])"; }
addr(){ BCLI deriveaddresses "$1#$(cks "$1")" "[$2,$2]" | python3 -I -c "import sys,json;print(json.load(sys.stdin)[0])"; }
import(){ # $1 = external descriptor, $2 = change descriptor
  SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
  SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$1\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$2\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null
}
# Wait up to $1 seconds for $2 receive txs paying A and $3 paying B. Leaves NA, NB, BTC_A, BTC_B.
wait_for(){
  for i in $(seq 1 "$1"); do
    read -r NA NB BTC_A BTC_B < <(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try:
  ts=[t for t in json.load(sys.stdin)['result']['transactions'] if t['category']=='receive']
  a=[t for t in ts if t['address'] in sys.argv[1].split(',')]
  b=[t for t in ts if t['address'] not in sys.argv[1].split(',')]
  print(len(a), len(b), round(sum(t['amount'] for t in a),8), round(sum(t['amount'] for t in b),8))
except: print('0 0 0 0')" "$A_ADDRS")
    [ "$NA" -ge "$2" ] && [ "$NB" -ge "$3" ] && break; sleep 1
  done
}
launch(){ "$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 --data-dir "$DATADIR" > "$1" 2>&1 & SRV_PID=$!
  for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done; }
# The heights each engine started downloading filters from, in the order the engines started.
filter_starts(){ sed -n 's/.*filtros desde la altura \([0-9]*\).*/\1/p' "$1"; }

echo "### 1. regtest con filtros; B se paga pronto, A dos veces"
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
BCLI -named createwallet wallet_name=walletB descriptors=true >/dev/null 2>&1
MADDR=$(BCLI -rpcwallet=miner getnewaddress); BCLI generatetoaddress 101 "$MADDR" >/dev/null
B_EXT=$(BCLI -rpcwallet=walletB listdescriptors | python3 -I -c "
import sys,json
for d in json.load(sys.stdin)['descriptors']:
    if d['desc'].startswith('wpkh(') and not d.get('internal'):
        print(d['desc'].split('#')[0]); break")
B_INT=$(echo "$B_EXT" | sed 's#/0/\*#/1/*#')
A_ADDRS=$(for i in 0 1 2 3; do addr "$A_EXT" $i; done | paste -sd,)
BCLI -rpcwallet=miner sendtoaddress "$(addr "$B_EXT" 0)" 0.3 >/dev/null; BCLI generatetoaddress 1 "$MADDR" >/dev/null
B_FUND_H=$(BCLI getblockcount)
for i in 0 1; do
  BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" $i)" 0.5 >/dev/null; BCLI generatetoaddress 6 "$MADDR" >/dev/null
done
H1=$(BCLI getblockcount)

echo "### 2. RUN 1: sincronizar solo A y persistir (tip $H1)"
launch "$TDIR/neutrino1.log"
import "$A_EXT" "$A_INT"
wait_for 40 2 0
[ "$NA" -ge 2 ] || fail "run 1 no sincronizó A ($NA txs)"
kill "$SRV_PID" 2>/dev/null; SRV_PID=""; sleep 2

echo "### 3. Nido parado: 40 bloques y un pago a A"
BCLI generatetoaddress 40 "$MADDR" >/dev/null
BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 2)" 0.25 >/dev/null; BCLI generatetoaddress 6 "$MADDR" >/dev/null

echo "### 4. RUN 2: A sigue hasta el tip; después se importa B desde su birthday"
START=$(date +%s.%N)
launch "$TDIR/neutrino2.log"
import "$A_EXT" "$A_INT"
wait_for 40 3 0
[ "$NA" -ge 3 ] || fail "A no llegó al tip: $NA txs, esperaba 3"
import "$B_EXT" "$B_INT"
# A is paid while B rescans.
BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 3)" 0.1 >/dev/null; BCLI generatetoaddress 1 "$MADDR" >/dev/null
wait_for 60 4 1
ELAPSED=$(python3 -I -c "import time;print(round(time.time()-$START,1))")

echo "### 5. aserciones"
grep -q "estado cargado de disco" "$TDIR/neutrino2.log" || fail "A no cargó su estado del disco"
mapfile -t STARTS < <(filter_starts "$TDIR/neutrino2.log")
[ "${#STARTS[@]}" -ge 2 ] || fail "esperaba un inicio de filtros por motor (A y B), hubo ${#STARTS[@]}"
A_FROM=${STARTS[0]}; B_FROM=${STARTS[1]}
[ "$A_FROM" -ge $((H1 - 6)) ] || fail "A bajó filtros desde $A_FROM: reescaneó en vez de seguir desde su checkpoint ($H1)"
[ "$B_FROM" -le "$B_FUND_H" ] || fail "B bajó filtros desde $B_FROM, por encima de su pago en $B_FUND_H"
[ "$NB" -ge 1 ] || fail "B no encontró su tx"
[ "$NA" -ge 4 ] || fail "A perdió txs o no vio la del reescaneo: $NA, esperaba 4"
python3 -I -c "exit(0 if abs(float('$BTC_A')-1.35)<1e-8 and abs(float('$BTC_B')-0.3)<1e-8 else 1)" \
  || fail "saldos A=$BTC_A B=$BTC_B, esperaba A=1.35 B=0.3"

echo
echo "PASS estados: A siguió desde $A_FROM (tip anterior $H1) con $NA txs y saldo $BTC_A; B reescaneó desde $B_FROM (pago en $B_FUND_H) con $NB txs y saldo $BTC_B; ${ELAPSED}s"
exit 0
