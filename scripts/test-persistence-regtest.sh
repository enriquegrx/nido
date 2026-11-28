#!/usr/bin/env bash
#
# Integration test: with --data-dir, a restarted server LOADS the persisted wallet
# state from disk (and syncs incrementally from the last checkpoint) instead of
# re-recovering from the birthday. That is what removes the ~2 min re-scan and the
# "Finished loading" with 0 balance on every reconnect.
#
# Run 1: sync a known descriptor, confirm balance, verify the persist file exists.
# Run 2 (same --data-dir): assert the engine logs "estado cargado de disco" and the
# balance/txs are present (restored from disk).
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
EXPECT_TXS=3; EXPECT_BTC="0.87500000"

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -s --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }
SRV_PID=""; cleanup(){ [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; BCLI stop >/dev/null 2>&1; sleep 1; }
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }
cks(){ BCLI getdescriptorinfo "$1" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['checksum'])"; }
import_and_wait(){ # $1 = max seconds, $2 = expected receive-tx count
  SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
  SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$DESC_EXT\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$DESC_INT\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null
  for i in $(seq 1 "$1"); do
    read -r N BTC < <(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try:
  ts=json.load(sys.stdin)['result']['transactions']
  rec=[t for t in ts if t['category']=='receive']
  print(len(rec), round(sum(t['amount'] for t in rec),8))
except: print('0 0')")
    [ "$N" -ge "$2" ] && break; sleep 1
  done
}
fund(){ BCLI -rpcwallet=miner sendtoaddress "$1" "$2" >/dev/null; BCLI generatetoaddress 1 "$MADDR" >/dev/null; BCLI generatetoaddress 5 "$MADDR" >/dev/null; }
launch(){ "$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 --data-dir "$DATADIR" > "$1" 2>&1 & SRV_PID=$!
  for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done; }

echo "### 1. regtest con filtros + historial conocido (0.875)"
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
CS=$(cks "$DESC_EXT"); ADDRS=$(BCLI deriveaddresses "$DESC_EXT#$CS" '[0,2]')
python3 -I - "$BCLI_BIN" "$TDIR" "$ADDRS" "$MADDR" <<'PY'
import sys,subprocess,json
bcli=[sys.argv[1],"-datadir="+sys.argv[2]]; addrs=json.loads(sys.argv[3]); maddr=sys.argv[4]
def cli(*a): return subprocess.check_output(bcli+list(a)).decode().strip()
for a,amt in zip(addrs,["0.5","0.25","0.125"]):
    cli("-rpcwallet=miner","sendtoaddress",a,amt); cli("generatetoaddress","1",maddr); cli("generatetoaddress","5",maddr)
PY

# How long the wallet's first sync took, as getscanstatus gives it: "<secs> <tor>", or empty.
first_sync(){ SRV / '{"id":1,"method":"getscanstatus","params":[]}' | python3 -I -c "
import sys,json
f=json.load(sys.stdin)['result'][0].get('first_sync')
print(f'{f[\"secs\"]} {f[\"tor\"]}' if f else '')" 2>/dev/null; }
echo "### 2. RUN 1: recuperar de cero y persistir"
launch "$TDIR/neutrino1.log"
import_and_wait 40 "$EXPECT_TXS"
[ "$N" -ge "$EXPECT_TXS" ] || fail "run 1 no sincronizó ($N txs)"
python3 -I -c "exit(0 if abs(float('$BTC')-float('$EXPECT_BTC'))<1e-8 else 1)" || fail "run 1 balance=$BTC esperaba $EXPECT_BTC"
ls "$DATADIR"/*.json >/dev/null 2>&1 || fail "no se creó el fichero de estado en $DATADIR"
grep -q "estado cargado de disco" "$TDIR/neutrino1.log" && fail "run 1 NO debía cargar del disco (era fresco)"
FIRST1=$(first_sync)
[ -n "$FIRST1" ] && [ "${FIRST1#* }" = "False" ] || fail "run 1 no guardó cuánto tardó la primera sincronización sin Tor ('$FIRST1')"
echo "  run 1: $N txs, balance=$BTC, estado persistido, primera sincronización en ${FIRST1% *} s"
kill "$SRV_PID" 2>/dev/null; SRV_PID=""; sleep 2

echo "### 3. RUN 2: CARGAR del disco y añadir una 4ª tx (fuerza merge + re-persist del agregado)"
launch "$TDIR/neutrino2.log"
import_and_wait 20 "$EXPECT_TXS"
grep -q "estado cargado de disco" "$TDIR/neutrino2.log" || fail "run 2 NO cargó del disco; log sin 'estado cargado de disco'"
[ "$N" -ge "$EXPECT_TXS" ] || fail "run 2 no restauró los $EXPECT_TXS txs ($N)"
ADDR3=$(BCLI deriveaddresses "$DESC_EXT#$CS" '[3,3]' | python3 -I -c "import sys,json;print(json.load(sys.stdin)[0])")
fund "$ADDR3" 0.1   # 4ª tx: 0.875 -> 0.975
import_and_wait 40 4
[ "$N" -ge 4 ] || fail "run 2 no vio la 4ª tx ($N) — sync incremental falló"
echo "  run 2: cargó 3 del disco + sincronizó la 4ª -> $N txs, balance=$BTC"
kill "$SRV_PID" 2>/dev/null; SRV_PID=""; sleep 2

echo "### 4. RUN 3: debe cargar el AGREGADO (3 originales + la 4ª) del estado que persistió run 2"
launch "$TDIR/neutrino3.log"
import_and_wait 20 4
grep -q "estado cargado de disco" "$TDIR/neutrino3.log" || fail "run 3 NO cargó del disco"
[ "$(first_sync)" = "$FIRST1" ] || fail "la primera sincronización cambió al cargar del disco ('$(first_sync)', era '$FIRST1')"
[ "$N" -ge 4 ] || fail "run 3 cargó estado INCOMPLETO ($N txs, esperaba 4): el agregado no persistió bien (bug tipo delta)"
python3 -I -c "exit(0 if abs(float('$BTC')-0.975)<1e-8 else 1)" || fail "run 3 balance=$BTC tras cargar, esperaba 0.975"

echo
echo "PASS persistencia: run1 recuperó+persistió; run2 cargó+añadió; run3 cargó el AGREGADO completo ($N txs, balance=$BTC)"
exit 0
