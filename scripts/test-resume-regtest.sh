#!/usr/bin/env bash
#
# Scenario "resume": the shared node is restarted halfway through a scan, as a stall restarts
# it, and later a matched block fails, as one that never comes does. Each time, the next node
# goes on from where the scan was, not from the wallet's start, and the blocks that matched
# before the restart are still applied: no payment is lost. Last, a block fails once the wallet
# is synced and is reorganized away before the next node starts: the payment, mined again in
# the block that replaces it, is still found.
# Needs a debug build: the faults come from NIDO_TEST_*. NIDO_TEST_EXACT_SNAPSHOT makes a node
# hold headers from its start up only, as on mainnet (on regtest it would hold them all).
# Exit 0 = pass, non-zero = fail.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"; TDIR="$ROOT/test-regtest"; SRV_PORT=18562
RPC_USER=test RPC_PASS=test
TPUB="tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G"
A_EXT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/0/*)"
A_INT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/1/*)"
RESTART_AT=180

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -s --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }
SRV_PID=""; stop_nido(){ [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null && wait "$SRV_PID" 2>/dev/null; SRV_PID=""; }
cleanup(){ stop_nido; BCLI stop >/dev/null 2>&1; sleep 1; }
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }
cks(){ BCLI getdescriptorinfo "$1" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['checksum'])"; }
addr(){ BCLI deriveaddresses "$1#$(cks "$1")" "[$2,$2]" | python3 -I -c "import sys,json;print(json.load(sys.stdin)[0])"; }
import(){ # $1 = external descriptor, $2 = change descriptor
  SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
  SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$1\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$2\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null
}
received(){ SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try: print(' '.join(t['txid'] for t in json.load(sys.stdin)['result']['transactions'] if t['category']=='receive'))
except: print('')"; }
state(){ SRV / '{"id":1,"method":"getscanstatus","params":[]}' | python3 -I -c "import sys,json;print(' '.join(w['state'] for w in json.load(sys.stdin)['result']))" 2>/dev/null; }
# Start Nido with the given environment, import A and wait until it has both payments.
run_nido(){ # $1 = log, then VAR=value pairs
  local log=$1; shift
  env "$@" "$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 > "$log" 2>&1 & SRV_PID=$!
  for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done
  import "$A_EXT" "$A_INT"
  for i in $(seq 1 90); do
    R=$(received); [[ "$R" == *"$PAY1"* ]] && [[ "$R" == *"$PAY2"* ]] && [ "$(state)" = "synced" ] && return 0
    sleep 1
  done
  return 1
}
# Heights the shared nodes started from, in order.
node_starts(){ sed -n 's/.*nodo Kyoto compartido arrancado desde la altura \([0-9]*\).*/\1/p' "$1" | tr '\n' ' '; }

echo "### 1. regtest: A cobra en la altura 102 y por encima de $RESTART_AT"
rm -rf "$TDIR"; mkdir -p "$TDIR"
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
PAY1=$(BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 0)" 0.5); BCLI generatetoaddress 150 "$MADDR" >/dev/null
PAY2=$(BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 1)" 0.3); BCLI generatetoaddress 6 "$MADDR" >/dev/null
TIP=$(BCLI getblockcount)
[ -n "$PAY1" ] && [ -n "$PAY2" ] || fail "no se pudo pagar a A"

echo "### 2. el nodo compartido se reinicia en la altura $RESTART_AT"
LOG1="$TDIR/neutrino-restart.log"
run_nido "$LOG1" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_RESTART_AT=$RESTART_AT || fail "A no encontró sus dos pagos tras el reinicio (estado '$(state)')"
stop_nido
grep -q "prueba: reinicio el nodo compartido en la altura $RESTART_AT" "$LOG1" || fail "el reinicio de prueba no ocurrió"
# A's first payment, at 102, comes and is applied while the filters go on to the tip.
grep -q "bloques se aplicaron mientras se miraban los filtros" "$LOG1" || fail "ningún bloque se aplicó mientras se miraban los filtros"
read -r FIRST SECOND _ <<< "$(node_starts "$LOG1")"
[ -n "${SECOND:-}" ] || fail "no arrancó un segundo nodo"
[ "$SECOND" -ge $((RESTART_AT - 6)) ] && [ "$SECOND" -le "$RESTART_AT" ] || fail "el segundo nodo arrancó desde $SECOND; esperaba $RESTART_AT menos el margen de 6 (donde iba el escaneo)"

echo "### 3. un bloque de A falla al aplicarlo"
LOG2="$TDIR/neutrino-fail.log"
run_nido "$LOG2" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_FAIL_BLOCK=first || fail "A no encontró sus dos pagos tras el bloque fallido (estado '$(state)')"
stop_nido
grep -q "prueba: el bloque falla" "$LOG2" || fail "el fallo de prueba no ocurrió"
read -r FIRST2 AFTER_FAIL _ <<< "$(node_starts "$LOG2")"
[ -n "${AFTER_FAIL:-}" ] || fail "no arrancó un segundo nodo tras el fallo"
# The block fails when it comes, during the filters or at their end: the next node goes on
# from where the filters were, less the margin, never from the wallet's start.
[ "$AFTER_FAIL" -gt "$FIRST2" ] && [ "$AFTER_FAIL" -le "$TIP" ] || fail "tras el fallo el nodo arrancó desde $AFTER_FAIL; esperaba seguir donde iban los filtros (empezó en $FIRST2, punta $TIP)"

echo "### 4. un bloque de A falla y el nodo aparte para los bloques pendientes no arranca"
LOG4="$TDIR/neutrino-no-fetcher.log"
# Blocks applied only at the tip, so the failed one (102) is still pending far below the
# resume point and only a separate node could fetch it; applied early, it would fail near the
# filters and be matched again by its own filter, with nothing carried.
run_nido "$LOG4" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_FAIL_BLOCK=first NIDO_TEST_NO_FETCHER=1 NIDO_TEST_LATE_APPLY=1 || fail "A perdió un pago cuando el nodo aparte no arrancó (estado '$(state)')"
stop_nido
grep -q "prueba: el nodo aparte no arranca" "$LOG4" || fail "el fallo de prueba del nodo aparte no ocurrió"
grep -q "el escaneo vuelve a empezar" "$LOG4" || fail "sin nodo aparte el escaneo no volvió a empezar"
read -r FIRST4 AGAIN4 _ <<< "$(node_starts "$LOG4")"
[ "${AGAIN4:-}" = "$FIRST4" ] || fail "sin nodo aparte el nodo arrancó desde ${AGAIN4:-nada}; esperaba el inicio de la wallet, $FIRST4"

echo "### 5. ya sincronizada, el bloque de un pago nuevo falla y se reorganiza antes del nodo siguiente"
LOG3="$TDIR/neutrino-reorg.log"
run_nido "$LOG3" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_FAIL_BLOCK=after-sync || fail "A no sincronizó antes del pago nuevo (estado '$(state)')"
PAY3=$(BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 2)" 0.2); BCLI generatetoaddress 1 "$MADDR" >/dev/null
[ -n "$PAY3" ] || fail "no se pudo pagar a A otra vez"
for i in $(seq 1 60); do grep -q "prueba: el bloque falla" "$LOG3" && break; sleep 0.5; done
grep -q "prueba: el bloque falla" "$LOG3" || fail "el fallo de prueba tras sincronizar no ocurrió"
# The block goes; its payment returns to the mempool and is mined in the one that replaces it.
# Another address: the same one would mine the invalidated block again.
BCLI invalidateblock "$(BCLI getbestblockhash)"
BCLI generatetoaddress 2 "$(BCLI -rpcwallet=miner getnewaddress)" >/dev/null
[ "$(BCLI -rpcwallet=miner gettransaction "$PAY3" | python3 -I -c "import sys,json;print(json.load(sys.stdin).get('confirmations',0))")" -ge 1 ] || fail "el pago no se volvió a minar"
for i in $(seq 1 90); do [[ "$(received)" == *"$PAY3"* ]] && break; sleep 1; done
[[ "$(received)" == *"$PAY3"* ]] || fail "A perdió el pago cuyo bloque se reorganizó entre un nodo y el siguiente"
grep -q "1 bloques pendientes ya no están en la cadena" "$LOG3" || fail "no se avisó del bloque pendiente que la reorganización quitó"
stop_nido

echo
echo "PASS reanudación: tras el reinicio el nodo siguió desde $SECOND (empezó en $FIRST); tras el bloque fallido, desde $AFTER_FAIL (punta $TIP); sin nodo aparte, de nuevo desde $AGAIN4; A vio sus pagos, también el de un bloque reorganizado entre dos nodos"
exit 0
