#!/usr/bin/env bash
#
# Scenario "checkpoint": Nido stops halfway through a recovery and is started again. The scan
# saves a checkpoint per wallet (first filter not checked, matched blocks not applied, and the
# wallet's transactions in the blocks applied), and the next Nido goes on from it, not from the
# wallet's start, and the wallet ends with all its payments. The payment above the checkpoint
# goes to an address past the lookahead: a wallet resumed from a checkpoint still checks its
# whole recovery range.
#   2. SIGKILL right after a checkpoint was saved, with the block of the first payment matched
#      and not applied yet: the next node starts below it to ask for it again.
#   3. A graceful stop (RPC stop) saves the checkpoint itself.
#   4. Synced, no checkpoint is left, and a restart loads the wallet as before.
#   5. Wallet B joins late, and Nido dies (SIGKILL) halfway through the fill of its gap: it goes
#      on from the fill's checkpoint instead of recovering B from zero, and B ends with its
#      payment in the gap and the spend of it mined after it joined.
#   6. B, removed, joins late again, and a graceful stop halfway through its fill saves the
#      fill's checkpoint: the same.
#   7. A goes on from a checkpoint with block 102 pending, and its node restarts and cannot go on
#      (no node for the pending blocks): the scan starts over and A checks every filter again
#      from its start, so the payment at 102 is not lost.
#   8. The same when block 102 fails and wallet B is opened while the node waits to start again.
# Needs a debug build: NIDO_TEST_CHECKPOINT_AT saves a checkpoint when the filters reach a
# height, NIDO_TEST_HOLD_AT holds the scan there, NIDO_TEST_LATE_APPLY leaves the matched blocks
# for the end of the pass; NIDO_TEST_GAP_CHECKPOINT_AT and NIDO_TEST_GAP_HOLD_AT do the same for
# a gap fill. NIDO_TEST_EXACT_SNAPSHOT makes a node hold
# headers from its start up only, as on mainnet (on regtest it would hold them all).
# Exit 0 = pass, non-zero = fail.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"; TDIR="$ROOT/test-regtest"; DATADIR="$TDIR/data"; SRV_PORT=18563
RPC_USER=test RPC_PASS=test
TPUB="tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G"
A_EXT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/0/*)"
A_INT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/1/*)"
HOLD=180
GAP_HOLD=150
# Past the lookahead (25) of a wallet whose last used address is index 0.
FAR_INDEX=60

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
launch(){ # $1 = log, then VAR=value pairs
  local log=$1; shift
  env "$@" "$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 --data-dir "$DATADIR" > "$log" 2>&1 & SRV_PID=$!
  for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done
  import "$A_EXT" "$A_INT"
}
# Wait until A has both payments and is synced.
wait_payments(){
  for i in $(seq 1 90); do
    R=$(received); [[ "$R" == *"$PAY1"* ]] && [[ "$R" == *"$PAY2"* ]] && [ "$(state)" = "synced" ] && return 0
    sleep 1
  done
  return 1
}
wait_log(){ # $1 = log, $2 = text
  for i in $(seq 1 60); do grep -q "$2" "$1" && return 0; sleep 0.5; done
  return 1
}
# Heights the shared nodes started from, in order.
node_starts(){ sed -n 's/.*nodo Kyoto compartido arrancado desde la altura \([0-9]*\).*/\1/p' "$1" | tr '\n' ' '; }
# The checkpoint saved in a wallet's meta file, as "next blocks", or nothing. A new wallet's
# meta marks it as in a pass from its start, with nothing checked: not a checkpoint saved yet.
saved(){ python3 -I -c "
import sys,json,glob
for p in glob.glob(sys.argv[1]+'/*.meta.json'):
  c=json.load(open(p)).get('checkpoint')
  if c and (c['next']>c['from'] or c['blocks']): print(c['next'], len(c['blocks']))" "$DATADIR"; }
# Whether any wallet's meta still holds a checkpoint, even the mark of a new wallet.
any_checkpoint(){ python3 -I -c "
import sys,json,glob
print(any('checkpoint' in json.load(open(p)) for p in glob.glob(sys.argv[1]+'/*.meta.json')))" "$DATADIR"; }
# Where the next node must start for the saved checkpoint, and how many of its pending blocks
# it asks for again: those below the first filter checked again (6 below "next"); the node
# starts just below the lowest of them, to hold its header.
expected_resume(){ python3 -I -c "
import sys,json,glob,subprocess
for p in glob.glob(sys.argv[1]+'/*.meta.json'):
  c=json.load(open(p)).get('checkpoint')
  if not c or (c['next']<=c['from'] and not c['blocks']): continue
  again=max(c['next']-6, c['from'])
  heights=[json.loads(subprocess.check_output(sys.argv[2:]+['getblockheader',b]))['height'] for b in c['blocks']]
  below=[h for h in heights if h<again]
  print(max(min(below+[again])-1, c['from']), len(below))" "$DATADIR" "$BCLI_BIN" -datadir="$TDIR"; }
# Run Nido until the scan holds at $HOLD; $1 = log, then extra VAR=value pairs.
until_hold(){
  local log=$1; shift
  launch "$log" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_HOLD_AT=$HOLD "$@"
  wait_log "$log" "prueba: el escaneo compartido se detiene en la altura $HOLD" || fail "el escaneo no se detuvo en $HOLD (estado '$(state)')"
}
# Start Nido again with no fault and check it goes on from the checkpoint; $1 = log, $2 = case.
resume_from_checkpoint(){
  local log=$1 case=$2 want_start want_blocks
  read -r want_start want_blocks <<< "$(expected_resume)"
  [ -n "${want_start:-}" ] || fail "$case: no hay punto de control del que seguir"
  launch "$log" NIDO_TEST_EXACT_SNAPSHOT=1
  wait_payments || fail "$case: A no encontró sus dos pagos al seguir desde el punto de control (estado '$(state)', recibidos '$(received)')"
  stop_nido
  grep -q "la wallet sigue desde su punto de control en la altura $((NEXT_SAVED - 6)), con $want_blocks bloques por aplicar" "$log" || fail "$case: la wallet no siguió desde su punto de control en $((NEXT_SAVED - 6)) con $want_blocks bloques por aplicar"
  read -r RESTART _ <<< "$(node_starts "$log")"
  [ "${RESTART:-}" = "$want_start" ] && [ "$RESTART" -gt "$WALLET_START" ] || fail "$case: el nodo arrancó desde ${RESTART:-nada}; esperaba $want_start (el punto de control), por encima del inicio de la wallet ($WALLET_START)"
  [ "$(any_checkpoint)" = "False" ] || fail "$case: el punto de control sigue guardado tras llegar a la punta"
}

echo "### 1. regtest: A cobra en la altura 102 y, por encima de $HOLD, en su dirección $FAR_INDEX; B cobra en la 102"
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
read -r B_EXT B_INT < <(BCLI -rpcwallet=walletB listdescriptors | python3 -I -c "
import sys,json
d={x['desc'].split('#')[0]: x.get('internal',False) for x in json.load(sys.stdin)['descriptors'] if x['desc'].startswith('wpkh(')}
print(next(k for k,v in d.items() if not v), next(k for k,v in d.items() if v))")
MADDR=$(BCLI -rpcwallet=miner getnewaddress); BCLI generatetoaddress 101 "$MADDR" >/dev/null
PAY1=$(BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 0)" 0.5)
B_FUND=$(BCLI -rpcwallet=miner sendtoaddress "$(BCLI -rpcwallet=walletB getnewaddress)" 0.3); BCLI generatetoaddress 150 "$MADDR" >/dev/null
PAY2=$(BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" $FAR_INDEX)" 0.3); BCLI generatetoaddress 6 "$MADDR" >/dev/null
[ -n "$PAY1" ] && [ -n "$PAY2" ] && [ -n "$B_FUND" ] || fail "no se pudo pagar a A o a B"

# How many transactions the last checkpoint in log $1 saved in the wallet.
saved_txs(){ sed -n 's/.*punto de control de la wallet guardado en la altura [0-9]*: \([0-9]*\) transacciones.*/\1/p' "$1" | tail -n 1; }

echo "### 2. Nido muere (SIGKILL) a mitad de la recuperación, con el bloque del primer pago por aplicar"
LOG1="$TDIR/neutrino-kill.log"
until_hold "$LOG1" NIDO_TEST_CHECKPOINT_AT=$HOLD NIDO_TEST_LATE_APPLY=1
read -r WALLET_START _ <<< "$(node_starts "$LOG1")"
read -r NEXT BLOCKS <<< "$(saved)"
[ -n "${NEXT:-}" ] || fail "no se guardó el punto de control en el meta de la wallet"
[ "$NEXT" -gt "$HOLD" ] || fail "el punto de control dice que los filtros se miraron hasta $NEXT; esperaba pasar de $HOLD"
[ "$BLOCKS" -ge 1 ] && [ "$(saved_txs "$LOG1")" = "0" ] || fail "el punto de control no guarda como pendiente el bloque del pago de la altura 102 ($BLOCKS bloques, $(saved_txs "$LOG1") transacciones)"
kill -9 "$SRV_PID"; wait "$SRV_PID" 2>/dev/null; SRV_PID=""
LOG2="$TDIR/neutrino-after-kill.log"
NEXT_SAVED=$NEXT
resume_from_checkpoint "$LOG2" "tras SIGKILL"
KILL_RESTART=$RESTART
# The block at 102 was pending: the node starts below it, to hold its header.
[ "$KILL_RESTART" -le 101 ] || fail "tras SIGKILL el nodo arrancó desde $KILL_RESTART, por encima del bloque pendiente 102"

echo "### 3. Nido se apaga con el RPC stop a mitad de la recuperación: guarda su punto de control"
rm -rf "$DATADIR"; mkdir -p "$DATADIR"
LOG3="$TDIR/neutrino-stop.log"
until_hold "$LOG3"
[ -z "$(saved)" ] || fail "había un punto de control antes de apagar; la prueba no vería el que se guarda al apagar"
SRV / '{"id":1,"method":"stop","params":[]}' >/dev/null
for i in $(seq 1 40); do kill -0 "$SRV_PID" 2>/dev/null || break; sleep 0.5; done
kill -0 "$SRV_PID" 2>/dev/null && fail "Nido no se apagó con el RPC stop"
wait "$SRV_PID" 2>/dev/null; SRV_PID=""
grep -q "punto de control de la wallet guardado" "$LOG3" || fail "al apagar no se guardó el punto de control"
read -r NEXT3 BLOCKS3 <<< "$(saved)"
# The block at 102 is applied (its payment in the saved wallet) or still to apply, as it came.
[ $(($(saved_txs "$LOG3") + ${BLOCKS3:-0})) -ge 1 ] || fail "al apagar el punto de control no guardó el pago de la altura 102 (ni aplicado ni por aplicar)"
[ -n "${NEXT3:-}" ] && [ "$NEXT3" -gt "$HOLD" ] || fail "al apagar el punto de control quedó en ${NEXT3:-nada}; esperaba pasar de $HOLD"
LOG4="$TDIR/neutrino-after-stop.log"
NEXT_SAVED=$NEXT3
resume_from_checkpoint "$LOG4" "tras el RPC stop"
STOP_RESTART=$RESTART

echo "### 4. ya sincronizada y sin punto de control, un reinicio carga la wallet como siempre"
LOG5="$TDIR/neutrino-no-checkpoint.log"
launch "$LOG5"
wait_payments || fail "sin punto de control, A no tiene sus dos pagos (estado '$(state)')"
stop_nido
grep -q "estado cargado de disco" "$LOG5" || fail "sin punto de control la wallet no se cargó de disco"
grep -q "punto de control" "$LOG5" && fail "sin punto de control se habló de uno"

# The txids Nido lists for an entry category ($1 = receive|send).
listed(){ SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try: print(' '.join(t['txid'] for t in json.load(sys.stdin)['result']['transactions'] if t['category']==sys.argv[1]))
except: print('')" "$1"; }
# Whether B's meta says its gap is still pending.
gap_pending(){ python3 -I -c "
import sys,json,glob
print(any(json.load(open(p)).get('gap_pending') for p in glob.glob(sys.argv[1]+'/*.meta.json')))" "$DATADIR"; }

# Start Nido again and check B goes on from its gap fill's checkpoint, saved with "next" $2,
# and ends with its payment, the spend of it, and A's; $1 = log, $3 = case.
resume_gap_from_checkpoint(){
  local log=$1 next=$2 case=$3 want_start want_blocks r s st
  read -r want_start want_blocks <<< "$(expected_resume)"
  launch "$log" NIDO_TEST_EXACT_SNAPSHOT=1
  import "$B_EXT" "$B_INT"
  for i in $(seq 1 90); do
    [[ "$(listed receive)" == *"$B_FUND"* ]] && [[ "$(listed send)" == *"$B_SPEND"* ]] && [ "$(state)" = "synced synced" ] && break
    sleep 1
  done
  r=$(received); s=$(listed send); st=$(state)
  stop_nido
  [[ "$r" == *"$B_FUND"* ]] || fail "$case: B perdió su pago de la altura 102"
  [[ "$s" == *"$B_SPEND"* ]] || fail "$case: B no ve el gasto de su pago, minado tras llegar"
  [[ "$r" == *"$PAY1"* ]] && [[ "$r" == *"$PAY2"* ]] || fail "$case: A perdió un pago"
  [ "$st" = "synced synced" ] || fail "$case: estado '$st'; esperaba 'synced synced'"
  grep -q "recupero de cero" "$log" && fail "$case: B se recuperó de cero en lugar de seguir desde el punto de control de su relleno"
  grep -q "la wallet sigue desde su punto de control en la altura $((next - 6)), con $want_blocks bloques por aplicar" "$log" || fail "$case: B no siguió desde el punto de control de su relleno en $((next - 6))"
  read -r GAP_RESTART _ <<< "$(node_starts "$log")"
  [ "${GAP_RESTART:-}" = "$want_start" ] || fail "$case: el nodo arrancó desde ${GAP_RESTART:-nada}; esperaba $want_start, el punto de control del relleno"
  [ "$(any_checkpoint)" = "False" ] && [ "$(gap_pending)" = "False" ] || fail "$case: el punto de control o el relleno pendiente siguen guardados tras sincronizar B"
}

echo "### 5. B llega tarde; Nido muere (SIGKILL) a mitad de su relleno"
LOG6="$TDIR/neutrino-gap-kill.log"
launch "$LOG6" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_GAP_CHECKPOINT_AT=$GAP_HOLD NIDO_TEST_GAP_HOLD_AT=$GAP_HOLD
for i in $(seq 1 60); do [ "$(state)" = "synced" ] && break; sleep 0.5; done
[ "$(state)" = "synced" ] || fail "A no sincronizó antes de llegar B (estado '$(state)')"
import "$B_EXT" "$B_INT"
B_SPEND=$(BCLI -rpcwallet=walletB -named sendtoaddress address="$MADDR" amount=0.3 subtractfeefromamount=true); BCLI generatetoaddress 1 "$MADDR" >/dev/null
[ -n "$B_SPEND" ] || fail "B no pudo gastar"
wait_log "$LOG6" "prueba: el relleno se detiene en la altura $GAP_HOLD" || fail "el relleno de B no se detuvo en $GAP_HOLD (estado '$(state)')"
read -r NEXT6 BLOCKS6 <<< "$(saved)"
[ -n "${NEXT6:-}" ] && [ "$NEXT6" -gt "$GAP_HOLD" ] || fail "el relleno no guardó su punto de control pasado $GAP_HOLD (${NEXT6:-nada})"
[ "$(gap_pending)" = "True" ] || fail "el meta de B no dice que su relleno está pendiente"
[ $(($(saved_txs "$LOG6") + BLOCKS6)) -ge 1 ] || fail "el punto de control del relleno no guarda el pago a B de la altura 102 (ni aplicado ni por aplicar)"
kill -9 "$SRV_PID"; wait "$SRV_PID" 2>/dev/null; SRV_PID=""
resume_gap_from_checkpoint "$TDIR/neutrino-after-gap-kill.log" "$NEXT6" "tras SIGKILL en el relleno"
GAP_KILL_RESTART=$GAP_RESTART

echo "### 6. B vuelve a llegar tarde; Nido se apaga con el RPC stop a mitad de su relleno"
LOG8="$TDIR/neutrino-gap-stop.log"
launch "$LOG8" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_GAP_HOLD_AT=$GAP_HOLD
import "$B_EXT" "$B_INT"
for i in $(seq 1 60); do [ "$(state)" = "synced synced" ] && break; sleep 0.5; done
B_ID=$(SRV / '{"id":1,"method":"getscanstatus","params":[]}' | python3 -I -c "
import sys,json
print(next(w['wallet'] for w in json.load(sys.stdin)['result'] if w['first_address']==sys.argv[1]))" "$(addr "$B_EXT" 0)")
[ -n "$B_ID" ] || fail "no encuentro a B en getscanstatus"
SRV / "{\"id\":1,\"method\":\"removewallet\",\"params\":[\"$B_ID\"]}" | grep -q '"error":null' || fail "no se pudo borrar a B"
import "$B_EXT" "$B_INT"
wait_log "$LOG8" "prueba: el relleno se detiene en la altura $GAP_HOLD" || fail "el relleno de B no se detuvo en $GAP_HOLD (estado '$(state)')"
[ -z "$(saved)" ] || fail "había un punto de control antes de apagar; la prueba no vería el que se guarda al apagar"
SRV / '{"id":1,"method":"stop","params":[]}' >/dev/null
for i in $(seq 1 40); do kill -0 "$SRV_PID" 2>/dev/null || break; sleep 0.5; done
kill -0 "$SRV_PID" 2>/dev/null && fail "Nido no se apagó con el RPC stop"
wait "$SRV_PID" 2>/dev/null; SRV_PID=""
grep -q "punto de control de la wallet guardado" "$LOG8" || fail "al apagar no se guardó el punto de control del relleno"
read -r NEXT8 BLOCKS8 <<< "$(saved)"
[ -n "${NEXT8:-}" ] && [ "$NEXT8" -gt "$GAP_HOLD" ] || fail "al apagar el punto de control del relleno quedó en ${NEXT8:-nada}; esperaba pasar de $GAP_HOLD"
[ "$(gap_pending)" = "True" ] || fail "el meta de B no dice que su relleno está pendiente"
resume_gap_from_checkpoint "$TDIR/neutrino-after-gap-stop.log" "$NEXT8" "tras el RPC stop en el relleno"
GAP_STOP_RESTART=$GAP_RESTART

# Kill Nido halfway through A's recovery with block 102 pending, in a new data dir: A has a
# checkpoint to go on from, as in step 2.
kill_with_pending(){
  rm -rf "$DATADIR"; mkdir -p "$DATADIR"
  until_hold "$TDIR/neutrino-kill-again.log" NIDO_TEST_CHECKPOINT_AT=$HOLD NIDO_TEST_LATE_APPLY=1
  read -r _ BLOCKS_AGAIN <<< "$(saved)"
  [ "${BLOCKS_AGAIN:-0}" -ge 1 ] || fail "no quedó ningún bloque pendiente en el punto de control"
  kill -9 "$SRV_PID"; wait "$SRV_PID" 2>/dev/null; SRV_PID=""
}
# After a start over, A must have checked its filters again from its start and found everything;
# $1 = log, $2 = case, $3 = expected state.
check_started_over(){
  local log=$1 case=$2 want=$3 r st
  for i in $(seq 1 90); do
    r=$(received); [[ "$r" == *"$PAY1"* ]] && [[ "$r" == *"$PAY2"* ]] && [ "$(state)" = "$want" ] && break
    sleep 1
  done
  r=$(received); st=$(state)
  stop_nido
  grep -q "la wallet sigue desde su punto de control" "$log" || fail "$case: A no siguió desde su punto de control"
  grep -q "la wallet vuelve a mirar sus filtros desde la altura $WALLET_START" "$log" || fail "$case: al empezar de nuevo, A no volvió a mirar sus filtros desde su inicio"
  [[ "$r" == *"$PAY1"* ]] || fail "$case: A perdió el pago de la altura 102, pendiente en su punto de control"
  [[ "$r" == *"$PAY2"* ]] || fail "$case: A perdió su pago de la dirección $FAR_INDEX"
  [ "$st" = "$want" ] || fail "$case: estado '$st'; esperaba '$want'"
  [ "$(any_checkpoint)" = "False" ] || fail "$case: el punto de control sigue guardado tras llegar a la punta"
}

echo "### 7. A sigue desde su punto de control y su nodo se reinicia sin poder seguir (sin nodo aparte)"
kill_with_pending
LOG10="$TDIR/neutrino-start-over.log"
launch "$LOG10" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_LATE_APPLY=1 NIDO_TEST_RESTART_AT=200 NIDO_TEST_NO_FETCHER=1
check_started_over "$LOG10" "reinicio sin nodo aparte" "synced"
grep -q "el escaneo vuelve a empezar" "$LOG10" || fail "reinicio sin nodo aparte: el escaneo no volvió a empezar"

echo "### 8. A sigue desde su punto de control, falla el bloque 102 y llega B mientras el nodo espera"
kill_with_pending
LOG11="$TDIR/neutrino-start-over-join.log"
launch "$LOG11" NIDO_TEST_EXACT_SNAPSHOT=1 NIDO_TEST_LATE_APPLY=1 NIDO_TEST_FAIL_BLOCK=first
wait_log "$LOG11" "prueba: el bloque falla" || fail "el fallo de prueba del bloque no ocurrió"
import "$B_EXT" "$B_INT"
check_started_over "$LOG11" "bloque fallido y B llega" "synced synced"

echo
echo "PASS punto de control: tras SIGKILL el nodo siguió desde $KILL_RESTART y tras el RPC stop desde $STOP_RESTART (la wallet empieza en $WALLET_START); A vio sus dos pagos, también el de su dirección $FAR_INDEX; en el relleno de B, tras SIGKILL siguió desde $GAP_KILL_RESTART y tras el RPC stop desde $GAP_STOP_RESTART, y B vio su pago y su gasto; si el escaneo empieza de nuevo tras seguir desde el punto de control, A vuelve a mirar desde su inicio y no pierde el pago pendiente"
exit 0
