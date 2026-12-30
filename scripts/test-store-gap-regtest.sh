#!/usr/bin/env bash
#
# Scenario "gap from the filter store": like "late wallet", but Nido keeps the filters on disk
# (--filter-store). Once the store reached the tip, wallet B joins late with a birthday below
# the shared scan: its gap is read from the store, and only its blocks come from the network.
# B sweeps its payment, with no change, right after joining, so the shared scan's blocks must
# be applied again after the gap. Exit 0 = pass, non-zero = fail.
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
# The txids Nido lists for an entry category ($1 = receive|send).
listed(){ SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try: print(' '.join(t['txid'] for t in json.load(sys.stdin)['result']['transactions'] if t['category']==sys.argv[1]))
except: print('')" "$1"; }

echo "### 1. regtest con filtros; B se paga en la altura del relleno, A después"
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
read -r B_EXT B_INT < <(BCLI -rpcwallet=walletB listdescriptors | python3 -I -c "
import sys,json
d={x['desc'].split('#')[0]: x.get('internal',False) for x in json.load(sys.stdin)['descriptors'] if x['desc'].startswith('wpkh(')}
print(next(k for k,v in d.items() if not v), next(k for k,v in d.items() if v))")
B_FUND=$(BCLI -rpcwallet=miner sendtoaddress "$(BCLI -rpcwallet=walletB getnewaddress)" 0.3); BCLI generatetoaddress 1 "$MADDR" >/dev/null
B_FUND_H=$(BCLI getblockcount)
BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 0)" 0.5 >/dev/null; BCLI generatetoaddress 6 "$MADDR" >/dev/null

echo "### 2. Nido con almacén de filtros; A sincroniza sola"
env ${GAP_FAIL:+NIDO_TEST_FAIL_GAP_BLOCK=1} "$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 \
  --data-dir "$DATADIR" --filter-store > "$TDIR/neutrino.log" 2>&1 & SRV_PID=$!
for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done
TIP=$(BCLI getblockcount)
for i in $(seq 1 60); do grep -q "almacén de filtros al día en la altura $TIP" "$TDIR/neutrino.log" && break; sleep 1; done
grep -q "almacén de filtros al día en la altura $TIP" "$TDIR/neutrino.log" || fail "el almacén no llegó al tip $TIP"
read -r S_START S_TIP < <(SRV / '{"id":1,"method":"getfilterstoreinfo","params":[]}' | python3 -I -c "import sys,json;r=json.load(sys.stdin)['result'];assert r['progress']['phase']=='synced' and r['progress']['height']==r['tip'] and r['filter_bytes']>0;print(r['start'],r['tip'])")
[ "$S_START" = "1" ] && [ "$S_TIP" = "$TIP" ] || fail "getfilterstoreinfo: start=$S_START tip=$S_TIP, esperaba 1 y $TIP"
# A session pause must preserve the indexed height and the files used by wallet B.
for PAUSE in true false; do
  SRV / '{"id":1,"method":"setfilterpause","params":['"$PAUSE"']}' | python3 -I -c '
import sys,json
r=json.load(sys.stdin)["result"]
assert r["paused"] == (sys.argv[1]=="true") and r["tip"]==int(sys.argv[2]) and r["filter_bytes"]>0
' "$PAUSE" "$TIP" || fail "pausa de filtros $PAUSE"
done

import "$A_EXT" "$A_INT"
for i in $(seq 1 40); do [ -n "$(listed receive)" ] && break; sleep 1; done
[ -n "$(listed receive)" ] || fail "A no sincronizó"
JOIN_TIP=$(BCLI getblockcount)

echo "### 3. B llega tarde y gasta todo su pago, sin cambio, en el bloque siguiente"
import "$B_EXT" "$B_INT"
B_SPEND=$(BCLI -rpcwallet=walletB -named sendtoaddress address="$MADDR" amount=0.3 subtractfeefromamount=true); BCLI generatetoaddress 1 "$MADDR" >/dev/null
for i in $(seq 1 60); do
  SENDS=$(listed send); RECEIVES=$(listed receive)
  STATE=$(SRV / '{"id":1,"method":"getscanstatus","params":[]}' | python3 -I -c "import sys,json;print(' '.join(w['state'] for w in json.load(sys.stdin)['result']))")
  [[ "$SENDS" == *"$B_SPEND"* ]] && [[ "$RECEIVES" == *"$B_FUND"* ]] && [ "$STATE" = "synced synced" ] && break
  sleep 1
done

echo "### 4. aserciones"
NODES=$(grep -c "nodo Kyoto compartido arrancado" "$TDIR/neutrino.log" || true)
[ "$NODES" -eq 1 ] || fail "el nodo compartido arrancó $NODES veces: la wallet tardía no debe reiniciarlo"
GAP_FROM=$(sed -n 's/.*relleno desde el almacén de filtros: alturas \([0-9]*\) a.*/\1/p' "$TDIR/neutrino.log" | head -1)
[ -n "$GAP_FROM" ] || fail "el relleno de B no leyó el almacén"
[ "$GAP_FROM" -le "$B_FUND_H" ] || fail "el relleno empezó en $GAP_FROM, por encima del pago a B en $B_FUND_H"
! grep -q "relleno: filtros desde la altura" "$TDIR/neutrino.log" || fail "el relleno bajó filtros de la red teniendo el almacén"
[[ "$(listed receive)" == *"$B_FUND"* ]] || fail "B no encontró el pago de su relleno"
[[ "$(listed send)" == *"$B_SPEND"* ]] || fail "B no ve el gasto de su pago: el bloque del escaneo compartido no se volvió a aplicar"
[ "$STATE" = "synced synced" ] || fail "estado de las wallets: '$STATE', esperaba 'synced synced'"
REPLAYED=$(sed -n 's/.*relleno aplicado; \([0-9]*\) bloques.*/\1/p' "$TDIR/neutrino.log" | head -1)
# With GAP_FAIL=1, B's first gap block fails once: the next try goes on from where the
# filters were, with that block carried, instead of filling the gap again from its start.
if [ -n "${GAP_FAIL:-}" ]; then
  grep -q "prueba: el bloque del relleno falla" "$TDIR/neutrino.log" || fail "el fallo de prueba del relleno no ocurrió"
  # The resume that follows the injected failure: an earlier try may have stopped on its own.
  RESUMED=$(sed -n '/prueba: el bloque del relleno falla/,$ s/.*el relleno sigue desde la altura \([0-9]*\), con \([0-9]*\) bloques.*/\1 \2/p' "$TDIR/neutrino.log" | head -1)
  [ -n "$RESUMED" ] || fail "tras el fallo el relleno volvió a empezar en lugar de seguir"
  read -r RESUMED_AT CARRIED <<< "$RESUMED"
  [ "$RESUMED_AT" -gt "$GAP_FROM" ] || fail "el relleno siguió desde $RESUMED_AT, no por encima de su inicio $GAP_FROM"
  [ "$CARRIED" -ge 1 ] || fail "el bloque que falló no pasó al intento siguiente"
fi

echo
echo "PASS ${GAP_FAIL:+(con un bloque del relleno que falla, siguió desde ${RESUMED_AT:-?}) }relleno desde el almacén: almacén 1-$S_TIP, relleno desde $GAP_FROM sin bajar filtros (pago en $B_FUND_H, unión tras $JOIN_TIP), gasto de B visto, ${REPLAYED:-0} bloques aplicados de nuevo"
exit 0
