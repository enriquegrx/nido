#!/usr/bin/env bash
#
# Integration test: a send-with-change must be reported in Bitcoin Core's
# per-output shape, so Cormorant/Sparrow recognise the change as returned to the
# wallet (bug: a single net entry made Sparrow show the whole input as spent).
#
# A bitcoind descriptor wallet holds the keys and creates a real send-with-change;
# the SAME descriptors are imported into neutrino (watch-only). We then assert that
# neutrino's gettransaction/listsinceblock for that tx carry, for the one spend:
#   - >=2 `send` entries (external payment + change), and
#   - >=1 `receive` entry for the change (with the internal /1/* descriptor).
# Exit 0 = pass, non-zero = fail.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"; TDIR="$ROOT/test-regtest"; SRV_PORT=18559
RPC_USER=test RPC_PASS=test

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -s --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }
SRV_PID=""; cleanup(){ [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; BCLI stop >/dev/null 2>&1; sleep 1; }
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }

echo "### 1. regtest con filtros"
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
BCLI getblockchaininfo >/dev/null 2>&1 || fail "bitcoind no arrancó"
BCLI -named createwallet wallet_name=miner descriptors=true >/dev/null 2>&1
MADDR=$(BCLI -rpcwallet=miner getnewaddress)
BCLI generatetoaddress 101 "$MADDR" >/dev/null

echo "### 2. wallet 'signer' con claves (crea el envío con cambio)"
BCLI -named createwallet wallet_name=signer descriptors=true >/dev/null 2>&1
read -r S_EXT S_INT < <(BCLI -rpcwallet=signer listdescriptors | python3 -I -c "
import sys,json
ext=chg=None
for d in json.load(sys.stdin)['descriptors']:
    desc=d['desc']
    if desc.startswith('wpkh(') and '/0/*' in desc and not d.get('internal'): ext=desc.split('#')[0]
    if desc.startswith('wpkh(') and '/1/*' in desc and d.get('internal'): chg=desc.split('#')[0]
print(ext, chg)")
[ -n "$S_EXT" ] && [ -n "$S_INT" ] || fail "no pude extraer descriptores wpkh de signer"
echo "  ext=${S_EXT:0:48}...  int=${S_INT:0:48}..."

echo "### 3. financiar signer (0.5) y confirmar"
SADDR=$(BCLI -rpcwallet=signer getnewaddress "" bech32)
BCLI -rpcwallet=miner sendtoaddress "$SADDR" 0.5 >/dev/null
BCLI generatetoaddress 6 "$MADDR" >/dev/null

echo "### 4. neutrino + importar los descriptores de signer (watch-only)"
"$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 >/dev/null 2>&1 &
SRV_PID=$!
for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done
SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$S_EXT\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$S_INT\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null

echo "### 5. esperar a que neutrino vea el ingreso (0.5)"
for i in $(seq 1 40); do
  N=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try: print(len(json.load(sys.stdin)['result']['transactions']))
except: print(0)")
  [ "$N" -ge 1 ] && break; sleep 1
done
[ "$N" -ge 1 ] || fail "neutrino no sincronizó el ingreso inicial"

echo "### 6. signer ENVÍA 0.1 al miner (genera cambio) y se confirma"
SPEND=$(BCLI -rpcwallet=signer sendtoaddress "$MADDR" 0.1)
[ -n "$SPEND" ] || fail "sendtoaddress de signer falló"
BCLI generatetoaddress 1 "$MADDR" >/dev/null
echo "  spend txid=$SPEND"

echo "### 7. esperar a que neutrino sincronice el envío"
for i in $(seq 1 40); do
  SEEN=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try: print('yes' if any(t['txid']=='$SPEND' for t in json.load(sys.stdin)['result']['transactions']) else 'no')
except: print('no')")
  [ "$SEEN" = "yes" ] && break; sleep 1
done
[ "$SEEN" = "yes" ] || fail "neutrino no sincronizó el envío $SPEND"

echo "### 8. aserciones: formato por-salida (Core) con receive del cambio"
# gettransaction: details con >=2 send y >=1 receive (el cambio), + fee
GT=$(SRV /wallet/cormorant "{\"id\":1,\"method\":\"gettransaction\",\"params\":[\"$SPEND\",true,true]}")
read -r NSEND NRECV HASFEE CHG_HAS_DESC AMT < <(echo "$GT" | python3 -I -c "
import sys,json
r=json.load(sys.stdin)['result']
d=r.get('details',[])
nsend=sum(1 for e in d if e['category']=='send')
nrecv=sum(1 for e in d if e['category']=='receive')
# el receive del cambio debe traer parent_descs con /1/*
chg_desc=any(e['category']=='receive' and any('/1/*' in pd for pd in e.get('parent_descs',[])) for e in d)
print(nsend, nrecv, ('yes' if 'fee' in r else 'no'), ('yes' if chg_desc else 'no'), round(r.get('amount',0),8))")
echo "  gettransaction: send=$NSEND receive=$NRECV fee=$HASFEE change_desc_/1/*=$CHG_HAS_DESC amount=$AMT"
[ "$NSEND" -ge 2 ] || fail "esperaba >=2 entradas 'send' (externo + cambio), tuve $NSEND"
[ "$NRECV" -ge 1 ] || fail "esperaba >=1 entrada 'receive' del cambio, tuve $NRECV (BUG: cambio no reconocido)"
[ "$HASFEE" = "yes" ] || fail "gettransaction de un envío debe traer 'fee'"
[ "$CHG_HAS_DESC" = "yes" ] || fail "la entrada receive del cambio debe traer parent_descs con /1/*"

# listsinceblock: para ese txid debe existir al menos una entrada receive (el cambio)
LSB_RECV=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
print(sum(1 for t in json.load(sys.stdin)['result']['transactions'] if t['txid']=='$SPEND' and t['category']=='receive'))")
[ "$LSB_RECV" -ge 1 ] || fail "listsinceblock no tiene la entrada receive del cambio para el envío"

echo
echo "PASS send-change: gettransaction send=$NSEND receive=$NRECV (cambio reconocido) amount=$AMT; listsinceblock receive_cambio=$LSB_RECV"
exit 0
