#!/usr/bin/env bash
#
# Integration test: a send replaced by another (RBF) must be reported the way
# Bitcoin Core reports it, so Cormorant drops the replaced one from Sparrow
# (bug: Nido left the replaced tx out of listsinceblock, so Cormorant kept it and
# Sparrow added it to the balance).
#
# A bitcoind descriptor wallet ('signer') holds the keys; the SAME descriptors are
# imported into Nido (watch-only). The signer makes a replaceable self-send A, which
# goes out through Nido's sendrawtransaction. C spends an output of A before the
# fee bump B replaces A and evicts C. The three sends go through Nido. We compare
# Nido's Activity, listsinceblock and gettransaction with the signer's view in Core:
#   before mining: A and B listed at 0 confirmations, A trusted=false, B trusted=true,
#                  each with walletconflicts=[the other]; getmempoolentry A fails, B not;
#   after mining B: A at confirmations -1 (sends only), trusted=false, walletconflicts=[B];
#                  B at 1 confirmation with walletconflicts=[A]; removed stays [].
# The same fields are compared with what the signer wallet itself (Core) reports.
# Exit 0 = pass, non-zero = fail.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"
WORK=$(mktemp -d)
TDIR="$WORK/core"
RPC_USER=test
RPC_PASS=$(python3 -I -c 'import secrets; print(secrets.token_urlsafe(24))')
read -r CORE_PORT P2P_PORT SRV_PORT < <(python3 -I -c '
import socket
listeners = [socket.socket() for _ in range(3)]
for listener in listeners:
    listener.bind(("127.0.0.1", 0))
print(*(listener.getsockname()[1] for listener in listeners))
')

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -qsS --noproxy '*' --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }
SRV_PID=""
CORE_PID=""
cleanup() {
  local pid
  for pid in "$SRV_PID" "$CORE_PID"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$WORK"
}
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }
LSB='{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}'

echo "### 1. regtest con filtros"
mkdir -p "$TDIR" "$WORK/nido" "$WORK/profile"
printf '{"host":"127.0.0.1","port":%d}\n' "$P2P_PORT" > "$WORK/nido/nodo-propio.json"
cat > "$TDIR/bitcoin.conf" <<CONF
regtest=1
server=1
txindex=1
blockfilterindex=1
peerblockfilters=1
fallbackfee=0.0001
listenonion=0
dnsseed=0
discover=0
[regtest]
port=$P2P_PORT
bind=127.0.0.1:$P2P_PORT
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcport=$CORE_PORT
rpcuser=$RPC_USER
rpcpassword=$RPC_PASS
CONF
"$BD" -datadir="$TDIR" >"$WORK/core.log" 2>&1 &
CORE_PID=$!
for i in $(seq 1 30); do BCLI getblockchaininfo >/dev/null 2>&1 && break; sleep 1; done
BCLI getblockchaininfo >/dev/null 2>&1 || fail "bitcoind no arrancó"
BCLI -named createwallet wallet_name=miner descriptors=true >/dev/null 2>&1
MADDR=$(BCLI -rpcwallet=miner getnewaddress)
BCLI generatetoaddress 101 "$MADDR" >/dev/null

echo "### 2. wallet 'signer' con claves"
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

echo "### 3. financiar signer (0.5) y confirmar"
SADDR=$(BCLI -rpcwallet=signer getnewaddress "" bech32)
FUND=$(BCLI -rpcwallet=miner sendtoaddress "$SADDR" 0.5)
BCLI generatetoaddress 6 "$MADDR" >/dev/null

echo "### 4. Nido + importar los descriptores de signer (watch-only)"
HOME="$WORK/profile" XDG_DATA_HOME="$WORK/profile" LOCALAPPDATA="$WORK/profile" NIDO_RPC_PASSWORD="$RPC_PASS" \
  "$NEUTRINO" --app --no-browser --data-dir "$WORK/nido" --listen-port "$SRV_PORT" \
  --rpc-user "$RPC_USER" --network regtest --tx-clearnet >"$WORK/nido.log" 2>&1 &
SRV_PID=$!
for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' 2>/dev/null | grep -q result && break; sleep 0.5; done
SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$S_EXT\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$S_INT\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null

# conf_of <txid>: the confirmations Nido lists for txid, or "none".
conf_of(){ SRV /wallet/cormorant "$LSB" | python3 -I -c "
import sys,json
try:
    c=[t['confirmations'] for t in json.load(sys.stdin)['result']['transactions'] if t['txid']=='$1']
    print(c[0] if c else 'none')
except Exception: print('none')"; }

echo "### 5. esperar a que Nido vea el ingreso"
for i in $(seq 1 60); do [ "$(conf_of "$FUND")" != "none" ] && break; sleep 1; done
[ "$(conf_of "$FUND")" != "none" ] || fail "Nido no sincronizó el ingreso inicial"

# The two replacement links describe direct double spends only. C is displaced
# with its parent but never spends the input consumed by B.
check_activity() {
  local id="$1" status="$2" replaces="${3:-}" replaced_by="${4:-}"
  SRV / "{\"id\":1,\"method\":\"gettransactionactivitydetail\",\"params\":[\"$id\"]}" |
    python3 -I -c '
import json, sys
row = json.load(sys.stdin)["result"]
txid, status, replaces, replaced_by = sys.argv[1:]
assert (row["txid"], row["state"]) == (txid, status), (row["txid"], row["state"])
assert row["replaces"] == ([replaces] if replaces else []), row["replaces"]
assert row["replaced_by"] == ([replaced_by] if replaced_by else []), row["replaced_by"]
' "$id" "$status" "$replaces" "$replaced_by"
}

echo "### 6. A: autoenvío reemplazable, emitido por Nido"
SELF=$(BCLI -rpcwallet=signer getnewaddress "" bech32)
A_HEX=$(BCLI -rpcwallet=signer -named send outputs="{\"$SELF\":0.1}" fee_rate=2 replaceable=true add_to_wallet=false | python3 -I -c "import sys,json; print(json.load(sys.stdin)['hex'])")
[ -n "$A_HEX" ] || fail "signer no creó A"
A=$(SRV /wallet/cormorant "{\"id\":1,\"method\":\"sendrawtransaction\",\"params\":[\"$A_HEX\"]}" | python3 -I -c "import sys,json; print(json.load(sys.stdin)['result'] or '')")
[ -n "$A" ] || fail "Nido no emitió A"
for i in $(seq 1 30); do BCLI getmempoolentry "$A" >/dev/null 2>&1 && break; sleep 1; done
BCLI getmempoolentry "$A" >/dev/null 2>&1 || fail "A no llegó al mempool de bitcoind"
# The signer wallet learns A from the mempool; wait for it, to bump it.
for i in $(seq 1 30); do BCLI -rpcwallet=signer gettransaction "$A" >/dev/null 2>&1 && break; sleep 1; done
echo "  A=$A"

# Core's wallet will not construct a fee bump after a child spends A. Sign B
# now but withhold it until both Nido and Core have seen C.
echo "### 7. preparar B y enviar primero la hija C"
B_PSBT=$(BCLI -rpcwallet=signer -named psbtbumpfee txid="$A" fee_rate=20 | python3 -I -c "import sys,json; print(json.load(sys.stdin)['psbt'])")
B_HEX=$(BCLI -rpcwallet=signer walletprocesspsbt "$B_PSBT" | python3 -I -c "import sys,json; r=json.load(sys.stdin); print(r.get('hex') or '')")
[ -n "$B_HEX" ] || fail "signer no creó B"
A_VOUT=$(BCLI decoderawtransaction "$A_HEX" | python3 -I -c '
import json, sys
outputs = json.load(sys.stdin)["vout"]
print(next(o["n"] for o in outputs if o["scriptPubKey"].get("address") == sys.argv[1]))
' "$SELF")
CHILD_ADDR=$(BCLI -rpcwallet=signer getnewaddress "" bech32)
C_RAW=$(BCLI createrawtransaction "[{\"txid\":\"$A\",\"vout\":$A_VOUT}]" "{\"$CHILD_ADDR\":0.099997}")
C_HEX=$(BCLI -rpcwallet=signer signrawtransactionwithwallet "$C_RAW" | python3 -I -c '
import json, sys
signed = json.load(sys.stdin)
assert signed["complete"]
print(signed["hex"])
')
C=$(SRV /wallet/cormorant "{\"id\":1,\"method\":\"sendrawtransaction\",\"params\":[\"$C_HEX\"]}" | python3 -I -c "import sys,json; print(json.load(sys.stdin)['result'] or '')")
[ -n "$C" ] || fail "Nido no emitió la hija C"
for i in $(seq 1 30); do BCLI getmempoolentry "$C" >/dev/null 2>&1 && break; sleep 1; done
BCLI getmempoolentry "$C" | python3 -I -c 'import json,sys; assert json.load(sys.stdin)["depends"] == [sys.argv[1]]' "$A"
[ "$(conf_of "$C")" = "0" ] || fail "Nido no reconoció la hija C sin confirmar"
SRV /wallet/cormorant "{\"id\":1,\"method\":\"getmempoolentry\",\"params\":[\"$C\"]}" | grep -q '"vsize"' || fail "C falta en la mempool de Nido"

check_activity "$A" unconfirmed || fail "A no está vigente antes del reemplazo"
check_activity "$C" unconfirmed || fail "C no está vigente antes del reemplazo"

echo "### B sustituye A y desplaza también a C"
B=$(SRV /wallet/cormorant "{\"id\":1,\"method\":\"sendrawtransaction\",\"params\":[\"$B_HEX\"]}" | python3 -I -c "import sys,json; print(json.load(sys.stdin)['result'] or '')")
[ -n "$B" ] || fail "Nido no emitió B"
for i in $(seq 1 30); do BCLI getmempoolentry "$B" >/dev/null 2>&1 && break; sleep 1; done
BCLI getmempoolentry "$B" >/dev/null 2>&1 || fail "B no reemplazó a A en bitcoind"
BCLI getmempoolentry "$A" >/dev/null 2>&1 && fail "A sigue en el mempool de bitcoind"
BCLI getmempoolentry "$C" >/dev/null 2>&1 && fail "C sigue en el mempool de bitcoind"
for i in $(seq 1 30); do BCLI -rpcwallet=signer gettransaction "$B" >/dev/null 2>&1 && break; sleep 1; done
echo "  B=$B"

# shape <rpc-json-of-listsinceblock> <txid>: confirmations, trusted, conflicts, categories of txid.
SHAPE='
import sys,json
r=json.load(sys.stdin)["result"]
txid=sys.argv[1]
es=[t for t in r["transactions"] if t["txid"]==txid]
if not es: print("missing"); sys.exit()
conf=sorted({t["confirmations"] for t in es})
trusted=sorted({str(t.get("trusted")) for t in es})
wc=sorted({",".join(t["walletconflicts"]) for t in es})
cats=sorted({t["category"] for t in es})
print("conf=%s trusted=%s walletconflicts=%s categories=%s removed=%s" % (conf, trusted, wc, cats, r.get("removed")))
'
nido_shape(){ SRV /wallet/cormorant "$LSB" | python3 -I -c "$SHAPE" "$1"; }
core_shape(){ BCLI -rpcwallet=signer listsinceblock "" 1 true true true | python3 -I -c "import sys,json; print(json.dumps({'result': json.load(sys.stdin)}))" | python3 -I -c "$SHAPE" "$1"; }
# gt <txid>: confirmations, trusted and walletconflicts of Nido's gettransaction.
gt(){ SRV /wallet/cormorant "{\"id\":1,\"method\":\"gettransaction\",\"params\":[\"$1\",true,false]}" | python3 -I -c "
import sys,json
r=json.load(sys.stdin)['result']
print('conf=%s trusted=%s walletconflicts=%s' % (r['confirmations'], r.get('trusted'), ','.join(r['walletconflicts'])))"; }

# A descendant evicted with its parent has no direct wallet conflict. Before
# mining, Core identifies B separately as its indirect mempool conflict.
check_child() {
  local conf="$1" indirect="$2" nido_tx core_tx
  nido_tx=$(SRV /wallet/cormorant "{\"id\":1,\"method\":\"gettransaction\",\"params\":[\"$C\"]}" | python3 -I -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["result"]))')
  core_tx=$(BCLI -rpcwallet=signer gettransaction "$C")
  python3 -I -c '
import json, sys
nido, core = map(json.loads, sys.argv[1:3])
for tx in (nido, core):
    assert tx["confirmations"] == int(sys.argv[3]), tx["confirmations"]
    assert tx["trusted"] is False and tx["walletconflicts"] == []
    assert tx["mempoolconflicts"] == ([sys.argv[4]] if sys.argv[4] else []), tx["mempoolconflicts"]
' "$nido_tx" "$core_tx" "$conf" "$indirect" || return 1
  local nido_row core_row
  nido_row=$(nido_shape "$C")
  core_row=$(core_shape "$C")
  [ "$nido_row" != "missing" ] && [ "$nido_row" = "$core_row" ] || return 1
  check_activity "$C" replaced
}

echo "### 8. antes de minar: forma de Core"
for i in $(seq 1 20); do [ "$(nido_shape "$A")" != "missing" ] && break; sleep 0.5; done
NA=$(nido_shape "$A"); NB=$(nido_shape "$B"); CA=$(core_shape "$A"); CB=$(core_shape "$B")
echo "  Nido A: $NA"; echo "  Core A: $CA"; echo "  Nido B: $NB"; echo "  Core B: $CB"
[ "$NA" = "conf=[0] trusted=['False'] walletconflicts=['$B'] categories=['receive', 'send'] removed=[]" ] || fail "A antes de minar: $NA"
[ "$NB" = "conf=[0] trusted=['True'] walletconflicts=['$A'] categories=['receive', 'send'] removed=[]" ] || fail "B antes de minar: $NB"
[ "$NA" = "$CA" ] || fail "A antes de minar difiere de Core"
[ "$NB" = "$CB" ] || fail "B antes de minar difiere de Core"
[ "$(gt "$A")" = "conf=0 trusted=False walletconflicts=$B" ] || fail "gettransaction A: $(gt "$A")"
[ "$(gt "$B")" = "conf=0 trusted=True walletconflicts=$A" ] || fail "gettransaction B: $(gt "$B")"
SRV /wallet/cormorant "{\"id\":1,\"method\":\"getmempoolentry\",\"params\":[\"$A\"]}" | grep -q '"code":-5' || fail "getmempoolentry de A no da -5"
SRV /wallet/cormorant "{\"id\":1,\"method\":\"getmempoolentry\",\"params\":[\"$B\"]}" | grep -q '"vsize"' || fail "getmempoolentry de B falla"

SRV /wallet/cormorant "{\"id\":1,\"method\":\"getmempoolentry\",\"params\":[\"$C\"]}" | grep -q '"code":-5' || fail "C sigue en la mempool de Nido"
check_child 0 "$B" || fail "C difiere de Core o aparece como reemplazo directo antes de minar"
check_activity "$A" replaced "" "$B" || fail "Actividad no enlaza A con B"
check_activity "$B" unconfirmed "$A" || fail "Actividad no enlaza B con A"

echo "### 9. minar B y esperar a que Nido lo vea"
BCLI generatetoaddress 1 "$MADDR" >/dev/null
for i in $(seq 1 60); do [ "$(conf_of "$B")" = "1" ] && break; sleep 1; done
[ "$(conf_of "$B")" = "1" ] || fail "Nido no vio B confirmada"

echo "### 10. después de minar: forma de Core"
NA=$(nido_shape "$A"); NB=$(nido_shape "$B"); CA=$(core_shape "$A"); CB=$(core_shape "$B")
echo "  Nido A: $NA"; echo "  Core A: $CA"; echo "  Nido B: $NB"; echo "  Core B: $CB"
[ "$NA" = "conf=[-1] trusted=['False'] walletconflicts=['$B'] categories=['send'] removed=[]" ] || fail "A tras minar: $NA"
[ "$NB" = "conf=[1] trusted=['None'] walletconflicts=['$A'] categories=['receive', 'send'] removed=[]" ] || fail "B tras minar: $NB"
[ "$NA" = "$CA" ] || fail "A tras minar difiere de Core"
[ "$NB" = "$CB" ] || fail "B tras minar difiere de Core"
[ "$(gt "$A")" = "conf=-1 trusted=False walletconflicts=$B" ] || fail "gettransaction A: $(gt "$A")"
[ "$(gt "$B")" = "conf=1 trusted=None walletconflicts=$A" ] || fail "gettransaction B: $(gt "$B")"

check_child -1 "" || fail "C difiere de Core o aparece como reemplazo directo después de minar"
check_activity "$A" replaced "" "$B" || fail "Actividad perdió el enlace de A al confirmar B"
check_activity "$B" confirmed "$A" || fail "Actividad perdió el enlace de B a A"

TXS=$(SRV / '{"id":1,"method":"getscanstatus","params":[]}' | python3 -I -c "import sys,json; print(json.load(sys.stdin)['result'][0]['txs'])")
[ "$TXS" = "2" ] || fail "la página cuenta $TXS txs; esperaba 2 (ingreso y B)"

echo
echo "PASS rbf: Core y Nido concuerdan sobre A, su hija C y su reemplazo B antes y después de la confirmación, txs=$TXS"
exit 0
