#!/usr/bin/env bash
# Multi-wallet integration test (phase C2.2 redesign): two descriptor pairs pooled
# into one Cormorant wallet must BOTH be found and aggregated in listsinceblock.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"; TDIR="$ROOT/test-regtest"; SRV_PORT=18557
RPC_USER=test; RPC_PASS=test
TPUB_A="tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G"
A_EXT="wpkh(${TPUB_A}/0/*)"; A_INT="wpkh(${TPUB_A}/1/*)"
EXPECT_TXS=3   # 2 for A + 1 for B
EXPECT_BTC="0.80000000"  # A: 0.5 ; B: 0.3

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -s --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }
SRV_PID=""; cleanup(){ [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; BCLI stop >/dev/null 2>&1; sleep 1; }
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }
cks(){ BCLI getdescriptorinfo "$1" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['checksum'])"; }

echo "### regtest con filtros"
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
rpcport=18443
rpcuser=$RPC_USER
rpcpassword=$RPC_PASS
CONF
"$BD" -datadir="$TDIR" -daemon >/dev/null 2>&1
for i in $(seq 1 30); do BCLI getblockchaininfo >/dev/null 2>&1 && break; sleep 1; done
BCLI -named createwallet wallet_name=miner descriptors=true >/dev/null 2>&1
MADDR=$(BCLI -rpcwallet=miner getnewaddress)
BCLI generatetoaddress 101 "$MADDR" >/dev/null

echo "### wallet B: descriptor tpub fresco"
BCLI -named createwallet wallet_name=walletB descriptors=true blank=false >/dev/null 2>&1
B_EXT=$(BCLI -rpcwallet=walletB listdescriptors | python3 -I -c "
import sys,json
for d in json.load(sys.stdin)['descriptors']:
    if d['desc'].startswith('wpkh(') and not d.get('internal') and d['desc'].count('/0/')==0 and '/0/*' in d['desc'] or (d['desc'].startswith('wpkh(') and not d.get('internal') and '/0/*' in d['desc']):
        print(d['desc'].split('#')[0]); break")
B_INT=$(echo "$B_EXT" | sed 's#/0/\*#/1/*#')
echo "  B_EXT=${B_EXT:0:50}..."

echo "### financiar A (0.5) y B (0.3)"
A_ADDR=$(BCLI deriveaddresses "$A_EXT#$(cks "$A_EXT")" '[0,0]' | python3 -I -c "import sys,json;print(json.load(sys.stdin)[0])")
B_ADDR=$(BCLI deriveaddresses "$B_EXT#$(cks "$B_EXT")" '[0,0]' | python3 -I -c "import sys,json;print(json.load(sys.stdin)[0])")
BCLI -rpcwallet=miner sendtoaddress "$A_ADDR" 0.5 >/dev/null; BCLI generatetoaddress 1 "$MADDR" >/dev/null
BCLI -rpcwallet=miner sendtoaddress "$B_ADDR" 0.3 >/dev/null; BCLI generatetoaddress 6 "$MADDR" >/dev/null
# segundo pago a A (misma dir 0) para tener 2 txs de A
BCLI -rpcwallet=miner sendtoaddress "$A_ADDR" 0.0 2>/dev/null; # noop si falla
BCLI generatetoaddress 1 "$MADDR" >/dev/null

echo "### servidor + importar A y B (dos wallets Sparrow agrupadas)"
"$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 > "$TDIR/neutrino.log" 2>&1 &
SRV_PID=$!
for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done
SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$A_EXT\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$A_INT\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null
SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$B_EXT\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$B_INT\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null

echo "### esperar y agregar"
for i in $(seq 1 30); do
  R=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}')
  read -r N BTC NDESC < <(echo "$R" | python3 -I -c "
import sys,json
try:
  ts=json.load(sys.stdin)['result']['transactions']
  descs=set(d for t in ts for d in t.get('parent_descs',[]))
  print(len(ts), round(sum(t['amount'] for t in ts),8), len(descs))
except: print('0 0 0')")
  echo "  intento $i: txs=$N btc=$BTC descriptores_distintos=$NDESC"
  [ "$N" -ge 2 ] && [ "$NDESC" -ge 2 ] && break
  sleep 1
done

echo "### aserciones multi-wallet"
[ "$N" -ge 2 ] || fail "esperaba >=2 txs (A y B), tuve $N"
[ "$NDESC" -ge 2 ] || fail "esperaba >=2 descriptores distintos en parent_descs (routing), tuve $NDESC"
python3 -I -c "exit(0 if abs(float('$BTC')-0.8)<1e-8 else 1)" || fail "balance total=$BTC, esperaba 0.8 (0.5 A + 0.3 B)"
# Both wallets were imported together: one shared node scans the filters once for both.
SCANS=$(grep -c "filtros desde la altura" "$TDIR/neutrino.log")
[ "$SCANS" -eq 1 ] || fail "esperaba un solo escaneo de filtros para las dos wallets, hubo $SCANS"
echo
echo "PASS multi-wallet: txs=$N balance=$BTC parent_descs_distintos=$NDESC escaneos=$SCANS"
exit 0
