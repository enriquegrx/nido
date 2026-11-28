#!/usr/bin/env bash
#
# Scenario "parallel gaps": wallet A is synced by the shared scan; wallets B, C and D join
# later, one after another, each with a payment below where the scan already is. Their gaps
# are filled at once, each by a node of its own: one fill held for good by a test hook must
# not keep the other two waiting in the queue.
# Exit 0 = pass, non-zero = fail.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"; BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"; TDIR="$ROOT/test-regtest"; SRV_PORT=18561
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

echo "### 1. regtest con filtros; B, C y D se pagan pronto, A después"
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
declare -A EXT INT FUND
for w in B C D; do
  BCLI -named createwallet wallet_name=wallet$w descriptors=true >/dev/null 2>&1
  read -r EXT[$w] INT[$w] < <(BCLI -rpcwallet=wallet$w listdescriptors | python3 -I -c "
import sys,json
d={x['desc'].split('#')[0]: x.get('internal',False) for x in json.load(sys.stdin)['descriptors'] if x['desc'].startswith('wpkh(')}
print(next(k for k,v in d.items() if not v), next(k for k,v in d.items() if v))")
  FUND[$w]=$(BCLI -rpcwallet=miner sendtoaddress "$(BCLI -rpcwallet=wallet$w getnewaddress)" 0.3); BCLI generatetoaddress 1 "$MADDR" >/dev/null
done
BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 0)" 0.5 >/dev/null; BCLI generatetoaddress 6 "$MADDR" >/dev/null

echo "### 2. A sincroniza sola"
# The first gap fill to reach this height stops there for good: the others must not wait for it.
env NIDO_TEST_GAP_HOLD_AT=103 "$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 > "$TDIR/neutrino.log" 2>&1 & SRV_PID=$!
for i in $(seq 1 20); do SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5; done
import "$A_EXT" "$A_INT"
for i in $(seq 1 40); do [ -n "$(listed receive)" ] && break; sleep 1; done
[ -n "$(listed receive)" ] || fail "A no sincronizó"

echo "### 3. B, C y D llegan tarde, una tras otra"
for w in B C D; do import "${EXT[$w]}" "${INT[$w]}"; done
states(){ SRV / '{"id":1,"method":"getscanstatus","params":[]}' | python3 -I -c "import sys,json;print(' '.join(sorted(w['state'] for w in json.load(sys.stdin)['result'])))"; }
for i in $(seq 1 90); do STATE=$(states); [ "$STATE" = "filling synced synced synced" ] && break; sleep 1; done

echo "### 4. aserciones"
grep -q "prueba: el relleno se detiene en la altura 103" "$TDIR/neutrino.log" || fail "ningún relleno se detuvo en la altura de prueba"
[ "$STATE" = "filling synced synced synced" ] || fail "estado de las wallets: '$STATE', esperaba 'filling synced synced synced': un relleno parado no debe hacer esperar a los demás"
FILLS=$(grep -c "rellenando las alturas" "$TDIR/neutrino.log" || true)
[ "$FILLS" -ge 3 ] || fail "solo arrancaron $FILLS rellenos para 3 wallets tardías"
RECEIVES=$(listed receive); FOUND=0
for w in B C D; do [[ "$RECEIVES" == *"${FUND[$w]}"* ]] && FOUND=$((FOUND + 1)); done
[ "$FOUND" -ge 2 ] || fail "solo $FOUND de las wallets tardías encontraron su pago"

echo
echo "PASS rellenos en paralelo: con uno parado, las otras dos wallets tardías se sincronizaron ($FILLS rellenos, $FOUND pagos encontrados)"
exit 0
