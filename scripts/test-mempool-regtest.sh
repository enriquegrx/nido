#!/usr/bin/env bash
#
# Deterministic, offline integration test for the mempool listener (phase C3).
#
# Spins up a regtest bitcoind serving compact block filters, syncs a known
# descriptor through the neutrino bridge, then broadcasts an UNCONFIRMED payment
# (sendtoaddress WITHOUT mining) to one of the wallet's addresses and asserts the
# bridge surfaces it via Kyoto gossip: as a confirmations=0 entry in
# listsinceblock, in getrawmempool, counted by getmempoolinfo, and described by
# getmempoolentry. No public peers, no external network.
#
# Prereqs (gitignored): bin/bitcoin-31.1/bin/{bitcoind,bitcoin-cli}, target/debug/neutrino.
# Exit 0 = pass, non-zero = fail.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"
BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"
TDIR="$ROOT/test-regtest"
SRV_PORT=18558
RPC_USER=test RPC_PASS=test

TPUB="tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G"
DESC_EXT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/0/*)"
DESC_INT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/1/*)"
UNCONF_BTC="0.42000000"

BCLI(){ "$BCLI_BIN" -datadir="$TDIR" "$@"; }
SRV(){ curl -s --max-time 10 --user "$RPC_USER:$RPC_PASS" -H Content-Type:application/json \
  --data-binary "$2" "http://127.0.0.1:$SRV_PORT$1"; }

SRV_PID=""
cleanup(){
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
  BCLI stop >/dev/null 2>&1
  sleep 1
}
trap cleanup EXIT
fail(){ echo "FAIL: $1"; exit 1; }
cks(){ BCLI getdescriptorinfo "$1" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['checksum'])"; }

echo "### 1. regtest fresco con filtros"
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

echo "### 2. historial confirmado (0.5 en la dir 0) para que el motor sincronice"
BCLI -named createwallet wallet_name=miner descriptors=true >/dev/null 2>&1
MADDR=$(BCLI -rpcwallet=miner getnewaddress)
BCLI generatetoaddress 101 "$MADDR" >/dev/null
CS=$(cks "$DESC_EXT")
ADDR0=$(BCLI deriveaddresses "$DESC_EXT#$CS" '[0,0]' | python3 -I -c "import sys,json;print(json.load(sys.stdin)[0])")
ADDR100=$(BCLI deriveaddresses "$DESC_EXT#$CS" '[100,100]' | python3 -I -c "import sys,json;print(json.load(sys.stdin)[0])")
BCLI -rpcwallet=miner sendtoaddress "$ADDR0" 0.5 >/dev/null
BCLI generatetoaddress 6 "$MADDR" >/dev/null

echo "### 3. servidor neutrino (regtest, peer 127.0.0.1)"
"$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" \
  --network regtest --peers 127.0.0.1 >/dev/null 2>&1 &
SRV_PID=$!
for i in $(seq 1 20); do
  SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5
done

echo "### 4. flujo Cormorant: createwallet + importdescriptors"
SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$DESC_EXT\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$DESC_INT\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null

echo "### 5. esperar a que el motor sincronice (tx confirmada visible)"
SYNCED=0
for i in $(seq 1 40); do
  N=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try: print(len(json.load(sys.stdin)['result']['transactions']))
except: print(0)")
  if [ "$N" -ge 1 ]; then SYNCED=1; break; fi
  sleep 1
done
[ "$SYNCED" = "1" ] || fail "el motor no sincronizó la tx confirmada (sync base falló)"
echo "  motor sincronizado, txs confirmadas=$N"

echo "### 6. broadcast de tx NO confirmada a la dir 100 (sin minar)"
UTXID=$(BCLI -rpcwallet=miner sendtoaddress "$ADDR100" "$UNCONF_BTC")
[ -n "$UTXID" ] || fail "sendtoaddress no devolvió txid"
echo "  txid no confirmada=$UTXID (en mempool de bitcoind, NO minada)"

echo "### 7. esperar a que el gossip de Kyoto la entregue"
SEEN=0
for i in $(seq 1 40); do
  R=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}')
  HIT=$(echo "$R" | python3 -I -c "
import sys,json
try:
  ts=json.load(sys.stdin)['result']['transactions']
  for t in ts:
    if t['txid']=='$UTXID' and t['confirmations']==0: print('yes'); break
  else: print('no')
except: print('no')")
  if [ "$HIT" = "yes" ]; then SEEN=1; break; fi
  sleep 1
done

echo "### 8. aserciones C3"
[ "$SEEN" = "1" ] || fail "la tx no confirmada NO apareció en listsinceblock con confirmations=0 (gossip no la entregó)"
# getrawmempool contiene el txid
IN_MP=$(SRV /wallet/cormorant '{"id":1,"method":"getrawmempool","params":[]}' | python3 -I -c "import sys,json;print('yes' if '$UTXID' in json.load(sys.stdin)['result'] else 'no')")
[ "$IN_MP" = "yes" ] || fail "getrawmempool no contiene el txid no confirmado"
# getmempoolinfo size >= 1
MP_SIZE=$(SRV /wallet/cormorant '{"id":1,"method":"getmempoolinfo","params":[]}' | python3 -I -c "import sys,json;print(json.load(sys.stdin)['result']['size'])")
[ "$MP_SIZE" -ge 1 ] || fail "getmempoolinfo.size=$MP_SIZE, esperaba >=1"
# getmempoolentry devuelve una entrada con vsize>0
VSIZE=$(SRV /wallet/cormorant "{\"id\":1,\"method\":\"getmempoolentry\",\"params\":[\"$UTXID\"]}" | python3 -I -c "
import sys,json
try: print(json.load(sys.stdin)['result']['vsize'])
except: print(0)")
[ "$VSIZE" -gt 0 ] || fail "getmempoolentry no devolvió vsize>0 (vsize=$VSIZE)"
# el importe y categoría de la no confirmada son correctos
AMT=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
for t in json.load(sys.stdin)['result']['transactions']:
  if t['txid']=='$UTXID': print(t['amount'], t['category']); break")
echo "  no confirmada: amount+category=$AMT vsize=$VSIZE mempool_size=$MP_SIZE"
python3 -I -c "exit(0 if abs(float('$(echo $AMT | cut -d' ' -f1)')-float('$UNCONF_BTC'))<1e-8 else 1)" \
  || fail "importe de la tx no confirmada incorrecto: $AMT"

echo
echo "PASS C3: unconfirmed tx surfaced (listsinceblock conf=0, getrawmempool, getmempoolinfo=$MP_SIZE, getmempoolentry vsize=$VSIZE)"
exit 0
