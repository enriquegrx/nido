#!/usr/bin/env bash
#
# Deterministic, offline integration test for the neutrino bridge (phase C test harness).
#
# Spins up a fresh regtest bitcoind that SERVES compact block filters
# (blockfilterindex=1 + peerblockfilters=1), funds a fixed watch-only descriptor at
# known heights, then drives the neutrino RPC server exactly as Cormorant would
# (createwallet -> importdescriptors -> poll) and asserts the engine finds the known
# balance and transactions over P2P — no public peers, no external network.
#
# Prereqs (present locally, gitignored): bin/bitcoin-31.1/bin/{bitcoind,bitcoin-cli},
# and the built target/debug/neutrino. Run from the repo root.
#
# Exit 0 = pass, non-zero = fail.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
BITCOIN_BIN="${BITCOIN_BIN:-bin/bitcoin-31.1/bin}"
BD="$BITCOIN_BIN/bitcoind"
BCLI_BIN="$BITCOIN_BIN/bitcoin-cli"
NEUTRINO="${NEUTRINO_BIN:-target/debug/neutrino}"
TDIR="$ROOT/test-regtest"
SRV_PORT=18556
RPC_USER=test RPC_PASS=test

# Fixed test descriptor (tpub -> bcrt addresses on regtest).
TPUB="tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G"
DESC_EXT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/0/*)"
DESC_INT="wpkh([a59e0e76/84h/1h/0h]${TPUB}/1/*)"
EXPECT_BTC="0.87500000"
EXPECT_TXS=3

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

echo "### 2. historial conocido (0.5@+, 0.25@+, 0.125@+)"
BCLI -named createwallet wallet_name=miner descriptors=true >/dev/null 2>&1
MADDR=$(BCLI -rpcwallet=miner getnewaddress)
BCLI generatetoaddress 101 "$MADDR" >/dev/null
CS=$(BCLI getdescriptorinfo "$DESC_EXT" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['checksum'])")
ADDRS=$(BCLI deriveaddresses "$DESC_EXT#$CS" '[0,2]')
python3 -I - "$BCLI_BIN" "$TDIR" "$ADDRS" "$MADDR" <<'PY'
import sys,subprocess,json
bcli=[sys.argv[1],"-datadir="+sys.argv[2]]; addrs=json.loads(sys.argv[3]); maddr=sys.argv[4]
def cli(*a): return subprocess.check_output(bcli+list(a)).decode().strip()
for a,amt in zip(addrs,["0.5","0.25","0.125"]):
    cli("-rpcwallet=miner","sendtoaddress",a,amt); cli("generatetoaddress","1",maddr); cli("generatetoaddress","5",maddr)
PY

echo "### 3. servidor neutrino (regtest, peer 127.0.0.1, nacimiento génesis)"
"$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" \
  --network regtest --peers 127.0.0.1 >/dev/null 2>&1 &
SRV_PID=$!
for i in $(seq 1 20); do
  SRV / '{"id":1,"method":"getnetworkinfo","params":[]}' | grep -q result && break; sleep 0.5
done
# Before any wallet: getblockchaininfo reports the header chain tip, as bitcoind does,
# with initialblockdownload until the headers are synced.
for i in $(seq 1 40); do
  read -r PRE_IBD PRE_BLOCKS PRE_BEST < <(SRV / '{"id":1,"method":"getblockchaininfo","params":[]}' | python3 -I -c "import sys,json;r=json.load(sys.stdin)['result'];print(r['initialblockdownload'],r['blocks'],r['bestblockhash'])")
  [ "$PRE_IBD" = "False" ] && break; sleep 0.5
done
[ "$PRE_IBD" = "False" ] || fail "getblockchaininfo sin wallet sigue en initialblockdownload"
[ "$PRE_BLOCKS $PRE_BEST" = "$(BCLI getblockcount) $(BCLI getbestblockhash)" ] || fail "getblockchaininfo sin wallet: blocks/bestblockhash=$PRE_BLOCKS/$PRE_BEST, bitcoind $(BCLI getblockcount)/$(BCLI getbestblockhash)"

echo "### 4. flujo Cormorant: createwallet + importdescriptors"
SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$DESC_EXT\",\"active\":true,\"internal\":false,\"timestamp\":0,\"range\":1000},{\"desc\":\"$DESC_INT\",\"active\":false,\"internal\":true,\"timestamp\":0,\"range\":1000}]]}" >/dev/null

echo "### 5. esperar sync y leer listsinceblock"
GOT_TXS=0; GOT_BTC="0"
for i in $(seq 1 30); do
  R=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}')
  read -r GOT_TXS GOT_BTC < <(echo "$R" | python3 -I -c "
import sys,json
try:
  ts=json.load(sys.stdin)['result']['transactions']
  print(len(ts), round(sum(t['amount'] for t in ts),8))
except: print('0 0')")
  [ "$GOT_TXS" = "$EXPECT_TXS" ] && break
  sleep 1
done

echo "### 6. aserciones"
[ "$GOT_TXS" = "$EXPECT_TXS" ] || fail "listsinceblock txs=$GOT_TXS, esperado $EXPECT_TXS"
python3 -I -c "exit(0 if abs(float('$GOT_BTC')-float('$EXPECT_BTC'))<1e-8 else 1)" || fail "balance=$GOT_BTC, esperado $EXPECT_BTC"
# getblockheader: altura real, no génesis
BH=$(SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "import sys,json;print(json.load(sys.stdin)['result']['transactions'][0]['blockhash'])")
GBH_HEIGHT=$(SRV /wallet/cormorant "{\"id\":1,\"method\":\"getblockheader\",\"params\":[\"$BH\",true]}" | python3 -I -c "import sys,json;print(json.load(sys.stdin)['result']['height'])")
[ "$GBH_HEIGHT" != "0" ] || fail "getblockheader devolvió altura 0 (stub génesis)"
# listdescriptors: range como array
RANGE_OK=$(SRV /wallet/cormorant '{"id":1,"method":"listdescriptors","params":[false]}' | python3 -I -c "import sys,json;r=json.load(sys.stdin)['result']['descriptors'][0]['range'];print('yes' if isinstance(r,list) else 'no')")
[ "$RANGE_OK" = "yes" ] || fail "listdescriptors range no es array"
# getblockchaininfo: time y mediantime del mejor bloque, iguales a los de bitcoind
read -r BEST N_TIME N_MTP < <(SRV / '{"id":1,"method":"getblockchaininfo","params":[]}' | python3 -I -c "import sys,json;r=json.load(sys.stdin)['result'];print(r['bestblockhash'],r['time'],r['mediantime'])")
read -r C_TIME C_MTP < <(BCLI getblockheader "$BEST" | python3 -I -c "import sys,json;r=json.load(sys.stdin);print(r['time'],r['mediantime'])")
[ "$N_TIME $N_MTP" = "$C_TIME $C_MTP" ] || fail "getblockchaininfo time/mediantime=$N_TIME/$N_MTP, bitcoind $C_TIME/$C_MTP"

echo
echo "PASS: txs=$GOT_TXS balance=$GOT_BTC getblockheader.height=$GBH_HEIGHT range=array mediantime=$N_MTP"
exit 0
