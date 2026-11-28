#!/usr/bin/env bash
#
# Scenario "headers retry": Nido starts before bitcoind, so its header chain fails at first.
# A wallet imported meanwhile is not held back: it starts where its address type begins (here,
# regtest, genesis) and finds its funds. The header chain is tried again until bitcoind is up,
# and a wallet imported after that starts from its birthday, derived from the headers.
# The first 101 blocks are mined 10 h in the past, so a birthday of an hour ago maps to a
# height above genesis: only a start derived from the headers gets there.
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
import(){ # $1 = external descriptor, $2 = change descriptor, $3 = timestamp
  SRV /wallet/cormorant '{"id":1,"method":"createwallet","params":["cormorant"]}' >/dev/null
  SRV /wallet/cormorant "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"$1\",\"active\":true,\"internal\":false,\"timestamp\":$3,\"range\":1000},{\"desc\":\"$2\",\"active\":false,\"internal\":true,\"timestamp\":$3,\"range\":1000}]]}" >/dev/null
}
# The txids Nido lists as received.
received(){ SRV /wallet/cormorant '{"id":1,"method":"listsinceblock","params":[null,1,true,true,true]}' | python3 -I -c "
import sys,json
try: print(' '.join(t['txid'] for t in json.load(sys.stdin)['result']['transactions'] if t['category']=='receive'))
except: print('')"; }
LOG="$TDIR/neutrino.log"

echo "### 1. Nido arranca antes que bitcoind: la cadena de cabeceras falla"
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
"$NEUTRINO" --listen-port $SRV_PORT --rpc-user "$RPC_USER" --rpc-password "$RPC_PASS" --network regtest --peers 127.0.0.1 > "$LOG" 2>&1 & SRV_PID=$!
for i in $(seq 1 60); do grep -q "nodo de cabeceras detenido" "$LOG" && break; sleep 1; done
grep -q "nodo de cabeceras detenido" "$LOG" || fail "la cadena de cabeceras no falló sin bitcoind"

echo "### 2. bitcoind arranca: 101 bloques de hace 10 h, luego el pago a A"
"$BD" -datadir="$TDIR" -daemon >/dev/null 2>&1
for i in $(seq 1 30); do BCLI getblockchaininfo >/dev/null 2>&1 && break; sleep 1; done
# The wallets are born in the past too: a wallet ignores blocks older than its keys.
BCLI setmocktime $(( $(date +%s) - 36000 ))
BCLI -named createwallet wallet_name=miner descriptors=true >/dev/null 2>&1
BCLI -named createwallet wallet_name=walletB descriptors=true >/dev/null 2>&1
MADDR=$(BCLI -rpcwallet=miner getnewaddress); BCLI generatetoaddress 101 "$MADDR" >/dev/null
PAST_TIP=$(BCLI getblockcount)
BCLI setmocktime 0
A_FUND=$(BCLI -rpcwallet=miner sendtoaddress "$(addr "$A_EXT" 0)" 0.5); BCLI generatetoaddress 1 "$MADDR" >/dev/null
[ -n "$A_FUND" ] || fail "no se pudo pagar a A"

echo "### 3. A se importa sin cadena de cabeceras"
import "$A_EXT" "$A_INT" 0
for i in $(seq 1 60); do [[ "$(received)" == *"$A_FUND"* ]] && break; sleep 1; done
[[ "$(received)" == *"$A_FUND"* ]] || fail "A no encontró su pago sin cadena de cabeceras"
grep -q "sin cadena de cabeceras; recupero desde la altura 0" "$LOG" || fail "A no empezó desde el suelo de su tipo (génesis en regtest)"

echo "### 4. la cadena de cabeceras se reintenta y se sincroniza"
for i in $(seq 1 120); do grep -q "cabeceras sincronizadas hasta" "$LOG" && break; sleep 1; done
grep -q "cabeceras sincronizadas hasta" "$LOG" || fail "la cadena de cabeceras no se reintentó tras arrancar bitcoind"

echo "### 5. B, importada después, empieza en su fecha"
read -r B_EXT B_INT < <(BCLI -rpcwallet=walletB listdescriptors | python3 -I -c "
import sys,json
d={x['desc'].split('#')[0]: x.get('internal',False) for x in json.load(sys.stdin)['descriptors'] if x['desc'].startswith('wpkh(')}
print(next(k for k,v in d.items() if not v), next(k for k,v in d.items() if v))")
BCLI generatetoaddress 5 "$MADDR" >/dev/null
B_FUND=$(BCLI -rpcwallet=miner sendtoaddress "$(BCLI -rpcwallet=walletB getnewaddress)" 0.3); BCLI generatetoaddress 1 "$MADDR" >/dev/null
[ -n "$B_FUND" ] || fail "no se pudo pagar a B"
import "$B_EXT" "$B_INT" $(( $(date +%s) - 3600 ))
for i in $(seq 1 60); do [[ "$(received)" == *"$B_FUND"* ]] && break; sleep 1; done
[[ "$(received)" == *"$B_FUND"* ]] || fail "B no encontró su pago"
B_FROM=$(sed -n 's/.*birthday At([0-9]*) (suelo 0) -> escaneo desde \([0-9]*\).*/\1/p' "$LOG" | tail -1)
[ -n "$B_FROM" ] || fail "B no calculó su altura de inicio con la cadena de cabeceras"
[ "$B_FROM" -ge "$PAST_TIP" ] || fail "B empezó en $B_FROM, por debajo de los bloques de hace 10 h ($PAST_TIP): no usó la cadena de cabeceras"

echo
echo "PASS cabeceras reintentadas: A sin cadena desde 0, B con cadena desde $B_FROM (bloques antiguos hasta $PAST_TIP)"
exit 0
