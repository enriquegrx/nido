#!/usr/bin/env bash
#
# Live (network) test: a client that gives up on importdescriptors after 3 s, while
# Nido is still syncing headers on signet, must not lose the import — the engine has
# to start anyway. Needs internet (public signet peers via DNS); not deterministic in
# timing, unlike the regtest suites. Run from the repo root after `cargo build`.
set -u
BIN=${BIN:-target/debug/neutrino}
D=$(mktemp -d); PORT=28342; LOG=$(mktemp)
XPUB=tpubDCkwqDKE5SnauJCXvZUUWYATRi6q2JFs3kTobbVdTFpEh2v5GaUWyf1uPAmHnDMG3jYQ3JCPgbwzAvqYj7BHaDChRVF4nq6wqk14P92LpPo
$BIN --listen-port $PORT --rpc-user u --rpc-password p --network signet --data-dir $D >$LOG 2>&1 & PID=$!
sleep 2
curl -s -u u:p -d '{"id":1,"method":"createwallet","params":["cormorant"]}' http://127.0.0.1:$PORT/ >/dev/null
curl -s --max-time 3 -u u:p -d "{\"id\":1,\"method\":\"importdescriptors\",\"params\":[[{\"desc\":\"wpkh($XPUB/0/*)\",\"active\":true,\"internal\":false,\"timestamp\":\"now\",\"range\":100},{\"desc\":\"wpkh($XPUB/1/*)\",\"active\":true,\"internal\":true,\"timestamp\":\"now\",\"range\":100}]]}" http://127.0.0.1:$PORT/wallet/cormorant >/dev/null
echo "curl salió con $? (28 = cortado por tiempo)"
for _ in $(seq 1 60); do grep -q "motor Kyoto arrancado" $LOG && break; sleep 5; done
grep -q "motor Kyoto arrancado" $LOG && OK=1 || OK=0
kill $PID; wait $PID 2>/dev/null; rm -rf "$D" "$LOG"
[ $OK = 1 ] && echo "PASS: el motor arrancó tras el corte" || { echo "FAIL: el motor no arrancó en 5 min"; exit 1; }
