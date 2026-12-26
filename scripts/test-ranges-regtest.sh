#!/usr/bin/env bash
# Integration test with a real Core in regtest: the `range` of importdescriptors, as Sparrow
# sends it, is scanned with its end included, per keychain, as Core does.
#
# 1. Payments to receive 999, 1000, 1001, 1500 and change 1500, mined before the import.
# 2. Import receive with range 1000 ([0,1000]) and change with [1499,1500]: receive 999 and
#    1000 and change 1500 are found, receive 1001 and 1500 are not; listdescriptors says so.
#    An entry Nido cannot open fails alone, with Core's error, and is not kept.
# 3. Receive imported alone again with [0,1500]: its wallet is checked again from its start
#    and the five payments are found.
# 4. Nido restarted on the same --data-dir: the wallet comes back from disk with the five
#    payments and its ranges, and a payment to receive 1200 after it, past the lookahead but
#    inside the range, is found too: the range stays watched once synced.
# BITCOIN_BIN and NEUTRINO_BIN select the binaries. Exit 0 = pass.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -I - <<'PY'
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd() / "scenarios" / "sparrow"))
import harness

harness.BITCOIN_BIN = Path(os.environ.get("BITCOIN_BIN", harness.BITCOIN_BIN)).resolve()
WALLET = harness.CORE_WALLET


def checked(nido, method, params=(), wallet=None):
    reply = nido.rpc(method, params, wallet=wallet)
    if reply.get("error"):
        harness.fail(f"{method}: {reply['error']}")
    return reply["result"]


def confirmed(nido):
    entries = checked(nido, "listsinceblock", [None, 1, True, True, True], wallet=WALLET)["transactions"]
    return {e["txid"]: round(e["amount"] * 100_000_000) for e in entries
            if e["category"] == "receive" and e["confirmations"] > 0}


def check_wallet(nido, expected, amounts, ranges):
    nido.wait_settled(quiet=0)
    found = confirmed(nido)
    want = {txid: amounts[txid] for txid in expected}
    if found != want:
        harness.fail(f"payments found {found}, expected {want}")
    balance = checked(nido, "getscanstatus")[0]["balance_sat"]
    if balance != sum(want.values()):
        harness.fail(f"balance {balance}, expected {sum(want.values())}")
    listed = checked(nido, "listdescriptors", [False], wallet=WALLET)["descriptors"]
    got = {e["internal"]: e["range"] for e in listed}
    if got != ranges:
        harness.fail(f"listdescriptors ranges {got}, expected {ranges}")
    return len(found), balance


def run(core, nido):
    core.new_wallet("ranges")
    public = core.cli("listdescriptors", wallet="ranges")["descriptors"]
    pair = {e["internal"]: e["desc"] for e in public if e["desc"].startswith("wpkh(")}
    payments, amounts = {}, {}

    def pay(internal, child, sats):
        address, = core.cli("deriveaddresses", pair[internal], f"[{child},{child}]")
        txid = core.pay(address, sats / 100_000_000)
        payments[internal, child] = txid
        amounts[txid] = sats

    for internal, child, sats in [(False, 1500, 4_000_000), (False, 1001, 3_000_000),
                                  (False, 999, 1_000_000), (False, 1000, 2_000_000),
                                  (True, 1500, 5_000_000)]:
        pay(internal, child, sats)
    core.mine(2)
    harness.log("### 1. five payments mined before the import")

    nido.start()
    checked(nido, "createwallet", [WALLET])
    requests = [{"desc": pair[internal], "active": not internal, "internal": internal, "timestamp": 0,
                 "range": [1499, 1500] if internal else 1000} for internal in (False, True)]
    result = checked(nido, "importdescriptors", [requests], WALLET)
    if result != [{"success": True}] * 2:
        harness.fail(f"importdescriptors {result}")
    expected = [payments[False, 999], payments[False, 1000], payments[True, 1500]]
    check_wallet(nido, expected, amounts, {False: [0, 1000], True: [1499, 1500]})
    bad = {"desc": "wpkh(tpubDoesNotParse/0/*)", "timestamp": 0, "range": 1000}
    result = checked(nido, "importdescriptors", [[bad]], WALLET)
    if result[0].get("success") is not False or result[0]["error"]["code"] != -5:
        harness.fail(f"an entry Nido cannot open is accepted: {result}")
    if len(checked(nido, "listdescriptors", [False], WALLET)["descriptors"]) != 2:
        harness.fail("the entry that failed was kept")
    harness.log("### 2. [0,1000] holds 1000, [1499,1500] holds 1500; a bad entry fails alone")

    requests[0]["range"] = [0, 1500]
    result = checked(nido, "importdescriptors", [[requests[0]]], WALLET)
    if result != [{"success": True}]:
        harness.fail(f"importdescriptors {result}")
    ranges = {False: [0, 1500], True: [1499, 1500]}
    check_wallet(nido, payments.values(), amounts, ranges)
    harness.log("### 3. the wider receive range found the five payments")

    nido.stop()
    restart_offset = len(nido.log_text())
    nido.start()
    check_wallet(nido, payments.values(), amounts, ranges)
    if "estado cargado de disco" not in nido.log_text()[restart_offset:]:
        harness.fail("the wallet was not loaded from disk after the restart")
    pay(False, 1200, 6_000_000)
    harness.wait_until(lambda: payments[False, 1200] in confirmed(nido), 60, "the payment to receive 1200")
    txs, balance = check_wallet(nido, payments.values(), amounts, ranges)
    harness.log("### 4. back after a restart, and receive 1200 found once synced")
    print(f"PASS rangos de importdescriptors: fines 999/1000/1001/1500 y cambio 1500, ampliado y tras reiniciar (txs={txs} balance={balance})")


core, nido = harness.Bitcoind(), harness.Nido()
try:
    core.start()
    run(core, nido)
except harness.ScenarioFailed as e:
    print(f"FAIL {e}")
    sys.exit(1)
finally:
    nido.stop()
    core.stop()
PY
