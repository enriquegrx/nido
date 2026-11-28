#!/usr/bin/env bash
# Real Core regtest: inclusive receive/change bounds, a historical range expansion
# and recovery across a Nido restart. BITCOIN_BIN and NEUTRINO_BIN select the binaries.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -I - <<'PY'
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "scenarios" / "sparrow"))
import harness

harness.BITCOIN_BIN = Path(os.environ.get("BITCOIN_BIN", harness.BITCOIN_BIN)).resolve()


def checked(nido, method, params=(), wallet=None):
    reply = nido.rpc(method, params, wallet=wallet)
    if reply.get("error"):
        raise RuntimeError(f"{method}: {reply['error']}")
    return reply["result"]


def check_wallet(nido, expected, amounts, ranges):
    nido.wait_settled(quiet=0)
    entries = checked(nido, "listsinceblock", wallet="range")["transactions"]
    payments = {e["txid"]: round(e["amount"] * 100_000_000) for e in entries
                if e["category"] == "receive" and e["confirmations"] > 0}
    assert payments == {txid: amounts[txid] for txid in expected}, payments
    assert checked(nido, "getscanstatus")[0]["balance_sat"] == sum(payments.values())
    listed = checked(nido, "listdescriptors", wallet="range")["descriptors"]
    assert {e["internal"]: e["range"] for e in listed} == ranges


def run(core, nido):
    core.new_wallet("rangeaddresses")
    public = core.cli("listdescriptors", wallet="rangeaddresses")["descriptors"]
    pair = {e["internal"]: e["desc"] for e in public if e["desc"].startswith("wpkh(")}
    assert set(pair) == {False, True}
    payments = {}
    amounts = {}
    # All five blocks predate the first import, including those outside its initial range.
    for internal, child, sats in [(False, 1500, 4_000_000), (False, 1001, 3_000_000),
                                  (False, 999, 1_000_000), (False, 1000, 2_000_000),
                                  (True, 1500, 5_000_000)]:
        address, = core.cli("deriveaddresses", pair[internal], f"[{child},{child}]")
        txid = core.pay(address, sats / 100_000_000)
        payments[internal, child] = txid
        amounts[txid] = sats
    core.mine(2)
    harness.log("Five payments mined before import")
    nido.start()
    checked(nido, "createwallet", ["range"])
    requests = [{"desc": pair[internal], "internal": internal, "timestamp": 0,
                 "range": [1499, 1500] if internal else 1000} for internal in (False, True)]
    assert checked(nido, "importdescriptors", [requests], "range") == [{"success": True}] * 2
    expected = [payments[False, 999], payments[False, 1000], payments[True, 1500]]
    check_wallet(nido, expected, amounts, {False: [0, 1000], True: [1499, 1500]})

    harness.log("Numeric receive range and two-element change range recovered three payments")
    requests[0]["range"] = [0, 1500]
    assert checked(nido, "importdescriptors", [[requests[0]]], "range") == [{"success": True}]
    ranges = {False: [0, 1500], True: [1499, 1500]}
    check_wallet(nido, payments.values(), amounts, ranges)
    harness.log("Expanded receive range recovered all five historical payments")
    nido.stop()
    nido.start()
    check_wallet(nido, payments.values(), amounts, ranges)
    print("PASS descriptor ranges: endpoints 999/1000/1001/1500, change 1500, five confirmed payments and 15000000 sats after restart")


with TemporaryDirectory(prefix="nido-descriptor-range-") as temp:
    harness.TDIR = Path(temp) / "regtest"
    core, nido = harness.Bitcoind(), harness.Nido()
    core.start()
    try:
        run(core, nido)
    finally:
        nido.stop()
        core.stop()
PY
