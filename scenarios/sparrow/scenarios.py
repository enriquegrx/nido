"""Sparrow scenarios (regtest): each one drives a real Sparrow Server against Nido and checks
what Sparrow shows against bitcoind's own wallet.

Usage: python3 -I scenarios/sparrow/scenarios.py <scenario>
"""

import re
import sys
import threading
import time

sys.dont_write_bytecode = True  # no __pycache__ in the repo
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (CORE_WALLET, SCAN_LOG, SCRIPT_TYPES, ScenarioFailed, fail, log,  # noqa: E402
                     run, wait_until)


def same_as_bitcoind(bitcoind, wallet):
    """`until` predicate: Sparrow's view matches bitcoind's balance and tx count."""
    want = {"balance": bitcoind.balance_sats(wallet), "txs": bitcoind.tx_count(wallet)}
    return lambda view: view["balance"] == want["balance"] and view["txs"] == want["txs"]


def types(bitcoind, nido, sparrow):
    """SP1 for every script type: a wallet with history before Sparrow sees it."""
    bitcoind.start()
    payments = {"pkh": (0.5, 0.25), "sh-wpkh": (0.4, 0.15), "wpkh": (0.3, 0.05),
                "tr": (0.2, 0.01)}
    for kind, amounts in payments.items():
        bitcoind.new_wallet(kind)
        for btc in amounts:
            address = bitcoind.address(kind, kind)
            if not address.startswith(SCRIPT_TYPES[kind][0]):
                fail(f"{kind}: unexpected address {address}")
            bitcoind.pay(address, btc)
    bitcoind.mine(1)
    nido.start()
    sparrow.start()
    total_txs = total_sats = 0
    for kind in payments:
        sparrow.create_watch_only(kind, bitcoind.descriptor(kind, kind))
        view = sparrow.transactions(kind, until=same_as_bitcoind(bitcoind, kind))
        log(f"  {kind}: Sparrow balance={view['balance']} sats txs={view['txs']}")
        total_txs += view["txs"]
        total_sats += view["balance"]
        sparrow.to_main_menu()
    return f"sparrow-types: txs={total_txs} balance={total_sats / 1e8:.8f}"


def open_wallet_with_history(bitcoind, nido, sparrow, name="w", kind="wpkh", btc=0.5):
    """A funded bitcoind wallet `name` and its watch-only twin open in Sparrow."""
    bitcoind.start()
    bitcoind.new_wallet(name)
    bitcoind.pay(bitcoind.address(name, kind), btc)
    nido.start()
    sparrow.start()
    sparrow.create_watch_only(name, bitcoind.descriptor(name, kind))
    return sparrow.transactions(name, until=same_as_bitcoind(bitcoind, name))


def live(bitcoind, nido, sparrow):
    """SP2: a payment mined while Sparrow is open shows up with the new balance."""
    open_wallet_with_history(bitcoind, nido, sparrow)
    bitcoind.pay(bitcoind.address("w", "wpkh"), 0.2)
    view = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"))
    return f"sparrow-live: txs={view['txs']} balance={view['balance'] / 1e8:.8f}"


def spend(bitcoind, nido, sparrow):
    """SP3: a spend with change, and a receive spent whole (no change) in its same block, both
    in the history Sparrow loads when the wallet is created, then one more of each live."""
    bitcoind.start()
    bitcoind.new_wallet("w")
    bitcoind.pay(bitcoind.address("w", "wpkh"), 0.5)
    bitcoind.cli("sendtoaddress", bitcoind.miner, "0.1", wallet="w")
    bitcoind.mine(1)
    tries = same_block_spend(bitcoind)
    nido.start()
    sparrow.start()
    sparrow.create_watch_only("w", bitcoind.descriptor("w", "wpkh"))
    sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"))
    tries += same_block_spend(bitcoind)
    sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"))
    # The tx count depends on the tries, so the PASS line carries no compared counts.
    return f"sparrow-spend: Sparrow matches bitcoind after {tries} same-block pairs"


def same_block_spend(bitcoind):
    """Receive 0.3 in `w` and spend that very output before any block, so both land in one
    block. Without the in-block position (blockindex) Sparrow orders them by txid, and a
    spend whose txid sorts first leaves a phantom balance: make pairs until one spend sorts
    first by its displayed txid and one by its internal (reversed) bytes. Returns how many
    pairs it took."""
    first = set()
    for tries in range(1, 25):
        address = bitcoind.address("w", "wpkh")
        received = bitcoind.pay(address, 0.3, mine=False)
        tx = bitcoind.cli("getrawtransaction", received, "1")
        vout = next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address)
        wait_until(lambda: bitcoind.cli("listunspent", "0", wallet="w") and any(
            u["txid"] == received for u in bitcoind.cli("listunspent", "0", wallet="w")),
            10, "w to see its unconfirmed receive")
        # All of it, without change: Sparrow only learns of this spend through its input.
        spent = bitcoind.cli("-named", "send", f'outputs={{"{bitcoind.miner}": 0.3}}',
                             f'options={{"inputs": [{{"txid": "{received}", "vout": {vout}}}],'
                             ' "add_inputs": false, "include_unsafe": true,'
                             ' "subtract_fee_from_outputs": [0]}', wallet="w")["txid"]
        block = bitcoind.mine(1)[0]
        if len(bitcoind.cli("getblock", block)["tx"]) != 3:
            fail("the receive and its spend did not land in the same block")
        if spent < received:
            first.add("displayed")
        if bytes.fromhex(spent)[::-1] < bytes.fromhex(received)[::-1]:
            first.add("internal")
        if len(first) == 2:
            return tries
    fail(f"no spend sorting before its receive in 24 tries (only by: {first})")


def opreturn(bitcoind, nido, sparrow):
    """SP8: spends with an OP_RETURN output, one with change and one that sweeps the
    wallet, are listed and the balance stays right (zero after the sweep)."""
    open_wallet_with_history(bitcoind, nido, sparrow)
    bitcoind.pay(bitcoind.address("w", "wpkh"), 0.2)
    bitcoind.cli("-named", "send",
                 f'outputs=[{{"data": "6e69646f"}}, {{"{bitcoind.miner}": 0.01}}]', wallet="w")
    bitcoind.mine(1)
    sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"))
    utxos = bitcoind.cli("listunspent", wallet="w")
    inputs = ", ".join(f'{{"txid": "{u["txid"]}", "vout": {u["vout"]}}}' for u in utxos)
    total = sum(round(u["amount"] * 1e8) for u in utxos) / 1e8
    bitcoind.cli("-named", "send",
                 f'outputs=[{{"data": "6e69646f"}}, {{"{bitcoind.miner}": {total:.8f}}}]',
                 f'options={{"inputs": [{inputs}], "add_inputs": false,'
                 ' "subtract_fee_from_outputs": [1]}', wallet="w")
    bitcoind.mine(1)
    if bitcoind.balance_sats("w") != 0:
        fail("the sweep left funds in w")
    view = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"))
    return f"sparrow-opreturn: txs={view['txs']} balance={view['balance'] / 1e8:.8f}"


def nido_restart(bitcoind, nido, sparrow):
    """SP4: Nido restarts while Sparrow stays open; Sparrow keeps working without a
    loadwallet error loop and sees a payment made while Nido was down."""
    open_wallet_with_history(bitcoind, nido, sparrow)
    nido.stop()
    bitcoind.pay(bitcoind.address("w", "wpkh"), 0.2)
    mark = len(nido.log_text())
    nido.start()
    view = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"), timeout=120)
    after = nido.log_text()[mark:]
    # One -18 per Cormorant reconnect is Core's answer while the wallet is not loaded yet;
    # more than a couple means Sparrow is looping on it (the bug fixed in 0d79f45).
    errors = after.count("loadwallet -> error")
    if errors > 2:
        fail(f"Sparrow looped on loadwallet after the restart ({errors} errors)")
    return f"sparrow-nido-restart: txs={view['txs']} balance={view['balance'] / 1e8:.8f}"


def next_day(bitcoind, nido, sparrow):
    """SP5: with Sparrow and Nido closed, blocks are mined and a payment arrives; on the
    next start the wallet shows it with its confirmations."""
    open_wallet_with_history(bitcoind, nido, sparrow)
    sparrow.to_main_menu()
    sparrow.stop()
    nido.stop()
    bitcoind.mine(5)
    txid = bitcoind.pay(bitcoind.address("w", "wpkh"), 0.2)
    bitcoind.mine(9)
    nido.start()
    sparrow.start()
    sparrow.open_wallet("w")
    view = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"), timeout=120)
    # The confirmations Sparrow is given for the new payment.
    confs = nido.rpc("gettransaction", [txid], wallet=CORE_WALLET)["result"]["confirmations"]
    if confs != 10:
        fail(f"Nido reports {confs} confirmations for the new payment, expected 10")
    return f"sparrow-next-day: txs={view['txs']} balance={view['balance'] / 1e8:.8f}"


def two_wallets(bitcoind, nido, sparrow):
    """SP6: wallet A is synced; wallet B, funded before A's history, is added later. Both
    end with their own balance, and A also gets a payment mined after B joins."""
    bitcoind.start()
    bitcoind.new_wallet("b")
    bitcoind.pay(bitcoind.address("b", "tr"), 0.3)
    bitcoind.mine(10)
    bitcoind.new_wallet("a")
    bitcoind.pay(bitcoind.address("a", "wpkh"), 0.5)
    nido.start()
    sparrow.start()
    sparrow.create_watch_only("a", bitcoind.descriptor("a", "wpkh"))
    sparrow.transactions("a", until=same_as_bitcoind(bitcoind, "a"))
    sparrow.to_main_menu()
    sparrow.create_watch_only("b", bitcoind.descriptor("b", "tr"))
    bitcoind.pay(bitcoind.address("a", "wpkh"), 0.2)
    b = sparrow.transactions("b", until=same_as_bitcoind(bitcoind, "b"), timeout=120)
    sparrow.to_main_menu()
    sparrow.open_wallet("a")
    a = sparrow.transactions("a", until=same_as_bitcoind(bitcoind, "a"))
    return (f"sparrow-two-wallets: txs={a['txs'] + b['txs']}"
            f" balance={(a['balance'] + b['balance']) / 1e8:.8f}")


def gap_limit(bitcoind, nido, sparrow):
    """SP7: a payment to receive index 30 is beyond Sparrow's default gap limit (20), so
    Sparrow does not show it; with the gap at 50 it does, without a new filter scan."""
    bitcoind.start()
    bitcoind.new_wallet("w")
    bitcoind.pay(bitcoind.address("w", "wpkh"), 0.5)
    desc = bitcoind.descriptor("w", "wpkh")
    checksum = bitcoind.cli("getdescriptorinfo", desc)["checksum"]
    far = bitcoind.cli("deriveaddresses", f"{desc}#{checksum}", "[30,30]")[0]
    bitcoind.pay(far, 0.2)
    nido.start()
    sparrow.start()
    sparrow.create_watch_only("w", desc)
    sparrow.wait_for(rf"Connected at {bitcoind.height()}\b", 60, "Sparrow at the tip")
    near = sparrow.transactions("w", until=lambda v: v["txs"] == 1 and v["balance"] == 50_000_000)
    # After its first sync Sparrow imports again with the birth date it found, and Nido
    # rescans from there as Core would. Let that finish before touching the gap limit.
    nido.wait_settled()
    mark = len(nido.log_text())
    sparrow.set_gap_limit("w", 50)
    view = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"))
    # Nido already watches 1000 addresses per branch: a wider gap needs no new scan.
    nido.wait_settled()
    if SCAN_LOG in nido.log_text()[mark:]:
        fail("raising the gap limit started a new filter scan")
    return (f"sparrow-gap-limit: txs={view['txs']} balance={view['balance'] / 1e8:.8f}"
            f" (gap 20: {near['txs']} txs)")


def encrypted(bitcoind, nido, sparrow):
    """SP8: with a password, nothing in Nido's data dir tells the wallet's key or its
    transactions' outputs; started again it is locked, Sparrow is told so, and the password
    brings the wallet back with a payment made meanwhile. A forgotten password deletes
    Nido's wallets: once Sparrow is opened again (Cormorant imports a wallet once per
    connection, as with Core) it imports them again and the balance comes back the same."""
    open_wallet_with_history(bitcoind, nido, sparrow)
    address = bitcoind.address("w", "wpkh")
    bitcoind.pay(address, 0.1)
    sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"))
    nido.wait_settled()
    secrets = [re.search(r"[tx]pub\w+", bitcoind.descriptor("w", "wpkh")).group(0),
               bitcoind.cli("getaddressinfo", address, wallet="w")["scriptPubKey"]]

    def plain():
        """The data dir's files that still hold the key or an output, in plain."""
        return [f.name for f in nido.data_dir.rglob("*") if f.is_file()
                and any(s.encode() in f.read_bytes() for s in secrets)]

    if not plain():
        fail("the scenario's secrets are not in Nido's files to begin with")
    reply = nido.rpc("setwalletspassword", ["secreta"])
    if reply.get("result") != {"encrypted": True}:
        fail(f"setwalletspassword: {reply}")
    if plain():
        fail(f"kept in plain with a password: {plain()}")

    nido.stop()
    bitcoind.pay(bitcoind.address("w", "wpkh"), 0.2)
    nido.start(ready="getappinfo")
    locked = nido.rpc("listwallets")
    if locked.get("error", {}).get("code") != -28:
        fail(f"a locked Nido answered Sparrow: {locked}")
    if nido.rpc("unlockwallets", ["mala"]).get("error", {}).get("code") != -14:
        fail("a wrong password opened the wallets")
    if nido.rpc("unlockwallets", ["secreta"]).get("result") is not True:
        fail("the password did not open the wallets")
    view = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"), timeout=120)
    if plain():
        fail(f"written in plain after unlocking: {plain()}")

    nido.stop()
    nido.start(ready="getappinfo")
    if nido.rpc("forgetwallets").get("result") is not True:
        fail("forgetwallets did not forget")
    if nido.rpc("getappinfo")["result"]["encrypted"]:
        fail("still encrypted after forgetting")
    bitcoind.pay(bitcoind.address("w", "wpkh"), 0.05)
    sparrow.to_main_menu()
    sparrow.stop()
    sparrow.start()
    sparrow.open_wallet("w")
    again = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"), timeout=180)
    return (f"sparrow-encrypted: txs={view['txs']} balance={view['balance'] / 1e8:.8f}"
            f" (forgotten and scanned again: {again['txs']} txs)")


def remove_again(bitcoind, nido, sparrow):
    """SP9: a wallet removed in Nido's page comes back, with the same balance, once Sparrow
    connects to Nido again with it open. Cormorant keeps the descriptors it imported for the
    life of its connection (`importedDescriptors`), so closing and opening the wallet does not
    import it again: a new connection does, as after Sparrow restarts."""
    open_wallet_with_history(bitcoind, nido, sparrow)

    def wallets():
        return nido.rpc("getscanstatus").get("result") or []

    [w] = wallets()
    if nido.rpc("removewallet", [w["wallet"]]).get("result") is not True:
        fail("removewallet did not remove the wallet")
    if wallets():
        fail("the wallet is still in Nido after removewallet")
    sparrow.to_main_menu()
    sparrow.stop()
    sparrow.start()
    sparrow.open_wallet("w")
    wait_until(lambda: len(wallets()) == 1, 90, "the removed wallet back in Nido after Sparrow connected again")
    view = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"), timeout=120)
    return f"sparrow-remove-again: txs={view['txs']} balance={view['balance'] / 1e8:.8f}"


def reimport_tip(bitcoind, nido, sparrow):
    """SP10: a wallet scanned again from its start while Sparrow is connected (a forced rescan
    here; a re-import that restarts the engine does the same) never takes the tip Sparrow is
    told back. Bug: getblockchaininfo and listsinceblock's lastblock gave the new engine's tip,
    the genesis block at first, and Sparrow took it for a reorg and dropped the history."""
    open_wallet_with_history(bitcoind, nido, sparrow)
    bitcoind.mine(10)
    sparrow.wait_for(rf"Connected at {bitcoind.height()}\b", 60, "Sparrow at the tip")
    nido.wait_settled()
    tip = bitcoind.height()
    sparrow_log = sparrow.home / "sparrow.log"
    mark = len(sparrow_log.read_text(errors="replace"))
    seen = []
    stop = threading.Event()

    def watch():
        while not stop.is_set():
            info = nido.rpc("getblockchaininfo")["result"]
            last = nido.rpc("listsinceblock", wallet=CORE_WALLET)["result"]["lastblock"]
            seen.append((info["blocks"], nido.rpc("getblockheader", [last])["result"]["height"]))
            time.sleep(0.05)

    watcher = threading.Thread(target=watch)
    watcher.start()
    try:
        [w] = nido.rpc("getscanstatus")["result"]
        reply = nido.rpc("rescanwallet", [w["wallet"], True])
        if reply.get("error") or not nido.rpc("getscanstatus")["result"]:
            fail(f"the forced rescan did not start: {reply}")
        nido.wait_settled()
    finally:
        stop.set()
        watcher.join()
    low = [s for s in seen if min(s) < tip]
    if low:
        fail(f"tip {tip} reported lower during the rescan (blocks, lastblock): {sorted(set(low))[:5]}")
    view = sparrow.transactions("w", until=same_as_bitcoind(bitcoind, "w"))
    if "Reorg detected" in sparrow_log.read_text(errors="replace")[mark:]:
        fail("Sparrow detected a reorg during the rescan")
    return f"sparrow-reimport-tip: txs={view['txs']} balance={view['balance'] / 1e8:.8f} ({len(seen)} tips read)"


def rbf(bitcoind, nido, sparrow):
    """A self-send seen by Sparrow, then replaced by a fee bump (both sent through Nido):
    Sparrow drops the replaced one from its history and balance, before and after the
    replacement is mined (bug: it kept it and added it to the balance)."""
    open_wallet_with_history(bitcoind, nido, sparrow)
    seen = {}

    def shows(txs, balance=None):
        """`until` predicate that also keeps the last view, for the failure message."""
        def check(view):
            seen.update(view)
            return view["txs"] == txs and (balance is None or view["balance"] == balance)
        return check

    def wait_view(what, txs, balance=None):
        try:
            view = sparrow.transactions("w", until=shows(txs, balance))
        except ScenarioFailed:
            fail(f"{what}: Sparrow shows {seen}, expected txs={txs} balance={balance}")
        log(f"  {what}: Sparrow balance={view['balance']} txs={view['txs']}")
        return view

    self_address = bitcoind.address("w", "wpkh")
    a_hex = bitcoind.cli("-named", "send", f'outputs={{"{self_address}": 0.1}}', "fee_rate=2",
                         "replaceable=true", "add_to_wallet=false", wallet="w")["hex"]
    a = nido.rpc("sendrawtransaction", [a_hex], wallet="w").get("result")
    if not a:
        fail("Nido did not send A")
    wait_until(lambda: bitcoind._try("getmempoolentry", a), 30, "A in bitcoind's mempool")
    wait_until(lambda: bitcoind._try("-rpcwallet=w", "gettransaction", a), 30, "A in w")
    wait_view("A seen", 2)
    psbt = bitcoind.cli("-named", "psbtbumpfee", f"txid={a}", "fee_rate=10", wallet="w")["psbt"]
    b_hex = bitcoind.cli("walletprocesspsbt", psbt, wallet="w")["hex"]
    b = nido.rpc("sendrawtransaction", [b_hex], wallet="w").get("result")
    if not b:
        fail("Nido did not send B")
    wait_until(lambda: bitcoind._try("getmempoolentry", b), 30, "B replacing A in bitcoind")
    # The funding and B, with bitcoind's balance (B spends only w's coins), before and
    # after B is mined.
    wait_view("A replaced by B", 2, bitcoind.balance_sats("w"))
    bitcoind.mine(1)
    view = wait_view("B mined", 2, bitcoind.balance_sats("w"))
    return f"sparrow-rbf: txs={view['txs']} balance={view['balance'] / 1e8:.8f}"


SCENARIOS = {"types": types, "live": live, "spend": spend, "opreturn": opreturn,
             "nido-restart": nido_restart, "next-day": next_day, "two-wallets": two_wallets,
             "gap-limit": gap_limit, "encrypted": encrypted, "remove-again": remove_again,
             "reimport-tip": reimport_tip, "rbf": rbf}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in SCENARIOS:
        sys.exit(f"usage: scenarios.py <{'|'.join(SCENARIOS)}>")
    run(SCENARIOS[sys.argv[1]])
