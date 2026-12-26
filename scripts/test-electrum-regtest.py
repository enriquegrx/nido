#!/usr/bin/env python3
"""Exercise the embedded server with an actual Electrum wallet on a private regtest."""
import base64
import contextlib
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import shutil
import select
import socket
import socketserver
import threading
import subprocess
import sys
import tempfile
import time
from decimal import Decimal
from urllib.error import URLError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios" / "sparrow"))
import harness


def allocate_ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in sockets]


class RPC:
    def __init__(self, port, password, path=""):
        self.url = f"http://127.0.0.1:{port}/{path}"
        self.auth = "Basic " + base64.b64encode(("test:" + password).encode()).decode()

    def __call__(self, method, params=()):
        body = json.dumps({"id": 1, "jsonrpc": "2.0", "method": method, "params": params}).encode()
        req = Request(self.url, body, {"Authorization": self.auth, "Content-Type": "application/json"})
        with urlopen(req, timeout=30) as response:
            result = json.load(response)
        if result.get("error"):
            raise RuntimeError(f"{method}: {result['error']['message']}")
        return result["result"]


def wait(label, check, *, process=None, seconds=90):
    until = time.monotonic() + seconds
    last = None
    while time.monotonic() < until:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"Process exited during {label} ({process.returncode})")
        try:
            value = check()
            if value:
                return value
        except (OSError, URLError, RuntimeError) as e:
            last = e
        time.sleep(.4)
    raise RuntimeError(f"Timed out waiting for {label}" + (f" ({last})" if last else ""))


@contextlib.contextmanager
def launch(args, path, env):
    with path.open("a") as output:
        proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=output)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


class Monitor(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, port):
        self.target = ("127.0.0.1", port)
        self.opens = self.closes = self.errors = self.answers = self.requests = self.renewals = 0
        super().__init__(("127.0.0.1", 0), Relay)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def __exit__(self, *args):
        self.shutdown()
        self.server_close()


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            upstream = socket.create_connection(self.server.target, timeout=1)
        except OSError:
            return
        with upstream:
            upstream.settimeout(None)
            self.server.opens += 1
            buffers = {upstream: b"", self.request: b""}
            subscriptions = set()
            try:
                while True:
                    for sock in select.select(list(buffers), [], [], 120)[0]:
                        data = sock.recv(65536)
                        if not data:
                            return
                        buffers[sock] += data
                        while b"\n" in buffers[sock]:
                            line, buffers[sock] = buffers[sock].split(b"\n", 1)
                            msg = json.loads(line)
                            if sock is self.request and msg.get("method") == "blockchain.scripthash.subscribe":
                                subscriptions.add(msg["id"])
                                self.server.requests += 1
                            elif sock is upstream and msg.get("id") in subscriptions:
                                subscriptions.remove(msg["id"])
                                if msg.get("result") == {"nido_wait_v1": True}:
                                    self.server.renewals += 1
                                else:
                                    self.server.answers += 1
                                if msg.get("error"):
                                    self.server.errors += 1
                        (self.request if sock is upstream else upstream).sendall(data)
            except OSError:
                pass
            finally:
                self.server.closes += 1


def two_wallets(root, case, monitor, server, client, core, wallet, confirm, first, nido):
    """Two wallets in the same Electrum daemon must share a usable connection."""
    def clients():
        return server("getappinfo")["clients"]

    scanning = case == "scanning"
    if scanning:
        # Debug-only hook freezes real filter processing while RPC stays responsive.
        wait("scan held", lambda: any("el escaneo compartido se detiene" in p.read_text()
                                      for p in (root / "nido").rglob("*.log")), process=nido)
        wait("initial subscriptions queued", lambda: clients()["electrum_pending"] > 0)
    else:
        wait("initial SPV payment", lambda: confirm(first))
        wait("initial subscriptions answered", lambda: not clients()["electrum_pending"])
    other_path = str(root / "second")

    def other(method, **params):
        return client(method, {"wallet_path": other_path, **params})

    other("create", seed_type="segwit", encrypt_file=False)
    assert clients()["electrum_sessions"] == 1
    assert len(server("getscanstatus")) == 1
    opened, closed = monitor.opens, monitor.closes
    answers, errors = monitor.answers, monitor.errors
    pending = clients()["electrum_pending"]
    requests = monitor.requests
    other("load_wallet")
    assert len(client("list_wallets")) == 2

    def stable():
        assert (monitor.opens, monitor.closes) == (opened, closed), "shared socket reconnected"
        assert monitor.errors == errors, "subscription rejected"
        current = clients()
        assert current["electrum_sessions"] == 1 and current["electrum_paired"]
        return current["electrum_pending"] > pending and monitor.requests > requests

    wait("second wallet subscriptions", stable, seconds=15)
    start = time.monotonic()
    seconds = int(os.environ.get("NIDO_ELECTRUM_TEST_SECONDS", "40"))
    assert seconds >= 40
    report = 0
    expect_renewals = os.getenv("NIDO_EXPECT_RENEWALS") == "1"
    while time.monotonic() - start < seconds:
        # Outstanding requests can momentarily reach zero during renewal.
        assert stable() or expect_renewals
        elapsed = time.monotonic() - start
        if elapsed >= report:
            print(f"{case} {elapsed:.1f}s: same socket, renewals={monitor.renewals}", flush=True)
            report += 60
        assert monitor.answers == answers, "unexpected response before pairing"
        assert server("getscanstatus")[0]["state"] == ("scanning" if scanning else "synced")
        time.sleep(.25)
    if expect_renewals:
        assert monitor.renewals > 0
    else:
        assert monitor.renewals == 0
    print(f"PASS {case}: {seconds}s, same socket, renewals={monitor.renewals}, no empty replies or errors", flush=True)
    if scanning:
        return
    payment = core.pay(wallet("getunusedaddress"), 0.02)
    wait("first wallet still verifies new payments", lambda: confirm(payment))
    wait("pending before pairing", stable, seconds=5)
    second_payment = core.pay(other("getunusedaddress"), 0.03)
    server("importelectrumaccount", [other("getmpk"), "p2wpkh"])
    wait("second wallet SPV", lambda: other("get_tx_status", txid=second_payment)["confirmations"] > 0)
    wait("no outstanding subscriptions", lambda: not clients()["electrum_pending"])
    assert Decimal(other("getbalance")["confirmed"]) == Decimal("0.03")
    assert (monitor.opens, monitor.closes, monitor.errors) == (opened, closed, errors)
    print("PASS first wallet received during wait, second caught up on pairing without reconnect", flush=True)


def run(root, electrum_bin, case, stack):
    core_rpc, core_p2p, bridge_port, nido_port, electrum_rpc = allocate_ports(5)
    password = "t" + secrets.token_urlsafe(24)
    env = {**os.environ, "HOME": str(root), "XDG_CONFIG_HOME": str(root / "config"),
           "XDG_DATA_HOME": str(root / "data"), "XDG_CACHE_HOME": str(root / "cache"),
           "LOCALAPPDATA": str(root / "app-data"), "NIDO_RPC_PASSWORD": password,
           "NIDO_TEST_EXACT_SNAPSHOT": "1"}
    core = harness.Bitcoind()
    core.datadir = root / "core"
    core.datadir.mkdir()
    (core.datadir / "bitcoin.conf").write_text(
        "regtest=1\nserver=1\nblockfilterindex=1\npeerblockfilters=1\nfallbackfee=0.0001\n"
        "listenonion=0\ndnsseed=0\ndiscover=0\n[regtest]\n"
        f"bind=127.0.0.1:{core_p2p}\nport={core_p2p}\nrpcbind=127.0.0.1\nrpcport={core_rpc}\n")
    data_dir = root / "nido"
    data_dir.mkdir()
    (data_dir / "nodo-propio.json").write_text(json.dumps({"host": "127.0.0.1", "port": core_p2p}))
    server = RPC(nido_port, password)
    sparrow_rpc = RPC(nido_port, password, "wallet/cormorant")
    client = RPC(electrum_rpc, password)
    wallet_file = str(root / "wallet")
    config = root / "electrum"
    (config / "regtest").mkdir(parents=True)
    (config / "regtest" / "config").write_text(json.dumps({
        "config_version": 3, "use_exchange_rate": False, "lightning_use_gossip": False,
        "check_updates": False,
    }))
    nido_cmd = [harness.NEUTRINO, "--app", "--no-browser", "--network", "regtest", "--data-dir", data_dir,
                "--tx-clearnet", "--listen-port", str(nido_port), "--rpc-user", "test", "--electrum-port", str(bridge_port)]
    client_cmd = [electrum_bin, "daemon", "--regtest", "--oneserver", "--server", f"127.0.0.1:{bridge_port}:t",
                  "--noonion", "--proxy", "none", "--rpcsock", "tcp", "--rpcport", str(electrum_rpc),
                  "--rpcuser", "test", "--rpcpassword", password, "-D", config]

    if case != "standard":
        monitor = stack.enter_context(Monitor(bridge_port))
        client_cmd[client_cmd.index("--server") + 1] = f"127.0.0.1:{monitor.server_address[1]}:t"
        if case == "scanning":
            env["NIDO_TEST_HOLD_AT"] = "50"

    def wallet(method, **options):
        return client(method, {"wallet_path": wallet_file, **options})

    def confirm(txid):
        # Electrum only gives positive confirmations to a transaction its own SPV
        # verifier moved from unverified_tx to verified_tx after checking the Merkle branch.
        return wallet("get_tx_status", txid=txid)["confirmations"] > 0

    def balance():
        return Decimal(wallet("getbalance")["confirmed"]) * 100_000_000

    with launch([harness.BITCOIN_BIN / "bitcoind", f"-datadir={core.datadir}"], root / "core.log", env) as bitcoind:
        wait("Bitcoin Core", lambda: core._try("getblockchaininfo"), process=bitcoind)
        core.new_wallet("miner")
        core.miner = core.cli("getnewaddress", wallet="miner")
        core.mine(101)
        with launch(client_cmd, root / "client.log", env) as electrum:
            wait("Electrum RPC", lambda: client("ping"), process=electrum)
            # Electrum returns the seed from 'create'. Never print or retain this result.
            wallet("create", seed_type="segwit", encrypt_file=False)
            wallet("load_wallet")
            master = wallet("getmpk")
            receive = wallet("getunusedaddress")
            first = core.pay(receive, 0.125)
            print("PASS Electrum generated a native SegWit wallet and Core mined a payment before pairing", flush=True)
            with launch(nido_cmd, root / "nido.log", env) as nido:
                wait("Nido RPC", lambda: server("getblockchaininfo"), process=nido)
                preview = server("previewelectrumaccount", [master, "p2wpkh"])
                assert preview == {"address": receive, "network": "regtest", "type": "p2wpkh", "index": 0}
                assert server("listwallets") == [] and server("getscanstatus") == []
                print("PASS first receiving address matches Electrum before any wallet is paired", flush=True)
                server("importelectrumaccount", [master, "p2wpkh"])
                if case != "standard":
                    two_wallets(root, case, monitor, server, client, core, wallet, confirm, first, nido)
                    return
                wait("Nido watch-only recovery", lambda: any(w["state"] == "synced" for w in server("getscanstatus")), process=nido)
                wait("historical transaction confirmed by Electrum SPV", lambda: confirm(first), process=electrum)
                assert balance() == 12_500_000
                history = wallet("onchain_history")
                assert any(row["txid"] == first for row in history)
                print("PASS Electrum historical payment, Merkle verification and confirmed balance 12500000 sat", flush=True)
                def activity_rows(txid):
                    return [r for r in server("gettransactionactivity")["events"] if r["txid"] == txid]

                incoming, = activity_rows(first)
                assert incoming["origin"] == "wallet" and incoming["state"] == "confirmed"
                received = server("gettransactionactivitydetail", [first])
                assert any(out["address"] == receive and out["role"] == "receive" for out in received["vout"])
                second = core.pay(wallet("getunusedaddress"), 0.025)
                wait("live Electrum confirmation", lambda: confirm(second), process=electrum)
                assert balance() == 15_000_000
                # The signing keys only exist in the temporary Electrum wallet.
                payee = core.cli("getnewaddress", wallet="miner")
                raw = wallet("payto", destination=payee, amount="0.01", fee="0.00001")
                outgoing = client("broadcast", {"tx": raw})
                wait("Electrum spend in Core mempool", lambda: outgoing in core.cli("getrawmempool"), process=bitcoind)

                def outgoing_watches():
                    data = server("getconfirmationwatches")
                    assert data["network"] == "regtest"
                    return [watch for watch in data["watches"] if watch["txid"] == outgoing]

                server("setconfirmationwatch", [outgoing, 2])
                pending, = outgoing_watches()
                assert pending["target"] == 2 and pending["status"] == "pending"
                submitted, = activity_rows(outgoing)
                assert submitted["origin"] == "electrum"
                expense = server("gettransactionactivitydetail", [outgoing])
                assert expense["fee_sat"] == 1000 and expense["vsize"] > 0
                assert abs(expense["fee_rate_sat_vb"] - 1000 / expense["vsize"]) < 0.000001
                assert any(out["address"] == payee and out["value_sat"] == 1_000_000 for out in expense["vout"])
                assert any(out["role"] == "change" for out in expense["vout"])
                assert all(out["value_sat"] is not None for out in expense["vin"])
                print("PASS activity recorded the Electrum submission, all known inputs, change and exact 1000 sat fee", flush=True)
                core.mine(1)
                wait("Electrum signed spend and change confirmation", lambda: confirm(outgoing), process=electrum)
                assert balance() == 13_999_000
                print("PASS live notification, signed spend, Core relay and verified change balance 13999000 sat", flush=True)
                wait("activity confirmed", lambda: activity_rows(outgoing)[0]["state"] == "confirmed", process=nido)
                assert server("gettransactionactivitydetail", [outgoing])["confirmations"] == 1
                # Give the five-second monitor a full cycle at exactly one confirmation.
                time.sleep(6)
                assert outgoing_watches() == [pending]
                core.mine(1)
                wait("exactly two Electrum confirmations",
                     lambda: wallet("get_tx_status", txid=outgoing)["confirmations"] == 2, process=electrum)
                reached = {**pending, "status": "reached"}
                wait("two-confirmation alert", lambda: outgoing_watches() == [reached], process=nido)
                server("setconfirmationwatch", [outgoing, None])
                assert outgoing_watches() == []
                print("PASS confirmation alert stayed pending at one block, reached two and was dismissed", flush=True)
                # Exercise the same authenticated Bitcoin Core RPC used by Sparrow. The
                # synthetic miner signs a transaction not belonging to any Nido wallet.
                core.mine(1)
                to_miner = core.cli("getnewaddress", wallet="miner")
                # Select a mature coinbase never paid to Electrum. Otherwise Core may
                # spend the just-received payment, whose prevout Nido DOES know.
                mined = next(coin for coin in core.cli("listunspent", wallet="miner")
                             if coin["amount"] == 50 and coin["confirmations"] >= 101)
                input_arg = json.dumps([{"txid": mined["txid"], "vout": mined["vout"]}])
                raw_external = core.cli("-named", "send", f'outputs={{"{to_miner}": 0.001}}',
                                        "inputs=" + input_arg, "add_inputs=false", "fee_rate=2",
                                        "add_to_wallet=false", wallet="miner")["hex"]
                server("createwallet", ["cormorant"])
                expected = core.cli("decoderawtransaction", raw_external)["txid"]
                # Poll just as an open Activity tab would, in parallel with submission.
                with ThreadPoolExecutor(max_workers=1) as reader:
                    watching = reader.submit(wait, "activity during relay", lambda: activity_rows(expected))
                    via_rpc = sparrow_rpc("sendrawtransaction", [raw_external])
                    assert via_rpc == expected and watching.result()[0]["origin"] == "core_rpc"
                wait("Core RPC submission received by Bitcoin Core", lambda: via_rpc in core.cli("getrawmempool"), process=bitcoind)
                recorded, = activity_rows(via_rpc)
                assert recorded["origin"] == "core_rpc" and recorded["state"] == "relayed"
                independent = server("gettransactionactivitydetail", [via_rpc])
                # A real input is known only to the miner, so the bridge cannot quote a fee.
                assert independent["fee_sat"] is None and independent["fee_rate_sat_vb"] is None
                assert any(row["address"] == to_miner for row in independent["vout"])
                assert len(activity_rows(via_rpc)) == 1
                print("PASS Core RPC submission reached the node and the unresolved fee stayed unknown", flush=True)
                core.mine(9)
                wait("wallet tip beyond recent blocks", lambda: wallet("get_tx_status", txid=outgoing)["confirmations"] >= 10, process=electrum)
                server("stop")
                nido.wait(timeout=20)
        # Use a fresh client-side history so this is also a recovery check of the
        # persisted watch-only registration and transactions on the Nido side.
        with launch(nido_cmd, root / "nido.log", env) as nido:
            wait("Nido restart", lambda: server("getblockchaininfo"), process=nido)
            with launch(client_cmd, root / "client.log", env) as electrum:
                wait("Electrum restart", lambda: client("ping"), process=electrum)
                restored_file = str(root / "restored")
                client("restore", {"wallet_path": restored_file, "text": master})
                wallet_file = restored_file
                wallet("load_wallet")
                wait("restored Electrum history", lambda: all(confirm(t) for t in (first, second, outgoing)), process=electrum)
                assert balance() == 13_999_000
                assert not activity_rows(via_rpc)
                after_restart, = activity_rows(outgoing)
                assert after_restart["origin"] == "wallet" and after_restart["state"] == "confirmed"
                print("PASS Nido restart and fresh watch-only Electrum recovery of all three transactions", flush=True)
            server("stop")
            nido.wait(timeout=20)


if __name__ == "__main__":
    executable = os.environ.get("ELECTRUM_BIN") or shutil.which("electrum")
    if not executable:
        sys.exit("Set ELECTRUM_BIN to the Electrum desktop executable for the regtest scenario.")
    for scenario in ("standard", "ready", "scanning"):
        if os.getenv("NIDO_CASE", scenario) != scenario:
            continue
        with tempfile.TemporaryDirectory(prefix="nido-electrum-regtest-") as temp, contextlib.ExitStack() as stack:
            run(Path(temp), executable, scenario, stack)
