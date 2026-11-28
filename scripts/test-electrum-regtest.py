#!/usr/bin/env python3
"""Exercise the embedded server with an actual Electrum wallet on a private regtest."""
import base64
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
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
    def __init__(self, port, password):
        self.url = f"http://127.0.0.1:{port}/"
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


def run(root, electrum_bin):
    core_rpc, core_p2p, bridge_port, nido_port, electrum_rpc = allocate_ports(5)
    password = secrets.token_urlsafe(24)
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
                server("importelectrumaccount", [master, "p2wpkh"])
                wait("Nido watch-only recovery", lambda: any(w["state"] == "synced" for w in server("getscanstatus")), process=nido)
                wait("historical transaction confirmed by Electrum SPV", lambda: confirm(first), process=electrum)
                assert balance() == 12_500_000
                history = wallet("onchain_history")
                assert any(row["txid"] == first for row in history)
                print("PASS Electrum historical payment, Merkle verification and confirmed balance 12500000 sat", flush=True)
                second = core.pay(wallet("getunusedaddress"), 0.025)
                wait("live Electrum confirmation", lambda: confirm(second), process=electrum)
                assert balance() == 15_000_000
                # The signing keys only exist in the temporary Electrum wallet.
                payee = core.cli("getnewaddress", wallet="miner")
                raw = wallet("payto", destination=payee, amount="0.01", fee="0.00001")
                outgoing = client("broadcast", {"tx": raw})
                wait("Electrum spend in Core mempool", lambda: outgoing in core.cli("getrawmempool"), process=bitcoind)
                core.mine(1)
                wait("Electrum signed spend and change confirmation", lambda: confirm(outgoing), process=electrum)
                assert balance() == 13_999_000
                print("PASS live notification, signed spend, Core relay and verified change balance 13999000 sat", flush=True)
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
                print("PASS Nido restart and fresh watch-only Electrum recovery of all three transactions", flush=True)
            server("stop")
            nido.wait(timeout=20)


if __name__ == "__main__":
    executable = os.environ.get("ELECTRUM_BIN") or shutil.which("electrum")
    if not executable:
        sys.exit("Set ELECTRUM_BIN to the Electrum desktop executable for the regtest scenario.")
    with tempfile.TemporaryDirectory(prefix="nido-electrum-regtest-") as temp:
        run(Path(temp), executable)
