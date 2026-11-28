"""Regtest harness for the Sparrow scenarios: bitcoind, Nido and a real Sparrow Server.

Sparrow Server runs in terminal mode inside a tmux session; the harness drives it with
keystrokes and reads its screen. Every wait polls the screen for an expected text, never a
fixed sleep. Sparrow wallets are watch-only: each is created from the public descriptor of
a bitcoind wallet, which signs whatever the scenario spends.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from base64 import b64encode
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BITCOIN_BIN = ROOT / os.environ.get("BITCOIN_BIN", "bin/bitcoin-31.1/bin")
NEUTRINO = Path(os.environ.get("NEUTRINO_BIN", ROOT / "target/debug/neutrino"))
TDIR = ROOT / "test-regtest"
SPARROW_BIN = Path(os.environ.get(
    "SPARROW_BIN",
    Path.home() / ".local/opt/sparrowserver-2.5.6/Sparrow/bin/Sparrow"))
RPC_USER = RPC_PASS = "test"
SRV_PORT = 18560

# Script types Sparrow and Nido must both handle: regtest address prefixes, bitcoind
# descriptor head and bitcoind address type.
SCRIPT_TYPES = {
    "pkh": (("m", "n"), "pkh(", "legacy"),
    "sh-wpkh": (("2",), "sh(wpkh(", "p2sh-segwit"),
    "wpkh": (("bcrt1q",), "wpkh(", "bech32"),
    "tr": (("bcrt1p",), "tr(", "bech32m"),
}
# Nido's log line for every filter scan, shared or gap fill (src/scanner.rs).
SCAN_LOG = "filtros desde la altura"
# The single Core wallet Sparrow's Cormorant creates in Nido for all its wallets.
CORE_WALLET = "cormorant"


class ScenarioFailed(Exception):
    pass


def fail(msg):
    raise ScenarioFailed(msg)


def log(msg):
    print(msg, flush=True)


def wait_until(check, timeout, what, every=0.5):
    """Poll `check` until it returns a truthy value; fail after `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() > deadline:
            fail(f"timeout ({timeout} s) waiting for {what}")
        time.sleep(every)


class Bitcoind:
    """A fresh regtest bitcoind in test-regtest/, with compact filters served over P2P."""

    def __init__(self):
        self.datadir = TDIR / "bitcoind"

    def start(self, fresh=True):
        if fresh:
            shutil.rmtree(TDIR, ignore_errors=True)
            self.datadir.mkdir(parents=True)
            (self.datadir / "bitcoin.conf").write_text(
                "regtest=1\nserver=1\ntxindex=1\nblockfilterindex=1\npeerblockfilters=1\n"
                "fallbackfee=0.0001\n[regtest]\nbind=127.0.0.1\nrpcbind=127.0.0.1\n"
                f"rpcport=18443\nrpcuser={RPC_USER}\nrpcpassword={RPC_PASS}\n")
        subprocess.run([BITCOIN_BIN / "bitcoind", f"-datadir={self.datadir}", "-daemon"],
                       check=True, stdout=subprocess.DEVNULL)
        wait_until(lambda: self._try("getblockchaininfo"), 30, "bitcoind")
        if fresh:
            self.cli("-named", "createwallet", "wallet_name=miner")
            self.miner = self.cli("getnewaddress", wallet="miner")
            self.mine(101)
        else:
            self.cli("loadwallet", "miner")
            self.miner = self.cli("getnewaddress", wallet="miner")

    def _try(self, *args):
        r = subprocess.run([BITCOIN_BIN / "bitcoin-cli", f"-datadir={self.datadir}", *args],
                           capture_output=True, text=True)
        return r.returncode == 0

    def cli(self, *args, wallet=None):
        cmd = [BITCOIN_BIN / "bitcoin-cli", f"-datadir={self.datadir}"]
        if wallet:
            cmd.append(f"-rpcwallet={wallet}")
        r = subprocess.run([*cmd, *args], capture_output=True, text=True)
        if r.returncode != 0:
            fail(f"bitcoin-cli {' '.join(args[:2])}: {r.stderr.strip()}")
        out = r.stdout.strip()
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def mine(self, n=1):
        return self.cli("generatetoaddress", str(n), self.miner)

    def height(self):
        return self.cli("getblockcount")

    def stop(self):
        if self._try("stop"):
            wait_until(lambda: not self._try("getblockcount"), 30, "bitcoind to stop")

    def new_wallet(self, name):
        """A bitcoind wallet whose keys sign the scenario's payments and spends."""
        self.cli("-named", "createwallet", f"wallet_name={name}")

    def descriptor(self, wallet, script_type):
        """The wallet's public receive descriptor of `script_type`, without checksum."""
        head = SCRIPT_TYPES[script_type][1]
        for d in self.cli("listdescriptors", wallet=wallet)["descriptors"]:
            if d["desc"].startswith(head) and not d["internal"]:
                return d["desc"].split("#")[0]
        fail(f"no {script_type} descriptor in {wallet}")

    def address(self, wallet, script_type):
        return self.cli("getnewaddress", "", SCRIPT_TYPES[script_type][2], wallet=wallet)

    def pay(self, address, btc, mine=True):
        txid = self.cli("sendtoaddress", address, f"{btc:.8f}", wallet="miner")
        if mine:
            self.mine(1)
        return txid

    def balance_sats(self, wallet):
        return round(self.cli("getbalances", wallet=wallet)["mine"]["trusted"] * 1e8)

    def tx_count(self, wallet):
        txs = self.cli("listtransactions", "*", "1000", wallet=wallet)
        return len({t["txid"] for t in txs})


class Nido:
    def __init__(self, data_dir=None):
        self.data_dir = data_dir or TDIR / "nido"
        self.log_path = TDIR / "neutrino.log"
        self.proc = None

    def start(self, ready="getnetworkinfo"):
        """Start Nido and wait until `ready` answers: getappinfo for one that starts locked."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        out = open(self.log_path, "a")
        self.proc = subprocess.Popen(
            [NEUTRINO, "--listen-port", str(SRV_PORT), "--rpc-user", RPC_USER,
             "--rpc-password", RPC_PASS, "--network", "regtest", "--peers", "127.0.0.1",
             "--data-dir", self.data_dir], stdout=out, stderr=subprocess.STDOUT)
        wait_until(lambda: self._try_rpc(ready), 20, "Nido RPC")

    def rpc(self, method, params=(), wallet=None):
        path = f"/wallet/{wallet}" if wallet else "/"
        body = json.dumps({"id": 1, "method": method, "params": list(params)}).encode()
        auth = b64encode(f"{RPC_USER}:{RPC_PASS}".encode()).decode()
        req = urllib.request.Request(f"http://127.0.0.1:{SRV_PORT}{path}", body,
                                     {"Authorization": f"Basic {auth}",
                                      "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)

    def _try_rpc(self, method):
        try:
            return "result" in self.rpc(method)
        except OSError:
            return False

    def wait_settled(self, quiet=10, timeout=120):
        """Wait until every wallet is synced and no import arrived for `quiet` seconds:
        Sparrow imports again on its own once it learns a wallet's birth date."""
        seen = {"imports": -1, "since": time.monotonic()}

        def settled():
            imports = self.log_text().count("importdescriptors ->")
            if imports != seen["imports"]:
                seen.update(imports=imports, since=time.monotonic())
            status = self.rpc("getscanstatus")["result"]
            synced = status and all(w["state"] == "synced" for w in status)
            return synced and time.monotonic() - seen["since"] >= quiet
        wait_until(settled, timeout, "Nido synced with no new imports", every=1)

    def log_text(self):
        return re.sub(r"\x1b\[[0-9;]*m", "", self.log_path.read_text(errors="replace"))

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None


class Sparrow:
    """Sparrow Server in terminal mode, in its own tmux session, on regtest."""

    def __init__(self, session="nido-sparrow"):
        self.session = session
        self.home = TDIR / "sparrow-home"

    def configure(self):
        cfg = self.home / "regtest"
        cfg.mkdir(parents=True, exist_ok=True)
        (cfg / "config").write_text(json.dumps({
            "mode": "ONLINE", "serverType": "BITCOIN_CORE",
            "coreServer": f"http://127.0.0.1:{SRV_PORT}", "coreAuthType": "USERPASS",
            "coreAuth": f"{RPC_USER}:{RPC_PASS}", "checkNewVersions": False,
            "exchangeSource": "NONE", "loadRecentWallets": False}))

    def start(self):
        if not (self.home / "regtest/config").exists():
            self.configure()
        self._tmux("kill-session", "-t", self.session, check=False)
        self._tmux("new-session", "-d", "-s", self.session, "-x", "140", "-y", "45",
                   f"'{SPARROW_BIN}' -t -n regtest -d '{self.home}'")
        self.wait_for(r"Wallets\s*│", 60, "Sparrow main menu")

    def _tmux(self, *args, check=True):
        return subprocess.run(["tmux", *args], capture_output=True, text=True, check=check)

    def running(self):
        return self._tmux("has-session", "-t", self.session, check=False).returncode == 0

    def screen(self):
        r = self._tmux("capture-pane", "-t", self.session, "-p", check=False)
        return r.stdout

    def wait_for(self, pattern, timeout=30, what=None, quiet=False):
        regex = re.compile(pattern)

        def found():
            m = regex.search(self.screen())
            return m or None
        try:
            return wait_until(found, timeout, what or f"/{pattern}/ in Sparrow")
        except ScenarioFailed:
            if not quiet:
                log("--- Sparrow screen ---\n" + self.screen().rstrip())
            raise

    def keys(self, *keys, pause=0.3):
        for k in keys:
            self._tmux("send-keys", "-t", self.session, k)
            time.sleep(pause)

    def type(self, text):
        self._tmux("send-keys", "-t", self.session, "-l", text)
        time.sleep(0.3)

    def create_watch_only(self, name, descriptor):
        """From the main menu, create a watch-only wallet; ends on the wallet's menu."""
        self.keys("Enter")
        self.wait_for(r"Create Wallet\.\.\.", what="Wallets menu")
        self.keys("Down", "Enter")
        self.wait_for(r"Enter a name for the wallet")
        self.type(name)
        self.keys("Tab", "Enter")
        self.wait_for(r"Choose the type of wallet")
        self.keys("Down", "Enter")
        self.wait_for(r"Output descriptor or xpub")
        self.type(descriptor)
        self.keys("Tab", "Tab", "Enter")
        self.wait_for(r"Add a password to the wallet", what="password dialog")
        self.keys("Tab", "Enter")
        self.wait_for(rf"──{re.escape(name)}─+┐", 60, f"menu of wallet {name}")

    def transactions(self, name, until=None, timeout=60):
        """From the wallet's menu, open its Transactions view and read it. With `until`,
        press Refresh until `until(view)` holds. Ends back on the wallet's menu."""
        title = rf"{re.escape(name)} Transactions"

        self.menu_item("Transactions")

        def opened():
            # The menu ignores keys for a moment after it appears: retry the Enter.
            self.keys("Enter")
            try:
                return self.wait_for(title, 3, quiet=True)
            except ScenarioFailed:
                return None
        wait_until(opened, 30, f"Transactions view of {name}", every=0)
        self.wait_for(r"Transactions\s+\d+", what="transaction count")
        last = {}

        def read():
            last.update(parse_transactions(self.screen()))
            if until is None or until(last):
                return dict(last)
            self.press("Refresh")
            time.sleep(1)
        try:
            return wait_until(read, timeout, f"Sparrow view of {name} (last: {last})", every=0)
        finally:
            self.press("Back")
            self.wait_for(rf"──{re.escape(name)}─+┐", what="wallet menu after Back")

    def press(self, button):
        """Move the focus to the view's button `button` (Back, Refresh) and press it."""
        def focused():
            return f"<{button}>" in self.highlighted()
        for _ in range(6):
            if focused():
                self.keys("Enter")
                return
            self.keys("Tab")
        fail(f"cannot focus the {button} button")

    def menu_item(self, item):
        """Move a menu's selection to `item` (without pressing it)."""
        def selected():
            if item in self.highlighted():
                return True
            self.keys("Down")
        wait_until(selected, 15, f"menu item {item}", every=0)

    def set_gap_limit(self, name, gap):
        """From the wallet's menu, set its gap limit in Settings > Advanced and save it.
        Ends back on the wallet's menu."""
        self.menu_item("Settings")
        self.keys("Enter")
        self.wait_for(rf"──{re.escape(name)} Settings", what="wallet Settings")
        self.press("Advanced")
        self.wait_for(r"Gap limit\s+\d+", what="Advanced Settings")
        row = next(i for i, line in enumerate(self.screen().splitlines()) if "Gap limit" in line)

        def on_gap_field():
            out = self._tmux("display", "-p", "-t", self.session, "#{cursor_y}").stdout
            if int(out) == row:
                return True
            self.keys("Tab")
        wait_until(on_gap_field, 10, "focus on the gap limit field", every=0)
        self.keys("End", "BSpace", "BSpace", "BSpace", "BSpace")
        self.type(str(gap))
        self.wait_for(rf"Gap limit\s+{gap}\b", what=f"gap limit {gap} typed")
        self.press("Apply")
        # Saving the settings asks for an optional wallet password: none.
        self.wait_for(r"──Wallet Password", what="password dialog")
        self.press("OK")
        self.wait_for(r"<Advanced>", what="Settings after Apply")
        self.press("Back")
        self.wait_for(rf"──{re.escape(name)}─+┐", what="wallet menu after Settings")

    def highlighted(self):
        """Texts drawn on a blue background (SGR 44): the focused button or list item,
        without spaces, e.g. "<Back>" or "w.mv.db"."""
        raw = self._tmux("capture-pane", "-t", self.session, "-p", "-e", check=False).stdout
        return [re.sub(r"\x1b\[[0-9;]*m|\s", "", m)
                for m in re.findall(r"\x1b\[44m(.*?)\x1b\[0m", raw)]

    def open_wallet(self, name):
        """From the main menu, open the wallet file `name`; ends on the wallet's menu."""
        self.keys("Enter")
        self.wait_for(r"Open Wallet\.\.\.", what="Wallets menu")
        self.keys("Enter")
        self.wait_for(r"──Open Wallet──", what="Open Wallet dialog")
        target = re.compile(rf"44m{re.escape(name)}\.mv\.db")

        def selected():
            raw = self._tmux("capture-pane", "-t", self.session, "-p", "-e",
                             check=False).stdout
            if target.search(raw):
                return True
            self.keys("Down")
        wait_until(selected, 10, f"{name}.mv.db in the file list", every=0)
        self.keys("Enter")
        self.press("OK")
        self.wait_for(rf"──{re.escape(name)}─+┐", 60, f"menu of wallet {name}")

    def to_main_menu(self):
        """From a wallet's menu back to Sparrow's main menu."""
        self.press("Cancel")
        self.wait_for(r"Wallets\s*│", what="main menu")

    def stop(self):
        self._tmux("kill-session", "-t", self.session, check=False)
        wait_until(lambda: not self.running(), 15, "Sparrow to exit")


def parse_transactions(screen):
    """Balance, mempool and transaction count of a Sparrow Transactions view."""
    def number(label):
        m = re.search(rf"{label}\s+([\d,]+)", screen)
        return int(m.group(1).replace(",", "")) if m else None
    return {"balance": number("Balance"), "mempool": number("Mempool"),
            "txs": number("Transactions")}


def run(scenario):
    """Run `scenario(bitcoind, nido, sparrow)`; print PASS/FAIL; exit 0/1. Always cleans up."""
    if not SPARROW_BIN.exists() or not shutil.which("tmux"):
        # Not a pass: a missing Sparrow must never be recorded as a working scenario.
        log(f"FAIL: needs tmux and Sparrow Server at {SPARROW_BIN} (set SPARROW_BIN)")
        sys.exit(2)
    bitcoind, nido, sparrow = Bitcoind(), Nido(), Sparrow()
    try:
        line = scenario(bitcoind, nido, sparrow)
        log(f"PASS {line}")
        code = 0
    except ScenarioFailed as e:
        log(f"FAIL: {e}")
        code = 1
    finally:
        # Every stop runs even if one fails: a leftover bitcoind would hold the ports.
        for stop in (sparrow.stop, nido.stop, bitcoind.stop):
            try:
                stop()
            except Exception as e:  # noqa: BLE001
                log(f"cleanup: {stop.__qualname__} failed: {e}")
                code = code or 1
    sys.exit(code)
