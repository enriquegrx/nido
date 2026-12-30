#!/usr/bin/env python3
"""Check a packaged Nido service against a private Bitcoin Core peer with P2P message capture.

Usage: python3 scripts/test-tor-routing-regtest.py PATH_TO_NIDO_SERVICE PATH_TO_BITCOIND
       Add --service-defaults EXTRACTED_ETC_DEFAULT_NIDO for the Debian system service.
       Or use --onion-service PATH_TO_TOR for a separate, live own-node onion test.

Exercise the desktop's hybrid policy with Arti unavailable and a direct control on separate
regtest chains. Only the temporary node records messages. The optional own-node test contacts
the public Tor network and publishes a temporary onion for this private regtest peer only.
"""
import argparse
import base64
import collections
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import struct
import subprocess
import sys
import tempfile
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def allocate_ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def wait(label, check, process, timeout=60, interval=.2):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        require(process.poll() is None, f"Service exited waiting for {label}")
        try:
            result = check()
        except (ConnectionError, TimeoutError):
            result = None
        if result:
            return result
        time.sleep(interval)
    raise RuntimeError(f"Timed out waiting for {label}")


class Rpc:
    def __init__(self, listen_port, secret):
        self.port = listen_port
        self.auth = "Basic " + base64.b64encode(f"test:{secret}".encode()).decode()

    def request(self, method, params=(), wallet=None, error=None):
        # Mining and wallet setup take longer on emulated architectures.
        timeout = 120 if method in ("generatetoaddress", "createwallet", "importdescriptors") else 20
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request("POST", f"/wallet/{wallet}" if wallet else "/",
                         json.dumps({"id": 1, "method": method, "params": params}),
                         {"Authorization": self.auth, "Content-Type": "application/json"})
            response = json.load(conn.getresponse())
        finally:
            conn.close()
        failure = response.get("error")
        if failure and failure.get("code") == -28:
            raise ConnectionError("RPC warming up")
        require((failure or {}).get("code") == error, f"{method}: {failure}")
        return failure if error is not None else response["result"]


@contextlib.contextmanager
def launch(args, env, root):
    with (root / "process.log").open("ab") as log:
        proc = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def messages(directory, direction):
    # Core's -capturemessages records each decoded P2P message after transport decryption.
    header = struct.Struct("<Q12sI")
    for path in directory.rglob(f"msgs_{direction}.dat"):
        with path.open("rb") as stream:
            while raw := stream.read(header.size):
                require(len(raw) == header.size, "Truncated capture header")
                _, command, size = header.unpack(raw)
                payload = stream.read(size)
                require(len(payload) == size, "Truncated capture payload")
                yield command.rstrip(b"\0").decode("ascii"), payload


def inventories(payload):
    size = payload[0]
    offset = 1
    if size >= 253:
        width = {253: 2, 254: 4, 255: 8}[size]
        offset += width
        size = int.from_bytes(payload[1:offset], "little")
    require(len(payload) == offset + 36 * size, "Incomplete inventory in capture")
    for pos in range(offset, len(payload), 36):
        kind = int.from_bytes(payload[pos:pos + 4], "little") & 0x3fffffff
        yield kind, payload[pos + 4:pos + 36][::-1].hex()


def check_capture(directory, block_hash, txid, wtxid, mode):
    received = list(messages(directory, "recv"))
    commands = collections.Counter(cmd for cmd, _ in received)
    require(all(commands[name] for name in ("getheaders", "getcfheaders", "getcfilters")),
            f"Missing sync traffic at the fixture peer: {commands}")
    filters = [payload[1:33][::-1].hex() for cmd, payload in messages(directory, "sent") if cmd == "cfilter"]
    require(block_hash in filters, "The peer never delivered the filter for the wallet payment")
    requested = [item for cmd, payload in received if cmd == "getdata" for item in inventories(payload)]
    announced = [item for cmd, payload in received if cmd == "inv" for item in inventories(payload)]
    block_requests = sum(kind in (2, 3, 4) and hash_ == block_hash for kind, hash_ in requested)
    # A peer can receive either witness or legacy serialization.
    digests = [hashlib.sha256(hashlib.sha256(payload).digest()).digest()[::-1].hex()
               for cmd, payload in received if cmd == "tx"]
    tx_messages = sum(digest in (txid, wtxid) for digest in digests)
    tx_announced = any(hash_ in (txid, wtxid) for _, hash_ in announced)
    if mode == "hybrid":
        require(not block_requests and not tx_announced and not tx_messages,
                "The direct peer saw the protected block request or transaction")
    else:
        require(block_requests and tx_messages, "The peer did not receive both the wallet block request and the transaction")
    label = {"hybrid": "Hybrid, Arti failed", "direct": "Direct control", "onion": "Own node over live onion"}[mode]
    print(f"{label}: "
          f"getheaders={commands['getheaders']} getcfheaders={commands['getcfheaders']} "
          f"getcfilters={commands['getcfilters']} "
          f"matching_block_getdata={block_requests} matching_tx={tx_messages}", flush=True)


def routing_args_from_defaults(path):
    # systemd splits $NIDO_EXTRA_ARGS from /etc/default/nido; never execute the defaults.
    entries = [line.split("=", 1)[1].strip() for line in path.read_text().splitlines()
               if line.strip().startswith("NIDO_EXTRA_ARGS=")]
    require(len(entries) == 1, "Expected one active NIDO_EXTRA_ARGS in the package defaults")
    args = shlex.split(entries[0], comments=True)
    require(args == ["--tor"], f"The service does not ship the expected hybrid defaults: {args}")
    return args


@contextlib.contextmanager
def own_onion(tor, peer_port, root, env):
    # The Bitcoin peer and both RPCs stay on loopback; only this temporary onion offers P2P.
    service = root / "onion-service"
    service.mkdir(mode=0o700)
    directory = root / "onion-state"
    directory.mkdir(mode=0o700)
    config = root / "torrc"
    log = root / "process.log"
    config.write_text("SocksPort 0\nLog notice stdout\n")
    command = [tor, "-f", config, "--DataDirectory", directory, "--HiddenServiceDir", service,
               "--HiddenServicePort", f"18444 127.0.0.1:{peer_port}"]
    with launch(command, env, root) as proc:
        wait("onion service bootstrap", lambda: log.exists() and "Bootstrapped 100%" in log.read_text(errors="replace"),
             proc, timeout=240, interval=1)
        host = (service / "hostname").read_text().strip()
        require(len(host) == 62 and host.endswith(".onion"), "Invalid fixture onion hostname")
        print("Tor bootstrap complete; isolated onion peer configured", flush=True)
        yield {"host": host, "port": 18444}


def run(root, binary, bitcoind, mode, service_args=None, tor=None):
    hybrid = mode == "hybrid"
    # Separate datadirs, secrets, loopback ports and captures for each mode.
    root.mkdir()
    secret = secrets.token_hex(24)
    core_dir = root / "core"
    core_dir.mkdir()
    core_port, peer_port, rpc_port = allocate_ports(3)
    if service_args is not None:
        # CLI --peers takes IPs, using the network's fixed P2P port. Core must own it before Nido starts.
        peer_port = 18444
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", peer_port))
    core = Rpc(core_port, secret).request
    nido = Rpc(rpc_port, secret).request
    profile = root / "home"
    profile.mkdir()
    env = {key: value for key, value in os.environ.items() if not key.startswith("NIDO_")}
    env.update(HOME=str(profile), USERPROFILE=str(profile), XDG_DATA_HOME=str(profile),
               XDG_CACHE_HOME=str(profile / "cache"), XDG_CONFIG_HOME=str(profile / "config"),
               LOCALAPPDATA=str(profile), APPDATA=str(profile), NIDO_RPC_PASSWORD=secret)
    if sys.platform == "darwin":
        base = profile / "Library/Application Support/NIDO ++"
    else:
        base = profile / ("NIDO ++" if os.name == "nt" else "nidoplusplus")
    base.mkdir(parents=True)
    data = root / "nido"
    data.mkdir()
    command = [binary, "--no-browser", "--network", "regtest", "--data-dir", data,
               "--rpc-user", "test", "--listen-port", str(rpc_port)]
    if service_args is None:
        command.append("--app")
        (data / "nodo-propio.json").write_text(json.dumps({
            "preferred": {"host": "127.0.0.1", "port": peer_port}, "saved": [],
        }))
        if mode == "direct":
            (base / "tor").write_text("0\n")
            (base / "tx-tor").write_text("0\n")
        tor_home, log_path = base, data / "nido.log"
    else:
        command.extend(["--peers", "127.0.0.1"])
        command.extend(service_args if hybrid else ["--tx-clearnet"])
        tor_home, log_path = data, root / "process.log"
    if hybrid:
        (tor_home / "arti").write_text("File prevents creation of Arti state/cache directories.")
    (core_dir / "bitcoin.conf").write_text(
        "regtest=1\nserver=1\nkeypool=30\nblockfilterindex=1\npeerblockfilters=1\ncapturemessages=1\n"
        "discover=0\ndnsseed=0\nfixedseeds=0\nlisten=1\nlistenonion=0\n"
        f"fallbackfee=0.0001\nrpcuser=test\nrpcpassword={secret}\n[regtest]\nconnect=0\n"
        f"port={peer_port}\nbind=127.0.0.1:{peer_port}\nrpcbind=127.0.0.1\nrpcport={core_port}\n")
    if sys.platform == "darwin" and tor is None:
        command[:0] = ["/usr/bin/sandbox-exec", "-p", '(version 1)(allow default)(deny network-outbound)'
                        '(allow network-outbound (remote ip "localhost:*"))']
    with contextlib.ExitStack() as stack:
        core_proc = stack.enter_context(launch([bitcoind, f"-datadir={core_dir}"], env, root))
        wait("Core RPC", lambda: core("getblockchaininfo"), core_proc)
        if mode != "direct":
            print("Bitcoin Core:", core("getnetworkinfo")["subversion"], flush=True)
        for name in ("miner", "signer"):
            core("createwallet", [name])
        mine_to = core("getnewaddress", wallet="miner")
        core("generatetoaddress", [105, mine_to])
        receive = core("getnewaddress", ["", "bech32"], wallet="signer")
        core("sendtoaddress", [receive, 1.0], "miner")
        block_hash, = core("generatetoaddress", [1, mine_to])
        wait("compact filter index", lambda: core("getindexinfo").get("basic block filter index", {}).get("synced"), core_proc)
        descs = [dict(desc=d["desc"], active=True, internal=d["internal"], timestamp=0, range=20)
                 for d in core("listdescriptors", wallet="signer")["descriptors"] if d["desc"].startswith("wpkh(")]
        require(len(descs) == 2, "Missing synthetic signer descriptors")
        raw = core("send", {"outputs": [{mine_to: 0.1}], "add_to_wallet": False}, "signer")["hex"]
        decoded = core("decoderawtransaction", [raw])
        txid, wtxid = decoded["txid"], decoded["hash"]
        require(core("testmempoolaccept", [[raw]])[0]["allowed"], "Fixture transaction is not spendable")
        if tor is not None:
            require(peer_port != 18444, "Fixture loopback port must differ from the onion virtual port")
            onion = stack.enter_context(own_onion(tor, peer_port, root, env))
            (data / "nodo-propio.json").write_text(json.dumps({"exclusive": onion, "saved": []}))
        with launch(command, env, root) as proc:
            info = wait("Nido RPC", lambda: nido("getappinfo"), proc)
            expected = {"hybrid": "all", "direct": "clearnet", "onion": "own_node"}[mode]
            require(info["tor"]["level"] == expected, "Unexpected Tor mode")
            if tor is not None:
                require(info["node"] == onion and info["tor"]["proxy"], "Expected the exclusive onion over embedded Arti")
            if hybrid:
                require(info["tor"]["state"] == "failed", "Arti did not fail as requested")
            nido("createwallet", ["capture"])
            imported = nido("importdescriptors", [descs], "capture")
            require(all(entry["success"] for entry in imported), f"Descriptor import failed: {imported}")
            if hybrid:
                wait("matching filter", lambda: any(s["blocks_pending"] for s in nido("getscanstatus")), proc)
                # Wait until an entire attempted Tor retrieval of this specific block has failed.
                wait("protected retrieval attempt", lambda: f"no se pudo bajar el bloque {block_hash} por Tor"
                     in log_path.read_text(errors="replace"), proc)
                nido("sendrawtransaction", [raw], "capture", error=-25)
                require(txid not in core("getrawmempool"), "Protected transaction reached the peer")
            else:
                started = time.monotonic()
                wait("wallet funding", lambda: any(s["balance_sat"] == 100_000_000 for s in nido("getscanstatus")),
                     proc, timeout=300 if tor is not None else 60, interval=1)
                if tor is not None:
                    protocols = sorted({peer["transport_protocol_type"] for peer in core("getpeerinfo")})
                    print(f"Wallet recovered 100000000 regtest sat in {time.monotonic() - started:.0f}s; "
                          f"peer transports: {protocols}", flush=True)
                require(nido("sendrawtransaction", [raw], "capture") == txid, "Wrong relayed txid")
                wait("signed transaction in peer mempool", lambda: txid in core("getrawmempool"), proc)
            nido("stop")
            proc.wait(timeout=15)
        core("stop")
        core_proc.wait(timeout=20)
    check_capture(core_dir / "regtest/message_capture", block_hash, txid, wtxid, mode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Nido service executable extracted from the package")
    parser.add_argument("bitcoind", type=Path, help="Bitcoin Core regtest executable")
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--onion-service", type=Path, help="Tor daemon for the live own-node .onion scenario")
    options.add_argument("--service-defaults", type=Path, help="etc/default/nido extracted from the Debian service package")
    args = parser.parse_args()
    service_args = routing_args_from_defaults(args.service_defaults) if args.service_defaults else None
    tor = args.onion_service.resolve(strict=True) if args.onion_service else None
    binary, bitcoind = args.binary.resolve(strict=True), args.bitcoind.resolve(strict=True)
    print("Nido service SHA-256:", hashlib.sha256(binary.read_bytes()).hexdigest(), flush=True)
    with tempfile.TemporaryDirectory(prefix="nido-routing-") as temp:
        print("Mode:", "system service " + " ".join(service_args) if service_args else "desktop", flush=True)
        for mode in (("onion",) if tor is not None else ("hybrid", "direct")):
            run(Path(temp) / mode, binary, bitcoind, mode, service_args, tor)
