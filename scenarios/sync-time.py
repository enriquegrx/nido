#!/usr/bin/env python3
"""How long Nido takes to sync a wallet on a real network, with Tor or without it.

Each run starts Nido (release build) with an empty data dir, imports one wallet as Sparrow
does (createwallet + importdescriptors with a birthday) and times each phase:

  tor        Tor ready (Tor mode only)
  peer       first peer connected
  headers    block headers up to the tip
  scan       the wallet scanned up to the tip

and prints one JSON line per run, also appended to scenarios/results/sync-time.jsonl.
The wallet's account key is passed on the command line: no key lives in the repository.

  scenarios/sync-time.py --xpub <account xpub> --fingerprint <fp> --path "84'/0'/0'" \\
      --birthday 1503539857 --label abandon --tor --runs 2
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from base64 import b64encode
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLL = 2


def rpc(port, method, params=None, wallet=None, timeout=10):
    url = f"http://127.0.0.1:{port}/" + (f"wallet/{wallet}" if wallet else "")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, body, {"Authorization": "Basic " + b64encode(b"nido:nido").decode()})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.load(r)
    if out.get("error"):
        raise RuntimeError(out["error"])
    return out["result"]


def run(args, tor):
    data = Path(tempfile.mkdtemp(prefix="nido-sync-"))
    os.chmod(data, 0o700)
    port = args.port
    cmd = [str(ROOT / "target/release/neutrino"), "--network", args.network, "--data-dir", str(data),
           "--listen-port", str(port), "--no-browser"] + (["--tor"] if tor else [])
    log = open(data / "nido.out", "w")
    nido = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    start = time.monotonic()
    at = {}
    result = {"label": args.label, "network": args.network, "tor": tor, "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    def mark(phase):
        if phase not in at:
            at[phase] = round(time.monotonic() - start, 1)
            print(f"  {'tor' if tor else 'clearnet'} {phase}: {at[phase]} s", file=sys.stderr, flush=True)

    origin = f"[{args.fingerprint}/{args.path}]{args.xpub}"
    descs = [
        {"desc": f"wpkh({origin}/0/*)", "active": True, "internal": False, "timestamp": args.birthday, "range": 1000},
        {"desc": f"wpkh({origin}/1/*)", "active": True, "internal": True, "timestamp": args.birthday, "range": 1000},
    ]
    imported = False
    reported = 0
    try:
        while time.monotonic() - start < args.timeout:
            time.sleep(POLL)
            try:
                app = rpc(port, "getappinfo")
                chain = rpc(port, "getblockchaininfo")
                peers = rpc(port, "getpeerstatus")
            except Exception:
                if nido.poll() is not None:
                    raise RuntimeError(f"Nido exited with {nido.returncode}")
                continue
            t = app.get("tor", {})
            if tor and t.get("state") == "ready":
                mark("tor")
            if tor and t.get("state") == "failed":
                raise RuntimeError(f"Tor failed: {t.get('error')}")
            if peers["connected"] > 0:
                mark("peer")
            if not imported:
                # As Sparrow: it connects and imports at once. The import answers once the
                # headers turn the birthday into a height, so it waits on its own thread.
                # Once a wallet exists getblockchaininfo reports its scan, not the headers.
                rpc(port, "createwallet", ["cormorant"])

                def import_after_headers():
                    rpc(port, "importdescriptors", [descs], wallet="cormorant", timeout=args.timeout)
                    mark("headers")

                threading.Thread(target=import_after_headers, daemon=True).start()
                imported = True
            wallets = rpc(port, "getscanstatus")
            elapsed = time.monotonic() - start
            if elapsed >= reported + 60:
                reported = elapsed
                scan = wallets[0] if wallets else {}
                print(f"  {'tor' if tor else 'clearnet'} {round(elapsed)} s: {peers['connected']} peers, "
                      f"{chain['headers']} headers, scan {scan.get('state')} at {scan.get('height')} of {scan.get('tip')}, "
                      f"opened {t.get('opened')}", file=sys.stderr, flush=True)
            at_tip = lambda w: w["state"] == "synced" and (w.get("tip") or 0) >= chain["headers"] - 1
            if wallets and all(at_tip(w) for w in wallets) and "headers" in at:
                mark("scan")
                w = wallets[0]
                result.update(first_address=w.get("first_address"), txs=w["txs"], balance_sat=w["balance_sat"], tip=w.get("tip"),
                              blocks_fetched=w.get("blocks_fetched"), blocks_with_txs=w.get("blocks_with_txs"))
                if tor:
                    result["opened"] = t.get("opened")
                break
        else:
            result["timeout"] = True
    finally:
        try:
            rpc(port, "stop")
        except Exception:
            pass
        try:
            nido.wait(15)
        except subprocess.TimeoutExpired:
            nido.kill()
        log.close()
        if args.keep:
            result["data_dir"] = str(data)
        else:
            shutil.rmtree(data, ignore_errors=True)
    result["seconds"] = at
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--xpub", required=True, help="the wallet's account xpub")
    p.add_argument("--fingerprint", required=True, help="its master fingerprint, 8 hex digits")
    p.add_argument("--path", default="84'/0'/0'", help="its account path (default: 84'/0'/0')")
    p.add_argument("--birthday", type=int, required=True, help="import timestamp, as Sparrow sends it")
    p.add_argument("--label", default="wallet", help="name of the wallet in the results")
    p.add_argument("--network", default="mainnet")
    p.add_argument("--tor", action="store_true", help="time Tor mode (the default)")
    p.add_argument("--clearnet", action="store_true", help="time without Tor (both with --tor too)")
    p.add_argument("--runs", type=int, default=1, help="runs of each mode")
    p.add_argument("--port", type=int, default=18990)
    p.add_argument("--timeout", type=int, default=3600, help="seconds a run may take")
    p.add_argument("--keep", action="store_true", help="keep each run's data dir")
    args = p.parse_args()
    modes = [m for m, on in (("tor", args.tor), ("clearnet", args.clearnet)) if on] or ["tor"]
    out = ROOT / "scenarios/results/sync-time.jsonl"
    for _ in range(args.runs):
        for mode in modes:
            result = run(args, mode == "tor")
            line = json.dumps(result, ensure_ascii=False)
            print(line, flush=True)
            with open(out, "a") as f:
                f.write(line + "\n")


if __name__ == "__main__":
    main()
