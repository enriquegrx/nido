#!/usr/bin/env python3
"""Logging JSON-RPC proxy to capture Bitcoin Core RPC traffic from Sparrow/Cormorant.

Sits between a Sparrow (Cormorant) client and a real bitcoind:

    Sparrow (Cormorant)  ->  this proxy  ->  bitcoind RPC

Every request/response pair is appended to a JSONL log so we can derive the
exact RPC surface Cormorant depends on (methods, params, response fields).

Pure stdlib. Preserves the request PATH (Cormorant uses /wallet/<name> for
wallet-scoped calls) and forwards the Authorization header unchanged.
"""
import argparse
import datetime
import json
import sys
import threading
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_LOCK = threading.Lock()


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def summarize_methods(payload):
    """Return the method name(s) from a single or batch JSON-RPC payload."""
    try:
        if isinstance(payload, list):
            return [p.get("method") for p in payload if isinstance(p, dict)]
        if isinstance(payload, dict):
            return payload.get("method")
    except AttributeError:
        pass
    return None


class Handler(BaseHTTPRequestHandler):
    # Injected by make_handler
    target = None
    log_path = None

    def log_message(self, *args):  # silence default stderr access log
        pass

    def _write_log(self, entry):
        line = json.dumps(entry, ensure_ascii=False)
        with LOG_LOCK:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""

        try:
            req_json = json.loads(body) if body else None
        except json.JSONDecodeError:
            req_json = None  # log raw below

        target_url = self.target.rstrip("/") + self.path
        fwd = urllib.request.Request(target_url, data=body, method="POST")
        fwd.add_header("Content-Type", "application/json")
        auth = self.headers.get("Authorization")
        if auth:
            fwd.add_header("Authorization", auth)

        started = datetime.datetime.now()
        status, resp_body, err = None, b"", None
        try:
            with urllib.request.urlopen(fwd, timeout=120) as r:
                status = r.status
                resp_body = r.read()
        except urllib.error.HTTPError as e:
            status = e.code
            resp_body = e.read()
        except Exception as e:  # noqa: BLE001 - harness, log anything
            err = repr(e)
        latency_ms = (datetime.datetime.now() - started).total_seconds() * 1000

        try:
            resp_json = json.loads(resp_body) if resp_body else None
        except json.JSONDecodeError:
            resp_json = None

        self._write_log({
            "ts": now_iso(),
            "path": self.path,
            "methods": summarize_methods(req_json),
            "status": status,
            "latency_ms": round(latency_ms, 1),
            "request": req_json if req_json is not None else body.decode("utf-8", "replace"),
            "response": resp_json if resp_json is not None else resp_body.decode("utf-8", "replace"),
            "error": err,
        })

        if err is not None:
            self.send_error(502, f"proxy upstream error: {err}")
            return

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        self.wfile.write(resp_body)


def make_handler(target, log_path):
    return type("BoundHandler", (Handler,), {"target": target, "log_path": log_path})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--listen-host", default="127.0.0.1")
    ap.add_argument("--listen-port", type=int, default=18888)
    ap.add_argument("--target", default="http://127.0.0.1:18443",
                    help="Upstream bitcoind RPC base URL (regtest default port 18443)")
    ap.add_argument("--log", default="captures/cormorant.jsonl")
    args = ap.parse_args()

    handler = make_handler(args.target, args.log)
    srv = ThreadingHTTPServer((args.listen_host, args.listen_port), handler)
    print(f"[capture-proxy] listening on http://{args.listen_host}:{args.listen_port} "
          f"-> {args.target}  (log: {args.log})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[capture-proxy] stopped", flush=True)
        sys.exit(0)


if __name__ == "__main__":
    main()
