#!/usr/bin/env python3
"""Exercise the actual macOS shell against a fake loopback service and synthetic profile."""
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


def serve():
    key = os.environ["NIDO_UI_TOKEN"]
    here = Path(__file__).parent
    cookie = "nidoplusplus_ui=" + key

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/?token=" + key:
                self.send_response(303)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", cookie + "; HttpOnly; SameSite=Strict; Path=/")
                self.end_headers()
            elif self.path == "/" and cookie in self.headers.get("Cookie", ""):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write((here / "index.html").read_bytes())
            else:
                self.send_error(404)

        def do_POST(self):
            if cookie not in self.headers.get("Cookie", ""):
                self.send_error(401)
                return
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if req["method"] == "getappinfo":
                if not (here / "ready").exists():
                    (here / "ready").write_text(str(time.monotonic() - started))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"result":{"locked":true,"network":"signet","version":"test"}}')

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 0.3
        print("NIDO_URL http://127.0.0.1:%d/" % server.server_port, flush=True)
        for stage in range(1, 6):
            time.sleep(float(os.environ["NIDO_TEST_DELAY"]))
            print("NIDO_STAGE", stage, 10, flush=True)
        started = time.monotonic()
        print("NIDO_RESUME 1", flush=True)
        print("NIDO_HTTP_READY", flush=True)
        end = time.monotonic() + 10
        while time.monotonic() < end and not (here / "ready").exists():
            server.handle_request()


def run():
    for delay in ("0", "0.4"):
        with tempfile.TemporaryDirectory() as root:
            home = Path(root)
            shutil.copy2(sys.argv[1], home / "nido-app")
            shutil.copy2(__file__, home / "nido")
            (home / "nido").chmod(0o700)
            shutil.copyfile("src/ui/index.html", home / "index.html")
            env = dict(HOME=root, CFFIXED_USER_HOME=root, PATH="/usr/bin:/bin", NIDO_TEST_DELAY=delay)
            subprocess.run([home / "nido-app"], env=env, check=True, timeout=22)
            assert (home / "ready").exists(), "WebKit did not authenticate and request app status"
            elapsed = float((home / "ready").read_text())
            print("Displayed startup summary before RPC for %.2f s" % elapsed)
            assert 1.45 <= elapsed < 3, "Missing timings or startup fallback"
            print("PASS authenticated getappinfo via WKWebView with startup step delay", delay)


if Path(__file__).name == "nido":
    serve()
else:
    run()
