#!/usr/bin/env python3
"""Exercise the release tool against a built macOS app with a disposable signing key."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

TOOL = Path(__file__).with_name("nido-update.py")


def run(*args, expected=0, env=None):
    cmd = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    if cmd.returncode != expected:
        raise RuntimeError(f"{args[0]} returned {cmd.returncode}. {cmd.stderr.decode()}")
    return cmd.stdout


def exercise(app, work):
    openssl = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
    key = work / "ephemeral.pem"
    run(openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
    public = run(openssl, "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:].hex()
    env = dict(os.environ, NIDOPLUSPLUS_UPDATE_PUBLIC_KEY=public, OPENSSL=openssl)
    version = plistlib.loads((app / "Contents/Info.plist").read_bytes())["CFBundleShortVersionString"]
    archive = work / "build.zip"
    run("/usr/bin/ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", app, archive)
    out = work / "channel"
    publish = [sys.executable, TOOL, "publish", "--key", key, "--archive", archive, "--out", out]
    run(*publish, "--version", "0.0.0", env=env, expected=1)
    run(*publish, "--version", version, env=env)
    verify = [sys.executable, TOOL, "verify", "--dir", out, "--public-key", public]
    run(*verify, "--current", "0.0.0", env=env)
    run(*verify, "--current", version, env=env, expected=1)
    run(*verify, "--current", "4294967295.0.0", env=env, expected=1)

    manifest = out / "manifest.json"
    original = manifest.read_bytes()
    envelope = json.loads(original)
    envelope["message"] += " "
    manifest.write_text(json.dumps(envelope))
    run(*verify, env=env, expected=1)
    manifest.write_bytes(original)

    package = next(out.glob("*.zip"))
    with package.open("r+b") as stream:
        stream.write(b"XX")
    run(*verify, env=env, expected=1)
    package.unlink()
    package.symlink_to(archive)
    run(*verify, env=env, expected=1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="Ruta a NIDO ++.app")
    with tempfile.TemporaryDirectory() as root:
        exercise(parser.parse_args().app, Path(root))
    print("OK. Versión, firma, integridad, retrocesos y enlaces comprobados.")
