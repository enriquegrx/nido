"""Check the published crates underlying Nido's local Arti patches."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from urllib.request import urlopen


UPSTREAM_SHA256 = {
    "tor-dirmgr": "86f7ac56b491b26a6f2b73f0f16fa7a0c66b507163e0f0ed850334b86169b326",
    "tor-llcrypto": "2d0ec60b9eb029431cc291445b8da36f64c2ed50c6456f6d2c41124089f5852f",
    "tor-key-forge": "1be620a97a815e7dfb7d720445e9318537f2c17b31c1efbad60812fe61095c5b",
    "ssh-key-fork-arti": "433782176b73ea7907763dc314c4a17438a231864d4aa683ba47c07c1cf0a388",
}
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def audit_published_package(name, version, checksum):
    # Cargo excludes path dependencies from its registry identity. This single-package
    # inventory covers advisories for the parent. Cargo.lock covers actual dependencies.
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    with urlopen(url, timeout=30) as archive:
        actual = hashlib.file_digest(archive, "sha256").hexdigest()
    if actual != checksum:
        raise ValueError(f"The published {name} {version} archive has a different SHA-256")
    identity = {"name": name, "version": version, "source": CRATES_IO, "checksum": checksum}
    with tempfile.TemporaryDirectory() as temporary:
        inventory = Path(temporary, "Cargo.lock")
        inventory.write_text(
            "version = 4\n\n[[package]]\n"
            + "".join(f"{key} = {json.dumps(value)}\n" for key, value in identity.items()),
            encoding="utf-8",
        )
        print(f"Checking registry advisories for {name} {version} ({checksum})", flush=True)
        return subprocess.run(["cargo", "audit", "--deny", "yanked", "--file", inventory]).returncode


if __name__ == "__main__":
    vendor = Path(__file__).resolve().parents[1] / "vendor"
    results = []
    for name, checksum in UPSTREAM_SHA256.items():
        with (vendor / name / "Cargo.toml").open("rb") as data:
            package = tomllib.load(data)["package"]
        if package["name"] != name:
            raise ValueError(f"Expected a vendored {name} release")
        results.append(audit_published_package(name, package["version"], checksum))
    sys.exit(max(results))
