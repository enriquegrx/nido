"""Check the published directory-manager release underlying Nido's local SQLite backport."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from urllib.request import urlopen


UPSTREAM_SHA256 = "86f7ac56b491b26a6f2b73f0f16fa7a0c66b507163e0f0ed850334b86169b326"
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
    manifest = Path(__file__).resolve().parents[1] / "vendor/tor-dirmgr/Cargo.toml"
    with manifest.open("rb") as data:
        package = tomllib.load(data)["package"]
    if package["name"] != "tor-dirmgr":
        raise ValueError("Expected a vendored tor-dirmgr release")
    sys.exit(audit_published_package(package["name"], package["version"], UPSTREAM_SHA256))
