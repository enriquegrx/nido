"""Generate CycloneDX 1.6 Rust lockfile inventories and hash the packaged release files."""

import argparse
from collections import defaultdict
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path
import tomllib
from urllib.parse import quote

REPO = Path(__file__).resolve().parents[1]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# Artifact names and payloads from app.yml, binaries.yml and deb.yml.
PAYLOADS = {
    "nido-app-linux": ("*.deb", "*.AppImage"),
    "nido-app-macos-dmg": ("*.dmg",),
    "nido-app-windows": ("*.msi", "*.exe"),
    "nido-deb-amd64": ("*.deb",),
    "nido-macos-dmg": ("*.dmg",),
    "nido-macos-universal": ("nido",),
    "nido-windows-app": ("Nido.exe",),
    "nido-windows-x86_64": ("nido.exe",),
}
METADATA = "nido-provenance"


def sha256(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def component(package):
    name, version = package["name"], package["version"]
    item = {"type": "library", "name": name, "version": version}
    source = package.get("source")
    if source:
        purl = f"pkg:cargo/{quote(name, safe='')}@{quote(version, safe='')}"
        if source.startswith("git+"):
            repository, commit = source.rsplit("#", 1)
            pinned = repository.split("?", 1)[0] + "@" + commit
            purl += "?vcs_url=" + quote(pinned, safe="")
        elif source != CRATES_IO:
            purl += "?repository_url=" + quote(source.split("+", 1)[-1], safe="")
        item["purl"] = item["bom-ref"] = purl
        item["properties"] = [{"name": "cargo:source", "value": source}]
    else:
        item["bom-ref"] = f"cargo-local:{name}@{version}"
    if "checksum" in package:
        item["hashes"] = [{"alg": "SHA-256", "content": package["checksum"]}]
    return item


def lock_inventory(lockfile):
    with lockfile.open("rb") as data:
        packages = tomllib.load(data)["package"]
    with lockfile.with_name("Cargo.toml").open("rb") as data:
        app = tomllib.load(data)["package"]

    by_name = defaultdict(list)
    components = []
    roots = []
    app_identity = (app["name"], app["version"])
    for package in packages:
        item = component(package)
        by_name[package["name"]].append((package, item["bom-ref"]))
        if "source" not in package and (item["name"], item["version"]) == app_identity:
            item["type"] = "application"
            roots.append(item)
        else:
            components.append(item)
    if len(roots) != 1:
        raise ValueError(f"Missing or ambiguous root package in {lockfile}")

    def resolve(dependency):
        # Cargo adds the version, then the source, only when needed to distinguish packages.
        identity, _, source = dependency.partition(" (")
        name, _, version = identity.partition(" ")
        expected_source = source.removesuffix(")")
        matches = []
        for package, ref in by_name[name]:
            if version and version != package["version"]:
                continue
            origin = package.get("source", "")
            if expected_source and expected_source not in (origin, origin.partition("#")[0]):
                continue
            matches.append(ref)
        if len(matches) != 1:
            raise ValueError(f"Unresolved or ambiguous dependency {dependency!r} in {lockfile}")
        return matches[0]

    graph = []
    for entries in by_name.values():
        for package, ref in entries:
            deps = sorted({resolve(d) for d in package.get("dependencies", [])})
            graph.append({"ref": ref, "dependsOn": deps})
    if len({node["ref"] for node in graph}) != len(packages):
        raise ValueError(f"Duplicate component identities in {lockfile}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": roots[0],
            "properties": [
                {"name": "cargo:lockfile", "value": lockfile.relative_to(REPO).as_posix()},
                {"name": "cargo:lockfile:sha256", "value": sha256(lockfile)},
            ],
        },
        "components": sorted(components, key=lambda item: item["bom-ref"]),
        "dependencies": sorted(graph, key=lambda node: node["ref"]),
    }


def payload_files(directory):
    ignored = {"nido-app-linux-zoom", METADATA, "nido-provenance-attestation"}
    unknown = {path.name for path in directory.glob("nido-*")} - PAYLOADS.keys() - ignored
    if unknown:
        raise ValueError(f"Unknown artifacts: {sorted(unknown)}")

    files = []
    for artifact, patterns in PAYLOADS.items():
        group = directory / artifact
        if group.is_symlink() or not group.is_dir():
            raise ValueError(f"Missing artifact directory: {group}")
        missing = set(patterns)
        for path in sorted(group.rglob("*")):
            if path.is_symlink():
                raise ValueError(f"Symlink in artifact: {path}")
            if path.is_dir():
                continue
            relative = path.relative_to(directory).as_posix()
            matches = {pattern for pattern in patterns if fnmatchcase(path.name, pattern)}
            if not matches or not path.is_file() or not path.stat().st_size:
                raise ValueError(f"Unexpected or empty payload: {relative}")
            if not relative.isprintable() or "\\" in relative:
                raise ValueError(f"Invalid checksum filename: {relative!r}")
            missing -= matches
            files.append(path)
        if missing:
            raise ValueError(f"Missing {', '.join(sorted(missing))} in {group}")
    return files


def generate(directory):
    files = payload_files(directory)
    output = directory / METADATA
    output.mkdir(exist_ok=True)
    for label, lockfile in [("service", "Cargo.lock"), ("desktop", "app/Cargo.lock")]:
        sbom = output / f"{label}.cdx.json"
        contents = json.dumps(lock_inventory(REPO / lockfile), indent=2, sort_keys=True)
        sbom.write_text(contents + "\n", encoding="utf-8", newline="\n")
        files.append(sbom)
    names = sorted(path.relative_to(directory).as_posix() for path in files)
    lines = [f"{sha256(directory / name)}  {name}\n" for name in names]
    (output / "SHA256SUMS").write_text("".join(lines), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="extracted Actions artifacts, one directory per artifact")
    generate(parser.parse_args().directory)
