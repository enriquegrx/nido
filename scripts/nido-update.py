#!/usr/bin/env python3
"""Prepara o verifica una versión firmada de Nido para macOS sin acceder a la red."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile


FORMAT = "nidoplusplus-macos-zip-v1"
LIMIT = 256 * 1024 * 1024
# RFC 8410 SubjectPublicKeyInfo header for a 32-byte Ed25519 public key.
SPKI = bytes.fromhex("302a300506032b6570032100")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def openssl(*args):
    tool = os.environ.get("OPENSSL")
    if not tool:
        tool = next((p for p in ("/opt/homebrew/opt/openssl@3/bin/openssl",
                                "/usr/local/opt/openssl@3/bin/openssl") if Path(p).is_file()), "openssl")
    try:
        return subprocess.check_output([tool, *args])
    except subprocess.CalledProcessError:
        raise ValueError("Comprueba la firma, la clave y la disponibilidad de OpenSSL 3") from None


def version(s):
    require(isinstance(s, str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,9})(?:\.(?:0|[1-9][0-9]{0,9})){2}", s),
            "Usa una versión estable x.y.z")
    nums = tuple(map(int, s.split(".")))
    require(max(nums) < 2**32, "Versión fuera de rango")
    return nums


def unique(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "Campo repetido")
    return fields


def filename(release):
    return f"nidoplusplus-{release['version']}-{release['arch']}.zip"


def inspect_zip(path, expected):
    """Check release identity before signing. Never execute archive members."""
    with zipfile.ZipFile(path) as archive, tempfile.TemporaryDirectory() as work:
        total = 0
        names = set()
        for item in archive.infolist():
            name = item.filename
            total += item.file_size
            require(total <= 4 * LIMIT and name.startswith(("NIDO ++.app/", "__MACOSX/"))
                    and ".." not in name.split("/") and "\\" not in name
                    and not stat.S_ISLNK(item.external_attr >> 16)
                    and name.casefold() not in names, "Contenido ZIP no admitido")
            names.add(name.casefold())
        require(archive.testzip() is None, "El ZIP contiene archivos dañados")
        plist = "NIDO ++.app/Contents/Info.plist"
        require(archive.getinfo(plist).file_size <= 1024 * 1024, "Info.plist demasiado grande")
        info = plistlib.loads(archive.read(plist))
        require(info["CFBundleIdentifier"] == "io.github.enriquegrx.nidoplusplus"
                and info["CFBundleShortVersionString"] == expected
                and info["CFBundleExecutable"] == "nido-app", "El ZIP no corresponde a Nido o a esa versión")
        targets = set()
        for exe in ("nido-app", "nido"):
            binary = Path(work) / exe
            with archive.open("NIDO ++.app/Contents/MacOS/" + exe) as src, binary.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            arches = subprocess.check_output(["/usr/bin/lipo", "-archs", binary], text=True)
            targets.add(tuple(sorted(arches.split())))
        require(len(targets) == 1, "Las arquitecturas de la app y del servicio no coinciden")
        return {("arm64",): "arm64", ("x86_64",): "x86_64",
                ("arm64", "x86_64"): "universal"}[targets.pop()]


def bounded_file(path, limit):
    def opener(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    stream = open(path, "rb", opener=opener)
    meta = os.fstat(stream.fileno())
    if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= limit:
        stream.close()
        raise ValueError("Tipo o tamaño de archivo no válido")
    return stream


def checksum(path, size):
    digest = hashlib.sha256()
    total = 0
    with bounded_file(path, LIMIT) as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            total += len(chunk)
            require(total <= size, "ZIP demasiado grande")
            digest.update(chunk)
    require(total == size, "ZIP incompleto")
    return digest.hexdigest()


def verify(directory, public_key, current=None):
    require(re.fullmatch(r"[a-f0-9]{64}", public_key) and int(public_key, 16), "Clave pública no válida")
    manifest = directory / "manifest.json"
    with bounded_file(manifest, 4096) as stream:
        encoded = stream.read(4097)
    require(len(encoded) <= 4096, "Manifiesto demasiado grande")
    env = json.loads(encoded.decode("utf-8"), object_pairs_hook=unique)
    require(set(env) == {"message", "signature"} and re.fullmatch(r"[a-f0-9]{128}", env["signature"]),
            "Sobre de firma no válido")
    with tempfile.TemporaryDirectory() as work:
        msg, sig, pub = (Path(work) / x for x in ("message", "signature", "public.der"))
        pub.write_bytes(SPKI + bytes.fromhex(public_key))
        msg.write_bytes(env["message"].encode("utf-8"))
        sig.write_bytes(bytes.fromhex(env["signature"]))
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", pub,
                "-in", msg, "-sigfile", sig)
    release = json.loads(env["message"], object_pairs_hook=unique)
    require(set(release) == {"format", "version", "arch", "size", "sha256"}
            and release["format"] == FORMAT and release["arch"] in ("arm64", "x86_64", "universal")
            and type(release["size"]) is int and 0 < release["size"] <= LIMIT, "Manifiesto incompatible")
    new_version = version(release["version"])
    if current is not None:
        require(new_version > version(current), "La versión no es posterior a la instalada")
    package = directory / filename(release)
    require(checksum(package, release["size"]) == release["sha256"], "ZIP alterado o incompleto")
    return release


def publish(args):
    version(args.version)
    key = args.key
    require(key.is_file() and not key.is_symlink() and key.stat().st_mode & 0o077 == 0,
            "La clave privada debe ser un archivo personal con permisos 0600 o 0400")
    require(args.out.resolve() not in key.resolve().parents, "Guarda la clave fuera del directorio de salida")
    pub = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
    require(pub.startswith(SPKI) and len(pub) == len(SPKI) + 32, "Se requiere una clave Ed25519")
    public_key = pub[len(SPKI):].hex()
    require(os.getenv("NIDOPLUSPLUS_UPDATE_PUBLIC_KEY", public_key) == public_key,
            "La clave privada no corresponde a NIDOPLUSPLUS_UPDATE_PUBLIC_KEY")
    require(args.archive.is_file() and 0 < args.archive.stat().st_size <= LIMIT, "Tamaño de ZIP no válido")
    args.out.mkdir(mode=0o755, parents=True, exist_ok=True)
    require(not args.out.is_symlink() and not (args.out.stat().st_mode & 0o022),
            "Usa un directorio de salida privado del responsable del lanzamiento")
    with tempfile.TemporaryDirectory(dir=args.out) as temp:
        stage = Path(temp)
        archive = stage / "release.zip"
        shutil.copyfile(args.archive, archive)
        size = archive.stat().st_size
        release = {"format": FORMAT, "version": args.version, "arch": inspect_zip(archive, args.version),
                   "size": size, "sha256": checksum(archive, size)}
        package = stage / filename(release)
        archive.rename(package)
        msg = stage / "message"
        msg.write_text(json.dumps(release, separators=(",", ":"), sort_keys=True), encoding="utf-8")
        sig = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", msg)
        manifest = stage / "manifest.json"
        manifest.write_text(json.dumps({"message": msg.read_text(), "signature": sig.hex()}) + "\n")
        verify(stage, public_key)
        dest = args.out / manifest.name
        if dest.exists():
            last = verify(args.out, public_key)
            require(release == last or version(args.version) > version(last["version"]),
                    "No se puede retroceder o cambiar el contenido de una versión publicada")
        for path in (package, manifest):
            path.chmod(0o644)
            path.replace(args.out / path.name)
    return release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    sign = commands.add_parser("publish", help="Prepara en disco el ZIP y su manifiesto firmado")
    sign.add_argument("--key", required=True, type=Path)
    sign.add_argument("--archive", required=True, type=Path)
    sign.add_argument("--version", required=True)
    sign.add_argument("--out", required=True, type=Path)
    check = commands.add_parser("verify", help="Verifica la firma, el tamaño y el SHA-256 sin abrir el ZIP")
    check.add_argument("--public-key", required=True)
    check.add_argument("--dir", required=True, type=Path)
    check.add_argument("--current", help="Exige una versión superior a la indicada")
    args = parser.parse_args()
    try:
        release = publish(args) if args.action == "publish" else verify(args.dir, args.public_key, args.current)
    except (OSError, KeyError, ValueError, TypeError, AttributeError, RuntimeError, zipfile.BadZipFile,
            plistlib.InvalidFileException, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Actualización rechazada. {error}\n")
    print(f"{filename(release)}  SHA-256 {release['sha256']}")


if __name__ == "__main__":
    main()
