#!/usr/bin/env python3
"""Provision/verify an isolated exact Clang 18.1.8 comparison dependency.

No package-manager configuration, system library, or project source is changed.
Only the selected executable and real ABI-5 terminfo library are extracted from
hash-pinned upstream archives. The installation must stay outside the checkout.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

PINS = Path(__file__).with_name("reference_clang18.json")
ROOT = Path(__file__).resolve().parents[1]
FORMAT = "veyra-reference-clang-installation-1"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _pins():
    data = json.loads(PINS.read_text(encoding="utf-8"))
    need(data["format"] == "veyra-reference-clang-pins-1", "unknown reference compiler pins")
    return data


def _prefix(value):
    value = Path(value).expanduser().absolute()
    need(not value.is_symlink(), "reference toolchain prefix must not be a symlink")
    value = value.resolve()
    need(not value.is_relative_to(ROOT), "reference compiler must be outside the VEYRA checkout")
    return value


def _environment(prefix):
    return {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
            "SOURCE_DATE_EPOCH": "0", "LD_LIBRARY_PATH": str(prefix / "lib")}


def verify_toolchain(clang_path: Path) -> dict:
    """Stable JSON provenance derived from actual files, not a cache record."""
    path = Path(clang_path).expanduser().absolute()
    need(path.name == "clang-18" and path.parent.name == "bin" and not path.is_symlink(),
         "reference compiler must be the regular bin/clang-18 executable")
    prefix = _prefix(path.parent.parent)
    path = prefix / "bin/clang-18"
    pins = _pins()
    need(platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64"),
         "pinned reference toolchain requires x86_64 Linux")
    for subdir in ("bin", "lib"):
        parent = prefix / subdir
        need(parent.is_dir() and not parent.is_symlink(), "toolchain runtime directory missing or symlinked")
        permitted = {name.split("/")[1] for name in (*pins["files"], *pins["symlinks"])
                     if name.startswith(subdir + "/")}
        need({entry.name for entry in parent.iterdir()} == permitted,
             "unexpected runtime file/configuration in reference " + subdir)
    actual = {}
    for name, expected in pins["files"].items():
        file = prefix / name
        need(file.is_file() and not file.is_symlink(), "missing regular reference dependency: " + name)
        observed = {"bytes": file.stat().st_size, "sha256": digest(file)}
        need(observed == expected, "reference dependency differs from pinned bytes: " + name)
        actual[name] = observed
    for name, target in pins["symlinks"].items():
        file = prefix / name
        need(file.is_symlink() and os.readlink(file) == target,
             "reference dependency symlink differs: " + name)
    need(os.access(path, os.X_OK), "reference executable is not executable")
    version = subprocess.run([str(path), "--no-default-config", "--version"], env=_environment(prefix),
                             capture_output=True, text=True, timeout=30)
    need(version.returncode == 0, "pinned reference compiler cannot execute")
    lines = version.stdout.strip().splitlines()
    need(lines == ["clang version 18.1.8", "Target: x86_64-unknown-linux-gnu", "Thread model: posix",
                   "InstalledDir: " + str(prefix / "bin")], "reference version/installation report differs")
    return {"format": FORMAT, "clang_path": str(path), "prefix": str(prefix),
            "pins_sha256": digest(PINS), "archive_sha256": pins["archive_sha256"],
            "library_package_sha256": pins["library_package_sha256"], "files": actual,
            "symlinks": pins["symlinks"], "version": "\n".join(lines[:3])}


def _download(url, path, size, expected):
    need(url.startswith("https://"), "compiler input must use HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": "VEYRA-reference-provisioner/1"})
    total, hashed = 0, hashlib.sha256()
    with urllib.request.urlopen(request, timeout=60) as source, path.open("wb") as target:
        while chunk := source.read(1024 * 1024):
            total += len(chunk)
            need(total <= size, "download exceeds pinned archive size")
            hashed.update(chunk)
            target.write(chunk)
    need(total == size and hashed.hexdigest() == expected, "download differs from pinned archive")


def _copy_member(archive, member, output):
    need(member.isfile() and not output.exists(), "selected archive member is not a unique regular file")
    output.parent.mkdir(parents=True, exist_ok=True)
    with archive.extractfile(member) as source, output.open("wb") as destination:
        shutil.copyfileobj(source, destination)


def provision(prefix):
    prefix = _prefix(prefix)
    if prefix.exists():
        return verify_toolchain(prefix / "bin/clang-18")
    pins = _pins()
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="veyra-clang-", dir=prefix.parent) as temp:
        work = Path(temp)
        archive, package, output = work / "llvm.tar.xz", work / "libtinfo5.deb", work / "install"
        output.mkdir()
        _download(pins["archive_url"], archive, pins["archive_bytes"], pins["archive_sha256"])
        _download(pins["library_package_url"], package, pins["library_package_bytes"],
                  pins["library_package_sha256"])
        with tarfile.open(archive, "r|xz") as tar:
            for member in tar:
                parts = PurePosixPath(member.name).parts
                if len(parts) == 3 and parts[1:] == ("bin", "clang-18"):
                    need(parts[0] not in ("..", "/"), "invalid LLVM archive root")
                    _copy_member(tar, member, output / "bin/clang-18")
        # dpkg-deb only decodes the hash-pinned package into stdout. We copy two
        # named regular members; no package scripts or filesystem extraction run.
        unpacked = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(package)],
                                  capture_output=True, timeout=30)
        need(unpacked.returncode == 0 and len(unpacked.stdout) <= 4 * 1024 * 1024,
             "could not decode pinned terminfo package")
        selected = {"lib/x86_64-linux-gnu/libtinfo.so.5.9": "lib/libtinfo.so.5.9",
                    "usr/share/doc/libtinfo5/copyright": "libtinfo5-copyright.txt"}
        with tarfile.open(fileobj=io.BytesIO(unpacked.stdout), mode="r:") as tar:
            for member in tar:
                name = str(PurePosixPath(member.name))
                if name in selected:
                    _copy_member(tar, member, output / selected[name])
        (output / "bin/clang-18").chmod(0o755)
        for name, target in pins["symlinks"].items():
            (output / name).symlink_to(target)
        verify_toolchain(output / "bin/clang-18")
        output.rename(prefix)
    return verify_toolchain(prefix / "bin/clang-18")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--prefix", type=Path)
    group.add_argument("--verify", type=Path, help="verify an existing installation prefix")
    args = parser.parse_args(argv)
    try:
        record = verify_toolchain(args.verify / "bin/clang-18") if args.verify else provision(args.prefix)
        print(json.dumps(record, sort_keys=True, indent=2))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, "reference Clang provisioning rejected: " + str(error) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
