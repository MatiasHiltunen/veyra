#!/usr/bin/env python3
"""Build the exact upstream QEMU used by the R5 execution gate.

This provisions a test dependency, never a production VEYRA compiler helper.
Build storage must stay outside the repository so isolated verification cannot
copy a large tool checkout or mistake it for project input. CI supplies the host
compiler, pkg-config, GLib development package and zlib development package.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys


UPSTREAM = "https://github.com/qemu/qemu.git"
TAG = "v9.2.0"
TAG_OBJECT = "55162f76c8d6698c22d9e805f29b1faf15d9724a"
COMMIT = "ae35f033b874c627d81d51070187fbf55f0bf1a7"
TREE = "4a14da021169b648620916239c3589ac5333d65b"
SUBPROJECTS = {
    "dtc": "b6910bec11614980a21e46fbccc35934b671bd81",
    "keycodemapdb": "f5772a62ec52591ff6870b7e8ef32482371f22c6",
    "berkeley-softfloat-3": "b64af41c3276f97f0e181920400ee056b9c88037",
    "berkeley-testfloat-3": "e7af9751d9f9fd3b47911f51a5cfd08af256a9ab",
}
PYTHON_PACKAGES = ["meson==1.5.0", "ninja==1.11.1.3", "pycotap==1.3.1", "distlib==0.3.9"]
CONFIGURE = ["--target-list=aarch64-softmmu", "--without-default-features",
             "--enable-system", "--enable-tcg", "--enable-fdt=internal",
             "--disable-docs", "--disable-tools", "--disable-user", "--disable-werror"]
VERSION_RE = re.compile(r"QEMU emulator version 9\.2\.0(?: \(v9\.2\.0\))?\Z")
FORMAT = "veyra-qemu-build-1"


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _capture(command, *, cwd=None, env=None):
    p = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
    _require(p.returncode == 0, f"command failed {command!r}: {p.stderr.strip()}")
    return p.stdout.strip()


def _logged(command, path, *, cwd=None, env=None):
    with path.open("w") as f:
        p = subprocess.run(command, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT,
                           timeout=1800)
    _require(p.returncode == 0, f"build command failed; inspect {path}")


def _git(source, *args):
    return _capture(["git", "-C", str(source), *args])


def _source_identity(source, *, subprojects):
    _require(_git(source, "rev-parse", "HEAD") == COMMIT, "QEMU source commit mismatch")
    _require(_git(source, "rev-parse", "HEAD^{tree}") == TREE, "QEMU source tree mismatch")
    _require(_git(source, "rev-parse", TAG) == TAG_OBJECT, "QEMU tag object mismatch")
    _require(not _git(source, "status", "--porcelain", "--untracked-files=no"),
             "QEMU tracked source has local changes")
    identities = {}
    if subprojects:
        for name, revision in SUBPROJECTS.items():
            path = source / "subprojects" / name
            _require(_git(path, "rev-parse", "HEAD") == revision,
                     f"QEMU subproject {name} revision mismatch")
            _require(not _git(path, "status", "--porcelain", "--untracked-files=no"),
                     f"QEMU subproject {name} tracked source has local changes")
            overlay = source / "subprojects" / "packagefiles" / name
            if overlay.is_dir():
                for original in overlay.rglob("*"):
                    if original.is_file():
                        copied = path / original.relative_to(overlay)
                        _require(copied.is_file() and _sha(copied) == _sha(original),
                                 f"QEMU subproject {name} Meson overlay mismatch")
            identities[name] = revision
    return {"upstream": UPSTREAM, "tag": TAG, "tag_object": TAG_OBJECT,
            "commit": COMMIT, "tree": TREE, "subprojects": identities}


def _version(binary):
    version = _capture([str(binary), "--version"])
    _require(version.splitlines() and VERSION_RE.fullmatch(version.splitlines()[0]),
             "built executable is not QEMU 9.2.0")
    return version


def _configured_command(directory):
    """Check QEMU's actual saved configure invocation without executing it."""
    lines = (directory / "build" / "config.status").read_text().splitlines()
    commands = [shlex.split(line) for line in lines if line.startswith("exec ")]
    expected = ["exec", str(directory / "source" / "configure"),
                "--python=" + str(directory / "build-python" / "bin" / "python"),
                *CONFIGURE, "$@"]
    _require(commands == [expected], "saved QEMU configure invocation differs from the pinned recipe")
    return expected[1:-1]


def _directory(value):
    directory = Path(value).expanduser().resolve()
    project = Path(__file__).resolve().parents[1]
    _require(not directory.is_relative_to(project),
             "QEMU build/cache directory must be outside the VEYRA repository")
    _require(not directory.exists() or directory.is_dir(), "build directory is not a directory")
    return directory


def validate_cached(directory):
    """Validate the existing cache's source/build record and actual executable."""
    directory = _directory(directory)
    record = json.loads((directory / "qemu-build.json").read_text())
    _require(type(record) is dict and record.get("format") == FORMAT, "invalid QEMU cache record")
    _require(record.get("source_commit") == COMMIT, "QEMU cache source commit pin mismatch")
    _require(record.get("setup_sha256") == _sha(__file__), "QEMU setup script changed; use a new cache key")
    _require(record.get("configure_options") == CONFIGURE
             and record.get("python_packages") == PYTHON_PACKAGES, "QEMU cache build recipe mismatch")
    source = directory / "source"
    identity = _source_identity(source, subprojects=True)
    _require(record.get("source") == identity, "QEMU cache source provenance mismatch")
    _require(record.get("configured_command") == _configured_command(directory),
             "QEMU cache saved configure record mismatch")
    binary = directory / "build" / "qemu-system-aarch64"
    _require(binary.is_file() and os.access(binary, os.X_OK), "QEMU cached executable missing")
    _require(record.get("binary", {}).get("sha256") == _sha(binary)
             and record["binary"].get("bytes") == binary.stat().st_size,
             "QEMU cached executable content differs from its build record")
    _require(record["binary"].get("version") == _version(binary), "QEMU cached executable version mismatch")
    result = dict(record)
    result.update(reused=True, directory=str(directory), executable=str(binary))
    return result


def provision(directory, *, jobs=2, reuse_only=False):
    directory = _directory(directory)
    _require(type(jobs) is int and 1 <= jobs <= 32, "jobs must be an exact integer in 1..32")
    _require(type(reuse_only) is bool, "reuse_only must be Boolean")
    if (directory / "qemu-build.json").is_file():
        return validate_cached(directory)
    _require(not reuse_only, "no completed pinned QEMU cache is available")
    allowed = {"source", "build", "build-python", "logs", "qemu-build.json"}
    _require(not directory.exists() or all(p.name in allowed for p in directory.iterdir()),
             "build directory contains unrelated files; choose a separate QEMU cache directory")
    # Fail before downloading if the host development dependencies are absent.
    host = {"platform": platform.platform(), "python": sys.version.split()[0],
            "compiler": _capture(["cc", "--version"]).splitlines()[0],
            "glib": _capture(["pkg-config", "--modversion", "glib-2.0"]),
            "zlib": _capture(["pkg-config", "--modversion", "zlib"])}
    _capture(["pkg-config", "--cflags", "--libs", "glib-2.0"])
    directory.mkdir(parents=True, exist_ok=True)
    logs = directory / "logs"
    logs.mkdir(exist_ok=True)
    source, build, venv = (directory / p for p in ("source", "build", "build-python"))
    commands = []

    def run(command, name, *, cwd=None, env=None):
        commands.append(list(command))
        _logged(command, logs / (name + ".log"), cwd=cwd, env=env)

    if not source.exists():
        run(["git", "clone", "--depth", "1", "--branch", TAG, UPSTREAM, str(source)], "clone")
    _source_identity(source, subprojects=False)
    if not (venv / "bin" / "python").is_file():
        run([sys.executable, "-m", "venv", str(venv)], "venv")
    python = venv / "bin" / "python"
    run([str(python), "-m", "pip", "install", "--disable-pip-version-check", *PYTHON_PACKAGES], "python-dependencies")
    env = dict(os.environ)
    env["PATH"] = str(venv / "bin") + os.pathsep + env["PATH"]
    # Prevent an unrelated ambient package target from supplying build modules.
    env.pop("PYTHONPATH", None)
    build.mkdir(exist_ok=True)
    run([str(source / "configure"), "--python=" + str(python), *CONFIGURE],
        "configure", cwd=build, env=env)
    configured = _configured_command(directory)
    identity = _source_identity(source, subprojects=True)
    run([str(venv / "bin" / "ninja"), "-C", str(build), "-j", str(jobs), "qemu-system-aarch64"],
        "build", env=env)
    _require(_source_identity(source, subprojects=True) == identity,
             "QEMU source changed during compilation")
    binary = build / "qemu-system-aarch64"
    version = _version(binary)
    record = {"format": FORMAT, "source_commit": COMMIT,
              "setup_sha256": _sha(__file__), "source": identity,
              "configure_options": CONFIGURE, "python_packages": PYTHON_PACKAGES,
              "configured_command": configured, "host": host, "commands": commands,
              "binary": {"sha256": _sha(binary), "bytes": binary.stat().st_size,
                         "version": version},
              "limitations": ["Host compiler, libraries, Python and build tools remain trusted dependencies.",
                              "Content hashes bind this local build record; they are not a signed build attestation."]}
    path = directory / "qemu-build.json"
    path.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    result = validate_cached(directory)
    result["reused"] = False
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, help="QEMU build/cache directory outside this repository")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--reuse-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = provision(args.directory, jobs=args.jobs, reuse_only=args.reuse_only)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"QEMU setup failed: {exc}\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
