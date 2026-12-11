"""Run the unchanged baseline with an empty application bytecode-cache policy.

Invoke this controller with Python -B. It does not delete caches: a preexisting
application .pyc rejects before measurement. Standard-library caches and ordinary
filesystem caches are outside this policy and remain explicitly uncontrolled.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from . import corpus, runner

POLICY = {
    "format": "veyra-application-bytecode-policy-1",
    "source_dirs": list(runner.SOURCE_DIRS),
    "file_suffix": ".pyc", "excluded_path_components": ["results"],
    "required_before": "empty", "required_after": "empty",
    "wrapper_dont_write_bytecode": True, "runner_flag": "-B",
    "runner_environment": {"PYTHONHASHSEED": "0", "PYTHONOPTIMIZE": "0",
                           "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8"},
    "worker_command": "unchanged frozen R11 protocol 2",
    "filesystem_cache_flushed": False, "stdlib_bytecode_cache_controlled": False,
}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def cache_inventory(source):
    """Scan every application source subtree; reject links instead of following."""
    source = Path(source)
    caches = []
    def scan_failed(error):
        raise error
    for dirname in runner.SOURCE_DIRS:
        base = source / dirname
        need(base.is_dir() and not base.is_symlink(), f"missing regular source directory: {dirname}")
        for directory, subdirs, files in os.walk(base, followlinks=False, onerror=scan_failed):
            current = Path(directory)
            kept = []
            for name in subdirs:
                if name == "results":
                    continue
                path = current / name
                need(not path.is_symlink(), "source-cache scan found a directory symlink")
                kept.append(name)
            subdirs[:] = kept
            for name in files:
                path = current / name
                need(not path.is_symlink(), "source-cache scan found a file symlink")
                if path.suffix == ".pyc":
                    raw = path.read_bytes()
                    caches.append({"path": path.relative_to(source).as_posix(),
                                   "bytes": len(raw), "sha256": sha(raw)})
    return sorted(caches, key=lambda entry: entry["path"])


def source_inventory(source):
    """Mirror the frozen runner's inventoried paths under an explicit checkout."""
    source = Path(source)
    paths = []
    for directory in runner.SOURCE_DIRS:
        for path in (source / directory).rglob("*.py"):
            if not {"results", "__pycache__"}.intersection(path.relative_to(source).parts):
                paths.append(path)
    paths.extend(source / "cost_baseline" / name for name in ("protocol.json", "corpus.json", "PROTOCOL.md"))
    for spec in corpus.case_specs():
        for name in spec["sources"]:
            if not name.startswith("generated/"):
                paths.append(source / name)
    inventory = {}
    for path in sorted(set(paths)):
        need(path.is_file() and not path.is_symlink(), "source inventory requires regular files")
        raw = path.read_bytes()
        inventory[path.relative_to(source).as_posix()] = {"bytes": len(raw), "sha256": sha(raw)}
    return inventory


def run_baseline(source, output, record):
    source, output, record = Path(source), Path(output), Path(record)
    need(sys.dont_write_bytecode is True, "invoke the cache controller with Python -B")
    need(not source.is_symlink() and source.is_dir(), "source must be a regular directory")
    need(not output.exists() and not output.is_symlink(), "baseline output must be new")
    need(not record.exists() and not record.is_symlink(), "cache record must be new")
    source, output, record = source.resolve(), output.resolve(), record.resolve()
    need(record.parent.is_dir(), "cache-record parent directory must exist")
    implementation = Path(__file__).read_bytes()
    control = {
        "format": "veyra-cost-cache-control-1", "status": "running", "policy": POLICY,
        "controller_sha256": sha(implementation), "started_at_utc": now(),
        "source_root": str(source), "output_root": str(output),
        "python_command": sys.executable, "wrapper_dont_write_bytecode": sys.dont_write_bytecode,
        "environment_control": POLICY["runner_environment"], "errors": [],
    }
    # Reserve the record without overwriting a competing creator. Failure paths
    # leave their own complete record; measurement output is never reused.
    with record.open("xb") as reserved:
        reserved.write(runner.canonical_json(control))
    try:
        scan_start = now()
        before = cache_inventory(source)
        control["pre_scan"] = {"started_at_utc": scan_start, "finished_at_utc": now(), "files": before}
        need(not before, "preexisting application .pyc files; explicitly purge generated caches before retrying")
        inputs = source_inventory(source)
        control["source_inputs_before"] = inputs
        command = [sys.executable, "-B", "-m", "cost_baseline.runner", "--mode", "baseline", "--out", str(output)]
        control["command"] = command
        env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
        env.update(POLICY["runner_environment"])
        control["run_started_at_utc"] = now()
        result = subprocess.run(command, cwd=source, env=env, text=True, capture_output=True)
        control["run_finished_at_utc"] = now()
        control.update(exit=result.returncode, stdout=result.stdout, stderr=result.stderr)
        control["stdout_sha256"] = sha(result.stdout.encode())
        control["stderr_sha256"] = sha(result.stderr.encode())
        scan_start = now()
        after = cache_inventory(source)
        control["post_scan"] = {"started_at_utc": scan_start, "finished_at_utc": now(), "files": after}
        control["source_inputs_after"] = source_inventory(source)
        need(not after, "application .pyc files appeared during the baseline")
        need(control["source_inputs_after"] == inputs, "baseline source inputs changed")
        need(result.returncode == 0, "baseline subprocess failed")
        freeze, summary = runner.read_json(output / "freeze.json"), runner.read_json(output / "summary.json")
        need(summary.get("status") == "passed" and summary.get("baseline_complete") is True,
             "baseline lacks complete success")
        need(freeze.get("implementation_inputs") == inputs == summary.get("implementation_inputs_after"),
             "baseline source inventory differs from cache-controller snapshot")
        need(freeze.get("source_root") == str(source) and freeze.get("output_root") == str(output),
             "baseline launch roots differ from cache controller")
        control["run_binding"] = {name: sha((output / name).read_bytes())
                                  for name in ("freeze.json", "summary.json", "SHA256SUMS")}
        need(implementation == Path(__file__).read_bytes(), "cache controller changed during measurement")
        control["status"] = "passed"
    except Exception as error:
        control["status"] = "failed"
        control["errors"] = [f"{type(error).__name__}: {error}"]
        raise
    finally:
        control["finished_at_utc"] = now()
        record.write_bytes(runner.canonical_json(control))
    return control


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "out", "record"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        control = run_baseline(args.source, args.out, args.record)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"cache-controlled baseline failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"status": control["status"], "record": str(args.record), "output": str(args.out)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
