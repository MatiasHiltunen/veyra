#!/usr/bin/env python3
"""Run the full gate in a disposable copy, retaining only this run's evidence.

The root SHA256SUMS describes the historical R1 delivery. This runner instead
hashes the current copied inputs and produces a separate artifact inventory.
The --artifacts directory must be new or empty; choose a new path for a rerun.
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RESULT_DIRS = ("results", "native_owner/results", "call_module/results", "boot/results", "mmu_boot/results", "context_boot/results", "user_boot/results", "irq_boot/results", "dispatch_boot/results", "cost_baseline/results", "execution_cost/results", "leaf_entry/results", "model/results")
REVIEW_SUFFIXES = (".json", ".raw.json", ".supplement.json", ".stderr.txt")
REVIEW_OUTPUTS = tuple("review/gemini_fixed_suite" + suffix for suffix in REVIEW_SUFFIXES)
EXCLUDED_PATHS = set(RESULT_DIRS) | {
    "model/tla2tools.jar", "model/tlc_states", "SHA256SUMS",
    *("review/gemini_" + kind + "_suite" + suffix
      for kind in ("baseline", "fixed") for suffix in REVIEW_SUFFIXES),
}
EXCLUDED_NAMES = {".git", ".venv", "venv", "__pycache__", ".pytest_cache",
                  ".mypy_cache", ".ruff_cache", ".ci-artifacts", "node_modules"}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def digest(path):
    data = path.read_bytes()
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def source_files(root, artifacts=None):
    """Enumerate regular input files without following links out of the copy."""
    def excluded(path):
        relative = path.relative_to(root)
        name = relative.as_posix()
        return (bool(EXCLUDED_NAMES.intersection(relative.parts))
                or path == artifacts
                or any(name == item or name.startswith(item + "/") for item in EXCLUDED_PATHS)
                or path.suffix in (".pyc", ".pyo"))

    for directory, dirs, names in os.walk(root, followlinks=False):
        parent = Path(directory)
        dirs[:] = sorted(name for name in dirs if not excluded(parent / name))
        for name in dirs + sorted(names):
            path = parent / name
            if excluded(path):
                continue
            if path.is_symlink():
                raise ValueError(f"input symlinks are unsupported: {path.relative_to(root)}")
            if path.is_file():
                yield path


def input_inventory(root, artifacts=None):
    return {path.relative_to(root).as_posix(): digest(path)
            for path in source_files(root, artifacts)}


def snapshot_source(source, target, artifacts):
    target.mkdir()
    for path in source_files(source, artifacts):
        destination = target / path.relative_to(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)


def constant(path, name):
    """Read declared literal configuration without importing or running tests."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == name for target in node.targets):
            return ast.literal_eval(node.value)
    raise ValueError(f"missing literal {name} in {path.name}")


def git_provenance(root):
    result = {}
    for key, args in (("commit", ["rev-parse", "HEAD"]),
                      ("tree", ["rev-parse", "HEAD^{tree}"]),
                      ("working_tree_status", ["status", "--porcelain", "--untracked-files=all"])):
        try:
            proc = subprocess.run(["git", "-C", str(root), *args], text=True,
                                  capture_output=True, check=True)
            result[key] = proc.stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            result[key] = None
    return result


def runtime_provenance(deps):
    env = dict(os.environ, PYTHONOPTIMIZE="0", PYTHONDONTWRITEBYTECODE="1")
    if deps:
        env["PYTHONPATH"] = str(deps) + os.pathsep + env.get("PYTHONPATH", "")
    probe = subprocess.run(
        [sys.executable, "-c", "import json,unicorn,capstone; print(json.dumps("
         "{'unicorn':unicorn.__version__,'capstone':capstone.__version__}))"],
        env=env, text=True, capture_output=True)
    if probe.returncode:
        raise RuntimeError("test dependency import failed: " + probe.stderr.strip())
    java = subprocess.run(["java", "-version"], text=True, capture_output=True, check=True)
    return {"python": platform.python_version(), "python_executable": sys.executable,
            "platform": platform.platform(), "java": (java.stdout + java.stderr).strip(),
            "packages": json.loads(probe.stdout), "deps_directory": str(deps) if deps else None}


def qemu_provenance(binary):
    chosen = binary or shutil.which('qemu-system-aarch64')
    if not chosen:
        raise ValueError('full gate requires QEMU9.2.0; pass --qemu')
    path = Path(chosen).resolve(strict=True)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError('QEMU dependency is not an executable file')
    proc = subprocess.run([str(path), '--version'], text=True, capture_output=True,
                          check=True, timeout=10)
    version = proc.stdout.splitlines()[0] if proc.stdout else ''
    if not re.match(r'^QEMU emulator version 9\.2\.0(?:\s|$)', version):
        raise ValueError('QEMU dependency version differs from pinned9.2.0')
    return {'path':str(path), 'version':version, **digest(path)}


def reference_clang_provenance(snapshot, binary):
    """Use the copied pinning code to validate the external test toolchain."""
    if binary is None:
        raise ValueError('full execution-cost gate requires --reference-clang')
    path = Path(binary).resolve(strict=True)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError('reference Clang dependency is not an executable file')
    command = [sys.executable, '-c',
               'import json,sys; from pathlib import Path; '
               'from tools.setup_reference_clang import verify_toolchain; '
               'print(json.dumps(verify_toolchain(Path(sys.argv[1])), sort_keys=True))',
               str(path)]
    checked = subprocess.run(command, cwd=snapshot, text=True, capture_output=True,
                             env=dict(os.environ, PYTHONOPTIMIZE='0', PYTHONDONTWRITEBYTECODE='1'),
                             timeout=120)
    if checked.returncode:
        raise ValueError('reference Clang pin validation failed: ' + checked.stderr[-2000:].strip())
    verified = json.loads(checked.stdout)
    if type(verified) is not dict:
        raise ValueError('reference Clang pin validator returned invalid provenance')
    return {'path': str(path), **digest(path), 'toolchain': verified}


def retain_qemu_build_record(path, runtime, setup_script, artifacts):
    """Bind supplied build observations to this recipe and executed dependency.

    CI's setup step validates the source checkout and actual configuration.
    This record is retained evidence, not a signed build attestation.
    """
    data = path.read_bytes()
    if len(data) > 1024 * 1024:
        raise ValueError('QEMU build record exceeds the evidence size limit')
    record = json.loads(data)
    if type(record) is not dict or record.get('format') != 'veyra-qemu-build-1':
        raise ValueError('invalid QEMU build record format')
    commit = constant(setup_script, 'COMMIT')
    source, binary = record.get('source'), record.get('binary')
    if (record.get('source_commit') != commit or type(source) is not dict
            or source.get('commit') != commit):
        raise ValueError('QEMU build record does not name the pinned source commit')
    if record.get('setup_sha256') != digest(setup_script)['sha256']:
        raise ValueError('QEMU build record belongs to a different setup recipe')
    if (type(binary) is not dict or type(binary.get('bytes')) is not int
            or binary.get('sha256') != runtime['sha256']
            or binary['bytes'] != runtime['bytes']
            or type(binary.get('version')) is not str
            or binary['version'].splitlines()[:1] != [runtime['version']]):
        raise ValueError('QEMU build record does not bind the executable used by the gate')
    (artifacts / 'qemu-build.json').write_bytes(data)
    return {'source_commit': commit, 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest(),
            'scope': 'Observed build record; not a signed build attestation.'}


def execute_gate(snapshot, command, logfile):
    env = dict(os.environ, PYTHONOPTIMIZE="0", PYTHONDONTWRITEBYTECODE="1")
    with logfile.open("w", encoding="utf-8") as log:
        with subprocess.Popen(command, cwd=snapshot, env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            for line in proc.stdout:
                log.write(line)
                log.flush()
                print(line, end="", flush=True)
            return proc.wait()


def validate_summary(snapshot, expected, reference_clang=None, deps=None):
    errors = []
    try:
        report = json.loads((snapshot / "results/all_runs.json").read_text(encoding="utf-8"))
        if report.get("status") != "passed":
            errors.append("runner summary does not report passed")
        for flag in ("external_execution_requested", "tlc_requested", "qemu_requested"):
            if report.get(flag) is not True:
                errors.append(f"full gate requires {flag}=true")
        layers = report.get("layers", [])
        if [layer.get("name") for layer in layers] != list(expected):
            errors.append("runner summary does not contain the exact declared layer sequence")
        for layer in layers:
            name = layer.get("name", "unnamed")
            if (type(layer.get("exit")) is not int or layer["exit"] != 0
                    or layer.get("status") not in (None, "passed")):
                errors.append(f"layer {name} failed or was skipped")
            relative = Path(layer.get("log", ""))
            logdir = "native_owner/results" if name.startswith("native_owner_") else "results"
            expected_log = Path(logdir) / f"{name}_runner.log"
            if (relative.is_absolute() or ".." in relative.parts
                    or relative != expected_log
                    or not (snapshot / relative).is_file()):
                errors.append(f"layer {name} has no fresh runner log")
        for name in ('boot', 'mmu_boot', 'context_boot', 'user_boot', 'irq_boot', 'dispatch_boot'):
            if name not in expected:
                continue
            boot = json.loads((snapshot / name / 'results/summary.json').read_text(encoding='utf-8'))
            if (boot.get('status') != 'passed' or boot.get('full_gate') is not True
                    or boot.get('qemu_requested') is not True):
                errors.append(f'{name} layer lacks a fresh full QEMU execution gate')
            count, cases = boot.get('qemu_execution_cases'), boot.get('qemu_cases')
            if (type(count) is not int or count <= 0 or type(cases) is not list
                    or len(cases) != count or not all(type(case) is dict
                        and type(case.get('execution')) is dict
                        and case['execution'].get('passed') is True for case in cases)):
                errors.append(f'{name} layer lacks a positive matching set of passed QEMU cases')
        if 'cost_baseline_smoke' in expected:
            # Run the evidence validator from the exact copied implementation.
            # An exit0 wrapper alone cannot replace three fresh bound samples.
            command = [sys.executable, '-m', 'cost_baseline.runner', '--validate', '--mode', 'smoke',
                       '--out', str(snapshot / 'cost_baseline/results')]
            checked = subprocess.run(command, cwd=snapshot, text=True, capture_output=True,
                                     env=dict(os.environ, PYTHONOPTIMIZE='0', PYTHONDONTWRITEBYTECODE='1'),
                                     timeout=120)
            if checked.returncode != 0:
                errors.append('cost baseline smoke lacks fresh validated evidence: ' + checked.stderr[-2000:].strip())
        if 'execution_cost' in expected:
            if report.get('reference_compiler_requested') is not True:
                errors.append('full execution-cost gate requires reference_compiler_requested=true')
            if reference_clang is None:
                errors.append('execution-cost validation requires the pinned reference compiler')
            result = json.loads((snapshot / 'execution_cost/results/result.json').read_text(encoding='utf-8'))
            if (type(result) is not dict or result.get('format') != 'veyra-execution-cost-1'
                    or result.get('status') != 'pass'
                    or type(result.get('observation_count')) is not int
                    or result.get('observation_count') != 7938
                    or type(result.get('replay_count')) is not int
                    or result.get('replay_count') != 7938):
                errors.append('execution-cost layer lacks the complete observed and replayed matrix')
            elif reference_clang is not None:
                # This is an additional evidence-validation pass, not another
                # benchmark observation. Run copied code against this run's
                # retained records and the same exact compiler dependency.
                command = [sys.executable, '-m', 'execution_cost.runner', '--validate',
                           str(snapshot / 'execution_cost/results'), '--clang', str(reference_clang)]
                env = dict(os.environ, PYTHONOPTIMIZE='0', PYTHONDONTWRITEBYTECODE='1',
                           VEYRA_REFERENCE_CLANG=str(reference_clang))
                if deps:
                    env['PYTHONPATH'] = str(deps) + os.pathsep + env.get('PYTHONPATH', '')
                checked = subprocess.run(command, cwd=snapshot, text=True, capture_output=True,
                                         env=env, timeout=600)
                (snapshot / 'results/execution_cost_validation.log').write_text(
                    checked.stdout + checked.stderr, encoding='utf-8')
                if checked.returncode != 0:
                    detail = (checked.stderr or checked.stdout)[-2000:].strip()
                    errors.append('execution-cost layer lacks fresh validated evidence: ' + detail)
        if 'leaf_entry' in expected:
            if report.get('reference_compiler_requested') is not True:
                errors.append('full leaf-entry gate requires reference_compiler_requested=true')
            if reference_clang is None:
                errors.append('leaf-entry validation requires the pinned reference compiler')
            result = json.loads((snapshot / 'leaf_entry/results/result.json').read_text(encoding='utf-8'))
            if (type(result) is not dict or result.get('format') != 'veyra-leaf-entry-cost-1'
                    or result.get('status') != 'pass'
                    or any(type(result.get(key)) is not int or result[key] != value
                           for key, value in (('observation_count', 3969),
                                              ('replay_count', 3969),
                                              ('build_sample_count', 40)))):
                errors.append('leaf-entry layer lacks the complete execution and build matrix')
            elif reference_clang is not None:
                command = [sys.executable, '-m', 'leaf_entry.runner', '--validate',
                           str(snapshot / 'leaf_entry/results'), '--clang', str(reference_clang)]
                env = dict(os.environ, PYTHONOPTIMIZE='0', PYTHONDONTWRITEBYTECODE='1',
                           VEYRA_REFERENCE_CLANG=str(reference_clang))
                if deps:
                    env['PYTHONPATH'] = str(deps) + os.pathsep + env.get('PYTHONPATH', '')
                checked = subprocess.run(command, cwd=snapshot, text=True, capture_output=True,
                                         env=env, timeout=600)
                (snapshot / 'results/leaf_entry_validation.log').write_text(
                    checked.stdout + checked.stderr, encoding='utf-8')
                if checked.returncode != 0:
                    detail = (checked.stderr or checked.stdout)[-2000:].strip()
                    errors.append('leaf-entry layer lacks fresh validated evidence: ' + detail)
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        errors.append(f"missing or invalid fresh runner summary: {error}")
    return errors


def collect_outputs(snapshot, artifacts):
    paths = []
    for name in RESULT_DIRS:
        directory = snapshot / name
        if directory.is_symlink():
            raise ValueError(f"output symlinks are unsupported: {name}")
        if directory.exists():
            paths.extend(directory.rglob("*"))
    paths.extend(snapshot / name for name in REVIEW_OUTPUTS if (snapshot / name).exists())
    for path in sorted(paths):
        if path.is_symlink():
            raise ValueError(f"output symlinks are unsupported: {path.relative_to(snapshot)}")
        if path.is_file():
            destination = artifacts / path.relative_to(snapshot)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, destination)


def write_artifact_inventory(artifacts):
    lines = [f"{digest(path)['sha256']}  {path.relative_to(artifacts).as_posix()}\n"
             for path in sorted(artifacts.rglob("*"))
             if path.is_file() and path != artifacts / "SHA256SUMS"]
    (artifacts / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


def verify(source, artifacts, deps=None, tlc_jar=None, qemu=None, qemu_build_record=None,
           reference_clang=None):
    source, artifacts = source.resolve(), artifacts.resolve()
    deps = deps.resolve() if deps else None
    if source == artifacts or source.is_relative_to(artifacts):
        raise ValueError("artifact directory must not contain the source tree")
    if artifacts.exists() and (not artifacts.is_dir() or any(artifacts.iterdir())):
        raise ValueError("artifact directory must be new or empty; select another --artifacts path")
    artifacts.mkdir(parents=True, exist_ok=True)
    provenance = {
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source), "git": git_provenance(source),
        "github": {name: os.environ[name] for name in
                   ("GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")
                   if name in os.environ},
        "input_scope": "Current working-tree files copied before execution, excluding historical outputs, root SHA256SUMS, dependencies and caches.",
    }
    verification = {"status": "running", "full_gate": False, "runner_exit": None,
                    "source_unchanged": None, "changed_inputs": [], "errors": []}
    write_json(artifacts / "provenance.json", provenance)
    write_json(artifacts / "verification.json", verification)
    try:
        with tempfile.TemporaryDirectory(prefix="veyra-ci-") as temporary:
            snapshot = Path(temporary) / "source"
            snapshot_source(source, snapshot, artifacts)
            before = input_inventory(snapshot)
            write_json(artifacts / "inputs.json", before)
            expected = constant(snapshot / "run_all.py", "EXPECTED_LAYERS")
            if (not isinstance(expected, (list, tuple)) or not expected
                    or not all(isinstance(name, str) for name in expected)
                    or len(set(expected)) != len(expected)):
                raise ValueError("EXPECTED_LAYERS must declare unique layer names")
            verification["expected_layers"] = list(expected)
            try:
                if 'execution_cost' in expected or 'leaf_entry' in expected:
                    if reference_clang is not None and Path(reference_clang).resolve().is_relative_to(source):
                        raise ValueError('reference Clang test dependency must be outside the source tree')
                    provenance['reference_clang'] = reference_clang_provenance(snapshot, reference_clang)
                provenance["runtime"] = runtime_provenance(deps)
                provenance['qemu'] = qemu_provenance(qemu)
                if qemu_build_record is not None:
                    provenance['qemu']['build_record'] = retain_qemu_build_record(
                        qemu_build_record.resolve(), provenance['qemu'],
                        snapshot / 'tools/setup_qemu.py', artifacts)
                pinned = dict(line.split("==") for raw in
                              (snapshot / "requirements-test.txt").read_text(encoding="utf-8").splitlines()
                              if (line := raw.split("#", 1)[0].strip()))
                if provenance["runtime"]["packages"] != pinned:
                    raise ValueError("installed Unicorn/Capstone versions differ from requirements-test.txt")
                model_runner = snapshot / "model/run_models.py"
                expected_sha = constant(model_runner, "SHA256")
                provenance["tlc"] = {"url": constant(model_runner, "URL"),
                                     "expected_sha256": expected_sha, "observed_sha256": None}
                cached = tlc_jar.resolve() if tlc_jar else source / "model/tla2tools.jar"
                jar = snapshot / "model/tla2tools.jar"
                if tlc_jar or cached.exists():
                    if digest(cached)["sha256"] != expected_sha:
                        raise ValueError("cached TLC dependency hash mismatch")
                    shutil.copy2(cached, jar)
                    provenance["tlc"]["cache_source"] = str(cached)
                command = [sys.executable, "run_all.py", "--download-tlc",
                           '--qemu', provenance['qemu']['path']]
                if 'execution_cost' in expected or 'leaf_entry' in expected:
                    command.extend(['--reference-clang', provenance['reference_clang']['path']])
                if deps:
                    command.extend(["--deps", str(deps)])
                provenance["command"] = command
                write_json(artifacts / "provenance.json", provenance)
                verification["runner_exit"] = execute_gate(snapshot, command, artifacts / "runner.log")
                if verification["runner_exit"] != 0:
                    verification["errors"].append(f"full runner exited {verification['runner_exit']}")
                verification["errors"].extend(validate_summary(
                    snapshot, expected,
                    provenance.get('reference_clang', {}).get('path'), deps))
                if jar.is_file():
                    provenance["tlc"]["observed_sha256"] = digest(jar)["sha256"]
                if provenance["tlc"]["observed_sha256"] != expected_sha:
                    verification["errors"].append("TLC JAR is absent or does not match the pinned hash")
                if digest(Path(provenance['qemu']['path']))['sha256'] != provenance['qemu']['sha256']:
                    verification['errors'].append('QEMU executable changed during the gate')
                if 'execution_cost' in expected or 'leaf_entry' in expected:
                    observed = reference_clang_provenance(snapshot, provenance['reference_clang']['path'])
                    if observed != provenance['reference_clang']:
                        verification['errors'].append('reference Clang toolchain changed during the gate')
            finally:
                after = input_inventory(snapshot)
                verification["changed_inputs"] = sorted(
                    name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
                verification["source_unchanged"] = not verification["changed_inputs"]
                if verification["changed_inputs"]:
                    verification["errors"].append("copied source inputs changed during the gate")
                    write_json(artifacts / "inputs_after.json", after)
                collect_outputs(snapshot, artifacts)
    except Exception as error:
        verification["errors"].append(f"{type(error).__name__}: {error}")
    verification["full_gate"] = not verification["errors"]
    verification["status"] = "passed" if verification["full_gate"] else "failed"
    provenance["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
    write_json(artifacts / "provenance.json", provenance)
    write_json(artifacts / "verification.json", verification)
    write_artifact_inventory(artifacts)
    print(json.dumps(verification, indent=2))
    print(f"Fresh evidence: {artifacts}")
    return 0 if verification["full_gate"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, default=ROOT / ".ci-artifacts",
                        help="new or empty evidence directory (default: .ci-artifacts)")
    parser.add_argument("--deps", type=Path, help="existing target directory with pinned test packages")
    parser.add_argument("--tlc-jar", type=Path,
                        help="cached pinned JAR; defaults to model/tla2tools.jar if present, otherwise downloads")
    parser.add_argument('--qemu', type=Path, help='pinned QEMU9.2.0 system-aarch64 binary')
    parser.add_argument('--qemu-build-record', type=Path,
                        help='optional setup_qemu.py build record to bind and retain with evidence')
    parser.add_argument('--reference-clang', type=Path,
                        help='pinned Clang18.1.8 executable outside the source tree (test-only reference)')
    args = parser.parse_args()
    return verify(ROOT, args.artifacts, args.deps, args.tlc_jar, args.qemu, args.qemu_build_record,
                  args.reference_clang)


if __name__ == "__main__":
    raise SystemExit(main())
