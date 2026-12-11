"""Frozen, fresh-process emission/full-admission cost experiment.

This harness reports observations, not a performance pass/fail threshold. CI's
three-case smoke mode is deliberately distinct from the 19-case baseline.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import statistics
import subprocess
import sys
import time

from . import corpus
from .worker import PHASES, canonical_json, elf_sizes, without_diagnostics, _parse_json, read_memory

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = Path(__file__).resolve().parent
FORMAT = "veyra-cost-run-2"
SOURCE_DIRS = ("cost_baseline", "spike", "native_owner", "call_module", "boot",
               "mmu_boot", "context_boot", "user_boot", "irq_boot", "dispatch_boot")
SIZE_FIELDS = ("source_bytes", "elf_bytes", "executable_file_bytes", "load_file_bytes",
               "load_memory_bytes", "load_segments", "manifest_bytes",
               "manifest_without_diagnostics_bytes", "diagnostic_manifest_bytes", "verdict_bytes")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, name, minimum=0):
    need(type(value) is int and value >= minimum, f"{name} must be an exact integer >= {minimum}")
    return value


def write_json(path, value):
    path.write_bytes(canonical_json(value))


def read_json(path):
    raw = path.read_bytes()
    value = _parse_json(raw)
    need(raw == canonical_json(value), f"noncanonical JSON: {path.name}")
    return value


def load_protocol():
    # The settings are intentionally not an arbitrary benchmark configuration.
    # Changing them is a new protocol revision, never an after-results override.
    value = _parse_json((PACKAGE / "protocol.json").read_bytes())
    expected = {
        "format": "veyra-cost-protocol-2",
        "corpus_sha256": "b255e9cf599a7052efddc3d4edb1a0f24312be8d0cc75ce78105b0217c88fd98",
        "case_count": 19,
        "baseline": {"warmup_rounds": 1, "measurement_rounds": 7},
        "smoke": {"case_ids": ["scalar_bank0_64", "owner_n1_k16", "two_task_dispatch"],
                  "warmup_rounds": 0, "measurement_rounds": 1},
        "rotation_stride": 7, "sample_timeout_seconds": 120,
        "python_major_minor": [3, 12], "platform": "linux",
        "gc": "enabled_default_thresholds", "python_hash_seed": "0",
        "memory": {"primary": "proc_status_vm_hwm_bytes", "diagnostic": "getrusage_ru_maxrss_bytes",
                   "boundary": "after_postcheck_before_final_report", "accuracy": "kernel_accounting_estimate"},
        "python_optimize": "0", "python_dont_write_bytecode": "1",
        "timing_thresholds": None, "native_runtime_measured": False,
    }
    need(canonical_json(value) == canonical_json(expected), "settings differ from frozen protocol v2")
    specs = corpus.case_specs()
    need(len(specs) == 19 and sha(canonical_json(specs)) == value["corpus_sha256"],
         "current source corpus differs from frozen protocol")
    need((PACKAGE / "corpus.json").read_bytes() == canonical_json(specs),
         "corpus manifest differs from current source construction")
    return value


def planned_samples(mode):
    protocol = load_protocol()
    need(mode in ("baseline", "smoke"), "unknown experiment mode")
    ids = ([item["case_id"] for item in corpus.case_specs()] if mode == "baseline"
           else protocol["smoke"]["case_ids"])
    out = []
    for kind, rounds in (("warmup", protocol[mode]["warmup_rounds"]),
                         ("measurement", protocol[mode]["measurement_rounds"])):
        for round_number in range(rounds):
            shift = 0 if kind == "warmup" else protocol["rotation_stride"] * round_number % len(ids)
            for case_id in ids[shift:] + ids[:shift]:
                out.append(dict(case_id=case_id, kind=kind, round=round_number,
                                sample_index=len(out)))
    return out


def implementation_inventory():
    paths = []
    for directory in SOURCE_DIRS:
        for path in (ROOT / directory).rglob("*.py"):
            if not {"results", "__pycache__"}.intersection(path.relative_to(ROOT).parts):
                paths.append(path)
    paths.extend(PACKAGE / name for name in ("protocol.json", "corpus.json", "PROTOCOL.md"))
    for spec in corpus.case_specs():
        for name in spec["sources"]:
            if not name.startswith("generated/"):
                paths.append(ROOT / name)
    result = {}
    for path in sorted(set(paths)):
        need(not path.is_symlink() and path.is_file(), "measurement input must be a regular file")
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {"bytes": len(raw), "sha256": sha(raw)}
    return result


def _read_optional(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def runtime_provenance():
    cpu_info = _read_optional("/proc/cpuinfo") or ""
    cpu = {}
    for line in cpu_info.splitlines():
        key, separator, value = line.partition(":")
        if separator and key.strip() in ("vendor_id", "model name", "cpu family", "model", "stepping"):
            cpu.setdefault(key.strip(), value.strip())
    executable = Path(sys.executable).resolve()
    clocks = {}
    for name in ("perf_counter", "process_time"):
        clock = time.get_clock_info(name)
        clocks[name] = dict(implementation=clock.implementation, monotonic=clock.monotonic,
                            adjustable=clock.adjustable, resolution_seconds=clock.resolution)
    try:
        affinity = sorted(os.sched_getaffinity(0))
    except AttributeError:
        affinity = None
    frequencies = {}
    for name in ("scaling_governor", "scaling_min_freq", "scaling_max_freq", "scaling_cur_freq"):
        frequencies[name] = _read_optional("/sys/devices/system/cpu/cpu0/cpufreq/" + name)
    return dict(python_version=platform.python_version(), python_build=sys.version,
                executable=str(executable), executable_sha256=sha(executable.read_bytes()),
                platform=platform.platform(), machine=platform.machine(), cpu=cpu,
                cpu_count=os.cpu_count(), affinity=affinity, cpu0_frequency_observation=frequencies,
                load_average=list(os.getloadavg()), clocks=clocks,
                gc_enabled=gc.isenabled(), gc_thresholds=list(gc.get_threshold()),
                environment_control={"PYTHONHASHSEED": "0", "PYTHONOPTIMIZE": "0",
                                     "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8"},
                filesystem_cache="not flushed; fresh process does not imply cold caches",
                frequency_control="observed only; not locked", native_runtime_measured=False)


def _check_runtime(value):
    need(type(value) is dict, "missing worker runtime")
    need(type(value.get("python_version")) is str and value["python_version"].startswith("3.12."),
         "worker Python differs from the frozen major/minor")
    need(value.get("platform") == "linux", "worker platform differs")
    for key in ("hash_randomization", "optimize"):
        need(type(value.get(key)) is int and value[key] == 0, f"worker {key} differs")
    need(value.get("hash_seed_environment") == "0", "worker hash seed differs")
    for key in ("dont_write_bytecode", "gc_enabled"):
        need(value.get(key) is True, f"worker {key} differs")
    need(canonical_json(value.get("gc_thresholds")) == b"[700,10,10]\n", "worker GC thresholds differ")


def validate_sample(sample, expected, directory):
    """Validate one original worker record against its planned case and files."""
    directory = Path(directory)
    need(type(sample) is dict and sample.get("format") == "veyra-cost-sample-2"
         and sample.get("status") == "passed", "sample is not a successful worker result")
    for key in ("case_id", "corpus_sha256", "protocol_sha256"):
        need(type(sample.get(key)) is str and sample[key] == expected[key], f"sample {key} differs")
    integer(sample.get("sample_index"), "sample index")
    need(sample["sample_index"] == expected["sample_index"], "sample index/order differs")
    spec = expected["case_spec"]
    need(sample.get("case_spec_sha256") == sha(canonical_json(spec)), "sample case spec differs")
    inputs = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]}
              for item in spec["inputs"]}
    need(canonical_json(sample.get("inputs")) == canonical_json(inputs), "sample input inventory differs")
    _check_runtime(sample.get("runtime"))
    memory = sample.get("memory")
    need(type(memory) is dict and set(memory) == {"vm_hwm_bytes", "vm_rss_bytes", "ru_maxrss_bytes"},
         "sample memory counters differ")
    for key, value in memory.items():
        integer(value, key, 1)
    timing = sample.get("timing")
    need(type(timing) is dict and type(timing.get("phases")) is dict
         and set(timing["phases"]) == set(PHASES), "sample timing phase set differs")
    for phase in PHASES:
        values = timing["phases"][phase]
        need(type(values) is dict and set(values) == {"wall_ns", "cpu_ns"}, "invalid phase fields")
        for key in ("wall_ns", "cpu_ns"):
            integer(values[key], f"{phase}.{key}", 1)
    for key in ("worker_wall_ns", "worker_cpu_ns", "process_cpu_ns"):
        integer(timing.get(key), key, 1)
    need(sum(v["wall_ns"] for v in timing["phases"].values()) <= timing["worker_wall_ns"],
         "phase wall durations exceed the enclosing worker interval")
    need(sum(v["cpu_ns"] for v in timing["phases"].values()) <= timing["worker_cpu_ns"]
         <= timing["process_cpu_ns"], "phase/worker CPU durations are inconsistent")
    sizes = sample.get("sizes")
    need(type(sizes) is dict and set(sizes) == set(SIZE_FIELDS), "sample size fields differ")
    for key, value in sizes.items():
        integer(value, key)
    need(type(sample.get("artifact")) is dict and set(sample["artifact"]) == {
        "elf_sha256", "manifest_sha256", "verdict_sha256"}, "sample artifact fields differ")
    for name, field in (("image.elf", "elf_sha256"), ("manifest.json", "manifest_sha256"),
                        ("verdict.json", "verdict_sha256")):
        path = directory / name
        need(path.is_file() and not path.is_symlink(), f"missing regular sample artifact {name}")
        need(sha(path.read_bytes()) == sample["artifact"][field], f"sample {name} hash mismatch")
    elf = (directory / "image.elf").read_bytes()
    manifest = read_json(directory / "manifest.json")
    verdict = read_json(directory / "verdict.json")
    need(type(manifest) is dict and type(verdict) is dict and verdict.get("accepted") is True,
         "sample lacks an accepted full-image/interface verdict")
    binding = verdict.get("interface_admission")
    expected_mode = "benchmark_pinned_scalar_exports" if spec["family"].startswith("scalar_") else "caller_pinned"
    need(verdict.get("image_accepted") is True and type(binding) is dict
         and binding.get("matches") is True and binding.get("mode") == expected_mode,
         "sample lacks independently pinned interface admission")
    for key in ("expected", "exported"):
        need(canonical_json(binding.get(key)) == canonical_json(spec["expected_interface"]),
             f"verdict {key} interface differs from frozen corpus")
    actual_sizes = elf_sizes(elf)
    manifest_size = len(canonical_json(manifest))
    reduced_size = len(canonical_json(without_diagnostics(manifest)))
    actual_sizes.update(source_bytes=sum(item["bytes"] for item in inputs.values()),
                        manifest_bytes=manifest_size, manifest_without_diagnostics_bytes=reduced_size,
                        diagnostic_manifest_bytes=manifest_size-reduced_size,
                        verdict_bytes=len(canonical_json(verdict)))
    need(sizes == actual_sizes, "sample sizes disagree with actual saved files")


def summarize(observations):
    grouped = {}
    for observation in observations:
        if observation["kind"] == "measurement":
            grouped.setdefault(observation["case_id"], []).append(observation)
    out = []
    def distribution(values):
        median = statistics.median(values)
        return dict(min=min(values), median=median, max=max(values),
                    median_absolute_deviation=statistics.median(abs(v-median) for v in values))
    for case_id, values in sorted(grouped.items()):
        samples = [v["sample"] for v in values]
        metrics = {
            "subprocess_wall_ns": distribution([v["subprocess_wall_ns"] for v in values]),
            "worker_wall_ns": distribution([s["timing"]["worker_wall_ns"] for s in samples]),
            "worker_cpu_ns": distribution([s["timing"]["worker_cpu_ns"] for s in samples]),
        }
        for key in ("vm_hwm_bytes", "vm_rss_bytes", "ru_maxrss_bytes"):
            metrics[key] = distribution([s["memory"][key] for s in samples])
        for phase in PHASES:
            for unit in ("wall_ns", "cpu_ns"):
                metrics[f"{phase}_{unit}"] = distribution([s["timing"]["phases"][phase][unit] for s in samples])
        out.append(dict(case_id=case_id, samples=len(values), sizes=samples[0]["sizes"],
                        artifact=samples[0]["artifact"], metrics=metrics))
    return out


def _files(directory):
    paths = []
    for path in directory.rglob("*"):
        need(not path.is_symlink(), "evidence symlinks are unsupported")
        if path.is_file() and path != directory / "SHA256SUMS":
            paths.append(path)
    return sorted(paths)


def write_inventory(directory):
    lines = [f"{sha(path.read_bytes())}  {path.relative_to(directory).as_posix()}\n"
             for path in _files(directory)]
    (directory / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


def worker_command(freeze, expected, sample_directory):
    return [freeze["python_command"], "-m", "cost_baseline.worker", "--case", expected["case_id"],
            "--out", str(sample_directory), "--expected-corpus-sha256", freeze["corpus_sha256"],
            "--expected-protocol-sha256", freeze["protocol_sha256"],
            "--sample-index", str(expected["sample_index"])]


def validate_run(directory, require_mode=None):
    """Check complete collected evidence; does not repeat timed native checking."""
    directory = Path(directory)
    summary, freeze = read_json(directory / "summary.json"), read_json(directory / "freeze.json")
    need(type(summary) is dict and summary.get("format") == FORMAT
         and summary.get("status") == "passed", "run summary is not passed")
    mode = summary.get("mode")
    need(mode in ("baseline", "smoke") and (require_mode is None or mode == require_mode), "run mode differs")
    need(type(freeze) is dict and freeze.get("format") == "veyra-cost-freeze-2"
         and freeze.get("mode") == mode, "invalid run freeze identity")
    need(summary.get("errors") == [], "passed run contains errors")
    for key in ("coordinator_wall_ns", "coordinator_cpu_ns"):
        integer(summary.get(key), key, 1)
    coordinator_memory = summary.get("coordinator_memory")
    need(type(coordinator_memory) is dict and set(coordinator_memory) == {"vm_hwm_bytes", "vm_rss_bytes", "ru_maxrss_bytes"},
         "missing coordinator memory observations")
    for key, value in coordinator_memory.items():
        integer(value, "coordinator_" + key, 1)
    for key in ("python_command", "output_root", "source_root"):
        need(type(freeze.get(key)) is str and Path(freeze[key]).is_absolute(), "invalid launch provenance")
    host = freeze.get("runtime")
    need(type(host) is dict and type(host.get("python_version")) is str
         and host["python_version"].startswith("3.12.")
         and host.get("native_runtime_measured") is False, "invalid runtime provenance")
    protocol = load_protocol()
    corpus_digest, protocol_digest = protocol["corpus_sha256"], sha((PACKAGE / "protocol.json").read_bytes())
    need(freeze.get("protocol_sha256") == protocol_digest and freeze.get("corpus_sha256") == corpus_digest,
         "run does not bind current frozen corpus/protocol")
    need(canonical_json(freeze.get("protocol")) == canonical_json(protocol), "frozen settings differ")
    specs = {spec["case_id"]: spec for spec in corpus.case_specs()}
    need(canonical_json(freeze.get("case_specs")) == canonical_json(list(specs.values())), "frozen corpus differs")
    plan = planned_samples(mode)
    need(canonical_json(freeze.get("sample_plan")) == canonical_json(plan), "frozen sample plan differs")
    need(summary.get("source_unchanged") is True and summary.get("baseline_complete") is (mode == "baseline"),
         "run input/baseline status is invalid")
    need(canonical_json(freeze.get("implementation_inputs")) == canonical_json(implementation_inventory()),
         "measured implementation inputs changed")
    need(canonical_json(summary.get("implementation_inputs_after")) == canonical_json(freeze["implementation_inputs"]),
         "run inputs changed")
    for key, expected_value in (("sample_count", len(plan)),
                                ("measurement_count", sum(p["kind"] == "measurement" for p in plan)),
                                ("warmup_count", sum(p["kind"] == "warmup" for p in plan))):
        need(type(summary.get(key)) is int and summary[key] == expected_value, f"run {key} differs")
    observations = []
    identities = {}
    expected_dirs = []
    for expected in plan:
        name = f"samples/{expected['sample_index']:03d}_{expected['case_id']}"
        expected_dirs.append(name)
        observation = read_json(directory / name / "observation.json")
        need(type(observation) is dict, "invalid parent observation")
        for key in ("case_id", "kind", "round", "sample_index"):
            need(canonical_json(observation.get(key)) == canonical_json(expected[key]), "observation order/identity differs")
        need(type(observation.get("exit")) is int and observation["exit"] == 0, "child did not exit successfully")
        integer(observation.get("subprocess_wall_ns"), "subprocess wall time", 1)
        sample = read_json(directory / name / "sample.json")
        need(canonical_json(observation.get("sample")) == canonical_json(sample), "parent/worker sample mismatch")
        need(observation.get("command") == worker_command(freeze, expected, Path(freeze["output_root"]) / name),
             "observed worker command differs from frozen launch")
        for logfile in ("process.stdout", "process.stderr"):
            path = directory / name / logfile
            need(path.is_file() and not path.is_symlink(), "missing regular worker process log")
        need((directory / name / "process.stdout").read_bytes() == canonical_json(sample),
             "recorded worker stdout differs from sample")
        validate_sample(sample, dict(expected, corpus_sha256=corpus_digest, protocol_sha256=protocol_digest,
                                     case_spec=specs[expected["case_id"]]), directory / name)
        need(sample["runtime"]["python_version"] == host["python_version"], "worker runtime differs from coordinator")
        need(sample["timing"]["worker_wall_ns"] <= observation["subprocess_wall_ns"],
             "worker interval exceeds complete subprocess wall time")
        identity = canonical_json({key: sample[key] for key in ("artifact", "sizes", "inputs", "case_spec_sha256")})
        previous = identities.setdefault(expected["case_id"], identity)
        need(previous == identity, "repeated build changed artifact identity or size")
        observations.append(observation)
    need(canonical_json(summary.get("sample_directories")) == canonical_json(expected_dirs), "summary sample list differs")
    actual_dirs = sorted(p.relative_to(directory).as_posix() for p in (directory / "samples").iterdir())
    need(actual_dirs == sorted(expected_dirs), "missing or extra sample directory")
    need(canonical_json(summary.get("cases")) == canonical_json(summarize(observations)), "aggregate statistics differ from raw samples")
    expected_inventory = "".join(f"{sha(p.read_bytes())}  {p.relative_to(directory).as_posix()}\n" for p in _files(directory))
    need((directory / "SHA256SUMS").read_text(encoding="utf-8") == expected_inventory, "evidence checksum inventory differs")
    return summary


def run(output, mode="baseline"):
    output = Path(output)
    need(not output.is_symlink(), "experiment output must not be a symlink")
    output = output.resolve()
    need(not output.exists() or (output.is_dir() and not any(output.iterdir())),
         "experiment output must be new or empty")
    need(sys.platform == "linux" and sys.version_info[:2] == (3, 12), "protocol requires Linux/Python3.12")
    protocol = load_protocol()
    plan = planned_samples(mode)
    before = implementation_inventory()
    protocol_digest = sha((PACKAGE / "protocol.json").read_bytes())
    started_wall, started_cpu = time.perf_counter_ns(), time.process_time_ns()
    output.mkdir(parents=True, exist_ok=True)
    freeze = dict(format="veyra-cost-freeze-2", started_at_utc=datetime.now(timezone.utc).isoformat(),
                  mode=mode, protocol=protocol, protocol_sha256=protocol_digest,
                  corpus_sha256=protocol["corpus_sha256"], case_specs=corpus.case_specs(),
                  implementation_inputs=before, sample_plan=plan, runtime=runtime_provenance(),
                  python_command=sys.executable, source_root=str(ROOT), output_root=str(output))
    write_json(output / "freeze.json", freeze)
    observations = []
    directories = []
    specs = {spec["case_id"]: spec for spec in freeze["case_specs"]}
    summary = dict(format=FORMAT, status="running", mode=mode, baseline_complete=False,
                   source_unchanged=None, errors=[])
    write_json(output / "summary.json", summary)
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env.update(PYTHONHASHSEED="0", PYTHONOPTIMIZE="0", PYTHONDONTWRITEBYTECODE="1", LC_ALL="C.UTF-8")
    try:
        for expected in plan:
            name = f"samples/{expected['sample_index']:03d}_{expected['case_id']}"
            sample_dir = output / name
            sample_dir.parent.mkdir(exist_ok=True)
            command = worker_command(freeze, expected, sample_dir)
            start = time.perf_counter_ns()
            try:
                proc = subprocess.run(command, cwd=ROOT, env=env, capture_output=True,
                                      timeout=protocol["sample_timeout_seconds"])
            except subprocess.TimeoutExpired as error:
                sample_dir.mkdir(exist_ok=True)
                (sample_dir / "process.stdout").write_bytes(error.stdout or b"")
                (sample_dir / "process.stderr").write_bytes(error.stderr or b"")
                write_json(sample_dir / "parent_failure.json", dict(expected, command=command,
                           status="timeout", subprocess_wall_ns=time.perf_counter_ns()-start))
                raise
            elapsed = time.perf_counter_ns() - start
            sample_dir.mkdir(exist_ok=True)
            (sample_dir / "process.stdout").write_bytes(proc.stdout)
            (sample_dir / "process.stderr").write_bytes(proc.stderr)
            need(proc.returncode == 0, f"sample {expected['case_id']} exited {proc.returncode}: {proc.stderr[-2000:]!r}")
            sample = read_json(sample_dir / "sample.json")
            need(proc.stdout == canonical_json(sample), "worker stdout differs from saved sample")
            validate_sample(sample, dict(expected, corpus_sha256=protocol["corpus_sha256"],
                                         protocol_sha256=protocol_digest, case_spec=specs[expected["case_id"]]), sample_dir)
            need(elapsed >= sample["timing"]["worker_wall_ns"], "parent/worker wall intervals are inconsistent")
            observation = dict(expected, exit=proc.returncode, subprocess_wall_ns=elapsed,
                               command=command, sample=sample)
            write_json(sample_dir / "observation.json", observation)
            observations.append(observation)
            directories.append(name)
            print(f"{expected['kind']} {expected['round'] + 1}: {expected['case_id']} accepted", flush=True)
        after = implementation_inventory()
        need(after == before, "implementation inputs changed during measurement")
        summary.update(status="passed", baseline_complete=mode == "baseline", source_unchanged=True,
                       implementation_inputs_after=after, sample_count=len(plan),
                       measurement_count=sum(p["kind"] == "measurement" for p in plan),
                       warmup_count=sum(p["kind"] == "warmup" for p in plan),
                       sample_directories=directories, cases=summarize(observations),
                       coordinator_wall_ns=time.perf_counter_ns() - started_wall,
                       coordinator_cpu_ns=time.process_time_ns() - started_cpu,
                       coordinator_memory=read_memory(),
                       finished_at_utc=datetime.now(timezone.utc).isoformat())
        write_json(output / "summary.json", summary)
        write_inventory(output)
        validate_run(output, require_mode=mode)
        return summary
    except Exception as error:
        summary.update(status="failed", baseline_complete=False,
                       errors=[f"{type(error).__name__}: {error}"], completed_samples=len(observations))
        write_json(output / "summary.json", summary)
        write_inventory(output)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=PACKAGE / "results")
    parser.add_argument("--mode", choices=("baseline", "smoke"), default="baseline")
    parser.add_argument("--validate", action="store_true", help="validate existing evidence without running samples")
    args = parser.parse_args(argv)
    try:
        summary = validate_run(args.out, args.mode) if args.validate else run(args.out, args.mode)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"cost baseline failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps({key: summary[key] for key in ("status", "mode", "baseline_complete", "sample_count",
                                                   "measurement_count", "warmup_count", "source_unchanged")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
