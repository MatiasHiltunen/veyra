"""Frozen R14 legacy/leaf16/Clang comparison with full evidence replay.

This experiment preserves the R13 sources, inputs, public entry policy and
reference bytes. Only the opt-in leaf declaration changes. Host compilation
costs and architectural execution counts are separate observations.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from execution_cost import corpus as original, execution, reference, runner as r13
from spike import checker, emitter
from cost_baseline.worker import PHASES, elf_sizes, without_diagnostics
from . import corpus

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL_PATH = Path(__file__).with_name("protocol.json")
PROTOCOL_SHA256 = "4488233f80db778f9c0d8ead00d2543df30575d65c9d982084fd0d04b07c07b5"
FORMAT = "veyra-leaf-entry-cost-1"
need, equal, sha = r13.need, r13.equal, r13.sha
load_json, write_json, file_identity = r13.load_json, r13.write_json, r13.file_identity
canonical = original.canonical_json
INPUT_FILES = r13.INPUT_FILES + (
    "leaf_entry/__init__.py", "leaf_entry/corpus.py", "leaf_entry/runner.py",
    "leaf_entry/worker.py", "leaf_entry/protocol.json", "cost_baseline/worker.py",
    "cost_baseline/__init__.py",
    "reports/R13_EXECUTION_EVIDENCE.tar.gz",
)
CLAIMS = {
    "actual_a64_executions": True, "architectural_instruction_counts": True,
    "fresh_process_host_build_costs": True, "target_cycles_measured": False,
    "target_latency_measured": False, "general_C09_completed": False,
    "source_correspondence_proved": False, "performance_thresholds": None,
}


def frozen_protocol():
    raw = PROTOCOL_PATH.read_bytes()
    need(sha(raw) == PROTOCOL_SHA256, "R14 protocol changed; declare another experiment")
    protocol = r13.loads(raw)
    need(sha((ROOT / "execution_cost/protocol.json").read_bytes()) == protocol["r13_protocol_sha256"],
         "retained R13 protocol identity changed")
    need(sha((ROOT / "reports/R13_EXECUTION_EVIDENCE.tar.gz").read_bytes()) == protocol["r13_evidence_archive_sha256"],
         "retained R13 evidence archive identity changed")
    equal(protocol["case_specs"], corpus.specs(), "case contracts changed")
    equal(protocol["source_and_vector_identities"], corpus.identities(), "source/vector corpus changed")
    equal(protocol["stack_extents"], list(original.EXTENTS), "stack extents changed")
    equal(protocol["load_biases"], list(original.LOAD_BIASES), "load biases changed")
    equal(protocol["build_plan"], corpus.build_plan(), "cost sample order changed")
    equal(protocol["reference_compile_arguments"], list(reference.COMPILE_ARGS), "reference arguments changed")
    equal(protocol["triple_count"], len(corpus.plan()), "matrix size changed")
    need(sha(canonical(corpus.plan())) == protocol["plan_sha256"], "matrix identity changed")
    return protocol


def _variant(artifact, spec, variant):
    need(variant in corpus.BUILD_VARIANTS, "unknown VEYRA variant")
    verdict = checker.verify_image(artifact.elf, artifact.manifest)
    need(verdict.get("accepted") is True, "native recipe rejected: " + str(verdict))
    need(len(verdict["functions"]) == 1 and verdict["tables"] == verdict["calls"] == 0,
         "variant requires one scalar leaf")
    function = verdict["functions"][0]
    equal(function.get("entry_recipe"), "leaf16-v1" if variant == "leaf16" else None,
          "artifact uses the wrong entry recipe")
    for key in ("bank", "F", "K", "E", "B"):
        equal(function.get(key), spec[key], "variant contract differs: " + key)
    need(function["name"] == "main" and function["locals_bytes"] == 0,
         "variant must be main without locals")
    if variant == "legacy":
        need("entry_recipe" not in artifact.manifest["functions"][0], "legacy recipe marker must be absent")
    return verdict


def _build(directory, clang):
    artifacts = {}
    for spec in corpus.specs():
        for variant in corpus.BUILD_VARIANTS:
            target = directory / variant / spec["case_id"]
            target.mkdir(parents=True)
            source = corpus.source(spec, variant)
            art = emitter.compile_source(source)
            _variant(art, spec, variant)
            (target / "source.veyra").write_text(source, encoding="utf-8")
            (target / "image.elf").write_bytes(art.elf)
            write_json(target / "manifest.json", art.manifest)
            write_json(target / "stats.json", art.stats)
            artifacts[(variant, spec["case_id"])] = art
        n = spec["additions"]
        artifacts[("reference", n)] = reference.compile_reference(
            original.c_source(n), Path(clang), directory / "reference" / f"n{n}", N=n)
    _historical(artifacts)
    return artifacts


def _historical(artifacts):
    """The unchanged arms must also match immutable R13 artifact identities."""
    frozen = frozen_protocol()["r13_artifacts"]
    for spec in corpus.specs():
        art = artifacts[("legacy", spec["case_id"])]
        key = f"legacy/{spec['case_id']}"
        equal({"elf_sha256": sha(art.elf), "manifest_sha256": sha(canonical(art.manifest))},
              frozen[key], "legacy emission changed from retained R13 baseline")
        n = spec["additions"]
        need(sha(artifacts[("reference", n)].elf) == frozen[f"reference/n{n}"]["elf_sha256"],
             "reference bytes changed from retained R13 baseline")


def _load_artifacts(directory, clang, original_compiler):
    artifacts = {}
    with tempfile.TemporaryDirectory(prefix="veyra-r14-rebuild-") as temporary:
        temporary = Path(temporary)
        fresh = _build(temporary, clang)
        for spec in corpus.specs():
            for variant in corpus.BUILD_VARIANTS:
                key = (variant, spec["case_id"])
                target = directory / variant / spec["case_id"]
                art = emitter.Artifact((target / "image.elf").read_bytes(),
                                       load_json(target / "manifest.json"), load_json(target / "stats.json"))
                need((target / "source.veyra").read_bytes() == corpus.source(spec, variant).encode(),
                     "retained source differs from frozen variant")
                need(art.elf == fresh[key].elf, "retained native bytes differ from fresh emission")
                equal(art.manifest, fresh[key].manifest, "retained manifest differs from fresh emission")
                equal(art.stats, fresh[key].stats, "retained emission diagnostics differ")
                _variant(art, spec, variant)
                artifacts[key] = art
            n = spec["additions"]
            key = ("reference", n)
            target = directory / "reference" / f"n{n}"
            art = reference.Artifact((target / "reference.elf").read_bytes(),
                                     load_json(target / "reference.manifest.json"),
                                     load_json(target / "reference.stats.json"))
            need((target / "kernel.c").read_bytes() == original.c_source(n).encode(), "C source changed")
            need((target / "reference.o").read_bytes() ==
                 (temporary / "reference" / f"n{n}" / "reference.o").read_bytes(), "C object changed")
            need(art.elf == fresh[key].elf, "reference ELF changed")
            expected_manifest = json.loads(canonical(fresh[key].manifest))
            prefix = Path(original_compiler["prefix"])
            expected_manifest["provenance"]["controlled_env"] = {
                "PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0",
                "LD_LIBRARY_PATH": str(prefix / "lib")}
            expected_manifest["provenance"]["compiler_version"] = (
                original_compiler["version"] + "\nInstalledDir: " + str(prefix / "bin"))
            equal(art.manifest, expected_manifest, "reference provenance changed")
            equal({k: v for k, v in art.stats.items() if k != "compile_wall_ns"},
                  {k: v for k, v in fresh[key].stats.items() if k != "compile_wall_ns"}, "C structural stats changed")
            need(type(art.stats.get("compile_wall_ns")) is int and art.stats["compile_wall_ns"] > 0,
                 "invalid diagnostic C compile time")
            need(reference.audit_reference(art.elf, art.manifest, r13.reference_expected(n))["accepted"],
                 "retained reference rejected")
            artifacts[key] = art
    _historical(artifacts)
    return artifacts


def _sample_path(row):
    return f"cost/{row['ordinal']:02d}_{row['case_id']}_{row['variant']}"


def _costs(directory, artifacts):
    rows = []
    for planned in corpus.build_plan():
        target = directory / _sample_path(planned)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C", "LC_ALL": "C",
               "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"}
        argv = [sys.executable, "-B", "-m", "leaf_entry.worker", "--case", planned["case_id"],
                "--variant", planned["variant"], "--sample", str(planned["sample"]),
                "--out", str(target), "--protocol-sha256", PROTOCOL_SHA256]
        started = time.perf_counter_ns()
        result = subprocess.run(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=60, check=False)
        elapsed = time.perf_counter_ns() - started
        need(result.returncode == 0, "fresh cost worker failed: " + result.stderr.decode(errors="replace"))
        record = load_json(target / "sample.json")
        equal(r13.loads(result.stdout), record, "worker output differs from retained sample")
        row = {"plan": planned, "parent_elapsed_ns": elapsed, "sample": record}
        _check_sample(directory, row, planned, artifacts)
        rows.append(row)
    write_json(directory / "costs.json", rows)
    return rows


def _positive(value, message):
    need(type(value) is int and value > 0, message)


def _check_sample(directory, row, planned, artifacts):
    need(type(row) is dict and set(row) == {"plan", "parent_elapsed_ns", "sample"}, "invalid cost row")
    equal(row["plan"], planned, "cost row/order differs from frozen plan")
    _positive(row["parent_elapsed_ns"], "invalid subprocess duration")
    sample = row["sample"]
    need(type(sample) is dict and set(sample) == {
        "format", "status", "case_id", "variant", "sample", "protocol_sha256", "source_sha256",
        "runtime", "artifact", "sizes", "timing", "memory"}, "invalid cost sample schema")
    for key, value in (("format", "veyra-leaf-cost-sample-1"), ("status", "pass"),
                       ("case_id", planned["case_id"]), ("variant", planned["variant"]),
                       ("sample", planned["sample"]), ("protocol_sha256", PROTOCOL_SHA256)):
        equal(sample[key], value, "cost sample identity changed: " + key)
    runtime = sample["runtime"]
    need(type(runtime) is dict and set(runtime) == {
        "python_version", "platform", "hash_randomization", "hash_seed_environment", "optimize",
        "dont_write_bytecode", "gc_enabled", "gc_thresholds"}, "invalid runtime record")
    need(type(runtime["python_version"]) is str and runtime["python_version"].startswith("3.12."),
         "cost worker requires Python3.12")
    for key, value in (("platform", "linux"), ("hash_randomization", 0), ("hash_seed_environment", "0"),
                       ("optimize", 0), ("dont_write_bytecode", True), ("gc_enabled", True),
                       ("gc_thresholds", [700, 10, 10])):
        equal(runtime[key], value, "cost runtime differs: " + key)
    spec = next(s for s in corpus.specs() if s["case_id"] == planned["case_id"])
    variant = planned["variant"]
    art = artifacts[(variant, spec["case_id"])]
    target = directory / _sample_path(planned)
    need((target / "image.elf").read_bytes() == art.elf, "cost sample ELF differs from frozen build")
    wire = canonical(art.manifest)
    need((target / "manifest.json").read_bytes() == wire, "cost sample manifest differs from frozen build")
    verdict = _variant(art, spec, variant)
    vwire = canonical(verdict)
    need((target / "verdict.json").read_bytes() == vwire, "cost sample verdict differs from fresh check")
    equal(load_json(target / "sample.json"), sample, "cost index differs from persisted sample")
    equal(sample["artifact"], {"elf_sha256": sha(art.elf), "manifest_sha256": sha(wire),
                               "verdict_sha256": sha(vwire)}, "cost artifact identities changed")
    need(sample["source_sha256"] == sha(corpus.source(spec, variant).encode()), "cost source changed")
    sizes = elf_sizes(art.elf)
    sizes.update(source_bytes=len(corpus.source(spec, variant).encode()), manifest_bytes=len(wire),
                 manifest_without_diagnostics_bytes=len(canonical(without_diagnostics(art.manifest))),
                 verdict_bytes=len(vwire))
    equal(sample["sizes"], sizes, "cost size summary changed")
    timing = sample["timing"]
    need(type(timing) is dict and set(timing) == {"phases", "worker_wall_ns", "worker_cpu_ns", "process_cpu_ns"},
         "invalid timing schema")
    need(type(timing["phases"]) is dict and set(timing["phases"]) == set(PHASES), "cost phases missing")
    for phase in timing["phases"].values():
        need(type(phase) is dict and set(phase) == {"wall_ns", "cpu_ns"}, "invalid phase schema")
        for value in phase.values():
            _positive(value, "invalid phase duration")
    for name in ("worker_wall_ns", "worker_cpu_ns", "process_cpu_ns"):
        _positive(timing[name], "invalid worker duration")
    need(sum(p["wall_ns"] for p in timing["phases"].values()) <= timing["worker_wall_ns"] <= row["parent_elapsed_ns"],
         "cost wall windows inconsistent")
    need(sum(p["cpu_ns"] for p in timing["phases"].values()) <= timing["worker_cpu_ns"] <= timing["process_cpu_ns"],
         "cost CPU windows inconsistent")
    need(type(sample["memory"]) is dict and set(sample["memory"]) == {"vm_hwm_bytes", "vm_rss_bytes", "ru_maxrss_bytes"},
         "invalid memory observation schema")
    for value in sample["memory"].values():
        _positive(value, "invalid memory observation")
        need(value % 1024 == 0, "memory must retain Linux kB resolution")


def _check_row(row, planned, spec, artifacts, replay=True):
    need(type(row) is dict and set(row) == {"plan", *corpus.VARIANTS}, "invalid triple schema")
    equal(row["plan"], planned, "observation row differs from frozen matrix")
    oracle = original.oracle(spec["additions"], planned["inputs"]["a"], planned["inputs"]["b"],
                             planned["inputs"]["extent"])
    for variant in corpus.VARIANTS:
        observation = row[variant]
        need(type(observation) is dict, "missing observation")
        key = (variant, spec["additions"] if variant == "reference" else spec["case_id"])
        art = artifacts[key]
        expected = r13.reference_expected(spec["additions"]) if variant == "reference" else spec
        if variant != "reference":
            _variant(art, spec, variant)
        equal(observation.get("inputs"), planned["inputs"], "observation input substitution")
        equal(observation.get("expected"), expected, "observation contract substitution")
        equal({k: observation.get(k) for k in oracle}, oracle, "native result differs from mathematical oracle")
        if replay:
            accepted = execution.validate_observation(art.elf, art.manifest, expected, observation)
            need(accepted["accepted"] is True and accepted["replayed"] is True, "native trace replay rejected")


def _accumulate(aggregate, row):
    target = aggregate.setdefault(row["plan"]["case_id"], {}).setdefault(
        row["legacy"]["status"], {"triples": 0, **{v: {} for v in corpus.VARIANTS}})
    target["triples"] += 1
    for variant in corpus.VARIANTS:
        for name in ("instruction_count", "memory_read_count", "memory_write_count", "memory_read_bytes",
                     "memory_write_bytes", "max_stack_depth"):
            value = row[variant][name]
            need(type(value) is int and value >= 0, "invalid execution metric")
            tally = target[variant].setdefault(name, {"total": 0, "min": value, "max": value})
            tally["total"] += value
            tally["min"], tally["max"] = min(tally["min"], value), max(tally["max"], value)


def _stream(path, rows, specs, artifacts, progress=False):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 96 * 1024 * 1024,
         "invalid observation stream")
    aggregate = {}
    with path.open("rb") as stream:
        for ordinal, planned in enumerate(rows):
            raw = stream.readline(r13.MAX_LINE + 1)
            need(0 < len(raw) <= r13.MAX_LINE and raw.endswith(b"\n"), "missing or oversized observation row")
            row = r13.loads(raw)
            need(raw == canonical(row), "noncanonical observation row")
            _check_row(row, planned, specs[planned["case_id"]], artifacts)
            _accumulate(aggregate, row)
            if progress and (ordinal + 1) % 400 == 0:
                print(f"R14 replayed {3 * (ordinal + 1)}/{corpus.OBSERVATION_COUNT}", flush=True)
        need(not stream.read(1), "extra observations after matrix")
    return aggregate


def _paths():
    paths = {"freeze.json", "observations.jsonl", "costs.json"}
    for spec in corpus.specs():
        for variant in corpus.BUILD_VARIANTS:
            paths.update(f"{variant}/{spec['case_id']}/{name}" for name in
                         ("source.veyra", "image.elf", "manifest.json", "stats.json"))
        paths.update(f"reference/n{spec['additions']}/{name}" for name in
                     ("kernel.c", "reference.o", "reference.elf", "reference.manifest.json", "reference.stats.json"))
    for row in corpus.build_plan():
        paths.update(f"{_sample_path(row)}/{name}" for name in ("image.elf", "manifest.json", "verdict.json", "sample.json"))
    return paths


def inventory(directory):
    need(directory.is_dir() and not directory.is_symlink(), "invalid evidence directory")
    actual = set()
    for path in directory.rglob("*"):
        need(not path.is_symlink(), "symlink inside evidence")
        if path.is_file() and path != directory / "result.json":
            actual.add(path.relative_to(directory).as_posix())
        else:
            need(path.is_dir() or path == directory / "result.json", "unexpected evidence object")
    equal(sorted(actual), sorted(_paths()), "evidence inventory differs")
    return {name: file_identity(directory / name) for name in sorted(actual)}


def _freeze(compiler):
    return {"format": "veyra-leaf-entry-freeze-1", "protocol_sha256": PROTOCOL_SHA256,
            "inputs": {name: file_identity(ROOT / name) for name in INPUT_FILES},
            "source_and_vector_identities": corpus.identities(), "plan_sha256": sha(canonical(corpus.plan())),
            "engines": r13._engines(), "toolchain": compiler, "claims": CLAIMS}


def _check_freeze(freeze, compiler):
    expected = _freeze(compiler)
    need(type(freeze) is dict and type(freeze.get("toolchain")) is dict, "missing frozen toolchain")
    relocated = dict(compiler)
    for key in ("clang_path", "prefix"):
        value = freeze["toolchain"].get(key)
        need(type(value) is str and Path(value).is_absolute(), "invalid historical toolchain path")
        relocated[key] = value
    expected["toolchain"] = relocated
    equal(freeze, expected, "frozen inputs or compiler changed")


def _sizes(artifacts):
    return {f"{variant}/{spec['case_id']}": {"elf_bytes": len(artifacts[(variant, spec['case_id'])].elf),
             "text_bytes": artifacts[(variant, spec['case_id'])].manifest["text_size"],
             "manifest_bytes": len(canonical(artifacts[(variant, spec['case_id'])].manifest)),
             "F": spec["F"], "E": spec["E"], "K": spec["K"], "B": spec["B"]}
            for spec in corpus.specs() for variant in corpus.BUILD_VARIANTS} | {
                f"reference/n{n}": {"elf_bytes": len(artifacts[("reference", n)].elf),
                    "text_bytes": artifacts[("reference", n)].manifest["text_size"],
                    "body_bytes": artifacts[("reference", n)].stats["body_size"],
                    "adapter_bytes": len(reference.ADAPTER), "F": 0, "E": 256}
                for n in original.ADDITION_COUNTS}


def validate_directory(directory, clang, *, progress=False, _pending=False):
    frozen_protocol()
    directory = Path(directory).absolute()
    need(not directory.is_symlink(), "evidence root is a symlink")
    directory = directory.resolve(strict=True)
    compiler = r13._toolchain(clang)
    result_path = directory / "result.json"
    need(result_path.is_file() and not result_path.is_symlink() and result_path.stat().st_size <= r13.MAX_JSON,
         "invalid or oversized result file")
    raw = result_path.read_bytes()
    result = r13.loads(raw)
    need(type(result) is dict and set(result) == {
        "format", "status", "triple_count", "observation_count", "replay_count", "build_sample_count",
        "protocol_sha256", "plan_sha256", "freeze_sha256", "inventory", "aggregate", "sizes", "claims"},
        "unknown result schema")
    for key, value in (("format", FORMAT), ("status", "pending_validation" if _pending else "pass"),
                       ("triple_count", corpus.TRIPLE_COUNT), ("observation_count", corpus.OBSERVATION_COUNT),
                       ("replay_count", 0 if _pending else corpus.OBSERVATION_COUNT), ("build_sample_count", 40),
                       ("protocol_sha256", PROTOCOL_SHA256), ("plan_sha256", sha(canonical(corpus.plan()))),
                       ("claims", CLAIMS)):
        equal(result[key], value, "result claim/count mismatch: " + key)
    before = inventory(directory)
    equal(result["inventory"], before, "evidence hashes differ")
    freeze = load_json(directory / "freeze.json")
    _check_freeze(freeze, compiler)
    need(result["freeze_sha256"] == sha((directory / "freeze.json").read_bytes()), "freeze hash mismatch")
    artifacts = _load_artifacts(directory, clang, freeze["toolchain"])
    equal(result["sizes"], _sizes(artifacts), "size summary mismatch")
    costs = load_json(directory / "costs.json")
    need(type(costs) is list and len(costs) == 40, "incomplete cost sample set")
    for row, planned in zip(costs, corpus.build_plan(), strict=True):
        _check_sample(directory, row, planned, artifacts)
    aggregate = _stream(directory / "observations.jsonl", corpus.plan(),
                        {s["case_id"]: s for s in corpus.specs()}, artifacts, progress)
    equal(result["aggregate"], aggregate, "aggregate differs from actual observations")
    equal(r13._toolchain(clang), compiler, "compiler changed during validation")
    _check_freeze(load_json(directory / "freeze.json"), compiler)
    equal(inventory(directory), before, "evidence changed during validation")
    need((directory / "result.json").read_bytes() == raw, "result changed during validation")
    return {"accepted": True, "format": FORMAT, "triple_count": corpus.TRIPLE_COUNT,
            "observation_count": corpus.OBSERVATION_COUNT, "replay_count": corpus.OBSERVATION_COUNT,
            "build_sample_count": 40, "result_sha256": sha(raw)}


def run(directory, clang):
    frozen_protocol()
    directory = Path(directory).absolute()
    need(not directory.is_symlink() and (not directory.exists() or not any(directory.iterdir())),
         "output must be new or empty")
    directory.mkdir(parents=True, exist_ok=True)
    compiler = r13._toolchain(clang)
    freeze = _freeze(compiler)
    write_json(directory / "freeze.json", freeze)  # Before builds, samples or native execution.
    artifacts = _build(directory, clang)
    _costs(directory, artifacts)
    aggregate = {}
    specs = {s["case_id"]: s for s in corpus.specs()}
    with (directory / "observations.jsonl").open("wb") as stream:
        for ordinal, planned in enumerate(corpus.plan()):
            spec = specs[planned["case_id"]]
            row = {"plan": planned}
            for variant in corpus.VARIANTS:
                key = (variant, spec["additions"] if variant == "reference" else spec["case_id"])
                art = artifacts[key]
                execute = execution.execute_reference if variant == "reference" else execution.execute_veyra
                expected = r13.reference_expected(spec["additions"]) if variant == "reference" else spec
                row[variant] = execute(art.elf, art.manifest, expected, **planned["inputs"])
            _check_row(row, planned, spec, artifacts, replay=False)
            stream.write(canonical(row))
            _accumulate(aggregate, row)
            if (ordinal + 1) % 400 == 0:
                print(f"R14 observed {3 * (ordinal + 1)}/{corpus.OBSERVATION_COUNT}", flush=True)
    equal(r13._toolchain(clang), compiler, "compiler changed during run")
    equal(_freeze(compiler), freeze, "inputs changed during run")
    result = {"format": FORMAT, "status": "pending_validation", "triple_count": corpus.TRIPLE_COUNT,
              "observation_count": corpus.OBSERVATION_COUNT, "replay_count": 0, "build_sample_count": 40,
              "protocol_sha256": PROTOCOL_SHA256, "plan_sha256": sha(canonical(corpus.plan())),
              "freeze_sha256": sha((directory / "freeze.json").read_bytes()), "inventory": inventory(directory),
              "aggregate": aggregate, "sizes": _sizes(artifacts), "claims": CLAIMS}
    write_json(directory / "result.json", result)
    try:
        validation = validate_directory(directory, clang, progress=True, _pending=True)
    except Exception:
        result["status"] = "failed_validation"
        write_json(directory / "result.json", result)
        raise
    result["status"], result["replay_count"] = "pass", corpus.OBSERVATION_COUNT
    write_json(directory / "result.json", result)
    validation["result_sha256"] = sha((directory / "result.json").read_bytes())
    print(json.dumps(validation, sort_keys=True), flush=True)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--out", type=Path)
    modes.add_argument("--validate", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.validate:
            print(json.dumps(validate_directory(args.validate, args.clang, progress=True), sort_keys=True))
        else:
            run(args.out, args.clang)
        return 0
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        print("R14 leaf-entry gate rejected: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
