"""Validate and compare two complete frozen R11-protocol baselines.

This analysis does not execute a measured build, select samples, rerun native
checking or establish a runtime speedup. Each original source checkout validates
its own complete evidence before this module compares matched observations.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import statistics
import subprocess
import sys

from . import cache_control, runner

PACKAGE = Path(__file__).resolve().parent
PROTOCOL_PATH = PACKAGE / "comparison_protocol.json"
BEFORE_COMMIT = "8e01b18a560a54a5e569874b262226166419e864"
FROZEN_FILES = (
    "cost_baseline/__init__.py", "cost_baseline/corpus.py", "cost_baseline/worker.py",
    "cost_baseline/runner.py", "cost_baseline/tests.py", "cost_baseline/corpus.json",
    "cost_baseline/protocol.json", "cost_baseline/PROTOCOL.md",
)
HOST_FIELDS = (
    "python_version", "python_build", "executable_sha256", "platform", "machine",
    "cpu", "cpu_count", "affinity", "clocks", "gc_enabled", "gc_thresholds",
    "environment_control", "filesystem_cache", "frequency_control", "native_runtime_measured",
)
MANIFEST_SIZE_FIELDS = {"manifest_bytes", "manifest_without_diagnostics_bytes", "diagnostic_manifest_bytes"}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def equal(a, b):
    """Canonical comparison does not conflate bool, int and float values."""
    return runner.canonical_json(a) == runner.canonical_json(b)


def load_protocol():
    protocol = runner._parse_json(PROTOCOL_PATH.read_bytes())
    expected = {
        "format": "veyra-cost-comparison-protocol-2", "before_commit": BEFORE_COMMIT,
        "cost_protocol_sha256": "511ccbef128e41d3c9b31830d38b019db4e1b5682ccb36383c3b17a33e534d16",
        "corpus_sha256": "b255e9cf599a7052efddc3d4edb1a0f24312be8d0cc75ce78105b0217c88fd98",
        "mode": "baseline", "runs": 2, "run_order": ["before", "after"],
        "samples_per_run": 152, "case_count": 19, "scalar_case_count": 10,
        "warmup_rounds": 1, "measurement_rounds": 7,
        "before_scalar_format": "veyra-scalar-spike-1", "after_scalar_format": "veyra-scalar-spike-2",
        "required_identical_artifacts": ["elf_sha256", "verdict_sha256"],
        "scalar_manifest_changes_allowed": ["format", "fixups"],
        "application_bytecode_policy": cache_control.POLICY,
        "timing_thresholds": None, "native_runtime_measured": False,
    }
    need(equal(protocol, expected), "comparison settings differ from frozen protocol 2")
    return protocol


def _check_source_inventory(source, inventory):
    need(type(inventory) is dict and inventory, "missing source inventory")
    for name, metadata in inventory.items():
        need(type(name) is str and name and not PurePosixPath(name).is_absolute()
             and ".." not in PurePosixPath(name).parts, "invalid source inventory path")
        path = source / name
        need(not any(part.is_symlink() for part in (path, *path.parents) if part != source.parent),
             "source inventory symlinks are unsupported")
        need(path.is_file(), f"missing inventoried source {name}")
        need(type(metadata) is dict and set(metadata) == {"bytes", "sha256"}
             and type(metadata["bytes"]) is int and metadata["bytes"] >= 0
             and type(metadata["sha256"]) is str, "invalid source inventory metadata")
        raw = path.read_bytes()
        need(metadata == {"bytes": len(raw), "sha256": sha(raw)}, f"source changed: {name}")


def _check_before_commit(source, inventory):
    head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"],
                          check=True, capture_output=True, text=True).stdout.strip()
    need(head == BEFORE_COMMIT, "before checkout is not the independently pinned R11 commit")
    # Compare measured file bytes to Git objects as well as to the self-reported
    # freeze. A forged inventory cannot relabel a changed emitter as R11.
    for name, metadata in inventory.items():
        result = subprocess.run(["git", "-C", str(source), "show", f"{BEFORE_COMMIT}:{name}"],
                                check=True, capture_output=True)
        need(metadata == {"bytes": len(result.stdout), "sha256": sha(result.stdout)},
             f"before inventory differs from pinned R11 source: {name}")


def load_validated_run(source, evidence, *, before=False):
    source, evidence = Path(source).resolve(), Path(evidence).resolve()
    freeze = runner.read_json(evidence / "freeze.json")
    original_inventory = (evidence / "SHA256SUMS").read_bytes()
    need(type(freeze) is dict, "missing original freeze")
    inventory = freeze.get("implementation_inputs")
    _check_source_inventory(source, inventory)
    if before:
        _check_before_commit(source, inventory)
    command = [sys.executable, "-m", "cost_baseline.runner", "--validate", "--mode", "baseline",
               "--out", str(evidence)]
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env.update(PYTHONHASHSEED="0", PYTHONOPTIMIZE="0", PYTHONDONTWRITEBYTECODE="1", LC_ALL="C.UTF-8")
    validated = subprocess.run(command, cwd=source, env=env, capture_output=True, text=True, timeout=120)
    need(validated.returncode == 0, "original evidence validation failed: " + validated.stderr[-2000:])
    _check_source_inventory(source, inventory)
    need(equal(freeze, runner.read_json(evidence / "freeze.json")), "freeze changed during validation")
    summary = runner.read_json(evidence / "summary.json")
    observations = [runner.read_json(evidence / name / "observation.json")
                    for name in summary["sample_directories"]]
    manifests = {name: runner.read_json(evidence / name / "manifest.json")
                 for name in summary["sample_directories"]}
    # Recheck the retained files after reading them, including all parsed
    # observations/manifests, rather than accepting a validation/read race.
    expected_inventory = "".join(f"{sha(p.read_bytes())}  {p.relative_to(evidence).as_posix()}\n"
                                 for p in runner._files(evidence))
    actual_inventory = (evidence / "SHA256SUMS").read_bytes()
    need(actual_inventory == original_inventory, "evidence inventory changed during validation/read")
    need(actual_inventory == expected_inventory.encode(), "evidence changed after validation")
    need(runner.canonical_json(freeze) == (evidence / "freeze.json").read_bytes()
         and runner.canonical_json(summary) == (evidence / "summary.json").read_bytes(),
         "run metadata changed during comparison read")
    for name, observation in zip(summary["sample_directories"], observations):
        need(runner.canonical_json(observation) == (evidence / name / "observation.json").read_bytes(),
             "observation changed during comparison read")
        need(runner.canonical_json(manifests[name]) == (evidence / name / "manifest.json").read_bytes(),
             "manifest changed during comparison read")
    return {
        "source_root": str(source), "evidence_root": str(evidence),
        "freeze": freeze, "summary": summary, "observations": observations,
        "manifests": manifests, "inventory_sha256": sha(actual_inventory),
        "validation": {"command": command, "cwd": str(source), "exit": validated.returncode,
                       "stdout": validated.stdout, "stderr": validated.stderr},
    }


def _timestamp(value):
    need(type(value) is str, "missing run timestamp")
    parsed = datetime.fromisoformat(value)
    need(parsed.tzinfo is not None, "run timestamp lacks timezone")
    return parsed


def validate_cache_record(path, run, protocol):
    """Bind recorded empty-cache setup to the original validated baseline."""
    path = Path(path)
    raw_record = path.read_bytes()
    record = runner._parse_json(raw_record)
    need(raw_record == runner.canonical_json(record), "noncanonical cache record JSON")
    freeze, summary = run["freeze"], run["summary"]
    need(type(record) is dict and record.get("format") == "veyra-cost-cache-control-1"
         and record.get("status") == "passed" and record.get("errors") == [],
         "cache record is not a successful controlled baseline")
    need(equal(record.get("policy"), protocol["application_bytecode_policy"]), "cache policy differs")
    need(record.get("controller_sha256") == sha(Path(cache_control.__file__).read_bytes()),
         "cache controller implementation differs")
    need(record.get("wrapper_dont_write_bytecode") is True, "cache wrapper did not disable bytecode writes")
    need(record.get("source_root") == freeze["source_root"]
         and record.get("output_root") == freeze["output_root"], "cache record source/run root differs")
    need(record.get("python_command") == freeze["python_command"], "cache runner Python differs")
    expected_command = [freeze["python_command"], "-B", "-m", "cost_baseline.runner",
                        "--mode", "baseline", "--out", freeze["output_root"]]
    need(record.get("command") == expected_command, "cache runner command differs")
    need(equal(record.get("environment_control"), cache_control.POLICY["runner_environment"]),
         "cache runner environment differs")
    need(type(record.get("exit")) is int and record["exit"] == 0, "cache runner exit differs")
    for key in ("source_inputs_before", "source_inputs_after"):
        need(equal(record.get(key), freeze["implementation_inputs"]), "cache source inventory differs")
    pre, post = record.get("pre_scan"), record.get("post_scan")
    need(type(pre) is dict and type(post) is dict and pre.get("files") == [] and post.get("files") == [],
         "cache scans must both be empty")
    timeline = [record.get("started_at_utc"), pre.get("started_at_utc"), pre.get("finished_at_utc"),
                record.get("run_started_at_utc"), freeze["started_at_utc"], summary["finished_at_utc"],
                record.get("run_finished_at_utc"), post.get("started_at_utc"), post.get("finished_at_utc"),
                record.get("finished_at_utc")]
    times = [_timestamp(value) for value in timeline]
    need(all(a <= b for a, b in zip(times, times[1:])), "cache record timestamps do not enclose the baseline")
    expected_binding = {"freeze.json": sha(runner.canonical_json(freeze)),
                        "summary.json": sha(runner.canonical_json(summary)),
                        "SHA256SUMS": run["inventory_sha256"]}
    need(equal(record.get("run_binding"), expected_binding), "cache record artifact binding differs")
    for key in ("stdout", "stderr"):
        need(type(record.get(key)) is str and record.get(key + "_sha256") == sha(record[key].encode()),
             "cache process log binding differs")
    expected_stdout = "".join(f"{p['kind']} {p['round'] + 1}: {p['case_id']} accepted\n"
                              for p in freeze["sample_plan"])
    expected_stdout += json.dumps({key: summary[key] for key in (
        "status", "mode", "baseline_complete", "sample_count", "measurement_count", "warmup_count", "source_unchanged")},
        indent=2) + "\n"
    need(record["stdout"] == expected_stdout, "cache runner stdout does not describe this complete baseline")
    need(path.read_bytes() == raw_record, "cache record changed during validation")
    return {"record_sha256": sha(raw_record), "record": record}


def distribution(values):
    middle = statistics.median(values)
    return {"min": min(values), "median": middle, "max": max(values),
            "median_absolute_deviation": statistics.median(abs(value - middle) for value in values)}


def _metrics(observation):
    sample = observation["sample"]
    metrics = {"subprocess_wall_ns": observation["subprocess_wall_ns"],
               "worker_wall_ns": sample["timing"]["worker_wall_ns"],
               "worker_cpu_ns": sample["timing"]["worker_cpu_ns"], **sample["memory"]}
    for phase in runner.PHASES:
        for unit in ("wall_ns", "cpu_ns"):
            metrics[f"{phase}_{unit}"] = sample["timing"]["phases"][phase][unit]
    for name, value in metrics.items():
        need(type(value) is int and value > 0, f"invalid positive paired metric: {name}")
    return metrics


def _compare_runs(before, after, protocol):
    bf, af = before["freeze"], after["freeze"]
    bs, ass = before["summary"], after["summary"]
    for freeze in (bf, af):
        need(freeze.get("mode") == "baseline", "comparison requires complete baseline runs")
        for key in ("corpus_sha256", "protocol_sha256"):
            protocol_key = "cost_protocol_sha256" if key == "protocol_sha256" else key
            need(freeze.get(key) == protocol[protocol_key], "comparison corpus/protocol identity differs")
    for summary in (bs, ass):
        need(summary.get("status") == "passed" and summary.get("baseline_complete") is True,
             "comparison requires successful complete baselines")
        need(type(summary.get("sample_count")) is int and summary["sample_count"] == 152,
             "comparison sample count differs")
    for key in ("protocol", "case_specs", "sample_plan"):
        need(equal(bf[key], af[key]), f"matched runs have different {key}")
    need(len(bf["case_specs"]) == protocol["case_count"], "case count differs")
    for key in HOST_FIELDS:
        need(key in bf["runtime"] and key in af["runtime"] and equal(bf["runtime"][key], af["runtime"][key]),
             f"host/runtime observation differs: {key}")
    need(_timestamp(bf["started_at_utc"]) <= _timestamp(bs["finished_at_utc"])
         <= _timestamp(af["started_at_utc"]) <= _timestamp(ass["finished_at_utc"]),
         "runs overlap or violate frozen before-then-after order")
    for name in FROZEN_FILES:
        need(name in bf["implementation_inputs"] and name in af["implementation_inputs"]
             and equal(bf["implementation_inputs"][name], af["implementation_inputs"][name]),
             f"frozen cost harness changed: {name}")
    specs = {spec["case_id"]: spec for spec in bf["case_specs"]}
    scalar_ids = {name for name, spec in specs.items() if spec["family"].startswith("scalar_")}
    need(len(scalar_ids) == protocol["scalar_case_count"], "scalar case count differs")
    bobs, aobs = before["observations"], after["observations"]
    need(len(bobs) == len(aobs) == 152, "missing or extra paired observations")
    bdirs, adirs = bs["sample_directories"], ass["sample_directories"]
    need(equal(bdirs, adirs) and len(bdirs) == 152, "paired sample directories differ")
    paired = {case_id: [] for case_id in specs}
    for index, (b, a, name) in enumerate(zip(bobs, aobs, bdirs)):
        expected = bf["sample_plan"][index]
        for key in ("case_id", "kind", "round", "sample_index"):
            need(equal(b[key], expected[key]) and equal(a[key], expected[key]), "paired observation order differs")
        case_id, scalar = b["case_id"], b["case_id"] in scalar_ids
        bsample, asample = b["sample"], a["sample"]
        for key in ("case_id", "case_spec_sha256", "inputs", "corpus_sha256", "protocol_sha256", "runtime"):
            need(equal(bsample[key], asample[key]), f"paired sample {key} differs: {case_id}")
        for key in protocol["required_identical_artifacts"]:
            need(bsample["artifact"][key] == asample["artifact"][key], f"paired {key} changed: {case_id}")
        for key in runner.SIZE_FIELDS:
            if not scalar or key not in MANIFEST_SIZE_FIELDS:
                need(equal(bsample["sizes"][key], asample["sizes"][key]), f"paired {key} changed: {case_id}")
        bm, am = before["manifests"][name], after["manifests"][name]
        if scalar:
            need(bm.get("format") == protocol["before_scalar_format"]
                 and am.get("format") == protocol["after_scalar_format"], "paired scalar formats differ")
            need(equal({k: v for k, v in bm.items() if k not in ("format", "fixups")},
                       {k: v for k, v in am.items() if k not in ("format", "fixups")}),
                 f"scalar manifest changed outside format/fixups: {case_id}")
        else:
            need(bsample["artifact"]["manifest_sha256"] == asample["artifact"]["manifest_sha256"]
                 and equal(bm, am), f"non-scalar manifest changed: {case_id}")
        if b["kind"] == "measurement":
            paired[case_id].append((b, a))
    before_cases = {case["case_id"]: case for case in bs["cases"]}
    after_cases = {case["case_id"]: case for case in ass["cases"]}
    need(set(before_cases) == set(after_cases) == set(specs), "aggregate case identities differ")
    cases = []
    for case_id in sorted(specs):
        pairs = paired[case_id]
        need(len(pairs) == 7, "measured pair count differs")
        metric_pairs = [(_metrics(b), _metrics(a)) for b, a in pairs]
        metrics = {}
        for name in metric_pairs[0][0]:
            bvalues, avalues = ([v[0][name] for v in metric_pairs], [v[1][name] for v in metric_pairs])
            bdist, adist = distribution(bvalues), distribution(avalues)
            need(equal(bdist, before_cases[case_id]["metrics"][name])
                 and equal(adist, after_cases[case_id]["metrics"][name]), "paired aggregates disagree with raw observations")
            ratios, deltas = ([a / b for b, a in zip(bvalues, avalues)], [a - b for b, a in zip(bvalues, avalues)])
            metrics[name] = {"before": bdist, "after": adist,
                             "ratio_of_medians_after_over_before": adist["median"] / bdist["median"],
                             "round_matched_ratios": ratios, "round_matched_ratio_distribution": distribution(ratios),
                             "round_matched_deltas": deltas, "round_matched_delta_distribution": distribution(deltas)}
        bsize, asize = before_cases[case_id]["sizes"], after_cases[case_id]["sizes"]
        cases.append({"case_id": case_id, "family": specs[case_id]["family"], "measured_pairs": 7,
                      "identical_elf_and_verdict": True, "scalar_representation_change": case_id in scalar_ids,
                      "before_sizes": bsize, "after_sizes": asize,
                      "size_deltas_after_minus_before": {name: asize[name] - bsize[name] for name in runner.SIZE_FIELDS},
                      "size_ratios_after_over_before": {name: asize[name] / bsize[name] if bsize[name] else None for name in runner.SIZE_FIELDS},
                      "metrics": metrics})
    names = sorted(set(bf["implementation_inputs"]) | set(af["implementation_inputs"]))
    changes = [{"path": name, "before": bf["implementation_inputs"].get(name),
                "after": af["implementation_inputs"].get(name)} for name in names
               if not equal(bf["implementation_inputs"].get(name), af["implementation_inputs"].get(name))]
    return {"cases": cases, "source_changes": changes,
            "host_observations_match": list(HOST_FIELDS),
            "before_load_average": bf["runtime"]["load_average"], "after_load_average": af["runtime"]["load_average"],
            "before_frequency_observation": bf["runtime"]["cpu0_frequency_observation"],
            "after_frequency_observation": af["runtime"]["cpu0_frequency_observation"]}


def compare(before_source, before_evidence, after_source, after_evidence, before_cache_record, after_cache_record):
    protocol = load_protocol()
    protocol_bytes = PROTOCOL_PATH.read_bytes()
    implementation_bytes = Path(__file__).read_bytes()
    before = load_validated_run(before_source, before_evidence, before=True)
    after = load_validated_run(after_source, after_evidence)
    before_cache = validate_cache_record(before_cache_record, before, protocol)
    after_cache = validate_cache_record(after_cache_record, after, protocol)
    findings = _compare_runs(before, after, protocol)
    need(protocol_bytes == PROTOCOL_PATH.read_bytes()
         and implementation_bytes == Path(__file__).read_bytes(), "comparison implementation/protocol changed")
    retained = lambda run: {key: value for key, value in run.items() if key != "manifests"}
    return {"format": "veyra-cost-comparison-2", "status": "passed", "protocol": protocol,
            "comparison_protocol_sha256": sha(protocol_bytes),
            "comparison_implementation_sha256": sha(implementation_bytes),
            "before": retained(before), "after": retained(after),
            "before_cache_control": before_cache, "after_cache_control": after_cache, **findings,
            "limitations": [
                "Fixed before-then-after blocks; round matching is by workload, not adjacent time or randomized order.",
                "Host signatures match; same physical host and absence of intentional competing work remain operator premises.",
                "Frequency/load/caches are uncontrolled; timing ratios are observations, not significance or speedup proofs.",
                "Application .pyc files were absent before/after both runs; standard-library and filesystem caches remain uncontrolled.",
                "VmHWM is kernel-reported current-executable RSS high-water at the frozen boundary, not exact allocator peak.",
                "All native images and verdicts are equal; compact-schema soundness additionally depends on its independent correctness gate.",
                "No native runtime, physical A53, comparator language, incremental build or general C09 claim is established.",
            ]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before-source", "before", "after-source", "after", "before-cache-record", "after-cache-record", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        need(not args.out.exists() and not args.out.is_symlink(), "comparison output must be new")
        report = compare(args.before_source, args.before, args.after_source, args.after,
                         args.before_cache_record, args.after_cache_record)
        # Exclusive creation preserves any output appearing after the check.
        with args.out.open("xb") as output:
            output.write(runner.canonical_json(report))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"cost comparison failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"status": report["status"], "cases": len(report["cases"]),
                      "original_samples": 304, "output": str(args.out)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
