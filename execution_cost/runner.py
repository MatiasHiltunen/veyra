"""Frozen R13 scalar native comparison and replayable evidence gate.

No native latency or cycle measurement is made here. Every original observation
executes admitted A64 bytes in Unicorn. Validation reconstructs the fixed input
plan, rebuilds both artifacts from the frozen source, and replays every trace.
Rebuild/replay work is validation work, never an additional benchmark sample.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

from . import corpus, execution, reference
from spike import checker, emitter

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL_PATH = Path(__file__).with_name("protocol.json")
PROTOCOL_SHA256 = "c37934cecf6f88aa7c52ed12970a4bdf3a154c53205d409a0281107d728f373e"
FORMAT = "veyra-execution-cost-1"
PAIR_COUNT = 3969
OBSERVATION_COUNT = PAIR_COUNT * 2
MAX_JSON = 4 * 1024 * 1024
MAX_LINE = 1024 * 1024
MAX_OBSERVATIONS_BYTES = 192 * 1024 * 1024
INPUT_FILES = (
    "execution_cost/__init__.py", "execution_cost/corpus.py",
    "execution_cost/protocol.json", "execution_cost/reference.py",
    "execution_cost/execution.py", "execution_cost/runner.py",
    "spike/emitter.py", "spike/checker.py",
    "tools/setup_reference_clang.py", "tools/reference_clang18.json",
)
CLAIMS = {
    "native_a64_executions": True,
    "architectural_instruction_hook_observations": True,
    "target_cycles_measured": False,
    "target_latency_measured": False,
    "host_emulation_time_is_target_time": False,
    "general_C09_completed": False,
    "source_correspondence_proved": False,
    "comparison_thresholds": None,
}


class Rejected(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Rejected(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_identity(path):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), "evidence must be a regular file: " + str(path))
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"bytes": path.stat().st_size, "sha256": digest}


def _pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result


def loads(raw):
    need(type(raw) is bytes and len(raw) <= MAX_JSON, "JSON input exceeds evidence bound")
    try:
        def nonfinite(value):
            raise Rejected("non-finite JSON number: " + value)
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=nonfinite)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Rejected("invalid evidence JSON") from error


def load_json(path):
    path = Path(path)
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_JSON,
         "invalid or oversized JSON evidence: " + str(path))
    return loads(path.read_bytes())


def equal(actual, expected, message):
    # Canonical JSON keeps bool/int/float distinct, unlike Python's ==.
    need(corpus.canonical_json(actual) == corpus.canonical_json(expected), message)


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(corpus.canonical_json(value))


def frozen_protocol():
    raw = PROTOCOL_PATH.read_bytes()
    need(sha(raw) == PROTOCOL_SHA256, "frozen protocol bytes changed; declare a new experiment")
    protocol = loads(raw)
    equal(protocol["case_specs"], corpus.case_specs(), "generated case contracts differ from frozen protocol")
    equal(protocol["source_and_vector_identities"], corpus.source_identities(),
          "generated sources or input vectors differ from frozen protocol")
    equal(protocol["stack_extents"], list(corpus.EXTENTS), "stack extents changed")
    equal(protocol["load_biases"], list(corpus.LOAD_BIASES), "load biases changed")
    equal(protocol["reference"]["compile_arguments"], list(reference.COMPILE_ARGS),
          "reference compiler arguments differ from frozen protocol")
    return protocol


def plan():
    """Independent, complete ordered row plan; never taken from result metadata."""
    rows = []
    for spec in corpus.case_specs():
        for vector in corpus.vectors(spec["additions"]):
            for extent in corpus.EXTENTS:
                for bias in corpus.LOAD_BIASES:
                    rows.append({"ordinal": len(rows), "case_id": spec["case_id"],
                                 "vector_id": vector["vector_id"],
                                 "inputs": {"a": vector["a"], "b": vector["b"],
                                            "extent": extent, "bias": bias}})
    need(len(rows) == PAIR_COUNT, "frozen matrix cardinality changed")
    return rows


def reference_expected(additions):
    return {"N": additions, "E": corpus.HEADROOM,
            "source_sha256": sha(corpus.c_source(additions).encode())}


def _toolchain(clang):
    from tools.setup_reference_clang import verify_toolchain
    return verify_toolchain(Path(clang))


def _engines():
    import capstone
    import unicorn
    need(capstone.__version__ == "5.0.6" and unicorn.__version__ == "2.1.4",
         "R13 requires Capstone 5.0.6 and Unicorn 2.1.4")
    return {"unicorn": unicorn.__version__, "capstone": capstone.__version__}


def _inputs():
    return {name: file_identity(ROOT / name) for name in INPUT_FILES}


def _build(directory, clang):
    """Build all twelve VEYRA cases and all four C kernels, without execution."""
    artifacts = {}
    for spec in corpus.case_specs():
        target = directory / "veyra" / spec["case_id"]
        target.mkdir(parents=True)
        source = corpus.veyra_source(spec)
        artifact = emitter.compile_source(source)
        verdict = checker.verify_image(artifact.elf, artifact.manifest)
        need(verdict["accepted"], "generated VEYRA image rejected: " + str(verdict))
        (target / "source.veyra").write_text(source, encoding="utf-8")
        (target / "image.elf").write_bytes(artifact.elf)
        write_json(target / "manifest.json", artifact.manifest)
        write_json(target / "stats.json", artifact.stats)
        artifacts[("veyra", spec["case_id"])] = artifact
    for n in corpus.ADDITION_COUNTS:
        target = directory / "reference" / f"n{n}"
        artifact = reference.compile_reference(corpus.c_source(n), Path(clang), target, N=n)
        artifacts[("reference", n)] = artifact
    return artifacts


def _artifact_paths():
    paths = {"freeze.json", "observations.jsonl"}
    for spec in corpus.case_specs():
        paths.update(f"veyra/{spec['case_id']}/{name}" for name in
                     ("source.veyra", "image.elf", "manifest.json", "stats.json"))
    for n in corpus.ADDITION_COUNTS:
        paths.update(f"reference/n{n}/{name}" for name in
                     ("kernel.c", "reference.o", "reference.elf", "reference.manifest.json", "reference.stats.json"))
    return paths


def inventory(directory):
    need(directory.is_dir() and not directory.is_symlink(), "invalid evidence directory")
    actual = set()
    for path in directory.rglob("*"):
        need(not path.is_symlink(), "symlink inside evidence directory")
        if path.is_file() and path.name != "result.json":
            actual.add(path.relative_to(directory).as_posix())
        else:
            need(path.is_dir() or path == directory / "result.json", "unexpected evidence object")
    equal(sorted(actual), sorted(_artifact_paths()), "evidence file inventory is incomplete or contains extra files")
    return {name: file_identity(directory / name) for name in sorted(actual)}


def _load_artifacts(directory, clang, original_compiler):
    """Rebuild frozen sources and require retained bytes to be their exact output.

    This is explicit provenance validation, not a preservation proof. The
    independent native policies and differential oracle are still applied.
    Reference compiler timing diagnostics are retained but are not compared as
    performance measurements, and no old duration can affect admission.
    """
    result = {}
    with tempfile.TemporaryDirectory(prefix="veyra-r13-rebuild-") as temporary:
        rebuilt = _build(Path(temporary), clang)
        for spec in corpus.case_specs():
            key = ("veyra", spec["case_id"])
            target = directory / "veyra" / spec["case_id"]
            need((target / "source.veyra").read_bytes() == corpus.veyra_source(spec).encode(),
                 "retained VEYRA source differs from frozen source")
            candidate = emitter.Artifact((target / "image.elf").read_bytes(),
                                         load_json(target / "manifest.json"), load_json(target / "stats.json"))
            need(candidate.elf == rebuilt[key].elf, "retained VEYRA bytes differ from fresh source emission")
            equal(candidate.manifest, rebuilt[key].manifest, "retained VEYRA manifest differs from fresh emission")
            equal(candidate.stats, rebuilt[key].stats, "retained VEYRA source diagnostics differ")
            result[key] = candidate
        for n in corpus.ADDITION_COUNTS:
            key = ("reference", n)
            target = directory / "reference" / f"n{n}"
            need((target / "kernel.c").read_bytes() == corpus.c_source(n).encode(),
                 "retained C source differs from frozen source")
            candidate = reference.Artifact((target / "reference.elf").read_bytes(),
                                           load_json(target / "reference.manifest.json"),
                                           load_json(target / "reference.stats.json"))
            object_bytes = (target / "reference.o").read_bytes()
            need(object_bytes == (Path(temporary) / "reference" / f"n{n}" / "reference.o").read_bytes(),
                 "retained C object differs from pinned compiler's fresh output")
            need(candidate.elf == rebuilt[key].elf, "retained C image differs from pinned compiler's fresh output")
            # Bind historical environment claims to the original frozen
            # installation. On another host only its recorded path changes;
            # the contents of the current installation are independently pinned.
            expected_manifest = json.loads(corpus.canonical_json(rebuilt[key].manifest))
            original_prefix = Path(original_compiler["prefix"])
            expected_manifest["provenance"]["controlled_env"] = {
                "PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0",
                "LD_LIBRARY_PATH": str(original_prefix / "lib")}
            expected_manifest["provenance"]["compiler_version"] = (
                original_compiler["version"] + "\nInstalledDir: " + str(original_prefix / "bin"))
            equal(candidate.manifest, expected_manifest, "retained C manifest/provenance differs from rebuild")
            stable_stats = {k: v for k, v in candidate.stats.items() if k != "compile_wall_ns"}
            equal(stable_stats, {k: v for k, v in rebuilt[key].stats.items() if k != "compile_wall_ns"},
                  "retained C structural statistics differ from rebuilt artifact")
            need(type(candidate.stats.get("compile_wall_ns")) is int and candidate.stats["compile_wall_ns"] > 0,
                 "reference diagnostic compile duration is invalid")
            verdict = reference.audit_reference(candidate.elf, candidate.manifest, reference_expected(n))
            need(verdict["accepted"], "retained C artifact failed independent policy")
            result[key] = candidate
    return result


def _check_row(row, expected_row, spec, artifacts, *, replay):
    need(type(row) is dict and set(row) == {"plan", "veyra", "reference"}, "invalid paired observation schema")
    equal(row["plan"], expected_row, "retained row does not match independently frozen matrix position")
    expected_result = corpus.oracle(spec["additions"], expected_row["inputs"]["a"],
                                    expected_row["inputs"]["b"], expected_row["inputs"]["extent"])
    for implementation, expected in (("veyra", spec), ("reference", reference_expected(spec["additions"]))):
        observation = row[implementation]
        need(type(observation) is dict, "missing observation object")
        equal(observation.get("inputs"), expected_row["inputs"], "observation inputs differ from frozen matrix row")
        equal({key: observation.get(key) for key in expected_result}, expected_result,
              "native result/failure differs from source-independent mathematical oracle")
        equal(observation.get("expected"), expected, "observation expected contract is not caller-pinned")
        key = (implementation, spec["case_id"] if implementation == "veyra" else spec["additions"])
        artifact = artifacts[key]
        if replay:
            verdict = execution.validate_observation(artifact.elf, artifact.manifest, expected, observation)
            need(verdict["accepted"] is True and verdict["replayed"] is True, "observation replay did not accept")


def _sizes(artifacts):
    output = {}
    for spec in corpus.case_specs():
        v = artifacts[("veyra", spec["case_id"])]
        c = artifacts[("reference", spec["additions"])]
        output[spec["case_id"]] = {
            "veyra": {"source_bytes": len(corpus.veyra_source(spec).encode()), "elf_bytes": len(v.elf),
                      "text_bytes": v.manifest["text_size"], "frame_bytes": spec["F"], "headroom_bytes": spec["E"]},
            "reference": {"source_bytes": len(corpus.c_source(spec["additions"]).encode()), "elf_bytes": len(c.elf),
                          "object_bytes": c.stats["object_size"], "text_bytes": c.manifest["text_size"],
                          "adapter_bytes": len(reference.ADAPTER), "body_bytes": c.stats["body_size"],
                          "frame_bytes": 0, "headroom_bytes": corpus.HEADROOM},
        }
    return output


def _accumulate(aggregate, row):
    case = row["plan"]["case_id"]
    status = row["veyra"]["status"]
    target = aggregate.setdefault(case, {}).setdefault(status, {"pairs": 0, "veyra": {}, "reference": {}})
    target["pairs"] += 1
    for implementation in ("veyra", "reference"):
        observation, metrics = row[implementation], target[implementation]
        for name in ("instruction_count", "memory_read_count", "memory_write_count", "memory_read_bytes",
                     "memory_write_bytes", "max_stack_depth"):
            value = observation[name]
            need(type(value) is int and value >= 0, "metric must be a nonnegative exact integer")
            tally = metrics.setdefault(name, {"total": 0, "min": value, "max": value})
            tally["total"] += value
            tally["min"], tally["max"] = min(tally["min"], value), max(tally["max"], value)


def _freeze(compiler):
    return {"format": "veyra-execution-cost-freeze-1", "protocol_sha256": PROTOCOL_SHA256,
            "inputs": _inputs(), "source_and_vector_identities": corpus.source_identities(),
            "plan_sha256": sha(corpus.canonical_json(plan())), "pair_count": PAIR_COUNT,
            "engines": _engines(), "toolchain": compiler, "claims": CLAIMS}


def _check_freeze(freeze, compiler):
    expected = _freeze(compiler)
    # Preserve the original invocation's path evidence while rechecking all
    # binary/library content against the current installation's fixed pins.
    original_toolchain = freeze.get("toolchain")
    need(type(original_toolchain) is dict, "missing frozen toolchain provenance")
    relocated = dict(compiler)
    for key in ("clang_path", "prefix"):
        value = original_toolchain.get(key)
        need(type(value) is str and Path(value).is_absolute(), "invalid original toolchain path")
        relocated[key] = value
    expected["toolchain"] = relocated
    equal(freeze, expected, "frozen run inputs/toolchain differ from current pinned experiment")


def _validate_stream(path, rows, specs, artifacts, progress=False):
    """Replay a caller-owned row plan; the public gate always supplies all rows."""
    path = Path(path)
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_OBSERVATIONS_BYTES,
         "invalid observation stream or byte bound")
    aggregate = {}
    with path.open("rb") as stream:
        for ordinal, expected_row in enumerate(rows):
            raw = stream.readline(MAX_LINE + 1)
            need(0 < len(raw) <= MAX_LINE and raw.endswith(b"\n"), "missing, truncated or oversized observation row")
            row = loads(raw)
            need(raw == corpus.canonical_json(row), "observation row is not canonical JSON")
            _check_row(row, expected_row, specs[expected_row["case_id"]], artifacts, replay=True)
            _accumulate(aggregate, row)
            if progress and (ordinal + 1) % 500 == 0:
                print(f"replayed {2 * (ordinal + 1)}/{2 * len(rows)} observations", flush=True)
        need(not stream.read(1), "extra observations after complete frozen matrix")
    return aggregate


def validate_directory(directory, clang, *, progress=False, _pending=False):
    """Validate complete evidence; missing rows or a partial run never pass."""
    frozen_protocol()
    directory = Path(directory).absolute()
    need(not directory.is_symlink(), "evidence root must not be a symlink")
    directory = directory.resolve(strict=True)
    compiler = _toolchain(clang)
    result_path = directory / "result.json"
    need(result_path.is_file() and not result_path.is_symlink() and result_path.stat().st_size <= MAX_JSON,
         "invalid result file")
    result_bytes = result_path.read_bytes()
    result = loads(result_bytes)
    need(type(result) is dict and set(result) == {
        "format", "status", "observation_count", "replay_count", "pair_count", "protocol_sha256",
        "plan_sha256", "freeze_sha256", "inventory", "aggregate", "sizes", "claims", "validation_work"},
        "unknown or incomplete result schema")
    for key, value in (("format", FORMAT), ("status", "pending_validation" if _pending else "pass"),
                       ("observation_count", OBSERVATION_COUNT),
                       ("replay_count", 0 if _pending else OBSERVATION_COUNT), ("pair_count", PAIR_COUNT),
                       ("protocol_sha256", PROTOCOL_SHA256), ("claims", CLAIMS),
                       ("validation_work", {"veyra_rebuilds_per_pass": 12, "reference_rebuilds_per_pass": 4,
                                            "replay_executions_per_pass": OBSERVATION_COUNT})):
        equal(result.get(key), value, "result claim/count mismatch: " + key)
    equal(result["inventory"], inventory(directory), "retained evidence digest/size differs")
    freeze = load_json(directory / "freeze.json")
    _check_freeze(freeze, compiler)
    need(result["freeze_sha256"] == sha((directory / "freeze.json").read_bytes()), "freeze digest differs")
    rows = plan()
    need(result["plan_sha256"] == sha(corpus.canonical_json(rows)), "matrix plan identity differs")
    artifacts = _load_artifacts(directory, clang, freeze["toolchain"])
    equal(result["sizes"], _sizes(artifacts), "artifact size summary differs")
    specs = {spec["case_id"]: spec for spec in corpus.case_specs()}
    aggregate = _validate_stream(directory / "observations.jsonl", rows, specs, artifacts, progress)
    equal(result["aggregate"], aggregate, "derived aggregate differs from retained observations")
    equal(_toolchain(clang), compiler, "reference compiler/dependency changed during validation")
    _check_freeze(load_json(directory / "freeze.json"), compiler)
    equal(inventory(directory), result["inventory"], "retained evidence changed during validation")
    need(result_path.read_bytes() == result_bytes, "result file changed during validation")
    return {"accepted": True, "format": FORMAT, "observation_count": OBSERVATION_COUNT,
            "replay_count": OBSERVATION_COUNT, "pair_count": PAIR_COUNT,
            "result_sha256": sha(result_bytes)}


def run(directory, clang):
    frozen_protocol()
    directory = Path(directory).absolute()
    need(not directory.is_symlink() and (not directory.exists() or not any(directory.iterdir())),
         "output must be a new or empty directory; keep earlier evidence separately")
    directory.mkdir(parents=True, exist_ok=True)
    compiler = _toolchain(clang)
    freeze = _freeze(compiler)
    write_json(directory / "freeze.json", freeze)  # Before compilation or native execution.
    artifacts = _build(directory, clang)
    aggregate = {}
    specs = {spec["case_id"]: spec for spec in corpus.case_specs()}
    rows = plan()
    with (directory / "observations.jsonl").open("wb") as stream:
        for ordinal, planned in enumerate(rows):
            spec = specs[planned["case_id"]]
            row = {"plan": planned}
            for implementation, execute, expected in (
                    ("veyra", execution.execute_veyra, spec),
                    ("reference", execution.execute_reference, reference_expected(spec["additions"]))):
                artifact = artifacts[(implementation, spec["case_id"] if implementation == "veyra" else spec["additions"])]
                row[implementation] = execute(artifact.elf, artifact.manifest, expected, **planned["inputs"])
            _check_row(row, planned, spec, artifacts, replay=False)
            stream.write(corpus.canonical_json(row))
            _accumulate(aggregate, row)
            if (ordinal + 1) % 500 == 0:
                print(f"observed {2 * (ordinal + 1)}/{OBSERVATION_COUNT} executions", flush=True)
    equal(_toolchain(clang), compiler, "compiler changed during observation")
    equal(_freeze(compiler), freeze, "experiment inputs changed during observation")
    result = {"format": FORMAT, "status": "pending_validation", "observation_count": OBSERVATION_COUNT,
              "replay_count": 0, "pair_count": PAIR_COUNT,
              "protocol_sha256": PROTOCOL_SHA256, "plan_sha256": sha(corpus.canonical_json(rows)),
              "freeze_sha256": sha((directory / "freeze.json").read_bytes()),
              "inventory": inventory(directory), "aggregate": aggregate, "sizes": _sizes(artifacts),
              "claims": CLAIMS, "validation_work": {"veyra_rebuilds_per_pass": 12,
                    "reference_rebuilds_per_pass": 4, "replay_executions_per_pass": OBSERVATION_COUNT}}
    write_json(directory / "result.json", result)
    try:
        validation = validate_directory(directory, clang, progress=True, _pending=True)
    except Exception:
        result["status"] = "failed_validation"
        write_json(directory / "result.json", result)
        raise
    result["status"], result["replay_count"] = "pass", OBSERVATION_COUNT
    write_json(directory / "result.json", result)
    validation["result_sha256"] = sha((directory / "result.json").read_bytes())
    print(json.dumps(validation, sort_keys=True), flush=True)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--validate", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.validate:
            print(json.dumps(validate_directory(args.validate, args.clang, progress=True), sort_keys=True))
        else:
            run(args.out, args.clang)
        return 0
    except (ValueError, KeyError, TypeError, OSError) as error:
        print("R13 execution-cost gate rejected: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
