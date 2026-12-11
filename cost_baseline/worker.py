"""One fresh-process build/check sample for the frozen R11 cost protocol.

This is measurement infrastructure, not a production compiler component.  The
parent measures complete subprocess elapsed time.  The window below starts
after Python/stdlib startup and command-line parsing, and includes every listed
phase.  Memory observations are Linux kernel-reported current-executable
VmHWM/VmRSS and a separately named, launch-inclusive getrusage high-water mark.
Neither is an allocation count, component delta or exact compiler-only peak.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import struct
import sys
import time


FORMAT = "veyra-cost-sample-2"
PROTOCOL_PATH = Path(__file__).with_name("protocol.json")
PHASES = ("prepare", "compile", "serialize", "write", "read_parse", "verify", "postcheck")


def canonical_json(value):
    """The single wire representation used for measured JSON artifacts."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def parse_memory_status(raw):
    """Strictly parse the two positive kB fields used by protocol revision 2."""
    if type(raw) is not bytes:
        raise ValueError("memory status must be bytes")
    text = raw.decode("ascii")
    wanted = {"VmHWM": "vm_hwm_bytes", "VmRSS": "vm_rss_bytes"}
    values = {}
    for line in text.splitlines():
        name, separator, raw = line.partition(":")
        if name not in wanted:
            continue
        if not separator or name in values:
            raise ValueError("duplicate or malformed process memory field")
        parts = raw.split()
        if (len(parts) != 2 or parts[1] != "kB" or not parts[0].isascii()
                or not parts[0].isdigit() or int(parts[0]) <= 0):
            raise ValueError("process memory field must be a positive integer in kB")
        values[name] = int(parts[0]) * 1024
    if set(values) != set(wanted):
        raise ValueError("process memory status lacks VmHWM or VmRSS")
    return {wanted[name]: value for name, value in values.items()}


def read_memory():
    """Observe the current mm HWM and retain getrusage as a distinct diagnostic.

    Linux RSS accounting is approximate.  In particular, do not impose an
    ordering between /proc VmHWM and ru_maxrss.  The latter may retain a much
    larger pre-exec address-space high-water mark from process launch.
    """
    values = parse_memory_status(Path("/proc/self/status").read_bytes())
    maximum = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if type(maximum) is not int or maximum <= 0:
        raise ValueError("getrusage memory observation is unavailable")
    values["ru_maxrss_bytes"] = maximum * 1024
    return values


def runtime_record():
    return {"python_version": platform.python_version(), "platform": sys.platform,
            "hash_randomization": sys.flags.hash_randomization,
            "hash_seed_environment": os.environ.get("PYTHONHASHSEED"),
            "optimize": sys.flags.optimize,
            "dont_write_bytecode": sys.dont_write_bytecode,
            "gc_enabled": gc.isenabled(), "gc_thresholds": list(gc.get_threshold())}


def require_protocol_runtime():
    """The real CLI must run under the frozen interpreter/GC/hash settings."""
    actual = runtime_record()
    if (sys.platform != "linux" or sys.version_info[:2] != (3, 12)
            or actual["optimize"] != 0 or actual["hash_randomization"] != 0
            or actual["hash_seed_environment"] != "0"
            or actual["dont_write_bytecode"] is not True
            or actual["gc_enabled"] is not True
            or actual["gc_thresholds"] != [700, 10, 10]):
        raise SampleFailure("runtime differs from frozen Linux/Python3.12/hash/GC settings")
    return actual


def _digest_argument(value, name):
    if (type(value) is not str or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        raise ValueError(f"{name} must be a lowercase SHA256 digest")
    return value


def _object_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def _parse_json(data):
    def reject_constant(value):
        raise ValueError(f"nonfinite JSON value {value}")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_object_pairs,
                      parse_constant=reject_constant)


def input_inventory(inputs):
    if type(inputs) is not dict or not inputs:
        raise ValueError("prepared inputs must be a nonempty dict of bytes")
    out = {}
    for name, data in inputs.items():
        if type(name) is not str or not name or type(data) is not bytes:
            raise ValueError("prepared input names must be strings and values exact bytes")
        out[name] = {"bytes": len(data), "sha256": sha256(data)}
    return out


def without_diagnostics(value):
    """Size-only normalization for the currently admitted manifest schemas.

    These key names are diagnostic throughout this frozen corpus.  The actual
    verification still consumes the complete, persisted manifest.  The result
    is not described as a minimal authority set or proof certificate.
    """
    if type(value) is dict:
        return {key: without_diagnostics(item) for key, item in value.items()
                if key not in ("operations", "stats")}
    if type(value) is list:
        return [without_diagnostics(item) for item in value]
    return value


def elf_sizes(data):
    """Count actual PT_LOAD extents after acceptance, including code padding."""
    if type(data) is not bytes or len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("measurement requires a little-endian ELF64 image")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phentsize != 56 or phoff + phentsize * phnum > len(data):
        raise ValueError("invalid measured ELF program-header extent")
    load_file = load_memory = executable = loads = 0
    for index in range(phnum):
        kind, flags, offset, _va, _pa, filesz, memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + index * phentsize)
        if kind != 1:
            continue
        if filesz > memsz or offset + filesz > len(data):
            raise ValueError("invalid measured ELF segment extent")
        loads += 1
        load_file += filesz
        load_memory += memsz
        if flags & 1:
            executable += filesz
    return {"elf_bytes": len(data), "executable_file_bytes": executable,
            "load_file_bytes": load_file, "load_memory_bytes": load_memory,
            "load_segments": loads}


class SampleFailure(RuntimeError):
    """An unsuccessful sample; never accompanied by a success sample.json."""

    def __init__(self, message, output_owned=False):
        super().__init__(message)
        self.output_owned = output_owned


def run_sample(case_id, output_dir, expected_corpus_sha256,
               expected_protocol_sha256, sample_index=0):
    """Measure one compile/serialization/readback/full-check pipeline.

    No successful record is written until all acceptance and identity checks
    pass.  Output must be new or empty.  Measurements are raw observations; no
    performance threshold is applied here.
    """
    started_wall, started_cpu = time.perf_counter_ns(), time.process_time_ns()
    runtime = runtime_record()
    phases = {}
    output = Path(output_dir)
    owned = False

    def phase(name, operation):
        wall, cpu = time.perf_counter_ns(), time.process_time_ns()
        result = operation()
        wall_ns = time.perf_counter_ns() - wall
        cpu_ns = time.process_time_ns() - cpu
        if wall_ns <= 0 or cpu_ns <= 0:
            raise ValueError(f"nonpositive {name} clock measurement")
        phases[name] = {"wall_ns": wall_ns, "cpu_ns": cpu_ns}
        return result

    try:
        # Freeze checks precede any production import, compilation or output.
        if sys.platform != "linux":
            raise ValueError("this protocol pins Linux ru_maxrss units")
        if sys.flags.optimize != 0:
            raise ValueError("optimized Python is outside the measurement protocol")
        if type(case_id) is not str or not case_id:
            raise ValueError("case id must be a nonempty string")
        if type(sample_index) is not int or sample_index < 0:
            raise ValueError("sample index must be a nonnegative exact integer")
        _digest_argument(expected_corpus_sha256, "expected corpus")
        _digest_argument(expected_protocol_sha256, "expected protocol")
        protocol_data = PROTOCOL_PATH.read_bytes()
        if sha256(protocol_data) != expected_protocol_sha256:
            raise ValueError("protocol digest differs from frozen expectation")
        if output.is_symlink() or (output.exists() and (
                not output.is_dir() or any(output.iterdir()))):
            raise ValueError("sample output must be a new or empty directory")

        def prepare():
            from . import corpus
            frozen_specs = corpus.case_specs()
            if sha256(canonical_json(frozen_specs)) != expected_corpus_sha256:
                raise ValueError("corpus digest differs from frozen expectation")
            matches = [spec for spec in frozen_specs if spec["case_id"] == case_id]
            if len(matches) != 1:
                raise ValueError("case id is absent or ambiguous in frozen corpus")
            frozen_spec_bytes = canonical_json(matches[0])
            frozen_inputs = {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]}
                             for item in matches[0]["inputs"]}
            prepared = corpus.prepare(case_id)
            original_inputs = input_inventory(prepared.inputs)
            spec_bytes = canonical_json(prepared.spec)
            if spec_bytes != frozen_spec_bytes or original_inputs != frozen_inputs:
                raise ValueError("prepared inputs/spec differ from frozen corpus")
            return prepared, original_inputs, spec_bytes

        prepared, original_inputs, spec_bytes = phase("prepare", prepare)
        # A bad frozen input must not create output or compile a production body.
        output.mkdir(parents=True, exist_ok=True)
        if any(output.iterdir()):
            raise ValueError("sample output ceased to be empty")
        owned = True

        artifact = phase("compile", prepared.build)
        if type(artifact.elf) is not bytes or type(artifact.manifest) is not dict:
            raise ValueError("build returned an invalid artifact representation")

        def serialize():
            manifest_bytes = canonical_json(artifact.manifest)
            reduced_bytes = canonical_json(without_diagnostics(artifact.manifest))
            return manifest_bytes, reduced_bytes

        manifest_bytes, reduced_bytes = phase("serialize", serialize)
        expected_elf_hash, expected_manifest_hash = sha256(artifact.elf), sha256(manifest_bytes)

        def write():
            (output / "image.elf").write_bytes(artifact.elf)
            (output / "manifest.json").write_bytes(manifest_bytes)

        phase("write", write)

        def read_parse():
            loaded_elf = (output / "image.elf").read_bytes()
            loaded_bytes = (output / "manifest.json").read_bytes()
            if sha256(loaded_elf) != expected_elf_hash or sha256(loaded_bytes) != expected_manifest_hash:
                raise ValueError("persisted artifact differs from emitted bytes")
            loaded_manifest = _parse_json(loaded_bytes)
            if type(loaded_manifest) is not dict:
                raise ValueError("persisted manifest must be an object")
            return loaded_elf, loaded_manifest

        loaded_elf, loaded_manifest = phase("read_parse", read_parse)
        verdict = phase("verify", lambda: prepared.verify(loaded_elf, loaded_manifest))
        if type(verdict) is not dict or verdict.get("accepted") is not True:
            raise ValueError("full-image/interface verification rejected the measured artifact")

        def postcheck():
            if input_inventory(prepared.inputs) != original_inputs or canonical_json(prepared.spec) != spec_bytes:
                raise ValueError("prepared input or case specification changed during sample")
            if canonical_json(loaded_manifest) != manifest_bytes:
                raise ValueError("verifier mutated the measured manifest")
            if canonical_json(artifact.manifest) != manifest_bytes or sha256(artifact.elf) != expected_elf_hash:
                raise ValueError("emitted artifact changed during verification")
            if (sha256((output / "image.elf").read_bytes()) != expected_elf_hash
                    or sha256((output / "manifest.json").read_bytes()) != expected_manifest_hash):
                raise ValueError("persisted artifact changed during verification")
            if PROTOCOL_PATH.read_bytes() != protocol_data:
                raise ValueError("protocol changed during sample")
            if runtime_record() != runtime:
                raise ValueError("runtime settings changed during sample")
            verdict_bytes = canonical_json(verdict)
            (output / "verdict.json").write_bytes(verdict_bytes)
            sizes = elf_sizes(loaded_elf)
            sizes.update(source_bytes=sum(v["bytes"] for v in original_inputs.values()),
                         manifest_bytes=len(manifest_bytes),
                         manifest_without_diagnostics_bytes=len(reduced_bytes),
                         diagnostic_manifest_bytes=len(manifest_bytes) - len(reduced_bytes),
                         verdict_bytes=len(verdict_bytes))
            return verdict_bytes, sizes

        verdict_bytes, sizes = phase("postcheck", postcheck)
        worker_wall_ns = time.perf_counter_ns() - started_wall
        worker_cpu_ns = time.process_time_ns() - started_cpu
        process_cpu_ns = time.process_time_ns()
        result = {
            "format": FORMAT, "status": "passed", "case_id": case_id,
            "runtime": runtime,
            "sample_index": sample_index,
            "corpus_sha256": expected_corpus_sha256,
            "protocol_sha256": expected_protocol_sha256,
            "case_spec_sha256": sha256(spec_bytes), "inputs": original_inputs,
            "artifact": {"elf_sha256": expected_elf_hash,
                         "manifest_sha256": expected_manifest_hash,
                         "verdict_sha256": sha256(verdict_bytes)},
            "sizes": sizes,
            "timing": {"phases": phases, "worker_wall_ns": worker_wall_ns,
                       "worker_cpu_ns": worker_cpu_ns,
                       "process_cpu_ns": process_cpu_ns},
            "memory": {"vm_hwm_bytes": 0, "vm_rss_bytes": 0, "ru_maxrss_bytes": 0},
        }
        # Materialize the small report once before observing the process high
        # water mark; parent subprocess time also includes final output/exit.
        canonical_json(result)
        result["memory"] = read_memory()
        pending = output / "sample.json.tmp"
        pending.write_bytes(canonical_json(result))
        os.replace(pending, output / "sample.json")
        return result
    except Exception as exc:
        if isinstance(exc, SampleFailure):
            raise
        raise SampleFailure(f"{type(exc).__name__}: {exc}", output_owned=owned) from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--expected-corpus-sha256", required=True)
    parser.add_argument("--expected-protocol-sha256", required=True)
    parser.add_argument("--sample-index", type=int, default=0)
    args = parser.parse_args(argv)
    try:
        require_protocol_runtime()
        result = run_sample(args.case, args.out, args.expected_corpus_sha256,
                            args.expected_protocol_sha256, args.sample_index)
    except SampleFailure as exc:
        failure = {"format": FORMAT, "status": "failed", "case_id": args.case,
                   "sample_index": args.sample_index, "error": str(exc)}
        if exc.output_owned:
            (args.out / "failure.json").write_bytes(canonical_json(failure))
        print(canonical_json(failure).decode("utf-8"), end="", file=sys.stderr)
        return 1
    print(canonical_json(result).decode("utf-8"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
