"""One fresh-process compile/persist/full-check cost observation.

The measurement window begins after top-level imports and CLI parsing. It
includes compiler/checker imports in prepare, emission, serialization, write,
read/parse, verification and postcheck, ending before memory collection and the
final sample report. Parent elapsed time includes process launch, all imports,
memory collection and report output. Memory is process HWM/RSS, not a compiler
allocation count. No measured host time represents native execution.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import time

from cost_baseline.worker import (canonical_json, read_memory, require_protocol_runtime,
                                 runtime_record, elf_sizes, without_diagnostics, _parse_json)

PHASES = ("prepare", "compile", "serialize", "write", "read_parse", "verify", "postcheck")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def run(case_id, variant, sample, directory, protocol_hash):
    started_wall, started_cpu = time.perf_counter_ns(), time.process_time_ns()
    runtime = require_protocol_runtime()
    phases = {}
    directory = Path(directory)
    protocol = Path(__file__).with_name("protocol.json").read_bytes()
    if sha(protocol) != protocol_hash:
        raise ValueError("worker protocol hash mismatch")
    if directory.is_symlink() or (directory.exists() and any(directory.iterdir())):
        raise ValueError("worker output must be new or empty")
    if type(sample) is not int or not 0 <= sample < 5:
        raise ValueError("unsupported sample ordinal")

    def phase(name, fn):
        wall, cpu = time.perf_counter_ns(), time.process_time_ns()
        value = fn()
        phases[name] = {"wall_ns": time.perf_counter_ns() - wall,
                        "cpu_ns": time.process_time_ns() - cpu}
        return value

    def prepare():
        from . import corpus
        from spike import emitter, checker
        matching = [spec for spec in corpus.specs() if spec["case_id"] == case_id]
        if len(matching) != 1:
            raise ValueError("unknown case")
        return corpus.source(matching[0], variant), emitter, checker

    source, emitter, checker = phase("prepare", prepare)
    directory.mkdir(parents=True, exist_ok=True)
    artifact = phase("compile", lambda: emitter.compile_source(source))
    manifest = phase("serialize", lambda: canonical_json(artifact.manifest))

    def write():
        (directory / "image.elf").write_bytes(artifact.elf)
        (directory / "manifest.json").write_bytes(manifest)

    phase("write", write)

    def read():
        elf = (directory / "image.elf").read_bytes()
        wire = (directory / "manifest.json").read_bytes()
        if elf != artifact.elf or wire != manifest:
            raise ValueError("persisted artifact mismatch")
        return elf, _parse_json(wire)

    elf, decoded = phase("read_parse", read)
    verdict = phase("verify", lambda: checker.verify_image(elf, decoded))
    if verdict.get("accepted") is not True:
        raise ValueError("measured artifact rejected")

    def postcheck():
        expected_recipe = "leaf16-v1" if variant == "leaf16" else None
        if (len(verdict["functions"]) != 1 or verdict["functions"][0].get("entry_recipe") != expected_recipe
                or canonical_json(decoded) != manifest
                or canonical_json(artifact.manifest) != manifest
                or (directory / "image.elf").read_bytes() != elf
                or (directory / "manifest.json").read_bytes() != manifest
                or Path(__file__).with_name("protocol.json").read_bytes() != protocol
                or runtime_record() != runtime):
            raise ValueError("worker artifact/recipe/runtime changed")
        raw = canonical_json(verdict)
        (directory / "verdict.json").write_bytes(raw)
        sizes = elf_sizes(elf)
        sizes.update(source_bytes=len(source.encode()), manifest_bytes=len(manifest),
                     manifest_without_diagnostics_bytes=len(canonical_json(without_diagnostics(decoded))),
                     verdict_bytes=len(raw))
        return raw, sizes

    verdict_wire, sizes = phase("postcheck", postcheck)
    record = {"format": "veyra-leaf-cost-sample-1", "status": "pass", "case_id": case_id,
              "variant": variant, "sample": sample, "protocol_sha256": protocol_hash,
              "source_sha256": sha(source.encode()), "runtime": runtime,
              "artifact": {"elf_sha256": sha(elf), "manifest_sha256": sha(manifest),
                           "verdict_sha256": sha(verdict_wire)}, "sizes": sizes,
              "timing": {"phases": phases, "worker_wall_ns": time.perf_counter_ns() - started_wall,
                         "worker_cpu_ns": time.process_time_ns() - started_cpu,
                         "process_cpu_ns": time.process_time_ns()}, "memory": {}}
    canonical_json(record)
    record["memory"] = read_memory()
    (directory / "sample.json").write_bytes(canonical_json(record))
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True)
    parser.add_argument("--variant", choices=("legacy", "leaf16"), required=True)
    parser.add_argument("--sample", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--protocol-sha256", required=True)
    args = parser.parse_args(argv)
    record = run(args.case, args.variant, args.sample, args.out, args.protocol_sha256)
    print(canonical_json(record).decode(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
