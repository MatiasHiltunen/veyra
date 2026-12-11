"""The R13 bank0 corpus, with one explicit declaration-only recipe change."""
from __future__ import annotations

import hashlib

from execution_cost import corpus as original

VARIANTS = ("legacy", "leaf16", "reference")
BUILD_VARIANTS = VARIANTS[:2]
SAMPLES = 5
TRIPLE_COUNT = 1323
OBSERVATION_COUNT = TRIPLE_COUNT * 3


def specs():
    return [s for s in original.case_specs() if s["bank"] == "bank0"]


def source(spec, variant):
    text = original.veyra_source(spec)
    if spec not in specs() or variant not in BUILD_VARIANTS:
        raise ValueError("unsupported leaf experiment case or variant")
    if variant == "leaf16":
        text = text.replace("ceiling 256\n", "ceiling 256 entry leaf16-v1\n", 1)
    return text


def identities():
    result = {}
    for spec in specs():
        for variant in BUILD_VARIANTS:
            data = source(spec, variant).encode()
            result[f"{variant}/{spec['case_id']}"] = {
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        n = spec["additions"]
        data = original.c_source(n).encode()
        result[f"reference/n{n}"] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        vectors = original.canonical_json(original.vectors(n))
        result[f"vectors/n{n}"] = {"bytes": len(vectors), "sha256": hashlib.sha256(vectors).hexdigest()}
    return result


def plan():
    rows = []
    for spec in specs():
        for vector in original.vectors(spec["additions"]):
            for extent in original.EXTENTS:
                for bias in original.LOAD_BIASES:
                    rows.append({"ordinal": len(rows), "case_id": spec["case_id"],
                                 "vector_id": vector["vector_id"], "inputs": {
                                     "a": vector["a"], "b": vector["b"],
                                     "extent": extent, "bias": bias}})
    if len(rows) != TRIPLE_COUNT:
        raise ValueError("frozen R14 matrix cardinality changed")
    return rows


def build_plan():
    """Five fresh-process pairs per shape, alternating pair order."""
    rows = []
    for spec in specs():
        for sample in range(SAMPLES):
            order = BUILD_VARIANTS if sample % 2 == 0 else BUILD_VARIANTS[::-1]
            for variant in order:
                rows.append({"ordinal": len(rows), "case_id": spec["case_id"],
                             "sample": sample, "variant": variant})
    return rows
