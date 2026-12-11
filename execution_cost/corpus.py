"""Closed checked-add corpus with source-independent mathematical outcomes.

The C and VEYRA sources are generated directly from a frozen workload spec.
Neither generator imports the production emitter, native decoder or checker.
The oracle uses unbounded mathematical integers, not emitted operations or
manifest facts. There are no source-language loops in the VEYRA input: each
addition is an explicit statement.
"""
from __future__ import annotations

import hashlib
import json


U64_MAX = (1 << 64) - 1
ADDITION_COUNTS = (0, 1, 8, 64)
BANK_FRAMES = {"bank0": 16, "bank4": 48, "bank8": 80}
HEADROOM = 256
EXTENTS = (240, 256, 4096)
LOAD_BIASES = (0x10000000, 0x21111000, 0x7F001000)
VECTOR_SEED = 0x5645595241523133
MIXED_VECTOR_COUNT = 8
SPEC_KEYS = {"case_id", "additions", "bank", "F", "K", "E", "B"}


def canonical_json(value) -> bytes:
    """Stable corpus identity; reject non-finite numeric encodings."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def _integer(value, name: str, maximum: int = U64_MAX) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be an exact nonnegative integer <= {maximum}")
    return value


def _count(additions: int) -> int:
    _integer(additions, "additions")
    if additions not in ADDITION_COUNTS:
        raise ValueError("additions is outside the frozen R13 corpus")
    return additions


def _spec(additions: int, bank: str) -> dict:
    frame = BANK_FRAMES[bank]
    return {"case_id": f"chain_n{additions}_{bank}", "additions": additions,
            "bank": bank, "F": frame, "K": HEADROOM - frame,
            "E": HEADROOM, "B": HEADROOM}


def case_specs() -> list[dict]:
    """Twelve fresh specs in increasing N, then bank0/bank4/bank8 order."""
    return [_spec(n, bank) for n in ADDITION_COUNTS for bank in BANK_FRAMES]


def _require_spec(spec: dict) -> dict:
    if type(spec) is not dict or set(spec) != SPEC_KEYS:
        raise ValueError("case spec must have exactly the frozen R13 fields")
    additions = _count(spec["additions"])
    bank = spec["bank"]
    if type(bank) is not str or bank not in BANK_FRAMES:
        raise ValueError("bank is outside the frozen R13 corpus")
    if type(spec["case_id"]) is not str:
        raise ValueError("case_id must be an exact string")
    for name in ("F", "K", "E", "B"):
        _integer(spec[name], name)
    if spec != _spec(additions, bank):
        raise ValueError("case fields differ from the frozen workload contract")
    return spec


def veyra_source(spec: dict) -> str:
    """Generate ordinary scalar-spike source; no new language operation."""
    spec = _require_spec(spec)
    return ("veyra-spike 1\n"
            f"declare main {spec['bank']} cleanup_credit {spec['K']} ceiling {spec['B']}\n"
            "fn main\ncarry acc arg0\ncarry step arg1\n"
            + "add acc acc step\n" * spec["additions"]
            + "return acc\nend\n")


def c_source(additions: int) -> str:
    """Generate one headerless C kernel with explicit checked additions.

    The common pre-entry stack guard is a separately admitted adapter. This C
    body has no stack-inspection builtin, inline assembly, external helper or
    input-dependent loop. The reference build must still audit its actual bytes
    for a frameless, no-memory, no-call leaf; source shape is not that evidence.
    """
    additions = _count(additions)
    lines = [
        "/* VEYRA R13 fixed checked-add reference; generated before execution. */",
        "typedef unsigned long long u64;",
        "struct Result { u64 value; u64 status; };",
        '_Static_assert(sizeof(u64) == 8, "u64 width");',
        '_Static_assert(sizeof(struct Result) == 16, "result ABI width");',
        "struct Result kernel(u64 a, u64 b) {",
        "    u64 acc = a;",
        "    (void)b;",
    ]
    if additions:
        lines.append("    u64 next;")
    for _ in range(additions):
        lines.extend([
            "    if (__builtin_add_overflow(acc, b, &next))",
            "        return (struct Result){0ULL, 1ULL};",
            "    acc = next;",
        ])
    lines.extend(["    return (struct Result){acc, 0ULL};", "}"])
    return "\n".join(lines) + "\n"


def _splitmix64(state: int) -> tuple[int, int]:
    """Portable fixed test-vector mixer; not cryptographic randomness."""
    state = (state + 0x9E3779B97F4A7C15) & U64_MAX
    value = state
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & U64_MAX
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & U64_MAX
    return state, value ^ (value >> 31)


def vectors(additions: int) -> list[dict]:
    """Boundary cases, every overflow ordinal, then eight fixed mixed pairs.

    First occurrence wins when two named cases have the same (a,b), preserving
    deterministic order without duplicate observations. The ordinal-j witness
    uses b=1 and a=U64_MAX-j+1, so its first overflowing addition is exactly j.
    """
    additions = _count(additions)
    result, seen = [], set()

    def add(vector_id: str, a: int, b: int) -> None:
        if (a, b) not in seen:
            seen.add((a, b))
            result.append({"vector_id": vector_id, "a": a, "b": b})

    for name, a, b in (
            ("zero_zero", 0, 0), ("zero_one", 0, 1), ("one_zero", 1, 0),
            ("max_zero", U64_MAX, 0), ("zero_max", 0, U64_MAX),
            ("one_max", 1, U64_MAX), ("max_max", U64_MAX, U64_MAX),
            ("word_boundary", (1 << 32) - 1, 1),
            ("high_bit_boundary", (1 << 63) - 1, 1)):
        add(name, a, b)
    add("exact_final_sum", U64_MAX - additions, 1)
    if additions:
        increment = U64_MAX // additions
        add("quotient_boundary", U64_MAX - additions * increment, increment)
        for ordinal in range(1, additions + 1):
            add(f"overflow_at_{ordinal}", U64_MAX - ordinal + 1, 1)

    state = VECTOR_SEED ^ additions
    for index in range(MIXED_VECTOR_COUNT):
        state, a = _splitmix64(state)
        state, b = _splitmix64(state)
        if index % 2 == 0:
            a, b = a & 0xFFFFFFFF, b & 0xFFFFFFFF
        add(f"mixed_{index:02d}", a, b)
    return result


def oracle(additions: int, a: int, b: int, extent: int) -> dict:
    """Mathematical result under the public E=256 entry policy.

    A stack failure precedes any arithmetic, including N=0. All source adds
    have the same observable overflow identity. The unbounded expression
    a+N*b is valid because unsigned increments are nonnegative: a source prefix
    overflows exactly when the total exceeds U64_MAX. No decoded bytes, labels,
    source parser or compiler metadata determine this answer.
    """
    additions = _count(additions)
    a, b = _integer(a, "a"), _integer(b, "b")
    extent = _integer(extent, "extent")
    if extent < HEADROOM:
        return {"status": "stack_abort", "result": None, "failure": "stack_abort"}
    total = a + additions * b
    if total > U64_MAX:
        return {"status": "overflow", "result": 0, "failure": "overflow"}
    return {"status": "ok", "result": total, "failure": None}


def source_identities() -> dict:
    """Digests of the frozen generated sources and vector lists."""
    return {
        "veyra": {spec["case_id"]: hashlib.sha256(veyra_source(spec).encode()).hexdigest()
                  for spec in case_specs()},
        "reference_c": {str(n): hashlib.sha256(c_source(n).encode()).hexdigest()
                        for n in ADDITION_COUNTS},
        "vectors": {str(n): {"count": len(vectors(n)),
                              "sha256": hashlib.sha256(canonical_json(vectors(n))).hexdigest()}
                    for n in ADDITION_COUNTS},
    }
