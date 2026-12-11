"""Freshly admitted A64 execution observations for the closed R13 corpus.

Unicorn executes the actual bytes. Counts are architectural instruction-hook
observations, not cycles, timing, micro-operations or physical transactions.
Retained observations can be checked structurally and replayed from the exact
artifacts and independently supplied expected contract. Hashes identify bytes;
they do not attest that an untrusted host executed them.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
import struct

from spike import checker as native

FORMAT = "veyra-execution-observation-1"
UNICORN_VERSION = "2.1.4"
U64 = (1 << 64) - 1
PAGE = 4096
STACK_BASE = 0x4000000000
STACK_SIZE = 0x10000
STACK_TOP = STACK_BASE + STACK_SIZE
SENTINEL = 0x60000000
MAX_STEPS = 8192
BRK_51 = 0xD4200A20
PRESERVED = tuple(range(19, 31))
V_KEYS = {"case_id", "additions", "bank", "F", "K", "E", "B"}
C_KEYS = {"N", "E", "source_sha256"}


class ExecutionRejected(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise ExecutionRejected(message)


def integer(value, name, minimum=0, maximum=U64):
    need(type(value) is int and minimum <= value <= maximum,
         f"{name} must be an exact integer in {minimum}..{maximum}")
    return value


def canonical(value):
    try:
        return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True, allow_nan=False) + "\n").encode()
    except (TypeError, ValueError) as error:
        raise ExecutionRejected("observation input is not canonicalizable JSON") from error


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def snapshot(value):
    return json.loads(canonical(value))


def _expected(expected, implementation):
    need(type(expected) is dict, "expected contract must be a caller-owned object")
    if implementation == "veyra":
        need(set(expected) == V_KEYS, "unexpected VEYRA contract fields")
        n = integer(expected["additions"], "expected additions", 0, 64)
        need(n in (0, 1, 8, 64), "unsupported workload length")
        bank = expected["bank"]
        need(type(bank) is str and bank in ("bank0", "bank4", "bank8"), "unsupported bank")
        frame = {"bank0": 16, "bank4": 48, "bank8": 80}[bank]
        for key, value in (("F", frame), ("K", 256 - frame), ("E", 256), ("B", 256)):
            need(integer(expected[key], "expected " + key) == value, "incorrect expected " + key)
        need(type(expected["case_id"]) is str and expected["case_id"] == f"chain_n{n}_{bank}",
             "case identity disagrees with expected workload")
    else:
        need(implementation == "reference" and set(expected) == C_KEYS,
             "unexpected reference contract fields")
        n = integer(expected["N"], "expected N", 0, 64)
        need(n in (0, 1, 8, 64), "unsupported reference workload length")
        need(integer(expected["E"], "expected E") == 256, "incorrect reference public headroom")
        source_hash = expected["source_sha256"]
        need(type(source_hash) is str and re.fullmatch(r"[0-9a-f]{64}", source_hash),
             "expected C source digest must be lowercase SHA256")
    return snapshot(expected)


@dataclass(frozen=True)
class _Admitted:
    implementation: str
    elf: bytes
    manifest: dict
    expected: dict
    verdict: dict
    image: native.Image
    entry: int
    abort: int
    regions: tuple[tuple[str, int, int], ...]
    frame: int


def _admit(elf, manifest, expected, implementation):
    need(type(elf) is bytes and type(manifest) is dict, "execution requires exact bytes and a manifest object")
    expected = _expected(expected, implementation)
    # Freeze all candidate metadata before admission and execution. Mutable
    # caller objects are never consulted by the hooks after this boundary.
    manifest = snapshot(manifest)
    if implementation == "veyra":
        verdict = native.verify_image(elf, manifest)
        need(verdict.get("accepted") is True, "native image rejected: " + "; ".join(verdict.get("reasons", [])))
        need(len(verdict["functions"]) == 1 and verdict["tables"] == 0 and verdict["calls"] == 0,
             "execution corpus requires one call-free function and no tables")
        function = verdict["functions"][0]
        need(function["name"] == "main" and function["locals_bytes"] == 0,
             "execution corpus requires main without locals")
        for key in ("bank", "F", "K", "E", "B"):
            need(type(function[key]) is type(expected[key]) and function[key] == expected[key],
                 "caller-pinned VEYRA contract mismatch: " + key)
        image = native.parse_elf(elf)
        record = manifest["functions"][0]  # All boundaries have just been checked against bytes.
        body = native.decode_bytes(image.at(record["body_start"], record["overflow"] - record["body_start"], 5),
                                   record["body_start"])
        adds = sum(ins.op == "add_reg" and ins.flags for ins in body)
        need(adds == expected["additions"], "decoded checked-add count differs from caller workload")
        regions = (("entry", function["start"], record["body_start"]),
                   ("body", record["body_start"], record["overflow"]),
                   ("overflow", record["overflow"], record["epilogue"]),
                   ("epilogue", record["epilogue"], record["stack_abort"]),
                   ("stack_abort", record["stack_abort"], record["stack_abort"] + 4))
        abort, frame = record["stack_abort"], function["F"]
    else:
        from .reference import audit_reference
        verdict = audit_reference(elf, manifest, expected)
        need(verdict.get("accepted") is True, "reference image rejected: " + "; ".join(verdict.get("reasons", [])))
        image = native.parse_elf(elf)
        abort, frame = verdict["stack_abort"], 0
        regions = (("entry", verdict["entry"], abort),
                   ("stack_abort", abort, abort + 4),
                   ("body", verdict["body_start"], verdict["body_end"]))
    need(image.entry == verdict["entry"], "admitted entry differs from loaded bytes")
    need(struct.unpack("<I", image.at(abort, 4, 5))[0] == BRK_51, "admitted stack abort is not BRK #0x51")
    return _Admitted(implementation, elf, manifest, expected, snapshot(verdict), image,
                     image.entry, abort, regions, frame)


def _inputs(a, b, extent, bias):
    a, b = integer(a, "a"), integer(b, "b")
    extent = integer(extent, "extent", 0, STACK_SIZE)
    need(extent % 16 == 0, "stack extent must be 16-byte aligned")
    bias = integer(bias, "load bias", PAGE, (1 << 47) - 1)
    need(bias % PAGE == 0, "load bias must be page aligned")
    return {"a": a, "b": b, "extent": extent, "bias": bias}


def _initial_registers(inputs):
    values = [0x1111000000000000 + i * 0x010101010101 for i in range(31)]
    values[0], values[1] = inputs["a"], inputs["b"]
    values[28] = STACK_TOP - inputs["extent"]
    values[29], values[30] = 0x2929292929292929, SENTINEL
    return values


def _metrics(trace, memory, final_sp, regions):
    reads = [event for event in memory if event[2] == "read"]
    writes = [event for event in memory if event[2] == "write"]
    minimum = min([0, final_sp - STACK_TOP] + [row[2] for row in trace])
    region_counts = {name: 0 for name, _, _ in regions}
    for pc, _, _, _ in trace:
        matches = [name for name, start, end in regions if start <= pc < end]
        need(len(matches) == 1, "instruction is outside the admitted code partition")
        region_counts[matches[0]] += 1
    return {"instruction_count": len(trace), "instruction_regions": region_counts,
            "memory_read_count": len(reads), "memory_write_count": len(writes),
            "memory_read_bytes": sum(event[4] for event in reads),
            "memory_write_bytes": sum(event[4] for event in writes),
            "min_sp_relative": minimum, "max_stack_depth": -minimum,
            "trace_sha256": digest(canonical(trace)), "memory_sha256": digest(canonical(memory))}


def _run_admitted(admitted, inputs):
    """Private executor. Diagnostic tests may deliberately bypass admission here.

    Production callers use execute_veyra/execute_reference, which always admit
    exact bytes first. A private forced-run test never implies public acceptance.
    """
    import unicorn as ucmod
    from unicorn import arm64_const as arm

    need(ucmod.__version__ == UNICORN_VERSION, "execution requires pinned Unicorn " + UNICORN_VERSION)
    engine = ucmod.Uc(ucmod.UC_ARCH_ARM64, ucmod.UC_MODE_ARM)
    image, bias = admitted.image, inputs["bias"]
    span = (max(segment.end for segment in image.segments) + PAGE - 1) & -PAGE
    need(bias + span <= 1 << 47, "loaded image wraps or leaves the admitted address range")
    for start, end in ((STACK_BASE, STACK_TOP), (SENTINEL, SENTINEL + PAGE)):
        need(bias + span <= start or end <= bias, "image overlaps execution infrastructure")
    engine.mem_map(bias, span, ucmod.UC_PROT_ALL)
    for segment in image.segments:
        engine.mem_write(bias + segment.vaddr, image.data[segment.offset:segment.offset + segment.filesz])
    engine.mem_protect(bias, span, ucmod.UC_PROT_NONE)
    for segment in image.segments:
        need(segment.vaddr % PAGE == 0, "execution segment must start at a page boundary")
        permissions = ((ucmod.UC_PROT_READ if segment.flags & 4 else 0)
                       | (ucmod.UC_PROT_WRITE if segment.flags & 2 else 0)
                       | (ucmod.UC_PROT_EXEC if segment.flags & 1 else 0))
        engine.mem_protect(bias + segment.vaddr, (segment.memsz + PAGE - 1) & -PAGE, permissions)
    engine.mem_map(STACK_BASE, STACK_SIZE, ucmod.UC_PROT_READ | ucmod.UC_PROT_WRITE)
    engine.mem_write(STACK_BASE, bytes([0xA5]) * STACK_SIZE)
    engine.mem_map(SENTINEL, PAGE, ucmod.UC_PROT_READ | ucmod.UC_PROT_EXEC)
    regs = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]
    initial = _initial_registers(inputs)
    for reg, value in zip(regs, initial):
        engine.reg_write(reg, value)
    engine.reg_write(arm.UC_ARM64_REG_SP, STACK_TOP)
    engine.reg_write(arm.UC_ARM64_REG_NZCV, 0)
    floor = initial[28]
    trace, memory, hook_errors = [], [], []

    def reject(message):
        hook_errors.append(message)
        engine.emu_stop()

    def code(current, address, size, _):
        try:
            need(size == 4 and len(trace) < MAX_STEPS, "instruction budget or width violation")
            pc = address - bias
            word = struct.unpack("<I", image.at(pc, 4, 5))[0]
            need(bytes(current.mem_read(address, 4)) == struct.pack("<I", word), "loaded code changed")
            sp, x28 = current.reg_read(arm.UC_ARM64_REG_SP), current.reg_read(regs[28])
            need(x28 == floor, "continuous x28 invariant violated")
            need(floor <= sp <= STACK_TOP and sp % 16 == 0, "ordinary SP escaped admitted stack")
            trace.append([pc, word, sp - STACK_TOP, x28 - STACK_TOP])
        except (ExecutionRejected, native.Rejected, ucmod.UcError) as error:
            reject(str(error))

    def access(current, operation, address, size, value, _):
        try:
            need(trace, "memory access before admitted instruction")
            need(operation in (ucmod.UC_MEM_READ, ucmod.UC_MEM_WRITE), "unexpected memory event")
            need(type(size) is int and 0 < size <= 16 and floor <= address <= STACK_TOP - size,
                 "data access escaped admitted stack")
            need(STACK_TOP - admitted.frame <= address,
                 "data access escaped the admitted allocated frame")
            kind = "read" if operation == ucmod.UC_MEM_READ else "write"
            if kind == "read":
                value = int.from_bytes(current.mem_read(address, size), "little")
            else:
                value &= (1 << (size * 8)) - 1
            memory.append([len(trace) - 1, trace[-1][0], kind, address - STACK_TOP, size, value])
        except (ExecutionRejected, ucmod.UcError) as error:
            reject(str(error))

    code_hook = engine.hook_add(ucmod.UC_HOOK_CODE, code)
    memory_hook = engine.hook_add(ucmod.UC_HOOK_MEM_READ | ucmod.UC_HOOK_MEM_WRITE, access)
    terminal_error = None
    try:
        engine.emu_start(bias + admitted.entry, SENTINEL, count=MAX_STEPS)
    except ucmod.UcError as error:
        terminal_error = error
    finally:
        # Detach callback closures before dropping the engine: the complete
        # matrix creates thousands of independent contexts, not a retained
        # callback/engine cycle waiting for an incidental GC collection.
        engine.hook_del(memory_hook)
        engine.hook_del(code_hook)
    need(not hook_errors, "execution observer rejected: " + "; ".join(hook_errors))
    pc = engine.reg_read(arm.UC_ARM64_REG_PC)
    final = [engine.reg_read(reg) for reg in regs]
    final_sp = engine.reg_read(arm.UC_ARM64_REG_SP)
    need(trace, "no instructions executed")
    if terminal_error is not None:
        need(terminal_error.errno == ucmod.UC_ERR_EXCEPTION and pc == bias + admitted.abort
             and trace[-1][0] == admitted.abort and trace[-1][1] == BRK_51,
             f"unrecognized native exception at {pc:#x}: {terminal_error}")
        status, result, failure = "stack_abort", None, "stack_abort"
    else:
        need(pc == SENTINEL, "instruction budget exhausted or return PC invalid")
        need(trace[-1][1] == 0xD65F03C0, "return did not execute RET x30")
        need(final[1] in (0, 1), "native status is outside the public ABI")
        status = "overflow" if final[1] else "ok"
        result, failure = final[0], "overflow" if final[1] else None
    observation = {
        "format": FORMAT, "implementation": admitted.implementation,
        "elf_sha256": digest(admitted.elf), "manifest_sha256": digest(canonical(admitted.manifest)),
        "expected_sha256": digest(canonical(admitted.expected)), "expected": admitted.expected,
        "admission_sha256": digest(canonical(admitted.verdict)), "inputs": inputs,
        "engine": {"name": "unicorn", "version": ucmod.__version__, "architecture": "AArch64"},
        "status": status, "result": result, "failure": failure,
        "instruction_trace": trace, "memory_events": memory,
        "initial_registers": initial, "final_registers": final,
        "initial_sp": STACK_TOP, "final_sp": final_sp,
        "initial_nzcv": 0, "final_nzcv": engine.reg_read(arm.UC_ARM64_REG_NZCV),
        "terminal_pc": pc, **_metrics(trace, memory, final_sp, admitted.regions),
    }
    _check_observation(admitted, observation)
    return observation


def _check_observation(admitted, observation):
    need(type(observation) is dict and observation.get("format") == FORMAT, "unknown observation format")
    need(observation.get("implementation") == admitted.implementation, "observation implementation differs")
    for key, actual in (("elf_sha256", digest(admitted.elf)),
                        ("manifest_sha256", digest(canonical(admitted.manifest))),
                        ("expected_sha256", digest(canonical(admitted.expected))),
                        ("admission_sha256", digest(canonical(admitted.verdict)))):
        need(type(observation.get(key)) is str and observation[key] == actual, "observation binding differs: " + key)
    need(canonical(observation.get("expected")) == canonical(admitted.expected), "recorded expected contract differs")
    raw_inputs = observation.get("inputs")
    need(type(raw_inputs) is dict and set(raw_inputs) == {"a", "b", "extent", "bias"}, "invalid recorded inputs")
    inputs = _inputs(**raw_inputs)
    initial, final = observation.get("initial_registers"), observation.get("final_registers")
    for name, registers in (("initial", initial), ("final", final)):
        need(type(registers) is list and len(registers) == 31, name + " register snapshot is incomplete")
        for value in registers:
            integer(value, name + " register")
    need(initial == _initial_registers(inputs), "initial register pattern differs")
    need(all(final[index] == initial[index] for index in PRESERVED), "preserved ABI register changed")
    for name in ("initial_sp", "final_sp"):
        need(integer(observation.get(name), name) == STACK_TOP, "SP was not restored")
    need(integer(observation.get("initial_nzcv"), "initial NZCV", 0, 0xF0000000) == 0, "initial flags differ")
    need(integer(observation.get("final_nzcv"), "final NZCV", 0, 0xF0000000) & 0x0FFFFFFF == 0,
         "invalid final NZCV bits")
    trace, memory = observation.get("instruction_trace"), observation.get("memory_events")
    need(type(trace) is list and 0 < len(trace) <= MAX_STEPS and type(memory) is list,
         "missing, empty or oversized execution trace")
    for row in trace:
        need(type(row) is list and len(row) == 4, "malformed instruction trace row")
        pc = integer(row[0], "instruction RVA", 0, native.MAX_IMAGE)
        word = integer(row[1], "instruction word", 0, 0xFFFFFFFF)
        sp = integer(row[2], "relative SP", -inputs["extent"], 0)
        floor = integer(row[3], "relative x28", -inputs["extent"], 0)
        need(sp % 16 == 0 and floor == -inputs["extent"], "recorded stack/floor invariant failed")
        need(pc % 4 == 0 and struct.unpack("<I", admitted.image.at(pc, 4, 5))[0] == word,
             "trace word differs from actual image")
    need(trace[0][0] == admitted.entry and trace[0][2] == 0, "trace does not start at admitted entry")
    for event in memory:
        need(type(event) is list and len(event) == 6, "malformed memory event")
        index = integer(event[0], "memory instruction index", 0, len(trace) - 1)
        need(integer(event[1], "memory instruction RVA") == trace[index][0], "memory event has wrong instruction")
        need(type(event[2]) is str and event[2] in ("read", "write"), "invalid memory operation")
        offset = integer(event[3], "memory relative address", -inputs["extent"], 0)
        size = integer(event[4], "memory width", 1, 16)
        need(-admitted.frame <= offset and offset + size <= 0,
             "memory event exceeds the admitted allocated frame")
        integer(event[5], "memory value", 0, (1 << (size * 8)) - 1)
    metrics = _metrics(trace, memory, observation["final_sp"], admitted.regions)
    for key, value in metrics.items():
        need(canonical(observation.get(key)) == canonical(value), "derived observation metric differs: " + key)
    status = observation.get("status")
    need(type(status) is str and status in ("ok", "overflow", "stack_abort"), "invalid observed status")
    if inputs["extent"] < admitted.expected["E"]:
        need(status == "stack_abort", "insufficient stack did not take pre-frame abort")
    else:
        need(status != "stack_abort", "sufficient stack unexpectedly aborted")
    if status == "stack_abort":
        need(observation.get("result") is None and observation.get("failure") == "stack_abort",
             "stack abort has ordinary return payload")
        need(not memory and metrics["max_stack_depth"] == 0, "stack abort performed frame/memory work")
        need(final[0] == initial[0] and final[1] == initial[1], "entry abort changed argument values")
        need(integer(observation.get("terminal_pc"), "terminal PC") == inputs["bias"] + admitted.abort
             and trace[-1][0] == admitted.abort and trace[-1][1] == BRK_51, "wrong abort terminal")
    else:
        result = integer(observation.get("result"), "return value")
        need(result == final[0] and final[1] == (1 if status == "overflow" else 0), "returned ABI result differs")
        need(observation.get("failure") == ("overflow" if status == "overflow" else None), "failure identity differs")
        need(status != "overflow" or result == 0, "overflow must return zero")
        need(integer(observation.get("terminal_pc"), "terminal PC") == SENTINEL
             and trace[-1][1] == 0xD65F03C0, "wrong return terminal")
        need(metrics["max_stack_depth"] == admitted.frame, "actual stack depth differs from admitted frame policy")
    if admitted.implementation == "reference":
        need(not memory, "frameless reference performed a data access")


def execute_veyra(elf, manifest, expected, a, b, extent, bias):
    return _run_admitted(_admit(elf, manifest, expected, "veyra"), _inputs(a, b, extent, bias))


def execute_reference(elf, manifest, expected, a, b, extent, bias):
    return _run_admitted(_admit(elf, manifest, expected, "reference"), _inputs(a, b, extent, bias))


def validate_observation(elf, manifest, expected, observation):
    """Fresh admission, structural derivation and full deterministic replay.

    Implementation authority comes from the independently supplied expected
    schema, never an observation's implementation tag or cached verdict. The
    replay is a validation execution, not another benchmark observation.
    """
    need(type(expected) is dict, "caller expected contract must be an object")
    implementation = "veyra" if set(expected) == V_KEYS else "reference"
    admitted = _admit(elf, manifest, expected, implementation)
    observation = snapshot(observation)
    _check_observation(admitted, observation)
    replay = _run_admitted(admitted, _inputs(**observation["inputs"]))
    need(canonical(observation) == canonical(replay), "retained execution differs from fresh deterministic replay")
    return {"accepted": True, "replayed": True, "implementation": implementation,
            "instruction_count": replay["instruction_count"], "trace_sha256": replay["trace_sha256"],
            "memory_sha256": replay["memory_sha256"]}
