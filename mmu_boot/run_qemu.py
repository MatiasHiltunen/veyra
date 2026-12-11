"""Execute an admitted R6 image and inspect actual translated CPU behavior.

This test driver reuses the fixed R5 launch/trace primitives. It independently
steps decoded imported instructions against consecutive observed register
records and an initialized-byte shadow. Labels identify checked boundaries;
they never create memory writes, initialized bytes or retirement effects.
"""
from __future__ import annotations

import copy
from dataclasses import asdict
import os
from pathlib import Path

from boot.run_qemu import (
    BootExecutionError, TRACE_LIMIT, VERSION_RE, _command, _dtb_check,
    _json_bytes, _parse_trace, _require, _run, _sha, _snapshot,
)
from spike.checker import decode_bytes

from .admission import _require_expected, verify_for_interface


ENTRY, RO, ARENA = 0x40200000, 0x40201000, 0x40202000
IMPORT, IMPORT_SIZE, IMPORT_ENTRY = 0x40200400, 680, 0x40200618
FLOOR, STACK_TOP = 0x40300200, 0x40304000
U64 = (1 << 64) - 1
REGISTERS = tuple(f"X{i:02}" for i in range(31))
CONTROLS = dict(sctlr=0x30d80819, mair=0x44, tcr=0x80a03020,
                ttbr0=0x40203000, ttbr1=0)
MESSAGES = ("VEYRA-R6 RETURN\n", "VEYRA-R6 PLATFORM\n", "VEYRA-R6 EXCEPTION\n")
FAULTS = {
    "text_write": (0x9600004f, ENTRY, ENTRY + 57 * 4),
    "ro_write": (0x9600004f, RO, ENTRY + 57 * 4),
    "table_write": (0x9600004f, 0x40203000, ENTRY + 57 * 4),
    "data_exec": (0x8600000f, ARENA + 0xf00, ARENA + 0xf00),
    "ro_exec": (0x8600000f, RO + 0xf00, RO + 0xf00),
    "unmapped_read": (0x96000007, STACK_TOP, ENTRY + 57 * 4),
}


def _pc(index):
    return ENTRY + index * 4


def _read(record, index, sp=False):
    return record["SP"] if index == 31 and sp else 0 if index == 31 else record[f"X{index:02}"]


def _put(record, index, value, sp=False):
    if index != 31:
        record[f"X{index:02}"] = value & U64
    elif sp:
        record["SP"] = value & U64


def _condition(condition, pstate):
    n, z, c, v = (bool(pstate & (1 << bit)) for bit in (31, 30, 29, 28))
    return (z, not z, c, not c, n, not n, v, not v,
            c and not z, not c or z, n == v, n != v,
            not z and n == v, z or n != v, True, True)[condition]


def _arithmetic(record, a, b, subtract, flags):
    raw = a - b if subtract else a + b
    value = raw & U64
    if flags:
        n, z = bool(value >> 63), value == 0
        c = a >= b if subtract else raw > U64
        v = bool(((a ^ b) & (a ^ value) if subtract else
                  ~(a ^ b) & (a ^ value)) & (1 << 63))
        record["PSTATE"] = ((record["PSTATE"] & 0x0fffffff)
                            | int(n) << 31 | int(z) << 30 | int(c) << 29 | int(v) << 28)
    return value


def _continuation(record, return_pc):
    return {"pc": return_pc, "sp": record["SP"],
            "preserved": {name: record[name] for name in REGISTERS[19:30]}}


class _Memory:
    """Initialized loaded RAM plus bytes written by completed native stores."""

    def __init__(self, elf, extent, initial_sp):
        self.extent, self.initial_sp = extent, initial_sp
        self.bytes = {}
        for offset, address, length in ((4096, ENTRY, 4096), (8192, RO, 4096),
                                        (12288, ARENA, 4096), (16384, 0x40203000, 12288)):
            self.bytes.update((address + i, value) for i, value in enumerate(elf[offset:offset+length]))
        self.initial_arena = self.arena_bytes()
        self.events = []

    def _region(self, address, width):
        _require(type(address) is int and 0 <= address <= U64 - width + 1,
                 "imported memory address wraps")
        if ARENA <= address and address + width <= ARENA + self.extent:
            return "arena"
        if FLOOR <= address and address + width <= self.initial_sp:
            _require(address % width == 0, "unaligned imported stack access")
            return "stack"
        raise BootExecutionError(f"imported access outside admitted arena/stack at {address:#x}")

    def read(self, address, width, ins):
        region = self._region(address, width)
        _require(all(address + i in self.bytes for i in range(width)),
                 f"actual imported load reads an uninitialized byte at {address:#x}")
        value = int.from_bytes(bytes(self.bytes[address+i] for i in range(width)), "little")
        self.events.append(dict(pc=ins.pc, op=ins.op, address=address, width=width,
                                kind="load", value=value, region=region, completed=True))
        return value

    def write(self, address, width, value, ins):
        region = self._region(address, width)
        raw = (value & ((1 << (width * 8)) - 1)).to_bytes(width, "little")
        self.bytes.update((address+i, byte) for i, byte in enumerate(raw))
        self.events.append(dict(pc=ins.pc, op=ins.op, address=address, width=width,
                                kind="store", value=int.from_bytes(raw, "little"),
                                region=region, completed=True))

    def arena_bytes(self):
        return bytes(self.bytes[ARENA+i] for i in range(self.extent))

    def word(self, address):
        # Observer inspection only: this is not a guest load event.
        return int.from_bytes(bytes(self.bytes[address+i] for i in range(8)), "little")


def _step_import(ins, current, following, memory, calls, status, outer_abort):
    """Check one executed instruction, updating memory only on normal completion."""
    predicted = dict(current)
    next_pc = ins.pc + 4
    if ins.op == "brk":
        _require(status == "stack_abort" and ins.pc == outer_abort and ins.imm == 0x51,
                 "unexpected imported BRK, including an inner stack failure")
        _require(following["PC"] == _pc(640), "outer stack failure missed its synchronous vector")
        _require(all(current[name] == following[name] for name in REGISTERS + ("SP",)),
                 "stackless outer exception changed general state before vector entry")
        return
    if ins.op in ("stp", "ldp", "stur", "ldur", "str", "ldr", "ldrsw"):
        # Do not apply a store or load effect if the next observed PC is a fault
        # vector instead of ordinary completion. Admitted imports must not fault.
        _require(following["PC"] == next_pc, "imported memory instruction did not complete normally")
    if ins.op == "movz":
        _put(predicted, ins.rd, ins.imm << ins.shift)
    elif ins.op == "movk":
        _put(predicted, ins.rd, (_read(current, ins.rd) & ~(65535 << ins.shift)) | ins.imm << ins.shift)
    elif ins.op == "mov_reg":
        _put(predicted, ins.rd, _read(current, ins.rm))
    elif ins.op in ("add_imm", "sub_imm", "add_reg", "sub_reg", "add_ext", "sub_ext"):
        use_sp = ins.op.endswith(("_imm", "_ext"))
        a = _read(current, ins.rn, use_sp)
        b = ins.imm if ins.op.endswith("_imm") else (_read(current, ins.rm) << ins.shift) & U64
        value = _arithmetic(predicted, a, b, ins.op.startswith("sub"), ins.flags)
        _put(predicted, ins.rd, value, use_sp and not ins.flags)
    elif ins.op in ("stp", "ldp"):
        base = _read(current, ins.rn, True)
        address = base if ins.mode == "post" else base + ins.imm
        if ins.op == "stp":
            memory.write(address, 8, _read(current, ins.rd), ins)
            memory.write(address+8, 8, _read(current, ins.rt2), ins)
        else:
            _put(predicted, ins.rd, memory.read(address, 8, ins))
            _put(predicted, ins.rt2, memory.read(address+8, 8, ins))
        if ins.mode in ("pre", "post"):
            _put(predicted, ins.rn, base+ins.imm, True)
    elif ins.op in ("stur", "ldur", "str", "ldr", "ldrsw"):
        address = _read(current, ins.rn, True) + ins.imm
        if ins.op in ("stur", "str"):
            memory.write(address, 8, _read(current, ins.rd), ins)
        else:
            width = 4 if ins.op == "ldrsw" else 8
            value = memory.read(address, width, ins)
            if ins.op == "ldrsw" and value & (1 << 31):
                value -= 1 << 32
            _put(predicted, ins.rd, value)
    elif ins.op == "b_cond":
        if _condition(ins.cond, current["PSTATE"]):
            next_pc = ins.target
    elif ins.op in ("cbz", "cbnz"):
        if (_read(current, ins.rd) == 0) == (ins.op == "cbz"):
            next_pc = ins.target
    elif ins.op == "b":
        next_pc = ins.target
    elif ins.op == "bl":
        calls.append(_continuation(current, ins.pc+4))
        predicted["X30"], next_pc = ins.pc+4, ins.target
    elif ins.op == "ret":
        _require(calls, "imported return has no observed caller continuation")
        saved = calls.pop()
        next_pc = _read(current, ins.rn)
        _require(next_pc == saved["pc"] and current["SP"] == saved["sp"]
                 and all(current[name] == value for name, value in saved["preserved"].items()),
                 "actual imported return violated its saved continuation/context")
    elif ins.op != "nop":
        raise BootExecutionError(f"unmodeled imported instruction {ins.op}")
    _require(following["PC"] == next_pc, f"actual branch/return successor differs at {ins.pc:#x}")
    for name in REGISTERS + ("SP", "PSTATE"):
        _require(following[name] == predicted[name],
                 f"actual {name} differs from decoded {ins.op} effect at {ins.pc:#x}")


def _outcome(expected):
    if expected.probe != "none":
        return "fault", 2
    if expected.stack_extent < 48 + expected.owner_B:
        return "stack_abort", 2
    return "return", 0


def _retired(memory, expected, released):
    _require(memory.word(ARENA) == 0 and memory.word(ARENA+8) == 1,
             "actual return has not retired the array provider exactly once")
    for i in range(expected.N):
        _require(memory.word(ARENA+16+16*i) == 0, "actual return retains a Full slot")
    count = 0
    for j in range(expected.N):
        header = ARENA + 16 + 16*expected.N + j*(16+expected.K)
        was_full = bool(expected.mask & (1 << (expected.N-1-j)))
        _require(memory.word(header) == 0 and memory.word(header+8) == int(was_full),
                 "actual provider retirement disagrees with initial unique ownership")
        count += int(was_full)
    _require(released == count, "actual returned retirement count differs from observed provider state")


def _inspect_trace(records, expected, verdict, elf, status):
    initial_sp = FLOOR + expected.stack_extent
    prefix_end = 58 if status == "fault" else 74
    _require(len(records) > prefix_end, "truncated MMU bootstrap trace")
    _require([r["PC"] for r in records[:prefix_end]] == [_pc(i) for i in range(prefix_end)],
             "actual bootstrap path differs from the admitted cold transition")
    for record in records:
        _require(record["mode"] == "EL1h" and record["PSTATE"] & 15 == 5
                 and record["PSTATE"] & 0x3c0 == 0x3c0,
                 "execution left masked AArch64 EL1h")
    before_sp = records[0]["SP"]
    _require(all(r["SP"] == before_sp for r in records[:19]),
             "SP changed before register-only installation")
    _require(all(r["SP"] == initial_sp for r in records[19:prefix_end]),
             "bootstrap changed SP after its installation")
    _require(all(r["X28"] == FLOOR for r in records[21:]),
             "reserved x28 floor changed after establishment")
    _require(all(FLOOR <= r["SP"] <= initial_sp and r["SP"] % 16 == 0 for r in records[19:]),
             "actual stack left its admitted aligned usable extent")
    _require(records[2]["X09"] == 4 and records[6]["X09"] == 0x00c50838,
             "CurrentEL/SCTLR readback disagrees with cold-entry contract")
    controls = {name: records[55][f"X{register:02}"] for name, register in
                (("sctlr",19),("mair",20),("tcr",21),("ttbr0",22),("ttbr1",23))}
    _require(controls == CONTROLS, "actual post-enable control readbacks differ from admitted controls")

    extent = 16 + 16*expected.N + expected.N*(16+expected.K)
    _require(verdict["arena"]["extent"] == extent, "verifier/runtime arena extent disagreement")
    memory = _Memory(elf, extent, initial_sp)
    imported = {i.pc:i for i in decode_bytes(elf[4096+0x400:4096+0x400+IMPORT_SIZE], IMPORT)}
    outer_abort = verdict["import"]["labels"]["stack_abort"]
    inner_abort = verdict["import"]["owner_labels"]["stack_abort"]
    imported_records, frame_stores, calls = [], 0, []
    after_call, imported_entry = None, None
    cursor = prefix_end
    if status != "fault":
        call = records[73]
        _require((call["X00"], call["X01"], call["X02"], call["X03"])
                 == (ARENA,expected.index,expected.offset,expected.delta),
                 "actual BL did not carry the admitted arena and arguments")
        _require(call["X29"] == 0 and call["SP"] == initial_sp, "invalid outer call frame context")
        calls.append(_continuation(call, _pc(74)))
        imported_entry = records[cursor]
        _require(imported_entry["PC"] == IMPORT_ENTRY and imported_entry["X30"] == _pc(74),
                 "outer BL did not enter the imported caller with its actual return PC")
        _require(all(imported_entry[name] == call[name] for name in REGISTERS[:30] + ("SP", "PSTATE")),
                 "outer BL unexpectedly changed argument/preserved state")
        while cursor < len(records) and IMPORT <= records[cursor]["PC"] < IMPORT + IMPORT_SIZE:
            _require(cursor+1 < len(records), "truncated imported execution")
            current, following = records[cursor], records[cursor+1]
            _require(current["PC"] in imported, "unaligned imported PC")
            _require(current["PC"] != inner_abort, "inner owner stack abort reached despite retained credit")
            ins = imported[current["PC"]]
            _step_import(ins, current, following, memory, calls, status, outer_abort)
            imported_records.append(current)
            if ins.op == "stp" and (ins.rd,ins.rt2,ins.rn,ins.imm,ins.mode) == (29,30,31,-16,"pre"):
                frame_stores += 1
            cursor += 1
        _require(sum(r["PC"] == IMPORT_ENTRY for r in imported_records) == 1,
                 "imported caller entered an unexpected number of times")

    if status == "return":
        _require([r["PC"] for r in records[cursor:]] == [_pc(i) for i in range(74,90)],
                 "actual ordinary return/report path differs from the admitted path")
        _require(not calls, "ordinary report reached with an unreturned imported call")
        after_call = records[cursor]
        result, failure, released = (after_call[name] for name in ("X00","X01","X02"))
        _require(failure in range(5) and (failure == 0 or result == 0), "invalid imported result/status ABI")
        _require(after_call["SP"] == initial_sp and after_call["X28"] == FLOOR
                 and after_call["X29"] == 0 and after_call["X30"] == _pc(74),
                 "actual outer return failed to restore SP/x28/FP/LR")
        _retired(memory, expected, released)
        _require(all(r["SP"] == initial_sp for r in records[cursor:]), "report changed restored SP")
        write, leave = records[-5], records[-1]
        _require((write["X20"],write["X21"],write["X22"],write["X23"],
                  write["X24"],write["X25"],write["X26"])
                 == (result,failure,released,initial_sp,FLOOR,0,_pc(74)),
                 "diagnostic copies differ from actual returned values/context")
        esr = elr = far = None
        raw_far = None
        report_code = 0
    else:
        _require([r["PC"] for r in records[cursor:]] == [_pc(640)] + [_pc(i) for i in range(100,112)],
                 "terminal fault missed the exact synchronous vector/report path")
        _require(all(r["SP"] == initial_sp for r in records[cursor:]), "terminal handler accessed or changed stack")
        saved = records[cursor+5]  # report_exception after ESR/ELR/FAR/SP copies
        esr, elr, raw_far = saved["X24"], saved["X25"], saved["X26"]
        _require(saved["X27"] == initial_sp, "terminal handler saved an inconsistent SP")
        if status == "stack_abort":
            _require(len(calls) == 1 and not memory.events and frame_stores == 0,
                     "outer stack abort occurred after an imported memory effect")
            _require(esr == 0xf2000051 and elr == outer_abort,
                     "outer stack abort syndrome/return PC differs from its BRK")
            far = None  # FAR is not an authoritative BRK operand.
        else:
            _require(not imported_records and not memory.events and not calls,
                     "protection probe executed the ownership import")
            wanted_esr, wanted_far, wanted_elr = FAULTS[expected.probe]
            _require((esr,raw_far,elr) == (wanted_esr,wanted_far,wanted_elr),
                     "protection fault ESR/FAR/ELR differs from the exact admitted probe")
            far = raw_far
        result = failure = None
        released = 0
        _require(memory.arena_bytes() == memory.initial_arena, "terminal pre-import/guard path changed arena")
        write, leave, report_code = records[-5], records[-1], 2

    report_index = 82 if report_code == 0 else 104
    _require(write["PC"] == _pc(report_index+3) and write["X00"] == 4
             and write["X01"] == RO+32*report_code,
             "actual semihost write does not name its admitted initialized message")
    _require(leave["PC"] == _pc(report_index+7) and leave["X00"] == 0x18
             and leave["X01"] == RO+128+16*report_code,
             "actual semihost exit does not name its admitted initialized block")
    trace = dict(record_count=len(records), pcs=[r["PC"] for r in records],
                 path_verified=True, context_verified=True, memory_verified=True,
                 controls=controls, initial_sp=initial_sp, floor=FLOOR,
                 minimum_sp=min(r["SP"] for r in records[19:]),
                 before_enable=_snapshot(records[48]), after_enable=_snapshot(records[55]),
                 imported_entry=_snapshot(imported_entry), after_call=_snapshot(after_call),
                 imported_entries=int(imported_entry is not None), imported_returns=int(after_call is not None),
                 imported_instruction_count=len(imported_records), imported_memory_events=memory.events,
                 frame_store_executions=frame_stores,
                 unaligned_arena_loads=sum(e["kind"] == "load" and e["region"] == "arena"
                                          and e["address"] % e["width"] != 0 for e in memory.events),
                 vector_entries=[] if status == "return" else [_pc(640)],
                 initial_arena_sha256=_sha(memory.initial_arena), final_arena_sha256=_sha(memory.arena_bytes()),
                 semihost_write0=_snapshot(write), semihost_exit=_snapshot(leave), raw_far=raw_far)
    return dict(status=status, result=result, failure=failure, released=released,
                data=memory.arena_bytes().hex(), initial_sp=initial_sp, probe=expected.probe,
                esr=esr, elr=elr, far=far, trace=trace)


def execute(elf, manifest, *, expected_interface, qemu, output_dir, timeout=10):
    """Verify exact image/pin before creating outputs or invoking the trusted VM."""
    expected = _require_expected(expected_interface)
    elf, manifest = bytes(elf), copy.deepcopy(manifest)
    verdict = verify_for_interface(elf, manifest, expected)
    _require(verdict.get("accepted") is True,
             "MMU boot image admission rejected: " + "; ".join(verdict.get("reasons", [])))
    _require(type(timeout) in (int,float) and 0 < timeout <= 60, "timeout must be in (0,60]")
    manifest_bytes = _json_bytes(manifest)
    executable = Path(qemu).expanduser().resolve(strict=True)
    _require(executable.is_file() and os.access(executable, os.X_OK), "QEMU must be executable")
    directory = Path(output_dir).expanduser().resolve()
    _require(not any(c in str(directory) for c in (",","\n","\r","\x00")),
             "output path contains QEMU option separators or control characters")
    _require(not directory.exists() or directory.is_dir() and not any(directory.iterdir()),
             "output directory must be new or empty")
    directory.mkdir(parents=True, exist_ok=True)
    image, trace_path = directory/"boot.elf", directory/"cpu.trace"
    image.write_bytes(elf)
    (directory/"boot.manifest.json").write_bytes(manifest_bytes)
    (directory/"admission.json").write_bytes(_json_bytes(verdict))
    runtime = dict(path=str(executable),sha256=_sha(executable.read_bytes()))
    command = _command(executable,image,trace=trace_path)
    evidence = dict(format="veyra-r6-mmu-execution-1",passed=False,command=command,runtime=runtime,
                    image_sha256=_sha(elf),manifest_sha256=_sha(manifest_bytes),
                    expected_interface=asdict(expected),output_dir=str(directory))
    try:
        version = _run([str(executable),"--version"],directory,"version",timeout)
        _require(version.returncode == 0 and version.stdout.splitlines()
                 and VERSION_RE.fullmatch(version.stdout.splitlines()[0]) is not None,
                 "runtime is not pinned QEMU9.2.0")
        runtime["version"] = version.stdout.strip()
        evidence["dtb"] = _dtb_check(executable,image,directory,timeout)
        process = _run(command,directory,"boot",timeout)
        evidence.update(exit_code=process.returncode,stdout=process.stdout,stderr=process.stderr)
        status,code = _outcome(expected)
        _require(process.returncode == code, f"QEMU exit differs from expected {status} exit{code}")
        _require(process.stdout+process.stderr == MESSAGES[code], "missing, duplicate or wrong completion output")
        _require(trace_path.is_file() and 0 < trace_path.stat().st_size <= TRACE_LIMIT,
                 "missing or oversized CPU trace")
        trace_bytes = trace_path.read_bytes()
        records = _parse_trace(trace_bytes.decode("utf-8"))
        observed = _inspect_trace(records,expected,verdict,elf,status)
        observed["trace"].update(path=str(trace_path),trace_sha256=_sha(trace_bytes))
        evidence.update(passed=True,**observed)
    except Exception as exc:
        evidence.update(passed=False,error=f"{type(exc).__name__}: {exc}")
        (directory/"execution.json").write_bytes(_json_bytes(evidence))
        raise
    (directory/"execution.json").write_bytes(_json_bytes(evidence))
    return evidence
