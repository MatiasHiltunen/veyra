"""One-forward-line-traversal scalar A64/ELF experiment; Python standard library only.

See FORMAT.md for the admitted language and internal ABI.  This is deliberately
not a full VEYRA compiler, native safety proof, or Linux-startable executable.
No assembler, linker, subprocess, optimizer IR, or source-body replay is used.
The proof/debug stream is output evidence and is not read back by the emitter.

Instruction reference: Arm DDI0602 A-profile A64 ISA (2025-06), Base Instructions:
https://support.arm.com/documentation/ddi0602/2025-06/Base-Instructions
"""

from __future__ import annotations

from dataclasses import dataclass
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct
from typing import Any


FORMAT = "veyra-scalar-spike-2"
LEGACY_FORMAT = "veyra-scalar-spike-1"
COMPACT_FIXUP_FORMAT = "veyra-scalar-fixups-2"
# Serialization tags only.  The native checker owns an independent schema and
# re-derives obligations from final bytes; it does not import these constants.
_FIXUP_KIND_IDS = {
    "frame_F_lo16": 0, "frame_F_hi16": 1,
    "headroom_E_lo16": 2, "headroom_E_hi16": 3,
    "branch_cond19": 4, "branch26": 5, "call26": 6,
    "adrp21": 7, "add_lo12": 8, "rel32": 9,
}
TEXT_RVA = 4096
TABLE_RVA = 176
PAGE = 4096
MAX_FRAME = 1 << 20
MAX_TEXT = 64 << 20
MAX_FUNCTION = 512 << 10
MAX_CEILING = 16 << 20
U64_MAX = (1 << 64) - 1
BANKS = {"bank0": tuple(range(9, 15)), "bank4": tuple(range(19, 23)),
         "bank8": tuple(range(19, 27))}
BANK_BYTES = {"bank0": 0, "bank4": 32, "bank8": 64}
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z", re.ASCII)
UINT = re.compile(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z", re.ASCII)


class CompileError(ValueError):
    """Rejected source or out-of-range fixed-width native output."""


@dataclass(frozen=True)
class Artifact:
    elf: bytes
    manifest: dict[str, Any]
    stats: dict[str, Any]


def _align16(value: int) -> int:
    return (value + 15) & ~15


def _compact_fixups(fixups: list[dict[str, Any]]) -> dict[str, Any]:
    """Pack resolved metadata, without reading source or changing native bytes.

    The versioned kind fixes mask, domain and section; site_rva determines the
    section offset.  Every variable obligation remains explicit in each row.
    Internal patch records stay unchanged until emission/finalization finishes.
    """
    symbols = sorted({f["target"] for f in fixups}
                     | {f["pair"] for f in fixups if f["pair"] is not None})
    ids = {symbol: index for index, symbol in enumerate(symbols)}
    records = [
        [f["site_rva"], _FIXUP_KIND_IDS[f["kind"]], ids[f["target"]],
         f["target_rva"], None if f["pair"] is None else ids[f["pair"]], f["value"]]
        for f in sorted(fixups, key=lambda record: record["site_rva"])
    ]
    return {"format": COMPACT_FIXUP_FORMAT, "symbols": symbols, "records": records}


def _movwide(reg: int, value: int, half: int = 0, keep: bool = False) -> int:
    if not 0 <= value <= 65535 or not 0 <= half <= 3:
        raise CompileError("invalid move-wide operand")
    return (0xF2800000 if keep else 0xD2800000) | (half << 21) | (value << 5) | reg


def _movreg(dest: int, source: int) -> int:
    return 0xAA0003E0 | (source << 16) | dest


def _arith_imm(dest: int, source: int, value: int, *, sub: bool = False,
               flags: bool = False) -> int:
    if not 0 <= value <= 4095:
        raise CompileError("arithmetic immediate exceeds imm12")
    return 0x91000000 | (int(sub) << 30) | (int(flags) << 29) | (value << 10) | (source << 5) | dest


def _arith_reg(dest: int, left: int, right: int, *, sub: bool = False,
               flags: bool = False) -> int:
    return 0x8B000000 | (int(sub) << 30) | (int(flags) << 29) | (right << 16) | (left << 5) | dest


def _unscaled(reg: int, base: int, displacement: int, *, load: bool) -> int:
    if not -256 <= displacement <= 255:
        raise CompileError("unscaled stack displacement exceeds signed imm9")
    return (0xF8400000 if load else 0xF8000000) | ((displacement & 511) << 12) | (base << 5) | reg


class _Source:
    """Only a current line is tokenized; no seek, peek, rewind, or body buffer."""

    def __init__(self, source: str, stats: dict[str, Any]):
        if not isinstance(source, str):
            raise TypeError("source must be str")
        self.stream = io.StringIO(source)
        self.stats = stats
        self.digest = hashlib.sha256()

    def __iter__(self):
        for line_no, raw in enumerate(self.stream, 1):
            self.stats["source_lines"] += 1
            self.stats["source_line_visits"][str(line_no)] = 1
            encoded = raw.encode("utf-8")
            self.digest.update(encoded)
            self.stats["source_utf8_bytes"] += len(encoded)
            if len(raw) > 16384:
                raise CompileError(f"line {line_no}: source line exceeds 16384-character budget")
            tokens = raw.partition("#")[0].split()
            if not tokens:
                continue
            self.stats["statements"] += 1
            self.stats["tokens_consumed"] += len(tokens)
            self.stats["max_transient_source_tokens"] = max(
                self.stats["max_transient_source_tokens"], len(tokens))
            yield line_no, tokens
        self.stats["source_sha256"] = self.digest.hexdigest()


class _Emitter:
    def __init__(self):
        self.text = bytearray()
        self.ro = bytearray(TABLE_RVA)
        self.declarations: dict[str, dict[str, Any]] = {}
        self.declaration_order: list[str] = []
        self.functions: list[dict[str, Any]] = []
        self.tables: dict[str, dict[str, Any]] = {}
        self.fixups: list[dict[str, Any]] = []
        self.labels: dict[str, int] = {}
        self.patched_masks: dict[tuple[str, int], int] = {}
        self.current: dict[str, Any] | None = None
        self.line = 0
        self.bodies_started = False
        self.stats = {
            "source_lines": 0, "source_line_visits": {}, "source_utf8_bytes": 0,
            "statements": 0, "tokens_consumed": 0, "max_transient_source_tokens": 0,
            "source_body_traversals": 1, "source_seek_calls": 0,
            "source_body_replays": 0, "retained_body_ast_nodes": 0,
            "optimizer_passes": 0, "external_subprocess_invocations": 0,
            "emission_window_operations": 1, "native_instructions_committed": 0,
            "native_bytes_committed": 0, "patch_writes": 0,
            "max_live_carries": 0, "max_local_cells": 0,
            "finalizer_source_reads": 0, "proof_debug_records": 0,
        }

    def fail(self, message: str):
        raise CompileError(f"line {self.line}: {message}")

    def name(self, value: str) -> str:
        if not IDENT.fullmatch(value):
            self.fail(f"invalid identifier {value!r}")
        return value

    def number(self, value: str, maximum: int = U64_MAX) -> int:
        if not UINT.fullmatch(value):
            self.fail(f"expected unsigned integer, got {value!r}")
        try:
            result = int(value, 16 if value.lower().startswith("0x") else 10)
        except ValueError:
            self.fail("integer literal exceeds parser budget")
        if result > maximum:
            self.fail(f"integer {value} exceeds admitted maximum {maximum}")
        return result

    @property
    def pc(self) -> int:
        return TEXT_RVA + len(self.text)

    def emit(self, word: int) -> int:
        if len(self.text) + 4 > MAX_TEXT:
            self.fail("text exceeds 64 MiB compact-profile cap")
        pc = self.pc
        self.text.extend(struct.pack("<I", word))
        self.stats["native_instructions_committed"] += 1
        self.stats["native_bytes_committed"] += 4
        return pc

    def fix(self, kind: str, pc: int, target: str, *, mask: int,
            signed: bool, scale: int, minimum: int, maximum: int,
            pair: str | None = None, section: str = "text") -> dict[str, Any]:
        offset = pc - (TEXT_RVA if section == "text" else 0)
        key = (section, offset)
        previous = self.patched_masks.get(key, 0)
        if previous & mask:
            self.fail("overlapping or incompatible fixed-width patch fields")
        self.patched_masks[key] = previous | mask
        record = {
            "kind": kind, "section": section, "offset": offset,
            "site_rva": pc, "target": target, "target_rva": None,
            "mask": mask, "signed": signed, "scale": scale,
            "min": minimum, "max": maximum, "pair": pair, "value": None,
        }
        self.fixups.append(record)
        return record

    def branch(self, target: str, condition: int | None = None, call: bool = False):
        if condition is not None:
            pc = self.emit(0x54000000 | condition)
            self.fix("branch_cond19", pc, target, mask=0x00FFFFE0,
                     signed=True, scale=4, minimum=-(1 << 20), maximum=(1 << 20) - 4)
        else:
            pc = self.emit(0x94000000 if call else 0x14000000)
            self.fix("call26" if call else "branch26", pc, target,
                     mask=0x03FFFFFF, signed=True, scale=4,
                     minimum=-(1 << 27), maximum=(1 << 27) - 4)
        return pc

    def size_pair(self, role: str):
        assert self.current is not None
        name = self.current["name"]
        for half in range(2):
            pc = self.emit(_movwide(15, 0, half, half != 0))
            kind = ("frame_F_" if role == "F" else "headroom_E_") + ("lo16" if half == 0 else "hi16")
            self.fix(kind, pc, f"{name}:{role}", mask=0x001FFFE0,
                     signed=False, scale=1, minimum=0, maximum=65535,
                     pair=f"{name}:{role}")

    def label(self, suffix: str) -> str:
        assert self.current is not None
        return self.current["name"] + ":" + suffix

    def open_function(self, name: str):
        if self.current is not None:
            self.fail("nested function body")
        if name not in self.declarations:
            self.fail("function body has no prior declaration")
        order = self.declaration_order
        if len(self.functions) >= len(order) or order[len(self.functions)] != name:
            self.fail("function bodies must occur once, in declaration order")
        declaration = self.declarations[name]
        self.current = {
            **declaration, "start": self.pc, "end": None, "body_start": None,
            "overflow": None, "epilogue": None, "stack_abort": None,
            "F": None, "E": None, "locals": [], "carries": {}, "calls": [],
            "operations": [], "_local_bytes": 0, "_local_map": {},
            "_initialized": set(), "_returned": False, "_arguments_live": True,
            "_fixup_start": len(self.fixups),
        }
        self.labels["function:" + name] = self.pc
        leaf16 = declaration.get("entry_recipe") == "leaf16-v1"
        if leaf16:
            # The declaration fixes F=16 and prohibits locals/calls. E is
            # therefore known before consuming any body operation. These are
            # committed constants, not unresolved frame fields or a late
            # rewrite of the ordinary prologue.
            headroom = 16 + declaration["K"]
            self.emit(_movwide(15, headroom & 65535))
            if headroom >> 16:
                self.emit(_movwide(15, headroom >> 16, 1, True))
        else:
            self.size_pair("E")
        self.emit(_arith_imm(16, 31, 0))
        self.emit(_arith_reg(16, 16, 28, sub=True, flags=True))
        self.branch(self.label("stack_abort"), condition=3)  # CC/LO: SP < x28
        self.emit(_arith_reg(31, 16, 15, sub=True, flags=True))
        self.branch(self.label("stack_abort"), condition=3)
        if not leaf16:
            self.size_pair("F")
            self.emit(_arith_imm(15, 15, 16, sub=True))
        self.emit(0xA9BF7BFD)  # STP x29,x30,[SP,#-16]!
        self.emit(_arith_imm(29, 31, 0))
        if not leaf16:
            self.emit(_arith_reg(16, 29, 15, sub=True))
            self.emit(_arith_imm(31, 16, 0))
        if declaration["bank"] != "bank0":
            for index, reg in enumerate(BANKS[declaration["bank"]], 1):
                self.emit(_unscaled(reg, 29, -8 * index, load=False))
        self.current["body_start"] = self.pc
        self.bodies_started = True

    def close_function(self):
        f = self.current
        if f is None:
            self.fail("end outside a function")
        if not f["_returned"]:
            self.fail("function requires a terminal return")
        f["overflow"] = self.pc
        self.labels[self.label("overflow")] = self.pc
        self.emit(_movwide(0, 0))
        self.emit(_movwide(1, 1))
        self.branch(self.label("epilogue"))
        f["epilogue"] = self.pc
        self.labels[self.label("epilogue")] = self.pc
        if f["bank"] != "bank0":
            for index, reg in enumerate(BANKS[f["bank"]], 1):
                self.emit(_unscaled(reg, 29, -8 * index, load=True))
        self.emit(_arith_imm(31, 29, 0))
        self.emit(0xA8C17BFD)  # LDP x29,x30,[SP],#16
        self.emit(0xD65F03C0)  # RET x30
        f["stack_abort"] = self.pc
        self.labels[self.label("stack_abort")] = self.pc
        self.emit(0xD4200000 | (0x51 << 5))
        f["end"] = self.pc
        if f["end"] - f["start"] > MAX_FUNCTION:
            self.fail("function exceeds 512 KiB compact-profile cap")
        f["F"] = _align16(16 + BANK_BYTES[f["bank"]] + f["_local_bytes"])
        f["E"] = f["F"] + f["K"]
        if f["F"] > MAX_FRAME or f["E"] > 2 * MAX_FRAME:
            self.fail("frame or headroom exceeds compact-profile cap")
        if f["E"] > f["B"]:
            self.fail("declared ceiling does not cover F+K")
        for call in f["calls"]:
            target_bound = (self.declarations[call["target"]]["B"]
                            if call["kind"] == "direct" else self.tables[call["table"]]["B"])
            if f["F"] + target_bound > f["B"]:
                self.fail("declared ceiling does not cover F + actual callee/table ceiling")
        # Closure patches only typed fixed fields, never rereads source/debug ops.
        for index in range(f["_fixup_start"], len(self.fixups)):
            fixup = self.fixups[index]
            if fixup["value"] is not None:
                continue
            target = fixup["target"]
            if target == f["name"] + ":F" or target == f["name"] + ":E":
                size = f[target[-1]]
                value = (size >> (16 if fixup["kind"].endswith("hi16") else 0)) & 65535
                self.patch(fixup, value)
            elif target.startswith(f["name"] + ":") and target in self.labels:
                self.patch(fixup, self.labels[target] - fixup["site_rva"], self.labels[target])
        self.functions.append({k: v for k, v in f.items() if not k.startswith("_")})
        self.current = None

    def carry(self, name: str) -> int:
        assert self.current is not None
        try:
            return self.current["carries"][name]
        except KeyError:
            self.fail(f"unknown carry {name!r}")

    def local(self, name: str, source_offset: str) -> tuple[dict[str, Any], int]:
        assert self.current is not None
        try:
            local = self.current["_local_map"][name]
        except KeyError:
            self.fail(f"unknown local {name!r}")
        offset = self.number(source_offset, MAX_FRAME)
        if offset % 8 or offset + 8 > local["size"]:
            self.fail("local cell must be 8-byte aligned and wholly within its allocation")
        return local, offset

    def memory(self, reg: int, displacement: int, *, load: bool):
        if displacement <= 256:
            self.emit(_unscaled(reg, 29, -displacement, load=load))
        else:
            self.emit(_movwide(15, displacement & 65535))
            self.emit(_movwide(15, displacement >> 16, 1, True))
            self.emit(_arith_reg(16, 29, 15, sub=True))
            self.emit((0xF9400000 if load else 0xF9000000) | (16 << 5) | reg)

    def emit_call(self, t: list[str], op: dict[str, Any], *, indirect: bool):
        assert self.current is not None
        f = self.current
        if f["bank"] == "bank0":
            self.fail("bank0 is helper-free and cannot call")
        dest = self.carry(t[1])
        target = self.name(t[2])
        if indirect:
            if target not in self.tables:
                self.fail("callref table must be declared before bodies")
            index = self.number(t[3], 979)
            table = self.tables[target]
            if index >= table["count"]:
                self.fail("constant CodeRef index is outside table")
            left, right = self.carry(t[4]), self.carry(t[5])
            op.update(dest=dest, table=target, index=index, left=left, right=right)
        else:
            if target not in self.declarations:
                self.fail("direct call target must be declared before bodies")
            left, right = self.carry(t[3]), self.carry(t[4])
            op.update(dest=dest, target=target, left=left, right=right)
        self.emit(_movreg(0, left))
        self.emit(_movreg(1, right))
        if indirect:
            cell = table["cells"][index]
            pair = f"{f['name']}:adrp:{self.pc}"
            adr_pc = self.emit(0x9000000F)  # ADRP x15, page(cell)
            self.fix("adrp21", adr_pc, f"cell:{target}:{index}", mask=0x60FFFFE0,
                     signed=True, scale=4096, minimum=-(1 << 32),
                     maximum=(1 << 32) - 4096, pair=pair)
            low_pc = self.emit(_arith_imm(15, 15, 0))
            self.fix("add_lo12", low_pc, f"cell:{target}:{index}", mask=0x003FFC00,
                     signed=False, scale=1, minimum=0, maximum=4095, pair=pair)
            self.emit(0xB98001F0)  # LDRSW x16,[x15,#0]
            self.emit(_arith_reg(17, 15, 16))
            call_pc = self.emit(0xD63F0220)  # BLR x17
            f["calls"].append({"kind": "indirect", "pc": call_pc,
                               "table": target, "index": index})
        else:
            call_pc = self.branch("function:" + target, call=True)
            f["calls"].append({"kind": "direct", "pc": call_pc, "target": target})
        self.emit(_arith_imm(31, 1, 0, sub=True, flags=True))
        self.branch(self.label("epilogue"), condition=1)  # propagate failure
        self.emit(_movreg(dest, 0))
        op["call_pc"] = call_pc
        f["_arguments_live"] = False

    def statement(self, t: list[str]):
        assert self.current is not None
        f = self.current
        if f["_returned"]:
            self.fail("no statements may follow terminal return")
        arities = {"carry": 3, "local": 3, "store": 4, "load": 4,
                   "add": 4, "call": 5, "callref": 6, "return": 2}
        if t[0] not in arities or len(t) != arities[t[0]]:
            self.fail("unsupported statement or wrong operand count")
        if f.get("entry_recipe") == "leaf16-v1" and t[0] in (
                "local", "store", "load", "call", "callref"):
            self.fail("leaf16-v1 permits no local storage, memory operations or calls")
        op: dict[str, Any] = {"op": t[0], "pc": self.pc, "line": self.line}
        if t[0] == "carry":
            name = self.name(t[1])
            if name in f["carries"] or name in f["_local_map"]:
                self.fail("duplicate carry/local name")
            bank = BANKS[f["bank"]]
            if len(f["carries"]) >= len(bank):
                self.fail("declared carry count exceeds selected fixed bank")
            reg = bank[len(f["carries"])]
            f["carries"][name] = reg
            op.update(name=name, reg=reg)
            if t[2] in ("arg0", "arg1"):
                if not f["_arguments_live"]:
                    self.fail("incoming argument cannot be read after a call")
                source = int(t[2][-1])
                self.emit(_movreg(reg, source))
                op.update(source_kind="argument", arg_index=source)
            else:
                value = self.number(t[2])
                for half in range(4):
                    self.emit(_movwide(reg, (value >> (16 * half)) & 65535, half, half > 0))
                op.update(source_kind="literal", value=value)
            self.stats["max_live_carries"] = max(self.stats["max_live_carries"], len(f["carries"]))
        elif t[0] == "local":
            name = self.name(t[1])
            if name in f["carries"] or name in f["_local_map"]:
                self.fail("duplicate carry/local name")
            size = self.number(t[2], MAX_FRAME)
            if size == 0 or size % 8:
                self.fail("local byte count must be a positive multiple of 8")
            first = BANK_BYTES[f["bank"]] + f["_local_bytes"] + 8
            local = {"name": name, "size": size, "first_offset": first}
            f["locals"].append(local)
            f["_local_map"][name] = local
            f["_local_bytes"] += size
            if _align16(16 + BANK_BYTES[f["bank"]] + f["_local_bytes"]) > MAX_FRAME:
                self.fail("local allocations exceed frame cap")
            self.stats["max_local_cells"] = max(self.stats["max_local_cells"], f["_local_bytes"] // 8)
            op.update(**local)
        elif t[0] == "store":
            local, offset = self.local(t[1], t[2])
            reg = self.carry(t[3])
            displacement = local["first_offset"] + offset
            self.memory(reg, displacement, load=False)
            f["_initialized"].add((local["name"], offset))
            op.update(local=local["name"], offset=offset, reg=reg, displacement=displacement)
        elif t[0] == "load":
            reg = self.carry(t[1])
            local, offset = self.local(t[2], t[3])
            if (local["name"], offset) not in f["_initialized"]:
                self.fail("load from uninitialized local cell")
            displacement = local["first_offset"] + offset
            self.memory(reg, displacement, load=True)
            op.update(local=local["name"], offset=offset, reg=reg, displacement=displacement)
        elif t[0] == "add":
            dest, left, right = (self.carry(name) for name in t[1:])
            self.emit(_arith_reg(dest, left, right, flags=True))
            self.branch(self.label("overflow"), condition=2)
            op.update(dest=dest, left=left, right=right)
        elif t[0] in ("call", "callref"):
            self.emit_call(t, op, indirect=t[0] == "callref")
        elif t[0] == "return":
            reg = self.carry(t[1])
            self.emit(_movreg(0, reg))
            self.emit(_movwide(1, 0))
            self.branch(self.label("epilogue"))
            f["_returned"] = True
            op.update(reg=reg)
        op["end"] = self.pc
        f["operations"].append(op)
        self.stats["proof_debug_records"] += 1

    def patch(self, fixup: dict[str, Any], value: int, target_rva: int | None = None):
        if fixup["value"] is not None:
            self.fail("a committed patch field may be resolved only once")
        if value < fixup["min"] or value > fixup["max"] or value % fixup["scale"]:
            self.fail(f"{fixup['kind']} fixed-width field is out of range or misaligned")
        kind = fixup["kind"]
        if kind in ("branch_cond19",):
            bits = ((value // 4) & 0x7FFFF) << 5
        elif kind in ("branch26", "call26"):
            bits = (value // 4) & 0x3FFFFFF
        elif kind == "adrp21":
            pages = (value // PAGE) & 0x1FFFFF
            bits = ((pages & 3) << 29) | ((pages >> 2) << 5)
        elif kind == "add_lo12":
            bits = value << 10
        elif kind == "rel32":
            bits = value & 0xFFFFFFFF
        elif kind.startswith(("frame_F_", "headroom_E_")):
            bits = value << 5
        else:
            self.fail("unknown fixup kind")
        buffer = self.text if fixup["section"] == "text" else self.ro
        offset = fixup["offset"]
        old = struct.unpack_from("<I", buffer, offset)[0]
        if old & fixup["mask"]:
            self.fail("patch field was not zero at commitment")
        if bits & ~fixup["mask"]:
            self.fail("patch would modify an opcode or register field")
        struct.pack_into("<I", buffer, offset, old | bits)
        fixup["value"] = value
        fixup["target_rva"] = target_rva
        self.stats["patch_writes"] += 1

    def parse(self, source: str):
        first = True
        for self.line, t in _Source(source, self.stats):
            if first:
                if t != ["veyra-spike", "1"]:
                    self.fail("first statement must be 'veyra-spike 1'")
                first = False
                continue
            if t[0] == "declare":
                if self.bodies_started or self.current is not None or len(t) not in (7, 9):
                    self.fail("declare must precede bodies and provide bank, cleanup_credit K, ceiling B")
                name = self.name(t[1])
                if name in self.declarations or name in self.tables:
                    self.fail("duplicate global name")
                if t[2] not in BANKS or t[3] != "cleanup_credit" or t[5] != "ceiling":
                    self.fail("invalid function header")
                k, b = self.number(t[4], MAX_FRAME), self.number(t[6], MAX_CEILING)
                if k % 16 or b == 0 or b % 16:
                    self.fail("K and positive B must be multiples of 16")
                self.declarations[name] = {"name": name, "bank": t[2], "K": k, "B": b}
                if len(t) == 9:
                    if t[7:] != ["entry", "leaf16-v1"]:
                        self.fail("unknown entry recipe; expected 'entry leaf16-v1'")
                    if t[2] != "bank0":
                        self.fail("leaf16-v1 requires bank0")
                    if 16 + k > b:
                        self.fail("leaf16-v1 ceiling does not cover its fixed F+K")
                    self.declarations[name]["entry_recipe"] = "leaf16-v1"
                self.declaration_order.append(name)
            elif t[0] == "table":
                if self.bodies_started or self.current is not None or len(t) < 6 or t[2] != "ceiling" or t[4] != "=":
                    self.fail("table declaration must precede bodies")
                name = self.name(t[1])
                if name in self.tables or name in self.declarations:
                    self.fail("duplicate global name")
                b = self.number(t[3], MAX_CEILING)
                if b == 0 or b % 16:
                    self.fail("table ceiling must be a positive multiple of 16")
                targets = [self.name(target) for target in t[5:]]
                for target in targets:
                    if target not in self.declarations:
                        self.fail("table target must have a prior declaration")
                    if self.declarations[target]["B"] > b:
                        self.fail("table contract ceiling does not cover target ceiling")
                if len(self.ro) + 4 * len(targets) > PAGE:
                    self.fail("relative tables exceed one read-only page")
                start = len(self.ro)
                cells = []
                for index, target in enumerate(targets):
                    cell = len(self.ro)
                    self.ro.extend(b"\0" * 4)
                    cells.append(cell)
                    self.labels[f"cell:{name}:{index}"] = cell
                    self.fix("rel32", cell, "function:" + target, mask=0xFFFFFFFF,
                             signed=True, scale=1, minimum=-(1 << 31), maximum=(1 << 31) - 1,
                             section="ro")
                self.tables[name] = {"name": name, "start": start, "count": len(targets),
                                     "B": b, "targets": targets, "cells": cells}
            elif t[0] == "fn":
                if len(t) != 2:
                    self.fail("fn expects one declared name")
                self.open_function(self.name(t[1]))
            elif t[0] == "end":
                if len(t) != 1:
                    self.fail("end takes no operands")
                self.close_function()
            elif self.current is not None:
                self.statement(t)
            else:
                self.fail("statement outside function or unsupported declaration")
        if first:
            self.fail("empty source")
        if self.current is not None:
            self.fail("unterminated function")
        if not self.declarations or len(self.declarations) != len(self.functions):
            self.fail("every declaration requires exactly one body")

    def finalize(self, *, manifest_version: int = 2) -> Artifact:
        # Only native fields and declared layout symbols are inspected here.
        for fixup in self.fixups:
            if fixup["value"] is not None:
                continue
            try:
                target = self.labels[fixup["target"]]
            except KeyError:
                self.fail("unresolved typed fixup")
            if fixup["kind"] == "adrp21":
                value = (target & -PAGE) - (fixup["site_rva"] & -PAGE)
            elif fixup["kind"] == "add_lo12":
                value = target & (PAGE - 1)
            else:
                value = target - fixup["site_rva"]
            self.patch(fixup, value, target)
        entry = self.functions[0]["start"]
        ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
        header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 183, 1, entry, 64, 0,
                             0, 64, 56, 2, 0, 0, 0)
        ro_size, text_size = len(self.ro), len(self.text)
        ph_ro = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, ro_size, ro_size, PAGE)
        ph_text = struct.pack("<IIQQQQQQ", 1, 5, TEXT_RVA, TEXT_RVA, TEXT_RVA,
                              text_size, text_size, PAGE)
        self.ro[:TABLE_RVA] = header + ph_ro + ph_text
        elf = bytes(self.ro) + bytes(TEXT_RVA - len(self.ro)) + bytes(self.text)
        self.stats["text_bytes"] = text_size
        self.stats["relative_table_bytes"] = ro_size - TABLE_RVA
        self.stats["elf_bytes"] = len(elf)
        self.stats["fixup_count"] = len(self.fixups)
        self.stats["function_count"] = len(self.functions)
        self.stats["all_patch_fields_resolved"] = all(f["value"] is not None for f in self.fixups)
        self.stats["retained_source_body_text_bytes"] = 0
        self.stats["retained_proof_debug_records"] = self.stats["proof_debug_records"]
        stats = dict(self.stats)
        manifest = {
            "format": FORMAT if manifest_version == 2 else LEGACY_FORMAT,
            "entry": entry, "entry_kind": "internal_abi_guarded_fixture",
            "text_rva": TEXT_RVA, "text_size": text_size, "ro_size": ro_size,
            "functions": self.functions, "tables": list(self.tables.values()),
            "fixups": _compact_fixups(self.fixups) if manifest_version == 2 else self.fixups,
            "stats": stats,
            "assumptions": ["trusted caller-established SP and x28", "16-byte aligned incoming SP",
                            "mapped ordinary stack", "page-aligned common load bias",
                            "immutable accepted image", "no asynchronous exceptions modeled"],
            "coverage": ["u64 carries", "guarded fixed frames", "initialized local cells",
                         "checked addition", "direct calls", "constant-index rel32 CodeRef calls"],
            "exclusions": ["Linux process entry", "credited entry", "dynamic CodeRef indices",
                           "owners", "shared memory", "cleanup helpers", "device effects",
                           "full semantic-preservation proof", "full native-safety proof"],
        }
        return Artifact(elf=elf, manifest=manifest, stats=stats)


def compile_source(text: str, *, manifest_version: int = 2) -> Artifact:
    """Consume source once, patch typed fields, and directly write one ELF fixture.

    A fresh emitter is used for every compilation. The returned manifest and
    statistics are untrusted proposals for independent examination, not proofs.
    Version 2 packs only the final fixup metadata.  Version 1 retains the original
    manifest for compatibility and differential checks; both emit identical ELF.
    """
    if type(manifest_version) is not int or manifest_version not in (1, 2):
        raise CompileError("manifest_version must be integer 1 or 2")
    emitter = _Emitter()
    emitter.parse(text)
    return emitter.finalize(manifest_version=manifest_version)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-version", type=int, choices=(1, 2), default=2,
                        help="fixup representation version (default: 2, compact)")
    args = parser.parse_args(argv)
    try:
        artifact = compile_source(args.source.read_text(encoding="utf-8"),
                                  manifest_version=args.manifest_version)
    except CompileError as exc:
        parser.exit(2, f"rejected: {exc}\n")
    args.elf.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.elf.write_bytes(artifact.elf)
    args.manifest.write_text(json.dumps(artifact.manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"elf_bytes": len(artifact.elf), "stats": artifact.stats}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
