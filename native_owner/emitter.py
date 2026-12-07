"""Direct A64/ELF emitter for the closed native ownership integration contract.

See CONTRACT.md.  This is an internal-ABI fixture with a typed arena precondition,
not an allocator, Linux executable, general compiler, or native safety proof.
Source is consumed in one forward line iteration.  Every operation emits on
encounter; only declared fixed-width native fields are patched after commitment.
No checker, assembler, linker, subprocess, optimizing IR, or body replay is used.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import re
import struct
from typing import Any


FORMAT = "veyra-owner-spike-1"
TEXT_RVA = 4096
RO_SIZE = 176
PAGE = 4096
MAX_B = 1 << 20
MAX_SOURCE_UTF8_BYTES = 1 << 20
MAX_SOURCE_LINES = 16384
MAX_SOURCE_LINE_CHARS = 16384
# These describe the implementation's closed architecture; they are not hooks
# that could detect a future developer introducing replay or a subprocess.
# All statistics, including the live counters, remain untrusted diagnostics.
DECLARED_ZERO_FIELDS = (
    "source_seek_calls", "source_body_replays", "finalizer_source_reads",
    "retained_body_ast_nodes", "retained_source_body_text_bytes",
    "optimizer_passes", "external_subprocess_invocations",
)
OPERATIONS = (
    "take", "view", "ptr", "spill_view", "spill_ptr", "overwrite_offset",
    "call_clobber", "reload_view", "reload_ptr", "read", "end_view", "put",
    "cleanup", "return",
)
UINT = re.compile(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z", re.ASCII)


class CompileError(ValueError):
    """The source is outside the closed ownership grammar or output profile."""


@dataclass(frozen=True)
class Artifact:
    elf: bytes
    manifest: dict[str, Any]
    stats: dict[str, Any]


def _movwide(reg: int, value: int, half: int = 0, keep: bool = False) -> int:
    if not (0 <= value <= 65535 and 0 <= half <= 3):
        raise CompileError("invalid move-wide field")
    return (0xF2800000 if keep else 0xD2800000) | (half << 21) | (value << 5) | reg


def _movreg(dest: int, source: int) -> int:
    return 0xAA0003E0 | (source << 16) | dest


def _imm(dest: int, source: int, value: int, *, sub=False, flags=False) -> int:
    if not 0 <= value <= 4095:
        raise CompileError("arithmetic immediate exceeds imm12")
    return (0x91000000 | (int(sub) << 30) | (int(flags) << 29)
            | (value << 10) | (source << 5) | dest)


def _reg(dest: int, left: int, right: int, *, sub=False, flags=False, shift=0) -> int:
    if not 0 <= shift <= 63:
        raise CompileError("invalid shifted-register field")
    return (0x8B000000 | (int(sub) << 30) | (int(flags) << 29)
            | (right << 16) | (shift << 10) | (left << 5) | dest)


def _unscaled(reg: int, base: int, displacement: int, *, load: bool) -> int:
    if not -256 <= displacement <= 255:
        raise CompileError("unscaled stack offset exceeds imm9")
    return ((0xF8400000 if load else 0xF8000000)
            | ((displacement & 511) << 12) | (base << 5) | reg)


def _memory(reg: int, base: int, offset: int = 0, *, load: bool) -> int:
    if offset % 8 or not 0 <= offset // 8 <= 4095:
        raise CompileError("64-bit memory offset exceeds scaled imm12")
    return ((0xF9400000 if load else 0xF9000000)
            | ((offset // 8) << 10) | (base << 5) | reg)


class _Source:
    def __init__(self, source: str, stats: dict[str, Any]):
        if not isinstance(source, str):
            raise TypeError("source must be str")
        self.stream = io.StringIO(source)
        self.stats = stats

    def __iter__(self):
        self.stats["source_stream_iterations"] += 1
        digest = hashlib.sha256()
        for line, raw in enumerate(self.stream, 1):
            encoded = raw.encode("utf-8")
            digest.update(encoded)
            self.stats["source_lines"] += 1
            self.stats["source_utf8_bytes"] += len(encoded)
            visits = self.stats["source_line_visits"]
            visits[str(line)] = visits.get(str(line), 0) + 1
            if self.stats["source_utf8_bytes"] > MAX_SOURCE_UTF8_BYTES:
                raise CompileError(f"line {line}: source exceeds {MAX_SOURCE_UTF8_BYTES}-byte UTF-8 budget")
            if self.stats["source_lines"] > MAX_SOURCE_LINES:
                raise CompileError(f"line {line}: source exceeds {MAX_SOURCE_LINES}-line budget")
            if len(raw) > MAX_SOURCE_LINE_CHARS:
                raise CompileError(f"line {line}: source line exceeds 16384-character budget")
            tokens = raw.partition("#")[0].split()
            if not tokens:
                continue
            self.stats["statements"] += 1
            self.stats["tokens_consumed"] += len(tokens)
            self.stats["max_transient_source_tokens"] = max(
                self.stats["max_transient_source_tokens"], len(tokens))
            yield line, tokens
        self.stats["source_sha256"] = digest.hexdigest()


class _Emitter:
    def __init__(self):
        self.text = bytearray()
        self.fixups: list[dict[str, Any]] = []
        self.patch_masks: dict[int, int] = {}
        self.labels: dict[str, int] = {}
        self.symbols: dict[str, int] = {}
        self.homes: dict[str, int] = {}
        self.functions: list[dict[str, Any]] = []
        self.operations: list[dict[str, Any]] = []
        self.line = 0
        self.N = self.K = self.B = None
        self.F = self.E = None
        self.overwrite = None
        self.local_bytes = 0
        self.operation_index = 0
        self.stats: dict[str, Any] = {
            "source_stream_iterations": 0, "source_body_entries": 0,
            "source_lines": 0, "source_line_visits": {}, "source_utf8_bytes": 0,
            "statements": 0, "tokens_consumed": 0, "max_transient_source_tokens": 0,
            **dict.fromkeys(DECLARED_ZERO_FIELDS, 0), "emission_window_operations": 1,
            "native_instructions_committed": 0, "native_bytes_committed": 0,
            "patch_writes": 0, "source_operations_emitted": 0,
            "homes_allocated_at_source_encounter": 0,
        }

    @property
    def pc(self):
        return TEXT_RVA + len(self.text)

    def fail(self, reason):
        raise CompileError(f"line {self.line}: {reason}")

    def number(self, token: str, maximum: int):
        if not UINT.fullmatch(token):
            self.fail(f"expected unsigned integer, got {token!r}")
        try:
            value = int(token, 16 if token.lower().startswith("0x") else 10)
        except ValueError:
            self.fail("integer literal exceeds parser budget")
        if value > maximum:
            self.fail(f"integer {token} exceeds admitted maximum {maximum}")
        return value

    def emit(self, word: int):
        if len(self.text) + 4 > 512 * 1024:
            self.fail("module exceeds the closed profile's text budget")
        pc = self.pc
        self.text.extend(struct.pack("<I", word))
        self.stats["native_instructions_committed"] += 1
        self.stats["native_bytes_committed"] += 4
        return pc

    def label(self, name: str, *, function=False):
        if name in self.labels:
            self.fail(f"duplicate native label {name}")
        self.labels[name] = self.pc
        self.symbols[("function:" if function else "main:") + name] = self.pc
        return self.pc

    def fix(self, kind, site, target, *, mask, signed, scale, minimum, maximum, pair=None):
        offset = site - TEXT_RVA
        prior = self.patch_masks.get(offset, 0)
        if prior & mask:
            self.fail("overlapping fixed-width patch fields")
        self.patch_masks[offset] = prior | mask
        record = {
            "kind": kind, "section": "text", "offset": offset,
            "site_rva": site, "target": target, "target_rva": None,
            "mask": mask, "signed": signed, "scale": scale,
            "min": minimum, "max": maximum, "pair": pair, "value": None,
        }
        self.fixups.append(record)
        return record

    def branch(self, label: str, *, condition: int | None = None):
        if condition is None:
            site = self.emit(0x14000000)
            self.fix("branch26", site, "main:" + label, mask=0x03FFFFFF,
                     signed=True, scale=4, minimum=-(1 << 27), maximum=(1 << 27)-4)
        else:
            site = self.emit(0x54000000 | condition)
            self.fix("branch_cond19", site, "main:" + label, mask=0x00FFFFE0,
                     signed=True, scale=4, minimum=-(1 << 20), maximum=(1 << 20)-4)
        return site

    def call(self, name: str):
        if name not in ("clobber", "release"):
            self.fail("unadmitted helper")
        site = self.emit(0x94000000)
        self.fix("call26", site, "function:" + name, mask=0x03FFFFFF,
                 signed=True, scale=4, minimum=-(1 << 27), maximum=(1 << 27)-4)
        return site

    def size_pair(self, role: str):
        prefix = "frame_F_" if role == "F" else "headroom_E_"
        for half in range(2):
            site = self.emit(_movwide(15, 0, half, half == 1))
            self.fix(prefix + ("lo16" if half == 0 else "hi16"), site,
                     "main:" + role, mask=0x001FFFE0, signed=False, scale=1,
                     minimum=0, maximum=65535, pair="main:" + role)

    def begin_main(self):
        self.stats["source_body_entries"] += 1
        self.label("main", function=True)
        self.size_pair("E")
        self.emit(_imm(16, 31, 0))
        self.emit(_reg(16, 16, 28, sub=True, flags=True))
        self.branch("stack_abort", condition=3)
        self.emit(_reg(31, 16, 15, sub=True, flags=True))
        self.branch("stack_abort", condition=3)
        self.size_pair("F")
        self.emit(_imm(15, 15, 16, sub=True))
        self.emit(0xA9BF7BFD)  # STP x29,x30,[SP,#-16]!
        self.emit(_imm(29, 31, 0))
        self.emit(_reg(16, 29, 15, sub=True))
        self.emit(_imm(31, 16, 0))
        for slot, reg in enumerate(range(19, 27), 1):
            self.emit(_unscaled(reg, 29, -8 * slot, load=False))
        self.label("body_start")
        self.emit(_movreg(19, 0))
        self.emit(_imm(20, 19, 16))
        self.emit(_movreg(22, 1))
        self.emit(_movreg(24, 2))
        self.emit(_movwide(23, 0))
        self.emit(_movwide(26, 0))

    def allocate_home(self, name: str):
        if name in self.homes:
            self.fail("duplicate typed home")
        self.local_bytes += 8
        offset = 64 + self.local_bytes
        self.homes[name] = offset
        self.stats["homes_allocated_at_source_encounter"] += 1
        return offset

    def operation(self, tokens: list[str]):
        expected = OPERATIONS[self.operation_index]
        if tokens[0] != expected:
            self.fail(f"operation order: expected {expected}, got {tokens[0]}")
        arity = 2 if expected == "overwrite_offset" else 1
        if len(tokens) != arity:
            self.fail(f"{expected} expects {arity - 1} operand(s)")
        # Validate any source operand before committing this operation's recipe.
        if expected == "overwrite_offset":
            self.overwrite = self.number(tokens[1], 65535)
        start = self.label(expected)
        if expected == "take":
            self.emit(_imm(31, 22, self.N, sub=True, flags=True))
            self.branch("fail_index", condition=2)
            self.emit(_reg(15, 20, 22, shift=4))
            self.emit(_memory(16, 15, load=True))
            self.emit(_imm(31, 16, 1, sub=True, flags=True))
            self.branch("fail_empty", condition=1)
            self.emit(_memory(21, 15, 8, load=True))
            self.emit(_memory(31, 15, load=False))
        elif expected == "view":
            self.emit(_movreg(9, 21))
            self.emit(_movwide(10, self.K))
        elif expected == "ptr":
            self.emit(_imm(31, 24, self.K - 8, sub=True, flags=True))
            self.branch("fail_offset", condition=8)
            self.emit(_reg(11, 21, 24))
        elif expected == "spill_view":
            self.emit(_unscaled(9, 29, -self.allocate_home("view_base"), load=False))
            self.emit(_unscaled(10, 29, -self.allocate_home("view_length"), load=False))
        elif expected == "spill_ptr":
            self.emit(_unscaled(11, 29, -self.allocate_home("ptr"), load=False))
        elif expected == "overwrite_offset":
            self.emit(_movwide(24, self.overwrite))
        elif expected == "call_clobber":
            self.call("clobber")
        elif expected == "reload_view":
            self.emit(_unscaled(9, 29, -self.homes["view_base"], load=True))
            self.emit(_unscaled(10, 29, -self.homes["view_length"], load=True))
        elif expected == "reload_ptr":
            self.emit(_unscaled(11, 29, -self.homes["ptr"], load=True))
        elif expected == "read":
            self.emit(_memory(23, 11, load=True))
        elif expected == "end_view":
            self.emit(0xD503201F)  # NOP: priced proof-event marker, no machine right creation.
        elif expected == "put":
            self.emit(_reg(15, 20, 22, shift=4))
            self.emit(_memory(21, 15, 8, load=False))
            self.emit(_movwide(16, 1))
            self.emit(_memory(16, 15, load=False))
            self.emit(_movwide(24, 0))
        elif expected == "cleanup":
            self.label("cleanup_entry")
            self.emit(_movwide(25, 0))
            self.label("loop")
            self.emit(_imm(31, 25, self.N, sub=True, flags=True))
            self.branch("finished", condition=2)
            self.emit(_reg(15, 20, 25, shift=4))
            self.emit(_memory(16, 15, load=True))
            self.emit(_imm(31, 16, 0, sub=True, flags=True))
            self.branch("next", condition=0)
            self.emit(_memory(21, 15, 8, load=True))
            self.emit(_memory(31, 15, load=False))
            self.emit(_movreg(0, 21))
            self.call("release")
            self.emit(_imm(26, 26, 1))
            self.label("next")
            self.emit(_imm(25, 25, 1))
            self.branch("loop")
            self.label("finished")
            self.emit(_movreg(0, 20))
            self.call("release")
        elif expected == "return":
            self.emit(_movreg(0, 23))
            self.emit(_movreg(1, 24))
            self.emit(_movreg(2, 26))
            self.branch("epilogue")
        else:
            self.fail("unimplemented source operation")
        record = {"op": expected, "pc": start, "end": self.pc, "line": self.line}
        if expected == "overwrite_offset":
            record["value"] = self.overwrite
        self.operations.append(record)
        self.operation_index += 1
        self.stats["source_operations_emitted"] += 1

    def common_return(self):
        self.emit(_imm(31, 29, 0))
        self.emit(0xA8C17BFD)  # LDP x29,x30,[SP],#16
        self.emit(0xD65F03C0)  # RET x30

    def close_main(self):
        self.label("epilogue")
        for slot, reg in enumerate(range(19, 27), 1):
            self.emit(_unscaled(reg, 29, -8 * slot, load=True))
        self.common_return()
        for name, status in (("fail_index", 1), ("fail_empty", 2)):
            self.label(name)
            self.emit(_movwide(24, status))
            self.emit(_movwide(23, 0))
            self.branch("cleanup_entry")
        self.label("fail_offset")
        self.emit(_movwide(24, 3))
        self.emit(_movwide(23, 0))
        self.emit(_movreg(0, 21))
        self.call("release")
        self.emit(_imm(26, 26, 1))
        self.branch("cleanup_entry")
        self.label("stack_abort")
        self.emit(0xD4200000 | (0x51 << 5))
        self.functions.append({"name": "main", "start": self.labels["main"], "end": self.pc})
        self.F = (16 + 64 + self.local_bytes + 15) & ~15
        self.E = self.F + 16
        if self.F != 112 or self.E != 128 or self.homes != {
                "view_base": 72, "view_length": 80, "ptr": 88}:
            self.fail("closed source sequence did not establish its exact frame/home layout")
        if self.E > self.B or self.F + 16 > self.B:
            self.fail("declared ceiling does not cover frame plus helper/cleanup credit")
        # Inspect native patch records only. No operation/debug record is replayed.
        for fixup in self.fixups:
            if fixup["kind"].startswith(("frame_F_", "headroom_E_")):
                size = self.F if fixup["target"] == "main:F" else self.E
                value = (size >> (16 if fixup["kind"].endswith("hi16") else 0)) & 65535
                self.patch(fixup, value)
            elif fixup["kind"] != "call26":
                target = self.symbols[fixup["target"]]
                self.patch(fixup, target - fixup["site_rva"], target)

    def helper(self, name: str):
        start = self.label(name, function=True)
        self.emit(0xA9BF7BFD)
        self.emit(_imm(29, 31, 0))
        self.label(name + "_body")
        if name == "clobber":
            for reg in range(18):
                self.emit(_movwide(reg, 0xC000 + reg))
        elif name == "release":
            self.emit(_imm(15, 0, 16, sub=True))
            self.emit(_memory(31, 15, load=False))
            self.emit(_memory(16, 15, 8, load=True))
            self.emit(_imm(16, 16, 1))
            self.emit(_memory(16, 15, 8, load=False))
            self.emit(_movwide(0, 0))
        else:
            self.fail("unknown generated helper")
        self.label(name + "_epilogue")
        self.common_return()
        self.functions.append({"name": name, "start": start, "end": self.pc})

    def patch(self, fixup: dict[str, Any], value: int, target_rva=None):
        if fixup["value"] is not None:
            self.fail("patch field resolved more than once")
        if not fixup["min"] <= value <= fixup["max"] or value % fixup["scale"]:
            self.fail("fixed-width patch out of range or misaligned")
        kind = fixup["kind"]
        if kind == "branch_cond19":
            bits = ((value // 4) & 0x7FFFF) << 5
        elif kind in ("branch26", "call26"):
            bits = (value // 4) & 0x3FFFFFF
        elif kind.startswith(("frame_F_", "headroom_E_")):
            bits = value << 5
        else:
            self.fail("unknown typed fixup")
        old = struct.unpack_from("<I", self.text, fixup["offset"])[0]
        if old & fixup["mask"] or bits & ~fixup["mask"]:
            self.fail("patch would modify committed bits outside its reserved field")
        struct.pack_into("<I", self.text, fixup["offset"], old | bits)
        fixup["value"] = value
        fixup["target_rva"] = target_rva
        self.stats["patch_writes"] += 1

    def parse(self, source: str):
        phase = "magic"
        for self.line, tokens in _Source(source, self.stats):
            if phase == "magic":
                if tokens != ["veyra-owner-spike", "1"]:
                    self.fail("first statement must be 'veyra-owner-spike 1'")
                phase = "header"
            elif phase == "header":
                if (len(tokens) != 10 or tokens[0:3] != ["declare", "main", "slots"]
                        or tokens[4] != "bytes" or tokens[6] != "cleanup_credit"
                        or tokens[8] != "ceiling"):
                    self.fail("expected the closed main slots/bytes/cleanup_credit/ceiling header")
                self.N = self.number(tokens[3], 8)
                self.K = self.number(tokens[5], 256)
                credit = self.number(tokens[7], 16)
                self.B = self.number(tokens[9], MAX_B)
                if not 1 <= self.N <= 8:
                    self.fail("N must be in 1..8")
                if not 16 <= self.K <= 256 or self.K % 16:
                    self.fail("K must be a multiple of 16 in 16..256")
                if credit != 16:
                    self.fail("cleanup_credit must be exactly 16")
                if not 128 <= self.B <= MAX_B or self.B % 16:
                    self.fail("B must be aligned 16 in 128..1048576")
                phase = "function"
            elif phase == "function":
                if tokens != ["fn", "main"]:
                    self.fail("expected 'fn main'")
                self.begin_main()
                phase = "body"
            elif phase == "body":
                self.operation(tokens)
                if self.operation_index == len(OPERATIONS):
                    phase = "end"
            elif phase == "end":
                if tokens != ["end"]:
                    self.fail("expected end after the terminal return")
                self.close_main()
                phase = "finished"
            else:
                self.fail("no statement may follow the closed module")
        if phase != "finished":
            expected = OPERATIONS[self.operation_index] if phase == "body" else phase
            self.fail(f"incomplete module: expected {expected}")

    def finalize(self):
        self.helper("clobber")
        self.helper("release")
        for fixup in self.fixups:
            if fixup["value"] is None:
                target = self.symbols[fixup["target"]]
                self.patch(fixup, target - fixup["site_rva"], target)
        ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
        header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 183, 1, TEXT_RVA, 64, 0,
                             0, 64, 56, 2, 0, 0, 0)
        ro_segment = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, RO_SIZE, RO_SIZE, PAGE)
        text_segment = struct.pack("<IIQQQQQQ", 1, 5, TEXT_RVA, TEXT_RVA, TEXT_RVA,
                                   len(self.text), len(self.text), PAGE)
        elf = header + ro_segment + text_segment + bytes(TEXT_RVA - RO_SIZE) + bytes(self.text)
        self.stats.update({
            "text_bytes": len(self.text), "elf_bytes": len(elf),
            "fixup_count": len(self.fixups), "function_count": len(self.functions),
            "local_bytes": self.local_bytes, "retained_proof_debug_records": len(self.operations),
            "all_patch_fields_resolved": all(f["value"] is not None for f in self.fixups),
            "generated_helper_instructions": sum((f["end"]-f["start"])//4 for f in self.functions[1:]),
        })
        stats = dict(self.stats)
        manifest = {
            "format": FORMAT, "N": self.N, "K": self.K, "B": self.B,
            "F": self.F, "E": self.E, "entry": TEXT_RVA,
            "text_rva": TEXT_RVA, "text_size": len(self.text), "ro_size": RO_SIZE,
            "functions": self.functions, "labels": self.labels, "homes": self.homes,
            "fixups": self.fixups, "operations": self.operations, "stats": stats,
        }
        return Artifact(elf, manifest, stats)


def compile_source(text: str) -> Artifact:
    """Emit one closed module under CONTRACT.md's external typed-entry premise."""
    emitter = _Emitter()
    emitter.parse(text)
    return emitter.finalize()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        artifact = compile_source(args.source.read_text(encoding="utf-8"))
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
