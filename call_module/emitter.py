"""One-forward-traversal emitter for the closed R4 callable composition.

See CONTRACT.md. The already compiled owner text is imported unchanged; it is
never recompiled or declared safe here. A separate final-image checker must
validate that exact prefix and the newly emitted caller. This module imports no
checker, assembler, linker, subprocess, optimizer or source evaluator.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import io
import re
import struct
from typing import Any


FORMAT = "veyra-call-spike-1"
TEXT_RVA = PAGE = 4096
RO_SIZE = 176
OWNER_TEXT_SIZE = 536
CALLER_START = TEXT_RVA + OWNER_TEXT_SIZE
CALLER_TEXT_SIZE = 144
MAX_OWNER_B = 1 << 20
MAX_B = 1 << 24
MAX_SOURCE_UTF8_BYTES = 1 << 20
MAX_SOURCE_LINES = MAX_SOURCE_LINE_CHARS = 16384
UINT = re.compile(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z", re.ASCII)
BODY_OPERATIONS = (("carry", "delta", "arg3"), ("call", "owner"),
                   ("add_result", "delta"), ("return",))
# Architecture diagnostics, not hooks that could detect future replay/optimizer
# additions. The adjacent parser, native-commit and patch counters are live.
DECLARED_ZERO_FIELDS = (
    "source_seek_calls", "source_body_replays", "owner_source_replays",
    "finalizer_source_reads", "retained_body_ast_nodes",
    "retained_source_body_text_bytes", "optimizer_passes",
    "external_subprocess_invocations",
)


class CompileError(ValueError):
    """The input is outside the closed caller source/import profile."""


@dataclass(frozen=True)
class Artifact:
    elf: bytes
    manifest: dict[str, Any]
    stats: dict[str, Any]


def _movwide(reg, value, half=0, keep=False):
    if not 0 <= value <= 65535 or not 0 <= half <= 3:
        raise CompileError("invalid fixed-width move operand")
    return (0xF2800000 if keep else 0xD2800000) | (half << 21) | (value << 5) | reg


def _movreg(dest, source):
    return 0xAA0003E0 | (source << 16) | dest


def _imm(dest, source, value, *, sub=False, flags=False):
    if not 0 <= value <= 4095:
        raise CompileError("arithmetic immediate exceeds imm12")
    return (0x91000000 | (int(sub) << 30) | (int(flags) << 29)
            | (value << 10) | (source << 5) | dest)


def _reg(dest, left, right, *, sub=False, flags=False):
    return (0x8B000000 | (int(sub) << 30) | (int(flags) << 29)
            | (right << 16) | (left << 5) | dest)


def _unscaled(reg, base, displacement, *, load):
    if not -256 <= displacement <= 255:
        raise CompileError("stack displacement exceeds imm9")
    return ((0xF8400000 if load else 0xF8000000)
            | ((displacement & 511) << 12) | (base << 5) | reg)


def _headers(entry, text_size):
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 183, 1, entry, 64, 0,
                         0, 64, 56, 2, 0, 0, 0)
    ro = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, RO_SIZE, RO_SIZE, PAGE)
    text = struct.pack("<IIQQQQQQ", 1, 5, TEXT_RVA, TEXT_RVA, TEXT_RVA,
                       text_size, text_size, PAGE)
    return header + ro + text


class _Source:
    """Only the current physical line is tokenized; no seek/rewind/body buffer."""
    def __init__(self, source, stats):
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
                raise CompileError(f"line {line}: source exceeds UTF-8 byte budget")
            if self.stats["source_lines"] > MAX_SOURCE_LINES:
                raise CompileError(f"line {line}: source exceeds physical-line budget")
            if len(raw) > MAX_SOURCE_LINE_CHARS:
                raise CompileError(f"line {line}: source line exceeds character budget")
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
    def __init__(self, owner_elf, owner_manifest):
        if not isinstance(owner_elf, (bytes, bytearray)):
            raise TypeError("owner_elf must be bytes or bytearray")
        if type(owner_manifest) is not dict:
            raise TypeError("owner_manifest must be a dict")
        owner_elf = bytes(owner_elf)
        # Container/shape checks are emission conveniences, not native checking.
        # Corrupt instructions can pass these checks and must fail final admission.
        if (len(owner_elf) != CALLER_START
                or owner_elf[:RO_SIZE] != _headers(TEXT_RVA, OWNER_TEXT_SIZE)
                or any(owner_elf[RO_SIZE:TEXT_RVA])):
            raise CompileError("owner import is not the canonical fixed-size native container")
        self.owner_manifest = deepcopy(owner_manifest)
        m = self.owner_manifest
        if m.get("format") != "veyra-owner-spike-1":
            raise CompileError("owner import has an unsupported manifest format")
        for key, expected in (("entry", TEXT_RVA), ("text_rva", TEXT_RVA),
                              ("text_size", OWNER_TEXT_SIZE), ("ro_size", RO_SIZE)):
            if type(m.get(key)) is not int or m[key] != expected:
                raise CompileError(f"owner import has an invalid {key}")
        for key, low, high, alignment in (("N", 1, 8, 1), ("K", 16, 256, 16),
                                          ("B", 128, MAX_OWNER_B, 16)):
            value = m.get(key)
            if type(value) is not int or not low <= value <= high or value % alignment:
                raise CompileError(f"owner import has an invalid {key}")
        functions = m.get("functions")
        if type(functions) is not list or len(functions) != 3:
            raise CompileError("owner import requires three function extent records")
        end = TEXT_RVA
        self.owner_functions = []
        for function, name in zip(functions, ("main", "clobber", "release")):
            if (type(function) is not dict or function.get("name") != name
                    or type(function.get("start")) is not int
                    or type(function.get("end")) is not int
                    or function["start"] != end
                    or not end < function["end"] <= CALLER_START
                    or function["end"] % 4):
                raise CompileError("owner function metadata does not partition the imported prefix")
            self.owner_functions.append(dict(name="owner." + name,
                                             start=function["start"], end=function["end"]))
            end = function["end"]
        if end != CALLER_START:
            raise CompileError("owner function metadata leaves unclassified prefix bytes")
        self.text = bytearray(owner_elf[TEXT_RVA:])
        self.fixups = []
        self.patch_masks = {}
        self.labels = {}
        self.symbols = {"owner:main": TEXT_RVA}
        self.operations = []
        self.N = self.K = self.owner_B = self.C = self.B = None
        self.F = self.E = None
        self.line = 0
        self.operation_index = 0
        self.closed = False
        self.stats = {
            "source_stream_iterations": 0, "source_body_entries": 0,
            "source_lines": 0, "source_line_visits": {}, "source_utf8_bytes": 0,
            "statements": 0, "tokens_consumed": 0, "max_transient_source_tokens": 0,
            **dict.fromkeys(DECLARED_ZERO_FIELDS, 0), "emission_window_operations": 1,
            "source_operations_emitted": 0, "native_instructions_committed": 0,
            "native_bytes_committed": 0, "patch_writes": 0,
            "imported_native_bytes": OWNER_TEXT_SIZE,
            "imported_text_bytes": OWNER_TEXT_SIZE,
            "imported_native_instruction_words": OWNER_TEXT_SIZE // 4,
            "imported_artifact_bytes": len(owner_elf),
        }

    @property
    def pc(self):
        return TEXT_RVA + len(self.text)

    def fail(self, reason):
        raise CompileError(f"line {self.line}: {reason}")

    def number(self, token, maximum):
        if not UINT.fullmatch(token):
            self.fail(f"expected unsigned integer, got {token!r}")
        try:
            value = int(token, 16 if token.lower().startswith("0x") else 10)
        except ValueError:
            self.fail("integer literal exceeds parser budget")
        if value > maximum:
            self.fail(f"integer exceeds admitted maximum {maximum}")
        return value

    def label(self, name):
        if name in self.labels:
            self.fail("duplicate native label")
        self.labels[name] = self.pc
        self.symbols["caller:" + name] = self.pc
        return self.pc

    def emit(self, word):
        if len(self.text) + 4 > OWNER_TEXT_SIZE + CALLER_TEXT_SIZE:
            self.fail("caller exceeded its fixed native extent")
        pc = self.pc
        self.text.extend(struct.pack("<I", word))
        self.stats["native_instructions_committed"] += 1
        self.stats["native_bytes_committed"] += 4
        return pc

    def fix(self, kind, site, target, *, mask, signed, scale, minimum, maximum, pair=None):
        offset = site - TEXT_RVA
        if offset < OWNER_TEXT_SIZE or self.patch_masks.get(offset, 0) & mask:
            self.fail("patch overlaps imported bytes or another typed field")
        self.patch_masks[offset] = self.patch_masks.get(offset, 0) | mask
        record = dict(kind=kind, section="text", offset=offset, site_rva=site,
                      target=target, target_rva=None, mask=mask, signed=signed,
                      scale=scale, min=minimum, max=maximum, pair=pair, value=None)
        self.fixups.append(record)

    def branch(self, label, condition=None, *, call=False):
        target = "owner:main" if call else "caller:" + label
        if call or condition is None:
            site = self.emit(0x94000000 if call else 0x14000000)
            self.fix("call26" if call else "branch26", site, target,
                     mask=0x03FFFFFF, signed=True, scale=4,
                     minimum=-(1 << 27), maximum=(1 << 27) - 4)
        else:
            site = self.emit(0x54000000 | condition)
            self.fix("branch_cond19", site, target, mask=0x00FFFFE0,
                     signed=True, scale=4, minimum=-(1 << 20), maximum=(1 << 20) - 4)

    def size_pair(self, role):
        prefix = "frame_F_" if role == "F" else "headroom_E_"
        for half in range(2):
            site = self.emit(_movwide(15, 0, half, half == 1))
            self.fix(prefix + ("lo16" if half == 0 else "hi16"), site,
                     "caller:" + role, mask=0x001FFFE0, signed=False, scale=1,
                     minimum=0, maximum=65535, pair="caller:" + role)

    def begin_main(self):
        self.stats["source_body_entries"] += 1
        self.label("caller")
        self.size_pair("E")
        self.emit(_imm(16, 31, 0))
        self.emit(_reg(16, 16, 28, sub=True, flags=True))
        self.branch("stack_abort", 3)
        self.emit(_reg(31, 16, 15, sub=True, flags=True))
        self.branch("stack_abort", 3)
        self.size_pair("F")
        self.emit(_imm(15, 15, 16, sub=True))
        self.emit(0xA9BF7BFD)
        self.emit(_imm(29, 31, 0))
        self.emit(_reg(16, 29, 15, sub=True))
        self.emit(_imm(31, 16, 0))
        for slot, reg in enumerate(range(19, 23), 1):
            self.emit(_unscaled(reg, 29, -8 * slot, load=False))
        self.label("body_start")

    def operation(self, tokens):
        expected = BODY_OPERATIONS[self.operation_index]
        if tuple(tokens) != expected:
            self.fail("expected closed body operation: " + " ".join(expected))
        start = self.pc
        if expected[0] == "carry":
            self.label("carry_delta")
            self.emit(_movreg(19, 3))
        elif expected[0] == "call":
            self.label("call_owner")
            self.branch("main", call=True)
            self.label("after_call")
            self.emit(_imm(31, 1, 0, sub=True, flags=True))
            self.branch("epilogue", 1)
        elif expected[0] == "add_result":
            self.label("add_result")
            self.emit(_reg(0, 0, 19, flags=True))
            self.branch("overflow", 2)
        else:
            self.label("return")
            self.branch("epilogue")
        # Output diagnostics only. Closure never reads these source records.
        self.operations.append(dict(op=expected[0], pc=start, end=self.pc))
        self.stats["source_operations_emitted"] += 1
        self.operation_index += 1

    def close_main(self):
        self.label("overflow")
        self.emit(_movwide(0, 0))
        self.emit(_movwide(1, 4))
        self.branch("epilogue")
        self.label("epilogue")
        for slot, reg in enumerate(range(19, 23), 1):
            self.emit(_unscaled(reg, 29, -8 * slot, load=True))
        self.emit(_imm(31, 29, 0))
        self.emit(0xA8C17BFD)
        self.emit(0xD65F03C0)
        self.label("stack_abort")
        self.emit(0xD4200000 | (0x51 << 5))
        self.F = (16 + 4 * 8 + 15) & ~15
        self.E = self.F + self.C
        if self.F != 48 or self.E > 2 << 20 or self.E > self.B:
            self.fail("caller frame/headroom/ceiling disagreement")
        if self.C != self.owner_B or self.F + self.owner_B > self.B:
            self.fail("caller does not retain the imported callee's declared ceiling")
        self.closed = True

    def parse(self, source):
        phase = "magic"
        for self.line, tokens in _Source(source, self.stats):
            if phase == "magic":
                if tokens != ["veyra-call-spike", "1"]:
                    self.fail("first statement must be 'veyra-call-spike 1'")
                phase = "import"
            elif phase == "import":
                if (len(tokens) != 8 or tokens[:3] != ["import", "owner", "slots"]
                        or tokens[4] != "bytes" or tokens[6] != "ceiling"):
                    self.fail("expected the closed owner slots/bytes/ceiling import")
                self.N, self.K = self.number(tokens[3], 8), self.number(tokens[5], 256)
                self.owner_B = self.number(tokens[7], MAX_OWNER_B)
                if not 1 <= self.N <= 8 or not 16 <= self.K <= 256 or self.K % 16:
                    self.fail("import N/K outside the owner profile")
                if not 128 <= self.owner_B <= MAX_OWNER_B or self.owner_B % 16:
                    self.fail("import owner_B must be aligned16 in128..1048576")
                if (self.N, self.K, self.owner_B) != tuple(
                        self.owner_manifest[key] for key in ("N", "K", "B")):
                    self.fail("declared import differs from the supplied artifact interface")
                phase = "header"
            elif phase == "header":
                if (len(tokens) != 7 or tokens[:4] != ["declare", "main", "bank4", "cleanup_credit"]
                        or tokens[5] != "ceiling"):
                    self.fail("expected the bank4 cleanup_credit/ceiling header")
                self.C, self.B = self.number(tokens[4], MAX_OWNER_B), self.number(tokens[6], MAX_B)
                if self.C != self.owner_B or self.C % 16:
                    self.fail("cleanup credit must equal the imported owner_B")
                if self.B % 16 or not 48 + self.C <= self.B <= MAX_B:
                    self.fail("caller ceiling must cover F48 plus imported credit")
                phase = "function"
            elif phase == "function":
                if tokens != ["fn", "main"]:
                    self.fail("expected 'fn main'")
                self.begin_main()
                phase = "body"
            elif phase == "body":
                self.operation(tokens)
                if self.operation_index == len(BODY_OPERATIONS):
                    phase = "end"
            elif phase == "end":
                if tokens != ["end"]:
                    self.fail("expected end after terminal return")
                self.close_main()
                phase = "finished"
            else:
                self.fail("no statement may follow the closed module")
        if phase != "finished":
            self.fail("incomplete caller module: expected " + phase)

    def patch(self, fixup, value, target_rva=None):
        if fixup["value"] is not None:
            self.fail("typed field resolved more than once")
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
            self.fail("unsupported typed fixup")
        old = struct.unpack_from("<I", self.text, fixup["offset"])[0]
        if old & fixup["mask"] or bits & ~fixup["mask"]:
            self.fail("patch changes committed bits outside the reserved field")
        struct.pack_into("<I", self.text, fixup["offset"], old | bits)
        fixup["value"], fixup["target_rva"] = value, target_rva
        self.stats["patch_writes"] += 1

    def finalize(self):
        if not self.closed:
            self.fail("cannot finalize an incomplete caller")
        for fixup in self.fixups:
            if fixup["kind"].startswith(("frame_F_", "headroom_E_")):
                size = self.F if fixup["target"] == "caller:F" else self.E
                value = (size >> (16 if fixup["kind"].endswith("hi16") else 0)) & 65535
                self.patch(fixup, value)
            else:
                target = self.symbols[fixup["target"]]
                self.patch(fixup, target - fixup["site_rva"], target)
        if len(self.text) != OWNER_TEXT_SIZE + CALLER_TEXT_SIZE or len(self.fixups) != 11:
            self.fail("closed caller layout/fixup count disagreement")
        functions = self.owner_functions + [dict(name="caller", start=CALLER_START, end=self.pc)]
        elf = (_headers(CALLER_START, len(self.text)) + bytes(TEXT_RVA - RO_SIZE)
               + bytes(self.text))
        self.stats.update(text_bytes=len(self.text), elf_bytes=len(elf),
                          caller_text_bytes=CALLER_TEXT_SIZE,
                          function_count=len(functions), fixup_count=len(self.fixups),
                          retained_proof_debug_records=len(self.operations),
                          all_patch_fields_resolved=all(f["value"] is not None for f in self.fixups))
        stats = deepcopy(self.stats)
        manifest = dict(format=FORMAT, N=self.N, K=self.K, owner_B=self.owner_B,
                        C=self.C, B=self.B, F=self.F, E=self.E,
                        entry=CALLER_START, text_rva=TEXT_RVA, text_size=len(self.text),
                        ro_size=RO_SIZE, owner_manifest=self.owner_manifest,
                        functions=functions, labels=self.labels, fixups=self.fixups,
                        operations=self.operations, stats=deepcopy(stats))
        return Artifact(elf, manifest, stats)


def compile_source(text, owner_elf, owner_manifest) -> Artifact:
    """Emit one closed caller around untrusted previously compiled owner bytes."""
    emitter = _Emitter(owner_elf, owner_manifest)
    emitter.parse(text)
    return emitter.finalize()
