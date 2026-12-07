"""Final-byte verifier for the closed native ownership integration experiment.

No source parser or emitter is imported. The existing independently implemented
scalar decoder/ELF parser is reused; ownership transfers and symbolic loop rules
below are new. These executable rules are research evidence, not a formal proof.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import struct
import sys
from typing import Any

_SCALAR_NAME = "_veyra_native_owner_scalar_decoder"
if _SCALAR_NAME not in sys.modules:
    _spec = importlib.util.spec_from_file_location(_SCALAR_NAME, Path(__file__).resolve().parents[1] / "spike" / "checker.py")
    _scalar = importlib.util.module_from_spec(_spec)
    sys.modules[_SCALAR_NAME] = _scalar
    _spec.loader.exec_module(_scalar)
else:
    _scalar = sys.modules[_SCALAR_NAME]
decode_word, decode_bytes, parse_elf = _scalar.decode_word, _scalar.decode_bytes, _scalar.parse_elf
Instruction = _scalar.Instruction
Rejected = _scalar.Rejected
_FLOW_NAME = "_veyra_native_owner_r1_instruction_flow"
if _FLOW_NAME not in sys.modules:
    _flow_spec = importlib.util.spec_from_file_location(_FLOW_NAME, Path(__file__).with_name("native_flow.py"))
    _flow = importlib.util.module_from_spec(_flow_spec)
    sys.modules[_FLOW_NAME] = _flow
    _flow_spec.loader.exec_module(_flow)
else:
    _flow = sys.modules[_FLOW_NAME]
U64 = (1 << 64) - 1
PAGE = 4096


def need(condition: bool, message: str) -> None:
    if not condition:
        raise Rejected(message)


def integer(value: Any, label: str, minimum: int, maximum: int) -> int:
    need(type(value) is int and minimum <= value <= maximum, f"{label}: integer outside admitted domain")
    return value


def expect(ins: Instruction, op: str, **fields: Any) -> None:
    need(ins.op == op and all(getattr(ins, key) == value for key, value in fields.items()),
         f"native {op} operand/edge mismatch at {ins.pc:#x} ({ins.op})")


class NativeReader:
    def __init__(self, code: list[Instruction]):
        self.code, self.index = code, 0
        self.labels: dict[str, int] = {}
        self.edges: list[tuple[Instruction, str, bool, bool]] = []
        self.deferred: list[tuple[Instruction, str, dict]] = []
        self.defer = False
        self.sites: dict[int, dict] = {}

    @property
    def pc(self) -> int:
        return self.code[self.index].pc if self.index < len(self.code) else self.code[-1].pc + 4

    def mark(self, label: str) -> int:
        need(label not in self.labels, "duplicate derived native label")
        self.labels[label] = self.pc
        return self.pc

    def take(self, op: str, **fields: Any) -> Instruction:
        need(self.index < len(self.code), "truncated native ownership recipe")
        ins = self.code[self.index]
        if self.defer:
            self.deferred.append((ins, op, fields))
        else:
            expect(ins, op, **fields)
        self.index += 1
        return ins

    def branch(self, label: str, cond: int | None = None) -> None:
        ins = self.take("b" if cond is None else "b_cond", **({} if cond is None else {"cond": cond}))
        self.edges.append((ins, label, False, self.defer))

    def call(self, name: str) -> None:
        self.edges.append((self.take("bl"), name, True, self.defer))

    def constant(self, reg: int, value: int | None = None) -> Instruction:
        fields = {"rd": reg, "shift": 0}
        if value is not None:
            fields["imm"] = value
        return self.take("movz", **fields)

    def move(self, rd: int, rm: int) -> None:
        self.take("mov_reg", rd=rd, rm=rm)

    def immediate(self, op: str, rd: int, rn: int, imm: int, flags: bool = False) -> Instruction:
        return self.take(op, rd=rd, rn=rn, imm=imm, flags=flags)

    def size_constant(self, name: str) -> int:
        lo = self.take("movz", rd=15, shift=0)
        hi = self.take("movk", rd=15, shift=16)
        for ins, suffix in ((lo, "lo16"), (hi, "hi16")):
            kind = ("frame_F_" if name == "F" else "headroom_E_") + suffix
            self.sites[ins.pc] = dict(kind=kind, value=ins.imm, target=f"main:{name}", target_rva=None, pair=f"main:{name}")
        return lo.imm | hi.imm << 16

    def resolve(self, *, scaffold_only: bool = False) -> None:
        if not scaffold_only:
            for ins, op, fields in self.deferred:
                expect(ins, op, **fields)
        for ins, label, call, deferred in self.edges:
            if scaffold_only and deferred:
                continue
            need(ins.target == self.labels[label], f"native edge at {ins.pc:#x} does not reach required {label}")
            kind = "call26" if call else ("branch_cond19" if ins.op == "b_cond" else "branch26")
            self.sites[ins.pc] = dict(kind=kind, value=ins.target - ins.pc,
                                      target=("function:" if call else "main:") + label,
                                      target_rva=ins.target, pair=None)


def check_authority_types(manifest: dict) -> None:
    """JSON numbers are not an integer authority language: reject bool/float aliases.

    This covers every numeric field used in equality, range, layout or patch
    authorization. operations and stats are deliberately never read.
    """
    for key in ("N", "K", "B", "F", "E", "entry", "text_rva", "text_size", "ro_size"):
        integer(manifest.get(key), f"manifest {key}", 0, U64)
    homes, labels, functions, fixups = (manifest.get(k) for k in ("homes", "labels", "functions", "fixups"))
    need(type(homes) is dict and type(labels) is dict, "homes/labels must be objects")
    for group, values in (("homes", homes), ("labels", labels)):
        for key, value in values.items():
            need(type(key) is str, f"{group} name is not a string")
            integer(value, f"{group}.{key}", 0, U64)
    need(type(functions) is list, "functions must be an array")
    for f in functions:
        need(type(f) is dict, "function is not an object")
        integer(f.get("start"), "function start", 0, U64)
        integer(f.get("end"), "function end", 0, U64)
    need(type(fixups) is list, "fixups must be an array")
    for f in fixups:
        need(type(f) is dict, "fixup is not an object")
        for key in ("offset", "site_rva", "mask", "scale", "min", "max", "value"):
            integer(f.get(key), f"fixup {key}", -U64, U64)
        need(type(f.get("signed")) is bool, "fixup signed must be a bool")
        if f.get("target_rva") is not None:
            integer(f["target_rva"], "fixup target_rva", 0, U64)


def check_fixups(fixups: Any, sites: dict[int, dict]) -> None:
    need(type(fixups) is list, "typed fixup list is missing")
    specs = {"headroom_E_lo16": (0x001fffe0, False, 1, 0, 65535),
             "headroom_E_hi16": (0x001fffe0, False, 1, 0, 65535),
             "frame_F_lo16": (0x001fffe0, False, 1, 0, 65535),
             "frame_F_hi16": (0x001fffe0, False, 1, 0, 65535),
             "branch_cond19": (0x00ffffe0, True, 4, -(1 << 20), (1 << 20) - 4),
             "branch26": (0x03ffffff, True, 4, -(1 << 27), (1 << 27) - 4),
             "call26": (0x03ffffff, True, 4, -(1 << 27), (1 << 27) - 4)}
    seen = set()
    for f in fixups:
        need(type(f) is dict, "fixup is not an object")
        pc = integer(f.get("site_rva"), "fixup PC", PAGE, PAGE + 4096)
        need(pc in sites and pc not in seen, "unrecognized, duplicate or overlapping patch site")
        site = sites[pc]
        for key in ("kind", "value", "target", "target_rva", "pair"):
            need(f.get(key) == site[key], f"fixup {key} disagrees with final native field/identity")
        spec = specs[site["kind"]]
        need(type(f.get("signed")) is bool and type(f.get("value")) is int
             and tuple(f.get(k) for k in ("mask", "signed", "scale", "min", "max")) == spec,
             "typed fixup mask/range/scaling/signedness mismatch")
        need(f.get("section") == "text" and f.get("offset") == pc - PAGE, "typed fixup coordinate mismatch")
        need(spec[3] <= site["value"] <= spec[4] and site["value"] % spec[2] == 0,
             "decoded native field is not representable")
        seen.add(pc)
    need(seen == set(sites), "typed fixup coverage is incomplete")


def verify_image(elf: bytes, manifest: dict) -> dict:
    try:
        return _verify(elf, manifest)
    except _flow.FlowRejected as error:
        return {"accepted": False, "reasons": [str(error)], "rejection_stage": "semantic_flow"}
    except (Rejected, KeyError, TypeError, IndexError, struct.error, OverflowError) as error:
        return {"accepted": False, "reasons": [str(error) or type(error).__name__], "rejection_stage": "profile"}


def _verify(elf: bytes, manifest: dict) -> dict:
    image = parse_elf(elf)
    need(type(manifest) is dict and manifest.get("format") == "veyra-owner-spike-1", "unknown ownership image profile")
    check_authority_types(manifest)
    need(len(image.segments) == 2, "ownership image needs exactly two load segments")
    ro, text = image.segments
    need((ro.offset, ro.vaddr, ro.filesz, ro.memsz, ro.flags) == (0, 0, 176, 176, 4), "unexpected ownership RO layout")
    need((text.offset, text.vaddr, text.flags) == (PAGE, PAGE, 5), "unexpected ownership RX layout")
    need(text.memsz == text.filesz, "ownership RX memory/file extents must match")
    need(image.entry == manifest.get("entry") == PAGE and manifest.get("text_rva") == PAGE
         and manifest.get("text_size") == text.filesz and manifest.get("ro_size") == 176,
         "ownership ELF/manifest extent or entry mismatch")
    N = integer(manifest.get("N"), "slot count N", 1, 8)
    K = integer(manifest.get("K"), "buffer extent K", 16, 256)
    B = integer(manifest.get("B"), "main ceiling B", 128, 1048576)
    need(K % 16 == 0 and B % 16 == 0, "buffer extent/ceiling alignment mismatch")
    r = NativeReader(decode_bytes(image.at(PAGE, text.filesz, 5), PAGE))
    functions: list[dict] = []
    main_start = r.mark("main")
    E = r.size_constant("E")
    r.immediate("add_imm", 16, 31, 0)
    r.take("sub_reg", rd=16, rn=16, rm=28, shift=0, flags=True)
    r.branch("stack_abort", 3)
    r.take("sub_reg", rd=31, rn=16, rm=15, shift=0, flags=True)
    r.branch("stack_abort", 3)
    F = r.size_constant("F")
    r.immediate("sub_imm", 15, 15, 16)
    r.take("stp", rd=29, rt2=30, rn=31, imm=-16, mode="pre")
    r.immediate("add_imm", 29, 31, 0)
    r.take("sub_reg", rd=16, rn=29, rm=15, shift=0, flags=False)
    r.immediate("add_imm", 31, 16, 0)
    for reg in range(19, 27):
        r.take("stur", rd=reg, rn=29, imm=-8 * (reg - 18))
    r.mark("body_start")
    r.defer = True  # Decode first; actual body transfer must precede operand-template admission.
    r.move(19, 0)
    r.immediate("add_imm", 20, 19, 16)
    r.move(22, 1)
    r.move(24, 2)
    r.constant(23, 0)
    r.constant(26, 0)
    r.mark("take")
    r.immediate("sub_imm", 31, 22, N, True)
    r.branch("fail_index", 2)
    r.take("add_reg", rd=15, rn=20, rm=22, shift=4, flags=False)
    r.take("ldr", rd=16, rn=15, imm=0)
    r.immediate("sub_imm", 31, 16, 1, True)
    r.branch("fail_empty", 1)
    r.take("ldr", rd=21, rn=15, imm=8)
    r.take("str", rd=31, rn=15, imm=0)
    r.mark("view")
    r.move(9, 21)
    r.constant(10, K)
    r.mark("ptr")
    r.immediate("sub_imm", 31, 24, K - 8, True)
    r.branch("fail_offset", 8)
    r.take("add_reg", rd=11, rn=21, rm=24, shift=0, flags=False)
    r.mark("spill_view")
    r.take("stur", rd=9, rn=29, imm=-72)
    r.take("stur", rd=10, rn=29, imm=-80)
    r.mark("spill_ptr")
    r.take("stur", rd=11, rn=29, imm=-88)
    r.mark("overwrite_offset")
    overwrite = r.constant(24)
    r.mark("call_clobber")
    r.call("clobber")
    r.mark("reload_view")
    r.take("ldur", rd=9, rn=29, imm=-72)
    r.take("ldur", rd=10, rn=29, imm=-80)
    r.mark("reload_ptr")
    r.take("ldur", rd=11, rn=29, imm=-88)
    r.mark("read")
    r.take("ldr", rd=23, rn=11, imm=0)
    r.mark("end_view")
    r.take("nop")
    r.mark("put")
    r.take("add_reg", rd=15, rn=20, rm=22, shift=4, flags=False)
    r.take("str", rd=21, rn=15, imm=8)
    r.constant(16, 1)
    r.take("str", rd=16, rn=15, imm=0)
    r.constant(24, 0)
    r.mark("cleanup")
    r.mark("cleanup_entry")
    r.constant(25, 0)
    r.mark("loop")
    r.immediate("sub_imm", 31, 25, N, True)
    r.branch("finished", 2)
    r.take("add_reg", rd=15, rn=20, rm=25, shift=4, flags=False)
    r.take("ldr", rd=16, rn=15, imm=0)
    r.immediate("sub_imm", 31, 16, 0, True)
    r.branch("next", 0)
    r.take("ldr", rd=21, rn=15, imm=8)
    r.take("str", rd=31, rn=15, imm=0)
    r.move(0, 21)
    r.call("release")
    r.immediate("add_imm", 26, 26, 1)
    r.mark("next")
    r.immediate("add_imm", 25, 25, 1)
    r.branch("loop")
    r.mark("finished")
    r.move(0, 20)
    r.call("release")
    r.mark("return")
    r.move(0, 23)
    r.move(1, 24)
    r.move(2, 26)
    r.branch("epilogue")
    r.mark("epilogue")
    r.defer = False
    for reg in range(19, 27):
        r.take("ldur", rd=reg, rn=29, imm=-8 * (reg - 18))
    r.immediate("add_imm", 31, 29, 0)
    r.take("ldp", rd=29, rt2=30, rn=31, imm=16, mode="post")
    r.take("ret", rn=30)
    r.defer = True
    for label, status in (("fail_index", 1), ("fail_empty", 2)):
        r.mark(label)
        r.constant(24, status)
        r.constant(23, 0)
        r.branch("cleanup_entry")
    r.mark("fail_offset")
    r.constant(24, 3)
    r.constant(23, 0)
    r.move(0, 21)
    r.call("release")
    r.immediate("add_imm", 26, 26, 1)
    r.branch("cleanup_entry")
    r.mark("stack_abort")
    r.defer = False
    r.take("brk", imm=0x51)
    functions.append(dict(name="main", start=main_start, end=r.pc))

    for name in ("clobber", "release"):
        start = r.mark(name)
        r.take("stp", rd=29, rt2=30, rn=31, imm=-16, mode="pre")
        r.immediate("add_imm", 29, 31, 0)
        r.mark(name + "_body")
        r.defer = True
        if name == "clobber":
            for reg in range(18):
                r.constant(reg, 0xC000 + reg)
        else:
            r.immediate("sub_imm", 15, 0, 16)
            r.take("str", rd=31, rn=15, imm=0)
            r.take("ldr", rd=16, rn=15, imm=8)
            r.immediate("add_imm", 16, 16, 1)
            r.take("str", rd=16, rn=15, imm=8)
            r.constant(0, 0)
        r.mark(name + "_epilogue")
        r.defer = False
        r.immediate("add_imm", 31, 29, 0)
        r.take("ldp", rd=29, rt2=30, rn=31, imm=16, mode="post")
        r.take("ret", rn=30)
        functions.append(dict(name=name, start=start, end=r.pc))
    need(r.index == len(r.code), "unclassified executable bytes after closed ownership module")
    r.resolve(scaffold_only=True)
    canonical_F = ((16 + 8 * 8 + 3 * 8 + 15) // 16) * 16
    need(F == canonical_F == manifest.get("F") and E == F + 16 == manifest.get("E")
         and E <= B and F + 16 <= B,
         "actual F/E/credited helper ceiling disagreement")
    need(manifest.get("homes") == {"view_base": 72, "view_length": 80, "ptr": 88}, "typed homes disagree with native frame slots")
    need(all(64 < offset <= F - 16 for offset in (72, 80, 88)), "typed homes overlap saves or exceed F")
    need(manifest.get("functions") == functions, "function metadata does not partition exact main/helper entries")
    need(manifest.get("labels") == r.labels, "proposed labels do not match independently reconstructed blocks")
    flow = _flow.analyze(r.code, r.labels, functions, N, K, F)
    # Semantic flow has already consumed actual register/address/branch/call
    # operands. The exact template remains the final closed admission boundary.
    r.resolve()
    check_fixups(manifest.get("fixups"), r.sites)
    arena_extent = 16 + 16 * N + N * (K + 16)
    return {"accepted": True, "reasons": [], "format": "veyra-owner-spike-1",
            "instructions": len(r.code), "functions": functions, "labels": r.labels,
            "frame": {"F": F, "E": E, "cleanup_credit": 16, "B": B, "helper_frame": 16},
            "decoded_constants": {"N": N, "K": K, "overwritten_offset_literal": overwrite.imm},
            "typed_entry_precondition": {
                "kind": "caller-established typed arena, not dynamically validated raw bytes",
                "arena_extent": arena_extent, "slot_count": N, "slot_stride": 16, "buffer_extent": K,
                "argument_domains": "I and O are arbitrary u64 values; no O alignment precondition",
                "arena_alignment": "A is 16-byte aligned; slot/provider u64 fields are aligned",
                "provider": "array live=1/count=0; each Full has one unique live=1/count=0 provider; all other blocks inactive/count=0",
                "ownership": "all live initialized buffer owners occur exactly once in Full slots; tags are 0 or 1; Empty payload bits inactive",
                "regions": "arena, provider headers, cells, buffers, image and stack are disjoint as specified; extents nonwrapping",
                "environment": "resident Normal RAM; ordinary unaligned loads enabled/alignment checking disabled; no external observer/mutation",
                "stack": "aligned incoming SP, trusted x28 floor, admitted mapping and initialized FP/LR/preserved registers"},
            **flow,
            "postcondition": "Every nonterminal outcome retires each initial Full buffer and the array exactly once; status/result preserved; x2 counts only buffers",
            "terminal_entry_failure": "BRK #0x51 before any frame/arena write; incoming resources retained",
            "limitations": ["closed operation order and provider representation, not a general compiler/allocator",
                            "executable local-rule derivation, not a mechanized preservation/soundness theorem",
                            "typed input precondition is supplied by caller; invalid raw arenas are outside scope",
                            "single-threaded resident memory; no exceptions, concurrency or OS guarantees",
                            "scalar decoder/ELF parser reused; external ISA execution evidence reported separately"]}


def main() -> None:
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("elf", type=Path)
    p.add_argument("manifest", type=Path)
    args = p.parse_args()
    result = verify_image(args.elf.read_bytes(), json.loads(args.manifest.read_text()))
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["accepted"] else 1)


if __name__ == "__main__":
    main()
