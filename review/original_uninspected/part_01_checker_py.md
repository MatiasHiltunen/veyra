# ORIGINAL snapshot: spike/checker.py

Part 01; payload lines 1–322. These are original bytes, not revised code or review conclusions.

Source byte length: 43110; source SHA-256: `98c56004d9e00249d553598f1bcd1810de090e092bf4567ee104c7ef91f64f71`.

Payload encoding: utf-8; payload bytes in this part: 16486; payload SHA-256: `8ec0ebb03ed7ec244c63335901ef96ca507315232d1a850df1f1ff21557b9dcd`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
"""Independent, deliberately narrow final-byte checker for VEYRA v0.5-patch.

This module does not import the source parser, emitter, or its opcode tables. Its
decoder is written from Arm's published instruction bit fields; the literal
fixtures in checker_tests.py are an additional (small) audit aid. This is an
executable experiment, not a proof of the decoder, ISA model, or compiler.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
import json
from pathlib import Path
import struct
from typing import Any

U64 = (1 << 64) - 1
PAGE = 4096
MAX_IMAGE = 64 * 1024 * 1024
MAX_FRAME = 1024 * 1024


class Rejected(ValueError):
    pass


def need(condition: bool, message: str) -> None:
    if not condition:
        raise Rejected(message)


def sign(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


@dataclass(frozen=True)
class Instruction:
    pc: int
    word: int
    op: str
    rd: int | None = None
    rn: int | None = None
    rm: int | None = None
    rt2: int | None = None
    imm: int = 0
    shift: int = 0
    cond: int | None = None
    target: int | None = None
    flags: bool = False
    mode: str = ""
    width: int = 64


def decode_word(word: int, pc: int = 0) -> Instruction:
    """Decode only the published A64 forms needed by this closed experiment.

    SP versus XZR is determined by the instruction class in the interpreter and
    verifier. No attempt is made to accept arbitrary valid A64 instructions.
    """
    need(type(word) is int and 0 <= word <= 0xffffffff, "instruction is not a u32")
    need(type(pc) is int and pc >= 0 and pc % 4 == 0, "instruction PC is unaligned")
    rd, rn, rm = word & 31, (word >> 5) & 31, (word >> 16) & 31
    if word & 0xff800000 in (0xd2800000, 0xf2800000):
        return Instruction(pc, word, "movz" if word >> 29 & 3 == 2 else "movk",
                           rd=rd, imm=(word >> 5) & 0xffff, shift=((word >> 21) & 3) * 16)
    if word & 0xffe0ffe0 == 0xaa0003e0:
        return Instruction(pc, word, "mov_reg", rd=rd, rm=rm)
    if word & 0x9f800000 == 0x91000000:
        return Instruction(pc, word, "sub_imm" if word & (1 << 30) else "add_imm",
                           rd=rd, rn=rn, imm=((word >> 10) & 0xfff) << (12 if word & (1 << 22) else 0),
                           flags=bool(word & (1 << 29)))
    if word & 0x9f200000 == 0x8b000000:
        shift_kind, amount = (word >> 22) & 3, (word >> 10) & 63
        need(shift_kind == 0, f"unsupported shifted arithmetic mode at {pc:#x}")
        return Instruction(pc, word, "sub_reg" if word & (1 << 30) else "add_reg",
                           rd=rd, rn=rn, rm=rm, shift=amount, flags=bool(word & (1 << 29)), mode="lsl")
    if word & 0x9fe00000 == 0x8b200000:
        option, amount = (word >> 13) & 7, (word >> 10) & 7
        need(option == 3 and amount <= 4, f"unsupported extended arithmetic form at {pc:#x}")
        return Instruction(pc, word, "sub_ext" if word & (1 << 30) else "add_ext",
                           rd=rd, rn=rn, rm=rm, shift=amount, flags=bool(word & (1 << 29)), mode="uxtx")
    if word & 0xfe000000 == 0xa8000000:
        mode = (word >> 23) & 3
        need(mode in (1, 2, 3), f"unsupported non-temporal pair form at {pc:#x}")
        return Instruction(pc, word, "ldp" if word & (1 << 22) else "stp",
                           rd=rd, rn=rn, rt2=(word >> 10) & 31,
                           imm=sign((word >> 15) & 127, 7) * 8,
                           mode={1: "post", 2: "offset", 3: "pre"}[mode])
    if word & 0xffe00c00 in (0xf8000000, 0xf8400000):
        return Instruction(pc, word, "ldur" if word & (1 << 22) else "stur",
                           rd=rd, rn=rn, imm=sign((word >> 12) & 0x1ff, 9))
    if word & 0xffc00000 in (0xf9000000, 0xf9400000, 0xb9800000):
        signed_word = word & 0xffc00000 == 0xb9800000
        return Instruction(pc, word, "ldrsw" if signed_word else ("ldr" if word & (1 << 22) else "str"),
                           rd=rd, rn=rn, imm=((word >> 10) & 0xfff) * (4 if signed_word else 8),
                           width=32 if signed_word else 64)
    if word & 0xff000010 == 0x54000000:
        return Instruction(pc, word, "b_cond", cond=word & 15, target=pc + sign((word >> 5) & 0x7ffff, 19) * 4)
    if word & 0x7c000000 == 0x14000000:
        return Instruction(pc, word, "bl" if word & 0x80000000 else "b", target=pc + sign(word & 0x3ffffff, 26) * 4)
    if word & 0x7e000000 == 0x34000000:
        need(bool(word & (1 << 31)), f"32-bit compare branch outside profile at {pc:#x}")
        return Instruction(pc, word, "cbnz" if word & (1 << 24) else "cbz", rd=rd,
                           target=pc + sign((word >> 5) & 0x7ffff, 19) * 4)
    if word & 0xfffffc1f in (0xd63f0000, 0xd65f0000):
        return Instruction(pc, word, "blr" if word & 0xfffffc1f == 0xd63f0000 else "ret", rn=rn)
    if word & 0x9f000000 in (0x10000000, 0x90000000):
        delta = sign((((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3), 21)
        page = bool(word & 0x80000000)
        target = ((pc & ~4095) + (delta << 12)) if page else pc + delta
        return Instruction(pc, word, "adrp" if page else "adr", rd=rd, imm=delta, target=target)
    if word == 0xd503201f:
        return Instruction(pc, word, "nop")
    if word & 0xffe0001f == 0xd4200000:
        return Instruction(pc, word, "brk", imm=(word >> 5) & 0xffff)
    raise Rejected(f"unknown or unsupported A64 word {word:08x} at {pc:#x}")


def decode_bytes(data: bytes, base: int = 0) -> list[Instruction]:
    need(len(data) % 4 == 0, "code length is not a multiple of four")
    return [decode_word(struct.unpack_from("<I", data, i)[0], base + i) for i in range(0, len(data), 4)]


@dataclass(frozen=True)
class Segment:
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    flags: int
    align: int

    @property
    def end(self) -> int:
        return self.vaddr + self.memsz


@dataclass(frozen=True)
class Image:
    data: bytes
    entry: int
    segments: tuple[Segment, ...]

    def at(self, address: int, size: int, permissions: int = 4) -> bytes:
        need(type(address) is int and type(size) is int and address >= 0 and size >= 0,
             "negative or malformed image extent")
        need(address + size <= U64, "image extent arithmetic overflow")
        for s in self.segments:
            if s.vaddr <= address and address + size <= s.vaddr + s.filesz:
                need(s.flags & permissions == permissions, f"wrong mapped permissions at {address:#x}")
                start = s.offset + address - s.vaddr
                return self.data[start:start + size]
        raise Rejected(f"image extent {address:#x}+{size} is not entirely file-backed")


def parse_elf(elf: bytes) -> Image:
    """Parse the complete load-affecting container for the closed static-PIE profile.

    Sections, relocations, PT_INTERP/PT_DYNAMIC, BSS and supplemental program
    headers are deliberately absent in this experiment and therefore rejected.
    """
    need(isinstance(elf, bytes), "ELF input must be immutable bytes")
    need(64 <= len(elf) <= MAX_IMAGE, "ELF size outside compact experiment limits")
    fields = struct.unpack_from("<16sHHIQQQIHHHHHH", elf, 0)
    ident, etype, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = fields
    need(ident == b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
         "ELF must be ELF64 little-endian v1 System V with zero ABI padding")
    need((etype, machine, version, flags) == (3, 183, 1, 0), "ELF must be ET_DYN/AArch64/v1 with no machine flags")
    need((ehsize, phoff, phentsize) == (64, 64, 56), "unexpected ELF/program header dimensions")
    need(1 <= phnum <= 3, "unsupported number of load segments")
    need((shoff, shentsize, shnum, shstrndx) == (0, 0, 0, 0), "sections/relocations are outside this closed image profile")
    phend = phoff + phnum * phentsize
    need(phend <= len(elf), "program headers exceed file")
    need(entry % 4 == 0, "ELF entry is not instruction-aligned")
    segments: list[Segment] = []
    mapped_files: list[tuple[int, int]] = []
    for i in range(phnum):
        ptype, pflags, off, va, pa, fs, ms, align = struct.unpack_from("<IIQQQQQQ", elf, phoff + i * phentsize)
        need(ptype == 1, f"program header {i} is not an admitted PT_LOAD")
        need(pflags in (4, 5), f"segment {i} must be R or RX (no writable image in this experiment)")
        need(align == PAGE and off % PAGE == 0 and va % PAGE == 0, f"segment {i} violates pinned page alignment")
        need(pa == va, f"segment {i} has unsupported physical alias")
        need(0 < fs == ms, f"segment {i} has unsupported empty/zero-fill extent or filesz/memsz mismatch")
        need(off + fs <= len(elf) and va + ms <= MAX_IMAGE, f"segment {i} extent exceeds file/compact image")
        need(off >= phend or (off == 0 and pflags == 4 and fs >= phend), f"segment {i} overlays executable bytes with headers")
        page_low, page_high = va // PAGE, (va + ms + PAGE - 1) // PAGE
        for prior in segments:
            need(page_high <= prior.vaddr // PAGE or page_low >= (prior.end + PAGE - 1) // PAGE,
                 "load segments overlap at mapping granularity")
        for a, b in mapped_files:
            need(off + fs <= a or b <= off, "load segments alias file bytes")
        if segments:
            need(segments[-1].vaddr < va, "PT_LOAD segments are not sorted by virtual address")
        segments.append(Segment(off, va, fs, ms, pflags, align))
        mapped_files.append((off, off + fs))
    need(sum(s.flags == 5 for s in segments) == 1, "exactly one RX text segment is required")
    image = Image(elf, entry, tuple(segments))
    image.at(entry, 4, 5)
    # Unmapped bytes may consist only of the headers and explicit zero padding.
    covered = [(0, phend)] + mapped_files
    cursor = 0
    for start, end in sorted(covered):
        if start > cursor:
            need(not any(elf[cursor:start]), "nonzero unclassified bytes outside admitted ELF regions")
        cursor = max(cursor, end)
    need(cursor == len(elf), "trailing bytes beyond admitted ELF regions")
    return image


def integer(value: Any, label: str, minimum: int = 0, maximum: int = U64) -> int:
    need(type(value) is int and minimum <= value <= maximum, f"{label} is outside its integer domain")
    return value


def expect(ins: Instruction, op: str, **fields: Any) -> None:
    need(ins.op == op and all(getattr(ins, key) == value for key, value in fields.items()),
         f"noncanonical {op} operand/guard at {ins.pc:#x}: {ins.op}")


def _chunks(ins: list[Instruction], i: int, reg: int, count: int = 2) -> int:
    need(i + count <= len(ins), "truncated constant materialization")
    value = 0
    for k in range(count):
        expect(ins[i + k], "movz" if k == 0 else "movk", rd=reg, shift=k * 16)
        value |= ins[i + k].imm << (k * 16)
    return value


def _bank(bank: Any) -> tuple[list[int], list[int]]:
    need(bank in ("bank0", "bank4", "bank8"), "unknown fixed register bank")
    saved = [] if bank == "bank0" else list(range(19, 23 if bank == "bank4" else 27))
    return saved, list(range(9, 15)) if bank == "bank0" else saved


def _verify(elf: bytes, manifest: dict) -> dict:
    image = parse_elf(elf)
    need(type(manifest) is dict, "manifest is not an object")
    need(manifest.get("format") == "veyra-scalar-spike-1", "unknown manifest profile")
    need(len(image.segments) == 2, "scalar profile requires exactly two segments")
    ro, textseg = image.segments
    need((ro.offset, ro.vaddr, ro.flags) == (0, 0, 4) and 176 <= ro.filesz <= PAGE,
         "read-only segment does not match the closed layout")
    need((textseg.offset, textseg.vaddr, textseg.flags) == (PAGE, PAGE, 5),
         "text segment does not match the closed layout")
    need(manifest.get("entry") == image.entry == PAGE, "ELF entry is not the first internal-ABI function")
    need(manifest.get("text_rva") == PAGE and manifest.get("text_size") == textseg.filesz,
         "manifest text extent disagrees with ELF")
    need(manifest.get("ro_size") == ro.filesz, "manifest read-only extent disagrees with ELF")
    allcode = decode_bytes(image.at(PAGE, textseg.filesz, 5), PAGE)
    bypc = {i.pc: i for i in allcode}
    functions = manifest.get("functions")
    need(type(functions) is list and 0 < len(functions) <= len(allcode), "invalid function partition")
    fn_by_start: dict[int, dict] = {}
    fn_by_name: dict[str, dict] = {}
    cursor = PAGE
    derived: list[dict] = []
    for f in functions:
        need(type(f) is dict, "function metadata is not an object")
        name = f.get("name")
        need(type(name) is str and name and name not in fn_by_name, "duplicate or invalid function name")
        start = integer(f.get("start"), f"{name} start")
        end = integer(f.get("end"), f"{name} end")
        need(start == cursor and end % 4 == 0 and 0 < end - start <= 512 * 1024 and end <= textseg.end,
             f"{name} does not form a bounded contiguous instruction partition")
        fn_by_start[start] = f
        fn_by_name[name] = f
        cursor = end
    need(cursor == textseg.end, "unclassified executable bytes after function partition")

    # Each table is decoded from actual immutable bytes. The target's own body
    # and finite ceiling are checked below; names and advertised numbers alone
    # never create callable authority.
    tables = manifest.get("tables")
    need(type(tables) is list, "tables must be a list")
    table_by_name: dict[str, dict] = {}
    cell_info: dict[int, tuple[dict, int, int]] = {}
    cursor = 176
    for t in tables:
        need(type(t) is dict, "table metadata is not an object")
        name = t.get("name")
        need(type(name) is str and name and name not in table_by_name, "duplicate or invalid table name")
        count = integer(t.get("count"), f"table {name} count", 1, (PAGE - 176) // 4)
        ceiling = integer(t.get("B"), f"table {name} ceiling", 16, 16 * MAX_FRAME)
        need(ceiling % 16 == 0 and t.get("start") == cursor, "table alignment/placement/ceiling disagreement")
        need(cursor + count * 4 <= ro.filesz, "table exceeds immutable file-backed segment")
        cells = [cursor + 4 * j for j in range(count)]
        need(t.get("cells") == cells and type(t.get("targets")) is list and len(t["targets"]) == count,
             "table cell/target metadata is malformed")
        for j, cell in enumerate(cells):
            delta = struct.unpack("<i", image.at(cell, 4))[0]
            target = cell + delta
            need(target in fn_by_start, f"rel32 cell {cell:#x} does not name an admitted function entry")
            f = fn_by_start[target]
            need(t["targets"][j] == f["name"], "table target metadata disagrees with signed rel32 bytes")
            need(integer(f.get("B"), "target ceiling", 16, 16 * MAX_FRAME) <= ceiling,
                 "table weakens a target stack ceiling")
            cell_info[cell] = (t, j, target)
        table_by_name[name] = t
        cursor += count * 4
    need(cursor == ro.filesz, "unclassified read-only bytes or incomplete relative table coverage")

    recognized_calls: list[dict] = []
    native_sites: dict[int, dict] = {}
    for f in functions:
        name, start, end = f["name"], f["start"], f["end"]
        code = [bypc[pc] for pc in range(start, end, 4)]
        saved, available = _bank(f.get("bank"))
        nsave = len(saved)
        need(len(code) >= 14 + nsave + 6 + nsave + 4, f"{name} is too short for guarded entry/return")
        body_start = start + (14 + nsave) * 4
        abort = end - 4
        epilogue = end - (nsave + 4) * 4
        overflow = epilogue - 12
        ret_start = overflow - 12
        need(ret_start >= body_start, f"{name} has no body/return extent")
        need(f.get("body_start") == body_start and f.get("overflow") == overflow and f.get("epilogue") == epilogue and f.get("stack_abort") == abort,
             f"{name} proposed protection/return boundaries disagree with decoded layout")
        E = _chunks(code, 0, 15)
        expect(code[2], "add_imm", rd=16, rn=31, imm=0, flags=False)
        expect(code[3], "sub_reg", rd=16, rn=16, rm=28, shift=0, flags=True)
        expect(code[4], "b_cond", cond=3, target=abort)
        expect(code[5], "sub_reg", rd=31, rn=16, rm=15, shift=0, flags=True)
        expect(code[6], "b_cond", cond=3, target=abort)
<!-- PAYLOAD END -->
````
