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
    profile = manifest.get("format")
    need(type(profile) is str and profile in ("veyra-scalar-spike-1", "veyra-scalar-spike-2"),
         "unknown manifest profile")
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
        leaf = "entry_recipe" in f
        if leaf:
            need(type(f["entry_recipe"]) is str and f["entry_recipe"] == "leaf16-v1",
                 f"{name} has an unknown entry recipe")
            need(f.get("bank") == "bank0", f"{name}: leaf16-v1 requires helper-free bank0")
        saved, available = _bank(f.get("bank"))
        nsave = len(saved)
        # The opt-in recipe has an F=16 frame fixed before the source body.
        # Reconstruct the canonical E constant from actual bytes; metadata never
        # selects a shorter guard, omits a high chunk, or grants frame storage.
        entry_words = 14 + nsave
        if leaf:
            need(len(code) >= 18, f"{name} is too short for leaf16-v1 entry/return")
            expect(code[0], "movz", rd=15, shift=0)
            E = code[0].imm
            chunks = 1
            if code[1].op == "movk":
                expect(code[1], "movk", rd=15, shift=16)
                need(code[1].imm > 0, f"{name}: leaf16-v1 forbids a redundant zero high E chunk")
                E |= code[1].imm << 16
                chunks = 2
            entry_words = chunks + 7
        need(len(code) >= entry_words + 6 + nsave + 4, f"{name} is too short for guarded entry/return")
        body_start = start + entry_words * 4
        abort = end - 4
        epilogue = end - (nsave + 4) * 4
        overflow = epilogue - 12
        ret_start = overflow - 12
        need(ret_start >= body_start, f"{name} has no body/return extent")
        need(f.get("body_start") == body_start and f.get("overflow") == overflow and f.get("epilogue") == epilogue and f.get("stack_abort") == abort,
             f"{name} proposed protection/return boundaries disagree with decoded layout")
        if leaf:
            expect(code[chunks], "add_imm", rd=16, rn=31, imm=0, flags=False)
            expect(code[chunks + 1], "sub_reg", rd=16, rn=16, rm=28, shift=0, flags=True)
            expect(code[chunks + 2], "b_cond", cond=3, target=abort)
            expect(code[chunks + 3], "sub_reg", rd=31, rn=16, rm=15, shift=0, flags=True)
            expect(code[chunks + 4], "b_cond", cond=3, target=abort)
            expect(code[chunks + 5], "stp", rd=29, rt2=30, rn=31, imm=-16, mode="pre")
            expect(code[chunks + 6], "add_imm", rd=29, rn=31, imm=0, flags=False)
            F = 16  # Derived from the exact sole SP-decrement/store above.
            integer(f.get("F"), f"{name} fixed leaf frame", 16, 16)
            integer(f.get("E"), f"{name} fixed leaf headroom", 16, MAX_FRAME + 16)
        else:
            E = _chunks(code, 0, 15)
            expect(code[2], "add_imm", rd=16, rn=31, imm=0, flags=False)
            expect(code[3], "sub_reg", rd=16, rn=16, rm=28, shift=0, flags=True)
            expect(code[4], "b_cond", cond=3, target=abort)
            expect(code[5], "sub_reg", rd=31, rn=16, rm=15, shift=0, flags=True)
            expect(code[6], "b_cond", cond=3, target=abort)
            F = _chunks(code, 7, 15)
            expect(code[9], "sub_imm", rd=15, rn=15, imm=16, flags=False)
            expect(code[10], "stp", rd=29, rt2=30, rn=31, imm=-16, mode="pre")
            expect(code[11], "add_imm", rd=29, rn=31, imm=0, flags=False)
            expect(code[12], "sub_reg", rd=16, rn=29, rm=15, shift=0, flags=False)
            expect(code[13], "add_imm", rd=31, rn=16, imm=0, flags=False)
            for j, reg in enumerate(saved):
                expect(code[14 + j], "stur", rd=reg, rn=29, imm=-8 * (j + 1))
        K = integer(f.get("K"), f"{name} cleanup credit", 0, MAX_FRAME)
        B = integer(f.get("B"), f"{name} ceiling", 16, 16 * MAX_FRAME)
        need(F % 16 == K % 16 == B % 16 == 0 and 16 + nsave * 8 <= F <= MAX_FRAME,
             f"{name} frame/credit/ceiling alignment or range violation")
        need(E == F + K <= 2 * MAX_FRAME and E <= B,
             f"{name} F/E separation, credit equation or admission ceiling violation")
        need(f.get("F") == F and f.get("E") == E, f"{name} final F/E materializations disagree with metadata")
        if not leaf:
            for j, (kind, value) in enumerate((("headroom_E_lo16", E & 65535), ("headroom_E_hi16", E >> 16))):
                native_sites[start + j * 4] = {"kind": kind, "value": value, "target_rva": None,
                                             "target": f"{name}:E", "pair": f"{name}:E"}
            for j, (kind, value) in enumerate((("frame_F_lo16", F & 65535), ("frame_F_hi16", F >> 16))):
                native_sites[start + (7 + j) * 4] = {"kind": kind, "value": value, "target_rva": None,
                                                   "target": f"{name}:F", "pair": f"{name}:F"}
        locals_ = f.get("locals")
        need(type(locals_) is list, f"{name} locals are not a list")
        if leaf:
            need(not locals_, f"{name}: leaf16-v1 has no local storage")
        local_offsets: set[int] = set()
        local_names: set[str] = set()
        next_offset = nsave * 8 + 8
        for local in locals_:
            need(type(local) is dict, "local declaration is not an object")
            size = integer(local.get("size"), "local size", 8, MAX_FRAME)
            local_name = local.get("name")
            need(type(local_name) is str and local_name and local_name not in local_names and size % 8 == 0,
                 "invalid local name or cell-alignment")
            need(local.get("first_offset") == next_offset, "local extents overlap or skip their canonical allocation")
            need(next_offset + size - 8 <= F - 16, "declared locals exceed actual allocated frame")
            local_names.add(local_name)
            local_offsets.update(range(next_offset, next_offset + size, 8))
            next_offset += size
        canonical_F = ((16 + nsave * 8 + sum(local["size"] for local in locals_) + 15) // 16) * 16
        need(F == canonical_F, f"{name} actual F is not the independently accumulated frame extent")
        need(all(8 * nsave < off <= F - 16 for off in local_offsets), "local access authority exceeds F or overlaps saves")
        carries = f.get("carries")
        need(type(carries) is dict and all(type(k) is str and k for k in carries), "invalid carry map")
        registers = list(carries.values())
        need(all(type(r) is int for r in registers) and registers == available[:len(registers)],
             "carry map violates fixed header-selected bank")
        allowed = set(registers)
        initialized: set[int] = set()
        cells_initialized: set[int] = set()
        calls: list[dict] = []
        args_available = True

        def reg_read(r: int | None) -> None:
            need(r in initialized, f"{name}: read of uninitialized/noncarry x{r}")

        def reg_write(r: int | None) -> None:
            need(r in allowed, f"{name}: write outside declared carry bank x{r}")
            initialized.add(r)

        def local_access(ins: Instruction, off: int, load: bool) -> None:
            need(off in local_offsets, f"{name}: memory access is outside a declared local cell or overlaps frame saves")
            if load:
                need(off in cells_initialized, f"{name}: uninitialized local read at FP-{off}")
                reg_write(ins.rd)
            else:
                reg_read(ins.rd)
                cells_initialized.add(off)

        pc = body_start
        while pc < ret_start:
            ins = bypc[pc]
            remain = (ret_start - pc) // 4
            if ins.op == "mov_reg" and ins.rd in allowed:
                need(ins.rm in (0, 1) and args_available, f"{name}: invalid argument carry initialization")
                reg_write(ins.rd)
                pc += 4
            elif ins.op == "movz" and ins.rd in allowed:
                need(remain >= 4, "truncated carry literal")
                _chunks([bypc[pc + 4 * j] for j in range(4)], 0, ins.rd, 4)
                reg_write(ins.rd)
                pc += 16
            elif ins.op == "add_reg":
                need(remain >= 2, "truncated checked add")
                expect(ins, "add_reg", flags=True, shift=0)
                reg_read(ins.rn)
                reg_read(ins.rm)
                reg_write(ins.rd)
                expect(bypc[pc + 4], "b_cond", cond=2, target=overflow)
                pc += 8
            elif ins.op in ("stur", "ldur"):
                expect(ins, ins.op, rn=29)
                local_access(ins, -ins.imm, ins.op == "ldur")
                pc += 4
            elif ins.op == "movz" and ins.rd == 15:
                need(remain >= 4, "truncated large-local address recipe")
                seq = [bypc[pc + j * 4] for j in range(4)]
                off = _chunks(seq, 0, 15)
                need(off > 256, "noncanonical large-local address recipe")
                expect(seq[2], "sub_reg", rd=16, rn=29, rm=15, shift=0, flags=False)
                need(seq[3].op in ("str", "ldr"), "large-local recipe has unsupported access")
                expect(seq[3], seq[3].op, rn=16, imm=0)
                local_access(seq[3], off, seq[3].op == "ldr")
                pc += 16
            elif ins.op == "mov_reg" and ins.rd == 0:
                need(f["bank"] != "bank0", "helper-free bank0 contains a call")
                need(remain >= 6, "truncated call recipe")
                reg_read(ins.rm)
                second = bypc[pc + 4]
                expect(second, "mov_reg", rd=1)
                reg_read(second.rm)
                transfer = bypc[pc + 8]
                if transfer.op == "bl":
                    need(transfer.target in fn_by_start, "direct call does not name an admitted entry")
                    target = fn_by_start[transfer.target]
                    need(F + target["B"] <= B, f"{name}: direct call exceeds finite stack ceiling")
                    call = {"kind": "direct", "pc": transfer.pc, "target": target["name"]}
                    tail = pc + 12
                else:
                    need(remain >= 10, "truncated relative CodeRef recipe")
                    expect(transfer, "adrp", rd=15)
                    low = bypc[pc + 12]
                    expect(low, "add_imm", rd=15, rn=15, flags=False)
                    need(0 <= low.imm <= 4095, "CodeRef ADD is not a low-12-bit field")
                    cell = transfer.target + low.imm
                    need(cell in cell_info, "CodeRef cell does not belong to a validated immutable table")
                    t, index, target_rva = cell_info[cell]
                    expect(bypc[pc + 16], "ldrsw", rd=16, rn=15, imm=0)
                    expect(bypc[pc + 20], "add_reg", rd=17, rn=15, rm=16, shift=0, flags=False)
                    expect(bypc[pc + 24], "blr", rn=17)
                    need(F + t["B"] <= B, f"{name}: indirect call exceeds table stack ceiling")
                    call = {"kind": "indirect", "pc": pc + 24, "table": t["name"], "index": index}
                    native_sites[transfer.pc] = {"kind": "adrp21", "value": (cell & ~4095) - (transfer.pc & ~4095), "target_rva": cell,
                                                "target": f"cell:{t['name']}:{index}", "pair": f"{name}:adrp:{transfer.pc}"}
                    native_sites[low.pc] = {"kind": "add_lo12", "value": cell & 4095, "target_rva": cell,
                                           "target": f"cell:{t['name']}:{index}", "pair": f"{name}:adrp:{transfer.pc}"}
                    tail = pc + 28
                expect(bypc[tail], "sub_imm", rd=31, rn=1, imm=0, flags=True)
                expect(bypc[tail + 4], "b_cond", cond=1, target=epilogue)
                result = bypc[tail + 8]
                expect(result, "mov_reg", rm=0)
                reg_write(result.rd)
                calls.append(call)
                args_available = False
                pc = tail + 12
            else:
                raise Rejected(f"{name}: instruction at {pc:#x} is outside admitted body recipes")
            need(pc <= ret_start, "body recipe crosses the shared return region")
        need(initialized == allowed, f"{name}: carry claims are not established by native initialization")
        ret = bypc[ret_start]
        expect(ret, "mov_reg", rd=0)
        reg_read(ret.rm)
        expect(bypc[ret_start + 4], "movz", rd=1, imm=0, shift=0)
        expect(bypc[ret_start + 8], "b", target=epilogue)
        expect(bypc[overflow], "movz", rd=0, imm=0, shift=0)
        expect(bypc[overflow + 4], "movz", rd=1, imm=1, shift=0)
        expect(bypc[overflow + 8], "b", target=epilogue)
        for j, reg in enumerate(saved):
            expect(bypc[epilogue + 4 * j], "ldur", rd=reg, rn=29, imm=-8 * (j + 1))
        restore = epilogue + nsave * 4
        expect(bypc[restore], "add_imm", rd=31, rn=29, imm=0, flags=False)
        expect(bypc[restore + 4], "ldp", rd=29, rt2=30, rn=31, imm=16, mode="post")
        expect(bypc[restore + 8], "ret", rn=30)
        expect(bypc[abort], "brk", imm=0x51)
        need(type(f.get("calls")) is list, "call metadata is not a list")
        # Compare the rederived call graph; helper-free and all failure edges
        # were already checked from the final bytes above.
        need(f["calls"] == calls, f"{name}: declared calls disagree with actual native call sites")
        recognized_calls.extend(calls)
        for ins in code:
            if ins.op in ("b_cond", "b", "bl"):
                if ins.op == "bl":
                    target_name = "function:" + fn_by_start[ins.target]["name"]
                else:
                    label = {abort: "stack_abort", overflow: "overflow", epilogue: "epilogue"}.get(ins.target)
                    need(label is not None, "branch escaped canonical protection/return successors")
                    target_name = name + ":" + label
                native_sites[ins.pc] = {"kind": {"b_cond": "branch_cond19", "b": "branch26", "bl": "call26"}[ins.op],
                                        "value": ins.target - ins.pc, "target_rva": ins.target,
                                        "target": target_name, "pair": None}
        derived.append({"name": name, "start": start, "end": end, "bank": f["bank"],
                        "F": F, "K": K, "E": E, "B": B, "locals_bytes": sum(x["size"] for x in locals_),
                        "calls": calls, "instructions": len(code)})
        if leaf:
            derived[-1]["entry_recipe"] = "leaf16-v1"

    # Every admitted branch is part of a recognized protection/return recipe.
    # Re-derive immediate sites, allowing no metadata proposal to alter opcode,
    # operand, anchor, instruction boundary, or target authority.
    for cell, (_, _, target) in cell_info.items():
        native_sites[cell] = {"kind": "rel32", "value": target - cell, "target_rva": target,
                             "target": "function:" + fn_by_start[target]["name"], "pair": None}
    if profile == "veyra-scalar-spike-1":
        _check_fixups(manifest.get("fixups"), native_sites, bypc, image)
    else:
        _check_compact_fixups(manifest.get("fixups"), native_sites, bypc, image)
    return {"accepted": True, "reasons": [], "entry": image.entry,
            "functions": derived, "tables": len(tables), "instructions": len(allcode),
            "calls": len(recognized_calls), "image_bytes": len(elf),
            "coverage": ["closed ELF load map", "final A64 operand decoding", "guarded F/E separation",
                         "fixed-bank/FP/LR/x28 discipline", "initialized local cells", "checked unsigned add",
                         "finite direct/CodeRef call contracts", "same-cell signed rel32 constructor"],
            "limitations": ["experimental Python checker; no machine-checked proof",
                            "static constant-index CodeRefs only; no dynamic indices/heap/credited entries",
                            "internal ABI fixture, not a Linux process entry",
                            "interpreter and checker share this decoder"]}


def _check_fixups(fixups: Any, sites: dict, bypc: dict, image: Image) -> None:
    need(type(fixups) is list, "fixups are not a list")
    masks = {"frame_F_lo16": 0x001fffe0, "frame_F_hi16": 0x001fffe0,
             "headroom_E_lo16": 0x001fffe0, "headroom_E_hi16": 0x001fffe0,
             "branch_cond19": 0x00ffffe0, "branch26": 0x03ffffff, "call26": 0x03ffffff,
             "adrp21": 0x60ffffe0, "add_lo12": 0x003ffc00, "rel32": 0xffffffff}
    domains = {"branch_cond19": (True, 4, -(1 << 20), (1 << 20) - 4),
               "branch26": (True, 4, -(1 << 27), (1 << 27) - 4),
               "call26": (True, 4, -(1 << 27), (1 << 27) - 4),
               "adrp21": (True, 4096, -(1 << 32), (1 << 32) - 4096),
               "add_lo12": (False, 1, 0, 4095),
               "rel32": (True, 1, -(1 << 31), (1 << 31) - 1)}
    seen: set[int] = set()
    for proposal in fixups:
        need(type(proposal) is dict, "fixup is not an object")
        pc = integer(proposal.get("site_rva"), "fixup site")
        need(pc in sites and pc not in seen, "unrecognized, duplicate or overlapping fixup site")
        site, kind = sites[pc], proposal.get("kind")
        need(kind == site["kind"] and proposal.get("mask") == masks[kind], "fixup kind/mask changes opcode or operand bits")
        need(type(proposal.get("value")) is int and proposal.get("value") == site["value"], "fixup value disagrees with decoded final bytes")
        domain = domains.get(kind, (False, 1, 0, 65535))
        need(type(proposal.get("signed")) is bool and
             tuple(proposal.get(k) for k in ("signed", "scale", "min", "max")) == domain,
             "fixup signedness, scaling or representable range is invalid")
        need(domain[2] <= site["value"] <= domain[3] and site["value"] % domain[1] == 0,
             "actual final field is not representable by its declared fixup kind")
        need(proposal.get("target") == site["target"] and proposal.get("pair") == site["pair"],
             "fixup producer/consumer pair or symbolic target identity mismatch")
        if "target_rva" in site:
            need(proposal.get("target_rva") == site["target_rva"], "fixup target does not resolve to actual native address")
        section = "ro" if kind == "rel32" else "text"
        need(proposal.get("section") == section and proposal.get("offset") == pc - (PAGE if section == "text" else 0),
             "fixup file/text coordinate disagreement")
        seen.add(pc)
    need(seen == set(sites), "fixup list does not cover every admitted patch site")


# Manifest-2's closed schema is defined in FORMAT.md. These definitions belong
# to the checker, independently of the emitter's encoder/packing implementation.
# Each tuple is kind, field mask, signed, scale, minimum, maximum, section.
_COMPACT_KINDS = (
    ("frame_F_lo16", 0x001fffe0, False, 1, 0, 65535, "text"),
    ("frame_F_hi16", 0x001fffe0, False, 1, 0, 65535, "text"),
    ("headroom_E_lo16", 0x001fffe0, False, 1, 0, 65535, "text"),
    ("headroom_E_hi16", 0x001fffe0, False, 1, 0, 65535, "text"),
    ("branch_cond19", 0x00ffffe0, True, 4, -(1 << 20), (1 << 20) - 4, "text"),
    ("branch26", 0x03ffffff, True, 4, -(1 << 27), (1 << 27) - 4, "text"),
    ("call26", 0x03ffffff, True, 4, -(1 << 27), (1 << 27) - 4, "text"),
    ("adrp21", 0x60ffffe0, True, 4096, -(1 << 32), (1 << 32) - 4096, "text"),
    ("add_lo12", 0x003ffc00, False, 1, 0, 4095, "text"),
    ("rel32", 0xffffffff, True, 1, -(1 << 31), (1 << 31) - 1, "ro"),
)


def _check_compact_fixups(fixups: Any, sites: dict, bypc: dict, image: Image) -> None:
    """Check compact proposals directly against independently decoded sites.

    No verbose proposal list is reconstructed and no emitter helper is used.
    Strict ordering plus equal cardinality and membership establish exact site
    coverage. Schema constants cannot be overridden by candidate metadata.
    """
    need(type(fixups) is dict and set(fixups) == {"format", "symbols", "records"},
         "compact fixup object has missing or extra fields")
    need(type(fixups["format"]) is str and fixups["format"] == "veyra-scalar-fixups-2",
         "unknown compact fixup schema")
    symbols, records = fixups["symbols"], fixups["records"]
    need(type(records) is list and len(records) == len(sites),
         "compact fixup records do not cover every admitted patch site")
    need(type(symbols) is list and 0 < len(symbols) <= 2 * len(sites)
         and all(type(s) is str and s for s in symbols), "invalid compact symbol pool")
    need(symbols == sorted(set(symbols)), "compact symbols must be sorted and unique")
    used_symbols: set[int] = set()
    previous = -1
    for row in records:
        need(type(row) is list and len(row) == 6, "compact fixup record must have six fields")
        pc = integer(row[0], "compact fixup site")
        need(pc > previous and pc % 4 == 0 and pc in sites,
             "compact sites must be increasing, unique, aligned and recognized")
        previous = pc
        kind_id = integer(row[1], "compact fixup kind", 0, len(_COMPACT_KINDS) - 1)
        target_id = integer(row[2], "compact target symbol", 0, len(symbols) - 1)
        kind, mask, signed, scale, minimum, maximum, section = _COMPACT_KINDS[kind_id]
        site = sites[pc]
        need(kind == site["kind"], "compact fixup kind disagrees with decoded native site")
        value = row[5]
        need(type(value) is int and minimum <= value <= maximum and value % scale == 0,
             "compact fixup value is not representable by its kind")
        need(value == site["value"], "compact fixup value disagrees with decoded final bytes")
        need(symbols[target_id] == site["target"], "compact symbolic target identity mismatch")
        used_symbols.add(target_id)
        if site["pair"] is None:
            need(row[4] is None, "compact unpaired site has a pair identity")
        else:
            pair_id = integer(row[4], "compact pair symbol", 0, len(symbols) - 1)
            need(symbols[pair_id] == site["pair"], "compact producer/consumer pair mismatch")
            used_symbols.add(pair_id)
        if site.get("target_rva") is not None:
            target = integer(row[3], "compact target RVA")
            need(target == site["target_rva"], "compact target does not resolve to actual native address")
        else:
            need(row[3] is None, "compact frame field must not claim a target RVA")

        # Section and offset are fixed by kind and site, rather than duplicated
        # in every row. The validated ELF map and instruction partition supply
        # their extent/permission obligation. Recheck the actual encoded field
        # against the schema mask without trusting a candidate mask or domain.
        offset = pc - (PAGE if section == "text" else 0)
        need(offset >= 0 and (section == "ro" or pc in bypc),
             "compact fixup has an invalid section-relative coordinate")
        # Text words were already read from the validated RX span by the
        # decoder. Reuse that exact word instead of copying four bytes again.
        word = (bypc[pc].word if section == "text"
                else struct.unpack("<I", image.at(pc, 4, 4))[0])
        if kind_id <= 3:
            field = value << 5
        elif kind_id == 4:
            field = ((value // 4) & 0x7ffff) << 5
        elif kind_id in (5, 6):
            field = (value // 4) & 0x3ffffff
        elif kind_id == 7:
            pages = (value // 4096) & 0x1fffff
            field = ((pages & 3) << 29) | ((pages >> 2) << 5)
        elif kind_id == 8:
            field = value << 10
        else:
            field = value & 0xffffffff
        need(field & ~mask == 0 and word & mask == field,
             "compact fixed field disagrees with its closed opcode mask")
        # `signed` is a schema property; negative values are admitted only by
        # the corresponding signed range, never by a supplied truthy flag.
        need(signed or value >= 0, "negative value in an unsigned compact field")
    need(used_symbols == set(range(len(symbols))), "compact symbol pool contains unused entries")


def verify_image(elf: bytes, manifest: dict) -> dict:
    """Return a structured rejection instead of trusting malformed certificates."""
    try:
        return _verify(elf, manifest)
    except (Rejected, KeyError, TypeError, IndexError, struct.error, OverflowError) as error:
        return {"accepted": False, "reasons": [str(error) or type(error).__name__]}


def _condition(cond: int, n: bool, z: bool, c: bool, v: bool) -> bool:
    base = (z, c, n, v, c and not z, n == v, n == v and not z, True)[cond >> 1]
    return not base if cond & 1 and cond != 15 else base


def run_image(elf: bytes, manifest: dict, args: tuple[int, int] | list[int] = (0, 0),
              stack_extent: int = 1024 * 1024, *, load_bias: int = 0,
              step_limit: int = 1000000) -> dict:
    """Step actual decoded bytes under the explicitly admitted internal ABI.

    This is an independently written execution model, *not* an independent
    decoder oracle: it intentionally shares decode_word with verify_image.
    Memory is sparse and every stack read must follow a real initialized write.
    The trace records control/terminal events, with the last 64 instruction PCs.
    """
    verification = verify_image(elf, manifest)
    if not verification["accepted"]:
        return {"status": "rejected", "accepted": False, "reasons": verification["reasons"]}
    trace: list[dict] = []
    recent: list[int] = []
    steps = 0
    writes = 0
    try:
        need(isinstance(args, (tuple, list)) and len(args) == 2, "exactly two u64 arguments are required")
        for arg in args:
            integer(arg, "argument")
        integer(stack_extent, "stack extent", 0, 16 * MAX_FRAME)
        need(stack_extent % 16 == 0, "stack extent must preserve incoming SP alignment")
        integer(load_bias, "load bias", 0, (1 << 47) - MAX_IMAGE)
        need(load_bias % PAGE == 0, "load bias must be page-aligned")
        integer(step_limit, "step limit", 1, 10000000)
        image = parse_elf(elf)
        floor = 0x10000000000
        top = floor + stack_extent
        need(load_bias + max(s.end for s in image.segments) <= floor or load_bias >= top,
             "synthetic image and stack mappings overlap")
        sentinel = 0xfffffffffffffff0
        regs = [0x1000 + i for i in range(31)]
        regs[0], regs[1], regs[28], regs[29], regs[30] = args[0], args[1], floor, 0x2929292929292929, sentinel
        original = list(regs)
        sp, pc = top, image.entry + load_bias
        memory: dict[int, int] = {}
        n = z = c = v = False
        pending: list[dict] = []

        def read_reg(reg: int, sp_ok: bool = False) -> int:
            return (sp if sp_ok else 0) if reg == 31 else regs[reg]

        def write_reg(reg: int, value: int, sp_ok: bool = False) -> None:
            nonlocal sp
            value &= U64
            if reg == 31:
                if sp_ok:
                    sp = value
            else:
                regs[reg] = value

        def memory_read(address: int, size: int) -> int:
            need(0 <= address <= U64 and address + size <= U64, "load address overflow")
            if floor <= address and address + size <= top:
                need(address % size == 0, "unaligned stack load")
                need(all(address + j in memory for j in range(size)), "actual uninitialized stack load")
                return int.from_bytes(bytes(memory[address + j] for j in range(size)), "little")
            raw = image.at(address - load_bias, size, 4)
            return int.from_bytes(raw, "little")

        def memory_write(address: int, value: int, size: int) -> None:
            nonlocal writes
            need(floor <= address and address + size <= top, "actual stack write outside floor/top")
            need(address % size == 0, "unaligned stack write")
            for j, byte in enumerate((value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")):
                memory[address + j] = byte
            writes += 1

        def arithmetic(a: int, b: int, subtract: bool, update: bool) -> int:
            nonlocal n, z, c, v
            raw = a - b if subtract else a + b
            result = raw & U64
            if update:
                n, z = bool(result >> 63), result == 0
                c = a >= b if subtract else raw > U64
                v = bool(((a ^ b) & (a ^ result) if subtract else ~(a ^ b) & (a ^ result)) & (1 << 63))
            return result

        while steps < step_limit:
            if pc == sentinel:
                need(not pending, "return escaped with an unclosed call stack")
                need(sp == top and regs[28:31] == original[28:31] and regs[19:27] == original[19:27],
                     "actual return violated SP/floor/FP/LR/bank preservation")
                need(regs[1] in (0, 1) and (regs[1] == 0 or regs[0] == 0), "actual result/failure contract violation")
                status = "overflow" if regs[1] else "ok"
                trace.append({"event": "return", "status": status, "result": regs[0], "sp": sp, "x28": regs[28]})
                return {"status": status, "accepted": True, "result": regs[0], "failure_code": regs[1],
                        "steps": steps, "stack_writes": writes, "sp": sp, "x28": regs[28],
                        "trace": trace, "recent_pcs": recent, "decoder_shared_with_checker": True}
            need(pc % 4 == 0, "execution branched into an instruction interior")
            instruction_bytes = image.at(pc - load_bias, 4, 5)
            ins = decode_word(struct.unpack("<I", instruction_bytes)[0], pc)
            steps += 1
            recent.append(pc)
            if len(recent) > 64:
                recent.pop(0)
            next_pc = pc + 4
            if ins.op == "movz":
                write_reg(ins.rd, ins.imm << ins.shift)
            elif ins.op == "movk":
                old = read_reg(ins.rd)
                write_reg(ins.rd, (old & ~(65535 << ins.shift)) | (ins.imm << ins.shift))
            elif ins.op == "mov_reg":
                write_reg(ins.rd, read_reg(ins.rm))
            elif ins.op in ("add_imm", "sub_imm", "add_reg", "sub_reg", "add_ext", "sub_ext"):
                is_imm = ins.op.endswith("_imm")
                extended = ins.op.endswith("_ext")
                a = read_reg(ins.rn, is_imm or extended)
                b = ins.imm if is_imm else (read_reg(ins.rm) << ins.shift) & U64
                result = arithmetic(a, b, ins.op.startswith("sub"), ins.flags)
                write_reg(ins.rd, result, (is_imm or extended) and not ins.flags)
            elif ins.op in ("stp", "ldp"):
                base = read_reg(ins.rn, True)
                address = base if ins.mode == "post" else base + ins.imm
                if ins.op == "stp":
                    memory_write(address, read_reg(ins.rd), 8)
                    memory_write(address + 8, read_reg(ins.rt2), 8)
                else:
                    first, second = memory_read(address, 8), memory_read(address + 8, 8)
                    write_reg(ins.rd, first)
                    write_reg(ins.rt2, second)
                if ins.mode in ("pre", "post"):
                    write_reg(ins.rn, base + ins.imm, True)
            elif ins.op in ("stur", "ldur", "str", "ldr", "ldrsw"):
                address = read_reg(ins.rn, True) + ins.imm
                if ins.op in ("stur", "str"):
                    memory_write(address, read_reg(ins.rd), 8)
                else:
                    value = memory_read(address, 4 if ins.op == "ldrsw" else 8)
                    write_reg(ins.rd, sign(value, 32) if ins.op == "ldrsw" else value)
            elif ins.op == "b_cond":
                if _condition(ins.cond, n, z, c, v):
                    next_pc = ins.target
                    trace.append({"event": "branch", "pc": pc, "target": next_pc, "cond": ins.cond,
                                  "sp": sp, "x28": regs[28]})
            elif ins.op in ("cbz", "cbnz"):
                if (read_reg(ins.rd) == 0) == (ins.op == "cbz"):
                    next_pc = ins.target
            elif ins.op == "b":
                next_pc = ins.target
            elif ins.op in ("bl", "blr"):
                next_pc = ins.target if ins.op == "bl" else read_reg(ins.rn)
                pending.append({"return": pc + 4, "sp": sp, "floor": regs[28], "fp": regs[29],
                                "bank": list(regs[19:27])})
                regs[30] = pc + 4
                trace.append({"event": "call", "pc": pc, "target": next_pc, "sp": sp, "x28": regs[28],
                              "depth": len(pending)})
            elif ins.op == "ret":
                next_pc = read_reg(ins.rn)
                if pending:
                    expected = pending.pop()
                    need(next_pc == expected["return"] and sp == expected["sp"] and regs[28] == expected["floor"]
                         and regs[29] == expected["fp"] and regs[19:27] == expected["bank"],
                         "actual nested return violated admitted caller continuation")
                    need(regs[1] in (0, 1) and (regs[1] == 0 or regs[0] == 0), "callee result/failure contract violation")
                    trace.append({"event": "callee_return", "pc": pc, "target": next_pc, "sp": sp,
                                  "failure_code": regs[1], "depth": len(pending)})
            elif ins.op in ("adr", "adrp"):
                write_reg(ins.rd, ins.target)
            elif ins.op == "brk":
                trace.append({"event": "terminal_brk", "pc": pc, "immediate": ins.imm, "sp": sp,
                              "x28": regs[28], "depth": len(pending)})
                return {"status": "stack_abort" if ins.imm == 0x51 else "brk", "accepted": True,
                        "result": None, "failure_code": ins.imm, "steps": steps, "stack_writes": writes,
                        "sp": sp, "x28": regs[28], "trace": trace, "recent_pcs": recent,
                        "decoder_shared_with_checker": True}
            elif ins.op != "nop":
                raise Rejected(f"interpreter lacks semantics for {ins.op}")
            need(regs[28] == floor, "actual instruction changed the trusted floor")
            pc = next_pc
        raise Rejected("execution step limit reached")
    except (Rejected, KeyError, TypeError, IndexError, struct.error, OverflowError) as error:
        return {"status": "execution_error", "accepted": True, "reasons": [str(error)],
                "steps": steps, "stack_writes": writes, "trace": trace, "recent_pcs": recent}


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--arg0", type=lambda x: int(x, 0), default=0)
    parser.add_argument("--arg1", type=lambda x: int(x, 0), default=0)
    parser.add_argument("--stack-extent", type=lambda x: int(x, 0), default=MAX_FRAME)
    parser.add_argument("--load-bias", type=lambda x: int(x, 0), default=0)
    args = parser.parse_args()
    elf, manifest = args.elf.read_bytes(), json.loads(args.manifest.read_text())
    result = run_image(elf, manifest, (args.arg0, args.arg1), args.stack_extent, load_bias=args.load_bias) if args.run else verify_image(elf, manifest)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result.get("accepted") and result.get("status") != "execution_error" else 1)


if __name__ == "__main__":
    main()
