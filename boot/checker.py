"""Independent exact-image checker for the closed cold pre-MMU boot profile.

No boot emitter, source parser or encoding table is imported. The existing
independent scalar decoder supplies ordinary A64 forms; system/semihost forms
are independently restricted here. ELF permissions are layout classifications
while the MMU is disabled, not hardware protection. See CONTRACT.md.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any

from spike.checker import (Instruction, Image, Segment,
                           Rejected as ScalarRejected, decode_word as _scalar_decode)


FORMAT = "veyra-boot-spike-1"
PLATFORM = "a53-qemu-9.2-pre-mmu"
U64 = (1 << 64) - 1
PAGE = 4096
TEXT = 0x40200000
RO = 0x40201000
VECTOR = 0x40200800
STACK_LOW, STACK_TOP, STACK_FLOOR = 0x40300000, 0x40304000, 0x40300200
RESET_SCTLR = 0x00c50838
RO_SIZE, ELF_SIZE, CODE_WORDS = 256, 8448, 107


class Rejected(ValueError):
    def __init__(self, message: str, stage: str = "recipe"):
        super().__init__(message)
        self.stage = stage


def need(condition: bool, message: str, stage: str = "recipe") -> None:
    if not condition:
        raise Rejected(message, stage)


def integer(value: Any, label: str, low: int = 0, high: int = U64) -> int:
    need(type(value) is int and low <= value <= high,
         f"{label} must be an exact integer in {low}..{high}", "manifest")
    return value


def decode_word(word: int, pc: int = 0) -> Instruction:
    """Decode the admitted scalar forms plus closed A64 system operations.

    MRS/MSR fields are op0/op1/CRn/CRm/op2 with Rt in bits4:0. Immediate
    SPSel/DAIFSet use CRm in bits11:8. HLT has its imm16 in bits20:5.
    Only the canonical ISB SY, WFI and the named registers are recognized.
    """
    need(type(word) is int and 0 <= word <= 0xffffffff,
         "instruction must be an exact u32", "decode")
    need(type(pc) is int and 0 <= pc <= U64 and pc % 4 == 0,
         "instruction PC must be an aligned u64", "decode")
    if word & 0xfffff0ff == 0xd50340df:
        return Instruction(pc, word, "msr_daifset", imm=(word >> 8) & 15)
    if word & 0xfffff0ff == 0xd50040bf:
        return Instruction(pc, word, "msr_spsel", imm=(word >> 8) & 15)
    register = word & 31
    system = word & 0xffffffe0
    if system == 0xd5384240:
        return Instruction(pc, word, "mrs_currentel", rd=register)
    if system == 0xd5381000:
        return Instruction(pc, word, "mrs_sctlr_el1", rd=register)
    if system == 0xd518c000:
        return Instruction(pc, word, "msr_vbar_el1", rn=register)
    if system == 0xd5181040:
        return Instruction(pc, word, "msr_cpacr_el1", rn=register)
    if word == 0xd5033fdf:
        return Instruction(pc, word, "isb")
    if word == 0xd503207f:
        return Instruction(pc, word, "wfi")
    if word & 0xffe0001f == 0xd4400000:
        return Instruction(pc, word, "hlt", imm=(word >> 5) & 0xffff)
    try:
        return _scalar_decode(word, pc)
    except ScalarRejected as exc:
        raise Rejected(str(exc), "decode") from exc


def decode_bytes(data: bytes, base: int = 0) -> list[Instruction]:
    need(type(data) is bytes and len(data) % 4 == 0,
         "code must be immutable whole instruction bytes", "decode")
    return [decode_word(struct.unpack_from("<I", data, off)[0], base + off)
            for off in range(0, len(data), 4)]


def parse_elf(elf: bytes) -> Image:
    """Check every load-affecting field of the fixed physical ET_EXEC image."""
    need(type(elf) is bytes and len(elf) == ELF_SIZE,
         f"boot ELF must contain exactly {ELF_SIZE} immutable bytes", "container")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", elf, 0)
    expected_header = (b"\x7fELF\x02\x01\x01" + bytes(9), 2, 183, 1, TEXT,
                       64, 0, 0, 64, 56, 2, 0, 0, 0)
    need(header == expected_header,
         "boot ELF header differs from the closed ET_EXEC/AArch64 load contract", "container")
    segments = []
    for i, (offset, address, size, flags) in enumerate(
            ((PAGE, TEXT, PAGE, 5), (2 * PAGE, RO, RO_SIZE, 4))):
        actual = struct.unpack_from("<IIQQQQQQ", elf, 64 + i * 56)
        need(actual == (1, flags, offset, address, address, size, size, PAGE),
             f"PT_LOAD[{i}] differs from the exact file/physical/permission extent", "container")
        segments.append(Segment(offset, address, size, size, flags, PAGE))
    need(not any(elf[176:PAGE]), "unclassified nonzero header padding", "container")
    # Exact ranges above imply file coverage, distinct mapped pages and absence
    # of relocation/zero-fill tails, physical aliases or executable headers.
    return Image(elf, TEXT, tuple(segments))


_NUMERIC = {"left", "right", "scratch", "B", "F", "stack_extent", "entry",
            "text_address", "text_offset", "text_size", "ro_address", "ro_offset",
            "ro_size", "stack_low", "stack_top", "stack_floor", "vector_base",
            "vector_size", "code_end"}
_LABELS = {"entry", "probe", "call_main", "after_call", "report_ok",
           "report_overflow", "report_stack", "report_platform", "report_exception",
           "park", "main", "checked_add", "main_overflow", "main_epilogue",
           "code_end", "vectors", "text_end"}
_FIXUP_FIELDS = {"kind", "offset", "site_va", "target", "target_va", "mask",
                 "signed", "scale", "min", "max", "value"}
_FIXUP_SPECS = {
    "frame_F_lo16": (0x001fffe0, False, 1, 0, 65535),
    "frame_F_hi16": (0x001fffe0, False, 1, 0, 65535),
    "bcond19": (0x00ffffe0, True, 4, -1048576, 1048572),
    "branch26": (0x03ffffff, True, 4, -134217728, 134217724),
    "call26": (0x03ffffff, True, 4, -134217728, 134217724),
}


def _authority(manifest: Any) -> None:
    need(type(manifest) is dict, "manifest must be an object", "manifest")
    required = _NUMERIC | {"format", "platform", "probe", "labels", "functions", "fixups"}
    need(required <= set(manifest) <= required | {"operations", "stats"},
         "missing or unrecognized manifest field", "manifest")
    for name in _NUMERIC:
        integer(manifest[name], name)
    for name, value in (("format", FORMAT), ("platform", PLATFORM)):
        need(type(manifest[name]) is str and manifest[name] == value,
             f"unsupported {name}", "manifest")
    need(type(manifest["probe"]) is str and manifest["probe"] in ("none", "sync_before_stack"),
         "unsupported probe", "manifest")
    integer(manifest["scratch"], "scratch", 0, 1024)
    integer(manifest["B"], "B", 16, 1048576)
    integer(manifest["stack_extent"], "stack_extent", 0, STACK_TOP - STACK_FLOOR)
    need(manifest["scratch"] % 16 == manifest["B"] % 16 == manifest["stack_extent"] % 16 == 0,
         "scratch, B and stack extent must be aligned to 16", "manifest")
    need(manifest["F"] == 16 + manifest["scratch"] <= manifest["B"],
         "declared frame/ceiling does not cover scratch plus FP/LR", "manifest")
    labels = manifest["labels"]
    need(type(labels) is dict and set(labels) == _LABELS, "label set mismatch", "manifest")
    for key, value in labels.items():
        need(type(key) is str, "label name must be an exact string", "manifest")
        integer(value, f"labels.{key}")
    functions = manifest["functions"]
    need(type(functions) is list and len(functions) == 1,
         "exactly one ordinary function is required", "manifest")
    function = functions[0]
    need(type(function) is dict and set(function) == {"name", "start", "end", "F", "B", "bank", "entry_kind"},
         "function record fields mismatch", "manifest")
    for name in ("name", "bank", "entry_kind"):
        need(type(function[name]) is str, f"function.{name} must be a string", "manifest")
    for name in ("start", "end", "F", "B"):
        integer(function[name], f"function.{name}")
    fixups = manifest["fixups"]
    need(type(fixups) is list and len(fixups) == 33, "exactly 33 typed fixups required", "manifest")
    for fixup in fixups:
        need(type(fixup) is dict and set(fixup) == _FIXUP_FIELDS, "fixup fields mismatch", "manifest")
        for key in ("kind", "target"):
            need(type(fixup[key]) is str, f"fixup.{key} must be a string", "manifest")
        need(fixup["kind"] in _FIXUP_SPECS, "unrecognized fixup kind", "manifest")
        need(type(fixup["signed"]) is bool, "fixup.signed must be Boolean", "manifest")
        for key in ("offset", "site_va", "mask", "scale"):
            integer(fixup[key], f"fixup.{key}")
        for key in ("min", "max", "value"):
            integer(fixup[key], f"fixup.{key}", -U64, U64)
        if fixup["target_va"] is not None:
            integer(fixup["target_va"], "fixup.target_va")


class _Reader:
    def __init__(self, code: list[Instruction]):
        self.code, self.index = code, 0
        self.labels, self.sites, self.edges, self.evidence = {}, {}, [], []

    @property
    def pc(self):
        return TEXT + 4 * self.index

    def mark(self, name):
        need(name not in self.labels, f"duplicate derived label {name}")
        self.labels[name] = self.pc

    def take(self, op, **fields):
        need(self.index < len(self.code), f"truncated {op} recipe")
        ins = self.code[self.index]
        need(ins.pc == self.pc and ins.op == op and
             all(getattr(ins, key) == value for key, value in fields.items()),
             f"wrong {op} operands at {self.pc:#x}: {ins.op}")
        self.index += 1
        return ins

    def constant(self, register, chunks=2):
        words = [self.take("movz" if part == 0 else "movk", rd=register, shift=16 * part)
                 for part in range(chunks)]
        return sum(ins.imm << ins.shift for ins in words), words

    def immediate(self, op, rd, rn, imm, flags=False):
        return self.take(op, rd=rd, rn=rn, imm=imm, flags=flags)

    def branch(self, label, cond=None, call=False):
        op = "bl" if call else ("b_cond" if cond is not None else "b")
        ins = self.take(op, **({"cond": cond} if cond is not None else {}))
        self.edges.append((ins, label))
        return ins

    def resolve(self):
        for ins, label in self.edges:
            address = self.labels[label]
            need(ins.target == address, f"wrong {label} target at {ins.pc:#x}")
            kind = {"b": "branch26", "bl": "call26", "b_cond": "bcond19"}[ins.op]
            self.sites[ins.pc] = dict(kind=kind, target=label, target_va=address,
                                      value=ins.target - ins.pc)


def _static_data(image: Image) -> list[dict]:
    messages = [b"VEYRA-R5 OK\n", b"VEYRA-R5 OVERFLOW\n", b"VEYRA-R5 STACK\n",
                b"VEYRA-R5 PLATFORM\n", b"VEYRA-R5 EXCEPTION\n"]
    expected = b"".join(message.ljust(32, b"\0") for message in messages)
    expected += b"".join(struct.pack("<QQ", 0x20026, status) for status in range(5))
    expected += bytes(16)
    need(image.at(RO, RO_SIZE, 4) == expected, "static message/exit bytes differ from the closed data contract", "static_data")
    return [dict(status=i, message=message.decode(), message_address=RO + 32 * i,
                 exit_address=RO + 160 + 16 * i, reason=0x20026)
            for i, message in enumerate(messages)]


def _effects(code: list[Instruction]) -> dict:
    """Evidence and policy checks derived from the inspected instruction list."""
    stores = [ins.pc for ins in code if ins.op in ("stp", "stur", "str")]
    loads = [ins.pc for ins in code if ins.op in ("ldp", "ldur", "ldr", "ldrsw")]
    calls = [ins.pc for ins in code if ins.op in ("bl", "blr")]
    value_writers = {"movz", "movk", "mov_reg", "add_imm", "sub_imm", "add_reg",
                     "sub_reg", "add_ext", "sub_ext", "adr", "adrp", "ldur",
                     "ldr", "ldrsw", "mrs_currentel", "mrs_sctlr_el1"}
    floor_writes = []
    for ins in code:
        writes = {ins.rd} if ins.op in value_writers else set()
        if ins.op == "ldp":
            writes.update((ins.rd, ins.rt2))
        if ins.op in ("ldp", "stp") and ins.mode in ("pre", "post"):
            writes.add(ins.rn)
        if 28 in writes:
            floor_writes.append(ins.pc)
    return dict(memory_store_pcs=stores, memory_load_pcs=loads,
                ordinary_call_pcs=calls, x28_write_pcs=floor_writes)


def _recipe(code: list[Instruction], manifest: dict, reports: list[dict]) -> _Reader:
    r = _Reader(code)
    r.mark("entry")
    masked = r.take("msr_daifset", imm=15)
    read_el = r.take("mrs_currentel", rd=9)
    r.immediate("sub_imm", 31, 9, 4, True)
    el_guard = r.branch("report_platform", cond=1)
    select_sp = r.take("msr_spsel", imm=1)
    read_control = r.take("mrs_sctlr_el1", rd=9)
    control, control_ins = r.constant(10)
    need(control == RESET_SCTLR, "bootstrap expects the wrong cold SCTLR value")
    r.take("sub_reg", rd=31, rn=9, rm=10, shift=0, flags=True)
    control_guard = r.branch("report_platform", cond=1)
    vectors, vector_ins = r.constant(9)
    need(vectors == VECTOR, "VBAR pointer differs from the validated vector extent")
    install_vector = r.take("msr_vbar_el1", rn=9)
    vector_barrier = r.take("isb")
    disable_fp = r.take("msr_cpacr_el1", rn=31)
    fp_barrier = r.take("isb")
    r.mark("probe")
    if manifest["probe"] == "none":
        probe = r.take("nop")
    else:
        probe = r.take("brk", imm=0x52)
    initial_sp, sp_ins = r.constant(9)
    need(initial_sp == STACK_FLOOR + manifest["stack_extent"], "initial SP disagrees with the declared reserved extent")
    install_sp = r.immediate("add_imm", 31, 9, 0)
    floor, floor_ins = r.constant(28)
    need(floor == STACK_FLOOR, "effective x28 floor differs from reserved storage")
    r.take("movz", rd=29, imm=0, shift=0)
    left, left_ins = r.constant(0, 4)
    right, right_ins = r.constant(1, 4)
    need((left, right) == (manifest["left"], manifest["right"]), "actual input literals differ from the exported interface")
    r.mark("call_main")
    call = r.branch("main", call=True)
    r.mark("after_call")
    r.take("mov_reg", rd=20, rm=0)
    r.take("mov_reg", rd=21, rm=1)
    r.immediate("add_imm", 23, 31, 0)
    r.take("mov_reg", rd=24, rm=28)
    r.take("mov_reg", rd=25, rm=29)
    r.immediate("sub_imm", 31, 21, 0, True)
    r.branch("report_overflow", cond=1)
    r.branch("report_ok")
    r.evidence.append(dict(rule="cold_entry_before_first_stack_access", pcs=[masked.pc,
        read_el.pc, el_guard.pc, select_sp.pc, read_control.pc, *[x.pc for x in control_ins],
        control_guard.pc, *[x.pc for x in vector_ins], install_vector.pc, vector_barrier.pc,
        disable_fp.pc, fp_barrier.pc, probe.pc, *[x.pc for x in sp_ins], install_sp.pc,
        *[x.pc for x in floor_ins]], current_el=4, SCTLR=control, vector_base=vectors,
        initial_SP=initial_sp, stack_floor=floor, probe=manifest["probe"]))
    r.evidence.append(dict(rule="literal_arguments_and_direct_call", call_pc=call.pc,
        left=left, right=right, literal_pcs=[x.pc for x in left_ins + right_ins],
        return_pc=call.pc + 4))
    for name, report in zip(("report_ok", "report_overflow", "report_stack", "report_platform", "report_exception"), reports):
        report_start = r.index
        r.mark(name)
        write_operation = r.take("movz", rd=0, imm=4, shift=0)
        message, message_ins = r.constant(1)
        need(message == report["message_address"], f"{name} selects the wrong initialized message")
        write_call = r.take("hlt", imm=0xf000)
        exit_operation = r.take("movz", rd=0, imm=0x18, shift=0)
        exit_address, exit_ins = r.constant(1)
        need(exit_address == report["exit_address"], f"{name} selects the wrong A64 exit block")
        exit_call = r.take("hlt", imm=0xf000)
        fallback = r.branch("park")
        effects = _effects(code[report_start:r.index])
        need(not any(effects.values()), f"{name} contains a guest memory access, ordinary call or x28 write")
        r.evidence.append(dict(rule="stackless_report", name=name, status=report["status"],
            pcs=[write_operation.pc, *[x.pc for x in message_ins], write_call.pc,
                 exit_operation.pc, *[x.pc for x in exit_ins], exit_call.pc, fallback.pc],
            message_address=message, exit_address=exit_address, **effects))
    r.mark("park")
    r.take("wfi")
    r.branch("park")
    main_start = r.index
    r.mark("main")
    f, f_ins = r.constant(15)
    need(f == manifest["F"] == 16 + manifest["scratch"] and f <= manifest["B"],
         "actual guarded frame does not match scratch and ceiling")
    for part, ins in enumerate(f_ins):
        r.sites[ins.pc] = dict(kind="frame_F_lo16" if part == 0 else "frame_F_hi16",
                               target="main.F", target_va=None, value=ins.imm)
    floor_cmp = r.take("sub_ext", rd=31, rn=31, rm=28, shift=0, flags=True, mode="uxtx")
    floor_guard = r.branch("report_stack", cond=3)
    available = r.take("sub_ext", rd=16, rn=31, rm=28, shift=0, flags=False, mode="uxtx")
    r.take("sub_reg", rd=31, rn=16, rm=15, shift=0, flags=True)
    size_guard = r.branch("report_stack", cond=3)
    first_store = r.take("stp", rd=29, rt2=30, rn=31, imm=-16, mode="pre")
    r.immediate("add_imm", 29, 31, 0)
    r.immediate("sub_imm", 15, 15, 16)
    allocate = r.take("sub_ext", rd=31, rn=31, rm=15, shift=0, flags=False, mode="uxtx")
    r.mark("checked_add")
    addition = r.take("add_reg", rd=0, rn=0, rm=1, shift=0, flags=True)
    overflow_guard = r.branch("main_overflow", cond=2)
    r.take("movz", rd=1, imm=0, shift=0)
    r.branch("main_epilogue")
    r.mark("main_overflow")
    r.take("movz", rd=0, imm=0, shift=0)
    r.take("movz", rd=1, imm=1, shift=0)
    r.mark("main_epilogue")
    restore_sp = r.immediate("add_imm", 31, 29, 0)
    restore_pair = r.take("ldp", rd=29, rt2=30, rn=31, imm=16, mode="post")
    returning = r.take("ret", rn=30)
    r.mark("code_end")
    need(r.index == CODE_WORDS, "ordinary code extent differs from the closed recipe")
    effects = _effects(code[main_start:r.index])
    need(effects["memory_store_pcs"] == [first_store.pc] and
         effects["memory_load_pcs"] == [restore_pair.pc] and
         not effects["ordinary_call_pcs"] and not effects["x28_write_pcs"],
         "ordinary leaf effects escape its checked frame or continuous x28 rule")
    r.evidence.append(dict(rule="aligned_guarded_leaf_frame", pcs=[*[x.pc for x in f_ins],
        floor_cmp.pc, floor_guard.pc, available.pc, size_guard.pc, first_store.pc,
        allocate.pc, restore_sp.pc, restore_pair.pc, returning.pc],
        F=f, B=manifest["B"], first_store=first_store.pc, saved_pair_width=16,
        alignment=16, **effects))
    r.evidence.append(dict(rule="checked_unsigned_add", addition_pc=addition.pc,
        overflow_edge=overflow_guard.pc, success_status=0, overflow_status=1,
        overflow_result=0, return_pc=returning.pc))
    while r.pc < VECTOR:
        r.take("nop")
    r.mark("vectors")
    vector_start = r.index
    vector_pcs = []
    for _ in range(16):
        vector_pcs.append(r.branch("report_exception").pc)
        for _ in range(31):
            r.take("nop")
    r.mark("text_end")
    need(r.index == len(code) == PAGE // 4, "unclassified executable tail")
    effects = _effects(code[vector_start:r.index])
    need(not any(effects.values()), "vector table is not a stackless terminal branch region")
    r.evidence.append(dict(rule="resident_terminal_vectors", base=VECTOR, size=2048,
        slot_pcs=vector_pcs, slot_size=128, **effects))
    r.resolve()
    return r


def _check_fixups(actual: list[dict], sites: dict) -> None:
    need(len(sites) == 33, "derived fixup sites do not match closed grammar", "fixups")
    need([f["site_va"] for f in actual] == sorted(sites),
         "fixup order/sites differ from actual instruction fields", "fixups")
    for fixup in actual:
        pc = fixup["site_va"]
        site = sites[pc]
        kind = site["kind"]
        spec = _FIXUP_SPECS[kind]
        need(fixup["kind"] == kind and
             tuple(fixup[k] for k in ("mask", "signed", "scale", "min", "max")) == spec,
             f"wrong typed field grammar at {pc:#x}", "fixups")
        need(fixup["offset"] == pc - TEXT and
             all(fixup[k] == site[k] for k in ("target", "target_va", "value")),
             f"fixup binding/equation disagrees with final bytes at {pc:#x}", "fixups")
        need(spec[3] <= fixup["value"] <= spec[4] and fixup["value"] % spec[2] == 0,
             f"fixup value outside the admitted signed/scaled range at {pc:#x}", "fixups")


def _verify(elf: bytes, manifest: dict) -> dict:
    image = parse_elf(elf)
    _authority(manifest)
    reports = _static_data(image)
    code = decode_bytes(image.at(TEXT, PAGE, 5), TEXT)
    r = _recipe(code, manifest, reports)
    layout = dict(entry=TEXT, text_address=TEXT, text_offset=PAGE, text_size=PAGE,
        ro_address=RO, ro_offset=2 * PAGE, ro_size=RO_SIZE, stack_low=STACK_LOW,
        stack_top=STACK_TOP, stack_floor=STACK_FLOOR, vector_base=VECTOR,
        vector_size=2048, code_end=r.labels["code_end"])
    need(all(manifest[key] == value for key, value in layout.items()),
         "manifest layout differs from the independently checked load/recipe extents", "manifest_binding")
    need(manifest["labels"] == r.labels, "manifest labels differ from decoded recipe coordinates", "manifest_binding")
    function = dict(name="main", start=r.labels["main"], end=r.labels["code_end"],
                    F=manifest["F"], B=manifest["B"], bank="bank0", entry_kind="guarded")
    need(manifest["functions"] == [function], "function record differs from actual recipe", "manifest_binding")
    _check_fixups(manifest["fixups"], r.sites)
    interface = {name: manifest[name] for name in ("left", "right", "scratch", "B", "stack_extent", "probe")}
    return dict(accepted=True, reasons=[], format=FORMAT, platform=PLATFORM,
        interface=interface, frame=dict(F=manifest["F"], E=manifest["F"], K=0,
            B=manifest["B"], bank="bank0", entry_kind="guarded"),
        layout={**layout, "initial_SP": STACK_FLOOR + manifest["stack_extent"],
                "ram_low": 0x40000000, "ram_top": 0x48000000,
                "low_ram_reserved_end": TEXT},
        labels=r.labels, functions=[function], reports=reports,
        recipe_evidence=r.evidence, decoded_instructions=len(code),
        elf_sha256=hashlib.sha256(elf).hexdigest(),
        limitations=[
            "Cold pinned QEMU EL1h reset, physical RAM reservations and no concurrent writers are premises.",
            "ELF permission flags classify load ranges; MMU-off execution has no page-based W^X or isolation.",
            "Only the closed register-only bootstrap, aligned bank0 leaf, resident terminal vectors and report recipes are admitted.",
            "SYS_WRITE0 and A64 SYS_EXIT are named emulator-only test primitives, not native production runtime services.",
            "The independent decoder/checker and selected ISA semantics remain trusted implementations, not a mechanized soundness proof.",
            "No MMU/cache enablement, EL0, resumable exceptions, SMP, DMA, hardware timing or performance claim follows."])


def verify_image(elf: bytes, manifest: dict) -> dict:
    """Return a closed image verdict; no source, supplied verdict or cache input."""
    try:
        return _verify(elf, manifest)
    except Rejected as exc:
        return dict(accepted=False, reasons=[str(exc)], rejection_stage=exc.stage)
    except ScalarRejected as exc:
        return dict(accepted=False, reasons=[str(exc)], rejection_stage="decode_or_extent")
