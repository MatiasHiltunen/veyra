"""Independent exact-image checker for R6 static MMU boot and native import.

No new emitter, source parser or encoding table is imported. The checker walks
the actual loaded tables and arena, freshly checks the final imported bytes in
the R4 canonical container, and derives the restricted relocation and entry
obligations. This is a closed native recipe gate, not a general linker or proof.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import struct
from typing import Any

from boot import checker as cold_checker
from call_module import checker as module_checker
from spike.checker import Instruction, Image, Segment, Rejected as ScalarRejected


FORMAT = "veyra-mmu-boot-1"
PLATFORM = "a53-qemu-9.2-mmu-nc"
U64 = (1 << 64) - 1
PAGE = 4096
TEXT, RO, DATA, TABLES = 0x40200000, 0x40201000, 0x40202000, 0x40203000
VECTOR = TEXT + 2048
IMPORT, IMPORT_SIZE, IMPORT_ENTRY = TEXT + 1024, 680, TEXT + 1024 + 536
IMPORT_DELTA = IMPORT - PAGE
STACK_LOW, STACK_TOP, STACK_FLOOR = 0x40300000, 0x40304000, 0x40300200
ELF_SIZE = 28672
MAIR, TCR, TTBR0, TTBR1 = 0x44, 0x80a03020, TABLES, 0
RESET_SCTLR, SCTLR = 0x00c50838, 0x30d80819
RX, RO_XN, RW_XN = 0x0040000000000783, 0x0060000000000783, 0x0060000000000703
PROBES = ("none", "text_write", "ro_write", "table_write", "data_exec", "ro_exec", "unmapped_read")
INTERFACE_FIELDS = ("N", "K", "owner_B", "B", "mask", "index", "offset", "delta", "stack_extent", "probe")


class Rejected(ValueError):
    def __init__(self, message, stage="recipe"):
        super().__init__(message)
        self.stage = stage


def need(condition, message, stage="recipe"):
    if not condition:
        raise Rejected(message, stage)


def integer(value, name, low=0, high=U64):
    need(type(value) is int and low <= value <= high,
         f"{name} must be an exact integer in {low}..{high}", "manifest")
    return value


def decode_word(word: int, pc: int = 0) -> Instruction:
    """Decode the new named A64 system operations independently of emission.

    MRS/MSR Rt occupies bits4:0; system-register selectors are the remaining
    bits. BR uses Rn in bits9:5. Maintenance operations and DSB SY are exact
    zero-operand encodings. Other forms use the established independent decoder.
    """
    need(type(word) is int and 0 <= word <= 0xffffffff, "instruction must be u32", "decode")
    need(type(pc) is int and 0 <= pc <= U64 and pc % 4 == 0,
         "instruction PC must be aligned u64", "decode")
    system = word & 0xffffffe0
    writes = {0xd5181000: "msr_sctlr_el1", 0xd518a200: "msr_mair_el1",
              0xd5182040: "msr_tcr_el1", 0xd5182000: "msr_ttbr0_el1",
              0xd5182020: "msr_ttbr1_el1"}
    reads = {0xd538a200: "mrs_mair_el1", 0xd5382040: "mrs_tcr_el1",
             0xd5382000: "mrs_ttbr0_el1", 0xd5382020: "mrs_ttbr1_el1",
             0xd5385200: "mrs_esr_el1", 0xd5384020: "mrs_elr_el1",
             0xd5386000: "mrs_far_el1"}
    if system in writes:
        return Instruction(pc, word, writes[system], rn=word & 31)
    if system in reads:
        return Instruction(pc, word, reads[system], rd=word & 31)
    fixed = {0xd5033f9f: "dsb_sy", 0xd508871f: "tlbi_vmalle1", 0xd508751f: "ic_iallu"}
    if word in fixed:
        return Instruction(pc, word, fixed[word])
    if word & 0xfffffc1f == 0xd61f0000:
        return Instruction(pc, word, "br", rn=(word >> 5) & 31)
    try:
        return cold_checker.decode_word(word, pc)
    except cold_checker.Rejected as exc:
        raise Rejected(str(exc), "decode") from exc


def decode_bytes(data: bytes, base: int = 0) -> list[Instruction]:
    need(type(data) is bytes and len(data) % 4 == 0,
         "code must be immutable whole instructions", "decode")
    return [decode_word(struct.unpack_from("<I", data, off)[0], base + off)
            for off in range(0, len(data), 4)]


def parse_elf(elf: bytes) -> Image:
    need(type(elf) is bytes and len(elf) == ELF_SIZE,
         "R6 requires an immutable 28672-byte ELF", "container")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", elf)
    expected = (b"\x7fELF\x02\x01\x01" + bytes(9), 2, 183, 1, TEXT,
                64, 0, 0, 64, 56, 4, 0, 0, 0)
    need(header == expected, "ELF header differs from the physical boot contract", "container")
    segments = []
    for i, (offset, address, size, flags) in enumerate(((4096, TEXT, 4096, 5),
            (8192, RO, 4096, 4), (12288, DATA, 4096, 6), (16384, TABLES, 12288, 4))):
        fields = struct.unpack_from("<IIQQQQQQ", elf, 64 + 56 * i)
        need(fields == (1, flags, offset, address, address, size, size, PAGE),
             f"PT_LOAD[{i}] physical/file/permission extent mismatch", "container")
        segments.append(Segment(offset, address, size, size, flags, PAGE))
    need(not any(elf[288:PAGE]), "unclassified nonzero ELF header padding", "container")
    return Image(elf, TEXT, tuple(segments))


_NUMERIC = {"N", "K", "owner_B", "B", "mask", "index", "offset", "delta", "stack_extent",
    "entry", "text_address", "text_offset", "text_size", "ro_address", "ro_offset", "ro_size",
    "data_address", "data_offset", "data_size", "tables_address", "tables_offset", "tables_size",
    "stack_low", "stack_top", "stack_floor", "initial_sp", "vector_base", "vector_size",
    "import_address", "import_size", "import_entry", "arena_base", "arena_size",
    "mair", "tcr", "ttbr0", "ttbr1", "sctlr", "reset_sctlr"}
_LABELS = {"entry", "enable_write", "after_enable", "mmu_live", "probe", "probe_op",
    "arguments", "call_import", "after_call", "report_return", "report_platform", "exception",
    "report_exception", "park", "code_end", "import_start", "import_caller", "vector_base"}
_FIXUP_FIELDS = {"kind", "section", "offset", "site_va", "target", "target_va", "mask",
                 "signed", "scale", "min", "max", "value"}
_FIXUP_SPECS = {"branch19": (0x00ffffe0, True, 4, -1048576, 1048572),
                "branch26": (0x03ffffff, True, 4, -134217728, 134217724),
                "call26": (0x03ffffff, True, 4, -134217728, 134217724)}


def _authority(m: Any):
    required = _NUMERIC | {"format", "platform", "probe", "module_manifest", "labels", "fixups"}
    need(type(m) is dict and required <= set(m) <= required | {"operations", "stats"},
         "missing or unrecognized manifest fields", "manifest")
    for field in _NUMERIC:
        integer(m[field], field)
    for field, value in (("format", FORMAT), ("platform", PLATFORM)):
        need(type(m[field]) is str and m[field] == value, f"unsupported {field}", "manifest")
    need(type(m["probe"]) is str and m["probe"] in PROBES, "unsupported probe", "manifest")
    n = integer(m["N"], "N", 1, 8)
    k = integer(m["K"], "K", 16, 256)
    owner_b = integer(m["owner_B"], "owner_B", 128, 1048576)
    b = integer(m["B"], "B", 48 + owner_b, 16777216)
    extent = integer(m["stack_extent"], "stack_extent", 0, STACK_TOP - STACK_FLOOR)
    integer(m["mask"], "mask", 0, (1 << n) - 1)
    need(k % 16 == owner_b % 16 == b % 16 == extent % 16 == 0,
         "buffer/ceiling/stack alignment mismatch", "manifest")
    need(type(m["module_manifest"]) is dict, "module_manifest must be an object", "manifest")
    need(type(m["labels"]) is dict and set(m["labels"]) == _LABELS,
         "label set mismatch", "manifest")
    for name, value in m["labels"].items():
        need(type(name) is str, "label name must be an exact string", "manifest")
        integer(value, "labels." + name)
    fixups = m["fixups"]
    need(type(fixups) is list and len(fixups) == 24, "exactly 24 bootstrap fixups required", "manifest")
    for f in fixups:
        need(type(f) is dict and set(f) == _FIXUP_FIELDS, "fixup field mismatch", "manifest")
        for field in ("kind", "section", "target"):
            need(type(f[field]) is str, f"fixup.{field} must be a string", "manifest")
        need(f["kind"] in _FIXUP_SPECS and f["section"] == "text", "unsupported fixup grammar", "manifest")
        need(type(f["signed"]) is bool, "fixup.signed must be Boolean", "manifest")
        for field in ("offset", "site_va", "target_va", "mask", "scale"):
            integer(f[field], "fixup." + field)
        for field in ("min", "max", "value"):
            integer(f[field], "fixup." + field, -U64, U64)


def _reports(image):
    messages = [b"VEYRA-R6 RETURN\n", b"VEYRA-R6 PLATFORM\n", b"VEYRA-R6 EXCEPTION\n"]
    expected = bytearray(PAGE)
    result = []
    for i, message in enumerate(messages):
        expected[32 * i:32 * (i + 1)] = message.ljust(32, b"\0")
        struct.pack_into("<QQ", expected, 128 + 16 * i, 0x20026, i)
        result.append(dict(status=i, message=message.decode(), message_address=RO + 32 * i,
                           exit_address=RO + 128 + 16 * i, reason=0x20026))
    need(image.at(RO, PAGE, 4) == bytes(expected), "report/exit data mismatch", "static_data")
    return result


def _arena(image, m):
    """Derive the loader-established typed entry resource from concrete bytes."""
    n, k = m["N"], m["K"]
    data = image.at(DATA, PAGE, 6)
    extent = 16 + 16 * n + n * (16 + k)
    need(extent <= 0xf00 and DATA + extent < U64, "arena extent exceeds its mapped fixture", "arena")
    get = lambda at: struct.unpack_from("<Q", data, at)[0]
    need((get(0), get(8)) == (1, 0), "array provider is not initially live/count-zero", "arena")
    headers = [16 + 16 * n + j * (16 + k) for j in range(n)]
    payloads = [DATA + h + 16 for h in headers]
    observed_mask, owned = 0, set()
    slots = []
    for i in range(n):
        at = 16 + 16 * i
        tag, pointer = get(at), get(at + 8)
        need(tag in (0, 1), f"slot {i} has an invalid ownership tag", "arena")
        if tag:
            observed_mask |= 1 << i
            need(pointer == payloads[n - 1 - i] and pointer not in owned,
                 f"slot {i} has a foreign, interior or duplicate owner", "arena")
            owned.add(pointer)
        else:
            need(pointer == 0xdeadbeefcafebabe, f"slot {i} ignored payload differs from fixture", "arena")
        slots.append(dict(index=i, address=DATA + at, tag=tag, pointer=pointer))
    buffers = []
    for j, at in enumerate(headers):
        pointer = payloads[j]
        need((get(at), get(at + 8)) == (int(pointer in owned), 0),
             f"buffer {j} provider does not match the unique slot ownership", "arena")
        payload = data[at + 16:at + 16 + k]
        need(payload == bytes((j * 37 + t * 13 + 0x40) & 255 for t in range(k)),
             f"buffer {j} initialized payload differs from the fixture contract", "arena")
        buffers.append(dict(index=j, header=DATA + at, pointer=pointer, length=k,
                            live=pointer in owned, initialized=k))
    need(observed_mask == m["mask"], "loaded occupancy differs from the declared mask", "arena")
    need(not any(data[extent:0xf00]) and not any(data[0xf08:]),
         "unexplained initialized arena-page bytes", "arena")
    need(struct.unpack_from("<II", data, 0xf00) == (0xd503201f, 0xd4200aa0),
         "non-executable fault fixture is not NOP/BRK#0x55", "arena")
    return dict(base=DATA, entry_arena_base=DATA, extent=extent,
                array_pointer=DATA + 16, slots_pointer=DATA + 16, mask=observed_mask,
                owners=sorted(owned), slots=slots, buffers=buffers,
                initialized=extent, sha256=hashlib.sha256(data[:extent]).hexdigest())


def _tables(image):
    """Walk every descriptor, deriving the complete fixed-regime leaf set."""
    tables = [struct.unpack("<512Q", image.at(TABLES + PAGE * i, PAGE, 4)) for i in range(3)]
    for level, child in ((0, TABLES + PAGE), (1, TABLES + 2 * PAGE)):
        for index, value in enumerate(tables[level]):
            expected = child | 3 if index == 1 else 0
            need(value == expected,
                 f"L{level + 1}[{index}] has an extra root, block, attribute or wrong child", "tables")
    roles = {0: ("code", RX), 1: ("reports", RO_XN), 2: ("arena", RW_XN),
             3: ("table_l1", RO_XN), 4: ("table_l2", RO_XN), 5: ("table_l3", RO_XN),
             **{i: ("stack", RW_XN) for i in range(256, 260)}}
    leaves = []
    aliases = {}
    # Prefix follows the two observed table indices, not manifest coordinates.
    va_prefix = (1 << 30) | (1 << 21)
    for index, descriptor in enumerate(tables[2]):
        if index not in roles:
            need(descriptor == 0, f"unclassified L3[{index}] mapping or invalid-entry bits", "tables")
            continue
        role, flags = roles[index]
        va = va_prefix | (index << 12)
        need(descriptor == va | flags, f"L3[{index}] identity/role/permission mismatch", "tables")
        pa = descriptor & 0x0000fffffffff000
        ap = (descriptor >> 6) & 3
        pxn, uxn = bool(descriptor & (1 << 53)), bool(descriptor & (1 << 54))
        write = not bool(ap & 2)
        execute = not pxn and not (bool(SCTLR & (1 << 19)) and write)
        attr = (descriptor >> 2) & 7
        record = dict(va=va, pa=pa, size=PAGE, role=role, level=3,
            descriptor=descriptor, descriptor_address=TABLES + 2 * PAGE + index * 8,
            parent_descriptors=[TABLES + 8, TABLES + PAGE + 8],
            read=True, write=write, execute=execute, el0_access=bool(ap & 1),
            pxn=pxn, uxn=uxn, attr_index=attr, mair=(MAIR >> (8 * attr)) & 255,
            shareability=(descriptor >> 8) & 3, access_flag=bool(descriptor & 1024))
        need(record["access_flag"] and record["mair"] == 0x44
             and record["shareability"] == 3 and not record["el0_access"],
             "decoded leaf lacks the admitted Normal-memory/access premises", "tables")
        leaves.append(record)
        aliases.setdefault(pa, []).append(record)
    for pa, group in aliases.items():
        need(len(group) == 1 and not (any(x["write"] for x in group) and any(x["execute"] for x in group)),
             f"physical alias/W^X violation at {pa:#x}", "tables")
    need(len(leaves) == 10 and len(aliases) == 10, "incomplete static mapping coverage", "tables")
    return leaves


def _canonical_module(text):
    """Construct only verifier-adapter headers around the exact final import."""
    need(type(text) is bytes and len(text) == IMPORT_SIZE, "import extent mismatch", "import")
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 183, 1, PAGE + 536,
                         64, 0, 0, 64, 56, 2, 0, 0, 0)
    ro = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, 176, 176, PAGE)
    rx = struct.pack("<IIQQQQQQ", 1, 5, PAGE, PAGE, PAGE, IMPORT_SIZE, IMPORT_SIZE, PAGE)
    return header + ro + rx + bytes(PAGE - 176) + text


def _import(image, m):
    text = image.at(IMPORT, IMPORT_SIZE, 5)
    projection = _canonical_module(text)
    need(projection[PAGE:] == text, "projection changed final imported bytes", "import")
    module = module_checker.verify_image(projection, m["module_manifest"])
    need(module.get("accepted") is True,
         "final native import rejected: " + "; ".join(module.get("reasons", [])), "import")
    need(all(module["interface"][name] == m[name] for name in ("N", "K", "owner_B", "B")),
         "boot import differs from the freshly checked module interface", "import_binding")
    original = module_checker.decode_bytes(text, PAGE)
    physical = decode_bytes(text, IMPORT)
    admitted = {"add_imm", "add_reg", "b", "b_cond", "bl", "brk", "ldp", "ldr", "ldur",
                "mov_reg", "movk", "movz", "nop", "ret", "stp", "str", "stur", "sub_imm", "sub_reg"}
    functions = module["functions"]
    entries = {f["start"] for f in functions}
    helper_entries = entries - {PAGE, PAGE + 536}
    edges = []
    for old, new in zip(original, physical):
        need(new.op in admitted and new.pc == old.pc + IMPORT_DELTA and new.word == old.word,
             "import needs an unsupported placement-sensitive instruction", "relocation")
        before, after = asdict(old), asdict(new)
        for field in ("pc", "target"):
            before.pop(field); after.pop(field)
        need(before == after, "relocated operands changed meaning", "relocation")
        containing = [f for f in functions if f["start"] <= old.pc < f["end"]]
        need(len(containing) == 1, "imported function partition mismatch", "relocation")
        function = containing[0]
        if old.op in ("b", "b_cond", "bl"):
            need(new.target == old.target + IMPORT_DELTA, "relative target equation failed", "relocation")
            if old.op == "bl":
                valid = ((function["start"] == PAGE and old.target in helper_entries)
                         or (function["start"] == PAGE + 536 and old.target == PAGE))
                need(valid, "imported call leaves the verified helper/caller closure", "relocation")
            else:
                need(function["start"] <= old.target < function["end"],
                     "imported branch leaves its function", "relocation")
            edges.append(dict(pc=new.pc, target=new.target, kind=new.op,
                              canonical_pc=old.pc, canonical_target=old.target))
        else:
            need(old.target is None and new.target is None,
                 "unclassified PC-relative import operand", "relocation")
        if old.op == "ret":
            need(new.rn == 30, "relocated return violates LR contract", "relocation")
    shift_labels = lambda labels: {name: address + IMPORT_DELTA for name, address in labels.items()}
    boundary = dict(module["call_boundary"])
    for field in ("pc", "target", "return_pc", "owner_abort"):
        boundary[field] += IMPORT_DELTA
    relocated = dict(address=IMPORT, size=IMPORT_SIZE, entry=IMPORT_ENTRY, delta=IMPORT_DELTA,
        labels=shift_labels(module["labels"]), owner_labels=shift_labels(module["owner"]["labels"]),
        functions=[dict(name=f["name"], start=f["start"] + IMPORT_DELTA, end=f["end"] + IMPORT_DELTA)
                   for f in functions], call_boundary=boundary, edges=edges,
        final_text_sha256=hashlib.sha256(text).hexdigest(),
        projected_image_sha256=hashlib.sha256(projection).hexdigest(), byte_identity=True,
        meaning="fresh final-byte checking plus closed relative-only relocation; not cached evidence")
    need(relocated["labels"]["caller"] == IMPORT_ENTRY, "relocated caller entry mismatch", "relocation")
    return module, relocated


class _Reader:
    def __init__(self, code):
        self.code, self.index = code, 0
        self.labels, self.edges, self.evidence = {}, [], []

    @property
    def pc(self):
        return TEXT + 4 * self.index

    def mark(self, name):
        need(name not in self.labels, "duplicate derived label " + name)
        self.labels[name] = self.pc

    def take(self, op, **fields):
        need(self.index < len(self.code), "truncated bootstrap recipe")
        ins = self.code[self.index]
        need(ins.pc == self.pc and ins.op == op and all(getattr(ins, key) == value for key, value in fields.items()),
             f"wrong {op} operands at {self.pc:#x}: {ins.op}")
        self.index += 1
        return ins

    def constant(self, reg, value, chunks=2):
        words = [self.take("movz" if part == 0 else "movk", rd=reg, shift=16 * part)
                 for part in range(chunks)]
        actual = sum(ins.imm << ins.shift for ins in words)
        need(actual == value, f"materialized x{reg} value at {words[0].pc:#x} disagrees with its contract")
        return words

    def immediate(self, op, rd, rn, imm, flags=False):
        return self.take(op, rd=rd, rn=rn, imm=imm, flags=flags)

    def branch(self, label, cond=None, call=False):
        ins = self.take("bl" if call else "b_cond" if cond is not None else "b",
                        **({"cond": cond} if cond is not None else {}))
        self.edges.append((ins, label))
        return ins

    def resolve(self):
        sites = {}
        for ins, label in self.edges:
            address = self.labels[label]
            need(ins.target == address, f"wrong {label} target at {ins.pc:#x}")
            sites[ins.pc] = dict(kind={"b": "branch26", "bl": "call26", "b_cond": "branch19"}[ins.op],
                                target=label, target_va=address, value=address - ins.pc)
        return sites


def _effects(code):
    stores = [ins.pc for ins in code if ins.op in ("stp", "str", "stur")]
    loads = [ins.pc for ins in code if ins.op in ("ldp", "ldr", "ldur", "ldrsw")]
    calls = [ins.pc for ins in code if ins.op in ("bl", "blr")]
    floor = []
    writers = {"movz", "movk", "mov_reg", "add_imm", "sub_imm", "add_reg", "sub_reg",
               "add_ext", "sub_ext", "adr", "adrp", "ldr", "ldur", "ldrsw"}
    for ins in code:
        writes = {ins.rd} if ins.op in writers or ins.op.startswith("mrs_") else set()
        if ins.op == "ldp":
            writes.update((ins.rd, ins.rt2))
        if ins.op in ("ldp", "stp") and ins.mode in ("pre", "post"):
            writes.add(ins.rn)
        if 28 in writes:
            floor.append(ins.pc)
    return dict(memory_store_pcs=stores, memory_load_pcs=loads, ordinary_call_pcs=calls, x28_write_pcs=floor)


def _recipe(code, m, reports, module, imported, arena, mappings):
    r = _Reader(code)
    r.mark("entry")
    r.take("msr_daifset", imm=15)
    r.take("mrs_currentel", rd=9)
    r.immediate("sub_imm", 31, 9, 4, True)
    r.branch("report_platform", cond=1)
    r.take("msr_spsel", imm=1)
    r.take("mrs_sctlr_el1", rd=9)
    r.constant(10, RESET_SCTLR)
    r.take("sub_reg", rd=31, rn=9, rm=10, shift=0, flags=True)
    r.branch("report_platform", cond=1)
    r.constant(9, VECTOR)
    r.take("msr_vbar_el1", rn=9)
    r.take("isb")
    r.take("msr_cpacr_el1", rn=31)
    r.take("isb")
    r.constant(9, STACK_FLOOR + m["stack_extent"])
    install_sp = r.immediate("add_imm", 31, 9, 0)
    floor_words = r.constant(28, STACK_FLOOR)
    r.take("movz", rd=29, imm=0, shift=0)
    r.evidence.append(dict(rule="cold_register_only_context", pcs=[i.pc for i in code[:r.index]],
        current_el=4, reset_sctlr=RESET_SCTLR, vector_base=VECTOR,
        stack_floor=STACK_FLOOR, initial_sp=STACK_FLOOR + m["stack_extent"], install_sp=install_sp.pc))
    control_start = r.index
    for name, value in (("mair", MAIR), ("tcr", TCR), ("ttbr0", TTBR0)):
        r.constant(9, value, 4)
        r.take("msr_" + name + "_el1", rn=9)
    r.take("msr_ttbr1_el1", rn=31)
    for op in ("isb", "dsb_sy", "tlbi_vmalle1", "ic_iallu", "dsb_sy", "isb"):
        r.take(op)
    r.constant(9, SCTLR, 4)
    r.mark("enable_write")
    enable = r.take("msr_sctlr_el1", rn=9)
    r.take("isb")
    r.mark("after_enable")
    for reg, name in ((19, "sctlr"), (20, "mair"), (21, "tcr"), (22, "ttbr0"), (23, "ttbr1")):
        r.take("mrs_" + name + "_el1", rd=reg)
    r.evidence.append(dict(rule="static_normal_memory_enablement", pcs=[i.pc for i in code[control_start:r.index]],
        enable_pc=enable.pc, mair=MAIR, tcr=TCR, ttbr0=TTBR0, ttbr1=TTBR1, sctlr=SCTLR,
        mapped_pages=[p["va"] for p in mappings], table_bytes_rederived=True))
    r.mark("mmu_live"); r.mark("probe")
    targets = {"none": DATA, "text_write": TEXT, "ro_write": RO, "table_write": TABLES,
               "data_exec": DATA + 0xf00, "ro_exec": RO + 0xf00, "unmapped_read": STACK_TOP}
    probe = m["probe"]
    target = targets[probe]
    r.constant(9, target)
    r.mark("probe_op")
    if probe == "none":
        probe_ins = r.take("nop")
    elif probe.endswith("write"):
        probe_ins = r.take("str", rd=31, rn=9, imm=0, width=64)
    elif probe.endswith("exec"):
        probe_ins = r.take("br", rn=9)
    else:
        probe_ins = r.take("ldr", rd=10, rn=9, imm=0, width=64)
    r.take("nop")
    r.mark("arguments")
    argument_start = r.index
    # The reused callable ABI receives the arena provider base, then derives
    # its slot-array address internally. Slots begin sixteen bytes after A.
    r.constant(0, arena["entry_arena_base"])
    for reg, name in ((1, "index"), (2, "offset"), (3, "delta")):
        r.constant(reg, m[name], 4)
    r.mark("call_import")
    call = r.branch("import_caller", call=True)
    r.mark("after_call")
    for dest, source in ((20, 0), (21, 1), (22, 2)):
        r.take("mov_reg", rd=dest, rm=source)
    r.immediate("add_imm", 23, 31, 0)
    for dest, source in ((24, 28), (25, 29), (26, 30)):
        r.take("mov_reg", rd=dest, rm=source)
    r.branch("report_return")
    r.evidence.append(dict(rule="loaded_unique_arena_transfer_to_checked_module", call_pc=call.pc,
        target=imported["entry"], return_pc=call.pc + 4,
        literal_pcs=[i.pc for i in code[argument_start:(call.pc - TEXT) // 4]],
        arguments=[arena["entry_arena_base"], m["index"], m["offset"], m["delta"]],
        slots_pointer=arena["slots_pointer"],
        arena_sha256=arena["sha256"], transferred_owners=arena["owners"],
        imported_frame=module["frame"], initial_available=m["stack_extent"],
        outer_abort=imported["labels"]["stack_abort"],
        postcondition=module["postcondition"]))

    def report(name, item):
        start = r.index
        r.mark(name)
        r.take("movz", rd=0, imm=4, shift=0)
        r.constant(1, item["message_address"])
        write = r.take("hlt", imm=0xf000)
        r.take("movz", rd=0, imm=0x18, shift=0)
        r.constant(1, item["exit_address"])
        exit_ins = r.take("hlt", imm=0xf000)
        r.branch("park")
        effects = _effects(code[start:r.index])
        need(not any(effects.values()), name + " is not stackless")
        r.evidence.append(dict(rule="stackless_initialized_report", name=name,
            pcs=[i.pc for i in code[start:r.index]], status=item["status"],
            write_pc=write.pc, exit_pc=exit_ins.pc, **effects))

    report("report_return", reports[0])
    report("report_platform", reports[1])
    r.mark("exception")
    capture_start = r.index
    for reg, name in ((24, "esr"), (25, "elr"), (26, "far")):
        r.take("mrs_" + name + "_el1", rd=reg)
    r.immediate("add_imm", 27, 31, 0)
    capture = code[capture_start:r.index]
    need(not any(_effects(capture).values()), "exception capture must not touch memory or x28")
    report("report_exception", reports[2])
    r.mark("park")
    r.take("wfi")
    r.branch("park")
    r.mark("code_end")
    need(r.index == 115, "bootstrap instruction extent mismatch")
    effects = _effects(code[:r.index])
    expected_store = [probe_ins.pc] if probe.endswith("write") else []
    expected_load = [probe_ins.pc] if probe == "unmapped_read" else []
    need(effects["memory_store_pcs"] == expected_store and effects["memory_load_pcs"] == expected_load
         and effects["ordinary_call_pcs"] == [call.pc]
         and effects["x28_write_pcs"] == [x.pc for x in floor_words],
         "bootstrap memory/call/floor effects escape the checked entry/probe recipe")
    while r.index < 256:
        r.take("nop")
    r.mark("import_start")
    r.labels["import_caller"] = imported["entry"]
    # Each skipped instruction has already undergone fresh module checking and
    # the explicit relative-only relocation derivation above.
    r.index += IMPORT_SIZE // 4
    while r.pc < VECTOR:
        r.take("nop")
    r.mark("vector_base")
    vectors = []
    for _ in range(16):
        vectors.append(r.branch("exception").pc)
        for _ in range(31):
            r.take("nop")
    need(r.index == len(code) == 1024, "unclassified text/vector tail")
    vector_effects = _effects(code[512:])
    need(not any(vector_effects.values()), "terminal vectors must not access memory, call or alter x28")
    r.evidence.append(dict(rule="resident_terminal_vectors", base=VECTOR, slot_pcs=vectors,
        target=r.labels["exception"], capture_pcs=[i.pc for i in capture], **vector_effects))
    probe_evidence = dict(kind=probe, pc=probe_ins.pc, target=target, operation=probe_ins.op)
    if probe != "none":
        syndrome = 0x9600004f if probe.endswith("write") else 0x8600000f if probe.endswith("exec") else 0x96000007
        probe_evidence.update(esr=syndrome, far=target,
                              elr=target if probe.endswith("exec") else probe_ins.pc)
    r.evidence.append(dict(rule="explicit_terminal_permission_probe", **probe_evidence))
    return r, effects, probe_evidence


def _fixups(actual, sites):
    need(len(sites) == 24 and [f["site_va"] for f in actual] == sorted(sites),
         "typed fixup sites/order differ from final decoded fields", "fixups")
    for f in actual:
        site = sites[f["site_va"]]
        spec = _FIXUP_SPECS[site["kind"]]
        need(f["kind"] == site["kind"] and f["section"] == "text"
             and tuple(f[k] for k in ("mask", "signed", "scale", "min", "max")) == spec,
             "typed branch field grammar mismatch", "fixups")
        need(f["offset"] == f["site_va"] - TEXT
             and all(f[key] == site[key] for key in ("target", "target_va", "value")),
             "fixup equation disagrees with final native target", "fixups")
        need(spec[3] <= f["value"] <= spec[4] and f["value"] % spec[2] == 0,
             "branch displacement outside declared signed/scaled range", "fixups")


def _verify(elf, manifest):
    image = parse_elf(elf)
    _authority(manifest)
    reports = _reports(image)
    mappings = _tables(image)
    arena = _arena(image, manifest)
    module, imported = _import(image, manifest)
    code = decode_bytes(image.at(TEXT, PAGE, 5), TEXT)
    r, effects, probe = _recipe(code, manifest, reports, module, imported, arena, mappings)
    layout = dict(entry=TEXT, text_address=TEXT, text_offset=PAGE, text_size=PAGE,
        ro_address=RO, ro_offset=2 * PAGE, ro_size=PAGE, data_address=DATA, data_offset=3 * PAGE,
        data_size=PAGE, tables_address=TABLES, tables_offset=4 * PAGE, tables_size=3 * PAGE,
        stack_low=STACK_LOW, stack_top=STACK_TOP, stack_floor=STACK_FLOOR,
        initial_sp=STACK_FLOOR + manifest["stack_extent"], vector_base=VECTOR, vector_size=2048,
        import_address=IMPORT, import_size=IMPORT_SIZE, import_entry=IMPORT_ENTRY,
        arena_base=DATA, arena_size=arena["extent"])
    controls = dict(mair=MAIR, tcr=TCR, ttbr0=TTBR0, ttbr1=TTBR1, sctlr=SCTLR, reset_sctlr=RESET_SCTLR)
    need(all(manifest[k] == v for k, v in {**layout, **controls}.items()),
         "manifest layout/controls differ from loaded and decoded facts", "manifest_binding")
    need(manifest["labels"] == r.labels, "labels differ from rederived final coordinates", "manifest_binding")
    _fixups(manifest["fixups"], r.resolve())
    return dict(accepted=True, reasons=[], format=FORMAT, platform=PLATFORM,
        interface={field: manifest[field] for field in INTERFACE_FIELDS},
        layout=layout, controls=controls, labels=r.labels, reports=reports,
        mappings=mappings, arena=arena, module=module, **{"import": imported},
        effects=effects, probe=probe, recipe_evidence=r.evidence,
        decoded_instructions=len(code), elf_sha256=hashlib.sha256(elf).hexdigest(),
        limitations=[
            "Cold pinned single-CPU EL1h reset, physical reservations and absence of concurrent writers are premises.",
            "Static stage-1 tables and Normal Non-cacheable memory only; caches remain disabled and tables never change.",
            "The exact loaded arena establishes the restricted imported ownership contract; arbitrary raw arenas are not admitted.",
            "Only relative branches/calls and LR returns relocate; this is not a general linker or reusable-certificate theorem.",
            "Permission probes are explicitly admitted terminal test operations, not ordinary source access rights.",
            "QEMU, semihosting, independent decoders/checkers and their selected ISA semantics remain trusted implementations.",
            "No soundness theorem, EL0, resumable IRQ, dynamic mapping, SMP, DMA, hardware cache or performance claim follows."])


def verify_image(elf, manifest):
    """Freshly validate the entire final physical image and immutable interface."""
    try:
        return _verify(elf, manifest)
    except Rejected as exc:
        return dict(accepted=False, reasons=[str(exc)], rejection_stage=exc.stage)
    except (ScalarRejected, cold_checker.Rejected, module_checker.Rejected,
            KeyError, TypeError, IndexError, struct.error, OverflowError) as exc:
        return dict(accepted=False, reasons=[str(exc) or type(exc).__name__], rejection_stage="profile")
