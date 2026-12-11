"""Independent exact-image and decoded interrupt-context checker for R9.

No R9 emitter or source evaluator is imported. The existing independently
implemented A64 decoder supplies the unchanged instruction forms. Container,
permission and record-transfer rules are checked against the shared contract.
"""
from __future__ import annotations

import hashlib
import struct

from context_boot import checker as context
from spike.checker import Instruction, Image, Segment, Rejected as ScalarRejected


U64, PAGE = (1 << 64) - 1, 4096
FORMAT, PLATFORM = "veyra-irq-boot-1", "a53-qemu-9.2-irq"
TEXT, RO, DATA, TABLES, USER = 0x40200000, 0x40204000, 0x40205000, 0x40206000, 0x40209000
DEVICE_L2, DEVICE_L3 = 0x4020a000, 0x4020b000
VECTOR = TEXT + 12288
GICD, GICC, TIMER_IRQ = 0x08000000, 0x08010000, 30
EX_LOW, EX_TOP, EX_FLOOR = 0x40300000, 0x40304000, 0x40300200
KERNEL_LOW, KERNEL_TOP, KERNEL_FLOOR = 0x40304000, 0x40308000, 0x40304200
USER_LOW, USER_TOP = 0x40308000, 0x40309000
RAW = EX_TOP - 512
PROBES = ("none", "kernel_stale", "kernel_bad_sp", "kernel_bad_pc", "kernel_bad_pstate",
          "kernel_bad_floor", "kernel_bad_irq", "user_stale", "user_bad_sp", "user_bad_pc",
          "user_bad_pstate")
INTERFACE_FIELDS = ("seed", "nzcv", "generation", "stack_extent", "probe")
CONTROLS = dict(mair=0x44, tcr=0x80a03020, ttbr0=TABLES, ttbr1=0,
                sctlr=0x30d80819, reset_sctlr=0x00c50838, cpacr=0)
RECORD = dict(size=512, sp=248, elr=256, spsr=264, esr=272, irq_id=272, tpidr=280,
              tpidrro=288, generation=296, phase=304, count=312, token=320, entered=328)
ANCHORS = dict(entry=0, enable_write=48, after_enable=50, mmu_live=55,
    user_launch_setup=56, irq_setup=144, el0_entry=256,
    user_capture=384, kernel_entry=768, kernel_timer=936, kernel_unmask=959, kernel_resume_first=960,
    kernel_resume_body=961, kernel_ret=968, kernel_done=1024, kernel_capture=1120,
    user_return=1536, finish_validate=1792, user_fault=1984, report_return=2304,
    report_reject=2320, report_fault=2336, unexpected=2352, park=2384,
    code_end=2386, vector_base=3072)
USER_ANCHORS = dict(user_entry=0, user_svc=192, user_resume_first=193,
    user_resume_body=194, user_ret=201, user_done=224, user_stop=225)
LABELS = set(ANCHORS) | set(USER_ANCHORS) | {"user_stack_target", "launch_user",
    "user_raw_saved", "user_publish", "kernel_enter", "kernel_enter_commit", "enter_kernel_eret",
    "kernel_raw_saved", "kernel_publish", "kernel_clobber", "kernel_probe", "kernel_validate",
    "kernel_consume", "kernel_restore", "kernel_resume_eret", "user_probe", "user_validate",
    "user_consume", "user_restore", "user_resume_eret", "report_exception",
    "irq_ack", "irq_disable", "irq_eoi"}
FIXUP_FIELDS = {"kind", "section", "offset", "site_va", "target", "target_va",
                "mask", "signed", "scale", "min", "max", "value"}
FIXUP_SPECS = {"branch19": (0x00ffffe0, True, 4, -1048576, 1048572),
               "branch26": (0x03ffffff, True, 4, -134217728, 134217724)}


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


def decode_word(word, pc=0):
    need(type(word) is int and 0 <= word <= 0xffffffff, "instruction must be u32", "decode")
    need(type(pc) is int and 0 <= pc <= U64 and pc % 4 == 0, "PC must be aligned u64", "decode")
    system = word & 0xffffffe0
    reads = {0xd53be220: "cntp_ctl_el0"}
    writes = {0xd51be220: "cntp_ctl_el0", 0xd51be240: "cntp_cval_el0"}
    if system in reads:
        return Instruction(pc, word, "mrs_" + reads[system], rd=word & 31)
    if system in writes:
        return Instruction(pc, word, "msr_" + writes[system], rn=word & 31)
    if word & 0xfffff0ff == 0xd50340ff:
        return Instruction(pc, word, "msr_daifclr", imm=(word >> 8) & 15)
    if word & 0xffc00000 in (0xb9000000, 0xb9400000):
        return Instruction(pc, word, "ldr" if word & (1 << 22) else "str",
            rd=word & 31, rn=(word >> 5) & 31, imm=((word >> 10) & 4095) * 4, width=32)
    try:
        return context.decode_word(word, pc)
    except context.Rejected as exc:
        raise Rejected(str(exc), "decode") from exc


def decode_bytes(data, base=0):
    need(type(data) is bytes and len(data) % 4 == 0, "code must contain immutable whole words", "decode")
    return [decode_word(struct.unpack_from("<I", data, off)[0], base + off)
            for off in range(0, len(data), 4)]


def parse_elf(elf):
    need(type(elf) is bytes and len(elf) == 53248, "R9 requires an immutable 53248-byte ELF", "container")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", elf)
    need(header == (b"\x7fELF\x02\x01\x01" + bytes(9), 2, 183, 1, TEXT,
                    64, 0, 0, 64, 56, 6, 0, 0, 0), "ELF header differs from the R9 contract", "container")
    segments = []
    for i, (off, addr, size, flags) in enumerate(((4096, TEXT, 16384, 5), (20480, RO, 4096, 4),
            (24576, DATA, 4096, 6), (28672, TABLES, 12288, 4), (40960, USER, 4096, 5),
            (45056, DEVICE_L2, 8192, 4))):
        fields = struct.unpack_from("<IIQQQQQQ", elf, 64+56*i)
        need(fields == (1, flags, off, addr, addr, size, size, PAGE),
             f"PT_LOAD[{i}] physical/file/permission extent mismatch", "container")
        segments.append(Segment(off, addr, size, size, flags, PAGE))
    need(not any(elf[400:4096]), "unclassified ELF header bytes", "container")
    return Image(elf, TEXT, tuple(segments))


def _layout(m):
    return dict(TEXT=TEXT, RO=RO, DATA=DATA, TABLES=TABLES, USER=USER, VECTOR=VECTOR,
        exception_low=EX_LOW, exception_top=EX_TOP, exception_floor=EX_FLOOR,
        kernel_low=KERNEL_LOW, kernel_top=KERNEL_TOP, kernel_floor=KERNEL_FLOOR,
        user_low=USER_LOW, user_top=USER_TOP, initial_kernel_sp=KERNEL_FLOOR+m["stack_extent"],
        initial_user_sp=USER_TOP, text_size=16384, user_size=4096, elf_size=53248,
        DEVICE_L2=DEVICE_L2, DEVICE_L3=DEVICE_L3, GICD=GICD, GICC=GICC)


def _authority(m):
    required = set(INTERFACE_FIELDS) | {"format", "platform", "labels", "fixups", "layout", "controls", "record"}
    need(type(m) is dict and required <= set(m) <= required | {"operations", "stats"},
         "missing or unrecognized manifest fields", "manifest")
    for name, want in (("format", FORMAT), ("platform", PLATFORM)):
        need(type(m[name]) is str and m[name] == want, "unsupported "+name, "manifest")
    integer(m["seed"], "seed"); integer(m["nzcv"], "nzcv", 0, 15)
    integer(m["generation"], "generation", 1, 65534)
    integer(m["stack_extent"], "stack_extent", 64, 15872)
    need(m["stack_extent"] % 16 == 0, "kernel stack extent must be aligned16", "manifest")
    need(type(m["probe"]) is str and m["probe"] in PROBES, "unsupported probe", "manifest")
    for name, want in (("layout", _layout(m)), ("controls", CONTROLS), ("record", RECORD)):
        need(type(m[name]) is dict and set(m[name]) == set(want), name+" schema mismatch", "manifest")
        for field, value in m[name].items():
            integer(value, name+"."+field)
        need(m[name] == want, name+" differs from the closed contract", "manifest_binding")
    need(type(m["labels"]) is dict and set(m["labels"]) == LABELS, "label set mismatch", "manifest")
    for name, value in m["labels"].items():
        need(type(name) is str, "label name must be an exact string", "manifest")
        integer(value, "labels."+name)
    need(type(m["fixups"]) is list, "fixups must be a list", "manifest")
    for f in m["fixups"]:
        need(type(f) is dict and set(f) == FIXUP_FIELDS, "fixup schema mismatch", "manifest")
        for key in ("kind", "section", "target"):
            need(type(f[key]) is str, "fixup."+key+" must be an exact string", "manifest")
        need(f["kind"] in FIXUP_SPECS and f["section"] in ("text", "user"), "unsupported fixup kind/section", "manifest")
        need(type(f["signed"]) is bool, "fixup.signed must be Boolean", "manifest")
        for key in ("offset", "site_va", "target_va", "mask", "scale"):
            integer(f[key], "fixup."+key)
        for key in ("min", "max", "value"):
            integer(f[key], "fixup."+key, -U64, U64)


def _data(image, m):
    expected = bytearray(PAGE)
    for start in (0, 512):
        struct.pack_into("<Q", expected, start+296, m["generation"])
        struct.pack_into("<Q", expected, start+320, m["generation"])
    need(image.at(DATA, PAGE, 6) == bytes(expected), "records are not empty with declared generation/token", "record_data")
    reports = []; report_bytes = bytearray(PAGE)
    for i, name in enumerate(("RETURN", "REJECT", "FAULT", "UNEXPECTED")):
        msg = ("VEYRA-R9 "+name+"\n").encode()
        report_bytes[32*i:32*(i+1)] = msg.ljust(32, b"\0")
        struct.pack_into("<QQ", report_bytes, 192+16*i, 0x20026, i)
        reports.append(dict(status=i, message=msg.decode(), message_address=RO+32*i, exit_address=RO+192+16*i))
    need(image.at(RO, PAGE, 4) == bytes(report_bytes), "report/exit static data mismatch", "static_data")
    return reports


def _tables(image):
    tables = [struct.unpack("<512Q", image.at(TABLES+PAGE*i, PAGE, 4)) for i in range(3)]
    for level in range(2):
        for index, value in enumerate(tables[level]):
            want = ((TABLES+PAGE*(level+1))|3 if index == 1 else
                    DEVICE_L2|3 if level==0 and index==0 else 0)
            need(value == want,
                 f"L{level+1}[{index}] has unclassified mapping, attributes or child", "tables")
    rx, ro, rw = 0x0040000000000783, 0x0060000000000783, 0x0060000000000703
    urx, urw = 0x00200000000007c3, 0x0060000000000743
    roles = {**{i:("kernel_code", rx) for i in range(4)}, 4:("reports", ro), 5:("records", rw),
        **{i:("tables", ro) for i in (*range(6,9),10,11)}, 9:("user_code", urx),
        **{i:("exception_stack" if i<260 else "kernel_stack", rw) for i in range(256,264)},
        264:("user_stack", urw)}
    mappings = []; physical = set()
    for index, value in enumerate(tables[2]):
        va = (1<<30) | (1<<21) | (index<<12)
        if index not in roles:
            need(value == 0, f"unclassified L3[{index}] descriptor", "tables")
            continue
        role, flags = roles[index]
        need(value == va|flags, f"L3[{index}] role/physical/permission mismatch", "tables")
        pa = value & 0x0000fffffffff000
        need(pa == va and pa not in physical, "physical alias or nonidentity mapping", "tables")
        physical.add(pa)
        ap, pxn, uxn = (value>>6)&3, bool(value&(1<<53)), bool(value&(1<<54))
        el0 = bool(ap&1); writable = not bool(ap&2)
        need(not writable or (pxn and uxn), "writable executable permission", "tables")
        need(el0 == role.startswith("user_"), "user privilege differs from mapping role", "tables")
        mappings.append(dict(va=va, pa=pa, size=PAGE, role=role, descriptor=value,
            writable=writable, executable=not (uxn if el0 else pxn), el0=el0, pxn=pxn, uxn=uxn,
            attr_index=(value>>2)&7, shareability=(value>>8)&3, access_flag=bool(value&(1<<10))))
    device_l2=struct.unpack("<512Q",image.at(DEVICE_L2,PAGE,4))
    device_l3=struct.unpack("<512Q",image.at(DEVICE_L3,PAGE,4))
    for index,value in enumerate(device_l2):
        need(value==(DEVICE_L3|3 if index==64 else 0),
             f"device L2[{index}] has unclassified mapping or child", "tables")
    for index,value in enumerate(device_l3):
        address=GICD+index*PAGE
        want=(address|0x0060000000000707) if index in (0,16) else 0
        need(value==want, f"device L3[{index}] role/physical/permission mismatch", "tables")
        if value:
            need(address not in physical, "device physical alias", "tables")
            physical.add(address)
            mappings.append(dict(va=address,pa=address,size=PAGE,
                role="gic_distributor" if index==0 else "gic_cpu_interface",descriptor=value,
                writable=True,executable=False,el0=False,pxn=True,uxn=True,
                attr_index=1,shareability=3,access_flag=True))
    return mappings


class _Reader:
    """Consume actual decoded operands; labels and edges are derived here."""

    def __init__(self, code, base, anchors):
        self.code = code
        self.base = base
        self.anchors = anchors
        self.index = 0
        self.labels = {}
        self.edges = []

    @property
    def pc(self):
        return self.base + 4 * self.index

    def mark(self, name):
        need(name not in self.labels, "duplicate derived label " + name)
        if name in self.anchors:
            need(self.index == self.anchors[name], name + " anchor mismatch")
        self.labels[name] = self.pc

    def take(self, op, **fields):
        need(self.index < len(self.code), "truncated " + op + " recipe")
        ins = self.code[self.index]
        need(ins.pc == self.pc and ins.op == op
             and all(getattr(ins, key) == value for key, value in fields.items()),
             f"wrong {op} operands at {self.pc:#x}: {ins.op}")
        self.index += 1
        return ins

    def constant(self, reg, value, chunks=2):
        parts = [self.take("movz" if i == 0 else "movk", rd=reg, shift=16*i)
                 for i in range(chunks)]
        need(sum(ins.imm << ins.shift for ins in parts) == value,
             f"materialized x{reg} value at {parts[0].pc:#x} mismatch")

    def immediate(self, op, rd, rn, imm, flags=False):
        return self.take(op, rd=rd, rn=rn, imm=imm, flags=flags)

    def compare(self, left, right):
        return self.take("sub_reg", rd=31, rn=left, rm=right, shift=0, flags=True)

    def branch(self, label, cond=None):
        ins = self.take("b" if cond is None else "b_cond",
                        **({} if cond is None else {"cond": cond}))
        self.edges.append((ins, label))
        return ins

    def pad(self, index):
        need(self.index <= index, "recipe exceeded fixed region")
        while self.index < index:
            self.take("nop")

    def resolve(self):
        sites = {}
        for ins, label in self.edges:
            need(ins.target == self.labels[label],
                 f"wrong {label} branch target at {ins.pc:#x}")
            sites[ins.pc] = dict(kind="branch19" if ins.op == "b_cond" else "branch26",
                                section="text" if self.base == TEXT else "user",
                                offset=ins.pc-self.base, target=label,
                                target_va=ins.target, value=ins.target-ins.pc)
        return sites


def _recipe(code, user_code, m, reports):
    r = _Reader(code, TEXT, ANCHORS)
    g, seed = m["generation"], m["seed"]
    kernel_seed = seed ^ 0x3333333333333333
    ksp = KERNEL_FLOOR + m["stack_extent"]
    user_ps, kernel_ps = m["nzcv"] << 28, ((m["nzcv"] ^ 15) << 28) | 0x344
    pc = lambda name: TEXT+4*ANCHORS[name]
    upc = lambda name: USER+4*USER_ANCHORS[name]
    r.mark("entry")
    r.take("msr_daifset", imm=15); r.take("mrs_currentel", rd=9)
    r.immediate("sub_imm", 31, 9, 4, True); r.branch("unexpected", 1)
    r.take("msr_spsel", imm=1); r.take("mrs_sctlr_el1", rd=9)
    r.constant(10, CONTROLS["reset_sctlr"]); r.compare(9,10); r.branch("unexpected",1)
    r.constant(9,VECTOR); r.take("msr_vbar_el1",rn=9); r.take("isb")
    r.take("msr_cpacr_el1",rn=31); r.take("isb")
    r.constant(9,EX_TOP); r.immediate("add_imm",31,9,0)
    r.constant(28,EX_FLOOR); r.take("movz",rd=29,imm=0,shift=0)
    for name in ("mair","tcr","ttbr0"):
        r.constant(9,CONTROLS[name],4); r.take("msr_"+name+"_el1",rn=9)
    r.take("msr_ttbr1_el1",rn=31)
    for op in ("isb","dsb_sy","tlbi_vmalle1","ic_iallu","dsb_sy","isb"):
        r.take(op)
    r.constant(9,CONTROLS["sctlr"],4); r.mark("enable_write")
    r.take("msr_sctlr_el1",rn=9); r.take("isb"); r.mark("after_enable")
    for reg,name in ((19,"sctlr"),(20,"mair"),(21,"tcr"),(22,"ttbr0"),(23,"ttbr1")):
        r.take("mrs_"+name+"_el1",rd=reg)
    r.mark("mmu_live"); r.branch("irq_setup"); r.mark("user_launch_setup")
    r.constant(9,USER_TOP); r.take("msr_sp_el0",rn=9)
    r.constant(9,upc("user_entry")); r.take("msr_elr_el1",rn=9)
    r.take("movz",rd=9,imm=0,shift=0); r.take("msr_spsr_el1",rn=9)
    for name,c in (("tpidr_el0",0x1111111111111111),("tpidrro_el0",0x2222222222222222)):
        r.constant(9,seed^c,4); r.take("msr_"+name,rn=9)
    for reg in range(31): r.take("movz",rd=reg,imm=0,shift=0)
    r.constant(30,upc("user_done")); r.mark("launch_user"); r.take("eret"); r.branch("unexpected")

    r.pad(144); r.mark("irq_setup")
    r.take("msr_cntp_ctl_el0",rn=31); r.take("dsb_sy")
    r.constant(9,GICD); r.constant(11,GICC); r.take("movz",rd=10,imm=0,shift=0)
    r.take("str",rd=10,rn=9,imm=0,width=32); r.take("str",rd=10,rn=11,imm=0,width=32)
    r.constant(10,0xffff0000)
    for off in (0x180,0x280): r.take("str",rd=10,rn=9,imm=off,width=32)
    r.take("str",rd=31,rn=9,imm=0x80,width=32)
    r.constant(10,0x80808080); r.take("str",rd=10,rn=9,imm=0x41c,width=32)
    r.take("str",rd=31,rn=9,imm=0xc04,width=32)
    r.take("movz",rd=10,imm=0xff,shift=0); r.take("str",rd=10,rn=11,imm=4,width=32)
    r.take("str",rd=31,rn=11,imm=8,width=32)
    r.constant(10,0x40000000); r.take("str",rd=10,rn=9,imm=0x100,width=32)
    r.take("movz",rd=10,imm=1,shift=0)
    r.take("str",rd=10,rn=11,imm=0,width=32); r.take("str",rd=10,rn=9,imm=0,width=32)
    r.take("dsb_sy"); r.take("isb"); r.branch("user_launch_setup")

    def small_eq(base, off, value):
        r.take("ldr",rd=1,rn=base,imm=off,width=64)
        r.immediate("sub_imm",31,1,value,True); r.branch("report_reject",1)
    def eq(base,off,value):
        r.take("ldr",rd=1,rn=base,imm=off,width=64)
        r.constant(2,value,4); r.compare(1,2); r.branch("report_reject",1)
    def initial(base,phase):
        small_eq(base,304,phase); r.take("movz",rd=2,imm=g,shift=0)
        for off in (296,320):
            r.take("ldr",rd=1,rn=base,imm=off,width=64); r.compare(1,2); r.branch("report_reject",1)
        small_eq(base,312,0)
    def raw_save(prefix):
        r.immediate("sub_imm",31,31,512)
        for reg in range(0,30,2):
            r.take("stp",rd=reg,rt2=reg+1,rn=31,imm=8*reg,mode="offset")
        r.take("str",rd=30,rn=31,imm=240,width=64)
        for name,off in (("sp_el0",248),("elr_el1",256),("spsr_el1",264)):
            r.take("mrs_"+name,rd=9); r.take("str",rd=9,rn=31,imm=off,width=64)
        if prefix == "kernel":
            r.constant(9,GICC); r.mark("irq_ack"); r.take("ldr",rd=9,rn=9,imm=12,width=32)
        else:
            r.take("mrs_esr_el1",rd=9)
        r.take("str",rd=9,rn=31,imm=272,width=64)
        for name,off in (("tpidr_el0",280),("tpidrro_el0",288)):
            r.take("mrs_"+name,rd=9); r.take("str",rd=9,rn=31,imm=off,width=64)
        r.mark(prefix+"_raw_saved")
    def copy(label):
        for off in range(0,273,16):
            r.take("ldp",rd=1,rt2=2,rn=31,imm=off,mode="offset")
            r.take("stp",rd=1,rt2=2,rn=0,imm=off,mode="offset")
        r.take("ldr",rd=1,rn=31,imm=288,width=64); r.take("str",rd=1,rn=0,imm=288,width=64)
        r.take("movz",rd=1,imm=1,shift=0); r.mark(label); r.take("str",rd=1,rn=0,imm=304,width=64)
    def clobber():
        for reg in range(31): r.take("movz",rd=reg,imm=0,shift=0)
        r.constant(28,EX_FLOOR)
        for name in ("nzcv","sp_el0","elr_el1","spsr_el1","tpidr_el0","tpidrro_el0"):
            r.take("msr_"+name,rn=31)
    def consume():
        r.take("str",rd=31,rn=0,imm=320,width=64)
        r.take("movz",rd=1,imm=2,shift=0); r.take("str",rd=1,rn=0,imm=304,width=64)
        r.take("movz",rd=1,imm=1,shift=0); r.take("str",rd=1,rn=0,imm=312,width=64)
    def restore(raw,label):
        for off,name in ((248,"sp_el0"),(256,"elr_el1"),(264,"spsr_el1"),(280,"tpidr_el0"),(288,"tpidrro_el0")):
            r.take("ldr",rd=1,rn=0,imm=off,width=64); r.take("msr_"+name,rn=1)
        r.take("mov_reg",rd=30,rm=0)
        for reg in range(0,30,2):
            r.take("ldp",rd=reg,rt2=reg+1,rn=30,imm=8*reg,mode="offset")
        r.take("ldr",rd=30,rn=30,imm=240,width=64)
        if raw: r.immediate("add_imm",31,31,512)
        r.mark(label); r.take("eret"); r.branch("unexpected")

    r.pad(256); r.mark("el0_entry"); raw_save("user")
    r.take("ldr",rd=1,rn=31,imm=272,width=64)
    r.constant(2,0x56000088); r.compare(1,2); r.branch("user_capture",0)
    r.constant(2,0x56000089); r.compare(1,2); r.branch("finish_validate",0)
    r.branch("user_fault")
    r.pad(384); r.mark("user_capture"); r.constant(0,DATA); initial(0,0)
    for off,value in ((248,USER_TOP-64),(256,upc("user_resume_first")),(264,user_ps),(272,0x56000088)):
        eq(31,off,value)
    copy("user_publish")
    r.mark("kernel_enter"); r.constant(3,DATA+512); initial(3,0); small_eq(3,328,0)
    r.take("movz",rd=1,imm=1,shift=0); r.mark("kernel_enter_commit"); r.take("str",rd=1,rn=3,imm=328,width=64)
    for reg in range(31): r.take("movz",rd=reg,imm=0,shift=0)
    r.constant(28,KERNEL_FLOOR); r.take("msr_nzcv",rn=31)
    r.constant(9,ksp); r.take("msr_sp_el0",rn=9)
    r.constant(9,pc("kernel_entry")); r.take("msr_elr_el1",rn=9)
    r.take("movz",rd=9,imm=0x3c4,shift=0); r.take("msr_spsr_el1",rn=9)
    for name,c in (("tpidr_el0",0x1111111111111111),("tpidrro_el0",0x2222222222222222)):
        r.constant(9,kernel_seed^c,4); r.take("msr_"+name,rn=9)
    r.constant(30,pc("kernel_done")); r.immediate("add_imm",31,31,512)
    r.mark("enter_kernel_eret"); r.take("eret"); r.branch("unexpected")

    r.pad(768); r.mark("kernel_entry")
    r.immediate("add_imm",9,31,0); r.take("sub_reg",rd=9,rn=9,rm=28,shift=0,flags=True)
    r.branch("unexpected",3); r.immediate("sub_imm",31,9,64,True); r.branch("unexpected",3)
    r.take("stp",rd=29,rt2=30,rn=31,imm=-16,mode="pre")
    r.immediate("add_imm",29,31,0); r.immediate("sub_imm",31,31,48)
    r.constant(9,kernel_seed^0xa5a5a5a5a5a5a5a5,4)
    for off in (0,16,32): r.take("stp",rd=9,rt2=9,rn=31,imm=off,mode="offset")
    for name,c in (("tpidr_el0",0x1111111111111111),("tpidrro_el0",0x2222222222222222)):
        r.constant(9,kernel_seed^c,4); r.take("msr_"+name,rn=9)
    r.constant(9,(m["nzcv"]^15)<<28,4); r.take("msr_nzcv",rn=9)
    for reg in (*range(28),30): r.constant(reg,kernel_seed^(((reg+1)*0x0101010101010101)&U64),4)
    r.pad(936); r.mark("kernel_timer"); r.take("msr_cntp_cval_el0",rn=31)
    r.take("movz",rd=9,imm=1,shift=0); r.take("msr_cntp_ctl_el0",rn=9); r.take("isb")
    r.take("mrs_cntp_ctl_el0",rd=9); r.immediate("sub_imm",31,9,5,True); r.branch("unexpected",1)
    r.constant(9,(m["nzcv"]^15)<<28,4); r.take("msr_nzcv",rn=9)
    r.constant(9,kernel_seed^((10*0x0101010101010101)&U64),4)
    r.pad(959); r.mark("kernel_unmask"); r.take("msr_daifclr",imm=2)
    r.mark("kernel_resume_first"); r.take("nop")
    r.mark("kernel_resume_body"); r.take("mrs_tpidr_el0",rd=9); r.take("mrs_tpidrro_el0",rd=10)
    for reg,off in ((11,0),(13,16),(15,32)):
        r.take("ldp",rd=reg,rt2=reg+1,rn=31,imm=off,mode="offset")
    r.immediate("add_imm",31,29,0); r.take("ldp",rd=29,rt2=30,rn=31,imm=16,mode="post")
    r.mark("kernel_ret"); r.take("ret",rn=30)
    r.pad(1024); r.mark("kernel_done"); r.take("msr_daifset",imm=15); r.take("msr_spsel",imm=1)
    r.constant(28,EX_FLOOR); r.branch("user_return")

    r.pad(1120); r.mark("kernel_capture"); raw_save("kernel")
    small_eq(31,272,30); r.mark("irq_disable"); r.take("msr_cntp_ctl_el0",rn=31); r.take("isb")
    r.take("mrs_cntp_ctl_el0",rd=9); r.immediate("sub_imm",31,9,0,True); r.branch("report_reject",1)
    r.take("dsb_sy"); r.constant(9,GICC); r.take("ldr",rd=10,rn=31,imm=272,width=64)
    r.mark("irq_eoi"); r.take("str",rd=10,rn=9,imm=16,width=32); r.take("dsb_sy"); r.take("isb")
    r.constant(3,DATA); small_eq(3,304,1); r.take("movz",rd=2,imm=g,shift=0)
    for off in (296,320):
        r.take("ldr",rd=1,rn=3,imm=off,width=64); r.compare(1,2); r.branch("report_reject",1)
    r.constant(0,DATA+512); initial(0,0); small_eq(0,328,1); eq(31,272,30)
    copy("kernel_publish"); r.mark("kernel_clobber"); clobber(); r.constant(0,DATA+512)
    kernel_probes = {"kernel_stale":(g+1,320),"kernel_bad_sp":(KERNEL_TOP+16,248),
        "kernel_bad_pc":(pc("kernel_resume_first")+4,256),"kernel_bad_pstate":(kernel_ps|0x80,264),
        "kernel_bad_floor":(KERNEL_FLOOR+16,224), "kernel_bad_irq":(31,272)}
    value,off = kernel_probes.get(m["probe"],(g,320))
    r.mark("kernel_probe"); r.constant(1,value,4); r.take("str",rd=1,rn=0,imm=off,width=64)
    r.mark("kernel_validate"); initial(0,1)
    for off,value in ((248,ksp-64),(256,pc("kernel_resume_first")),(264,kernel_ps),(224,KERNEL_FLOOR),(272,30)):
        eq(0,off,value)
    r.mark("kernel_consume"); consume(); r.mark("kernel_restore"); restore(True,"kernel_resume_eret")

    r.pad(1536); r.mark("user_return"); clobber(); r.constant(0,DATA)
    user_probes = {"user_stale":(g+1,320),"user_bad_sp":(KERNEL_TOP,248),
        "user_bad_pc":(pc("kernel_entry"),256),"user_bad_pstate":(user_ps|0x3c4,264)}
    value,off = user_probes.get(m["probe"],(g,320))
    r.mark("user_probe"); r.constant(1,value,4); r.take("str",rd=1,rn=0,imm=off,width=64)
    r.mark("user_validate"); initial(0,1)
    for off,value in ((248,USER_TOP-64),(256,upc("user_resume_first")),(264,user_ps),(272,0x56000088)):
        eq(0,off,value)
    r.constant(3,DATA+512)
    for off,value in ((304,2),(312,1),(320,0),(328,1)): small_eq(3,off,value)
    r.mark("user_consume"); consume(); r.mark("user_restore"); restore(False,"user_resume_eret")

    r.pad(1792); r.mark("finish_validate"); r.constant(0,DATA); small_eq(0,304,2)
    r.take("movz",rd=2,imm=g,shift=0); r.take("ldr",rd=1,rn=0,imm=296,width=64)
    r.compare(1,2); r.branch("report_reject",1)
    small_eq(0,312,1); small_eq(0,320,0); r.constant(3,DATA+512)
    for off,value in ((304,2),(312,1),(320,0),(328,1)): small_eq(3,off,value)
    for off,value in ((248,USER_TOP),(256,upc("user_stop")),(264,user_ps),(272,0x56000089)):
        eq(31,off,value)
    r.branch("report_return")
    r.pad(1984); r.mark("user_fault")
    r.branch("unexpected")

    def report(item):
        r.take("movz",rd=0,imm=4,shift=0); r.constant(1,item["message_address"]); r.take("hlt",imm=0xf000)
        r.take("movz",rd=0,imm=0x18,shift=0); r.constant(1,item["exit_address"]); r.take("hlt",imm=0xf000)
        r.branch("park")
    for at,name,item in ((2304,"report_return",reports[0]),(2320,"report_reject",reports[1]),(2336,"report_fault",reports[2])):
        r.pad(at); r.mark(name); r.constant(9,EX_TOP); r.immediate("add_imm",31,9,0); report(item)
    r.pad(2352); r.mark("unexpected"); r.take("msr_spsel",imm=1)
    for reg,name in ((24,"esr_el1"),(25,"elr_el1"),(26,"far_el1")): r.take("mrs_"+name,rd=reg)
    r.immediate("add_imm",27,31,0); r.constant(9,EX_TOP); r.immediate("add_imm",31,9,0)
    r.mark("report_exception"); report(reports[3])
    r.pad(2384); r.mark("park"); r.take("wfi"); r.branch("park"); r.mark("code_end")
    r.pad(3072); r.mark("vector_base")
    for slot in range(16):
        r.branch("kernel_capture" if slot==1 else "el0_entry" if slot==8 else "unexpected")
        for _ in range(31): r.take("nop")
    r.pad(4096); need(r.index == len(code), "unclassified kernel code tail")

    u = _Reader(user_code, USER, USER_ANCHORS)
    u.mark("user_entry"); u.take("stp",rd=29,rt2=30,rn=31,imm=-16,mode="pre")
    u.immediate("add_imm",29,31,0); u.immediate("sub_imm",31,31,48)
    u.constant(9,seed^0xa5a5a5a5a5a5a5a5,4)
    for off in (0,16,32): u.take("stp",rd=9,rt2=9,rn=31,imm=off,mode="offset")
    u.constant(9,seed^0x1111111111111111,4); u.take("msr_tpidr_el0",rn=9)
    u.constant(9,user_ps,4); u.take("msr_nzcv",rn=9)
    for reg in (*range(29),30): u.constant(reg,seed^(((reg+1)*0x0101010101010101)&U64),4)
    u.pad(190)
    u.take("nop"); u.take("nop")
    u.mark("user_svc")
    u.take("svc",imm=0x88)
    u.mark("user_resume_first")
    u.take("nop")
    u.mark("user_resume_body"); u.take("mrs_tpidr_el0",rd=9); u.take("mrs_tpidrro_el0",rd=10)
    for reg,off in ((11,0),(13,16),(15,32)):
        u.take("ldp",rd=reg,rt2=reg+1,rn=31,imm=off,mode="offset")
    u.immediate("add_imm",31,29,0); u.take("ldp",rd=29,rt2=30,rn=31,imm=16,mode="post")
    u.mark("user_ret"); u.take("ret",rn=30)
    u.pad(224); u.mark("user_done"); u.take("svc",imm=0x89)
    u.mark("user_stop"); u.branch("user_stop"); u.pad(1024)
    need(u.index==len(user_code), "unclassified user code tail")
    labels = r.labels | u.labels | {"user_stack_target":USER_LOW}
    r.labels = u.labels = labels
    return labels, r.resolve() | u.resolve()


def _fixups(actual, sites):
    need(len(actual) == len(sites) and [f["site_va"] for f in actual] == sorted(sites),
         "typed fixup site count/order differs from decoded branches", "fixups")
    for f in actual:
        site = sites[f["site_va"]]; spec = FIXUP_SPECS[site["kind"]]
        need(all(f[key] == site[key] for key in ("kind","section","offset","target","target_va","value")),
             "typed fixup differs from final decoded section/target", "fixups")
        need(tuple(f[key] for key in ("mask","signed","scale","min","max")) == spec,
             "typed branch grammar mismatch", "fixups")
        need(spec[3] <= f["value"] <= spec[4] and f["value"]%4 == 0,
             "branch displacement outside range", "fixups")


def _record_flow(code, labels, m):
    """Walk actual adapter instructions with two distinct opaque field origins.

    The recipe checker establishes the body boundary assumptions. This walk
    independently follows actual operands, addresses, guards and branches.
    It records initialized raw saves, concrete guard dependencies, unique
    record publication/consumption and all restored field identities. Labels
    select admitted boundaries and intentional probe sites; they never create
    a save, copy, guard, publication, consumption or restored register value.
    """
    by_pc = {ins.pc:ins for ins in code}
    need(len(by_pc) == len(code), "duplicate instruction coordinates", "record_flow")
    g, seed = m["generation"], m["seed"]
    kseed, ksp = seed ^ 0x3333333333333333, KERNEL_FLOOR+m["stack_extent"]
    user_ps, kernel_ps = m["nzcv"] << 28, ((m["nzcv"]^15)<<28)|0x344
    sys_offsets = {"sp_el0":248, "elr_el1":256, "spsr_el1":264, "esr_el1":272,
                   "tpidr_el0":280, "tpidrro_el0":288}
    owned = {name:{off:0 for off in range(0,336,8)} for name in ("user", "kernel")}
    for record in owned.values(): record[296] = record[320] = g
    versions = {(name,off):0 for name in owned for off in owned[name]}
    concrete, origins, paths = {}, {}, []
    terminal = None
    resumes = dict(user=0,kernel=0)
    kernel_probes = {"kernel_stale":(g+1,320),"kernel_bad_sp":(KERNEL_TOP+16,248),
        "kernel_bad_pc":(labels["kernel_resume_first"]+4,256),"kernel_bad_pstate":(kernel_ps|0x80,264),
        "kernel_bad_floor":(KERNEL_FLOOR+16,224), "kernel_bad_irq":(31,272)}
    user_probes = {"user_stale":(g+1,320),"user_bad_sp":(KERNEL_TOP,248),
        "user_bad_pc":(labels["kernel_entry"],256),"user_bad_pstate":(user_ps|0x3c4,264)}

    def number(value):
        if type(value) is int: return value
        need(value in concrete, "unknown symbolic scalar", "record_flow")
        return concrete[value]

    def boundary(origin, kind):
        """Opaque identities with fixture bits used only for actual guard outcomes."""
        is_kernel = kind == "kernel"
        s = kseed if is_kernel else seed
        vals = {i:s^(((i+1)*0x0101010101010101)&U64) for i in range(31)}
        vals[29] = (ksp if is_kernel else USER_TOP)-16
        if is_kernel: vals[28] = KERNEL_FLOOR
        ps = kernel_ps if is_kernel else user_ps
        sp0 = (ksp if is_kernel else USER_TOP)-64
        elr = labels["kernel_resume_first" if is_kernel else "user_resume_first"]
        # IRQ exception entry does not establish a fresh ESR. Its saved field
        # 272 must instead be an origin-bound GICC_IAR value, read after all
        # interrupted general registers have actually reached the raw record.
        esr = 0x56000088
        if origin == "finish":
            sp0, elr, esr = USER_TOP, labels["user_stop"], 0x56000089
            vals[9], vals[10] = seed^0x1111111111111111, seed^0x2222222222222222
            for i in range(11,17): vals[i] = seed^0xa5a5a5a5a5a5a5a5
            vals[29], vals[30] = 0, labels["user_done"]
        regs = {i:(origin,"reg",i) for i in range(31)}
        for i,v in vals.items(): concrete[regs[i]] = v
        system = {name:(origin,"sys",name) for name in sys_offsets}
        values = dict(sp_el0=sp0,elr_el1=elr,spsr_el1=ps,esr_el1=esr,
            tpidr_el0=s^0x1111111111111111,tpidrro_el0=s^0x2222222222222222)
        for name,value in values.items(): concrete[system[name]] = value
        system["far_el1"] = 0
        fields = {8*i:regs[i] for i in range(31)} | {off:system[name] for name,off in sys_offsets.items()}
        if is_kernel:
            fields[272] = (origin, "device", "iar")
            concrete[fields[272]] = 30
        origins[origin] = dict(regs=regs.copy(),system=system.copy(),fields=fields)
        return regs,system,fields

    def walk(stage, origin, kind, start):
        nonlocal terminal
        owns_raw = stage != "user_return"
        if owns_raw:
            regs,system,expected = boundary(origin,kind)
        else:
            regs = {i:0 for i in range(31)}; system = {name:0 for name in sys_offsets}
            expected = origins["user"]["fields"]
        reg_origins = {i:None for i in range(31)}
        raw, events, guards, proven = {}, [], [], {}
        device = dict(timer_ctl=5, iar=30)
        device_versions = dict(timer_ctl=0, iar=0)
        irq_claimed = False
        irq_completed = False
        timer_disable_isb = False
        timer_disable_dsb = False
        eoi_dsb = False
        eoi_isb = False
        raw_versions = {off:0 for off in range(0,296,8)}
        sp, ip, steps, equal, cmp_fact = EX_TOP, labels[start], 0, None, None
        before = {name:dict(record) for name,record in owned.items()}
        consuming = False
        outcome = None
        own = "kernel" if stage == "kernel_capture" else "user"
        def rv(reg,as_sp=False): return sp if reg==31 and as_sp else 0 if reg==31 else regs[reg]
        def rr(reg): return None if reg==31 else reg_origins[reg]
        def locate(address):
            need(type(address) is int and 0<=address<=U64, "record address wraps", "record_flow")
            if RAW<=address<RAW+296 and (address-RAW)%8==0:
                return "raw",raw,address-RAW
            for name,base in (("user",DATA),("kernel",DATA+512)):
                if base<=address<=base+328 and (address-base)%8==0:
                    return name,owned[name],address-base
            raise Rejected(f"record operation leaves field grammar at {address:#x}","record_flow")
        def version(name,off):
            return (raw_versions[off] if name=="raw" else device_versions[off]
                    if name=="device" else versions[(name,off)])
        def load(address,ins):
            name,mem,off=locate(address)
            need(off in mem, f"uninitialized {name}[{off}] load", "record_flow")
            value=mem[off]
            events.append(dict(pc=ins.pc,operation="load",region=name,offset=off,value=value))
            return value,(name,off,version(name,off))
        def require_guard(name,off,value):
            need(proven.get((name,off,version(name,off))) == value,
                 f"missing decoded equality guard for {name}[{off}] == {value}", "record_flow")
        def require_initial(name,phase):
            for off,value in ((304,phase),(296,g),(320,g),(312,0)): require_guard(name,off,value)
        def check_complete(name,fields):
            need(all(owned[name].get(off)==value for off,value in fields.items()),
                 f"{name} context is incomplete or lost an opaque field identity", "record_flow")
        def store(address,value,ins):
            nonlocal consuming
            name,mem,off=locate(address)
            n=number(value)
            if name=="raw":
                need(owns_raw and off not in raw, "raw field overwritten or no raw reservation", "record_flow")
                need(value==expected[off], f"raw[{off}] lost incoming {origin} identity", "record_flow")
            else:
                need(stage not in ("finish","fault"), "terminal entry overwrites an owned context", "record_flow")
                if stage=="kernel_capture":
                    need(name=="kernel", "kernel capture/resume modified UserTrapFrame", "record_flow")
                if stage=="user_return":
                    need(name=="user", "user restore modified KernelContFrame", "record_flow")
                probe_kind = "kernel" if stage=="kernel_capture" else "user" if stage=="user_return" else None
                probe_site = labels[probe_kind+"_probe"]+16 if probe_kind else None
                if ins.pc==probe_site:
                    wanted=(kernel_probes if probe_kind=="kernel" else user_probes).get(m["probe"],(g,320))
                    need(name==probe_kind and (n,off)==wanted, "probe changed an unauthorized field/value", "record_flow")
                    need(mem[304]==1 and mem[312]==0, "probe is outside a pending owned context", "record_flow")
                elif off<296:
                    need(stage in ("user_capture","kernel_capture") and name==own,
                         "context payload overwritten outside capture", "record_flow")
                    require_initial(name,0)
                    if name=="user":
                        for k,v in ((248,USER_TOP-64),(256,labels["user_resume_first"]),(264,user_ps),(272,0x56000088)):
                            require_guard("raw",k,v)
                    else:
                        require_guard("kernel",328,1)
                        for k,v in ((304,1),(296,g),(320,g)): require_guard("user",k,v)
                        require_guard("raw",272,30)
                        need(irq_completed and eoi_dsb and eoi_isb,
                             "IRQ capture precedes checked timer disable/EOI completion", "record_flow")
                    need(mem[304]==0 and mem[296]==g and mem[320]==g and mem[312]==0,
                         "capture overwrote unavailable context", "record_flow")
                    need(value==raw.get(off)==expected[off], "wrong source or field in record copy", "record_flow")
                elif off==304 and n==1:
                    need(stage in ("user_capture","kernel_capture") and name==own,
                         "publication outside own capture", "record_flow")
                    require_initial(name,0); check_complete(name,expected)
                elif off==328 and n==1:
                    need(stage=="user_capture" and name=="kernel", "unadmitted fresh kernel entry", "record_flow")
                    require_initial("kernel",0); require_guard("kernel",328,0)
                    need(owned["user"][304]==1 and owned["user"][320]==g,
                         "KernelEnter lacks retained UserPending", "record_flow")
                elif off==320 and n==0:
                    need(stage in ("kernel_capture","user_return") and name==own,
                         "token consumed by wrong return path", "record_flow")
                    require_initial(name,1)
                    fields=origins[name]["fields"]
                    check_complete(name,fields)
                    checks=((248,ksp-64),(256,labels["kernel_resume_first"]),(264,kernel_ps),
                            (224,KERNEL_FLOOR),(272,30)) if name=="kernel" else (
                            (248,USER_TOP-64),(256,labels["user_resume_first"]),(264,user_ps),(272,0x56000088))
                    for k,v in checks: require_guard(name,k,v)
                    if name=="user":
                        for k,v in ((304,2),(312,1),(320,0),(328,1)): require_guard("kernel",k,v)
                    need(mem[304]==1 and mem[296]==g and mem[320]==g and mem[312]==0,
                         "consume lacks matching record and one live token", "record_flow")
                    consuming=True
                elif off==304 and n==2:
                    need(consuming and name==own and mem[320]==0 and mem[304]==1,
                         "Consumed phase precedes unique token consumption", "record_flow")
                elif off==312 and n==1:
                    need(consuming and name==own and mem[320]==0 and mem[304]==2 and mem[312]==0,
                         "resume count lacks unique consumption", "record_flow")
                else:
                    raise Rejected(f"unclassified owned record store {name}[{off}]", "record_flow")
            mem[off]=value
            if name=="raw": raw_versions[off]+=1
            else: versions[(name,off)]+=1
            events.append(dict(pc=ins.pc,operation="store",region=name,offset=off,value=value))

        while steps<700:
            steps+=1
            if ip in (labels["report_reject"],labels["report_fault"],labels["report_return"]):
                outcome = ("rejected" if ip==labels["report_reject"] else
                           "fault" if ip==labels["report_fault"] else "returned")
                need(not consuming, "terminal path after token consumption but before restore", "record_flow")
                terminal=outcome
                break
            need(ip in by_pc and TEXT<=ip<TEXT+16384, "record flow escaped admitted kernel text", "record_flow")
            ins=by_pc[ip]; next_ip=ip+4
            if consuming:
                need(ins.op not in ("b","b_cond","bl","blr","svc","ret"),
                     "control transfer after consume before ERET", "record_flow")
            if ins.op=="movz": regs[ins.rd]=ins.imm<<ins.shift; reg_origins[ins.rd]=None
            elif ins.op=="movk":
                regs[ins.rd]=(number(regs[ins.rd])&~(65535<<ins.shift))|(ins.imm<<ins.shift)
                reg_origins[ins.rd]=None
            elif ins.op=="mov_reg":
                regs[ins.rd]=rv(ins.rm); reg_origins[ins.rd]=rr(ins.rm)
            elif ins.op in ("sub_imm","add_imm","sub_reg"):
                a=number(rv(ins.rn,ins.op.endswith("_imm")))
                b=ins.imm if ins.op.endswith("_imm") else number(rv(ins.rm))
                value=(a-b if ins.op.startswith("sub") else a+b)&U64
                if ins.flags:
                    equal=value==0; cmp_fact=None
                    if ins.op.startswith("sub"):
                        if rr(ins.rn) is not None: cmp_fact=(rr(ins.rn),b)
                        elif not ins.op.endswith("_imm") and rr(ins.rm) is not None: cmp_fact=(rr(ins.rm),a)
                if ins.rd==31:
                    if not ins.flags: sp=value
                else: regs[ins.rd]=value; reg_origins[ins.rd]=None
            elif ins.op == "mrs_cntp_ctl_el0":
                need(stage == "kernel_capture" and irq_claimed and not irq_completed,
                     "timer readback outside acknowledged IRQ", "record_flow")
                need(timer_disable_isb, "timer readback lacks post-disable ISB", "record_flow")
                regs[ins.rd] = device["timer_ctl"]
                reg_origins[ins.rd] = ("device", "timer_ctl", device_versions["timer_ctl"])
                events.append(dict(pc=ins.pc,operation="timer_readback",value=regs[ins.rd]))
            elif ins.op == "msr_cntp_ctl_el0":
                need(stage == "kernel_capture" and irq_claimed and not irq_completed,
                     "timer disable outside acknowledged IRQ", "record_flow")
                need(number(rv(ins.rn)) == 0, "IRQ path does not disable timer", "record_flow")
                device["timer_ctl"] = 0; device_versions["timer_ctl"] += 1
                timer_disable_isb = timer_disable_dsb = False
                events.append(dict(pc=ins.pc,operation="timer_disable",value=0))
            elif ins.op.startswith("mrs_"):
                if owns_raw:
                    need(all(raw.get(8*i)==expected[8*i] for i in range(31)),
                         "scratch MRS precedes all opaque GPR saves", "record_flow")
                name=ins.op[4:]
                need(not (stage=="kernel_capture" and name=="esr_el1"),
                     "IRQ path treats stale ESR as fresh syndrome authority", "record_flow")
                need(name in system, "unmodeled system-register read", "record_flow")
                regs[ins.rd]=system[name]; reg_origins[ins.rd]=None
            elif ins.op.startswith("msr_"):
                name=ins.op[4:]
                need(name in (*sys_offsets,"nzcv"), "unmodeled system-register write", "record_flow")
                system[name]=rv(ins.rn)
                if name=="nzcv": equal=None; cmp_fact=None
            elif ins.op in ("str","ldr") and ins.width == 32:
                address=number(rv(ins.rn,True))+ins.imm
                need(stage == "kernel_capture", "MMIO outside IRQ capture", "record_flow")
                if ins.op == "ldr":
                    need(address == GICC+12 and not irq_claimed,
                         "duplicate or wrong interrupt acknowledge", "record_flow")
                    need(all(raw.get(8*i)==expected[8*i] for i in range(31)),
                         "interrupt acknowledge clobbers unsaved GPRs", "record_flow")
                    irq_claimed = True
                    regs[ins.rd] = expected[272]
                    reg_origins[ins.rd] = ("device", "iar", device_versions["iar"])
                    events.append(dict(pc=ins.pc,operation="irq_ack",address=address,value=30))
                else:
                    need(address == GICC+16 and irq_claimed and not irq_completed,
                         "duplicate or wrong interrupt completion", "record_flow")
                    require_guard("raw",272,30)
                    require_guard("device","timer_ctl",0)
                    need(rv(ins.rd)==expected[272], "EOI lost acknowledged IRQ identity", "record_flow")
                    need(device["timer_ctl"]==0 and timer_disable_isb and timer_disable_dsb,
                         "EOI precedes completed timer disable", "record_flow")
                    irq_completed = True
                    events.append(dict(pc=ins.pc,operation="irq_eoi",address=address,value=30))
            elif ins.op in ("stp","ldp","str","ldr"):
                if ins.op in ("stp","ldp"): need(ins.mode=="offset", "record pair writeback is not admitted", "record_flow")
                need(ins.width==64, "record transfer is not u64", "record_flow")
                address=number(rv(ins.rn,True))+ins.imm
                if ins.op=="str": store(address,rv(ins.rd),ins)
                elif ins.op=="ldr": regs[ins.rd],reg_origins[ins.rd]=load(address,ins)
                elif ins.op=="stp":
                    first,second=rv(ins.rd),rv(ins.rt2)
                    store(address,first,ins); store(address+8,second,ins)
                else:
                    first,second=load(address,ins),load(address+8,ins)
                    regs[ins.rd],reg_origins[ins.rd]=first
                    regs[ins.rt2],reg_origins[ins.rt2]=second
            elif ins.op=="b_cond":
                need(ins.cond in (0,1) and equal is not None, "unmodeled record guard", "record_flow")
                taken=equal if ins.cond==0 else not equal
                guards.append(dict(pc=ins.pc,equal=equal,taken=taken,field=cmp_fact))
                if equal and cmp_fact is not None:
                    field,value=cmp_fact
                    name,off,ver=field
                    need(ver==version(name,off), "equality refers to overwritten field version", "record_flow")
                    proven[field]=value
                if taken: next_ip=ins.target
            elif ins.op=="b": next_ip=ins.target
            elif ins.op in ("isb","dsb_sy"):
                need(stage == "kernel_capture" and irq_claimed,
                     "device barrier outside captured IRQ", "record_flow")
                if irq_completed:
                    if ins.op=="dsb_sy": eoi_dsb=True
                    else:
                        need(eoi_dsb, "EOI ISB precedes completion DSB", "record_flow")
                        eoi_isb=True
                elif ins.op=="isb":
                    need(device["timer_ctl"]==0, "disable ISB precedes timer disable", "record_flow")
                    timer_disable_isb=True
                else:
                    require_guard("device","timer_ctl",0)
                    need(timer_disable_isb, "disable DSB precedes ISB/readback", "record_flow")
                    timer_disable_dsb=True
                events.append(dict(pc=ins.pc,operation=ins.op))
            elif ins.op=="nop": pass
            elif ins.op=="eret":
                need(sp==EX_TOP, "ERET retains raw stack allocation", "record_flow")
                if stage=="user_capture":
                    need(not consuming and owned["user"][304]==1 and owned["user"][320]==g
                         and owned["user"][312]==0, "KernelEnter lost UserPending", "record_flow")
                    check_complete("user",origins["user"]["fields"])
                    need(owned["kernel"][304]==0 and owned["kernel"][320]==g
                         and owned["kernel"][312]==0 and owned["kernel"][328]==1,
                         "fresh entry lacks unique KernelEnter commit", "record_flow")
                    want=dict(sp_el0=ksp,elr_el1=labels["kernel_entry"],spsr_el1=0x3c4,
                        tpidr_el0=kseed^0x1111111111111111,tpidrro_el0=kseed^0x2222222222222222)
                    need(all(system.get(name)==value for name,value in want.items()),
                         "KernelEnter has wrong trusted SP/PC/mode/TLS", "record_flow")
                    for i in range(31):
                        want_reg = KERNEL_FLOOR if i==28 else labels["kernel_done"] if i==30 else (
                            kseed^0x2222222222222222 if i==9 else 0)
                        need(regs[i]==want_reg, "KernelEnter retained an untrusted user register", "record_flow")
                    outcome="kernel_entered"
                else:
                    name="kernel" if stage=="kernel_capture" else "user"
                    need(consuming and owned[name][304]==2 and owned[name][312]==1 and owned[name][320]==0,
                         "ERET lacks consumed matching context", "record_flow")
                    saved=origins[name]
                    need(all(regs[i]==saved["regs"][i] for i in range(31)),
                         "ERET lost an opaque GPR identity", "record_flow")
                    for field in ("sp_el0","elr_el1","spsr_el1","tpidr_el0","tpidrro_el0"):
                        need(system[field]==saved["system"][field], "ERET restores wrong "+field+" identity", "record_flow")
                    if name=="kernel":
                        need(irq_claimed and irq_completed and eoi_dsb and eoi_isb,
                             "kernel ERET leaves timer IRQ active", "record_flow")
                    resumes[name]+=1; outcome=name+"_resumed"
                break
            else:
                raise Rejected("unmodeled record-flow opcode "+ins.op, "record_flow")
            ip=next_ip
        need(outcome is not None, "record-flow step bound exceeded", "record_flow")
        if stage=="kernel_capture":
            need(owned["user"]==before["user"], "kernel continuation changed retained user context", "record_flow")
            need(irq_claimed and irq_completed and device["timer_ctl"]==0 and eoi_dsb and eoi_isb,
                 "closed IRQ/probe path leaves timer or interrupt completion outstanding", "record_flow")
        if stage=="user_return":
            need(owned["kernel"]==before["kernel"], "user return changed consumed kernel context", "record_flow")
        if stage == "finish":
            need(owned==before, "terminal/duplicate entry overwrote owned records", "record_flow")
        if outcome=="returned":
            need(stage=="finish", "unadmitted success report", "record_flow")
            for off,value in ((304,2),(296,g),(312,1),(320,0)): require_guard("user",off,value)
            for off,value in ((304,2),(312,1),(320,0),(328,1)): require_guard("kernel",off,value)
            for off,value in ((248,USER_TOP),(256,labels["user_stop"]),(264,user_ps),(272,0x56000089)):
                require_guard("raw",off,value)
        paths.append(dict(stage=stage,origin=origin,outcome=outcome,steps=steps,exit_pc=ip,
            guards=guards,events=events,raw_initialized_bytes=len(raw)*8,
            irq_claimed=irq_claimed,irq_completed=irq_completed,
            timer_disabled=device["timer_ctl"]==0, eoi_completed=eoi_dsb and eoi_isb,
            user_phase=owned["user"][304],kernel_phase=owned["kernel"][304],
            user_token_generation=owned["user"][320],kernel_token_generation=owned["kernel"][320]))
        return outcome

    need(walk("user_capture","user","user","el0_entry")=="kernel_entered", "user capture did not enter kernel", "record_flow")
    out=walk("kernel_capture","kernel","kernel","kernel_capture")
    if m["probe"] in kernel_probes:
        need(out=="rejected", "corrupt kernel context resumed", "record_flow")
    else:
        need(out=="kernel_resumed", "valid kernel context failed resume", "record_flow")
        out=walk("user_return","user_return","user","user_return")
        if m["probe"] in user_probes:
            need(out=="rejected", "corrupt user context resumed", "record_flow")
        else:
            need(out=="user_resumed", "valid user context failed resume", "record_flow")
            need(walk("finish","finish","user","el0_entry")=="returned", "completion not validated", "record_flow")
    irq_path=next(path for path in paths if path["stage"]=="kernel_capture")
    return dict(paths=paths,terminal=terminal,user_resumes=resumes["user"],kernel_resumes=resumes["kernel"],
        user_record_address=DATA,kernel_record_address=DATA+512,raw_address=RAW,
        initialized_context_bytes=296,user_phase=owned["user"][304],kernel_phase=owned["kernel"][304],
        user_token_generation=owned["user"][320],kernel_token_generation=owned["kernel"][320],
        kernel_entries=owned["kernel"][328], irq_entries=1,
        irq_acknowledgements=int(irq_path["irq_claimed"]),irq_deactivations=int(irq_path["irq_completed"]),
        irq_id=30,timer_control=0 if irq_path["timer_disabled"] else 5,
        irq_elr=labels["kernel_resume_first"],
        rules="actual decoded transfers, immutable user/kernel identities, versioned guard dependencies, unique consume/restore, IAR claim and timer-disable-before-EOI",
        limitation="closed one-CPU IRQ at the pinned unmask boundary; no arbitrary-preemption or scheduler theorem")


def _verify(elf, m):
    image=parse_elf(elf); _authority(m)
    reports=_data(image,m); mappings=_tables(image)
    code=decode_bytes(image.at(TEXT,16384,5),TEXT)
    user_code=decode_bytes(image.at(USER,4096,5),USER)
    labels,sites=_recipe(code,user_code,m,reports)
    need(m["labels"]==labels, "manifest labels differ from decoded coordinates", "manifest_binding")
    _fixups(m["fixups"],sites)
    flow=_record_flow(code+user_code,labels,m)
    return dict(accepted=True,reasons=[],format=FORMAT,platform=PLATFORM,
        interface={key:m[key] for key in INTERFACE_FIELDS}, labels=labels, layout=_layout(m),
        controls=dict(CONTROLS), record=dict(RECORD), reports=reports, mappings=mappings,
        record_evidence=flow, decoded_instructions=len(code)+len(user_code),
        elf_sha256=hashlib.sha256(elf).hexdigest(),
        limitations=["Cold pinned single-CPU cache-off launch with fixed Normal-NC RAM and Device-nGnRnE GIC pages is a premise.",
            "User code is a closed EL0 fixture; one timer IRQ interrupts EL1t at its specified unmask boundary; adapters run noncalling EL1h.",
            "Actual record transfers and permission checks are finite implementation evidence, not a soundness theorem.",
            "IRQ ELR and disabled CNTP_CTL readback are pinned emulator premises, not universal hardware timing/ISTATUS guarantees.",
            "No arbitrary IRQ timing, nesting, scheduler, migration, address-space retirement, hardware performance or SMP claim follows."])


def verify_image(elf, manifest):
    try: return _verify(elf,manifest)
    except Rejected as exc:
        return dict(accepted=False,reasons=[str(exc)],rejection_stage=exc.stage)
    except (context.Rejected,ScalarRejected,KeyError,TypeError,IndexError,struct.error,OverflowError) as exc:
        return dict(accepted=False,reasons=[str(exc) or type(exc).__name__],rejection_stage="profile")
