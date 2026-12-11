"""Independent exact-image and decoded two-task dispatch checker for R10.

No R10 emitter, source evaluator or abstract scheduler model is imported.
The R9 independent instruction decoder supplies only unchanged A64 forms.
Resource transitions below are derived from actual decoded loads, guards and
stores, with field versions and opaque task-specific saved-state identities.
"""
from __future__ import annotations

import hashlib
import struct

from irq_boot import checker as irq
from spike.checker import Image, Segment, Rejected as ScalarRejected

U64, PAGE = (1 << 64)-1, 4096
FORMAT, PLATFORM = "veyra-dispatch-boot-1", "a53-qemu-9.2-dispatch"
TEXT, RO, DATA, TABLES, USER = 0x40200000, 0x40208000, 0x40209000, 0x4020a000, 0x4020d000
DEVICE_L2, DEVICE_L3 = 0x4020f000, 0x40210000
GICD, GICC, TIMER_IRQ = 0x08000000, 0x08010000, 30
EX_LOW, EX_TOP, EX_FLOOR = 0x40300000, 0x40304000, 0x40300200
RAW = EX_TOP-512
PROBES = ("none", "a_stale_run", "b_stale_run", "a_kernel_stale", "b_kernel_stale",
          "a_user_stale", "b_user_stale")
INTERFACE_FIELDS = ("seed", "nzcv", "generation", "stack_extent", "probe")
CONTROLS = dict(mair=0x44, tcr=0x80a03020, ttbr0=TABLES, ttbr1=0,
                sctlr=0x30d80819, reset_sctlr=0x00c50838, cpacr=0)
RECORD = dict(size=512, sp=248, elr=256, spsr=264, esr=272, irq_id=272, tpidr=280,
              tpidrro=288, generation=296, phase=304, count=312, token=320, entered=328)
FIXUP_FIELDS = {"kind", "section", "offset", "site_va", "target", "target_va",
                "mask", "signed", "scale", "min", "max", "value"}
FIXUP_SPECS = {"branch19": (0x00ffffe0, True, 4, -1048576, 1048572),
               "branch26": (0x03ffffff, True, 4, -134217728, 134217724)}


def _tasks(m):
    tasks = []
    for i, name in enumerate(("a", "b")):
        low = 0x40304000+i*0x4000
        seed = m["seed"] ^ (0x5555555555555555 if i else 0)
        tasks.append(dict(name=name, id=i+1, seed=seed, kernel_seed=seed^0x3333333333333333,
            nzcv=m["nzcv"]^(5 if i else 0), generation=m["generation"]+i,
            kernel_low=low, kernel_top=low+0x4000, kernel_floor=low+512,
            kernel_sp=low+512+m["stack_extent"], user_low=0x4030c000+i*PAGE,
            user_top=0x4030d000+i*PAGE, user_record=DATA+i*1024,
            kernel_record=DATA+i*1024+512, dispatch_record=DATA+2112+i*32))
    return tasks


def _tables(image):
    tables = [struct.unpack("<512Q", image.at(TABLES+PAGE*i, PAGE, 4)) for i in range(3)]
    for level in range(2):
        for index, value in enumerate(tables[level]):
            want = ((TABLES+PAGE*(level+1))|3 if index == 1 else
                    DEVICE_L2|3 if level == 0 and index == 0 else 0)
            need(value == want, f"L{level+1}[{index}] has unclassified mapping, attributes or child", "tables")
    rx, ro, rw = 0x0040000000000783, 0x0060000000000783, 0x0060000000000703
    urx, urw = 0x00200000000007c3, 0x0060000000000743
    roles = {**{i:("kernel_code", rx) for i in range(8)}, 8:("reports", ro), 9:("records", rw),
        **{i:("tables", ro) for i in (*range(10,13),15,16)},
        13:("user_code_a", urx), 14:("user_code_b", urx),
        **{i:("exception_stack", rw) for i in range(256,260)},
        **{i:("kernel_stack_a", rw) for i in range(260,264)},
        **{i:("kernel_stack_b", rw) for i in range(264,268)},
        268:("user_stack_a", urw), 269:("user_stack_b", urw)}
    mappings, physical = [], set()
    for index, value in enumerate(tables[2]):
        va = (1 << 30)|(1 << 21)|(index << 12)
        if index not in roles:
            need(value == 0, f"unclassified L3[{index}] descriptor", "tables")
            continue
        role, flags = roles[index]
        need(value == va|flags, f"L3[{index}] role/physical/permission mismatch", "tables")
        pa = value & 0x0000fffffffff000
        need(pa == va and pa not in physical, "physical alias or nonidentity mapping", "tables")
        physical.add(pa)
        ap, pxn, uxn = (value >> 6)&3, bool(value&(1 << 53)), bool(value&(1 << 54))
        el0, writable = bool(ap&1), not bool(ap&2)
        need(not writable or (pxn and uxn), "writable executable permission", "tables")
        need(el0 == role.startswith("user_"), "user privilege differs from mapping role", "tables")
        mappings.append(dict(va=va, pa=pa, size=PAGE, role=role, descriptor=value,
            writable=writable, executable=not (uxn if el0 else pxn), el0=el0, pxn=pxn, uxn=uxn,
            attr_index=(value >> 2)&7, shareability=(value >> 8)&3, access_flag=bool(value&(1 << 10))))
    for level, address in ((2, DEVICE_L2), (3, DEVICE_L3)):
        values = struct.unpack("<512Q", image.at(address, PAGE, 4))
        for index, value in enumerate(values):
            pa = GICD+index*PAGE
            want = (DEVICE_L3|3 if index == 64 else 0) if level == 2 else (
                pa|0x0060000000000707 if index in (0,16) else 0)
            need(value == want, f"device L{level}[{index}] role/physical/permission mismatch", "tables")
            if level == 3 and value:
                need(pa not in physical, "device physical alias", "tables")
                physical.add(pa)
                mappings.append(dict(va=pa, pa=pa, size=PAGE,
                    role="gic_distributor" if index == 0 else "gic_cpu_interface", descriptor=value,
                    writable=True, executable=False, el0=False, pxn=True, uxn=True,
                    attr_index=1, shareability=3, access_flag=True))
    return mappings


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
    try:
        return irq.decode_word(word, pc)
    except irq.Rejected as exc:
        raise Rejected(str(exc), "decode") from exc


def decode_bytes(data, base=0):
    need(type(data) is bytes and len(data) % 4 == 0,
         "code must contain immutable whole words", "decode")
    return [decode_word(struct.unpack_from("<I", data, off)[0], base+off)
            for off in range(0, len(data), 4)]


def parse_elf(elf):
    need(type(elf) is bytes and len(elf) == 73728,
         "R10 requires an immutable 73728-byte ELF", "container")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", elf)
    need(header == (b"\x7fELF\x02\x01\x01"+bytes(9), 2, 183, 1, TEXT,
                    64, 0, 0, 64, 56, 6, 0, 0, 0),
         "ELF header differs from the R10 contract", "container")
    segments = []
    for i, (off, addr, size, flags) in enumerate(((4096, TEXT, 32768, 5), (36864, RO, 4096, 4),
            (40960, DATA, 4096, 6), (45056, TABLES, 12288, 4), (57344, USER, 8192, 5),
            (65536, DEVICE_L2, 8192, 4))):
        fields = struct.unpack_from("<IIQQQQQQ", elf, 64+56*i)
        need(fields == (1, flags, off, addr, addr, size, size, PAGE),
             f"PT_LOAD[{i}] physical/file/permission extent mismatch", "container")
        segments.append(Segment(off, addr, size, size, flags, PAGE))
    need(not any(elf[400:4096]), "unclassified ELF header bytes", "container")
    return Image(elf, TEXT, tuple(segments))


class _Reader:
    """Consume actual decoded operands and derive labels and branch targets."""
    def __init__(self, code, base, anchors):
        self.code, self.base, self.anchors = code, base, anchors
        self.index, self.labels, self.edges = 0, {}, []

    @property
    def pc(self):
        return self.base+4*self.index

    def mark(self, name):
        need(name not in self.labels, "duplicate derived label "+name)
        if name in self.anchors:
            need(self.index == self.anchors[name], name+" anchor mismatch")
        self.labels[name] = self.pc

    def take(self, op, **fields):
        need(self.index < len(self.code), "truncated "+op+" recipe")
        ins = self.code[self.index]
        need(ins.pc == self.pc and ins.op == op and all(getattr(ins, key) == value for key, value in fields.items()),
             f"wrong {op} operands at {self.pc:#x}: {ins.op}")
        self.index += 1
        return ins

    def constant(self, reg, value, chunks=2):
        parts = [self.take("movz" if i == 0 else "movk", rd=reg, shift=16*i) for i in range(chunks)]
        need(sum(ins.imm << ins.shift for ins in parts) == value,
             f"materialized x{reg} value at {parts[0].pc:#x} mismatch")

    def immediate(self, op, rd, rn, imm, flags=False):
        return self.take(op, rd=rd, rn=rn, imm=imm, flags=flags)

    def compare(self, left, right):
        return self.take("sub_reg", rd=31, rn=left, rm=right, shift=0, flags=True)

    def branch(self, label, cond=None):
        ins = self.take("b" if cond is None else "b_cond", **({} if cond is None else {"cond": cond}))
        self.edges.append((ins, label))
        return ins

    def pad(self, index):
        need(self.index <= index, "recipe exceeded fixed region")
        while self.index < index:
            self.take("nop")

    def resolve(self):
        sites = {}
        for ins, label in self.edges:
            need(ins.target == self.labels[label], f"wrong {label} branch target at {ins.pc:#x}")
            sites[ins.pc] = dict(kind="branch19" if ins.op == "b_cond" else "branch26",
                section="text" if self.base == TEXT else "user", offset=ins.pc-self.base,
                target=label, target_va=ins.target, value=ins.target-ins.pc)
        return sites


VECTOR = TEXT+28672
ANCHORS = dict(entry=0,enable_write=48,after_enable=50,mmu_live=55,irq_setup=64,
    el0_entry=256,a_el0_route=304,b_el0_route=320,irq_entry=384,a_launch=512,b_launch=768,
    a_user_capture=1024,b_user_capture=1280,a_kernel_entry=1536,a_kernel_timer=1704,
    a_kernel_unmask=1727,a_kernel_resume_first=1728,a_kernel_resume_body=1729,a_kernel_ret=1736,
    a_kernel_done=1792,b_kernel_entry=1920,b_kernel_timer=2088,b_kernel_unmask=2111,
    b_kernel_resume_first=2112,b_kernel_resume_body=2113,b_kernel_ret=2120,b_kernel_done=2176,
    a_kernel_capture=2304,b_kernel_capture=2816,a_kernel_resume=3328,b_kernel_resume=3712,
    a_user_return=4096,b_user_return=4480,a_finish=4864,b_finish=5120,
    report_return=5632,report_reject=5648,report_fault=5664,unexpected=5680,park=5712,
    code_end=5714,vector_base=7168)
USER_ANCHORS = {name+"_user_"+key:1024*i+value for i,name in enumerate(("a","b"))
    for key,value in dict(entry=0,svc=192,resume_first=193,resume_body=194,ret=201,done=224,stop=225).items()}
DISPATCH = dict(current=2048,transfer=2056,step=2064,a_slot=2112,b_slot=2144,
                phase=0,epoch=8,token=16,count=24)


def _layout(m):
    result = dict(TEXT=TEXT,RO=RO,DATA=DATA,TABLES=TABLES,USER=USER,VECTOR=VECTOR,
        exception_low=EX_LOW,exception_top=EX_TOP,exception_floor=EX_FLOOR,
        text_size=32768,user_size=8192,elf_size=73728,DEVICE_L2=DEVICE_L2,DEVICE_L3=DEVICE_L3,
        GICD=GICD,GICC=GICC)
    for i,t in enumerate(_tasks(m)):
        fields = {key:t[key] for key in ("kernel_low","kernel_top","kernel_floor","user_low","user_top","user_record","kernel_record")}
        fields.update(initial_kernel_sp=t["kernel_sp"],initial_user_sp=t["user_top"],user_code=USER+i*PAGE)
        result.update({t["name"]+"_"+key:value for key,value in fields.items()})
    return result


def _authority(m):
    required = set(INTERFACE_FIELDS)|{"format","platform","labels","fixups","layout","controls","record","dispatch"}
    need(type(m) is dict and required <= set(m) <= required|{"operations","stats"},
         "missing or unrecognized manifest fields", "manifest")
    for key,want in (("format",FORMAT),("platform",PLATFORM)):
        need(type(m[key]) is str and m[key] == want, "unsupported "+key, "manifest")
    integer(m["seed"],"seed"); integer(m["nzcv"],"nzcv",0,15)
    integer(m["generation"],"generation",1,65533); integer(m["stack_extent"],"stack_extent",64,15872)
    need(m["stack_extent"]%16 == 0,"kernel stack extent must be aligned16","manifest")
    need(type(m["probe"]) is str and m["probe"] in PROBES,"unsupported probe","manifest")
    for name,want in (("layout",_layout(m)),("controls",CONTROLS),("record",RECORD),("dispatch",DISPATCH)):
        need(type(m[name]) is dict and set(m[name]) == set(want),name+" schema mismatch","manifest")
        for field,value in m[name].items(): integer(value,name+"."+field)
        need(m[name] == want,name+" differs from closed contract","manifest_binding")
    need(type(m["labels"]) is dict,"labels must be a dict","manifest")
    for name,value in m["labels"].items():
        need(type(name) is str,"label name must be an exact string","manifest")
        integer(value,"labels."+name)
    need(type(m["fixups"]) is list,"fixups must be a list","manifest")
    for f in m["fixups"]:
        need(type(f) is dict and set(f) == FIXUP_FIELDS,"fixup schema mismatch","manifest")
        for key in ("kind","section","target"):
            need(type(f[key]) is str,"fixup."+key+" must be an exact string","manifest")
        need(f["kind"] in FIXUP_SPECS and f["section"] in ("text","user"),"unsupported fixup kind/section","manifest")
        need(type(f["signed"]) is bool,"fixup.signed must be Boolean","manifest")
        for key in ("offset","site_va","target_va","mask","scale"): integer(f[key],"fixup."+key)
        for key in ("min","max","value"): integer(f[key],"fixup."+key,-U64,U64)


def _data(image,m):
    expected = bytearray(PAGE)
    for t in _tasks(m):
        for base in (t["user_record"],t["kernel_record"]):
            for off in (296,320): struct.pack_into("<Q",expected,base-DATA+off,t["generation"])
        for off in (8,16): struct.pack_into("<Q",expected,t["dispatch_record"]-DATA+off,t["generation"])
    need(image.at(DATA,PAGE,6) == bytes(expected),"record/dispatch initial ownership differs","record_data")
    data=bytearray(PAGE); reports=[]
    for i,name in enumerate(("RETURN","REJECT","FAULT","UNEXPECTED")):
        msg=("VEYRA-R10 "+name+"\n").encode()
        data[32*i:32*(i+1)] = msg.ljust(32,b"\0")
        struct.pack_into("<QQ",data,192+16*i,0x20026,i)
        reports.append(dict(status=i,message=msg.decode(),message_address=RO+32*i,exit_address=RO+192+16*i))
    need(image.at(RO,PAGE,4) == bytes(data),"report/exit static data mismatch","static_data")
    return reports


def _recipe(code,user_code,m,reports):
    r=_Reader(code,TEXT,ANCHORS)
    tasks=_tasks(m)
    pc=lambda name: TEXT+4*ANCHORS[name]
    upc=lambda name: USER+4*USER_ANCHORS[name]
    def small_eq(base,off,value):
        r.take("ldr",rd=1,rn=base,imm=off,width=64)
        r.immediate("sub_imm",31,1,value,True); r.branch("report_reject",1)
    def eq(base,off,value):
        r.take("ldr",rd=1,rn=base,imm=off,width=64)
        r.constant(2,value,4); r.compare(1,2); r.branch("report_reject",1)
    def initial(base,phase,g):
        small_eq(base,304,phase); r.take("movz",rd=2,imm=g,shift=0)
        for off in (296,320):
            r.take("ldr",rd=1,rn=base,imm=off,width=64); r.compare(1,2); r.branch("report_reject",1)
        small_eq(base,312,0)
    def clobber():
        for reg in range(31): r.take("movz",rd=reg,imm=0,shift=0)
        r.constant(28,EX_FLOOR)
        for name in ("nzcv","sp_el0","elr_el1","spsr_el1","tpidr_el0","tpidrro_el0"):
            r.take("msr_"+name,rn=31)
    def raw_save(irq_save):
        prefix="irq" if irq_save else "el0"
        r.immediate("sub_imm",31,31,512)
        for reg in range(0,30,2): r.take("stp",rd=reg,rt2=reg+1,rn=31,imm=8*reg,mode="offset")
        r.take("str",rd=30,rn=31,imm=240,width=64)
        for name,off in (("sp_el0",248),("elr_el1",256),("spsr_el1",264)):
            r.take("mrs_"+name,rd=9); r.take("str",rd=9,rn=31,imm=off,width=64)
        if irq_save:
            r.constant(9,GICC); r.mark("irq_ack"); r.take("ldr",rd=9,rn=9,imm=12,width=32)
        else: r.take("mrs_esr_el1",rd=9)
        r.take("str",rd=9,rn=31,imm=272,width=64)
        for name,off in (("tpidr_el0",280),("tpidrro_el0",288)):
            r.take("mrs_"+name,rd=9); r.take("str",rd=9,rn=31,imm=off,width=64)
        r.mark(prefix+"_raw_saved")
    def route(suffix):
        r.constant(9,DATA+2048); r.take("ldr",rd=0,rn=9,imm=0,width=64)
        for ident,name in ((1,"a"),(2,"b")):
            r.immediate("sub_imm",31,0,ident,True); r.branch(name+"_"+suffix,0)
        r.branch("unexpected")
    def copy(label):
        for off in range(0,273,16):
            r.take("ldp",rd=1,rt2=2,rn=31,imm=off,mode="offset")
            r.take("stp",rd=1,rt2=2,rn=0,imm=off,mode="offset")
        r.take("ldr",rd=1,rn=31,imm=288,width=64); r.take("str",rd=1,rn=0,imm=288,width=64)
        r.take("movz",rd=1,imm=1,shift=0); r.mark(label); r.take("str",rd=1,rn=0,imm=304,width=64)
    def consume():
        r.take("str",rd=31,rn=0,imm=320,width=64)
        for off,value in ((304,2),(312,1)):
            r.take("movz",rd=1,imm=value,shift=0); r.take("str",rd=1,rn=0,imm=off,width=64)
    def restore(label):
        for off,name in ((248,"sp_el0"),(256,"elr_el1"),(264,"spsr_el1"),(280,"tpidr_el0"),(288,"tpidrro_el0")):
            r.take("ldr",rd=1,rn=0,imm=off,width=64); r.take("msr_"+name,rn=1)
        r.take("mov_reg",rd=30,rm=0)
        for reg in range(0,30,2): r.take("ldp",rd=reg,rt2=reg+1,rn=30,imm=8*reg,mode="offset")
        r.take("ldr",rd=30,rn=30,imm=240,width=64)
        r.mark(label); r.take("eret"); r.branch("unexpected")
    def put(base,off,value,wide=False):
        if value == 0:
            r.take("str",rd=31,rn=base,imm=off,width=64)
            return
        if wide: r.constant(1,value,4)
        else: r.take("movz",rd=1,imm=value,shift=0)
        r.take("str",rd=1,rn=base,imm=off,width=64)
    def dispatch(t,kind):
        n,ident,g=t["name"],t["id"],t["generation"]
        fresh=kind=="fresh"; resuming=kind=="resume"; suspend=kind=="suspend"
        starting=fresh or resuming
        step=(ident if fresh or suspend else ident+2)
        r.constant(0,DATA+2048)
        small_eq(0,0,0 if starting else ident); small_eq(0,8,0)
        small_eq(0,16,step-1 if starting else step)
        r.constant(3,t["dispatch_record"])
        small_eq(3,0,0 if fresh else 2 if resuming else 1)
        eq(3,8,g+(1 if resuming or kind=="finish" else 0))
        eq(3,16,g+(1 if resuming else 0) if starting else 0)
        small_eq(3,24,0 if fresh else 1 if resuming or suspend else 2)
        if starting and not (fresh and ident==1):
            other=tasks[1 if ident==1 else 0]
            r.constant(4,other["dispatch_record"])
            small_eq(4,0,3 if resuming and ident==2 else 2)
        r.take("movz",rd=1,imm=({"fresh":1,"resume":2,"suspend":3,"finish":4}[kind]<<8)|ident,shift=0)
        r.mark(n+"_"+kind+"_dispatch_begin"); r.take("str",rd=1,rn=0,imm=8,width=64)
        if starting:
            r.take("str",rd=31,rn=3,imm=16,width=64)
            put(3,24,1 if fresh else 2); put(3,0,1); put(0,0,ident); put(0,16,step)
        elif suspend:
            put(0,0,0); put(3,8,g+1,True); put(3,16,g+1,True); put(3,0,2)
        else: put(0,0,0); put(3,0,3)
        r.mark(n+"_"+kind+"_dispatch_commit"); r.take("str",rd=31,rn=0,imm=8,width=64)

    r.mark("entry"); r.take("msr_daifset",imm=15); r.take("mrs_currentel",rd=9)
    r.immediate("sub_imm",31,9,4,True); r.branch("unexpected",1)
    r.take("msr_spsel",imm=1); r.take("mrs_sctlr_el1",rd=9)
    r.constant(10,CONTROLS["reset_sctlr"]); r.compare(9,10); r.branch("unexpected",1)
    r.constant(9,VECTOR); r.take("msr_vbar_el1",rn=9); r.take("isb")
    r.take("msr_cpacr_el1",rn=31); r.take("isb")
    r.constant(9,EX_TOP); r.immediate("add_imm",31,9,0); r.constant(28,EX_FLOOR)
    r.take("movz",rd=29,imm=0,shift=0)
    for name in ("mair","tcr","ttbr0"):
        r.constant(9,CONTROLS[name],4); r.take("msr_"+name+"_el1",rn=9)
    r.take("msr_ttbr1_el1",rn=31)
    for op in ("isb","dsb_sy","tlbi_vmalle1","ic_iallu","dsb_sy","isb"): r.take(op)
    r.constant(9,CONTROLS["sctlr"],4); r.mark("enable_write"); r.take("msr_sctlr_el1",rn=9); r.take("isb")
    r.mark("after_enable")
    for reg,name in ((19,"sctlr"),(20,"mair"),(21,"tcr"),(22,"ttbr0"),(23,"ttbr1")):
        r.take("mrs_"+name+"_el1",rd=reg)
    r.mark("mmu_live"); r.branch("irq_setup")
    r.pad(64); r.mark("irq_setup"); r.take("msr_cntp_ctl_el0",rn=31); r.take("dsb_sy")
    r.constant(9,GICD); r.constant(11,GICC); r.take("movz",rd=10,imm=0,shift=0)
    r.take("str",rd=10,rn=9,imm=0,width=32); r.take("str",rd=10,rn=11,imm=0,width=32)
    r.constant(10,0xffff0000)
    for off in (0x180,0x280): r.take("str",rd=10,rn=9,imm=off,width=32)
    r.take("str",rd=31,rn=9,imm=0x80,width=32); r.constant(10,0x80808080)
    r.take("str",rd=10,rn=9,imm=0x41c,width=32); r.take("str",rd=31,rn=9,imm=0xc04,width=32)
    r.take("movz",rd=10,imm=0xff,shift=0); r.take("str",rd=10,rn=11,imm=4,width=32)
    r.take("str",rd=31,rn=11,imm=8,width=32); r.constant(10,0x40000000)
    r.take("str",rd=10,rn=9,imm=0x100,width=32); r.take("movz",rd=10,imm=1,shift=0)
    r.take("str",rd=10,rn=11,imm=0,width=32); r.take("str",rd=10,rn=9,imm=0,width=32)
    r.take("dsb_sy"); r.take("isb"); r.branch("a_launch")
    r.pad(256); r.mark("el0_entry"); raw_save(False); route("el0_route")
    for t in tasks:
        n=t["name"]; r.pad(ANCHORS[n+"_el0_route"]); r.mark(n+"_el0_route")
        r.take("ldr",rd=1,rn=31,imm=272,width=64)
        for esr,target in ((0x56000088,"user_capture"),(0x56000089,"finish")):
            r.constant(2,esr); r.compare(1,2); r.branch(n+"_"+target,0)
        r.branch("unexpected")
    r.pad(384); r.mark("irq_entry"); raw_save(True); small_eq(31,272,30)
    r.mark("irq_disable"); r.take("msr_cntp_ctl_el0",rn=31); r.take("isb")
    r.take("mrs_cntp_ctl_el0",rd=9); r.immediate("sub_imm",31,9,0,True); r.branch("report_reject",1)
    r.take("dsb_sy"); r.constant(9,GICC); r.take("ldr",rd=10,rn=31,imm=272,width=64)
    r.mark("irq_eoi"); r.take("str",rd=10,rn=9,imm=16,width=32); r.take("dsb_sy"); r.take("isb")
    route("kernel_capture")
    for t in tasks:
        n=t["name"]; r.pad(ANCHORS[n+"_launch"]); r.mark(n+"_launch"); dispatch(t,"fresh")
        r.constant(9,t["user_top"]); r.take("msr_sp_el0",rn=9)
        r.constant(9,upc(n+"_user_entry")); r.take("msr_elr_el1",rn=9)
        r.take("movz",rd=9,imm=0,shift=0); r.take("msr_spsr_el1",rn=9)
        for name,c in (("tpidr_el0",0x1111111111111111),("tpidrro_el0",0x2222222222222222)):
            r.constant(9,t["seed"]^c,4); r.take("msr_"+name,rn=9)
        for reg in range(31): r.take("movz",rd=reg,imm=0,shift=0)
        r.constant(30,upc(n+"_user_done")); r.mark(n+"_launch_eret"); r.take("eret"); r.branch("unexpected")
    for t in tasks:
        n,g=t["name"],t["generation"]
        r.pad(ANCHORS[n+"_user_capture"]); r.mark(n+"_user_capture"); r.constant(0,t["user_record"]); initial(0,0,g)
        for off,value in ((248,t["user_top"]-64),(256,upc(n+"_user_resume_first")),(264,t["nzcv"]<<28),(272,0x56000088)):
            eq(31,off,value)
        copy(n+"_user_publish"); r.mark(n+"_kernel_enter"); r.constant(3,t["kernel_record"]); initial(3,0,g); small_eq(3,328,0)
        r.take("movz",rd=1,imm=1,shift=0); r.mark(n+"_kernel_enter_commit"); r.take("str",rd=1,rn=3,imm=328,width=64)
        for reg in range(31): r.take("movz",rd=reg,imm=0,shift=0)
        r.constant(28,t["kernel_floor"]); r.take("msr_nzcv",rn=31)
        r.constant(9,t["kernel_sp"]); r.take("msr_sp_el0",rn=9)
        r.constant(9,pc(n+"_kernel_entry")); r.take("msr_elr_el1",rn=9)
        r.take("movz",rd=9,imm=0x3c4,shift=0); r.take("msr_spsr_el1",rn=9)
        for name,c in (("tpidr_el0",0x1111111111111111),("tpidrro_el0",0x2222222222222222)):
            r.constant(9,t["kernel_seed"]^c,4); r.take("msr_"+name,rn=9)
        r.constant(30,pc(n+"_kernel_done")); r.immediate("add_imm",31,31,512)
        r.mark(n+"_enter_kernel_eret"); r.take("eret"); r.branch("unexpected")
    for t in tasks:
        n,seed=t["name"],t["kernel_seed"]
        r.pad(ANCHORS[n+"_kernel_entry"]); r.mark(n+"_kernel_entry")
        r.immediate("add_imm",9,31,0); r.take("sub_reg",rd=9,rn=9,rm=28,shift=0,flags=True)
        r.branch("unexpected",3); r.immediate("sub_imm",31,9,64,True); r.branch("unexpected",3)
        r.take("stp",rd=29,rt2=30,rn=31,imm=-16,mode="pre"); r.immediate("add_imm",29,31,0)
        r.immediate("sub_imm",31,31,48); r.constant(9,seed^0xa5a5a5a5a5a5a5a5,4)
        for off in (0,16,32): r.take("stp",rd=9,rt2=9,rn=31,imm=off,mode="offset")
        for name,c in (("tpidr_el0",0x1111111111111111),("tpidrro_el0",0x2222222222222222)):
            r.constant(9,seed^c,4); r.take("msr_"+name,rn=9)
        r.constant(9,(t["nzcv"]^15)<<28,4); r.take("msr_nzcv",rn=9)
        for reg in (*range(28),30): r.constant(reg,seed^(((reg+1)*0x0101010101010101)&U64),4)
        r.pad(ANCHORS[n+"_kernel_timer"]); r.mark(n+"_kernel_timer")
        r.take("msr_cntp_cval_el0",rn=31); r.take("movz",rd=9,imm=1,shift=0); r.take("msr_cntp_ctl_el0",rn=9); r.take("isb")
        r.take("mrs_cntp_ctl_el0",rd=9); r.immediate("sub_imm",31,9,5,True); r.branch("unexpected",1)
        r.constant(9,(t["nzcv"]^15)<<28,4); r.take("msr_nzcv",rn=9)
        r.constant(9,seed^(10*0x0101010101010101),4)
        r.pad(ANCHORS[n+"_kernel_unmask"]); r.mark(n+"_kernel_unmask"); r.take("msr_daifclr",imm=2)
        r.mark(n+"_kernel_resume_first"); r.take("nop"); r.mark(n+"_kernel_resume_body")
        r.take("mrs_tpidr_el0",rd=9); r.take("mrs_tpidrro_el0",rd=10)
        for reg,off in ((11,0),(13,16),(15,32)): r.take("ldp",rd=reg,rt2=reg+1,rn=31,imm=off,mode="offset")
        r.immediate("add_imm",31,29,0); r.take("ldp",rd=29,rt2=30,rn=31,imm=16,mode="post")
        r.mark(n+"_kernel_ret"); r.take("ret",rn=30)
        r.pad(ANCHORS[n+"_kernel_done"]); r.mark(n+"_kernel_done"); r.take("msr_daifset",imm=15); r.take("msr_spsel",imm=1)
        r.constant(28,EX_FLOOR); r.branch(n+"_user_return")
    for t in tasks:
        n,g=t["name"],t["generation"]
        r.pad(ANCHORS[n+"_kernel_capture"]); r.mark(n+"_kernel_capture"); r.constant(3,t["user_record"])
        initial(3,1,g); r.constant(0,t["kernel_record"]); initial(0,0,g); small_eq(0,328,1); eq(31,272,30)
        copy(n+"_kernel_publish"); r.mark(n+"_kernel_clobber"); clobber(); dispatch(t,"suspend")
        r.immediate("add_imm",31,31,512); r.branch("b_launch" if n=="a" else "a_kernel_resume")
    for t in tasks:
        n,g=t["name"],t["generation"]
        r.pad(ANCHORS[n+"_kernel_resume"]); r.mark(n+"_kernel_resume"); r.constant(3,t["dispatch_record"])
        r.mark(n+"_run_probe"); r.constant(1,g+(2 if m["probe"]==n+"_stale_run" else 1),4)
        r.take("str",rd=1,rn=3,imm=16,width=64); dispatch(t,"resume"); clobber(); r.constant(0,t["kernel_record"])
        r.mark(n+"_kernel_probe"); r.constant(1,g+(m["probe"]==n+"_kernel_stale"),4); r.take("str",rd=1,rn=0,imm=320,width=64)
        r.mark(n+"_kernel_validate"); initial(0,1,g)
        for off,value in ((248,t["kernel_sp"]-64),(256,pc(n+"_kernel_resume_first")),(264,((t["nzcv"]^15)<<28)|0x344),
                          (224,t["kernel_floor"]),(272,30)):
            eq(0,off,value)
        r.mark(n+"_kernel_consume"); consume(); r.mark(n+"_kernel_restore"); restore(n+"_kernel_resume_eret")
    for t in tasks:
        n,g=t["name"],t["generation"]
        r.pad(ANCHORS[n+"_user_return"]); r.mark(n+"_user_return"); clobber(); r.constant(0,t["user_record"])
        r.mark(n+"_user_probe"); r.constant(1,g+(m["probe"]==n+"_user_stale"),4); r.take("str",rd=1,rn=0,imm=320,width=64)
        r.mark(n+"_user_validate"); initial(0,1,g)
        for off,value in ((248,t["user_top"]-64),(256,upc(n+"_user_resume_first")),(264,t["nzcv"]<<28),(272,0x56000088)):
            eq(0,off,value)
        r.constant(3,t["kernel_record"])
        for off,value in ((304,2),(312,1),(320,0),(328,1)): small_eq(3,off,value)
        r.mark(n+"_user_consume"); consume(); r.mark(n+"_user_restore"); restore(n+"_user_resume_eret")
    for t in tasks:
        n,g=t["name"],t["generation"]
        r.pad(ANCHORS[n+"_finish"]); r.mark(n+"_finish"); r.constant(0,t["user_record"]); small_eq(0,304,2)
        r.take("movz",rd=2,imm=g,shift=0); r.take("ldr",rd=1,rn=0,imm=296,width=64); r.compare(1,2); r.branch("report_reject",1)
        small_eq(0,312,1); small_eq(0,320,0); r.constant(3,t["kernel_record"])
        for off,value in ((304,2),(312,1),(320,0),(328,1)): small_eq(3,off,value)
        for off,value in ((248,t["user_top"]),(256,upc(n+"_user_stop")),(264,t["nzcv"]<<28),(272,0x56000089)):
            eq(31,off,value)
        dispatch(t,"finish")
        if n=="a": r.immediate("add_imm",31,31,512); r.branch("b_kernel_resume")
        else:
            r.constant(3,tasks[0]["dispatch_record"]); small_eq(3,0,3)
            small_eq(0,0,0); small_eq(0,8,0); small_eq(0,16,4); r.branch("report_return")
    def report(item):
        r.take("movz",rd=0,imm=4,shift=0); r.constant(1,item["message_address"]); r.take("hlt",imm=0xf000)
        r.take("movz",rd=0,imm=0x18,shift=0); r.constant(1,item["exit_address"]); r.take("hlt",imm=0xf000); r.branch("park")
    for name,item in (("report_return",reports[0]),("report_reject",reports[1]),("report_fault",reports[2])):
        r.pad(ANCHORS[name]); r.mark(name); r.constant(9,EX_TOP); r.immediate("add_imm",31,9,0); report(item)
    r.pad(5680); r.mark("unexpected"); r.take("msr_spsel",imm=1)
    for reg,name in ((24,"esr_el1"),(25,"elr_el1"),(26,"far_el1")): r.take("mrs_"+name,rd=reg)
    r.immediate("add_imm",27,31,0); r.constant(9,EX_TOP); r.immediate("add_imm",31,9,0)
    r.mark("report_exception"); report(reports[3]); r.pad(5712); r.mark("park"); r.take("wfi"); r.branch("park"); r.mark("code_end")
    r.pad(7168); r.mark("vector_base")
    for slot in range(16):
        r.branch("irq_entry" if slot==1 else "el0_entry" if slot==8 else "unexpected")
        for _ in range(31): r.take("nop")
    r.pad(8192); need(r.index==len(code),"unclassified kernel text tail")
    u=_Reader(user_code,USER,USER_ANCHORS)
    for i,t in enumerate(tasks):
        n,seed=t["name"],t["seed"]
        u.pad(i*1024); u.mark(n+"_user_entry"); u.take("stp",rd=29,rt2=30,rn=31,imm=-16,mode="pre")
        u.immediate("add_imm",29,31,0); u.immediate("sub_imm",31,31,48); u.constant(9,seed^0xa5a5a5a5a5a5a5a5,4)
        for off in (0,16,32): u.take("stp",rd=9,rt2=9,rn=31,imm=off,mode="offset")
        u.constant(9,seed^0x1111111111111111,4); u.take("msr_tpidr_el0",rn=9)
        u.constant(9,t["nzcv"]<<28,4); u.take("msr_nzcv",rn=9)
        for reg in (*range(29),30): u.constant(reg,seed^(((reg+1)*0x0101010101010101)&U64),4)
        u.pad(i*1024+190); u.take("nop"); u.take("nop"); u.mark(n+"_user_svc"); u.take("svc",imm=0x88)
        u.mark(n+"_user_resume_first"); u.take("nop"); u.mark(n+"_user_resume_body")
        u.take("mrs_tpidr_el0",rd=9); u.take("mrs_tpidrro_el0",rd=10)
        for reg,off in ((11,0),(13,16),(15,32)): u.take("ldp",rd=reg,rt2=reg+1,rn=31,imm=off,mode="offset")
        u.immediate("add_imm",31,29,0); u.take("ldp",rd=29,rt2=30,rn=31,imm=16,mode="post")
        u.mark(n+"_user_ret"); u.take("ret",rn=30); u.pad(i*1024+224)
        u.mark(n+"_user_done"); u.take("svc",imm=0x89); u.mark(n+"_user_stop"); u.branch(n+"_user_stop"); u.pad((i+1)*1024)
    need(u.index==len(user_code),"unclassified user text tail")
    labels=r.labels|u.labels
    r.labels=u.labels=labels
    return labels,r.resolve()|u.resolve()


def _fixups(actual,sites):
    need(len(actual)==len(sites) and [f["site_va"] for f in actual]==sorted(sites),"typed fixup site count/order differs from decoded branches","fixups")
    for f in actual:
        site=sites[f["site_va"]]; spec=FIXUP_SPECS[site["kind"]]
        need(all(f[key]==site[key] for key in ("kind","section","offset","target","target_va","value")),"typed fixup differs from decoded section/target","fixups")
        need(tuple(f[key] for key in ("mask","signed","scale","min","max"))==spec,"typed branch grammar mismatch","fixups")
        need(spec[3]<=f["value"]<=spec[4] and f["value"]%4==0,"branch displacement outside range","fixups")


def _dispatch_flow(code, labels, m):
    """Follow actual instructions across all nine adapter entries.

    Opaque field identity is keyed by task and record kind. Versioned equality
    evidence comes only from executed CMP/conditional-branch pairs. The fixed
    recipe establishes the body boundary assumptions; this separate walk does
    not invoke the recipe matcher, source oracle or abstract dispatch model.
    """
    by_pc={ins.pc:ins for ins in code}
    need(len(by_pc)==len(code),"duplicate instruction coordinates","dispatch_flow")
    tasks=_tasks(m); by_id={t["id"]:t for t in tasks}
    memory={}; kinds={}; versions={}; concrete={}; origins={}; paths=[]; model_events=[]
    sys_offsets=dict(sp_el0=248,elr_el1=256,spsr_el1=264,esr_el1=272,tpidr_el0=280,tpidrro_el0=288)
    G=DATA+2048
    for t in tasks:
        for kind in ("user","kernel"):
            base=t[kind+"_record"]
            for off in range(0,336,8):
                memory[base+off]=t["generation"] if off in (296,320) else 0
                kinds[base+off]=(t["id"],kind,off)
        for off in (0,8,16,24): memory[t["dispatch_record"]+off]=t["generation"] if off in (8,16) else 0
    for off in (0,8,16): memory[G+off]=0
    versions={address:0 for address in memory}
    terminal=None; resumes={1:dict(user=0,kernel=0),2:dict(user=0,kernel=0)}
    irq_counts={1:0,2:0}; dispatches=0; injection=None; active=None; active_stores=[]

    def number(value):
        if type(value) is int: return value
        need(value in concrete,"unknown symbolic scalar","dispatch_flow")
        return concrete[value]
    def fact(kind,task=None,**extra):
        event=dict(kind=kind,**extra)
        if task is not None: event["task"]=task
        model_events.append(event)
    def record(t,kind,off): return memory[t[kind+"_record"]+off]
    def complete(t,kind,fields):
        need(all(record(t,kind,off)==value for off,value in fields.items()),
             f"task {t['id']} {kind} record lost opaque field identity","dispatch_flow")
    def boundary(t,kind):
        n=t["name"]; origin=n+"_"+kind
        kernel=kind=="kernel"; seed=t["kernel_seed"] if kernel else t["seed"]
        vals={i:seed^(((i+1)*0x0101010101010101)&U64) for i in range(31)}
        vals[29]=(t["kernel_sp"] if kernel else t["user_top"])-16
        if kernel: vals[28]=t["kernel_floor"]
        sp0=(t["kernel_sp"] if kernel else t["user_top"])-64
        elr=labels[n+("_kernel_resume_first" if kernel else "_user_resume_first")]
        ps=((t["nzcv"]^15)<<28)|0x344 if kernel else t["nzcv"]<<28
        esr=0x56000088
        if kind=="finish":
            sp0,elr,esr=t["user_top"],labels[n+"_user_stop"],0x56000089
            vals[9],vals[10]=seed^0x1111111111111111,seed^0x2222222222222222
            for i in range(11,17): vals[i]=seed^0xa5a5a5a5a5a5a5a5
            vals[29],vals[30]=0,labels[n+"_user_done"]
        regs={i:(origin,"reg",i) for i in range(31)}
        for i,value in vals.items(): concrete[regs[i]]=value
        system={name:(origin,"sys",name) for name in sys_offsets}
        values=dict(sp_el0=sp0,elr_el1=elr,spsr_el1=ps,esr_el1=esr,
                    tpidr_el0=seed^0x1111111111111111,tpidrro_el0=seed^0x2222222222222222)
        for name,value in values.items(): concrete[system[name]]=value
        fields={8*i:regs[i] for i in range(31)}|{off:system[name] for name,off in sys_offsets.items()}
        if kernel:
            fields[272]=(origin,"device","iar"); concrete[fields[272]]=30
        origins[origin]=dict(regs=regs.copy(),system=system.copy(),fields=fields)
        return regs,system,fields

    def walk(start,t=None,kind=None):
        nonlocal terminal,dispatches,injection,active,active_stores
        capture=kind in ("user","kernel","finish")
        if capture: regs,system,expected=boundary(t,kind)
        else: regs={i:0 for i in range(31)}; system={name:0 for name in sys_offsets}; expected={}
        reg_origins={i:None for i in range(31)}
        raw={}; raw_versions={RAW+off:0 for off in range(0,296,8)}
        events=[]; guards=[]; proven={}; equal=None; cmp_fact=None; consuming=None
        sp=t["kernel_sp"] if kind=="return" else EX_TOP
        masked=kind!="return"; ip=labels[start]; steps=0; outcome=None
        irq_claimed=False; irq_eoi=False; disable_isb=False; disable_dsb=False; eoi_dsb=False; eoi_isb=False
        timer=5 if kind=="kernel" else 0; timer_ver=0
        before=dict(memory)
        def rv(reg,as_sp=False): return sp if reg==31 and as_sp else 0 if reg==31 else regs[reg]
        def rr(reg): return None if reg==31 else reg_origins[reg]
        def version(address): return raw_versions[address] if address in raw_versions else versions[address]
        def require_guard(address,value):
            need(proven.get((address,version(address)))==value,
                 f"missing decoded equality guard at {address:#x} == {value}","dispatch_flow")
        def initial(q,record_kind,phase):
            base=q[record_kind+"_record"]
            for off,value in ((304,phase),(296,q["generation"]),(320,q["generation"]),(312,0)):
                require_guard(base+off,value)
        def load(address,ins):
            need(type(address) is int and 0<=address<=U64,"load address wraps","dispatch_flow")
            mem=raw if address in raw_versions else memory
            need(address in mem,"uninitialized or unclassified record/dispatch load","dispatch_flow")
            events.append(dict(pc=ins.pc,operation="load",address=address,value=mem[address]))
            return mem[address],(address,version(address))
        def complete_svc(q):
            for off,value in ((304,2),(296,q["generation"]),(312,1),(320,0)):
                require_guard(q["user_record"]+off,value)
            for off,value in ((304,2),(312,1),(320,0),(328,1)):
                require_guard(q["kernel_record"]+off,value)
            for off,value in ((248,q["user_top"]),(256,labels[q["name"]+"_user_stop"]),
                              (264,q["nzcv"]<<28),(272,0x56000089)):
                require_guard(RAW+off,value)
            need(kind=="finish" and q==t,"completion uses another task's raw context","dispatch_flow")
        def dispatch_begin(value):
            nonlocal active,active_stores
            action,ident=value>>8,value&255
            need(action in (1,2,3,4) and ident in by_id and active is None,
                 "overlapping or unclassified dispatch transfer","dispatch_flow")
            q=by_id[ident]; base=q["dispatch_record"]; g=q["generation"]
            starting=action in (1,2); fresh=action==1; suspend=action==3
            step=ident if action in (1,3) else ident+2
            for address,want in ((G,0 if starting else ident),(G+8,0),(G+16,step-1 if starting else step),
                    (base,0 if fresh else 2 if action==2 else 1),
                    (base+8,g+(1 if action in (2,4) else 0)),
                    (base+16,g+(1 if action==2 else 0) if starting else 0),
                    (base+24,0 if fresh else 1 if action in (2,3) else 2)):
                require_guard(address,want)
                need(memory[address]==want,"guarded dispatch field changed before begin","dispatch_flow")
            if starting and not (fresh and ident==1):
                other=by_id[2 if ident==1 else 1]
                require_guard(other["dispatch_record"],3 if action==2 and ident==2 else 2)
            need(masked,"dispatch transfer begins with IRQ unmasked","dispatch_flow")
            if suspend:
                need(kind=="kernel" and t==q and irq_claimed and irq_eoi and disable_dsb and eoi_isb,
                     "suspension precedes matching IRQ retirement","dispatch_flow")
                need(record(q,"kernel",304)==1 and record(q,"user",304)==1,
                     "suspension lacks distinct retained contexts","dispatch_flow")
                complete(q,"kernel",origins[q["name"]+"_kernel"]["fields"])
            if action==4:
                complete_svc(q); fact("complete_svc",ident)
            if starting:
                active_stores=[(base+16,0),(base+24,1 if fresh else 2),(base,1),(G,ident),(G+16,step),(G+8,0)]
            elif suspend:
                active_stores=[(G,0),(base+8,g+1),(base+16,g+1),(base,2),(G+8,0)]
            else: active_stores=[(G,0),(base,3),(G+8,0)]
            active=(action,ident)
        def store(address,value,ins):
            nonlocal active,active_stores,dispatches,injection,consuming
            n=number(value)
            need(masked,"record/dispatch write with IRQ unmasked","dispatch_flow")
            if address in raw_versions:
                need(active is None and capture and address not in raw,"raw overwrite or absent reservation","dispatch_flow")
                off=address-RAW
                need(value==expected[off],f"raw[{off}] lost task-specific interrupted identity","dispatch_flow")
                raw[address]=value; raw_versions[address]+=1
            elif address in memory:
                if address not in kinds:
                    probe_q=next((q for q in tasks if ins.pc==labels[q["name"]+"_run_probe"]+16),None)
                    if probe_q is not None:
                        want=probe_q["generation"]+(2 if m["probe"]==probe_q["name"]+"_stale_run" else 1)
                        need(active is None and memory[G]==0 and memory[G+8]==0 and
                             memory[probe_q["dispatch_record"]]==2 and address==probe_q["dispatch_record"]+16 and n==want,
                             "run-token probe leaves suspended target/field","dispatch_flow")
                        bad=m["probe"]==probe_q["name"]+"_stale_run"
                        if bad:
                            injection=m["probe"]; fact("probe",probe_q["id"],name=injection,address=address,value=n,masked=True)
                        else: fact("probe_store",probe_q["id"],record="run",address=address,value=n,masked=True)
                    else:
                        if active is None:
                            need(address==G+8 and n!=0,"dispatch store without checked transfer begin","dispatch_flow")
                            dispatch_begin(n)
                        else:
                            need(active_stores and (address,n)==active_stores.pop(0),
                                 "dispatch store order/value violates unique authority transfer","dispatch_flow")
                            if not active_stores:
                                action,ident=active
                                if action in (1,2): dispatches+=1
                                active=None
                        fact("store",address=address,value=n,masked=True)
                else:
                    need(active is None,"record write during dispatch transfer","dispatch_flow")
                    ident,rkind,off=kinds[address]; q=by_id[ident]; key=q["name"]+"_"+rkind
                    is_probe=ins.pc==labels[key+"_probe"]+16 if key+"_probe" in labels else False
                    if is_probe:
                        bad=m["probe"]==key+"_stale"; want=q["generation"]+int(bad)
                        need(off==320 and n==want and memory[G]==ident and record(q,rkind,304)==1,
                             "record token probe changed another field or owner","dispatch_flow")
                        if bad:
                            injection=m["probe"]; fact("probe",ident,name=injection,address=address,value=n,masked=True)
                        else: fact("probe_store",ident,record=rkind,address=address,value=n,masked=True)
                    elif off<296:
                        need(capture and kind in ("user","kernel") and q==t and rkind==kind,
                             "copy overwrites another task/record kind","dispatch_flow")
                        initial(q,rkind,0)
                        if rkind=="user":
                            for k,v in ((248,q["user_top"]-64),(256,labels[key+"_resume_first"]),(264,q["nzcv"]<<28),(272,0x56000088)):
                                require_guard(RAW+k,v)
                        else:
                            require_guard(q["kernel_record"]+328,1)
                            for k,v in ((304,1),(296,q["generation"]),(320,q["generation"]),(312,0)):
                                require_guard(q["user_record"]+k,v)
                            require_guard(RAW+272,30)
                            need(irq_eoi and eoi_isb,"kernel copy precedes completed timer disable/EOI","dispatch_flow")
                        need(value==raw.get(RAW+off)==expected[off],"record copy uses wrong raw field/provenance","dispatch_flow")
                    elif off==304 and n==1:
                        need(q==t and rkind==kind and record(q,rkind,304)==0,"publication overwrites retained context","dispatch_flow")
                        initial(q,rkind,0); complete(q,rkind,expected); fact(rkind+"_publish",ident)
                    elif off==328 and n==1:
                        need(kind=="user" and q==t and rkind=="kernel","unadmitted fresh kernel entry","dispatch_flow")
                        initial(q,"kernel",0); require_guard(q["kernel_record"]+328,0)
                        need(record(q,"user",304)==1 and record(q,"user",320)==q["generation"],
                             "KernelEnter loses UserPending","dispatch_flow")
                    elif off==320 and n==0:
                        need(consuming is None and memory[G]==ident and memory[G+8]==0 and
                             memory[q["dispatch_record"]]==1,"consume lacks selected task authority","dispatch_flow")
                        initial(q,rkind,1); complete(q,rkind,origins[key]["fields"])
                        checks=((248,q["kernel_sp"]-64),(256,labels[key+"_resume_first"]),
                            (264,((q["nzcv"]^15)<<28)|0x344),(224,q["kernel_floor"]),(272,30)) if rkind=="kernel" else (
                            (248,q["user_top"]-64),(256,labels[key+"_resume_first"]),(264,q["nzcv"]<<28),(272,0x56000088))
                        for k,v in checks: require_guard(q[rkind+"_record"]+k,v)
                        if rkind=="user":
                            for k,v in ((304,2),(312,1),(320,0),(328,1)): require_guard(q["kernel_record"]+k,v)
                        consuming=key
                    elif off==304 and n==2:
                        need(consuming==key and record(q,rkind,320)==0 and record(q,rkind,304)==1,
                             "Consumed phase precedes unique record token consume","dispatch_flow")
                    elif off==312 and n==1:
                        need(consuming==key and record(q,rkind,320)==0 and record(q,rkind,304)==2 and record(q,rkind,312)==0,
                             "resume count lacks unique record token consume","dispatch_flow")
                        fact(rkind+"_consume",ident)
                    else: raise Rejected(f"unclassified record store {key}[{off}]","dispatch_flow")
                memory[address]=value; versions[address]+=1
            else: raise Rejected(f"store outside owned records/dispatch/raw fields at {address:#x}","dispatch_flow")
            events.append(dict(pc=ins.pc,operation="store",address=address,value=value))

        while steps<2000:
            steps+=1
            if ip in (labels["report_reject"],labels["report_return"],labels["unexpected"],labels["report_fault"]):
                need(active is None and consuming is None,"terminal edge abandons an active transfer/restore","dispatch_flow")
                outcome="returned" if ip==labels["report_return"] else "rejected" if ip==labels["report_reject"] else "unexpected"
                terminal=outcome
                if outcome=="returned":
                    need(all(memory[q["dispatch_record"]]==3 for q in tasks) and memory[G]==memory[G+8]==0 and memory[G+16]==4,
                         "success abandons dispatch authority","dispatch_flow")
                    for address,value in ((tasks[0]["dispatch_record"],3),(G,0),(G+8,0),(G+16,4)): require_guard(address,value)
                    fact("report")
                elif outcome=="rejected": fact("reject")
                break
            need(ip in by_pc and TEXT<=ip<TEXT+32768,"adapter flow escaped kernel text","dispatch_flow")
            ins=by_pc[ip]; next_ip=ip+4
            if active is not None or consuming is not None:
                need(ins.op not in ("b","b_cond","bl","blr","svc","ret"),
                     "control transfer inside dispatch/record consumption","dispatch_flow")
            if ins.op=="movz": regs[ins.rd]=ins.imm<<ins.shift; reg_origins[ins.rd]=None
            elif ins.op=="movk":
                regs[ins.rd]=(number(regs[ins.rd])&~(65535<<ins.shift))|(ins.imm<<ins.shift); reg_origins[ins.rd]=None
            elif ins.op=="mov_reg": regs[ins.rd]=rv(ins.rm); reg_origins[ins.rd]=rr(ins.rm)
            elif ins.op in ("sub_imm","add_imm","sub_reg"):
                a=number(rv(ins.rn,ins.op.endswith("_imm"))); b=ins.imm if ins.op.endswith("_imm") else number(rv(ins.rm))
                value=(a-b if ins.op.startswith("sub") else a+b)&U64
                if ins.flags:
                    equal=value==0; cmp_fact=None
                    if ins.op.startswith("sub"):
                        if rr(ins.rn) is not None: cmp_fact=(rr(ins.rn),b)
                        elif not ins.op.endswith("_imm") and rr(ins.rm) is not None: cmp_fact=(rr(ins.rm),a)
                if ins.rd==31:
                    if not ins.flags: sp=value
                else: regs[ins.rd]=value; reg_origins[ins.rd]=None
            elif ins.op=="msr_daifset":
                need(ins.imm==15 and active is None,"invalid adapter interrupt mask","dispatch_flow"); masked=True
            elif ins.op=="msr_spsel":
                need(ins.imm==1 and masked and kind=="return","invalid kernel-to-adapter stack selection","dispatch_flow")
                sp=EX_TOP; fact("kernel_return",t["id"])
            elif ins.op=="mrs_cntp_ctl_el0":
                need(kind=="kernel" and irq_claimed and not irq_eoi and disable_isb,"timer readback precedes disable ISB","dispatch_flow")
                regs[ins.rd]=timer; reg_origins[ins.rd]=("timer",timer_ver)
            elif ins.op=="msr_cntp_ctl_el0":
                need(kind=="kernel" and irq_claimed and not irq_eoi and number(rv(ins.rn))==0,"invalid timer disable","dispatch_flow")
                timer=0; timer_ver+=1; disable_isb=disable_dsb=False; fact("timer_disable",t["id"])
            elif ins.op.startswith("mrs_"):
                if capture:
                    need(all(raw.get(RAW+8*i)==expected[8*i] for i in range(31)),"MRS clobbers unsaved GPR identity","dispatch_flow")
                name=ins.op[4:]
                need(not(kind=="kernel" and name=="esr_el1"),"IRQ reads stale ESR as authority","dispatch_flow")
                need(name in system,"unmodeled system-register read","dispatch_flow")
                regs[ins.rd]=system[name]; reg_origins[ins.rd]=None
            elif ins.op.startswith("msr_"):
                name=ins.op[4:]; need(name in (*sys_offsets,"nzcv"),"unmodeled system-register write","dispatch_flow")
                system[name]=rv(ins.rn)
                if name=="nzcv": equal=None; cmp_fact=None
            elif ins.op in ("str","ldr") and ins.width==32:
                address=number(rv(ins.rn,True))+ins.imm
                need(kind=="kernel" and masked,"MMIO outside masked IRQ capture","dispatch_flow")
                if ins.op=="ldr":
                    need(address==GICC+12 and not irq_claimed,"wrong/duplicate IAR read","dispatch_flow")
                    need(all(raw.get(RAW+8*i)==expected[8*i] for i in range(31)),"IAR read clobbers unsaved GPR","dispatch_flow")
                    irq_claimed=True; regs[ins.rd]=expected[272]; reg_origins[ins.rd]=None
                    fact("irq_ack",t["id"],irq_id=30)
                else:
                    need(address==GICC+16 and irq_claimed and not irq_eoi and rv(ins.rd)==expected[272],
                         "EOI loses acknowledged interrupt identity","dispatch_flow")
                    require_guard(RAW+272,30)
                    need(proven.get(("timer",timer_ver))==0 and timer==0 and disable_isb and disable_dsb,
                         "EOI precedes completed timer disable/readback","dispatch_flow")
                    irq_eoi=True; fact("irq_eoi",t["id"],irq_id=30)
            elif ins.op in ("stp","ldp","str","ldr"):
                if ins.op in ("stp","ldp"): need(ins.mode=="offset","record pair writeback is not admitted","dispatch_flow")
                need(ins.width==64,"record/dispatch transfer is not u64","dispatch_flow")
                address=number(rv(ins.rn,True))+ins.imm
                if ins.op=="str": store(address,rv(ins.rd),ins)
                elif ins.op=="ldr": regs[ins.rd],reg_origins[ins.rd]=load(address,ins)
                elif ins.op=="stp":
                    first,second=rv(ins.rd),rv(ins.rt2); store(address,first,ins); store(address+8,second,ins)
                else:
                    first,second=load(address,ins),load(address+8,ins)
                    regs[ins.rd],reg_origins[ins.rd]=first; regs[ins.rt2],reg_origins[ins.rt2]=second
            elif ins.op=="b_cond":
                need(ins.cond in (0,1) and equal is not None,"unmodeled adapter guard","dispatch_flow")
                taken=equal if ins.cond==0 else not equal
                guards.append(dict(pc=ins.pc,equal=equal,taken=taken,field=cmp_fact))
                if equal and cmp_fact is not None:
                    field,value=cmp_fact; address,ver=field
                    need(ver==(timer_ver if address=="timer" else version(address)),"guard uses overwritten field version","dispatch_flow")
                    proven[field]=value
                if taken: next_ip=ins.target
            elif ins.op=="b": next_ip=ins.target
            elif ins.op in ("isb","dsb_sy"):
                need(kind=="kernel" and irq_claimed,"device barrier outside captured IRQ","dispatch_flow")
                if irq_eoi:
                    if ins.op=="dsb_sy": eoi_dsb=True
                    else:
                        need(eoi_dsb and not eoi_isb,"EOI completion order/duplication","dispatch_flow")
                        eoi_isb=True; irq_counts[t["id"]]+=1; fact("irq_complete",t["id"])
                elif ins.op=="isb":
                    need(timer==0,"ISB precedes timer disable","dispatch_flow"); disable_isb=True
                else:
                    need(disable_isb and proven.get(("timer",timer_ver))==0 and not disable_dsb,
                         "disable completion lacks current readback equality","dispatch_flow")
                    disable_dsb=True; fact("timer_quiescent",t["id"])
            elif ins.op=="nop": pass
            elif ins.op=="eret":
                need(active is None and memory[G+8]==0 and sp==EX_TOP and masked,
                     "ERET leaves raw reservation/transfer/masking incomplete","dispatch_flow")
                ident=memory[G]; need(ident in by_id,"ERET has no running task","dispatch_flow")
                q=by_id[ident]; n=q["name"]; base=q["dispatch_record"]
                need(memory[base]==1 and memory[base+16]==0 and sum(memory[z["dispatch_record"]]==1 for z in tasks)==1,
                     "ERET does not have exactly one running dispatch authority","dispatch_flow")
                elr=number(system["elr_el1"])
                if elr==labels[n+"_user_entry"]:
                    need(consuming is None and memory[base+24]==1,"fresh user launch consumes wrong dispatch stage","dispatch_flow")
                    want=dict(sp_el0=q["user_top"],elr_el1=labels[n+"_user_entry"],spsr_el1=0,
                        tpidr_el0=q["seed"]^0x1111111111111111,tpidrro_el0=q["seed"]^0x2222222222222222)
                    need(all(system.get(k)==v for k,v in want.items()),"fresh user launch has wrong SP/PC/mode/TLS","dispatch_flow")
                    need(all(regs[i]==(labels[n+"_user_done"] if i==30 else 0) for i in range(31)),"fresh user launch retains prior task bits","dispatch_flow")
                    fact("user_launch",ident); outcome=n+"_user_launched"
                elif elr==labels[n+"_kernel_entry"]:
                    need(kind=="user" and q==t and consuming is None and record(q,"kernel",328)==1,
                         "fresh KernelEnter lacks matching current task/user capture","dispatch_flow")
                    complete(q,"user",origins[n+"_user"]["fields"])
                    want=dict(sp_el0=q["kernel_sp"],elr_el1=labels[n+"_kernel_entry"],spsr_el1=0x3c4,
                        tpidr_el0=q["kernel_seed"]^0x1111111111111111,tpidrro_el0=q["kernel_seed"]^0x2222222222222222)
                    need(all(system.get(k)==v for k,v in want.items()),"KernelEnter has wrong SP/PC/mode/TLS","dispatch_flow")
                    for i in range(31):
                        want_reg=q["kernel_floor"] if i==28 else labels[n+"_kernel_done"] if i==30 else q["kernel_seed"]^0x2222222222222222 if i==9 else 0
                        need(regs[i]==want_reg,"KernelEnter retains untrusted prior registers","dispatch_flow")
                    fact("kernel_enter",ident); outcome=n+"_kernel_entered"
                else:
                    rkind="kernel" if elr==labels[n+"_kernel_resume_first"] else "user" if elr==labels[n+"_user_resume_first"] else None
                    need(rkind is not None and consuming==n+"_"+str(rkind),"ERET targets unconsumed/wrong task continuation","dispatch_flow")
                    saved=origins[consuming]
                    need(all(regs[i]==saved["regs"][i] for i in range(31)),"ERET loses task-specific GPR identities","dispatch_flow")
                    for field in ("sp_el0","elr_el1","spsr_el1","tpidr_el0","tpidrro_el0"):
                        need(system[field]==saved["system"][field],"ERET restores wrong task's "+field,"dispatch_flow")
                    need(record(q,rkind,304)==2 and record(q,rkind,312)==1 and record(q,rkind,320)==0,
                         "ERET lacks consumed record","dispatch_flow")
                    resumes[ident][rkind]+=1; fact(rkind+"_resume",ident); outcome=n+"_"+rkind+"_resumed"
                break
            else: raise Rejected("unmodeled adapter-flow opcode "+ins.op,"dispatch_flow")
            ip=next_ip
        need(outcome is not None,"adapter step bound exceeded","dispatch_flow")
        if kind=="kernel":
            need(irq_claimed and irq_eoi and timer==0 and disable_dsb and eoi_isb,
                 "IRQ path leaves source or completion outstanding","dispatch_flow")
        paths.append(dict(start=start,task=t["id"] if t else 0,origin=kind,outcome=outcome,steps=steps,
            exit_pc=ip,events=events,guards=guards,raw_initialized_bytes=len(raw)*8,
            irq_claimed=irq_claimed,irq_completed=irq_eoi and eoi_isb,
            current_task=memory[G],transfer=memory[G+8],step=memory[G+16]))
        return outcome

    expected_steps=[("a_launch",None,None,"a_user_launched"),
        ("el0_entry",tasks[0],"user","a_kernel_entered"),
        ("irq_entry",tasks[0],"kernel","b_user_launched"),
        ("el0_entry",tasks[1],"user","b_kernel_entered"),
        ("irq_entry",tasks[1],"kernel","a_kernel_resumed"),
        ("a_kernel_done",tasks[0],"return","a_user_resumed"),
        ("el0_entry",tasks[0],"finish","b_kernel_resumed"),
        ("b_kernel_done",tasks[1],"return","b_user_resumed"),
        ("el0_entry",tasks[1],"finish","returned")]
    for start,t,kind,want in expected_steps:
        got=walk(start,t,kind)
        if got=="rejected": break
        need(got==want,"decoded path diverges from closed dispatch schedule","dispatch_flow")
    need(terminal==("returned" if m["probe"]=="none" else "rejected"),"wrong closed dispatch terminal result","dispatch_flow")
    need(injection==(None if m["probe"]=="none" else m["probe"]),"rejection did not follow pinned corruption","dispatch_flow")
    need(irq_counts=={1:1,2:1},"closed schedule did not retire exactly two task IRQs","dispatch_flow")
    return dict(paths=paths,model_events=model_events,terminal=terminal,dispatches=dispatches,
        current_task=memory[G],transfer=memory[G+8],step=memory[G+16],
        irq_entries=2,irq_acknowledgements=2,irq_deactivations=2,irq_id=30,timer_control=0,
        kernel_entries=sum(record(q,"kernel",328) for q in tasks),
        kernel_resumes=sum(v["kernel"] for v in resumes.values()),user_resumes=sum(v["user"] for v in resumes.values()),
        tasks={q["name"]:dict(dispatch=[memory[q["dispatch_record"]+off] for off in (0,8,16,24)],
            user_phase=record(q,"user",304),kernel_phase=record(q,"kernel",304),
            user_token_generation=record(q,"user",320),kernel_token_generation=record(q,"kernel",320),
            **resumes[q["id"]]) for q in tasks},
        rules="actual decoded field/version guards, opaque per-task records, ordered masked transfer stores, IAR/source-disable/EOI before handoff",
        limitation="closed one-CPU two-task schedule with pinned IRQ boundary; not a general scheduler or soundness theorem")


def _verify(elf,m):
    image=parse_elf(elf); _authority(m)
    reports=_data(image,m); mappings=_tables(image)
    code=decode_bytes(image.at(TEXT,32768,5),TEXT); user_code=decode_bytes(image.at(USER,8192,5),USER)
    labels,sites=_recipe(code,user_code,m,reports)
    need(m["labels"]==labels,"manifest labels differ from decoded coordinates","manifest_binding")
    _fixups(m["fixups"],sites)
    flow=_dispatch_flow(code+user_code,labels,m)
    return dict(accepted=True,reasons=[],format=FORMAT,platform=PLATFORM,
        interface={key:m[key] for key in INTERFACE_FIELDS},labels=labels,layout=_layout(m),
        controls=dict(CONTROLS),record=dict(RECORD),dispatch=dict(DISPATCH),reports=reports,mappings=mappings,
        dispatch_evidence=flow,record_evidence=flow,decoded_instructions=len(code)+len(user_code),
        elf_sha256=hashlib.sha256(elf).hexdigest(),limitations=[
            "Pinned cold one-CPU cache-off QEMU launch and fixed Normal-NC/Device mappings are premises.",
            "The two user/kernel fixtures and their four dispatches are closed; IRQ delivery is fixed at each unmask boundary.",
            "Independent exact-image checking and decoded ownership transfers are finite implementation evidence, not a soundness proof.",
            "No general scheduler, arbitrary preemption, nesting, migration, SMP, physical-hardware or performance claim follows."])


def verify_image(elf,manifest):
    try: return _verify(elf,manifest)
    except Rejected as exc: return dict(accepted=False,reasons=[str(exc)],rejection_stage=exc.stage)
    except (irq.Rejected,ScalarRejected,KeyError,TypeError,IndexError,struct.error,OverflowError) as exc:
        return dict(accepted=False,reasons=[str(exc) or type(exc).__name__],rejection_stage="profile")
