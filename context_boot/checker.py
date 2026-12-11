"""Independent exact-image and decoded record-flow checker for R7.

No context emitter or source evaluator is imported. The closed recipe is
checked from actual decoded operands; a separate symbolic instruction walk
derives raw saves, initialized copies, phase transitions and restored values
from those same instructions. This is not a general continuation calculus.
"""
from __future__ import annotations

import hashlib
import struct

from mmu_boot import checker as mmu
from spike.checker import Instruction, Image, Segment, Rejected as ScalarRejected

FORMAT, PLATFORM = "veyra-context-boot-1", "a53-qemu-9.2-context"
U64, PAGE = (1 << 64) - 1, 4096
TEXT, RO, DATA, TABLES = 0x40200000, 0x40202000, 0x40203000, 0x40204000
VECTOR = TEXT + 4096
EX_LOW, EX_TOP, EX_FLOOR = 0x40300000, 0x40304000, 0x40300200
TASK_LOW, TASK_TOP, TASK_FLOOR = 0x40304000, 0x40308000, 0x40304200
RAW = EX_TOP - 512
PROBES = ("none", "stale", "duplicate", "bad_sp", "bad_pc", "bad_pstate", "bad_floor")
INTERFACE_FIELDS = ("seed", "nzcv", "generation", "stack_extent", "probe")
CONTROLS = dict(mair=0x44, tcr=0x80a03020, ttbr0=TABLES, ttbr1=0,
                sctlr=0x30d80819, reset_sctlr=0x00c50838, cpacr=0)
RECORD = dict(size=512, sp=248, elr=256, spsr=264, esr=272, tpidr=280,
              tpidrro=288, generation=296, phase=304, count=312, token=320)
ANCHORS = dict(entry=0, task_done=128, task_entry=256, svc=447,
               resume_first=448, resume_body=449, task_ret=456,
               context_entry=512, report_return=896, report_reject=905,
               unexpected=915, report_exception=920, park=929,
               code_end=931, vector_base=1024)
LABELS = set(ANCHORS) | {"enable_write", "after_enable", "mmu_live", "launch_eret",
    "raw_saved", "record_publish", "clobber", "probe", "validate", "consume", "restore", "eret_resume"}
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
    reads = {0xd5384100:"sp_el0", 0xd5384000:"spsr_el1", 0xd5384020:"elr_el1",
             0xd53bd040:"tpidr_el0", 0xd53bd060:"tpidrro_el0", 0xd53b4200:"nzcv"}
    writes = {0xd5184100:"sp_el0", 0xd5184000:"spsr_el1", 0xd5184020:"elr_el1",
              0xd51bd040:"tpidr_el0", 0xd51bd060:"tpidrro_el0", 0xd51b4200:"nzcv"}
    if system in reads:
        return Instruction(pc, word, "mrs_" + reads[system], rd=word & 31)
    if system in writes:
        return Instruction(pc, word, "msr_" + writes[system], rn=word & 31)
    if word & 0xffe0001f == 0xd4000001:
        return Instruction(pc, word, "svc", imm=(word >> 5) & 0xffff)
    if word == 0xd69f03e0:
        return Instruction(pc, word, "eret")
    try:
        return mmu.decode_word(word, pc)
    except mmu.Rejected as exc:
        raise Rejected(str(exc), "decode") from exc


def decode_bytes(data, base=0):
    need(type(data) is bytes and len(data) % 4 == 0, "code must contain immutable whole words", "decode")
    return [decode_word(struct.unpack_from("<I", data, off)[0], base + off)
            for off in range(0, len(data), 4)]


def parse_elf(elf):
    need(type(elf) is bytes and len(elf) == 32768, "R7 requires an immutable 32768-byte ELF", "container")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", elf)
    need(header == (b"\x7fELF\x02\x01\x01" + bytes(9),2,183,1,TEXT,64,0,0,64,56,4,0,0,0),
         "ELF header differs from the R7 load contract", "container")
    segments=[]
    for i,(off,addr,size,flags) in enumerate(((4096,TEXT,8192,5),(12288,RO,4096,4),
            (16384,DATA,4096,6),(20480,TABLES,12288,4))):
        fields=struct.unpack_from("<IIQQQQQQ",elf,64+56*i)
        need(fields == (1,flags,off,addr,addr,size,size,PAGE),
             f"PT_LOAD[{i}] extent/permission/physical address mismatch", "container")
        segments.append(Segment(off,addr,size,size,flags,PAGE))
    need(not any(elf[288:4096]), "unclassified ELF header bytes", "container")
    return Image(elf,TEXT,tuple(segments))


def _layout(m):
    return dict(TEXT=TEXT,RO=RO,DATA=DATA,TABLES=TABLES,VECTOR=VECTOR,
        exception_low=EX_LOW,exception_top=EX_TOP,exception_floor=EX_FLOOR,
        task_low=TASK_LOW,task_top=TASK_TOP,task_floor=TASK_FLOOR,
        initial_task_sp=TASK_FLOOR+m["stack_extent"],text_size=8192,elf_size=32768)


def _authority(m):
    required=set(INTERFACE_FIELDS)|{"format","platform","labels","fixups","layout","controls","record"}
    need(type(m) is dict and required <= set(m) <= required|{"operations","stats"},
         "missing or unrecognized manifest fields", "manifest")
    for field,want in (("format",FORMAT),("platform",PLATFORM)):
        need(type(m[field]) is str and m[field] == want, "unsupported "+field, "manifest")
    integer(m["seed"],"seed");integer(m["nzcv"],"nzcv",0,15)
    integer(m["generation"],"generation",1,65534)
    integer(m["stack_extent"],"stack_extent",64,15872)
    need(m["stack_extent"]%16 == 0, "task extent must be aligned16", "manifest")
    need(type(m["probe"]) is str and m["probe"] in PROBES, "unsupported probe", "manifest")
    for field,want in (("layout",_layout(m)),("controls",CONTROLS),("record",RECORD)):
        need(type(m[field]) is dict and set(m[field]) == set(want), field+" schema mismatch", "manifest")
        for key,value in m[field].items():
            integer(value,field+"."+key)
        need(m[field] == want, field+" disagrees with closed physical contract", "manifest_binding")
    need(type(m["labels"]) is dict and set(m["labels"]) == LABELS, "label set mismatch", "manifest")
    for name,value in m["labels"].items():
        need(type(name) is str, "label name must be string", "manifest")
        integer(value,"labels."+name)
    need(type(m["fixups"]) is list, "fixups must be list", "manifest")
    for f in m["fixups"]:
        need(type(f) is dict and set(f) == FIXUP_FIELDS, "fixup schema mismatch", "manifest")
        for key in ("kind","section","target"):
            need(type(f[key]) is str, "fixup."+key+" must be string", "manifest")
        need(f["kind"] in FIXUP_SPECS and f["section"] == "text", "unsupported fixup kind/section", "manifest")
        need(type(f["signed"]) is bool, "fixup.signed must be Boolean", "manifest")
        for key in ("offset","site_va","target_va","mask","scale"):
            integer(f[key],"fixup."+key)
        for key in ("min","max","value"):
            integer(f[key],"fixup."+key,-U64,U64)


def _data(image,m):
    expected=bytearray(PAGE)
    struct.pack_into("<Q",expected,296,m["generation"])
    struct.pack_into("<Q",expected,320,m["generation"])
    actual=image.at(DATA,PAGE,6)
    need(actual == bytes(expected), "loaded record is not empty with the declared generation/token", "record_data")
    report=bytearray(PAGE)
    reports=[]
    for i,name in enumerate(("RETURN","REJECT","UNEXPECTED")):
        msg=("VEYRA-R7 "+name+"\n").encode()
        report[32*i:32*(i+1)]=msg.ljust(32,b"\0")
        struct.pack_into("<QQ",report,128+16*i,0x20026,i)
        reports.append(dict(status=i,message=msg.decode(),message_address=RO+32*i,exit_address=RO+128+16*i))
    need(image.at(RO,PAGE,4)==bytes(report), "report/exit static data mismatch", "static_data")
    return reports,dict(address=DATA,**RECORD,initial_phase=0,initial_count=0,
        initial_generation=m["generation"],initial_token=m["generation"],
        initialized_bytes=PAGE,sha256=hashlib.sha256(actual).hexdigest())


def _tables(image):
    tables=[struct.unpack("<512Q",image.at(TABLES+PAGE*i,PAGE,4)) for i in range(3)]
    for level in range(2):
        for index,value in enumerate(tables[level]):
            need(value == ((TABLES+PAGE*(level+1))|3 if index==1 else 0),
                 f"L{level+1}[{index}] has unclassified mapping, attributes or child", "tables")
    rx,ro,rw=0x0040000000000783,0x0060000000000783,0x0060000000000703
    roles={0:("code",rx),1:("code_vectors",rx),2:("reports",ro),3:("record",rw),
           4:("table_l1",ro),5:("table_l2",ro),6:("table_l3",ro),
           **{i:("exception_stack" if i<260 else "task_stack",rw) for i in range(256,264)}}
    mappings=[];physical=set()
    for index,value in enumerate(tables[2]):
        va=(1<<30)|(1<<21)|(index<<12)
        if index not in roles:
            need(value==0,f"unclassified L3[{index}] descriptor", "tables");continue
        role,flags=roles[index]
        need(value==va|flags,f"L3[{index}] role/physical/permission mismatch", "tables")
        pa=value&0x0000fffffffff000
        need(pa==va and pa not in physical,"physical alias or nonidentity mapping", "tables")
        physical.add(pa)
        ap=(value>>6)&3;pxn=bool(value&(1<<53));uxn=bool(value&(1<<54))
        need(ap in (0,2) and uxn and (ap==2 or pxn),"EL0 or writable executable permission", "tables")
        mappings.append(dict(va=va,pa=pa,size=4096,role=role,descriptor=value,
            writable=ap==0,executable=not pxn,el0=False,pxn=pxn,uxn=uxn,
            attr_index=(value>>2)&7,shareability=(value>>8)&3,access_flag=bool(value&(1<<10))))
    return mappings


class _Reader:
    def __init__(self,code):
        self.code=code;self.index=0;self.labels={};self.edges=[]
    @property
    def pc(self):return TEXT+4*self.index
    def mark(self,name):
        need(name not in self.labels,"duplicate derived label "+name)
        if name in ANCHORS:need(self.index==ANCHORS[name],name+" anchor mismatch")
        self.labels[name]=self.pc
    def take(self,op,**fields):
        need(self.index<len(self.code),"truncated "+op+" recipe")
        ins=self.code[self.index]
        need(ins.pc==self.pc and ins.op==op and all(getattr(ins,k)==v for k,v in fields.items()),
             f"wrong {op} operands at {self.pc:#x}: {ins.op}")
        self.index+=1;return ins
    def constant(self,reg,value,chunks=2):
        ins=[self.take("movz" if i==0 else "movk",rd=reg,shift=16*i) for i in range(chunks)]
        need(sum(x.imm<<x.shift for x in ins)==value,f"materialized x{reg} value at {ins[0].pc:#x} mismatch")
    def immediate(self,op,rd,rn,imm,flags=False):return self.take(op,rd=rd,rn=rn,imm=imm,flags=flags)
    def compare(self,left,right):return self.take("sub_reg",rd=31,rn=left,rm=right,shift=0,flags=True)
    def branch(self,label,cond=None):
        ins=self.take("b" if cond is None else "b_cond",**({} if cond is None else {"cond":cond}))
        self.edges.append((ins,label));return ins
    def pad(self,index):
        need(self.index<=index,"recipe exceeded fixed region")
        while self.index<index:self.take("nop")
    def resolve(self):
        sites={}
        for ins,label in self.edges:
            need(ins.target==self.labels[label],f"wrong {label} branch target at {ins.pc:#x}")
            sites[ins.pc]=dict(kind="branch19" if ins.op=="b_cond" else "branch26",target=label,
                               target_va=ins.target,value=ins.target-ins.pc)
        return sites


def _recipe(code,m,reports):
    r=_Reader(code);r.mark("entry")
    r.take("msr_daifset",imm=15);r.take("mrs_currentel",rd=9)
    r.immediate("sub_imm",31,9,4,True);r.branch("unexpected",1)
    r.take("msr_spsel",imm=1);r.take("mrs_sctlr_el1",rd=9)
    r.constant(10,CONTROLS["reset_sctlr"]);r.compare(9,10);r.branch("unexpected",1)
    r.constant(9,VECTOR);r.take("msr_vbar_el1",rn=9);r.take("isb")
    r.take("msr_cpacr_el1",rn=31);r.take("isb")
    r.constant(9,EX_TOP);r.immediate("add_imm",31,9,0)
    r.constant(28,EX_FLOOR);r.take("movz",rd=29,imm=0,shift=0)
    for name in ("mair","tcr","ttbr0"):
        r.constant(9,CONTROLS[name],4);r.take("msr_"+name+"_el1",rn=9)
    r.take("msr_ttbr1_el1",rn=31)
    for op in ("isb","dsb_sy","tlbi_vmalle1","ic_iallu","dsb_sy","isb"):r.take(op)
    r.constant(9,CONTROLS["sctlr"],4);r.mark("enable_write")
    r.take("msr_sctlr_el1",rn=9);r.take("isb");r.mark("after_enable")
    for reg,name in ((19,"sctlr"),(20,"mair"),(21,"tcr"),(22,"ttbr0"),(23,"ttbr1")):
        r.take("mrs_"+name+"_el1",rd=reg)
    r.mark("mmu_live")
    task_sp=TASK_FLOOR+m["stack_extent"]
    r.constant(9,task_sp);r.take("msr_sp_el0",rn=9)
    r.constant(9,TEXT+4*ANCHORS["task_entry"]);r.take("msr_elr_el1",rn=9)
    r.take("movz",rd=9,imm=0x3c4,shift=0);r.take("msr_spsr_el1",rn=9)
    r.constant(28,TASK_FLOOR);r.take("movz",rd=29,imm=0,shift=0)
    r.constant(30,TEXT+4*ANCHORS["task_done"]);r.mark("launch_eret")
    r.take("eret");r.branch("unexpected")
    r.pad(128);r.mark("task_done");r.take("msr_spsel",imm=1);r.branch("report_return")
    r.pad(256);r.mark("task_entry")
    r.immediate("add_imm",9,31,0);r.take("sub_reg",rd=9,rn=9,rm=28,shift=0,flags=True)
    r.branch("unexpected",3);r.immediate("sub_imm",31,9,64,True);r.branch("unexpected",3)
    r.take("stp",rd=29,rt2=30,rn=31,imm=-16,mode="pre")
    r.immediate("add_imm",29,31,0);r.immediate("sub_imm",31,31,48)
    r.constant(9,m["seed"]^0xa5a5a5a5a5a5a5a5,4)
    for off in (0,16,32):r.take("stp",rd=9,rt2=9,rn=31,imm=off,mode="offset")
    for name,constant in (("tpidr_el0",0x1111111111111111),("tpidrro_el0",0x2222222222222222)):
        r.constant(9,m["seed"]^constant,4);r.take("msr_"+name,rn=9)
    r.constant(9,m["nzcv"]<<28,4);r.take("msr_nzcv",rn=9)
    for reg in (*range(28),30):r.constant(reg,m["seed"]^(((reg+1)*0x0101010101010101)&U64),4)
    r.pad(447);r.mark("svc");r.take("svc",imm=0x77)
    r.mark("resume_first");r.take("svc",imm=0x77) if m["probe"]=="duplicate" else r.take("nop")
    r.mark("resume_body");r.take("mrs_tpidr_el0",rd=9);r.take("mrs_tpidrro_el0",rd=10)
    for dest,off in ((11,0),(13,16),(15,32)):r.take("ldp",rd=dest,rt2=dest+1,rn=31,imm=off,mode="offset")
    r.immediate("add_imm",31,29,0);r.take("ldp",rd=29,rt2=30,rn=31,imm=16,mode="post")
    r.mark("task_ret");r.take("ret",rn=30)
    r.pad(512);r.mark("context_entry")
    r.immediate("sub_imm",31,31,512)
    for reg in range(0,30,2):r.take("stp",rd=reg,rt2=reg+1,rn=31,imm=8*reg,mode="offset")
    r.take("str",rd=30,rn=31,imm=240,width=64)
    systems=(("sp_el0",248),("elr_el1",256),("spsr_el1",264),("esr_el1",272),
             ("tpidr_el0",280),("tpidrro_el0",288))
    for name,off in systems:r.take("mrs_"+name,rd=9);r.take("str",rd=9,rn=31,imm=off,width=64)
    r.mark("raw_saved");r.constant(0,DATA)
    def check_zero(off,base=0):
        r.take("ldr",rd=1,rn=base,imm=off,width=64);r.immediate("sub_imm",31,1,0,True);r.branch("report_reject",1)
    check_zero(304);r.take("movz",rd=2,imm=m["generation"],shift=0)
    for off in (296,320):r.take("ldr",rd=1,rn=0,imm=off,width=64);r.compare(1,2);r.branch("report_reject",1)
    check_zero(312)
    r.take("ldr",rd=1,rn=31,imm=272,width=64);r.constant(2,0x56000077);r.compare(1,2);r.branch("report_reject",1)
    for off in range(0,273,16):
        r.take("ldp",rd=1,rt2=2,rn=31,imm=off,mode="offset")
        r.take("stp",rd=1,rt2=2,rn=0,imm=off,mode="offset")
    r.take("ldr",rd=1,rn=31,imm=288,width=64);r.take("str",rd=1,rn=0,imm=288,width=64)
    r.take("movz",rd=1,imm=1,shift=0);r.mark("record_publish");r.take("str",rd=1,rn=0,imm=304,width=64)
    r.mark("clobber")
    for reg in (*range(28),29,30):r.take("movz",rd=reg,imm=0,shift=0)
    r.constant(28,EX_FLOOR)
    for name in ("nzcv","sp_el0","elr_el1","spsr_el1","tpidr_el0","tpidrro_el0"):r.take("msr_"+name,rn=31)
    r.constant(0,DATA);r.mark("probe")
    resume=TEXT+4*ANCHORS["resume_first"]
    probes={"none":(m["generation"],320),"duplicate":(m["generation"],320),
        "stale":(m["generation"]+1,320),"bad_sp":(0x40308010,248),"bad_pc":(resume+4,256),
        "bad_pstate":((m["nzcv"]<<28)|0x3c5,264),"bad_floor":(TASK_FLOOR+16,224)}
    val,off=probes[m["probe"]];r.constant(1,val,4);r.take("str",rd=1,rn=0,imm=off,width=64)
    r.mark("validate")
    r.take("ldr",rd=1,rn=0,imm=304,width=64);r.immediate("sub_imm",31,1,1,True);r.branch("report_reject",1)
    r.take("movz",rd=2,imm=m["generation"],shift=0)
    for off in (296,320):r.take("ldr",rd=1,rn=0,imm=off,width=64);r.compare(1,2);r.branch("report_reject",1)
    check_zero(312)
    for off,val in ((248,task_sp-64),(256,resume),(264,(m["nzcv"]<<28)|0x3c4),(224,TASK_FLOOR),(272,0x56000077)):
        r.take("ldr",rd=1,rn=0,imm=off,width=64);r.constant(2,val,4);r.compare(1,2);r.branch("report_reject",1)
    r.mark("consume");r.take("str",rd=31,rn=0,imm=320,width=64)
    r.take("movz",rd=1,imm=2,shift=0);r.take("str",rd=1,rn=0,imm=304,width=64)
    r.take("movz",rd=1,imm=1,shift=0);r.take("str",rd=1,rn=0,imm=312,width=64)
    r.mark("restore")
    for off,name in ((248,"sp_el0"),(256,"elr_el1"),(264,"spsr_el1"),(280,"tpidr_el0"),(288,"tpidrro_el0")):
        r.take("ldr",rd=1,rn=0,imm=off,width=64);r.take("msr_"+name,rn=1)
    r.take("mov_reg",rd=30,rm=0)
    for reg in range(0,30,2):r.take("ldp",rd=reg,rt2=reg+1,rn=30,imm=8*reg,mode="offset")
    r.take("ldr",rd=30,rn=30,imm=240,width=64);r.immediate("add_imm",31,31,512)
    r.mark("eret_resume");r.take("eret");r.branch("unexpected")
    r.pad(896)
    def report(item):
        r.take("movz",rd=0,imm=4,shift=0);r.constant(1,item["message_address"]);r.take("hlt",imm=0xf000)
        r.take("movz",rd=0,imm=0x18,shift=0);r.constant(1,item["exit_address"]);r.take("hlt",imm=0xf000)
        r.branch("park")
    r.mark("report_return");report(reports[0]);r.mark("report_reject");r.immediate("add_imm",31,31,512);report(reports[1])
    r.mark("unexpected");r.take("msr_spsel",imm=1)
    for reg,name in ((24,"esr_el1"),(25,"elr_el1"),(26,"far_el1")):r.take("mrs_"+name,rd=reg)
    r.immediate("add_imm",27,31,0);r.mark("report_exception");report(reports[2])
    r.mark("park");r.take("wfi");r.branch("park");r.mark("code_end")
    r.pad(1024);r.mark("vector_base")
    for slot in range(16):
        r.branch("context_entry" if slot==0 else "unexpected")
        for _ in range(31):r.take("nop")
    r.pad(2048);need(r.index==len(code),"unclassified code tail")
    return r


def _record_flow(code,labels,m):
    """Derive record preservation by executing actual decoded adapter operands.

    Incoming registers retain opaque identities even where their concrete test
    bits coincide. Metadata and branches use the closed entry assumptions.
    Stores, copies, publish/consume ordering and every restored identity come
    from the native instructions; labels do not perform resource transitions.
    """
    initial_sp=TASK_FLOOR+m["stack_extent"]
    g=m["generation"]
    sys_offsets={"sp_el0":248,"elr_el1":256,"spsr_el1":264,"esr_el1":272,
                 "tpidr_el0":280,"tpidrro_el0":288}
    concrete={**{("reg",i):m["seed"]^(((i+1)*0x0101010101010101)&U64) for i in range(31)},
        ("reg",28):TASK_FLOOR,("reg",29):initial_sp-16,
        ("sys","sp_el0",0):initial_sp-64,("sys","elr_el1",0):labels["resume_first"],
        ("sys","spsr_el1",0):(m["nzcv"]<<28)|0x3c4,("sys","esr_el1",0):0x56000077,
        ("sys","tpidr_el0",0):m["seed"]^0x1111111111111111,
        ("sys","tpidrro_el0",0):m["seed"]^0x2222222222222222}
    task={off:0 for off in range(0,328,8)};task[296]=task[320]=g
    paths=[]
    def number(value):
        return value if type(value) is int else concrete[value]
    for attempt in range(2 if m["probe"]=="duplicate" else 1):
        regs={i:("reg",i) for i in range(31)};sp=EX_TOP
        system={name:("sys",name,attempt) for name in sys_offsets};raw={};events=[];guard_pcs=[]
        for name in sys_offsets:
            concrete[("sys",name,attempt)]=(labels["resume_body"] if attempt and name=="elr_el1"
                                            else concrete[("sys",name,0)])
        expected={8*i:("reg",i) for i in range(31)}
        expected.update({off:("sys",name,attempt) for name,off in sys_offsets.items()})
        pc=labels["context_entry"];equal=None;outcome=None;steps=0
        def read_reg(reg,as_sp=False):return sp if reg==31 and as_sp else 0 if reg==31 else regs[reg]
        def location(address):
            if RAW<=address<RAW+296 and (address-RAW)%8==0:return raw,address-RAW,"raw"
            if DATA<=address<=DATA+320 and (address-DATA)%8==0:return task,address-DATA,"task"
            raise Rejected(f"record operation leaves initialized field grammar at {address:#x}","record_flow")
        def read(address,ins):
            mem,off,region=location(address)
            need(off in mem,f"record load reads uninitialized {region}[{off}]","record_flow")
            events.append(dict(pc=ins.pc,operation="load",region=region,offset=off,value=mem[off]))
            return mem[off]
        def store(address,value,ins):
            mem,off,region=location(address)
            if region=="raw":
                need(off not in raw,"raw field overwritten during one entry","record_flow")
                need(value==expected[off],f"raw[{off}] lost the incoming field identity","record_flow")
            elif off<296 and ins.pc<labels["record_publish"]:
                need(task[304]==0 and task[296]==g and task[320]==g and task[312]==0,
                     "task-owned context overwritten while its token is unavailable","record_flow")
                need(value==raw.get(off)==expected[off],f"task copy has wrong field identity at {off}","record_flow")
            elif off==304 and number(value)==1:
                need(all(task.get(k)==v for k,v in expected.items()),"publish precedes complete initialized record","record_flow")
            elif off==320 and number(value)==0:
                need(task[304]==1 and task[296]==g and task[320]==g and task[312]==0,
                     "consume lacks matching saved record and live token","record_flow")
                need(all(task.get(k)==v for k,v in expected.items()),"consume has corrupt saved context","record_flow")
            elif off==304 and number(value)==2:
                need(task[320]==0 and task[304]==1,"phase consumed before token consumption","record_flow")
            elif off==312 and number(value)==1:
                need(task[320]==0 and task[304]==2 and task[312]==0,"resume count lacks unique consumption","record_flow")
            mem[off]=value
            events.append(dict(pc=ins.pc,operation="store",region=region,offset=off,value=value))
        while steps<400:
            steps+=1
            if pc==labels["report_reject"]:outcome="rejected";break
            need(labels["context_entry"]<=pc<=labels["eret_resume"],"adapter escaped its admitted successors","record_flow")
            ins=code[(pc-TEXT)//4];next_pc=pc+4
            if ins.op=="movz":regs[ins.rd]=ins.imm<<ins.shift
            elif ins.op=="movk":regs[ins.rd]=(number(regs[ins.rd])&~(65535<<ins.shift))|(ins.imm<<ins.shift)
            elif ins.op=="mov_reg":regs[ins.rd]=read_reg(ins.rm)
            elif ins.op in ("sub_imm","add_imm","sub_reg"):
                a=number(read_reg(ins.rn,ins.op.endswith("_imm")))
                b=ins.imm if ins.op.endswith("_imm") else number(read_reg(ins.rm))
                v=(a-b if ins.op.startswith("sub") else a+b)&U64
                if ins.flags:equal=v==0
                if ins.rd==31:
                    if not ins.flags:sp=v
                else:regs[ins.rd]=v
            elif ins.op.startswith("mrs_"):
                need(all(raw.get(8*i)==("reg",i) for i in range(31)),"scratch MRS precedes all GPR saves","record_flow")
                regs[ins.rd]=system[ins.op[4:]]
            elif ins.op.startswith("msr_"):
                system[ins.op[4:]]=read_reg(ins.rn)
            elif ins.op in ("stp","ldp","str","ldr"):
                address=number(read_reg(ins.rn,True))+ins.imm
                if ins.op=="str":store(address,read_reg(ins.rd),ins)
                elif ins.op=="ldr":regs[ins.rd]=read(address,ins)
                elif ins.op=="stp":
                    store(address,read_reg(ins.rd),ins);store(address+8,read_reg(ins.rt2),ins)
                else:
                    first,second=read(address,ins),read(address+8,ins)
                    regs[ins.rd],regs[ins.rt2]=first,second
            elif ins.op=="b_cond":
                need(ins.cond==1 and equal is not None,"unmodeled record guard","record_flow")
                guard_pcs.append(dict(pc=ins.pc,equal=equal,taken=not equal))
                if not equal:next_pc=ins.target
            elif ins.op=="nop":pass
            elif ins.op=="eret":
                need(task[304]==2 and task[312]==1 and task[320]==0,"ERET lacks consumed record","record_flow")
                need(all(regs[i]==("reg",i) for i in range(31)),"ERET does not restore all opaque GPR identities","record_flow")
                for name in ("sp_el0","elr_el1","spsr_el1","tpidr_el0","tpidrro_el0"):
                    need(system[name]==("sys",name,attempt),"ERET has wrong restored "+name,"record_flow")
                need(sp==EX_TOP,"ERET retains raw stack allocation","record_flow")
                outcome="resumed";break
            else:raise Rejected("unmodeled record-flow opcode "+ins.op,"record_flow")
            pc=next_pc
        need(outcome is not None,"record-flow step bound exceeded","record_flow")
        wanted="resumed" if attempt==0 and m["probe"] in ("none","duplicate") else "rejected"
        need(outcome==wanted,"record guard outcome disagrees with admitted probe","record_flow")
        paths.append(dict(attempt=attempt+1,outcome=outcome,steps=steps,guards=guard_pcs,events=events,
            phase=task[304],count=task[312],token_generation=task[320],exit_pc=pc,
            raw_initialized_bytes=len(raw)*8,restored_registers=31 if outcome=="resumed" else 0))
    return dict(paths=paths,record_address=DATA,raw_address=RAW,initialized_context_bytes=296,
        phase=task[304],resume_count=task[312],token_generation=task[320],
        rules="actual decoded loads/stores, opaque field identities, complete publish and consume-before-restore",
        limitation="closed serialized one-CPU record derivation; not a general concurrent continuation theorem")


def _fixups(actual,sites):
    need(len(actual)==len(sites) and [f["site_va"] for f in actual]==sorted(sites),
         "typed fixup site count/order differs from decoded branches","fixups")
    for f in actual:
        site=sites[f["site_va"]];spec=FIXUP_SPECS[site["kind"]]
        need(f["kind"]==site["kind"] and f["section"]=="text"
             and tuple(f[k] for k in ("mask","signed","scale","min","max"))==spec,
             "typed branch grammar mismatch","fixups")
        need(f["offset"]==f["site_va"]-TEXT and all(f[k]==site[k] for k in ("target","target_va","value")),
             "typed fixup differs from final decoded target","fixups")
        need(spec[3]<=f["value"]<=spec[4] and f["value"]%4==0,"branch displacement outside range","fixups")


def _verify(elf,m):
    image=parse_elf(elf);_authority(m)
    reports,record=_data(image,m);mappings=_tables(image)
    code=decode_bytes(image.at(TEXT,8192,5),TEXT)
    r=_recipe(code,m,reports)
    need(m["labels"]==r.labels,"manifest labels differ from decoded coordinates","manifest_binding")
    _fixups(m["fixups"],r.resolve())
    flow=_record_flow(code,r.labels,m)
    return dict(accepted=True,reasons=[],format=FORMAT,platform=PLATFORM,
        interface={k:m[k] for k in INTERFACE_FIELDS},labels=r.labels,layout=_layout(m),
        controls=dict(CONTROLS),record=record,reports=reports,mappings=mappings,record_evidence=flow,
        decoded_instructions=len(code),elf_sha256=hashlib.sha256(elf).hexdigest(),
        limitations=["Cold pinned single-CPU cache-off Normal-memory launch and no concurrent writers are premises.",
            "All task execution is masked EL1t; raw exception records remain private to a noncalling EL1h adapter.",
            "This kernel-only gate does not implement EL0, dual user/kernel records, a scheduler, IRQ preemption or migration.",
            "Fixed initialized data, exact instruction recipes and decoded record-flow evidence are finite implementation checks.",
            "No general soundness theorem, hardware cache/performance evidence, dynamic mapping, SMP or DMA claim follows."])


def verify_image(elf,manifest):
    try:return _verify(elf,manifest)
    except Rejected as exc:
        return dict(accepted=False,reasons=[str(exc)],rejection_stage=exc.stage)
    except (mmu.Rejected,ScalarRejected,KeyError,TypeError,IndexError,struct.error,OverflowError) as exc:
        return dict(accepted=False,reasons=[str(exc) or type(exc).__name__],rejection_stage="profile")
