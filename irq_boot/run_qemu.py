"""Observe one actual physical timer IRQ on pinned single-CPU QEMU.

Ordinary instruction effects reuse the independent R7 observer. This observer
derives the completed unmask instruction's state before taking the asynchronous
IRQ edge, models exact-width device accesses separately, and checks both records
and actual returns. No emitter import or manufactured SVC edge is involved.
"""
from __future__ import annotations

import copy
from dataclasses import asdict
import os
from pathlib import Path
import struct

from boot.run_qemu import (
    BootExecutionError, TRACE_LIMIT, VERSION_RE, _command, _dtb_check,
    _json_bytes, _parse_trace, _require, _run, _sha, _snapshot,
)
from context_boot.run_qemu import _step as _ordinary_step
from mmu_boot.run_qemu import REGISTERS, U64, _read, _put

from .admission import _require_expected, verify_for_interface
from .checker import decode_bytes

TEXT, RO, DATA, TABLES, USER = 0x40200000, 0x40204000, 0x40205000, 0x40206000, 0x40209000
VECTOR = TEXT + 12288
EX_TOP, EX_FLOOR = 0x40304000, 0x40300200
KERNEL_TOP, KERNEL_FLOOR = 0x40308000, 0x40304200
USER_LOW, USER_TOP = 0x40308000, 0x40309000
RAW = EX_TOP-512
CONTROLS = dict(sctlr=0x30d80819,mair=0x44,tcr=0x80a03020,ttbr0=TABLES,ttbr1=0)
MESSAGES = tuple(f"VEYRA-R9 {name}\n" for name in ("RETURN","REJECT","FAULT","UNEXPECTED"))
DEVICE_L2, DEVICE_L3, GICD, GICC = 0x4020a000, 0x4020b000, 0x08000000, 0x08010000


def _pc(index):
    return TEXT+4*index


def _pattern(seed,index):
    return seed ^ (((index+1)*0x0101010101010101)&U64)


class _Device:
    """Closed GIC/timer protocol, driven only by completed decoded accesses.

    This is a checking model for the declared QEMU reset profile. It does not
    implement arbitrary GIC behavior or assume Arm's disabled ISTATUS is zero.
    QEMU 9.2's selected disabled readback is checked as an emulator condition.
    """
    SETUP = ((GICD,0),(GICC,0),(GICD+0x180,0xffff0000),
             (GICD+0x280,0xffff0000),(GICD+0x80,0),
             (GICD+0x41c,0x80808080),(GICD+0xc04,0),
             (GICC+4,0xff),(GICC+8,0),(GICD+0x100,0x40000000),
             (GICC,1),(GICD,1))

    def __init__(self):
        self.events=[];self.setup=0;self.ctl=0;self.cval=None
        self.acknowledgements=0;self.deactivations=0;self.active=False
        self.armed=False;self.disabled=False;self.disable_barrier=False
        self.eoi_barrier=False;self.entries=0

    def system_write(self,name,value,ins):
        if name=="cntp_cval_el0":
            _require(value==0 and self.setup==len(self.SETUP) and not self.armed,
                     "timer comparator was not initialized once after GIC setup")
            self.cval=0
        elif name=="cntp_ctl_el0":
            _require(value in (0,1),"unexpected physical timer control")
            if value==1:
                _require(self.cval==0 and not self.armed and self.setup==len(self.SETUP),
                         "physical timer activation lacks initialized comparator/controller")
                self.ctl=5;self.armed=True
            else:
                if self.armed:
                    _require(self.active and self.acknowledgements==1 and not self.disabled,
                             "timer disable lacks exactly one active acknowledged IRQ")
                    self.disabled=True
                else:
                    _require(self.setup==0,"unexpected timer reset during controller setup")
                self.ctl=0
        self.events.append(dict(kind="system_write",pc=ins.pc,name=name,value=value))

    def barrier(self,ins):
        if ins.op=="dsb_sy":
            if self.disabled and not self.deactivations:self.disable_barrier=True
            if self.deactivations:self.eoi_barrier=True

    def enter(self):
        _require(self.setup==len(self.SETUP) and self.armed and self.ctl==5
                 and not self.active and self.entries==0,"IRQ edge lacks a pending admitted timer")
        self.entries+=1

    def read(self,address,ins):
        _require(address==GICC+12 and self.entries==1 and self.ctl==5
                 and not self.active and self.acknowledgements==0,
                 "GIC acknowledgement lacks the sole pending timer interrupt")
        self.active=True;self.acknowledgements+=1
        self.events.append(dict(kind="load",pc=ins.pc,address=address,width=4,value=30))
        return 30

    def write(self,address,value,ins):
        if self.setup<len(self.SETUP):
            _require((address,value)==self.SETUP[self.setup],"GIC setup store order/value differs")
            self.setup+=1
        else:
            _require(address==GICC+16 and value==30 and self.active and self.disabled
                     and self.ctl==0 and self.disable_barrier and self.deactivations==0,
                     "EOIR lacks matching IAR and completed timer-source disable")
            self.active=False;self.deactivations+=1
        self.events.append(dict(kind="store",pc=ins.pc,address=address,width=4,value=value))


class _Memory:
    def __init__(self,elf,kernel_sp):
        self.bytes,self.events,self.kernel_sp,self.mode={},[],kernel_sp,"EL1h"
        self.device=_Device()
        for offset,base,size in ((4096,TEXT,16384),(20480,RO,4096),(24576,DATA,4096),
                                (28672,TABLES,12288),(40960,USER,4096),(45056,DEVICE_L2,8192)):
            self.bytes.update((base+i,b) for i,b in enumerate(elf[offset:offset+size]))
        self.initial_records=self.slice(DATA,1024)

    def permitted(self,address,kind,mode):
        if not 0 <= address < (1<<32):
            return False
        table=TABLES
        for shift in (30,21):
            at=table+8*((address>>shift)&511)
            if any(at+i not in self.bytes for i in range(8)):return False
            parent=self.word(at)
            if parent&3!=3:return False
            table=parent&0x0000fffffffff000
        at=table+8*((address>>12)&511)
        if any(at+i not in self.bytes for i in range(8)):return False
        descriptor=self.word(at)
        if descriptor & 3 != 3 or descriptor & 0x0000fffffffff000 != address & ~4095:
            return False
        ap=(descriptor>>6)&3
        if mode=="EL0t" and not ap&1:
            return False
        if kind=="write":
            return not bool(ap&2)
        if kind=="execute":
            return not bool(descriptor & (1 << (54 if mode=="EL0t" else 53)))
        return kind=="read"

    def _region(self,address,width,kind):
        if GICD<=address<GICD+4096 or GICC<=address<GICC+4096:
            _require(width==4 and address%4==0 and self.mode=="EL1h"
                     and self.permitted(address,kind,self.mode),"invalid native GIC access")
            return "device"
        _require(type(address) is int and address%8==0 and 0 <= address <= U64-width+1,
                 "invalid context memory address")
        _require(all(self.permitted(at,kind,self.mode) for at in (address,address+width-1)),
                 "completed native access violates admitted page permissions")
        for start,end,name in ((DATA,DATA+512,"user_record"),(DATA+512,DATA+1024,"kernel_record"),
                               (RAW,EX_TOP,"raw"),(KERNEL_FLOOR,self.kernel_sp,"kernel_stack"),
                               (USER_LOW,USER_TOP,"user_stack")):
            if start <= address and address+width <= end:
                return name
        raise BootExecutionError(f"context access outside admitted storage at {address:#x}")

    def read(self,address,width,ins):
        region=self._region(address,width,"read")
        value=(self.device.read(address,ins) if region=="device"
               else int.from_bytes(self.slice(address,width),"little"))
        self.events.append(dict(pc=ins.pc,op=ins.op,kind="load",address=address,width=width,
                                value=value,region=region,mode=self.mode,completed=True))
        return value

    def write(self,address,width,value,ins):
        region=self._region(address,width,"write")
        value &= (1 << (8*width))-1
        if region=="device":self.device.write(address,value,ins)
        else:self.bytes.update((address+i,b) for i,b in enumerate(value.to_bytes(width,"little")))
        self.events.append(dict(pc=ins.pc,op=ins.op,kind="store",address=address,width=width,
                                value=value,region=region,mode=self.mode,completed=True))

    def slice(self,address,width):
        _require(all(address+i in self.bytes for i in range(width)),
                 f"observer/native load reads uninitialized bytes at {address:#x}")
        return bytes(self.bytes[address+i] for i in range(width))

    def word(self,address):
        return int.from_bytes(self.slice(address,8),"little")


def _exception(ins,current,following,systems,banks,observations,*,kind,esr,elr,far=None):
    vector=VECTOR+(0x400 if current["mode"]=="EL0t" else 0)
    _require(systems.get("vbar_el1")==VECTOR,"exception lacks the admitted VBAR")
    _require(banks.get("sp_el1")==EX_TOP,"exception entry did not find the released resident stack")
    systems.update(elr_el1=elr,spsr_el1=current["PSTATE"],esr_el1=esr)
    if far is not None:
        systems["far_el1"]=far
    predicted=dict(current,PC=vector,SP=EX_TOP,PSTATE=0x3c5,mode="EL1h")
    for name in REGISTERS+("SP","PSTATE","mode","PC"):
        _require(following[name]==predicted[name],f"wrong hardware {kind} entry {name}")
    entry=dict(kind=kind,before=dict(current),elr=elr,esr=esr,far=far,vector=vector,
               tls=(systems["tpidr_el0"],systems["tpidrro_el0"]))
    observations["entries"].append(entry)
    if kind=="svc":
        observations["svc"].append(dict(current))
    else:
        observations["faults"].append(entry)
    banks["sp_el0"]=current["SP"]
    banks["sp_el1"]=EX_TOP


def _irq_transition(ins,current,following,memory,systems,banks,observations):
    """Complete the decoded unmask, then derive the hardware IRQ edge."""
    _require(ins.op=="msr_daifclr" and ins.imm==2 and ins.pc==_pc(959)
             and current["mode"]=="EL1t" and current["PSTATE"]&0x80,
             "IRQ entry does not follow the admitted masked unmask boundary")
    interrupted=dict(current,PC=ins.pc+4,PSTATE=current["PSTATE"]&~(2<<6))
    _require(systems.get("vbar_el1")==VECTOR and banks.get("sp_el1")==EX_TOP,
             "IRQ entry lacks VBAR or the released resident stack")
    memory.device.enter()
    # IRQ does not generate an ESR syndrome. Keep the actual inherited ESR.
    old_esr=systems.get("esr_el1")
    _require(old_esr==0x56000088,"IRQ did not follow the admitted user syscall")
    systems.update(elr_el1=interrupted["PC"],spsr_el1=interrupted["PSTATE"])
    predicted=dict(interrupted,PC=VECTOR+0x80,SP=EX_TOP,PSTATE=0x3c5,mode="EL1h")
    for name in REGISTERS+("SP","PSTATE","mode","PC"):
        _require(following[name]==predicted[name],f"wrong hardware IRQ entry {name}")
    entry=dict(kind="irq",before=interrupted,elr=interrupted["PC"],irq_id=30,
        inherited_esr=old_esr,vector=VECTOR+0x80,
        tls=(systems["tpidr_el0"],systems["tpidrro_el0"]))
    observations["entries"].append(entry);observations["irq"].append(entry)
    banks["sp_el0"]=interrupted["SP"];banks["sp_el1"]=EX_TOP


def _step(ins,current,following,memory,systems,banks,observations,expected):
    mode=current["mode"]
    memory.mode=mode
    banks["sp_el1" if mode=="EL1h" else "sp_el0"]=current["SP"]
    if ins.op=="msr_daifclr":
        _irq_transition(ins,current,following,memory,systems,banks,observations)
        return
    if ins.op=="svc":
        _require(mode=="EL0t" and ins.imm in (0x88,0x89),"unadmitted SVC origin/immediate")
        _exception(ins,current,following,systems,banks,observations,kind="svc",
                   esr=0x56000000|ins.imm,elr=ins.pc+4)
        return
    if ins.op=="eret":
        _require(mode=="EL1h" and all(k in systems for k in ("elr_el1","spsr_el1"))
                 and "sp_el0" in banks,"ERET lacks fresh saved authority")
        pstate,target=systems["spsr_el1"],systems["elr_el1"]
        low=pstate&0x0fffffff
        _require(low in (0,0x3c4,0x344),"ERET does not name admitted EL0t or EL1t")
        target_mode="EL0t" if low==0 else "EL1t"
        if low==0x344:
            _require(memory.device.deactivations==1 and memory.device.eoi_barrier
                     and not memory.device.active and memory.device.ctl==0,
                     "IRQ return preceded completed source disable/deactivation")
        _require(memory.permitted(target,"execute",target_mode),"ERET target lacks execute permission")
        predicted=dict(current,PC=target,SP=banks["sp_el0"],PSTATE=pstate,mode=target_mode)
        for name in REGISTERS+("SP","PSTATE","mode","PC"):
            _require(following[name]==predicted[name],f"actual ERET {name} differs from restored authority")
        observations["eret"].append(dict(pc=ins.pc,target=target,spsr=pstate,sp=banks["sp_el0"],
                                         before=_snapshot(current),after=_snapshot(following)))
        systems.pop("elr_el1");systems.pop("spsr_el1")
        banks["sp_el0"]=following["SP"]
        return
    if ins.op in ("ldr","str") and ins.width==32:
        _require(mode=="EL1h","GIC word access did not originate in the masked adapter")
        address=_read(current,ins.rn,True)+ins.imm
        _require(GICD<=address<GICD+4096 or GICC<=address<GICC+4096,
                 "word device instruction addressed normal RAM")
        predicted=dict(current,PC=ins.pc+4)
        if ins.op=="ldr":_put(predicted,ins.rd,memory.read(address,4,ins))
        else:memory.write(address,4,_read(current,ins.rd)&0xffffffff,ins)
        for name in REGISTERS+("SP","PSTATE","mode","PC"):
            _require(following[name]==predicted[name],f"actual {name} differs from device {ins.op}")
        return
    if ins.op in ("msr_cntp_cval_el0","msr_cntp_ctl_el0"):
        _require(mode in ("EL1h","EL1t") and current["PSTATE"]&0x80,
                 "timer control changed outside masked kernel execution")
        name,value=ins.op[4:],_read(current,ins.rn)
        memory.device.system_write(name,value,ins)
        systems[name]=memory.device.ctl if name=="cntp_ctl_el0" else value
        observations["system_writes"].append(dict(pc=ins.pc,name=name,value=value))
        for key in REGISTERS+("SP","PSTATE","mode"):
            _require(following[key]==current[key],f"timer write changed {key}")
        _require(following["PC"]==ins.pc+4,"timer write has incorrect successor")
        return
    if mode=="EL0t":
        _require(not ins.op.startswith(("mrs_","msr_")) or ins.op in
                 ("mrs_tpidr_el0","mrs_tpidrro_el0","msr_tpidr_el0","msr_nzcv"),
                 "unadmitted user system-register operation")
        _require(ins.op not in ("hlt","tlbi_vmalle1","ic_iallu"),"unadmitted privileged EL0 instruction")
    memory.device.barrier(ins)
    _ordinary_step(ins,current,following,memory,systems,banks,observations)


def _entry_bytes(entry):
    before=entry["before"]
    values=[before[name] for name in REGISTERS]
    values += [before["SP"],entry["elr"],before["PSTATE"],entry["irq_id"] if entry["kind"]=="irq" else entry["esr"],*entry["tls"]]
    return b"".join(v.to_bytes(8,"little") for v in values)


def _inspect_trace(records,expected,verdict,elf):
    _require(bool(records),"empty CPU trace")
    labels=verdict["labels"]
    kernel_sp=KERNEL_FLOOR+expected.stack_extent
    code={i.pc:i for i in decode_bytes(elf[4096:20480],TEXT)+decode_bytes(elf[40960:45056],USER)}
    memory=_Memory(elf,kernel_sp)
    systems,banks={"sctlr_el1":0x00c50838},{"sp_el1":records[0]["SP"]}
    observations=dict(svc=[],eret=[],entries=[],irq=[],faults=[],system_writes=[])
    raw_snapshots,kernel_resumed,user_resumed=[],[],[]
    user_pending,kernel_consumed,user_consumed=None,None,None
    protect_user=False
    _require(records and records[0]["PC"]==TEXT and records[0]["mode"]=="EL1h","wrong cold entry")
    _require(len(records)>55 and [r["PC"] for r in records[:55]]==[_pc(i) for i in range(55)],
             "bootstrap differs from the admitted register-only/MMU sequence")
    for cursor,record in enumerate(records):
        mode,at=record["mode"],record["PC"]
        _require(at in code and mode in ("EL0t","EL1t","EL1h"),"unadmitted executed PC/context")
        if cursor>=50:
            _require(memory.permitted(at,"execute",mode),"executed PC violates stage-1 permissions")
        if mode=="EL0t":
            _require(record["PSTATE"]&0x0fffffff==0 and USER_LOW<=record["SP"]<=USER_TOP
                     and record["SP"]%16==0,"EL0 left its stack/PSTATE contract")
        elif mode=="EL1t":
            _require(record["PSTATE"]&0x0fffffff in (0x3c4,0x344) and KERNEL_FLOOR<=record["SP"]<=kernel_sp
                     and record["SP"]%16==0 and record["X28"]==KERNEL_FLOOR,"kernel violated its stack/floor contract")
        elif cursor>=19:
            _require(record["PSTATE"]&0x0fffffff==0x3c5 and RAW<=record["SP"]<=EX_TOP
                     and record["SP"]%16==0,"EL1h left its resident stack/PSTATE contract")
        if at==labels["user_entry"]:
            _require(record["SP"]==USER_TOP and record["PSTATE"]==0 and mode=="EL0t",
                     "initial user launch state differs")
            _require(all(record[f"X{i:02}"]==(labels["user_done"] if i==30 else 0) for i in range(31)),
                     "initial EL0 launch exposes inherited kernel GPR state")
            _require((systems.get("tpidr_el0"),systems.get("tpidrro_el0"))==
                     (expected.seed^0x1111111111111111,expected.seed^0x2222222222222222),
                     "initial EL0 TLS was not initialized")
        if at in (labels["user_raw_saved"],labels["kernel_raw_saved"]):
            _require(observations["entries"],"raw save has no actual exception origin")
            entry=observations["entries"][-1]
            raw=memory.slice(RAW,296)
            _require(raw==_entry_bytes(entry),"raw save differs from full interrupted state")
            raw_snapshots.append(dict(pc=at,origin=entry["before"]["mode"],data=raw.hex(),
                                      user_record=memory.slice(DATA,512).hex(),kernel_record=memory.slice(DATA+512,512).hex()))
        if at==labels["kernel_enter"]:
            user_pending=memory.slice(DATA,512)
            _require(memory.word(DATA+304)==1,"kernel entry preceded actual user publication")
            protect_user=True
        if at==labels["user_probe"]:
            protect_user=False
        if protect_user:
            _require(memory.slice(DATA,512)==user_pending,"kernel continuation changed pending user record")
        if at in (labels["kernel_consume"],labels["user_consume"]):
            base=DATA+(512 if at==labels["kernel_consume"] else 0)
            _require((memory.word(base+304),memory.word(base+296),memory.word(base+320),memory.word(base+312))==
                     (1,expected.generation,expected.generation,0),"consume lacks Pending/generation/token authority")
        if at in (labels["kernel_restore"],labels["user_restore"]):
            base=DATA+(512 if at==labels["kernel_restore"] else 0)
            _require((memory.word(base+304),memory.word(base+320),memory.word(base+312))==(2,0,1),
                     "restore began before actual token/phase/count consumption")
            if base==DATA: user_consumed=memory.slice(base,512)
            else: kernel_consumed=memory.slice(base,512)
        if at in (labels["kernel_resume_first"],labels["user_resume_first"]):
            wanted_mode="EL1t" if at==labels["kernel_resume_first"] else "EL0t"
            origins=[e["before"] for e in observations["entries"] if e["kind"]==("irq" if wanted_mode=="EL1t" else "svc") and e["before"]["mode"]==wanted_mode]
            _require(origins,"resume has no matching actual exception origin")
            saved=origins[0]
            _require(all(record[k]==saved[k] for k in REGISTERS+("SP","PSTATE","mode")),
                     "resume did not restore every GPR/SP/PSTATE component")
            (kernel_resumed if wanted_mode=="EL1t" else user_resumed).append(_snapshot(record))
        if cursor+1<len(records):
            _step(code[at],record,records[cursor+1],memory,systems,banks,observations,expected)

    controls={name:records[55][f"X{reg:02}"] for name,reg in
              (("sctlr",19),("mair",20),("tcr",21),("ttbr0",22),("ttbr1",23))}
    _require(controls==CONTROLS,"actual MMU control readbacks differ")
    k_resume=int(not expected.probe.startswith("kernel_"))
    u_resume=int(expected.probe=="none")
    _require(len(kernel_resumed)==k_resume and len(user_resumed)==u_resume,"wrong actual resume counts")
    _require(len(observations["eret"])==2+k_resume+u_resume,"wrong actual ERET count")
    _require(len(observations["svc"])==1+u_resume and len(observations["irq"])==1
             and not observations["faults"],"wrong actual synchronous/IRQ entry counts")
    device=memory.device
    _require(device.entries==device.acknowledgements==device.deactivations==1
             and device.disabled and device.ctl==0 and not device.active and device.eoi_barrier,
             "timer IRQ was not retired exactly once")
    entries=memory.word(DATA+512+328)
    _require(entries==1 and memory.word(DATA+328)==0,"fresh kernel entry was not unique")
    phases=[memory.word(DATA+off+304) for off in (0,512)]
    tokens=[memory.word(DATA+off+320) for off in (0,512)]
    counts=[memory.word(DATA+off+312) for off in (0,512)]
    wanted_phases=(2 if u_resume else 1,2 if k_resume else 1)
    wanted_tokens=(0 if u_resume else expected.generation+int(expected.probe=="user_stale"),
                   0 if k_resume else expected.generation+int(expected.probe=="kernel_stale"))
    _require(tuple(phases)==wanted_phases and tuple(tokens)==wanted_tokens and counts==[u_resume,k_resume],
             "wrong final user/kernel record state")
    phase_stores={name:[e["value"] for e in memory.events if e["kind"]=="store" and e["address"]==base+304]
                  for name,base in (("user",DATA),("kernel",DATA+512))}
    for name,resumes in (("user",u_resume),("kernel",k_resume)):
        _require(phase_stores[name]==([1,2] if resumes else [1]),
                 "record publication/consumption was not unique")
    user_canary=[memory.word(USER_TOP-64+8*i) for i in range(6)]
    kernel_canary=[memory.word(kernel_sp-64+8*i) for i in range(6)]
    _require(user_canary==[expected.seed^0xa5a5a5a5a5a5a5a5]*6,"user locals changed")
    _require(kernel_canary==[expected.seed^0x3333333333333333^0xa5a5a5a5a5a5a5a5]*6,
             "kernel locals changed")
    for mode,seed,sp,nzcv in (("EL0t",expected.seed,USER_TOP,expected.nzcv),
                             ("EL1t",expected.seed^0x3333333333333333,kernel_sp,expected.nzcv^15)):
        origins=[e["before"] for e in observations["entries"]
                 if e["kind"]==("irq" if mode=="EL1t" else "svc") and e["before"]["mode"]==mode]
        _require(origins,"missing admitted origin")
        first=origins[0]
        for i in range(31):
            wanted=sp-16 if i==29 else KERNEL_FLOOR if i==28 and mode=="EL1t" else _pattern(seed,i)
            _require(first[f"X{i:02}"]==wanted,f"{mode} interrupted register x{i} is incorrect")
        _require(first["SP"]==sp-64 and first["PSTATE"]==((nzcv<<28)|(0x344 if mode=="EL1t" else 0)),
                 "interrupted SP/NZCV/mode differs")
    by_pc={r["PC"]:r for r in records}
    for name,resumes,seed,canaries in (("kernel",k_resume,expected.seed^0x3333333333333333,kernel_canary),
                                      ("user",u_resume,expected.seed,user_canary)):
        if resumes:
            readback=by_pc[labels[name+"_resume_body"]+8]
            _require((readback["X09"],readback["X10"])==(seed^0x1111111111111111,seed^0x2222222222222222),
                     "restored TLS readback failed")
            local=by_pc[labels[name+"_resume_body"]+20]
            _require([local[f"X{i:02}"] for i in range(11,17)]==canaries,"restored locals readback failed")
    exit_code=int(expected.probe!="none")
    status=("return","rejected")[exit_code]
    report=labels[("report_return","report_reject")[exit_code]]+12
    _require([r["PC"] for r in records[-8:]]==[report+4*i for i in range(8)],"wrong terminal report path")
    write,leave=records[-5],records[-1]
    _require(write["X00"]==4 and write["X01"]==RO+32*exit_code and leave["X00"]==0x18
             and leave["X01"]==RO+192+16*exit_code,"invalid initialized semihost arguments")
    _require(leave["SP"]==EX_TOP and leave["mode"]=="EL1h","terminal report left exception stack")
    return dict(status=status,exit_code=exit_code,kernel_resumes=k_resume,user_resumes=u_resume,
        user_phase=phases[0],kernel_phase=phases[1],user_token_generation=tokens[0],kernel_token_generation=tokens[1],
        user_record=memory.slice(DATA,512).hex(),kernel_record=memory.slice(DATA+512,512).hex(),
        kernel_entries=entries,user_canary=user_canary,kernel_canary=kernel_canary,initial_kernel_sp=kernel_sp,
        irq_entries=device.entries,irq_acknowledgements=device.acknowledgements,irq_deactivations=device.deactivations,
        irq_id=30,timer_control=device.ctl,
        trace=dict(record_count=len(records),path_verified=True,context_verified=True,memory_verified=True,
            permissions_verified=True,irq_verified=True,controls=controls,pcs=[r["PC"] for r in records],
            memory_events=memory.events,device_events=device.events,
            svc=[_snapshot(r) for r in observations["svc"]],eret=observations["eret"],
            irq=[{**e,"before":_snapshot(e["before"])} for e in observations["irq"]],
            kernel_resumed=kernel_resumed,user_resumed=user_resumed,raw_records=raw_snapshots,
            phase_stores=phase_stores,system_writes=observations["system_writes"],
            semihost_write0=_snapshot(write),semihost_exit=_snapshot(leave),
            user_record_sha256=_sha(memory.slice(DATA,512)),kernel_record_sha256=_sha(memory.slice(DATA+512,512))))


def execute(elf,manifest,*,expected_interface,qemu,output_dir,timeout=10):
    expected=_require_expected(expected_interface)
    elf,manifest=bytes(elf),copy.deepcopy(manifest)
    verdict=verify_for_interface(elf,manifest,expected)
    _require(verdict.get("accepted") is True,"timer-IRQ admission rejected: "+"; ".join(verdict.get("reasons",[])))
    _require(type(timeout) in (int,float) and 0<timeout<=60,"timeout must be in (0,60]")
    executable=Path(qemu).expanduser().resolve(strict=True)
    _require(executable.is_file() and os.access(executable,os.X_OK),"QEMU must be executable")
    directory=Path(output_dir).expanduser().resolve()
    _require(not any(c in str(directory) for c in (",","\n","\r","\x00")),"unsafe QEMU output path")
    _require(not directory.exists() or directory.is_dir() and not any(directory.iterdir()),"output directory must be new or empty")
    directory.mkdir(parents=True,exist_ok=True)
    image,trace_path=directory/"boot.elf",directory/"cpu.trace"
    image.write_bytes(elf)
    manifest_bytes=_json_bytes(manifest)
    (directory/"boot.manifest.json").write_bytes(manifest_bytes)
    (directory/"admission.json").write_bytes(_json_bytes(verdict))
    runtime=dict(path=str(executable),sha256=_sha(executable.read_bytes()))
    command=_command(executable,image,trace=trace_path)
    evidence=dict(format="veyra-r9-irq-execution-1",passed=False,command=command,runtime=runtime,
        image_sha256=_sha(elf),manifest_sha256=_sha(manifest_bytes),expected_interface=asdict(expected),output_dir=str(directory))
    try:
        version=_run([str(executable),"--version"],directory,"version",timeout)
        _require(version.returncode==0 and version.stdout.splitlines()
                 and VERSION_RE.fullmatch(version.stdout.splitlines()[0]) is not None,"runtime is not pinned QEMU9.2.0")
        runtime["version"]=version.stdout.strip()
        evidence["dtb"]=_dtb_check(executable,image,directory,timeout)
        process=_run(command,directory,"boot",timeout)
        evidence.update(exit_code=process.returncode,stdout=process.stdout,stderr=process.stderr)
        wanted=int(expected.probe!="none")
        _require(process.returncode==wanted,"QEMU did not take the expected timer-IRQ outcome")
        _require(process.stdout+process.stderr==MESSAGES[wanted],"wrong or duplicate terminal output")
        _require(trace_path.is_file() and 0<trace_path.stat().st_size<=TRACE_LIMIT,"missing/oversized trace")
        trace_bytes=trace_path.read_bytes()
        observed=_inspect_trace(_parse_trace(trace_bytes.decode("utf-8")),expected,verdict,elf)
        observed["trace"].update(path=str(trace_path),sha256=_sha(trace_bytes))
        evidence.update(passed=True,**observed)
    except Exception as exc:
        evidence.update(passed=False,error=f"{type(exc).__name__}: {exc}")
        (directory/"execution.json").write_bytes(_json_bytes(evidence))
        raise
    (directory/"execution.json").write_bytes(_json_bytes(evidence))
    return evidence
