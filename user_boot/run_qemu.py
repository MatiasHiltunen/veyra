"""Observe the admitted R8 dual-context image on pinned single-CPU QEMU.

Ordinary instruction effects reuse the independent R7 observer. R8 adds actual
EL0/EL1 exception transitions, descriptor-derived permissions, separate record
lifetimes and both full-context restorations. Labels select observation points;
only completed decoded instructions change the initialized-byte shadow.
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
from mmu_boot.run_qemu import REGISTERS, U64, _read

from .admission import _require_expected, verify_for_interface
from .checker import decode_bytes

TEXT, RO, DATA, TABLES, USER = 0x40200000, 0x40204000, 0x40205000, 0x40206000, 0x40209000
VECTOR = TEXT + 12288
EX_TOP, EX_FLOOR = 0x40304000, 0x40300200
KERNEL_TOP, KERNEL_FLOOR = 0x40308000, 0x40304200
USER_LOW, USER_TOP = 0x40308000, 0x40309000
RAW = EX_TOP-512
CONTROLS = dict(sctlr=0x30d80819,mair=0x44,tcr=0x80a03020,ttbr0=TABLES,ttbr1=0)
MESSAGES = tuple(f"VEYRA-R8 {name}\n" for name in ("RETURN","REJECT","FAULT","UNEXPECTED"))
FAULTS = dict(user_kernel_read=(0x9200000f,DATA,USER+192*4),
              user_text_write=(0x9200004f,USER,USER+192*4),
              user_stack_exec=(0x8200000f,USER_LOW,USER_LOW))


def _pc(index):
    return TEXT+4*index


def _pattern(seed,index):
    return seed ^ (((index+1)*0x0101010101010101)&U64)


class _Memory:
    def __init__(self,elf,kernel_sp):
        self.bytes,self.events,self.kernel_sp,self.mode={},[],kernel_sp,"EL1h"
        for offset,base,size in ((4096,TEXT,16384),(20480,RO,4096),(24576,DATA,4096),
                                (28672,TABLES,12288),(40960,USER,4096)):
            self.bytes.update((base+i,b) for i,b in enumerate(elf[offset:offset+size]))
        self.initial_records=self.slice(DATA,1024)

    def permitted(self,address,kind,mode):
        if not 0 <= address <= U64 or address >> 21 != TEXT >> 21:
            return False
        at=TABLES+8192+8*((address>>12)&511)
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
        value=int.from_bytes(self.slice(address,width),"little")
        self.events.append(dict(pc=ins.pc,op=ins.op,kind="load",address=address,width=width,
                                value=value,region=region,mode=self.mode,completed=True))
        return value

    def write(self,address,width,value,ins):
        region=self._region(address,width,"write")
        value &= (1 << (8*width))-1
        self.bytes.update((address+i,b) for i,b in enumerate(value.to_bytes(width,"little")))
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


def _step(ins,current,following,memory,systems,banks,observations,expected):
    mode=current["mode"]
    memory.mode=mode
    banks["sp_el1" if mode=="EL1h" else "sp_el0"]=current["SP"]
    if expected.probe in FAULTS and current["PC"]==USER+192*4:
        _require(mode=="EL0t","permission probe did not originate in EL0")
        esr,far,elr=FAULTS[expected.probe]
        if expected.probe=="user_kernel_read":
            _require(ins.op=="ldr" and _read(current,ins.rn,True)+ins.imm==DATA,
                     "kernel-read probe operands differ")
            operation="read"
        elif expected.probe=="user_text_write":
            _require(ins.op=="str" and _read(current,ins.rn,True)+ins.imm==USER,
                     "text-write probe operands differ")
            operation="write"
        else:
            _require(ins.op=="b" and ins.target==USER_LOW,"NX probe target differs")
            operation="execute"
        _require(not memory.permitted(far,operation,mode),"fault probe names a permitted access")
        memory.events.append(dict(pc=ins.pc,op=ins.op,kind=operation,address=far,width=4 if operation=="execute" else 8,
                                  region="denied",mode=mode,completed=False))
        _exception(ins,current,following,systems,banks,observations,kind="fault",esr=esr,elr=elr,far=far)
        return
    if ins.op=="svc":
        _require((mode=="EL0t" and ins.imm in (0x88,0x89)) or (mode=="EL1t" and ins.imm==0x77),
                 "unadmitted SVC origin/immediate")
        _exception(ins,current,following,systems,banks,observations,kind="svc",
                   esr=0x56000000|ins.imm,elr=ins.pc+4)
        return
    if ins.op=="eret":
        _require(mode=="EL1h" and all(k in systems for k in ("elr_el1","spsr_el1"))
                 and "sp_el0" in banks,"ERET lacks fresh saved authority")
        pstate,target=systems["spsr_el1"],systems["elr_el1"]
        low=pstate&0x0fffffff
        _require(low in (0,0x3c4),"ERET does not name admitted EL0t or masked EL1t")
        target_mode="EL0t" if low==0 else "EL1t"
        _require(memory.permitted(target,"execute",target_mode),"ERET target lacks execute permission")
        predicted=dict(current,PC=target,SP=banks["sp_el0"],PSTATE=pstate,mode=target_mode)
        for name in REGISTERS+("SP","PSTATE","mode","PC"):
            _require(following[name]==predicted[name],f"actual ERET {name} differs from restored authority")
        observations["eret"].append(dict(pc=ins.pc,target=target,spsr=pstate,sp=banks["sp_el0"],
                                         before=_snapshot(current),after=_snapshot(following)))
        systems.pop("elr_el1");systems.pop("spsr_el1");systems.pop("esr_el1",None)
        banks["sp_el0"]=following["SP"]
        return
    if mode=="EL0t":
        _require(not ins.op.startswith(("mrs_","msr_")) or ins.op in
                 ("mrs_tpidr_el0","mrs_tpidrro_el0","msr_tpidr_el0","msr_nzcv"),
                 "unadmitted user system-register operation")
        _require(ins.op not in ("hlt","tlbi_vmalle1","ic_iallu"),"unadmitted privileged EL0 instruction")
    _ordinary_step(ins,current,following,memory,systems,banks,observations)


def _entry_bytes(entry):
    before=entry["before"]
    values=[before[name] for name in REGISTERS]
    values += [before["SP"],entry["elr"],before["PSTATE"],entry["esr"],*entry["tls"]]
    return b"".join(v.to_bytes(8,"little") for v in values)


def _inspect_trace(records,expected,verdict,elf):
    _require(bool(records),"empty CPU trace")
    labels=verdict["labels"]
    kernel_sp=KERNEL_FLOOR+expected.stack_extent
    code={i.pc:i for i in decode_bytes(elf[4096:20480],TEXT)+decode_bytes(elf[40960:45056],USER)}
    memory=_Memory(elf,kernel_sp)
    systems,banks={"sctlr_el1":0x00c50838},{"sp_el1":records[0]["SP"]}
    observations=dict(svc=[],eret=[],entries=[],faults=[],system_writes=[])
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
            _require(record["PSTATE"]&0x0fffffff==0x3c4 and KERNEL_FLOOR<=record["SP"]<=kernel_sp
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
            origins=[e["before"] for e in observations["entries"] if e["kind"]=="svc" and e["before"]["mode"]==wanted_mode]
            _require(origins,"resume has no matching actual SVC origin")
            saved=origins[0]
            _require(all(record[k]==saved[k] for k in REGISTERS+("SP","PSTATE","mode")),
                     "resume did not restore every GPR/SP/PSTATE component")
            (kernel_resumed if wanted_mode=="EL1t" else user_resumed).append(_snapshot(record))
        if cursor+1<len(records):
            _step(code[at],record,records[cursor+1],memory,systems,banks,observations,expected)

    controls={name:records[55][f"X{reg:02}"] for name,reg in
              (("sctlr",19),("mair",20),("tcr",21),("ttbr0",22),("ttbr1",23))}
    _require(controls==CONTROLS,"actual MMU control readbacks differ")
    fault=expected.probe in FAULTS
    k_resume=int(not fault and expected.probe not in
                 ("kernel_stale","kernel_bad_sp","kernel_bad_pc","kernel_bad_pstate","kernel_bad_floor"))
    u_resume=int(expected.probe in ("none","user_duplicate"))
    _require(len(kernel_resumed)==k_resume and len(user_resumed)==u_resume,"wrong actual resume counts")
    _require(len(observations["eret"])==1+int(not fault)+k_resume+u_resume,"wrong actual ERET count")
    expected_svc=0 if fault else 2+int(expected.probe in ("none","kernel_duplicate","user_duplicate"))
    _require(len(observations["svc"])==expected_svc and len(observations["faults"])==int(fault),
             "wrong actual SVC/fault counts")
    entries=memory.word(DATA+512+328)
    _require(entries==int(not fault) and memory.word(DATA+328)==0,"fresh kernel entry was not unique")
    phases=[memory.word(DATA+off+304) for off in (0,512)]
    tokens=[memory.word(DATA+off+320) for off in (0,512)]
    counts=[memory.word(DATA+off+312) for off in (0,512)]
    wanted_phases=(0,0) if fault else (2 if u_resume else 1,2 if k_resume else 1)
    wanted_tokens=(expected.generation,expected.generation) if fault else (
        0 if u_resume else expected.generation+int(expected.probe=="user_stale"),
        0 if k_resume else expected.generation+int(expected.probe=="kernel_stale"))
    _require(tuple(phases)==wanted_phases and tuple(tokens)==wanted_tokens and counts==[u_resume,k_resume],
             "wrong final user/kernel record state")
    phase_stores={name:[e["value"] for e in memory.events if e["kind"]=="store" and e["address"]==base+304]
                  for name,base in (("user",DATA),("kernel",DATA+512))}
    for name,resumes in (("user",u_resume),("kernel",k_resume)):
        _require(phase_stores[name]==([] if fault else [1,2] if resumes else [1]),
                 "record publication/consumption was not unique")
    if expected.probe=="kernel_duplicate":
        _require(kernel_consumed==memory.slice(DATA+512,512)==bytes.fromhex(raw_snapshots[-1]["kernel_record"]),
                 "duplicate kernel entry overwrote consumed record")
    if expected.probe=="user_duplicate":
        _require(user_consumed==memory.slice(DATA,512)==bytes.fromhex(raw_snapshots[-1]["user_record"]),
                 "duplicate user entry overwrote consumed record")
    if fault:
        _require(memory.slice(DATA,1024)==memory.initial_records,"permission failure changed owned records")
    user_canary=[memory.word(USER_TOP-64+8*i) for i in range(6)]
    kernel_canary=[memory.word(kernel_sp-64+8*i) for i in range(6)] if entries else []
    _require(user_canary==[expected.seed^0xa5a5a5a5a5a5a5a5]*6,"user locals changed")
    _require(not entries or kernel_canary==[expected.seed^0x3333333333333333^0xa5a5a5a5a5a5a5a5]*6,
             "kernel locals changed")
    for mode,seed,sp,nzcv in (("EL0t",expected.seed,USER_TOP,expected.nzcv),
                             ("EL1t",expected.seed^0x3333333333333333,kernel_sp,expected.nzcv^15)):
        origins=[e["before"] for e in observations["entries"] if e["kind"]=="svc" and e["before"]["mode"]==mode]
        if not origins:continue
        first=origins[0]
        for i in range(31):
            wanted=sp-16 if i==29 else KERNEL_FLOOR if i==28 and mode=="EL1t" else _pattern(seed,i)
            _require(first[f"X{i:02}"]==wanted,f"{mode} pre-SVC register x{i} is incorrect")
        _require(first["SP"]==sp-64 and first["PSTATE"]==(nzcv<<28)|(0x3c4 if mode=="EL1t" else 0),
                 "pre-SVC SP/NZCV/mode differs")
    by_pc={r["PC"]:r for r in records}
    for name,resumes,seed,canaries in (("kernel",k_resume,expected.seed^0x3333333333333333,kernel_canary),
                                      ("user",u_resume,expected.seed,user_canary)):
        if resumes and expected.probe!=name+"_duplicate":
            readback=by_pc[labels[name+"_resume_body"]+8]
            _require((readback["X09"],readback["X10"])==(seed^0x1111111111111111,seed^0x2222222222222222),
                     "restored TLS readback failed")
            local=by_pc[labels[name+"_resume_body"]+20]
            _require([local[f"X{i:02}"] for i in range(11,17)]==canaries,"restored locals readback failed")
    exit_code=2 if fault else 0 if expected.probe=="none" else 1
    status=("return","rejected","fault")[exit_code]
    report=labels[("report_return","report_reject","report_fault")[exit_code]]+12
    _require([r["PC"] for r in records[-8:]]==[report+4*i for i in range(8)],"wrong terminal report path")
    write,leave=records[-5],records[-1]
    _require(write["X00"]==4 and write["X01"]==RO+32*exit_code and leave["X00"]==0x18
             and leave["X01"]==RO+192+16*exit_code,"invalid initialized semihost arguments")
    _require(leave["SP"]==EX_TOP and leave["mode"]=="EL1h","terminal report left exception stack")
    return dict(status=status,exit_code=exit_code,kernel_resumes=k_resume,user_resumes=u_resume,
        user_phase=phases[0],kernel_phase=phases[1],user_token_generation=tokens[0],kernel_token_generation=tokens[1],
        user_record=memory.slice(DATA,512).hex(),kernel_record=memory.slice(DATA+512,512).hex(),
        kernel_entries=entries,user_canary=user_canary,kernel_canary=kernel_canary,initial_kernel_sp=kernel_sp,
        trace=dict(record_count=len(records),path_verified=True,context_verified=True,memory_verified=True,
            permissions_verified=True,controls=controls,pcs=[r["PC"] for r in records],memory_events=memory.events,
            svc=[_snapshot(r) for r in observations["svc"]],eret=observations["eret"],
            kernel_resumed=kernel_resumed,user_resumed=user_resumed,raw_records=raw_snapshots,
            faults=[{**e,"before":_snapshot(e["before"])} for e in observations["faults"]],
            phase_stores=phase_stores,system_writes=observations["system_writes"],
            semihost_write0=_snapshot(write),semihost_exit=_snapshot(leave),
            user_record_sha256=_sha(memory.slice(DATA,512)),kernel_record_sha256=_sha(memory.slice(DATA+512,512))))


def execute(elf,manifest,*,expected_interface,qemu,output_dir,timeout=10):
    expected=_require_expected(expected_interface)
    elf,manifest=bytes(elf),copy.deepcopy(manifest)
    verdict=verify_for_interface(elf,manifest,expected)
    _require(verdict.get("accepted") is True,"user-context admission rejected: "+"; ".join(verdict.get("reasons",[])))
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
    evidence=dict(format="veyra-r8-user-execution-1",passed=False,command=command,runtime=runtime,
        image_sha256=_sha(elf),manifest_sha256=_sha(manifest_bytes),expected_interface=asdict(expected),output_dir=str(directory))
    try:
        version=_run([str(executable),"--version"],directory,"version",timeout)
        _require(version.returncode==0 and version.stdout.splitlines()
                 and VERSION_RE.fullmatch(version.stdout.splitlines()[0]) is not None,"runtime is not pinned QEMU9.2.0")
        runtime["version"]=version.stdout.strip()
        evidence["dtb"]=_dtb_check(executable,image,directory,timeout)
        process=_run(command,directory,"boot",timeout)
        evidence.update(exit_code=process.returncode,stdout=process.stdout,stderr=process.stderr)
        wanted=2 if expected.probe in FAULTS else int(expected.probe!="none")
        _require(process.returncode==wanted,"QEMU did not take the expected user-context outcome")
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
