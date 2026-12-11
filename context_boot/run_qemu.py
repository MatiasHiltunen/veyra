"""Observe an admitted R7 continuation on the pinned single-CPU QEMU profile.

Every executed ordinary instruction is checked against consecutive register
records. Only completed decoded stores change the initialized-byte shadow.
Verified labels select observations; they do not manufacture resource effects.
"""
from __future__ import annotations

import copy
from dataclasses import asdict
import os
from pathlib import Path

from boot.run_qemu import (
    BootExecutionError, TRACE_LIMIT, VERSION_RE, _command, _dtb_check,
    _json_bytes, _parse_trace, _require, _run, _sha, _snapshot,
)
from mmu_boot.run_qemu import REGISTERS, U64, _read, _put, _condition, _arithmetic

from .admission import _require_expected, verify_for_interface
from .checker import decode_bytes

TEXT, RO, DATA, TABLES = 0x40200000, 0x40202000, 0x40203000, 0x40204000
VECTOR = TEXT + 4096
EX_TOP, EX_FLOOR = 0x40304000, 0x40300200
TASK_TOP, TASK_FLOOR = 0x40308000, 0x40304200
RAW = EX_TOP - 512
CONTROLS = dict(sctlr=0x30d80819, mair=0x44, tcr=0x80a03020,
                ttbr0=TABLES, ttbr1=0)
MESSAGES = ("VEYRA-R7 RETURN\n", "VEYRA-R7 REJECT\n", "VEYRA-R7 UNEXPECTED\n")


def _pc(index):
    return TEXT + 4*index


def _pattern(seed, i):
    return seed ^ (((i+1)*0x0101010101010101) & U64)


class _Memory:
    def __init__(self, elf, task_sp):
        self.bytes, self.events, self.task_sp = {}, [], task_sp
        for offset, base, size in ((4096,TEXT,8192),(12288,RO,4096),
                                   (16384,DATA,4096),(20480,TABLES,12288)):
            self.bytes.update((base+i,b) for i,b in enumerate(elf[offset:offset+size]))

    def _region(self, address, width):
        _require(type(address) is int and address % 8 == 0
                 and 0 <= address <= U64-width+1, "invalid context memory address")
        for start,end,name in ((DATA,DATA+512,"record"),(RAW,EX_TOP,"raw"),
                               (TASK_FLOOR,self.task_sp,"task_stack")):
            if start <= address and address+width <= end:
                return name
        raise BootExecutionError(f"context memory access outside admitted storage at {address:#x}")

    def read(self, address, width, ins):
        region = self._region(address,width)
        _require(all(address+i in self.bytes for i in range(width)),
                 f"uninitialized native context load at {address:#x}")
        value = int.from_bytes(bytes(self.bytes[address+i] for i in range(width)),"little")
        self.events.append(dict(pc=ins.pc,op=ins.op,kind="load",address=address,
                                width=width,value=value,region=region,completed=True))
        return value

    def write(self, address, width, value, ins):
        region = self._region(address,width)
        value &= (1 << (8*width))-1
        raw = value.to_bytes(width,"little")
        self.bytes.update((address+i,b) for i,b in enumerate(raw))
        self.events.append(dict(pc=ins.pc,op=ins.op,kind="store",address=address,
                                width=width,value=value,region=region,completed=True))

    def slice(self,address,width):
        _require(all(address+i in self.bytes for i in range(width)),"observer reads uninitialized bytes")
        return bytes(self.bytes[address+i] for i in range(width))

    def word(self,address):
        return int.from_bytes(self.slice(address,8),"little")


def _raw_values(svc, expected):
    values = [svc[name] for name in REGISTERS]
    values += [svc["SP"],svc["PC"]+4,svc["PSTATE"],0x56000077,
               expected.seed ^ 0x1111111111111111,
               expected.seed ^ 0x2222222222222222]
    return b"".join(value.to_bytes(8,"little") for value in values)


def _step(ins, current, following, memory, systems, banks, observations):
    """Derive one observed transition from decoded operands, including SVC/ERET."""
    predicted = dict(current)
    next_pc = ins.pc+4
    old_bank = "sp_el1" if current["mode"] == "EL1h" else "sp_el0"
    banks[old_bank] = current["SP"]
    if ins.op in ("str","ldr","stur","ldur","stp","ldp"):
        _require(following["PC"] == next_pc,"context memory instruction did not complete normally")
    if ins.op == "movz":
        _put(predicted,ins.rd,ins.imm << ins.shift)
    elif ins.op == "movk":
        _put(predicted,ins.rd,(_read(current,ins.rd) & ~(65535 << ins.shift)) | ins.imm << ins.shift)
    elif ins.op == "mov_reg":
        _put(predicted,ins.rd,_read(current,ins.rm))
    elif ins.op in ("add_imm","sub_imm","add_reg","sub_reg","add_ext","sub_ext"):
        use_sp = ins.op.endswith(("_imm","_ext"))
        left = _read(current,ins.rn,use_sp)
        right = ins.imm if ins.op.endswith("_imm") else (_read(current,ins.rm) << ins.shift) & U64
        _put(predicted,ins.rd,_arithmetic(predicted,left,right,ins.op.startswith("sub"),ins.flags),
             use_sp and not ins.flags)
    elif ins.op in ("stp","ldp"):
        base = _read(current,ins.rn,True)
        address = base if ins.mode == "post" else base+ins.imm
        if ins.op == "stp":
            memory.write(address,8,_read(current,ins.rd),ins)
            memory.write(address+8,8,_read(current,ins.rt2),ins)
        else:
            _put(predicted,ins.rd,memory.read(address,8,ins))
            _put(predicted,ins.rt2,memory.read(address+8,8,ins))
        if ins.mode in ("pre","post"):
            _put(predicted,ins.rn,base+ins.imm,True)
    elif ins.op in ("str","ldr","stur","ldur"):
        address = _read(current,ins.rn,True)+ins.imm
        if ins.op in ("str","stur"):
            memory.write(address,8,_read(current,ins.rd),ins)
        else:
            _put(predicted,ins.rd,memory.read(address,8,ins))
    elif ins.op == "b_cond":
        if _condition(ins.cond,current["PSTATE"]):
            next_pc = ins.target
    elif ins.op == "b":
        next_pc = ins.target
    elif ins.op == "ret":
        next_pc = _read(current,ins.rn)
    elif ins.op == "msr_daifset":
        predicted["PSTATE"] |= ins.imm << 6
    elif ins.op == "msr_spsel":
        _require(ins.imm in (0,1),"invalid SPSel immediate")
        new_bank = "sp_el1" if ins.imm else "sp_el0"
        _require(new_bank in banks,"SPSel selected an unestablished stack")
        predicted["SP"] = banks[new_bank]
        predicted["PSTATE"] = (current["PSTATE"] & ~1) | ins.imm
        predicted["mode"] = "EL1h" if ins.imm else "EL1t"
    elif ins.op.startswith("mrs_"):
        name = ins.op[4:]
        if name == "currentel":
            value = 4
        elif name == "nzcv":
            value = current["PSTATE"] & 0xf0000000
        elif name == "sp_el0":
            _require(current["mode"] == "EL1h" and name in banks,"illegal SP_EL0 read")
            value = banks[name]
        else:
            _require(name in systems,f"unestablished system-register read {name}")
            value = systems[name]
        _put(predicted,ins.rd,value)
    elif ins.op.startswith("msr_"):
        name, value = ins.op[4:], _read(current,ins.rn)
        if name == "nzcv":
            predicted["PSTATE"] = (current["PSTATE"] & 0x0fffffff) | (value & 0xf0000000)
        elif name == "sp_el0":
            _require(current["mode"] == "EL1h","illegal SP_EL0 write from EL1t")
            banks[name] = value
        else:
            systems[name] = value
        observations["system_writes"].append(dict(pc=ins.pc,name=name,value=value))
    elif ins.op == "svc":
        _require(current["mode"] == "EL1t" and ins.imm == 0x77,"unexpected SVC origin/immediate")
        _require(systems.get("vbar_el1") == VECTOR,"SVC has an invalid installed vector base")
        systems.update(elr_el1=ins.pc+4,spsr_el1=current["PSTATE"],esr_el1=0x56000077)
        predicted.update(SP=banks["sp_el1"],PSTATE=0x3c5,mode="EL1h")
        next_pc = VECTOR
        observations["svc"].append(dict(current))
    elif ins.op == "eret":
        _require(current["mode"] == "EL1h" and "elr_el1" in systems
                 and "spsr_el1" in systems and "sp_el0" in banks,"ERET lacks fresh saved authority")
        pstate, next_pc = systems["spsr_el1"], systems["elr_el1"]
        _require(pstate & 0x0fffffff == 0x3c4,"ERET does not name admitted masked AArch64 EL1t")
        predicted.update(SP=banks["sp_el0"],PSTATE=pstate,mode="EL1t")
        observations["eret"].append(dict(pc=ins.pc,target=next_pc,spsr=pstate,sp=banks["sp_el0"],
                                         before=_snapshot(current),after=_snapshot(following)))
        # These registers are not reusable continuation authority after ERET.
        systems.pop("elr_el1"); systems.pop("spsr_el1"); systems.pop("esr_el1",None)
    elif ins.op == "hlt":
        _require(ins.imm == 0xf000 and current["X00"] == 4,"unexpected nonterminal semihost operation")
        # SYS_WRITE0 is a named test primitive. Its scalar return is not used.
        predicted["X00"] = following["X00"]
    elif ins.op not in ("nop","isb","dsb_sy","tlbi_vmalle1","ic_iallu"):
        raise BootExecutionError(f"unexpected executed instruction {ins.op} at {ins.pc:#x}")
    _require(following["PC"] == next_pc,f"wrong observed successor of {ins.op} at {ins.pc:#x}")
    for name in REGISTERS + ("SP","PSTATE","mode"):
        _require(following[name] == predicted[name],f"actual {name} differs from {ins.op} effect at {ins.pc:#x}")
    new_bank = "sp_el1" if following["mode"] == "EL1h" else "sp_el0"
    banks[new_bank] = following["SP"]


def _inspect_trace(records, expected, verdict, elf):
    task_sp = TASK_FLOOR + expected.stack_extent
    labels = verdict["labels"]
    code = {ins.pc:ins for ins in decode_bytes(elf[4096:12288],TEXT)}
    memory = _Memory(elf,task_sp)
    systems, banks = {"sctlr_el1":0x00c50838}, {"sp_el1":records[0]["SP"]}
    observations = dict(svc=[],eret=[],system_writes=[])
    raw_snapshots, resume_snapshots, task_records = [], [], []
    _require(records[0]["PC"] == TEXT and records[0]["mode"] == "EL1h","wrong cold entry")
    _require(len(records) > 69 and [r["PC"] for r in records[:69]] == [_pc(i) for i in range(69)],
             "bootstrap did not execute the exact admitted launch path")
    for cursor,record in enumerate(records):
        _require(record["PC"] in code and record["mode"] in ("EL1h","EL1t"),"unadmitted PC/context")
        _require(record["PSTATE"] & 0x3c0 == 0x3c0,"exceptions became unmasked")
        if record["mode"] == "EL1t":
            _require(TASK_FLOOR <= record["SP"] <= task_sp and record["SP"] % 16 == 0
                     and record["X28"] == TASK_FLOOR,"task violated stack/floor contract")
        elif cursor >= 19:
            _require(RAW <= record["SP"] <= EX_TOP and record["SP"] % 16 == 0,
                     "adapter left its reserved exception stack")
        if record["PC"] == labels["raw_saved"]:
            _require(observations["svc"],"raw record has no observed interrupted context")
            raw = memory.slice(RAW,296)
            _require(raw == _raw_values(observations["svc"][-1],expected),"raw save differs from interrupted state")
            raw_snapshots.append(dict(pc=record["PC"],data=raw.hex(),task_record=memory.slice(DATA,512).hex()))
        if record["PC"] == labels["consume"]:
            _require((memory.word(DATA+304),memory.word(DATA+296),memory.word(DATA+320),memory.word(DATA+312))
                     == (1,expected.generation,expected.generation,0),"consume lacks the unique Saved/token state")
        if record["PC"] == labels["restore"]:
            _require((memory.word(DATA+304),memory.word(DATA+320),memory.word(DATA+312)) == (2,0,1),
                     "restore began before actual token/phase/count consumption")
            task_records.append(memory.slice(DATA,512).hex())
        if record["PC"] == _pc(448):
            _require(len(observations["svc"]) == 1,"resume does not have exactly one prior SVC")
            saved = observations["svc"][0]
            _require(all(record[name] == saved[name] for name in REGISTERS + ("SP","PSTATE","mode")),
                     "ERET did not restore the full interrupted context")
            resume_snapshots.append(_snapshot(record))
        if cursor+1 < len(records):
            _step(code[record["PC"]],record,records[cursor+1],memory,systems,banks,observations)

    controls = {name:records[55][f"X{reg:02}"] for name,reg in
                (("sctlr",19),("mair",20),("tcr",21),("ttbr0",22),("ttbr1",23))}
    _require(controls == CONTROLS,"actual MMU control readbacks differ")
    _require(len(observations["svc"]) == (2 if expected.probe == "duplicate" else 1),"wrong SVC count")
    original = observations["svc"][0]
    for i in range(31):
        wanted = TASK_FLOOR if i == 28 else task_sp-16 if i == 29 else _pattern(expected.seed,i)
        _require(original[f"X{i:02}"] == wanted,f"pre-SVC x{i} pattern is incorrect")
    _require(original["SP"] == task_sp-64 and original["PSTATE"] == (expected.nzcv << 28)|0x3c4,
             "pre-SVC SP/NZCV/DAIF mode differs")
    resumes = int(expected.probe in ("none","duplicate"))
    _require(len(resume_snapshots) == resumes and len(observations["eret"]) == 1+resumes,
             "wrong number of actual launch/resume ERETs")
    _require(observations["eret"][0]["target"] == _pc(256)
             and observations["eret"][0]["sp"] == task_sp,"initial ERET did not enter the task")
    if resumes:
        _require(observations["eret"][1]["target"] == _pc(448)
                 and observations["eret"][1]["before"]["sp"] == EX_TOP,"resume ERET did not retire raw stack storage")
    phase = memory.word(DATA+304)
    token = memory.word(DATA+320)
    count = memory.word(DATA+312)
    _require((phase,count,token) == ((2,1,0) if resumes else
             (1,0,expected.generation+int(expected.probe == "stale"))),"wrong final linear record state")
    phase_stores = [e["value"] for e in memory.events if e["kind"] == "store" and e["address"] == DATA+304]
    _require(phase_stores == ([1,2] if resumes else [1]),"phase publication/consumption was not unique")
    if expected.probe == "duplicate":
        _require(raw_snapshots[1]["task_record"] == task_records[0] == memory.slice(DATA,512).hex(),
                 "duplicate entry overwrote the consumed task record")
    canaries = [memory.word(task_sp-64+8*i) for i in range(6)]
    _require(canaries == [expected.seed ^ 0xa5a5a5a5a5a5a5a5]*6,"live task locals changed")
    status,exit_code = ("return",0) if expected.probe == "none" else ("rejected",1)
    report = _pc(896 if exit_code == 0 else 906)
    _require([r["PC"] for r in records[-8:]] == [report+4*i for i in range(8)],"wrong terminal report path")
    write,leave = records[-5],records[-1]
    _require(write["X00"] == 4 and write["X01"] == RO+32*exit_code
             and leave["X00"] == 0x18 and leave["X01"] == RO+128+16*exit_code,
             "semihost arguments do not name the exact admitted report")
    _require(leave["SP"] == EX_TOP and leave["mode"] == "EL1h","terminal report did not restore exception top")
    if status == "return":
        by_pc = {r["PC"]:r for r in records}
        _require(by_pc[_pc(451)]["X09"] == expected.seed ^ 0x1111111111111111
                 and by_pc[_pc(451)]["X10"] == expected.seed ^ 0x2222222222222222,
                 "post-resume TLS readback failed")
        _require([by_pc[_pc(454)][f"X{i:02}"] for i in range(11,17)] == canaries,"local reloads differ")
        _require(by_pc[_pc(128)]["SP"] == task_sp and by_pc[_pc(128)]["X29"] == 0
                 and by_pc[_pc(128)]["X30"] == _pc(128),"task RET did not restore its frame/return address")
    return dict(status=status,exit_code=exit_code,resumes=resumes,phase=phase,token_generation=token,
                record_data=memory.slice(DATA,512).hex(),task_canary=canaries,initial_sp=task_sp,
                trace=dict(record_count=len(records),path_verified=True,context_verified=True,memory_verified=True,
                           controls=controls,pcs=[r["PC"] for r in records],memory_events=memory.events,
                           svc=[_snapshot(r) for r in observations["svc"]],eret=observations["eret"],
                           resumed=resume_snapshots,raw_records=raw_snapshots,phase_stores=phase_stores,
                           system_writes=observations["system_writes"],semihost_write0=_snapshot(write),
                           semihost_exit=_snapshot(leave),final_record_sha256=_sha(memory.slice(DATA,512))))


def execute(elf,manifest,*,expected_interface,qemu,output_dir,timeout=10):
    expected = _require_expected(expected_interface)
    elf,manifest = bytes(elf),copy.deepcopy(manifest)
    verdict = verify_for_interface(elf,manifest,expected)
    _require(verdict.get("accepted") is True,"context admission rejected: "+"; ".join(verdict.get("reasons",[])))
    _require(type(timeout) in (int,float) and 0 < timeout <= 60,"timeout must be in (0,60]")
    executable = Path(qemu).expanduser().resolve(strict=True)
    _require(executable.is_file() and os.access(executable,os.X_OK),"QEMU must be executable")
    directory = Path(output_dir).expanduser().resolve()
    _require(not any(c in str(directory) for c in (",","\n","\r","\x00")),"unsafe QEMU output path")
    _require(not directory.exists() or directory.is_dir() and not any(directory.iterdir()),"output directory must be new or empty")
    directory.mkdir(parents=True,exist_ok=True)
    image,trace_path = directory/"boot.elf",directory/"cpu.trace"
    image.write_bytes(elf)
    manifest_bytes = _json_bytes(manifest)
    (directory/"boot.manifest.json").write_bytes(manifest_bytes)
    (directory/"admission.json").write_bytes(_json_bytes(verdict))
    runtime = dict(path=str(executable),sha256=_sha(executable.read_bytes()))
    command = _command(executable,image,trace=trace_path)
    evidence = dict(format="veyra-r7-context-execution-1",passed=False,command=command,runtime=runtime,
                    image_sha256=_sha(elf),manifest_sha256=_sha(manifest_bytes),expected_interface=asdict(expected),
                    output_dir=str(directory))
    try:
        version = _run([str(executable),"--version"],directory,"version",timeout)
        _require(version.returncode == 0 and version.stdout.splitlines()
                 and VERSION_RE.fullmatch(version.stdout.splitlines()[0]) is not None,"runtime is not pinned QEMU9.2.0")
        runtime["version"] = version.stdout.strip()
        evidence["dtb"] = _dtb_check(executable,image,directory,timeout)
        process = _run(command,directory,"boot",timeout)
        evidence.update(exit_code=process.returncode,stdout=process.stdout,stderr=process.stderr)
        wanted = 0 if expected.probe == "none" else 1
        _require(process.returncode == wanted,"QEMU did not take the expected continuation outcome")
        _require(process.stdout+process.stderr == MESSAGES[wanted],"wrong or duplicate terminal output")
        _require(trace_path.is_file() and 0 < trace_path.stat().st_size <= TRACE_LIMIT,"missing/oversized trace")
        trace_bytes = trace_path.read_bytes()
        observed = _inspect_trace(_parse_trace(trace_bytes.decode("utf-8")),expected,verdict,elf)
        observed["trace"].update(path=str(trace_path),sha256=_sha(trace_bytes))
        evidence.update(passed=True,**observed)
    except Exception as exc:
        evidence.update(passed=False,error=f"{type(exc).__name__}: {exc}")
        (directory/"execution.json").write_bytes(_json_bytes(evidence))
        raise
    (directory/"execution.json").write_bytes(_json_bytes(evidence))
    return evidence
