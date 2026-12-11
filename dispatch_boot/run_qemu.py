"""Observe two actual timer-driven task handoffs on pinned single-CPU QEMU.

Every ordinary effect is derived from decoded instructions and consecutive CPU
records. The observer separately checks device retirement, physical record
origins and the serialized dispatch-token stores. It never imports the emitter.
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
from context_boot.run_qemu import _step as _ordinary_step
from mmu_boot.run_qemu import REGISTERS, U64, _read, _put

from .admission import _require_expected, verify_for_interface
from .checker import decode_bytes
from .model import DispatchModel, verify_events

TEXT, RO, DATA, TABLES, USER = 0x40200000, 0x40208000, 0x40209000, 0x4020a000, 0x4020d000
DEVICE_L2, DEVICE_L3, GICD, GICC = 0x4020f000, 0x40210000, 0x08000000, 0x08010000
VECTOR = TEXT+28672
EX_TOP, EX_FLOOR, RAW = 0x40304000, 0x40300200, 0x40303e00
KERNEL_LOW = (0x40304000, 0x40308000)
KERNEL_FLOOR = tuple(low + 512 for low in KERNEL_LOW)
USER_LOW = (0x4030c000, 0x4030d000)
USER_TOP = tuple(low + 4096 for low in USER_LOW)
SEGMENTS = ((4096,TEXT,32768),(36864,RO,4096),(40960,DATA,4096),
            (45056,TABLES,12288),(57344,USER,8192),(65536,DEVICE_L2,8192))
CONTROLS = dict(sctlr=0x30d80819,mair=0x44,tcr=0x80a03020,ttbr0=TABLES,ttbr1=0)
MESSAGES = tuple(f"VEYRA-R10 {name}\n" for name in ("RETURN","REJECT","FAULT","UNEXPECTED"))


def _pattern(seed, index):
    return seed ^ (((index+1)*0x0101010101010101)&U64)


def _task_seed(expected, task):
    return expected.seed ^ (0x5555555555555555 if task else 0)


def _task_flags(expected, task):
    return expected.nzcv ^ (5 if task else 0)


class _Device:
    """Two independently retired instances of the one configured timer PPI.

The second comparator/enable is forbidden until the first matching EOIR and
both completion barriers. This describes the pinned emulator profile, including
its disabled CNTP_CTL readback; it is not a general GIC implementation.
"""
    SETUP = ((GICD,0),(GICC,0),(GICD+0x180,0xffff0000),
             (GICD+0x280,0xffff0000),(GICD+0x80,0),
             (GICD+0x41c,0x80808080),(GICD+0xc04,0),
             (GICC+4,0xff),(GICC+8,0),(GICD+0x100,0x40000000),
             (GICC,1),(GICD,1))

    def __init__(self):
        self.events = []
        self.setup = self.entries = self.acknowledgements = self.deactivations = 0
        self.ctl = 0
        self.phase = "reset"
        self.cycle_task = None
        self.reset = False
        self.disable_sync = self.disable_read = self.disable_barrier = False
        self.eoi_barrier = self.eoi_sync = False
        self.enabled_sync = False

    def system_write(self, name, value, ins, task=None):
        if name == "cntp_cval_el0":
            _require(value == 0 and task == self.entries and self.entries < 2
                     and self.setup == len(self.SETUP) and self.phase in ("idle","complete"),
                     "timer comparator/rearm precedes completion or names the wrong task")
            self.phase, self.cycle_task = "comparator", task
            self.disable_sync = self.disable_read = self.disable_barrier = False
            self.eoi_barrier = self.eoi_sync = self.enabled_sync = False
        elif name == "cntp_ctl_el0" and value == 1:
            _require(self.phase == "comparator" and task == self.cycle_task,
                     "timer activation lacks its fresh comparator/task")
            self.ctl, self.phase = 5, "armed"
        elif name == "cntp_ctl_el0" and value == 0:
            if self.phase == "reset":
                _require(not self.reset and self.setup == 0 and task is None,
                         "timer reset is not the unique cold setup operation")
                self.reset = True
            else:
                _require(self.phase == "acknowledged" and self.acknowledgements == self.entries,
                         "timer disable lacks an active acknowledged IRQ")
                self.phase = "disabled"
            self.ctl = 0
        else:
            raise BootExecutionError("unexpected physical timer operation")
        self.events.append(dict(kind="system_write",pc=ins.pc,name=name,value=value,task=task))

    def control_read(self, ins):
        if self.phase == "armed":
            _require(self.enabled_sync, "enabled timer read preceded ISB")
        elif self.phase == "disabled":
            _require(self.disable_sync, "disabled timer read preceded ISB")
            self.disable_read = True
        else:
            raise BootExecutionError("timer control read outside its admitted phase")
        return self.ctl

    def barrier(self, ins):
        if ins.op == "isb":
            if self.phase == "armed": self.enabled_sync = True
            elif self.phase == "disabled": self.disable_sync = True
            elif self.phase == "deactivated":
                _require(self.eoi_barrier, "EOI ISB preceded completion DSB")
                self.eoi_sync = True
                self.phase = "complete"
        elif ins.op == "dsb_sy":
            if self.phase == "disabled":
                _require(self.disable_read, "source-disable DSB lacks synchronized readback")
                self.disable_barrier = True
            elif self.phase == "deactivated": self.eoi_barrier = True

    def enter(self, task):
        _require(self.phase == "armed" and self.ctl == 5 and self.enabled_sync
                 and task == self.entries == self.cycle_task,
                 "IRQ edge lacks the pending timer for the running task")
        self.entries += 1
        self.phase = "entered"

    def read(self, address, ins):
        _require(address == GICC+12 and self.phase == "entered" and self.ctl == 5
                 and self.acknowledgements+1 == self.entries,
                 "GIC acknowledgement lacks its unique pending timer")
        self.acknowledgements += 1
        self.phase = "acknowledged"
        self.events.append(dict(kind="load",pc=ins.pc,address=address,width=4,value=30,task=self.cycle_task))
        return 30

    def write(self, address, value, ins):
        if self.setup < len(self.SETUP):
            _require(self.reset and (address,value) == self.SETUP[self.setup],
                     "GIC setup store order/value differs")
            self.setup += 1
            if self.setup == len(self.SETUP): self.phase = "idle"
        else:
            _require(address == GICC+16 and value == 30 and self.phase == "disabled"
                     and self.ctl == 0 and self.disable_barrier
                     and self.deactivations+1 == self.acknowledgements,
                     "EOIR lacks matching IAR and completed timer-source disable")
            self.deactivations += 1
            self.phase = "deactivated"
        self.events.append(dict(kind="store",pc=ins.pc,address=address,width=4,value=value,task=self.cycle_task))


class _Memory:
    def __init__(self, elf, expected):
        self.bytes, self.events, self.mode = {}, [], "EL1h"
        self.pstate = 0
        self.kernel_sp = tuple(floor+expected.stack_extent for floor in KERNEL_FLOOR)
        self.device = _Device()
        self.dispatch = None
        for offset, base, size in SEGMENTS:
            self.bytes.update((base+i,b) for i,b in enumerate(elf[offset:offset+size]))
        self.initial_records = self.slice(DATA,2048)

    def permitted(self, address, kind, mode):
        if not 0 <= address < (1<<32): return False
        table = TABLES
        for shift in (30,21):
            at = table+8*((address>>shift)&511)
            if any(at+i not in self.bytes for i in range(8)): return False
            parent = self.word(at)
            if parent&3 != 3: return False
            table = parent&0x0000fffffffff000
        at = table+8*((address>>12)&511)
        if any(at+i not in self.bytes for i in range(8)): return False
        descriptor = self.word(at)
        if descriptor&3 != 3 or descriptor&0x0000fffffffff000 != address&~4095: return False
        ap = (descriptor>>6)&3
        if mode == "EL0t" and not ap&1: return False
        if kind == "write": return not bool(ap&2)
        if kind == "execute": return not bool(descriptor & (1 << (54 if mode == "EL0t" else 53)))
        return kind == "read"

    def _region(self, address, width, kind):
        if GICD <= address < GICD+4096 or GICC <= address < GICC+4096:
            _require(width == 4 and address%4 == 0 and self.mode == "EL1h"
                     and self.permitted(address,kind,self.mode), "invalid native GIC access")
            return "device"
        _require(type(address) is int and address%8 == 0 and 0 <= address <= U64-width+1,
                 "invalid context memory address")
        _require(all(self.permitted(at,kind,self.mode) for at in (address,address+width-1)),
                 "completed native access violates admitted page permissions")
        for task in range(2):
            for start,end,name in ((DATA+1024*task,DATA+1024*task+512,"user_record"),
                    (DATA+1024*task+512,DATA+1024*(task+1),"kernel_record"),
                    (KERNEL_FLOOR[task],self.kernel_sp[task],"kernel_stack"),
                    (USER_LOW[task],USER_TOP[task],"user_stack")):
                if start <= address and address+width <= end:
                    if self.mode != "EL1h":
                        current = self.word(DATA+2048)
                        _require(current == task+1 and name == ("user_stack" if self.mode == "EL0t" else "kernel_stack"),
                                 "task accessed another task's storage or privileged records")
                    return ("a_" if task == 0 else "b_")+name
        if RAW <= address and address+width <= EX_TOP and self.mode == "EL1h": return "raw"
        if DATA+2048 <= address and address+width <= DATA+2176 and self.mode == "EL1h": return "dispatch"
        raise BootExecutionError(f"context access outside admitted storage at {address:#x}")

    def read(self, address, width, ins):
        region = self._region(address,width,"read")
        value = (self.device.read(address,ins) if region == "device"
                 else int.from_bytes(self.slice(address,width),"little"))
        self.events.append(dict(pc=ins.pc,op=ins.op,kind="load",address=address,width=width,
                                value=value,region=region,mode=self.mode,completed=True))
        return value

    def write(self, address, width, value, ins):
        region = self._region(address,width,"write")
        value &= (1 << (8*width))-1
        if region == "device": self.device.write(address,value,ins)
        else:
            if self.dispatch is not None:
                self.dispatch.store(address,value,ins)
            self.bytes.update((address+i,b) for i,b in enumerate(value.to_bytes(width,"little")))
        self.events.append(dict(pc=ins.pc,op=ins.op,kind="store",address=address,width=width,
                                value=value,region=region,mode=self.mode,completed=True))
        if self.dispatch is not None:
            self.dispatch.after_store(address,value,ins)

    def slice(self, address, width):
        _require(all(address+i in self.bytes for i in range(width)),
                 f"observer/native load reads uninitialized bytes at {address:#x}")
        return bytes(self.bytes[address+i] for i in range(width))

    def word(self, address):
        return int.from_bytes(self.slice(address,8),"little")


def _entry_bytes(entry):
    before = entry["before"]
    values = [before[name] for name in REGISTERS]
    values += [before["SP"],entry["elr"],before["PSTATE"],
               entry["irq_id"] if entry["kind"] == "irq" else entry["esr"],*entry["tls"]]
    return b"".join(v.to_bytes(8,"little") for v in values)


class _Protocol:
    """Feed the finite model only facts witnessed by completed native effects."""
    def __init__(self, expected, labels, memory, observations):
        self.expected, self.labels, self.memory, self.observations = expected,labels,memory,observations
        self.events = []
        self.model = DispatchModel(expected.generation,probe=expected.probe)
        self.frozen_records = {}
        self.probe_seen = False
        self.publications = self.consumptions = 0

    def emit(self, kind, task=None, **fields):
        event = dict(kind=kind,**fields)
        if task is not None: event["task"] = task+1
        self.model.observe(event)
        self.events.append(event)

    def _masked(self):
        masked = self.memory.mode == "EL1h" and bool(self.memory.pstate&0x80)
        _require(masked, "authority store is not protected by the actual traced IRQ mask")
        return masked

    def _probe(self, address, value, ins):
        for task,prefix in enumerate(("a","b")):
            generation = self.expected.generation+task
            for name,base,valid,profile in (
                    (prefix+"_run_probe",DATA+2112+32*task+16,generation+1,prefix+"_stale_run"),
                    (prefix+"_kernel_probe",DATA+1024*task+512+320,generation,prefix+"_kernel_stale"),
                    (prefix+"_user_probe",DATA+1024*task+320,generation,prefix+"_user_stale")):
                if ins.pc == self.labels[name]+16:
                    _require(address == base, "probe changed another task's authority")
                    masked = self._masked()
                    corrupt = self.expected.probe == profile
                    _require(value == valid+int(corrupt), "probe value is outside the pinned interface")
                    if corrupt:
                        _require(not self.probe_seen, "more than one fault injection")
                        self.probe_seen = True
                        self.emit("probe",task,name=profile,address=address,value=value,masked=masked)
                    else:
                        _require(self.memory.word(address) == value, "valid probe is not idempotent")
                        self.emit("probe_store",task,record="run" if "run_probe" in name else
                                  "kernel" if "kernel_probe" in name else "user",
                                  address=address,value=value,masked=masked)
                    return True
        return False

    def store(self, address, value, ins):
        if self._probe(address,value,ins): return
        if DATA+2048 <= address < DATA+2176:
            self.emit("store",address=address,value=value,masked=self._masked())
        if DATA <= address < DATA+2048:
            base = DATA+((address-DATA)//512)*512
            offset = address-base
            _require(offset <= 328, "record write touched uninitialized padding")
            if base in self.frozen_records and offset < 296:
                raise BootExecutionError("published record origin was overwritten")

    def after_store(self, address, value, ins):
        if not DATA <= address < DATA+2048: return
        record_index = (address-DATA)//512
        task, kernel = record_index//2, record_index%2
        base, offset = DATA+record_index*512, (address-DATA)%512
        if offset == 304 and value == 1:
            origins = self.observations["irq"] if kernel else self.observations["initial_svc"]
            matches = [e for e in origins if e["task"] == task]
            _require(len(matches) == 1 and base not in self.frozen_records,
                     "record publication has no unique actual task origin")
            raw = self.memory.slice(base,296)
            _require(raw == _entry_bytes(matches[0]), "published record differs from its interrupted task")
            generation = self.expected.generation+task
            _require((self.memory.word(base+296),self.memory.word(base+312),self.memory.word(base+320))
                     == (generation,0,generation), "record publication lacks initial generation/token")
            if kernel:
                _require(self.memory.device.phase == "complete" and self.memory.device.deactivations == task+1,
                         "kernel publication preceded matching IRQ retirement")
            self.frozen_records[base] = raw
            self.publications += 1
            self.emit("kernel_publish" if kernel else "user_publish",task)
        elif offset == 312 and value == 1:
            _require(base in self.frozen_records and self.memory.slice(base,296) == self.frozen_records[base],
                     "record consumption lost its saved origin")
            _require((self.memory.word(base+304),self.memory.word(base+320)) == (2,0),
                     "count commit preceded phase/token consumption")
            self.consumptions += 1
            self.emit("kernel_consume" if kernel else "user_consume",task)


def _exception(ins, current, following, memory, systems, banks, observations):
    task = memory.word(DATA+2048)-1
    _require(task in (0,1) and current["mode"] == "EL0t" and ins.imm in (0x88,0x89),
             "unadmitted synchronous origin/task")
    _require(systems.get("vbar_el1") == VECTOR and banks.get("sp_el1") == EX_TOP,
             "exception lacks the vector or released resident stack")
    esr, elr = 0x56000000|ins.imm, ins.pc+4
    systems.update(elr_el1=elr,spsr_el1=current["PSTATE"],esr_el1=esr)
    predicted = dict(current,PC=VECTOR+0x400,SP=EX_TOP,PSTATE=0x3c5,mode="EL1h")
    for name in REGISTERS+("SP","PSTATE","mode","PC"):
        _require(following[name] == predicted[name],f"wrong hardware SVC entry {name}")
    entry = dict(kind="svc",task=task,before=dict(current),elr=elr,esr=esr,vector=VECTOR+0x400,
                 tls=(systems["tpidr_el0"],systems["tpidrro_el0"]))
    observations["entries"].append(entry)
    observations["svc"].append(entry)
    if ins.imm == 0x88: observations["initial_svc"].append(entry)
    else: memory.dispatch.emit("complete_svc",task)
    banks["sp_el0"],banks["sp_el1"] = current["SP"],EX_TOP


def _irq_transition(ins, current, following, memory, systems, banks, observations, labels):
    task = memory.word(DATA+2048)-1
    _require(task in (0,1) and ins.imm == 2 and ins.pc == labels[("a","b")[task]+"_kernel_unmask"]
             and current["mode"] == "EL1t" and current["PSTATE"]&0x80,
             "IRQ edge is not the running task's completed unmask")
    interrupted = dict(current,PC=ins.pc+4,PSTATE=current["PSTATE"]&~0x80)
    _require(systems.get("vbar_el1") == VECTOR and banks.get("sp_el1") == EX_TOP,
             "IRQ lacks the vector or released resident stack")
    memory.device.enter(task)
    old_esr = systems.get("esr_el1")
    _require(old_esr == 0x56000088, "IRQ did not follow its admitted initial user syscall")
    systems.update(elr_el1=interrupted["PC"],spsr_el1=interrupted["PSTATE"])
    predicted = dict(interrupted,PC=VECTOR+0x80,SP=EX_TOP,PSTATE=0x3c5,mode="EL1h")
    for name in REGISTERS+("SP","PSTATE","mode","PC"):
        _require(following[name] == predicted[name],f"wrong hardware IRQ entry {name}")
    entry = dict(kind="irq",task=task,before=interrupted,elr=interrupted["PC"],irq_id=30,
                 inherited_esr=old_esr,vector=VECTOR+0x80,
                 tls=(systems["tpidr_el0"],systems["tpidrro_el0"]))
    observations["entries"].append(entry)
    observations["irq"].append(entry)
    banks["sp_el0"],banks["sp_el1"] = interrupted["SP"],EX_TOP


def _step(ins, current, following, memory, systems, banks, observations, labels):
    mode = current["mode"]
    memory.mode, memory.pstate = mode,current["PSTATE"]
    banks["sp_el1" if mode == "EL1h" else "sp_el0"] = current["SP"]
    if ins.op == "msr_daifclr":
        _irq_transition(ins,current,following,memory,systems,banks,observations,labels)
        return
    if ins.op == "svc":
        _exception(ins,current,following,memory,systems,banks,observations)
        return
    if ins.op == "eret":
        _require(mode == "EL1h" and all(k in systems for k in ("elr_el1","spsr_el1"))
                 and "sp_el0" in banks, "ERET lacks fresh saved authority")
        task = memory.word(DATA+2048)-1
        _require(task in (0,1) and memory.word(DATA+2056) == 0, "ERET escaped an uncommitted dispatch transfer")
        prefix = ("a","b")[task]
        pstate, target = systems["spsr_el1"],systems["elr_el1"]
        low = pstate&0x0fffffff
        _require(low in (0,0x3c4,0x344), "ERET names an unadmitted privilege/mask state")
        target_mode = "EL0t" if low == 0 else "EL1t"
        _require(memory.permitted(target,"execute",target_mode), "ERET target lacks execute permission")
        predicted = dict(current,PC=target,SP=banks["sp_el0"],PSTATE=pstate,mode=target_mode)
        for name in REGISTERS+("SP","PSTATE","mode","PC"):
            _require(following[name] == predicted[name],f"actual ERET {name} differs from restored authority")
        if target == labels[prefix+"_user_entry"]:
            event = "user_launch"
            _require(target_mode == "EL0t" and following["PSTATE"] == 0 and following["SP"] == USER_TOP[task],
                     "fresh user launch state differs")
            _require(all(following[f"X{i:02}"] == (labels[prefix+"_user_done"] if i == 30 else 0)
                         for i in range(31)), "fresh user launch exposes inherited GPR state")
        elif target == labels[prefix+"_kernel_entry"]:
            event = "kernel_enter"
            _require(low == 0x3c4 and following["SP"] == memory.kernel_sp[task]
                     and following["X28"] == KERNEL_FLOOR[task]
                     and memory.word(DATA+1024*task+512+328) == 1,
                     "fresh kernel entry lacks its stack/floor/entered commit")
        elif target in (labels[prefix+"_kernel_resume_first"],labels[prefix+"_user_resume_first"]):
            kernel = target == labels[prefix+"_kernel_resume_first"]
            event = "kernel_resume" if kernel else "user_resume"
            origins = observations["irq"] if kernel else observations["initial_svc"]
            matches = [e for e in origins if e["task"] == task]
            _require(len(matches) == 1, "resume has no unique matching task origin")
            saved = matches[0]
            _require(all(following[k] == saved["before"][k] for k in REGISTERS+("SP","PSTATE","mode")),
                     "resume did not restore every component from the same task")
            _require((systems.get("tpidr_el0"),systems.get("tpidrro_el0")) == saved["tls"],
                     "resume swapped TLS origins")
            if kernel:
                _require(memory.device.phase == "complete" and memory.device.deactivations == 2,
                         "kernel resume preceded retirement of both IRQ cycles")
            observations[event].append(dict(task=task,**_snapshot(following)))
        else:
            raise BootExecutionError("ERET target is not an admitted fresh/resume entry")
        memory.dispatch.emit(event,task)
        observations["eret"].append(dict(task=task,event=event,pc=ins.pc,target=target,spsr=pstate,
                                         sp=banks["sp_el0"],before=_snapshot(current),after=_snapshot(following)))
        systems.pop("elr_el1");systems.pop("spsr_el1")
        banks["sp_el0"] = following["SP"]
        return
    if ins.op in ("ldr","str") and ins.width == 32:
        _require(mode == "EL1h", "device access did not originate in the masked adapter")
        address = _read(current,ins.rn,True)+ins.imm
        _require(GICD <= address < GICD+4096 or GICC <= address < GICC+4096,
                 "word device instruction addressed normal RAM")
        predicted = dict(current,PC=ins.pc+4)
        if ins.op == "ldr":
            _put(predicted,ins.rd,memory.read(address,4,ins))
            memory.dispatch.emit("irq_ack",memory.device.cycle_task,irq_id=30)
        else:
            memory.write(address,4,_read(current,ins.rd)&0xffffffff,ins)
            if address == GICC+16:
                memory.dispatch.emit("irq_eoi",memory.device.cycle_task,irq_id=30)
        for name in REGISTERS+("SP","PSTATE","mode","PC"):
            _require(following[name] == predicted[name],f"actual {name} differs from device {ins.op}")
        return
    if ins.op in ("msr_cntp_cval_el0","msr_cntp_ctl_el0"):
        _require(mode in ("EL1h","EL1t") and current["PSTATE"]&0x80,
                 "timer control changed outside masked kernel execution")
        name, value = ins.op[4:],_read(current,ins.rn)
        task = memory.word(DATA+2048)-1 if mode == "EL1t" else None
        old_phase = memory.device.phase
        memory.device.system_write(name,value,ins,task)
        systems[name] = memory.device.ctl if name == "cntp_ctl_el0" else value
        observations["system_writes"].append(dict(pc=ins.pc,name=name,value=value))
        if old_phase == "acknowledged": memory.dispatch.emit("timer_disable",memory.device.cycle_task)
        for key in REGISTERS+("SP","PSTATE","mode"):
            _require(following[key] == current[key],f"timer write changed {key}")
        _require(following["PC"] == ins.pc+4, "timer write has incorrect successor")
        return
    if ins.op == "mrs_cntp_ctl_el0":
        systems["cntp_ctl_el0"] = memory.device.control_read(ins)
    if mode == "EL0t":
        _require(not ins.op.startswith(("mrs_","msr_")) or ins.op in
                 ("mrs_tpidr_el0","mrs_tpidrro_el0","msr_tpidr_el0","msr_nzcv"),
                 "unadmitted user system-register operation")
        _require(ins.op not in ("hlt","tlbi_vmalle1","ic_iallu"), "privileged EL0 operation")
    previous_phase, previous_barrier = memory.device.phase,memory.device.disable_barrier
    memory.device.barrier(ins)
    if not previous_barrier and memory.device.disable_barrier:
        memory.dispatch.emit("timer_quiescent",memory.device.cycle_task)
    if previous_phase == "deactivated" and memory.device.phase == "complete":
        memory.dispatch.emit("irq_complete",memory.device.cycle_task)
    _ordinary_step(ins,current,following,memory,systems,banks,observations)
    if ins.op == "msr_spsel" and mode == "EL1t" and ins.imm == 1:
        task = memory.word(DATA+2048)-1
        _require(task in (0,1) and ins.pc == labels[("a","b")[task]+"_kernel_done"]+4,
                 "kernel return did not use its checked stack-selection adapter")
        _require(bool(current["PSTATE"]&0x80) and following["mode"] == "EL1h"
                 and bool(following["PSTATE"]&0x80), "kernel return lacks the actual traced IRQ mask")
        memory.dispatch.emit("kernel_return",task)


def _inspect_trace(records, expected, verdict, elf):
    _require(bool(records), "empty CPU trace")
    labels = verdict["labels"]
    code = {i.pc:i for i in decode_bytes(elf[4096:36864],TEXT)+decode_bytes(elf[57344:65536],USER)}
    memory = _Memory(elf,expected)
    systems,banks = {"sctlr_el1":0x00c50838},{"sp_el1":records[0]["SP"]}
    observations = dict(svc=[],initial_svc=[],eret=[],entries=[],irq=[],system_writes=[],
                        kernel_resume=[],user_resume=[])
    protocol = memory.dispatch = _Protocol(expected,labels,memory,observations)
    raw_snapshots = []
    _require(records[0]["PC"] == TEXT and records[0]["mode"] == "EL1h", "wrong cold entry")
    _require(len(records) > 55 and [r["PC"] for r in records[:55]] == [TEXT+4*i for i in range(55)],
             "bootstrap differs from the admitted register-only/MMU sequence")
    for cursor,record in enumerate(records):
        mode,at = record["mode"],record["PC"]
        _require(at in code and mode in ("EL0t","EL1t","EL1h"), "unadmitted executed PC/context")
        if cursor >= 50:
            _require(memory.permitted(at,"execute",mode), "executed PC violates stage-1 permissions")
        current_task = memory.word(DATA+2048)-1
        if mode in ("EL0t","EL1t"):
            _require(current_task in (0,1) and memory.word(DATA+2056) == 0,
                     "ordinary execution lacks a committed task token")
            task = current_task
            if mode == "EL0t":
                _require(record["PSTATE"]&0x0fffffff == 0 and USER_LOW[task] <= record["SP"] <= USER_TOP[task]
                         and record["SP"]%16 == 0 and USER+4096*task <= at < USER+4096*(task+1),
                         "user execution crossed its task code/stack/PSTATE contract")
            else:
                _require(record["PSTATE"]&0x0fffffff in (0x3c4,0x344)
                         and KERNEL_FLOOR[task] <= record["SP"] <= memory.kernel_sp[task]
                         and record["SP"]%16 == 0 and record["X28"] == KERNEL_FLOOR[task],
                         "kernel execution crossed its task stack/floor contract")
        elif cursor >= 19:
            _require(record["PSTATE"]&0x0fffffff == 0x3c5 and RAW <= record["SP"] <= EX_TOP
                     and record["SP"]%16 == 0, "adapter left its resident stack/PSTATE contract")
        for base,frozen in protocol.frozen_records.items():
            _require(memory.slice(base,296) == frozen, "a suspended/consumed record lost its physical origin")
        if at in (labels["el0_raw_saved"],labels["irq_raw_saved"]):
            _require(observations["entries"], "raw save has no actual exception origin")
            entry = observations["entries"][-1]
            raw = memory.slice(RAW,296)
            _require(raw == _entry_bytes(entry), "shared raw save differs from full interrupted task state")
            raw_snapshots.append(dict(pc=at,task=entry["task"],origin=entry["before"]["mode"],data=raw.hex(),
                                      records_sha256=_sha(memory.slice(DATA,2048))))
        if cursor+1 < len(records):
            _step(code[at],record,records[cursor+1],memory,systems,banks,observations,labels)

    counts = {
        "none": ((1,1),(1,1),4,0),
        "a_stale_run": ((0,0),(0,0),2,0),
        "a_kernel_stale": ((0,0),(0,0),3,1),
        "a_user_stale": ((1,0),(0,0),3,1),
        "b_stale_run": ((1,1),(0,0),3,0),
        "b_kernel_stale": ((1,1),(0,0),4,2),
        "b_user_stale": ((1,1),(1,0),4,2),
    }
    a_count,b_count,dispatches,wanted_current = counts[expected.probe]
    kernel_resumes, user_resumes = a_count[0]+b_count[0], a_count[1]+b_count[1]
    _require(len(observations["kernel_resume"]) == kernel_resumes
             and len(observations["user_resume"]) == user_resumes, "wrong actual resume counts")
    _require(len(observations["eret"]) == 4+kernel_resumes+user_resumes
             and len(observations["svc"]) == 2+user_resumes
             and len(observations["initial_svc"]) == 2 and len(observations["irq"]) == 2,
             "wrong actual exception/return schedule")
    _require(len(raw_snapshots) == 4+user_resumes and protocol.publications == 4
             and protocol.consumptions == kernel_resumes+user_resumes, "wrong raw/publication/consumption count")
    device = memory.device
    _require(device.entries == device.acknowledgements == device.deactivations == 2
             and device.phase == "complete" and device.ctl == 0 and device.eoi_barrier and device.eoi_sync,
             "two timer IRQs were not fully retired")
    _require((memory.word(DATA+2048),memory.word(DATA+2056),memory.word(DATA+2064))
             == (wanted_current,0,dispatches), "wrong final current/transfer/dispatch step")
    controls = {name:records[55][f"X{reg:02}"] for name,reg in
                (("sctlr",19),("mair",20),("tcr",21),("ttbr0",22),("ttbr1",23))}
    _require(controls == CONTROLS, "actual MMU control readbacks differ")
    task_results = []
    by_pc = {r["PC"]:r for r in records}
    for task,prefix in enumerate(("a","b")):
        seed, flags = _task_seed(expected,task),_task_flags(expected,task)
        kseed = seed^0x3333333333333333
        kr,ur = (a_count,b_count)[task]
        base = DATA+1024*task
        user_canary = [memory.word(USER_TOP[task]-64+8*i) for i in range(6)]
        kernel_canary = [memory.word(memory.kernel_sp[task]-64+8*i) for i in range(6)]
        _require(user_canary == [seed^0xa5a5a5a5a5a5a5a5]*6
                 and kernel_canary == [kseed^0xa5a5a5a5a5a5a5a5]*6,
                 "task frame canaries changed across handoff")
        _require(memory.word(base+328) == 0 and memory.word(base+512+328) == 1,
                 "task kernel entry is not unique")
        for kernel,resumes,frame_seed,sp,nzcv in (
                (False,ur,seed,USER_TOP[task],flags),
                (True,kr,kseed,memory.kernel_sp[task],flags^15)):
            matches = [e for e in (observations["irq"] if kernel else observations["initial_svc"])
                       if e["task"] == task]
            _require(len(matches) == 1, "missing unique admitted task origin")
            first = matches[0]["before"]
            for i in range(31):
                wanted = sp-16 if i == 29 else KERNEL_FLOOR[task] if i == 28 and kernel else _pattern(frame_seed,i)
                _require(first[f"X{i:02}"] == wanted, f"task {task+1} interrupted x{i} is incorrect")
            _require(first["SP"] == sp-64 and first["PSTATE"] == (nzcv<<28)|(0x344 if kernel else 0),
                     "task interrupted SP/NZCV/mode differs")
            _require(matches[0]["tls"] == (frame_seed^0x1111111111111111,frame_seed^0x2222222222222222),
                     "task interrupted TLS differs")
            record_base = base+512*int(kernel)
            _require(memory.word(record_base+304) == (2 if resumes else 1)
                     and memory.word(record_base+312) == resumes, "wrong task record phase/count")
            if resumes:
                name = "kernel" if kernel else "user"
                tls = by_pc[labels[prefix+"_"+name+"_resume_body"]+8]
                local = by_pc[labels[prefix+"_"+name+"_resume_body"]+20]
                _require((tls["X09"],tls["X10"]) == matches[0]["tls"], "restored TLS readback failed")
                _require([local[f"X{i:02}"] for i in range(11,17)] == (kernel_canary if kernel else user_canary),
                         "restored local readback failed")
        task_results.append(dict(user_record=memory.slice(base,512).hex(),kernel_record=memory.slice(base+512,512).hex(),
            dispatch=[memory.word(DATA+2112+32*task+8*i) for i in range(4)],
            user_canary=user_canary,kernel_canary=kernel_canary,initial_kernel_sp=memory.kernel_sp[task],
            kernel_resumes=kr,user_resumes=ur))
    exit_code = int(expected.probe != "none")
    report = labels["report_reject" if exit_code else "report_return"]+12
    _require([r["PC"] for r in records[-8:]] == [report+4*i for i in range(8)], "wrong terminal report path")
    write,leave = records[-5],records[-1]
    _require(write["X00"] == 4 and write["X01"] == RO+32*exit_code and leave["X00"] == 0x18
             and leave["X01"] == RO+192+16*exit_code, "invalid semihost arguments")
    _require(leave["SP"] == EX_TOP and leave["mode"] == "EL1h", "terminal report left exception stack")
    protocol.emit("reject" if exit_code else "report")
    model_evidence = verify_events(protocol.events,expected.generation,probe=expected.probe)
    _require(model_evidence.get("accepted") is True, "completed native events did not satisfy the dispatch model")
    return dict(status="rejected" if exit_code else "return",exit_code=exit_code,
        kernel_entries=2,kernel_resumes=kernel_resumes,user_resumes=user_resumes,dispatches=dispatches,
        current_task=memory.word(DATA+2048),transfer=memory.word(DATA+2056),step=memory.word(DATA+2064),
        irq_entries=2,irq_acknowledgements=2,irq_deactivations=2,irq_id=30,timer_control=0,
        task_a=task_results[0],task_b=task_results[1],
        trace=dict(record_count=len(records),path_verified=True,context_verified=True,memory_verified=True,
            permissions_verified=True,irq_verified=True,dispatch_verified=True,controls=controls,
            pcs=[r["PC"] for r in records],memory_events=memory.events,device_events=device.events,
            dispatch_events=protocol.events,model=model_evidence,
            svc=[{**e,"before":_snapshot(e["before"])} for e in observations["svc"]],
            eret=observations["eret"],irq=[{**e,"before":_snapshot(e["before"])} for e in observations["irq"]],
            kernel_resumed=observations["kernel_resume"],user_resumed=observations["user_resume"],
            raw_records=raw_snapshots,system_writes=observations["system_writes"],
            semihost_write0=_snapshot(write),semihost_exit=_snapshot(leave),records_sha256=_sha(memory.slice(DATA,2048))))


def execute(elf, manifest, *, expected_interface, qemu, output_dir, timeout=10):
    expected = _require_expected(expected_interface)
    elf,manifest = bytes(elf),copy.deepcopy(manifest)
    verdict = verify_for_interface(elf,manifest,expected)
    _require(verdict.get("accepted") is True, "dispatch admission rejected: "+"; ".join(verdict.get("reasons",[])))
    _require(type(timeout) in (int,float) and 0 < timeout <= 60, "timeout must be in (0,60]")
    executable = Path(qemu).expanduser().resolve(strict=True)
    _require(executable.is_file() and os.access(executable,os.X_OK), "QEMU must be executable")
    directory = Path(output_dir).expanduser().resolve()
    _require(not any(c in str(directory) for c in (",","\n","\r","\x00")), "unsafe QEMU output path")
    _require(not directory.exists() or directory.is_dir() and not any(directory.iterdir()), "output directory must be new or empty")
    directory.mkdir(parents=True,exist_ok=True)
    image,trace_path = directory/"boot.elf",directory/"cpu.trace"
    image.write_bytes(elf)
    manifest_bytes = _json_bytes(manifest)
    (directory/"boot.manifest.json").write_bytes(manifest_bytes)
    (directory/"admission.json").write_bytes(_json_bytes(verdict))
    runtime = dict(path=str(executable),sha256=_sha(executable.read_bytes()))
    command = _command(executable,image,trace=trace_path)
    evidence = dict(format="veyra-r10-dispatch-execution-1",passed=False,command=command,runtime=runtime,
        image_sha256=_sha(elf),manifest_sha256=_sha(manifest_bytes),expected_interface=asdict(expected),output_dir=str(directory))
    try:
        version = _run([str(executable),"--version"],directory,"version",timeout)
        _require(version.returncode == 0 and version.stdout.splitlines()
                 and VERSION_RE.fullmatch(version.stdout.splitlines()[0]) is not None, "runtime is not pinned QEMU9.2.0")
        runtime["version"] = version.stdout.strip()
        evidence["dtb"] = _dtb_check(executable,image,directory,timeout)
        process = _run(command,directory,"boot",timeout)
        evidence.update(exit_code=process.returncode,stdout=process.stdout,stderr=process.stderr)
        wanted = int(expected.probe != "none")
        _require(process.returncode == wanted, "QEMU did not take the expected dispatch outcome")
        _require(process.stdout+process.stderr == MESSAGES[wanted], "wrong or duplicate terminal output")
        _require(trace_path.is_file() and 0 < trace_path.stat().st_size <= TRACE_LIMIT, "missing/oversized trace")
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
