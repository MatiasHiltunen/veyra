"""Independent, bounded source/native cleanup correspondence audit.

This test-only model interprets decoded instructions, including real helper calls.
It does not use native_flow's transfer rules or helper summaries. Reference image
admission supplies immutable cutpoints; candidate bytes are NOT admitted first.
The trusted decoder, symbolic-region abstraction and cutpoint premises are stated
in CLEANUP_PRESERVATION.md. This is not a checker/ISA soundness theorem.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from types import MappingProxyType
from typing import Any


ROOT = Path(__file__).resolve().parent
U64 = (1 << 64) - 1


def _local_module(name: str, path: Path):
    # Never depend on a process-global module named simply "checker".
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


DECODER = _local_module("_veyra_cleanup_preservation_decoder", ROOT.parent / "spike/checker.py")


class AuditFailure(ValueError):
    def __init__(self, kind: str, message: str, pc: int | None = None, **details):
        self.witness = dict(kind=kind, message=message, **details)
        if pc is not None:
            self.witness["pc"] = pc
        super().__init__(message)


def need(condition: bool, kind: str, message: str, pc=None, **details):
    if not condition:
        raise AuditFailure(kind, message, pc, **details)


@dataclass(frozen=True)
class Symbol:
    name: str
    domain: str = "u64"


@dataclass(frozen=True)
class Address:
    region: str
    offset: int = 0


@dataclass(frozen=True)
class Expression:
    op: str
    left: Any
    right: Any


def describe(value):
    if isinstance(value, Address):
        return {"region": value.region, "offset": value.offset}
    if isinstance(value, Symbol):
        return {"symbol": value.name, "domain": value.domain}
    if isinstance(value, Expression):
        return {"op": value.op, "left": describe(value.left), "right": describe(value.right)}
    return value


@dataclass(frozen=True)
class Reference:
    N: int
    K: int
    B: int
    F: int
    labels: Any
    functions: tuple[tuple[str, int, int], ...]
    layout: tuple[tuple[int, ...], ...]
    entry: int
    elf_sha256: str
    manifest_sha256: str
    release_sha256: str

    @classmethod
    def admit(cls, elf: bytes, manifest: dict) -> "Reference":
        verifier = _local_module("_veyra_cleanup_preservation_reference_checker", ROOT / "checker.py")
        verdict = verifier.verify_image(elf, manifest)
        need(verdict.get("accepted") is True, "reference", "reference image was not accepted",
             reasons=verdict.get("reasons"))
        image = DECODER.parse_elf(elf)
        functions = tuple((f["name"], f["start"], f["end"]) for f in verdict["functions"])
        release = next(f for f in functions if f[0] == "release")
        return cls(verdict["decoded_constants"]["N"], verdict["decoded_constants"]["K"],
                   verdict["frame"]["B"], verdict["frame"]["F"],
                   MappingProxyType(dict(verdict["labels"])), functions,
                   tuple((s.offset, s.vaddr, s.filesz, s.memsz, s.flags, s.align) for s in image.segments),
                   image.entry, hashlib.sha256(elf).hexdigest(),
                   hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                   hashlib.sha256(image.at(release[1], release[2] - release[1], 5)).hexdigest())


class Candidate:
    """Decoded diagnostic bytes under a frozen reference; never execution admission."""
    def __init__(self, reference: Reference, elf: bytes):
        self.reference = reference
        self.sha256 = hashlib.sha256(elf).hexdigest()
        try:
            image = DECODER.parse_elf(elf)
            layout = tuple((s.offset, s.vaddr, s.filesz, s.memsz, s.flags, s.align) for s in image.segments)
            need(layout == reference.layout and image.entry == reference.entry,
                 "candidate_layout", "candidate changed the frozen reference load layout")
            rx = next(s for s in image.segments if s.flags == 5)
            self.code = MappingProxyType({i.pc: i for i in DECODER.decode_bytes(image.at(rx.vaddr, rx.filesz, 5), rx.vaddr)})
        except DECODER.Rejected as exc:
            raise AuditFailure("decode", str(exc)) from exc


@dataclass(frozen=True)
class Case:
    kind: str
    index: int
    count: int
    tag: int | None = None
    outcome: str | None = None

    def evidence(self):
        return dict(kind=self.kind, index=self.index, count=self.count, tag=self.tag, outcome=self.outcome)


def cases(reference: Reference):
    """All scalar/tag points of a conservative invariant envelope, not reachability."""
    for outcome, count in (("success", 0), ("index", 0), ("empty", 0), ("offset", 1)):
        yield Case("base", 0, count, outcome=outcome)
    for index in range(reference.N + 1):
        for count in range(index + 2):
            if index == reference.N:
                yield Case("exit", index, count)
            else:
                for tag in (0, 1):
                    yield Case("full" if tag else "empty", index, count, tag)


@dataclass
class Memory:
    # Addresses are disjoint symbolic regions, not concrete numeric allocations.
    regions: dict[str, tuple[int, int]]
    initial: dict[Address, Any] = field(default_factory=dict)
    writes: dict[Address, Any] = field(default_factory=dict)

    def copy(self):
        return Memory(dict(self.regions), dict(self.initial), dict(self.writes))

    def peek(self, address: Address):
        return self.writes.get(address, self.initial.get(address, Symbol(f"memory:{address.region}:{address.offset}")))

    def check(self, address, pc):
        need(isinstance(address, Address), "model_domain", "memory address is not a region-relative pointer", pc,
             address=describe(address))
        need(address.region in self.regions, "memory_contract", "unmapped symbolic region", pc,
             address=describe(address))
        low, high = self.regions[address.region]
        need(low <= address.offset and address.offset + 8 <= high,
             "memory_contract", "access escapes its admitted region", pc, address=describe(address))
        need(address.offset % 8 == 0, "model_domain", "cleanup audit models aligned eight-byte accesses only", pc,
             address=describe(address))


@dataclass
class Cutpoint:
    reference: Reference
    case: Case
    regs: dict[int, Any]
    sp: Address
    memory: Memory


def cutpoint(reference: Reference, case: Case) -> Cutpoint:
    n, k = reference.N, reference.K
    need(case.kind in ("base", "empty", "full", "exit"), "input", "unknown audit case")
    need(type(case.index) is int and 0 <= case.index <= n and type(case.count) is int
         and 0 <= case.count <= case.index + 1, "input", "case outside invariant scalar envelope")
    need((case.kind == "base" and case.index == 0 and case.tag is None
          and (case.outcome, case.count) in (("success", 0), ("index", 0), ("empty", 0), ("offset", 1)))
         or (case.kind == "exit" and case.index == n and case.tag is None and case.outcome is None)
         or (case.kind in ("empty", "full") and case.index < n and type(case.tag) is int
             and case.tag == int(case.kind == "full") and case.outcome is None),
         "input", "case fields disagree")
    memory = Memory({"array": (0, 16 + 16 * n), "provider": (0, 16 + k),
                     "stack": (-16, reference.F)})
    memory.initial.update({Address("array", 0): 1, Address("array", 8): 0,
                           Address("provider", 0): int(case.kind == "full"), Address("provider", 8): 0})
    for index in range(n):
        tag = 0 if index < case.index else Symbol(f"suffix_tag_{index}", "0|1")
        payload = Symbol(f"slot_payload_{index}")
        if index == case.index and case.kind in ("empty", "full"):
            tag = case.tag
            if tag:
                # This distinct region represents the actual payload's provider;
                # its physical provider ordinal is NOT equated with slot index.
                payload = Address("provider", 16)
        memory.initial[Address("array", 16 + 16 * index)] = tag
        memory.initial[Address("array", 24 + 16 * index)] = payload
    regs = {r: Symbol(f"incoming_x{r}") for r in range(31)}
    regs.update({19: Address("array", 0), 20: Address("array", 16),
                 23: Symbol("result"), 24: Symbol("status", "0..3"),
                 25: case.index, 26: case.count, 29: Address("stack", reference.F - 16)})
    if case.kind == "base":
        regs[25] = Symbol("arbitrary_preinitialization_cursor")
        regs[24] = {"success": 0, "index": 1, "empty": 2, "offset": 3}[case.outcome]
        if case.outcome != "success":
            regs[23] = 0
    return Cutpoint(reference, case, regs, Address("stack", 0), memory)


@dataclass
class Expected:
    terminal: str
    regs: dict[int, Any]
    memory: Memory
    retired: int
    array_retired: bool
    reads: set[Address]
    writes: set[Address]


def source_cleanup_step(before: Cutpoint) -> Expected:
    """Source-level cleanup specification, independent of opcodes/PCs/helper effects.

    The input is copied before native execution. Count is a supplied ghost ledger;
    all unchanged symbolic words and values remain the same universal parameters.
    """
    case = before.case
    memory = before.memory.copy()
    # x21 is a temporary extracted owner; caller-saved scratch and LR may change.
    preserved = (18, 19, 20, 22, 23, 24, 27, 28, 29)
    regs = {r: before.regs[r] for r in preserved}
    reads, writes = set(), set()
    retired = case.count
    if case.kind == "base":
        # Initialization has no call, so its complete register effect is checked.
        regs = dict(before.regs)
        regs[25] = 0
        return Expected("loop", regs, memory, retired, False, reads, writes)
    if case.index < before.reference.N:
        tag = Address("array", 16 + 16 * case.index)
        reads.add(tag)
        if case.tag:
            payload = Address("array", tag.offset + 8)
            pointer = memory.peek(payload)
            header = Address(pointer.region, pointer.offset - 16)
            counter = Address(pointer.region, pointer.offset - 8)
            reads.update((payload, counter))
            writes.update((tag, header, counter))
            memory.writes.update({tag: 0, header: 0, counter: 1})
            retired += 1
        regs.update({25: case.index + 1, 26: retired})
        return Expected("loop", regs, memory, retired, False, reads, writes)
    # Array retirement is permitted at the all-empty cutpoint only.
    for index in range(before.reference.N):
        need(memory.peek(Address("array", 16 + 16 * index)) == 0,
             "input", "exit premise lacks the all-empty prefix")
    live, count = Address("array", 0), Address("array", 8)
    reads.add(count)
    writes.update((live, count))
    memory.writes.update({live: 0, count: 1})
    regs.update({0: before.regs[23], 1: before.regs[24], 2: case.count,
                 25: case.index, 26: case.count})
    return Expected("epilogue", regs, memory, retired, True, reads, writes)


@dataclass
class Call:
    return_pc: int
    sp: Address
    fp: Any
    preserved: tuple[Any, ...]
    initialized: set[Address] = field(default_factory=set)


class Machine:
    """Narrow instruction semantics plus an independent memory-lifetime observer.

    observe_lifetimes=False exists only for a regression demonstrating that equal
    final states can conceal a release-before-tag-clear violation. audit_case
    always enables observation and never exposes this switch as admission.
    """
    def __init__(self, candidate: Candidate, before: Cutpoint, *, observe_lifetimes=True):
        self.candidate, self.reference, self.before = candidate, candidate.reference, before
        self.regs, self.sp, self.memory = dict(before.regs), before.sp, before.memory.copy()
        self.pc = self.reference.labels["cleanup_entry" if before.case.kind == "base" else "loop"]
        self.flags = None
        self.calls: list[Call] = []
        self.trace: list[int] = []
        self.accesses: list[tuple[str, Address]] = []
        self.observe_lifetimes = observe_lifetimes
        self.payload_read = False
        self.extracted = False
        self.retired = before.case.count
        self.provider_retired = False
        self.array_retired = False

    def get(self, register, *, stack=False):
        return self.sp if register == 31 and stack else 0 if register == 31 else self.regs[register]

    def put(self, register, value, *, stack=False):
        if register == 31 and stack:
            need(isinstance(value, Address) and value.region == "stack" and -16 <= value.offset <= 0
                 and value.offset % 16 == 0, "memory_contract", "SP exceeds aligned retained helper credit", self.pc,
                 value=describe(value))
            self.sp = value
        elif register != 31:
            self.regs[register] = value

    def arithmetic(self, left, right, *, subtract=False, flags=False):
        op = "sub" if subtract else "add"
        if isinstance(left, Address) and type(right) is int and not flags:
            return Address(left.region, left.offset - right if subtract else left.offset + right)
        if type(left) is int and type(right) is int:
            raw = left - right if subtract else left + right
            value = raw & U64
            if flags:
                negative, zero = bool(value >> 63), value == 0
                carry = left >= right if subtract else raw > U64
                overflow = bool(((left ^ right) & (left ^ value) if subtract else
                                 (~(left ^ right) & (left ^ value))) & (1 << 63))
                self.flags = negative, zero, carry, overflow
            return value
        need(not flags, "model_domain", "branch flags depend on an opaque symbolic value", self.pc)
        if right == 0:
            return left
        return Expression(op, left, right)

    def condition(self, condition):
        need(self.flags is not None, "model_domain", "conditional branch has no established NZCV", self.pc)
        n, z, c, v = self.flags
        value = (z, c, n, v, c and not z, n == v, n == v and not z, True)[condition >> 1]
        return not value if condition & 1 and condition != 15 else value

    def _lifetime_access(self, kind, address):
        if not self.observe_lifetimes or address.region == "stack":
            return
        case = self.before.case
        if address.region == "array":
            need(not self.array_retired, "memory_contract", "access after array retirement", self.pc)
            if address.offset < 16:
                need(not self.extracted and all(self.memory.peek(Address("array", 16 + 16 * i)) == 0
                     for i in range(self.reference.N)), "memory_contract", "array provider accessed before all slots are Empty", self.pc)
            elif kind == "read" and (address.offset - 16) % 16 == 8:
                tag = Address("array", address.offset - 8)
                need(self.memory.peek(tag) == 1, "memory_contract", "read of inactive or unproved slot payload", self.pc)
                self.payload_read = True
        elif address.region == "provider":
            current_tag = Address("array", 16 + 16 * case.index)
            need(self.extracted and not self.provider_retired and self.memory.peek(current_tag) == 0, "memory_contract",
                 "provider access lacks an extracted live owner", self.pc, address=describe(address))
        else:
            raise AuditFailure("memory_contract", "access outside current ownership footprint", self.pc)

    def access(self, kind: str, address, value=None):
        self.memory.check(address, self.pc)
        if address.region == "stack":
            need(address.offset >= self.sp.offset, "memory_contract", "stack access below allocated SP", self.pc,
                 address=describe(address))
            if self.calls:
                need(address.offset + 8 <= self.calls[-1].sp.offset,
                     "memory_contract", "helper accesses a caller stack home", self.pc, address=describe(address))
                if kind == "read":
                    need(address in self.calls[-1].initialized, "memory_contract",
                         "helper reads an uninitialized frame word", self.pc, address=describe(address))
                else:
                    self.calls[-1].initialized.add(address)
        self._lifetime_access(kind, address)
        self.accesses.append((kind, address))
        if kind == "read":
            return self.memory.peek(address)
        old = self.memory.peek(address)
        case = self.before.case
        current_tag = Address("array", 16 + 16 * case.index)
        if self.observe_lifetimes and address.region == "array" and address.offset >= 16 and (address.offset - 16) % 16 == 0:
            need(address == current_tag and value == 0, "memory_contract",
                 "cleanup tag store does not clear the current slot", self.pc,
                 address=describe(address), value=describe(value))
        self.memory.writes[address] = value
        if address == current_tag and old == 1 and value == 0:
            self.extracted = True
        for region in ("provider", "array"):
            if address.region == region and address.offset in (0, 8):
                if self.memory.peek(Address(region, 0)) == 0 and self.memory.peek(Address(region, 8)) == 1:
                    if region == "provider" and not self.provider_retired:
                        self.provider_retired = True
                        self.extracted = False
                        self.retired += 1
                    if region == "array":
                        self.array_retired = True

    def step(self, ins):
        self.trace.append(ins.pc)
        next_pc = ins.pc + 4
        op = ins.op
        if op == "movz":
            self.put(ins.rd, (ins.imm << ins.shift) & U64)
        elif op == "movk":
            old = self.get(ins.rd)
            need(type(old) is int, "model_domain", "MOVK into opaque symbolic bits", ins.pc)
            self.put(ins.rd, (old & ~(0xffff << ins.shift)) | (ins.imm << ins.shift))
        elif op == "mov_reg":
            self.put(ins.rd, self.get(ins.rm))
        elif op in ("add_imm", "sub_imm", "add_reg", "sub_reg", "add_ext", "sub_ext"):
            immediate, extended = op.endswith("imm"), op.endswith("ext")
            left = self.get(ins.rn, stack=immediate or extended)
            right = ins.imm if immediate else self.get(ins.rm)
            if not immediate and ins.shift:
                need(type(right) is int, "model_domain", "shift of opaque symbolic value", ins.pc)
                right = (right << ins.shift) & U64
            value = self.arithmetic(left, right, subtract=op.startswith("sub"), flags=ins.flags)
            self.put(ins.rd, value, stack=(immediate or extended) and not ins.flags)
        elif op in ("ldr", "ldur", "str", "stur"):
            need(ins.width == 64, "model_domain", "unsupported cleanup access width", ins.pc)
            address = self.arithmetic(self.get(ins.rn, stack=True), ins.imm)
            if op in ("ldr", "ldur"):
                self.put(ins.rd, self.access("read", address))
            else:
                self.access("write", address, self.get(ins.rd))
        elif op in ("stp", "ldp"):
            need(ins.width == 64, "model_domain", "unsupported pair width", ins.pc)
            base = self.get(ins.rn, stack=True)
            if ins.mode == "pre":
                base = self.arithmetic(base, ins.imm)
                self.put(ins.rn, base, stack=True)
            address = self.arithmetic(base, ins.imm if ins.mode == "offset" else 0)
            for register, displacement in ((ins.rd, 0), (ins.rt2, 8)):
                at = self.arithmetic(address, displacement)
                if op == "ldp":
                    self.put(register, self.access("read", at))
                else:
                    self.access("write", at, self.get(register))
            if ins.mode == "post":
                self.put(ins.rn, self.arithmetic(base, ins.imm), stack=True)
        elif op in ("b", "b_cond", "cbz", "cbnz"):
            taken = True
            if op == "b_cond":
                taken = self.condition(ins.cond)
            elif op in ("cbz", "cbnz"):
                value = self.get(ins.rd)
                need(type(value) is int, "model_domain", "compare branch depends on opaque bits", ins.pc)
                taken = (value == 0) == (op == "cbz")
            if taken:
                next_pc = ins.target
        elif op == "bl":
            if self.observe_lifetimes:
                need(not self.payload_read or self.extracted or self.provider_retired,
                     "memory_contract", "call crosses an uncleared slot ownership commit", ins.pc)
            self.calls.append(Call(next_pc, self.sp, self.regs[29], tuple(self.regs[r] for r in range(18, 30))))
            self.regs[30] = next_pc
            next_pc = ins.target
        elif op == "ret":
            target = self.get(ins.rn)
            need(bool(self.calls), "control", "RET without an actual BL", ins.pc)
            call = self.calls[-1]
            need(type(target) is int and target == call.return_pc,
                 "control", "helper RET does not reach its actual return address", ins.pc,
                 target=describe(target), expected=call.return_pc)
            need(self.regs[30] == call.return_pc, "memory_contract", "helper fails LR restoration", ins.pc)
            need(self.sp == call.sp and self.regs[29] == call.fp,
                 "memory_contract", "helper fails SP/FP restoration", ins.pc)
            need(tuple(self.regs[r] for r in range(18, 30)) == call.preserved,
                 "memory_contract", "helper fails callee-preserved register restoration", ins.pc)
            self.calls.pop()
            next_pc = target
        elif op == "nop":
            pass
        else:
            raise AuditFailure("model_domain", f"unsupported cleanup instruction {op}", ins.pc)
        self.pc = next_pc
        need(self.regs[28] == self.before.regs[28], "memory_contract",
             "reserved x28 changes at an instruction boundary", ins.pc)

    def run(self, max_steps=160):
        labels = self.reference.labels
        helper_extents = [(start, end) for name, start, end in self.reference.functions if name != "main"]
        for _ in range(max_steps):
            if self.trace and self.pc in (labels["loop"], labels["epilogue"]):
                need(not self.calls, "control", "cutpoint reached with an unreturned helper call", self.pc)
                return "loop" if self.pc == labels["loop"] else "epilogue"
            need(labels["cleanup_entry"] <= self.pc < labels["epilogue"]
                 or any(start <= self.pc < end for start, end in helper_extents),
                 "control", "actual control edge leaves the audit region", self.pc)
            need(self.pc in self.candidate.code, "control", "actual control edge has no instruction", self.pc)
            self.step(self.candidate.code[self.pc])
        raise AuditFailure("control", "instruction limit reached before a cleanup cutpoint", self.pc, limit=max_steps)


def compare(before: Cutpoint, expected: Expected, machine: Machine, terminal: str, *, lifetimes=True):
    need(terminal == expected.terminal, "correspondence", "wrong cleanup successor", machine.pc,
         expected=expected.terminal, actual=terminal)
    need(machine.sp == before.sp, "correspondence", "cleanup changes SP", machine.pc)
    for register, value in expected.regs.items():
        need(machine.regs[register] == value, "correspondence", f"x{register} disagrees with source cleanup step",
             machine.pc, field=f"x{register}", expected=describe(value), actual=describe(machine.regs[register]))
    # All words outside the helper's private, deallocated 16-byte frame agree.
    for address in sorted(set(machine.memory.writes) | set(expected.memory.writes), key=lambda a: (a.region, a.offset)):
        if address.region == "stack" and -16 <= address.offset < 0:
            continue
        actual, value = machine.memory.peek(address), expected.memory.peek(address)
        need(actual == value, "correspondence", "memory disagrees with source cleanup step", machine.pc,
             address=describe(address), expected=describe(value), actual=describe(actual))
    for kind, address in machine.accesses:
        if address.region != "stack":
            allowed = expected.reads if kind == "read" else expected.writes
            need(address in allowed, "correspondence", "unexpected external memory access", machine.pc,
                 access=kind, address=describe(address))
    if lifetimes:
        need(machine.retired == expected.retired and machine.array_retired == expected.array_retired
             and not machine.extracted, "correspondence", "retirement ledger or outstanding owner disagrees",
             machine.pc, expected_count=expected.retired, actual_count=machine.retired,
             expected_array_retired=expected.array_retired, actual_array_retired=machine.array_retired)


def audit_case(candidate: Candidate, case: Case) -> dict:
    before = cutpoint(candidate.reference, case)
    expected = source_cleanup_step(before)
    machine = Machine(candidate, before)
    try:
        terminal = machine.run()
        compare(before, expected, machine, terminal)
        return dict(status="passed", instructions=len(machine.trace), visited_pcs=sorted(set(machine.trace)))
    except AuditFailure as exc:
        exc.witness.update(case=case.evidence(), candidate_sha256=candidate.sha256,
                           executed_instructions=len(machine.trace), trace=machine.trace[-40:])
        raise


def audit_candidate(candidate: Candidate) -> dict:
    counts = dict(base=0, empty=0, full=0, exit=0)
    visited, instructions = set(), 0
    for case in cases(candidate.reference):
        result = audit_case(candidate, case)
        counts[case.kind] += 1
        instructions += result["instructions"]
        visited.update(result["visited_pcs"])
    return dict(status="passed", cases=sum(counts.values()), obligations=counts,
                interpreted_instructions=instructions, visited_pcs=sorted(visited))


def implementation_hashes():
    # The source oracle is in this file. Reference admission dependencies are
    # recorded separately in the same inventory; they do not supply step effects.
    paths = ("cleanup_preservation.py", "cleanup_preservation_tests.py", "CLEANUP_PRESERVATION.md",
             "checker.py", "native_flow.py", "../spike/checker.py", "emitter.py", "../spike/emitter.py")
    return {path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest() for path in paths}
