# R1 revised checker: native_owner/native_flow.py

Part 07; payload lines 1–350. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 40638; source SHA-256: `82475e11408e11c754a607fe92d8163d12361e87d225b9a0aa35dfd99b7fbfd9`.

Payload encoding: utf-8; payload bytes in this part: 16430; payload SHA-256: `cef10531db3342469ca5d6319122172f2be5309c96e3003d31c0f5e1ad8a91d6`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
"""Decoded-instruction abstract execution for the closed ownership profile.

This is deliberately not a general IR, source evaluator, or formal proof. The
caller validates the exact entry/return scaffolds; this module derives body
values, memory effects and CFG successors from the decoded Instructions. The
only cyclic abstraction is an induction hypothesis with separately checked base,
Empty/Full back edges and exit. No concrete slot array is unrolled.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import copy
from typing import Any

U64 = (1 << 64) - 1


class FlowRejected(ValueError):
    pass


def require(ok: bool, message: str, pc: int | None = None) -> None:
    if not ok:
        location = f" at {pc:#x}" if pc is not None else ""
        raise FlowRejected(f"semantic_flow{location}: {message}")


@dataclass(frozen=True)
class Term:
    symbol: str
    delta: int = 0

    def plus(self, amount: int) -> "Term":
        return Term(self.symbol, self.delta + amount)

    def text(self) -> str:
        return self.symbol if self.delta == 0 else f"{self.symbol}{self.delta:+d}"


@dataclass(frozen=True)
class Fact:
    kind: str
    term: Term | None = None
    lower: int = 0
    upper: int = U64
    owner: str | None = None
    anchor: str | None = None
    extent: int | None = None
    index: Term | None = None
    offset: "Fact | None" = None


def number(value: int) -> Fact:
    return Fact("scalar", Term("constant", value), value, value)


def exact(fact: Fact | None, value: int) -> bool:
    return fact is not None and fact.kind == "scalar" and fact.lower == fact.upper == value


@dataclass
class State:
    regs: dict[int, Fact]
    sp: Fact
    fp: Fact
    tags: dict[Term, str] = field(default_factory=dict)
    homes: dict[int, Fact | None] = field(default_factory=dict)
    owner: str | None = None
    owner_slot: Term | None = None
    anchor: str | None = None
    ptr_origin: Fact | None = None
    cursor: Term | None = None
    candidate: Term | None = None
    pending_put: Term | None = None
    flags: tuple[Fact, int] | None = None
    retired: Term = field(default_factory=lambda: Term("constant", 0))
    prefix: Term = field(default_factory=lambda: Term("constant", 0))
    array_retired: bool = False
    credit: int = 16
    outcome: str = "success"
    events: list[dict] = field(default_factory=list)
    seen: set[int] = field(default_factory=set)

    def clone(self) -> "State":
        return copy.deepcopy(self)

    def event(self, rule: str, pc: int, **facts: Any) -> None:
        self.events.append(dict(rule=rule, pc=pc, **facts))


@dataclass
class HelperEffect:
    name: str
    start: int
    frame: int
    clobbers: tuple[int, ...]
    outputs: dict[int, int | Term]
    reads: tuple[str, ...]
    writes: tuple[str, ...]
    accesses: list[dict]
    preserves_slot_cells: bool
    retires_unique_provider: bool
    preserved_registers: tuple[int, ...]

    def evidence(self) -> dict:
        return dict(name=self.name, frame=self.frame, clobbers=list(self.clobbers),
                    reads=list(self.reads), writes=list(self.writes), accesses=self.accesses,
                    outputs={str(r): v if type(v) is int else v.text() for r, v in self.outputs.items()},
                    preserves_slot_cells=self.preserves_slot_cells,
                    retires_unique_provider=self.retires_unique_provider,
                    preserved_registers=list(self.preserved_registers),
                    derivation="decoded helper execution, symbolic inputs, concrete accesses and final register comparison")


def helper_effect(code: list[Any], function: dict) -> HelperEffect:
    """Evaluate every helper instruction, including its real stack save/restore.

    Provider fields are symbolic inputs, not assumed final stores. The closed
    release precondition is applied at calls only after the resulting expression
    live=0,count=old_count+1 has been derived here.
    """
    name, start, end = function["name"], function["start"], function["end"]
    body = [ins for ins in code if start <= ins.pc < end]
    incoming = {r: Term(f"in_x{r}") for r in range(31)}
    regs: dict[int, int | Term] = dict(incoming)
    sp: int | Term = Term("in_sp")
    provider = {Term("in_x0", -16): Term("provider_live"),
                Term("in_x0", -8): Term("provider_count")}
    memory: dict[Term, int | Term] = dict(provider)
    accesses: list[dict] = []
    frame = 0
    returned = False

    def get(reg: int, stack=False):
        return sp if reg == 31 and stack else (0 if reg == 31 else regs[reg])

    def add(value, amount):
        return value + amount if type(value) is int else value.plus(amount)

    def address(base: int, displacement: int, pc: int) -> Term:
        result = add(get(base, True), displacement)
        require(isinstance(result, Term), "helper address lost pointer provenance", pc)
        if result.symbol == "in_sp":
            require(-frame <= result.delta <= -8 and result.delta % 8 == 0,
                    "helper accesses outside its allocated frame", pc)
        else:
            require(result in provider, "helper accesses outside its own frame/provider header", pc)
        return result

    def access(addr: Term, kind: str, pc: int, value=None):
        field_name = ("stack" + str(addr.delta) if addr.symbol == "in_sp" else
                      "provider_live" if addr.delta == -16 else "provider_count")
        accesses.append(dict(pc=pc, kind=kind, field=field_name,
                             value=value if type(value) is int or value is None else value.text()))
        if kind == "write":
            memory[addr] = value
        else:
            require(addr in memory, "helper reads uninitialized frame memory", pc)
            return memory[addr]

    for ins in body:
        require(not returned, "helper has unexplained instructions after return", ins.pc)
        op = ins.op
        if op == "movz":
            if ins.rd != 31:
                regs[ins.rd] = ins.imm << ins.shift
        elif op == "mov_reg":
            if ins.rd != 31:
                regs[ins.rd] = get(ins.rm)
        elif op in ("add_imm", "sub_imm") and not ins.flags:
            value = add(get(ins.rn, True), ins.imm if op == "add_imm" else -ins.imm)
            if ins.rd == 31:
                sp = value
            else:
                regs[ins.rd] = value
        elif op in ("stp", "ldp"):
            require(ins.rn == 31 and ins.width == 64, "helper pair access is not an eight-byte pair through SP", ins.pc)
            if ins.mode == "pre":
                sp = add(sp, ins.imm)
            require(isinstance(sp, Term) and sp.symbol == "in_sp", "helper SP provenance changed", ins.pc)
            frame = max(frame, -sp.delta)
            displacement = ins.imm if ins.mode == "offset" else 0
            for reg, delta in ((ins.rd, displacement), (ins.rt2, displacement + 8)):
                addr = address(31, delta, ins.pc)
                if op == "stp":
                    access(addr, "write", ins.pc, get(reg))
                else:
                    loaded = access(addr, "read", ins.pc)
                    if reg != 31:
                        regs[reg] = loaded
            if ins.mode == "post":
                sp = add(sp, ins.imm)
        elif op in ("ldr", "ldur", "str", "stur"):
            require(ins.width == 64, "helper access is not eight bytes", ins.pc)
            addr = address(ins.rn, ins.imm, ins.pc)
            if op in ("str", "stur"):
                access(addr, "write", ins.pc, get(ins.rd))
            else:
                loaded = access(addr, "read", ins.pc)
                if ins.rd != 31:
                    regs[ins.rd] = loaded
        elif op == "ret":
            require(get(ins.rn) == incoming[30], "helper returns through changed LR", ins.pc)
            returned = True
        elif op == "nop":
            pass
        else:
            require(False, f"unsupported helper transfer {op}", ins.pc)
    require(returned and sp == Term("in_sp") and regs[29] == incoming[29]
            and regs[30] == incoming[30], "helper fails SP/FP/LR restoration", start)
    clobbers = tuple(r for r in range(31) if regs[r] != incoming[r])
    preserved = tuple(r for r in range(31) if r not in clobbers)
    require(all(r in preserved for r in range(18, 30)), "helper clobbers bank/floor/reserved/FP context", start)
    external = [a for a in accesses if not a["field"].startswith("stack")]
    reads = tuple(a["field"] for a in external if a["kind"] == "read")
    writes = tuple(a["field"] + "=" + str(a["value"]) for a in external if a["kind"] == "write")
    retires = memory[Term("in_x0", -16)] == 0 and memory[Term("in_x0", -8)] == Term("provider_count", 1)
    if name == "clobber":
        require(not external, "clobber helper reads/writes provider memory", start)
    else:
        require(name == "release" and retires, "helper did not derive live=0/count=old_count+1", start)
        require(reads == ("provider_count",) and len(writes) == 2,
                "release helper has extra or missing provider accesses", start)
    return HelperEffect(name, start, frame, clobbers, {r: regs[r] for r in clobbers}, reads, writes,
                        accesses, True, retires, preserved)


class NativeFlow:
    def __init__(self, code: list[Any], labels: dict[str, int], functions: list[dict], N: int, K: int, F: int):
        self.code = {ins.pc: ins for ins in code}
        self.labels, self.N, self.K, self.F = labels, N, K, F
        self.helpers = {f["start"]: helper_effect(code, f) for f in functions[1:]}
        self.main_end = functions[0]["end"]
        self.arena = Fact("arena", Term("A"))
        self.slots = Fact("slots", Term("A", 16), extent=N)
        self.fp = Fact("frame", Term("entry_SP", -16))
        self.sp = Fact("stack", Term("entry_SP", -F))
        self.floor = Fact("entry", Term("entry_x28"))
        self.visited: set[int] = set()
        self.edges: set[tuple[int, int, str]] = set()
        self.roles = {72: "view_base", 80: "view_length", 88: "ptr"}
        self.result_token = Fact("outcome_result", Term("joined_result"))
        self.status_token = Fact("outcome_status", Term("joined_status"), 0, 3)

    def get(self, s: State, reg: int, stack=False) -> Fact:
        if reg == 31:
            return s.sp if stack else number(0)
        return s.regs.get(reg, Fact("unknown"))

    def set(self, s: State, reg: int, value: Fact, stack=False) -> None:
        if reg == 31:
            if stack:
                s.sp = value
        else:
            s.regs[reg] = value

    def live(self, s: State, value: Fact, pc: int) -> None:
        require(s.owner is not None and value.owner == s.owner and s.anchor is not None
                and value.anchor == s.anchor and value.extent == self.K,
                "stale or mismatched view/Ptr provenance", pc)

    def weaken(self, s: State, pc: int, cause: str) -> None:
        require(s.anchor is not None and s.owner is not None, "view weakening lacks an active owner/anchor", pc)
        anchor = s.anchor
        regs = [r for r, f in s.regs.items() if f.anchor == anchor]
        homes = [o for o, f in s.homes.items() if f is not None and f.anchor == anchor]
        for reg in regs:
            s.regs.pop(reg)
        for offset in homes:
            s.homes[offset] = None
        s.anchor, s.ptr_origin = None, None
        s.event("end_view_weakening", pc, cause=cause, invalidated_registers=regs, invalidated_homes=homes)

    def context(self, s: State, pc: int) -> None:
        require(s.regs.get(19) == self.arena and s.regs.get(20) == self.slots,
                "cleanup/call context lost actual x19 arena or x20 slot base", pc)
        require(s.regs.get(29) == self.fp and s.sp == self.sp and s.regs.get(28) == self.floor
                and s.credit == 16, "cleanup/call context lost FP/SP/floor/credit", pc)
        require(s.regs.get(18) == Fact("entry", Term("entry_x18"))
                and s.regs.get(27) == Fact("entry", Term("entry_x27")),
                "reserved entry registers changed", pc)

    def value_add(self, s: State, left: Fact, amount: int, pc: int) -> Fact:
        require(left.kind == "scalar" and left.term is not None,
                "arithmetic reads a value without scalar provenance", pc)
        upper = left.upper
        if left.term.symbol == "c":
            cursor = s.regs.get(25)
            if cursor is not None and cursor.term is not None and cursor.term.symbol == "i":
                # Relational induction hypothesis c<=i+1, retained through the
                # guard; never reset an incremented count to the interval [0,N].
                upper = min(upper, cursor.upper - cursor.term.delta + 1 + left.term.delta)
        require(0 <= left.lower + amount <= upper + amount <= U64,
                "scalar arithmetic can wrap", pc)
        value = replace(left, term=left.term.plus(amount), lower=left.lower + amount, upper=upper + amount)
        if left.term.symbol == "c":
            s.event("count_arithmetic", pc, input=left.term.text(), output=value.term.text(),
                    upper_before=upper, upper_after=value.upper, relation="c<=i+1")
        return value

    def memory(self, s: State, ins: Any) -> None:
        base = self.get(s, ins.rn, True)
        load = ins.op in ("ldr", "ldur")
        value = self.get(s, ins.rd)
        require(ins.width == 64, "memory transfer is not eight bytes", ins.pc)
        if base == self.fp:
            offset = -ins.imm
            require(offset in self.roles, "body frame access is not a typed home", ins.pc)
            role = self.roles[offset]
            if load:
                fact = s.homes.get(offset)
                require(fact is not None, "reload reads an inactive or uninitialized typed home", ins.pc)
                self.live(s, fact, ins.pc)
                require(fact.kind == role, "reload home role mismatch", ins.pc)
                self.set(s, ins.rd, fact)
                s.event("typed_reload", ins.pc, register=ins.rd, fp_distance=offset, role=role,
                        offset_version=fact.offset.term.text() if fact.offset else None)
            else:
                require(value.kind == role, "spill register/home role mismatch", ins.pc)
                self.live(s, value, ins.pc)
                require(offset not in s.homes, "typed home overwritten without a new proof lifetime", ins.pc)
                s.homes[offset] = value
                s.event("typed_spill", ins.pc, register=ins.rd, fp_distance=offset, role=role,
                        offset_version=value.offset.term.text() if value.offset else None)
            return
        if base.kind == "slot":
            index = base.index
            require(index is not None and not s.array_retired, "slot access lacks live array authority", ins.pc)
            tag = s.tags.get(index, "Unknown")
            if load and ins.imm == 0:
                require(s.cursor is None, "tag read opens a second cursor", ins.pc)
                s.cursor = index
                self.set(s, ins.rd, Fact("tag", Term("tag:" + index.text()),
                                        0 if tag != "Full" else 1, 1 if tag != "Empty" else 0, index=index))
            elif load and ins.imm == 8:
                require(tag == "Full" and s.cursor == index and s.owner is None and s.candidate is None,
                        "payload load lacks a Full cursor or duplicates an owner", ins.pc)
                s.candidate = index
                self.set(s, ins.rd, Fact("candidate", owner="buffer:" + index.text(), extent=self.K, index=index))
                s.event("payload_candidate", ins.pc, register=ins.rd, index=index.text(), authority=False)
            elif not load and ins.imm == 0 and exact(value, 0):
                require(tag == "Full" and s.cursor == index and s.candidate == index and s.owner is None,
                        "tag clear lacks the matching Full payload candidate", ins.pc)
                owner = "buffer:" + index.text()
                s.owner, s.owner_slot = owner, index
                s.tags[index] = "Empty"
                s.cursor, s.candidate = None, None
                for reg, fact in list(s.regs.items()):
                    if fact.kind == "candidate" and fact.index == index:
                        s.regs[reg] = replace(fact, kind="owner")
<!-- PAYLOAD END -->
````
