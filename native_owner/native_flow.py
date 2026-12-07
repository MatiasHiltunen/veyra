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
                s.event("tag_clear_transfers_unique_owner", ins.pc, owner=owner, index=index.text(),
                        provider_live=1, provider_release_count=0, initialized=[0, self.K])
            elif not load and ins.imm == 8:
                require(tag == "Empty" and value.kind == "owner" and value.owner == s.owner
                        and s.anchor is None and s.cursor is None and index == s.owner_slot,
                        "put payload lacks its exact Empty slot/unique owner or retains a view", ins.pc)
                require(all(f is None for f in s.homes.values()), "put retains active spilled rights", ins.pc)
                s.pending_put, s.cursor = index, index
                s.event("put_payload_inactive_until_tag_commit", ins.pc, owner=s.owner, index=index.text())
            elif not load and ins.imm == 0 and exact(value, 1):
                require(s.pending_put == index and s.cursor == index and tag == "Empty"
                        and s.owner is not None and s.anchor is None, "put tag commit lacks its payload/owner", ins.pc)
                owner = s.owner
                s.tags[index] = "Full"
                s.owner, s.owner_slot, s.pending_put, s.cursor = None, None, None, None
                for reg in [r for r, f in s.regs.items() if f.owner == owner]:
                    s.regs.pop(reg)
                s.event("put_tag_commit_moves_owner_to_slot", ins.pc, index=index.text())
            else:
                require(False, "slot transfer has wrong field or tag value", ins.pc)
            return
        if load and base.kind == "ptr":
            self.live(s, base, ins.pc)
            require(base.offset is not None and base.offset == s.ptr_origin and ins.imm == 0
                    and base.offset.lower >= 0 and base.offset.upper + 8 <= self.K,
                    "read lacks retained bounded immutable offset", ins.pc)
            pieces = [f for f in s.regs.values() if f.anchor == s.anchor]
            require(any(f.kind == "view_base" and f.owner == s.owner for f in pieces)
                    and any(f.kind == "view_length" and f.extent == self.K for f in pieces),
                    "read lacks reconstructed matching view pieces", ins.pc)
            self.set(s, ins.rd, Fact("read_result", Term("read(" + base.offset.term.text() + ")")))
            s.event("authorized_native_read", ins.pc, register=ins.rn, destination=ins.rd, width=8,
                    offset_version=base.offset.term.text(), initialized=[0, self.K])
            return
        require(False, "memory transfer lacks frame/slot/live-Ptr provenance", ins.pc)

    def call(self, s: State, ins: Any) -> None:
        helper = self.helpers.get(ins.target)
        require(helper is not None, "BL target is not a decoded admitted helper entry", ins.pc)
        self.context(s, ins.pc)
        require(helper.frame <= s.credit and s.cursor is None and s.candidate is None and s.pending_put is None,
                "call exceeds credit or crosses an open ownership commit", ins.pc)
        s.regs[30] = number(ins.pc + 4)
        if helper.retires_unique_provider:
            argument = self.get(s, 0)
            require(s.anchor is None, "release retains an active view", ins.pc)
            if argument.kind == "owner":
                require(argument.owner == s.owner and s.owner is not None,
                        "release argument lacks the unique outstanding owner", ins.pc)
                retired_owner = s.owner
                s.owner, s.owner_slot = None, None
                s.retired = s.retired.plus(1)
                for reg in [r for r, f in s.regs.items() if f.owner == retired_owner]:
                    s.regs.pop(reg)
                for offset, fact in s.homes.items():
                    if fact is not None and fact.owner == retired_owner:
                        s.homes[offset] = None
                s.event("concrete_provider_retirement", ins.pc, owner=retired_owner,
                        live_transition=[1, 0], release_count_transition=[0, 1], retired=s.retired.text(),
                        helper_target=ins.target, writes=list(helper.writes))
            elif argument == self.slots:
                cursor = s.regs.get(25)
                require(s.owner is None and not s.array_retired and cursor is not None
                        and cursor.kind == "scalar" and cursor.lower == cursor.upper == self.N
                        and cursor.term == s.prefix,
                        "array retirement lacks the actual all-empty prefix exit", ins.pc)
                s.array_retired = True
                s.event("array_provider_retirement", ins.pc, prefix=s.prefix.text(), bound=self.N,
                        live_transition=[1, 0], release_count_transition=[0, 1])
            else:
                require(False, "release x0 is not an owned provider base (tag may still own payload)", ins.pc)
        else:
            require(not helper.reads and not helper.writes and helper.preserves_slot_cells,
                    "ordinary helper has unproved arena effects", ins.pc)
        for reg, output in helper.outputs.items():
            if type(output) is int:
                s.regs[reg] = number(output)
            elif output == Term("provider_count", 1) and helper.retires_unique_provider:
                s.regs[reg] = number(1)
            else:
                s.regs.pop(reg, None)
        s.event("decoded_helper_call", ins.pc, target=ins.target, helper=helper.name,
                clobbered_registers=list(helper.clobbers), frame=helper.frame,
                preserved_typed_homes=sorted(o for o, f in s.homes.items() if f is not None))

    def transfer(self, s: State, ins: Any) -> list[tuple[int, State]]:
        self.visited.add(ins.pc)
        require(ins.pc not in s.seen, "unexpected CFG cycle outside the discharged loop back edge", ins.pc)
        s.seen.add(ins.pc)
        op = ins.op
        if ins.pc == self.labels["fail_offset"]:
            offsets = [f for f in s.regs.values() if f.kind == "scalar" and f.term == Term("O@entry")]
            require(offsets and all(f.lower > self.K - 8 for f in offsets) and s.owner is not None
                    and s.anchor is not None and not s.homes and s.ptr_origin is None,
                    "offset-failure cutpoint invariants are not established", ins.pc)
            s.outcome = "offset"
            self.weaken(s, ins.pc, "checked offset-failure edge with no escaping home/Ptr")
        elif ins.pc == self.labels["fail_index"]:
            indices = [f for f in s.regs.values() if f.kind == "scalar" and f.term == Term("I@entry")]
            require(indices and all(f.lower >= self.N for f in indices) and s.owner is None,
                    "index-failure cutpoint invariants are not established", ins.pc)
            s.outcome = "index"
        elif ins.pc == self.labels["fail_empty"]:
            require(s.tags.get(Term("I@entry")) == "Empty" and s.cursor is None and s.owner is None,
                    "Empty-failure cutpoint invariants are not established", ins.pc)
            s.outcome = "empty"
        if op == "mov_reg":
            source = self.get(s, ins.rm)
            if ins.pc == self.labels["view"]:
                require(source.kind == "owner" and source.owner == s.owner and s.owner is not None
                        and s.anchor is None and s.cursor is None,
                        "view opening lacks a cleared-slot initialized owner", ins.pc)
                s.anchor = "view@" + str(ins.pc)
                source = Fact("view_base", owner=s.owner, anchor=s.anchor, extent=self.K)
                s.event("open_read_view", ins.pc, source_register=ins.rm, destination=ins.rd,
                        anchor=s.anchor, extent=self.K)
            self.set(s, ins.rd, source)
        elif op == "movz":
            value = number(ins.imm << ins.shift)
            if ins.pc == self.labels["view"] + 4:
                require(s.anchor is not None and exact(value, self.K),
                        "view length does not match the initialized owner extent", ins.pc)
                value = Fact("view_length", owner=s.owner, anchor=s.anchor, extent=self.K)
            self.set(s, ins.rd, value)
            if ins.pc == self.labels["overwrite_offset"]:
                ptr = s.homes.get(88)
                require(ptr is not None and ptr.kind == "ptr" and ptr.offset is not None
                        and ptr.offset.term == Term("O@entry"), "scalar overwrite lost the spilled Ptr dependency", ins.pc)
                s.event("physical_register_reuse", ins.pc, register=ins.rd,
                        new_value=ins.imm << ins.shift, retained_ptr_version=ptr.offset.term.text())
        elif op in ("add_imm", "sub_imm"):
            left = self.get(s, ins.rn, True)
            if ins.flags:
                require(op == "sub_imm" and left.kind in ("scalar", "tag"), "flags lack a scalar unsigned comparison", ins.pc)
                s.flags = (left, ins.imm)
                if ins.rd != 31:
                    self.set(s, ins.rd, Fact("unknown"))
            elif left == self.arena and op == "add_imm" and ins.imm == 16:
                self.set(s, ins.rd, self.slots, True)
            else:
                self.set(s, ins.rd, self.value_add(s, left, ins.imm if op == "add_imm" else -ins.imm, ins.pc), True)
        elif op == "add_reg" and not ins.flags:
            left, right = self.get(s, ins.rn), self.get(s, ins.rm)
            if left == self.slots:
                require(right.kind == "scalar" and right.term is not None and 0 <= right.lower <= right.upper < self.N
                        and ins.shift == 4, "slot address lacks a guarded index/stride relation", ins.pc)
                self.set(s, ins.rd, Fact("slot", index=right.term))
            elif left.kind == "owner":
                require(left.owner == s.owner and s.anchor is not None and right.kind == "scalar"
                        and right.term == Term("O@entry") and ins.shift == 0
                        and 0 <= right.lower <= right.upper <= self.K - 8,
                        "Ptr ADD lacks original bounded offset/owner provenance", ins.pc)
                s.ptr_origin = right
                self.set(s, ins.rd, Fact("ptr", owner=s.owner, anchor=s.anchor, extent=self.K, offset=right))
                s.event("guarded_ptr", ins.pc, base_register=ins.rn, offset_register=ins.rm,
                        destination=ins.rd, offset_version=right.term.text(), offset_range=[right.lower, right.upper])
            else:
                require(False, "ADD lacks slot/owner pointer provenance", ins.pc)
        elif op in ("ldr", "str", "ldur", "stur"):
            self.memory(s, ins)
        elif op == "nop":
            if ins.pc == self.labels["end_view"]:
                self.weaken(s, ins.pc, "decoded NOP weakens established view right")
        elif op == "bl":
            self.call(s, ins)
        elif op == "b_cond":
            require(s.flags is not None, "conditional edge has no decoded comparison", ins.pc)
            successors = []
            for taken, destination in ((True, ins.target), (False, ins.pc + 4)):
                refined = self.refine(s, ins.cond, taken, ins.pc)
                if refined is not None:
                    self.edges.add((ins.pc, destination, "taken" if taken else "fallthrough"))
                    successors.append((destination, refined))
            return successors
        elif op == "b":
            self.edges.add((ins.pc, ins.target, "branch"))
            return [(ins.target, s)]
        else:
            require(False, f"unsupported body instruction transfer {op}", ins.pc)
        return [(ins.pc + 4, s)]

    def refine(self, original: State, cond: int, taken: bool, pc: int) -> State | None:
        left, right = original.flags
        predicate = {0: "eq", 1: "ne", 2: "ge", 3: "lt", 8: "gt", 9: "le"}.get(cond)
        require(predicate is not None, "condition code has no admitted unsigned rule", pc)
        if not taken:
            predicate = {"eq": "ne", "ne": "eq", "ge": "lt", "lt": "ge", "gt": "le", "le": "gt"}[predicate]
        lo, hi = left.lower, left.upper
        if predicate == "eq":
            lo, hi = max(lo, right), min(hi, right)
        elif predicate == "ne":
            if lo == hi == right:
                return None
            if lo == right:
                lo += 1
            elif hi == right:
                hi -= 1
            elif lo < right < hi:
                require(False, "nonconvex comparison is outside the closed abstract domain", pc)
        elif predicate == "ge":
            lo = max(lo, right)
        elif predicate == "gt":
            lo = max(lo, right + 1)
        elif predicate == "lt":
            hi = min(hi, right - 1)
        elif predicate == "le":
            hi = min(hi, right)
        if lo > hi:
            return None
        s = original.clone()
        for reg, fact in list(s.regs.items()):
            if fact.kind == left.kind and fact.term == left.term:
                s.regs[reg] = replace(fact, lower=max(fact.lower, lo), upper=min(fact.upper, hi))
        if left.kind == "tag":
            require(lo == hi and lo in (0, 1), "tag branch fails to establish Empty/Full sum arm", pc)
            s.tags[left.index] = "Full" if lo else "Empty"
            if lo == 0:
                require(s.cursor == left.index, "Empty fold lacks the current cursor", pc)
                s.cursor = None
                s.event("fold_empty_cursor", pc, index=left.index.text())
        s.flags = None
        s.event("decoded_branch", pc, taken=taken, comparison=left.term.text(), predicate=predicate,
                immediate=right, established_range=[lo, hi])
        return s

    def no_rights(self, s: State, pc: int) -> None:
        require(s.owner is None and s.anchor is None and s.cursor is None and s.candidate is None
                and s.pending_put is None and all(f is None for f in s.homes.values()),
                "cutpoint retains an owner/view/open cursor/active home", pc)

    def cleanup_join(self, s: State) -> dict:
        pc = self.labels["cleanup_entry"]
        self.context(s, pc)
        self.no_rights(s, pc)
        status = {"success": 0, "index": 1, "empty": 2, "offset": 3}[s.outcome]
        prior = 1 if status == 3 else 0
        require(exact(s.regs.get(24), status), "cleanup join has wrong actual status register", pc)
        result = s.regs.get(23)
        require((status == 0 and result is not None and result.kind == "read_result")
                or (status != 0 and exact(result, 0)), "cleanup join has wrong actual result register", pc)
        require(s.retired == Term("constant", prior) and exact(s.regs.get(26), prior),
                "cleanup join x26 does not equal actual prior buffer retirements", pc)
        require(not s.array_retired and s.prefix == Term("constant", 0), "cleanup base has changed array/prefix", pc)
        s.event("cleanup_join", pc, status=status, prior_retired=prior,
                proven_registers=[19, 20, 23, 24, 26, 28, 29], sp="FP-(F-16)", prefix=0)
        return dict(status=status, prior_retired=prior, prefix=0, owner=None, view=None,
                    open_slot=False, context_checked=True, counter_checked=True, events=s.events)

    def run_to_joins(self) -> tuple[list[State], list[dict]]:
        # These facts follow only from the caller-checked exact guarded prologue:
        # no x19/x20/x23/x24/x26 role is seeded here; their actual instructions
        # must establish those facts before any join or helper call.
        regs = {r: Fact("entry", Term(f"entry_x{r}")) for r in range(31)}
        regs.update({0: self.arena, 1: Fact("scalar", Term("I@entry")),
                     2: Fact("scalar", Term("O@entry")), 15: number(self.F - 16),
                     16: self.sp, 29: self.fp})
        initial = State(regs, self.sp, self.fp)
        pending = [(self.labels["body_start"], initial)]
        states, joins = [], []
        while pending:
            pc, s = pending.pop()
            if pc == self.labels["cleanup_entry"]:
                joins.append(self.cleanup_join(s))
                states.append(s)
                continue
            require(pc not in (self.labels["loop"], self.labels["epilogue"]),
                    "CFG bypasses the discharged cleanup entry", pc)
            require(self.labels["body_start"] <= pc < self.main_end and pc in self.code,
                    "body CFG leaves the admitted main region", pc)
            require(len(s.seen) < 160, "body transfer budget exhausted", pc)
            pending.extend(self.transfer(s, self.code[pc]))
        require(sorted(j["status"] for j in joins) == [0, 1, 2, 3], "CFG does not establish all four cleanup joins")
        ordered = sorted(zip(states, joins), key=lambda pair: pair[1]["status"])
        return [s for s, _ in ordered], [j for _, j in ordered]

    def backedge(self, s: State, source_pc: int) -> dict:
        self.context(s, source_pc)
        self.no_rights(s, source_pc)
        cursor, count = s.regs.get(25), s.regs.get(26)
        require(cursor is not None and cursor.kind == "scalar" and cursor.term == Term("i", 1)
                and 1 <= cursor.lower <= cursor.upper <= self.N,
                "back edge lacks actual index i+1 and bounded nonwrapping increment", source_pc)
        require(s.prefix == Term("i") and s.tags.get(Term("i")) == "Empty",
                "back edge lacks current Empty cell to extend the prefix", source_pc)
        require(count is not None and count.kind == "scalar" and count.term == s.retired
                and count.term.symbol == "c" and count.term.delta in (0, 1),
                "back edge counter does not equal actual retirements", source_pc)
        require(count.term.delta <= cursor.term.delta and count.upper <= self.N + 1,
                "back edge fails count<=i+1 preservation or overflow bound", source_pc)
        require(s.regs.get(23) == self.result_token and s.regs.get(24) == self.status_token
                and not s.array_retired, "back edge changes result/status/array lifetime", source_pc)
        delta = count.term.delta
        s.prefix = cursor.term  # Consumes the actual current-Empty fact, after all obligations above.
        s.event("inductive_backedge", source_pc, index=s.prefix.text(), count=count.term.text(),
                relation="c+d <= i+1+d <= (i+1)+1; d in {0,1}", count_upper=count.upper)
        return dict(before="i", after=s.prefix.text(), index_after=cursor.term.text(),
                    range_after=[cursor.lower, cursor.upper], outstanding_owner=False, open_cursor=False,
                    retired_count_delta=delta, count_expression=count.term.text(), count_upper=count.upper,
                    count_relation="count'<=index'+1", events=s.events)

    def prove_loop(self, incoming: list[State]) -> dict:
        bases = []
        for original in incoming:
            s = original.clone()
            successors = self.transfer(s, self.code[self.labels["cleanup_entry"]])
            require(len(successors) == 1 and successors[0][0] == self.labels["loop"],
                    "cleanup entry does not reach the induction header")
            s = successors[0][1]
            require(exact(s.regs.get(25), 0) and s.regs.get(26).term == s.retired
                    and s.retired.symbol == "constant" and 0 <= s.retired.delta <= 1,
                    "loop base does not establish index=prefix=0 and count=prior_retired")
            self.context(s, self.labels["loop"])
            self.no_rights(s, self.labels["loop"])
            bases.append(dict(status={"success": 0, "index": 1, "empty": 2, "offset": 3}[s.outcome],
                              index=0, prefix=0, count=s.retired.delta,
                              count_relation="count<=index+1", context_checked=True))
        # Generalization is licensed by the four checked bases; acceptance also
        # requires both actual back edges below. These are induction hypotheses,
        # not claims that arbitrary incoming machine states satisfy the cutpoint.
        regs = {19: self.arena, 20: self.slots, 18: Fact("entry", Term("entry_x18")),
                27: Fact("entry", Term("entry_x27")), 28: self.floor, 29: self.fp,
                22: Fact("scalar", Term("I@entry")), 23: self.result_token, 24: self.status_token,
                25: Fact("scalar", Term("i"), 0, self.N),
                26: Fact("scalar", Term("c"), 0, self.N + 1)}
        hypothesis = State(regs, self.sp, self.fp, homes={o: None for o in self.roles},
                           retired=Term("c"), prefix=Term("i"), outcome="joined")
        pending = [(self.labels["loop"], hypothesis)]
        backedges, exits = [], []
        while pending:
            pc, s = pending.pop()
            if pc == self.labels["loop"] and s.seen:
                backedges.append(self.backedge(s, max(s.seen)))
                continue
            if pc == self.labels["epilogue"]:
                self.context(s, pc)
                self.no_rights(s, pc)
                require(s.array_retired and s.regs.get(0) == self.result_token
                        and s.regs.get(1) == self.status_token and s.regs.get(2) == s.regs.get(26)
                        and s.regs.get(26).term == s.retired,
                        "return fails actual result/status/retirement ABI or array retirement", pc)
                exits.append(s)
                continue
            require(self.labels["loop"] <= pc < self.labels["epilogue"] and pc in self.code,
                    "cleanup CFG leaves its admitted induction/exit region", pc)
            pending.extend(self.transfer(s, self.code[pc]))
        require(len(exits) == 1 and len(backedges) == 2
                and sorted(b["retired_count_delta"] for b in backedges) == [0, 1],
                "decoded cleanup CFG lacks Empty/Full back edges or the unique array-release exit")
        empty, full = sorted(backedges, key=lambda b: b["retired_count_delta"])
        return dict(rule="decoded_instruction_induction", concrete_slot_unrolls=0, base_cases=bases,
                    entry=dict(range="0<=i<=N", prefix="m=i", count="x26=c=number retired", count_bound="c<=i+1",
                               outstanding_owner=False, open_cursor=False, credit=16),
                    iteration_guard="actual CMP/B.HS splits i<N and i=N from 0<=i<=N",
                    empty_successor=empty, full_successor=full,
                    exit=dict(derivation="actual i>=N edge plus i<=N yields i=N; prefix [0,N) Empty",
                              array_release="actual x0 slot-base argument and decoded live/count stores",
                              post="actual x0/x1/x2 equal preserved result/status/retirement count",
                              events=exits[0].events),
                    count="actual release advances the retirement ledger; actual ADD must match it; c<=i+1 is preserved without resetting an incremented interval",
                    induction_discharged=True)

    def run(self) -> dict:
        incoming, joins = self.run_to_joins()
        loop = self.prove_loop(incoming)
        return dict(typed_transfers=joins, symbolic_cleanup=loop,
                    helpers={h.name: h.evidence() for h in self.helpers.values()},
                    semantic_flow=dict(engine="decoded_instruction_cfg", visited_body_instructions=len(self.visited),
                                       visited_pcs=sorted(self.visited),
                                       edges=[dict(pc=pc, target=target, arm=arm) for pc, target, arm in sorted(self.edges)],
                                       initial_cutpoint="exact checked guarded prologue, including actual saves and F/E",
                                       cleanup_entry_registers_checked=[19, 20, 23, 24, 26, 28, 29],
                                       helper_effects="symbolically executed decoded instructions",
                                       body_operand_profile_checked_after_flow=True))


def analyze(code: list[Any], labels: dict[str, int], functions: list[dict], N: int, K: int, F: int) -> dict:
    return NativeFlow(code, labels, functions, N, K, F).run()
