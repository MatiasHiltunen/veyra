"""Bounded, independent decoded body-to-cleanup correspondence experiment.

The source transition below does not execute native instructions. The native
side reuses R2's small ISA interpreter, but supplies its own entry state, byte
memory, lifetime/provenance observer and stopping rule. Actual helper bytes run;
native_flow facts and helper summaries are never consumed. Frozen reference
coordinates select the explicitly documented proof events, not candidate labels.
See BODY_PRESERVATION.md for the finite domain and residual trust boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import importlib.util
from pathlib import Path
import sys
from typing import Any


ROOT = Path(__file__).resolve().parent
_R2_NAME = "_veyra_body_preservation_cleanup_isa"
if _R2_NAME not in sys.modules:
    _spec = importlib.util.spec_from_file_location(_R2_NAME, ROOT / "cleanup_preservation.py")
    _module = importlib.util.module_from_spec(_spec)
    sys.modules[_R2_NAME] = _module
    _spec.loader.exec_module(_module)
ISA = sys.modules[_R2_NAME]
AuditFailure, need = ISA.AuditFailure, ISA.need
Address, Symbol, Expression = ISA.Address, ISA.Symbol, ISA.Expression
Reference, Candidate, U64 = ISA.Reference, ISA.Candidate, ISA.U64


@dataclass(frozen=True)
class ByteWord:
    """Little-endian concatenation of eight immutable, arbitrary u8 variables."""
    octets: tuple[Symbol, ...]


def describe(value):
    if isinstance(value, ByteWord):
        return {"little_endian_bytes": [ISA.describe(byte) for byte in value.octets]}
    if isinstance(value, Expression):
        return {"op": value.op, "left": describe(value.left), "right": describe(value.right)}
    return ISA.describe(value)


@lru_cache(maxsize=256)
def buffer_word(offset: int) -> ByteWord:
    # Overlapping unaligned reads share exactly their common byte variables.
    # Each audit case is universally parameterized by a fresh entry snapshot;
    # caching immutable syntax does not correlate separate executions.
    return ByteWord(tuple(Symbol(f"entry_buffer_byte_{offset + i}", "u8") for i in range(8)))


@dataclass(frozen=True)
class Case:
    index: int
    offset: int
    tag: int = 1

    def evidence(self):
        return dict(index=self.index, offset=self.offset, tag=self.tag)


def cases(reference: Reference):
    """Every valid I/O and an explicit finite set of invalid-u64 boundaries."""
    n, k = reference.N, reference.K
    for index in range(n):
        for offset in range(k - 7):
            yield Case(index, offset, 1)
        for offset in (0, 1, k - 8, k - 7, k, 1 << 63, U64):
            yield Case(index, offset, 0)
        for offset in (k - 7, k - 1, k, k + 1, (1 << 63) - 1, 1 << 63, U64):
            yield Case(index, offset, 1)
    for index in (n, n + 1, (1 << 63) - 1, 1 << 63, U64):
        for offset in (0, k - 8, k - 7, k, 1 << 63, U64):
            yield Case(index, offset, 1)


class Memory(ISA.Memory):
    """Word cells plus an immutable byte-addressed initialized buffer snapshot."""
    def copy(self):
        return Memory(dict(self.regions), dict(self.initial), dict(self.writes))

    def peek(self, address: Address):
        if address.region == "provider" and address.offset >= 16:
            return buffer_word(address.offset - 16)
        return super().peek(address)

    def check(self, address, pc):
        need(isinstance(address, Address), "memory_contract", "access lacks region-relative pointer provenance",
             pc, address=describe(address))
        need(address.region in self.regions, "memory_contract", "access names an unmapped symbolic region",
             pc, address=describe(address))
        low, high = self.regions[address.region]
        need(low <= address.offset and address.offset + 8 <= high, "memory_contract",
             "eight-byte access escapes its admitted region", pc, address=describe(address))
        if address.region != "provider" or address.offset < 16:
            need(address.offset % 8 == 0, "memory_contract", "cell or stack access is not eight-byte aligned",
                 pc, address=describe(address))


@dataclass
class Cutpoint:
    reference: Reference
    case: Case
    regs: dict[int, Any]
    sp: Address
    memory: Memory


def cutpoint(reference: Reference, case: Case) -> Cutpoint:
    need(type(case.index) is int and 0 <= case.index <= U64
         and type(case.offset) is int and 0 <= case.offset <= U64
         and type(case.tag) is int and case.tag in (0, 1), "input", "case is not a typed u64/tag input")
    n, k, f = reference.N, reference.K, reference.F
    memory = Memory({"array": (0, 16 + 16 * n), "provider": (0, 16 + k), "stack": (-16, f)})
    selected_full = case.index < n and case.tag == 1
    memory.initial.update({Address("array", 0): 1, Address("array", 8): 0,
                           Address("provider", 0): int(selected_full), Address("provider", 8): 0})
    for index in range(n):
        selected = index == case.index
        memory.initial[Address("array", 16 + 16 * index)] = case.tag if selected else Symbol(f"framed_tag_{index}", "0|1")
        memory.initial[Address("array", 24 + 16 * index)] = (
            Address("provider", 16) if selected and selected_full else Symbol(f"framed_payload_{index}"))
    incoming = {r: Symbol(f"incoming_x{r}") for r in range(31)}
    fp = Address("stack", f - 16)
    memory.initial[fp] = incoming[29]
    memory.initial[Address("stack", f - 8)] = incoming[30]
    for index, register in enumerate(range(19, 27), 1):
        memory.initial[Address("stack", fp.offset - 8 * index)] = incoming[register]
    regs = dict(incoming)
    # These are precisely post-prologue facts, not body/cleanup role facts.
    regs.update({0: Address("array", 0), 1: case.index, 2: case.offset,
                 15: f - 16, 16: Address("stack", 0), 29: fp})
    return Cutpoint(reference, case, regs, Address("stack", 0), memory)


@dataclass
class Expected:
    terminal: str
    outcome: str
    regs: dict[int, Any]
    memory: Memory
    retired: int
    reads: set[Address]
    writes: set[Address]


def source_body_step(before: Cutpoint) -> Expected:
    """One independent source body operation, selected solely by entry inputs.

    Neither decoded instructions nor native observer state choose the outcome.
    Physical spill bits are specified even though their rights end before the
    join. The immutable entry snapshot is copied before native execution.
    """
    case, ref = before.case, before.reference
    memory = before.memory.copy()
    reads, writes = set(), set()
    regs = {r: before.regs[r] for r in (18, 25, 27, 28, 29)}
    regs.update({19: Address("array", 0), 20: Address("array", 16), 22: case.index})
    result, retired = 0, 0
    if case.index >= ref.N:
        outcome, status = "index", 1
    else:
        tag, payload = Address("array", 16 + 16 * case.index), Address("array", 24 + 16 * case.index)
        reads.add(tag)
        if case.tag == 0:
            outcome, status = "empty", 2
        else:
            reads.add(payload)
            writes.add(tag)
            if case.offset > ref.K - 8:
                outcome, status, retired = "offset", 3, 1
                live, count = Address("provider", 0), Address("provider", 8)
                reads.add(count)
                writes.update((live, count))
                memory.writes.update({tag: 0, live: 0, count: 1})
            else:
                outcome, status = "success", 0
                read_address = Address("provider", 16 + case.offset)
                reads.add(read_address)
                # Construct the source byte concatenation separately from the
                # native Memory.peek/buffer_word address-to-byte calculation.
                result = ByteWord(tuple(Symbol(f"entry_buffer_byte_{case.offset + i}", "u8")
                                        for i in range(8)))
                writes.add(payload)
                # take/put leave the original Full slot and owner live.
                memory.writes.update({tag: 1, payload: Address("provider", 16)})
                fp = before.regs[29].offset
                memory.writes.update({Address("stack", fp - 72): Address("provider", 16),
                                      Address("stack", fp - 80): ref.K,
                                      Address("stack", fp - 88): Address("provider", 16 + case.offset)})
    regs.update({23: result, 24: status, 26: retired})
    return Expected("cleanup_entry", outcome, regs, memory, retired, reads, writes)


@dataclass(frozen=True)
class Version:
    name: str
    value: int


@dataclass(frozen=True)
class Right:
    role: str
    owner: str | None = None
    epoch: int | None = None
    offset: Version | None = None
    slot: int | None = None


class Machine(ISA.Machine):
    """Execute R2 ISA semantics with an independent body resource observer.

    Register bits and immutable value/right metadata are separate. A native
    register write kills its prior metadata; a justified copy or typed reload
    carries the original immutable object. No helper-name summary is used.
    """
    def __init__(self, candidate: Candidate, before: Cutpoint):
        self.candidate, self.reference, self.before = candidate, candidate.reference, before
        self.regs, self.sp, self.memory = dict(before.regs), before.sp, before.memory.copy()
        self.pc = self.reference.labels["body_start"]
        self.flags, self.flag_comparison = None, None
        self.calls, self.call_targets, self.trace, self.accesses = [], [], [], []
        # Disable only R2's cleanup-specific observer. Its actual instruction,
        # BL/RET, callee preservation, SP and x28 semantics remain unchanged.
        self.observe_lifetimes = False
        self.payload_read = self.extracted = self.provider_retired = self.array_retired = False
        self.retired = 0
        self.index_version = Version("I@entry", before.case.index)
        self.offset_version = Version("O@entry", before.case.offset)
        self.metadata: dict[int, Version | Right] = {1: self.index_version, 2: self.offset_version}
        self.bounds = {self.index_version: (0, U64), self.offset_version: (0, U64)}
        self.homes: dict[Address, Right | None] = {}
        self.frame_metadata: dict[Address, Version | Right | None] = {}
        fp = before.regs[29].offset
        self.home_roles = {Address("stack", fp - 72): "view_base", Address("stack", fp - 80): "view_length",
                           Address("stack", fp - 88): "ptr"}
        self.owner = False
        self.owner_name = "selected_buffer_owner"
        self.cursor = None
        self.candidate_loaded = False
        self.pending_put = False
        self.view_epoch = None
        self.next_epoch = 1
        self.view_ready = False
        self.pointer_issued = False
        self.tag_serial = 0
        self.last_transition = None
        self._pending_metadata = {}
        self._instruction = None
        self._access_number = 0
        self.events = []

    def put(self, register, value, *, stack=False):
        super().put(register, value, stack=stack)
        if register != 31:
            self.metadata.pop(register, None)
            metadata = self._pending_metadata.get(register)
            if metadata is not None:
                self.metadata[register] = metadata

    def _right_live(self, right):
        return isinstance(right, Right) and right.owner == self.owner_name and self.owner and (
            right.epoch is None or right.epoch == self.view_epoch)

    def _invalidate(self, *, epoch=None, owner=False):
        def dependent(value):
            return isinstance(value, Right) and value.owner == self.owner_name and (
                owner or value.epoch == epoch)
        for register, value in list(self.metadata.items()):
            if dependent(value):
                self.metadata.pop(register)
        for mapping in (self.homes, self.frame_metadata):
            for address, value in list(mapping.items()):
                if dependent(value):
                    mapping[address] = None

    def _end_view(self, cause):
        need(self.owner and self.view_epoch is not None and self.view_ready and self.cursor is None
             and not self.pending_put, "memory_contract", "view weakening lacks an established live view", self.pc)
        self._invalidate(epoch=self.view_epoch)
        self.events.append(dict(event="view_weakened", pc=self.pc, cause=cause, epoch=self.view_epoch))
        self.view_epoch, self.view_ready = None, False

    def _proof_event(self, ins):
        labels = self.reference.labels
        if ins.pc == labels["end_view"]:
            need(ins.op == "nop", "memory_contract", "end_view proof marker is not an actual decoded NOP", ins.pc,
                 proof_event="end_view", actual_instruction=ins.op)
            self._end_view("frozen NOP proof event")
        if ins.pc == labels["fail_offset"]:
            prior = self.last_transition
            low, _ = self.bounds[self.offset_version]
            need(prior is not None and prior[0] == labels["ptr"] + 4 and prior[1] == "b_cond"
                 and prior[2] == ins.pc and prior[3] == self.offset_version and low > self.reference.K - 8,
                 "memory_contract", "offset-abort weakening lacks its actual original-offset guard edge", ins.pc,
                 proof_event="offset_abort")
            tag = Address("array", 16 + 16 * self.before.case.index)
            need(self.owner and self.memory.peek(tag) == 0 and not self.pointer_issued and not self.homes,
                 "memory_contract", "offset-abort weakening has an escaped Ptr/home or lacks its extracted owner", ins.pc)
            self._end_view("checked offset-abort edge without escaped dependents")

    def _arithmetic_metadata(self, ins):
        if ins.flags:
            return None
        left_meta = self.metadata.get(ins.rn)
        if ins.op in ("add_imm", "sub_imm", "add_ext", "sub_ext") and ins.imm == 0 and ins.op.endswith("imm"):
            return left_meta
        if ins.op in ("add_imm", "sub_imm") and isinstance(left_meta, Right) and (
                left_meta.role in ("owner", "provider_header") and self._right_live(left_meta)):
            left = self.get(ins.rn)
            offset = left.offset + (-ins.imm if ins.op.startswith("sub") else ins.imm)
            if left.region == "provider" and offset in (0, 8):
                return Right("provider_header", self.owner_name, slot=left_meta.slot)
        if ins.op != "add_reg":
            return None
        left, right = self.get(ins.rn), self.get(ins.rm)
        right_meta = self.metadata.get(ins.rm)
        if left == Address("array", 16):
            _, upper = self.bounds[self.index_version]
            need(right_meta == self.index_version and upper < self.reference.N and ins.shift == 4,
                 "memory_contract", "slot address lacks the guarded original index and stride", ins.pc)
            return Right("slot", slot=self.before.case.index)
        if isinstance(left_meta, Right) and left_meta.role == "owner":
            _, upper = self.bounds[self.offset_version]
            need(self._right_live(left_meta) and self.view_epoch is not None and self.view_ready
                 and right_meta == self.offset_version and upper <= self.reference.K - 8 and ins.shift == 0,
                 "memory_contract", "Ptr formation lacks the live owner and bounded immutable entry offset", ins.pc)
            need(left == Address("provider", 16) and right == self.before.case.offset,
                 "memory_contract", "Ptr operand bits disagree with their immutable provenance", ins.pc)
            self.pointer_issued = True
            return Right("ptr", self.owner_name, self.view_epoch, self.offset_version)
        return None

    def _prepare(self, ins):
        self._pending_metadata = {}
        self._instruction, self._access_number = ins, 0
        self._proof_event(ins)
        if ins.op == "mov_reg":
            value = self.metadata.get(ins.rm)
            if ins.pc == self.reference.labels["view"]:
                need(isinstance(value, Right) and value.role == "owner" and self._right_live(value)
                     and self.get(ins.rm) == Address("provider", 16) and self.view_epoch is None
                     and self.cursor is None and not self.pending_put and ins.rd != 31,
                     "memory_contract", "actual view MOV lacks an extracted initialized owner", ins.pc)
                self.view_epoch = self.next_epoch
                self.next_epoch += 1
                value = Right("view_base", self.owner_name, self.view_epoch)
            self._pending_metadata[ins.rd] = value
        elif ins.pc == self.reference.labels["view"]:
            raise AuditFailure("memory_contract", "view opening is not an actual owner-copy instruction", ins.pc)
        if ins.pc == self.reference.labels["view"] + 4:
            need(ins.op == "movz" and ((ins.imm << ins.shift) & U64) == self.reference.K
                 and self.owner and self.view_epoch is not None and ins.rd != 31,
                 "memory_contract", "actual view length does not establish its initialized extent", ins.pc)
            self.view_ready = True
            self._pending_metadata[ins.rd] = Right("view_length", self.owner_name, self.view_epoch)
        if ins.op.startswith(("add_", "sub_")):
            self._pending_metadata[ins.rd] = self._arithmetic_metadata(ins)
            if ins.flags:
                left_meta = self.metadata.get(ins.rn)
                right = ins.imm if ins.op.endswith("imm") else self.get(ins.rm)
                if not ins.op.endswith("imm") and ins.shift and type(right) is int:
                    right = (right << ins.shift) & U64
                self.flag_comparison = (left_meta, right) if (
                    ins.op.startswith("sub_") and isinstance(left_meta, Version) and type(right) is int) else None
        if ins.op == "bl":
            need(self.cursor is None and not self.candidate_loaded and not self.pending_put,
                 "memory_contract", "actual call crosses an open take/put ownership commit", ins.pc)
            need(ins.target in {start for name, start, end in self.reference.functions if name != "main"},
                 "control", "actual BL does not target a frozen helper entry", ins.pc, target=ins.target)
            need(self.regs[19] == Address("array", 0) and self.regs[20] == Address("array", 16)
                 and self.regs[29] == self.before.regs[29] and self.sp == self.before.sp
                 and all(self.regs[r] == self.before.regs[r] for r in (18, 27, 28)),
                 "memory_contract", "actual call lacks the established arena/frame/preserved context", ins.pc)

    def _refine(self, condition, taken):
        if self.flag_comparison is None:
            return None
        version, scalar = self.flag_comparison
        predicate = {0: "eq", 1: "ne", 2: "ge", 3: "lt", 8: "gt", 9: "le"}.get(condition)
        if predicate is None:
            return version
        if not taken:
            predicate = {"eq": "ne", "ne": "eq", "ge": "lt", "lt": "ge", "gt": "le", "le": "gt"}[predicate]
        low, high = self.bounds[version]
        if predicate == "eq":
            low, high = max(low, scalar), min(high, scalar)
        elif predicate == "ne":
            if low == scalar:
                low += 1
            if high == scalar:
                high -= 1
        elif predicate == "ge":
            low = max(low, scalar)
        elif predicate == "gt":
            low = max(low, scalar + 1)
        elif predicate == "le":
            high = min(high, scalar)
        elif predicate == "lt":
            high = min(high, scalar - 1)
        need(low <= version.value <= high, "control", "decoded branch contradicts its scalar guard evidence", self.pc)
        self.bounds[version] = low, high
        if self.cursor is not None and self.cursor == version and (low, high) == (0, 0):
            self.cursor = None
        return version

    def _access_register(self):
        ins = self._instruction
        register = ins.rt2 if ins.op in ("stp", "ldp") and self._access_number else ins.rd
        self._access_number += 1
        return register

    def _stack_access(self, kind, address, value, register):
        need(address.offset >= self.sp.offset, "memory_contract", "stack access is below allocated SP", self.pc)
        if self.calls:
            call = self.calls[-1]
            need(address.offset + 8 <= call.sp.offset, "memory_contract", "helper accesses a caller stack home",
                 self.pc, address=describe(address))
            if kind == "read":
                need(address in call.initialized, "memory_contract", "helper reads an uninitialized frame word", self.pc)
                self._pending_metadata[register] = self.frame_metadata.get(address)
            else:
                call.initialized.add(address)
                self.frame_metadata[address] = self.metadata.get(register)
        else:
            role = self.home_roles.get(address)
            need(role is not None, "memory_contract", "body stack access is not a designated typed home", self.pc,
                 address=describe(address))
            if kind == "read":
                right = self.homes.get(address)
                need(self._right_live(right) and right.role == role and right.epoch is not None,
                     "memory_contract", "reload reads an inactive, uninitialized or mistyped home", self.pc,
                     address=describe(address), role=role)
                self._pending_metadata[register] = right
            else:
                right = self.metadata.get(register)
                need(self._right_live(right) and right.role == role and right.epoch is not None,
                     "memory_contract", "spill source does not carry the matching live typed-home role", self.pc,
                     address=describe(address), role=role)
                need(address not in self.homes, "memory_contract", "typed home overwritten without a new lifetime", self.pc)
                self.homes[address] = right

    def _slot_access(self, kind, address, value, register):
        case = self.before.case
        tag, payload = Address("array", 16 + 16 * case.index), Address("array", 24 + 16 * case.index)
        base_right = self.metadata.get(self._instruction.rn)
        need(case.index < self.reference.N and address in (tag, payload), "memory_contract",
             "body accesses a framed or nonselected array field", self.pc, address=describe(address))
        need(isinstance(base_right, Right) and base_right.role == "slot" and base_right.slot == case.index,
             "memory_contract", "slot access lacks the actual guarded slot pointer", self.pc)
        current = self.memory.peek(tag)
        if kind == "read" and address == tag:
            need(self.cursor is None and not self.owner and not self.pending_put and not self.candidate_loaded,
                 "memory_contract", "tag read opens a second ownership cursor", self.pc)
            self.tag_serial += 1
            version = Version(f"selected_tag_read_{self.tag_serial}", current)
            self.bounds[version] = (0, 1)
            self.cursor = version
            self._pending_metadata[register] = version
        elif kind == "read":
            need(current == 1 and self.cursor is not None and self.bounds[self.cursor] == (1, 1)
                 and not self.owner and not self.candidate_loaded,
                 "memory_contract", "payload load lacks its checked Full cursor", self.pc)
            self.candidate_loaded = True
            self._pending_metadata[register] = Right("candidate", self.owner_name, slot=case.index)
        elif address == tag and value == 0:
            need(current == 1 and self.cursor is not None and self.bounds[self.cursor] == (1, 1)
                 and self.candidate_loaded and not self.owner, "memory_contract",
                 "tag clear lacks its matching loaded Full payload candidate", self.pc)
            self.owner, self.extracted = True, True
            self.cursor, self.candidate_loaded = None, False
            for reg, metadata in list(self.metadata.items()):
                if isinstance(metadata, Right) and metadata.role == "candidate" and metadata.owner == self.owner_name:
                    self.metadata[reg] = Right("owner", self.owner_name, slot=case.index)
        elif address == payload:
            right = self.metadata.get(register)
            need(current == 0 and self.owner and self.view_epoch is None and self.cursor is None
                 and not self.pending_put and isinstance(right, Right) and right.role == "owner"
                 and self._right_live(right) and value == Address("provider", 16)
                 and not any(self.homes.values()), "memory_contract",
                 "put payload lacks its exact Empty slot and unborrowed unique owner", self.pc)
            self.pending_put = True
        elif address == tag and value == 1:
            need(current == 0 and self.owner and self.pending_put and self.view_epoch is None
                 and self.memory.peek(payload) == Address("provider", 16), "memory_contract",
                 "put tag commit lacks its preceding inactive payload store", self.pc)
            self._invalidate(owner=True)
            self.owner = self.extracted = self.pending_put = False
        else:
            raise AuditFailure("memory_contract", "slot write has an invalid ownership commit value", self.pc,
                               address=describe(address), value=describe(value))

    def _provider_access(self, kind, address):
        if address.offset < 16:
            tag = Address("array", 16 + 16 * self.before.case.index)
            base_right = self.metadata.get(self._instruction.rn)
            need(self.owner and not self.provider_retired and self.view_epoch is None
                 and self.memory.peek(tag) == 0 and not any(self.homes.values())
                 and self._right_live(base_right) and base_right.role in ("owner", "provider_header"), "memory_contract",
                 "provider-header access lacks an extracted owner with all views ended", self.pc,
                 address=describe(address))
            return
        right = self.metadata.get(self._instruction.rn)
        need(kind == "read", "memory_contract", "body writes the immutable initialized buffer snapshot", self.pc)
        need(self._right_live(right) and right.role == "ptr" and right.epoch is not None
             and right.offset == self.offset_version and self.view_ready
             and address == Address("provider", 16 + right.offset.value)
             and self.memory.peek(Address("provider", 0)) == 1 and self.memory.peek(Address("provider", 8)) == 0,
             "memory_contract", "buffer read lacks a live Ptr with its original bounded byte offset", self.pc,
             address=describe(address))
        pieces = [value for value in self.metadata.values() if self._right_live(value)
                  and value.epoch == right.epoch]
        need(any(value.role == "view_base" for value in pieces)
             and any(value.role == "view_length" for value in pieces),
             "memory_contract", "buffer read lacks reconstructed matching base/length view pieces", self.pc)

    def access(self, kind, address, value=None):
        self.memory.check(address, self.pc)
        register = self._access_register()
        if address.region == "stack":
            self._stack_access(kind, address, value, register)
        elif address.region == "array":
            self._slot_access(kind, address, value, register)
        elif address.region == "provider":
            self._provider_access(kind, address)
        self.accesses.append((kind, address))
        if kind == "read":
            return self.memory.peek(address)
        self.memory.writes[address] = value
        if address.region == "provider" and address.offset < 16 and (
                self.memory.peek(Address("provider", 0)) == 0 and self.memory.peek(Address("provider", 8)) == 1):
            self._invalidate(owner=True)
            self.owner = self.extracted = False
            self.provider_retired = True
            self.retired += 1
            self.events.append(dict(event="concrete_provider_retirement", pc=self.pc, retired=self.retired))

    def step(self, ins):
        self._prepare(ins)
        taken = self.condition(ins.cond) if ins.op == "b_cond" else None
        super().step(ins)
        compared = self._refine(ins.cond, taken) if ins.op == "b_cond" else None
        if ins.op == "bl":
            self.metadata.pop(30, None)
            self.call_targets.append(ins.target)
        elif ins.op == "ret":
            self.call_targets.pop()
        self.last_transition = ins.pc, ins.op, self.pc, compared

    def run(self, max_steps=160):
        labels = self.reference.labels
        extents = {start: end for name, start, end in self.reference.functions if name != "main"}
        for _ in range(max_steps):
            if self.trace and self.pc == labels["cleanup_entry"]:
                need(not self.calls, "control", "cleanup join reached with an unreturned actual call", self.pc)
                return "cleanup_entry"
            if self.calls:
                start = self.call_targets[-1]
                allowed = start <= self.pc < extents[start]
            else:
                allowed = (labels["body_start"] <= self.pc < labels["cleanup_entry"]
                           or labels["fail_index"] <= self.pc < labels["stack_abort"])
            need(allowed, "control", "actual control edge leaves the body/cold-block/called-helper region", self.pc)
            need(self.pc in self.candidate.code, "control", "actual control edge has no decoded instruction", self.pc)
            self.step(self.candidate.code[self.pc])
        raise AuditFailure("control", "instruction limit reached before the actual cleanup join", self.pc, limit=max_steps)

    def join_evidence(self):
        return dict(x19=describe(self.regs[19]), x20=describe(self.regs[20]), sp=describe(self.sp),
                    fp=describe(self.regs[29]), x28=describe(self.regs[28]), result=describe(self.regs[23]),
                    status=describe(self.regs[24]), count=describe(self.regs[26]), retired=self.retired,
                    closed_slots=self.cursor is None and not self.candidate_loaded and not self.pending_put,
                    no_owner=not self.owner, no_view=self.view_epoch is None,
                    no_active_homes=not any(self.homes.values()))


def compare(before: Cutpoint, expected: Expected, machine: Machine, terminal: str):
    need(terminal == expected.terminal, "correspondence", "wrong body successor", machine.pc,
         expected=expected.terminal, actual=terminal)
    need(machine.sp == before.sp, "correspondence", "body changes SP at the cleanup join", machine.pc)
    for register, value in expected.regs.items():
        need(machine.regs[register] == value, "correspondence", f"x{register} disagrees with source body outcome",
             machine.pc, field=f"x{register}", expected=describe(value), actual=describe(machine.regs[register]))
    for address in sorted(set(machine.memory.writes) | set(expected.memory.writes), key=lambda a: (a.region, a.offset)):
        if address.region == "stack" and -16 <= address.offset < 0:
            continue
        actual, value = machine.memory.peek(address), expected.memory.peek(address)
        need(actual == value, "correspondence", "memory disagrees with the source body outcome", machine.pc,
             address=describe(address), expected=describe(value), actual=describe(actual))
    for kind, address in machine.accesses:
        if address.region != "stack":
            allowed = expected.reads if kind == "read" else expected.writes
            need(address in allowed, "correspondence", "unexpected external body/helper memory access", machine.pc,
                 access=kind, address=describe(address))
    need(machine.retired == expected.retired and not machine.owner and machine.view_epoch is None
         and machine.cursor is None and not machine.candidate_loaded and not machine.pending_put
         and not any(machine.homes.values()) and not machine.array_retired,
         "correspondence", "cleanup join retains rights/open slots or has the wrong retirement ledger", machine.pc,
         join=machine.join_evidence(), expected_retired=expected.retired)


def audit_case(candidate: Candidate, case: Case) -> dict:
    before = cutpoint(candidate.reference, case)
    expected = source_body_step(before)
    machine = Machine(candidate, before)
    try:
        terminal = machine.run()
        compare(before, expected, machine, terminal)
        return dict(status="passed", outcome=expected.outcome, instructions=len(machine.trace),
                    visited_pcs=sorted(set(machine.trace)), join=machine.join_evidence())
    except AuditFailure as exc:
        exc.witness.update(case=case.evidence(), candidate_sha256=candidate.sha256,
                           executed_instructions=len(machine.trace), trace=machine.trace[-40:])
        raise


def audit_candidate(candidate: Candidate) -> dict:
    counts = dict(success=0, index=0, empty=0, offset=0)
    visited, instructions = set(), 0
    for case in cases(candidate.reference):
        result = audit_case(candidate, case)
        counts[result["outcome"]] += 1
        instructions += result["instructions"]
        visited.update(result["visited_pcs"])
    return dict(status="passed", cases=sum(counts.values()), obligations=counts,
                interpreted_instructions=instructions, visited_pcs=sorted(visited))


def implementation_hashes():
    paths = ("body_preservation.py", "body_preservation_tests.py", "BODY_PRESERVATION.md",
             "cleanup_preservation.py", "checker.py", "native_flow.py", "../spike/checker.py",
             "emitter.py", "../spike/emitter.py")
    return {path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest() for path in paths}
