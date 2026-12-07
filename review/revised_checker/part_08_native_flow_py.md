# R1 revised checker: native_owner/native_flow.py

Part 08; payload lines 351–618. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 40638; source SHA-256: `82475e11408e11c754a607fe92d8163d12361e87d225b9a0aa35dfd99b7fbfd9`.

Payload encoding: utf-8; payload bytes in this part: 16440; payload SHA-256: `4f9d5d46ecedfd0e2b756c5751288bd8e4c963b40f089f3ccd68aebf7e401ff0`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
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
<!-- PAYLOAD END -->
````
