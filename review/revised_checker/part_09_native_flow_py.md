# R1 revised checker: native_owner/native_flow.py

Part 09; payload lines 619–727. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 40638; source SHA-256: `82475e11408e11c754a607fe92d8163d12361e87d225b9a0aa35dfd99b7fbfd9`.

Payload encoding: utf-8; payload bytes in this part: 7768; payload SHA-256: `a6f6b3ece697288bc75be084966a25b75b38865368759a17cc77b9aad11b2efe`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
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
<!-- PAYLOAD END -->
````
