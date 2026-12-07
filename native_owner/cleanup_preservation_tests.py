#!/usr/bin/env python3
"""Run the bounded decoded cleanup audit, mutation oracles and model regressions."""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent


def load_local(name, path):
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


gate = load_local("_veyra_cleanup_preservation_test_engine", ROOT / "cleanup_preservation.py")
emit = load_local("_veyra_cleanup_preservation_test_emitter", ROOT / "emitter.py")


def source(n, k):
    # Test fixture generation only: the audit implementation imports no emitter
    # or source/resource evaluator, and its source-step specification is separate.
    return (f"veyra-owner-spike 1\ndeclare main slots {n} bytes {k} cleanup_credit 16 ceiling 128\n"
            "fn main\ntake\nview\nptr\nspill_view\nspill_ptr\noverwrite_offset 65535\n"
            "call_clobber\nreload_view\nreload_ptr\nread\nend_view\nput\ncleanup\nreturn\nend\n")


def word(elf, pc):
    return struct.unpack_from("<I", elf, pc)[0]


def change(elf, pc, value):
    data = bytearray(elf)
    struct.pack_into("<I", data, pc, value)
    return bytes(data)


def immediate(elf, pc, value):
    return change(elf, pc, (word(elf, pc) & ~(0xfff << 10)) | (value << 10))


def branch(pc, target, *, link=False):
    return (0x94000000 if link else 0x14000000) | (((target - pc) // 4) & 0x3ffffff)


def fixture(name="n4_k64"):
    folder = ROOT / "examples/generated"
    return (folder / f"{name}.elf").read_bytes(), json.loads((folder / f"{name}.manifest.json").read_text())


def reordered_release(elf, labels):
    """Retain the slot address in x17, release, then clear the slot afterwards.

    It is intentionally coordinated so final memory and count agree with the
    valid step. Only the transient ownership check should reject this schedule.
    """
    p = labels["loop"]
    result = change(elf, p + 8, (word(elf, p + 8) & ~31) | 17)
    result = change(result, p + 12, (word(elf, p + 12) & ~(31 << 5)) | (17 << 5))
    result = change(result, p + 24, (word(elf, p + 24) & ~(31 << 5)) | (17 << 5))
    result = change(result, p + 28, word(elf, p + 32))
    result = change(result, p + 32, branch(p + 32, labels["release"], link=True))
    return change(result, p + 36, (word(elf, p + 28) & ~(31 << 5)) | (17 << 5))


def refill_during_release(elf, labels):
    """Retarget to real helper bytes that temporarily refill the cleared slot."""
    loop, helper, body = labels["loop"], labels["release_body"], labels["clobber_body"]
    result = change(elf, loop + 36, branch(loop + 36, labels["clobber"], link=True))
    words = [
        (word(elf, loop + 8) & ~31) | 17,  # ADD x17,slots,index,LSL#4
        (word(elf, loop + 28) & ~((31 << 5) | 31)) | (17 << 5) | 16,
        word(elf, helper), word(elf, helper + 4),
        (word(elf, loop + 28) & ~(31 << 5)) | (17 << 5),
        0xD2800030,  # MOVZ x16,#1
        word(elf, helper + 16),
    ] + [0xD503201F] * 11
    for offset, value in enumerate(words):
        result = change(result, body + offset * 4, value)
    return result


def temporarily_clobbered_floor(elf, labels):
    # FP can remain unchanged while the existing STP/LDP save/restore it. Save
    # x28 in x17, clobber it, then restore it before the actual LDP/RET.
    result = change(elf, labels["release"] + 4, 0xAA1C03F1)  # MOV x17,x28
    result = change(result, labels["release_body"] + 20, 0xD280001C)  # MOVZ x28,#0
    return change(result, labels["release_epilogue"], 0xAA1103FC)  # MOV x28,x17


class CleanupPreservationTests(unittest.TestCase):
    domain_report = None
    mutation_report = []
    positive_report = []

    @classmethod
    def setUpClass(cls):
        cls.elf, cls.manifest = fixture()
        cls.reference = gate.Reference.admit(cls.elf, cls.manifest)
        cls.labels = cls.reference.labels
        cls.candidate = gate.Candidate(cls.reference, cls.elf)

    def test_full_N_K_scalar_tag_invariant_envelope(self):
        totals = dict(base=0, empty=0, full=0, exit=0)
        shapes, visited, instructions = [], set(), 0
        hashes = gate.implementation_hashes()
        for n in range(1, 9):
            for k in range(16, 257, 16):
                text = source(n, k)
                artifact = emit.compile_source(text)
                reference = gate.Reference.admit(artifact.elf, artifact.manifest)
                candidate = gate.Candidate(reference, artifact.elf)
                try:
                    result = gate.audit_candidate(candidate)
                except gate.AuditFailure as exc:
                    exc.witness.update(N=n, K=k)
                    type(self).domain_report = {"status": "failed", "failure_witness": exc.witness,
                                               "completed_shapes": len(shapes)}
                    raise
                for kind, count in result["obligations"].items():
                    totals[kind] += count
                instructions += result["interpreted_instructions"]
                visited.update(result["visited_pcs"])
                shapes.append(dict(N=n, K=k, B=128, source_sha256=hashlib.sha256(text.encode()).hexdigest(),
                                   elf_sha256=reference.elf_sha256, manifest_sha256=reference.manifest_sha256,
                                   release_sha256=reference.release_sha256, cases=result["cases"]))
        self.assertEqual(len(shapes), 128)
        self.assertEqual(totals, {"base": 512, "empty": 2496, "full": 2496, "exit": 832})
        self.assertEqual(sum(totals.values()), 6336)
        self.assertEqual(gate.implementation_hashes(), hashes, "audit inputs changed during execution")
        # Every instruction in cleanup/init/exit and the complete real release
        # helper must execute somewhere in this domain; coverage is not a proof.
        expected_pcs = set(range(self.labels["cleanup_entry"], self.labels["epilogue"], 4))
        release = next(f for f in self.reference.functions if f[0] == "release")
        expected_pcs.update(range(release[1], release[2], 4))
        self.assertEqual(visited, expected_pcs)
        type(self).domain_report = dict(status="passed", shapes=128, cases=6336, obligations=totals,
                                       interpreted_instructions=instructions, visited_pcs=sorted(visited),
                                       implementation_sha256=hashes, artifacts=shapes)

    def test_actual_byte_mutations_have_semantic_witnesses(self):
        elf, labels = self.elf, self.labels
        loop, helper, ret = labels["loop"], labels["release_body"], labels["return"]
        full = gate.Case("full", 1, 0, 1)
        empty = gate.Case("empty", 1, 0, 0)
        exit_case = gate.Case("exit", 4, 0)
        base = gate.Case("base", 0, 1, outcome="offset")
        mutants = [
            ("initialization_changes_count", change(elf, labels["cleanup_entry"],
               (word(elf, labels["cleanup_entry"]) & ~31) | 26), base),
            ("initialization_keeps_stale_cursor", change(elf, labels["cleanup_entry"], 0xD503201F), base),
            ("cursor_skips_slot", immediate(elf, labels["next"], 2), empty),
            ("cursor_does_not_advance", immediate(elf, labels["next"], 0), empty),
            ("retirement_count_increment_zero", immediate(elf, loop + 40, 0), full),
            ("retirement_count_increment_twice", immediate(elf, loop + 40, 2), full),
            ("loop_bound_early", immediate(elf, loop, 3), gate.Case("full", 3, 0, 1)),
            ("empty_branch_reversed", change(elf, loop + 20, word(elf, loop + 20) ^ 1), empty),
            ("wrong_slot_stride", change(elf, loop + 8, (word(elf, loop + 8) & ~(63 << 10)) | (3 << 10)), full),
            ("missing_tag_clear", change(elf, loop + 28, 0xD503201F), full),
            ("release_before_tag_clear", reordered_release(elf, labels), full),
            ("refill_tag_during_release", refill_during_release(elf, labels), full),
            ("wrong_release_argument", change(elf, loop + 32, (word(elf, loop + 32) & ~(31 << 16)) | (20 << 16)), full),
            ("actual_call_targets_clobber", change(elf, loop + 36, branch(loop + 36, labels["clobber"], link=True)), full),
            ("actual_call_skips_helper_frame", change(elf, loop + 36, branch(loop + 36, helper, link=True)), full),
            ("helper_writes_caller_home", change(elf, labels["release"],
               (word(elf, labels["release"]) & ~(31 << 5)) | (29 << 5)), full),
            ("helper_reads_unsaved_frame", change(elf, labels["release"], 0xD10043FF), full),
            ("helper_wrong_provider_header", immediate(elf, helper, 8), full),
            ("helper_missing_live_store", change(elf, helper + 4, 0xD503201F), full),
            ("helper_count_increments_twice", immediate(elf, helper + 12, 2), full),
            ("helper_count_store_to_live_field", immediate(elf, helper + 16, 0), full),
            ("helper_clobbers_result", change(elf, helper + 20, (word(elf, helper + 20) & ~31) | 23), full),
            ("helper_clobbers_owner_register", change(elf, helper + 20, (word(elf, helper + 20) & ~31) | 21), full),
            ("helper_temporarily_clobbers_floor", temporarily_clobbered_floor(elf, labels), full),
            ("helper_returns_through_count", change(elf, labels["release_epilogue"] + 8,
               (word(elf, labels["release_epilogue"] + 8) & ~(31 << 5)) | (16 << 5)), full),
            ("array_release_skipped", change(elf, labels["finished"] + 4, 0xD503201F), exit_case),
            ("safe_wrong_result", change(elf, ret, (word(elf, ret) & ~(31 << 16)) | (24 << 16)), exit_case),
            ("safe_wrong_status", change(elf, ret + 4, (word(elf, ret + 4) & ~(31 << 16)) | (23 << 16)), exit_case),
            ("safe_wrong_count_return", change(elf, ret + 8, (word(elf, ret + 8) & ~(31 << 16)) | (25 << 16)), exit_case),
            ("branch_skips_iteration_to_exit", change(elf, loop + 48, branch(loop + 48, labels["epilogue"])), empty),
            # LDR XZR still performs the read; after retirement this is forbidden.
            ("discarded_load_after_retirement", change(elf, helper + 20, 0xF94001FF), full),
        ]
        verifier = sys.modules["_veyra_cleanup_preservation_reference_checker"]
        results = []
        for name, candidate_bytes, case in mutants:
            with self.subTest(mutation=name):
                self.assertFalse(verifier.verify_image(candidate_bytes, self.manifest)["accepted"])
                candidate = gate.Candidate(self.reference, candidate_bytes)
                with self.assertRaises(gate.AuditFailure) as caught:
                    gate.audit_case(candidate, case)
                witness = caught.exception.witness
                self.assertIn(witness["kind"], ("correspondence", "memory_contract", "control"), witness)
                self.assertGreater(witness["executed_instructions"], 0)
                if name == "safe_wrong_result":
                    self.assertEqual(witness["field"], "x0")
                if name == "release_before_tag_clear":
                    self.assertEqual(witness["message"], "call crosses an uncleared slot ownership commit")
                if name == "helper_temporarily_clobbers_floor":
                    self.assertEqual(witness["message"], "reserved x28 changes at an instruction boundary")
                results.append(dict(name=name, checker_accepted=False, status="detected", witness=witness))
        self.assertEqual(len(results), 31)
        type(self).mutation_report = results

    def test_unsafe_reorder_has_the_same_final_machine_state(self):
        for mutate in (reordered_release, refill_during_release):
            with self.subTest(mutation=mutate.__name__):
                candidate = gate.Candidate(self.reference, mutate(self.elf, self.labels))
                before = gate.cutpoint(self.reference, gate.Case("full", 1, 0, 1))
                expected = gate.source_cleanup_step(before)
                machine = gate.Machine(candidate, before, observe_lifetimes=False)
                terminal = machine.run()
                gate.compare(before, expected, machine, terminal, lifetimes=False)
                with self.assertRaises(gate.AuditFailure) as caught:
                    gate.audit_case(candidate, before.case)
                self.assertEqual(caught.exception.witness["kind"], "memory_contract")

    def test_semantically_equivalent_positive_controls(self):
        elf, labels = self.elf, self.labels
        shifted_zero = change(elf, labels["release_epilogue"], word(elf, labels["release_epilogue"]) ^ (1 << 22))
        # EQ and HS coincide under 0<=i<=N for comparison with N. The closed
        # production template still rejects EQ; this is audit-only equivalence.
        equal_exit = change(elf, labels["loop"] + 4, word(elf, labels["loop"] + 4) & ~15)
        verifier = sys.modules["_veyra_cleanup_preservation_reference_checker"]
        records = []
        for name, data, admission in (("alternate_zero_immediate_encoding", shifted_zero, True),
                                      ("EQ_exit_under_loop_invariant", equal_exit, False)):
            self.assertEqual(verifier.verify_image(data, self.manifest)["accepted"], admission)
            candidate = gate.Candidate(self.reference, data)
            result = gate.audit_candidate(candidate)
            records.append(dict(name=name, candidate_sha256=candidate.sha256, checker_accepted=admission,
                                audit=result, scope="local audit equivalence under frozen cutpoint premises"))
        type(self).positive_report = records

    def test_candidate_execution_does_not_request_admission(self):
        verifier = sys.modules["_veyra_cleanup_preservation_reference_checker"]
        with mock.patch.object(verifier, "verify_image", side_effect=AssertionError("candidate admission called")):
            gate.audit_case(gate.Candidate(self.reference, self.elf), gate.Case("full", 1, 0, 1))
            changed = immediate(self.elf, self.labels["loop"] + 40, 2)
            with self.assertRaises(gate.AuditFailure):
                gate.audit_case(gate.Candidate(self.reference, changed), gate.Case("full", 1, 0, 1))

    def test_reference_coordinates_are_frozen(self):
        proposal = copy.deepcopy(self.manifest)
        reference = gate.Reference.admit(self.elf, proposal)
        proposal["labels"]["loop"] = proposal["labels"]["next"]
        proposal["N"] = 1
        self.assertEqual(reference.N, 4)
        self.assertEqual(reference.labels["loop"], self.labels["loop"])
        with self.assertRaises(TypeError):
            reference.labels["loop"] = 0
        gate.audit_case(gate.Candidate(reference, self.elf), gate.Case("empty", 1, 0, 0))

    def test_source_oracle_input_is_not_mutated_by_machine(self):
        before = gate.cutpoint(self.reference, gate.Case("full", 1, 0, 1))
        initial = dict(before.memory.initial)
        registers = dict(before.regs)
        expected = gate.source_cleanup_step(before)
        expected_writes = dict(expected.memory.writes)
        machine = gate.Machine(self.candidate, before)
        gate.compare(before, expected, machine, machine.run())
        self.assertEqual(before.memory.initial, initial)
        self.assertEqual(before.memory.writes, {})
        self.assertEqual(before.regs, registers)
        self.assertEqual(expected.memory.writes, expected_writes)

    def test_branch_flags_unsigned_boundaries_and_u64_arithmetic(self):
        before = gate.cutpoint(self.reference, gate.Case("empty", 0, 0, 0))
        machine = gate.Machine(self.candidate, before)
        for left, right in ((0, 0), (0, 1), (1, 0), (3, 4), (4, 4), (5, 4),
                            ((1 << 63) - 1, 1 << 63), (1 << 63, 1), (gate.U64, 0), (0, gate.U64)):
            machine.arithmetic(left, right, subtract=True, flags=True)
            self.assertEqual(machine.condition(0), left == right)
            self.assertEqual(machine.condition(1), left != right)
            self.assertEqual(machine.condition(2), left >= right)
            self.assertEqual(machine.condition(3), left < right)
            self.assertEqual(machine.condition(8), left > right)
            self.assertEqual(machine.condition(9), left <= right)
        self.assertEqual(machine.arithmetic(gate.U64, 1, flags=True), 0)
        self.assertEqual(machine.flags, (False, True, True, False))
        self.assertEqual(machine.arithmetic(0, 1, subtract=True), gate.U64)
        machine.arithmetic((1 << 63) - 1, 1, flags=True)
        self.assertEqual(machine.flags, (True, False, False, True))

    def test_unknowns_unsupported_words_and_nontermination_fail_closed(self):
        loop = self.labels["loop"]
        # Compare an arbitrary preserved register: no made-up flag or branch.
        unknown = change(self.elf, loop, (word(self.elf, loop) & ~(31 << 5)) | (22 << 5))
        with self.assertRaises(gate.AuditFailure) as caught:
            gate.audit_case(gate.Candidate(self.reference, unknown), gate.Case("empty", 0, 0, 0))
        self.assertEqual(caught.exception.witness["kind"], "model_domain")
        with self.assertRaises(gate.AuditFailure) as caught:
            gate.Candidate(self.reference, change(self.elf, loop, 0))
        self.assertEqual(caught.exception.witness["kind"], "decode")
        spinning = change(self.elf, loop + 8, branch(loop + 8, loop + 8))
        with self.assertRaises(gate.AuditFailure) as caught:
            gate.audit_case(gate.Candidate(self.reference, spinning), gate.Case("empty", 0, 0, 0))
        self.assertEqual(caught.exception.witness["kind"], "control")
        self.assertEqual(caught.exception.witness["limit"], 160)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=ROOT / "results/cleanup_preservation.json")
    args = parser.parse_args(argv)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CleanupPreservationTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = dict(
        status="passed" if result.wasSuccessful() else "failed",
        scope="bounded decoded-instruction cleanup correspondence with independent source-step and transient lifetime oracles",
        unit_tests=result.testsRun,
        domain={"N": list(range(1, 9)), "K": list(range(16, 257, 16)), "B": 128,
                "index": "0<=i<=N", "count": "0<=c<=i+1, a supplied retirement-ledger premise",
                "tag": "0 or 1 for i<N; all-empty prefix at i=N",
                "base_joins": ["success/c=0", "index/c=0", "empty/c=0", "offset/c=1"],
                "symbolic": ["nonwrapping disjoint region bases", "result", "status in 0..3",
                             "preserved registers", "inactive payloads", "unchanged frame/arena words"],
                "interpretation": "exhaustive finite scalar/tag invariant envelope, including unreachable combinations; not enumeration of concrete arenas"},
        audit=CleanupPreservationTests.domain_report,
        mutation_count=len(CleanupPreservationTests.mutation_report), mutations=CleanupPreservationTests.mutation_report,
        positive_controls=CleanupPreservationTests.positive_report,
        limitations=[
            "Trusted narrow decoder/ELF parser and independently written interpreter; neither is formally verified.",
            "Region-relative aligned eight-byte memory model assumes nonwrapping disjoint allocations and a typed framed suffix.",
            "No numeric address-space alias/overflow theorem, arbitrary instruction semantics, or weak-memory/fault/concurrency model.",
            "Cutpoint ownership and prior-retirement ledger are premises; prefix bodies and main prologue/epilogue are not re-proved.",
            "Cleanup initialization, one Empty/Full iteration and array-release/ABI exit are checked; no whole-source or checker soundness theorem.",
            "Equivalent rejected candidates pass only this diagnostic audit; production image admission remains mandatory.",
        ],
        failures=[{"test": str(test), "traceback": trace} for test, trace in result.failures + result.errors],
    )
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "unit_tests": result.testsRun,
                      "cases": (report["audit"] or {}).get("cases"), "mutations": report["mutation_count"],
                      "report": str(args.report)}, indent=2))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
