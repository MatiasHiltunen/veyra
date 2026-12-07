#!/usr/bin/env python3
"""Run the bounded decoded body audit and independent preservation regressions.

This test driver may compile fixtures. The body interpreter and source oracle
must not use the emitter or the production native-flow transfer rules. Candidate
mutations run with immutable, previously admitted reference coordinates.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import ExitStack
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent
U64 = (1 << 64) - 1
NOP = 0xD503201F


def load_local(name, path):
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


gate = load_local("_veyra_body_preservation_test_engine", ROOT / "body_preservation.py")
emit = load_local("_veyra_body_preservation_test_emitter", ROOT / "emitter.py")


def source(n, k, overwrite=65535):
    # Fixture generation only. There is deliberately no source parser in the
    # preservation engine or its independent source transition specification.
    return (f"veyra-owner-spike 1\ndeclare main slots {n} bytes {k} cleanup_credit 16 ceiling 128\n"
            "fn main\ntake\nview\nptr\nspill_view\nspill_ptr\n"
            f"overwrite_offset {overwrite}\n"
            "call_clobber\nreload_view\nreload_ptr\nread\nend_view\nput\ncleanup\nreturn\nend\n")


def word(elf, pc):
    return struct.unpack_from("<I", elf, pc)[0]


def change(elf, pc, value):
    data = bytearray(elf)
    struct.pack_into("<I", data, pc, value)
    return bytes(data)


def immediate(elf, pc, value):
    """Change an ADD/SUB immediate (or scaled memory immediate field)."""
    return change(elf, pc, (word(elf, pc) & ~(0xFFF << 10)) | (value << 10))


def unscaled(elf, pc, value):
    return change(elf, pc, (word(elf, pc) & ~(0x1FF << 12)) | ((value & 0x1FF) << 12))


def movz(elf, pc, value):
    return change(elf, pc, (word(elf, pc) & ~(0xFFFF << 5)) | (value << 5))


def register(elf, pc, field, value):
    shifts = {"rd": 0, "rn": 5, "rm": 16}
    shift = shifts[field]
    return change(elf, pc, (word(elf, pc) & ~(31 << shift)) | (value << shift))


def branch(pc, target, *, link=False):
    return (0x94000000 if link else 0x14000000) | (((target - pc) // 4) & 0x3FFFFFF)


def conditional(elf, pc, *, target=None, condition=None):
    value = word(elf, pc)
    if target is not None:
        value = (value & ~(0x7FFFF << 5)) | ((((target - pc) // 4) & 0x7FFFF) << 5)
    if condition is not None:
        value = (value & ~15) | condition
    return change(elf, pc, value)


def independent_domain(n, k):
    """The finite test envelope, specified independently of gate.cases()."""
    for index in range(n):
        for offset in range(k - 7):
            yield (index, offset, 1, "success")
        for offset in (0, 1, k - 8, k - 7, k, 1 << 63, U64):
            yield (index, offset, 0, "empty")
        for offset in (k - 7, k - 1, k, k + 1, (1 << 63) - 1, 1 << 63, U64):
            yield (index, offset, 1, "offset")
    for index in (n, n + 1, (1 << 63) - 1, 1 << 63, U64):
        for offset in (0, k - 8, k - 7, k, 1 << 63, U64):
            # There is no selected slot when I>=N, so duplicating the case with
            # tag=0 would not add a different entry premise or executed path.
            yield (index, offset, 1, "index")


def helper_hashes(reference, elf):
    # The fixture contract has equal file/RVA text coordinates. Hash the actual
    # complete helper functions, including their frame instructions and return.
    return {f"{name}_sha256": hashlib.sha256(elf[start:end]).hexdigest()
            for name, start, end in reference.functions if name in ("clobber", "release")}


def verifier():
    # Reference.admit may reuse R2's immutable admission container. Whichever
    # reference module it uses, the actual verifier is patched in the no-admission
    # regression, rather than a similarly named but unused module.
    names = ("_veyra_body_preservation_reference_checker", "_veyra_cleanup_preservation_reference_checker")
    matches = [sys.modules[name] for name in names if name in sys.modules]
    if not matches:
        raise AssertionError("the admitted reference did not expose its checker module")
    return matches[0]


def swapped_view_homes(elf, labels):
    result = unscaled(elf, labels["reload_view"], -80)
    return unscaled(result, labels["reload_view"] + 4, -72)


def early_tag_commit(elf, labels):
    """Preserve final slot words, but commit ownership before its payload store."""
    pc = labels["put"]
    result = change(elf, pc + 4, word(elf, pc + 8))  # MOVZ x16,#1
    result = change(result, pc + 8, word(elf, pc + 12))  # STR x16,[x15,#0]
    return change(result, pc + 12, word(elf, pc + 4))  # STR x21,[x15,#8]


def early_take_clear(elf, labels):
    pc = labels["take"]
    result = change(elf, pc + 24, word(elf, pc + 28))
    return change(result, pc + 28, word(elf, pc + 24))


def stale_discarded_read_with_same_final_state(elf, labels):
    """Insert a dead-Ptr read while retaining every required final machine word.

    Clobber's caller-saved x16 is set to1, freeing the put MOVZ instruction for
    a shifted ADD/payload store. The genuine end_view NOP remains in place.
    """
    put = labels["put"]
    result = movz(elf, labels["clobber_body"] + 16 * 4, 1)
    result = change(result, put, (word(elf, labels["read"]) & ~31) | 31)
    result = change(result, put + 4, word(elf, put))
    return change(result, put + 8, word(elf, put + 4))


class BodyPreservationTests(unittest.TestCase):
    domain_report = None
    mutation_report = []
    positive_report = []
    model_report = []
    authority_report = []
    proof_event_report = []
    join_report = []
    lifetime_report = []
    first_failure_witness = None

    @classmethod
    def setUpClass(cls):
        artifact = emit.compile_source(source(4, 64))
        cls.elf, cls.manifest = artifact.elf, artifact.manifest
        cls.reference = gate.Reference.admit(cls.elf, cls.manifest)
        cls.labels = cls.reference.labels
        cls.candidate = gate.Candidate(cls.reference, cls.elf)
        cls.mutation_report, cls.positive_report, cls.model_report = [], [], []
        cls.authority_report, cls.proof_event_report = [], []
        cls.join_report = []
        cls.lifetime_report = []

    def test_full_N_K_finite_index_and_byte_offset_envelope(self):
        totals = dict(success=0, index=0, empty=0, offset=0)
        shapes, visited, instructions = [], set(), 0
        alignment = dict(aligned=0, unaligned=0)
        hashes = gate.implementation_hashes()
        for n in range(1, 9):
            for k in range(16, 257, 16):
                text = source(n, k)
                artifact = emit.compile_source(text)
                reference = gate.Reference.admit(artifact.elf, artifact.manifest)
                candidate = gate.Candidate(reference, artifact.elf)
                expected_domain = list(independent_domain(n, k))
                actual_domain = [(case.index, case.offset, case.tag) for case in gate.cases(reference)]
                expected_inputs = [entry[:3] for entry in expected_domain]
                self.assertEqual(len(expected_inputs), len(set(expected_inputs)), "duplicate specified entry case")
                self.assertEqual(len(actual_domain), len(set(actual_domain)), "duplicate engine entry case")
                self.assertEqual(set(actual_domain), set(expected_inputs), (n, k))
                per_shape = {kind: sum(row[3] == kind for row in expected_domain) for kind in totals}
                try:
                    result = gate.audit_candidate(candidate)
                except gate.AuditFailure as exc:
                    witness = dict(exc.witness, N=n, K=k)
                    type(self).first_failure_witness = witness
                    type(self).domain_report = {"status": "failed", "failure_witness": witness,
                                               "completed_shapes": len(shapes)}
                    raise
                self.assertEqual(result["cases"], len(expected_domain), (n, k))
                self.assertEqual(result["obligations"], per_shape, (n, k))
                for kind, count in per_shape.items():
                    totals[kind] += count
                for _, offset, _, outcome in expected_domain:
                    if outcome == "success":
                        alignment["unaligned" if offset % 8 else "aligned"] += 1
                instructions += result["interpreted_instructions"]
                visited.update(result["visited_pcs"])
                shapes.append(dict(N=n, K=k, B=128, cases=result["cases"], obligations=per_shape,
                                   source_sha256=hashlib.sha256(text.encode()).hexdigest(),
                                   elf_sha256=reference.elf_sha256, manifest_sha256=reference.manifest_sha256,
                                   **helper_hashes(reference, artifact.elf)))
            print(f"body preservation: completed N={n}, {len(shapes)} shapes, {sum(totals.values())} cases", flush=True)
        self.assertEqual(len(shapes), 128)
        self.assertEqual(totals, {"success": 74304, "index": 3840, "empty": 4032, "offset": 4032})
        self.assertEqual(sum(totals.values()), 86208)
        self.assertEqual(alignment, {"aligned": 9792, "unaligned": 64512})
        self.assertEqual(gate.implementation_hashes(), hashes, "audit implementation changed during execution")
        # Coverage confirms every instruction in these paths really ran. It is
        # not treated as a proof of all u64 values, arenas, or ISA instructions.
        expected_pcs = set(range(self.labels["body_start"], self.labels["cleanup_entry"], 4))
        expected_pcs.update(range(self.labels["fail_index"], self.labels["stack_abort"], 4))
        for name, start, end in self.reference.functions:
            if name in ("clobber", "release"):
                expected_pcs.update(range(start, end, 4))
        self.assertEqual(visited, expected_pcs)
        type(self).domain_report = dict(status="passed", shapes=128, cases=sum(totals.values()), obligations=totals,
                                       success_access_alignment=alignment, interpreted_instructions=instructions,
                                       visited_pcs=sorted(visited), implementation_sha256=hashes, artifacts=shapes)

    def test_actual_byte_mutations_have_executed_semantic_witnesses(self):
        elf, labels = self.elf, self.labels
        take, ptr, put = labels["take"], labels["ptr"], labels["put"]
        fail, helper = labels["fail_offset"], labels["release_body"]
        full = gate.Case(1, 3, 1)
        offset_failure = gate.Case(1, 57, 1)
        empty = gate.Case(1, 3, 0)
        bad_index = gate.Case(4, 3, 1)
        # All of these instructions are supported by the model. Unsupported
        # decoding/domain probes are tested separately and never inflate the
        # count of semantic mutation detections.
        mutants = [
            ("view_base_reload_reads_length_home", unscaled(elf, labels["reload_view"], -80), full),
            ("view_base_spilled_into_length_home", unscaled(elf, labels["spill_view"], -80), full),
            ("view_length_spilled_into_base_home", unscaled(elf, labels["spill_view"] + 4, -72), full),
            ("ptr_reload_reads_view_base_home", unscaled(elf, labels["reload_ptr"], -72), full),
            ("ptr_home_contains_scalar_offset", register(elf, labels["spill_ptr"], "rd", 24), full),
            ("ptr_recomputed_from_overwritten_offset", change(elf, labels["reload_ptr"], word(elf, ptr + 8)), full),
            ("ptr_uses_index_version", register(elf, ptr + 8, "rm", 22), full),
            ("view_base_uses_slot_region", register(elf, labels["view"], "rm", 20), full),
            ("view_length_shrunk", movz(elf, labels["view"] + 4, 63), full),
            ("view_length_enlarged", movz(elf, labels["view"] + 4, 80), full),
            ("read_uses_view_base_instead_of_ptr", register(elf, labels["read"], "rn", 9), full),
            ("read_uses_wrong_byte_range", immediate(elf, labels["read"], 1), full),
            ("clobbered_view_base_not_reloaded", change(elf, labels["reload_view"], NOP), full),
            ("clobbered_view_length_not_reloaded", change(elf, labels["reload_view"] + 4, NOP), full),
            ("clobbered_ptr_not_reloaded", change(elf, labels["reload_ptr"], NOP), full),
            ("expired_ptr_used_after_end_view", change(elf, put, word(elf, labels["read"])), full),
            ("expired_ptr_read_discarded_into_XZR", change(elf, put, (word(elf, labels["read"]) & ~31) | 31), full),
            ("expired_ptr_home_reloaded_after_end_view", change(elf, put, word(elf, labels["reload_ptr"])), full),
            ("expired_view_home_reloaded_after_end_view", change(elf, put, word(elf, labels["reload_view"])), full),
            ("put_tag_committed_before_payload_store", early_tag_commit(elf, labels), full),
            ("take_tag_cleared_before_payload_load", early_take_clear(elf, labels), full),
            ("take_omits_tag_clear", change(elf, take + 28, NOP), full),
            ("put_omits_payload_store", change(elf, put + 4, NOP), full),
            ("put_omits_tag_commit", change(elf, put + 12, NOP), full),
            ("index_guard_allows_index_equal_N", conditional(elf, take + 4, condition=8), bad_index),
            ("offset_guard_allows_K_minus_7", immediate(elf, ptr, 57), offset_failure),
            ("offset_guard_rejects_last_valid_byte", conditional(elf, ptr + 4, condition=2), gate.Case(1, 56, 1)),
            ("signed_offset_guard_allows_u64_max", conditional(elf, ptr + 4, condition=12), gate.Case(1, U64, 1)),
            ("empty_guard_reversed", conditional(elf, take + 20, condition=0), empty),
            ("index_failure_redirected_to_empty", conditional(elf, take + 4, target=labels["fail_empty"]), bad_index),
            ("clobber_call_targets_release", change(elf, labels["call_clobber"], branch(labels["call_clobber"], labels["release"], link=True)), full),
            ("clobber_call_skips_its_frame_save", change(elf, labels["call_clobber"], branch(labels["call_clobber"], labels["clobber_body"], link=True)), full),
            ("clobber_writes_array_live_field", change(elf, labels["clobber_body"] + 68, 0xF900027F), full),
            ("clobber_writes_caller_ptr_home", change(elf, labels["clobber_body"] + 68, 0xF80183BF), full),
            ("clobber_destroys_saved_arena_register", register(elf, labels["clobber_body"] + 68, "rd", 19), full),
            ("clobber_destroys_reserved_floor", register(elf, labels["clobber_body"] + 68, "rd", 28), full),
            ("offset_failure_releases_before_view_end", conditional(elf, ptr + 4, target=fail + 8), offset_failure),
            ("offset_failure_omits_release_call", change(elf, fail + 12, NOP), offset_failure),
            ("offset_failure_bypasses_release_and_count", change(elf, fail + 8, branch(fail + 8, labels["cleanup_entry"])), offset_failure),
            ("offset_failure_calls_clobber", change(elf, fail + 12, branch(fail + 12, labels["clobber"], link=True)), offset_failure),
            ("offset_failure_count_not_incremented", immediate(elf, fail + 16, 0), offset_failure),
            ("offset_failure_count_incremented_twice", immediate(elf, fail + 16, 2), offset_failure),
            ("release_uses_wrong_header_address", immediate(elf, helper, 8), offset_failure),
            ("release_omits_live_store", change(elf, helper + 4, NOP), offset_failure),
            ("release_count_store_hits_live_field", immediate(elf, helper + 16, 0), offset_failure),
            ("release_count_incremented_twice", immediate(elf, helper + 12, 2), offset_failure),
            ("success_status_changed", movz(elf, put + 16, 1), full),
            ("index_status_changed", movz(elf, labels["fail_index"], 2), bad_index),
            ("empty_status_changed", movz(elf, labels["fail_empty"], 1), empty),
            ("offset_status_changed", movz(elf, fail, 2), offset_failure),
            ("read_result_discarded_into_scratch", register(elf, labels["read"], "rd", 17), full),
            ("failure_result_nonzero", movz(elf, labels["fail_empty"] + 4, 1), empty),
            ("initial_retirement_counter_nonzero", movz(elf, labels["body_start"] + 20, 1), full),
        ]
        results = []
        for name, data, case in mutants:
            with self.subTest(mutation=name):
                record = dict(name=name, candidate_sha256=hashlib.sha256(data).hexdigest(),
                              reference_sha256=self.reference.elf_sha256,
                              case={"index": case.index, "offset": case.offset, "tag": case.tag})
                self.assertNotEqual(data, elf)
                verdict = verifier().verify_image(data, self.manifest)
                record["checker_accepted"] = verdict["accepted"]
                self.assertFalse(verdict["accepted"], name)
                try:
                    candidate = gate.Candidate(self.reference, data)
                    gate.audit_case(candidate, case)
                except gate.AuditFailure as exc:
                    record.update(status="detected", witness=exc.witness)
                else:
                    record.update(status="undetected", witness={"kind": "missing_failure", "message": name})
                results.append(record)
                type(self).mutation_report = list(results)
                witness = record["witness"]
                if record["status"] != "detected" or witness["kind"] not in ("correspondence", "memory_contract", "control"):
                    if type(self).first_failure_witness is None:
                        type(self).first_failure_witness = dict(witness, mutation=name)
                self.assertEqual(record["status"], "detected", record)
                self.assertIn(witness["kind"], ("correspondence", "memory_contract", "control"), record)
                self.assertGreater(witness["executed_instructions"], 0, record)
                if name.startswith("expired_"):
                    # These execute the real end_view NOP, then an actual read
                    # or home reload. A template/marker mismatch would be weak
                    # evidence and must not stand in for expired authority.
                    self.assertEqual(witness["kind"], "memory_contract", record)
                    self.assertEqual(witness["pc"], put, record)
                if name in ("offset_failure_releases_before_view_end", "clobber_writes_caller_ptr_home"):
                    self.assertEqual(witness["kind"], "memory_contract", record)
                if name == "offset_failure_releases_before_view_end":
                    self.assertEqual(witness["pc"], helper + 4, record)
                if name == "clobber_writes_caller_ptr_home":
                    self.assertEqual(witness["pc"], labels["clobber_body"] + 68, record)
                source_fields = {"success_status_changed": "x24", "index_status_changed": "x24",
                                 "empty_status_changed": "x24", "offset_status_changed": "x24",
                                 "read_result_discarded_into_scratch": "x23", "failure_result_nonzero": "x23",
                                 "initial_retirement_counter_nonzero": "x26",
                                 "offset_failure_count_not_incremented": "x26",
                                 "offset_failure_count_incremented_twice": "x26"}
                if name in source_fields:
                    self.assertEqual(witness["kind"], "correspondence", record)
                    self.assertEqual(witness["field"], source_fields[name], record)
        self.assertEqual(len(results), len(mutants))
        self.assertGreaterEqual(len(results), 50)

    def test_equal_bits_do_not_reconstitute_typed_home_or_offset_authority(self):
        # These probe the declared authority model, not an unsafe numeric read:
        # at O=0 the raw address bits and returned bytes can coincide. They are
        # kept out of the principal source/native mismatch mutation count.
        artifact = emit.compile_source(source(4, 64, overwrite=0))
        reference = gate.Reference.admit(artifact.elf, artifact.manifest)
        pc = reference.labels["reload_ptr"]
        recomputed = change(artifact.elf, pc, word(artifact.elf, reference.labels["ptr"] + 8))
        wrong_home = unscaled(self.elf, self.labels["reload_ptr"], -72)
        probes = [
            ("view_base_bits_are_not_Ptr_home_authority", self.reference, self.manifest, wrong_home),
            ("equal_overwrite_bits_are_not_original_offset_version", reference, artifact.manifest, recomputed),
        ]
        for name, frozen, manifest, data in probes:
            with self.subTest(probe=name):
                self.assertFalse(verifier().verify_image(data, manifest)["accepted"])
                with self.assertRaises(gate.AuditFailure) as caught:
                    gate.audit_case(gate.Candidate(frozen, data), gate.Case(1, 0, 1))
                witness = caught.exception.witness
                self.assertEqual(witness["kind"], "memory_contract", witness)
                self.assertGreater(witness["executed_instructions"], 0)
                type(self).authority_report.append(dict(name=name, status="rejected", checker_accepted=False,
                    candidate_sha256=hashlib.sha256(data).hexdigest(), reference_sha256=frozen.elf_sha256,
                    case={"index": 1, "offset": 0, "tag": 1}, witness=witness,
                    interpretation="typed authority boundary; equal concrete bits alone do not claim a numeric counterexample"))

    def test_end_view_proof_event_requires_its_frozen_NOP(self):
        pc = self.labels["end_view"]
        data = change(self.elf, pc, branch(pc, self.labels["put"]))
        self.assertFalse(verifier().verify_image(data, self.manifest)["accepted"])
        with self.assertRaises(gate.AuditFailure) as caught:
            gate.audit_case(gate.Candidate(self.reference, data), gate.Case(1, 3, 1))
        witness = caught.exception.witness
        self.assertIn(witness["kind"], ("memory_contract", "control"))
        self.assertGreater(witness["executed_instructions"], 0)
        type(self).proof_event_report.append(dict(name="end_view_NOP_replaced_by_same_destination_branch",
            status="rejected", candidate_sha256=hashlib.sha256(data).hexdigest(), witness=witness,
            interpretation="frozen proof-event/profile obligation, separate from actual expired-access regressions"))

    def test_expired_discarded_read_can_preserve_final_machine_state(self):
        put = self.labels["put"]
        data = stale_discarded_read_with_same_final_state(self.elf, self.labels)
        self.assertEqual(word(data, self.labels["end_view"]), NOP)
        self.assertFalse(verifier().verify_image(data, self.manifest)["accepted"])
        candidate = gate.Candidate(self.reference, data)
        case = gate.Case(1, 3, 1)
        before = gate.cutpoint(self.reference, case)
        expected = gate.source_body_step(before)

        class OneExpiredReadUnobserved(gate.Machine):
            """Test-only countercheck; the public audit has no weakening flag."""
            suppressed_checks = 0

            def _provider_access(self, kind, address):
                if (self.pc == put and kind == "read" and self._instruction.rd == 31
                        and address == gate.Address("provider", 16 + case.offset)
                        and self.view_epoch is None):
                    self.suppressed_checks += 1
                    return
                return super()._provider_access(kind, address)

        unobserved = OneExpiredReadUnobserved(candidate, before)
        terminal = unobserved.run()
        gate.compare(before, expected, unobserved, terminal)
        self.assertEqual(unobserved.suppressed_checks, 1)
        with self.assertRaises(gate.AuditFailure) as caught:
            gate.audit_case(candidate, case)
        witness = caught.exception.witness
        self.assertEqual(witness["kind"], "memory_contract")
        self.assertEqual(witness["pc"], put)
        self.assertGreater(witness["executed_instructions"], 0)
        type(self).lifetime_report.append(dict(name="expired_XZR_read_with_unchanged_final_source_state",
            status="detected", checker_accepted=False, candidate_sha256=candidate.sha256,
            case={"index": case.index, "offset": case.offset, "tag": case.tag}, witness=witness,
            unobserved_final_state_agrees=True, suppressed_checks=unobserved.suppressed_checks,
            interpretation="only the single expired-read observation is suppressed in a local test subclass; ordinary audit always enforces it"))

    def test_semantically_equivalent_positive_controls(self):
        elf, labels = self.elf, self.labels
        # The source offset overwrite literal is irrelevant to the immutable
        # original Ptr version. A different native load addressing form with
        # the same effective address demonstrates audit equivalence even when
        # the production closed-template checker rejects the candidate.
        controls = [
            ("different_scalar_overwrite_literal", movz(elf, labels["overwrite_offset"], 7), True),
            ("alternate_zero_immediate_encoding", change(elf, labels["clobber_epilogue"],
              word(elf, labels["clobber_epilogue"]) ^ (1 << 22)), True),
            ("equivalent_unscaled_buffer_read", change(elf, labels["read"], 0xF8400177), False),
            ("view_reload_registers_swapped_with_matching_live_pieces", swapped_view_homes(elf, labels), False),
        ]
        for name, data, admitted in controls:
            with self.subTest(control=name):
                self.assertNotEqual(data, elf)
                self.assertEqual(verifier().verify_image(data, self.manifest)["accepted"], admitted)
                candidate = gate.Candidate(self.reference, data)
                result = gate.audit_candidate(candidate)
                self.assertEqual(result["cases"], len(list(independent_domain(4, 64))))
                type(self).positive_report.append(dict(name=name, candidate_sha256=candidate.sha256,
                    checker_accepted=admitted, status="passed", audit=result,
                    scope="body-to-cleanup correspondence under frozen reference premises; not production admission"))

    def test_candidate_execution_never_requests_admission(self):
        changed = movz(self.elf, self.labels["put"] + 16, 1)
        # Frozen reference admission has already happened. Both accepted bytes
        # and a production-rejected mutant must execute without any new checker
        # request, including the candidate constructor's decode operation.
        flow = sys.modules["_veyra_native_owner_r1_instruction_flow"]
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(verifier(), "verify_image", side_effect=AssertionError("candidate admission called")))
            stack.enter_context(mock.patch.object(flow, "NativeFlow", side_effect=AssertionError("native-flow rules called")))
            stack.enter_context(mock.patch.object(flow, "helper_effect", side_effect=AssertionError("native-flow helper effects called")))
            gate.audit_case(gate.Candidate(self.reference, self.elf), gate.Case(1, 3, 1))
            gate.audit_case(gate.Candidate(self.reference, self.elf), gate.Case(1, 57, 1))
            with self.assertRaises(gate.AuditFailure) as caught:
                gate.audit_case(gate.Candidate(self.reference, changed), gate.Case(1, 3, 1))
            self.assertEqual(caught.exception.witness["kind"], "correspondence")
            self.assertGreater(caught.exception.witness["executed_instructions"], 0)

    def test_reference_coordinates_are_frozen(self):
        proposal = copy.deepcopy(self.manifest)
        reference = gate.Reference.admit(self.elf, proposal)
        proposal["labels"]["end_view"] = proposal["labels"]["put"]
        proposal["labels"]["fail_offset"] = proposal["labels"]["cleanup_entry"]
        proposal["functions"][1]["start"] = 0
        proposal["N"], proposal["K"] = 1, 16
        self.assertEqual((reference.N, reference.K), (4, 64))
        self.assertEqual(reference.labels["end_view"], self.labels["end_view"])
        self.assertEqual(reference.labels["fail_offset"], self.labels["fail_offset"])
        self.assertEqual(reference.functions, self.reference.functions)
        with self.assertRaises(TypeError):
            reference.labels["end_view"] = 0
        gate.audit_case(gate.Candidate(reference, self.elf), gate.Case(3, 55, 1))

    def test_source_oracle_input_is_not_mutated_by_native_execution(self):
        for case in (gate.Case(1, 3, 1), gate.Case(1, 3, 0), gate.Case(4, U64, 1), gate.Case(1, 57, 1)):
            with self.subTest(index=case.index, offset=case.offset, tag=case.tag):
                before = gate.cutpoint(self.reference, case)
                initial = dict(before.memory.initial)
                incoming = dict(before.regs)
                with mock.patch.object(gate, "Machine", side_effect=AssertionError("source oracle used native execution")), \
                     mock.patch.object(gate, "buffer_word", side_effect=AssertionError("source oracle used native byte-read routine")):
                    expected = gate.source_body_step(before)
                expected_initial = dict(expected.memory.initial)
                expected_writes = dict(expected.memory.writes)
                machine = gate.Machine(self.candidate, before)
                gate.compare(before, expected, machine, machine.run())
                self.assertEqual(before.memory.initial, initial)
                self.assertEqual(before.memory.writes, {})
                self.assertEqual(before.regs, incoming)
                self.assertEqual(expected.memory.initial, expected_initial)
                self.assertEqual(expected.memory.writes, expected_writes)

    def test_entry_premises_and_source_joins_cover_all_four_outcomes(self):
        examples = [(gate.Case(1, 3, 1), "success", 0, 0),
                    (gate.Case(4, U64, 1), "index", 1, 0),
                    (gate.Case(1, U64, 0), "empty", 2, 0),
                    (gate.Case(1, 57, 1), "offset", 3, 1)]
        for case, outcome, status, count in examples:
            with self.subTest(outcome=outcome):
                before = gate.cutpoint(self.reference, case)
                self.assertEqual(before.regs[1], case.index)
                self.assertEqual(before.regs[2], case.offset)
                # Main's body has not run: these are not fabricated cleanup
                # result/status/count or owner facts supplied as premises.
                self.assertNotEqual(before.regs[23], 0)
                self.assertNotEqual(before.regs[24], status)
                self.assertNotEqual(before.regs[26], count)
                expected = gate.source_body_step(before)
                self.assertEqual(expected.regs[24], status)
                self.assertEqual(expected.regs[26], count)
                if outcome != "success":
                    self.assertEqual(expected.regs[23], 0)
                audited = gate.audit_case(self.candidate, case)
                self.assertEqual(audited["outcome"], outcome)
                join = audited["join"]
                for actual, register_number in (("x19", 19), ("x20", 20), ("result", 23),
                                                ("status", 24), ("count", 26)):
                    self.assertEqual(join[actual], gate.describe(expected.regs[register_number]), (outcome, actual))
                self.assertEqual(join["sp"], gate.describe(before.sp))
                self.assertEqual(join["fp"], gate.describe(before.regs[29]))
                self.assertEqual(join["x28"], gate.describe(before.regs[28]))
                for obligation in ("closed_slots", "no_owner", "no_view", "no_active_homes"):
                    self.assertIs(join[obligation], True, (outcome, obligation))
                self.assertEqual(join["retired"], count)
                type(self).join_report.append(dict(outcome=outcome,
                    case={"index": case.index, "offset": case.offset, "tag": case.tag}, actual_cleanup_join=join,
                    interpretation="actual decoded execution establishes the input obligations of the separate cleanup audit"))

    def test_unaligned_source_reads_keep_distinct_byte_dependencies(self):
        # Initial buffer bytes are independent symbols. An unaligned eight-byte
        # read cannot collapse to an aligned word, numeric test pattern, or zero.
        outputs = []
        for offset in range(9):
            before = gate.cutpoint(self.reference, gate.Case(1, offset, 1))
            outputs.append(gate.source_body_step(before).regs[23])
            gate.audit_case(self.candidate, before.case)
        for left in range(len(outputs)):
            for right in range(left):
                self.assertNotEqual(outputs[left], outputs[right], (left, right))

    def test_native_byte_rounding_fault_disagrees_with_independent_source(self):
        native_buffer_word = gate.buffer_word
        # Inject a native-model bug rather than a candidate mutation: rounding
        # down a valid unaligned address must disagree with the source oracle.
        # This would co-fail silently if both sides shared the same read helper.
        with mock.patch.object(gate, "buffer_word", side_effect=lambda offset: native_buffer_word(offset & ~7)):
            with self.assertRaises(gate.AuditFailure) as caught:
                gate.audit_case(self.candidate, gate.Case(1, 3, 1))
        witness = caught.exception.witness
        self.assertEqual(witness["kind"], "correspondence")
        self.assertEqual(witness["field"], "x23")
        self.assertGreater(witness["executed_instructions"], 0)
        type(self).model_report.append(dict(name="native_unaligned_read_rounds_down", status="detected",
            witness=witness, interpretation="native model fault injection, separate from actual-byte candidate mutation counts"))

    def test_unsigned_branch_flags_and_u64_arithmetic(self):
        machine = gate.Machine(self.candidate, gate.cutpoint(self.reference, gate.Case(1, 3, 1)))
        for left, right in ((0, 0), (0, 1), (1, 0), (3, 4), (4, 4), (5, 4),
                            (56, 56), (57, 56), ((1 << 63) - 1, 1 << 63),
                            (1 << 63, 1), (U64, 0), (0, U64)):
            machine.arithmetic(left, right, subtract=True, flags=True)
            self.assertEqual(machine.condition(0), left == right)
            self.assertEqual(machine.condition(1), left != right)
            self.assertEqual(machine.condition(2), left >= right)
            self.assertEqual(machine.condition(3), left < right)
            self.assertEqual(machine.condition(8), left > right)
            self.assertEqual(machine.condition(9), left <= right)
        self.assertEqual(machine.arithmetic(U64, 1, flags=True), 0)
        self.assertEqual(machine.flags, (False, True, True, False))
        self.assertEqual(machine.arithmetic(0, 1, subtract=True), U64)
        machine.arithmetic((1 << 63) - 1, 1, flags=True)
        self.assertEqual(machine.flags, (True, False, False, True))

    def test_invalid_cutpoint_inputs_fail_closed(self):
        invalid = [(-1, 0, 1), (U64 + 1, 0, 1), (0, -1, 1), (0, U64 + 1, 1),
                   (True, 0, 1), (0, False, 1), (0, 0, True), (0.0, 0, 1),
                   (0, 0.0, 1), (0, 0, 1.0), (0, 0, -1), (0, 0, 2)]
        for index, offset, tag in invalid:
            with self.subTest(index=index, offset=offset, tag=tag):
                with self.assertRaises(gate.AuditFailure) as caught:
                    gate.cutpoint(self.reference, gate.Case(index, offset, tag))
                self.assertEqual(caught.exception.witness["kind"], "input")

    def test_unsupported_words_and_nontermination_fail_closed(self):
        pc = self.labels["take"]
        with self.assertRaises(gate.AuditFailure) as caught:
            gate.Candidate(self.reference, change(self.elf, pc, 0))
        self.assertEqual(caught.exception.witness["kind"], "decode")
        type(self).model_report.append(dict(name="invalid_instruction_word", status="rejected", witness=caught.exception.witness))
        spin = change(self.elf, pc, branch(pc, pc))
        with self.assertRaises(gate.AuditFailure) as caught:
            gate.audit_case(gate.Candidate(self.reference, spin), gate.Case(1, 3, 1))
        self.assertEqual(caught.exception.witness["kind"], "control")
        self.assertGreater(caught.exception.witness["executed_instructions"], 0)
        self.assertIn("limit", caught.exception.witness)
        type(self).model_report.append(dict(name="instruction_budget_exhaustion", status="rejected", witness=caught.exception.witness))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=ROOT / "results/body_preservation.json")
    args = parser.parse_args(argv)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(BodyPreservationTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    failures = [{"test": str(test), "traceback": trace} for test, trace in result.failures + result.errors]
    first = BodyPreservationTests.first_failure_witness
    if first is None and failures:
        first = {"kind": "test_failure", **failures[0]}
    report = dict(
        status="passed" if result.wasSuccessful() else "failed",
        scope="bounded decoded body-to-cleanup correspondence with independent source, byte-read, and lifetime oracles",
        unit_tests=result.testsRun,
        domain={"N": list(range(1, 9)), "K": list(range(16, 257, 16)), "B": 128,
                "success": "every selected index 0<=I<N and every byte offset 0<=O<=K-8, selected tag Full",
                "empty": {"indices": "0<=I<N", "offsets": ["0", "1", "K-8", "K-7", "K", "2^63", "2^64-1"]},
                "offset_failure": {"indices": "0<=I<N", "offsets": ["K-7", "K-1", "K", "K+1", "2^63-1", "2^63", "2^64-1"]},
                "index_failure": {"indices": ["N", "N+1", "2^63-1", "2^63", "2^64-1"],
                                  "offsets": ["0", "K-8", "K-7", "K", "2^63", "2^64-1"]},
                "symbolic": ["nonwrapping disjoint region bases", "each initialized buffer byte",
                             "framed unselected slot/provider resources", "preserved entry registers and frame words"],
                "interpretation": "finite shape/index/byte-offset coverage plus selected invalid-u64 boundaries; not exhaustive enumeration of all 64-bit inputs or concrete arenas"},
        audit=BodyPreservationTests.domain_report,
        mutation_count=len(BodyPreservationTests.mutation_report), mutations=BodyPreservationTests.mutation_report,
        positive_controls=BodyPreservationTests.positive_report,
        model_regressions=BodyPreservationTests.model_report,
        authority_regressions=BodyPreservationTests.authority_report,
        proof_event_regressions=BodyPreservationTests.proof_event_report,
        cleanup_join_evidence=BodyPreservationTests.join_report,
        lifetime_equal_final_state_controls=BodyPreservationTests.lifetime_report,
        first_failure_witness=first,
        implementation_sha256=gate.implementation_hashes(),
        limitations=[
            "The narrow decoder/ELF parser and independently written interpreter/source oracle are trusted, not formally verified.",
            "Region-relative addresses assume typed disjoint nonwrapping extents; no numeric address-space refinement is proved.",
            "All valid offsets and selected indices are enumerated, but invalid u64 values use explicit finite boundary samples.",
            "The selected slot is modeled explicitly; other admitted slot/provider resources remain a symbolic frame, not enumerated concrete arenas.",
            "Frozen reference view-copy/extent coordinates and end_view NOP/offset-failure weakening coordinates are proof-event premises; coordinates alone cannot create ownership or initialization, and an ISA NOP alone has no lifetime meaning.",
            "Execution begins at the admitted post-prologue body_start and ends before cleanup_entry; main prologue/epilogue and the cleanup loop are separate obligations.",
            "Unaligned ordinary reads use symbolic initialized bytes under the admitted Normal-memory alignment contract; faults, concurrency, weak memory, and hardware behavior are outside scope.",
            "Passing a modified candidate establishes only this bounded diagnostic correspondence and never grants production execution admission.",
        ],
        failures=failures,
    )
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "unit_tests": result.testsRun,
                      "cases": (report["audit"] or {}).get("cases"), "mutations": report["mutation_count"],
                      "report": str(args.report)}, indent=2))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
