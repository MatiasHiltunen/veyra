"""Observer sensitivity controls; actual execution is mandatory, never skipped."""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from spike.emitter import compile_source
from spike import checker as native

from . import corpus
from . import execution as observer


def spec_for(n=8, bank="bank4"):
    return next(spec for spec in corpus.case_specs()
                if spec["additions"] == n and spec["bank"] == bank)


def result_tuple(observation):
    return {key: observation[key] for key in ("status", "result", "failure")}


def patch_word(elf, pc, word):
    changed = bytearray(elf)
    struct.pack_into("<I", changed, pc, word)
    return bytes(changed)


class VeyraExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = {spec["case_id"]: compile_source(corpus.veyra_source(spec))
                         for spec in corpus.case_specs()}

    def artifact(self, spec):
        return self.artifacts[spec["case_id"]]

    def run_case(self, spec=None, a=7, b=2, extent=256, bias=0x10000000):
        spec = spec or spec_for()
        artifact = self.artifact(spec)
        return observer.execute_veyra(artifact.elf, artifact.manifest, spec, a, b, extent, bias)

    def retained(self):
        spec = spec_for()
        artifact = self.artifact(spec)
        return spec, artifact, self.run_case(spec)

    def validate(self, spec, artifact, observation):
        return observer.validate_observation(artifact.elf, artifact.manifest, spec, observation)

    def forced_run(self, spec, pc, word, a=7, b=2, extent=256):
        """Explicit observer-only diagnostic; never public admission evidence."""
        artifact = self.artifact(spec)
        admitted = observer._admit(artifact.elf, artifact.manifest, spec, "veyra")
        changed = patch_word(artifact.elf, pc, word)
        forced = replace(admitted, elf=changed, image=native.parse_elf(changed))
        return observer._run_admitted(forced, observer._inputs(a, b, extent, 0x10000000))

    def test_identity_instruction_and_stack_counts_all_banks(self):
        for bank, instructions, memory_count in (("bank0", 22, 2), ("bank4", 30, 6), ("bank8", 38, 10)):
            spec = spec_for(0, bank)
            with self.subTest(bank=bank):
                observation = self.run_case(spec, 17, 91)
                self.assertEqual(result_tuple(observation), {"status": "ok", "result": 17, "failure": None})
                self.assertEqual(observation["instruction_count"], instructions)
                self.assertEqual(observation["max_stack_depth"], spec["F"])
                self.assertEqual(observation["memory_read_count"], memory_count)
                self.assertEqual(observation["memory_write_count"], memory_count)
                self.assertEqual(observation["memory_read_bytes"], memory_count * 8)
                self.assertEqual(observation["memory_write_bytes"], memory_count * 8)
                self.assertGreater(observation["initial_registers"][28], 1 << 32)
                self.assertEqual(observation["terminal_pc"], observer.SENTINEL)

    def test_all_shapes_outcomes_and_failure_priority(self):
        for spec in corpus.case_specs():
            n = spec["additions"]
            for a, b in ((0, 1), (observer.U64, 1), (observer.U64 - n, 1)):
                for extent in (240, 256):
                    with self.subTest(case=spec["case_id"], a=a, b=b, extent=extent):
                        observation = self.run_case(spec, a, b, extent)
                        self.assertEqual(result_tuple(observation), corpus.oracle(n, a, b, extent))
                        if extent < 256:
                            self.assertEqual(observation["instruction_count"], 8)
                            self.assertEqual(observation["memory_events"], [])
                            self.assertEqual(observation["max_stack_depth"], 0)
                            self.assertEqual(observation["final_registers"][:2], [a, b])

    def test_load_bias_does_not_change_relative_trace(self):
        spec = spec_for(64, "bank8")
        observations = [self.run_case(spec, 2, 3, 4096, bias) for bias in corpus.LOAD_BIASES]
        for observation in observations[1:]:
            for key in ("instruction_trace", "memory_events", "instruction_count", "status", "result"):
                self.assertEqual(observation[key], observations[0][key])

    def test_fresh_replay_accepts_valid_observation(self):
        spec, artifact, observation = self.retained()
        verdict = self.validate(spec, artifact, observation)
        self.assertTrue(verdict["accepted"])
        self.assertTrue(verdict["replayed"])
        self.assertEqual(verdict["instruction_count"], observation["instruction_count"])

    def test_unpinned_execution_engine_rejects(self):
        with patch("unicorn.__version__", "unsupported"):
            with self.assertRaisesRegex(observer.ExecutionRejected, "pinned Unicorn"):
                self.run_case()

    def test_actual_bad_guard_rejects_before_unicorn_creation(self):
        spec = spec_for()
        artifact = self.artifact(spec)
        changed = patch_word(artifact.elf, 4096, 0xD280000F)  # E=0, metadata still E=256
        with patch("unicorn.Uc", side_effect=AssertionError("must not execute")):
            with self.assertRaisesRegex(observer.ExecutionRejected, "native image rejected"):
                observer.execute_veyra(changed, artifact.manifest, spec, 0, 1, 256, 0x10000000)

    def test_caller_contract_is_not_taken_from_manifest(self):
        artifact = self.artifact(spec_for(8, "bank4"))
        for expected in (spec_for(8, "bank8"), spec_for(1, "bank4")):
            with self.subTest(expected=expected["case_id"]):
                with self.assertRaises(observer.ExecutionRejected):
                    observer.execute_veyra(artifact.elf, artifact.manifest, expected, 0, 1, 256, 0x10000000)

    def test_strict_expected_and_input_types(self):
        spec = spec_for(0)
        artifact = self.artifact(spec)
        for key in ("additions", "F", "K", "E", "B"):
            bad = copy.deepcopy(spec)
            bad[key] = float(bad[key])
            with self.subTest(key=key), self.assertRaises(observer.ExecutionRejected):
                observer.execute_veyra(artifact.elf, artifact.manifest, bad, 0, 1, 256, 0x10000000)
        for values in ((True, 1, 256, 0x10000000), (0, 1.0, 256, 0x10000000),
                       (0, 1, 256.0, 0x10000000), (0, 1, 256, float(0x10000000)),
                       (-1, 1, 256, 0x10000000), (0, 1, 255, 0x10000000),
                       (0, 1, 256, 0x10000001)):
            with self.subTest(values=values), self.assertRaises(observer.ExecutionRejected):
                observer.execute_veyra(artifact.elf, artifact.manifest, spec, *values)

    def test_native_safety_does_not_supply_source_correspondence(self):
        spec = spec_for(1, "bank0")
        wrong_source = corpus.veyra_source(spec).replace("carry acc arg0", "carry acc arg1")
        artifact = compile_source(wrong_source)
        observation = observer.execute_veyra(artifact.elf, artifact.manifest, spec, 5, 2, 256, 0x10000000)
        self.assertTrue(native.verify_image(artifact.elf, artifact.manifest)["accepted"])
        self.assertEqual(observation["result"], 4)
        self.assertNotEqual(result_tuple(observation), corpus.oracle(1, 5, 2, 256))
        self.assertTrue(self.validate(spec, artifact, observation)["accepted"])

    def test_forced_native_x28_clobber_is_observed(self):
        spec = spec_for()
        body = self.artifact(spec).manifest["functions"][0]["body_start"]
        with self.assertRaisesRegex(observer.ExecutionRejected, "x28"):
            self.forced_run(spec, body, 0xAA0003FC)  # MOV x28,x0

    def test_forced_out_of_range_native_store_is_observed(self):
        spec = spec_for()
        body = self.artifact(spec).manifest["functions"][0]["body_start"]
        with self.assertRaises(observer.ExecutionRejected):
            self.forced_run(spec, body, 0xF9000000, a=0)  # STR x0,[x0]

    def test_forced_store_into_unallocated_headroom_is_observed(self):
        spec = spec_for()
        body = self.artifact(spec).manifest["functions"][0]["body_start"]
        with self.assertRaisesRegex(observer.ExecutionRejected, "allocated frame"):
            self.forced_run(spec, body, 0xF81F03E0)  # STUR x0,[SP,#-16]

    def test_forced_native_loop_hits_budget(self):
        spec = spec_for()
        body = self.artifact(spec).manifest["functions"][0]["body_start"]
        with patch.object(observer, "MAX_STEPS", 64):
            with self.assertRaisesRegex(observer.ExecutionRejected, "budget"):
                self.forced_run(spec, body, 0x14000000)  # B self

    def test_forced_other_brk_is_not_stack_abort(self):
        spec = spec_for()
        abort = self.artifact(spec).manifest["functions"][0]["stack_abort"]
        with self.assertRaisesRegex(observer.ExecutionRejected, "unrecognized native exception"):
            self.forced_run(spec, abort, 0xD4200A40, extent=240)  # BRK #0x52

    def test_wrong_count_and_trace_truncation_reject(self):
        spec, artifact, original = self.retained()
        bad = copy.deepcopy(original)
        bad["instruction_count"] += 1
        with self.assertRaisesRegex(observer.ExecutionRejected, "instruction_count"):
            self.validate(spec, artifact, bad)
        bad = copy.deepcopy(original)
        bad["instruction_trace"].pop()
        with self.assertRaises(observer.ExecutionRejected):
            self.validate(spec, artifact, bad)

    def test_internally_rehashed_duplicate_instruction_fails_replay(self):
        spec, artifact, bad = self.retained()
        admitted = observer._admit(artifact.elf, artifact.manifest, spec, "veyra")
        body = artifact.manifest["functions"][0]["body_start"]
        index = next(i for i, row in enumerate(bad["instruction_trace"]) if row[0] == body)
        bad["instruction_trace"].insert(index, list(bad["instruction_trace"][index]))
        for event in bad["memory_events"]:
            if event[0] >= index:
                event[0] += 1
        bad.update(observer._metrics(bad["instruction_trace"], bad["memory_events"], bad["final_sp"], admitted.regions))
        observer._check_observation(admitted, bad)  # Structural identities alone are insufficient.
        with self.assertRaisesRegex(observer.ExecutionRejected, "fresh deterministic replay"):
            self.validate(spec, artifact, bad)

    def test_internally_rehashed_wrong_memory_value_fails_replay(self):
        spec, artifact, bad = self.retained()
        admitted = observer._admit(artifact.elf, artifact.manifest, spec, "veyra")
        bad["memory_events"][0][5] ^= 1
        bad.update(observer._metrics(bad["instruction_trace"], bad["memory_events"], bad["final_sp"], admitted.regions))
        observer._check_observation(admitted, bad)
        with self.assertRaisesRegex(observer.ExecutionRejected, "fresh deterministic replay"):
            self.validate(spec, artifact, bad)

    def test_memory_bounds_and_instruction_binding_reject(self):
        spec, artifact, original = self.retained()
        for field, value in ((1, 0), (3, -272), (4, True)):
            bad = copy.deepcopy(original)
            bad["memory_events"][0][field] = value
            with self.subTest(field=field), self.assertRaises(observer.ExecutionRejected):
                self.validate(spec, artifact, bad)

    def test_abi_and_floor_observation_corruption_reject(self):
        spec, artifact, original = self.retained()
        for index in (19, 27, 28, 29, 30):
            bad = copy.deepcopy(original)
            bad["final_registers"][index] ^= 1
            with self.subTest(index=index), self.assertRaisesRegex(observer.ExecutionRejected, "preserved ABI"):
                self.validate(spec, artifact, bad)
        bad = copy.deepcopy(original)
        bad["instruction_trace"][1][3] += 16
        with self.assertRaises(observer.ExecutionRejected):
            self.validate(spec, artifact, bad)

    def test_artifact_manifest_and_expected_bindings_reject(self):
        spec, artifact, original = self.retained()
        for key in ("elf_sha256", "manifest_sha256", "expected_sha256", "admission_sha256"):
            bad = copy.deepcopy(original)
            bad[key] = "0" * 64
            with self.subTest(key=key), self.assertRaisesRegex(observer.ExecutionRejected, "binding"):
                self.validate(spec, artifact, bad)
        bad_manifest = copy.deepcopy(artifact.manifest)
        bad_manifest["diagnostic_only"] = "changed after execution"
        self.assertTrue(native.verify_image(artifact.elf, bad_manifest)["accepted"])
        with self.assertRaisesRegex(observer.ExecutionRejected, "manifest_sha256"):
            observer.validate_observation(artifact.elf, bad_manifest, spec, original)

    def test_extra_record_fields_and_engine_change_fail_replay(self):
        spec, artifact, original = self.retained()
        for mutation in (lambda d: d.update(extra="unbound"),
                         lambda d: d["engine"].update(version="forged")):
            bad = copy.deepcopy(original)
            mutation(bad)
            with self.assertRaisesRegex(observer.ExecutionRejected, "fresh deterministic replay"):
                self.validate(spec, artifact, bad)


class ReferenceExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from .reference import compile_reference
        clang = os.environ.get("VEYRA_REFERENCE_CLANG")
        if not clang:
            raise RuntimeError("reference execution tests require VEYRA_REFERENCE_CLANG; no execution skip is permitted")
        cls.temporary = tempfile.TemporaryDirectory(prefix="veyra-r13-observer-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.artifacts, cls.expected = {}, {}
        for n in corpus.ADDITION_COUNTS:
            source = corpus.c_source(n)
            cls.artifacts[n] = compile_reference(source, Path(clang), Path(cls.temporary.name) / f"n{n}", N=n)
            cls.expected[n] = {"N": n, "E": 256, "source_sha256": hashlib.sha256(source.encode()).hexdigest()}

    def test_actual_reference_all_lengths_and_failure_boundaries(self):
        for n, artifact in self.artifacts.items():
            for a, b in ((0, 1), (observer.U64, 1), (observer.U64 - n, 1)):
                for extent in (240, 256):
                    with self.subTest(n=n, a=a, extent=extent):
                        record = observer.execute_reference(artifact.elf, artifact.manifest, self.expected[n],
                                                            a, b, extent, 0x10000000)
                        self.assertEqual(result_tuple(record), corpus.oracle(n, a, b, extent))
                        self.assertEqual(record["memory_events"], [])
                        self.assertEqual(record["max_stack_depth"], 0)
                        self.assertEqual(record["instruction_count"], sum(record["instruction_regions"].values()))
                        if extent < 256:
                            # The taken extent branch skips the tail branch:
                            # six guard instructions plus the terminal BRK.
                            self.assertEqual(record["instruction_count"], 7)

    def test_actual_reference_bias_and_replay(self):
        artifact, expected = self.artifacts[64], self.expected[64]
        observations = [observer.execute_reference(artifact.elf, artifact.manifest, expected,
                                                   0, 1, 4096, bias) for bias in corpus.LOAD_BIASES]
        for record in observations:
            self.assertTrue(observer.validate_observation(artifact.elf, artifact.manifest, expected, record)["replayed"])
            self.assertEqual(record["instruction_trace"], observations[0]["instruction_trace"])

    def test_reference_guard_mutant_rejected_before_execution(self):
        artifact, expected = self.artifacts[1], self.expected[1]
        changed = patch_word(artifact.elf, 4096, 0xD280000F)
        with patch("unicorn.Uc", side_effect=AssertionError("must not execute")):
            with self.assertRaises(observer.ExecutionRejected):
                observer.execute_reference(changed, artifact.manifest, expected, 0, 1, 240, 0x10000000)

    def test_reference_contract_and_observation_implementation_are_pinned(self):
        artifact, expected = self.artifacts[1], self.expected[1]
        changed = dict(expected, E=240)
        with self.assertRaises(observer.ExecutionRejected):
            observer.execute_reference(artifact.elf, artifact.manifest, changed, 0, 1, 256, 0x10000000)
        record = observer.execute_reference(artifact.elf, artifact.manifest, expected, 0, 1, 256, 0x10000000)
        record["implementation"] = "veyra"
        with self.assertRaises(observer.ExecutionRejected):
            observer.validate_observation(artifact.elf, artifact.manifest, expected, record)


if __name__ == "__main__":
    unittest.main()
