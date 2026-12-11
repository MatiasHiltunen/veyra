"""Frozen corpus, actual trace, wrong-variant and retained-cost controls.

Small stream excerpts are test fixtures, not a substitute for the complete
1323-triple gate. Reference-dependent tests require the real pinned compiler.
"""
from __future__ import annotations

from collections import Counter
import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tarfile
from types import SimpleNamespace
import unittest

from execution_cost import corpus as original, execution, reference, runner as r13
from spike import emitter
from . import corpus, runner


class FrozenTests(unittest.TestCase):
    def test_protocol_hash_and_historical_baseline_pins(self):
        protocol = runner.frozen_protocol()
        self.assertEqual(protocol["parent_commit"], "2aad85ace55b36ddbd755d39d30fd5a2cffdbe6b")
        self.assertEqual(protocol["r13_protocol_sha256"], r13.PROTOCOL_SHA256)
        self.assertEqual(len(protocol["r13_artifacts"]), 8)
        self.assertEqual(protocol["recipe"]["F"], 16)
        self.assertTrue(protocol["recipe"]["preserve_fp_lr"])

    def test_only_header_changes_from_r13(self):
        for spec in corpus.specs():
            old = original.veyra_source(spec)
            self.assertEqual(corpus.source(spec, "legacy"), old)
            leaf = corpus.source(spec, "leaf16")
            self.assertEqual(leaf.replace(" entry leaf16-v1", ""), old)
            self.assertEqual(leaf.count(" entry leaf16-v1"), 1)

    def test_complete_plan_and_no_dropped_outcomes(self):
        rows = corpus.plan()
        self.assertEqual(len(rows), 1323)
        self.assertEqual([r["ordinal"] for r in rows], list(range(1323)))
        self.assertEqual(Counter(r["case_id"] for r in rows), {
            "chain_n0_bank0": 162, "chain_n1_bank0": 171,
            "chain_n8_bank0": 243, "chain_n64_bank0": 747})
        self.assertEqual(len({(r["case_id"], r["vector_id"], r["inputs"]["extent"],
                              r["inputs"]["bias"]) for r in rows}), 1323)
        outcomes = Counter()
        for row in rows:
            n = next(s["additions"] for s in corpus.specs() if s["case_id"] == row["case_id"])
            i = row["inputs"]
            outcomes[original.oracle(n, i["a"], i["b"], i["extent"])["status"]] += 1
        self.assertEqual(outcomes, {"ok": 342, "overflow": 540, "stack_abort": 441})

    def test_fresh_process_plan_is_complete_and_counterbalanced(self):
        rows = corpus.build_plan()
        self.assertEqual(len(rows), 40)
        for spec in corpus.specs():
            subset = [r for r in rows if r["case_id"] == spec["case_id"]]
            self.assertEqual(Counter(r["variant"] for r in subset), {"legacy": 5, "leaf16": 5})
            self.assertEqual([r["variant"] for r in subset],
                             ["legacy", "leaf16", "leaf16", "legacy", "legacy", "leaf16",
                              "leaf16", "legacy", "legacy", "leaf16"])

    def test_generators_reject_wrong_variants_and_shapes(self):
        for spec, variant in ((corpus.specs()[0], "unknown"), (original.case_specs()[1], "leaf16")):
            with self.assertRaises(ValueError):
                corpus.source(spec, variant)

    def test_runtime_source_inventory_pins_imported_packages_and_baseline(self):
        required = {"leaf_entry/__init__.py", "leaf_entry/corpus.py", "leaf_entry/runner.py",
                    "leaf_entry/worker.py", "leaf_entry/protocol.json", "cost_baseline/__init__.py",
                    "cost_baseline/worker.py", "execution_cost/__init__.py", "execution_cost/corpus.py",
                    "execution_cost/runner.py", "execution_cost/reference.py", "execution_cost/execution.py",
                    "execution_cost/protocol.json", "spike/emitter.py", "spike/checker.py",
                    "tools/setup_reference_clang.py", "tools/reference_clang18.json",
                    "reports/R13_EXECUTION_EVIDENCE.tar.gz"}
        self.assertEqual(set(runner.INPUT_FILES), required)
        self.assertEqual(len(runner.INPUT_FILES), len(required))
        self.assertTrue(all((runner.ROOT / name).is_file() for name in required))

    def test_actual_retained_legacy_artifacts_pin_current_comparison(self):
        artifacts = {}
        with tarfile.open(runner.ROOT / "reports/R13_EXECUTION_EVIDENCE.tar.gz") as archive:
            for spec in corpus.specs():
                stem = "veyra/" + spec["case_id"]
                artifacts[("legacy", spec["case_id"])] = SimpleNamespace(
                    elf=archive.extractfile(stem + "/image.elf").read(),
                    manifest=r13.loads(archive.extractfile(stem + "/manifest.json").read()))
                n = spec["additions"]
                artifacts[("reference", n)] = SimpleNamespace(
                    elf=archive.extractfile(f"reference/n{n}/reference.elf").read())
        runner._historical(artifacts)
        artifacts[("legacy", "chain_n0_bank0")].elf += b"\x00"
        with self.assertRaisesRegex(ValueError, "retained R13 baseline"):
            runner._historical(artifacts)


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="veyra-leaf-tests-")
        cls.directory = Path(cls.temporary.name)
        cls.clang = Path(os.environ.get("VEYRA_REFERENCE_CLANG", "/missing/pinned/clang-18"))
        if not cls.clang.is_file():
            raise RuntimeError("set VEYRA_REFERENCE_CLANG to the pinned real Clang18.1.8")
        cls.spec = corpus.specs()[2]  # N=8 exercises success and nontrivial early overflow.
        cls.artifacts = {}
        for variant in corpus.BUILD_VARIANTS:
            cls.artifacts[(variant, cls.spec["case_id"])] = emitter.compile_source(corpus.source(cls.spec, variant))
        cls.artifacts[("reference", 8)] = reference.compile_reference(
            original.c_source(8), cls.clang, cls.directory / "reference", N=8)
        relevant = [row for row in corpus.plan() if row["case_id"] == cls.spec["case_id"]]
        cls.plans = [next(row for row in relevant if row["inputs"] == {
            "a": a, "b": b, "extent": extent, "bias": original.LOAD_BIASES[0]})
                     for a, b, extent in ((0, 0, 256), (original.U64_MAX, original.U64_MAX, 256), (0, 0, 240))]
        cls.rows = []
        for planned in cls.plans:
            row = {"plan": planned}
            for variant in corpus.VARIANTS:
                art = cls.artifacts[(variant, 8 if variant == "reference" else cls.spec["case_id"])]
                expected = r13.reference_expected(8) if variant == "reference" else cls.spec
                execute = execution.execute_reference if variant == "reference" else execution.execute_veyra
                row[variant] = execute(art.elf, art.manifest, expected, **planned["inputs"])
            cls.rows.append(row)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def check(self, row, plan=None, artifacts=None):
        return runner._check_row(row, plan or self.plans[0], self.spec, artifacts or self.artifacts)

    def test_three_actual_outcomes_match_and_replay(self):
        for row, plan in zip(self.rows, self.plans, strict=True):
            self.check(row, plan)
        self.assertEqual([row["legacy"]["status"] for row in self.rows], ["ok", "overflow", "stack_abort"])
        self.assertEqual([self.rows[0][v]["instruction_count"] for v in corpus.VARIANTS], [38, 32, 25])
        self.assertEqual([self.rows[2][v]["instruction_count"] for v in corpus.VARIANTS], [8, 7, 7])
        for row in self.rows[:2]:
            self.assertEqual(row["legacy"]["instruction_count"] - row["leaf16"]["instruction_count"], 6)
            for metric in ("memory_write_count", "memory_read_count", "memory_write_bytes",
                           "memory_read_bytes", "max_stack_depth"):
                self.assertEqual(row["legacy"][metric], row["leaf16"][metric])

    def test_swapping_variant_observations_is_rejected(self):
        bad = copy.deepcopy(self.rows[0])
        bad["legacy"], bad["leaf16"] = bad["leaf16"], bad["legacy"]
        with self.assertRaises(ValueError):
            self.check(bad)

    def test_swapping_artifacts_and_observations_together_is_rejected(self):
        bad = copy.deepcopy(self.rows[0])
        bad["legacy"], bad["leaf16"] = bad["leaf16"], bad["legacy"]
        artifacts = dict(self.artifacts)
        a, b = ("legacy", self.spec["case_id"]), ("leaf16", self.spec["case_id"])
        artifacts[a], artifacts[b] = artifacts[b], artifacts[a]
        with self.assertRaisesRegex(ValueError, "wrong entry recipe"):
            self.check(bad, artifacts=artifacts)

    def test_equivalent_input_substitution_is_rejected(self):
        bad = copy.deepcopy(self.rows[0])
        bad["leaf16"]["inputs"]["bias"] = original.LOAD_BIASES[1]
        with self.assertRaisesRegex(ValueError, "input substitution"):
            self.check(bad)

    def test_count_lie_is_rejected_by_replay(self):
        bad = copy.deepcopy(self.rows[0])
        bad["leaf16"]["instruction_count"] -= 1
        with self.assertRaises(ValueError):
            self.check(bad)

    def test_false_oracle_result_rejected(self):
        bad = copy.deepcopy(self.rows[0])
        bad["leaf16"]["result"] = 1
        with self.assertRaisesRegex(ValueError, "mathematical oracle"):
            self.check(bad)

    def test_wrong_expected_contract_is_rejected(self):
        bad = copy.deepcopy(self.rows[0])
        bad["leaf16"]["expected"]["K"] = 256
        with self.assertRaisesRegex(ValueError, "contract substitution"):
            self.check(bad)

    def test_bool_and_float_matrix_identity_rejected(self):
        for value in (float(self.plans[0]["ordinal"]), True):
            bad = copy.deepcopy(self.rows[0])
            bad["plan"]["ordinal"] = value
            with self.assertRaises(ValueError):
                self.check(bad)

    def test_row_schema_cannot_omit_reference(self):
        bad = copy.deepcopy(self.rows[0])
        del bad["reference"]
        with self.assertRaisesRegex(ValueError, "triple schema"):
            self.check(bad)

    def test_stream_excerpt_requires_every_supplied_row_in_order(self):
        specs = {self.spec["case_id"]: self.spec}
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "rows.jsonl"
            p.write_bytes(b"".join(runner.canonical(row) for row in self.rows))
            aggregate = runner._stream(p, self.plans, specs, self.artifacts)
            self.assertEqual(set(aggregate[self.spec["case_id"]]), {"ok", "overflow", "stack_abort"})
            for data in (runner.canonical(self.rows[0]),
                         b"".join(runner.canonical(row) for row in self.rows[::-1]),
                         b"".join(runner.canonical(row) for row in self.rows + self.rows[:1])):
                p.write_bytes(data)
                with self.assertRaises(ValueError):
                    runner._stream(p, self.plans, specs, self.artifacts)

    def test_rehashed_false_count_still_fails_stream(self):
        row = copy.deepcopy(self.rows[0])
        row["leaf16"]["instruction_count"] = 1
        raw = runner.canonical(row)
        self.assertNotEqual(runner.sha(raw), runner.sha(runner.canonical(self.rows[0])))
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "rows.jsonl"
            p.write_bytes(raw)
            with self.assertRaises(ValueError):
                runner._stream(p, self.plans[:1], {self.spec["case_id"]: self.spec}, self.artifacts)

    def test_incomplete_directory_cannot_be_a_public_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p / "observations.jsonl").write_bytes(runner.canonical(self.rows[0]))
            with self.assertRaises(ValueError):
                runner.inventory(p)

    def test_json_duplicate_keys_and_nonfinite_rejected(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.assertRaises(ValueError):
                r13.loads(raw)


class CostWorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="veyra-leaf-cost-tests-")
        cls.directory = Path(cls.temporary.name)
        cls.artifacts = {}
        cls.rows = []
        cls.spec = corpus.specs()[0]
        for planned in corpus.build_plan()[:2]:
            target = cls.directory / runner._sample_path(planned)
            args = [sys.executable, "-B", "-m", "leaf_entry.worker", "--case", planned["case_id"],
                    "--variant", planned["variant"], "--sample", "0", "--out", str(target),
                    "--protocol-sha256", runner.PROTOCOL_SHA256]
            result = subprocess.run(args, cwd=runner.ROOT, capture_output=True, check=True,
                                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C",
                                         "LC_ALL": "C", "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"})
            sample = r13.loads(result.stdout)
            # The live runner measures this externally. This unit fixture uses
            # a larger enclosing interval to exercise validation, not report cost.
            row = {"plan": planned, "parent_elapsed_ns": sample["timing"]["worker_wall_ns"] + 1000000000,
                   "sample": sample}
            cls.rows.append(row)
            cls.artifacts[(planned["variant"], cls.spec["case_id"])] = emitter.compile_source(
                corpus.source(cls.spec, planned["variant"]))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_both_real_workers_compile_persist_verify_same_artifacts(self):
        for row in self.rows:
            runner._check_sample(self.directory, row, row["plan"], self.artifacts)
        self.assertEqual(self.rows[0]["sample"]["sizes"]["executable_file_bytes"], 104)
        self.assertEqual(self.rows[1]["sample"]["sizes"]["executable_file_bytes"], 80)

    def test_timing_memory_and_identity_tampering_rejected(self):
        mutations = [
            lambda r: r.update(parent_elapsed_ns=1),
            lambda r: r["sample"]["timing"]["phases"].pop("verify"),
            lambda r: r["sample"]["timing"]["phases"]["verify"].update(wall_ns=0),
            lambda r: r["sample"]["memory"].update(vm_hwm_bytes=True),
            lambda r: r["sample"].update(variant="leaf16"),
            lambda r: r["sample"].update(source_sha256="0" * 64),
            lambda r: r["sample"]["runtime"].update(hash_randomization=True),
        ]
        target = self.directory / runner._sample_path(self.rows[0]["plan"]) / "sample.json"
        original_wire = target.read_bytes()
        try:
            for mutate in mutations:
                row = copy.deepcopy(self.rows[0])
                mutate(row)
                runner.write_json(target, row["sample"])
                with self.assertRaises(ValueError):
                    runner._check_sample(self.directory, row, self.rows[0]["plan"], self.artifacts)
        finally:
            target.write_bytes(original_wire)

    def test_sample_file_and_index_must_agree(self):
        row = copy.deepcopy(self.rows[0])
        row["sample"]["memory"]["vm_hwm_bytes"] += 1024
        with self.assertRaisesRegex(ValueError, "persisted sample"):
            runner._check_sample(self.directory, row, self.rows[0]["plan"], self.artifacts)


if __name__ == "__main__":
    unittest.main()
