"""Frozen-plan, real paired-observation, and retained-evidence controls.

Small stream tests exercise the production stream validator on two actual
executions and their replays. They are explicitly excerpts, never substitutes
for the mandatory complete 3969-pair experiment run by runner.main.
"""
from __future__ import annotations

from collections import Counter
import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from spike import checker, emitter

from . import corpus, execution, reference, runner


class FrozenCorpusTests(unittest.TestCase):
    def test_exact_frozen_protocol_and_inputs(self):
        protocol = runner.frozen_protocol()
        self.assertEqual(protocol["parent_commit"], "acb27235b1112dd3c319ba684edd8faf93712b9f")
        self.assertEqual(protocol["source_and_vector_identities"], corpus.source_identities())
        self.assertEqual(protocol["expected_executions_per_implementation"], 3969)
        self.assertEqual(corpus.EXTENTS, (240, 256, 4096))
        self.assertEqual(corpus.LOAD_BIASES, (0x10000000, 0x21111000, 0x7F001000))

    def test_complete_ordered_matrix_has_every_tuple_once(self):
        rows = runner.plan()
        self.assertEqual(len(rows), 3969)
        self.assertEqual([row["ordinal"] for row in rows], list(range(3969)))
        self.assertEqual(len({(r["case_id"], r["vector_id"], r["inputs"]["extent"],
                              r["inputs"]["bias"]) for r in rows}), 3969)
        expected = {}
        for n, count in ((0, 162), (1, 171), (8, 243), (64, 747)):
            for bank in ("bank0", "bank4", "bank8"):
                expected[f"chain_n{n}_{bank}"] = count
        self.assertEqual(Counter(row["case_id"] for row in rows), expected)
        self.assertEqual(rows[0]["case_id"], "chain_n0_bank0")
        self.assertEqual(rows[-1]["case_id"], "chain_n64_bank8")
        for spec in corpus.case_specs():
            actual = {(r["vector_id"], r["inputs"]["extent"], r["inputs"]["bias"])
                      for r in rows if r["case_id"] == spec["case_id"]}
            desired = {(v["vector_id"], e, b) for v in corpus.vectors(spec["additions"])
                       for e in corpus.EXTENTS for b in corpus.LOAD_BIASES}
            self.assertEqual(actual, desired)

    def test_every_overflow_ordinal_and_exact_boundary_is_in_vectors(self):
        for n, count in ((0, 18), (1, 19), (8, 27), (64, 83)):
            vectors = corpus.vectors(n)
            pairs = {(v["a"], v["b"]) for v in vectors}
            self.assertEqual(len(pairs), count)
            self.assertEqual(len(vectors), count)
            self.assertIn((corpus.U64_MAX - n, 1), pairs)
            for j in range(1, n + 1):
                a = corpus.U64_MAX - j + 1
                self.assertIn((a, 1), pairs)
                # Independent iterative witness for the claimed first failure.
                value = a
                for step in range(1, j + 1):
                    value += 1
                    self.assertEqual(value > corpus.U64_MAX, step == j)
                self.assertEqual(corpus.oracle(n, a, 1, 256),
                                 {"status": "overflow", "result": 0, "failure": "overflow"})

    def test_oracle_priority_and_identity(self):
        for n in (0, 1, 8, 64):
            self.assertEqual(corpus.oracle(n, corpus.U64_MAX, corpus.U64_MAX, 240),
                             {"status": "stack_abort", "result": None, "failure": "stack_abort"})
            self.assertEqual(corpus.oracle(n, corpus.U64_MAX - n, 1, 256),
                             {"status": "ok", "result": corpus.U64_MAX, "failure": None})
        self.assertEqual(corpus.oracle(0, 17, corpus.U64_MAX, 256)["result"], 17)

    def test_specs_and_generators_do_not_share_mutable_result_state(self):
        first = corpus.case_specs()
        first[0]["E"] = 0
        self.assertEqual(corpus.case_specs()[0]["E"], 256)
        values = corpus.vectors(8)
        values[0]["a"] = 99
        self.assertEqual(corpus.vectors(8)[0]["a"], 0)
        for spec in corpus.case_specs():
            source = corpus.veyra_source(spec)
            self.assertEqual(source.count("add acc acc step\n"), spec["additions"])
            self.assertEqual(spec["F"] + spec["K"], spec["E"])
            self.assertEqual(spec["E"], spec["B"])

    def test_source_and_oracle_inputs_are_exact_types(self):
        original = corpus.case_specs()[0]
        for key in ("additions", "F", "K", "E", "B"):
            for replacement in (True, float(original[key])):
                bad = dict(original, **{key: replacement})
                with self.subTest(key=key, replacement=replacement), self.assertRaises(ValueError):
                    corpus.veyra_source(bad)
        for n in (True, 1.0, -1, 2):
            with self.subTest(n=n), self.assertRaises(ValueError):
                corpus.c_source(n)
        for args in ((1, True, 0, 256), (1, 0, 1.0, 256), (1, 0, 1, 256.0),
                     (1, -1, 0, 256), (1, 1 << 64, 0, 256)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                corpus.oracle(*args)

    def test_protocol_byte_change_requires_new_experiment(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "protocol.json"
            path.write_bytes(runner.PROTOCOL_PATH.read_bytes() + b" ")
            with patch.object(runner, "PROTOCOL_PATH", path):
                with self.assertRaisesRegex(runner.Rejected, "frozen protocol bytes changed"):
                    runner.frozen_protocol()

    def test_claims_do_not_turn_instruction_hooks_into_target_timing(self):
        for key in ("target_cycles_measured", "target_latency_measured",
                    "host_emulation_time_is_target_time", "general_C09_completed",
                    "source_correspondence_proved"):
            self.assertIs(runner.CLAIMS[key], False)
        self.assertIsNone(runner.CLAIMS["comparison_thresholds"])


class EvidenceContainerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "evidence"
        self.path.mkdir()

    def populate(self):
        for name in runner._artifact_paths():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(name.encode())
        (self.path / "result.json").write_text("{}\n")

    def test_inventory_binds_every_exact_file(self):
        self.populate()
        record = runner.inventory(self.path)
        self.assertEqual(set(record), runner._artifact_paths())
        self.assertEqual(len(record), 70)
        target = self.path / "observations.jsonl"
        self.assertEqual(record["observations.jsonl"],
                         {"bytes": target.stat().st_size, "sha256": runner.sha(target.read_bytes())})
        target.write_bytes(b"changed")
        self.assertNotEqual(record, runner.inventory(self.path))

    def test_missing_extra_nested_result_and_symlink_inventory_reject(self):
        self.populate()
        target = self.path / "freeze.json"
        raw = target.read_bytes()
        target.unlink()
        with self.assertRaisesRegex(runner.Rejected, "inventory"):
            runner.inventory(self.path)
        target.write_bytes(raw)
        for name in ("extra.bin", "extra/result.json"):
            extra = self.path / name
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_bytes(b"extra")
            with self.subTest(name=name), self.assertRaises(runner.Rejected):
                runner.inventory(self.path)
            extra.unlink()
        outside = Path(self.temporary.name) / "outside"
        outside.write_bytes(raw)
        target.unlink()
        target.symlink_to(outside)
        with self.assertRaisesRegex(runner.Rejected, "symlink"):
            runner.inventory(self.path)

    def test_root_directory_symlink_rejects(self):
        self.populate()
        link = Path(self.temporary.name) / "linked"
        link.symlink_to(self.path, target_is_directory=True)
        with self.assertRaisesRegex(runner.Rejected, "directory"):
            runner.inventory(link)

    def test_duplicate_keys_nonfinite_invalid_utf8_and_size_reject(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b'"\xff"', b'{'):
            with self.subTest(raw=raw), self.assertRaises(runner.Rejected):
                runner.loads(raw)
        with patch.object(runner, "MAX_JSON", 16):
            with self.assertRaisesRegex(runner.Rejected, "bound"):
                runner.loads(b'"' + b"x" * 32 + b'"')

    def test_canonical_equality_distinguishes_bool_int_and_float(self):
        for left, right in ((True, 1), (False, 0), (256.0, 256), ({"a": 1.0}, {"a": 1})):
            with self.subTest(left=left), self.assertRaises(runner.Rejected):
                runner.equal(left, right, "typed mismatch")
        runner.equal({"a": 1, "b": 2}, {"b": 2, "a": 1}, "same JSON")

    def test_json_file_symlink_and_directory_reject(self):
        actual = self.path / "real.json"
        actual.write_bytes(b"{}\n")
        link = self.path / "link.json"
        link.symlink_to(actual)
        for path in (link, self.path):
            with self.subTest(path=path), self.assertRaises(runner.Rejected):
                runner.load_json(path)


class ActualPairedEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        clang = os.environ.get("VEYRA_REFERENCE_CLANG")
        if not clang:
            raise RuntimeError("VEYRA_REFERENCE_CLANG is required: runner tests never skip the actual C comparator")
        cls.clang = Path(clang)
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.spec = next(s for s in corpus.case_specs() if s["additions"] == 1 and s["bank"] == "bank4")
        cls.v = emitter.compile_source(corpus.veyra_source(cls.spec))
        cls.c = reference.compile_reference(corpus.c_source(1), cls.clang,
                                            Path(cls.temporary.name) / "reference", N=1)
        cls.artifacts = {("veyra", cls.spec["case_id"]): cls.v, ("reference", 1): cls.c}
        cls.specs = {cls.spec["case_id"]: cls.spec}
        cls.plans = [r for r in runner.plan() if r["case_id"] == cls.spec["case_id"] and
                     r["vector_id"] == "zero_one" and r["inputs"]["extent"] == 256][:2]
        if len(cls.plans) != 2:
            raise AssertionError("frozen plan lacks the selected two-row test excerpt")
        cls.rows = [cls.execute_row(plan) for plan in cls.plans]

    @classmethod
    def execute_row(cls, plan, artifacts=None):
        artifacts = artifacts or cls.artifacts
        result = {"plan": copy.deepcopy(plan)}
        for name, run, expected, key in (
                ("veyra", execution.execute_veyra, cls.spec, ("veyra", cls.spec["case_id"])),
                ("reference", execution.execute_reference, runner.reference_expected(1), ("reference", 1))):
            art = artifacts[key]
            result[name] = run(art.elf, art.manifest, expected, **plan["inputs"])
        return result

    def stream(self, data):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "observations.jsonl"
            path.write_bytes(data)
            # A recomputed file hash is not an authenticity proof. The actual
            # contents still have to survive row binding and native replay.
            identity = runner.file_identity(path)
            self.assertEqual(identity["sha256"], runner.sha(data))
            return runner._validate_stream(path, self.plans, self.specs, self.artifacts)

    def serialized(self, rows=None):
        return b"".join(corpus.canonical_json(r) for r in (rows if rows is not None else self.rows))

    def test_exact_actual_pair_replays_both_implementations(self):
        runner._check_row(self.rows[0], self.plans[0], self.spec, self.artifacts, replay=True)

    def test_valid_different_input_cannot_masquerade_as_frozen_row(self):
        altered_plan = copy.deepcopy(self.plans[0])
        altered_plan["inputs"].update(a=1, b=0)  # Same result as the required a=0,b=1.
        different = self.execute_row(altered_plan)
        different["plan"] = copy.deepcopy(self.plans[0])
        for implementation in ("veyra", "reference"):
            self.assertEqual(different[implementation]["result"], self.rows[0][implementation]["result"])
        with self.assertRaisesRegex(runner.Rejected, "inputs differ"):
            runner._check_row(different, self.plans[0], self.spec, self.artifacts, replay=True)

    def test_row_plan_schema_ordinal_and_expected_contract_are_pinned(self):
        bad = copy.deepcopy(self.rows[0])
        bad["extra"] = True
        with self.assertRaisesRegex(runner.Rejected, "schema"):
            runner._check_row(bad, self.plans[0], self.spec, self.artifacts, replay=True)
        bad = copy.deepcopy(self.rows[0])
        bad["plan"]["ordinal"] += 1
        with self.assertRaisesRegex(runner.Rejected, "matrix position"):
            runner._check_row(bad, self.plans[0], self.spec, self.artifacts, replay=True)
        bad = copy.deepcopy(self.rows[0])
        bad["reference"]["expected"]["source_sha256"] = "0" * 64
        with self.assertRaisesRegex(runner.Rejected, "caller-pinned"):
            runner._check_row(bad, self.plans[0], self.spec, self.artifacts, replay=True)

    def test_safe_wrong_source_is_rejected_by_separate_oracle(self):
        wrong_source = corpus.veyra_source(self.spec).replace("carry acc arg0", "carry acc arg1")
        wrong = emitter.compile_source(wrong_source)
        self.assertTrue(checker.verify_image(wrong.elf, wrong.manifest)["accepted"])
        artifacts = dict(self.artifacts)
        artifacts[("veyra", self.spec["case_id"])] = wrong
        row = self.execute_row(self.plans[0], artifacts)
        self.assertEqual(row["veyra"]["result"], 2)
        self.assertEqual(row["reference"]["result"], 1)
        with self.assertRaisesRegex(runner.Rejected, "mathematical oracle"):
            runner._check_row(row, self.plans[0], self.spec, artifacts, replay=True)

    def test_exact_small_stream_replays_and_derives_aggregate(self):
        aggregate = self.stream(self.serialized())
        status = aggregate[self.spec["case_id"]]["ok"]
        self.assertEqual(status["pairs"], 2)
        for implementation in ("veyra", "reference"):
            counts = [row[implementation]["instruction_count"] for row in self.rows]
            self.assertEqual(status[implementation]["instruction_count"],
                             {"total": sum(counts), "min": min(counts), "max": max(counts)})

    def test_partial_extra_wrong_order_and_duplicate_rows_reject(self):
        mutations = {
            "partial": self.serialized(self.rows[:1]),
            "extra": self.serialized(self.rows + self.rows[:1]),
            "wrong_order": self.serialized(list(reversed(self.rows))),
            "duplicate": self.serialized([self.rows[0], self.rows[0]]),
            "truncated": self.serialized()[:-1],
        }
        for name, raw in mutations.items():
            with self.subTest(name=name), self.assertRaises(runner.Rejected):
                self.stream(raw)

    def test_rehashed_count_trace_and_memory_corruption_reject(self):
        for name in ("count", "trace", "memory"):
            altered = copy.deepcopy(self.rows)
            observation = altered[0]["veyra"]
            if name == "count":
                observation["instruction_count"] += 1
            elif name == "trace":
                observation["instruction_trace"] = observation["instruction_trace"][:-1]
                observation["trace_sha256"] = runner.sha(corpus.canonical_json(observation["instruction_trace"]))
            else:
                observation["memory_events"][0][-1] ^= 1
                observation["memory_sha256"] = runner.sha(corpus.canonical_json(observation["memory_events"]))
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.stream(self.serialized(altered))

    def test_noncanonical_and_duplicate_json_rows_reject(self):
        canonical = self.serialized()
        for raw in (b" " + canonical, canonical.replace(b'"ordinal":', b'"ordinal":0,"ordinal":', 1)):
            with self.subTest(prefix=raw[:12]), self.assertRaises(runner.Rejected):
                self.stream(raw)

    def test_observation_stream_size_and_line_bounds_reject(self):
        data = self.serialized()
        with patch.object(runner, "MAX_OBSERVATIONS_BYTES", len(data) - 1):
            with self.assertRaisesRegex(runner.Rejected, "bound"):
                self.stream(data)
        with patch.object(runner, "MAX_LINE", 32):
            with self.assertRaisesRegex(runner.Rejected, "oversized"):
                self.stream(data)

    def test_cli_rejects_incomplete_result_without_claiming_success(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "result.json").write_bytes(b'{"status":"pending_validation"}\n')
            completed = subprocess.run(
                [sys.executable, "-B", "-m", "execution_cost.runner", "--clang", str(self.clang),
                 "--validate", str(directory)], cwd=runner.ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
            self.assertIn("gate rejected", completed.stderr)
            self.assertNotIn('"accepted": true', completed.stdout.lower())


    def test_public_validation_rejects_pending_status_and_noninteger_counts(self):
        candidate = {
            "format": runner.FORMAT, "status": "pass",
            "observation_count": runner.OBSERVATION_COUNT, "replay_count": runner.OBSERVATION_COUNT,
            "pair_count": runner.PAIR_COUNT, "protocol_sha256": runner.PROTOCOL_SHA256,
            "plan_sha256": "0" * 64, "freeze_sha256": "0" * 64,
            "inventory": {}, "aggregate": {}, "sizes": {}, "claims": runner.CLAIMS,
            "validation_work": {"veyra_rebuilds_per_pass": 12, "reference_rebuilds_per_pass": 4,
                                "replay_executions_per_pass": runner.OBSERVATION_COUNT},
        }
        mutations = (("status", "pending_validation"), ("status", "failed_validation"),
                     ("observation_count", float(runner.OBSERVATION_COUNT)),
                     ("replay_count", 0), ("pair_count", True))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            for key, value in mutations:
                changed = dict(candidate, **{key: value})
                runner.write_json(path / "result.json", changed)
                with self.subTest(key=key, value=value), self.assertRaisesRegex(runner.Rejected, "claim/count"):
                    runner.validate_directory(path, self.clang)

    def test_public_validation_rejects_root_symlink_before_toolchain_or_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "real"
            directory.mkdir()
            link = Path(temp) / "link"
            link.symlink_to(directory, target_is_directory=True)
            with self.assertRaisesRegex(runner.Rejected, "root must not be a symlink"):
                runner.validate_directory(link, self.clang)


if __name__ == "__main__":
    unittest.main()
