"""Correctness controls for the R11 measurement harness.

Worker unit controls use synthetic clocks and a real existing owner artifact.
Their temporary observations are not benchmark samples or performance evidence.
The runner's separately labelled smoke run exercises fresh child processes.
"""
from __future__ import annotations

import copy
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cost_baseline import corpus, worker, runner


class TickClock:
    """Predictable monotonic readings; never an observed runtime."""

    def __init__(self):
        self.value = 100_000

    def __call__(self):
        self.value += 1_000
        return self.value


class SampleFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="veyra-cost-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.protocol = self.root / "test-protocol.json"
        self.protocol.write_bytes(b'{"format":"synthetic-clock-test-only"}\n')
        self.protocol_hash = worker.sha256(self.protocol.read_bytes())
        self.specs = corpus.case_specs()
        self.corpus_hash = worker.sha256(worker.canonical_json(self.specs))
        self.case_id = "owner_n1_k16"
        self.prepared = corpus.prepare(self.case_id)
        self.counter = 0
        self.runtime = dict(python_version="3.12.16", platform="linux",
                            hash_randomization=0, hash_seed_environment="0", optimize=0,
                            dont_write_bytecode=True, gc_enabled=True,
                            gc_thresholds=[700, 10, 10])
        self.memory = dict(vm_hwm_bytes=2048 * 1024, vm_rss_bytes=1024 * 1024,
                           ru_maxrss_bytes=12345 * 1024)

    def destination(self):
        self.counter += 1
        return self.root / f"sample-{self.counter}"

    def controls(self, prepared=None):
        stack = ExitStack()
        stack.enter_context(patch.object(worker, "PROTOCOL_PATH", self.protocol))
        stack.enter_context(patch.object(worker.time, "perf_counter_ns", TickClock()))
        stack.enter_context(patch.object(worker.time, "process_time_ns", TickClock()))
        stack.enter_context(patch.object(worker, "read_memory",
                                         side_effect=lambda: dict(self.memory)))
        stack.enter_context(patch.object(worker, "runtime_record",
                                         side_effect=lambda: copy.deepcopy(self.runtime)))
        stack.enter_context(patch.object(corpus, "case_specs", return_value=copy.deepcopy(self.specs)))
        stack.enter_context(patch.object(corpus, "prepare", return_value=prepared or self.prepared))
        return stack

    def sample(self, output=None, prepared=None, **changes):
        output = output or self.destination()
        arguments = dict(case_id=self.case_id, output_dir=output,
                         expected_corpus_sha256=self.corpus_hash,
                         expected_protocol_sha256=self.protocol_hash, sample_index=0)
        arguments.update(changes)
        with self.controls(prepared):
            result = worker.run_sample(**arguments)
        return output, result

    def assert_failed(self, output, prepared=None, pattern=None, **changes):
        with self.assertRaises(worker.SampleFailure) as caught:
            self.sample(output=output, prepared=prepared, **changes)
        if pattern:
            self.assertRegex(str(caught.exception), pattern)
        self.assertFalse((output / "sample.json").exists())
        return caught.exception


class WorkerIntegrityTests(SampleFixture):
    def test_persisted_bytes_are_checked_and_sizes_are_independent(self):
        built = self.prepared.build()
        seen = []

        def verify(elf, manifest):
            self.assertEqual(elf, built.elf)
            self.assertEqual(manifest, built.manifest)
            self.assertIsNot(manifest, built.manifest)
            seen.append(True)
            return self.prepared.verify(elf, manifest)

        prepared = replace(self.prepared, _build=lambda: built, _verify=verify)
        output, sample = self.sample(prepared=prepared)
        self.assertEqual(seen, [True])
        self.assertEqual(sample["status"], "passed")
        self.assertEqual(sample["sizes"]["elf_bytes"], 4632)
        self.assertEqual(sample["sizes"]["executable_file_bytes"], 536)
        self.assertEqual(sample["sizes"]["load_file_bytes"], 176 + 536)
        self.assertEqual(sample["sizes"]["load_segments"], 2)
        self.assertEqual(sample["memory"], self.memory)
        self.assertNotEqual(sample["memory"]["vm_hwm_bytes"], sample["memory"]["ru_maxrss_bytes"])
        self.assertEqual((output / "sample.json").read_bytes(), worker.canonical_json(sample))
        self.assertFalse((output / "sample.json.tmp").exists())
        for field, filename in (("elf_sha256", "image.elf"),
                                ("manifest_sha256", "manifest.json"),
                                ("verdict_sha256", "verdict.json")):
            self.assertEqual(sample["artifact"][field], worker.sha256((output / filename).read_bytes()))
        self.assertEqual(set(sample["timing"]["phases"]), set(worker.PHASES))
        for clock in ("wall_ns", "cpu_ns"):
            self.assertTrue(all(type(p[clock]) is int and p[clock] > 0
                                for p in sample["timing"]["phases"].values()))
            self.assertLessEqual(sum(p[clock] for p in sample["timing"]["phases"].values()),
                                 sample["timing"]["worker_" + clock])

    def test_protocol_and_corpus_mismatch_precede_build_and_output(self):
        build = Mock(side_effect=AssertionError("must not compile"))
        prepared = replace(self.prepared, _build=build)
        for change in ({"expected_protocol_sha256": "0" * 64},
                       {"expected_corpus_sha256": "0" * 64}):
            with self.subTest(change=change):
                output = self.destination()
                failure = self.assert_failed(output, prepared, "digest differs", **change)
                self.assertFalse(failure.output_owned)
                self.assertFalse(output.exists())
        build.assert_not_called()

    def test_prepared_source_cannot_race_frozen_corpus_identity(self):
        build = Mock(side_effect=AssertionError("must not compile changed input"))
        changed_inputs = dict(self.prepared.inputs)
        name = next(iter(changed_inputs))
        changed_inputs[name] += b"# changed after frozen inventory\n"
        changed_spec = copy.deepcopy(self.prepared.spec)
        item = next(i for i in changed_spec["inputs"] if i["name"] == name)
        item.update(bytes=len(changed_inputs[name]), sha256=worker.sha256(changed_inputs[name]),
                    lines=len(changed_inputs[name].splitlines()))
        for spec in (self.prepared.spec, changed_spec):
            with self.subTest(rewritten_spec=spec is changed_spec):
                prepared = replace(self.prepared, inputs=changed_inputs, spec=spec, _build=build)
                output = self.destination()
                failure = self.assert_failed(output, prepared, "differ from frozen corpus")
                self.assertFalse(failure.output_owned)
                self.assertFalse(output.exists())
        build.assert_not_called()

    def test_bad_arguments_are_exactly_typed_before_compilation(self):
        build = Mock(side_effect=AssertionError("must not compile bad arguments"))
        prepared = replace(self.prepared, _build=build)
        mutations = ({"sample_index": True}, {"sample_index": 0.0}, {"sample_index": -1},
                     {"case_id": False}, {"case_id": ""},
                     {"expected_protocol_sha256": "A" * 64},
                     {"expected_corpus_sha256": 123})
        for change in mutations:
            with self.subTest(change=change):
                output = self.destination()
                self.assert_failed(output, prepared, **change)
                self.assertFalse(output.exists())
        build.assert_not_called()

    def test_nonempty_and_symlink_outputs_remain_untouched(self):
        original = self.root / "existing"
        original.mkdir()
        marker = original / "keep.txt"
        marker.write_bytes(b"retained earlier evidence")
        alias = self.root / "alias"
        alias.symlink_to(original, target_is_directory=True)
        for output in (original, alias):
            with self.subTest(output=output.name):
                failure = self.assert_failed(output, pattern="new or empty")
                self.assertFalse(failure.output_owned)
                self.assertEqual(marker.read_bytes(), b"retained earlier evidence")
                self.assertEqual([p.name for p in original.iterdir()], ["keep.txt"])

    def test_rejection_and_truthy_nonboolean_acceptance_have_no_success(self):
        for accepted in (False, 1, "yes", None):
            with self.subTest(accepted=accepted):
                prepared = replace(self.prepared, _verify=lambda e, m: {"accepted": accepted})
                self.assert_failed(self.destination(), prepared, "verification rejected")

    def test_verifier_mutating_manifest_or_saved_files_is_detected(self):
        for target in ("manifest_object", "image.elf", "manifest.json"):
            with self.subTest(target=target):
                output = self.destination()

                def verify(elf, manifest):
                    verdict = self.prepared.verify(elf, manifest)
                    if target == "manifest_object":
                        manifest["operations"] = ["changed by verifier"]
                    else:
                        path = output / target
                        path.write_bytes(path.read_bytes() + b"\n")
                    return verdict

                self.assert_failed(output, replace(self.prepared, _verify=verify),
                                   "mutated|changed during verification")

    def test_inputs_spec_and_protocol_must_survive_whole_sample(self):
        for target in ("inputs", "spec", "protocol", "runtime"):
            with self.subTest(target=target):
                prepared = replace(self.prepared, inputs=dict(self.prepared.inputs),
                                   spec=copy.deepcopy(self.prepared.spec))

                def build():
                    artifact = self.prepared.build()
                    if target == "inputs":
                        prepared.inputs[next(iter(prepared.inputs))] += b"# changed\n"
                    elif target == "spec":
                        prepared.spec["description"] = "changed during compilation"
                    elif target == "protocol":
                        self.protocol.write_bytes(self.protocol.read_bytes() + b" ")
                    else:
                        self.runtime["gc_enabled"] = False
                    return artifact

                prepared = replace(prepared, _build=build)
                self.assert_failed(self.destination(), prepared, "changed during sample")
                self.protocol.write_bytes(b'{"format":"synthetic-clock-test-only"}\n')
                self.runtime["gc_enabled"] = True

    def test_roundtrip_rejects_bytes_changed_while_writing(self):
        real_write = Path.write_bytes

        def corrupt(path, data):
            return real_write(path, data + (b"\0" if path.name == "image.elf" else b""))

        output = self.destination()
        with patch.object(Path, "write_bytes", corrupt):
            self.assert_failed(output, pattern="persisted artifact differs")

    def test_cli_failure_has_no_success_and_preserves_owned_boundary(self):
        output = self.destination()
        prepared = replace(self.prepared, _verify=lambda e, m: {"accepted": False})
        args = ["--case", self.case_id, "--out", str(output),
                "--expected-corpus-sha256", self.corpus_hash,
                "--expected-protocol-sha256", self.protocol_hash]
        with self.controls(prepared), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = worker.main(args)
        self.assertEqual(code, 1)
        self.assertFalse((output / "sample.json").exists())
        failure = json.loads((output / "failure.json").read_bytes())
        self.assertEqual(failure["status"], "failed")
        retained = {p.name: p.read_bytes() for p in output.iterdir()}
        with self.controls(), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(worker.main(args), 1)
        self.assertEqual(retained, {p.name: p.read_bytes() for p in output.iterdir()})

    def test_artifact_identity_is_repeatable_with_full_pinned_admission(self):
        _, first = self.sample(sample_index=0)
        _, second = self.sample(sample_index=1)
        for field in ("case_spec_sha256", "inputs", "artifact", "sizes"):
            self.assertEqual(first[field], second[field], field)

    def test_json_is_canonical_and_duplicate_or_nonfinite_data_rejects(self):
        self.assertEqual(worker.canonical_json({"b": 1, "a": "é"}),
                         b'{"a":"\\u00e9","b":1}\n')
        for data in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                worker._parse_json(data)
        with self.assertRaises(ValueError):
            worker.canonical_json({"a": float("nan")})

    def test_cli_runtime_settings_are_required_before_sample_output(self):
        mutations = ({"hash_randomization": 1}, {"hash_seed_environment": None},
                     {"hash_seed_environment": "1"}, {"optimize": 1},
                     {"dont_write_bytecode": False}, {"gc_enabled": False},
                     {"gc_thresholds": [701, 10, 10]})
        for change in mutations:
            with self.subTest(change=change), patch.object(
                    worker, "runtime_record", return_value={**self.runtime, **change}):
                with self.assertRaisesRegex(worker.SampleFailure, "runtime differs"):
                    worker.require_protocol_runtime()


class SampleEvidenceTests(SampleFixture):
    def setUp(self):
        super().setUp()
        self.output, self.original = self.sample()
        self.expected = dict(case_id=self.case_id, sample_index=0,
                             corpus_sha256=self.corpus_hash,
                             protocol_sha256=self.protocol_hash,
                             case_spec=self.prepared.spec)

    def validate(self, sample=None):
        runner.validate_sample(sample or self.original, self.expected, self.output)

    def test_saved_sample_validates_against_frozen_case(self):
        self.validate()

    def test_metadata_numeric_types_and_timing_enclosures_are_checked(self):
        mutations = {
            "bool_index": lambda s: s.update(sample_index=False),
            "float_index": lambda s: s.update(sample_index=0.0),
            "wrong_index": lambda s: s.update(sample_index=1),
            "bool_rss": lambda s: s["memory"].update(vm_hwm_bytes=True),
            "float_rss": lambda s: s["memory"].update(vm_rss_bytes=1024.0),
            "negative_rusage": lambda s: s["memory"].update(ru_maxrss_bytes=-1),
            "missing_rusage": lambda s: s["memory"].pop("ru_maxrss_bytes"),
            "old_sample_format": lambda s: s.update(format="veyra-cost-sample-1"),
            "float_size": lambda s: s["sizes"].update(elf_bytes=4632.0),
            "negative_size": lambda s: s["sizes"].update(source_bytes=-1),
            "float_duration": lambda s: s["timing"]["phases"]["compile"].update(wall_ns=1000.0),
            "bool_duration": lambda s: s["timing"]["phases"]["verify"].update(cpu_ns=True),
            "negative_duration": lambda s: s["timing"]["phases"]["write"].update(wall_ns=-1),
            "missing_compile": lambda s: s["timing"]["phases"].pop("compile"),
            "invented_phase": lambda s: s["timing"]["phases"].update(free_work={"wall_ns": 1, "cpu_ns": 1}),
            "wall_sum_exceeds_total": lambda s: s["timing"].update(worker_wall_ns=1),
            "cpu_sum_exceeds_total": lambda s: s["timing"].update(worker_cpu_ns=1),
            "worker_exceeds_process_cpu": lambda s: s["timing"].update(process_cpu_ns=1),
            "case_hash": lambda s: s.update(case_spec_sha256="0" * 64),
            "input_hash": lambda s: next(iter(s["inputs"].values())).update(sha256="0" * 64),
            "input_float_size": lambda s: next(iter(s["inputs"].values())).update(bytes=1.0),
            "wrong_gc": lambda s: s["runtime"].update(gc_thresholds=[700, 10, 11]),
            "bool_runtime_int": lambda s: s["runtime"].update(optimize=False),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                candidate = copy.deepcopy(self.original)
                mutate(candidate)
                with self.assertRaises(ValueError):
                    self.validate(candidate)

    def test_missing_corrupt_or_nonregular_artifacts_are_rejected(self):
        for filename in ("image.elf", "manifest.json", "verdict.json"):
            path = self.output / filename
            data = path.read_bytes()
            for kind in ("missing", "corrupt", "symlink"):
                with self.subTest(filename=filename, kind=kind):
                    path.unlink()
                    if kind == "corrupt":
                        path.write_bytes(data + b"\0")
                    elif kind == "symlink":
                        target = self.root / "external-artifact"
                        target.write_bytes(data)
                        path.symlink_to(target)
                    with self.assertRaises((ValueError, OSError)):
                        self.validate()
                    if path.is_symlink() or path.exists():
                        path.unlink()
                    path.write_bytes(data)

    def test_rehashed_verdict_cannot_drop_or_change_pinned_interface(self):
        path = self.output / "verdict.json"
        original_bytes = path.read_bytes()
        original_verdict = json.loads(original_bytes)
        mutations = {
            "accepted_int": lambda v: v.update(accepted=1),
            "image_rejected": lambda v: v.update(image_accepted=False),
            "missing_binding": lambda v: v.pop("interface_admission"),
            "false_matches": lambda v: v["interface_admission"].update(matches=False),
            "integer_matches": lambda v: v["interface_admission"].update(matches=1),
            "self_certified_mode": lambda v: v["interface_admission"].update(mode="manifest_pinned"),
            "wrong_expected": lambda v: v["interface_admission"]["expected"].update(N=2),
            "wrong_exported": lambda v: v["interface_admission"]["exported"].update(N=2),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                verdict = copy.deepcopy(original_verdict)
                mutate(verdict)
                raw = worker.canonical_json(verdict)
                path.write_bytes(raw)
                sample = copy.deepcopy(self.original)
                sample["artifact"]["verdict_sha256"] = worker.sha256(raw)
                sample["sizes"]["verdict_bytes"] = len(raw)
                with self.assertRaises(ValueError):
                    self.validate(sample)
        path.write_bytes(original_bytes)

    def test_rehashed_noncanonical_json_still_rejects(self):
        path = self.output / "manifest.json"
        original = path.read_bytes()
        manifest = json.loads(original)
        for raw in (json.dumps(manifest, indent=2).encode(),
                    b'{"duplicate":1,"duplicate":2}'):
            with self.subTest(raw_length=len(raw)):
                path.write_bytes(raw)
                candidate = copy.deepcopy(self.original)
                candidate["artifact"]["manifest_sha256"] = worker.sha256(raw)
                with self.assertRaises(ValueError):
                    self.validate(candidate)
        path.write_bytes(original)


class RunEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # This is a development smoke fixture, never a published baseline.
        # It intentionally runs real fresh processes under the frozen settings.
        cls.fixture_tmp = tempfile.TemporaryDirectory(prefix="veyra-cost-smoke-test-")
        cls.addClassCleanup(cls.fixture_tmp.cleanup)
        cls.fixture = Path(cls.fixture_tmp.name) / "smoke"
        with redirect_stdout(io.StringIO()):
            cls.fixture_summary = runner.run(cls.fixture, mode="smoke")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="veyra-cost-evidence-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.counter = 0

    def fresh_run(self):
        self.counter += 1
        destination = self.root / str(self.counter)
        shutil.copytree(self.fixture, destination)
        return destination

    def reject(self, directory):
        with self.assertRaises((ValueError, OSError)):
            runner.validate_run(directory, require_mode="smoke")

    @staticmethod
    def first_sample(directory):
        return directory / "samples/000_scalar_bank0_64"

    def test_real_smoke_is_relocatable_and_never_a_baseline(self):
        directory = self.fresh_run()
        summary = runner.validate_run(directory, require_mode="smoke")
        self.assertEqual(summary["sample_count"], 3)
        self.assertEqual(summary["measurement_count"], 3)
        self.assertEqual(summary["warmup_count"], 0)
        self.assertIs(summary["baseline_complete"], False)
        self.assertEqual({case["case_id"] for case in summary["cases"]},
                         {"scalar_bank0_64", "owner_n1_k16", "two_task_dispatch"})
        with self.assertRaisesRegex(ValueError, "mode differs"):
            runner.validate_run(directory, require_mode="baseline")

    def test_missing_and_changed_process_logs_reject_after_rehash(self):
        for target in ("process.stdout", "process.stderr", "changed_stdout"):
            with self.subTest(target=target):
                directory = self.fresh_run()
                sample = self.first_sample(directory)
                if target == "changed_stdout":
                    (sample / "process.stdout").write_bytes(b'{"status":"passed"}\n')
                else:
                    (sample / target).unlink()
                runner.write_inventory(directory)
                self.reject(directory)

    def test_command_order_exit_and_parent_interval_are_bound(self):
        mutations = {
            "wrong_case_command": lambda o: o["command"].__setitem__(
                o["command"].index("--case") + 1, "owner_n1_k16"),
            "wrong_protocol_command": lambda o: o["command"].__setitem__(
                o["command"].index("--expected-protocol-sha256") + 1, "0" * 64),
            "bool_exit": lambda o: o.update(exit=False),
            "float_round": lambda o: o.update(round=0.0),
            "wrong_kind": lambda o: o.update(kind="warmup"),
            "duplicate_index": lambda o: o.update(sample_index=1),
            "short_parent_interval": lambda o: o.update(
                subprocess_wall_ns=o["sample"]["timing"]["worker_wall_ns"] - 1),
            "float_parent_interval": lambda o: o.update(
                subprocess_wall_ns=float(o["subprocess_wall_ns"])),
            "parent_worker_mismatch": lambda o: o["sample"]["memory"].update(vm_hwm_bytes=1),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                directory = self.fresh_run()
                path = self.first_sample(directory) / "observation.json"
                observation = runner.read_json(path)
                mutate(observation)
                runner.write_json(path, observation)
                runner.write_inventory(directory)
                self.reject(directory)

    def test_summary_cannot_omit_samples_or_rewrite_observed_statistics(self):
        mutations = {
            "bool_count": lambda s: s.update(sample_count=True),
            "float_count": lambda s: s.update(sample_count=3.0),
            "missing_count": lambda s: s.update(sample_count=2),
            "source_changed": lambda s: s.update(source_unchanged=False),
            "invented_baseline": lambda s: s.update(baseline_complete=True),
            "reported_errors": lambda s: s.update(errors=["a child failed"]),
            "negative_coordinator_cpu": lambda s: s.update(coordinator_cpu_ns=-1),
            "bool_coordinator_rss": lambda s: s["coordinator_memory"].update(vm_hwm_bytes=True),
            "missing_directory": lambda s: s["sample_directories"].pop(),
            "duplicate_directory": lambda s: s["sample_directories"].__setitem__(1, s["sample_directories"][0]),
            "changed_median": lambda s: s["cases"][0]["metrics"]["compile_wall_ns"].update(median=1),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                directory = self.fresh_run()
                path = directory / "summary.json"
                summary = runner.read_json(path)
                mutate(summary)
                runner.write_json(path, summary)
                runner.write_inventory(directory)
                self.reject(directory)

    def test_missing_extra_and_duplicated_sample_directories_reject(self):
        for variant in ("missing", "extra", "duplicate", "changed_plan"):
            with self.subTest(variant=variant):
                directory = self.fresh_run()
                first, second = self.first_sample(directory), directory / "samples/001_owner_n1_k16"
                if variant == "missing":
                    shutil.rmtree(second)
                elif variant == "extra":
                    (directory / "samples/999_extra").mkdir()
                elif variant == "duplicate":
                    shutil.rmtree(second)
                    shutil.copytree(first, second)
                else:
                    path = directory / "freeze.json"
                    freeze = runner.read_json(path)
                    freeze["sample_plan"][1] = dict(freeze["sample_plan"][0])
                    runner.write_json(path, freeze)
                runner.write_inventory(directory)
                self.reject(directory)

    def test_frozen_hashes_runtime_and_implementation_inventory_are_bound(self):
        mutations = {
            "corpus_hash": lambda f: f.update(corpus_sha256="0" * 64),
            "protocol_hash": lambda f: f.update(protocol_sha256="0" * 64),
            "wrong_mode": lambda f: f.update(mode="baseline"),
            "changed_settings": lambda f: f["protocol"]["smoke"].update(measurement_rounds=2),
            "changed_python": lambda f: f["runtime"].update(python_version="3.13.0"),
            "claimed_native_timing": lambda f: f["runtime"].update(native_runtime_measured=True),
            "changed_input_hash": lambda f: next(iter(f["implementation_inputs"].values())).update(sha256="0" * 64),
            "float_input_size": lambda f: next(iter(f["implementation_inputs"].values())).update(bytes=1.0),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                directory = self.fresh_run()
                path = directory / "freeze.json"
                freeze = runner.read_json(path)
                mutate(freeze)
                runner.write_json(path, freeze)
                runner.write_inventory(directory)
                self.reject(directory)
        directory = self.fresh_run()
        current = runner.implementation_inventory()
        next(iter(current.values()))["sha256"] = "0" * 64
        with patch.object(runner, "implementation_inventory", return_value=current):
            self.reject(directory)

    def test_inventory_covers_nested_checksum_files_and_unlisted_files(self):
        directory = self.fresh_run()
        nested = directory / "extra/SHA256SUMS"
        nested.parent.mkdir()
        nested.write_bytes(b"not the root inventory\n")
        self.reject(directory)
        runner.write_inventory(directory)
        self.assertIn("  extra/SHA256SUMS\n", (directory / "SHA256SUMS").read_text())
        runner.validate_run(directory, require_mode="smoke")
        nested.write_bytes(b"changed after inventory\n")
        self.reject(directory)


class MemoryMetricTests(unittest.TestCase):
    def test_proc_memory_fields_are_parsed_with_exact_units(self):
        raw = b"Name:\tpython\nVmHWM:\t2048 kB\nVmRSS:\t1024 kB\nThreads:\t1\n"
        self.assertEqual(worker.parse_memory_status(raw),
                         {"vm_hwm_bytes": 2048 * 1024, "vm_rss_bytes": 1024 * 1024})
        invalid = (
            b"VmHWM:\t2048 kB\n",                              # missing resident counter
            b"VmRSS:\t1024 kB\n",                              # missing high-water counter
            raw + b"VmHWM:\t2048 kB\n",                        # duplicate high-water counter
            raw + b"VmRSS:\t1024 kB\n",                        # duplicate resident counter
            raw.replace(b"2048 kB", b"2048 bytes"),
            raw.replace(b"2048 kB", b"2048.0 kB"),
            raw.replace(b"2048 kB", b"-2048 kB"),
            raw.replace(b"2048 kB", b"0 kB"),
            raw.replace(b"2048 kB", b"true kB"),
            raw.replace(b"2048 kB", b"2048 kB extra"),
            raw.decode("ascii"),                                # bytes are required
        )
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                worker.parse_memory_status(value)

    def test_post_exec_hwm_and_launch_inclusive_rusage_remain_distinct(self):
        raw = b"VmHWM:\t2048 kB\nVmRSS:\t1024 kB\n"
        # A large pre-exec address space can dominate getrusage. Neither its
        # larger value nor a smaller asynchronous observation replaces VmHWM.
        for rusage_kib in (131072, 512):
            with self.subTest(rusage_kib=rusage_kib), \
                    patch.object(Path, "read_bytes", return_value=raw), \
                    patch.object(worker.resource, "getrusage",
                                 return_value=SimpleNamespace(ru_maxrss=rusage_kib)):
                memory = worker.read_memory()
                self.assertEqual(memory, dict(vm_hwm_bytes=2048 * 1024,
                                              vm_rss_bytes=1024 * 1024,
                                              ru_maxrss_bytes=rusage_kib * 1024))

    def test_missing_procfs_or_invalid_rusage_has_no_silent_fallback(self):
        raw = b"VmHWM:\t2048 kB\nVmRSS:\t1024 kB\n"
        with patch.object(Path, "read_bytes", side_effect=FileNotFoundError("no proc status")):
            with self.assertRaises(FileNotFoundError):
                worker.read_memory()
        for rusage_kib in (True, 123.0, 0, -1):
            with self.subTest(rusage_kib=rusage_kib), \
                    patch.object(Path, "read_bytes", return_value=raw), \
                    patch.object(worker.resource, "getrusage",
                                 return_value=SimpleNamespace(ru_maxrss=rusage_kib)):
                with self.assertRaises(ValueError):
                    worker.read_memory()


class RunnerFailureAndPlanTests(unittest.TestCase):
    def test_fixed_plan_counts_order_and_sample_identity(self):
        baseline = runner.planned_samples("baseline")
        case_ids = [case["case_id"] for case in corpus.case_specs()]
        self.assertEqual(len(baseline), 152)
        self.assertEqual([item["sample_index"] for item in baseline], list(range(152)))
        self.assertEqual([item["case_id"] for item in baseline[:19]], case_ids)
        self.assertTrue(all(item["kind"] == "warmup" for item in baseline[:19]))
        for round_number in range(7):
            items = baseline[19 + round_number * 19:19 + (round_number + 1) * 19]
            shift = 7 * round_number % 19
            self.assertEqual([item["case_id"] for item in items], case_ids[shift:] + case_ids[:shift])
            self.assertTrue(all(item["kind"] == "measurement" and item["round"] == round_number
                                for item in items))
        smoke = runner.planned_samples("smoke")
        self.assertEqual([item["case_id"] for item in smoke],
                         ["scalar_bank0_64", "owner_n1_k16", "two_task_dispatch"])
        self.assertTrue(all(item["kind"] == "measurement" and item["round"] == 0 for item in smoke))

    def test_nonempty_and_symlink_run_targets_are_preserved(self):
        with tempfile.TemporaryDirectory(prefix="veyra-cost-run-failure-") as temporary:
            root = Path(temporary)
            destination = root / "old"
            destination.mkdir()
            (destination / "keep").write_bytes(b"existing evidence")
            alias = root / "alias"
            alias.symlink_to(destination, target_is_directory=True)
            for output in (destination, alias):
                with self.subTest(output=output), self.assertRaises(ValueError):
                    runner.run(output, "smoke")
                self.assertEqual((destination / "keep").read_bytes(), b"existing evidence")
                self.assertEqual([p.name for p in destination.iterdir()], ["keep"])

    def test_failed_or_timed_out_child_cannot_leave_passed_summary(self):
        for variant in ("exit_failure", "timeout"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(
                    prefix="veyra-cost-run-failure-") as temporary:
                output = Path(temporary) / "run"
                if variant == "timeout":
                    behavior = dict(side_effect=subprocess.TimeoutExpired(
                        ["worker"], 120, output=b"partial output", stderr=b"partial error"))
                else:
                    behavior = dict(return_value=SimpleNamespace(
                        returncode=9, stdout=b"partial output", stderr=b"partial error"))
                with patch.object(runner.subprocess, "run", **behavior), redirect_stdout(io.StringIO()):
                    with self.assertRaises((ValueError, subprocess.TimeoutExpired)):
                        runner.run(output, "smoke")
                summary = runner.read_json(output / "summary.json")
                self.assertEqual(summary["status"], "failed")
                self.assertIs(summary["baseline_complete"], False)
                self.assertEqual(summary["completed_samples"], 0)
                sample = output / "samples/000_scalar_bank0_64"
                self.assertEqual((sample / "process.stdout").read_bytes(), b"partial output")
                self.assertEqual((sample / "process.stderr").read_bytes(), b"partial error")
                self.assertFalse((sample / "sample.json").exists())
                if variant == "timeout":
                    self.assertEqual(runner.read_json(sample / "parent_failure.json")["status"], "timeout")
                with self.assertRaises(ValueError):
                    runner.validate_run(output, require_mode="smoke")


if __name__ == "__main__":
    unittest.main(verbosity=2)
