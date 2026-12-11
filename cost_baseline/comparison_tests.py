"""Controls for paired analysis, using synthetic already-validated run envelopes.

No clocks are sampled and no performance observation is produced here. The
release comparison additionally runs each original checkout's complete evidence
validator; its actual two-baseline execution is a separately retained artifact.
"""
from __future__ import annotations

import copy
from contextlib import redirect_stderr
import io
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from . import comparison as compare
from . import cache_control, corpus, runner


def synthetic_runs():
    protocol = compare.load_protocol()
    specs, plan = corpus.case_specs(), runner.planned_samples("baseline")
    by_id = {spec["case_id"]: spec for spec in specs}
    scalar = {name for name, spec in by_id.items() if spec["family"].startswith("scalar_")}
    runtime = {name: "synthetic-test-only" for name in compare.HOST_FIELDS}
    runtime.update(native_runtime_measured=False, load_average=[0.1, 0.2, 0.3],
                   cpu0_frequency_observation={"scaling_cur_freq": None})
    inputs = {name: {"bytes": 1, "sha256": "a" * 64} for name in compare.FROZEN_FILES}
    freeze = {"mode": "baseline", "corpus_sha256": protocol["corpus_sha256"],
              "protocol_sha256": protocol["cost_protocol_sha256"], "protocol": runner.load_protocol(),
              "case_specs": specs, "sample_plan": plan, "runtime": runtime,
              "implementation_inputs": inputs, "started_at_utc": "2026-01-01T10:00:00+00:00"}
    before = {"freeze": freeze, "observations": [], "manifests": {}}
    after = {"freeze": copy.deepcopy(freeze), "observations": [], "manifests": {}}
    after["freeze"]["started_at_utc"] = "2026-01-01T10:02:00+00:00"
    for item in plan:
        case_id = item["case_id"]
        name = f"samples/{item['sample_index']:03d}_{case_id}"
        sizes = {key: 128 for key in runner.SIZE_FIELDS}
        sizes.update(manifest_bytes=500, manifest_without_diagnostics_bytes=400,
                     diagnostic_manifest_bytes=100)
        sample = {"case_id": case_id, "case_spec_sha256": compare.sha(runner.canonical_json(by_id[case_id])),
                  "inputs": by_id[case_id]["inputs"], "corpus_sha256": protocol["corpus_sha256"],
                  "protocol_sha256": protocol["cost_protocol_sha256"], "runtime": {"synthetic": True},
                  "artifact": {key: compare.sha((case_id + key).encode())
                               for key in ("elf_sha256", "manifest_sha256", "verdict_sha256")},
                  "sizes": sizes,
                  "timing": {"worker_wall_ns": 10000 + item["round"] * 10,
                             "worker_cpu_ns": 9000 + item["round"] * 10,
                             "phases": {phase: {"wall_ns": 1000 + item["round"] * 10,
                                                "cpu_ns": 900 + item["round"] * 10}
                                        for phase in runner.PHASES}},
                  "memory": {"vm_hwm_bytes": 4096, "vm_rss_bytes": 3072, "ru_maxrss_bytes": 8192}}
        b = {**item, "subprocess_wall_ns": 20000 + item["round"] * 10, "sample": sample}
        a = copy.deepcopy(b)
        bm = {"format": "veyra-scalar-spike-1" if case_id in scalar else "closed-other-1",
              "fixups": [{"value": 4}], "functions": [{"B": 128}], "stats": {"fixup_count": 1}}
        am = copy.deepcopy(bm)
        if case_id in scalar:
            am.update(format="veyra-scalar-spike-2", fixups={"test": "compact"})
            a["sample"]["artifact"]["manifest_sha256"] = compare.sha((case_id + "compact").encode())
            a["sample"]["sizes"].update(manifest_bytes=200, manifest_without_diagnostics_bytes=100)
        for observations, value in ((before["observations"], b), (after["observations"], a)):
            observations.append(value)
        before["manifests"][name], after["manifests"][name] = bm, am
    for run, finish in ((before, "2026-01-01T10:01:00+00:00"), (after, "2026-01-01T10:03:00+00:00")):
        run["summary"] = {"status": "passed", "baseline_complete": True, "sample_count": 152,
                          "finished_at_utc": finish, "cases": runner.summarize(run["observations"]),
                          "sample_directories": [f"samples/{p['sample_index']:03d}_{p['case_id']}" for p in plan]}
    return before, after


class PairedComparisonTests(unittest.TestCase):
    def setUp(self):
        self.before, self.after = synthetic_runs()
        self.protocol = compare.load_protocol()

    def result(self):
        return compare._compare_runs(self.before, self.after, self.protocol)

    def test_all_cases_and_rounds_remain_paired(self):
        result = self.result()
        self.assertEqual(len(result["cases"]), 19)
        self.assertEqual(sum(c["scalar_representation_change"] for c in result["cases"]), 10)
        for case in result["cases"]:
            self.assertEqual(case["measured_pairs"], 7)
            self.assertTrue(case["identical_elf_and_verdict"])
            self.assertEqual(case["metrics"]["compile_wall_ns"]["ratio_of_medians_after_over_before"], 1)
            self.assertEqual(case["metrics"]["compile_wall_ns"]["round_matched_deltas"], [0] * 7)
            expected = -300 if case["scalar_representation_change"] else 0
            self.assertEqual(case["size_deltas_after_minus_before"]["manifest_bytes"], expected)

    def test_timing_regression_is_reported_without_rejection(self):
        for obs in self.after["observations"]:
            obs["subprocess_wall_ns"] *= 3
        self.after["summary"]["cases"] = runner.summarize(self.after["observations"])
        result = self.result()
        for case in result["cases"]:
            metric = case["metrics"]["subprocess_wall_ns"]
            self.assertEqual(metric["ratio_of_medians_after_over_before"], 3)
            self.assertEqual(metric["round_matched_ratios"], [3] * 7)

    def test_native_or_verdict_change_rejects_even_in_warmup(self):
        for key in ("elf_sha256", "verdict_sha256"):
            with self.subTest(key=key):
                after = copy.deepcopy(self.after)
                after["observations"][0]["sample"]["artifact"][key] = "0" * 64
                with self.assertRaisesRegex(ValueError, key + " changed"):
                    compare._compare_runs(self.before, after, self.protocol)

    def test_only_scalar_format_and_fixups_may_change(self):
        name = self.after["summary"]["sample_directories"][0]
        self.after["manifests"][name]["stats"]["new_counter"] = 1
        with self.assertRaisesRegex(ValueError, "outside format/fixups"):
            self.result()

    def test_scalar_format_downgrade_and_nonscalar_change_reject(self):
        for mode in ("scalar", "non-scalar"):
            with self.subTest(mode=mode):
                after = copy.deepcopy(self.after)
                index = 0 if mode == "scalar" else 10
                name = after["summary"]["sample_directories"][index]
                after["manifests"][name]["format"] = "veyra-scalar-spike-1" if mode == "scalar" else "changed"
                with self.assertRaisesRegex(ValueError, "formats differ|non-scalar manifest changed"):
                    compare._compare_runs(self.before, after, self.protocol)

    def test_nonmanifest_size_interface_or_source_input_change_rejects(self):
        mutations = (
            lambda s: s["sizes"].update(elf_bytes=129),
            lambda s: s.update(case_spec_sha256="0" * 64),
            lambda s: s.update(inputs=[]),
        )
        for mutate in mutations:
            after = copy.deepcopy(self.after)
            mutate(after["observations"][0]["sample"])
            with self.subTest(mutate=mutate), self.assertRaisesRegex(ValueError, "paired"):
                compare._compare_runs(self.before, after, self.protocol)

    def test_host_signature_mismatch_rejects_but_observed_load_can_vary(self):
        self.after["freeze"]["runtime"]["load_average"] = [2, 3, 4]
        self.after["freeze"]["runtime"]["cpu0_frequency_observation"] = {"scaling_cur_freq": "123456"}
        self.assertEqual(self.result()["after_load_average"], [2, 3, 4])
        for name in compare.HOST_FIELDS:
            after = copy.deepcopy(self.after)
            after["freeze"]["runtime"][name] = "other"
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "host/runtime"):
                compare._compare_runs(self.before, after, self.protocol)

    def test_sample_order_counts_duplicates_and_smoke_are_rejected(self):
        mutations = (
            lambda a: a["observations"].pop(),
            lambda a: a["observations"].__setitem__(1, copy.deepcopy(a["observations"][0])),
            lambda a: a["summary"].update(sample_count=152.0),
            lambda a: a["freeze"].update(mode="smoke"),
            lambda a: a["summary"].update(baseline_complete=False),
        )
        for mutate in mutations:
            after = copy.deepcopy(self.after)
            mutate(after)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                compare._compare_runs(self.before, after, self.protocol)

    def test_frozen_harness_mutation_and_wrong_run_order_reject(self):
        for mode in ("harness", "order", "timezone"):
            after = copy.deepcopy(self.after)
            if mode == "harness":
                after["freeze"]["implementation_inputs"]["cost_baseline/worker.py"]["sha256"] = "0" * 64
            elif mode == "order":
                after["freeze"]["started_at_utc"] = "2026-01-01T10:00:30+00:00"
            else:
                after["freeze"]["started_at_utc"] = "2026-01-01T10:02:00"
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                compare._compare_runs(self.before, after, self.protocol)

    def test_inventoried_source_changes_are_listed_without_hiding_additions(self):
        self.after["freeze"]["implementation_inputs"]["spike/checker.py"] = {"bytes": 10, "sha256": "b" * 64}
        self.assertEqual(self.result()["source_changes"], [{"path": "spike/checker.py", "before": None,
                                                           "after": {"bytes": 10, "sha256": "b" * 64}}])

    def test_metric_type_confusion_and_recomputed_summary_cannot_hide_it(self):
        index = 19
        for value in (True, 1.0, 0, -1):
            after = copy.deepcopy(self.after)
            after["observations"][index]["sample"]["memory"]["vm_hwm_bytes"] = value
            after["summary"]["cases"] = runner.summarize(after["observations"])
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "invalid positive paired metric"):
                compare._compare_runs(self.before, after, self.protocol)

    def test_aggregate_mutation_rejects(self):
        self.after["summary"]["cases"][0]["metrics"]["compile_wall_ns"]["median"] += 1
        with self.assertRaisesRegex(ValueError, "aggregates disagree"):
            self.result()


class OriginalValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="veyra-comparison-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.evidence = self.root / "source", self.root / "evidence"
        self.source.mkdir(); self.evidence.mkdir()
        (self.source / "test.py").write_bytes(b"pass\n")
        self.inventory = {"test.py": {"bytes": 5, "sha256": compare.sha(b"pass\n")}}
        runner.write_json(self.evidence / "freeze.json", {"implementation_inputs": self.inventory})
        (self.evidence / "SHA256SUMS").write_bytes(b"synthetic-control-only\n")

    def test_original_validator_must_run_in_explicit_source_root(self):
        failure = SimpleNamespace(returncode=1, stderr="test-only missing samples", stdout="")
        with patch.object(compare.subprocess, "run", return_value=failure) as call:
            with self.assertRaisesRegex(ValueError, "original evidence validation failed"):
                compare.load_validated_run(self.source, self.evidence)
        args, kwargs = call.call_args
        self.assertEqual(args[0][1:6], ["-m", "cost_baseline.runner", "--validate", "--mode", "baseline"])
        self.assertEqual(kwargs["cwd"], self.source)
        self.assertEqual(kwargs["env"]["PYTHONHASHSEED"], "0")
        self.assertEqual(kwargs["timeout"], 120)

    def test_changed_source_rejects_before_any_validator_execution(self):
        (self.source / "test.py").write_bytes(b"changed\n")
        with patch.object(compare.subprocess, "run") as call:
            with self.assertRaisesRegex(ValueError, "source changed"):
                compare.load_validated_run(self.source, self.evidence)
        call.assert_not_called()

    def test_before_requires_pinned_commit_and_exact_git_blobs(self):
        for results, pattern in (
            ([SimpleNamespace(stdout="0" * 40 + "\n")], "pinned R11 commit"),
            ([SimpleNamespace(stdout=compare.BEFORE_COMMIT + "\n"), SimpleNamespace(stdout=b"altered")], "pinned R11 source"),
        ):
            with patch.object(compare.subprocess, "run", side_effect=results), self.assertRaisesRegex(ValueError, pattern):
                compare._check_before_commit(self.source, self.inventory)

    def test_source_inventory_rejects_symlink_traversal_and_bool_size(self):
        (self.source / "linked.py").symlink_to(self.source / "test.py")
        inventories = (
            {"../outside": {"bytes": 5, "sha256": "a" * 64}},
            {"/absolute": {"bytes": 5, "sha256": "a" * 64}},
            {"linked.py": self.inventory["test.py"]},
            {"test.py": {"bytes": True, "sha256": compare.sha(b"pass\n")}},
        )
        for inventory in inventories:
            with self.subTest(inventory=inventory), self.assertRaises(ValueError):
                compare._check_source_inventory(self.source, inventory)

    def test_existing_output_is_preserved_without_analysis(self):
        target = self.root / "existing.json"
        target.write_bytes(b"retain")
        with patch.object(compare, "compare") as call, redirect_stderr(io.StringIO()):
            result = compare.main(["--before-source", str(self.source), "--before", str(self.evidence),
                                   "--after-source", str(self.source), "--after", str(self.evidence),
                                   "--before-cache-record", str(self.root / 'before-cache.json'),
                                   "--after-cache-record", str(self.root / 'after-cache.json'),
                                   "--out", str(target)])
        self.assertEqual(result, 1)
        self.assertEqual(target.read_bytes(), b"retain")
        call.assert_not_called()

    def test_protocol_rejects_setting_changes(self):
        path = self.root / "protocol.json"
        value = compare.load_protocol(); value["measurement_rounds"] = 8
        runner.write_json(path, value)
        with patch.object(compare, "PROTOCOL_PATH", path), self.assertRaisesRegex(ValueError, "frozen protocol"):
            compare.load_protocol()


class CacheControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="veyra-cache-control-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.output, self.record = self.root / "source", self.root / "run", self.root / "cache.json"
        for dirname in runner.SOURCE_DIRS:
            (self.source / dirname).mkdir(parents=True)
        for name in ("corpus.json", "protocol.json", "PROTOCOL.md"):
            (self.source / "cost_baseline" / name).write_bytes(b"synthetic-only\n")
        self.addCleanup(patch.stopall)
        patch.object(cache_control.sys, "dont_write_bytecode", True).start()
        patch.object(cache_control.corpus, "case_specs", return_value=[]).start()

    def fake_child(self, command, **kwargs):
        self.assertEqual(command[1:7], ["-B", "-m", "cost_baseline.runner", "--mode", "baseline", "--out"])
        self.assertEqual(kwargs["cwd"], self.source)
        self.assertEqual(kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")
        self.output.mkdir()
        inputs = cache_control.source_inventory(self.source)
        runner.write_json(self.output / "freeze.json", {"implementation_inputs": inputs,
                          "source_root": str(self.source), "output_root": str(self.output)})
        runner.write_json(self.output / "summary.json", {"status": "passed", "baseline_complete": True,
                          "implementation_inputs_after": inputs})
        (self.output / "SHA256SUMS").write_bytes(b"synthetic-only\n")
        return SimpleNamespace(returncode=0, stdout="synthetic baseline log\n", stderr="")

    def test_existing_cache_rejects_before_launch_and_is_preserved(self):
        cache = self.source / "spike/__pycache__/emitter.cpython-312.pyc"
        cache.parent.mkdir(); cache.write_bytes(b"existing cache")
        with patch.object(cache_control.subprocess, "run") as call:
            with self.assertRaisesRegex(ValueError, "preexisting application"):
                cache_control.run_baseline(self.source, self.output, self.record)
        call.assert_not_called()
        self.assertFalse(self.output.exists())
        self.assertEqual(cache.read_bytes(), b"existing cache")
        result = runner.read_json(self.record)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["pre_scan"]["files"][0]["path"], "spike/__pycache__/emitter.cpython-312.pyc")

    def test_success_binds_exact_command_empty_scans_inputs_and_logs(self):
        with patch.object(cache_control.subprocess, "run", side_effect=self.fake_child):
            result = cache_control.run_baseline(self.source, self.output, self.record)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["pre_scan"]["files"], [])
        self.assertEqual(result["post_scan"]["files"], [])
        self.assertEqual(result["source_inputs_before"], result["source_inputs_after"])
        self.assertEqual(result["stdout_sha256"], compare.sha(b"synthetic baseline log\n"))
        self.assertEqual(runner.read_json(self.record), result)
        for name in ("freeze.json", "summary.json", "SHA256SUMS"):
            self.assertEqual(result["run_binding"][name], compare.sha((self.output / name).read_bytes()))

    def test_post_run_cache_creation_rejects_without_discarding_logs(self):
        def child(*args, **kwargs):
            result = self.fake_child(*args, **kwargs)
            (self.source / "spike/unexpected.pyc").write_bytes(b"cache")
            return result
        with patch.object(cache_control.subprocess, "run", side_effect=child):
            with self.assertRaisesRegex(ValueError, "appeared during"):
                cache_control.run_baseline(self.source, self.output, self.record)
        result = runner.read_json(self.record)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["stdout"], "synthetic baseline log\n")
        self.assertEqual(len(result["post_scan"]["files"]), 1)

    def test_results_are_excluded_but_source_symlinks_reject(self):
        result = self.source / "spike/results/cache.pyc"
        result.parent.mkdir(); result.write_bytes(b"ignored generated result")
        self.assertEqual(cache_control.cache_inventory(self.source), [])
        (self.source / "spike/link").symlink_to(result.parent, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "directory symlink"):
            cache_control.cache_inventory(self.source)

    def test_enumeration_error_rejects_before_launch_instead_of_reporting_empty(self):
        def denied_walk(path, *, followlinks, onerror=None):
            if onerror is not None:
                onerror(PermissionError("injected unreadable cache directory"))
            return iter(())
        with patch.object(cache_control.os, "walk", side_effect=denied_walk), patch.object(cache_control.subprocess, "run") as call:
            with self.assertRaisesRegex(PermissionError, "injected unreadable"):
                cache_control.run_baseline(self.source, self.output, self.record)
        call.assert_not_called()
        self.assertFalse(self.output.exists())
        result = runner.read_json(self.record)
        self.assertEqual(result["status"], "failed")
        self.assertIn("PermissionError", result["errors"][0])

    def test_wrapper_flag_and_existing_destinations_reject_before_launch(self):
        with patch.object(cache_control.sys, "dont_write_bytecode", False), patch.object(cache_control.subprocess, "run") as call:
            with self.assertRaisesRegex(ValueError, "Python -B"):
                cache_control.run_baseline(self.source, self.output, self.record)
            call.assert_not_called()
        self.record.write_bytes(b"retain")
        with patch.object(cache_control.subprocess, "run") as call:
            with self.assertRaisesRegex(ValueError, "record must be new"):
                cache_control.run_baseline(self.source, self.output, self.record)
            call.assert_not_called()
        self.assertEqual(self.record.read_bytes(), b"retain")


class CacheRecordTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="veyra-cache-record-test-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "cache.json"
        self.run, _ = synthetic_runs()
        freeze, summary = self.run["freeze"], self.run["summary"]
        freeze.update(source_root="/synthetic/source", output_root="/synthetic/evidence", python_command="/synthetic/python")
        summary.update(mode="baseline", measurement_count=133, warmup_count=19, source_unchanged=True)
        self.run["inventory_sha256"] = "c" * 64
        stdout = "".join(f"{p['kind']} {p['round'] + 1}: {p['case_id']} accepted\n" for p in freeze["sample_plan"])
        stdout += compare.json.dumps({key: summary[key] for key in (
            "status", "mode", "baseline_complete", "sample_count", "measurement_count", "warmup_count", "source_unchanged")}, indent=2) + "\n"
        self.record = {
            "format": "veyra-cost-cache-control-1", "status": "passed", "errors": [],
            "policy": copy.deepcopy(cache_control.POLICY), "controller_sha256": compare.sha(Path(cache_control.__file__).read_bytes()),
            "source_root": freeze["source_root"], "output_root": freeze["output_root"], "python_command": freeze["python_command"],
            "wrapper_dont_write_bytecode": True, "environment_control": cache_control.POLICY["runner_environment"],
            "command": [freeze["python_command"], "-B", "-m", "cost_baseline.runner", "--mode", "baseline", "--out", freeze["output_root"]],
            "exit": 0, "source_inputs_before": freeze["implementation_inputs"], "source_inputs_after": freeze["implementation_inputs"],
            "started_at_utc": "2026-01-01T09:59:56+00:00",
            "pre_scan": {"started_at_utc": "2026-01-01T09:59:57+00:00", "finished_at_utc": "2026-01-01T09:59:58+00:00", "files": []},
            "run_started_at_utc": "2026-01-01T09:59:59+00:00", "run_finished_at_utc": "2026-01-01T10:01:01+00:00",
            "post_scan": {"started_at_utc": "2026-01-01T10:01:02+00:00", "finished_at_utc": "2026-01-01T10:01:03+00:00", "files": []},
            "finished_at_utc": "2026-01-01T10:01:04+00:00",
            "run_binding": {"freeze.json": compare.sha(runner.canonical_json(freeze)),
                            "summary.json": compare.sha(runner.canonical_json(summary)), "SHA256SUMS": "c" * 64},
            "stdout": stdout, "stderr": "", "stdout_sha256": compare.sha(stdout.encode()), "stderr_sha256": compare.sha(b""),
        }

    def validate(self, record=None):
        runner.write_json(self.path, record or self.record)
        return compare.validate_cache_record(self.path, self.run, compare.load_protocol())

    def test_valid_record_retains_exact_observations(self):
        result = self.validate()
        self.assertEqual(result["record"], self.record)
        self.assertEqual(result["record_sha256"], compare.sha(self.path.read_bytes()))

    def test_record_parse_and_digest_share_one_stable_canonical_snapshot(self):
        runner.write_json(self.path, self.record)
        replacement = runner.canonical_json({**self.record, "status": "failed"})
        original_read = Path.read_bytes
        reads = []
        def replacing_read(path):
            raw = original_read(path)
            if path == self.path:
                reads.append(raw)
                if len(reads) == 1:
                    path.write_bytes(replacement)
            return raw
        with patch.object(Path, "read_bytes", replacing_read):
            with self.assertRaisesRegex(ValueError, "cache record changed during validation"):
                compare.validate_cache_record(self.path, self.run, compare.load_protocol())
        self.assertEqual(len(reads), 2)
        self.assertNotEqual(reads[0], reads[1])
        self.path.write_text(compare.json.dumps(self.record, indent=2))
        with self.assertRaisesRegex(ValueError, "noncanonical cache record JSON"):
            compare.validate_cache_record(self.path, self.run, compare.load_protocol())

    def test_policy_source_run_flags_cache_and_bindings_are_mandatory(self):
        mutations = (
            lambda r: r.update(status="failed"), lambda r: r.update(exit=False),
            lambda r: r["policy"].update(runner_flag="-s"), lambda r: r.update(controller_sha256="0" * 64),
            lambda r: r.update(source_root="/other"), lambda r: r.update(output_root="/other"),
            lambda r: r.update(wrapper_dont_write_bytecode=False), lambda r: r["command"].remove("-B"),
            lambda r: r.update(source_inputs_after={}), lambda r: r["pre_scan"].update(files=[{"path": "x.pyc"}]),
            lambda r: r["post_scan"].update(files=[{"path": "x.pyc"}]),
            lambda r: r["run_binding"].update(**{"summary.json": "0" * 64}),
        )
        for mutate in mutations:
            record = copy.deepcopy(self.record); mutate(record)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                self.validate(record)

    def test_timestamp_and_rehashed_log_mutations_reject(self):
        record = copy.deepcopy(self.record)
        record["post_scan"]["started_at_utc"] = "2026-01-01T09:00:00+00:00"
        with self.assertRaisesRegex(ValueError, "timestamps"):
            self.validate(record)
        record = copy.deepcopy(self.record)
        record["stdout"] = "fabricated success\n"; record["stdout_sha256"] = compare.sha(record["stdout"].encode())
        with self.assertRaisesRegex(ValueError, "complete baseline"):
            self.validate(record)


if __name__ == "__main__":
    unittest.main(verbosity=2)
