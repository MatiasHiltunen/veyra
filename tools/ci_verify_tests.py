#!/usr/bin/env python3
"""Regressions for fresh evidence, full-gate status, and source isolation."""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import ci_verify


class EvidenceIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="veyra-ci-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.artifact_number = 0
        self.write("run_all.py", "EXPECTED_LAYERS = ('first', 'second')\n")
        self.write("requirements-test.txt", "# Test dependencies\nunicorn==2.1.4\ncapstone==5.0.6\n")
        self.write("current.py", "value = 1\n")
        jar = b"miniature pinned TLC dependency"
        self.write("model/tla2tools.jar", jar)
        self.jar_sha = hashlib.sha256(jar).hexdigest()
        self.write("model/run_models.py", f"SHA256 = '{self.jar_sha}'\nURL = 'https://example.invalid/tlc.jar'\n")
        self.write("review/original_uninspected/part_01.md", "original reviewer packet\n")
        self.write("review/revised_checker/INDEX.json", "{}\n")
        self.write("native_owner/examples/generated/frozen.elf", b"frozen fixture")
        self.write("SHA256SUMS", "historical archive inventory\n")
        self.write("results/all_runs.json", json.dumps(self.success_summary()))
        self.write("results/old.log", "old successful evidence\n")
        self.write("native_owner/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("call_module/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("boot/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("mmu_boot/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("context_boot/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("user_boot/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("irq_boot/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("dispatch_boot/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("cost_baseline/results/summary.json", '{"status":"passed","old":true}\n')
        self.write("model/results/summary.json", '{"old":true}\n')
        for kind in ("baseline", "fixed"):
            for suffix in ci_verify.REVIEW_SUFFIXES:
                self.write(f"review/gemini_{kind}_suite{suffix}", "historical output\n")
        self.write(".venv/old", "not an input")
        self.write("__pycache__/old.pyc", b"not an input")
        self.write(".ci-artifacts/previous/old.json", "not an input")
        self.runtime = {"python": "3.12.0", "java": "21",
                        "packages": {"unicorn": "2.1.4", "capstone": "5.0.6"}}
        self.qemu = self.root / 'qemu-test-dependency'
        self.qemu.write_bytes(b'isolated qemu dependency fixture')
        self.qemu_record = {'path':str(self.qemu), 'version':'QEMU emulator version 9.2.0',
                            **ci_verify.digest(self.qemu)}

    def write(self, name, data):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")

    @staticmethod
    def success_summary():
        return {"status": "passed", "external_execution_requested": True, "tlc_requested": True,
                "qemu_requested":True,
                "layers": [{"name": name, "exit": 0, "log": f"results/{name}_runner.log"}
                           for name in ("first", "second")]}

    def fresh_success(self, snapshot, command, logfile):
        self.assertIn("--download-tlc", command)
        self.assertFalse((snapshot / "results").exists())
        self.assertFalse((snapshot / "call_module/results").exists())
        self.assertFalse((snapshot / "boot/results").exists())
        self.assertFalse((snapshot / "mmu_boot/results").exists())
        self.assertFalse((snapshot / "context_boot/results").exists())
        self.assertFalse((snapshot / "user_boot/results").exists())
        self.assertFalse((snapshot / "irq_boot/results").exists())
        self.assertFalse((snapshot / "dispatch_boot/results").exists())
        self.assertFalse((snapshot / "cost_baseline/results").exists())
        self.assertFalse((snapshot / "model/results").exists())
        self.assertFalse((snapshot / "review/gemini_fixed_suite.json").exists())
        self.assertFalse((snapshot / "review/gemini_baseline_suite.json").exists())
        self.assertFalse((snapshot / "SHA256SUMS").exists())
        self.assertFalse((snapshot / ".venv").exists())
        self.assertFalse((snapshot / ".ci-artifacts").exists())
        self.assertTrue((snapshot / "review/original_uninspected/part_01.md").is_file())
        self.assertTrue((snapshot / "review/revised_checker/INDEX.json").is_file())
        self.assertEqual((snapshot / "native_owner/examples/generated/frozen.elf").read_bytes(), b"frozen fixture")
        for directory in ci_verify.RESULT_DIRS:
            (snapshot / directory).mkdir(parents=True)
        for layer in self.success_summary()["layers"]:
            (snapshot / layer["log"]).write_text("fresh layer output\n", encoding="utf-8")
        ci_verify.write_json(snapshot / "results/all_runs.json", self.success_summary())
        ci_verify.write_json(snapshot / "native_owner/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "call_module/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "boot/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "mmu_boot/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "context_boot/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "user_boot/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "irq_boot/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "dispatch_boot/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "cost_baseline/results/summary.json", {"fresh": True})
        ci_verify.write_json(snapshot / "model/results/summary.json", {"fresh": True})
        for name in ci_verify.REVIEW_OUTPUTS:
            (snapshot / name).write_text("fresh reviewer output\n", encoding="utf-8")
        logfile.write_text("fresh full runner output\n", encoding="utf-8")
        return 0

    def run_ci(self, executor=None, artifacts=None, **options):
        self.artifact_number += 1
        artifacts = artifacts or self.root / f"artifacts-{self.artifact_number}"
        with patch.object(ci_verify, "runtime_provenance", return_value=self.runtime), \
                patch.object(ci_verify, 'qemu_provenance', return_value=self.qemu_record), \
                patch.object(ci_verify, "execute_gate", side_effect=executor or self.fresh_success), \
                redirect_stdout(io.StringIO()):
            code = ci_verify.verify(self.source, artifacts, **options)
        report = json.loads((artifacts / "verification.json").read_text())
        return code, artifacts, report

    def test_success_uses_current_copy_and_preserves_original_evidence(self):
        originals = {path.relative_to(self.source): path.read_bytes()
                     for path in self.source.rglob("*") if path.is_file()}
        code, artifacts, report = self.run_ci()
        self.assertEqual(code, 0)
        self.assertTrue(report["full_gate"])
        self.assertTrue(report["source_unchanged"])
        self.assertFalse((artifacts / "results/old.log").exists())
        self.assertFalse((artifacts / "review/gemini_baseline_suite.json").exists())
        inputs = json.loads((artifacts / "inputs.json").read_text())
        self.assertEqual(inputs["current.py"], ci_verify.digest(self.source / "current.py"))
        self.assertNotIn("results/all_runs.json", inputs)
        for relative, data in originals.items():
            self.assertEqual((self.source / relative).read_bytes(), data, str(relative))
        inventory = (artifacts / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(inventory), len([p for p in artifacts.rglob("*") if p.is_file()]) - 1)
        for line in inventory:
            expected, name = line.split("  ", 1)
            self.assertEqual(ci_verify.digest(artifacts / name)["sha256"], expected)

    def test_failed_run_cannot_reuse_old_success_or_late_reports(self):
        def fail(snapshot, command, logfile):
            (snapshot / "results").mkdir()
            (snapshot / "results/first_runner.log").write_text("fresh failure\n")
            logfile.write_text("fresh failure\n")
            return 9
        code, artifacts, report = self.run_ci(fail)
        self.assertEqual(code, 1)
        self.assertEqual(report["runner_exit"], 9)
        self.assertEqual(report["status"], "failed")
        self.assertFalse(report["full_gate"])
        self.assertFalse((artifacts / "results/all_runs.json").exists())
        self.assertFalse((artifacts / "model/results/summary.json").exists())
        self.assertFalse((artifacts / "call_module/results/summary.json").exists())
        self.assertFalse((artifacts / "boot/results/summary.json").exists())
        self.assertFalse((artifacts / "mmu_boot/results/summary.json").exists())
        self.assertFalse((artifacts / "context_boot/results/summary.json").exists())
        self.assertFalse((artifacts / "user_boot/results/summary.json").exists())
        self.assertFalse((artifacts / "irq_boot/results/summary.json").exists())
        self.assertFalse((artifacts / "dispatch_boot/results/summary.json").exists())
        self.assertFalse((artifacts / "cost_baseline/results/summary.json").exists())
        self.assertFalse((artifacts / "review/gemini_fixed_suite.json").exists())
        self.assertEqual((artifacts / "results/first_runner.log").read_text(), "fresh failure\n")

    def test_skipped_incomplete_and_noninteger_successes_fail(self):
        def skip(report):
            report["layers"][0]["status"] = "skipped"
        def omit(report):
            report["layers"].pop()
        def duplicate(report):
            report["layers"][1] = dict(report["layers"][0])
        mutations = {"skip": skip, "missing": omit, "duplicate": duplicate,
                     "bool_exit": lambda r: r["layers"][0].update(exit=False),
                     "float_exit": lambda r: r["layers"][0].update(exit=0.0),
                     "without_external": lambda r: r.update(external_execution_requested=False),
                     "without_qemu": lambda r: r.update(qemu_requested=False),
                     "without_tlc": lambda r: r.update(tlc_requested=False)}
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                def incomplete(snapshot, command, logfile):
                    self.fresh_success(snapshot, command, logfile)
                    report = self.success_summary()
                    mutate(report)
                    ci_verify.write_json(snapshot / "results/all_runs.json", report)
                    return 0
                code, _, report = self.run_ci(incomplete)
                self.assertEqual(code, 1)
                self.assertFalse(report["full_gate"])

    def test_missing_log_or_source_file_masquerading_as_log_fails(self):
        for log in ("results/nonexistent.log", "current.py", "../elsewhere.log"):
            with self.subTest(log=log):
                def missing_log(snapshot, command, logfile):
                    self.fresh_success(snapshot, command, logfile)
                    report = self.success_summary()
                    report["layers"][0]["log"] = log
                    ci_verify.write_json(snapshot / "results/all_runs.json", report)
                    return 0
                code, _, report = self.run_ci(missing_log)
                self.assertEqual(code, 1)
                self.assertIn("layer first has no fresh runner log", report["errors"])

    def test_source_mutation_fails_without_modifying_original(self):
        def mutate(snapshot, command, logfile):
            self.fresh_success(snapshot, command, logfile)
            (snapshot / "current.py").write_text("value = 2\n")
            (snapshot / "new_input.py").write_text("unexpected = True\n")
            return 0
        code, artifacts, report = self.run_ci(mutate)
        self.assertEqual(code, 1)
        self.assertEqual(report["changed_inputs"], ["current.py", "new_input.py"])
        self.assertFalse(report["source_unchanged"])
        self.assertTrue((artifacts / "inputs_after.json").is_file())
        self.assertEqual((self.source / "current.py").read_text(), "value = 1\n")
        self.assertFalse((self.source / "new_input.py").exists())

    def test_nested_artifact_target_and_explicit_dependencies(self):
        artifacts = self.source / "my-artifacts/run"
        deps = self.root / "test-deps"
        deps.mkdir()
        jar = self.root / "provided.jar"
        shutil_source = self.source / "model/tla2tools.jar"
        jar.write_bytes(shutil_source.read_bytes())
        def check_paths(snapshot, command, logfile):
            self.assertFalse((snapshot / "my-artifacts/run").exists())
            self.assertEqual(command[-2:], ["--deps", str(deps)])
            return self.fresh_success(snapshot, command, logfile)
        code, artifacts, report = self.run_ci(check_paths, artifacts=artifacts, deps=deps, tlc_jar=jar)
        self.assertEqual(code, 0)
        self.assertTrue(report["source_unchanged"])
        inputs = json.loads((artifacts / "inputs.json").read_text())
        self.assertFalse(any(name.startswith("my-artifacts/") for name in inputs))
        provenance = json.loads((artifacts / "provenance.json").read_text())
        self.assertEqual(provenance["tlc"]["observed_sha256"], self.jar_sha)
        self.assertEqual(provenance["tlc"]["cache_source"], str(jar))

    def test_wrong_cached_jar_fails_before_running_gate(self):
        self.write("model/tla2tools.jar", b"wrong dependency")
        def unexpected(*args):
            self.fail("must not execute with a mismatched cached JAR")
        code, artifacts, report = self.run_ci(unexpected)
        self.assertEqual(code, 1)
        self.assertIsNone(report["runner_exit"])
        self.assertTrue(any("hash mismatch" in error for error in report["errors"]))
        self.assertFalse((artifacts / "results/all_runs.json").exists())

    def test_qemu_dependency_cannot_change_during_gate(self):
        def mutate(snapshot, command, logfile):
            self.fresh_success(snapshot, command, logfile)
            self.qemu.write_bytes(b'changed dependency')
            return 0
        code, _, report = self.run_ci(mutate)
        self.assertEqual(code,1)
        self.assertIn('QEMU executable changed during the gate',report['errors'])

    def build_record(self):
        commit = 'a' * 40
        self.write('tools/setup_qemu.py', f"COMMIT = '{commit}'\n")
        record = {'format':'veyra-qemu-build-1', 'source_commit':commit,
                  'source':{'commit':commit},
                  'setup_sha256':ci_verify.digest(self.source / 'tools/setup_qemu.py')['sha256'],
                  'binary':{key:self.qemu_record[key] for key in ('sha256','bytes','version')}}
        path = self.root / 'provided-qemu-build.json'
        ci_verify.write_json(path,record)
        return path,record

    def test_build_record_is_bound_and_retained(self):
        path,record = self.build_record()
        code,artifacts,report = self.run_ci(qemu_build_record=path)
        self.assertEqual(code,0)
        self.assertTrue(report['full_gate'])
        self.assertEqual((artifacts / 'qemu-build.json').read_bytes(),path.read_bytes())
        provenance = json.loads((artifacts / 'provenance.json').read_text())
        self.assertEqual(provenance['qemu']['build_record']['sha256'],ci_verify.digest(path)['sha256'])
        self.assertEqual(provenance['qemu']['build_record']['source_commit'],record['source_commit'])

    def test_build_record_must_bind_recipe_source_and_actual_binary(self):
        mutations = {
            'wrong_binary': lambda r: r['binary'].update(sha256='0'*64),
            'wrong_recipe': lambda r: r.update(setup_sha256='0'*64),
            'wrong_source': lambda r: r['source'].update(commit='b'*40),
            'float_size': lambda r: r['binary'].update(bytes=float(r['binary']['bytes'])),
            'wrong_version': lambda r: r['binary'].update(version='QEMU emulator version 9.1.0'),
        }
        for name,mutate in mutations.items():
            with self.subTest(name=name):
                path,record = self.build_record()
                mutate(record)
                ci_verify.write_json(path,record)
                def unexpected(*args):
                    self.fail('must not run the gate with a mismatched supplied build record')
                code,artifacts,report = self.run_ci(unexpected,qemu_build_record=path)
                self.assertEqual(code,1)
                self.assertIsNone(report['runner_exit'])
                self.assertFalse((artifacts / 'qemu-build.json').exists())

    def test_boot_skip_cannot_be_a_full_gate(self):
        self.write('run_all.py',"EXPECTED_LAYERS = ('first', 'second', 'boot')\n")
        def incomplete(snapshot, command, logfile):
            self.fresh_success(snapshot, command, logfile)
            report = self.success_summary()
            report['layers'].append({'name':'boot','exit':0,'log':'results/boot_runner.log'})
            (snapshot / 'results/boot_runner.log').write_text('unit-only run\n')
            ci_verify.write_json(snapshot / 'results/all_runs.json',report)
            ci_verify.write_json(snapshot / 'boot/results/summary.json',
                                 {'status':'passed','full_gate':False,'qemu_requested':False})
            return 0
        code, _, report = self.run_ci(incomplete)
        self.assertEqual(code,1)
        self.assertIn('boot layer lacks a fresh full QEMU execution gate',report['errors'])

    def test_boot_requested_without_actual_cases_is_not_full_evidence(self):
        self.write('run_all.py',"EXPECTED_LAYERS = ('first', 'second', 'boot')\n")
        passed = {'execution':{'passed':True}}
        variants = ((0,[]),(True,[passed]),(1.0,[passed]),(1,[]),
                    (1,[{'execution':{'passed':False}}]),(1,[{}]))
        for count,cases in variants:
            with self.subTest(count=count,cases=cases):
                def empty(snapshot, command, logfile):
                    self.fresh_success(snapshot, command, logfile)
                    report = self.success_summary()
                    report['layers'].append({'name':'boot','exit':0,'log':'results/boot_runner.log'})
                    (snapshot / 'results/boot_runner.log').write_text('requested QEMU\n')
                    ci_verify.write_json(snapshot / 'results/all_runs.json',report)
                    ci_verify.write_json(snapshot / 'boot/results/summary.json',{
                        'status':'passed','full_gate':True,'qemu_requested':True,
                        'qemu_execution_cases':count,'qemu_cases':cases})
                    return 0
                code,_,report = self.run_ci(empty)
                self.assertEqual(code,1)
                self.assertIn('boot layer lacks a positive matching set of passed QEMU cases',report['errors'])

    def test_all_boot_layers_require_their_own_execution_evidence(self):
        self.write('run_all.py',"EXPECTED_LAYERS = ('first', 'second', 'boot', 'mmu_boot', 'context_boot', 'user_boot', 'irq_boot', 'dispatch_boot')\n")
        for empty_layer in (None,'boot','mmu_boot','context_boot','user_boot','irq_boot','dispatch_boot'):
            with self.subTest(empty_layer=empty_layer):
                def boot_runs(snapshot,command,logfile):
                    self.fresh_success(snapshot,command,logfile)
                    report = self.success_summary()
                    for name in ('boot','mmu_boot','context_boot','user_boot','irq_boot','dispatch_boot'):
                        report['layers'].append({'name':name,'exit':0,'log':f'results/{name}_runner.log'})
                        (snapshot / f'results/{name}_runner.log').write_text('fresh boot evidence\n')
                        cases = [] if name == empty_layer else [{'execution':{'passed':True}}]
                        ci_verify.write_json(snapshot / name / 'results/summary.json',{
                            'status':'passed','full_gate':True,'qemu_requested':True,
                            'qemu_execution_cases':len(cases),'qemu_cases':cases})
                    ci_verify.write_json(snapshot / 'results/all_runs.json',report)
                    return 0
                code,_,report = self.run_ci(boot_runs)
                self.assertEqual(code,0 if empty_layer is None else 1)
                if empty_layer:
                    self.assertIn(f'{empty_layer} layer lacks a positive matching set of passed QEMU cases',report['errors'])

    def test_cost_smoke_requires_its_fresh_bound_evidence_validator(self):
        snapshot = self.root / "cost-snapshot"
        ci_verify.snapshot_source(self.source, snapshot, self.root / "cost-artifacts")
        self.fresh_success(snapshot, ["--download-tlc"], self.root / "cost-runner.log")
        report = self.success_summary()
        report['layers'].append({'name': 'cost_baseline_smoke', 'exit': 0,
                                 'log': 'results/cost_baseline_smoke_runner.log'})
        (snapshot / 'results/cost_baseline_smoke_runner.log').write_text('fresh smoke launch\n')
        ci_verify.write_json(snapshot / 'results/all_runs.json', report)
        for returncode in (0, 1):
            with self.subTest(returncode=returncode):
                result = SimpleNamespace(returncode=returncode, stderr='missing or altered sample', stdout='')
                with patch.object(ci_verify.subprocess, 'run', return_value=result) as invocation:
                    errors = ci_verify.validate_summary(snapshot, ('first', 'second', 'cost_baseline_smoke'))
                self.assertEqual(bool(errors), bool(returncode))
                command = invocation.call_args.args[0]
                self.assertEqual(command[1:6], ['-m', 'cost_baseline.runner', '--validate', '--mode', 'smoke'])
                self.assertEqual(command[-2:], ['--out', str(snapshot / 'cost_baseline/results')])
                self.assertEqual(invocation.call_args.kwargs['cwd'], snapshot)
                if returncode:
                    self.assertIn('cost baseline smoke lacks fresh validated evidence', errors[0])

    def test_nonempty_artifact_target_is_preserved(self):
        artifacts = self.root / "existing-artifacts"
        artifacts.mkdir()
        original = artifacts / "keep.txt"
        original.write_text("existing evidence\n")
        with self.assertRaisesRegex(ValueError, "new or empty"):
            ci_verify.verify(self.source, artifacts)
        self.assertEqual(original.read_text(), "existing evidence\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
