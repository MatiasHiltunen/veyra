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
        self.write("execution_cost/results/result.json", '{"status":"pass","old":true}\n')
        self.write("leaf_entry/results/result.json", '{"status":"pass","old":true}\n')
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
        self.assertFalse((snapshot / "execution_cost/results").exists())
        self.assertFalse((snapshot / "leaf_entry/results").exists())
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
        ci_verify.write_json(snapshot / "execution_cost/results/result.json", {"fresh": True})
        ci_verify.write_json(snapshot / "leaf_entry/results/result.json", {"fresh": True})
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
        self.assertNotIn("execution_cost/results/result.json", inputs)
        self.assertEqual(json.loads((artifacts / "execution_cost/results/result.json").read_text()),
                         {"fresh": True})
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
        self.assertFalse((artifacts / "execution_cost/results/result.json").exists())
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

    def execution_summary(self, snapshot):
        report = self.success_summary()
        report['reference_compiler_requested'] = True
        for name in ('execution_cost_tests', 'execution_cost'):
            report['layers'].append({'name': name, 'exit': 0, 'log': f'results/{name}_runner.log'})
            (snapshot / f'results/{name}_runner.log').write_text('fresh execution-cost launch\n')
        ci_verify.write_json(snapshot / 'results/all_runs.json', report)
        ci_verify.write_json(snapshot / 'execution_cost/results/result.json', {
            'format': 'veyra-execution-cost-1', 'status': 'pass',
            'observation_count': 7938, 'replay_count': 7938})
        return tuple(layer['name'] for layer in report['layers'])

    def execution_snapshot(self):
        snapshot = self.root / 'execution-snapshot'
        ci_verify.snapshot_source(self.source, snapshot, self.root / 'execution-artifacts')
        self.fresh_success(snapshot, ['--download-tlc'], self.root / 'execution-runner.log')
        expected = self.execution_summary(snapshot)
        return snapshot, expected

    def test_execution_cost_uses_copied_replay_code_and_pinned_compiler(self):
        snapshot, expected = self.execution_snapshot()
        clang = self.root / 'external-clang'
        deps = self.root / 'test-deps'
        for returncode in (0, 1):
            with self.subTest(returncode=returncode):
                result = SimpleNamespace(returncode=returncode, stderr='altered observation', stdout='replay log\n')
                with patch.object(ci_verify.subprocess, 'run', return_value=result) as invocation:
                    errors = ci_verify.validate_summary(snapshot, expected, clang, deps)
                self.assertEqual(bool(errors), bool(returncode))
                self.assertEqual(invocation.call_args.args[0], [
                    ci_verify.sys.executable, '-m', 'execution_cost.runner', '--validate',
                    str(snapshot / 'execution_cost/results'), '--clang', str(clang)])
                self.assertEqual(invocation.call_args.kwargs['cwd'], snapshot)
                self.assertEqual(invocation.call_args.kwargs['timeout'], 600)
                env = invocation.call_args.kwargs['env']
                self.assertEqual(env['VEYRA_REFERENCE_CLANG'], str(clang))
                self.assertEqual(env['PYTHONPATH'].split(ci_verify.os.pathsep)[0], str(deps))
                self.assertEqual((snapshot / 'results/execution_cost_validation.log').read_text(),
                                 'replay log\naltered observation')
                if returncode:
                    self.assertIn('execution-cost layer lacks fresh validated evidence', errors[0])

    def leaf_snapshot(self):
        snapshot = self.root / 'leaf-snapshot'
        ci_verify.snapshot_source(self.source, snapshot, self.root / 'leaf-artifacts')
        self.fresh_success(snapshot, ['--download-tlc'], self.root / 'leaf-runner.log')
        report = self.success_summary()
        report['reference_compiler_requested'] = True
        for name in ('leaf_entry_tests', 'leaf_entry'):
            report['layers'].append({'name': name, 'exit': 0, 'log': f'results/{name}_runner.log'})
            (snapshot / f'results/{name}_runner.log').write_text('fresh leaf-entry launch\n')
        ci_verify.write_json(snapshot / 'results/all_runs.json', report)
        ci_verify.write_json(snapshot / 'leaf_entry/results/result.json', {
            'format': 'veyra-leaf-entry-cost-1', 'status': 'pass',
            'observation_count': 3969, 'replay_count': 3969, 'build_sample_count': 40})
        return snapshot, tuple(layer['name'] for layer in report['layers'])

    def test_leaf_entry_requires_fresh_copied_code_replay(self):
        snapshot, expected = self.leaf_snapshot()
        clang = self.root / 'external-clang'
        deps = self.root / 'test-deps'
        for returncode in (0, 1):
            with self.subTest(returncode=returncode):
                result = SimpleNamespace(returncode=returncode, stderr='bad tuple', stdout='fresh replay\n')
                with patch.object(ci_verify.subprocess, 'run', return_value=result) as invocation:
                    errors = ci_verify.validate_summary(snapshot, expected, clang, deps)
                self.assertEqual(bool(errors), bool(returncode))
                self.assertEqual(invocation.call_args.args[0], [
                    ci_verify.sys.executable, '-m', 'leaf_entry.runner', '--validate',
                    str(snapshot / 'leaf_entry/results'), '--clang', str(clang)])
                self.assertEqual(invocation.call_args.kwargs['cwd'], snapshot)
                self.assertEqual(invocation.call_args.kwargs['env']['VEYRA_REFERENCE_CLANG'], str(clang))
                self.assertEqual(invocation.call_args.kwargs['env']['PYTHONPATH'].split(ci_verify.os.pathsep)[0], str(deps))
                self.assertEqual((snapshot / 'results/leaf_entry_validation.log').read_text(),
                                 'fresh replay\nbad tuple')

    def test_leaf_entry_rejects_missing_partial_or_mistyped_evidence(self):
        snapshot, expected = self.leaf_snapshot()
        path = snapshot / 'leaf_entry/results/result.json'
        valid = json.loads(path.read_text())
        changes = [{'format': 'other'}, {'status': 'failed'}]
        for field in ('observation_count', 'replay_count', 'build_sample_count'):
            changes.extend({field: value} for value in (valid[field] - 1, float(valid[field]), True, None))
        for change in changes:
            with self.subTest(change=change):
                ci_verify.write_json(path, {**valid, **change})
                with patch.object(ci_verify.subprocess, 'run') as invocation:
                    errors = ci_verify.validate_summary(snapshot, expected, self.root / 'external-clang')
                self.assertIn('leaf-entry layer lacks the complete execution and build matrix', errors)
                invocation.assert_not_called()
        path.unlink()
        with patch.object(ci_verify.subprocess, 'run') as invocation:
            self.assertTrue(ci_verify.validate_summary(snapshot, expected, self.root / 'external-clang'))
        invocation.assert_not_called()

    def test_leaf_entry_requires_pinned_compiler_and_requested_reference(self):
        snapshot, expected = self.leaf_snapshot()
        with patch.object(ci_verify.subprocess, 'run') as invocation:
            errors = ci_verify.validate_summary(snapshot, expected)
        self.assertIn('leaf-entry validation requires the pinned reference compiler', errors)
        invocation.assert_not_called()
        report = json.loads((snapshot / 'results/all_runs.json').read_text())
        report['reference_compiler_requested'] = False
        ci_verify.write_json(snapshot / 'results/all_runs.json', report)
        with patch.object(ci_verify.subprocess, 'run', return_value=SimpleNamespace(
                returncode=0, stdout='', stderr='')):
            errors = ci_verify.validate_summary(snapshot, expected, self.root / 'external-clang')
        self.assertIn('full leaf-entry gate requires reference_compiler_requested=true', errors)

    def test_leaf_entry_only_gate_still_requires_toolchain_before_launch(self):
        self.write('run_all.py', "EXPECTED_LAYERS = ('first', 'second', 'leaf_entry_tests', 'leaf_entry')\n")
        def unexpected(*args):
            self.fail('must not launch leaf gate without the pinned compiler')
        code, _, report = self.run_ci(unexpected)
        self.assertEqual(code, 1)
        self.assertIsNone(report['runner_exit'])
        self.assertTrue(any('requires --reference-clang' in error for error in report['errors']))

    def test_execution_cost_requires_exact_matrix_counts_and_types(self):
        snapshot, expected = self.execution_snapshot()
        valid = json.loads((snapshot / 'execution_cost/results/result.json').read_text())
        mutations = {
            'wrong_format': {'format': 'other'}, 'failed_status': {'status': 'failed'},
            'few_observations': {'observation_count': 7937},
            'float_observations': {'observation_count': 7938.0},
            'bool_observations': {'observation_count': True},
            'few_replays': {'replay_count': 7937},
            'float_replays': {'replay_count': 7938.0}, 'bool_replays': {'replay_count': True},
        }
        for name, changes in mutations.items():
            with self.subTest(name=name):
                ci_verify.write_json(snapshot / 'execution_cost/results/result.json', {**valid, **changes})
                with patch.object(ci_verify.subprocess, 'run') as invocation:
                    errors = ci_verify.validate_summary(snapshot, expected, self.root / 'external-clang')
                self.assertIn('execution-cost layer lacks the complete observed and replayed matrix', errors)
                invocation.assert_not_called()

    def test_execution_cost_cannot_validate_without_compiler(self):
        snapshot, expected = self.execution_snapshot()
        with patch.object(ci_verify.subprocess, 'run') as invocation:
            errors = ci_verify.validate_summary(snapshot, expected)
        self.assertIn('execution-cost validation requires the pinned reference compiler', errors)
        invocation.assert_not_called()

    def test_execution_cost_requires_compiler_request_flag(self):
        snapshot, expected = self.execution_snapshot()
        report = json.loads((snapshot / 'results/all_runs.json').read_text())
        report.pop('reference_compiler_requested')
        ci_verify.write_json(snapshot / 'results/all_runs.json', report)
        with patch.object(ci_verify.subprocess, 'run', return_value=SimpleNamespace(
                returncode=0, stdout='', stderr='')):
            errors = ci_verify.validate_summary(snapshot, expected, self.root / 'external-clang')
        self.assertIn('full execution-cost gate requires reference_compiler_requested=true', errors)

    def test_execution_cost_missing_compiler_fails_before_gate(self):
        self.write('run_all.py', "EXPECTED_LAYERS = ('first', 'second', 'execution_cost_tests', 'execution_cost')\n")
        def unexpected(*args):
            self.fail('must not launch execution-cost gate without the pinned compiler')
        code, _, report = self.run_ci(unexpected)
        self.assertEqual(code, 1)
        self.assertIsNone(report['runner_exit'])
        self.assertTrue(any('requires --reference-clang' in error for error in report['errors']))

    def test_execution_cost_compiler_is_forwarded_and_revalidated(self):
        self.write('run_all.py', "EXPECTED_LAYERS = ('first', 'second', 'execution_cost_tests', 'execution_cost')\n")
        clang = self.root / 'external-clang'
        clang.write_bytes(b'pinned compiler fixture')
        compiler = {'path': str(clang), **ci_verify.digest(clang), 'toolchain': {'version': '18.1.8'}}
        def success(snapshot, command, logfile):
            self.assertEqual(command[-2:], ['--reference-clang', str(clang)])
            result = self.fresh_success(snapshot, command, logfile)
            self.execution_summary(snapshot)
            return result
        with patch.object(ci_verify, 'reference_clang_provenance', return_value=compiler) as pinning, \
                patch.object(ci_verify, 'validate_summary', return_value=[]) as validation:
            code, artifacts, report = self.run_ci(success, reference_clang=clang)
        self.assertEqual(code, 0)
        self.assertTrue(report['full_gate'])
        self.assertEqual(pinning.call_count, 2)
        self.assertEqual(validation.call_args.args[2], str(clang))
        provenance = json.loads((artifacts / 'provenance.json').read_text())
        self.assertEqual(provenance['reference_clang'], compiler)
        self.assertEqual(json.loads((artifacts / 'execution_cost/results/result.json').read_text())['replay_count'], 7938)

    def test_execution_cost_changed_toolchain_fails_after_gate(self):
        self.write('run_all.py', "EXPECTED_LAYERS = ('first', 'second', 'execution_cost_tests', 'execution_cost')\n")
        clang = self.root / 'external-clang'
        first = {'path': str(clang), 'sha256': 'a' * 64, 'toolchain': {'library_sha256': 'b' * 64}}
        last = {**first, 'toolchain': {'library_sha256': 'c' * 64}}
        def success(snapshot, command, logfile):
            result = self.fresh_success(snapshot, command, logfile)
            self.execution_summary(snapshot)
            return result
        with patch.object(ci_verify, 'reference_clang_provenance', side_effect=[first, last]), \
                patch.object(ci_verify, 'validate_summary', return_value=[]):
            code, _, report = self.run_ci(success, reference_clang=clang)
        self.assertEqual(code, 1)
        self.assertIn('reference Clang toolchain changed during the gate', report['errors'])

    def test_reference_compiler_pin_code_runs_from_snapshot(self):
        clang = self.root / 'external-clang'
        clang.write_bytes(b'pinned compiler fixture')
        clang.chmod(0o755)
        self.write('tools/setup_reference_clang.py',
                   'def verify_toolchain(path):\n'
                   '    return {"snapshot_only": True, "clang_path": str(path)}\n')
        snapshot = self.root / 'pin-snapshot'
        ci_verify.snapshot_source(self.source, snapshot, self.root / 'pin-artifacts')
        result = ci_verify.reference_clang_provenance(snapshot, clang)
        self.assertEqual(result['path'], str(clang))
        self.assertEqual(result['sha256'], ci_verify.digest(clang)['sha256'])
        self.assertEqual(result['toolchain'], {'snapshot_only': True, 'clang_path': str(clang)})

    def test_reference_compiler_rejects_snapshot_pin_failure(self):
        clang = self.root / 'external-clang'
        clang.write_bytes(b'wrong compiler fixture')
        clang.chmod(0o755)
        self.write('tools/setup_reference_clang.py',
                   'def verify_toolchain(path):\n'
                   '    raise ValueError("pin mismatch fixture")\n')
        snapshot = self.root / 'pin-snapshot'
        ci_verify.snapshot_source(self.source, snapshot, self.root / 'pin-artifacts')
        with self.assertRaisesRegex(ValueError, 'pin validation failed'):
            ci_verify.reference_clang_provenance(snapshot, clang)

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
