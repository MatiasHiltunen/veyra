#!/usr/bin/env python3
"""Run the disclosed experiment layers; every omitted layer is recorded as skipped."""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Also consumed by the isolated CI runner. A successful full gate must contain
# this exact ordered set, with no skipped layers or missing late-stage evidence.
EXPECTED_LAYERS = (
    'emitter_unittest', 'checker_unittest', 'scalar_fixup_schema', 'ownership', 'native',
    'native_owner_emitter', 'native_owner_checker',
    'native_owner_body_preservation', 'native_owner_cleanup_preservation', 'native_owner_admission',
    'native_owner_execution', 'native_owner_decoder_audit',
    'native_owner_gemini_cases', 'call_module', 'boot', 'mmu_boot', 'context_boot', 'user_boot', 'irq_boot', 'dispatch_boot',
    'cost_baseline_tests', 'cost_baseline_comparison', 'cost_baseline_smoke',
    'execution_cost_tests', 'execution_cost', 'leaf_entry_tests', 'leaf_entry', 'model',
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--deps', type=Path, help='optional target directory containing test-only Unicorn and Capstone')
    parser.add_argument('--download-tlc', action='store_true', help='allow model runner to download the pinned official jar')
    parser.add_argument('--without-tlc', action='store_true', help='explicitly skip Java/TLC; keep exhaustive Python exploration')
    parser.add_argument('--without-external', action='store_true', help='explicitly skip Unicorn and Capstone')
    parser.add_argument('--qemu', type=Path, help='pinned QEMU9.2.0 system-aarch64 binary')
    parser.add_argument('--without-qemu', action='store_true', help='explicitly skip actual cold-boot execution')
    parser.add_argument('--reference-clang', type=Path,
                        help='pinned Clang18.1.8 test-only reference compiler')
    args = parser.parse_args()
    if 'execution_cost' in EXPECTED_LAYERS and not args.without_external and args.reference_clang is None:
        parser.error('full gate requires pinned Clang18.1.8; pass --reference-clang')
    reference_clang = args.reference_clang.resolve() if args.reference_clang else None
    qemu = args.qemu or shutil.which('qemu-system-aarch64')
    if not args.without_qemu and not qemu:
        parser.error('full gate requires QEMU9.2.0; pass --qemu or explicitly --without-qemu')
    if qemu:
        qemu = Path(qemu).resolve()
    results = ROOT / 'results'
    results.mkdir(exist_ok=True)
    native_results = ROOT / 'native_owner' / 'results'
    native_results.mkdir(exist_ok=True)
    env = dict(os.environ)
    if reference_clang:
        env['VEYRA_REFERENCE_CLANG'] = str(reference_clang)
    if args.deps:
        env['PYTHONPATH'] = str(args.deps.resolve()) + os.pathsep + env.get('PYTHONPATH', '')
    commands = [
        ('emitter_unittest', ['spike/emitter_tests.py', '--log', str(results/'emitter_unittest.log'), '--json', str(results/'emitter_unittest.json')]),
        ('checker_unittest', ['spike/checker_tests.py']),
        ('scalar_fixup_schema', ['spike/fixup_tests.py']),
        ('ownership', ['ownership/run_checks.py']),
        ('native', ['run_experiments.py'] + (['--no-external'] if args.without_external else [])),
        ('native_owner_emitter', ['native_owner/emitter_tests.py', '--log', str(native_results/'emitter_unittest.log'), '--json', str(native_results/'emitter_unittest.json')]),
        ('native_owner_checker', ['native_owner/checker_tests.py']),
        ('native_owner_body_preservation', ['native_owner/body_preservation_tests.py']),
        ('native_owner_cleanup_preservation', ['native_owner/cleanup_preservation_tests.py']),
        ('native_owner_admission', ['native_owner/admission_tests.py']),
        ('native_owner_execution', None if args.without_external else ['native_owner/run_native.py']),
        ('native_owner_decoder_audit', None if args.without_external else ['native_owner/decoder_audit.py']),
        ('native_owner_gemini_cases', None if args.without_external else
         ['review/run_gemini_cases.py', '--target-root', str(ROOT), '--mode', 'fixed',
          '--output', str(ROOT/'review/gemini_fixed_suite.json')]),
        ('call_module', ['call_module/tests.py'] + (['--without-external'] if args.without_external else [])),
        ('boot', ['boot/tests.py'] + (['--without-qemu'] if args.without_qemu else ['--qemu', str(qemu)])),
        ('mmu_boot', ['mmu_boot/tests.py'] + (['--without-qemu'] if args.without_qemu else ['--qemu', str(qemu)])),
        ('context_boot', ['context_boot/tests.py'] + (['--without-qemu'] if args.without_qemu else ['--qemu', str(qemu)])),
        ('user_boot', ['user_boot/tests.py'] + (['--without-qemu'] if args.without_qemu else ['--qemu', str(qemu)])),
        ('irq_boot', ['irq_boot/tests.py'] + (['--without-qemu'] if args.without_qemu else ['--qemu', str(qemu)])),
        ('dispatch_boot', ['dispatch_boot/tests.py'] + (['--without-qemu'] if args.without_qemu else ['--qemu', str(qemu)])),
        ('cost_baseline_tests', ['-m', 'cost_baseline.tests']),
        ('cost_baseline_comparison', ['-m', 'cost_baseline.comparison_tests']),
        ('cost_baseline_smoke', ['-m', 'cost_baseline.runner', '--mode', 'smoke', '--out', str(ROOT/'cost_baseline/results')]),
        ('execution_cost_tests', None if args.without_external else
         ['-m', 'unittest', 'execution_cost.reference_tests', 'execution_cost.execution_tests',
          'execution_cost.runner_tests']),
        ('execution_cost', None if args.without_external else
         ['-m', 'execution_cost.runner', '--clang', str(reference_clang),
          '--out', str(ROOT/'execution_cost/results')]),
        ('leaf_entry_tests', None if args.without_external else
         ['-m', 'unittest', 'spike.leaf_emitter_tests', 'spike.leaf_checker_tests',
          'spike.leaf_execution_tests', 'leaf_entry.tests']),
        ('leaf_entry', None if args.without_external else
         ['-m', 'leaf_entry.runner', '--clang', str(reference_clang),
          '--out', str(ROOT/'leaf_entry/results')]),
        ('model', ['model/run_models.py'] + (['--python-only'] if args.without_tlc else ['--download-tlc'] if args.download_tlc else [])),
    ]
    if tuple(name for name, _ in commands) != EXPECTED_LAYERS:
        raise RuntimeError('runner commands and declared full-gate layers disagree')
    report = {'python': platform.python_version(), 'platform': platform.platform(),
              'external_execution_requested': not args.without_external,
              'reference_compiler_requested': reference_clang is not None,
              'qemu_requested': not args.without_qemu,
              'tlc_requested': not args.without_tlc, 'layers': []}
    for name, tail in commands:
        if tail is None:
            report['layers'].append({'name':name,'status':'skipped','reason':'external execution explicitly disabled'})
            print(f'{name}: skipped',flush=True)
            continue
        command = [sys.executable] + tail
        proc = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True)
        logdir = native_results if name.startswith('native_owner_') else results
        logfile=logdir/f'{name}_runner.log'
        logfile.write_text(proc.stdout + proc.stderr)
        report['layers'].append({'name': name, 'command': command, 'exit': proc.returncode,
                                 'log':str(logfile.relative_to(ROOT))})
        print(f'{name}: exit {proc.returncode}', flush=True)
        if proc.returncode:
            print(proc.stdout + proc.stderr, file=sys.stderr)
            report['status'] = 'failed'
            (results/'all_runs.json').write_text(json.dumps(report, indent=2)+'\n')
            return proc.returncode
    report['status'] = 'passed'
    report['scope'] = 'Scalar native, closed typed-arena ownership and callable composition, decoded preservation audits, one-CPU cold pre-MMU and static Normal-memory boot, ownership import, terminal permission probes and one-shot synchronous EL1t/EL1h continuation and separate EL0/kernel records with EL0 permission probes, one controlled physical timer IRQ with checked GIC/device ordering, two-task one-CPU dispatch with separate records and a finite token-transfer model, frozen checked-add chains compared with pinned test-only Clang using actual executed instruction counts, abstract rules and finite lifecycle models; no general allocator/linker, dynamic mapping, native SMP, physical hardware timing, general performance result or soundness theorem.'
    (results/'all_runs.json').write_text(json.dumps(report, indent=2)+'\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
