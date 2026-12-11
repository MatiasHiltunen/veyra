"""Emitter-side source, instrumentation and manifest compatibility checks.

This module imports only the emitter under test.  It does not import/read the
native checker or an instruction decoder.  Its assertions cover deterministic
emission, source rejection and reported finalization/consumption instrumentation;
they do not independently establish native correctness or single traversal.

Run directly, optionally saving the exact unittest output and a machine-readable
result:

    python emitter_tests.py --log ../results/emitter_unittest.log \
        --json ../results/emitter_unittest.json

Standard unittest discovery also works:

    python -m unittest discover -s . -p emitter_tests.py -v
"""

from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

from emitter import CompileError, compile_source, main as emitter_main


EXAMPLES = Path(__file__).resolve().parent / "examples"
FIXTURES = (
    "checked_add", "direct_call", "large_frame_bank8", "literal",
    "locals_bank4", "rel32_call",
)


class EmitterTests(unittest.TestCase):
    """Frozen v1 fixtures, v2 packing, source rejection and late allocation."""

    @classmethod
    def setUpClass(cls):
        cls.sources = {
            name: (EXAMPLES / (name + ".vsp")).read_text(encoding="utf-8")
            for name in FIXTURES
        }

    def _deterministic(self, name):
        source = self.sources[name]
        first = compile_source(source)
        second = compile_source(source)
        self.assertEqual(first.elf, second.elf)
        self.assertEqual(first.manifest, second.manifest)
        self.assertEqual(first.stats, second.stats)
        # These are emitter instrumentation assertions, not a tracing proof.
        self.assertEqual(first.stats["source_lines"], len(source.splitlines()))
        self.assertTrue(all(v == 1 for v in first.stats["source_line_visits"].values()))
        self.assertEqual(first.stats["patch_writes"], first.stats["fixup_count"])
        self.assertTrue(first.stats["all_patch_fields_resolved"])

    def _reject(self, source, reason):
        with self.assertRaisesRegex(CompileError, re.escape(reason)):
            compile_source(source)

    def test_deterministic_checked_add(self):
        self._deterministic("checked_add")

    def test_deterministic_direct_call(self):
        self._deterministic("direct_call")

    def test_deterministic_large_frame_bank8(self):
        self._deterministic("large_frame_bank8")

    def test_deterministic_literal(self):
        self._deterministic("literal")

    def test_deterministic_locals_bank4(self):
        self._deterministic("locals_bank4")

    def test_deterministic_rel32_call(self):
        self._deterministic("rel32_call")

    def test_manifest_legacy_matches_all_recorded_fixtures(self):
        for name, source in self.sources.items():
            with self.subTest(fixture=name):
                artifact = compile_source(source, manifest_version=1)
                base = EXAMPLES / "generated" / name
                self.assertEqual(artifact.elf, base.with_suffix(".elf").read_bytes())
                self.assertEqual(artifact.manifest, json.loads(
                    base.with_suffix(".manifest.json").read_text(encoding="utf-8")))
                self.assertEqual(artifact.stats, artifact.manifest["stats"])

    def test_manifest_compact_preserves_frozen_artifacts_and_obligations(self):
        # This test compares the serializer against immutable legacy artifacts;
        # it neither imports checker/encoder tables nor establishes native safety.
        kinds = ("frame_F_lo16", "frame_F_hi16", "headroom_E_lo16", "headroom_E_hi16",
                 "branch_cond19", "branch26", "call26", "adrp21", "add_lo12", "rel32")
        seen_kinds = set()
        for name, source in self.sources.items():
            with self.subTest(fixture=name):
                base = EXAMPLES / "generated" / name
                legacy = json.loads(base.with_suffix(".manifest.json").read_text(encoding="utf-8"))
                artifact = compile_source(source)
                self.assertEqual(artifact.elf, base.with_suffix(".elf").read_bytes())
                self.assertEqual(artifact.stats, legacy["stats"])
                self.assertEqual(artifact.manifest["format"], "veyra-scalar-spike-2")
                self.assertEqual({k: v for k, v in artifact.manifest.items() if k not in ("format", "fixups")},
                                 {k: v for k, v in legacy.items() if k not in ("format", "fixups")})
                compact = artifact.manifest["fixups"]
                self.assertEqual(set(compact), {"format", "symbols", "records"})
                self.assertEqual(compact["format"], "veyra-scalar-fixups-2")
                symbols, rows = compact["symbols"], compact["records"]
                expected_symbols = {f["target"] for f in legacy["fixups"]}
                expected_symbols.update(f["pair"] for f in legacy["fixups"] if f["pair"] is not None)
                self.assertEqual(symbols, sorted(expected_symbols))
                sites = {f["site_rva"]: f for f in legacy["fixups"]}
                self.assertEqual([row[0] for row in rows], sorted(sites))
                self.assertEqual(len(rows), len(legacy["fixups"]))
                for row in rows:
                    self.assertEqual(len(row), 6)
                    pc, kind_id, target_id, target_rva, pair_id, value = row
                    for field in (pc, kind_id, target_id, value):
                        self.assertIs(type(field), int)
                    for field in (target_rva, pair_id):
                        self.assertTrue(field is None or type(field) is int)
                    original = sites[pc]
                    self.assertEqual(kinds[kind_id], original["kind"])
                    self.assertEqual(symbols[target_id], original["target"])
                    self.assertEqual(target_rva, original["target_rva"])
                    self.assertEqual(None if pair_id is None else symbols[pair_id], original["pair"])
                    self.assertEqual(value, original["value"])
                    seen_kinds.add(kinds[kind_id])
                self.assertLess(len(json.dumps(compact, separators=(",", ":"))),
                                len(json.dumps(legacy["fixups"], separators=(",", ":"))))
        self.assertEqual(seen_kinds, set(kinds))

    def test_manifest_version_has_strict_integer_type(self):
        for value in (None, True, False, 1.0, 2.0, "1", "2", 0, 3, -1):
            with self.subTest(version=value):
                with self.assertRaisesRegex(CompileError, "manifest_version must be integer 1 or 2"):
                    compile_source("unread invalid source", manifest_version=value)

    def test_manifest_cli_default_and_explicit_versions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for version in (None, 1, 2):
                with self.subTest(version=version):
                    elf = root / f"{version}.elf"
                    manifest = root / f"{version}.json"
                    argv = [str(EXAMPLES / "rel32_call.vsp"), "--elf", str(elf),
                            "--manifest", str(manifest)]
                    if version is not None:
                        argv.extend(["--manifest-version", str(version)])
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(emitter_main(argv), 0)
                    expected = compile_source(self.sources["rel32_call"],
                                              manifest_version=2 if version is None else version)
                    self.assertEqual(elf.read_bytes(), expected.elf)
                    self.assertEqual(json.loads(manifest.read_text()), expected.manifest)

    def test_reject_uninitialized_local(self):
        source = self.sources["checked_add"].replace(
            "add a a b", "local slot 8\nload a slot 0")
        self._reject(source, "load from uninitialized local cell")

    def test_reject_out_of_bounds_local(self):
        source = self.sources["checked_add"].replace(
            "add a a b", "local slot 8\nstore slot 8 a")
        self._reject(source, "local cell must be 8-byte aligned and wholly within its allocation")

    def test_reject_zero_local(self):
        source = self.sources["checked_add"].replace("add a a b", "local slot 0")
        self._reject(source, "local byte count must be a positive multiple of 8")

    def test_reject_unknown_carry(self):
        source = self.sources["checked_add"].replace("add a a b", "add a a absent")
        self._reject(source, "unknown carry 'absent'")

    def test_reject_carry_pressure(self):
        source = self.sources["checked_add"].replace(
            "add a a b", "carry c 1\ncarry d 2\ncarry e 3\ncarry f 4\ncarry g 5")
        self._reject(source, "declared carry count exceeds selected fixed bank")

    def test_reject_frame_ceiling(self):
        source = self.sources["checked_add"].replace("add a a b", "local slot 16")
        self._reject(source, "declared ceiling does not cover F+K")

    def test_reject_bad_headroom_alignment(self):
        source = self.sources["checked_add"].replace("cleanup_credit 0", "cleanup_credit 1")
        self._reject(source, "K and positive B must be multiples of 16")

    def test_reject_frame_cap(self):
        source = self.sources["checked_add"].replace("add a a b", "local slot 1048576")
        self._reject(source, "local allocations exceed frame cap")

    def test_reject_negative_integer(self):
        source = self.sources["checked_add"].replace("carry a arg0", "carry a -1")
        self._reject(source, "expected unsigned integer, got '-1'")

    def test_reject_integer_overflow(self):
        source = self.sources["checked_add"].replace(
            "carry a arg0", "carry a 18446744073709551616")
        self._reject(source, "integer 18446744073709551616 exceeds admitted maximum 18446744073709551615")

    def test_reject_after_return(self):
        source = self.sources["checked_add"].replace(
            "return a\nend", "return a\nadd a a b\nend")
        self._reject(source, "no statements may follow terminal return")

    def test_reject_missing_return(self):
        source = self.sources["checked_add"].replace("return a\n", "")
        self._reject(source, "function requires a terminal return")

    def test_reject_missing_end(self):
        source = self.sources["checked_add"].removesuffix("end\n")
        self._reject(source, "unterminated function")

    def test_reject_bank0_call(self):
        source = self.sources["direct_call"].replace("caller bank4", "caller bank0")
        self._reject(source, "bank0 is helper-free and cannot call")

    def test_reject_call_ceiling(self):
        # E=48 is covered; only F=48 + the callee's B=16 exceeds caller B=48.
        source = self.sources["direct_call"].replace(
            "cleanup_credit 16", "cleanup_credit 0").replace("ceiling 80", "ceiling 48")
        self._reject(source, "declared ceiling does not cover F + actual callee/table ceiling")

    def test_reject_bad_table_index(self):
        source = self.sources["rel32_call"].replace("callbacks 0 a b", "callbacks 2 a b")
        self._reject(source, "constant CodeRef index is outside table")

    def test_reject_dynamic_table_index(self):
        source = self.sources["rel32_call"].replace("callbacks 0 a b", "callbacks b a b")
        self._reject(source, "expected unsigned integer, got 'b'")

    def test_reject_incoming_arg_after_call(self):
        source = self.sources["direct_call"].replace(
            "call a sum a b", "call a sum a b\ncarry c arg0")
        self._reject(source, "incoming argument cannot be read after a call")

    def test_reject_table_ceiling(self):
        source = self.sources["rel32_call"].replace(
            "table callbacks ceiling 16", "table callbacks ceiling 0")
        self._reject(source, "table ceiling must be a positive multiple of 16")

    def test_late_frame_declaration_1000_committed_adds(self):
        source = (
            "veyra-spike 1\n"
            "declare late bank0 cleanup_credit 16 ceiling 96\n"
            "fn late\n"
            "carry a arg0\n"
            "carry b arg1\n"
            + "add a a b\n" * 1000
            + "local late_slot 64\n"
            "store late_slot 56 a\n"
            "return a\n"
            "end\n"
        )
        artifact = compile_source(source)
        function = artifact.manifest["functions"][0]
        self.assertEqual(function["F"], 80)
        self.assertEqual(function["E"], 96)
        self.assertEqual(artifact.stats["source_lines"], 1009)
        self.assertEqual(artifact.stats["text_bytes"], 8108)
        self.assertEqual(artifact.stats["source_body_replays"], 0)
        self.assertEqual(artifact.stats["source_seek_calls"], 0)
        self.assertEqual(artifact.stats["finalizer_source_reads"], 0)
        self.assertEqual(artifact.stats["external_subprocess_invocations"], 0)
        self.assertTrue(all(v == 1 for v in artifact.stats["source_line_visits"].values()))
        self.assertEqual(artifact.stats["patch_writes"], artifact.stats["fixup_count"])
        additions = [op for op in function["operations"] if op["op"] == "add"]
        local = next(op for op in function["operations"] if op["op"] == "local")
        self.assertEqual(len(additions), 1000)
        self.assertEqual(local["pc"], additions[-1]["end"])
        size_fields = {
            ("frame_F_lo16", "frame_F_hi16", "headroom_E_lo16", "headroom_E_hi16")[f[1]]: f[5]
            for f in artifact.manifest["fixups"]["records"] if f[1] < 4
        }
        self.assertEqual(size_fields, {
            "frame_F_lo16": 80, "frame_F_hi16": 0,
            "headroom_E_lo16": 96, "headroom_E_hi16": 0,
        })


class _RecordedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cases = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.cases.append({"test": test.id(), "result": "pass"})

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.cases.append({"test": test.id(), "result": "failure",
                           "detail": self._exc_info_to_string(err, test)})

    def addError(self, test, err):
        super().addError(test, err)
        self.cases.append({"test": test.id(), "result": "error",
                           "detail": self._exc_info_to_string(err, test)})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, help="save exact verbose unittest output")
    parser.add_argument("--json", type=Path, help="save machine-readable test results")
    args = parser.parse_args(argv)
    output = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(EmitterTests)
    result = unittest.TextTestRunner(
        stream=output, verbosity=2, resultclass=_RecordedResult).run(suite)
    raw_log = output.getvalue()
    sys.stdout.write(raw_log)
    report = {
        "scope": "Emitter-only deterministic/source-rejection/instrumentation checks; no native validation",
        "tests_run": result.testsRun,
        "passed": sum(case["result"] == "pass" for case in result.cases),
        "failures": len(result.failures),
        "errors": len(result.errors),
        "categories": {
            "deterministic_fixtures": sum(".test_deterministic_" in c["test"] for c in result.cases),
            "source_rejections": sum(".test_reject_" in c["test"] for c in result.cases),
            "late_frame_allocation": sum(".test_late_frame_" in c["test"] for c in result.cases),
            "manifest_formats": sum(".test_manifest_" in c["test"] for c in result.cases),
        },
        "cases": result.cases,
        "status": "passed" if result.wasSuccessful() else "failed",
    }
    for path, content in ((args.log, raw_log), (args.json, json.dumps(report, indent=2) + "\n")):
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
