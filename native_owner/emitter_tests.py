"""Reproducible front-end tests for the closed native ownership emitter.

Only the emitter and standard library are imported. These tests do not read or
import the independent native checker. Source order is independently transcribed
from CONTRACT.md. Native execution and ownership proofs belong to separate gates.
"""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import sys
import unittest

from emitter import CompileError, compile_source, _Source, _Emitter


BASE = Path(__file__).resolve().parent
BODY = (
    "take", "view", "ptr", "spill_view", "spill_ptr", "overwrite_offset 65535",
    "call_clobber", "reload_view", "reload_ptr", "read", "end_view", "put",
    "cleanup", "return",
)


def source(n=4, k=64, b=128, overwrite=65535, body=None):
    operations = list(BODY if body is None else body)
    if body is None:
        operations[5] = "overwrite_offset " + str(overwrite)
    return (f"veyra-owner-spike 1\ndeclare main slots {n} bytes {k} cleanup_credit 16 ceiling {b}\n"
            "fn main\n" + "\n".join(operations) + "\nend\n")


class EmitterTests(unittest.TestCase):
    def reject(self, text, reason=None):
        if reason is None:
            with self.assertRaises(CompileError):
                compile_source(text)
        else:
            with self.assertRaisesRegex(CompileError, reason):
                compile_source(text)

    def check_contract(self, artifact):
        m, s = artifact.manifest, artifact.stats
        self.assertEqual(m["format"], "veyra-owner-spike-1")
        self.assertEqual((m["F"], m["E"], m["text_size"], len(artifact.elf)), (112, 128, 536, 4632))
        self.assertEqual(m["homes"], {"view_base": 72, "view_length": 80, "ptr": 88})
        self.assertEqual([f["name"] for f in m["functions"]], ["main", "clobber", "release"])
        self.assertEqual([(f["start"], f["end"]) for f in m["functions"]],
                         [(4096, 4496), (4496, 4588), (4588, 4632)])
        self.assertEqual(s["source_stream_iterations"], 1)
        self.assertEqual(s["source_body_entries"], 1)
        self.assertEqual(s["source_operations_emitted"], 14)
        self.assertEqual(s["homes_allocated_at_source_encounter"], 3)
        self.assertEqual(s["source_body_replays"], 0)
        self.assertEqual(s["source_seek_calls"], 0)
        self.assertEqual(s["finalizer_source_reads"], 0)
        self.assertEqual(s["external_subprocess_invocations"], 0)
        self.assertTrue(all(visits == 1 for visits in s["source_line_visits"].values()))
        self.assertEqual((s["patch_writes"], s["fixup_count"]), (20, 20))
        self.assertTrue(s["all_patch_fields_resolved"])
        sizes = {f["kind"]: f["value"] for f in m["fixups"]
                 if f["kind"].startswith(("frame_F_", "headroom_E_"))}
        self.assertEqual(sizes, {"frame_F_lo16": 112, "frame_F_hi16": 0,
                                "headroom_E_lo16": 128, "headroom_E_hi16": 0})

    def test_contract_all_admitted_N_K_shapes(self):
        # 128 parameter combinations; this checks source admission/emission only.
        for n in range(1, 9):
            for k in range(16, 257, 16):
                with self.subTest(N=n, K=k):
                    artifact = compile_source(source(n=n, k=k))
                    self.check_contract(artifact)
                    self.assertEqual((artifact.manifest["N"], artifact.manifest["K"]), (n, k))

    def test_contract_overwrite_and_ceiling_boundaries(self):
        for overwrite in (0, 65535):
            for b in (128, 144, 1048576):
                with self.subTest(overwrite=overwrite, B=b):
                    artifact = compile_source(source(overwrite=overwrite, b=b))
                    self.check_contract(artifact)
                    op = next(op for op in artifact.manifest["operations"] if op["op"] == "overwrite_offset")
                    self.assertEqual(op["value"], overwrite)
                    self.assertEqual(artifact.manifest["B"], b)

    def test_contract_comments_and_blank_lines(self):
        plain = source()
        commented = "\n# before magic\n" + "\n".join(
            line + " # inline comment" for line in plain.splitlines()) + "\n\n# after end\n"
        first, second = compile_source(plain), compile_source(commented)
        self.assertEqual(first.elf, second.elf)
        self.check_contract(second)
        self.assertEqual(second.stats["source_lines"], len(commented.splitlines()))

    def test_contract_hexadecimal_U16_matches_decimal(self):
        first = compile_source(source(overwrite=65535))
        second = compile_source(source(overwrite="0xffff"))
        self.assertEqual(first.elf, second.elf)

    def test_contract_no_newline_at_eof(self):
        first = compile_source(source())
        second = compile_source(source().rstrip("\n"))
        self.assertEqual(first.elf, second.elf)

    def test_budget_total_bytes_exact_and_one_over(self):
        plain = source()
        remaining = 1048576 - len(plain.encode("utf-8"))
        whole, tail = divmod(remaining, 16384)
        # All padding is comments after end, still encountered and budgeted.
        padding = ("#" + "x" * 16382 + "\n") * whole
        padding += "#" + "x" * (tail - 1) if tail else ""
        exact = plain + padding
        self.assertEqual(len(exact.encode("utf-8")), 1048576)
        art = compile_source(exact)
        self.assertEqual(art.stats["source_utf8_bytes"], 1048576)
        self.assertEqual(art.elf, compile_source(plain).elf)
        self.reject(exact + "x", "UTF-8 budget")

    def test_budget_total_physical_lines_exact_and_one_over(self):
        plain = source()
        exact = plain + "\n" * (16384 - plain.count("\n"))
        self.assertEqual(compile_source(exact).stats["source_lines"], 16384)
        self.reject(exact + "\n", "line budget")

    def test_budget_per_line_exact_and_one_over(self):
        exact = source() + "#" + "x" * 16382 + "\n"
        self.assertEqual(compile_source(exact).elf, compile_source(source()).elf)
        self.reject(source() + "#" + "x" * 16383 + "\n", "character budget")

    def test_budget_utf8_bytes_not_character_count(self):
        text = source() + ("#" + "é" * 4096 + "\n") * 128
        self.assertLess(len(text), 1048576)
        self.assertGreater(len(text.encode("utf-8")), 1048576)
        self.reject(text, "UTF-8 budget")

    def test_budget_comments_before_magic_are_counted(self):
        self.reject("\n" * 16384 + source(), "line budget")

    def test_budget_line_visits_increment_on_test_injected_rewind(self):
        # A deliberately injected rewind tests the diagnostic counter itself.
        # The production compiler has no such path and consumes the iterator once.
        stats = _Emitter().stats
        reader = _Source("# first\n# second\n", stats)
        self.assertEqual(list(reader), [])
        reader.stream.seek(0)
        self.assertEqual(list(reader), [])
        self.assertEqual(stats["source_line_visits"], {"1": 2, "2": 2})
        self.assertEqual(stats["source_stream_iterations"], 2)


def _fixture_test(stem):
    def test(self):
        path = BASE / "examples" / (stem + ".vow")
        text = path.read_text(encoding="utf-8")
        first, second = compile_source(text), compile_source(text)
        self.assertEqual(first.elf, second.elf)
        self.assertEqual(first.manifest, second.manifest)
        self.check_contract(first)
        self.assertEqual(first.stats["source_lines"], len(text.splitlines()))
        self.assertEqual(first.elf, (BASE / "examples" / "generated" / (stem + ".elf")).read_bytes())
        self.assertEqual(first.manifest, json.loads(
            (BASE / "examples" / "generated" / (stem + ".manifest.json")).read_text()))
    return test


for _n in (1, 2, 4, 8):
    for _k in (16, 64, 256):
        _stem = f"n{_n}_k{_k}"
        setattr(EmitterTests, "test_fixture_" + _stem, _fixture_test(_stem))


def _missing_test(index):
    def test(self):
        operations = list(BODY)
        del operations[index]
        self.reject(source(body=operations), "operation order")
    return test


def _duplicate_test(index):
    def test(self):
        operations = list(BODY)
        operations.insert(index, operations[index])
        self.reject(source(body=operations),
                    "expected end" if index == len(BODY) - 1 else "operation order")
    return test


def _reordered_test(index):
    def test(self):
        operations = list(BODY)
        operations[index], operations[index + 1] = operations[index + 1], operations[index]
        self.reject(source(body=operations), "operation order")
    return test


for _index, _operation in enumerate(BODY):
    _name = _operation.split()[0]
    setattr(EmitterTests, "test_missing_" + _name, _missing_test(_index))
    setattr(EmitterTests, "test_duplicate_" + _name, _duplicate_test(_index))
    if _index + 1 < len(BODY):
        _next_name = BODY[_index + 1].split()[0]
        setattr(EmitterTests, "test_reordered_" + _name + "_and_" + _next_name,
                _reordered_test(_index))


_HEADER_CASES = {
    "N_zero": source(n=0),
    "N_too_large": source(n=9),
    "N_negative": source(n=-1),
    "N_not_integer": source(n="runtime_n"),
    "K_zero": source(k=0),
    "K_too_small": source(k=8),
    "K_misaligned": source(k=17),
    "K_too_large": source(k=272),
    "K_negative": source(k=-16),
    "K_not_integer": source(k="runtime_k"),
    "credit_zero": source().replace("cleanup_credit 16", "cleanup_credit 0"),
    "credit_wrong": source().replace("cleanup_credit 16", "cleanup_credit 32"),
    "B_too_small": source(b=112),
    "B_misaligned": source(b=129),
    "B_too_large": source(b=1048592),
    "B_negative": source(b=-16),
    "B_not_integer": source(b="runtime_ceiling"),
    "wrong_entry_name": source().replace("declare main slots", "declare other slots"),
    "wrong_header_keyword": source().replace("slots 4 bytes", "slots 4 words"),
    "missing_header_field": source().replace(" cleanup_credit 16", ""),
    "extra_header_bank": source().replace("declare main slots", "declare main bank8 slots"),
    "wrong_function_name": source().replace("fn main", "fn release"),
}


_SYNTAX_CASES = {
    "empty_source": "",
    "wrong_magic": source().replace("veyra-owner-spike", "veyra-spike"),
    "wrong_version": source().replace("veyra-owner-spike 1", "veyra-owner-spike 2"),
    "missing_magic": source().partition("\n")[2],
    "missing_declaration": source().replace("declare main slots 4 bytes 64 cleanup_credit 16 ceiling 128\n", ""),
    "missing_fn": source().replace("fn main\n", ""),
    "missing_end": source().removesuffix("end\n"),
    "extra_after_end": source() + "take\n",
    "extra_helper_body": source() + "fn release\nreturn\nend\n",
    "unknown_owner_operation": source().replace("\nview\n", "\nclone_owner\n"),
    "extra_take_operand": source().replace("\ntake\n", "\ntake slot0\n"),
    "two_ops_same_line": source().replace("\ntake\nview\n", "\ntake view\n"),
    "missing_overwrite_literal": source().replace("overwrite_offset 65535", "overwrite_offset"),
    "extra_overwrite_literal": source().replace("overwrite_offset 65535", "overwrite_offset 1 2"),
    "negative_overwrite_literal": source(overwrite=-1),
    "overflow_overwrite_literal": source(overwrite=65536),
    "dynamic_overwrite_literal": source(overwrite="dynamic_offset"),
    "read_after_end_view": source().replace("\nend_view\nput\n", "\nend_view\nread\nput\n"),
    "reload_after_end_view": source().replace("\nend_view\nput\n", "\nend_view\nreload_ptr\nput\n"),
    "release_before_put": source().replace("\nput\n", "\nrelease\n"),
    "return_without_cleanup": source().replace("\ncleanup\nreturn\n", "\nreturn\n"),
    "new_owner_after_cleanup": source().replace("\ncleanup\nreturn\n", "\ncleanup\ntake\nreturn\n"),
}


def _rejection_test(text):
    def test(self):
        self.reject(text)
    return test


for _category, _cases in (("header", _HEADER_CASES), ("syntax", _SYNTAX_CASES)):
    for _name, _text in _cases.items():
        setattr(EmitterTests, "test_" + _category + "_" + _name, _rejection_test(_text))


class _RecordedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cases = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.cases.append({"test": test.id(), "result": "pass"})

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.cases.append({"test": test.id(), "result": "failure", "detail": self._exc_info_to_string(err, test)})

    def addError(self, test, err):
        super().addError(test, err)
        self.cases.append({"test": test.id(), "result": "error", "detail": self._exc_info_to_string(err, test)})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    output = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(EmitterTests)
    result = unittest.TextTestRunner(stream=output, verbosity=2, resultclass=_RecordedResult).run(suite)
    raw = output.getvalue()
    sys.stdout.write(raw)
    report = {
        "scope": "Closed native-owner emitter/source tests; no independent native validation",
        "tests_run": result.testsRun,
        "passed": sum(case["result"] == "pass" for case in result.cases),
        "failures": len(result.failures), "errors": len(result.errors),
        "categories": {category: sum(".test_" + category + "_" in c["test"] for c in result.cases)
                       for category in ("contract", "fixture", "missing", "duplicate", "reordered", "header", "syntax", "budget")},
        "cases": result.cases, "status": "passed" if result.wasSuccessful() else "failed",
    }
    for path, content in ((args.log, raw), (args.json, json.dumps(report, indent=2) + "\n")):
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
