"""Independent R5 source/image/admission tests and actual pinned-QEMU boots.

Cases and instruction positions were transcribed from boot/CONTRACT.md before
reading the new emitter/checker. QEMU results are compared with the separate
source evaluator; acceptance or a printed marker alone is never the oracle.
--without-qemu explicitly records omitted boot evidence.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(REPO))

from boot import admission, checker, emitter, oracle, run_qemu

U64 = (1 << 64) - 1
ENTRY, VECTORS, RO = 0x40200000, 0x40200800, 0x40201000
FLOOR, STACK_TOP = 0x40300200, 0x40304000
TEXT_OFFSET, RO_OFFSET, ELF_SIZE = 4096, 8192, 8448
NOP, HLT, BRK52 = 0xD503201F, 0xD45E0000, 0xD4200A40
QEMU = None
QEMU_OUTPUT = ROOT / "results" / "qemu"
RUN_QEMU = True

LABEL_INDICES = {
    "entry": 0, "probe": 16, "call_main": 31, "after_call": 32,
    "report_ok": 40, "report_overflow": 49, "report_stack": 58,
    "report_platform": 67, "report_exception": 76, "park": 85,
    "main": 87, "checked_add": 98, "main_overflow": 102,
    "main_epilogue": 104, "code_end": 107, "vectors": 512,
    "text_end": 1024,
}


def source(left=40, right=2, scratch=64, B=2048, stack_extent=15872, probe="none"):
    return ("veyra-boot-spike 1\nplatform a53-qemu-9.2-pre-mmu\n"
            f"inputs {left} {right}\nstack_extent {stack_extent}\nprobe {probe}\n"
            f"declare main bank0 ceiling {B}\nfn main\nlocal scratch {scratch}\n"
            "checked_add\nreturn\nend\n")


def fixture(**kwargs):
    values = dict(left=40, right=2, scratch=64, B=2048, stack_extent=15872, probe="none")
    values.update(kwargs)
    text = source(**values)
    expected = admission.ExpectedBoot(**values)
    artifact = emitter.compile_source(text)
    return text, artifact, expected


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pc(index):
    return ENTRY + index * 4


def file_at(index):
    return TEXT_OFFSET + index * 4


def word(data, index):
    return struct.unpack_from("<I", data, file_at(index))[0]


def replace_word(data, index, value):
    result = bytearray(data)
    struct.pack_into("<I", result, file_at(index), value)
    return bytes(result)


def replace_u64(data, at, value):
    result = bytearray(data)
    struct.pack_into("<Q", result, at, value)
    return bytes(result)


def replace_u32(data, at, value):
    result = bytearray(data)
    struct.pack_into("<I", result, at, value)
    return bytes(result)


def mov16(data, index, value):
    return replace_word(data, index, (word(data, index) & ~(0xFFFF << 5)) | (value << 5))


def reg(data, index, name, value):
    shift = {"rd": 0, "rn": 5, "rm": 16, "rt2": 10}[name]
    return replace_word(data, index, (word(data, index) & ~(31 << shift)) | (value << shift))


def branch(index, target, link=False):
    return (0x94000000 if link else 0x14000000) | (((pc(target) - pc(index)) // 4) & 0x3FFFFFF)


def cond(data, index, *, target=None, condition=None):
    w = word(data, index)
    if target is not None:
        w = (w & ~(0x7FFFF << 5)) | ((((pc(target) - pc(index)) // 4) & 0x7FFFF) << 5)
    if condition is not None:
        w = (w & ~15) | condition
    return replace_word(data, index, w)


def change_fixup(manifest, index, target_label):
    m = copy.deepcopy(manifest)
    f = next(f for f in m["fixups"] if f["site_va"] == pc(index))
    f["target"] = target_label
    f["target_va"] = pc(LABEL_INDICES[target_label])
    f["value"] = f["target_va"] - f["site_va"]
    return m


def integer_paths(value, path=()):
    if type(value) is int:
        yield path, value
    elif type(value) is dict:
        for key, child in value.items():
            if key not in ("operations", "stats"):
                yield from integer_paths(child, path + (key,))
    elif type(value) is list:
        for index, child in enumerate(value):
            yield from integer_paths(child, path + (index,))


def replace_path(value, path, replacement):
    result = copy.deepcopy(value)
    at = result
    for key in path[:-1]:
        at = at[key]
    at[path[-1]] = replacement
    return result


def implementation_hashes():
    names = ("boot/CONTRACT.md", "boot/emitter.py", "boot/checker.py", "boot/admission.py",
             "boot/oracle.py", "boot/run_qemu.py", "boot/tests.py", "spike/checker.py")
    return {name: digest((REPO / name).read_bytes()) for name in names}


class BootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.artifact, cls.expected = fixture()
        cls.elf, cls.manifest = cls.artifact.elf, cls.artifact.manifest
        cls.hashes = implementation_hashes()
        cls.shapes, cls.mutations, cls.native_cases, cls.positive_controls = [], [], [], []
        cls.authority_counts = {"float_rejections": 0, "bool_rejections": 0,
                                "signed_integer_rejections": 0}

    def reject_image(self, name, data, manifest=None, category="closed_recipe"):
        verdict = checker.verify_image(data, self.manifest if manifest is None else manifest)
        record = {"name": name, "category": category, "elf_sha256": digest(data),
                  "accepted": verdict.get("accepted"), "reasons": verdict.get("reasons", [])}
        type(self).mutations.append(record)
        self.assertIs(verdict.get("accepted"), False, record)
        self.assertTrue(record["reasons"], record)

    def assert_artifact(self, artifact, expected):
        m = artifact.manifest
        self.assertEqual(len(artifact.elf), ELF_SIZE)
        self.assertEqual((m["entry"], m["text_address"], m["text_offset"], m["text_size"]),
                         (ENTRY, ENTRY, TEXT_OFFSET, 4096))
        self.assertEqual((m["ro_address"], m["ro_offset"], m["ro_size"]), (RO, RO_OFFSET, 256))
        self.assertEqual((m["stack_floor"], m["stack_top"], m["vector_base"], m["vector_size"]),
                         (FLOOR, STACK_TOP, VECTORS, 2048))
        self.assertEqual(m["F"], 16 + expected.scratch)
        self.assertEqual(m["B"], expected.B)
        self.assertEqual(m["labels"], {name: pc(i) for name, i in LABEL_INDICES.items()})
        self.assertEqual(m["functions"], [{"name": "main", "start": pc(87), "end": pc(107),
                         "F": 16 + expected.scratch, "B": expected.B,
                         "bank": "bank0", "entry_kind": "guarded"}])
        self.assertEqual(len(m["fixups"]), 33)
        self.assertEqual([x["site_va"] for x in m["fixups"]], sorted(x["site_va"] for x in m["fixups"]))
        self.assertEqual(len({x["site_va"] for x in m["fixups"]}), 33)
        self.assertTrue(all(set(x) == {"kind", "offset", "site_va", "target", "target_va",
                         "mask", "signed", "scale", "min", "max", "value"} for x in m["fixups"]))
        for i in range(16):
            index = 512 + 32 * i
            self.assertEqual(word(artifact.elf, index), branch(index, 76))
            self.assertTrue(all(word(artifact.elf, j) == NOP for j in range(index + 1, index + 32)))
        self.assertTrue(all(word(artifact.elf, i) == NOP for i in range(107, 512)))
        stats = artifact.stats
        self.assertEqual((stats["source_stream_iterations"], stats["source_body_entries"],
                          stats["source_operations_emitted"]), (1, 1, 3))
        self.assertEqual((stats["patch_writes"], stats["fixup_count"]), (33, 33))
        self.assertTrue(all(n == 1 for n in stats["source_line_visits"].values()))
        for key in ("source_seek_calls", "source_body_replays", "finalizer_source_reads",
                    "retained_body_ast_nodes", "retained_source_body_text_bytes",
                    "optimizer_passes", "external_subprocess_invocations"):
            self.assertEqual(stats["declared_architecture"][key], 0, key)
        verdict = admission.verify_for_interface(artifact.elf, m, expected)
        self.assertIs(verdict["accepted"], True, verdict)

    def test_all_scratch_shapes_and_both_arithmetic_outcomes(self):
        for scratch in range(0, 1025, 16):
            for left, right in ((40, 2), (U64, 1)):
                with self.subTest(scratch=scratch, left=left, right=right):
                    text, artifact, expected = fixture(scratch=scratch, left=left, right=right)
                    self.assert_artifact(artifact, expected)
                    type(self).shapes.append({"scratch": scratch, "left": left, "right": right,
                        "F": 16 + scratch, "source_sha256": digest(text.encode()),
                        "elf_sha256": digest(artifact.elf),
                        "manifest_sha256": digest(json.dumps(artifact.manifest, sort_keys=True).encode())})
        self.assertEqual(len(type(self).shapes), 130)

    def test_forward_only_source_no_production_subprocess(self):
        real_io = io.StringIO
        streams = []

        class ForwardOnly(real_io):
            def __init__(self, value):
                super().__init__(value)
                self.iterations = self.visits = 0
                streams.append(self)

            def __iter__(self):
                self.iterations += 1
                if self.iterations != 1:
                    raise AssertionError("source iterator replayed")
                return self

            def __next__(self):
                value = super().__next__()
                self.visits += 1
                return value

            def seek(self, *args):
                raise AssertionError("source seek")

            def read(self, *args):
                raise AssertionError("source bulk reread")

            def getvalue(self):
                raise AssertionError("source retained for replay")

        with mock.patch.object(io, "StringIO", ForwardOnly), \
             mock.patch.object(subprocess, "run", side_effect=AssertionError("production subprocess")), \
             mock.patch.object(subprocess, "Popen", side_effect=AssertionError("production subprocess")):
            artifact = emitter.compile_source(self.text)
        self.assertEqual(len(streams), 1)
        self.assertEqual((streams[0].iterations, streams[0].visits), (1, self.text.count("\n")))
        self.assertEqual(artifact.elf, self.elf)

    def test_comments_hex_and_exact_source_budgets(self):
        commented = "\n# preamble\n" + "\n".join(x + " # note" for x in self.text.splitlines()) + "\n# tail\n"
        self.assertEqual(emitter.compile_source(commented).elf, self.elf)
        hexadecimal = self.text.replace("inputs 40 2", "inputs 0x28 0x2").replace("scratch 64", "scratch 0x40")
        self.assertEqual(emitter.compile_source(hexadecimal).elf, self.elf)
        exact_lines = self.text + "\n" * (16384 - self.text.count("\n"))
        self.assertEqual(emitter.compile_source(exact_lines).elf, self.elf)
        exact_line = self.text + "#" + "x" * 16382 + "\n"
        self.assertEqual(emitter.compile_source(exact_line).elf, self.elf)
        remain = 1048576 - len(self.text.encode())
        whole, tail = divmod(remain, 16384)
        exact_bytes = self.text + ("#" + "x" * 16382 + "\n") * whole
        exact_bytes += "#" + "x" * (tail - 1) if tail else ""
        self.assertEqual(len(exact_bytes.encode()), 1048576)
        self.assertEqual(emitter.compile_source(exact_bytes).elf, self.elf)
        oversized = (exact_lines + "\n", self.text + "#" + "x" * 16383 + "\n",
                     exact_bytes + "x", exact_bytes[:-1] + "é")
        for text in oversized:
            with self.subTest(bytes=len(text.encode())):
                with self.assertRaises((ValueError, TypeError)):
                    emitter.compile_source(text)

    def test_source_oracle_uses_the_same_LF_physical_lines(self):
        # CRLF terminates a physical line because it contains LF. Bare CR and
        # Unicode line separators cannot split independent source statements.
        crlf = self.text.replace("\n", "\r\n")
        artifact = emitter.compile_source(crlf)
        self.assertEqual(artifact.elf, self.elf)
        self.assertEqual(artifact.stats["source_lines"], self.text.count("\n"))
        self.assertEqual(artifact.stats["source_line_visits"], self.artifact.stats["source_line_visits"])
        self.assertEqual(oracle.parse_source(crlf), oracle.parse_source(self.text))
        self.assertEqual(oracle.evaluate(crlf), oracle.evaluate(self.text))
        for separator in ("\r", "\u2028"):
            for candidate in (self.text.replace("\n", separator),
                              self.text.replace("checked_add\nreturn", "checked_add" + separator + "return")):
                for parse in (emitter.compile_source, oracle.parse_source):
                    with self.subTest(separator=repr(separator), parser=parse.__name__):
                        with self.assertRaises((ValueError, TypeError)):
                            parse(candidate)
        exact_lines = crlf + "\r\n" * (16384 - crlf.count("\n"))
        self.assertEqual(emitter.compile_source(exact_lines).elf, self.elf)
        self.assertEqual(oracle.parse_source(exact_lines), oracle.parse_source(self.text))
        for parse in (emitter.compile_source, oracle.parse_source):
            with self.subTest(parser=parse.__name__, bound="physical_lines"):
                with self.assertRaises((ValueError, TypeError)):
                    parse(exact_lines + "\r\n")

    def test_invalid_source_order_bounds_and_operations(self):
        invalid = [self.text.replace(line + "\n", "") for line in
                   ("local scratch 64", "checked_add", "return", "end", "probe none")]
        invalid += [self.text.replace("checked_add\nreturn", "return\nchecked_add"),
                    self.text.replace("checked_add\n", "checked_add\nchecked_add\n"),
                    self.text + "fn main\n", self.text.replace("bank0", "bank4"),
                    self.text.replace("probe none", "probe resume"),
                    self.text.replace("pre-mmu", "normal-memory"),
                    self.text.replace("scratch 64", "scratch 63"),
                    self.text.replace("scratch 64", "scratch 1040"),
                    self.text.replace("ceiling 2048", "ceiling 64"),
                    self.text.replace("ceiling 2048", "ceiling 2049"),
                    self.text.replace("ceiling 2048", "ceiling 1048592"),
                    self.text.replace("stack_extent 15872", "stack_extent 15888"),
                    self.text.replace("stack_extent 15872", "stack_extent 1"),
                    self.text.replace("inputs 40 2", "inputs -1 2"),
                    self.text.replace("inputs 40 2", f"inputs {U64 + 1} 2"),
                    self.text.replace("inputs 40 2", "inputs true 2"),
                    self.text.replace("inputs 40 2", "inputs 40.0 2")]
        for text in invalid:
            with self.subTest(text=text):
                with self.assertRaises((ValueError, TypeError)):
                    emitter.compile_source(text)

    def test_strict_manifest_authority_types_and_closed_schema(self):
        paths = list(integer_paths(self.manifest))
        self.assertGreater(len(paths), 200)
        for path, value in paths:
            with self.subTest(path=path, kind="float"):
                self.assertIs(checker.verify_image(self.elf, replace_path(self.manifest, path, float(value)))["accepted"], False)
                type(self).authority_counts["float_rejections"] += 1
            if value in (0, 1):
                with self.subTest(path=path, kind="bool"):
                    self.assertIs(checker.verify_image(self.elf, replace_path(self.manifest, path, bool(value)))["accepted"], False)
                    type(self).authority_counts["bool_rejections"] += 1
        for i, fixup in enumerate(self.manifest["fixups"]):
            m = copy.deepcopy(self.manifest)
            m["fixups"][i]["signed"] = int(fixup["signed"])
            self.assertIs(checker.verify_image(self.elf, m)["accepted"], False)
            type(self).authority_counts["signed_integer_rejections"] += 1
        for key in ("format", "platform", "probe"):
            m = copy.deepcopy(self.manifest)
            m[key] = 0
            self.assertFalse(checker.verify_image(self.elf, m)["accepted"])
        for key in ("entry", "functions", "labels", "fixups"):
            m = copy.deepcopy(self.manifest)
            del m[key]
            self.assertFalse(checker.verify_image(self.elf, m)["accepted"])
        m = copy.deepcopy(self.manifest)
        m["approved"] = True
        self.assertFalse(checker.verify_image(self.elf, m)["accepted"])

    def test_independent_expected_interface(self):
        for changes in (dict(left=41), dict(right=3), dict(scratch=80), dict(B=4096),
                        dict(stack_extent=80), dict(probe="sync_before_stack")):
            with self.subTest(changes=changes):
                _, artifact, expected = fixture(**changes)
                self.assertTrue(checker.verify_image(artifact.elf, artifact.manifest)["accepted"])
                self.assertTrue(admission.verify_for_interface(artifact.elf, artifact.manifest, expected)["accepted"])
                result = admission.verify_for_interface(artifact.elf, artifact.manifest, self.expected)
                self.assertIs(result["accepted"], False)
                self.assertIs(result["image_accepted"], True)
        defaults = dict(left=40, right=2, scratch=64, B=2048, stack_extent=15872, probe="none")
        for field in ("left", "right", "scratch", "B", "stack_extent"):
            for value in (True, 1.0, -1, "16"):
                values = dict(defaults, **{field: value})
                with self.subTest(field=field, value=value):
                    with self.assertRaises((ValueError, TypeError)):
                        admission.ExpectedBoot(**values)
        with self.assertRaises((ValueError, TypeError)):
            admission.ExpectedBoot(**dict(defaults, probe="other"))
        broken = copy.deepcopy(self.expected)
        object.__setattr__(broken, "left", True)
        with self.assertRaises((ValueError, TypeError)):
            admission.verify_for_interface(self.elf, self.manifest, broken)

    def test_entry_system_and_context_mutations(self):
        variants = [
            ("DAIF_mask_omitted", replace_word(self.elf, 0, NOP)),
            ("CurrentEL_loaded_into_wrong_register", reg(self.elf, 1, "rd", 10)),
            ("EL_check_accepts_wrong_mode", replace_word(self.elf, 2, (word(self.elf, 2) & ~(0xFFF << 10)) | (8 << 10))),
            ("EL_branch_reversed", cond(self.elf, 3, condition=0)),
            ("SPSel_omitted", replace_word(self.elf, 4, NOP)),
            ("SCTLR_observed_wrong_register", reg(self.elf, 5, "rd", 11)),
            ("MMU_on_in_expected_control", mov16(self.elf, 6, 0x839)),
            ("control_compare_wrong_operand", reg(self.elf, 8, "rm", 9)),
            ("vector_base_misaligned", mov16(self.elf, 10, 0x801)),
            ("VBAR_wrong_source", reg(self.elf, 12, "rd", 10)),
            ("VBAR_sync_missing", replace_word(self.elf, 13, NOP)),
            ("FP_disable_omitted", replace_word(self.elf, 14, NOP)),
            ("FP_sync_missing", replace_word(self.elf, 15, NOP)),
            ("undeclared_sync_probe", replace_word(self.elf, 16, BRK52)),
            ("SP_address_misaligned", mov16(self.elf, 17, 0x4001)),
            ("SP_wrong_register", reg(self.elf, 19, "rn", 28)),
            ("effective_floor_loses_reserve", mov16(self.elf, 20, 0)),
            ("floor_installed_in_wrong_register", reg(self.elf, 20, "rd", 27)),
            ("FP_nonzero_entry", mov16(self.elf, 22, 1)),
            ("left_argument_wrong_register", reg(self.elf, 23, "rd", 2)),
            ("right_argument_overwrites_left", reg(self.elf, 27, "rd", 0)),
            ("call_skips_main_guard", replace_word(self.elf, 31, branch(31, 98, True))),
            ("saved_result_wrong_register", reg(self.elf, 32, "rm", 1)),
            ("postcall_floor_observation_wrong", reg(self.elf, 35, "rm", 27)),
        ]
        for name, data in variants:
            with self.subTest(mutation=name):
                self.reject_image(name, data, category="entry_context")
        m = change_fixup(self.manifest, 31, "report_ok")
        self.reject_image("coordinated_BL_skips_function_to_OK", replace_word(self.elf, 31, branch(31, 40, True)), m)

    def test_scalar_frame_and_outcome_mutations(self):
        variants = [
            ("frame_constant_understates_F", mov16(self.elf, 87, 16)),
            ("frame_high_half_corrupt", mov16(self.elf, 88, 1)),
            ("guard_uses_wrong_floor", reg(self.elf, 89, "rm", 27)),
            ("guard_borrow_reversed", cond(self.elf, 90, condition=2)),
            ("remaining_extent_wrong_floor", reg(self.elf, 91, "rm", 27)),
            ("extent_compares_wrong_F", reg(self.elf, 92, "rm", 17)),
            ("insufficient_guard_reversed", cond(self.elf, 93, condition=2)),
            ("saved_LR_is_wrong_register", reg(self.elf, 94, "rt2", 28)),
            ("FP_set_from_wrong_register", reg(self.elf, 95, "rn", 28)),
            ("frame_allocation_wrong_amount", reg(self.elf, 97, "rm", 16)),
            ("addition_does_not_set_flags", replace_word(self.elf, 98, word(self.elf, 98) & ~(1 << 29))),
            ("addition_wrong_argument", reg(self.elf, 98, "rm", 2)),
            ("overflow_condition_reversed", cond(self.elf, 99, condition=3)),
            ("success_status_nonzero", mov16(self.elf, 100, 1)),
            ("overflow_result_nonzero", mov16(self.elf, 102, 1)),
            ("overflow_status_zero", mov16(self.elf, 103, 0)),
            ("epilogue_restores_SP_from_floor", reg(self.elf, 104, "rn", 28)),
            ("epilogue_loads_LR_into_wrong_register", reg(self.elf, 105, "rt2", 27)),
            ("return_uses_FP", reg(self.elf, 106, "rn", 29)),
        ]
        for name, data in variants:
            with self.subTest(mutation=name):
                self.reject_image(name, data, category="scalar_frame")
        self.reject_image("coordinated_overflow_reports_OK", cond(self.elf, 38, target=40),
                          change_fixup(self.manifest, 38, "report_ok"))
        self.reject_image("coordinated_success_skips_epilogue", replace_word(self.elf, 101, branch(101, 40)),
                          change_fixup(self.manifest, 101, "report_ok"))

    def test_all_vectors_and_semihost_data_mutations(self):
        for slot in range(16):
            i = 512 + 32 * slot
            with self.subTest(vector_slot=slot):
                self.reject_image(f"vector_{slot}_parks_without_failure", replace_word(self.elf, i, branch(i, 85)),
                                  change_fixup(self.manifest, i, "park"), category="vector")
        variants = [
            ("WRITE0_changed_to_file_write", mov16(self.elf, 40, 5)),
            ("message_anchor_shifted", mov16(self.elf, 41, 0x1001)),
            ("wrong_semihost_trap", replace_word(self.elf, 43, 0xD4400000)),
            ("exit_changed_to_system_call", mov16(self.elf, 44, 0x12)),
            ("exit_pointer_shifted", mov16(self.elf, 45, 0x10A8)),
            ("report_calls_ordinary_function", replace_word(self.elf, 48, branch(48, 87, True))),
            ("park_wait_removed", replace_word(self.elf, 85, NOP)),
            ("instruction_padding_is_executable_trap", replace_word(self.elf, 107, BRK52)),
            ("last_vector_padding_is_trap", replace_word(self.elf, 1023, BRK52)),
        ]
        for name, data in variants:
            self.reject_image(name, data, category="terminal")
        data = bytearray(self.elf)
        data[RO_OFFSET] ^= 1
        self.reject_image("false_success_message", bytes(data), category="static_data")
        self.reject_image("wrong_semihost_exit_reason", replace_u64(self.elf, RO_OFFSET + 160, 0x20025), category="static_data")
        self.reject_image("exception_exits_successfully", replace_u64(self.elf, RO_OFFSET + 160 + 4 * 16 + 8, 0), category="static_data")
        data = bytearray(self.elf)
        data[-1] = 1
        self.reject_image("unexplained_RO_tail", bytes(data), category="static_data")

    def test_elf_loading_and_manifest_binding_mutations(self):
        variants = [
            ("entry_is_interior_instruction", replace_u64(self.elf, 24, ENTRY + 4)),
            ("text_phys_virtual_disagree", replace_u64(self.elf, 88, ENTRY + 4096)),
            ("RX_has_zero_fill_tail", replace_u64(self.elf, 104, 8192)),
            ("RO_has_zero_fill_tail", replace_u64(self.elf, 160, 512)),
            ("RWX_text_segment", replace_u32(self.elf, 68, 7)),
            ("writable_RO_segment", replace_u32(self.elf, 124, 6)),
            ("RO_overlaps_text", replace_u64(replace_u64(self.elf, 136, ENTRY), 144, ENTRY)),
            ("physical_text_in_DTB_reserve", replace_u64(replace_u64(self.elf, 80, 0x40000000), 88, 0x40000000)),
            ("text_file_span_shifted", replace_u64(self.elf, 72, 4100)),
            ("segment_alignment_invalid", replace_u64(self.elf, 112, 16)),
            ("trailing_bytes", self.elf + bytes(16)),
            ("truncated_RO", self.elf[:-1]),
            ("section_table_present", replace_u64(self.elf, 40, 176)),
        ]
        for name, data in variants:
            self.reject_image(name, data, category="container")
        data = bytearray(self.elf)
        data[176] = 1
        self.reject_image("unexplained_file_padding", bytes(data), category="container")
        for label in ("main", "checked_add", "report_ok", "vectors"):
            m = copy.deepcopy(self.manifest)
            m["labels"][label] += 4
            self.reject_image("manifest_label_shift_" + label, self.elf, m, "metadata")
        m = copy.deepcopy(self.manifest)
        m["functions"][0]["entry_kind"] = "credited"
        self.reject_image("false_entry_kind", self.elf, m, "metadata")
        m = copy.deepcopy(self.manifest)
        m["fixups"][0]["mask"] ^= 1
        self.reject_image("fixup_authorizes_opcode_bit", self.elf, m, "metadata")
        m = copy.deepcopy(self.manifest)
        m["fixups"].append(copy.deepcopy(m["fixups"][0]))
        self.reject_image("duplicate_fixup", self.elf, m, "metadata")

    def test_diagnostics_cannot_replace_actual_byte_checking(self):
        m = copy.deepcopy(self.manifest)
        m["stats"] = {"accepted": True, "original_elf": self.elf.hex(),
                      "expected_interface": {"left": 40, "right": 2}, "original_hash": digest(self.elf)}
        m["operations"] = ["not authoritative", {"result": 42}]
        self.assertIs(checker.verify_image(self.elf, m)["accepted"], True)
        type(self).positive_controls.append({"name": "ignored_diagnostics", "accepted": True})
        self.reject_image("corrupt_add_despite_original_hash_and_verdict",
                          reg(self.elf, 98, "rm", 2), m, "trust_boundary")

    def test_capstone_independent_system_and_vector_decoding(self):
        try:
            import capstone
        except ImportError:
            self.skipTest("Capstone unavailable; independent external disassembly omitted")
        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        ins = list(decoder.disasm(self.elf[TEXT_OFFSET:RO_OFFSET], ENTRY))
        self.assertEqual(len(ins), 1024)
        self.assertEqual([i.address for i in ins], [pc(i) for i in range(1024)])
        expected = {0: ("msr", "daifset, #0xf"), 1: ("mrs", "x9, currentel"),
                    4: ("msr", "spsel, #1"), 5: ("mrs", "x9, sctlr_el1"),
                    12: ("msr", "vbar_el1, x9"), 13: ("isb", ""),
                    14: ("msr", "cpacr_el1, xzr"), 15: ("isb", ""),
                    16: ("nop", ""), 85: ("wfi", ""), 98: ("adds", "x0, x0, x1")}
        for i, pair in expected.items():
            self.assertEqual((ins[i].mnemonic, ins[i].op_str), pair, i)
        for start in (40, 49, 58, 67, 76):
            for i in (start + 3, start + 7):
                self.assertEqual((ins[i].mnemonic, ins[i].op_str), ("hlt", "#0xf000"))
        for slot in range(16):
            i = 512 + 32 * slot
            self.assertEqual((ins[i].mnemonic, ins[i].op_str), ("b", f"#{pc(76):#x}"))
        type(self).positive_controls.append({"name": "capstone_system_vectors", "version": capstone.__version__, "instructions": len(ins)})

    def test_source_oracle_is_separate_and_failure_precedence_is_explicit(self):
        with mock.patch.object(emitter, "compile_source", side_effect=AssertionError("oracle called emitter")), \
             mock.patch.object(checker, "verify_image", side_effect=AssertionError("oracle called checker")):
            for args, status, result, code in (
                ({}, "ok", 42, 0),
                ({"left": U64, "right": 1}, "overflow", 0, 1),
                ({"left": U64, "right": 1, "stack_extent": 64}, "stack_abort", None, 2),
                ({"left": U64, "right": 1, "stack_extent": 0, "probe": "sync_before_stack"}, "exception", None, 4),
            ):
                got = oracle.evaluate(source(**args))
                self.assertEqual((got["status"], got["result"], got["exit_code"]), (status, result, code))

    def test_admission_precedes_every_subprocess(self):
        bad_image = reg(self.elf, 98, "rm", 2)
        changed = admission.ExpectedBoot(left=41, right=2, scratch=64, B=2048, stack_extent=15872, probe="none")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(subprocess, "run", side_effect=AssertionError("invalid request started subprocess")), \
                 mock.patch.object(subprocess, "Popen", side_effect=AssertionError("invalid request started subprocess")):
                for data, expected in ((bad_image, self.expected), (self.elf, changed), (self.elf, None)):
                    with self.subTest(expected=repr(expected)):
                        with self.assertRaises((ValueError, TypeError)):
                            run_qemu.execute(data, self.manifest, expected_interface=expected,
                                             qemu=QEMU or "/not/a/qemu", output_dir=Path(tmp) / "run")

    def native_case(self, name, **kwargs):
        text, artifact, expected = fixture(**kwargs)
        reference = oracle.evaluate(text)
        number = len(type(self).native_cases)
        destination = QEMU_OUTPUT / f"{number:03d}_{name}"
        got = run_qemu.execute(artifact.elf, artifact.manifest, expected_interface=expected,
                              qemu=QEMU, output_dir=destination)
        for field in ("status", "result", "exit_code"):
            self.assertEqual(got[field], reference[field], (name, field, got, reference))
        trace = got["trace"]
        self.assertIs(trace.get("path_verified"), True)
        self.assertIs(trace.get("context_verified"), True)
        self.assertEqual(trace["initial_sp"], reference["initial_sp"])
        self.assertEqual(trace["floor"], 0x40300200)
        self.assertEqual(trace["frame"], reference["F"])
        observed_counts = (trace["main_entries"], trace["main_returns"], trace["frame_store_executions"])
        if reference["status"] == "exception":
            self.assertEqual(observed_counts, (0, 0, 0))
            self.assertEqual(trace["vector_entries"], [0x40200A00])
            self.assertIsNone(trace["main_entry"])
            self.assertIsNone(trace["first_store"])
            self.assertIsNone(trace["after_call"])
        elif reference["status"] == "stack_abort":
            self.assertEqual(observed_counts, (1, 0, 0))
            self.assertEqual(trace["vector_entries"], [])
            self.assertIsNone(trace["first_store"])
            self.assertIsNone(trace["checked_add"])
            self.assertIsNone(trace["after_call"])
        else:
            self.assertEqual(observed_counts, (1, 1, 1))
            self.assertEqual(trace["vector_entries"], [])
            self.assertEqual(trace["main_entry"]["sp"], reference["initial_sp"])
            self.assertEqual(trace["first_store"]["sp"], reference["initial_sp"])
            self.assertEqual(trace["checked_add"]["sp"], reference["initial_sp"] - reference["F"])
            self.assertEqual(trace["after_call"]["sp"], reference["initial_sp"])
            self.assertEqual(trace["after_call"]["x29"], 0)
        self.assertTrue(got.get("command"), got)
        self.assertEqual(got["image_sha256"], digest(artifact.elf))
        type(self).native_cases.append({"name": name, "source_sha256": digest(text.encode()),
                                       "reference": reference, "execution": got})
        return got

    def test_qemu_arithmetic_and_u64_boundaries(self):
        if not RUN_QEMU:
            self.skipTest("actual QEMU boot explicitly disabled")
        values = ((0, 0), (1, 2), (40, 2), (U64, 0), (U64 - 1, 1), (U64, 1),
                  (U64, U64), (1 << 63, (1 << 63) - 1), (1 << 63, 1 << 63),
                  (0xFFFFFFFF, 1), (U64, 2), (0x123456789ABCDEF0, 0xFEDCBA9876543210))
        for i, (left, right) in enumerate(values):
            with self.subTest(left=left, right=right):
                self.native_case(f"arithmetic_{i}", left=left, right=right, scratch=0)

    def test_qemu_scratch_exact_credit_and_preframe_abort(self):
        if not RUN_QEMU:
            self.skipTest("actual QEMU boot explicitly disabled")
        for scratch in (0, 64, 1024):
            F = 16 + scratch
            for extent in sorted({0, F - 16, F, 15872}):
                with self.subTest(scratch=scratch, extent=extent):
                    self.native_case(f"stack_{scratch}_{extent}", scratch=scratch, stack_extent=extent)
        self.native_case("maximum_ceiling", scratch=1024, B=1048576, stack_extent=1040)
        self.native_case("large_scratch_overflow", scratch=1024, left=U64, right=1)
        self.native_case("exact_credit_overflow", scratch=64, stack_extent=80, left=U64, right=1)
        self.native_case("abort_precedes_overflow", scratch=64, stack_extent=64, left=U64, right=1)

    def test_qemu_pre_stack_synchronous_exception(self):
        if not RUN_QEMU:
            self.skipTest("actual QEMU boot explicitly disabled")
        for scratch, extent in ((0, 0), (64, 80), (1024, 15872)):
            with self.subTest(scratch=scratch, extent=extent):
                self.native_case(f"exception_{scratch}", scratch=scratch, stack_extent=extent,
                                 left=U64, right=1, probe="sync_before_stack")

    def test_z_source_hashes_unchanged(self):
        self.assertEqual(implementation_hashes(), type(self).hashes)


def main(argv=None):
    global QEMU, QEMU_OUTPUT, RUN_QEMU
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--without-qemu", action="store_true", help="explicitly omit actual boot evidence")
    parser.add_argument("--json", type=Path, default=ROOT / "results" / "summary.json")
    parser.add_argument("--log", type=Path, default=ROOT / "results" / "tests.log")
    args = parser.parse_args(argv)
    if not args.without_qemu and args.qemu is None:
        parser.error("--qemu is required for the full gate; --without-qemu explicitly records a skip")
    QEMU, RUN_QEMU = args.qemu, not args.without_qemu
    QEMU_OUTPUT = args.json.parent / (args.json.stem + "_qemu")
    if RUN_QEMU and QEMU_OUTPUT.exists() and any(QEMU_OUTPUT.iterdir()):
        parser.error("QEMU evidence directory must be new or empty: " + str(QEMU_OUTPUT))
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with args.log.open("w", encoding="utf-8") as log:
        result = unittest.TextTestRunner(stream=log, verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(BootTests))
    cls = BootTests
    failures = [{"test": str(test), "traceback": trace} for test, trace in result.failures + result.errors]
    skipped = [{"test": str(test), "reason": why} for test, why in result.skipped]
    outcomes = {}
    for case in getattr(cls, "native_cases", []):
        status = case["execution"]["status"]
        outcomes[status] = outcomes.get(status, 0) + 1
    full = result.wasSuccessful() and RUN_QEMU and not skipped
    report = {
        "status": "passed" if result.wasSuccessful() else "failed", "full_gate": full,
        "qemu_requested": RUN_QEMU, "unit_tests": result.testsRun,
        "failures": failures, "skipped": skipped,
        "scope": "one pinned-QEMU single-CPU cold pre-MMU scalar boot; fixed entry/terminal recipe",
        "implementation_sha256": implementation_hashes(),
        "compiled_shapes": getattr(cls, "shapes", []),
        "source_shapes": len(getattr(cls, "shapes", [])),
        "mutation_count": len(getattr(cls, "mutations", [])), "mutations": getattr(cls, "mutations", []),
        "authority_type_regressions": getattr(cls, "authority_counts", {}),
        "positive_controls": getattr(cls, "positive_controls", []),
        "qemu_execution_cases": len(getattr(cls, "native_cases", [])), "outcomes": outcomes,
        "qemu_cases": getattr(cls, "native_cases", []),
        "limitations": [
            "Fixed cold launch, one CPU, exact reserved physical ranges and no other device writers are premises.",
            "MMU and caches stay disabled; ELF flags are not hardware permission enforcement.",
            "SYS_WRITE0 and SYS_EXIT are explicitly trusted QEMU test primitives, not an OS service.",
            "Only naturally aligned scalar stack accesses are admitted; the existing owner family is excluded.",
            "Diagnostic exceptions terminate without stack save or recovery; no resumable IRQ or EL0 claim.",
            "This is finite execution/decoder evidence, not a soundness theorem, hardware cache test or performance result.",
        ],
    }
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "full_gate", "unit_tests", "source_shapes",
                     "mutation_count", "qemu_execution_cases", "outcomes")}, indent=2))
    if failures:
        print("Failure details: " + str(args.log))
    return 0 if result.wasSuccessful() and (full or not RUN_QEMU) else 1


if __name__ == "__main__":
    raise SystemExit(main())
