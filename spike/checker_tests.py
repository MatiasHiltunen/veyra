"""Independent decoder fixtures and final-byte checker regression tests.

No emitter import is permitted here. Literal words below were hand-derived from
Arm's published field diagrams, not emitted and decoded as a round trip. See
CHECKER.md for primary documents, coverage boundaries and remaining limitations.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import struct
import unittest

from checker import Rejected, decode_word, decode_bytes, verify_image, run_image


# (literal u32, PC, independently specified decoded attributes)
ISA_FIXTURES = [
    (0xD282468F, 0x1000, {"op": "movz", "rd": 15, "imm": 0x1234, "shift": 0}),
    (0xF2A0002F, 0x1004, {"op": "movk", "rd": 15, "imm": 1, "shift": 16}),
    (0xF2FFFFFF, 0x1004, {"op": "movk", "rd": 31, "imm": 65535, "shift": 48}),
    (0x910003F0, 0x1008, {"op": "add_imm", "rd": 16, "rn": 31, "imm": 0, "flags": False}),
    (0xEB1C0210, 0x100C, {"op": "sub_reg", "rd": 16, "rn": 16, "rm": 28, "flags": True, "shift": 0}),
    (0x54000043, 0x1010, {"op": "b_cond", "cond": 3, "target": 0x1018}),
    (0x54FFFFC2, 0x1010, {"op": "b_cond", "cond": 2, "target": 0x1008}),
    (0x54800000, 0x100000, {"op": "b_cond", "cond": 0, "target": 0}),
    (0xEB0F021F, 0x1014, {"op": "sub_reg", "rd": 31, "rn": 16, "rm": 15, "flags": True}),
    (0xD10041EF, 0x1024, {"op": "sub_imm", "rd": 15, "rn": 15, "imm": 16, "flags": False}),
    (0xA9BF7BFD, 0x1028, {"op": "stp", "rd": 29, "rt2": 30, "rn": 31, "imm": -16, "mode": "pre"}),
    (0x910003FD, 0x102C, {"op": "add_imm", "rd": 29, "rn": 31, "imm": 0}),
    (0xCB0F03B0, 0x1030, {"op": "sub_reg", "rd": 16, "rn": 29, "rm": 15, "flags": False}),
    (0x9100021F, 0x1034, {"op": "add_imm", "rd": 31, "rn": 16, "imm": 0}),
    (0xF81F83B3, 0x1038, {"op": "stur", "rd": 19, "rn": 29, "imm": -8}),
    (0xF85F83B3, 0x1038, {"op": "ldur", "rd": 19, "rn": 29, "imm": -8}),
    (0xF81003B3, 0x1038, {"op": "stur", "rd": 19, "rn": 29, "imm": -256}),
    (0xF80FF3B3, 0x1038, {"op": "stur", "rd": 19, "rn": 29, "imm": 255}),
    (0xAB150293, 0x1040, {"op": "add_reg", "rd": 19, "rn": 20, "rm": 21, "flags": True}),
    (0xAA1303E0, 0x1044, {"op": "mov_reg", "rd": 0, "rm": 19}),
    (0x94000001, 0x1048, {"op": "bl", "target": 0x104C}),
    (0x17FFFFFF, 0x1048, {"op": "b", "target": 0x1044}),
    (0x9000000F, 0x1048, {"op": "adrp", "rd": 15, "target": 0x1000}),
    (0xF0FFFFEF, 0x1048, {"op": "adrp", "rd": 15, "target": 0}),
    (0x9102C1EF, 0x104C, {"op": "add_imm", "rd": 15, "rn": 15, "imm": 176, "flags": False}),
    (0xB98001F0, 0x1050, {"op": "ldrsw", "rd": 16, "rn": 15, "imm": 0, "width": 32}),
    (0x8B1001F1, 0x1054, {"op": "add_reg", "rd": 17, "rn": 15, "rm": 16, "flags": False}),
    (0xD63F0220, 0x1058, {"op": "blr", "rn": 17}),
    (0xA8C17BFD, 0x105C, {"op": "ldp", "rd": 29, "rt2": 30, "rn": 31, "imm": 16, "mode": "post"}),
    (0xD65F03C0, 0x1060, {"op": "ret", "rn": 30}),
    (0xD4200A20, 0x1064, {"op": "brk", "imm": 0x51}),
]


def fixture(name: str) -> tuple[bytes, dict]:
    folder = Path(__file__).parent / "examples" / "generated"
    return (folder / (name + ".elf")).read_bytes(), json.loads((folder / (name + ".manifest.json")).read_text())


def word_change(elf: bytes, pc: int, word: int) -> bytes:
    data = bytearray(elf)
    struct.pack_into("<I", data, pc, word)
    return bytes(data)


class DecoderFixtures(unittest.TestCase):
    def test_primary_arm_literal_field_fixtures(self):
        for word, pc, expected in ISA_FIXTURES:
            with self.subTest(word=f"{word:08x}"):
                ins = decode_word(word, pc)
                for key, value in expected.items():
                    self.assertEqual(getattr(ins, key), value, key)

    def test_unknown_privileged_and_unadmitted_forms_reject(self):
        for word in (0xD4000001, 0xD69F03E0, 0x5280000F, 0x110003F0,
                     0xF8000400, 0xFFFFFFFF, 0x00000000, 0xCB5C0210):
            with self.subTest(word=f"{word:08x}"), self.assertRaises(Rejected):
                decode_word(word)


class FinalImageTests(unittest.TestCase):
    def reject(self, elf: bytes, manifest: dict):
        result = verify_image(elf, manifest)
        self.assertFalse(result["accepted"], result)
        self.assertTrue(result["reasons"])

    def test_six_complete_native_images(self):
        for name, result in (("checked_add", 42), ("direct_call", 42),
                             ("large_frame_bank8", 24), ("literal", 0x123456789ABCDEF0),
                             ("locals_bank4", 54), ("rel32_call", 42)):
            with self.subTest(name=name):
                elf, manifest = fixture(name)
                self.assertTrue(verify_image(elf, manifest)["accepted"])
                run = run_image(elf, manifest, (12, 30))
                self.assertEqual((run["status"], run.get("result")), ("ok", result), run)

    def test_overflow_is_a_separate_actual_return_path(self):
        for name in ("checked_add", "direct_call", "rel32_call"):
            elf, manifest = fixture(name)
            run = run_image(elf, manifest, ((1 << 64) - 1, 1))
            self.assertEqual((run["status"], run["result"], run["failure_code"]), ("overflow", 0, 1))

    def test_failed_entry_writes_no_frame(self):
        for name in ("checked_add", "locals_bank4", "large_frame_bank8", "rel32_call"):
            elf, manifest = fixture(name)
            extent = manifest["functions"][0]["E"] - 16
            run = run_image(elf, manifest, (12, 30), extent)
            self.assertEqual((run["status"], run["stack_writes"]), ("stack_abort", 0), run)

    def test_cleanup_credit_is_checked_but_not_allocated(self):
        elf, manifest = fixture("locals_bank4")
        f = manifest["functions"][0]
        self.assertGreater(f["E"], f["F"])
        self.assertEqual(run_image(elf, manifest, (12, 30), f["F"])["status"], "stack_abort")
        self.assertEqual(run_image(elf, manifest, (12, 30), f["E"])["status"], "ok")

    def test_common_page_bias_preserves_rel32(self):
        elf, manifest = fixture("rel32_call")
        for bias in (0, 0x10000, 0x100000000, (1 << 47) - 0x4000000):
            run = run_image(elf, manifest, (12, 30), load_bias=bias)
            self.assertEqual((run["status"], run.get("result")), ("ok", 42), run)

    def test_checked_add_cannot_silently_drop_flags_or_guard(self):
        elf, manifest = fixture("checked_add")
        add = next(i for i in decode_bytes(elf[4096:], 4096) if i.op == "add_reg" and i.flags)
        self.reject(word_change(elf, add.pc, add.word & ~(1 << 29)), manifest)
        guard = decode_word(struct.unpack_from("<I", elf, add.pc + 4)[0], add.pc + 4)
        self.reject(word_change(elf, guard.pc, guard.word ^ 1), manifest)

    def test_untrusted_certificate_cannot_expand_frame_or_weaken_native_guard(self):
        elf, manifest = fixture("locals_bank4")
        wrong = copy.deepcopy(manifest)
        wrong["functions"][0]["F"] = wrong["functions"][0]["E"]
        self.reject(elf, wrong)
        # Replace real headroom E with F and update the accompanying untrusted
        # patch record: the separate declared credit equation still rejects it.
        data = bytearray(elf)
        F = manifest["functions"][0]["F"]
        w = struct.unpack_from("<I", data, 4096)[0]
        struct.pack_into("<I", data, 4096, (w & ~0x001FFFE0) | (F << 5))
        wrong = copy.deepcopy(manifest)
        wrong["functions"][0]["E"] = F
        next(x for x in wrong["fixups"] if x["site_rva"] == 4096)["value"] = F
        self.reject(bytes(data), wrong)

    def test_rel32_instruction_interior_rejects_even_with_updated_metadata(self):
        elf, manifest = fixture("rel32_call")
        cell = manifest["tables"][0]["cells"][0]
        delta = struct.unpack_from("<i", elf, cell)[0]
        mutated = word_change(elf, cell, delta + 4)
        wrong = copy.deepcopy(manifest)
        fix = next(x for x in wrong["fixups"] if x["site_rva"] == cell)
        fix["value"] += 4
        fix["target_rva"] += 4
        self.reject(mutated, wrong)

    def test_same_cell_constructor_operand_substitution_rejects(self):
        elf, manifest = fixture("rel32_call")
        constructor = next(i for i in decode_bytes(elf[4096:], 4096)
                           if i.op == "add_reg" and i.rd == 17)
        # Wrong anchor X16 instead of the precise X15 cell address.
        self.reject(word_change(elf, constructor.pc, (constructor.word & ~(31 << 5)) | (16 << 5)), manifest)

    def test_native_local_read_requires_a_prior_store(self):
        elf, manifest = fixture("locals_bank4")
        body = manifest["functions"][0]["body_start"]
        store = next(i for i in decode_bytes(elf[body:], body) if i.op == "stur")
        # The L bit changes the first real local store into a same-address load.
        # Updating only debug operations could not establish initialization.
        self.reject(word_change(elf, store.pc, store.word | (1 << 22)), manifest)

    def test_elf_mapping_mutations_reject(self):
        elf, manifest = fixture("literal")
        for offset, fmt, value in ((16, "<H", 2), (18, "<H", 62), (24, "<Q", 4100),
                                   (120, "<I", 7), (124, "<I", 7), (136, "<Q", 0), (168, "<Q", 2048)):
            changed = bytearray(elf)
            struct.pack_into(fmt, changed, offset, value)
            self.reject(bytes(changed), manifest)

    def test_literal_change_can_remain_safe_but_change_result(self):
        elf, manifest = fixture("literal")
        pc = manifest["functions"][0]["body_start"]
        old = struct.unpack_from("<I", elf, pc)[0]
        changed = word_change(elf, pc, old ^ (1 << 5))
        self.assertTrue(verify_image(changed, manifest)["accepted"])
        before, after = run_image(elf, manifest), run_image(changed, manifest)
        self.assertEqual(after["status"], "ok")
        self.assertNotEqual(before["result"], after["result"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
