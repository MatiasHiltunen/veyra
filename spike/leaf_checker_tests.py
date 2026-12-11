"""Independent literal fixtures for the opt-in leaf16-v1 native entry.

No emitter import is used. The ELF prefix is an existing checked fixture; the
new instruction words, boundaries, and fixup records below are independently
constructed from the published entry contract. This is executable regression
evidence, not a proof of the shared A64 decoder or execution model.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import struct
import unittest

from .checker import run_image, verify_image

PAGE = 4096
U64 = (1 << 64) - 1
FIXTURES = Path(__file__).parent / "examples" / "generated"


def legacy(name):
    return ((FIXTURES / (name + ".elf")).read_bytes(),
            json.loads((FIXTURES / (name + ".manifest.json")).read_text()))


def replace_word(elf, pc, word):
    data = bytearray(elf)
    struct.pack_into("<I", data, pc, word)
    return bytes(data)


def text_extent(elf, size):
    data = bytearray(elf)
    struct.pack_into("<Q", data, 152, size)
    struct.pack_into("<Q", data, 160, size)
    return bytes(data)


def leaf_text(*, name="main", start=PAGE, credit=240, additions=1,
              force_zero_high=False):
    """Hand-built words; only declared immediate/branch fields vary."""
    E = 16 + credit
    words = [0xD280000F | ((E & 65535) << 5)]
    if E >= 65536 or force_zero_high:
        words.append(0xF2A0000F | ((E >> 16) << 5))
    chunks = len(words)
    branches = []

    def branch(label, condition=None):
        index = len(words)
        words.append(0x14000000 if condition is None else 0x54000000 | condition)
        branches.append((index, label, condition))

    words.extend([0x910003F0, 0xEB1C0210])  # SP copy; SUBS x16,x16,x28
    branch("stack_abort", 3)
    words.append(0xEB0F021F)                # SUBS xzr,x16,x15
    branch("stack_abort", 3)
    words.extend([0xA9BF7BFD, 0x910003FD])  # STP FP/LR; establish FP
    body = len(words)
    words.extend([0xAA0003E9, 0xAA0103EA])  # x9=arg0; x10=arg1
    for _ in range(additions):
        words.append(0xAB0A0129)            # ADDS x9,x9,x10
        branch("overflow", 2)
    words.extend([0xAA0903E0, 0xD2800001])  # result; success status
    branch("epilogue")
    labels = {"overflow": len(words)}
    words.extend([0xD2800000, 0xD2800021])  # overflow result/status
    branch("epilogue")
    labels["epilogue"] = len(words)
    words.extend([0x910003BF, 0xA8C17BFD, 0xD65F03C0])
    labels["stack_abort"] = len(words)
    words.append(0xD4200A20)
    fixups = []
    for index, label, condition in branches:
        pc, target = start + index * 4, start + labels[label] * 4
        value = target - pc
        if condition is None:
            words[index] |= (value // 4) & 0x3FFFFFF
            kind, mask, lower, upper = "branch26", 0x03FFFFFF, -(1 << 27), (1 << 27) - 4
        else:
            words[index] |= ((value // 4) & 0x7FFFF) << 5
            kind, mask, lower, upper = "branch_cond19", 0x00FFFFE0, -(1 << 20), (1 << 20) - 4
        fixups.append({"kind": kind, "section": "text", "offset": pc - PAGE,
                       "site_rva": pc, "target": name + ":" + label,
                       "target_rva": target, "mask": mask, "signed": True,
                       "scale": 4, "min": lower, "max": upper, "pair": None,
                       "value": value})
    f = {"name": name, "start": start, "end": start + len(words) * 4,
         "body_start": start + body * 4,
         **{label: start + index * 4 for label, index in labels.items()},
         "bank": "bank0", "entry_recipe": "leaf16-v1", "K": credit,
         "B": E, "F": 16, "E": E, "locals": [],
         "carries": {"a": 9, "b": 10}, "calls": [], "operations": []}
    return struct.pack("<" + "I" * len(words), *words), f, fixups, chunks


def compact(fixups):
    """Independent branch-only encoding of the existing compact fixup schema."""
    symbols = sorted({f["target"] for f in fixups})
    return {"format": "veyra-scalar-fixups-2", "symbols": symbols,
            "records": [[f["site_rva"], 4 if f["kind"] == "branch_cond19" else 5,
                         symbols.index(f["target"]), f["target_rva"], None, f["value"]]
                        for f in sorted(fixups, key=lambda x: x["site_rva"])]}


def fixture(*, version=2, **kwargs):
    text, f, fixups, chunks = leaf_text(**kwargs)
    prefix, _ = legacy("checked_add")
    elf = text_extent(prefix[:PAGE] + text, len(text))
    manifest = {"format": "veyra-scalar-spike-" + str(version), "entry": PAGE,
                "text_rva": PAGE, "text_size": len(text), "ro_size": 176,
                "functions": [f], "tables": [],
                "fixups": fixups if version == 1 else compact(fixups), "stats": {}}
    return elf, manifest, chunks


class LeafEntryCheckerTests(unittest.TestCase):
    def reject(self, elf, manifest):
        verdict = verify_image(elf, manifest)
        self.assertFalse(verdict["accepted"], verdict)
        self.assertTrue(verdict["reasons"])

    def test_literal_fixtures_cover_both_constant_forms_and_manifest_encodings(self):
        for credit in (0, 240, 65504, 65520, 65536, 1048576):
            for version in (1, 2):
                with self.subTest(credit=credit, version=version):
                    elf, m, chunks = fixture(credit=credit, version=version)
                    v = verify_image(elf, m)
                    self.assertTrue(v["accepted"], v)
                    f = v["functions"][0]
                    self.assertEqual((f["F"], f["K"], f["E"], f["entry_recipe"]),
                                     (16, credit, credit + 16, "leaf16-v1"))
                    self.assertEqual(m["functions"][0]["body_start"] - PAGE, (chunks + 7) * 4)

    def test_success_overflow_and_abort_preserve_the_fixed_frame(self):
        for credit in (0, 240, 65504, 65520, 65536, 1048576):
            elf, m, chunks = fixture(credit=credit)
            E = credit + 16
            for args, status, result in (((12, 30), "ok", 42), ((U64, 1), "overflow", 0)):
                with self.subTest(credit=credit, args=args):
                    r = run_image(elf, m, args, E)
                    self.assertEqual((r["status"], r["result"], r["stack_writes"]), (status, result, 2), r)
                    self.assertEqual(r["steps"], 17 + chunks)
            r = run_image(elf, m, (12, 30), E - 16)
            self.assertEqual((r["status"], r["stack_writes"], r["steps"]),
                             ("stack_abort", 0, chunks + 6), r)

    def test_count_reduction_keeps_stack_storage_and_zero_add_overflow_stub(self):
        for n in (0, 1, 8, 64):
            elf, m, _ = fixture(additions=n)
            r = run_image(elf, m, (12, 1), 256)
            self.assertEqual((r["status"], r["result"], r["steps"], r["stack_writes"]),
                             ("ok", 12 + n, 16 + 2 * n, 2), r)
            self.assertEqual(m["text_size"], 80 + 8 * n)
            self.assertEqual(struct.unpack_from("<I", elf, m["functions"][0]["overflow"])[0], 0xD2800000)

    def test_common_load_bias_preserves_the_new_native_paths(self):
        elf, m, _ = fixture()
        for bias in (0, 0x10000, 0x100000000, (1 << 47) - 0x4000000):
            for args, status in (((12, 30), "ok"), ((U64, 1), "overflow")):
                r = run_image(elf, m, args, 256, load_bias=bias)
                self.assertEqual(r["status"], status, r)

    def test_unknown_or_ill_typed_recipe_is_never_legacy_fallback(self):
        elf, m, _ = fixture()
        for recipe in (None, False, 1, [], {}, "leaf16", "leaf16-v2", "fixed-v1"):
            x = copy.deepcopy(m)
            x["functions"][0]["entry_recipe"] = recipe
            self.reject(elf, x)

    def test_missing_recipe_cannot_make_short_entry_legacy(self):
        elf, m, _ = fixture()
        del m["functions"][0]["entry_recipe"]
        self.reject(elf, m)

    def test_new_recipe_cannot_relabel_legacy_bytes(self):
        elf, m = legacy("checked_add")
        m["functions"][0]["entry_recipe"] = "leaf16-v1"
        self.reject(elf, m)

    def test_leaf_metadata_must_use_exact_integer_frame_credit_and_ceiling(self):
        elf, m, _ = fixture()
        for field in ("F", "E", "K", "B"):
            for value in (float(m["functions"][0][field]), True, False, str(m["functions"][0][field])):
                x = copy.deepcopy(m)
                x["functions"][0][field] = value
                self.reject(elf, x)

    def test_leaf_prohibits_preserved_banks_and_all_local_storage(self):
        elf, m, _ = fixture()
        for bank in ("bank4", "bank8"):
            x = copy.deepcopy(m)
            x["functions"][0]["bank"] = bank
            self.reject(elf, x)
        x = copy.deepcopy(m)
        x["functions"][0]["locals"] = [{"name": "x", "size": 8, "first_offset": 8}]
        self.reject(elf, x)
        for field, value in (("F", 32), ("E", 240), ("K", 224), ("B", 240)):
            x = copy.deepcopy(m)
            x["functions"][0][field] = value
            self.reject(elf, x)

    def test_each_floor_and_extent_guard_operand_is_checked_from_bytes(self):
        elf, m, c = fixture()
        cases = [(c, 0x910003F1),                 # SP copied to wrong scratch
                 (c + 1, 0xEB1B0210),           # wrong floor x27
                 (c + 1, 0xCB1C0210),           # flags not set
                 (c + 3, 0xEB0F023F),           # wrong available-extent register
                 (c + 3, 0xEB0E021F)]           # wrong required-extent register
        for index, word in cases:
            self.reject(replace_word(elf, PAGE + index * 4, word), m)
        for index in (c + 2, c + 4):
            pc = PAGE + index * 4
            original = struct.unpack_from("<I", elf, pc)[0]
            self.reject(replace_word(elf, pc, original ^ 1), m)

    def test_coordinated_guard_target_cannot_skip_admitted_failure(self):
        elf, m, c = fixture(version=1)
        pc = PAGE + (c + 4) * 4
        target = m["functions"][0]["body_start"]
        x = copy.deepcopy(m)
        f = next(f for f in x["fixups"] if f["site_rva"] == pc)
        f.update(target_rva=target, value=target - pc, target="main:body_start")
        mutant = replace_word(elf, pc, 0x54000003 | (((target - pc) // 4) << 5))
        self.reject(mutant, x)

    def test_save_before_guards_or_wrong_save_restore_extent_is_rejected(self):
        elf, m, c = fixture()
        guard = PAGE + (c + 4) * 4
        save = guard + 4
        data = bytearray(elf)
        data[guard:guard + 4], data[save:save + 4] = data[save:save + 4], data[guard:guard + 4]
        self.reject(bytes(data), m)
        for pc, word in ((save, 0xA9BE7BFD),  # allocate32 while claimingF16
                         (save, 0xA9BF73FD),  # savewrongLRoperand
                         (save + 4, 0x910003FC),  # overwritex28
                         (m["functions"][0]["epilogue"], 0x910043BF),
                         (m["functions"][0]["epilogue"] + 4, 0xA8C27BFD)):
            self.reject(replace_word(elf, pc, word), m)

    def test_body_cannot_create_locals_or_calls_even_with_debug_metadata(self):
        elf, m, _ = fixture()
        pc = m["functions"][0]["body_start"] + 8
        for word in (0xF81F83A9, 0xF85F83A9, 0x94000000, 0xD63F0220,
                     0xAA0903E0, 0xD10043FF):
            x = copy.deepcopy(m)
            x["functions"][0]["operations"] = [{"op": "trusted_leaf", "pc": pc}]
            self.reject(replace_word(elf, pc, word), x)

    def test_noncanonical_redundant_high_E_chunk_rejects(self):
        elf, m, _ = fixture(force_zero_high=True)
        self.reject(elf, m)

    def test_high_E_chunk_must_have_exact_width_register_and_shift(self):
        elf, m, _ = fixture(credit=65520)
        for word in (0xF2A0000F, 0xF2A0002E, 0xF2C0002F, 0xD2A0002F):
            self.reject(replace_word(elf, PAGE + 4, word), m)
        x = copy.deepcopy(m)
        x["functions"][0].update(E=16, K=0, B=16)
        self.reject(elf, x)

    def test_native_safety_does_not_claim_source_or_expected_interface_binding(self):
        elf, m, _ = fixture()
        pc = m["functions"][0]["body_start"] + 8
        # ADDS x9,x9,x9 is still guarded and memory-safe, but computes a+a.
        mutant = replace_word(elf, pc, 0xAB090129)
        self.assertTrue(verify_image(mutant, m)["accepted"])
        self.assertEqual(run_image(mutant, m, (12, 30), 256)["result"], 24)
        # A coordinated E/K/B change declares a different guarded interface.
        # A caller requiring E=256 must bind that expectation outside this
        # checker; the changed self-consistent interface is not unsafe.
        x = copy.deepcopy(m)
        x["functions"][0].update(E=240, K=224, B=240)
        mutant = replace_word(elf, PAGE, 0xD280000F | (240 << 5))
        self.assertTrue(verify_image(mutant, x)["accepted"])
        self.assertEqual(run_image(mutant, x, (12, 30), 240)["result"], 42)

    def test_frame_or_headroom_fixup_proposals_cannot_cover_committed_constants(self):
        elf, m, _ = fixture(version=1)
        template = copy.deepcopy(legacy("checked_add")[1]["fixups"][0])
        for kind in ("frame_F_lo16", "headroom_E_lo16"):
            x = copy.deepcopy(m)
            f = copy.deepcopy(template)
            f.update(kind=kind, site_rva=PAGE, offset=0, value=256,
                     target="main:E", pair="main:E")
            x["fixups"].insert(0, f)
            self.reject(elf, x)
        elf, m, _ = fixture(version=2)
        x = copy.deepcopy(m)
        x["fixups"]["symbols"].append("main:E")
        # Sorted symbols and a syntactically valid kind still cannot invent a site.
        x["fixups"]["symbols"].sort()
        symbols = x["fixups"]["symbols"]
        for row in x["fixups"]["records"]:
            old_symbol = m["fixups"]["symbols"][row[2]]
            row[2] = symbols.index(old_symbol)
        x["fixups"]["records"].insert(0, [PAGE, 2, symbols.index("main:E"), None, symbols.index("main:E"), 256])
        self.reject(elf, x)

    def test_existing_direct_call_can_target_a_checked_leaf(self):
        elf, m = legacy("direct_call")
        old = m["functions"][-1]
        text, leaf, fixes, _ = leaf_text(name=old["name"], start=old["start"], credit=0)
        elf = text_extent(elf[:old["start"]] + text, leaf["end"] - PAGE)
        m["text_size"] = leaf["end"] - PAGE
        m["functions"][-1] = leaf
        m["fixups"] = [f for f in m["fixups"] if f["site_rva"] < old["start"]] + fixes
        v = verify_image(elf, m)
        self.assertTrue(v["accepted"], v)
        self.assertNotIn("entry_recipe", v["functions"][0])
        self.assertEqual(run_image(elf, m, (12, 30), 80)["result"], 42)
        self.assertEqual(run_image(elf, m, (U64, 1), 80)["status"], "overflow")

    def test_existing_relative_table_can_bind_and_invoke_a_checked_leaf(self):
        elf, m = legacy("rel32_call")
        old = m["functions"][-1]
        text, leaf, fixes, _ = leaf_text(name=old["name"], start=old["start"], credit=0, additions=0)
        elf = text_extent(elf[:old["start"]] + text, leaf["end"] - PAGE)
        m["text_size"] = leaf["end"] - PAGE
        m["functions"][-1] = leaf
        m["fixups"] = [f for f in m["fixups"] if f["site_rva"] < old["start"]] + fixes
        table = m["tables"][0]
        cell = table["cells"][0]
        delta = leaf["start"] - cell
        elf = replace_word(elf, cell, delta)
        table["targets"][0] = leaf["name"]
        f = next(f for f in m["fixups"] if f["site_rva"] == cell)
        f.update(target="function:" + leaf["name"], target_rva=leaf["start"], value=delta)
        v = verify_image(elf, m)
        self.assertTrue(v["accepted"], v)
        self.assertEqual(run_image(elf, m, (12, 30), 112)["result"], 12)

    def test_absence_of_entry_recipe_keeps_legacy_derivations_unchanged(self):
        for name in ("checked_add", "direct_call", "large_frame_bank8", "literal", "locals_bank4", "rel32_call"):
            elf, m = legacy(name)
            v = verify_image(elf, m)
            self.assertTrue(v["accepted"], v)
            self.assertTrue(all("entry_recipe" not in f for f in v["functions"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
