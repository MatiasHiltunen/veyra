"""Independent compact-fixup schema and native-equivalence controls.

The checker-first cases read the historical version-1 ELF/manifest fixtures.
Their version-2 projection is implemented here from the public format contract;
it imports neither the emitter nor its packing code. Later integration cases
compile sources using both output versions and compare exact native bytes.
These finite controls do not establish a general soundness theorem.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import struct
import unittest

from checker import decode_bytes, run_image, verify_image


ROOT = Path(__file__).resolve().parent
FIXTURES = (
    "checked_add", "direct_call", "large_frame_bank8", "literal",
    "locals_bank4", "rel32_call",
)
# This test-owned catalogue is deliberately not imported from either producer
# or verifier. IDs are part of the versioned interchange contract.
KINDS = (
    "frame_F_lo16", "frame_F_hi16", "headroom_E_lo16", "headroom_E_hi16",
    "branch_cond19", "branch26", "call26", "adrp21", "add_lo12", "rel32",
)


def historical(name: str) -> tuple[bytes, dict]:
    folder = ROOT / "examples" / "generated"
    return ((folder / (name + ".elf")).read_bytes(),
            json.loads((folder / (name + ".manifest.json")).read_text()))


def compact(legacy: dict) -> dict:
    """Independent projection of a canonical legacy proposal, not a verifier."""
    result = copy.deepcopy(legacy)
    assert result["format"] == "veyra-scalar-spike-1"
    proposals = result["fixups"]
    symbols = sorted({f[key] for f in proposals for key in ("target", "pair")
                      if f[key] is not None})
    index = {name: i for i, name in enumerate(symbols)}
    records = []
    for f in sorted(proposals, key=lambda x: x["site_rva"]):
        records.append([f["site_rva"], KINDS.index(f["kind"]), index[f["target"]],
                        f["target_rva"], None if f["pair"] is None else index[f["pair"]],
                        f["value"]])
    result["format"] = "veyra-scalar-spike-2"
    result["fixups"] = {"format": "veyra-scalar-fixups-2",
                        "symbols": symbols, "records": records}
    return result


def patch_word(elf: bytes, pc: int, word: int) -> bytes:
    result = bytearray(elf)
    struct.pack_into("<I", result, pc, word)
    return bytes(result)


def word_at(elf: bytes, pc: int) -> int:
    return struct.unpack_from("<I", elf, pc)[0]


def canonical_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


class ACompactFixupFixtures(unittest.TestCase):
    def reject(self, elf: bytes, manifest: dict):
        verdict = verify_image(elf, manifest)
        self.assertIs(verdict.get("accepted"), False, verdict)
        self.assertTrue(verdict.get("reasons"), verdict)

    def reject_both(self, elf: bytes, legacy: dict):
        self.reject(elf, legacy)
        self.reject(elf, compact(legacy))

    def test_all_historical_fixtures_have_identical_derived_verdicts(self):
        for name in FIXTURES:
            with self.subTest(fixture=name):
                elf, legacy = historical(name)
                v1 = verify_image(elf, legacy)
                v2 = verify_image(elf, compact(legacy))
                self.assertIs(v1["accepted"], True, v1)
                self.assertEqual(v2, v1)

    def test_fixture_union_exercises_every_fixed_kind_id(self):
        seen = set()
        for name in FIXTURES:
            elf, legacy = historical(name)
            manifest = compact(legacy)
            self.assertTrue(verify_image(elf, manifest)["accepted"])
            seen.update(r[1] for r in manifest["fixups"]["records"])
        self.assertEqual(seen, set(range(10)))

    def test_legacy_unordered_list_is_still_supported(self):
        elf, legacy = historical("rel32_call")
        before = verify_image(elf, legacy)
        legacy["fixups"].reverse()
        self.assertEqual(verify_image(elf, legacy), before)
        self.assertEqual(verify_image(elf, compact(legacy)), before)

    def test_profile_and_fixup_versions_cannot_be_mixed(self):
        elf, legacy = historical("checked_add")
        current = compact(legacy)
        variants = []
        m = copy.deepcopy(legacy); m["format"] = current["format"]; variants.append(m)
        m = copy.deepcopy(current); m["format"] = legacy["format"]; variants.append(m)
        for version in (None, True, 2, "veyra-scalar-spike-3"):
            m = copy.deepcopy(current); m["format"] = version; variants.append(m)
        for version in (None, True, 2, "veyra-scalar-fixups-1", "veyra-scalar-fixups-3"):
            m = copy.deepcopy(current); m["fixups"]["format"] = version; variants.append(m)
        for i, m in enumerate(variants):
            with self.subTest(variant=i): self.reject(elf, m)

    def test_fixup_envelope_has_exact_keys_and_types(self):
        elf, legacy = historical("checked_add")
        current = compact(legacy)
        for key in ("format", "symbols", "records"):
            m = copy.deepcopy(current); del m["fixups"][key]
            with self.subTest(missing=key): self.reject(elf, m)
        for extra in ("mask", "signed", "min", "max", "scale", "section", "offset", "kinds"):
            m = copy.deepcopy(current); m["fixups"][extra] = 0
            with self.subTest(extra=extra): self.reject(elf, m)
        for bad in (None, [], (), 0, False, "fixups"):
            m = copy.deepcopy(current); m["fixups"] = bad
            with self.subTest(type=repr(bad)): self.reject(elf, m)

    def test_symbol_table_is_sorted_unique_nonempty_and_fully_used(self):
        elf, legacy = historical("rel32_call")
        current = compact(legacy)
        original = current["fixups"]["symbols"]
        variants = [original[::-1], original + [original[-1]],
                    sorted(original + ["unused:symbol"]), [""] + original,
                    original[:-1], [], tuple(original), {i: s for i, s in enumerate(original)}]
        for i, symbols in enumerate(variants):
            m = copy.deepcopy(current); m["fixups"]["symbols"] = symbols
            with self.subTest(variant=i): self.reject(elf, m)

    def test_symbol_values_must_be_strings_before_ordering(self):
        elf, legacy = historical("rel32_call")
        for bad in (False, 0, 0.0, None, [], {}, ["string"]):
            m = compact(legacy); m["fixups"]["symbols"][0] = bad
            with self.subTest(symbol=repr(bad)): self.reject(elf, m)

    def test_rows_are_lists_of_exactly_six_fields(self):
        elf, legacy = historical("checked_add")
        for size in (0, 1, 5, 7, 8):
            m = compact(legacy)
            row = m["fixups"]["records"][0]
            m["fixups"]["records"][0] = (row + [0, 0])[:size]
            with self.subTest(size=size): self.reject(elf, m)
        for bad in (None, False, {}, 0, "record", tuple(compact(legacy)["fixups"]["records"][0])):
            m = compact(legacy); m["fixups"]["records"][0] = bad
            with self.subTest(row=repr(bad)): self.reject(elf, m)
        for bad in (None, {}, (), "records", False):
            m = compact(legacy); m["fixups"]["records"] = bad
            with self.subTest(records=repr(bad)): self.reject(elf, m)

    def test_record_sites_are_strictly_increasing_and_complete(self):
        elf, legacy = historical("rel32_call")
        for operation in ("reverse", "swap", "missing", "duplicate", "empty", "unrecognized", "overlap"):
            m = compact(legacy); records = m["fixups"]["records"]
            if operation == "reverse": records.reverse()
            elif operation == "swap": records[0], records[1] = records[1], records[0]
            elif operation == "missing": records.pop()
            elif operation == "duplicate": records.insert(1, copy.deepcopy(records[0]))
            elif operation == "empty": records.clear()
            elif operation == "unrecognized": records[0][0] = 1800
            elif operation == "overlap": records[0][0] += 1
            with self.subTest(operation=operation): self.reject(elf, m)

    def test_every_integer_column_rejects_numeric_type_aliases(self):
        elf, legacy = historical("rel32_call")
        canonical = compact(legacy)
        # Cover all rows, including zero-valued chunks and index zero. Python's
        # bool/int and float/int equality must not admit alternate JSON types.
        for row_index, row in enumerate(canonical["fixups"]["records"]):
            for column, value in enumerate(row):
                if value is None: continue
                for bad in (float(value), bool(value), str(value)):
                    m = copy.deepcopy(canonical)
                    m["fixups"]["records"][row_index][column] = bad
                    with self.subTest(row=row_index, column=column, type=type(bad).__name__):
                        self.reject(elf, m)

    def test_kind_and_symbol_indices_cannot_wrap_or_escape_tables(self):
        elf, legacy = historical("rel32_call")
        canonical = compact(legacy)
        n = len(canonical["fixups"]["symbols"])
        for column, bad_values in ((0, (-4, 1 << 64)),
                                   (1, (-1, 10, 1 << 64)),
                                   (2, (-1, n, 1 << 64)),
                                   (4, (-1, n, 1 << 64))):
            for value in bad_values:
                m = copy.deepcopy(canonical)
                # The first text entry has a mandatory pair, unlike ro rel32.
                row = next(r for r in m["fixups"]["records"] if r[1] == 2)
                row[column] = value
                with self.subTest(column=column, value=value): self.reject(elf, m)

    def test_target_pair_value_and_kind_cannot_be_substituted(self):
        elf, legacy = historical("rel32_call")
        canonical = compact(legacy)
        symbol_count = len(canonical["fixups"]["symbols"])
        for i, row in enumerate(canonical["fixups"]["records"]):
            for column in (1, 2, 3, 4, 5):
                m = copy.deepcopy(canonical); changed = m["fixups"]["records"][i]
                if column == 1: changed[column] = (row[column] + 1) % 10
                elif column == 2: changed[column] = (row[column] + 1) % symbol_count
                elif column in (3, 4):
                    changed[column] = 0 if row[column] is None else None
                else: changed[column] += 1
                with self.subTest(row=i, column=column): self.reject(elf, m)

    def test_null_roles_are_enforced_and_value_is_never_null(self):
        elf, legacy = historical("rel32_call")
        canonical = compact(legacy)
        for i, row in enumerate(canonical["fixups"]["records"]):
            for column in (0, 1, 2, 5):
                m = copy.deepcopy(canonical); m["fixups"]["records"][i][column] = None
                with self.subTest(row=i, column=column): self.reject(elf, m)
            if row[4] is not None:
                m = copy.deepcopy(canonical)
                m["fixups"]["records"][i][4] = (row[4] + 1) % len(m["fixups"]["symbols"])
                with self.subTest(row=i, pair="other valid symbol"): self.reject(elf, m)

    def test_corresponding_canonical_semantic_mutations_reject_in_both_formats(self):
        for fixture in FIXTURES:
            elf, baseline = historical(fixture)
            for i, fixup in enumerate(baseline["fixups"]):
                for field in ("value", "target", "pair", "target_rva"):
                    m = copy.deepcopy(baseline); f = m["fixups"][i]
                    if field == "value": f[field] += 1
                    elif field == "target": f[field] += ":wrong"
                    elif field == "pair": f[field] = "wrong:pair" if f[field] is None else None
                    else: f[field] = 0 if f[field] is None else f[field] + 4
                    with self.subTest(fixture=fixture, record=i, field=field): self.reject_both(elf, m)

    def test_native_opcode_and_operand_mutations_do_not_hide_in_valid_fixups(self):
        elf, baseline = historical("rel32_call")
        instructions = decode_bytes(elf[4096:], 4096)
        targets = [
            (4096, (word_at(elf, 4096) & ~31) | 28),  # MOVZ clobbers floor
            (4096, word_at(elf, 4096) | (1 << 29)),   # first MOVK, not MOVZ
        ]
        adrp = next(i for i in instructions if i.op == "adrp")
        low = next(i for i in instructions if i.pc == adrp.pc + 4)
        load = next(i for i in instructions if i.op == "ldrsw")
        anchor = next(i for i in instructions if i.op == "add_reg" and i.rd == 17)
        targets.extend([
            (adrp.pc, (adrp.word & ~31) | 16),
            (low.pc, (low.word & ~(31 << 5)) | (16 << 5)),
            (load.pc, 0xF94001F0),  # wide unsigned load instead of signed rel32
            (anchor.pc, (anchor.word & ~(31 << 5)) | (16 << 5)),
        ])
        for pc, word in targets:
            with self.subTest(pc=pc, word=f"{word:08x}"):
                # These edits leave all proposed fixup field values unchanged.
                self.reject_both(patch_word(elf, pc, word), baseline)

    def test_coordinated_branch_interior_target_still_rejects(self):
        elf, baseline = historical("direct_call")
        m = copy.deepcopy(baseline)
        fix = next(f for f in m["fixups"] if f["kind"] == "call26")
        pc = fix["site_rva"]
        changed = patch_word(elf, pc, word_at(elf, pc) + 1)
        fix["value"] += 4; fix["target_rva"] += 4
        self.reject_both(changed, m)

    def test_signed_rel32_negative_and_instruction_interior_reject(self):
        elf, baseline = historical("rel32_call")
        cell = baseline["tables"][0]["cells"][0]
        original = struct.unpack_from("<i", elf, cell)[0]
        # Negative deltas are not valid targets in this closed layout: all
        # immutable cells precede every executable function entry.
        for delta in (-4, -(1 << 31), original + 4):
            m = copy.deepcopy(baseline)
            f = next(f for f in m["fixups"] if f["site_rva"] == cell)
            f["value"], f["target_rva"] = delta, cell + delta
            with self.subTest(delta=delta):
                self.reject_both(patch_word(elf, cell, delta & 0xFFFFFFFF), m)

    def test_guard_credit_equation_survives_coordinated_metadata(self):
        elf, baseline = historical("locals_bank4")
        m = copy.deepcopy(baseline); f = m["functions"][0]
        f["E"] = f["F"]
        first = next(x for x in m["fixups"] if x["site_rva"] == f["start"])
        first["value"] = f["F"]
        word = (word_at(elf, f["start"]) & ~0x001FFFE0) | (f["F"] << 5)
        self.reject_both(patch_word(elf, f["start"], word), m)

    def test_safe_literal_change_is_not_mislabeled_as_native_unsafety(self):
        elf, legacy = historical("literal")
        pc = legacy["functions"][0]["body_start"]
        changed = patch_word(elf, pc, word_at(elf, pc) ^ (1 << 5))
        v1 = verify_image(changed, legacy); v2 = verify_image(changed, compact(legacy))
        self.assertIs(v1["accepted"], True, v1)
        self.assertEqual(v2, v1)
        old = run_image(elf, legacy)
        new = run_image(changed, compact(legacy))
        self.assertEqual((old["status"], new["status"]), ("ok", "ok"))
        # Literal fixture's independently stated source result; this witness
        # distinguishes native safety from preservation of that source value.
        self.assertEqual(old["result"], 0x123456789ABCDEF0)
        self.assertNotEqual(old["result"], new["result"])

    def test_ignored_diagnostics_do_not_supply_fixup_authority(self):
        for name in FIXTURES:
            elf, legacy = historical(name)
            expected = verify_image(elf, legacy)
            del legacy["stats"]
            for function in legacy["functions"]: function.pop("operations", None)
            with self.subTest(fixture=name):
                self.assertEqual(verify_image(elf, legacy), expected)
                self.assertEqual(verify_image(elf, compact(legacy)), expected)


class BCompactEmitterIntegration(unittest.TestCase):
    def compile_both(self, source: str):
        # Deliberately imported only for integration; no production packer is
        # used to establish expected compact records in the fixture tests.
        from emitter import compile_source
        legacy = compile_source(source, manifest_version=1)
        current = compile_source(source)
        self.assertEqual(legacy.manifest["format"], "veyra-scalar-spike-1")
        self.assertEqual(current.manifest["format"], "veyra-scalar-spike-2")
        self.assertEqual(current.elf, legacy.elf)
        self.assertEqual(current.manifest["fixups"], compact(legacy.manifest)["fixups"])
        old = verify_image(legacy.elf, legacy.manifest)
        self.assertIs(old["accepted"], True, old)
        self.assertEqual(verify_image(current.elf, current.manifest), old)
        return legacy, current

    def test_default_and_legacy_emission_match_historical_native_bytes(self):
        for name in FIXTURES:
            source = (ROOT / "examples" / (name + ".vsp")).read_text()
            with self.subTest(fixture=name):
                legacy, current = self.compile_both(source)
                old_elf, _ = historical(name)
                self.assertEqual(legacy.elf, old_elf)
                self.assertEqual(current.elf, old_elf)

    def test_high_frame_and_headroom_chunks_keep_their_roles(self):
        source = ("veyra-spike 1\ndeclare large bank8 cleanup_credit 65536 ceiling 131152\n"
                  "fn large\ncarry a arg0\nlocal arena 65536\nstore arena 65528 a\n"
                  "load a arena 65528\nreturn a\nend\n")
        legacy, current = self.compile_both(source)
        high = {r[1]: r[5] for r in current.manifest["fixups"]["records"] if r[1] in (1, 3)}
        self.assertEqual(high, {1: 1, 3: 2})
        for manifest in (legacy.manifest, current.manifest):
            run = run_image(current.elf, manifest, (37, 0), 131152)
            self.assertEqual((run["status"], run["result"]), ("ok", 37))

    def test_adrp_and_low_pair_cross_page_without_changing_cell_anchor(self):
        source = (
            "veyra-spike 1\ndeclare caller bank4 cleanup_credit 16 ceiling 96\n"
            "declare callee bank0 cleanup_credit 0 ceiling 16\n"
            "table callbacks ceiling 16 = callee\nfn caller\n"
            "carry a arg0\ncarry b arg1\nlocal scratch 8\nstore scratch 0 a\n"
            + "add a a b\n" * 500
            + "callref a callbacks 0 a b\nreturn a\nend\n"
            "fn callee\ncarry a arg0\nreturn a\nend\n"
        )
        legacy, current = self.compile_both(source)
        adrp = next(r for r in current.manifest["fixups"]["records"] if r[1] == 7)
        low = next(r for r in current.manifest["fixups"]["records"] if r[1] == 8)
        self.assertEqual(adrp[0] % 4096, 4092)
        self.assertEqual(low[0], adrp[0] + 4)
        self.assertEqual(adrp[3], low[3])
        self.assertEqual(adrp[4], low[4])
        self.assertLess(adrp[5], 0)
        for bias in (0, 4096, 0x21111000, (1 << 47) - 0x4000000):
            for manifest in (legacy.manifest, current.manifest):
                run = run_image(current.elf, manifest, (2, 1), 96, load_bias=bias)
                self.assertEqual((run["status"], run["result"]), ("ok", 502))
        # A coordinated relocation anchored to the consumer page rather than
        # the ADRP's own page points one page too low; neither format admits it.
        m = copy.deepcopy(legacy.manifest)
        f = next(f for f in m["fixups"] if f["kind"] == "adrp21")
        f["value"] -= 4096
        pages = (f["value"] // 4096) & 0x1FFFFF
        bits = ((pages & 3) << 29) | ((pages >> 2) << 5)
        changed = patch_word(current.elf, f["site_rva"],
                             (word_at(current.elf, f["site_rva"]) & ~0x60FFFFE0) | bits)
        for manifest in (m, compact(m)):
            self.assertIs(verify_image(changed, manifest)["accepted"], False)

    def test_repeated_fixups_shrink_without_changing_consumption_or_native_size(self):
        source = ("veyra-spike 1\ndeclare chain bank0 cleanup_credit 0 ceiling 16\n"
                  "fn chain\ncarry a arg0\ncarry b arg1\n"
                  + "add a a b\n" * 512 + "return a\nend\n")
        legacy, current = self.compile_both(source)
        self.assertLess(len(canonical_bytes(current.manifest["fixups"])),
                        len(canonical_bytes(legacy.manifest["fixups"])) // 4)
        for key in ("source_lines", "source_line_visits", "source_utf8_bytes",
                    "source_body_traversals", "source_body_replays", "source_seek_calls",
                    "finalizer_source_reads", "patch_writes", "fixup_count",
                    "native_instructions_committed", "native_bytes_committed"):
            self.assertEqual(current.stats[key], legacy.stats[key], key)
        self.assertEqual(current.stats["source_body_traversals"], 1)
        self.assertEqual(current.stats["source_body_replays"], 0)
        self.assertEqual(current.stats["finalizer_source_reads"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
