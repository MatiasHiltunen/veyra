"""Independent native ownership verifier tests; no emitter or source-parser import."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import struct
import unittest

from checker import decode_word, verify_image


# Literal words hand-derived from the Arm scalar instruction field diagrams
# cited in CHECKER.md. These are not generated with emitter encoding helpers.
ISA_FIXTURES = [
    (0xF1000EDF, {"op": "sub_imm", "rd": 31, "rn": 22, "imm": 3, "flags": True}),
    (0x8B16128F, {"op": "add_reg", "rd": 15, "rn": 20, "rm": 22, "shift": 4, "flags": False}),
    (0xF94001F0, {"op": "ldr", "rd": 16, "rn": 15, "imm": 0}),
    (0xF94005F5, {"op": "ldr", "rd": 21, "rn": 15, "imm": 8}),
    (0xF90001FF, {"op": "str", "rd": 31, "rn": 15, "imm": 0}),
    (0xF100231F, {"op": "sub_imm", "rd": 31, "rn": 24, "imm": 8, "flags": True}),
    (0x54000048, {"op": "b_cond", "cond": 8, "target": 0x1008}),
    (0x8B1802AB, {"op": "add_reg", "rd": 11, "rn": 21, "rm": 24, "shift": 0, "flags": False}),
    (0xF81B83A9, {"op": "stur", "rd": 9, "rn": 29, "imm": -72}),
    (0xF81B03AA, {"op": "stur", "rd": 10, "rn": 29, "imm": -80}),
    (0xF81A83AB, {"op": "stur", "rd": 11, "rn": 29, "imm": -88}),
    (0xF85A83AB, {"op": "ldur", "rd": 11, "rn": 29, "imm": -88}),
    (0xF9400177, {"op": "ldr", "rd": 23, "rn": 11, "imm": 0}),
    (0xD2980129, {"op": "movz", "rd": 9, "imm": 0xC009, "shift": 0}),
    (0xF90005F5, {"op": "str", "rd": 21, "rn": 15, "imm": 8}),
    (0x91000739, {"op": "add_imm", "rd": 25, "rn": 25, "imm": 1, "flags": False}),
    (0x9100075A, {"op": "add_imm", "rd": 26, "rn": 26, "imm": 1, "flags": False}),
    (0xD100400F, {"op": "sub_imm", "rd": 15, "rn": 0, "imm": 16, "flags": False}),
    (0xF94005F0, {"op": "ldr", "rd": 16, "rn": 15, "imm": 8}),
    (0x91000610, {"op": "add_imm", "rd": 16, "rn": 16, "imm": 1, "flags": False}),
    (0xD503201F, {"op": "nop"}),
]


def fixture(name: str = "n4_k64") -> tuple[bytes, dict]:
    folder = Path(__file__).parent / "examples" / "generated"
    return (folder / f"{name}.elf").read_bytes(), json.loads((folder / f"{name}.manifest.json").read_text())


def word(elf: bytes, pc: int) -> int:
    return struct.unpack_from("<I", elf, pc)[0]


def change(elf: bytes, pc: int, value: int) -> bytes:
    data = bytearray(elf)
    struct.pack_into("<I", data, pc, value)
    return bytes(data)


def with_imm12(elf: bytes, pc: int, value: int) -> bytes:
    return change(elf, pc, (word(elf, pc) & ~(0xFFF << 10)) | (value << 10))


class DecoderAndImageTests(unittest.TestCase):
    def test_literal_new_operand_fixtures(self):
        for opcode, attrs in ISA_FIXTURES:
            with self.subTest(word=f"{opcode:08x}"):
                ins = decode_word(opcode, 0x1000)
                for key, value in attrs.items():
                    self.assertEqual(getattr(ins, key), value, key)

    def test_twelve_independent_final_images(self):
        for N in (1, 2, 4, 8):
            for K in (16, 64, 256):
                with self.subTest(N=N, K=K):
                    elf, manifest = fixture(f"n{N}_k{K}")
                    v = verify_image(elf, manifest)
                    self.assertTrue(v["accepted"], v)
                    self.assertEqual(v["instructions"], 134)
                    self.assertEqual(v["frame"], {"F": 112, "E": 128, "cleanup_credit": 16, "B": 128, "helper_frame": 16})
                    self.assertEqual(v["symbolic_cleanup"]["concrete_slot_unrolls"], 0)
                    self.assertEqual([x["prior_retired"] for x in v["typed_transfers"]], [0, 0, 0, 1])

    def test_entry_assumption_is_exported_not_raw_validation(self):
        elf, manifest = fixture()
        v = verify_image(elf, manifest)
        p = v["typed_entry_precondition"]
        self.assertIn("not dynamically validated raw bytes", p["kind"])
        self.assertIn("16-byte aligned", p["arena_alignment"])
        self.assertIn("no O alignment", p["argument_domains"])
        self.assertIn("alignment checking disabled", p["environment"])

    def test_native_mutations_cannot_invent_resource_or_helper_contracts(self):
        elf, m = fixture()
        labels = m["labels"]
        cases = []

        def altered(name, pc, value):
            cases.append((name, change(elf, pc, value)))

        take = labels["take"]
        altered("index_equal_N_admitted", take + 4, word(elf, take + 4) ^ 0xA)
        altered("wrong_slot_stride", take + 8, (word(elf, take + 8) & ~(63 << 10)) | (3 << 10))
        altered("payload_without_tag_clear", take + 28, 0xD503201F)
        altered("tag_clear_writes_owner_bits", take + 28, (word(elf, take + 28) & ~31) | 21)
        cases.append(("offset_guard_off_by_one", with_imm12(elf, labels["ptr"], m["K"] - 7)))
        altered("Ptr_uses_wrong_offset_register", labels["ptr"] + 8,
                (word(elf, labels["ptr"] + 8) & ~(31 << 16)) | (22 << 16))
        altered("crossed_spill_home", labels["spill_view"],
                (word(elf, labels["spill_view"]) & ~(511 << 12)) | ((-80 & 511) << 12))
        altered("crossed_reload_home", labels["reload_view"],
                (word(elf, labels["reload_view"]) & ~(511 << 12)) | ((-80 & 511) << 12))
        altered("read_repurposed_scalar", labels["read"], (word(elf, labels["read"]) & ~(31 << 5)) | (24 << 5))
        altered("reload_instead_of_end_view", labels["end_view"], 0xF85A83AB)
        altered("put_inactive_view_bits", labels["put"] + 4, (word(elf, labels["put"] + 4) & ~31) | 9)
        altered("loop_empty_branch_reversed", labels["loop"] + 20, word(elf, labels["loop"] + 20) ^ 1)
        altered("cleanup_without_tag_clear", labels["loop"] + 28, 0xD503201F)
        cases.append(("cleanup_skips_a_slot", with_imm12(elf, labels["next"], 2)))
        cases.append(("cleanup_early_bound", with_imm12(elf, labels["loop"], m["N"] - 1)))
        altered("array_release_uses_buffer", labels["finished"], (word(elf, labels["finished"]) & ~(31 << 16)) | (21 << 16))
        altered("release_has_no_live_store", labels["release_body"] + 4, 0xD503201F)
        cases.append(("release_has_wrong_header", with_imm12(elf, labels["release_body"], 8)))
        cases.append(("release_increments_twice", with_imm12(elf, labels["release_body"] + 12, 2)))
        altered("release_count_store_wrong_field", labels["release_body"] + 16,
                word(elf, labels["release_body"] + 16) & ~(0xFFF << 10))
        altered("offset_failure_has_no_retirement", labels["fail_offset"] + 12, 0xD503201F)
        altered("clobber_repuposes_floor", labels["clobber_body"],
                (word(elf, labels["clobber_body"]) & ~31) | 28)
        for name, changed in cases:
            with self.subTest(mutation=name):
                v = verify_image(changed, m)
                self.assertFalse(v["accepted"], name)
                self.assertTrue(v["reasons"])
                self.assertEqual(v["rejection_stage"], "semantic_flow", (name, v))
        self.assertEqual(len(cases), 22)

    def test_failure_edge_cannot_skip_cleanup_even_with_rewritten_fixup(self):
        elf, m = fixture()
        m = copy.deepcopy(m)
        pc = m["labels"]["fail_index"] + 8
        target = m["labels"]["epilogue"]
        changed = change(elf, pc, 0x14000000 | (((target - pc) // 4) & 0x3FFFFFF))
        f = next(f for f in m["fixups"] if f["site_rva"] == pc)
        f.update(target="main:epilogue", target_rva=target, value=target - pc)
        verdict = verify_image(changed, m)
        self.assertFalse(verdict["accepted"])
        self.assertEqual(verdict["rejection_stage"], "semantic_flow", verdict)

    def test_untrusted_debug_and_typed_metadata_have_distinct_roles(self):
        elf, m = fixture()
        debug = copy.deepcopy(m)
        debug["operations"] = [{"op": "claim_everything_is_safe", "pc": 0, "owner": "forged"}]
        self.assertTrue(verify_image(elf, debug)["accepted"])
        wrong = copy.deepcopy(m)
        wrong["homes"]["ptr"] = 80
        self.assertFalse(verify_image(elf, wrong)["accepted"])
        wrong = copy.deepcopy(m)
        wrong["fixups"][0]["mask"] = 0xFFFFFFFF
        self.assertFalse(verify_image(elf, wrong)["accepted"])


class DecodedFlowTests(unittest.TestCase):
    def setUp(self):
        self.elf, self.manifest = fixture()
        self.labels = self.manifest["labels"]

    def reject_semantically(self, elf, manifest=None):
        verdict = verify_image(elf, self.manifest if manifest is None else manifest)
        self.assertFalse(verdict["accepted"], verdict)
        self.assertEqual(verdict.get("rejection_stage"), "semantic_flow", verdict)
        return verdict

    def mutated_register(self, pc, field_shift, register):
        return change(self.elf, pc, (word(self.elf, pc) & ~(31 << field_shift)) | (register << field_shift))

    def rewritten_call(self, pc, target_name):
        manifest = copy.deepcopy(self.manifest)
        target = self.labels[target_name]
        elf = change(self.elf, pc, 0x94000000 | (((target - pc) // 4) & 0x3FFFFFF))
        fixup = next(f for f in manifest["fixups"] if f["site_rva"] == pc)
        fixup.update(target="function:" + target_name, target_rva=target, value=target - pc)
        return elf, manifest

    def test_instruction_flow_and_actual_branch_successors_are_exported(self):
        verdict = verify_image(self.elf, self.manifest)
        flow = verdict["semantic_flow"]
        self.assertEqual(flow["engine"], "decoded_instruction_cfg")
        self.assertTrue(flow["body_operand_profile_checked_after_flow"])
        self.assertIn(self.labels["read"], flow["visited_pcs"])
        pc = self.labels["take"] + 4
        successors = {(e["target"], e["arm"]) for e in flow["edges"] if e["pc"] == pc}
        self.assertEqual(successors, {(self.labels["fail_index"], "taken"), (pc + 4, "fallthrough")})

    def test_actual_spills_reloads_retain_original_offset_after_register_reuse(self):
        for literal in (0, 7, 64, 65535):
            with self.subTest(literal=literal):
                pc = self.labels["overwrite_offset"]
                changed = change(self.elf, pc, (word(self.elf, pc) & ~(65535 << 5)) | (literal << 5))
                verdict = verify_image(changed, self.manifest)
                self.assertTrue(verdict["accepted"], verdict)
                events = verdict["typed_transfers"][0]["events"]
                spills = [e for e in events if e["rule"] == "typed_spill"]
                self.assertEqual([(e["register"], e["fp_distance"], e["role"]) for e in spills],
                                 [(9, 72, "view_base"), (10, 80, "view_length"), (11, 88, "ptr")])
                reads = [e for e in events if e["rule"] == "authorized_native_read"]
                self.assertEqual(reads[0]["offset_version"], "O@entry")
                self.assertEqual(verdict["decoded_constants"]["overwritten_offset_literal"], literal)

    def test_swapped_final_spill_stores_fail_semantic_stage(self):
        pc = self.labels["spill_view"]
        changed = change(change(self.elf, pc, word(self.elf, pc + 4)), pc + 4, word(self.elf, pc))
        # Swap just the home fields: the roles really cross even though both
        # instructions still decode as legal stores and metadata is unchanged.
        changed = change(self.elf, pc, (word(self.elf, pc) & ~(511 << 12)) | ((-80 & 511) << 12))
        changed = change(changed, pc + 4, (word(self.elf, pc + 4) & ~(511 << 12)) | ((-72 & 511) << 12))
        verdict = self.reject_semantically(changed)
        self.assertIn("spill register/home role mismatch", verdict["reasons"][0])

    def test_actual_reload_after_weakening_cannot_restore_home_authority(self):
        # End-view remains the actual NOP. The following ADD is replaced by a
        # load from the just-weakened Ptr home, so the load itself must reject.
        pc = self.labels["put"]
        verdict = self.reject_semantically(change(self.elf, pc, 0xF85A83AB))
        self.assertIn("inactive or uninitialized typed home", verdict["reasons"][0])

    def test_release_before_tag_clear_with_coordinated_fixup_fails_semantically(self):
        manifest = copy.deepcopy(self.manifest)
        loop, target = self.labels["loop"], self.labels["release"]
        clear_pc, new_call, old_call = loop + 28, loop + 32, loop + 36
        changed = change(self.elf, clear_pc, 0xAA1503E0)  # MOV x0,x21, still an inactive candidate.
        changed = change(changed, new_call, 0x94000000 | (((target - new_call) // 4) & 0x3FFFFFF))
        changed = change(changed, old_call, word(self.elf, clear_pc))
        fixup = next(f for f in manifest["fixups"] if f["site_rva"] == old_call)
        fixup.update(site_rva=new_call, offset=new_call - 4096, value=target - new_call)
        verdict = self.reject_semantically(changed, manifest)
        self.assertIn("open ownership commit", verdict["reasons"][0])

    def test_actual_call_target_drives_effect_and_ownership_checks(self):
        for pc, target in ((self.labels["call_clobber"], "release"),
                           (self.labels["loop"] + 36, "clobber"),
                           (self.labels["fail_offset"] + 12, "clobber")):
            with self.subTest(pc=pc, target=target):
                elf, manifest = self.rewritten_call(pc, target)
                self.reject_semantically(elf, manifest)

    def test_actual_entry_register_setup_is_required_before_cleanup_abstraction(self):
        body = self.labels["body_start"]
        cases = {
            "arena_source": self.mutated_register(body, 16, 1),
            "slot_base_offset": with_imm12(self.elf, body + 4, 32),
            "initial_count": change(self.elf, body + 20, word(self.elf, body + 20) | (1 << 5)),
            "FP_overwrite": self.mutated_register(body + 16, 0, 29),
        }
        for name, elf in cases.items():
            with self.subTest(name=name):
                self.reject_semantically(elf)

    def test_actual_failure_status_result_and_prior_retirement_are_required(self):
        cases = {
            "index_status": change(self.elf, self.labels["fail_index"], 0xD2800058),  # MOVZ x24,2
            "empty_result": change(self.elf, self.labels["fail_empty"] + 4, 0xD2800037),  # MOVZ x23,1
            "offset_counter_twice": with_imm12(self.elf, self.labels["fail_offset"] + 16, 2),
            "offset_counter_wrong_destination": self.mutated_register(self.labels["fail_offset"] + 16, 0, 25),
            "offset_counter_wrong_source": self.mutated_register(self.labels["fail_offset"] + 16, 5, 25),
        }
        for name, elf in cases.items():
            with self.subTest(name=name):
                self.reject_semantically(elf)

    def test_actual_loop_counter_updates_and_base_are_not_reset_by_induction(self):
        loop = self.labels["loop"]
        cases = {
            "base_index_one": change(self.elf, self.labels["cleanup_entry"], 0xD2800039),
            "counter_no_increment": with_imm12(self.elf, loop + 40, 0),
            "counter_double_increment": with_imm12(self.elf, loop + 40, 2),
            "counter_reset": change(self.elf, loop + 40, 0xD280001A),
            "counter_uses_index": self.mutated_register(loop + 40, 5, 25),
            "counter_wrong_destination": self.mutated_register(loop + 40, 0, 24),
            "next_wrong_destination": self.mutated_register(self.labels["next"], 0, 24),
        }
        for name, elf in cases.items():
            with self.subTest(name=name):
                self.reject_semantically(elf)

    def test_decoded_symbolic_iteration_preserves_relational_count_bound(self):
        for N in (1, 2, 4, 8):
            with self.subTest(N=N):
                elf, manifest = fixture(f"n{N}_k64")
                proof = verify_image(elf, manifest)["symbolic_cleanup"]
                self.assertEqual(proof["concrete_slot_unrolls"], 0)
                self.assertTrue(proof["induction_discharged"])
                self.assertEqual([x["count"] for x in proof["base_cases"]], [0, 0, 0, 1])
                for name, delta in (("empty_successor", 0), ("full_successor", 1)):
                    branch = proof[name]
                    self.assertEqual((branch["after"], branch["index_after"]), ("i+1", "i+1"))
                    self.assertEqual(branch["retired_count_delta"], delta)
                    self.assertEqual(branch["count_relation"], "count'<=index'+1")
                    self.assertFalse(branch["outstanding_owner"])
                    self.assertFalse(branch["open_cursor"])
                arithmetic = [e for e in proof["full_successor"]["events"] if e["rule"] == "count_arithmetic"]
                self.assertEqual([(e["upper_before"], e["upper_after"]) for e in arithmetic], [(N, N + 1)])
                self.assertEqual(proof["full_successor"]["count_upper"], N + 1)

    def test_return_arguments_come_from_actual_register_transfers(self):
        for delta, source in ((0, 24), (4, 23), (8, 25)):
            with self.subTest(delta=delta):
                self.reject_semantically(self.mutated_register(self.labels["return"] + delta, 16, source))

    def test_helper_effects_are_derived_from_actual_reads_writes_and_registers(self):
        verdict = verify_image(self.elf, self.manifest)
        clobber, release = verdict["helpers"]["clobber"], verdict["helpers"]["release"]
        self.assertEqual(clobber["clobbers"], list(range(18)))
        self.assertEqual(clobber["reads"], [])
        self.assertEqual(clobber["writes"], [])
        self.assertEqual(release["clobbers"], [0, 15, 16])
        self.assertEqual(release["reads"], ["provider_count"])
        self.assertEqual(release["writes"], ["provider_live=0", "provider_count=provider_count+1"])
        self.assertIn(28, release["preserved_registers"])
        self.assertEqual([a["pc"] for a in release["accesses"] if a["field"] == "provider_count"],
                         [self.labels["release_body"] + 8, self.labels["release_body"] + 16])

    def test_helper_context_clobbers_cannot_be_hidden_by_declared_helper_name(self):
        for register in (18, 19, 20, 23, 24, 26, 27, 28, 29):
            with self.subTest(register=register):
                self.reject_semantically(self.mutated_register(self.labels["clobber_body"], 0, register))

    def test_helper_discarded_load_still_has_a_concrete_memory_effect(self):
        # LDR XZR,[x15,#8] must still count as a read. Its missing x16 value
        # prevents deriving the required count expression.
        self.reject_semantically(self.mutated_register(self.labels["release_body"] + 8, 0, 31))


class AuthorityMetadataTests(unittest.TestCase):
    @staticmethod
    def authority_paths(manifest):
        paths = [(k,) for k in ("N", "K", "B", "F", "E", "entry", "text_rva", "text_size", "ro_size")]
        paths += [(group, k) for group in ("homes", "labels") for k in manifest[group]]
        paths += [("functions", i, k) for i in range(len(manifest["functions"])) for k in ("start", "end")]
        for i, fixup in enumerate(manifest["fixups"]):
            paths += [("fixups", i, k) for k in ("offset", "site_rva", "mask", "scale", "min", "max", "value")]
            if fixup["target_rva"] is not None:
                paths.append(("fixups", i, "target_rva"))
        return paths

    @staticmethod
    def replace_path(manifest, path, convert):
        result = copy.deepcopy(manifest)
        target = result
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = convert(target[path[-1]])
        return result

    def test_every_authority_integer_rejects_equality_compatible_float(self):
        elf, manifest = fixture()
        paths = self.authority_paths(manifest)
        self.assertEqual(len(paths), 205)
        for path in paths:
            with self.subTest(path=path):
                verdict = verify_image(elf, self.replace_path(manifest, path, float))
                self.assertFalse(verdict["accepted"], path)
                self.assertIn("integer outside admitted domain", verdict["reasons"][0])

    def test_every_authority_integer_rejects_bool_and_signed_accepts_only_bool(self):
        elf, manifest = fixture()
        for path in self.authority_paths(manifest):
            with self.subTest(path=path):
                self.assertFalse(verify_image(elf, self.replace_path(manifest, path, bool))["accepted"], path)
        for i in range(len(manifest["fixups"])):
            with self.subTest(signed=i):
                changed = self.replace_path(manifest, ("fixups", i, "signed"), int)
                self.assertFalse(verify_image(elf, changed)["accepted"])

    def test_nullable_fixup_targets_do_not_accept_numeric_type_aliases(self):
        elf, manifest = fixture()
        for i, f in enumerate(manifest["fixups"]):
            if f["target_rva"] is None:
                for value in (False, 0.0):
                    with self.subTest(fixup=i, value=value):
                        changed = copy.deepcopy(manifest)
                        changed["fixups"][i]["target_rva"] = value
                        self.assertFalse(verify_image(elf, changed)["accepted"])

    def test_untrusted_debug_values_remain_unused(self):
        elf, manifest = fixture()
        for value in (None, True, 0.0, "forged", [False, {"claim": "safe"}]):
            with self.subTest(value=value):
                changed = copy.deepcopy(manifest)
                changed["operations"] = changed["stats"] = value
                self.assertTrue(verify_image(elf, changed)["accepted"])

    def test_RX_file_memory_size_and_EOF_extent_are_closed(self):
        elf, manifest = fixture()
        changed = bytearray(elf)
        struct.pack_into("<Q", changed, 160, manifest["text_size"] + 4)
        self.assertFalse(verify_image(bytes(changed), manifest)["accepted"])
        self.assertFalse(verify_image(elf + bytes(4), manifest)["accepted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
