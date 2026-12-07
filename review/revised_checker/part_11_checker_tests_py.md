# R1 revised checker: native_owner/checker_tests.py

Part 11; payload lines 295–396. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 21900; source SHA-256: `58325592163c5c5ff3bcf36d859c79aa46c4334812e4fe4a2900854668d0f45a`.

Payload encoding: utf-8; payload bytes in this part: 5437; payload SHA-256: `ca08c3a0b7c46828f13531bae585e4b652175d2216122931b389c70bad195245`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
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
<!-- PAYLOAD END -->
````
