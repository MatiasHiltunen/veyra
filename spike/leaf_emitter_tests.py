"""Emitter-only checks for the declared leaf16-v1 recipe and legacy stability.

No native decoder/checker is imported here. The separate checker and execution
gates establish native behavior; these checks cover selection, source rejection,
streaming commitment and compatibility with the retained R13 artifacts.
"""
from __future__ import annotations

import json
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch

from spike import emitter


ROOT = Path(__file__).resolve().parents[1]


def source(k=240, b=256, bank="bank0", body=None, suffix="entry leaf16-v1"):
    body = body or "carry a arg0\ncarry b arg1\nadd a a b\nreturn a\n"
    return ("veyra-spike 1\n"
            f"declare main {bank} cleanup_credit {k} ceiling {b} {suffix}\n"
            f"fn main\n{body}end\n")


class LeafEmitterTests(unittest.TestCase):
    def test_retained_r13_sources_are_byte_and_metadata_identical(self):
        # Historical accepted output, rather than a second current compiler
        # invocation, pins the compatibility expectation for all twelve cases.
        with tarfile.open(ROOT / "reports/R13_EXECUTION_EVIDENCE.tar.gz") as archive:
            names = sorted(n for n in archive.getnames()
                           if n.startswith("veyra/") and n.endswith("/source.veyra"))
            self.assertEqual(len(names), 12)
            for name in names:
                with self.subTest(source=name):
                    base = name.removesuffix("source.veyra")
                    art = emitter.compile_source(archive.extractfile(name).read().decode())
                    self.assertEqual(art.elf, archive.extractfile(base + "image.elf").read())
                    self.assertEqual(art.manifest, json.load(archive.extractfile(base + "manifest.json")))
                    self.assertEqual(art.stats, json.load(archive.extractfile(base + "stats.json")))

    def test_selection_is_explicit_and_versioned(self):
        ordinary = emitter.compile_source(source(suffix=""))
        leaf = emitter.compile_source(source())
        self.assertNotIn("entry_recipe", ordinary.manifest["functions"][0])
        self.assertEqual(leaf.manifest["functions"][0]["entry_recipe"], "leaf16-v1")
        self.assertEqual(ordinary.stats["text_bytes"] - leaf.stats["text_bytes"], 24)

    def test_exact_headroom_boundaries_and_f_fixed(self):
        for k in (0, 16, 240, 65504, 65520, 65536, 1048576):
            with self.subTest(K=k):
                art = emitter.compile_source(source(k, k + 16))
                f = art.manifest["functions"][0]
                self.assertEqual((f["F"], f["K"], f["E"], f["B"]), (16, k, k + 16, k + 16))
                self.assertEqual(f["body_start"] - f["start"], 32 if k + 16 < 65536 else 36)

    def test_serialization_versions_emit_same_leaf_bytes(self):
        for k in (240, 65520, 1048576):
            with self.subTest(K=k):
                a = emitter.compile_source(source(k, k + 16), manifest_version=1)
                b = emitter.compile_source(source(k, k + 16), manifest_version=2)
                self.assertEqual(a.elf, b.elf)
                self.assertEqual(a.stats, b.stats)
                self.assertTrue(all(not f["kind"].startswith(("frame_F_", "headroom_E_"))
                                    for f in a.manifest["fixups"]))
                self.assertEqual(a.stats["patch_writes"], len(a.manifest["fixups"]))

    def test_rejects_all_forbidden_body_operations(self):
        for operation in ("local data 8", "store data 0 a", "load a data 0",
                          "call a main a a", "callref a dispatch 0 a a"):
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(emitter.CompileError, "leaf16-v1 permits no"):
                    emitter.compile_source(source(body=f"carry a arg0\n{operation}\nreturn a\n"))

    def test_rejects_non_bank0_selection(self):
        for bank in ("bank4", "bank8"):
            with self.subTest(bank=bank):
                with self.assertRaisesRegex(emitter.CompileError, "leaf16-v1 requires bank0"):
                    emitter.compile_source(source(bank=bank))

    def test_rejects_unknown_recipe_or_selector(self):
        for suffix in ("entry leaf16-v2", "entry guarded-v1", "recipe leaf16-v1", "entry null"):
            with self.subTest(suffix=suffix):
                with self.assertRaisesRegex(emitter.CompileError, "unknown entry recipe"):
                    emitter.compile_source(source(suffix=suffix))

    def test_rejects_insufficient_ceiling_and_bad_credit(self):
        for k, b in ((240, 240), (1048576, 1048576), (1, 256), (1048592, 2097152)):
            with self.subTest(K=k, B=b):
                with self.assertRaises(emitter.CompileError):
                    emitter.compile_source(source(k, b))

    def test_mixed_module_preserves_per_function_selection(self):
        text = ("veyra-spike 1\n"
                "declare main bank4 cleanup_credit 32 ceiling 128\n"
                "declare leaf bank0 cleanup_credit 16 ceiling 32 entry leaf16-v1\n"
                "table dispatch ceiling 32 = leaf\n"
                "fn main\ncarry a arg0\ncarry b arg1\ncall a leaf a b\n"
                "callref a dispatch 0 a b\nreturn a\nend\n"
                "fn leaf\ncarry a arg0\ncarry b arg1\nadd a a b\nreturn a\nend\n")
        art = emitter.compile_source(text)
        main, leaf = art.manifest["functions"]
        self.assertNotIn("entry_recipe", main)
        self.assertEqual(leaf["entry_recipe"], "leaf16-v1")
        self.assertEqual([c["kind"] for c in main["calls"]], ["direct", "indirect"])

    def test_entry_commits_before_first_body_statement(self):
        original = emitter._Source.__iter__
        instance = emitter._Emitter()
        visits = []

        def watch(stream):
            for line, tokens in original(stream):
                if tokens[0] == "carry" and not visits:
                    # The body has not been handed to the emitter yet.
                    self.assertEqual(len(instance.text), 32)
                    self.assertEqual(instance.current["body_start"], 4096 + 32)
                visits.append(line) if tokens[0] == "carry" else None
                yield line, tokens

        with patch.object(emitter._Source, "__iter__", watch):
            instance.parse(source())
        art = instance.finalize()
        self.assertEqual(len(visits), 2)
        self.assertEqual(art.stats["source_body_traversals"], 1)
        self.assertEqual(art.stats["source_body_replays"], 0)
        self.assertTrue(all(count == 1 for count in art.stats["source_line_visits"].values()))


if __name__ == "__main__":
    unittest.main()
