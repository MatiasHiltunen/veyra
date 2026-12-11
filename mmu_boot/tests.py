"""Independent R6 image, admission, decoder and pinned-QEMU execution gate.

Cases, instruction coordinates and constants were transcribed from the frozen
mmu_boot/CONTRACT.md before reading the new emitter/checker. Existing R3/R4
emitters only provide precompiled import inputs. QEMU observations are compared
with the separate source/resource evaluator, including the complete arena.
--without-qemu explicitly records omitted execution evidence.
"""
from __future__ import annotations

import argparse
import copy
from functools import lru_cache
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

from mmu_boot import admission, checker, emitter, oracle, run_qemu
from call_module import emitter as module_emitter
from native_owner import emitter as owner_emitter

U64 = (1 << 64) - 1
ENTRY, VECTORS, RO, ARENA = 0x40200000, 0x40200800, 0x40201000, 0x40202000
TABLES, FLOOR, STACK_TOP = 0x40203000, 0x40300200, 0x40304000
TEXT_OFFSET, RO_OFFSET, DATA_OFFSET, TABLES_OFFSET = 4096, 8192, 12288, 16384
ELF_SIZE = 28672
NOP, BRK55 = 0xD503201F, 0xD4200AA0
RX, RO_XN, RW_XN = 0x0040000000000783, 0x0060000000000783, 0x0060000000000703
CONTROLS = dict(sctlr=0x30D80819, mair=0x44, tcr=0x80A03020, ttbr0=TABLES, ttbr1=0)
PROBES = ("none", "text_write", "ro_write", "table_write", "data_exec", "ro_exec", "unmapped_read")
QEMU = None
QEMU_OUTPUT = ROOT / "results" / "qemu"
RUN_QEMU = True

LABEL_INDICES = {
    "entry": 0, "enable_write": 48, "after_enable": 50, "mmu_live": 55,
    "probe": 55, "probe_op": 57, "arguments": 59, "call_import": 73,
    "after_call": 74, "report_return": 82, "report_platform": 91,
    "exception": 100, "report_exception": 104, "park": 113, "code_end": 115,
    "import_start": 256, "import_caller": 390, "vector_base": 512,
}
DEFAULTS = dict(N=8, K=64, owner_B=128, B=176, mask=165,
                index=2, offset=1, delta=2, stack_extent=15872, probe="none")


def source(**kwargs):
    v = dict(DEFAULTS)
    v.update(kwargs)
    return ("veyra-mmu-boot 1\nplatform a53-qemu-9.2-mmu-nc\n"
            f"import module slots {v['N']} bytes {v['K']} owner_ceiling {v['owner_B']} ceiling {v['B']}\n"
            f"arena mask {v['mask']}\narguments index {v['index']} offset {v['offset']} delta {v['delta']}\n"
            f"stack_extent {v['stack_extent']}\nprobe {v['probe']}\nfn boot\n"
            "enable_mmu\ncall module\nreport\nend\n")


@lru_cache(maxsize=256)
def imported(N, K, owner_B, B):
    own_source = (f"veyra-owner-spike 1\ndeclare main slots {N} bytes {K} cleanup_credit 16 ceiling {owner_B}\n"
                  "fn main\ntake\nview\nptr\nspill_view\nspill_ptr\noverwrite_offset 65535\n"
                  "call_clobber\nreload_view\nreload_ptr\nread\nend_view\nput\ncleanup\nreturn\nend\n")
    module_source = (f"veyra-call-spike 1\nimport owner slots {N} bytes {K} ceiling {owner_B}\n"
                     f"declare main bank4 cleanup_credit {owner_B} ceiling {B}\nfn main\n"
                     "carry delta arg3\ncall owner\nadd_result delta\nreturn\nend\n")
    own = owner_emitter.compile_source(own_source)
    module = module_emitter.compile_source(module_source, own.elf, own.manifest)
    return own_source, module_source, module


def fixture(**kwargs):
    values = dict(DEFAULTS)
    values.update(kwargs)
    text = source(**values)
    own_source, module_source, module = imported(values["N"], values["K"], values["owner_B"], values["B"])
    artifact = emitter.compile_source(text, module.elf, module.manifest)
    return text, module_source, own_source, module, artifact, admission.ExpectedMMU(**values)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pc(index):
    return ENTRY + index * 4


def word(data, index):
    return struct.unpack_from("<I", data, TEXT_OFFSET + index * 4)[0]


def u64(data, at):
    return struct.unpack_from("<Q", data, at)[0]


def put_word(data, index, value):
    out = bytearray(data)
    struct.pack_into("<I", out, TEXT_OFFSET + index * 4, value)
    return bytes(out)


def put_u64(data, at, value):
    out = bytearray(data)
    struct.pack_into("<Q", out, at, value)
    return bytes(out)


def put_u32(data, at, value):
    out = bytearray(data)
    struct.pack_into("<I", out, at, value)
    return bytes(out)


def mov16(data, index, value):
    return put_word(data, index, (word(data, index) & ~(0xFFFF << 5)) | (value << 5))


def reg(data, index, name, value):
    shift = {"rd": 0, "rn": 5, "rm": 16, "rt2": 10}[name]
    return put_word(data, index, (word(data, index) & ~(31 << shift)) | (value << shift))


def branch(index, target, link=False):
    return (0x94000000 if link else 0x14000000) | ((target - index) & 0x3FFFFFF)


def change_fixup(manifest, index, target_label):
    out = copy.deepcopy(manifest)
    f = next(f for f in out["fixups"] if f["site_va"] == pc(index))
    f["target"] = target_label
    f["target_va"] = pc(LABEL_INDICES[target_label])
    f["value"] = f["target_va"] - f["site_va"]
    return out


def authority_paths(value, path=()):
    if type(value) in (int, bool):
        yield path, value
    elif type(value) is dict:
        for key, child in value.items():
            if key not in ("operations", "stats"):
                yield from authority_paths(child, path + (key,))
    elif type(value) is list:
        for i, child in enumerate(value):
            yield from authority_paths(child, path + (i,))


def replace_path(value, path, replacement):
    out = copy.deepcopy(value)
    at = out
    for key in path[:-1]:
        at = at[key]
    at[path[-1]] = replacement
    return out


def initial_arena(N, K, mask):
    """Independent direct transcription of the frozen loaded-data contract."""
    extent = 16 + 16 * N + N * (16 + K)
    out = bytearray(extent)
    struct.pack_into("<QQ", out, 0, 1, 0)
    for j in range(N):
        header = 16 + 16 * N + j * (16 + K)
        owning_slot = N - 1 - j
        struct.pack_into("<QQ", out, header, (mask >> owning_slot) & 1, 0)
        out[header + 16:header + 16 + K] = bytes((j * 37 + t * 13 + 0x40) & 255 for t in range(K))
    for i in range(N):
        full = (mask >> i) & 1
        pointer = ARENA + 16 + 16 * N + (N - 1 - i) * (16 + K) + 16
        struct.pack_into("<QQ", out, 16 + 16 * i, full, pointer if full else 0xDEADBEEFCAFEBABE)
    return bytes(out)


def implementation_hashes():
    names = ("mmu_boot/CONTRACT.md", "mmu_boot/emitter.py", "mmu_boot/checker.py", "mmu_boot/admission.py",
             "mmu_boot/oracle.py", "mmu_boot/run_qemu.py", "mmu_boot/tests.py", "boot/run_qemu.py",
             "call_module/checker.py", "call_module/admission.py", "call_module/oracle.py",
             "native_owner/checker.py", "native_owner/native_flow.py", "native_owner/oracle.py", "spike/checker.py")
    return {name: sha((REPO / name).read_bytes()) for name in names}


class MMUBootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.module_source, cls.owner_source, cls.module, cls.artifact, cls.expected = fixture()
        cls.elf, cls.manifest = cls.artifact.elf, cls.artifact.manifest
        cls.hashes = implementation_hashes()
        cls.shapes, cls.mutations, cls.native_cases, cls.positive_controls = [], [], [], []
        cls.authority_counts = dict(float_rejections=0, bool_rejections=0, signed_integer_rejections=0)

    def compile(self, text):
        return emitter.compile_source(text, self.module.elf, self.module.manifest)

    def reject_image(self, name, data, manifest=None, category="closed_recipe"):
        verdict = checker.verify_image(data, self.manifest if manifest is None else manifest)
        case = dict(name=name, category=category, elf_sha256=sha(data),
                    accepted=verdict.get("accepted"), reasons=verdict.get("reasons", []))
        type(self).mutations.append(case)
        self.assertIs(case["accepted"], False, case)
        self.assertTrue(case["reasons"], case)

    def assert_artifact(self, artifact, module, expected):
        data, m = artifact.elf, artifact.manifest
        self.assertEqual(len(data), ELF_SIZE)
        self.assertEqual((m["entry"], m["text_address"], m["text_offset"], m["text_size"]),
                         (ENTRY, ENTRY, TEXT_OFFSET, 4096))
        self.assertEqual((m["ro_address"], m["ro_offset"], m["ro_size"]), (RO, RO_OFFSET, 4096))
        self.assertEqual((m["data_address"], m["data_offset"], m["data_size"]), (ARENA, DATA_OFFSET, 4096))
        self.assertEqual((m["tables_address"], m["tables_offset"], m["tables_size"]), (TABLES, TABLES_OFFSET, 12288))
        self.assertEqual((m["stack_floor"], m["stack_top"], m["vector_base"], m["vector_size"]),
                         (FLOOR, STACK_TOP, VECTORS, 2048))
        self.assertEqual(m["initial_sp"], FLOOR + expected.stack_extent)
        self.assertEqual(m["labels"], {name: pc(i) for name, i in LABEL_INDICES.items()})
        self.assertEqual(len(m["fixups"]), 24)
        self.assertEqual([f["site_va"] for f in m["fixups"]], sorted(f["site_va"] for f in m["fixups"]))
        self.assertEqual(len({f["site_va"] for f in m["fixups"]}), 24)
        self.assertTrue(all(set(f) == {"kind", "section", "offset", "site_va", "target", "target_va",
                                      "mask", "signed", "scale", "min", "max", "value"} for f in m["fixups"]))
        self.assertEqual(data[TEXT_OFFSET + 1024:TEXT_OFFSET + 1704], module.elf[4096:4776])
        self.assertEqual(m["module_manifest"], module.manifest)
        reports = bytearray(4096)
        for offset, text in ((0, b"VEYRA-R6 RETURN\n"), (32, b"VEYRA-R6 PLATFORM\n"),
                             (64, b"VEYRA-R6 EXCEPTION\n")):
            reports[offset:offset + len(text)] = text
        for offset, status in ((128, 0), (144, 1), (160, 2)):
            struct.pack_into("<QQ", reports, offset, 0x20026, status)
        self.assertEqual(data[RO_OFFSET:DATA_OFFSET], bytes(reports))
        for i in range(16):
            index = 512 + 32 * i
            self.assertEqual(word(data, index), branch(index, 100))
            self.assertTrue(all(word(data, j) == NOP for j in range(index + 1, index + 32)))
        self.assertTrue(all(word(data, i) == NOP for i in list(range(115, 256)) + list(range(426, 512))))
        l1 = [0] * 512
        l2 = [0] * 512
        l3 = [0] * 512
        l1[1], l2[1] = 0x40204003, 0x40205003
        for index, flags in ((0, RX), (1, RO_XN), (2, RW_XN), (3, RO_XN), (4, RO_XN), (5, RO_XN),
                             (256, RW_XN), (257, RW_XN), (258, RW_XN), (259, RW_XN)):
            l3[index] = (ENTRY + index * 4096) | flags
        self.assertEqual(data[TABLES_OFFSET:], struct.pack("<1536Q", *(l1 + l2 + l3)))
        arena = initial_arena(expected.N, expected.K, expected.mask)
        self.assertEqual(data[DATA_OFFSET:DATA_OFFSET + len(arena)], arena)
        self.assertEqual(data[DATA_OFFSET + len(arena):DATA_OFFSET + 0xF00], bytes(0xF00 - len(arena)))
        self.assertEqual(data[DATA_OFFSET + 0xF00:DATA_OFFSET + 0xF08], struct.pack("<II", NOP, BRK55))
        self.assertEqual(data[DATA_OFFSET + 0xF08:TABLES_OFFSET], bytes(0xF8))
        verdict = admission.verify_for_interface(data, m, expected)
        self.assertIs(verdict.get("accepted"), True, verdict)
        stats = artifact.stats
        self.assertEqual((stats["source_stream_iterations"], stats["source_body_entries"],
                          stats["source_operations_emitted"]), (1, 1, 3))
        self.assertEqual((stats["patch_writes"], stats["fixup_count"]), (24, 24))
        self.assertTrue(all(n == 1 for n in stats["source_line_visits"].values()))
        for key in ("source_seek_calls", "source_body_replays", "finalizer_source_reads",
                    "retained_body_ast_nodes", "retained_source_body_text_bytes",
                    "optimizer_passes", "external_subprocess_invocations"):
            self.assertEqual(stats["declared_architecture"][key], 0, key)

    def test_all_128_static_owner_shapes(self):
        for n in range(1, 9):
            for k in range(16, 257, 16):
                with self.subTest(N=n, K=k):
                    text, _, _, module, artifact, expected = fixture(N=n, K=k, mask=(1 << n) - 1, index=n - 1, offset=k - 8)
                    self.assert_artifact(artifact, module, expected)
                    type(self).shapes.append(dict(N=n, K=k, source_sha256=sha(text.encode()), elf_sha256=sha(artifact.elf),
                        manifest_sha256=sha(json.dumps(artifact.manifest, sort_keys=True).encode())))
        self.assertEqual(len(type(self).shapes), 128)

    def test_forward_only_source_and_precompiled_import(self):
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
             mock.patch.object(subprocess, "Popen", side_effect=AssertionError("production subprocess")), \
             mock.patch.object(owner_emitter, "compile_source", side_effect=AssertionError("owner source replay")), \
             mock.patch.object(module_emitter, "compile_source", side_effect=AssertionError("caller source replay")):
            artifact = self.compile(self.text)
        self.assertEqual(len(streams), 1)
        self.assertEqual((streams[0].iterations, streams[0].visits), (1, self.text.count("\n")))
        self.assertEqual(artifact.elf, self.elf)

    def test_comments_hex_physical_lines_and_source_caps(self):
        commented = "\n# preamble\n" + "\n".join(x + " # note" for x in self.text.splitlines()) + "\n# tail\n"
        self.assertEqual(self.compile(commented).elf, self.elf)
        hexadecimal = self.text.replace("slots 8 bytes 64", "slots 0x8 bytes 0x40").replace("mask 165", "mask 0xa5")
        self.assertEqual(self.compile(hexadecimal).elf, self.elf)
        crlf = self.text.replace("\n", "\r\n")
        self.assertEqual(self.compile(crlf).elf, self.elf)
        self.assertEqual(oracle.parse_source(crlf), oracle.parse_source(self.text))
        exact_lines = self.text + "\n" * (16384 - self.text.count("\n"))
        exact_line = self.text + "#" + "x" * 16382 + "\n"
        remain = 1048576 - len(self.text.encode())
        whole, tail = divmod(remain, 16384)
        exact_bytes = self.text + ("#" + "x" * 16382 + "\n") * whole
        exact_bytes += "#" + "x" * (tail - 1) if tail else ""
        self.assertEqual(len(exact_bytes.encode()), 1048576)
        for text in (exact_lines, exact_line, exact_bytes):
            self.assertEqual(self.compile(text).elf, self.elf)
            self.assertEqual(oracle.parse_source(text), oracle.parse_source(self.text))
        oversized = (exact_lines + "\n", self.text + "#" + "x" * 16383 + "\n", exact_bytes + "x", exact_bytes[:-1] + "é")
        separators = tuple(self.text.replace("\n", sep) for sep in ("\r", "\u2028"))
        for text in oversized + separators:
            for parse in (self.compile, oracle.parse_source):
                with self.subTest(parser=parse.__name__, length=len(text.encode())):
                    with self.assertRaises((ValueError, TypeError)):
                        parse(text)

    def test_invalid_source_order_bounds_and_import_mismatch(self):
        invalid = [self.text.replace(line + "\n", "") for line in
                   ("probe none", "arena mask 165", "enable_mmu", "call module", "report", "end")]
        invalid += [self.text.replace("enable_mmu\ncall module", "call module\nenable_mmu"),
                    self.text.replace("report\n", "report\nreport\n"), self.text + "fn boot\n",
                    source(probe="resume"), source(mask=256), source(mask=-1), source(index=-1), source(offset=U64 + 1),
                    source(delta=U64 + 1), source(stack_extent=1), source(stack_extent=15888),
                    source(N=0), source(N=9), source(K=15), source(K=272), source(owner_B=112),
                    source(owner_B=129), source(B=160), source(B=16777232), source(B=177),
                    source(N=7, mask=127), source(K=48), source(owner_B=144, B=192),
                    self.text.replace("index 2", "index true"), self.text.replace("offset 1", "offset 1.0"),
                    self.text.replace("a53-qemu-9.2-mmu-nc", "a53-qemu-9.2-pre-mmu")]
        for text in invalid:
            with self.subTest(source=text):
                with self.assertRaises((ValueError, TypeError)):
                    self.compile(text)

    def test_elf_container_boundaries(self):
        variants = [
            ("interior_entry", put_u64(self.elf, 24, ENTRY + 4)),
            ("section_table_present", put_u64(self.elf, 40, 288)),
            ("trailing_bytes", self.elf + bytes(8)), ("truncated_tables", self.elf[:-1]),
            ("unexplained_file_padding", put_u32(self.elf, 288, 1)),
        ]
        for segment in range(4):
            p = 64 + 56 * segment
            variants.extend((
                (f"segment{segment}_memsz_tail", put_u64(self.elf, p + 40, u64(self.elf, p + 40) + 4096)),
                (f"segment{segment}_pa_disagrees", put_u64(self.elf, p + 24, u64(self.elf, p + 24) + 4096)),
                (f"segment{segment}_file_shift", put_u64(self.elf, p + 8, u64(self.elf, p + 8) + 4)),
                (f"segment{segment}_bad_alignment", put_u64(self.elf, p + 48, 16)),
            ))
        variants += [("text_RWX", put_u32(self.elf, 68, 7)), ("arena_RX", put_u32(self.elf, 180, 5)),
                     ("tables_RW", put_u32(self.elf, 236, 6)),
                     ("text_in_reserved_DTB", put_u64(put_u64(self.elf, 80, 0x40000000), 88, 0x40000000))]
        for name, data in variants:
            self.reject_image(name, data, category="container")

    def test_all_table_entries_and_effective_permissions(self):
        l3 = TABLES_OFFSET + 8192
        variants = [
            ("L1_extra_parent", TABLES_OFFSET, 0x40204003),
            ("L1_root_above_IPS", TABLES_OFFSET + 8, 0x140204003),
            ("L1_root_into_DTB", TABLES_OFFSET + 8, 0x40000003),
            ("L1_block_instead_of_table", TABLES_OFFSET + 8, 0x40000701),
            ("L2_wrong_child", TABLES_OFFSET + 4096 + 8, 0x40203003),
            ("L2_extra_parent", TABLES_OFFSET + 4096 + 16, 0x40205003),
            ("L1_PXNTable", TABLES_OFFSET + 8, 0x40204003 | (1 << 59)),
            ("L2_APTable", TABLES_OFFSET + 4096 + 8, 0x40205003 | (1 << 61)),
            ("alias_of_text", l3 + 6 * 8, u64(self.elf, l3)),
            ("writable_alias_of_text", l3 + 6 * 8, ENTRY | RW_XN),
            ("mapped_stack_top_guard", l3 + 260 * 8, STACK_TOP | RW_XN),
            ("last_unused_L3_entry", l3 + 511 * 8, (ENTRY + 511 * 4096) | RW_XN),
        ]
        for index in (0, 1, 2, 3, 4, 5, 256, 257, 258, 259):
            at, original = l3 + index * 8, u64(self.elf, l3 + index * 8)
            for label, change in (("AF_clear", -(1 << 10)), ("EL0_access", 1 << 6),
                                  ("nonzero_AttrIndx", 1 << 2), ("globality_changed", 1 << 11),
                                  ("UXN_clear", -(1 << 54)), ("contiguous", 1 << 52)):
                value = original + change
                variants.append((f"leaf{index}_{label}", at, value))
        variants += [("text_writable", l3, u64(self.elf, l3) & ~(1 << 7)),
                     ("text_PXN", l3, u64(self.elf, l3) | (1 << 53)),
                     ("arena_read_only", l3 + 16, u64(self.elf, l3 + 16) | (1 << 7)),
                     ("arena_PXN_clear", l3 + 16, u64(self.elf, l3 + 16) & ~(1 << 53)),
                     ("RO_PXN_clear", l3 + 8, u64(self.elf, l3 + 8) & ~(1 << 53)),
                     ("table_writable", l3 + 24, u64(self.elf, l3 + 24) & ~(1 << 7)),
                     ("wrong_identity_output", l3 + 16, (ARENA + 4096) | RW_XN)]
        for name, at, value in variants:
            self.reject_image(name, put_u64(self.elf, at, value), category="translation_table")

    def test_exact_controls_maintenance_and_resident_context(self):
        variants = [
            ("unmasked_entry", put_word(self.elf, 0, (word(self.elf, 0) & ~(15 << 8)) | (14 << 8))),
            ("FP_nonzero_entry", mov16(self.elf, 21, 1)),
            ("CurrentEL_check_wrong", put_word(self.elf, 2, word(self.elf, 2) ^ (1 << 10))),
            ("VBAR_unaligned", mov16(self.elf, 10, 0x804)),
            ("FP_trap_disabled", reg(self.elf, 14, "rd", 9)),
            ("SP_floor_off_by_16", mov16(self.elf, 16, (FLOOR + DEFAULTS["stack_extent"] - 16) & 0xFFFF)),
            ("floor_reserve_removed", mov16(self.elf, 19, 0)),
            ("floor_wrong_register", reg(self.elf, 19, "rd", 27)),
            ("MAIR_device", mov16(self.elf, 22, 0)),
            ("MAIR_cacheable", mov16(self.elf, 22, 0xFF)),
            ("TCR_T0SZ_wrong", mov16(self.elf, 27, 0x3021)),
            ("TCR_walk_cacheable", mov16(self.elf, 27, 0x3120)),
            ("TCR_TG1_reserved", mov16(self.elf, 28, 0x00A0)),
            ("TCR_TTBR1_enabled", mov16(self.elf, 28, 0x8020)),
            ("TCR_IPS_expanded", mov16(self.elf, 29, 1)),
            ("TTBR0_wrong_root", mov16(self.elf, 32, 0x4000)),
            ("TTBR1_nonzero_source", reg(self.elf, 37, "rd", 9)),
            ("SCTLR_M_clear", mov16(self.elf, 44, 0x0818)),
            ("SCTLR_A_set", mov16(self.elf, 44, 0x081B)),
            ("SCTLR_C_set", mov16(self.elf, 44, 0x081D)),
            ("SCTLR_I_set", mov16(self.elf, 44, 0x1819)),
            ("SCTLR_WXN_clear", mov16(self.elf, 45, 0x30D0)),
            ("SCTLR_RES1_missing", mov16(self.elf, 45, 0x30C8)),
            ("SCTLR_reset_OR_M", mov16(mov16(self.elf, 44, 0x0839), 45, 0x00C5)),
            ("enable_wrong_register", reg(self.elf, 48, "rd", 10)),
            ("after_enable_wrong_readback", reg(self.elf, 50, "rd", 18)),
            ("call_skips_import_guard", put_word(self.elf, 73, branch(73, 408, True))),
            ("argument_pointer_shifted_to_slot_array", mov16(self.elf, 59, 0x2010)),
            ("argument_pointer_into_slot_payload", mov16(self.elf, 59, 0x2018)),
            ("preserved_result_wrong", reg(self.elf, 74, "rm", 1)),
        ]
        for index in (0, 13, 15, 26, 31, 36, 37, 38, 39, 40, 41, 42, 43, 48, 49):
            variants.append((f"required_instruction_{index}_removed", put_word(self.elf, index, NOP)))
        swapped = put_word(put_word(self.elf, 40, word(self.elf, 42)), 42, word(self.elf, 40))
        variants.append(("TLBI_completion_order_swapped", swapped))
        for name, data in variants:
            self.reject_image(name, data, category="control_recipe")
        self.reject_image("coordinated_call_bypasses_owner", put_word(self.elf, 73, branch(73, 82, True)),
                          change_fixup(self.manifest, 73, "report_return"), "control_recipe")

    def test_final_import_is_rechecked_after_relocation(self):
        variants = [
            ("caller_E_understates_credit", mov16(self.elf, 390, 48)),
            ("caller_F_understates_frame", mov16(self.elf, 397, 32)),
            ("caller_ret_uses_FP", reg(self.elf, 424, "rn", 29)),
            ("caller_add_without_overflow_flags", put_word(self.elf, 412, word(self.elf, 412) & ~(1 << 29))),
            ("caller_BL_escapes_import", put_word(self.elf, 409, branch(409, 82, True))),
            ("caller_BL_owner_interior", put_word(self.elf, 409, branch(409, 257, True))),
            ("owner_first_instruction_NOP", put_word(self.elf, 256, NOP)),
            ("owner_ADRP_not_relocation_safe", put_word(self.elf, 256, 0x90000000)),
            ("import_padding_executes_BRK", put_word(self.elf, 426, BRK55)),
        ]
        for name, data in variants:
            self.reject_image(name, data, category="final_import")
        m = copy.deepcopy(self.manifest)
        m["module_manifest"]["fixups"][0]["value"] += 16
        self.reject_image("nested_fixup_disagrees_with_final_bytes", self.elf, m, "final_import")
        # A supplied original digest/verdict in ignored diagnostics cannot repair final bytes.
        m = copy.deepcopy(self.manifest)
        m["stats"] = dict(original_elf=self.module.elf.hex(), sha256=sha(self.module.elf), accepted=True)
        self.reject_image("original_artifact_cannot_replace_final_import", variants[0][1], m, "final_import")

    def test_loaded_typed_arena_is_derived_from_actual_bytes(self):
        n, k = DEFAULTS["N"], DEFAULTS["K"]
        buffer7 = 16 + 16 * n + 7 * (16 + k)
        buffer6 = 16 + 16 * n + 6 * (16 + k)
        pointer0 = u64(self.elf, DATA_OFFSET + 24)
        variants = [
            ("array_not_live", 0, 0), ("array_already_released", 8, 1),
            ("slot_tag_not_boolean", 16, 2), ("slot_ptr_interior", 24, pointer0 + 1),
            ("slot_ptr_into_RO", 24, RO), ("slot_ptr_wrap", 24, U64 - 7),
            ("duplicate_owner", 24 + 2 * 16, pointer0),
            ("live_buffer_missing", buffer7, 0), ("live_buffer_released", buffer7 + 8, 1),
            ("unowned_buffer_live", buffer6, 1), ("empty_ignored_bits_noncanonical", 24 + 16, 0),
            ("payload_initialization_changed", buffer7 + 16, 0),
            ("unexplained_arena_tail", 0xE00, 1),
        ]
        for name, offset, value in variants:
            self.reject_image(name, put_u64(self.elf, DATA_OFFSET + offset, value), category="loaded_arena")
        self.reject_image("execute_fixture_changed", put_u32(self.elf, DATA_OFFSET + 0xF00, BRK55), category="loaded_arena")
        m = copy.deepcopy(self.manifest)
        m["mask"] ^= 1
        self.reject_image("metadata_mask_cannot_create_owner", self.elf, m, "loaded_arena")

    def test_vectors_fault_paths_and_semihost_data(self):
        for slot in range(16):
            i = 512 + 32 * slot
            self.reject_image(f"vector_{slot}_parks_without_reporting", put_word(self.elf, i, branch(i, 113)),
                              change_fixup(self.manifest, i, "park"), "vector")
        for index in (100, 101, 102, 103):
            self.reject_image(f"fault_capture_{index}_wrong_register", reg(self.elf, index, "rd", 9), category="fault_capture")
        for start in (82, 91, 104):
            self.reject_image(f"report_{start}_file_semihost_operation", mov16(self.elf, start, 5), category="terminal")
            self.reject_image(f"report_{start}_non_semihost_trap", put_word(self.elf, start + 3, 0xD4400000), category="terminal")
        self.reject_image("terminal_wait_removed", put_word(self.elf, 113, NOP), category="terminal")
        self.reject_image("vector_tail_contains_trap", put_word(self.elf, 1023, BRK55), category="terminal")
        self.reject_image("exception_exit_success", put_u64(self.elf, RO_OFFSET + 168, 0), category="static_data")
        self.reject_image("wrong_semihost_reason", put_u64(self.elf, RO_OFFSET + 128, 0x20025), category="static_data")
        self.reject_image("unexplained_RO_tail", put_u64(self.elf, RO_OFFSET + 0xF00, 1), category="static_data")
        for probe in PROBES[1:]:
            _, _, _, _, artifact, _ = fixture(probe=probe)
            self.reject_image(f"probe_{probe}_removed", put_word(artifact.elf, 57, NOP), artifact.manifest, "fault_probe")

    def test_strict_manifest_authority_and_closed_schema(self):
        paths = list(authority_paths(self.manifest))
        self.assertGreater(len(paths), 300)
        for path, value in paths:
            if type(value) is int:
                with self.subTest(path=path, kind="float"):
                    self.assertIs(checker.verify_image(self.elf, replace_path(self.manifest, path, float(value)))["accepted"], False)
                    type(self).authority_counts["float_rejections"] += 1
                if value in (0, 1):
                    with self.subTest(path=path, kind="bool"):
                        self.assertIs(checker.verify_image(self.elf, replace_path(self.manifest, path, bool(value)))["accepted"], False)
                        type(self).authority_counts["bool_rejections"] += 1
            else:
                with self.subTest(path=path, kind="integer_signed"):
                    self.assertIs(checker.verify_image(self.elf, replace_path(self.manifest, path, int(value)))["accepted"], False)
                    type(self).authority_counts["signed_integer_rejections"] += 1
        for key in ("format", "platform", "probe"):
            self.reject_image("wrong_metadata_type_" + key, self.elf, replace_path(self.manifest, (key,), 0), "metadata")
        for key in ("N", "module_manifest", "labels", "fixups", "ttbr0"):
            m = copy.deepcopy(self.manifest)
            del m[key]
            self.reject_image("missing_" + key, self.elf, m, "metadata")
        m = copy.deepcopy(self.manifest)
        m["mappings"] = [{"safe": True}]
        self.reject_image("unsupported_mapping_assertions", self.elf, m, "metadata")
        for label in ("enable_write", "import_caller", "exception", "vector_base"):
            m = copy.deepcopy(self.manifest)
            m["labels"][label] += 4
            self.reject_image("label_shift_" + label, self.elf, m, "metadata")
        m = copy.deepcopy(self.manifest)
        m["fixups"][0]["mask"] ^= 1
        self.reject_image("fixup_authorizes_opcode_bit", self.elf, m, "metadata")
        m = copy.deepcopy(self.manifest)
        m["fixups"].append(copy.deepcopy(m["fixups"][0]))
        self.reject_image("duplicate_fixup", self.elf, m, "metadata")

    def test_external_expected_interface_and_ignored_diagnostics(self):
        variations = dict(N=7, K=48, owner_B=144, B=192, mask=164, index=3,
                          offset=2, delta=3, stack_extent=15856, probe="text_write")
        for key, value in variations.items():
            values = dict(DEFAULTS)
            values[key] = value
            if key == "N":
                values["mask"] = 37
            elif key == "owner_B":
                values["B"] = 48 + value
            with self.subTest(field=key):
                expected = admission.ExpectedMMU(**values)
                self.assertFalse(admission.verify_for_interface(self.elf, self.manifest, expected)["accepted"])
        for expected in (None, dict(DEFAULTS), self.manifest):
            with self.assertRaises((ValueError, TypeError)):
                admission.verify_for_interface(self.elf, self.manifest, expected)
        for key, value in DEFAULTS.items():
            if type(value) is not int:
                continue
            for replacement in (float(value), bool(value)):
                invalid = dict(DEFAULTS)
                invalid[key] = replacement
                with self.subTest(expected_field=key, bad_type=type(replacement).__name__):
                    try:
                        expected = admission.ExpectedMMU(**invalid)
                    except (ValueError, TypeError):
                        continue
                    self.assertFalse(admission.verify_for_interface(self.elf, self.manifest, expected)["accepted"])
        _, _, _, _, altered, altered_expected = fixture(delta=3)
        self.assertTrue(checker.verify_image(altered.elf, altered.manifest)["accepted"])
        self.assertTrue(admission.verify_for_interface(altered.elf, altered.manifest, altered_expected)["accepted"])
        self.assertFalse(admission.verify_for_interface(altered.elf, altered.manifest, self.expected)["accepted"])
        m = copy.deepcopy(self.manifest)
        m["stats"], m["operations"] = {"accepted": True, "result": 42}, ["not authoritative"]
        self.assertTrue(checker.verify_image(self.elf, m)["accepted"])
        self.reject_image("diagnostics_do_not_establish_mapping", put_u64(self.elf, TABLES_OFFSET + 8, 0), m, "trust_boundary")
        type(self).positive_controls.append(dict(name="independent_expected_contract_and_ignored_diagnostics", accepted=True))

    def test_capstone_all_1024_words_and_control_encodings(self):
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
                    12: ("msr", "vbar_el1, x9"), 14: ("msr", "cpacr_el1, xzr"),
                    26: ("msr", "mair_el1, x9"), 31: ("msr", "tcr_el1, x9"),
                    36: ("msr", "ttbr0_el1, x9"), 37: ("msr", "ttbr1_el1, xzr"),
                    39: ("dsb", "sy"), 40: ("tlbi", "vmalle1"), 41: ("ic", "iallu"),
                    42: ("dsb", "sy"), 48: ("msr", "sctlr_el1, x9"),
                    50: ("mrs", "x19, sctlr_el1"), 51: ("mrs", "x20, mair_el1"),
                    52: ("mrs", "x21, tcr_el1"), 53: ("mrs", "x22, ttbr0_el1"),
                    54: ("mrs", "x23, ttbr1_el1"), 57: ("nop", ""),
                    73: ("bl", f"#{pc(390):#x}"), 100: ("mrs", "x24, esr_el1"),
                    101: ("mrs", "x25, elr_el1"), 102: ("mrs", "x26, far_el1"), 113: ("wfi", "")}
        for index in (13, 15, 38, 43, 49):
            expected[index] = ("isb", "")
        for index, pair in expected.items():
            self.assertEqual((ins[index].mnemonic, ins[index].op_str), pair, index)
        for start in (82, 91, 104):
            for index in (start + 3, start + 7):
                self.assertEqual((ins[index].mnemonic, ins[index].op_str), ("hlt", "#0xf000"))
        for slot in range(16):
            index = 512 + 32 * slot
            self.assertEqual((ins[index].mnemonic, ins[index].op_str), ("b", f"#{pc(100):#x}"))
        type(self).positive_controls.append(dict(name="capstone_exact_systems_vectors_import", version=capstone.__version__, instructions=1024))

    def test_source_oracle_separation_and_failure_priority(self):
        with mock.patch.object(emitter, "compile_source", side_effect=AssertionError("oracle called emitter")), \
             mock.patch.object(checker, "verify_image", side_effect=AssertionError("oracle called checker")):
            cases = (({}, "return", 0), ({"index": 8, "offset": U64, "delta": U64}, "return", 1),
                     ({"index": 1, "offset": U64, "delta": U64}, "return", 2),
                     ({"offset": 57, "delta": U64}, "return", 3), ({"delta": U64}, "return", 4),
                     ({"stack_extent": 160, "delta": U64}, "stack_abort", None),
                     ({"stack_extent": 0, "probe": "text_write"}, "fault", None))
            for changes, status, failure in cases:
                got = oracle.evaluate(source(**changes), self.module_source, self.owner_source)
                self.assertEqual((got["status"], got["failure"]), (status, failure), got)
                self.assertEqual(got["initial_sp"], FLOOR + changes.get("stack_extent", 15872))
                self.assertEqual(len(bytes.fromhex(got["data"])), len(initial_arena(8, 64, 165)))

    def test_admission_precedes_subprocess_and_output_mutation(self):
        bad = put_u64(self.elf, TABLES_OFFSET + 8, 0)
        values = dict(DEFAULTS)
        values["delta"] = 3
        changed = admission.ExpectedMMU(**values)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(subprocess, "run", side_effect=AssertionError("invalid request started subprocess")), \
                 mock.patch.object(subprocess, "Popen", side_effect=AssertionError("invalid request started subprocess")):
                for data, expected in ((bad, self.expected), (self.elf, changed), (self.elf, None)):
                    with self.subTest(expected=repr(expected)):
                        destination = Path(tmp) / "run"
                        with self.assertRaises((ValueError, TypeError)):
                            run_qemu.execute(data, self.manifest, expected_interface=expected,
                                             qemu=QEMU or "/not/a/qemu", output_dir=destination)
                        self.assertFalse(destination.exists())

    def native_case(self, name, **kwargs):
        text, module_source, owner_source, _, artifact, expected = fixture(**kwargs)
        reference = oracle.evaluate(text, module_source, owner_source)
        destination = QEMU_OUTPUT / f"{len(type(self).native_cases):03d}_{name}"
        got = run_qemu.execute(artifact.elf, artifact.manifest, expected_interface=expected,
                              qemu=QEMU, output_dir=destination)
        for field in ("status", "result", "failure", "released", "data", "initial_sp", "exit_code"):
            self.assertEqual(got[field], reference[field], (name, field, got, reference))
        trace = got["trace"]
        for field in ("path_verified", "context_verified", "memory_verified"):
            self.assertIs(trace.get(field), True, (name, field, trace))
        self.assertEqual(trace["controls"], CONTROLS)
        for snapshot in (trace["before_enable"], trace["after_enable"]):
            self.assertEqual((snapshot["sp"], snapshot["x28"]), (reference["initial_sp"], FLOOR))
        if reference["status"] == "return":
            self.assertEqual((trace["imported_entries"], trace["imported_returns"]), (1, 1))
            self.assertEqual(trace["imported_entry"]["sp"], reference["initial_sp"])
            self.assertEqual((trace["imported_entry"]["x0"], trace["imported_entry"]["x1"]),
                             (ARENA, expected.index))
            self.assertEqual((trace["after_call"]["sp"], trace["after_call"]["x28"], trace["after_call"]["x29"]),
                             (reference["initial_sp"], FLOOR, 0))
            self.assertGreater(trace["frame_store_executions"], 0)
            self.assertGreater(len(trace["imported_memory_events"]), 0)
            self.assertTrue(all(event["completed"] for event in trace["imported_memory_events"]))
            self.assertEqual(trace["vector_entries"], [])
            final = bytes.fromhex(got["data"])
            self.assertEqual(u64(final, 0), 0)
            self.assertEqual(u64(final, 8), 1)
            self.assertTrue(all(u64(final, 16 + 16 * i) == 0 for i in range(expected.N)))
            for j in range(expected.N):
                header = 16 + 16 * expected.N + j * (16 + expected.K)
                self.assertEqual(u64(final, header), 0)
                self.assertEqual(u64(final, header + 8), (expected.mask >> (expected.N - 1 - j)) & 1)
        else:
            self.assertEqual(got["data"], initial_arena(expected.N, expected.K, expected.mask).hex())
            self.assertEqual(trace["imported_returns"], 0)
            self.assertIsNone(trace["after_call"])
            self.assertEqual(trace["frame_store_executions"], 0)
            self.assertEqual(trace["vector_entries"], [pc(640)])
            self.assertEqual(got["esr"], reference["esr"])
            self.assertEqual(got["elr"], reference["elr"])
            if reference["status"] == "fault":
                self.assertEqual(trace["imported_entries"], 0)
                self.assertIsNone(trace["imported_entry"])
                self.assertEqual(got["far"], reference["far"])
                self.assertEqual(got["probe"], expected.probe)
            else:
                self.assertEqual(trace["imported_entries"], 1)
                self.assertEqual(got["esr"], 0xF2000051)
                self.assertEqual(got["elr"], pc(425))
                self.assertIsNone(got["far"])
        self.assertTrue(got.get("command"), got)
        self.assertEqual(got["image_sha256"], sha(artifact.elf))
        type(self).native_cases.append(dict(name=name, source_sha256=sha(text.encode()), reference=reference, execution=got))
        return got

    def test_qemu_ownership_shapes_and_unaligned_loads(self):
        if not RUN_QEMU:
            self.skipTest("actual QEMU execution explicitly disabled")
        for n, k in ((1, 16), (2, 32), (3, 48), (4, 64), (5, 80), (6, 128), (7, 240), (8, 256)):
            for offset in (1, k - 8):
                with self.subTest(N=n, K=k, offset=offset):
                    self.native_case(f"owner_{n}_{k}_{offset}", N=n, K=k, mask=(1 << n) - 1, index=n - 1, offset=offset)
        self.native_case("unaligned_last_valid_window", offset=55)

    def test_qemu_failure_priority_and_retirement(self):
        if not RUN_QEMU:
            self.skipTest("actual QEMU execution explicitly disabled")
        cases = (dict(index=8), dict(index=U64), dict(index=1), dict(mask=0, index=0),
                 dict(offset=57), dict(offset=U64), dict(delta=U64),
                 dict(index=8, offset=U64, delta=U64), dict(index=1, offset=U64, delta=U64),
                 dict(offset=57, delta=U64))
        for i, changes in enumerate(cases):
            with self.subTest(case=i):
                self.native_case(f"failure_{i}", **changes)

    def test_qemu_outer_credit_and_unchanged_prefailure_arena(self):
        if not RUN_QEMU:
            self.skipTest("actual QEMU execution explicitly disabled")
        cases = (dict(stack_extent=0), dict(stack_extent=160), dict(stack_extent=176),
                 dict(owner_B=256, B=304, stack_extent=304), dict(owner_B=256, B=304, stack_extent=288),
                 dict(owner_B=1048576, B=1048624, stack_extent=15872),
                 dict(B=16777216, stack_extent=176), dict(stack_extent=160, delta=U64))
        for i, changes in enumerate(cases):
            with self.subTest(case=i):
                self.native_case(f"credit_{i}", **changes)

    def test_qemu_six_architectural_fault_probes(self):
        if not RUN_QEMU:
            self.skipTest("actual QEMU execution explicitly disabled")
        for probe in PROBES[1:]:
            with self.subTest(probe=probe):
                self.native_case("fault_" + probe, probe=probe)
        self.native_case("fault_precedes_insufficient_stack", probe="text_write", stack_extent=0, delta=U64)

    def test_z_source_hashes_unchanged(self):
        self.assertEqual(implementation_hashes(), type(self).hashes)


def main(argv=None):
    global QEMU, QEMU_OUTPUT, RUN_QEMU
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--without-qemu", action="store_true", help="explicitly omit actual QEMU evidence")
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
            unittest.defaultTestLoader.loadTestsFromTestCase(MMUBootTests))
    cls = MMUBootTests
    failures = [dict(test=str(test), traceback=trace) for test, trace in result.failures + result.errors]
    skipped = [dict(test=str(test), reason=reason) for test, reason in result.skipped]
    outcomes = {}
    for case in getattr(cls, "native_cases", []):
        key = case["execution"]["status"]
        if key == "return":
            key += "_" + str(case["execution"]["failure"])
        outcomes[key] = outcomes.get(key, 0) + 1
    full = result.wasSuccessful() and RUN_QEMU and not skipped
    report = dict(
        status="passed" if result.wasSuccessful() else "failed", full_gate=full,
        qemu_requested=RUN_QEMU, unit_tests=result.testsRun, failures=failures, skipped=skipped,
        scope="one pinned-QEMU CPU; cold static stage-1 Normal-NC mapping, exact relocated R4 import, typed arena and terminal fault probes",
        implementation_sha256=implementation_hashes(), compiled_shapes=getattr(cls, "shapes", []),
        source_shapes=len(getattr(cls, "shapes", [])), mutation_count=len(getattr(cls, "mutations", [])),
        mutations=getattr(cls, "mutations", []), authority_type_regressions=getattr(cls, "authority_counts", {}),
        positive_controls=getattr(cls, "positive_controls", []), qemu_execution_cases=len(getattr(cls, "native_cases", [])),
        outcomes=outcomes, qemu_cases=getattr(cls, "native_cases", []),
        limitations=[
            "Cold pinned launch, one CPU, exact reserved physical ranges and no other device writers are premises.",
            "Tables are static and immutable; no dynamic map/retire, SMP, EL0, interrupt resume or DMA is admitted.",
            "Caches remain disabled; QEMU does not establish physical cache/shareability/latency behavior.",
            "QEMU implicitly flushes some TLB state on SCTLR writes; exact maintenance mutation checks are separate evidence.",
            "The loader, SYS_WRITE0/SYS_EXIT test primitives and hardware/ISA model remain trusted.",
            "Imported code is rechecked from final bytes under the restricted relative-branch relocation rule, not a general linker theorem.",
            "Finite source/image/decoder/execution evidence is not a soundness proof, authorization policy or performance result.",
        ])
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("status", "full_gate", "unit_tests", "source_shapes",
                    "mutation_count", "qemu_execution_cases", "outcomes")}, indent=2))
    if failures:
        print("Failure details: " + str(args.log))
    return 0 if result.wasSuccessful() and (full or not RUN_QEMU) else 1


if __name__ == "__main__":
    raise SystemExit(main())
