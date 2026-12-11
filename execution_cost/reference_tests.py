"""Adversarial tests for R13's separate reference-artifact policy.

Most tests use explicitly synthetic A64/ELF data: they exercise admission, not
Clang or C correspondence. The real compiler test is separately identified and
skips with a visible unittest reason unless VEYRA_REFERENCE_CLANG is supplied.
The mandatory matrix runner, unlike that optional test, requires the compiler.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from execution_cost import reference as ref


def words(*items: int) -> bytes:
    return struct.pack("<" + "I" * len(items), *items)


ZERO_STATUS = words(0xD2800001, 0xD65F03C0)  # MOV x1,#0; RET x30
CHECKED_ADD = words(0xAB010000, 0x9A9F3000, 0x9A9F37E1, 0xD65F03C0)
SOURCE_ID = hashlib.sha256(b"explicit synthetic test identity").hexdigest()


def synthetic_object(body: bytes = ZERO_STATUS, *, comment_marker: bool = False) -> bytes:
    """Minimal ET_REL with realistic Clang section/symbol structure."""
    strings = b"\0.strtab\0.text\0.comment\0.note.GNU-stack\0.llvm_addrsig\0.symtab\0kernel.c\0$x.0\0$d.1\0kernel\0"

    def at(value: str) -> int:
        return strings.index(value.encode() + b"\0")

    symbols = (bytes(24)
               + struct.pack("<IBBHQQ", at("kernel.c"), 4, 0, 0xFFF1, 0, 0)
               + struct.pack("<IBBHQQ", at("$x.0"), 0, 0, 2, 0, 0)
               + (struct.pack("<IBBHQQ", at("$d.1"), 0, 0, 3, 0, 0) if comment_marker else b"")
               + struct.pack("<IBBHQQ", at("kernel"), 0x12, 0, 2, 0, len(body)))
    data = bytearray(bytes(64))
    section_headers = [(0,) * 10]

    def section(name: str, typ: int, flags: int, payload: bytes,
                align: int = 1, link: int = 0, info: int = 0, entsize: int = 0) -> None:
        data.extend(bytes((-len(data)) % align))
        offset = len(data)
        data.extend(payload)
        section_headers.append((at(name), typ, flags, 0, offset, len(payload), link, info, align, entsize))

    section(".strtab", 3, 0, strings)
    section(".text", 1, 6, body, 4)
    section(".comment", 1, 0x30, b"clang version 18.1.8\0", entsize=1)
    section(".note.GNU-stack", 1, 0, b"")
    section(".llvm_addrsig", 0x6FFF4C03, 0x80000000, b"", link=6)
    section(".symtab", 2, 0, symbols, 8, link=1, info=4 if comment_marker else 3, entsize=24)
    data.extend(bytes((-len(data)) % 8))
    shoff = len(data)
    for fields in section_headers:
        data.extend(struct.pack("<IIQQQQIIQQ", *fields))
    data[:64] = struct.pack("<16sHHIQQQIHHHHHH", ref.ELF_IDENT, 1, 183, 1, 0, 0, shoff, 0,
                            64, 0, 0, 64, len(section_headers), 1)
    return bytes(data)


def fixture(body: bytes = ZERO_STATUS, N: int = 0) -> tuple[bytes, dict, dict]:
    elf = ref.wrap_body(body)
    argv = ["clang", *ref.COMPILE_ARGS]
    argv_data = (json.dumps(argv, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
    obj = synthetic_object(body)
    sha = lambda data: hashlib.sha256(data).hexdigest()
    manifest = {
        "format": ref.FORMAT, "N": N, "E": 256, "entry": 4096,
        "text_rva": 4096, "text_size": 32 + len(body), "ro_size": 176,
        "body_start": 4128, "body_end": len(elf), "stack_abort": 4124,
        "source_sha256": SOURCE_ID, "elf_sha256": sha(elf),
        "body_sha256": sha(body), "adapter_sha256": sha(ref.ADAPTER),
        "provenance": {
            "compiler_basename": "synthetic-test-clang", "compiler_version": "clang version 18.1.8\nSYNTHETIC TEST ONLY",
            "compiler_sha256": "0" * 64, "argv": argv, "argv_sha256": sha(argv_data),
            "object_sha256": sha(obj), "object_size": len(obj),
            "controlled_env": {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"},
        },
    }
    return elf, manifest, {"N": N, "E": 256, "source_sha256": SOURCE_ID}


def replace_body(body: bytes) -> tuple[bytes, dict, dict]:
    # All metadata is recomputed, so policy probes cannot pass/fail just because
    # of an earlier content-hash mismatch.
    return fixture(body)


class ObjectTests(unittest.TestCase):
    def test_extracts_only_complete_kernel(self):
        obj = synthetic_object(CHECKED_ADD)
        body, record = ref.extract_object(obj)
        self.assertEqual(body, CHECKED_ADD)
        self.assertEqual(record["body_size"], 16)
        self.assertEqual(record["symbol_count"], 4)
        self.assertEqual(record["object_sha256"], hashlib.sha256(obj).hexdigest())

    def test_rejects_undefined_global(self):
        obj = bytearray(synthetic_object())
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        symoff = struct.unpack_from("<Q", obj, shoff + 6 * 64 + 24)[0]
        struct.pack_into("<H", obj, symoff + 3 * 24 + 6, 0)
        with self.assertRaisesRegex(ref.Rejected, "undefined"):
            ref.extract_object(bytes(obj))

    def test_actual_clang_comment_data_marker_is_nonallocated_metadata(self):
        obj = synthetic_object(comment_marker=True)
        self.assertEqual(ref.extract_object(obj)[0], ZERO_STATUS)

    def test_comment_data_marker_cannot_describe_executable_bytes(self):
        obj = bytearray(synthetic_object(comment_marker=True))
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        symoff = struct.unpack_from("<Q", obj, shoff + 6 * 64 + 24)[0]
        struct.pack_into("<H", obj, symoff + 3 * 24 + 6, 2)
        with self.assertRaisesRegex(ref.Rejected, "mapping marker"):
            ref.extract_object(bytes(obj))

    def test_rejects_partial_function_symbol(self):
        obj = bytearray(synthetic_object())
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        symoff = struct.unpack_from("<Q", obj, shoff + 6 * 64 + 24)[0]
        struct.pack_into("<Q", obj, symoff + 3 * 24 + 16, 4)
        with self.assertRaisesRegex(ref.Rejected, "complete kernel"):
            ref.extract_object(bytes(obj))

    def test_rejects_relocation_section_even_empty(self):
        obj = bytearray(synthetic_object())
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        struct.pack_into("<I", obj, shoff + 5 * 64 + 4, 4)
        with self.assertRaisesRegex(ref.Rejected, "relocation"):
            ref.extract_object(bytes(obj))

    def test_rejects_extra_allocated_data(self):
        obj = bytearray(synthetic_object())
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        struct.pack_into("<Q", obj, shoff + 3 * 64 + 8, 2)
        with self.assertRaisesRegex(ref.Rejected, "comment"):
            ref.extract_object(bytes(obj))

    def test_rejects_executable_stack(self):
        obj = bytearray(synthetic_object())
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        struct.pack_into("<Q", obj, shoff + 4 * 64 + 8, 4)
        with self.assertRaisesRegex(ref.Rejected, "GNU stack"):
            ref.extract_object(bytes(obj))

    def test_rejects_section_overlap(self):
        obj = bytearray(synthetic_object())
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        textoff = struct.unpack_from("<Q", obj, shoff + 2 * 64 + 24)[0]
        struct.pack_into("<Q", obj, shoff + 3 * 64 + 24, textoff)
        with self.assertRaisesRegex(ref.Rejected, "overlap"):
            ref.extract_object(bytes(obj))

    def test_rejects_trailing_object_bytes(self):
        with self.assertRaisesRegex(ref.Rejected, "final aligned"):
            ref.extract_object(synthetic_object() + b"\0" * 8)

    def test_rejects_wrong_machine(self):
        obj = bytearray(synthetic_object())
        struct.pack_into("<H", obj, 18, 62)
        with self.assertRaisesRegex(ref.Rejected, "AArch64"):
            ref.extract_object(bytes(obj))

    def test_rejects_duplicate_global(self):
        obj = bytearray(synthetic_object())
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        symoff = struct.unpack_from("<Q", obj, shoff + 6 * 64 + 24)[0]
        obj[symoff + 2 * 24:symoff + 3 * 24] = obj[symoff + 3 * 24:symoff + 4 * 24]
        struct.pack_into("<I", obj, shoff + 6 * 64 + 44, 2)
        with self.assertRaisesRegex(ref.Rejected, "exactly one"):
            ref.extract_object(bytes(obj))


class BodyTests(unittest.TestCase):
    def accepted(self, body: bytes):
        result = ref.audit_reference(*fixture(body))
        self.assertTrue(result["accepted"], result)
        return result

    def rejected(self, body: bytes, reason: str):
        result = ref.audit_reference(*replace_body(body))
        self.assertFalse(result["accepted"], result)
        self.assertIn(reason, " ".join(result["reasons"]))

    def test_constant_status_leaf(self):
        self.assertEqual(self.accepted(ZERO_STATUS)["body_instruction_count"], 2)

    def test_checked_add_selects(self):
        self.assertEqual(self.accepted(CHECKED_ADD)["body_instruction_count"], 4)

    def test_cmp_operands_are_reads_not_capstone_alias_destinations(self):
        # CMP x8,x1; CSET w1,HS; RET. Capstone's operand-access alias can call
        # x8 a destination; the explicit transfer rule must reject its read.
        self.rejected(words(0xEB01011F, 0x1A9F37E1, 0xD65F03C0), "undefined")

    def test_rejects_undefined_flags(self):
        self.rejected(words(0x9A9F37E1, 0xD65F03C0), "undefined")

    def test_rejects_movk_without_prior_value(self):
        self.rejected(words(0xF2800028, 0xD2800001, 0xD65F03C0), "undefined")

    def test_rejects_join_defined_only_on_one_edge(self):
        # CBZ x0,+8; MOV x8,#1; MOV x0,x8; RET.
        self.rejected(words(0xB4000040, 0xD2800028, 0xAA0803E0, 0xD65F03C0), "undefined")

    def test_accepts_join_with_both_definitions(self):
        # MOV x8,#0; CBZ x0,+8; MOV x8,#1; MOV x0,x8; RET.
        self.accepted(words(0xD2800008, 0xB4000040, 0xD2800028, 0xAA0803E0, 0xD65F03C0))

    def test_rejects_partial_register_use_before_definition(self):
        # MOV w0,w8; RET. Zero-extension writes do not authorize unknown source.
        self.rejected(words(0x2A0803E0, 0xD65F03C0), "undefined")

    def test_w_register_write_defines_full_x_register(self):
        self.accepted(words(0x52800028, 0xAA0803E0, 0xD65F03C0))

    def test_rejects_stack_access(self):
        self.rejected(words(0xF94003E0, 0xD65F03C0), "memory")

    def test_rejects_memory_access_through_input(self):
        self.rejected(words(0xF9400000, 0xD65F03C0), "memory")

    def test_rejects_sp_adjustment(self):
        self.rejected(words(0xD10043FF, 0xD65F03C0), "forbidden register")

    def test_rejects_continuous_x28_violation(self):
        self.rejected(words(0xD280001C, 0xD65F03C0), "context register")

    def test_rejects_preserved_register_write(self):
        self.rejected(words(0xAA0003F3, 0xD65F03C0), "context register")

    def test_rejects_preserved_register_read(self):
        self.rejected(words(0xAA1303E0, 0xD65F03C0), "context register")

    def test_rejects_call(self):
        self.rejected(words(0x94000001, 0xD65F03C0), "unsupported")

    def test_rejects_indirect_branch(self):
        self.rejected(words(0xD61F0000), "unsupported")

    def test_rejects_wrong_return_register(self):
        self.rejected(words(0xD65F0000), "RET x30")

    def test_rejects_backward_branch(self):
        self.rejected(words(0x14000000), "backward")

    def test_rejects_branch_into_adapter(self):
        self.rejected(words(0x17FFFFFF), "outside")

    def test_rejects_branch_past_body(self):
        self.rejected(words(0x14000002, 0xD65F03C0), "outside")

    def test_rejects_unreachable_words(self):
        self.rejected(words(0x14000002, 0xD2800001, 0xD65F03C0), "unreachable")

    def test_rejects_fallthrough(self):
        self.rejected(words(0xD2800001), "falls out")

    def test_rejects_fp_simd(self):
        self.rejected(words(0x4E201C00, 0xD65F03C0), "forbidden register")

    def test_rejects_system_register_read(self):
        self.rejected(words(0xD53BD040, 0xD65F03C0), "system")

    def test_rejects_unknown_word(self):
        self.rejected(words(0xFFFFFFFF, 0xD65F03C0), "decode every")

    def test_safe_wrong_result_is_not_a_source_proof(self):
        # All scalar operands/results remain initialized and control-safe. The
        # independent differential oracle, not this policy, must catch x0=0.
        self.accepted(words(0xD2800000, 0xD2800001, 0xD65F03C0))


class ContainerAndManifestTests(unittest.TestCase):
    def test_validated_layout_is_derived(self):
        elf, manifest, expected = fixture()
        verdict = ref.audit_reference(elf, manifest, expected)
        self.assertTrue(verdict["accepted"], verdict)
        self.assertEqual((verdict["entry"], verdict["body_start"], verdict["stack_abort"]),
                         (4096, 4128, 4124))
        self.assertEqual(verdict["segments"][1]["filesz"], 40)

    def test_rejects_all_adapter_single_bit_mutations_after_rehash(self):
        elf, manifest, expected = fixture()
        for offset in range(4096, 4128):
            for bit in range(8):
                bad = bytearray(elf)
                bad[offset] ^= 1 << bit
                changed = copy.deepcopy(manifest)
                changed["elf_sha256"] = hashlib.sha256(bad).hexdigest()
                changed["adapter_sha256"] = hashlib.sha256(bad[4096:4128]).hexdigest()
                self.assertFalse(ref.audit_reference(bytes(bad), changed, expected)["accepted"], (offset, bit))

    def test_rejects_executable_zero_fill(self):
        elf, manifest, expected = fixture()
        bad = bytearray(elf)
        struct.pack_into("<Q", bad, 160, 8192)
        manifest["elf_sha256"] = hashlib.sha256(bad).hexdigest()
        self.assertFalse(ref.audit_reference(bytes(bad), manifest, expected)["accepted"])

    def test_rejects_trailing_image_bytes(self):
        elf, manifest, expected = fixture()
        self.assertFalse(ref.audit_reference(elf + bytes(8), manifest, expected)["accepted"])

    def test_rejects_nonzero_unmapped_padding(self):
        elf, manifest, expected = fixture()
        bad = bytearray(elf)
        bad[256] = 1
        manifest["elf_sha256"] = hashlib.sha256(bad).hexdigest()
        self.assertFalse(ref.audit_reference(bytes(bad), manifest, expected)["accepted"])

    def test_rejects_bool_and_float_integer_fields(self):
        elf, manifest, expected = fixture()
        for key in ("N", "E", "entry", "text_rva", "text_size", "ro_size", "body_start", "body_end", "stack_abort"):
            bad = copy.deepcopy(manifest)
            bad[key] = float(bad[key])
            self.assertFalse(ref.audit_reference(elf, bad, expected)["accepted"], key)
        bad = copy.deepcopy(manifest)
        bad["N"] = False
        self.assertFalse(ref.audit_reference(elf, bad, expected)["accepted"])

    def test_rejects_invalid_expected_types(self):
        elf, manifest, expected = fixture()
        for key, value in (("N", False), ("E", 256.0), ("source_sha256", None)):
            bad = dict(expected)
            bad[key] = value
            self.assertFalse(ref.audit_reference(elf, manifest, bad)["accepted"])

    def test_rejects_changed_source_identity(self):
        elf, manifest, expected = fixture()
        manifest["source_sha256"] = "f" * 64
        self.assertFalse(ref.audit_reference(elf, manifest, expected)["accepted"])

    def test_rejects_self_certified_N_against_frozen_expected(self):
        elf, manifest, expected = fixture()
        manifest["N"] = 8
        self.assertFalse(ref.audit_reference(elf, manifest, expected)["accepted"])

    def test_rejects_unknown_manifest_field(self):
        elf, manifest, expected = fixture()
        manifest["untrusted_label"] = 4124
        self.assertFalse(ref.audit_reference(elf, manifest, expected)["accepted"])

    def test_rejects_changed_compiler_version_or_flags(self):
        elf, manifest, expected = fixture()
        for field, val in (("compiler_version", "clang version 19.1.0"),
                           ("argv", ["clang", "-O3"])):
            bad = copy.deepcopy(manifest)
            bad["provenance"][field] = val
            self.assertFalse(ref.audit_reference(elf, bad, expected)["accepted"])

    def test_rejects_provenance_numeric_type_confusion(self):
        elf, manifest, expected = fixture()
        manifest["provenance"]["object_size"] = float(manifest["provenance"]["object_size"])
        self.assertFalse(ref.audit_reference(elf, manifest, expected)["accepted"])

    def test_rejects_malformed_inputs_without_raising(self):
        elf, manifest, expected = fixture()
        for inputs in ((None, manifest, expected), (elf, [], expected),
                       (elf, manifest, []), (elf, {}, expected)):
            self.assertFalse(ref.audit_reference(*inputs)["accepted"])


class ActualCompilerTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("VEYRA_REFERENCE_CLANG"),
                         "exact Clang 18.1.8 not supplied; no genuine toolchain inventory verified")
    def test_installed_dependencies_match_real_pins(self):
        # One real inventory verification; mutation tests below use tiny
        # fixtures and never copy or modify the 193 MB installed executable.
        from tools import setup_reference_clang as setup
        compiler = Path(os.environ["VEYRA_REFERENCE_CLANG"])
        record = setup.verify_toolchain(compiler)
        pins = json.loads(setup.PINS.read_text(encoding="utf-8"))
        self.assertEqual(record["files"], pins["files"])
        self.assertEqual(record["symlinks"], pins["symlinks"])
        self.assertEqual(record["pins_sha256"], hashlib.sha256(setup.PINS.read_bytes()).hexdigest())
        self.assertEqual(record["clang_path"], str(compiler.resolve()))

    @unittest.skipUnless(os.environ.get("VEYRA_REFERENCE_CLANG"),
                         "exact Clang 18.1.8 not supplied; synthetic policy tests are not compiler execution")
    def test_all_frozen_C_sources_compile_and_pass_policy(self):
        from execution_cost.corpus import ADDITION_COUNTS, c_source
        compiler = Path(os.environ["VEYRA_REFERENCE_CLANG"])
        with tempfile.TemporaryDirectory(prefix="veyra-r13-reference-") as temp:
            for n in ADDITION_COUNTS:
                with self.subTest(N=n):
                    source = c_source(n)
                    artifact = ref.compile_reference(source, compiler, Path(temp) / str(n), N=n)
                    verdict = ref.audit_reference(artifact.elf, artifact.manifest,
                                                  {"N": n, "E": 256, "source_sha256": hashlib.sha256(source.encode()).hexdigest()})
                    self.assertTrue(verdict["accepted"], verdict)
                    self.assertEqual(artifact.stats["linker_invocations"], 0)
                    self.assertGreater(verdict["body_instruction_count"], 0)
                    self.assertIn("--no-default-config", artifact.manifest["provenance"]["argv"])


class ToolchainSetupTests(unittest.TestCase):
    """Exercise real setup logic with small, explicitly synthetic file pins.

    No system/package installation or network request is performed. Compiler
    version output and dpkg's tar stream are mocked; file hashes, inventories,
    symlink validation, tar selection and temporary publication are real.
    """

    def setUp(self):
        from tools import setup_reference_clang as setup
        self.setup = setup
        self.temp = tempfile.TemporaryDirectory(prefix="veyra-r13-setup-tests-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.prefix = self.work / "installed"
        self.payloads = {"bin/clang-18": b"synthetic compiler fixture\n",
                         "lib/libtinfo.so.5.9": b"synthetic ABI-5 library fixture\n",
                         "libtinfo5-copyright.txt": b"synthetic copyright fixture\n"}
        self.pins = {
            "format": "veyra-reference-clang-pins-1", "version": "18.1.8",
            "archive_url": "https://github.com/llvm/llvm-project/releases/download/llvmorg-18.1.8/fixture.tar.xz",
            "archive_bytes": 1, "archive_sha256": "0" * 64,
            "library_package_url": "https://deb.debian.org/debian/pool/main/n/ncurses/fixture.deb",
            "library_package_bytes": 1, "library_package_sha256": "0" * 64,
            "files": {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                      for name, data in self.payloads.items()},
            "symlinks": {"bin/clang": "clang-18", "lib/libtinfo.so.5": "libtinfo.so.5.9"},
        }
        self.pins_path = self.work / "pins.json"
        self.write_pins()
        self.enterContext(mock.patch.object(setup, "PINS", self.pins_path))
        self.enterContext(mock.patch.object(setup.platform, "system", return_value="Linux"))
        self.enterContext(mock.patch.object(setup.platform, "machine", return_value="x86_64"))
        self.versions = []
        self.process = self.enterContext(mock.patch.object(setup.subprocess, "run", side_effect=self.version))

    def write_pins(self):
        self.pins_path.write_text(json.dumps(self.pins, sort_keys=True), encoding="utf-8")

    def populate(self):
        for name, data in self.payloads.items():
            target = self.prefix / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (self.prefix / "bin/clang-18").chmod(0o755)
        for name, target in self.pins["symlinks"].items():
            (self.prefix / name).symlink_to(target)

    def version(self, argv, **kwargs):
        self.assertEqual(argv[1:], ["--no-default-config", "--version"])
        installed = Path(argv[0]).parent.parent
        self.assertEqual(kwargs["env"], {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                                         "SOURCE_DATE_EPOCH": "0", "LD_LIBRARY_PATH": str(installed / "lib")})
        self.assertEqual((installed / "bin/clang-18").read_bytes(), self.payloads["bin/clang-18"])
        self.versions.append(installed)
        stdout = ("clang version 18.1.8\nTarget: x86_64-unknown-linux-gnu\nThread model: posix\n"
                  "InstalledDir: " + str(installed / "bin") + "\n")
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

    def test_regular_inventory_uses_clean_environment_and_actual_hashes(self):
        self.populate()
        with mock.patch.dict(os.environ, {"LD_PRELOAD": "/untrusted/library", "CPATH": "/untrusted/headers"}):
            record = self.setup.verify_toolchain(self.prefix / "bin/clang-18")
        self.assertEqual(record["files"], self.pins["files"])
        self.assertEqual(self.versions, [self.prefix])

    def test_library_same_length_tamper_rejected_before_execution(self):
        self.populate()
        target = self.prefix / "lib/libtinfo.so.5.9"
        changed = bytearray(target.read_bytes())
        changed[0] ^= 1
        target.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "differs from pinned bytes"):
            self.setup.verify_toolchain(self.prefix / "bin/clang-18")
        self.process.assert_not_called()

    def test_compiler_same_length_tamper_rejected_before_execution(self):
        self.populate()
        target = self.prefix / "bin/clang-18"
        changed = bytearray(target.read_bytes())
        changed[-1] ^= 1
        target.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "differs from pinned bytes"):
            self.setup.verify_toolchain(target)
        self.process.assert_not_called()

    def test_runtime_library_symlink_cannot_replace_regular_file(self):
        self.populate()
        outside = self.work / "same-library"
        outside.write_bytes(self.payloads["lib/libtinfo.so.5.9"])
        target = self.prefix / "lib/libtinfo.so.5.9"
        target.unlink()
        target.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "missing regular"):
            self.setup.verify_toolchain(self.prefix / "bin/clang-18")
        self.process.assert_not_called()

    def test_library_link_must_use_exact_relative_target(self):
        self.populate()
        target = self.prefix / "lib/libtinfo.so.5"
        target.unlink()
        target.symlink_to(self.prefix / "lib/libtinfo.so.5.9")
        with self.assertRaisesRegex(ValueError, "symlink differs"):
            self.setup.verify_toolchain(self.prefix / "bin/clang-18")

    def test_extra_library_or_driver_config_breaks_runtime_inventory(self):
        self.populate()
        for relative in ("lib/libstdc++.so.6", "bin/aarch64-none-elf-clang.cfg"):
            with self.subTest(relative=relative):
                target = self.prefix / relative
                target.write_bytes(b"not admitted\n")
                with self.assertRaisesRegex(ValueError, "unexpected runtime file/configuration"):
                    self.setup.verify_toolchain(self.prefix / "bin/clang-18")
                target.unlink()
        self.process.assert_not_called()

    def test_prefix_and_runtime_directory_symlinks_rejected(self):
        self.populate()
        alias = self.work / "alias"
        alias.symlink_to(self.prefix, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "prefix must not be a symlink"):
            self.setup.verify_toolchain(alias / "bin/clang-18")
        lib = self.prefix / "lib"
        moved = self.work / "moved-library"
        lib.rename(moved)
        lib.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "directory missing or symlinked"):
            self.setup.verify_toolchain(self.prefix / "bin/clang-18")

    def test_compiler_alias_is_not_the_verified_entry(self):
        self.populate()
        with self.assertRaisesRegex(ValueError, "regular bin/clang-18"):
            self.setup.verify_toolchain(self.prefix / "bin/clang")

    def test_nonexecutable_compiler_is_not_a_usable_installation(self):
        self.populate()
        target = self.prefix / "bin/clang-18"
        target.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "not executable"):
            self.setup.verify_toolchain(target)
        self.process.assert_not_called()

    def test_wrong_version_installed_directory_rejected(self):
        self.populate()
        self.process.side_effect = lambda argv, **kw: subprocess.CompletedProcess(
            argv, 0, stdout="clang version 18.1.8\nTarget: x86_64-unknown-linux-gnu\nThread model: posix\nInstalledDir: /other/bin\n", stderr="")
        with self.assertRaisesRegex(ValueError, "version/installation report"):
            self.setup.verify_toolchain(self.prefix / "bin/clang-18")

    def test_toolchain_cannot_be_provisioned_inside_checkout(self):
        with self.assertRaisesRegex(ValueError, "outside the VEYRA checkout"):
            self.setup._prefix(self.setup.ROOT / "test-toolchain-must-not-be-created")

    @staticmethod
    def tar_bytes(entries, *, xz=False):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:xz" if xz else "w") as archive:
            for name, payload, kind in entries:
                item = tarfile.TarInfo(name)
                if kind == "link":
                    item.type, item.linkname = tarfile.SYMTYPE, "outside"
                    archive.addfile(item)
                else:
                    item.size = len(payload)
                    archive.addfile(item, io.BytesIO(payload))
        return stream.getvalue()

    def provision_fixture(self, *, llvm_entries=None, package_entries=None):
        compiler = self.payloads["bin/clang-18"]
        llvm_entries = llvm_entries if llvm_entries is not None else [
            ("clang+llvm-fixture/bin/clang-18", compiler, "file"),
            ("clang+llvm-fixture/bin/ignored-config.cfg", b"not extracted", "file")]
        package_entries = package_entries if package_entries is not None else [
            ("./lib/x86_64-linux-gnu/libtinfo.so.5.9", self.payloads["lib/libtinfo.so.5.9"], "file"),
            ("./usr/share/doc/libtinfo5/copyright", self.payloads["libtinfo5-copyright.txt"], "file"),
            ("./unselected/path", b"not extracted", "file")]
        archive = self.tar_bytes(llvm_entries, xz=True)
        package, decoded = b"synthetic .deb decoding fixture", self.tar_bytes(package_entries)
        for prefix, data in (("archive", archive), ("library_package", package)):
            self.pins[prefix + "_bytes"] = len(data)
            self.pins[prefix + "_sha256"] = hashlib.sha256(data).hexdigest()
        self.write_pins()
        responses = {self.pins["archive_url"]: archive, self.pins["library_package_url"]: package}

        def fake_process(argv, **kwargs):
            if argv[0] == "dpkg-deb":
                self.assertEqual(argv[1], "--fsys-tarfile")
                self.assertEqual(Path(argv[2]).read_bytes(), package)
                return subprocess.CompletedProcess(argv, 0, stdout=decoded, stderr=b"")
            return self.version(argv, **kwargs)

        self.process.side_effect = fake_process
        with mock.patch.object(self.setup.urllib.request, "urlopen",
                               side_effect=lambda request, **kw: io.BytesIO(responses[request.full_url])):
            return self.setup.provision(self.prefix)

    def test_provision_selects_exact_members_and_verifies_before_and_after_rename(self):
        record = self.provision_fixture()
        self.assertEqual(record["files"], self.pins["files"])
        self.assertEqual(len(self.versions), 2)
        self.assertNotEqual(self.versions[0], self.prefix)
        self.assertEqual(self.versions[0].name, "install")
        self.assertEqual(self.versions[1], self.prefix)
        self.assertFalse(self.versions[0].exists())
        self.assertFalse((self.prefix / "bin/ignored-config.cfg").exists())
        self.assertFalse((self.prefix / "unselected/path").exists())

    def test_duplicate_selected_llvm_member_never_publishes(self):
        entry = ("clang+llvm-fixture/bin/clang-18", self.payloads["bin/clang-18"], "file")
        with self.assertRaisesRegex(ValueError, "unique regular"):
            self.provision_fixture(llvm_entries=[entry, entry])
        self.assertFalse(self.prefix.exists())
        self.assertFalse(self.versions)

    def test_selected_llvm_symlink_never_publishes(self):
        with self.assertRaisesRegex(ValueError, "unique regular"):
            self.provision_fixture(llvm_entries=[("clang+llvm-fixture/bin/clang-18", b"", "link")])
        self.assertFalse(self.prefix.exists())

    def test_selected_llvm_parent_root_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid LLVM archive root"):
            self.provision_fixture(llvm_entries=[("../bin/clang-18", self.payloads["bin/clang-18"], "file")])
        self.assertFalse(self.prefix.exists())

    def test_selected_package_symlink_never_publishes(self):
        with self.assertRaisesRegex(ValueError, "unique regular"):
            self.provision_fixture(package_entries=[("./lib/x86_64-linux-gnu/libtinfo.so.5.9", b"", "link")])
        self.assertFalse(self.prefix.exists())

    def test_missing_selected_package_member_never_publishes(self):
        with self.assertRaisesRegex(ValueError, "runtime file/configuration|missing regular"):
            self.provision_fixture(package_entries=[
                ("./lib/x86_64-linux-gnu/libtinfo.so.5.9", self.payloads["lib/libtinfo.so.5.9"], "file")])
        self.assertFalse(self.prefix.exists())
        self.assertFalse(self.versions)

    def test_download_size_and_hash_are_enforced_before_extraction(self):
        target = self.work / "download"
        data = b"fixed download payload"
        with mock.patch.object(self.setup.urllib.request, "urlopen", side_effect=lambda *a, **k: io.BytesIO(data)):
            with self.assertRaisesRegex(ValueError, "exceeds pinned archive size"):
                self.setup._download("https://example.test/fixture", target, len(data) - 1, hashlib.sha256(data).hexdigest())
            with self.assertRaisesRegex(ValueError, "differs from pinned archive"):
                self.setup._download("https://example.test/fixture", target, len(data), "f" * 64)

    def test_existing_installation_is_reverified_without_downloading(self):
        self.populate()
        with mock.patch.object(self.setup, "_download") as download:
            self.assertEqual(self.setup.provision(self.prefix)["files"], self.pins["files"])
        download.assert_not_called()


class CheckedInToolchainPinsTests(unittest.TestCase):
    def test_pins_use_official_sources_and_exact_selected_inventory(self):
        from tools import setup_reference_clang as setup
        pins = json.loads(setup.PINS.read_text(encoding="utf-8"))
        self.assertEqual(pins["archive_url"], "https://github.com/llvm/llvm-project/releases/download/llvmorg-18.1.8/clang%2Bllvm-18.1.8-x86_64-linux-gnu-ubuntu-18.04.tar.xz")
        self.assertEqual(pins["library_package_url"], "https://deb.debian.org/debian/pool/main/n/ncurses/libtinfo5_6.4-4_amd64.deb")
        self.assertEqual(set(pins["files"]), {"bin/clang-18", "lib/libtinfo.so.5.9", "libtinfo5-copyright.txt"})
        self.assertEqual(pins["symlinks"], {"bin/clang": "clang-18", "lib/libtinfo.so.5": "libtinfo.so.5.9"})
        self.assertEqual(pins["files"]["bin/clang-18"]["sha256"], "7cb5d097969e46eb669a3f834825e426e3661974dfa0749a3928923476891837")
        self.assertEqual(pins["files"]["lib/libtinfo.so.5.9"]["sha256"], "8f4b85599bc2bf2f98b5007f85e5502c26b823df687f95964e454c41f8676416")


if __name__ == "__main__":
    unittest.main()
