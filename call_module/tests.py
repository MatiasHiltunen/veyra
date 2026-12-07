"""R4 closed caller/callee source, image, admission and native execution gate.

Case expectations and mutations are independently transcribed from CONTRACT.md.
The source/resource oracle and real Unicorn execution are compared over complete
arena bytes; neither a successful compilation nor a checker verdict is an oracle.
Default execution requires the pinned external test dependencies. An explicit
--without-external records missing evidence rather than claiming the full gate.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(REPO))

from call_module import emitter, checker, admission, execution, oracle
from native_owner import emitter as owner_emitter
from native_owner import oracle as owner_oracle

U64 = (1 << 64) - 1
PAGE, OWNER_END, CALLER_END = 4096, 4632, 4776
NOP = 0xD503201F
EXTERNAL = True


def source(n=4, k=64, owner_b=128, b=None):
    if b is None:
        b = 48 + owner_b
    return (f"veyra-call-spike 1\nimport owner slots {n} bytes {k} ceiling {owner_b}\n"
            f"declare main bank4 cleanup_credit {owner_b} ceiling {b}\nfn main\n"
            "carry delta arg3\ncall owner\nadd_result delta\nreturn\nend\n")


def fixture(n=4, k=64, owner_b=128, b=None):
    if b is None:
        b = 48 + owner_b
    own_source = owner_oracle.source(n=n, k=k, b=owner_b)
    own = owner_emitter.compile_source(own_source)
    text = source(n, k, owner_b, b)
    artifact = emitter.compile_source(text, own.elf, own.manifest)
    # Caller expectations originate in these source inputs, never a candidate
    # manifest or verifier-returned interface.
    expected = admission.ExpectedInterface(n, k, owner_b, b)
    return text, own_source, own, artifact, expected


def sha(data):
    return hashlib.sha256(data).hexdigest()


def word(data, pc):
    return struct.unpack_from("<I", data, pc)[0]


def put_word(data, pc, value):
    result = bytearray(data)
    struct.pack_into("<I", result, pc, value)
    return bytes(result)


def put_u64(data, at, value):
    result = bytearray(data)
    struct.pack_into("<Q", result, at, value)
    return bytes(result)


def movz(data, pc, value):
    return put_word(data, pc, (word(data, pc) & ~(0xFFFF << 5)) | (value << 5))


def imm12(data, pc, value):
    return put_word(data, pc, (word(data, pc) & ~(0xFFF << 10)) | (value << 10))


def reg(data, pc, field, value):
    shift = {"rd": 0, "rn": 5, "rm": 16}[field]
    return put_word(data, pc, (word(data, pc) & ~(31 << shift)) | (value << shift))


def unscaled(data, pc, value):
    return put_word(data, pc, (word(data, pc) & ~(0x1FF << 12)) | ((value & 0x1FF) << 12))


def branch(pc, target, link=False):
    assert (target - pc) % 4 == 0
    return (0x94000000 if link else 0x14000000) | (((target - pc) // 4) & 0x3FFFFFF)


def conditional(data, pc, *, target=None, cond=None):
    value = word(data, pc)
    if target is not None:
        value = (value & ~(0x7FFFF << 5)) | ((((target - pc) // 4) & 0x7FFFF) << 5)
    if cond is not None:
        value = (value & ~15) | cond
    return put_word(data, pc, value)


def refresh_fixup(manifest, pc, *, value=None, target=None):
    result = copy.deepcopy(manifest)
    record = next(f for f in result["fixups"] if f["site_rva"] == pc)
    if value is not None:
        record["value"] = value
    if target is not None:
        record["target_rva"] = target
        record["value"] = target - pc
    return result


def authority_integer_paths(value, path=()):
    """Enumerate all declared numeric authority, excluding debug-only trees."""
    if type(value) is int:
        yield path, value
    elif type(value) is dict:
        for key, child in value.items():
            if key not in ("stats", "operations"):
                yield from authority_integer_paths(child, path + (key,))
    elif type(value) is list:
        for index, child in enumerate(value):
            yield from authority_integer_paths(child, path + (index,))


def replace_path(value, path, replacement):
    result = copy.deepcopy(value)
    at = result
    for key in path[:-1]:
        at = at[key]
    at[path[-1]] = replacement
    return result


def implementation_hashes():
    paths = ("call_module/CONTRACT.md", "call_module/emitter.py", "call_module/checker.py",
             "call_module/admission.py", "call_module/execution.py", "call_module/oracle.py",
             "call_module/tests.py", "native_owner/checker.py", "native_owner/native_flow.py",
             "native_owner/emitter.py", "native_owner/admission.py", "native_owner/execution.py",
             "native_owner/oracle.py", "spike/checker.py")
    return {path: sha((REPO / path).read_bytes()) for path in paths}


class CompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.own_source, cls.own, cls.artifact, cls.expected = fixture()
        cls.elf, cls.manifest = cls.artifact.elf, cls.artifact.manifest
        cls.labels = cls.manifest["labels"]
        cls.native_cases = []
        cls.compiled_shapes = []
        cls.mutations = []
        cls.authority_counts = {"float_rejections": 0, "bool_rejections": 0}
        cls.positive_controls = []
        cls.hashes = implementation_hashes()

    def reject_image(self, name, data, manifest=None):
        manifest = self.manifest if manifest is None else manifest
        result = checker.verify_image(data, manifest)
        record = {"name": name, "candidate_sha256": sha(data), "accepted": result.get("accepted"),
                  "rejection_stage": result.get("rejection_stage"), "reasons": result.get("reasons", [])}
        type(self).mutations.append(record)
        self.assertIs(result.get("accepted"), False, record)
        self.assertTrue(result.get("reasons"), record)

    def assert_artifact(self, own, artifact, expected):
        m, stats = artifact.manifest, artifact.stats
        self.assertEqual(artifact.elf[PAGE:OWNER_END], own.elf[PAGE:OWNER_END])
        self.assertEqual((len(artifact.elf), m["entry"], m["text_size"], m["ro_size"]),
                         (CALLER_END, OWNER_END, 680, 176))
        self.assertEqual((m["F"], m["C"], m["E"], m["B"]),
                         (48, expected.owner_B, 48 + expected.owner_B, expected.B))
        self.assertEqual(len(m["fixups"]), 11)
        self.assertEqual(len(m["functions"]), 4)
        self.assertEqual(m["functions"][-1], {"name": "caller", "start": OWNER_END, "end": CALLER_END})
        self.assertEqual(m["owner_manifest"], own.manifest)
        self.assertEqual(stats["source_stream_iterations"], 1)
        self.assertEqual(stats["source_body_entries"], 1)
        self.assertEqual(stats["source_operations_emitted"], 4)
        self.assertEqual(stats["native_instructions_committed"], 36)
        self.assertEqual(stats["native_bytes_committed"], 144)
        self.assertEqual(stats["imported_text_bytes"], 536)
        self.assertEqual((stats["patch_writes"], stats["fixup_count"]), (11, 11))
        self.assertTrue(stats["all_patch_fields_resolved"])
        self.assertTrue(all(value == 1 for value in stats["source_line_visits"].values()))
        for key in ("source_seek_calls", "source_body_replays", "finalizer_source_reads",
                    "retained_body_ast_nodes", "retained_source_body_text_bytes",
                    "optimizer_passes", "external_subprocess_invocations", "owner_source_replays"):
            self.assertEqual(stats[key], 0, key)
        verdict = admission.verify_for_interface(artifact.elf, m, expected)
        self.assertIs(verdict["accepted"], True, verdict)
        self.assertEqual(verdict["interface"], {"N": expected.N, "K": expected.K,
                                               "owner_B": expected.owner_B, "B": expected.B})
        self.assertEqual(verdict["call_boundary"], {
            "pc": m["labels"]["call_owner"], "target": PAGE,
            "return_pc": m["labels"]["after_call"], "caller_frame": 48,
            "retained_credit": expected.owner_B,
            "owner_abort": own.manifest["labels"]["stack_abort"],
        })

    def test_all_128_source_shapes_preserve_exact_imported_bytes_and_contracts(self):
        for n in range(1, 9):
            for k in range(16, 257, 16):
                with self.subTest(N=n, K=k):
                    text, own_source, own, artifact, expected = fixture(n, k)
                    self.assert_artifact(own, artifact, expected)
                    type(self).compiled_shapes.append({"N": n, "K": k, "owner_B": 128, "B": 176,
                        "source_sha256": sha(text.encode()), "owner_source_sha256": sha(own_source.encode()),
                        "owner_elf_sha256": sha(own.elf), "elf_sha256": sha(artifact.elf),
                        "manifest_sha256": sha(json.dumps(artifact.manifest, sort_keys=True).encode())})
        self.assertEqual(len(type(self).compiled_shapes), 128)

    def test_source_scan_is_forward_only_and_does_not_recompile_import(self):
        real_io = io.StringIO
        streams = []

        class ForwardOnly(real_io):
            def __init__(self, value):
                super().__init__(value)
                self.iterations = 0
                self.visits = 0
                streams.append(self)

            def __iter__(self):
                self.iterations += 1
                self.assert_single_iteration()
                return self

            def assert_single_iteration(self):
                if self.iterations != 1:
                    raise AssertionError("source iterator replayed")

            def __next__(self):
                value = super().__next__()
                self.visits += 1
                return value

            def seek(self, *args):
                raise AssertionError("source seek")

            def read(self, *args):
                raise AssertionError("source bulk reread")

            def getvalue(self):
                raise AssertionError("source body retained for replay")

        with mock.patch.object(io, "StringIO", ForwardOnly), \
             mock.patch.object(owner_emitter, "compile_source", side_effect=AssertionError("owner source replay")):
            artifact = emitter.compile_source(self.text, self.own.elf, self.own.manifest)
        self.assertEqual(len(streams), 1)
        self.assertEqual((streams[0].iterations, streams[0].visits), (1, self.text.count("\n")))
        self.assertEqual(artifact.elf, self.elf)

    def test_source_comments_hex_limits_and_import_manifest_snapshot(self):
        commented = "\n# before\n" + "\n".join(line + " # note" for line in self.text.splitlines()) + "\n# after\n"
        self.assertEqual(emitter.compile_source(commented, self.own.elf, self.own.manifest).elf, self.elf)
        hexadecimal = self.text.replace("slots 4 bytes 64 ceiling 128", "slots 0x4 bytes 0x40 ceiling 0x80")
        hexadecimal = hexadecimal.replace("cleanup_credit 128 ceiling 176", "cleanup_credit 0x80 ceiling 0xb0")
        self.assertEqual(emitter.compile_source(hexadecimal, self.own.elf, self.own.manifest).elf, self.elf)
        manifest = copy.deepcopy(self.own.manifest)
        artifact = emitter.compile_source(self.text, self.own.elf, manifest)
        manifest["labels"]["view"] = 0
        manifest["N"] = 8
        self.assertEqual(artifact.manifest["owner_manifest"], self.own.manifest)
        exact_lines = self.text + "\n" * (16384 - self.text.count("\n"))
        self.assertEqual(emitter.compile_source(exact_lines, self.own.elf, self.own.manifest).stats["source_lines"], 16384)
        exact_line = self.text + "#" + "x" * 16382 + "\n"
        self.assertEqual(emitter.compile_source(exact_line, self.own.elf, self.own.manifest).elf, self.elf)
        remaining = 1048576 - len(self.text.encode())
        whole, tail = divmod(remaining, 16384)
        exact_bytes = self.text + ("#" + "x" * 16382 + "\n") * whole
        exact_bytes += "#" + "x" * (tail - 1) if tail else ""
        self.assertEqual(len(exact_bytes.encode()), 1048576)
        self.assertEqual(emitter.compile_source(exact_bytes, self.own.elf, self.own.manifest).elf, self.elf)
        for text in (exact_lines + "\n", self.text + "#" + "x" * 16383 + "\n", exact_bytes + "x"):
            with self.subTest(bytes=len(text.encode())):
                with self.assertRaises((ValueError, TypeError)):
                    emitter.compile_source(text, self.own.elf, self.own.manifest)

    def test_rejects_missing_reordered_or_repeated_operations_and_bad_headers(self):
        invalid = [self.text.replace(line + "\n", "") for line in
                   ("carry delta arg3", "call owner", "add_result delta", "return", "end")]
        invalid += [self.text.replace("call owner\nadd_result delta", "add_result delta\ncall owner"),
                    self.text.replace("call owner\n", "call owner\ncall owner\n"),
                    self.text + "fn main\n", self.text.replace("arg3", "arg2"),
                    self.text.replace("call owner", "call release"),
                    self.text.replace("cleanup_credit 128", "cleanup_credit 112"),
                    self.text.replace("ceiling 176", "ceiling 160"),
                    self.text.replace("ceiling 176", "ceiling 177"),
                    self.text.replace("bank4", "bank0"),
                    self.text.replace("slots 4", "slots 0"),
                    self.text.replace("bytes 64", "bytes 63"),
                    self.text.replace("slots 4", "slots True"),
                    self.text.replace("ceiling 176", "ceiling 16777232")]
        for text in invalid:
            with self.subTest(source=text):
                with self.assertRaises((ValueError, TypeError)):
                    emitter.compile_source(text, self.own.elf, self.own.manifest)

    def test_all_authority_integers_reject_floats_and_equal_boolean_values(self):
        paths = list(authority_integer_paths(self.manifest))
        self.assertGreater(len(paths), 100)
        for path, value in paths:
            with self.subTest(path=path, kind="float"):
                verdict = checker.verify_image(self.elf, replace_path(self.manifest, path, float(value)))
                self.assertIs(verdict["accepted"], False, (path, verdict))
                type(self).authority_counts["float_rejections"] += 1
            if value in (0, 1):
                with self.subTest(path=path, kind="bool"):
                    verdict = checker.verify_image(self.elf, replace_path(self.manifest, path, bool(value)))
                    self.assertIs(verdict["accepted"], False, (path, verdict))
                    type(self).authority_counts["bool_rejections"] += 1
        for index in range(len(self.manifest["fixups"])):
            altered = copy.deepcopy(self.manifest)
            altered["fixups"][index]["signed"] = int(altered["fixups"][index]["signed"])
            self.assertIs(checker.verify_image(self.elf, altered)["accepted"], False)

    def test_caller_binding_is_independent_and_changed_contract_is_distinct(self):
        for n, k, owner_b, b in ((5, 64, 128, 176), (4, 80, 128, 176),
                                  (4, 64, 144, 192), (4, 64, 128, 192)):
            with self.subTest(N=n, K=k, owner_B=owner_b, B=b):
                _, _, _, artifact, expected = fixture(n, k, owner_b, b)
                self.assertTrue(checker.verify_image(artifact.elf, artifact.manifest)["accepted"])
                self.assertTrue(admission.verify_for_interface(artifact.elf, artifact.manifest, expected)["accepted"])
                pinned = admission.verify_for_interface(artifact.elf, artifact.manifest, self.expected)
                self.assertIs(pinned["accepted"], False)
                self.assertIs(pinned["image_accepted"], True)
                self.assertEqual(pinned["rejection_stage"], "interface_binding")
        for field in ("N", "K", "owner_B", "B"):
            for value in (True, 1.0, "128", -1):
                values = dict(N=4, K=64, owner_B=128, B=176)
                values[field] = value
                with self.subTest(field=field, value=value):
                    with self.assertRaises((ValueError, TypeError)):
                        admission.ExpectedInterface(**values)
        forged = copy.deepcopy(self.manifest)
        forged["expected_interface"] = {"N": 8, "K": 256, "owner_B": 128, "B": 176}
        forged["decoded_constants"] = {"N": 8, "K": 256}
        result = admission.verify_for_interface(self.elf, forged, admission.ExpectedInterface(8, 256, 128, 176))
        self.assertIs(result["accepted"], False)

    def test_actual_prefix_mutations_and_import_mismatch_reject(self):
        labels = self.own.manifest["labels"]
        variants = [
            ("owner_release_omits_live_store", put_word(self.elf, labels["release_body"] + 4, NOP)),
            ("owner_reads_stale_overwritten_pointer", put_word(self.elf, labels["reload_ptr"], word(self.elf, labels["ptr"] + 8))),
            ("owner_cleanup_skips_index", imm12(self.elf, labels["next"], 2)),
            ("owner_branch_escapes_into_caller", put_word(self.elf, labels["cleanup_entry"], branch(labels["cleanup_entry"], OWNER_END))),
            ("owner_guard_frame_shrunk", movz(self.elf, PAGE, 112)),
        ]
        for name, data in variants:
            with self.subTest(mutation=name):
                manifest = copy.deepcopy(self.manifest)
                # Put proposed originals in the explicitly ignored diagnostic
                # tree. The unmodified final bytes still admit, so a rejection
                # below cannot be explained by an unknown top-level field.
                manifest["stats"]["owner_elf"] = self.own.elf.hex()
                manifest["stats"]["owner_sha256"] = sha(self.own.elf)
                manifest["stats"]["owner_verdict"] = {"accepted": True}
                self.assertIs(checker.verify_image(self.elf, manifest)["accepted"], True)
                self.reject_image(name, data, manifest)
        for field, value in (("N", 3), ("K", 48), ("owner_B", 144)):
            manifest = copy.deepcopy(self.manifest)
            manifest[field] = value
            self.reject_image("mismatched_import_" + field, self.elf, manifest)
        # A supplied accepted original cannot compensate for a coordinated
        # mutation of actual final bytes plus nested callee metadata.
        data = put_word(self.elf, labels["fail_offset"] + 12, NOP)
        manifest = copy.deepcopy(self.manifest)
        manifest["owner_manifest"]["fixups"] = [f for f in manifest["owner_manifest"]["fixups"]
                                                if f["site_rva"] != labels["fail_offset"] + 12]
        self.reject_image("coordinated_owner_release_removal", data, manifest)

    def test_actual_caller_targets_flags_status_count_and_frame_mutations(self):
        labels, elf = self.labels, self.elf
        call, post, add, over, epi = (labels[k] for k in ("call_owner", "after_call", "add_result", "overflow", "epilogue"))
        variants = [
            ("call_owner_body", put_word(elf, call, branch(call, self.own.manifest["labels"]["body_start"], True)), refresh_fixup(self.manifest, call, target=self.own.manifest["labels"]["body_start"])),
            ("call_release_helper", put_word(elf, call, branch(call, self.own.manifest["labels"]["release"], True)), refresh_fixup(self.manifest, call, target=self.own.manifest["labels"]["release"])),
            ("call_owner_interior", put_word(elf, call, branch(call, PAGE + 4, True)), refresh_fixup(self.manifest, call, target=PAGE + 4)),
            ("call_caller_entry", put_word(elf, call, branch(call, OWNER_END, True)), refresh_fixup(self.manifest, call, target=OWNER_END)),
            ("call_no_link", put_word(elf, call, branch(call, PAGE)), self.manifest),
            ("call_omitted", put_word(elf, call, NOP), self.manifest),
            ("delta_captured_from_offset", reg(elf, labels["carry_delta"], "rm", 2), self.manifest),
            ("delta_clobbered_argument_x0", reg(elf, labels["carry_delta"], "rd", 0), self.manifest),
            ("owner_failure_status_test_x2", reg(elf, post, "rn", 2), self.manifest),
            ("owner_failure_branch_reversed", conditional(elf, post + 4, cond=0), self.manifest),
            ("owner_failure_falls_through_to_add", put_word(elf, post + 4, NOP), self.manifest),
            ("add_without_overflow_flags", put_word(elf, add, word(elf, add) & ~(1 << 29)), self.manifest),
            ("add_wrong_saved_delta", reg(elf, add, "rm", 20), self.manifest),
            ("add_overwrites_retirement_count", reg(elf, add, "rd", 2), self.manifest),
            ("overflow_condition_reversed", conditional(elf, add + 4, cond=3), self.manifest),
            ("overflow_guard_omitted", put_word(elf, add + 4, NOP), self.manifest),
            ("overflow_nonzero_result", movz(elf, over, 1), self.manifest),
            ("overflow_wrong_failure_code", movz(elf, over + 4, 3), self.manifest),
            ("overflow_overwrites_retirement_count", reg(elf, over + 4, "rd", 2), self.manifest),
            ("restore_wrong_x19_home", unscaled(elf, epi, -16), self.manifest),
            ("restore_overwrites_stack_floor", reg(elf, epi, "rd", 28), self.manifest),
            ("restore_wrong_SP", imm12(elf, epi + 16, 16), self.manifest),
            ("return_wrong_link_register", reg(elf, epi + 24, "rn", 19), self.manifest),
            ("caller_stack_failure_not_terminal", put_word(elf, labels["stack_abort"], NOP), self.manifest),
        ]
        for role, value in (("headroom_E_lo16", 160), ("frame_F_lo16", 32)):
            fix = next(f for f in self.manifest["fixups"] if f["kind"] == role)
            manifest = refresh_fixup(self.manifest, fix["site_rva"], value=value)
            manifest["E" if role.startswith("headroom") else "F"] = value
            variants.append(("coordinated_" + role + "_too_small", movz(elf, fix["site_rva"], value), manifest))
        for name, data, manifest in variants:
            with self.subTest(mutation=name):
                self.reject_image(name, data, manifest)

    def test_entire_outer_container_and_function_partition_are_checked(self):
        variants = [
            ("entry_skips_caller_preflight", put_u64(self.elf, 24, self.labels["body_start"])),
            ("entry_targets_owner_directly", put_u64(self.elf, 24, PAGE)),
            ("RX_memory_tail", put_u64(self.elf, 160, 8192)),
            ("file_tail", self.elf + bytes(8)),
            ("unmapped_padding_data", self.elf[:176] + b"X" + self.elf[177:]),
        ]
        value = bytearray(self.elf)
        struct.pack_into("<I", value, 124, 7)
        variants.append(("writable_executable_segment", bytes(value)))
        for name, data in variants:
            with self.subTest(mutation=name):
                self.reject_image(name, data)
        manifest = copy.deepcopy(self.manifest)
        manifest["functions"][-1]["start"] = PAGE
        self.reject_image("overlapping_function_partition", self.elf, manifest)
        manifest = copy.deepcopy(self.manifest)
        manifest["labels"]["after_call"] += 4
        self.reject_image("forged_call_return_label", self.elf, manifest)

    def test_behaviorally_irrelevant_owner_literal_and_zero_encoding_controls(self):
        overwrite = self.own.manifest["labels"]["overwrite_offset"]
        controls = [("owner_overwrite_literal_is_debug_only", movz(self.elf, overwrite, 7)),
                    ("equivalent_zero_immediate_encoding", put_word(self.elf, OWNER_END + 8,
                        word(self.elf, OWNER_END + 8) | (1 << 22)))]
        for name, data in controls:
            with self.subTest(control=name):
                result = admission.verify_for_interface(data, self.manifest, self.expected)
                self.assertIs(result["accepted"], True, result)
                type(self).positive_controls.append({"name": name, "accepted": True, "sha256": sha(data)})

    def test_source_oracle_uses_no_emitter_or_native_verdict(self):
        arena = owner_oracle.make_arena(4, 64, 15)
        with mock.patch.object(emitter, "compile_source", side_effect=AssertionError("oracle compiled caller")), \
             mock.patch.object(owner_emitter, "compile_source", side_effect=AssertionError("oracle compiled owner")), \
             mock.patch.object(checker, "verify_image", side_effect=AssertionError("oracle asked native checker")):
            result = oracle.evaluate(self.text, self.own_source, arena, 1, 3, 0, 176)
        self.assertEqual((result["status"], result["failure"], result["released"]), ("return", 0, 4))
        self.assertEqual(owner_oracle.get64(result["data"], 0), 0)
        self.assertEqual(owner_oracle.get64(result["data"], 8), 1)

    def native_case(self, fixture_data, arena, index, offset, delta, *, extent=None, bias=0x10000000, label=""):
        text, own_source, own, artifact, expected = fixture_data
        actual_extent = 48 + expected.owner_B if extent is None else extent
        wanted = oracle.evaluate(text, own_source, arena, index, offset, delta, actual_extent)
        got = execution.execute(artifact.elf, artifact.manifest, arena, index, offset, delta,
                                expected_interface=expected, extent=extent, bias=bias)
        for field in ("status", "result", "failure", "released", "data"):
            self.assertEqual(got[field], wanted[field], (label, field, index, offset, delta, actual_extent))
        boundary = got["stats"]["call_boundary"]
        self.assertEqual((boundary["caller_frame"], boundary["retained_credit"]), (48, expected.owner_B))
        if got["status"] == "stack_abort":
            self.assertEqual((boundary["entries"], boundary["returns"]), (0, 0))
            self.assertEqual(got["stats"]["stack_writes"], 0)
            self.assertEqual(got["stats"]["arena_writes"], 0)
            self.assertEqual(got["data"], arena.data)
        else:
            self.assertEqual((boundary["entries"], boundary["returns"]), (1, 1))
            self.assertEqual(boundary["owner_released"], got["released"])
            self.assertEqual(boundary["owner_status"], 0 if got["failure"] == 4 else got["failure"])
            self.assertEqual(got["released"], owner_oracle.admit(arena)["buffer_owners"])
            self.assertEqual(owner_oracle.get64(got["data"], 0), 0)
            self.assertEqual(owner_oracle.get64(got["data"], 8), 1)
        record = {"label": label, "N": expected.N, "K": expected.K,
                  "owner_B": expected.owner_B, "B": expected.B, "I": index, "O": offset, "D": delta,
                  "extent": actual_extent, "bias": bias, "arena_sha256": sha(arena.data),
                  "elf_sha256": sha(artifact.elf), "status": got["status"], "result": got["result"],
                  "failure": got["failure"], "released": got["released"], "data_sha256": sha(got["data"]),
                  "call_boundary": dict(boundary)}
        type(self).native_cases.append(record)
        return got

    def test_native_all_shapes_status_priority_and_unaligned_offsets(self):
        if not EXTERNAL:
            self.skipTest("external AArch64 execution explicitly disabled")
        before = len(type(self).native_cases)
        for n in range(1, 9):
            for k in range(16, 257, 16):
                fx = fixture(n, k)
                full = owner_oracle.make_arena(n, k, (1 << n) - 1)
                empty = owner_oracle.make_arena(n, k, 0, empty_payload=U64)
                probes = [(full, 0, 0, 0, 0, "shape_success"),
                          (full, n - 1, 1, 1, 0, "shape_unaligned"),
                          (full, n - 1, k - 8, U64, 4, "shape_last_offset_overflow"),
                          (full, n, U64, U64, 1, "shape_index_priority"),
                          (empty, 0, U64, U64, 2, "shape_empty_priority"),
                          (full, 0, k - 7, U64, 3, "shape_offset_priority")]
                for arena, index, offset, delta, failure, label in probes:
                    with self.subTest(N=n, K=k, case=label):
                        got = self.native_case(fx, arena, index, offset, delta, label=label)
                        self.assertEqual(got["failure"], failure)
            print(f"R4 native shapes: completed N={n}", flush=True)
        self.assertEqual(len(type(self).native_cases) - before, 768)

    def test_native_every_occupancy_mask_at_K64(self):
        if not EXTERNAL:
            self.skipTest("external AArch64 execution explicitly disabled")
        before = len(type(self).native_cases)
        for n in range(1, 9):
            fx = fixture(n, 64)
            permutation = list(range(n)) if n % 2 else list(reversed(range(n)))
            for mask in range(1 << n):
                with self.subTest(N=n, mask=mask):
                    arena = owner_oracle.make_arena(n, 64, mask, permutation=permutation, empty_payload=U64)
                    got = self.native_case(fx, arena, n - 1, 7 if mask % 2 else 56, 0,
                                           label=f"occupancy_{mask}")
                    self.assertEqual(got["released"], mask.bit_count())
        self.assertEqual(len(type(self).native_cases) - before, 510)

    def test_native_exact_stack_credit_high_constants_bias_and_scalar_boundaries(self):
        if not EXTERNAL:
            self.skipTest("external AArch64 execution explicitly disabled")
        for owner_b in (128, 144, 65520, 65536, 1048576):
            fx = fixture(5, 240, owner_b, b=16777216)
            self.assert_artifact(fx[2], fx[3], fx[4])
            arena = owner_oracle.make_arena(5, 240, 0b10101, permutation=[2, 4, 1, 0, 3])
            extent = 48 + owner_b
            for supplied in (extent - 16, extent, extent + 16):
                for bias in (0x10000000, 0x21111000):
                    with self.subTest(owner_B=owner_b, extent=supplied, bias=bias):
                        got = self.native_case(fx, arena, 0, 231, 0, extent=supplied, bias=bias,
                                               label="credit_and_bias")
                        self.assertEqual(got["status"], "stack_abort" if supplied < extent else "return")
        arena = owner_oracle.make_arena(4, 64, 15)
        pointer = owner_oracle.get64(arena.data, 24)
        base_value = owner_oracle.get64(arena.data, pointer - arena.base + 3)
        fx = (self.text, self.own_source, self.own, self.artifact, self.expected)
        for delta, result, failure in ((0, base_value, 0), (U64 - base_value, U64, 0),
                                        (U64 - base_value + 1, 0, 4), (U64, 0, 4)):
            with self.subTest(D=delta):
                got = self.native_case(fx, arena, 0, 3, delta, label="scalar_exact_overflow_boundary")
                self.assertEqual((got["result"], got["failure"]), (result, failure))
        for index, offset, failure in ((U64, U64, 1), (0, U64, 3), (0, (1 << 63), 3)):
            got = self.native_case(fx, arena, index, offset, U64, label="u64_argument_boundary")
            self.assertEqual(got["failure"], failure)
        self.native_case(fx, arena, 0, 0, 0, extent=0, label="zero_stack_credit")

    def test_native_admission_rejects_before_engine_construction(self):
        if not EXTERNAL:
            self.skipTest("external AArch64 execution explicitly disabled")
        import unicorn
        arena = owner_oracle.make_arena(4, 64, 15)
        cases = []
        for name in ("index", "offset", "delta"):
            for value in (True, 0.0, -1, U64 + 1):
                arguments = dict(index=0, offset=0, delta=0)
                arguments[name] = value
                cases.append((name, arguments, self.elf, self.manifest, arena, self.expected, 176))
        cases += [("bad_image", dict(index=0, offset=0, delta=0), put_word(self.elf, self.labels["call_owner"], NOP), self.manifest, arena, self.expected, 176),
                  ("wrong_interface", dict(index=0, offset=0, delta=0), self.elf, self.manifest, arena, admission.ExpectedInterface(5, 64, 128, 176), 176),
                  ("wrong_arena", dict(index=0, offset=0, delta=0), self.elf, self.manifest, owner_oracle.make_arena(5, 64, 31), self.expected, 176),
                  ("bad_extent", dict(index=0, offset=0, delta=0), self.elf, self.manifest, arena, self.expected, 175)]
        with mock.patch.object(unicorn, "Uc", side_effect=AssertionError("invalid input reached emulator")):
            for name, arguments, data, manifest, supplied_arena, expected, extent in cases:
                with self.subTest(case=name, arguments=arguments):
                    with self.assertRaises((ValueError, TypeError)):
                        execution.execute(data, manifest, supplied_arena, **arguments,
                                          expected_interface=expected, extent=extent)

    def test_z_inputs_unchanged_during_gate(self):
        self.assertEqual(implementation_hashes(), type(self).hashes)


def main(argv=None):
    global EXTERNAL
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=ROOT / "results/summary.json")
    parser.add_argument("--without-external", action="store_true", help="explicitly omit Unicorn evidence")
    args = parser.parse_args(argv)
    EXTERNAL = not args.without_external
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CompositionTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    failures = [{"test": str(test), "traceback": traceback} for test, traceback in result.failures + result.errors]
    skipped = [{"test": str(test), "reason": why} for test, why in result.skipped]
    cls = CompositionTests
    outcomes = {}
    for case in cls.native_cases:
        name = "stack_abort" if case["status"] == "stack_abort" else str(case["failure"])
        outcomes[name] = outcomes.get(name, 0) + 1
    report = {
        "status": "passed" if result.wasSuccessful() else "failed",
        "full_gate": result.wasSuccessful() and EXTERNAL and not skipped,
        "external_execution_requested": EXTERNAL,
        "unit_tests": result.testsRun, "skipped": skipped, "failures": failures,
        "scope": "closed actual native caller/owner composition with checked scalar result addition; not a general linker, soundness theorem, OS or performance claim",
        "implementation_sha256": implementation_hashes(),
        "source_shapes": len(cls.compiled_shapes), "compiled_shapes": cls.compiled_shapes,
        "mutation_count": len(cls.mutations), "mutations": cls.mutations,
        "authority_type_regressions": cls.authority_counts, "positive_controls": cls.positive_controls,
        "native_execution_cases": len(cls.native_cases), "native_outcomes": outcomes, "native_cases": cls.native_cases,
        "limitations": [
            "Typed arena, resident Normal memory, disjoint representable extents and trusted entry SP/x28 remain caller premises.",
            "The owner implementation remains the closed existing profile; only the declared caller recipe and one native import are admitted.",
            "Native success/failure/resource checks are finite concrete experiments, not exhaustive 64-bit input or arbitrary-program proofs.",
            "Verification uses the existing independent decoder and actual-prefix owner checker; their soundness is not mechanically proved.",
            "Owner source evaluation and the concrete lifetime observer remain complementary trusted test implementations.",
            "No boot, SMP, exceptions, concurrency, DMA, hardware timing or compiler performance claim follows.",
        ],
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "full_gate", "unit_tests", "source_shapes", "mutation_count", "native_execution_cases", "native_outcomes")}, indent=2))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
