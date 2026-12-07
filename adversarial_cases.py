#!/usr/bin/env python3
"""Independent adversarial & boundary cases for VEYRA native_owner.

UNEXECUTED: written from static code review without a Python execution sandbox.
Place at the extracted bundle root and run:
    .venv/bin/python adversarial_cases.py

Phase A inspects only the pre-generated n8_k64 fixture and never imports emitter.
Phase B compiles two new non-fixture boundary/permutation .vow sources.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "native_owner"))

from checker import decode_word, verify_image
from execution import execute
from oracle import evaluate, make_arena

U64_MAX = (1 << 64) - 1
GENERATED = ROOT / "native_owner" / "examples" / "generated"
EXAMPLES = ROOT / "native_owner" / "examples"


def read_word(elf: bytes, offset: int) -> int:
    return struct.unpack_from("<I", elf, offset)[0]


def patch_word(elf: bytes, offset: int, word: int) -> bytes:
    buf = bytearray(elf)
    struct.pack_into("<I", buf, offset, word)
    return bytes(buf)


def patch_imm12(elf: bytes, offset: int, imm12: int) -> bytes:
    w = read_word(elf, offset)
    return patch_word(elf, offset, (w & ~(0xFFF << 10)) | ((imm12 & 0xFFF) << 10))


def patch_movz_imm16(elf: bytes, offset: int, imm16: int) -> bytes:
    w = read_word(elf, offset)
    return patch_word(elf, offset, (w & ~(0xFFFF << 5)) | ((imm16 & 0xFFFF) << 5))


def patch_u64(elf: bytes, offset: int, value: int) -> bytes:
    buf = bytearray(elf)
    struct.pack_into("<Q", buf, offset, value)
    return bytes(buf)


def exported_contract(manifest: dict) -> dict:
    return {
        "N": manifest.get("N"),
        "K": manifest.get("K"),
        "B": manifest.get("B"),
        "F": manifest.get("F"),
        "E": manifest.get("E"),
    }


def run_oracle_comparison(
    elf: bytes,
    manifest: dict,
    source_text: str,
    arena,
    index: int,
    offset: int,
    extent: int = 128,
    bias: int | None = None,
) -> dict:
    ref = evaluate(source_text, arena, index, offset, extent)
    kwargs = {"extent": extent}
    if bias is not None:
        kwargs["bias"] = bias
    try:
        nat = execute(elf, manifest, arena, index, offset, **kwargs)
    except Exception as exc:
        return {"execution_error": f"{type(exc).__name__}: {exc}"}
    diffs = [
        k for k in ("status", "result", "failure", "released", "data")
        if nat.get(k) != ref.get(k)
    ]
    return {
        "status": nat.get("status"),
        "result": nat.get("result"),
        "failure": nat.get("failure"),
        "released": nat.get("released"),
        "matches_source_oracle": not diffs,
        "mismatched_keys": diffs,
    }


def phase_a_checker_and_mutations() -> list[dict]:
    elf = (GENERATED / "n8_k64.elf").read_bytes()
    manifest = json.loads((GENERATED / "n8_k64.manifest.json").read_text(encoding="utf-8"))
    source_text = (EXAMPLES / "n8_k64.vow").read_text(encoding="utf-8")
    base_contract = exported_contract(manifest)
    labels = manifest["labels"]

    base_verdict = verify_image(elf, manifest)
    assert base_verdict["accepted"], f"baseline n8_k64 failed verification: {base_verdict}"

    perm = [5, 2, 7, 0, 4, 1, 6, 3]
    arena_full = make_arena(8, 64, 0xFF, permutation=perm)
    arena_sparse = make_arena(8, 64, 0b10100101, permutation=perm, empty_payload=U64_MAX)

    results: list[dict] = []

    def record(
        case_id: str,
        category_expected: str,
        target: str,
        before: str,
        after: str,
        mut_elf: bytes,
        mut_manifest: dict,
        arena=arena_full,
        index: int = 2,
        offset: int = 7,
        run_if_accepted: bool = True,
    ) -> None:
        verdict = verify_image(mut_elf, mut_manifest)
        entry = {
            "case": case_id,
            "expected_outcome": category_expected,
            "target": target,
            "before": before,
            "after": after,
            "original_contract": base_contract,
            "mutated_elf_sha256": hashlib.sha256(mut_elf).hexdigest()[:16],
            "admissible_input": {"index": index, "offset": offset, "extent": 128},
            "verifier_accepted": verdict["accepted"],
            "verifier_reasons": verdict.get("reasons", []),
        }
        if verdict["accepted"] and run_if_accepted:
            entry["execution"] = run_oracle_comparison(
                mut_elf, mut_manifest, source_text, arena, index, offset, extent=128
            )
        results.append(entry)

    # A1: Inflate PT_LOAD RX p_memsz (ELF offset 160) while leaving p_filesz = 536.
    old_memsz = struct.unpack_from("<Q", elf, 160)[0]
    record(
        "A1_text_memsz_inflated",
        "Outcome 1/6 probe (NO-02: native_owner/checker.py omits text.memsz == text.filesz)",
        "ELF offset 160 (PT_LOAD[1].p_memsz)",
        str(old_memsz),
        "8192",
        patch_u64(elf, 160, 8192),
        copy.deepcopy(manifest),
        run_if_accepted=True,
    )

    # A2: Append 64 uninspected zero bytes past the end of the ELF file.
    record(
        "A2_elf_trailing_bytes",
        "Outcome 1/6 probe (parse_elf trailing-byte coverage)",
        f"ELF EOF offset {len(elf)}",
        f"len={len(elf)}",
        f"len={len(elf) + 64}",
        elf + bytes(64),
        copy.deepcopy(manifest),
        run_if_accepted=False,
    )

    # A3: Boolean-as-integer confusion in typed fixup metadata (NO-03).
    m_bool = copy.deepcopy(manifest)
    f0 = next(f for f in m_bool["fixups"] if f["site_rva"] == 4096)
    old_f0 = (f0["scale"], f0["min"], f0["offset"])
    f0["scale"] = True
    f0["min"] = False
    f0["offset"] = False
    record(
        "A3_fixup_bool_confusion",
        "Outcome 5 / checker manifest-typing defect (NO-03: True==1, False==0)",
        "manifest.fixups[site_rva=4096].{scale,min,offset}",
        repr(old_f0),
        "(True, False, False)",
        elf,
        m_bool,
        run_if_accepted=True,
    )

    # A4: Float-as-integer confusion in manifest RVAs/frame fields (NO-03).
    m_float = copy.deepcopy(manifest)
    m_float["entry"] = float(m_float["entry"])
    m_float["F"] = float(m_float["F"])
    m_float["E"] = float(m_float["E"])
    m_float["homes"]["ptr"] = float(m_float["homes"]["ptr"])
    m_float["labels"]["end_view"] = float(m_float["labels"]["end_view"])
    m_float["functions"][0]["start"] = float(m_float["functions"][0]["start"])
    record(
        "A4_manifest_float_confusion",
        "Outcome 5 / checker manifest-typing defect (NO-03: float==int; probes execution.py)",
        "manifest.{entry,F,E,homes.ptr,labels.end_view,functions[0].start}",
        "int fields",
        "float fields (4096.0, 112.0, 128.0, 88.0, 4296.0, 4096.0)",
        elf,
        m_float,
        run_if_accepted=True,
    )

    # A5: Coordinated ELF + manifest shrink of N from 8 to 4 (different exported contract).
    pc_take = labels["take"]
    pc_loop = labels["loop"]
    elf_n4 = patch_imm12(patch_imm12(elf, pc_take, 4), pc_loop, 4)
    m_n4 = copy.deepcopy(manifest)
    m_n4["N"] = 4
    record(
        "A5_coordinated_N_shrink",
        "Outcome 3 (safe module with different exported contract N=4; fails N=8 caller oracle)",
        f"PC {pc_take:#x} & {pc_loop:#x} + manifest.N",
        f"N=8 ({read_word(elf, pc_take):08x}, {read_word(elf, pc_loop):08x})",
        f"N=4 ({read_word(elf_n4, pc_take):08x}, {read_word(elf_n4, pc_loop):08x})",
        elf_n4,
        m_n4,
        arena=arena_full,
        index=5,  # Valid for N=8, fails with status=1 under mutated N=4.
        offset=7,
        run_if_accepted=True,
    )

    # A6: Raise manifest.B from 128 to 1048576 with zero ELF changes.
    m_bigB = copy.deepcopy(manifest)
    m_bigB["B"] = 1048576
    record(
        "A6_manifest_B_inflated",
        "Outcome 3 (B is unencoded in ELF; accepted as different exported ceiling)",
        "manifest.B",
        str(manifest["B"]),
        "1048576",
        elf,
        m_bigB,
        run_if_accepted=True,
    )

    # A7: Mutate overwrite_offset literal in ELF without touching manifest.operations.
    pc_ow = labels["overwrite_offset"]
    elf_ow = patch_movz_imm16(elf, pc_ow, 0)
    record(
        "A7_overwrite_literal_mutated",
        "Outcome 2/5 boundary (accepted despite stale manifest.operations; observably identical here)",
        f"PC {pc_ow:#x} (overwrite_offset)",
        f"{read_word(elf, pc_ow):08x} (imm=4095)",
        f"{read_word(elf_ow, pc_ow):08x} (imm=0)",
        elf_ow,
        copy.deepcopy(manifest),
        arena=arena_full,
        index=2,
        offset=7,
        run_if_accepted=True,
    )

    # A8: Coordinated non-canonical padded frame F=128, E=144, B=144.
    f_lo_site = next(f["site_rva"] for f in manifest["fixups"] if f["kind"] == "frame_F_lo16")
    e_lo_site = next(f["site_rva"] for f in manifest["fixups"] if f["kind"] == "headroom_E_lo16")
    elf_pad = patch_movz_imm16(patch_movz_imm16(elf, f_lo_site, 128), e_lo_site, 144)
    m_pad = copy.deepcopy(manifest)
    m_pad["F"], m_pad["E"], m_pad["B"] = 128, 144, 144
    for f in m_pad["fixups"]:
        if f["kind"] == "frame_F_lo16":
            f["value"] = 128
        elif f["kind"] == "headroom_E_lo16":
            f["value"] = 144
    record(
        "A8_noncanonical_padded_frame",
        "Outcome 5 (rejected noncanonical padded frame; canonical_F is fixed at 112)",
        f"PC {e_lo_site:#x} & {f_lo_site:#x} + manifest.{{F,E,B,fixups}}",
        "F=112, E=128, B=128",
        "F=128, E=144, B=144",
        elf_pad,
        m_pad,
        run_if_accepted=False,
    )

    # A9: Coordinated fail_offset release removal with matching fixup deletion.
    pc_fo_bl = labels["fail_offset"] + 12
    elf_norel = patch_word(elf, pc_fo_bl, 0xD503201F)  # NOP
    m_norel = copy.deepcopy(manifest)
    m_norel["fixups"] = [f for f in m_norel["fixups"] if f["site_rva"] != pc_fo_bl]
    record(
        "A9_fail_offset_skip_release",
        "Outcome 1 attack (must be rejected even with fixup list synchronized)",
        f"PC {pc_fo_bl:#x} (fail_offset BL release -> NOP) + manifest.fixups",
        f"{read_word(elf, pc_fo_bl):08x} (BL release)",
        "d503201f (NOP), call26 fixup removed",
        elf_norel,
        m_norel,
        arena=arena_sparse,
        index=0,
        offset=64,
        run_if_accepted=False,
    )

    # A10: Multi-bit mutation setting sh=1 (LSL #12) on all imm==0 add_imm/sub_imm sites.
    elf_sh12 = elf
    flipped_pcs: list[int] = []
    for pc in range(4096, len(elf), 4):
        w = read_word(elf, pc)
        ins = decode_word(w, pc)
        if ins.op in ("add_imm", "sub_imm") and ins.imm == 0:
            elf_sh12 = patch_word(elf_sh12, pc, w ^ (1 << 22))
            flipped_pcs.append(pc)
    record(
        "A10_all_zero_imm_lsl12",
        "Outcome 5 / equivalence probe (simultaneous noncanonical #0, LSL #12 encodings)",
        f"{len(flipped_pcs)} zero-imm sites: {[hex(p) for p in flipped_pcs]}",
        "sh=0 (#0)",
        "sh=1 (#0, LSL #12)",
        elf_sh12,
        copy.deepcopy(manifest),
        arena=arena_sparse,
        index=2,
        offset=56,
        run_if_accepted=True,
    )

    return results


def phase_b_valid_boundary_samples() -> list[dict]:
    # Imported only in Phase B, after Phase A checker-only assessment.
    from emitter import compile_source

    samples = [
        (
            "B1_n7_k48_boundary_and_alias_bits",
            (
                "veyra-owner-spike 1\n"
                "declare main slots 7 bytes 48 cleanup_credit 16 ceiling 144\n"
                "fn main\n"
                "take\nview\nptr\nspill_view\nspill_ptr\n"
                "overwrite_offset 0\ncall_clobber\nreload_view\nreload_ptr\n"
                "read\nend_view\nput\ncleanup\nreturn\nend\n"
            ),
            7,
            48,
            0b1011001,
            [4, 0, 6, 2, 5, 1, 3],
            [
                ("unaligned_max_valid_offset", 6, 40, 128, None),  # O = K - 8 = 40
                ("offset_off_by_one", 6, 41, 128, None),           # O = K - 7 = 41 -> status 3
                ("offset_u64_max", 0, U64_MAX, 128, None),         # status 3
                ("empty_slot_adversarial_bits", 1, 0, 128, None),  # status 2
                ("index_eq_N", 7, 0, 128, None),                   # status 1
                ("index_u64_max", U64_MAX, 0, 128, None),          # status 1
            ],
        ),
        (
            "B2_n5_k240_maxB_and_stack_floor",
            (
                "veyra-owner-spike 1\n"
                "declare main slots 5 bytes 240 cleanup_credit 16 ceiling 1048576\n"
                "fn main\n"
                "take\nview\nptr\nspill_view\nspill_ptr\n"
                "overwrite_offset 0xbeef\ncall_clobber\nreload_view\nreload_ptr\n"
                "read\nend_view\nput\ncleanup\nreturn\nend\n"
            ),
            5,
            240,
            0b11111,
            [2, 4, 0, 3, 1],
            [
                ("unaligned_O231_bias", 3, 231, 128, 0x21111000),
                ("max_valid_O232_bias", 4, 232, 128, 0x21111000),
                ("stack_extent_E_minus_16_brk", 0, 0, 112, 0x21111000),
            ],
        ),
    ]

    out: list[dict] = []
    for name, src, n, k, mask, perm, probes in samples:
        art = compile_source(src)
        verdict = verify_image(art.elf, art.manifest)
        arena = make_arena(n, k, mask, permutation=perm, empty_payload=0xDEADBEEFCAFEBABE)
        probe_results = []
        if verdict["accepted"]:
            for label, idx, off, ext, bias in probes:
                res = run_oracle_comparison(
                    art.elf, art.manifest, src, arena, idx, off, extent=ext, bias=bias
                )
                probe_results.append({"probe": label, "index": idx, "offset": off, "extent": ext, **res})
        out.append({
            "sample": name,
            "contract": exported_contract(art.manifest),
            "verifier_accepted": verdict["accepted"],
            "verifier_reasons": verdict.get("reasons", []),
            "emitter_stats_summary": {
                "source_stream_iterations": art.stats["source_stream_iterations"],
                "source_operations_emitted": art.stats["source_operations_emitted"],
                "fixup_count": art.stats["fixup_count"],
                "patch_writes": art.stats["patch_writes"],
            },
            "probes": probe_results,
        })
    return out


def main() -> int:
    report = {
        "phase_a_mutations": phase_a_checker_and_mutations(),
        "phase_b_valid_samples": phase_b_valid_boundary_samples(),
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
