"""Independent exact-image checker for one closed caller/owner composition.

No caller emitter, encoding table or source parser is imported. The imported
owner verifier is rerun over the EXACT owner prefix extracted from the final
image, in its canonical container. The appended caller is a checked closed
recipe; this is not a general native CFG/resource verifier or certificate cache.
See CONTRACT.md for the projection and annotation premises.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any

from native_owner import checker as owner_checker


FORMAT = "veyra-call-spike-1"
PAGE, RO_SIZE = 4096, 176
OWNER_TEXT_SIZE, CALLER_TEXT_SIZE = 536, 144
CALLER_START = PAGE + OWNER_TEXT_SIZE
IMAGE_END = CALLER_START + CALLER_TEXT_SIZE
U64 = (1 << 64) - 1
decode_word = owner_checker.decode_word
decode_bytes = owner_checker.decode_bytes
parse_elf = owner_checker.parse_elf


class Rejected(ValueError):
    def __init__(self, message: str, stage: str = "caller_recipe"):
        super().__init__(message)
        self.stage = stage


def need(condition: bool, message: str, stage: str = "caller_recipe") -> None:
    if not condition:
        raise Rejected(message, stage)


def integer(value: Any, label: str, low: int = 0, high: int = U64) -> int:
    need(type(value) is int and low <= value <= high,
         f"{label} must be an exact integer in {low}..{high}", "manifest")
    return value


_NUMERIC_FIELDS = {"N", "K", "owner_B", "C", "B", "F", "E", "entry",
                   "text_rva", "text_size", "ro_size"}
_REQUIRED_FIELDS = _NUMERIC_FIELDS | {"format", "owner_manifest", "labels", "functions", "fixups"}
_LABELS = {"caller", "body_start", "carry_delta", "call_owner", "after_call",
           "add_result", "return", "overflow", "epilogue", "stack_abort"}
_FIXUP_FIELDS = {"kind", "section", "offset", "site_rva", "target", "target_rva",
                 "mask", "signed", "scale", "min", "max", "pair", "value"}


def _authority(manifest: Any) -> None:
    need(type(manifest) is dict, "manifest must be an object", "manifest")
    need(_REQUIRED_FIELDS <= set(manifest) <= _REQUIRED_FIELDS | {"operations", "stats"},
         "missing or unrecognized top-level manifest field", "manifest")
    need(type(manifest["format"]) is str and manifest["format"] == FORMAT,
         "unsupported composition profile", "manifest")
    for key in _NUMERIC_FIELDS:
        integer(manifest[key], key)
    need(type(manifest["owner_manifest"]) is dict, "owner_manifest must be an object", "manifest")
    labels = manifest["labels"]
    need(type(labels) is dict and set(labels) == _LABELS, "caller label set mismatch", "manifest")
    for name, value in labels.items():
        need(type(name) is str, "label name must be a string", "manifest")
        integer(value, f"labels.{name}")
    functions = manifest["functions"]
    need(type(functions) is list and len(functions) == 4,
         "functions must partition the three owner functions and caller", "manifest")
    for function in functions:
        need(type(function) is dict and set(function) == {"name", "start", "end"},
             "malformed function record", "manifest")
        need(type(function["name"]) is str, "function name must be a string", "manifest")
        integer(function["start"], "function.start")
        integer(function["end"], "function.end")
    fixups = manifest["fixups"]
    need(type(fixups) is list and len(fixups) == 11,
         "caller requires eleven typed fixed-width fixups", "manifest")
    for fixup in fixups:
        need(type(fixup) is dict and set(fixup) == _FIXUP_FIELDS,
             "malformed caller fixup record", "manifest")
        for key in ("offset", "site_rva", "mask", "scale", "min", "max", "value"):
            integer(fixup[key], f"fixup.{key}", -U64, U64)
        need(type(fixup["signed"]) is bool, "fixup.signed must be Boolean", "manifest")
        for key in ("kind", "section", "target"):
            need(type(fixup[key]) is str, f"fixup.{key} must be a string", "manifest")
        need(fixup["pair"] is None or type(fixup["pair"]) is str,
             "fixup.pair must be null or a string", "manifest")
        if fixup["target_rva"] is not None:
            integer(fixup["target_rva"], "fixup.target_rva")
    n = integer(manifest["N"], "N", 1, 8)
    k = integer(manifest["K"], "K", 16, 256)
    owner_b = integer(manifest["owner_B"], "owner_B", 128, 1048576)
    c = integer(manifest["C"], "C", 128, 1048576)
    b = integer(manifest["B"], "B", 176, 16777216)
    need(k % 16 == owner_b % 16 == c % 16 == b % 16 == 0,
         "buffer extent and stack values require 16-byte alignment", "manifest")
    need(c == owner_b and 48 + c <= b,
         "caller declaration does not cover its frame plus imported ceiling", "manifest")


def _canonical_owner_image(prefix: bytes) -> bytes:
    """Verifier-only projection with identical final owner bytes at identical RVAs.

    Header fields are constructed here from the restricted container contract,
    not copied from an original artifact or supplied verification result.
    """
    need(len(prefix) == OWNER_TEXT_SIZE, "owner prefix extent mismatch", "owner_projection")
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 183, 1, PAGE, 64, 0,
                         0, 64, 56, 2, 0, 0, 0)
    ro = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, RO_SIZE, RO_SIZE, PAGE)
    rx = struct.pack("<IIQQQQQQ", 1, 5, PAGE, PAGE, PAGE,
                     OWNER_TEXT_SIZE, OWNER_TEXT_SIZE, PAGE)
    return header + ro + rx + bytes(PAGE - RO_SIZE) + prefix


def _owner_closure(code: list, owner: dict) -> list[dict]:
    """Justify preserving the prefix under the complete outer image's layout."""
    functions = owner["functions"]
    entries = {function["start"] for function in functions}
    helper_entries = entries - {PAGE}
    admitted_ops = {"add_imm", "add_reg", "b", "b_cond", "bl", "brk", "ldp",
                    "ldr", "ldur", "mov_reg", "movk", "movz", "nop", "ret",
                    "stp", "str", "stur", "sub_imm", "sub_reg"}
    edges = []
    for ins in code:
        need(ins.op in admitted_ops,
             f"owner instruction {ins.op} requires an unsupported projection rule at {ins.pc:#x}",
             "owner_projection")
        containing = [f for f in functions if f["start"] <= ins.pc < f["end"]]
        need(len(containing) == 1, "owner function partition is incomplete", "owner_projection")
        function = containing[0]
        if ins.op in ("b", "b_cond"):
            need(function["start"] <= ins.target < function["end"] and ins.target % 4 == 0,
                 f"owner branch leaves its function at {ins.pc:#x}", "owner_projection")
            edges.append(dict(pc=ins.pc, target=ins.target, kind=ins.op))
        elif ins.op == "bl":
            need(function["start"] == PAGE and ins.target in helper_entries,
                 f"owner call leaves its admitted helper set at {ins.pc:#x}", "owner_projection")
            edges.append(dict(pc=ins.pc, target=ins.target, kind=ins.op))
        elif ins.op == "ret":
            need(ins.rn == 30, "owner return is not the verified LR ABI", "owner_projection")
    return edges


def _written_registers(ins) -> set[int]:
    """Architectural integer writes in the admitted scalar/caller instruction set."""
    writes = set()
    if ins.op in {"movz", "movk", "mov_reg", "add_imm", "sub_imm", "add_reg", "sub_reg", "ldr", "ldur"}:
        writes.add(ins.rd)
    elif ins.op == "ldp":
        writes.update((ins.rd, ins.rt2))
    elif ins.op == "bl":
        writes.add(30)
    if ins.op in ("stp", "ldp") and ins.mode in ("pre", "post"):
        writes.add(ins.rn)
    writes.discard(31)  # SP/ZR is handled by the separately checked frame recipe.
    return writes


class _Reader:
    """Read and validate actual operands; each evidence item names those bytes."""
    def __init__(self, code: list):
        self.code, self.index = code, 0
        self.labels, self.sites, self.edges = {}, {}, []
        # These tokens track only original arguments before the call. The
        # recipe cannot obtain original arguments from manifest/debug facts.
        self.arguments = {0: "A@entry", 1: "I@entry", 2: "O@entry", 3: "D@entry"}
        self.track_arguments = True
        self.evidence = []
        self.register_writes = []

    @property
    def pc(self):
        return self.code[self.index].pc if self.index < len(self.code) else self.code[-1].pc + 4

    def mark(self, name):
        need(name not in self.labels, "duplicate derived caller label")
        self.labels[name] = self.pc
        return self.pc

    def take(self, op, **fields):
        need(self.index < len(self.code), "truncated caller recipe")
        ins = self.code[self.index]
        need(ins.op == op and all(getattr(ins, key) == value for key, value in fields.items()),
             f"caller {op} operand mismatch at {ins.pc:#x} ({ins.op})")
        self.index += 1
        writes = _written_registers(ins)
        self.register_writes.append((ins.pc, writes))
        if self.track_arguments:
            if ins.op == "mov_reg":
                value = self.arguments.get(ins.rm)
                self.arguments.pop(ins.rd, None)
                if value is not None and ins.rd != 31:
                    self.arguments[ins.rd] = value
            else:
                for register in writes:
                    self.arguments.pop(register, None)
        return ins

    def size(self, role):
        low = self.take("movz", rd=15, shift=0)
        high = self.take("movk", rd=15, shift=16)
        prefix = "frame_F_" if role == "F" else "headroom_E_"
        for ins, suffix in ((low, "lo16"), (high, "hi16")):
            self.sites[ins.pc] = dict(kind=prefix + suffix, value=ins.imm,
                                      target=f"caller:{role}", target_rva=None, pair=f"caller:{role}")
        return low.imm | high.imm << 16

    def branch(self, label, condition=None):
        ins = self.take("b" if condition is None else "b_cond",
                        **({} if condition is None else {"cond": condition}))
        self.edges.append((ins, label))
        return ins

    def immediate(self, op, rd, rn, imm, flags=False):
        return self.take(op, rd=rd, rn=rn, imm=imm, flags=flags)

    def resolve(self):
        for ins, label in self.edges:
            target = self.labels[label]
            need(ins.target == target,
                 f"caller edge at {ins.pc:#x} does not reach required {label}")
            self.sites[ins.pc] = dict(kind="branch26" if ins.op == "b" else "branch_cond19",
                                      value=ins.target - ins.pc, target=f"caller:{label}",
                                      target_rva=ins.target, pair=None)


def _caller(code: list, manifest: dict, owner: dict) -> dict:
    r = _Reader(code)
    r.mark("caller")
    e = r.size("E")
    sp_copy = r.immediate("add_imm", 16, 31, 0)
    floor_sub = r.take("sub_reg", rd=16, rn=16, rm=28, shift=0, flags=True)
    underflow = r.branch("stack_abort", 3)
    credit_cmp = r.take("sub_reg", rd=31, rn=16, rm=15, shift=0, flags=True)
    insufficient = r.branch("stack_abort", 3)
    f = r.size("F")
    c, b = manifest["C"], manifest["B"]
    owner_b = owner["frame"]["B"]
    need(f == manifest["F"] == 48 and e == manifest["E"] == f + c,
         "actual caller F/E materializations disagree with the declared frame/credit")
    need(c == owner_b and f + owner_b <= b and e <= 2097152,
         "actual caller preflight does not retain the imported stack ceiling")
    r.evidence.append(dict(rule="preflight_before_first_store", pcs=[sp_copy.pc, floor_sub.pc,
                             underflow.pc, credit_cmp.pc, insufficient.pc], F=f, E=e,
                           retained_credit=e-f, owner_B=owner_b, caller_B=b))
    r.immediate("sub_imm", 15, 15, 16)
    r.take("stp", rd=29, rt2=30, rn=31, imm=-16, mode="pre")
    r.immediate("add_imm", 29, 31, 0)
    r.take("sub_reg", rd=16, rn=29, rm=15, shift=0, flags=False)
    r.immediate("add_imm", 31, 16, 0)
    saves = {}
    for reg in range(19, 23):
        ins = r.take("stur", rd=reg, rn=29, imm=-8 * (reg-18))
        saves[ins.rd] = ins.imm
    r.mark("body_start")
    r.mark("carry_delta")
    carry = r.take("mov_reg", rd=19, rm=3)
    r.mark("call_owner")
    call = r.take("bl", target=owner["functions"][0]["start"])
    need(call.target == PAGE and {reg: r.arguments.get(reg) for reg in (0, 1, 2, 19)} ==
         {0: "A@entry", 1: "I@entry", 2: "O@entry", 19: "D@entry"},
         "actual owner call does not receive original A/I/O with retained D")
    # This transfer belongs to the validated decoded BL. Its callee conclusion
    # comes from verifying final prefix bytes, never from imported manifest text.
    r.evidence.append(dict(rule="unique_slots_transfer_at_actual_BL", pc=call.pc,
                           target=call.target, carry_pc=carry.pc, return_pc=call.pc+4,
                           arguments={str(reg): r.arguments[reg] for reg in (0, 1, 2, 19)},
                           retained_credit=e-f, callee_guard=owner["frame"]["E"],
                           callee_frame=owner["frame"]["F"],
                           return_resource="all initial Full buffers and array retired; no owner retained",
                           result_source="verified native owner implementation"))
    r.sites[call.pc] = dict(kind="call26", value=call.target-call.pc, target="owner:main",
                            target_rva=call.target, pair=None)
    r.track_arguments = False
    r.mark("after_call")
    status_cmp = r.immediate("sub_imm", 31, 1, 0, True)
    failed = r.branch("epilogue", 1)
    r.mark("add_result")
    add = r.take("add_reg", rd=0, rn=0, rm=19, shift=0, flags=True)
    carry_branch = r.branch("overflow", 2)
    r.mark("return")
    success = r.branch("epilogue")
    r.mark("overflow")
    zero = r.take("movz", rd=0, imm=0, shift=0)
    overflow_status = r.take("movz", rd=1, imm=4, shift=0)
    overflow_return = r.branch("epilogue")
    return_evidence = dict(rule="actual_return_status_and_checked_sum", comparison_pc=status_cmp.pc,
                           failure_edge_pc=failed.pc, add_pc=add.pc, carry_edge_pc=carry_branch.pc,
                           success_edge_pc=success.pc, overflow_zero_pc=zero.pc,
                           overflow_status_pc=overflow_status.pc, overflow_edge_pc=overflow_return.pc,
                           owner_failures=[1, 2, 3], overflow_status=overflow_status.imm,
                           count_register=2)
    r.evidence.append(return_evidence)
    r.mark("epilogue")
    restores = []
    for reg in range(19, 23):
        ins = r.take("ldur", rd=reg, rn=29, imm=saves[reg])
        restores.append(dict(pc=ins.pc, register=ins.rd, initialized_home=ins.imm))
    sp_restore = r.immediate("add_imm", 31, 29, 0)
    frame_restore = r.take("ldp", rd=29, rt2=30, rn=31, imm=16, mode="post")
    returned = r.take("ret", rn=30)
    r.mark("stack_abort")
    r.take("brk", imm=0x51)
    need(r.index == len(r.code) and r.pc == IMAGE_END,
         "unclassified executable bytes after the caller")
    count_writes = [pc for pc, writes in r.register_writes if pc > call.pc and 2 in writes]
    need(not count_writes, "caller overwrites the actual retirement count after ownership return")
    return_evidence["count_writes_after_call"] = len(count_writes)
    r.resolve()
    r.evidence.append(dict(rule="restore_initialized_frame_and_LR", restores=restores,
                           sp_pc=sp_restore.pc, fp_lr_pc=frame_restore.pc, return_pc=returned.pc))
    need(manifest["labels"] == r.labels, "proposed caller labels disagree with decoded instruction positions", "manifest")
    try:
        owner_checker.check_fixups(manifest["fixups"], r.sites)
    except owner_checker.Rejected as error:
        raise Rejected(str(error), "fixups") from error
    return dict(labels=r.labels, frame=dict(F=f, E=e, C=c, B=b), evidence=r.evidence,
                call_boundary=dict(pc=call.pc, target=call.target, return_pc=call.pc+4,
                                   caller_frame=f, retained_credit=e-f,
                                   owner_abort=owner["labels"]["stack_abort"]))


def _verify(elf: bytes, manifest: dict) -> dict:
    try:
        image = parse_elf(elf)
    except (owner_checker.Rejected, TypeError, struct.error, OverflowError) as error:
        raise Rejected(str(error), "container") from error
    need(len(elf) == IMAGE_END and len(image.segments) == 2,
         "composition requires the exact two-segment 4776-byte image", "container")
    ro, text = image.segments
    need((ro.offset, ro.vaddr, ro.filesz, ro.memsz, ro.flags) == (0, 0, RO_SIZE, RO_SIZE, 4)
         and (text.offset, text.vaddr, text.filesz, text.memsz, text.flags) ==
         (PAGE, PAGE, OWNER_TEXT_SIZE+CALLER_TEXT_SIZE, OWNER_TEXT_SIZE+CALLER_TEXT_SIZE, 5)
         and image.entry == CALLER_START,
         "outer load layout, permissions or caller entry mismatch", "container")
    _authority(manifest)
    need((manifest["entry"], manifest["text_rva"], manifest["text_size"], manifest["ro_size"]) ==
         (image.entry, PAGE, text.filesz, RO_SIZE),
         "outer image/manifest layout disagreement", "manifest")
    prefix = image.at(PAGE, OWNER_TEXT_SIZE, 5)
    projected = _canonical_owner_image(prefix)
    need(projected[PAGE:] == prefix == elf[PAGE:CALLER_START],
         "owner projection changed final executable bytes", "owner_projection")
    owner = owner_checker.verify_image(projected, manifest["owner_manifest"])
    need(owner.get("accepted") is True,
         "final owner prefix rejected: " + "; ".join(owner.get("reasons", [])), "owner_import")
    exported = dict(N=owner["decoded_constants"]["N"], K=owner["decoded_constants"]["K"],
                    owner_B=owner["frame"]["B"], B=manifest["B"])
    need(all(manifest[key] == exported[key] for key in ("N", "K", "owner_B")),
         "caller import does not match the final owner's verified N/K/B", "import_binding")
    owner_code = decode_bytes(prefix, PAGE)
    closure = _owner_closure(owner_code, owner)
    caller_code = decode_bytes(image.at(CALLER_START, CALLER_TEXT_SIZE, 5), CALLER_START)
    caller = _caller(caller_code, manifest, owner)
    functions = [dict(name="owner."+f["name"], start=f["start"], end=f["end"])
                 for f in owner["functions"]]
    functions.append(dict(name="caller", start=CALLER_START, end=IMAGE_END))
    need(manifest["functions"] == functions,
         "outer functions do not partition the exact checked owner and caller", "manifest")
    return dict(accepted=True, reasons=[], format=FORMAT, interface=exported,
                frame=caller["frame"], labels=caller["labels"], functions=functions,
                instructions=len(owner_code)+len(caller_code), owner=owner,
                call_boundary=caller["call_boundary"], recipe_evidence=caller["evidence"],
                projection=dict(owner_start=PAGE, owner_end=CALLER_START,
                    final_prefix_sha256=hashlib.sha256(prefix).hexdigest(),
                    projected_image_sha256=hashlib.sha256(projected).hexdigest(),
                    byte_identity=True, local_edges=closure,
                    meaning="fresh verification of identical final prefix bytes; not cached evidence"),
                postcondition="owner failures1..3 propagate; successful owner result plus entry D returns sum or overflow4; x2 counts retired buffers; arena retired on every nonterminal return",
                terminal_entry_failure="outer BRK#0x51 before any frame/arena store; inner owner abort excluded by actual retained credit",
                limitations=["closed caller recipe and existing owner profile, not a general linker/resource CFG",
                    "typed caller-established arena and stack; no dynamic validation of hostile raw input",
                    "owner projection preserves exact bytes and RVAs and excludes external code/data references",
                    "guarded imported owner; existing internal helpers credited16; no credited-entry conversion",
                    "executable recipe derivation and tests, not a mechanized soundness/preservation theorem",
                    "single-threaded resident memory; no faults, concurrency, boot/SMP/DMA or timing claim"])


def verify_image(elf: bytes, manifest: dict) -> dict:
    """Freshly validate the complete final image and its actual imported bytes."""
    try:
        return _verify(elf, manifest)
    except Rejected as error:
        return dict(accepted=False, reasons=[str(error)], rejection_stage=error.stage)
    except (owner_checker.Rejected, KeyError, TypeError, IndexError, struct.error, OverflowError) as error:
        return dict(accepted=False, reasons=[str(error) or type(error).__name__], rejection_stage="profile")
