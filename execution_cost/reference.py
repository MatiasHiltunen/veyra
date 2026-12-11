"""Build and audit the closed R13 Clang reference, separately from VEYRA C06.

Clang is a comparator tool, never a production VEYRA translation dependency.
Only one relocation-free, memory-free, frameless integer leaf is extracted from
an AArch64 ET_REL object. An independently fixed register-only E=256 adapter is
put *before* that body. Capstone decodes the final body; a closed instruction
policy and forward-CFG definedness analysis reject unsupported output.

The audit establishes this small execution policy, not C/source correspondence.
Hash-bound provenance can be self-consistently replaced by an attacker. The
caller must pin the expected source identity and compare observed results with
the independent corpus oracle. This is not a general Clang or C06 verifier.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import time


PAGE = 4096
HEADROOM = 256
ENTRY = PAGE
BODY_START = PAGE + 32
STACK_ABORT = PAGE + 28
MAX_BODY = 16384
MAX_OBJECT = 1024 * 1024
MAX_SOURCE = 64 * 1024
ADDITION_COUNTS = (0, 1, 8, 64)
FORMAT = "veyra-r13-clang-reference-1"
CLANG_VERSION = "18.1.8"
CAPSTONE_VERSION = "5.0.6"

# These are comparator flags, not flags used by VEYRA production translation.
COMPILE_ARGS = (
    "--no-default-config", "--target=aarch64-none-elf", "-mcpu=cortex-a53", "-O2", "-std=c17",
    "-ffixed-x28", "-mgeneral-regs-only", "-ffreestanding", "-fno-builtin",
    "-fno-stack-protector", "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables", "-c", "kernel.c", "-o", "reference.o",
)

# MOVZ x15,#256; MOV x16,SP; SUBS x16,x16,x28; B.LO abort;
# CMP x16,x15; B.LO abort; B body; BRK #0x51. No stack access occurs.
# This literal recipe is independent of every VEYRA opcode/emitter table.
ADAPTER_WORDS = (
    0xD280200F, 0x910003F0, 0xEB1C0210, 0x54000083,
    0xEB0F021F, 0x54000043, 0x14000002, 0xD4200A20,
)
ADAPTER = struct.pack("<8I", *ADAPTER_WORDS)
ELF_IDENT = b"\x7fELF\x02\x01\x01" + b"\0" * 9


class Rejected(ValueError):
    """The object, image, contract or decoded body is outside the closed gate."""


@dataclass(frozen=True)
class Artifact:
    elf: bytes
    manifest: dict
    stats: dict


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise Rejected(message)


def _integer(value, label: str, minimum: int = 0, maximum: int = (1 << 64) - 1) -> int:
    _need(type(value) is int and minimum <= value <= maximum,
          f"{label} is outside its exact integer domain")
    return value


def _text(value, label: str, maximum: int = 8192) -> str:
    _need(type(value) is str and 0 < len(value) <= maximum and "\0" not in value,
          f"{label} is not bounded text")
    return value


def _digest(value, label: str) -> str:
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
          f"{label} is not a canonical SHA-256 digest")
    return value


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _json(value) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def _string(table: bytes, offset: int, label: str) -> str:
    _need(0 <= offset < len(table), f"{label} string offset is out of bounds")
    end = table.find(b"\0", offset)
    _need(end >= 0, f"{label} string is not terminated")
    try:
        value = table[offset:end].decode("ascii")
    except UnicodeDecodeError as error:
        raise Rejected(f"{label} is not ASCII") from error
    _need(len(value) <= 1024 and all(32 <= ord(ch) < 127 for ch in value),
          f"{label} contains unsupported characters")
    return value


def extract_object(obj: bytes) -> tuple[bytes, dict]:
    """Strictly extract the sole global ``kernel`` function from ET_REL bytes.

    Every file-backed section is extent checked. Only Clang's bounded symbol,
    string, comment, GNU-stack and empty addrsig metadata is admitted besides
    .text. Relocations, undefined symbols, extra allocated sections/functions,
    and code outside the single symbol are rejected before executable wrapping.
    """
    _need(type(obj) is bytes and 64 <= len(obj) <= MAX_OBJECT,
          "object size/type outside the closed bound")
    fields = struct.unpack_from("<16sHHIQQQIHHHHHH", obj)
    ident, kind, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = fields
    _need(ident == ELF_IDENT, "object is not ELF64 little-endian System V")
    _need((kind, machine, version, entry, phoff, flags, ehsize, phentsize, phnum) ==
          (1, 183, 1, 0, 0, 0, 64, 0, 0), "object header is outside ET_REL/AArch64 profile")
    _need(shentsize == 64 and 4 <= shnum <= 16 and 0 < shstrndx < shnum,
          "object section-table dimensions outside the closed profile")
    _need(shoff >= 64 and shoff % 8 == 0 and shoff + 64 * shnum == len(obj),
          "object section table is not the final aligned file extent")
    sections = []
    extents = [(0, 64), (shoff, len(obj))]
    for index in range(shnum):
        raw = struct.unpack_from("<IIQQQQIIQQ", obj, shoff + index * 64)
        name, typ, attrs, address, offset, size, link, info, align, entsize = raw
        if index == 0:
            _need(raw == (0,) * 10, "object null section is not canonical")
        else:
            _need(typ not in (4, 8, 9), "relocation or NOBITS section is not admitted")
            _need(address == 0 and align in (0, 1, 2, 4, 8, 16),
                  "object section address/alignment outside profile")
            _need(64 <= offset <= shoff and size <= shoff - offset,
                  "object section file extent exceeds payload")
            _need(align in (0, 1) or offset % align == 0,
                  "object section file offset violates alignment")
            if size:
                for lo, hi in extents:
                    _need(offset + size <= lo or hi <= offset,
                          "object section extents overlap")
                extents.append((offset, offset + size))
        sections.append({"name_offset": name, "type": typ, "flags": attrs,
                         "offset": offset, "size": size, "link": link,
                         "info": info, "align": align, "entsize": entsize})
    name_section = sections[shstrndx]
    _need(name_section["type"] == 3, "object section-name table is not STRTAB")
    names = obj[name_section["offset"]:name_section["offset"] + name_section["size"]]
    _need(names.startswith(b"\0") and names.endswith(b"\0"), "object name table has invalid ends")
    seen = {}
    allowed = {".text", ".strtab", ".symtab", ".comment", ".note.GNU-stack", ".llvm_addrsig", ".shstrtab"}
    for index, section in enumerate(sections[1:], 1):
        name = _string(names, section["name_offset"], "section name")
        _need(name in allowed and name not in seen, "object has unknown/duplicate section")
        section["name"] = name
        seen[name] = index
        typ, attrs, link, info, entsize = (section[key] for key in ("type", "flags", "link", "info", "entsize"))
        if name == ".text":
            _need((typ, attrs, link, info, entsize) == (1, 6, 0, 0, 0),
                  "object .text flags/relations are not canonical")
            _need(section["align"] in (4, 8, 16) and 4 <= section["size"] <= MAX_BODY and section["size"] % 4 == 0,
                  "object .text size/alignment outside the closed body limit")
        elif name in (".strtab", ".shstrtab"):
            _need((typ, attrs, link, info, entsize) == (3, 0, 0, 0, 0), "object string table is not canonical")
        elif name == ".symtab":
            _need(typ == 2 and attrs == 0 and entsize == 24 and section["size"] % 24 == 0,
                  "object symbol table is not canonical")
            _need(0 < link < shnum and 1 <= info <= section["size"] // 24,
                  "object symbol table links/local boundary are invalid")
        elif name == ".comment":
            _need((typ, attrs, link, info, entsize) == (1, 0x30, 0, 0, 1),
                  "object comment section is not canonical")
        elif name == ".note.GNU-stack":
            _need((typ, attrs, link, info, entsize, section["size"]) == (1, 0, 0, 0, 0, 0),
                  "object requests an executable or nonempty GNU stack note")
        else:  # Empty address-significance metadata does not affect execution.
            _need((typ, attrs, info, entsize, section["size"]) == (0x6FFF4C03, 0x80000000, 0, 0, 0),
                  "object addrsig is not empty compiler metadata")
            _need(0 < link < shnum, "object addrsig link is invalid")
    _need(".text" in seen and ".symtab" in seen, "object lacks .text or .symtab")
    symbols = sections[seen[".symtab"]]
    str_section = sections[symbols["link"]]
    _need(str_section["type"] == 3, "object symbol names do not link to STRTAB")
    strings = obj[str_section["offset"]:str_section["offset"] + str_section["size"]]
    _need(strings.startswith(b"\0") and strings.endswith(b"\0"), "object symbol strings have invalid ends")
    text_index, found = seen[".text"], []
    for index in range(symbols["size"] // 24):
        raw = struct.unpack_from("<IBBHQQ", obj, symbols["offset"] + index * 24)
        name_offset, info, other, sec, value, size = raw
        if index == 0:
            _need(raw == (0,) * 6, "object null symbol is not canonical")
            continue
        name = _string(strings, name_offset, "symbol name")
        bind, typ = info >> 4, info & 15
        _need(other == 0 and bind in (0, 1), "object symbol visibility/binding unsupported")
        _need((index < symbols["info"]) == (bind == 0), "object symbol local/global boundary disagrees")
        _need(sec != 0, "object contains an undefined symbol")
        if bind == 1:
            _need(name == "kernel" and typ == 2 and sec == text_index and value == 0 and
                  size == sections[text_index]["size"], "object global symbol is not exactly the complete kernel body")
            found.append(name)
        elif typ == 4:  # Clang's source-file identity, never an executed address.
            _need(sec == 0xFFF1 and value == size == 0 and name == "kernel.c",
                  "object file symbol is not the fixed source name")
        elif typ == 3:
            _need(sec == text_index and value == size == 0 and name == "",
                  "object local section symbol is not .text")
        else:
            code_marker = re.fullmatch(r"\$x(?:\.\d+)?", name) is not None and sec == text_index
            # Actual Clang 18.1.8 emits $d.1 at the beginning of .comment.
            # That nonallocated metadata marker is permitted, while a $d
            # marker in .text would admit data inside executable bytes.
            comment_marker = (re.fullmatch(r"\$d(?:\.\d+)?", name) is not None and
                              sec == seen.get(".comment"))
            _need(typ == 0 and value == size == 0 and (code_marker or comment_marker),
                  "object local symbol is not an admitted code/comment mapping marker")
    _need(found == ["kernel"], "object must contain exactly one global kernel function")
    if ".llvm_addrsig" in seen:
        _need(sections[seen[".llvm_addrsig"]]["link"] == seen[".symtab"],
              "object addrsig does not link to the admitted symbol table")
    cursor = 0
    for lo, hi in sorted(extents):
        _need(not any(obj[cursor:lo]), "object has unexplained nonzero padding")
        cursor = hi
    text = sections[text_index]
    body = obj[text["offset"]:text["offset"] + text["size"]]
    return body, {"object_sha256": _sha(obj), "object_size": len(obj),
                  "section_count": shnum, "symbol_count": symbols["size"] // 24,
                  "body_sha256": _sha(body), "body_size": len(body)}


def _reg(name: str) -> str:
    if name in ("xzr", "wzr"):
        return "zero"
    if re.fullmatch(r"[xw](?:[0-9]|[12][0-9]|30)", name):
        return "x" + name[1:]
    if name == "lr":
        return "x30"
    if name == "fp":
        return "x29"
    raise Rejected(f"body uses forbidden register {name}")


def audit_body(body: bytes, base: int = BODY_START) -> dict:
    """Independent final-byte leaf/CFG audit; does not prove arithmetic results.

    Capstone's generic regs_access() is deliberately not the transfer oracle:
    some aliases (notably CMP) have misleading destination access annotations.
    Closed mnemonic rules determine explicit register and flag reads/writes.
    """
    _need(type(body) is bytes and 4 <= len(body) <= MAX_BODY and len(body) % 4 == 0,
          "reference body size/type is invalid")
    _integer(base, "body base", 0, (1 << 64) - MAX_BODY)
    _need(base % 4 == 0, "reference body base is unaligned")
    try:
        import capstone
        from capstone import arm64_const as arm
    except ImportError as error:
        raise Rejected("pinned Capstone is unavailable") from error
    _need(capstone.__version__ == CAPSTONE_VERSION, "Capstone version differs from pinned 5.0.6")
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    decoder.detail = True
    decoded = list(decoder.disasm(body, base))
    _need(len(decoded) * 4 == len(body) and all(ins.size == 4 and ins.address == base + 4 * index
          for index, ins in enumerate(decoded)), "Capstone did not decode every body word")
    end = base + len(body)
    incoming: dict[int, set[str]] = {base: {"x0", "x1"}}
    returns = 0
    mnemonics = Counter()
    flag_reads = {"csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"}
    binary = {"add", "adds", "sub", "subs", "and", "ands", "orr", "eor", "bic", "bics", "orn", "eon", "lsl", "lsr", "asr"}
    unary = {"mov", "movz", "movn", "neg", "negs", "mvn"}
    compare = {"cmp", "cmn", "tst"}
    for ins in decoded:
        pc, op, operands = ins.address, ins.mnemonic, list(ins.operands)
        _need(pc in incoming, f"unreachable body instruction at {pc:#x}")
        defined = set(incoming[pc])
        mnemonics[op] += 1
        _need(not ins.writeback, f"body writeback is forbidden at {pc:#x}")
        _need(all(operand.type in (arm.ARM64_OP_REG, arm.ARM64_OP_IMM) for operand in operands),
              f"body memory/system/vector operand at {pc:#x}")
        for operand in operands:
            _need(operand.ext == arm.ARM64_EXT_INVALID,
                  f"body extended operand outside closed policy at {pc:#x}")
            _need(operand.shift.type in (arm.ARM64_SFT_INVALID, arm.ARM64_SFT_LSL, arm.ARM64_SFT_LSR, arm.ARM64_SFT_ASR),
                  f"body shift outside closed policy at {pc:#x}")
            if operand.type == arm.ARM64_OP_REG:
                name = _reg(ins.reg_name(operand.reg))
                _need(name == "zero" or name in {f"x{i}" for i in range(19)} or (op == "ret" and name == "x30"),
                      f"body touches SP/preserved/context register at {pc:#x}")
        reads, writes, successors = set(), set(), []

        def read(operand) -> None:
            if operand.type == arm.ARM64_OP_REG:
                name = _reg(ins.reg_name(operand.reg))
                if name != "zero":
                    reads.add(name)

        def write(operand) -> None:
            _need(operand.type == arm.ARM64_OP_REG, f"body destination is not a register at {pc:#x}")
            name = _reg(ins.reg_name(operand.reg))
            _need(name in {f"x{i}" for i in range(19)},
                  f"body writes outside caller-saved integer registers at {pc:#x}")
            writes.add(name)  # A Wn write zero-extends and defines the full Xn.

        if op == "ret":
            _need((not operands and struct.unpack("<I", ins.bytes)[0] == 0xD65F03C0) or
                  (len(operands) == 1 and operands[0].type == arm.ARM64_OP_REG and
                   _reg(ins.reg_name(operands[0].reg)) == "x30"),
                  f"body return is not RET x30 at {pc:#x}")
            _need({"x0", "x1"} <= defined, f"body return has undefined result/status at {pc:#x}")
            returns += 1
        elif op == "b" or op.startswith("b."):
            _need(len(operands) == 1 and operands[0].type == arm.ARM64_OP_IMM,
                  f"body branch form outside policy at {pc:#x}")
            target = operands[0].imm
            _need(pc < target < end and target % 4 == 0,
                  f"body branch is backward or outside the body at {pc:#x}")
            successors = [target]
            if op != "b":
                _need(ins.cc not in (arm.ARM64_CC_INVALID, arm.ARM64_CC_AL, arm.ARM64_CC_NV),
                      f"body branch condition outside policy at {pc:#x}")
                reads.add("flags")
                successors.append(pc + 4)
        elif op in ("cbz", "cbnz", "tbz", "tbnz"):
            _need(len(operands) == (2 if op.startswith("cb") else 3) and
                  operands[0].type == arm.ARM64_OP_REG and operands[-1].type == arm.ARM64_OP_IMM,
                  f"body compare/test branch form outside policy at {pc:#x}")
            read(operands[0])
            target = operands[-1].imm
            _need(pc < target < end and target % 4 == 0,
                  f"body test branch is backward or outside the body at {pc:#x}")
            successors = [target, pc + 4]
        elif op in compare:
            _need(len(operands) == 2, f"body comparison arity outside policy at {pc:#x}")
            for operand in operands:
                read(operand)
            writes.add("flags")
        elif op in binary or op in unary or op == "movk" or op in flag_reads:
            expected_counts = ({3} if op in binary else {2})
            if op in ("csel", "csinc", "csinv", "csneg"):
                expected_counts = {3}
            elif op in ("cset", "csetm"):
                expected_counts = {1}
            _need(len(operands) in expected_counts, f"body arithmetic arity outside policy at {pc:#x}")
            write(operands[0])
            for operand in operands[1:]:
                read(operand)
            if op == "movk":
                read(operands[0])
            if op in flag_reads:
                _need(ins.cc not in (arm.ARM64_CC_INVALID, arm.ARM64_CC_AL, arm.ARM64_CC_NV),
                      f"body select condition outside policy at {pc:#x}")
                reads.add("flags")
            if op in ("adds", "subs", "ands", "bics", "negs"):
                writes.add("flags")
        else:
            raise Rejected(f"unsupported reference body instruction {op} at {pc:#x}")
        _need(reads <= defined, f"body reads undefined registers/flags {sorted(reads - defined)} at {pc:#x}")
        after = defined | writes
        if op != "ret" and not successors:
            successors = [pc + 4]
        for successor in successors:
            _need(base <= successor < end, f"reference body falls out of the audited interval at {pc:#x}")
            if successor in incoming:
                incoming[successor].intersection_update(after)
            else:
                incoming[successor] = set(after)
    _need(returns > 0, "reference body has no authorized return")
    return {"body_instruction_count": len(decoded), "return_sites": returns,
            "mnemonics": dict(sorted(mnemonics.items())),
            "decoder": {"name": "capstone", "version": capstone.__version__},
            "policy": "forward-CFG integer leaf; no memory/calls/SP/context state"}


def wrap_body(body: bytes) -> bytes:
    """Create the canonical static-PIE wrapper; no linker/assembler is invoked."""
    _need(type(body) is bytes and 4 <= len(body) <= MAX_BODY and len(body) % 4 == 0,
          "invalid body for the reference wrapper")
    text = ADAPTER + body
    header = struct.pack("<16sHHIQQQIHHHHHH", ELF_IDENT, 3, 183, 1, ENTRY, 64, 0, 0,
                         64, 56, 2, 0, 0, 0)
    ro = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, 176, 176, PAGE)
    rx = struct.pack("<IIQQQQQQ", 1, 5, PAGE, PAGE, PAGE, len(text), len(text), PAGE)
    return header + ro + rx + bytes(PAGE - 176) + text


def _image_body(elf: bytes) -> bytes:
    _need(type(elf) is bytes and PAGE + 36 <= len(elf) <= PAGE + len(ADAPTER) + MAX_BODY,
          "reference image size/type outside bounds")
    # Byte-for-byte equality also checks every ELF header, load extent, flag,
    # padding byte, entry and filesz/memsz relation, including absence of tails.
    body = elf[BODY_START:]
    _need(elf == wrap_body(body), "reference container/adapter differs from canonical complete image")
    return body


def _provenance(value: dict) -> None:
    keys = {"compiler_basename", "compiler_version", "compiler_sha256", "argv",
            "argv_sha256", "object_sha256", "object_size", "controlled_env"}
    _need(type(value) is dict and set(value) == keys, "reference provenance fields differ from closed schema")
    _text(value["compiler_basename"], "compiler basename", 256)
    version = _text(value["compiler_version"], "compiler version")
    _need(re.search(r"\bclang version 18\.1\.8(?:\s|$)", version) is not None,
          "reference compiler version is not Clang 18.1.8")
    for name in ("compiler_sha256", "argv_sha256", "object_sha256"):
        _digest(value[name], name)
    argv = value["argv"]
    _need(type(argv) is list and all(type(item) is str for item in argv) and argv == ["clang", *COMPILE_ARGS],
          "reference compiler arguments differ from frozen invocation")
    _need(value["argv_sha256"] == _sha(_json(argv)), "reference argument hash mismatch")
    _integer(value["object_size"], "object size", 64, MAX_OBJECT)
    env = value["controlled_env"]
    _need(type(env) is dict and set(env) in ({"PATH", "LANG", "LC_ALL", "SOURCE_DATE_EPOCH"},
                                           {"PATH", "LANG", "LC_ALL", "SOURCE_DATE_EPOCH", "LD_LIBRARY_PATH"}),
          "reference controlled environment fields outside schema")
    _need(all(type(item) is str for item in env.values()) and
          all(env.get(key) == val for key, val in {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"}.items()),
          "reference controlled environment differs from pinned defaults")
    if "LD_LIBRARY_PATH" in env:
        path = _text(env["LD_LIBRARY_PATH"], "compiler library path", 4096)
        _need(path.startswith("/") and ":" not in path and "\n" not in path and path.endswith("/lib"),
              "reference compiler library path is not a single sibling lib directory")


def audit_reference(elf: bytes, manifest: dict, expected: dict) -> dict:
    """Fail-closed reference admission, using an independently supplied contract."""
    try:
        _need(type(expected) is dict and set(expected) == {"N", "E", "source_sha256"},
              "expected reference contract must have exactly N/E/source_sha256")
        _integer(expected["N"], "expected N")
        _need(expected["N"] in ADDITION_COUNTS, "expected N outside frozen corpus")
        _need(_integer(expected["E"], "expected E") == HEADROOM, "expected headroom is not 256")
        _digest(expected["source_sha256"], "expected source digest")
        keys = {"format", "N", "E", "entry", "text_rva", "text_size", "ro_size",
                "body_start", "body_end", "stack_abort", "source_sha256", "elf_sha256",
                "body_sha256", "adapter_sha256", "provenance"}
        _need(type(manifest) is dict and set(manifest) == keys, "reference manifest fields differ from closed schema")
        _need(type(manifest["format"]) is str and manifest["format"] == FORMAT,
              "reference manifest format is unknown")
        for name in ("N", "E", "entry", "text_rva", "text_size", "ro_size", "body_start", "body_end", "stack_abort"):
            _integer(manifest[name], name)
        for name in ("source_sha256", "elf_sha256", "body_sha256", "adapter_sha256"):
            _digest(manifest[name], name)
        _need(all(manifest[name] == expected[name] for name in expected),
              "reference artifact does not match independently pinned source/interface contract")
        body = _image_body(elf)
        layout = {"entry": ENTRY, "text_rva": PAGE, "text_size": len(ADAPTER) + len(body),
                  "ro_size": 176, "body_start": BODY_START, "body_end": len(elf), "stack_abort": STACK_ABORT}
        _need(all(manifest[name] == val for name, val in layout.items()), "reference manifest layout disagrees with final bytes")
        _need(manifest["elf_sha256"] == _sha(elf) and manifest["body_sha256"] == _sha(body) and
              manifest["adapter_sha256"] == _sha(ADAPTER), "reference content hash mismatch")
        _provenance(manifest["provenance"])
        body_audit = audit_body(body)
        return {"accepted": True, "reasons": [], **layout, "E": HEADROOM,
                "N": expected["N"], "source_sha256": expected["source_sha256"],
                "elf_sha256": _sha(elf), "body_sha256": _sha(body), "adapter_sha256": _sha(ADAPTER),
                "compiler_sha256": manifest["provenance"]["compiler_sha256"],
                "adapter_size": len(ADAPTER), "adapter_instruction_count": len(ADAPTER_WORDS),
                "body_size": len(body), **body_audit,
                "segments": [{"offset": 0, "vaddr": 0, "filesz": 176, "memsz": 176, "flags": 4, "align": PAGE},
                             {"offset": PAGE, "vaddr": PAGE, "filesz": len(ADAPTER) + len(body),
                              "memsz": len(ADAPTER) + len(body), "flags": 5, "align": PAGE}],
                "assurance": "closed comparator execution policy; source correspondence requires differential oracle"}
    except (Rejected, struct.error, OverflowError, TypeError, KeyError) as error:
        return {"accepted": False, "reasons": [str(error)]}


def compile_reference(source: str, clang_path: Path, outputdir: Path, *, N: int) -> Artifact:
    """Compile a pinned corpus source, audit ET_REL/body, wrap, and re-audit.

    The toolchain installation/digest authority is external to this function.
    Only the installed executable and optional regular sibling lib directory
    are used; no installation, network access, assembler subprocess or linker
    is requested by this builder. Clang's own compilation machinery is charged
    to the comparator compile wall time.
    """
    _need(type(source) is str, "reference source is not text")
    encoded = source.encode("utf-8")
    _need(0 < len(encoded) <= MAX_SOURCE, "reference source exceeds bounded input")
    _need(type(N) is int and N in ADDITION_COUNTS, "reference N outside frozen corpus")
    compiler = Path(clang_path).resolve(strict=True)
    _need(compiler.is_file(), "reference compiler is not a regular file")
    output = Path(outputdir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"}
    library = compiler.parent.parent / "lib"
    if library.is_dir() and not library.is_symlink():
        env["LD_LIBRARY_PATH"] = str(library)
    version_run = subprocess.run([str(compiler), "--no-default-config", "--version"], cwd=output, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
    _need(version_run.returncode == 0, "reference compiler version probe failed")
    version = version_run.stdout.decode("utf-8", errors="strict").strip()
    _need(re.search(r"\bclang version 18\.1\.8(?:\s|$)", version) is not None,
          "installed reference compiler is not Clang 18.1.8")
    (output / "kernel.c").write_bytes(encoded)
    # Remove a stale object before invocation so a failed compile cannot leave
    # an earlier file available for accidental admission by a caller.
    object_path = output / "reference.o"
    if object_path.exists():
        object_path.unlink()
    start = time.perf_counter_ns()
    compiled = subprocess.run([str(compiler), *COMPILE_ARGS], cwd=output, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
    compile_ns = time.perf_counter_ns() - start
    _need(compiled.returncode == 0, "reference compile failed: " + compiled.stderr.decode("utf-8", errors="replace")[:4096])
    obj = object_path.read_bytes()
    body, object_record = extract_object(obj)
    body_audit = audit_body(body)
    elf = wrap_body(body)
    provenance = {"compiler_basename": compiler.name, "compiler_version": version,
                  "compiler_sha256": _sha_file(compiler), "argv": ["clang", *COMPILE_ARGS],
                  "argv_sha256": _sha(_json(["clang", *COMPILE_ARGS])),
                  "object_sha256": _sha(obj), "object_size": len(obj), "controlled_env": env}
    manifest = {"format": FORMAT, "N": N, "E": HEADROOM, "entry": ENTRY,
                "text_rva": PAGE, "text_size": len(ADAPTER) + len(body), "ro_size": 176,
                "body_start": BODY_START, "body_end": len(elf), "stack_abort": STACK_ABORT,
                "source_sha256": _sha(encoded), "elf_sha256": _sha(elf),
                "body_sha256": _sha(body), "adapter_sha256": _sha(ADAPTER), "provenance": provenance}
    expected = {"N": N, "E": HEADROOM, "source_sha256": _sha(encoded)}
    admission = audit_reference(elf, manifest, expected)
    _need(admission["accepted"], "built reference failed its final-byte policy: " + "; ".join(admission["reasons"]))
    stats = {"compile_wall_ns": compile_ns, "source_size": len(encoded),
             "object_size": len(obj), "elf_size": len(elf), "adapter_size": len(ADAPTER),
             "body_size": len(body), "body_instruction_count": body_audit["body_instruction_count"],
             "compiler_invocations": 1, "version_probe_invocations": 1,
             "linker_invocations": 0, "object_record": object_record}
    (output / "reference.elf").write_bytes(elf)
    (output / "reference.manifest.json").write_bytes(_json(manifest))
    (output / "reference.stats.json").write_bytes(_json(stats))
    return Artifact(elf, manifest, stats)
