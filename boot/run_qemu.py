"""Run an admitted R5 image on the pinned QEMU cold-entry profile.

This is a test driver. Its register trace is execution evidence, not a native
soundness proof. Only the closed verified image and fixed command are exposed.
"""
from __future__ import annotations

import copy
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import struct
import subprocess

from .admission import _require_expected, verify_for_interface


MACHINE = "virt-9.2,secure=off,virtualization=off,gic-version=2,dtb-randomness=off"
ENTRY = 0x40200000
RO = 0x40201000
VECTOR = 0x40200800
FLOOR = 0x40300200
TRACE_LIMIT = 4 * 1024 * 1024
MESSAGES = ("VEYRA-R5 OK\n", "VEYRA-R5 OVERFLOW\n", "VEYRA-R5 STACK\n",
            "VEYRA-R5 PLATFORM\n", "VEYRA-R5 EXCEPTION\n")
VERSION_RE = re.compile(r"QEMU emulator version 9\.2\.0(?: \(v9\.2\.0\))?\Z")


class BootExecutionError(ValueError):
    """The process or its actual trace did not establish the requested evidence."""


def _require(condition, message):
    if not condition:
        raise BootExecutionError(message)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def _text(value):
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")


def _limit_child_files():
    # A missing semihost exit must not let an instruction trace fill the disk.
    resource.setrlimit(resource.RLIMIT_FSIZE, (TRACE_LIMIT, TRACE_LIMIT))


def _run(command, directory, stem, timeout):
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=timeout, start_new_session=True,
                                preexec_fn=_limit_child_files)
    except subprocess.TimeoutExpired as exc:
        (directory / (stem + ".stdout")).write_text(_text(exc.stdout))
        (directory / (stem + ".stderr")).write_text(_text(exc.stderr))
        raise BootExecutionError(f"{stem} timed out; no completion evidence") from exc
    (directory / (stem + ".stdout")).write_text(result.stdout)
    (directory / (stem + ".stderr")).write_text(result.stderr)
    return result


def _command(qemu, image, *, dtb=None, trace=None):
    machine = MACHINE + (",dumpdtb=" + str(dtb) if dtb is not None else "")
    args = [str(qemu), "-machine", machine, "-cpu", "cortex-a53", "-smp", "1",
            "-m", "128M", "-accel", "tcg,thread=single,one-insn-per-tb=on",
            "-nodefaults", "-display", "none", "-monitor", "none", "-serial",
            "none", "-nic", "none", "-no-reboot", "-semihosting-config",
            "enable=on,target=native,userspace=off", "-device",
            "loader,file=" + str(image) + ",cpu-num=0"]
    if trace is not None:
        args += ["-d", "cpu", "-D", str(trace)]
    return args


def _dtb_check(qemu, image, directory, timeout):
    path = directory / "machine.dtb"
    command = _command(qemu, image, dtb=path)
    result = _run(command, directory, "dtb", timeout)
    _require(result.returncode == 0, "QEMU DTB probe failed")
    _require(path.is_file(), "QEMU DTB probe produced no DTB")
    data = path.read_bytes()
    _require(40 <= len(data) <= 0x200000, "DTB exceeds reserved low-RAM extent")
    magic, total, off_struct, off_strings, off_reserve, version, compatible, _, size_strings, size_struct = struct.unpack_from(">10I", data)
    _require(magic == 0xd00dfeed and total == len(data), "invalid DTB magic or total size")
    _require(version == 17 and compatible <= 17, "unexpected DTB header version")
    _require(40 <= off_reserve < total and off_reserve % 8 == 0,
             "invalid DTB reservation-map offset")
    _require(40 <= off_struct <= total and size_struct <= total - off_struct,
             "invalid DTB structure extent")
    _require(40 <= off_strings <= total and size_strings <= total - off_strings,
             "invalid DTB string extent")
    return {"command": command, "bytes": total, "sha256": _sha(data),
            "address": 0x40000000, "reserved_end": ENTRY,
            "fits_reserved_extent": True, "path": str(path)}


def _parse_trace(text):
    """Parse complete register dumps, rejecting missing or ambiguous records."""
    records = []
    current = None
    fields = {"PC", "SP"} | {f"X{i:02}" for i in range(31)}
    token = re.compile(r"(PC|SP|X[0-9]{2})=([0-9a-fA-F]{16})")
    pstate = re.compile(r"PSTATE=([0-9a-fA-F]{8})\s+[NZCV-]{4}\s+(EL[0-3][ht])\s*")

    def finish():
        if current is not None:
            _require(set(current) == fields | {"PSTATE", "mode"},
                     "incomplete QEMU CPU register record")
            records.append(current)

    for line in text.splitlines():
        if not line.strip():
            continue
        if line.lstrip().startswith("PC="):
            finish()
            current = {}
        _require(current is not None, "trace text before the first CPU record")
        if line.startswith("PSTATE="):
            match = pstate.fullmatch(line)
            _require(match is not None and "PSTATE" not in current,
                     "malformed or duplicate PSTATE trace field")
            current["PSTATE"] = int(match.group(1), 16)
            current["mode"] = match.group(2)
            continue
        matches = list(token.finditer(line))
        _require(matches and not token.sub("", line).strip(),
                 "unrecognized QEMU CPU trace line")
        for match in matches:
            name, value = match.groups()
            _require(name in fields and name not in current,
                     "invalid or duplicate QEMU register trace field")
            current[name] = int(value, 16)
    finish()
    _require(records, "QEMU produced no CPU trace records")
    return records


def _snapshot(record):
    if record is None:
        return None
    return {"pc": record["PC"], "sp": record["SP"], "x0": record["X00"],
            "x1": record["X01"], "x28": record["X28"], "x29": record["X29"],
            "x30": record["X30"], "pstate": record["PSTATE"],
            "mode": record["mode"],
            "regs": {f"x{i}": record[f"X{i:02}"] for i in range(31)}}


def _expected(expected):
    # Independent arithmetic over the caller's pin; no instruction or checker
    # summary supplies a scalar result. Tests also evaluate the original source.
    if expected.probe == "sync_before_stack":
        return "exception", None, 4
    if expected.stack_extent < 16 + expected.scratch:
        return "stack_abort", None, 2
    value = expected.left + expected.right
    return ("overflow", 0, 1) if value >= 1 << 64 else ("ok", value, 0)


def _inspect_trace(records, expected, verdict, status, value, code):
    labels = verdict["labels"]
    f = verdict["frame"]["F"]
    initial_sp = FLOOR + expected.stack_extent
    if status == "exception":
        wanted = list(range(17)) + [640] + list(range(76, 84))
    elif status == "stack_abort":
        wanted = list(range(32)) + list(range(87, 94)) + list(range(58, 66))
    else:
        wanted = list(range(32)) + list(range(87, 100))
        wanted += [102, 103] if status == "overflow" else [100, 101]
        wanted += [104, 105, 106] + list(range(32, 39))
        wanted += list(range(49, 57)) if status == "overflow" else [39] + list(range(40, 48))
    wanted_pcs = [ENTRY + 4 * i for i in wanted]
    _require([r["PC"] for r in records] == wanted_pcs,
             "actual QEMU control path differs from the admitted outcome")
    for r in records:
        _require(r["mode"] == "EL1h" and r["PSTATE"] & 15 == 5
                 and r["PSTATE"] & 0x3c0 == 0x3c0,
                 "execution left masked AArch64 EL1h")
    by_pc = {r["PC"]: r for r in records}

    def at(index):
        return by_pc.get(ENTRY + index * 4)

    _require(at(2)["X09"] == 4 and at(6)["X09"] == 0x00c50838,
             "actual entry CurrentEL/SCTLR checks did not observe the pinned reset state")
    entry_sp = records[0]["SP"]
    for i in range(20):
        if at(i) is not None:
            _require(at(i)["SP"] == entry_sp,
                     "SP changed before the admitted register-only installation")
    main = by_pc.get(labels["main"])
    first_store = at(94)
    body = by_pc.get(labels["checked_add"])
    after_call = by_pc.get(labels["after_call"])
    vector = at(640)
    if status == "exception":
        _require(main is None and first_store is None and after_call is None,
                 "diagnostic exception entered the ordinary routine")
        _require(all(r["SP"] == entry_sp for r in records),
                 "stackless diagnostic exception changed SP")
        _require(vector is not None and vector["PC"] == VECTOR + 0x200,
                 "diagnostic exception did not enter the current-EL SPx sync vector")
    else:
        _require(main is not None and main["SP"] == initial_sp
                 and main["X28"] == FLOOR and main["X29"] == 0
                 and main["X30"] == labels["after_call"]
                 and main["X00"] == expected.left and main["X01"] == expected.right,
                 "ordinary entry context or scalar arguments are incorrect")
        for r in records:
            i = (r["PC"] - ENTRY) // 4
            if i >= 22:
                _require(r["X28"] == FLOOR, "reserved x28 floor changed after installation")
        if status == "stack_abort":
            _require(first_store is None and body is None and after_call is None,
                     "stack abort reached a frame store, body or return")
            _require(all(r["SP"] == initial_sp for r in records if r["PC"] >= labels["main"]
                         or labels["report_stack"] <= r["PC"] < labels["report_platform"]),
                     "pre-frame stack abort changed SP")
        else:
            _require(first_store["SP"] == initial_sp and first_store["X29"] == 0
                     and first_store["X30"] == labels["after_call"],
                     "first frame store lacks the admitted save state")
            _require(at(95)["SP"] == initial_sp - 16,
                     "actual STP did not establish its aligned save extent")
            _require(body["SP"] == initial_sp - f and body["X29"] == initial_sp - 16
                     and body["X28"] == FLOOR and body["X00"] == expected.left
                     and body["X01"] == expected.right,
                     "checked-add entry has incorrect frame or inputs")
            _require(bool(at(99)["PSTATE"] & (1 << 29)) == (code == 1),
                     "actual addition carry disagrees with the scalar overflow outcome")
            _require(after_call["X00"] == value and after_call["X01"] == code
                     and after_call["SP"] == initial_sp and after_call["X28"] == FLOOR
                     and after_call["X29"] == 0 and after_call["X30"] == labels["after_call"],
                     "actual main return result/status or restored SP/FP/LR/x28 is incorrect")
    report_label = ("report_ok", "report_overflow", "report_stack",
                    "report_platform", "report_exception")[code]
    report = labels[report_label]
    write = by_pc.get(report + 12)
    leave = by_pc.get(report + 28)
    _require(write is not None and write["X00"] == 4 and write["X01"] == RO + code * 32,
             "actual SYS_WRITE0 operation or initialized message pointer is incorrect")
    _require(leave is not None and leave["X00"] == 0x18
             and leave["X01"] == RO + 160 + code * 16,
             "actual SYS_EXIT operation or initialized exit block is incorrect")
    if status in ("ok", "overflow"):
        _require(write["X20"] == value and write["X21"] == code
                 and write["X23"] == initial_sp and write["X24"] == FLOOR
                 and write["X25"] == 0,
                 "post-return diagnostic copies do not preserve the observed result/context")
    return {"record_count": len(records), "pcs": wanted_pcs,
            "main_entries": int(main is not None), "main_returns": int(after_call is not None),
            "frame_store_executions": int(first_store is not None),
            "vector_entries": [] if vector is None else [vector["PC"]],
            "initial_sp": initial_sp, "floor": FLOOR, "frame": f,
            "entry": _snapshot(records[0]), "main_entry": _snapshot(main),
            "first_store": _snapshot(first_store), "checked_add": _snapshot(body),
            "after_call": _snapshot(after_call), "vector": _snapshot(vector),
            "semihost_write0": _snapshot(write), "semihost_exit": _snapshot(leave),
            "path_verified": True, "context_verified": True}


def execute(elf, manifest, *, expected_interface, qemu, output_dir, timeout=10):
    """Admit exact bytes and caller pin, then record one actual cold boot.

    Errors reject before execution or raise BootExecutionError with retained
    diagnostics. A missing marker, timeout or wrong trace never becomes a pass.
    """
    expected = _require_expected(expected_interface)
    elf = bytes(elf)
    manifest = copy.deepcopy(manifest)
    verdict = verify_for_interface(elf, manifest, expected)
    _require(verdict.get("accepted") is True,
             "boot image admission rejected: " + "; ".join(verdict.get("reasons", [])))
    _require(type(timeout) in (int, float) and 0 < timeout <= 60,
             "timeout must be a finite number in (0,60]")
    manifest_bytes = _json_bytes(manifest)
    executable = Path(qemu).expanduser().resolve(strict=True)
    _require(executable.is_file() and os.access(executable, os.X_OK), "QEMU must be an executable file")
    directory = Path(output_dir).expanduser().resolve()
    _require(not any(c in str(directory) for c in (",", "\n", "\r", "\x00")),
             "output path cannot contain QEMU option separators or control characters")
    _require(not directory.exists() or directory.is_dir() and not any(directory.iterdir()),
             "output directory must be new or empty")
    directory.mkdir(parents=True, exist_ok=True)
    image = directory / "boot.elf"
    trace_path = directory / "cpu.trace"
    image.write_bytes(elf)
    (directory / "boot.manifest.json").write_bytes(manifest_bytes)
    (directory / "admission.json").write_bytes(_json_bytes(verdict))
    runtime = {"path": str(executable), "sha256": _sha(executable.read_bytes())}
    command = _command(executable, image, trace=trace_path)
    evidence = {"format": "veyra-r5-boot-execution-1", "passed": False,
                "command": command, "runtime": runtime,
                "image_sha256": _sha(elf), "manifest_sha256": _sha(manifest_bytes),
                "expected_interface": asdict(expected), "output_dir": str(directory)}
    try:
        version = _run([str(executable), "--version"], directory, "version", timeout)
        _require(version.returncode == 0 and version.stdout.splitlines()
                 and VERSION_RE.fullmatch(version.stdout.splitlines()[0]) is not None,
                 "runtime is not the pinned QEMU 9.2.0 version")
        runtime["version"] = version.stdout.strip()
        evidence["dtb"] = _dtb_check(executable, image, directory, timeout)
        process = _run(command, directory, "boot", timeout)
        evidence.update(exit_code=process.returncode, stdout=process.stdout, stderr=process.stderr)
        status, value, code = _expected(expected)
        _require(process.returncode == code,
                 f"QEMU exit {process.returncode} differs from expected {status} exit {code}")
        _require(process.stdout + process.stderr == MESSAGES[code],
                 "missing, duplicate or unexpected semihost completion output")
        _require(trace_path.is_file() and 0 < trace_path.stat().st_size <= TRACE_LIMIT,
                 "missing or oversized CPU trace")
        trace_bytes = trace_path.read_bytes()
        records = _parse_trace(trace_bytes.decode("utf-8"))
        trace = _inspect_trace(records, expected, verdict, status, value, code)
        trace.update(path=str(trace_path), trace_sha256=_sha(trace_bytes))
        evidence.update(passed=True, status=status, result=value, trace=trace)
    except Exception as exc:
        evidence.update(passed=False, error=f"{type(exc).__name__}: {exc}")
        (directory / "execution.json").write_bytes(_json_bytes(evidence))
        raise
    (directory / "execution.json").write_bytes(_json_bytes(evidence))
    return evidence
