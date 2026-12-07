#!/usr/bin/env python3
"""Make bounded original-boundary or revised-checker text parts, as opaque data.

No project module is imported. The build reassembles every text payload and
decodes the complete ELF hex, comparing both with original source bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

MAX_PART_BYTES = 18000
MAX_PAYLOAD_BYTES = 16500
NAMES = (
    "spike/checker.py",
    "native_owner/execution.py",
    "native_owner/oracle.py",
    "native_owner/run_native.py",
    "native_owner/examples/n8_k64.vow",
    "native_owner/examples/generated/n8_k64.manifest.json",
    "native_owner/examples/generated/n8_k64.elf",
)
REVISION_NAMES = (
    "native_owner/CONTRACT.md",
    "native_owner/CHECKER.md",
    "native_owner/ADMISSION.md",
    "native_owner/checker.py",
    "native_owner/native_flow.py",
    "native_owner/checker_tests.py",
    "native_owner/admission.py",
    "native_owner/admission_tests.py",
    "native_owner/execution.py",
    "native_owner/oracle.py",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def chunks(data):
    start = 1
    at = 1
    group = []
    size = 0
    for line in data.splitlines(keepends=True):
        if len(line) > MAX_PAYLOAD_BYTES:
            raise ValueError("An input line exceeds the bounded payload size")
        if group and size + len(line) > MAX_PAYLOAD_BYTES:
            yield start, at - 1, b"".join(group)
            group, size, start = [], 0, at
        group.append(line)
        size += len(line)
        at += 1
    if group:
        yield start, at - 1, b"".join(group)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    roots = parser.add_mutually_exclusive_group(required=True)
    roots.add_argument("--baseline-root", type=Path)
    roots.add_argument("--revision-root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    revised = args.revision_root is not None
    root = (args.revision_root if revised else args.baseline_root).resolve()
    dest = args.output.resolve()
    names = REVISION_NAMES if revised else NAMES
    label = "R1 revised checker" if revised else "ORIGINAL snapshot"
    dest.mkdir(parents=True, exist_ok=True)
    inventory = {"scope": ("R1 contracts and checker/execution source; no results, emitter or response ledgers"
                            if revised else "Original published snapshot only; not R1 code or execution results"),
                 "max_part_bytes": MAX_PART_BYTES, "files": []}
    number = 0
    for name in names:
        raw = (root / name).read_bytes()
        is_binary = name.endswith(".elf")
        payload = (b"\n".join(raw[i:i+32].hex().encode() for i in range(0, len(raw), 32)) + b"\n"
                   if is_binary else raw)
        file_record = {"source_path": name, "source_bytes": len(raw),
                       "source_sha256": sha(raw), "encoding": "hex32" if is_binary else "utf-8",
                       "text_payload_bytes": len(payload), "text_payload_sha256": sha(payload),
                       "parts": []}
        rebuilt = []
        for first, last, part in chunks(payload):
            number += 1
            filename = f"part_{number:02d}_{Path(name).name.replace('.', '_')}.md"
            provenance = ("These are R1 revised bytes for an informed follow-up review, not original code."
                          if revised else "These are original bytes, not revised code or review conclusions.")
            header = (f"# {label}: {name}\n\n"
                      f"Part {number:02d}; payload lines {first}–{last}. "
                      f"{provenance}\n\n"
                      f"Source byte length: {len(raw)}; source SHA-256: `{sha(raw)}`.\n\n"
                      f"Payload encoding: {file_record['encoding']}; payload bytes in this part: {len(part)}; "
                      f"payload SHA-256: `{sha(part)}`.\n\n"
                      "The exact payload starts immediately after the following marker; "
                      "read the declared number of UTF-8 bytes for lossless reconstruction.\n\n"
                      "````text\n<!-- PAYLOAD BEGIN -->\n").encode()
            content = header + part + (b"\n" if not part.endswith(b"\n") else b"") + b"<!-- PAYLOAD END -->\n````\n"
            assert len(content) <= MAX_PART_BYTES
            (dest / filename).write_bytes(content)
            extracted = (dest / filename).read_bytes().split(b"<!-- PAYLOAD BEGIN -->\n", 1)[1][:len(part)]
            assert extracted == part
            rebuilt.append(extracted)
            file_record["parts"].append({"file": filename, "first_line": first, "last_line": last,
                                         "payload_bytes": len(part), "payload_sha256": sha(part),
                                         "file_bytes": len(content), "file_sha256": sha(content)})
        recovered_text = b"".join(rebuilt)
        assert recovered_text == payload
        recovered = bytes.fromhex(recovered_text.decode()) if is_binary else recovered_text
        assert recovered == raw
        file_record["lossless_reconstruction_checked"] = True
        inventory["files"].append(file_record)
    inventory["parts"] = number
    inventory["status"] = "all source files reconstructed byte-for-byte"
    (dest / "INDEX.json").write_text(json.dumps(inventory, indent=2) + "\n")
    introduction = ("This packet contains revised R1 contracts, checker, admission and execution code. "
                    "It excludes the emitter, test outcomes and response ledgers so contracts and "
                    "checking rules can be read before results. This is an informed follow-up; "
                    "it makes no claim of restored review independence. The reused A64 decoder/ELF "
                    "parser remains in the separately labeled original-boundaries packet."
                    if revised else
                    "This packet contains only files from the original published code snapshot. "
                    "It deliberately excludes R1 changes, test outcomes, and response ledgers. "
                    "It cannot restore review independence lost through earlier conversation exposure.")
    lines = [f"# {label} — bounded text packet", "", introduction, "",
             "Read one part per message to avoid another concatenation truncation. "
             "Every part is at most 18,000 UTF-8 bytes. `INDEX.json` records exact hashes, "
             "line ranges and payload sizes; reconstruction has been checked byte-for-byte.", "",
             "Hex payload line numbers, when present, refer to 32-byte rows; "
             "all other line numbers refer to the selected source file. "
             "The original packet includes all 4,632 ELF bytes as complete hex, "
             "requiring no binary attachment or runtime to inspect.", "",
             "| Source file | Bytes | Parts |", "| --- | ---: | --- |"]
    for entry in inventory["files"]:
        lines.append(f"| `{entry['source_path']}` | {entry['source_bytes']} | "
                     + ", ".join(p["file"] for p in entry["parts"]) + " |")
    lines += ["", "Reconstruction rule: for each listed part, take exactly `payload_bytes` bytes "
              "following `<!-- PAYLOAD BEGIN -->` and its LF. Concatenate parts in listed order. "
              "For `hex32`, decode hexadecimal after concatenation. Compare `source_sha256`. "
              "The surrounding Markdown and markers are not source bytes.", ""]
    (dest / "INDEX.md").write_text("\n".join(lines))
    print(json.dumps({"scope": label, "files": len(names), "parts": number, "status": inventory["status"]}))


if __name__ == "__main__":
    main()
