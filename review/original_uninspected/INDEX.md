# ORIGINAL snapshot — bounded text packet

This packet contains only files from the original published code snapshot. It deliberately excludes R1 changes, test outcomes, and response ledgers. It cannot restore review independence lost through earlier conversation exposure.

Read one part per message to avoid another concatenation truncation. Every part is at most 18,000 UTF-8 bytes. `INDEX.json` records exact hashes, line ranges and payload sizes; reconstruction has been checked byte-for-byte.

Hex payload line numbers, when present, refer to 32-byte rows; all other line numbers refer to the selected source file. The original packet includes all 4,632 ELF bytes as complete hex, requiring no binary attachment or runtime to inspect.

| Source file | Bytes | Parts |
| --- | ---: | --- |
| `spike/checker.py` | 43110 | part_01_checker_py.md, part_02_checker_py.md, part_03_checker_py.md |
| `native_owner/execution.py` | 10514 | part_04_execution_py.md |
| `native_owner/oracle.py` | 6965 | part_05_oracle_py.md |
| `native_owner/run_native.py` | 16573 | part_06_run_native_py.md, part_07_run_native_py.md |
| `native_owner/examples/n8_k64.vow` | 298 | part_08_n8_k64_vow.md |
| `native_owner/examples/generated/n8_k64.manifest.json` | 10235 | part_09_n8_k64_manifest_json.md |
| `native_owner/examples/generated/n8_k64.elf` | 4632 | part_10_n8_k64_elf.md |

Reconstruction rule: for each listed part, take exactly `payload_bytes` bytes following `<!-- PAYLOAD BEGIN -->` and its LF. Concatenate parts in listed order. For `hex32`, decode hexadecimal after concatenation. Compare `source_sha256`. The surrounding Markdown and markers are not source bytes.
