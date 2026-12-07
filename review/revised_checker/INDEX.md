# R1 revised checker — bounded text packet

This packet contains revised R1 contracts, checker, admission and execution code. It excludes the emitter, test outcomes and response ledgers so contracts and checking rules can be read before results. This is an informed follow-up; it makes no claim of restored review independence. The reused A64 decoder/ELF parser remains in the separately labeled original-boundaries packet.

Read one part per message to avoid another concatenation truncation. Every part is at most 18,000 UTF-8 bytes. `INDEX.json` records exact hashes, line ranges and payload sizes; reconstruction has been checked byte-for-byte.

Hex payload line numbers, when present, refer to 32-byte rows; all other line numbers refer to the selected source file. The original packet includes all 4,632 ELF bytes as complete hex, requiring no binary attachment or runtime to inspect.

| Source file | Bytes | Parts |
| --- | ---: | --- |
| `native_owner/CONTRACT.md` | 13044 | part_01_CONTRACT_md.md |
| `native_owner/CHECKER.md` | 16928 | part_02_CHECKER_md.md, part_03_CHECKER_md.md |
| `native_owner/ADMISSION.md` | 6760 | part_04_ADMISSION_md.md |
| `native_owner/checker.py` | 18514 | part_05_checker_py.md, part_06_checker_py.md |
| `native_owner/native_flow.py` | 40638 | part_07_native_flow_py.md, part_08_native_flow_py.md, part_09_native_flow_py.md |
| `native_owner/checker_tests.py` | 21900 | part_10_checker_tests_py.md, part_11_checker_tests_py.md |
| `native_owner/admission.py` | 3539 | part_12_admission_py.md |
| `native_owner/admission_tests.py` | 17990 | part_13_admission_tests_py.md, part_14_admission_tests_py.md |
| `native_owner/execution.py` | 15963 | part_15_execution_py.md |
| `native_owner/oracle.py` | 7425 | part_16_oracle_py.md |

Reconstruction rule: for each listed part, take exactly `payload_bytes` bytes following `<!-- PAYLOAD BEGIN -->` and its LF. Concatenate parts in listed order. For `hex32`, decode hexadecimal after concatenation. Compare `source_sha256`. The surrounding Markdown and markers are not source bytes.
