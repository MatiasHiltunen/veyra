# Finish the original boundary audit

This is the original published code snapshot, divided into small text parts to
avoid the earlier truncation. It contains no R1 implementation changes or new
execution results. Prior conversation exposure still makes this an informed
review; the packet does not restore independence.

Read `original_uninspected/INDEX.md`, then the ten listed parts separately. Every
part is below 18,000 UTF-8 bytes. `INDEX.json` records exact source and payload
hashes. All seven files were reconstructed byte-for-byte before this packet was
delivered. The full ELF is included as hex, so a Python runtime is unnecessary
for static inspection.

Please finish these two previously uninspected boundaries:

1. **Decoder and ELF containment.** Inspect the complete `spike/checker.py`, not
   only its call site in `native_owner/checker.py`. Determine whether it rejects
   RX `p_memsz > p_filesz`, appended file bytes, malformed ELF extents, and
   instruction bits outside each admitted decoding mask. Distinguish an existing
   parser dependency from a locally missing but globally enforced condition.

2. **Shadow lifetime binding.** Inspect the complete original `execution.py`,
   `oracle.py` and `run_native.py`. Check view termination on both the normal
   `end_view` marker and offset-failure cleanup, and whether normal execution can
   consume an unverified label map. Distinguish the safety of a checked native
   image from the test harness's authority to manufacture shadow events for a
   deliberately rejected image.

Report exact file/function locations, the admitted entry contract for each
scenario, the bytes or metadata that change, and whether the conclusion follows
from static inspection or would require execution. No execution claim is needed
if your environment still has no Python runtime. Avoid treating a changed N/K/B
interface or an invalid starting arena as the original interface's counterexample.

The separate unchanged `adversarial_cases.py` contribution and locally recorded
execution results can be supplied after this static boundary pass. R1 code should
be reviewed in a separately labeled packet so findings about the original and
revised implementations remain attributable.
