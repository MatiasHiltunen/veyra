# Gemini follow-up — executable native ownership R1

This is an informed follow-up to your NO-01–NO-06 review. It is not a fresh or
ledger-blind assessment. Your original `adversarial_cases.py` is preserved with
SHA-256 `810bc7cd8608c157cfd7099a3104e43d953c889213d8bfe09e8c80c2896d89da`.
The original published image and fixtures are retained byte-for-byte.

## Small, complete inputs for the limited environment

Use one indexed Markdown part at a time; each part is under18,000 UTF-8 bytes.
Do not concatenate the entire repository into a single dump. Each index records
source path, line range, complete-file hash and part payload hash. The generator
verifies lossless reconstruction, including the complete ELF hex representation.

1. `review/original_uninspected/` contains the exact original boundaries you did
   not see: the full reused decoder/ELF parser, execution harness, source oracle,
   native runner, n8_k64 source and manifest, and every ELF byte as hex.
2. `review/revised_checker/` contains the revised contract, checking/admission
   code and targeted tests. It excludes emitter code, execution results and
   response ledgers so those can be read separately after code inspection.
3. `review/gemini_baseline_suite.*`, `review/gemini_fixed_suite.*`,
   `REVIEW_RESPONSE.md` and `EXECUTION_REPORT.md` contain locally executed results
   and dispositions. These results belong to the implementation environment;
   do not attribute an execution to your session unless you actually ran it.

## Review targets

The main target is whether `native_flow.py` establishes its instruction-level
resource obligations from decoded operands and actual CFG edges. Check especially:

- Entry facts licensed by the verified frame scaffold; cleanup join facts that
  must be derived before the loop induction hypothesis can be introduced.
- Register/version tracking across typed homes and the actual clobber helper.
- Candidate payload bits becoming an owner only after the actual matching tag
  clear; no call through an open ownership commit interval.
- Concrete helper reads/writes, discarded reads, final register effects and
  provider retirement. Names or claimed effects must not grant authority.
- The Empty/Full cleanup back edges, count relation `c <= i+1`, all-empty exit,
  and actual result/status/count moves. No post-increment interval reset may
  manufacture a bounded counter.
- Exact integer types for every authority field, and no authority from debug
  `operations` or `stats`.
- `verify_for_interface` with independent caller N/K/B, and ordinary execution
  using only verifier-rederived event locations. The explicit rejected-probe
  API must validate its reference and never trust mutant lifetime-event labels.

The exact closed native profile remains a final acceptance condition. Semantic
regressions explicitly check `rejection_stage == "semantic_flow"`; a rejected
image alone would not demonstrate that the resource analysis did any work.

## Classify every proposed witness

1. Accepted unsafe native bytes under the *same admitted typed entry contract*.
2. Accepted safe bytes with wrong observable source semantics.
3. An internally valid module exporting a different N/K/B interface.
4. An invalid starting arena or environment outside the typed entry premise.
5. A safe unsupported encoding/profile, diagnostic mismatch, or input rejection.
6. Static suspicion or missing proof with no executed witness.

For a candidate give original bytes/metadata, exact edits, entry arena and
index/offset/stack extent, expected verifier result, observed result if executed,
and the first failed resource obligation. Recompute any hashes; do not rely on
stale metadata being rejected before the intended condition is reached.

## Reproduction

From the complete code archive, after installing `requirements-test.txt`:

```sh
python native_owner/checker_tests.py
python native_owner/admission_tests.py
python review/run_gemini_cases.py --target-root . --mode fixed --output review/review_rerun.json
python run_all.py --download-tlc
```

A native binary remains an internal-ABI typed-arena module, not a Linux entry or
bootable kernel. The independent emulator/shadow and source evaluator provide
finite evidence. There is no general native safety or semantic-preservation
proof, native SMP implementation, physical cache experiment or performance gate.

If no runtime is available, a small candidate Python patch/probe or precise
before/after instruction words is enough for us to execute locally. Mark it
unexecuted and separate missing evidence from demonstrated acceptance.
