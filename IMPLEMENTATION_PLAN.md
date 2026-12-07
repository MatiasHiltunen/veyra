# VEYRA implementation plan

**7 December 2026.** Starting point: native ownership R1, imported at
`7ec64033e16f9b35e8e4503ad0de270beef32232`. The repository now carries the
implementation and reproducible gates. The RFC's one forward source traversal,
direct AArch64 emission, closed recipe catalogue and independent final-image
checking remain constraints on every step below.

## Completed foundation

R1 coupled resource checking to decoded instructions, tightened manifest types
and bound execution to verified interfaces. R2 added the independent cleanup
preservation audit and continuous verification, published in
`b48b7faf8c4f258ca25c773cec7675e52e3353b0`. Its local and GitHub full gates passed;
[the R2 report](reports/R2_EXECUTION_REPORT.md) records its exact scope.

R3 now adds independent body correspondence and cleanup-entry establishment.
Its complete local integration run passed all thirteen layers, including 86,208
body cases and the existing external execution and lifecycle gates. The
[R3 report](reports/R3_EXECUTION_REPORT.md) records the executed evidence and
the conditional proof boundary. Published commits receive the same full gate
through GitHub Actions.

## R3 — completed: body correspondence and cleanup-entry establishment

R3 extends the independent correspondence boundary from the checked prologue's
exit through the actual main body and its three cold failure paths. It covers
view/Ptr spills and reloads, immutable offset versions, helper clobbers, view
termination, put, and the offset-failure release. The target endpoint is the
cleanup entry already audited in R2.

The audit must establish the actual cleanup-entry values and rights. It cannot
seed x19/x20 with their intended roles, restore a lost pointer from metadata, or
replace a callee's executed effects with a declared helper summary.

### Deliverables

1. **Actual body execution.** Start with the prologue-established stack/context
   and x0/x1/x2 input contract. Execute native setup, tag/payload commits,
   guards, pointer arithmetic, spills, real helpers and failure edges. Reuse
   the independent instruction semantics without importing production resource
   transfers or helper summaries.
2. **Separate source oracle.** Determine success/index/empty/offset outcomes
   from the initial source inputs. Compare the selected read, result, status,
   retirement count, memory effects, preserved context and cleanup-entry state
   against actual execution.
3. **Typed locations and lifetime weakening.** Track live view pieces and
   pointer versions in registers and homes. An ended view invalidates matching
   authority while leaving stored bits unchanged. Explicit frozen proof markers
   may remove authority; they cannot create ownership, initialization or access
   permission. The actual marker instruction/entry conditions must be checked.
4. **Byte-accurate read identity.** Represent initialized provider bytes
   symbolically and include every valid byte offset, including unaligned reads,
   for each N/K shape and valid selected index. Invalid 64-bit inputs are sampled
   at disclosed boundaries; finite samples are not a proof over all u64 values.
5. **Mutation and composition evidence.** Wrong homes/versions, missing reloads,
   stale view use, bypassed weakening, helper corruption, incorrect failure
   precedence and skipped release must fail through actual executed effects.
   Positive controls demonstrate semantic evaluation beyond exact templates.
   Check the body endpoint against R2's cleanup-entry premises without silently
   resetting state.
6. **Continuous regression.** Add a mandatory thirteenth layer and retain fresh
   isolated evidence. Existing cleanup, execution, decoder and lifecycle gates
   must continue to pass.

### Completion criteria met locally

- Every declared body case passes for the unmodified artifacts.
- Required mutations produce the specified semantic failures; positive controls
  pass without relying on candidate template admission.
- The independent audit's tests pass, and the complete runner passes all thirteen
  layers with external execution and TLC enabled.
- CI rejects incomplete/skipped summaries, altered inputs and mixed old/new
  evidence. Its own tests cover those failure modes.
- Source, tests, instructions and a concise executed report are published
  together. The GitHub workflow result is checked on the published commit.

This is a test-only preservation model for a closed subset. It does not prove
the Python verifier sound, the decoder complete, or all AArch64 instructions
faithful to the architecture. Existing external execution remains complementary
evidence. Production emission and checking retain standard-library dependencies.

## Subsequent milestones

These are ordered gates, not concurrent promises of a full OS implementation.
Each should land as a reviewable commit with its own acceptance evidence.

| Step | Implementation | Acceptance evidence | Scope decision if it fails |
| --- | --- | --- | --- |
| 1 — complete | Independent cleanup preservation audit and full CI | R2 base/step/exit obligations, semantic mutants and green CI | Maintain as a regression gate |
| 2 — complete | Extend correspondence to view/Ptr spill/reload, helper clobbers and all cleanup joins | R3's 86,208 body cases, 53 principal semantic mutants, equivalence and lifetime controls, and full CI | Maintain the fixed authority and annotation boundaries as regression premises |
| 3 — next | Integrate the existing scalar and native-owner slices into a small callable module interface | Guarded/credited call admission, caller-pinned contracts, precise failure and cleanup behavior, source/native differential results | Restrict admitted call shapes; retain full-image validation |
| 4 | Produce the first independently checked single-CPU freestanding artifact | Explicit boot contract, helper closure, stack/floor establishment and pinned QEMU launch evidence | Keep hosted/internal-ABI execution if the boot boundary is incomplete |
| 5 | Refine the finite lifecycle model to actual entry/resume and revocation code | Instruction-level adapter validation plus one-/four-CPU tests and model interleavings | Keep the first demonstrator single-CPU; do not infer SMP safety from an abstract model |
| 6 | Evaluate the frozen compiler/runtime cost hypotheses | Paired build, verification, size, memory and runtime measurements under matched contracts | Improve local recipes or narrow workloads while preserving the compilation constraint |

Step 3 should begin with one closed caller/callee composition: declare the
interface and stack/effect requirements before either body, emit the direct call
and typed relocation without replay, and validate both actual implementations
and their boundary. Its first executable oracle must cover success, failure and
cleanup transfer, plus mutations of the callee contract, target and stack demand.
Retain full-image checking and the existing narrow ownership representation.

General closures, arbitrary owner containers, concurrent DMA, hostile device
confinement, reusable certificates and optimizing IR remain outside that step.
New dependencies or broader native recipes need an explicit contract and a
failing test that the change addresses.

## Repository and evidence policy

The imported `EXECUTION_REPORT.md`, root `SHA256SUMS`, review packets and result
directories record R1. The root inventory is tied to that immutable import and
must not be treated as a checksum gate for later source revisions.

New CI runs produce their own source inventory, run metadata, logs, summary and
artifact checksums. A failed early layer must not leave an old later-layer pass
inside the current artifact. Generated logs are not automatically committed.
Changes to executable source, contracts, test cases and reproduction commands
are committed together; the executed milestone report links the resulting
evidence without relabeling historical observations.
