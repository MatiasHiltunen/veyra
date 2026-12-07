# VEYRA implementation plan

**7 December 2026.** Starting point: native ownership R1, imported at
`7ec64033e16f9b35e8e4503ad0de270beef32232`. The repository now carries the
implementation and reproducible gates. The RFC's one forward source traversal,
direct AArch64 emission, closed recipe catalogue and independent final-image
checking remain constraints on every step below.

## Current milestone: cleanup preservation and continuous verification

**Implemented; complete local integration gate passed.** See
[the R2 execution report](reports/R2_EXECUTION_REPORT.md). Subsequent steps below
remain planned work, and published-commit CI results are recorded by GitHub.

The next assurance gap is the correspondence between the native checker's
resource transitions and the machine instructions implementing them. R1 made
those transitions depend on decoded operands. Its unit tests, mutation corpus
and Unicorn executions do not constitute a preservation theorem.

This milestone adds an independent, executable preservation audit for the
cleanup loop's induction obligations. It is intentionally small enough to read
and challenge before extending the source language.

### Deliverables

1. **Independent decoded cleanup execution.** Decode the actual candidate
   instructions and execute their registers, addresses, memory effects, branches,
   calls and release-helper frame. Use a verified reference only to establish
   the interface and audit cutpoints. Never obtain a release effect from a
   helper name or a label.
2. **A separate cleanup specification.** Compare initialization, Empty and Full
   steps, and the all-empty exit with the source-level cleanup transition.
   Check tag-clear-before-release, provider retirement, untouched memory,
   cursor/count progress, preserved context and returned result/status/count.
3. **Finite control coverage with symbolic data.** Cover all admitted N/K
   shapes and stated cutpoint index/count/tag combinations. Keep untouched data
   and preserved values symbolic. State the disjointness, nonwrapping,
   typed-input and instruction-model assumptions explicitly.
4. **Mutation sensitivity.** Execute rejected candidate bytes against frozen
   reference cutpoints. Missing release, wrong address/count/branch, bad helper
   restoration and safe-but-wrong returns must produce specific witnesses.
   A semantically equivalent encoding must still pass. An unsupported
   instruction alone does not count as a correspondence witness.
5. **Full CI and fresh evidence.** Run the twelve-layer gate on pushes and pull
   requests with pinned test dependencies and TLC. Execute in a temporary
   snapshot, clear historical output there, record the tested source hashes and
   environment, and upload only fresh reports. Preserve the R1 evidence as a
   historical checkpoint.

### Completion criteria

- Every declared cleanup obligation passes for the unmodified artifacts.
- Required mutations produce the specified semantic failures; positive controls
  pass without relying on candidate template admission.
- The independent audit's tests pass, and the complete runner passes all twelve
  layers with external execution and TLC enabled.
- CI rejects incomplete/skipped summaries, altered inputs and mixed old/new
  evidence. Its own tests cover those failure modes.
- Source, tests, instructions and a concise executed report are committed and
  published. The GitHub workflow run is checked when the integration exposes it.

This is a test-only preservation model for a closed subset. It does not prove
the Python verifier sound, the decoder complete, or all AArch64 instructions
faithful to the architecture. Existing external execution remains complementary
evidence. Production emission and checking retain standard-library dependencies.

## Subsequent milestones

These are ordered gates, not concurrent promises of a full OS implementation.
Each should land as a reviewable commit with its own acceptance evidence.

| Step | Implementation | Acceptance evidence | Scope decision if it fails |
| --- | --- | --- | --- |
| 1 — current | Independent cleanup preservation audit and full CI | Base/step/exit obligations, semantic mutants, full suite and fresh CI artifacts | Correct the native transfer/model discrepancy before adding syntax |
| 2 | Extend the correspondence boundary to view/Ptr spill/reload, helper clobbers and the offset-failure join | Actual-byte transitions preserve immutable offset versions and view lifetimes; wrong-home and expired-view mutants fail independently of the template | Keep the supported ownership forms fixed until the representation is tractable |
| 3 | Integrate the existing scalar and native-owner slices into a small callable module interface | Guarded/credited call admission, caller-pinned contracts, precise failure and cleanup behavior, source/native differential results | Restrict admitted call shapes; retain full-image validation |
| 4 | Produce the first independently checked single-CPU freestanding artifact | Explicit boot contract, helper closure, stack/floor establishment and pinned QEMU launch evidence | Keep hosted/internal-ABI execution if the boot boundary is incomplete |
| 5 | Refine the finite lifecycle model to actual entry/resume and revocation code | Instruction-level adapter validation plus one-/four-CPU tests and model interleavings | Keep the first demonstrator single-CPU; do not infer SMP safety from an abstract model |
| 6 | Evaluate the frozen compiler/runtime cost hypotheses | Paired build, verification, size, memory and runtime measurements under matched contracts | Improve local recipes or narrow workloads while preserving the compilation constraint |

The precise scope of step 2 should be selected from the current milestone's
results. General closures, arbitrary owner containers, concurrent DMA, hostile
device confinement, reusable certificates and optimizing IR remain outside this
iteration. New dependencies or broader native recipes need an explicit contract
and a failing test that the change addresses.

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
