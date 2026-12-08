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

## R4 — closed callable composition

R4 adds one scalar caller importing the existing native-owner implementation.
The caller and imported implementation execute in one checked final image.
The shared contract is [call_module/CONTRACT.md](call_module/CONTRACT.md).
This step does not introduce a general linker, credited-entry conversion,
source-body replay or reusable certificates.

### Deliverables

1. **Declared call boundary.** N/K/owner_B, caller credit and caller ceiling
   precede the body. The caller has bank4 F=48, C=owner_B and E=F+C. Its actual
   preflight happens before all stores, retaining the callee ceiling at BL.
2. **Direct emission and native import.** Consume the four caller operations
   once, append 36 AArch64 instructions to the unchanged 536-byte owner prefix,
   and patch eleven typed fields. Imported source is never recompiled to discover
   its interface or implementation.
3. **Whole-image checking.** Validate the final container, freshly check the
   exact final owner prefix in the restricted canonical projection, and verify
   local branch/helper closure. Bind that export to the import, then check the
   caller. An independent ExpectedInterface also pins the outer caller contract.
4. **Ownership and arithmetic outcomes.** Transfer the entire typed arena at the
   actual BL. Propagate owner failures1..3 unchanged. After owner success, add
   entry x3 with checked u64 overflow; overflow4 preserves the retirement count
   and occurs after all arena resources have retired.
5. **Executable evidence.** Compare native outputs and complete arena bytes with
   the independently evaluated caller and owner source. Observe the actual BL,
   return, preserved context and retirement state. Mutate final imported bytes,
   targets, credit, flags, status/count and frame/return behavior.
6. **Continuous regression.** Require the new composition layer alongside all
   thirteen preceding layers. Keep fresh source hashes, reports and logs separate
   from historical imported evidence.

### Acceptance gate

All sixteen composition tests and the complete fourteen-layer isolated run
passed, with external execution and TLC enabled. Evidence includes 128 compiled
shapes, 43 rejected actual-byte/container/import mutations, exact-type/interface
regressions and 1,316 native differential cases. Copied inputs stayed unchanged
and the fresh artifact inventory verified. The published commit receives the
same mandatory full gate through GitHub Actions. The
[R4 execution report](reports/R4_EXECUTION_REPORT.md) records completed local
integration evidence and the remaining boundary.

## R5 — independently checked single-CPU cold boot

R5 implements one cold EL1h pre-MMU scalar boot profile under pinned
QEMU9.2.0. The direct emitter creates the complete ELF, register-only entry,
stack/x28 setup, guarded bank0 routine and all sixteen resident terminal vector
slots. An independently implemented checker validates the actual image and
caller-owned `ExpectedBoot` contract before execution. The QEMU observer checks
the actual instruction path, control state, first frame store, arithmetic,
return restoration and initialized semihost arguments.

The focused suite passes 19 tests, 130 source/frame shapes and 97 rejected
actual-byte/container/context mutations. Thirty actual boot cases cover normal
addition, overflow, insufficient stack and a synchronous exception before stack
establishment. The [R5 report](reports/R5_EXECUTION_REPORT.md) records complete
integration evidence and its limits. The full CI gate now requires all fifteen
layers, actual QEMU cases and a pinned QEMU source build with retained provenance.

MMU and caches remain disabled, and semihosting is a named test primitive.
Existing owner code is excluded because its unaligned accesses need a separately
checked Normal-memory environment. ELF permission flags are not hardware
permission enforcement in this profile.

## Subsequent milestones

These are ordered gates, not concurrent promises of a full OS implementation.
Each should land as a reviewable commit with its own acceptance evidence.

| Step | Implementation | Acceptance evidence | Scope decision if it fails |
| --- | --- | --- | --- |
| 1 — complete | Independent cleanup preservation audit and full CI | R2 base/step/exit obligations, semantic mutants and green CI | Maintain as a regression gate |
| 2 — complete | Extend correspondence to view/Ptr spill/reload, helper clobbers and all cleanup joins | R3's 86,208 body cases, 53 principal semantic mutants, equivalence and lifetime controls, and full CI | Maintain the fixed authority and annotation boundaries as regression premises |
| 3 — complete | One checked scalar caller around the native-owner import | R4 final-prefix verification, predeclared stack/interface binding, 1,316 native differential cases and full integration | Keep the call recipe and owner representation closed; retain full-image checking |
| 4 — complete | First independently checked single-CPU freestanding scalar artifact | R5 exact-image checking, actual stack/floor/control/return traces, 30 pinned-QEMU boots and full CI | Maintain the cold pre-MMU profile as a regression gate |
| 5 — next | Checked single-CPU MMU enablement and Normal-memory entry | Pin MAIR/TCR/TTBR/SCTLR, static page-table and alias permissions, bootstrap-spanning mappings, maintenance recipe and actual before/after execution | Keep R5 scalar-only; do not import the owner family before its memory premises are established |
| 6 | Refine the finite lifecycle model to actual entry/resume and revocation code | Instruction-level adapter validation plus one-/four-CPU tests and model interleavings | Keep the first demonstrator single-CPU; do not infer SMP safety from an abstract model |
| 7 | Evaluate the frozen compiler/runtime cost hypotheses | Paired build, verification, size, memory and runtime measurements under matched contracts | Improve local recipes or narrow workloads while preserving the compilation constraint |

Step 5 starts from the actual R5 cold launch. Before broadening ordinary code,
the checker must establish the concrete page-table and control-register state,
the resident instruction/stack ranges spanning enablement, and the Normal-memory
permissions required by subsequent accesses. Importing the R4 owner/caller is
a separate acceptance check within that gate, with its typed arena and provider
premises established explicitly. The existing composed ELF remains an
internal-ABI test artifact. The abstract lifecycle model cannot establish any
of these native initialization observations.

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
