# VEYRA implementation plan

**Updated 11 December 2026.** Starting point: native ownership R1, imported at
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

## R6 — static translation and freestanding ownership

R6 extends the actual cold launch with a closed three-level stage-1 identity
map. The independent checker validates every descriptor, physical alias,
effective permission, MAIR/TCR/TTBR/SCTLR value and transition instruction.
Code is read-only/executable; reports and tables are read-only/non-executable;
the initialized arena and stacks are writable/non-executable. Normal
Non-cacheable attributes support the existing owner's unaligned reads while
both instruction and data caches remain disabled.

The final image imports the actual 680-byte R4 caller/owner module. Acceptance
requires fresh checking of those final bytes, relocated branch/call equations,
the caller-owned expected interface and the concrete typed arena. Its guarded
entry still establishes E=48+owner_B before any frame store. The first actual
execution exposed a wrong A+16 import argument in the initial integration
contract; R6 now supplies the required provider-header base A, with static and
execution regressions preserving that distinction.

The focused suite passes 20 tests, 128 source shapes, 230 image mutations and
645 exact-type regressions. Forty-two actual QEMU cases cover ordinary ownership
and arithmetic outcomes, unaligned reads, outer stack aborts and all six named
permission/translation probes. The full gate requires this new layer separately
from R5 and rejects missing execution evidence in either. The
[R6 report](reports/R6_EXECUTION_REPORT.md) records complete integration results
and the trace-driven memory observer's boundary.

## R7 — one-shot kernel continuation

R7 starts the next stage with one masked EL1t task, one synchronous SVC and a
separate resident EL1h exception stack. The adapter saves all enabled task state,
publishes one initialized task record, validates its generation and token,
consumes it and restores through ERET. The task's live frame, all GPRs, flags
and thread-ID registers survive deliberate handler clobbering. Stale tokens,
duplicate use and bad SP/PC/PSTATE/floor fields are named terminal probes.

The checker derives save/copy/consume/restore field identities from decoded
native instructions. The QEMU observer checks all actual register transitions
and completed memory operations against an independent source outcome. The
[R7 report](reports/R7_EXECUTION_REPORT.md) records the focused and full gates.
This establishes a kernel-context boundary only. R8 adds the user trap frame
and its coexistence with a suspended syscall continuation as a separate gate.

The completed gate passed17 tests,112 static configurations,348 image/record
mutations,434 exact-type regressions and39 actual QEMU boots. The full isolated
run passed all seventeen repository layers without skips. Six record mutations
also reject in the decoded derivation independently of the fixed recipe, and
seven corrupted/truncated trace controls demonstrate observer sensitivity.

## R8 — separate user and kernel contexts

R8 adds a checked EL0 code page and stack, a user trap record, and a distinct
kernel continuation record. A user SVC retains its pending user frame while
the EL1t kernel body takes a second SVC and resumes. Kernel completion then
validates and consumes the user record before returning to EL0. A separate
completion SVC confirms the return without overwriting either consumed record.
User x28 is ordinary saved data; only the adapter installs the kernel floor.

The independent checker reads all 5,120 final instructions, every page-table
descriptor, both records and strict manifest authority. Its decoded record
walker tracks separate opaque origins and field-version-specific guards;
the actual QEMU observer checks all completed stores/loads, privilege changes,
stack selection, TLS and register restoration. EL0 kernel-data reads, user-text
writes and user-stack execution are named permission probes. The
[R8 report](reports/R8_EXECUTION_REPORT.md) records the completed evidence.

The focused gate passes 17 tests, 240 static configurations, 530 image/record
mutations, 915 exact-type regressions and 49 actual QEMU boots. Ten record-flow
mutations reject without template matching, and twelve corrupted/truncated
trace controls reject. The full isolated run passes all eighteen layers;
all 71 current Python inputs match its snapshot and all 1,989 fresh artifact
files pass inventory verification.

This remains a closed single-CPU synchronous experiment. It does not turn the
fixture into a general user ABI or implement timer preemption, two-task
scheduling, migration, root retirement or native SMP.

## R9 — controlled physical timer IRQ

R9 replaces the kernel's synchronous suspension with one real physical timer
IRQ under a separate closed profile. The user syscall record remains pending
while the interrupt saves and resumes the kernel continuation. Only the GICv2
distributor and CPU-interface pages are added as privileged, non-executable
Device-nGnRnE mappings. The adapter saves every interrupted GPR before reading
IAR, derives the IRQ ID from that actual read, disables the level source before
EOIR, and consumes the kernel token before ERET. IRQ entry does not fabricate a
fresh ESR; the user record retains its distinct synchronous syndrome.

The shared [R9 contract](irq_boot/CONTRACT.md) pins the controller/timer recipe,
unmask boundary, device access widths, six-segment image and exact record rules.
Its separately implemented checker, source evaluator and QEMU observer retain
full-image admission and an independently pinned interface. Actual decoded
record-flow mutations exercise the new disable/acknowledge/completion ordering
without relying solely on the exact template matcher. The
[R9 execution report](reports/R9_EXECUTION_REPORT.md) records the completed gate.

The focused gate passes19 tests,176 source configurations,663 rejected image
mutations,971 exact-type regressions and41 actual QEMU executions. Twenty-six
record-flow mutations reject independently of recipe matching, and24 corrupted
or truncated traces reject. The full isolated run passes all nineteen layers;
all79 current Python input hashes match the executed snapshot and all2,484
generated evidence files pass inventory verification. The five boot layers
complete201 actual QEMU cases in that full run.

The first source enables an already-expired timer while masked, restores flags
changed by the status check, then unmasks at a fixed instruction. Its immediate
IRQ boundary and disabled CNTP_CTL readback are emulator-profile premises;
they establish neither general interrupt latency nor physical hardware behavior.
Two-task scheduling and arbitrary owner suspension remain separate work.

## R10 — two-task dispatch on one CPU

R10 runs the closed schedule A fresh, B fresh, A resume, B resume. Each task
has separate user/kernel code, stacks and 512-byte records. The two user
records and two interrupted kernel records remain pending together after B's
IRQ. The shared masked adapter validates the current task, dispatch step,
phase, generation and token, then performs an explicitly modeled sequence of
stores before handing authority to the next context. Each timer source is
retired before handoff; the second timer is armed only after the first EOI and
its completion barriers.

The [R10 contract](dispatch_boot/CONTRACT.md) fixes the 73,728-byte image,
10,240 instruction words, 236 typed branch fields, four forward-consumed
bodies and the seven outcomes. The independently written checker follows
actual decoded record and dispatch transfers; the observer reconstructs
completed effects from actual QEMU traces. The separate
[finite model](dispatch_boot/DISPATCH_MODEL.md) includes every intermediate
dispatch store. Its successful path has 86 states and 85 transitions. It is
explicitly deterministic after the profile is pinned, and supplies no SMP
interleaving claim.

The focused gate covers 112 source shapes, 258 image/metadata mutations
(including 101 adapter-flow controls that bypass recipe matching), 2,312
strict authority-type rejections, 31 forged/truncated traces and 33 actual
QEMU cases. All six stale-token probes execute both IRQs before rejecting at
the applicable dispatch/kernel/user validation boundary. The 21 model runs
and nine model mutation controls are repeated in the mandatory test layer.
See the [R10 execution report](reports/R10_EXECUTION_REPORT.md) for the full
isolated run, exact counts, provenance and limits.

The tasks share one static address space. Distinct stack/record ownership
is not mutual process isolation. No arbitrary language owner is suspended by
this profile, and no new claim is made for dynamic mapping, SMP, physical
cache behavior or hardware latency.

## R11 — frozen compiler/checker cost baseline

R11 adds a frozen 19-case corpus and fresh-process cost harness. One warmup
and seven measured rounds retain 152 paired samples of emission, full-image
admission, serialization/readback, native/metadata sizes and kernel-reported
RSS estimates. Every imported source dependency is compiled afresh. Protocol 2
corrects a measured pre-exec ru_maxrss contamination issue while retaining the
entire protocol 1 run and exact measured source snapshot. It changes no case,
order, timing boundary or sample count and does not select results across runs.

The [R11 report](reports/R11_EXECUTION_REPORT.md) and
[raw records](reports/R11_COST_BASELINE.json) show the observed host results.
The largest scalar case's diagnostic-free manifest is 1,752,189 bytes for 65,704
executable bytes; 8,200 fixup records contribute 99.95% of that manifest. The
two-task image's median compile/verify times are 6.372/71.489 ms on the recorded
host. These are closed Python-pipeline observations, not native runtime or
matched Rust/Clang results. All production emitters/checkers remain unchanged.

The harness has 31 passing test methods and CI adds its integrity suite plus
a three-case smoke to the earlier 20 layers. No timing threshold is enforced.
The full baseline remains a separate explicit command, with the corpus,
protocol, raw tuple distributions and measurement limitations preserved.

## R12 — compact scalar fixup metadata

R12 introduces scalar manifest 2 with a closed ten-kind table, a sorted symbol
pool and six-field patch records. The independent checker derives the required
sites from actual instructions and table cells, then checks every compact
record directly. It does not import the emitter's serializer or expand the
proposals into the previous verbose representation. Manifest 1 remains an
explicit compatibility option with exact historical fixture output.

The representation changes neither source syntax nor generated ELF bytes.
Internal typed emission fixups, final placement, mandatory complete-image
checking and independently pinned interfaces remain in place. The focused
gates cover all ten kinds, exact legacy/default equivalence, 340 paired
semantic mutations, type/canonicality failures and page-boundary placement.
The integration runner compares both representations before native execution.

The [R12 report](reports/R12_EXECUTION_REPORT.md) records the paired cost and
full validation gates. The frozen R11 corpus, worker and measurement protocol
remain unchanged. The comparison retains every observation and checks equal
native bytes and derived verdicts. Its application bytecode-cache controller
requires empty pre/post inventories; earlier pairs and the reasons for their
replacement remain separately recorded. This measures the implemented Python
build/check pipeline, not generated native runtime or matched Rust/Clang cost.

## R13 — matched scalar native execution and instruction observations

R13 freezes twelve straight-line checked-add workloads from the implemented
grammar and compares their actual A64 output with exact Clang 18.1.8 `-O2`
objects. All variants require the same 256-byte public entry headroom; frame
allocation and guard/adapter instructions are included in observations. A
separate byte policy admits only the reference's frameless, call-free,
memory-free integer leaf and fixed guard adapter. The mathematical oracle
does not use emitted operations or verifier facts.

The full matrix covers 3,969 pairs across boundary/mixed inputs, every possible
overflow ordinal, three stack extents and three load biases. Fresh admission,
actual instruction/memory traces, preserved-register checks, exact traps and
full deterministic replay are required. The validator rebuilds all artifacts
from frozen sources with the pinned compiler and rejects incomplete, reordered
or rehashed false evidence. The two new CI layers retain all previous gates.

The [R13 report](reports/R13_EXECUTION_REPORT.md) and
[complete retained evidence](reports/R13_EXECUTION_RESULTS.json) show the fixed
entry/frame cost: bank0's successful path observes 13 more instructions than
the reference for all four chain lengths; bank4/8 add further preserved-register
work. This establishes a reproducible count baseline, not target timing,
physical-memory traffic, a Rust comparison or a source-preservation theorem.
No production compiler/checker recipe or prior cost corpus changes in R13.

## R14 — explicit fixed leaf entry

The selected next slice is the opt-in `entry leaf16-v1` declaration. It fixes a
bank0 routine's frame at 16 bytes before its body and prohibits locals, memory
operations and calls. Both stack guards still precede the FP/LR save. E=16+K
is emitted directly from the header in a canonical one- or two-MOVwide form;
F is established by the exact STP allocation. The ordinary return, overflow and
stack-abort paths remain unchanged. Absence of the selector retains every
legacy instruction and manifest field.

The checker independently reconstructs this recipe from decoded instructions,
checks the exact metadata and rejects fabricated frame/headroom fixups. Tests
include independent literal instruction fixtures, unsafe mutations, safe but
source-incorrect controls, actual Unicorn execution across the 64 KiB constant
boundary, and ordinary direct/CodeRef callers invoking the selected leaf.

The new comparison retains the four R13 bank0 workloads, all their input vectors,
three stack extents, three load biases and exact reference bytes. It compares
legacy, leaf16 and Clang observations for every input and adds forty fresh-process
legacy/leaf build/check/size/RSS tuples. Full retained-trace replay and artifact
rebuilding are mandatory. Historical R13 evidence remains tied to commit
`2aad85ace55b36ddbd755d39d30fd5a2cffdbe6b`; it is not rewritten to use the new
implementation hashes. No physical timing or general efficiency claim follows
from an instruction reduction in these straight-line scalar workloads.

R14 is complete for this slice: 56 focused tests, 28 CI-isolation tests and all
28 full-gate layers passed. The 1,323 complete triples (3,969 observations)
agree with the oracle and replay fully. The selected leaf saves six executed
instructions and 24 text bytes at E=256; forty build/check samples retain mixed
host timing results. The [R14 report](reports/R14_EXECUTION_REPORT.md) records
the full evidence and limits.

## Subsequent milestones

These are ordered gates, not concurrent promises of a full OS implementation.
Each should land as a reviewable commit with its own acceptance evidence.

| Step | Implementation | Acceptance evidence | Scope decision if it fails |
| --- | --- | --- | --- |
| 1 — complete | Independent cleanup preservation audit and full CI | R2 base/step/exit obligations, semantic mutants and green CI | Maintain as a regression gate |
| 2 — complete | Extend correspondence to view/Ptr spill/reload, helper clobbers and all cleanup joins | R3's 86,208 body cases, 53 principal semantic mutants, equivalence and lifetime controls, and full CI | Maintain the fixed authority and annotation boundaries as regression premises |
| 3 — complete | One checked scalar caller around the native-owner import | R4 final-prefix verification, predeclared stack/interface binding, 1,316 native differential cases and full integration | Keep the call recipe and owner representation closed; retain full-image checking |
| 4 — complete | First independently checked single-CPU freestanding scalar artifact | R5 exact-image checking, actual stack/floor/control/return traces, 30 pinned-QEMU boots and full CI | Maintain the cold pre-MMU profile as a regression gate |
| 5 — complete | Checked single-CPU MMU enablement, static Normal-memory permissions and R4 ownership import | R6 final-image/table/arena checking, 42 actual QEMU executions, six fault kinds and full integration | Keep the fixed static mapping profile as a regression gate |
| 6a — complete | One masked single-CPU kernel continuation with exact save/restore | R7 decoded record flow, actual SVC/ERET, stale/duplicate and return-state rejection, full CI | Retain the closed one-shot continuation as a regression gate |
| 6b — complete | EL0 entry/return and distinct user/kernel records | R8 exact privilege/stack validation, retained UserTrapFrame through KernelContFrame suspension, actual EL0 permission faults and full CI | Maintain the synchronous dual-record gate |
| 6c — complete | One controlled physical timer IRQ on one CPU | R9 actual GIC/timer entry, decoded acknowledgement/source-disable/EOI and dual-record restoration, mutation controls and full CI | Maintain the fixed interrupt boundary and emulator premises as a regression gate |
| 6d — complete | Two-task dispatch on one CPU | R10 decoded intermediate authority transfers, four saved records, finite model, two actual IRQ cycles and checked restores | Maintain the fixed schedule, shared address space and emulator premises as a regression gate |
| 7a — complete | Establish reproducible build/check/size/memory observations for the implemented closed slices | R11 frozen 19-case/152-sample baseline, raw distributions, fresh full-image admission and an integrity-tested harness | Keep native runtime and broad C09 claims unmeasured |
| 7b — complete | Compact redundant scalar fixup metadata under a versioned schema | R12 exact legacy/default bytes and derived verdicts, 340 paired semantic mutations, 19-case/304-observation final cost pair and full 24-layer gate | Retain v1 compatibility and full checking; keep observed time/RSS regressions visible |
| 7c.1 — complete | Matched closed scalar native instruction/count baseline | R13 7,938 actual executions, equal public outcomes/entry policy, exact reference byte audit, complete trace replay and mandatory 26-layer gate | Retain every outcome/configuration; do not treat emulation counts as timing |
| 7c.2 — complete | Explicit fixed leaf-entry recipe and paired cost observations | R14 independent native recipe, 79 boundary execution probes, exact R13 compatibility, 3,969 native observations with full replay, forty build/check samples and 28-layer gate | Keep the opt-in restriction and mixed host costs visible; do not infer physical speed from counts |
| 7c.3 — next | Broaden matched workloads to admitted calls/local storage or a separately specified language slice | Freeze matched contracts before measurement; retain R13/R14 baselines, full validation and complete paired result tuples | Keep the safety contract and single traversal; revise scope before making broader efficiency claims |
| 7d — later | Physical runtime and authoring cost | Pinned hardware/firmware, matched algorithms/contracts, actual timing distributions and source/edit studies | Keep unavailable measurements explicitly unmeasured |

Steps 7a and 7b are complete for the implemented closed slices; they do not
complete the RFC's compiler/runtime cost hypothesis. R12 addresses the concrete
fixup-metadata pressure revealed by R11. Step 7c.1 now fixes a small matched
reference and its arithmetic/failure/stack contracts. The current grammar still
has no general source loops, branches or byte-array workloads; R13's
straight-line additions cannot represent the proposed UTF-8/TLV/OS benchmarks.
Step 7c.2 now addresses part of the measured fixed leaf-entry/frame cost with an
explicit versioned recipe. Step 7c.3 should broaden the workload within declared
contracts before changing further production emission. Keep complete-image
validation mandatory and preserve every configuration's complete result tuple.
Do not silently remove obligations, relabel diagnostic metadata as a minimal
certificate or change workloads after observing a result. QEMU functional
traces do not provide physical runtime or latency evidence.

After that baseline, extending native dispatch to live owner-bearing frames,
alternative scheduling, migration, four-CPU rendezvous or dynamic root
retirement requires separately closed contracts and evidence. General
closures, arbitrary owner containers, concurrent DMA, hostile-device
confinement, reusable certificates and optimizing IR remain outside R14.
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
