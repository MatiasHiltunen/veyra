# VEYRA — direct native compilation experiments

VEYRA explores one forward source traversal, direct AArch64 emission and
independent checking of the final image. The implemented language is deliberately
small: scalar experiments, a closed native ownership family with typed views,
spills and cleanup, a checked caller importing that ownership code, and a
single-CPU cold boot, static MMU setup, separate user/kernel context
restoration, controlled timer interrupts and two-task dispatch for pinned QEMU.
It is not yet a general compiler, linker or operating system.

The current implementation plan is in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).
The current [R14 milestone](reports/R14_EXECUTION_REPORT.md) adds an explicit
`entry leaf16-v1` declaration for
bank0 routines with no locals or calls. It keeps the 16-byte FP/LR frame,
continuous x28 floor, full E=F+K entry check and existing failure ABI. Header-known
frame size removes redundant entry construction without replaying the source.
The [recipe contract](spike/FORMAT.md) and [comparison protocol](leaf_entry/PROTOCOL.md)
separate this opt-in change from legacy emission. In the complete 1,323-input
comparison, the new leaf saves six executed instructions and 24 text bytes in
each shape: one checked addition takes 18 instructions instead of 24, and
64 additions take 144 instead of 150. All 3,969 observations are replayed;
forty paired build/check samples retain mixed host timing results, including
regressions. The [complete evidence](reports/R14_EXECUTION_EVIDENCE.tar.gz)
and [raw results](reports/R14_EXECUTION_RESULTS.json) preserve those limits.
This establishes an instruction reduction, not physical runtime improvement.
The full gate requires
twenty-eight correctness/evidence layers, including the preserved R13 baseline.

The [R13 milestone](reports/R13_EXECUTION_REPORT.md) adds the first
matched scalar native execution/count comparison with pinned Clang 18.1.8.
Twelve checked-add shapes share the same result, overflow and 256-byte entry
headroom contract. The gate executes 7,938 AArch64 cases in Unicorn, compares
them with an independent mathematical oracle, and replays every retained trace.
The reference object and final bytes have a separate closed audit. All inputs,
artifacts and observations are retained in the
[evidence archive](reports/R13_EXECUTION_EVIDENCE.tar.gz), with a readable
[result inventory](reports/R13_EXECUTION_RESULTS.json) and
[frozen protocol](execution_cost/PROTOCOL.md). For 64 successful additions,
bank0 observes 150 instructions versus Clang's 137; for one addition it is
24 versus 11. These are instruction observations, not physical cycles or
latency. Its original twenty-six-layer gate remains recorded with that milestone.

The [R12 milestone](reports/R12_EXECUTION_REPORT.md) adds compact scalar
fixup metadata. Manifest 2 uses a closed kind table, interned target/pair names
and six-field records. The independent checker validates every record against
decoded native sites without expanding verbose proposals or importing the
emitter's packer. Manifest 1 remains supported; both representations preserve
the exact generated ELF and derived native contracts. The
[comparison protocol](cost_baseline/COMPARISON_PROTOCOL.md) pairs fresh R11/R12
cost runs on the unchanged corpus. The [complete measured pair](reports/R12_COST_COMPARISON.json)
retains all 304 observations. In the largest scalar case, metadata excluding
designated diagnostics falls from 1,752,189 to 236,717 bytes; native code is
identical. Timing tradeoffs and the preserved measurement corrections are
reported separately. Its compatibility and cost gates remain mandatory.

The [R11 milestone](reports/R11_EXECUTION_REPORT.md) adds a reproducible
cost baseline for 19 frozen compiler/checker cases. Each sample starts a fresh
Python process, builds imported sources afresh, writes and reads back the image,
and performs complete production checking with a pinned interface. Emission,
verification, metadata, native size and observed process RSS stay paired. This
measures the implemented Python pipeline; it is not native runtime evidence or
a Rust/Clang comparison. The [protocol](cost_baseline/PROTOCOL.md) separates
the seven-round baseline from CI's three-case smoke and imposes no timing
threshold. These earlier gates remain mandatory.

The [R10 milestone](reports/R10_EXECUTION_REPORT.md) runs two tasks on
one CPU through the closed schedule A fresh, B fresh, A resume, B resume.
Both user records and both interrupted kernel records remain pending together
before the first kernel resumes. Dispatch authority passes through a checked,
masked adapter with explicit intermediate stores. The emitter, native checker,
source evaluator, finite protocol model and QEMU observer are separate
implementations. Both tasks share one static address space; this does not add
process isolation, arbitrary preemption or a general scheduler. Its execution
and mutation gates remain mandatory.

The [R9 milestone](reports/R9_EXECUTION_REPORT.md) adds one actual
physical timer IRQ while an EL1t syscall retains its pending user record.
Two exact Device-nGnRnE pages expose only the GIC distributor and CPU interface.
The handler saves registers before acknowledgement, records the actual IRQ ID,
disables the timer before completing the interrupt, and validates/consumes the
kernel continuation before restoring it. The user record remains separate and
is consumed only at user return. The admitted interrupt boundary is deliberately
fixed; this is not arbitrary preemption or a scheduler. The full gate retains
the earlier synchronous and permission gates alongside its IRQ layer.

The [R8 milestone](reports/R8_EXECUTION_REPORT.md) adds an actual EL0
round trip with separate user and kernel records. The user trap frame stays
pending while an EL1t syscall saves and resumes its own continuation. Each
return consumes its own generation/token before restoring all general
registers, stack, flags and thread-ID state. User x28 remains untrusted data;
the kernel installs its own floor. Three actual EL0 fault probes check that
kernel records cannot be read, user code cannot be written, and the user stack
cannot execute. This is still synchronous and single-CPU, with no scheduler,
timer preemption, migration or dynamic mapping within that earlier profile.

The [R7 milestone](reports/R7_EXECUTION_REPORT.md) adds a deliberately
synchronous EL1t-to-EL1h context save and checked ERET return. It preserves all
31 general registers, the task stack, flags and thread-ID state across handler
clobbering. A concrete phase/generation/token protocol rejects stale or duplicate
use and corrupted return fields before restoration. The task runs with a live
64-byte frame on a stack separate from the resident exception stack. This is a
kernel-only, one-CPU gate, retained separately from R8's EL0 boundary.

The [R6 milestone](reports/R6_EXECUTION_REPORT.md) adds independently
checked static page tables, MMU enablement into Normal Non-cacheable memory,
and the existing caller/owner module running in that environment. Its 42 QEMU
cases cover ownership cleanup, unaligned reads, failure priority, insufficient
stack and actual read-only, non-executable and unmapped-page faults. Caches stay
disabled. This is a fixed single-CPU mapping profile, with no dynamic mapping
or hardware-platform claim. It remains a separate required regression layer.
The [R5 report](reports/R5_EXECUTION_REPORT.md) records the preceding pre-MMU
scalar boot and 30 execution cases, retained as a separate regression gate.
The [R4 report](reports/R4_EXECUTION_REPORT.md) records the preceding checked
caller/callee composition and its 1,316 composed native executions.
The [R3 report](reports/R3_EXECUTION_REPORT.md) records the preceding 86,208-case
body correspondence gate; [R2](reports/R2_EXECUTION_REPORT.md) records cleanup
preservation and continuous verification. Read
[dispatch_boot/CONTRACT.md](dispatch_boot/CONTRACT.md) for two-task dispatch and
[dispatch_boot/DISPATCH_MODEL.md](dispatch_boot/DISPATCH_MODEL.md) for the model
refinement boundary, [irq_boot/CONTRACT.md](irq_boot/CONTRACT.md) for the timer/IRQ boundary,
[user_boot/CONTRACT.md](user_boot/CONTRACT.md) for the dual-context and EL0
permission boundary, [context_boot/CONTRACT.md](context_boot/CONTRACT.md) for continuation ownership
and exact save/restore, [mmu_boot/CONTRACT.md](mmu_boot/CONTRACT.md) for static translation and
ownership-import boundary, [boot/CONTRACT.md](boot/CONTRACT.md) for cold boot,
[call_module/CONTRACT.md](call_module/CONTRACT.md) for callable composition,
[native_owner/CONTRACT.md](native_owner/CONTRACT.md)
for the exact admitted program and environment, and
[native_owner/BODY_PRESERVATION.md](native_owner/BODY_PRESERVATION.md) and
[native_owner/CLEANUP_PRESERVATION.md](native_owner/CLEANUP_PRESERVATION.md) for
the audits' assumptions and limits.

Native ownership R1 implemented Gemini's NO-01–NO-06 follow-up. Its twelve frozen
source/ELF/manifest fixtures remain regression inputs. The checker derives
resource transitions from decoded instructions, numeric manifest authority is
strictly typed, and caller binding and rejected-image diagnostic execution are
explicit APIs. [EXECUTION_REPORT.md](EXECUTION_REPORT.md) and
[REVIEW_RESPONSE.md](REVIEW_RESPONSE.md) record that historical checkpoint;
earlier reports retain their original scope and observations.

## Reproduce

Recorded environment: Linux x86-64, Python3.12.16, OpenJDK21.0.13.1,
Unicorn2.1.4, Capstone5.0.6, Clang18.1.8 and QEMU9.2.0 built from its pinned upstream commit.
Production emission and checking use the standard library. Java/TLC, Capstone,
Unicorn, QEMU and the reference Clang are test dependencies. On Ubuntu24.04, provision the QEMU host
build prerequisites and an external build directory as follows:

```sh
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libglib2.0-dev zlib1g-dev openjdk-21-jre-headless
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python tools/setup_qemu.py --directory ../veyra-qemu --jobs 2
.venv/bin/python tools/setup_reference_clang.py --prefix ../veyra-reference-clang18
```

The setup tool pins the QEMU tag, commit, tree, subprojects, build recipe and
Python build-tool versions. It records the actual executable hash/version and
validates a completed cache before reuse. Build storage must be outside this
repository. No compiler, QEMU binary or other test dependency is redistributed.
The reference setup independently pins the official LLVM archive, executable
and real Debian ABI-5 terminfo library. It installs them outside the checkout,
checks a closed runtime directory inventory, and disables Clang default config
files. No system libraries or package-manager configuration are changed.
The official TLA+v1.7.4 JAR is hash-pinned and downloaded by the full gate.

For a complete run that leaves historical tracked results untouched:

```sh
.venv/bin/python tools/ci_verify.py --artifacts .ci-artifacts/local-run \
  --qemu ../veyra-qemu/build/qemu-system-aarch64 \
  --qemu-build-record ../veyra-qemu/qemu-build.json \
  --reference-clang ../veyra-reference-clang18/bin/clang-18
```

Choose a new or empty artifact directory for each run. This wrapper copies the
current working tree to a temporary directory, removes historical generated
outputs there, runs every layer, and records the input hashes, actual dependency
versions, logs and artifact checksums. It requires external execution, TLC and
actual QEMU cases, rejects skipped, missing or empty execution evidence, and
checks that tests did not alter inputs, QEMU or the pinned reference toolchain. A supplied build
record must bind the current setup recipe, pinned source and actual executable;
the record is retained as observed provenance, not a signed build attestation.
Optional `--deps` and `--tlc-jar` arguments reuse an installed package target and
the hash-pinned JAR. The twenty-eight-layer runner can also be called directly as
`run_all.py --download-tlc --qemu /path/to/qemu-system-aarch64 --reference-clang /path/to/clang-18`, but it writes
results in place and changes historical result files in a checkout.
`--without-external`, `--without-tlc` and `--without-qemu` explicitly omit the
corresponding evidence and do not reproduce the full gate.

GitHub Actions runs the isolated full gate on pushes to `main`, pull requests
and manual dispatch. The workflow uploads fresh evidence even on failure; it
does not commit regenerated logs. Its wrapper regressions can be run separately:

```sh
python tools/ci_verify_tests.py
```

Individual relevant commands:

```sh
python native_owner/checker_tests.py
python native_owner/body_preservation_tests.py
python native_owner/cleanup_preservation_tests.py
python native_owner/admission_tests.py
python native_owner/emitter_tests.py --log native_owner/results/emitter_unittest.log --json native_owner/results/emitter_unittest.json
python native_owner/run_native.py
python native_owner/decoder_audit.py
python call_module/tests.py
python boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64
python mmu_boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64
python context_boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64
python user_boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64
python irq_boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64
python dispatch_boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64
python spike/fixup_tests.py
python -m cost_baseline.tests
python -m cost_baseline.comparison_tests
python -m cost_baseline.runner --mode baseline --out .ci-artifacts/cost-baseline
python -m cost_baseline.runner --validate --mode baseline --out .ci-artifacts/cost-baseline
python review/run_gemini_cases.py --target-root . --mode fixed --output review/review_rerun.json
```

The cost baseline requires Linux/Python 3.12 and no third-party measurement
package. Its 19 warmups and 133 measured subprocesses retain raw observations,
exact images/manifests, input/runtime provenance and checksums. Fresh process
does not imply cold caches; frequency and load are observed, not controlled.
Use a new output directory for each run. CI runs only the fixed three-case
smoke plus harness integrity tests; an ordinary CI pass is not a full timing
baseline. The full baseline's compiled artifacts are still independently
checked, and earlier native-execution tests remain separate requirements.

Scalar emission now defaults to manifest 2. Use `manifest_version=1` in
`spike.emitter.compile_source` or `--manifest-version 1` on its CLI for exact
historical metadata. The [format contract](spike/FORMAT.md) fixes both schemas.
The paired-cost command and original-checkout validation requirements are in
[COMPARISON_PROTOCOL.md](cost_baseline/COMPARISON_PROTOCOL.md).

Gemini's `adversarial_cases.py` is unchanged. Its original UNEXECUTED header is
retained to preserve authorship; locally executed before/after records are
separate under `review/`. Reproducing the baseline requires the original code
archive; `--target-root` points to that extracted snapshot and does not modify it.

The root `SHA256SUMS` belongs to the R1 archive/import at commit
`7ec64033e16f9b35e8e4503ad0de270beef32232`. It verifies that historical snapshot,
not later `main` revisions. Each isolated run produces a new artifact inventory;
Git records the evolving source. Do not use the historical inventory as a check
against modified source or regenerated reports.

## Implemented boundaries

- The R10 dispatch image binds `ExpectedDispatch` before execution. Its decoded
  dispatch stores, separate task records and two actual IRQ retirements are
  checked against the closed model. The observer derives events from completed
  instructions; the model cannot replace native checking.
- The R9 IRQ image binds `ExpectedIRQ` before execution. Its decoded record
  walker derives the acknowledged IRQ identity and timer-disable-before-EOI
  ordering from actual instructions. The trace observer checks the asynchronous
  edge after the unmask instruction, preserves inherited ESR, observes the
  actual IAR read, and reconstructs both records from completed memory effects.
  Corrupted record probes reject after source disable/deactivation. The exact
  interrupt boundary and disabled-timer readback are pinned emulator premises.
- The R8 dual-context image binds `ExpectedUser` before execution. Its checker
  keeps separate opaque user/kernel field origins and field-version-specific
  guards, and verifies that kernel capture/resume preserves the pending user
  record. Actual traces cover both complete restorations, TLS, frame canaries,
  and EL0 permission faults. Both records have their own one-shot consumption;
  a successful kernel resume does not itself authorize a user return.
- The R7 context image is a 32,768-byte ET_EXEC file with separate task and
  exception stacks. Its checker follows actual decoded save, copy, publication,
  consumption and restore operations, preserving opaque register/field identities
  and immutable per-entry system-state versions. Its normal execution API binds
  an external `ExpectedContext` before starting QEMU. Actual traces check SVC
  vector/stack selection, every register effect, record memory, phase/token
  transitions and exact ERET restoration. Unexpected EL1h exceptions terminate
  without recursively allocating another raw record.
- The R6 MMU image is a 28,672-byte ET_EXEC file with separate code, report,
  arena and page-table segments. Its checker validates every table entry,
  effective permission, physical alias, control-register value and transition
  instruction. It freshly checks the exact 680 imported bytes and their
  relocated relative edges, and establishes the concrete initial typed arena.
  The execution API binds a separate `ExpectedMMU` before launching QEMU.
  Actual register traces establish MMU readbacks, call/return context and fault
  syndromes. Imported memory effects are reconstructed from completed decoded
  instructions and observed registers, then compared with the source oracle;
  this is not a separate hardware memory readback.
- The cold-boot image is an 8,448-byte ET_EXEC file with exact physical loading
  ranges, initialized report data and a complete vector page. The independent
  checker decodes every instruction and binds entry controls, guards, frame,
  call, arithmetic, reports and terminal vectors. The execution API verifies
  the image and an immutable `ExpectedBoot` before starting QEMU. Actual CPU
  traces establish the executed path and register observations; a completion
  message alone cannot pass.
- The callable composition retains the owner text at its original RVA and adds
  a 36-instruction scalar caller. The independent checker revalidates the exact
  final prefix, checks the actual BL and caller recipe, and binds N/K/owner_B/B
  to a caller-owned expectation. The execution oracle observes the actual call
  and return; source comparison includes full retired arena bytes and count.
- The body correspondence audit executes actual setup, bounds, ownership,
  view/Ptr spill/reload, helper and failure instructions up to cleanup entry.
  Its source oracle uses the initial inputs; symbolic provider bytes preserve
  read identity at unaligned offsets. View creation requires an existing owner;
  frozen end/abort markers only weaken authority. Candidate labels cannot
  replace those annotations.
- The cleanup preservation audit independently executes actual decoded loop and
  helper instructions and compares them with a separate cleanup transition. Its
  cutpoint and symbolic-memory premises are explicit. Rejected candidate bytes
  are used to test mutation sensitivity; reference labels supply boundaries,
  never memory or resource effects.

- `native_flow.py` consumes actual decoded operands and branches, tracks value
  provenance and rights, derives helper effects, checks all four cleanup joins,
  and discharges one symbolic cleanup iteration. The fixed recipe profile is
  checked after body resource analysis, so targeted mutations demonstrably fail
  at the semantic stage. The old scripted resource-proof postscript is removed.
- `checker.py` requires exact integer types for every numeric authority field.
  RX file/memory equality is explicit locally; the original shared parser already
  rejected unequal extents and trailing bytes.
- `admission.py` binds the verified exported N/K/B to an independent
  `ExpectedInterface`. Internal image acceptance and caller-interface acceptance
  are separate results.
- `execution.py` verifies before emulation, binds arena dimensions and freezes
  verifier-rederived event locations. `execute_rejected_probe` requires a verified
  reference and a rejected candidate; it is an explicitly marked diagnostic path.
- The source iterator increments visits, caps total UTF-8 bytes/lines and per-line
  length, and distinguishes live counters from declared-zero architecture fields.

## Closed scope

### R10 two-task dispatch

The R10 source has four fixed three-operation bodies and separate user/kernel
stacks for each task. Its second timer interrupt suspends B while A remains
saved; A then finishes before B resumes. Six deliberate stale-token inputs
must reject before the affected authority is consumed.

```bash
python -m dispatch_boot.demo --out .ci-artifacts/dispatch-demo
python -m dispatch_boot.model --output .ci-artifacts/dispatch-model.json
```

The model enumerates the declared single-CPU schedule, including individual
transfer stores. It is not an SMP interleaving result. The full native and
trace checks remain required even when the abstract model accepts.

Its caller-pinned interface is `ExpectedDispatch(seed, nzcv, generation,
stack_extent, probe)`. The 73,728-byte image has six segments, 10,240 code
words and 236 typed branch fixups. All four saved records occupy distinct
512-byte regions. The contexts have separate stacks, but share the same static
address space. This gate does not carry a language-level allocation owner
across suspension.

### Retained R9 IRQ regression

The R9 source retains two fixed three-operation bodies. The kernel's
`timer_irq` operation configures an expired physical timer while IRQs are masked,
restores its flags and scratch register, then unmasks IRQ at the one admitted
boundary. A real GICv2 IRQ enters the resident exception stack. The handler
acknowledges INTID30, retires the source, and preserves both the interrupted
kernel record and the still-pending user record through their separate returns.

```sh
python -m irq_boot.demo --out .ci-artifacts/irq-demo
```

Its external interface is `ExpectedIRQ(seed, nzcv, generation, stack_extent,
probe)`. The image is 53,248 bytes, with six segments, five table pages,
5,120 decoded instructions and 96 typed branch fixups. It uses no source-body
replay, optimizing IR, production assembler or linker. Caches remain disabled;
QEMU instruction traces provide functional evidence, not hardware timing.

### Retained R8 regression

The R8 source has two fixed bodies, each with three operations. A separate
read-only EL0 code page and writable/non-executable EL0 stack run under the
checked static page tables. The user makes SVC with a live 64-byte frame; the
adapter saves its context, then enters an EL1t kernel body on a different stack.
That body takes a second SVC, saves and resumes its own continuation, and
returns through the separately validated user restoration path. A final user
SVC confirms completion without replacing the consumed user record.

Build the example:

```sh
python -m user_boot.demo --out .ci-artifacts/user-demo
```

The external interface is `ExpectedUser(seed, nzcv, generation, stack_extent,
probe)`. The default image is 45,056 bytes with 5,120 decoded instructions across
kernel and user text. Named corrupt-record and duplicate probes terminate while
retaining owned state. Permission probes fault before the requested access
completes. This user fixture tests the privilege boundary; it is not a general
user compiler ABI, syscall API or preemptive scheduler.

The R7 source has three ordered body operations: `frame`, `suspend`, `return`.
It initializes register patterns and six local values, takes SVC with a live
64-byte task frame, saves a 296-byte context within a 512-byte raw reservation,
and copies it into one task-owned record. A separate token and generation must
match before the record is consumed. The adapter deliberately clobbers registers
and inactive task state, then restores from initialized memory. A second SVC
after consumption cannot overwrite or reuse the saved record. Named stale and
bad-return probes terminate while retaining the suspended resources.

Build the example:

```sh
python -m context_boot.demo --out .ci-artifacts/context-demo
```

The example's expected interface is `ExpectedContext(seed, nzcv, generation,
stack_extent, probe)`. Static identity mappings use R6's Normal Non-cacheable,
cache-off policy with the extra task stack and code page. A kernel continuation
record is implemented here. R8 adds coexistence with a separate user trap
record; interrupt delivery, scheduling and address-space retirement remain later work.

The R6 front end admits three body operations in one fixed order: enable the
MMU, call the already compiled R4 module, and report. It emits the bootstrap,
terminal vectors, initialized arena, static tables and ELF directly, retaining
the imported native bytes without replaying either imported source body. The
three-level 4 KiB table layout maps code read-only/executable, report and table
pages read-only/non-executable, and arena/stack pages writable/non-executable.
All mappings are identity mappings with no aliases; every other entry is zero.
MAIR selects Normal Non-cacheable memory, and SCTLR keeps I/D caches off.

Build the MMU example using only the standard library:

```sh
python -m mmu_boot.demo --out .ci-artifacts/mmu-demo
```

The demo builds the independent owner and caller artifacts, then supplies their
native output to the MMU emitter and verifies the final physical image. Use
`mmu_boot/tests.py --qemu /path/to/qemu-system-aarch64` for actual execution.
The caller receives the arena's provider-header base, not its slot-array
address. The checker derives ownership and initialization from the loaded bytes;
the generated bounds guards do not validate arbitrary hostile raw arenas.

The R6 profile admits no warm handoff, cacheable mapping, EL0, resumable IRQ,
SMP, dynamic mapping, DMA or allocator. Static permissions and fault probes in QEMU do
not establish later mapping-retirement protocols or physical cache behavior.

The preceding R5 front end admits three body operations in one fixed order: declare a
bounded scratch extent, perform checked u64 addition, and return. It uses bank0
with F=16+scratch, K=0 and E=F, a fixed register-only entry and stackless terminal
paths. It emits text/ELF bytes directly and resolves 33 typed fixups. Cold reset,
the exact QEMU configuration, reserved physical storage and test-only
semihosting are explicit premises. That separate regression profile still keeps
MMU and caches disabled and excludes the owner family. R6 supplies the checked
Normal-memory environment required by its unaligned accesses.

Build the boot example using only the standard library:

```sh
python -m boot.demo --out .ci-artifacts/boot-demo
```

This writes the verified boot ELF, manifest and admission result. Use
`boot/tests.py --qemu /path/to/qemu-system-aarch64` for the actual cold-boot gate.
The test runner retains the fixed launch command, generated DTB, process output,
raw CPU trace and verified observations for every case.

The owner front end still accepts fourteen operations in one fixed order, with N=1..8,
K=16..256 in multiples of16, an overwrite literal and a public stack ceiling.
Dynamic index/offset tests and the cleanup loop run in actual AArch64 code, but
there is no general source CFG, register allocator or arbitrary heap ownership.
Each owner entry uses bank8, F=112, cleanup credit16 and E=128. Both helpers use16-byte
frames. Every frozen owner fixture has536 text bytes,134 instructions,20 fixed-width
fixups and a4,632-byte internal-ABI ELF. It is not Linux-startable or bootable.

The new caller accepts four source operations and four runtime arguments:
arena/index/offset/delta. It uses bank4 F=48 and E=48+owner_B (176 bytes in the
default example), performs one owner call, propagates owner failures1..3, and
adds delta only on success. Addition overflow returns status4 after retirement.
Its eleven new fixups produce a4,776-byte composed ELF with680 text bytes and170
instructions. The imported owner remains guarded and its two helpers credited;
this gate does not convert it to a new entry kind or admit arbitrary imports.

Build the checked-in composed example with standard-library dependencies:

```sh
python -m call_module.demo --out .ci-artifacts/call-demo
```

Choose a new or empty output directory. This writes the verified internal-ABI
ELF, manifest and verification result. Use `call_module/tests.py` for actual
Unicorn execution; the ELF is not an operating-system executable.

The caller establishes typed arena ownership, initialized buffers, live provider
headers, valid tags, disjoint nonwrapping extents, SP/x28/return state and resident
Normal RAM with no concurrent observer or unexpected fault. The generated guards
check dynamic index/offset bounds; they do not reconstruct ownership from hostile
raw arena bytes. Provider release means logical retirement while memory remains
mapped. The priced `end_view` NOP marks a checked proof weakening, not hardware
permission revocation.

The standalone owner execution API without `expected_interface` binds arena N/K
but leaves B explicitly unpinned; use `ExpectedInterface` when a caller relies
on a particular ceiling. The composed execution API always requires an explicit
`ExpectedInterface(N, K, owner_B, B)`. A changed valid contract is not an unsafe
image under the same contract.
The external machine engine and load parser are independent implementations, while
the concrete lifetime shadow intentionally depends on verifier-authenticated event
locations. Source/resource comparison adds separate finite semantic evidence.

No formal soundness/preservation theorem, complete native OS/resumable-IRQ/DMA implementation,
physical Cortex-A53 cache/timing test or RFC performance gate is claimed. The
retained lifecycle model remains an abstract finite experiment, not a refinement
proof for this native code.

## Contents and review handoff

| Path | Purpose |
| --- | --- |
| `native_owner/CONTRACT.md`, `CHECKER.md`, `ADMISSION.md`, `EMITTER.md` | Contract, derivation and API boundaries |
| `native_owner/checker.py`, `native_flow.py` | Independent final-image and decoded resource analysis |
| `native_owner/body_preservation.py`, `body_preservation_tests.py` | Body/source correspondence, view/Ptr lifetime and cleanup-join evidence |
| `native_owner/cleanup_preservation.py`, `cleanup_preservation_tests.py` | Independent cleanup instruction model, local correspondence obligations and mutations |
| `native_owner/admission.py`, `execution.py`, `oracle.py` | Caller binding, external machine/shadow and independent source evaluator |
| `native_owner/emitter.py`, `examples/` | Streaming direct emitter and unchanged frozen artifacts |
| `native_owner/*_tests.py`, `run_native.py`, `decoder_audit.py`, `results/` | Executable regressions and evidence |
| `adversarial_cases.py`, `review/run_gemini_cases.py` | Exact Gemini contribution and isolated before/after runner |
| `review/original_uninspected/`, `review/revised_checker/` | Complete indexed text parts under18,000UTF-8bytes each |
| `REVIEW_REQUEST_R1.md`, `review/RESULTS.md`, `REVIEW_RESPONSE.md` | Follow-up review request and executed dispositions |
| `spike/`, `ownership/`, `model/` | Earlier scalar/abstract/lifecycle experiments and regressions |
| `IMPLEMENTATION_PLAN.md` | Ordered implementation gates and completion criteria |
| `call_module/CONTRACT.md`, `emitter.py`, `checker.py`, `admission.py` | Closed native import, scalar caller, whole-image checking and interface binding |
| `call_module/execution.py`, `oracle.py`, `tests.py`, `demo.py` | Actual call/return observations, source comparison, mutation corpus and example build |
| `boot/CONTRACT.md`, `emitter.py`, `checker.py`, `admission.py` | Closed cold-boot source, direct ELF emission, independent complete-image checking and interface binding |
| `boot/run_qemu.py`, `oracle.py`, `tests.py`, `demo.py` | Fixed launch, actual CPU-trace checks, independent scalar evaluation and boot/mutation corpus |
| `mmu_boot/CONTRACT.md`, `emitter.py`, `checker.py`, `admission.py` | Static Normal-memory translation, concrete arena/import checking and fixed physical image |
| `mmu_boot/run_qemu.py`, `oracle.py`, `tests.py`, `demo.py` | Actual MMU/permission observations, trace-driven arena reconstruction, source comparison and mutations |
| `context_boot/CONTRACT.md`, `emitter.py`, `checker.py`, `admission.py` | One-shot kernel continuation, exact-image validation and decoded opaque record flow |
| `context_boot/run_qemu.py`, `oracle.py`, `tests.py`, `demo.py` | Actual SVC/ERET observations, record reconstruction, independent source outcomes and mutations |
| `user_boot/CONTRACT.md`, `emitter.py`, `checker.py`, `admission.py` | EL0 mappings, separate user/kernel records, strict return authority and decoded dual-record flow |
| `user_boot/run_qemu.py`, `oracle.py`, `tests.py`, `demo.py` | Actual EL0/syscall/continuation returns, permission faults, source outcomes and adversarial mutations |
| `irq_boot/CONTRACT.md`, `emitter.py`, `checker.py`, `admission.py` | Closed physical timer IRQ profile, exact GIC setup and decoded retirement/record validation |
| `irq_boot/run_qemu.py`, `oracle.py`, `tests.py` | Actual IRQ, device ordering and dual-context observations with mutation controls |
| `dispatch_boot/CONTRACT.md`, `emitter.py`, `checker.py`, `admission.py` | Two-task closed dispatch, four records, exact image and store-level authority |
| `dispatch_boot/run_qemu.py`, `oracle.py`, `tests.py` | Two IRQ cycles, independent source outcomes, actual task restores and negative controls |
| `dispatch_boot/model.py`, `DISPATCH_MODEL.md` | Finite store-granular protocol and explicit native refinement boundary |
| `reports/R10_EXECUTION_REPORT.md` | Executed two-task dispatch milestone |
| `reports/R9_EXECUTION_REPORT.md` | Executed controlled physical timer milestone |
| `tools/setup_qemu.py` | Pinned QEMU source build, validated cache and build provenance |
| `reports/R8_EXECUTION_REPORT.md` | Executed EL0/dual-context and user-permission milestone |
| `reports/R7_EXECUTION_REPORT.md` | Executed single-CPU kernel context milestone |
| `reports/R6_EXECUTION_REPORT.md` | Executed static-MMU and freestanding ownership milestone |
| `reports/R5_EXECUTION_REPORT.md` | Executed single-CPU cold-boot milestone |
| `reports/R4_EXECUTION_REPORT.md` | Executed caller/callee composition milestone |
| `reports/R3_EXECUTION_REPORT.md` | Executed body/view/Ptr correspondence and cleanup-join milestone |
| `reports/R2_EXECUTION_REPORT.md` | Executed cleanup-preservation and CI milestone |
| `tools/ci_verify.py`, `.github/workflows/verify.yml` | Isolated full-suite execution and fresh CI artifacts |
| `EXECUTION_REPORT.md`, `SHA256SUMS` | Historical R1 execution report and archive inventory |

Use the bounded text parts individually for Gemini's limited environment. The
original packet contains the previously missing decoder/execution/oracle/source/
manifest/image boundaries. The revised packet excludes emitter/results/ledgers so
contract/checker inspection can precede reading our outcomes. This remains an
informed follow-up; no new independent Gemini review has been performed here.
