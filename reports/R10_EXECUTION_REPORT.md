# R10 execution report — two controlled tasks on one CPU

**Executed:** 11 December 2026. **Parent:**
`b7e270959c2b5202e927909a6ce8e1ec9ec9edc9` (R9).

R10 implements the next planned native gate: A and B have separate user and
kernel contexts, and a real timer interrupt suspends each kernel context before
either resumes. Dispatch follows A fresh, B fresh, A resume, B resume. All
four saved records are simultaneously pending after B's suspension. Each
record is then consumed exactly once, and both tasks finish.

This is a closed single-CPU experiment. The tasks share one static address
space; separate context storage is not mutual EL0 process isolation. No
language-level allocation owner is carried across these suspensions. The
experiment does not establish a general scheduler, arbitrary preemption,
SMP, migration, dynamic root retirement, physical cache behavior or hardware
latency. Full-image checking remains mandatory.

## What changed

The new [dispatch contract](../dispatch_boot/CONTRACT.md) fixes the source,
load layout, register/record recipes, dispatch metadata and seven outcomes.
Its production pieces are:

| File | Responsibility |
| --- | --- |
| [emitter.py](../dispatch_boot/emitter.py) | One forward source scan, immediate A64 emission and typed branch finalization |
| [checker.py](../dispatch_boot/checker.py) | Independent decoding, complete image/table checking and decoded dispatch/record flow |
| [admission.py](../dispatch_boot/admission.py) | Bind the newly checked image to an independently pinned `ExpectedDispatch` |
| [oracle.py](../dispatch_boot/oracle.py) | Predict the closed source program's records and outcomes without native-code imports |
| [run_qemu.py](../dispatch_boot/run_qemu.py) | Check actual instruction-boundary CPU states and reconstruct completed effects |
| [model.py](../dispatch_boot/model.py) | Finite store-granular dispatch protocol and retained record lifecycles |
| [tests.py](../dispatch_boot/tests.py) | Native, flow-only, manifest, model, execution and trace controls |

The full runner now requires **20 layers**. CI evidence isolation includes the
new output directory and rejects a successful top-level summary lacking the
layer's own fresh, positive QEMU execution set. Earlier gates remain separate
and mandatory; historical R1 inventories and reports are unchanged.

## Concrete image and compilation boundary

The example [two_tasks.vdispatch](../dispatch_boot/examples/two_tasks.vdispatch)
has 27 statements, four body entries and 12 operations. The source iterator
visits each line once; each body operation immediately emits its instructions.
The finalizer emits fixed platform adapters from already declared headers and
resolves only typed branch fields. It does not replay a body or use a retained
optimizing representation, production assembler, linker or subprocess.

| Property | Executed value |
| --- | ---: |
| ELF64 ET_EXEC size | 73,728 bytes |
| PT_LOAD segments | 6 |
| Kernel text | 32,768 bytes |
| User text | 8,192 bytes, one page per task |
| Decoded instruction words, including padding/vectors | 10,240 |
| Typed branch fixups | 236 |
| Verifier-derived labels | 114 |
| Exact mapped pages | 33 |
| Saved task records | Four separate 512-byte records |
| Per-task kernel stack | 16 KiB, including the reserved floor |
| Per-task user stack | 4 KiB |
| Resident exception stack | 16 KiB |

The byte checker validates exact segment extents and permissions, header
padding, read-only data, initialized record/dispatch words, all prescribed
page-table entries and all instruction words. It independently derives labels
and branch targets, then compares them to strictly typed manifest authority.
Optional emitter statistics remain diagnostic, not trusted evidence.

The caller interface is
`ExpectedDispatch(seed, nzcv, generation, stack_extent, probe)`. Generation
is bounded to 1..65533; B starts at generation+1, and its valid suspended
dispatch epoch can reach 65535. Actual execution requires a fresh image check
and a matching expected interface before an output directory or QEMU process
is created.

## Dispatch authority is checked through intermediate stores

Each task's dispatch slot contains phase, epoch, token and dispatch count.
Stable phases are Ready, Running, Suspended and Done. Global metadata records
current task, active transfer and the closed schedule step.

Publishing a nonzero transfer word moves authority into one masked resident
adapter. The old physical token/current bits are then inert. The checker
requires the prescribed individual stores before the final transfer=0 commit;
it rejects missing stores, mismatched tasks/epochs, overlapping transfers,
unmasked transitions and control transfers during a live transfer. No
multi-store atomicity is assumed.

The four selections consume fresh/suspended task authority. Each suspension
publishes a new dispatch epoch only after the actual IRQ source has been
acknowledged, disabled and deactivated with its completion barriers. Finishing
a task requires both of its saved records to have been consumed. The first
finished task does not release or overwrite the second task's pending records.

The record-flow checker carries opaque field identities keyed by task and
record kind. Actual decoded loads, stores, operands and branch conditions
establish copies and versioned equality facts. Consuming a kernel or user
record requires the corresponding generation, token, phase, SP, PC, mode and
other required fields. Actual ERET validation checks all 31 GPR identities,
stack, flags and thread-ID state against the same saved task.

The flow walker starts at explicitly recipe-established body boundaries.
It is an adapter/record audit, not a second interpreter for every source body.
The full-image recipe checks the timer-arm and unmask body instructions; QEMU
checks their actual effects. Two initial test assertions incorrectly expected
those body mutations to fail in the adapter-only walker. They were moved to
the full-image gate, without weakening image acceptance. The 101 reported
flow-only mutations exercise code actually traversed by that walker.

## Independent protocol model and refinement limit

The [model note](../dispatch_boot/DISPATCH_MODEL.md) specifies its own state
representation and event boundary. The successful schedule has **86 reachable
states and 85 transitions**, including every intermediate dispatch store.
Every reached state has a path to the admitted terminal result, with no
representation-invariant violation or nonterminal dead end.

The mandatory suite runs all seven profiles at generations 1, 7 and 65533:
**21 bounded runs**. Nine model-level mutations reject, covering wrong current
task, wrong-task publication, missing EOI, repeated consumption, premature
completion, wrong epoch, unmasked transfer, missing store and nested transfer.
Three further controls remove native-store events from a valid event stream.

This successor relation is intentionally deterministic after the profile is
pinned. Its state count is not evidence about alternate scheduling or SMP
interleavings. Stack and record payload identities in the model still require
native refinement: successful replay of a hand-authored event list cannot
establish instruction correctness.

Both native checking and actual execution produce model events from their
own checked effects. Dispatch stores carry actual addresses and values;
record events follow validated publication/consumption; IRQ events derive
from IAR, timer control and completion instructions; context entry/return
facts follow checked native boundaries. `kernel_enter` was aligned to the
validated fresh-kernel ERET in both implementations. The observer binds its
mask evidence to the actual traced PSTATE, not merely to the EL1h mode name.

## Focused acceptance evidence

| Check | Result |
| --- | ---: |
| Test methods | 13 passed |
| Static source configurations | 112 accepted |
| Image/container/record/metadata mutations | 258 rejected |
| Included adapter-flow mutations, bypassing recipe matching | 101 rejected |
| Exact authority-type regressions | 2,312 rejected |
| Capstone-decoded instruction words | 10,240 |
| Actual QEMU executions | 33 passed |
| Normal executions | 21 |
| Stale-token executions | 12, two for each of six probes |
| Forged or truncated trace controls | 31 rejected |
| Model profiles / model mutation controls | 21 passed / 9 rejected |

The type regressions comprise 2,071 floats in integer authority fields,
five Boolean substitutions and 236 integers substituted for Boolean fixup
flags. The independent Capstone check decodes every word and checks the
32-bit device access width. It is not described as an independent proof of
all A64 semantics.

The QEMU cases cover all 16 NZCV inputs and boundary seed, generation and
stack extents. The six diagnostic profiles are `a_stale_run`, `b_stale_run`,
`a_kernel_stale`, `b_kernel_stale`, `a_user_stale` and `b_user_stale`. Each
reaches both IRQ retirements, then rejects before the affected authority is
consumed. Remaining records and resources stay retained; rejection does not
claim successful cleanup or reuse.

Across the 33 cases, completed traces contain:

- 66 actual IRQ entries, 66 IAR acknowledgments and 66 EOIR deactivations.
- 66 fresh kernel entries, 52 kernel resumes and 48 user resumes.
- 122 committed dispatch selections, 114 SVCs and 232 ERETs.

The observer checks both complete saved origins, frame canaries, stack/floor
selection, TLS, flags, record state and dispatch state against the independent
source evaluator. It checks timer rearm only after the previous disable,
readback, EOI, DSB and ISB. It preserves ESR across IRQ entry and uses the
actual IAR result for interrupt identity.

Memory evidence is reconstructed from completed decoded instructions and
actual CPU registers. It is not an independent hardware memory readback.
Trace negative controls corrupt task entry/resume registers, IRQ vector/SP/
PSTATE, IAR/EOI values, dispatch commits and rearm/completion observations,
and remove or truncate records. All reject.

## Full repository gate and reproducibility

The fresh isolated run at `.ci-artifacts/r10-full-02` passed **all 20 mandatory
layers**, with runner_exit=0, full_gate=true, source_unchanged=true, no changed
inputs and no errors. All **88 current Python files** match their executed
input hashes. Every one of the **2,883 generated evidence files** matches the
complete SHA256 inventory; no missing or extra file is hidden by the list.
The 14 CI evidence-isolation tests also pass.

The six boot layers completed **234 actual QEMU cases**: R5=30, R6=42, R7=39,
R8=49, R9=41 and R10=33. All earlier native execution, decoder, ownership,
correspondence and lifecycle/TLC layers passed as well. The final R10 run
retains 29,957 completed memory events, 759 device events and 2,537 dispatch
model events; these are overlapping evidence views, not additive case counts.

The first isolated run passed all 20 test processes but exhausted local disk
space during final evidence copying. Its verification status remained failed;
it was not relabeled as a successful release. Disposable development traces
and earlier evidence were compressed, with every archived file hash checked.
The frozen implementation was then rerun into a new evidence directory. The
results above and the final full-gate inventory refer to that fresh rerun.

The local full gate used the pinned dependencies already provisioned for R9:
Python 3.12.16, OpenJDK 21.0.13.1, Unicorn 2.1.4, Capstone 5.0.6 and QEMU 9.2.0.
QEMU source commit is `ae35f033b874c627d81d51070187fbf55f0bf1a7`.
The local executed binary SHA256 is
`f73221cb18fa8cfa9be76f5c404b8b30482fbfd4b76266eeb8de4f0fbeffeab9`.
The pinned TLC JAR remains
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.
The full run retains runtime/build provenance and hashes every collected file.

Reproduce the example and full gate:

```sh
python -m dispatch_boot.demo --out .ci-artifacts/dispatch-demo
python dispatch_boot/tests.py --qemu /path/to/pinned/qemu-system-aarch64
python -m dispatch_boot.model --output .ci-artifacts/dispatch-model.json
python tools/ci_verify_tests.py
python tools/ci_verify.py \
  --artifacts .ci-artifacts/r10-full \
  --qemu /path/to/pinned/qemu-system-aarch64 \
  --qemu-build-record /path/to/pinned/qemu-build.json
```

Install the pinned test dependencies and supply the hash-pinned TLC JAR as
shown in the repository README. Evidence directories must be new or empty.
GitHub Actions repeats the full gate on the published commit and retains
fresh verification and QEMU-build artifacts for 14 days. The report records
local execution; the commit's Actions run provides the repository-run result.

## Independence, assumptions and next gate

Separate agents wrote the checker/admission layer, execution observer/tests,
and model from the shared contract and earlier independent components. The
checker and observer authors did not inspect the new emitter implementation.
Integration used its public compile API and decoded output. The model was
written and executed before its author performed a later read-only review of
the emitter and source oracle. The parent integrated and reviewed the work.
No external Gemini review or formal soundness proof is claimed.

The model does not import the emitter/checker. The source oracle does not
import native code. The checker reuses the previously independent R9 decoder;
the observer uses that decoder with separately implemented instruction-effect
checking and actual QEMU traces. Shared decoding and the pinned platform remain
explicit dependencies.

Architecture and pinned-board assumptions remain those documented in the
[R9 contract](../irq_boot/CONTRACT.md) and its primary Arm/QEMU references.
The timer is expired while masked, and the admitted IRQ arrives at the fixed
unmask boundary. Exact disabled timer-control readback is a QEMU 9.2 behavior,
not a physical Cortex-A53 requirement. All normal memory remains Non-cacheable
and caches remain disabled. The fixed observer set contains one CPU.

The next planned gate is a reproducible cost baseline for the implemented
closed slices: freeze corpus/commands first, then measure emission, complete
validation, metadata size, native size and peak memory as paired results.
Those measurements cannot establish the full RFC's C09 workload hypothesis or
physical runtime thresholds. Live owner-bearing suspension, broader scheduling,
SMP, root retirement, DMA and reusable certificates remain separate gates.
