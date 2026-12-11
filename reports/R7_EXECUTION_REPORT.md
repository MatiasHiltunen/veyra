# R7 — checked single-CPU kernel continuation

**11 December 2026.** R7 adds a concrete one-shot kernel-context boundary:
an EL1t task with a live stack frame takes SVC, the EL1h adapter saves and owns
its context, and a checked ERET restores it exactly once. Actual QEMU9.2.0
execution verifies all general registers, banked SP, PSTATE, thread-ID state,
local frame values and continuation consumption. Stale, duplicate and corrupted
return-state probes terminate before an unauthorized restore.

The complete isolated integration run passed **all seventeen layers**, with
Unicorn, Capstone, TLC and actual QEMU execution enabled, with no skipped layer.
Copied inputs stayed unchanged; all **63 current Python input hashes** match
the tested snapshot, and all **1,398 fresh artifact files** passed inventory
verification. The three boot layers completed111 QEMU cases in total:
R5's30, R6's42 and R7's39, each with its own required evidence.

The exact shared specification is
[context_boot/CONTRACT.md](../context_boot/CONTRACT.md). This is a masked,
single-CPU kernel-only experiment. It does not implement EL0, a user trap frame,
IRQ preemption, scheduling, migration or dynamic root retirement.

## Task and machine contract

The [source example](../context_boot/examples/roundtrip.vctx) is:

```text
veyra-context-boot 1
platform a53-qemu-9.2-context
seed 0x123456789abcdef0
nzcv 10
generation 7
stack_extent 15872
probe none
fn task
frame
suspend
return
end
```

The source declares a u64 seed, all four NZCV bits, a nonzero bounded generation,
task stack extent and one named probe before its three body operations. Seeded
patterns distinguish the general registers. x28 remains the task floor and
x29 names the live frame. Six local u64 values occupy 48 bytes below saved
FP/LR, for a 64-byte frame. The task also sets both TPIDR_EL0 and TPIDRRO_EL0.
Every task instruction executes in masked AArch64 EL1t.

The cold bootstrap retains R6's Normal Non-cacheable, cache-off translation
policy. A second code page and a separate task stack extend the fixed identity
map. The independent checker validates every descriptor, physical identity,
effective permission and unused zero entry. The 32,768-byte ELF has four
segments: 8 KiB code, 4 KiB reports, 4 KiB task-record data and 12 KiB tables.
Code is read-only/executable; reports and tables are read-only/non-executable;
records and both stacks are writable/non-executable. No other mapping exists.

The exception stack is 0x40300000..0x40304000 with floor0x40300200. The task
stack is 0x40304000..0x40308000 with floor0x40304200. Admitted task extent is
64..15,872 bytes, aligned16. Fresh task entry uses ERET to select SP_EL0 and
the fixed task entry PC. Ordinary task-frame checks precede stores.

SVC#0x77 at0x402006fc enters the current-EL SP0 synchronous vector at
VBAR=0x40201000, selects SP_EL1 and records ELR=0x40200700 and
ESR=0x56000077. The return SPSR must describe masked AArch64 EL1t, with the
declared NZCV. Direct SP_EL0 accesses occur only while in EL1h. Arm's
exception/register documentation and the pinned QEMU implementation are linked
in the contract; the new encodings were independently checked with Capstone.

## Concrete continuation lifecycle

The adapter reserves 512 bytes on the exception stack and saves **all x0–x30
before any scratch-register clobber or MRS**. It then saves SP_EL0, ELR, SPSR,
ESR and both thread-ID registers. Those fields occupy296 initialized bytes;
padding is not read or copied.

One task-owned 512-byte record resides at0x40203000. Its metadata includes
generation, phase, resume_count and a separate token_generation. Loader state
is Empty(g), count0, token(g). The adapter checks these actual fields before
overwriting task-owned context. It copies the initialized raw fields and only
then publishes Saved(g).

The raw copy remains private adapter storage. It does not provide a second
resume right. The task's live frame remains reserved throughout the transition.
The adapter deliberately zeroes scratch/general registers, changes x28 to the
exception floor, and clobbers inactive SP_EL0, ELR, SPSR and thread-ID state.
This makes restoration depend on the initialized owned record.

Before restore, actual native guards validate:

- Saved phase, matching record/token generation and count0.
- The exact admitted task SP and resume PC.
- EL1t mode, all permitted PSTATE bits and declared NZCV.
- The saved task floor and expected SVC syndrome.

Successful consumption stores token0, phaseConsumed and count1 before the
final restore sequence. That sequence performs no calls or recoverable failure;
it loads initialized fields, restores banked/system state, restores every GPR,
releases the raw512 bytes without using a restored scratch register, and ERETs.

The publication/consumption sequence is serialized by the one-CPU masked
contract. It is not an SMP atomicity theorem. Records are not rearmed and
generations do not wrap in this gate.

| Source probe | Actual expected outcome | Retained record |
| --- | --- | --- |
| `none` | One resume, task return, process exit0 | Consumed, count1, token0 |
| `stale` | Reject before restoration | Saved, count0, mismatched token |
| `bad_sp` | Reject invalid saved task SP | Saved, count0 |
| `bad_pc` | Reject a different aligned code PC | Saved, count0 |
| `bad_pstate` | Reject EL1h in place of EL1t | Saved, count0 |
| `bad_floor` | Reject a changed saved x28 floor | Saved, count0 |
| `duplicate` | Resume once; second SVC rejects before overwriting task record | Consumed, count1, token0 |

Rejected probes release the current raw exception reservation and terminate
with the task frame/record retained. They do not cancel the task or reclaim its
resources. Unexpected EL1h exceptions use a stackless terminal vector, so they
cannot recursively allocate the same raw record.

## Direct emission and independent decoded checking

The [emitter](../context_boot/emitter.py) uses the established bounded forward
physical-line scanner. `frame`, `suspend` and `return` emit their instructions
as encountered. Profile adapters are emitted directly; finalization patches
41 declared branch fields. It retains bytes, declarations, labels and fixups,
without a replayable body, optimizing IR, production assembler or linker.
The complete text contains2,048 words, including validated padding and vectors.

The [checker](../context_boot/checker.py) was implemented without reading or
importing the new emitter. It validates the exact container, tables, initialized
record, decoded task/adapter/control recipes, branches, reports and all sixteen
vector slots. Its separate record-flow walk executes **actual decoded operands**:
stores establish raw fields, loads and stores establish copies, and actual
phase/token/count writes establish publication and consumption.

Incoming GPRs retain opaque field identities, even if two concrete test values
happen to coincide. Saved system-register identities have immutable per-entry
versions, so the duplicate entry's ELR cannot rebind the first saved ELR. The
walk checks complete initialization before publication, matching authority before
consumption, and restoration of every register/system field before ERET.
Labels identify checked boundaries; they do not themselves create memory or
resource transitions.

Six permanent regressions decode mutated instruction words and run this
record derivation with boundaries frozen from a verified reference, bypassing
only the fixed recipe for that internal audit. Wrong save/copy/consume/restore
operations fail the derivation itself. Normal admission still requires both
the exact recipe and the decoded record analysis. This is a direct regression
against the disconnected proof-script defect raised in Gemini's earlier review.

[Admission](../context_boot/admission.py) binds the rederived five-field
interface to an immutable caller-owned `ExpectedContext`, with exact numeric
types and revalidation of forged instances. Complete image checking and external
binding precede outputs or execution subprocesses. Diagnostics cannot supply
authority. This remains a closed native recipe and serialized record calculus,
not a general concurrent continuation or compiler-preservation theorem.

## Actual execution evidence

The [runner](../context_boot/run_qemu.py) uses the pinned R5/R6 QEMU launch,
generated-DTB validation, bounds, version checking and test-only semihost calls.
Every case retains its exact image/manifest, admission, executable identity,
command, process output/status and raw CPU trace.

The observer steps each decoded instruction against consecutive architectural
register records. It models the banked stack selection and checks actual SVC
entry and ERET effects. It verifies all31 GPRs, SP, PSTATE and mode at the first
resumed instruction against the interrupted context, then checks thread-ID
readbacks, six live local values, frame restoration and terminal arguments.
The default case contains497 CPU records and182 native memory events, with
one SVC and one continuation resume.

Initialized record memory starts from the admitted loaded image. Only completed
decoded stores update the shadow; every load must match initialized bytes and
its next observed destination register. Raw saves, copies, phase transitions,
token consumption and final record content are checked from those events.
The source oracle independently evaluates task values and the one-shot protocol
without importing emission, decoding, checking or execution code.

This memory evidence is **trace-derived reconstruction**, not a separate guest
memory dump or physical-hardware readback. The oracle, decoder, observer and
QEMU remain trusted implementations for the finite experiment. SPSR/ELR values
left in the emulator after ERET are never reused as architectural authority.

## Focused results

The tests were written from the shared contract without reading the new
emitter or checker source. The final focused run passed with no skips:

| Check | Result |
| --- | ---: |
| Test methods | 17 passed |
| Static flag/probe configurations | 112 accepted |
| Image/record/control/table mutations | 348 rejected |
| Included decoded-flow-only mutations | 6 rejected independently of recipe |
| Float substitutions for integer authority | 391 rejected |
| Boolean substitutions for integer authority | 2 rejected |
| Integer substitutions for Boolean signedness | 41 rejected |
| Independent Capstone decoding | 2,048 words |
| Actual QEMU boots | 39 passed |
| Normal task returns | 21 |
| Instances of each of six rejection probes | 3 |
| Observed SVC entries | 42 |
| Observed continuation-resume ERETs | 24 |
| Total ERETs including initial launches | 63 |
| Completed native memory events | 6,435 |
| Forged/truncated execution-trace controls | 7 rejected |

The execution matrix covers all16 NZCV combinations, high/zero/u64 seed
patterns, exact/minimum and large task-stack extents, generation boundaries,
and each rejection outcome. Duplicate cases account for the three additional
SVC entries and resumptions beyond normal returns. The test corpus includes
control/table/ELF mutations, wrong save/copy offsets, incomplete publication,
incorrect consumption, return fields, stack restoration, nested-vector targets
and actual observer corruption. Counts from overlapping audits are not summed
into independent assurance claims.

No emitted-program or machine-contract failure was found by the actual smoke
or focused matrix. Contract review did identify and resolve an ambiguous
inherited bootstrap branch target: cold guard failures go to stackless
`unexpected`, not the rejection path that assumes a raw512 allocation.
Checker review also made saved system-field versions immutable across the
duplicate entry. Both corrections precede the final focused/full gates.

## Integration and reproduction

The full repository runner now requires seventeen layers. R5 cold scalar boot,
R6 translated ownership boot and R7 context boot each need their own positive
execution count, matching case list and passed case evidence. One layer's
success cannot replace another's execution. The CI isolation regressions also
remove stale context results and reject missing context execution.

All14 CI-wrapper regression tests passed. The full integration also retained
the earlier1,316 composed-native and86,208 body-correspondence cases and the
3,296-state fixed lifecycle model. The local runtime was Linux x86-64,
Python3.12.16, OpenJDK21.0.13.1, Unicorn2.1.4 and Capstone5.0.6, with the
hash-pinned TLA+v1.7.4 JAR. Executable files were frozen before the isolated
run; this report was completed afterward from its retained results.

Build the example using standard-library dependencies:

```sh
python -m context_boot.demo --out .ci-artifacts/context-demo
```

Run the new layer or all layers with the established pinned dependencies:

```sh
python context_boot/tests.py --qemu ../veyra-qemu/build/qemu-system-aarch64
python tools/ci_verify_tests.py
python tools/ci_verify.py --artifacts .ci-artifacts/r7-reproduction \
  --qemu ../veyra-qemu/build/qemu-system-aarch64 \
  --qemu-build-record ../veyra-qemu/qemu-build.json
```

The [README](../README.md) provides dependency setup. Choose fresh output
directories. `--without-qemu` explicitly omits execution and cannot reproduce
the full gate. The setup/build recipe is unchanged from R6; the local executable
was QEMU9.2.0 from pinned commit `ae35f033b874c627d81d51070187fbf55f0bf1a7`,
SHA-256 `f73221cb18fa8cfa9be76f5c404b8b30482fbfd4b76266eeb8de4f0fbeffeab9`.
Its source/build/cache validation and retained build record remain required.
That hash identifies this local executable, not a cross-host reproducible build.

Fresh integration evidence is under `.ci-artifacts/r7-full/`: verification and
provenance JSON, source inventory, artifact checksums, all layer logs, and every
boot layer's trace/output files. GitHub Actions executes the same full gate on
the published commit and uploads fresh verification and QEMU build diagnostics.
Historical imported R1 reports and the root SHA256SUMS retain their original scope.

## Next boundary

R7's task carries a fixed scalar frame; it does not yet prove arbitrary suspended
heap-owner lifetimes or a general scheduler. Cold reset, one CPU, masks, fixed
resident mappings, no other writers, the exact instruction catalogue and
test-only semihosting are explicit premises. No physical cache/coherency,
timing, SMP, DMA, general soundness or RFC performance result is claimed.

The next step introduces EL0 entry/return and a distinct user trap record,
while retaining a separately owned kernel continuation. User x28 must be treated
as untrusted, user SP_EL0 must survive kernel execution, and return validation
must prevent privilege escalation. The two records must demonstrably coexist
across a suspended syscall before preemption or migration is introduced. The
existing abstract lifecycle model can guide this work; it does not establish
an instruction-level refinement by itself.
