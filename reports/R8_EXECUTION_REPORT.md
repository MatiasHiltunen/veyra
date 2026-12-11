# R8 — checked EL0 and dual user/kernel contexts

**11 December 2026.** R8 adds an actual user/kernel round trip with two
separately owned saved contexts. An EL0 syscall retains its user trap frame
while the EL1t kernel body suspends and resumes through a second synchronous
SVC. Kernel completion then validates and consumes the user record before
returning to EL0. A separate completion SVC confirms the return without
replacing either saved record.

The full isolated local integration run passed **all eighteen layers**, with
Unicorn, Capstone, TLC and actual QEMU execution enabled. No layer was skipped.
All **71 current Python input hashes** match the executed snapshot, and all
**1,989 generated evidence files** passed their SHA256 inventory check. The four
boot layers completed **160 actual QEMU cases**: R5 30, R6 42, R7 39, and R8 49.
Each boot layer must supply its own positive execution evidence.

The shared specification is [user_boot/CONTRACT.md](../user_boot/CONTRACT.md).
This is a closed, synchronous, single-CPU experiment under pinned QEMU9.2.0.
It does not implement IRQ preemption, scheduling, migration, dynamic root
retirement, arbitrary owner suspension or a general user ABI.

## Implemented transition

The executed path is:

1. Cold EL1h bootstrap installs the fixed tables and initializes all user-visible
   general registers and thread-ID state before the first EL0 instruction.
2. The EL0 fixture establishes a live 64-byte frame and makes SVC0x88.
3. The lower-EL AArch64 vector at `VBAR+0x400` selects the resident EL1h
   exception stack. The adapter saves all x0–x30 before scratch use or MRS,
   then saves SP_EL0, PC, PSTATE, syndrome and both thread-ID registers.
4. After validating the empty user record and its generation/token, the adapter
   copies the initialized context and publishes UserPending. It separately
   authorizes one fresh kernel entry and releases the raw exception reservation.
5. The kernel runs in masked EL1t on a different stack with an adapter-installed
   x28 floor. It establishes its own live 64-byte frame and makes SVC0x77.
6. The current-EL SP0 vector at `VBAR+0x000` saves the kernel context into its
   separate record. UserTrapFrame remains pending and unchanged. The adapter
   deliberately clobbers state, validates the kernel record, consumes its token,
   and restores the kernel continuation through ERET.
7. Kernel completion masks exceptions, selects SPSel1, validates the pending
   user record and completed kernel record, consumes the user token, and restores
   the original user state through ERET.
8. User code reads back TLS and frame values, unwinds its frame, and makes the
   distinct completion SVC0x89. The terminal success path checks both consumed
   records and the completion origin without copying over either record.

Every first resumed instruction is checked against its corresponding pre-SVC
registers, selected SP, PC and PSTATE. User and kernel TLS values deliberately
vary, as do their general-register patterns and NZCV values. A mistaken restore
from the other record therefore has both identity and concrete-value controls.

### User state is data, not kernel authority

The user fixture sets x28 to a seeded arbitrary u64 value. That value is saved
and restored, but the kernel floor is installed from the pinned kernel-stack
contract. The execution matrix includes user x28 equal to zero, U64_MAX and the
kernel floor itself. Those values do not change the kernel's authority source.

User return validates the entire admitted EL0t SPSR, including DAIF=0, as well
as the exact user PC and stack. Kernel resume separately validates masked EL1t
state and its trusted x28. `MRS/MSR SP_EL0` occurs only in EL1h. After restoring
user x28, the final suffix contains no ordinary kernel prologue or stack-bound
check. TPIDR_EL0 and TPIDRRO_EL0 are initialized before launch and restored from
the proper record; TPIDR_EL1 is not treated as task state.

The user fixture's fixed frame is checked as a closed image. It is not evidence
that arbitrary user code follows VEYRA's ordinary x28 stack ABI.

## Image and permission boundary

The direct emitter produces a **45,056-byte ELF**, with five PT_LOAD segments:
16 KiB kernel text, 4 KiB reports, 4 KiB record data, 12 KiB translation tables,
and 4 KiB user text. All executable bytes are decoded: **5,120 A64 instructions**,
including padding and vector slots. The default image has 91 typed branch
fixups; permission probes add their declared fault-path branches.

The static identity map retains Normal Non-cacheable memory and disabled
instruction/data caches. Kernel code, records, tables, reports and stacks are
inaccessible at EL0. User code is read-only and executable at EL0, with PXN set.
The user stack is writable at EL0 and non-executable at both levels. The checker
validates every descriptor, physical identity, effective permission and unused
zero entry. There is no ambient writable direct map or additional alias.

| Storage | Address/extent | Authority |
| --- | --- | --- |
| UserTrapFrame | `0x40205000`, 512 bytes | Kernel-owned, EL0 inaccessible |
| KernelContFrame | `0x40205200`, 512 bytes | Kernel-owned, EL0 inaccessible |
| Resident exception stack | `0x40300000..0x40304000` | EL1h only; effective floor `0x40300200` |
| Kernel task stack | `0x40304000..0x40308000` | EL1t; floor `0x40304200` |
| User stack | `0x40308000..0x40309000` | EL0 writable, non-executable |
| User text | `0x40209000..0x4020a000` | EL0 read-only/executable, EL1 execute-never |

Each exception uses a private 512-byte raw reservation, of which 296 bytes hold
initialized saved state. Record metadata includes a generation, phase, resume
count, token generation, and a separate fresh-kernel-entry field. The initial
user capture, kernel capture, kernel return and user return have distinct
preconditions. Copy completion precedes publication; token consumption precedes
phase/count updates and the final restore suffix. Terminal failures retain
owned records and live task storage; resetting the terminal exception SP does
not imply cancellation or reclamation.

Arm exception, memory-permission and Cortex-A53 references, together with the
pinned QEMU implementation, are linked in the contract. The three permission
faults were also observed in actual QEMU execution; their expected syndromes
are not accepted merely because a manifest names them.

## Independent checking and execution evidence

The checker and test/runner implementations were developed against the shared
contract without reading the new emitter. The checker imports only earlier
independent decoder definitions. The source oracle imports neither emitter,
checker, decoder nor execution observer. A separate read-only review examined
the contract and then the root-owned emitter/oracle. These are implementation
separations and reviews, not independent formal proofs.

The native gate has two relevant components:

- A complete exact-image check validates ELF extents, static bytes, every
  decoded operand, page table, entry, branch target and typed manifest field.
- A separate record walker executes the **actual decoded adapter instructions**
  over distinct opaque user/kernel field origins. Loads carry field-version
  provenance. A successful equality check authorizes only the particular
  field/version it actually tested. Stores establish initialized raw state,
  copies, publication, consumption and restoration in their real order.

For example, substituting a load of `count` for the required `phase` load is
rejected even when both concrete values happen to be zero. The same-value
comparison does not establish an Empty-phase guard. Kernel-record writes into
UserTrapFrame, missing token consumption, wrong SP restoration and swapped
register fields also fail this derivation independently of the exact recipe
matcher. This directly preserves the earlier NO-01 requirement that resource
checking be coupled to instructions rather than a parallel scripted proof.

The QEMU observer checks consecutive actual register records and completed
native memory effects. It derives EL0 access permissions from the admitted
page descriptors and checks synchronous exceptions before treating a denied
load/store/fetch as completed. Verified labels select observations; they do not
manufacture record writes, lifetime transitions or loaded values.

The final record bytes are reconstructed from those completed operations and
compared with the independent source outcome. They are **not a separate hardware
memory readback**. The loader, architecture model, decoder/checker, trace observer
and named semihosting primitives remain part of the evidence's assumptions.

## Completed tests

| Evidence | Result |
| --- | ---: |
| Focused test methods | 17 passed |
| Accepted static source configurations | 240 |
| Rejected binary/container/record mutations | 530 |
| Rejected exact-type authority regressions | 915 |
| Instructions checked against Capstone5.0.6 | 5,120 |
| Actual R8 QEMU boots | 49 |
| Normal round trips | 21 |
| Other declared outcomes | 2 runs for each of 14 probes |
| Record-flow corruption controls without template matching | 10 rejected |
| Corrupted/truncated trace controls | 12 rejected |
| Completed native memory events | 16,203 |
| Denied permission events | 6 |
| Actual SVC entries | 111 |
| Actual ERETs, including launches | 148 |
| Fresh kernel entries | 43 |
| Kernel continuation resumes | 33 |
| User resumes | 23 |

The 240 configurations cover every NZCV value against all 15 named profiles,
with varied seeds, generation boundaries and stack extents. The authority-type
regressions comprise 821 float substitutions, 3 bool substitutions and 91
signed-integer substitutions. Every accepted execution matched all declared
source-oracle outcome and record fields.

| Probe family | Observed behavior |
| --- | --- |
| `none` | Kernel and user each resume once; both records consumed |
| `kernel_stale`, kernel bad SP/PC/PSTATE/floor | Rejection before kernel resume; user and kernel records retained pending |
| `kernel_duplicate` | One kernel resume, then rejection before the consumed kernel record can be overwritten; user remains pending |
| `user_stale`, user bad SP/PC/PSTATE | Kernel resumes; user restore rejects and retains UserPending |
| `user_duplicate` | Both resume, then a second syscall rejects before replacing the consumed user record |
| `user_kernel_read` | Lower-EL data permission fault before reading kernel record data |
| `user_text_write` | Lower-EL data permission fault before writing read-only user text |
| `user_stack_exec` | Lower-EL instruction permission fault before executing from user stack |

### Correction found during integration

The first image's branch-fixup list followed source emission order: user-section
fixups appeared before later-emitted kernel adapter fixups. All 91 decoded
branch sites were present, but the canonical metadata-order check rejected the
artifact. Finalization now sorts the fixup metadata by final instruction
address, and the contract explicitly declares that metadata work. No emitted
instruction needed to change. Source operations are still emitted on encounter;
no source body is replayed.

All 15 first machine smoke variants subsequently passed. No emitted machine-path
failure or observer defect was found in the focused runs. This records the
observed outcome rather than claiming that testing exhausts all possible bugs.

## Reproduction and retained evidence

Build and independently admit the example using only the standard library:

```sh
python -m user_boot.demo --out .ci-artifacts/user-demo
```

Run the focused gate with the pinned test dependencies and QEMU executable:

```sh
PYTHONPATH=/path/to/veyra-test-deps \
python user_boot/tests.py --qemu /path/to/qemu-system-aarch64
```

Run the complete isolated gate:

```sh
python tools/ci_verify.py \
  --artifacts .ci-artifacts/r8-reproduction \
  --deps /path/to/veyra-test-deps \
  --tlc-jar /path/to/tla2tools.jar \
  --qemu /path/to/qemu-system-aarch64 \
  --qemu-build-record /path/to/qemu-build.json
```

Use a new/empty output directory. `tools/setup_qemu.py` provisions and records
the pinned source build; the existing README gives the setup command. The new
runner reuses the established QEMU machine/DTB/version/timeout contract,
including `virt-9.2`, Cortex-A53, one CPU, no EL2/stage2, single-thread TCG,
one instruction per translation block, and EL1-only semihosting. QEMU instruction
tracing here is functional evidence, not a physical timing/cache measurement.

The completed local run used Python3.12.16, OpenJDK21.0.13.1, Unicorn2.1.4,
Capstone5.0.6 and the hash-pinned TLC2.19/TLA+1.7.4 JAR. QEMU source commit is
`ae35f033b874c627d81d51070187fbf55f0bf1a7`; the local executable SHA256 is
`f73221cb18fa8cfa9be76f5c404b8b30482fbfd4b76266eeb8de4f0fbeffeab9`.
The retained build record binds its source, build recipe and actual executable.

Fresh local evidence is in `.ci-artifacts/r8-full/`, including:

- `verification.json`, `inputs.json`, `provenance.json` and `SHA256SUMS`;
- `user_boot/results/summary.json`, the focused test log and all49 QEMU
  admissions, images/manifests, actual traces and result records;
- the corresponding R5, R6 and R7 boot evidence and all other mandatory layers;
- source hashes and runtime/build provenance.

The source snapshot remained unchanged during execution. After execution,
all71 current Python inputs were compared with that snapshot. Documentation
and this report were completed afterward; no executable source was changed.
The published commit receives the same mandatory gate through GitHub Actions,
which retains fresh verification and QEMU-build artifacts for14 days. The report
and reproduction code stay in Git; generated evidence is not relabeled as an
older milestone's result.

The CI wrapper now excludes stale `user_boot/results` before copying inputs,
collects only fresh results, and requires positive R8 execution evidence
separately from R5/R6/R7. Its fourteen isolation/provenance regression tests
passed, including a missing-evidence control for each of the four boot layers.

## Remaining boundary and next step

R8 closes the **restricted synchronous dual-record boundary**. It does not
establish a general preservation/soundness theorem, syscall semantics for
arbitrary user programs, arbitrary owner/container suspension, asynchronous
IRQ handling, a preemptive scheduler, migration, SMP retirement, DMA confinement
or physical Cortex-A53 behavior. Static mappings and the exact cold launch are
premises. No performance threshold has been measured or promoted by this work.

The next implementation step is one explicitly configured timer/interrupt
controller path on one CPU. It must preserve both record lifetimes, account for
exception-stack reserve, and validate actual IRQ origins/returns before a
second task or migration is introduced. Two-task scheduling then needs unique
run-token ownership and an explicit pending-user-record policy. Native SMP and
root retirement follow those smaller gates; the finite lifecycle model remains
an aid to refinement, not a substitute for actual instruction-level evidence.
