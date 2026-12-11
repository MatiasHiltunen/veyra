# R9 — checked physical timer IRQ with dual contexts

**11 December 2026.** R9 adds one actual physical timer IRQ to the pinned
single-CPU QEMU experiment. An EL0 syscall keeps its user trap record pending
while its EL1t kernel body receives the interrupt. The handler saves the kernel
context, acknowledges the interrupt, disables its source, completes it, and
validates and consumes the kernel continuation before returning. Kernel
completion then restores the separately owned user context.

The final isolated local run passed **all nineteen repository layers**, with
Unicorn, Capstone, TLC and actual QEMU enabled. No layer was skipped. All
**79 current Python input hashes** match the executed snapshot, and all
**2,484 generated evidence files** passed their SHA256 inventory check. The
five boot layers completed **201 actual QEMU cases**: R5 30, R6 42, R7 39,
R8 49 and R9 41. Each layer must provide its own positive execution evidence.

The shared specification is [irq_boot/CONTRACT.md](../irq_boot/CONTRACT.md).
This is a fixed interrupt boundary, with one CPU and one interrupted kernel
continuation. It does not implement a scheduler, arbitrary preemption, nested
IRQs, migration, SMP, dynamic mappings or physical hardware timing.

## Implemented transition

The user and kernel code, stacks and two saved records retain R8's separation.
R9 adds a controller setup and a physical-timer operation:

1. Cold EL1h entry establishes the checked static mappings. A fixed masked
   adapter initializes GICv2, with PPI30 in group0, level-sensitive, priority0x80,
   and EOImode0. The timer remains disabled during initial user execution.
2. The user establishes its64-byte frame and makes SVC0x88. The adapter saves
   UserTrapFrame, publishes UserPending, and enters the kernel on its separate
   stack with the trusted x28 floor.
3. The kernel establishes its own64-byte frame and patterned registers/TLS.
   While IRQs are masked, it writes CNTP_CVAL_EL0=0, enables the timer, checks
   the pending status, restores flags and X9, and unmasks IRQ at word959.
4. The actual interrupt enters the current-EL SP0 IRQ vector at `VBAR+0x80`.
   ELR names word960, and SPSR preserves the declared flags with I clear.
   The resident EL1h adapter saves all interrupted GPRs before any scratch use.
5. The adapter reads the actual32-bit GICC_IAR value, checks INTID30, disables
   the timer, synchronizes and checks the disabled readback, then writes the
   matching32-bit EOIR value. Completion barriers precede record publication.
6. Kernel capture copies the initialized raw state into KernelContFrame while
   preserving the pending user record. Deliberate handler clobbering and named
   bad-record probes exercise the subsequent validation. A valid return consumes
   the kernel token before restoring every GPR, SP, PC, PSTATE and TLS value.
7. Kernel completion validates and consumes the separate user record and returns
   to EL0. The distinct completion SVC0x89 confirms the user return without
   overwriting either consumed record.

The first resumed kernel instruction is compared with the state immediately
after the unmask instruction, including the cleared I bit. Treating the IRQ as
a synchronous SVC+4 transition would be wrong; the observer derives the ordinary
instruction result before checking the asynchronous vector transition.

### IRQ identity is separate from the user syndrome

IRQ entry does not create a fresh ESR syndrome. In this execution ESR remains
inherited from SVC0x88, but supplies no IRQ fact. The user record's offset272
retains its synchronous syndrome; the separate kernel record's offset272 holds
the actual IAR identity. The decoder proves the W-register load and its
zero-extension, and the record walker tracks that identity through the raw save,
copy, validation and matching EOIR operation.

User x28 remains untrusted saved data. Only the entry adapter establishes the
kernel floor. The execution matrix includes user x28 equal to zero, U64_MAX and
the kernel floor itself. Those data values do not change the authority source.

### Two deliberately narrow platform premises

The expired timer is delivered immediately after word959 in the pinned QEMU
reset/launch configuration. Every actual execution checks that boundary. This
does not establish an interrupt-latency guarantee for arbitrary code or hardware.

The contract also checks disabled CNTP_CTL_EL0 readback0. That exact value is a
property of the selected QEMU implementation: Arm defines ISTATUS as UNKNOWN
when ENABLE is zero. It is not imposed as a universal Cortex-A53 requirement.
Official Arm register/exception references and the pinned QEMU implementation
are linked in the shared contract.

## Image, memory and compilation boundary

The direct emitter writes a **53,248-byte ET_EXEC image** with six PT_LOAD
segments. Kernel and user code still contain **5,120 decoded A64 instructions**,
including padding and vector slots. The image has **96 typed branch fixups**.
Every executable byte, initialized data extent and descriptor is checked.

| Storage or transition | Address or extent | Checked role |
| --- | --- | --- |
| GIC distributor | `0x08000000`, one4KiB page | Privileged RW Device-nGnRnE, PXN/UXN |
| GIC CPU interface | `0x08010000`, one4KiB page | Privileged RW Device-nGnRnE, PXN/UXN |
| Added device-table pages | `0x4020a000..0x4020c000` | Read-only/XN, no writable alias |
| UserTrapFrame | `0x40205000`,512 bytes | UserPending survives kernel IRQ handling |
| KernelContFrame | `0x40205200`,512 bytes | One initialized, validated, consumed continuation |
| Resident exception stack | `0x40300000..0x40304000` | EL1h, one512-byte raw reservation |
| Kernel stack | `0x40304000..0x40308000` | EL1t, trusted floor `0x40304200` |
| User stack | `0x40308000..0x40309000` | EL0 writable, non-executable |
| IRQ unmask | `0x40200efc` | Word959, DAIFClr#2 |
| Saved IRQ return PC | `0x40200f00` | Word960, first resumed NOP |

The first three translation pages retain the normal-memory map; two additional
pages map the GIC registers. The checker validates all five pages and every
unused zero descriptor. There are23 mapped4KiB pages altogether. Device pages
are inaccessible to EL0 and never executable. All GIC accesses are aligned
32-bit operations, separate from ordinary RAM accesses. No block mapping,
additional alias or ambient writable direct map is admitted.

The source retains two fixed bodies with three operations each. Header choices
are known before body emission. A single forward scan commits each operation's
instructions; finalization appends fixed platform adapters and patches only
declared branch fields. It does not replay source bodies, introduce an
optimizing IR, or invoke a production assembler/linker. Sorting fixup metadata
by final address remains disclosed finalizer work. Full-image checking remains
mandatory; this milestone adds no certificate-reuse shortcut.

## Independent implementation and proof coupling

The new checker and execution observer were implemented separately against the
shared contract, using earlier independent decoder/observer infrastructure.
Their authors did not read the new emitter during implementation. A separate
read-only architecture review checked the source contract, pinned QEMU code,
emitted disassembly and observer. These are engineering separations, not
independent formal proofs.

The checker combines exact-image validation with a decoded record-flow walk.
The latter follows actual loads, stores, operands and branches over distinct
opaque user/kernel origins. Equality guards retain field/version provenance;
equal numeric values in different fields cannot substitute for the required
phase or generation check. The IRQ path additionally tracks the IAR claim,
timer-control version, disabled readback guard, completion barriers, and matching
EOI. Missing source-disable or EOI instructions cannot pass merely because a
parallel Python proof script says they occurred.

The execution observer walks the actual table descriptors, models32-bit device
effects separately, checks each consecutive register transition, and reconstructs
record bytes from completed decoded memory operations. A predicted IAR value
must match the actual next trace register state. Verified labels select
observation points; they do not manufacture a save, IRQ, loaded value or token
consumption. Fresh image admission and a caller-pinned `ExpectedIRQ` precede
output creation and QEMU execution.

Reconstructed memory is **not a separate hardware memory readback**. The loader,
ISA/emulator behavior, independent decoder/checker, trace observer and named
semihosting primitives remain assumptions of this evidence.

## Completed tests

| Evidence | Final isolated result |
| --- | ---: |
| Focused test methods | 19 passed |
| Accepted static source configurations | 176 |
| Rejected binary/container/record mutations | 663 |
| Exact-type authority rejections | 971 |
| Code words independently disassembled with Capstone5.0.6 | 5,120 |
| Actual R9 QEMU executions | 41 |
| Normal round trips | 21 |
| Negative record profiles | 2 executions for each of10 profiles |
| Flow-only corruption controls without template matching | 26 rejected |
| Forged/truncated trace controls | 24 rejected |
| Actual IRQ entries / acknowledgments / deactivations | 41 each |
| Kernel continuation resumes | 29 |
| User resumes | 21 |
| Actual SVC entries | 62 |
| Actual ERETs, including launches | 132 |
| Completed native memory events, including GIC accesses | 15,581 |

The176 configurations cover all16 NZCV values against all11 profiles, with
varied register seeds, generation limits and stack extents. The971 exact-type
regressions comprise872 float substitutions,3 Boolean substitutions and96
signed-flag integer substitutions. All41 executions match every declared
source-oracle result and both complete512-byte record strings.

The flow-only controls comprise10 dual-record mutations and16 IRQ-specific
mutations. They reject stale ESR used as IRQ identity, wrong IAR address/width,
missing timer disable or disabled-readback guard, premature or duplicate EOI,
missing barriers, incorrect SP restoration and an early negative exit leaving
the IRQ active. The exact-image gate independently rejects all these mutants.

Trace controls corrupt user/kernel registers, stack/mode, the actual IRQ vector,
the IAR result and zero-extension, disabled-timer readback, EOI source, saved
ELR/SPSR, and required trace records. Twenty-four controls fail observation
against the frozen verified reference. They do not use mutated metadata to
create a new source of authority.

| Profile family | Observed outcome |
| --- | --- |
| `none` | Timer retired; kernel and user each resume once; both records consumed |
| Kernel stale / bad SP / bad PC / bad PSTATE / bad floor / bad IRQ ID | Timer retired; reject before kernel resume; user and kernel records remain pending |
| User stale / bad SP / bad PC / bad PSTATE | Timer retired; kernel resumes; user restoration rejects and preserves UserPending |

### Issues caught during development

An independent architecture scratch experiment showed that comparing the timer
status with5 overwrites NZCV. The frozen production recipe therefore explicitly
restores the declared kernel flags before restoring X9 and unmasking IRQ. The
first produced R9 image passed actual execution; the correction was made before
that image was emitted.

The decoded-flow audit also strengthened negative-path closure. A named probe
being expected to reject is insufficient: it must still complete the admitted
timer-disable/EOI sequence before its record-validation rejection. An actual
early-branch mutation now rejects in record analysis as well as exact matching.

A preliminary static-only run detected test-source changes made while it was
running and failed its input-hash guard. It is not used as completed evidence.
The subsequent frozen focused run and the final isolated full run passed. The
final full run includes the additional saved-ELR/SPSR trace controls.

## Reproduction and retained evidence

Build and independently admit the example with only the Python standard library:

```sh
python -m irq_boot.demo --out .ci-artifacts/irq-demo
```

Run the focused gate with the pinned test dependencies and QEMU executable:

```sh
PYTHONPATH=/path/to/veyra-test-deps \
python irq_boot/tests.py --qemu /path/to/qemu-system-aarch64
```

Run the complete isolated gate:

```sh
python tools/ci_verify.py \
  --artifacts .ci-artifacts/r9-reproduction \
  --deps /path/to/veyra-test-deps \
  --tlc-jar /path/to/tla2tools.jar \
  --qemu /path/to/qemu-system-aarch64 \
  --qemu-build-record /path/to/qemu-build.json
```

Use a new/empty output directory. `tools/setup_qemu.py` provisions the pinned
source build. R9 reuses the established QEMU machine/DTB/version/timeout recipe:
virt-9.2, Cortex-A53, one CPU, no EL2/stage2, GICv2, single-thread TCG, one
instruction per translation block, and EL1-only semihosting. No icount option or
new test dependency was added. Instruction tracing is functional evidence,
not a physical cache or latency measurement.

The final local run used Python3.12.16, OpenJDK21.0.13.1, Unicorn2.1.4,
Capstone5.0.6 and the hash-pinned TLC2.19/TLA+1.7.4 JAR. QEMU source commit is
`ae35f033b874c627d81d51070187fbf55f0bf1a7`; the local executable SHA256 is
`f73221cb18fa8cfa9be76f5c404b8b30482fbfd4b76266eeb8de4f0fbeffeab9`.
The retained build record binds its source, setup recipe and actual executable.

Fresh local evidence is in `.ci-artifacts/r9-full/`: verification, source and
dependency inventories; all41 R9 admissions/images/manifests/traces/results;
the focused report; all preceding layers and model outputs; and the2,484-file
SHA256 inventory. The source snapshot remained unchanged during execution.
All79 current Python inputs were compared with it afterward. Documentation and
this report were finalized afterward; executable source was not changed.

The CI wrapper excludes stale `irq_boot/results` before copying inputs and
requires positive R9 execution evidence separately from all four earlier boot
layers. Its14 isolation/provenance regression tests passed, including a separate
missing-evidence control for every boot layer. The published commit receives
the same mandatory gate through GitHub Actions, with fresh verification and
QEMU-build artifacts retained for14 days. The source, contract, report and
reproduction commands remain in Git.

## Remaining boundary and next step

R9 establishes a **restricted actual IRQ save/return path**. It does not prove
general source preservation, arbitrary interruptibility, owner/container
suspension, scheduler fairness, concurrent token transfer, migration, SMP
retirement, DMA confinement or physical Cortex-A53 behavior. No compiler or
runtime performance threshold has been measured or promoted by this work.

The next step is a closed two-task handoff on one CPU: separate stacks and
user/kernel records for each task, unique runnable/selected/suspended dispatch
authority, and a bounded model connected to actual emitted dispatch and restore
instructions. It must preserve R9's source-disable/EOI ordering and both record
lifetimes. Dynamic root retirement and multicore rendezvous follow those
smaller gates; the existing lifecycle model does not replace native refinement.
