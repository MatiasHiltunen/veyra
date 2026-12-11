# R9 — one controlled physical timer IRQ

This is the shared specification for separately implemented direct emission,
native checking, source evaluation and QEMU observation. It extends the R8
[dual-context contract](../user_boot/CONTRACT.md) with one real GICv2 physical
timer interrupt while a user syscall remains pending. It is not a scheduler,
arbitrary preemption, nested-interrupt, SMP, physical-hardware or latency claim.

## Interface and scope

The source has the same 17-statement shape and five exact header fields as R8:

```text
veyra-irq-boot 1
platform a53-qemu-9.2-irq
seed 0x123456789abcdef0
nzcv 10
generation 7
stack_extent 15872
probe none
fn user
frame
syscall
return
end
fn kernel
frame
timer_irq
return
end
```

All R8 scalar bounds, source-byte/line budgets, two body entries and six source
operations apply. The eleven probes are `none`, `kernel_stale`, `kernel_bad_sp`,
`kernel_bad_pc`, `kernel_bad_pstate`, `kernel_bad_floor`, `kernel_bad_irq`,
`user_stale`, `user_bad_sp`, `user_bad_pc`, `user_bad_pstate`. R8's synchronous
duplicate-entry and user permission probes remain tested by R8; they are not
silently reclassified as IRQ tests.

`ExpectedIRQ(seed,nzcv,generation,stack_extent,probe)` is the caller-pinned frozen
interface, revalidated on admission. APIs are `compile_source`, `verify_image`,
`verify_for_interface`, `oracle.parse_source/evaluate`, and
`execute(..., expected_interface=..., qemu=..., output_dir=..., timeout=10)`.
No emitter import in the checker, evaluator or execution observer is allowed.

## Container, mappings and controls

R8 addresses, stacks, code/record sizes, controls and five existing segments are
unchanged. Add a sixth read-only PT_LOAD at file offset45056, address0x4020a000,
size8192; both filesz and memsz are8192, align4096, paddr equals vaddr. The ELF is
exactly53248 bytes, phnum6, and unused header bytes400..4095 are zero. The first
extra page is `DEVICE_L2=0x4020a000`, the second `DEVICE_L3=0x4020b000`.

Add L1[0]=DEVICE_L2|3. In DEVICE_L2 only entry64 is DEVICE_L3|3. In DEVICE_L3
only entries0 and16 are nonzero: respectively GICD=0x08000000 and
GICC=0x08010000, each with flags0x0060000000000707. These are identity-mapped
4KiB Device-nGnRnE, privileged RW, PXN/UXN, AF1, SH3, AttrIndx1 pages. MAIR
remains0x44: byte0 is Normal Non-cacheable, byte1 is Device-nGnRnE0x00. The
existing normal-memory L3 additionally maps indices10 and11 read-only/XN to the
two extra table pages, flags0x0060000000000783. Every other descriptor is zero
unless already prescribed by R8. No block, alias, EL0 device access or ambient
direct map is admitted.

Manifest format=`veyra-irq-boot-1`, platform as source. R8 metadata schemas apply
with layout additions DEVICE_L2, DEVICE_L3, GICD, GICC, elf_size53248; record adds
`irq_id=272` alongside `esr=272`. `esr` names the user synchronous record field;
`irq_id` names the kernel IRQ field at the same offset in its separate record.
There is no assertion that IRQ entry updates ESR_EL1. All authority integers
are exact integers, Boolean fields exact Booleans. Optional stats/operations
remain untrusted diagnostics. Every branch has one sorted typed fixup.

## Fixed recipes and instruction coordinates

All R8 anchors remain except `kernel_svc` is replaced by `kernel_unmask` at959.
New fixed text word anchors: user_launch_setup56, irq_setup144, kernel_timer936.
The entry through control readbacks at50..54 is unchanged. At mmu_live55 emit
B irq_setup. At user_launch_setup56 emit the R8 user-launch recipe, so
launch_user is107. Append NOP padding to irq_setup144 before emitting the GIC
setup below. End setup with B user_launch_setup, then pad to el0_entry256.

GIC setup (no calls, IRQ masked, ordinary register clobber allowed):

1. MSR CNTP_CTL_EL0,xzr; DSB SY; GICD->x9 using2 MOVZ/MOVK instructions;
   GICC->x11 using2 instructions; small0->x10.
2. STR W10,[X9,#0]; STR W10,[X11,#0] (disable distributor/CPU interface).
3. 0xffff0000->x10 using2 instructions; STR W10,[X9,#0x180];
   STR W10,[X9,#0x280] (disable/clear PPIs); STR WZR,[X9,#0x80]
   (IGROUPR0=0: group0, no security-extension aliases in this profile).
4. 0x80808080->x10 using2 instructions; STR W10,[X9,#0x41c];
   STR WZR,[X9,#0xc04] (priority0x80 for PPI30, level-sensitive PPIs).
5. small0xff->x10; STR W10,[X11,#4]; STR WZR,[X11,#8]
   (PMR/BPR). 0x40000000->x10 using2 instructions; STR W10,[X9,#0x100].
6. small1->x10; STR W10,[X11,#0]; STR W10,[X9,#0]; DSB SY; ISB;
   B user_launch_setup. CTLR1 means group0 enabled, FIQ disabled, EOImode0.

All GIC accesses are aligned32-bit instructions. PPI30 is the nonsecure EL1
physical timer connection in this pinned QEMU virt board. SGIs/SPIs and other
devices remain reset and unconfigured. Timer setup is performed only later in
masked kernel EL1t, so initial user execution cannot receive this interrupt.

User body, capture, KernelEnter, frame construction, canaries and patterns are
R8's non-permission/non-duplicate recipes. At kernel_timer936:

```text
MSR CNTP_CVAL_EL0,XZR
MOVZ X9,#1
MSR CNTP_CTL_EL0,X9
ISB
MRS X9,CNTP_CTL_EL0
CMP X9,#5
B.NE unexpected
wide kernel_NZCV -> X9; MSR NZCV,X9
wide P(kernel_seed,9) -> X9
NOP padding through word958
kernel_unmask959: MSR DAIFClr,#2
kernel_resume_first960: NOP
```

`wide` is exactly4 MOVZ/MOVK instructions. The CMP deliberately changes flags;
the subsequent NZCV restoration is mandatory. CVAL0 plus ENABLE1 makes the
counter condition true with IMASK0; readback5 checks ENABLE+ISTATUS. The timer
is pending while PSTATE.I=1. The sole admitted IRQ is delivered after word959
and before word960. Its ELR is word960, its SPSR is
`((nzcv XOR15)<<28)|0x344`: EL1t, I clear, D/A/F set. No SVC0x77 exists.
Kernel body words961..968 and kernel_done1024 retain R8 behavior.

The kernel IRQ vector is slot1 (VBAR+0x80), targeting kernel_capture1120.
Slot8 still targets el0_entry256 for synchronous EL0 exceptions. All other
slots, including slot0 (EL1t synchronous) and slot9 (EL0 IRQ), are terminal.

At kernel_capture1120 allocate512 raw exception bytes and save x0..x30 before
any GIC/system scratch use, as R8. Save SP_EL0/ELR/SPSR to248/256/264 via X9.
Then GICC->X9 (2 instructions); `irq_ack`: LDR W9,[X9,#12];
STR X9,[SP,#272]. Save TPIDR_EL0/TPIDRRO_EL0 to280/288 using X9.
Mark kernel_raw_saved. Thus raw offset272 contains the acknowledged INTID,
zero-extended by the actual W load, never stale ESR.

Before record publication, perform exactly:

```text
small_eq(SP,272,30)                    # R8 3-instruction guard
irq_disable: MSR CNTP_CTL_EL0,XZR
ISB
MRS X9,CNTP_CTL_EL0
CMP X9,#0
B.NE report_reject
DSB SY
GICC -> X9                            # 2 instructions
LDR X10,[SP,#272]
irq_eoi: STR W10,[X9,#16]
DSB SY
ISB
```

`small_eq` is LDR X1; CMP X1,#value; B.NE report_reject. The disable readback
must be0 and complete before EOIR. The level source is deasserted before
deactivation, preventing immediate reentry into a consumed continuation.
Exact disabled readback0 is a **pinned QEMU behavior**: Arm defines ISTATUS as
UNKNOWN while ENABLE=0. This test profile does not promote that readback to a
physical Cortex-A53 requirement.

Continue the R8 kernel capture/restore recipe: user Pending/generation/token
checks, kernel Empty/generation/token/count/entered checks, then `eq(SP,272,30)`
in place of its ESR0x56000077 guard; copy296 initialized bytes, publish,
clobber, probe, validate and consume before restoring. Kernel validation uses
the new SPSR0x344 and INTID30. `kernel_bad_irq` overwrites owned offset272 with31;
`kernel_bad_pstate` overwrites SPSR with the valid kernel SPSR OR0x80 (wrong I).
The remaining kernel and user probe values are R8's. User restore and final
completion preserve R8's user ESR0x56000088/89 handling. All dynamic labels
(including irq_ack, irq_disable, irq_eoi) are derived from actual decoded
instructions; no metadata label manufactures a save or consumption event.

Reports at the R8 anchors contain `VEYRA-R9 RETURN/REJECT/FAULT/UNEXPECTED\n`;
exit codes remain0/1/2/3. No admitted R9 source probe expects FAULT. Remaining
RO bytes, initial record bytes and instruction padding are exactly as R8.

## Independent checking and observation

The checker independently decodes all5120 code words, all six segments and all
five table pages, and walks actual record-transfer instructions with distinct
opaque user/kernel origins. The IRQ identity is derived from its checked GIC
read, with disable/barrier/EOI ordering tracked from instructions. Inherited ESR
may remain0x56000088 after IRQ entry; it supplies no IRQ fact. The user record
must be unchanged throughout kernel capture/resume. Flow-only mutations must
be tested without relying on the exact recipe matcher to reject them.

The QEMU launch remains the R5–R8 pinned QEMU9.2.0 virt-9.2, cortex-a53,
secure=off, virtualization=off, gic-version=2, one CPU, single-thread TCG,
one-insn-per-tb, no icount option. This is a fixed emulator reset/loader profile.
The observer models 32-bit device accesses separately from RAM, and observes
one IAR30, one timer disable and one matching EOIR30. It derives ordinary
post-instruction state before applying the asynchronous IRQ edge, checks the
actual vector and next PC, and preserves ESR across IRQ. No fabricated SVC
edge, manually inserted trace IRQ or trace-label lifetime event is accepted.

Normal outcome: one real IRQ entry, one kernel resume, one user resume, both
records Consumed/count1/token0, one kernel entry, timer disabled, PPI inactive.
All negative record probes reject1; kernel probes reject before kernel resume,
user probes after kernel resume and before user resume. In all eleven probes
the real timer IRQ has already been acknowledged and deactivated. The oracle
retains all R8 result keys, adding irq_entries=1, irq_acknowledgements=1,
irq_deactivations=1, irq_id=30, timer_control=0. Records remain512-byte hex.

An accepted source includes a narrow platform assumption: this configured
expired PPI is taken at the unmask boundary. QEMU trace checks test it on every
execution; no arbitrary interrupt-latency guarantee is inferred. Mutated source
mask, MMIO width/address, descriptor role, acknowledgement, timer disable,
record-copy/consume/restore, and trace edges must fail at the appropriate gate.
Full-image checking and an independently pinned interface precede execution.

## Primary architecture and implementation references

The Arm Exception Model and memory-attribute references in R8 remain applicable.
Pinned QEMU source is commit ae35f033b874c627d81d51070187fbf55f0bf1a7:
[virt board](https://github.com/qemu/qemu/blob/ae35f033b874c627d81d51070187fbf55f0bf1a7/hw/arm/virt.c),
[Arm exception and timer implementation](https://github.com/qemu/qemu/blob/ae35f033b874c627d81d51070187fbf55f0bf1a7/target/arm/helper.c),
[GIC implementation](https://github.com/qemu/qemu/blob/ae35f033b874c627d81d51070187fbf55f0bf1a7/hw/intc/arm_gic.c).
Register references: [CNTP_CTL_EL0](https://support.arm.com/documentation/ddi0595/2020-12/AArch64-Registers/CNTP-CTL-EL0--Counter-timer-Physical-Timer-Control-register?lang=en),
[GIC CPU interface](https://arm-software.github.io/CMSIS_5/Core_A/html/structGICInterface__Type.html),
and [GIC distributor](https://arm-software.github.io/CMSIS_5/Core_A/html/structGICDistributor__Type.html).
