# R5 — one-CPU cold pre-MMU scalar boot

This is a closed executable experiment, not the complete A53-OS0 profile.
It adds a real freestanding entry, one guarded scalar routine, resident terminal
vectors and observable QEMU completion. The existing owner family is excluded:
its unaligned eight-byte reads need a separately established Normal-memory
environment. No MMU/cache enablement, EL0, resumable IRQ, SMP, DMA, allocator,
dynamic loader, external assembler or source-body replay is admitted here.

## Pinned execution and loading contract

QEMU v9.2.0, upstream commit `ae35f033b874c627d81d51070187fbf55f0bf1a7`:

```text
qemu-system-aarch64
  -machine virt-9.2,secure=off,virtualization=off,gic-version=2,dtb-randomness=off
  -cpu cortex-a53 -smp 1 -m 128M
  -accel tcg,thread=single,one-insn-per-tb=on
  -nodefaults -display none -monitor none -serial none -nic none -no-reboot
  -semihosting-config enable=on,target=native,userspace=off
  -device loader,file=IMAGE,cpu-num=0
  -d cpu -D TRACE
```

The diagnostic single-instruction translation blocks supply register traces;
their execution costs are not performance evidence. The test runner records
the real command, executable hash/version, image/manifest hashes, process exit,
output and trace observations. It verifies the complete image and an independent
ExpectedBoot before starting QEMU. No unchecked candidate or arbitrary extra
command arguments are exposed by the normal API.

The generic loader resets CPU0 and sets PC from the ELF entry. With EL2/EL3
disabled, cold reset selects EL1h with DAIF masked. A53 reset SCTLR_EL1 is
`0x00c50838` (M/C/I/EE clear). No x0=DTB convention or incoming SP/GPR value is
used as authority. The bootstrap checks CurrentEL and exact SCTLR before normal
entry, installs SPSel=1 and VBAR, explicitly disables FP/SIMD, then establishes
SP, x28 and FP in registers. Translation and caches remain disabled throughout.

All ordinary data accesses are aligned stack pairs. With stage 1 disabled the
data-memory rules are Device-nGnRnE; this profile does not admit unaligned data,
ordinary atomics or cacheable data assumptions. Semihosting is a named test-only
QEMU primitive: only SYS_WRITE0 (4) and A64 SYS_EXIT (0x18), using exact initialized
static blocks, are admitted. No guest filesystem operation is admitted.

| Extent | Exact meaning |
| --- | --- |
| `0x40000000..0x48000000` | 128 MiB RAM |
| `0x40000000..0x40200000` | Reserved for DTB/firmware input; never written or reclaimed by this image |
| `0x40200000..0x40201000` | One file-backed text/vector page; entry at its start |
| `0x40200800..0x40201000` | 16 vector slots, 128 bytes each, VBAR aligned to 2 KiB |
| `0x40201000..0x40201100` | 256 initialized report/exit bytes |
| `0x40300000..0x40304000` | Reserved 16 KiB stack storage |
| `0x40300200` | Effective floor, preserving 512 bytes below it |

Initial SP is `floor + stack_extent`, with stack_extent in 0..15872, a multiple
of 16. The unused stack starts uninitialized; only saved FP/LR are loaded.
The runner checks a generated DTB header/total size against the low-RAM reserve.
ELF R/RX flags classify verifier/loader ranges; M=0 does not enforce hardware
page permissions, W^X or service isolation. Typed reserved storage and absence
of other CPUs/devices writing it are platform premises.

ELF is exactly 8448 bytes: ELF64 little-endian System V, ET_EXEC/AArch64/v1,
entry=0x40200000, phoff=64, ehsize=64, phentsize=56, phnum=2, no sections or other
headers. Two PT_LOAD records: RX `(offset=4096, va=pa=0x40200000, filesz=memsz=4096)`
and R `(offset=8192, va=pa=0x40201000, filesz=memsz=256)`, align=4096. Bytes176..4095
are zero. No executable zero-fill tail, aliases, overlaps or trailing bytes.

## Source and independent pin

```text
veyra-boot-spike 1
platform a53-qemu-9.2-pre-mmu
inputs 40 2
stack_extent 15872
probe none
declare main bank0 ceiling 2048
fn main
local scratch 64
checked_add
return
end
```

Headers occur in this exact order before the body. `inputs` are exact u64
unsigned decimal/hex literals. Scratch is 0..1024 bytes in multiples of16;
F=16+scratch, K=0, E=F. B is a multiple of16 in16..1048576 and F<=B. Probe is
`none` or `sync_before_stack`. The latter deliberately executes BRK#0x52 after
resident vectors/control setup, before installing SP/x28, exercising the
stackless terminal path. It is an explicit test variant, not resumable recovery.

Only the three listed body operations occur, once and in order. Lines support
`#` comments. Source caps are1MiB UTF-8 bytes,16384 physical lines and16384
characters per line including newline. The emitter consumes one forward line
iterator, retains declarations/labels/fixups/output bytes, and never rereads a
body. At `fn main` it emits bootstrap/report code and reserves F fields; the
local declaration establishes F and routine closure patches only typed fields.
No production subprocess or assembler is permitted.

`compile_source(text)` returns Artifact(elf,manifest,stats).
`ExpectedBoot(left,right,scratch,B,stack_extent,probe)` is an immutable exact-type
caller pin. `verify_image(elf,manifest)` establishes internal consistency;
`verify_for_interface(elf,manifest,expected)` separately enforces the pin.
Coordinated valid source/interface changes are not unsafe under the old pin:
they must be rejected by that pin. The source oracle computes ordinary u64
addition independently of emitted instructions or verification results.

## Closed instruction recipe

Instruction indices below are relative to text entry; every instruction is4
bytes. Numeric addresses use MOVZ low16 + MOVK high16; u64 inputs use four
halfwords, including zero chunks. CMP is SUBS to XZR. MOV register is ORR alias;
SP moves use ADD-immediate. Extended SP arithmetic uses UXTX, shift0.

```text
 0 MSR DAIFSet,#15
 1 MRS x9,CurrentEL
 2 CMP x9,#4
 3 B.NE report_platform
 4 MSR SPSel,#1
 5 MRS x9,SCTLR_EL1
 6 MOVZ x10,#0x0838
 7 MOVK x10,#0x00c5,LSL#16
 8 CMP x9,x10
 9 B.NE report_platform
10..11 materialize vector_base into x9
12 MSR VBAR_EL1,x9
13 ISB
14 MSR CPACR_EL1,xzr
15 ISB
16 probe: NOP or BRK#0x52
17..18 materialize initial_SP into x9
19 ADD SP,x9,#0
20..21 materialize stack_floor into x28
22 MOVZ x29,#0
23..26 materialize input left into x0
27..30 materialize input right into x1
31 BL main
32 after_call: MOV x20,x0
33 MOV x21,x1
34 ADD x23,SP,#0
35 MOV x24,x28
36 MOV x25,x29
37 CMP x21,#0
38 B.NE report_overflow
39 B report_ok
40..48 report_ok        (status0)
49..57 report_overflow  (status1)
58..66 report_stack     (status2)
67..75 report_platform  (status3)
76..84 report_exception (status4)
85 park: WFI
86 B park
87 main: MOVZ x15,#F.low16
88 MOVK x15,#F.high16,LSL#16
89 CMP SP,x28,UXTX
90 B.LO report_stack
91 SUB x16,SP,x28,UXTX
92 CMP x16,x15
93 B.LO report_stack
94 STP x29,x30,[SP,#-16]!
95 ADD x29,SP,#0
96 SUB x15,x15,#16
97 SUB SP,SP,x15,UXTX
98 checked_add: ADDS x0,x0,x1
99 B.CS main_overflow
100 MOVZ x1,#0
101 B main_epilogue
102 main_overflow: MOVZ x0,#0
103 MOVZ x1,#1
104 main_epilogue: ADD SP,x29,#0
105 LDP x29,x30,[SP],#16
106 RET x30
107 code_end
```

Each nine-instruction report block is: MOVZ x0,#4; two-word message address in
x1; HLT#0xf000; MOVZ x0,#0x18; two-word exit-block address in x1; HLT#0xf000;
B park. SYS_WRITE0 may clobber x0; exit operands are always rematerialized.
The image never calls an ordinary helper from a report/vector/park path.

Bytes code_end..vector_base are exact NOPs. Each vector slot starts with B to
report_exception followed by31 NOPs. All16 entries are checked. Normal execution
preserves x28 continuously; main preserves SP/FP/LR and its declared bank0 ABI.
Stack abort occurs before the first frame store; exceptions never save/unwind
on the interrupted stack. Pre-VBAR instructions require the cold reset premise
and nonfaulting instruction fetch.

RO contains five32-byte zero-padded NUL strings in status order:
`VEYRA-R5 OK\n`, `VEYRA-R5 OVERFLOW\n`, `VEYRA-R5 STACK\n`,
`VEYRA-R5 PLATFORM\n`, `VEYRA-R5 EXCEPTION\n`.
At RO+160 are five16-byte little-endian `{u64 reason=0x20026,u64 status}` blocks
for statuses0..4; final16 bytes are zero. No other data is admitted.

## Manifest and typed fixups

Format=`veyra-boot-spike-1`; platform=`a53-qemu-9.2-pre-mmu`. Authority fields:
`left,right,scratch,B,F,stack_extent,probe,entry,text_address,text_offset,text_size,
ro_address,ro_offset,ro_size,stack_low,stack_top,stack_floor,vector_base,vector_size,
code_end,labels,functions,fixups`. Every numeric field requires type(value) is
int, including nested fields. Enumerated strings require exact strings. Only
optional `operations` and `stats` are ignored diagnostic fields.

Labels are exactly `entry,probe,call_main,after_call,report_ok,report_overflow,
report_stack,report_platform,report_exception,park,main,checked_add,main_overflow,
main_epilogue,code_end,vectors,text_end`, each rederived from the decoded recipe.
One function record: `{name:'main',start:main,end:code_end,F,B,bank:'bank0',
entry_kind:'guarded'}`. No label may create authority merely by naming a PC.

There are33 fixups: two F chunks, fifteen ordinary branches/calls and sixteen
vector branches. Each record has exactly `{kind,offset,site_va,target,target_va,
mask,signed,scale,min,max,value}`. `offset=site_va-text_address`. Records are
sorted by site_va. Kinds/field grammars:

| Kind | mask | signed | scale | min..max |
| --- | --- | --- | --- | --- |
| frame_F_lo16 / frame_F_hi16 | 0x001fffe0 | false |1|0..65535|
| bcond19 | 0x00ffffe0 | true |4|-1048576..1048572|
| branch26 / call26 | 0x03ffffff | true |4|-134217728..134217724|

For frame fields, target=`main.F`, target_va=null and value is the selected
16-bit F chunk. For branches, target is the exact label string (vectors target
report_exception), target_va is that label's rederived address, and value is
the byte difference target_va-site_va, divisible by4. Only declared immediate
fields may change; masks must not overlap. Final bytes rederive the same values.

Accepted checker output includes interface fields for ExpectedBoot, frame/F/B,
layout, labels, functions, actual entry/call/vector/report evidence and explicit
limitations. A report status is observed execution evidence, not proof by
itself: the runner also inspects actual QEMU register records at entry, main,
the first frame store, checked_add, return and semihost calls as applicable.
It compares result/status with the independent source oracle, checks restored
SP/x28/FP/LR, and distinguishes normal, overflow, pre-frame abort and diagnostic
exception. No record or semihost marker may substitute for admission.

## Primary references and remaining premises

- QEMU v9.2.0: `hw/arm/virt.c`, `hw/arm/boot.c`, `target/arm/cpu.c`,
  `target/arm/cpu64.c`, `target/arm/helper.c`, `hw/core/generic-loader.c`,
  `include/hw/elf_ops.h.inc`, `target/arm/tcg/translate-a64.c`,
  `semihosting/arm-compat-semi.c`, `qemu-options.hx` at
  <https://github.com/qemu/qemu/tree/ae35f033b874c627d81d51070187fbf55f0bf1a7>.
- Arm semihosting2024Q3:
  <https://github.com/ARM-software/abi-aa/blob/2024Q3/semihosting/semihosting.rst>.
- Arm AArch64 memory model guide102376_0200_01_en, sections3.2 and12.1;
  A-profile A64 ISA/system-register definitions for MRS/MSR, SP, barriers and traps.

The checker/decoder, finite scalar semantics, QEMU, generic loader and semihost
implementation remain trusted implementations. Full-image checking is mandatory.
This is neither a mechanized soundness theorem nor evidence for physical A53
cache behavior, warm firmware handoff, hardware protection or performance.
