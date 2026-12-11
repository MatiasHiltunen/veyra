# R6 — checked single-CPU MMU entry and ownership import

This contract is the shared input to separately implemented emission, native
checking and execution tests. The new checker must not read/import the new
emitter or its encoding tables. This is a closed cold-boot profile on the R5
QEMU9.2.0 Cortex-A53 configuration, with one CPU, EL1h, DAIF masked and no
concurrent device writers. Caches remain disabled. It adds static stage-1
translation, Normal Non-cacheable memory and the existing R4 caller/owner
module. There is no dynamic mapping API, EL0, resumable interrupt, SMP or DMA.

## Loading and translation

Use the exact R5 launch configuration and generic physical ELF loader. RAM is
0x40000000..0x48000000. Preserve the low2MiB boot-input reservation and verify
the generated DTB fits it. Do not assume incoming SP, GPR values or x0=DTB.

ELF64 LE SystemV ET_EXEC/AArch64/v1: entry0x40200000, phoff64, ehsize64,
phentsize56, phnum4, no sections, flags0. All unspecified header fields are0.
File size is28672. Bytes288..4095 are zero. Four exact PT_LOADs, align4096,
file/memory extents equal, va==pa:

| File offset | Address | Size | Flags | Meaning |
| ---: | ---: | ---: | ---: | --- |
| 4096 | 0x40200000 | 4096 | 5 | Bootstrap, imported code, vectors |
| 8192 | 0x40201000 | 4096 | 4 | Initialized report data |
| 12288 | 0x40202000 | 4096 | 6 | Initialized typed arena and execute-fault fixture |
| 16384 | 0x40203000 | 12288 | 4 | L1, L2, L3 tables |

Reserve stack0x40300000..0x40304000, floor0x40300200. Establish initial_SP as
floor+stack_extent, where extent is aligned16 in0..15872. No stack access is
allowed before ordinary imported entry; no uninitialized stack byte is read.
The software floor preserves512bytes independently of page permissions.

Exact controls:

- Cold SCTLR readback0x00c50838, CurrentEL4.
- MAIR_EL1=0x44: AttrIndx0 Normal Non-cacheable inner/outer.
- TCR_EL1=0x80a03020: T0SZ32/T1SZ32, TG0=00/TG1=10, EPD1=1,
  SH0=11, IRGN0/ORGN0=00, IPS000, A1/AS/TBI*=0.
- TTBR0_EL1=0x40203000; TTBR1_EL1=0; ASID0.
- SCTLR_EL1=0x30d80819: hardware RES1 mask0x30d00800 plus WXN/SA/SA0/M,
  A/C/I=0. This is a full defined value, not reset-value OR1.

Three4096byte tables contain exactly512 little-endian u64 descriptors each:
L1[1]=0x40204003, L2[1]=0x40205003; all other L1/L2 entries0. L3 indexes
use (VA>>12)&511. Every admitted leaf is an identity page, AF1, nG0, NS0,
EL0-inaccessible, inner-shareable, AttrIndx0. Page flags:

- EL1 RX:0x0040000000000783 (RO, UXN, PXN clear).
- EL1 RO/XN:0x0060000000000783.
- EL1 RW/XN:0x0060000000000703.

OR the identity PA with the corresponding flags. Map only code page0 RX,
report page1 RO/XN, arena page2 RW/XN, table pages3..5 RO/XN and stack
pages256..259 RW/XN. Every other L3 entry is0, including stack-top guard
0x40304000. No block, alternate alias, writable executable leaf, EL0 access,
hardware AF/dirty update, additional root or unexplained descriptor is admitted.
The checker must walk actual table bytes and derive effective permissions and
the complete physical alias set, independently of manifest mapping claims.

Static tables are fully initialized by the loader before execution. Install
MAIR/TCR/TTBR0/TTBR1, ISB; DSB SY; TLBI VMALLE1; IC IALLU; DSB SY; ISB;
write the complete SCTLR value; ISB. Code, vector, report, arena, table and stack
addresses remain resident across enablement. QEMU automatically flushes some
translation state on SCTLR writes; execution success cannot replace checking
the exact maintenance sequence. This profile claims cold translation and
permission behavior only, not hardware cache-coherence evidence.

## Source, interface and initialized ownership

```text
veyra-mmu-boot 1
platform a53-qemu-9.2-mmu-nc
import module slots 8 bytes 64 owner_ceiling 128 ceiling 176
arena mask 165
arguments index 2 offset 1 delta 2
stack_extent 15872
probe none
fn boot
enable_mmu
call module
report
end
```

Headers and three body operations occur exactly once in this order. The source
scanner is a single forward physical-LF iterator with the earlier1MiB UTF8,
16384line and16384character-per-line caps, # comments and unsigned decimal/hex
literals. It retains declarations, native bytes, fixups and diagnostic counters;
no body replay, optimizing IR, production assembler or linker is admitted.

N1..8, K16..256 aligned16, owner_B128..1048576 aligned16, B in48+owner_B..
16777216 aligned16. mask in0..(1<<N)-1. Index/offset/delta are exact u64.
The immutable external ExpectedMMU contains N,K,owner_B,B,mask,index,offset,
delta,stack_extent,probe. Image consistency and independent interface binding
are separate. The imported module is supplied as precompiled ELF/manifest;
its source is never traversed by this emitter.

Arena base A=0x40202000; extent=16+16*N+N*(16+K), entirely within one RW/XN
page. Array provider header at A is (live1,count0), slots begin A+16 with
16-byte (tag,pointer) cells. Buffer j has header at A+16+16*N+j*(16+K), then K
fully initialized payload bytes ((j*37+t*13+0x40)&255) for t0..K-1. Full
slot i (mask bit i) owns buffer j=N-1-i; its pointer names that exact payload.
Empty slots contain tag0 and ignored bits0xdeadbeefcafebabe. Buffer provider
live is1 iff a Full slot owns it; all release counters are0. All other arena-page
bytes are0 except the execute-fault fixture below. Checker derives actual tags,
provider correspondence, unique pointers, complete initialization and disjoint
nonwrapping extents from loaded data. Metadata alone establishes no owner.

The imported R4 caller receives x0=A,x1=index,x2=offset,x3=delta. A names the
arena's provider header; the imported owner derives its slot-array address
as A+16. The slot-array address is not the callable arena-base argument. Its native
entry contract has F48, C=owner_B, E=48+owner_B and its actual preflight precedes
stores. All initial arena ownership transfers at the actual BL. The unchanged
owner implementation enforces index/offset checks, unaligned read, view/Ptr
spill/reload and complete cleanup. Every return has retired the array and all
initial Full buffers. Result/status/count are x0/x1/x2; statuses0..4 retain
the R4 semantics. Outer insufficient stack remains BRK#0x51 before all stores.
An inner imported stack failure is an integrity failure, never an allowed
outer stack outcome.

## Final native import and relocation boundary

The final680 imported bytes occupy0x40200400..0x402006a8 (instruction indexes
256..425 in the text page). Imported caller entry is0x40200618. Its unchanged
canonical module RVAs were4096..4776; delta=0x40200400-4096.

Checker extracts these EXACT final bytes, reconstructs the R4 canonical
two-segment ET_DYN container around them, and reruns the complete R4 checker
with the nested module manifest. No supplied original artifact, hash, verdict
or cached certificate replaces this validation. All permitted PC-dependent
instructions are relative branches/calls; each decoded physical target must
equal the validated canonical target+delta and stay within the same admitted
function/helper closure. RET uses LR. No ADR/ADRP, literal load, absolute code
pointer, system operation or other placement-sensitive operation is admitted
inside the import. Stack/register data addressing uses the actual admitted
entry values. BL-written LR and saved return words move with the corresponding
code addresses. This restricted relocation derivation is not general linking
or reusable certificate evidence.

## Closed bootstrap instruction recipe

Every instruction is4bytes. Indices below are relative to0x40200000.
Addresses use MOVZ low16 + MOVK high16; all u64 operands/control constants
specified as four chunks use MOVZ plus three MOVKs, even for zero high chunks.
CMP is SUBS XZR; register MOV is ORR alias; SP transfers use ADD immediate.

```text
 0 MSR DAIFSet,#15
 1 MRS x9,CurrentEL
 2 CMP x9,#4
 3 B.NE report_platform
 4 MSR SPSel,#1
 5 MRS x9,SCTLR_EL1
 6..7 materialize reset SCTLR into x10 (two chunks)
 8 CMP x9,x10
 9 B.NE report_platform
10..11 materialize vector_base0x40200800 into x9
12 MSR VBAR_EL1,x9
13 ISB
14 MSR CPACR_EL1,xzr
15 ISB
16..17 materialize initial_SP into x9
18 ADD SP,x9,#0
19..20 materialize floor into x28
21 MOVZ x29,#0
22..25 materialize MAIR into x9
26 MSR MAIR_EL1,x9
27..30 materialize TCR into x9
31 MSR TCR_EL1,x9
32..35 materialize TTBR0 into x9
36 MSR TTBR0_EL1,x9
37 MSR TTBR1_EL1,xzr
38 ISB
39 DSB SY
40 TLBI VMALLE1
41 IC IALLU
42 DSB SY
43 ISB
44..47 materialize final SCTLR into x9
48 enable_write: MSR SCTLR_EL1,x9
49 ISB
50 after_enable: MRS x19,SCTLR_EL1
51 MRS x20,MAIR_EL1
52 MRS x21,TCR_EL1
53 MRS x22,TTBR0_EL1
54 MRS x23,TTBR1_EL1
55 mmu_live/probe: materialize probe address into x9 (two chunks)
57 probe_op: NOP / STR xzr,[x9] / BR x9 / LDR x10,[x9]
58 NOP
59 arguments: materialize A into x0 (two chunks; the provider-header arena base)
61..64 materialize index into x1
65..68 materialize offset into x2
69..72 materialize delta into x3
73 call_import: BL import_caller
74 after_call: MOV x20,x0
75 MOV x21,x1
76 MOV x22,x2
77 ADD x23,SP,#0
78 MOV x24,x28
79 MOV x25,x29
80 MOV x26,x30
81 B report_return
82..90 report_return
91..99 report_platform
100 exception: MRS x24,ESR_EL1
101 MRS x25,ELR_EL1
102 MRS x26,FAR_EL1
103 ADD x27,SP,#0
104..112 report_exception
113 park: WFI
114 B park
115 code_end
```

All indexes115..255 and426..511 are NOP. The16 vector slots occupy512..1023,
each B exception followed by31NOP; current-EL SPx sync vector starts at640.
There are24 new typed branch/call fixups (eight ordinary, sixteen vectors).
Imported fixups remain in the nested canonical module manifest unchanged.

Each nine-instruction report is MOVZ x0,#4; two-chunk message address into x1;
HLT#0xf000; MOVZ x0,#0x18; two-chunk exit-block address into x1; HLT#0xf000;
B park. Messages at RO+0/32/64 are NUL-terminated32byte padded ASCII
`VEYRA-R6 RETURN\n`, `VEYRA-R6 PLATFORM\n`, `VEYRA-R6 EXCEPTION\n`. Exit blocks
at RO+128/144/160 are little-endian u64 pairs(0x20026,status0/1/2). Other RO
bytes are0. Only SYS_WRITE0/SYS_EXIT semihost operations are admitted.

## Protection probes and execution evidence

Probe `none` materializes A and executes NOP. Other explicit terminal test
variants are `text_write` (text, STR xzr), `ro_write` (RO, STR xzr),
`table_write` (TTBR0, STR xzr), `data_exec` (A+0xf00, BR x9),
`ro_exec` (RO+0xf00, BR x9) and `unmapped_read` (stack_top, LDR x10).
At A+0xf00 place NOP and BRK#0x55; all other unused data bytes are zero. That
fixture must stay RW/XN, never become a callable entry. Fault probes test
hardware enforcement; they are named privileged test operations, not ordinary
source ownership permissions.

Expected faults on the pinned model:

| Probe | ESR_EL1 | FAR_EL1 | ELR_EL1 |
| --- | ---: | --- | --- |
| text_write | 0x9600004f | text | probe_op |
| ro_write | 0x9600004f | RO | probe_op |
| table_write | 0x9600004f | TTBR0 | probe_op |
| data_exec | 0x8600000f | A+0xf00 | A+0xf00 |
| ro_exec | 0x8600000f | RO+0xf00 | RO+0xf00 |
| unmapped_read | 0x96000007 | stack_top | probe_op |
| Outer stack failure | 0xf2000051 | Not authoritative for BRK | imported stack_abort |

Normal execute API verifies complete image and independent ExpectedMMU before
any subprocess/output mutation, then uses a fixed R5-style QEMU command and
bounded instruction trace. Verify actual control readbacks, stable SP/x28
across enablement, actual call/return, imported stack guard, context restoration
and exact terminal fault syndrome/PC/address. Observe every imported memory
instruction from actual register records: validate mapped role/access width,
apply completed stores, and check loaded values at the next record. Initial
arena bytes come from the admitted loaded image; no other writer exists. Keep
the resulting arena bytes and compare to an independently evaluated source
outcome, including provider counts and slot tags. No label grants memory effects.
The distinct R4 Unicorn gates remain complementary evidence.

## Manifest and APIs

`compile_source(text,module_elf,module_manifest)->Artifact(elf,manifest,stats)`.
`verify_image` returns a verdict, decoded/table/import evidence and rederived
interface; `verify_for_interface` separately binds ExpectedMMU. `execute` takes
that explicit expected interface, QEMU path and new/empty output directory.

Manifest format=`veyra-mmu-boot-1`, platform=`a53-qemu-9.2-mmu-nc`. Required
integer fields: N,K,owner_B,B,mask,index,offset,delta,stack_extent,entry,
text_address,text_offset,text_size,ro_address,ro_offset,ro_size,data_address,
data_offset,data_size,tables_address,tables_offset,tables_size,stack_low,
stack_top,stack_floor,initial_sp,vector_base,vector_size,import_address,
import_size,import_entry,arena_base,arena_size,mair,tcr,ttbr0,ttbr1,sctlr,
reset_sctlr. Probe is an enumerated string; module_manifest is the R4 object.
Labels are exactly entry,enable_write,after_enable,mmu_live,probe,probe_op,
arguments,call_import,after_call,report_return,report_platform,exception,
report_exception,park,code_end,import_start,import_caller,vector_base.
Fixups use the R5 fields kind,section,offset,site_va,target,target_va,mask,
signed,scale,min,max,value; kinds branch19/branch26/call26, section=text.
Only operations/stats are optional ignored diagnostics. Authority integer and
Boolean fields require exact types, not numeric equality. No additional mapping
or proof assertions are accepted.

The platform reset, hardware/ISA model, independent decoders/checkers, source
evaluator, QEMU loader/semihost implementation and host tooling remain trusted.
These are finite execution and mutation gates, not a soundness theorem, hardware
cache test, authorization policy or performance result.

## Primary architecture and model references

- [Cortex-A53 SCTLR_EL1 register table](https://support.arm.com/documentation/ddi0500/j/System-Control/AArch64-register-descriptions/System-Control-Register--EL1?lang=en): RES1 bits and control semantics.
- [Architectural TCR_EL1 definition](https://support.arm.com/documentation/ddi0601/2024-06/AArch64-Registers/TCR-EL1--Translation-Control-Register--EL1-): distinct TG0/TG1 encodings and translation controls.
- [Arm memory-management guide](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Learn%20the%20Architecture/LearnTheArchitecture-MemoryManagement-101811_0100_00_en.pdf?revision=01a01804-ca64-4e19-a55e-2af56afea5a5): table geometry and indexing.
- [QEMU9.2.0 pinned Arm implementation](https://github.com/qemu/qemu/tree/ae35f033b874c627d81d51070187fbf55f0bf1a7/target/arm): helper.c for control writes/granule decoding, ptw.c for permissions, internals.h and tcg/tlb_helper.c for fault syndromes.

The RO execution probe checks PXN independently of WXN's prohibition on
executing writable pages. The RW execution probe additionally exercises the
arena's non-executable role. These do not test physical speculative side channels.
