# R7 — closed single-CPU kernel continuation

Shared specification for independently implemented emission, checking and
execution. New checker/tests must not read the new emitter. This is one
masked CPU, EL1t task -> synchronous SVC -> EL1h adapter -> ERET EL1t.
It is a kernel-only context test, not EL0, a scheduler, IRQ preemption, migration,
dynamic mapping or the dual user/kernel-record lifecycle. Those remain later gates.
R6's static Normal Non-cacheable memory, cache-off cold launch and test-only
semihosting premises remain. No production assembler, optimizing IR or replay.

## Layout and controls

ELF64LE SystemV ET_EXEC AArch64: same R6 exact header except entry TEXT,
four PT_LOADs below, file size32768. Header padding288..4095 is zero.
TEXT=0x40200000, RO=0x40202000, DATA=0x40203000, TABLES=0x40204000.

| File offset | VA=PA | Size | Flags |
| ---: | --- | ---: | ---: |
| 4096 | TEXT | 8192 | 5 |
| 12288 | RO | 4096 | 4 |
| 16384 | DATA | 4096 | 6 |
| 20480 | TABLES | 12288 | 4 |

VBAR=TEXT+4096. Exception stack0x40300000..0x40304000, floor0x40300200;
task stack0x40304000..0x40308000, floor0x40304200. initial_task_SP=floor+extent;
extent64..15872, aligned16. Task frame64, raw exception reservation512.
R6 exact controls except TTBR0=TABLES; MAIR0x44,TCR0x80a03020,
SCTLR0x30d80819, reset0x00c50838, TTBR1=0, CPACR=0.
Tables: L1[1]=0x40205003; L2[1]=0x40206003; other parents0.
L3 maps code indexes0,1 RX; RO2 RO/XN; DATA3 RW/XN; tables4..6 RO/XN;
stack indexes256..263 RW/XN. Every other entry0. Same AF/SH/AP/PXN/UXN flags
as R6, no aliases/blocks/additional entries. Check actual bytes, not claims.

## Source and deterministic task state

```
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

Exact header/body order, one forward physical-LF scan; R6 source caps/comments/
unsigned literals. seed=u64, nzcv=0..15, generation=1..65534, extent above.
Probes: none, stale, duplicate, bad_sp, bad_pc, bad_pstate, bad_floor.
Immutable ExpectedContext(seed,nzcv,generation,stack_extent,probe) is external.
API compile_source(text)->Artifact(elf,manifest,stats); verify_image; independent
verify_for_interface; execute(...,expected_interface,qemu,output_dir,timeout=10).
Source oracle parse_source(text)->five-field dict; evaluate(text)->outcome.

Task GPR pattern P(i)=seed XOR (((i+1)*0x0101010101010101) mod2^64),
for x0..x27 and x30. x28=task_floor; x29=initial_task_SP-16. Task current
SP=initial_task_SP-64. Six live local u64s all contain C=seed XOR
0xa5a5a5a5a5a5a5a5. Saved FP=0 and LR=task_done remain in the frame.
TPIDR_EL0=seed XOR0x1111111111111111; TPIDRRO_EL0=seed XOR0x2222222222222222.
Interrupted PSTATE=(nzcv<<28)|0x3c4 (AArch64 EL1t, all DAIF masked).
FP/SIMD, debug, exclusives and other unmodeled instructions are excluded.
TPIDR_EL1 is not task state. ERET's exclusive-monitor clearing is not a saved field.

## Records and ownership

Raw record is512 reserved bytes at exception_top-512, with fields:
x0..x30 at8*i, SP_EL0 at248, ELR at256, SPSR at264, ESR at272,
TPIDR_EL0 at280, TPIDRRO_EL0 at288. Padding is not read. All GPRs are
saved before any scratch clobber or MRS. The512 bytes retain the interrupted
stack's continuation; no observer, helper or ordinary call can run in the adapter.

Task-owned record starts DATA, size512. Same first296 bytes; generation at296,
phase at304, resume_count at312, separate token_generation at320; rest0.
Loader initializes generation and token_generation to g, every other byte0.
Phases Empty=0, Saved=1, Consumed=2. Before overwriting the task record,
entry checks phase0, generation==g, token_generation==g, count0 and raw ESR
exactly0x56000077. It copies only initialized296 raw bytes, then publishes phase1.
Raw and task copies do not grant two resume rights: the raw storage is private
adapter scratch, while only Saved(g)+token(g) authorizes restore. Frame storage
stays reserved throughout. No reinitialization, generation wrap or second task.

Before restore, check phase1, generation==g==token_generation, count0;
saved SP==initial_task_SP-64, ELR==resume_first, SPSR==(nzcv<<28)|0x3c4,
saved x28==task_floor and ESR==0x56000077. Consume by writing token0,
phase2,count1 before any final restore. This noninterruptible single-CPU
sequence is serialized, not a claim of atomicity under SMP. No failure/call is
admitted between consume and ERET; all remaining loads name initialized fields.
Wrong phase/generation/return context branches to terminal rejection retaining
the record, without restoring it. Nested EL1h exceptions use stackless terminal
unexpected handling and never allocate another raw record.

## Exact native recipe

Instruction indexes are relative to TEXT, words4bytes. Address constants use
MOVZ low16/MOVK high16 (two chunks); all u64 patterns use four chunks.
CMP is SUBS XZR; register MOV is ORR alias; SP transfers are ADD immediate.
All unmentioned text words are NOP. Code anchors are fixed:
entry0, task_done128, task_entry256, svc447, resume_first448,
resume_body449, task_ret456, context_entry512, report_return896,
report_reject905, unexpected915, report_exception920, park929,
code_end931, vector_base1024. Vectors occupy1024..1535, remainder NOP.

Bootstrap indexes0..54 are R6's exact sequence with changed VBAR/TTBR0,
exception SP=exception_top and x28=exception_floor. The two cold-entry guard
branches at3/9 target `unexpected` (R7 has no separate platform report); they
never target report_reject, which requires an existing raw512 allocation. Then:
55..56 initial_task_SP ->x9;57 MSR SP_EL0,x9;
58..59 task_entry ->x9;60 MSR ELR_EL1,x9;
61 MOVZ x9,#0x3c4;62 MSR SPSR_EL1,x9;
63..64 task_floor ->x28;65 MOVZ x29,#0;
66..67 task_done ->x30;68 launch_eret: ERET;69 B unexpected.
At128 task_done: MSR SPSel,#1; B report_return.

Task `frame` emits at256:
ADD x9,SP,#0; SUBS x9,x9,x28; B.LO unexpected;
CMP x9,#64; B.LO unexpected; STP x29,x30,[SP,#-16]!;
ADD x29,SP,#0; SUB SP,SP,#48;
four chunks C into x9; STP x9,x9,[SP,#0/#16/#32].
Then four chunks TPIDR pattern ->x9; MSR TPIDR_EL0,x9;
four chunks TPIDRRO pattern ->x9; MSR TPIDRRO_EL0,x9;
four chunks (nzcv<<28) ->x9; MSR NZCV,x9;
for i=0..27 then30: four chunks P(i)->xi. NOP pad to447.
`suspend` emits SVC#0x77 at447. `return` emits at448 NOP, or SVC#0x77
only for duplicate;449 MRS x9,TPIDR_EL0;450 MRS x10,TPIDRRO_EL0;
451..453 LDP x11,x12/[x13,x14]/[x15,x16] from SP offsets0/16/32;
454 ADD SP,x29,#0;455 LDP x29,x30,[SP],#16;456 RET x30.

Adapter at512, following exact ordered sequence (derived internal label PCs):

1. SUB SP,SP,#512. STP x0,x1 through x28,x29 at SP offsets0,16,..224;
   STR x30,[SP,#240]. For each (SP_EL0,248),(ELR,256),(SPSR,264),
   (ESR,272),(TPIDR_EL0,280),(TPIDRRO_EL0,288): MRS x9,reg;
   STR x9,[SP,#offset]. Label raw_saved follows.
2. Materialize DATA into x0. Load x1 phase304; CMP x1,#0; B.NE report_reject.
   MOVZ x2,#g. For offsets296,320: LDR x1,[x0,#offset]; CMP x1,x2;
   B.NE report_reject. LDR x1,count312; CMP x1,#0; B.NE report_reject.
   LDR x1,[SP,#272]; two chunks0x56000077 into x2; CMP x1,x2;
   B.NE report_reject.
3. For off0,16,..272: LDP x1,x2,[SP,#off]; STP x1,x2,[x0,#off].
   LDR x1,[SP,#288]; STR x1,[x0,#288]. MOVZ x1,#1;
   record_publish: STR x1,[x0,#304].
4. clobber: MOVZ xi,#0 for i0..27 then29,30; two chunks exception_floor->x28;
   MSR NZCV,xzr; MSR SP_EL0,xzr; MSR ELR_EL1,xzr; MSR SPSR_EL1,xzr;
   MSR TPIDR_EL0,xzr; MSR TPIDRRO_EL0,xzr. These admitted adapter-only
   clobbers demonstrate restoration from initialized owned record memory.
5. Materialize DATA->x0. probe: four chunks V->x1; STR x1,[x0,#off], with
   (V,off): none/duplicate=(g,320), stale=(g+1,320),
   bad_sp=(0x40308010,248), bad_pc=(resume_first+4,256),
   bad_pstate=((nzcv<<28)|0x3c5,264), bad_floor=(task_floor+16,224).
6. validate: LDR x1,phase304; CMP x1,#1; B.NE report_reject.
   MOVZ x2,#g; for296,320: LDR x1; CMP x1,x2; B.NE report_reject.
   LDR x1,count312; CMP x1,#0; B.NE report_reject.
   For (248,initial_task_SP-64),(256,resume_first),
   (264,(nzcv<<28)|0x3c4),(224,task_floor),(272,0x56000077):
   LDR x1,[x0,#off]; four chunks expected->x2; CMP x1,x2;
   B.NE report_reject.
7. consume: STR xzr,[x0,#320]; MOVZ x1,#2; STR x1,[x0,#304];
   MOVZ x1,#1; STR x1,[x0,#312].
8. restore: for (248,SP_EL0),(256,ELR),(264,SPSR),(280,TPIDR_EL0),
   (288,TPIDRRO_EL0): LDR x1,[x0,#off]; MSR reg,x1.
   MOV x30,x0. For i0,2,..28: LDP xi,x(i+1),[x30,#8*i].
   LDR x30,[x30,#240]; ADD SP,SP,#512; eret_resume: ERET;
   B unexpected. Pad to896.

At896 nine-instruction return report. At905 ADD SP,SP,#512 then nine-
instruction rejection report (906..914). At915 MSR SPSel,#1; MRS x24,ESR;
MRS x25,ELR; MRS x26,FAR; ADD x27,SP,#0; at920 nine-instruction unexpected
report.929 WFI;930 B park. Every vector is B target +31 NOP: slot0 targets
context_entry; slots1..15 target unexpected. SPx sync atVBAR+0x200 thus never
recurses into record allocation.

Reports are the R6 nine-instruction SYS_WRITE0/SYS_EXIT recipe. RO messages at
0/32/64 are32-byte padded `VEYRA-R7 RETURN\n`, `VEYRA-R7 REJECT\n`,
`VEYRA-R7 UNEXPECTED\n`; exit pairs at128/144/160=(0x20026,0/1/2), rest0.
Unexpected is not an allowed normal outcome. All report branches target park.

## Checking, metadata and actual observation

Manifest: exact format=`veyra-context-boot-1`, platform as source, five interface
fields, labels, fixups, layout, controls, record; optional ignored operations/stats.
layout keys TEXT,RO,DATA,TABLES,VECTOR,exception_low,exception_top,
exception_floor,task_low,task_top,task_floor,initial_task_sp,text_size,elf_size.
controls keys mair,tcr,ttbr0,ttbr1,sctlr,reset_sctlr,cpacr.
record keys size,sp,elr,spsr,esr,tpidr,tpidrro,generation,phase,count,token with
values512,248,256,264,272,280,288,296,304,312,320.
labels exactly fixed anchors above plus enable_write48,after_enable50,
mmu_live55,launch_eret68 and adapter-derived raw_saved,record_publish,clobber,
probe,validate,consume,restore,eret_resume. Fixups R6 schema with kind
branch19/branch26, section=text; every branch gets exactly one checked fixup.
All numeric authority exact int; fixup signed exact bool; no extra authority.

Checker walks all actual table/record bytes and decodes all2048 words. Save,
copy,publish,consume and restore evidence must cite actual instruction operands
and memory field offsets/order. Check that opaque incoming registers are saved
before use, only initialized raw fields copied, task record not overwritten
before empty/generation checks, and actual restored registers correspond to
their saved fields. Do not append a scripted state proof disconnected from
decoded instructions. This remains a closed native recipe gate, not general
concurrent separation logic or a soundness/preservation theorem.

Execution verifies exact image+external pin before outputs/processes. Use fixed
R5 QEMU launch/DTB/version/limits. Check actual control readbacks and ERET launch;
all task GPRs, live locals, thread IDs and NZCV at SVC; hardware entry uses
VBAR+0, EL1h/ex_top while preserving GPRs; ELR=SVC+4, ESR=0x56000077.
Observe every completed save/copy/phase/consume/restore memory instruction from
actual registers, initialized loaded memory and next-record effects. Labels
never create memory effects. Validate restored x0..x30/SP/PSTATE exactly at
resume_first against the pre-SVC context, plus TLS readbacks and live frame.
Do not treat retained SPSR/ELR after ERET as reusable architectural authority.

none returns0 with one resume, phase2,count1,token0. stale and bad_* reject1
with zero resumes, phase1,count0, retained token (g+1 only for stale). duplicate
resumes once then its second SVC rejects before overwriting the consumed task
record: phase2,count1,token0 and two raw entries, only one resume ERET. Preserve
terminal retained resources; do not claim cancellation or reclamation. Oracle
outcomes: status(return/rejected),exit_code,resumes,phase,token_generation,
record_data (512-byte hex),task_canary (six equal u64 values),initial_sp.
Actual evidence may add trace/memory events. Reconstructed memory is not a
separate hardware readback. Finite tests, not physical cache/SMP/performance proof.

## Primary architecture and model references

- [Arm AArch64 Exception Model v1.3](https://documentation-service.arm.com/static/67ac57fb091bfc3e0a9479cc): current-EL SP0 vectors, target stack selection and exception return.
- [Arm SVC definition](https://support.arm.com/documentation/ddi0602/2025-12/Base-Instructions/SVC--Supervisor-call-): instruction and syndrome.
- [Arm SPSR_EL1 definition](https://support.arm.com/documentation/ddi0601/2025-03/AArch64-Registers/SPSR-EL1--Saved-Program-Status-Register--EL1-): saved state and return mode.
- [Arm SP_EL0 definition](https://support.arm.com/documentation/ddi0487/mb/-Part-C-The-AArch64-Instruction-Set/-Chapter-C5-The-A64-System-Instruction-Class/-C5-2-Special-purpose-registers/-C5-2-14-SP-EL0--Stack-Pointer--EL0-): direct access requires PSTATE.SP=1.
- [Pinned QEMU Arm implementation](https://github.com/qemu/qemu/tree/ae35f033b874c627d81d51070187fbf55f0bf1a7/target/arm): helper.c, internals.h, syndrome.h, tcg/translate-a64.c and tcg/helper-a64.c implement the independently observed transition.
