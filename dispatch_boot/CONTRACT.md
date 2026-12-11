# R10 — two controlled tasks on one CPU

This contract freezes the independently implemented emitter, image checker,
source oracle, finite protocol model and QEMU observer for R10. It extends
[R9](../irq_boot/CONTRACT.md), retaining its precise GIC/timer recipes and pinned
reset assumptions. It demonstrates a closed dispatch schedule, not a general
scheduler, arbitrary preemption, SMP, physical-hardware or performance result.
Both tasks share this fixed address space. Separate record/stack identities
establish correct context ownership; they do not establish mutual EL0 process
isolation. Neither task holds a language-level allocation owner in this gate.

## Source and public interface

```text
veyra-dispatch-boot 1
platform a53-qemu-9.2-dispatch
seed 0x123456789abcdef0
nzcv 10
generation 7
stack_extent 15872
probe none
fn a_user
frame
syscall
return
end
fn a_kernel
frame
timer_irq
return
end
fn b_user
frame
syscall
return
end
fn b_kernel
frame
timer_irq
return
end
```

There are27 statements, four body entries and12 operations, each consumed once
and emitted immediately. R9 source budgets apply. Seed is u64, nzcv0..15,
generation1..65533, stack_extent64..15872 aligned16. The seven probes are
`none`, `a_stale_run`, `b_stale_run`, `a_kernel_stale`, `b_kernel_stale`,
`a_user_stale`, `b_user_stale`. `ExpectedDispatch` carries these same five
header fields. APIs are compile_source, verify_image, verify_for_interface,
oracle.parse_source/evaluate, and execute with caller-pinned ExpectedDispatch.
No emitter import in checker, source oracle, model or observer is permitted.

Task IDs are A=1 and B=2. A uses the header seed, nzcv and generation. B uses
seed XOR0x5555555555555555, nzcv XOR5, generation+1. Each kernel seed is its
task seed XOR0x3333333333333333, and kernel NZCV is task nzcv XOR15. All R9
patterns, six frame canaries, TLS values and record field definitions apply
separately to each task. Source stack_extent applies to both kernel stacks.

## Closed schedule and ownership

1. Select/launch fresh A user; its SVC0x88 publishes A user record and enters
   fresh A kernel. A timer IRQ saves A kernel and retires its device source.
2. Suspend A; select/launch fresh B user. B performs the same syscall and IRQ,
   publishing its own user and kernel records before suspension.
3. Resume A kernel; return A user; its SVC0x89 completes A.
4. Resume B kernel; return B user; its SVC0x89 completes B. Report success.

Both user records and both kernel records are simultaneously Pending after
the second suspension. No user record is overwritten by kernel interruption.
Each kernel and user record is consumed exactly once on a normal run.
All seven admitted probes execute both IRQs. Rejection retains resources and
terminates the test; it does not pretend to release a damaged saved record.

## Container, controls, page tables and storage

The immutable ELF64 ET_EXEC has6 PT_LOAD segments, exact filesz=memsz, paddr=VA,
align4096, zero header padding400..4095 and total73728 bytes:

| File offset | VA | Bytes | Flags | Role |
|---:|---:|---:|---:|---|
|4096|0x40200000|32768|5|TEXT|
|36864|0x40208000|4096|4|RO|
|40960|0x40209000|4096|6|DATA|
|45056|0x4020a000|12288|4|TABLES|
|57344|0x4020d000|8192|5|USER (A page then B page)|
|65536|0x4020f000|8192|4|DEVICE_L2 then DEVICE_L3|

VECTOR=TEXT+28672. GICD/GICC remain0x08000000/0x08010000. R9 controls apply
with TTBR0=TABLES; all code/data caches remain disabled, normal mappings NC.
L1[0]=DEVICE_L2|3; L1[1]=(TABLES+4096)|3; L2[1]=(TABLES+8192)|3.
Normal L3 maps indices0..16 and256..269 only. Indices0..7 are kernel RX;
13,14 user RX;9 kernel RW;256..267 kernel RW;268,269 user RW; the remaining
declared normal pages are kernel RO/XN. R9 descriptor flag constants apply.
Device L2[64]=DEVICE_L3|3, Device L3[0],[16] are the two R9 Device pages.

| Storage | Low | Top/floor |
|---|---:|---:|
|Exception stack|0x40300000|top0x40304000, floor0x40300200|
|A kernel stack|0x40304000|top0x40308000, floor0x40304200|
|B kernel stack|0x40308000|top0x4030c000, floor0x40308200|
|A user stack|0x4030c000|top0x4030d000|
|B user stack|0x4030d000|top0x4030e000|

Initial kernel SP=floor+stack_extent; initial user SP=top. Raw adapter record
is exception_top-512. Four512-byte records occupy DATA+[0,512,1024,1536],
respectively UA,KA,UB,KB. Their initial generation/token fields are the task
generation; all other record bytes zero. R9 field offsets and publication,
validation, consumption, register restoration and padding rules apply.

Dispatch globals are DATA+2048 current_task, +2056 transfer, +2064 step.
Each is one aligned u64, initially0. A dispatch slot at DATA+2112 and B at
DATA+2144 contains four u64s: phase+0, epoch+8, token+16, count+24.
Phases are Ready0, Running1, Suspended2, Done3. Initially phase/count0 and
epoch=token=task generation. All otherwise unused DATA bytes are zero.

## Dispatch transitions and intermediate stores

The global transfer word is0 at stable boundaries. Nonzero `(kind<<8)|task_id`
names one masked adapter transfer: fresh1, resume2, suspend3, finish4.
The actual checked store publishing this word moves authority into that
adapter. Physical source token/current bits are then inert until the final
transfer=0 store commits the destination. This explicitly models intermediate
stores; it does not assume an atomic multi-store operation or count stale
integer copies as duplicate authority. Transfers are resident, masked,
call-free, nonfaulting under the admitted mapping and bounded. No ERET,
overlapping transfer or scheduling occurs inside one.

Before a fresh/resume transfer, check current=0, transfer=0, previous step,
task phase Ready/Suspended, epoch=token=task generation(+1 on resume), and
count0/1. Also check the predecessor task phase: B fresh requires A Suspended,
A resume requires B Suspended, B resume requires A Done. Fresh A has none.
Then store transfer code; token0; count1/2; phase Running; current=task;
step1/2/3/4 respectively A fresh/B fresh/A resume/B resume; transfer0.

Before suspension, the IRQ has completed IAR30, timer disable/readback,
DSB SY, EOIR30, DSB SY and ISB, and kernel record publication. Check
current=task, transfer0, step1/2, phase Running, epoch=task generation,
token0,count1. Store transfer code; current0; epoch=task generation+1;
token=task generation+1; phase Suspended; transfer0. Restore exception SP
by adding512 before branching to fresh B or A kernel-resume adapter.

Before finish, both task records must be Consumed/count1/token0, kernel
entered1, and the completion raw record must validate. Check current=task,
transfer0, step3/4, phase Running, epoch=task generation+1,token0,count2.
Store transfer code; current0; phase Done; transfer0. A finish adds512 to
exception SP and branches to B resume. B finish additionally checks A Done,
current0,transfer0,step4, then reports success (which resets exception SP).

`a_stale_run`/`b_stale_run` write task generation+2 instead of+1 to the
suspended task's token immediately before resume guards. Other probes write
task generation+1 instead of generation to the corresponding saved-record
token before its resume validation. These are explicit fault injections;
modified bits confer no new authority and must fail before consumption.
Each probe site emits4 wide constant instructions plus one STR even for none
(rewriting the valid value), so source choice does not change instruction PCs.

## Fixed instruction anchors and recipes

Kernel word indices below are relative to TEXT. Bodies and adapters use the
R9 recipes, parameterized only by the task's declared addresses and constants.
All unused code words are NOP. The checker derives every dynamic label from
actual decoded operands; labels never establish token/resource events.

| Block | Word anchor |
|---|---:|
|entry/enable_write/after_enable/mmu_live|0/48/50/55|
|irq_setup|64|
|el0_entry/a_el0_route/b_el0_route|256/304/320|
|irq_entry|384|
|a_launch/b_launch|512/768|
|a_user_capture/b_user_capture|1024/1280|
|a_kernel_entry/timer/unmask/resume_first/resume_body/ret/done|1536/1704/1727/1728/1729/1736/1792|
|b_kernel_entry/timer/unmask/resume_first/resume_body/ret/done|1920/2088/2111/2112/2113/2120/2176|
|a_kernel_capture/b_kernel_capture|2304/2816|
|a_kernel_resume/b_kernel_resume|3328/3712|
|a_user_return/b_user_return|4096/4480|
|a_finish/b_finish|4864/5120|
|report_return/report_reject/report_fault/unexpected/park/code_end|5632/5648/5664/5680/5712/5714|
|vector_base|7168|

User pages A/B each have R9 relative word anchors entry0,svc192,resume_first193,
resume_body194,ret201,done224,stop225, padded to1024words. Prefix every per-task
label with `a_` or `b_`. Shared labels include el0_raw_saved,irq_raw_saved,
irq_ack,irq_disable,irq_eoi, report_exception. Dispatch dynamic labels use
`a_fresh`, `b_fresh`, `a_resume`, `b_resume`, `a_suspend`, `b_suspend`,
`a_finish`, `b_finish`, each suffixed `_dispatch_begin`/`_dispatch_commit`.
Resume token probe labels are `a_run_probe`/`b_run_probe`.

Bootstrap uses R9 through mmu_live55, then B irq_setup64. The exact R9 GIC
setup ends with B a_launch. Shared EL0 entry saves raw registers once, loads
current_task through X9/X0 and routes task1/2 to its EL0 router. Each router
uses the saved ESR to branch0x56000088 to task_user_capture or0x56000089 to
task_finish, else unexpected. Shared IRQ entry performs R9 raw save and
complete source/EOI retirement, then routes current1/2 to task_kernel_capture.
All routing comparisons use exact equality; no register is read before save.

Launch adapter performs fresh dispatch, then R9 fresh user launch (user SP,
ELR=user page entry,SPSR0,TLS,zero GPRs,LR=user_done,ERET). User capture checks
and publishes user record and performs R9 KernelEnter with the task's stack,
code, TLS, generation and kernel_done LR. Task kernel_done masks DAIF,
selects SP_EL1, installs exception x28 and branches to task_user_return.

Kernel capture checks Pending user/generation/token/count0, Empty kernel/
generation/token/count0/entered1, raw INTID30; copies296 bytes and publishes
kernel Pending; clobbers registers/system scratch as R9; suspends task;
resets exception SP and branches to next task adapter. Kernel resume first
executes run-token probe and resume dispatch, then R9 clobber, kernel token
probe, full record validation, consume and restore. There is no live raw
record at kernel resume: restore uses raw=False and leaves SP_EL1 at top.
User return is R9 clobber/probe/validate/consume/restore with task constants.
Finish validates R9 completion record and then executes finish dispatch.

Dispatch guard encoding: load globals base toX0, slot base toX3 with two
MOVZ/MOVK instructions. small_eq is LDR X1;CMP X1,#value;B.NE reject.
epoch/token equality uses R9 eq (LDR X1;4-word constant X2;CMP;B.NE).
Predecessor slot base usesX4 and small_eq. Each begin code/count/phase/current/
step constant uses one MOVZ X1; epoch/token publication uses4-word constants.
Suspension and finish guards use the same sequence current/transfer/step,
phase/epoch/token/count. Commit is STR XZR,[X0,#8].

Vectors slot1 targets irq_entry, slot8 el0_entry; all others unexpected.
Reports are `VEYRA-R10 RETURN/REJECT/FAULT/UNEXPECTED\n`, codes0/1/2/3.
RO layout, semihosting, typed sorted branch fixups and exact manifests follow
R9, with format=`veyra-dispatch-boot-1`, new layout and `dispatch` schema.

Layout contains global TEXT/RO/DATA/TABLES/USER/VECTOR, exception_low/top/floor,
text_size/user_size/elf_size, DEVICE_L2/DEVICE_L3/GICD/GICC. For each task,
prefix a_/b_ fields kernel_low/top/floor, user_low/top, initial_kernel_sp,
initial_user_sp, user_code, user_record and kernel_record. Dispatch contains
exact offsets relative to DATA: current2048,transfer2056,step2064,a_slot2112,
b_slot2144, and slot field offsets phase0,epoch8,token16,count24. All zero
dispatch writes use STR XZR; the one-MOVZ rule above applies nonzero values.

## Independent evidence and oracle

Normal trace has2 real IRQs,2 IARs,2 EOIs,2 kernel entries,2 kernel resumes,
2 user resumes,4 SVCs and4 committed dispatches. Timer rearm is permitted
only after previous EOI plus completing DSB/ISB. QEMU single-CPU setup and
exact unmask delivery assumption remain R9; the observer must match actual
traced CPU/system state and derive every memory effect from decoded operands.

The source oracle returns status/exit_code; irq_entries/acknowledgements/
deactivations=2,irq_id30,timer_control0; kernel_entries2; aggregate kernel and
user resumes; dispatches; current_task; transfer; step; and task_a/task_b.
Each task dictionary has user_record/kernel_record512-byte hex, dispatch
[phase,epoch,token,count], user_canary/kernel_canary six words, initial_kernel_sp,
kernel_resumes/user_resumes. Interrupted origins and expected records derive
from source constants, never emitter labels or execution output.

The finite model must include intermediate native dispatch stores, separate
record/token lifecycles and ordered IRQ retirement. Checker/observer events
may be checked against it only when events derive from decoded/completed
instructions. Model success does not replace checking those instructions.
Tests must exercise stale/duplicate/wrong-task authority, wrong record/stack,
early handoff/rearm, missing stores/guards, record preservation and forged
traces independently of the exact recipe matcher.
