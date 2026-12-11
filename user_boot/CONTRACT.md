# R8 — closed dual user/kernel context boundary

Shared specification for independently implemented emission, native checking and
execution. New checker/tests do not read the new emitter. One CPU, static Normal
Non-cacheable identity pages, caches off, synchronous SVC only. The path is
EL0 -> EL1h user capture -> EL1t kernel entry -> EL1h kernel capture -> EL1t
resume -> EL1h user restore -> EL0 -> completion SVC. This is not a scheduler,
IRQ preemption, migration, address-space retirement, general user ABI or a
physical-hardware result. Semihosting is EL1-only test infrastructure.

## Layout, source and APIs

ELF64LE SystemV ET_EXEC AArch64: entry TEXT, phoff64, ehsize64, phentsize56,
phnum5, other header fields as R7, no sections. File size45056. Header padding
344..4095 zero. All segment filesz==memsz, paddr==vaddr, align4096.

| File offset | VA=PA | Size | Flags |
| ---: | --- | ---: | ---: |
|4096|TEXT=0x40200000|16384|5|
|20480|RO=0x40204000|4096|4|
|24576|DATA=0x40205000|4096|6|
|28672|TABLES=0x40206000|12288|4|
|40960|USER=0x40209000|4096|5|

VECTOR=TEXT+12288. Exception stack0x40300000..0x40304000,
exception_floor0x40300200. Kernel stack0x40304000..0x40308000,
kernel_floor0x40304200; initial_kernel_sp=kernel_floor+stack_extent.
User stack0x40308000..0x40309000; initial_user_sp=user_top. Both frames64.
Raw exception reservation512 at exception_top-512. User record DATA, kernel
record DATA+512. No alias, dynamic map, extra entry, or block descriptor.

MAIR0x44,TCR0x80a03020,TTBR0=TABLES,TTBR1=0,SCTLR0x30d80819,
reset_SCTLR0x00c50838,CPACR0. L1[1]=0x40207003,L2[1]=0x40208003;
other parent entries0. L3 indexes0..3 kernel RX;4 RO/XN;5 RW/XN;
6..8 RO/XN;9 user RX;256..263 kernel RW/XN;264 user RW/XN. Others0.
Flags excluding physical address: kernel RX0x0040000000000783,
kernel RO/XN0x0060000000000783,kernel RW/XN0x0060000000000703,
user RX0x00200000000007c3,user RW/XN0x0060000000000743.
AP/PXN/UXN are enforced by the actual stage-1 tables, not ELF flags.

```
veyra-user-boot 1
platform a53-qemu-9.2-user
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
suspend
return
end
```

Exact order, single forward physical-LF scan, R7 budgets/comments/literals.
seed u64, nzcv0..15,generation1..65534,stack_extent64..15872 aligned16.
Probes: none,kernel_stale,kernel_duplicate,kernel_bad_sp,kernel_bad_pc,
kernel_bad_pstate,kernel_bad_floor,user_stale,user_bad_sp,user_bad_pc,
user_bad_pstate,user_duplicate,user_kernel_read,user_text_write,user_stack_exec.
ExpectedUser(seed,nzcv,generation,stack_extent,probe) is immutable and external.
compile_source(text)->Artifact(elf,manifest,stats); verify_image;
verify_for_interface; execute(...,expected_interface,qemu,output_dir,timeout=10).
Independent oracle parse_source returns five header fields; evaluate returns
the source outcome and two final record byte strings.

## State and record contracts

Let S=seed, T=S XOR0x3333333333333333, P(s,i)=s XOR
(((i+1)*0x0101010101010101) mod2^64). At user syscall x0..x28,x30=P(S,i),
x29=user_top-16,SP=user_top-64,PSTATE=nzcv<<28 (EL0t,DAIF0).
User x28 is untrusted data, never kernel stack authority. At kernel suspension
x0..x27,x30=P(T,i),x28=kernel_floor,x29=initial_kernel_sp-16,
SP=initial_kernel_sp-64,PSTATE=((nzcv XOR15)<<28)|0x3c4.
Six user/kernel local u64s equal S/T XOR0xa5a5a5a5a5a5a5a5 respectively.
User TLS=(S XOR0x1111111111111111,S XOR0x2222222222222222);
kernel TLS uses T. Tuple order is TPIDR_EL0,TPIDRRO_EL0. User code writes only
TPIDR_EL0 and NZCV; TPIDRRO_EL0 is initialized/restored by EL1. FP/SIMD and
other unmodeled instructions remain excluded; CPACR.FPEN=0.

Raw and owned records share initialized fields x0..x30 at8*i,SP_EL0=248,
ELR=256,SPSR=264,ESR=272,TPIDR_EL0=280,TPIDRRO_EL0=288 (296 bytes).
Owned records size512; generation296,phase304,count312,token320,entered328.
Both initially generation=token=g, other bytes0. Phases Empty0,Pending1,
Consumed2. User entered stays0. Kernel entered transitions0->1 once at fresh
KernelEnter. It is not a resume token. Each record's token is consumed only
by its own return. Raw storage never grants a second right.

All entry GPRs are saved before scratch/MRS. User capture requires own Empty,
matching generation/token,count0 and exact user SP/ELR/SPSR/ESR. Copy296
initialized bytes then publish Pending. Fresh KernelEnter requires kernel
Empty,generation/token g,count0,entered0 and writes entered1. Release raw512
before entering EL1t so kernel SVC obtains a fresh raw record. Kernel capture
requires user Pending,generation/token g, kernel entered1 and own Empty/g/token/
count/ESR; it does not modify any user-record byte. Kernel resume consumes its
token/count/phase only after exact kernel SP/ELR/SPSR/x28/ESR validation.

Kernel completion masks DAIF and selects SPSel1 before accessing SP_EL0.
User return requires user Pending/g/token/count and exact user SP/ELR/SPSR/ESR,
plus kernel Consumed,count1,token0,entered1. It consumes only user token and
restores all31 user GPRs,SP,PC,PSTATE,TLS from initialized record memory.
No ordinary prologue follows restoring user x28. Completion SVC0x89 checks
both records consumed and its own raw SP/ELR/SPSR/ESR; it never replaces the
saved UserTrapFrame. All reject paths are terminal and retain owned records.

## Fixed anchors and shared emission vocabulary

Indexes are words relative to TEXT or USER. Constants normally use two chunks
(MOVZ low16,MOVK high16); `wide` means four chunks. `small` means MOVZ only.
MOV register is ORR alias, CMP is SUBS XZR, SP moves are ADD immediate.
Unmentioned words are NOP. TEXT fixed anchors:
entry0,enable_write48,after_enable50,mmu_live55,el0_entry256,
user_capture384,kernel_entry768,kernel_svc959,kernel_resume_first960,
kernel_resume_body961,kernel_ret968,kernel_done1024,kernel_capture1120,
user_return1536,finish_validate1792,user_fault1984,
report_return2304,report_reject2320,report_fault2336,unexpected2352,
park2384,code_end2386,vector_base3072. Vectors3072..3583; text4096 words.
USER anchors user_entry0,user_svc192,user_resume_first193,user_resume_body194,
user_ret201,user_done224,user_stop225; user page1024 words.
user_stack_target=user_low is a named non-executable fault target, not a callable.
Derived labels mark real save/publish/clobber/probe/validate/consume/restore/ERET
sites below. Both arrays are emitted directly; only typed branch fields patched.

### Bootstrap and user body

TEXT0..54 is R7 bootstrap with new addresses/controls. Guard branches3/9
target unexpected. At55: initial_user_sp->x9;MSR SP_EL0,x9;
user_entry->x9;MSR ELR,x9;small0->x9;MSR SPSR,x9;
wide user TLS->x9/MSR for TPIDR_EL0 then TPIDRRO_EL0;
small0->each x0..x30;user_done->x30;launch_user:ERET;B unexpected.
This initializes all user-visible GPR/TLS state before first EL0 instruction.

USER frame: STP x29,x30,[SP,#-16]!;ADD x29,SP,#0;SUB SP,SP,#48;
wide user canary->x9;STP x9,x9 at SP0/16/32;
wide user TPIDR->x9;MSR TPIDR_EL0,x9;
wide nzcv<<28->x9;MSR NZCV,x9;
wide P(S,i)->xi for i0..28 then30. This closed fixture does not use arbitrary
user x28 as a stack floor or claim the ordinary VEYRA user ABI.
Pad to190. For user_kernel_read/user_text_write materialize DATA/USER in x9;
otherwise two NOPs. At192: LDR x0,[x9] for user_kernel_read;
STR x0,[x9] for user_text_write;B user_stack_target for user_stack_exec;
otherwise SVC0x88. At193 SVC0x88 only for user_duplicate, else NOP.
194 MRS x9,TPIDR_EL0;195 MRS x10,TPIDRRO_EL0;
196..198 LDP x11,x12/x13,x14/x15,x16 from SP0/16/32;
199 ADD SP,x29,#0;200 LDP x29,x30,[SP],#16;201 RET x30.
At224 SVC0x89;225 B user_stop. User saved FP0,LR=user_done.

### Common raw save, checks and copies

`raw_save(prefix)` at EL1h: SUB SP,SP,#512;STP x0,x1 through x28,x29 at
SP0,16,..224;STR x30 at240. For (SP_EL0,248),(ELR,256),(SPSR,264),
(ESR,272),(TPIDR_EL0,280),(TPIDRRO_EL0,288): MRS x9;STR x9 at offset.
Derived prefix_raw_saved follows. `eq(base,offset,V)` is LDR x1;wide V->x2;
CMP x1,x2;B.NE report_reject. `small_eq` uses CMP immediate instead of x2.
`initial(base,phase)` is small_eq phase304,small g->x2;for296,320
LDR x1;CMP x1,x2;B.NE report_reject;small_eq count312,0.
`copy` is LDP x1,x2 from raw/SP offsets0,16,..272 and STP into x0 same
offset, then LDR/STR x1 at288;small1->x1;publish:STR x1 phase304.
`clobber` small0->x0..x30, exception_floor->x28;
MSR NZCV/SP_EL0/ELR/SPSR/TPIDR_EL0/TPIDRRO_EL0,xzr (six writes).
`consume` STR xzr token320;small2->x1;STR phase304;small1->x1;STR count312.
`restore(raw)` for offsets248,256,264,280,288: LDR x1 from x0;MSR paired
system register. MOV x30,x0;LDP x0,x1 through x28,x29 from x30;
LDR x30,[x30,#240];ADD SP,SP,#512 only if raw;ERET;B unexpected.
No branch/call/failure after consume and before the matching ERET.

### User capture and fresh kernel entry

At el0_entry256 raw_save(user). LDR x1,[SP,#272];constant0x56000088->x2;
CMP;B.EQ user_capture;constant0x56000089->x2;CMP;B.EQ finish_validate;
B user_fault. At user_capture384: DATA->x0;initial(x0,0);
eq(SP,248,user_top-64);eq(SP,256,user_resume_first);
eq(SP,264,nzcv<<28);eq(SP,272,0x56000088);copy(user_publish).
kernel_enter label: DATA+512->x3;initial(x3,0);small_eq(x3,328,0);
small1->x1;kernel_enter_commit:STR x1,[x3,#328].
small0->x0..x30;kernel_floor->x28;MSR NZCV,xzr;
initial_kernel_sp->x9;MSR SP_EL0,x9;kernel_entry->x9;MSR ELR,x9;
small0x3c4->x9;MSR SPSR,x9;wide kernel TLS->x9/MSR for both;
kernel_done->x30;ADD SP,SP,#512;enter_kernel_eret:ERET;B unexpected.

### Kernel body and capture

Kernel frame at768 is R7 frame: guarded64 against trusted x28, save FP/LR,
allocate48 more, six kernel canaries, kernel TLS, kernel NZCV, P(T,i) for
i0..27 then30. Pad959;SVC0x77. At960 SVC0x77 only for kernel_duplicate,
otherwise NOP.961/962 MRS TLS x9/x10;963..965 canary LDPs to x11..x16;
966 ADD SP,x29;967 LDP FP/LR post16;968 RET. Saved FP0,LR=kernel_done.
At1024: MSR DAIFSet,#15;MSR SPSel,#1;exception_floor->x28;B user_return.

At1120 raw_save(kernel). DATA->x3;small_eq(x3,304,1);small g->x2;
for296,320 LDR x1;CMP x1,x2;B.NE report_reject.
DATA+512->x0;initial(x0,0);small_eq(x0,328,1);eq(SP,272,0x56000077);
copy(kernel_publish);kernel_clobber:clobber;DATA+512->x0;
kernel_probe:wide V->x1;STR at offset below. kernel_validate:initial(x0,1);
eq(x0,248,initial_kernel_sp-64);eq(x0,256,kernel_resume_first);
eq(x0,264,((nzcv XOR15)<<28)|0x3c4);eq(x0,224,kernel_floor);
eq(x0,272,0x56000077);kernel_consume:consume;kernel_restore:restore(raw=true),
label kernel_resume_eret at ERET.
Kernel probe V/off: kernel_stale=(g+1,320),kernel_bad_sp=(kernel_top+16,248),
kernel_bad_pc=(kernel_resume_first+4,256),kernel_bad_pstate=(kernel_PSTATE|1,264),
kernel_bad_floor=(kernel_floor+16,224); all other probes=(g,320).

### User restore and completion

At1536 user_return:clobber;DATA->x0;user_probe:wide V->x1;STR at offset.
user_validate:initial(x0,1);eq(x0,248,user_top-64);
eq(x0,256,user_resume_first);eq(x0,264,nzcv<<28);eq(x0,272,0x56000088).
DATA+512->x3;small_eq at304=2,312=1,320=0,328=1, in that order.
user_consume:consume;user_restore:restore(raw=false),user_resume_eret at ERET.
User probes: user_stale=(g+1,320),user_bad_sp=(kernel_top,248),
user_bad_pc=(kernel_entry,256),user_bad_pstate=((nzcv<<28)|0x3c4,264);
all others=(g,320). User x28 is restored as saved data, never validated as a
kernel floor. Full saved origin/identity proof is independent of literal values.

At1792 finish_validate:DATA->x0;small_eq phase304=2;small g->x2;
LDR generation296;CMP x1,x2;B.NE reject;small_eq count312=1,token320=0;
DATA+512->x3;small_eq304=2,312=1,320=0,328=1;
eq(SP,248,user_top);eq(SP,256,user_stop);eq(SP,264,nzcv<<28);
eq(SP,272,0x56000089);B report_return.

At1984 user_fault: for the three permission probes use eq(SP,272,syndrome),
eq(SP,256,fault_pc),eq(SP,264,nzcv<<28);MRS x1,FAR;wide fault_address->x2;
CMP;B.NE report_reject;B report_fault. For all other probes B unexpected.
user_kernel_read:syndrome0x9200000f,fault_pc=user_svc,FAR=DATA.
user_text_write:syndrome0x9200004f,fault_pc=user_svc,FAR=USER.
user_stack_exec:syndrome0x8200000f,fault_pc=FAR=user_low.

Each report at2304/2320/2336 resets exception SP via exception_top->x9;
ADD SP,x9,#0 then R7 nine-instruction WRITE0/EXIT report recipe, exit0/1/2.
At2352 unexpected:MSR SPSel1;MRS ESR/ELR/FAR to x24/x25/x26;ADD x27,SP;
exception_top->x9;ADD SP,x9;report_exception label;report3. Terminal reset
does not reclaim task records/frames or imply resource cancellation.
2384 WFI;2385 B park. Vectors each B+31NOP:slot0 kernel_capture,
slot8 el0_entry,all others unexpected. RO four32-byte strings
`VEYRA-R8 RETURN\n`,`REJECT\n`,`FAULT\n`,`UNEXPECTED\n`; exit pairs at
192+16*n are(0x20026,n),n0..3. All other RO bytes0.

## Metadata, evidence and limits

Manifest exact format veyra-user-boot-1, platform as source, five interface
fields,labels,fixups,layout,controls,record;optional ignored operations/stats.
layout keys TEXT,RO,DATA,TABLES,USER,VECTOR,exception_low/top/floor,
kernel_low/top/floor,user_low/top,initial_kernel_sp,initial_user_sp,
text_size=16384,user_size=4096,elf_size=45056.
record keys size,sp,elr,spsr,esr,tpidr,tpidrro,generation,phase,count,token,entered
with offsets above. controls same names as R7. Labels exactly fixed and derived
names stated above. Fixups R7 schema, section text or user, offsets relative to
that section, every branch exactly one fixup. The final metadata list is sorted
by site_va (declared finalizer metadata work, with no source replay). Every numeric authority exact int;
signed exact bool; extra authority rejected.

Record flow must be driven by actual decoded operands and stores/loads, with
separate opaque user/kernel origins, initialized-field tracking, guard/phase
dependencies, and actual publish/consume/restore order. User record remains
unchanged through kernel capture/resume. A scripted parallel proof is not enough.
Verify all5120 instructions, whole ELF, all descriptors and records, and external
ExpectedUser before executing. No instruction/metadata from an unverified label
map grants a right. Pinned R5 QEMU launch is reused; userspace semihosting disabled.

Execution compares actual complete user/kernel contexts at respective resumed
instructions; observes actual SVC vector/ESR/ELR/SPSR and ERET mode/SP/PC;
checks first EL0 launch contains no inherited kernel GPR/TLS values, all completed
native memory effects and both frame canaries. Permission probes must fault
before load/store/execution completion; rejected operations cannot update shadow
memory or fabricate loaded values. A trace-reconstructed record is not an
independent hardware memory readback. Finite tests are not a soundness proof.

Expected outcome: none returns0 with one kernel+one user resume and both records
Consumed/count1/token0. kernel_* faults reject1 before kernel resume except
kernel_duplicate, which resumes once then rejects before overwriting its record.
User remains Pending in these cases. user_stale/bad_* reject1 after kernel resume,
before user resume; user_duplicate resumes both then rejects capture before user
record overwrite. Permission probes exit2 with both records Empty, unchanged
generation/token and kernel entered0. No permission probe reaches kernel body.

Oracle keys status,exit_code,kernel_resumes,user_resumes,user_phase,kernel_phase,
user_token_generation,kernel_token_generation,user_record,kernel_record
(512-byte hex each),kernel_entries,user_canary,kernel_canary,initial_kernel_sp.
Canary arrays six u64s; kernel_canary empty if kernel never entered.

Primary references: [Arm Exception Model1.3](https://documentation-service.arm.com/static/67ac57fb091bfc3e0a9479cc),
[Arm memory attributes](https://documentation-service.arm.com/static/63a43e333f28e5456434e18b),
[Cortex-A53 TRM DDI0500E](https://documentation-service.arm.com/static/5e9075f9c8052b1608761519),
and [pinned QEMU Arm implementation](https://github.com/qemu/qemu/tree/ae35f033b874c627d81d51070187fbf55f0bf1a7/target/arm).
