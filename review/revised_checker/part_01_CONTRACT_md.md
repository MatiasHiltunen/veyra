# R1 revised checker: native_owner/CONTRACT.md

Part 01; payload lines 1–238. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 13044; source SHA-256: `509bac516d23f703b8069dcb16ea1a93372e243b3033e362f0b85ba4b668f913`.

Payload encoding: utf-8; payload bytes in this part: 13044; payload SHA-256: `509bac516d23f703b8069dcb16ea1a93372e243b3033e362f0b85ba4b668f913`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
# Native ownership integration gate — shared contract v1

This contract is the only shared design input to separately implemented native
emitter and checker. The checker must not read/import the emitter or its encoding
tables. Existing `spike/checker.py` may supply its independent decoder/ELF parser;
existing `spike/emitter.py` may supply emission/encoding utilities to the emitter.

This is a closed, single-threaded, internal-ABI module, not a general allocator,
arbitrary VEYRA compiler, OS image, or proof of arbitrary raw input validity.

## Typed entry and provider representation

Arguments: x0=16-byte-aligned arena base A; x1=dynamic slot index I; x2=dynamic byte offset O.
I and O are arbitrary u64 values. The caller establishes the typed arena contract,
disjoint from image and stack, and the usual aligned stack/SP/x28/return state.
The checker exports this requirement rather than claiming to validate arbitrary
arena bytes. N is compile-time 1..8; K is compile-time 16..256, a multiple of16.

Arena layout:

* A+0: array-provider live flag (u64, initially1); A+8: release count (initially0).
* A+16: N slots, stride16; tag at+0 (0=Empty,1=Full), payload pointer at+8.
* After the slots: N provider blocks, each stride K+16. Each block has a live
  flag at+0, release count at+8, and a K-byte buffer at+16.

The entry resource is `Slots(A+16,N,K,empty_prefix=0)`. Each Full slot contains a
unique pointer to one of these buffer bases. Full buffers are fully initialized,
pairwise disjoint, and live=1/release_count=0. Other provider blocks are inactive
(live=0/release_count=0) and confer no owner. Empty payload bits are inactive.
All live buffer owners are accounted for in Full slots. Array metadata/cells,
provider headers and buffers are disjoint, resident Normal RAM, with no outside
observer or mutation. Every base+extent is representable without u64 wrapping.
The admitted platform permits unaligned ordinary scalar Normal-memory loads
(alignment checking for this access is disabled); O is a byte offset, not an
implicitly aligned index. Stack accesses still meet the selected SP alignment.
Unexpected synchronous/asynchronous faults are outside this first execution
contract. Boot/device/exception profiles cannot inherit it without admission.

Native release is logical provider retirement, not munmap: the admitted helper
sets the owner's associated live field to0 and increments its initially-zero
release count to1. The memory may remain mapped, but subsequent ordinary access
has no authority. The array provider can be released only after all slots are
proved Empty. Counting calls without this concrete store is not release.

Output: x0=read u64 value on success, otherwise0; x1=status (0 success,1 index
outside N,2 selected slot Empty,3 offset outside0..K-8); x2=number of buffer
owners retired. Array retirement is not included in x2. All nonterminal outcomes
retire every initial Full buffer and the array. Entry stack failure BRK#0x51
occurs before any frame/arena write and retains the incoming resource state.

## Source format

One source statement per line; comments start with #. Exactly one entry and two
closed generated helper implementations. Declarations/header precede the body.
Admission caps the entire input at 1,048,576 UTF-8 bytes and 16,384 physical
LF-delimited lines. Each physical line contains at most 16,384 Unicode characters,
including its newline when present. Comments and blank lines, including those
after `end`, count toward every applicable cap. Limits are checked while consuming
the existing forward iterator, without a preliminary source scan. The API accepts
an already allocated string; these caps do not bound the caller's allocation.
The initial source operation grammar is deliberately finite:

```
veyra-owner-spike 1
declare main slots N bytes K cleanup_credit 16 ceiling B
fn main
take
view
ptr
spill_view
spill_ptr
overwrite_offset U16
call_clobber
reload_view
reload_ptr
read
end_view
put
cleanup
return
end
```

This first front end enforces this typed operation order. It reads statements once
and emits at encounter, with only native fixups and current resource/value state.
It must reject missing/duplicated/out-of-order operations. N/K and overwrite
literal may vary; overwrite affects the old physical scalar register, not the
immutable offset version captured by Ptr. It is not a general expression grammar.

All entry routines use bank8 (x19..x26), guarded admission, and cleanup credit16.
Three 8-byte homes are allocated on spill encounter: view base at FP-72, view
length at FP-80, interior Ptr at FP-88. Final F=align16(16+64+24)=112, E=128.
The source header B is aligned16, E<=B<=1MiB; caller F+16<=B. F/E constants must
be fixed-width patched at closure. The initial helpers are credited(16), so every
call is justified by the retained16-byte headroom; helpers have no stack guard.

## Register roles and actual main instructions

x19=arena, x20=slot base, x21=extracted owner, x22=selected index,
x23=return value, x24=offset then outcome, x25=cleanup cursor, x26=release count.
x9=view base, x10=view length, x11=interior Ptr. x15..17 are scratch. x28 is
continuously reserved; x29 FP; x30 LR. x18/x27 are unused and unchanged.

Main starts with the existing scalar profile's exact bank8 guarded E/F prologue,
then MOV x19,x0; ADD x20,x19,#16; MOV x22,x1; MOV x24,x2;
MOVZ x23,#0; MOVZ x26,#0. Body recipes (all64-bit):

| Source op | Required decoded sequence / effect |
| --- | --- |
| take | CMP x22,#N; B.HS fail_index; ADD x15,x20,x22,LSL#4; LDR x16,[x15,#0]; CMP x16,#1; B.NE fail_empty; LDR x21,[x15,#8]; STR XZR,[x15,#0] |
| view | MOV x9,x21; MOVZ x10,#K. Open one read view anchor over the extracted fully initialized owner. |
| ptr | CMP x24,#(K-8); B.HI fail_offset; ADD x11,x21,x24. Bind immutable offset version. |
| spill_view | STUR x9,[x29,#-72]; STUR x10,[x29,#-80]. Distinct typed homes, matching view identity/epoch. |
| spill_ptr | STUR x11,[x29,#-88]. Preserve Ptr's immutable offset dependency. |
| overwrite_offset V | MOVZ x24,#V. Old offset version survives through the typed Ptr home. |
| call_clobber | BL clobber. Caller-saved value facts die; typed homes and rights remain. |
| reload_view | LDUR x9,[x29,#-72]; LDUR x10,[x29,#-80]. Reassemble only matching live pieces. |
| reload_ptr | LDUR x11,[x29,#-88]. Recover exact Ptr provenance, not new x24. |
| read | LDR x23,[x11,#0], width8, requiring live view, offset<=K-8, full initialization and nonwrap. |
| end_view | NOP. This priced proof-event marker weakens the view right and invalidates ALL dependent register/home facts, leaving bits inactive. No permission is invented by the marker. |
| put | ADD x15,x20,x22,LSL#4; STR x21,[x15,#8]; MOVZ x16,#1; STR x16,[x15,#0]; MOVZ x24,#0. The exact selected slot is known Empty from take and helper effects. Transfer owner on tag commit. |
| cleanup | The inductive loop below; all normal/failure paths enter its first instruction with closed Slots and no extracted owner. |
| return | MOV x0,x23; MOV x1,x24; MOV x2,x26; B epilogue. |

No call, extra incoming edge, or recoverable exit is allowed inside take/put's
open-slot commit interval. Loading payload bits before tag-clear does not create
a second owner. `end_view` cannot permit reloading inactive spilled pointers;
the native checker must track the weakening despite the NOP's machine semantics.

Cleanup actual sequence:

```
cleanup_entry: MOVZ x25,#0
loop:         CMP x25,#N
              B.HS finished
              ADD x15,x20,x25,LSL#4
              LDR x16,[x15,#0]
              CMP x16,#0
              B.EQ next
              LDR x21,[x15,#8]
              STR XZR,[x15,#0]
              MOV x0,x21
              BL release
              ADD x26,x26,#1
next:         ADD x25,x25,#1
              B loop
finished:     MOV x0,x20
              BL release
```

The checker proves ONE symbolic iteration with invariant `0<=i<=N`,
`Slots(a,N,K,m=i)`, no open cursor or outstanding extracted owner at the back
edge, and preserved context/credit. Both Empty and Full successors establish
prefix i+1. Release's effects cannot refill any slot. At i=N, array storage
release follows from the prefix proof. Executing/unrolling N inputs is not the
static proof rule. The current finite N limit bounds representation, not a hidden
source-body replay.

After the standard bank8 epilogue, emit cold failure blocks before stack_abort:

* fail_index: MOVZ x24,#1; MOVZ x23,#0; B cleanup_entry.
* fail_empty: MOVZ x24,#2; MOVZ x23,#0; B cleanup_entry.
* fail_offset: MOVZ x24,#3; MOVZ x23,#0; MOV x0,x21; BL release;
  ADD x26,x26,#1; B cleanup_entry. Its incoming local view is ended/invalidated
  by checked failure cleanup; no spill has been made on this edge.
* stack_abort: BRK #0x51.

Index/Empty failure owns unchanged Slots; offset failure owns Slots plus the
extracted owner and a local nonescaping view, and must discharge them in that
order before the common cleanup join. No failure may skip retirement.

## Helper bytes and contracts

Both helpers: STP x29,x30,[SP,#-16]!; ADD x29,SP,#0; BODY;
ADD SP,x29,#0; LDP x29,x30,[SP],#16; RET x30.

clobber BODY: MOVZ xr,#(0xC000+r) for r=0..17, in order. Effects only its own
16-byte frame; preserves bank8,x18,x27,x28 and all arena bytes. No allocation.

release BODY: SUB x15,x0,#16; STR XZR,[x15,#0]; LDR x16,[x15,#8];
ADD x16,x16,#1; STR x16,[x15,#8]; MOVZ x0,#0.
Precondition: unique owned region with its associated live=1/count=0 provider
header, no active views; or closed all-empty Slots owning the array provider.
The concrete field stores establish retired state; caller's owner and dependent
facts become inactive. Release preserves all arena bytes outside that header,
so loop prefix and other owners survive. Metadata mutation alone cannot grant
this contract: checker must validate every helper instruction and actual call.

## ELF, manifest and API

Reuse the scalar closed ELF64 ET_DYN two-segment representation (RO headers,
RX text at4096), no relative tables in this module. Entry main, then clobber,
then release, consecutive, no unexplained code/data. No writable image segment.

`compile_source(text)->Artifact(elf,manifest,stats)` from native_owner/emitter.py.
`verify_image(elf,manifest)->dict` from native_owner/checker.py.

Manifest: `format=veyra-owner-spike-1`, `N`, `K`, `B`, `F`, `E`, `entry=4096`,
`text_rva=4096`, `text_size`, `ro_size=176`, `functions` list with name/start/end,
`labels` mapping every named block (including body operation names) to RVAs,
`homes` mapping view_base/view_length/ptr to positive FP distances,
`fixups` using the scalar typed-fixup schema, `operations` untrusted PC/debug
proposals, and `stats`. Function names exactly main,clobber,release.

The checker must decode final bytes itself, reconstruct every control edge and
typed transfer, validate frame/fixup/metadata consistency and helper effects,
and export the typed entry precondition. Native bytes and validated local rules
supply proof evidence; source annotations/hashes/operation names do not.

Every numeric authority field is an exact integer (`type(value) is int` in the
Python prototype), including frame/layout values, homes, labels, function extents
and all numeric fixup fields. Boolean and floating-point equality do not satisfy
integer admission. `fixups[*].signed` is exactly Boolean; a frame fixup's absent
target RVA is `null`. `operations` and `stats` remain nonauthoritative and unused
by checking. RX file and memory extents are equal and no extra file tail is admitted.

`verify_image` establishes internal agreement with the exported N/K/B contract.
It does not authenticate that this is a particular caller's intended interface.
`admission.ExpectedInterface(N,K,B)` and
`verify_for_interface(elf,manifest,expected)` add that independent caller binding.
B is a checked exported upper bound; it need not appear as a machine immediate.
Expected values must come from the caller/build interface, not be copied from
untrusted candidate metadata.

Normal `execution.execute` requires native verification before constructing the
emulator, binds arena N/K to the verified interface, and uses copied, immutable
label/function maps returned by the verifier. Supplying `expected_interface`
also pins B; omitting it leaves B explicitly unpinned for compatibility with the
original review script. `execute_rejected_probe` is a separate diagnostic API:
it requires a checker-rejected candidate plus a verified, caller-pinned reference,
and uses only the reference's shadow event map. A diagnostic probe cannot grant
ordinary execution admission. See `ADMISSION.md` for precise API examples.

The independent source/resource evaluator and external execution harness must
check final live flags, release counts, empty tags, return values and lifetime
accesses. Invalid starting arenas are rejected by entry admission in the harness
and classified OUTSIDE the typed precondition, not falsely reported as native
dynamic-input validation. No timing or general OS assurance follows.
<!-- PAYLOAD END -->
````
