# R1 revised checker: native_owner/CHECKER.md

Part 02; payload lines 1–294. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 16928; source SHA-256: `f78d66a04e3be3c7997a80567169770764f9221c0b7e2d5dc6fd7d92a4a725f3`.

Payload encoding: utf-8; payload bytes in this part: 16463; payload SHA-256: `26b5b9a55663ac880a02a64edd00aa826a0d5c9cd62ae595e25f0b863337313f`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
# Native ownership checker: decoded instructions and resource flow

## Scope and implementation separation

`checker.py` and `native_flow.py` verify the closed native module in
`CONTRACT.md`. Neither imports an emitter, an encoding table, a source parser,
or the source/resource oracle. The separately implemented `spike/checker.py`
supplies the scalar A64 decoder and ELF parser. This dependency remains part of
the checker trust boundary and is included in the integration evidence hashes.

This revision replaces the old `OwnershipState`/`FrontierIteration` postscript.
There is no second, standalone ownership simulation that assumes the intended
source operation sequence happened. `NativeFlow.transfer` receives each decoded
`Instruction`, reads the actual source register facts, updates the actual
destination register/home, and follows the instruction's actual successors.
`helper_effect` separately executes each decoded helper from symbolic register,
stack and provider-field inputs to derive its effects.

The module still has one fixed operation order, two closed helpers, one provider
representation, and one cleanup loop. A final template check deliberately rejects
other programs even if the limited abstract interpreter can establish their
local safety. This is **not a mechanized proof of checker soundness, ISA
correspondence, language preservation, or arbitrary native-code safety**. There
is no optimizing IR, source replay, general allocator, concurrency model,
exception recovery, or OS entry adapter.

## Verification order and authority

The public API remains:

```python
verify_image(elf: bytes, manifest: dict) -> dict
```

Verification uses these stages:

1. Parse the final ELF, check its closed two-segment layout, decode all text,
   and validate the types of every authoritative manifest integer.
2. Walk the closed instruction layout to reconstruct block and function positions.
   Check the exact main guarded prologue, main epilogue, abort instruction, and
   helper entry/return scaffolds. Reconcile F/E, homes, function extents and
   proposed labels. **Defer body and helper-body opcode/operand checks, body edge
   resolution, and final fixup consistency until after semantic execution.**
3. Derive helper effects from their actual decoded instructions. Interpret the
   main body along actual CFG edges and check all four real cleanup entries.
4. Check the actual cleanup initialization, then discharge the Empty and Full
   back edges and the array-release exit of one symbolic iteration.
5. Check every deferred closed-template instruction and edge, then reconcile
   all final typed patch fields with their actual decoded values and targets.

An accepted result therefore requires both decoded semantic flow and the exact
closed profile. Resource mutants such as crossed spill homes and a call before
its slot tag clear fail in stage 3 or 4 through `verify_image`, before the
corresponding template mismatch is checked. These failures have
`rejection_stage="semantic_flow"`; other rejections have
`rejection_stage="profile"`. This distinction is regression evidence, not a
claim that every possible byte mutation must fail in the semantic stage.

`operations` and `stats` are unused debug data. No debug record chooses a transfer
or supplies an ownership fact. Proposed labels are compared with the positions
reconstructed from the closed native layout. The interpreter consults those
reconstructed positions for the admitted view-opening/weakening events and
induction boundaries; control flow still comes from actual decoded targets.

The ELF loader already rejects differing segment file/memory extents and trailing
file bytes. The local ownership verifier also explicitly checks
`RX.memsz == RX.filesz` for readability. There is no uninitialized executable tail.

Every authoritative manifest number requires `type(value) is int`. This includes
N/K/B/F/E, header coordinates and sizes, all home and label values, every function
start/end, and each fixup offset/site/mask/scale/min/max/value and non-null target
RVA. Equality-compatible floats and bools cannot satisfy those checks. `signed`
requires an actual bool. Null target RVAs belong only to the non-address scalar
patches and are reconciled with the resolved patch schema.

## Accepted evidence and interface meaning

Accepted results retain `decoded_constants`, `frame`, `labels`, and `functions`
for the admission layer, plus:

- `typed_entry_precondition`: the caller's typed arena and machine assumptions.
- `typed_transfers`: actual normal, index-failure, Empty-failure and offset-failure
  paths, their operand-derived events, and their checked cleanup contexts.
- `helpers`: derived register clobbers, preserved registers, final register
  expressions, actual memory accesses, reads/writes, and retirement effects.
- `semantic_flow`: visited instruction PCs, actual conditional/unconditional
  edges, the entry-scaffold premise, and the cleanup context obligations.
- `symbolic_cleanup`: all four base obligations, one Empty successor, one Full
  successor, the actual exit, and the preserved count/index relation.

All 12 frozen fixtures have 134 instructions and 20 patch sites. Coverage and
operand checks establish this closed layout; the counts alone establish nothing
about ownership.

Self-consistency under the candidate's decoded N/K/B does not establish that it
implements a particular caller's intended interface. The separate admission
layer binds an independently supplied expected interface to the verified
contract. The raw verifier continues to accept any internally valid member of
the declared closed family; it does not guess the intended source or interface.

## Entry cutpoint and machine context

The caller supplies 16-byte-aligned A, a typed `Slots(A+16,N,K,empty_prefix=0)`
resource, arbitrary u64 index I and byte offset O, an aligned mapped stack, a
trusted x28 floor, and initialized caller FP/LR/preserved registers. The exact
prologue checks establish that:

- Both unsigned stack guards branch to the frame-free `BRK #0x51` on failure.
- F/E are the decoded fixed-width values 112/128; E supplies the retained
  16-byte helper credit and the declared ceiling covers F+16.
- FP/LR and bank8 are saved before the body, FP is incoming SP−16, and the stable
  body SP is incoming SP−F.
- The three disjoint typed homes are below the saved bank, inside the frame:
  FP−72 view base, FP−80 view length, and FP−88 Ptr.

Only these established prologue facts seed `run_to_joins`. It seeds the input
argument registers and incoming preserved-register identities; it **does not**
assume x19 is the arena, x20 is the slot base, x23 is a result, x24 is a status,
or x26 is zero. The actual body MOV/ADD/MOVZ instructions must establish those
facts. A changed initialization cannot be repaired by an unconditional cleanup
state reset.

At every real cleanup join the interpreter checks actual x19=A, x20=A+16,
FP/SP/x28 and retained credit, x18/x27, x23's successful read or failure zero,
x24's corresponding status, and x26 equal to the number of already retired
buffers. That last count is zero on normal/index/Empty paths and one on the
offset-failure path. Closed Slots, no open cursor, no owner, no active view, and
no active dependent home are also required.

The typed arena premise includes tag values in {0,1}, exactly one unique live
initialized buffer per Full slot, associated live=1/count=0 headers, and no
unaccounted live owners. Slot cells, provider headers, buffers, image, and stack
are disjoint as specified, and all extents are representable without wrapping.
Normal memory remains resident and nonfaulting, ordinary unaligned buffer loads
are enabled, and there is no outside observer or mutation. None of these input
arena conditions is inferred from arbitrary raw bytes. The execution admission
layer classifies invalid arenas as outside the typed precondition.

## Operand-driven values, homes and ownership

Immutable `Term` and `Fact` values carry identity, ranges, owner/anchor identity,
extent and the captured offset fact. Physical registers and home offsets are
mutable locations containing those facts. The original offset is `O@entry`; its
bounded value is captured when the actual Ptr ADD executes. Later overwriting
x24 changes that register's fact, not the Ptr's immutable dependency.

A slot address requires the actual base to be the slot-base fact, the actual
index to be bounded below N, and the decoded shift to be four. Its tag load opens
a cursor. The decoded comparison/branch refines the tag sum to Empty or Full.
Empty folds the cursor without a payload owner. Full permits a payload load,
which creates an **inactive candidate** in the actual destination register.
Only the matching actual zero-tag store transfers the unique owner from that
slot, marks it Empty, and closes the cursor. A BL while the cursor/candidate or
put commit remains open is rejected.

View opening requires the decoded source register already to contain the live
initialized owner. The length instruction must establish its full extent. The
Ptr ADD must use that owner and the bounded original offset. STUR derives its
home from the actual FP base and displacement and checks the value's role against
that home. LDUR derives its destination and home from its own operands and cannot
load an inactive or uninitialized home. At the native read, the actual address
must be a live Ptr with its original bounded offset, and matching live base and
length pieces must have been reconstructed in registers.

The checked NOP position weakens an already established view; it supplies no new
permission and does not change machine bits. It invalidates every dependent
register and home fact. The subsequent payload store requires the exact selected
Empty slot and unique owner with no remaining active view. The following tag=1
store moves that owner back into Slots. Offset failure has a separate checked
cutpoint: the decoded incoming edge must establish O>K−8, the extracted owner,
a local view, and no escaped home or Ptr before that view is weakened.

## Derived helper effects and calls

`helper_effect` starts every helper with distinct symbolic input registers and
symbolic provider live/count fields. It executes actual decoded arithmetic,
register moves, memory accesses, stack save/restore and RET. Each address must
refer to the allocated helper frame or the two associated provider-header fields.
Every load is recorded, including a load whose destination is XZR. Final register
values are compared with symbolic inputs to derive clobbers and preservation;
FP/LR/SP restoration and preservation of bank/floor/reserved context are checked.

For `clobber`, the resulting external read/write sets are empty and the actual
MOVZ instructions produce clobbers x0–x17. For `release`, the decoded instructions
must derive the final expressions:

```text
[owned_base−16] = 0
[owned_base−8]  = provider_count + 1
```

There must be exactly the count read and the two header writes. The effects are
not assigned merely because the helper is named `release`. A missing live store,
changed load/store address, increment by two, or changed preservation set cannot
inherit the retirement contract.

At BL, the actual target selects the derived helper summary. The actual x0 value
must supply the unique owner with live=1/count=0 and no active view, or the slot
base with a proved all-Empty prefix. The precondition makes the derived count
expression equal one without overflow. Helper stores are confined to the
associated header, so typed disjointness preserves slot cells and other owners.
Changed registers receive the derived constants or lose their old facts. Stack
homes survive only because the actual helper memory effects are disjoint from
those caller homes. The caller's LR also receives the actual BL return address.

## Cleanup induction from the actual CFG

After checking each of the four cleanup joins, the interpreter executes the
actual cleanup initialization and proves x25=0, prefix=0, and x26=prior_retired.
These are the base obligations for the induction hypothesis:

```text
0 <= i <= N
Slots has an Empty prefix [0,i)
x25 = i
x26 = c = number of buffer retirements
0 <= c and c <= i+1
no open cursor, extracted owner, active view, or active typed home
arena/slot/frame context and the joined result/status remain unchanged
```

The joined result/status are abstract values justified by the already checked
path-specific values. The induction hypothesis is accepted only if both actual
back edges and the actual exit are discharged. It is not applied to an arbitrary
incoming machine state or used to repair an invalid base.

The actual loop compare and branch give i<N on the iteration path, and i=N on
the exit path using the invariant's upper bound. The actual tag branch yields:

1. **Empty:** fold the current Empty cursor; no owner or release is produced.
2. **Full:** load the inactive candidate, clear its actual tag, close the cursor,
   pass its actual owner to release, and perform the actual x26 increment.

Both paths must reach the actual back edge with x25=i+1, current cell i Empty,
closed Slots and no outstanding rights. Only then can that current-Empty fact
extend the prefix to i+1. The actual count expression must equal the retirement
ledger: c on Empty, c+1 on Full. The result/status and arena/frame context must
still match the hypothesis.

The count bound is deliberately relational and conservative. For d in {0,1},

```text
c+d <= i+1+d <= (i+1)+1
```

so `count' <= index'+1` is preserved. On a Full successor, i<N gives an old count
upper bound N and the actual increment gives upper bound N+1. **The incremented
interval is never reset to [0,N].** Since N<=8 this arithmetic cannot wrap. The
retirement ledger and unique-owner/prefix accounting establish what x2 counts;
the numeric interval need not be the tight final cardinality bound.

The exit's i=N and prefix=i justify the actual array-provider call. Array
retirement does not increment the buffer ledger. The decoded return MOVs must
place the preserved result/status and actual buffer count in x0/x1/x2 before the
checked standard epilogue. No occupancy pattern or N concrete slots is unrolled
by this static proof rule.

## Tests and limits of evidence

Run:

```sh
python -m unittest discover -s native_owner -p checker_tests.py -v
python native_owner/checker.py native_owner/examples/generated/n4_k64.elf \
  native_owner/examples/generated/n4_k64.manifest.json
```

The checker-specific suite has **25 unittest methods**, including 21 literal
instruction fixtures and acceptance of all 12 frozen images. All 22 original
native mutations now assert rejection specifically in the semantic stage.
Additional final-byte tests cover crossed homes, stale reload after weakening,
changed helper targets with coordinated fixups, wrong initial and failure context,
wrong cleanup counters/base/index increments, wrong return registers, helper
preservation, and provider accesses discarded into XZR. The release-before-clear
test rotates actual instructions and moves/recomputes the actual call fixup, so a
stale metadata record cannot be the reason it is rejected.

The type regression enumerates **205 authoritative integer locations** in the
n4/k64 manifest, replacing each independently with an equality-compatible float
and a bool. It also checks bool-only signedness, nullable targets, arbitrary
unused debug values, unequal RX memory/file sizes and trailing ELF bytes.

Tests exercise `verify_image` on final bytes and metadata. The old tests that
manually constructed independent ownership objects were removed. The literal
instruction fields remain independent of emitter encoding helpers. Their
revision-specific reference sources are the
[Arm 2025-03 A64 ISA](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85),
[Arm 2025-09 A64 ISA](https://documentation-service.arm.com/static/68da52dfbd7cab51328c0622),
[data-processing register encoding index](https://support.arm.com/documentation/ddi0602/2025-09/Index-by-Encoding/Data-Processing----Register),
and [ELF gABI loading specification](https://gabi.xinuos.com/elf/08-pheader.html).
The [Arm AArch64 memory model guide](https://documentation-service.arm.com/static/6298a839b334256d9ea8af70)
discusses the Normal-memory/alignment-control distinction; the admitted platform
premise is stated explicitly in `CONTRACT.md`.

<!-- PAYLOAD END -->
````
