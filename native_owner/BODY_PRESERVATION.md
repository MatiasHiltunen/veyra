# Bounded decoded body preservation audit

`body_preservation.py` checks the actual native body from `body_start` to the
first instruction of `cleanup_entry`. It compares that execution with a separate
source transition and observes intermediate ownership, view, pointer and stack
home obligations. This is the R3 bounded preservation gate following R2's cleanup
gate. Production emission, verification and execution admission are unchanged.

Run the complete gate with:

```sh
python native_owner/body_preservation_tests.py
```

The command writes `native_owner/results/body_preservation.json` by default;
`--report PATH` selects another output. The report includes the exact finite
domain, actual instruction coverage, reference and implementation hashes,
candidate mutation witnesses, positive equivalence controls, authority-boundary
regressions and explicit limitations. Any failed unittest makes the command exit
nonzero. Only the Python standard library is needed.

## Scope and implementation separation

The source rule `source_body_step` chooses its outcome from the immutable entry
index, selected tag and byte offset. It does not execute instructions, consult
native observer state, consume a checker conclusion about the body, or derive
its expected status from the path the candidate happened to take.

The native side subclasses the small instruction interpreter in
`cleanup_preservation.py`. That shared R2 engine supplies decoded integer
arithmetic, NZCV and branch evaluation, register operations, memory instruction
dispatch, actual BL/LR/RET execution, helper frame/context restoration and the
continuous x28 check. R3 supplies a different entry state, memory access policy,
resource observer and endpoint. R2's cleanup-specific lifetime observer is
disabled on this subclass; R3's body observer is mandatory. R2 code and its
cleanup API are unchanged.

Reference admission calls the production verifier once to freeze a known
interface/layout. Execution never calls `verify_image`, `NativeFlow`, or
`helper_effect`, and does not import an emitter or source evaluator. BL follows
the actual decoded target and runs the actual helper instructions, including
their stack saves, integer operations, memory accesses, restore and RET. A
helper's name or entry address cannot establish a clobber or a retirement.

An accepted `Reference` contains immutable N/K/B/F, labels, function extents and
the ELF load layout. A `Candidate` independently decodes bytes under that frozen
reference and verifies that the load layout and entry agree. It accepts no new
manifest and does not admit those candidate instructions with the production
checker. Rejected production candidates can therefore exercise this diagnostic
oracle without being filtered out before the relevant bytes run. An audit pass
never grants ordinary image or execution admission.

## Entry premise and source outcomes

Execution starts immediately after the accepted reference's exact guarded
prologue, at `body_start`. The caller's typed `Slots` resource, initialized Full
buffers, unique owner accounting, disjoint representable nonwrapping regions,
Normal-memory unaligned-load support and nonfaulting single-threaded execution
remain premises from `CONTRACT.md`.

Only genuine post-prologue values are seeded:

- x0 is the symbolic array arena base; x1 and x2 are the concrete audited u64 I
  and O. x15 is F−16, x16 is the body SP, and x29 is the established FP.
- SP is the stable allocated body SP with 16 bytes of retained helper credit.
  The saved FP/LR and eight saved bank words contain their corresponding incoming
  symbolic identities. Main homes begin uninitialized.
- Other registers retain independent opaque incoming values. In particular,
  x19/x20 are not seeded with arena/slot roles, and x23/x24/x26 are not seeded
  with result/status/count values. Actual setup instructions must establish them.

The selected slot, when I<N, has its supplied tag. A selected Full slot contains
the base of a distinct live initialized symbolic provider. Its physical provider
ordinal is not equated with the selected slot index. Unselected cells and their
unique owned providers remain a typed symbolic frame. They are not enumerated
as occupancy patterns or concrete pointer permutations. For I>=N there is no
selected slot; the API tag field does not confer any resource or affect the
source outcome.

The independent source rule has these four outcomes:

| Entry condition | Required cleanup-join result/status/count | Source memory effect before cleanup |
| --- | --- | --- |
| I>=N | 0 / 1 / 0 | All arena state unchanged |
| I<N and selected tag Empty | 0 / 2 / 0 | All arena state unchanged |
| I<N, Full, O>K−8 | 0 / 3 / 1 | Selected tag becomes Empty; selected provider live/count becomes 0/1 |
| I<N, Full, 0<=O<=K−8 | Entry bytes O through O+7 / 0 / 0 | Take and put restore the original Full slot; provider stays live; the three physical spill words retain their original view base, K and original-O pointer bits |

All joins require actual x19=A, x20=A+16, x22=I, preserved x18/x25/x27/x28,
the established FP/SP, the appropriate x23/x24/x26, closed Slots, no open commit,
no extracted owner, no live view and no active dependent home. The retirement
ledger must agree with the actual count. The array provider has not been retired
at this boundary. Cleanup itself is the next, separate R2 obligation.

## Exact finite domain

The gate covers every N from 1 through 8 and every K from 16 through 256 in
steps of 16: 128 shapes, using B=128 in the test fixtures. For each shape:

| Obligation | Concrete I/O/tag inputs | Total across 128 shapes |
| --- | --- | ---: |
| Success | Every I in 0..N−1, every byte O in 0..K−8, tag1 | 74,304 |
| Empty failure | Every I in 0..N−1, tag0, O in {0,1,K−8,K−7,K,2^63,2^64−1} | 4,032 |
| Offset failure | Every I in 0..N−1, tag1, O in {K−7,K−1,K,K+1,2^63−1,2^63,2^64−1} | 4,032 |
| Index failure | I in {N,N+1,2^63−1,2^63,2^64−1}, O in {0,K−8,K−7,K,2^63,2^64−1}; tag field fixed1 and ignored | 3,840 |
| **Total** | **Explicit finite input envelope** | **86,208** |

The successful cases include 9,792 aligned and 64,512 unaligned eight-byte
reads. Case fields must be exact Python integers: bools, floats, negative
values, values above u64 and tags outside {0,1} reject before execution.

This is exhaustive coverage of the listed finite envelope. Valid selected
indices and valid offsets are exhausted; invalid u64 values are sampled at the
listed boundaries. This does **not** establish a theorem about every one of the
2^64 possible I/O values, every arena, every native mutation, or arbitrary N/K.
Opaque incoming words and initialized buffer bytes are symbolic parameters,
so these scalar samples are not merely numerical test-buffer patterns.

## Symbolic bytes and immutable snapshots

Array fields, provider headers and stack homes are aligned eight-byte cells.
The provider buffer is byte-addressed. A native eight-byte load at displacement
O returns an immutable `ByteWord` containing the little-endian concatenation of
eight independent u8 variables named for entry bytes O through O+7. Overlapping
loads share exactly the byte variables for their overlapping positions. Native
addressing and source byte concatenation are computed separately; the source
rule does not call the native buffer-read routine.

This is an expression model over arbitrary initialized byte assignments. A
different offset gives a different expression even though some particular byte
assignments could happen to produce equal numeric words. A symbolic mismatch
therefore fails the universal correspondence obligation; it does not assert
that every byte assignment is a concrete counterexample. No sampled byte pattern,
aligned-word rounding or invented zero-filled data establishes a read result.

The native model only copies these words. Arithmetic or branch decisions that
need to inspect their opaque numeric bits are outside the modeled instruction
domain and fail closed. Buffer writes are forbidden by the read-only view
contract. Thus the original byte snapshot stays immutable. Entry, expected and
native dictionaries are separately copied; frozen byte/version/right objects
can safely be shared. Native execution cannot update the source's expected
snapshot or silently retarget an earlier captured offset.

The comparison checks all modeled words written by either side, including the
main frame and the physical spill bits that remain after their authority ends.
Only the deallocated private helper scratch frame at SP−16..SP is excluded from
final word equality. Every external read/write address must belong to the
source outcome's footprint. Loads into XZR still perform and check an access.

## Actual instructions, authority and typed homes

The observer keeps machine bits separate from immutable scalar versions and
resource tokens. I and O start as distinct versions. Actual MOV copies carry
the same version; a MOVZ overwrite creates different bits without inheriting
that version even when its immediate happens to equal the old numeric value.
Unsigned guard evidence is refined from actual SUB comparisons, decoded
condition codes and the actually selected edge. A slot address requires the
bounded original I and actual stride; a Ptr requires the bounded original O.

A tag read opens a cursor. The actual comparison/branch must establish its
Full alternative before payload access. Loading that payload creates inactive
candidate bits. Only the actual matching zero-tag store transfers the unique
owner out of the selected slot. Calls cannot cross the unfinished interval.
The owner authorizes view construction only when it is live, initialized and
already extracted by that store.

The actual view-copy operand and extent-producing instruction establish a
base piece and a K-byte length piece with one owner/epoch identity. Ptr formation
uses the actual owner operand and captures the immutable entry O version.
Pointer bits alone never substitute for this authority. Matching reconstructed
base/length pieces may be in any registers; they are not tied to x9/x10 names.
The read's actual address register must contain the matching live Ptr token.

The three homes have the fixed roles and FP distances in the admitted source
contract: base at −72, length at −80, Ptr at −88. Stores check the actual source
token and destination home role. Loads require a previously initialized,
currently live token of that role and preserve its exact owner, epoch and
captured offset. A copied Ptr into any register still refers to the same
immutable offset; overwriting physical x24 cannot update it. Equal pointer bits
from a base home at O=0 do not make that home a Ptr home.

These home-role and immutable-version conditions are conservative authority
requirements of this bounded source contract. A rejection of an equal-bit
wrong-role/version candidate is recorded as an authority-boundary regression,
not advertised as a distinct concrete memory or output counterexample.

Every actual register write removes the overwritten token unless the decoded
operation independently carries a justified copy or typed reload. Consequently
the real clobber helper destroys its caller-saved tokens, and actual reloads
must reconstruct them. Helpers cannot write caller homes or read their own
uninitialized frame words. Actual RET must restore its real LR, SP, FP and
callee-preserved bits. These obligations come from executing helper bytes, not
from treating a call named `clobber` as an abstract operation.

Putting an owner back requires the exact selected Empty slot, no active view,
and no active dependent home. The payload store stages inactive bits; the
following tag1 store transfers ownership back into Slots. It invalidates all
extracted-owner aliases. Header accesses require actual address provenance
derived from the extracted owner and ended views. Retirement is recorded only
after actual stores establish live0/count1, and all owner-dependent tokens are
invalidated. Later ordinary buffer/header access cannot reuse still-mapped bits
as authority.

## Explicit frozen proof-event boundary

Native AArch64 NOP does not encode ownership. This audit therefore retains the
following source/native proof-event mapping from the accepted reference. It is
a stated annotation boundary, not an ISA fact or a mechanized derivation from
arbitrary machine code:

- The frozen view-copy and extent positions select view construction. Actual
  opcode operands must already establish an extracted initialized owner and
  the exact extent K. Reaching those PCs cannot create ownership or initialize
  memory. Other ordinary moves merely copy existing bits/tokens.
- At the frozen `end_view` position the candidate instruction must actually
  decode as NOP. The event requires an already established live view and only
  weakens it. Every matching dependent register, home and helper-frame token
  becomes inactive; physical bits remain unchanged. The owner itself survives
  for put. A skipped event leaves the view live and makes put fail.
- At the frozen `fail_offset` position the actual incoming conditional edge
  must be the offset-guard edge, with evidence about original O>K−8. The
  selected slot must actually be Empty, its owner extracted, its local view
  established, and no Ptr/home escaped. Only then is that local view weakened.
  The event does not set status/count, clear a tag or retire a provider. All
  those native effects must execute afterwards.

Candidate labels/debug metadata cannot move these events. A replacement of the
NOP fails the explicit proof-event protocol. Separate regressions preserve the
genuine NOP, then actually reload an expired home or read via an expired Ptr;
those fail at the stale access. They demonstrate lifetime observation beyond
merely noticing a changed marker opcode.

A coordinated diagnostic keeps that NOP, performs an expired Ptr read into XZR,
and then completes the original put. It reaches the expected final machine
state only in a test-local subclass that suppresses that one lifetime check.
The public audit rejects the actual read. A separate injected native-model bug
rounds an unaligned read down; the source oracle detects the wrong byte result.
Neither diagnostic weakens the public API or counts as production admission.

## Witnesses, controls and limits

`audit_case(candidate, Case(I,O,tag))` returns the independently selected outcome,
instruction count, visited PCs and observed cleanup-join values/resource state.
`audit_candidate` aggregates the finite envelope. `AuditFailure.witness` records
the candidate hash, case, actual PC, executed-instruction count and recent trace.
Semantic failures use `correspondence`, `memory_contract` or `control`; decoder
failures, invalid API inputs and unsupported symbolic operations remain distinct.
The 160-instruction limit is a finite audit bound, not a proof of nontermination.

Tests exercise actual-byte mutations of guards, operands, spill/reload homes,
view/Ptr lifetimes, take/put commit order, calls, helper frame/context, provider
stores, initialization, result/status/count and cleanup entry. Positive controls
include changed irrelevant overwrite literals, equivalent encodings/addressing,
and paired view-piece reload swaps that retain both matching pieces. A
production-template rejection of a positive control does not prevent this
behavioral audit from passing it. Neither result grants production admission.

Trusted components remain the existing decoder/ELF parser, shared R2 scalar ISA
semantics, R3 source transition and observer, typed entry/prologue premises,
region abstraction and explicit proof-event mapping. Hashes identify these
implementations and reference-admission dependencies; hashes are provenance,
not correctness proofs. No refinement from arbitrary numeric addresses to the
symbolic region model is established. Main prologue/epilogue execution, cleanup
induction, arbitrary programs, faults, concurrency, weak memory, hardware and OS
admission remain separate obligations. Candidate changes outside the visited
body/cold/helper instructions are outside this result. The complete independent
execution and decoder evidence remains necessary alongside R2 and R3.
