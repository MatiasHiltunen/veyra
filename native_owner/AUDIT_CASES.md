> Historical internal audit of the published pre-review checkpoint. R1 findings, fixes and executed results are in `../REVIEW_RESPONSE.md`, `../EXECUTION_REPORT.md` and the current checker/admission tests.

# Native ownership gate: adversarial contract review

This is a read-only review of the shared `CONTRACT.md`, the preceding scalar
format and the abstract H0/H1 kernel. The reviewer did not read the new emitter
or checker implementations. These are proposed obligations and test cases, not
claims that the tests have already passed.

## Contract assessment

The fixed arena representation is adequate for this restricted integration gate.
It makes provider retirement concrete, supports nonidentity slot-to-buffer
bindings, and states the caller's typed-entry responsibility. The release helper
uses the owner-associated header at pointer minus16; the same operation on the
slot-array base reaches the separately owned array provider. These addresses are
sound only under the exported association and nonwrapping/disjointness premises.

No immediate contradiction was found in the selected take/view/spill/put/cleanup
ownership path. This is not a preservation proof. The actual checker must derive
the following facts from decoded instructions and validated contracts.

### Initial machine premise, now resolved

O is a byte offset and may be unaligned, while `read` is a 64-bit LDR. Pin an
execution environment that permits these Normal-RAM scalar unaligned accesses,
including the relevant alignment-check state, or add an alignment condition and
matching source semantics. Otherwise an alignment fault is an unmodeled exit
from an operation whose nonterminal paths promise cleanup. If unaligned reads
are admitted, exercise every valid byte offset rather than only multiples of8.
The current contract now explicitly requires a 16-byte-aligned arena and an
environment with ordinary unaligned Normal-memory loads enabled; the ambiguity
identified in this initial review is resolved.

## Native proof obligations that templates must discharge

1. **Entry facts are a contract.** The checker does not validate arbitrary arena
   bytes. It must export the valid Slots/provider premise, and the harness must
   reject malformed starting arenas separately. A payload cannot acquire owner
   provenance merely because it lies numerically within arena storage.
2. **Take commits once.** The payload load yields passive copied bits until the
   tag-clear store at the same frozen SlotAddr transfers the unique owner.
   No call, failure or incoming edge may expose the intermediate phase.
3. **Put commits once.** The payload store does not publish an active slot owner
   until the matching tag commit. The old owner location becomes inactive.
4. **Spilled values keep immutable dependencies.** Offset-register reuse must
   not retarget an interior Ptr. Base/length cells must share the same live view
   anchor, epoch and shape. Equal bits are not an authority derivation.
5. **The NOP marker is a weakening event.** It can consume the local view and
   invalidate its homes/register facts. It cannot grant an arbitrary new view or
   recreate a pointer right. All later loads/uses and all incoming edges must be
   checked against the weakened state. The offset-failure path has no spills,
   but its implicit view-ending cleanup still needs an explicit rule.
6. **Helpers are checked implementations.** The clobber helper preserves all
   arena bytes and bank8/floor state. The release helper modifies exactly the
   associated provider header and consumes the owner/all-empty array authority;
   it cannot refill a slot or manufacture another owner.
7. **Cleanup uses induction.** At the back edge: `0<=i<=N`,
   `Slots(a,N,K,m=i)`, no open cursor, no outstanding extracted owner, and
   preserved cleanup credit. Both Empty and Full successors establish i+1.
   The exit guard plus i<=N yields i=N; only then may the array retire.
8. **Failure joins preserve resources.** Index/Empty failures retain the closed
   initial Slots. Offset failure owns an extracted buffer and must retire it
   before the common cleanup join. No admitted ordinary return may bypass the
   promised resource retirement. Pre-frame stack abort is separately terminal
   and retains all incoming resources without writes.

## Admissible-state corpus

For each tested N/K configuration, include:

- Empty, full and sparse occupancy, including only slot0 and only slotN-1 Full.
- Nonidentity permutations of Full slot to provider-block identity. Never assume
  a slot's index identifies the provider block containing its owner.
- Empty payload cells containing aliases of live buffers, unaligned addresses,
  sentinel addresses and arbitrary u64 values. Those bits are inactive and must
  never be dereferenced or released.
- Inactive provider blocks containing adversarial-looking data while keeping
  their entry live/count fields at0. They confer no access right.
- I values0, N-1, N and U64_MAX; O values0, K-8, K-7 and U64_MAX.
- Every valid unaligned O if unaligned scalar reads are selected.
- Nonuniform buffer bytes so reading from the wrong region, wrong offset or
  stale physical offset register produces a detectable result difference.
- Stack extent E-16, E and a generous extent; the first must leave the entire
  arena unchanged and perform no frame store, while E must cover helper frames.

Malformed arenas belong to a separate entry-admission-negative set: duplicate
Full pointers, Full pointer to an inactive/non-buffer/interior address, tag not
0/1, count not0, wrapping extent, overlap with stack/image, or a live provider
unaccounted for by any Full slot. Do not count rejection by the harness as native
dynamic-input validation by the emitted routine.

## Mutation priorities

| Mutation | Obligation challenged |
| --- | --- |
| Bounds compare changed to accept I=N or O=K-7 | Real access extent and unsigned branch semantics |
| Tag, payload and commit use different index/base | Frozen slot identity and ownership transfer |
| Payload destination aliases the address register | Commit still reaches the original tag |
| Tag-clear removed or moved after release | Unique owner and no live slot pointing at retired provider |
| Reload Ptr from view-base/length/other cell | Typed-cell origin; numerical equality is insufficient |
| Interior Ptr reconstructed from overwritten x24 | Immutable offset-version preservation |
| Reload/use moved after end_view or release | Lifetime invalidation across registers and homes |
| Extra edge enters a recipe or cold block halfway | Correct incoming facts for every CFG edge |
| Helper changes x20/x21/x25/x26/x28 or another header | Effect/frame contract and preserved loop state |
| Release only increments a count, or clears wrong live field | Concrete provider transition |
| Cleanup starts at1, increments twice, exits atN-1 | Empty-prefix induction and complete retirement |
| Loop back edge carries an unconsumed extracted owner | Linear join and no duplicate owner witness |
| Ordinary failure jumps straight to epilogue | Required cleanup on every nonterminal outcome |
| Manifest changes extent, home, label or entry facts with the bytes | Untrusted evidence cannot grant authority |

Mutate metadata alongside bytes where needed and recompute hashes. A rejection
because a byte hash became stale is not evidence that the challenged rule works.
Not every rejected noncanonical recipe is unsafe; label profile-invalid,
resource-contract-invalid and actual unsafe mutations separately where known.

## External oracle requirements

Inspect the actual final slot tags and each provider's live/count pair. Returned
x2 alone cannot distinguish correct retirement from clearing the wrong buffer.
Track lifetime accesses against the provider state: mapped memory remains
mapped after logical release, so a plain emulator fault is not an adequate
use-after-release oracle. Header maintenance by the admitted release operation
must be distinguished from an ordinary payload read/write after retirement.

Check C07 separately. A safe program that reads another in-bounds offset, changes
the returned scalar, or miscounts retirements can remain memory-safe while
violating source semantics. Conversely, missing a tag-clear can violate the
ownership representation even when its immediate physical accesses stay mapped.

The exact fixed grammar and template family should remain disclosed. Acceptance
of this closed family does not demonstrate a general native ownership calculus
for arbitrary instruction schedules, arbitrary joins or new allocator layouts.

## Executed targeted decoder audit

After the native checker and fixture existed, this reviewer read the checker
and concrete contract, but did not read or import the emitter. No new concrete
unsafe native acceptance was found in the targeted control-flow, typed-home,
helper-credit and provider-retirement review. The separately identified
fold-before-helper cursor repair was not counted as a new finding here.

`decoder_audit.py` reproducibly flips each bit of every instruction word in the
generated n8_k64 fixture with unchanged metadata. The recorded result is
`results/decoder_audit.json`:

- 4,288 one-bit mutations tested; 4,263 rejected.
- 25 accepted: 16 change the deliberately variable U16 overwrite literal; nine
  switch an effective zero arithmetic immediate between shift0 and shift12.
- Capstone inspection of the latter nine showed `#0` versus `#0, lsl #12`.
  These have the same decoded arithmetic effect; the validator matches decoded
  recipe semantics rather than insisting on one encoding of that zero value.
- All 25 accepted images were executed under Unicorn on two admitted states:
  a fully occupied, nonidentity-permuted arena with selected offset7, and a
  sparse arena with the selected slot Empty and inactive payload bits set to
  U64_MAX. All 50 executions matched the independent source/resource oracle's
  result, status, release count and entire final arena bytes. Runtime lifetime
  assertions also passed.

The audit records fixture/checker hashes and never imports the emitter. It is a
finite one-bit corpus over one fixture, followed by two-state execution of the
accepted variants. It does not prove decoder correctness for arbitrary words or
ownership preservation for arbitrary instruction schedules.
