# Bounded decoded cleanup preservation audit

`cleanup_preservation.py` checks local source/native correspondence for the actual
cleanup instructions. It is an independent, test-only step interpreter and a
separate source cleanup specification. Its instruction and source-step semantics
do not use the emitter, source parser/resource evaluator, or `native_flow`
transfer/helper-effect routines. Reference admission alone calls the checker.
`cleanup_preservation_tests.py` compiles reference shapes and runs the audit and
mutation regressions. Production emission and checking remain unchanged.

Run the complete gate with:

```sh
python native_owner/cleanup_preservation_tests.py
```

The command writes `native_owner/results/cleanup_preservation.json` by default;
`--report PATH` selects another output. The report records domain counts,
implementation and reference artifact hashes, mutation witnesses, positive
controls, limitations, and an overall pass/fail result. It exits nonzero on any
test failure. It uses only Python's standard library.

## Checked obligations and exact domain

Each accepted reference supplies frozen N/K/B/F, native cutpoints, helper extents,
and the load layout. Candidate bytes are independently decoded using the existing
scalar decoder. Candidate execution **does not call `verify_image`**: deliberately
rejected instructions can be checked against the accepted reference's premises.
This diagnostic API never grants ordinary execution or image admission.

The audit starts at the actual `cleanup_entry` instruction for initialization or
the actual `loop` instruction for a step/exit. It follows decoded branch targets,
condition codes, registers, offsets, and call targets. BL sets the real model LR;
the helper's STP, arithmetic, loads/stores, LDP and RET all execute. The only
successful endpoints are an actual return to `loop` or arrival at `epilogue`
after the output transfers. A 160-instruction cap fails when no cleanup cutpoint
is reached within the budget; exhaustion is not a nontermination proof. Names
and PCs never grant retirement, tag clearing, or helper effects.

| Obligation | Domain | Number |
| --- | --- | ---: |
| Initialization | Four joins: success/index/empty with c=0, offset with c=1; arbitrary incoming cursor | 512 |
| Empty successor | N=1..8, every K=16..256 in steps of16, 0<=i<N, 0<=c<=i+1, current tag0 | 2,496 |
| Full successor | Same scalar envelope with current tag1 | 2,496 |
| Array-release/ABI exit | i=N, 0<=c<=N+1, all slots Empty | 832 |
| **Total** | **128 N/K shapes** | **6,336** |

This is exhaustive enumeration of a **finite scalar/tag invariant envelope**.
It is not enumeration of reachable concrete arenas. Some combinations, such as
i=N,c=N+1, are unreachable with N initial owners; checking this wider envelope is
conservative for the local arithmetic obligation. The interpretation of c as the
number of prior retirements is a cutpoint premise. No preceding native execution
is invented to justify c.

The base obligations check the actual cursor initialization and preservation of
the four supplied join contexts. They do not prove the preceding success/failure
paths establish those contexts. The normal step keeps result/status as distinct
symbolic values, including an arbitrary result and status in0..3. The four base
contexts use their source-specified statuses and zero failure results.

## Independent source step and memory model

`source_cleanup_step` copies its input before native execution. Its Empty rule
advances the cursor only. Its Full rule clears the current tag, retires precisely
the payload's provider by changing live/count from1/0 to0/1, advances the cursor
and count, and preserves the payload and all framed state. Its exit rule retires
the array and copies result/status/count to x0/x1/x2. Array retirement does not
increment the buffer count.

Memory consists of aligned eight-byte words over disjoint symbolic array,
current-provider, and stack regions. Unchanged words and registers are symbolic
parameters, so agreement is not a coincidence of a chosen numeric buffer pattern.
The current payload names an independent provider region; it is **not** assigned
the physical provider ordinal equal to its slot index. An uninspected suffix is
a framed typed resource with symbolic cells and valid owner accounting assumed.
Other provider regions are part of that disjoint frame and cannot be reached by
the admitted local pointer operations.

This region model assumes representable nonwrapping extents, valid pointer
provenance and disjointness. It does not prove a refinement from arbitrary u64
numeric addresses to symbolic regions, nor enumerate provider permutations or
raw arena bytes. Pointer arithmetic stays base-plus-offset; out-of-region
accesses reject. Cleanup accesses are eight-byte aligned. The source program's
unaligned buffer read is outside this local audit. Integer arithmetic uses u64
wraparound and decoded branches use explicitly computed NZCV flags.

The oracle compares every modeled memory word changed by the candidate, including
the main frame, against an independent expected snapshot. Only the helper's
private, deallocated16-byte scratch frame may retain new bits. Unexpected external
read/write addresses reject; a discarded load into XZR still performs an access.
An opaque symbolic value cannot silently become zero, a pointer, or branch flags.
Unsupported instructions and unknown branch predicates fail with a distinct
`model_domain` witness rather than counting as semantic mutation detections.
Distinct opaque symbols can coincide for particular numeric assignments; an
unequal symbolic result is a failed universal correspondence obligation, not a
claim that every possible assignment is a concrete counterexample.

## Intermediate ownership and call checks

Equal final words are insufficient. A separate observer checks ownership at the
actual memory accesses and calls:

- Reading a payload requires its tag Full. Clearing the actual current tag
  transfers the current provider into the extracted state. Cleanup has no put
  operation; tag writes must clear the current slot.
- A call cannot cross a loaded-but-uncleared slot commit. A provider access
  requires the extracted owner, its current tag still Empty, and no completed
  retirement. The observer derives retirement only after the actual header
  stores establish live0/count1.
- Array provider access requires the actual all-empty prefix and no extracted
  owner. Ordinary accesses after completed provider/array retirement reject.
- Every BL records the incoming SP/FP and x18..x29. RET must use its actual return
  address and restore that saved context, including x21 even though the outer
  loop legitimately uses x21 as a temporary.
- Every SP update stays aligned within the retained16-byte credit. Helper
  accesses must lie in its allocated frame, not caller homes. A frame load must
  read a word initialized in that actual call. x28 remains unchanged at every
  instruction boundary.

The regressions include coordinated release-before-clear and in-helper tag-refill
mutants whose final machine memory and required outputs agree with the source
step. A deliberately unobserved diagnostic run demonstrates that agreement;
the ordinary audit rejects their intermediate ownership violations. This switch
is not available through `audit_case` and does not provide production admission.

## Mutation evidence and positive controls

Actual-byte regressions cover initialization, branch/stride/index changes,
count changes, tag commits, helper call targets and frame accesses, missing or
misaddressed retirement stores, helper context corruption, unexpected discarded
loads, and safe-memory result/status/count errors. Principal mutants must fail
with executed instructions and a `correspondence`, `memory_contract`, or `control`
witness. Decoder and unsupported-model failures are tested separately.

Two positive controls check that the audit evaluates behavior rather than merely
matching the reference bytes. An alternate zero-immediate encoding preserves
the decoded value. Replacing the loop's B.HS exit with B.EQ is equivalent under
the stated0<=i<=N invariant; it passes this local audit while remaining rejected
by the production closed-template checker. Audit equivalence is not admission.

## Trust boundary and remaining work

Trusted components include the existing narrow decoder/ELF parser, this new
instruction interpreter and source-step oracle, the region abstraction, and the
typed cutpoint premises. Reference admission uses the production checker only to
freeze a known layout/interface; the interpreter does not consume its resource
derivations. The report hashes those reference-admission dependencies separately
alongside the audit, source specification, test fixture generator and actual ELF,
manifest and release-helper bytes.

This is a bounded local preservation experiment. It does not establish a theorem
for the checker, decoder, entire source program, or arbitrary AArch64 code. The
main prologue/epilogue, source read/view operations, dynamic bounds before cleanup,
numeric address-space aliasing, faults, concurrency, weak memory, OS interfaces
and hardware behavior remain outside its proof scope. Existing independent
Unicorn/Capstone and complete source/native execution evidence remain necessary.
Candidate changes outside the visited cleanup and helper instructions are not
audited. A passing local result does not authenticate any such changes.
