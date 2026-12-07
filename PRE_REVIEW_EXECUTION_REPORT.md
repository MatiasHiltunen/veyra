# VEYRA — executed native ownership checkpoint

**7 December 2026 · implementation checkpoint after v0.5-p1**

## Outcome

The next integration gate is implemented: generated AArch64 now carries a
borrowed View and an interior Ptr through actual stack spills, a clobbering call,
and reloads; it performs a dynamic SlotArray take/put and a native cleanup loop;
and a separately implemented final-image checker checks the corresponding
typed transitions and one symbolic cleanup iteration. An independent source
evaluator and external Unicorn execution agree on the recorded finite corpus.

This closes the earlier checkpoint's separation between abstract ownership
experiments and emitted scalar instructions for one deliberately small program
family. It does not complete the VEYRA language, prove the checker sound, or
establish privileged OS behavior. No new RFC revision is asserted here.

The final combined run passed all nine recorded layers. The relevant records
are `results/all_runs.json` and `native_owner/results/summary.json`; detailed
cases, decoder verdicts and disassembly are included beside them.

## 1. Concrete implementation

### Source and native path

`native_owner/emitter.py` consumes the source statements once and writes native
instructions and ELF bytes directly. It does not import the checker, invoke an
assembler, retain a body AST, or run an optimizing backend. Its source language
has fourteen operations in one fixed order. Parameters N, buffer extent K,
overwrite literal and public ceiling may vary; arbitrary expressions, branches,
user helper bodies and different ownership programs are not yet admitted.

The emitted function takes a dynamic slot index and a dynamic byte offset. It
guards the index, checks the tag, loads the payload bits and clears the tag to
transfer ownership. It opens a read view and guards an eight-byte access. View
base, view length and Ptr are stored in three distinct frame homes. The original
offset register is overwritten, then a real native helper overwrites x0–x17.
Reloaded typed homes recover the old offset provenance, not the new scalar value.

After the read, a priced NOP marks `end_view`. The checker invalidates all
dependent register and stack-home facts even though bits remain. Put commits
the owner back to the exact selected Empty slot. Cleanup then branches and loops
over the actual runtime tags, retires each Full buffer, and finally retires the
array. Index, Empty-slot and offset failures reach compatible cleanup states;
offset failure first retires the extracted owner.

The release helper performs actual native stores to the associated provider
header: live 1→0 and release count 0→1. This is logical retirement in a fixed
arena. It is not a general heap allocator, address-space unmapping or hardware
quiescence protocol.

### Frame and image

All new main routines select bank8 and have three eight-byte spill homes at
FP−72, FP−80 and FP−88. The allocated frame is F=112 bytes. Declared cleanup
credit is 16 bytes, so the guard checks E=128. Only F is allocated; the retained
16-byte headroom admits the two fixed credited helpers. x28 stays reserved.
An insufficient entry extent reaches BRK #0x51 before any frame or arena write.

| Function | Native bytes | Instructions |
| --- | ---: | ---: |
| main, including failure blocks | 400 | 100 |
| clobber | 92 | 23 |
| release | 44 | 11 |
| **Total** | **536** | **134** |

Each ELF is 4,632 bytes: a closed ET_DYN container with read-only headers and
RX text, no writable image segment or dynamic relocations. Twenty typed fixups
cover four F/E fields, seven conditional branches, five unconditional branches
and four calls. The new ownership module has no CodeRef table; the prior scalar
relative-CodeRef experiment remains separately tested.

Recorded instrumentation shows one source-stream iteration, one body entry,
fourteen source operations, three homes allocated on encounter, and no source
replay, finalizer source reads, optimizer passes or external subprocess calls.
These are implementation counters and inspectable code, not a formal proof of
one-traversal complexity. The input string, line-visit map, native output, typed
fixups and debug records still occupy memory and are disclosed.

### Separate checker and oracles

`native_owner/checker.py` was implemented separately from the emitter against
the shared contract. It does not read or import the emitter or its encoding
tables. It reuses the earlier independent scalar decoder in `spike/checker.py`.
It decodes all final instructions, validates register operands, helpers, CFG
edges, frame coverage, load layout and typed fixups, and reconstructs labels
before comparing them to untrusted manifest proposals. Names, hashes, operation
debug records and claimed metadata do not establish native rights.

Its executable resource calculus tracks immutable scalar versions, typed homes,
owner locations, live view anchors, inactive stale bits, provider states and
folded Slots. At the loop back edge the invariant is `m = i`, where `[0,m)` is
the known-empty prefix. Both Empty and Full successors establish `i+1`; the Full
path clears the tag and closes the cursor before calling release. At `i=N`,
the all-empty premise permits array retirement. The checker validates one
symbolic iteration; native execution is not being substituted for that rule by
unrolling N occupancies.

The acceptance language is a closed family of decoded semantic templates, not
an exact-byte whitelist: equivalent zero-immediate encodings and admitted source
literal changes may be accepted. The calculus and decoder themselves remain
trusted code without a mechanized preservation/soundness theorem.

`oracle.py` interprets source/resource behavior independently of emitter and
checker. `execution.py` parses the ELF load map independently and runs actual
bytes in Unicorn. The concrete shadow checks stack writes/initialization, x28,
view-active reads, Empty payload access, unique slot owners and provider
retirement phases. Its lifetime events bind to the recipe's **validated label
PCs**; it does not independently authenticate arbitrary metadata. Final results,
failure status, release order and every arena byte are additionally compared
against the source oracle.

## 2. Recorded results

### New native integration

| Evidence | Executed result | Interpretation |
| --- | ---: | --- |
| Emitter unittest methods | 102 passed | Frozen fixtures, deterministic output, source/header/order rejection and instrumentation |
| Checker unittest methods | 15 passed | Independent literal/operand fixtures, typed transfers, invalidation, cleanup and native mutation probes |
| Native execution cases | 1,563 passed | Source/resource agreement and complete final-arena comparison |
| Compiled integration variants | 17 accepted | N/K and scalar-overwrite variants; all bytes externally disassembled |
| Targeted invalid image mutations | 54 rejected | Changed bytes, edges, frames, homes, metadata and provider effects |
| Forced execution of rejected mutants | 7 detected by the execution oracle | Concrete witnesses that the shadow observes the selected failure classes |
| Invalid arena entries | 10 classified outside the entry contract | Test-caller admission, not native validation |
| Harness-domain regressions | 9 passed | Four source-domain and five loader-layout rejection cases |
| Single-bit text mutations | 4,288 checked | 4,263 rejected, 25 accepted, no unexpected acceptance in this corpus |
| Executions of accepted bit variants | 50 passed | Each of the 25 on two admitted states, including all final arena bytes |

The 1,563 primary native executions comprise:

| Input dimension | Cases |
| --- | ---: |
| Every slot occupancy for N=1…8, K=64 | 510 |
| Every valid byte offset for K=16,64,256 | 315 |
| Dynamic slot indices and failure boundaries | 480 |
| Three load biases and entry-stack boundaries | 48 |
| Overwriting the original offset register with different scalars | 8 |
| Nonidentity slot-to-provider permutations | 192 |
| Inactive Empty payload bit patterns | 6 |
| 16-byte-aligned, non-page-aligned arenas | 4 |

This is finite coverage, not the Cartesian product of all dimensions. The three
buffer sizes cover 9+57+249 valid eight-byte access offsets, including unaligned
byte offsets. The generated function guards arbitrary u64 index and offset
inputs, including the tested maximum-u64 failures.

The one-bit sweep changes every bit of the 536-byte text in one n8_k64 fixture
while retaining its metadata. Sixteen accepted changes alter the explicitly
variable overwrite literal. Nine select shift-by-12 for an immediate that is
zero, leaving the effective value unchanged. Each accepted variant was executed
on a Full-owner and a sparse/Empty-selection state. The sweep does not cover
all multi-bit or coordinated metadata changes; targeted mutations provide a
separate, limited sample of those. Counts across unit and mutation suites
overlap and must not be added as unique defects searched.

### Earlier evidence preserved and rerun

The previous scalar suite still passes its 26 emitter and 14 checker unittest
methods, 540 native execution cases and 37 invalid-image mutations. The abstract
ownership/effect suite still passes 32 named checks and all 510 occupancies.

The unchanged two-CPU, two-task, two-epoch lifecycle model was rerun through both
its Python explorer and TLC. The fixed version has 3,296 distinct states, 8,098
Python transitions, zero nonterminal deadlocks and a completion path from every
explored state. The four omission variants still produce their intended safety
or stranded-continuation failures. Existence of a completion path is not a
fairness or bounded-latency theorem. No native scheduler, IRQ adapter, weak-memory
execution, QEMU boot or hardware test has been added in this checkpoint.

### Environment and reproducibility

The full run used Linux x86-64, Python 3.12.16, OpenJDK 21.0.13.1, Unicorn 2.1.4,
Capstone 5.0.6 and the hash-pinned TLA+ v1.7.4 distribution (TLC 2.19). Production
emission and checking use only the standard library. Capstone, Unicorn and Java
are test dependencies. `README.md` supplies the exact commands; raw command
records and logs are included. Test duration is not a VEYRA performance result.

## 3. Defects found and repaired during this gate

1. **Open cleanup cursor at a helper call.** The first executable Full-slot
   transfer had not explicitly folded/closed its cursor before release in the
   proof state. The local rule now requires tag-clear → fold/close → release →
   advance. A regression rejects a helper call with the cursor still open.
2. **A lifetime blind spot in the execution shadow.** A read moved after
   `end_view` and put could preserve final values. The native checker rejected
   it, but the original shadow did not track the ended view. The shadow now
   requires a matching live view for each buffer read. The original probe is
   rejected with `buffer read without live view`.
3. **A provider-effect blind spot in the execution shadow.** A clobber helper
   could clear and restore the live flag, leaving matching final bytes. The
   native checker rejected the helper change, but final-state comparison alone
   missed the transient violation. The shadow now admits provider accesses only
   inside the selected retirement transition and enforces its three phases.
   The original probe is rejected with
   `provider access outside selected retirement transition`.
4. **Harness domain mismatches.** Source-oracle parsing is now restricted to
   the same header/arity/U16 domain; image, stack, sentinel and arena load ranges
   receive explicit disjointness/nonwrap admission. A is permitted at any
   admitted 16-byte alignment, including a cross-page allocation. Regressions
   cover the previously implicit domain boundaries.

The two shadow probes were independently rerun read-only after repair, together
with an unchanged successful control. They are test-oracle defects caught and
fixed during the work, not reported instances of unsafe final-checker acceptance.

## 4. Assumptions and exact claim boundary

**Typed input is supplied by the caller.** Each Full slot must already represent
a unique live owner of a fully initialized buffer, with correct provider fields,
valid tags and disjoint nonwrapping extents. Inactive bits have no authority.
The generated function checks index/offset bounds; it does not validate arbitrary
untrusted arena bytes. Python admission establishes the test caller's premise.

**The platform is deliberately small.** Resident Normal RAM, no outside mutation
or observer, established SP/x28/return state, ordinary unaligned buffer access
with alignment checking disabled, and no unexpected faults are admitted. This
is an internal-ABI image, not a Linux executable or a boot image. Native BRK is
a test terminal marker, not a completed kernel emergency path.

**The implementation is a closed program family.** All new mains use bank8,
one read view, three predetermined spill homes and one cleanup shape. There is
no automatic spill allocator, arbitrary owner CFG, general heap field ownership,
partial native initialization, dynamic closure representation, device ring,
runtime concurrency or arbitrary-code certificate language.

**Evidence is conditional and finite.** Separate implementation, instruction
decoding, symbolic transfer checks, negative tests and independent execution
reduce shared implementation risk; they do not establish a formal C06 theorem.
C07 has differential evidence only for this slice. No Rust/Clang efficiency gate,
incremental proof-reuse theorem, physical Cortex-A53 timing/cache result or
privileged C13–C15 claim follows from the run. The earlier finite lifecycle model
is not a proved refinement to native code.

## 5. Gemini handoff and next decision

`GEMINI_REVIEW_REQUEST.md` asks for a fresh code review and runnable adversarial
samples. A focused code bundle excludes earlier response ledgers, this execution
report, internal audit findings and captured result files, while including the
shared contract, implementation, tests, fixtures and reproduction commands.
Gemini has **not** been invoked or credited with reviewing this checkpoint.

The next technical gate is to establish the preservation/refinement argument
for this implemented native calculus and challenge its admission and transition
boundaries with executable samples. Broader source control flow or OS code
should inherit only obligations actually discharged for this slice. Further
work must preserve full final-image validation and the one-traversal constraint;
this checkpoint does not silently substitute an optimizing tier or trust a
source ownership annotation as native evidence.
