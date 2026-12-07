# VEYRA native ownership R1 — executed implementation report

**7 December 2026 · Gemini NO-01–NO-06 implementation follow-up**

## Outcome

The revised implementation passes all eleven layers of the complete runner,
including independent checking, actual AArch64 execution in Unicorn, Gemini's
unchanged adversarial script, and the retained Python/TLC lifecycle models.
The original twelve source/ELF/manifest fixture pairs remain unchanged.

The main repair replaces a scripted ownership proof trace with resource analysis
that actually consumes decoded instructions. Strict manifest types, independent
caller-contract binding, verified shadow-event admission and source budgets are
also implemented. This is an executable revision of the existing closed native
experiment, not a new prose-only RFC or a completed VEYRA compiler.

The precise contract and code are in `native_owner/CONTRACT.md`, `CHECKER.md`,
`ADMISSION.md`, `checker.py`, `native_flow.py` and `execution.py`. The complete
command record is `results/all_runs.json`; no requested layer was skipped.

## 1. What changed and why

### Instruction-driven resource checking

The old checker first matched the complete native template, then executed a
hardcoded sequence of Python ownership operations. That postscript could not
reject an image already admitted by the template, so its successful trace did
not independently establish that the emitted operands implemented the claimed
resource transitions. This was a structural coupling defect; the review did not
establish an accepted unsafe image within the original closed template.

R1 removes `OwnershipState`, `FrontierIteration` and the scripted postscript.
`native_flow.py` now reads the actual decoded instruction fields, updates actual
register/home facts, and follows actual branch and call targets. It verifies:

- The source and destination of each spill/reload, the actual FP displacement,
  live view identity and the immutable `O@entry` offset version.
- The dynamic slot-address relation and tag-derived Empty/Full branch facts.
  Loading payload bits produces a candidate; the matching actual tag-clear
  transfers the unique owner.
- The active view at the actual read, weakening at the validated `end_view`
  position, and invalidation of dependent register/home facts.
- The actual helper target, retained stack credit, and absence of an open
  ownership commit across a call.
- The actual instructions setting arena/slot bases, result/status and retirement
  count before each of the four cleanup joins.

The independently checked frame scaffold licenses the initial SP/FP/floor facts.
The body analysis does not seed x19/x20 with their intended roles or silently
reset result/status/count at cleanup. It checks the instructions establishing
them. Body/helper-body template checks and their final fixup checks occur after
resource analysis. Targeted actual-byte mutants assert
`rejection_stage == "semantic_flow"`, so rejection cannot be credited solely to
an earlier template mismatch.

The fixed template remains a final acceptance condition. This revision does not
admit arbitrary native control flow or enlarge the source grammar.

### Helpers and cleanup induction

A separate symbolic evaluator consumes every decoded helper instruction,
including its real frame save/restore. It records memory reads/writes, derives
final register expressions and clobbers, checks preserved context, and derives
the provider stores `live=0` and `count=old_count+1`. A helper name cannot grant
those effects. Loads discarded into XZR are still memory accesses and are
included in the derivation.

Before loop abstraction, all four actual cleanup paths must have closed Slots,
no outstanding extracted owner/view/cursor, inactive dependent homes, preserved
context, the right result/status, and x26 equal to the actual prior retirements.
The decoded cleanup initialization then establishes index=prefix=0.

One symbolic iteration checks the actual Empty and Full successors. Its invariant
includes `0 <= i <= N`, the Empty prefix `[0,i)`, actual retirement count `c`, and
`c <= i+1`. The Full path clears the tag before release, increments the retirement
ledger and actual counter consistently, then advances the actual index. Its
numerical count upper bound remains N+1 after increment; it is not reset to N to
manufacture a proof. Both back edges re-establish the relational invariant.
The actual exit obtains `i=N` and permits array retirement only from the
all-empty prefix, then checks the result/status/count ABI transfers.

This executable derivation is not a mechanized preservation or soundness theorem.
The closed schema and typed entry precondition remain trusted premises.

### Manifest and ELF authority

Every authority-bearing numeric field now requires an exact Python integer:
N/K/B/F/E, header coordinates/sizes, all homes/labels, function starts/ends and
numeric fixup fields. Boolean or floating-point equality is insufficient.
`fixup.signed` requires an actual Boolean. Non-address frame fixup targets remain
null. Debug `operations` and `stats` remain unused by checking.

The local checker now explicitly requires RX `memsz == filesz`. Gemini's supplied
RX-tail and trailing-file probes were already rejected by the reused ELF parser
in the published baseline. R1 makes this dependency visible; it does not claim
that those probes uncovered a previously accepted unsafe load layout.

### Caller binding and execution admission

`ExpectedInterface(N,K,B)` is supplied independently by the caller.
`verify_for_interface` first invokes native verification, then compares the
verified exported contract with that expectation. An internally safe changed
contract returns `image_accepted=True`, `accepted=False` and
`rejection_stage="interface_binding"`.

Normal `execute` verifies before constructing Unicorn, checks the arena N/K
against the verified contract, admits the typed arena and load/argument domains,
and freezes copies of verifier-rederived label/function maps. The execution
shadow cannot manufacture a view-end event from an unverified candidate label.
The existing offset-failure view-end behavior is preserved and tested.

`execute_rejected_probe` is an explicit diagnostic API. It requires a verified,
caller-pinned reference and a checker-rejected candidate. It executes the
candidate using only the frozen reference event map, labels its provenance as a
forced rejected probe, and cannot grant ordinary image admission. The seven
existing forced-image witnesses now use this API.

For compatibility, the old positional execute signature still works without an
expected interface. That mode binds arena N/K and explicitly reports B unpinned.
Callers that depend on a particular ceiling must supply it independently. B is a
checked exported upper bound; it need not be encoded as a machine immediate.

### Source budgets and diagnostic honesty

The single forward source iterator now caps total input at 1,048,576 UTF-8 bytes,
16,384 physical LF-delimited lines and 16,384 characters per line, including a
newline when present. Comments and blank lines before or after the program count.
The independent source oracle enforces the same public limits without importing
the emitter. The API accepts an already allocated string, so these limits do not
bound the caller's prior allocation.

Line visits increment instead of overwriting one. Six tests cover exact/over
limits, UTF-8 byte counting, ignored-text accounting and a test-injected rewind.
Seven zero-valued architecture fields are explicitly documented as declarations,
not live hooks that could detect future replay or subprocess changes. All stats
remain untrusted diagnostics.

## 2. Executed results

The full command was:

```sh
python run_all.py --deps /workspace/scratch/dda1332b12b8/veyra_test_deps --download-tlc
```

Run from the extracted revision root. `README.md` gives portable virtual-environment
commands. All eleven runner exits are zero, with external execution and TLC
requested and performed.

| Evidence | R1 executed result | Scope |
| --- | ---: | --- |
| Native-owner emitter unittest methods | 108 passed | Includes unchanged frozen fixtures and six new budget/counter tests |
| Native-owner checker unittest methods | 25 passed | Final-byte resource mutations, decoder fixtures, induction and strict authority types |
| Caller/execution admission unittest methods | 32 passed; none skipped | Includes seven methods executing real A64 with Unicorn |
| Authority integer locations in type regression | 205 | Each independently tested with float and bool substitutions; signed/null/debug cases separate |
| Main native execution corpus | 1,563 passed | 17 compiled parameter/literal variants; source/resource and final-arena agreement |
| Targeted invalid image mutations | 54 rejected | Native operands, edges, frames, homes, metadata and provider effects |
| Explicit forced rejected-image probes | 7 concrete failures detected | Diagnostic shadow witnesses using a verified reference map |
| Invalid initial arenas | 10 outside-contract classifications | Test-caller admission, not native input validation |
| Harness-domain regressions | 12 passed | Source caps plus existing parser/load-layout boundary checks |
| Single-bit text sweep | 4,288 mutations | 4,263 rejected, 25 expected accepted variants, zero unexpected acceptances |
| Accepted bit-variant executions | 50 passed | 25 variants on two admitted states, including final arena bytes |
| Gemini's unchanged mutation cases | 10 classified as expected | Six rejected; four internally accepted changed/equivalent artifacts |
| Gemini's new modules | 2 accepted; 9 native probes passed | Includes sparse/permuted slots, boundary offsets, bias and stack failure |
| Supplemental changed-contract control | 4 native probes passed | The coordinated N4 image under its own N4 source/arena contract |

The 1,563 main cases retain the published coverage: 510 occupancies, 315 valid
byte offsets, 480 dynamic index/failure boundaries, 48 bias/stack cases, eight
overwrite variants, 192 permutations, six inactive payload patterns and four
non-page-aligned arenas. These suites overlap; their counts must not be added as
independent defects or as exhaustive Cartesian-product coverage.

The 25 accepted single-bit variants are unchanged in classification: sixteen
alter the admitted overwrite literal and nine encode a zero immediate with the
alternate shift bit, leaving its effective value zero. The sweep binds hashes of
`checker.py`, `native_flow.py`, the reused decoder, admission, execution, oracle
and audit code. It is finite decoder/profile evidence, not decoder completeness.

### Earlier layers rerun

The earlier scalar experiment passes 26 emitter and 14 checker methods, 540 native
execution cases and 37 invalid-image rejections. The separate abstract ownership
experiment passes 32 named checks and 510 occupancy cases.

The unchanged fixed lifecycle model has 3,296 distinct states and 8,098 Python
transitions, zero nonterminal deadlocks and a completion path from every explored
state. TLC also reports 3,296 states and no error. All four deliberately defective
variants exhibit their expected safety or deadlock failures. The model assumes
atomic protocol actions, a fixed two-CPU/two-task/two-epoch domain, effective
architectural maintenance and stated fairness. It is not a native scheduler,
weak-memory refinement or hardware result.

### Recorded environment

Linux x86-64, Python3.12.16, OpenJDK21.0.13.1, Unicorn2.1.4, Capstone5.0.6 and the
hash-pinned TLA+v1.7.4 distribution (TLC2.19). Production emitter/checker code uses
only the standard library. The JAR and Python packages are not redistributed.
Test execution times are not RFC compiler/runtime performance measurements.

## 3. Gemini before/after reproduction

The supplied script was preserved byte-for-byte, SHA-256
`810bc7cd8608c157cfd7099a3104e43d953c889213d8bfe09e8c80c2896d89da`.
Its original UNEXECUTED header remains an authorship disclosure. The local
baseline and R1 runs are recorded separately with input and stdout hashes.

| Cases | Baseline | R1 |
| --- | --- | --- |
| A1/A2 RX tail and trailing bytes | Rejected | Rejected |
| A3/A4 Boolean/float authority | Accepted and executed | Rejected |
| A5 coordinated N8→N4 | Internally accepted; old N8 arena caused a shadow assertion | Internally accepted; old N8 arena rejected before the engine; N8 caller pin rejects |
| A6 changed ceiling B | Internally accepted | Internally accepted; independent B128 caller pin rejects |
| A7 dead overwrite literal | Accepted, source-observable behavior agreed | Same |
| A8 padded noncanonical frame | Rejected | Rejected |
| A9 removed offset-failure release plus fixup | Template rejection | Semantic-flow rejection |
| A10 alternate zero-immediate encoding | Accepted, behavior agreed | Same |

A5 is a changed contract, not an unsafe execution satisfying one unchanged entry
precondition. The same modified image passed four native probes with an N4
source and arena. A4 did not produce the hypothesized downstream TypeError in
the original run. B1's name labels offset40 unaligned even though it is divisible
by8; B2's offset231 exercises an unaligned read. Original labels were not edited.

See `review/RESULTS.md`, the exact raw JSON, supplemental controls and provenance
files for every case. The baseline archive SHA-256 is
`615de7218f7f3ae0c2dac54ab5cd81030e23bff0b09795e03af189af483ca999`;
its original 137-file inventory still matches after reproduction.

## 4. Review deliverables and remaining limits

The full archive includes code, frozen sources/images/manifests, all tests and
results, the unchanged contribution, a unified revision diff, and reproduction
commands. Smaller review packets contain ten original-boundary parts and sixteen
revised-checker parts. Every part is below18,000UTF-8bytes. Indices record source
paths, line spans, payload hashes and exact reconstruction checks; the complete
4,632-byte original ELF is included as hex. Results/emitter/ledgers are excluded
from the revised checker packet so they can be read separately.

This is an informed follow-up. Gemini's prior findings are user-supplied; no new
Gemini session or Daybreak cloud scan was launched by this run. A Daybreak cloud
scan still needs a supported repository/branch target; no scan run ID exists.

The remaining assurance boundary is substantial: one fixed fourteen-operation
source family, bank8, three typed homes, one view and one cleanup shape, two
closed helpers, a caller-established typed arena, resident Normal RAM, no
concurrency or unexpected faults, and logical provider retirement while memory
remains mapped. The image is internal-ABI ET_DYN, not Linux-startable or bootable.
The emulator/load parser are independently implemented; the lifetime shadow
intentionally relies on verifier-authenticated event points.

There is no general compiler or checker soundness theorem, broad C07 preservation
proof, native OS/IRQ/DMA path, physical Cortex-A53 cache/timing evidence,
compositional proof-reuse theorem, or Rust/Clang efficiency result. Full final-image
checking remains mandatory. The next assurance work is a checked preservation
argument for this actual instruction-driven subset before broadening its source
control flow or native runtime responsibilities.
