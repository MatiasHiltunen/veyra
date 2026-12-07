# VEYRA v0.5-p1 — patch disposition and executed evidence

**7 December 2026 · restricted prototype experiment**

## Outcome

The project now has a directly emitting scalar AArch64 experiment, a separately implemented exact-image decoder/checker, externally emulated generated binaries, an abstract ownership/effect rule harness, and an executed two-CPU TLA+ lifecycle model. The six Gemini findings have a small operational patch in `PATCH.md`. The recorded full reproduction command completed all five layers with exit 0.

This changes the evidence from prose-only to executed evidence **for these explicitly restricted artifacts**. It does not complete M1–M3, native H0/H1, freestanding boot, a four-CPU kernel, or the RFC's broad C04–C07/C13–C15 guarantees. No performance gate has been measured.

## 1. Review disposition

| Finding | Decision | Evidence obtained | Remaining native work |
| --- | --- | --- | --- |
| GEM5-01: drain/EL0 return bypass | Accept; add drain completion and serialized user-return admission | Repaired atomic protocol model; omitted drain rule produces a 4-transition witness | Exact masked entry, publication ordering and ReturnPermit-to-ERET refinement |
| GEM5-02: stranded revoked-root continuation | Accept lifecycle gap; admit only checked SafeRootEligible cancellation after release | Bounded cancellation model completes; omitted route produces deadlock | Prove actual capsule/stack/storage/cleanup contracts; general syscall cancellation excluded |
| GEM5-03: H1 all-empty cleanup proof | Accept `Slots(a,N,K,m)` with known-empty prefix | Abstract cleanup succeeds for all 510 occupancy patterns for N=1..8; missing/forged prefix rejects | Decode and verify the actual emitted dynamic-slot cleanup loop |
| GEM5-04: SafeIdle/token/epoch gaps | Accept local-return IRQ policy, typed retry and monotonic cursor | Token-overwrite and released-epoch omission variants fail as expected | Native idle/exception/scheduler transitions and memory ordering |
| GEM5-05: Ptr/View spills | Accept immutable value dependencies and typed cell/pair rules | Abstract spills, register reuse, stale/wrong cells and failure-atomicity probes pass | Actual native value provenance and automatic spill/reload lowering |
| GEM5-06: shared-memory CSE | Accept explicit observable-event class, strengthening the §12/§29.5 connection | Abstract window preserves distinct ordered external snapshots | Native poll lowering and source-event correspondence |

Two qualifications materially strengthen the suggested repairs. A pending flag alone leaves a return/closure race; admission must be serialized. Also, no active user-copy lease does not prove that every kernel pointer or cleanup dependency works under SafeRoot. The initial cancellation path therefore requires an explicit eligibility contract and executes after global release, while root metadata remains retained until all continuation obligations end.

The review's CE-1/CE-2 are protocol/progress problems; CE-3 is an incomplete proof judgment for a valid cleanup. This report does not relabel them as accepted native memory-corruption executions.

## 2. Native emitter/checker execution

The experiment's complete source language and internal ABI are specified in `spike/FORMAT.md`. It uses two u64 inputs, checked addition, explicit local cells, predetermined bank0/bank4/bank8, guarded frames with distinct E and F sites, direct calls, and constant-index relative CodeRefs. The standard-library emitter writes actual A64 words and ELF64 bytes. It does not invoke an assembler, linker, optimizer or source evaluator.

The checker was implemented by a separate agent that did not read or import the emitter or its encoding tables. Both implementations used the common external format contract. This is implementation separation within this work, not an external certification or proof of independence from common design assumptions. The checker validates actual instruction fields, edges, frames, initialized local cells, call/table contracts, fixup fields and the entire admitted ELF load layout.

| Fixture | Caller F / E, bytes | Executed purpose |
| --- | ---: | --- |
| checked_add | 16 / 16 | bank0 and unsigned-overflow failure |
| literal | 16 / 16 | Four-chunk u64 constant materialization |
| locals_bank4 | 80 / 112 | Saved bank, initialized local and nonzero cleanup headroom |
| large_frame_bank8 | 65,680 / 65,744 | High-half constant fixups and local addressing beyond 64 KiB |
| direct_call | 48 / 64 | Forward BL and failure propagation |
| rel32_call | 80 / 96 | Immutable table and same-cell signed relative callable reconstruction |

**540 execution cases passed:** six fixtures × ten argument pairs × three stack extents × three fixed load biases. The extents were E−16, E and 2 MiB. The biases were `0x10000000`, `0x21111000` and `0x7f001000`. Source evaluation, the independent decoder's instruction interpreter, and **Unicorn 2.1.4** agreed on result/failure classification. Failed entry wrote no stack frame; the harness checked x28 continuity, admitted stack writes and preserved-register restoration. These are emulated loads at selected biases, not an OS ASLR or hardware test.

**Capstone 5.0.6** independently decoded every emitted text word and agreed on the admitted opcode classes. This comparison checks complete decoding and opcode classes, not full operand-semantic equivalence. The checker additionally has **14 unittest methods**, including **31 hand-derived literal opcode/operand fixtures**. Its interpreter shares its decoder; Unicorn is the separate execution implementation.

The emitter suite has **26 tests**: six deterministic recompilations, 19 invalid-source cases and a late local declaration after 1,000 committed additions. That last case resolves F=80 and E=96 over 8,108 text bytes without a source-body replay. Instrumentation and code structure support one forward semantic scan; counters alone are not a proof. The input text, native bytes, fixups, per-line statistics and proof/debug records consume memory. The test-only source evaluator retains an AST and is never called by production emission.

### Native mutations and the C06/C07 distinction

The exact-image checker rejects **37 invalid recipe/container/contract mutations**, including reversed guards, changed E/F use, x28 clobber, uninitialized local loads, interior entry/call targets, wrong relative anchors/load widths, forged table ceilings, invalid ELF permissions and malformed typed fixups. Mutant hashes were recomputed. Some mutations violate the closed experiment's profile rather than demonstrating a reachable memory error; 37 rejections do not establish completeness or soundness.

A separate literal mutation remains memory-safe and is accepted by the native checker. It changes `0x123456789abcdef0` to `0x123456789abcdef1`. The independent source comparison detects the mismatch, and Unicorn confirms the changed result. This is the intended separation: acceptance by a native safety checker cannot substitute for semantic preservation.

Raw evidence: `results/native_summary.json`, `execution_cases.json`, `native_mutations.json`, `disassemblies.json`, `compiled_artifacts.json`, the generated ELF/manifest pairs and unit-test logs.

### Native scope limits

These are internal-ABI ELF fixtures, not Linux-startable executables or boot images. A caller supplies the initial mapped stack, x28 floor, arguments and return PC. Stack-entry failure is a test BRK marker, not the finished OS terminal adapter. K is checked/reserved headroom; native cleanup helpers are not implemented to consume it. Unicorn supplies independent A64 execution evidence; its test loader reuses the checker's ELF parser, so this is not an independent validation of ELF parsing or loading semantics.

The native slice has no general source branches/loops, dynamic table indices, automatic spills, credited entries, native owners/views/Slots, destructor cleanup, incoming stack arguments beyond the two-register ABI, fault tables, shared-ring accesses or privileged instructions. Valid rel32 cells in the current layout are positive; legal negative cell deltas are not exercised. Consequently, the review's integrated large-local/ten-argument/loop/ownership/failure routine has **not** been completed. The next gate is to connect ownership rules to actual decoded instructions and joins.

## 3. Abstract ownership and effect results

The H0/H1 harness passes **32 named checks**, including 22 top-level expected-rejection checks and all **510 occupancy patterns** of arrays of one through eight slots. It covers immutable offset versions through physical register reuse, typed view-piece reconstruction, stale-anchor rejection, region-wide initialization, unique owner moves, frozen slot addresses and empty-prefix cleanup. A small abstract local optimizer preserves ordered shared/atomic/mailbox/MMIO events.

This is an executable judgment/concrete-state experiment. Its provider assumes fresh disjoint storage and its invariant oracle can inspect model tags, bytes and witnesses. It is not an A64 ownership certificate checker or a mechanized preservation proof.

A separate audit found three real defects in the initial harness: declaring a home over an owner, crossed two-store view spills, and allocation mutating region state before a destination rejection. They were fixed, covered by regressions, and independently reprobed with full-state comparisons. The corrected rejected operations leave the state unchanged. This experience is evidence for building and checking the rules; it is not evidence that the final kernel is defect-free.

Raw evidence: `results/ownership_results.json`; implementation and exact restrictions: `ownership/README.md`.

## 4. Executed finite SMP lifecycle model

The delivered TLA+ model was run with the official **TLA+ v1.7.4 jar, TLC 2.19 revision 5a47802**, on OpenJDK 21.0.13.1. The independently written Python explorer uses full immutable state objects. Both enumerate the same **3,296 distinct repaired states**.

| Configuration | Complete Python states | Python nonterminal deadlocks | Actual TLC result |
| --- | ---: | ---: | --- |
| Repaired | 3,296 | 0 | No safety/deadlock/temporal-completion violation |
| Drain rule omitted | 3,560 | 0 | Return-admission invariant violation |
| Cancellation route omitted | 840 | 8 | Deadlock |
| Idle pending token overwritten | 2,022 | 0 | Token invariant violation |
| Released epoch re-entered | 3,744 | 0 | Epoch invariant violation |

Python explores 8,098 repaired non-stuttering transitions and shows every reachable state has a completion path. TLC reports 8,107 generated states under its accounting and checks `EventualCompletion` with the declared weak fairness. The negative variants are deliberately defective models, not accepted native binaries. Shortest Python witnesses have 4, 25, 1 and 10 transitions respectively; full states and TLC traces are included.

The instance has **two CPUs, two tasks and two nonwrapping epochs**, one timer event per CPU, one bounded busy-lock event, finite copy and cancellation work, and no failed participant. Fairness applies to the composite non-stuttering action. Translation maintenance is assumed to have its architectural effect after valid parking. The SafeRoot cancellation capsule's eligibility and native correctness are premises.

The model explores both atomic admission/closure orders. It does not model an instruction-level ReturnPermit→ERET interval, weak-memory publication, PTE alias enumeration, actual TLBI/DSB/ISB, full stack/exception records or DMA. Its root becomes Revoking; normal EL0 resumption following a data-page-only transaction that leaves the root Live is not separately exercised. Retry may race a newly Closed gate, but a fresh retry initiated while already Closed is not a separate adapter path in this model. No wall-clock latency or general OS liveness conclusion follows.

Raw evidence and assumptions: `model/MODEL.md`, `model/results/summary.json`, four JSON witnesses and all five TLC logs. The runner verifies jar SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.

## 5. Evidence status and next gate

| Claim area | New evidence | Still not established |
| --- | --- | --- |
| C01/C02 | Direct emitter experiment with one semantic scan and typed finalization | Full language, variants, loops and owner cleanup under that discipline |
| C04–C06 | Restricted exact-image tests plus separate ownership rule tests | General native safety, integrated temporal ownership or proof of checker soundness |
| C07 | Finite source/native agreement and a safe-wrong-result witness | General semantic-preservation theorem or native preservation of shared-device events |
| C13 | None for actual privileged boot | Freestanding entry, helper closure, real exception adapters |
| C14/C15 | Bounded lifecycle model and omission witnesses | Native SMP refinement, protection policy, device/alias protocols and physical hardware behavior |
| C09/C10 | Reproduction machinery only | Performance thresholds, incremental certificate reuse and build/runtime comparison |

Do not promote whole-RFC scores to 3 or 4 from these results. There is prototype evidence for the narrow emitted scalar recipes and model-checked evidence for the finite abstraction. The broader scorecard must retain its per-property gaps.

The immediate next implementation gate is one actual native Ptr/View spill and dynamic H1 cleanup loop through the independent checker, retaining the current source evaluator and mutation strategy. Follow with the larger integrated routine, typed exception/idle/cancellation adapters, and the pinned one-/four-CPU execution gates. Full-image checking remains mandatory. OS-MICRO-0.2, Rust 1.85.0 comparison, authoring studies, physical A53 timing/cache tests, and certificate reuse remain unmeasured or unimplemented.

## Reproduction and sources

See `README.md` for the complete run command and explicit skip modes. The delivered snapshot contains source, fixture binaries, metadata, logs, traces and a SHA-256 inventory; downloadable test dependencies are excluded.

- Baseline supplied by the user: VEYRA RFC v0.5, SHA-256 `a824b1063b9919af1972996ace1525e5a415259d07d4735b4da094d4bf081763`; supplied Gemini review GEM5-01–06.
- Arm encoding references and ELF gABI references are listed in `spike/EMITTER.md` and `spike/CHECKER.md`. Their use does not certify the local implementations.
- [Official TLA+ v1.7.4 release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4).
- [Unicorn 2.1.4 package](https://pypi.org/project/unicorn/2.1.4/) and [Capstone 5.0.6 package](https://pypi.org/project/capstone/5.0.6/), used only as external test tools.
