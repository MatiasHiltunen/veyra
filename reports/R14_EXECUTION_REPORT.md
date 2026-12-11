# R14 — explicit fixed leaf entry and paired execution evidence

**11 December 2026.** Parent: `2aad85ace55b36ddbd755d39d30fd5a2cffdbe6b`
(R13). This milestone implements one opt-in scalar entry recipe, independently
checks its actual instructions, and measures it against the retained legacy
and Clang arms. It does not complete the general VEYRA compiler or C09.

## Result

For all four measured bank0 workloads, `leaf16-v1` removes **six executed
instructions on successful/overflowing paths and 24 bytes of native text**.
It keeps the 16-byte FP/LR frame, the continuously reserved x28 floor, the
256-byte public entry headroom, and all public arithmetic/failure outcomes.
Insufficient-stack entry observes seven instructions instead of eight and
performs no frame stores. The legacy and reference artifacts match the exact
historical R13 identities.

The standalone experiment passed 1,323 complete triples: **3,969 original
executions and 3,969 complete internal replays**, plus forty fresh-process
build/check samples. The native counts improve deterministically for this
corpus. The host build measurements are mixed and retain regressions; they
do not establish an overall build-speed improvement or physical A53 timing.

The complete **28-layer isolated local gate passed** with no skips, no errors
and no changed copied inputs. Its fresh R14 observation stream exactly matches
the standalone stream byte-for-byte; the separate forty host-cost samples are
retained as their own run. Both the R13 and R14 matrices passed the wrapper's
additional full rebuild/replay. All eighteen runtime/input identities still
match the final implementation files. The published commit receives the same
required gate through GitHub Actions.

## Implemented boundary

The source opts in before its body:

```text
veyra-spike 1
declare main bank0 cleanup_credit 240 ceiling 256 entry leaf16-v1
fn main
carry acc arg0
carry step arg1
add acc acc step
return acc
end
```

The declaration fixes F=16. It rejects locals, loads/stores, direct calls and
indirect calls, and requires bank0. Carries remain in x9–x14. Because K is
already declared, E=16+K is also known before the first body operation. The
emitter commits one MOVZ for E<65,536, or MOVZ plus a nonzero high-half MOVK for
larger E. It then emits the same two logical stack checks before saving FP/LR.
The exact STP allocates F; no further frame subtraction or F materialization is
needed. These known constants are not unresolved fixups.

The unchanged common epilogue restores incoming SP, FP and LR. Overflow still
returns x0=0/x1=1; success returns the value with x1=0. Stack failure still
terminates at BRK #0x51 before a frame store. K remains unallocated headroom.
Ordinary bank4/bank8 callers and checked relative CodeRef tables can target this
guarded leaf under the existing ceiling rules.

No source-body lookahead, replay, optimizing IR, assembler, frameless ABI or
automatic late prologue replacement was added. The optional selector names a
versioned native recipe independently of manifest/fixup versions 1 and 2. When
the selector is absent, source, native bytes, metadata and derived contracts
retain the legacy path. All twelve archived R13 sources reproduce their exact
ELF, manifest and statistics objects under the new implementation.

## Independent checking and adversarial coverage

`spike/checker.py` does not import the emitter. It reconstructs the canonical
one/two-instruction constant from decoded words, requires the two guards before
the exact 16-byte STP, and checks E=16+K<=B with exact integer F/E/K/B values.
It rejects unknown/null recipe selectors, bank4/bank8 misuse, local/call
authority, fabricated F/E fixups, extra constant instructions, wrong registers,
wrong allocation and altered guard targets or conditions.

The dedicated checker suite constructs literal instruction fixtures without
importing the emitter. Its positive controls also delimit the claim: safe but
source-incorrect arithmetic can pass native safety; coordinated changes to
E/K/B can describe a different valid interface. The independent mathematical
oracle and expected interface remain separate obligations in execution tests.

| Focused suite | Tests | Main coverage |
| --- | ---: | --- |
| Leaf emitter | 10 | Header selection/rejection, entry committed before body, both manifest encodings, exact twelve-artifact R13 compatibility |
| Independent leaf checker | 20 | Literal native fixtures, protection/metadata/fixup mutations, mixed callers, safety/correspondence controls |
| Actual leaf execution | 3 | 79 Unicorn probes across constant-width and headroom boundaries, borrowed-floor failure, direct/relative callers |
| Measurement harness | 23 | Frozen corpus, recipe substitution, exact rows/types, rehashed false traces, retained samples and replay |
| **Focused total** | **56** | All passed |
| Isolated CI runner | 28 | Fresh-copy evidence, required compiler, complete matrix counts, copied-code validation, source-change rejection |

The 79 additional Unicorn probes are outside the performance matrix. They use
K=0, 240, 65,504, 65,520, 65,536 and 1,048,576, testing E−16/E/E+16, success and
overflow, and two load biases. Four probes place SP below x28 and witness the
first guard before any store. Three mixed-call probes exercise success,
direct-call overflow and overflow only on the later BLR call. They check
preserved context and the exact 16-byte or composed 64-byte stack extent.
This is emulator evidence; the checker's separate step model is explicitly
identified as sharing its decoder.

## Frozen experiment and ancestry

The complete workload and windows were frozen before the full matrix in
[protocol.json](../leaf_entry/protocol.json), SHA256:

```text
4488233f80db778f9c0d8ead00d2543df30575d65c9d982084fd0d04b07c07b5
```

There are four straight-line checked-add counts, N=0/1/8/64. Every VEYRA arm
uses bank0, F=16, K=240 and E=B=256. Inputs are the exact R13 boundary/mixed
vectors, every possible overflow ordinal, stack extents 240/256/4096 and load
biases 0x10000000/0x21111000/0x7f001000. The separate Clang adapter enforces the
same public headroom; its admitted body remains frameless, call-free and
memory-free. The exact Clang 18.1.8 compiler, compilation arguments, C source
and native reference bytes are unchanged.

Each input executes legacy VEYRA, selected leaf16 and the reference. All three
agree with the independently evaluated mathematical result/failure rule.

| Outcome | Triples | Original executions across three arms |
| --- | ---: | ---: |
| Success | 342 | 1,026 |
| Arithmetic overflow | 540 | 1,620 |
| Stack abort | 441 | 1,323 |
| **Total** | **1,323** | **3,969** |

The new runner directly checks the recorded R13 archive/protocol hashes and
historical legacy/reference artifact identities. It pins eighteen
input/dependency files, the generated sources/vectors, the plan, engines and
actual compiler installation before the first build. Validation reconstructs
all eight VEYRA and four reference artifacts, binds each row to its planned
inputs and variant, and replays every instruction/memory observation. Exact
file inventory, no symlinks, strict JSON/types and pre/post identities are
required. Rehashing an altered trace does not bypass replay.

The unchanged R13 experiment still runs separately in CI. Its original
retained evidence remains tied to its historical commit and source hashes;
this milestone does not relabel or replace it.

## Native observations

These are architectural instruction-hook counts, not cycles, elapsed target
time, micro-operations or physical memory transactions.

| Successful checked additions | Legacy instructions | Leaf16 instructions | Clang including guard | Legacy text bytes | Leaf16 text bytes | Clang text bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 22 | 16 | 9 | 104 | 80 | 40 |
| 1 | 24 | 18 | 11 | 112 | 88 | 48 |
| 8 | 38 | 32 | 25 | 168 | 144 | 116 |
| 64 | 150 | 144 | 137 | 616 | 592 | 564 |

The successful bank0 excess over the reference falls from thirteen instructions
to seven. Relative instruction reductions versus legacy are 27.3%, 25.0%,
15.8% and 4.0% respectively. The arithmetic expansion itself is unchanged.
Overflow paths also save six instructions at the same first failing addition.
At E>=65,536 the admitted recipe needs the high MOVK and saves five entry
instructions; those values are correctness probes, not alternate performance
workloads selected after seeing results.

All ordinary VEYRA paths retain two 8-byte write events and two 8-byte read
events for FP/LR, with maximum stack depth 16. The reference has no data-memory
events and no allocated frame. Stack-abort paths have zero memory events in
all arms. Thus this optimization does not reduce the remaining frame-memory
difference from the reference.

| N | Legacy ELF bytes | Leaf16 ELF bytes | Legacy manifest bytes | Leaf16 manifest bytes |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 4,200 | 4,176 | 2,331 | 2,254 |
| 1 | 4,208 | 4,184 | 2,449 | 2,372 |
| 8 | 4,264 | 4,240 | 3,182 | 3,108 |
| 64 | 4,712 | 4,688 | 9,062 | 8,988 |

The fixed ELF placement keeps its 4 KiB text boundary. Reported manifests
include diagnostics; each raw build tuple separately retains metadata with
those designated diagnostics removed. Neither size is called a minimal proof.

## Host build, validation and memory observations

Five pairs per workload give forty fresh Python-process samples. Pair order
alternates legacy-first and leaf-first; sources, constants and semantic work
are fixed. Each sample records preparation, compilation, serialization,
write, read/parse, complete verification and postcheck phases. The worker
window begins after top-level imports/CLI parsing and ends before memory
collection/final sample output; `prepare` includes compiler/checker imports.
The separate parent elapsed time covers the process through exit. OS/page
caches and ambient scheduling are not controlled. No cold-cache claim is made.

| N | Legacy worker median ms | Leaf16 worker median ms | Median paired worker ratio | Median paired compile ratio | Median paired verify ratio | Median paired whole-process ratio |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 15.264 | 13.989 | 1.0121 | 0.9688 | 0.7798 | 0.9818 |
| 1 | 13.481 | 13.432 | 0.9647 | 0.8285 | 0.7646 | 0.9850 |
| 8 | 17.980 | 19.976 | 1.1445 | 0.9381 | 1.0507 | 1.1687 |
| 64 | 16.170 | 16.084 | 1.0316 | 1.0291 | 0.9247 | 1.0058 |

Each ratio is the median of the five corresponding leaf/legacy pairs, not the
ratio of the two independently reported medians. Values above one are retained
regressions. In particular, N=8 regresses in worker, whole-process and paired
verification time; N=64 regresses in paired compilation time. Five tiny samples
with variable import/scheduling cost do not justify an overall build-speed
claim. There is no host-time acceptance threshold and no selective rerun.

Median VmHWM in KiB was legacy/leaf: N0 13,100/13,088; N1 13,104/13,088;
N8 13,112/13,112; N64 13,244/13,240. These page-level differences do not establish
a material memory improvement. Linux `ru_maxrss` was 35,954,688 bytes for every
sample and is retained separately as a launch-inclusive high-water value,
including inherited pre-exec history; it is not substituted for VmHWM or
treated as compiler allocation size.

Every raw sample, duration, count and artifact remains available. Timing
validation checks schema, phase containment, positive clocks/memory, runtime
settings and artifact identity. It cannot authenticate the truth of a historical
host clock observation; hashes are identities, not execution attestations.

## Durable evidence and reproduction

- [Complete result, freeze, forty raw samples and derived distributions](R14_EXECUTION_RESULTS.json).
- [Complete 216-file evidence archive](R14_EXECUTION_EVIDENCE.tar.gz), including all sources, native objects/images, metadata and 3,969 observation traces.
- [Recipe and source contract](../spike/FORMAT.md).
- [Frozen experiment and validation commands](../leaf_entry/PROTOCOL.md).
- [Full integration record](R14_FULL_GATE.json).

Archive size: **509,323 bytes**; uncompressed regular-file content:
**15,047,964 bytes**. Every archive member was compared byte-for-byte with
the standalone evidence directory after packing.

```text
archive SHA256:
051ae98c40b3c097966510c3c74e4105f1644e8f6e81e9e3d3006c118f362045

original standalone result.json SHA256:
20e935ca5f19e0365ef8658aa0eedb84cc08b78277a0dcd48dc4202fc5051d07
```

Run the new layer with the same pinned external dependencies as the repository
gate:

```bash
python -m unittest spike.leaf_emitter_tests spike.leaf_checker_tests spike.leaf_execution_tests leaf_entry.tests
python -m leaf_entry.runner --clang /absolute/clang18/bin/clang-18 --out leaf_entry/results
python -m leaf_entry.runner --clang /absolute/clang18/bin/clang-18 --validate leaf_entry/results
```

Full integration now requires 28 layers, including the previous 26. The CI
validator independently requires the complete 3,969-observation/replay and
forty-build-sample matrix, then invokes copied validation code for another
complete replay. A full gate therefore executes 11,907 R14 native cases
(original, internal replay, CI replay), excluding focused probes and R13's
separate original/replay matrix. Correctness tests use independently decoded
native instructions; no accepted certificate bypasses complete-image checking.

## Remaining boundary and next step

The result supports an explicit, limited recipe. It does not make bank0
frameless, eliminate the remaining seven-instruction excess, change bank4/bank8,
admit owner-bearing leaves, or generalize the scalar grammar to loops or byte
algorithms. Physical timing, hardware cache behavior, semantic preservation
and broad compiler viability remain distinct evidence obligations.

The next step should add a separately frozen matched workload using actual
admitted call/local-storage behavior, or a separately specified language slice
if a useful workload cannot be expressed. Preserve the current legacy/leaf
evidence and failure semantics. Additional lowering changes require their own
closed recipe, mutations and paired observations; the measured reduction does
not authorize a hidden optimizer or source-body replay.
