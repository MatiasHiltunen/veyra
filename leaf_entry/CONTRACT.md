# R14 leaf-entry comparison boundary

This directory evaluates the opt-in `entry leaf16-v1` scalar entry recipe.
It does not replace the R13 baseline or extend the language with loops,
branches, buffers, owners, exceptions or a general optimizer. The recipe itself
is specified and checked in `spike/FORMAT.md` and `spike/checker.py`.

## Compared programs

The four programs contain 0, 1, 8 or 64 explicit checked unsigned additions.
Their public inputs, result/status convention, first-overflow result, stack
failure priority and 256-byte entry requirement are exactly the R13 bank0
contracts. Each VEYRA arm has `F=16`, `K=240`, `E=F+K=256` and `B=256`.
Both save FP/LR, retain the continuous x28 floor and allocate only F.

The legacy source is byte-for-byte identical to R13. The leaf source adds only
`entry leaf16-v1` to its pre-body declaration. That declaration forbids calls
and local storage, making F known before the body is consumed. The new recipe
materializes known E in one or two canonical instructions and omits the
general frame-size materialization/allocation sequence. It preserves the
two comparisons, both pre-store failure edges, FP/LR save and common epilogue.
The fixed source declaration, rather than a later scan of the body, chooses
the recipe.

The reference arm uses the exact R13 C sources, exact Clang 18.1.8 compiler,
same audited frameless integer-leaf body and same 32-byte guard adapter.
Independent current checks are still required. Frozen SHA256 identities
additionally bind every legacy VEYRA ELF and manifest, and every reference
ELF, to the retained R13 archive. A changed historical arm is rejected.

## Evidence requirements

The gate has 1,323 triples: four shapes, R13's 18/19/27/83 vectors, three stack
extents and three load biases. Each triple executes the legacy VEYRA image,
the new leaf image and the reference image: 3,969 actual Unicorn executions.
The source-independent arithmetic oracle applies to every arm, including
all stack failures and every possible overflowing addition ordinal.

`execution_cost.execution` supplies actual instruction/memory observations,
image admission, stack/ABI checks and deterministic replay. The R14 wrapper
also checks the independently derived entry recipe, preventing a valid legacy
image from being substituted for the leaf image or vice versa. A new complete
run rebuilds all eight VEYRA images and four reference images during validation
and replays all 3,969 observations. The CI validation repeats that work.

No digest is treated as an execution attestation. Trace consistency and replay
are checked against actual image bytes and independently reconstructed inputs.
Recomputed hashes do not justify false instruction counts, different inputs,
missing outcomes or an artifact from the wrong entry recipe.

## Host build-cost observations

For each shape, five pairs compare legacy and leaf emission in separate fresh
Python processes. The order alternates within pairs. All 40 samples retain
source/artifact identities, full manifest/verdict bytes, build/check phase
times and process memory observations. An exact-source rebuild and fresh
check bind each sample to its measured artifact.

The worker window begins after top-level imports and command-line parsing.
It includes compiler/checker import/prepare, compile, serialize, write,
read/parse, independent verify and postcheck phases, and ends before collecting
memory and writing the final sample report. Parent elapsed time includes process
launch, all imports, memory collection, final report output and process exit. Linux VmHWM and
VmRSS describe the whole worker process; separately recorded `ru_maxrss` can
include launch history and is not assumed to be smaller than, larger than or
equal to VmHWM. None is a compiler-only allocation count. Filesystem caches are
uncontrolled and no cold-cache claim is made. Python bytecode writes are
disabled. The environment pins Linux, Python 3.12, hash seed zero and default
GC thresholds.

Recorded positive clock and memory values can be structurally checked, but
cannot be reproduced by replaying a historical wall-clock sample. They remain
observations from a trusted measurement process. Validation never replaces
them with new timings or treats successful replay as an attestation of them.
Reference C compile-time diagnostics are not a matched compiler-speed result.

## Deliberate limits

Instruction hooks count executed architectural instructions, not hardware
cycles, latency, micro-operations or physical memory transactions. This corpus
does not establish general C09 success, source semantic preservation or an
arbitrary-program native-safety theorem. No performance threshold is applied.
The narrow comparison addresses only a measured fixed entry cost while keeping
its public stack requirement and saved-frame behavior equal.

High-E canonical one-/two-instruction boundaries, invalid local/call use,
mutated floor checks and saved-state failures belong to independent unit and
mutation tests. They are not additional rows in the E=256 performance corpus.

The R13 evidence archive is immutable. Its original freeze includes the original
tool sources and can be revalidated at commit
`2aad85ace55b36ddbd755d39d30fd5a2cffdbe6b`. Fresh R13 runs at later commits record
their actual tool hashes. R14 does not rewrite either the R13 protocol or its
historical results.
