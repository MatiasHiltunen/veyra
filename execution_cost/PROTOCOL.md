# R13 execution-cost protocol 1

This protocol freezes the first matched checked-add **execution and instruction-
observation** gate before its measurements. The shared semantic and ABI boundary
is in [CONTRACT.md](CONTRACT.md); machine-readable settings and source/vector
digests are in [protocol.json](protocol.json).

## Purpose and exclusions

The experiment answers whether both actual AArch64 implementations produce the
same mathematical outcome, honor the selected entry/return boundary, and what
complete architectural instruction observations and artifact sizes they incur
on each fixed input. It does not use host elapsed time as target time. Physical
runtime, cycles, latency, throughput, instruction-level parallelism, cache
behavior, Rust comparison and general C09 thresholds remain unmeasured.

This is a new closed corpus. R11's build/check cost corpus and protocol remain
unchanged. A reference compiler is allowed as a test dependency, while VEYRA
still directly emits and independently validates its actual image.

## Inputs frozen before execution

1. The twelve source specifications: N=0/1/8/64 crossed with bank0/4/8,
   common E=B=256 and bank-specific F/K.
2. Both generated source texts and hashes for each applicable N/bank.
3. Vector insertion order, first-occurrence deduplication, fixed mixer/seed and
   the complete vector-list hashes. Counts are 18/19/27/83 by increasing N.
4. Extents 240, 256 and 4096, followed in order; three ordered load biases
   `0x10000000`, `0x21111000`, `0x7f001000`.
5. Actual implementation, observer, oracle, compiler and dependency identities.
   Record the official compiler-archive hash, compiler-binary/supporting hashes,
   version output and platform before observing code counts. Never substitute
   another compiler version silently.
6. Exact compiler commands, environment, adapter bytes and disassembly/audit
   rules. Source-code shape or a version banner cannot substitute for the
   actual compiled-body audit.

The complete matrix is 3,969 executions per implementation. Iterate cases,
then vectors, extents and biases in the listed order, executing VEYRA before
the reference for each matched point. Compile each distinct source into a
bound artifact before its observations. Sharing an immutable, freshly admitted
reference artifact across bank variants is permitted; sharing mutable emulator
state across points is not. Each observation starts a fresh execution instance.

## Reference build

The pinned reference is official Clang **18.1.8**, targeting Cortex-A53 AArch64.
Protocol 2 adds explicit default-configuration suppression before the first
complete matrix. The [initial protocol](history/protocol_v1.json) is retained;
its generated sources, vectors, outcomes and count boundaries are unchanged.
Its argument list after the compiler executable is:

```text
--no-default-config
--target=aarch64-none-elf
-mcpu=cortex-a53
-O2
-std=c17
-ffixed-x28
-mgeneral-regs-only
-ffreestanding
-fno-builtin
-fno-stack-protector
-fno-unwind-tables
-fno-asynchronous-unwind-tables
-c kernel.c -o reference.o
```

The controlled environment is `PATH=/usr/bin:/bin`, `LANG=C`, `LC_ALL=C` and
`SOURCE_DATE_EPOCH=0`. If the pinned toolchain requires a regular sibling
`lib` directory, its exact `LD_LIBRARY_PATH` and dependency identities must be
recorded. The compiler archive and binary identities are recorded separately
because a path or text version is not a content identity.
The version probe also uses `--no-default-config`. The runtime `bin` and `lib`
directories have closed inventories; the library is the real pinned ABI-5
library, not a renamed ABI-6 substitute. Host libc, libstdc++, zlib and the
dynamic loader remain named environmental dependencies.

The reference body must pass the closed frameless/no-memory/no-call/no-FP
audit. If the selected compiler generates an unadmitted body, report the failure
and revise the experiment explicitly; do not lower the guard, drop the input
or change compiler options to obtain a preferred ratio after measurement.

## Observation and correctness gate

Every artifact is freshly admitted for the independently pinned interface
before execution. Both implementations run with the same arguments, stack
extent, bias and initial register patterns. Record the full result triple
`{status,result,failure}`, complete instruction observation, memory accesses,
minimum observed SP and preserved state.

The mathematical oracle checks stack refusal first, then `a + N*b` using
unbounded integers. All three result fields must agree. N=0 remains subject to
the stack policy. Arithmetic failures are reported with value 0; a stack abort
has no returned value.

`UC_HOOK_CODE` observations include the terminal BRK and exclude the sentinel.
They are attempted architectural instruction observations, not retired CPU
instructions or timing samples. Store enough trace evidence to recount totals
and reconcile any code-region partitions. Unknown traps, invalid accesses,
bad returns and instruction-budget exhaustion are failed executions.

No warmup rounds or timing statistics are defined: this is a deterministic
functional/count experiment. A failing matrix point is retained and causes
the gate to fail; it is not replaced with a successful retry. If a protocol or
implementation defect is repaired, preserve the failed attempt and freeze
the correction before another complete run.

## Required negative controls

- Wrong result or failure status despite a memory-safe execution.
- Missing/weakened reference guard and mismatched independent interface.
- x28 clobber, unexpected stack/data memory access or helper/branch escape.
- Unrecognized trap, step exhaustion, wrong return or corrupt preserved state.
- Source, compiler, object or final-image identity mismatch.
- Truncated/edited trace, inconsistent instruction total or forged outcome.

The existing VEYRA native-safety, mutation, correspondence and full-image gates
remain mandatory. The C reference's constrained audit is a separate mechanism;
passing it does not confer VEYRA's C06 claim on arbitrary compiler output.

## Reporting

Retain all 7,938 individual outcomes and their input/artifact bindings, plus
the independent expected values. For each workload and outcome class report
absolute complete instruction observations, diagnostic partitions and native
artifact sizes before any ratio. Keep all three banks and all N values visible,
including the N=0 overhead control and any unfavorable result.

Do not average across failure points to hide early exits, subtract the N=0
case from primary totals, omit the reference adapter, or turn the counts into
a speedup estimate. Compiler optimization may choose a different implementation
of the same mathematical function; that is admitted only when it preserves the
frozen outcome and entry/return contract. Observable algorithm/ABI matching does
not imply identical assurance, a complete preservation proof or equivalent
physical performance.
