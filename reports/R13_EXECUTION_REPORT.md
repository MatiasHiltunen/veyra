# R13 execution report — matched scalar AArch64 instruction observations

**Executed:** 11 December 2026. **Parent:**
`acb27235b1112dd3c319ba684edd8faf93712b9f` (R12).

R13 implements stage 7c.1: the first matched comparison of actual VEYRA scalar
machine code and exact Clang 18.1.8 `-O2` code. It adds a frozen corpus, isolated
reference compiler provisioning, independent reference-byte admission, a native
execution observer, replayable evidence validation and two mandatory CI layers.
It changes no production emission/checking recipe and no R11/R12 cost workload.

The complete matrix passed: **3,969 pairs / 7,938 original executions**, followed
by **7,938 exact replay executions**. All result, overflow and insufficient-stack
outcomes matched an independent mathematical oracle. The
[result inventory](R13_EXECUTION_RESULTS.json) contains the full aggregates,
frozen input hashes, actual toolchain identity, artifact sizes and raw-file
inventory. The [950,230-byte evidence archive](R13_EXECUTION_EVIDENCE.tar.gz)
retains every source, ELF, manifest, C object, build diagnostic and observation.

## Scope and matched contract

The implemented scalar source language supports straight-line carries and
checked additions. It does not yet express the RFC's general loops, branches,
UTF-8/TLV parsers or OS benchmark algorithms. This experiment therefore uses
explicit chains of **0, 1, 8 and 64 unsigned additions**, each with `bank0`,
`bank4` and `bank8`. It claims results only for those twelve shapes.

For input registers `a,b`, a success returns `a + N*b` when representable in
64 bits; overflow returns value zero and status one. Every addition has the
same observable failure identity and no preceding external effects. The oracle
uses unbounded integers: monotonic unsigned prefixes overflow exactly when the
total exceeds the maximum. This reduction is specific to this corpus.

All implementations require **E=B=256 bytes** of entry headroom. VEYRA allocates
F=16/48/80 bytes, with K=240/208/176 bytes respectively. Clang's admitted leaf
allocates no frame, but its independently checked adapter enforces the same
256-byte precondition before entering compiled code. An extent of 240 takes
the pre-frame `BRK #0x51`; 256 and 4,096 admit ordinary execution. The comparison
counts all entry checks, adapters, arithmetic, frame saves/restores, failure
paths and returns. It does not subtract VEYRA overhead or omit the C guard.

The input plan has 18/19/27/83 vectors for N=0/1/8/64. It includes zero and
maximum values, arithmetic boundaries, every possible first-overflow ordinal,
and eight deterministic mixed pairs before first-occurrence deduplication.
Every vector uses all three stack extents and load biases `0x10000000`,
`0x21111000` and `0x7f001000`. Case, vector, extent, bias and implementation
ordering are frozen. The matrix contains 1,026 successful pairs, 1,620 overflow
pairs and 1,323 stack-abort pairs; none are filtered from the retained evidence.

## Reference compiler and actual-byte boundary

The [compiler pins](../tools/reference_clang18.json) identify the official LLVM
18.1.8 x86-64 Ubuntu release archive and the actual compiler executable:

```text
archive: 54ec30358afcc9fb8aa74307db3046f5187f9fb89fb37064cdde906e062ebf36
clang:   7cb5d097969e46eb669a3f834825e426e3661974dfa0749a3928923476891837
```

The initial official archive download exposed a missing `libtinfo.so.5` on the
runner. A second bootstrap uses the real Debian `libtinfo5` 6.4-4 library,
checking Debian's published package SHA256 and the extracted library digest.
It does not rename ABI-6 into ABI-5 or modify system package configuration.
The executable and library live outside the checkout. Runtime `bin` and `lib`
inventories are closed and rechecked before and after the gate. Host libc,
libstdc++, zlib and the dynamic loader remain environmental dependencies.

The LLVM archive hash was observed from its official HTTPS release and verified
on a second download before matrix execution; this is not an upstream-signature
verification. The package checksum source and successful bootstrap run are
linked from the pins file. No compiler binary is committed to this repository.

The [protocol](../execution_cost/PROTOCOL.md) pins the full command, including
`--target=aarch64-none-elf`, `-mcpu=cortex-a53`, `-O2`, `-ffixed-x28`,
`-mgeneral-regs-only`, `-ffreestanding`, `-fno-builtin` and disabled stack/unwind
helpers. **Protocol 2** also uses `--no-default-config` for compilation and
version probes, added during pre-matrix review to exclude ambient driver
configuration. The initial protocol remains in
[history](../execution_cost/history/protocol_v1.json). Source/vector identities
and outcome/count boundaries did not change; no complete protocol-1 matrix ran.

Clang produces an A64 object file with one `kernel` function. The separate
[reference auditor](../execution_cost/reference.py) rejects relocation-dependent
code, undefined helpers, extra allocated data/functions and unexplained bytes.
It admits only forward integer control flow, defined register/flag uses,
`RET x30`, and a memory-free, call-free, frameless body that cannot modify SP,
x28 or preserved registers. The adapter is eight stored instructions / 32 bytes.
The complete final ELF has canonical RO/RX segments with exact extents and no
executable zero-fill or unexplained file tail.

The body audit uses pinned Capstone 5.0.6 with explicit operand-transfer rules.
Its CMP rules read both inputs and define flags; they do not rely on Capstone's
generic alias register-access report. Actual Clang output required one narrow
object-parser repair: `$d.1` is admitted at the start of nonallocated `.comment`,
while a data mapping marker inside `.text` remains rejected. No instruction
policy was relaxed to admit the reference output.

This reference policy establishes a restricted execution boundary. It does not
prove C semantics or offer the full VEYRA native assurance claim. A safe wrong
result remains policy-admissible and is deliberately tested as an oracle
failure. The expected source/interface is pinned independently of candidate
metadata, and evidence validation recompiles the frozen sources to check that
retained objects and images really are this compiler's output.

## Observed instruction counts

These are complete **Unicorn 2.1.4 A64 instruction-hook observations**, including
the terminal BRK on abort and excluding the external return sentinel. They are
not cycles, micro-operations, physical memory transactions or target latency.
The following successful-path counts are exact for every corresponding valid
input, sufficient extent and load bias in the corpus:

| Checked additions | VEYRA bank0 | VEYRA bank4 | VEYRA bank8 | Clang `-O2`, guard included |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 22 | 30 | 38 | 9 |
| 1 | 24 | 32 | 40 | 11 |
| 8 | 38 | 46 | 54 | 25 |
| 64 | 150 | 158 | 166 | 137 |

Bank0 has 13 additional observed instructions on each successful path. Bank4
and bank8 add another 8 and 16 instructions respectively. At N=64, bank0's
count is approximately 1.095 times the reference count; at N=1 it is 2.182
times. These ratios describe this count metric only. They neither establish
the RFC's runtime thresholds nor show that every extra instruction has equal
hardware cost.

All insufficient-stack paths observe eight instructions for VEYRA and seven
for the reference, with zero data accesses or frame allocation. Overflow counts
depend on the first failing addition: for N=64, bank0 observes 24–150 and the
reference 12–137. The full result JSON retains all outcome groups and exact
totals instead of presenting successful cases alone.

Every ordinary bank0/4/8 path observes 2/6/10 stack write events and the same
number of read events, covering 16/48/80 bytes each way. The reference observes
no data-memory events. These are emulator hook events, not cache-line traffic.
The observer checks allocated-frame bounds, continuously reserved x28, exact
stack depth and ABI restoration; unused cleanup headroom is not writable frame
storage merely because it lies above x28.

### Native text sizes

| Additions | VEYRA bank0 | VEYRA bank4 | VEYRA bank8 | Reference including adapter |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 104 | 136 | 168 | 40 |
| 1 | 112 | 144 | 176 | 48 |
| 8 | 168 | 200 | 232 | 116 |
| 64 | 616 | 648 | 680 | 564 |

Values are bytes of complete text, including failure code. The result inventory
also records full ELF, C object, source and adapter/body sizes. Page-aligned
container padding is reported separately through ELF size, rather than
concealing text differences. Per-compile host-duration diagnostics are retained
as provenance but are not a matched build-time or memory comparison.

## Evidence validation and negative controls

The [observer](../execution_cost/execution.py) freshly admits each exact image
against the caller-owned contract before constructing Unicorn. It records
actual instruction words/PCs, stack/floor values, memory events and initial/final
registers. Replaying a record repeats admission and execution, then compares
the complete deterministic observation. Counts and hashes are derived from
retained events; replacing both a trace and its hash cannot manufacture a
passing replay.

The [matrix runner](../execution_cost/runner.py) reconstructs all 3,969 planned
rows independently, binds each observation to its exact planned inputs, checks
the mathematical result, rebuilds all 12 VEYRA images and four reference objects,
and replays every observation. An otherwise valid execution with different
inputs cannot substitute even when it returns the same result. Missing, extra,
duplicate, reordered, truncated and noncanonical rows are rejected.

The runner writes `pending_validation` with zero completed replays until its
full validation succeeds. Public validation rejects pending/failed reports and
noninteger count aliases. It checks evidence inventory/result identity again
after replay, binds historical library paths to the frozen installation, and
rejects symlinked evidence roots or files. Hashes identify retained bytes; they
do not cryptographically attest execution by an untrusted host.

Focused validation consists of **125 passing tests**: 74 reference/provisioning,
25 execution observer and 26 corpus/evidence tests. Compiler-dependent tests
use the actual pinned installation. Reference tests include 256 independently
rehash-adjusted adapter bit mutations, instruction/CFG/manifest/container
controls, and real extraction of all four C functions. Explicitly forced
execution probes exercise continuous x28, frame bounds, unexpected traps and
instruction-budget failure; those probes are not described as checker-accepted
programs. A separately compiled safe wrong-result VEYRA function passes native
admission/replay and fails the mathematical oracle, preserving the C06/C07
distinction. The CI wrapper has **24 passing integrity/isolation tests**.

The complete repository gate now has **26 mandatory layers**. It keeps the
earlier scalar/ownership/call, boot/MMU/context/user/IRQ/dispatch, finite-model
and R11 cost gates. Its new execution-count layer runs the complete matrix;
the wrapper then invokes the copied implementation's validator again before
retaining results. Thus a full gate performs 7,938 original native observations
plus 15,876 validation replays, **23,814 Unicorn executions**, apart from unit
probes. Across original construction and the two validation passes it builds
36 VEYRA artifacts and 12 Clang objects. This work is explicit validation cost,
not extra benchmark samples or a fast-build claim.

The [local full-gate record](R13_FULL_GATE.json) reports all 26 layers passed,
runner exit zero, unchanged copied inputs and no errors. Its freshly rebuilt
matrix produced an observation stream byte-for-byte identical to the separate
retained milestone run. This record identifies the local pre-publication
snapshot; the hosted workflow checks the final published commit separately.

## Reproduce the isolated layer

With the pinned test dependencies installed and Clang provisioned outside the
checkout:

```sh
python tools/setup_reference_clang.py --prefix ../veyra-reference-clang18
VEYRA_REFERENCE_CLANG=../veyra-reference-clang18/bin/clang-18 \
  python -m unittest execution_cost.reference_tests execution_cost.execution_tests execution_cost.runner_tests
python -m execution_cost.runner --clang ../veyra-reference-clang18/bin/clang-18 \
  --out execution_cost/results
python -m execution_cost.runner --clang ../veyra-reference-clang18/bin/clang-18 \
  --validate execution_cost/results
```

Use a new/empty output directory. To replay the retained milestone evidence,
extract the archive into a new directory and use that directory with
`--validate`. The archived SHA256 is
`fbd58635c4e723c973b1cc17f43770d6a3e1bc1eb2ff8c2af84d9c3db831b373`;
the original validated result SHA256 is
`a24cd7ff9ecb25571112b3cee36c1d16e62082a8cbee8d7d0919f834a736460c`.
The repository README supplies the complete QEMU/TLC/Clang gate command.

## Next implementation decision

The measured constant entry/frame work is the next concrete optimization target
for this closed leaf slice. A change must retain the common entry obligation,
result/failure semantics, independent final-byte checking and single source
traversal, with a versioned admitted recipe and paired observations on the same
corpus. Adding realistic branch/loop/buffer workloads requires new compiler and
checker rules before those workloads can support a broader comparison.

Physical cycles, cache behavior, syscall/OS timing, matched Rust results,
authoring/edit costs, SMP retirement, DMA and general C09 remain outside this
milestone. More specification agreement does not supply those measurements.
