# R11 execution report — reproducible cost baseline

**Executed:** 11 December 2026. **Parent:**
`8d5fa16770858adb9ac1941e7f28943cffb31642` (R10).

R11 implements a frozen cost harness for the existing Python compiler/checker
slices. It collects emission, complete image admission, serialization/readback,
size and memory observations in one paired record per fresh process. Production
emitters and checkers are unchanged. The one-traversal/direct-emission boundary
and mandatory full-image validation remain intact.

The reported protocol-2 baseline completed **152 subprocess samples**: 19
warmups and 133 measured samples, seven per case. Every generated artifact
passed fresh full-image checking and an independently pinned interface. All
96 inventoried implementation/configuration/source files remained unchanged,
and all 1,066 evidence files matched the complete checksum inventory (the
inventory itself is the 1,067th file). Repeated builds retained identical ELF,
manifest and verdict identities and sizes for each case.

This is build/check cost evidence for closed implemented grammars. It is not a
native-runtime result, physical A53 performance result, matched Rust/Clang
comparison, incremental rebuild study or proof of the RFC's C09 hypothesis.

## Implementation and frozen protocol

The new [protocol](../cost_baseline/PROTOCOL.md) and
[settings](../cost_baseline/protocol.json) pin the 19 cases, one warmup, seven
measured rounds, deterministic rotation, 120-second sample timeout, Linux/
Python 3.12 environment and absence of timing thresholds. The
[corpus](../cost_baseline/corpus.json) binds all source bytes, generated scalar
program lengths and independently declared caller contracts.

| Component | Purpose |
| --- | --- |
| [corpus.py](../cost_baseline/corpus.py) | Frozen inputs and adapters; rebuild imported owner/caller dependencies every sample |
| [worker.py](../cost_baseline/worker.py) | Compile, persist, read back and freshly admit one image in a fresh process |
| [runner.py](../cost_baseline/runner.py) | Enforce order/counts, retain every observation, validate evidence and aggregate per-case distributions |
| [tests.py](../cost_baseline/tests.py) | Adversarial measurement/evidence controls, including actual three-process smoke execution |

Each sample separately records wall and CPU durations for preparation,
compilation, full/reduced manifest serialization, writes, read/parse,
verification and postchecks. The parent records complete subprocess elapsed
time, including Python startup, imports and report output. These overlapping
intervals are not added. In particular, adding phase medians would not produce
the median complete-command cost.

Canonical manifests retain their full production input, including diagnostics.
The separately sized projection recursively removes only ignored operations/
stats keys in these current schemas. It is not called a minimal certificate.
Every sample also records verdict-output size, actual ELF and PT_LOAD extents,
source bytes, exact file hashes, runtime controls and per-case entry contracts.
All writes are ordinary buffered writes without fsync; filesystem caches are
not flushed. No test emulator or native program is executed inside a sample.

## Protocol correction: pre-exec RSS contamination

Protocol 1 completed its full run before the RSS anomaly was noticed. Sixteen
of the 19 cases reported the same 46,268,416-byte high-water value as the
coordinator. A separate retained
[diagnostic](../cost_baseline/history/memory_diagnostic.json) reproduced the
cause: after a parent held and released 128 MiB, a fresh default-launch child
reported ru_maxrss=141,312 KiB while its own VmHWM stayed near 7,740 KiB.

Linux [documents](https://www.man7.org/linux/man-pages/man2/getrusage.2.html)
that resource usage survives exec. The
[kernel proc documentation](https://www.kernel.org/doc/html/v6.12/filesystems/proc.html)
defines VmHWM and notes approximate asynchronous RSS accounting. Protocol 2
therefore uses current-executable VmHWM as the primary kernel-reported memory
estimate and retains VmRSS and launch-inclusive ru_maxrss as distinct fields.
The observation includes Python, imports, artifacts, checker and harness state
through the stated boundary, not just compiler allocation. It does not cover
an exact peak through final report output/exit or simultaneous process-tree RSS.

The [original raw observations](R11_PROTOCOL1_OBSERVATIONS.json), original
protocol and [exact measured harness](../cost_baseline/history/README.md) remain
preserved. All 96 original source identities were verified before archival.
Version 2 was frozen before its own run. Case selection, order, warmups, sample
count, timing boundaries and absence of thresholds did not change. No times
are selected between runs; all ELF/manifest/verdict identities and sizes match
across the two protocols. Only version-2 observations appear below.

## Measurement host and results

Host: Linux 6.18.64 x86-64/glibc 2.41, Python 3.12.16, reported AMD EPYC 9V74
80-Core Processor, visible affinity CPUs 0..8. Frequency/governor data were
unavailable and no frequency lock was imposed. Initial load averages were
0.0059/0.1006/0.1978. No other test workload was intentionally run concurrently.
These are host observations, not a controlled physical-hardware benchmark.

The table reports seven-sample medians. Process ms is the complete worker
subprocess wall observation; VmHWM is the kernel-reported RSS high-water
estimate in MiB. Executable spans and images include prescribed padding,
vectors and static data; the cases have different assurance scopes. The three
banks at each scalar length share arithmetic/failure order under their own
admitted stack contracts, but have different frame/headroom/ceiling contracts.

| Case | Compile ms | Verify ms | Process ms | VmHWM MiB | ELF bytes | Full manifest bytes | Without diagnostics |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| call_owner | 0.833 | 7.050 | 68.181 | 13.48 | 4,776 | 10,589 | 7,761 |
| cold_boot | 0.575 | 4.390 | 58.066 | 13.23 | 8,448 | 7,968 | 7,083 |
| kernel_context | 1.141 | 12.041 | 76.912 | 14.32 | 32,768 | 10,487 | 9,657 |
| mmu_owner | 1.572 | 15.299 | 81.098 | 14.34 | 28,672 | 17,653 | 13,859 |
| owner_n1_k16 | 0.320 | 5.949 | 63.567 | 13.35 | 4,632 | 6,630 | 4,956 |
| owner_n8_k256 | 0.316 | 6.300 | 61.163 | 13.34 | 4,632 | 6,635 | 4,957 |
| scalar_bank0_1024 | 5.986 | 10.748 | 89.002 | 17.29 | 12,392 | 304,217 | 218,657 |
| scalar_bank0_64 | 0.512 | 0.848 | 54.654 | 13.02 | 4,712 | 22,060 | 15,836 |
| scalar_bank0_8192 | 49.213 | 95.155 | 355.358 | 48.64 | 69,736 | 2,454,184 | 1,752,172 |
| scalar_bank4_1024 | 6.149 | 10.603 | 88.817 | 17.31 | 12,424 | 306,278 | 218,664 |
| scalar_bank4_64 | 0.668 | 0.969 | 55.316 | 13.02 | 4,744 | 22,193 | 15,839 |
| scalar_bank4_8192 | 50.676 | 92.656 | 354.570 | 48.65 | 69,768 | 2,470,583 | 1,752,181 |
| scalar_bank8_1024 | 5.977 | 11.780 | 93.036 | 17.31 | 12,456 | 306,288 | 218,670 |
| scalar_bank8_64 | 0.545 | 0.973 | 56.386 | 13.02 | 4,776 | 22,195 | 15,841 |
| scalar_bank8_8192 | 47.478 | 89.190 | 339.808 | 48.66 | 69,800 | 2,470,595 | 1,752,189 |
| scalar_rel32 | 0.348 | 0.661 | 53.144 | 13.02 | 4,516 | 9,621 | 7,765 |
| timer_irq | 3.373 | 33.164 | 104.618 | 15.75 | 53,248 | 22,911 | 21,875 |
| two_task_dispatch | 6.372 | 71.489 | 156.484 | 18.27 | 73,728 | 54,066 | 52,684 |
| user_context | 3.343 | 31.940 | 99.190 | 15.75 | 45,056 | 21,656 | 20,622 |

The [complete raw result file](R11_COST_BASELINE.json) retains all 152 original
worker/parent tuples, source/runtime provenance, artifact hashes and aggregate
minimum/median/maximum/MAD fields. Warmups are labeled and excluded from the
aggregates. There are no discarded slow samples, confidence-interval claims,
p99 estimates or performance pass/fail thresholds.

## Findings and practical limits

1. **Full verification is material work.** For the two-task dispatch image,
   median compile time is 6.372 ms, fresh verification/admission 71.489 ms and
   complete subprocess time 156.484 ms. Its kernel-reported high-water RSS is
   about 18.27 MiB. Those values cannot be added or interpreted as target execution
   latency. The verifier derives concrete record/dispatch flow, not only a file
   hash check.
2. **Scalar metadata is a specific cost target.** The bank8/8192-add case has
   65,704 executable bytes, a 69,800-byte ELF and 2,470,595 bytes of full canonical
   manifest. Removing ignored diagnostics leaves 1,752,189 bytes. Its 8,200 typed
   fixup records alone serialize to 1,751,253 bytes: 99.95% of that remaining
   manifest and about 26.67 times the executable extent. This is measured
   representation overhead, not a lower bound imposed by one traversal.
3. **Serialization and validation bookkeeping matter.** In that same case,
   median compile/verify are 47.478/89.190 ms. Full/reduced serialization is 57.257 ms,
   read/parse 38.248 ms and postcheck 50.292 ms; whole subprocess median is 339.808 ms.
   Reduced-projection serialization and repeated hash/immutability checks are
   disclosed harness work. This complete command is not pure compiler time.
4. **Variation prevents small rankings.** The largest bank8 complete process
   spans 324.317..431.335 ms with 15.491 ms MAD; verification spans 82.915..112.304 ms.
   Dispatch complete-process time spans 140.679..193.964 ms. Bank differences in
   this small, uncontrolled host sample do not establish native speed or an
   optimal register policy.
5. **Current coverage remains small.** Only the scalar chains increase actual
   instruction count; the largest text is about 64 KiB. Boot profiles are separate
   workloads. No 1 MiB/10 MiB extrapolation, general optimization claim or physical
   runtime threshold follows from these samples.

## Harness validation and repository gate

The focused harness suite passes **31 test methods**, including a real
three-process protocol-2 smoke run. Controls cover the corpus/prepare source
read race, independently pinned caller expectations, numeric type confusion,
canonical JSON, phase enclosure, artifact/manifest/source changes, rehashed
verdicts, missing/extra/duplicate samples, altered commands/logs/aggregates,
nonempty/symlink output preservation, timeout retention and memory-counter
parsing. Missing procfs rejects; it does not silently revert to the contaminated
resource metric. There is no ordering assumption between the two RSS interfaces.

CI now requires two additional layers: harness integrity tests and the fixed
three-case smoke, making 22 mandatory layers. The isolated wrapper requires
that smoke's own fresh validated artifacts; an exit 0 summary cannot replace
missing samples. Its 15 evidence-isolation tests pass. The smoke is explicitly
not a full performance baseline and has no timing threshold.

The fresh isolated full repository run passed all **22 layers**, including
**234 QEMU executions** across cold boot (30), static MMU (42), kernel context
(39), user context (49), timer IRQ (41) and two-task dispatch (33). All 93 Python
source files matched the run's input inventory. The lifecycle model's corrected
variant passed both explorers (3,296 distinct states); all four deliberately
broken variants produced their expected violations or deadlock. The fixed
three-case cost smoke passed independently of the 152-sample release baseline.

The local integration evidence is retained under `.ci-artifacts/r11-full`.
All 2,909 listed evidence files passed SHA256 verification with no missing or
extra files; the inventory is the 2,910th file. Its SHA256 is
`0a0f28f7a68bd951bdb62935d85e2d072c9df6089c190954053e0ca4688a7cba`.
This report was finalized after that run; production and measurement source
files were unchanged. GitHub Actions repeats the complete gate on publication.

## Reproduction and retained data

```sh
python -m cost_baseline.tests
python -m cost_baseline.runner --mode baseline --out .ci-artifacts/cost-baseline
python -m cost_baseline.runner --validate --mode baseline --out .ci-artifacts/cost-baseline
python tools/ci_verify_tests.py
python tools/ci_verify.py --artifacts .ci-artifacts/full-run \
  --qemu /path/to/pinned/qemu-system-aarch64 \
  --qemu-build-record /path/to/pinned/qemu-build.json
```

The standalone baseline needs Linux/Python 3.12 and no third-party measurement
package. The full gate retains its pinned Unicorn/Capstone/TLC/QEMU dependencies.
Outputs must be new or empty. Every sample retains image, manifest, admission
verdict, worker result, parent observation and stdout/stderr. Baseline evidence
contains 1,067 files including its inventory; the committed raw data binds them
by artifact identities and inventory hash. Generated images can be regenerated
from the frozen sources. Hashes are observed provenance, not signed attestations.

## Next implementation decision

The next bounded improvement is a versioned compact representation of redundant
scalar fixup metadata. Preserve exact native bytes and independent checks of
field masks, signedness, scale, bounds, target contracts and placement equations.
Use the unchanged corpus for paired before/after build/check/size observations;
do not remove full validation or introduce an optimizer/IR/replay to improve a
number. A new accepted representation needs its own mutations and equivalence
gate. Its success is not assumed by this baseline.

Native runtime/comparator measurements remain open. Live owner-bearing
suspension, broader scheduling, SMP/root retirement, DMA and reusable
certificates retain their separate implementation/evidence gates.
