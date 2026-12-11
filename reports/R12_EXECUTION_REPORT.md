# R12 execution report — compact scalar fixup metadata

**Executed:** 11 December 2026. **Parent:**
`8e01b18a560a54a5e569874b262226166419e864` (R11).

R12 implements the representation change identified by the R11 cost baseline:
scalar manifest 2 stores compact fixup records while preserving generated ELF
bytes, independently derived native contracts and complete image verification.
It introduces no source grammar, instruction selection, register-allocation,
ABI, optimization-IR, assembler or body-replay change.

## Representation and compatibility

The [format contract](../spike/FORMAT.md) freezes ten kind IDs. Each kind fixes
its mask, signedness, scale, representable range and section. Site coordinates
determine section-relative offsets. A sorted symbol pool interns target and
pair names, and each patch record retains six variable fields:

```text
[site_rva, kind_id, target_symbol_index, target_rva, pair_symbol_index, value]
```

The compact object has exact keys and a version tag. Records are strictly
ordered, unique and complete; integer fields reject booleans/floats/strings;
null is admitted only in the specified target/pair roles; every symbol is used.
The checker reconstructs sites from actual instructions and immutable table
cells before checking these proposals. It checks every variable field, the
kind's domain and the masked final word, without importing the emitter's packer
or reconstructing verbose proposal dictionaries. Existing frame, guard, call,
initialized-cell, same-cell rel32 and complete ELF obligations remain in force.

`compile_source(text)` and the CLI now default to manifest 2. Passing
`manifest_version=1` or `--manifest-version 1` retains exact historical output.
All six committed v1 fixture ELF/manifest pairs remain unchanged. Version 1 has
its original validation path; mixed profile/schema versions are rejected.
Equivalence concerns corresponding canonical manifests, not all legacy
spellings: unordered v1 records remain accepted, whereas v2 is canonical.

The emitter still uses its existing internal typed patch records. It packs
resolved metadata during disclosed finalization, after committing and patching
native bytes. This is serialized-metadata compaction, not a claim that internal
patch state or all proof/debug data has been minimized.

## Independent correctness controls

- The emitter suite has **30 methods**, including exact historical fixture
  equality, default/legacy API and CLI behavior, strict version arguments,
  preserved stats and non-fixup fields, and all ten compact kind IDs.
- The independent [fixup suite](../spike/fixup_tests.py) has **24 methods**. It
  constructs its own v1-to-v2 test projection from immutable fixtures, compares
  complete derived verdicts, and rejects **340 corresponding semantic mutation
  pairs** under both representations. Additional controls cover schema hybrids,
  numeric type aliases, missing/duplicate/unordered sites, unused symbols,
  wrong target/pair identities and coordinated unsafe native-byte edits.
- Valid high F/E chunks and negative ADRP displacements remain covered. A
  fixture places ADRP at a page's final instruction and its paired ADD in the
  next page, checking the same-cell anchor at four load biases. Because this
  closed ELF layout puts cells before text, negative rel32 is a rejection
  control, not a newly admitted layout.
- The integration runner independently compiles both representations and
  requires exact ELF and verifier-verdict equality before execution. Native
  mutation results are retained separately for both formats. A changed safe
  literal remains accepted by native safety and fails the source-result oracle;
  compact metadata does not collapse C06 into C07.
- The new [comparison harness](../cost_baseline/comparison.py) has **28 test
  methods** for paired-case identities, unchanged contracts/artifacts, frozen
  inputs, retained regressions, host/order checks, bytecode-cache controls and
  evidence validation. Directory-scan failures and record replacement between
  validation and hashing are explicit rejection controls.
  These synthetic tests do not generate timing evidence.

The first positive schema tests found a null-target implementation bug: frame
sites explicitly stored `target_rva=None`, but the initial compact checker used
field presence to demand an integer. It rejected valid images. The corrected
rule distinguishes a null derived target; the complete positive/mutation suite
then passed. No accepted unsafe artifact was found in that test cycle.

## Paired cost method

The final [comparison protocol](../cost_baseline/COMPARISON_PROTOCOL.md), version
2, was frozen before its sampling. It requires a fresh R11 run from the exact parent commit,
followed by a fresh R12 run on the same host, with the original corpus, adapters,
worker, runner, sample order and cost protocol unchanged. Each run includes
19 warmups and seven measured rounds per case, totaling 152 samples; the pair
retains all 304 observations. No other heavy test workload runs intentionally
alongside the measurements.

Both application source trees must have zero `.pyc` files before and after each
run. The controller runs with `-B`, launches the unchanged baseline with `-B`
and `PYTHONDONTWRITEBYTECODE=1`, and rejects enumeration failures. It does not
delete caches automatically. The recorded purge removed only generated
application cache files. Wrapper scans and evidence validation occur outside
the measured worker intervals. Standard-library bytecode, filesystem caches,
CPU caches, frequency and background host load are not controlled.

The comparator invokes each original checkout's complete evidence validator,
checks the R11 input inventory against pinned Git blobs, and compares all
paired ELF/verdict identities and independently pinned interfaces. Only scalar
manifest `format` and `fixups` may differ; non-scalar artifacts remain identical.
It retains original inventories, host signatures, load/frequency observations,
raw samples and validation logs, and reports every case rather than a selected
aggregate score.

Fixed before-then-after blocks are not randomized or temporally interleaved.
Matching rounds matches workload identity, not host-load conditions. There are
no significance, p99, confidence-interval or performance-threshold claims. RSS
remains the R11 kernel-reported current-executable estimate, including Python,
artifacts and harness state through the defined boundary. Complete subprocess
time includes startup, imports and measurement bookkeeping; phase medians are
not additive. This experiment measures host build/check cost, not generated
native runtime or a Rust/Clang comparison.

### Preserved measurement corrections

Three complete pairs are retained, with no sample selection between them:

1. [Protocol 1](R12_PROTOCOL1_COMPARISON.json) completed successfully, but a
   post-run inventory found four generated application bytecode files in the
   fresh R11 checkout and 72 in R12. Suppressing new bytecode writes had not
   prevented existing caches from being read. This confounded the first pair's
   process-time and RSS observations. Its original harness, cache observation
   and purge inventory are preserved in
   [the protocol-1 history](../cost_baseline/history/r12_protocol1/README.md).
2. The [initial cache-controlled pair](R12_CACHE_CONTROL_INITIAL_COMPARISON.json)
   passed with empty cache inventories. Concurrent read-only review found two
   fail-closed harness gaps: `os.walk` could silently skip an enumeration error,
   and a cache-record digest came from a second read without checking identity
   with the validated bytes. Neither event was observed in the actual runs.
   The [initial controller and measured source inventory](../cost_baseline/history/r12_cache_control_initial/README.md)
   are retained; both gaps received focused regression tests.
3. The final complete pair uses the hardened controller and comparator under
   the same protocol 2. The corpus, sample count, order, original worker/runner
   and timing boundaries remain unchanged. The results below use this entire
   pair; earlier pairs are historical evidence rather than alternative samples.

All three pairs retain their exact measured implementation hashes and raw
observations. The representation change and production compiler/checker bytes
were frozen throughout these measurement corrections.

## Observed results

The [complete final comparison](R12_COST_COMPARISON.json) passed all 19 cases
and retains 304 original observations: 38 warmups and 266 measured samples.
Every paired sample has identical ELF bytes and independently derived
admission verdicts. The ten scalar cases differ only in manifest `format`
and `fixups`; the nine non-scalar cases retain identical manifests as well.
Both source inventories stayed unchanged, and all four pre/post application
bytecode-cache scans were empty.

### Exact metadata sizes

The largest case, `scalar_bank8_8192`, retains all **8,200** patch records:

| Artifact component | R11 bytes | R12 bytes | Change |
| --- | ---: | ---: | --- |
| Complete ELF | 69,800 | 69,800 | Identical |
| Executable segment | 65,704 | 65,704 | Identical |
| Full manifest | 2,470,595 | 955,123 | 61.34% smaller |
| Manifest excluding designated diagnostics | 1,752,189 | 236,717 | 86.49% smaller |
| Fixup value alone, compact JSON encoding | 1,751,253 | 235,781 | Same 8,200 obligations |
| Designated diagnostic metadata | 718,406 | 718,406 | Identical |
| Derived admission verdict | 1,067 | 1,067 | Identical |

The reduced manifest remains a complete profile manifest after the frozen
harness removes its designated diagnostic fields. It is not a minimal
certificate or a claim that every remaining metadata byte is necessary.

### Complete per-case cost observations

Each cell is **R11 → R12**, using the median of seven measured repetitions.
Times are milliseconds; RSS is MiB (`VmHWM`, bytes divided by 1,048,576).
Complete-process time includes startup/imports and measurement bookkeeping.
The raw comparison additionally retains CPU times, all phase distributions,
min/max/MAD, matched-round deltas and ratios, and absolute artifact sizes.

| Case | Compile ms | Verify ms | Complete process ms | Observed RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| `call_owner` | 0.746 → 0.740 | 6.880 → 6.980 | 91.303 → 95.282 | 17.301 → 17.570 |
| `cold_boot` | 0.553 → 0.569 | 4.394 → 4.218 | 73.557 → 79.979 | 17.133 → 17.379 |
| `kernel_context` | 1.013 → 1.167 | 11.166 → 11.046 | 128.850 → 128.748 | 18.066 → 18.367 |
| `mmu_owner` | 1.541 → 1.607 | 14.810 → 14.417 | 128.704 → 126.920 | 17.895 → 18.207 |
| `owner_n1_k16` | 0.333 → 0.319 | 6.120 → 5.833 | 85.613 → 84.340 | 17.254 → 17.504 |
| `owner_n8_k256` | 0.316 → 0.367 | 6.130 → 6.077 | 87.976 → 84.946 | 17.246 → 17.500 |
| `scalar_bank0_1024` | 5.377 → 5.926 | 9.789 → 10.023 | 96.452 → 100.252 | 19.297 → 18.297 |
| `scalar_bank0_64` | 0.520 → 0.553 | 0.813 → 0.978 | 66.865 → 77.627 | 17.039 → 17.375 |
| `scalar_bank0_8192` | 45.383 → 50.858 | 83.408 → 91.460 | 368.704 → 286.375 | 47.105 → 35.371 |
| `scalar_bank4_1024` | 5.458 → 6.028 | 10.578 → 10.636 | 100.618 → 90.242 | 19.301 → 18.301 |
| `scalar_bank4_64` | 0.599 → 0.587 | 0.944 → 0.947 | 69.148 → 79.399 | 17.039 → 17.375 |
| `scalar_bank4_8192` | 46.033 → 53.268 | 87.843 → 91.628 | 359.701 → 288.164 | 47.121 → 35.367 |
| `scalar_bank8_1024` | 5.384 → 6.282 | 10.626 → 10.497 | 99.045 → 96.934 | 19.301 → 18.305 |
| `scalar_bank8_64` | 0.541 → 0.606 | 0.923 → 0.904 | 65.852 → 72.831 | 17.039 → 17.375 |
| `scalar_bank8_8192` | 50.143 → 49.454 | 84.177 → 79.509 | 354.456 → 274.153 | 47.121 → 35.367 |
| `scalar_rel32` | 0.440 → 0.389 | 0.622 → 0.625 | 76.302 → 70.955 | 17.012 → 17.328 |
| `timer_irq` | 2.982 → 2.951 | 31.881 → 34.082 | 160.174 → 169.388 | 19.957 → 19.980 |
| `two_task_dispatch` | 5.961 → 6.111 | 65.274 → 69.040 | 218.461 → 246.395 | 22.715 → 22.727 |
| `user_context` | 2.844 → 3.211 | 29.882 → 31.656 | 157.059 → 168.457 | 19.094 → 19.359 |

The large scalar cases show materially smaller serialized metadata and
lower observed RSS, with complete-process medians about 20–23% lower in
this pair. The other costs are mixed. For example, `scalar_bank0_8192`
compile time rises from 45.383 to 50.858 ms and verification from 83.408
to 91.460 ms; `scalar_bank0_64` complete-process time rises from 66.865
to 77.627 ms. Non-scalar controls also vary, including two-task dispatch
at 218.461 → 246.395 ms. They share imported Python implementation code,
and unchanged native artifacts do not imply identical startup/import cost.

The decision to retain manifest 2 rests on exact artifact reduction plus
the correctness/compatibility gates and the complete observed tradeoff.
There is no aggregate speedup score, significance claim or conclusion that
every compiler/checker workload becomes faster. The before/after order,
uncontrolled host effects and seven observations per case limit causal
interpretation of time differences.

### Measurement identity

The recorded host is Linux x86-64 on an AMD EPYC 9V74, Python 3.12.16.
The affinity set contains nine logical CPUs; no single-core affinity or
frequency lock was imposed. CPU frequency observations were unavailable.
The complete environment, executable digest and load observations are
embedded in both freezes.

| Record | SHA256 |
| --- | --- |
| Unchanged R11 cost protocol 2 | `511ccbef128e41d3c9b31830d38b019db4e1b5682ccb36383c3b17a33e534d16` |
| Unchanged corpus | `b255e9cf599a7052efddc3d4edb1a0f24312be8d0cc75ce78105b0217c88fd98` |
| Comparison protocol 2 | `9c4764e0ef6e81b013e36b12fb9e20630b207d29e34bbccc41b9bf944c0057f0` |
| Final comparison | `706a962511cb6bc0042d691f49d026412d7051da14acc3f63881d52705aa2d3d` |
| R11 evidence inventory | `81c577016fe0be1f1b975ed5fcacf08eba8c6a7fd102a77834ba85213bcaf2b0` |
| R12 evidence inventory | `5b06595d163b09130517d2250371ab6f231c534afcc652671fb2cc215c2186c4` |

The final measurement inventories bind 96 R11 and 100 R12 implementation
inputs. The raw report includes both cache-control records, their hashes,
the exact original evidence-validator subprocess logs and every measured
source change. These hashes are observed provenance, not signed attestations.

## Full repository gate

The full gate requires **24 layers**, adding compact-fixup validation and paired
comparison integrity to R11's 22 layers. The original cost smoke remains a
three-case integrity run, separate from the full paired measurement.

The final isolated run, `.ci-artifacts/r12-full-v2`, passed every layer with
`full_gate=true`, runner exit 0, `source_unchanged=true`, no changed inputs and
no errors. All 97 executable Python inputs match the final working tree.
The snapshot contains 283 total input files; this report and milestone/status
documentation were finalized after execution. The published commit receives
the same complete gate through GitHub Actions.

| Evidence | Final local result |
| --- | --- |
| Scalar emitter / legacy checker / compact-schema methods | 30 / 14 / 24 passed |
| Paired semantic fixup mutations | 340 pairs rejected under both representations |
| Scalar source/interpreter/Unicorn execution cases | 540 passed |
| Integration image mutations | 37 v2 and 37 v1 rejected |
| Legacy/default native bytes and derived verdicts | Identical for all integration fixtures |
| Original cost harness / new comparison-control methods | 31 / 28 passed |
| Frozen cost smoke | Three cases passed, separate from the complete measured pair |
| QEMU boot / MMU / context / user / IRQ / dispatch executions | 30 / 42 / 39 / 49 / 41 / 33 passed, 234 total |
| Required lifecycle/model layer | Passed with TLC enabled and negative controls retained |
| Fresh evidence inventory | 2,912 files individually hash-verified |

The final evidence inventory SHA256 is
`115df0ba54683026c84c9963f78970dd61f63affeaf776714eb6f7b1dda7eccf`.
The pinned QEMU 9.2.0 executable has SHA256
`f73221cb18fa8cfa9be76f5c404b8b30482fbfd4b76266eeb8de4f0fbeffeab9`.
Unicorn 2.1.4 and Capstone 5.0.6 supply the separate scalar execution/decoding
observations. The safe-but-wrong literal witness still passes native safety
and fails source-result correspondence as intended.

## Reproduction

```sh
python spike/emitter_tests.py
python spike/checker_tests.py
python spike/fixup_tests.py
python -m cost_baseline.comparison_tests
git worktree add --detach /absolute/r11-reference 8e01b18a560a54a5e569874b262226166419e864
```

After explicitly recording and removing generated application bytecode caches,
run the controllers from the R12 checkout with different fresh output paths:

```sh
python -B -m cost_baseline.cache_control --source /absolute/r11-reference \
  --out /absolute/before-evidence --record /absolute/before-cache.json
python -B -m cost_baseline.cache_control --source /absolute/r12-checkout \
  --out /absolute/after-evidence --record /absolute/after-cache.json
```

Then, from the R12 checkout:

```sh
python -B -m cost_baseline.comparison \
  --before-source /absolute/r11-reference --before /absolute/before-evidence \
  --after-source /absolute/r12-checkout --after /absolute/after-evidence \
  --before-cache-record /absolute/before-cache.json \
  --after-cache-record /absolute/after-cache.json \
  --out /absolute/new/comparison.json
python tools/ci_verify.py --artifacts .ci-artifacts/full-run \
  --qemu /path/to/pinned/qemu-system-aarch64 \
  --qemu-build-record /path/to/pinned/qemu-build.json
```

Measurement requires Linux/Python 3.12. The complete correctness gate retains
the pinned Unicorn, Capstone, TLC and QEMU dependencies. Full checking remains
mandatory for every image; no reusable-certificate acceptance is introduced.

## Scope and next decision

R12's evidence applies to the implemented closed scalar grammar and existing
cost corpus. It provides no general safety/preservation theorem, physical A53
latency result, incremental-build claim or completion of C09. Ownership/device
manifests, live owner-bearing suspension, broader scheduling, native SMP/root
retirement and DMA retain their separate contracts and evidence gates.

The next cost stage remains matched-workload native execution and comparator
evidence. Any additional metadata or runtime change must preserve the existing
correctness gates and retain its complete cost tuple.
