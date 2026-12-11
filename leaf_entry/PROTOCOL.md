# Frozen R14 leaf-entry experiment

Protocol revision 1 is `protocol.json`, SHA256
`4488233f80db778f9c0d8ead00d2543df30575d65c9d982084fd0d04b07c07b5`.
It was frozen before the complete matrix or cost samples were run. The runner
rejects edits to these bytes. A new workload, policy or measurement window
requires another explicit protocol revision.

## Inputs and order

| Item | Frozen value |
| --- | --- |
| Parent revision | `2aad85ace55b36ddbd755d39d30fd5a2cffdbe6b` |
| Checked-add counts | 0, 1, 8, 64 |
| VEYRA bank and frame | bank0, 16 bytes, FP/LR preserved |
| VEYRA K/E/B | 240/256/256 bytes |
| Native arms | legacy, leaf16-v1, Clang reference |
| Stack extents | 240, 256, 4096 bytes |
| Load biases | `0x10000000`, `0x21111000`, `0x7f001000` |
| Vectors | Exact R13 first-deduplicated boundary and SplitMix vectors |
| Complete native rows | 1,323 triples / 3,969 observations |
| Outcome rows | 342 successful, 540 overflowing, 441 stack-aborting triples |
| Build pairs | Five per shape, alternating legacy/leaf-first order |
| Build samples | 40 fresh Python processes |
| Engines | Unicorn 2.1.4 and Capstone 5.0.6 |
| Reference | Pinned Clang 18.1.8, R13 arguments and exact retained ELF hashes |

Case order is increasing addition count. Within a case, use the R13 vector
order, then extent order, then load-bias order. Each row executes legacy,
leaf and reference in that order. Host emulation duration is not measured or
presented as target runtime. Build samples run before native observations,
after construction of the retained artifacts; each worker starts with a fresh
interpreter, while OS/page caches remain uncontrolled.

## Reproduction

Install the independently pinned reference compiler outside the checkout using
`tools/setup_reference_clang.py`. Use the same external Python dependencies as
the full repository gate. `VEYRA_REFERENCE_CLANG` is needed by tests, while the
runner takes an explicit executable path.

```bash
python -m unittest leaf_entry.tests
python -m leaf_entry.runner --clang /absolute/toolchain/bin/clang-18 --out leaf_entry/results
python -m leaf_entry.runner --clang /absolute/toolchain/bin/clang-18 --validate leaf_entry/results
```

The output directory must be new or empty. `freeze.json` records exact protocol,
runtime-source, generated-source/vector, plan, engine and toolchain identities
before compilation or execution. The directory then retains all source, object,
ELF, manifest and statistics files, 40 complete worker samples, `costs.json`,
`observations.jsonl` and `result.json`.

Validation reconstructs all plans independently, verifies an exact regular-file
inventory, rejects symlinks and duplicate/nonfinite JSON fields, checks exact
integer types, recompiles all artifacts, checks recipe identity and compares
every execution to the mathematical oracle. Every instruction/memory trace is
replayed from the retained image. It checks the source inventory, actual
compiler installation and evidence inventory again at the end. Incomplete runs,
changed recipes, swapped variants, reordered rows, extra rows or recomputed
hashes over false traces cannot pass.

The retained host timing distribution is reported without a threshold or a
claim of exact repeatability. Validation checks its schema, phase containment,
runtime settings, artifact identity and positive clock/memory values. It cannot
cryptographically establish the truth of a historical host observation.
The worker window excludes top-level imports/CLI parsing before entry and
memory collection/final sample output after its last timestamp. Its prepare
phase includes production compiler/checker imports. The separate parent clock
includes the entire process lifetime through exit.

The complete gate reports `format: veyra-leaf-entry-cost-1`, `status: pass`,
`triple_count: 1323`, `observation_count: 3969`, `replay_count: 3969` and
`build_sample_count: 40`. Passing the small unit-test excerpts cannot produce
that result. Performance findings must retain native counts/text/stack costs
and host build/check/size/memory observations together, including regressions.
