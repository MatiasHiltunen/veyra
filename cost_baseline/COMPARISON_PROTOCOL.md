# R12 paired cost comparison, protocol 2

This protocol revision is frozen before either cache-controlled baseline is run. It compares
the R11 implementation at commit `8e01b18a560a54a5e569874b262226166419e864`
with the compact scalar-fixup implementation, using unchanged R11 cost protocol
2, corpus, adapters, worker and runner. It introduces no timing threshold and
does not measure generated native-program execution.

Protocol 1 completed before an application bytecode-cache confound was found:
the R11 checkout and current checkout had different inventories of generated
`.pyc` files. Python's `-B`/`PYTHONDONTWRITEBYTECODE` disables writing bytecode;
it does not disable reading existing caches. The complete first comparison,
original comparison implementation and post-run cache observation are preserved
under `reports/R12_PROTOCOL1_COMPARISON.json` and `history/r12_protocol1/`.
No timing results are selected between pairs. Protocol 2 changes only this
cache-setup/control requirement; corpus, sample counts, order and timed boundaries
remain the original frozen R11 protocol 2.

## Runs and matching

Create an unmodified checkout of the pinned R11 commit for the **before** run.
Freeze the **after** implementation before sampling. Run the entire baseline
once in each checkout, before then after, on the same host without an intentional
concurrent heavy workload. Each run has the same 19 warmups and 133 measured
samples, fixed case order/rotation and seven measured rounds per case. Retain
every sample. A failure is not replaced with a faster retry.

The comparator first invokes the original frozen evidence validator in each
explicitly supplied source checkout. It checks the complete original artifact
inventory, including exact source hashes and saved worker commands. The before
source inventory must also match the independently pinned Git commit. All five
runtime harness modules and the frozen corpus, protocol and protocol prose must
remain unchanged between implementations. The source difference list is retained.

Both runs must have the same Python executable digest/build, OS/CPU/machine,
affinity, clock, GC and controlled-environment observations. Load and observed
frequency are retained separately and are allowed to vary. Equal observations
are not cryptographic proof that two runs used the same physical host. The
operator's sequential same-host setup is a premise of this experiment.

Every matched sample must have the same case, source inputs, interface contract,
ELF bytes, admission verdict and non-manifest sizes. The ten scalar cases must
change from `veyra-scalar-spike-1` to `veyra-scalar-spike-2`; only their top-level
`format` and `fixups` manifest fields may differ. All other cases require identical
ELF, manifest and verdict bytes. This includes warmups and each measured repeat.
Representation correctness is additionally gated by the separate native-checker
mutation/equivalence suite; artifact identity alone does not establish that proof.

## Reported observations

For all 19 cases retain both original per-metric distributions and report the
after/before ratio of medians. Also report raw round-matched deltas and ratios,
their minimum/median/maximum/MAD, and exact artifact size differences. Ratios
between medians and medians of ratios are separately labeled. No aggregate
speedup score, p99, confidence interval, statistical significance or pass/fail
performance claim is produced.

The two baselines are sequential blocks, not randomized or temporally
interleaved pairs. A same-round before/after pair matches workload identity,
not an identical host-load moment. Fixed run order, load, frequency and caches
can confound timing differences. All earlier R11 boundaries remain: startup,
imports, serialization and postchecks are included where specified; overlapping
intervals are not added; VmHWM is an approximate current-executable RSS high-water
observation, not a phase allocator peak or simultaneous process-tree maximum.

## Application bytecode cache control

Before each complete baseline, explicitly remove only generated application
`.pyc` files in the original runner's `SOURCE_DIRS`, retaining the purge inventory.
The new `cache_control.py` controller never deletes files itself. It rejects
preexisting `.pyc` files and source symlinks, then runs the original baseline
command with `-B` and `PYTHONDONTWRITEBYTECODE=1`. The controller itself must also
be invoked with `-B`. The original sample-worker command and frozen protocol
remain unchanged. A second scan must find zero `.pyc` files after the run.
Generated `results` subtrees are excluded from both scans.
Directory enumeration errors reject the run; an unreadable subtree cannot be
reported as an empty cache inventory.

Each controller record retains pre/post scans, source inventories, timestamps,
exact command/environment, complete stdout/stderr/exit and the resulting
freeze/summary/evidence-inventory hashes. The comparator requires both records
and validates their policy, source/run bindings and enclosing timestamps. It
also checks that stdout describes the exact complete baseline sample plan.
Each cache record is parsed and hashed from the same initial canonical byte
snapshot, and a final reread must still match that snapshot.

The first completed cache-controlled pair is preserved in
`reports/R12_CACHE_CONTROL_INITIAL_COMPARISON.json`, with its measured utility
sources under `history/r12_cache_control_initial/`. Independent review then
identified the enumeration-error and record-replacement failure paths above.
Their corrections and focused regressions do not change protocol 2 settings,
corpus, sample count, order or worker timing boundaries. The corrected utilities
receive a fresh complete pair; no timing observations are selected across pairs.

This is an application bytecode policy, not a general cold-cache claim. Standard
library bytecode, filesystem caches, CPU caches, frequency and background host
load remain uncontrolled. There is no intentional competing heavy workload.

The output embeds both freezes, both summaries, all 304 original observations,
both cache-control records, per-run inventory digests and validation subprocess logs. It binds the frozen
comparison settings and comparator implementation. Hashes are observed
provenance, not signed attestations. The comparison can be revalidated against
the retained source checkouts and complete evidence directories.

## Commands

From the after checkout, controlling the before then after source roots:

```sh
python -B -m cost_baseline.cache_control --source /absolute/r11-checkout \
  --out /absolute/new/before-evidence --record /absolute/new/before-cache.json
python -B -m cost_baseline.cache_control --source /absolute/r12-checkout \
  --out /absolute/new/after-evidence --record /absolute/new/after-cache.json
```

Then from the after checkout:

```sh
python -B -m cost_baseline.comparison \
  --before-source /absolute/r11-checkout --before /absolute/before-evidence \
  --after-source /absolute/r12-checkout --after /absolute/after-evidence \
  --before-cache-record /absolute/before-cache.json \
  --after-cache-record /absolute/after-cache.json \
  --out /absolute/new/comparison.json
```

The output file must not already exist. These measurement runs are separate
from CI smoke and the full correctness gate. Frozen settings are in
`comparison_protocol.json`.
