# R12 comparison protocol 1: preserved cache-confounded pair

The first R12 before/after pair completed successfully under comparison
protocol 1, with all 304 observations and exact per-case ELF/verdict identity.
Its complete report remains in
[`reports/R12_PROTOCOL1_COMPARISON.json`](../../../reports/R12_PROTOCOL1_COMPARISON.json).
The report SHA256 is
`28f9487341678e3dcb12e54044c704f222ed22a8e0e0e1274db798685c29e759`.

Unchanged non-scalar controls also showed large reductions in complete-process
time and RSS. Inspection immediately after this pair found four local `.pyc`
files in the fresh R11 reference checkout and 72 in the R12 working checkout.
The [observation](cache_observation.json) records paths, sizes, modification times
and hashes. It is a post-run observation, not an instrumented trace of every
import during the run.

Python's [`-B`/`PYTHONDONTWRITEBYTECODE` documentation](https://docs.python.org/3.12/using/cmdline.html#cmdoption-B)
specifies suppression of bytecode-cache writes. It does not establish absence
of readable preexisting application caches. The original cost protocol's
fresh-process and no-write settings therefore did not normalize this state
between the two checkouts. Timing/RSS differences in this pair must not be
attributed solely to compact fixups. Exact artifact-size differences remain
valid observations.

The original comparator, tests, protocol configuration and prose are retained
here with `.txt` suffixes. All 99 originally measured after-source files were
verified against their frozen hashes and copied into
`.ci-artifacts/r12-comparison-v1-source/after` before revision. Complete original
run directories remain `.ci-artifacts/r12-before` and `.ci-artifacts/r12-after`.
The before implementation is pinned at R11 commit
`8e01b18a560a54a5e569874b262226166419e864`.

Comparison protocol 2 adds an explicit no-application-bytecode-cache setup and
records its pre/post checks around each original baseline command. It is frozen
before a new complete pair. Corpus, cost protocol, sample order/counts, timing
boundaries and generated native code are unchanged. No sample is selected from
this original pair for the corrected pair's aggregate results.
