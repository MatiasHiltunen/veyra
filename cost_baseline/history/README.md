# Preserved protocol-1 measurement and correction

The first R11 run completed all 152 samples under protocol 1. Its numeric
`ru_maxrss` observations were accurate Linux resource-counter readings, but
on this host they included pre-exec launch memory history. Sixteen of the 19
cases had the same 46,268,416-byte minimum, median and maximum as the coordinator.
Those values must not be interpreted as each worker's isolated address-space
peak. The full timing, acceptance and identity records remain unmodified in
[R11_PROTOCOL1_OBSERVATIONS.json](../../reports/R11_PROTOCOL1_OBSERVATIONS.json).

The [diagnostic source](memory_diagnostic.py.txt) and
[observations](memory_diagnostic.json) reproduce the boundary with a 128 MiB
parent allocation, both while retained and after release. Child VmHWM stays
near 8 MiB while the default-launch getrusage counter rises and persists.
This is an observed host result, not a universal bound on launch behavior.

`v1/` contains the exact eight harness/configuration files from that run, with
`.txt` appended so historical Python does not become an active module or test.
Every file was checked against the run's source inventory. The other inventoried
production files are unchanged from parent commit
`8d5fa16770858adb9ac1941e7f28943cffb31642`. To reconstruct that harness, use a
separate checkout of the parent and copy these eight files into `cost_baseline/`,
removing the final `.txt` suffix. The source inventory in the retained report
provides the exact identities. Do not mix those files into the current harness.

Protocol 2 changes the primary memory observation to `/proc/self/status` VmHWM,
retains VmRSS and launch-inclusive ru_maxrss separately, and labels the values
as kernel accounting estimates. It leaves the corpus, order, warmup count,
sample count, timing boundaries and absence of thresholds unchanged. It was
frozen before its own measurements. No timing is selected across the two runs.

The original protocol and prose are also available as `protocol_v1.json` and
`PROTOCOL_v1.md`. The active protocol and validator accept only version 2.
