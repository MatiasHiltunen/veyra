# Initial cache-controlled R12 pair

Both protocol-2 runs completed successfully with empty application bytecode-cache scans. The [complete comparison](../../../reports/R12_CACHE_CONTROL_INITIAL_COMPARISON.json) and this measured harness snapshot are preserved. No cache contamination or record replacement was observed.

A concurrent read-only review found two fail-closed edge cases: directory scan errors could be silently skipped, and a record could change between parsing and its final digest read. Both were hardened before a new complete pair. This is an evidence-harness correction, not a workload, timing-boundary, sample-count, cache-policy or result-selection change. The final report uses the entire subsequent pair and retains this pair separately.

`review_record.json` binds the original comparison and all measured source inputs.
