# H0/H1 rule experiment

`kernel.py` executes abstract transition judgments and checks a concrete-state interpretation after accepted operations. It is not an A64 instruction decoder, an ownership certificate checker for emitted bytes, or a mechanized preservation proof. The provider creates fresh disjoint extents by assumption, and the model has direct access to tags, bytes and witnesses.

Run `python run_checks.py`. The recorded result is `../results/ownership_results.json`: **32 named checks**, including **22 top-level expected-rejection checks**, nested failure-atomicity probes and **510 cleanup occupancy cases** across N=1..8. These counts describe the corpus, not independent proofs or a combinatorial coverage claim beyond the enumerated occupancy dimension.

Implemented rule topics:

- Immutable offset versions referenced by typed Ptr cells survive physical register reuse, and are collected after their last active dependency ends.
- Separate base/length reloads need a matching view identity, epoch and shape. Wrong cells, stale anchors, crossed equal-length views and corrupted pointer bits reject.
- Initialization belongs to the region; a nonzero-offset edit view cannot fabricate the zero-based prefix.
- Folded slot owners retain unique disjoint witnesses. Cleanup advances a known-empty prefix before storage can be freed. Actual tags, payloads, prefix and owner locations are checked.
- Slot operations freeze one index/address and require separate register roles. No helper is admitted while a slot is open; cleanup folds before releasing an extracted owner.
- The conservative local-window model preserves ordered SharedRingPage, atomic/mailbox, MMIO and barrier events. This does not execute device accesses.

## Corrections found during this implementation

A separate read-only review found three concrete defects in the first harness draft: a new home declaration could erase an owner with the same name; crossed view spill homes overwrote an unread source; and allocation into an occupied owner destination inserted a region before rejecting. All three are repaired, have focused regressions, and were independently reprobed. Destination checks also precede analogous multi-step scalar, clobber and borrow mutations.

The two-store view-spill recipe conservatively rejects overlapping source/home sets. A real allocator needing such a move must select an admitted scratch recipe; this model does not silently assume parallel stores. Rejected preconditions in the focused probes leave the full state unchanged. Deliberate external corruption followed by `check_concrete` is terminally rejected; recovery from arbitrary corrupt states is outside the experiment.

## Next integration

Connect these rules to decoded A64 loads, stores, joins, value versions and exceptional cleanup, rather than importing the model's witness maps as trusted certificate assertions. The integrated native test requested in the review—dynamic put/take loop, automatic view spills, failures and cleanup helpers—has not yet been implemented.
