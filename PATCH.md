# VEYRA v0.5-p1 — narrow operational patch

**Date:** 7 December 2026. **Status:** selected rules for the executable experiment branch. This is an addendum to RFC v0.5, not a new whole-language RFC or a completed assurance claim.

Baseline RFC SHA-256: `a824b1063b9919af1972996ace1525e5a415259d07d4735b4da094d4bf081763`.

The baseline and its prior response ledger remain historical records. This patch responds to the supplied informed Gemini review, GEM5-01 through GEM5-06. All six findings receive an explicit rule below. Where the proposed repair requires stronger premises, those premises are part of the rule. Actual implementation coverage is listed separately in `EXECUTION_REPORT.md`; a normative sentence is not evidence that native enforcement exists.

## 1. Drain completion and return admission — GEM5-01

**Amends §§28.3, 28.4 and 28.6.** A nonquiescent local return authorizes only the continuation needed to drain existing obligations on the same CPU/root. It does not authorize acquiring another root-dependent lease, ordinary activation, migration, or a later user return while a retirement request remains unresolved.

The last relevant pin/lease release must reach a checked `DrainComplete` safe point before new work or user return. The admitted profile must also provide finite safe points on any allowed continuation path that could otherwise delay that transition. The safe point masks through an admitted entry transition, validates actual quiescence and the current mailbox epoch, and preserves every live task/continuation right before departing to SafeRoot and SafeIdle. A still-nonquiescent path cannot publish `Parked`.

**Every EL0 return participates in gate admission, even if TTBR0 does not change.** A pending-flag load alone is insufficient: closure can race the subsequent return. The return adapter and `ClosePublish` must have a defined serialization point. If closure wins, the adapter retains `UserPending` and the unique execution authority in resident pending storage, departs only after quiescence, and joins the transaction. If return admission wins, that CPU remains in the fixed observer set and the subsequent request must obtain its valid parking acknowledgment before translation maintenance and reuse. This does not claim that ERET must physically precede every later closure.

The D05/D06 implementation must refine the admission point, mailbox publication order, masked adapter interval and eventual ERET to this contract. The finite model treats admission atomically; it does not supply that machine-level refinement. No wall-clock acknowledgment bound is claimed under failed CPUs, unbounded critical work or unfair scheduling.

**Cost:** additional safe-point/adapter branches, mailbox synchronization and proof state. Exact instruction counts and latency remain unmeasured.

## 2. Revoked-root kernel continuations — GEM5-02

**Amends §§28.1, 28.3, 28.6 and 28.9.** Separate four events: closure to new root admission; translation retirement; discharge of continuation/resource obligations; and final root/storage reuse. A root may become `Revoking` and lose ordinary admission while its identity, generation tombstone and continuation obligations remain retained. Translation retirement alone does not permit reclaiming that retained metadata or resources.

The first cancellation profile admits a sealed **SafeRootEligible cancellation continuation**. Eligibility binds an exact native continuation/capsule entry and incoming fact state, the owned kernel stack and its credit, every reachable storage mapping needed by cleanup, permitted effects and resource obligations, and the unique RunToken. Merely having no active user-copy lease is insufficient. Identical permanent kernel mappings do not prove that arbitrary heap pointers, temporary mappings or nested return states are valid under SafeRoot.

The admitted cancellation path may execute only after the current retirement transaction releases and the gate is Open. It performs bounded credited cleanup without new user-root access, device activation, allocation, or a blocking dependency on the retiring transaction. A new closure requires it to park again. Any helper and retained return state must satisfy the same contract. This is an explicit checked cleanup continuation, not permission to jump to an arbitrary cleanup PC or unwind live frames without a derivation.

After cleanup accounts for all kernel resources, the termination boundary consumes the pending user record, kernel continuation and RunToken, drops the root-continuation obligation, and terminates the task. It must not ERET to EL0 on the revoked root. Only after all remaining conditions hold can the root storage become reusable.

An ineligible continuation remains retained/quarantined or is rejected by the initial cancellable-service profile. General syscall cancellation and arbitrary SafeRoot resumption are not admitted by this patch. The executable model assumes one pre-admitted finite capsule; proving its actual native implementation remains a gate.

**Cost:** an eligibility/cleanup contract, retained metadata and scheduler transitions. This is a stronger restriction than the review's one-branch proposal; no zero-cost claim is made.

## 3. Known-empty H1 prefix — GEM5-03

**Amends §29.2 and D01/D02.** Replace the folded schema with `Slots(a, N, K, m)`, where `1 <= N <= 8` and `0 <= m <= N`. It owns the array cells and full-slot payload owners; slots `[0,m)` are Empty, and slots `[m,N)` may be Empty or Full. Full-slot existential region witnesses remain pairwise disjoint and disjoint from external live owners and array storage.

The following are closed rules, not user axioms:

| Rule | Required facts | Result |
| --- | --- | --- |
| General fold after put/take | Valid slot transition, same frozen SlotAddr, no open escaping right | May weaken to `m=0`; it cannot strengthen occupancy knowledge |
| `open_next(a,m)` | Closed Slots and `m<N` | Cursor freezes array identity, index and previous prefix |
| `close_empty_next` | That cursor, index equal to prior `m`, slot actually Empty, all earlier prefix facts preserved | Closed `Slots(a,N,K,m+1)` |
| `free_slots` | Closed schema with `m=N`, no open cursor, all extracted owners separately accounted for | Consume storage authority; no full payload remains in the array |

Cleanup starts from a valid prefix, or conservatively weakens to zero. At each index it opens, takes a Full owner if present, folds Empty with the prefix advance, and only then calls the credited release helper for that extracted owner. A helper/call/recoverable exit while the slot is open remains forbidden. At loop exit `m=N` supplies the missing storage-release premise. An extracted owner is a separate linear resource; clearing the tag does not destroy its release obligation.

The prefix is a bounded proof component; it need not add a runtime field. The abstract experiment checks its concrete interpretation and all 510 occupancy patterns for N=1..8. That enumeration is not a machine-checked inductive proof, nor native lowering of dynamic slot access/cleanup.

## 4. SafeIdle lifecycle and epoch cursor — GEM5-04

**Amends §§28.3, 28.4 and 28.6.** SafeIdle is a resident CPU context, not a task with a KernelContFrame. Its pending slot may hold a unique unconsumed destination RunToken; the pending task is not the current running task.

An IRQ with `current_context=Idle` executes its bounded resident handling and returns locally to SafeIdle. It must not invoke ordinary task preemption, fabricate a task suspension record, replace the pending destination or consume its RunToken. Retirement mailbox handling may update only the admitted transaction state. Idle's timer path has the same restriction.

Add the closed `SafeIdleRetry` transition: mask in EL1t; enter the admitted EL1h adapter with resident SP_EL1; try-acquire rather than wait while masked; recheck current gate, target generation and entry kind; then consume the pending destination only through the appropriate KernelEnter, KernelResume, cancellation or user-return contract. Busy/Closed leaves the destination owned and returns to SafeIdle. A Busy retry with no transaction must not wait for a nonexistent Release.

Each CPU maintains nonwrapping `last_released_epoch`. After it has dropped old transaction references and completed the required local synchronization, it records the epoch before release-publishing `ReleaseAck(epoch)`. Observing the same still-Closed epoch afterward cannot enroll it again. It waits/polls for reopening or a strictly newer admissible epoch. The initiator reopens only after all matching ReleaseAck values. Epoch exhaustion enters the declared retained/terminal condition; it does not wrap and accidentally reuse evidence.

The initial cursor is a 64-bit per-CPU field. Adapter bytes, publication memory order, record lifetime and RunToken transfer still require actual native verification. The model's two epochs exercise the logical rule, not 64-bit exhaustion or Arm weak memory.

## 5. Typed pointer and view spills — GEM5-05

**Amends §29.1 and D01/D02.** A value-version identifier names an immutable scalar value/fact. Replacing the physical register that once held the value removes that register binding; it does not change the version referenced by a live `Ptr(r,offset_version,anchor,epoch)` or typed spill cell. Unreferenced value facts may be collected. These are current proof dependencies, not a retained optimizing SSA program or source-body replay.

Every typed home binds its cell identity, byte extent, kind, concrete bits and live dependencies. Stack-home declarations cannot replace an existing value/owner location. Writes invalidate overlapping old cell facts; the initial recipe uses disjoint aligned 8-byte cells.

- `SpillPtr`/`ReloadPtr` preserve the region, immutable offset version and live authority anchor. The actual load/store must name the corresponding cell. Reloading numeric bits without those facts does not reconstruct authority.
- `SpillView` stores a base Ptr and ViewLength carrying the same view identity, epoch and shape. Two loads yield two pieces; only a matching live pair reconstructs the view. Equal numerical lengths from different views do not match.
- The initial two-store view-spill recipe requires distinct destination homes and nonclobbering source/destination locations. Overlapping moves need an explicitly verified scratch/reconciliation recipe. The experiment rejects crossed home sources rather than pretending sequential stores are a parallel move.
- `end view` and region release invalidate dependent register and home facts. Retained physical bits are inactive. Pointer provenance alone never grants a read/write permission; actual accesses still need compatible live rights, bounds and initialization.
- Multi-step rule applications validate destinations before changing ownership/region state. A rejected precondition must not leave a partially transferred owner. Corrupted-state mutation tests are rejected terminally; the experiment does not repair adversarial state in place.

Initialization remains region-wide. A byte store extends the contiguous prefix k only at actual offset k; offset calculation and spill/reload cannot replace that equality with a stale physical-register value.

**Cost:** typed-home state, immutable fact dependencies, invalidation and checking work. No extra runtime descriptor is required by these rules alone, but no bound on full-corpus certificate cost is inferred.

## 6. Externally observed memory effects — GEM5-06

**Amends §12 with an explicit cross-reference to §§28.8 and 29.5.** The initial bounded optimizer classifies SharedRingPage snapshots/stores, atomic operations, mailbox accesses, MMIO and synchronization barriers as admitted observable events. It must not CSE, eliminate, duplicate, hoist or reorder these events under ordinary-memory reasoning. Their exact width, access count, ordering and publication role are part of the corresponding operation contract.

Distinct source snapshots require distinct admitted machine access events even when their addresses and intervening CPU writes are identical. Invalidate ordinary cached facts where an external event may change them. Normal Non-cacheable is a hardware memory attribute, not a license to treat a device-written field as an immutable pure expression.

The initial abstract local-window experiment conservatively flushes its pure-expression cache at every such event and preserves the event sequence. It has not emitted a native shared-ring poll. A future relaxation needs a specific correspondence proof; native memory safety alone cannot establish source event preservation. Section 29.5 already disallowed stale ordinary facts, so this is an explicit enforcement connection rather than evidence that conforming v0.5 native code had been accepted with merged device reads.

## Freeze boundary and next gate

Keep one forward semantic source-body traversal, fixed-width typed fixups, independently implemented exact-image checking, reserved x28, E/F separation, closed recipes, the existing conservative mapping/NC-DMA restrictions and complete-image validation. Do not infer compositional-certificate reuse, performance, native ownership or SMP guarantees from these changes.

The next integration gate is an actual emitted routine carrying typed Ptr/View spills and a dynamic H1 cleanup loop through the independent native checker, with separate semantic and safety oracles. Before expanding the OS runtime, refine gate admission and the cancellation/idle adapters to actual machine transitions and execute the specified entry/MTTCG tests. This patch and the included executable results replace another broad prose revision; they do not complete M1–M6.
