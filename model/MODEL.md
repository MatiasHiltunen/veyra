# VEYRA D05/D06 finite lifecycle experiment 0.1

**Executed:** 7 December 2026. **Scope:** two CPUs, two tasks, two nonwrapping transaction epochs. This is executable model evidence for the selected protocol abstraction, not a native SMP kernel, Arm memory-model proof, or completed C14/C15 implementation.

## Result

The repaired model has **3,296 reachable states** and **8,098 non-stuttering transitions** in exhaustive Python BFS. Every reachable state satisfies the modeled invariants, there is no nonterminal deadlock, and every reachable state has a path to completion.

TLC independently explores the same **3,296 distinct states**, reports **8,107 generated states** (including its initial/terminal-stuttering accounting), and finds no safety, deadlock, or `EventualCompletion` violation under the declared weak fairness. The complete search depth is 36 by TLC's counting (35 transitions in Python). This agreement checks the two encodings on the finite instance; it is not a theorem that their implementations or the runtime refinement are correct.

| Variant | Complete Python states | Non-stuttering edges | Python nonterminal deadlocks | TLC result |
| --- | ---: | ---: | ---: | --- |
| fixed | 3,296 | 8,098 | 0 | No error; temporal completion checked |
| missing_drain | 3,560 | 8,098 | 0 | Invariant Safety is violated. |
| stranded_kernel | 840 | 1,958 | 8 | Deadlock reached. |
| idle_overwrite | 2,022 | 3,278 | 0 | Invariant Safety is violated. |
| stale_epoch | 3,744 | 8,546 | 0 | Invariant Safety is violated. |

The negative variants are deliberately omitted-rule models, not assertions that an implemented VEYRA checker accepted those executions. `missing_drain` violates a protocol admission invariant; it is not labeled memory corruption. `stranded_kernel` preserves the modeled safety invariants but deadlocks. `idle_overwrite` loses a run token. `stale_epoch` re-enters an epoch after its release acknowledgment.

## Fixed model

Task A starts in a pinned user copy on CPU1, with a pending user frame. Task B starts suspended in CPU0's pending slot, with a pending user frame and one live kernel owner. CPU0 is initially Idle. A manager can begin two serial retirement transactions. Root R changes to Revoking but its generation/metadata remain as a tombstone until saved contexts and the owner have been discharged.

The first Close makes R Revoking, so these runs exercise root termination. Normal EL0 resumption after a data-page-only transaction that leaves its root Live is not separately exercised.

The modeled actions include:

- Atomic gate closure/publication, serialized with ordinary activation and user-return admission.
- Arrival of a request during an existing copy, its finite drain, and explicit `DrainCompleteOrReturnGate` participation without requiring another timer interrupt.
- User-mode request entry and saved-state ownership transfer.
- `SafeIdleRetryEnterEL1h`, a bounded busy-lock event without a transaction, and Closed retry failure preserving the pending token.
- An Idle-origin timer IRQ that returns locally without changing the pending task, root, or task ownership.
- `Parked → Synced → Release → Released` acknowledgments. `Released` is the model's per-CPU ReleaseAck label; reopening requires every participant to reach it.
- A monotonically increasing `last_released` cursor and retained release history, preventing old-epoch participation while the gate is still Closed.
- SafeRoot cancellation only when the global gate is Open and the root remains Revoking. This uses a **pre-admitted bounded, credited, SafeRootEligible cancellation capsule**. It does not resume arbitrary root-dependent kernel code. The capsule releases its modeled owner obligation, consumes saved user/continuation state, and retires its RunToken before the root tombstone can be reclaimed. Its actual native cleanup implementation is a premise to establish separately.

All modeled task stacks, capsule code, owner storage and metadata required by that cancellation contract are assumed accessible under SafeRoot. No arbitrary user-copy retry, new root lease, blocking lock acquisition, device operation, or allocation is available inside the modeled capsule. Unsupported continuations must retain/quarantine their obligations; no liveness result is claimed for them.

## Invariants and progress

The checks cover singleton token locations and exclusive per-CPU running/pending slots; running-context binding; resident SafeRoot for Idle/retry; quiescence before acknowledgment; copy/root stability; no re-entry of an acknowledged epoch; no resources abandoned when a task finishes; and no root reuse before all tasks/owners/records and translation transactions are retired.

User-return admission and gate closure are abstract atomic transitions. A mere unchecked load of a pending flag is **not** claimed sufficient to implement that linearization. If return admission wins first, the CPU remains in the fixed observer set and the subsequent request must still park it before maintenance/reuse. The instruction-level interval from acquiring a ReturnPermit to executing ERET is not separately represented; IRQ masking, mailbox publication order and the actual permit implementation still need native refinement.

The TLC specification asserts weak fairness of the composite non-stuttering protocol transition and checks eventual completion. This finite instance has no endlessly productive background work: at most one timer IRQ per CPU, one busy-lock event, a finite copy, a finite cleanup capsule and two epochs. Accordingly, no-error does not imply progress under arbitrary IRQ storms, failed CPUs, unbounded critical sections or an unfair scheduler. Python reverse reachability proves the weaker property that every reachable valid state has some completion path; TLC adds the declared temporal check.

Architectural translation maintenance is an atomic effective operation after all participants park. The model does not manufacture stale accesses after a legally completed maintenance contract. It does not verify actual TLBI/DSB/ISB instructions, PTE alias enumeration, memory ordering, device transactions, stack layouts or exact exception state.

## Reproduction

From this directory:

```sh
python run_models.py --download-tlc
```

This runs exhaustive Python BFS and the fixed plus four omission configurations under TLC, retaining raw logs and machine-readable reports. If the pinned jar is already present, the script verifies its hash and does not download it. Python-only exploration is:

```sh
python run_models.py --python-only
```

The dependency is the official [TLA+ v1.7.4 release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4), whose jar reports TLC 2.19, revision `5a47802`. The stable release is used instead of the changing v1.8.0 prerelease. SHA-256:

```text
936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
```

The downloaded artifact also matched the release's published SHA-1 `bee4a54f3ee3d4afc347c3240ec2d9e93b075104`. TLC ran with one worker, fixed seed 123456789, fingerprint index 0 and a 512 MiB Java heap. `results/summary.json` records exact commands and exits. TLC fingerprinting has a finite collision risk; its estimate appears in the raw log. The Python explorer stores full immutable state objects and does not use a probabilistic state fingerprint.

The jar and TLC temporary state directories are reproducible dependencies/intermediates and need not be distributed in the source archive. Source, configurations, JSON traces and logs are the deliverables.

## Shortest omission witnesses

### `missing_drain`

Shortest Python BFS witness: **4 transitions**.

```text
Init → ClosePublish → RequestDuringKernel(1) → FinishExistingCopyLease(1) → UncheckedUserReturn(1)
```

Full state sequence: `results/trace_missing_drain.json`. TLC independently finds the corresponding violation; its first-witness counts differ because it stops at the failure.

### `stranded_kernel`

Shortest Python BFS witness: **25 transitions**.

```text
Init → ClosePublish → PollPark(0) → FinishExistingCopyLease(1) → DrainCompleteOrReturnGate(1) → CompleteArchitecturalRetirement → LocalContextSync(0) → LocalContextSync(1) → PublishRelease → ReleaseAck(0) → ReleaseAck(1) → Reopen → ClosePublish → PollPark(0) → PollPark(1) → CompleteArchitecturalRetirement → LocalContextSync(0) → LocalContextSync(1) → PublishRelease → ReleaseAck(0) → ReleaseAck(1) → Reopen → SafeIdleRetryEnterEL1h(0) → RetryBusyWithoutTransaction(0) → SafeIdleRetryEnterEL1h(0) → SafeIdleRetryEnterEL1h(1)
```

Full state sequence: `results/trace_stranded_kernel.json`. TLC independently finds the corresponding violation; its first-witness counts differ because it stops at the failure.

### `idle_overwrite`

Shortest Python BFS witness: **1 transitions**.

```text
Init → IdleTimerLocalReturn(0)
```

Full state sequence: `results/trace_idle_overwrite.json`. TLC independently finds the corresponding violation; its first-witness counts differ because it stops at the failure.

### `stale_epoch`

Shortest Python BFS witness: **10 transitions**.

```text
Init → ClosePublish → PollPark(0) → FinishExistingCopyLease(1) → DrainCompleteOrReturnGate(1) → CompleteArchitecturalRetirement → LocalContextSync(0) → LocalContextSync(1) → PublishRelease → ReleaseAck(0) → IncorrectRejoinReleasedEpoch(0)
```

Full state sequence: `results/trace_stale_epoch.json`. TLC independently finds the corresponding violation; its first-witness counts differ because it stops at the failure.
