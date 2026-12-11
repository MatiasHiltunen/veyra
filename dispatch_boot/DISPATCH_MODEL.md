# R10 finite dispatch model

**Executed:** 11 December 2026. **Implementation boundary:** one CPU, two
tasks, four fixed selections, and exactly two admitted timer IRQs. The model
was written and its standalone suite executed before its author inspected the
R10 emitter or source oracle. Its inputs were the frozen contract, earlier
record contracts, and the earlier lifecycle-model conventions.

The protocol is deliberately deterministic after the generation and fault
probe are pinned:

1. Select fresh A; enter user A; capture its syscall; enter kernel A; retire
   its timer interrupt; publish its kernel record; suspend A.
2. Select fresh B and perform the same sequence, preserving A's records.
3. Select suspended A; consume and restore its kernel record; return through
   the masked kernel adapter; consume and restore its user record; validate
   its completion syscall; finish A.
4. Select suspended B, complete it, and report success.

This is a finite executable check of that schedule. It does not claim to
explore arbitrary preemption, alternative scheduling policies, simultaneous
CPUs, weak memory, migration, dynamic roots, or device DMA. There are no
manufactured scheduling choices to inflate the state count.

## Executed result

The successful schedule has **86 reachable states and 85 transitions**.
Every intermediate dispatch store is a state boundary. The search found no
representation-invariant violation or nonterminal dead end, and every reached
state has a path to the admitted terminal state. The same results hold at
generations 1, 7, and 65533, including the upper boundary at which task B's
suspension epoch is 65535.

| Pinned probe | States | Transitions | Terminal outcome |
| --- | ---: | ---: | --- |
| `none` | 86 | 85 | Both tasks finished |
| `a_stale_run` | 47 | 46 | Terminal retention before A selection |
| `b_stale_run` | 67 | 66 | Terminal retention before B selection |
| `a_kernel_stale` | 55 | 54 | Terminal retention before A kernel restore |
| `b_kernel_stale` | 75 | 74 | Terminal retention before B kernel restore |
| `a_user_stale` | 59 | 58 | Terminal retention before A user restore |
| `b_user_stale` | 79 | 78 | Terminal retention before B user restore |

All seven profiles complete the two IRQ-retirement sequences. A negative
profile's terminal outcome retains the remaining tasks, records, and token
obligations. It does not claim successful task completion or resource reuse.
The 21 runs in the standalone suite are these seven profiles at three
generations; their shared prefixes are not independent additional coverage.

Nine event-mutation controls are rejected: wrong current-task publication,
wrong-task user publication, omitted EOI, repeated kernel consumption,
premature Done publication, wrong suspension epoch, unmasked transfer,
omitted transfer store, and overlapping transfer. These are negative controls
for the model's transition boundary. They are not claims that a native checker
accepted an unsafe binary or that an implementation exhibits those faults.

## Concrete metadata projection

The model uses the contract's actual addresses and exact integer values:

| Storage | Address/offset | Initial value |
| --- | --- | --- |
| User A / Kernel A | `DATA+0` / `DATA+512` | Separate empty records for generation `g` |
| User B / Kernel B | `DATA+1024` / `DATA+1536` | Separate empty records for generation `g+1` |
| `current_task` | `DATA+2048` | 0 |
| `transfer` | `DATA+2056` | 0 |
| `step` | `DATA+2064` | 0 |
| Task A dispatch slot | `DATA+2112` | `[Ready, g, g, 0]` |
| Task B dispatch slot | `DATA+2144` | `[Ready, g+1, g+1, 0]` |

`DATA = 0x40209000`. Each dispatch slot contains phase, epoch, token and
selection count at offsets 0, 8, 16 and 24. Phases are Ready=0, Running=1,
Suspended=2 and Done=3. Saved-record generation stays at the task's original
generation; dispatch epoch advances once, on suspension.

A stable Ready/Suspended task owns its dispatch token in its task slot. A
stable Running task owns it through the uniquely matching `current_task`;
its stored slot token is zero. Done has no dispatch token. Selection is an
explicit masked transfer state, rather than a sixth persistent task phase.

Publishing `(kind << 8) | task_id` to `transfer` moves authoritative ownership
into the adapter. Kinds are fresh=1, resume=2, suspend=3 and finish=4. Physical
source token/current words become inert until commit. The model admits only
the following exact stores inside the transfer:

| Transfer | Stores after nonzero `transfer` publication |
| --- | --- |
| Fresh/resume | task token=0; count=1/2; phase=Running; current=task; step=1/2/3/4; transfer=0 |
| Suspend | current=0; task epoch=original+1; token=original+1; phase=Suspended; transfer=0 |
| Finish | current=0; task phase=Done; transfer=0 |

An independent invariant reconstructs the completed store prefix from the
pre-transfer metadata snapshot. No lifecycle event, call, ERET, second
transfer or unrelated metadata write is allowed inside the interval. Each
store must carry checked evidence that it occurs in the masked adapter.
The implementation does not treat the whole sequence as an atomic operation.

Fresh B requires A Suspended, resumed A requires B Suspended, and resumed B
requires A Done. The step/current/phase/epoch/token/count checks are separate
conditions. An unchanged integer token word does not independently create an
additional right.

## Lifecycle facts and native refinement

The model imports neither the emitter nor the native checker. Its event API
has two kinds of evidence with intentionally different granularity:

- **Individual dispatch stores** carry `kind="store"`, absolute `address`,
  exact u64 `value`, and `masked=True`. The checker must obtain them from
  decoded operands and actual symbolic register values. The execution
  observer must obtain them from completed traced instructions.
- **Lifecycle facts** summarize an already checked native sequence. Record
  publication is derived from the actual phase=Pending store after every
  required context field has been copied. Consumption is derived from the
  final resume-count store after the matching token and phase stores. ERET
  facts require the actual restored record identity and return mode.

The lifecycle facts are `user_launch`, `user_publish`, `kernel_enter`,
`irq_ack`, `timer_disable`, `timer_quiescent`, `irq_eoi`, `irq_complete`,
`kernel_publish`, `kernel_consume`, `kernel_resume`, `kernel_return`,
`user_consume`, `user_resume`, `complete_svc`, and terminal `report`/`reject`.
Except terminal reports they carry task 1 or 2. Acknowledge and EOI also carry
the actual interrupt identity, 30.

`kernel_enter` describes the fresh kernel ERET. `kernel_return` describes
the resumed kernel's checked return into masked EL1h after selecting
`SP_EL1`. It is required before the user-restore probe and consumption.
`timer_quiescent` requires the checked control disable, ISB/readback and
pre-EOI completion barrier. `irq_complete` requires the post-EOI DSB/ISB.
These events cannot be manufactured by manifest labels or unverified caller
claims. A successful model replay alone does not establish those premises.

The model represents context fields and stack storage by distinct task/record
identities. It checks that user state remains pending across kernel suspension
and restoration, and that each saved record is consumed exactly once. It does
not decode A64 instructions, prove actual stack bounds, reconstruct GPR
values, or verify copied payload bytes. Those are independent native-checker
and execution-observer obligations. In particular, a script that merely
replays the canonical event list would provide no native refinement evidence.

## Diagnostic stores and terminal retention

All six fixed probe sites exist in every admitted image. A valid rewrite is
reported as `probe_store` with task, `record` (`run`, `kernel`, or `user`),
address, value and masked evidence. The model permits each only once at its
specified boundary, and requires it before selection or consumption.

A pinned corrupting store is a `probe` event naming the admitted profile.
The dispatch-token mutation writes original generation+2 instead of+1; a
saved-record mutation writes original generation+1 instead of the original
generation. The model retains the pre-corruption ownership snapshot and
records the one physical corruption separately. Its physical final-state
summary includes the changed word. Only terminal `reject` may follow; no
corrupted value can authorize a transfer, consumption, or ERET. This models
quarantine/retention, not recovery of a valid executable token.

## Reproduction and APIs

From the repository root:

```sh
python -m dispatch_boot.model --output dispatch_model_result.json
```

The CLI returns nonzero if any finite profile has an invariant violation,
dead end or state without a completion path, or if a negative event control
is accepted. Exploration has an explicit state budget and reports an error
if that budget is reached; it never reports a truncated search as complete.

`DispatchModel(generation, probe).observe(event)` validates incremental
evidence. `verify_events(events, generation, probe)` additionally requires an
admitted terminal event and returns a serializable result with the first
rejected event index. `successful_events(generation, probe)` supplies the
canonical event list for tests. `explore(...)` runs the finite state search;
`run_suite()` runs the 21 profiles and nine mutation controls.

The BFS stores full immutable Python states. Reverse reachability checks that
every reached state has some completion path. Because the closed schedule has
one successor at every nonterminal state, this is a finite protocol-completion
check under the stated event-delivery premises, not a fairness theorem for a
preemptive operating system.
