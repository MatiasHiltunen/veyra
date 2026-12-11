# R13 matched checked-add execution contract

This is the first **stage 7c.1** experiment. It compares actual AArch64 execution
of the existing VEYRA scalar spike with a constrained Clang reference under the
same observable arithmetic, stack-entry and return contract. It records
architectural instruction observations and artifact sizes. It does not measure
target cycles, physical latency, throughput or emulator time as target time,
and does not complete C09.

The production source language, direct emitter, independent checker, R11 cost
corpus and R12 manifest rules remain unchanged. The reference compiler and its
object-processing tools are test dependencies. They are not dependencies of
VEYRA production emission or admission.

## Closed workload

The frozen addition counts are `N = 0, 1, 8, 64`, each paired with `bank0`,
`bank4` and `bank8`, in that order. These twelve case specifications have exactly
the following fields:

```text
{case_id, additions, bank, F, K, E, B}
```

`case_id` is `chain_n{N}_{bank}`. The public entry requirement and ceiling are
`E = B = 256` for every case:

| VEYRA bank | Allocated frame F | Declared cleanup headroom K | E = F + K |
| --- | ---: | ---: | ---: |
| bank0 | 16 | 240 | 256 |
| bank4 | 48 | 208 | 256 |
| bank8 | 80 | 176 | 256 |

Each VEYRA source declares routine `main`, initializes carries `acc` and `step`
from `arg0` and `arg1`, emits exactly N explicit `add acc acc step` statements,
then returns `acc`. There are no source loops, calls, tables, local buffers or
new operations. In particular, the N=0 case measures an identity operation
with the same entry policy; it is not a zero-length timing subtraction.

The separately generated headerless C source defines exactly one global
function, `kernel`, returning `struct Result { u64 value; u64 status; }`.
It uses N explicit `__builtin_add_overflow` operations and returns value 0,
status 1 on overflow, otherwise the accumulated value and status 0. Compile-time
assertions require an eight-byte u64 and a sixteen-byte result. It contains no
inline assembly, stack-inspection builtin, library call or input-dependent
loop. Source generation imports neither VEYRA's emitter nor its decoder.

## Observable outcomes and failure order

Inputs `a` and `b` are arbitrary u64 values. The mathematical oracle computes
with unbounded integers. Because all increments are nonnegative, the sequential
source additions overflow exactly when `a + N*b > 2^64 - 1`. All additions have
the same observable failure identity; the return ABI does not reveal the
ordinal of the first overflow.

| Condition, checked in this order | status | result | failure |
| --- | --- | --- | --- |
| Available extent < 256 | `stack_abort` | null | `stack_abort` |
| Adequate stack and a + N*b > 2^64−1 | `overflow` | 0 | `overflow` |
| Otherwise | `ok` | a + N*b | null |

Stack failure precedes all arithmetic, including N=0. In machine state, an
ordinary return has `x0=result`, `x1=0` for success or `x0=0`, `x1=1` for
overflow. Insufficient stack terminates at the admitted `BRK #0x51` before
any frame store. An unrelated emulator exception, step limit, bad return or
unrecognized trap is a failed observation, never a successful stack-abort case.

The corpus APIs reject non-exact integer inputs, including booleans, floats,
numeric strings and integer subclasses. u64 values and extent lie in
`0..2^64−1`; N is one of the four frozen values. The execution layer separately
limits addresses and extents to its admitted memory map. Case specifications
must match all frozen fields, not just compare equal through Python numeric
coercions.

## Common entry and return boundary

The caller supplies 16-byte-aligned SP, initialized x29/x30, an admitted private
stack mapping and a trusted x28 floor. x0 and x1 contain the two arguments.
Available extent is `incoming_SP - x28` with the admitted nonwrapping address
relation. The selected experimental extents are 240, 256 and 4096 bytes; thus
each vector exercises insufficient, exactly sufficient and excess headroom.

Both implementations must check the common E=256 entry policy before any frame
store. Their actual frame sizes may differ. The C reference body is restricted
to a **frameless, no-data-memory, no-call leaf**; its actual stack footprint is
zero. A separately audited register-only adapter enforces the same public
headroom refusal and then tail-branches to the C body without changing x30.
This is a conservative public ceiling for the C implementation, not a claim
that it allocates VEYRA's F-byte frame.

The reference adapter occupies 32 bytes: entry RVA `0x1000`, terminal stack
abort RVA `0x101c`, C body RVA `0x1020`. Its exact native bytes and guard equations
belong to reference admission. Merely declaring E in a manifest is insufficient.
The complete adapter cost is included in the primary instruction count.

On ordinary return, SP and x19–x30 retain the required incoming values, with
x28 continuously reserved at every instruction boundary. x0/x1 are the result
pair, caller-saved scratch and NZCV may change. The adapter may not use a saved
caller value as an unverified stack floor. Stack writes and reads, branch
targets, entry/return PCs and register preservation are checked by the actual
execution observer in addition to the applicable static admission.

The three frozen common load biases are `0x10000000`, `0x21111000` and
`0x7f001000`. Images, stack and return sentinel must be disjoint; writable and
executable permissions are established by the test loader. No asynchronous
exception, other CPU, DMA, user-memory access or external service is modeled.

## Independent admission and expected interfaces

For VEYRA, the caller pins the complete case-spec dictionary independently of
the candidate manifest. Complete production image admission must succeed, and
its exported routine, bank, F/K/E/B and closed body shape must match that
expected case. The source-independent mathematical oracle supplies the outcome;
native safety acceptance alone does not establish a correct result.

The C reference uses its own constrained object/leaf/adapter audit. The caller
pins `{N, E, source_sha256}`; the source digest is obtained from the frozen
corpus, not copied from the candidate's metadata. Clang version text alone does
not establish compiler identity. The official archive, actual compiler and
supporting binary hashes, exact command/environment, source, object and final
image must be bound in the run record before execution.

The C body is **not** accepted by VEYRA's production native checker. Its trusted
compiler, constrained admission and finite differential execution have their
own assurance boundary. Equal observable outcomes in this corpus do not prove
equivalent assurance for arbitrary C and VEYRA programs.

## Frozen vectors

`vectors(N)` inserts named zero, maximum, 32-bit/high-bit boundary and exact-final-
sum cases. For N>0 it also inserts a quotient boundary and, for every j in 1..N,
the witness `b=1, a=2^64-j`. That witness first overflows at addition j.

Eight further pairs come from the explicitly implemented SplitMix64 sequence,
initial state `0x5645595241523133 xor N`. Even-indexed pairs retain only the low
32 bits, ensuring ordinary successful work; odd-indexed pairs retain all 64
bits. The generator is deterministic test data, not cryptographic randomness.
Duplicate `(a,b)` pairs are removed by first occurrence, preserving insertion
order and the first label.

| N | Distinct vectors |
| ---: | ---: |
| 0 | 18 |
| 1 | 19 |
| 8 | 27 |
| 64 | 83 |

Across all banks, extents and biases this is **3,969 executions per
implementation**, or 7,938 actual executions for the full matched pair.
Generated source and vector-list hashes are pinned in `protocol.json`.

## Instruction-count boundary

Unicorn 2.1.4 supplies actual AArch64 execution independently of VEYRA's decoder.
The observer uses `UC_HOOK_CODE`, which reports an instruction **before** its
execution. Therefore the metric is an architectural instruction observation,
not a hardware retired-instruction or cycle count. The terminal BRK observation
is included. The return sentinel is excluded.

The primary count runs from the admitted entry through return or terminal trap
and includes guards, frame setup, saved-bank operations, all arithmetic,
branches, restoration and reference-adapter instructions. Body/adapter or
instruction-class partitions are optional diagnostics and must reconcile to
the complete trace; they may not replace its total. A step budget is a bound
on the experiment, not evidence that a truncated execution completed.

Raw outcomes, PCs/counts, memory observations, input/register context and exact
artifact identities must remain available for recounting and mutation tests.
No timing threshold, aggregate speedup score or physical A53 claim follows
from this experiment.
