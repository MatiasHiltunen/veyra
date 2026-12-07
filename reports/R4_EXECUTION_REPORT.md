# R4 — closed native caller and ownership import

**7 December 2026.** R4 completes step 3 of the
[implementation plan](../IMPLEMENTATION_PLAN.md): one scalar caller and the
existing native-owner implementation execute together in a completely checked
final AArch64 image. The full isolated integration run passed all fourteen
layers with Unicorn, Capstone and TLC enabled. No layer was skipped. Copied
inputs stayed unchanged, and the fresh artifact checksum inventory verified.

The exact admitted program, loading environment, interface and verifier
projection are specified in [call_module/CONTRACT.md](../call_module/CONTRACT.md).
This report records executed local evidence. GitHub Actions runs the same full
gate against the published commit and retains its separate evidence artifact.

## Implemented behavior

The caller receives a typed arena, an index, a byte offset and an unsigned
64-bit delta. It transfers the complete arena to the existing owner routine in
one actual `BL`. That routine performs the checked take/view/Ptr/spill/read/put
path and cleanup. After return, the caller propagates owner failure statuses
1, 2 and 3 unchanged. On success it adds the delta with checked unsigned
overflow. Overflow returns status 4 and result zero, after retirement has
completed; the retired-buffer count remains unchanged.

All import and stack information precedes the source body. The caller has a
48-byte bank4 frame, retains `C = owner_B` bytes for its callee and checks
`E = 48 + C` before its first store. The default example uses E=176. Insufficient
headroom takes the outer pre-frame abort without touching either stack or
arena. The imported owner remains a guarded entry with its original credited
helpers; this milestone does not change those entry contracts.

The [emitter](../call_module/emitter.py) consumes four body operations once,
emits their AArch64 instructions immediately and patches eleven typed fields
at closure. It imports the supplied owner artifact without reading or
recompiling its source. Its 36-instruction caller is appended to the unchanged
536-byte owner text at the same RVAs. The composed image has 170 instructions,
680 text bytes and a 4,776-byte ELF container. No assembler, external linker,
optimizing IR or body replay is introduced.

The new source example is:

```text
veyra-call-spike 1
import owner slots 8 bytes 64 ceiling 128
declare main bank4 cleanup_credit 128 ceiling 176
fn main
carry delta arg3
call owner
add_result delta
return
end
```

## Independent checking and execution binding

The [checker](../call_module/checker.py) first validates the complete final ELF
container, entry, permissions and file/memory extents. It then
extracts the actual final 536-byte owner prefix and reconstructs the canonical
standalone verification container around those exact bytes. The existing owner
checker runs afresh on that projection. An additional operation and target
restriction establishes that the imported implementation uses only the
admitted local branches, helper calls and return convention. Its original RVAs
are preserved. An earlier original artifact, hash, verdict or cached proof
cannot replace final-prefix checking. After binding that verified export to
the import, it checks the appended caller.

The caller checker derives the stack constants, frame restoration, original
argument bindings, saved delta, direct-call target, status branches, addition
and carry test from decoded instructions. It also checks that no post-call
instruction writes the retirement-count register. Manifest authority fields
use exact integer or Boolean types as specified. Diagnostic operations and
statistics remain untrusted. The checker is independently implemented from
the new emitter and uses the existing independently implemented decoder.

[Admission](../call_module/admission.py) binds the rederived export to an
immutable caller-provided `ExpectedInterface(N, K, owner_B, B)`. A valid image
with a different declared interface can pass image checking while failing the
caller's pin. The composed public execution API requires that pin and completes
verification before constructing the external emulator.

The native execution observer checks the actual call and return. At the BL
instruction it requires the original arena/index/offset, saved entry delta,
correct SP/FP, retained callee credit and unchanged arena. On entry to the
callee it verifies the LR written by BL. At return it requires the owner
outcome, preserved context and complete concrete retirement: cleared slots,
retired provider headers, retired array storage and the exact initial Full-slot
count. It grants no effects merely because a helper or label was reached.
An inner owner stack abort is an integrity failure after this preflight.

The [source oracle](../call_module/oracle.py) separately parses the caller and
evaluates the owner source. Native comparison covers status, result, failure,
retirement count and every arena byte. The original owner execution API retains
its behavior; the new caller context is private and verifier-derived.

## Executed evidence

| Check | Result | Coverage |
| --- | ---: | --- |
| Full isolated integration | 14 / 14 layers passed | External execution and TLC performed; no skips |
| Composition test methods | 16 passed | Source, admission, final bytes, execution and boundaries |
| Compiled N/K shapes | 128 | N=1..8; K=16..256 in steps of 16 |
| Actual-byte/container/import mutations | 43 rejected | Final callee bytes, targets, stack/frame, arithmetic, outcomes and ELF layout |
| Float substitutions for integer authority | 318 rejected | Including nested imported metadata |
| Equal-valued Boolean substitutions for integer authority | 21 rejected | Python numeric equality cannot supply field authority |
| Equivalent-code admission controls | 2 accepted | Irrelevant owner overwrite literal and equivalent zero-immediate encoding |
| **Composed native differential cases** | **1,316 passed** | **Results, outcomes, counts and complete arena bytes** |
| Successful scalar returns | 533 passed | Owner result plus delta without overflow |
| Scalar overflow returns | 130 passed | Status 4 after complete retirement |
| Index failures | 129 passed | Status 1 propagated before scalar arithmetic |
| Empty-slot failures | 383 passed | Status 2 propagated before scalar arithmetic |
| Offset failures | 130 passed | Status 3 propagated before scalar arithmetic |
| Outer insufficient-stack aborts | 11 passed | Zero owner entries/returns and zero stack/arena writes |
| Existing R3 body audit | 86,208 cases passed | All 15 tests, 53 principal semantic mutants and controls |
| Existing R2 cleanup audit | 6,336 obligations passed | All 9 tests, 31 semantic mutants and controls |
| Existing standalone owner execution | 1,563 cases passed | 17 compiled parameter/literal variants; 54 targeted mutants rejected |
| Existing one-bit decoder sweep | 4,288 cases | 4,263 rejected, 25 expected acceptances, zero unexpected acceptances |
| Accepted one-bit variants | 50 native checks passed | Existing two-state execution controls |
| Fixed Python/TLC lifecycle model | 3,296 states | Python explored 8,098 transitions; four defective variants detected |
| CI evidence-isolation tests | 8 passed | Now includes stale/new composition output handling |
| Input/artifact integrity | Passed | Fresh checksums verified; all 38 current Python input hashes match the run |

The 1,316 composed executions include 768 shape-boundary cases, every one of
the 510 occupancy masks for N=1..8 at K=64, and 38 additional credit, load-bias
and unsigned arithmetic boundary cases. They exercise unaligned reads,
last-valid/off-by-one offsets, maximum-u64 inputs, owner-failure precedence,
exact and insufficient stack headroom, high MOVK chunks, the maximum owner
ceiling and two load biases. Normal executions observe exactly one owner entry
and return. The two equivalent-code controls above are admission controls and
are not extra native executions.

Source tests enforce a forward-only iterator: seeking, reading the whole stream
or retrieving its buffered contents fails. They check one visit per line,
four encountered operations, exact source-budget boundaries and no imported
source recompilation. Another test leaves invented original-image/hash/verdict
claims in ignored diagnostic metadata: the valid final image accepts, but a
corrupted actual final owner prefix rejects despite those claims.

The scalar suites, abstract ownership checks and unchanged Gemini adversarial
script also passed. Overlapping suites provide complementary evidence; their
counts are not summed into a claim of independent guarantees.

## Reproduction and evidence

Build the example using only the standard library:

```sh
python -m call_module.demo --out .ci-artifacts/call-demo
```

Choose a new or empty output directory. The command writes the composed ELF,
manifest and verification result. This is an internal-ABI test artifact and
requires the execution harness; it is not Linux-startable or bootable.

Reproduce the full gate with test dependencies:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python tools/ci_verify_tests.py
.venv/bin/python tools/ci_verify.py --artifacts .ci-artifacts/r4-reproduction
```

The composition layer alone is `.venv/bin/python call_module/tests.py`.
`--without-external` deliberately omits native execution and does not reproduce
the full reported composition gate.

The recorded local integration used Python 3.12.16, OpenJDK 21.0.13.1,
Unicorn 2.1.4 and Capstone 5.0.6 on Linux x86-64. The wrapper reused the installed
package target and pinned TLC v1.7.4 JAR through `--deps` and `--tlc-jar`.
The checked TLC SHA-256 was
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.

Fresh evidence contains `verification.json`, `provenance.json`, `inputs.json`,
all current reports/logs and its own `SHA256SUMS`. The composition report is
`call_module/results/summary.json`; it includes implementation hashes,
per-shape artifact identities, mutation dispositions and each native outcome.
The isolated wrapper now removes and collects this result directory alongside
the older layers. Historical root/R1 inventories and reports remain historical.

## Remaining boundary and next step

This gate admits one closed scalar caller and one closed ownership import.
The caller is independently decoded as a fixed recipe, and the imported owner
retains its decoded resource analysis. No generic native call-graph calculus,
arbitrary linker, relocatable import placement or reusable certificate theorem
is claimed.

Typed arena ownership, initialized bytes, valid tags, disjoint representable
extents, resident Normal RAM and valid entry stack/floor/return state remain
premises. Input boundaries are sampled except where explicitly exhausted.
The decoder, checker, source oracle, lifetime observer and external emulator
remain trusted implementations. These tests are neither a mechanized
preservation proof nor evidence about faults, weak memory, native SMP, DMA,
physical cache behavior or the RFC's performance thresholds.

The next gate is a single-CPU freestanding artifact: pin the real launch state,
loader layout and boot-stage helper availability; establish stack and x28 in
a checked register-only entry; independently validate the final image and run
it on the pinned QEMU configuration. The abstract lifecycle model cannot
substitute for actual entry/boot execution.
