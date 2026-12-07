# R3 — decoded body correspondence and cleanup joins

**7 December 2026.** R3 implements the second step of
[the implementation plan](../IMPLEMENTATION_PLAN.md), following R2's cleanup
preservation audit. The complete local integration run passed all thirteen
layers with Unicorn, Capstone and TLC enabled. No layer was skipped; the isolated
runner confirmed unchanged copied inputs and a valid fresh artifact inventory.

## What changed

The new [body audit](../native_owner/body_preservation.py) starts at the checked
prologue's exit and executes actual decoded AArch64 instructions through success,
index failure, Empty-slot failure and offset failure, ending at `cleanup_entry`.
It covers setup, ownership commits, view creation, Ptr formation, spill/reload,
the actual clobber and release helpers, view termination, put, and the values and
rights that the separate R2 cleanup audit requires.

The source oracle selects the expected outcome from the immutable entry index,
tag and offset. Candidate control flow cannot redefine that outcome. Initial
x19/x20 and result/status/count registers are not seeded with their intended
cleanup values; decoded setup and path instructions must establish them.

Machine bits, immutable scalar versions and access authority are separate state.
A spilled Ptr retains the original offset version across x24 overwrite and the
clobber helper. Ending a view invalidates every dependent register/home token
while preserving the stored bits. The observer derives ownership from actual
slot commits and requires owner-derived address provenance for provider headers.
Actual header stores establish retirement; no helper name supplies an effect.

The native interpreter reuses R2's scalar ISA implementation. R3 supplies its own
entry state, memory policy, resource observer, source transition and endpoint;
R2 code and its tests are unchanged. Candidate execution consumes no production
`NativeFlow` transfer or `helper_effect` summary and makes no candidate admission
request. Reference admission freezes the supported interface and layout once.

The new gate is mandatory in `run_all.py` and therefore in GitHub Actions. Its
full [scope document](../native_owner/BODY_PRESERVATION.md) records the source
rule, finite domain, proof annotations, memory model and limitations. Production
emission, checker/admission rules and the twelve frozen fixture triples are
unchanged in this milestone.

## Executed evidence

| Check | Result | Meaning |
| --- | ---: | --- |
| Full integration | 13 / 13 layers passed | External execution and TLC requested and performed |
| Body audit tests | 15 passed | Finite correspondence domain, mutation, independence and boundary tests |
| N/K shapes | 128 | N=1..8; K=16..256 in steps of16; B=128 in these fixtures |
| Successful modeled body cases | 74,304 passed | Every valid selected index and byte offset |
| Empty-slot failure cases | 4,032 passed | Every valid index, disclosed offset boundary samples |
| Offset-failure cases | 4,032 passed | Every valid index, disclosed invalid-u64 boundaries |
| Index-failure cases | 3,840 passed | Disclosed invalid index and offset samples |
| **Total modeled body cases** | **86,208 passed** | **4,479,168 interpreted instructions** |
| Successful unaligned reads | 64,512 passed | Byte-addressed symbolic read identity |
| Executed instruction positions | 80 | Every instruction in the admitted body, cold failure paths and two helpers |
| Principal actual-byte mutants | 53 detected | Executed correspondence, memory-contract or control witnesses |
| Equivalent-code controls | 4 passed | Two accepted by production; two deliberately outside its closed template |
| Same-final-state expired read | Detected | Lifetime observer rejects despite final machine/source agreement |
| Equal-bit authority regressions | 2 rejected | Wrong role/version remains invalid even when pointer bits coincide |
| Native byte-read model fault | Detected | Independent source oracle catches rounding an unaligned address down |
| R2 cleanup gate | 6,336 obligations passed | All 9 tests, 31 semantic mutants and 2 controls remain green |
| Existing native-owner execution | 1,563 cases passed | 17 compiled parameter/literal variants |
| Existing targeted native mutants | 54 rejected | Production admission regression corpus |
| Existing one-bit sweep | 4,288 cases | 4,263 rejected; 25 expected acceptances; no unexpected acceptance |
| Accepted one-bit variants | 50 native checks passed | Two admitted states per variant |
| Fixed Python/TLC lifecycle model | 3,296 states | Python explored 8,098 transitions; all four defective variants detected |
| CI evidence-isolation tests | 8 passed | Partial, skipped, stale, malformed and changed-input runs |
| Copied input and artifact integrity | Passed | No changed inputs; fresh SHA256 inventory verified |

Gemini's unchanged adversarial script and the scalar and abstract ownership
suites also passed. Overlapping suites are separate evidence, not additive
counts of independent guarantees. The model instruction count is coverage data;
it is not a native performance measurement.

## Why the negative and positive controls matter

The principal mutants alter actual guard conditions, pointer operands, spill
homes, reloads, tag/payload commit order, call targets, helper stores, frame
state, x28, failure status, retirement counts or results. They run through the
independent diagnostic model even though production admission already rejects
them. A successful rejection must arise from executed semantics, rather than a
template mismatch hiding the relevant behavior.

One coordinated candidate keeps the real end-view NOP, then reads an expired
Ptr into XZR and completes the original put. A test-local subclass suppressing
only that stale-read observation reaches exactly the expected final state. The
normal audit fails at the actual read. This demonstrates why output and final
memory equality alone do not establish temporal safety. The public audit has no
option to disable its body observer.

The source computes its expected eight-byte concatenation separately from the
native memory-read helper. An injected native rounding bug therefore produces
an x23 correspondence failure instead of corrupting both sides of the comparison
in the same way. Tests also prohibit source evaluation from invoking the native
machine or native byte-read routine.

The four positive controls change an irrelevant overwrite literal, use an
equivalent zero-immediate encoding, use an equivalent unscaled load, or swap
the registers holding the reconstructed view base/length pieces. All preserve
the audited behavior. The final two remain outside production's closed template;
a diagnostic pass does not grant image or execution admission.

Equal-bit wrong-home/version probes are reported separately. At O=0, identical
pointer bits can still lack the required Ptr-home or original-offset authority.
Those are conservative authority-boundary rejections, not asserted numeric
memory-corruption or wrong-result counterexamples.

## Reproduction and provenance

Portable setup and full isolated run:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python tools/ci_verify_tests.py
.venv/bin/python tools/ci_verify.py --artifacts .ci-artifacts/r3-reproduction
```

The body gate alone uses only the standard library:

```sh
python native_owner/body_preservation_tests.py
```

The recorded local run used Python3.12.16, OpenJDK21.0.13.1, Unicorn2.1.4 and
Capstone5.0.6 on Linux x86-64. It reused an installed package target and the
pinned TLC v1.7.4 distribution through the wrapper's `--deps` and `--tlc-jar`
arguments. TLC's checked SHA-256 was
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.

Fresh evidence contains `verification.json`, `provenance.json`, `inputs.json`,
all current layer outputs and logs, and its own `SHA256SUMS`. The body report
includes per-shape source/ELF/manifest/helper hashes, implementation hashes,
counts, visited PCs, mutation witnesses and actual cleanup joins. Historical R1
and R2 reports retain their original scope. GitHub-hosted outcomes are attached
to the published commit; this document records the local integration evidence.

## Remaining boundary and next implementation step

This remains a bounded preservation experiment for the closed native-owner
family. Typed disjoint regions, nonwrapping extents, initialized bytes, the
post-prologue state and framed unselected resources are premises. Valid indices
and offsets are exhausted for the declared shapes; invalid 64-bit inputs are
only the enumerated boundary samples. Arbitrary concrete arenas are not
exhaustively enumerated.

Frozen view-copy/extent positions and end-view/offset-abort annotations remain
explicit proof premises. They require the actual operands and appropriate live
rights; coordinates alone cannot manufacture ownership or initialization. The
end-view NOP and checked offset-abort edge only weaken existing rights. A native
NOP alone does not encode a lifetime transition.

The decoder/parser, small ISA model, source oracle and observer are trusted
implementations, not a mechanized soundness proof. Main prologue/epilogue
execution, arbitrary programs/addresses, faults, concurrency, weak memory and
hardware behavior remain outside R3. R2's local cleanup obligations and the
separate full native execution corpus remain complementary evidence.

The next step is one closed callable composition between the existing scalar
and ownership slices: predeclared interface and stack/effect requirements,
actual direct-call binding, success/failure/cleanup transfer and adversarial
callee/target/stack mutations. Full-image validation and the one-traversal
constraint remain in force. Native boot/SMP and the RFC's performance claims
are subsequent gates.
