# R2 — cleanup preservation and continuous verification

**7 December 2026.** This milestone implements the first step of
[the implementation plan](../IMPLEMENTATION_PLAN.md), building on native
ownership R1. The complete local integration run passed all twelve layers with
Unicorn, Capstone and TLC enabled. No layer was skipped, and the isolated runner
reported no changes to its copied source inputs.

## Implementation

The new [cleanup audit](../native_owner/cleanup_preservation.py) executes actual
decoded instructions from the cleanup initialization, loop and exit, including
the release helper's real frame, loads, stores and return. A separate source
cleanup transition supplies the expected result. The audit consumes neither
`native_flow`'s resource transfers nor its helper-effect summaries.

Accepted reference artifacts establish the interface, layout and immutable
cutpoints. Candidate bytes execute through the audit without candidate checker
admission. This permits testing the audit against incorrect programs that the
production checker already rejects, and against locally equivalent programs
outside the closed production template.

An intermediate ownership observer complements final-state comparison. It
requires the current tag to be cleared before release, preserves helper context
and the continuous x28 invariant, checks actual frame initialization, and derives
retirement from actual provider stores. Two coordinated mutations demonstrate
the need for this observer: release-before-clear and transient tag refill can
finish with the expected memory and output values, while violating the required
ownership transition in between.

The [CI wrapper](../tools/ci_verify.py) runs the full suite in a disposable copy
of current working-tree inputs. Historical generated reports are excluded before
execution. It validates the exact layer sequence, integer zero exits, explicit
external/TLC requests, canonical generated log paths, pinned dependency versions,
the TLC JAR hash and unchanged copied input hashes. Fresh reports have their own
provenance and checksum inventory.

The [workflow](../.github/workflows/verify.yml) runs the wrapper and its tests on
pushes to `main`, pull requests and manual dispatch. It uses read-only repository
permissions and commit-pinned actions. It uploads current-run evidence even after
a failed gate and does not commit generated logs. GitHub-hosted outcomes are
recorded by the workflow runs attached to each published commit; this document
records the local integration evidence.

## Executed evidence

| Check | Result | Interpretation |
| --- | ---: | --- |
| Complete integration runner | 12 / 12 layers passed | External execution and TLC requested and performed |
| Cleanup audit test methods | 9 passed | Independent instruction/source-step model and regressions |
| Admitted N/K shapes | 128 | N=1..8, K=16..256 in multiples of16 |
| Cleanup initialization | 512 obligations passed | Four supplied cleanup-join contexts per shape |
| Empty iterations | 2,496 obligations passed | Finite index/count envelope |
| Full iterations | 2,496 obligations passed | Actual slot, provider and helper transitions |
| All-empty exit | 832 obligations passed | Array retirement and result/status/count transfers |
| **Total local preservation obligations** | **6,336 passed** | **96,192 interpreted instructions** |
| Semantic mutation corpus | 31 detected | Executed correspondence, memory-contract or control witnesses |
| Equivalence controls | 2 passed | Alternate zero encoding; B.EQ exit under the loop invariant |
| CI evidence-isolation tests | 8 passed | Stale, partial, skipped, malformed and changed-input runs |
| Existing native-owner execution corpus | 1,563 passed | 17 compiled parameter/literal variants |
| Existing targeted native mutants | 54 rejected | Same closed production admission boundary |
| Existing one-bit decoder/profile sweep | 4,288 cases | 4,263 rejected, 25 expected acceptances, zero unexpected acceptances |
| Accepted one-bit variants | 50 native checks passed | Two admitted states for each variant |
| Python/TLC fixed lifecycle model | 3,296 states | Python also explored 8,098 transitions |
| Defective lifecycle variants | All four detected | Expected invariant/deadlock failures |
| Copied input integrity | Unchanged | Fresh artifact checksum inventory also verified |

Gemini's unchanged adversarial script and the earlier scalar and abstract
ownership suites also passed in the full run. These overlapping suites must not
be summed into a count of independent safety guarantees.

The B.EQ positive control is deliberately rejected by production admission. It
agrees with B.HS only under the audit's `0 <= i <= N` invariant. Passing this
local correspondence check does not authorize ordinary execution of that image.

Internal adversarial review found and fixed three issues in the new audit and
wrapper before publication: missing per-call x21 preservation, a transient tag
refill hidden by final-state equality, and accepting an existing source file as
a fresh log. Regressions retain all three cases. These were flaws in the new
test infrastructure, not newly accepted unsafe images in the production checker.

## Reproduction and provenance

Portable setup and isolated run:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python tools/ci_verify_tests.py
.venv/bin/python tools/ci_verify.py --artifacts .ci-artifacts/r2-reproduction
```

The actual local run reused an installed package target and the hash-pinned JAR
using `--deps` and `--tlc-jar`. Its environment was Python3.12.16, OpenJDK21.0.13.1,
Unicorn2.1.4 and Capstone5.0.6 on Linux x86-64. The TLC distribution remains
v1.7.4, with SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.

Each isolated artifact directory contains `verification.json`, `provenance.json`,
`inputs.json`, `runner.log`, current layer outputs and `SHA256SUMS`. The cleanup
report includes per-shape source/ELF/manifest/helper hashes, implementation hashes,
domain counts and mutation witnesses. The historical R1 root inventory and
reports remain unchanged. Production emitter/checker code and the twelve frozen
native-owner fixture triples are unchanged in this milestone.

## Meaning and next step

The result is a bounded local preservation experiment. Disjoint symbolic regions,
nonwrapping extents, typed cutpoints, the framed suffix and the prior-retirement
ledger are premises. The finite envelope includes scalar combinations that need
not be reachable from an initial arena. The interpreter, source-step oracle and
reused decoder remain trusted implementations. Surrounding source operations,
main entry/return scaffolding, arbitrary addresses, faults, concurrency and
hardware behavior are outside this audit's scope.

The next implementation gate is correspondence for view/Ptr spill/reload,
immutable offset versions, helper clobbers and the offset-failure cleanup join.
That should extend the same actual-byte and independent-oracle boundary before
introducing additional source control flow. Native boot/SMP and RFC performance
claims remain later gates; test execution times are not performance evidence.
