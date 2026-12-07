# VEYRA — direct native compilation experiments

VEYRA explores one forward source traversal, direct AArch64 emission and
independent checking of the final image. The implemented language is deliberately
small: scalar experiments, a closed native ownership family with typed views,
spills and cleanup, and a checked scalar caller importing that ownership code.
It is not yet a general compiler, linker or operating system.

The current implementation plan is in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).
The current [R4 milestone](reports/R4_EXECUTION_REPORT.md) implements a native
caller/callee composition with predeclared contracts, complete final-image
checking, stack-credit preflight, ownership transfer and checked scalar addition.
All fourteen local integration layers passed, including 1,316 composed native
executions. GitHub Actions reruns the full gate on the published commit.
The [R3 report](reports/R3_EXECUTION_REPORT.md) records the preceding 86,208-case
body correspondence gate; [R2](reports/R2_EXECUTION_REPORT.md) records cleanup
preservation and continuous verification. Read
[call_module/CONTRACT.md](call_module/CONTRACT.md) for the new call boundary,
[native_owner/CONTRACT.md](native_owner/CONTRACT.md)
for the exact admitted program and environment, and
[native_owner/BODY_PRESERVATION.md](native_owner/BODY_PRESERVATION.md) and
[native_owner/CLEANUP_PRESERVATION.md](native_owner/CLEANUP_PRESERVATION.md) for
the audits' assumptions and limits.

Native ownership R1 implemented Gemini's NO-01–NO-06 follow-up. Its twelve frozen
source/ELF/manifest fixtures remain regression inputs. The checker derives
resource transitions from decoded instructions, numeric manifest authority is
strictly typed, and caller binding and rejected-image diagnostic execution are
explicit APIs. [EXECUTION_REPORT.md](EXECUTION_REPORT.md) and
[REVIEW_RESPONSE.md](REVIEW_RESPONSE.md) record that historical checkpoint;
earlier reports retain their original scope and observations.

## Reproduce

Recorded environment: Linux x86-64, Python3.12.16, OpenJDK21.0.13.1,
Unicorn2.1.4 and Capstone5.0.6. Production emission and checking use the standard
library. Java/TLC, Capstone and Unicorn are test dependencies.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python run_all.py --download-tlc
```

The full runner has fourteen layers and records exits/logs in
`results/all_runs.json`. The official TLA+v1.7.4 JAR is hash-pinned; it and the
Python packages are not redistributed. An existing package target may be passed
as `--deps /path/to/test-package-target`. `--without-external` and `--without-tlc`
explicitly skip evidence and do not reproduce the full recorded run.

For a complete run that leaves historical tracked results untouched:

```sh
.venv/bin/python tools/ci_verify.py --artifacts .ci-artifacts/local-run
```

Choose a new or empty artifact directory for each run. This wrapper copies the
current working tree to a temporary directory, removes historical generated
outputs there, runs every layer, and records the input hashes, actual dependency
versions, logs and artifact checksums. It requires external execution and TLC,
rejects skipped or missing layers, and checks that tests did not alter inputs.
Optional `--deps` and `--tlc-jar` arguments reuse an installed package target and
the hash-pinned JAR. The ordinary `run_all.py` command above writes results in
place and therefore changes the historical result files in a checkout.

GitHub Actions runs the isolated full gate on pushes to `main`, pull requests
and manual dispatch. The workflow uploads fresh evidence even on failure; it
does not commit regenerated logs. Its wrapper regressions can be run separately:

```sh
python tools/ci_verify_tests.py
```

Individual relevant commands:

```sh
python native_owner/checker_tests.py
python native_owner/body_preservation_tests.py
python native_owner/cleanup_preservation_tests.py
python native_owner/admission_tests.py
python native_owner/emitter_tests.py --log native_owner/results/emitter_unittest.log --json native_owner/results/emitter_unittest.json
python native_owner/run_native.py
python native_owner/decoder_audit.py
python call_module/tests.py
python review/run_gemini_cases.py --target-root . --mode fixed --output review/review_rerun.json
```

Gemini's `adversarial_cases.py` is unchanged. Its original UNEXECUTED header is
retained to preserve authorship; locally executed before/after records are
separate under `review/`. Reproducing the baseline requires the original code
archive; `--target-root` points to that extracted snapshot and does not modify it.

The root `SHA256SUMS` belongs to the R1 archive/import at commit
`7ec64033e16f9b35e8e4503ad0de270beef32232`. It verifies that historical snapshot,
not later `main` revisions. Each isolated run produces a new artifact inventory;
Git records the evolving source. Do not use the historical inventory as a check
against modified source or regenerated reports.

## Implemented boundaries

- The callable composition retains the owner text at its original RVA and adds
  a 36-instruction scalar caller. The independent checker revalidates the exact
  final prefix, checks the actual BL and caller recipe, and binds N/K/owner_B/B
  to a caller-owned expectation. The execution oracle observes the actual call
  and return; source comparison includes full retired arena bytes and count.
- The body correspondence audit executes actual setup, bounds, ownership,
  view/Ptr spill/reload, helper and failure instructions up to cleanup entry.
  Its source oracle uses the initial inputs; symbolic provider bytes preserve
  read identity at unaligned offsets. View creation requires an existing owner;
  frozen end/abort markers only weaken authority. Candidate labels cannot
  replace those annotations.
- The cleanup preservation audit independently executes actual decoded loop and
  helper instructions and compares them with a separate cleanup transition. Its
  cutpoint and symbolic-memory premises are explicit. Rejected candidate bytes
  are used to test mutation sensitivity; reference labels supply boundaries,
  never memory or resource effects.

- `native_flow.py` consumes actual decoded operands and branches, tracks value
  provenance and rights, derives helper effects, checks all four cleanup joins,
  and discharges one symbolic cleanup iteration. The fixed recipe profile is
  checked after body resource analysis, so targeted mutations demonstrably fail
  at the semantic stage. The old scripted resource-proof postscript is removed.
- `checker.py` requires exact integer types for every numeric authority field.
  RX file/memory equality is explicit locally; the original shared parser already
  rejected unequal extents and trailing bytes.
- `admission.py` binds the verified exported N/K/B to an independent
  `ExpectedInterface`. Internal image acceptance and caller-interface acceptance
  are separate results.
- `execution.py` verifies before emulation, binds arena dimensions and freezes
  verifier-rederived event locations. `execute_rejected_probe` requires a verified
  reference and a rejected candidate; it is an explicitly marked diagnostic path.
- The source iterator increments visits, caps total UTF-8 bytes/lines and per-line
  length, and distinguishes live counters from declared-zero architecture fields.

## Closed scope

The owner front end still accepts fourteen operations in one fixed order, with N=1..8,
K=16..256 in multiples of16, an overwrite literal and a public stack ceiling.
Dynamic index/offset tests and the cleanup loop run in actual AArch64 code, but
there is no general source CFG, register allocator or arbitrary heap ownership.
Each owner entry uses bank8, F=112, cleanup credit16 and E=128. Both helpers use16-byte
frames. Every frozen owner fixture has536 text bytes,134 instructions,20 fixed-width
fixups and a4,632-byte internal-ABI ELF. It is not Linux-startable or bootable.

The new caller accepts four source operations and four runtime arguments:
arena/index/offset/delta. It uses bank4 F=48 and E=48+owner_B (176 bytes in the
default example), performs one owner call, propagates owner failures1..3, and
adds delta only on success. Addition overflow returns status4 after retirement.
Its eleven new fixups produce a4,776-byte composed ELF with680 text bytes and170
instructions. The imported owner remains guarded and its two helpers credited;
this gate does not convert it to a new entry kind or admit arbitrary imports.

Build the checked-in composed example with standard-library dependencies:

```sh
python -m call_module.demo --out .ci-artifacts/call-demo
```

Choose a new or empty output directory. This writes the verified internal-ABI
ELF, manifest and verification result. Use `call_module/tests.py` for actual
Unicorn execution; the ELF is not an operating-system executable.

The caller establishes typed arena ownership, initialized buffers, live provider
headers, valid tags, disjoint nonwrapping extents, SP/x28/return state and resident
Normal RAM with no concurrent observer or unexpected fault. The generated guards
check dynamic index/offset bounds; they do not reconstruct ownership from hostile
raw arena bytes. Provider release means logical retirement while memory remains
mapped. The priced `end_view` NOP marks a checked proof weakening, not hardware
permission revocation.

The standalone owner execution API without `expected_interface` binds arena N/K
but leaves B explicitly unpinned; use `ExpectedInterface` when a caller relies
on a particular ceiling. The composed execution API always requires an explicit
`ExpectedInterface(N, K, owner_B, B)`. A changed valid contract is not an unsafe
image under the same contract.
The external machine engine and load parser are independent implementations, while
the concrete lifetime shadow intentionally depends on verifier-authenticated event
locations. Source/resource comparison adds separate finite semantic evidence.

No formal soundness/preservation theorem, native OS/IRQ/DMA implementation,
physical Cortex-A53 cache/timing test or RFC performance gate is claimed. The
retained lifecycle model remains an abstract finite experiment, not a refinement
proof for this native code.

## Contents and review handoff

| Path | Purpose |
| --- | --- |
| `native_owner/CONTRACT.md`, `CHECKER.md`, `ADMISSION.md`, `EMITTER.md` | Contract, derivation and API boundaries |
| `native_owner/checker.py`, `native_flow.py` | Independent final-image and decoded resource analysis |
| `native_owner/body_preservation.py`, `body_preservation_tests.py` | Body/source correspondence, view/Ptr lifetime and cleanup-join evidence |
| `native_owner/cleanup_preservation.py`, `cleanup_preservation_tests.py` | Independent cleanup instruction model, local correspondence obligations and mutations |
| `native_owner/admission.py`, `execution.py`, `oracle.py` | Caller binding, external machine/shadow and independent source evaluator |
| `native_owner/emitter.py`, `examples/` | Streaming direct emitter and unchanged frozen artifacts |
| `native_owner/*_tests.py`, `run_native.py`, `decoder_audit.py`, `results/` | Executable regressions and evidence |
| `adversarial_cases.py`, `review/run_gemini_cases.py` | Exact Gemini contribution and isolated before/after runner |
| `review/original_uninspected/`, `review/revised_checker/` | Complete indexed text parts under18,000UTF-8bytes each |
| `REVIEW_REQUEST_R1.md`, `review/RESULTS.md`, `REVIEW_RESPONSE.md` | Follow-up review request and executed dispositions |
| `spike/`, `ownership/`, `model/` | Earlier scalar/abstract/lifecycle experiments and regressions |
| `IMPLEMENTATION_PLAN.md` | Ordered implementation gates and completion criteria |
| `call_module/CONTRACT.md`, `emitter.py`, `checker.py`, `admission.py` | Closed native import, scalar caller, whole-image checking and interface binding |
| `call_module/execution.py`, `oracle.py`, `tests.py`, `demo.py` | Actual call/return observations, source comparison, mutation corpus and example build |
| `reports/R4_EXECUTION_REPORT.md` | Executed caller/callee composition milestone |
| `reports/R3_EXECUTION_REPORT.md` | Executed body/view/Ptr correspondence and cleanup-join milestone |
| `reports/R2_EXECUTION_REPORT.md` | Executed cleanup-preservation and CI milestone |
| `tools/ci_verify.py`, `.github/workflows/verify.yml` | Isolated full-suite execution and fresh CI artifacts |
| `EXECUTION_REPORT.md`, `SHA256SUMS` | Historical R1 execution report and archive inventory |

Use the bounded text parts individually for Gemini's limited environment. The
original packet contains the previously missing decoder/execution/oracle/source/
manifest/image boundaries. The revised packet excludes emitter/results/ledgers so
contract/checker inspection can precede reading our outcomes. This remains an
informed follow-up; no new independent Gemini review has been performed here.
