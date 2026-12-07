# Gemini cases: executed baseline and R1 disposition

## Provenance and scope

`../adversarial_cases.py` is the user's supplied Gemini contribution, preserved
byte-for-byte. Its SHA-256 is
`810bc7cd8608c157cfd7099a3104e43d953c889213d8bfe09e8c80c2896d89da`.
The original `UNEXECUTED` header describes Gemini's environment when it was
written; it is intentionally unchanged. The separate reports here record actual
local execution against the restored published baseline and the R1 implementation.

The runner launches an isolated Python subprocess for each target, redirects the
script's root without writing into the baseline, preserves stdout JSON unchanged,
and records input hashes before and after the run. The original snapshot's complete
`SHA256SUMS` inventory still verified after baseline reproduction.

These are finite emulator and checker experiments on the closed typed-arena
module. They are not a formal soundness proof, an operating-system test, physical
AArch64 hardware evidence, or an RFC performance result.

## Unchanged Gemini corpus

| Case | Published baseline | R1 | Interpretation |
| --- | --- | --- | --- |
| A1: enlarge RX `p_memsz` | Rejected | Rejected | The reused ELF parser already requires `filesz == memsz`; no accepted executable tail was reproduced. |
| A2: append 64 bytes | Rejected | Rejected | The reused parser already rejects unexplained trailing bytes. |
| A3: bool-valued fixup integers | Accepted; execution agreed | Rejected | Confirmed typed-manifest validation defect; fixed by strict authority-field types. |
| A4: float-valued RVAs/frame fields | Accepted; execution agreed | Rejected | Confirmed typed-manifest defect. The predicted downstream `TypeError` did not occur in this baseline probe. |
| A5: coordinated `N=8` to `N=4` | Internally accepted; old N8 arena caused a shadow assertion | Internally accepted; old N8 arena rejected before the execution engine | The exported entry contract changed. The old arena is outside the new typed precondition. |
| A6: increase exported `B` | Accepted; execution agreed | Internally accepted; execution agreed when B is not caller-pinned | A larger declared ceiling is a different interface contract. Independent caller binding rejects the mismatch. |
| A7: change overwritten literal | Accepted; execution agreed | Accepted; execution agreed | The stale `operations` debug record is not authority. This literal is overwritten again before return in this closed routine. |
| A8: noncanonical padded frame | Rejected | Rejected | Outside the selected fixed-frame profile. |
| A9: remove offset-failure release and its fixup | Rejected by template | Rejected by semantic flow | The revised flow reaches cleanup with an outstanding owner and rejects it before deferred body-template validation. |
| A10: zero-immediate `LSL #12` encodings | Accepted; execution agreed | Accepted; execution agreed | These decoded effective immediates remain zero. |

Both implementations also accepted Gemini's two new parameter combinations. All
nine native probes agreed with the independent source/resource evaluator on
status, result, failure code, release count and final arena bytes. They cover
valid and invalid offsets, empty slots, large indices, a different load bias,
and insufficient stack headroom. The original B1 name calls offset40 “unaligned,”
but40 is divisible by8. B2 offset231 supplies an actual unaligned-load probe.

The original script's `admissible_input` field remains unchanged. For A5 it should
be read as the original interface's input, not proof that an N8 arena is admissible
under the coordinated N4 artifact.

## Supplemental contract-boundary checks

These checks belong to `run_gemini_cases.py`; they were not inserted into Gemini's
contribution.

The same coordinated N4 image was executed with an N4 typed arena and N4 source
contract at indices0,3,4,5. All four executions agreed with the evaluator on both
the baseline and R1. This distinguishes a changed exported contract from an
accepted unsafe execution satisfying that contract.

R1 additionally checked independently supplied caller expectations:

- An N8 caller rejects the internally consistent N4 image.
- A B128 caller rejects a candidate advertising B1048576.
- Supplying the old N8 arena to the N4 image fails admission before constructing
  the native execution engine.

The unchanged script omits the optional expected-interface argument, so its A6
execution intentionally demonstrates the documented `arena_dimensions_only`
mode. Callers relying on B must supply their independently pinned B expectation;
copying it from the candidate manifest would not establish the binding.

## Review finding disposition

NO-02's local omission did not reproduce as an acceptance flaw because the reused
parser already enforced the condition. R1 retains an explicit local RX equality
check for auditability. NO-03 reproduced and is now rejected. NO-04 remains an
explicit distinction between internal image consistency and a caller's expected
contract, with a new binding API.

The original execution shadow already ended the view at both `end_view` and
`fail_offset`. The missing boundary was that the execution API could accept an
unverified label map. R1 verifies normal input and uses rederived labels; forced
execution of a rejected image has a separately named API using a validated frozen
reference map. Those APIs and their targeted tests are described in
`../native_owner/ADMISSION.md`.

NO-01 was a coupling defect, not an established unsafe acceptance on the original
closed template. The revised decoded-instruction flow and semantic-stage mutant
tests are separate evidence in `../native_owner/CHECKER.md` and the checker test
results. The unchanged Gemini corpus exercises one such semantic failure in A9;
it is not a substitute for the wider semantic mutation suite. NO-06's source
budgets and counter fix are covered by the emitter and paired source-oracle tests.

## Reproduction files

- `gemini_baseline_suite.raw.json`: exact unchanged-script stdout on the published baseline.
- `gemini_fixed_suite.raw.json`: exact unchanged-script stdout on R1.
- `gemini_baseline_suite.json`, `gemini_fixed_suite.json`: provenance, input hashes and asserted classifications.
- `gemini_baseline_suite.supplement.json`, `gemini_fixed_suite.supplement.json`: new-contract execution and caller-binding checks.
- `original_uninspected/`: original missing boundaries, divided into bounded text parts with exact reconstruction hashes.
- `revised_checker/`: separately labeled revised contracts and checker/admission code, without emitter or result ledgers.

From the revision root, with the pinned test dependencies installed:

```sh
python review/run_gemini_cases.py --target-root /path/to/original --mode baseline --output review/gemini_baseline_suite.json
python review/run_gemini_cases.py --target-root . --mode fixed --output review/gemini_fixed_suite.json
```

Use the raw JSON and recorded code hashes for exact rejection text. Later reruns
replace their result files; they should not be confused with the delivered
snapshot's checksum inventory.
