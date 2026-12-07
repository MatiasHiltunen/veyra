# VEYRA native ownership R1 — Gemini review response

This revision implements the executable follow-up to Gemini's supplied static
review. Gemini had no Python runtime and did not inspect the reused scalar
decoder, complete execution/oracle files, all sources, or native images. Its
script is retained verbatim as `adversarial_cases.py`; its original UNEXECUTED
notice describes the author's environment. Local reproduction results are
separately attributed to this implementation run.

## Disposition

| Finding | Disposition | Revision |
| --- | --- | --- |
| NO-01: scripted resource proof disconnected from instructions | Confirmed structural coupling defect; no accepted unsafe binary established in the original closed template | Decoded-instruction resource analysis and CFG edge checking, with actual-byte semantic-stage mutation regressions |
| NO-02: executable memsz/trailing bytes | Local omission confirmed; original shared ELF parser already rejects both supplied probes | Explicit local RX equality and retained negative regression; no new baseline vulnerability claimed |
| NO-03: bool/float manifest integers | Confirmed validation defect | Exact integer types at all authority-bearing numeric manifest fields; signed is exactly bool; debug metadata remains nonauthoritative |
| NO-04: changed N/K/B self-declared contract | Confirmed integration boundary | Caller-pinned `ExpectedInterface`, separate image/interface verdicts, and arena N/K binding before execution |
| NO-05: label-driven shadow authority | Original offset failure correctly ends the local view; ordinary execution admission was implicit | Normal API verifies and freezes rederived labels; explicit rejected-probe API validates a separate reference and ignores candidate event labels |
| NO-06: visit counter and input budget | Confirmed diagnostic/admission weaknesses | Incrementing visit counters, total source limits and honest declared-zero instrumentation documentation |

## Correct classification of the coordinated N mutation

A5 changes the module from N=8 to N=4. Its original execution still supplies an
N=8 arena. The different layout is outside the changed module's typed entry
contract. The resulting original shadow failure is evidence for missing caller
binding, not an accepted unsafe execution under one unchanged contract.

The revision keeps internal verification of a valid N=4 module possible. A caller
expecting N=8 rejects it, and the execution harness rejects an N=8 arena before
constructing the emulator. A separate N=4 arena/source control checks the new
module under its own admitted contract.

B is an exported upper bound; it need not be encoded as executable instructions.
Changing it can leave an internally valid image. Code relying on a particular
interface must supply that expected B independently. Ordinary execute calls
without `expected_interface` retain compatibility with the review script and
bind N/K from the arena, but explicitly report that B was not caller-pinned.

## Proof and oracle boundaries

The new resource analysis is executable checking for the closed native family.
It is not a mechanized preservation theorem or a general ownership verifier.
The exact recipe profile, independent decoder, ABI rules and typed entry premises
remain part of admission. The semantic-stage mutations are selected so that
resource analysis itself rejects them, rather than obtaining a negative result
only from the final recipe comparison.

The Unicorn machine engine and load-map parser are independently implemented,
but the concrete shadow deliberately uses verifier-authenticated event points.
It cannot be described as independent of native-checker admission. Forced
rejected-image probes use a frozen map from a separate verified reference and
are explicitly diagnostic executions, never accepted artifacts.

All original fixtures remain in scope. Broader source control flow, arbitrary
heap representations, native kernel/IRQ/DMA code, physical cache behavior and
performance gates remain outside this revision.

## Review-script notes

A7 changes an explicitly variable overwrite literal that is dead before this
closed function returns; the debug operations list is not proof input. A10's
zero immediate shifted by12 is still zero. Their acceptance remains intentional.
A4's original checker acceptance did not produce the hypothesized downstream
TypeError in the supplied run. B1's probe name calls offset40 unaligned, although
40 is divisible by8; B2's offset231 exercises a genuinely unaligned access. The
original script is preserved without correcting its labels.

Actual before/after classifications, dependency hashes and probe results appear
under `review/`. Current aggregate results and limitations are in
`EXECUTION_REPORT.md`; the original report is retained as historical
`PRE_REVIEW_EXECUTION_REPORT.md` and does not describe the R1 implementation.
