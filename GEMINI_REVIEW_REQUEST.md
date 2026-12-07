> Historical request for the pre-review checkpoint. Use `REVIEW_REQUEST_R1.md` for the implemented R1 follow-up.

# Fresh code review request — VEYRA native ownership integration

Please review the attached code in a fresh session. The target is a small native
ownership experiment, not the complete VEYRA language or operating system. We
want actionable counterexamples, runnable adversarial cases and precise evidence
boundaries. This request does not report any previous verdict or test result.

## Independence and reading order

For your first assessment, read these files in order:

1. `native_owner/CONTRACT.md` — the shared input/output, representation and
   instruction-contract specification.
2. `native_owner/checker.py` and its reused decoder/container dependency,
   `spike/checker.py`.
3. One source fixture, `native_owner/examples/n8_k64.vow`, and its supplied final
   bytes/manifest under `native_owner/examples/generated/`.

Write a short initial assessment before reading the emitter, existing tests,
review notes, reports or archived results. State which files you actually read.
Then inspect `native_owner/oracle.py` and `native_owner/execution.py`, construct
your own cases, and only afterward inspect `native_owner/emitter.py` and the
existing test drivers. If prior material was already read, disclose that this is
an informed review rather than claiming clean independence.

Do not treat comments, function names, proof-event strings, source hashes or
manifest assertions as established facts. Inspect what the decoded instructions
and actual rule applications justify.

## Exact scope

The front end admits one fixed sequence of fourteen operations:

```text
take → view → ptr → spill_view → spill_ptr → overwrite_offset
→ call_clobber → reload_view → reload_ptr → read → end_view
→ put → cleanup → return
```

Header parameters N, buffer extent K, stack ceiling and the offset-overwrite
literal may vary within the contract. This is intentionally not an arbitrary
source grammar. The emitted module nevertheless contains real AArch64 dynamic
index/offset guards, three stack spills/reloads across a clobbering helper, a
runtime cleanup loop and concrete provider-header stores. The checker validates
the closed native instruction family and applies local resource-transfer rules,
including a symbolic Empty/Full cleanup iteration.

The caller supplies a typed, resident, exclusive arena. Full slots own unique,
fully initialized buffers with associated provider headers; inactive payload
bits do not confer rights. The generated function does not dynamically prove
this predicate for arbitrary raw arena bytes. I and O are arbitrary u64 values;
the admitted environment permits unaligned ordinary Normal-RAM reads. Stack,
arena and image mappings have the stated disjointness and nonwrapping premises.

`end_view` is a NOP at a checked proof-event position. The NOP has no hardware
revocation effect: the checker must justify weakening and invalidate dependent
facts at that point. Provider retirement clears a live field and changes its
count; memory remains mapped. It is not munmap or a general allocator proof.

The shadow execution oracle uses named PC locations from the manifest for view
and retirement events. On a checked image those labels must first be bound to
actual instructions by the verifier. Audit that binding and the resulting
coupling; do not present the shadow oracle as a label-independent proof. Forced
execution of a rejected image is a separate oracle probe and must be identified
as such, including which label map was held fixed.

There is no claim of a mechanized soundness/preservation theorem, general
native ownership verification, fault recovery, concurrency, an OS boot image or
physical-hardware evidence. Please assess the implemented scope rather than
substituting any of those larger claims.

## Requested review targets

- Can an admitted native image use a stale, wrong-home or wrong-version Ptr/View
  fact while satisfying the actual checker? Include the two-part view identity,
  immutable offset, caller-saved clobber and post-NOP invalidation rules.
- Can tag, payload or commit reach different cells, duplicate an owner, or
  expose an intermediate owner before the correct commit? Examine every edge,
  including the cold failure blocks.
- Does the symbolic cleanup rule establish the actual loop invariant and all-
  empty exit, with no open cursor or outstanding extracted owner at a helper
  call/back edge? Does helper validation establish the claimed header-only
  effects and retained stack credit?
- Can malformed or coordinated native-byte/metadata edits bypass frame,
  helper, entry, label or fixup validation? Consider decoder bits that may be
  ignored by an operand-level template comparison.
- Does the independent source/resource evaluator agree with the intended
  contract? Does the execution oracle miss transient resource violations or
  allow metadata labels to manufacture an event?
- After your independent checker assessment, does the emitter perform one
  forward semantic source scan with disclosed retained state and typed fixups?

## Requested executable contribution

Please return a runnable **`adversarial_cases.py`**, placed at the bundle root,
plus a short explanation of each case. Prefer minimal cases that test a distinct
obligation. Add at least one valid source/header/arena sample that exercises a
boundary or provider permutation, as well as attempted byte/metadata mutations.
Do not modify the checker or emitter merely to make a case pass.

The public interfaces are:

```python
# In adversarial_cases.py at the extracted bundle root:
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "native_owner"))

from checker import verify_image
from oracle import make_arena, evaluate, admit
from execution import execute

# verify_image(elf_bytes, manifest) -> acceptance and rederived evidence
# make_arena(n, k, occupancy_mask, permutation=[...]) -> admitted caller state
# evaluate(source_text, arena, index, offset, stack_extent) -> source result/state
# execute(elf_bytes, manifest, arena, index, offset, extent=128, bias=...) -> native result/state
```

Use the supplied generated image to investigate the checker before invoking the
emitter. Once that first assessment is recorded, new valid source samples can
use `compile_source(text)` from `native_owner/emitter.py`, which returns an
Artifact with `.elf`, `.manifest` and `.stats`.

For each mutation report the byte offset/PC, before/after word or metadata field,
the original exported entry contract, the admissible input, verifier acceptance,
and the observed result. Update related metadata where that is necessary to
test the rule rather than merely cause an identity mismatch. Keep hashes as
artifact identities, not evidence that the program is safe.

Distinguish these outcomes:

1. **Unsafe under the same admitted entry contract:** potential native-safety or
   resource-transition counterexample.
2. **Safe but source-semantically wrong:** a C07 mismatch, not automatically a
   C06 failure.
3. **Safe module with a different exported contract:** not a same-contract
   counterexample; caller/source contract binding must be assessed separately.
4. **Invalid input outside the typed precondition:** an admission boundary, not
   evidence that the generated routine accepted arbitrary raw ownership data.
5. **Rejected noncanonical but potentially safe encoding:** a profile/coverage
   restriction, not necessarily a checker soundness defect.
6. **Static suspicion or missing proof:** identify the absent derivation without
   claiming an execution or accepted unsafe binary you did not observe.

## Reproducible commands

All commands below run from the extracted bundle root. Java is not required for
this native-only review. The scripts use Python; external instruction execution
and disassembly use the pinned Python dependencies.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt

# Phase A: checker first, using existing final bytes.
.venv/bin/python native_owner/checker.py native_owner/examples/generated/n8_k64.elf native_owner/examples/generated/n8_k64.manifest.json

# Run your independent cases before examining the existing test corpus.
.venv/bin/python adversarial_cases.py

# Phase B: inspect and exercise the emitter only after the first assessment.
.venv/bin/python native_owner/emitter.py native_owner/examples/n8_k64.vow --elf reviewed.elf --manifest reviewed.manifest.json
.venv/bin/python native_owner/checker.py reviewed.elf reviewed.manifest.json

# Existing suites, for comparison after your own assessment/cases.
.venv/bin/python native_owner/checker_tests.py
.venv/bin/python native_owner/emitter_tests.py
.venv/bin/python native_owner/run_native.py
.venv/bin/python native_owner/decoder_audit.py
```

If execution is unavailable, return the script and label every claimed result as
unexecuted. Do not invent logs, counts, timings or success/failure observations.

## Desired response

Start with the exact reviewed scope and independence disclosure. Then provide
prioritized findings with concrete preconditions, the first failed obligation,
and a minimal repair. Separate actual reproductions from proof gaps and scope
limitations. Attach the runnable adversarial script and any additional valid
samples. If no valid counterexample is found, say so without calling that a
soundness proof. Avoid proposing a broader language or OS redesign unless a
specific defect in this restricted gate requires it.
