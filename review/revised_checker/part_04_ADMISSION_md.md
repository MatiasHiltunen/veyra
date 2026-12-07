# R1 revised checker: native_owner/ADMISSION.md

Part 04; payload lines 1–140. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 6760; source SHA-256: `52e1323bcbc73d4773df9eccbd7396321e8c4c67fc976e9bde13763411da8907`.

Payload encoding: utf-8; payload bytes in this part: 6760; payload SHA-256: `52e1323bcbc73d4773df9eccbd7396321e8c4c67fc976e9bde13763411da8907`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
# Caller interface and native execution admission

`verify_image` checks the closed native profile and exports its interface. A
changed module may satisfy those checks while exporting a different N, K, or
stack ceiling B. A caller that needs the original interface must bind its own
expected values after image verification.

## Pin the caller's expected interface

```python
from admission import ExpectedInterface, verify_for_interface

# These values come from the caller's configuration/source inputs.
# Do not obtain them from the candidate's manifest or debug annotations.
expected = ExpectedInterface(8, 64, 128)
verdict = verify_for_interface(candidate_elf, candidate_manifest, expected)
assert verdict["accepted"], verdict["reasons"]
```

The immutable `ExpectedInterface(N, K, B)` requires exact Python `int` values;
booleans, floats, integer subclasses, and strings are rejected. Its domains are
N=1..8, K=16..256 aligned to16, and B=128..1,048,576 aligned to16. The verification
API revalidates the object at its boundary.

`verify_for_interface` always calls the native checker. It reads N/K only from
the accepted result's `decoded_constants` and B only from its `frame`. Candidate
debug fields called `decoded_constants`, `frame`, `expected_interface`, and
`operations` cannot provide those values. B is a validated exported declaration
subject to the frame/credit rules; B is not encoded as a distinct native constant.

For a safe changed module, a mismatched caller expectation produces
`accepted=False`, `image_accepted=True`, and
`rejection_stage="interface_binding"`. `interface_admission` records the expected
and exported values. This distinguishes failure to match the caller from failure
of image verification. A checker-rejected image receives no exported interface
from unchecked metadata.

## Normal native execution

```python
from execution import execute

result = execute(candidate_elf, candidate_manifest, arena, index, offset,
                 extent=128, expected_interface=expected)
```

Every normal call verifies the image and, when supplied, the pinned interface.
It also compares the arena's exact integer n/k against the verifier's exported
N/K, admits the typed arena contents and load layout, and checks dynamic argument
domains before importing or constructing Unicorn. These Python checks establish
the test caller's precondition; they do not add raw-arena validation to the native
program.

The original positional signature remains valid:

```python
result = execute(candidate_elf, candidate_manifest, arena, index, offset,
                 128, 0x10000000)
```

With `expected_interface` omitted, N/K still bind to the supplied arena, but the
ceiling B has no independent caller pin. Result provenance explicitly reports
`interface_binding="arena_dimensions_only"`, `ceiling_pinned=False`, and
`expected_interface=None`. Passing a larger valid B therefore can be accepted in
this compatibility mode. Callers requiring an unchanged ceiling must supply an
`ExpectedInterface`. The integrated normal corpus does so using its independently
known source inputs `(n, k, 128)` for every compilation and execution.

The private runtime receives frozen copies of verifier-reconstructed labels and
function extents. It receives no candidate manifest, and does not consult candidate
label/function proposals when firing lifetime events. Both the normal `end_view`
event and the offset-failure cleanup close the active view before retirement.

The existing result fields `status`, `result`, `failure`, `released`, `data`, and
`stats` retain their meaning. The added `provenance` reports
`execution_mode="verified_execution"`, `candidate_accepted=True`, the image digest,
the exported interface, the caller binding, and the verifier-derived event source.
Image, arena, and load-layout admission failures raise `oracle.AdmissionError`
before engine construction. Invalid expectation objects raise `TypeError` or
`ValueError` at the expectation boundary.

## Explicit rejected-candidate probes

The mutation harness sometimes needs to observe concrete failures in code that
the checker rejects. It uses a separate API:

```python
from execution import execute_rejected_probe, RejectedProbeFailure

try:
    result = execute_rejected_probe(
        mutant_elf, mutant_manifest, arena, index, offset,
        reference_elf=original_elf,
        reference_manifest=original_manifest,
        expected_interface=ExpectedInterface(8, 64, 128),
    )
except RejectedProbeFailure as failure:
    print(str(failure), failure.provenance)
```

All three reference/expectation keyword arguments are required. The reference
must pass actual verification for that expected interface. The candidate must
fail actual native image verification; an otherwise accepted candidate with a
different interface is refused. No public API accepts an injected verdict or a
flag that disables these checks.

The probe freezes the verified reference's labels and function extents and uses
those locations even when the candidate supplies forged metadata. The arena must
match the verified reference interface. Every returned probe result carries
`execution_mode="forced_rejected_probe"`, `candidate_accepted=False`, both image
digests, rejection reasons, and
`shadow_source="verified_reference_verifier_result"`. A detected concrete failure
raises `RejectedProbeFailure` with the same provenance. Invalid caller arenas or
load layouts remain admission errors and are not counted as concrete lifetime
failures. The integrated runner uses this explicit path for its seven forced
mutation experiments.

These are diagnostic experiments at reference instruction locations, intended
for the finite mutation suite. A forced run, even one that returns successfully,
does not establish candidate safety. The reference event map is not a general
semantic reconstruction for arbitrary rearranged code. None of these APIs
establish a mechanized preservation theorem or extend the profile to arbitrary
source control flow, concurrent mutation, exceptions, or an OS loader.

## Regression coverage

Run the boundary suite with the standard library, or add the installed native
test dependencies to run the real A64 cases as well:

```sh
cd native_owner
python -m unittest -v admission_tests
```

The suite covers exact types/domains, safe N/K/B changes, misleading debug fields,
rejection before engine construction, pinned and unpinned normal provenance,
frozen shadow maps, required verified references, refusal of accepted candidates
in rejected-probe mode, forged label/function proposals, terminal stack failure,
and the offset-failure view end. Real execution tests are marked skipped when
Unicorn is absent; the boundary tests still use the real native checker.
<!-- PAYLOAD END -->
````
