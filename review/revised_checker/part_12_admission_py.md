# R1 revised checker: native_owner/admission.py

Part 12; payload lines 1–86. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 3539; source SHA-256: `7861d8095e466e8f97f2d9d3437be570c52fdf35f224cc2e6e3dea3757832c0b`.

Payload encoding: utf-8; payload bytes in this part: 3539; payload SHA-256: `7861d8095e466e8f97f2d9d3437be570c52fdf35f224cc2e6e3dea3757832c0b`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
"""Bind a verified module's exported interface to an independent caller contract.

Image verification establishes the closed native profile's exported contract.
It does not establish that this is the interface a particular caller expected.
The caller supplies ExpectedInterface from its own inputs, never from candidate
manifest/debug fields. This module adds that binding without changing the native
checker or granting execution authority to a caller-supplied verdict.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from checker import verify_image


@dataclass(frozen=True)
class ExpectedInterface:
    N: int
    K: int
    B: int

    def __post_init__(self) -> None:
        for name, low, high, alignment in (
            ("N", 1, 8, 1),
            ("K", 16, 256, 16),
            ("B", 128, 1048576, 16),
        ):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high or value % alignment:
                raise ValueError(
                    f"expected {name} must be an exact int in {low}..{high}"
                    + (f", aligned to {alignment}" if alignment != 1 else "")
                )


def _require_expected(expected: ExpectedInterface) -> ExpectedInterface:
    if type(expected) is not ExpectedInterface:
        raise TypeError("expected interface must be ExpectedInterface(N, K, B)")
    # Revalidate at the API boundary as well as construction. Frozen dataclasses
    # prevent ordinary assignment, but are not a security boundary in Python.
    return ExpectedInterface(expected.N, expected.K, expected.B)


def _exported_interface(verdict: dict) -> ExpectedInterface:
    """Read only the native verifier's accepted result, never candidate metadata."""
    if verdict.get("accepted") is not True:
        raise ValueError("a rejected image has no admitted exported interface")
    return ExpectedInterface(verdict["decoded_constants"]["N"],
                             verdict["decoded_constants"]["K"],
                             verdict["frame"]["B"])


def verify_for_interface(elf: bytes, manifest: dict, expected: ExpectedInterface) -> dict:
    """Verify bytes, then compare their exported N/K/B with caller-owned values.

An image can satisfy the native safety rules while exporting a changed interface.
Such a result retains image_accepted=True but has accepted=False here. A rejected
image never gets an exported interface from its unchecked metadata.
    """
    expected = _require_expected(expected)
    verdict = verify_image(elf, manifest)
    image_accepted = verdict.get("accepted") is True
    result = dict(verdict)
    binding = {
        "mode": "caller_pinned",
        "expected": asdict(expected),
        "exported": None,
        "matches": False,
        "ceiling_pinned": True,
    }
    result.update(image_accepted=image_accepted, interface_admission=binding)
    if not image_accepted:
        return result
    exported = _exported_interface(verdict)
    binding["exported"] = asdict(exported)
    binding["matches"] = exported == expected
    if exported != expected:
        changes = ", ".join(
            f"{name} expected {getattr(expected, name)}, exported {getattr(exported, name)}"
            for name in ("N", "K", "B")
            if getattr(expected, name) != getattr(exported, name)
        )
        result["accepted"] = False
        result["rejection_stage"] = "interface_binding"
        result["reasons"] = ["caller interface mismatch: " + changes]
    return result
<!-- PAYLOAD END -->
````
