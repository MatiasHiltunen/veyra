"""Bind freshly checked R6 bytes to an independently supplied exact interface."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .checker import INTERFACE_FIELDS, PROBES, verify_image


@dataclass(frozen=True)
class ExpectedMMU:
    N: int
    K: int
    owner_B: int
    B: int
    mask: int
    index: int
    offset: int
    delta: int
    stack_extent: int
    probe: str

    def __post_init__(self):
        for name, low, high, alignment in (
            ("N", 1, 8, 1), ("K", 16, 256, 16), ("owner_B", 128, 1048576, 16),
            ("B", 176, 16777216, 16), ("mask", 0, 255, 1),
            ("index", 0, (1 << 64) - 1, 1), ("offset", 0, (1 << 64) - 1, 1),
            ("delta", 0, (1 << 64) - 1, 1), ("stack_extent", 0, 15872, 16)):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high or value % alignment:
                raise ValueError(f"expected {name} must be an exact int in {low}..{high}, aligned to {alignment}")
        if self.mask >= 1 << self.N:
            raise ValueError("expected mask exceeds the slot count")
        if self.B < 48 + self.owner_B:
            raise ValueError("expected caller ceiling does not cover its frame and imported ceiling")
        if type(self.probe) is not str or self.probe not in PROBES:
            raise ValueError("expected probe is outside the closed terminal-test profile")


def _require_expected(expected):
    if type(expected) is not ExpectedMMU:
        raise TypeError("expected interface must be ExpectedMMU")
    # Frozen instances are convenience, not the authority boundary: revalidate.
    return ExpectedMMU(**{name: getattr(expected, name) for name in INTERFACE_FIELDS})


def verify_for_interface(elf, manifest, expected):
    expected = _require_expected(expected)
    result = dict(verify_image(elf, manifest))
    accepted = result.get("accepted") is True
    binding = dict(mode="caller_pinned", expected=asdict(expected), exported=None,
                   matches=False, ceiling_pinned=True)
    result.update(image_accepted=accepted, interface_admission=binding)
    if not accepted:
        return result
    exported = ExpectedMMU(**result["interface"])
    binding.update(exported=asdict(exported), matches=expected == exported)
    if expected != exported:
        result.update(accepted=False, rejection_stage="interface_binding",
            reasons=["caller interface mismatch: " + ", ".join(
                f"{name} expected {getattr(expected, name)}, exported {getattr(exported, name)}"
                for name in INTERFACE_FIELDS if getattr(expected, name) != getattr(exported, name))])
    return result
