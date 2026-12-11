"""Bind freshly checked R10 bytes to an independently pinned caller contract."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .checker import INTERFACE_FIELDS, PROBES, verify_image


@dataclass(frozen=True)
class ExpectedDispatch:
    seed: int
    nzcv: int
    generation: int
    stack_extent: int
    probe: str

    def __post_init__(self):
        for name, low, high, alignment in (
                ("seed", 0, (1 << 64)-1, 1), ("nzcv", 0, 15, 1),
                ("generation", 1, 65533, 1), ("stack_extent", 64, 15872, 16)):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high or value % alignment:
                raise ValueError(f"expected {name} must be an exact integer in {low}..{high}, aligned{alignment}")
        if type(self.probe) is not str or self.probe not in PROBES:
            raise ValueError("expected probe is outside the closed dispatch profile")


def _require_expected(expected):
    if type(expected) is not ExpectedDispatch:
        raise TypeError("expected interface must be ExpectedDispatch")
    return ExpectedDispatch(**{name: getattr(expected, name) for name in INTERFACE_FIELDS})


def verify_for_interface(elf, manifest, expected):
    expected = _require_expected(expected)
    result = dict(verify_image(elf, manifest))
    accepted = result.get("accepted") is True
    binding = dict(mode="caller_pinned", expected=asdict(expected), exported=None, matches=False)
    result.update(image_accepted=accepted, interface_admission=binding)
    if not accepted:
        return result
    exported = ExpectedDispatch(**result["interface"])
    binding.update(exported=asdict(exported), matches=expected == exported)
    if expected != exported:
        result.update(accepted=False, rejection_stage="interface_binding",
            reasons=["caller interface mismatch: " + ", ".join(
                f"{name} expected {getattr(expected,name)}, exported {getattr(exported,name)}"
                for name in INTERFACE_FIELDS if getattr(expected,name) != getattr(exported,name))])
    return result
