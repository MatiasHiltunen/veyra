"""Bind freshly verified boot bytes to an independent exact source interface."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .checker import verify_image


@dataclass(frozen=True)
class ExpectedBoot:
    left: int
    right: int
    scratch: int
    B: int
    stack_extent: int
    probe: str

    def __post_init__(self):
        for name, low, high, alignment in (
                ("left", 0, (1 << 64) - 1, 1), ("right", 0, (1 << 64) - 1, 1),
                ("scratch", 0, 1024, 16), ("B", 16, 1048576, 16),
                ("stack_extent", 0, 15872, 16)):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high or value % alignment:
                raise ValueError(f"expected {name} must be an exact int in {low}..{high}, aligned to {alignment}")
        if 16 + self.scratch > self.B:
            raise ValueError("expected B must cover the frame and scratch")
        if type(self.probe) is not str or self.probe not in ("none", "sync_before_stack"):
            raise ValueError("expected probe must be none or sync_before_stack")


def _require_expected(expected):
    if type(expected) is not ExpectedBoot:
        raise TypeError("expected interface must be ExpectedBoot(left,right,scratch,B,stack_extent,probe)")
    # Frozen dataclasses are a convenience rather than an authority boundary.
    return ExpectedBoot(expected.left, expected.right, expected.scratch, expected.B,
                        expected.stack_extent, expected.probe)


def verify_for_interface(elf, manifest, expected):
    expected = _require_expected(expected)
    verdict = verify_image(elf, manifest)
    image_accepted = verdict.get("accepted") is True
    result = dict(verdict)
    binding = dict(mode="caller_pinned", expected=asdict(expected), exported=None,
                   matches=False, ceiling_pinned=True)
    result.update(image_accepted=image_accepted, interface_admission=binding)
    if not image_accepted:
        return result
    exported = ExpectedBoot(**verdict["interface"])
    binding.update(exported=asdict(exported), matches=exported == expected)
    if exported != expected:
        result.update(accepted=False, rejection_stage="interface_binding",
            reasons=["caller interface mismatch: " + ", ".join(
                f"{name} expected {getattr(expected, name)}, exported {getattr(exported, name)}"
                for name in ("left", "right", "scratch", "B", "stack_extent", "probe")
                if getattr(expected, name) != getattr(exported, name))])
    return result
