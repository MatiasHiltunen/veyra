"""Bind freshly verified composition bytes to a caller-owned interface."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .checker import verify_image


@dataclass(frozen=True)
class ExpectedInterface:
    N: int
    K: int
    owner_B: int
    B: int

    def __post_init__(self):
        for name, low, high, alignment in (
            ("N", 1, 8, 1), ("K", 16, 256, 16),
            ("owner_B", 128, 1048576, 16), ("B", 176, 16777216, 16),
        ):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high or value % alignment:
                raise ValueError(f"expected {name} must be an exact int in {low}..{high}, aligned to {alignment}")
        if 48 + self.owner_B > self.B:
            raise ValueError("expected caller ceiling does not cover F=48 plus owner_B")


def _require_expected(expected):
    if type(expected) is not ExpectedInterface:
        raise TypeError("expected interface must be ExpectedInterface(N,K,owner_B,B)")
    # Frozen dataclasses are a convenience, not a trust boundary. Revalidate.
    return ExpectedInterface(expected.N, expected.K, expected.owner_B, expected.B)


def _exported_interface(verdict):
    if verdict.get("accepted") is not True:
        raise ValueError("rejected image has no verified exported interface")
    interface = verdict["interface"]
    return ExpectedInterface(interface["N"], interface["K"], interface["owner_B"], interface["B"])


def verify_for_interface(elf, manifest, expected):
    """Verify actual bytes, then compare against independent caller expectation."""
    expected = _require_expected(expected)
    verdict = verify_image(elf, manifest)
    accepted = verdict.get("accepted") is True
    result = dict(verdict)
    binding = dict(mode="caller_pinned", expected=asdict(expected), exported=None,
                   matches=False, ceiling_pinned=True)
    result.update(image_accepted=accepted, interface_admission=binding)
    if not accepted:
        return result
    exported = _exported_interface(verdict)
    binding.update(exported=asdict(exported), matches=exported == expected)
    if exported != expected:
        result.update(accepted=False, rejection_stage="interface_binding",
                      reasons=["caller interface mismatch: " + ", ".join(
                          f"{name} expected {getattr(expected, name)}, exported {getattr(exported, name)}"
                          for name in ("N", "K", "owner_B", "B")
                          if getattr(expected, name) != getattr(exported, name))])
    return result
