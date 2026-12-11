"""Frozen R11 corpus and adapters to the existing production entry points.

No timing is performed here. Sources, including native-import prerequisites,
are included in each case identity. Every build compiles those prerequisites
afresh; no generated ELF, verifier result or certificate cache is consumed.
Only the scalar chains vary emitted program length. Boot images remain closed
profiles, and their different sizes are not a claim about scaling one workload.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
from pathlib import Path
from typing import Any, Callable


ROOT = Path(__file__).resolve().parents[1]
CORPUS_FORMAT = "veyra-cost-corpus-1"
CHAIN_LENGTHS = (64, 1024, 8192)
BANK_FRAMES = {"bank0": 16, "bank4": 48, "bank8": 80}
SEED = 0x123456789ABCDEF0
CONTEXT_EXPECTED = dict(seed=SEED, nzcv=10, generation=7,
                        stack_extent=15872, probe="none")


def canonical_json(value: Any) -> bytes:
    """The corpus identity uses the same canonical bytes as the runner."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def _function(name, bank, F, K, B):
    return dict(name=name, bank=bank, F=F, K=K, E=F + K, B=B)


def _definitions() -> list[dict]:
    cases = []
    for count in CHAIN_LENGTHS:
        for bank, frame in BANK_FRAMES.items():
            cases.append(dict(
                case_id=f"scalar_{bank}_{count}", family="scalar_chain",
                description=f"{count} consecutive checked additions using {bank}",
                parameters=dict(additions=count, bank=bank),
                sources=[f"generated/scalar_{bank}_{count}.vsp"],
                build_stages=["spike.emitter.compile_source"],
                expected_interface=dict(
                    functions=[_function("chain", bank, frame, 16, frame + 16)],
                    tables=0, calls=0),
                verification="spike.checker.verify_image + pinned exported declarations",
            ))
    cases.append(dict(
        case_id="scalar_rel32", family="scalar_rel32",
        description="Three functions and one immutable relative callable table",
        parameters={}, sources=["spike/examples/rel32_call.vsp"],
        build_stages=["spike.emitter.compile_source"],
        expected_interface=dict(functions=[
            _function("through_table", "bank8", 80, 16, 112),
            _function("sum", "bank0", 16, 0, 16),
            _function("return_left", "bank0", 16, 0, 16)], tables=1, calls=1),
        verification="spike.checker.verify_image + pinned exported declarations",
    ))
    for n, k in ((1, 16), (8, 256)):
        cases.append(dict(
            case_id=f"owner_n{n}_k{k}", family="native_owner",
            description=f"Closed ownership routine, N={n}, K={k}",
            parameters=dict(N=n, K=k),
            sources=[f"native_owner/examples/n{n}_k{k}.vow"],
            build_stages=["native_owner.emitter.compile_source"],
            expected_interface=dict(N=n, K=k, B=128),
            verification="native_owner.admission.verify_for_interface",
        ))
    cases.extend([
        dict(case_id="call_owner", family="call_module",
             description="Fresh native owner plus the scalar caller",
             parameters={}, sources=["native_owner/examples/n8_k64.vow",
                                     "call_module/examples/caller.vcall"],
             build_stages=["native_owner.emitter.compile_source",
                           "call_module.emitter.compile_source"],
             expected_interface=dict(N=8, K=64, owner_B=128, B=176),
             verification="call_module.admission.verify_for_interface"),
        dict(case_id="cold_boot", family="boot",
             description="Closed pre-MMU scalar cold boot",
             parameters={}, sources=["boot/examples/add.vboot"],
             build_stages=["boot.emitter.compile_source"],
             expected_interface=dict(left=40, right=2, scratch=64, B=2048,
                                     stack_extent=15872, probe="none"),
             verification="boot.admission.verify_for_interface"),
        dict(case_id="mmu_owner", family="mmu_boot",
             description="Static MMU boot with freshly compiled owner and caller imports",
             parameters={}, sources=["native_owner/examples/n8_k64.vow",
                                     "mmu_boot/examples/module.vcall",
                                     "mmu_boot/examples/owner.vmb"],
             build_stages=["native_owner.emitter.compile_source",
                           "call_module.emitter.compile_source",
                           "mmu_boot.emitter.compile_source"],
             expected_interface=dict(N=8, K=64, owner_B=128, B=176, mask=165,
                                     index=2, offset=1, delta=2,
                                     stack_extent=15872, probe="none"),
             verification="mmu_boot.admission.verify_for_interface"),
    ])
    for case_id, family, filename, description in (
            ("kernel_context", "context_boot", "roundtrip.vctx",
             "One closed kernel continuation"),
            ("user_context", "user_boot", "roundtrip.vuser",
             "Separate user and kernel contexts with synchronous suspension"),
            ("timer_irq", "irq_boot", "timer.virq",
             "One controlled timer IRQ and dual-record restoration"),
            ("two_task_dispatch", "dispatch_boot", "two_tasks.vdispatch",
             "Two tasks, four records and the fixed single-CPU dispatch schedule")):
        cases.append(dict(case_id=case_id, family=family,
                          description=description, parameters={},
                          sources=[f"{family}/examples/{filename}"],
                          build_stages=[f"{family}.emitter.compile_source"],
                          expected_interface=dict(CONTEXT_EXPECTED),
                          verification=f"{family}.admission.verify_for_interface"))
    return cases


def _inputs(definition: dict) -> dict[str, bytes]:
    if definition["family"] == "scalar_chain":
        count = definition["parameters"]["additions"]
        bank = definition["parameters"]["bank"]
        source = ("veyra-spike 1\n"
                  f"declare chain {bank} cleanup_credit 16 ceiling {BANK_FRAMES[bank] + 16}\n"
                  "fn chain\ncarry a arg0\ncarry b arg1\n"
                  + "add a a b\n" * count + "return a\nend\n")
        return {definition["sources"][0]: source.encode("utf-8")}
    return {name: (ROOT / name).read_bytes() for name in definition["sources"]}


def _spec(definition: dict, inputs: dict[str, bytes]) -> dict:
    return dict(format=CORPUS_FORMAT, **definition, inputs=[
        dict(name=name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
             lines=len(raw.splitlines())) for name, raw in sorted(inputs.items())])


def case_specs() -> list[dict]:
    """Return all 19 fixed cases without importing emitters or checkers."""
    return [_spec(item, _inputs(item)) for item in _definitions()]


def corpus_sha256() -> str:
    return hashlib.sha256(canonical_json(case_specs())).hexdigest()


@dataclass(frozen=True)
class PreparedCase:
    spec: dict
    inputs: dict[str, bytes]
    _build: Callable[[], Any]
    _verify: Callable[[bytes, dict], dict]

    def build(self):
        """Produce the final artifact, compiling every source dependency afresh."""
        return self._build()

    def verify(self, elf: bytes, manifest: dict) -> dict:
        """Run complete production image checking and independent input binding."""
        return self._verify(elf, manifest)


def _scalar_verifier(checker, expected: dict):
    def verify(elf, manifest):
        result = dict(checker.verify_image(elf, manifest))
        accepted = result.get("accepted") is True
        binding = dict(mode="benchmark_pinned_scalar_exports", expected=expected,
                       exported=None, matches=False)
        result.update(image_accepted=accepted, interface_admission=binding)
        if not accepted:
            return result
        keys = ("name", "bank", "F", "K", "E", "B")
        exported = dict(functions=[{key: f[key] for key in keys}
                                   for f in result["functions"]],
                        tables=result["tables"], calls=result["calls"])
        binding.update(exported=exported, matches=exported == expected)
        if exported != expected:
            result.update(accepted=False, rejection_stage="benchmark_interface_binding",
                          reasons=["verified scalar declarations differ from the frozen corpus"])
        return result
    return verify


def prepare(case_id: str) -> PreparedCase:
    """Read exact source inputs and import the needed production entry points.

    Preparation is separate from build, serialization and final-image checking.
    No compiled artifact is retained across calls to ``build``. The independent
    expected interface comes from this frozen corpus, never candidate metadata.
    """
    if type(case_id) is not str:
        raise ValueError("case id must be an exact string")
    definitions = {d["case_id"]: d for d in _definitions()}
    if case_id not in definitions:
        raise ValueError(f"unknown frozen case: {case_id}")
    definition = definitions[case_id]
    raw = _inputs(definition)
    text = {name: content.decode("utf-8") for name, content in raw.items()}
    family = definition["family"]
    production = "spike" if family.startswith("scalar_") else family
    emitter = importlib.import_module(production + ".emitter")
    expected_fields = definition["expected_interface"]
    if production == "spike":
        verifier = _scalar_verifier(importlib.import_module("spike.checker"), expected_fields)
    else:
        admission = importlib.import_module(production + ".admission")
        expected_name = {
            "native_owner": "ExpectedInterface", "call_module": "ExpectedInterface",
            "boot": "ExpectedBoot", "mmu_boot": "ExpectedMMU",
            "context_boot": "ExpectedContext", "user_boot": "ExpectedUser",
            "irq_boot": "ExpectedIRQ", "dispatch_boot": "ExpectedDispatch",
        }[production]
        expected = getattr(admission, expected_name)(**expected_fields)
        verifier = lambda elf, manifest: admission.verify_for_interface(elf, manifest, expected)
    if family in ("call_module", "mmu_boot"):
        owner_emitter = importlib.import_module("native_owner.emitter")
        owner_source = text["native_owner/examples/n8_k64.vow"]
        if family == "call_module":
            caller_source = text["call_module/examples/caller.vcall"]

            def build():
                owner = owner_emitter.compile_source(owner_source)
                return emitter.compile_source(caller_source, owner.elf, owner.manifest)
        else:
            caller_emitter = importlib.import_module("call_module.emitter")
            caller_source = text["mmu_boot/examples/module.vcall"]
            boot_source = text["mmu_boot/examples/owner.vmb"]

            def build():
                owner = owner_emitter.compile_source(owner_source)
                caller = caller_emitter.compile_source(caller_source, owner.elf, owner.manifest)
                return emitter.compile_source(boot_source, caller.elf, caller.manifest)
    else:
        source = text[definition["sources"][0]]
        build = lambda: emitter.compile_source(source)
    return PreparedCase(_spec(definition, raw), raw, build, verifier)
