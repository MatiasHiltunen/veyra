"""Verify the complete composed image before actual external AArch64 execution.

The existing independently parsed native test loader and owner lifetime oracle
are reused with a private immutable caller context. No source, candidate label,
injected verdict or separate original callee image supplies runtime authority.
"""
from dataclasses import asdict
import hashlib

from native_owner import execution as runtime
from native_owner.admission import ExpectedInterface as OwnerInterface
from native_owner.oracle import AdmissionError

from .admission import verify_for_interface


def execute(elf,manifest,arena,index,offset,delta,*,expected_interface,extent=None,bias=0x10000000):
    elf=bytes(elf)
    verdict=verify_for_interface(elf,manifest,expected_interface)
    runtime._require_verified(verdict,'composed execution admission rejected')
    interface=verdict['interface']
    if type(delta) is not int or not 0<=delta<1<<64:
        raise AdmissionError('delta must be an exact u64 int')
    if extent is None:
        extent=verdict['frame']['E']
    boundary=verdict['call_boundary']
    context=runtime._CallerContext(
        delta=delta,entry_abort=verdict['labels']['stack_abort'],
        call_pc=boundary['pc'],target=boundary['target'],return_pc=boundary['return_pc'],
        caller_frame=boundary['caller_frame'],retained_credit=boundary['retained_credit'],
        owner_abort=boundary['owner_abort'])
    exported=OwnerInterface(interface['N'],interface['K'],interface['owner_B'])
    provenance={
        'execution_mode':'verified_composed_execution','candidate_accepted':True,
        'candidate_elf_sha256':hashlib.sha256(elf).hexdigest(),
        'interface_binding':'caller_pinned','expected_interface':asdict(expected_interface),
        'exported_interface':dict(interface),'ceiling_pinned':True,
        'shadow_source':'whole_image_verifier_owner_and_caller_results',
        'owner_prefix_source':'actual_final_image_bytes',
    }
    return runtime._execute_with_shadow(elf,arena,index,offset,extent,bias,exported,
        runtime._freeze_shadow(verdict['owner']),provenance,caller=context)
