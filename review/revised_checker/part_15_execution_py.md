# R1 revised checker: native_owner/execution.py

Part 15; payload lines 1–307. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 15963; source SHA-256: `0452f6b4295772a1f16222e79e130162e521e3a509106ccf5453453ca3b1f2dc`.

Payload encoding: utf-8; payload bytes in this part: 15963; payload SHA-256: `0452f6b4295772a1f16222e79e130162e521e3a509106ccf5453453ca3b1f2dc`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
"""Admitted external A64 execution and a concrete lifetime oracle.

The test loader parses PT_LOAD fields independently; it does not import the
native checker's ELF parser. Normal execution nevertheless requires an accepted
native-checker result and derives shadow events only from that result. A separate
explicit rejected-probe API uses a verified reference's frozen event locations.
This remains a small test loader, not an OS loader or a soundness proof.
"""
from dataclasses import asdict, dataclass
import hashlib
import struct
from types import MappingProxyType
from typing import Mapping

from admission import ExpectedInterface, _exported_interface, verify_for_interface
from checker import verify_image
from oracle import admit,MAX,AdmissionError


@dataclass(frozen=True)
class _ShadowMap:
    labels: Mapping[str,int]
    functions: Mapping[str,tuple[int,int]]


def _freeze_shadow(verdict):
    """No mutable candidate metadata reaches the lifetime event hooks."""
    return _ShadowMap(
        MappingProxyType(dict(verdict['labels'])),
        MappingProxyType({f['name']:(f['start'],f['end']) for f in verdict['functions']}),
    )


def _require_verified(verdict,description):
    if verdict.get('accepted') is not True:
        raise AdmissionError(description+': '+'; '.join(verdict.get('reasons',[])))


class RejectedProbeFailure(AssertionError):
    """Concrete failure of an explicitly forced, checker-rejected candidate."""
    def __init__(self,message,provenance):
        super().__init__('forced rejected probe: '+message)
        self.provenance=dict(provenance)


def execute(elf,manifest,a,index,offset,extent=128,bias=0x10000000,*,expected_interface=None):
    """Verify/admit before constructing Unicorn, then execute the accepted image.

The original positional signature is retained. When expected_interface is None,
the supplied arena still binds N/K, but B is only the verifier's exported ceiling;
it is explicitly not pinned to an independent caller expectation. Supply an
ExpectedInterface to bind all three values.
    """
    elf=bytes(elf)
    verdict=(verify_image(elf,manifest) if expected_interface is None
             else verify_for_interface(elf,manifest,expected_interface))
    _require_verified(verdict,'native execution admission rejected')
    exported=_exported_interface(verdict)
    shadow=_freeze_shadow(verdict)
    provenance={
        'execution_mode':'verified_execution',
        'candidate_accepted':True,
        'candidate_elf_sha256':hashlib.sha256(elf).hexdigest(),
        'shadow_source':'candidate_verifier_result',
        'interface_binding':'arena_dimensions_only' if expected_interface is None else 'caller_pinned',
        'ceiling_pinned':expected_interface is not None,
        'expected_interface':None if expected_interface is None else asdict(expected_interface),
        'exported_interface':asdict(exported),
    }
    return _execute_with_shadow(elf,a,index,offset,extent,bias,exported,shadow,provenance)


def execute_rejected_probe(mutant_elf,mutant_manifest,arena,index,offset,*,reference_elf,
                           reference_manifest,expected_interface,extent=128,bias=0x10000000):
    """Force a rejected candidate under the event map of a verified reference.

This is diagnostic execution, never normal acceptance. A caller must supply the
original reference artifact and an independently known expected interface. The
reference must verify for that interface, and the actual native checker must
reject the candidate. A safe image with only an interface mismatch is not enough.
Candidate labels/functions are never used by the execution hooks.
    """
    reference_elf=bytes(reference_elf)
    reference=verify_for_interface(reference_elf,reference_manifest,expected_interface)
    _require_verified(reference,'rejected probe reference admission rejected')
    exported=_exported_interface(reference)
    shadow=_freeze_shadow(reference)
    mutant_elf=bytes(mutant_elf)
    candidate=verify_image(mutant_elf,mutant_manifest)
    if candidate.get('accepted') is not False:
        raise AdmissionError('rejected probe requires a checker-rejected candidate')
    provenance={
        'execution_mode':'forced_rejected_probe',
        'candidate_accepted':False,
        'candidate_elf_sha256':hashlib.sha256(mutant_elf).hexdigest(),
        'candidate_rejection_reasons':list(candidate.get('reasons',[])),
        'reference_accepted':True,
        'reference_elf_sha256':hashlib.sha256(reference_elf).hexdigest(),
        'shadow_source':'verified_reference_verifier_result',
        'interface_binding':'caller_pinned_reference',
        'ceiling_pinned':True,
        'expected_interface':asdict(expected_interface),
        'exported_interface':asdict(exported),
    }
    try:
        return _execute_with_shadow(mutant_elf,arena,index,offset,extent,bias,exported,shadow,provenance)
    except AdmissionError:
        # A bad caller arena/layout is an admission failure, not evidence that
        # the forced native run detected a lifetime error.
        raise
    except (AssertionError,ValueError) as error:
        raise RejectedProbeFailure(str(error),provenance) from error


def loadmap(elf):
    h=struct.unpack_from('<16sHHIQQQIHHHHHH',elf,0)
    assert h[0][:7]==b'\x7fELF\x02\x01\x01' and h[1]==3 and h[2]==183
    entry,phoff,ents,count=h[4],h[5],h[9],h[10]
    assert ents==56 and count==2
    segs=[]
    for i in range(count):
        typ,flags,off,va,pa,fs,ms,align=struct.unpack_from('<IIQQQQQQ',elf,phoff+i*ents)
        assert typ==1 and fs==ms and flags in (4,5) and off+fs<=len(elf)
        assert align==4096 and va%4096==0 and off%4096==0
        segs.append((off,va,fs,flags))
    return entry,segs


def admit_layout(a,segments,bias,stack_base,top,sentinel):
    """Test-loader admission, separate from the arena's internal typed predicate."""
    if type(bias)is not int or bias<0 or bias%4096:raise AdmissionError('load bias alignment')
    intervals=[]
    for _,va,fs,_ in segments:
        lo=bias+va;hi=lo+((fs+4095)&~4095)
        if not 0<=lo<hi<=MAX:raise AdmissionError('load range overflow')
        intervals.append((lo,hi,'image'))
    intervals += [(stack_base,top,'stack'),(sentinel,sentinel+4096,'return sentinel'),
                  (a.base&~4095,(a.base+a.extent+4095)&~4095,'arena')]
    for i,(lo,hi,kind) in enumerate(intervals):
        if not 0<=lo<hi<=MAX:raise AdmissionError(kind+' map overflow')
        for olo,ohi,other in intervals[:i]:
            if not (hi<=olo or ohi<=lo):raise AdmissionError(kind+' overlaps '+other)


def _execute_with_shadow(elf,a,index,offset,extent,bias,exported,shadow,provenance):
    """Private runtime; both public callers obtain shadow through verification."""
    if (type(a.n)is not int or type(a.k)is not int or
            (a.n,a.k)!=(exported.N,exported.K)):
        raise AdmissionError('arena N/K do not match verified interface')
    admission=admit(a)
    if type(index)is not int or not 0<=index<=MAX:raise AdmissionError('index must be an exact u64 int')
    if type(offset)is not int or not 0<=offset<=MAX:raise AdmissionError('offset must be an exact u64 int')
    if type(extent)is not int or not 0<=extent<=0x400000 or extent%16:
        raise AdmissionError('stack extent must be an aligned exact int within the test stack')
    entry,segs=loadmap(elf)
    stack_base=0x40000000;stack_size=0x400000;top=stack_base+stack_size;floor=top-extent
    sentinel=0x60000000
    admit_layout(a,segs,bias,stack_base,top,sentinel)
    import unicorn as u
    from unicorn import arm64_const as arm
    engine=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    for off,va,fs,flags in segs:
        perms=u.UC_PROT_READ|(u.UC_PROT_EXEC if flags&1 else 0)
        engine.mem_map(bias+va,(fs+4095)&~4095,perms)
        engine.mem_write(bias+va,elf[off:off+fs])
    assert stack_base<=floor<=top
    engine.mem_map(stack_base,stack_size,u.UC_PROT_READ|u.UC_PROT_WRITE)
    arena_page=a.base&~4095;arena_end=(a.base+a.extent+4095)&~4095
    engine.mem_map(arena_page,arena_end-arena_page,u.UC_PROT_READ|u.UC_PROT_WRITE)
    engine.mem_write(a.base,a.data)
    engine.mem_map(sentinel,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    regs=[getattr(arm,f'UC_ARM64_REG_X{i}') for i in range(31)]
    initial=[0x12340000+i for i in range(31)]
    initial[0:3]=[a.base,index,offset]
    initial[28:31]=[floor,0x2929292929292929,sentinel]
    for reg,value in zip(regs,initial):engine.reg_write(reg,value)
    engine.reg_write(arm.UC_ARM64_REG_SP,top)
    engine.reg_write(arm.UC_ARM64_REG_NZCV,0)
    labels=shadow.labels
    release_pc=bias+shadow.functions['release'][0]
    release_ret_pc=bias+shadow.functions['release'][1]-4
    stack_abort=bias+labels['stack_abort']
    stats={'instructions':0,'stack_writes':0,'arena_writes':0,'buffer_reads':0,'release_entries':[],'empty_payload_reads':0}
    written=set();errors=[]
    lifetime={'view':None,'retirement':None}

    def word(address):return int.from_bytes(engine.mem_read(address,8),'little')

    def error(reason):
        errors.append(reason)
        engine.emu_stop()

    def code(uc,address,size,data):
        stats['instructions']+=1
        if uc.reg_read(regs[28])!=floor:error('x28 changed');return
        sp=uc.reg_read(arm.UC_ARM64_REG_SP)
        if not floor<=sp<=top or sp%16:error('stack extent/alignment');return
        if address==bias+labels['view']:
            pointer=uc.reg_read(regs[21])
            if pointer not in admission['owner_pointers'] or word(pointer-16)!=1:
                error('view of foreign/dead owner');return
            if any(word(a.base+16+16*i)==1 and word(a.base+24+16*i)==pointer for i in range(a.n)):
                error('view before take ownership commit');return
            lifetime['view']=pointer
        if address in (bias+labels['end_view'],bias+labels['fail_offset']):
            lifetime['view']=None
        if address==bias+labels['put'] and lifetime['view'] is not None:
            error('put with active view');return
        if address==release_pc:
            if lifetime['view'] is not None:error('retirement with active view');return
            if lifetime['retirement'] is not None:error('nested provider retirement');return
            pointer=uc.reg_read(regs[0])
            possible=[a.pointer(j) for j in range(a.n)]+[a.base+16]
            if pointer not in possible:error('release foreign pointer');return
            if word(pointer-16)!=1 or word(pointer-8)!=0:error('release duplicate/dead provider');return
            if pointer==a.base+16:
                if any(word(a.base+16+16*i)!=0 for i in range(a.n)):
                    error('array freed with occupied slot');return
                if any(word(p-16)!=0 for p in admission['owner_pointers']):
                    error('array freed before extracted owners retired');return
            elif any(word(a.base+16+16*i)==1 and word(a.base+24+16*i)==pointer for i in range(a.n)):
                error('release while slot still owns pointer');return
            stats['release_entries'].append(pointer)
            lifetime['retirement']={'pointer':pointer,'phase':0}
        if address==release_ret_pc:
            active=lifetime['retirement']
            if active is None or active['phase']!=3:error('incomplete provider retirement');return
            lifetime['retirement']=None

    def memory(uc,access,address,size,value,data):
        write=access==u.UC_MEM_WRITE
        if stack_base<=address<top:
            if not floor<=address<=top-size:error('stack memory outside floor');return
            if write:
                written.update(range(address,address+size));stats['stack_writes']+=1
            elif not all(p in written for p in range(address,address+size)):
                error('uninitialized stack read')
            return
        if not a.base<=address<a.base+a.extent:
            error('unexpected data memory access');return
        if address+size>a.base+a.extent:error('arena extent');return
        if write:stats['arena_writes']+=1
        slots_lo=a.base+16;slots_hi=slots_lo+16*a.n
        if slots_lo<=address<slots_hi:
            if word(a.base)!=1:error('slot access after array retirement');return
            slot=(address-slots_lo)//16;off=(address-slots_lo)%16
            if size!=8 or off not in (0,8):error('crossed slot field');return
            if not write and off==8 and word(slots_lo+16*slot)!=1:
                stats['empty_payload_reads']+=1;error('inactive Empty payload read');return
            if write and off==0:
                if value not in (0,1):error('invalid tag store');return
                if value==1:
                    pointer=word(address+8)
                    if pointer not in admission['owner_pointers'] or word(pointer-16)!=1:
                        error('put foreign/dead owner');return
                    for i in range(a.n):
                        if i!=slot and word(slots_lo+16*i)==1 and word(slots_lo+16*i+8)==pointer:
                            error('duplicate slot owner');return
            return
        for j in range(a.n):
            start=a.pointer(j)
            if start<=address<start+a.k:
                if address+size>start+a.k:error('buffer overrun');return
                if word(start-16)!=1:error('buffer access after retirement');return
                if write:error('unexpected payload write');return
                if lifetime['view']!=start:error('buffer read without live view');return
                stats['buffer_reads']+=1
                return
        # Header bookkeeping remains addressable while data authority is retired,
        # but only inside the selected provider transition in the helper.
        headers=[a.base]+[a.pointer(j)-16 for j in range(a.n)]
        if not any(address in (h,h+8) and size==8 for h in headers):
            error('unclassified arena memory');return
        active=lifetime['retirement']
        if active is None or address not in (active['pointer']-16,active['pointer']-8):
            error('provider access outside selected retirement transition');return
        if write and address==active['pointer']-16:
            if active['phase']!=0 or value!=0:error('invalid live-field transition');return
            active['phase']=1
        elif not write and address==active['pointer']-8:
            if active['phase']!=1 or word(address)!=0:error('invalid prior release count');return
            active['phase']=2
        elif write and address==active['pointer']-8:
            if active['phase']!=2 or value!=1:error('invalid release-count transition');return
            active['phase']=3
        else:error('unadmitted provider header access')

    engine.hook_add(u.UC_HOOK_CODE,code)
    engine.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    terminal=False
    try:engine.emu_start(bias+entry,sentinel,count=10000)
    except u.UcError as e:
        if engine.reg_read(arm.UC_ARM64_REG_PC)==stack_abort:terminal=True
        else:raise AssertionError(f'Unicorn {e}; PC={engine.reg_read(arm.UC_ARM64_REG_PC):#x}') from e
    if errors:raise AssertionError('; '.join(errors))
    final=bytes(engine.mem_read(a.base,a.extent))
    if terminal:
        assert stats['stack_writes']==stats['arena_writes']==0 and final==a.data
        return {'status':'stack_abort','result':None,'failure':None,'released':0,'data':final,'stats':stats,
                'provenance':dict(provenance)}
    assert engine.reg_read(arm.UC_ARM64_REG_PC)==sentinel,'bad return/step limit'
    assert lifetime['view'] is None and lifetime['retirement'] is None
    assert engine.reg_read(arm.UC_ARM64_REG_SP)==top
    for i in [18]+list(range(19,31)):
        assert engine.reg_read(regs[i])==initial[i],f'preserved register x{i}'
    return {'status':'return','result':engine.reg_read(regs[0]),'failure':engine.reg_read(regs[1]),
            'released':engine.reg_read(regs[2]),'data':final,'stats':stats,'provenance':dict(provenance)}
<!-- PAYLOAD END -->
````
