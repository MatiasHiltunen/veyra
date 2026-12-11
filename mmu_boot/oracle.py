"""Independent source/resource expectation for R6; no native implementation imports.

The existing independently written R4/owner source interpreters supply their
source transitions. This parser establishes the boot declarations and concrete
initial arena from source, never from candidate bytes or a candidate manifest.
Returned data is a hex string for complete-arena differential comparison.
"""
import io
import re

from call_module import oracle as caller
from native_owner import oracle as owner

MAX = (1 << 64) - 1
BASE, FLOOR = 0x40202000, 0x40300200
PROBES = {'none','text_write','ro_write','table_write','data_exec','ro_exec','unmapped_read'}
UINT = re.compile(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z',re.ASCII)


def parse_source(source):
    if type(source) is not str:
        raise TypeError('boot source must be an exact str')
    statements, size = [],0
    for line,raw in enumerate(io.StringIO(source),1):
        size += len(raw.encode('utf-8'))
        if size > 1048576 or line > 16384 or len(raw) > 16384:
            raise ValueError('boot source budget')
        tokens = raw.partition('#')[0].split()
        if tokens:
            statements.append(tokens)
    fixed = {0:['veyra-mmu-boot','1'],1:['platform','a53-qemu-9.2-mmu-nc'],
             7:['fn','boot'],8:['enable_mmu'],9:['call','module'],10:['report'],11:['end']}
    if len(statements) != 12 or any(statements[i] != value for i,value in fixed.items()):
        raise ValueError('closed boot source order')
    imp,arena,args,stack,probe = (statements[i] for i in (2,3,4,5,6))
    if (len(imp) != 10 or imp[:3] != ['import','module','slots'] or imp[4] != 'bytes'
            or imp[6] != 'owner_ceiling' or imp[8] != 'ceiling'
            or len(arena) != 3 or arena[:2] != ['arena','mask']
            or len(args) != 7 or args[:2] != ['arguments','index'] or args[3] != 'offset' or args[5] != 'delta'
            or len(stack) != 2 or stack[0] != 'stack_extent'
            or len(probe) != 2 or probe[0] != 'probe' or probe[1] not in PROBES):
        raise ValueError('boot header shape')
    def uint(token):
        if not UINT.fullmatch(token):
            raise ValueError('boot unsigned literal')
        value = int(token,16 if token.lower().startswith('0x') else 10)
        if value > MAX:
            raise ValueError('boot literal exceeds u64')
        return value
    n,k,child,b = (uint(imp[i]) for i in (3,5,7,9))
    mask,index,offset,delta,extent = (uint(t) for t in (arena[2],args[2],args[4],args[6],stack[1]))
    if not (1 <= n <= 8 and 16 <= k <= 256 and k%16 == 0
            and 128 <= child <= 1048576 and child%16 == 0
            and 48+child <= b <= 16777216 and b%16 == 0
            and 0 <= mask < 1<<n and 0 <= extent <= 15872 and extent%16 == 0):
        raise ValueError('boot declaration bounds')
    return dict(N=n,K=k,owner_B=child,B=b,mask=mask,index=index,offset=offset,
                delta=delta,stack_extent=extent,probe=probe[1])


def evaluate(boot_source, caller_source, owner_source):
    declaration = parse_source(boot_source)
    imported = caller.parse_source(caller_source)
    if (imported.N,imported.K,imported.owner_B,imported.B) != tuple(
            declaration[key] for key in ('N','K','owner_B','B')):
        raise ValueError('boot and imported source contracts differ')
    n,k,_ = owner.parse_source(owner_source)
    child_header = next(raw.partition('#')[0].split() for raw in io.StringIO(owner_source)
                        if raw.partition('#')[0].split()[:1] == ['declare'])
    token = child_header[9]
    child_b = int(token,16 if token.lower().startswith('0x') else 10)
    if (n,k,child_b) != (imported.N,imported.K,imported.owner_B):
        raise ValueError('owner source interface differs')
    arena = owner.make_arena(declaration['N'],declaration['K'],declaration['mask'],base=BASE)
    probe = declaration['probe']
    initial_sp = FLOOR+declaration['stack_extent']
    faults = {
        'text_write':(0x9600004f,0x40200000,0x402000e4),
        'ro_write':(0x9600004f,0x40201000,0x402000e4),
        'table_write':(0x9600004f,0x40203000,0x402000e4),
        'data_exec':(0x8600000f,0x40202f00,0x40202f00),
        'ro_exec':(0x8600000f,0x40201f00,0x40201f00),
        'unmapped_read':(0x96000007,0x40304000,0x402000e4)}
    if probe != 'none':
        esr,far,elr = faults[probe]
        return dict(status='fault',result=None,failure=None,released=0,data=arena.data.hex(),
                    initial_sp=initial_sp,probe=probe,esr=esr,elr=elr,far=far,exit_code=2)
    result = caller.evaluate(caller_source,owner_source,arena,declaration['index'],
                             declaration['offset'],declaration['delta'],declaration['stack_extent'])
    result['data'] = result['data'].hex()
    result['initial_sp'] = initial_sp
    result['probe'] = 'none'
    result['exit_code'] = 0 if result['status'] == 'return' else 2
    if result['status'] == 'stack_abort':
        result.update(esr=0xf2000051,elr=0x402006a4,far=None)
    return result
