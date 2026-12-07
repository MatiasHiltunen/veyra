"""Independent source/resource semantics for the closed composed caller.

No emitter, decoder, native checker or execution import. The existing owner
source evaluator supplies its source transition; the caller grammar, preflight,
failure precedence and arithmetic are interpreted here independently.
"""
from dataclasses import dataclass
import io
import re

from native_owner import oracle as owner

MAX=(1<<64)-1
UINT=re.compile(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z',re.ASCII)


@dataclass(frozen=True)
class Declaration:
    N:int
    K:int
    owner_B:int
    C:int
    B:int


def parse_source(text):
    if type(text) is not str:
        raise TypeError('caller source must be str')
    lines=[]
    total=0
    for number,raw in enumerate(io.StringIO(text),1):
        total+=len(raw.encode('utf-8'))
        if total>1048576 or number>16384 or len(raw)>16384:
            raise ValueError('caller source budget')
        tokens=raw.partition('#')[0].split()
        if tokens:
            lines.append(tokens)
    fixed={0:['veyra-call-spike','1'],3:['fn','main'],4:['carry','delta','arg3'],
           5:['call','owner'],6:['add_result','delta'],7:['return'],8:['end']}
    if len(lines)!=9 or any(lines[i]!=value for i,value in fixed.items()):
        raise ValueError('closed caller source order')
    imp,head=lines[1],lines[2]
    if (len(imp)!=8 or imp[:3]!=['import','owner','slots'] or imp[4]!='bytes' or imp[6]!='ceiling'
            or len(head)!=7 or head[:4]!=['declare','main','bank4','cleanup_credit'] or head[5]!='ceiling'):
        raise ValueError('caller import/header')
    def integer(token):
        if not UINT.fullmatch(token):
            raise ValueError('caller unsigned literal')
        return int(token,16 if token.lower().startswith('0x') else 10)
    n,k,b,c,ceiling=(integer(x) for x in (imp[3],imp[5],imp[7],head[4],head[6]))
    if not (1<=n<=8 and 16<=k<=256 and k%16==0 and 128<=b<=1048576 and b%16==0
            and c==b and 48+c<=ceiling<=16777216 and ceiling%16==0):
        raise ValueError('caller interface/frame budget')
    return Declaration(n,k,b,c,ceiling)


def evaluate(caller_source,owner_source,arena,index,offset,delta,extent):
    declaration=parse_source(caller_source)
    n,k,_=owner.parse_source(owner_source)
    # Read the declared child ceiling separately from the native manifest.
    child_header=next(raw.partition('#')[0].split() for raw in io.StringIO(owner_source)
                      if raw.partition('#')[0].split()[:1]==['declare'])
    child_b=int(child_header[9],16 if child_header[9].lower().startswith('0x') else 10)
    if (n,k,child_b)!=(declaration.N,declaration.K,declaration.owner_B) or (arena.n,arena.k)!=(n,k):
        raise owner.AdmissionError('source import/caller arena mismatch')
    owner.admit(arena)
    for name,value in (('index',index),('offset',offset),('delta',delta)):
        if type(value) is not int or not 0<=value<=MAX:
            raise owner.AdmissionError(name+' must be an exact u64')
    if type(extent) is not int or not 0<=extent<=0x400000 or extent%16:
        raise owner.AdmissionError('stack extent')
    if extent<48+declaration.C:
        return dict(status='stack_abort',result=None,failure=None,released=0,data=arena.data,events=[])
    child=owner.evaluate(owner_source,arena,index,offset,extent-48)
    if child['status']!='return':
        raise AssertionError('admitted outer credit did not establish the child stack precondition')
    result=dict(child)
    result['events']=list(child['events'])
    if child['failure']==0:
        value=child['result']+delta
        if value>MAX:
            result.update(result=0,failure=4)
            result['events'].append(('scalar_overflow',))
        else:
            result['result']=value
            result['events'].append(('scalar_add',delta))
    return result
