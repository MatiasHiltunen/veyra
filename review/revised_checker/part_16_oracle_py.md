# R1 revised checker: native_owner/oracle.py

Part 16; payload lines 1–185. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 7425; source SHA-256: `bc233ccf686932821c6e0cd467169b2b35aeb7e412be08155d199ebe138ac6ad`.

Payload encoding: utf-8; payload bytes in this part: 7425; payload SHA-256: `bc233ccf686932821c6e0cd467169b2b35aeb7e412be08155d199ebe138ac6ad`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
"""Independent source/resource oracle and typed entry admission for native tests.

No emitter, decoder, native checker or abstract ownership kernel imports.
Admission validates the test caller's typed precondition in Python; it is NOT
native validation of arbitrary raw arena input by the generated function.
"""
from dataclasses import dataclass
import io
import struct
import re

MAX=(1<<64)-1
OPS=('take','view','ptr','spill_view','spill_ptr','overwrite_offset',
     'call_clobber','reload_view','reload_ptr','read','end_view','put','cleanup','return')


class AdmissionError(ValueError):
    pass


def get64(data, at):
    return struct.unpack_from('<Q',data,at)[0]


def put64(data, at, value):
    struct.pack_into('<Q',data,at,value)


def source(n=8,k=64,overwrite=65535,b=128):
    body='\n'.join('overwrite_offset '+str(overwrite) if op=='overwrite_offset' else op for op in OPS)
    return f'veyra-owner-spike 1\ndeclare main slots {n} bytes {k} cleanup_credit 16 ceiling {b}\nfn main\n{body}\nend\n'


def parse_source(text):
    # Independently transcribed admission limits; no emitter implementation import.
    # Physical lines follow StringIO/LF, matching the public source contract.
    if not isinstance(text,str):raise TypeError('source must be str')
    lines=[];total_bytes=0
    for line,raw in enumerate(io.StringIO(text),1):
        total_bytes+=len(raw.encode('utf-8'))
        if total_bytes>1048576 or line>16384 or len(raw)>16384:
            raise ValueError('source budget')
        tokens=raw.partition('#')[0].split()
        if tokens:lines.append(tokens)
    if len(lines)<4 or lines[0]!=['veyra-owner-spike','1'] or lines[2]!=['fn','main'] or lines[-1]!=['end']:
        raise ValueError('source shape')
    d=lines[1]
    if len(d)!=10 or d[:3]!=['declare','main','slots'] or d[4]!='bytes' or d[6]!='cleanup_credit' or d[8]!='ceiling':
        raise ValueError('source declaration')
    def uint(token):
        if not re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)',token,re.ASCII):raise ValueError('unsigned literal')
        return int(token,16 if token.lower().startswith('0x') else 10)
    n,k,credit,b=map(lambda i:uint(d[i]),(3,5,7,9))
    if not (1<=n<=8 and 16<=k<=256 and k%16==0 and credit==16 and 128<=b<=1048576 and b%16==0):
        raise ValueError('source header bounds')
    body=lines[3:-1]
    if tuple(x[0] for x in body)!=OPS:raise ValueError('source operations')
    for op in body:
        if len(op)!=(2 if op[0]=='overwrite_offset' else 1):raise ValueError('source operation arity')
        if op[0]=='overwrite_offset' and uint(op[1])>65535:raise ValueError('overwrite is not U16')
    return n,k,body


@dataclass
class Arena:
    n:int
    k:int
    base:int
    data:bytes

    @property
    def extent(self):return 16+16*self.n+self.n*(16+self.k)

    def header_offset(self,j):return 16+16*self.n+j*(16+self.k)

    def pointer(self,j):return self.base+self.header_offset(j)+16


def make_arena(n,k,mask,base=0x50000000,permutation=None,empty_payload=0xDEADBEEFCAFEBABE):
    if permutation is None:permutation=list(reversed(range(n)))
    assert sorted(permutation)==list(range(n)) and 0<=mask<1<<n
    a=Arena(n,k,base,b'')
    data=bytearray(a.extent)
    put64(data,0,1)
    for j in range(n):
        start=a.header_offset(j)+16
        data[start:start+k]=bytes(((j*37+t*13+0x40)&255) for t in range(k))
    for i in range(n):
        full=bool(mask&(1<<i));slot=16+16*i
        put64(data,slot,int(full))
        put64(data,slot+8,a.pointer(permutation[i]) if full else empty_payload)
        if full:put64(data,a.header_offset(permutation[i]),1)
    a.data=bytes(data)
    admit(a)
    return a


def admit(a):
    def require(p,why):
        if not p:raise AdmissionError(why)
    require(type(a.n)is int and 1<=a.n<=8,'N')
    require(type(a.k)is int and 16<=a.k<=256 and a.k%16==0,'K')
    require(type(a.base)is int and a.base%16==0 and 0<a.base<=MAX-a.extent,'arena extent')
    require(len(a.data)==a.extent,'arena size')
    require(get64(a.data,0)==1 and get64(a.data,8)==0,'array provider')
    pointer_to_j={a.pointer(j):j for j in range(a.n)}
    owners=set()
    for i in range(a.n):
        tag=get64(a.data,16+16*i);pointer=get64(a.data,24+16*i)
        require(tag in (0,1),'slot tag')
        if tag:
            require(pointer in pointer_to_j,'foreign or interior payload')
            require(pointer not in owners,'duplicate owner')
            owners.add(pointer)
    for j in range(a.n):
        h=a.header_offset(j)
        require(get64(a.data,h)==int(a.pointer(j) in owners),'provider live accounting')
        require(get64(a.data,h+8)==0,'provider release counter')
    return {'buffer_owners':len(owners),'owner_pointers':sorted(owners),'array_pointer':a.base+16}


def evaluate(text,a,index,offset,stack_extent):
    """Interpret the small source operations over resources, independently of A64."""
    n,k,body=parse_source(text)
    assert (n,k)==(a.n,a.k)
    admission=admit(a)
    assert 0<=index<=MAX and 0<=offset<=MAX
    # Three declared spill cells, fixed bank8 and a 16-byte FP/LR save.
    frame=((16+64+3*8+15)//16)*16
    if stack_extent<frame+16:
        return {'status':'stack_abort','result':None,'failure':None,'released':0,'data':a.data,'events':[]}
    data=bytearray(a.data);events=[];out=0;failure=0;released=0
    owner=None;view=None;ptr=None;homes={};physical_offset=offset

    def retire(pointer):
        h=pointer-a.base-16
        assert get64(data,h)==1 and get64(data,h+8)==0
        put64(data,h,0);put64(data,h+8,1)
        events.append(('retire',pointer))

    def cleanup():
        nonlocal released
        for i in range(n):
            at=16+16*i
            if get64(data,at):
                pointer=get64(data,at+8)
                put64(data,at,0)
                retire(pointer);released+=1
        retire(a.base+16)

    for op in body:
        kind=op[0]
        if kind=='take':
            if index>=n:
                failure=1;cleanup();break
            at=16+16*index
            if get64(data,at)==0:
                failure=2;cleanup();break
            owner=get64(data,at+8)
            put64(data,at,0)
        elif kind=='view':view=(owner,k)
        elif kind=='ptr':
            if physical_offset>k-8:
                failure=3;view=None;retire(owner);released+=1;owner=None;cleanup();break
            ptr=(owner,physical_offset)
        elif kind=='spill_view':homes['view']=view
        elif kind=='spill_ptr':homes['ptr']=ptr
        elif kind=='overwrite_offset':physical_offset=int(op[1],16 if op[1].lower().startswith('0x') else 10)
        elif kind=='call_clobber':view=ptr=None
        elif kind=='reload_view':view=homes['view']
        elif kind=='reload_ptr':ptr=homes['ptr']
        elif kind=='read':
            assert ptr[0]==view[0] and ptr[1]+8<=view[1]
            out=get64(data,ptr[0]-a.base+ptr[1])
        elif kind=='end_view':view=ptr=None;homes.clear()
        elif kind=='put':
            at=16+16*index
            assert get64(data,at)==0 and owner is not None
            put64(data,at+8,owner);put64(data,at,1);owner=None
        elif kind=='cleanup':cleanup()
        elif kind=='return':break
        else:raise AssertionError(kind)
    assert owner is None
    assert released==admission['buffer_owners']
    return {'status':'return','result':out,'failure':failure,'released':released,'data':bytes(data),'events':events}
<!-- PAYLOAD END -->
````
