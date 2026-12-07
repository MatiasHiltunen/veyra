# ORIGINAL snapshot: native_owner/execution.py

Part 04; payload lines 1–194. These are original bytes, not revised code or review conclusions.

Source byte length: 10514; source SHA-256: `696c96e4cf41e1fef6ab602a38304c0e4a223ddd16cb5b6ba380b44f84f6706a`.

Payload encoding: utf-8; payload bytes in this part: 10514; payload SHA-256: `696c96e4cf41e1fef6ab602a38304c0e4a223ddd16cb5b6ba380b44f84f6706a`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
"""External A64 execution and concrete lifetime oracle, independent of native checker.

The test loader parses PT_LOAD fields independently; it does not import the
native checker's ELF parser. It is still a small test loader, not an OS loader.
"""
import struct
from oracle import admit,get64,MAX,AdmissionError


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


def execute(elf,manifest,a,index,offset,extent=128,bias=0x10000000):
    import unicorn as u
    from unicorn import arm64_const as arm
    admission=admit(a)
    assert 0<=index<=MAX and 0<=offset<=MAX and extent>=0 and extent%16==0
    engine=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    entry,segs=loadmap(elf)
    stack_base=0x40000000;stack_size=0x400000;top=stack_base+stack_size;floor=top-extent
    sentinel=0x60000000
    admit_layout(a,segs,bias,stack_base,top,sentinel)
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
    funcs={x['name']:x for x in manifest['functions']}
    release_pc=bias+funcs['release']['start']
    release_ret_pc=bias+funcs['release']['end']-4
    stack_abort=bias+manifest['labels']['stack_abort']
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
        if address==bias+manifest['labels']['view']:
            pointer=uc.reg_read(regs[21])
            if pointer not in admission['owner_pointers'] or word(pointer-16)!=1:
                error('view of foreign/dead owner');return
            if any(word(a.base+16+16*i)==1 and word(a.base+24+16*i)==pointer for i in range(a.n)):
                error('view before take ownership commit');return
            lifetime['view']=pointer
        if address in (bias+manifest['labels']['end_view'],bias+manifest['labels']['fail_offset']):
            lifetime['view']=None
        if address==bias+manifest['labels']['put'] and lifetime['view'] is not None:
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
        return {'status':'stack_abort','result':None,'failure':None,'released':0,'data':final,'stats':stats}
    assert engine.reg_read(arm.UC_ARM64_REG_PC)==sentinel,'bad return/step limit'
    assert lifetime['view'] is None and lifetime['retirement'] is None
    assert engine.reg_read(arm.UC_ARM64_REG_SP)==top
    for i in [18]+list(range(19,31)):
        assert engine.reg_read(regs[i])==initial[i],f'preserved register x{i}'
    return {'status':'return','result':engine.reg_read(regs[0]),'failure':engine.reg_read(regs[1]),
            'released':engine.reg_read(regs[2]),'data':final,'stats':stats}
<!-- PAYLOAD END -->
````
