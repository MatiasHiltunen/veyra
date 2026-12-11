#!/usr/bin/env python3
"""Reproducible bounded experiments; not a full VEYRA compiler/OS validation."""
import argparse, copy, hashlib, importlib, json, os, random, struct, sys, time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'spike'))
from emitter import compile_source
from checker import verify_image, run_image, decode_word, parse_elf
MAX=(1<<64)-1


def reference(source, args, stack_extent):
    """Independent source evaluator; may retain source AST because it is a test oracle.
    No emitter/decoder functions or manifest facts determine source semantics.
    """
    decl={};tables={};bodies={};current=None
    for raw in source.splitlines():
        parts=raw.split('#',1)[0].split()
        if not parts:continue
        if parts[0]=='declare':
            decl[parts[1]]=(int(parts[2][4:]),int(parts[4],0),int(parts[6],0))
        elif parts[0]=='table':tables[parts[1]]=parts[5:]
        elif parts[0]=='fn':current=parts[1];bodies[current]=[]
        elif parts[0]=='end':current=None
        elif current:bodies[current].append(parts)
    def invoke(name, a, remaining, depth=0):
        if depth>64:raise AssertionError('reference depth budget')
        bank,k,_=decl[name]
        frame=((16+8*bank+sum(int(p[2],0) for p in bodies[name] if p[0]=='local')+15)//16)*16
        if remaining<frame+k:return ('stack_abort',None)
        values={};memory={}
        for p in bodies[name]:
            op=p[0]
            if op=='carry':values[p[1]]=a[int(p[2][3:])] if p[2].startswith('arg') else int(p[2],0)
            elif op=='local':memory[p[1]]={}
            elif op=='store':memory[p[1]][int(p[2],0)]=values[p[3]]
            elif op=='load':values[p[1]]=memory[p[2]][int(p[3],0)]
            elif op=='add':
                value=values[p[2]]+values[p[3]]
                if value>MAX:return ('overflow',0)
                values[p[1]]=value
            elif op in ('call','callref'):
                if op=='call':target,left,right=p[2],p[3],p[4]
                else:target,left,right=tables[p[2]][int(p[3],0)],p[4],p[5]
                status,value=invoke(target,(values[left],values[right]),remaining-frame,depth+1)
                if status!='ok':return(status,value)
                values[p[1]]=value
            elif op=='return':return ('ok',values[p[1]])
            else:raise AssertionError(f'unknown reference op {op}')
        raise AssertionError('reference missing return')
    return invoke(next(iter(decl)),args,stack_extent)


def unicorn_run(elf, manifest, args, extent, bias):
    import unicorn as ucmod
    from unicorn import arm64_const as arm
    uc=ucmod.Uc(ucmod.UC_ARCH_ARM64,ucmod.UC_MODE_ARM)
    image=parse_elf(elf)
    image_size=(max(s.end for s in image.segments)+4095)&~4095
    uc.mem_map(bias,image_size,ucmod.UC_PROT_ALL)
    uc.mem_write(bias,elf)
    for seg in image.segments:
        perms=(ucmod.UC_PROT_READ if seg.flags&4 else 0)|(ucmod.UC_PROT_WRITE if seg.flags&2 else 0)|(ucmod.UC_PROT_EXEC if seg.flags&1 else 0)
        uc.mem_protect(bias+seg.vaddr, (seg.memsz+4095)&~4095,perms)
    stack_base=0x40000000;stack_size=0x400000;top=stack_base+stack_size;floor=top-extent
    assert stack_base<=floor<=top
    uc.mem_map(stack_base,stack_size,ucmod.UC_PROT_READ|ucmod.UC_PROT_WRITE)
    sentinel=0x60000000
    uc.mem_map(sentinel,4096,ucmod.UC_PROT_READ|ucmod.UC_PROT_EXEC)
    regs=[getattr(arm,f'UC_ARM64_REG_X{i}') for i in range(31)]
    initial=[0x1000+i for i in range(31)]
    initial[0],initial[1],initial[28],initial[29],initial[30]=args[0],args[1],floor,0x2929292929292929,sentinel
    for reg,value in zip(regs,initial):uc.reg_write(reg,value)
    uc.reg_write(arm.UC_ARM64_REG_SP,top)
    uc.reg_write(arm.UC_ARM64_REG_NZCV,0)
    observed={'instructions':0,'writes':0,'floor_violations':[]}
    def code(engine,address,size,data):
        observed['instructions']+=1
        if engine.reg_read(arm.UC_ARM64_REG_X28)!=floor:
            raise AssertionError('Unicorn x28 changed')
    def write(engine,access,address,size,value,data):
        observed['writes']+=1
        if not floor<=address<=top-size:
            observed['floor_violations'].append((address,size))
            raise AssertionError('Unicorn out-of-admitted-stack write')
    uc.hook_add(ucmod.UC_HOOK_CODE,code)
    uc.hook_add(ucmod.UC_HOOK_MEM_WRITE,write)
    try:
        uc.emu_start(bias+image.entry,sentinel,count=100000)
    except ucmod.UcError as error:
        pc=uc.reg_read(arm.UC_ARM64_REG_PC)
        if pc-bias in [f['stack_abort'] for f in manifest['functions']]:
            return {'status':'stack_abort','result':None,**observed}
        raise AssertionError(f'Unicorn error {error}, PC={pc:#x}') from error
    assert uc.reg_read(arm.UC_ARM64_REG_PC)==sentinel,'Unicorn step limit or bad return'
    assert uc.reg_read(arm.UC_ARM64_REG_SP)==top
    for i in list(range(19,27))+[28,29,30]:
        assert uc.reg_read(regs[i])==initial[i],f'Unicorn ABI register x{i} changed'
    code=uc.reg_read(arm.UC_ARM64_REG_X1);value=uc.reg_read(arm.UC_ARM64_REG_X0)
    assert code in (0,1)
    return {'status':'overflow' if code else 'ok','result':value,**observed}


def capstone_check(elf,manifest):
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    c=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    ins=list(c.disasm(elf[4096:],4096))
    assert len(ins)*4==len(elf)-4096,'Capstone did not decode complete text'
    aliases={'movz':{'mov','movz'},'movk':{'movk'},'mov_reg':{'mov'},
             'add_imm':{'add','adds','cmn','mov'},'sub_imm':{'sub','subs','cmp'},
             'add_reg':{'add','adds','cmn'},'sub_reg':{'sub','subs','cmp'},
             'add_ext':{'add','adds'},'sub_ext':{'sub','subs'},
             'b_cond':{'b.lo','b.hs','b.cc','b.cs','b.ne','b.eq'},
             'stp':{'stp'},'ldp':{'ldp'},'stur':{'stur'},'ldur':{'ldur'},
             'str':{'str'},'ldr':{'ldr'},'ldrsw':{'ldrsw'},'b':{'b'},'bl':{'bl'},
             'blr':{'blr'},'ret':{'ret'},'adrp':{'adrp'},'adr':{'adr'},'brk':{'brk'}}
    report=[]
    for i in ins:
        own=decode_word(int.from_bytes(i.bytes,'little'),i.address)
        assert i.mnemonic in aliases[own.op],(own,i.mnemonic,i.op_str)
        report.append({'pc':i.address,'word':bytes(i.bytes).hex(),'capstone':i.mnemonic+' '+i.op_str,'decoder_op':own.op})
    return report


def mutate_checks(artifacts):
    out=[]
    def check(name,fixture,edit):
        a=artifacts[fixture];b=bytearray(a.elf);m=copy.deepcopy(a.manifest)
        edit(b,m)
        # Hashes provide content identity, not proof: all mutant identities recomputed.
        digest=hashlib.sha256(b).hexdigest()
        result=verify_image(bytes(b),m)
        assert not result['accepted'],f'UNEXPECTED ACCEPTANCE: {name}'
        out.append({'name':name,'fixture':fixture,'classification':'invalid native recipe/container/contract',
                    'result':'rejected','reason':result['reasons'][0],'mutant_sha256':digest})
    def word(b,pc):return struct.unpack_from('<I',b,pc)[0]
    def put(b,pc,w):struct.pack_into('<I',b,pc,w)
    def movimm(b,pc,value):put(b,pc,(word(b,pc)&~0x1fffe0)|((value&65535)<<5))
    def first(m):return m['functions'][0]
    for name in artifacts:
        check('E_smaller_than_frame_'+name,name,lambda b,m:movimm(b,first(m)['start'],0))
    check('guard_underflow_condition_reversed','checked_add',lambda b,m:put(b,4112,word(b,4112)^1))
    check('guard_extent_condition_reversed','checked_add',lambda b,m:put(b,4120,word(b,4120)^1))
    check('guard_removed_NOP','checked_add',lambda b,m:put(b,4112,0xd503201f))
    check('x28_clobber_in_prologue','checked_add',lambda b,m:put(b,4096,(word(b,4096)&~31)|28))
    check('wrong_saved_frame_pointer','checked_add',lambda b,m:put(b,4136,(word(b,4136)&~31)|28))
    check('F_zero','checked_add',lambda b,m:movimm(b,4124,0))
    check('allocation_uses_E','locals_bank4',lambda b,m:movimm(b,4124,first(m)['E']))
    check('guard_K_unaligned_metadata','locals_bank4',lambda b,m:m['functions'][0].update(K=1))
    check('caller_ceiling_too_small','direct_call',lambda b,m:m['functions'][0].update(B=16))
    check('frame_size_certificate_forged','large_frame_bank8',lambda b,m:m['functions'][0].update(F=16,E=80))
    def fixup_records(m):
        return m['fixups']['records'] if type(m['fixups']) is dict else m['fixups']
    def override_mask(b,m):
        if type(m['fixups']) is dict:
            m['fixups']['mask'] = 0xffffffff  # closed v2 kinds forbid overrides
        else:
            m['fixups'][0]['mask'] = 0xffffffff
    check('missing_fixup','checked_add',lambda b,m:fixup_records(m).pop())
    check('fixup_opcode_mask','checked_add',override_mask)
    check('fixup_duplicate','checked_add',lambda b,m:fixup_records(m).append(copy.deepcopy(fixup_records(m)[0])))
    check('ELF_entry_inside_prologue','checked_add',lambda b,m:struct.pack_into('<Q',b,24,4100))
    check('ELF_RX_segment_writable','checked_add',lambda b,m:struct.pack_into('<I',b,64+56+4,7))
    check('ELF_RO_segment_executable','checked_add',lambda b,m:struct.pack_into('<I',b,64+4,5))
    check('ELF_unadmitted_dynamic_segment','checked_add',lambda b,m:struct.pack_into('<I',b,64,2))
    check('ELF_filesz_exceeds_memsz','checked_add',lambda b,m:struct.pack_into('<Q',b,64+56+40,0))
    check('ELF_unaligned_load','checked_add',lambda b,m:struct.pack_into('<Q',b,64+56+16,4097))
    check('ELF_trailing_unknown_bytes','checked_add',lambda b,m:b.extend(b'BAD!'))
    check('relative_target_instruction_interior','rel32_call',lambda b,m:struct.pack_into('<i',b,m['tables'][0]['start'],struct.unpack_from('<i',b,m['tables'][0]['start'])[0]+4))
    check('relative_target_outside_image','rel32_call',lambda b,m:struct.pack_into('<i',b,m['tables'][0]['start'],-2147483648))
    check('relative_table_bound_forged','rel32_call',lambda b,m:m['tables'][0].update(count=99))
    check('relative_table_ceiling_forged','rel32_call',lambda b,m:m['tables'][0].update(B=0))
    def findpc(b,m,op,cond=None):
        f=first(m)
        for pc in range(f['body_start'],f['overflow'],4):
            i=decode_word(word(b,pc),pc)
            if i.op==op and (cond is None or cond(i)):return pc
        raise AssertionError(f'missing native op {op}')
    def change_add_flags(b,m):
        pc=findpc(b,m,'add_reg',lambda i:i.flags);put(b,pc,word(b,pc)&~(1<<29))
    check('checked_add_without_flags','checked_add',change_add_flags)
    def change_overflow(b,m):
        pc=findpc(b,m,'b_cond',lambda i:i.cond==2);put(b,pc,word(b,pc)^1)
    check('overflow_branch_reversed','checked_add',change_overflow)
    def bad_load(b,m):
        pc=findpc(b,m,'ldur');put(b,pc,(word(b,pc)&~0x1ff000)|(((-48)&511)<<12))
    check('local_load_from_uninitialized_cell','locals_bank4',bad_load)
    def bad_call(b,m):
        pc=findpc(b,m,'bl');put(b,pc,word(b,pc)+1)
    check('BL_into_callee_interior','direct_call',bad_call)
    def wrong_anchor(b,m):
        pc=findpc(b,m,'add_reg',lambda i:i.rd==17);put(b,pc,(word(b,pc)&~(31<<5))|(16<<5))
    check('relative_wrong_ADD_anchor','rel32_call',wrong_anchor)
    def no_sign(b,m):
        pc=findpc(b,m,'ldrsw');put(b,pc,0xf94001f0)
    check('relative_unsigned_or_wide_load','rel32_call',no_sign)
    def wrong_blr(b,m):
        pc=findpc(b,m,'blr');put(b,pc,(word(b,pc)&~(31<<5))|(28<<5))
    check('relative_call_through_floor_register','rel32_call',wrong_blr)
    return out


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--deps',type=Path)
    ap.add_argument('--no-external',action='store_true',help='explicitly skip Unicorn/Capstone; does not reproduce external evidence')
    args=ap.parse_args()
    if args.deps:sys.path.insert(0,str(args.deps.resolve()))
    if not args.no_external:
        import unicorn,capstone
        deps={'unicorn':unicorn.__version__,'capstone':capstone.__version__}
    else:deps={'external':'SKIPPED'}
    results=ROOT/'results';results.mkdir(exist_ok=True)
    sources={p.stem:p.read_text() for p in sorted((ROOT/'spike'/'examples').glob('*.vsp'))}
    artifacts={name:compile_source(src) for name,src in sources.items()}
    legacy_artifacts={name:compile_source(src,manifest_version=1) for name,src in sources.items()}
    compiled=[];disassemblies={};runs=[]
    rng=random.Random(5106)
    vectors=[(0,0),(1,2),(MAX,0),(MAX,1),(MAX,MAX),(1<<63,1<<63),(0xFFFFFFFF,1)]
    vectors += [(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(3)]
    biases=[0x10000000,0x21111000,0x7F001000]
    for name,a in artifacts.items():
        validation=verify_image(a.elf,a.manifest)
        assert validation['accepted'],(name,validation)
        legacy=legacy_artifacts[name]
        assert a.elf==legacy.elf, 'manifest representation changed native bytes'
        assert validation==verify_image(legacy.elf,legacy.manifest), 'manifest representations disagree'
        compiled.append({'fixture':name,'sha256':hashlib.sha256(a.elf).hexdigest(),'bytes':len(a.elf),
                         'functions':[{k:f[k] for k in ('name','F','E','K','B','bank')} for f in a.manifest['functions']],
                         'stats':a.stats,'native_validation':validation})
        if not args.no_external:disassemblies[name]=capstone_check(a.elf,a.manifest)
        E=a.manifest['functions'][0]['E']
        extents=[max(0,E-16),E,0x200000]
        for bias in biases:
            for extent in extents:
                for argv in vectors:
                    expected=reference(sources[name],argv,extent)
                    own=run_image(a.elf,a.manifest,argv,extent,load_bias=bias)
                    assert (own['status'],own.get('result'))==expected,(name,argv,extent,expected,own)
                    external=unicorn_run(a.elf,a.manifest,argv,extent,bias) if not args.no_external else None
                    if external:assert (external['status'],external['result'])==expected,(name,argv,extent,expected,external)
                    if extent<E:assert own['stack_writes']==0 and (not external or external['writes']==0)
                    runs.append({'fixture':name,'args':list(argv),'stack_extent':extent,'load_bias':bias,
                                 'status':expected[0],'result':expected[1],'internal_steps':own['steps'],
                                 'unicorn_steps':external['instructions'] if external else None})
    mutants=mutate_checks(artifacts)
    legacy_mutants=mutate_checks(legacy_artifacts)
    literal=artifacts['literal'];bad=bytearray(literal.elf);pc=literal.manifest['functions'][0]['body_start']
    struct.pack_into('<I',bad,pc,struct.unpack_from('<I',bad,pc)[0]^(1<<5))
    safe=verify_image(bytes(bad),literal.manifest)
    assert safe['accepted'],safe
    wrong=run_image(bytes(bad),literal.manifest,(0,0),0x200000)
    expected=reference(sources['literal'],(0,0),0x200000)
    assert (wrong['status'],wrong['result'])!=expected
    safe_case={'name':'safe_literal_wrong_result','native_safety_accepts':True,'source_correspondence_detects':True,
               'expected':expected[1],'actual':wrong['result'],'sha256':hashlib.sha256(bad).hexdigest()}
    if not args.no_external:
        u=unicorn_run(bytes(bad),literal.manifest,(0,0),0x200000,biases[0]);assert u['result']==wrong['result']
        safe_case['unicorn_confirmed']=True
    summary={'profile':'veyra-scalar-spike-2','fixture_count':len(artifacts),'execution_cases':len(runs),
             'source_evaluator_agreement':True,'internal_interpreter_agreement':True,
             'external_execution_agreement':not args.no_external,'dependencies':deps,
             'invalid_image_mutations_rejected':len(mutants),'safe_wrong_result_witness':safe_case,
             'legacy_invalid_image_mutations_rejected':len(legacy_mutants),
             'legacy_native_bytes_and_derived_verdicts_identical':True,
             'native_ownership_lowering':False,'native_privileged_SMP_execution':False,
             'notes':['Internal interpreter shares decoder with checker; Unicorn is separately implemented execution evidence.',
                      'Capstone comparison checks complete decoding and opcode classes; it is not decoder equivalence proof.',
                      'ELF fixtures require caller-established internal ABI and are not Linux-startable or boot images.',
                      'No benchmark result or semantic preservation proof is inferred from this finite corpus.']}
    for filename,obj in [('native_summary.json',summary),('compiled_artifacts.json',compiled),('execution_cases.json',runs),
                         ('native_mutations.json',mutants),('native_legacy_mutations.json',legacy_mutants),
                         ('disassemblies.json',disassemblies)]:
        (results/filename).write_text(json.dumps(obj,indent=2)+'\n')
    print(json.dumps(summary,indent=2))

if __name__=='__main__':main()
