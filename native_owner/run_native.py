#!/usr/bin/env python3
"""Finite integrated native ownership corpus with independent source/execution oracles."""
import argparse,copy,hashlib,importlib.util,json,struct,sys
from pathlib import Path
from admission import ExpectedInterface,verify_for_interface
from oracle import Arena,AdmissionError,admit,evaluate,make_arena,source,parse_source,put64,MAX
from execution import execute,execute_rejected_probe,RejectedProbeFailure,admit_layout,loadmap

ROOT=Path(__file__).resolve().parent
RESULTS=ROOT/'results'


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module
    spec.loader.exec_module(module)
    return module


def run():
    emit=load('native_owner_emitter_under_test',ROOT/'emitter.py')
    check=load('native_owner_checker_under_test',ROOT/'checker.py')
    import unicorn,capstone
    RESULTS.mkdir(exist_ok=True)
    artifacts={};compiled=[];disassembly=[];cases=[]

    def artifact(n,k,v=65535):
        key=(n,k,v)
        if key in artifacts:return artifacts[key]
        text=source(n,k,v);a=emit.compile_source(text)
        expected_interface=ExpectedInterface(n,k,128)
        verdict=verify_for_interface(a.elf,a.manifest,expected_interface)
        assert verdict['accepted'],(key,verdict)
        c=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
        rows=[{'pc':i.address,'bytes':bytes(i.bytes).hex(),'instruction':i.mnemonic+' '+i.op_str}
              for i in c.disasm(a.elf[4096:],4096)]
        assert len(rows)*4==len(a.elf)-4096,'incomplete external disassembly'
        disassembly.append({'key':key,'instructions':rows})
        digest=hashlib.sha256(a.elf).hexdigest()
        compiled.append({'key':key,'sha256':digest,'elf_bytes':len(a.elf),'stats':a.stats,'native_verdict':verdict})
        artifacts[key]=(text,a,digest)
        return artifacts[key]

    def one(category,n,k,mask,index,offset,extent=128,bias=0x10000000,v=65535,permutation=None,poison=0xDEADBEEFCAFEBABE,arena_base=0x50000000):
        text,a,digest=artifact(n,k,v)
        arena=make_arena(n,k,mask,base=arena_base,permutation=permutation,empty_payload=poison)
        expected=evaluate(text,arena,index,offset,extent)
        actual=execute(a.elf,a.manifest,arena,index,offset,extent,bias,
                       expected_interface=ExpectedInterface(n,k,128))
        for field in ('status','result','failure','released','data'):
            assert actual[field]==expected[field],(category,n,k,mask,index,offset,field)
        if actual['status']=='return':
            assert actual['stats']['release_entries']==[event[1] for event in expected['events']]
        cases.append({'category':category,'N':n,'K':k,'mask':mask,'index':index,'offset':offset,'extent':extent,'bias':bias,
                      'overwrite':v,'permutation':permutation or list(reversed(range(n))), 'empty_payload':poison,'arena_base':arena_base,
                      'result':actual['result'],'failure':actual['failure'],'status':actual['status'],
                      'released':actual['released'],'instructions':actual['stats']['instructions'],
                      'buffer_reads':actual['stats']['buffer_reads'],'arena_writes':actual['stats']['arena_writes'],
                      'final_arena_sha256':hashlib.sha256(actual['data']).hexdigest(),'elf_sha256':digest,
                      'execution_provenance':actual['provenance']})

    # Freeze this finite matrix before observing results: every occupancy for N1..8;
    # every valid byte offset for three extents; all dynamic-index/error combinations
    # on representative occupancies; load bias, minimal stack and permutations.
    for n in range(1,9):
        for mask in range(1<<n):
            one('all_occupancies',n,64,mask,mask%n,(mask*7)%57)
    for k in (16,64,256):
        for off in range(k-7):
            one('every_valid_byte_offset',8,k,255,3,off)
    for k in (16,64,256):
        for mask in (0,0x55,0xAA,255):
            for idx in tuple(range(9))+(MAX,):
                for off in (0,k-8,k-7,MAX):
                    one('dynamic_index_and_failure_boundaries',8,k,mask,idx,off)
    for bias in (0x10000000,0x21111000,0x7F001000):
        for extent in (0,112,128,4096):
            for mask,idx,off in ((255,7,56),(1,0,57),(0,0,0),(255,8,0)):
                one('bias_and_stack_boundaries',8,64,mask,idx,off,extent,bias)
    for v in (0,1,7,8,63,64,255,65535):
        one('offset_version_overwrite',8,64,255,3,17,v=v)
    for rotation in range(8):
        perm=[(j+rotation)%8 for j in range(8)]
        for mask in (0x55,0xAA,255):
            for idx in range(8):
                one('nonidentity_provider_mapping',8,64,mask,idx,7,permutation=perm)
    for poison in (0,1,MAX,0x50000010,0x500000A0,0xDEADBEEFCAFEBABE):
        one('inactive_empty_payload_bits',8,64,0xAA,0,0,poison=poison)
    for base in (0x50000010,0x50000FF0):
        for off in (0,248):
            one('non_page_aligned_arena',8,256,255,7,off,arena_base=base)

    admission=[]
    def rejected_input(name,edit):
        a=make_arena(8,64,0x55);data=bytearray(a.data);edit(a,data);a.data=bytes(data)
        try:admit(a)
        except AdmissionError as e:admission.append({'name':name,'result':'outside_entry_contract','reason':str(e)})
        else:raise AssertionError('malformed entry admitted: '+name)
    rejected_input('duplicate_owner',lambda a,d:put64(d,24+16*2,int.from_bytes(d[24:32],'little')))
    rejected_input('interior_payload',lambda a,d:put64(d,24,a.pointer(7)+1))
    rejected_input('foreign_payload',lambda a,d:put64(d,24,0x1234))
    rejected_input('invalid_tag',lambda a,d:put64(d,16,2))
    rejected_input('dead_live_payload_provider',lambda a,d:put64(d,a.pointer(7)-a.base-16,0))
    rejected_input('unaccounted_live_provider',lambda a,d:put64(d,a.pointer(6)-a.base-16,1))
    rejected_input('nonzero_prior_release',lambda a,d:put64(d,a.pointer(7)-a.base-8,1))
    rejected_input('array_already_retired',lambda a,d:put64(d,0,0))
    rejected_input('unaligned_arena',lambda a,d:setattr(a,'base',a.base+8))
    rejected_input('wrapping_arena',lambda a,d:setattr(a,'base',1<<64))

    # Concrete regressions for the source-oracle and test-loader admission fixes.
    # These are harness checks, not native validation of untyped input.
    harness_admission=[]
    for name,bad in (
        ('empty_source',''),
        ('source_N_outside_domain',source(n=9)),
        ('source_extra_take_operand',source().replace('\ntake\n','\ntake extra\n')),
        ('source_overwrite_outside_U16',source(overwrite=65536)),
        ('source_total_bytes_over_limit',source()+('#'+'x'*16382+'\n')*64),
        ('source_total_lines_over_limit',source()+'#\n'*16384),
        ('source_single_line_over_limit',source()+'#'+'x'*16383+'\n'),
    ):
        for component,parse in (('source_oracle',parse_source),('emitter',emit.compile_source)):
            try:parse(bad)
            except ValueError:pass
            else:raise AssertionError(component+' admitted '+name)
        harness_admission.append({'name':name,'result':'source_and_emitter_reject'})
    _,layout_image,_=artifact(8,64)
    _,segments=loadmap(layout_image.elf)
    for name,base,bias in (
        ('unaligned_load_bias',0x50000000,0x10000001),
        ('overflowing_load_range',0x50000000,(1<<64)-4096),
        ('arena_overlaps_image',0x10001000,0x10000000),
        ('arena_overlaps_stack',0x40000000,0x10000000),
        ('arena_overlaps_return_sentinel',0x60000000,0x10000000),
    ):
        arena=make_arena(8,64,255,base=base)
        try:admit_layout(arena,segments,bias,0x40000000,0x40400000,0x60000000)
        except AdmissionError as e:
            harness_admission.append({'name':name,'result':'outside_test_load_contract','reason':str(e)})
        else:raise AssertionError('test loader admitted '+name)

    mutations,oracle_failures,positive=mutation_suite(check,artifact)
    summary={'profile':'veyra-owner-spike-1','status':'passed','native_execution_cases':len(cases),
             'compiled_modules':len(artifacts),'all_occupancy_cases':sum(x['category']=='all_occupancies' for x in cases),
             'all_valid_byte_offset_cases':sum(x['category']=='every_valid_byte_offset' for x in cases),
             'invalid_native_mutations_rejected':len(mutations),'invalid_entry_cases_classified':len(admission),
             'harness_domain_regressions':len(harness_admission),
             'forced_bad_image_oracle_failures':oracle_failures,'safe_overwrite_mutant_accepted':positive,
             'tools':{'unicorn':unicorn.__version__,'capstone':capstone.__version__},
             'scope':['Actual A64 Ptr/View spills and a native cleanup loop under a typed arena precondition.',
                      'Final-byte checker uses a closed recipe and symbolic loop transfer; no formal soundness theorem.',
                      'Python admission is a test caller and does not add native raw-arena validation.',
                      'Integrated normal cases verify and bind the independently known caller N/K/B; execute without an expectation leaves B explicitly unpinned.',
                      'Independent source/resource oracle and separately parsed Unicorn load map; normal shadow events use verifier-derived labels.',
                      'Explicit forced rejected probes use a pinned, verified reference event map and never candidate label metadata.',
                      'No allocator, concurrency, exceptions, arbitrary source control flow, OS boot or performance result.']}
    for name,obj in [('summary.json',summary),('execution_cases.json',cases),('compiled_modules.json',compiled),
                     ('disassembly.json',disassembly),('native_mutations.json',mutations),('entry_admission.json',admission),
                     ('harness_admission_regressions.json',harness_admission)]:
        (RESULTS/name).write_text(json.dumps(obj,indent=2)+'\n')
    print(json.dumps(summary,indent=2))
    return summary


def mutation_suite(check,artifact):
    _,a,_=artifact(8,64,65535);m=a.manifest;L=m['labels'];mutations=[];forced=[]
    def word(b,pc):return struct.unpack_from('<I',b,pc)[0]
    def store(b,pc,w):struct.pack_into('<I',b,pc,w)
    def bits(pc,mask,value):return lambda b,c:store(b,pc,(word(b,pc)&~mask)|value)
    def replace(pc,w):return lambda b,c:store(b,pc,w)
    def branch(pc,target):
        def edit(b,c):
            w=word(b,pc)
            if w&0xFF000010==0x54000000:w=(w&~0x00FFFFE0)|((((target-pc)//4)&0x7FFFF)<<5)
            else:w=(w&~0x03FFFFFF)|(((target-pc)//4)&0x3FFFFFF)
            store(b,pc,w)
            for f in c['fixups']:
                if f['site_rva']==pc:
                    f['value']=target-pc;f['target_rva']=target
        return edit
    def reject(name,edit,force_oracle=False):
        b=bytearray(a.elf);c=copy.deepcopy(m);edit(b,c)
        digest=hashlib.sha256(b).hexdigest()
        c['test_mutant_sha256']=digest # not a proof premise
        v=check.verify_image(bytes(b),c)
        assert not v['accepted'],('unsafe/invalid mutant accepted',name,v)
        mutations.append({'name':name,'sha256':digest,'classification':'invalid closed native recipe/resource contract',
                          'rejected':True,'reasons':v.get('reasons',[])})
        if force_oracle:
            try:
                execute_rejected_probe(bytes(b),c,
                                       make_arena(8,64,255 if name=='cleanup_skips_a_slot' else 0x55),0,0,
                                       reference_elf=a.elf,reference_manifest=m,
                                       expected_interface=ExpectedInterface(8,64,128))
            except RejectedProbeFailure as e:
                forced.append({'name':name,'observed':str(e),'execution_provenance':e.provenance})
            else:raise AssertionError('concrete oracle missed forced bad image '+name)
    # Pointer/typed-home/owner transfer mutations are about the actual operand bits.
    reject('reload_ptr_from_length_home',bits(L['reload_ptr'],0x1FF<<12,((-80)&511)<<12))
    reject('reload_ptr_from_base_home',bits(L['reload_ptr'],0x1FF<<12,((-72)&511)<<12))
    reject('reload_view_base_from_ptr_home',bits(L['reload_view'],0x1FF<<12,((-88)&511)<<12))
    reject('reload_view_length_from_pointer_home',bits(L['reload_view']+4,0x1FF<<12,((-88)&511)<<12))
    reject('spill_pointer_into_length_home',bits(L['spill_ptr'],0x1FF<<12,((-80)&511)<<12))
    reject('spill_view_components_crossed',bits(L['spill_view'],31,10))
    reject('derive_ptr_from_index_instead_of_offset',bits(L['ptr']+8,31<<16,22<<16))
    reject('derive_ptr_from_array_instead_of_owner',bits(L['ptr']+8,31<<5,20<<5))
    reject('read_from_base_ignores_saved_offset',bits(L['read'],31<<5,9<<5))
    reject('read_after_end_marker_replaced_by_stale_reload',replace(L['end_view'],word(a.elf,L['reload_ptr'])))
    reject('pointer_reconstructed_from_overwritten_offset',replace(L['reload_ptr'],0x8B000000|(24<<16)|(21<<5)|11),True)
    reject('take_payload_clobbers_slot_address',bits(L['take']+24,31,15))
    reject('take_tag_clear_targets_owner',bits(L['take']+28,31<<5,21<<5),True)
    reject('take_reads_payload_from_next_slot',bits(L['take']+24,0xFFF<<10,3<<10))
    reject('take_clear_omitted',replace(L['take']+28,0xD503201F))
    reject('put_payload_writes_tag_field',bits(L['put']+4,0xFFF<<10,0))
    reject('put_tag_commits_empty',bits(L['put']+8,0xFFFF<<5,0))
    reject('put_uses_offset_register_as_index',bits(L['put'],31<<16,24<<16))
    reject('index_guard_reversed',bits(L['take']+4,15,3))
    reject('offset_guard_reversed',bits(L['ptr']+4,15,9))
    reject('offset_guard_accepts_one_extra_byte',bits(L['ptr'],0xFFF<<10,57<<10))
    reject('cleanup_exits_at_N_minus_1',bits(L['loop'],0xFFF<<10,7<<10))
    reject('cleanup_skips_a_slot',bits(L['next'],0xFFF<<10,2<<10),True)
    reject('cleanup_dereferences_empty_payload',bits(L['loop']+20,15,1),True)
    reject('cleanup_cursor_scaled_by_eight',bits(L['loop']+8,63<<10,3<<10))
    reject('cleanup_clears_payload_not_tag',bits(L['loop']+28,0xFFF<<10,1<<10))
    reject('cleanup_release_uses_array_pointer',bits(L['loop']+32,31<<16,20<<16))
    reject('cleanup_release_replaced_by_clobber',branch(L['loop']+36,L['clobber']))
    reject('cleanup_backedge_skips_guard',branch(L['next']+4,L['loop']+8))
    reject('cleanup_Empty_branch_skips_two_slots',branch(L['loop']+20,L['next']+4))
    reject('index_failure_bypasses_cleanup',branch(L['fail_index']+8,L['return']))
    reject('offset_failure_drops_extracted_owner',branch(L['ptr']+4,L['fail_index']))
    reject('offset_failure_uses_wrong_release_target',branch(L['fail_offset']+12,L['clobber']))
    reject('free_array_uses_last_buffer',bits(L['finished'],31<<16,21<<16))
    reject('release_marks_payload_not_header',bits(L['release_body'],0xFFF<<10,0))
    reject('release_does_not_clear_live_flag',replace(L['release_body']+4,0xD503201F),True)
    reject('release_increments_wrong_field',bits(L['release_body']+16,0xFFF<<10,0))
    reject('release_stores_one_into_live_flag',bits(L['release_body']+4,31,16))
    reject('helper_clobbers_owner_register',bits(L['clobber_body'],31,21))
    reject('helper_clobbers_x28',bits(L['clobber_body'],31,28))
    reject('release_helper_omits_LR_save',replace(L['release'],0xD503201F))
    reject('E_does_not_cover_cleanup_credit',bits(4096,0xFFFF<<5,112<<5))
    reject('main_allocates_E_instead_of_F',bits(4096+28,0xFFFF<<5,128<<5))
    reject('helper_allocates_uncredited_32_bytes',bits(L['release'],0x7F<<15,((-4)&127)<<15))
    reject('forged_home_metadata',lambda b,c:c['homes'].__setitem__('ptr',80))
    reject('forged_region_extent_metadata',lambda b,c:c.__setitem__('K',256))
    reject('forged_loop_extent_metadata',lambda b,c:c.__setitem__('N',7))
    reject('forged_frame_metadata',lambda b,c:c.__setitem__('F',96))
    reject('forged_cleanup_credit_metadata',lambda b,c:c.__setitem__('E',112))
    reject('removed_fixup',lambda b,c:c['fixups'].pop())
    reject('writable_text_segment',lambda b,c:struct.pack_into('<I',b,64+56+4,7))
    reject('ELF_entry_at_view_bypasses_take',lambda b,c:struct.pack_into('<Q',b,24,L['view']))
    def late_read(b,c):
        read=word(b,L['read']);store(b,L['read'],0xD503201F)
        store(b,L['put']+16,read)
        store(b,L['overwrite_offset'],0xD2800000|24)
    reject('read_moved_after_end_and_put',late_read,True)
    def resurrection(b,c):
        for delta,w in enumerate((0xD1000000|(16<<10)|(21<<5)|15,
                                  0xF9000000|(15<<5)|31,
                                  0xD2800000|(1<<5)|16,
                                  0xF9000000|(15<<5)|16)):
            store(b,L['clobber_body']+delta*4,w)
    reject('clobber_retires_and_resurrects_owner',resurrection,True)
    # This dead physical offset overwrite is intentionally allowed to vary. It
    # cannot change the immutable version already captured by the pointer home.
    b=bytearray(a.elf);store(b,L['overwrite_offset'],0xD2800000|(1<<5)|24)
    c=copy.deepcopy(m);v=check.verify_image(bytes(b),c)
    assert v['accepted'],('safe alternate overwrite should accept',v)
    ar=make_arena(8,64,255)
    expected=evaluate(artifact(8,64)[0],ar,3,17,128)
    result=execute(bytes(b),c,ar,3,17,expected_interface=ExpectedInterface(8,64,128))
    assert result['data']==expected['data'] and result['result']==expected['result']
    return mutations,forced,True


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--deps',type=Path)
    args=parser.parse_args()
    if args.deps:sys.path.insert(0,str(args.deps.resolve()))
    run()
