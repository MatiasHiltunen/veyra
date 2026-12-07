"""Run finite rule-level tests. No result here is native A64 ownership coverage."""
import json
from copy import deepcopy
from pathlib import Path
from kernel import Kernel, Reject, Owner, Ptr, ViewLength, local_window, EXTERNAL


def run():
    checks=[]
    def record(name, fn, rejects=False):
        try:
            fn()
        except Reject as e:
            if not rejects:
                raise AssertionError(f'{name}: unexpected rejection {e}') from e
            checks.append({'name':name,'expected':'reject','result':'reject','reason':str(e)})
        else:
            if rejects:
                raise AssertionError(f'{name}: expected rejection')
            checks.append({'name':name,'expected':'accept','result':'accept'})

    def base_view(mode='edit', full=False):
        k=Kernel()
        for i,name in enumerate(('sbase','slen','sother','sidx')):
            k.declare_home(name,i*8)
        rid=k.allocate('owner',64,full)
        v=k.borrow('owner',0,64,mode,'base','length')
        return k,rid,v

    def ptr_version():
        k,r,v=base_view()
        old=k.scalar('idx',0)
        k.pointer_at(v,'idx','ptr')
        k.spill_ptr('ptr','sidx')
        k.scalar('idx',47)
        k.clobber('ptr')
        k.reload_part('sidx','reload')
        assert k.values['reload'].offset_version==old
        k.store_byte('reload',123)
        k.end_view(v)
        assert k.regions[r].prefix==1
        assert old not in k.versions
        k.release('owner')
    record('immutable_offset_survives_register_reuse_and_reload',ptr_version)

    def fat_view():
        k,r,v=base_view('read',True)
        k.spill_view('base','length','sbase','slen')
        k.clobber('base','length')
        k.reload_part('sbase','base2')
        try:k.assemble_view('base2','length2')
        except Reject:pass
        else:raise AssertionError('half pair assembled')
        k.reload_part('slen','length2')
        assert k.assemble_view('base2','length2')==v
        assert k.read_byte('base2')==0
    record('two_step_view_reload_needs_matching_pair',fat_view)

    def crossed():
        k,r,v=base_view('read',True)
        v2=k.borrow('owner',0,64,'read','b2','l2')
        k.spill_view('base','length','sbase','slen')
        k.spill_view('b2','l2','sother','sidx')
        k.reload_part('sbase','br')
        k.reload_part('sidx','lr')
        k.assemble_view('br','lr')
    record('same_length_different_view_is_not_a_pair',crossed,True)

    def stale_reload():
        k,r,v=base_view()
        k.spill_view('base','length','sbase','slen')
        k.end_view(v)
        k.reload_part('sbase','reused')
    record('reload_after_end_view',stale_reload,True)

    def wrong_cell():
        k,r,v=base_view()
        k.spill_view('base','length','sbase','slen')
        k.reload_part('slen','not_base')
        k.store_byte('not_base',4)
    record('view_length_cell_used_as_pointer',wrong_cell,True)

    def corrupted_bits():
        k,r,v=base_view()
        k.spill_ptr('base','sbase')
        k.bits['sbase']+=1
        k.reload_part('sbase','shifted')
    record('typed_cell_bits_shifted_by_one',corrupted_bits,True)

    def nonzero_prefix():
        k=Kernel();r=k.allocate('owner',64)
        v=k.borrow('owner',16,32,'edit','base','len')
        k.store_byte('base',99)
        assert k.regions[r].prefix==0
        k.read_byte('base')
    record('nonzero_view_store_does_not_invent_zero_prefix',nonzero_prefix,True)

    def live_borrow():
        k,r,v=base_view()
        k.spill_view('base','length','sbase','slen')
        k.clobber('base','length')
        k.release('owner')
    record('free_with_spilled_or_live_view',live_borrow,True)

    def moved_owner():
        k=Kernel();k.declare_home('slot',0)
        k.allocate('a',64,True);k.move_owner('a','slot')
        k.release('a')
    record('stale_owner_bits_after_move',moved_owner,True)

    def unchanged_rejection(k, action, reason):
        before=deepcopy(k.__dict__)
        try:action()
        except Reject as e:assert str(e)==reason
        else:raise AssertionError('operation unexpectedly accepted')
        assert k.__dict__==before
        k.check_concrete()

    def declare_collision():
        k=Kernel();k.allocate('same',64,True)
        unchanged_rejection(k,lambda:k.declare_home('same',0),'home_name_in_use')
    record('home_declaration_cannot_erase_existing_owner',declare_collision)

    def crossed_spill():
        k=Kernel();k.declare_home('a',0);k.declare_home('b',8)
        k.allocate('owner',64,True)
        k.borrow('owner',0,64,'read','a','b')
        unchanged_rejection(k,lambda:k.spill_view('a','b','b','a'),'view_spill_source_alias')
        assert k.assemble_view('a','b')==1
    record('crossed_spill_homes_reject_without_clobbering_sources',crossed_spill)

    def duplicate_allocate():
        k=Kernel();k.allocate('owner',64,True)
        unchanged_rejection(k,lambda:k.allocate('owner',64,True),'overwrite_owner')
    record('failed_allocation_preserves_region_and_owner_state',duplicate_allocate)

    def other_destination_failures():
        k=Kernel();k.allocate('owner',64,True);k.scalar('s',3)
        unchanged_rejection(k,lambda:k.scalar('owner',4),'overwrite_owner')
        unchanged_rejection(k,lambda:k.clobber('s','owner'),'overwrite_owner')
        unchanged_rejection(k,lambda:k.borrow('owner',0,64,'read','b','owner'),'overwrite_owner')
    record('multi_step_rules_validate_destinations_before_mutation',other_destination_failures)

    for n in range(1,9):
        for mask in range(1<<n):
            k=Kernel();k.new_slots('a',n,64)
            for i in range(n):
                if mask & (1<<i):
                    k.allocate(f'o{i}',64,True)
                    k.open_slot('a',i);k.put_open(f'o{i}');k.close_slot()
            k.cleanup_slots('a')
            assert not k.arrays['a'].live and not any(r.live for r in k.regions.values())
    occupancies=sum(1<<n for n in range(1,9))
    checks.append({'name':'all_cleanup_occupancies_N1_to_N8','expected':'accept','result':'accept','cases':occupancies})

    for m in range(8):
        def premature(m=m):
            k=Kernel();k.new_slots('a',8,64);k.weaken_prefix('a',m);k.free_slots('a')
        record(f'free_without_full_empty_prefix_m{m}',premature,True)

    def false_prefix():
        k=Kernel();k.new_slots('a',8,64);k.allocate('o',64,True)
        k.open_slot('a',7);k.put_open('o');k.close_slot()
        k.arrays['a'].empty_prefix=8
        k.check_concrete()
    record('forged_empty_prefix_disagrees_with_memory',false_prefix,True)

    def setup_slot(full=True):
        k=Kernel();k.new_slots('a',8,64);k.allocate('o',64,full)
        k.open_slot('a',3)
        return k
    record('put_partial_owner',lambda:setup_slot(False).put_open('o'),True)

    def aliases():
        k=setup_slot();k.put_open('o');k.close_slot();k.open_slot('a',3)
        k.take_open('out',regs=('x1','x2','x1'))
    record('take_address_payload_register_alias',aliases,True)

    for field in ('tag_index','payload_index','commit_index'):
        def mismatch(field=field):
            k=setup_slot();k.put_open('o');k.close_slot();k.open_slot('a',3)
            k.take_open('out',**{field:4})
        record(f'take_crossed_{field}',mismatch,True)

    def helper_open():
        k=setup_slot();k.put_open('o');k.close_slot();k.open_slot('a',3)
        k.take_open('out');k.release('out')
    record('release_helper_before_fold',helper_open,True)

    def failure_close():
        k=setup_slot();k.put_open('o');k.close_slot();k.allocate('second',64,True)
        k.open_slot('a',3)
        try:k.put_open('second')
        except Reject as e:assert str(e)=='slot_full'
        else:raise AssertionError('full accepted')
        k.close_slot();k.release('second');k.cleanup_slots('a')
    record('nonmutating_put_failure_folds_and_keeps_owner',failure_close)

    def same_join():
        summaries=[]
        for i in range(8):
            k=Kernel();k.new_slots('a',8,64);k.allocate('o',64,True)
            k.open_slot('a',i);k.put_open('o');k.close_slot()
            a=k.arrays['a']
            summaries.append(('Slots','a',a.n,a.size,a.empty_prefix))
        assert len(set(summaries))==1
    record('dynamic_puts_have_common_folded_join',same_join)

    def effects():
        source=[]
        for kind in sorted(EXTERNAL):
            source.extend([(kind,'same_address',0),(kind,'same_address',1)])
        source += [('pure','same'),('pure','same')]
        emitted=local_window(source)
        assert emitted[:12]==source[:12] and len(emitted)==13
        reads=local_window([('shared_snapshot','used.idx',0),('shared_snapshot','used.idx',1)])
        assert [x[2] for x in reads]==[0,1]
    record('external_events_preserve_distinct_ordered_snapshots',effects)

    return {'scope':'abstract H0/H1 judgement and local-window effect experiment; no native owner/view lowering',
            'checks':checks,'named_checks':len(checks),'negative_judgements':sum(x['result']=='reject' for x in checks),
            'cleanup_occupancy_cases':occupancies,'status':'passed'}

if __name__=='__main__':
    result=run()
    target=Path(__file__).resolve().parents[1]/'results'/'ownership_results.json'
    target.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='checks'},indent=2))
