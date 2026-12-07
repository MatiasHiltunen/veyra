"""Caller-interface and execution-boundary regressions.

Boundary tests use the real native checker and a constructor trap for Unicorn.
The optional integration class executes real A64 when Unicorn is installed.
Fixtures are published native artifacts; no emitter implementation is imported.
"""
from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import types
import unittest
from unittest import mock

from admission import ExpectedInterface, verify_for_interface
from checker import verify_image
from execution import (RejectedProbeFailure, _freeze_shadow, execute,
                       execute_rejected_probe)
from oracle import AdmissionError, MAX, evaluate, make_arena, source


def fixture(name="n4_k64"):
    folder=Path(__file__).parent/'examples'/'generated'
    return ((folder/(name+'.elf')).read_bytes(),
            json.loads((folder/(name+'.manifest.json')).read_text()))


class InterfaceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.elf,self.manifest=fixture()
        self.expected=ExpectedInterface(4,64,128)

    def test_exact_contract_matches(self):
        verdict=verify_for_interface(self.elf,self.manifest,self.expected)
        self.assertTrue(verdict['accepted'])
        self.assertTrue(verdict['image_accepted'])
        self.assertEqual(verdict['interface_admission'],{
            'mode':'caller_pinned','expected':{'N':4,'K':64,'B':128},
            'exported':{'N':4,'K':64,'B':128},'matches':True,'ceiling_pinned':True,
        })

    def test_expected_values_require_exact_integers(self):
        class IntSubclass(int):
            pass
        for field in ('N','K','B'):
            for value in (True,False,4.0,'4',None,IntSubclass(4)):
                with self.subTest(field=field,value=repr(value)):
                    values={'N':4,'K':64,'B':128};values[field]=value
                    with self.assertRaisesRegex(ValueError,'exact int'):
                        ExpectedInterface(**values)

    def test_expected_values_require_contract_domain(self):
        for field,values in (
            ('N',(-1,0,9)),('K',(0,15,17,257)),('B',(0,112,129,1048592)),
        ):
            for value in values:
                with self.subTest(field=field,value=value):
                    args={'N':4,'K':64,'B':128};args[field]=value
                    with self.assertRaises(ValueError):ExpectedInterface(**args)
        self.assertEqual(ExpectedInterface(1,16,128).N,1)
        self.assertEqual(ExpectedInterface(8,256,1048576).B,1048576)

    def test_expected_interface_is_frozen(self):
        with self.assertRaises(FrozenInstanceError):self.expected.N=2

    def test_api_requires_expected_interface_object(self):
        for value in (None,{'N':4,'K':64,'B':128},(4,64,128)):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    verify_for_interface(self.elf,self.manifest,value)

    def test_api_revalidates_expected_fields(self):
        object.__setattr__(self.expected,'N',4.0)
        with self.assertRaises(ValueError):
            verify_for_interface(self.elf,self.manifest,self.expected)

    def test_safe_changed_N_K_B_are_distinct_from_pinned_interface(self):
        changed_n=fixture('n2_k64')
        changed_k=fixture('n4_k16')
        changed_b=copy.deepcopy(self.manifest);changed_b['B']=144
        for field,(elf,manifest),exported in (
            ('N',changed_n,{'N':2,'K':64,'B':128}),
            ('K',changed_k,{'N':4,'K':16,'B':128}),
            ('B',(self.elf,changed_b),{'N':4,'K':64,'B':144}),
        ):
            with self.subTest(field=field):
                self.assertTrue(verify_image(elf,manifest)['accepted'])
                verdict=verify_for_interface(elf,manifest,self.expected)
                self.assertFalse(verdict['accepted'])
                self.assertTrue(verdict['image_accepted'])
                self.assertEqual(verdict['rejection_stage'],'interface_binding')
                self.assertEqual(verdict['interface_admission']['exported'],exported)
                self.assertFalse(verdict['interface_admission']['matches'])
                self.assertIn(field+' expected',verdict['reasons'][0])
                repinned=ExpectedInterface(**exported)
                self.assertTrue(verify_for_interface(elf,manifest,repinned)['accepted'])

    def test_debug_fields_cannot_supply_exported_interface(self):
        manifest=copy.deepcopy(self.manifest)
        manifest['decoded_constants']={'N':8,'K':256}
        manifest['frame']={'B':1048576}
        manifest['expected_interface']={'N':8,'K':256,'B':1048576}
        manifest['operations']={'invented_expected_contract':manifest['expected_interface']}
        verdict=verify_for_interface(self.elf,manifest,self.expected)
        self.assertTrue(verdict['accepted'])
        self.assertEqual(verdict['interface_admission']['exported'],{'N':4,'K':64,'B':128})
        wrong=verify_for_interface(self.elf,manifest,ExpectedInterface(8,256,1048576))
        self.assertFalse(wrong['accepted'])
        self.assertTrue(wrong['image_accepted'])

    def test_rejected_image_exports_no_unchecked_interface(self):
        manifest=copy.deepcopy(self.manifest);manifest['N']=2
        verdict=verify_for_interface(self.elf,manifest,ExpectedInterface(2,64,128))
        self.assertFalse(verdict['accepted'])
        self.assertFalse(verdict['image_accepted'])
        self.assertIsNone(verdict['interface_admission']['exported'])

    def test_shadow_snapshot_copies_and_freezes_derived_maps(self):
        verdict=verify_image(self.elf,self.manifest)
        self.assertTrue(verdict['accepted'])
        shadow=_freeze_shadow(verdict)
        old_end=shadow.labels['end_view'];old_release=shadow.functions['release']
        verdict['labels']['end_view']=0
        next(f for f in verdict['functions'] if f['name']=='release')['start']=0
        self.assertEqual(shadow.labels['end_view'],old_end)
        self.assertEqual(shadow.functions['release'],old_release)
        with self.assertRaises(TypeError):shadow.labels['end_view']=0
        with self.assertRaises(TypeError):shadow.functions['release']=(0,0)


class BeforeEngineTests(unittest.TestCase):
    def setUp(self):
        self.elf,self.manifest=fixture()
        self.expected=ExpectedInterface(4,64,128)
        self.arena=make_arena(4,64,15)

    def assert_rejected_before_engine(self,call,pattern,exception=AdmissionError):
        fake=types.ModuleType('unicorn')
        fake.Uc=mock.Mock(side_effect=AssertionError('Unicorn constructed before admission'))
        fake.UC_ARCH_ARM64=1;fake.UC_MODE_ARM=0
        fake.arm64_const=types.ModuleType('unicorn.arm64_const')
        with mock.patch.dict(sys.modules,{'unicorn':fake,'unicorn.arm64_const':fake.arm64_const}):
            with self.assertRaisesRegex(exception,pattern):call()
        fake.Uc.assert_not_called()

    def probe(self,elf=None,manifest=None,**kwargs):
        if elf is None:elf=self.elf
        if manifest is None:
            manifest=copy.deepcopy(self.manifest)
            manifest['labels']['end_view']=manifest['labels']['read']
        values={'reference_elf':self.elf,'reference_manifest':self.manifest,
                'expected_interface':self.expected}
        values.update(kwargs)
        return execute_rejected_probe(elf,manifest,self.arena,0,0,**values)

    def test_normal_rejects_forged_labels(self):
        manifest=copy.deepcopy(self.manifest)
        manifest['labels']['end_view']=manifest['labels']['read']
        self.assert_rejected_before_engine(
            lambda:execute(self.elf,manifest,self.arena,0,0),'native execution admission rejected')

    def test_normal_rejects_forged_functions(self):
        manifest=copy.deepcopy(self.manifest)
        next(f for f in manifest['functions'] if f['name']=='release')['start']+=4
        self.assert_rejected_before_engine(
            lambda:execute(self.elf,manifest,self.arena,0,0),'native execution admission rejected')

    def test_normal_rejects_corrupted_instructions(self):
        data=bytearray(self.elf);struct.pack_into('<I',data,self.manifest['labels']['read'],0)
        self.assert_rejected_before_engine(
            lambda:execute(bytes(data),self.manifest,self.arena,0,0),'native execution admission rejected')

    def test_arena_N_K_mismatch_is_rejected_with_or_without_pin(self):
        for n,k in ((2,64),(4,16)):
            for expected in (None,self.expected):
                with self.subTest(n=n,k=k,pinned=expected is not None):
                    arena=make_arena(n,k,(1<<n)-1)
                    self.assert_rejected_before_engine(
                        lambda:execute(self.elf,self.manifest,arena,0,0,expected_interface=expected),
                        'arena N/K do not match verified interface')

    def test_equality_compatible_arena_dimension_is_rejected(self):
        self.arena.n=4.0
        self.assert_rejected_before_engine(
            lambda:execute(self.elf,self.manifest,self.arena,0,0),
            'arena N/K do not match verified interface')

    def test_changed_ceiling_is_rejected_when_pinned(self):
        manifest=copy.deepcopy(self.manifest);manifest['B']=144
        self.assert_rejected_before_engine(
            lambda:execute(self.elf,manifest,self.arena,0,0,expected_interface=self.expected),
            'caller interface mismatch: B expected 128, exported 144')

    def test_bad_typed_arena_is_rejected(self):
        data=bytearray(self.arena.data);struct.pack_into('<Q',data,0,0);self.arena.data=bytes(data)
        self.assert_rejected_before_engine(
            lambda:execute(self.elf,self.manifest,self.arena,0,0),'array provider')

    def test_dynamic_argument_domains_are_checked_before_engine(self):
        for name,value in (('index',True),('index',1.0),('index',MAX+1),
                           ('offset',False),('offset',0.0),('offset',-1),
                           ('extent',True),('extent',128.0),('extent',-16),
                           ('extent',129),('extent',0x400010)):
            with self.subTest(name=name,value=value):
                args={'index':0,'offset':0,'extent':128};args[name]=value
                self.assert_rejected_before_engine(
                    lambda:execute(self.elf,self.manifest,self.arena,**args),
                    'exact|aligned')

    def test_test_loader_layout_is_checked_before_engine(self):
        for bias in (True,0x10000001,(1<<64)-4096):
            with self.subTest(bias=bias):
                self.assert_rejected_before_engine(
                    lambda:execute(self.elf,self.manifest,self.arena,0,0,bias=bias),'load')
        overlapping=make_arena(4,64,15,base=0x10001000)
        self.assert_rejected_before_engine(
            lambda:execute(self.elf,self.manifest,overlapping,0,0),'overlaps image')

    def test_probe_requires_explicit_reference_and_expected(self):
        self.assert_rejected_before_engine(
            lambda:execute_rejected_probe(self.elf,self.manifest,self.arena,0,0),
            'required keyword-only',TypeError)
        self.assert_rejected_before_engine(
            lambda:execute_rejected_probe(self.elf,self.manifest,self.arena,0,0,
                                           reference_elf=self.elf,reference_manifest=self.manifest),
            'expected_interface',TypeError)

    def test_probe_reference_must_verify(self):
        bad=copy.deepcopy(self.manifest);bad['labels']['end_view']=0
        self.assert_rejected_before_engine(
            lambda:self.probe(reference_manifest=bad),'reference admission rejected')

    def test_probe_reference_must_match_expected_interface(self):
        bad=copy.deepcopy(self.manifest);bad['B']=144
        self.assert_rejected_before_engine(
            lambda:self.probe(reference_manifest=bad),'reference admission rejected: caller interface mismatch')

    def test_probe_refuses_checker_accepted_candidate(self):
        for elf,manifest in ((self.elf,self.manifest),fixture('n2_k64')):
            with self.subTest(N=manifest['N']):
                self.assert_rejected_before_engine(
                    lambda:self.probe(elf,manifest),'requires a checker-rejected candidate')

    def test_probe_expected_interface_is_required_object(self):
        self.assert_rejected_before_engine(
            lambda:self.probe(expected_interface=None),'must be ExpectedInterface',TypeError)

    def test_probe_arena_binds_verified_reference(self):
        self.arena=make_arena(2,64,3)
        self.assert_rejected_before_engine(lambda:self.probe(),'arena N/K do not match verified interface')


@unittest.skipUnless(importlib.util.find_spec('unicorn') is not None,'Unicorn not installed')
class NativeExecutionAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.elf,self.manifest=fixture()
        self.expected=ExpectedInterface(4,64,128)
        self.arena=make_arena(4,64,15)

    def assert_source_result(self,result,index,offset,extent=128):
        expected=evaluate(source(4,64),self.arena,index,offset,extent)
        for field in ('status','result','failure','released','data'):
            self.assertEqual(result[field],expected[field],field)

    def test_normal_verified_provenance(self):
        result=execute(self.elf,self.manifest,self.arena,2,7,expected_interface=self.expected)
        self.assert_source_result(result,2,7)
        provenance=result['provenance']
        self.assertEqual(provenance['execution_mode'],'verified_execution')
        self.assertTrue(provenance['candidate_accepted'])
        self.assertEqual(provenance['shadow_source'],'candidate_verifier_result')
        self.assertEqual(provenance['interface_binding'],'caller_pinned')
        self.assertTrue(provenance['ceiling_pinned'])
        self.assertEqual(provenance['expected_interface'],{'N':4,'K':64,'B':128})

    def test_original_positional_signature_leaves_ceiling_explicitly_unpinned(self):
        result=execute(self.elf,self.manifest,self.arena,2,7,128,0x21111000)
        self.assert_source_result(result,2,7)
        self.assertEqual(result['provenance']['interface_binding'],'arena_dimensions_only')
        self.assertFalse(result['provenance']['ceiling_pinned'])
        self.assertIsNone(result['provenance']['expected_interface'])

    def test_safe_changed_ceiling_can_execute_when_unpinned(self):
        manifest=copy.deepcopy(self.manifest);manifest['B']=144
        result=execute(self.elf,manifest,self.arena,2,7)
        self.assert_source_result(result,2,7)
        self.assertEqual(result['provenance']['exported_interface']['B'],144)
        self.assertFalse(result['provenance']['ceiling_pinned'])

    def test_stack_abort_retains_verified_provenance_and_arena(self):
        result=execute(self.elf,self.manifest,self.arena,2,7,112,expected_interface=self.expected)
        self.assert_source_result(result,2,7,112)
        self.assertEqual(result['status'],'stack_abort')
        self.assertEqual(result['stats']['stack_writes'],0)
        self.assertEqual(result['provenance']['execution_mode'],'verified_execution')

    def test_offset_failure_ends_view_before_owner_retirement(self):
        for offset in (57,MAX):
            with self.subTest(offset=offset):
                result=execute(self.elf,self.manifest,self.arena,2,offset,
                               expected_interface=self.expected)
                self.assert_source_result(result,2,offset)
                self.assertEqual(result['failure'],3)
                self.assertEqual(result['released'],4)
                self.assertEqual(result['stats']['buffer_reads'],0)

    def test_rejected_probe_uses_reference_labels_and_functions(self):
        candidate=copy.deepcopy(self.manifest)
        candidate['labels']['end_view']=candidate['labels']['read']
        candidate['labels']['fail_offset']=candidate['labels']['view']
        helper=next(f for f in candidate['functions'] if f['name']=='release')
        helper['start']+=4;helper['end']-=4
        self.assertFalse(verify_image(self.elf,candidate)['accepted'])
        for offset in (7,57):
            with self.subTest(offset=offset):
                result=execute_rejected_probe(self.elf,candidate,self.arena,2,offset,
                    reference_elf=self.elf,reference_manifest=self.manifest,
                    expected_interface=self.expected)
                self.assert_source_result(result,2,offset)
                provenance=result['provenance']
                self.assertEqual(provenance['execution_mode'],'forced_rejected_probe')
                self.assertFalse(provenance['candidate_accepted'])
                self.assertTrue(provenance['reference_accepted'])
                self.assertEqual(provenance['shadow_source'],'verified_reference_verifier_result')
                self.assertEqual(provenance['reference_elf_sha256'],hashlib.sha256(self.elf).hexdigest())
                self.assertTrue(provenance['candidate_rejection_reasons'])

    def test_rejected_probe_failure_carries_distinct_provenance(self):
        mutant=bytearray(self.elf)
        read=struct.unpack_from('<I',self.elf,self.manifest['labels']['read'])[0]
        struct.pack_into('<I',mutant,self.manifest['labels']['end_view'],read)
        with self.assertRaisesRegex(RejectedProbeFailure,'forced rejected probe: buffer read without live view') as caught:
            execute_rejected_probe(bytes(mutant),self.manifest,self.arena,2,7,
                reference_elf=self.elf,reference_manifest=self.manifest,
                expected_interface=self.expected)
        provenance=caught.exception.provenance
        self.assertEqual(provenance['execution_mode'],'forced_rejected_probe')
        self.assertFalse(provenance['candidate_accepted'])
        self.assertEqual(provenance['shadow_source'],'verified_reference_verifier_result')


if __name__=='__main__':
    unittest.main()
