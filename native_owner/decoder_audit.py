#!/usr/bin/env python3
"""Read-only decoder-mask probe of one native fixture; never imports emitter.

Every text-word bit is flipped once with metadata unchanged. Accepted mutations
must be the declared overwrite literal or a semantically identical zero-immediate
shift encoding. This is a finite probe, not proof of decoder completeness.
"""
import hashlib
import json
from pathlib import Path
import struct
import checker
from oracle import make_arena, evaluate
from execution import execute
from admission import ExpectedInterface

ROOT = Path(__file__).resolve().parent


def run():
    # Bind the complete local checking/execution dependency set, not just the
    # small top-level checker that imports the instruction resource analysis.
    paths = ['checker.py', 'native_flow.py', 'admission.py', 'execution.py',
             'oracle.py', '../spike/checker.py', 'decoder_audit.py']
    source_hashes = {name: hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
                     for name in paths}
    checker_hash = source_hashes['checker.py']
    elf = (ROOT / 'examples/generated/n8_k64.elf').read_bytes()
    manifest = json.loads((ROOT / 'examples/generated/n8_k64.manifest.json').read_text())
    assert checker.verify_image(elf, manifest)['accepted']
    overwrite = manifest['labels']['overwrite_offset']
    tests = 0
    accepted = []
    rejected = 0
    native_checks = []
    source = (ROOT / 'examples/n8_k64.vow').read_text()
    states = [
        ('full_selected_unaligned7', make_arena(8,64,255,permutation=[3,6,1,7,0,4,2,5]), 3, 7),
        ('empty_selected_sparse', make_arena(8,64,129,permutation=[3,6,1,7,0,4,2,5],empty_payload=(1<<64)-1), 4, 7),
    ]
    expected = {name:evaluate(source, arena, index, offset, 128)
                for name,arena,index,offset in states}
    for pc in range(4096, len(elf), 4):
        word = struct.unpack_from('<I', elf, pc)[0]
        old = checker.decode_word(word, pc)
        for bit in range(32):
            mutant = bytearray(elf)
            struct.pack_into('<I', mutant, pc, word ^ (1 << bit))
            tests += 1
            result = checker.verify_image(bytes(mutant), manifest)
            if not result['accepted']:
                rejected += 1
                continue
            new = checker.decode_word(word ^ (1 << bit), pc)
            if pc == overwrite and 5 <= bit <= 20:
                assert old.op == new.op == 'movz'
                assert old.rd == new.rd == 24 and old.shift == new.shift == 0
                classification = 'admitted overwrite_offset u16 literal'
            else:
                a = {k:v for k,v in old.__dict__.items() if k != 'word'}
                b = {k:v for k,v in new.__dict__.items() if k != 'word'}
                assert bit == 22 and old.op in ('add_imm','sub_imm') and old.imm == 0 and a == b, (pc, bit, old, new)
                classification = 'same effective zero immediate, shift0 versus shift12'
            accepted.append({'pc':pc,'bit':bit,'classification':classification,
                             'original_word':f'{word:08x}','mutated_word':f'{word ^ (1 << bit):08x}'})
            for name,arena,index,offset in states:
                actual = execute(bytes(mutant), manifest, arena, index, offset,
                                 extent=128, expected_interface=ExpectedInterface(8,64,128))
                reference = expected[name]
                for key in ('status','result','failure','released','data'):
                    assert actual[key] == reference[key], (pc,bit,name,key)
                native_checks.append({'pc':pc,'bit':bit,'case':name,'classification':classification,
                                      'status':actual['status'],'failure':actual['failure'],
                                      'released':actual['released'],'result':actual['result'],
                                      'final_arena_sha256':hashlib.sha256(actual['data']).hexdigest(),
                                      'buffer_reads':actual['stats']['buffer_reads'],
                                      'release_entries':actual['stats']['release_entries'],
                                      'source_resource_agreement':True})
    assert {name: hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
            for name in paths} == source_hashes, 'checking/execution source changed during audit'
    return {'scope':'one-bit native decoder/template probe; unchanged metadata; no emitter import',
            'fixture':'n8_k64','fixture_sha256':hashlib.sha256(elf).hexdigest(),
            'checker_sha256':checker_hash,'source_sha256':source_hashes,
            'mutations':tests,'rejected':rejected,
            'accepted':accepted,'accepted_count':len(accepted),
            'unexpected_acceptances':0,'external_native_checks':len(native_checks),
            'external_results':native_checks,'status':'passed',
            'limitation':'One-bit corpus on one fixture; accepted variants executed on two admitted states. No general decoder or ownership proof.'}


if __name__ == '__main__':
    report=run()
    (ROOT/'results'/'decoder_audit.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('accepted','external_results')},indent=2))
