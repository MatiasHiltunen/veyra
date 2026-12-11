"""Independent source-level outcome for the fixed R7 continuation task.

No emitter, decoder, native checker or trace observer is imported. This evaluates
the declared task values and one-shot continuation protocol, not machine code.
"""
from __future__ import annotations

import io
import re
import struct

U64=(1<<64)-1


def parse_source(text):
    if type(text) is not str:raise TypeError('source must be str')
    if len(text.encode('utf-8'))>1048576:raise ValueError('source byte budget')
    rows=[]
    for line,raw in enumerate(io.StringIO(text),1):
        if line>16384 or len(raw)>16384:raise ValueError('source line budget')
        parts=raw.partition('#')[0].split()
        if parts:rows.append(parts)
    if len(rows)!=12:raise ValueError('source statement count')
    if rows[0]!=['veyra-context-boot','1'] or rows[1]!=['platform','a53-qemu-9.2-context']:
        raise ValueError('source edition/platform')
    h={}
    for row,key,maxval in zip(rows[2:6],('seed','nzcv','generation','stack_extent'),(U64,15,65534,15872)):
        if len(row)!=2 or row[0]!=key or re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)',row[1],re.ASCII) is None:
            raise ValueError('source declaration')
        value=int(row[1],16 if row[1].lower().startswith('0x') else 10)
        if not 0<=value<=maxval:raise ValueError('source bound')
        h[key]=value
    if h['generation']==0 or h['stack_extent']<64 or h['stack_extent']%16:
        raise ValueError('generation/stack bound')
    if len(rows[6])!=2 or rows[6][0]!='probe' or rows[6][1] not in (
            'none','stale','duplicate','bad_sp','bad_pc','bad_pstate','bad_floor'):
        raise ValueError('source probe')
    h['probe']=rows[6][1]
    if rows[7:]!=[['fn','task'],['frame'],['suspend'],['return'],['end']]:
        raise ValueError('source body')
    return h


def evaluate(text):
    h=parse_source(text);seed,g,probe=h['seed'],h['generation'],h['probe']
    initial_sp=0x40304200+h['stack_extent']
    record=bytearray(512)
    for i in range(31):
        value=0x40304200 if i==28 else initial_sp-16 if i==29 else seed^(((i+1)*0x0101010101010101)&U64)
        struct.pack_into('<Q',record,i*8,value)
    fields={248:initial_sp-64,256:0x40200700,264:(h['nzcv']<<28)|0x3c4,
            272:0x56000077,280:seed^0x1111111111111111,
            288:seed^0x2222222222222222,296:g,304:1,312:0,320:g}
    mutation={'stale':(320,g+1),'bad_sp':(248,0x40308010),
              'bad_pc':(256,0x40200704),'bad_pstate':(264,(h['nzcv']<<28)|0x3c5),
              'bad_floor':(224,0x40304210)}.get(probe)
    if mutation:fields[mutation[0]]=mutation[1]
    resumed=probe in ('none','duplicate')
    if resumed:fields.update({304:2,312:1,320:0})
    for off,value in fields.items():struct.pack_into('<Q',record,off,value)
    return dict(status='return' if probe=='none' else 'rejected',exit_code=0 if probe=='none' else 1,
                resumes=int(resumed),phase=fields[304],token_generation=fields[320],
                record_data=record.hex(),task_canary=[seed^0xa5a5a5a5a5a5a5a5]*6,
                initial_sp=initial_sp)
