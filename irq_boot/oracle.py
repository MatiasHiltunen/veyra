"""Independent source outcome for the finite R9 IRQ and dual-record protocol.

No emitter, decoder, native checker or trace observer is imported. This is a
source-level finite oracle, not a proof of arbitrary machine-code preservation.
"""
from __future__ import annotations

import io
import re
import struct

U64=(1<<64)-1
PROBES=('none','kernel_stale','kernel_bad_sp','kernel_bad_pc','kernel_bad_pstate',
        'kernel_bad_floor','kernel_bad_irq','user_stale','user_bad_sp','user_bad_pc','user_bad_pstate')


def parse_source(text):
    if type(text) is not str:raise TypeError('source must be str')
    if len(text.encode('utf-8'))>1048576:raise ValueError('source byte budget')
    rows=[]
    for line,raw in enumerate(io.StringIO(text),1):
        if line>16384 or len(raw)>16384:raise ValueError('source line budget')
        parts=raw.partition('#')[0].split()
        if parts:rows.append(parts)
    if len(rows)!=17:raise ValueError('source statement count')
    if rows[0]!=['veyra-irq-boot','1'] or rows[1]!=['platform','a53-qemu-9.2-irq']:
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
    if len(rows[6])!=2 or rows[6][0]!='probe' or rows[6][1] not in PROBES:
        raise ValueError('source probe')
    h['probe']=rows[6][1]
    if rows[7:]!=[['fn','user'],['frame'],['syscall'],['return'],['end'],
                  ['fn','kernel'],['frame'],['timer_irq'],['return'],['end']]:
        raise ValueError('source body')
    return h


def evaluate(text):
    h=parse_source(text);s,g,p=h['seed'],h['generation'],h['probe'];t=s^0x3333333333333333
    ksp=0x40304200+h['stack_extent'];usp=0x40309000
    kr=not p.startswith('kernel_')
    ur=p=='none'
    records=[]
    for kernel,seed,sp,nzcv,resume in ((False,s,usp,h['nzcv'],ur),(True,t,ksp,h['nzcv']^15,kr)):
        record=bytearray(512);fields={296:g,320:g}
        for i in range(31):
            value=sp-16 if i==29 else 0x40304200 if kernel and i==28 else seed^(((i+1)*0x0101010101010101)&U64)
            fields[i*8]=value
        fields.update({248:sp-64,256:0x40200f00 if kernel else 0x40209304,
                       264:(nzcv<<28)|(0x344 if kernel else 0),
                       272:30 if kernel else 0x56000088,
                       280:seed^0x1111111111111111,288:seed^0x2222222222222222,
                       304:2 if resume else 1,312:int(resume),320:0 if resume else g,
                       328:int(kernel)})
        mutations=({'kernel_stale':(320,g+1),'kernel_bad_sp':(248,0x40308010),
                    'kernel_bad_pc':(256,0x40200f04),'kernel_bad_pstate':(264,(nzcv<<28)|0x3c4),
                    'kernel_bad_floor':(224,0x40304210),'kernel_bad_irq':(272,31)} if kernel else
                   {'user_stale':(320,g+1),'user_bad_sp':(248,0x40308000),
                    'user_bad_pc':(256,0x40200c00),'user_bad_pstate':(264,(nzcv<<28)|0x3c4)})
        if p in mutations:
            off,value=mutations[p];fields[off]=value
        for off,value in fields.items():struct.pack_into('<Q',record,off,value)
        records.append((record,fields))
    (user,uf),(kernel,kf)=records
    return dict(status='return' if p=='none' else 'rejected',exit_code=0 if p=='none' else 1,
                kernel_resumes=int(kr),user_resumes=int(ur),
                user_phase=uf[304],kernel_phase=kf[304],
                user_token_generation=uf[320],kernel_token_generation=kf[320],
                user_record=user.hex(),kernel_record=kernel.hex(),kernel_entries=1,
                user_canary=[s^0xa5a5a5a5a5a5a5a5]*6,
                kernel_canary=[t^0xa5a5a5a5a5a5a5a5]*6,initial_kernel_sp=ksp,
                irq_entries=1,irq_acknowledgements=1,irq_deactivations=1,irq_id=30,timer_control=0)
