"""Independent finite source semantics for R10; no native implementation imports.

This predicts the closed source protocol's records and outcomes. It is not a
proof of arbitrary code generation or a scheduler simulation.
"""
from __future__ import annotations
import io
import re
import struct

U64=(1<<64)-1
PROBES=('none','a_stale_run','b_stale_run','a_kernel_stale','b_kernel_stale','a_user_stale','b_user_stale')


def parse_source(text):
    if type(text) is not str:raise TypeError('source must be str')
    if len(text.encode('utf-8'))>1048576:raise ValueError('source byte budget')
    rows=[]
    for line,raw in enumerate(io.StringIO(text),1):
        if line>16384 or len(raw)>16384:raise ValueError('source line budget')
        parts=raw.partition('#')[0].split()
        if parts:rows.append(parts)
    if len(rows)!=27:raise ValueError('source statement count')
    if rows[0]!=['veyra-dispatch-boot','1'] or rows[1]!=['platform','a53-qemu-9.2-dispatch']:
        raise ValueError('source edition/platform')
    h={}
    for row,key,maxval in zip(rows[2:6],('seed','nzcv','generation','stack_extent'),(U64,15,65533,15872)):
        if len(row)!=2 or row[0]!=key or re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)',row[1],re.ASCII) is None:
            raise ValueError('source declaration')
        value=int(row[1],16 if row[1].lower().startswith('0x') else 10)
        if not 0<=value<=maxval:raise ValueError('source bound')
        h[key]=value
    if h['generation']==0 or h['stack_extent']<64 or h['stack_extent']%16:raise ValueError('generation/stack bound')
    if len(rows[6])!=2 or rows[6][0]!='probe' or rows[6][1] not in PROBES:raise ValueError('source probe')
    h['probe']=rows[6][1]
    expected=[]
    for name in ('a_user','a_kernel','b_user','b_kernel'):
        expected.extend([['fn',name],['frame'],['timer_irq' if name.endswith('kernel') else 'syscall'],['return'],['end']])
    if rows[7:]!=expected:raise ValueError('source body')
    return h


def evaluate(text):
    h=parse_source(text);p=h['probe']
    # Each source failure occurs at one of six ordered validation points.
    failure_order={'a_stale_run':0,'a_kernel_stale':1,'a_user_stale':2,
                   'b_stale_run':3,'b_kernel_stale':4,'b_user_stale':5,'none':6}
    stop=failure_order[p];tasks={}
    for i,name in enumerate(('a','b')):
        g=h['generation']+i;s=h['seed']^(0x5555555555555555 if i else 0)
        nzcv=h['nzcv']^(5 if i else 0);ks=s^0x3333333333333333
        floor=0x40304200+i*16384;ksp=floor+h['stack_extent'];usp=0x4030d000+i*4096
        selected=stop>i*3;kr=stop>i*3+1;ur=stop>i*3+2
        phase=3 if ur else 1 if selected else 2
        token=g+2 if p==name+'_stale_run' else 0 if selected else g+1
        records=[]
        for kernel,seed,sp,nc,resume in ((False,s,usp,nzcv,ur),(True,ks,ksp,nzcv^15,kr)):
            fields={}
            for r in range(31):
                fields[r*8]=sp-16 if r==29 else floor if kernel and r==28 else seed^(((r+1)*0x0101010101010101)&U64)
            fields.update({248:sp-64,256:(0x40200000+(1728+i*384)*4) if kernel else (0x4020d000+i*4096+193*4),
                264:(nc<<28)|(0x344 if kernel else 0),272:30 if kernel else 0x56000088,
                280:seed^0x1111111111111111,288:seed^0x2222222222222222,296:g,
                304:2 if resume else 1,312:int(resume),320:0 if resume else g,328:int(kernel)})
            if p==name+('_kernel_stale' if kernel else '_user_stale'):fields[320]=g+1
            record=bytearray(512)
            for offset,value in fields.items():struct.pack_into('<Q',record,offset,value)
            records.append(record.hex())
        tasks['task_'+name]=dict(user_record=records[0],kernel_record=records[1],
            dispatch=[phase,g+1,token,2 if selected else 1],user_canary=[s^0xa5a5a5a5a5a5a5a5]*6,
            kernel_canary=[ks^0xa5a5a5a5a5a5a5a5]*6,initial_kernel_sp=ksp,kernel_resumes=int(kr),user_resumes=int(ur))
    current=0 if stop in (0,3,6) else 1 if stop<3 else 2
    step=2 if stop==0 else 3 if stop<=3 else 4
    return dict(status='return' if p=='none' else 'rejected',exit_code=0 if p=='none' else 1,
        irq_entries=2,irq_acknowledgements=2,irq_deactivations=2,irq_id=30,timer_control=0,kernel_entries=2,
        kernel_resumes=sum(v['kernel_resumes'] for v in tasks.values()),
        user_resumes=sum(v['user_resumes'] for v in tasks.values()),dispatches=step,
        current_task=current,transfer=0,step=step,**tasks)
