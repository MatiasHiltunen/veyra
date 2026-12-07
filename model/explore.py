#!/usr/bin/env python3
"""Finite executable abstraction of VEYRA rendezvous/cancellation.

This is not an Arm weak-memory model or a refinement proof. Atomic actions stand
for admitted, linearized protocol transitions. See MODEL.md for exact premises.
"""
from __future__ import annotations
from dataclasses import dataclass, replace, asdict
from collections import deque, Counter
from pathlib import Path
import argparse, json, time

CPU=(0,1)
TASK=(0,1)
RUN=(1,2)
PENDING=(4,8)
DONE=16
VARIANTS=('fixed','missing_drain','stranded_kernel','idle_overwrite','stale_epoch')

def put(t,i,v):
    z=list(t);z[i]=v;return tuple(z)

@dataclass(frozen=True)
class State:
    epoch:int=0
    phase:str='Open'
    root:str='Live'
    retired:int=0
    ack:tuple=('None','None')
    pending_req:tuple=(0,0)
    last_released:tuple=(0,0)
    release_history:tuple=(0,0)
    mode:tuple=('Idle','Task')
    active_root:tuple=('Safe','R')
    location:tuple=(2,4)       # A running CPU1; B suspended in CPU0 pending slot
    stage:tuple=('Copy','Cleanup')
    user_frame:tuple=(True,True)
    kernel_frame:tuple=('Empty','Suspended')
    owner:tuple=(False,True)   # B owns one kernel allocation
    timer_used:tuple=(False,False)
    busy_used:bool=False
    bypassed:bool=False

def at(s,c,kind):
    bit=RUN[c] if kind=='run' else PENDING[c]
    return next((t for t in TASK if s.location[t]==bit),None)

def goal(s,max_epochs):
    return s.phase=='Open' and s.epoch==max_epochs and s.root=='Retired'

def violations(s,max_epochs):
    bad=[]
    if any(v not in (*RUN,*PENDING,DONE) for v in s.location): bad.append('RunTokenConservation')
    for c in CPU:
        if sum(v==RUN[c] for v in s.location)>1 or sum(v==PENDING[c] for v in s.location)>1:bad.append('RunTokenUniqueness')
        if s.mode[c]=='Task' and at(s,c,'run') is None:bad.append('RunningTokenBinding')
        if s.mode[c] in ('Idle','Retry') and at(s,c,'run') is not None:bad.append('IdleOwnsNoRunningTask')
        if s.mode[c] in ('Idle','Retry') and s.active_root[c]!='Safe':bad.append('IdleResidentRoot')
        if s.ack[c] in ('Parked','Synced','Released') and s.phase!='Open':
            if s.mode[c]!='Idle' or s.active_root[c]!='Safe':bad.append('AckRequiresQuiescence')
        if (s.release_history[c] & (1<<s.epoch)) and s.ack[c] in ('Pending','Parked','Synced'):
            bad.append('NoReentryReleasedEpoch')
        if not (0<=s.last_released[c]<=s.epoch<=max_epochs):bad.append('EpochBounds')
    for t in TASK:
        if s.location[t]==DONE and (s.owner[t] or s.user_frame[t] or s.kernel_frame[t]!='Empty'):bad.append('NoAbandonedResources')
        if s.stage[t]=='Copy':
            c=next((c for c in CPU if s.location[t]==RUN[c]),None)
            if c is None or s.active_root[c]!='R':bad.append('CopyLeaseRootStability')
    if s.bypassed:bad.append('ReturnCannotBypassPendingRequest')
    if s.root=='Retired' and not(s.phase=='Open' and s.retired==max_epochs and all(v==DONE for v in s.location) and not any(s.owner) and not any(s.user_frame)):
        bad.append('NoPrematureRootReuse')
    return sorted(set(bad))

def park(s,c,t=None):
    kwargs={'mode':put(s.mode,c,'Idle'),'active_root':put(s.active_root,c,'Safe'),'ack':put(s.ack,c,'Parked'),'pending_req':put(s.pending_req,c,0)}
    if t is not None:
        kwargs.update(location=put(s.location,t,PENDING[c]),kernel_frame=put(s.kernel_frame,t,'Suspended'))
    return replace(s,**kwargs)

def successors(s,max_epochs,variant):
    out=[]
    def add(name,n):
        if n!=s:out.append((name,n))
    if s.phase=='Open' and s.epoch<max_epochs:
        add('ClosePublish',replace(s,epoch=s.epoch+1,phase='Collect',root='Revoking',ack=('None','None'),pending_req=(0,0)))
    if s.phase=='Collect' and all(a=='Parked' for a in s.ack):
        add('CompleteArchitecturalRetirement',replace(s,phase='Sync'))
    if s.phase=='Sync' and all(a=='Synced' for a in s.ack):
        add('PublishRelease',replace(s,phase='Release'))
    if s.phase=='Release' and all(a=='Released' for a in s.ack):
        add('Reopen',replace(s,phase='Open',retired=s.epoch))
    if s.phase=='Open' and s.epoch==max_epochs and all(v==DONE for v in s.location) and s.root!='Retired':
        add('RetireTombstone',replace(s,root='Retired'))
    for c in CPU:
        t=at(s,c,'run');p=at(s,c,'pending')
        if s.mode[c]=='Idle' and not s.timer_used[c]:
            n=replace(s,timer_used=put(s.timer_used,c,True))
            if variant=='idle_overwrite' and p is not None:n=replace(n,location=put(n.location,p,0))
            add(f'IdleTimerLocalReturn({c})',n)
        if s.phase=='Collect' and s.ack[c]=='None' and s.mode[c]!='Retry':
            if s.mode[c]=='Idle':add(f'PollPark({c})',park(s,c))
            elif t is not None and s.stage[t]=='User':
                n=replace(s,user_frame=put(s.user_frame,t,True),stage=put(s.stage,t,'Boundary'))
                add(f'UserIRQSaveAndPark({c})',park(n,c,t))
            else:
                add(f'RequestDuringKernel({c})',replace(s,ack=put(s.ack,c,'Pending'),pending_req=put(s.pending_req,c,s.epoch)))
        if s.phase=='Sync' and s.ack[c]=='Parked':
            add(f'LocalContextSync({c})',replace(s,ack=put(s.ack,c,'Synced')))
        if s.phase=='Release' and s.ack[c]=='Synced':
            last=s.last_released if variant=='stale_epoch' else put(s.last_released,c,s.epoch)
            add(f'ReleaseAck({c})',replace(s,ack=put(s.ack,c,'Released'),last_released=last,release_history=put(s.release_history,c,s.release_history[c]|(1<<s.epoch))))
        if variant=='stale_epoch' and s.phase=='Release' and s.ack[c]=='Released' and s.epoch>s.last_released[c]:
            add(f'IncorrectRejoinReleasedEpoch({c})',replace(s,ack=put(s.ack,c,'Parked')))
        if s.mode[c]=='Idle' and p is not None and s.phase=='Open':
            add(f'SafeIdleRetryEnterEL1h({c})',replace(s,mode=put(s.mode,c,'Retry')))
        if s.mode[c]=='Retry':
            if s.phase!='Open':add(f'RetryClosedPreservesToken({c})',replace(s,mode=put(s.mode,c,'Idle')))
            elif not s.busy_used:add(f'RetryBusyWithoutTransaction({c})',replace(s,mode=put(s.mode,c,'Idle'),busy_used=True))
            if s.phase=='Open' and p is not None:
                if s.root=='Live':
                    add(f'ActivateOriginalRoot({c})',replace(s,mode=put(s.mode,c,'Task'),active_root=put(s.active_root,c,'R'),location=put(s.location,p,RUN[c]),kernel_frame=put(s.kernel_frame,p,'Empty')))
                elif s.root=='Revoking' and variant!='stranded_kernel':
                    # Checked SafeRootEligible bounded cancellation capsule; no new leases/locks.
                    add(f'ActivateCancellationCapsule({c})',replace(s,mode=put(s.mode,c,'Task'),active_root=put(s.active_root,c,'Safe'),location=put(s.location,p,RUN[c]),stage=put(s.stage,p,'Cleanup'),kernel_frame=put(s.kernel_frame,p,'Empty')))
                elif s.root=='Revoking':
                    # A blocked target has no safe return/resume rule; expose the progress dead-end.
                    pass
        if s.mode[c]=='Task' and t is not None:
            if s.stage[t]=='Copy':
                add(f'FinishExistingCopyLease({c})',replace(s,stage=put(s.stage,t,'Boundary')))
            if s.stage[t]=='Cleanup' and s.phase=='Open':
                add(f'BoundedCreditedOwnerCleanup({c})',replace(s,stage=put(s.stage,t,'Boundary'),owner=put(s.owner,t,False)))
            if s.stage[t] in ('Boundary','Cleanup') and s.phase=='Collect':
                if variant=='missing_drain' and s.stage[t]=='Boundary' and s.pending_req[c]==s.epoch:
                    add(f'UncheckedUserReturn({c})',replace(s,stage=put(s.stage,t,'User'),user_frame=put(s.user_frame,t,False),bypassed=True))
                else:add(f'DrainCompleteOrReturnGate({c})',park(s,c,t))
            if s.stage[t]=='Boundary' and s.phase=='Open':
                if s.root=='Live':
                    add(f'AdmittedUserReturn({c})',replace(s,stage=put(s.stage,t,'User'),user_frame=put(s.user_frame,t,False)))
                elif s.root=='Revoking' and not s.owner[t]:
                    add(f'FinishCancellation({c})',replace(s,stage=put(s.stage,t,'Done'),location=put(s.location,t,DONE),user_frame=put(s.user_frame,t,False),kernel_frame=put(s.kernel_frame,t,'Empty'),mode=put(s.mode,c,'Idle'),active_root=put(s.active_root,c,'Safe')))
    return out

def trace_of(s,parent):
    seq=[]
    while True:
        prev,action=parent[s]
        seq.append({'action':action,'state':asdict(s)})
        if prev is None:break
        s=prev
    seq.reverse();return seq

def explore(max_epochs=2,variant='fixed',max_states=500000):
    start=time.perf_counter();init=State();q=deque([init]);parent={init:(None,'Init')};edges={};first_bad=None;dead=[];depth={init:0};actions=Counter()
    while q:
        s=q.popleft();bad=violations(s,max_epochs)
        if bad:
            if first_bad is None:first_bad=(s,bad)
            edges[s]=[];continue
        succ=successors(s,max_epochs,variant);edges[s]=[n for _,n in succ]
        if not succ and not goal(s,max_epochs):dead.append(s)
        for action,n in succ:
            actions[action.split('(')[0]]+=1
            if n not in parent:
                if len(parent)>=max_states:raise RuntimeError('state bound reached; exploration incomplete')
                parent[n]=(s,action);depth[n]=depth[s]+1;q.append(n)
    # Reverse reachability shows every reachable non-error state has some completion path.
    rev={s:[] for s in parent}
    for s,ns in edges.items():
        for n in ns:rev[n].append(s)
    goals=[s for s in parent if goal(s,max_epochs)];can=set(goals);q=deque(goals)
    while q:
        for p in rev[q.popleft()]:
            if p not in can:can.add(p);q.append(p)
    traps=[s for s in parent if s not in can and not violations(s,max_epochs)]
    report={'variant':variant,'max_epochs':max_epochs,'cpus':2,'tasks':2,'states':len(parent),'transitions':sum(map(len,edges.values())),'max_depth':max(depth.values()),'goal_states':len(goals),'deadlock_states':len(dead),'states_without_completion_path':len(traps),'safety_pass':first_bad is None,'exploration_complete':True,'elapsed_seconds':round(time.perf_counter()-start,6),'action_counts':dict(sorted(actions.items()))}
    if first_bad:
        report['violations']=first_bad[1];report['counterexample']=trace_of(first_bad[0],parent)
    elif dead:
        earliest=min(dead,key=lambda s:depth[s]);report['counterexample_kind']='nonterminal_deadlock';report['counterexample']=trace_of(earliest,parent)
    elif traps:
        earliest=min(traps,key=lambda s:depth[s]);report['counterexample_kind']='no_completion_path';report['counterexample']=trace_of(earliest,parent)
    return report

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--epochs',type=int,default=2,choices=[1,2]);ap.add_argument('--variant',choices=VARIANTS+('all',),default='all');ap.add_argument('--output',default='results/python_results.json');args=ap.parse_args()
    variants=VARIANTS if args.variant=='all' else (args.variant,)
    reports=[explore(args.epochs,v) for v in variants]
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps({'model':'VEYRA-D05-D06-finite-0.1','reports':reports},indent=2)+'\n')
    for r in reports:print(json.dumps({k:v for k,v in r.items() if k not in ('counterexample','action_counts')},sort_keys=True))
    fixed=next((r for r in reports if r['variant']=='fixed'),None)
    if fixed and not(fixed['safety_pass'] and fixed['deadlock_states']==0 and fixed['states_without_completion_path']==0):raise SystemExit(1)
if __name__=='__main__':main()
