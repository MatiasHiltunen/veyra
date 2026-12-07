---------------------------- MODULE Lifecycle ----------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS MaxEpochs, Bug
VARIABLE s
CPUs == 1..2
Tasks == 1..2
Run(c) == c
Pending(c) == IF c=1 THEN 4 ELSE 8
Done == 16
At(st,c,k) ==
  LET l == IF k = "run" THEN Run(c) ELSE Pending(c)
  IN IF \E t \in Tasks : st.location[t] = l
     THEN CHOOSE t \in Tasks : st.location[t] = l ELSE 0
Init == s = [epoch |-> 0, phase |-> "Open", root |-> "Live", retired |-> 0,
  ack |-> [c \in CPUs |-> "None"], pending_req |-> [c \in CPUs |-> 0],
  last_released |-> [c \in CPUs |-> 0], release_history |-> [c \in CPUs |-> {}],
  mode |-> [c \in CPUs |-> IF c=1 THEN "Idle" ELSE "Task"],
  active_root |-> [c \in CPUs |-> IF c=1 THEN "Safe" ELSE "R"],
  location |-> [t \in Tasks |-> IF t=1 THEN Run(2) ELSE Pending(1)],
  stage |-> [t \in Tasks |-> IF t=1 THEN "Copy" ELSE "Cleanup"],
  user_frame |-> [t \in Tasks |-> TRUE],
  kernel_frame |-> [t \in Tasks |-> IF t=1 THEN "Empty" ELSE "Suspended"],
  owner |-> [t \in Tasks |-> t=2], timer_used |-> [c \in CPUs |-> FALSE],
  busy_used |-> FALSE, bypassed |-> FALSE]
Goal == s.phase="Open" /\ s.epoch=MaxEpochs /\ s.root="Retired"
Park(st,c,t) ==
  LET p == [st EXCEPT !.mode[c]="Idle", !.active_root[c]="Safe",
                     !.ack[c]="Parked", !.pending_req[c]=0]
  IN IF t=0 THEN p ELSE [p EXCEPT !.location[t]=Pending(c), !.kernel_frame[t]="Suspended"]
ClosePublish ==
  /\ s.phase="Open" /\ s.epoch<MaxEpochs
  /\ s'=[s EXCEPT !.epoch=@+1, !.phase="Collect", !.root="Revoking",
      !.ack=[c \in CPUs |-> "None"], !.pending_req=[c \in CPUs |-> 0]]
CompleteArchitecturalRetirement ==
  /\ s.phase="Collect" /\ \A c \in CPUs : s.ack[c]="Parked"
  /\ s'=[s EXCEPT !.phase="Sync"]
PublishRelease ==
  /\ s.phase="Sync" /\ \A c \in CPUs : s.ack[c]="Synced"
  /\ s'=[s EXCEPT !.phase="Release"]
Reopen ==
  /\ s.phase="Release" /\ \A c \in CPUs : s.ack[c]="Released"
  /\ s'=[s EXCEPT !.phase="Open", !.retired=s.epoch]
RetireTombstone ==
  /\ s.phase="Open" /\ s.epoch=MaxEpochs /\ s.root#"Retired"
  /\ \A t \in Tasks : s.location[t]=Done
  /\ s'=[s EXCEPT !.root="Retired"]
IdleTimerLocalReturn(c) ==
  /\ s.mode[c]="Idle" /\ ~s.timer_used[c]
  /\ LET p==At(s,c,"pending")
         n==[s EXCEPT !.timer_used[c]=TRUE]
     IN s'=IF Bug="idle_overwrite" /\ p#0
           THEN [n EXCEPT !.location[p]=0] ELSE n
ReceiveRequest(c) ==
  /\ s.phase="Collect" /\ s.ack[c]="None" /\ s.mode[c]#"Retry"
  /\ LET t==At(s,c,"run")
     IN s'=IF s.mode[c]="Idle" THEN Park(s,c,0)
       ELSE IF t#0 /\ s.stage[t]="User"
       THEN Park([s EXCEPT !.user_frame[t]=TRUE, !.stage[t]="Boundary"],c,t)
       ELSE [s EXCEPT !.ack[c]="Pending", !.pending_req[c]=s.epoch]
LocalContextSync(c) ==
  /\ s.phase="Sync" /\ s.ack[c]="Parked"
  /\ s'=[s EXCEPT !.ack[c]="Synced"]
ReleaseAck(c) ==
  /\ s.phase="Release" /\ s.ack[c]="Synced"
  /\ s'=[s EXCEPT !.ack[c]="Released", !.release_history[c]=@ \cup {s.epoch},
      !.last_released[c]=IF Bug="stale_epoch" THEN @ ELSE s.epoch]
IncorrectRejoinReleasedEpoch(c) ==
  /\ Bug="stale_epoch" /\ s.phase="Release" /\ s.ack[c]="Released"
  /\ s.epoch>s.last_released[c]
  /\ s'=[s EXCEPT !.ack[c]="Parked"]
SafeIdleRetryEnterEL1h(c) ==
  /\ s.mode[c]="Idle" /\ At(s,c,"pending")#0 /\ s.phase="Open"
  /\ s'=[s EXCEPT !.mode[c]="Retry"]
RetryClosedPreservesToken(c) ==
  /\ s.mode[c]="Retry" /\ s.phase#"Open"
  /\ s'=[s EXCEPT !.mode[c]="Idle"]
RetryBusyWithoutTransaction(c) ==
  /\ s.mode[c]="Retry" /\ s.phase="Open" /\ ~s.busy_used
  /\ s'=[s EXCEPT !.mode[c]="Idle", !.busy_used=TRUE]
ActivateOriginalRoot(c) ==
  /\ s.mode[c]="Retry" /\ s.phase="Open" /\ s.root="Live"
  /\ LET t==At(s,c,"pending")
     IN t#0 /\ s'=[s EXCEPT !.mode[c]="Task", !.active_root[c]="R",
       !.location[t]=Run(c), !.kernel_frame[t]="Empty"]
ActivateCancellationCapsule(c) ==
  /\ s.mode[c]="Retry" /\ s.phase="Open" /\ s.root="Revoking"
  /\ Bug#"stranded_kernel"
  /\ LET t==At(s,c,"pending")
     IN t#0 /\ s'=[s EXCEPT !.mode[c]="Task", !.active_root[c]="Safe",
       !.location[t]=Run(c), !.stage[t]="Cleanup", !.kernel_frame[t]="Empty"]
FinishExistingCopyLease(c) ==
  /\ s.mode[c]="Task"
  /\ LET t==At(s,c,"run")
     IN t#0 /\ s.stage[t]="Copy" /\ s'=[s EXCEPT !.stage[t]="Boundary"]
BoundedCreditedOwnerCleanup(c) ==
  /\ s.mode[c]="Task" /\ s.phase="Open"
  /\ LET t==At(s,c,"run")
     IN t#0 /\ s.stage[t]="Cleanup"
        /\ s'=[s EXCEPT !.stage[t]="Boundary", !.owner[t]=FALSE]
DrainCompleteOrReturnGate(c) ==
  /\ s.mode[c]="Task" /\ s.phase="Collect"
  /\ LET t==At(s,c,"run")
     IN t#0 /\ s.stage[t] \in {"Boundary","Cleanup"}
        /\ s'=IF Bug="missing_drain" /\ s.stage[t]="Boundary" /\ s.pending_req[c]=s.epoch
              THEN [s EXCEPT !.stage[t]="User", !.user_frame[t]=FALSE, !.bypassed=TRUE]
              ELSE Park(s,c,t)
FinishBoundary(c) ==
  /\ s.mode[c]="Task" /\ s.phase="Open"
  /\ LET t==At(s,c,"run")
     IN t#0 /\ s.stage[t]="Boundary"
        /\ IF s.root="Live"
           THEN s'=[s EXCEPT !.stage[t]="User", !.user_frame[t]=FALSE]
           ELSE s.root="Revoking" /\ ~s.owner[t]
             /\ s'=[s EXCEPT !.stage[t]="Done", !.location[t]=Done,
               !.user_frame[t]=FALSE, !.kernel_frame[t]="Empty",
               !.mode[c]="Idle", !.active_root[c]="Safe"]
ProtocolNext == ClosePublish \/ CompleteArchitecturalRetirement \/ PublishRelease
  \/ Reopen \/ RetireTombstone
  \/ \E c \in CPUs : IdleTimerLocalReturn(c) \/ ReceiveRequest(c)
      \/ LocalContextSync(c) \/ ReleaseAck(c) \/ IncorrectRejoinReleasedEpoch(c)
      \/ SafeIdleRetryEnterEL1h(c) \/ RetryClosedPreservesToken(c)
      \/ RetryBusyWithoutTransaction(c) \/ ActivateOriginalRoot(c)
      \/ ActivateCancellationCapsule(c) \/ FinishExistingCopyLease(c)
      \/ BoundedCreditedOwnerCleanup(c) \/ DrainCompleteOrReturnGate(c)
      \/ FinishBoundary(c)
Next == ProtocolNext \/ (Goal /\ UNCHANGED s)
Spec == Init /\ [][Next]_s /\ WF_s(ProtocolNext)
EventualCompletion == <>Goal
TypeOK == /\ s.epoch \in 0..MaxEpochs
          /\ s.phase \in {"Open","Collect","Sync","Release"}
          /\ s.root \in {"Live","Revoking","Retired"}
          /\ s.mode \in [CPUs -> {"Idle","Retry","Task"}]
          /\ s.stage \in [Tasks -> {"Copy","Cleanup","Boundary","User","Done"}]
TokenConservation == \A t \in Tasks : s.location[t] \in {Run(1),Run(2),Pending(1),Pending(2),Done}
TokenUniqueness == \A c \in CPUs :
  /\ Cardinality({t \in Tasks : s.location[t]=Run(c)})<=1
  /\ Cardinality({t \in Tasks : s.location[t]=Pending(c)})<=1
RunningBinding == \A c \in CPUs :
  /\ (s.mode[c]="Task" => At(s,c,"run")#0)
  /\ (s.mode[c] \in {"Idle","Retry"} => At(s,c,"run")=0 /\ s.active_root[c]="Safe")
AckQuiescence == \A c \in CPUs :
  s.phase#"Open" /\ s.ack[c] \in {"Parked","Synced","Released"}
  => s.mode[c]="Idle" /\ s.active_root[c]="Safe"
NoReentryReleasedEpoch == \A c \in CPUs :
  s.epoch \in s.release_history[c] => s.ack[c] \notin {"Pending","Parked","Synced"}
EpochBounds == \A c \in CPUs : s.last_released[c] \in 0..s.epoch
NoAbandonedResources == \A t \in Tasks : s.location[t]=Done
  => ~s.owner[t] /\ ~s.user_frame[t] /\ s.kernel_frame[t]="Empty"
CopyRootStability == \A t \in Tasks : s.stage[t]="Copy"
  => \E c \in CPUs : s.location[t]=Run(c) /\ s.active_root[c]="R"
NoReturnBypass == ~s.bypassed
NoPrematureRootReuse == s.root="Retired" =>
  /\ s.phase="Open" /\ s.retired=MaxEpochs
  /\ \A t \in Tasks : s.location[t]=Done /\ ~s.owner[t] /\ ~s.user_frame[t]
Safety == TypeOK /\ TokenConservation /\ TokenUniqueness /\ RunningBinding
  /\ AckQuiescence /\ NoReentryReleasedEpoch /\ EpochBounds
  /\ NoAbandonedResources /\ CopyRootStability /\ NoReturnBypass /\ NoPrematureRootReuse
=============================================================================
