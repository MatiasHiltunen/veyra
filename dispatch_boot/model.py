#!/usr/bin/env python3
"""Finite, store-granular model of the closed R10 one-CPU dispatch protocol.

This module imports neither an emitter nor a native checker.  ``store`` events
name *completed native stores*, while lifecycle facts must be derived by the
native checker/observer from the actual record, device, and ERET instructions.
See DISPATCH_MODEL.md for this refinement boundary and the deliberately finite
schedule.  The model is not a general scheduler, Arm memory model, or proof of
the event extractor.
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
from dataclasses import asdict, dataclass, replace
import json
from pathlib import Path
from typing import Any, Iterable


DATA = 0x40209000
CURRENT = DATA + 2048
TRANSFER = DATA + 2056
STEP = DATA + 2064
TASK_BASE = {1: DATA + 2112, 2: DATA + 2144}
RECORD_BASE = {(1, "user"): DATA, (1, "kernel"): DATA + 512,
               (2, "user"): DATA + 1024, (2, "kernel"): DATA + 1536}
READY, RUNNING, SUSPENDED, DONE = range(4)
EMPTY, PENDING, CONSUMED = range(3)
FRESH, RESUME, SUSPEND, FINISH = range(1, 5)
PROBES = ("none", "a_stale_run", "b_stale_run", "a_kernel_stale",
          "b_kernel_stale", "a_user_stale", "b_user_stale")
VARIANTS = ("fixed", "duplicate_current", "wrong_task_publish", "skip_eoi",
            "reuse_consumed", "premature_done", "wrong_epoch",
            "unmasked_transfer", "skip_store", "nested_transfer")
U64 = (1 << 64) - 1


class ModelViolation(ValueError):
    """An event does not refine the admitted closed protocol."""


def need(condition: bool, message: str) -> None:
    if not condition:
        raise ModelViolation(message)


def integer(value: Any, name: str, low: int = 0, high: int = U64) -> int:
    need(type(value) is int and low <= value <= high,
         f"{name} must be an exact integer in {low}..{high}")
    return value


def put(items: tuple, index: int, value: Any) -> tuple:
    return items[:index] + (value,) + items[index + 1:]


@dataclass(frozen=True)
class Record:
    phase: int
    generation: int
    token: int
    count: int = 0
    entered: int = 0
    identity: tuple[int, str] = (0, "")


@dataclass(frozen=True)
class Task:
    phase: int
    epoch: int
    token: int
    count: int
    user: Record
    kernel: Record
    stage: str = "ready"
    # Identities, rather than actual stack bytes, are modeled here. Native
    # stack bounds and saved-register identities remain extraction premises.
    stack_identity: int = 0


@dataclass(frozen=True)
class TransferState:
    kind: int
    task: int
    writes: tuple[tuple[int, int], ...]
    completed: int
    before_tasks: tuple[Task, Task]
    before_current: int
    before_step: int


@dataclass(frozen=True)
class State:
    generation: int
    tasks: tuple[Task, Task]
    current: int = 0
    transfer: int = 0
    step: int = 0
    active: TransferState | None = None
    mode: str = "EL1h"
    masked: bool = True
    irq: str = "idle"
    irq_owner: int = 0
    acknowledges: tuple[int, int] = (0, 0)
    completions: tuple[int, int] = (0, 0)
    probe_visits: tuple[bool, bool, bool, bool, bool, bool] = (False,) * 6
    injected_probe: str = "none"
    probe_address: int = 0
    probe_value: int = 0
    terminal: str = ""


def initial_state(generation: int = 7) -> State:
    integer(generation, "generation", 1, 65533)
    tasks = []
    for task in (1, 2):
        epoch = generation + task - 1
        tasks.append(Task(READY, epoch, epoch, 0,
                          Record(EMPTY, epoch, epoch, identity=(task, "user")),
                          Record(EMPTY, epoch, epoch, identity=(task, "kernel")),
                          stack_identity=task))
    return State(generation, tuple(tasks))


def _update_metadata(state: State, address: int, value: int) -> State:
    if address == CURRENT:
        return replace(state, current=value)
    if address == STEP:
        return replace(state, step=value)
    if address == TRANSFER:
        return replace(state, transfer=value)
    for task, base in TASK_BASE.items():
        field = {0: "phase", 8: "epoch", 16: "token", 24: "count"}.get(address - base)
        if field is not None:
            changed = replace(state.tasks[task - 1], **{field: value})
            return replace(state, tasks=put(state.tasks, task - 1, changed))
    raise ModelViolation(f"dispatch store outside frozen metadata at {address:#x}")


def _transfer_writes(state: State, kind: int, task: int) -> tuple[tuple[int, int], ...]:
    """The actual ordered stores after transfer-begin, including commit."""
    base = TASK_BASE[task]
    epoch = state.generation + task - 1
    if kind in (FRESH, RESUME):
        count = 1 if kind == FRESH else 2
        step = task if kind == FRESH else task + 2
        return ((base + 16, 0), (base + 24, count), (base, RUNNING),
                (CURRENT, task), (STEP, step), (TRANSFER, 0))
    if kind == SUSPEND:
        return ((CURRENT, 0), (base + 8, epoch + 1), (base + 16, epoch + 1),
                (base, SUSPENDED), (TRANSFER, 0))
    return ((CURRENT, 0), (base, DONE), (TRANSFER, 0))


def _records_consumed(task: Task) -> bool:
    return all(r.phase == CONSUMED and r.token == 0 and r.count == 1
               for r in (task.user, task.kernel))


def _begin_transfer(state: State, value: int) -> State:
    kind, task = value >> 8, value & 0xFF
    need(kind in (FRESH, RESUME, SUSPEND, FINISH) and task in (1, 2),
         "unknown transfer kind/task")
    need(value == (kind << 8) | task, "noncanonical transfer word")
    need(state.active is None and state.transfer == 0, "nested transfer")
    need(state.mode == "EL1h" and state.masked, "transfer outside masked EL1h adapter")
    t = state.tasks[task - 1]
    epoch = state.generation + task - 1
    if kind in (FRESH, RESUME):
        fresh = kind == FRESH
        target_step = task if fresh else task + 2
        expected = (READY, epoch, epoch, 0) if fresh else (SUSPENDED, epoch + 1, epoch + 1, 1)
        need(state.current == 0 and state.step == target_step - 1,
             "selection lacks empty current slot or closed schedule step")
        need((t.phase, t.epoch, t.token, t.count) == expected,
             "selection lacks matching task phase/epoch/token/count")
        if fresh:
            need(t.stage == "ready" and t.user.phase == EMPTY and t.kernel.phase == EMPTY,
                 "fresh selection reuses a saved or previously entered task")
        else:
            need(t.stage == "suspended" and t.user.phase == PENDING and t.kernel.phase == PENDING,
                 "resume requires distinct retained user and kernel contexts")
            need(state.completions == (1, 1), "resume precedes both admitted IRQ retirements")
            need(state.probe_visits[task - 1], "resume bypasses its exact run-token diagnostic store")
        predecessor = {(FRESH, 2): (1, SUSPENDED), (RESUME, 1): (2, SUSPENDED),
                       (RESUME, 2): (1, DONE)}.get((kind, task))
        if predecessor is not None:
            need(state.tasks[predecessor[0] - 1].phase == predecessor[1],
                 "selection lacks its predecessor task phase")
    elif kind == SUSPEND:
        need(state.current == task and state.step == task,
             "suspension targets a task other than the current fresh activation")
        need((t.phase, t.epoch, t.token, t.count) == (RUNNING, epoch, 0, 1),
             "suspension lacks running dispatch ownership")
        need(t.stage == "kernel_saved" and t.user.phase == PENDING and t.kernel.phase == PENDING,
             "suspension lacks separate pending records")
        need(state.irq == "idle" and state.completions[task - 1] == 1,
             "handoff precedes source disable and completed EOI")
    else:
        need(state.current == task and state.step == task + 2,
             "finish targets a task other than the current resumed activation")
        need((t.phase, t.epoch, t.token, t.count) == (RUNNING, epoch + 1, 0, 2),
             "finish lacks resumed dispatch ownership")
        need(t.stage == "complete" and _records_consumed(t),
             "finish would abandon a pending continuation")
    active = TransferState(kind, task, _transfer_writes(state, kind, task), 0,
                           state.tasks, state.current, state.step)
    return replace(state, transfer=value, active=active)


def _store(state: State, event: dict) -> State:
    address = integer(event.get("address"), "store address")
    value = integer(event.get("value"), "store value")
    need(event.get("masked") is True, "dispatch store lacks masked-adapter evidence")
    need(state.mode == "EL1h" and state.masked, "dispatch store outside masked adapter")
    if state.active is None:
        need(address == TRANSFER and value != 0, "metadata changed outside a transfer")
        return _begin_transfer(state, value)
    active = state.active
    need((address, value) == active.writes[active.completed],
         f"transfer store {active.completed} expected {active.writes[active.completed]}, got {(address, value)}")
    changed = _update_metadata(state, address, value)
    if address != TRANSFER:
        return replace(changed, active=replace(active, completed=active.completed + 1))
    task = changed.tasks[active.task - 1]
    stage = {FRESH: "selected_fresh", RESUME: "selected_resume",
             SUSPEND: "suspended", FINISH: "done"}[active.kind]
    task = replace(task, stage=stage)
    return replace(changed, active=None,
                   tasks=put(changed.tasks, active.task - 1, task))


def _probe_spec(state: State, name: str, corrupt: bool = True) -> tuple[int, int, int, str, int]:
    need(name in PROBES[1:], "unknown admitted probe")
    task = 1 if name.startswith("a_") else 2
    epoch = state.generation + task - 1
    t = state.tasks[task - 1]
    if name.endswith("stale_run"):
        need(state.current == 0 and state.step == task + 1 and t.stage == "suspended",
             "dispatch-token probe is outside its resume boundary")
        address, value, record, visit = TASK_BASE[task] + 16, epoch + 1, "run", task - 1
    elif "kernel" in name:
        need(state.current == task and t.stage == "selected_resume",
             "kernel-token probe is outside its restore boundary")
        address, value, record, visit = RECORD_BASE[task, "kernel"] + 320, epoch, "kernel", task + 1
    else:
        need(state.current == task and t.stage == "kernel_returned",
             "user-token probe is outside its restore boundary")
        address, value, record, visit = RECORD_BASE[task, "user"] + 320, epoch, "user", task + 3
    need(state.completions == (1, 1), "probe precedes both IRQ retirements")
    need(not state.probe_visits[visit], "duplicate diagnostic probe store")
    return task, address, value + int(corrupt), record, visit


def transition(state: State, event: dict, expected_probe: str = "none") -> State:
    """Apply one actual store or independently established lifecycle fact."""
    need(type(event) is dict and type(event.get("kind")) is str, "event must be a kind-tagged object")
    kind = event["kind"]
    need(not state.terminal, "event after terminal report")
    if state.injected_probe != "none":
        need(kind == "reject" and state.active is None and state.irq == "idle",
             "poisoned saved state must enter terminal retention before any transfer")
        return replace(state, terminal="rejected")
    if kind == "store":
        return _store(state, event)
    need(state.active is None, "call, ERET, lifecycle event or nested action inside transfer")
    if kind in ("probe", "probe_store"):
        corrupt = kind == "probe"
        if corrupt:
            need(expected_probe != "none" and event.get("name") == expected_probe,
                 "probe is not pinned by the admitted interface")
            name = expected_probe
        else:
            integer(event.get("task"), "probe task", 1, 2)
            need(event.get("record") in ("run", "kernel", "user"), "unknown diagnostic probe record")
            name = ("a_" if event["task"] == 1 else "b_") + \
                   ("stale_run" if event["record"] == "run" else event["record"] + "_stale")
            need(name != expected_probe, "valid rewrite bypasses the pinned corruption")
        task, address, value, record, visit = _probe_spec(state, name, corrupt)
        need(event.get("masked") is True and state.mode == "EL1h" and state.masked,
             "probe is outside a masked adapter")
        need(type(event.get("task")) is int and event["task"] == task,
             "probe has wrong task identity")
        need(integer(event.get("address"), "probe address") == address and
             integer(event.get("value"), "probe value") == value, "probe changed an unauthorized field/value")
        changed = replace(state, probe_visits=put(state.probe_visits, visit, True))
        if not corrupt:
            return changed
        # Retain the valid logical ownership snapshot, with this exact physical
        # corruption recorded separately. It cannot authorize another action.
        return replace(changed, injected_probe=expected_probe, probe_address=address, probe_value=value)
    if kind == "report":
        need(expected_probe == "none", "success bypasses a pinned rejection probe")
        need(state.current == 0 and state.step == 4 and state.irq == "idle",
             "success precedes complete dispatch/IRQ retirement")
        need(state.acknowledges == state.completions == (1, 1), "success requires exactly two IRQ cycles")
        need(all(t.phase == DONE and t.stage == "done" and _records_consumed(t) for t in state.tasks),
             "success abandons a task or record")
        return replace(state, terminal="returned")
    need(kind != "reject", "unexplained terminal rejection")
    task = integer(event.get("task"), "task", 1, 2)
    need(state.current == task and state.tasks[task - 1].phase == RUNNING,
         "lifecycle event lacks the current task's unique dispatch authority")
    t = state.tasks[task - 1]
    changed = state
    if kind == "user_launch":
        need(t.stage == "selected_fresh" and state.mode == "EL1h", "user launch is not a fresh selection")
        t = replace(t, stage="user_live")
        changed = replace(state, mode="EL0", masked=False)
    elif kind == "user_publish":
        need(t.stage == "user_live" and state.mode == "EL0" and t.user.phase == EMPTY,
             "user capture overwrites a retained context")
        t = replace(t, stage="user_saved", user=replace(t.user, phase=PENDING))
        changed = replace(state, mode="EL1h", masked=True)
    elif kind == "kernel_enter":
        need(t.stage == "user_saved" and t.user.phase == PENDING and t.kernel.entered == 0,
             "fresh KernelEnter lacks pending user state or repeats entry")
        t = replace(t, stage="kernel_live", kernel=replace(t.kernel, entered=1))
        changed = replace(state, mode="EL1t", masked=True)
    elif kind == "irq_ack":
        need(t.stage == "kernel_live" and state.mode == "EL1t" and state.irq == "idle",
             "IRQ acknowledgement is not at the admitted kernel boundary")
        need(type(event.get("irq_id")) is int and event["irq_id"] == 30,
             "acknowledgement lost actual IAR identity")
        need(state.acknowledges[task - 1] == 0, "duplicate task IRQ acknowledgement")
        changed = replace(state, irq="acknowledged", irq_owner=task, mode="EL1h", masked=True,
                          acknowledges=put(state.acknowledges, task - 1, 1))
    elif kind in ("timer_disable", "timer_quiescent", "irq_eoi", "irq_complete"):
        predecessor = {"timer_disable": "acknowledged", "timer_quiescent": "disabled",
                       "irq_eoi": "quiescent", "irq_complete": "eoi"}[kind]
        successor = {"timer_disable": "disabled", "timer_quiescent": "quiescent",
                     "irq_eoi": "eoi", "irq_complete": "idle"}[kind]
        need(state.irq_owner == task and state.irq == predecessor and state.mode == "EL1h",
             "IRQ disable/readback/EOI completion is out of order or has wrong owner")
        if kind == "irq_eoi":
            need(type(event.get("irq_id")) is int and event["irq_id"] == 30,
                 "EOI does not match acknowledged interrupt")
        changed = replace(state, irq=successor)
        if kind == "irq_complete":
            need(state.completions[task - 1] == 0, "duplicate IRQ completion")
            changed = replace(changed, irq_owner=0, completions=put(state.completions, task - 1, 1))
    elif kind == "kernel_publish":
        need(t.stage == "kernel_live" and t.user.phase == PENDING and t.kernel.phase == EMPTY,
             "kernel publication overwrites a record or loses user state")
        need(state.mode == "EL1h" and state.irq == "idle" and state.completions[task - 1] == 1,
             "kernel publication precedes completed source disable/EOI")
        t = replace(t, stage="kernel_saved", kernel=replace(t.kernel, phase=PENDING))
    elif kind == "kernel_consume":
        need(t.stage == "selected_resume" and t.kernel.phase == PENDING and
             t.kernel.token == t.kernel.generation and t.kernel.count == 0 and t.user.phase == PENDING,
             "kernel consume lacks its one pending record token")
        need(state.probe_visits[task + 1], "kernel consume bypasses its exact diagnostic store")
        t = replace(t, stage="kernel_consumed", kernel=replace(t.kernel, token=0, phase=CONSUMED, count=1))
    elif kind == "kernel_resume":
        need(t.stage == "kernel_consumed" and t.kernel.phase == CONSUMED and t.user.phase == PENDING,
             "kernel ERET lacks consumed kernel token and retained user context")
        t = replace(t, stage="kernel_resumed")
        changed = replace(state, mode="EL1t", masked=False)
    elif kind == "kernel_return":
        need(t.stage == "kernel_resumed" and state.mode == "EL1t" and t.kernel.phase == CONSUMED,
             "kernel return adapter lacks resumed kernel execution")
        t = replace(t, stage="kernel_returned")
        changed = replace(state, mode="EL1h", masked=True)
    elif kind == "user_consume":
        need(t.stage == "kernel_returned" and t.kernel.phase == CONSUMED and
             t.user.phase == PENDING and t.user.token == t.user.generation and t.user.count == 0,
             "user consume lacks kernel completion or pending user token")
        need(state.probe_visits[task + 3], "user consume bypasses its exact diagnostic store")
        t = replace(t, stage="user_consumed", user=replace(t.user, token=0, phase=CONSUMED, count=1))
        changed = replace(state, mode="EL1h", masked=True)
    elif kind == "user_resume":
        need(t.stage == "user_consumed" and _records_consumed(t),
             "user ERET loses a pending record")
        t = replace(t, stage="user_resumed")
        changed = replace(state, mode="EL0", masked=False)
    elif kind == "complete_svc":
        need(t.stage == "user_resumed" and state.mode == "EL0" and _records_consumed(t),
             "completion SVC has wrong origin or retained context")
        t = replace(t, stage="complete")
        changed = replace(state, mode="EL1h", masked=True)
    else:
        raise ModelViolation(f"unmodeled lifecycle event {kind}")
    return replace(changed, tasks=put(changed.tasks, task - 1, t))


def violations(state: State) -> list[str]:
    """Independent representation invariants, including transfer prefixes."""
    bad = []
    if state.current not in (0, 1, 2) or not 0 <= state.step <= 4:
        bad.append("CPUDispatchFields")
    if state.active is not None:
        active = state.active
        if not (state.masked and state.mode == "EL1h" and
                state.transfer == (active.kind << 8) | active.task):
            bad.append("MaskedTransferAuthority")
        replay = replace(state, tasks=active.before_tasks, current=active.before_current,
                         step=active.before_step)
        for address, value in active.writes[:active.completed]:
            replay = _update_metadata(replay, address, value)
        if (state.tasks, state.current, state.step) != (replay.tasks, replay.current, replay.step):
            bad.append("ExactTransferStorePrefix")
    else:
        if state.transfer != 0:
            bad.append("NoOrphanTransfer")
        running = [i for i, t in enumerate(state.tasks, 1) if t.phase == RUNNING]
        if running != ([] if state.current == 0 else [state.current]):
            bad.append("UniqueCurrentRunToken")
        for i, task in enumerate(state.tasks, 1):
            initial = state.generation + i - 1
            if task.phase == READY:
                expected = (initial, initial, 0)
            elif task.phase == SUSPENDED:
                expected = (initial + 1, initial + 1, 1)
            elif task.phase == DONE:
                expected = (initial + 1, 0, 2)
            elif task.phase == RUNNING and task.count in (1, 2):
                expected = (initial + task.count - 1, 0, task.count)
            else:
                bad.append("DispatchPhaseDomain")
                continue
            if (task.epoch, task.token, task.count) != expected:
                bad.append("DispatchTokenConservation")
            if task.phase == SUSPENDED and not (task.user.phase == task.kernel.phase == PENDING):
                bad.append("SuspensionRetainsBothRecords")
            if task.phase == DONE and not _records_consumed(task):
                bad.append("NoAbandonedRecord")
    for i, task in enumerate(state.tasks, 1):
        if task.stack_identity != i:
            bad.append("DisjointTaskStackIdentity")
        for name, record in (("user", task.user), ("kernel", task.kernel)):
            if record.identity != (i, name) or record.generation != state.generation + i - 1:
                bad.append("DisjointRecordIdentity")
            if record.phase in (EMPTY, PENDING):
                if record.token != record.generation or record.count != 0:
                    bad.append("PendingRecordToken")
            elif record.phase == CONSUMED:
                if record.token != 0 or record.count != 1:
                    bad.append("ConsumedRecordToken")
            else:
                bad.append("RecordPhaseDomain")
            if record.entered not in (0, 1) or (name == "user" and record.entered != 0):
                bad.append("FreshKernelEnterOnce")
        if state.completions[i - 1] > state.acknowledges[i - 1] or \
                state.acknowledges[i - 1] not in (0, 1) or state.completions[i - 1] not in (0, 1):
            bad.append("IRQCycleBound")
    if state.irq != "idle" and (state.current != state.irq_owner or not state.masked):
        bad.append("IRQRetainsCurrentOwner")
    if state.terminal and (state.active is not None or state.irq != "idle"):
        bad.append("TerminalRetainsNoActiveAdapterOrIRQ")
    return sorted(set(bad))


def state_summary(state: State) -> dict:
    tasks = [dict(task=i, phase=t.phase, epoch=t.epoch, token=t.token,
                  count=t.count, stage=t.stage, user=asdict(t.user), kernel=asdict(t.kernel))
             for i, t in enumerate(state.tasks, 1)]
    if state.injected_probe != "none":
        task = 1 if state.injected_probe.startswith("a_") else 2
        if state.injected_probe.endswith("stale_run"):
            tasks[task - 1]["token"] = state.probe_value
        else:
            record = "kernel" if "kernel" in state.injected_probe else "user"
            tasks[task - 1][record]["token"] = state.probe_value
    return dict(current=state.current, transfer=state.transfer, step=state.step,
                mode=state.mode, masked=state.masked, terminal=state.terminal,
                irq=state.irq, acknowledges=list(state.acknowledges),
                completions=list(state.completions), injected_probe=state.injected_probe,
                probe_visits=list(state.probe_visits), tasks=tasks)


class DispatchModel:
    """Incremental validator for an independently extracted native event trace."""

    def __init__(self, generation: int = 7, probe: str = "none"):
        need(type(probe) is str and probe in PROBES, "unknown pinned probe")
        self.state = initial_state(generation)
        self.probe = probe
        self.events: list[dict] = []

    def observe(self, event: dict) -> dict:
        changed = transition(self.state, event, self.probe)
        bad = violations(changed)
        need(not bad, "representation invariants: " + ", ".join(bad))
        self.state = changed
        self.events.append(dict(event))
        return state_summary(changed)

    def summary(self) -> dict:
        return dict(accepted=bool(self.state.terminal), complete=bool(self.state.terminal),
                    safety_pass=not violations(self.state), event_count=len(self.events),
                    events=list(self.events), final=state_summary(self.state),
                    probe=self.probe, generation=self.state.generation)


def verify_events(events: Iterable[dict], generation: int = 7, probe: str = "none") -> dict:
    model = DispatchModel(generation, probe)
    try:
        for event in events:
            model.observe(event)
        need(bool(model.state.terminal), "incomplete dispatch trace")
    except (ModelViolation, TypeError) as exc:
        out = model.summary()
        out.update(accepted=False, complete=False, reasons=[str(exc)], rejected_event=len(model.events))
        return out
    return model.summary()


def _store_event(address: int, value: int) -> dict:
    return dict(kind="store", address=address, value=value, masked=True)


def _probe_event(state: State, name: str, corrupt: bool) -> dict:
    task, address, value, record, visit = _probe_spec(state, name, corrupt)
    if corrupt:
        return dict(kind="probe", name=name, task=task, address=address, value=value, masked=True)
    return dict(kind="probe_store", task=task, record=record, address=address, value=value, masked=True)


def enabled_events(state: State, probe: str = "none") -> list[dict]:
    """All enabled events of this intentionally closed finite schedule.

    There is no scheduling nondeterminism after the interface/probe is pinned.
    Exposing a successor relation makes every intermediate store reachable and
    permits exhaustive prefix/dead-end checks without pretending to model SMP.
    """
    if state.terminal:
        return []
    if state.injected_probe != "none":
        return [dict(kind="reject")]
    if state.active:
        return [_store_event(*state.active.writes[state.active.completed])]
    for name in PROBES[1:]:
        try:
            return [_probe_event(state, name, name == probe)]
        except ModelViolation:
            pass
    if state.current == 0:
        if state.step == 4:
            return [dict(kind="report")]
        task, kind = ((1, FRESH), (2, FRESH), (1, RESUME), (2, RESUME))[state.step]
        return [_store_event(TRANSFER, (kind << 8) | task)]
    task = state.current
    t = state.tasks[task - 1]
    if state.irq != "idle":
        kind = {"acknowledged": "timer_disable", "disabled": "timer_quiescent",
                "quiescent": "irq_eoi", "eoi": "irq_complete"}[state.irq]
    else:
        kind = {"selected_fresh": "user_launch", "user_live": "user_publish",
                "user_saved": "kernel_enter", "kernel_live": "kernel_publish" if state.completions[task - 1] else "irq_ack",
                "kernel_saved": "suspend", "selected_resume": "kernel_consume",
                "kernel_consumed": "kernel_resume", "kernel_resumed": "kernel_return",
                "kernel_returned": "user_consume",
                "user_consumed": "user_resume", "user_resumed": "complete_svc",
                "complete": "finish"}[t.stage]
    if kind in ("suspend", "finish"):
        return [_store_event(TRANSFER, ((SUSPEND if kind == "suspend" else FINISH) << 8) | task)]
    event = dict(kind=kind, task=task)
    if kind in ("irq_ack", "irq_eoi"):
        event["irq_id"] = 30
    return [event]


def successful_events(generation: int = 7, probe: str = "none") -> list[dict]:
    """Canonical protocol events, including admitted terminal probe paths."""
    model = DispatchModel(generation, probe)
    for _ in range(256):
        events = enabled_events(model.state, probe)
        if not events:
            need(bool(model.state.terminal), "closed protocol dead-ended")
            return model.events
        need(len(events) == 1, "canonical event trace is ambiguous")
        model.observe(events[0])
    raise ModelViolation("closed protocol exceeded 256 events")


def _mutated_events(events: list[dict], variant: str) -> list[dict]:
    events = [dict(e) for e in events]
    if variant == "duplicate_current":
        index = next(i for i, e in enumerate(events) if e.get("address") == CURRENT and e.get("value") == 1)
        events[index]["value"] = 2
    elif variant == "wrong_task_publish":
        index = next(i for i, e in enumerate(events) if e["kind"] == "user_publish")
        events[index]["task"] = 2
    elif variant == "skip_eoi":
        index = next(i for i, e in enumerate(events) if e["kind"] == "irq_eoi")
        del events[index]
    elif variant == "reuse_consumed":
        index = next(i for i, e in enumerate(events) if e["kind"] == "kernel_consume")
        events.insert(index + 1, dict(events[index]))
    elif variant == "premature_done":
        index = next(i for i, e in enumerate(events) if e.get("address") == TASK_BASE[1] and e.get("value") == SUSPENDED)
        events[index]["value"] = DONE
    elif variant == "wrong_epoch":
        index = next(i for i, e in enumerate(events) if e.get("address") == TASK_BASE[1] + 8)
        events[index]["value"] -= 1
    elif variant == "unmasked_transfer":
        events[0]["masked"] = False
    elif variant == "skip_store":
        del events[1]
    elif variant == "nested_transfer":
        events.insert(1, dict(events[0]))
    else:
        need(variant == "fixed", "unknown negative-control variant")
    return events


def explore(variant: str = "fixed", generation: int = 7, probe: str = "none",
            max_states: int = 4096) -> dict:
    """Exhaustive BFS for the pinned schedule, or a rejected event mutation."""
    need(variant in VARIANTS, "unknown exploration variant")
    integer(max_states, "max_states", 1, 1000000)
    if variant != "fixed":
        events = _mutated_events(successful_events(generation), variant)
        result = verify_events(events, generation)
        return dict(variant=variant, generation=generation, probe="none",
                    mutation_rejected=not result["accepted"],
                    rejection_event=result.get("rejected_event"), reasons=result.get("reasons", []),
                    scope="negative event control; not an accepted unsafe native binary")
    need(probe in PROBES, "unknown exploration probe")
    initial = initial_state(generation)
    queue = deque([initial])
    depth = {initial: 0}
    parents = {initial: (None, None)}
    edges: dict[State, list[State]] = {}
    action_counts: Counter = Counter()
    bad_states = []
    dead_states = []
    while queue:
        state = queue.popleft()
        bad = violations(state)
        if bad:
            bad_states.append((state, bad))
            edges[state] = []
            continue
        successors = []
        for event in enabled_events(state, probe):
            successor = transition(state, event, probe)
            successors.append(successor)
            action_counts[event["kind"]] += 1
            if successor not in depth:
                need(len(depth) < max_states, "state budget exhausted; exploration incomplete")
                depth[successor] = depth[state] + 1
                parents[successor] = (state, event)
                queue.append(successor)
        edges[state] = successors
        if not successors and not state.terminal:
            dead_states.append(state)
    goals = [s for s in depth if s.terminal == ("returned" if probe == "none" else "rejected")]
    reverse = {s: [] for s in depth}
    for state, successors in edges.items():
        for successor in successors:
            reverse[successor].append(state)
    can_finish = set(goals)
    queue = deque(goals)
    while queue:
        for predecessor in reverse[queue.popleft()]:
            if predecessor not in can_finish:
                can_finish.add(predecessor)
                queue.append(predecessor)
    result = dict(variant=variant, generation=generation, probe=probe,
                  cpus=1, tasks=2, states=len(depth), transitions=sum(map(len, edges.values())),
                  max_depth=max(depth.values()), terminal_states=len(goals),
                  deadlock_states=len(dead_states), states_without_completion_path=len(depth) - len(can_finish),
                  safety_pass=not bad_states, exploration_complete=True,
                  action_counts=dict(sorted(action_counts.items())),
                  scope="closed A-fresh/B-fresh/A-resume/B-resume schedule; no arbitrary preemption or SMP")
    if goals:
        goal = goals[0]
        trace = []
        state = goal
        while parents[state][0] is not None:
            previous, event = parents[state]
            trace.append(event)
            state = previous
        trace.reverse()
        result.update(events=trace, final=state_summary(goal))
    if bad_states:
        result["violations"] = bad_states[0][1]
    return result


def run_suite() -> dict:
    reports = [explore(generation=g, probe=p) for g in (1, 7, 65533) for p in PROBES]
    controls = [explore(variant=v) for v in VARIANTS[1:]]
    passed = all(r["safety_pass"] and r["deadlock_states"] == 0 and
                 r["states_without_completion_path"] == 0 for r in reports)
    passed = passed and all(c["mutation_rejected"] for c in controls)
    return dict(model="VEYRA-R10-closed-dispatch-1", passed=passed,
                reports=reports, negative_controls=controls)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run_suite()
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(json.dumps(dict(model=result["model"], passed=result["passed"],
                         profiles=len(result["reports"]), negative_controls=len(result["negative_controls"]),
                         fixed_states=result["reports"][7]["states"],
                         fixed_transitions=result["reports"][7]["transitions"]), sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
