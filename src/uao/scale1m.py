"""Owner scale directive stages S1..S4 (see docs/SCALE_DIRECTIVE_1M.md).

Owner clarification (2026-12-28), superseding the first
formulation's fan-out reading: each agent works on a different
task and each tool works on a different task, all at the same
time -- not one agent fanning out over a thousand tools.  The
assignment is therefore a matrix: 1000 distinct agents x
1000 distinct tools, every (agent, tool) cell its own task
with its own gateway call, delegation, idempotency key and
audit events.  S1 = 1 task per agent (1000 concurrent calls),
S2 = 10 (10,000), S3 = 100 (100,000), S4 = 1000 (1,000,000).

Execution model: batch reservation through the gateway (one
store transaction per chunk, every invariant checked per
call), then asyncio dispatch of wait handlers, then batch
outcome recording.  Concurrency numbers come from the
independent ConcurrencyProbe wrapping the handlers.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import time
from typing import Any

from .adapters import (AdapterCatalog, AdapterSpec,
                       AsyncCallableAdapter, CallableAdapter)
from .concurrency import ConcurrencyProbe, environment_spec
from .errors import PolicyDenied
from .gateway import GatewayResult, _CallOutcome, _PreparedCall
from .kernel import Kernel
from .models import Identity, ContextPack
from .storage import SQLiteStore

STAGES = {
    "S1": {"agents": 1000, "tools": 1000, "tasks_per_agent": 1},
    "S2": {"agents": 1000, "tools": 1000, "tasks_per_agent": 10},
    "S3": {"agents": 1000, "tools": 1000, "tasks_per_agent": 100},
    "S4": {"agents": 1000, "tools": 1000, "tasks_per_agent": 1000},
}


def _percentile(values: list[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1,
                max(0, int(round(percent / 100 * len(ordered))) - 1))
    return round(ordered[index], 3)


def build_assignments(agents: int, tools: int,
                      tasks_per_agent: int) -> list[dict[str, Any]]:
    """Matrix assignments: every task distinct, every agent on
    distinct tasks, every tool on distinct tasks."""
    assignments = []
    for agent in range(agents):
        for slot in range(tasks_per_agent):
            tool = (agent + slot) % tools
            assignments.append({
                "task_id": f"task-a{agent:04d}-s{slot:04d}",
                "agent_id": f"agent-{agent:04d}",
                "agent_index": agent,
                "tool_id": f"scale1m.tool-{tool:04d}",
                "tool_index": tool,
            })
    return assignments


async def _run_stage_async(
        *, agents: int, tools: int, tasks_per_agent: int,
        hold_seconds: float, failure_every: int,
        state_path: str | None, chunk: int,
        budget_per_agent: int | None,
        negative_calls: int,
        effect_log_path: str | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    own_dir = None
    if state_path is None:
        own_dir = tempfile.mkdtemp(prefix="uao-scale1m-")
        state_path = os.path.join(own_dir, "state.db")
    store = SQLiteStore(state_path)
    kernel = Kernel(store, simulated=True)
    catalog = AdapterCatalog(kernel.registry, kernel.gateway,
                             simulated=True)
    probe = ConcurrencyProbe()
    injected = {"count": 0}

    def make_handler(tool_index: int):
        async def handler(arguments: dict[str, Any]) -> dict[str, Any]:
            if effect_log_path:
                with open(effect_log_path, "a", encoding="utf-8") as fh:
                    fh.write(
                        f"{tool_index}:{arguments.get('value')}\n")
            await asyncio.sleep(hold_seconds)
            if arguments.get("inject_failure"):
                injected["count"] += 1
                raise RuntimeError("injected failure")
            return {"tool": tool_index, "value": arguments.get("value")}
        return probe.wrap_async(handler)

    register_started = time.perf_counter()
    with store.transaction():
        for index in range(agents):
            cid = f"scale1m.agent-{index:04d}"
            catalog.register(CallableAdapter(
                AdapterSpec(component_id=cid, kind="agent",
                            name=f"Agent {index}",
                            operation_id="run_task",
                            capability="agent.task"),
                lambda arguments: {"ok": True}))
        for index in range(tools):
            cid = f"scale1m.tool-{index:04d}"
            catalog.register(AsyncCallableAdapter(
                AdapterSpec(component_id=cid, kind="tool",
                            name=f"Tool {index}",
                            operation_id="execute",
                            capability="tool.execute"),
                make_handler(index)))
    register_seconds = time.perf_counter() - register_started

    owner = Identity(id="scale1m-owner", kind="user")
    operations = frozenset(
        f"scale1m.tool-{i:04d}:execute" for i in range(tools))
    budget = (tasks_per_agent if budget_per_agent is None
              else budget_per_agent)
    grants = []
    actors = []
    contexts = []
    with store.transaction():
        for index in range(agents):
            grants.append(kernel.authority.issue_root(
                issuer=owner, subject=f"agent-{index:04d}",
                operations=operations, resources=("none",),
                max_calls=budget + negative_calls,
                budget_units=budget, ttl_seconds=86400))
            actors.append(Identity(id=f"agent-{index:04d}", kind="agent"))
            contexts.append(ContextPack(
                id=f"scale1m-ctx-{index:04d}", goal="scale stage",
                allowed_operations=operations,
                allowed_resources=("none",),
                policy_profile="approved_write"))

    assignments = build_assignments(agents, tools, tasks_per_agent)
    calls = []
    for position, assignment in enumerate(assignments):
        agent = assignment["agent_index"]
        calls.append({
            "actor": actors[agent], "context": contexts[agent],
            "grant": grants[agent],
            "component_id": assignment["tool_id"],
            "operation_id": "execute",
            "arguments": {
                "value": position,
                "inject_failure": bool(
                    failure_every
                    and position % failure_every == failure_every - 1),
            },
            "resource": None,
            "idempotency_key": f"scale1m-{assignment['task_id']}",
            "task_id": assignment["task_id"],
            "plan_id": "scale1m-stage",
        })
    audit_before = len(kernel.audit.events)
    loop = asyncio.get_running_loop()

    prepare_started = time.perf_counter()
    prepared: list[_PreparedCall] = []
    prepare_errors: list[BaseException] = []
    for offset in range(0, len(calls), chunk):
        batch = calls[offset:offset + chunk]
        entries = await loop.run_in_executor(
            None, kernel.gateway.prepare_many, batch)
        for entry in entries:
            if isinstance(entry, _PreparedCall):
                prepared.append(entry)
            elif isinstance(entry, GatewayResult):
                prepare_errors.append(
                    PolicyDenied(f"unexpected replay {entry.attempt_id}"))
            else:
                prepare_errors.append(entry)
    prepare_seconds = time.perf_counter() - prepare_started

    # Negative calls inside the batch window: an operation the
    # grant/context do not allow must be refused, never run.
    negative_refused = 0
    if negative_calls:
        bad = []
        for index in range(negative_calls):
            bad.append({
                "actor": actors[0], "context": contexts[0],
                "grant": grants[0],
                "component_id": "scale1m.tool-0000",
                "operation_id": "execute",
                "arguments": {"value": -1},
                "resource": "tasks/evil",
                "idempotency_key": f"scale1m-negative-{index}",
                "task_id": f"task-negative-{index}",
                "plan_id": "scale1m-stage",
            })
        entries = await loop.run_in_executor(
            None, kernel.gateway.prepare_many, bad)
        negative_refused = sum(
            1 for entry in entries if isinstance(entry, BaseException))

    dispatch_started = time.perf_counter()
    probe.start()
    for _ in assignments:
        probe.task_started()

    call_latencies: list[float] = []
    cpu_started = time.process_time()

    async def dispatch_one(call: _PreparedCall) -> _CallOutcome:
        probe.call_started()
        began = time.perf_counter()
        try:
            return await kernel.gateway._dispatch_prepared_async(call)
        finally:
            call_latencies.append(time.perf_counter() - began)
            probe.call_finished()
            probe.task_finished()

    outcomes = await asyncio.gather(
        *(dispatch_one(call) for call in prepared))
    probe_report = probe.stop()
    dispatch_seconds = time.perf_counter() - dispatch_started

    latencies = call_latencies
    finish_started = time.perf_counter()
    finish_results: list[Any] = []
    for offset in range(0, len(outcomes), chunk):
        batch = list(outcomes[offset:offset + chunk])
        finish_results.extend(await loop.run_in_executor(
            None, kernel.gateway.finish_many, batch))
    finish_seconds = time.perf_counter() - finish_started

    succeeded = sum(1 for r in finish_results
                    if isinstance(r, GatewayResult)
                    and r.status == "succeeded")
    failed = sum(1 for o in outcomes if o.status == "failed")
    unknown = sum(1 for o in outcomes if o.status == "unknown_outcome")
    audit_after = len(kernel.audit.events)
    intent_subjects = [
        event.subject for event in kernel.audit.events[audit_before:]
        if event.event_type == "tool_call.intent_recorded"]
    report = {
        "kind": "uao_scale1m_stage",
        "agents": agents, "tools": tools,
        "tasks_per_agent": tasks_per_agent,
        "tasks": len(assignments),
        "calls_prepared": len(prepared),
        "prepare_refused": len(prepare_errors),
        "prepare_refusal_reasons": sorted(
            {str(e)[:120] for e in prepare_errors})[:5],
        "succeeded": succeeded, "failed": failed,
        "unknown_outcome": unknown,
        "injected_failures_observed": injected["count"],
        "negative_calls": negative_calls,
        "negative_refused": negative_refused,
        "distinct_tools_in_audit": len(set(intent_subjects)),
        "intent_events": len(intent_subjects),
        "audit_events_before": audit_before,
        "audit_events_after": audit_after,
        "audit_delta": audit_after - audit_before,
        "audit_expected_delta": (
            2 * len(prepared) + len(prepare_errors) + negative_refused),
        "audit_chain_valid": kernel.audit.verify(),
        "effects": probe_report["effects"],
        "handler_kind": "asyncio wait (sleep), hold_seconds="
                        f"{hold_seconds}",
        "hold_seconds": hold_seconds,
        "probe": probe_report,
        "register_seconds": round(register_seconds, 3),
        "prepare_seconds": round(prepare_seconds, 3),
        "prepare_calls_per_second": round(
            len(calls) / prepare_seconds, 1) if prepare_seconds else None,
        "dispatch_seconds": round(dispatch_seconds, 3),
        "finish_seconds": round(finish_seconds, 3),
        "batch_seconds": round(time.perf_counter() - started, 3),
        "call_latency_seconds": {
            "p50": _percentile(latencies, 50),
            "p95": _percentile(latencies, 95),
            "p99": _percentile(latencies, 99)},
        "cpu_seconds": round(time.process_time() - cpu_started, 3),
        "state_path": state_path,
        "state_db_bytes": (os.path.getsize(state_path)
                           if os.path.exists(state_path) else None),
        "environment": environment_spec(),
        "scope_ar": (
            "مرحلة محلية على مضيف واحد بحالة محاكاة موسومة؛ "
            "المعالجات انتظار asyncio، وكل استدعاء عبر البوابة "
            "بهوية وكيل ومنحة وسياق ومنع تكرار وتدقيق. "
            "ليس إنتاجًا موزعًا."),
    }
    store.close()
    return report


def run_stage(*, agents: int = 1000, tools: int = 1000,
              tasks_per_agent: int = 1, hold_seconds: float = 10.0,
              failure_every: int = 0, state_path: str | None = None,
              chunk: int = 5000, budget_per_agent: int | None = None,
              negative_calls: int = 0,
              effect_log_path: str | None = None) -> dict[str, Any]:
    for label, value, cap in (
            ("agents", agents, 100000), ("tools", tools, 100000),
            ("tasks_per_agent", tasks_per_agent, 100000),
            ("chunk", chunk, 1000000)):
        if isinstance(value, bool) or not isinstance(value, int) \
                or not 1 <= value <= cap:
            raise ValueError(f"{label} out of range")
    if hold_seconds < 0:
        raise ValueError("hold_seconds must be >= 0")
    return asyncio.run(_run_stage_async(
        agents=agents, tools=tools,
        tasks_per_agent=tasks_per_agent, hold_seconds=hold_seconds,
        failure_every=failure_every, state_path=state_path,
        chunk=chunk, budget_per_agent=budget_per_agent,
        negative_calls=negative_calls,
        effect_log_path=effect_log_path))
