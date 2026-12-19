"""Explicit-scope local scale proof.

Registers, approves, and enables 1000 agent components and 1000 tool
components (plus a mix of other kinds) in the real registry, discovers a
small allowed shortlist per task instead of loading everything, and runs a
concurrent task batch through the gateway with injected failures.

Scope honesty: this is a single-process local proof.  It distinguishes
registered / approved / enabled / active / concurrent and does not claim
distributed production, multi-writer state, or provider capacity.
"""

from __future__ import annotations

import resource as resource_module
import threading
import time
from typing import Any

from .adapters import AdapterCatalog, AdapterSpec, CallableAdapter
from .gateway import ToolGateway
from .kernel import Kernel
from .models import Identity, LifecycleState, SideEffect
from .orchestrator import Orchestrator, Plan, PlanTask
from .registry import CapabilityRegistry
from .security import ApprovalStore, AuditLog, DelegationAuthority

OTHER_KINDS = (
    "model", "library", "algorithm", "workflow", "data_source",
    "service", "api", "human", "team", "company",
)


def _percentile(values: list[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(percent / 100 * len(ordered))) - 1))
    return ordered[index]


def _simulated_client(kernel, catalog):
    """Explicit simulated in-process client for this local proof."""
    import types
    import warnings
    from .kernel_host import HostedSystem, InProcessKernelClient
    host = HostedSystem("universal-reference", kernel,
                        types.SimpleNamespace(catalog=catalog), None)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return InProcessKernelClient(host)

def run_scale_test(
    *,
    agents: int = 1000,
    tools: int = 1000,
    others_per_kind: int = 10,
    tasks: int = 500,
    concurrency: int = 32,
    failure_every: int = 10,
) -> dict[str, Any]:
    bounds = {
        "agents": (agents, 5000), "tools": (tools, 5000),
        "others_per_kind": (others_per_kind, 100), "tasks": (tasks, 10000),
        "concurrency": (concurrency, 64),
    }
    for label, (value, cap) in bounds.items():
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= cap or (label != "others_per_kind" and value < 1):
            raise ValueError(f"{label} out of range")
    if agents + tools + others_per_kind * len(OTHER_KINDS) > 20000:
        raise ValueError("total scale components exceed cap")
    if isinstance(failure_every, bool) or not isinstance(failure_every, int) or not 0 <= failure_every <= 10000:
        raise ValueError("failure_every out of range")
    started = time.perf_counter()
    kernel = Kernel(simulated=True)
    registry = kernel.registry
    approvals = kernel.approvals
    audit = kernel.audit
    gateway = kernel.gateway
    catalog = AdapterCatalog(registry, gateway, simulated=True)
    owner = Identity(id="scale-owner", kind="user")
    actor = Identity(id="scale-orchestrator", kind="agent")
    authority = kernel.authority
    orchestrator = Orchestrator(kernel_client=_simulated_client(kernel, catalog), registry=registry, catalog=catalog,
        owner=owner,
        actor=actor,
    )

    calls: dict[str, int] = {}
    calls_lock = threading.Lock()

    def make_handler(key: str, fail: bool):
        def handler(arguments: dict[str, Any]) -> dict[str, Any]:
            with calls_lock:
                calls[key] = calls.get(key, 0) + 1
            if fail and arguments.get("inject_failure"):
                raise RuntimeError("injected failure")
            return {"component": key, "value": arguments.get("value", 1)}

        return handler

    register_started = time.perf_counter()
    for index in range(agents):
        cid = f"scale.agent-{index:04d}"
        catalog.register(
            CallableAdapter(
                AdapterSpec(
                    component_id=cid, kind="agent", name=f"Agent {index}",
                    operation_id="run_task", capability="agent.task",
                    quality=0.5 + (index % 50) / 100.0,
                    cost_units=1.0 + (index % 5),
                ),
                make_handler(cid, fail=False),
            )
        )
    for index in range(tools):
        cid = f"scale.tool-{index:04d}"
        catalog.register(
            CallableAdapter(
                AdapterSpec(
                    component_id=cid, kind="tool", name=f"Tool {index}",
                    operation_id="execute", capability="tool.execute",
                    quality=0.5 + (index % 50) / 100.0,
                    cost_units=1.0 + (index % 5),
                ),
                make_handler(cid, fail=True),
            )
        )
    for kind in OTHER_KINDS:
        for index in range(others_per_kind):
            cid = f"scale.{kind}-{index:02d}"
            catalog.register(
                CallableAdapter(
                    AdapterSpec(
                        component_id=cid, kind=kind, name=f"{kind} {index}",
                        operation_id="execute", capability=f"{kind}.execute",
                    ),
                    make_handler(cid, fail=False),
                )
            )
    register_ms = (time.perf_counter() - register_started) * 1000

    counts = registry.counts()
    by_state = counts["components_by_state"]  # type: ignore[assignment]
    registered = int(counts["components"])  # type: ignore[arg-type]
    enabled = int(by_state.get(LifecycleState.ENABLED.value, 0))  # type: ignore[attr-defined]
    # Every enabled component passed APPROVED in its recorded history.
    approved = sum(
        1
        for component in registry.components.values()
        if any(event["to"] == LifecycleState.APPROVED.value for event in component.lifecycle_events)
    )

    # Discovery proof: shortlist stays small against the full registry.
    shortlist = catalog.select("tool.execute", shortlist=5)
    agent_shortlist = catalog.select("agent.task", shortlist=5)

    plan_tasks = []
    for index in range(tasks):
        capability = "agent.task" if index % 2 == 0 else "tool.execute"
        plan_tasks.append(
            PlanTask(
                id=f"task-{index:04d}",
                capability=capability,
                arguments={
                    "value": index,
                    "inject_failure": bool(failure_every and index % failure_every == 9),
                },
                resource=f"tasks/scale-{index}",
                retries=1,
            )
        )
    plan = Plan(
        id="scale-plan",
        goal="local scale proof batch",
        tasks=tuple(plan_tasks),
        max_parallel=concurrency,
    )
    orchestrator.submit(plan)
    run_started = time.perf_counter()
    status = orchestrator.run(plan.id)
    run_ms = (time.perf_counter() - run_started) * 1000

    task_states = status["tasks"]
    succeeded = sum(1 for t in task_states if t["status"] == "succeeded")
    failed = sum(1 for t in task_states if t["status"] == "failed")
    active_components = {
        t["selected_operation"].partition(":")[0]
        for t in task_states
        if t["selected_operation"]
    }
    latencies = [
        state.latency_ms
        for state in orchestrator.states.values()
        if state.plan_id == plan.id and state.latency_ms
    ]
    injected = sum(
        1 for index in range(tasks) if failure_every and index % failure_every == 9
    )
    rss_kb = resource_module.getrusage(resource_module.RUSAGE_SELF).ru_maxrss
    total_ms = (time.perf_counter() - started) * 1000
    return {
        "kind": "uao_local_scale_proof",
        "scope_ar": (
            "إثبات حجم محلي في عملية واحدة: تسجيل واعتماد وتفعيل حقيقي في السجل، "
            "واكتشاف مجموعة صغيرة، وتنفيذ متزامن عبر البوابة. ليس إنتاجًا موزعًا "
            "ولا كتابة متعددة العمليات ولا قدرة مزود خارجي."
        ),
        "registered_components": registered,
        "registered_agents": int(counts["agents"]),  # type: ignore[arg-type]
        "registered_tools": int(counts["tools"]),  # type: ignore[arg-type]
        "components_by_kind": counts["components_by_kind"],
        "approved_components": approved,
        # Honest split (P11): scale approval is single-actor bootstrap
        # promotion, not distinct-human inbox approval.
        "approved_via_bootstrap": approved,
        "approved_by_distinct_humans": 0,
        "enabled_components": enabled,
        "active_components": len(active_components),
        "max_concurrent_observed": orchestrator.max_concurrent_observed,
        "discovery_shortlist_size": len(shortlist),
        "agent_shortlist_size": len(agent_shortlist),
        "tasks": tasks,
        "tasks_succeeded": succeeded,
        "tasks_failed": failed,
        "injected_failures": injected,
        "success_rate": round(succeeded / tasks, 4) if tasks else 0,
        "handler_calls": sum(calls.values()),
        "audit_events": len(audit.events),
        "audit_chain_valid": audit.verify(),
        "register_ms": round(register_ms, 1),
        "run_ms": round(run_ms, 1),
        "total_ms": round(total_ms, 1),
        "task_latency_ms": {
            "p50": round(_percentile(latencies, 50), 3),
            "p95": round(_percentile(latencies, 95), 3),
            "max": round(max(latencies), 3) if latencies else 0.0,
        },
        "peak_rss_mb": round(rss_kb / 1024, 1),
        "plan_status": status["status"],
    }


def format_scale_ar(report: dict[str, Any]) -> str:
    return "\n".join(
        [
            "اختبار حجم UAO المحلي (نطاق صريح، ليس إنتاجًا موزعًا)",
            f"- مسجل: {report['registered_components']} مكوّن "
            f"(وكلاء {report['registered_agents']}، أدوات {report['registered_tools']})",
            f"- معتمد عبر ترقية bootstrap أحادية الفاعل: {report['approved_via_bootstrap']} "
            f"(بفاعلين بشريين مختلفين: {report['approved_by_distinct_humans']})، "
            f"مفعّل: {report['enabled_components']}",
            f"- نشط فعليًا في الدفعة: {report['active_components']}، "
            f"أقصى تزامن مرصود: {report['max_concurrent_observed']}",
            f"- الاكتشاف يعيد مجموعة صغيرة: {report['discovery_shortlist_size']} "
            f"من {report['registered_tools']} أداة",
            f"- مهام: {report['tasks_succeeded']}/{report['tasks']} نجحت، "
            f"{report['tasks_failed']} فشلت، فشل محقون: {report['injected_failures']}",
            f"- زمن التسجيل {report['register_ms']}ms، التنفيذ {report['run_ms']}ms، "
            f"p95 للمهمة {report['task_latency_ms']['p95']}ms",
            f"- أحداث تدقيق: {report['audit_events']}، السلسلة سليمة: "
            f"{report['audit_chain_valid']}، ذاكرة قصوى تقريبية: {report['peak_rss_mb']}MB",
            f"- {report['scope_ar']}",
        ]
    )
