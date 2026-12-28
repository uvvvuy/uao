"""DAG orchestrator over the fixed UAO core.

A plan is a directed acyclic graph of tasks.  Each task selects a small
allowed shortlist from the adapter catalog (policy/health/cost/quality),
switches in its own context pack, receives a narrowed child delegation,
and executes only through the kernel client (Q5): this module is a
client process component and imports no gateway/security/kernel core.  Bounded parallelism, retries
with failure feedback, timeouts, cancellation, compensation, human-task
waiting, and SQLite checkpoints with replay-safe resume are built in.

Feedback from failure re-ranks selection and annotates the next context;
it can never widen policy, delegation, or approval.

Actor sessions (U6): every task execution, approval request and
action digest speaks as the actor only under a short-lived session
opened by proof from above (owner plan envelope, the human actor's
own envelope, or a labelled simulated proof on simulated kernels);
the runtime wrapper carries the proof and the session MAC, and a
task without a session opener fails closed on a non-simulated
kernel.  Task state is kernel-owned (U3): client orchestrators persist plans
through ``plan_save`` and task states through ``task_transition``,
where the kernel requires a matching succeeded attempt in its
ledger before a task may be ``succeeded``; the stored result is a
display mirror only, and resume/template resolution re-reads the
result from the kernel ledger by ``attempt_id``.  Every task kind,
model included, executes only through the kernel ``execute``
message (``_execute_once``); there is no direct handler/model path
in this module.

Selection is explainable (P9): ``score_candidate`` is a documented,
deterministic function of quality, observed reliability, cost, latency
and effect risk, and every choice records its breakdown and reason in
the task state and the audit log.  Model output is data, never
instructions: results from model-kind operations are marked untrusted
before they can flow into a dependent task's arguments, and the
resource/grant of the dependent task come from the plan, never from
model text, so injected instructions cannot widen authority.
"""

from __future__ import annotations

import math
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from typing import Any, Callable

from .catalog import AdapterSpec, CatalogView
from .canonical import digest, redact, scrub_text
from .errors import (
    ApprovalError,
    OrchestrationError,
    PolicyDenied,
    UnknownOutcomeBlocked,
    UnknownOutcomeError,
    ValidationError,
)
from .models import (
    ContextPack, Identity, SideEffect, plan_task_idempotency_key,
    utcnow)


def _identity_record(identity: Identity) -> dict[str, Any]:
    return {"id": identity.id, "kind": identity.kind,
            "tenant_id": identity.tenant_id,
            "deployment_id": identity.deployment_id}


def _context_record(context: ContextPack) -> dict[str, Any]:
    return {
        "id": context.id, "goal": context.goal,
        "allowed_operations": sorted(context.allowed_operations),
        "allowed_resources": list(context.allowed_resources),
        "policy_profile": context.policy_profile,
        "risk_level": context.risk_level,
        "tenant_id": context.tenant_id,
        "deployment_id": context.deployment_id,
        "version": context.version,
        "expires_at": context.expires_at.isoformat() if context.expires_at else None,
        "success_criteria": list(context.success_criteria),
    }

TERMINAL_TASK_STATES = frozenset(
    {"succeeded", "failed", "cancelled", "compensated", "blocked_unknown", "waiting_human", "waiting_approval"}
)


# ---------------------------------------------------------------------------
# Explainable candidate scoring (P9.2).
#
#   score = W_QUALITY * quality
#         + W_RELIABILITY * reliability
#         - W_COST * min(cost_units, COST_CAP)
#         - W_LATENCY * min(latency_ms_ema / 1000, LATENCY_CAP)
#         - risk_penalty(effect)
#         - W_LOAD * min(observations, LOAD_CAP)
#
# The function is deterministic: same spec + same health => same score,
# and ties break by operation_key.  ``reliability`` is the observed
# success ratio from CapabilityHealth (1.0 prior before any observation,
# matching AdapterCatalog.score, whose weights these deliberately mirror
# so explainable re-ranking cannot silently change established ordering
# among equal-risk candidates).  The one deliberate addition is the risk
# term: among otherwise equal candidates the orchestrator prefers the
# operation whose effect is easier to undo.  Scoring only *orders* the
# already-allowed shortlist; it can never admit a capability that
# policy, delegation, or approval would refuse.
# ---------------------------------------------------------------------------

SCORE_WEIGHTS = {
    "quality": 0.55,
    "reliability": 0.45,
    "cost": 0.05,
    "latency": 1.0,
    "load": 0.01,
}
_SCORE_COST_CAP = 10.0
_SCORE_LATENCY_CAP = 0.5
_SCORE_LOAD_CAP = 20

# Risk penalty by kernel side-effect class and by universal effect_class
# (domain-pack vocabulary); both spellings map to the same ladder.
RISK_PENALTIES = {
    "read_only": 0.0, "read": 0.0,
    "reversible_write": 0.02, "compensable": 0.02,
    "external_write": 0.05, "idempotent_keyed": 0.05, "non_idempotent": 0.05,
    "irreversible": 0.10, "physical": 0.10,
}


@dataclass(frozen=True)
class ScoreBreakdown:
    operation_key: str
    total: float
    quality: float
    reliability: float
    cost_penalty: float
    latency_penalty: float
    risk_penalty: float
    load_penalty: float
    observations: int

    @property
    def reason(self) -> str:
        return (
            f"{self.operation_key} score={self.total:.4f} "
            f"(quality={self.quality:.2f} reliability={self.reliability:.2f} "
            f"cost_penalty={self.cost_penalty:.3f} "
            f"latency_penalty={self.latency_penalty:.3f} "
            f"risk_penalty={self.risk_penalty:.3f} "
            f"load_penalty={self.load_penalty:.3f} "
            f"observations={self.observations})"
        )

    def to_record(self) -> dict[str, Any]:
        return {
            "operation_key": self.operation_key,
            "score": round(self.total, 6),
            "quality": self.quality,
            "reliability": round(self.reliability, 6),
            "cost_penalty": round(self.cost_penalty, 6),
            "latency_penalty": round(self.latency_penalty, 6),
            "risk_penalty": self.risk_penalty,
            "load_penalty": round(self.load_penalty, 6),
            "observations": self.observations,
            "weights": dict(SCORE_WEIGHTS),
            "reason": self.reason,
        }


def score_candidate(
    spec: AdapterSpec, health: Any | None = None, *, effect_class: str = ""
) -> ScoreBreakdown:
    """Deterministic, documented candidate score (see formula above)."""
    reliability = health.observed_quality if health is not None else 1.0
    latency_ms = health.latency_ms_ema if health is not None else 0.0
    observations = (health.successes + health.failures) if health is not None else 0
    effect = effect_class or spec.side_effect.value
    risk = RISK_PENALTIES.get(effect, 0.10)  # unknown effect: assume worst
    cost_penalty = SCORE_WEIGHTS["cost"] * min(spec.cost_units, _SCORE_COST_CAP)
    latency_penalty = SCORE_WEIGHTS["latency"] * min(
        latency_ms / 1000.0, _SCORE_LATENCY_CAP
    )
    load_penalty = SCORE_WEIGHTS["load"] * min(observations, _SCORE_LOAD_CAP)
    total = (
        SCORE_WEIGHTS["quality"] * spec.quality
        + SCORE_WEIGHTS["reliability"] * reliability
        - cost_penalty - latency_penalty - risk - load_penalty
    )
    return ScoreBreakdown(
        operation_key=spec.operation_key, total=total, quality=spec.quality,
        reliability=reliability, cost_penalty=cost_penalty,
        latency_penalty=latency_penalty, risk_penalty=risk,
        load_penalty=load_penalty, observations=observations,
    )


def mark_untrusted(result: dict[str, Any], *, source_operation: str) -> dict[str, Any]:
    """Tag model/tool output as data, never instructions (P9.6).

    The copy flowing into dependent-task template resolution carries the
    mark; the stored task result is left untouched for compatibility.
    Nothing downstream may treat marked text as policy, a resource, or
    a grant -- those come from the plan and DelegationAuthority only.
    """
    return {**result, "_untrusted": True, "_source_operation": source_operation}


@dataclass
class PlanTask:
    id: str
    # Owner scale clarification: the distinct agent assigned to
    # this task (each agent on a different task, each tool on a
    # different task).  Empty = the orchestrator's own actor.
    agent_id: str = ""
    capability: str = ""  # discovery tag; or pin component/operation
    component_id: str = ""
    operation_id: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    depends_on: tuple[str, ...] = ()
    resource: str = "tasks/default"
    kinds: frozenset[str] | None = None
    max_cost: float | None = None
    min_quality: float = 0.0
    retries: int = 0
    timeout_seconds: float | None = None
    environment: str = "local"
    goal: str = ""
    compensation: dict[str, Any] | None = None  # {component_id, operation_id, arguments, resource}
    human_poll: bool = True

    def to_record(self) -> dict[str, Any]:
        record = {
            "id": self.id,
            "capability": self.capability,
            "component_id": self.component_id,
            "operation_id": self.operation_id,
            "arguments": self.arguments,
            "depends_on": list(self.depends_on),
            "resource": self.resource,
            "kinds": sorted(self.kinds) if self.kinds else None,
            "max_cost": self.max_cost,
            "min_quality": self.min_quality,
            "retries": self.retries,
            "timeout_seconds": self.timeout_seconds,
            "environment": self.environment,
            "goal": self.goal,
            "compensation": self.compensation,
            "human_poll": self.human_poll,
        }
        if self.agent_id:
            # Omit when empty so pre-agent_id plan definitions
            # stay byte-identical (kernel immutability check).
            record["agent_id"] = self.agent_id
        return record

    @classmethod
    def from_record(cls, data: dict[str, Any]) -> "PlanTask":
        return cls(
            id=data["id"],
            agent_id=str(data.get("agent_id", "")),
            capability=data.get("capability", ""),
            component_id=data.get("component_id", ""),
            operation_id=data.get("operation_id", ""),
            arguments=dict(data.get("arguments", {})),
            depends_on=tuple(data.get("depends_on", [])),
            resource=data.get("resource", "tasks/default"),
            kinds=frozenset(data["kinds"]) if data.get("kinds") else None,
            max_cost=data.get("max_cost"),
            min_quality=float(data.get("min_quality", 0.0)),
            retries=int(data.get("retries", 0)),
            timeout_seconds=data.get("timeout_seconds"),
            environment=data.get("environment", "local"),
            goal=data.get("goal", ""),
            compensation=data.get("compensation"),
            human_poll=bool(data.get("human_poll", True)),
        )


@dataclass
class Plan:
    id: str
    goal: str
    tasks: tuple[PlanTask, ...]
    max_parallel: int = 4
    status: str = "pending"  # pending|running|succeeded|failed|cancelled|waiting
    created_at: str = field(default_factory=lambda: utcnow().isoformat())
    cancel_requested: bool = False
    root_grant_id: str = ""
    feedback: list[dict[str, Any]] = field(default_factory=list)
    max_calls: int | None = None
    max_cost_units: float | None = None
    max_seconds: float | None = None
    calls_used: int = 0
    cost_used: float = 0.0
    started_at_epoch: float = 0.0

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "goal": self.goal,
            "tasks": [task.to_record() for task in self.tasks],
            "max_parallel": self.max_parallel,
            "status": self.status,
            "created_at": self.created_at,
            "cancel_requested": self.cancel_requested,
            "root_grant_id": self.root_grant_id,
            "feedback": self.feedback,
            "max_calls": self.max_calls,
            "max_cost_units": self.max_cost_units,
            "max_seconds": self.max_seconds,
            "calls_used": self.calls_used,
            "cost_used": self.cost_used,
            "started_at_epoch": self.started_at_epoch,
        }

    @classmethod
    def from_record(cls, data: dict[str, Any]) -> "Plan":
        return cls(
            id=data["id"],
            goal=data["goal"],
            tasks=tuple(PlanTask.from_record(t) for t in data["tasks"]),
            max_parallel=int(data.get("max_parallel", 4)),
            status=data.get("status", "pending"),
            created_at=data.get("created_at", utcnow().isoformat()),
            cancel_requested=bool(data.get("cancel_requested", False)),
            root_grant_id=data.get("root_grant_id", ""),
            feedback=list(data.get("feedback", [])),
            max_calls=data.get("max_calls"),
            max_cost_units=data.get("max_cost_units"),
            max_seconds=data.get("max_seconds"),
            calls_used=int(data.get("calls_used", 0)),
            cost_used=float(data.get("cost_used", 0.0)),
            started_at_epoch=float(data.get("started_at_epoch", 0.0)),
        )


@dataclass
class TaskState:
    plan_id: str
    task_id: str
    status: str = "pending"
    attempts: int = 0
    selected_operation: str = ""
    shortlist: list[str] = field(default_factory=list)
    selection_reason: str = ""
    result_trust: str = ""  # "untrusted" for model-kind output
    # Display mirror only (U3): decision inputs are re-read from
    # the kernel attempt ledger by attempt_id, never from here.
    result: dict[str, Any] | None = None
    error: str = ""
    human_task_id: str = ""
    approval_id: str = ""
    # Kernel ledger evidence for the succeeded/compensated state.
    attempt_id: str = ""
    result_digest: str = ""
    actor_id: str = ""
    operation_key: str = ""
    idempotency_key: str = ""
    compensation_attempt_id: str = ""
    compensation_result_digest: str = ""
    compensation_operation_key: str = ""
    compensation_idempotency_key: str = ""
    context_id: str = ""
    latency_ms: float = 0.0
    updated_at: str = field(default_factory=lambda: utcnow().isoformat())

    @property
    def id(self) -> str:
        return f"{self.plan_id}:{self.task_id}"

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "plan_id": self.plan_id,
            "task_id": self.task_id,
            "status": self.status,
            "attempts": self.attempts,
            "selected_operation": self.selected_operation,
            "shortlist": self.shortlist,
            "selection_reason": self.selection_reason,
            "result_trust": self.result_trust,
            "result": self.result,
            "error": self.error,
            "human_task_id": self.human_task_id,
            "approval_id": self.approval_id,
            "attempt_id": self.attempt_id,
            "result_digest": self.result_digest,
            "actor_id": self.actor_id,
            "operation_key": self.operation_key,
            "idempotency_key": self.idempotency_key,
            "compensation_attempt_id": self.compensation_attempt_id,
            "compensation_result_digest":
                self.compensation_result_digest,
            "compensation_operation_key":
                self.compensation_operation_key,
            "compensation_idempotency_key":
                self.compensation_idempotency_key,
            "context_id": self.context_id,
            "latency_ms": self.latency_ms,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_record(cls, data: dict[str, Any]) -> "TaskState":
        return cls(
            plan_id=data["plan_id"],
            task_id=data["task_id"],
            status=data.get("status", "pending"),
            attempts=int(data.get("attempts", 0)),
            selected_operation=data.get("selected_operation", ""),
            shortlist=list(data.get("shortlist", [])),
            selection_reason=data.get("selection_reason", ""),
            result_trust=data.get("result_trust", ""),
            result=data.get("result"),
            error=data.get("error", ""),
            human_task_id=data.get("human_task_id", ""),
            approval_id=data.get("approval_id", ""),
            attempt_id=data.get("attempt_id", ""),
            result_digest=data.get("result_digest", ""),
            actor_id=data.get("actor_id", ""),
            operation_key=data.get("operation_key", ""),
            idempotency_key=data.get("idempotency_key", ""),
            compensation_attempt_id=data.get(
                "compensation_attempt_id", ""),
            compensation_result_digest=data.get(
                "compensation_result_digest", ""),
            compensation_operation_key=data.get(
                "compensation_operation_key", ""),
            compensation_idempotency_key=data.get(
                "compensation_idempotency_key", ""),
            context_id=data.get("context_id", ""),
            latency_ms=float(data.get("latency_ms", 0.0)),
            updated_at=data.get("updated_at", utcnow().isoformat()),
        )



def _template_refs(value: Any) -> set[str]:
    refs: set[str] = set()
    if isinstance(value, str) and value.startswith("$"):
        refs.add(value[1:].split(".", 1)[0])
    elif isinstance(value, dict):
        for item in value.values():
            refs |= _template_refs(item)
    elif isinstance(value, list):
        for item in value:
            refs |= _template_refs(item)
    return refs

def _resolve_templates(value: Any, results: dict[str, dict[str, Any]]) -> Any:
    """Resolve ``$task_id.field`` references from dependency results."""
    if isinstance(value, str) and value.startswith("$"):
        parts = value[1:].split(".")
        current: Any = results.get(parts[0])
        if current is None:
            raise OrchestrationError(f"template references unknown task result: {value}")
        for part in parts[1:]:
            if not isinstance(current, dict) or part not in current:
                raise OrchestrationError(f"template path not found: {value}")
            current = current[part]
        return current
    if isinstance(value, dict):
        return {k: _resolve_templates(v, results) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_templates(v, results) for v in value]
    return value


class Orchestrator:
    """Client-side DAG orchestrator (Q5).

    ``kernel_client`` is the only path to execution/authority: a
    KernelClient to a kernel subprocess in production, or the
    explicitly simulated in-process client in tests/reference.
    ``registry``/``catalog`` are metadata replicas; the kernel
    re-checks every decision.  No callable is ever passed to the
    kernel, and no handler is reachable from here.
    """

    def __init__(
        self,
        *,
        kernel_client: Any,
        registry: Any,
        catalog: CatalogView,
        owner: Identity,
        actor: Identity,
        approver: Identity | None = None,
        approval_provider: Callable[[str, str], Any] | None = None,
        approval_mode: str = "human",
        store: Any | None = None,
        root_grant_issuer: Callable[[dict[str, Any]], dict[str, Any]]
        | None = None,
        context_registrar: Callable[[dict[str, Any]], dict[str, Any]]
        | None = None,
        session_opener: Callable[..., dict[str, Any]] | None = None,
        plan_approval: dict[str, Any] | None = None,
    ) -> None:
        # No automatic approver in production (C1): a provider is only
        # honoured in explicitly simulated reference/test systems.
        if approval_provider is not None and approval_mode != "simulated":
            raise ValueError(
                "approval_provider requires approval_mode='simulated'; "
                "real approvals arrive as signed human envelopes"
            )
        self.approval_mode = approval_mode
        self.kernel = kernel_client
        self.registry = registry
        self.catalog = catalog
        self.owner = owner
        self.actor = actor
        self.approver = approver
        self.approval_provider = approval_provider
        self._store = store
        # T4: root grants are issued by a human owner envelope via
        # this callable (owner transport), never by the runtime
        # wrapper asserting an issuer.  Simulated systems pass a
        # labelled simulated issuer; without one, a plan that needs
        # a fresh root grant fails closed.
        self.root_grant_issuer = root_grant_issuer
        if self.root_grant_issuer is None and (
                approval_mode == "simulated"
                or getattr(kernel_client, "simulated", False) is True):
            # Labelled simulated issuer: the simulated kernel audits
            # grant.issued_simulated and a non-simulated kernel
            # refuses envelope-less root grants outright.
            def _simulated_issue(fields: dict[str, Any]) -> dict[str, Any]:
                return self.kernel.call("grant_issue_root", {
                    **fields,
                    "simulated_issuer": _identity_record(self.owner)})["grant"]
            self.root_grant_issuer = _simulated_issue
        # T3: context packs are registered in the kernel by an
        # owner envelope (this callable, owner transport), never
        # sent inline with execute.  Simulated systems use the
        # labelled simulated registration; without a registrar a
        # non-simulated task fails closed before execution.
        self.context_registrar = context_registrar
        if self.context_registrar is None and (
                approval_mode == "simulated"
                or getattr(kernel_client, "simulated", False) is True):
            def _simulated_register(
                    fields: dict[str, Any]) -> dict[str, Any]:
                return self.kernel.call("context_register", {
                    "fields": fields})
            self.context_registrar = _simulated_register
        # U6: actor sessions are opened by proof from above via
        # this callable (owner plan envelope / human self envelope;
        # see owner_session_opener).  Simulated systems use the
        # labelled simulated proof; without an opener a
        # non-simulated task fails closed before execution, exactly
        # like root grants and context registration above.
        self.session_opener = session_opener
        if self.session_opener is None and (
                approval_mode == "simulated"
                or getattr(kernel_client, "simulated", False) is True):
            def _simulated_open(**kwargs: Any) -> dict[str, Any]:
                from .kernel.client import open_actor_session
                return open_actor_session(
                    self.kernel, simulated=True, **kwargs)
            self.session_opener = _simulated_open
        # Round 5 P1/P2: an owner-signed plan approval document
        # carried by this process instead of the owner's key.
        # The kernel registers it, issues the root grant from its
        # template, registers its context, and opens sessions
        # from it; nothing here signs as the owner.
        self.plan_approval = plan_approval
        self._approval_registered: dict[str, Any] | None = None
        self._poll_counts: dict[str, int] = {}
        self._registered_contexts: set[str] = set()
        self._lock = threading.RLock()
        self._resource_locks: dict[str, threading.Lock] = {}
        # H-01/INFO-23 (round 6): plan/state saves take a per-key
        # lock, never the global lock across a kernel call --
        # holding it serialized every task behind plan_save.
        self._save_locks: dict[str, threading.RLock] = {}
        self._active = 0
        self.max_concurrent_observed = 0
        self._pending_approval = threading.local()
        self.plans: dict[str, Plan] = {}
        self.states: dict[str, TaskState] = {}
        # U3 persistence modes.  Kernel-owned (client_orchestrator,
        # or no store): plans/tasks move through plan_save /
        # task_transition / orchestration_load and the kernel
        # validates attempt evidence.  Direct store: only the
        # kernel process itself (workflow sub-DAG) or an explicitly
        # simulated test process holding the kernel key; rows are
        # still kernel-MAC'd by the store, and resume still
        # re-reads results from the attempt ledger.  A client
        # process speaking to a kernel subprocess may not open the
        # state database directly.
        self._kernel_owned_state = bool(
            getattr(store, "kernel_owned", False)) or store is None
        if store is not None and not self._kernel_owned_state and \
                getattr(kernel_client, "kernel_mode", None) == "process":
            raise OrchestrationError(
                "client orchestrator must use kernel-owned task "
                "state (client_orchestrator); opening the state "
                "store directly from a client process is refused")
        if self._kernel_owned_state and kernel_client is not None:
            if store is not None:
                plan_records, task_records = store.load_orchestration()
            else:
                payload = self.kernel.call("orchestration_load", {})
                plan_records = payload.get("plans", [])
                task_records = payload.get("tasks", [])
            for record in plan_records:
                plan = Plan.from_record(record)
                self.plans[plan.id] = plan
            for record in task_records:
                state = TaskState.from_record(record)
                self.states[state.id] = state
        elif store is not None:
            for record in store.load_records("orchestration_plans"):
                plan = Plan.from_record(record)
                self.plans[plan.id] = plan
            for record in store.load_records("orchestration_tasks"):
                state = TaskState.from_record(record)
                self.states[state.id] = state

    # -- persistence ----------------------------------------------------
    def _save_lock(self, key: str) -> threading.RLock:
        with self._lock:
            return self._save_locks.setdefault(key, threading.RLock())

    def _save_plan(self, plan: Plan) -> None:
        with self._save_lock(f"plan:{plan.id}"):
            with self._lock:
                self.plans[plan.id] = plan
            if self._kernel_owned_state:
                if self.kernel is None:
                    return
                record = plan.to_record()
                if self._store is not None:
                    self._store.save_plan(record)
                else:
                    self.kernel.call("plan_save", {"record": record})
            elif self._store is not None:
                self._store.save_record("orchestration_plans", plan.to_record())

    def _transition_payload(self, state: TaskState) -> dict[str, Any]:
        # U3 contract fields; for compensated the attempt evidence
        # is the compensation attempt, for every other state it is
        # the task attempt (empty until an execute succeeds).
        if state.status == "compensated":
            attempt_id = state.compensation_attempt_id
            result_digest = state.compensation_result_digest
            operation_key = state.compensation_operation_key
            idempotency_key = state.compensation_idempotency_key
        else:
            attempt_id = state.attempt_id
            result_digest = state.result_digest
            operation_key = state.operation_key or state.selected_operation
            idempotency_key = state.idempotency_key
        return {
            "plan_id": state.plan_id, "task_id": state.task_id,
            "status": state.status, "attempt_id": attempt_id,
            "result_digest": result_digest,
            "actor_id": state.actor_id or self.actor.id,
            "operation_key": operation_key,
            "idempotency_key": idempotency_key,
            "human_task_id": state.human_task_id,
            "approval_id": state.approval_id,
            "attempts": state.attempts,
            "selected_operation": state.selected_operation,
            "shortlist": list(state.shortlist),
            "selection_reason": state.selection_reason,
            "result_trust": state.result_trust,
            "result": state.result, "error": state.error,
            "context_id": state.context_id,
            "latency_ms": state.latency_ms,
            "compensation_attempt_id": state.compensation_attempt_id,
            "compensation_result_digest":
                state.compensation_result_digest,
            "compensation_operation_key":
                state.compensation_operation_key,
            "compensation_idempotency_key":
                state.compensation_idempotency_key,
            "updated_at": state.updated_at,
        }

    def _save_state(self, state: TaskState) -> None:
        state.updated_at = utcnow().isoformat()
        if not state.actor_id:
            state.actor_id = self.actor.id
        with self._save_lock(f"state:{state.id}"):
            with self._lock:
                self.states[state.id] = state
            if self._kernel_owned_state:
                if self.kernel is None:
                    return
                payload = self._transition_payload(state)
                if self._store is not None:
                    record = self._store.save_task_transition(payload)
                else:
                    record = self.kernel.call(
                        "task_transition", payload)["task"]
                # Adopt the kernel-written record (mirror and
                # evidence fields are kernel-derived for
                # succeeded/compensated/waiting_human).
                saved = TaskState.from_record(record)
                state.result = saved.result
                state.attempt_id = saved.attempt_id or state.attempt_id
                state.result_digest = \
                    saved.result_digest or state.result_digest
                state.operation_key = \
                    saved.operation_key or state.operation_key
                state.idempotency_key = \
                    saved.idempotency_key or state.idempotency_key
                state.compensation_attempt_id = \
                    saved.compensation_attempt_id or \
                    state.compensation_attempt_id
                state.compensation_result_digest = \
                    saved.compensation_result_digest or \
                    state.compensation_result_digest
            elif self._store is not None:
                self._store.save_record("orchestration_tasks", state.to_record())

    def _state(self, plan: Plan, task: PlanTask) -> TaskState:
        key = f"{plan.id}:{task.id}"
        with self._lock:
            state = self.states.get(key)
            if state is None:
                state = TaskState(plan_id=plan.id, task_id=task.id)
                self._save_state(state)
            return state

    # -- plan definition --------------------------------------------------
    def submit(self, plan: Plan) -> Plan:
        self._validate(plan)
        existing = self.plans.get(plan.id)
        if existing is not None:
            def definition(item: Plan) -> str:
                record = item.to_record()
                for key in ("status", "created_at", "cancel_requested", "root_grant_id", "feedback", "calls_used", "cost_used", "started_at_epoch"):
                    record.pop(key, None)
                return digest(redact(record))
            if definition(existing) != definition(plan):
                raise OrchestrationError("plan_id already exists with a different definition")
            return existing
        plan.status = "pending"
        self._save_plan(plan)
        for task in plan.tasks:
            self._state(plan, task)
        return plan

    def _validate(self, plan: Plan) -> None:
        if not plan.id or len(plan.id) > 200 or any(ord(c) <= 32 for c in plan.id):
            raise OrchestrationError("invalid plan_id")
        if not plan.tasks or len(plan.tasks) > 1_000_000:
            raise OrchestrationError("plan requires 1..1000000 tasks")
        # Round 6 INFO-23: cap at the proven 1000 concurrent
        # tasks (external counter), not an untested 100000.
        if isinstance(plan.max_parallel, bool) or not 1 <= plan.max_parallel <= 1000:
            raise OrchestrationError(
                "max_parallel must be between 1 and 1000")
        for label, value, cap in (("max_calls", plan.max_calls, 1_000_000), ("max_cost_units", plan.max_cost_units, 1e12), ("max_seconds", plan.max_seconds, 366*86400)):
            if value is not None and (isinstance(value, bool) or not math.isfinite(float(value)) or not 0 < float(value) <= cap):
                raise OrchestrationError(f"{label} budget out of range")
        ids = [task.id for task in plan.tasks]
        if len(set(ids)) != len(ids):
            raise OrchestrationError("duplicate task ids in plan")
        known = set(ids)
        for task in plan.tasks:
            unknown = set(task.depends_on) - known
            if unknown:
                raise OrchestrationError(f"task {task.id} depends on unknown {sorted(unknown)}")
            if not task.capability and not (task.component_id and task.operation_id):
                raise OrchestrationError(
                    f"task {task.id} needs a capability tag or pinned component/operation"
                )
            if not task.id or len(task.id) > 200 or any(ord(c) <= 32 for c in task.id):
                raise OrchestrationError("invalid task id")
            if task.retries < 0 or task.retries > 10:
                raise OrchestrationError("retries must be between 0 and 10")
            if task.timeout_seconds is not None and (not math.isfinite(task.timeout_seconds) or not 0 < task.timeout_seconds <= 86400):
                raise OrchestrationError("task timeout out of range")
            if task.max_cost is not None and (not math.isfinite(task.max_cost) or task.max_cost < 0):
                raise OrchestrationError("task max_cost out of range")
            if not math.isfinite(task.min_quality) or not 0 <= task.min_quality <= 1:
                raise OrchestrationError("task min_quality out of range")
            if not task.resource or len(task.resource) > 500 or "*" in task.resource:
                raise OrchestrationError("task resource must be a bounded exact resource")
            refs = _template_refs(task.arguments)
            if not refs.issubset(set(task.depends_on)):
                raise OrchestrationError(
                    f"task {task.id} templates may reference only its dependencies: {sorted(refs - set(task.depends_on))}"
                )
            if task.compensation is not None:
                if not isinstance(task.compensation, dict):
                    raise OrchestrationError("compensation must be an object")
                comp_refs = _template_refs(task.compensation.get("arguments", {}))
                allowed_refs = set(task.depends_on) | {task.id}
                if not comp_refs.issubset(allowed_refs):
                    raise OrchestrationError("compensation templates may reference only the task/dependencies")
                comp_resource = str(task.compensation.get("resource", task.resource))
                if not comp_resource or "*" in comp_resource or len(comp_resource) > 500:
                    raise OrchestrationError("compensation resource must be exact")
        # Cycle check (Kahn).
        indegree = {task.id: len(task.depends_on) for task in plan.tasks}
        dependents: dict[str, list[str]] = {task.id: [] for task in plan.tasks}
        for task in plan.tasks:
            for dep in task.depends_on:
                dependents[dep].append(task.id)
        queue = [tid for tid, deg in indegree.items() if deg == 0]
        seen = 0
        while queue:
            current = queue.pop()
            seen += 1
            for nxt in dependents[current]:
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    queue.append(nxt)
        if seen != len(plan.tasks):
            raise OrchestrationError("plan graph contains a cycle")

    def cancel(self, plan_id: str) -> Plan:
        plan = self.plans.get(plan_id)
        if plan is None:
            raise OrchestrationError(f"unknown plan: {plan_id}")
        plan.cancel_requested = True
        self._save_plan(plan)
        return plan

    def _ledger_result(self, state: TaskState) -> dict[str, Any]:
        """U3: a succeeded result is re-read from the kernel ledger.

        The stored ``state.result`` is a display mirror only and is
        never a decision input: template resolution, compensation
        arguments, and status all take the result the kernel
        returns for ``attempt_id``, verified against the recorded
        result_digest.  A succeeded state without ledger evidence
        fails closed instead of trusting the mirror.
        """
        if state.status not in {"succeeded", "compensated"}:
            return dict(state.result or {})
        if not state.attempt_id:
            raise OrchestrationError(
                f"succeeded task {state.id!r} has no attempt_id in "
                "the kernel ledger; refusing to trust the stored "
                "result mirror on resume")
        if self.kernel is None:
            raise OrchestrationError(
                "kernel client required to re-read attempt_id "
                f"{state.attempt_id!r} from the ledger")
        response = self.kernel.call("attempt_result", {
            "attempt_id": state.attempt_id,
            "actor_id": state.actor_id or self.actor.id,
            "operation_key": state.operation_key
            or state.selected_operation,
            "idempotency_key": state.idempotency_key})
        if state.result_digest and \
                response.get("result_digest") != state.result_digest:
            raise OrchestrationError(
                f"attempt_id {state.attempt_id!r} result_digest "
                "does not match the task record; refusing resume")
        result = dict(response["result"])
        if state.status == "compensated":
            if not state.compensation_attempt_id:
                raise OrchestrationError(
                    f"compensated task {state.id!r} has no "
                    "compensation attempt_id in the kernel ledger; "
                    "refusing to trust the stored result mirror")
            compensation = self.kernel.call("attempt_result", {
                "attempt_id": state.compensation_attempt_id,
                "actor_id": state.actor_id or self.actor.id,
                "operation_key": state.compensation_operation_key,
                "idempotency_key":
                    state.compensation_idempotency_key})
            if state.compensation_result_digest and \
                    compensation.get("result_digest") != \
                    state.compensation_result_digest:
                raise OrchestrationError(
                    "compensation attempt result_digest does not "
                    "match the task record; refusing resume")
            result = {**result,
                      "compensation": dict(compensation["result"])}
        return result

    def status(self, plan_id: str) -> dict[str, Any]:
        plan = self.plans.get(plan_id)
        if plan is None:
            raise OrchestrationError(f"unknown plan: {plan_id}")
        tasks = []
        for task in plan.tasks:
            state = self._state(plan, task)
            tasks.append(
                {
                    "task_id": task.id,
                    "status": state.status,
                    "attempts": state.attempts,
                    "selected_operation": state.selected_operation,
                    "shortlist": state.shortlist,
                    "selection_reason": state.selection_reason,
                    "result_trust": state.result_trust,
                    "error": state.error,
                    "human_task_id": state.human_task_id,
                    "approval_id": state.approval_id,
                    "attempt_id": state.attempt_id,
                    "result_digest": state.result_digest,
                    # Ledger result for succeeded/compensated;
                    # mirror only as display for other states.
                    "result": self._ledger_result(state)
                    if state.status in {"succeeded", "compensated"}
                    else state.result,
                }
            )
        return {
            "plan_id": plan.id,
            "goal": plan.goal,
            "status": plan.status,
            "cancel_requested": plan.cancel_requested,
            "feedback": plan.feedback,
            "budget": {
                "max_calls": plan.max_calls,
                "max_cost_units": plan.max_cost_units,
                "max_seconds": plan.max_seconds,
                "calls_used": plan.calls_used,
                "cost_used": plan.cost_used,
            },
            "tasks": tasks,
        }

    # -- execution --------------------------------------------------------
    def _plan_specs(self, plan: Plan) -> list[AdapterSpec]:
        specs: dict[str, AdapterSpec] = {}
        for task in plan.tasks:
            if task.component_id and task.operation_id:
                spec = self.catalog.specs.get(f"{task.component_id}:{task.operation_id}")
                if spec: specs[spec.operation_key] = spec
            else:
                for spec in self.catalog.specs.values():
                    if spec.discovery_tag != task.capability and task.capability not in spec.tags:
                        continue
                    if task.kinds is not None and spec.kind not in task.kinds:
                        continue
                    if task.max_cost is not None and spec.cost_units > task.max_cost:
                        continue
                    specs[spec.operation_key] = spec
            # Human polling is part of this plan, not a wildcard.
            for spec in list(specs.values()):
                if spec.operation_id == "assign_task":
                    check = self.catalog.specs.get(f"{spec.component_id}:check_task")
                    if check: specs[check.operation_key] = check
            if task.compensation:
                key = f"{task.compensation.get('component_id','')}:{task.compensation.get('operation_id','')}"
                spec = self.catalog.specs.get(key)
                if spec: specs[key] = spec
        return list(specs.values())

    def _register_plan_approval(self) -> dict[str, Any]:
        if self._approval_registered is None:
            self._approval_registered = self.kernel.call(
                "plan_approval_register",
                {"document": self.plan_approval})
        return self._approval_registered

    def _root_grant(self, plan: Plan) -> dict[str, Any]:
        if plan.root_grant_id:
            status = self.kernel.call(
                "grant_status", {"grant_id": plan.root_grant_id})
            if status.get("grant") and status.get("active"):
                return status["grant"]
        if self.plan_approval is not None:
            # P1: root grant issued by the kernel from the signed
            # grant_template; no owner key in this process.
            registered = self._register_plan_approval()
            grant = registered.get("grant")
            if not grant:
                raise OrchestrationError(
                    "plan approval registration returned no grant")
            plan.root_grant_id = grant["id"]
            self._save_plan(plan)
            return grant
        specs = self._plan_specs(plan)
        if not specs:
            raise OrchestrationError("no catalog operation is available for this plan")
        operations = frozenset(spec.operation_key for spec in specs)
        # T10: root resources are the effective resources derived
        # from each candidate spec's resource_template ("none" for
        # no-resource operations) — never the caller task label,
        # which would widen the grant beyond the bound resource.
        resource_set: set[str] = set()
        for task in plan.tasks:
            # Round 6: a pinned task matches only its pinned
            # spec; a capability task matches by template, and
            # specs sharing a template derive the same resource
            # for the same arguments -- computing it per spec
            # was O(tasks x specs).
            if task.component_id and task.operation_id:
                pinned = self.catalog.specs.get(
                    f"{task.component_id}:{task.operation_id}")
                matched = [pinned] if pinned is not None else []
            else:
                matched = []
                seen_templates: set[str] = set()
                for spec in specs:
                    if spec.discovery_tag != task.capability:
                        continue
                    template = spec.resource_template
                    if template in seen_templates:
                        continue
                    seen_templates.add(template)
                    matched.append(spec)
            if not matched:
                resource_set.add(task.resource)
            for spec in matched:
                resource_set.add(self._effective_resource(
                    spec, task.arguments, task.resource))
            if task.compensation:
                comp = task.compensation
                comp_spec = self.catalog.specs.get(
                    f"{comp.get('component_id')}:"
                    f"{comp.get('operation_id')}")
                if comp_spec is not None:
                    resource_set.add(self._effective_resource(
                        comp_spec, dict(comp.get("arguments") or {}),
                        str(comp.get("resource", task.resource))))
                else:
                    resource_set.add(str(
                        comp.get("resource", task.resource)))
        resources = tuple(sorted(resource_set))
        estimated_calls = 0
        estimated_budget = 0
        for task in plan.tasks:
            attempts = task.retries + 1
            poll_allowance = 10 if any(
                spec.operation_id == "assign_task" for spec in specs
            ) else 0
            estimated_calls += attempts + poll_allowance + (1 if task.compensation else 0)
            max_cost = max((spec.cost_units for spec in specs), default=1.0)
            estimated_budget += int(math.ceil(max(1.0, max_cost))) * (
                attempts + poll_allowance + (1 if task.compensation else 0)
            )
        max_calls = int(plan.max_calls) if plan.max_calls is not None else estimated_calls
        # A plan that is resumed for human polling may need a fresh root
        # after expiry, but each root is bounded by the plan budget/estimate.
        max_calls = max(1, min(max_calls, 1_000_000))
        budget_units = estimated_budget
        if plan.max_cost_units is not None:
            budget_units = min(budget_units, max(max_calls, int(math.ceil(plan.max_cost_units))))
        ttl = int(min(86400, max(3600, plan.max_seconds or 3600)))
        fields = {
            "subject": self.actor.id,
            "operations": sorted(operations), "resources": list(resources),
            "scopes": sorted({scope for spec in specs
                              for scope in spec.required_scopes}),
            "ttl_seconds": ttl, "max_calls": max_calls,
            "depth_remaining": 2,
            "context_pack_id": "",
            "budget_units": max(1, budget_units),
            "allow_wildcard": False,
        }
        if self.root_grant_issuer is None:
            raise OrchestrationError(
                "root grant requires a human owner issuer envelope "
                "(T4): configure an owner issuer for this runtime or "
                "pre-issue a root grant and set plan.root_grant_id; "
                "the runtime wrapper cannot issue root grants")
        grant = self.root_grant_issuer(fields)
        plan.root_grant_id = grant["id"]
        self._save_plan(plan)
        return grant

    def _resource_lock(self, resource: str) -> threading.Lock:
        with self._lock:
            return self._resource_locks.setdefault(resource, threading.Lock())

    def run(self, plan_id: str) -> dict[str, Any]:
        plan = self.plans.get(plan_id)
        if plan is None:
            raise OrchestrationError(f"unknown plan: {plan_id}")
        self._validate(plan)
        if plan.status == "succeeded":
            return self.status(plan_id)
        plan.status = "running"
        if not plan.started_at_epoch:
            plan.started_at_epoch = time.time()
        self._save_plan(plan)
        root = self._root_grant(plan)
        tasks_by_id = {task.id: task for task in plan.tasks}
        waiting_attempted: set[str] = set()

        while True:
            if plan.cancel_requested:
                for task in plan.tasks:
                    state = self._state(plan, task)
                    if state.status in {"pending", "running", "waiting_human", "waiting_approval"}:
                        state.status = "cancelled"
                        self._save_state(state)
                plan.status = "cancelled"
                self._save_plan(plan)
                return self.status(plan_id)

            states = {task.id: self._state(plan, task) for task in plan.tasks}
            # Resume semantics: a task left "running" by a dead process is
            # re-entered with the same idempotency key; the gateway replays
            # a recorded success or blocks an unknown outcome.  It is never
            # blindly re-dispatched with a fresh key.
            ready: list[PlanTask] = []
            waiting = False
            for task in plan.tasks:
                state = states[task.id]
                if state.status in {"succeeded", "compensated"}:
                    continue
                if state.status in {"failed", "cancelled", "blocked_unknown"}:
                    continue
                deps = [states[dep] for dep in task.depends_on]
                if any(dep.status in {"failed", "cancelled", "blocked_unknown"} for dep in deps):
                    state.status = "failed"
                    state.error = "dependency failed"
                    self._save_state(state)
                    continue
                if not all(dep.status in {"succeeded", "compensated"} for dep in deps):
                    waiting = True
                    continue
                if state.status in {"waiting_human", "waiting_approval"}:
                    # Poll/retry a waiting task at most once per run() call;
                    # the next run() is the resume point.  Looping here
                    # would spin against the human/approver.
                    if task.id in waiting_attempted:
                        waiting = True
                        continue
                ready.append(task)

            if not ready:
                break

            results = self._results_snapshot(plan)
            batch = ready[: plan.max_parallel]
            # Only tasks actually submitted count as attempted this run;
            # marking the whole ready list would strand waiting tasks
            # beyond max_parallel until a later run() call.
            waiting_attempted.update(task.id for task in batch)
            with ThreadPoolExecutor(
                    max_workers=min(plan.max_parallel, len(batch))) as pool:
                futures = [
                    pool.submit(self._run_task, plan, task, root, results)
                    for task in batch
                ]
                for future in futures:
                    future.result()

        states = {task.id: self._state(plan, task) for task in plan.tasks}
        if all(s.status in {"succeeded", "compensated"} for s in states.values()):
            plan.status = "succeeded"
        elif any(s.status in {"waiting_human", "waiting_approval"} for s in states.values()):
            plan.status = "waiting"
        elif any(s.status in {"failed", "blocked_unknown", "cancelled"} for s in states.values()):
            plan.status = "failed"
            self._compensate(plan, root)
            states = {task.id: self._state(plan, task) for task in plan.tasks}
            if all(s.status in {"succeeded", "compensated"} for s in states.values()):
                plan.status = "succeeded"
        else:
            plan.status = "waiting"
        self._save_plan(plan)
        return self.status(plan_id)


    def _results_snapshot(
        self, plan: Plan, *, include_compensated: bool = False
    ) -> dict[str, dict[str, Any]]:
        """Dependency results for template resolution, model output marked."""
        wanted = {"succeeded", "compensated"} if include_compensated else {"succeeded"}
        results: dict[str, dict[str, Any]] = {}
        for task in plan.tasks:
            state = self._state(plan, task)
            if state.status not in wanted:
                continue
            # U3: dependency inputs come from the kernel ledger
            # by attempt_id, never from the stored mirror.
            result = self._ledger_result(state)
            spec = self.catalog.specs.get(state.selected_operation)
            if state.result_trust == "untrusted" or (spec is not None and spec.kind == "model"):
                result = mark_untrusted(
                    result, source_operation=state.selected_operation
                )
            results[task.id] = result
        return results

    def _check_budget(self, plan: Plan, spec: AdapterSpec) -> str | None:
        with self._lock:
            if plan.max_seconds is not None and plan.started_at_epoch:
                if time.time() - plan.started_at_epoch > plan.max_seconds:
                    return f"time budget exceeded ({plan.max_seconds}s)"
            if plan.max_calls is not None and plan.calls_used + 1 > plan.max_calls:
                return f"call budget exceeded ({plan.max_calls})"
            if (
                plan.max_cost_units is not None
                and plan.cost_used + spec.cost_units > plan.max_cost_units
            ):
                return f"cost budget exceeded ({plan.max_cost_units} units)"
            plan.calls_used += 1
            plan.cost_used += spec.cost_units
            budgeted = (plan.max_calls is not None
                        or plan.max_cost_units is not None
                        or plan.max_seconds is not None)
        # Persist counters only when a plan budget needs them
        # across restart; the root grant budget is enforced in
        # the kernel either way.  Saving the whole plan record
        # per task made reservation O(tasks^2) (round 6).
        if budgeted:
            self._save_plan(plan)
        return None

    def score(self, spec: AdapterSpec) -> ScoreBreakdown:
        """Explainable score for one candidate (see score_candidate)."""
        return score_candidate(spec, self.catalog.health.get(spec.operation_key))

    def _select(
        self, task: PlanTask, exclude: frozenset[str]
    ) -> tuple[AdapterSpec | None, list[str], list[ScoreBreakdown]]:
        """Pick from the allowed shortlist by documented deterministic score.

        Returns the chosen spec, the shortlist keys in scored order, and
        every candidate's breakdown so the caller can record *why* this
        capability and not another.  A pinned component/operation is a
        plan decision, scored for the record but never re-ranked away.
        """
        if task.component_id and task.operation_id:
            key = f"{task.component_id}:{task.operation_id}"
            spec = self.catalog.specs.get(key)
            if spec is None:
                return (None, [], [])
            return (spec, [key], [self.score(spec)])
        shortlist = self.catalog.select(
            task.capability,
            kinds=task.kinds,
            max_cost=task.max_cost,
            min_quality=task.min_quality,
            exclude=exclude,
            shortlist=5,
        )
        scored = sorted(
            ((self.score(spec), spec) for spec in shortlist),
            key=lambda pair: (-pair[0].total, pair[0].operation_key),
        )
        breakdowns = [breakdown for breakdown, _ in scored]
        chosen = scored[0][1] if scored else None
        return (chosen, [b.operation_key for b in breakdowns], breakdowns)

    def _record_selection(
        self, plan: Plan, task: PlanTask, state: TaskState,
        breakdowns: list[ScoreBreakdown],
    ) -> None:
        """Persist the selection reason in state and in the audit log."""
        if not breakdowns:
            return
        chosen = breakdowns[0]
        alternatives = "; ".join(b.reason for b in breakdowns[1:])
        state.selection_reason = (
            f"chose {chosen.reason}"
            + (f" over {alternatives}" if alternatives else " (only candidate)")
        )
        # T5: external note only; actor is the signing wrapper.
        self.kernel.call("audit_note", {
            "event_type": "external.orchestrator.selection",
            "subject": chosen.operation_key,
            "payload": {
                "plan_id": plan.id,
                "task_id": task.id,
                "chosen": chosen.to_record(),
                "alternatives": [b.to_record() for b in breakdowns[1:]],
            },
        })

    def _effective_resource(self, spec: AdapterSpec,
                            arguments: dict[str, Any],
                            fallback: str) -> str:
        """Kernel-derived resource wins over the plan's label (R7).

        T10: an explicit "none" template binds resource "none";
        the plan's label is never sent as a resource for it.
        """
        component = self.registry.get(spec.component_id, spec.version)
        operation = component.operation(spec.operation_id) if component else None
        if operation is not None \
                and operation.resource_template.strip() == "none":
            return "none"
        if operation is not None and operation.resource_template:
            try:
                derived = operation.derive_resource(arguments)
            except Exception:
                derived = None
            if derived:
                return derived
        return fallback

    def _register_context(self, context: ContextPack) -> str:
        """Register the task context pack in the kernel (T3).

        Returns the context_id execute will carry.  Registration is
        an owner act; the runtime wrapper cannot mint its own
        context, so without an owner registrar this fails closed.
        """
        if self.plan_approval is not None:
            # P1: the approval document's context was registered
            # by the kernel from the signed terms.
            return str(self._register_plan_approval()["context_id"])
        if context.id in self._registered_contexts:
            return context.id
        if self.context_registrar is None:
            raise OrchestrationError(
                "context registration requires a human owner "
                "envelope (T3): configure an owner context registrar "
                "for this runtime; execute accepts a registered "
                "context_id only, never an inline context")
        result = self.context_registrar(_context_record(context))
        context_id = str(result.get("context_id") or context.id)
        if context_id != context.id:
            raise OrchestrationError(
                "context registrar returned a different context_id")
        self._registered_contexts.add(context_id)
        return context_id

    # -- actor sessions (U6) ---------------------------------------------
    def _bound_runtime(self) -> str:
        return str(getattr(self.kernel, "principal_id", "")
                   or "runtime:simulated")

    def _open_session(self, *, context_id: str,
                      grant_id: str) -> dict[str, Any]:
        """Open this actor's session for one task context/grant.

        The proof comes from the configured opener (owner/human
        envelope, or labelled simulated proof); the wrapper client
        only transports it.  No opener on a non-simulated kernel
        fails closed -- executing without a session is not a path.
        """
        if self.plan_approval is not None:
            from .kernel.client import open_actor_session
            registered = self._register_plan_approval()
            return open_actor_session(
                self.kernel, actor_id=self.actor.id,
                bound_runtime_principal=self._bound_runtime(),
                context_id=context_id, grant_id=grant_id,
                plan_approval_id=str(
                    registered["plan_approval_id"]))
        if self.session_opener is None:
            raise OrchestrationError(
                "actor session requires a proof opener (U6): "
                "configure an owner/human session opener for this "
                "runtime; the runtime wrapper cannot mint a session "
                "or execute as the actor without one")
        return self.session_opener(
            actor_id=self.actor.id,
            bound_runtime_principal=self._bound_runtime(),
            context_id=context_id, grant_id=grant_id)

    def _close_session(self, session: dict[str, Any] | None) -> None:
        if not session:
            return
        try:
            from .kernel.client import close_actor_session
            close_actor_session(self.kernel, session)
        except Exception:  # noqa: BLE001 - expiry is the backstop silent-ok: best-effort cleanup of an already-dead resource
            pass

    @staticmethod
    def _with_session(payload: dict[str, Any],
                      session: dict[str, Any]) -> dict[str, Any]:
        from .kernel.client import with_actor_session
        return with_actor_session(payload, session)

    def _approval_for(
        self, *, context: ContextPack, spec: AdapterSpec, arguments: dict[str, Any],
        resource: str, idempotency_key: str,
        session: dict[str, Any] | None = None,
        grant_id: str = "",
    ) -> str | None:
        component = self.registry.get(spec.component_id, spec.version)
        operation = component.operation(spec.operation_id) if component else None
        needs = bool(
            operation
            and (
                operation.approval_required
                or operation.side_effect in {SideEffect.EXTERNAL_WRITE, SideEffect.IRREVERSIBLE}
            )
        )
        if not needs:
            return None
        if self.kernel.call("has_attempt", {
                "actor_id": self.actor.id,
                "operation_key": spec.operation_key,
                "idempotency_key": idempotency_key})["has_attempt"]:
            return None  # replay path; kernel decides before approval
        if session is None:
            raise OrchestrationError(
                "actor session required for action_digest/"
                "approval_request as the actor (U6)")
        digest = self.kernel.call("action_digest", self._with_session({
            "actor_id": self.actor.id,
            "context_id": self._register_context(context),
            "grant_id": grant_id,
            "component_id": spec.component_id,
            "operation_id": spec.operation_id,
            "resource": resource, "arguments": arguments,
            "idempotency_key": idempotency_key}, session))["action_digest"]
        # Reuse an existing pending/approved request for this exact digest.
        approval = None
        for candidate in self.kernel.call("approvals", {})["approvals"]:
            if candidate["action_digest"] == digest and candidate["requested_by"] == self.actor.id and candidate["status"] in {"pending", "approved"}:
                approval = candidate
                break
        if approval is not None and approval["status"] == "approved":
            return approval["id"]
        if approval is None:
            approval = self.kernel.call(
                "approval_request", self._with_session({
                    "action_digest": digest, "actor_id": self.actor.id,
                    "context_id": context.id, "grant_id": grant_id,
                    "summary": f"Orchestrated {spec.operation_key} on {resource}",
                }, session))["approval"]
        # U3: waiting_approval transition must name this approval.
        self._pending_approval.approval_id = approval["id"]
        # A configured approver identity alone is not approval: the
        # orchestrator must never approve its own request.  Only an
        # external approval_provider decision (or an approval already
        # recorded by an external actor) can move it to approved.
        decision = None
        if self.approval_provider is not None:
            decision = self.approval_provider(spec.operation_key, digest)
        if decision is None:
            raise ApprovalError(
                f"approval required; waiting for external approval {approval['id']} "
                f"for action_digest {digest}"
            )
        if isinstance(decision, str):
            chosen = next(
                (a for a in self.kernel.call("approvals", {})["approvals"]
                 if a["id"] == decision), None)
            if chosen is None or chosen["action_digest"] != digest or chosen["status"] != "approved":
                raise ApprovalError("external approval provider returned an invalid approval")
            return chosen["id"]
        if isinstance(decision, dict):
            # Signed envelope from an enrolled human (production path).
            self.kernel.call("approve", {
                "approval_id": approval["id"], "envelope": decision})
            return approval["id"]
        # Identity returned by the external provider is its decision;
        # the kernel honours it only in simulated systems (R1).
        self.kernel.call("approve", {
            "approval_id": approval["id"],
            "approver": _identity_record(decision)})
        return approval["id"]

    def _execute_once(
        self,
        plan: Plan,
        task: PlanTask,
        root: dict[str, Any],
        spec: AdapterSpec,
        arguments: dict[str, Any],
        *,
        attempt_number: int,
        resource: str | None = None,
        operation_override: tuple[str, str] | None = None,
        idempotency_suffix: str = "",
        task_phase: str = "execute",
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        # Every kind (model included) executes only through the
        # kernel execute message; the returned attempt meta is the
        # ledger evidence task_transition later presents (U3).
        component_id, operation_id = operation_override or (spec.component_id, spec.operation_id)
        operation_key = f"{component_id}:{operation_id}"
        resource = self._effective_resource(
            spec, arguments, resource or task.resource)
        # Round 5 P3: the kernel derives the plan-task
        # idempotency key from (plan_id, task_id, phase,
        # attempt_no); the carrier never chooses it.  The same
        # value is recomputed here only to bind an approval
        # action_digest to the attempt the kernel will record.
        # Retries/resumes reuse attempt_number, so the derived key
        # is stable exactly where the old carrier key was.
        idempotency_key = plan_task_idempotency_key(
            plan.id, task.id, task_phase, attempt_number)
        context = ContextPack(
            id=f"ctx-{plan.id}-{task.id}-{operation_key}",
            goal=task.goal or plan.goal,
            allowed_operations=frozenset({operation_key}),
            allowed_resources=(resource,),
            policy_profile=(
                "read_only" if spec.side_effect is SideEffect.READ_ONLY else "approved_write"
            ),
            risk_level="medium" if spec.side_effect is not SideEffect.READ_ONLY else "low",
            success_criteria=(f"environment:{task.environment}",),
        )
        context_id = self._register_context(context)
        # U6: one session per task attempt, bound to the actor,
        # this wrapper, the task context and the plan root grant;
        # the per-task child grant below is a narrowing descendant
        # of the session grant, so the same session proves
        # action_digest, approval_request and execute.  Closed
        # explicitly afterwards; expiry is only the backstop.
        session = self._open_session(
            context_id=context_id, grant_id=str(root["id"]))
        try:
            approval_id = self._approval_for(
                context=context, spec=spec, arguments=arguments,
                resource=resource, idempotency_key=idempotency_key,
                session=session, grant_id=str(root["id"]),
            )
            from datetime import datetime as _datetime
            root_expires = _datetime.fromisoformat(root["expires_at"])
            remaining_root = max(60, int((root_expires - utcnow()).total_seconds()))
            child_ttl = min(900, remaining_root)
            if task.timeout_seconds:
                child_ttl = min(remaining_root, max(child_ttl, int(task.timeout_seconds) + 60))
            budget_units = max(1, int(math.ceil(spec.cost_units)))
            child = self.kernel.call("grant_issue_child", {
                "parent_grant_id": root["id"], "subject": self.actor.id,
                "operations": [operation_key], "resources": [resource],
                "scopes": sorted(spec.required_scopes),
                "ttl_seconds": child_ttl, "max_calls": 1,
                "budget_units": budget_units,
                "context_pack_id": context_id})["grant"]
            result = self.kernel.call("execute", self._with_session({
                "actor_id": self.actor.id,
                "context_id": context_id,
                "grant_id": child["id"],
                "component_id": component_id,
                "operation_id": operation_id,
                "arguments": arguments,
                # T10: "none" operations receive no resource field value.
                "resource": None if resource == "none" else resource,
                # P3: plan-task binding; no carrier idempotency key.
                "plan_id": plan.id, "task_id": task.id,
                "task_phase": task_phase,
                "attempt_no": attempt_number,
                "approval_id": approval_id,
                "budget_cost": max(1, int(math.ceil(spec.cost_units))),
            }, session))
        finally:
            self._close_session(session)
        meta = {
            "attempt_id": str(result.get("attempt_id") or ""),
            "result_digest": str(result.get("result_digest") or ""),
            "actor_id": self.actor.id,
            "operation_key": operation_key,
            "idempotency_key": str(
                result.get("idempotency_key") or idempotency_key),
            "approval_id": approval_id or "",
        }
        return dict(result["result"]), meta

    @staticmethod
    def _apply_attempt_meta(state: TaskState, meta: dict[str, Any],
                            *, compensation: bool = False) -> None:
        if compensation:
            state.compensation_attempt_id = meta["attempt_id"]
            state.compensation_result_digest = meta["result_digest"]
            state.compensation_operation_key = meta["operation_key"]
            state.compensation_idempotency_key = \
                meta["idempotency_key"]
            return
        state.attempt_id = meta["attempt_id"]
        state.result_digest = meta["result_digest"]
        state.actor_id = meta["actor_id"]
        state.operation_key = meta["operation_key"]
        state.idempotency_key = meta["idempotency_key"]
        if meta.get("approval_id"):
            state.approval_id = meta["approval_id"]

    def _run_task(
        self,
        plan: Plan,
        task: PlanTask,
        root: dict[str, Any],
        dep_results: dict[str, dict[str, Any]],
    ) -> None:
        state = self._state(plan, task)
        if state.status in {"succeeded", "compensated"}:
            return
        # Human waiting: poll the check operation through the gateway.
        if state.status == "waiting_human" and state.human_task_id and state.selected_operation:
            component_id = state.selected_operation.partition(":")[0]
            spec = self.catalog.specs.get(f"{component_id}:check_task")
            if spec is not None:
                budget_error = self._check_budget(plan, spec)
                if budget_error:
                    state.status = "failed"
                    state.error = scrub_text(f"budget_exceeded: {budget_error}")
                    self._save_state(state)
                    return
                try:
                    poll_no = self._poll_counts.get(state.id, 0) + 1
                    self._poll_counts[state.id] = poll_no
                    result, meta = self._execute_once(
                        plan, task, root, spec,
                        {"human_task_id": state.human_task_id,
                         "assignee": str(task.arguments.get("assignee", ""))},
                        attempt_number=state.attempts * 1000 + poll_no,
                        task_phase="poll",
                    )
                    self._apply_attempt_meta(state, meta)
                except Exception as exc:  # noqa: BLE001 - recorded as task error
                    state.error = scrub_text(f"{type(exc).__name__}: {exc}")[:500]
                    self._save_state(state)
                    return
                result = redact(result)
                if result.get("task_status") == "completed":
                    state.status = "succeeded"
                    state.result = result
                    state.error = ""
                elif result.get("task_status") in {"rejected", "expired"}:
                    state.status = "failed"
                    state.error = f"human task {result.get('task_status')}"
                    state.result = result
                else:
                    state.result = result
                self._save_state(state)
                return

        try:
            arguments = _resolve_templates(task.arguments, dep_results)
        except OrchestrationError as exc:
            state.status = "failed"
            state.error = str(exc)
            self._save_state(state)
            return
        if not isinstance(arguments, dict):
            state.status = "failed"
            state.error = "task arguments must resolve to an object"
            self._save_state(state)
            return

        exclude: set[str] = set()
        # Single-writer per resource for writes; reads run in parallel.
        spec_peek, _, _ = self._select(task, frozenset())
        is_write = spec_peek is not None and spec_peek.side_effect is not SideEffect.READ_ONLY
        lock = self._resource_lock(task.resource) if is_write else None
        if lock is not None:
            lock.acquire()
        try:
            with self._lock:
                self._active += 1
                self.max_concurrent_observed = max(
                    self.max_concurrent_observed, self._active
                )
            try:
                self._run_task_attempts(plan, task, root, arguments, state, exclude)
            finally:
                with self._lock:
                    self._active -= 1
        finally:
            if lock is not None:
                lock.release()

    def _run_task_attempts(
        self,
        plan: Plan,
        task: PlanTask,
        root: dict[str, Any],
        arguments: dict[str, Any],
        state: TaskState,
        exclude: set[str],
    ) -> None:
        max_attempts = task.retries + 1
        # On resume of a running task, re-enter the same attempt number so
        # the gateway idempotency key is identical (replay or block).
        start_attempt = state.attempts if state.status == "running" and state.attempts else 1
        for attempt_number in range(start_attempt, max_attempts + 1):
            if plan.cancel_requested:
                state.status = "cancelled"
                self._save_state(state)
                return
            spec, shortlist, breakdowns = self._select(task, frozenset(exclude))
            state.shortlist = shortlist
            if spec is None:
                state.status = "failed"
                state.error = f"no allowed capability for {task.capability or task.component_id}"
                self._save_state(state)
                return
            budget_error = self._check_budget(plan, spec)
            if budget_error:
                state.status = "failed"
                state.error = f"budget_exceeded: {budget_error}"
                self._feedback(plan, task, spec, state.error)
                self._save_state(state)
                return
            state.selected_operation = spec.operation_key
            state.operation_key = spec.operation_key
            # Clear stale attempt evidence: this attempt has not
            # succeeded yet, and a running state must not carry a
            # previous attempt's proof.
            state.attempt_id = ""
            state.result_digest = ""
            state.idempotency_key = ""
            self._record_selection(plan, task, state, breakdowns)
            state.attempts = attempt_number
            state.status = "running"
            state.context_id = f"ctx-{plan.id}-{task.id}-{attempt_number}"
            self._save_state(state)
            started = time.perf_counter()
            try:
                if task.timeout_seconds:
                    outcome: dict[str, Any] = {}
                    def call() -> None:
                        try:
                            outcome["result"], outcome["meta"] = \
                                self._execute_once(
                                    plan, task, root, spec, arguments,
                                    attempt_number=attempt_number,
                                )
                        except BaseException as exc:  # re-raised below if in time
                            outcome["error"] = exc
                    thread = threading.Thread(target=call, daemon=True)
                    thread.start()
                    thread.join(task.timeout_seconds)
                    if thread.is_alive():
                        raise FutureTimeout()
                    if "error" in outcome:
                        raise outcome["error"]
                    result, meta = outcome["result"], outcome["meta"]
                else:
                    result, meta = self._execute_once(
                        plan, task, root, spec, arguments, attempt_number=attempt_number
                    )
            except FutureTimeout:
                # The underlying call may still land; that is an unknown
                # outcome, not a clean failure.  Never retry blindly.
                latency = (time.perf_counter() - started) * 1000
                self.catalog.record_outcome(
                    spec.operation_key, success=False, latency_ms=latency, error="timeout"
                )
                state.status = "blocked_unknown"
                state.error = f"task timed out after {task.timeout_seconds}s; outcome unknown"
                state.latency_ms = latency
                self._feedback(plan, task, spec, state.error)
                self._save_state(state)
                return
            except (UnknownOutcomeBlocked, UnknownOutcomeError) as exc:
                latency = (time.perf_counter() - started) * 1000
                self.catalog.record_outcome(
                    spec.operation_key, success=False, latency_ms=latency, error=scrub_text(str(exc))
                )
                state.status = "blocked_unknown"
                state.error = scrub_text(str(exc))[:500]
                state.latency_ms = latency
                self._feedback(plan, task, spec, state.error)
                self._save_state(state)
                return
            except PolicyDenied as exc:
                # Policy denial is not retryable and feedback must not
                # route around it.
                state.status = "failed"
                state.error = scrub_text(f"policy denied: {exc}")[:500]
                self._feedback(plan, task, spec, state.error)
                self._save_state(state)
                return
            except ApprovalError as exc:
                state.status = "waiting_approval"
                state.approval_id = getattr(
                    self._pending_approval, "approval_id", "")
                state.error = scrub_text(str(exc))[:500]
                self._save_state(state)
                return
            except Exception as exc:  # noqa: BLE001
                latency = (time.perf_counter() - started) * 1000
                error = scrub_text(f"{type(exc).__name__}: {exc}")[:500]
                if spec.side_effect is not SideEffect.READ_ONLY:
                    # A handler error after dispatch may follow a real
                    # effect.  Switching capability/retrying could repeat
                    # it, so block for reconciliation with the stable key.
                    self.catalog.record_outcome(spec.operation_key, success=False, latency_ms=latency, error=error)
                    self._feedback(plan, task, spec, error)
                    state.status = "blocked_unknown"
                    state.error = error
                    state.latency_ms = latency
                    self._save_state(state)
                    return
                self.catalog.record_outcome(
                    spec.operation_key, success=False, latency_ms=latency, error=error
                )
                self._feedback(plan, task, spec, error)
                state.error = error
                state.latency_ms = latency
                exclude.add(spec.operation_key)
                if attempt_number < max_attempts:
                    state.status = "pending"
                    self._save_state(state)
                    continue
                state.status = "failed"
                self._save_state(state)
                return

            latency = (time.perf_counter() - started) * 1000
            self.catalog.record_outcome(
                spec.operation_key, success=True, latency_ms=latency
            )
            state.latency_ms = latency
            self._apply_attempt_meta(state, meta)
            state.result = redact(result)
            # Model output is untrusted data (P9.6): mark it before it can
            # flow into dependent arguments.  It can never change the
            # dependent task's resource, grant, or policy -- those are
            # fixed by the plan and DelegationAuthority.
            state.result_trust = "untrusted" if spec.kind == "model" else ""
            state.error = ""
            if (
                result.get("status") == "pending"
                and result.get("human_task_id")
                and spec.operation_id == "assign_task"
            ):
                state.status = "waiting_human"
                state.human_task_id = str(result["human_task_id"])
            else:
                state.status = "succeeded"
            self._save_state(state)
            return

    def _feedback(self, plan: Plan, task: PlanTask, spec: AdapterSpec, error: str) -> None:
        with self._lock:
            plan.feedback.append(
                {
                    "task_id": task.id,
                    "operation": spec.operation_key,
                    "error": scrub_text(error)[:300],
                    "at": utcnow().isoformat(),
                    "effect": "re-rank selection and annotate next context; policy unchanged",
                }
            )
            self._save_plan(plan)

    @staticmethod
    def _topological_order(plan: Plan) -> list[PlanTask]:
        """Deterministic topological order (plan order breaks ties)."""
        index = {task.id: i for i, task in enumerate(plan.tasks)}
        indegree = {task.id: len(task.depends_on) for task in plan.tasks}
        dependents: dict[str, list[str]] = {task.id: [] for task in plan.tasks}
        for task in plan.tasks:
            for dep in task.depends_on:
                dependents[dep].append(task.id)
        ready = sorted(
            (t for t in plan.tasks if indegree[t.id] == 0),
            key=lambda t: index[t.id],
        )
        ordered: list[PlanTask] = []
        by_id = {task.id: task for task in plan.tasks}
        while ready:
            current = ready.pop(0)
            ordered.append(current)
            for nxt in dependents[current.id]:
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    ready.append(by_id[nxt])
            ready.sort(key=lambda t: index[t.id])
        # _validate already rejects cycles; fall back to plan order rather
        # than silently dropping a task from compensation.
        return ordered if len(ordered) == len(plan.tasks) else list(plan.tasks)

    def _compensate(self, plan: Plan, root: dict[str, Any]) -> None:
        """Saga compensation (P9.3): reverse dependency order, via gateway.

        Each compensation is a fresh governed call -- its own narrowed
        child grant, policy check, and approval -- never a direct handler
        invocation, so undoing an effect cannot bypass the rules that
        governed doing it.  A failed compensation is recorded and the
        remaining compensations still run.
        """
        succeeded = [
            task
            for task in self._topological_order(plan)
            if self._state(plan, task).status == "succeeded" and task.compensation
        ]
        for position, task in enumerate(reversed(succeeded)):
            state = self._state(plan, task)
            comp = task.compensation or {}
            component_id = str(comp.get("component_id", ""))
            operation_id = str(comp.get("operation_id", ""))
            spec = self.catalog.specs.get(f"{component_id}:{operation_id}")
            if spec is None:
                continue
            results = self._results_snapshot(plan, include_compensated=True)
            budget_error = self._check_budget(plan, spec)
            if budget_error:
                state.error = scrub_text(f"compensation budget_exceeded: {budget_error}")
                self._save_state(state)
                continue
            try:
                arguments = _resolve_templates(comp.get("arguments", {}), results)
                result, meta = self._execute_once(
                    plan, task, root, spec, arguments,
                    attempt_number=max(1, state.attempts),
                    resource=str(comp.get("resource", task.resource)),
                    task_phase="compensate",
                )
            except Exception as exc:  # noqa: BLE001
                state.error = scrub_text(f"compensation failed: {type(exc).__name__}: {exc}")[:500]
                self._save_state(state)
                continue
            # Mirror base is the ledger result, not the stored mirror.
            base_result = self._ledger_result(state)
            self._apply_attempt_meta(state, meta, compensation=True)
            state.status = "compensated"
            state.result = {**base_result, "compensation": redact(result)}
            self._save_state(state)
            self.kernel.call("audit_note", {
                "event_type": "external.orchestrator.compensation",
                "subject": spec.operation_key,
                "payload": {
                    "plan_id": plan.id,
                    "task_id": task.id,
                    "reverse_order_position": position,
                    "resource": str(comp.get("resource", task.resource)),
                },
            })

    # -- workflow adapter ---------------------------------------------------
    def workflow_handler(self, subplan: Plan) -> Callable[[dict[str, Any]], dict[str, Any]]:
        """A workflow component whose steps are a governed sub-DAG.

        Every sub-step still executes through the gateway; the workflow
        adapter itself holds no tool handles.
        """

        def run_workflow(arguments: dict[str, Any]) -> dict[str, Any]:
            plan = Plan(
                id=f"{subplan.id}-{uuid.uuid4().hex[:8]}",
                goal=subplan.goal,
                tasks=subplan.tasks,
                max_parallel=subplan.max_parallel,
                max_calls=subplan.max_calls,
                max_cost_units=subplan.max_cost_units,
                max_seconds=subplan.max_seconds,
            )
            self.submit(plan)
            status = self.run(plan.id)
            if status["status"] != "succeeded":
                raise OrchestrationError(
                    f"workflow {subplan.id} ended {status['status']}"
                )
            return {
                "workflow": subplan.id,
                "status": status["status"],
                "tasks": {
                    task["task_id"]: task["result"] for task in status["tasks"]
                },
                "input": redact(arguments),
            }

        return run_workflow


def owner_root_grant_issuer(owner_client: Any, *, owner: Identity,
                            owner_key_bytes: bytes):
    """Root-grant issuer: owner transport + owner envelope (T4).

    The owner key is supplied explicitly by the operator who runs
    this process; holding it here is a declared delegation, and
    every grant is signed over its exact fields and audited by the
    kernel as issued by that owner.
    """
    from .kernel.client import sign_root_grant_envelope

    def issue(fields: dict[str, Any]) -> dict[str, Any]:
        envelope = sign_root_grant_envelope(
            issuer=owner, issuer_key_bytes=owner_key_bytes,
            fields=fields)
        return owner_client.call("grant_issue_root", {
            **fields, "issuer_envelope": envelope})["grant"]

    return issue


def owner_context_registrar(owner_client: Any, *, owner: Identity,
                            owner_key_bytes: bytes):
    """Context registrar: owner transport + owner envelope (T3).

    Holding the owner key here is the same declared operator
    delegation as owner_root_grant_issuer; every pack is signed
    over its exact fields and audited by the kernel.
    """
    from .kernel.client import sign_context_register_envelope

    def register(fields: dict[str, Any]) -> dict[str, Any]:
        envelope = sign_context_register_envelope(
            owner=owner, owner_key_bytes=owner_key_bytes,
            fields=fields)
        return owner_client.call("context_register", {
            "fields": fields, "envelope": envelope})

    return register


def owner_session_opener(client: Any, *, signer: Identity,
                         signer_key_bytes: bytes):
    """Actor-session opener: proof envelope from above (U6).

    For a machine actor the signer is the human owner proving the
    plan; for a human actor the signer must be that human
    themselves (the kernel refuses anyone else).  Holding the
    signer key in this process is the same declared operator
    delegation as owner_root_grant_issuer; the runtime client only
    transports the envelope and receives the one-time session key.
    """
    from .kernel.client import open_actor_session

    def open_session(**kwargs: Any) -> dict[str, Any]:
        return open_actor_session(
            client, signer=signer,
            signer_key_bytes=signer_key_bytes, **kwargs)

    return open_session


def simulated_session_opener(client: Any):
    """Labelled simulated session proof for demo/reference only.

    The simulated kernel audits these as
    actor_session.opened_simulated; a non-simulated kernel has no
    simulated_proof field at all and refuses it as unknown.
    """
    from .kernel.client import open_actor_session

    def open_session(**kwargs: Any) -> dict[str, Any]:
        return open_actor_session(client, simulated=True, **kwargs)

    return open_session


def simulated_context_registrar(client: Any):
    """Labelled simulated context registration (demo/reference)."""
    def register(fields: dict[str, Any]) -> dict[str, Any]:
        return client.call("context_register", {"fields": fields})

    return register


def simulated_root_grant_issuer(client: Any, *, owner: Identity):
    """Labelled simulated issuer for demo/reference systems only.

    The simulated kernel audits these as grant.issued_simulated;
    a non-simulated kernel refuses envelope-less root grants.
    """
    def issue(fields: dict[str, Any]) -> dict[str, Any]:
        return client.call("grant_issue_root", {
            **fields,
            "simulated_issuer": {"id": owner.id, "kind": owner.kind}})["grant"]

    return issue


def client_orchestrator(client: Any, *, simulated: bool = False,
                        actor: Identity | None = None,
                        owner_client: Any | None = None,
                        owner: Identity | None = None,
                        owner_key_bytes: bytes | None = None,
                        session_signer: Identity | None = None,
                        session_signer_key_bytes: bytes | None = None,
                        plan_approval: dict[str, Any] | None = None,
                        ) -> Orchestrator:
    """Build a client-side Orchestrator against a kernel process.

    Catalog/registry are metadata replicas fetched from the kernel;
    plans/tasks persist as kernel-owned state (plan_save /
    task_transition / orchestration_load, U3) -- this signature is
    the resume path, and a forged or MAC-tampered task record
    fails closed at construction; execution and
    authority go through signed KernelClient messages only.  Root
    grants need an owner issuer (owner_client + owner key) on a
    non-simulated profile; simulated systems use the labelled
    simulated issuer.  Actor sessions (U6) open by the same owner
    proof, or by ``session_signer`` when the actor is a human who
    must prove themselves; simulated systems use the labelled
    simulated session proof.
    """
    from .catalog import catalog_view, registry_replica
    from .kernel.client import KernelOrchestrationStore

    info = client.call("universal_info", {})
    catalog_payload = client.call("catalog", {})
    registry = registry_replica(catalog_payload)
    catalog = catalog_view(client, catalog_payload, registry)
    info_owner = Identity(id=info["owner"]["id"], kind=info["owner"]["kind"])
    approver = Identity(id=info["approver"]["id"], kind=info["approver"]["kind"])
    if simulated:
        issuer = simulated_root_grant_issuer(client, owner=info_owner)
        registrar = simulated_context_registrar(client)
        opener = simulated_session_opener(client)
    elif owner_client is not None and owner is not None \
            and owner_key_bytes is not None:
        issuer = owner_root_grant_issuer(
            owner_client, owner=owner, owner_key_bytes=owner_key_bytes)
        registrar = owner_context_registrar(
            owner_client, owner=owner, owner_key_bytes=owner_key_bytes)
        opener = owner_session_opener(
            client,
            signer=session_signer or owner,
            signer_key_bytes=(
                session_signer_key_bytes
                if session_signer_key_bytes is not None
                else owner_key_bytes))
    elif session_signer is not None \
            and session_signer_key_bytes is not None:
        issuer = None
        registrar = None
        opener = owner_session_opener(
            client, signer=session_signer,
            signer_key_bytes=session_signer_key_bytes)
    else:
        issuer = None
        registrar = None
        opener = None
    if actor is None and plan_approval is not None:
        # The signed document names the machine actor(s); the
        # first is this orchestrator's actor (bound beforehand by
        # an owner envelope, verified by the kernel at execute).
        approved_actors = plan_approval.get("actors") or []
        if approved_actors:
            actor = Identity(
                id=str(approved_actors[0]["actor_id"]), kind="agent")
    return Orchestrator(
        kernel_client=client,
        registry=registry,
        catalog=catalog,
        owner=owner or info_owner,
        actor=actor or Identity(id=info["actor"]["id"], kind=info["actor"]["kind"]),
        plan_approval=plan_approval,
        approver=approver,
        approval_provider=(
            (lambda _operation, _digest: approver) if simulated else None),
        approval_mode="simulated" if simulated else "human",
        store=KernelOrchestrationStore(client),
        root_grant_issuer=issuer,
        context_registrar=registrar,
        session_opener=opener,
    )
