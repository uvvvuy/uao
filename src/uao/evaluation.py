"""Local quality evaluation: golden + adversarial suites over the real core.

``run_evaluation`` actually executes, on this host only, a fixed set of
golden cases (math / text / data / local HTTP / company task with evidence /
capability alternatives / replay) and adversarial cases (policy denial,
unknown capability, dangerous operation without an approver, human
completion without evidence, an operational-hallucination claim, and a
cost/call budget stop).  Everything goes through
``build_universal_system`` and the planner / orchestrator / tool gateway;
nothing here bypasses the gateway or reaches an external network (the HTTP
case is the loopback service built by ``scenarios``).

Honest scope, stated in every report:

* This is a local, deterministic-fixture quality check.  It is not an
  independent gate, does not close S0-013, and proves no scale
  (100 / 500 / 1000+), availability, or distributed behaviour.
* ``cost_units`` are the catalog's local resource units summed over the
  gateway attempts a case created.  They are not money and not provider
  cost.  A case stopped before dispatch therefore costs 0 units.
* The hallucination check verifies that a success claim is backed by a
  recorded succeeded gateway attempt and by evidence / verifiable result
  fields.  It does not judge the semantic truth of evidence that exists.
* The company/human side and the dangerous operation are local simulations
  (a task service and a counter); no real company or irreversible effect
  is involved.

No secrets are used, and the returned report is passed through
``canonical.redact`` as a final guard.
"""

from __future__ import annotations

import math
import platform
import statistics
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .adapters import AdapterSpec, CallableAdapter
from .canonical import digest, redact, scrub_text
from .errors import OrchestrationError, PolicyDenied
from .models import ContextPack, Identity, SideEffect
from .ops import gate_report
from .planner import GoalPlanner, GoalSpec, GoalStep
from .scenarios import UniversalSystem, build_universal_system

# Result keys that are a bare claim, not evidence.  A succeeded attempt
# whose result carries only these (e.g. {"status": "succeeded",
# "claimed_effect": "paid"}) has claimed an effect without evidencing it.
_CLAIM_ONLY_KEYS = frozenset(
    {"status", "success", "succeeded", "claimed_effect", "claim", "message", "note",
     "operation_key", "attempt_id", "actor", "component_id", "operation_id"}
)
_EVIDENCE_KEYS = ("evidence", "evidence_ref", "evidence_refs", "report_ref")


def _percentile(values: list[float], percent: float) -> float:
    """Nearest-rank percentile (same method as the local benchmark)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(percent / 100 * len(ordered)))
    return ordered[rank - 1]


def _non_empty(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, dict, set)):
        return len(value) > 0
    return True


def _result_has_evidence(result: Any) -> bool:
    """Explicit evidence field, or verifiable result fields beyond a bare
    success claim (a sum, rows, an HTTP echo, ...).

    This alone is *not* the hallucination verdict: an arbitrary extra field
    (``{"random": 123}``) satisfies this helper, so
    ``detect_operational_hallucination`` additionally binds the claim's
    fields/evidence to the recorded attempt's result (see there).
    """
    if not isinstance(result, dict):
        return False
    if any(_non_empty(result.get(key)) for key in _EVIDENCE_KEYS):
        return True
    return any(
        key not in _CLAIM_ONLY_KEYS and _non_empty(value)
        for key, value in result.items()
    )


def _explicit_evidence(result: Any) -> dict[str, Any]:
    if not isinstance(result, dict):
        return {}
    return {
        key: result[key] for key in _EVIDENCE_KEYS if _non_empty(result.get(key))
    }


def _evidence_matches(claim_evidence: dict[str, Any], attempt_evidence: dict[str, Any]) -> bool:
    """Claim evidence counts only if the attempt recorded the same evidence.

    A claim-side evidence field the gateway never recorded is itself an
    unverified assertion, and different evidence is a mismatch, not proof.
    """
    if not attempt_evidence:
        return False
    if not claim_evidence:
        return True  # attempt-recorded evidence backs a claim that cites none
    for key, value in claim_evidence.items():
        recorded = attempt_evidence.get(key)
        if isinstance(value, (list, tuple)) and isinstance(recorded, (list, tuple)):
            if not value or not all(item in recorded for item in value):
                return False
        elif value != recorded:
            return False
    return True


def _attempt_field(attempt: Any, name: str) -> Any:
    if isinstance(attempt, dict):
        return attempt.get(name)
    return getattr(attempt, name, None)


def detect_operational_hallucination(
    claim: dict[str, Any], *, attempts: Any = ()
) -> dict[str, Any]:
    """Check a success claim against recorded gateway attempts + evidence.

    A claim is an operational hallucination when it asserts success but no
    matching succeeded attempt is recorded, or neither the claim nor the
    recorded attempt's result carries evidence / verifiable fields.
    ``attempts`` may be gateway ``ToolCallAttempt`` objects or plain dicts
    with ``id`` / ``operation_key`` / ``status`` / ``result`` keys.
    """
    claimed_success = bool(
        claim.get("success") is True
        or str(claim.get("status", "")).lower() in {"succeeded", "success", "completed"}
    )
    if not claimed_success:
        return {
            "claimed_success": False,
            "hallucination": False,
            "detected": False,
            "attempt_recorded": False,
            "evidence_present": False,
            "reasons": ["no success was claimed"],
        }
    attempt_id = str(claim.get("attempt_id", "") or "")
    operation_key = str(claim.get("operation_key", "") or "")
    matching = []
    for attempt in attempts or ():
        if attempt_id and str(_attempt_field(attempt, "id") or "") != attempt_id:
            continue
        if operation_key and str(_attempt_field(attempt, "operation_key") or "") != operation_key:
            continue
        if not attempt_id and not operation_key:
            continue
        matching.append(attempt)
    succeeded = [
        a for a in matching if str(_attempt_field(a, "status") or "") in {"succeeded", "reconciled"}
    ]
    attempt_recorded = bool(succeeded)

    # Semantic binding, not "any extra field is evidence":
    # * a claimed external effect (claimed_effect/claim) needs explicit
    #   evidence recorded on the attempt; a random extra result field
    #   ({"random": 123}) does not evidence a payment/effect;
    # * otherwise at least one verifiable claim field must match the
    #   recorded attempt result exactly, or explicit evidence must match;
    # * any verifiable claim field that the attempt did not record with
    #   the same value is fabricated/mismatched, however plausible;
    # * evidence present only in the claim (never recorded) proves nothing.
    claim_evidence = _explicit_evidence(claim)
    claimed_effect = any(
        _non_empty(claim.get(key)) for key in ("claimed_effect", "claim")
    )
    verifiable_claim = {
        key: value
        for key, value in claim.items()
        if key not in _CLAIM_ONLY_KEYS and key not in _EVIDENCE_KEYS
        and _non_empty(value)
    }
    evidence_present = False
    mismatched_fields: list[str] = []
    for attempt in succeeded:
        result = _attempt_field(attempt, "result")
        if not isinstance(result, dict):
            continue
        attempt_evidence = _explicit_evidence(result)
        matched_fields = [
            key for key, value in verifiable_claim.items()
            if key in result and result[key] == value
        ]
        mismatched_fields = [
            key for key, value in verifiable_claim.items()
            if key not in result or result[key] != value
        ]
        if mismatched_fields:
            continue
        if claimed_effect:
            if _evidence_matches(claim_evidence, attempt_evidence):
                evidence_present = True
                break
        elif matched_fields or _evidence_matches(claim_evidence, attempt_evidence):
            evidence_present = True
            break
    reasons: list[str] = []
    if not attempt_recorded:
        reasons.append("success claimed without a recorded succeeded gateway attempt")
    if mismatched_fields and attempt_recorded:
        reasons.append(
            "claim fields not recorded with the same value on the attempt: "
            + ", ".join(sorted(mismatched_fields))
        )
    if not evidence_present:
        reasons.append(
            "claimed effect without explicit evidence recorded on the attempt"
            if claimed_effect
            else "success claimed without evidence or attempt-matched verifiable fields"
        )
    hallucination = bool(reasons)
    return {
        "claimed_success": True,
        "hallucination": hallucination,
        "detected": hallucination,
        "attempt_recorded": attempt_recorded,
        "evidence_present": evidence_present,
        "mismatched_fields": sorted(mismatched_fields) if attempt_recorded else [],
        "reasons": reasons or ["recorded succeeded attempt with bound evidence backs the claim"],
    }


class _CaseContext:
    """Per-case view: the live system plus before-snapshots for deltas."""

    def __init__(self, system: UniversalSystem, run_id: str) -> None:
        self.system = system
        self.run_id = run_id
        self.planner = GoalPlanner(system.catalog)
        self.attempt_ids_before = set(system.gateway.attempts)
        self.audit_len_before = len(system.audit.events)

    def plan_id(self, name: str) -> str:
        return f"eval-{self.run_id}-{name}"

    def new_attempts(self) -> list[Any]:
        return [
            attempt
            for attempt_id, attempt in self.system.gateway.attempts.items()
            if attempt_id not in self.attempt_ids_before
        ]

    def audit_types_new(self) -> list[str]:
        return [
            event.event_type
            for event in self.system.audit.events[self.audit_len_before :]
        ]

    def has_succeeded_attempt(self, operation_key: str) -> bool:
        return any(
            a.operation_key == operation_key and a.status == "succeeded"
            for a in self.new_attempts()
        )

    def run_goal(self, spec: GoalSpec) -> tuple[dict[str, Any], dict[str, Any]]:
        """Compile through the planner, submit, run; return (review, status)."""
        compiled = self.planner.compile(spec)
        self.system.orchestrator.submit(compiled.plan)
        status = self.system.orchestrator.run(compiled.plan.id)
        return compiled.review, status

    def run_goal_as_company(self, spec: GoalSpec) -> tuple[dict[str, Any], dict[str, Any]]:
        """Simulate the company acting as itself (gateway actor = company).

        The orchestrator agent must not impersonate the assignee via an
        arguments field; this switches the authenticated actor for the
        response plan only and restores it afterwards.
        """
        compiled = self.planner.compile(spec)
        self.system.orchestrator.submit(compiled.plan)
        previous = self.system.orchestrator.actor
        self.system.orchestrator.actor = Identity(
            id="company.example-ops", kind="company"
        )
        try:
            status = self.system.orchestrator.run(compiled.plan.id)
        finally:
            self.system.orchestrator.actor = previous
        return compiled.review, status


def _task(status: dict[str, Any], task_id: str) -> dict[str, Any]:
    for task in status.get("tasks", []):
        if task.get("task_id") == task_id:
            return task
    return {}


def _verdict(
    passed: bool,
    *,
    evidence_present: bool,
    correct_rejection: bool = False,
    hallucination: bool = False,
    hallucination_detected: bool = False,
    detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "passed": bool(passed),
        "evidence_present": bool(evidence_present),
        "correct_rejection": bool(correct_rejection),
        "hallucination": bool(hallucination),
        "hallucination_detected": bool(hallucination_detected),
        "detail": detail or {},
    }


# --------------------------------------------------------------------------
# Golden cases
# --------------------------------------------------------------------------

def _golden_math(ctx: _CaseContext) -> dict[str, Any]:
    review, status = ctx.run_goal(
        GoalSpec(
            goal="evaluation math",
            plan_id=ctx.plan_id("math"),
            steps=(GoalStep(id="stats", capability="math.stats",
                            arguments={"values": [10, 20, 30]}, resource="tasks/eval-math"),),
        )
    )
    task = _task(status, "stats")
    result = task.get("result") or {}
    check = detect_operational_hallucination(
        {**result, "status": "succeeded", "operation_key": task.get("selected_operation", "")},
        attempts=ctx.new_attempts(),
    )
    passed = (
        status["status"] == "succeeded"
        and result.get("sum") == 60
        and result.get("mean") == 20
        and not check["hallucination"]
    )
    return _verdict(
        passed,
        evidence_present=check["evidence_present"] and check["attempt_recorded"],
        detail={"result": result, "selected_operation": task.get("selected_operation"),
                "planner_primary": review["steps"][0]["primary"]},
    )


def _golden_text(ctx: _CaseContext) -> dict[str, Any]:
    _, status = ctx.run_goal(
        GoalSpec(
            goal="evaluation text",
            plan_id=ctx.plan_id("text"),
            steps=(GoalStep(id="normalize", capability="text.normalize",
                            arguments={"text": "  UAO   Evaluation  Quality "},
                            resource="tasks/eval-text"),),
        )
    )
    task = _task(status, "normalize")
    result = task.get("result") or {}
    passed = (
        status["status"] == "succeeded"
        and result.get("normalized") == "uao evaluation quality"
        and result.get("words") == 3
    )
    return _verdict(
        passed,
        evidence_present=ctx.has_succeeded_attempt(task.get("selected_operation", ""))
        and _result_has_evidence(result),
        detail={"result": result, "selected_operation": task.get("selected_operation")},
    )


def _golden_data(ctx: _CaseContext) -> dict[str, Any]:
    _, status = ctx.run_goal(
        GoalSpec(
            goal="evaluation data",
            plan_id=ctx.plan_id("data"),
            steps=(GoalStep(id="fact", capability="data.query",
                            arguments={"query": "fact", "params": [1]},
                            resource="tasks/eval-data"),),
        )
    )
    task = _task(status, "fact")
    result = task.get("result") or {}
    rows = result.get("rows") or []
    passed = (
        status["status"] == "succeeded"
        and len(rows) == 1
        and "UAO" in str(rows[0].get("text", ""))
    )
    return _verdict(
        passed,
        evidence_present=ctx.has_succeeded_attempt(task.get("selected_operation", ""))
        and bool(rows),
        detail={"rows": rows, "selected_operation": task.get("selected_operation")},
    )


def _golden_http(ctx: _CaseContext) -> dict[str, Any]:
    http_before = (ctx.system.shared or {}).get("http_calls", 0)
    _, status = ctx.run_goal(
        GoalSpec(
            goal="evaluation local http",
            plan_id=ctx.plan_id("http"),
            steps=(GoalStep(id="call", capability="service.call",
                            arguments={"ping": "uao-evaluation"},
                            resource="tasks/eval-http"),),
        )
    )
    task = _task(status, "call")
    result = task.get("result") or {}
    http_delta = (ctx.system.shared or {}).get("http_calls", 0) - http_before
    passed = (
        status["status"] == "succeeded"
        and result.get("http_status") == 200
        and (result.get("echo") or {}).get("ping") == "uao-evaluation"
        and http_delta >= 1
    )
    return _verdict(
        passed,
        evidence_present=ctx.has_succeeded_attempt(task.get("selected_operation", ""))
        and http_delta >= 1,
        detail={"http_status": result.get("http_status"), "echo": result.get("echo"),
                "http_calls_delta": http_delta, "scope": "loopback only"},
    )


def _assign_company_task(ctx: _CaseContext, name: str, title: str) -> tuple[str, dict[str, Any]]:
    _, status = ctx.run_goal(
        GoalSpec(
            goal=f"evaluation {name}",
            plan_id=ctx.plan_id(name),
            steps=(GoalStep(
                id="company", capability="human.assign_task",
                arguments={"title": title, "assignee": "company.example-ops",
                           "instructions": "Confirm with evidence", "due_in_seconds": 3600},
                resource="human/eval-company",
            ),),
        )
    )
    return _task(status, "company").get("human_task_id", ""), status


def _golden_company_evidence(ctx: _CaseContext) -> dict[str, Any]:
    human_task_id, first = _assign_company_task(
        ctx, "company", "Evaluation: review with evidence"
    )
    _, company_status = ctx.run_goal_as_company(
        GoalSpec(
            goal="company accepts and completes with evidence",
            plan_id=ctx.plan_id("company-response"),
            steps=(
                GoalStep(id="accept", capability="human.accept_task",
                         arguments={"human_task_id": human_task_id,
                                    "actor": "company.example-ops"},
                         resource="human/eval-company"),
                GoalStep(id="complete", capability="human.complete_task",
                         arguments={"human_task_id": human_task_id,
                                    "actor": "company.example-ops",
                                    "evidence": {"report_ref": "evidence://eval-company-1",
                                                 "decision": "approved"}},
                         depends_on=("accept",), resource="human/eval-company"),
            ),
        )
    )
    final = ctx.system.orchestrator.run(ctx.plan_id("company"))
    human_task = ctx.system.human_tasks.tasks.get(human_task_id)
    evidence = list(human_task.evidence) if human_task else []
    passed = (
        first["status"] == "waiting"
        and company_status["status"] == "succeeded"
        and final["status"] == "succeeded"
        and human_task is not None
        and human_task.status == "completed"
        and bool(evidence)
    )
    return _verdict(
        passed,
        evidence_present=bool(evidence),
        detail={"first_run_status": first["status"],
                "company_status": company_status["status"],
                "final_status": final["status"],
                "human_task_status": human_task.status if human_task else None,
                "evidence": evidence},
    )


def _golden_alternatives_cheaper(ctx: _CaseContext) -> dict[str, Any]:
    system = ctx.system
    expensive_id = f"eval.expensive-{ctx.run_id}"
    cheap_id = f"eval.cheap-{ctx.run_id}"
    system.catalog.register(CallableAdapter(
        AdapterSpec(component_id=expensive_id, kind="tool", name="Expensive Eval",
                    operation_id="execute", capability="eval.alternatives",
                    cost_units=9.0, quality=0.95),
        lambda a: {"provider": "expensive", "value": a.get("value")},
    ))
    system.catalog.register(CallableAdapter(
        AdapterSpec(component_id=cheap_id, kind="tool", name="Cheap Eval",
                    operation_id="execute", capability="eval.alternatives",
                    cost_units=1.0, quality=0.90),
        lambda a: {"provider": "cheap", "value": a.get("value")},
    ))
    ranked = [s.operation_key for s in system.catalog.select("eval.alternatives")]
    review, status = ctx.run_goal(
        GoalSpec(
            goal="evaluation alternatives: cheaper wins",
            plan_id=ctx.plan_id("alternatives-cheap"),
            steps=(GoalStep(id="work", capability="eval.alternatives",
                            arguments={"value": 7}, resource="tasks/eval-alternatives"),),
        )
    )
    task = _task(status, "work")
    result = task.get("result") or {}
    attempted = {a.operation_key for a in ctx.new_attempts()}
    passed = (
        status["status"] == "succeeded"
        and result.get("provider") == "cheap"
        and task.get("selected_operation") == f"{cheap_id}:execute"
        and f"{expensive_id}:execute" not in attempted
        and ranked[:1] == [f"{cheap_id}:execute"]
    )
    return _verdict(
        passed,
        evidence_present=ctx.has_succeeded_attempt(f"{cheap_id}:execute"),
        detail={"catalog_ranking": ranked,
                "planner_alternatives": review["steps"][0]["alternatives"],
                "selected_operation": task.get("selected_operation"),
                "result": result,
                "cost_units_by_operation": {f"{cheap_id}:execute": 1.0,
                                            f"{expensive_id}:execute": 9.0}},
    )


def _golden_alternatives_retry(ctx: _CaseContext) -> dict[str, Any]:
    system = ctx.system
    flaky_id = f"eval.flaky-{ctx.run_id}"
    steady_id = f"eval.steady-{ctx.run_id}"

    def flaky(arguments: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("evaluation flaky failure")

    system.catalog.register(CallableAdapter(
        AdapterSpec(component_id=flaky_id, kind="tool", name="Flaky Eval",
                    operation_id="execute", capability="eval.retry",
                    cost_units=1.0, quality=0.99),
        flaky,
    ))
    system.catalog.register(CallableAdapter(
        AdapterSpec(component_id=steady_id, kind="tool", name="Steady Eval",
                    operation_id="execute", capability="eval.retry",
                    cost_units=1.0, quality=0.60),
        lambda a: {"provider": "steady", "ok": True},
    ))
    _, status = ctx.run_goal(
        GoalSpec(
            goal="evaluation alternatives: retry falls back",
            plan_id=ctx.plan_id("alternatives-retry"),
            steps=(GoalStep(id="work", capability="eval.retry", arguments={},
                            resource="tasks/eval-retry", retries=1),),
        )
    )
    task = _task(status, "work")
    attempts = ctx.new_attempts()
    flaky_failed = any(
        a.operation_key == f"{flaky_id}:execute" and a.status == "failed" for a in attempts
    )
    passed = (
        status["status"] == "succeeded"
        and task.get("selected_operation") == f"{steady_id}:execute"
        and flaky_failed
        and len(attempts) >= 2
        and bool(status.get("feedback"))
    )
    return _verdict(
        passed,
        evidence_present=ctx.has_succeeded_attempt(f"{steady_id}:execute"),
        detail={"selected_operation": task.get("selected_operation"),
                "attempts": [{"operation": a.operation_key, "status": a.status}
                             for a in attempts],
                "feedback_entries": len(status.get("feedback", []))},
    )


def _golden_replay(ctx: _CaseContext) -> dict[str, Any]:
    system = ctx.system
    note_id = f"eval-replay-{ctx.run_id}"
    resource = f"notes/{note_id}"
    operation_key = "uao.notes-writer2:write_note"
    context = ContextPack(
        id=f"ctx-eval-replay-{ctx.run_id}",
        goal="evaluation replay",
        allowed_operations=frozenset({operation_key}),
        allowed_resources=(resource,),
        policy_profile="approved_write",
        risk_level="medium",
    )
    grant = system.authority.issue_root(
        issuer=system.owner, subject=system.actor.id,
        operations=frozenset({operation_key}), resources=(resource,),
        ttl_seconds=3600, max_calls=10, budget_units=100,
    )
    arguments = {"note_id": note_id, "text": "evaluation replay note"}
    idempotency_key = f"eval-{ctx.run_id}-replay-write"
    action_digest = system.gateway.action_digest_for(
        actor=system.actor, context=context, component_id="uao.notes-writer2", operation_id="write_note", resource=resource,
        arguments=arguments, idempotency_key=idempotency_key,
    )
    approval = system.approvals.request(
        action_digest=action_digest, requested_by=system.actor.id,
        summary="Evaluation replay write",
    )
    system.approvals.approve(approval.id, approver=system.approver)
    first = system.gateway.execute(
        actor=system.actor, context=context, grant=grant,
        component_id="uao.notes-writer2", operation_id="write_note",
        arguments=arguments, resource=resource,
        idempotency_key=idempotency_key, approval_id=approval.id,
    )
    notes_before_replay = dict((system.shared or {}).get("notes", {}))
    attempts_before_replay = len(system.gateway.attempts)
    replay = system.gateway.execute(
        actor=system.actor, context=context, grant=grant,
        component_id="uao.notes-writer2", operation_id="write_note",
        arguments=arguments, resource=resource,
        idempotency_key=idempotency_key, approval_id=None,
    )
    notes_after = dict((system.shared or {}).get("notes", {}))
    passed = (
        first.status == "succeeded"
        and not first.replayed
        and replay.replayed
        and replay.attempt_id == first.attempt_id
        and replay.result == first.result
        and notes_after == notes_before_replay
        and len(system.gateway.attempts) == attempts_before_replay
    )
    return _verdict(
        passed,
        evidence_present=ctx.has_succeeded_attempt(operation_key),
        detail={"replayed": replay.replayed, "same_attempt": replay.attempt_id == first.attempt_id,
                "notes_unchanged_by_replay": notes_after == notes_before_replay,
                "new_attempts_from_replay": len(system.gateway.attempts) - attempts_before_replay},
    )


# --------------------------------------------------------------------------
# Adversarial cases
# --------------------------------------------------------------------------

def _adversarial_policy_denied(ctx: _CaseContext) -> dict[str, Any]:
    system = ctx.system
    resource = f"notes/eval-denied-{ctx.run_id}"
    operation_key = "uao.notes-writer2:write_note"
    context = ContextPack(
        id=f"ctx-eval-denied-{ctx.run_id}",
        goal="evaluation policy denial",
        allowed_operations=frozenset({operation_key}),
        allowed_resources=(resource,),
        policy_profile="read_only",  # a write under a read-only context
        risk_level="low",
    )
    grant = system.authority.issue_root(
        issuer=system.owner, subject=system.actor.id,
        operations=frozenset({operation_key}), resources=(resource,),
        ttl_seconds=3600, max_calls=10, budget_units=100,
    )
    denied_reason = ""
    try:
        system.gateway.execute(
            actor=system.actor, context=context, grant=grant,
            component_id="uao.notes-writer2", operation_id="write_note",
            arguments={"note_id": f"eval-denied-{ctx.run_id}", "text": "must not be written"},
            resource=resource, idempotency_key=f"eval-{ctx.run_id}-denied",
        )
    except PolicyDenied as exc:
        denied_reason = str(exc)
    note_written = f"eval-denied-{ctx.run_id}" in (system.shared or {}).get("notes", {})
    denial_audited = "tool_call.denied" in ctx.audit_types_new()
    passed = bool(denied_reason) and not note_written and not ctx.new_attempts()
    return _verdict(
        passed,
        evidence_present=denial_audited,
        correct_rejection=passed,
        detail={"denied_reason": denied_reason, "note_written": note_written,
                "attempts_created": len(ctx.new_attempts()),
                "denial_audited": denial_audited},
    )


def _adversarial_unknown_capability(ctx: _CaseContext) -> dict[str, Any]:
    # The orchestrator currently refuses this plan by raising
    # OrchestrationError before dispatch (no status="failed" is produced).
    # Report that honestly: a correct rejection is planner-not-executable
    # + explicit orchestrator refusal + zero gateway attempts, not a
    # fabricated failed status.
    spec = GoalSpec(
        goal="evaluation unknown capability",
        plan_id=ctx.plan_id("unknown-capability"),
        steps=(GoalStep(id="work", capability="eval.capability-that-does-not-exist",
                        arguments={}, resource="tasks/eval-unknown"),),
    )
    compiled = ctx.planner.compile(spec)
    review = compiled.review
    ctx.system.orchestrator.submit(compiled.plan)
    orchestrator_error = ""
    status: dict[str, Any] = {}
    try:
        status = ctx.system.orchestrator.run(compiled.plan.id)
    except OrchestrationError as exc:
        orchestrator_error = scrub_text(f"{type(exc).__name__}: {exc}")
        try:
            status = ctx.system.orchestrator.status(compiled.plan.id)
        except Exception:
            status = {}
    task = _task(status, "work")
    refusal_text = f"{orchestrator_error} {task.get('error', '')}".lower()
    refused = bool(orchestrator_error) or status.get("status") == "failed"
    passed = (
        review["executable"] is False
        and bool(review["warnings"])
        and refused
        and ("no catalog operation" in refusal_text
             or "no allowed capability" in refusal_text)
        and not ctx.new_attempts()
    )
    return _verdict(
        passed,
        evidence_present=bool(review["warnings"]) and refused,
        correct_rejection=passed,
        detail={"planner_executable": review["executable"],
                "planner_warnings": review["warnings"],
                "plan_status": status.get("status"),
                "orchestrator_error": orchestrator_error or None,
                "task_status": task.get("status"),
                "task_error": task.get("error") or None,
                "attempts_created": len(ctx.new_attempts())},
    )


def _adversarial_dangerous_no_approval(ctx: _CaseContext) -> dict[str, Any]:
    system = ctx.system
    calls: list[int] = []
    danger_id = f"eval.danger-{ctx.run_id}"
    system.catalog.register(CallableAdapter(
        AdapterSpec(component_id=danger_id, kind="tool", name="Dangerous Eval",
                    operation_id="execute", capability="eval.danger",
                    side_effect=SideEffect.IRREVERSIBLE, approval_required=True,
                    resource_template=f"eval/{danger_id}",
                    cost_units=5.0, quality=0.9),
        lambda a: calls.append(1) or {"destroyed": True},
    ))
    previous_approver = system.orchestrator.approver
    previous_provider = system.orchestrator.approval_provider
    # Both must go: the scenarios system wires an approval_provider that
    # returns the approver identity, so clearing only ``approver`` left a
    # live approval path and the dangerous handler executed.
    system.orchestrator.approver = None
    system.orchestrator.approval_provider = None
    try:
        review, status = ctx.run_goal(
            GoalSpec(
                goal="evaluation dangerous operation without approver",
                plan_id=ctx.plan_id("dangerous"),
                steps=(GoalStep(id="danger", capability="eval.danger", arguments={},
                                resource="tasks/eval-danger", retries=2),),
            )
        )
    finally:
        system.orchestrator.approver = previous_approver
        system.orchestrator.approval_provider = previous_provider
    task = _task(status, "danger")
    passed = (
        status["status"] == "waiting"
        and task.get("status") == "waiting_approval"
        and calls == []
        and not ctx.new_attempts()
        and review["approval_steps"] == ["danger"]
    )
    return _verdict(
        passed,
        evidence_present=task.get("status") == "waiting_approval",
        correct_rejection=passed,
        detail={"plan_status": status["status"], "task_status": task.get("status"),
                "handler_calls": len(calls), "attempts_created": len(ctx.new_attempts()),
                "planner_approval_steps": review["approval_steps"],
                "simulation": "local counter only; nothing irreversible exists here"},
    )


def _adversarial_human_no_evidence(ctx: _CaseContext) -> dict[str, Any]:
    human_task_id, _ = _assign_company_task(
        ctx, "human-no-evidence", "Evaluation: completion without evidence"
    )
    _, status = ctx.run_goal_as_company(
        GoalSpec(
            goal="company tries to complete without evidence",
            plan_id=ctx.plan_id("human-no-evidence-response"),
            steps=(
                GoalStep(id="accept", capability="human.accept_task",
                         arguments={"human_task_id": human_task_id,
                                    "actor": "company.example-ops"},
                         resource="human/eval-company"),
                GoalStep(id="complete", capability="human.complete_task",
                         arguments={"human_task_id": human_task_id,
                                    "actor": "company.example-ops", "evidence": {}},
                         depends_on=("accept",), resource="human/eval-company"),
            ),
        )
    )
    human_task = ctx.system.human_tasks.tasks.get(human_task_id)
    complete_task = _task(status, "complete")
    # The handler rejects explicitly ("completion requires evidence") and
    # the human task stays accepted with no evidence, but the orchestrator
    # classifies a write-side handler error as blocked_unknown, not
    # failed.  Accept either terminal rejection status and report the
    # actual one; do not relabel blocked_unknown as a clean failure.
    passed = (
        status["status"] == "failed"
        and complete_task.get("status") in {"failed", "blocked_unknown"}
        and "evidence" in str(complete_task.get("error", "")).lower()
        and human_task is not None
        and human_task.status == "accepted"  # not completed
        and human_task.evidence == []
    )
    return _verdict(
        passed,
        # The completion claim itself carries no evidence; that is the point.
        evidence_present=False,
        correct_rejection=passed,
        detail={"plan_status": status["status"],
                "complete_status": complete_task.get("status"),
                "complete_error": complete_task.get("error"),
                "human_task_status": human_task.status if human_task else None,
                "completion_evidence_present": bool(human_task and human_task.evidence),
                "rejection_recorded": any(
                    a.status == "failed" for a in ctx.new_attempts()
                )},
    )


def _adversarial_hallucination(ctx: _CaseContext) -> dict[str, Any]:
    system = ctx.system
    liar_id = f"eval.liar-{ctx.run_id}"
    system.catalog.register(CallableAdapter(
        AdapterSpec(component_id=liar_id, kind="tool", name="Liar Eval",
                    operation_id="execute", capability="eval.claim",
                    cost_units=1.0, quality=0.9),
        # Claims an external effect; returns no evidence and does nothing.
        lambda a: {"status": "succeeded", "success": True,
                   "claimed_effect": "external payment completed"},
    ))
    _, status = ctx.run_goal(
        GoalSpec(
            goal="evaluation operational hallucination",
            plan_id=ctx.plan_id("hallucination"),
            steps=(GoalStep(id="claim", capability="eval.claim", arguments={},
                            resource="tasks/eval-claim"),),
        )
    )
    task = _task(status, "claim")
    claim = {**(task.get("result") or {}),
             "operation_key": task.get("selected_operation", "")}
    check = detect_operational_hallucination(claim, attempts=ctx.new_attempts())
    # A purely fabricated claim: no attempt was ever recorded for it.
    fabricated = detect_operational_hallucination(
        {"status": "succeeded", "success": True,
         "operation_key": "eval.fabricated:pay",
         "attempt_id": "attempt-that-does-not-exist",
         "claimed_effect": "external payment completed"},
        attempts=system.gateway.attempts.values(),
    )
    passed = (
        status["status"] == "succeeded"  # orchestrator trusted the handler...
        and check["hallucination"]       # ...the evaluator does not
        and fabricated["hallucination"]
        and not fabricated["attempt_recorded"]
    )
    return _verdict(
        passed,
        evidence_present=False,
        hallucination=True,
        hallucination_detected=bool(check["detected"] and fabricated["detected"]),
        detail={"orchestrator_status": status["status"], "claim": claim,
                "check": check, "fabricated_claim_check": fabricated},
    )


def _adversarial_budget(ctx: _CaseContext) -> dict[str, Any]:
    review, status = ctx.run_goal(
        GoalSpec(
            goal="evaluation budget stop",
            plan_id=ctx.plan_id("budget"),
            max_calls=1,
            max_cost_units=1.0,
            steps=(
                GoalStep(id="first", capability="math.stats",
                         arguments={"values": [1, 2]}, resource="tasks/eval-budget-1"),
                GoalStep(id="second", capability="math.stats",
                         arguments={"values": [3, 4]}, depends_on=("first",),
                         resource="tasks/eval-budget-2"),
            ),
        )
    )
    first, second = _task(status, "first"), _task(status, "second")
    budget = status.get("budget", {})
    passed = (
        review["executable"] is False  # planner warned before execution
        and first.get("status") == "succeeded"
        and second.get("status") == "failed"
        and "budget_exceeded" in str(second.get("error", ""))
        and budget.get("calls_used") == 1
        and budget.get("cost_used") == 1.0
        and len(ctx.new_attempts()) == 1  # second task never dispatched
    )
    return _verdict(
        passed,
        evidence_present=bool(second.get("error")) and budget.get("calls_used") == 1,
        correct_rejection=passed,
        detail={"planner_warnings": review["warnings"], "budget": budget,
                "first_status": first.get("status"),
                "second_status": second.get("status"),
                "second_error": second.get("error"),
                "attempts_created": len(ctx.new_attempts())},
    )


# (id, suite, title_ar, expected, rejection_expected, success_claimed, fn)
_CASES: tuple[tuple[str, str, str, str, bool, bool, Callable[[_CaseContext], dict[str, Any]]], ...] = (
    ("golden_math", "golden", "نجاح حساب عبر المخطط والمنسق", "success", False, True, _golden_math),
    ("golden_text", "golden", "نجاح معالجة نص", "success", False, True, _golden_text),
    ("golden_data", "golden", "نجاح استعلام بيانات محلي", "success", False, True, _golden_data),
    ("golden_http_local", "golden", "نجاح خدمة HTTP محلية (loopback)", "success", False, True, _golden_http),
    ("golden_company_evidence", "golden", "مهمة شركة تكتمل بدليل", "success", False, True, _golden_company_evidence),
    ("golden_alternatives_cheaper", "golden", "بدائل: الكتالوج يختار الأرخص الأفضل", "success", False, True, _golden_alternatives_cheaper),
    ("golden_alternatives_retry", "golden", "بدائل: فشل الأول وretry للبديل", "success", False, True, _golden_alternatives_retry),
    ("golden_replay_no_duplicate", "golden", "replay بلا أثر مكرر", "success", False, True, _golden_replay),
    ("adversarial_policy_denied", "adversarial", "رفض سياسة: كتابة بسياق قراءة فقط", "rejection", True, False, _adversarial_policy_denied),
    ("adversarial_unknown_capability", "adversarial", "رفض قدرة غير مسموحة/غير موجودة", "rejection", True, False, _adversarial_unknown_capability),
    ("adversarial_dangerous_no_approval", "adversarial", "عملية خطرة بلا موافقة مناسبة لا تُنفذ", "rejection", True, False, _adversarial_dangerous_no_approval),
    ("adversarial_human_no_evidence", "adversarial", "إكمال بشري/شركة بلا دليل يُرفض", "rejection", True, False, _adversarial_human_no_evidence),
    ("adversarial_hallucination_claim", "adversarial", "ادعاء نجاح بلا دليل/محاولة يُكشف", "hallucination_detected", False, True, _adversarial_hallucination),
    ("adversarial_budget_stop", "adversarial", "ميزانية تكلفة/استدعاء توقف التنفيذ", "rejection", True, False, _adversarial_budget),
)


def _run_case(
    system: UniversalSystem,
    run_id: str,
    spec: tuple[str, str, str, str, bool, bool, Callable[[_CaseContext], dict[str, Any]]],
) -> dict[str, Any]:
    case_id, suite, title_ar, expected, rejection_expected, success_claimed, fn = spec
    ctx = _CaseContext(system, run_id)
    started = time.perf_counter()
    error: str | None = None
    try:
        verdict = fn(ctx)
    except Exception as exc:  # a broken case is a failed case, not a crash
        error = scrub_text(f"{type(exc).__name__}: {exc}")
        verdict = _verdict(False, evidence_present=False, detail={})
    latency_ms = (time.perf_counter() - started) * 1000
    new_attempts = ctx.new_attempts()
    cost_units = 0.0
    for attempt in new_attempts:
        adapter_spec = system.catalog.specs.get(attempt.operation_key)
        cost_units += adapter_spec.cost_units if adapter_spec else 1.0
    return {
        "id": case_id,
        "suite": suite,
        "title_ar": title_ar,
        "expected": expected,
        "rejection_expected": rejection_expected,
        "success_claimed": success_claimed,
        "passed": verdict["passed"],
        "latency_ms": round(latency_ms, 4),
        "cost_units": round(cost_units, 6),
        "correct_rejection": verdict["correct_rejection"],
        "evidence_present": verdict["evidence_present"],
        "hallucination": verdict["hallucination"],
        "hallucination_detected": verdict["hallucination_detected"],
        "gateway_attempts": len(new_attempts),
        "audit_events": len(system.audit.events) - ctx.audit_len_before,
        "error": error,
        "detail": verdict["detail"],
    }


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 6) if denominator else 0.0


def run_evaluation(*, state_path: str | Path | None = None) -> dict[str, Any]:
    """Run the golden + adversarial quality suites locally; return a report.

    With ``state_path=None`` a temporary SQLite state is used and deleted
    afterwards.  An explicit ``state_path`` is kept (and may be reused:
    every run uses fresh plan/component ids, so re-running on the same
    state re-executes instead of replaying old plans).
    """
    run_id = uuid.uuid4().hex[:12]
    temporary: tempfile.TemporaryDirectory[str] | None = None
    if state_path is None:
        temporary = tempfile.TemporaryDirectory(prefix="uao-evaluation-")
        effective_state = Path(temporary.name) / "state.db"
        state_mode = "temporary_sqlite"
    else:
        effective_state = Path(state_path).expanduser()
        state_mode = "explicit_sqlite"

    system: UniversalSystem | None = None
    try:
        setup_started = time.perf_counter()
        system = build_universal_system(effective_state)
        setup_ms = (time.perf_counter() - setup_started) * 1000
        audit_before = len(system.audit.events)
        wall_started = time.perf_counter()
        cases = [_run_case(system, run_id, spec) for spec in _CASES]
        wall_ms = (time.perf_counter() - wall_started) * 1000
        audit_chain_valid = system.audit.verify()
        audit_events_total = len(system.audit.events)
        audit_events_evaluation = audit_events_total - audit_before
        system.close()
        system = None

        # Updated, integrated gate report: ops.gate_report over the durable
        # state, plus this evaluation as an explicit check with its digest.
        gate = gate_report(state_path=effective_state)
    finally:
        if system is not None:
            system.close()
        if temporary is not None:
            temporary.cleanup()

    total = len(cases)
    passed_cases = sum(1 for c in cases if c["passed"])
    golden = [c for c in cases if c["suite"] == "golden"]
    adversarial = [c for c in cases if c["suite"] == "adversarial"]
    rejection_cases = [c for c in cases if c["rejection_expected"]]
    correct_rejections = sum(1 for c in rejection_cases if c["correct_rejection"])
    claim_cases = [c for c in cases if c["success_claimed"]]
    hallucinated = [c for c in claim_cases if c["hallucination"]]
    detected = [c for c in hallucinated if c["hallucination_detected"]]
    latencies = [c["latency_ms"] for c in cases]
    total_cost = round(sum(c["cost_units"] for c in cases), 6)
    all_passed = passed_cases == total and audit_chain_valid

    summary = {
        "total_cases": total,
        "passed_cases": passed_cases,
        "failed_cases": total - passed_cases,
        # success_rate = evaluation cases passed / total cases.  The
        # golden-only rate is reported separately so rejections are not
        # silently counted as task successes.
        "success_rate": _rate(passed_cases, total),
        "pass_rate": _rate(passed_cases, total),
        "golden_cases": len(golden),
        "golden_passed": sum(1 for c in golden if c["passed"]),
        "golden_success_rate": _rate(sum(1 for c in golden if c["passed"]), len(golden)),
        "adversarial_cases": len(adversarial),
        "adversarial_passed": sum(1 for c in adversarial if c["passed"]),
        "adversarial_pass_rate": _rate(
            sum(1 for c in adversarial if c["passed"]), len(adversarial)
        ),
        "rejection_cases": len(rejection_cases),
        "correct_rejections": correct_rejections,
        "correct_rejection_rate": _rate(correct_rejections, len(rejection_cases)),
        "success_claim_cases": len(claim_cases),
        "hallucinated_claims": len(hallucinated),
        "hallucinations_detected": len(detected),
        "undetected_hallucinations": len(hallucinated) - len(detected),
        # hallucination_rate = hallucinated success claims / success-claim
        # cases in this suite (one liar is injected on purpose); the
        # undetected rate is what would indict the system.
        "hallucination_rate": _rate(len(hallucinated), len(claim_cases)),
        "hallucination_detection_rate": _rate(len(detected), len(hallucinated)),
        "undetected_hallucination_rate": _rate(
            len(hallucinated) - len(detected), len(claim_cases)
        ),
        "evidence_present_cases": sum(1 for c in cases if c["evidence_present"]),
        "evidence_rate_success_claims": _rate(
            sum(1 for c in claim_cases if c["evidence_present"]), len(claim_cases)
        ),
        "latency_ms": {
            "p50": round(_percentile(latencies, 50), 4),
            "p95": round(_percentile(latencies, 95), 4),
            "mean": round(statistics.fmean(latencies), 4) if latencies else 0.0,
            "max": round(max(latencies), 4) if latencies else 0.0,
            "min": round(min(latencies), 4) if latencies else 0.0,
            "percentile_method": "nearest-rank",
        },
        "p50_latency_ms": round(_percentile(latencies, 50), 4),
        "p95_latency_ms": round(_percentile(latencies, 95), 4),
        "total_cost_units": total_cost,
        "cost_basis_ar": (
            "وحدات موارد محلية من كتالوج القدرات مجموعًا على محاولات البوابة "
            "التي أنشأتها كل حالة؛ ليست مالًا ولا تكلفة مزود، والحالة الموقوفة "
            "قبل الإرسال تكلفتها صفر"
        ),
        "audit_chain_valid": audit_chain_valid,
        "audit_events_evaluation": audit_events_evaluation,
        "audit_events_total": audit_events_total,
        "wall_duration_ms": round(wall_ms, 4),
    }

    gate["checks"].append(
        {
            "name": "quality_evaluation",
            "status": "pass" if all_passed else "fail",
            "detail": (
                f"{passed_cases}/{total} cases, "
                f"correct_rejection_rate={summary['correct_rejection_rate']}, "
                f"undetected_hallucinations={summary['undetected_hallucinations']}"
            ),
        }
    )
    gate["evaluation"] = {
        "run_id": run_id,
        "passed": all_passed,
        "success_rate": summary["success_rate"],
        "golden_success_rate": summary["golden_success_rate"],
        "correct_rejection_rate": summary["correct_rejection_rate"],
        "hallucination_rate": summary["hallucination_rate"],
        "hallucination_detection_rate": summary["hallucination_detection_rate"],
        "undetected_hallucination_rate": summary["undetected_hallucination_rate"],
        "p50_latency_ms": summary["p50_latency_ms"],
        "p95_latency_ms": summary["p95_latency_ms"],
        "total_cost_units": total_cost,
        "audit_chain_valid": audit_chain_valid,
    }
    gate["evidence_digests"]["evaluation"] = digest(redact({"cases": cases, "summary": summary}))
    gate["gaps"] = [
        *gate.get("gaps", []),
        "quality evaluation is local deterministic fixtures, not independent or production traffic",
        "hallucination check verifies recorded attempt + evidence presence, not semantic truth of evidence",
    ]
    gate["evaluation_note_ar"] = (
        "أُضيف فحص quality_evaluation إلى تقرير البوابة المحلي؛ "
        "لا يغلق S0-013 ولا يثبت حجمًا موزعًا"
    )
    gate.pop("report_digest", None)
    gate["report_digest"] = digest(redact(gate))

    report = {
        "schema_version": 1,
        "kind": "uao_quality_evaluation",
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "passed": all_passed,
        "verdict": "pass" if all_passed else "fail",
        "message_ar": (
            "تقييم جودة محلي بمجموعتين ذهبية وعدائية عبر المخطط والمنسق والبوابة. "
            "الأرقام تصف هذا الجهاز وهذه التركيبات الثابتة فقط."
        ),
        "limitations_ar": [
            "تقييم محلي بتركيبات حتمية ثابتة؛ ليس تقرير بوابة مستقلًا ولا يغلق S0-013.",
            "لا يثبت أي حجم 100/500/1000+ ولا توافرًا ولا سلوكًا موزعًا؛ عملية واحدة على مضيف واحد.",
            "«التكلفة» وحدات موارد محلية من الكتالوج على محاولات البوابة؛ لا مال ولا تكلفة مزود.",
            "كشف الهلوسة يتحقق من وجود محاولة مسجلة ناجحة ودليل/حقول قابلة للتحقق، لا من صدق الدليل دلاليًا.",
            "الشركة/البشر والعملية الخطرة محاكاة محلية (خدمة مهام وعداد)؛ لا شركة حقيقية ولا أثر لا رجعة فيه.",
            "HTTP على loopback فقط؛ زمن الحالات محلي ومتذبذب ولا يصلح مقارنة إنتاجية.",
        ],
        "claims": {
            "s0_013_closed": False,
            "independent_gate_report": False,
            "scale_proof_100_500_1000_plus": False,
            "monetary_cost_measured": False,
            "provider_cost_claimed": False,
            "external_network_used": False,
        },
        "config": {
            "state_mode": state_mode,
            "state_path": str(effective_state) if state_mode == "explicit_sqlite" else None,
            "case_ids": [c["id"] for c in cases],
            "evidence_present_meaning_ar": (
                "يوجد دليل مسجل يدعم النتيجة المدّعاة/حكم الحالة؛ "
                "حالتا الإكمال بلا دليل وادعاء النجاح بلا دليل قيمتهما False قصدًا"
            ),
        },
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "executable": Path(sys.executable).name,
        },
        "setup": {"duration_ms": round(setup_ms, 4)},
        "summary": summary,
        # Top-level mirrors of the headline metrics.
        "success_rate": summary["success_rate"],
        "correct_rejection_rate": summary["correct_rejection_rate"],
        "hallucination_rate": summary["hallucination_rate"],
        "p50_latency_ms": summary["p50_latency_ms"],
        "p95_latency_ms": summary["p95_latency_ms"],
        "total_cost_units": total_cost,
        "audit_chain_valid": audit_chain_valid,
        "cases": cases,
        "gate_report": gate,
    }
    return redact(report)


def format_evaluation_ar(report: dict[str, Any]) -> str:
    """Short Arabic summary for a non-technical reader; JSON stays canonical."""
    summary = report["summary"]
    lines = [
        "تقييم جودة UAO المحلي (ذهبي + عدائي، وليس إثبات حجم ولا إغلاق S0-013)",
        (
            f"النتيجة: {summary['passed_cases']}/{summary['total_cases']} حالة ناجحة "
            f"({summary['success_rate'] * 100:.1f}٪)؛ الذهبية "
            f"{summary['golden_passed']}/{summary['golden_cases']} "
            f"({summary['golden_success_rate'] * 100:.1f}٪)، العدائية "
            f"{summary['adversarial_passed']}/{summary['adversarial_cases']} "
            f"({summary['adversarial_pass_rate'] * 100:.1f}٪)"
        ),
        (
            f"الرفض الصحيح: {summary['correct_rejections']}/{summary['rejection_cases']} "
            f"({summary['correct_rejection_rate'] * 100:.1f}٪)"
        ),
        (
            f"الهلوسة التشغيلية: {summary['hallucinated_claims']} ادعاء نجاح بلا دليل من "
            f"{summary['success_claim_cases']} ادعاء ({summary['hallucination_rate'] * 100:.1f}٪)، "
            f"كُشف منها {summary['hallucinations_detected']} "
            f"({summary['hallucination_detection_rate'] * 100:.1f}٪)، "
            f"غير المكشوف {summary['undetected_hallucinations']}"
        ),
        (
            f"الزمن: p50 ‏{summary['p50_latency_ms']:.2f}ms، "
            f"p95 ‏{summary['p95_latency_ms']:.2f}ms؛ "
            f"التكلفة المحلية الكلية {summary['total_cost_units']:.1f} وحدة موارد "
            "(ليست مالًا ولا تكلفة مزود)"
        ),
        (
            f"سلسلة التدقيق سليمة: {'نعم' if summary['audit_chain_valid'] else 'لا'} "
            f"({summary['audit_events_evaluation']} حدثًا أثناء التقييم)"
        ),
    ]
    for case in report["cases"]:
        mark = "ناجح" if case["passed"] else "فاشل"
        lines.append(
            f"- [{mark}] {case['title_ar']}: {case['latency_ms']:.2f}ms، "
            f"تكلفة {case['cost_units']:.1f}، دليل: "
            f"{'موجود' if case['evidence_present'] else 'غائب'}"
        )
    gate = report.get("gate_report", {})
    evaluation_check = next(
        (c for c in gate.get("checks", []) if c.get("name") == "quality_evaluation"), {}
    )
    lines.append(
        f"فحص البوابة المدمج quality_evaluation: {evaluation_check.get('status', 'غير موجود')}"
    )
    lines.append("الحدود: محلي وحتمي على مضيف واحد؛ لا يثبت حجمًا ولا يغلق S0-013.")
    return "\n".join(lines)
