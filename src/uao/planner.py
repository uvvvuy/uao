"""Structured goal planner: goal + context templates -> reviewable DAG.

This is deterministic compilation, not autonomous language planning.  A
goal names steps (capability tag or pinned operation), dependencies,
arguments (with ``$step.field`` templates), constraints, and budgets.
The planner validates the DAG, selects a primary capability plus
alternatives from the catalog, estimates calls/cost/time, flags approval
and human steps, and only then hands a Plan to the Orchestrator.  If a
language model is linked later, it may *propose* this structured goal;
compilation and review stay deterministic and governed.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass, field
from typing import Any

from .adapters import AdapterCatalog
from .canonical import digest, redact
from .errors import OrchestrationError, ValidationError
from .models import SideEffect
from .orchestrator import Orchestrator, Plan, PlanTask


@dataclass(frozen=True)
class ContextTemplate:
    name: str
    environment: str = "local"
    goal_prefix: str = ""
    default_resource: str = "tasks/default"
    max_cost_per_task: float | None = None
    min_quality: float = 0.0
    retries: int = 0
    timeout_seconds: float | None = None


@dataclass
class GoalStep:
    id: str
    capability: str = ""
    component_id: str = ""
    operation_id: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    depends_on: tuple[str, ...] = ()
    resource: str = ""
    kinds: frozenset[str] | None = None
    max_cost: float | None = None
    min_quality: float | None = None
    retries: int | None = None
    timeout_seconds: float | None = None
    goal: str = ""
    compensation: dict[str, Any] | None = None


@dataclass
class GoalSpec:
    goal: str
    steps: tuple[GoalStep, ...]
    plan_id: str = ""
    template: ContextTemplate = field(default_factory=lambda: ContextTemplate("default"))
    max_parallel: int = 4
    max_calls: int | None = None
    max_cost_units: float | None = None
    max_seconds: float | None = None
    success_criteria: tuple[str, ...] = ()

    @classmethod
    def from_record(cls, data: dict[str, Any]) -> "GoalSpec":
        template_data = dict(data.get("template", {}))
        template = ContextTemplate(
            name=str(template_data.get("name", "default")),
            environment=str(template_data.get("environment", "local")),
            goal_prefix=str(template_data.get("goal_prefix", "")),
            default_resource=str(template_data.get("default_resource", "tasks/default")),
            max_cost_per_task=template_data.get("max_cost_per_task"),
            min_quality=float(template_data.get("min_quality", 0.0)),
            retries=int(template_data.get("retries", 0)),
            timeout_seconds=template_data.get("timeout_seconds"),
        )
        steps = []
        for raw in data.get("steps", []):
            steps.append(
                GoalStep(
                    id=str(raw["id"]),
                    capability=str(raw.get("capability", "")),
                    component_id=str(raw.get("component_id", "")),
                    operation_id=str(raw.get("operation_id", "")),
                    arguments=dict(raw.get("arguments", {})),
                    depends_on=tuple(raw.get("depends_on", [])),
                    resource=str(raw.get("resource", "")),
                    kinds=frozenset(raw["kinds"]) if raw.get("kinds") else None,
                    max_cost=raw.get("max_cost"),
                    min_quality=raw.get("min_quality"),
                    retries=raw.get("retries"),
                    timeout_seconds=raw.get("timeout_seconds"),
                    goal=str(raw.get("goal", "")),
                    compensation=raw.get("compensation"),
                )
            )
        budget = dict(data.get("budget", {}))
        return cls(
            goal=str(data.get("goal", "")),
            steps=tuple(steps),
            plan_id=str(data.get("plan_id", "")),
            template=template,
            max_parallel=int(data.get("max_parallel", 4)),
            max_calls=budget.get("max_calls", data.get("max_calls")),
            max_cost_units=budget.get("max_cost_units", data.get("max_cost_units")),
            max_seconds=budget.get("max_seconds", data.get("max_seconds")),
            success_criteria=tuple(data.get("success_criteria", [])),
        )


@dataclass
class CompiledGoal:
    plan: Plan
    review: dict[str, Any]


class GoalPlanner:
    def __init__(self, catalog: AdapterCatalog) -> None:
        self.catalog = catalog

    def compile(self, spec: GoalSpec) -> CompiledGoal:
        if not spec.goal.strip():
            raise ValidationError("goal is required")
        if not spec.steps or len(spec.steps) > 1000:
            raise ValidationError("goal requires 1..1000 steps")
        if len(spec.goal) > 5000 or len(spec.success_criteria) > 100 or any(not isinstance(c, str) or not c.strip() or len(c) > 1000 for c in spec.success_criteria):
            raise ValidationError("goal/success_criteria out of range")
        if isinstance(spec.max_parallel, bool) or not 1 <= spec.max_parallel <= 64:
            raise ValidationError("max_parallel out of range")
        for name, value in (
            ("max_calls", spec.max_calls),
            ("max_cost_units", spec.max_cost_units),
            ("max_seconds", spec.max_seconds),
        ):
            if value is not None and (isinstance(value, bool) or not math.isfinite(float(value)) or value <= 0):
                raise ValidationError(f"{name} budget must be finite and positive")
        tasks: list[PlanTask] = []
        review_steps: list[dict[str, Any]] = []
        estimated_calls = 0
        estimated_cost = 0.0
        estimated_seconds = 0.0
        approval_steps: list[str] = []
        human_steps: list[str] = []
        warnings: list[str] = []
        for step in spec.steps:
            task = PlanTask(
                id=step.id,
                capability=step.capability,
                component_id=step.component_id,
                operation_id=step.operation_id,
                arguments=dict(step.arguments),
                depends_on=tuple(step.depends_on),
                resource=step.resource or spec.template.default_resource,
                kinds=step.kinds,
                max_cost=step.max_cost if step.max_cost is not None else spec.template.max_cost_per_task,
                min_quality=step.min_quality if step.min_quality is not None else spec.template.min_quality,
                retries=step.retries if step.retries is not None else spec.template.retries,
                timeout_seconds=(
                    step.timeout_seconds
                    if step.timeout_seconds is not None
                    else spec.template.timeout_seconds
                ),
                environment=spec.template.environment,
                goal=step.goal or f"{spec.template.goal_prefix}{spec.goal}",
                compensation=step.compensation,
            )
            tasks.append(task)
            if step.component_id and step.operation_id:
                key = f"{step.component_id}:{step.operation_id}"
                primary = self.catalog.specs.get(key)
                alternatives = [primary] if primary else []
            else:
                alternatives = self.catalog.select(
                    step.capability,
                    kinds=step.kinds,
                    max_cost=task.max_cost,
                    min_quality=task.min_quality,
                    shortlist=5,
                )
                primary = alternatives[0] if alternatives else None
            attempts = task.retries + 1
            estimated_calls += attempts
            estimated_seconds += (task.timeout_seconds or 0.0) * attempts
            if primary is None:
                warnings.append(f"step {step.id}: no allowed capability currently selected")
                step_cost = 0.0
            else:
                step_cost = primary.cost_units * attempts
                estimated_cost += step_cost
                if primary.approval_required or primary.side_effect in {
                    SideEffect.EXTERNAL_WRITE,
                    SideEffect.IRREVERSIBLE,
                }:
                    approval_steps.append(step.id)
                if primary.kind in {"human", "team", "company"}:
                    human_steps.append(step.id)
            review_steps.append(
                {
                    "step_id": step.id,
                    "capability": step.capability,
                    "depends_on": list(step.depends_on),
                    "resource": task.resource,
                    "primary": primary.operation_key if primary else None,
                    "alternatives": [item.operation_key for item in alternatives],
                    "estimated_calls": attempts,
                    "estimated_cost_units": step_cost,
                    "side_effect": primary.side_effect.value if primary else None,
                    "approval_required": step.id in approval_steps,
                    "human_or_company": step.id in human_steps,
                    "arguments": redact(step.arguments),
                    "arguments_digest": digest(redact(step.arguments)),
                    "compensation": redact(step.compensation),
                    "compensation_digest": digest(redact(step.compensation)) if step.compensation else None,
                    "retries": task.retries,
                    "timeout_seconds": task.timeout_seconds,
                }
            )
        plan = Plan(
            id=spec.plan_id or f"goal-{uuid.uuid4().hex[:12]}",
            goal=spec.goal,
            tasks=tuple(tasks),
            max_parallel=spec.max_parallel,
            max_calls=spec.max_calls,
            max_cost_units=spec.max_cost_units,
            max_seconds=spec.max_seconds,
        )
        # Reuse orchestrator DAG validation without executing anything.
        Orchestrator._validate(object.__new__(Orchestrator), plan)  # type: ignore[arg-type]
        budget_warnings: list[str] = []
        if spec.max_calls is not None and estimated_calls > spec.max_calls:
            budget_warnings.append(
                f"estimated calls {estimated_calls} exceed budget {spec.max_calls}"
            )
        if spec.max_cost_units is not None and estimated_cost > spec.max_cost_units:
            budget_warnings.append(
                f"estimated cost {estimated_cost} exceeds budget {spec.max_cost_units}"
            )
        if spec.max_seconds is not None and estimated_seconds > spec.max_seconds:
            budget_warnings.append(
                f"estimated seconds {estimated_seconds} exceed budget {spec.max_seconds}"
            )
        if not spec.success_criteria:
            warnings.append("no success_criteria declared; completion cannot be verified against explicit criteria")
        review = {
            "kind": "uao-goal-review",
            "plan_id": plan.id,
            "goal": spec.goal,
            "template": spec.template.name,
            "environment": spec.template.environment,
            "success_criteria": list(spec.success_criteria),
            "steps": review_steps,
            "estimated_calls": estimated_calls,
            "estimated_cost_units": estimated_cost,
            "estimated_seconds": estimated_seconds,
            "requires_external_approval": bool(approval_steps),
            "success_criteria_declared": bool(spec.success_criteria),
            "budget": {
                "max_calls": spec.max_calls,
                "max_cost_units": spec.max_cost_units,
                "max_seconds": spec.max_seconds,
            },
            "approval_steps": approval_steps,
            "human_steps": human_steps,
            "warnings": warnings + budget_warnings,
            # Approval/human steps are executable only through their
            # external gates; missing capability/budget/time is not.
            "executable": not budget_warnings and all(step["primary"] for step in review_steps),
            "plan_digest": digest(redact({
                key: value for key, value in plan.to_record().items()
                if key not in {"status", "created_at", "cancel_requested", "root_grant_id", "feedback", "calls_used", "cost_used", "started_at_epoch"}
            })),
            "note_ar": (
                "مراجعة قبل التنفيذ: اختيار وبدائل وتقدير وموافقات. "
                "لا تخطيط لغوي ذاتي هنا؛ الهدف منظم وقابل للتحقق."
            ),
        }
        return CompiledGoal(plan=plan, review=review)

    def compile_and_submit(
        self, spec: GoalSpec, orchestrator: Orchestrator, *, require_executable: bool = True
    ) -> CompiledGoal:
        compiled = self.compile(spec)
        if require_executable and not compiled.review["executable"]:
            raise OrchestrationError(
                "goal review is not executable: " + "; ".join(compiled.review["warnings"])
            )
        orchestrator.submit(compiled.plan)
        return compiled
