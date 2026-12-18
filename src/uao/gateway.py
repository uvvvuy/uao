"""The tool gateway: the only path from an agent to a tool effect."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable

from .canonical import digest, redact
from .errors import (
    ApprovalError,
    IdempotencyConflict,
    PolicyDenied,
    UnknownOutcomeBlocked,
    UnknownOutcomeError,
    ValidationError,
)
from .models import ContextPack, Identity, utcnow
from .registry import CapabilityRegistry
from .security import ApprovalStore, AuditLog, DelegationGrant, PolicyEngine

Handler = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass
class ToolCallAttempt:
    id: str
    actor: str
    operation_key: str
    resource: str
    action_digest: str
    idempotency_key: str
    status: str = "prepared"  # prepared|running|succeeded|failed|unknown_outcome|reconciled
    result: dict[str, Any] | None = None
    error: str | None = None
    policy_decision_id: str | None = None
    approval_id: str | None = None
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)


@dataclass
class ReconciliationCase:
    id: str
    attempt_id: str
    status: str = "open"  # open | resolved_succeeded | resolved_failed
    owner: str = "operator"
    evidence_refs: tuple[str, ...] = ()
    resolution: str | None = None
    opened_at: datetime = field(default_factory=utcnow)
    due_at: datetime = field(default_factory=lambda: utcnow() + timedelta(hours=4))
    resolved_at: datetime | None = None


@dataclass(frozen=True)
class GatewayResult:
    attempt_id: str
    status: str
    result: dict[str, Any]
    replayed: bool = False
    policy_decision_id: str | None = None
    approval_id: str | None = None


class ToolGateway:
    def __init__(
        self,
        registry: CapabilityRegistry,
        *,
        policy: PolicyEngine | None = None,
        approvals: ApprovalStore | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.registry = registry
        self.policy = policy or PolicyEngine()
        self.approvals = approvals or ApprovalStore()
        self.audit = audit or AuditLog()
        self._handlers: dict[str, Handler] = {}
        self.attempts: dict[str, ToolCallAttempt] = {}
        self.reconciliation_cases: dict[str, ReconciliationCase] = {}
        self._idempotency: dict[str, str] = {}  # scoped key -> attempt id

    def register_handler(self, operation_key: str, handler: Handler) -> None:
        """Register trusted local code. Inbox manifests never reach this method."""
        component_id, _, operation_id = operation_key.partition(":")
        component = self.registry.get(component_id)
        if component is None or component.operation(operation_id) is None:
            raise ValidationError(f"handler for unknown operation: {operation_key}")
        self._handlers[operation_key] = handler

    @staticmethod
    def compute_action_digest(
        *,
        actor: Identity,
        context: ContextPack,
        component_id: str,
        component_version: str,
        operation_id: str,
        resource: str,
        arguments: dict[str, Any],
        idempotency_key: str,
    ) -> str:
        return digest(
            {
                "actor": actor.id,
                "tenant_id": actor.tenant_id,
                "deployment_id": actor.deployment_id,
                "context_digest": context.context_digest,
                "component_id": component_id,
                "component_version": component_version,
                "operation_id": operation_id,
                "resource": resource,
                "arguments": redact(arguments),
                "idempotency_key": idempotency_key,
            }
        )

    def execute(
        self,
        *,
        actor: Identity,
        context: ContextPack,
        grant: DelegationGrant | None,
        component_id: str,
        operation_id: str,
        arguments: dict[str, Any],
        resource: str,
        idempotency_key: str,
        approval_id: str | None = None,
    ) -> GatewayResult:
        if not idempotency_key.strip():
            raise ValidationError("idempotency_key is required")
        component = self.registry.get(component_id)
        component_version = component.version if component else "unknown"
        operation_key = f"{component_id}:{operation_id}"
        action_digest = self.compute_action_digest(
            actor=actor,
            context=context,
            component_id=component_id,
            component_version=component_version,
            operation_id=operation_id,
            resource=resource,
            arguments=arguments,
            idempotency_key=idempotency_key,
        )
        scoped_key = f"{actor.id}|{operation_key}|{idempotency_key}"
        previous_id = self._idempotency.get(scoped_key)
        if previous_id is not None:
            previous = self.attempts[previous_id]
            if previous.action_digest != action_digest:
                raise IdempotencyConflict(
                    "idempotency key was already used for a different action"
                )
            if previous.status == "unknown_outcome":
                raise UnknownOutcomeBlocked(
                    "previous attempt has unknown outcome; reconcile before any retry"
                )
            if previous.status in {"succeeded", "reconciled"} and previous.result is not None:
                self.audit.append(
                    "tool_call.replayed",
                    actor=actor.id,
                    subject=operation_key,
                    payload={"attempt_id": previous.id, "action_digest": action_digest},
                )
                return GatewayResult(
                    attempt_id=previous.id,
                    status=previous.status,
                    result=dict(previous.result),
                    replayed=True,
                    policy_decision_id=previous.policy_decision_id,
                    approval_id=previous.approval_id,
                )
            if previous.status == "failed":
                raise IdempotencyConflict(
                    "previous attempt failed; use a new idempotency key for a new attempt"
                )

        decision = self.policy.decide(
            registry=self.registry,
            actor=actor,
            context=context,
            grant=grant,
            component_id=component_id,
            operation_id=operation_id,
            resource=resource,
            arguments=arguments,
        )
        if decision.effect == "deny":
            self.audit.append(
                "tool_call.denied",
                actor=actor.id,
                subject=operation_key,
                payload={
                    "reasons": list(decision.reasons),
                    "action_digest": action_digest,
                    "policy_decision_id": decision.id,
                },
            )
            raise PolicyDenied("; ".join(decision.reasons))
        if decision.effect == "require_approval":
            if not approval_id:
                self.audit.append(
                    "tool_call.approval_required",
                    actor=actor.id,
                    subject=operation_key,
                    payload={"action_digest": action_digest, "policy_decision_id": decision.id},
                )
                raise ApprovalError(
                    "approval required for action_digest " + action_digest
                )
            # Consume only after policy passes; consumption is one-time and
            # bound to this exact digest.
            self.approvals.consume(approval_id, action_digest=action_digest)

        handler = self._handlers.get(operation_key)
        if handler is None:
            self.audit.append(
                "tool_call.denied",
                actor=actor.id,
                subject=operation_key,
                payload={"reasons": ["no registered handler"], "action_digest": action_digest},
            )
            raise PolicyDenied("no registered handler for operation")

        assert grant is not None  # policy already denied a missing grant
        attempt = ToolCallAttempt(
            id=f"attempt-{uuid.uuid4().hex[:16]}",
            actor=actor.id,
            operation_key=operation_key,
            resource=resource,
            action_digest=action_digest,
            idempotency_key=idempotency_key,
            policy_decision_id=decision.id,
            approval_id=approval_id,
        )
        # Intent is recorded before the effect, as v0.4 requires.
        self.attempts[attempt.id] = attempt
        self._idempotency[scoped_key] = attempt.id
        grant.calls_used += 1
        self.audit.append(
            "tool_call.intent_recorded",
            actor=actor.id,
            subject=operation_key,
            payload={
                "attempt_id": attempt.id,
                "action_digest": action_digest,
                "resource": resource,
                "arguments": redact(arguments),
                "policy_decision_id": decision.id,
                "approval_id": approval_id,
            },
        )
        attempt.status = "running"
        try:
            result = handler(dict(arguments))
        except UnknownOutcomeError as exc:
            attempt.status = "unknown_outcome"
            attempt.error = str(exc)
            attempt.updated_at = utcnow()
            case = ReconciliationCase(
                id=f"recon-{uuid.uuid4().hex[:16]}", attempt_id=attempt.id
            )
            self.reconciliation_cases[case.id] = case
            self.audit.append(
                "tool_call.unknown_outcome",
                actor=actor.id,
                subject=operation_key,
                payload={
                    "attempt_id": attempt.id,
                    "reconciliation_case_id": case.id,
                    "error": str(exc),
                },
            )
            raise UnknownOutcomeBlocked(
                f"outcome unknown for attempt {attempt.id}; reconciliation case {case.id} opened"
            ) from exc
        except Exception as exc:  # handler failure is a known failure
            attempt.status = "failed"
            attempt.error = f"{type(exc).__name__}: {exc}"
            attempt.updated_at = utcnow()
            self.audit.append(
                "tool_call.failed",
                actor=actor.id,
                subject=operation_key,
                payload={"attempt_id": attempt.id, "error": attempt.error},
            )
            raise

        attempt.status = "succeeded"
        attempt.result = dict(result)
        attempt.updated_at = utcnow()
        self.audit.append(
            "tool_call.succeeded",
            actor=actor.id,
            subject=operation_key,
            payload={"attempt_id": attempt.id, "result_digest": digest(redact(result))},
        )
        return GatewayResult(
            attempt_id=attempt.id,
            status=attempt.status,
            result=dict(result),
            policy_decision_id=decision.id,
            approval_id=approval_id,
        )

    def reconcile(
        self,
        case_id: str,
        *,
        resolution: str,
        evidence_ref: str,
        resolver: Identity,
        confirmed_result: dict[str, Any] | None = None,
    ) -> ReconciliationCase:
        case = self.reconciliation_cases.get(case_id)
        if case is None:
            raise ValidationError("unknown reconciliation case")
        if case.status != "open":
            raise ValidationError(f"reconciliation case is already {case.status}")
        if resolution not in {"succeeded", "failed"}:
            raise ValidationError("resolution must be 'succeeded' or 'failed'")
        if not evidence_ref.strip():
            raise ValidationError("reconciliation requires evidence")
        if resolver.kind not in {"user", "human", "system"}:
            raise ValidationError("an agent cannot reconcile its own unknown outcome")
        attempt = self.attempts[case.attempt_id]
        if resolver.id == attempt.actor:
            raise ValidationError("actor cannot reconcile its own unknown outcome")
        case.status = f"resolved_{resolution}"
        case.resolution = resolution
        case.evidence_refs = (*case.evidence_refs, evidence_ref)
        case.resolved_at = utcnow()
        attempt.status = "reconciled"
        attempt.result = dict(confirmed_result or {"reconciled": resolution})
        attempt.updated_at = utcnow()
        self.audit.append(
            "tool_call.reconciled",
            actor=resolver.id,
            subject=attempt.operation_key,
            payload={
                "attempt_id": attempt.id,
                "reconciliation_case_id": case.id,
                "resolution": resolution,
                "evidence_ref": evidence_ref,
            },
        )
        return case
