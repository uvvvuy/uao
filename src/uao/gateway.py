"""The tool gateway: the only path from an agent to a tool effect."""

from __future__ import annotations

import uuid
from contextlib import nullcontext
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
        store: Any | None = None,
    ) -> None:
        self.registry = registry
        self.policy = policy or PolicyEngine()
        self.store = store
        if store is not None:
            if getattr(registry, "store", None) is not store:
                raise ValidationError("registry must use the same durable store as the gateway")
            if approvals is not None and getattr(approvals, "store", None) is not store:
                raise ValidationError("approval store must use the same durable store as the gateway")
            if audit is not None and getattr(audit, "store", None) is not store:
                raise ValidationError("audit log must use the same durable store as the gateway")
        self.approvals = approvals or ApprovalStore(store)
        self.audit = audit or AuditLog(store)
        self._handlers: dict[str, Handler] = {}
        self.attempts: dict[str, ToolCallAttempt] = {}
        self.reconciliation_cases: dict[str, ReconciliationCase] = {}
        self._idempotency: dict[str, str] = {}  # scoped key -> attempt id
        if store is not None:
            for scoped_key, attempt in store.load_attempts():
                self.attempts[attempt.id] = attempt
                self._idempotency[scoped_key] = attempt.id
            for case in store.load_cases():
                self.reconciliation_cases[case.id] = case
            self._recover_interrupted_attempts()

    def close(self) -> None:
        if self.store is not None:
            self.store.close()

    @staticmethod
    def scoped_idempotency_key(actor_id: str, operation_key: str, idempotency_key: str) -> str:
        return f"{actor_id}|{operation_key}|{idempotency_key}"

    def has_attempt(self, *, actor_id: str, operation_key: str, idempotency_key: str) -> bool:
        return (
            self.scoped_idempotency_key(actor_id, operation_key, idempotency_key)
            in self._idempotency
        )

    def _recover_interrupted_attempts(self) -> None:
        """Fail closed after a crash: never re-dispatch an interrupted effect.

        The writable store holds an exclusive lock, so a prepared/running
        attempt seen at open time belongs to a dead process.  Its effect
        may or may not have happened; only reconciliation with evidence
        can resolve it.
        """
        assert self.store is not None
        interrupted = [
            attempt
            for attempt in self.attempts.values()
            if attempt.status in {"prepared", "running"}
        ]
        if not interrupted:
            return
        with self.store.transaction():
            for attempt in interrupted:
                attempt.status = "unknown_outcome"
                attempt.error = attempt.error or "process interrupted before outcome was recorded"
                attempt.updated_at = utcnow()
                scoped_key = next(
                    key for key, value in self._idempotency.items() if value == attempt.id
                )
                self.store.save_attempt(attempt, scoped_key)
                if not any(
                    case.attempt_id == attempt.id and case.status == "open"
                    for case in self.reconciliation_cases.values()
                ):
                    case = ReconciliationCase(
                        id=f"recon-{uuid.uuid4().hex[:16]}", attempt_id=attempt.id
                    )
                    self.store.save_case(case)
                    self.reconciliation_cases[case.id] = case
                else:
                    case = next(
                        case
                        for case in self.reconciliation_cases.values()
                        if case.attempt_id == attempt.id and case.status == "open"
                    )
                self.audit.append(
                    "tool_call.recovered_unknown_outcome",
                    actor="system",
                    subject=attempt.operation_key,
                    payload={
                        "attempt_id": attempt.id,
                        "reconciliation_case_id": case.id,
                    },
                )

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
        scoped_key = self.scoped_idempotency_key(actor.id, operation_key, idempotency_key)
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
            if previous.status in {"prepared", "running"}:
                raise UnknownOutcomeBlocked(
                    "previous attempt is still in flight or was interrupted; "
                    "reconcile before any retry"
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
        handler = self._handlers.get(operation_key)
        if handler is None:
            self.audit.append(
                "tool_call.denied",
                actor=actor.id,
                subject=operation_key,
                payload={"reasons": ["no registered handler"], "action_digest": action_digest},
            )
            raise PolicyDenied("no registered handler for operation")
        if decision.effect == "require_approval" and not approval_id:
            self.audit.append(
                "tool_call.approval_required",
                actor=actor.id,
                subject=operation_key,
                payload={"action_digest": action_digest, "policy_decision_id": decision.id},
            )
            raise ApprovalError("approval required for action_digest " + action_digest)

        assert grant is not None  # policy already denied a missing grant
        attempt = ToolCallAttempt(
            id=f"attempt-{uuid.uuid4().hex[:16]}",
            actor=actor.id,
            operation_key=operation_key,
            resource=resource,
            action_digest=action_digest,
            idempotency_key=idempotency_key,
            status="running",
            policy_decision_id=decision.id,
            approval_id=approval_id,
        )
        # Reserve intent, idempotency, approval consumption, grant call
        # budget, and the audit event atomically before any effect.  If
        # the process dies after this commit, restart recovery marks the
        # attempt unknown_outcome instead of dispatching it again.
        approval_snapshot = None
        if approval_id and approval_id in self.approvals.approvals:
            existing_approval = self.approvals.approvals[approval_id]
            approval_snapshot = (existing_approval.status, existing_approval.consumed_at)
        grant_calls_before = grant.calls_used
        audit_len_before = len(self.audit.events)
        try:
            with self.store.transaction() if self.store is not None else nullcontext():
                if decision.effect == "require_approval":
                    assert approval_id is not None
                    self.approvals.consume(approval_id, action_digest=action_digest)
                if self.store is not None:
                    self.store.insert_attempt(attempt, scoped_key)
                self.attempts[attempt.id] = attempt
                self._idempotency[scoped_key] = attempt.id
                grant.calls_used += 1
                if self.store is not None:
                    self.store.save_grant(grant)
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
        except BaseException:
            self.attempts.pop(attempt.id, None)
            if self._idempotency.get(scoped_key) == attempt.id:
                del self._idempotency[scoped_key]
            grant.calls_used = grant_calls_before
            del self.audit.events[audit_len_before:]
            if approval_snapshot is not None and approval_id in self.approvals.approvals:
                approval = self.approvals.approvals[approval_id]
                approval.status, approval.consumed_at = approval_snapshot
            raise

        try:
            result = handler(dict(arguments))
        except UnknownOutcomeError as exc:
            case = ReconciliationCase(
                id=f"recon-{uuid.uuid4().hex[:16]}", attempt_id=attempt.id
            )
            self._finish_attempt(
                attempt,
                scoped_key,
                status="unknown_outcome",
                error=str(exc),
                audit_event="tool_call.unknown_outcome",
                audit_actor=actor.id,
                audit_payload={
                    "attempt_id": attempt.id,
                    "reconciliation_case_id": case.id,
                    "error": str(exc),
                },
                case=case,
            )
            raise UnknownOutcomeBlocked(
                f"outcome unknown for attempt {attempt.id}; reconciliation case {case.id} opened"
            ) from exc
        except Exception as exc:  # handler failure is a known failure
            error = f"{type(exc).__name__}: {exc}"
            self._finish_attempt(
                attempt,
                scoped_key,
                status="failed",
                error=error,
                audit_event="tool_call.failed",
                audit_actor=actor.id,
                audit_payload={"attempt_id": attempt.id, "error": error},
            )
            raise

        self._finish_attempt(
            attempt,
            scoped_key,
            status="succeeded",
            result=dict(redact(result)),
            audit_event="tool_call.succeeded",
            audit_actor=actor.id,
            audit_payload={
                "attempt_id": attempt.id,
                "result_digest": digest(redact(result)),
            },
        )
        return GatewayResult(
            attempt_id=attempt.id,
            status=attempt.status,
            result=dict(result),
            policy_decision_id=decision.id,
            approval_id=approval_id,
        )

    def _finish_attempt(
        self,
        attempt: ToolCallAttempt,
        scoped_key: str,
        *,
        status: str,
        audit_event: str,
        audit_actor: str,
        audit_payload: dict[str, Any],
        result: dict[str, Any] | None = None,
        error: str | None = None,
        case: ReconciliationCase | None = None,
    ) -> None:
        """Persist outcome + audit (+ reconciliation case) atomically."""
        snapshot = (attempt.status, attempt.result, attempt.error, attempt.updated_at)
        audit_len_before = len(self.audit.events)
        attempt.status = status
        if result is not None:
            attempt.result = result
        if error is not None:
            attempt.error = error
        attempt.updated_at = utcnow()
        try:
            with self.store.transaction() if self.store is not None else nullcontext():
                if self.store is not None:
                    self.store.save_attempt(attempt, scoped_key)
                    if case is not None:
                        self.store.save_case(case)
                if case is not None:
                    self.reconciliation_cases[case.id] = case
                self.audit.append(
                    audit_event,
                    actor=audit_actor,
                    subject=attempt.operation_key,
                    payload=audit_payload,
                )
        except BaseException:
            attempt.status, attempt.result, attempt.error, attempt.updated_at = snapshot
            if case is not None:
                self.reconciliation_cases.pop(case.id, None)
            del self.audit.events[audit_len_before:]
            raise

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
        case_snapshot = (
            case.status,
            case.resolution,
            case.evidence_refs,
            case.resolved_at,
        )
        attempt_snapshot = (attempt.status, attempt.result, attempt.updated_at)
        audit_len_before = len(self.audit.events)
        case.status = f"resolved_{resolution}"
        case.resolution = resolution
        case.evidence_refs = (*case.evidence_refs, evidence_ref)
        case.resolved_at = utcnow()
        attempt.status = "reconciled"
        attempt.result = dict(redact(confirmed_result or {"reconciled": resolution}))
        attempt.updated_at = utcnow()
        try:
            with self.store.transaction() if self.store is not None else nullcontext():
                if self.store is not None:
                    scoped_key = next(
                        key for key, value in self._idempotency.items() if value == attempt.id
                    )
                    self.store.save_attempt(attempt, scoped_key)
                    self.store.save_case(case)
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
        except BaseException:
            case.status, case.resolution, case.evidence_refs, case.resolved_at = case_snapshot
            attempt.status, attempt.result, attempt.updated_at = attempt_snapshot
            del self.audit.events[audit_len_before:]
            raise
        return case
