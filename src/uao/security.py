"""Delegation, policy, approval, and audit primitives.

Everything here fails closed: unknown, expired, widened, or mismatched input
is denied rather than guessed at.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .canonical import digest, redact
from .errors import ApprovalError, AuthorizationError, StorageError, ValidationError
from .models import ContextPack, Identity, LifecycleState, Operation, SideEffect, utcnow
from .registry import CapabilityRegistry


def _resource_allowed(patterns: tuple[str, ...], resource: str) -> bool:
    return any(
        pattern == "*" or resource == pattern or resource.startswith(pattern.rstrip("*"))
        for pattern in patterns
    )


def _patterns_narrower(child: tuple[str, ...], parent: tuple[str, ...]) -> bool:
    """Conservative subset check for resource patterns."""
    if "*" in parent:
        return True
    for pattern in child:
        if pattern == "*":
            return False
        base = pattern.rstrip("*")
        if not any(
            parent_pattern == pattern
            or (parent_pattern.endswith("*") and base.startswith(parent_pattern.rstrip("*")))
            for parent_pattern in parent
        ):
            return False
    return True


@dataclass
class DelegationGrant:
    id: str
    issuer: str
    subject: str
    operations: frozenset[str]
    resources: tuple[str, ...]
    scopes: frozenset[str]
    expires_at: datetime
    max_calls: int
    depth_remaining: int
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"
    context_pack_id: str = ""
    parent_grant_id: str | None = None
    budget_units: int = 100
    status: str = "active"
    issued_at: datetime = field(default_factory=utcnow)
    calls_used: int = 0

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or utcnow()) >= self.expires_at

    def allows(self, operation_key: str, resource: str, scopes: frozenset[str]) -> bool:
        return (
            self.status == "active"
            and (operation_key in self.operations or "*" in self.operations)
            and _resource_allowed(self.resources, resource)
            and scopes.issubset(self.scopes)
        )


class DelegationAuthority:
    """Issues root grants and strictly narrower child grants."""

    def __init__(self, store: Any | None = None) -> None:
        self.store = store
        self.grants: dict[str, DelegationGrant] = {}
        if store is not None:
            for grant in store.load_grants():
                self.grants[grant.id] = grant

    def issue_root(
        self,
        *,
        issuer: Identity,
        subject: str,
        operations: frozenset[str],
        resources: tuple[str, ...] = ("*",),
        scopes: frozenset[str] = frozenset(),
        ttl_seconds: int = 3600,
        max_calls: int = 100,
        depth_remaining: int = 3,
        context_pack_id: str = "",
        budget_units: int = 100,
    ) -> DelegationGrant:
        if issuer.kind not in {"user", "human", "system"}:
            raise AuthorizationError("only a user/human/system authority may issue a root grant")
        if ttl_seconds <= 0 or max_calls <= 0 or depth_remaining < 0:
            raise ValidationError("grant ttl, max_calls, and depth must be positive")
        grant = DelegationGrant(
            id=f"grant-{uuid.uuid4().hex[:16]}",
            issuer=issuer.id,
            subject=subject,
            operations=operations,
            resources=resources,
            scopes=scopes,
            expires_at=utcnow() + timedelta(seconds=ttl_seconds),
            max_calls=max_calls,
            depth_remaining=depth_remaining,
            tenant_id=issuer.tenant_id,
            deployment_id=issuer.deployment_id,
            context_pack_id=context_pack_id,
            budget_units=budget_units,
        )
        if self.store is not None:
            self.store.save_grant(grant)
        self.grants[grant.id] = grant
        return grant

    def issue_child(
        self,
        parent: DelegationGrant,
        *,
        subject: str,
        operations: frozenset[str],
        resources: tuple[str, ...],
        scopes: frozenset[str] = frozenset(),
        ttl_seconds: int = 900,
        max_calls: int = 10,
        budget_units: int = 10,
    ) -> DelegationGrant:
        if parent.status != "active" or parent.is_expired():
            raise AuthorizationError("parent grant is not active")
        if parent.depth_remaining <= 0:
            raise AuthorizationError("delegation depth exhausted")
        if "*" not in parent.operations and not operations.issubset(parent.operations):
            raise AuthorizationError("child grant would widen operations")
        if not _patterns_narrower(resources, parent.resources):
            raise AuthorizationError("child grant would widen resources")
        if not scopes.issubset(parent.scopes):
            raise AuthorizationError("child grant would widen scopes")
        expires_at = utcnow() + timedelta(seconds=ttl_seconds)
        if expires_at > parent.expires_at:
            raise AuthorizationError("child grant would outlive its parent")
        if max_calls > parent.max_calls - parent.calls_used:
            raise AuthorizationError("child grant would widen call budget")
        if budget_units > parent.budget_units:
            raise AuthorizationError("child grant would widen budget")
        child = DelegationGrant(
            id=f"grant-{uuid.uuid4().hex[:16]}",
            issuer=parent.subject,
            subject=subject,
            operations=operations,
            resources=resources,
            scopes=scopes,
            expires_at=expires_at,
            max_calls=max_calls,
            depth_remaining=parent.depth_remaining - 1,
            tenant_id=parent.tenant_id,
            deployment_id=parent.deployment_id,
            context_pack_id=parent.context_pack_id,
            parent_grant_id=parent.id,
            budget_units=budget_units,
        )
        if self.store is not None:
            self.store.save_grant(child)
        self.grants[child.id] = child
        return child

    def revoke(self, grant_id: str) -> None:
        grant = self.grants.get(grant_id)
        if grant is None:
            raise AuthorizationError("unknown grant")
        previous = grant.status
        grant.status = "revoked"
        if self.store is not None:
            try:
                self.store.save_grant(grant)
            except Exception:
                grant.status = previous
                raise


@dataclass(frozen=True)
class PolicyDecision:
    id: str
    effect: str  # allow | deny | require_approval
    reasons: tuple[str, ...]
    input_digest: str
    policy_version: str = "uao-policy-0.1"
    decided_at: datetime = field(default_factory=utcnow)
    expires_at: datetime = field(default_factory=lambda: utcnow() + timedelta(minutes=5))


class PolicyEngine:
    """Small deterministic policy. Any doubt becomes a denial."""

    def decide(
        self,
        *,
        registry: CapabilityRegistry,
        actor: Identity,
        context: ContextPack,
        grant: DelegationGrant | None,
        component_id: str,
        operation_id: str,
        resource: str,
        arguments: dict[str, Any],
    ) -> PolicyDecision:
        reasons: list[str] = []
        effect = "allow"
        operation_key = f"{component_id}:{operation_id}"
        component = registry.get(component_id)
        operation: Operation | None = component.operation(operation_id) if component else None

        if actor.tenant_id != context.tenant_id or actor.deployment_id != context.deployment_id:
            effect, reasons = "deny", ["actor outside context tenant/deployment"]
        elif context.is_expired():
            effect, reasons = "deny", ["context pack expired"]
        elif component is None or operation is None:
            effect, reasons = "deny", ["unknown component or operation"]
        elif component.state is not LifecycleState.ENABLED:
            effect, reasons = "deny", [f"component is {component.state.value}, not ENABLED"]
        elif not context.allows_operation(operation_key):
            effect, reasons = "deny", ["operation outside context pack"]
        elif not context.allows_resource(resource):
            effect, reasons = "deny", ["resource outside context pack"]
        elif grant is None:
            effect, reasons = "deny", ["missing delegation grant"]
        elif grant.subject != actor.id:
            effect, reasons = "deny", ["grant subject does not match actor"]
        elif grant.tenant_id != context.tenant_id or grant.deployment_id != context.deployment_id:
            effect, reasons = "deny", ["grant outside context tenant/deployment"]
        elif grant.context_pack_id and grant.context_pack_id != context.id:
            effect, reasons = "deny", ["grant bound to a different context pack"]
        elif grant.is_expired() or grant.status != "active":
            effect, reasons = "deny", ["grant expired or revoked"]
        elif grant.calls_used >= grant.max_calls:
            effect, reasons = "deny", ["grant call budget exhausted"]
        elif not grant.allows(operation_key, resource, operation.required_scopes):
            effect, reasons = "deny", ["operation/resource/scope outside delegation grant"]
        elif operation.side_effect is not SideEffect.READ_ONLY and context.policy_profile == "read_only":
            effect, reasons = "deny", ["read-only context cannot perform writes"]
        elif operation.approval_required or operation.side_effect in {
            SideEffect.EXTERNAL_WRITE,
            SideEffect.IRREVERSIBLE,
        }:
            effect, reasons = "require_approval", ["write requires digest-bound approval"]
        else:
            reasons = ["all checks passed"]

        return PolicyDecision(
            id=f"decision-{uuid.uuid4().hex[:16]}",
            effect=effect,
            reasons=tuple(reasons),
            input_digest=digest(
                {
                    "actor": actor.id,
                    "context": context.context_digest,
                    "grant": grant.id if grant else None,
                    "operation": operation_key,
                    "resource": resource,
                    "arguments": redact(arguments),
                }
            ),
        )


@dataclass
class Approval:
    id: str
    action_digest: str
    requested_by: str
    summary: str
    expires_at: datetime
    approver: str | None = None
    status: str = "pending"  # pending | approved | consumed | rejected
    created_at: datetime = field(default_factory=utcnow)
    consumed_at: datetime | None = None


class ApprovalStore:
    def __init__(self, store: Any | None = None) -> None:
        self.store = store
        self.approvals: dict[str, Approval] = {}
        if store is not None:
            for approval in store.load_approvals():
                self.approvals[approval.id] = approval

    def request(
        self, *, action_digest: str, requested_by: str, summary: str, ttl_seconds: int = 900
    ) -> Approval:
        if ttl_seconds <= 0 or ttl_seconds > 3600:
            raise ValidationError("approval ttl must be between 1 and 3600 seconds")
        approval = Approval(
            id=f"approval-{uuid.uuid4().hex[:16]}",
            action_digest=action_digest,
            requested_by=requested_by,
            summary=summary,
            expires_at=utcnow() + timedelta(seconds=ttl_seconds),
        )
        if self.store is not None:
            self.store.save_approval(approval)
        self.approvals[approval.id] = approval
        return approval

    def approve(self, approval_id: str, *, approver: Identity) -> Approval:
        approval = self._get(approval_id)
        if approval.status != "pending":
            raise ApprovalError(f"approval is {approval.status}")
        if utcnow() >= approval.expires_at:
            raise ApprovalError("approval expired")
        if approver.id == approval.requested_by:
            raise ApprovalError("self-approval is forbidden")
        if approver.kind not in {"user", "human"}:
            raise ApprovalError("only a human/user identity may approve")
        previous_approver, previous_status = approval.approver, approval.status
        approval.approver = approver.id
        approval.status = "approved"
        if self.store is not None:
            try:
                self.store.save_approval(approval)
            except Exception:
                approval.approver, approval.status = previous_approver, previous_status
                raise
        return approval

    def consume(self, approval_id: str, *, action_digest: str) -> Approval:
        approval = self._get(approval_id)
        if approval.status != "approved":
            raise ApprovalError(f"approval is {approval.status}, not approved")
        if utcnow() >= approval.expires_at:
            raise ApprovalError("approval expired")
        if approval.action_digest != action_digest:
            raise ApprovalError("approval digest does not match this exact action")
        previous_status, previous_consumed = approval.status, approval.consumed_at
        approval.status = "consumed"
        approval.consumed_at = utcnow()
        if self.store is not None:
            try:
                # Conditional update: a consumed approval can never be
                # consumed again, including after a restart.
                self.store.consume_approval_row(approval)
            except Exception:
                approval.status, approval.consumed_at = previous_status, previous_consumed
                raise
        return approval

    def _get(self, approval_id: str) -> Approval:
        approval = self.approvals.get(approval_id)
        if approval is None:
            raise ApprovalError("unknown approval")
        return approval


@dataclass(frozen=True)
class AuditEvent:
    sequence: int
    event_type: str
    actor: str
    subject: str
    payload: dict[str, Any]
    previous_digest: str
    event_digest: str
    occurred_at: datetime = field(default_factory=utcnow)


class AuditLog:
    """Append-only hash chain. Payloads are redacted before hashing.

    With a durable store, existing events are loaded and the chain is
    verified before the log is usable; a tampered chain fails closed.
    """

    def __init__(self, store: Any | None = None) -> None:
        self.store = store
        self.events: list[AuditEvent] = []
        if store is not None:
            self.events = store.load_audit_events()
            if not self.verify():
                raise StorageError("audit hash chain verification failed; refusing to open")

    def append(
        self, event_type: str, *, actor: str, subject: str, payload: dict[str, Any]
    ) -> AuditEvent:
        previous = self.events[-1].event_digest if self.events else "sha256:" + "0" * 64
        safe_payload = redact(payload)
        sequence = len(self.events) + 1
        occurred_at = utcnow()
        event_digest = digest(
            {
                "sequence": sequence,
                "event_type": event_type,
                "actor": actor,
                "subject": subject,
                "payload": safe_payload,
                "previous_digest": previous,
                "occurred_at": occurred_at,
            }
        )
        event = AuditEvent(
            sequence=sequence,
            event_type=event_type,
            actor=actor,
            subject=subject,
            payload=safe_payload,
            previous_digest=previous,
            event_digest=event_digest,
            occurred_at=occurred_at,
        )
        if self.store is not None:
            self.store.append_audit_event(event)
        self.events.append(event)
        return event

    def verify(self) -> bool:
        previous = "sha256:" + "0" * 64
        for expected_sequence, event in enumerate(self.events, start=1):
            if event.sequence != expected_sequence or event.previous_digest != previous:
                return False
            recomputed = digest(
                {
                    "sequence": event.sequence,
                    "event_type": event.event_type,
                    "actor": event.actor,
                    "subject": event.subject,
                    "payload": event.payload,
                    "previous_digest": event.previous_digest,
                    "occurred_at": event.occurred_at,
                }
            )
            if recomputed != event.event_digest:
                return False
            previous = event.event_digest
        return True
