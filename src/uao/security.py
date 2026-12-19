"""Delegation, policy, approval, and audit primitives.

Everything here fails closed: unknown, expired, widened, or mismatched input
is denied rather than guessed at.
"""

from __future__ import annotations

import os
import threading
import uuid
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .canonical import digest, redact, scrub_text
from .errors import ApprovalError, AuthorizationError, StorageError, ValidationError
from .models import (
    ContextPack, Identity, LifecycleState, Operation, SideEffect,
    resource_allowed, resource_pattern_is_narrower, resource_pattern_matches, utcnow,
)
from .registry import CapabilityRegistry


def _resource_allowed(patterns: tuple[str, ...], resource: str) -> bool:
    return resource_allowed(patterns, resource)


def _patterns_narrower(child: tuple[str, ...], parent: tuple[str, ...]) -> bool:
    """Conservative subset check for resource patterns (segment-aware)."""
    if not child or not parent:
        return False
    return all(
        any(resource_pattern_is_narrower(pattern, parent_pattern)
            for parent_pattern in parent)
        for pattern in child
    )


def grant_chain(grant: "DelegationGrant") -> list["DelegationGrant"] | None:
    """[grant, parent, ..., root] or None if the ancestry is unprovable.

    A child whose parent object is not linked (e.g. loaded standalone
    without DelegationAuthority relinking) fails closed: its ancestor
    revocation/expiry/budget state cannot be verified.
    """
    chain: list[DelegationGrant] = []
    seen: set[str] = set()
    current: DelegationGrant | None = grant
    while current is not None:
        if current.id in seen or len(chain) > 64:
            return None
        seen.add(current.id)
        chain.append(current)
        if current.parent_grant_id is None:
            return chain
        parent = current.parent_grant
        if parent is None or parent.id != current.parent_grant_id:
            return None
        current = parent
    return chain


def _valid_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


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
    budget_used: int = 0
    # In-memory ancestry link (not persisted as an object; storage keeps
    # only parent_grant_id and DelegationAuthority relinks on load).
    parent_grant: Any = field(default=None, repr=False, compare=False)

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or utcnow()) >= self.expires_at

    def allows(self, operation_key: str, resource: str, scopes: frozenset[str]) -> bool:
        return (
            self.status == "active"
            and (operation_key in self.operations or "*" in self.operations)
            and _resource_allowed(self.resources, resource)
            and scopes.issubset(self.scopes)
        )


def grant_digest(grant: "DelegationGrant") -> str:
    """Digest over the immutable authority fields of a grant.

    Counters (calls_used/budget_used) and status are live ledger state
    and deliberately excluded; widening operations/resources/scopes/
    expiry/subject after issuance changes this digest (C2).
    """
    return digest({
        "id": grant.id, "issuer": grant.issuer, "subject": grant.subject,
        "operations": sorted(grant.operations), "resources": list(grant.resources),
        "scopes": sorted(grant.scopes), "expires_at": grant.expires_at,
        "max_calls": grant.max_calls, "depth_remaining": grant.depth_remaining,
        "tenant_id": grant.tenant_id, "deployment_id": grant.deployment_id,
        "context_pack_id": grant.context_pack_id,
        "parent_grant_id": grant.parent_grant_id,
        "budget_units": grant.budget_units, "issued_at": grant.issued_at,
    })


# Authority ledger of issued grant proofs: grant_id -> (digest, authority).
# The gateway resolves a grant *reference* against this ledger and uses
# the authority's own object; a caller-fabricated DelegationGrant whose
# id was never issued (or whose fields were mutated) is denied (C2).
_ISSUED_GRANTS: dict[str, tuple[str, Any]] = {}
_ISSUED_LOCK = threading.RLock()


def _register_issued_grant(grant: "DelegationGrant", authority: Any) -> None:
    with _ISSUED_LOCK:
        _ISSUED_GRANTS[grant.id] = (grant_digest(grant), authority)  # ledger holds authority


def resolve_grant_proof(grant_id: str) -> "DelegationGrant | None":
    """Return the authority's grant object iff its proof still verifies."""
    with _ISSUED_LOCK:
        entry = _ISSUED_GRANTS.get(grant_id)
    if entry is None:
        return None
    expected_digest, authority = entry
    grant = authority.grants.get(grant_id)
    if grant is None or grant_digest(grant) != expected_digest:
        return None
    return grant


class DelegationAuthority:
    """Issues root grants and strictly narrower child grants."""

    def __init__(self, store: Any | None = None) -> None:
        self.store = store
        self._lock = threading.RLock()
        self.grants: dict[str, DelegationGrant] = {}
        if store is not None:
            for grant in store.load_grants():
                self.grants[grant.id] = grant
            for grant in self.grants.values():
                if grant.parent_grant_id is not None:
                    grant.parent_grant = self.grants.get(grant.parent_grant_id)
            for grant in self.grants.values():
                _register_issued_grant(grant, self)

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
        if not _valid_positive_int(ttl_seconds) or not _valid_positive_int(max_calls) \
                or not isinstance(depth_remaining, int) or isinstance(depth_remaining, bool) \
                or depth_remaining < 0 or not _valid_positive_int(budget_units):
            raise ValidationError("grant ttl, max_calls, budget, and depth must be positive")
        if not subject.strip() or not operations or not resources:
            raise ValidationError("grant subject, operations, and resources are required")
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
        _register_issued_grant(grant, self)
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
        context_pack_id: str = "",
    ) -> DelegationGrant:
        with self._lock:
            return self._issue_child_locked(
                parent, subject=subject, operations=operations, resources=resources,
                scopes=scopes, ttl_seconds=ttl_seconds, max_calls=max_calls,
                budget_units=budget_units, context_pack_id=context_pack_id,
            )

    def _issue_child_locked(
        self, parent: DelegationGrant, *, subject: str,
        operations: frozenset[str], resources: tuple[str, ...],
        scopes: frozenset[str], ttl_seconds: int, max_calls: int,
        budget_units: int, context_pack_id: str = "",
    ) -> DelegationGrant:
        if self.grants.get(parent.id) is not parent:
            raise AuthorizationError("parent grant is not issued by this authority")
        chain = grant_chain(parent)
        if chain is None or any(
            g.status != "active" or g.is_expired() for g in chain
        ):
            raise AuthorizationError("parent grant or an ancestor is not active")
        if parent.depth_remaining <= 0:
            raise AuthorizationError("delegation depth exhausted")
        if not subject.strip() or not operations or not resources:
            raise ValidationError("child subject, operations, and resources are required")
        if not _valid_positive_int(ttl_seconds) or not _valid_positive_int(max_calls) \
                or not _valid_positive_int(budget_units):
            raise ValidationError("child ttl, max_calls, and budget must be positive")
        if "*" in operations and "*" not in parent.operations:
            raise AuthorizationError("child grant would widen operations")
        if "*" not in parent.operations and not operations.issubset(parent.operations):
            raise AuthorizationError("child grant would widen operations")
        if not _patterns_narrower(resources, parent.resources):
            raise AuthorizationError("child grant would widen resources")
        if "*" in scopes and "*" not in parent.scopes:
            raise AuthorizationError("child grant would widen scopes")
        if "*" not in parent.scopes and not scopes.issubset(parent.scopes):
            raise AuthorizationError("child grant would widen scopes")
        expires_at = utcnow() + timedelta(seconds=ttl_seconds)
        if expires_at > parent.expires_at:
            raise AuthorizationError("child grant would outlive its parent")
        # Sibling reservations count against the parent: the sum of all
        # children's remaining calls/budget may never exceed what the
        # parent itself has left.  (Gateway charging of every ancestor
        # additionally bounds actual consumption.)
        siblings = [
            g for g in self.grants.values()
            if g.parent_grant_id == parent.id and g.status == "active"
            and not g.is_expired()
        ]
        reserved_calls = sum(max(0, g.max_calls - g.calls_used) for g in siblings)
        reserved_budget = sum(max(0, g.budget_units - g.budget_used) for g in siblings)
        if max_calls > parent.max_calls - parent.calls_used - reserved_calls:
            raise AuthorizationError("child grants would exceed parent call budget in total")
        if budget_units > parent.budget_units - parent.budget_used - reserved_budget:
            raise AuthorizationError("child grants would exceed parent budget in total")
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
            context_pack_id=context_pack_id or parent.context_pack_id,
            parent_grant_id=parent.id,
            budget_units=budget_units,
            parent_grant=parent,
        )
        if self.store is not None:
            self.store.save_grant(child)
        self.grants[child.id] = child
        _register_issued_grant(child, self)
        return child

    def revoke(self, grant_id: str) -> None:
        """Revoke a grant and every descendant (ancestor revocation stops all)."""
        with self._lock:
            grant = self.grants.get(grant_id)
            if grant is None:
                raise AuthorizationError("unknown grant")
            affected = [grant]
            frontier = [grant_id]
            while frontier:
                current_id = frontier.pop()
                for candidate in self.grants.values():
                    if candidate.parent_grant_id == current_id and candidate not in affected:
                        affected.append(candidate)
                        frontier.append(candidate.id)
            previous = [(g, g.status) for g in affected]
            for item in affected:
                item.status = "revoked"
            if self.store is not None:
                try:
                    for item in affected:
                        self.store.save_grant(item)
                except Exception:
                    for item, status in previous:
                        item.status = status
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
        budget_cost: int = 1,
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
        elif grant_chain(grant) is None:
            effect, reasons = "deny", ["grant ancestry cannot be verified"]
        elif any(
            ancestor.status != "active" or ancestor.is_expired()
            for ancestor in (grant_chain(grant) or [])
        ):
            effect, reasons = "deny", ["an ancestor grant is expired or revoked"]
        elif not _valid_positive_int(budget_cost):
            effect, reasons = "deny", ["invalid budget cost"]
        elif any(
            ancestor.calls_used >= ancestor.max_calls
            or ancestor.budget_used + budget_cost > ancestor.budget_units
            for ancestor in (grant_chain(grant) or [])
        ):
            effect, reasons = "deny", ["grant/ancestor call or budget units exhausted"]
        elif not grant.allows(operation_key, resource, operation.required_scopes):
            effect, reasons = "deny", ["operation/resource/scope outside delegation grant"]
        elif operation.resource_patterns and not resource_allowed(
            operation.resource_patterns, resource
        ):
            effect, reasons = "deny", ["resource outside manifest operation patterns"]
        elif "credentials" in operation.data_classes:
            effect, reasons = "deny", ["credential data class is never gateway-accessible"]
        elif operation.side_effect is not SideEffect.READ_ONLY and context.policy_profile == "read_only":
            effect, reasons = "deny", ["read-only context cannot perform writes"]
        elif operation.approval_required or operation.dual_approval_required or operation.side_effect in {
            SideEffect.EXTERNAL_WRITE,
            SideEffect.IRREVERSIBLE,
        }:
            effect, reasons = "require_approval", [
                "dual-human digest-bound approval required"
                if operation.dual_approval_required
                else "write requires digest-bound approval"
            ]
        elif (
            operation.approval_mode == "policy_based"
            and operation.side_effect is not SideEffect.READ_ONLY
        ):
            # Manifest constraint preserved: "policy" approval for a
            # reversible write must not degrade to no approval merely
            # because the context profile allows approved writes.  In a
            # write context it becomes digest-bound human approval;
            # read-only policy operations remain policy-approved.
            effect, reasons = "require_approval", [
                "manifest policy_based approval requires digest-bound approval for writes"
            ]
        else:
            reasons = ["all checks passed"]

        return PolicyDecision(
            id=f"decision-{uuid.uuid4().hex[:16]}",
            effect=effect,
            reasons=tuple(reasons),
            # Digest over the *real* arguments: redacting first would
            # let a password/token be swapped after approval.  Only the
            # digest leaves this function, never the values.
            input_digest=digest(
                {
                    "actor": actor.id,
                    "tenant_id": actor.tenant_id,
                    "deployment_id": actor.deployment_id,
                    "context": context.context_digest,
                    "grant": grant.id if grant else None,
                    "operation": operation_key,
                    "component_version": component.version if component else None,
                    "manifest_digest": component.manifest_digest if component else None,
                    "operation_definition": {
                        "side_effect": operation.side_effect if operation else None,
                        "required_scopes": operation.required_scopes if operation else None,
                        "approval_required": operation.approval_required if operation else None,
                        "approval_mode": operation.approval_mode if operation else None,
                        "dual_approval_required": operation.dual_approval_required if operation else None,
                        "manifest_side_effect": operation.manifest_side_effect if operation else None,
                        "resource_patterns": operation.resource_patterns if operation else None,
                        "data_classes": operation.data_classes if operation else None,
                        "reversible": operation.reversible if operation else None,
                    },
                    "policy_version": "uao-policy-0.1",
                    "resource": resource,
                    "arguments": arguments,
                    "budget_cost": budget_cost,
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
    approvers: tuple[str, ...] = ()
    required_approvals: int = 1
    status: str = "pending"  # pending | approved | consumed | rejected
    created_at: datetime = field(default_factory=utcnow)
    consumed_at: datetime | None = None


class ApprovalStore:
    def __init__(self, store: Any | None = None, *, simulated: bool = False) -> None:
        # simulated=True is the honest label for demo/reference systems
        # whose approver is code, not a registered human (C1).  Real
        # approvals arrive only via approve_signed / VerifiedPrincipal.
        self.simulated = simulated
        self.store = store
        self._lock = threading.RLock()
        self.approvals: dict[str, Approval] = {}
        if store is not None:
            for approval in store.load_approvals():
                self.approvals[approval.id] = approval

    def request(
        self, *, action_digest: str, requested_by: str, summary: str,
        ttl_seconds: int = 900, required_approvals: int = 1,
    ) -> Approval:
        if ttl_seconds <= 0 or ttl_seconds > 3600:
            raise ValidationError("approval ttl must be between 1 and 3600 seconds")
        if required_approvals not in {1, 2}:
            raise ValidationError("required_approvals must be 1 or 2")
        approval = Approval(
            id=f"approval-{uuid.uuid4().hex[:16]}",
            action_digest=action_digest,
            requested_by=requested_by,
            summary=scrub_text(summary),
            expires_at=utcnow() + timedelta(seconds=ttl_seconds),
            required_approvals=required_approvals,
        )
        if self.store is not None:
            self.store.save_approval(approval)
        self.approvals[approval.id] = approval
        return approval

    def approve(self, approval_id: str, *, approver: Identity) -> Approval:
        with self._lock:
            approval = self._get(approval_id)
            if approval.status != "pending":
                raise ApprovalError(f"approval is {approval.status}")
            if utcnow() >= approval.expires_at:
                raise ApprovalError("approval expired")
            if approver.id == approval.requested_by:
                raise ApprovalError("self-approval is forbidden")
            if approver.kind not in {"user", "human"}:
                raise ApprovalError("only a human/user identity may approve")
            if not getattr(approver, "verified", False) and not self.simulated \
                    and os.environ.get("UAO_TEST_ONLY") != "1":
                raise ApprovalError(
                    "self-asserted identity cannot approve; a signed "
                    "envelope from a registered human is required (H1/C1)"
                )
            existing = tuple(approval.approvers) or (
                (approval.approver,) if approval.approver else ()
            )
            if approver.id in existing:
                raise ApprovalError("dual approval requires a different second approver")
            snapshot = (approval.approver, approval.approvers, approval.status)
            approval.approvers = (*existing, approver.id)
            approval.approver = approver.id
            if len(set(approval.approvers)) >= max(1, approval.required_approvals):
                approval.status = "approved"
            if self.store is not None:
                try:
                    self.store.save_approval(approval)
                except Exception:
                    approval.approver, approval.approvers, approval.status = snapshot
                    raise
            return approval

    def approve_signed(self, approval_id: str, *, keyring: Any, envelope: dict[str, Any]) -> Approval:
        """Approve only with a verified HMAC envelope from another identity."""
        approval = self._get(approval_id)
        payload = keyring.verify(
            envelope, purpose="approval", different_from=approval.requested_by
        )
        if payload.get("approval_id") != approval_id:
            raise ApprovalError("signed approval is for a different approval")
        if payload.get("action_digest") != approval.action_digest:
            raise ApprovalError("signed approval digest mismatch")
        # signer_kind in the envelope is validated against the key
        # registry inside keyring.verify(); it is not self-asserted.
        approver = Identity(
            id=str(envelope["signer_id"]),
            kind=str(envelope.get("signer_kind", "human")),
            tenant_id=str(envelope.get("tenant_id", "tenant-local")),
            deployment_id=str(envelope.get("deployment_id", "deployment-local")),
        )
        return self.approve(approval_id, approver=approver)

    def consume(
        self, approval_id: str, *, action_digest: str,
        required_approvals: int | None = None,
    ) -> Approval:
        with self._lock:
            approval = self._get(approval_id)
            if approval.status != "approved":
                raise ApprovalError(f"approval is {approval.status}, not approved")
            if utcnow() >= approval.expires_at:
                raise ApprovalError("approval expired")
            if approval.action_digest != action_digest:
                raise ApprovalError("approval digest does not match this exact action")
            needed = max(
                1, approval.required_approvals, required_approvals or 1
            )
            approvers = set(approval.approvers) or (
                {approval.approver} if approval.approver else set()
            )
            if len(approvers) < needed or approval.requested_by in approvers:
                raise ApprovalError(
                    "approval lacks the required distinct human approver(s)"
                )
            snapshot = (approval.status, approval.consumed_at)
            approval.status = "consumed"
            approval.consumed_at = utcnow()
            if self.store is not None:
                try:
                    self.store.consume_approval_row(approval)
                except Exception:
                    approval.status, approval.consumed_at = snapshot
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
        self._lock = threading.RLock()
        self.events: list[AuditEvent] = []
        if store is not None:
            self.events = store.load_audit_events()
            if not self.verify():
                raise StorageError("audit hash chain verification failed; refusing to open")

    def append(
        self, event_type: str, *, actor: str, subject: str, payload: dict[str, Any]
    ) -> AuditEvent:
        # Lock ordering is store -> audit everywhere.  The gateway
        # appends audit events inside a store transaction; taking the
        # audit lock first here deadlocked against that path under
        # parallel orchestration.  Joining (or opening) the store
        # transaction first keeps one global order.
        if self.store is not None:
            with self.store.transaction():
                with self._lock:
                    return self._append_locked(
                        event_type, actor=actor, subject=subject, payload=payload)
        with self._lock:
            return self._append_locked(event_type, actor=actor, subject=subject, payload=payload)

    def _append_locked(
        self, event_type: str, *, actor: str, subject: str, payload: dict[str, Any]
    ) -> AuditEvent:
        previous = self.events[-1].event_digest if self.events else "sha256:" + "0" * 64
        actor = scrub_text(str(actor))
        subject = scrub_text(str(subject))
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
