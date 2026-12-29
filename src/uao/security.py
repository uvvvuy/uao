"""Delegation, policy, approval, and audit primitives.

Everything here fails closed: unknown, expired, widened, or mismatched input
is denied rather than guessed at.
"""

from __future__ import annotations

import heapq
import threading
import uuid
from functools import lru_cache
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .canonical import digest, redact, scrub_text
from .errors import (
    ApprovalError, AuthorizationError, IdentityError, StorageError,
    ValidationError,
)
from .models import (
    ContextPack, Identity, LifecycleState, Operation, SideEffect,
    grant_terms_digest, resource_allowed,
    resource_pattern_is_narrower, resource_pattern_matches, utcnow,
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


def grant_chain(grant: "DelegationGrant",
                authority: "DelegationAuthority") -> list["DelegationGrant"] | None:
    """[grant, parent, ..., root] resolved in the authority's own ledger.

    Ancestry is by parent_grant_id only, looked up in the issuing
    authority (the kernel's ledger), never via an object link a caller
    could fabricate.  A missing ancestor fails closed.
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
        parent = authority.grants.get(current.parent_grant_id)
        if parent is None or authority.verify(parent.id) is None:
            return None
        current = parent
    return chain


def _valid_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


@dataclass(frozen=True)
class DelegationGrant:
    """Immutable authority terms of a grant (Q3/R5).

    Live ledger state (status, calls_used, budget_used) is NOT a field
    here: it lives in the issuing authority's grant_state table, so no
    reachable object can undo a revocation or reset a quota.
    """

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
    # Round 6 Q1 (X2): a grant issued from a plan approval
    # document is bound to that plan ("plan_bound:<plan_id>"
    # in the MAC-protected record); every child inherits it
    # and no delegation can drop it.  "" = not plan-bound.
    plan_bound: str = ""
    # Round 7 (self-audit F13/F14): the exact approval
    # document that issued this grant (its root), inherited
    # by every child.  plan_bound alone let a session under
    # document A execute document B's definition/budget for
    # the same plan_id; execution is measured on this
    # document, never on the latest one for the plan.
    plan_approval_bound: str = ""
    # Directive 7 P3: digest of the parent's terms at
    # issuance ("" for roots / pre-round-7 rows).  The
    # external verifier recomputes it from the exported
    # parent row; rewriting the parent is visible absence.
    parent_terms_digest: str = ""
    issued_at: datetime = field(default_factory=utcnow)

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or utcnow()) >= self.expires_at

    def allows(self, operation_key: str, resource: str, scopes: frozenset[str]) -> bool:
        return (
            (operation_key in self.operations or "*" in self.operations)
            and _resource_allowed(self.resources, resource)
            and scopes.issubset(self.scopes)
        )


@dataclass
class GrantState:
    """Kernel-side live state for one grant; never handed to callers
    as authority (read via DelegationAuthority.state())."""

    status: str = "active"  # active | revoked | exhausted
    calls_used: int = 0
    budget_used: int = 0


def grant_digest(grant: "DelegationGrant") -> str:
    """Digest over the immutable authority fields of a grant.

    Counters (calls_used/budget_used) and status are live ledger state
    and deliberately excluded; widening operations/resources/scopes/
    expiry/subject after issuance changes this digest (C2).
    """
    return _grant_digest_cached(grant)


@lru_cache(maxsize=8192)
def _grant_digest_cached(grant: "DelegationGrant") -> str:
    # Cached by frozen value: widening any field changes the
    # key, so tamper detection (C2) is unchanged; a grant
    # allowing 1000 operations is not re-digested per call.
    return digest({
        "id": grant.id, "issuer": grant.issuer, "subject": grant.subject,
        "operations": sorted(grant.operations), "resources": list(grant.resources),
        "scopes": sorted(grant.scopes), "expires_at": grant.expires_at,
        "max_calls": grant.max_calls, "depth_remaining": grant.depth_remaining,
        "tenant_id": grant.tenant_id, "deployment_id": grant.deployment_id,
        "context_pack_id": grant.context_pack_id,
        "parent_grant_id": grant.parent_grant_id,
        "budget_units": grant.budget_units, "issued_at": grant.issued_at,
        "plan_bound": grant.plan_bound,
        "plan_approval_bound": grant.plan_approval_bound,
        "parent_terms_digest": grant.parent_terms_digest,
    })


class DelegationAuthority:
    """Issues root grants and strictly narrower child grants.

    One authority instance is one trust root (Q2/R3): its ledger is
    instance state, never a process-global registry, so a grant issued
    by any other DelegationAuthority is simply unknown here.  The
    kernel owns the only authority its gateway consults.
    """

    def __init__(self, store: Any | None = None) -> None:
        self._store = store
        self._lock = threading.RLock()
        self.grants: dict[str, DelegationGrant] = {}
        self._states: dict[str, GrantState] = {}
        self._digests: dict[str, str] = {}
        # Round 6: sibling reservations as a maintained aggregate
        # per parent (calls, budget), not a scan of every grant
        # under the authority lock per child issued.
        self._reserved: dict[str, list[int]] = {}
        self._reserved_expiry: dict[str, list] = {}
        self._reserved_counted: set[str] = set()
        if store is not None:
            for grant, state in store.load_grants():
                self.grants[grant.id] = grant
                self._states[grant.id] = GrantState(
                    status=str(state.get("status", "active")),
                    calls_used=int(state.get("calls_used", 0)),
                    budget_used=int(state.get("budget_used", 0)),
                )
                self._digests[grant.id] = grant_digest(grant)
            for grant in self.grants.values():
                self._reserved_count(grant)

    # -- ledger queries (references in, kernel objects out) -----------
    def verify(self, grant_id: str) -> DelegationGrant | None:
        """The authority's own grant iff issued here and unmutated."""
        grant = self.grants.get(grant_id)
        if grant is None or grant_digest(grant) != self._digests.get(grant_id):
            return None
        return grant

    def state(self, grant_id: str) -> GrantState | None:
        """Copy of live state; mutating it changes nothing."""
        state = self._states.get(grant_id)
        if state is None:
            return None
        return GrantState(state.status, state.calls_used, state.budget_used)

    def chain(self, grant_id: str) -> list[DelegationGrant] | None:
        grant = self.verify(grant_id)
        if grant is None:
            return None
        return grant_chain(grant, self)

    def is_active(self, grant_id: str) -> bool:
        state = self._states.get(grant_id)
        grant = self.verify(grant_id)
        return bool(
            state is not None and state.status == "active"
            and grant is not None and not grant.is_expired()
            and state.calls_used < grant.max_calls)

    def _record(self, grant: DelegationGrant) -> GrantState:
        """Insert into the ledger (caller holds the lock).

        Persistence happens *outside* the authority lock: the gateway
        charges grants while holding the store transaction, so holding
        this lock while waiting for the store lock deadlocks against
        a concurrent charge.  Insert-first keeps sibling reservations
        atomic; a failed persist removes the insert again.
        """
        state = GrantState()
        self.grants[grant.id] = grant
        self._states[grant.id] = state
        self._digests[grant.id] = grant_digest(grant)
        self._reserved_count(grant)
        return state

    def _remaining(self, grant: DelegationGrant) -> tuple[int, int]:
        state = self._states[grant.id]
        return (max(0, grant.max_calls - state.calls_used),
                max(0, grant.budget_units - state.budget_used))

    def _reserved_count(self, grant: DelegationGrant) -> None:
        """Add an active child's remaining reservation to its
        parent aggregate (caller holds the lock, or init)."""
        parent_id = grant.parent_grant_id
        if not parent_id or grant.id in self._reserved_counted:
            return
        if self._states[grant.id].status != "active" \
                or grant.is_expired():
            return
        calls, budget = self._remaining(grant)
        aggregate = self._reserved.setdefault(parent_id, [0, 0])
        aggregate[0] += calls
        aggregate[1] += budget
        heapq.heappush(
            self._reserved_expiry.setdefault(parent_id, []),
            (grant.expires_at, grant.id))
        self._reserved_counted.add(grant.id)

    def _reserved_uncount(self, grant: DelegationGrant) -> None:
        if grant.id not in self._reserved_counted:
            return
        self._reserved_counted.discard(grant.id)
        aggregate = self._reserved.get(grant.parent_grant_id or "")
        if aggregate is not None:
            calls, budget = self._remaining(grant)
            aggregate[0] -= calls
            aggregate[1] -= budget

    def _reserved_prune(self, parent_id: str) -> tuple[int, int]:
        """Free expired children's reservations, return aggregate."""
        heap = self._reserved_expiry.get(parent_id, [])
        now = utcnow()
        while heap and heap[0][0] <= now:
            _expires, child_id = heapq.heappop(heap)
            child = self.grants.get(child_id)
            if child is not None:
                self._reserved_uncount(child)
        aggregate = self._reserved.get(parent_id, [0, 0])
        return aggregate[0], aggregate[1]

    def _persist_new(self, grant: DelegationGrant, state: GrantState) -> None:
        if self._store is None:
            return
        try:
            self._store.save_grant(grant, state)
        except BaseException:
            with self._lock:
                self._reserved_uncount(grant)
                self.grants.pop(grant.id, None)
                self._states.pop(grant.id, None)
                self._digests.pop(grant.id, None)
            raise

    def charge(self, chain: list[DelegationGrant], budget_cost: int) -> None:
        """Charge every ancestor; persisted before any effect (gateway)."""
        with self._lock:
            for grant in chain:
                state = self._states[grant.id]
                if grant.id in self._reserved_counted:
                    aggregate = self._reserved.get(
                        grant.parent_grant_id or "")
                    if aggregate is not None:
                        calls, budget = self._remaining(grant)
                        aggregate[0] -= min(1, calls)
                        aggregate[1] -= min(budget_cost, budget)
                state.calls_used += 1
                state.budget_used += budget_cost
                if self._store is not None:
                    self._store.save_grant_state(grant.id, state)

    def snapshot_states(
            self, chain: list[DelegationGrant]) -> list[tuple[str, GrantState]]:
        return [(g.id, self.state(g.id)) for g in chain]  # type: ignore[misc]

    def restore_states(
            self, snapshot: list[tuple[str, GrantState]]) -> None:
        with self._lock:
            for grant_id, state in snapshot:
                grant = self.grants.get(grant_id)
                if grant is not None and \
                        grant_id in self._reserved_counted:
                    old_calls, old_budget = self._remaining(grant)
                    aggregate = self._reserved.get(
                        grant.parent_grant_id or "")
                    self._states[grant_id] = GrantState(
                        state.status, state.calls_used,
                        state.budget_used)
                    if aggregate is not None:
                        new_calls, new_budget = self._remaining(grant)
                        aggregate[0] += new_calls - old_calls
                        aggregate[1] += new_budget - old_budget
                    if state.status != "active":
                        self._reserved_uncount(grant)
                else:
                    self._states[grant_id] = GrantState(
                        state.status, state.calls_used,
                        state.budget_used)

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
        plan_bound: str = "",
        plan_approval_bound: str = "",
    ) -> DelegationGrant:
        # T4: no machine is a root of authority.  A system principal
        # can never issue a root grant, even if an admin enrolled it
        # with the owner role; the issuer is a human/user owner whose
        # envelope the kernel verified over the grant fields.
        if not isinstance(issuer, Identity) or issuer.kind not in {"user", "human"}:
            raise AuthorizationError(
                "only a human/user owner may issue a root grant; "
                "a system principal is never a root issuer")
        if not _valid_positive_int(ttl_seconds) or not _valid_positive_int(max_calls) \
                or not isinstance(depth_remaining, int) or isinstance(depth_remaining, bool) \
                or depth_remaining < 0 or not _valid_positive_int(budget_units):
            raise ValidationError("grant ttl, max_calls, budget, and depth must be positive")
        if not subject.strip() or not operations or not resources:
            raise ValidationError("grant subject, operations, and resources are required")
        issued_at = utcnow()
        grant = DelegationGrant(
            issued_at=issued_at,
            id=f"grant-{uuid.uuid4().hex[:16]}",
            issuer=issuer.id,
            subject=subject,
            operations=operations,
            resources=resources,
            scopes=scopes,
            expires_at=issued_at + timedelta(seconds=ttl_seconds),
            max_calls=max_calls,
            depth_remaining=depth_remaining,
            tenant_id=issuer.tenant_id,
            deployment_id=issuer.deployment_id,
            context_pack_id=context_pack_id,
            budget_units=budget_units,
            plan_bound=str(plan_bound or ""),
            plan_approval_bound=str(plan_approval_bound or ""),
        )
        with self._lock:
            state = self._record(grant)
        self._persist_new(grant, state)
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
            child, state = self._issue_child_locked(
                parent, subject=subject, operations=operations, resources=resources,
                scopes=scopes, ttl_seconds=ttl_seconds, max_calls=max_calls,
                budget_units=budget_units, context_pack_id=context_pack_id,
            )
        self._persist_new(child, state)
        return child

    def _issue_child_locked(
        self, parent: DelegationGrant, *, subject: str,
        operations: frozenset[str], resources: tuple[str, ...],
        scopes: frozenset[str], ttl_seconds: int, max_calls: int,
        budget_units: int, context_pack_id: str = "",
    ) -> DelegationGrant:
        # Only the reference is taken from the caller; the parent terms
        # are this authority's own object.
        verified_parent = self.verify(parent.id) if parent is not None else None
        if verified_parent is None:
            raise AuthorizationError("parent grant is not issued by this authority")
        parent = verified_parent
        chain = grant_chain(parent, self)
        if chain is None or any(
            self._states[g.id].status != "active" or g.is_expired() for g in chain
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
        # Narrower-or-equal TTL (docs/SECURITY.md): a child TTL equal to
        # the parent's own TTL is allowed; its expiry is capped at the
        # parent's expiry so it can never outlive the parent. A TTL
        # wider than the parent's own is refused. Audit LOW on 0.10.27:
        # equal TTL was refused because the parent was issued earlier.
        parent_ttl = (parent.expires_at - parent.issued_at).total_seconds()
        if ttl_seconds > parent_ttl:
            raise AuthorizationError("child grant would outlive its parent")
        expires_at = min(
            utcnow() + timedelta(seconds=ttl_seconds), parent.expires_at
        )
        # Sibling reservations count against the parent: the sum of all
        # children's remaining calls/budget may never exceed what the
        # parent itself has left.  (Gateway charging of every ancestor
        # additionally bounds actual consumption.)
        parent_state = self._states[parent.id]
        reserved_calls, reserved_budget = self._reserved_prune(parent.id)
        if max_calls > parent.max_calls - parent_state.calls_used - reserved_calls:
            raise AuthorizationError("child grants would exceed parent call budget in total")
        if budget_units > parent.budget_units - parent_state.budget_used - reserved_budget:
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
            # Q1: plan-bound is inherited, never droppable.
            plan_bound=parent.plan_bound,
            # Round 7: the issuing document is inherited too.
            plan_approval_bound=parent.plan_approval_bound,
            parent_terms_digest=grant_terms_digest(parent),
        )
        return child, self._record(child)

    def revoke(self, grant_id: str) -> None:
        """Revoke a grant and every descendant (ancestor revocation stops all)."""
        with self._lock:
            if grant_id not in self.grants:
                raise AuthorizationError("unknown grant")
            affected = [grant_id]
            frontier = [grant_id]
            while frontier:
                current_id = frontier.pop()
                for candidate in self.grants.values():
                    if candidate.parent_grant_id == current_id \
                            and candidate.id not in affected:
                        affected.append(candidate.id)
                        frontier.append(candidate.id)
            previous = [(gid, self._states[gid].status) for gid in affected]
            for gid in affected:
                self._reserved_uncount(self.grants[gid])
                self._states[gid].status = "revoked"
            states = [(gid, GrantState(
                self._states[gid].status, self._states[gid].calls_used,
                self._states[gid].budget_used)) for gid in affected]
        if self._store is not None:
            try:
                for gid, state in states:
                    self._store.save_grant_state(gid, state)
            except Exception:
                with self._lock:
                    for gid, status in previous:
                        self._states[gid].status = status
                        self._reserved_count(self.grants[gid])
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
        authority: DelegationAuthority | None = None,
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
        elif authority is None or authority.verify(grant.id) is None:
            effect, reasons = "deny", ["grant is not issued by the kernel authority"]
        elif grant.is_expired() or (authority.state(grant.id) is None
                                    or authority.state(grant.id).status != "active"):  # type: ignore[union-attr]
            effect, reasons = "deny", ["grant expired or revoked"]
        elif grant_chain(grant, authority) is None:
            effect, reasons = "deny", ["grant ancestry cannot be verified"]
        elif any(
            authority.state(ancestor.id) is None
            or authority.state(ancestor.id).status != "active"  # type: ignore[union-attr]
            or ancestor.is_expired()
            for ancestor in (grant_chain(grant, authority) or [])
        ):
            effect, reasons = "deny", ["an ancestor grant is expired or revoked"]
        elif not _valid_positive_int(budget_cost):
            effect, reasons = "deny", ["invalid budget cost"]
        elif any(
            authority.state(ancestor.id).calls_used >= ancestor.max_calls  # type: ignore[union-attr]
            or authority.state(ancestor.id).budget_used + budget_cost > ancestor.budget_units  # type: ignore[union-attr]
            for ancestor in (grant_chain(grant, authority) or [])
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
    # T8/U4: independence grade of this approval at approval
    # time -- "simulated", "single_operator" (one operator; SoD
    # not achieved), "quorum_declared" (quorum declared from one
    # ritual, separation unproven), or "quorum_os_separated"
    # (founding OS uids proven distinct).  Never a bare quorum
    # label, never silently upgraded.
    approval_independence: str = "quorum_declared"
    status: str = "pending"  # pending | approved | consumed | rejected
    created_at: datetime = field(default_factory=utcnow)
    consumed_at: datetime | None = None


class ApprovalStore:
    """Digest-bound approvals.

    Production path (Q1/R1): ``approve(approval_id, envelope=...)`` only.
    The envelope is verified against the kernel's own principal
    registry, bound to approval_id + action_digest, and separation of
    duties compares enrollment roots, not controller names (T8): two
    approvers one sole admin enrolled are one operator.  In a
    declared single_operator deployment approvals still work but
    carry ``approval_independence: "single_operator"``.  No
    caller-supplied actor object is ever authority.

    ``approver=Identity`` exists only for explicitly simulated stores
    (demo/reference scenario, honestly labelled); it is refused in
    every other store with no environment exception.
    """

    def __init__(self, store: Any | None = None, *, simulated: bool = False,
                 principals: Any | None = None) -> None:
        self.simulated = simulated
        self._store = store
        self.principals = principals
        self._lock = threading.RLock()
        self.approvals: dict[str, Approval] = {}
        if store is not None:
            for approval in store.load_approvals():
                self.approvals[approval.id] = approval

    def bind_principals(self, principals: Any) -> None:
        """Kernel wiring: the registry envelopes are verified against."""
        self.principals = principals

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
            approval_independence=self._independence(),
        )
        if self._store is not None:
            self._store.save_approval(approval)
        self.approvals[approval.id] = approval
        return approval

    def approve(self, approval_id: str, *, envelope: dict[str, Any] | None = None,
                approver: Identity | None = None) -> Approval:
        if (envelope is None) == (approver is None):
            raise ApprovalError(
                "approve takes exactly one of envelope= (production) or "
                "approver= (simulated stores only)")
        with self._lock:
            approval = self._get(approval_id)
            if approval.status != "pending":
                raise ApprovalError(f"approval is {approval.status}")
            if utcnow() >= approval.expires_at:
                raise ApprovalError("approval expired")
            if envelope is not None:
                approver_id, controller = self._verify_envelope(
                    approval, envelope)
            else:
                approver_id, controller = self._simulated_approver(
                    approval, approver)
            existing = tuple(approval.approvers) or (
                (approval.approver,) if approval.approver else ()
            )
            if approver_id in existing:
                raise ApprovalError("dual approval requires a different second approver")
            # Separation of duties by enrollment root (T8): an
            # approver one sole admin enrolled, approving beside
            # another person that same sole admin enrolled (or the
            # admin themselves), is not an independent human --
            # whatever controller names were written.  A declared
            # single_operator deployment labels the approval
            # instead of pretending independence.
            if self._independence() in {
                    "quorum_declared", "quorum_os_separated"}:
                for other_id in existing:
                    if not self._roots_independent(approver_id, other_id):
                        raise ApprovalError(
                            "separation of duties: approvers share an "
                            "enrollment root; independent approvers "
                            "required (quorum-enrolled or founding)")
                if self._is_registered(approval.requested_by) and \
                        not self._roots_independent(
                            approver_id, approval.requested_by):
                    raise ApprovalError(
                        "separation of duties: approver shares an "
                        "enrollment root with the requester")
            snapshot = (approval.approver, approval.approvers,
                        approval.status,
                        approval.approval_independence)
            # U4: the record carries the actual grade at approval
            # time, not only at request time.
            approval.approval_independence = self._independence()
            approval.approvers = (*existing, approver_id)
            approval.approver = approver_id
            if len(set(approval.approvers)) >= max(1, approval.required_approvals):
                approval.status = "approved"
        # Persist outside the lock (lock-ordering vs the gateway's
        # store transaction, which consumes approvals).
        if self._store is not None:
            try:
                self._store.save_approval(approval)
            except Exception:
                with self._lock:
                    (approval.approver, approval.approvers,
                     approval.status,
                     approval.approval_independence) = snapshot
                raise
            if envelope is not None:
                # Q2: the write-request approval envelope is the
                # artifact external verification names (Ed25519
                # backed, or hmac-backed -- never silently ok).
                self._store.save_authority_artifact(
                    kind="approval", subject_id=approval.id,
                    envelope=envelope)
        return approval

    def _independence(self) -> str:
        if self.simulated:
            return "simulated"
        if self.principals is not None and hasattr(
                self.principals, "approval_independence"):
            return str(self.principals.approval_independence())
        # No kernel registry bound: separation is unproven, so
        # the lowest quorum grade -- never a bare quorum label.
        return "quorum_declared"

    def _is_registered(self, principal_id: str) -> bool:
        return bool(
            self.principals is not None
            and self.principals.records.get(principal_id) is not None)

    def _roots_independent(self, a_id: str, b_id: str) -> bool:
        if self.principals is None or not hasattr(
                self.principals, "roots_independent"):
            return a_id != b_id
        return bool(self.principals.roots_independent(a_id, b_id))

    def _verify_envelope(self, approval: Approval,
                         envelope: dict[str, Any]) -> tuple[str, str]:
        if self.principals is None:
            raise ApprovalError(
                "no kernel principal registry bound; signed approvals "
                "cannot be verified here")
        if not isinstance(envelope, dict):
            raise ApprovalError("approval envelope must be an object")
        try:
            record, payload = self.principals.verify(
                envelope, purpose="approval",
                different_from=approval.requested_by)
        except IdentityError as exc:
            raise ApprovalError(str(exc)) from None
        if payload.get("approval_id") != approval.id:
            raise ApprovalError("signed approval is for a different approval")
        if payload.get("action_digest") != approval.action_digest:
            raise ApprovalError("signed approval digest mismatch")
        if record.kind not in {"user", "human"}:
            raise ApprovalError("only a registered human/user may approve")
        return record.id, record.controller

    def _simulated_approver(self, approval: Approval,
                            approver: Identity | None) -> tuple[str, str]:
        if not self.simulated:
            raise ApprovalError(
                "self-asserted identity cannot approve; a signed "
                "envelope from a registered human is required (R1)")
        if not isinstance(approver, Identity):
            raise ApprovalError(
                "simulated approval takes a labelled Identity, "
                "never a duck-typed actor object")
        if approver.id == approval.requested_by:
            raise ApprovalError("self-approval is forbidden")
        if approver.kind not in {"user", "human"}:
            raise ApprovalError("only a human/user identity may approve")
        return approver.id, ""

    def reject(self, approval_id: str, *, envelope: dict[str, Any]) -> Approval:
        """Reject with the same signed-envelope discipline as approve."""
        with self._lock:
            approval = self._get(approval_id)
            if approval.status != "pending":
                raise ApprovalError(f"approval is {approval.status}")
            self._verify_envelope(approval, envelope)
            snapshot = approval.status
            approval.status = "rejected"
        if self._store is not None:
            try:
                self._store.save_approval(approval)
            except Exception:
                with self._lock:
                    approval.status = snapshot
                raise
            self._store.save_authority_artifact(
                kind="approval_rejection", subject_id=approval.id,
                envelope=envelope)
        return approval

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
            # Independent roots, rechecked at consumption time: two
            # approver ids one sole admin enrolled never satisfy
            # dual approval in a quorum deployment (T8).
            if self._independence() in {
                    "quorum_declared", "quorum_os_separated"}:
                approver_list = sorted(approvers)
                for index, a_id in enumerate(approver_list):
                    for b_id in approver_list[index + 1:]:
                        if not self._roots_independent(a_id, b_id):
                            raise ApprovalError(
                                "approval approvers share an "
                                "enrollment root; independent "
                                "approvers required")
            snapshot = (approval.status, approval.consumed_at)
            approval.status = "consumed"
            approval.consumed_at = utcnow()
        if self._store is not None:
            try:
                self._store.consume_approval_row(approval)
            except Exception:
                with self._lock:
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
        self._store = store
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
        if self._store is not None:
            with self._store.transaction():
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
        if self._store is not None:
            self._store.append_audit_event(event)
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
