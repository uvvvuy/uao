"""The kernel object: one trust root per system (Q2/R3).

A Kernel owns exactly one PrincipalRegistry, one DelegationAuthority,
one ApprovalStore, one AuditLog, and the ToolGateway bound to them,
all built from its SQLiteStore (whose kernel key lives outside the
database).  Callers hand it references and signed envelopes only;
they never supply the registry/authority/approval objects a decision
is checked against, and a second caller-built registry or authority
is unknown to it by construction.

In-process use is a development/test arrangement until Q5 makes the
kernel a separate process; the object boundary here is what that
process will serve.
"""

from __future__ import annotations

from typing import Any

from ..gateway import ToolGateway
from ..registry import CapabilityRegistry
from ..security import ApprovalStore, AuditLog, DelegationAuthority
from .actor_bindings import ActorBinding, ActorBindingRegistry
from .contexts import ContextRegistry, RegisteredContext
from .principals import PrincipalRecord, PrincipalRegistry


class Kernel:
    def __init__(self, store: Any | None = None, *,
                 simulated: bool = False) -> None:
        self.store = store
        # simulated=True is the honest label for demo/reference systems
        # whose approver is code, not a registered human.  Envelope
        # approvals are verified against enrolled principals either way.
        self.simulated = simulated
        self.registry = CapabilityRegistry(store)
        self.principals = PrincipalRegistry(store=store)
        self.principals.simulated = simulated
        if not simulated:
            # T6 migration: simulated bootstrap principals found on
            # a non-simulated profile become simulated_legacy and
            # can sign nothing until a real owner revokes them.
            self.principals.mark_simulated_legacy()
        # T2: actor -> runtime-principal bindings, MAC rows in the
        # same store; the kernel alone loads actor identities.
        self.actor_bindings = ActorBindingRegistry(
            store, principals=self.principals)
        # T3: context packs registered by owner envelope, MAC rows;
        # execute carries context_id only.
        self.contexts = ContextRegistry(
            store, principals=self.principals)
        self.authority = DelegationAuthority(store)
        self.approvals = ApprovalStore(
            store, simulated=simulated, principals=self.principals)
        self.audit = AuditLog(store)
        self.gateway = ToolGateway(
            self.registry, approvals=self.approvals, audit=self.audit,
            store=store, authority=self.authority,
            principals=self.principals)

    # -- enrollment (administrative, signed; Q2) -----------------------
    def enroll_first_admin(self, principal_id: str, *, kind: str = "human",
                           controller: str, key_bytes: bytes,
                           roles: frozenset[str] = frozenset({"admin"}),
                           trust: str = "enrolled",
                           single_operator: bool = False,
                           quorum_k: int = 2,
                           founding_admins: Any = (),
                           os_uid: int | None = None,
                           ) -> PrincipalRecord:
        record = self.principals.enroll_first_admin(
            principal_id, kind=kind, controller=controller,
            key_bytes=key_bytes, roles=roles, trust=trust,
            single_operator=single_operator, quorum_k=quorum_k,
            founding_admins=founding_admins, os_uid=os_uid)
        self.audit.append(
            "principal.enrolled_first_admin", actor=principal_id,
            subject=principal_id,
            payload={"kind": kind, "controller": controller,
                     "roles": sorted(record.roles), "trust": record.trust,
                     "deployment_mode": self.principals.deployment_mode,
                     "quorum_k": self.principals.quorum_k,
                     "founding_admins": [
                         str(extra.get("id", ""))
                         for extra in founding_admins or ()]})
        return record

    def enroll_principal(self, *, envelope: dict[str, Any],
                         principal_id: str, kind: str, controller: str,
                         key_bytes: bytes,
                         roles: frozenset[str] = frozenset(),
                         org_id: str = "",
                         trust: str = "enrolled",
                         envelopes: Any = None,
                         os_uid: int | None = None) -> PrincipalRecord:
        record = self.principals.enroll(
            envelope=envelope, principal_id=principal_id, kind=kind,
            controller=controller, key_bytes=key_bytes, roles=roles,
            org_id=org_id, trust=trust, envelopes=envelopes,
            os_uid=os_uid)
        self.audit.append(
            "principal.enrolled", actor=str(envelope.get("signer_id", "")),
            subject=principal_id,
            payload={"kind": kind, "controller": controller,
                     "roles": sorted(record.roles), "trust": record.trust,
                     "enrollment_root": list(record.enrollment_root),
                     "os_uid": record.os_uid,
                     "deployment_mode": self.principals.deployment_mode})
        return record

    def register_context(self, *, envelope: dict[str, Any],
                         fields: dict[str, Any]) -> RegisteredContext:
        """Owner-signed context registration (T3), audited."""
        registered = self.contexts.register(
            envelope=envelope, fields=fields)
        self.audit.append(
            "context.registered", actor=registered.created_by,
            subject=registered.id,
            payload={"context_digest": registered.context_digest,
                     "allowed_operations":
                         registered.fields["allowed_operations"]})
        return registered

    def revoke_principal(self, *, envelope: dict[str, Any],
                         principal_id: str) -> PrincipalRecord:
        """Signed admin revocation (T6 migration exit)."""
        record = self.principals.revoke_signed(
            envelope=envelope, principal_id=principal_id)
        self.audit.append(
            "principal.revoked", actor=str(envelope.get("signer_id", "")),
            subject=principal_id,
            payload={"kind": record.kind, "trust": record.trust,
                     "status": record.status})
        return record

    def bind_actor(self, **kwargs: Any) -> ActorBinding:
        """Owner/self-signed actor binding (T2), audited by the kernel."""
        binding = self.actor_bindings.bind(**kwargs)
        self.audit.append(
            "actor_binding.created", actor=binding.created_by,
            subject=binding.actor_id,
            payload={
                "kind": binding.kind,
                "bound_runtime_principal":
                    binding.bound_runtime_principal,
                "org_id": binding.org_id,
                "expires_at": binding.expires_at,
            })
        return binding

    # -- decision surface: references and envelopes only ---------------
    def approve(self, approval_id: str, *,
                envelope: dict[str, Any]) -> Any:
        return self.approvals.approve(approval_id, envelope=envelope)

    def execute(self, **kwargs: Any) -> Any:
        return self.gateway.execute(**kwargs)

    def reconcile(self, case_id: str, **kwargs: Any) -> Any:
        return self.gateway.reconcile(case_id, **kwargs)

    def register_handler(self, operation_key: str, handler: Any) -> None:
        self.gateway.register_handler(operation_key, handler)

    def close(self) -> None:
        if self.store is not None:
            self.store.close()
