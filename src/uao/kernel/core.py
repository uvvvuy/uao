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
                           ) -> PrincipalRecord:
        record = self.principals.enroll_first_admin(
            principal_id, kind=kind, controller=controller,
            key_bytes=key_bytes, roles=roles)
        self.audit.append(
            "principal.enrolled_first_admin", actor=principal_id,
            subject=principal_id,
            payload={"kind": kind, "controller": controller,
                     "roles": sorted(record.roles)})
        return record

    def enroll_principal(self, *, envelope: dict[str, Any],
                         principal_id: str, kind: str, controller: str,
                         key_bytes: bytes,
                         roles: frozenset[str] = frozenset(),
                         org_id: str = "") -> PrincipalRecord:
        record = self.principals.enroll(
            envelope=envelope, principal_id=principal_id, kind=kind,
            controller=controller, key_bytes=key_bytes, roles=roles,
            org_id=org_id)
        self.audit.append(
            "principal.enrolled", actor=str(envelope.get("signer_id", "")),
            subject=principal_id,
            payload={"kind": kind, "controller": controller,
                     "roles": sorted(record.roles)})
        return record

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
