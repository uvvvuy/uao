"""Principal registry: a principal is a key, not a name (P1/H1).

``VerifiedPrincipal`` can only be minted by ``PrincipalRegistry.verify``
after a signed envelope checks out against the registry.  Decision
points in the kernel (approval, reconciliation, lifecycle) accept this
type; a locally fabricated ``Identity(kind="human")`` is not one.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Protocol

from ..errors import IdentityError
from ..models import Identity
from ..vault import IdentityKeyring

_SEAL = object()


class Verifier(Protocol):
    """Swap point for Ed25519 / IdP / KMS verifiers later."""

    def verify(self, envelope: dict[str, Any], *, purpose: str,
               different_from: str | None = None) -> dict[str, Any]: ...


@dataclass(frozen=True)
class PrincipalRecord:
    id: str
    kind: str
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"
    org_id: str = ""
    key_id: str = ""
    status: str = "active"  # active | revoked
    roles: frozenset[str] = frozenset()
    controller: str = ""  # human/org controlling this principal


@dataclass(frozen=True)
class VerifiedPrincipal:
    id: str
    kind: str
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"
    org_id: str = ""
    controller: str = ""
    roles: frozenset[str] = frozenset()
    verified: bool = field(default=True, init=False)

    def __init__(self, *, _seal: Any = None, **kwargs: Any) -> None:
        if _seal is not _SEAL:
            raise TypeError(
                "VerifiedPrincipal can only be minted by "
                "PrincipalRegistry.verify() from a signed envelope"
            )
        for name, value in kwargs.items():
            object.__setattr__(self, name, value)
        object.__setattr__(self, "verified", True)

    def as_identity(self) -> Identity:
        return Identity(id=self.id, kind=self.kind,
                        tenant_id=self.tenant_id,
                        deployment_id=self.deployment_id)


class PrincipalRegistry:
    """Wraps IdentityKeyring with controller-aware separation of duties."""

    def __init__(self, keyring: IdentityKeyring | None = None,
                 store: Any | None = None) -> None:
        self.keyring = keyring or IdentityKeyring(store)
        self._lock = threading.RLock()
        self.records: dict[str, PrincipalRecord] = {}

    def register(self, identity: Identity, *, controller: str = "",
                 org_id: str = "", roles: frozenset[str] = frozenset(),
                 key_bytes: bytes | None = None) -> PrincipalRecord:
        with self._lock:
            if key_bytes is not None:
                self.keyring.import_key(identity, key_bytes)
            elif identity.id not in self.keyring.keys:
                self.keyring.create(identity)
            record = PrincipalRecord(
                id=identity.id, kind=identity.kind,
                tenant_id=identity.tenant_id,
                deployment_id=identity.deployment_id,
                org_id=org_id, key_id=identity.id,
                roles=roles, controller=controller or identity.id,
            )
            self.records[identity.id] = record
            return record

    def revoke(self, principal_id: str) -> None:
        with self._lock:
            record = self.records.get(principal_id)
            if record is None:
                raise IdentityError(f"unknown principal: {principal_id}")
            self.keyring.revoke(principal_id)
            self.records[principal_id] = PrincipalRecord(
                **{**record.__dict__, "status": "revoked"})

    def sign(self, principal_id: str, *, purpose: str,
             payload: dict[str, Any]) -> dict[str, Any]:
        record = self.records.get(principal_id)
        if record is None:
            raise IdentityError(f"unknown principal: {principal_id}")
        signer = Identity(id=record.id, kind=record.kind,
                          tenant_id=record.tenant_id,
                          deployment_id=record.deployment_id)
        return self.keyring.sign(signer=signer, purpose=purpose, payload=payload)

    def verify(self, envelope: dict[str, Any], *, purpose: str,
               different_from: str | None = None) -> tuple[VerifiedPrincipal, dict[str, Any]]:
        payload = self.keyring.verify(
            envelope, purpose=purpose, different_from=different_from)
        signer_id = str(envelope.get("signer_id", ""))
        record = self.records.get(signer_id)
        if record is None or record.status != "active":
            raise IdentityError("signer is not an active registered principal")
        if record.kind != str(envelope.get("signer_kind", "")):
            raise IdentityError("signer kind does not match registry")
        principal = VerifiedPrincipal(
            _seal=_SEAL, id=record.id, kind=record.kind,
            tenant_id=record.tenant_id, deployment_id=record.deployment_id,
            org_id=record.org_id, controller=record.controller,
            roles=record.roles,
        )
        return principal, payload

    def distinct_humans(self, a: VerifiedPrincipal,
                        b: VerifiedPrincipal) -> bool:
        """True only for two active humans under different controllers."""
        if a.id == b.id or a.controller == b.controller:
            return False
        for principal in (a, b):
            record = self.records.get(principal.id)
            if record is None or record.status != "active":
                return False
            if record.kind not in {"human", "user"}:
                return False
        return True
