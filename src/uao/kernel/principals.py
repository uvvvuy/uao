"""Principal registry: a principal is a key, not a name (P1/H1, Q1/Q2).

There is no "verified principal" token type and no seal (R1/R2):
public kernel APIs accept envelopes and references only, and the
registry that verifies an envelope is the kernel's own, built from
its signed store.  A caller-built registry verifies envelopes only
against itself and grants nothing anywhere else (R3a).

Enrollment is an administrative, signed act (Q2): the first admin is
created once at ``uao init``; every later principal is enrolled with
an admin envelope binding id/kind/controller/key fingerprint.  The
controller is set by the admin, never by the principal, and
separation of duties compares controllers.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Protocol

from ..canonical import digest
from ..errors import IdentityError
from ..models import Identity
from ..vault import IdentityKeyring


class Verifier(Protocol):
    """Swap point for Ed25519 / IdP / KMS verifiers later."""

    def verify(self, envelope: dict[str, Any], *, purpose: str,
               different_from: str | None = None) -> dict[str, Any]: ...


def key_fingerprint(key_bytes: bytes) -> str:
    return digest({"key": bytes(key_bytes).hex()})


@dataclass(frozen=True)
class PrincipalRecord:
    """Registry row.  Holding one grants nothing; only an envelope
    verified against the kernel's registry is authority."""

    id: str
    kind: str
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"
    org_id: str = ""
    key_id: str = ""
    status: str = "active"  # active | revoked
    roles: frozenset[str] = frozenset()
    controller: str = ""  # human/org controlling this principal


class PrincipalRegistry:
    """Enrolled principals + their HMAC keys, durable when store-backed."""

    def __init__(self, keyring: IdentityKeyring | None = None,
                 store: Any | None = None) -> None:
        self.store = store
        self.keyring = keyring or IdentityKeyring(store)
        self._lock = threading.RLock()
        self.records: dict[str, PrincipalRecord] = {}
        if store is not None:
            for data, key_bytes in store.load_principals():
                record = PrincipalRecord(
                    id=str(data["id"]), kind=str(data["kind"]),
                    tenant_id=str(data.get("tenant_id", "tenant-local")),
                    deployment_id=str(
                        data.get("deployment_id", "deployment-local")),
                    org_id=str(data.get("org_id", "")),
                    key_id=str(data.get("key_id", data["id"])),
                    status=str(data.get("status", "active")),
                    roles=frozenset(data.get("roles", ())),
                    controller=str(data.get("controller", "")),
                )
                self.records[record.id] = record
                if key_bytes is not None and record.id not in self.keyring.keys:
                    self.keyring.import_key(
                        Identity(id=record.id, kind=record.kind,
                                 tenant_id=record.tenant_id,
                                 deployment_id=record.deployment_id),
                        key_bytes)
                    if record.status != "active":
                        self.keyring.revoke(record.id)

    def get(self, principal_id: str) -> PrincipalRecord | None:
        """The enrolled record, or None.  A record grants nothing."""
        return self.records.get(principal_id)

    # -- enrollment ----------------------------------------------------
    def _persist(self, record: PrincipalRecord, key_bytes: bytes) -> None:
        if self.store is not None:
            self.store.save_principal(
                {
                    "id": record.id, "kind": record.kind,
                    "tenant_id": record.tenant_id,
                    "deployment_id": record.deployment_id,
                    "org_id": record.org_id, "key_id": record.key_id,
                    "status": record.status,
                    "roles": sorted(record.roles),
                    "controller": record.controller,
                },
                key_bytes)

    def _add(self, identity: Identity, *, controller: str, org_id: str,
             roles: frozenset[str], key_bytes: bytes | None) -> PrincipalRecord:
        with self._lock:
            existing = self.records.get(identity.id)
            if existing is not None and existing.status == "active":
                raise IdentityError(
                    f"principal already enrolled: {identity.id}")
            if key_bytes is not None:
                if len(key_bytes) < 32:
                    raise IdentityError(
                        "principal HMAC key must be at least 32 bytes")
                self.keyring.import_key(identity, key_bytes)
                raw_key = bytes(key_bytes)
            elif identity.id in self.keyring.keys:
                raw_key = self.keyring.export_key_bytes(identity.id)
            else:
                self.keyring.create(identity)
                raw_key = self.keyring.export_key_bytes(identity.id)
            record = PrincipalRecord(
                id=identity.id, kind=identity.kind,
                tenant_id=identity.tenant_id,
                deployment_id=identity.deployment_id,
                org_id=org_id, key_id=identity.id,
                roles=frozenset(roles), controller=controller,
            )
            self._persist(record, raw_key)
            self.records[identity.id] = record
            return record

    def register(self, identity: Identity, *, controller: str = "",
                 org_id: str = "", roles: frozenset[str] = frozenset(),
                 key_bytes: bytes | None = None) -> PrincipalRecord:
        """Direct registration into *this* registry.

        This is the bootstrap/test seam and the signing-side helper.
        It confers no authority anywhere else: decision points verify
        envelopes against the kernel's own registry only.  Production
        enrollment goes through enroll_first_admin()/enroll().
        """
        return self._add(
            identity, controller=controller or identity.id, org_id=org_id,
            roles=roles, key_bytes=key_bytes)

    def enroll_first_admin(self, principal_id: str, *, kind: str = "human",
                           controller: str, key_bytes: bytes,
                           roles: frozenset[str] = frozenset({"admin"}),
                           ) -> PrincipalRecord:
        """Create the first admin exactly once (``uao init``)."""
        with self._lock:
            if any(record.kind in {"human", "user"}
                   for record in self.records.values()):
                raise IdentityError(
                    "first admin already enrolled; use enroll() with an "
                    "admin envelope")
            if not controller.strip():
                raise IdentityError("admin controller is required")
            if kind not in {"human", "user"}:
                raise IdentityError("first admin must be a human/user")
            return self._add(
                Identity(id=principal_id, kind=kind), controller=controller,
                org_id="", roles=frozenset(roles) | {"admin"},
                key_bytes=key_bytes)

    def enroll(self, *, envelope: dict[str, Any], principal_id: str,
               kind: str, controller: str, key_bytes: bytes,
               roles: frozenset[str] = frozenset(),
               org_id: str = "") -> PrincipalRecord:
        """Enroll a principal with a signed admin envelope (Q2)."""
        admin, payload = self.verify(envelope, purpose="principal_enroll")
        if "admin" not in admin.roles:
            raise IdentityError("enrollment requires an admin envelope")
        expected = {
            "principal_id": principal_id, "kind": kind,
            "controller": controller,
            "key_fingerprint": key_fingerprint(key_bytes),
        }
        for field_name, value in expected.items():
            if payload.get(field_name) != value:
                raise IdentityError(
                    f"enrollment envelope does not bind {field_name}")
        if not controller.strip():
            raise IdentityError(
                "controller is set by the admin and is required")
        return self._add(
            Identity(id=principal_id, kind=kind), controller=controller,
            org_id=org_id, roles=roles, key_bytes=key_bytes)

    def revoke(self, principal_id: str) -> None:
        with self._lock:
            record = self.records.get(principal_id)
            if record is None:
                raise IdentityError(f"unknown principal: {principal_id}")
            self.keyring.revoke(principal_id)
            revoked = PrincipalRecord(
                **{**record.__dict__, "status": "revoked"})
            self._persist(
                revoked, self.keyring.export_key_bytes(principal_id))
            self.records[principal_id] = revoked

    # -- signing (client side) / verification (kernel side) ------------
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
               different_from: str | None = None,
               consume_nonce: bool = True,
               ) -> tuple[PrincipalRecord, dict[str, Any]]:
        if not isinstance(envelope, dict):
            raise IdentityError("signed envelope is malformed")
        signer_id = str(envelope.get("signer_id", ""))
        record = self.records.get(signer_id)
        if record is None:
            raise IdentityError(f"unknown principal: {signer_id}")
        if record.status != "active":
            raise IdentityError("signer is not an active registered principal")
        payload = self.keyring.verify(
            envelope, purpose=purpose, different_from=different_from,
            consume_nonce=consume_nonce)
        if record.kind != str(envelope.get("signer_kind", "")):
            raise IdentityError("signer kind does not match registry")
        return record, payload

    def distinct_humans(self, a_id: str, b_id: str) -> bool:
        """True only for two active humans under different controllers."""
        if a_id == b_id:
            return False
        records = []
        for principal_id in (a_id, b_id):
            record = self.records.get(principal_id)
            if record is None or record.status != "active":
                return False
            if record.kind not in {"human", "user"}:
                return False
            records.append(record)
        return records[0].controller != records[1].controller
