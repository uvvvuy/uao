"""Actor bindings (T2): who may speak as whom.

The speaker is the signer.  An ``actor_id`` in a kernel message is
only a reference: the kernel loads the actor identity from this
registry, and only when a binding row ties that actor to the
signing principal.  A payload can never mint an identity, widen a
binding, or name a different runtime.

A binding is created by a signed envelope (purpose ``actor_bind``)
from a human/user owner, or from the actor themselves when the
actor is human/user.  The envelope payload binds every field:
actor_id, kind, bound_runtime_principal, org_id, tenant/deployment,
and expires_at.  Rows are MAC-signed in the store (authority rows,
like principals); holding a binding record grants nothing.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ..errors import IdentityError
from ..models import Identity, utcnow

_ACTOR_KINDS = {"user", "human", "team", "company", "agent", "system"}


def binding_id(actor_id: str, bound_runtime_principal: str) -> str:
    return f"{actor_id}|{bound_runtime_principal}"


def actor_bind_payload(
    *, actor_id: str, kind: str, bound_runtime_principal: str,
    org_id: str = "", tenant_id: str = "tenant-local",
    deployment_id: str = "deployment-local",
    expires_at: str | None = None,
) -> dict[str, Any]:
    """The exact payload an owner/self envelope must sign."""
    return {
        "actor_id": actor_id,
        "kind": kind,
        "bound_runtime_principal": bound_runtime_principal,
        "org_id": org_id,
        "tenant_id": tenant_id,
        "deployment_id": deployment_id,
        "expires_at": expires_at,
    }


@dataclass(frozen=True)
class ActorBinding:
    actor_id: str
    kind: str
    bound_runtime_principal: str
    org_id: str = ""
    created_by: str = ""
    expires_at: str | None = None
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"

    @property
    def id(self) -> str:
        return binding_id(self.actor_id, self.bound_runtime_principal)

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "actor_id": self.actor_id,
            "kind": self.kind,
            "bound_runtime_principal": self.bound_runtime_principal,
            "org_id": self.org_id,
            "created_by": self.created_by,
            "expires_at": self.expires_at,
            "tenant_id": self.tenant_id,
            "deployment_id": self.deployment_id,
        }

    def identity(self) -> Identity:
        return Identity(
            id=self.actor_id, kind=self.kind,
            tenant_id=self.tenant_id,
            deployment_id=self.deployment_id)

    def is_expired(self, now: datetime | None = None) -> bool:
        if not self.expires_at:
            return False
        try:
            expires = datetime.fromisoformat(
                self.expires_at.replace("Z", "+00:00"))
        except ValueError:
            return True  # malformed expiry fails closed
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return (now or utcnow()) >= expires


class ActorBindingRegistry:
    """Kernel-owned actor bindings, durable when store-backed."""

    def __init__(self, store: Any | None = None,
                 principals: Any | None = None) -> None:
        self.store = store
        self.principals = principals
        self._lock = threading.RLock()
        self.bindings: dict[str, ActorBinding] = {}
        if store is not None:
            for data in store.load_actor_bindings():
                binding = ActorBinding(
                    actor_id=str(data["actor_id"]),
                    kind=str(data["kind"]),
                    bound_runtime_principal=str(
                        data["bound_runtime_principal"]),
                    org_id=str(data.get("org_id", "")),
                    created_by=str(data.get("created_by", "")),
                    expires_at=data.get("expires_at"),
                    tenant_id=str(data.get("tenant_id", "tenant-local")),
                    deployment_id=str(
                        data.get("deployment_id", "deployment-local")),
                )
                if binding.id != str(data.get("id", "")):
                    raise IdentityError(
                        "corrupt actor binding: id does not match fields")
                self.bindings[binding.id] = binding

    # -- creation -------------------------------------------------------
    def _validate_fields(
        self, *, actor_id: str, kind: str,
        bound_runtime_principal: str, expires_at: str | None,
    ) -> None:
        if not actor_id.strip() or "|" in actor_id:
            raise IdentityError("actor_id is required and must not contain '|'")
        if kind not in _ACTOR_KINDS:
            raise IdentityError(f"unknown actor kind: {kind!r}")
        if not bound_runtime_principal.strip() \
                or "|" in bound_runtime_principal:
            raise IdentityError(
                "bound_runtime_principal is required and must not "
                "contain '|'")
        if expires_at is not None:
            try:
                parsed = datetime.fromisoformat(
                    str(expires_at).replace("Z", "+00:00"))
            except ValueError:
                raise IdentityError(
                    "actor binding expires_at must be ISO-8601") from None
            if parsed.tzinfo is None:
                raise IdentityError(
                    "actor binding expires_at must carry a timezone")
        if self.principals is not None:
            bound = self.principals.get(bound_runtime_principal)
            if bound is None or bound.status != "active":
                raise IdentityError(
                    "bound runtime principal is not enrolled: "
                    f"{bound_runtime_principal}; enroll the wrapper "
                    "principal first (no automatic enrollment on a "
                    "non-simulated profile)")
            if "runtime" not in bound.roles:
                raise IdentityError(
                    "bound principal lacks the runtime role: "
                    f"{bound_runtime_principal} roles="
                    f"{sorted(bound.roles)}")

    def _record(self, binding: ActorBinding) -> ActorBinding:
        with self._lock:
            if self.store is not None:
                self.store.save_actor_binding(binding.to_record())
            self.bindings[binding.id] = binding
            return binding

    def bind(
        self, *, envelope: dict[str, Any], actor_id: str, kind: str,
        bound_runtime_principal: str, org_id: str = "",
        tenant_id: str = "tenant-local",
        deployment_id: str = "deployment-local",
        expires_at: str | None = None,
    ) -> ActorBinding:
        """Bind an actor to a runtime principal by signed envelope.

        Signer must be a human/user owner, or the actor themselves
        (human/user self-binding).  A runtime principal can never
        bind an actor to itself: that would be the confused deputy
        minting its own authority.
        """
        if self.principals is None:
            raise IdentityError(
                "actor bindings require the kernel principal registry")
        signer, payload = self.principals.verify(
            envelope, purpose="actor_bind")
        expected = actor_bind_payload(
            actor_id=actor_id, kind=kind,
            bound_runtime_principal=bound_runtime_principal,
            org_id=org_id, tenant_id=tenant_id,
            deployment_id=deployment_id, expires_at=expires_at)
        for field_name, value in expected.items():
            if payload.get(field_name) != value:
                raise IdentityError(
                    f"actor_bind envelope does not bind {field_name}")
        is_owner = (
            signer.kind in {"human", "user"} and "owner" in signer.roles)
        is_self = (
            signer.id == actor_id
            and signer.kind in {"human", "user"}
            and kind == signer.kind)
        if not (is_owner or is_self):
            raise IdentityError(
                "actor binding requires an owner envelope or the "
                "human actor's own envelope; a runtime principal "
                "cannot bind actors to itself")
        self._validate_fields(
            actor_id=actor_id, kind=kind,
            bound_runtime_principal=bound_runtime_principal,
            expires_at=expires_at)
        return self._record(ActorBinding(
            actor_id=actor_id, kind=kind,
            bound_runtime_principal=bound_runtime_principal,
            org_id=org_id, created_by=signer.id,
            expires_at=expires_at, tenant_id=tenant_id,
            deployment_id=deployment_id))

    def bind_simulated(
        self, *, actor_id: str, kind: str,
        bound_runtime_principal: str, created_by: str,
    ) -> ActorBinding:
        """Simulated-kernel-only binding (labelled, audited by caller).

        The caller (kernel_host) gates this on ``kernel.simulated``;
        a non-simulated kernel must use :meth:`bind` with an owner
        envelope.  Existing bindings are returned unchanged.
        """
        existing = self.bindings.get(
            binding_id(actor_id, bound_runtime_principal))
        if existing is not None and not existing.is_expired():
            return existing
        return self._record(ActorBinding(
            actor_id=actor_id, kind=kind,
            bound_runtime_principal=bound_runtime_principal,
            created_by=created_by))

    # -- resolution -------------------------------------------------------
    def get(self, actor_id: str,
            bound_runtime_principal: str) -> ActorBinding | None:
        return self.bindings.get(
            binding_id(actor_id, bound_runtime_principal))

    def resolve(self, actor_id: str, signer_principal_id: str) -> Identity:
        """The kernel-loaded actor identity, or refuse.

        This is the T2 check: an actor not bound to the signer is
        refused, never executed under a payload-asserted identity.
        """
        binding = self.get(actor_id, signer_principal_id)
        if binding is None or binding.is_expired():
            raise IdentityError(
                f"actor not bound to signer: actor {actor_id!r} is "
                f"not bound to principal {signer_principal_id!r}; an "
                "owner must bind it with 'uao actor bind'")
        return binding.identity()
