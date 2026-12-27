"""Context registry (T3): the context belongs to the kernel.

An ``execute`` message carries only ``context_id``; the kernel
loads the context terms from this registry, where an owner
registered them with a signed envelope over the digest of every
field (purpose ``context_register``).  An inline context dict in a
message is refused, never trusted: the caller cannot mint
``allowed_operations={"*"}`` for itself.  Rows are MAC-signed in
the store (authority rows, like actor bindings); holding a record
grants nothing.  Switching context packs means registering a new
pack, never editing the kernel or an existing pack in place: a
registered id is immutable, and re-registering it with different
terms refuses.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..errors import IdentityError, ValidationError
from ..models import (
    ContextPack, context_pack_fields, context_pack_fields_digest,
)


@dataclass(frozen=True)
class RegisteredContext:
    fields: dict[str, Any]
    created_by: str = ""
    trust: str = "enrolled"  # enrolled | simulated

    @property
    def id(self) -> str:
        return str(self.fields["id"])

    @property
    def context_digest(self) -> str:
        return context_pack_fields_digest(self.fields)

    def to_record(self) -> dict[str, Any]:
        return {
            **self.fields,
            "created_by": self.created_by,
            "trust": self.trust,
            "context_digest": self.context_digest,
        }

    def context_pack(self) -> ContextPack:
        fields = self.fields
        expires = fields.get("expires_at")
        return ContextPack(
            id=str(fields["id"]), goal=str(fields.get("goal", "")),
            allowed_operations=frozenset(fields["allowed_operations"]),
            allowed_resources=tuple(fields["allowed_resources"]),
            policy_profile=str(fields["policy_profile"]),
            risk_level=str(fields["risk_level"]),
            tenant_id=str(fields["tenant_id"]),
            deployment_id=str(fields["deployment_id"]),
            version=str(fields["version"]),
            expires_at=(
                datetime.fromisoformat(
                    str(expires).replace("Z", "+00:00"))
                if expires else None),
            success_criteria=tuple(fields["success_criteria"]))


def fields_from_record(record: dict[str, Any]) -> dict[str, Any]:
    """Canonical fields from a stored/submitted record (strict)."""
    return context_pack_fields(
        context_id=str(record.get("id", "")),
        goal=record.get("goal", ""),
        allowed_operations=record.get("allowed_operations", ()),
        allowed_resources=record.get("allowed_resources", ("*",)),
        policy_profile=str(record.get("policy_profile", "read_only")),
        risk_level=str(record.get("risk_level", "low")),
        tenant_id=str(record.get("tenant_id", "tenant-local")),
        deployment_id=str(record.get("deployment_id", "deployment-local")),
        version=str(record.get("version", "1")),
        expires_at=record.get("expires_at"),
        success_criteria=record.get("success_criteria", ()))


class ContextRegistry:
    """Kernel-owned context packs, durable when store-backed."""

    def __init__(self, store: Any | None = None,
                 principals: Any | None = None) -> None:
        self._store = store
        self.principals = principals
        self._lock = threading.RLock()
        self.contexts: dict[str, RegisteredContext] = {}
        if store is not None:
            for data in store.load_context_packs():
                fields = fields_from_record(data)
                registered = RegisteredContext(
                    fields=fields,
                    created_by=str(data.get("created_by", "")),
                    trust=str(data.get("trust", "enrolled")))
                if data.get("context_digest") != \
                        registered.context_digest:
                    raise IdentityError(
                        "corrupt context pack: digest does not match "
                        "fields")
                self.contexts[registered.id] = registered

    def get(self, context_id: str) -> RegisteredContext | None:
        return self.contexts.get(context_id)

    def _record(self, registered: RegisteredContext) -> RegisteredContext:
        with self._lock:
            existing = self.contexts.get(registered.id)
            if existing is not None:
                if existing.context_digest == registered.context_digest:
                    return existing
                raise IdentityError(
                    f"context pack {registered.id!r} is already "
                    "registered with different terms; context packs "
                    "are immutable -- register a new context_id")
            if self._store is not None:
                self._store.save_context_pack(registered.to_record())
            self.contexts[registered.id] = registered
            return registered

    def register(
        self, *, envelope: dict[str, Any], fields: dict[str, Any],
    ) -> RegisteredContext:
        """Register a context pack by owner envelope (T3).

        Signer must be a human/user owner; the envelope payload binds
        the digest of every context field, so changing one character
        after signing refuses.  A runtime principal can never
        register the context it executes under.
        """
        if self.principals is None:
            raise IdentityError(
                "context registration requires the kernel principal "
                "registry")
        canonical = fields_from_record(fields)
        signer, payload = self.principals.verify(
            envelope, purpose="context_register")
        if signer.kind not in {"human", "user"} \
                or "owner" not in signer.roles:
            raise IdentityError(
                "context_register requires a human/user owner "
                f"envelope; signer {signer.id!r} kind={signer.kind!r} "
                f"roles={sorted(signer.roles)} may not register "
                "contexts")
        if payload.get("context_digest") != \
                context_pack_fields_digest(canonical):
            raise IdentityError(
                "context_register envelope does not bind the context "
                "fields: context_digest mismatch")
        return self._record(RegisteredContext(
            fields=canonical, created_by=signer.id, trust="enrolled"))

    def register_simulated(
        self, *, fields: dict[str, Any], created_by: str,
    ) -> RegisteredContext:
        """Simulated-kernel-only registration (labelled, audited).

        The caller (kernel_host/demo) gates this on
        ``kernel.simulated``; a non-simulated kernel must use
        :meth:`register` with an owner envelope.
        """
        canonical = fields_from_record(fields)
        return self._record(RegisteredContext(
            fields=canonical, created_by=created_by, trust="simulated"))

    def resolve(self, context_id: Any) -> ContextPack:
        """The kernel-loaded context, or refuse (T3).

        ``execute``/``action_digest`` accept a registered
        ``context_id`` only; anything else -- a missing id, an
        unknown id -- refuses before any attempt is recorded.
        """
        if not isinstance(context_id, str) or not context_id.strip():
            raise ValidationError(
                "context_id is required: execute accepts a "
                "registered context_id only, never an inline context")
        registered = self.contexts.get(context_id)
        if registered is None:
            raise ValidationError(
                f"context_id {context_id!r} is not registered in "
                "the kernel; an owner must register it with "
                "'uao context register' (context_register) first")
        return registered.context_pack()
