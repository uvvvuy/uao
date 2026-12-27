"""Actor bindings (T2/U1/U2): who may speak as whom, and by whose consent.

The speaker is the signer.  An ``actor_id`` in a kernel message is
only a reference: the kernel loads the actor identity from this
registry, and only when a binding row ties that actor to the
signing principal.  A payload can never mint an identity, widen a
binding, or name a different runtime.

Consent (U1): a human/user actor is represented only by their own
signed envelope -- the owner cannot bind another human, however
registered that human is ("human actor binding requires the
human's own envelope").  The human must be a registered active
principal of the same kind, the binding carries a mandatory
``expires_at`` (at most 24 hours by default; a longer cap only
when the human's own envelope explicitly signs
``human_binding_max_hours``, itself capped at 30 days), and it is
revoked only by the human's own envelope or by revoking their
principal.  Machine actors (agent/system/company/team) are bound
by a human/user owner envelope, as before.  The envelope payload
binds every field: actor_id, kind, bound_runtime_principal,
org_id, tenant/deployment, expires_at, and the human cap when
present.  Rows are MAC-signed in the store (authority rows, like
principals); holding a binding record grants nothing.

Namespace (U2): every bind checks and claims the name in the
kernel identity index, so one id has one kind everywhere; a
pre-U2 collision is marked ``identity_conflict`` there and
execution under that name refuses until resolved.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import IdentityError
from ..models import Identity, utcnow
from .identities import HUMAN_KINDS, MACHINE_KINDS, IdentityIndex

_ACTOR_KINDS = HUMAN_KINDS | MACHINE_KINDS

# U1: a human consent binding lives at most this long unless the
# human's own envelope explicitly signs a larger cap; even then it
# never exceeds the absolute ceiling, so consent always expires.
HUMAN_BINDING_DEFAULT_MAX_HOURS = 24
HUMAN_BINDING_ABSOLUTE_MAX_HOURS = 24 * 30


def binding_id(actor_id: str, bound_runtime_principal: str) -> str:
    return f"{actor_id}|{bound_runtime_principal}"


def actor_bind_payload(
    *, actor_id: str, kind: str, bound_runtime_principal: str,
    org_id: str = "", tenant_id: str = "tenant-local",
    deployment_id: str = "deployment-local",
    expires_at: str | None = None,
    human_binding_max_hours: float | None = None,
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
        "human_binding_max_hours": human_binding_max_hours,
    }


def actor_binding_revoke_payload(
    *, actor_id: str, bound_runtime_principal: str,
) -> dict[str, Any]:
    """The exact payload a revocation envelope must sign."""
    return {
        "actor_id": actor_id,
        "bound_runtime_principal": bound_runtime_principal,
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
    human_binding_max_hours: float | None = None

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
            "human_binding_max_hours": self.human_binding_max_hours,
        }

    def identity(self) -> Identity:
        return Identity(
            id=self.actor_id, kind=self.kind,
            tenant_id=self.tenant_id,
            deployment_id=self.deployment_id)

    def is_expired(self, now: datetime | None = None) -> bool:
        if not self.expires_at:
            # U1: a human binding without expiry is not a consent
            # binding at all (pre-U1 rows included) -- fail closed.
            return self.kind in HUMAN_KINDS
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
                 principals: Any | None = None,
                 identities: IdentityIndex | None = None) -> None:
        self._store = store
        self.principals = principals
        # U2: share the kernel's identity index when handed one (or
        # the principal registry's); otherwise build one over the
        # same store, migration observation included.
        self.identities = (
            identities
            or getattr(principals, "identities", None)
            or IdentityIndex(store))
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
                    human_binding_max_hours=data.get(
                        "human_binding_max_hours"),
                )
                if binding.id != str(data.get("id", "")):
                    raise IdentityError(
                        "corrupt actor binding: id does not match fields")
                self.bindings[binding.id] = binding

    # -- validation -------------------------------------------------------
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

    def _validate_runtime(self, bound_runtime_principal: str) -> None:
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

    def _validate_human_expiry(
        self, *, expires_at: str | None,
        human_binding_max_hours: float | None,
    ) -> None:
        """U1: mandatory, future, capped consent expiry."""
        if expires_at is None:
            raise IdentityError(
                "human actor binding requires a mandatory expires_at: "
                "consent to be represented always expires (at most "
                f"{HUMAN_BINDING_DEFAULT_MAX_HOURS} hours by default)")
        max_hours = (
            HUMAN_BINDING_DEFAULT_MAX_HOURS
            if human_binding_max_hours is None
            else human_binding_max_hours)
        if isinstance(max_hours, bool) \
                or not isinstance(max_hours, (int, float)) \
                or not 0 < float(max_hours) \
                <= HUMAN_BINDING_ABSOLUTE_MAX_HOURS:
            raise IdentityError(
                "human_binding_max_hours must be a positive number of "
                f"hours up to {HUMAN_BINDING_ABSOLUTE_MAX_HOURS}, "
                "signed by the human themselves")
        expires = datetime.fromisoformat(
            str(expires_at).replace("Z", "+00:00"))
        now = utcnow()
        if expires <= now:
            raise IdentityError(
                "human actor binding expires_at is already past: "
                f"{expires_at}; consent must be renewed by the human")
        if expires - now > timedelta(hours=float(max_hours)):
            raise IdentityError(
                "human actor binding expires_at exceeds the maximum "
                f"consent duration of {max_hours} hours; a longer cap "
                "is adjustable only by the human's own signed "
                "human_binding_max_hours")

    def _record(self, binding: ActorBinding) -> ActorBinding:
        with self._lock:
            if self._store is not None:
                self._store.save_actor_binding(binding.to_record())
            self.bindings[binding.id] = binding
            return binding

    # -- creation -------------------------------------------------------
    def bind(
        self, *, envelope: dict[str, Any], actor_id: str, kind: str,
        bound_runtime_principal: str, org_id: str = "",
        tenant_id: str = "tenant-local",
        deployment_id: str = "deployment-local",
        expires_at: str | None = None,
        human_binding_max_hours: float | None = None,
    ) -> ActorBinding:
        """Bind an actor to a runtime principal by signed envelope.

        U1: a human/user actor binds only by their own envelope
        (``is_self``: the signer is that registered active human,
        same kind) with a mandatory capped ``expires_at``; the
        owner path does not exist for humans.  A machine actor
        (agent/system/company/team) binds by a human/user owner
        envelope.  A runtime principal can never bind an actor to
        itself: that would be the confused deputy minting its own
        authority.  U2: the name's kind is checked and claimed in
        the identity index either way.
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
            deployment_id=deployment_id, expires_at=expires_at,
            human_binding_max_hours=human_binding_max_hours)
        for field_name, value in expected.items():
            if payload.get(field_name) != value:
                raise IdentityError(
                    f"actor_bind envelope does not bind {field_name}")
        self._validate_fields(
            actor_id=actor_id, kind=kind,
            bound_runtime_principal=bound_runtime_principal,
            expires_at=expires_at)
        # U2 namespace before consent/owner checks: a name that is
        # already another kind refuses naming that kind, whoever
        # signed (D3); a conflicted name refuses until resolved.
        self.identities.check(actor_id, kind)
        is_owner = (
            signer.kind in HUMAN_KINDS and "owner" in signer.roles)
        is_self = (
            signer.id == actor_id
            and signer.kind in HUMAN_KINDS
            and kind == signer.kind)
        if kind in HUMAN_KINDS:
            record = self.principals.get(actor_id)
            if record is None or record.kind != kind \
                    or record.status != "active" \
                    or record.trust == "simulated_legacy":
                raise IdentityError(
                    f"human actor {actor_id!r} is not a registered "
                    "active human principal; a human must be "
                    "registered (enrolled) first and then bind "
                    "themselves with their own envelope")
        if kind in HUMAN_KINDS and not is_self:
            raise IdentityError(
                "human actor binding requires the human's own envelope")
        if kind in MACHINE_KINDS and not is_owner:
            raise IdentityError(
                "machine actor binding requires an owner envelope; a "
                "runtime principal cannot bind actors to itself, and "
                "only the owner binds agent/system/company/team actors")
        if kind in HUMAN_KINDS:
            self._validate_human_expiry(
                expires_at=expires_at,
                human_binding_max_hours=human_binding_max_hours)
        elif human_binding_max_hours is not None:
            raise IdentityError(
                "human_binding_max_hours applies only to human/user "
                "consent bindings")
        self._validate_runtime(bound_runtime_principal)
        self.identities.claim(actor_id, kind, source="actor_binding")
        return self._record(ActorBinding(
            actor_id=actor_id, kind=kind,
            bound_runtime_principal=bound_runtime_principal,
            org_id=org_id, created_by=signer.id,
            expires_at=expires_at, tenant_id=tenant_id,
            deployment_id=deployment_id,
            human_binding_max_hours=human_binding_max_hours))

    def bind_simulated(
        self, *, actor_id: str, kind: str,
        bound_runtime_principal: str, created_by: str,
    ) -> ActorBinding:
        """Simulated-kernel-only binding (labelled, audited by caller).

        The caller (kernel_host) gates this on ``kernel.simulated``;
        a non-simulated kernel must use :meth:`bind` with an owner
        envelope.  Existing bindings are returned unchanged.  U1
        still applies: simulation never represents a human -- a
        human actor binds by their own envelope or not at all.
        """
        if kind in HUMAN_KINDS:
            raise IdentityError(
                "simulated binding cannot represent a human/user "
                f"actor {actor_id!r}; a human binds only by their "
                "own envelope with a mandatory expires_at")
        self.identities.check(actor_id, kind)
        existing = self.bindings.get(
            binding_id(actor_id, bound_runtime_principal))
        if existing is not None and not existing.is_expired():
            return existing
        self.identities.claim(actor_id, kind, source="actor_binding")
        return self._record(ActorBinding(
            actor_id=actor_id, kind=kind,
            bound_runtime_principal=bound_runtime_principal,
            created_by=created_by))

    # -- revocation -------------------------------------------------------
    def _delete(self, binding: ActorBinding) -> None:
        with self._lock:
            if self._store is not None:
                self._store.delete_actor_binding(binding.id)
            self.bindings.pop(binding.id, None)

    def revoke(
        self, *, envelope: dict[str, Any], actor_id: str,
        bound_runtime_principal: str,
    ) -> ActorBinding:
        """Revoke one binding by signed envelope.

        U1: a human binding is revoked only by that human's own
        envelope (or by revoking their principal, which deletes
        their bindings); the owner alone cannot revoke it.  A
        machine binding is revoked by an owner envelope.
        """
        if self.principals is None:
            raise IdentityError(
                "actor bindings require the kernel principal registry")
        signer, payload = self.principals.verify(
            envelope, purpose="actor_binding_revoke")
        expected = actor_binding_revoke_payload(
            actor_id=actor_id,
            bound_runtime_principal=bound_runtime_principal)
        for field_name, value in expected.items():
            if payload.get(field_name) != value:
                raise IdentityError(
                    "actor_binding_revoke envelope does not bind "
                    f"{field_name}")
        binding = self.get(actor_id, bound_runtime_principal)
        if binding is None:
            raise IdentityError(
                f"unknown actor binding: {actor_id!r} is not bound "
                f"to {bound_runtime_principal!r}")
        if binding.kind in HUMAN_KINDS:
            if not (signer.id == actor_id
                    and signer.kind == binding.kind):
                raise IdentityError(
                    "human actor binding revocation requires the "
                    "human's own envelope")
        elif not (signer.kind in HUMAN_KINDS
                  and "owner" in signer.roles):
            raise IdentityError(
                "machine actor binding revocation requires an owner "
                "envelope")
        self._delete(binding)
        return binding

    def revoke_for_actor(
        self, actor_id: str, *,
        kinds: frozenset[str] | None = None,
    ) -> list[ActorBinding]:
        """Delete every binding of an actor (optionally by kind).

        Called when the actor's principal is revoked (U1: revoking
        the principal revokes their consent bindings) and when an
        identity conflict is resolved against the losing kind.
        """
        removed = [
            binding for binding in list(self.bindings.values())
            if binding.actor_id == actor_id
            and (kinds is None or binding.kind in kinds)]
        for binding in removed:
            self._delete(binding)
        return removed

    # -- resolution -------------------------------------------------------
    def get(self, actor_id: str,
            bound_runtime_principal: str) -> ActorBinding | None:
        return self.bindings.get(
            binding_id(actor_id, bound_runtime_principal))

    def resolve(self, actor_id: str, signer_principal_id: str) -> Identity:
        """The kernel-loaded actor identity, or refuse.

        This is the T2 check: an actor not bound to the signer is
        refused, never executed under a payload-asserted identity.
        U1/U2: an expired human consent binding, a human whose
        principal is no longer active, and an identity-conflicted
        name all refuse execution as well.
        """
        binding = self.get(actor_id, signer_principal_id)
        if binding is None:
            raise IdentityError(
                f"actor not bound to signer: actor {actor_id!r} is "
                f"not bound to principal {signer_principal_id!r}; an "
                "owner must bind it with 'uao actor bind'")
        self.identities.check(actor_id, binding.kind)
        if binding.is_expired():
            raise IdentityError(
                f"actor binding expired: actor {actor_id!r} binding "
                f"to {signer_principal_id!r} expired at "
                f"{binding.expires_at}; execution under an expired "
                "binding is refused and a human must re-consent "
                "with their own envelope")
        if binding.kind in HUMAN_KINDS and self.principals is not None:
            record = self.principals.get(actor_id)
            if record is None or record.status != "active" \
                    or record.kind != binding.kind:
                raise IdentityError(
                    f"human actor {actor_id!r} principal is not "
                    "active; the consent binding is revoked with "
                    "the principal and execution is refused")
        return binding.identity()
