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

from ..canonical import digest
from ..errors import IdentityError
from ..gateway import ToolGateway
from ..registry import CapabilityRegistry
from ..security import ApprovalStore, AuditLog, DelegationAuthority
from .actor_bindings import ActorBinding, ActorBindingRegistry
from .contexts import ContextRegistry, RegisteredContext
from .identities import HUMAN_KINDS, IdentityIndex
from .principals import PrincipalRecord, PrincipalRegistry


class Kernel:
    def __init__(self, store: Any | None = None, *,
                 simulated: bool = False) -> None:
        self._store = store
        # simulated=True is the honest label for demo/reference systems
        # whose approver is code, not a registered human.  Envelope
        # approvals are verified against enrolled principals either way.
        self.simulated = simulated
        # H-01 (audit on 0.10.11): classification is a property of
        # the state file, checked here before any sub-object can
        # write.  A simulated kernel refuses a non-simulated state
        # outright (plan-demo on production executed writes under
        # a simulated owner); a simulated state is pinned as such,
        # and a legacy non-simulated state with enrolled humans is
        # pinned non-simulated.  A non-simulated kernel may still
        # open a simulated state for the T6 migration (legacy
        # marking, NoOwnerEnrolled until a real human enrolls and
        # ratchets the pin) -- it gains no simulated shortcut.
        if store is not None:
            if simulated:
                store.assert_simulated_open_allowed()
                store.pin_state_classification("simulated")
            elif store.state_classification()[
                    "classification"] == "non_simulated":
                store.pin_state_classification("non_simulated")
        self.registry = CapabilityRegistry(store)
        # U2: one identity namespace index, shared by enrollment
        # and actor binding; constructing it over an existing store
        # marks pre-U2 kind collisions identity_conflict.
        self.identities = IdentityIndex(store)
        self.principals = PrincipalRegistry(
            store=store, identities=self.identities)
        self.principals.simulated = simulated
        if not simulated:
            # T6 migration: simulated bootstrap principals found on
            # a non-simulated profile become simulated_legacy and
            # can sign nothing until a real owner revokes them.
            self.principals.mark_simulated_legacy()
        # T2: actor -> runtime-principal bindings, MAC rows in the
        # same store; the kernel alone loads actor identities.
        self.actor_bindings = ActorBindingRegistry(
            store, principals=self.principals,
            identities=self.identities)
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

    def _record_artifact(self, kind: str, subject_id: str,
                         envelope: Any) -> None:
        """Q2: keep the signed envelope behind an authority act
        so external verification can demand its backing."""
        if self._store is not None and isinstance(envelope, dict):
            self._store.save_authority_artifact(
                kind=kind, subject_id=subject_id, envelope=envelope)

    # -- enrollment (administrative, signed; Q2) -----------------------
    def enroll_first_admin(self, principal_id: str, *, kind: str = "human",
                           controller: str, key_bytes: bytes,
                           roles: frozenset[str] = frozenset({"admin"}),
                           trust: str = "enrolled",
                           single_operator: bool = False,
                           quorum_k: int = 2,
                           founding_admins: Any = (),
                           os_uid: int | None = None,
                           os_uid_source: str = "",
                           ) -> PrincipalRecord:
        record = self.principals.enroll_first_admin(
            principal_id, kind=kind, controller=controller,
            key_bytes=key_bytes, roles=roles, trust=trust,
            single_operator=single_operator, quorum_k=quorum_k,
            founding_admins=founding_admins, os_uid=os_uid,
            os_uid_source=os_uid_source)
        if trust == "enrolled" and self._store is not None:
            # H-01 ratchet: founding a real human pins the state
            # non-simulated forever; simulated profiles refuse it
            # from here on.
            self._store.pin_state_classification("non_simulated")
        self.audit.append(
            "principal.enrolled_first_admin", actor=principal_id,
            subject=principal_id,
            payload={"kind": kind, "controller": controller,
                     "roles": sorted(record.roles), "trust": record.trust,
                     "deployment_mode": self.principals.deployment_mode,
                     "quorum_k": self.principals.quorum_k,
                     "founding_admins": [
                         str(extra.get("id", ""))
                         for extra in founding_admins or ()],
                     # U4: grade at founding time; same-command
                     # founding admins are quorum_declared.
                     "approval_independence":
                         self.principals.approval_independence(),
                     "os_uid": record.os_uid,
                     "os_uid_source": record.os_uid_source})
        return record

    def enroll_principal(self, *, envelope: dict[str, Any],
                         principal_id: str, kind: str, controller: str,
                         key_bytes: bytes,
                         roles: frozenset[str] = frozenset(),
                         org_id: str = "",
                         trust: str = "enrolled",
                         envelopes: Any = None,
                         os_uid: int | None = None,
                         no_peercred: bool = False,
                         key_alg: str = "hmac-sha256",
                         public_key: str = "") -> PrincipalRecord:
        record = self.principals.enroll(
            envelope=envelope, principal_id=principal_id, kind=kind,
            controller=controller, key_bytes=key_bytes, roles=roles,
            org_id=org_id, trust=trust, envelopes=envelopes,
            os_uid=os_uid, no_peercred=no_peercred,
            key_alg=key_alg, public_key=public_key)
        self.audit.append(
            "principal.enrolled", actor=str(envelope.get("signer_id", "")),
            subject=principal_id,
            payload={"kind": kind, "controller": controller,
                     "roles": sorted(record.roles), "trust": record.trust,
                     "enrollment_root": list(record.enrollment_root),
                     "os_uid": record.os_uid,
                     "no_peercred": record.no_peercred,
                     "deployment_mode": self.principals.deployment_mode,
                     "key_alg": record.key_alg,
                     "approval_independence":
                         self.principals.approval_independence()})
        for item in [envelope, *list(envelopes or ())]:
            self._record_artifact(
                "principal_enrollment", principal_id, item)
        return record

    def rotate_principal_to_ed25519(
            self, *, envelope: dict[str, Any], principal_id: str,
            public_key: str) -> PrincipalRecord:
        # Directive 7 P4: the rotation names every HMAC
        # artifact it supersedes, by envelope digest; the
        # human then attests that list signed by the NEW
        # key (attest_rotation), so superseded is temporal
        # and covered, never inferred from a later key.
        superseded = self.superseded_artifact_digests(
            principal_id)
        record = self.principals.rotate_to_ed25519(
            envelope=envelope, principal_id=principal_id,
            public_key=public_key)
        self.audit.append(
            "principal.rotated_to_ed25519", actor=principal_id,
            subject=principal_id,
            payload={"key_alg": record.key_alg,
                     "public_key": record.public_key,
                     "superseded_artifacts": superseded})
        return record

    def superseded_artifact_digests(
            self, principal_id: str) -> list[str]:
        """P4: HMAC artifacts a rotation of this human covers."""
        if self._store is None:
            return []
        from ..canonical import digest as _digest
        return sorted(
            _digest(artifact.get("envelope") or {})
            for artifact in self._store.load_authority_artifacts()
            if (artifact.get("envelope") or {}).get("signer_id")
            == principal_id
            and (artifact.get("envelope") or {}).get("algorithm")
            == "HMAC-SHA256"
            and artifact.get("kind") in {
                "actor_binding", "principal_enrollment",
                "founding_admin_join"})

    def attest_rotation(self, *, envelope: dict[str, Any],
                        principal_id: str) -> dict[str, Any]:
        """P4: new-key signature over the superseded list."""
        signer, payload = self.principals.verify(
            envelope, purpose="identity_rotate_attest")
        if signer.id != principal_id:
            raise IdentityError(
                "rotation attestation must be the human's own")
        if payload.get("principal_id") != principal_id:
            raise IdentityError(
                "rotation attestation binds another principal")
        record = self.principals.records.get(principal_id)
        if record is None or record.key_alg == "HMAC-SHA256" \
                or payload.get("public_key") != record.public_key:
            raise IdentityError(
                "rotation attestation does not bind the new key")
        listed = payload.get("superseded_artifacts")
        if not isinstance(listed, list) or any(
                not isinstance(item, str) for item in listed):
            raise IdentityError(
                "superseded_artifacts must be a list of digests")
        self._record_artifact(
            "rotation_attestation", principal_id, envelope)
        self.audit.append(
            "principal.rotation_attested", actor=principal_id,
            subject=principal_id,
            payload={"public_key": record.public_key,
                     "superseded_artifacts": sorted(listed)})
        return {"principal": principal_id,
                "superseded_artifacts": sorted(listed)}

    def join_founding_admin(self, *, envelope: dict[str, Any],
                            principal_id: str, kind: str,
                            controller: str, key_bytes: bytes,
                            peer_uid: int | None) -> PrincipalRecord:
        """Second founder's own join ritual (U4), audited.

        ``peer_uid`` comes from SO_PEERCRED in the server, never
        from the join payload; the resulting grade is whatever
        the proven uids actually establish.
        """
        record = self.principals.join_founding_admin(
            envelope=envelope, principal_id=principal_id, kind=kind,
            controller=controller, key_bytes=key_bytes,
            peer_uid=peer_uid)
        self.audit.append(
            "principal.founding_admin_joined", actor=principal_id,
            subject=principal_id,
            payload={"kind": kind, "controller": controller,
                     "roles": sorted(record.roles),
                     "os_uid": record.os_uid,
                     "os_uid_source": record.os_uid_source,
                     "founding_via": record.founding_via,
                     "approval_independence":
                         self.principals.approval_independence(),
                     "envelope_digest": digest(envelope)})
        self._record_artifact(
            "founding_admin_join", principal_id, envelope)
        return record

    def register_context(self, *, envelope: dict[str, Any],
                         fields: dict[str, Any],
                         issued_via: str = "owner_envelope",
                         ) -> RegisteredContext:
        """Owner-signed context registration (T3), audited."""
        registered = self.contexts.register(
            envelope=envelope, fields=fields)
        self.audit.append(
            "context.registered", actor=registered.created_by,
            subject=registered.id,
            payload={"context_digest": registered.context_digest,
                     "allowed_operations":
                         registered.fields["allowed_operations"],
                     "issued_via": issued_via})
        self._record_artifact(
            "context_register", registered.id, envelope)
        return registered

    def revoke_principal(self, *, envelope: dict[str, Any],
                         principal_id: str) -> PrincipalRecord:
        """Signed admin revocation (T6 migration exit).

        U1: revoking a principal also revokes their actor bindings
        -- a human's consent binding dies with their principal, and
        re-enrollment never resurrects it.
        """
        record = self.principals.revoke_signed(
            envelope=envelope, principal_id=principal_id)
        removed = self.actor_bindings.revoke_for_actor(principal_id)
        self.audit.append(
            "principal.revoked", actor=str(envelope.get("signer_id", "")),
            subject=principal_id,
            payload={"kind": record.kind, "trust": record.trust,
                     "status": record.status,
                     "actor_bindings_revoked": [
                         binding.id for binding in removed]})
        self._record_artifact(
            "principal_revoke", principal_id, envelope)
        return record

    def bind_actor(self, **kwargs: Any) -> ActorBinding:
        """Owner/self-signed actor binding (T2/U1), audited.

        A human binding is the human's own consent act, audited as
        ``actor_binding.human_consented`` carrying the digest of
        the human's envelope; a machine binding is the owner's act.
        """
        binding = self.actor_bindings.bind(**kwargs)
        envelope = kwargs.get("envelope") or {}
        human = binding.kind in HUMAN_KINDS
        self.audit.append(
            "actor_binding.human_consented" if human
            else "actor_binding.created",
            actor=binding.created_by,
            subject=binding.actor_id,
            payload={
                "kind": binding.kind,
                "bound_runtime_principal":
                    binding.bound_runtime_principal,
                "org_id": binding.org_id,
                "expires_at": binding.expires_at,
                "human_binding_max_hours":
                    binding.human_binding_max_hours,
                "envelope_digest": digest(envelope),
            })
        self._record_artifact("actor_binding", binding.id, envelope)
        return binding

    def revoke_actor_binding(self, *, envelope: dict[str, Any],
                             actor_id: str,
                             bound_runtime_principal: str,
                             ) -> ActorBinding:
        """Revoke a binding (U1: human bindings by the human alone)."""
        binding = self.actor_bindings.revoke(
            envelope=envelope, actor_id=actor_id,
            bound_runtime_principal=bound_runtime_principal)
        self.audit.append(
            "actor_binding.revoked",
            actor=str(envelope.get("signer_id", "")),
            subject=actor_id,
            payload={
                "kind": binding.kind,
                "bound_runtime_principal":
                    binding.bound_runtime_principal,
                "envelope_digest": digest(envelope),
            })
        self._record_artifact(
            "actor_binding_revoke", binding.id, envelope)
        return binding

    def resolve_identity_conflict(
            self, *, identity_id: str, kind: str,
            owner_envelope: dict[str, Any],
            human_envelope: dict[str, Any] | None = None,
            ) -> dict[str, Any]:
        """Resolve an ``identity_conflict`` (U2 migration exit).

        Requires the owner's envelope and, when a human/user kind
        is one of the conflicting kinds, the concerned human's own
        envelope -- the registered human principal of that name.
        The losing side is removed atomically with the resolution:
        bindings of other kinds are deleted and a principal of
        another kind is revoked, so the name speaks with exactly
        the chosen kind afterwards.  A conflict whose human side
        has no registered human principal cannot be resolved (no
        one can consent for that human) and stays refused.
        """
        record = self.identities.get(identity_id)
        if record is None or record["status"] != "identity_conflict":
            raise IdentityError(
                f"identity {identity_id!r} has no identity_conflict "
                "to resolve")
        if kind not in record["conflict_kinds"]:
            raise IdentityError(
                f"identity_conflict resolution kind {kind!r} is not "
                f"one of the conflicting kinds "
                f"{sorted(record['conflict_kinds'])} for "
                f"{identity_id!r}")
        payload = {"identity_id": identity_id, "kind": kind}
        # Presence/consentability checks before verifying (and
        # consuming) any envelope, so a refused attempt does not
        # burn a valid owner envelope on replay protection.
        human_record = None
        if HUMAN_KINDS & set(record["conflict_kinds"]):
            human_record = self.principals.get(identity_id)
            if human_record is None \
                    or human_record.kind not in HUMAN_KINDS \
                    or human_record.status != "active":
                raise IdentityError(
                    f"identity_conflict for {identity_id!r} cannot "
                    "be resolved: the concerned human is not a "
                    "registered active human principal, so no one "
                    "can consent for them; execution under this "
                    "name stays refused (STOP, not a silent "
                    "downgrade)")
            if human_envelope is None:
                raise IdentityError(
                    "identity_conflict resolution requires the "
                    "concerned human's own envelope as well as the "
                    "owner's")
        owner, owner_payload = self.principals.verify(
            owner_envelope, purpose="identity_conflict_resolve")
        if owner.kind not in HUMAN_KINDS or "owner" not in owner.roles:
            raise IdentityError(
                "identity_conflict resolution requires an owner "
                "envelope")
        if owner_payload != payload:
            raise IdentityError(
                "identity_conflict_resolve owner envelope does not "
                "bind identity_id/kind")
        human_digest = None
        if human_record is not None:
            human, human_payload = self.principals.verify(
                human_envelope, purpose="identity_conflict_resolve")
            if human.id != identity_id \
                    or human.kind != human_record.kind:
                raise IdentityError(
                    "identity_conflict resolution human envelope "
                    "must be signed by the concerned human "
                    f"{identity_id!r} themselves")
            if human_payload != payload:
                raise IdentityError(
                    "identity_conflict_resolve human envelope does "
                    "not bind identity_id/kind")
            human_digest = digest(human_envelope)
        # Losing side removed before the index settles, so no
        # restart can re-observe the collision.
        removed = self.actor_bindings.revoke_for_actor(
            identity_id,
            kinds=frozenset(
                item for item in record["conflict_kinds"]
                if item != kind))
        principal = self.principals.get(identity_id)
        principal_revoked = False
        if principal is not None and principal.kind != kind \
                and principal.status == "active":
            self.principals.revoke(identity_id)
            principal_revoked = True
        resolved = self.identities.resolve_conflict(identity_id, kind)
        self.audit.append(
            "identity_conflict.resolved", actor=owner.id,
            subject=identity_id,
            payload={
                "kind": kind,
                "conflict_kinds": sorted(record["conflict_kinds"]),
                "bindings_removed": [b.id for b in removed],
                "principal_revoked": principal_revoked,
                "owner_envelope_digest": digest(owner_envelope),
                "human_envelope_digest": human_digest,
            })
        self._record_artifact(
            "identity_conflict_resolve", identity_id, owner_envelope)
        if human_envelope is not None:
            self._record_artifact(
                "identity_conflict_resolve", identity_id,
                human_envelope)
        return resolved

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
        if self._store is not None:
            self._store.close()
