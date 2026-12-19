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

Trust labels (T6): a record's ``trust`` is ``enrolled`` for a human
who supplied their own key, ``simulated`` for the labelled bootstrap
pair a simulated kernel generates, and ``simulated_legacy`` when such
a pair is found on a non-simulated profile.  Legacy principals can
never sign anything the kernel accepts; a real owner must enroll and
revoke them (signed ``principal revoke``).

Separation of duties by enrollment root (T8): independence is
counted by roots, not names.  Every record carries its
``enrollment_root`` -- the admins whose envelopes enrolled it (a
founding admin's root is itself).  Enrolling a sensitive role
(approver/inspector/tester/operator/admin/owner) requires a quorum
of k=2 independent admins by default, each signing the same
enrollment digest; an admin counts as independent only if it is a
founding admin or was itself quorum-enrolled.  The alternative is
a declared ``single_operator`` deployment (``uao init
--single-operator``): one operator may enroll sensitive roles, but
every approval then carries ``approval_independence:
"single_operator"`` and status/inbox/release-check warn in Arabic
that separation of duties is not achieved.  There is no silent
k=1: the deployment mode is a MAC-signed kernel_config row set at
init, and a state without one defaults to quorum.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Protocol

from ..canonical import canonical_json, digest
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
    trust: str = "enrolled"  # enrolled | simulated | simulated_legacy
    # T8: admins whose envelopes enrolled this principal; a founding
    # admin's root is itself.  Empty = pre-T8 row, independence
    # unknown and therefore not independent (fail closed).
    enrollment_root: tuple[str, ...] = ()
    # T7: OS uid this principal's processes must run as, bound by
    # the enrollment envelope and checked against SO_PEERCRED on
    # the kernel socket (Linux).  None = no uid registered; the
    # HMAC envelope alone speaks, and status says peercred state.
    os_uid: int | None = None


_SIMULATED_BOOTSTRAP = {
    "bootstrap-owner": "simulated-bootstrap-owner",
    "bootstrap-approver": "simulated-bootstrap-approver",
}


SENSITIVE_ROLES = frozenset({
    "approver", "inspector", "tester", "operator", "admin", "owner"})
SINGLE_OPERATOR_WARNING_AR = (
    "هذا التثبيت يديره شخص واحد؛ فصل الواجبات غير محقق")
DEFAULT_QUORUM_K = 2


def is_simulated_bootstrap_record(record: PrincipalRecord) -> bool:
    """The machine-invented bootstrap pair, by id+controller+kind."""
    return (
        _SIMULATED_BOOTSTRAP.get(record.id) == record.controller
        and record.kind in {"human", "user"})


class PrincipalRegistry:
    """Enrolled principals + their HMAC keys, durable when store-backed."""

    def __init__(self, keyring: IdentityKeyring | None = None,
                 store: Any | None = None) -> None:
        self.store = store
        self.keyring = keyring or IdentityKeyring(store)
        self._lock = threading.RLock()
        self.records: dict[str, PrincipalRecord] = {}
        # T8 deployment mode: quorum (k=2) unless init declared
        # single_operator.  No config row = quorum, never a silent
        # downgrade.  ``simulated`` is set by the Kernel for
        # labelled simulated profiles.
        self.simulated = False
        self.deployment_mode = "quorum"
        self.quorum_k = DEFAULT_QUORUM_K
        if store is not None:
            config = None
            try:
                config = store.load_kernel_config()
            except Exception:
                config = None
            if config is not None:
                if config.get("mode") in {"quorum", "single_operator"}:
                    self.deployment_mode = str(config["mode"])
                k = config.get("quorum_k", DEFAULT_QUORUM_K)
                if isinstance(k, int) and not isinstance(k, bool) \
                        and k >= 2:
                    self.quorum_k = k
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
                    trust=str(data.get("trust", "") or "enrolled"),
                    enrollment_root=tuple(
                        str(item) for item in
                        data.get("enrollment_root", ())),
                    os_uid=(data.get("os_uid")
                            if isinstance(data.get("os_uid"), int)
                            and not isinstance(data.get("os_uid"), bool)
                            else None),
                )
                if "trust" not in data and is_simulated_bootstrap_record(
                        record):
                    # Pre-T6 row: a simulated pair with no label is
                    # legacy wherever it is found.
                    record = PrincipalRecord(
                        **{**record.__dict__, "trust": "simulated_legacy"})
                if (record.kind in {"human", "user"}
                        and "admin" in record.roles
                        and "owner" not in record.roles):
                    # T1 migration: the first admin was always the
                    # owner; pre-T1 rows carry only the admin role.
                    # The owner RPC role is derived here, in the
                    # kernel registry, never from a message.
                    record = PrincipalRecord(**{
                        **record.__dict__,
                        "roles": frozenset(record.roles) | {"owner"}})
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
    def _persist(self, record: PrincipalRecord) -> None:
        if self.store is not None:
            # Wrapped persistence without raw key bytes leaving the
            # keyring (T6/A8: no public key export).
            self.keyring._persist_principal(
                self.store,
                {
                    "id": record.id, "kind": record.kind,
                    "tenant_id": record.tenant_id,
                    "deployment_id": record.deployment_id,
                    "org_id": record.org_id, "key_id": record.key_id,
                    "status": record.status,
                    "roles": sorted(record.roles),
                    "controller": record.controller,
                    "trust": record.trust,
                    "enrollment_root": list(record.enrollment_root),
                    "os_uid": record.os_uid,
                })

    def _add(self, identity: Identity, *, controller: str, org_id: str,
             roles: frozenset[str], key_bytes: bytes | None,
             trust: str = "enrolled",
             enrollment_root: tuple[str, ...] = (),
             os_uid: int | None = None) -> PrincipalRecord:
        if trust not in {"enrolled", "simulated", "simulated_legacy"}:
            raise IdentityError(f"unknown principal trust label: {trust!r}")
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
            elif identity.id not in self.keyring.keys:
                self.keyring.create(identity)
            record = PrincipalRecord(
                id=identity.id, kind=identity.kind,
                tenant_id=identity.tenant_id,
                deployment_id=identity.deployment_id,
                org_id=org_id, key_id=identity.id,
                roles=frozenset(roles), controller=controller,
                trust=trust, enrollment_root=tuple(enrollment_root),
                os_uid=os_uid,
            )
            self._persist(record)
            self.records[identity.id] = record
            return record

    def register(self, identity: Identity, *, controller: str = "",
                 org_id: str = "", roles: frozenset[str] = frozenset(),
                 key_bytes: bytes | None = None,
                 trust: str = "enrolled") -> PrincipalRecord:
        """Direct registration into *this* registry.

        This is the bootstrap/test seam and the signing-side helper.
        It confers no authority anywhere else: decision points verify
        envelopes against the kernel's own registry only.  Production
        enrollment goes through enroll_first_admin()/enroll().
        """
        return self._add(
            identity, controller=controller or identity.id, org_id=org_id,
            roles=roles, key_bytes=key_bytes, trust=trust)

    # -- deployment mode + independence (T8) ---------------------------
    def approval_independence(self) -> str:
        """Declared independence label carried by every approval."""
        if self.simulated:
            return "simulated"
        return self.deployment_mode  # "quorum" | "single_operator"

    def sod_warning_ar(self) -> str | None:
        if not self.simulated \
                and self.deployment_mode == "single_operator":
            return SINGLE_OPERATOR_WARNING_AR
        return None

    def _set_deployment_mode(self, *, mode: str, quorum_k: int,
                             declared_by: str) -> None:
        self.deployment_mode = mode
        self.quorum_k = quorum_k
        if self.store is not None:
            self.store.save_kernel_config({
                "id": "deployment", "mode": mode,
                "quorum_k": quorum_k, "declared_by": declared_by})

    def is_independent_admin(self, record: PrincipalRecord) -> bool:
        """An admin whose signature counts toward a quorum (T8).

        Founding admins (root is themselves, created at init) and
        quorum-enrolled admins count; an admin a sole admin enrolled
        alone does not -- that is the manufactured-independence
        hole (S6) wearing a second name.
        """
        if record.status != "active" or record.trust != "enrolled":
            return False
        if record.kind not in {"human", "user"}:
            return False
        if "admin" not in record.roles:
            return False
        root = tuple(record.enrollment_root)
        return root == (record.id,) or len(root) >= self.quorum_k

    def roots_independent(self, a_id: str, b_id: str) -> bool:
        """True iff two principals are independent by enrollment root.

        Not independent when one sole admin enrolled both (or is
        one of them and sole-enrolled the other), when either root
        is unknown (pre-T8 row), or in a declared single-operator
        deployment.  Two people a quorum enrolled are independent
        of each other even under the same quorum: no single admin
        alone created either of them.  Controller text is never
        consulted here (T8: roots, not names).
        """
        if a_id == b_id:
            return False
        if not self.simulated \
                and self.deployment_mode == "single_operator":
            return False
        records = []
        for principal_id in (a_id, b_id):
            record = self.records.get(principal_id)
            if record is None or record.status != "active":
                return False
            if record.trust == "simulated_legacy":
                return False
            records.append(record)
        a, b = records
        if a.trust == "simulated" and b.trust == "simulated":
            return a.controller != b.controller
        root_a, root_b = tuple(a.enrollment_root), tuple(b.enrollment_root)
        if not root_a or not root_b:
            return False
        if len(root_a) == 1 and len(root_b) == 1 \
                and root_a == root_b:
            # The same sole admin enrolled both (founding admin
            # versus a person they sole-enrolled included: the
            # founding root is itself).
            return False
        return True

    def enroll_first_admin(self, principal_id: str, *, kind: str = "human",
                           controller: str, key_bytes: bytes,
                           roles: frozenset[str] = frozenset({"admin"}),
                           trust: str = "enrolled",
                           single_operator: bool = False,
                           quorum_k: int = DEFAULT_QUORUM_K,
                           founding_admins: Any = (),
                           os_uid: int | None = None,
                           ) -> PrincipalRecord:
        """Create the first admin exactly once (``uao init``).

        A simulated/simulated-legacy bootstrap pair does not block a
        real first admin (T6 migration): only an enrolled human does.

        T8: init declares the deployment mode.  Default is quorum
        (k=2): sensitive-role enrollment then needs k independent
        admin envelopes, so a quorum deployment should found at
        least k admins here (``founding_admins``: dicts with
        id/kind/controller/key_bytes, each a human who supplied
        their own key out-of-band; each founding root is itself).
        ``single_operator=True`` is the declared alternative: one
        operator, labelled in status/inbox/release-check and on
        every approval.  There is no silent k=1.
        """
        with self._lock:
            if any(record.kind in {"human", "user"}
                   and record.trust == "enrolled"
                   for record in self.records.values()):
                raise IdentityError(
                    "first admin already enrolled; use enroll() with an "
                    "admin envelope")
            if not controller.strip():
                raise IdentityError("admin controller is required")
            if kind not in {"human", "user"}:
                raise IdentityError("first admin must be a human/user")
            if isinstance(quorum_k, bool) \
                    or not isinstance(quorum_k, int) or quorum_k < 2:
                raise IdentityError(
                    "quorum k must be an integer >= 2; k=1 is only "
                    "the declared single_operator mode")
            founding = list(founding_admins or ())
            if single_operator and founding:
                raise IdentityError(
                    "single_operator init takes no founding admins; "
                    "declare one mode")
            seen = {principal_id}
            for extra in founding:
                extra_id = str(extra.get("id", ""))
                if not extra_id or extra_id in seen:
                    raise IdentityError(
                        "founding admin ids must be distinct")
                seen.add(extra_id)
                if str(extra.get("kind", "human")) \
                        not in {"human", "user"}:
                    raise IdentityError(
                        "founding admins must be human/user")
                if not str(extra.get("controller", "")).strip():
                    raise IdentityError(
                        "founding admin controller is required")
                if len(bytes(extra.get("key_bytes", b""))) < 32:
                    raise IdentityError(
                        "founding admin key must be at least 32 bytes")
            if trust == "enrolled":
                self._set_deployment_mode(
                    mode=("single_operator" if single_operator
                          else "quorum"),
                    quorum_k=quorum_k, declared_by=principal_id)
            record = self._add(
                Identity(id=principal_id, kind=kind), controller=controller,
                # T1: the first admin is the owner (RPC owner role:
                # root grants, actor bindings); admin alone is the
                # enrollment role.
                org_id="", roles=frozenset(roles) | {"admin", "owner"},
                key_bytes=key_bytes, trust=trust,
                enrollment_root=(principal_id,), os_uid=os_uid)
            for extra in founding:
                extra_id = str(extra["id"])
                self._add(
                    Identity(id=extra_id,
                             kind=str(extra.get("kind", "human"))),
                    controller=str(extra["controller"]), org_id="",
                    roles=frozenset({"admin", "owner"}),
                    key_bytes=bytes(extra["key_bytes"]), trust=trust,
                    enrollment_root=(extra_id,))
            return record

    def enroll(self, *, envelope: dict[str, Any], principal_id: str,
               kind: str, controller: str, key_bytes: bytes,
               roles: frozenset[str] = frozenset(),
               org_id: str = "", trust: str = "enrolled",
               envelopes: Any = None,
               os_uid: int | None = None) -> PrincipalRecord:
        """Enroll a principal with signed admin envelope(s) (Q2/T8).

        Non-sensitive roles take one admin envelope.  Sensitive
        roles take a quorum of k independent admins (default k=2),
        each envelope binding the same enrollment fields including
        the roles, unless the deployment was declared
        single_operator at init (labelled everywhere) or the
        enrollment is a labelled simulated one.
        """
        if os_uid is not None and (
                isinstance(os_uid, bool)
                or not isinstance(os_uid, int) or os_uid < 0):
            raise IdentityError(
                "os_uid must be a non-negative integer OS uid")
        all_envelopes = [envelope, *list(envelopes or ())]
        signers: list[PrincipalRecord] = []
        for item in all_envelopes:
            admin, payload = self.verify(
                item, purpose="principal_enroll")
            if "admin" not in admin.roles:
                raise IdentityError(
                    "enrollment requires an admin envelope")
            expected = {
                "principal_id": principal_id, "kind": kind,
                "controller": controller,
                "key_fingerprint": key_fingerprint(key_bytes),
            }
            for field_name, value in expected.items():
                if payload.get(field_name) != value:
                    raise IdentityError(
                        f"enrollment envelope does not bind {field_name}")
            if payload.get("os_uid") != os_uid:
                raise IdentityError(
                    "enrollment envelope does not bind os_uid")
            if "roles" in payload and sorted(
                    str(role) for role in payload.get("roles") or ()
            ) != sorted(roles):
                raise IdentityError(
                    "enrollment envelope does not bind roles")
            if admin.id in {signer.id for signer in signers}:
                raise IdentityError(
                    "enrollment quorum signers must be distinct admins")
            signers.append(admin)
            if trust != "simulated" and not self.simulated \
                    and self.deployment_mode != "single_operator" \
                    and SENSITIVE_ROLES & set(roles) \
                    and "roles" not in payload:
                raise IdentityError(
                    "sensitive-role enrollment envelopes must bind "
                    "the roles being granted")
        if not controller.strip():
            raise IdentityError(
                "controller is set by the admin and is required")
        sensitive = bool(SENSITIVE_ROLES & set(roles))
        if sensitive and trust != "simulated" and not self.simulated \
                and self.deployment_mode != "single_operator":
            independent = [
                signer for signer in signers
                if self.is_independent_admin(signer)]
            if len(independent) < self.quorum_k:
                raise IdentityError(
                    "sensitive-role enrollment requires a quorum of "
                    f"k={self.quorum_k} independent admins (founding "
                    "or quorum-enrolled), each signing the same "
                    f"enrollment; got {len(independent)} independent "
                    f"signer(s) for roles {sorted(roles)}. Enroll "
                    "with --by/--by-key plus --also-by/--also-by-key, "
                    "or declare single_operator at init "
                    "('uao init --single-operator') -- separation of "
                    "duties is then labelled not achieved, never "
                    "silently waived")
            signers = independent
        return self._add(
            Identity(id=principal_id, kind=kind), controller=controller,
            org_id=org_id, roles=roles, key_bytes=key_bytes, trust=trust,
            enrollment_root=tuple(sorted(
                signer.id for signer in signers)),
            os_uid=os_uid)

    def revoke(self, principal_id: str) -> None:
        with self._lock:
            record = self.records.get(principal_id)
            if record is None:
                raise IdentityError(f"unknown principal: {principal_id}")
            self.keyring.revoke(principal_id)
            revoked = PrincipalRecord(
                **{**record.__dict__, "status": "revoked"})
            self._persist(revoked)
            self.records[principal_id] = revoked

    def revoke_signed(self, *, envelope: dict[str, Any],
                      principal_id: str) -> PrincipalRecord:
        """Revoke a principal with a signed admin envelope (T6).

        This is the migration exit for simulated-legacy principals:
        a real enrolled admin signs the revocation; the legacy
        principal itself can sign nothing (see verify()).
        """
        admin, payload = self.verify(envelope, purpose="principal_revoke")
        if "admin" not in admin.roles:
            raise IdentityError("revocation requires an admin envelope")
        if payload.get("principal_id") != principal_id:
            raise IdentityError(
                "revocation envelope does not bind principal_id")
        if admin.id == principal_id:
            raise IdentityError("an admin cannot revoke itself")
        with self._lock:
            record = self.records.get(principal_id)
            if record is None:
                raise IdentityError(f"unknown principal: {principal_id}")
            self.revoke(principal_id)
            return self.records[principal_id]

    # -- trust labels (T6) ----------------------------------------------
    def has_real_owner(self) -> bool:
        """An active enrolled human/user holding admin/owner role."""
        return any(
            record.status == "active"
            and record.kind in {"human", "user"}
            and record.trust == "enrolled"
            and bool({"admin", "owner"} & set(record.roles))
            for record in self.records.values())

    def simulated_legacy_principals(self) -> list[PrincipalRecord]:
        return [
            record for record in self.records.values()
            if record.status == "active"
            and record.trust == "simulated_legacy"]

    def mark_simulated_legacy(self) -> list[str]:
        """Label simulated bootstrap principals legacy on production.

        Called when a non-simulated kernel opens the state; the
        label is persisted (MAC-signed row) so status and audits
        show ``trust: simulated_legacy`` until they are revoked.
        """
        marked: list[str] = []
        with self._lock:
            for record in list(self.records.values()):
                if (is_simulated_bootstrap_record(record)
                        and record.trust != "simulated_legacy"):
                    legacy = PrincipalRecord(
                        **{**record.__dict__, "trust": "simulated_legacy"})
                    if self.store is not None and not getattr(
                            self.store, "read_only", False):
                        self._persist(legacy)
                    self.records[record.id] = legacy
                    marked.append(record.id)
        return marked

    def sign_simulated_bootstrap_envelope(
            self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Sign a bootstrap envelope for a simulated principal only.

        Exists so a simulated kernel can re-verify its labelled
        bootstrap pair without exporting their keys.  An enrolled
        human's envelope is never signed here: humans sign with
        their own key file (``uao bootstrap sign --key-file``).
        """
        signer_id = str(envelope.get("signer_id", ""))
        record = self.records.get(signer_id)
        if (record is None or record.status != "active"
                or not is_simulated_bootstrap_record(record)
                or record.trust not in {"simulated", "simulated_legacy"}):
            raise IdentityError(
                "kernel signing is limited to simulated bootstrap "
                "principals in a simulated kernel")
        signed = dict(envelope)
        signed["signature"] = self.keyring._sign_hmac(
            signer_id, canonical_json(signed).encode("utf-8"))
        return signed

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
        if record.trust == "simulated_legacy":
            raise IdentityError(
                "simulated_legacy principal cannot sign: enroll a real "
                "owner and revoke the simulated bootstrap principals")
        payload = self.keyring.verify(
            envelope, purpose=purpose, different_from=different_from,
            consume_nonce=consume_nonce)
        if record.kind != str(envelope.get("signer_kind", "")):
            raise IdentityError("signer kind does not match registry")
        return record, payload

    def distinct_humans(self, a_id: str, b_id: str) -> bool:
        """True only for two active humans independent by root (T8).

        Controller text no longer decides: two people one sole
        admin enrolled under different controller names are one
        operator, not two humans.
        """
        if a_id == b_id:
            return False
        for principal_id in (a_id, b_id):
            record = self.records.get(principal_id)
            if record is None or record.status != "active":
                return False
            if record.kind not in {"human", "user"}:
                return False
            if record.trust == "simulated_legacy":
                return False
        return self.roots_independent(a_id, b_id)
