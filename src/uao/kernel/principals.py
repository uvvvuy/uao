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
init, and a state without one defaults to quorum mode.

Independence grades (round 4, U4): ``approval_independence`` is
exactly one of ``simulated``, ``single_operator``,
``quorum_declared``, or ``quorum_os_separated`` -- never a bare
quorum label.  Founding admins created in one ``uao init``
command (``--founding-admin``) are one ritual, so the grade is
``quorum_declared`` with an Arabic warning, however many keys
that command carried.  ``quorum_os_separated`` requires founding
admins whose OS uids were proven by the operating system (the
init process uid for the first founder, SO_PEERCRED for a later
``uao admin join``) and are distinct: software cannot prove two
keys are in two hands, only that two OS users presented them.

Wrapper custody (round 4, U5): enrolling a ``runtime:*`` or
``cli:*`` wrapper on a non-simulated kernel requires a
registered ``os_uid`` (bound by the enrollment envelope, checked
against SO_PEERCRED) or an explicitly declared ``no_peercred``
exception bound by the same envelope.  Declared wrappers are
listed in ``status.wrappers_without_peercred`` and turn the gate
report yellow; the peercred layer never falls away silently.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Protocol

from ..canonical import canonical_json, digest
from ..errors import IdentityError
from ..models import Identity
from ..vault import IdentityKeyring
from .identities import IdentityIndex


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
    # U5: declared --no-peercred exception for a wrapper principal
    # (runtime:*/cli:*), bound by the enrollment envelope.  Visible
    # in status/gate, never a silent fallback.
    no_peercred: bool = False
    # U4: how os_uid was established -- "peercred" (SO_PEERCRED on
    # the kernel socket, admin join), "init_process" (the uid of
    # the kernel init process itself, first founder), "declared"
    # (an operator-asserted --os-uid, unproven), or "" (none).
    # Only peercred/init_process count toward quorum_os_separated.
    os_uid_source: str = ""
    # U4: founding ritual -- "init" (first founder), 
    # "init_founding_admin" (same init command as the first
    # founder: one ritual, declared grade), "admin_join" (the
    # second founder's own separate ritual over the socket), or
    # "" (not a founding admin).
    founding_via: str = ""
    # Round 5 P7: humans sign with Ed25519/SSHSIG in production;
    # the kernel stores only the public key (hex).  HMAC remains
    # for wrappers/system principals and legacy humans pending
    # rotation (declared yellow, never silent).
    key_alg: str = "hmac-sha256"  # hmac-sha256 | ed25519-sshsig
    public_key: str = ""


_SIMULATED_BOOTSTRAP = {
    "bootstrap-owner": "simulated-bootstrap-owner",
    "bootstrap-approver": "simulated-bootstrap-approver",
}


SENSITIVE_ROLES = frozenset({
    "approver", "inspector", "tester", "operator", "admin", "owner"})
SINGLE_OPERATOR_WARNING_AR = (
    "هذا التثبيت يديره شخص واحد؛ فصل الواجبات غير محقق")
QUORUM_DECLARED_WARNING_AR = (
    "النِصاب مُعلَن من طقس واحد؛ الاستقلال غير مُثبت")
DEFAULT_QUORUM_K = 2
# U4: the only approval_independence grades any output may carry.
APPROVAL_INDEPENDENCE_GRADES = frozenset({
    "simulated", "single_operator", "quorum_declared",
    "quorum_os_separated"})
# U4: os_uid provenance that the operating system itself proved.
PROVEN_OS_UID_SOURCES = frozenset({"peercred", "init_process"})
# U5: wrapper principals carry other actors' speech; their keys
# and peercred layer are guarded as such.
WRAPPER_PREFIXES = ("runtime:", "cli:")


def is_wrapper_principal(principal_id: str) -> bool:
    return str(principal_id).startswith(WRAPPER_PREFIXES)


def is_simulated_bootstrap_record(record: PrincipalRecord) -> bool:
    """The machine-invented bootstrap pair, by id+controller+kind."""
    return (
        _SIMULATED_BOOTSTRAP.get(record.id) == record.controller
        and record.kind in {"human", "user"})


class PrincipalRegistry:
    """Enrolled principals + their HMAC keys, durable when store-backed."""

    def __init__(self, keyring: IdentityKeyring | None = None,
                 store: Any | None = None,
                 identities: IdentityIndex | None = None) -> None:
        self._store = store
        # U2: one identity namespace.  The kernel hands the same
        # index to this registry and to the actor bindings; a
        # standalone registry builds its own over the same store
        # (migration observation included), so enrollment can never
        # mint a second kind for an existing name.
        self.identities = identities or IdentityIndex(store)
        self.keyring = keyring or IdentityKeyring(store)
        self._lock = threading.RLock()
        self.records: dict[str, PrincipalRecord] = {}
        # T8 deployment mode: multi_admin (k=2) unless init
        # declared single_operator.  No config row = multi_admin,
        # never a silent downgrade.  M-02: the label is never the
        # bare "quorum" banned from outputs; a legacy stored
        # mode="quorum" maps to multi_admin on read.  ``simulated``
        # is set by the Kernel for labelled simulated profiles.
        self.simulated = False
        self.deployment_mode = "multi_admin"
        self.quorum_k = DEFAULT_QUORUM_K
        if store is not None:
            config = None
            try:
                config = store.load_kernel_config()
            except Exception:
                config = None
            if config is not None:
                if config.get("mode") in {"quorum", "multi_admin"}:
                    self.deployment_mode = "multi_admin"
                elif config.get("mode") == "single_operator":
                    self.deployment_mode = "single_operator"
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
                    no_peercred=data.get("no_peercred") is True,
                    os_uid_source=str(data.get("os_uid_source", "")),
                    founding_via=str(data.get("founding_via", "")),
                    key_alg=str(data.get("key_alg", "hmac-sha256")),
                    public_key=str(data.get("public_key", "")),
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
                if key_bytes and record.key_alg != "ed25519-sshsig" \
                        and record.id not in self.keyring.keys:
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
        if self._store is not None:
            # Wrapped persistence without raw key bytes leaving the
            # keyring (T6/A8: no public key export).  Ed25519
            # humans persist an empty wrapped value: only the
            # public key exists in the store (E17).
            if record.key_alg == "ed25519-sshsig":
                self._store.save_principal(
                    self._record_dict(record), b"")
                return
            self.keyring._persist_principal(
                self._store,
                self._record_dict(record))

    @staticmethod
    def _record_dict(record: PrincipalRecord) -> dict[str, Any]:
        return {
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
                    "no_peercred": record.no_peercred,
                    "os_uid_source": record.os_uid_source,
            "founding_via": record.founding_via,
            "key_alg": record.key_alg,
            "public_key": record.public_key,
        }

    def _add(self, identity: Identity, *, controller: str, org_id: str,
             roles: frozenset[str], key_bytes: bytes | None,
             trust: str = "enrolled",
             enrollment_root: tuple[str, ...] = (),
             os_uid: int | None = None,
             no_peercred: bool = False,
             os_uid_source: str = "",
             founding_via: str = "",
             key_alg: str = "hmac-sha256",
             public_key: str = "") -> PrincipalRecord:
        if trust not in {"enrolled", "simulated", "simulated_legacy"}:
            raise IdentityError(f"unknown principal trust label: {trust!r}")
        with self._lock:
            # U2 namespace first: enrolling an existing name under
            # another kind refuses naming the existing kind, even
            # when that name is also an active principal.
            self.identities.check(identity.id, identity.kind)
            existing = self.records.get(identity.id)
            if existing is not None and existing.status == "active":
                raise IdentityError(
                    f"principal already enrolled: {identity.id}")
            if key_alg not in {"hmac-sha256", "ed25519-sshsig"}:
                raise IdentityError(f"unknown key_alg: {key_alg!r}")
            if key_alg == "ed25519-sshsig":
                if len(public_key) != 64:
                    raise IdentityError(
                        "ed25519 public_key must be 32 bytes hex")
                bytes.fromhex(public_key)
                if key_bytes:
                    raise IdentityError(
                        "ed25519 principal must not carry a secret")
            elif key_bytes is not None and len(key_bytes) < 32:
                raise IdentityError(
                    "principal HMAC key must be at least 32 bytes")
            self.identities.claim(
                identity.id, identity.kind, source="principal")
            if key_alg == "ed25519-sshsig":
                pass  # public key only; nothing secret to import
            elif key_bytes is not None:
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
                os_uid=os_uid, no_peercred=bool(no_peercred),
                os_uid_source=os_uid_source,
                founding_via=founding_via,
                key_alg=key_alg, public_key=public_key,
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

    # -- deployment mode + independence (T8/U4) ------------------------
    def founding_admins(self) -> list[PrincipalRecord]:
        """Active enrolled human admins whose root is themselves."""
        return [
            record for record in self.records.values()
            if record.status == "active"
            and record.trust == "enrolled"
            and record.kind in {"human", "user"}
            and "admin" in record.roles
            and tuple(record.enrollment_root) == (record.id,)]

    def _quorum_os_separated(self) -> bool:
        """U4: founding separation proven by OS uids, not declared.

        Every founding admin must have arrived by a separate
        ritual (first founder at init, later founders by their own
        ``admin join`` over the socket -- never a second key in
        the same init command) with an OS-proven uid, and at
        least quorum_k distinct proven uids must be present.
        Legacy founding rows (no provenance) stay declared.
        """
        founding = self.founding_admins()
        if len(founding) < self.quorum_k:
            return False
        proven_uids = set()
        for record in founding:
            if record.founding_via not in {"init", "admin_join"}:
                return False
            if record.os_uid is None \
                    or record.os_uid_source not in PROVEN_OS_UID_SOURCES:
                return False
            proven_uids.add(record.os_uid)
        return len(proven_uids) >= self.quorum_k

    def approval_independence(self) -> str:
        """U4 independence grade carried by every approval.

        One of simulated | single_operator | quorum_declared |
        quorum_os_separated; the bare quorum label is gone from
        every output.  deployment_mode remains the internal
        enrollment rule (quorum k-of-n vs single_operator); the
        grade names only the separation actually proven.
        """
        if self.simulated:
            return "simulated"
        if self.deployment_mode == "single_operator":
            return "single_operator"
        return ("quorum_os_separated" if self._quorum_os_separated()
                else "quorum_declared")

    def sod_warning_ar(self) -> str | None:
        if self.simulated:
            return None
        grade = self.approval_independence()
        if grade == "single_operator":
            return SINGLE_OPERATOR_WARNING_AR
        if grade == "quorum_declared":
            return QUORUM_DECLARED_WARNING_AR
        return None

    def wrappers_without_peercred(self) -> list[str]:
        """U5: active wrappers with no registered os_uid.

        Declared --no-peercred exceptions and legacy wrappers
        enrolled before U5 alike: both lack the SO_PEERCRED
        layer, so status and the gate name them instead of
        letting the layer fall away silently.
        """
        return sorted(
            record.id for record in self.records.values()
            if record.status == "active"
            and is_wrapper_principal(record.id)
            and record.os_uid is None)

    def _set_deployment_mode(self, *, mode: str, quorum_k: int,
                             declared_by: str) -> None:
        self.deployment_mode = mode
        self.quorum_k = quorum_k
        if self._store is not None:
            self._store.save_kernel_config({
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
                           os_uid_source: str = "",
                           ) -> PrincipalRecord:
        """Create the first admin exactly once (``uao init``).

        A simulated/simulated-legacy bootstrap pair does not block a
        real first admin (T6 migration): only an enrolled human does.

        T8: init declares the deployment mode.  Default is quorum
        (k=2): sensitive-role enrollment then needs k independent
        admin envelopes.  U4: founding admins supplied in this
        same command (``founding_admins``) are one ritual however
        many keys it carried, so the grade stays
        ``quorum_declared`` with its warning; proven separation
        needs the later founders to join by their own
        ``uao admin join`` ritual from a different OS user.
        ``single_operator=True`` is the declared alternative: one
        operator, labelled in status/inbox/release-check and on
        every approval.  There is no silent k=1.  ``os_uid`` for
        the first founder counts as proven only when
        ``os_uid_source`` is ``init_process`` (the kernel init
        process itself ran as that uid); an asserted uid is
        recorded as declared and proves nothing.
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
                          else "multi_admin"),
                    quorum_k=quorum_k, declared_by=principal_id)
            record = self._add(
                Identity(id=principal_id, kind=kind), controller=controller,
                # T1: the first admin is the owner (RPC owner role:
                # root grants, actor bindings); admin alone is the
                # enrollment role.
                org_id="", roles=frozenset(roles) | {"admin", "owner"},
                key_bytes=key_bytes, trust=trust,
                enrollment_root=(principal_id,), os_uid=os_uid,
                os_uid_source=(os_uid_source if os_uid is not None
                               and os_uid_source else
                               "declared" if os_uid is not None
                               else ""),
                founding_via="init")
            for extra in founding:
                extra_id = str(extra["id"])
                self._add(
                    Identity(id=extra_id,
                             kind=str(extra.get("kind", "human"))),
                    controller=str(extra["controller"]), org_id="",
                    roles=frozenset({"admin", "owner"}),
                    key_bytes=bytes(extra["key_bytes"]), trust=trust,
                    enrollment_root=(extra_id,),
                    # U4: same init command = one ritual; no uid
                    # is proven for this founder, whatever the
                    # command asserted.
                    founding_via="init_founding_admin")
            return record

    def enroll(self, *, envelope: dict[str, Any], principal_id: str,
               kind: str, controller: str, key_bytes: bytes,
               roles: frozenset[str] = frozenset(),
               org_id: str = "", trust: str = "enrolled",
               envelopes: Any = None,
               os_uid: int | None = None,
               no_peercred: bool = False,
               key_alg: str = "hmac-sha256",
               public_key: str = "") -> PrincipalRecord:
        """Enroll a principal with signed admin envelope(s) (Q2/T8).

        Non-sensitive roles take one admin envelope.  Sensitive
        roles take a quorum of k independent admins (default k=2),
        each envelope binding the same enrollment fields including
        the roles, unless the deployment was declared
        single_operator at init (labelled everywhere) or the
        enrollment is a labelled simulated one.

        U5: a wrapper principal (``runtime:*``/``cli:*``) on a
        non-simulated kernel requires a registered ``os_uid`` or
        a declared ``no_peercred`` exception; both are bound by
        the enrollment envelope(s).  Declared wrappers surface in
        status/gate as yellow, never silently.
        """
        if os_uid is not None and (
                isinstance(os_uid, bool)
                or not isinstance(os_uid, int) or os_uid < 0):
            raise IdentityError(
                "os_uid must be a non-negative integer OS uid")
        if no_peercred and os_uid is not None:
            raise IdentityError(
                "no_peercred and os_uid are contradictory: register "
                "the wrapper os_uid for SO_PEERCRED, or declare "
                "--no-peercred, not both")
        if trust != "simulated" and not self.simulated \
                and is_wrapper_principal(principal_id) \
                and os_uid is None and not no_peercred:
            raise IdentityError(
                f"wrapper principal {principal_id!r} enrollment "
                "requires os_uid (registered for SO_PEERCRED, "
                "--os-uid) or a declared --no-peercred exception "
                "bound by the enrollment envelope; the peercred "
                "layer does not fall away silently (U5)")
        # P7/E16 migration rule: once any human is enrolled with
        # Ed25519, this deployment has migrated and a new human
        # HMAC enrollment in production refuses.  Simulated
        # enrollment is labelled simulated and exempt.  Legacy
        # HMAC humans before migration stay until rotated and
        # turn status/release yellow (human_key_algs).
        if (kind in {"human", "user"} and key_alg == "hmac-sha256"
                and trust != "simulated" and not self.simulated
                and any(record.kind in {"human", "user"}
                        and record.key_alg == "ed25519-sshsig"
                        and record.status == "active"
                        for record in self.records.values())):
            raise IdentityError(
                "human HMAC enrollment refused in production "
                "after Ed25519 migration (E16); enroll with "
                "--ssh-pubkey (ed25519-sshsig) instead")
        if key_alg == "ed25519-sshsig":
            # Q7 (X6): small-order / non-canonical public keys
            # refuse at enrollment in the kernel too, not only
            # where a .pub file is parsed.
            from .ed25519_verify import (
                SignatureError, validate_public_key)
            try:
                validate_public_key(bytes.fromhex(public_key))
            except (SignatureError, ValueError) as exc:
                raise IdentityError(str(exc)) from None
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
                "key_fingerprint": (
                    key_fingerprint(bytes.fromhex(public_key))
                    if key_alg == "ed25519-sshsig"
                    else key_fingerprint(key_bytes)),
            }
            for field_name, value in expected.items():
                if payload.get(field_name) != value:
                    raise IdentityError(
                        f"enrollment envelope does not bind {field_name}")
            if payload.get("os_uid") != os_uid:
                raise IdentityError(
                    "enrollment envelope does not bind os_uid")
            if bool(payload.get("no_peercred", False)) \
                    != bool(no_peercred):
                raise IdentityError(
                    "enrollment envelope does not bind no_peercred")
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
            org_id=org_id, roles=roles,
            key_bytes=(None if key_alg == "ed25519-sshsig"
                       else key_bytes),
            trust=trust,
            enrollment_root=tuple(sorted(
                signer.id for signer in signers)),
            os_uid=os_uid, no_peercred=bool(no_peercred),
            os_uid_source="declared" if os_uid is not None else "",
            key_alg=key_alg, public_key=public_key)

    def join_founding_admin(
            self, *, envelope: dict[str, Any], principal_id: str,
            kind: str, controller: str, key_bytes: bytes,
            peer_uid: int | None) -> PrincipalRecord:
        """Second founder joins by their own ritual (U4).

        The joiner is not enrolled yet, so there is no admin
        envelope and no ``--by``: they present a key they
        generated, prove possession with a self-signed
        ``admin_join`` envelope binding id/kind/controller/key
        fingerprint, and the kernel records ``os_uid`` from
        SO_PEERCRED on the socket (``peer_uid``), never from the
        payload.  Joining is open only while the founding quorum
        is incomplete in a quorum-mode, non-simulated deployment;
        once k founding admins exist, further admins enroll by
        quorum envelope like everyone else.  Socket access during
        the founding window is therefore part of the ritual: the
        operator controls who can reach the kernel socket until
        the quorum is complete.
        """
        if self.simulated:
            raise IdentityError(
                "admin join is a non-simulated founding ritual; a "
                "simulated kernel has no founding quorum to prove")
        if self.deployment_mode == "single_operator":
            raise IdentityError(
                "admin join refused: this deployment was declared "
                "single_operator at init; founding a quorum is a "
                "new init, not a silent upgrade")
        if kind not in {"human", "user"}:
            raise IdentityError(
                "founding admin joining must be a human/user")
        if not controller.strip():
            raise IdentityError(
                "joining founding admin controller is required")
        if peer_uid is None or isinstance(peer_uid, bool) \
                or not isinstance(peer_uid, int) or peer_uid < 0:
            raise IdentityError(
                "admin join requires SO_PEERCRED: the kernel "
                "records the joiner os_uid from the socket peer, "
                "and peercred is unavailable on this transport; "
                "refusing rather than recording an asserted uid")
        with self._lock:
            founding = self.founding_admins()
            if not founding:
                raise IdentityError(
                    "admin join refused: no first founder exists "
                    "yet; run 'uao init' first")
            if len(founding) >= self.quorum_k:
                raise IdentityError(
                    "admin join refused: the founding quorum is "
                    f"already complete ({len(founding)} founding "
                    f"admins, k={self.quorum_k}); further admins "
                    "enroll by quorum envelope")
            existing = self.records.get(principal_id)
            if existing is not None and existing.status == "active":
                raise IdentityError(
                    f"principal already enrolled: {principal_id}")
            # Proof of possession: the self-signed envelope must
            # verify under the very key being enrolled and bind
            # every field of the join.
            if not isinstance(envelope, dict) \
                    or envelope.get("signer_id") != principal_id \
                    or envelope.get("signer_kind") != kind:
                raise IdentityError(
                    "admin join envelope must be signed by the "
                    "joining founder themselves")
            keyring = IdentityKeyring()
            identity = Identity(id=principal_id, kind=kind)
            keyring.load_signing_key(identity, key_bytes)
            try:
                payload = keyring.verify(
                    envelope, purpose="admin_join",
                    consume_nonce=False)
            except IdentityError as exc:
                raise IdentityError(
                    f"admin join envelope rejected: {exc}") from None
            expected = {
                "principal_id": principal_id, "kind": kind,
                "controller": controller,
                "key_fingerprint": key_fingerprint(key_bytes),
            }
            for field_name, value in expected.items():
                if payload.get(field_name) != value:
                    raise IdentityError(
                        f"admin join envelope does not bind "
                        f"{field_name}")
            return self._add(
                identity, controller=controller, org_id="",
                roles=frozenset({"admin", "owner"}),
                key_bytes=key_bytes, trust="enrolled",
                enrollment_root=(principal_id,), os_uid=peer_uid,
                os_uid_source="peercred", founding_via="admin_join")

    def revoke(self, principal_id: str) -> None:
        with self._lock:
            record = self.records.get(principal_id)
            if record is None:
                raise IdentityError(f"unknown principal: {principal_id}")
            if principal_id in self.keyring.keys:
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
                    if self._store is not None and not getattr(
                            self._store, "read_only", False):
                        self._persist(legacy)
                    self.records[record.id] = legacy
                    marked.append(record.id)
        return marked

    def human_key_algs(self) -> dict[str, int]:
        """Active enrolled humans per key algorithm (P7)."""
        counts: dict[str, int] = {}
        for record in self.records.values():
            if (record.status == "active"
                    and record.kind in {"human", "user"}
                    and record.trust == "enrolled"):
                counts[record.key_alg] = \
                    counts.get(record.key_alg, 0) + 1
        return counts

    def rotate_to_ed25519(self, *, envelope: dict[str, Any],
                          principal_id: str,
                          public_key: str) -> PrincipalRecord:
        """Rotate a human from HMAC to Ed25519 (P7 migration).

        Authorized by the human's own current envelope binding
        the new public key fingerprint; the HMAC secret is then
        erased from the keyring and the store row rewrites with
        an empty wrapped value.
        """
        record = self.records.get(principal_id)
        if record is None or record.status != "active":
            raise IdentityError(f"unknown principal: {principal_id}")
        if record.kind not in {"human", "user"}:
            raise IdentityError("only humans rotate to Ed25519")
        signer, payload = self.verify(
            envelope, purpose="identity_rotate")
        if signer.id != principal_id:
            raise IdentityError(
                "rotation envelope must be the human's own")
        if payload.get("principal_id") != principal_id or \
                payload.get("public_key") != public_key:
            raise IdentityError(
                "rotation envelope does not bind the new public key")
        if len(public_key) != 64:
            raise IdentityError(
                "ed25519 public_key must be 32 bytes hex")
        from .ed25519_verify import (
            SignatureError, validate_public_key)
        try:
            validate_public_key(bytes.fromhex(public_key))
        except (SignatureError, ValueError) as exc:
            raise IdentityError(str(exc)) from None
        with self._lock:
            rotated = PrincipalRecord(**{
                **record.__dict__,
                "key_alg": "ed25519-sshsig",
                "public_key": public_key})
            self._persist(rotated)
            self.records[principal_id] = rotated
            self.keyring.keys.pop(principal_id, None)
            return rotated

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
        if record.key_alg == "ed25519-sshsig":
            payload = self._verify_sshsig_envelope(
                record, envelope, purpose=purpose,
                different_from=different_from,
                consume_nonce=consume_nonce)
        else:
            if envelope.get("algorithm") == "ed25519-sshsig":
                raise IdentityError(
                    "signer is not enrolled with ed25519-sshsig")
            payload = self.keyring.verify(
                envelope, purpose=purpose,
                different_from=different_from,
                consume_nonce=consume_nonce)
        if record.kind != str(envelope.get("signer_kind", "")):
            raise IdentityError("signer kind does not match registry")
        return record, payload

    def _verify_sshsig_envelope(self, record, envelope, *,
                                purpose, different_from,
                                consume_nonce):
        """P7: verify a human SSHSIG envelope with public key only.

        Namespace is ``uao-<purpose>`` exactly (E14); the signed
        message is the canonical unsigned envelope, recomputed
        here (I-BIND/I-PROV), never taken from the carrier.
        """
        from datetime import datetime, timedelta, timezone

        from .ed25519_verify import SignatureError, verify_sshsig

        if envelope.get("kind") != "uao-signed-envelope" or \
                envelope.get("algorithm") != "ed25519-sshsig":
            raise IdentityError("unsupported signed envelope")
        if envelope.get("purpose") != purpose:
            raise IdentityError("signed envelope purpose mismatch")
        if different_from and record.id == different_from:
            raise IdentityError(
                "separation of duties: signer must differ from "
                "requester")
        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            raise IdentityError("signed envelope is malformed")
        if digest(payload) != envelope.get("payload_digest"):
            raise IdentityError(
                "signed envelope payload digest mismatch")
        try:
            issued_at = datetime.fromisoformat(
                str(envelope["issued_at"]).replace("Z", "+00:00"))
            expires_at = datetime.fromisoformat(
                str(envelope["expires_at"]).replace("Z", "+00:00"))
            nonce = envelope["nonce"]
            signature = envelope["signature"]
        except Exception as exc:
            raise IdentityError(
                "signed envelope is malformed") from exc
        now = datetime.now(timezone.utc)
        duration = (expires_at - issued_at).total_seconds()
        if (issued_at.tzinfo is None or expires_at.tzinfo is None
                or duration <= 0 or duration > (
                    31 * 24 * 3600 if purpose == "plan_approve"
                    else 3600)
                or issued_at > now + timedelta(seconds=60)
                or now >= expires_at
                or not isinstance(nonce, str)
                or not 8 <= len(nonce) <= 256
                or not isinstance(signature, str)):
            raise IdentityError(
                "signed envelope expired or has an invalid lifetime")
        unsigned = {k: v for k, v in envelope.items()
                    if k != "signature"}
        try:
            verify_sshsig(
                bytes.fromhex(record.public_key),
                namespace=f"uao-{purpose}",
                message=canonical_json(unsigned).encode("utf-8"),
                armored=signature)
        except SignatureError as exc:
            raise IdentityError(str(exc)) from exc
        if consume_nonce:
            nonce_id = f"{record.id}:{purpose}:{nonce}"
            with self._lock:
                if nonce_id in self.keyring._seen_nonces:
                    raise IdentityError(
                        "signed envelope replay detected")
                if self._store is not None:
                    try:
                        self._store.insert_record("signed_nonces", {
                            "id": nonce_id,
                            "signer_id": record.id,
                            "purpose": purpose,
                            "expires_at": envelope["expires_at"],
                            "consumed_at": now.isoformat()})
                    except Exception as exc:
                        # Only a duplicate nonce row is a replay;
                        # any other insert failure (planted
                        # generated column / CHECK, disk fault)
                        # is a storage fault, not a replay (S-01).
                        raise IdentityError(
                            "signed envelope replay detected"
                            if "record already exists" in str(exc)
                            else "signed envelope nonce could not "
                            "be recorded (storage fault or tamper): "
                            f"{exc}") from exc
                self.keyring._seen_nonces.add(nonce_id)
        return dict(payload)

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
