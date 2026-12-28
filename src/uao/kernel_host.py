"""Kernel-side composition root (Q5): builds the hosted system inside
the kernel process and dispatches signed client messages to it.

This module is kernel-side only.  Client files (orchestrator,
service, workers, cluster, cli) must never import it; they use
kernel.client.KernelClient.  Handlers, adapters, secrets, and
authority tables are constructed here, inside the kernel process,
from the verified signed bootstrap set and ENABLED components.  A
client never passes a callable.

InProcessKernelClient is the explicitly simulated development/test
arrangement with the same message interface; production entry points
launch a kernel subprocess instead (UAO_IN_PROCESS_KERNEL=1 opts back
in with a warning and fails release-check).

Round 3 (who is speaking): every message is authorised by the
signing principal's RPC role from the kernel's MAC-signed registry
(``RPC_ROLES`` below), never by a role or identity asserted in the
payload.  Actors are references (``actor_id``) resolved through
MAC-signed actor bindings to the signer; root grants require a
human owner's envelope over the digest of every grant field; and
external callers cannot append audit events -- ``audit_note`` writes
only ``external.*`` events with the signer as actor.  Context packs
belong to the kernel (T3): an owner registers them by envelope over
the context digest and ``execute`` carries ``context_id`` only --
an inline context is refused and the grant's ``context_pack_id``
must match it.  Sensitive-role enrollment needs a quorum of
independent admins or a declared single_operator deployment (T8),
labelled in status/inbox and on every approval.  Simulated kernels
keep labelled simulated shortcuts (wrapper auto-enrollment,
simulated actor bindings, simulated root-grant issuer, simulated
context registration); a non-simulated kernel has none of them.
Dispatch is per-profile (T9): ``DISPATCH_TABLES[profile]`` fixes the
messages and the exact fields each message may carry
(additionalProperties: false); the simulated ``approver`` dict and
simulated root-grant ``issuer`` fields do not exist in
non-simulated tables, so they refuse as unknown fields, not by a
runtime condition.  Non-simulated profiles build only inside the
kernel process (a marker server.py sets at startup, T9/A11);
in-process use is labelled ``in_process (dev)``.  Round 4 U3 (task
state is kernel-owned): ``records_load``/``record_save`` exist only
in simulated profile tables; on non-simulated profiles plan/task
state moves through ``plan_save``/``orchestration_load``/
``task_transition``/``attempt_result``, a ``succeeded`` transition
requires a matching succeeded attempt in the kernel ledger, and
orchestration records are kernel-MAC'd in the store.  Round 4 U6
(the carrier is not the speaker): ``execute``/``approval_request``/
``action_digest`` speaking as an actor require a short-lived actor
session opened by proof from above -- the human's own envelope for
a human actor, the owner's plan envelope for a machine actor, or a
parent session narrowed to a descendant grant -- never minted by
the runtime wrapper that carries the request; the session key is
shown once, stored only wrapped under an ephemeral kernel wrapping
key with a record MAC, and each request carries an HMAC under it.
Simulated kernels keep a labelled simulated session proof that
exists only in simulated dispatch tables.  Round 4 U5/U4:
wrapper enrollment requires a registered os_uid or a declared
no_peercred exception (named in status.wrappers_without_peercred),
approval_independence is graded simulated | single_operator |
quorum_declared | quorum_os_separated (never a bare quorum), and
``admin_join`` is the second founder's own socket ritual with
the joiner os_uid taken from SO_PEERCRED.  The declared
trust model (round 5 P7) is
``kernel_trusted_for_execution_humans_ed25519``: humans sign
Ed25519/SSHSIG outside the machine, the kernel holds only public
keys and cannot forge a human signature; it remains trusted for
execution, stated in status and SECURITY.md, never hidden.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import secrets
import threading
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .canonical import digest
from .catalog import spec_to_record
from .errors import (
    AuthorizationError, IdentityError, NoOwnerEnrolled, ValidationError,
)
from .gateway import Evidence
from .kernel import Kernel
from .kernel.bootstrap import activate_components, ensure_bootstrap
from .models import (
    Component, ComponentKind, ContextPack, Identity, LifecycleState,
    Operation, SideEffect, grant_terms_digest, plan_approval_fields,
    plan_approval_fields_digest, plan_definition_digest,
    plan_task_idempotency_key,
    root_grant_fields, root_grant_fields_digest, utcnow,
)
from .registry import CapabilityRegistry
from .storage import SQLiteStore

def _computed_trust(kernel: Any) -> dict[str, Any]:
    """Q4/Q3 status facts computed from the registry."""
    from .human_signer import HMAC_ONLY_PURPOSES
    from .trust_model import compute_trust_model
    computed = compute_trust_model(
        kernel.principals.human_key_algs())
    return {
        "trust_model": computed["trust_model"],
        "trust_model_detail": computed["trust_model_detail"]
        + " Run the kernel as a dedicated OS user holding "
        "the kernel key outside the state directory "
        "(docs/DEPLOYMENT_KERNEL.md).",
        "trust_model_color": computed["trust_model_color"],
        "hmac_humans": computed["hmac_humans"],
        "ed25519_humans": computed["ed25519_humans"],
        "hmac_only_purposes": list(HMAC_ONLY_PURPOSES),
    }


def _authority_fields_unattacked() -> list[str]:
    """Q5 STOP list from the authority table (pending rows)."""
    from .kernel.authority_table import AUTHORITY_FIELDS_UNATTACKED
    return list(AUTHORITY_FIELDS_UNATTACKED)

PROFILES = ("bare", "demo", "universal-service", "universal-reference")
_RECORD_TABLES = {"orchestration_plans", "orchestration_tasks",
                  "capability_health"}

# T1: message -> RPC roles allowed to send it.  The role is read
# from the signing principal's MAC-signed registry record, never
# from the message.  Relay messages (approve/reject/reconcile/
# inbox_stage) may be transported by a runtime wrapper because the
# authority is the inner signed envelope, which the kernel verifies
# against its registry; transport alone grants nothing.  Root-grant
# issuance is owner-only even with a valid envelope (A4), enrollment
# and revocation are admin-only, actor binding is owner/admin (the
# envelope decides owner-vs-self), and execution is runtime-only.
RPC_ROLES: dict[str, frozenset[str]] = {
    "status": frozenset(
        {"runtime", "owner", "admin", "approver", "observer"}),
    "execute": frozenset({"runtime"}),
    "approve": frozenset({"approver", "runtime"}),
    "reject": frozenset({"approver", "runtime"}),
    "reconcile": frozenset({"runtime", "approver", "admin", "owner"}),
    "approval_request": frozenset({"runtime"}),
    "approvals": frozenset(
        {"runtime", "approver", "admin", "owner", "observer"}),
    "action_digest": frozenset({"runtime"}),
    "has_attempt": frozenset({"runtime"}),
    "grant_issue_root": frozenset({"owner"}),
    "context_register": frozenset({"owner"}),
    "grant_issue_child": frozenset({"runtime"}),
    "grant_status": frozenset(
        {"runtime", "owner", "admin", "observer"}),
    "audit_note": frozenset(
        {"runtime", "owner", "admin", "approver", "observer"}),
    "catalog": frozenset(
        {"runtime", "owner", "admin", "approver", "observer"}),
    "outcome_record": frozenset({"runtime"}),
    "human_tasks": frozenset({"runtime", "admin", "owner", "observer"}),
    # U3: kernel-owned orchestration state (runtime transport; the
    # kernel validates attempts/objects before any transition).
    "orchestration_load": frozenset({"runtime"}),
    # U6: the runtime wrapper transports the session proof and the
    # session MAC; it can neither mint a session nor speak as an
    # actor without one.
    "actor_session_open": frozenset({"runtime"}),
    "actor_session_close": frozenset({"runtime"}),
    "plan_save": frozenset({"runtime"}),
    "task_transition": frozenset({"runtime"}),
    # Round 5 P1: any wrapper may carry the owner's signed plan
    # approval document; authority is the inner owner envelope,
    # never the carrier.
    "plan_approval_register": frozenset(
        {"runtime", "owner", "admin"}),
    # Q6: carrier only; the owner envelope inside is authority.
    "plan_approval_revoke": frozenset(
        {"runtime", "owner", "admin"}),
    "attempt_result": frozenset({"runtime"}),
    "demo_info": frozenset({"runtime", "admin", "owner", "observer"}),
    "universal_info": frozenset(
        {"runtime", "admin", "owner", "observer"}),
    "enroll": frozenset({"admin"}),
    "identity_rotate": frozenset(
        {"runtime", "owner", "admin", "approver"}),
    "identity_rotate_attest": frozenset(
        {"runtime", "owner", "admin", "approver"}),
    # U4: admin_join's signer is unenrolled by definition; it is
    # dispatched before the RPC-role check, and the registry
    # founding-window + SO_PEERCRED conditions decide authority.
    "admin_join": frozenset(),
    "principal_revoke": frozenset({"admin"}),
    "actor_bind": frozenset({"owner", "admin", "approver"}),
    "actor_binding_revoke": frozenset({"owner", "admin", "approver"}),
    "identity_conflict_resolve": frozenset(
        {"owner", "admin", "approver"}),
    "inbox_scan": frozenset({"admin", "owner", "runtime"}),
    "inbox_stage": frozenset({"admin", "owner", "approver", "runtime"}),
    "inbox_status": frozenset(
        {"runtime", "owner", "admin", "approver", "observer"}),
}

# Actors a simulated kernel binds to its runtime wrappers at
# enrollment time (labelled simulated; non-simulated bindings are
# owner-envelope acts only).
_SIMULATED_ACTORS = (
    ("uao.demo-agent", "agent"),
    ("uao.orchestrator", "agent"),
    ("company.example-ops", "company"),
)

# U3: raw record RPC exists only on simulated profiles (labelled);
# a non-simulated dispatch table has no such message at all, so the
# runtime wrapper cannot write orchestration rows directly (V3).
_SIMULATED_RPC_ROLES: dict[str, frozenset[str]] = {
    "records_load": frozenset({"runtime"}),
    "record_save": frozenset({"runtime"}),
}

SIMULATED_PROFILES = frozenset({"demo", "universal-reference"})
NON_SIMULATED_PROFILES = frozenset({"bare", "universal-service"})

# Q4 (X3): trust_model is computed from the effective humans
# in the registry (uao.trust_model.compute_trust_model), never
# a constant here.  The round-5 constant claimed Ed25519
# humans even when every human was still HMAC.  Status also
# carries hmac_humans and the declared hmac_only_purposes
# STOP list from human_signer.

# T9: per-profile dispatch tables.  Each message lists the exact
# payload fields it may carry (additionalProperties: false); any
# other field refuses as "unknown field".  Simulated-only fields
# (approve.approver dict, grant_issue_root.issuer) exist only in
# simulated profile tables -- in a non-simulated profile the branch
# is absent from the table, not merely condition-guarded (A10).
_MESSAGE_FIELDS: dict[str, frozenset[str]] = {
    "status": frozenset(),
    "execute": frozenset({
        "actor", "actor_id", "context", "context_id", "grant_id",
        "component_id", "operation_id", "arguments", "resource",
        "idempotency_key", "approval_id", "budget_cost",
        "session_id", "session_mac",
        # Round 5 P3: plan-task binding.  For a plan task the
        # kernel derives the idempotency key itself; a carrier
        # key is refused there.
        "plan_id", "task_id", "task_phase", "attempt_no"}),
    "approve": frozenset({"approval_id", "envelope"}),
    "reject": frozenset({"approval_id", "envelope"}),
    "reconcile": frozenset({
        "case_id", "evidence", "resolution", "confirmed_result"}),
    # T2/T9: no requested_by field at all -- it is computed in
    # the kernel; sending it is an unknown field (A6).
    "approval_request": frozenset({
        "action_digest", "summary", "actor", "actor_id",
        "context_id", "grant_id", "session_id", "session_mac"}),
    "approvals": frozenset(),
    "action_digest": frozenset({
        "actor", "actor_id", "context", "context_id", "component_id",
        "operation_id", "resource", "arguments", "idempotency_key",
        "grant_id", "session_id", "session_mac"}),
    # U6 contract fields; parent_* is the narrowing derivation
    # proof, ttl_seconds is bounded by the kernel (default 900).
    # Round 5 P2/E11: the binding digest is named for what it
    # binds (actor/wrapper/context/grant), never the old plan-digest name;
    # the old field is unknown here.  plan_approval_id is the
    # fourth proof: a registered owner-signed approval document.
    "actor_session_open": frozenset({
        "actor_id", "bound_runtime_principal", "context_id",
        "grant_id", "session_binding_digest", "envelope",
        "ttl_seconds", "parent_session_id", "parent_session_mac",
        "plan_approval_id"}),
    "plan_approval_register": frozenset({"document"}),
    # Q6: owner-signed revocation of a plan approval document.
    "plan_approval_revoke": frozenset(
        {"plan_approval_id", "envelope"}),
    "actor_session_close": frozenset({"session_id", "session_mac"}),
    "has_attempt": frozenset({
        "actor", "actor_id", "operation_key", "idempotency_key"}),
    "grant_issue_root": frozenset({
        "subject", "operations", "resources", "scopes",
        "ttl_seconds", "max_calls", "depth_remaining",
        "context_pack_id", "budget_units", "allow_wildcard",
        "issuer_envelope"}),
    "context_register": frozenset({"fields", "envelope"}),
    "grant_issue_child": frozenset({
        "parent_grant_id", "subject", "operations", "resources",
        "scopes", "ttl_seconds", "max_calls", "budget_units",
        "context_pack_id"}),
    "grant_status": frozenset({"grant_id"}),
    "audit_note": frozenset({"event_type", "subject", "payload"}),
    "catalog": frozenset(),
    "outcome_record": frozenset({
        "operation_key", "success", "latency_ms", "error"}),
    "human_tasks": frozenset(),
    "orchestration_load": frozenset(),
    "plan_save": frozenset({"record"}),
    # U3 contract fields (plan/task/status + attempt evidence +
    # waiting objects) plus display-mirror fields the kernel
    # overwrites from the attempt ledger for succeeded/compensated.
    "task_transition": frozenset({
        "plan_id", "task_id", "status", "attempt_id",
        "result_digest", "actor_id", "operation_key",
        "idempotency_key", "human_task_id", "approval_id",
        "attempts", "selected_operation", "shortlist",
        "selection_reason", "result_trust", "result", "error",
        "context_id", "latency_ms", "compensation_attempt_id",
        "compensation_result_digest", "compensation_operation_key",
        "compensation_idempotency_key", "updated_at"}),
    "attempt_result": frozenset({
        "attempt_id", "actor_id", "operation_key",
        "idempotency_key"}),
    "demo_info": frozenset(),
    "universal_info": frozenset(),
    "enroll": frozenset({
        "envelope", "envelopes", "principal_id", "kind",
        "controller", "key_hex", "roles", "os_uid", "no_peercred",
        "key_alg", "public_key"}),
    "identity_rotate": frozenset({
        "envelope", "principal_id", "public_key"}),
    "identity_rotate_attest": frozenset({
        "envelope", "principal_id"}),
    # U4: no os_uid field exists here -- the kernel records the
    # joiner uid from SO_PEERCRED, so asserting one is an
    # unknown field.
    "admin_join": frozenset({
        "envelope", "principal_id", "kind", "controller",
        "key_hex"}),
    "principal_revoke": frozenset({"envelope", "principal_id"}),
    "actor_bind": frozenset({
        "envelope", "actor_id", "kind", "bound_runtime_principal",
        "org_id", "tenant_id", "deployment_id", "expires_at",
        "human_binding_max_hours"}),
    "actor_binding_revoke": frozenset({
        "envelope", "actor_id", "bound_runtime_principal"}),
    "identity_conflict_resolve": frozenset({
        "identity_id", "kind", "owner_envelope", "human_envelope"}),
    "inbox_scan": frozenset({"inbox", "submitted_by"}),
    # actor_identity is a claim checked against the signed gate
    # envelope signer in the pipeline, never trusted alone.
    "inbox_stage": frozenset({
        "stage", "component_id", "version", "actor_identity",
        "envelope", "second_actor", "second_envelope", "reason"}),
    "inbox_status": frozenset({"component_id", "version"}),
}
_SIMULATED_MESSAGE_FIELDS: dict[str, frozenset[str]] = {
    "records_load": frozenset({"table"}),
    "record_save": frozenset({"table", "record"}),
}
_SIMULATED_FIELD_EXTRAS: dict[str, frozenset[str]] = {
    "approve": frozenset({"approver"}),
    # Simulated-only, labelled: a non-simulated kernel refuses
    # this field as unknown and requires issuer_envelope (T4).
    "grant_issue_root": frozenset({"simulated_issuer"}),
    # U6 simulated-only session proof, labelled and audited as
    # simulated; absent from non-simulated tables, so the runtime
    # wrapper cannot mint a session there by asserting it (D12).
    "actor_session_open": frozenset({"simulated_proof"}),
}


def _dispatch_table(profile: str) -> dict[str, frozenset[str]]:
    table = dict(_MESSAGE_FIELDS)
    if profile == "bare":
        table.pop("demo_info")
        table.pop("universal_info")
    elif profile == "universal-service":
        table.pop("demo_info")
    elif profile == "demo":
        table.pop("universal_info")
    elif profile == "universal-reference":
        table.pop("demo_info")
    if profile in SIMULATED_PROFILES:
        table.update(_SIMULATED_MESSAGE_FIELDS)
        for message, extra in _SIMULATED_FIELD_EXTRAS.items():
            table[message] = table[message] | extra
    return table


DISPATCH_TABLES: dict[str, dict[str, frozenset[str]]] = {
    profile: _dispatch_table(profile) for profile in PROFILES
}

# T9/A11: set only by kernel/server.py at process startup (main()).
# Importing this module, or calling build_hosted_system from a
# client/test process, never sets it.
_KERNEL_PROCESS_MARKER = False


def mark_kernel_process() -> None:
    """Declare this process is the kernel process (server startup)."""
    global _KERNEL_PROCESS_MARKER
    _KERNEL_PROCESS_MARKER = True


def in_kernel_process() -> bool:
    return _KERNEL_PROCESS_MARKER


@dataclass
class HostedSystem:
    profile: str
    kernel: Kernel
    system: Any = None  # DemoSystem | UniversalSystem | None (bare)
    _store: SQLiteStore | None = None
    bootstrap_mode: str = "not_required"
    # T7: set by kernel/server.py (SO_PEERCRED on Linux); None
    # means no socket transport (in-process dev) -- status says so
    # instead of pretending peer credentials were checked.
    peercred_available: bool | None = None
    _lock: threading.RLock = field(default_factory=threading.RLock)
    # U3: orchestration records for store-less (simulated/in-memory)
    # kernels; with a store they live MAC-signed in SQLite instead.
    _orchestration_memory: dict[str, dict[str, dict[str, Any]]] = field(
        default_factory=lambda: {"plans": {}, "tasks": {}},
        repr=False)

    def __post_init__(self) -> None:
        # T6 invariant: status must never claim simulated=false
        # beside bootstrap_mode=simulated_local_init (the S5
        # contradiction).  The combination is unrepresentable.
        if (self.bootstrap_mode == "simulated_local_init"
                and not self.kernel.simulated):
            raise IdentityError(
                "contradictory bootstrap state: simulated_local_init "
                "on a non-simulated kernel; a real owner must enroll "
                "via 'uao init'")

    @property
    def registry(self) -> CapabilityRegistry:
        return self.kernel.registry

    @property
    def catalog(self) -> Any:
        return getattr(self.system, "catalog", None)

    def close(self) -> None:
        if self.system is not None:
            self.system.close()
        elif self._store is not None:
            self._store.close()


def build_hosted_system(state_path: str | Path | None, *,
                        profile: str = "bare",
                        store: SQLiteStore | None = None,
                        kernel_key_file: str | Path | None = None,
                        ) -> HostedSystem:
    if profile not in PROFILES:
        raise ValidationError(f"unknown kernel profile: {profile!r}")
    if profile in NON_SIMULATED_PROFILES and not in_kernel_process():
        # T9/A11: non-simulated profiles build only inside the
        # kernel process (marker set by kernel/server.py at
        # startup).  Building one in the caller's process would
        # hand the caller the handlers and authority tables.
        raise AuthorizationError(
            f"profile {profile!r} is non-simulated and builds only "
            "inside the kernel process; refusing in-process build "
            "in the caller's process (launch via connect_or_launch_"
            "kernel / 'uao serve-kernel', or use a simulated "
            "profile for development)")
    if store is None and state_path is not None:
        store = SQLiteStore(
            state_path, kernel_key_file=kernel_key_file)
    if profile == "demo":
        from .demo import build_demo_system
        system = build_demo_system(store=store)
        return HostedSystem(profile, system.kernel, system, store,
                            system.bootstrap_mode)
    if profile in {"universal-service", "universal-reference"}:
        from .scenarios import build_universal_system
        mode = "service" if profile == "universal-service" else "reference_scenario"
        system = build_universal_system(store=store, mode=mode)
        return HostedSystem(profile, system.kernel, system, store,
                            system.bootstrap_mode)
    kernel = Kernel(store, simulated=False)
    # Bare profile (inbox/approve/reconcile/init): no embedded
    # components, so no bootstrap activation.  Serving bare still
    # requires an enrolled owner and an enrolled wrapper principal;
    # building it here is what 'uao init' uses to create that owner.
    return HostedSystem(profile, kernel, None, store, "not_required")


def _simulated_wrapper_roles(principal_id: str) -> frozenset[str]:
    if principal_id.startswith("runtime:"):
        return frozenset({"runtime"})
    if principal_id.startswith("cli:"):
        return frozenset({"admin"})
    return frozenset({"observer"})


def _register_simulated_wrapper(host: HostedSystem, *,
                                principal_id: str,
                                principal_kind: str = "system",
                                key_bytes: bytes | None = None) -> Any:
    """Simulated-kernel-only wrapper enrollment (labelled, audited).

    Never called on a non-simulated kernel: there, an admin enrolls
    each wrapper principal with a signed envelope (T1/A14).
    """
    principals = host.kernel.principals
    existing = principals.get(principal_id)
    if existing is None:
        existing = principals.register(
            Identity(id=principal_id, kind=principal_kind),
            controller="simulated-wrapper",
            roles=_simulated_wrapper_roles(principal_id),
            key_bytes=key_bytes, trust="simulated")
        host.kernel.audit.append(
            "principal.enrolled_simulated_wrapper", actor="kernel",
            subject=principal_id,
            payload={"roles": sorted(existing.roles),
                     "note": "simulated kernel only; a non-simulated "
                             "profile requires admin enrollment"})
    if "runtime" in existing.roles:
        bindings = getattr(host.kernel, "actor_bindings", None)
        if bindings is not None:
            for actor_id, kind in _SIMULATED_ACTORS:
                bindings.bind_simulated(
                    actor_id=actor_id, kind=kind,
                    bound_runtime_principal=principal_id,
                    created_by="simulated-kernel")
    return existing


def enroll_wrapper_principal(host: HostedSystem, *, principal_id: str,
                             key_bytes: bytes | None = None,
                             principal_kind: str = "system",
                             ssh_public_key_hex: str | None = None,
                             ) -> None:
    """Verify the launching principal (T1/Q3).

    Non-simulated profiles: the principal must already be
    enrolled by an admin envelope and the presented key must
    match its registered key_alg -- HMAC bytes for an HMAC
    wrapper/human, the registered Ed25519 public key for a
    rotated human launching with their SSH key file; nothing
    is auto-enrolled and no key is invented.  Simulated
    profiles keep their labelled simulated wrapper enrollment
    (HMAC only).
    """
    principals = host.kernel.principals
    if not principals.records and host.profile != "bare":
        # Simulated profiles initialise their labelled pair here;
        # universal-service raises NoOwnerEnrolled.
        _components, host.bootstrap_mode = ensure_bootstrap(host.kernel)
    existing = principals.get(principal_id)
    if existing is not None:
        if existing.status != "active":
            raise IdentityError(
                f"wrapper principal {principal_id!r} is not active")
        if ssh_public_key_hex is not None:
            if existing.key_alg != "ed25519-sshsig" or \
                    existing.public_key != ssh_public_key_hex:
                raise IdentityError(
                    f"SSH key does not match the enrolled "
                    f"principal {principal_id!r} (registered "
                    f"key_alg={existing.key_alg}); the launching "
                    "key must be the registered Ed25519 key")
            return
        if existing.key_alg == "ed25519-sshsig":
            raise IdentityError(
                f"principal {principal_id!r} is registered "
                "ed25519-sshsig; launch with their SSH key file, "
                "not raw HMAC key bytes")
        if key_bytes is None or not principals.keyring.key_matches(
                principal_id, key_bytes):
            raise IdentityError(
                f"wrapper key does not match the enrolled principal "
                f"{principal_id!r}")
        return
    if ssh_public_key_hex is not None and host.kernel.simulated:
        raise IdentityError(
            "simulated wrapper principals sign HMAC only; an SSH "
            "launching key belongs to an enrolled Ed25519 human "
            "on a non-simulated profile")
    if host.kernel.simulated:
        _register_simulated_wrapper(
            host, principal_id=principal_id,
            principal_kind=principal_kind, key_bytes=key_bytes)
        return
    if not principals.has_real_owner():
        raise NoOwnerEnrolled(
            "NoOwnerEnrolled: no enrolled owner on a non-simulated "
            "profile; run 'uao init' with a key you generated, enroll "
            "an approver, and sign bootstrap with 'uao bootstrap "
            "sign --key-file'")
    raise IdentityError(
        f"wrapper principal {principal_id!r} is not enrolled; enroll "
        f"it with an admin envelope first: 'uao principal enroll "
        f"--id {principal_id} --kind {principal_kind} --controller "
        f"<controller> --roles runtime --key-file <0600 key file> "
        "--by <admin> --by-key <admin key file>'. No wrapper is "
        "auto-enrolled on a non-simulated profile")


def _signer_record(host: HostedSystem, principal_id: str) -> Any:
    """The signer's registry record; simulated wrappers auto-enroll."""
    record = host.kernel.principals.get(principal_id)
    if record is None and host.kernel.simulated:
        record = _register_simulated_wrapper(
            host, principal_id=principal_id)
    if record is None or record.status != "active":
        raise IdentityError(
            f"unknown principal: {principal_id!r} is not an enrolled "
            "active principal; enroll the wrapper with an admin "
            "envelope (no automatic enrollment on a non-simulated "
            "profile)")
    return record


def _check_rpc_role(host: HostedSystem, principal_id: str,
                    message: str) -> Any:
    """T1: the message must belong to the signer's RPC role."""
    allowed = RPC_ROLES.get(message) or _SIMULATED_RPC_ROLES.get(message)
    if allowed is None:
        raise ValidationError(f"unknown kernel message: {message!r}")
    record = _signer_record(host, principal_id)
    if message in {"actor_bind", "actor_binding_revoke",
                   "identity_conflict_resolve"} \
            and record.kind in {"human", "user"}:
        # U1/U2: any registered human may transport these; the
        # inner envelope (self-consent, owner, concerned human)
        # is the authority the kernel verifies, never the role.
        return record
    if not (allowed & set(record.roles)):
        # Simulated root-grant issuance is the labelled simulated
        # shortcut (simulated issuer, audited as such); it exists
        # only where kernel.simulated is True.
        if not (host.kernel.simulated
                and message in {"grant_issue_root", "context_register"}
                and "runtime" in record.roles):
            raise AuthorizationError(
                f"rpc role denied: principal {principal_id!r} with "
                f"roles {sorted(record.roles)} may not send "
                f"{message!r}; allowed roles: {sorted(allowed)}")
    return record


def _actor_bindings(host: HostedSystem) -> Any:
    bindings = getattr(host.kernel, "actor_bindings", None)
    if bindings is None:
        from .kernel.actor_bindings import ActorBindingRegistry
        bindings = ActorBindingRegistry(
            getattr(host.kernel, "_store", None),
            principals=host.kernel.principals)
        host.kernel.actor_bindings = bindings
    return bindings


def _contexts(host: HostedSystem) -> Any:
    contexts = getattr(host.kernel, "contexts", None)
    if contexts is None:
        from .kernel.contexts import ContextRegistry
        contexts = ContextRegistry(
            getattr(host.kernel, "_store", None),
            principals=host.kernel.principals)
        host.kernel.contexts = contexts
    return contexts


def _resolve_context(host: HostedSystem,
                     payload: dict[str, Any]) -> ContextPack:
    """T3: context_id only; an inline context is refused.

    The kernel loads the pack an owner registered; a payload-built
    context (``allowed_operations={"*"}``) is never authority.
    """
    if payload.get("context") is not None:
        raise ValidationError(
            "inline context refused: execute accepts a registered "
            "context_id only; an owner must register the pack with "
            "context_register and the caller sends context_id")
    return _contexts(host).resolve(payload.get("context_id"))


def _resolve_actor_context(
        host: HostedSystem, signer_id: str,
        payload: dict[str, Any]) -> tuple[Identity, ContextPack]:
    """Resolve actor binding + registered context, reporting both.

    A message can violate both (unbound actor and inline context);
    the refusal names every violation instead of hiding one behind
    the other, and no attempt is recorded either way.
    """
    errors: list[str] = []
    actor = context = None
    try:
        actor = _resolve_actor(host, signer_id, payload)
    except Exception as exc:  # noqa: BLE001 - reported below
        errors.append(str(exc))
    try:
        context = _resolve_context(host, payload)
    except Exception as exc:  # noqa: BLE001 - reported below
        errors.append(str(exc))
    if errors:
        raise IdentityError("; ".join(errors))
    return actor, context  # type: ignore[return-value]


def _resolve_actor(host: HostedSystem, signer_id: str,
                   payload: dict[str, Any]) -> Identity:
    """T2: load the actor identity from its binding to the signer.

    The payload carries only a reference (``actor_id``, or a legacy
    ``actor`` record whose id is the reference and whose kind, when
    present, must match the binding).  Identity fields are never
    taken from the payload.
    """
    actor_record = payload.get("actor")
    actor_id = payload.get("actor_id")
    claimed_kind = None
    if isinstance(actor_record, dict):
        claimed_kind = actor_record.get("kind")
        record_id = actor_record.get("id")
        if actor_id is not None and str(actor_id) != str(record_id):
            raise IdentityError(
                "actor not bound to signer: actor_id and actor.id "
                "disagree in the payload")
        actor_id = record_id
    elif actor_record is not None:
        raise ValidationError("actor must be an actor_id reference")
    if not actor_id or not isinstance(actor_id, str):
        raise ValidationError(
            "actor_id is required: the kernel loads the actor "
            "identity from its binding to the signer")
    bindings = _actor_bindings(host)
    binding = bindings.get(actor_id, signer_id)
    if (binding is None or binding.is_expired()) \
            and host.kernel.simulated:
        # Labelled simulated shortcut, audited: simulated systems
        # bind their fixture actors to the simulated runtime.
        binding = bindings.bind_simulated(
            actor_id=actor_id, kind=str(claimed_kind or "agent"),
            bound_runtime_principal=signer_id,
            created_by="simulated-kernel")
        host.kernel.audit.append(
            "actor_binding.simulated_created", actor="kernel",
            subject=actor_id,
            payload={"bound_runtime_principal": signer_id,
                     "note": "simulated kernel only"})
    identity = bindings.resolve(actor_id, signer_id)
    if claimed_kind is not None and str(claimed_kind) != identity.kind:
        raise IdentityError(
            f"actor not bound to signer: actor {actor_id!r} kind "
            f"{claimed_kind!r} does not match the bound kind "
            f"{identity.kind!r}")
    return identity


# -- Round 5: plan approvals + declared owner-key delegation -------------
#
# P1/P2: the owner's will is a signed document registered in the
# kernel (MAC row), not a key inside the automated process.  P4:
# an owner key inside a service/worker process is allowed only as
# a declared delegation: the process announces it with an
# external.owner_key_delegation audit note, status names
# owner_key_in_process, the gate goes yellow, and every grant /
# session / context issued under it is audited
# issued_via=delegated_owner_key.  Silent custody (W1) is the
# failure this round removes.

OWNER_KEY_DELEGATION_WARNING_AR = (
    "مفتاح المالك داخل عملية آلية؛ كل ما تصدره هذه العملية "
    "يعادل توقيع المالك")


def _owner_key_delegated(host: HostedSystem) -> bool:
    if getattr(host.kernel, "owner_key_delegated", False):
        return True
    declared = any(
        event.event_type == "external.owner_key_delegation"
        for event in host.kernel.audit.events)
    if declared:
        host.kernel.owner_key_delegated = True
    return declared


def _issued_via(host: HostedSystem, default: str = "owner_envelope") -> str:
    """Audit label for an owner-envelope issuance (P4/E10)."""
    if _owner_key_delegated(host):
        return "delegated_owner_key"
    return default


def _approval_memory(host: HostedSystem) -> dict[str, dict[str, Any]]:
    # H-01 (round 6): every memory-fallback dict access is under
    # host._lock.  Iterating _approval_memory unlocked while
    # task transitions inserted attempt_proves rows raised
    # "dictionary changed size during iteration" and failed
    # sound tasks at max_parallel>=64.
    with host._lock:
        memory = getattr(host.kernel, "_plan_approvals_memory", None)
        if memory is None:
            memory = {}
            host.kernel._plan_approvals_memory = memory
        return memory


def _proves_memory(host: HostedSystem) -> dict[str, dict[str, Any]]:
    """attempt_proves index rows, in their own dict (H-01):
    approval iteration never walks a dict that grows per task."""
    with host._lock:
        memory = getattr(host.kernel, "_attempt_proves_memory", None)
        if memory is None:
            memory = {}
            host.kernel._attempt_proves_memory = memory
        return memory


def _proves_put(host: HostedSystem, record: dict[str, Any]) -> None:
    with host._lock:
        _proves_memory(host)[str(record["id"])] = copy.deepcopy(record)


def _approval_records(host: HostedSystem) -> list[dict[str, Any]]:
    if host._store is not None:
        return host._store.load_records("plan_approvals")
    with host._lock:
        return [copy.deepcopy(record)
                for key, record in _approval_memory(host).items()
                if not key.startswith("attempt_proves:")]


def _approval_get(host: HostedSystem,
                  approval_id: str) -> dict[str, Any] | None:
    if host._store is not None:
        return host._store.load_record("plan_approvals", approval_id)
    with host._lock:
        record = _approval_memory(host).get(approval_id)
        return copy.deepcopy(record) if record is not None else None


def _approval_put(host: HostedSystem, record: dict[str, Any]) -> None:
    if host._store is not None:
        host._store.save_record("plan_approvals", record)
        return
    with host._lock:
        _approval_memory(host)[str(record["id"])] = copy.deepcopy(record)


def _approvals_for_plan(host: HostedSystem,
                        plan_id: str) -> list[dict[str, Any]]:
    """Every registered approval document naming this plan.

    Round 7 (F13): several documents may approve different
    definitions of one plan_id for different actors/contexts.
    Nothing may silently pick the latest; execution is
    measured on the document that issued the session/grant,
    and plan_save must match some registered document.
    """
    return [record for record in _approval_records(host)
            if record.get("plan_id") == plan_id]


def _approval_expired(record: dict[str, Any]) -> bool:
    expires = datetime.fromisoformat(
        str(record["expires_at"]).replace("Z", "+00:00"))
    return utcnow() >= expires


def _handle_plan_approval_register(
        host: HostedSystem, signer_id: str,
        payload: dict[str, Any]) -> dict[str, Any]:
    """Register an owner-signed plan approval document (P1).

    The carrier is any wrapper; authority is the owner's envelope
    over the canonical approval fields.  The kernel registers the
    plan context from the signed terms and issues the root grant
    from grant_template itself -- no owner key is needed in the
    carrying process, and the audit says
    issued_via=plan_approval:<id>.  Re-registering the same
    document is idempotent (same id, same grant, counters kept).
    """
    document = payload.get("document")
    if not isinstance(document, dict):
        raise ValidationError(
            "plan_approval_register requires a document object")
    try:
        fields = plan_approval_fields(
            plan_id=str(document.get("plan_id", "")),
            plan_definition_digest_value=str(
                document.get("plan_definition_digest", "")),
            actors=document.get("actors"),
            context_id=str(document.get("context_id", "")),
            grant_template=document.get("grant_template") or {},
            expires_at=str(document.get("expires_at", "")),
            max_sessions=document.get("max_sessions"),
            max_calls=document.get("max_calls"),
            budget_units=document.get("budget_units"),
            long_approval=document.get("long_approval", False))
    except Exception as exc:  # noqa: BLE001 - named refusal
        raise ValidationError(
            f"plan approval document invalid: {exc}") from None
    approval_digest = plan_approval_fields_digest(fields)
    if document.get("plan_approval_digest") != approval_digest:
        raise AuthorizationError(
            "plan approval document plan_approval_digest does not "
            "match its fields; the document was altered after "
            "signing")
    envelope = document.get("envelope")
    if not isinstance(envelope, dict):
        raise AuthorizationError(
            "plan approval document requires the owner's envelope "
            "(purpose plan_approve); an unsigned document is not "
            "the owner's will")
    approval_id = "plan-approval-" + digest(envelope)[:16]
    # Q6: a revoked document can never be re-registered, even
    # if its approval row was deleted -- the MAC revocation
    # list is keyed by the document envelope digest.
    if _revocation_for(host, digest(envelope), approval_id) \
            is not None:
        raise AuthorizationError(
            "plan approval document was revoked and cannot be "
            f"re-registered: {approval_id}")
    _enforce_approval_lifetime(fields, envelope)
    existing = _approval_get(host, approval_id)
    if existing is not None:
        if existing.get("status") == "revoked":
            raise AuthorizationError(
                "plan approval document was revoked and cannot "
                f"be re-registered: {approval_id}")
        grant = host.kernel.authority.verify(
            str(existing.get("grant_id", "")))
        return {
            "plan_approval_id": approval_id,
            "plan_id": existing["plan_id"],
            "context_id": existing["context_id"],
            "grant": _grant_record(grant) if grant else None,
            "expires_at": existing["expires_at"],
            "already_registered": True}
    signer, signed_payload = host.kernel.principals.verify(
        envelope, purpose="plan_approve")
    if signer.kind not in {"human", "user"} \
            or "owner" not in signer.roles:
        raise AuthorizationError(
            "plan approval requires a human owner's envelope; "
            f"signer {signer.id!r} kind={signer.kind!r} roles="
            f"{sorted(signer.roles)} cannot approve a plan")
    if signed_payload.get("plan_approval_digest") != approval_digest:
        raise AuthorizationError(
            "plan approval envelope does not bind the document "
            "fields: plan_approval_digest mismatch")
    record = {
        "id": approval_id,
        **fields,
        "plan_approval_digest": approval_digest,
        "owner_id": signer.id,
        "status": "active",
        "envelope_digest": digest(envelope),
        # P7/E13: the signed document itself is stored so
        # external verification needs no kernel key; a forged
        # row with a valid MAC but no Ed25519 envelope fails it.
        "envelope": envelope,
        "document": {
            **fields,
            "plan_approval_digest": approval_digest,
            "owner_id": signer.id,
            "envelope": envelope},
        "grant_id": "",
        "sessions_used": 0,
        "calls_used": 0,
        "budget_used": 0,
        "registered_at": utcnow().isoformat(),
        "transport_principal": signer_id,
    }
    if _approval_expired(record):
        host.kernel.audit.append(
            "plan_approval.refused_expired", actor=signer.id,
            subject=approval_id,
            payload={"plan_id": fields["plan_id"],
                     "expires_at": fields["expires_at"],
                     "transport_principal": signer_id})
        raise AuthorizationError(
            f"plan approval {approval_id!r} expired at "
            f"{fields['expires_at']}; the owner must sign a fresh "
            "approval document")
    template = fields["grant_template"]
    wildcard = "*" in template["operations"] or \
        "*" in template["resources"]
    if wildcard and not template["allow_wildcard"]:
        raise AuthorizationError(
            "plan approval grant_template wildcard requires "
            "allow_wildcard=true inside the signed document")
    # Context from the signed terms (operations/resources of the
    # template); immutable once registered (T3 rules apply).
    from .kernel.contexts import RegisteredContext, fields_from_record
    context_fields = fields_from_record({
        "id": fields["context_id"],
        "goal": f"plan approval {fields['plan_id']}",
        "allowed_operations": template["operations"],
        "allowed_resources": template["resources"],
        "policy_profile": "approved_write",
        "risk_level": "medium",
        # 0.10.3: the context lives in the signing owner's
        # tenant/deployment (the signed envelope's), never
        # a silent local default the verifier cannot bind.
        "tenant_id": signer.tenant_id,
        "deployment_id": signer.deployment_id})
    registered_context = _contexts(host)._record(RegisteredContext(
        fields=context_fields, created_by=signer.id,
        trust="enrolled"))
    host.kernel.audit.append(
        "context.registered", actor=signer.id,
        subject=registered_context.id,
        payload={"context_digest": registered_context.context_digest,
                 "allowed_operations":
                     registered_context.fields["allowed_operations"],
                 "issued_via": f"plan_approval:{approval_id}",
                 "transport_principal": signer_id})
    # Root grant from the template, issued by the kernel on the
    # owner's documented will -- issuer is the signing owner.
    grant = host.kernel.authority.issue_root(
        issuer=Identity(id=signer.id, kind=signer.kind,
                        tenant_id=signer.tenant_id,
                        deployment_id=signer.deployment_id),
        subject=template["subject"],
        operations=frozenset(template["operations"]),
        resources=tuple(template["resources"]),
        scopes=frozenset(template["scopes"]),
        ttl_seconds=template["ttl_seconds"],
        max_calls=template["max_calls"],
        depth_remaining=template["depth_remaining"],
        context_pack_id=fields["context_id"],
        budget_units=template["budget_units"],
        # Q1 (X2): the approval grant is bound to the signed
        # plan in its MAC-protected record; children inherit.
        plan_bound=fields["plan_id"],
        # Round 7 (F13): and to this exact document, so a
        # newer document for the same plan_id cannot lend
        # its definition or budget to this grant's sessions.
        plan_approval_bound=approval_id)
    record["grant_id"] = grant.id
    _approval_put(host, record)
    host.kernel.audit.append(
        "plan_approval.registered", actor=signer.id,
        subject=approval_id,
        payload={"plan_id": fields["plan_id"],
                 "plan_definition_digest":
                     fields["plan_definition_digest"],
                 "plan_approval_digest": approval_digest,
                 "context_id": fields["context_id"],
                 "grant_id": grant.id,
                 "issued_via": f"plan_approval:{approval_id}",
                 "transport_principal": signer_id})
    host.kernel.audit.append(
        "grant.issued", actor=signer.id, subject=grant.id,
        payload={"issuer": grant.issuer, "subject": grant.subject,
                 "operations": sorted(grant.operations),
                 "resources": list(grant.resources),
                 "issued_via": f"plan_approval:{approval_id}",
                 "transport_principal": signer_id})
    return {
        "plan_approval_id": approval_id,
        "plan_id": fields["plan_id"],
        "context_id": fields["context_id"],
        "grant": _grant_record(grant),
        "expires_at": fields["expires_at"],
        "already_registered": False}


def _enforce_approval_lifetime(
        fields: dict[str, Any], envelope: dict[str, Any],
        ) -> None:
    """Q6: 7-day default cap, 31-day explicit long approval.

    Measured from the owner envelope's issued_at to the
    document expires_at, with five minutes of clock tolerance.
    """
    try:
        issued = datetime.fromisoformat(
            str(envelope["issued_at"]).replace("Z", "+00:00"))
        expires = datetime.fromisoformat(
            str(fields["expires_at"]).replace("Z", "+00:00"))
    except Exception:
        return  # principals.verify refuses malformed envelopes
    if issued.tzinfo is None or expires.tzinfo is None:
        return
    lifetime = expires - issued
    tolerance = timedelta(minutes=5)
    if lifetime > timedelta(days=31) + tolerance:
        raise AuthorizationError(
            "plan approval lifetime exceeds the 31-day maximum")
    if lifetime > timedelta(days=7) + tolerance and \
            fields.get("long_approval") is not True:
        raise AuthorizationError(
            "plan approval lifetime over 7 days requires the "
            "explicit long_approval flag (uao plan approve "
            "--allow-long-approval)")


def _revocation_records(
        host: HostedSystem) -> list[dict[str, Any]]:
    if host._store is not None:
        return host._store.load_records(
            "plan_approval_revocations")
    with host._lock:
        memory = getattr(
            host.kernel, "_plan_approval_revocations_memory", None)
        return [copy.deepcopy(record)
                for record in memory.values()] if memory else []


def _revocation_for(
        host: HostedSystem, envelope_digest: str,
        approval_id: str) -> dict[str, Any] | None:
    for record in _revocation_records(host):
        if record.get("envelope_digest") == envelope_digest \
                or record.get("plan_approval_id") == approval_id:
            return record
    return None


def _handle_plan_approval_revoke(
        host: HostedSystem, signer_id: str,
        payload: dict[str, Any]) -> dict[str, Any]:
    """Q6: owner revokes a plan approval document, closing all.

    The carrier is not authority; the inner envelope must be
    the registered owner's, purpose ``plan_approval_revoke``
    (namespace ``uao-plan_approval_revoke``), payload exactly
    ``{plan_approval_id, plan_approval_digest}``.  Effects:
    every session opened from the document (directly or under
    its grant's descendants) closes, the document grant and
    all descendants are revoked, the document is marked
    revoked, its envelope_digest enters the MAC revocation
    list so re-registration refuses, the revocation envelope
    is kept as an authority artifact, and a
    ``plan_approval.revoked`` audit event is appended.
    """
    approval_id = str(payload.get("plan_approval_id") or "")
    envelope = payload.get("envelope")
    if not approval_id or not isinstance(envelope, dict):
        raise ValidationError(
            "plan_approval_revoke requires plan_approval_id "
            "and an owner envelope")
    record = _approval_get(host, approval_id)
    if record is None:
        raise AuthorizationError(
            f"unknown plan approval: {approval_id}")
    plan_approval_digest = str(
        record.get("plan_approval_digest") or "")
    if envelope.get("purpose") != "plan_approval_revoke":
        raise ValidationError(
            "plan_approval_revoke requires an owner envelope "
            "with purpose plan_approval_revoke")
    signer, signed_payload = host.kernel.principals.verify(
        envelope, purpose="plan_approval_revoke")
    if signer.kind not in _HUMAN_ACTOR_KINDS \
            or "owner" not in signer.roles:
        raise AuthorizationError(
            "plan approval revocation must be signed by the "
            f"registered owner; signer {signer.id!r} "
            f"kind={signer.kind!r} roles={sorted(signer.roles)}")
    if signed_payload != {
            "plan_approval_id": approval_id,
            "plan_approval_digest": plan_approval_digest}:
        raise AuthorizationError(
            "plan_approval_revoke envelope does not bind this "
            "approval document")
    if record.get("status") == "revoked":
        return {"revoked": True, "status": "revoked",
                "already_revoked": True,
                "plan_approval_id": approval_id}
    grant_id = str(record.get("grant_id") or "")
    registry = _actor_sessions(host)
    sessions_closed = 0
    with registry._lock:
        for session in list(registry.sessions.values()):
            if session.closed:
                continue
            from_document = (
                session.plan_approval_id == approval_id
                or (grant_id and session.grant_id
                    and _grant_descends_from(
                        host, session.grant_id, grant_id)))
            if not from_document:
                continue
            session.closed = True
            session.record_mac = registry.record_mac(session)
            sessions_closed += 1
            host.kernel.audit.append(
                "actor_session.closed", actor=signer.id,
                subject=session.session_id,
                payload={"reason": "plan_approval_revoked",
                         "plan_approval_id": approval_id})
    grant_revoked = False
    if grant_id and host.kernel.authority.verify(
            grant_id) is not None:
        host.kernel.authority.revoke(grant_id)
        grant_revoked = True
    now = utcnow().isoformat()
    envelope_digest = str(record.get("envelope_digest") or "")
    record = {**record, "status": "revoked",
              "revoked_at": now, "revoked_by": signer.id,
              "revocation_envelope_digest": digest(envelope)}
    _approval_put(host, record)
    revocation_record = {
        "id": envelope_digest,
        "plan_approval_id": approval_id,
        "plan_approval_digest": plan_approval_digest,
        "envelope_digest": envelope_digest,
        "revocation_envelope_digest": digest(envelope),
        "revoked_by": signer.id,
        "revoked_at": now,
        "transport_principal": signer_id,
    }
    if host._store is not None:
        host._store.save_record(
            "plan_approval_revocations", revocation_record)
    else:
        with host._lock:
            memory = getattr(
                host.kernel,
                "_plan_approval_revocations_memory", None)
            if memory is None:
                memory = {}
                host.kernel._plan_approval_revocations_memory = memory
            memory[envelope_digest] = copy.deepcopy(revocation_record)
    if host._store is not None:
        host._store.save_authority_artifact(
            kind="plan_approval_revoke",
            subject_id=approval_id, envelope=envelope)
    host.kernel.audit.append(
        "plan_approval.revoked", actor=signer.id,
        subject=approval_id,
        payload={
            "plan_id": record.get("plan_id"),
            "plan_approval_digest": plan_approval_digest,
            "envelope_digest": envelope_digest,
            "revocation_envelope_digest": digest(envelope),
            "grant_id": grant_id,
            "grant_revoked": grant_revoked,
            "sessions_closed": sessions_closed,
            "transport_principal": signer_id,
            "issued_via": "owner_envelope",
        })
    return {"revoked": True, "status": "revoked",
            "plan_approval_id": approval_id,
            "grant_id": grant_id,
            "grant_revoked": grant_revoked,
            "sessions_closed": sessions_closed}


# -- U6: actor sessions (the carrier carries, the actor proves) ----------
#
# A session is short-lived (default 15 minutes), bound to
# (actor_id, bound_runtime_principal, context_id, grant_id), and
# opened only by proof from above: the human's own envelope for a
# human/user actor, the human owner's plan envelope for a machine
# actor, or a parent session MAC narrowed to a descendant grant.
# The runtime wrapper transports the proof; holding the wrapper key
# alone mints nothing (D12) and speaks for no actor (D11), and a
# session presented for another actor/context/grant refuses before
# any attempt is recorded (D10).  The session key (64 hex) is shown
# once; the kernel stores it only wrapped under an ephemeral
# per-kernel wrapping key (HMAC stream + tag) beside a record MAC,
# never raw, and sessions live in kernel memory only -- a kernel
# restart ends every session, which the 15-minute life makes cheap.
# Honest limit (SECURITY.md): a component that can read the whole
# kernel process memory sees live sessions; the guarantee bounds
# scope and time, it does not remove trust in the process.

ACTOR_SESSION_DEFAULT_TTL_SECONDS = 900
ACTOR_SESSION_MAX_TTL_SECONDS = 3600
_HUMAN_ACTOR_KINDS = frozenset({"human", "user"})


def actor_session_binding_digest(actor_id: str,
                              bound_runtime_principal: str,
                              context_id: str, grant_id: str) -> str:
    """Digest binding actor/wrapper/context/grant (U6/P2)."""
    return digest({
        "actor_id": actor_id,
        "bound_runtime_principal": bound_runtime_principal,
        "context_id": context_id,
        "grant_id": grant_id})


def _session_request_mac(key_bytes: bytes, payload: dict[str, Any]) -> str:
    """HMAC-SHA256 hex over digest(payload without session_mac)."""
    body = {name: value for name, value in payload.items()
            if name not in {"session_mac", "message"}}
    return hmac.new(
        key_bytes, digest(body).encode("utf-8"),
        hashlib.sha256).hexdigest()


@dataclass
class _ActorSession:
    session_id: str
    actor_id: str
    actor_kind: str
    bound_runtime_principal: str
    context_id: str
    grant_id: str
    expires_at: datetime
    wrapped_key: dict[str, str]
    record_mac: str
    proof_digest: str
    # human_envelope|owner_plan_envelope|parent_session|
    # plan_approval|simulated
    proof_type: str
    parent_session_id: str = ""
    plan_approval_id: str = ""
    # Q1 (X2): plan this session is bound to (opened from a
    # plan approval, derived from one, or on a plan_bound
    # grant); "" = not plan-bound.  Part of the MAC'd record.
    plan_id: str = ""
    closed: bool = False

    def record_fields(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id, "actor_id": self.actor_id,
            "actor_kind": self.actor_kind,
            "bound_runtime_principal": self.bound_runtime_principal,
            "context_id": self.context_id, "grant_id": self.grant_id,
            "expires_at": self.expires_at.isoformat(),
            "wrapped_key": self.wrapped_key,
            "proof_digest": self.proof_digest,
            "proof_type": self.proof_type,
            "parent_session_id": self.parent_session_id,
            "plan_approval_id": self.plan_approval_id,
            "plan_id": self.plan_id,
            "closed": self.closed}


class _ActorSessionRegistry:
    """Kernel-memory sessions; keys wrapped, records MAC'd."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.sessions: dict[str, _ActorSession] = {}
        # Ephemeral: never persisted, never leaves the kernel
        # process; sessions die with it by design.
        self._wrap_key = secrets.token_bytes(32)

    def _stream(self, nonce: bytes, length: int) -> bytes:
        out = b""
        counter = 0
        while len(out) < length:
            out += hmac.new(
                self._wrap_key,
                b"uao-actor-session-wrap:" + nonce
                + counter.to_bytes(8, "big"),
                hashlib.sha256).digest()
            counter += 1
        return out[:length]

    def wrap_key(self, session_id: str, key_bytes: bytes) -> dict[str, str]:
        nonce = secrets.token_bytes(16)
        ciphertext = bytes(
            a ^ b for a, b in zip(
                key_bytes, self._stream(nonce, len(key_bytes))))
        tag = hmac.new(
            self._wrap_key,
            b"uao-actor-session-tag:" + session_id.encode("utf-8")
            + nonce + ciphertext, hashlib.sha256).hexdigest()
        return {"nonce": nonce.hex(), "ciphertext": ciphertext.hex(),
                "tag": tag}

    def unwrap_key(self, session: _ActorSession) -> bytes:
        wrapped = session.wrapped_key
        try:
            nonce = bytes.fromhex(wrapped["nonce"])
            ciphertext = bytes.fromhex(wrapped["ciphertext"])
        except (KeyError, TypeError, ValueError):
            raise AuthorizationError(
                "actor session record is malformed; refusing") from None
        expected_tag = hmac.new(
            self._wrap_key,
            b"uao-actor-session-tag:"
            + session.session_id.encode("utf-8") + nonce + ciphertext,
            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_tag, str(wrapped.get("tag", ""))):
            raise AuthorizationError(
                "actor session record MAC verification failed; refusing")
        return bytes(
            a ^ b for a, b in zip(
                ciphertext, self._stream(nonce, len(ciphertext))))

    def record_mac(self, session: _ActorSession) -> str:
        return hmac.new(
            self._wrap_key,
            ("uao-actor-session-record:"
             + digest(session.record_fields())).encode("utf-8"),
            hashlib.sha256).hexdigest()

    def verify_record(self, session: _ActorSession) -> None:
        if not hmac.compare_digest(
                self.record_mac(session), session.record_mac):
            raise AuthorizationError(
                "actor session record MAC verification failed; refusing")

    def add(self, session: _ActorSession) -> None:
        with self._lock:
            if len(self.sessions) > 4096:
                now = utcnow()
                self.sessions = {
                    sid: item for sid, item in self.sessions.items()
                    if not item.closed and item.expires_at > now}
            session.record_mac = self.record_mac(session)
            self.sessions[session.session_id] = session

    def get(self, session_id: str) -> _ActorSession | None:
        with self._lock:
            return self.sessions.get(session_id)

    def live_count(self) -> int:
        now = utcnow()
        with self._lock:
            return sum(
                1 for item in self.sessions.values()
                if not item.closed and item.expires_at > now)


def _actor_sessions(host: HostedSystem) -> _ActorSessionRegistry:
    """The kernel's session registry, shared by every host view.

    Attached to the Kernel object (like actor bindings), so the
    workflow sub-DAG host wrapping the same kernel sees the same
    sessions as the socket host; a second kernel knows none of them.
    """
    registry = getattr(host.kernel, "actor_sessions", None)
    if registry is None:
        registry = _ActorSessionRegistry()
        host.kernel.actor_sessions = registry
    return registry


def _grant_descends_from(host: HostedSystem, grant_id: str,
                         ancestor_grant_id: str) -> bool:
    """True iff grant_id's ledger chain contains ancestor_grant_id."""
    seen: set[str] = set()
    current: str | None = grant_id
    while current and current not in seen and len(seen) <= 64:
        if current == ancestor_grant_id:
            return True
        seen.add(current)
        grant = host.kernel.authority.verify(current)
        if grant is None:
            return False
        current = grant.parent_grant_id
    return False


OFFPLAN_REFUSAL = (
    "session opened from plan approval executes plan tasks only")


def _grant_plan_bound(host: HostedSystem, grant_id: str) -> str:
    """Plan a grant (or any ancestor) is bound to, or "".

    Q1 (X2): the binding lives in the grant's MAC-protected
    record (``plan_bound``) and is inherited by children.  A
    legacy approval grant issued before round 6 has no such
    field, so the registered approval record naming an
    ancestor grant also binds -- deleting the approval row
    cannot unbind a session, whose own record carries
    ``plan_id`` (see _session_plan_bound).
    """
    if not grant_id:
        return ""
    chain = host.kernel.authority.chain(grant_id)
    if not chain:
        return ""
    for grant in chain:
        bound = str(getattr(grant, "plan_bound", "") or "")
        if bound:
            return bound
    chain_ids = {grant.id for grant in chain}
    for record in _approval_records(host):
        if str(record.get("grant_id", "")) in chain_ids:
            return str(record.get("plan_id", "") or "")
    return ""


def _session_plan_bound(host: HostedSystem,
                        session: _ActorSession,
                        grant_id: str | None) -> str:
    """Plan binding of a session and/or the grant it uses."""
    if session.plan_id:
        return session.plan_id
    if session.plan_approval_id:
        record = _approval_get(host, session.plan_approval_id)
        if record is not None and record.get("plan_id"):
            return str(record["plan_id"])
    bound = _grant_plan_bound(host, session.grant_id)
    if bound:
        return bound
    if grant_id and grant_id != session.grant_id:
        return _grant_plan_bound(host, grant_id)
    return ""


def _grant_approval_bound(host: HostedSystem,
                          grant_id: str) -> str:
    """Approval document a grant (or ancestor) issued from.

    Round 7 (F13/F14): the binding lives in the grant's
    MAC-protected record (``plan_approval_bound``) and is
    inherited by children.  A legacy approval grant issued
    before round 7 has no such field, so the registered
    approval record naming an ancestor grant also binds.
    """
    if not grant_id:
        return ""
    chain = host.kernel.authority.chain(grant_id)
    if not chain:
        return ""
    for grant in chain:
        bound = str(
            getattr(grant, "plan_approval_bound", "") or "")
        if bound:
            return bound
    chain_ids = {grant.id for grant in chain}
    for record in _approval_records(host):
        if str(record.get("grant_id", "")) in chain_ids:
            return str(record.get("id", "") or "")
    return ""


def _session_approval_bound(host: HostedSystem,
                            session: _ActorSession,
                            grant_id: str | None) -> str:
    """Approval document of a session and/or the grant it uses."""
    if session.plan_approval_id:
        return session.plan_approval_id
    bound = _grant_approval_bound(host, session.grant_id)
    if bound:
        return bound
    if grant_id and grant_id != session.grant_id:
        return _grant_approval_bound(host, grant_id)
    return ""


def _approval_live_or_refuse(host: HostedSystem,
                             approval_id: str) -> dict[str, Any]:
    """The bound document, live: present, unrevoked, unexpired.

    Round 7 (F15): expiry kills execution and sessions just
    as revocation does; a bound document that vanished from
    the registry refuses instead of falling through to
    whichever document is latest for the plan.
    """
    record = _approval_get(host, approval_id)
    if record is None:
        raise AuthorizationError(
            f"session/grant is bound to plan approval "
            f"{approval_id!r}, which is not a registered "
            "approval document; refusing to execute under "
            "another document for the same plan")
    if record.get("status") == "revoked":
        raise AuthorizationError(
            f"plan approval {approval_id!r} was revoked; "
            "sessions and execution under it are refused")
    if _approval_expired(record):
        raise AuthorizationError(
            f"plan approval {approval_id!r} expired at "
            f"{record.get('expires_at')}; sessions and "
            "execution under an expired approval document "
            "are refused")
    return record


def _require_actor_session(
        host: HostedSystem, signer_id: str, payload: dict[str, Any],
        *, actor_id: str, context_id: str | None = None,
        grant_id: str | None = None) -> _ActorSession:
    """U6 gate for execute/approval_request/action_digest.

    No session refuses "actor session required"; a session bound to
    another actor/runtime/context/grant (a descendant grant of the
    session grant is narrowing and allowed) refuses "actor session
    does not match actor" -- both before any attempt is recorded.
    The request MAC is verified last, under the unwrapped key.
    """
    session_id = payload.get("session_id")
    session_mac_value = payload.get("session_mac")
    if not session_id or not session_mac_value:
        raise AuthorizationError(
            "actor session required: speaking as actor "
            f"{actor_id!r} requires session_id and session_mac from "
            "actor_session_open (proof from above); the runtime "
            "wrapper alone cannot speak for an actor")
    registry = _actor_sessions(host)
    session = registry.get(str(session_id))
    if session is None:
        raise AuthorizationError(
            f"actor session {session_id!r} is unknown to the kernel; "
            "open one with actor_session_open and its proof envelope")
    registry.verify_record(session)
    if session.closed:
        raise AuthorizationError(
            f"actor session {session_id!r} is closed; open a new "
            "actor session with its proof envelope")
    if utcnow() >= session.expires_at:
        session.closed = True
        session.record_mac = registry.record_mac(session)
        host.kernel.audit.append(
            "actor_session.closed", actor=session.actor_id,
            subject=session.session_id,
            payload={"reason": "expired",
                     "proof_digest": session.proof_digest,
                     "transport_principal": signer_id})
        raise AuthorizationError(
            f"actor session {session_id!r} has expired at "
            f"{session.expires_at.isoformat()}; open a new actor "
            "session with its proof envelope")
    if session.plan_approval_id:
        # Round 7 (F15): the document that opened/bound this
        # session expiring (or being revoked) closes it, even
        # if the session's own TTL has not run out.
        record = _approval_get(host, session.plan_approval_id)
        dead = None
        if record is not None and record.get("status") == "revoked":
            dead = "plan_approval_revoked"
        elif record is not None and _approval_expired(record):
            dead = "plan_approval_expired"
        if dead is not None:
            session.closed = True
            session.record_mac = registry.record_mac(session)
            host.kernel.audit.append(
                "actor_session.closed", actor=session.actor_id,
                subject=session.session_id,
                payload={"reason": dead,
                         "plan_approval_id":
                             session.plan_approval_id,
                         "transport_principal": signer_id})
            raise AuthorizationError(
                f"actor session {session_id!r} is closed: its "
                f"plan approval {session.plan_approval_id!r} "
                + ("was revoked" if dead.endswith("revoked")
                   else f"expired at {record.get('expires_at')}")
                + "; open a new actor session under a live "
                "approval document")
    mismatch: list[str] = []
    if session.actor_id != actor_id:
        mismatch.append(
            f"session actor {session.actor_id!r} != request actor "
            f"{actor_id!r}")
    if session.bound_runtime_principal != signer_id:
        mismatch.append(
            f"session bound_runtime_principal "
            f"{session.bound_runtime_principal!r} != signing runtime "
            f"{signer_id!r}")
    if context_id is not None and session.context_id != context_id:
        mismatch.append(
            f"session context_id {session.context_id!r} != request "
            f"context_id {context_id!r}")
    if grant_id is not None and not _grant_descends_from(
            host, grant_id, session.grant_id):
        mismatch.append(
            f"session grant_id {session.grant_id!r} is not the "
            f"request grant_id {grant_id!r} or its ancestor")
    if mismatch:
        raise AuthorizationError(
            "actor session does not match actor: "
            + "; ".join(mismatch))
    expected_mac = _session_request_mac(
        registry.unwrap_key(session), payload)
    if not hmac.compare_digest(expected_mac, str(session_mac_value)):
        raise AuthorizationError(
            "actor session MAC verification failed: session_mac "
            "does not prove the session key for this request")
    return session


def _handle_actor_session_open(
        host: HostedSystem, signer_id: str,
        payload: dict[str, Any]) -> dict[str, Any]:
    """Open a session by proof from above, never by the carrier.

    Human actor: the human's own envelope.  Machine actor: the
    human owner's plan envelope.  Derivation: a parent session MAC
    narrowed to a descendant grant (sub-workflow).  Simulated
    kernels only: a labelled simulated_proof, absent from
    non-simulated dispatch tables.  No proof, or a runtime-signed
    envelope, refuses naming the missing envelope/proof (D12).
    """
    actor_id = str(payload.get("actor_id") or "")
    bound_runtime = str(payload.get("bound_runtime_principal") or "")
    context_id = str(payload.get("context_id") or "")
    grant_id = str(payload.get("grant_id") or "")
    binding_digest = str(payload.get("session_binding_digest") or "")
    if not actor_id or not bound_runtime or not context_id or not grant_id:
        raise ValidationError(
            "actor session open requires actor_id, "
            "bound_runtime_principal, context_id and grant_id, with "
            "an envelope proof from above")
    if signer_id != bound_runtime:
        raise AuthorizationError(
            "actor session does not match actor: bound_runtime_"
            f"principal {bound_runtime!r} is not the signing runtime "
            f"{signer_id!r}; the named carrier must transport the proof")
    expected_digest = actor_session_binding_digest(
        actor_id, bound_runtime, context_id, grant_id)
    if binding_digest != expected_digest:
        raise AuthorizationError(
            "actor session session_binding_digest does not bind actor_id/"
            "bound_runtime_principal/context_id/grant_id; the proof "
            "envelope must sign exactly those five fields")
    # The actor must be bound to the named carrier, the context
    # registered, and the grant must name this actor (and this
    # context, or no context yet for a plan/root grant the session
    # then narrows to context_id) -- all before any envelope nonce
    # is consumed.
    actor = _resolve_actor(host, bound_runtime, {"actor_id": actor_id})
    _contexts(host).resolve(context_id)
    grant = host.kernel.authority.verify(grant_id)
    if grant is None:
        raise AuthorizationError(
            f"actor session grant_id {grant_id!r} is not a grant in "
            "the kernel authority ledger")
    if grant.subject != actor_id:
        raise AuthorizationError(
            f"actor session grant {grant_id!r} names subject "
            f"{grant.subject!r}, not actor {actor_id!r}")
    if grant.context_pack_id and grant.context_pack_id != context_id:
        raise AuthorizationError(
            f"actor session grant {grant_id!r} names context "
            f"{grant.context_pack_id!r}, not context_id {context_id!r}")
    if grant.is_expired():
        raise AuthorizationError(
            f"actor session grant {grant_id!r} has expired")
    ttl = payload.get("ttl_seconds", ACTOR_SESSION_DEFAULT_TTL_SECONDS)
    if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) \
            or not 0 < ttl <= ACTOR_SESSION_MAX_TTL_SECONDS:
        raise ValidationError(
            "actor session ttl_seconds must be positive and at most "
            f"{ACTOR_SESSION_MAX_TTL_SECONDS} (default "
            f"{ACTOR_SESSION_DEFAULT_TTL_SECONDS})")
    envelope = payload.get("envelope")
    simulated_proof = payload.get("simulated_proof") is True
    plan_approval_id = str(payload.get("plan_approval_id") or "")
    parent_session_id = str(payload.get("parent_session_id") or "")
    parent_session_mac = str(payload.get("parent_session_mac") or "")
    proof_type = ""
    proof_digest = ""
    parent: _ActorSession | None = None
    if envelope is None and not simulated_proof \
            and not parent_session_id and not plan_approval_id:
        raise AuthorizationError(
            "actor session requires an envelope proof from above: the "
            "human's own envelope for a human actor, the owner's "
            "envelope for a machine actor, or a registered "
            "plan_approval_id document; the runtime wrapper "
            "cannot mint an actor session")
    approval_record: dict[str, Any] | None = None
    if plan_approval_id:
        # P2: session from the owner's signed document, no fresh
        # owner envelope and no owner key in this process.  The
        # document must cover actor, carrier, context and grant,
        # be live, and have sessions left (E7/E8).
        if actor.kind in _HUMAN_ACTOR_KINDS:
            raise AuthorizationError(
                "actor session for a human actor requires the "
                "human's own envelope; a plan approval document "
                "never represents a human")
        approval_record = _approval_get(host, plan_approval_id)
        if approval_record is None:
            raise AuthorizationError(
                f"plan_approval_id {plan_approval_id!r} is not a "
                "registered plan approval document")
        if approval_record.get("status") == "revoked":
            raise AuthorizationError(
                "plan approval was revoked; no new session may "
                f"open from it: {plan_approval_id!r}")
        _grant_state = host.kernel.authority.state(
            str(approval_record.get("grant_id") or ""))
        if _grant_state is not None and \
                _grant_state.status == "revoked":
            raise AuthorizationError(
                "plan approval grant was revoked; no new "
                f"session may open from it: {plan_approval_id!r}")
        covered = {
            (str(item.get("actor_id")),
             str(item.get("bound_runtime_principal")))
            for item in approval_record.get("actors", [])}
        if (actor_id, bound_runtime) not in covered:
            raise AuthorizationError(
                f"actor session actor {actor_id!r} bound to "
                f"{bound_runtime!r} is not covered by plan "
                f"approval {plan_approval_id!r}")
        if approval_record.get("context_id") != context_id:
            raise AuthorizationError(
                f"actor session context_id {context_id!r} is not "
                f"covered by plan approval {plan_approval_id!r} "
                f"(context {approval_record.get('context_id')!r})")
        if approval_record.get("grant_id") != grant_id and not \
                _grant_descends_from(
                    host, grant_id,
                    str(approval_record.get("grant_id", ""))):
            raise AuthorizationError(
                f"actor session grant {grant_id!r} is not covered "
                f"by plan approval {plan_approval_id!r}")
        if _approval_expired(approval_record):
            host.kernel.audit.append(
                "plan_approval.refused_expired",
                actor=actor_id, subject=plan_approval_id,
                payload={"plan_id": approval_record.get("plan_id"),
                         "expires_at":
                             approval_record.get("expires_at"),
                         "transport_principal": signer_id})
            raise AuthorizationError(
                f"plan approval {plan_approval_id!r} expired at "
                f"{approval_record.get('expires_at')}; sessions "
                "from an expired approval document are refused")
        if int(approval_record.get("sessions_used", 0)) >= int(
                approval_record.get("max_sessions", 0)):
            host.kernel.audit.append(
                "plan_approval.session_bound_refused",
                actor=actor_id, subject=plan_approval_id,
                payload={"max_sessions":
                             approval_record.get("max_sessions"),
                         "sessions_used":
                             approval_record.get("sessions_used"),
                         "transport_principal": signer_id})
            raise AuthorizationError(
                f"plan approval {plan_approval_id!r} max_sessions "
                f"{approval_record.get('max_sessions')} reached; "
                "no further actor sessions from this document")
        proof_type = "plan_approval"
        proof_digest = str(
            approval_record.get("plan_approval_digest", ""))
    elif simulated_proof:
        if not host.kernel.simulated:
            raise AuthorizationError(
                "actor session simulated_proof is refused on a "
                "non-simulated kernel; an envelope proof is required")
        if actor.kind in _HUMAN_ACTOR_KINDS:
            raise AuthorizationError(
                "actor session simulated proof cannot represent a "
                f"human actor {actor_id!r}; the human's own envelope "
                "is required even in simulation")
        proof_type = "simulated"
        proof_digest = digest({
            "simulated_actor_session": expected_digest})
    elif parent_session_id:
        # Narrowing derivation only: same actor, descendant grant,
        # parent MAC over the derivation fields, expiry no later
        # than the parent.  A child session without a parent proof
        # is the envelope-less case refused above.
        registry = _actor_sessions(host)
        parent = registry.get(parent_session_id)
        if parent is None or parent.closed \
                or utcnow() >= parent.expires_at:
            raise AuthorizationError(
                "actor session parent_session_id "
                f"{parent_session_id!r} is unknown, closed or "
                "expired; a derived session requires a live parent "
                "session proof")
        registry.verify_record(parent)
        derivation = {
            "actor_id": actor_id,
            "bound_runtime_principal": bound_runtime,
            "context_id": context_id, "grant_id": grant_id,
            "session_binding_digest": binding_digest,
            "parent_session_id": parent_session_id}
        expected_mac = hmac.new(
            registry.unwrap_key(parent),
            digest(derivation).encode("utf-8"),
            hashlib.sha256).hexdigest()
        if not parent_session_mac or not hmac.compare_digest(
                expected_mac, parent_session_mac):
            raise AuthorizationError(
                "actor session parent proof MAC verification "
                "failed; derivation requires the parent session key")
        if parent.actor_id != actor_id:
            raise AuthorizationError(
                "actor session does not match actor: parent session "
                f"actor {parent.actor_id!r} != derived actor "
                f"{actor_id!r}; derivation cannot change the actor")
        if grant_id == parent.grant_id or not _grant_descends_from(
                host, grant_id, parent.grant_id):
            raise AuthorizationError(
                "actor session derivation must narrow to a "
                f"descendant grant of the parent grant "
                f"{parent.grant_id!r}; grant {grant_id!r} does not "
                "descend from it")
        proof_type = "parent_session"
        proof_digest = digest({
            # *_ref: an identifier, not a secret; the plain
            # parent_session_id name was redacted by the audit
            # log, hiding the derivation chain (0.10.1).
            "parent_actor_session_ref": parent_session_id,
            "session_binding_digest": binding_digest})
    else:
        fields = {
            "actor_id": actor_id,
            "bound_runtime_principal": bound_runtime,
            "context_id": context_id, "grant_id": grant_id,
            "session_binding_digest": binding_digest}
        try:
            signer, signed_payload = host.kernel.principals.verify(
                envelope, purpose="actor_session_open")
        except Exception as exc:  # noqa: BLE001 - named as proof
            raise AuthorizationError(
                "actor session envelope proof verification failed: "
                f"{exc}") from None
        if signed_payload != fields:
            raise AuthorizationError(
                "actor session envelope proof does not bind exactly "
                "actor_id/bound_runtime_principal/context_id/"
                "grant_id/session_binding_digest")
        if actor.kind in _HUMAN_ACTOR_KINDS:
            if signer.id != actor_id or signer.kind != actor.kind:
                raise AuthorizationError(
                    "actor session for a human actor requires the "
                    "human's own envelope proof; signer "
                    f"{signer.id!r} is not {actor_id!r}")
            proof_type = "human_envelope"
        else:
            if signer.kind not in _HUMAN_ACTOR_KINDS \
                    or "owner" not in signer.roles:
                raise AuthorizationError(
                    "actor session for a machine actor requires the "
                    "human owner's plan envelope proof; signer "
                    f"{signer.id!r} kind={signer.kind!r} roles="
                    f"{sorted(signer.roles)} cannot mint a session "
                    "(the runtime carrier is not the speaker)")
            proof_type = "owner_plan_envelope"
        proof_digest = digest(envelope)
    expires_at = utcnow() + timedelta(seconds=float(ttl))
    if grant.expires_at < expires_at:
        expires_at = grant.expires_at
    if parent is not None and parent.expires_at < expires_at:
        expires_at = parent.expires_at
    binding = _actor_bindings(host).get(actor_id, bound_runtime)
    if binding is not None and binding.expires_at:
        binding_expiry = datetime.fromisoformat(
            binding.expires_at.replace("Z", "+00:00"))
        if binding_expiry.tzinfo is None:
            from datetime import timezone as _tz
            binding_expiry = binding_expiry.replace(tzinfo=_tz.utc)
        if binding_expiry < expires_at:
            expires_at = binding_expiry
    if expires_at <= utcnow():
        raise AuthorizationError(
            "actor session would already be expired (grant, parent "
            "session or actor binding expiry); refusing")
    # Q1: a session opened from a plan approval, derived from
    # a plan-bound parent, or on a plan_bound grant carries
    # the bound plan_id in its MAC'd record.
    session_plan_id = ""
    if approval_record is not None:
        session_plan_id = str(approval_record.get("plan_id", "") or "")
    if not session_plan_id and parent is not None:
        session_plan_id = parent.plan_id
    if not session_plan_id:
        session_plan_id = _grant_plan_bound(host, grant_id)
    # Round 7 (F13-F15): the session also carries the exact
    # approval document -- named at open, inherited from the
    # parent session, or derived from the grant's issuing
    # document -- and never outlives that document, whatever
    # ttl_seconds the carrier asked for.
    session_approval_id = plan_approval_id
    if not session_approval_id and parent is not None:
        session_approval_id = parent.plan_approval_id
    if not session_approval_id:
        session_approval_id = _grant_approval_bound(host, grant_id)
    if session_approval_id:
        bound_record = approval_record
        if bound_record is None:
            bound_record = _approval_live_or_refuse(
                host, session_approval_id)
        doc_expiry = datetime.fromisoformat(
            str(bound_record["expires_at"]).replace("Z", "+00:00"))
        if doc_expiry.tzinfo is None:
            from datetime import timezone as _tz
            doc_expiry = doc_expiry.replace(tzinfo=_tz.utc)
        if doc_expiry < expires_at:
            expires_at = doc_expiry
        if expires_at <= utcnow():
            raise AuthorizationError(
                f"plan approval {session_approval_id!r} expired "
                f"at {bound_record.get('expires_at')}; sessions "
                "from an expired approval document are refused")
    registry = _actor_sessions(host)
    session_id = "session-" + secrets.token_hex(16)
    session_key = secrets.token_hex(32)
    session = _ActorSession(
        session_id=session_id, actor_id=actor_id,
        actor_kind=actor.kind, bound_runtime_principal=bound_runtime,
        context_id=context_id, grant_id=grant_id,
        expires_at=expires_at,
        wrapped_key=registry.wrap_key(
            session_id, bytes.fromhex(session_key)),
        record_mac="", proof_digest=proof_digest,
        proof_type=proof_type, parent_session_id=parent_session_id,
        plan_approval_id=session_approval_id,
        plan_id=session_plan_id)
    registry.add(session)
    if approval_record is not None:
        approval_record["sessions_used"] = int(
            approval_record.get("sessions_used", 0)) + 1
        _approval_put(host, approval_record)
    host.kernel.audit.append(
        "actor_session.opened_simulated" if proof_type == "simulated"
        else "actor_session.opened",
        actor=actor_id, subject=session_id,
        payload={
            "bound_runtime_principal": bound_runtime,
            "context_id": context_id, "grant_id": grant_id,
            "expires_at": expires_at.isoformat(),
            "proof_type": proof_type, "proof_digest": proof_digest,
            "parent_session_id": parent_session_id,
            "plan_approval_id": session_approval_id,
            "plan_id": session_plan_id,
            "issued_via": (
                f"plan_approval:{plan_approval_id}"
                if proof_type == "plan_approval"
                else _issued_via(host)
                if proof_type in {"owner_plan_envelope",
                                  "human_envelope"}
                else proof_type),
            "transport_principal": signer_id})
    if proof_type in {"human_envelope", "owner_plan_envelope"} \
            and isinstance(envelope, dict) and host._store is not None:
        host._store.save_authority_artifact(
            kind="actor_session", subject_id=session_id,
            envelope=envelope)
    return {
        "session_id": session_id,
        # Shown once, to the carrier that presented the proof.
        "session_key": session_key,
        "actor_id": actor_id,
        "bound_runtime_principal": bound_runtime,
        "context_id": context_id, "grant_id": grant_id,
        "expires_at": expires_at.isoformat(),
        "plan_id": session_plan_id,
        "proof_type": proof_type}


def _handle_actor_session_close(
        host: HostedSystem, signer_id: str,
        payload: dict[str, Any]) -> dict[str, Any]:
    """Explicit close by the session key holder (U6)."""
    session_id = str(payload.get("session_id") or "")
    registry = _actor_sessions(host)
    session = registry.get(session_id)
    if session is None:
        raise AuthorizationError(
            f"actor session {session_id!r} is unknown to the kernel")
    registry.verify_record(session)
    if session.bound_runtime_principal != signer_id:
        raise AuthorizationError(
            "actor session does not match actor: session bound to "
            f"{session.bound_runtime_principal!r}, not signing "
            f"runtime {signer_id!r}")
    expected_mac = _session_request_mac(
        registry.unwrap_key(session), payload)
    if not hmac.compare_digest(
            expected_mac, str(payload.get("session_mac") or "")):
        raise AuthorizationError(
            "actor session MAC verification failed on close")
    if session.closed:
        raise AuthorizationError(
            f"actor session {session_id!r} is already closed")
    session.closed = True
    session.record_mac = registry.record_mac(session)
    host.kernel.audit.append(
        "actor_session.closed", actor=session.actor_id,
        subject=session_id,
        payload={"reason": "explicit",
                 "proof_digest": session.proof_digest,
                 "transport_principal": signer_id})
    return {"session_id": session_id, "closed": True,
            "actor_id": session.actor_id}


# -- serialization helpers ------------------------------------------------

def _identity(record: dict[str, Any]) -> Identity:
    return Identity(
        id=str(record["id"]), kind=str(record["kind"]),
        tenant_id=str(record.get("tenant_id", "tenant-local")),
        deployment_id=str(record.get("deployment_id", "deployment-local")))


def context_record(context: ContextPack) -> dict[str, Any]:
    return {
        "id": context.id, "goal": context.goal,
        "allowed_operations": sorted(context.allowed_operations),
        "allowed_resources": list(context.allowed_resources),
        "policy_profile": context.policy_profile,
        "risk_level": context.risk_level,
        "tenant_id": context.tenant_id,
        "deployment_id": context.deployment_id,
        "version": context.version,
        "expires_at": context.expires_at.isoformat() if context.expires_at else None,
        "success_criteria": list(context.success_criteria),
    }


def identity_record(identity: Identity) -> dict[str, Any]:
    return {"id": identity.id, "kind": identity.kind,
            "tenant_id": identity.tenant_id,
            "deployment_id": identity.deployment_id}


def _grant_record(grant: Any) -> dict[str, Any]:
    return {
        "id": grant.id, "issuer": grant.issuer, "subject": grant.subject,
        "operations": sorted(grant.operations),
        "resources": list(grant.resources), "scopes": sorted(grant.scopes),
        "expires_at": grant.expires_at.isoformat(),
        "max_calls": grant.max_calls,
        "depth_remaining": grant.depth_remaining,
        "context_pack_id": grant.context_pack_id,
        "parent_grant_id": grant.parent_grant_id,
        "budget_units": grant.budget_units,
        "plan_bound": getattr(grant, "plan_bound", ""),
        "plan_approval_bound": getattr(
            grant, "plan_approval_bound", ""),
        "parent_terms_digest": getattr(
            grant, "parent_terms_digest", ""),
    }


def _approval_record(approval: Any) -> dict[str, Any]:
    return {
        "id": approval.id, "status": approval.status,
        "requested_by": approval.requested_by,
        "approver": getattr(approval, "approver", None),
        "approvers": list(getattr(approval, "approvers", ()) or ()),
        "summary": approval.summary,
        # U4: the grade recorded at approval time; a legacy
        # record without one is declared, never bare quorum.
        "approval_independence": getattr(
            approval, "approval_independence", "quorum_declared"),
        "action_digest": approval.action_digest,
        "expires_at": approval.expires_at.isoformat(),
    }


def _component_record(component: Component) -> dict[str, Any]:
    return {
        "id": component.id, "kind": component.kind.value,
        "name": component.name, "version": component.version,
        "state": component.state.value,
        "description": component.description,
        "operations": [{
            "id": op.id, "component_id": op.component_id, "name": op.name,
            "side_effect": op.side_effect.value,
            "required_scopes": sorted(op.required_scopes),
            "approval_required": op.approval_required,
            "reversible": op.reversible,
            "resource_template": op.resource_template,
            "effect_class": op.effect_class,
            "outcome_probe": op.outcome_probe,
            "input_schema": op.input_schema,
            "output_schema": op.output_schema,
            "compensation_operation": op.compensation_operation,
            "safety_envelope": op.safety_envelope,
        } for op in component.operations],
    }


# -- message dispatch (kernel side) ----------------------------------------

def _check_dispatch_table(host: HostedSystem, message: str,
                          payload: dict[str, Any]) -> None:
    """T9: message + exact fields for this profile, or refuse.

    A message absent from the profile table is unknown; a field
    absent from the message's field set is an unknown field
    (additionalProperties: false).  The signed envelope adds
    ``message`` itself, which is not a payload field.
    """
    table = DISPATCH_TABLES.get(host.profile, {})
    allowed_fields = table.get(message)
    if allowed_fields is None:
        raise ValidationError(
            f"unknown kernel message: {message!r} for profile "
            f"{host.profile!r}")
    extra = sorted(set(payload) - set(allowed_fields) - {"message"})
    if extra:
        raise ValidationError(
            f"unknown field(s) {extra} for message {message!r} on "
            f"profile {host.profile!r}; dispatch tables are "
            "per-profile with additionalProperties: false")


def _kernel_key_location(host: HostedSystem) -> str:
    store = host._store or getattr(host.kernel, "_store", None)
    if store is None:
        return "in_memory"
    key_file = getattr(store, "kernel_key_file", None)
    if key_file is None:
        return "explicit_key_bytes"
    state_dir = Path(store.path).expanduser().resolve().parent
    key_dir = Path(key_file).expanduser().resolve().parent
    if key_dir == state_dir or state_dir in key_dir.parents:
        return "state_directory"
    return "outside_state_directory"


def _resource_violation(host: HostedSystem,
                        payload: dict[str, Any]) -> str | None:
    """T10 resource-template violation in an execute payload, if any.

    Reported alongside actor/context violations so a refusal names
    every broken binding (A12's invented read resource included),
    instead of hiding the resource fault behind the actor fault.
    """
    component = host.registry.get(str(payload.get("component_id", "")))
    operation = component.operation(
        str(payload.get("operation_id", ""))) if component else None
    if operation is None:
        return None
    template = operation.resource_template.strip()
    resource = payload.get("resource")
    if not template:
        return (f"operation {operation.key} has no "
                "resource_template; resource binding is required")
    if template == "none":
        if resource is not None:
            return (f"resource {resource!r} refused: operation "
                    f"{operation.key} declares resource_template "
                    "'none' (no resource); the caller must not "
                    "send a resource")
        return None
    try:
        derived = operation.derive_resource(
            dict(payload.get("arguments") or {}))
    except Exception as exc:  # noqa: BLE001 - reported as violation
        return f"resource template cannot derive a resource: {exc}"
    if resource is not None and derived is not None:
        from .models import _normalise_resource_path
        if _normalise_resource_path(str(resource)) != derived:
            return (f"resource {resource!r} does not match the "
                    f"resource derived from arguments {derived!r} "
                    f"via resource_template {template!r}")
    return None



# -- U3: kernel-owned orchestration state --------------------------------
#
# Task state is evidence only when the kernel wrote it: a succeeded
# task means a succeeded attempt in the kernel ledger whose
# (actor, operation_key, idempotency_key) match and whose stored
# result digest equals the presented result_digest.  The result
# mirror in the task record is written by the kernel from that
# attempt, never taken from the runtime payload for
# succeeded/compensated.  Records persist MAC-signed in the store
# (storage.py) or, for store-less simulated kernels, in host memory.

_TASK_STATUSES = frozenset({
    "pending", "running", "succeeded", "failed", "cancelled",
    "compensated", "blocked_unknown", "waiting_human",
    "waiting_approval"})
_PLAN_STATUSES = frozenset({
    "pending", "running", "succeeded", "failed", "cancelled",
    "waiting"})
# Legal task transitions; terminal states only re-save themselves
# (idempotent display updates) except succeeded -> compensated.
_TASK_TRANSITIONS: dict[str | None, frozenset[str]] = {
    None: frozenset({"pending"}),
    "pending": frozenset({
        "pending", "running", "failed", "cancelled"}),
    "running": frozenset({
        "running", "pending", "succeeded", "failed", "cancelled",
        "blocked_unknown", "waiting_human", "waiting_approval"}),
    "waiting_human": frozenset({
        "waiting_human", "succeeded", "failed", "cancelled"}),
    "waiting_approval": frozenset({
        "waiting_approval", "running", "failed", "cancelled",
        "blocked_unknown"}),
    "succeeded": frozenset({"succeeded", "compensated"}),
    "compensated": frozenset({"compensated"}),
    "failed": frozenset({"failed"}),
    "cancelled": frozenset({"cancelled"}),
    "blocked_unknown": frozenset({"blocked_unknown", "cancelled"}),
}
_ORCHESTRATION_TABLES = {
    "plans": "orchestration_plans", "tasks": "orchestration_tasks"}


def _orchestration_list(host: HostedSystem,
                        kind: str) -> list[dict[str, Any]]:
    if host._store is not None:
        # MAC-verified load; tampering fails closed (StorageError
        # naming the MAC) before any record is trusted.
        return host._store.load_records(_ORCHESTRATION_TABLES[kind])
    with host._lock:
        return [copy.deepcopy(record) for record in sorted(
            host._orchestration_memory[kind].values(),
            key=lambda record: str(record.get("id", "")))]


def _orchestration_get(host: HostedSystem, kind: str,
                       record_id: str) -> dict[str, Any] | None:
    if host._store is not None:
        return host._store.load_record(
            _ORCHESTRATION_TABLES[kind], record_id)
    with host._lock:
        record = host._orchestration_memory[kind].get(record_id)
        return copy.deepcopy(record) if record is not None else None


def _orchestration_put(host: HostedSystem, kind: str,
                       record: dict[str, Any]) -> None:
    if host._store is not None:
        host._store.save_record(_ORCHESTRATION_TABLES[kind], record)
        return
    with host._lock:
        host._orchestration_memory[kind][str(record["id"])] = \
            copy.deepcopy(record)
        if kind == "plans":
            index = getattr(host, "_plan_task_index", None)
            if index is not None:
                index.pop(str(record["id"]), None)


def _plan_task_lookup(
        host: HostedSystem, plan_id: str, task_id: str,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """(plan_exists, task_record, definition_digest) without
    deep-copying the whole plan per task (round 6: at 1000
    tasks that copy made reservation O(tasks^2)).  The digest
    is computed only when the caller asks via a bound approval;
    here it is returned lazily as None and computed by
    _plan_definition_digest_of when needed."""
    if host._store is not None:
        plan = host._store.load_record("orchestration_plans", plan_id)
        if plan is None:
            return False, None, None
        task = next(
            (item for item in plan.get("tasks", [])
             if isinstance(item, dict) and item.get("id") == task_id),
            None)
        return True, copy.deepcopy(task) if task else None, None
    with host._lock:
        plan = host._orchestration_memory["plans"].get(plan_id)
        if plan is None:
            return False, None, None
        index = getattr(host, "_plan_task_index", None)
        if index is None:
            index = {}
            host._plan_task_index = index
        tasks_by_id = index.get(plan_id)
        if tasks_by_id is None:
            tasks_by_id = {
                item.get("id"): item
                for item in plan.get("tasks", [])
                if isinstance(item, dict)}
            index[plan_id] = tasks_by_id
        task = tasks_by_id.get(task_id)
        task_copy = copy.deepcopy(task) if task else None
    return True, task_copy, None


def _saved_plan_definition_digest(
        host: HostedSystem, plan_id: str) -> str | None:
    """Digest of the saved definition, computed only when a
    bound approval must be measured against it."""
    if host._store is not None:
        plan = host._store.load_record("orchestration_plans", plan_id)
        return plan_definition_digest(plan) if plan else None
    with host._lock:
        plan = host._orchestration_memory["plans"].get(plan_id)
    # Records are replaced whole, never mutated in place.
    return plan_definition_digest(plan) if plan else None


def _saved_plan_status(
        host: HostedSystem, plan_id: str) -> str | None:
    if host._store is not None:
        plan = host._store.load_record("orchestration_plans", plan_id)
        return str(plan.get("status") or "") if plan else None
    with host._lock:
        plan = host._orchestration_memory["plans"].get(plan_id)
        return str(plan.get("status") or "") if plan else None


def _attempt_proves_record(host: HostedSystem,
                           attempt_id: str) -> dict[str, Any] | None:
    """Kernel attempt_proves index row (MAC'd in store)."""
    if host._store is not None:
        return host._store.load_record("attempt_proves", attempt_id)
    with host._lock:
        record = _proves_memory(host).get(attempt_id)
        if record is None:
            # Legacy rows written into the approval dict before
            # the H-01 split remain readable, never writable.
            record = _approval_memory(host).get(
                f"attempt_proves:{attempt_id}")
        return copy.deepcopy(record) if record is not None else None


def _validate_attempt_evidence(host: HostedSystem, signer_id: str,
                               payload: dict[str, Any],
                               status: str) -> Any:
    """U3+P3: succeeded/compensated requires *this task's* attempt.

    The attempt must exist in the kernel gateway ledger, be
    succeeded, match (actor, operation_key, idempotency_key), the
    actor must be bound to the signing wrapper, result_digest
    must equal the digest of the result stored in the ledger --
    and (round 5) the attempt must carry the kernel-stamped
    plan_id/task_id of the transitioning task.  An attempt the
    carrier executed outside the plan, or for another task,
    proves nothing here (W2/E1).
    """
    attempt_id = str(payload.get("attempt_id") or "")
    if not attempt_id:
        raise AuthorizationError(
            f"task_transition to {status!r} requires attempt_id of "
            "a succeeded attempt in the kernel ledger; attempt_id "
            "is missing, so the claimed result is not evidence")
    attempt = host.kernel.gateway.attempts.get(attempt_id)
    if attempt is None:
        raise AuthorizationError(
            f"task_transition to {status!r} refused: attempt_id "
            f"{attempt_id!r} is not in the kernel attempt ledger")
    actor_id = str(payload.get("actor_id") or "")
    if not actor_id or attempt.actor != actor_id:
        raise AuthorizationError(
            f"task_transition attempt_id {attempt_id!r} belongs to "
            f"actor {attempt.actor!r}, not actor_id {actor_id!r}")
    _resolve_actor(host, signer_id, {"actor_id": actor_id})
    if str(payload.get("operation_key") or "") != attempt.operation_key:
        raise AuthorizationError(
            f"task_transition attempt_id {attempt_id!r} operation_key "
            f"{attempt.operation_key!r} does not match the presented "
            f"operation_key {payload.get('operation_key')!r}")
    if str(payload.get("idempotency_key") or "") != attempt.idempotency_key:
        raise AuthorizationError(
            f"task_transition attempt_id {attempt_id!r} "
            "idempotency_key does not match the ledger attempt")
    if attempt.status != "succeeded":
        raise AuthorizationError(
            f"task_transition to {status!r} refused: attempt_id "
            f"{attempt_id!r} ledger status is {attempt.status!r}, "
            "not 'succeeded'")
    plan_id = str(payload.get("plan_id") or "")
    task_id = str(payload.get("task_id") or "")
    if status in {"succeeded", "compensated"}:
        # P3/E2 first: an attempt already proving another task
        # is named as such, not merely as foreign evidence.
        proves = _attempt_proves_record(host, attempt.id)
        if proves is not None and (
                proves.get("plan_id") != plan_id
                or proves.get("task_id") != task_id):
            raise AuthorizationError(
                f"attempt already proves task "
                f"{proves.get('plan_id')}:{proves.get('task_id')}; "
                f"attempt_id {attempt.id!r} cannot also prove "
                f"{plan_id}:{task_id}")
    if getattr(attempt, "plan_id", "") != plan_id \
            or getattr(attempt, "task_id", "") != task_id:
        raise AuthorizationError(
            f"attempt does not belong to plan task "
            f"{plan_id}:{task_id}: attempt_id {attempt_id!r} was "
            f"recorded for plan_id="
            f"{getattr(attempt, 'plan_id', '')!r} task_id="
            f"{getattr(attempt, 'task_id', '')!r}; a carrier "
            "attempt outside the task definition is not evidence "
            "for this task")
    ledger_digest = digest(attempt.result or {})
    if str(payload.get("result_digest") or "") != ledger_digest:
        raise AuthorizationError(
            f"task_transition result_digest does not match the "
            f"kernel ledger result for attempt_id {attempt_id!r} "
            f"(result_digest {payload.get('result_digest')!r} != "
            f"{ledger_digest!r})")
    return attempt


def _human_task_exists(host: HostedSystem, human_task_id: str) -> bool:
    service = getattr(host.system, "human_tasks", None)
    tasks = getattr(service, "tasks", None)
    if isinstance(tasks, dict) and human_task_id in tasks:
        return True
    if host._store is not None:
        # MAC-verified record load; a forged row fails closed.
        return host._store.load_record(
            "human_tasks", human_task_id) is not None
    return False




def _kernel_resolve_refs(host: HostedSystem, plan_id: str,
                         value: Any) -> Any:
    """Resolve ``$task.path`` references from the kernel ledger.

    P3/E4: the referenced result is read by the task's pinned
    attempt_id from the gateway ledger -- never from a carrier
    value or the display mirror.  Model output keeps its
    untrusted mark, exactly as the orchestrator marks it.
    """
    if isinstance(value, str) and value.startswith("$"):
        parts = value[1:].split(".")
        ref_task = parts[0]
        record = _orchestration_get(
            host, "tasks", f"{plan_id}:{ref_task}")
        if record is None or not record.get("attempt_id"):
            raise AuthorizationError(
                f"plan task reference {value!r} cannot be resolved "
                "by the kernel: referenced task has no pinned "
                "attempt in the kernel ledger")
        # Q5: a carrier-seeded attempt_id on a task that never
        # succeeded proves nothing; the referenced task must be
        # succeeded/compensated in the kernel record and the
        # pinned attempt must belong to that very task.
        if record.get("status") not in {"succeeded", "compensated"}:
            raise AuthorizationError(
                f"plan task reference {value!r} cannot be resolved "
                "by the kernel: referenced task is not succeeded "
                "in the kernel task record")
        attempt = host.kernel.gateway.attempts.get(
            str(record["attempt_id"]))
        if attempt is None or attempt.status != "succeeded":
            raise AuthorizationError(
                f"plan task reference {value!r} cannot be resolved "
                "by the kernel: pinned attempt is not a succeeded "
                "ledger attempt")
        if getattr(attempt, "plan_id", "") != plan_id \
                or getattr(attempt, "task_id", "") != ref_task:
            raise AuthorizationError(
                f"plan task reference {value!r} cannot be resolved "
                "by the kernel: pinned attempt does not belong to "
                f"plan task {plan_id}:{ref_task}")
        current: Any = copy.deepcopy(attempt.result or {})
        # Q5: untrusted marking is derived from the ledger
        # attempt's operation kind, not only the carrier-written
        # record fields (which could strip the mark).
        spec = None
        catalog = getattr(host, "catalog", None)
        if catalog is not None:
            spec = catalog.specs.get(attempt.operation_key)
        if record.get("result_trust") == "untrusted" or \
                getattr(spec, "kind", "") == "model":
            current = {
                **current, "_untrusted": True,
                "_source_operation": attempt.operation_key}
        for part in parts[1:]:
            if not isinstance(current, dict) or part not in current:
                raise AuthorizationError(
                    f"plan task reference {value!r} path not found "
                    "in the kernel ledger result")
            current = current[part]
        return current
    if isinstance(value, dict):
        return {key: _kernel_resolve_refs(host, plan_id, item)
                for key, item in value.items()}
    if isinstance(value, list):
        return [_kernel_resolve_refs(host, plan_id, item)
                for item in value]
    return value


def _derived_budget_cost(host: HostedSystem, component_id: str,
                         operation_id: str) -> int:
    """Kernel-derived execute budget cost (Q5).

    The carrier used to name budget_cost, so it could undercharge
    the approval document and grant budgets by sending 1 for an
    expensive operation.  The kernel derives the cost from its
    own catalog spec (ceil(cost_units), at least 1; 1 when the
    kernel has no spec for the operation) and refuses a carrier
    value that disagrees.
    """
    import math
    catalog = getattr(host, "catalog", None)
    spec = catalog.specs.get(
        f"{component_id}:{operation_id}") if catalog else None
    cost = getattr(spec, "cost_units", 1.0)
    try:
        return max(1, int(math.ceil(float(cost))))
    except (TypeError, ValueError):
        return 1


def _validate_plan_task_execute(
        host: HostedSystem, payload: dict[str, Any],
        *, actor_id: str, bound_plan_id: str = "",
        bound_approval_id: str = "",
        budget_cost: int = 1) -> dict[str, Any] | None:
    """P3: a plan-task execute is measured on the saved plan.

    Returns None for a non-plan execute.  For a plan task the
    kernel loads the MAC-saved definition, compares
    component/operation/resource, resolves references itself and
    compares the final arguments, derives the idempotency key
    (a carrier-chosen key refuses), and enforces the call/budget
    bounds of the exact approval document that issued the
    session/grant (round 7, F13: never the latest document
    for the plan, and an expired/revoked/vanished bound
    document refuses).  A replay of a recorded attempt is
    measured but not charged again (F22), and compensation
    requires a prior execute attempt of the task (F21).
    Refusals happen before any attempt is recorded (E3).
    """
    plan_id = payload.get("plan_id")
    task_id = payload.get("task_id")
    if bound_plan_id:
        # Q1 (X2), explicit: a plan-bound session/grant never
        # falls through to a free off-plan execute.  Returning
        # None here would be the X2 hole, so absence -- or a
        # different plan -- is a refusal before any attempt.
        if plan_id != bound_plan_id or not task_id:
            raise AuthorizationError(
                f"{OFFPLAN_REFUSAL}: this session/grant is bound "
                f"to plan {bound_plan_id!r}; execute requires "
                f"plan_id={bound_plan_id!r} and a task_id of "
                "that plan, with the signed task definition's "
                "arguments")
    if plan_id is None and task_id is None:
        # Q5: plan-only fields without a plan are not silently
        # ignored; a stray task_phase/attempt_no refuses.
        if payload.get("task_phase") is not None \
                or payload.get("attempt_no") is not None:
            raise ValidationError(
                "task_phase/attempt_no require plan_id and "
                "task_id; plan-task fields on an off-plan "
                "execute are refused, not ignored")
        return None
    if not isinstance(plan_id, str) or not plan_id \
            or not isinstance(task_id, str) or not task_id:
        raise ValidationError(
            "plan task execute requires both plan_id and task_id")
    phase = str(payload.get("task_phase") or "execute")
    if phase not in {"execute", "poll", "compensate"}:
        raise ValidationError(f"unknown task_phase: {phase!r}")
    if payload.get("idempotency_key"):
        raise AuthorizationError(
            "idempotency_key for a plan task is derived by the "
            "kernel from plan_id/task_id/attempt_no; a "
            "carrier-chosen idempotency key is refused")
    plan_exists, task, _unused = _plan_task_lookup(
        host, plan_id, task_id)
    if not plan_exists:
        raise AuthorizationError(
            f"plan task execute for unknown plan_id {plan_id!r}; "
            "save the plan with plan_save first")
    # Round 7 (F13/F15): the measuring document is the one
    # bound to this session/grant, live -- not the latest
    # document registered for the plan_id.
    approval = None
    if bound_approval_id:
        approval = _approval_live_or_refuse(
            host, bound_approval_id)
        if approval.get("plan_id") != plan_id:
            raise AuthorizationError(
                f"session/grant is bound to plan approval "
                f"{bound_approval_id!r} for plan "
                f"{approval.get('plan_id')!r}, not plan "
                f"{plan_id!r}; refusing to execute under "
                "another document")
    elif bound_plan_id:
        raise AuthorizationError(
            f"session/grant is bound to plan {bound_plan_id!r} "
            "but carries no approval document binding (the "
            "document that issued it is gone); refusing to "
            "execute under another document for the same plan")
    else:
        registered = _approvals_for_plan(host, plan_id)
        if registered:
            raise AuthorizationError(
                f"plan {plan_id!r} has registered approval "
                f"document(s) {[r.get('id') for r in registered]} "
                "but this session/grant is not bound to any of "
                "them; open the session from the approval "
                "document (or its grant) that authorizes this "
                "execution")
    if approval is not None and \
            approval.get("plan_definition_digest") != \
            _saved_plan_definition_digest(host, plan_id):
        raise AuthorizationError(
            "plan definition digest does not match the owner's "
            f"approval {approval.get('id')!r} bound to this "
            f"session/grant for plan {plan_id!r}; refusing to "
            "execute a definition that document did not sign")
    if task is None:
        raise AuthorizationError(
            f"task_id {task_id!r} is not a task of plan "
            f"{plan_id!r}")
    component_id = str(payload.get("component_id", ""))
    operation_id = str(payload.get("operation_id", ""))
    arguments = dict(payload.get("arguments") or {})
    if phase == "poll":
        # Human-task polling is part of the plan, not a wildcard:
        # only check_task, only for the task's pinned human task.
        if operation_id != "check_task":
            raise AuthorizationError(
                "plan task poll phase may only execute check_task, "
                f"not {component_id}:{operation_id}")
        record = _orchestration_get(
            host, "tasks", f"{plan_id}:{task_id}")
        pinned = str((record or {}).get("human_task_id") or "")
        if not pinned or str(
                arguments.get("human_task_id") or "") != pinned:
            raise AuthorizationError(
                "plan task poll human_task_id does not match the "
                "kernel task record")
        if set(arguments) - {"human_task_id", "assignee"}:
            raise AuthorizationError(
                "plan task poll arguments may only carry "
                "human_task_id/assignee")
        expected_arguments = arguments
    else:
        if phase == "compensate":
            definition = task.get("compensation") or {}
            if not definition:
                raise AuthorizationError(
                    f"plan task {plan_id}:{task_id} has no "
                    "compensation definition")
            pinned_component = str(definition.get("component_id", ""))
            pinned_operation = str(definition.get("operation_id", ""))
            raw_arguments = definition.get("arguments") or {}
            task_resource = str(
                definition.get("resource", task.get("resource", "")))
        else:
            pinned_component = str(task.get("component_id", ""))
            pinned_operation = str(task.get("operation_id", ""))
            raw_arguments = task.get("arguments") or {}
            task_resource = str(task.get("resource", ""))
        if pinned_component and pinned_operation:
            if (component_id, operation_id) != (
                    pinned_component, pinned_operation):
                raise AuthorizationError(
                    f"plan task {plan_id}:{task_id} pins operation "
                    f"{pinned_component}:{pinned_operation}, not "
                    f"{component_id}:{operation_id}")
        elif phase == "execute" and task.get("capability"):
            spec = None
            catalog = getattr(host, "catalog", None)
            if catalog is not None:
                spec = catalog.specs.get(
                    f"{component_id}:{operation_id}")
            capability = getattr(spec, "capability", None) or \
                getattr(spec, "discovery_tag", None)
            # Q5: an operation with no catalog spec cannot prove
            # it provides the signed capability; unknown is not
            # a pass (the comparison was conditional on the
            # spec existing).
            if catalog is not None and capability != task["capability"]:
                raise AuthorizationError(
                    f"plan task {plan_id}:{task_id} capability "
                    f"{task['capability']!r} does not match "
                    f"operation {component_id}:{operation_id} "
                    f"(capability {capability!r})")
        expected_arguments = _kernel_resolve_refs(
            host, plan_id, copy.deepcopy(raw_arguments))
        if digest(arguments) != digest(expected_arguments):
            raise AuthorizationError(
                f"execute arguments do not match plan task "
                f"{plan_id}:{task_id} definition after kernel "
                "reference resolution; the carrier cannot inject "
                "arguments the plan did not ask for")
        resource = payload.get("resource")
        if resource is not None and task_resource \
                and "{" not in task_resource \
                and str(resource) != task_resource:
            component = host.registry.get(component_id)
            operation = component.operation(operation_id) \
                if component else None
            derived = None
            if operation is not None and \
                    operation.resource_template.strip() not in {
                        "", "none"}:
                try:
                    derived = operation.derive_resource(
                        expected_arguments)
                except Exception:  # noqa: BLE001
                    derived = None
            if derived is None or str(resource) != derived:
                raise AuthorizationError(
                    f"execute resource {resource!r} does not match "
                    f"plan task {plan_id}:{task_id} resource "
                    f"{task_resource!r}")
    attempt_no = payload.get("attempt_no", 1)
    if isinstance(attempt_no, bool) \
            or not isinstance(attempt_no, int) or attempt_no < 1:
        raise ValidationError(
            "plan task attempt_no must be an integer >= 1")
    if phase in {"execute", "compensate"}:
        # Q5: attempt_no feeds the kernel-derived idempotency
        # key, so an unbounded carrier attempt_no is a fresh
        # execution of a task whose signed retries are spent.
        retries = task.get("retries", 0)
        if isinstance(retries, bool) \
                or not isinstance(retries, int) \
                or not 0 <= retries <= 10:
            raise ValidationError(
                f"plan task {plan_id}:{task_id} retries must be "
                "an integer between 0 and 10")
        if attempt_no > retries + 1:
            raise AuthorizationError(
                f"plan task {plan_id}:{task_id} attempt_no "
                f"{attempt_no} exceeds the signed retries bound "
                f"({retries} retries, at most {retries + 1} "
                "attempts); a carrier-chosen attempt_no cannot "
                "re-execute a spent task")
    derived_key = plan_task_idempotency_key(
        plan_id, task_id, phase, attempt_no)
    # Round 7 (F21/F22): the attempt ledger decides replay
    # and compensation eligibility before any counter moves.
    # A replay (same actor, operation and kernel-derived key
    # already recorded for this task) returns the recorded
    # result through the gateway and must not burn the
    # document's call/budget counters a second time.
    operation_key = f"{component_id}:{operation_id}"
    ledger = list(host.kernel.gateway.attempts.values())
    replay = any(
        attempt.idempotency_key == derived_key
        and attempt.actor == actor_id
        and attempt.operation_key == operation_key
        and attempt.plan_id == plan_id
        and attempt.task_id == task_id
        for attempt in ledger)
    if phase == "compensate" and not replay:
        prior_execute = [
            attempt for attempt in ledger
            if attempt.plan_id == plan_id
            and attempt.task_id == task_id
            and attempt.task_phase == "execute"
            and attempt.status in {"succeeded", "unknown_outcome"}]
        if not prior_execute:
            raise AuthorizationError(
                f"plan task {plan_id}:{task_id} compensation "
                "refused: no prior execute attempt of this task "
                "succeeded (or ended unknown) in the kernel "
                "ledger; compensation undoes an effect, it is "
                "not a free-standing execution")
        prior_compensation = [
            attempt for attempt in ledger
            if attempt.plan_id == plan_id
            and attempt.task_id == task_id
            and attempt.task_phase == "compensate"
            and attempt.status == "succeeded"]
        if prior_compensation:
            raise AuthorizationError(
                f"plan task {plan_id}:{task_id} compensation "
                "refused: a compensation attempt already "
                "succeeded for this task; repeating compensation "
                "with a new attempt_no would apply the undo "
                "twice (replay the recorded attempt instead)")
    if approval is not None and not replay:
        # Q5: budget_cost here is kernel-derived (parameter),
        # never the carrier's number.
        if int(approval.get("calls_used", 0)) + 1 > int(
                approval.get("max_calls", 0)) or int(
                approval.get("budget_used", 0)) + budget_cost > int(
                approval.get("budget_units", 0)):
            host.kernel.audit.append(
                "plan_approval.budget_refused", actor=actor_id,
                subject=str(approval.get("id")),
                payload={"plan_id": plan_id, "task_id": task_id,
                         "max_calls": approval.get("max_calls"),
                         "calls_used": approval.get("calls_used"),
                         "budget_units":
                             approval.get("budget_units"),
                         "budget_used":
                             approval.get("budget_used")})
            raise AuthorizationError(
                f"plan approval {approval.get('id')!r} budget "
                "exceeded: max_calls/budget_units bound reached; "
                "the owner's document does not cover this call")
        approval["calls_used"] = int(
            approval.get("calls_used", 0)) + 1
        approval["budget_used"] = int(
            approval.get("budget_used", 0)) + budget_cost
        _approval_put(host, approval)
    return {
        "plan_id": plan_id, "task_id": task_id,
        "task_phase": phase, "idempotency_key": derived_key,
        "budget_cost": budget_cost, "replay": replay,
        "plan_approval_id": bound_approval_id,
        "arguments": expected_arguments}


def _handle_plan_save(host: HostedSystem, signer_id: str,
                      payload: dict[str, Any]) -> dict[str, Any]:
    record = payload.get("record")
    if not isinstance(record, dict):
        raise ValidationError("plan_save requires a plan record object")
    plan_id = record.get("id")
    if not isinstance(plan_id, str) or not plan_id or len(plan_id) > 200:
        raise ValidationError("plan record id must be a bounded string")
    if not isinstance(record.get("goal"), str):
        raise ValidationError("plan record goal must be a string")
    tasks = record.get("tasks")
    if not isinstance(tasks, list) or not 1 <= len(tasks) <= 10_000:
        raise ValidationError("plan record tasks must be a bounded list")
    task_ids = [task.get("id") if isinstance(task, dict) else None
                for task in tasks]
    if any(not isinstance(task_id, str) or not task_id
           for task_id in task_ids) or len(set(task_ids)) != len(task_ids):
        raise ValidationError("plan record task ids must be unique strings")
    for task in tasks:
        retries = task.get("retries", 0) if isinstance(task, dict) else 0
        if isinstance(retries, bool) or not isinstance(retries, int) \
                or not 0 <= retries <= 10:
            raise ValidationError(
                "plan task retries must be an integer between "
                "0 and 10")
    status = str(record.get("status") or "")
    if status not in _PLAN_STATUSES:
        raise ValidationError(f"unknown plan status: {status!r}")
    # P1/E6: a plan with registered owner approvals may only
    # be saved with a definition one of those documents
    # signed exactly (round 7: some document, not silently
    # the latest -- documents A and B may approve different
    # definitions of one plan_id).
    registered = _approvals_for_plan(host, plan_id)
    record_digest = plan_definition_digest(record)
    if registered and not any(
            approval.get("plan_definition_digest") == record_digest
            for approval in registered):
        raise AuthorizationError(
            "plan definition digest does not match the owner's "
            f"approval document(s) "
            f"{[r.get('id') for r in registered]} for "
            f"plan {plan_id!r}; the carrier cannot edit an "
            "approved plan (task, argument, resource or budget)")
    existing_status = _saved_plan_status(host, plan_id)
    existing = existing_status is not None
    if existing and _saved_plan_definition_digest(host, plan_id) != \
            record_digest:
        raise AuthorizationError(
            f"plan {plan_id!r} already exists with a different "
            "definition; plan definitions are immutable in the kernel")
    root_grant_id = str(record.get("root_grant_id") or "")
    if root_grant_id and host.kernel.authority.verify(root_grant_id) is None:
        raise AuthorizationError(
            f"plan root_grant_id {root_grant_id!r} is not a grant "
            "in the kernel authority ledger")
    if status == "succeeded":
        # A plan is succeeded only when every task record in the
        # kernel is succeeded/compensated; the wrapper cannot
        # declare success over pending/forged task states.
        for task_id in task_ids:
            task_record = _orchestration_get(
                host, "tasks", f"{plan_id}:{task_id}")
            if task_record is None or task_record.get("status") not in {
                    "succeeded", "compensated"}:
                raise AuthorizationError(
                    f"plan {plan_id!r} cannot be saved as succeeded: "
                    f"task {task_id!r} is not succeeded/compensated "
                    "in the kernel task records")
    _orchestration_put(host, "plans", record)
    if not existing or existing_status != status:
        host.kernel.audit.append(
            "orchestration.plan_saved", actor=signer_id,
            subject=plan_id,
            payload={"status": status,
                     "transport_principal": signer_id})
    return {"plan": record, "saved": True}


def _handle_task_transition(host: HostedSystem, signer_id: str,
                            payload: dict[str, Any]) -> dict[str, Any]:
    plan_id = str(payload.get("plan_id") or "")
    task_id = str(payload.get("task_id") or "")
    status = str(payload.get("status") or "")
    if not plan_id or not task_id:
        raise ValidationError(
            "task_transition requires plan_id and task_id")
    if status not in _TASK_STATUSES:
        raise ValidationError(f"unknown task status: {status!r}")
    attempt = None
    if status in {"succeeded", "compensated"}:
        attempt = _validate_attempt_evidence(
            host, signer_id, payload, status)
    elif status == "waiting_human":
        human_task_id = str(payload.get("human_task_id") or "")
        if payload.get("attempt_id"):
            attempt = _validate_attempt_evidence(
                host, signer_id, payload, status)
        # The human task object must exist in the kernel, or be
        # the object a succeeded assign/poll attempt in the kernel
        # ledger returned (an external company/human channel: the
        # ledger result naming this human_task_id is the kernel
        # evidence; a bare payload assertion is not).
        ledger_names_task = attempt is not None and \
            str((attempt.result or {}).get("human_task_id") or "") == \
            human_task_id and bool(human_task_id)
        if not human_task_id or not (
                _human_task_exists(host, human_task_id)
                or ledger_names_task):
            raise AuthorizationError(
                "task_transition to 'waiting_human' requires "
                f"human_task_id of a human task in the kernel; "
                f"{human_task_id!r} does not exist")
    elif status == "waiting_approval":
        approval_id = str(payload.get("approval_id") or "")
        if not approval_id or approval_id not in \
                host.kernel.approvals.approvals:
            raise AuthorizationError(
                "task_transition to 'waiting_approval' requires "
                f"approval_id of an approval in the kernel; "
                f"{approval_id!r} does not exist")
        if payload.get("attempt_id"):
            attempt = _validate_attempt_evidence(
                host, signer_id, payload, status)
    actor_id = str(payload.get("actor_id") or "")
    if actor_id and attempt is None:
        # The actor reference must be bound to the signing wrapper
        # (T2); identity is never taken from the payload alone.
        _resolve_actor(host, signer_id, {"actor_id": actor_id})
    plan_exists, task_definition, _unused = _plan_task_lookup(
        host, plan_id, task_id)
    if not plan_exists:
        raise ValidationError(
            f"task_transition for unknown plan_id {plan_id!r}; "
            "save the plan with plan_save first")
    if task_definition is None:
        raise ValidationError(
            f"task_id {task_id!r} is not a task of plan {plan_id!r}")
    record_id = f"{plan_id}:{task_id}"
    existing = _orchestration_get(host, "tasks", record_id)
    existing_status = existing.get("status") if existing else None
    if status not in _TASK_TRANSITIONS.get(existing_status, frozenset()):
        raise AuthorizationError(
            f"task transition {existing_status!r} -> {status!r} "
            f"for {record_id!r} is not a legal transition")
    if status == "succeeded" and existing_status == "succeeded" and \
            existing.get("attempt_id") != payload.get("attempt_id"):
        raise AuthorizationError(
            "succeeded task attempt_id cannot be swapped; the "
            "ledger attempt that proved success is fixed")
    if status in {"succeeded", "compensated"} and attempt is not None:
        # P3/E2: one attempt proves one task, kernel-indexed.
        proves = _attempt_proves_record(host, attempt.id)
        if proves is not None and (
                proves.get("plan_id") != plan_id
                or proves.get("task_id") != task_id):
            raise AuthorizationError(
                f"attempt already proves task "
                f"{proves.get('plan_id')}:{proves.get('task_id')}; "
                f"attempt_id {attempt.id!r} cannot also prove "
                f"{plan_id}:{task_id}")
    # Q5: evidence/display fields are not carrier-writable
    # assertions.  Attempt/compensation evidence may only enter
    # the kernel record through _validate_attempt_evidence
    # above; seeding attempt_id/result_digest on a pending or
    # running task (then resolving $task references from it, or
    # pinning a human task for poll) is refused.  Display fields
    # are bounded, and succeeded/compensated selection/trust are
    # derived from the ledger attempt below.
    existing_record = existing or {}
    if attempt is None:
        for field in ("attempt_id", "result_digest",
                      "compensation_attempt_id",
                      "compensation_result_digest"):
            seeded = str(payload.get(field) or "")
            if seeded and seeded != str(
                    existing_record.get(field, "") or ""):
                raise AuthorizationError(
                    f"task_transition {field} cannot be seeded "
                    f"on a {status!r} task without validated "
                    "attempt evidence; evidence enters the kernel "
                    "record only from the attempt ledger")
    if status != "waiting_human":
        seeded_human = str(payload.get("human_task_id") or "")
        if seeded_human and seeded_human != str(
                existing_record.get("human_task_id", "") or ""):
            raise AuthorizationError(
                "task_transition human_task_id may only be set "
                "by a waiting_human transition naming a human "
                "task in the kernel; it cannot be pre-seeded "
                "for a later poll")
    if status != "waiting_approval":
        # The orchestrator records the approval it requested
        # before the waiting_approval transition; a real kernel
        # approval id may be carried, an invented one may not
        # be seeded into the record.
        seeded_approval = str(payload.get("approval_id") or "")
        if seeded_approval and seeded_approval != str(
                existing_record.get("approval_id", "") or "") \
                and seeded_approval not in \
                host.kernel.approvals.approvals:
            raise AuthorizationError(
                "task_transition approval_id does not name an "
                "approval in the kernel; it cannot be seeded "
                "into the task record")
    task_definition = task_definition or {}
    retries = task_definition.get("retries", 0)
    if isinstance(retries, bool) or not isinstance(retries, int) \
            or not 0 <= retries <= 10:
        retries = 0
    attempts_value = payload.get(
        "attempts", existing_record.get("attempts", 0))
    if isinstance(attempts_value, bool) \
            or not isinstance(attempts_value, int) \
            or not 0 <= attempts_value <= retries + 1:
        raise ValidationError(
            f"task_transition attempts {attempts_value!r} must "
            f"be an integer between 0 and {retries + 1} (the "
            "task definition's retries bound)")
    latency_value = payload.get(
        "latency_ms", existing_record.get("latency_ms", 0.0))
    if isinstance(latency_value, bool) \
            or not isinstance(latency_value, (int, float)) \
            or not 0 <= float(latency_value) <= 31 * 24 * 3600 * 1000:
        raise ValidationError(
            f"task_transition latency_ms {latency_value!r} must "
            "be a bounded non-negative number")
    for field, cap in (("error", 2000), ("selection_reason", 1000)):
        value = payload.get(field, existing_record.get(field, ""))
        if value is not None and len(str(value)) > cap:
            raise ValidationError(
                f"task_transition {field} exceeds {cap} "
                "characters; display fields are bounded")
    if status in {"succeeded", "compensated"} and str(
            payload.get("error") or ""):
        raise ValidationError(
            f"task_transition to {status!r} cannot carry an "
            "error; a succeeded task's record is kernel-derived")
    trust_value = str(payload.get(
        "result_trust", existing_record.get("result_trust", "")) or "")
    if trust_value not in {"", "untrusted"}:
        raise ValidationError(
            f"task_transition result_trust {trust_value!r} must "
            "be '' or 'untrusted'")
    known_operations = {
        f"{component.id}:{operation.id}"
        for component in host.registry.components.values()
        for operation in component.operations}
    catalog = getattr(host, "catalog", None)
    if catalog is not None:
        known_operations.update(catalog.specs)
    selected_value = str(payload.get(
        "selected_operation",
        existing_record.get("selected_operation", "")) or "")
    if selected_value and known_operations \
            and selected_value not in known_operations:
        raise ValidationError(
            f"task_transition selected_operation "
            f"{selected_value!r} is not an operation in the "
            "kernel catalog/registry")
    shortlist_value = payload.get(
        "shortlist", existing_record.get("shortlist", []))
    if not isinstance(shortlist_value, list) \
            or len(shortlist_value) > 50 or any(
                not isinstance(item, str)
                or (known_operations
                    and item not in known_operations)
                for item in shortlist_value):
        raise ValidationError(
            "task_transition shortlist must be a bounded list "
            "of operations in the kernel catalog/registry")
    updated_value = payload.get("updated_at")
    if updated_value:
        try:
            parsed_updated = datetime.fromisoformat(
                str(updated_value).replace("Z", "+00:00"))
        except ValueError:
            raise ValidationError(
                "task_transition updated_at must be ISO-8601"
            ) from None
        if parsed_updated.tzinfo is None:
            from datetime import timezone as _tz
            parsed_updated = parsed_updated.replace(tzinfo=_tz.utc)
        if parsed_updated > utcnow() + timedelta(seconds=300):
            raise ValidationError(
                "task_transition updated_at is in the future; "
                "the kernel stamps task records itself")
    if "result" in payload and payload.get("result") is not None:
        import json as _json
        if len(_json.dumps(payload["result"], default=str)) > 1_000_000:
            raise ValidationError(
                "task_transition result mirror exceeds the "
                "bounded display size")
    record: dict[str, Any] = dict(existing or {})
    record.update({
        "id": record_id, "plan_id": plan_id, "task_id": task_id,
        "status": status,
        "attempts": attempts_value,
        "selected_operation": str(payload.get(
            "selected_operation",
            record.get("selected_operation", "")) or ""),
        "shortlist": list(shortlist_value),
        "selection_reason": str(payload.get(
            "selection_reason",
            record.get("selection_reason", "")) or ""),
        "result_trust": str(payload.get(
            "result_trust", record.get("result_trust", "")) or ""),
        "error": str(payload.get("error", record.get("error", "")) or ""),
        "human_task_id": str(payload.get(
            "human_task_id", record.get("human_task_id", "")) or ""),
        "approval_id": str(payload.get(
            "approval_id", record.get("approval_id", "")) or ""),
        "context_id": str(payload.get(
            "context_id", record.get("context_id", "")) or ""),
        "latency_ms": float(latency_value),
        # Q5: kernel-stamped, never carrier-asserted.
        "updated_at": utcnow().isoformat(),
    })
    if actor_id:
        record["actor_id"] = actor_id
    else:
        record.setdefault("actor_id", "")
    if status in {"succeeded", "compensated"} and attempt is not None:
        # Q5: selection and trust come from the ledger attempt,
        # so the carrier cannot strip a model result's
        # untrusted mark or rename its source operation.
        record["selected_operation"] = attempt.operation_key
        spec = catalog.specs.get(attempt.operation_key) \
            if catalog is not None else None
        # "untrusted" is the restrictive direction: a carrier
        # assertion of it is kept, stripping it is not.
        record["result_trust"] = (
            "untrusted"
            if getattr(spec, "kind", "") == "model"
            or trust_value == "untrusted"
            or existing_record.get("result_trust") == "untrusted"
            else "")
    if status == "succeeded":
        # Kernel-written mirror from the ledger attempt; the
        # payload result is never trusted for a succeeded task.
        record["attempt_id"] = str(payload.get("attempt_id") or "")
        record["operation_key"] = str(payload.get("operation_key") or "")
        record["idempotency_key"] = str(
            payload.get("idempotency_key") or "")
        record["result_digest"] = str(payload.get("result_digest") or "")
        if attempt is not None:
            record["result"] = copy.deepcopy(attempt.result or {})
        else:
            record["result"] = payload.get("result")
    elif status == "compensated":
        # Compensation evidence is its own ledger attempt; the
        # original attempt_id/result_digest stay fixed.
        record["compensation_attempt_id"] = str(
            payload.get("attempt_id") or "")
        record["compensation_result_digest"] = str(
            payload.get("result_digest") or "")
        record["compensation_operation_key"] = str(
            payload.get("operation_key") or "")
        record["compensation_idempotency_key"] = str(
            payload.get("idempotency_key") or "")
        if attempt is not None:
            base = dict(record.get("result") or {})
            base["compensation"] = copy.deepcopy(attempt.result or {})
            record["result"] = base
    else:
        # Q5: only non-evidence references may be carried here;
        # attempt/result/compensation evidence was refused
        # above unless validated, and validated waiting states
        # overwrite from the ledger attempt below.
        for field in ("operation_key", "idempotency_key",
                      "compensation_operation_key",
                      "compensation_idempotency_key"):
            if payload.get(field):
                record[field] = str(payload[field])
            else:
                record.setdefault(field, "")
        for field in ("attempt_id", "result_digest",
                      "compensation_attempt_id",
                      "compensation_result_digest"):
            record.setdefault(field, "")
        if attempt is not None:
            # waiting_human via a succeeded assign/poll attempt:
            # mirror is that attempt's ledger result.
            record["attempt_id"] = attempt.id
            record["operation_key"] = attempt.operation_key
            record["idempotency_key"] = attempt.idempotency_key
            record["result_digest"] = digest(attempt.result or {})
            record["result"] = copy.deepcopy(attempt.result or {})
        elif "result" in payload:
            # Display mirror only for non-succeeded states; it is
            # never read as a decision input (resume re-reads the
            # ledger by attempt_id for succeeded tasks).
            record["result"] = payload.get("result")
        else:
            record.setdefault("result", None)
    _orchestration_put(host, "tasks", record)
    if status in {"succeeded", "compensated"} and attempt is not None:
        proves_record = {
            "id": attempt.id, "plan_id": plan_id,
            "task_id": task_id, "actor_id": actor_id,
            "status": status,
            "proved_at": utcnow().isoformat()}
        if host._store is not None:
            host._store.save_record("attempt_proves", proves_record)
        else:
            _proves_put(host, proves_record)
    host.kernel.audit.append(
        "orchestration.task_transition",
        actor=actor_id or signer_id, subject=record_id,
        payload={"plan_id": plan_id, "task_id": task_id,
                 "status": status,
                 "attempt_id": record.get("attempt_id", ""),
                 "result_digest": record.get("result_digest", ""),
                 "transport_principal": signer_id})
    return {"task": record, "saved": True}


def _handle_attempt_result(host: HostedSystem, signer_id: str,
                           payload: dict[str, Any]) -> dict[str, Any]:
    """U3 resume: re-read a succeeded result from the ledger."""
    attempt_id = str(payload.get("attempt_id") or "")
    if not attempt_id:
        raise ValidationError(
            "attempt_result requires attempt_id of a kernel attempt")
    actor_id = str(payload.get("actor_id") or "")
    if not actor_id:
        raise ValidationError("attempt_result requires actor_id")
    _resolve_actor(host, signer_id, {"actor_id": actor_id})
    attempt = host.kernel.gateway.attempts.get(attempt_id)
    if attempt is None:
        raise AuthorizationError(
            f"attempt_id {attempt_id!r} is not in the kernel "
            "attempt ledger; refusing to trust any stored mirror")
    if attempt.actor != actor_id:
        raise AuthorizationError(
            f"attempt_id {attempt_id!r} belongs to actor "
            f"{attempt.actor!r}, not actor_id {actor_id!r}")
    operation_key = str(payload.get("operation_key") or "")
    if operation_key and operation_key != attempt.operation_key:
        raise AuthorizationError(
            f"attempt_id {attempt_id!r} operation_key does not match")
    idempotency_key = str(payload.get("idempotency_key") or "")
    if idempotency_key and idempotency_key != attempt.idempotency_key:
        raise AuthorizationError(
            f"attempt_id {attempt_id!r} idempotency_key does not match")
    if attempt.status != "succeeded":
        raise AuthorizationError(
            f"attempt_id {attempt_id!r} ledger status is "
            f"{attempt.status!r}, not 'succeeded'; no result to resume")
    return {
        "attempt_id": attempt.id, "status": attempt.status,
        "result": copy.deepcopy(attempt.result or {}),
        "result_digest": digest(attempt.result or {}),
        "actor_id": attempt.actor,
        "operation_key": attempt.operation_key,
        "idempotency_key": attempt.idempotency_key}


def dispatch(host: HostedSystem, principal_id: str, message: str,
             payload: dict[str, Any], *,
             transport: str = "process",
             peer_uid: int | None = None) -> dict[str, Any]:
    kernel = host.kernel
    gateway = kernel.gateway
    # No dispatch-wide lock: gateway/registry/authority carry their
    # own locks, and a workflow handler re-enters execute from other
    # threads -- a dispatch lock deadlocks the sub-DAG.
    # T1 first: who is speaking -- role from the signer's registry
    # record, never from the payload (a runtime wrapper sending
    # grant_issue_root is refused for its role, A4).  Then T9:
    # the message's exact fields for this profile (A10).
    if message not in DISPATCH_TABLES.get(host.profile, {}):
        # U3: a message absent from this profile's table (e.g.
        # record_save on universal-service) is unknown, whatever
        # role the signer holds.
        raise ValidationError(
            f"unknown kernel message: {message!r} for profile "
            f"{host.profile!r}")
    if message == "admin_join":
        # U4: unenrolled joiner; no RPC role exists to check.
        # The server verified the outer envelope against the key
        # being enrolled and supplies peer_uid from SO_PEERCRED;
        # in-process transport has no peercred and refuses in
        # the registry.  Simulated profiles have no founding
        # quorum to prove and refuse there too.
        _check_dispatch_table(host, message, payload)
        if str(payload.get("principal_id", "")) != principal_id:
            raise ValidationError(
                "admin join principal_id does not match the "
                "envelope signer")
        record = kernel.join_founding_admin(
            envelope=payload["envelope"],
            principal_id=principal_id,
            kind=str(payload.get("kind", "human")),
            controller=str(payload.get("controller", "")),
            key_bytes=bytes.fromhex(str(payload["key_hex"])),
            peer_uid=peer_uid)
        return {"principal": record.id, "kind": record.kind,
                "controller": record.controller,
                "roles": sorted(record.roles), "trust": record.trust,
                "os_uid": record.os_uid,
                "os_uid_source": record.os_uid_source,
                "founding_via": record.founding_via,
                "enrollment_root": list(record.enrollment_root),
                "deployment_mode": kernel.principals.deployment_mode,
                "approval_independence":
                    kernel.principals.approval_independence(),
                "sod_warning_ar":
                    kernel.principals.sod_warning_ar()}
    signer = _check_rpc_role(host, principal_id, message)
    _check_dispatch_table(host, message, payload)
    if message == "status":
        external_events = sum(
            1 for event in kernel.audit.events
            if event.event_type.startswith("external."))
        return {
            "ok": True, "principal": principal_id,
            "profile": host.profile,
            # T9: in-process use is labelled dev, never "process".
            "kernel_mode": (
                "in_process (dev)" if transport == "in_process"
                else "process"),
            "bootstrap_mode": host.bootstrap_mode,
            "simulated": kernel.simulated,
            # Q4: computed trust model + peercred/key custody.
            **_computed_trust(kernel),
            "peercred_available": host.peercred_available,
            "peercred": (
                "so_peercred" if host.peercred_available
                else "unavailable" if host.peercred_available is False
                else "not_applicable_in_process_dev"),
            "signer_os_uid_registered":
                getattr(signer, "os_uid", None),
            "kernel_key_location": _kernel_key_location(host),
            "trust": (
                "simulated_legacy"
                if kernel.principals.simulated_legacy_principals()
                else "simulated" if kernel.simulated else "enrolled"),
            "owner_enrolled": kernel.principals.has_real_owner(),
            "simulated_legacy_principals": [
                record.id for record in
                kernel.principals.simulated_legacy_principals()],
            "principal_roles": sorted(signer.roles),
            "attempts": len(gateway.attempts),
            "audit_events": len(kernel.audit.events),
            # T5: kernel-written vs external.* events, separately.
            "kernel_events": len(kernel.audit.events) - external_events,
            "external_events": external_events,
            "actor_bindings": len(_actor_bindings(host).bindings),
            # U6: live actor sessions (keys never leave the kernel
            # except once at open; count only here).
            "actor_sessions": _actor_sessions(host).live_count(),
            # Round 5 P4/P6: declared owner-key custody + live
            # plan approval documents, named in status.
            "owner_key_in_process": _owner_key_delegated(host),
            "owner_key_warning_ar": (
                OWNER_KEY_DELEGATION_WARNING_AR
                if _owner_key_delegated(host) else None),
            # Q5 STOP accounting: authority fields whose
            # generated attack cannot run yet (pending
            # plan_approval_revoke row until Q6), named+counted.
            "authority_fields_unattacked": len(
                _authority_fields_unattacked()),
            "authority_fields_unattacked_names":
                _authority_fields_unattacked(),
            "plan_approvals_active": sum(
                1 for record in _approval_records(host)
                if not _approval_expired(record)
                and record.get("status") != "revoked"),
            "plan_approvals_revoked": len(
                _revocation_records(host)),
            # P7: humans per key algorithm; legacy HMAC humans
            # are counted, never hidden.
            "human_key_algs":
                kernel.principals.human_key_algs(),
            # P9: OS-account separation is not proof of distinct
            # people; creating a second account defeats it.
            "approval_independence_detail_ar": (
                "فصل بحسابات نظام تشغيل، لا إثبات لأشخاص مختلفين"
                if kernel.principals.approval_independence()
                == "quorum_os_separated" else None),
            # U2: unresolved identity collisions, named in status;
            # execution under those names refuses until resolved.
            "identity_conflicts": (
                kernel.identities.conflicts()
                if getattr(kernel, "identities", None) is not None
                else []),
            "context_packs": len(_contexts(host).contexts),
            # T8/U4: deployment mode + graded independence +
            # Arabic SoD warning for the unproven grades.
            "deployment_mode": kernel.principals.deployment_mode,
            "quorum_k": kernel.principals.quorum_k,
            "approval_independence":
                kernel.principals.approval_independence(),
            "sod_warning_ar": kernel.principals.sod_warning_ar(),
            # U5: wrappers lacking the SO_PEERCRED layer, named.
            "wrappers_without_peercred":
                kernel.principals.wrappers_without_peercred(),
            "audit_chain_valid": kernel.audit.verify(),
            "counts": host.registry.counts(),
            "shared": {
                "http_calls": (getattr(host.system, "shared", None) or {}).get("http_calls"),
                "notes": dict((getattr(host.system, "shared", None) or {}).get("notes", {})),
            },
        }
    if message == "execute":
        # T2+T3+T10: actor identity from its binding to the signer,
        # context from the kernel registry by context_id only, and
        # the resource bound by the operation's resource_template.
        # Every violation is named in one refusal.
        try:
            actor, context = _resolve_actor_context(
                host, principal_id, payload)
        except Exception as exc:  # noqa: BLE001 - aggregated below
            violation = _resource_violation(host, payload)
            if violation:
                raise IdentityError(
                    f"{exc}; {violation}") from None
            raise
        violation = _resource_violation(host, payload)
        if violation:
            raise AuthorizationError(violation)
        grant_id = payload.get("grant_id")
        if grant_id:
            grant = kernel.authority.verify(str(grant_id))
            if grant is not None and grant.context_pack_id and \
                    grant.context_pack_id != context.id:
                raise AuthorizationError(
                    f"grant.context_pack_id {grant.context_pack_id!r} "
                    f"does not match context_id {context.id!r}; a "
                    "grant executes only under the context pack it "
                    "was issued for")
        # U6: the carrier must also hold the actor's session for
        # this context/grant (or an ancestor grant it narrowed
        # from); refused before any attempt is recorded (D10/D11).
        session = _require_actor_session(
            host, principal_id, payload, actor_id=actor.id,
            context_id=context.id,
            grant_id=str(grant_id) if grant_id else None)
        # P3: plan-task executes are measured on the saved plan
        # definition; the kernel resolves references and derives
        # the idempotency key, and stamps the attempt binding.
        budget_cost = _derived_budget_cost(
            host, str(payload.get("component_id", "")),
            str(payload.get("operation_id", "")))
        if payload.get("budget_cost") is not None and \
                payload.get("budget_cost") != budget_cost:
            raise AuthorizationError(
                f"budget_cost {payload.get('budget_cost')!r} does "
                f"not match the kernel-derived cost {budget_cost} "
                "for this operation; the carrier cannot undercharge "
                "the approval/grant budget")
        plan_task = _validate_plan_task_execute(
            host, payload, actor_id=actor.id,
            budget_cost=budget_cost,
            # Q1: plan-bound session/grant/ancestor executes
            # plan tasks only (X2); free off-plan execute is
            # only for a direct human-envelope session on an
            # unbound grant (SECURITY.md).
            bound_plan_id=_session_plan_bound(
                host, session,
                str(grant_id) if grant_id else None),
            # Round 7 (F13): measured on the document that
            # issued this session/grant, by exact id.
            bound_approval_id=_session_approval_bound(
                host, session,
                str(grant_id) if grant_id else None))
        result = gateway.execute(
            actor=actor,
            context=context,
            grant_id=payload.get("grant_id"),
            component_id=str(payload.get("component_id", "")),
            operation_id=str(payload.get("operation_id", "")),
            arguments=dict(
                plan_task["arguments"] if plan_task
                else payload.get("arguments") or {}),
            resource=payload.get("resource"),
            idempotency_key=str(
                plan_task["idempotency_key"] if plan_task
                else payload.get("idempotency_key", "")),
            approval_id=payload.get("approval_id"),
            budget_cost=budget_cost,
            plan_id=plan_task["plan_id"] if plan_task else "",
            task_id=plan_task["task_id"] if plan_task else "",
            task_phase=plan_task["task_phase"] if plan_task else "",
            session_id=session.session_id)
        return {"attempt_id": result.attempt_id,
                "status": result.status, "result": result.result,
                "idempotency_key": (
                    plan_task["idempotency_key"] if plan_task
                    else str(payload.get("idempotency_key", ""))),
                # U3: kernel-computed digest of the ledger result;
                # task_transition must present exactly this.
                "result_digest": digest(result.result),
                "replayed": result.replayed,
                "policy_decision_id": result.policy_decision_id,
                "approval_id": result.approval_id}
    if message == "approve":
        envelope = payload.get("envelope")
        approver = payload.get("approver")
        if envelope is not None:
            approval = kernel.approvals.approve(
                str(payload["approval_id"]), envelope=envelope)
        elif approver is not None:
            # Simulated stores only; ApprovalStore refuses otherwise.
            approval = kernel.approvals.approve(
                str(payload["approval_id"]),
                approver=_identity(approver))
        else:
            raise ValidationError("approve requires a signed envelope")
        return {"approval": _approval_record(approval)}
    if message == "reject":
        approval = kernel.approvals.reject(
            str(payload["approval_id"]), envelope=payload["envelope"])
        return {"approval": _approval_record(approval)}
    if message == "reconcile":
        evidence_record = payload.get("evidence") or {}
        evidence = Evidence(
            kind=str(evidence_record.get("kind", "")),
            ref=str(evidence_record.get("ref", "")),
            result=evidence_record.get("result"),
            envelope=evidence_record.get("envelope"))
        case = gateway.reconcile(
            str(payload["case_id"]),
            resolution=str(payload.get("resolution", "")),
            evidence=evidence,
            confirmed_result=payload.get("confirmed_result"))
        return {"case": {"id": case.id, "status": case.status,
                         "resolution": case.resolution}}
    if message == "approval_request":
        # T2: requested_by is computed in the kernel from the bound
        # actor (or the signer principal); the field does not exist
        # in the dispatch table, so sending it refuses unknown.
        if payload.get("actor_id") is not None or \
                payload.get("actor") is not None:
            requested_by = _resolve_actor(
                host, principal_id, payload).id
            # U6: requesting approval *as an actor* needs that
            # actor's session; a wrapper requesting as itself
            # (no actor named, requested_by = signer) speaks only
            # for itself and needs none.
            _require_actor_session(
                host, principal_id, payload, actor_id=requested_by,
                context_id=(str(payload["context_id"])
                            if payload.get("context_id") else None),
                grant_id=(str(payload["grant_id"])
                          if payload.get("grant_id") else None))
        elif payload.get("session_id") is not None:
            raise AuthorizationError(
                "actor session presented without an actor_id; name "
                "the actor the session speaks for")
        else:
            requested_by = principal_id
        if len(str(payload.get("summary", ""))) > 500:
            raise ValidationError(
                "approval_request summary exceeds 500 "
                "characters; the summary is bounded display "
                "text, authority is the action_digest")
        approval = kernel.approvals.request(
            action_digest=str(payload["action_digest"]),
            requested_by=requested_by,
            summary=str(payload.get("summary", "")))
        return {"approval": _approval_record(approval)}
    if message == "approvals":
        return {"approvals": [
            _approval_record(a) for a in sorted(
                kernel.approvals.approvals.values(), key=lambda a: a.id)]}
    if message == "action_digest":
        actor, context = _resolve_actor_context(
            host, principal_id, payload)
        # U6: computing an action digest as an actor needs the
        # actor's session for this context/grant.
        _require_actor_session(
            host, principal_id, payload, actor_id=actor.id,
            context_id=context.id,
            grant_id=(str(payload["grant_id"])
                      if payload.get("grant_id") else None))
        return {"action_digest": gateway.action_digest_for(
            actor=actor,
            context=context,
            component_id=str(payload["component_id"]),
            operation_id=str(payload["operation_id"]),
            # T10: "none" operations send no resource; the gateway
            # binds "none" into the digest and refuses any other.
            resource=payload.get("resource"),
            arguments=dict(payload.get("arguments") or {}),
            idempotency_key=str(payload["idempotency_key"]))}
    if message == "has_attempt":
        actor = _resolve_actor(host, principal_id, payload)
        return {"has_attempt": gateway.has_attempt(
            actor_id=actor.id,
            operation_key=str(payload["operation_key"]),
            idempotency_key=str(payload["idempotency_key"]))}
    if message == "grant_issue_root":
        # T4: owner transport (RPC_ROLES) plus a human owner's
        # envelope over the digest of every grant field.  The
        # issuer is the envelope signer, never a payload assertion;
        # a payload issuer field is unknown outside simulation.
        fields = root_grant_fields(
            subject=str(payload.get("subject", "")),
            operations=payload.get("operations", ()),
            resources=payload.get("resources", ("*",)),
            scopes=payload.get("scopes", ()),
            ttl_seconds=payload.get("ttl_seconds", 3600),
            max_calls=payload.get("max_calls", 100),
            depth_remaining=payload.get("depth_remaining", 3),
            context_pack_id=str(payload.get("context_pack_id", "")),
            budget_units=payload.get("budget_units", 100),
            allow_wildcard=payload.get("allow_wildcard", False))
        envelope = payload.get("issuer_envelope")
        issuer_record = None
        issuer_payload: dict[str, Any] = {}
        if envelope is not None:
            issuer_record, issuer_payload = kernel.principals.verify(
                envelope, purpose="grant_issue_root")
        if issuer_record is None:
            if not kernel.simulated:
                raise AuthorizationError(
                    "grant_issue_root requires an issuer_envelope "
                    "signed by a human owner over the grant fields "
                    "digest (issuer signature missing)")
            # Simulated kernel only, labelled and audited below:
            # the simulated owner issues without an envelope.
            claimed = payload.get("simulated_issuer") or {}
            issuer = Identity(
                id=str(claimed.get("id", "bootstrap-owner")),
                kind=str(claimed.get("kind", "human")))
            simulated_issuer = True
        else:
            simulated_issuer = False
            if "owner" not in issuer_record.roles:
                raise AuthorizationError(
                    f"issuer {issuer_record.id!r} lacks the owner "
                    "role; root grants are issued by a human owner")
            if issuer_payload.get("grant_fields_digest") != \
                    root_grant_fields_digest(fields):
                raise AuthorizationError(
                    "issuer signature does not bind the grant fields: "
                    "grant_fields_digest mismatch")
            issuer = Identity(
                id=issuer_record.id, kind=issuer_record.kind,
                tenant_id=issuer_record.tenant_id,
                deployment_id=issuer_record.deployment_id)
        wildcard = "*" in fields["operations"] or \
            "*" in fields["resources"]
        if wildcard and not fields["allow_wildcard"]:
            raise AuthorizationError(
                "wildcard root grant requires allow_wildcard=true "
                "inside the signed grant fields")
        # DelegationAuthority.issue_root refuses a system issuer
        # even with the owner role (T4: no machine root).
        grant = kernel.authority.issue_root(
            issuer=issuer,
            subject=fields["subject"],
            operations=frozenset(fields["operations"]),
            resources=tuple(fields["resources"]),
            scopes=frozenset(fields["scopes"]),
            ttl_seconds=fields["ttl_seconds"],
            max_calls=fields["max_calls"],
            depth_remaining=fields["depth_remaining"],
            context_pack_id=fields["context_pack_id"],
            budget_units=fields["budget_units"])
        kernel.audit.append(
            "grant.issued_simulated" if simulated_issuer
            else "grant.issued",
            actor=issuer.id, subject=grant.id,
            payload={"issuer": grant.issuer, "subject": grant.subject,
                     "operations": sorted(grant.operations),
                     "resources": list(grant.resources),
                     "grant_fields_digest":
                         root_grant_fields_digest(fields),
                     "issued_via": (
                         "simulated" if simulated_issuer
                         else _issued_via(host)),
                     "transport_principal": principal_id})
        if envelope is not None and host._store is not None:
            host._store.save_authority_artifact(
                kind="grant_issue_root", subject_id=grant.id,
                envelope=envelope)
        if wildcard:
            kernel.audit.append(
                "grant.wildcard_issued", actor=issuer.id,
                subject=grant.id,
                payload={"subject": grant.subject,
                         "operations": sorted(grant.operations),
                         "resources": list(grant.resources),
                         "allow_wildcard": True})
        return {"grant": _grant_record(grant)}
    if message == "grant_issue_child":
        parent = kernel.authority.verify(str(payload["parent_grant_id"]))
        if parent is None:
            raise ValidationError("parent grant is unknown to the kernel")
        # Round 7 (F15): delegation under an approval document
        # dies with the document -- an expired/revoked/vanished
        # bound document issues no new child grants.
        bound_approval_id = _grant_approval_bound(host, parent.id)
        if bound_approval_id:
            _approval_live_or_refuse(host, bound_approval_id)
        # Child subject must be an actor bound to this signer (T2);
        # a sub-agent is bound by an owner envelope or a narrowed
        # parent grant, never by assertion here.
        subject = _resolve_actor(
            host, principal_id,
            {"actor_id": str(payload.get("subject", ""))}).id
        grant = kernel.authority.issue_child(
            parent, subject=subject,
            operations=frozenset(payload.get("operations", ())),
            resources=tuple(payload.get("resources", ())),
            scopes=frozenset(payload.get("scopes", ())),
            ttl_seconds=int(payload.get("ttl_seconds", 900)),
            max_calls=int(payload.get("max_calls", 10)),
            budget_units=int(payload.get("budget_units", 10)),
            context_pack_id=str(payload.get("context_pack_id", "")))
        # Round 7 (F23): delegation is an authority act and
        # leaves a chain event naming the child and its exact
        # terms, so deleting the child row from an export is
        # visible absence to the external verifier instead of
        # erasing the delegation silently.
        kernel.audit.append(
            "grant.child_issued", actor=principal_id,
            subject=grant.id,
            payload={"issuer": grant.issuer,
                     "subject": grant.subject,
                     "parent_grant_id": parent.id,
                     "operations": sorted(grant.operations),
                     "resources": list(grant.resources),
                     "scopes": sorted(grant.scopes),
                     "max_calls": grant.max_calls,
                     "budget_units": grant.budget_units,
                     "context_pack_id": grant.context_pack_id,
                     "expires_at": grant.expires_at.isoformat(),
                     "plan_bound": grant.plan_bound,
                     "plan_approval_bound":
                         grant.plan_approval_bound,
                     "parent_terms_digest":
                         grant.parent_terms_digest,
                     # 0.10.3: full historical child terms
                     # + their digest, so the external
                     # verifier proves the issued grant,
                     # not only a row inside parent bounds.
                     "tenant_id": grant.tenant_id,
                     "deployment_id": grant.deployment_id,
                     "depth_remaining": grant.depth_remaining,
                     "issued_at": grant.issued_at.isoformat(),
                     "child_terms_digest":
                         grant_terms_digest(grant),
                     "issued_via": (
                         f"plan_approval:{bound_approval_id}"
                         if bound_approval_id
                         else f"parent_grant:{parent.id}"),
                     "transport_principal": principal_id})
        return {"grant": _grant_record(grant)}
    if message == "grant_status":
        grant_id = str(payload["grant_id"])
        grant = kernel.authority.verify(grant_id)
        return {"grant": _grant_record(grant) if grant else None,
                "active": kernel.authority.is_active(grant_id)}
    if message == "audit_note":
        # T5: external notes only.  The actor is the signer,
        # always; the payload cannot name an actor, and kernel
        # event types (approval.*, grant.*, tool_call.*,
        # principal.*, bootstrap.*) are written by the kernel
        # alone when the act happens.
        if payload.get("actor") is not None:
            raise ValidationError(
                "audit_note actor is the signer; the payload must "
                "not name an actor")
        event_type = str(payload.get("event_type", ""))
        # Q5: external notes are bounded display data, never an
        # unbounded carrier write into the audit chain.
        if len(event_type) > 200 or len(
                str(payload.get("subject", ""))) > 200:
            raise ValidationError(
                "audit_note event_type/subject are bounded")
        import json as _json
        if len(_json.dumps(payload.get("payload") or {},
                           default=str)) > 8192:
            raise ValidationError(
                "audit_note payload exceeds the bounded size")
        if not event_type.startswith("external."):
            raise ValidationError(
                f"audit_note event_type {event_type!r} must start "
                "with 'external.'; kernel events are written by "
                "the kernel alone")
        event = kernel.audit.append(
            event_type, actor=principal_id,
            subject=str(payload.get("subject", "")),
            payload=dict(payload.get("payload") or {}))
        return {"sequence": event.sequence, "actor": principal_id,
                "event_type": event_type}
    if message == "catalog":
        catalog = host.catalog
        return {
            "counts": host.registry.counts(),
            "components": [
                _component_record(c) for c in sorted(
                    host.registry.components.values(),
                    key=lambda c: (c.kind.value, c.id, c.version))],
            "component_list": host.registry.list_components(),
            "specs": [spec_to_record(s) for s in
                      (catalog.specs.values() if catalog else [])],
            "health": [h.to_record() for h in
                       (catalog.health.values() if catalog else [])],
            "catalog_counts": catalog.counts() if catalog else {},
            "bootstrap_mode": host.bootstrap_mode,
            "profile": host.profile,
        }
    if message == "outcome_record":
        # Q5: health outcomes name a real catalog/registry
        # operation with bounded values; invented operations
        # and absurd latencies refuse instead of poisoning
        # selection scores.
        operation_key = str(payload.get("operation_key", ""))
        known = {
            f"{component.id}:{operation.id}"
            for component in host.registry.components.values()
            for operation in component.operations}
        catalog = host.catalog
        if catalog is not None:
            known.update(catalog.specs)
        if known and operation_key not in known:
            raise ValidationError(
                f"outcome_record operation_key {operation_key!r} "
                "is not an operation in the kernel "
                "catalog/registry")
        if not isinstance(payload.get("success"), bool):
            raise ValidationError(
                "outcome_record success must be a boolean")
        latency = payload.get("latency_ms")
        if isinstance(latency, bool) \
                or not isinstance(latency, (int, float)) \
                or not 0 <= float(latency) <= 31 * 24 * 3600 * 1000:
            raise ValidationError(
                "outcome_record latency_ms must be a bounded "
                "non-negative number")
        if len(str(payload.get("error", ""))) > 2000:
            raise ValidationError(
                "outcome_record error exceeds the bounded size")
        if catalog is not None:
            catalog.record_outcome(
                operation_key,
                success=payload["success"],
                latency_ms=float(latency),
                error=str(payload.get("error", "")))
        return {"recorded": True}
    if message == "human_tasks":
        tasks = getattr(host.system, "human_tasks", None)
        return {"human_tasks": [
            task.to_record() for task in sorted(
                tasks.tasks.values(), key=lambda t: t.id)]
            if tasks is not None else []}
    if message == "actor_session_open":
        return _handle_actor_session_open(host, principal_id, payload)
    if message == "actor_session_close":
        return _handle_actor_session_close(host, principal_id, payload)
    if message == "orchestration_load":
        return {"plans": _orchestration_list(host, "plans"),
                "tasks": _orchestration_list(host, "tasks")}
    if message == "plan_save":
        return _handle_plan_save(host, principal_id, payload)
    if message == "plan_approval_register":
        return _handle_plan_approval_register(
            host, principal_id, payload)
    if message == "plan_approval_revoke":
        return _handle_plan_approval_revoke(
            host, principal_id, payload)
    if message == "task_transition":
        return _handle_task_transition(host, principal_id, payload)
    if message == "attempt_result":
        return _handle_attempt_result(host, principal_id, payload)
    if message in {"records_load", "record_save"}:
        # Simulated profiles only: this branch is unreachable on a
        # non-simulated profile because the message is absent from
        # its dispatch table (unknown kernel message, U3/D4) --
        # absent from the table, not condition-guarded (T9/A10).
        table = str(payload.get("table", ""))
        if table not in _RECORD_TABLES:
            raise ValidationError(f"record table not exposed: {table}")
        if host._store is None:
            return {"records": []} if message == "records_load" else {"saved": False}
        if message == "records_load":
            return {"records": host._store.load_records(table)}
        host._store.save_record(table, dict(payload["record"]))
        return {"saved": True}
    if message == "demo_info":
        system = host.system
        if system is None or not hasattr(system, "read_grant"):
            raise ValidationError("demo_info requires the demo profile")
        return {
            "owner": identity_record(system.owner),
            "approver": identity_record(system.approver),
            "agent": identity_record(system.agent),
            "read_context": context_record(system.read_shell.context),
            "write_context": context_record(system.write_shell.context),
            "read_grant_id": system.read_grant.id,
            "write_grant_id": system.write_grant.id,
            "approval_mode": system.approval_mode,
            "bootstrap_mode": system.bootstrap_mode,
            "seeded_components": list(system.seeded_components),
            "reused_components": list(system.reused_components),
            "reused_grants": list(system.reused_grants),
            "newly_issued_grants": list(system.newly_issued_grants),
            "counts": host.registry.counts(),
            "shells": [system.read_shell.name, system.write_shell.name],
            "demo_notes": len(system.store.notes),
            "persistent_state": (
                host._store.summary() if host._store is not None else None),
        }
    if message == "universal_info":
        system = host.system
        if system is None or not hasattr(system, "actor"):
            raise ValidationError(
                "universal_info requires a universal profile")
        return {
            "owner": identity_record(system.owner),
            "approver": identity_record(system.approver),
            "actor": identity_record(system.actor),
            "bootstrap_mode": system.bootstrap_mode,
            "simulated": kernel.simulated,
        }
    if message == "enroll":
        # "trust" is not in the dispatch table: asserting it is an
        # unknown field (T9), never a caller-set label.
        # Q5: on the wire the enrollment envelope(s) must bind
        # roles and key algorithm/material.  The registry only
        # compared roles when present (and key_alg/public_key
        # never), so a carrier holding an admin envelope for a
        # benign enrollment could add owner/admin roles or flip
        # key_alg to ed25519-sshsig in single_operator mode.
        _enroll_roles = sorted(
            str(role) for role in payload.get("roles", ()))
        _enroll_alg = str(payload.get("key_alg") or "hmac-sha256")
        _enroll_pub = str(payload.get("public_key") or "")
        for _envelope in [payload.get("envelope"),
                          *(payload.get("envelopes") or ())]:
            _signed = (_envelope or {}).get("payload") or {}
            if sorted(str(role) for role in
                      _signed.get("roles") or ()) != _enroll_roles \
                    or "roles" not in _signed:
                raise AuthorizationError(
                    "enrollment envelope does not bind roles; "
                    "the carrier cannot add roles the admin did "
                    "not sign")
            if _enroll_alg == "ed25519-sshsig":
                if _signed.get("key_alg") != "ed25519-sshsig" \
                        or _signed.get("public_key") != _enroll_pub:
                    raise AuthorizationError(
                        "enrollment envelope does not bind "
                        "key_alg/public_key for an Ed25519 "
                        "enrollment")
            elif _signed.get("key_alg") not in (None, "hmac-sha256") \
                    or _enroll_pub:
                raise AuthorizationError(
                    "enrollment envelope does not bind key_alg; "
                    "an HMAC enrollment carries no public_key "
                    "and cannot be flipped by the carrier")
        record = kernel.enroll_principal(
            envelope=payload["envelope"],
            envelopes=payload.get("envelopes") or (),
            principal_id=str(payload["principal_id"]),
            kind=str(payload["kind"]),
            controller=str(payload["controller"]),
            key_bytes=bytes.fromhex(str(payload.get("key_hex") or "")),
            roles=frozenset(payload.get("roles", ())),
            os_uid=payload.get("os_uid"),
            no_peercred=payload.get("no_peercred") is True,
            key_alg=str(payload.get("key_alg") or "hmac-sha256"),
            public_key=str(payload.get("public_key") or ""))
        return {"principal": record.id, "kind": record.kind,
                "controller": record.controller,
                "roles": sorted(record.roles), "trust": record.trust,
                "os_uid": record.os_uid,
                "no_peercred": record.no_peercred,
                "enrollment_root": list(record.enrollment_root),
                "deployment_mode": kernel.principals.deployment_mode,
                "approval_independence":
                    kernel.principals.approval_independence()}
    if message == "identity_rotate":
        record = kernel.rotate_principal_to_ed25519(
            envelope=payload["envelope"],
            principal_id=str(payload["principal_id"]),
            public_key=str(payload["public_key"]))
        return {"principal": record.id, "key_alg": record.key_alg,
                "public_key": record.public_key,
                "superseded_artifacts":
                    kernel.superseded_artifact_digests(
                        record.id)}
    if message == "identity_rotate_attest":
        return kernel.attest_rotation(
            envelope=payload["envelope"],
            principal_id=str(payload["principal_id"]))
    if message == "principal_revoke":
        record = kernel.revoke_principal(
            envelope=payload["envelope"],
            principal_id=str(payload["principal_id"]))
        return {"principal": record.id, "kind": record.kind,
                "status": record.status, "trust": record.trust}
    if message == "context_register":
        # T3: owner transport (RPC_ROLES) plus owner envelope over
        # the context digest.  Simulated kernels keep a labelled
        # simulated registration; non-simulated have none.
        fields = payload.get("fields") or {
            key: value for key, value in payload.items()
            if key not in {"envelope", "message"}}
        envelope = payload.get("envelope")
        if envelope is None:
            if not kernel.simulated:
                raise AuthorizationError(
                    "context_register requires an owner envelope "
                    "over the context digest (context signature "
                    "missing)")
            registered = _contexts(host).register_simulated(
                fields=fields, created_by="simulated-kernel")
            kernel.audit.append(
                "context.registered_simulated", actor="kernel",
                subject=registered.id,
                payload={"context_digest": registered.context_digest,
                         "note": "simulated kernel only"})
        else:
            registered = kernel.register_context(
                envelope=envelope, fields=fields,
                issued_via=_issued_via(host))
        return {"context_id": registered.id,
                "context_digest": registered.context_digest,
                "created_by": registered.created_by,
                "trust": registered.trust}
    if message == "actor_bind":
        # T2/U1: owner (machine) or self (human) envelope binds
        # every field; transport was checked above, authority is
        # the envelope signer.
        binding = kernel.bind_actor(
            envelope=payload["envelope"],
            actor_id=str(payload["actor_id"]),
            kind=str(payload["kind"]),
            bound_runtime_principal=str(
                payload["bound_runtime_principal"]),
            org_id=str(payload.get("org_id", "")),
            tenant_id=str(payload.get("tenant_id", "tenant-local")),
            deployment_id=str(
                payload.get("deployment_id", "deployment-local")),
            expires_at=payload.get("expires_at"),
            human_binding_max_hours=payload.get(
                "human_binding_max_hours"))
        return {"actor_binding": binding.to_record()}
    if message == "actor_binding_revoke":
        # U1: a human binding is revoked by the human's envelope
        # alone; a machine binding by the owner's.
        binding = kernel.revoke_actor_binding(
            envelope=payload["envelope"],
            actor_id=str(payload["actor_id"]),
            bound_runtime_principal=str(
                payload["bound_runtime_principal"]))
        return {"actor_binding_revoked": binding.to_record()}
    if message == "identity_conflict_resolve":
        # U2: owner envelope + concerned human's envelope settle a
        # pre-U2 kind collision; the losing side is removed.
        resolved = kernel.resolve_identity_conflict(
            identity_id=str(payload["identity_id"]),
            kind=str(payload["kind"]),
            owner_envelope=payload["owner_envelope"],
            human_envelope=payload.get("human_envelope"))
        return {"identity": resolved}
    if message in {"inbox_scan", "inbox_stage", "inbox_status"}:
        return _inbox_dispatch(host, principal_id, message, payload)
    raise ValidationError(f"unknown kernel message: {message!r}")


def _inbox_dispatch(host: HostedSystem, principal_id: str, message: str,
                    payload: dict[str, Any]) -> dict[str, Any]:
    from .inbox import InboxPipeline
    pipeline = InboxPipeline(host.registry, host.kernel.principals)
    if message == "inbox_scan":
        # The speaker is the signer: submitted_by is the signing
        # principal; a payload value that disagrees refuses.
        claimed = payload.get("submitted_by")
        if claimed is not None and str(claimed) != principal_id:
            raise ValidationError(
                f"submitted_by {claimed!r} does not match the "
                f"signing principal {principal_id!r}; submitted_by "
                "is computed in the kernel from the signer")
        reports = pipeline.scan(
            Path(str(payload["inbox"])), submitted_by=principal_id)
        return {"reports": [report.__dict__ for report in reports],
                "counts": host.registry.counts(),
                "inbox": pipeline.status()}
    if message == "inbox_status":
        return {"inbox": pipeline.status(
            payload.get("component_id"), payload.get("version")),
            "counts": host.registry.counts()}
    stage = str(payload["stage"])
    # Q5: stage-only fields are refused on other stages, not
    # silently ignored (reason is reject-only; second approver
    # is approve-only).
    if stage != "reject" and str(payload.get("reason") or ""):
        raise ValidationError(
            "inbox_stage reason is only accepted for the "
            "reject stage")
    if stage != "approve" and (
            payload.get("second_actor") is not None
            or payload.get("second_envelope") is not None):
        raise ValidationError(
            "inbox_stage second_actor/second_envelope are only "
            "accepted for the approve stage")
    component_id = str(payload["component_id"])
    version = payload.get("version")
    actor = (_identity(payload["actor_identity"])
             if payload.get("actor_identity") else None)
    envelope = payload.get("envelope")
    if stage == "inspect":
        component = pipeline.inspect(
            component_id, actor=actor, envelope=envelope, version=version)
    elif stage == "test":
        component = pipeline.contract_test(
            component_id, actor=actor, envelope=envelope, version=version)
    elif stage == "approve":
        second = (_identity(payload["second_actor"])
                  if payload.get("second_actor") else None)
        component = pipeline.approve(
            component_id, approver=actor, envelope=envelope,
            second_approver=second,
            second_envelope=payload.get("second_envelope"), version=version)
    elif stage == "enable":
        component = pipeline.enable(
            component_id, actor=actor, envelope=envelope, version=version)
    elif stage == "reject":
        component = pipeline.reject(
            component_id, actor=actor, envelope=envelope,
            reason=str(payload.get("reason", "")), version=version)
    else:
        raise ValidationError(f"unknown inbox stage: {stage!r}")
    inbox_status = pipeline.status(component_id, version)
    return {"component": {
        "id": component.id, "version": component.version,
        "state": component.state.value,
        "approval_independence":
            inbox_status.get("approval_independence"),
        "lifecycle_events": list(component.lifecycle_events)},
        "inbox": inbox_status}


class InProcessKernelClient:
    """Simulated in-process client (development/tests only, labelled).

    Same message interface as KernelClient, dispatched locally.  This
    is not a security boundary: handlers share the caller process.
    """

    # T9: labelled dev wherever it surfaces (status included).
    kernel_mode = "in_process (dev)"

    @property
    def simulated(self) -> bool:
        return bool(getattr(self.host.kernel, "simulated", False))

    def __init__(self, host: HostedSystem, *,
                 principal_id: str = "runtime:simulated") -> None:
        warnings.warn(
            "UAO in-process kernel client: simulated development/test "
            "arrangement, not a security boundary", stacklevel=2)
        self.host = host
        self.principal_id = principal_id

    @classmethod
    def from_system(cls, system: Any, *, profile: str = "universal-reference",
                    ) -> "InProcessKernelClient":
        host = HostedSystem(
            profile, system.kernel, system,
            getattr(system, "_store", None) or getattr(system, "_state_store", None),
            getattr(system, "bootstrap_mode", "not_required"))
        return cls(host, principal_id=(
            "runtime:service" if profile == "universal-service"
            else "runtime:simulated"))

    @classmethod
    def from_kernel(cls, kernel: Kernel, *, registry: Any = None,
                    catalog: Any = None) -> "InProcessKernelClient":
        host = HostedSystem("bare", kernel, None, kernel._store)
        if catalog is not None:
            host.system = type("S", (), {"catalog": catalog})()
        return cls(host)

    def call(self, message: str, payload: dict[str, Any]) -> dict[str, Any]:
        return dispatch(self.host, self.principal_id, message, payload,
                        transport="in_process")

    def status(self) -> dict[str, Any]:
        return self.call("status", {})

    def execute(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("execute", payload)

    def approve(self, approval_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.call("approve", {"approval_id": approval_id, **kwargs})

    def reconcile(self, case_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("reconcile", {"case_id": case_id, **payload})
