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
in-process use is labelled ``in_process (dev)``.  The declared
trust model (T7, option b) is ``kernel_fully_trusted_hmac``: HMAC
is symmetric, the kernel holds every human's secret wrapped under
the kernel key, and whoever owns the kernel can sign as any human
-- stated in status and SECURITY.md, never hidden.
"""

from __future__ import annotations

import threading
import warnings
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .catalog import spec_to_record
from .errors import (
    AuthorizationError, IdentityError, NoOwnerEnrolled, ValidationError,
)
from .gateway import Evidence
from .kernel import Kernel
from .kernel.bootstrap import activate_components, ensure_bootstrap
from .models import (
    Component, ComponentKind, ContextPack, Identity, LifecycleState,
    Operation, SideEffect, root_grant_fields, root_grant_fields_digest,
)
from .registry import CapabilityRegistry
from .storage import SQLiteStore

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
    "records_load": frozenset({"runtime"}),
    "record_save": frozenset({"runtime"}),
    "demo_info": frozenset({"runtime", "admin", "owner", "observer"}),
    "universal_info": frozenset(
        {"runtime", "admin", "owner", "observer"}),
    "enroll": frozenset({"admin"}),
    "principal_revoke": frozenset({"admin"}),
    "actor_bind": frozenset({"owner", "admin", "approver"}),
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

SIMULATED_PROFILES = frozenset({"demo", "universal-reference"})
NON_SIMULATED_PROFILES = frozenset({"bare", "universal-service"})

# T7 declared trust model (option b, documented in SECURITY.md):
# HMAC is symmetric, so the kernel is fully trusted with every
# human's secret.  No Ed25519 verifier is activated; claiming one
# without an implementation would be the silent third option the
# directive forbids.
TRUST_MODEL = "kernel_fully_trusted_hmac"
TRUST_MODEL_DETAIL = (
    "HMAC is symmetric: the kernel holds every human's secret "
    "wrapped under the kernel key, and whoever owns the kernel "
    "and its key can sign as any human. The kernel is therefore "
    "declared fully trusted (trust_model="
    "kernel_fully_trusted_hmac); run it as a dedicated OS user "
    "holding the kernel key outside the state directory "
    "(docs/DEPLOYMENT_KERNEL.md).")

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
        "idempotency_key", "approval_id", "budget_cost"}),
    "approve": frozenset({"approval_id", "envelope"}),
    "reject": frozenset({"approval_id", "envelope"}),
    "reconcile": frozenset({
        "case_id", "evidence", "resolution", "confirmed_result"}),
    # T2/T9: no requested_by field at all -- it is computed in
    # the kernel; sending it is an unknown field (A6).
    "approval_request": frozenset({
        "action_digest", "summary", "actor", "actor_id"}),
    "approvals": frozenset(),
    "action_digest": frozenset({
        "actor", "actor_id", "context", "context_id", "component_id",
        "operation_id", "resource", "arguments", "idempotency_key"}),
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
    "records_load": frozenset({"table"}),
    "record_save": frozenset({"table", "record"}),
    "demo_info": frozenset(),
    "universal_info": frozenset(),
    "enroll": frozenset({
        "envelope", "envelopes", "principal_id", "kind",
        "controller", "key_hex", "roles", "os_uid"}),
    "principal_revoke": frozenset({"envelope", "principal_id"}),
    "actor_bind": frozenset({
        "envelope", "actor_id", "kind", "bound_runtime_principal",
        "org_id", "tenant_id", "deployment_id", "expires_at"}),
    "inbox_scan": frozenset({"inbox", "submitted_by"}),
    # actor_identity is a claim checked against the signed gate
    # envelope signer in the pipeline, never trusted alone.
    "inbox_stage": frozenset({
        "stage", "component_id", "version", "actor_identity",
        "envelope", "second_actor", "second_envelope", "reason"}),
    "inbox_status": frozenset({"component_id", "version"}),
}
_SIMULATED_FIELD_EXTRAS: dict[str, frozenset[str]] = {
    "approve": frozenset({"approver"}),
    # Simulated-only, labelled: a non-simulated kernel refuses
    # this field as unknown and requires issuer_envelope (T4).
    "grant_issue_root": frozenset({"simulated_issuer"}),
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
    store: SQLiteStore | None = None
    bootstrap_mode: str = "not_required"
    # T7: set by kernel/server.py (SO_PEERCRED on Linux); None
    # means no socket transport (in-process dev) -- status says so
    # instead of pretending peer credentials were checked.
    peercred_available: bool | None = None
    _lock: threading.RLock = field(default_factory=threading.RLock)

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
        elif self.store is not None:
            self.store.close()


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
                             key_bytes: bytes,
                             principal_kind: str = "system") -> None:
    """Verify the launching wrapper principal (T1).

    Non-simulated profiles: the wrapper must already be enrolled by
    an admin envelope and the presented key must match; nothing is
    auto-enrolled and no key is invented.  Simulated profiles keep
    their labelled simulated wrapper enrollment.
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
        if not principals.keyring.key_matches(principal_id, key_bytes):
            raise IdentityError(
                f"wrapper key does not match the enrolled principal "
                f"{principal_id!r}")
        return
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
    allowed = RPC_ROLES.get(message)
    if allowed is None:
        raise ValidationError(f"unknown kernel message: {message!r}")
    record = _signer_record(host, principal_id)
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
            getattr(host.kernel, "store", None),
            principals=host.kernel.principals)
        host.kernel.actor_bindings = bindings
    return bindings


def _contexts(host: HostedSystem) -> Any:
    contexts = getattr(host.kernel, "contexts", None)
    if contexts is None:
        from .kernel.contexts import ContextRegistry
        contexts = ContextRegistry(
            getattr(host.kernel, "store", None),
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
    }


def _approval_record(approval: Any) -> dict[str, Any]:
    return {
        "id": approval.id, "status": approval.status,
        "requested_by": approval.requested_by,
        "approver": getattr(approval, "approver", None),
        "approvers": list(getattr(approval, "approvers", ()) or ()),
        "summary": approval.summary,
        "approval_independence": getattr(
            approval, "approval_independence", "quorum"),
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
    store = host.store or getattr(host.kernel, "store", None)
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


def dispatch(host: HostedSystem, principal_id: str, message: str,
             payload: dict[str, Any], *,
             transport: str = "process") -> dict[str, Any]:
    kernel = host.kernel
    gateway = kernel.gateway
    # No dispatch-wide lock: gateway/registry/authority carry their
    # own locks, and a workflow handler re-enters execute from other
    # threads -- a dispatch lock deadlocks the sub-DAG.
    # T1 first: who is speaking -- role from the signer's registry
    # record, never from the payload (a runtime wrapper sending
    # grant_issue_root is refused for its role, A4).  Then T9:
    # the message's exact fields for this profile (A10).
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
            # T7: declared trust model + peercred/key custody facts.
            "trust_model": TRUST_MODEL,
            "trust_model_detail": TRUST_MODEL_DETAIL,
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
            "context_packs": len(_contexts(host).contexts),
            # T8: declared deployment mode + Arabic SoD warning.
            "deployment_mode": kernel.principals.deployment_mode,
            "quorum_k": kernel.principals.quorum_k,
            "approval_independence":
                kernel.principals.approval_independence(),
            "sod_warning_ar": kernel.principals.sod_warning_ar(),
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
            if grant is not None and \
                    grant.context_pack_id != context.id:
                raise AuthorizationError(
                    f"grant.context_pack_id {grant.context_pack_id!r} "
                    f"does not match context_id {context.id!r}; a "
                    "grant executes only under the context pack it "
                    "was issued for")
        result = gateway.execute(
            actor=actor,
            context=context,
            grant_id=payload.get("grant_id"),
            component_id=str(payload.get("component_id", "")),
            operation_id=str(payload.get("operation_id", "")),
            arguments=dict(payload.get("arguments") or {}),
            resource=payload.get("resource"),
            idempotency_key=str(payload.get("idempotency_key", "")),
            approval_id=payload.get("approval_id"),
            budget_cost=int(payload.get("budget_cost", 1)))
        return {"attempt_id": result.attempt_id,
                "status": result.status, "result": result.result,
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
        else:
            requested_by = principal_id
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
                     "transport_principal": principal_id})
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
        catalog = host.catalog
        if catalog is not None:
            catalog.record_outcome(
                str(payload["operation_key"]),
                success=bool(payload["success"]),
                latency_ms=float(payload["latency_ms"]),
                error=str(payload.get("error", "")))
        return {"recorded": True}
    if message == "human_tasks":
        tasks = getattr(host.system, "human_tasks", None)
        return {"human_tasks": [
            task.to_record() for task in sorted(
                tasks.tasks.values(), key=lambda t: t.id)]
            if tasks is not None else []}
    if message in {"records_load", "record_save"}:
        table = str(payload.get("table", ""))
        if table not in _RECORD_TABLES:
            raise ValidationError(f"record table not exposed: {table}")
        if host.store is None:
            return {"records": []} if message == "records_load" else {"saved": False}
        if message == "records_load":
            return {"records": host.store.load_records(table)}
        host.store.save_record(table, dict(payload["record"]))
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
                host.store.summary() if host.store is not None else None),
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
        record = kernel.enroll_principal(
            envelope=payload["envelope"],
            envelopes=payload.get("envelopes") or (),
            principal_id=str(payload["principal_id"]),
            kind=str(payload["kind"]),
            controller=str(payload["controller"]),
            key_bytes=bytes.fromhex(str(payload["key_hex"])),
            roles=frozenset(payload.get("roles", ())),
            os_uid=payload.get("os_uid"))
        return {"principal": record.id, "kind": record.kind,
                "controller": record.controller,
                "roles": sorted(record.roles), "trust": record.trust,
                "os_uid": record.os_uid,
                "enrollment_root": list(record.enrollment_root),
                "deployment_mode": kernel.principals.deployment_mode,
                "approval_independence":
                    kernel.principals.approval_independence()}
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
                envelope=envelope, fields=fields)
        return {"context_id": registered.id,
                "context_digest": registered.context_digest,
                "created_by": registered.created_by,
                "trust": registered.trust}
    if message == "actor_bind":
        # T2: owner/self envelope binds every field; transport role
        # was checked above, authority is the envelope signer.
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
            expires_at=payload.get("expires_at"))
        return {"actor_binding": binding.to_record()}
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
            getattr(system, "store", None) or getattr(system, "state_store", None),
            getattr(system, "bootstrap_mode", "not_required"))
        return cls(host, principal_id=(
            "runtime:service" if profile == "universal-service"
            else "runtime:simulated"))

    @classmethod
    def from_kernel(cls, kernel: Kernel, *, registry: Any = None,
                    catalog: Any = None) -> "InProcessKernelClient":
        host = HostedSystem("bare", kernel, None, kernel.store)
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
