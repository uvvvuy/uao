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
"""

from __future__ import annotations

import threading
import warnings
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .catalog import spec_to_record
from .errors import IdentityError, ValidationError
from .gateway import Evidence
from .kernel import Kernel
from .kernel.bootstrap import (
    BOOTSTRAP_OWNER, activate_components, ensure_bootstrap,
)
from .models import (
    Component, ComponentKind, ContextPack, Identity, LifecycleState,
    Operation, SideEffect,
)
from .registry import CapabilityRegistry
from .storage import SQLiteStore
from .vault import IdentityKeyring

PROFILES = ("bare", "demo", "universal-service", "universal-reference")
_RECORD_TABLES = {"orchestration_plans", "orchestration_tasks",
                  "capability_health"}


@dataclass
class HostedSystem:
    profile: str
    kernel: Kernel
    system: Any = None  # DemoSystem | UniversalSystem | None (bare)
    store: SQLiteStore | None = None
    bootstrap_mode: str = "simulated_local_init"
    _lock: threading.RLock = field(default_factory=threading.RLock)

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
                        store: SQLiteStore | None = None) -> HostedSystem:
    if profile not in PROFILES:
        raise ValidationError(f"unknown kernel profile: {profile!r}")
    if store is None and state_path is not None:
        store = SQLiteStore(state_path)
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
    # components, so no bootstrap activation.  Bootstrap init runs
    # only when a kernel client must be enrolled on a fresh state.
    return HostedSystem(profile, kernel, None, store, "not_required")


def enroll_kernel_client(host: HostedSystem, *, principal_id: str,
                         key_bytes: bytes) -> None:
    """Enroll (or verify) the coordinator client principal.

    Enrollment is possible only while the bootstrap principals are
    the labelled simulated local init, or by an admin-signed path
    outside this function.  On a state with real principals and no
    enrolled client, startup refuses rather than self-enrolling.
    """
    principals = host.kernel.principals
    if not principals.records and host.profile != "bare":
        _components, host.bootstrap_mode = ensure_bootstrap(host.kernel)
    elif not principals.records:
        # Bare profile: enroll only the coordinator client (local-file
        # trust, audited).  No bootstrap principals, so a later
        # `uao init` first-admin creation still works.
        principals.register(
            Identity(id=principal_id, kind="system"),
            controller="kernel-client",
            roles=frozenset({"kernel_client"}), key_bytes=key_bytes)
        host.kernel.audit.append(
            "kernel_client.enrolled_local", actor="kernel",
            subject=principal_id,
            payload={"note": "bare profile local-file trust; no "
                             "bootstrap principals enrolled"})
        return
    existing = principals.get(principal_id)
    if existing is not None:
        if principals.keyring.export_key_bytes(principal_id) != bytes(key_bytes):
            raise IdentityError(
                "kernel client key does not match the enrolled principal")
        return
    owner = principals.get(BOOTSTRAP_OWNER)
    simulated_owner = (
        owner is not None
        and owner.controller == "simulated-bootstrap-owner")
    if host.profile == "bare":
        # Bare activates no components; the coordinator client must be
        # enrollable so an admin can enroll the approver who will sign
        # the bootstrap.  Local-file trust, audited; every message
        # still needs its own signed envelope.
        principals.register(
            Identity(id=principal_id, kind="system"),
            controller="kernel-client",
            roles=frozenset({"kernel_client"}), key_bytes=key_bytes)
        host.kernel.audit.append(
            "kernel_client.enrolled_local", actor="kernel",
            subject=principal_id,
            payload={"note": "bare profile local-file trust; no "
                             "components activated"})
        return
    if not simulated_owner:
        # Real principals: client enrollment is a local-file trust act
        # (0600 key beside the state, 0600 socket) permitted only when
        # the bootstrap document verifies against the enrolled
        # owner+approver.  It is audited; approvals still require a
        # signed human envelope.  Without a signed bootstrap, refuse.
        _components, host.bootstrap_mode = ensure_bootstrap(host.kernel)
        if host.bootstrap_mode != "signed":
            raise IdentityError(
                "kernel client principal is not enrolled and bootstrap "
                "is not signed by enrolled owner+approver; refusing")
        # Enroll via a direct registry add signed by the bootstrap
        # owner record is impossible (owner key is the owner's), so
        # this is recorded as a local enrollment by the kernel itself.
        principals.register(
            Identity(id=principal_id, kind="system"),
            controller="kernel-client",
            roles=frozenset({"kernel_client"}), key_bytes=key_bytes)
        host.kernel.audit.append(
            "kernel_client.enrolled_local", actor="kernel",
            subject=principal_id,
            payload={"note": "local-file trust: 0600 client key beside "
                             "state; bootstrap signed by enrolled "
                             "owner+approver"})
        return
    from .canonical import digest as _digest
    keyring = IdentityKeyring()
    admin = Identity(id=BOOTSTRAP_OWNER, kind="human")
    keyring.load_signing_key(
        admin, principals.keyring.export_key_bytes(BOOTSTRAP_OWNER))
    envelope = keyring.sign(
        signer=admin, purpose="principal_enroll",
        payload={
            "principal_id": principal_id, "kind": "system",
            "controller": "kernel-client",
            "key_fingerprint": _digest({"key": bytes(key_bytes).hex()}),
        })
    host.kernel.enroll_principal(
        envelope=envelope, principal_id=principal_id, kind="system",
        controller="kernel-client", key_bytes=key_bytes,
        roles=frozenset({"kernel_client"}))


# -- serialization helpers ------------------------------------------------

def _identity(record: dict[str, Any]) -> Identity:
    return Identity(
        id=str(record["id"]), kind=str(record["kind"]),
        tenant_id=str(record.get("tenant_id", "tenant-local")),
        deployment_id=str(record.get("deployment_id", "deployment-local")))


def _context(record: dict[str, Any]) -> ContextPack:
    expires = record.get("expires_at")
    return ContextPack(
        id=str(record["id"]), goal=str(record.get("goal", "")),
        allowed_operations=frozenset(record.get("allowed_operations", ())),
        allowed_resources=tuple(record.get("allowed_resources", ("*",))),
        policy_profile=str(record.get("policy_profile", "read_only")),
        risk_level=str(record.get("risk_level", "low")),
        tenant_id=str(record.get("tenant_id", "tenant-local")),
        deployment_id=str(record.get("deployment_id", "deployment-local")),
        version=str(record.get("version", "1")),
        expires_at=datetime.fromisoformat(expires) if expires else None,
        success_criteria=tuple(record.get("success_criteria", ())))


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

def dispatch(host: HostedSystem, principal_id: str, message: str,
             payload: dict[str, Any]) -> dict[str, Any]:
    kernel = host.kernel
    gateway = kernel.gateway
    # No dispatch-wide lock: gateway/registry/authority carry their
    # own locks, and a workflow handler re-enters execute from other
    # threads -- a dispatch lock deadlocks the sub-DAG.
    if message == "status":
        return {
            "ok": True, "principal": principal_id,
            "profile": host.profile, "kernel_mode": "process",
            "bootstrap_mode": host.bootstrap_mode,
            "simulated": kernel.simulated,
            "attempts": len(gateway.attempts),
            "audit_events": len(kernel.audit.events),
            "audit_chain_valid": kernel.audit.verify(),
            "counts": host.registry.counts(),
            "shared": {
                "http_calls": (getattr(host.system, "shared", None) or {}).get("http_calls"),
                "notes": dict((getattr(host.system, "shared", None) or {}).get("notes", {})),
            },
        }
    if message == "execute":
        result = gateway.execute(
            actor=_identity(payload["actor"]),
            context=_context(payload["context"]),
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
        approval = kernel.approvals.request(
            action_digest=str(payload["action_digest"]),
            requested_by=str(payload["requested_by"]),
            summary=str(payload.get("summary", "")))
        return {"approval": _approval_record(approval)}
    if message == "approvals":
        return {"approvals": [
            _approval_record(a) for a in sorted(
                kernel.approvals.approvals.values(), key=lambda a: a.id)]}
    if message == "action_digest":
        return {"action_digest": gateway.action_digest_for(
            actor=_identity(payload["actor"]),
            context=_context(payload["context"]),
            component_id=str(payload["component_id"]),
            operation_id=str(payload["operation_id"]),
            resource=str(payload["resource"]),
            arguments=dict(payload.get("arguments") or {}),
            idempotency_key=str(payload["idempotency_key"]))}
    if message == "has_attempt":
        return {"has_attempt": gateway.has_attempt(
            actor_id=str(payload["actor_id"]),
            operation_key=str(payload["operation_key"]),
            idempotency_key=str(payload["idempotency_key"]))}
    if message == "grant_issue_root":
        grant = kernel.authority.issue_root(
            issuer=_identity(payload["issuer"]),
            subject=str(payload["subject"]),
            operations=frozenset(payload.get("operations", ())),
            resources=tuple(payload.get("resources", ("*",))),
            scopes=frozenset(payload.get("scopes", ())),
            ttl_seconds=int(payload.get("ttl_seconds", 3600)),
            max_calls=int(payload.get("max_calls", 100)),
            depth_remaining=int(payload.get("depth_remaining", 3)),
            context_pack_id=str(payload.get("context_pack_id", "")),
            budget_units=int(payload.get("budget_units", 100)))
        kernel.audit.append(
            "grant.issued_via_kernel_client", actor=principal_id,
            subject=grant.id,
            payload={"issuer": grant.issuer, "subject": grant.subject,
                     "operations": sorted(grant.operations)})
        return {"grant": _grant_record(grant)}
    if message == "grant_issue_child":
        parent = kernel.authority.verify(str(payload["parent_grant_id"]))
        if parent is None:
            raise ValidationError("parent grant is unknown to the kernel")
        grant = kernel.authority.issue_child(
            parent, subject=str(payload["subject"]),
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
    if message == "audit_append":
        event = kernel.audit.append(
            str(payload["event_type"]), actor=str(payload["actor"]),
            subject=str(payload["subject"]),
            payload=dict(payload.get("payload") or {}))
        return {"sequence": event.sequence}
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
        record = kernel.enroll_principal(
            envelope=payload["envelope"],
            principal_id=str(payload["principal_id"]),
            kind=str(payload["kind"]),
            controller=str(payload["controller"]),
            key_bytes=bytes.fromhex(str(payload["key_hex"])),
            roles=frozenset(payload.get("roles", ())))
        return {"principal": record.id, "kind": record.kind,
                "controller": record.controller,
                "roles": sorted(record.roles)}
    if message in {"inbox_scan", "inbox_stage", "inbox_status"}:
        return _inbox_dispatch(host, message, payload)
    raise ValidationError(f"unknown kernel message: {message!r}")


def _inbox_dispatch(host: HostedSystem, message: str,
                    payload: dict[str, Any]) -> dict[str, Any]:
    from .inbox import InboxPipeline
    pipeline = InboxPipeline(host.registry, host.kernel.principals)
    if message == "inbox_scan":
        reports = pipeline.scan(
            Path(str(payload["inbox"])),
            submitted_by=str(payload.get("submitted_by", "inbox")))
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
    actor = _identity(payload["actor"]) if payload.get("actor") else None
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
    return {"component": {
        "id": component.id, "version": component.version,
        "state": component.state.value,
        "lifecycle_events": list(component.lifecycle_events)},
        "inbox": pipeline.status(component_id, version)}


class InProcessKernelClient:
    """Simulated in-process client (development/tests only, labelled).

    Same message interface as KernelClient, dispatched locally.  This
    is not a security boundary: handlers share the caller process.
    """

    kernel_mode = "in_process"

    def __init__(self, host: HostedSystem, *,
                 principal_id: str = "uao.kernel-client") -> None:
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
            getattr(system, "bootstrap_mode", "simulated_local_init"))
        return cls(host)

    @classmethod
    def from_kernel(cls, kernel: Kernel, *, registry: Any = None,
                    catalog: Any = None) -> "InProcessKernelClient":
        host = HostedSystem("bare", kernel, None, kernel.store)
        if catalog is not None:
            host.system = type("S", (), {"catalog": catalog})()
        return cls(host)

    def call(self, message: str, payload: dict[str, Any]) -> dict[str, Any]:
        return dispatch(self.host, self.principal_id, message, payload)

    def status(self) -> dict[str, Any]:
        return self.call("status", {})

    def execute(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("execute", payload)

    def approve(self, approval_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.call("approve", {"approval_id": approval_id, **kwargs})

    def reconcile(self, case_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("reconcile", {"case_id": case_id, **payload})
