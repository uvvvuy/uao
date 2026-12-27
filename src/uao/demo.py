"""Local demo parts: one agent, one read tool, one reversible write tool.

Simulation, stated plainly: the demo *seeds* its own components and
grants (reusing exact-match seeded records on a repeated state path)
and its "human approval" is a simulated local approver identity that
the demo code itself approves with.  That proves gateway mechanics
only -- it is not a real human approval, not independent review, and
must never be presented as either.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .errors import ValidationError
from .gateway import GatewayResult, ToolGateway
from .models import (
    Component,
    ComponentKind,
    ContextPack,
    FunctionalShell,
    Identity,
    Operation,
    SideEffect,
)
from .canonical import digest as _digest
from .kernel import Kernel
from .kernel.bootstrap import activate_components, ensure_bootstrap
from .registry import CapabilityRegistry
from .security import ApprovalStore, AuditLog, DelegationAuthority, DelegationGrant
from .storage import SQLiteStore, assert_simulated_state_path


class NoteStore:
    """Tiny store behind the demo tools; durable when given a SQLite store."""

    def __init__(self, store: SQLiteStore | None = None) -> None:
        self._store = store
        if store is not None:
            self.notes, self._counter = store.load_demo_notes()
            if "welcome" not in self.notes:
                self.notes["welcome"] = "UAO walking skeleton is alive."
                store.save_demo_note("welcome", self.notes["welcome"], self._counter)
        else:
            self.notes = {"welcome": "UAO walking skeleton is alive."}
            self._counter = 0

    @staticmethod
    def _note_id(arguments: dict[str, Any], resource: str | None) -> str:
        """The touched note is exactly the authorised resource (R7)."""
        if resource is not None:
            if not resource.startswith("notes/") or "/" in resource[6:]:
                raise ValueError(f"resource is not a note: {resource}")
            note_id = resource[6:]
            claimed = arguments.get("note_id")
            if claimed is not None and str(claimed) != note_id:
                raise ValueError(
                    "note_id argument does not match authorised resource")
            return note_id
        return str(arguments.get("note_id", "welcome"))

    def read(self, arguments: dict[str, Any], *,
             resource: str | None = None) -> dict[str, Any]:
        note_id = self._note_id(arguments, resource)
        if note_id not in self.notes:
            raise KeyError(f"unknown note: {note_id}")
        return {"note_id": note_id, "text": self.notes[note_id]}

    def write(self, arguments: dict[str, Any], *,
              resource: str | None = None) -> dict[str, Any]:
        text = str(arguments.get("text", "")).strip()
        if not text:
            raise ValueError("text is required")
        # Exactly the derived note_id; never a handler-invented id.
        note_id = self._note_id(arguments, resource)
        self._counter += 1
        if self._store is not None:
            try:
                self._store.save_demo_note(note_id, text, self._counter)
            except Exception:
                self._counter -= 1
                raise
        self.notes[note_id] = text
        return {"note_id": note_id, "text": text, "rollback": {"delete": note_id}}

    def rollback(self, arguments: dict[str, Any], *,
                 resource: str | None = None) -> dict[str, Any]:
        note_id = self._note_id(arguments, resource)
        if self._store is not None:
            existed = self._store.delete_demo_note(note_id)
            self.notes.pop(note_id, None)
        else:
            existed = self.notes.pop(note_id, None) is not None
        return {"note_id": note_id, "rolled_back": existed}


class NoteStoreView:
    """Read-only view of the demo notes (audit N-02 on 0.10.22).

    DemoSystem used to expose the NoteStore itself, so the
    naive direct call ``s.store.write(...)`` wrote with no
    audit event, contradicting the stated claim.  The system
    now exposes no tool-object reference: only a live
    read-only mapping of the notes.  Same-process code can
    still introspect its way to the raw store; that remains
    the declared non-boundary, not a naive public attribute.
    """

    __slots__ = ("_notes",)

    def __init__(self, notes: dict[str, str]) -> None:
        self._notes = MappingProxyType(notes)

    @property
    def notes(self) -> MappingProxyType:
        return self._notes


@dataclass
class DemoSystem:
    registry: CapabilityRegistry
    gateway: ToolGateway
    authority: DelegationAuthority
    approvals: ApprovalStore
    audit: AuditLog
    store: NoteStoreView
    owner: Identity
    approver: Identity
    agent: Identity
    read_shell: FunctionalShell
    write_shell: FunctionalShell
    read_grant: DelegationGrant
    write_grant: DelegationGrant
    # Private on purpose (sibling of N-02): the raw SQLiteStore
    # was a public attribute, so s.state_store.save_demo_note(...)
    # wrote with no audit event, contradicting the claim.  Only
    # read-only summaries leave the system; same-process
    # introspection remains the declared non-boundary.
    _state_store: SQLiteStore | None = field(default=None, repr=False)
    kernel: Kernel | None = None
    # Honest bootstrap/approval labelling (see module docstring).
    approval_mode: str = "simulated_local_auto_approval"
    bootstrap_mode: str = "simulated_local_init"
    seeded_components: tuple[str, ...] = ()
    reused_components: tuple[str, ...] = ()
    reused_grants: tuple[str, ...] = ()
    newly_issued_grants: tuple[str, ...] = ()

    def state_summary(self) -> dict[str, Any] | None:
        if self._state_store is None:
            return None
        return self._state_store.summary()

    def demo_note_count(self) -> int | None:
        if self._state_store is None:
            return None
        return len(self._state_store.load_demo_notes()[0])

    def checkpoint_state(self) -> None:
        if self._state_store is not None:
            self._state_store.checkpoint()

    def close(self) -> None:
        if self._state_store is not None:
            self._state_store.close()


def build_demo_system(
    state_path: str | Path | None = None,
    *,
    store: SQLiteStore | None = None,
) -> DemoSystem:
    if store is None and state_path is not None:
        # H-01: demo approval is simulated; refuse a
        # non-simulated state before any write.
        assert_simulated_state_path(state_path)
        store = SQLiteStore(state_path)
    # One trust root (Q2): registry/authority/approvals/audit/gateway
    # are the kernel's; demo approval is simulated and labelled.
    kernel = Kernel(store, simulated=True)
    # Embedded components activate only from the signed bootstrap
    # document verified against enrolled principals (Q6); on a fresh
    # state this is the labelled simulated local init.
    try:
        bootstrap_components, bootstrap_mode = ensure_bootstrap(kernel)
    except Exception:
        if store is not None:
            store.close()
        raise
    registry = kernel.registry
    note_store = NoteStore(store)

    agent_component = Component(
        id="uao.demo-agent",
        kind=ComponentKind.AGENT,
        name="Demo Agent",
        version="0.1.0",
        description="Deterministic local agent that may only act through the gateway.",
        operations=(
            Operation(id="plan", component_id="uao.demo-agent", name="Plan",
                          resource_template="none"),
        ),
    )
    read_tool = Component(
        id="uao.notes-reader",
        kind=ComponentKind.TOOL,
        name="Notes Reader",
        version="0.1.0",
        operations=(
            Operation(
                id="read_note",
                component_id="uao.notes-reader",
                name="Read note",
                side_effect=SideEffect.READ_ONLY,
                resource_template="notes/{note_id}",
                input_schema={"type": "object", "required": ["note_id"],
                              "properties": {"note_id": {"type": "string"}},
                              "additionalProperties": True},
            ),
        ),
    )
    write_tool = Component(
        id="uao.notes-writer",
        kind=ComponentKind.TOOL,
        name="Notes Writer",
        version="0.1.0",
        operations=(
            Operation(
                id="write_note",
                component_id="uao.notes-writer",
                name="Write note",
                side_effect=SideEffect.REVERSIBLE_WRITE,
                approval_required=True,
                reversible=True,
                resource_template="notes/{note_id}",
                compensation_operation="rollback_note",
            ),
            Operation(
                id="rollback_note",
                component_id="uao.notes-writer",
                name="Rollback note",
                side_effect=SideEffect.REVERSIBLE_WRITE,
                approval_required=True,
                reversible=True,
                resource_template="notes/{note_id}",
            ),
        ),
    )
    seeded_components: list[str] = []
    reused_components: list[str] = []
    for component in (agent_component, read_tool, write_tool):
        existing = registry.get(component.id, component.version)
        if existing is None:
            registry.register(component)
            existing = component
            seeded_components.append(component.id)
        else:
            # Reuse only an exact seeded definition.  A pre-planted
            # component with the same id/version but weaker operations
            # (e.g. approval dropped) must not be silently enabled and
            # trusted as the demo tool.
            if (
                existing.kind != component.kind
                or existing.name != component.name
                or existing.operations != component.operations
            ):
                if store is not None:
                    store.close()
                raise ValidationError(
                    f"existing component {component.id}@{component.version} "
                    "does not match the seeded demo definition; refusing "
                    "to reuse or enable it"
                )
            reused_components.append(component.id)
        if existing.state.value != "ENABLED":
            if existing.id not in bootstrap_components:
                raise ValidationError(
                    f"demo component {existing.id} is not in the verified "
                    "signed bootstrap set; refusing activation")
            activate_components(
                registry, existing.id, actor="bootstrap-owner",
                version=existing.version)

    approvals = kernel.approvals
    audit = kernel.audit
    gateway = kernel.gateway
    gateway.register_handler("uao.notes-reader:read_note", note_store.read)
    gateway.register_handler("uao.notes-writer:write_note", note_store.write)
    gateway.register_handler("uao.notes-writer:rollback_note", note_store.rollback)

    owner = Identity(id="simulated-demo-owner", kind="user")
    # Simulated approver: demo code approves with this identity.
    approver = Identity(id="simulated-human-approver", kind="human")
    agent = Identity(id="uao.demo-agent", kind="agent")

    read_context = ContextPack(
        id="ctx-read",
        goal="Read a note without changing anything",
        allowed_operations=frozenset({"uao.notes-reader:read_note"}),
        allowed_resources=("notes/*",),
        policy_profile="read_only",
        success_criteria=("note returned", "no state changed"),
    )
    write_context = ContextPack(
        id="ctx-write",
        goal="Write one reversible note after human approval",
        allowed_operations=frozenset(
            {"uao.notes-reader:read_note", "uao.notes-writer:write_note", "uao.notes-writer:rollback_note"}
        ),
        allowed_resources=("notes/*",),
        policy_profile="approved_write",
        risk_level="medium",
        success_criteria=("note written once", "rollback possible"),
    )

    # T3: even simulated contexts live in the kernel registry
    # (labelled simulated registration); execute sends context_id.
    for _context in (read_context, write_context):
        kernel.contexts.register_simulated(
            fields={
                "id": _context.id, "goal": _context.goal,
                "allowed_operations": sorted(_context.allowed_operations),
                "allowed_resources": list(_context.allowed_resources),
                "policy_profile": _context.policy_profile,
                "risk_level": _context.risk_level,
                "tenant_id": _context.tenant_id,
                "deployment_id": _context.deployment_id,
                "version": _context.version,
                "expires_at": None,
                "success_criteria": list(_context.success_criteria)},
            created_by="simulated-kernel")

    authority = kernel.authority

    def reusable_grant(
        context_id: str, operations: frozenset[str]
    ) -> DelegationGrant | None:
        # Exact-match reuse only: a pre-planted grant for this context
        # with wider operations/resources is not the seeded grant and
        # must not be picked up just because it is still active.
        candidates = [
            grant
            for grant in authority.grants.values()
            if grant.context_pack_id == context_id
            and grant.subject == agent.id
            and grant.operations == operations
            and tuple(grant.resources) == ("notes/*",)
            and authority.is_active(grant.id)
        ]
        return max(candidates, key=lambda grant: grant.expires_at, default=None)

    read_operations = frozenset({"uao.notes-reader:read_note"})
    write_operations = frozenset(
        {"uao.notes-reader:read_note", "uao.notes-writer:write_note",
         "uao.notes-writer:rollback_note"}
    )
    read_grant = reusable_grant(read_context.id, read_operations)
    write_grant = reusable_grant(write_context.id, write_operations)
    reused_grants = tuple(
        name for name, grant in (("read", read_grant), ("write", write_grant))
        if grant is not None
    )
    newly_issued_grants: list[str] = []
    if read_grant is None or write_grant is None:
        root = authority.issue_root(
            issuer=owner,
            subject=agent.id,
            operations=frozenset(
                {"uao.notes-reader:read_note", "uao.notes-writer:write_note", "uao.notes-writer:rollback_note"}
            ),
            resources=("notes/*",),
            max_calls=500,
            budget_units=1000,
            depth_remaining=2,
        )
        if read_grant is None:
            read_grant = authority.issue_child(
                root,
                subject=agent.id,
                operations=frozenset({"uao.notes-reader:read_note"}),
                resources=("notes/*",),
                max_calls=200,
                budget_units=200,
                context_pack_id=read_context.id,
            )
            newly_issued_grants.append("read")
        if write_grant is None:
            write_grant = authority.issue_child(
                root,
                subject=agent.id,
                operations=frozenset(
                    {"uao.notes-reader:read_note", "uao.notes-writer:write_note", "uao.notes-writer:rollback_note"}
                ),
                resources=("notes/*",),
                max_calls=200,
                budget_units=400,
                context_pack_id=write_context.id,
            )
            newly_issued_grants.append("write")

    return DemoSystem(
        registry=registry,
        gateway=gateway,
        authority=authority,
        approvals=approvals,
        audit=audit,
        store=NoteStoreView(note_store.notes),
        owner=owner,
        approver=approver,
        agent=agent,
        read_shell=FunctionalShell("reader", read_context, role="researcher"),
        write_shell=FunctionalShell("writer", write_context, role="builder"),
        read_grant=read_grant,
        write_grant=write_grant,
        _state_store=store,
        kernel=kernel,
        seeded_components=tuple(seeded_components),
        reused_components=tuple(reused_components),
        reused_grants=reused_grants,
        newly_issued_grants=tuple(newly_issued_grants),
        bootstrap_mode=bootstrap_mode,
    )


class DemoAgent:
    """The agent holds no tool handles; every effect goes through the gateway."""

    def __init__(self, system: DemoSystem) -> None:
        self.system = system

    def read_welcome(self) -> GatewayResult:
        s = self.system
        return s.gateway.execute(
            actor=s.agent,
            context=s.read_shell.context,
            grant=s.read_grant,
            component_id="uao.notes-reader",
            operation_id="read_note",
            arguments={"note_id": "welcome"},
            resource="notes/welcome",
            idempotency_key="demo-read-welcome",
        )

    def write_note(self, text: str, *, idempotency_key: str = "demo-write-1") -> GatewayResult:
        s = self.system
        # System-generated id is minted before policy/approval and put
        # in the arguments, so it is part of the digest and resource.
        note_id = "note-" + _digest(
            {"idempotency_key": idempotency_key}).split(":", 1)[1][:12]
        arguments = {"text": text, "note_id": note_id}
        resource = f"notes/{note_id}"
        component = s.registry.get("uao.notes-writer")
        assert component is not None
        if s.gateway.has_attempt(
            actor_id=s.agent.id,
            operation_key="uao.notes-writer:write_note",
            idempotency_key=idempotency_key,
        ):
            # Replay/conflict/unknown handling happens in the gateway
            # before policy or approval, so no fresh approval is created
            # for an already-recorded effect.
            return s.gateway.execute(
                actor=s.agent,
                context=s.write_shell.context,
                grant=s.write_grant,
                component_id="uao.notes-writer",
                operation_id="write_note",
                arguments=arguments,
                resource=resource,
                idempotency_key=idempotency_key,
            )
        action_digest = s.gateway.action_digest_for(
            actor=s.agent,
            context=s.write_shell.context,
            component_id="uao.notes-writer",
            operation_id="write_note",
            resource=resource,
            arguments=arguments,
            idempotency_key=idempotency_key,
        )
        approval = s.approvals.request(
            action_digest=action_digest,
            requested_by=s.agent.id,
            summary=f"[simulated approval] Write one reversible note: {text!r}",
        )
        s.approvals.approve(approval.id, approver=s.approver)
        return s.gateway.execute(
            actor=s.agent,
            context=s.write_shell.context,
            grant=s.write_grant,
            component_id="uao.notes-writer",
            operation_id="write_note",
            arguments=arguments,
            resource=resource,
            idempotency_key=idempotency_key,
            approval_id=approval.id,
        )


def run_demo(state_path: str | Path | None = None) -> dict[str, Any]:
    """Demo through a kernel subprocess (Q5), kernel_mode="process".

    UAO_IN_PROCESS_KERNEL=1 is the development/test fallback with a
    warning; release-check refuses it.  Approval remains simulated
    and labelled either way.
    """
    from .kernel.client import in_process_kernel_requested
    if in_process_kernel_requested():
        result = _run_demo_in_process(state_path)
        result["kernel_mode"] = "in_process (dev)"
        return result
    return _run_demo_via_kernel_process(state_path)


def _run_demo_via_kernel_process(state_path: str | Path | None) -> dict[str, Any]:
    import tempfile
    from .canonical import digest as _digest2
    from .kernel.client import (
        connect_or_launch_kernel, open_actor_session,
        with_actor_session)

    tmp: tempfile.TemporaryDirectory | None = None
    if state_path is None:
        tmp = tempfile.TemporaryDirectory(prefix="uao-demo-")
        state_path = str(Path(tmp.name) / "state.db")
    kernel_process = connect_or_launch_kernel(state_path, profile="demo")
    try:
        client = kernel_process.client
        info = client.call("demo_info", {})
        agent, approver = info["agent"], info["approver"]
        # U6: even the simulated demo speaks as its agent only
        # under an actor session (labelled simulated proof, absent
        # from non-simulated profiles), reused within its life.
        sessions: dict[tuple[str, str], dict] = {}

        def session_for(context_id: str, grant_id: str) -> dict:
            key = (context_id, grant_id)
            if key not in sessions:
                sessions[key] = open_actor_session(
                    client, actor_id=agent["id"],
                    bound_runtime_principal=client.principal_id,
                    context_id=context_id, grant_id=grant_id,
                    simulated=True)
            return sessions[key]

        def execute(context: dict, grant_id: str, component_id: str,
                    operation_id: str, arguments: dict, resource: str,
                    key: str, approval_id: str | None = None) -> dict:
            return client.execute(with_actor_session({
                "actor_id": agent["id"], "context_id": context["id"],
                "grant_id": grant_id,
                "component_id": component_id, "operation_id": operation_id,
                "arguments": arguments, "resource": resource,
                "idempotency_key": key, "approval_id": approval_id},
                session_for(context["id"], grant_id)))

        read = execute(info["read_context"], info["read_grant_id"],
                       "uao.notes-reader", "read_note",
                       {"note_id": "welcome"}, "notes/welcome",
                       "demo-read-welcome")
        text = "First note written through the UAO gateway."
        note_id = "note-" + _digest2(
            {"idempotency_key": "demo-write-1"}).split(":", 1)[1][:12]
        arguments = {"text": text, "note_id": note_id}
        resource = f"notes/{note_id}"
        has = client.call("has_attempt", {
            "actor_id": agent["id"],
            "operation_key": "uao.notes-writer:write_note",
            "idempotency_key": "demo-write-1"})["has_attempt"]
        if has:
            write = execute(info["write_context"], info["write_grant_id"],
                            "uao.notes-writer", "write_note", arguments,
                            resource, "demo-write-1")
        else:
            write_session = session_for(
                info["write_context"]["id"], info["write_grant_id"])
            action_digest = client.call("action_digest", with_actor_session({
                "actor_id": agent["id"],
                "context_id": info["write_context"]["id"],
                "grant_id": info["write_grant_id"],
                "component_id": "uao.notes-writer",
                "operation_id": "write_note", "resource": resource,
                "arguments": arguments,
                "idempotency_key": "demo-write-1"},
                write_session))["action_digest"]
            approval = client.call("approval_request", with_actor_session({
                "action_digest": action_digest,
                "actor_id": agent["id"],
                "context_id": info["write_context"]["id"],
                "grant_id": info["write_grant_id"],
                "summary": f"[simulated approval] Write one reversible note: {text!r}",
            }, write_session))["approval"]
            client.approve(approval["id"], approver=approver)
            write = execute(info["write_context"], info["write_grant_id"],
                            "uao.notes-writer", "write_note", arguments,
                            resource, "demo-write-1",
                            approval_id=approval["id"])
        replay = execute(info["read_context"], info["read_grant_id"],
                         "uao.notes-reader", "read_note",
                         {"note_id": "welcome"}, "notes/welcome",
                         "demo-read-welcome")
        status = client.status()
        info = client.call("demo_info", {})
        return {
            "ok": bool(status["audit_chain_valid"]),
            "kernel_mode": "process",
            "bootstrap_mode": info["bootstrap_mode"],
            "simulation": {
                "approval_mode": info["approval_mode"],
                "real_human_approval": False,
                "independent_review": False,
                "seeded_components": info["seeded_components"],
                "reused_components": info["reused_components"],
                "reused_grants": info["reused_grants"],
                "newly_issued_grants": info["newly_issued_grants"],
                "note_ar": (
                    "موافقة محاكاة محلية: كود demo نفسه يعتمد بهوية "
                    "simulated-human-approver، والمكونات والمنح مزروعة "
                    "محليًا؛ هذا يثبت آلية البوابة فقط، لا موافقة بشرية "
                    "حقيقية ولا اعتمادًا مستقلًا"),
            },
            "counts": status["counts"],
            "read": read["result"],
            "write": write["result"],
            "read_replayed": read["replayed"],
            "write_replayed": write["replayed"],
            "read_replayed_without_duplicate_effect": replay["replayed"],
            "audit_events": status["audit_events"],
            "audit_chain_valid": status["audit_chain_valid"],
            "shells": info["shells"],
            "demo_notes": info.get("demo_notes"),
            "persistent_state": info.get("persistent_state"),
            "note": "Kernel subprocess owns handlers; the demo client "
                    "only signs envelopes (kernel_mode=process).",
        }
    finally:
        kernel_process.close()
        if tmp is not None:
            tmp.cleanup()


def _run_demo_in_process(state_path: str | Path | None = None) -> dict[str, Any]:
    system = build_demo_system(state_path)
    try:
        agent = DemoAgent(system)
        read = agent.read_welcome()
        write = agent.write_note("First note written through the UAO gateway.")
        replay = agent.read_welcome()
        audit_valid = system.audit.verify()
        result: dict[str, Any] = {
            "ok": bool(audit_valid),
            "simulation": {
                "approval_mode": system.approval_mode,
                "real_human_approval": False,
                "independent_review": False,
                "seeded_components": list(system.seeded_components),
                "reused_components": list(system.reused_components),
                "reused_grants": list(system.reused_grants),
                "newly_issued_grants": list(system.newly_issued_grants),
                "note_ar": (
                    "موافقة محاكاة محلية: كود demo نفسه يعتمد بهوية "
                    "simulated-human-approver، والمكونات والمنح مزروعة "
                    "محليًا؛ هذا يثبت آلية البوابة فقط، لا موافقة بشرية "
                    "حقيقية ولا اعتمادًا مستقلًا"
                ),
            },
            "counts": system.registry.counts(),
            "read": read.result,
            "write": write.result,
            "read_replayed": read.replayed,
            "write_replayed": write.replayed,
            "read_replayed_without_duplicate_effect": replay.replayed,
            "audit_events": len(system.audit.events),
            "audit_chain_valid": audit_valid,
            "shells": [system.read_shell.name, system.write_shell.name],
            "note": "Same fixed core and gateway; only the context pack / functional shell changed.",
        }
        summary = system.state_summary()
        if summary is not None:
            result["persistent_state"] = summary
            result["demo_notes"] = system.demo_note_count()
        return result
    finally:
        system.close()
