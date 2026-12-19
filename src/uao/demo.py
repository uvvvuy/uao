"""Local demo parts: one agent, one read tool, one reversible write tool.

Simulation, stated plainly: the demo *seeds* its own components and
grants (reusing exact-match seeded records on a repeated state path)
and its "human approval" is a simulated local approver identity that
the demo code itself approves with.  That proves gateway mechanics
only -- it is not a real human approval, not independent review, and
must never be presented as either.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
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
from .registry import CapabilityRegistry
from .security import ApprovalStore, AuditLog, DelegationAuthority, DelegationGrant
from .storage import SQLiteStore


class NoteStore:
    """Tiny store behind the demo tools; durable when given a SQLite store."""

    def __init__(self, store: SQLiteStore | None = None) -> None:
        self.store = store
        if store is not None:
            self.notes, self._counter = store.load_demo_notes()
            if "welcome" not in self.notes:
                self.notes["welcome"] = "UAO walking skeleton is alive."
                store.save_demo_note("welcome", self.notes["welcome"], self._counter)
        else:
            self.notes = {"welcome": "UAO walking skeleton is alive."}
            self._counter = 0

    def read(self, arguments: dict[str, Any]) -> dict[str, Any]:
        note_id = str(arguments.get("note_id", "welcome"))
        if note_id not in self.notes:
            raise KeyError(f"unknown note: {note_id}")
        return {"note_id": note_id, "text": self.notes[note_id]}

    def write(self, arguments: dict[str, Any]) -> dict[str, Any]:
        text = str(arguments.get("text", "")).strip()
        if not text:
            raise ValueError("text is required")
        self._counter += 1
        note_id = f"note-{self._counter}"
        if self.store is not None:
            try:
                self.store.save_demo_note(note_id, text, self._counter)
            except Exception:
                self._counter -= 1
                raise
        self.notes[note_id] = text
        return {"note_id": note_id, "text": text, "rollback": {"delete": note_id}}

    def rollback(self, arguments: dict[str, Any]) -> dict[str, Any]:
        note_id = str(arguments.get("note_id", ""))
        if self.store is not None:
            existed = self.store.delete_demo_note(note_id)
            self.notes.pop(note_id, None)
        else:
            existed = self.notes.pop(note_id, None) is not None
        return {"note_id": note_id, "rolled_back": existed}


@dataclass
class DemoSystem:
    registry: CapabilityRegistry
    gateway: ToolGateway
    authority: DelegationAuthority
    approvals: ApprovalStore
    audit: AuditLog
    store: NoteStore
    owner: Identity
    approver: Identity
    agent: Identity
    read_shell: FunctionalShell
    write_shell: FunctionalShell
    read_grant: DelegationGrant
    write_grant: DelegationGrant
    state_store: SQLiteStore | None = None
    # Honest bootstrap/approval labelling (see module docstring).
    approval_mode: str = "simulated_local_auto_approval"
    seeded_components: tuple[str, ...] = ()
    reused_components: tuple[str, ...] = ()
    reused_grants: tuple[str, ...] = ()
    newly_issued_grants: tuple[str, ...] = ()

    def close(self) -> None:
        if self.state_store is not None:
            self.state_store.close()


def build_demo_system(
    state_path: str | Path | None = None,
    *,
    store: SQLiteStore | None = None,
) -> DemoSystem:
    if store is None and state_path is not None:
        store = SQLiteStore(state_path)
    registry = CapabilityRegistry(store)
    note_store = NoteStore(store)

    agent_component = Component(
        id="uao.demo-agent",
        kind=ComponentKind.AGENT,
        name="Demo Agent",
        version="0.1.0",
        description="Deterministic local agent that may only act through the gateway.",
        operations=(
            Operation(id="plan", component_id="uao.demo-agent", name="Plan"),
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
            registry.promote_to_enabled(
                existing.id, actor="simulated-local-bootstrap",
                version=existing.version,
            )

    approvals = ApprovalStore(store, simulated=True)
    audit = AuditLog(store)
    gateway = ToolGateway(registry, approvals=approvals, audit=audit, store=store)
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

    authority = DelegationAuthority(store)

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
            and grant.status == "active"
            and not grant.is_expired()
            and grant.calls_used < grant.max_calls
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
        store=note_store,
        owner=owner,
        approver=approver,
        agent=agent,
        read_shell=FunctionalShell("reader", read_context, role="researcher"),
        write_shell=FunctionalShell("writer", write_context, role="builder"),
        read_grant=read_grant,
        write_grant=write_grant,
        state_store=store,
        seeded_components=tuple(seeded_components),
        reused_components=tuple(reused_components),
        reused_grants=reused_grants,
        newly_issued_grants=tuple(newly_issued_grants),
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
        arguments = {"text": text, "note_id": "new"}
        resource = "notes/new"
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
        if system.state_store is not None:
            result["persistent_state"] = system.state_store.summary()
            result["demo_notes"] = len(system.state_store.load_demo_notes()[0])
        return result
    finally:
        system.close()
