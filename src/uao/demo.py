"""Trusted local demo parts: one agent, one read tool, one reversible write tool."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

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


class NoteStore:
    """Tiny in-memory store behind the demo tools."""

    def __init__(self) -> None:
        self.notes: dict[str, str] = {"welcome": "UAO walking skeleton is alive."}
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
        self.notes[note_id] = text
        return {"note_id": note_id, "text": text, "rollback": {"delete": note_id}}

    def rollback(self, arguments: dict[str, Any]) -> dict[str, Any]:
        note_id = str(arguments.get("note_id", ""))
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


def build_demo_system() -> DemoSystem:
    registry = CapabilityRegistry()
    store = NoteStore()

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
            ),
            Operation(
                id="rollback_note",
                component_id="uao.notes-writer",
                name="Rollback note",
                side_effect=SideEffect.REVERSIBLE_WRITE,
                approval_required=True,
                reversible=True,
            ),
        ),
    )
    for component in (agent_component, read_tool, write_tool):
        registry.register(component)
        registry.promote_to_enabled(component.id, actor="local-bootstrap")

    approvals = ApprovalStore()
    audit = AuditLog()
    gateway = ToolGateway(registry, approvals=approvals, audit=audit)
    gateway.register_handler("uao.notes-reader:read_note", store.read)
    gateway.register_handler("uao.notes-writer:write_note", store.write)
    gateway.register_handler("uao.notes-writer:rollback_note", store.rollback)

    owner = Identity(id="vooo", kind="user")
    approver = Identity(id="human-approver", kind="human")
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

    authority = DelegationAuthority()
    root = authority.issue_root(
        issuer=owner,
        subject=agent.id,
        operations=frozenset(
            {"uao.notes-reader:read_note", "uao.notes-writer:write_note", "uao.notes-writer:rollback_note"}
        ),
        resources=("notes/*",),
        max_calls=50,
        depth_remaining=2,
    )
    read_grant = authority.issue_child(
        root,
        subject=agent.id,
        operations=frozenset({"uao.notes-reader:read_note"}),
        resources=("notes/*",),
        max_calls=10,
    )
    write_grant = authority.issue_child(
        root,
        subject=agent.id,
        operations=frozenset(
            {"uao.notes-reader:read_note", "uao.notes-writer:write_note", "uao.notes-writer:rollback_note"}
        ),
        resources=("notes/*",),
        max_calls=10,
    )

    return DemoSystem(
        registry=registry,
        gateway=gateway,
        authority=authority,
        approvals=approvals,
        audit=audit,
        store=store,
        owner=owner,
        approver=approver,
        agent=agent,
        read_shell=FunctionalShell("reader", read_context, role="researcher"),
        write_shell=FunctionalShell("writer", write_context, role="builder"),
        read_grant=read_grant,
        write_grant=write_grant,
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
        arguments = {"text": text}
        resource = "notes/new"
        component = s.registry.get("uao.notes-writer")
        assert component is not None
        action_digest = s.gateway.compute_action_digest(
            actor=s.agent,
            context=s.write_shell.context,
            component_id="uao.notes-writer",
            component_version=component.version,
            operation_id="write_note",
            resource=resource,
            arguments=arguments,
            idempotency_key=idempotency_key,
        )
        approval = s.approvals.request(
            action_digest=action_digest,
            requested_by=s.agent.id,
            summary=f"Write one reversible note: {text!r}",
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


def run_demo() -> dict[str, Any]:
    system = build_demo_system()
    agent = DemoAgent(system)
    read = agent.read_welcome()
    write = agent.write_note("First note written through the UAO gateway.")
    replay = agent.read_welcome()
    return {
        "counts": system.registry.counts(),
        "read": read.result,
        "write": write.result,
        "read_replayed_without_duplicate_effect": replay.replayed,
        "audit_events": len(system.audit.events),
        "audit_chain_valid": system.audit.verify(),
        "shells": [system.read_shell.name, system.write_shell.name],
        "note": "Same fixed core and gateway; only the context pack / functional shell changed.",
    }
