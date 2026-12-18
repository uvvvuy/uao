"""Domain models for the first executable UAO slice.

The entity split follows UAO v0.4 document 04: Provider, Component,
Deployment, Endpoint, Operation, and CapabilityClaim are different things.
Only agent/tool *components* count toward the agent/tool totals.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .canonical import digest
from .errors import LifecycleError, ValidationError


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class LifecycleState(str, Enum):
    DISCOVERED = "DISCOVERED"
    QUARANTINED = "QUARANTINED"
    INSPECTED = "INSPECTED"
    TESTED = "TESTED"
    APPROVED = "APPROVED"
    ENABLED = "ENABLED"
    REJECTED = "REJECTED"
    DISABLED = "DISABLED"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"
    ARCHIVED = "ARCHIVED"


_LIFECYCLE_NEXT: dict[LifecycleState, frozenset[LifecycleState]] = {
    LifecycleState.DISCOVERED: frozenset({LifecycleState.QUARANTINED, LifecycleState.REJECTED}),
    LifecycleState.QUARANTINED: frozenset({LifecycleState.INSPECTED, LifecycleState.REJECTED}),
    LifecycleState.INSPECTED: frozenset({LifecycleState.TESTED, LifecycleState.REJECTED}),
    LifecycleState.TESTED: frozenset({LifecycleState.APPROVED, LifecycleState.REJECTED}),
    LifecycleState.APPROVED: frozenset({LifecycleState.ENABLED, LifecycleState.REVOKED}),
    LifecycleState.ENABLED: frozenset(
        {LifecycleState.DISABLED, LifecycleState.DEPRECATED, LifecycleState.REVOKED}
    ),
    LifecycleState.DISABLED: frozenset({LifecycleState.ENABLED, LifecycleState.ARCHIVED}),
    LifecycleState.DEPRECATED: frozenset({LifecycleState.DISABLED, LifecycleState.ARCHIVED}),
    LifecycleState.REJECTED: frozenset({LifecycleState.ARCHIVED}),
    LifecycleState.REVOKED: frozenset({LifecycleState.ARCHIVED}),
    LifecycleState.ARCHIVED: frozenset(),
}


class ComponentKind(str, Enum):
    AGENT = "agent"
    TOOL = "tool"
    API = "api"
    MODEL = "model"
    ALGORITHM = "algorithm"
    LIBRARY = "library"
    WORKFLOW = "workflow"
    DATA_SOURCE = "data_source"
    SERVICE = "service"
    HUMAN = "human"
    ADAPTER = "adapter"
    CREDENTIAL = "credential"


class SideEffect(str, Enum):
    READ_ONLY = "read_only"
    REVERSIBLE_WRITE = "reversible_write"
    EXTERNAL_WRITE = "external_write"
    IRREVERSIBLE = "irreversible"


@dataclass(frozen=True)
class Identity:
    id: str
    kind: str  # user | human | agent | system
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValidationError("identity id is required")
        if self.kind not in {"user", "human", "agent", "system"}:
            raise ValidationError(f"unknown identity kind: {self.kind}")


@dataclass(frozen=True)
class Provider:
    id: str
    name: str


@dataclass(frozen=True)
class Operation:
    id: str
    component_id: str
    name: str
    side_effect: SideEffect = SideEffect.READ_ONLY
    required_scopes: frozenset[str] = frozenset()
    approval_required: bool = False
    idempotency_required: bool = True
    reversible: bool = False

    @property
    def key(self) -> str:
        return f"{self.component_id}:{self.id}"


@dataclass
class Component:
    id: str
    kind: ComponentKind
    name: str
    version: str
    provider_id: str = "local"
    owner: str = "local"
    description: str = ""
    operations: tuple[Operation, ...] = ()
    state: LifecycleState = LifecycleState.DISCOVERED
    source_ref: str = "local"
    manifest_digest: str = ""
    submitted_by: str = ""
    manifest: dict[str, Any] = field(default_factory=dict)
    history: list[tuple[str, str, str]] = field(default_factory=list)
    lifecycle_events: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.id.strip() or not self.version.strip():
            raise ValidationError("component id and version are required")
        for operation in self.operations:
            if operation.component_id != self.id:
                raise ValidationError("operation component_id must match its component")
        if not self.manifest_digest:
            self.manifest_digest = digest(
                {
                    "id": self.id,
                    "kind": self.kind,
                    "name": self.name,
                    "version": self.version,
                    "provider_id": self.provider_id,
                    "operations": [op.key for op in self.operations],
                    "source_ref": self.source_ref,
                }
            )

    @property
    def registry_key(self) -> tuple[str, str]:
        return (self.id, self.version)

    def transition(self, target: LifecycleState, *, actor: str, reason: str = "") -> None:
        if target not in _LIFECYCLE_NEXT[self.state]:
            raise LifecycleError(
                f"illegal lifecycle transition {self.state.value} -> {target.value} "
                f"for {self.id}@{self.version}"
            )
        previous = self.state
        self.state = target
        self.history.append((previous.value, target.value, f"{actor}:{reason}"))
        self.lifecycle_events.append(
            {
                "from": previous.value,
                "to": target.value,
                "actor": actor,
                "reason": reason,
                "at": utcnow().isoformat().replace("+00:00", "Z"),
            }
        )

    @property
    def allowed_next_states(self) -> tuple[LifecycleState, ...]:
        return tuple(sorted(_LIFECYCLE_NEXT[self.state], key=lambda item: item.value))

    def operation(self, operation_id: str) -> Operation | None:
        return next((op for op in self.operations if op.id == operation_id), None)


@dataclass(frozen=True)
class Deployment:
    id: str
    component_id: str
    component_version: str
    environment: str = "local"
    state: LifecycleState = LifecycleState.DISCOVERED


@dataclass(frozen=True)
class Endpoint:
    id: str
    deployment_id: str
    protocol: str
    address_ref: str


@dataclass(frozen=True)
class CapabilityClaim:
    id: str
    component_id: str
    component_version: str
    operation_id: str
    compatibility_level: str = "L1"
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class CredentialRef:
    """A pointer to a secret in a future vault. Never the secret itself."""

    id: str
    vault_ref: str
    scopes: frozenset[str] = frozenset()


@dataclass(frozen=True)
class ContextPack:
    """Immutable task contract that changes behaviour without changing the core."""

    id: str
    goal: str
    allowed_operations: frozenset[str]
    allowed_resources: tuple[str, ...] = ("*",)
    policy_profile: str = "read_only"  # read_only | approved_write
    risk_level: str = "low"
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"
    version: str = "1"
    expires_at: datetime | None = None
    success_criteria: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.policy_profile not in {"read_only", "approved_write"}:
            raise ValidationError(f"unknown policy profile: {self.policy_profile}")
        if not self.allowed_operations:
            raise ValidationError("context pack must allow at least one operation")

    @property
    def context_digest(self) -> str:
        return digest(
            {
                "id": self.id,
                "goal": self.goal,
                "allowed_operations": self.allowed_operations,
                "allowed_resources": self.allowed_resources,
                "policy_profile": self.policy_profile,
                "risk_level": self.risk_level,
                "tenant_id": self.tenant_id,
                "deployment_id": self.deployment_id,
                "version": self.version,
                "expires_at": self.expires_at,
                "success_criteria": self.success_criteria,
            }
        )

    def allows_operation(self, operation_key: str) -> bool:
        return operation_key in self.allowed_operations or "*" in self.allowed_operations

    def allows_resource(self, resource: str) -> bool:
        return any(
            pattern == "*" or resource == pattern or resource.startswith(pattern.rstrip("*"))
            for pattern in self.allowed_resources
        )

    def is_expired(self, now: datetime | None = None) -> bool:
        return self.expires_at is not None and (now or utcnow()) >= self.expires_at


@dataclass(frozen=True)
class FunctionalShell:
    """Temporary role/style around the same fixed core."""

    name: str
    context: ContextPack
    role: str = "orchestrator"
    style: str = "careful"

    @property
    def allowed_operations(self) -> frozenset[str]:
        return self.context.allowed_operations


def action_digest(payload: dict[str, Any]) -> str:
    return digest(payload)
