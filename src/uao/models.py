"""Domain models for the first executable UAO slice.

The entity split follows UAO v0.4 document 04: Provider, Component,
Deployment, Endpoint, Operation, and CapabilityClaim are different things.
Only agent/tool *components* count toward the agent/tool totals.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from urllib.parse import unquote
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .canonical import digest
from .errors import LifecycleError, ValidationError


def _normalise_resource_path(value: Any, *, pattern: bool = False) -> str | None:
    """Normalise a resource/pattern, or None if it is empty/escaping.

    Backslashes and percent-encoded separators/dots are decoded so that
    ``notes/%2e%2e/admin`` cannot sneak past a ``notes/*`` grant.  ``.``
    segments collapse and ``..`` pops one segment; escaping above the
    root is invalid rather than silently clamped.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or any(ord(ch) < 32 for ch in text):
        return None
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    text = text.replace("\\", "/")
    # Strip a URI scheme for matching purposes (notes://a == notes/a),
    # but keep the authority as a segment so hosts cannot be dropped.
    text = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", text)
    absolute = text.startswith("/")
    parts: list[str] = []
    for segment in text.split("/"):
        if segment in {"", "."}:
            continue
        if segment == "..":
            if not parts or (pattern and parts[-1] in {"*", "**"}):
                return None
            parts.pop()
            continue
        parts.append(segment)
    if not parts:
        return None
    return ("/" if absolute else "") + "/".join(parts)


def resource_pattern_matches(pattern: Any, resource: Any) -> bool:
    """Segment-boundary resource matching.

    ``notes`` matches only ``notes`` (not ``notes-evil``/``notes/x``);
    ``notes/*`` matches one or more segments below ``notes`` (the
    established UAO subtree spelling, still segment-bounded);
    ``notes/**`` matches ``notes`` and anything below it; ``*``/``**``
    match any non-empty resource.  ``*`` inside a segment is a glob
    that never crosses ``/``.  Empty patterns/resources never match.
    """
    pat = _normalise_resource_path(pattern, pattern=True)
    res = _normalise_resource_path(resource)
    if pat is None or res is None:
        return False
    if pat in {"*", "**"}:
        return True
    if pat.startswith("/") != res.startswith("/"):
        # An absolute pattern must not match a relative resource and
        # vice versa ("/etc/**" is not "etc/passwd").
        if pat.startswith("/") or res.startswith("/"):
            return False
    pat_parts = [p for p in pat.split("/") if p]
    res_parts = [p for p in res.split("/") if p]
    if len(pat_parts) > 1 and pat_parts[-1] == "*":
        # Trailing /* is a subtree pattern: at least one segment below
        # the base, never a sibling sharing a string prefix.
        base = pat_parts[:-1]
        return len(res_parts) > len(base) and all(
            fnmatch.fnmatchcase(res_parts[i], base[i]) for i in range(len(base))
        )

    def match(pi: int, ri: int) -> bool:
        if pi == len(pat_parts):
            return ri == len(res_parts)
        part = pat_parts[pi]
        if part == "**":
            return any(match(pi + 1, k) for k in range(ri, len(res_parts) + 1))
        if ri >= len(res_parts):
            return False
        return fnmatch.fnmatchcase(res_parts[ri], part) and match(pi + 1, ri + 1)

    return match(0, 0)


def resource_allowed(patterns: Any, resource: Any) -> bool:
    if isinstance(patterns, (str, bytes)) or patterns is None:
        return False
    try:
        return any(resource_pattern_matches(p, resource) for p in patterns)
    except TypeError:
        return False


def resource_pattern_is_narrower(child: Any, parent: Any) -> bool:
    """Conservative: is every resource matching ``child`` within ``parent``?"""
    c = _normalise_resource_path(child, pattern=True)
    par = _normalise_resource_path(parent, pattern=True)
    if c is None or par is None:
        return False
    if par in {"*", "**"}:
        return True
    if c in {"*", "**"}:
        return False
    if c == par:
        return True
    c_parts = [p for p in c.split("/") if p]
    p_parts = [p for p in par.split("/") if p]
    if c.startswith("/") != par.startswith("/"):
        return False
    # Parent ending in /** covers anything at/below its base; parent
    # ending in /* covers anything strictly below its base.
    if p_parts and p_parts[-1] in {"*", "**"} and len(p_parts) > 1:
        base = p_parts[:-1]
        child_base = c_parts[:-1] if c_parts and c_parts[-1] in {"*", "**"} else c_parts
        if len(child_base) < len(base):
            return False
        if p_parts[-1] == "*" and c_parts and c_parts[-1] == "**" and child_base == base:
            return False  # child also matches the base itself
        return all(
            (fnmatch.fnmatchcase(child_base[i], base[i]) if "*" not in child_base[i]
             else child_base[i] == base[i])
            for i in range(len(base))
        )
    if len(c_parts) != len(p_parts):
        return False
    for c_seg, p_seg in zip(c_parts, p_parts):
        if p_seg == "*":
            continue
        if "*" in c_seg:
            # A glob child is narrower only if identical to the parent glob.
            if c_seg != p_seg:
                return False
        elif not fnmatch.fnmatchcase(c_seg, p_seg):
            return False
    return True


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
    COMPANY = "company"
    TEAM = "team"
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
    kind: str  # user | human | team | company | agent | system
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValidationError("identity id is required")
        if self.kind not in {"user", "human", "team", "company", "agent", "system"}:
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
    # Manifest security constraints preserved verbatim (see inbox.py):
    # dropping them here previously turned dual-human / policy approval
    # and resource/data-class limits into no constraint at all.
    approval_mode: str = ""  # none|policy_based|human_required|dual_human_required
    dual_approval_required: bool = False
    manifest_side_effect: str = ""  # original manifest vocabulary
    resource_patterns: tuple[str, ...] = ()
    data_classes: tuple[str, ...] = ()
    # Universal capability contract (P2/P5/P8): the kernel assumes
    # nothing the operation did not declare.
    resource_template: str = ""  # e.g. "notes/{note_id}"; derived, not supplied
    effect_class: str = ""  # read|idempotent_keyed|non_idempotent|compensable|irreversible|physical
    outcome_probe: str = ""  # READ_ONLY operation id answering "did it happen?"
    input_schema: dict[str, Any] | None = None
    output_schema: dict[str, Any] | None = None
    compensation_operation: str = ""
    latency_class: str = "interactive"  # interactive|minutes|hours|days
    evidence_type: str = ""  # response|human_signature|sensor|receipt
    cost_model: dict[str, Any] = field(default_factory=dict)
    safety_envelope: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.approval_mode not in {
            "", "none", "policy_based", "human_required", "dual_human_required",
        }:
            raise ValidationError(f"unknown approval mode: {self.approval_mode!r}")
        if self.approval_mode == "dual_human_required":
            object.__setattr__(self, "dual_approval_required", True)
            object.__setattr__(self, "approval_required", True)
        elif self.approval_mode == "human_required":
            object.__setattr__(self, "approval_required", True)
        if self.effect_class not in {
            "", "read", "idempotent_keyed", "non_idempotent",
            "compensable", "irreversible", "physical",
        }:
            raise ValidationError(f"unknown effect_class: {self.effect_class!r}")
        if self.latency_class not in {"interactive", "minutes", "hours", "days"}:
            raise ValidationError(f"unknown latency_class: {self.latency_class!r}")
        if self.effect_class == "physical" and not self.safety_envelope:
            raise ValidationError("physical operations require a safety_envelope")
        if not self.effect_class:
            derived = {
                SideEffect.READ_ONLY: "read",
                SideEffect.REVERSIBLE_WRITE: "compensable",
                SideEffect.EXTERNAL_WRITE: "non_idempotent",
                SideEffect.IRREVERSIBLE: "irreversible",
            }[self.side_effect]
            object.__setattr__(self, "effect_class", derived)
        # Effect classification is not self-declared decoration (R18):
        # effect_class="read" makes every handler failure "known", so it
        # must agree with side_effect in both directions.
        if (self.effect_class == "read") != (
                self.side_effect is SideEffect.READ_ONLY):
            raise ValidationError(
                f"effect_class={self.effect_class!r} contradicts "
                f"side_effect={self.side_effect.value!r}")
        # The resource touched must be the resource authorised (R7):
        # a non-read operation without a resource_template would fall
        # back to a caller-supplied resource string.  Refuse it here,
        # which also refuses it at registry enable and inbox test.
        if self.effect_class != "read" and not self.resource_template.strip():
            raise ValidationError(
                "non-read operations require a resource_template; "
                "a caller-supplied resource is never accepted for writes")
        if self.resource_template and (
                "*" in self.resource_template
                or "\\" in self.resource_template
                or ".." in self.resource_template.split("/")):
            raise ValidationError(
                "resource_template must derive a concrete resource "
                "(no *, .. or backslash)")

    @property
    def key(self) -> str:
        return f"{self.component_id}:{self.id}"

    def derive_resource(self, arguments: dict[str, Any]) -> str | None:
        """Resource computed by the kernel from arguments (C3).

        Returns None when the operation declares no template.  Template
        placeholders are simple argument paths; every substituted value
        is normalised so ``..`` or embedded ``/`` cannot escape.
        """
        if not self.resource_template:
            return None
        def substitute(match: "re.Match[str]") -> str:
            path = match.group(1).strip()
            value: Any = arguments
            for part in path.split("."):
                if not isinstance(value, dict) or part not in value:
                    raise ValidationError(
                        f"resource template argument missing: {path}"
                    )
                value = value[part]
            text = str(value)
            if "/" in text or "\\" in text or text in {".", ".."} or not text.strip():
                raise ValidationError("resource template value escapes its segment")
            return text
        rendered = re.sub(r"\{([^{}]+)\}", substitute, self.resource_template)
        normalised = _normalise_resource_path(rendered)
        if normalised is None:
            raise ValidationError("derived resource is invalid")
        return normalised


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
        return resource_allowed(self.allowed_resources, resource)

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
