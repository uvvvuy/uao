"""Domain models for the first executable UAO slice.

The entity split follows UAO v0.4 document 04: Provider, Component,
Deployment, Endpoint, Operation, and CapabilityClaim are different things.
Only agent/tool *components* count toward the agent/tool totals.
"""

from __future__ import annotations

import fnmatch
import re
from functools import lru_cache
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
    # 0.10.3: the strict /* case must also bound the child's
    # shortest matched resource -- narrower("notes", "notes/*")
    # was True while "notes" itself is outside "notes/*"
    # (brute-force unsoundness, fixed in both copies).
    if p_parts and p_parts[-1] in {"*", "**"} and len(p_parts) > 1:
        base = p_parts[:-1]
        if "**" in base:
            return False  # base length is not a bound; conservative
        child_base = c_parts[:-1] if c_parts and c_parts[-1] in {"*", "**"} else c_parts
        if len(child_base) < len(base):
            return False
        if c_parts and c_parts[-1] == "*" and len(c_parts) > 1:
            # subtree: own base (its ** may match zero) + >=1
            child_min = len([p for p in c_parts[:-1]
                             if p != "**"]) + 1
        else:
            child_min = len([p for p in c_parts if p != "**"])
        if p_parts[-1] == "*" and child_min <= len(base):
            return False  # child can match the base itself
        if p_parts[-1] == "**" and child_min < len(base):
            return False
        return all(
            (fnmatch.fnmatchcase(child_base[i], base[i])
             if not any(ch in child_base[i] for ch in "*?[")
             else child_base[i] == base[i])
            for i in range(len(base))
        )
    if len(c_parts) != len(p_parts):
        return False
    for c_seg, p_seg in zip(c_parts, p_parts):
        if c_seg == "**" and p_seg != "**":
            return False  # ** matches zero/many segments
        if p_seg == "*":
            continue
        if any(ch in c_seg for ch in "*?["):
            # A glob child is narrower only if identical to the parent glob.
            if c_seg != p_seg:
                return False
        elif not fnmatch.fnmatchcase(c_seg, p_seg):
            return False
    return True


def grant_terms_fields(grant: Any) -> dict[str, Any]:
    """Canonical authority terms of a grant row/object (P3).

    ``parent_terms_digest`` on a child is this digest of its
    parent at issuance; the external verifier recomputes it
    from the exported parent row, so rewriting the parent
    (not only the child) after issuance is visible.
    """
    def get(name, default=None):
        if isinstance(grant, dict):
            return grant.get(name, default)
        return getattr(grant, name, default)
    return {
        "id": get("id"), "issuer": get("issuer"),
        "subject": get("subject"),
        "operations": sorted(get("operations") or ()),
        "resources": list(get("resources") or ()),
        "scopes": sorted(get("scopes") or ()),
        "expires_at": get("expires_at"),
        "issued_at": get("issued_at"),
        "max_calls": get("max_calls"),
        "budget_units": get("budget_units"),
        "depth_remaining": get("depth_remaining"),
        "tenant_id": get("tenant_id"),
        "deployment_id": get("deployment_id"),
        "context_pack_id": get("context_pack_id") or "",
        "parent_grant_id": get("parent_grant_id"),
        "plan_bound": get("plan_bound") or "",
        "plan_approval_bound": get("plan_approval_bound") or "",
    }


def grant_terms_digest(grant: Any) -> str:
    return digest({"grant_terms": grant_terms_fields(grant)})


def operation_manifest_fields(row: Any) -> dict[str, Any]:
    """Canonical operation-manifest terms (P1/I-USE)."""
    def get(name, default=None):
        if isinstance(row, dict):
            return row.get(name, default)
        return getattr(row, name, default)
    return {
        "component_id": get("component_id"),
        "operation_id": get("operation_id", get("id")),
        "version": get("version") or "",
        "effect_class": get("effect_class") or "",
        "side_effect": str(getattr(get("side_effect"), "value",
                                   get("side_effect")) or ""),
        "approval_required": bool(get("approval_required")),
        "dual_control": bool(get("dual_control",
                                 get("dual_approval_required"))),
        "required_scopes": sorted(get("required_scopes") or ()),
        "resource_template": get("resource_template") or "",
        "cost_units": get("cost_units", 1),
        "approval_mode": get("approval_mode") or "",
        "manifest_side_effect": get("manifest_side_effect") or "",
        "resource_patterns": list(get("resource_patterns") or ()),
        "data_classes": list(get("data_classes") or ()),
        "reversible": bool(get("reversible")),
        "idempotency_required": bool(
            get("idempotency_required", True)),
        "outcome_probe": get("outcome_probe") or "",
    }


def operation_manifest_digest(row: Any) -> str:
    return digest({"operation_manifest":
                   operation_manifest_fields(row)})


def component_manifest_digest(component_id: str, version: str,
                              rows: Any) -> str:
    return digest({
        "component_manifest": {
            "component_id": component_id, "version": version,
            "operations": [
                operation_manifest_fields(row) for row in sorted(
                    rows, key=lambda r: str(
                        r.get("operation_id", r.get("id"))
                        if isinstance(r, dict) else
                        getattr(r, "operation_id",
                                getattr(r, "id", ""))))]}})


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


def root_grant_fields(
    *,
    subject: str,
    operations: Any,
    resources: Any = ("*",),
    scopes: Any = (),
    ttl_seconds: int = 3600,
    max_calls: int = 100,
    depth_remaining: int = 3,
    context_pack_id: str = "",
    budget_units: int = 100,
    allow_wildcard: bool = False,
) -> dict[str, Any]:
    """Canonical root-grant terms (T4).

    The issuer envelope signs ``root_grant_fields_digest`` over
    exactly this mapping: every term that widens authority --
    subject, operations, resources, scopes, ttl, call/budget caps,
    depth, context, and the explicit wildcard consent -- is inside
    the digest, so changing one character after signing refuses.
    Shared by signing clients and the kernel so both canonicalise
    identically; it confers no authority by itself.
    """
    def _sorted_strs(value: Any, field_name: str) -> list[str]:
        if isinstance(value, (str, bytes)) or value is None:
            raise ValidationError(
                f"root grant {field_name} must be a list of strings")
        items = [str(item) for item in value]
        if not all(item.strip() for item in items):
            raise ValidationError(
                f"root grant {field_name} entries must be non-empty")
        return sorted(set(items))

    def _int(value: Any, field_name: str, *, minimum: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int) \
                or value < minimum:
            raise ValidationError(
                f"root grant {field_name} must be an integer "
                f">= {minimum}")
        return value

    if not isinstance(subject, str) or not subject.strip():
        raise ValidationError("root grant subject is required")
    if not isinstance(context_pack_id, str):
        raise ValidationError("root grant context_pack_id must be a string")
    if not isinstance(allow_wildcard, bool):
        raise ValidationError("root grant allow_wildcard must be a boolean")
    return {
        "subject": subject,
        "operations": _sorted_strs(operations, "operations"),
        "resources": _sorted_strs(resources, "resources"),
        "scopes": _sorted_strs(scopes, "scopes"),
        "ttl_seconds": _int(ttl_seconds, "ttl_seconds", minimum=1),
        "max_calls": _int(max_calls, "max_calls", minimum=1),
        "depth_remaining": _int(
            depth_remaining, "depth_remaining", minimum=0),
        "context_pack_id": context_pack_id,
        "budget_units": _int(budget_units, "budget_units", minimum=1),
        "allow_wildcard": allow_wildcard,
    }


def root_grant_fields_digest(fields: dict[str, Any]) -> str:
    """Digest the issuer signs (purpose ``grant_issue_root``)."""
    return digest({"grant_issue_root_fields": fields})


def context_pack_fields(
    *,
    context_id: str,
    goal: str = "",
    allowed_operations: Any = (),
    allowed_resources: Any = ("*",),
    policy_profile: str = "read_only",
    risk_level: str = "low",
    tenant_id: str = "tenant-local",
    deployment_id: str = "deployment-local",
    version: str = "1",
    expires_at: str | None = None,
    success_criteria: Any = (),
) -> dict[str, Any]:
    """Canonical context-pack terms (T3).

    The owner envelope signs ``context_pack_fields_digest`` over
    exactly this mapping and the kernel stores it MAC-signed; an
    ``execute`` message then carries only ``context_id`` and the
    kernel loads these terms from its own registry.  A caller-built
    inline context is never authority.  Shared by signing clients
    and the kernel so both canonicalise identically.
    """
    def _strs(value: Any, field_name: str, *, sort: bool) -> list[str]:
        if isinstance(value, (str, bytes)) or value is None:
            raise ValidationError(
                f"context pack {field_name} must be a list of strings")
        items = [str(item) for item in value]
        if not all(item.strip() for item in items):
            raise ValidationError(
                f"context pack {field_name} entries must be non-empty")
        return sorted(set(items)) if sort else items

    def _text(value: Any, field_name: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(f"context pack {field_name} is required")
        return value

    if policy_profile not in {"read_only", "approved_write"}:
        raise ValidationError(
            f"unknown context policy profile: {policy_profile!r}")
    if expires_at is not None:
        if not isinstance(expires_at, str):
            raise ValidationError(
                "context pack expires_at must be ISO-8601 or null")
        try:
            parsed = datetime.fromisoformat(
                expires_at.replace("Z", "+00:00"))
        except ValueError:
            raise ValidationError(
                "context pack expires_at must be ISO-8601") from None
        if parsed.tzinfo is None:
            raise ValidationError(
                "context pack expires_at must carry a timezone")
    operations = _strs(
        allowed_operations, "allowed_operations", sort=True)
    if not operations:
        raise ValidationError(
            "context pack must allow at least one operation")
    if not isinstance(goal, str):
        raise ValidationError("context pack goal must be a string")
    return {
        "id": _text(context_id, "id"),
        "goal": goal,
        "allowed_operations": operations,
        "allowed_resources": _strs(
            allowed_resources, "allowed_resources", sort=False),
        "policy_profile": policy_profile,
        "risk_level": _text(risk_level, "risk_level"),
        "tenant_id": _text(tenant_id, "tenant_id"),
        "deployment_id": _text(deployment_id, "deployment_id"),
        "version": _text(version, "version"),
        "expires_at": expires_at,
        "success_criteria": _strs(
            success_criteria, "success_criteria", sort=False),
    }


def context_pack_fields_digest(fields: dict[str, Any]) -> str:
    """Digest the owner signs (purpose ``context_register``)."""
    return digest({"context_register_fields": fields})


# -- Round 5: plan approval document (P1) --------------------------------
#
# The owner's will is a document, not a key in the machine: the
# owner signs these canonical fields once, outside the automated
# process (purpose ``plan_approve``), and the kernel measures
# every later act -- plan_save definition, root grant, actor
# session, execute budget -- against the registered document.

PLAN_DEFINITION_FIELDS = (
    "id", "goal", "tasks", "max_parallel", "max_calls",
    "max_cost_units", "max_seconds")


def plan_definition_digest(record: dict[str, Any]) -> str:
    """Canonical digest of a whole plan definition.

    Covers every task (id, capability/pinned operation, arguments
    with ``$task.path`` references unresolved, resource,
    dependencies, compensation) and the plan limits.  Volatile
    run state (status, counters, root_grant_id) is excluded, so
    the digest the owner approved is the digest plan_save checks.
    """
    return digest({
        field: record.get(field) for field in PLAN_DEFINITION_FIELDS})


def plan_approval_fields(
    *,
    plan_id: str,
    plan_definition_digest_value: str,
    actors: Any,
    context_id: str,
    grant_template: dict[str, Any],
    expires_at: str,
    max_sessions: int,
    max_calls: int,
    budget_units: int,
    long_approval: bool = False,
) -> dict[str, Any]:
    """Canonical plan-approval terms the owner envelope signs.

    Q6: the default document lifetime cap is 7 days; a longer
    lifetime (31 days at most) requires the owner's explicit
    ``long_approval`` option, signed inside these fields and
    shown by ``plan show``.  The field is present only when
    true, so pre-Q6 documents keep their exact digest.
    """
    if not isinstance(plan_id, str) or not plan_id.strip():
        raise ValidationError("plan approval plan_id is required")
    if not isinstance(plan_definition_digest_value, str) \
            or not plan_definition_digest_value:
        raise ValidationError(
            "plan approval plan_definition_digest is required")
    if not isinstance(context_id, str) or not context_id.strip():
        raise ValidationError("plan approval context_id is required")
    if not isinstance(actors, (list, tuple)) or not actors:
        raise ValidationError(
            "plan approval actors must be a non-empty list")
    canonical_actors = []
    for entry in actors:
        if not isinstance(entry, dict):
            raise ValidationError(
                "plan approval actors entries must be objects")
        actor_id = entry.get("actor_id")
        bound = entry.get("bound_runtime_principal")
        if not isinstance(actor_id, str) or not actor_id.strip() \
                or not isinstance(bound, str) or not bound.strip():
            raise ValidationError(
                "plan approval actor requires actor_id and "
                "bound_runtime_principal")
        canonical_actors.append({
            "actor_id": actor_id,
            "bound_runtime_principal": bound})
    canonical_actors.sort(
        key=lambda item: (item["actor_id"],
                          item["bound_runtime_principal"]))
    if not isinstance(grant_template, dict):
        raise ValidationError(
            "plan approval grant_template must be an object")
    template = root_grant_fields(
        subject=str(grant_template.get("subject", "")),
        operations=grant_template.get("operations", ()),
        resources=grant_template.get("resources", ("*",)),
        scopes=grant_template.get("scopes", ()),
        ttl_seconds=grant_template.get("ttl_seconds", 3600),
        max_calls=grant_template.get("max_calls", 100),
        depth_remaining=grant_template.get("depth_remaining", 2),
        context_pack_id=context_id,
        budget_units=grant_template.get("budget_units", 100),
        allow_wildcard=grant_template.get("allow_wildcard", False))
    if template["subject"] not in {
            item["actor_id"] for item in canonical_actors}:
        raise ValidationError(
            "plan approval grant_template subject must be one of "
            "the approved actors")
    if not isinstance(expires_at, str) or not expires_at:
        raise ValidationError(
            "plan approval expires_at is required (mandatory expiry)")
    try:
        parsed = datetime.fromisoformat(
            expires_at.replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(
            "plan approval expires_at must be ISO-8601") from None
    if parsed.tzinfo is None:
        raise ValidationError(
            "plan approval expires_at must carry a timezone")
    for name, value in (("max_sessions", max_sessions),
                        ("max_calls", max_calls),
                        ("budget_units", budget_units)):
        if isinstance(value, bool) or not isinstance(value, int) \
                or value < 1:
            raise ValidationError(
                f"plan approval {name} must be an integer >= 1")
    if not isinstance(long_approval, bool):
        raise ValidationError(
            "plan approval long_approval must be a boolean")
    fields = {
        "plan_id": plan_id,
        "plan_definition_digest": plan_definition_digest_value,
        "actors": canonical_actors,
        "context_id": context_id,
        "grant_template": template,
        "expires_at": expires_at,
        "max_sessions": max_sessions,
        "max_calls": max_calls,
        "budget_units": budget_units,
    }
    if long_approval:
        fields["long_approval"] = True
    return fields


def plan_task_idempotency_key(
    plan_id: str, task_id: str, task_phase: str,
    attempt_no: int,
) -> str:
    """Kernel-derived idempotency key for a plan task (P3).

    The carrier never chooses it; the orchestrator recomputes the
    same value only to bind an approval action_digest to the
    exact attempt the kernel will record.
    """
    return "plan-task:" + digest({
        "plan_id": plan_id, "task_id": task_id,
        "task_phase": task_phase,
        "attempt_no": attempt_no})[:32]


def plan_approval_fields_digest(fields: dict[str, Any]) -> str:
    """Digest the owner signs (purpose ``plan_approve``)."""
    return digest({"plan_approve_fields": fields})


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
    # e.g. "notes/{note_id}" (derived, not supplied), or the explicit
    # "none" for a read operation with no resource (T10): the caller
    # then sends no resource at all and the kernel binds "none".
    resource_template: str = "none"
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
        # The resource touched must be the resource authorised
        # (R7/T10): every operation, reads included, declares a
        # resource_template -- a concrete template the kernel derives
        # the resource from, or the explicit "none" for a read with
        # no resource (the caller then sends no resource).  An empty
        # template would fall back to a caller-supplied resource
        # string (S10: policy matching the attacker's phrase), and
        # "none" on a write would unbind the resource touched.
        # Refuse both here, which also refuses them at registry
        # enable and inbox test.
        if not isinstance(self.resource_template, str) \
                or not self.resource_template.strip():
            raise ValidationError(
                "every operation requires a resource_template "
                "(a concrete template, or explicit 'none' for a "
                "read with no resource); a caller-supplied resource "
                "is never accepted")
        if self.effect_class != "read" \
                and self.resource_template.strip() == "none":
            raise ValidationError(
                "non-read operations require a concrete "
                "resource_template; 'none' is only for reads with "
                "no resource")
        if self.resource_template.strip() != "none" and (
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

        The explicit ``"none"`` template derives the bound resource
        ``"none"`` (T10).  Template placeholders are simple argument
        paths; every substituted value is normalised so ``..`` or
        embedded ``/`` cannot escape.
        """
        if self.resource_template.strip() == "none":
            return "none"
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
        # Cached by value (scale directive): a context allowing
        # 1000 operations was re-digested on every call.  The
        # cache key is the frozen value itself, so a tampered
        # pack hashes differently and is recomputed.
        return _context_digest_cached(self)

    def allows_operation(self, operation_key: str) -> bool:
        return operation_key in self.allowed_operations or "*" in self.allowed_operations

    def allows_resource(self, resource: str) -> bool:
        return resource_allowed(self.allowed_resources, resource)

    def is_expired(self, now: datetime | None = None) -> bool:
        return self.expires_at is not None and (now or utcnow()) >= self.expires_at


@lru_cache(maxsize=8192)
def _context_digest_cached(pack: ContextPack) -> str:
    return digest(
        {
            "id": pack.id,
            "goal": pack.goal,
            "allowed_operations": pack.allowed_operations,
            "allowed_resources": pack.allowed_resources,
            "policy_profile": pack.policy_profile,
            "risk_level": pack.risk_level,
            "tenant_id": pack.tenant_id,
            "deployment_id": pack.deployment_id,
            "version": pack.version,
            "expires_at": pack.expires_at,
            "success_criteria": pack.success_criteria,
        }
    )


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
