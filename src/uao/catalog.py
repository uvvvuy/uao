"""Client-safe catalog metadata (Q5): specs, health, selection.

This module holds no handlers, secrets, gateway, or authority.  A
client process (orchestrator/service/worker) uses CatalogView built
from kernel-supplied records; the kernel process alone holds the
adapter callables (adapters.AdapterCatalog).  Selection only orders
the already-allowed shortlist; it can never admit a capability that
kernel policy/delegation/approval would refuse.
"""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass
from typing import Any, Callable

from .canonical import scrub_text
from .errors import ValidationError
from .models import (
    Component, ComponentKind, LifecycleState, Operation, SideEffect, utcnow,
)
from .registry import CapabilityRegistry


ALL_KINDS = frozenset(kind.value for kind in ComponentKind) - {"credential", "adapter"}


@dataclass(frozen=True)
class AdapterSpec:
    """Declarative description of one adapter-backed operation."""

    component_id: str
    kind: str
    name: str
    operation_id: str
    version: str = "1.0.0"
    capability: str = ""  # discovery tag, e.g. "text.summarize"
    side_effect: SideEffect = SideEffect.READ_ONLY
    approval_required: bool = False
    required_scopes: frozenset[str] = frozenset()
    reversible: bool = False
    cost_units: float = 1.0
    quality: float = 0.8  # 0..1 prior, refined by observed feedback
    tags: frozenset[str] = frozenset()
    description: str = ""
    # Universal contract passthrough (P2/P5/P8).  T10: every
    # operation declares a template or explicit "none" (read, no
    # resource); empty is refused below.
    resource_template: str = "none"
    effect_class: str = ""
    outcome_probe: str = ""
    input_schema: dict | None = None
    output_schema: dict | None = None
    compensation_operation: str = ""
    latency_class: str = "interactive"
    evidence_type: str = ""
    safety_envelope: dict = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.kind not in ALL_KINDS:
            raise ValidationError(f"unsupported adapter kind: {self.kind}")
        for label, value in (("component_id", self.component_id), ("operation_id", self.operation_id), ("version", self.version)):
            if not isinstance(value, str) or not value.strip() or len(value) > 200 or ":" in value or any(ord(c) <= 32 or ord(c) == 127 for c in value):
                raise ValidationError(f"invalid adapter {label}")
        if isinstance(self.quality, bool) or not math.isfinite(self.quality) or not 0.0 <= self.quality <= 1.0:
            raise ValidationError("quality must be finite and between 0 and 1")
        if isinstance(self.cost_units, bool) or not math.isfinite(self.cost_units) or not 0 <= self.cost_units <= 1_000_000:
            raise ValidationError("cost_units must be finite and within cap")
        # Same contract as models.Operation (R7/R18): effect_class
        # agrees with side_effect, and writers declare the resource
        # template the kernel derives the authorised resource from.
        effect = self.effect_class or {
            SideEffect.READ_ONLY: "read",
            SideEffect.REVERSIBLE_WRITE: "compensable",
            SideEffect.EXTERNAL_WRITE: "non_idempotent",
            SideEffect.IRREVERSIBLE: "irreversible",
        }[self.side_effect]
        if (effect == "read") != (self.side_effect is SideEffect.READ_ONLY):
            raise ValidationError(
                f"effect_class={effect!r} contradicts "
                f"side_effect={self.side_effect.value!r}")
        if not isinstance(self.resource_template, str) \
                or not self.resource_template.strip():
            raise ValidationError(
                "every adapter operation requires a "
                "resource_template (concrete, or explicit 'none' "
                "for a read with no resource)")
        if effect != "read" \
                and self.resource_template.strip() == "none":
            raise ValidationError(
                "non-read adapter operations require a concrete "
                "resource_template; 'none' is read-only")
        if effect == "physical" and not self.safety_envelope:
            raise ValidationError("physical operations require a safety_envelope")

    @property
    def operation_key(self) -> str:
        return f"{self.component_id}:{self.operation_id}"

    @property
    def discovery_tag(self) -> str:
        return self.capability or self.operation_id



@dataclass
class CapabilityHealth:
    component_id: str
    operation_id: str
    successes: int = 0
    failures: int = 0
    latency_ms_ema: float = 0.0
    last_error: str = ""
    updated_at: str = ""

    @property
    def id(self) -> str:
        return f"{self.component_id}:{self.operation_id}"

    @property
    def observed_quality(self) -> float:
        total = self.successes + self.failures
        return self.successes / total if total else 1.0

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "component_id": self.component_id,
            "operation_id": self.operation_id,
            "successes": self.successes,
            "failures": self.failures,
            "latency_ms_ema": self.latency_ms_ema,
            "last_error": self.last_error,
            "updated_at": self.updated_at,
        }




def spec_to_record(spec: AdapterSpec) -> dict[str, Any]:
    return {
        "component_id": spec.component_id, "kind": spec.kind,
        "name": spec.name, "operation_id": spec.operation_id,
        "version": spec.version, "capability": spec.capability,
        "side_effect": spec.side_effect.value,
        "approval_required": spec.approval_required,
        "required_scopes": sorted(spec.required_scopes),
        "reversible": spec.reversible, "cost_units": spec.cost_units,
        "quality": spec.quality, "tags": sorted(spec.tags),
        "description": spec.description,
        "resource_template": spec.resource_template,
        "effect_class": spec.effect_class,
        "outcome_probe": spec.outcome_probe,
        "input_schema": spec.input_schema,
        "output_schema": spec.output_schema,
        "compensation_operation": spec.compensation_operation,
        "latency_class": spec.latency_class,
        "evidence_type": spec.evidence_type,
        "safety_envelope": spec.safety_envelope,
    }


def spec_from_record(record: dict[str, Any]) -> AdapterSpec:
    return AdapterSpec(
        component_id=str(record["component_id"]), kind=str(record["kind"]),
        name=str(record["name"]), operation_id=str(record["operation_id"]),
        version=str(record.get("version", "1.0.0")),
        capability=str(record.get("capability", "")),
        side_effect=SideEffect(str(record.get("side_effect", "read_only"))),
        approval_required=bool(record.get("approval_required", False)),
        required_scopes=frozenset(record.get("required_scopes", ())),
        reversible=bool(record.get("reversible", False)),
        cost_units=float(record.get("cost_units", 1.0)),
        quality=float(record.get("quality", 0.8)),
        tags=frozenset(record.get("tags", ())),
        description=str(record.get("description", "")),
        resource_template=str(record.get("resource_template") or "none"),
        effect_class=str(record.get("effect_class", "")),
        outcome_probe=str(record.get("outcome_probe", "")),
        input_schema=record.get("input_schema"),
        output_schema=record.get("output_schema"),
        compensation_operation=str(record.get("compensation_operation", "")),
        latency_class=str(record.get("latency_class", "interactive")),
        evidence_type=str(record.get("evidence_type", "")),
        safety_envelope=record.get("safety_envelope"),
    )


class CatalogView:
    """Read-only catalog replica for client processes (no handlers)."""

    def __init__(self, registry: Any, *, specs: dict[str, AdapterSpec] | None = None,
                 health: dict[str, CapabilityHealth] | None = None,
                 on_outcome: Callable[..., Any] | None = None) -> None:
        self.registry = registry
        self.specs: dict[str, AdapterSpec] = dict(specs or {})
        self.health: dict[str, CapabilityHealth] = dict(health or {})
        self._on_outcome = on_outcome
        self._lock = threading.RLock()
        self._by_tag: dict[str, set[str]] = {}
        for spec in self.specs.values():
            self._index(spec)

    def _index(self, spec: AdapterSpec) -> None:
        self._by_tag.setdefault(spec.discovery_tag, set()).add(spec.operation_key)
        for tag in spec.tags:
            self._by_tag.setdefault(tag, set()).add(spec.operation_key)

    def record_outcome(self, operation_key: str, *, success: bool,
                       latency_ms: float, error: str = "") -> CapabilityHealth:
        component_id, _, operation_id = operation_key.partition(":")
        with self._lock:
            entry = self.health.get(operation_key)
            if entry is None:
                entry = CapabilityHealth(component_id=component_id,
                                         operation_id=operation_id)
                self.health[operation_key] = entry
            if success:
                entry.successes += 1
            else:
                entry.failures += 1
                entry.last_error = scrub_text(error)[:300]
            entry.latency_ms_ema = (
                latency_ms if entry.latency_ms_ema == 0
                else 0.7 * entry.latency_ms_ema + 0.3 * latency_ms)
            entry.updated_at = utcnow().isoformat()
            if self._on_outcome is not None:
                self._on_outcome(operation_key, success=success,
                                 latency_ms=latency_ms, error=error)
            return entry

    def score(self, spec: AdapterSpec) -> float:
        entry = self.health.get(spec.operation_key)
        observed = entry.observed_quality if entry else 1.0
        latency_penalty = min((entry.latency_ms_ema if entry else 0.0) / 1000.0, 0.5)
        usage = (entry.successes + entry.failures) if entry else 0
        return (0.55 * spec.quality + 0.45 * observed
                - 0.05 * min(spec.cost_units, 10.0) - latency_penalty
                - 0.01 * min(usage, 20))

    def select(self, capability: str, *, kinds: frozenset[str] | None = None,
               max_cost: float | None = None, min_quality: float = 0.0,
               exclude: frozenset[str] = frozenset(),
               shortlist: int = 5) -> list[AdapterSpec]:
        if isinstance(shortlist, bool) or not 1 <= shortlist <= 50:
            raise ValidationError("shortlist out of range")
        if max_cost is not None and (not math.isfinite(max_cost) or max_cost < 0):
            raise ValidationError("max_cost must be finite and non-negative")
        if not math.isfinite(min_quality) or not 0 <= min_quality <= 1:
            raise ValidationError("min_quality out of range")
        with self._lock:
            candidates = []
            for key in self._by_tag.get(capability, set()):
                if key in exclude:
                    continue
                spec = self.specs[key]
                component = self.registry.get(spec.component_id, spec.version)
                if component is None or component.state is not LifecycleState.ENABLED:
                    continue
                if kinds is not None and spec.kind not in kinds:
                    continue
                if max_cost is not None and spec.cost_units > max_cost:
                    continue
                entry = self.health.get(key)
                if spec.quality * (entry.observed_quality if entry else 1.0) < min_quality:
                    continue
                candidates.append(spec)
            candidates.sort(key=self.score, reverse=True)
            return candidates[:shortlist]

    def counts(self) -> dict[str, Any]:
        by_kind: dict[str, int] = {}
        for spec in self.specs.values():
            by_kind[spec.kind] = by_kind.get(spec.kind, 0) + 1
        return {"adapter_operations": len(self.specs),
                "adapter_operations_by_kind": dict(sorted(by_kind.items())),
                "discovery_tags": len(self._by_tag)}


def component_from_record(record: dict[str, Any]) -> Component:
    component = Component(
        id=str(record["id"]), kind=ComponentKind(str(record["kind"])),
        name=str(record["name"]), version=str(record["version"]),
        description=str(record.get("description", "")),
        operations=tuple(Operation(
            id=str(op["id"]), component_id=str(op["component_id"]),
            name=str(op["name"]),
            side_effect=SideEffect(str(op.get("side_effect", "read_only"))),
            required_scopes=frozenset(op.get("required_scopes", ())),
            approval_required=bool(op.get("approval_required", False)),
            reversible=bool(op.get("reversible", False)),
            # Legacy record without the field: a read loads as
            # explicit "none" (caller resource then refused, T10);
            # a write without a template refuses in Operation.
            resource_template=str(op.get("resource_template") or "none"),
            effect_class=str(op.get("effect_class", "")),
            outcome_probe=str(op.get("outcome_probe", "")),
            input_schema=op.get("input_schema"),
            output_schema=op.get("output_schema"),
            compensation_operation=str(op.get("compensation_operation", "")),
            safety_envelope=dict(op.get("safety_envelope") or {}),
        ) for op in record.get("operations", ())),
    )
    component.state = LifecycleState(str(record.get("state", "DISCOVERED")))
    return component


def registry_replica(catalog_payload: dict[str, Any]) -> CapabilityRegistry:
    """Client-side metadata replica; the kernel re-checks everything."""
    registry = CapabilityRegistry()
    for record in catalog_payload.get("components", []):
        component = component_from_record(record)
        registry.components[component.registry_key] = component
    return registry


def catalog_view(client: Any, catalog_payload: dict[str, Any],
                 registry: CapabilityRegistry) -> CatalogView:
    specs = {}
    for record in catalog_payload.get("specs", []):
        spec = spec_from_record(record)
        specs[spec.operation_key] = spec
    health = {}
    for record in catalog_payload.get("health", []):
        entry = CapabilityHealth(
            component_id=record["component_id"],
            operation_id=record["operation_id"],
            successes=int(record.get("successes", 0)),
            failures=int(record.get("failures", 0)),
            latency_ms_ema=float(record.get("latency_ms_ema", 0.0)),
            last_error=str(record.get("last_error", "")),
            updated_at=str(record.get("updated_at", "")))
        health[entry.id] = entry

    def on_outcome(operation_key: str, *, success: bool,
                   latency_ms: float, error: str = "") -> None:
        client.call("outcome_record", {
            "operation_key": operation_key, "success": success,
            "latency_ms": latency_ms, "error": error})

    return CatalogView(registry, specs=specs, health=health,
                       on_outcome=on_outcome)


