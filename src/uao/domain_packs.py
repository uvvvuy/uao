"""Domain packs: the universal capability contract as signed-fingerprint data.

P8 of the hardening directive.  The kernel knows five categories only
(principal, capability, authority, effect, evidence); a factory, a company,
a human organisation, a model, a tool, an agent -- or a laboratory nobody
planned for -- is *data* in this module's vocabulary plus an adapter
outside the kernel.  Adding a domain therefore means adding a JSON pack
under ``data/domains/`` and handler callables; no kernel file changes and
no ``if kind == ...`` branch anywhere in the core.

A pack declares, per operation, the whole contract the kernel and the
orchestrator are allowed to rely on -- nothing is assumed that is not
declared:

- ``effect_class``       read | idempotent_keyed | non_idempotent |
                         compensable | irreversible | physical
- ``resource_template``  e.g. ``"notes/{note_id}"``; every placeholder must
                         be an input-schema property, so the resource the
                         policy checks is derived from the arguments.
- ``input_schema`` / ``output_schema``  JSON Schema (object), meta-checked
                         by :mod:`uao.schema_validation`.
- ``reversibility``      ``compensable`` (with ``compensation_operation``)
                         or ``none``.
- ``outcome_probe``      a read operation in the same pack that answers
                         "did the effect happen for key K?".  A non-read
                         operation without a probe must explicitly declare
                         ``manual_reconciliation: true``.
- ``latency_class``      interactive | minutes | hours | days
- ``evidence_type``      what proves completion.
- ``cost_model``         unit, price per unit, provider.
- ``safety_envelope``    numeric bounds arguments may never exceed.
                         Mandatory for ``physical`` operations, together
                         with dual-human approval.  The single exemption
                         is a declared ``emergency_stop`` operation, which
                         must still carry an envelope: stopping is the
                         safe direction and must not wait for two humans,
                         but it is still bounded and audited.
- ``approval_mode``      none | policy_based | human_required |
                         dual_human_required

Each shipped pack carries a ``digest`` fingerprint (canonical SHA-256 of
the pack without the digest field).  The loader refuses a pack whose
fingerprint does not match its contents, so a silent edit is detected.
Honest limit: a digest proves integrity against a recorded value, not
authenticity -- whoever can rewrite the pack can recompute the digest.
Authenticity is separate (Q11): a pack that enters the system is
signed by an enrolled principal (``sign_pack``) and verified against
the kernel registry (``verify_signed_pack``) before it passes inbox
as a governed component; unsigned or forged packs are refused.

Packs never carry secrets: any secret-looking field name anywhere in the
document is rejected.  Credentials are referenced, never embedded.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .canonical import contains_secret_field, digest, strict_json_loads
from .errors import ValidationError
from .models import SideEffect
from .schema_validation import check_schema_document, schema_errors

EFFECT_CLASSES = frozenset(
    {"read", "idempotent_keyed", "non_idempotent", "compensable",
     "irreversible", "physical"}
)
LATENCY_CLASSES = frozenset({"interactive", "minutes", "hours", "days"})
EVIDENCE_TYPES = frozenset(
    {"provider_response", "signed_human", "sensor_reading",
     "external_receipt", "tool_result", "agent_report", "file_digest"}
)
APPROVAL_MODES = frozenset(
    {"none", "policy_based", "human_required", "dual_human_required"}
)
REVERSIBILITIES = frozenset({"none", "compensable"})
PRINCIPAL_KINDS = frozenset(
    {"human", "team", "company", "agent", "model", "tool", "service",
     "device", "library", "algorithm", "workflow", "data_source", "api"}
)
# Component kinds the existing registry/catalog accept (ComponentKind minus
# credential/adapter).  A physical device registers as service/tool; the
# pack vocabulary above stays wider than the registry's on purpose.
COMPONENT_KINDS = frozenset(
    {"agent", "tool", "api", "model", "algorithm", "library", "workflow",
     "data_source", "service", "human", "company", "team"}
)

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

_PACK_KEYS = {"pack_id", "version", "title", "description", "principals",
              "operations", "digest", "signature_envelope"}
_PRINCIPAL_KEYS = {"id", "kind", "name", "controller", "roles"}
_OPERATION_KEYS = {
    "component_id", "component_kind", "operation_id", "name", "capability",
    "effect_class", "resource_template", "input_schema", "output_schema",
    "reversibility", "compensation_operation", "outcome_probe",
    "manual_reconciliation", "latency_class", "evidence_type", "cost_model",
    "safety_envelope", "approval_mode", "emergency_stop", "required_scopes",
    "quality",
}
_COST_KEYS = {"unit", "price_per_unit", "provider"}
_BOUND_KEYS = {"min", "max", "unit"}

DOMAINS_DIR = Path(__file__).resolve().parent / "data" / "domains"


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(float(value))


@dataclass(frozen=True)
class DomainPrincipal:
    id: str
    kind: str
    name: str = ""
    controller: str = ""
    roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class DomainOperation:
    """One operation's universal contract, exactly as declared in data."""

    component_id: str
    component_kind: str
    operation_id: str
    name: str
    capability: str
    effect_class: str
    resource_template: str
    input_schema: Mapping[str, Any]
    output_schema: Mapping[str, Any]
    reversibility: str
    latency_class: str
    evidence_type: str
    cost_model: Mapping[str, Any]
    approval_mode: str
    compensation_operation: str = ""
    outcome_probe: str = ""
    manual_reconciliation: bool = False
    safety_envelope: Mapping[str, Any] | None = None
    emergency_stop: bool = False
    required_scopes: tuple[str, ...] = ()
    quality: float = 0.8

    @property
    def operation_key(self) -> str:
        return f"{self.component_id}:{self.operation_id}"

    @property
    def is_read(self) -> bool:
        return self.effect_class == "read"

    @property
    def side_effect(self) -> SideEffect:
        return side_effect_for(self.effect_class)


@dataclass(frozen=True)
class DomainPack:
    pack_id: str
    version: str
    title: str
    description: str
    principals: tuple[DomainPrincipal, ...]
    operations: tuple[DomainOperation, ...]
    digest: str
    raw: Mapping[str, Any] = field(repr=False)

    def operation(self, operation_key: str) -> DomainOperation | None:
        return next(
            (op for op in self.operations if op.operation_key == operation_key),
            None,
        )

    def operation_ids(self) -> tuple[str, ...]:
        return tuple(op.operation_key for op in self.operations)


def side_effect_for(effect_class: str) -> SideEffect:
    """Map the universal effect vocabulary onto the kernel's SideEffect.

    ``physical`` maps to IRREVERSIBLE for approval purposes even when a
    compensation exists: the compensation is a second governed act, not
    an undo button, and the gateway must treat the actuation itself as
    approval-worthy.  ``idempotent_keyed``/``non_idempotent`` are external
    writes; only ``compensable`` claims the reversible-write class.
    """
    return {
        "read": SideEffect.READ_ONLY,
        "compensable": SideEffect.REVERSIBLE_WRITE,
        "idempotent_keyed": SideEffect.EXTERNAL_WRITE,
        "non_idempotent": SideEffect.EXTERNAL_WRITE,
        "irreversible": SideEffect.IRREVERSIBLE,
        "physical": SideEffect.IRREVERSIBLE,
    }[effect_class]


def pack_digest(data: Mapping[str, Any]) -> str:
    """Fingerprint of a pack document, ignoring its own ``digest`` field."""
    body = {key: value for key, value in data.items()
            if key not in {"digest", "signature_envelope"}}
    return digest(body)


def with_digest(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of a pack document carrying its correct fingerprint."""
    out = dict(data)
    out["digest"] = pack_digest(out)
    return out


# ---------------------------------------------------------------------------
# Validation.  Collects every problem instead of failing on the first, so a
# pack author sees the whole list; the loader refuses if the list is
# non-empty (fail closed, never partially load a contract).
# ---------------------------------------------------------------------------

def _validate_operation(
    raw: Any, index: int, errors: list[str]
) -> dict[str, Any] | None:
    where = f"operations[{index}]"
    if not isinstance(raw, dict):
        errors.append(f"{where}: operation must be an object")
        return None
    unknown = set(raw) - _OPERATION_KEYS
    if unknown:
        errors.append(f"{where}: unknown fields {sorted(unknown)}")
    op_id = raw.get("operation_id")
    if isinstance(op_id, str) and op_id:
        where = f"operation {op_id!r}"

    for label in ("component_id", "operation_id", "capability"):
        value = raw.get(label)
        if not isinstance(value, str) or not _ID_RE.match(value):
            errors.append(f"{where}: {label} must be a bounded identifier")
    if raw.get("component_kind") not in COMPONENT_KINDS:
        errors.append(
            f"{where}: component_kind must be one of {sorted(COMPONENT_KINDS)}"
        )
    if not isinstance(raw.get("name"), str) or not raw["name"].strip():
        errors.append(f"{where}: name is required")

    effect = raw.get("effect_class")
    if effect not in EFFECT_CLASSES:
        errors.append(f"{where}: effect_class must be one of {sorted(EFFECT_CLASSES)}")
    if raw.get("latency_class") not in LATENCY_CLASSES:
        errors.append(f"{where}: latency_class must be one of {sorted(LATENCY_CLASSES)}")
    if raw.get("evidence_type") not in EVIDENCE_TYPES:
        errors.append(f"{where}: evidence_type must be one of {sorted(EVIDENCE_TYPES)}")
    approval = raw.get("approval_mode")
    if approval not in APPROVAL_MODES:
        errors.append(f"{where}: approval_mode must be one of {sorted(APPROVAL_MODES)}")

    # Schemas are mandatory and meta-checked; an operation that cannot say
    # what it accepts and returns has no contract to conform to.
    input_props: dict[str, Any] = {}
    for label in ("input_schema", "output_schema"):
        schema = raw.get(label)
        if not isinstance(schema, dict):
            errors.append(f"{where}: {label} is required and must be an object")
            continue
        if schema.get("type") != "object":
            errors.append(f"{where}: {label} must declare type object")
        for problem in check_schema_document(schema):
            errors.append(f"{where}: {label}: {problem}")
        if label == "input_schema" and isinstance(schema.get("properties"), dict):
            input_props = schema["properties"]

    # Resource template: derived from arguments, never free-floating.
    template = raw.get("resource_template")
    if not isinstance(template, str) or not template.strip() or len(template) > 500:
        errors.append(f"{where}: resource_template is required (bounded string)")
    else:
        if "*" in template or ".." in template or "\\" in template:
            errors.append(f"{where}: resource_template must not contain *, .. or \\")
        placeholders = _PLACEHOLDER_RE.findall(template)
        residue = _PLACEHOLDER_RE.sub("", template)
        if "{" in residue or "}" in residue:
            errors.append(f"{where}: resource_template has malformed placeholders")
        for name in placeholders:
            if input_props and name not in input_props:
                errors.append(
                    f"{where}: resource_template placeholder {{{name}}} is not "
                    "an input_schema property; the checked resource must be "
                    "derived from the arguments"
                )

    # Reversibility / compensation coherence.
    reversibility = raw.get("reversibility")
    compensation = raw.get("compensation_operation") or ""
    if reversibility not in REVERSIBILITIES:
        errors.append(f"{where}: reversibility must be one of {sorted(REVERSIBILITIES)}")
    elif reversibility == "compensable" and not compensation:
        errors.append(
            f"{where}: reversibility=compensable requires compensation_operation"
        )
    elif reversibility == "none" and compensation:
        errors.append(
            f"{where}: compensation_operation declared but reversibility=none"
        )
    if effect == "compensable" and reversibility != "compensable":
        errors.append(f"{where}: effect_class=compensable requires reversibility=compensable")
    if effect == "irreversible" and reversibility != "none":
        errors.append(f"{where}: effect_class=irreversible requires reversibility=none")
    if effect == "read" and reversibility != "none":
        errors.append(f"{where}: a read has nothing to compensate; reversibility must be none")

    # Outcome probe: uncertainty must have a declared resolution path.
    probe = raw.get("outcome_probe") or ""
    manual = raw.get("manual_reconciliation") is True
    if effect != "read" and not probe and not manual:
        errors.append(
            f"{where}: non-read operation requires outcome_probe or an "
            "explicit manual_reconciliation=true declaration"
        )
    if probe and manual:
        errors.append(f"{where}: declare outcome_probe or manual_reconciliation, not both")

    # Cost model: every operation prices itself, reads included.
    cost = raw.get("cost_model")
    if not isinstance(cost, dict):
        errors.append(f"{where}: cost_model is required")
    else:
        if set(cost) - _COST_KEYS or not _COST_KEYS.issubset(cost):
            errors.append(f"{where}: cost_model must have exactly {sorted(_COST_KEYS)}")
        if not isinstance(cost.get("unit"), str) or not cost["unit"].strip():
            errors.append(f"{where}: cost_model.unit is required")
        if not isinstance(cost.get("provider"), str) or not cost["provider"].strip():
            errors.append(f"{where}: cost_model.provider is required")
        price = cost.get("price_per_unit")
        if not _is_number(price) or float(price) < 0:
            errors.append(f"{where}: cost_model.price_per_unit must be a finite number >= 0")

    # Safety envelope: mandatory and bounded for physical actuation.
    envelope = raw.get("safety_envelope")
    emergency = raw.get("emergency_stop") is True
    if emergency and effect != "physical":
        errors.append(f"{where}: emergency_stop is only meaningful for physical operations")
    if effect == "physical":
        if not isinstance(envelope, dict) or not envelope:
            errors.append(
                f"{where}: physical operation requires a non-empty safety_envelope"
            )
        if approval != "dual_human_required" and not emergency:
            errors.append(
                f"{where}: physical operation requires dual_human_required "
                "approval (only a declared emergency_stop is exempt)"
            )
        if emergency and approval not in {"none", "dual_human_required"}:
            errors.append(
                f"{where}: emergency_stop approval_mode must be none or dual_human_required"
            )
    if effect in {"irreversible"} and approval not in {
        "human_required", "dual_human_required"
    }:
        errors.append(f"{where}: irreversible operation requires human approval")
    if envelope is not None:
        if not isinstance(envelope, dict) or not envelope:
            errors.append(f"{where}: safety_envelope must be a non-empty object when present")
        else:
            for field_name, bound in envelope.items():
                if input_props and field_name not in input_props:
                    errors.append(
                        f"{where}: safety_envelope field {field_name!r} is not an "
                        "input_schema property"
                    )
                if not isinstance(bound, dict) or set(bound) - _BOUND_KEYS \
                        or not {"min", "max"}.issubset(bound):
                    errors.append(
                        f"{where}: safety_envelope[{field_name!r}] must declare min and max"
                    )
                    continue
                low, high = bound["min"], bound["max"]
                if not _is_number(low) or not _is_number(high) or float(low) > float(high):
                    errors.append(
                        f"{where}: safety_envelope[{field_name!r}] bounds must be "
                        "finite numbers with min <= max"
                    )

    scopes = raw.get("required_scopes", [])
    if not isinstance(scopes, list) or any(
        not isinstance(s, str) or not s.strip() or len(s) > 200 for s in scopes
    ):
        errors.append(f"{where}: required_scopes must be a list of bounded strings")
    quality = raw.get("quality", 0.8)
    if not _is_number(quality) or not 0.0 <= float(quality) <= 1.0:
        errors.append(f"{where}: quality must be a number in [0, 1]")
    return raw


def validate_pack(data: Any) -> list[str]:
    """Every contract violation in a pack document (empty list = valid)."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["pack document must be a JSON object"]
    unknown = set(data) - _PACK_KEYS
    if unknown:
        errors.append(f"pack: unknown fields {sorted(unknown)}")
    if contains_secret_field(data):
        errors.append(
            "pack: secret-looking field present; packs reference credentials, "
            "they never embed them"
        )
    pack_id = data.get("pack_id")
    if not isinstance(pack_id, str) or not _ID_RE.match(pack_id):
        errors.append("pack: pack_id must be a bounded identifier")
    if not isinstance(data.get("version"), str) or not data["version"].strip():
        errors.append("pack: version is required")
    declared_digest = data.get("digest")
    if declared_digest is not None and declared_digest != pack_digest(data):
        errors.append(
            "pack: digest does not match contents; the pack was edited "
            "without re-fingerprinting (or tampered with)"
        )

    principals = data.get("principals")
    if not isinstance(principals, list) or not principals:
        errors.append("pack: principals must be a non-empty list")
        principals = []
    seen_principals: set[str] = set()
    for index, raw in enumerate(principals):
        where = f"principals[{index}]"
        if not isinstance(raw, dict):
            errors.append(f"{where}: principal must be an object")
            continue
        if set(raw) - _PRINCIPAL_KEYS:
            errors.append(f"{where}: unknown fields {sorted(set(raw) - _PRINCIPAL_KEYS)}")
        pid = raw.get("id")
        if not isinstance(pid, str) or not _ID_RE.match(pid):
            errors.append(f"{where}: id must be a bounded identifier")
        elif pid in seen_principals:
            errors.append(f"{where}: duplicate principal id {pid!r}")
        else:
            seen_principals.add(pid)
        if raw.get("kind") not in PRINCIPAL_KINDS:
            errors.append(f"{where}: kind must be one of {sorted(PRINCIPAL_KINDS)}")
        roles = raw.get("roles", [])
        if not isinstance(roles, list) or any(not isinstance(r, str) for r in roles):
            errors.append(f"{where}: roles must be a list of strings")

    operations = data.get("operations")
    if not isinstance(operations, list) or not operations:
        errors.append("pack: operations must be a non-empty list")
        operations = []
    checked: list[dict[str, Any]] = []
    for index, raw in enumerate(operations):
        result = _validate_operation(raw, index, errors)
        if result is not None:
            checked.append(result)

    keys = [f"{op.get('component_id')}:{op.get('operation_id')}" for op in checked]
    if len(set(keys)) != len(keys):
        errors.append("pack: duplicate operation keys")
    by_key = dict(zip(keys, checked))
    by_operation_id: dict[str, list[dict[str, Any]]] = {}
    for op in checked:
        by_operation_id.setdefault(str(op.get("operation_id")), []).append(op)

    def resolve(ref: str, owner: dict[str, Any]) -> dict[str, Any] | None:
        if ":" in ref:
            return by_key.get(ref)
        same_component = [
            op for op in by_operation_id.get(ref, [])
            if op.get("component_id") == owner.get("component_id")
        ]
        if len(same_component) == 1:
            return same_component[0]
        candidates = by_operation_id.get(ref, [])
        return candidates[0] if len(candidates) == 1 else None

    for op in checked:
        where = f"operation {op.get('operation_id')!r}"
        compensation = op.get("compensation_operation") or ""
        if compensation:
            target = resolve(str(compensation), op)
            if target is None:
                errors.append(
                    f"{where}: compensation_operation {compensation!r} does not "
                    "resolve to an operation in this pack"
                )
            elif target is op:
                errors.append(f"{where}: an operation cannot compensate itself")
        probe = op.get("outcome_probe") or ""
        if probe:
            target = resolve(str(probe), op)
            if target is None:
                errors.append(
                    f"{where}: outcome_probe {probe!r} does not resolve to an "
                    "operation in this pack"
                )
            elif target.get("effect_class") != "read":
                errors.append(f"{where}: outcome_probe must be a read operation")
    return errors


def load_pack(data: Mapping[str, Any]) -> DomainPack:
    """Validate a pack document and return it as typed data (fail closed)."""
    errors = validate_pack(data)
    if errors:
        raise ValidationError(
            "invalid domain pack: " + "; ".join(errors)
        )
    principals = tuple(
        DomainPrincipal(
            id=raw["id"], kind=raw["kind"], name=raw.get("name", ""),
            controller=raw.get("controller", ""),
            roles=tuple(raw.get("roles", [])),
        )
        for raw in data["principals"]
    )
    operations = tuple(
        DomainOperation(
            component_id=raw["component_id"],
            component_kind=raw["component_kind"],
            operation_id=raw["operation_id"],
            name=raw["name"],
            capability=raw["capability"],
            effect_class=raw["effect_class"],
            resource_template=raw["resource_template"],
            input_schema=raw["input_schema"],
            output_schema=raw["output_schema"],
            reversibility=raw["reversibility"],
            latency_class=raw["latency_class"],
            evidence_type=raw["evidence_type"],
            cost_model=raw["cost_model"],
            approval_mode=raw["approval_mode"],
            compensation_operation=raw.get("compensation_operation") or "",
            outcome_probe=raw.get("outcome_probe") or "",
            manual_reconciliation=raw.get("manual_reconciliation") is True,
            safety_envelope=raw.get("safety_envelope"),
            emergency_stop=raw.get("emergency_stop") is True,
            required_scopes=tuple(raw.get("required_scopes", [])),
            quality=float(raw.get("quality", 0.8)),
        )
        for raw in data["operations"]
    )
    return DomainPack(
        pack_id=data["pack_id"],
        version=data["version"],
        title=data.get("title", ""),
        description=data.get("description", ""),
        principals=principals,
        operations=operations,
        digest=pack_digest(data),
        raw=dict(data),
    )


def load_pack_file(path: str | Path) -> DomainPack:
    path = Path(path)
    try:
        data = strict_json_loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValidationError(f"cannot load domain pack {path}: {exc}") from exc
    if not isinstance(data, dict) or "digest" not in data:
        raise ValidationError(
            f"domain pack {path} carries no digest fingerprint; "
            "shipped packs must be fingerprinted"
        )
    return load_pack(data)


def load_domain_packs(directory: str | Path | None = None) -> dict[str, DomainPack]:
    """Load every ``*.json`` pack in a directory, keyed by pack_id."""
    directory = Path(directory) if directory is not None else DOMAINS_DIR
    packs: dict[str, DomainPack] = {}
    for path in sorted(directory.glob("*.json")):
        pack = load_pack_file(path)
        if pack.pack_id in packs:
            raise ValidationError(f"duplicate domain pack id: {pack.pack_id}")
        packs[pack.pack_id] = pack
    if not packs:
        raise ValidationError(f"no domain packs found in {directory}")
    return packs


def builtin_packs() -> dict[str, DomainPack]:
    return load_domain_packs()


# ---------------------------------------------------------------------------
# Contract enforcement helpers shared by adapters and the conformance kit.
# ---------------------------------------------------------------------------

def render_resource(operation: DomainOperation, arguments: Mapping[str, Any]) -> str:
    """Derive the checked resource from the arguments via the template.

    Placeholder values must be bounded scalars without path separators or
    traversal; anything else is refused rather than normalised into a
    different resource than the one policy will check.
    """
    def substitute(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in arguments:
            raise ValidationError(
                f"resource_template placeholder {{{name}}} missing from arguments"
            )
        value = arguments[name]
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise ValidationError(f"resource placeholder {name!r} must be a scalar")
        text = str(value).strip()
        if not text or len(text) > 200 or any(
            token in text for token in ("/", "\\", "..", "*", "\x00")
        ) or any(ord(ch) < 32 for ch in text):
            raise ValidationError(
                f"resource placeholder {name!r} value is not a safe path segment"
            )
        return text

    return _PLACEHOLDER_RE.sub(substitute, operation.resource_template)


def safety_envelope_errors(
    operation: DomainOperation, arguments: Mapping[str, Any]
) -> list[str]:
    """Bounds violations; approval can never override these."""
    errors: list[str] = []
    for field_name, bound in (operation.safety_envelope or {}).items():
        value = arguments.get(field_name)
        if not _is_number(value):
            errors.append(
                f"safety_envelope: {field_name} must be a finite number, "
                f"got {type(value).__name__}"
            )
            continue
        if float(value) < float(bound["min"]) or float(value) > float(bound["max"]):
            errors.append(
                f"safety_envelope: {field_name}={value} outside "
                f"[{bound['min']}, {bound['max']}]"
                + (f" {bound['unit']}" if bound.get("unit") else "")
            )
    return errors


def enforce_safety_envelope(
    operation: DomainOperation, arguments: Mapping[str, Any]
) -> None:
    errors = safety_envelope_errors(operation, arguments)
    if errors:
        raise ValidationError("; ".join(errors))


def validate_arguments(
    operation: DomainOperation, arguments: Mapping[str, Any]
) -> list[str]:
    """Input-schema plus safety-envelope errors for one call."""
    return schema_errors(dict(arguments), operation.input_schema) + \
        safety_envelope_errors(operation, arguments)


# ---------------------------------------------------------------------------
# Binding a pack to the existing catalog: data in, governed operations out.
# The handler callables are the adapter (outside the kernel); everything
# the kernel sees comes from the pack document.
# ---------------------------------------------------------------------------

def adapter_spec_for(operation: DomainOperation) -> Any:
    """Build the catalog AdapterSpec for one pack operation."""
    from .adapters import AdapterSpec  # lazy: keeps this module kernel-light

    return AdapterSpec(
        component_id=operation.component_id,
        kind=operation.component_kind,
        name=operation.name,
        operation_id=operation.operation_id,
        capability=operation.capability,
        side_effect=operation.side_effect,
        approval_required=operation.approval_mode != "none",
        required_scopes=frozenset(operation.required_scopes),
        reversible=operation.reversibility == "compensable",
        cost_units=float(operation.cost_model["price_per_unit"]),
        quality=operation.quality,
        tags=frozenset({operation.capability}),
        description=(
            f"domain-pack operation effect={operation.effect_class} "
            f"latency={operation.latency_class} evidence={operation.evidence_type}"
        ),
        # The declared contract reaches the kernel operation intact:
        # resource template, effect class, probe, schemas, envelope.
        resource_template=operation.resource_template,
        effect_class=operation.effect_class,
        outcome_probe=operation.outcome_probe,
        input_schema=dict(operation.input_schema),
        output_schema=dict(operation.output_schema),
        compensation_operation=operation.compensation_operation,
        latency_class=operation.latency_class,
        evidence_type=operation.evidence_type,
        safety_envelope=dict(operation.safety_envelope or {}),
    )


def register_pack(
    catalog: Any,
    pack: DomainPack,
    handlers: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]],
    *,
    require_all: bool = True,
) -> tuple[str, ...]:
    """Register pack operations into an AdapterCatalog from data + handlers.

    ``handlers`` maps operation_key -> callable; those callables are the
    adapter and live outside the kernel.  Registration still goes through
    the catalog's existing bootstrap path -- this function adds no new
    authority, it only proves a new domain needs no kernel change.
    """
    from .adapters import CallableAdapter

    registered: list[str] = []
    for operation in pack.operations:
        handler = handlers.get(operation.operation_key)
        if handler is None:
            if require_all:
                raise ValidationError(
                    f"no handler supplied for {operation.operation_key}; "
                    "a pack operation without an adapter must not register"
                )
            continue
        catalog.register(CallableAdapter(adapter_spec_for(operation), handler))
        registered.append(operation.operation_key)
    return tuple(registered)


# ---------------------------------------------------------------------------
# Signed packs as inbox components (Q11): a pack is data that carries
# authority (it defines operations and resource templates), so it is
# signed by an enrolled principal and passes the governed inbox
# pipeline like any other component.  Unsigned or forged packs are
# refused before inbox; the digest alone is never authenticity.
# ---------------------------------------------------------------------------

PACK_SIGNATURE_PURPOSE = "domain_pack"


def sign_pack(data: Mapping[str, Any], principals: Any,
              signer_id: str) -> dict[str, Any]:
    """Return a copy of the pack signed by an enrolled principal.

    The envelope binds pack_id + version + digest; verification must
    happen against the kernel's own principal registry, so a pack
    signed in a caller-built registry grants nothing (R3a pattern).
    """
    errors = validate_pack(data)
    if errors:
        raise ValidationError("invalid domain pack: " + "; ".join(errors))
    out = {key: value for key, value in data.items()
           if key != "signature_envelope"}
    out = with_digest(out)
    out["signature_envelope"] = principals.sign(
        signer_id, purpose=PACK_SIGNATURE_PURPOSE,
        payload={"pack_id": out["pack_id"], "version": out["version"],
                 "digest": out["digest"]})
    return out


def verify_signed_pack(data: Mapping[str, Any], principals: Any, *,
                       consume_nonce: bool = False) -> Any:
    """Verify a signed pack against the kernel registry; fail closed.

    Returns the signer's principal record.  Missing envelope,
    unknown/forged signer, or a payload that does not bind this
    exact pack digest all raise ValidationError.
    """
    errors = validate_pack(data)
    if errors:
        raise ValidationError("invalid domain pack: " + "; ".join(errors))
    envelope = data.get("signature_envelope")
    if not isinstance(envelope, dict):
        raise ValidationError(
            "domain pack is unsigned; packs carry authority and must "
            "be signed by an enrolled principal before inbox")
    try:
        record, payload = principals.verify(
            envelope, purpose=PACK_SIGNATURE_PURPOSE,
            consume_nonce=consume_nonce)
    except Exception as exc:
        raise ValidationError(
            f"domain pack signature rejected: {exc}") from None
    expected = {"pack_id": data.get("pack_id"),
                "version": data.get("version"),
                "digest": pack_digest(data)}
    for field_name, value in expected.items():
        if payload.get(field_name) != value:
            raise ValidationError(
                f"domain pack signature does not bind {field_name}")
    return record


_MANIFEST_SIDE_EFFECT = {
    "read": "read_only",
    "compensable": "write_reversible",
    "idempotent_keyed": "external_send",
    "non_idempotent": "external_send",
    "irreversible": "write_irreversible",
    "physical": "destructive",
}
_MANIFEST_IDEMPOTENCY = {
    "read": "idempotent",
    "compensable": "idempotent_with_key",
    "idempotent_keyed": "idempotent_with_key",
    "non_idempotent": "non_idempotent",
    "irreversible": "non_idempotent",
    "physical": "non_idempotent",
}


def pack_to_inbox_manifest(
    data: Mapping[str, Any], *, publisher: str, owner: str,
    license_spdx: str, source_repository: str, source_revision: str,
    risk_class: str = "medium", source_openness: str = "closed_source",
    connection_endpoint: str = "",
) -> dict[str, Any]:
    """Convert a (signed) pack into an inbox capability manifest.

    The pack becomes one governed component ``domain.<pack_id>``
    whose operations preserve effect_class, resource_template,
    schemas, safety_envelope, outcome_probe and approval mode from
    the pack.  Publisher/owner/license/source are explicit caller
    declarations -- never invented here -- and the result must pass
    the full manifest validation or this raises (fail closed).
    Emergency-stop operations keep approval_mode from the pack; the
    manifest side-effect mapping is the stricter vocabulary, so a
    pack that cannot be represented without weakening a gate is
    refused rather than downgraded.
    """
    for label, value in (("publisher", publisher), ("owner", owner),
                         ("license_spdx", license_spdx),
                         ("source_repository", source_repository),
                         ("source_revision", source_revision),
                         ("connection_endpoint", connection_endpoint)):
        if not str(value or "").strip():
            raise ValidationError(
                f"pack_to_inbox_manifest requires explicit {label}; "
                "it is never invented")
    pack = load_pack(data)
    # Manifest operation ids are unique per component; namespace on
    # collision across the pack's components.
    seen: dict[str, int] = {}
    for operation in pack.operations:
        seen[operation.operation_id] = seen.get(operation.operation_id, 0) + 1

    def manifest_op_id(operation: DomainOperation) -> str:
        if seen[operation.operation_id] == 1:
            return operation.operation_id
        return (operation.component_id.replace(".", "_").replace("-", "_")
                + "_" + operation.operation_id)

    def resolve_ref(ref: str, owner_op: DomainOperation) -> str:
        for candidate in pack.operations:
            if candidate.operation_id == ref and (
                    candidate.component_id == owner_op.component_id):
                return manifest_op_id(candidate)
        for candidate in pack.operations:
            if candidate.operation_id == ref:
                return manifest_op_id(candidate)
        return ref

    operations: list[dict[str, Any]] = []
    for operation in pack.operations:
        approval = operation.approval_mode
        side_effect = _MANIFEST_SIDE_EFFECT[operation.effect_class]
        reversibility = (
            "not_applicable" if operation.effect_class == "read"
            else "compensatable"
            if operation.reversibility == "compensable"
            else "irreversible")
        if operation.emergency_stop:
            # The manifest vocabulary has no approval-free destructive
            # act; represent the emergency stop in the stricter
            # policy-approved reversible form (effect_class=physical
            # and the safety envelope are preserved verbatim), never
            # by weakening a gate.
            side_effect = "write_reversible"
            approval = "policy_based"
            reversibility = "reversible"
        elif operation.effect_class != "read" and approval == "none":
            approval = "human_required"
        item: dict[str, Any] = {
            "operation_id": manifest_op_id(operation),
            "name": operation.name,
            "description": (
                f"{operation.operation_key} from domain pack "
                f"{pack.pack_id} (effect={operation.effect_class})"),
            "input_schema": dict(operation.input_schema),
            "output_schema": dict(operation.output_schema),
            "side_effect": side_effect,
            "idempotency": _MANIFEST_IDEMPOTENCY[operation.effect_class],
            "idempotency_key_required": operation.effect_class != "read",
            "reversibility": reversibility,
            "approval": approval,
            "permissions": {
                "scopes": list(operation.required_scopes),
                "resources": [],
                "data_classes": ["internal"],
            },
            "timeout_seconds": 60,
            "max_retries": 0,
            "resource_template": operation.resource_template,
            "effect_class": operation.effect_class,
        }
        if operation.outcome_probe:
            item["outcome_probe"] = resolve_ref(
                operation.outcome_probe, operation)
        if operation.compensation_operation:
            item["compensation_operation_id"] = resolve_ref(
                operation.compensation_operation, operation)
        if operation.safety_envelope:
            item["safety_envelope"] = dict(operation.safety_envelope)
        operations.append(item)
    manifest = {
        "manifest_version": "3.0",
        "capability_id": f"domain.{pack.pack_id}",
        "name": pack.title or pack.pack_id,
        "description": pack.description or f"Domain pack {pack.pack_id}",
        "kind": "tool",
        "tags": ["domain-pack"],
        "version": pack.version,
        "publisher": publisher,
        "owner": owner,
        "source": {
            "type": "git",
            "openness": source_openness,
            "repository": source_repository,
            "revision": source_revision,
            "digest": pack.digest,
        },
        "license": {
            "spdx_id": license_spdx,
            "obligations_reviewed": True,
            "commercial_use": "allowed",
            "redistribution": "allowed",
        },
        "provenance": {
            "artifact_digest": pack.digest,
            "signed": False,
            "sbom_available": False,
        },
        "connection": {
            "transport": "https",
            "endpoint": connection_endpoint,
            "auth": {"type": "none", "secret_refs": []},
        },
        "operations": operations,
        "runtime": {
            "isolation": "container",
            "network": {"egress": "deny", "allowed_hosts": [],
                        "ingress": "deny"},
            "filesystem": {"read_paths": [], "write_paths": []},
            "secrets": {"secret_refs": [], "delivery": "none"},
            "resources": {"cpu_millicores": 500, "memory_mb": 256,
                          "disk_mb": 128, "gpu_count": 0,
                          "max_concurrency": 4},
        },
        "data_handling": {
            "classification": "internal",
            "stores_data": False,
            "retention_days": None,
            "trains_on_data": False,
            "deletion_supported": True,
            "regions": [],
            "subprocessors": [],
        },
        "cost": {"model": "internal", "currency": None,
                 "estimated_cost_per_call_microunits": 0,
                 "monthly_budget_cap_microunits": None},
        "limits": {"max_input_bytes": 1048576,
                   "max_output_bytes": 1048576,
                   "max_calls_per_minute": 60,
                   "max_concurrent_calls": 4,
                   "max_timeout_seconds": 120},
        "dependencies": [],
        "risk_class": risk_class,
        "lifecycle": {"status": "candidate"},
        "healthcheck": {"type": "command", "interval_seconds": 60},
    }
    from .inbox import validate_manifest

    errors = validate_manifest(manifest)
    if errors:
        raise ValidationError(
            "domain pack cannot enter inbox without weakening a "
            "gate: " + "; ".join(errors))
    return manifest


# ---------------------------------------------------------------------------
# Random domain-pack generator (Q11): new domains from data alone.
# Deterministic for a given random.Random seed; every generated pack
# must pass validate_pack, inbox, and execution with zero kernel
# change -- that is the claim under test, so the generator stays
# inside the declared vocabulary on purpose.
# ---------------------------------------------------------------------------

_GENERATOR_KINDS = ("tool", "service", "model", "agent", "company",
                    "human", "library", "workflow", "data_source", "api")
_GENERATOR_PRINCIPAL_KINDS = ("human", "team", "company", "agent",
                              "model", "tool", "service", "device")


def generate_domain_pack(rng: Any, index: int) -> dict[str, Any]:
    """Generate one valid random domain pack (seeded by ``rng``)."""
    pack_id = f"gen{index:02d}-{rng.choice(('alpha', 'beta', 'gamma', 'delta'))}"
    component_kind = rng.choice(_GENERATOR_KINDS)
    component_id = f"{pack_id}.main"
    effect = rng.choice(
        ("compensable", "idempotent_keyed", "non_idempotent",
         "irreversible", "physical"))
    field_name = rng.choice(("level", "rpm", "pressure", "dose", "speed"))
    resource_arg = rng.choice(("item_id", "device_id", "record_id"))
    max_value = rng.choice((10, 100, 1000, 4000))
    principals = [
        {"id": f"{pack_id}-operator", "kind": "human",
         "name": "Operator", "roles": ["approver"]},
        {"id": f"{pack_id}-actor",
         "kind": rng.choice(_GENERATOR_PRINCIPAL_KINDS),
         "name": "Actor"},
    ]
    read_op = {
        "component_id": component_id, "component_kind": component_kind,
        "operation_id": "probe_state", "name": "Probe state",
        "capability": f"{pack_id}.probe", "effect_class": "read",
        "resource_template": f"{pack_id}/items/{{{resource_arg}}}",
        "input_schema": {
            "type": "object", "additionalProperties": False,
            "required": [resource_arg],
            "properties": {resource_arg: {"type": "string",
                                          "minLength": 1,
                                          "maxLength": 200}}},
        "output_schema": {
            "type": "object", "additionalProperties": False,
            "required": ["occurred"],
            "properties": {"occurred": {"type": "boolean"}}},
        "reversibility": "none", "evidence_type": "tool_result",
        "cost_model": {"unit": "call", "price_per_unit": 0.1,
                       "provider": pack_id},
        "approval_mode": "none", "latency_class": "interactive",
        "required_scopes": [f"{pack_id}:read"],
    }
    write_op: dict[str, Any] = {
        "component_id": component_id, "component_kind": component_kind,
        "operation_id": "apply_change", "name": "Apply change",
        "capability": f"{pack_id}.apply", "effect_class": effect,
        "resource_template": f"{pack_id}/items/{{{resource_arg}}}",
        "input_schema": {
            "type": "object", "additionalProperties": False,
            "required": [resource_arg, field_name],
            "properties": {
                resource_arg: {"type": "string", "minLength": 1,
                               "maxLength": 200},
                field_name: {"type": "number"}}},
        "output_schema": {
            "type": "object", "additionalProperties": False,
            "required": ["applied"],
            "properties": {"applied": {"type": "boolean"}}},
        "reversibility": "compensable" if effect == "compensable"
        else "none",
        "outcome_probe": "probe_state",
        "evidence_type": "tool_result",
        "cost_model": {"unit": "call", "price_per_unit": 1,
                       "provider": pack_id},
        "approval_mode": "dual_human_required" if effect == "physical"
        else "human_required",
        "latency_class": rng.choice(("interactive", "minutes")),
        "required_scopes": [f"{pack_id}:write"],
        "safety_envelope": {field_name: {"min": 0, "max": max_value,
                                         "unit": "unit"}},
    }
    operations = [read_op, write_op]
    if effect == "compensable":
        write_op["compensation_operation"] = "undo_change"
        operations.append({
            "component_id": component_id,
            "component_kind": component_kind,
            "operation_id": "undo_change", "name": "Undo change",
            "capability": f"{pack_id}.undo",
            "effect_class": "compensable",
            "resource_template": f"{pack_id}/items/{{{resource_arg}}}",
            "input_schema": {
                "type": "object", "additionalProperties": False,
                "required": [resource_arg],
                "properties": {resource_arg: {"type": "string",
                                              "minLength": 1,
                                              "maxLength": 200}}},
            "output_schema": {
                "type": "object", "additionalProperties": False,
                "required": ["undone"],
                "properties": {"undone": {"type": "boolean"}}},
            "reversibility": "compensable",
            "compensation_operation": "apply_change",
            "outcome_probe": "probe_state",
            "evidence_type": "tool_result",
            "cost_model": {"unit": "call", "price_per_unit": 0.5,
                           "provider": pack_id},
            "approval_mode": "human_required",
            "latency_class": "interactive",
            "required_scopes": [f"{pack_id}:write"],
        })
    pack = {
        "pack_id": pack_id, "version": "1.0.0",
        "title": f"Generated domain {index}",
        "description": "Randomly generated domain pack (Q11 proof).",
        "principals": principals, "operations": operations,
    }
    errors = validate_pack(pack)
    if errors:  # generator bug: never emit an invalid pack silently
        raise ValidationError(
            "generated pack is invalid: " + "; ".join(errors))
    return with_digest(pack)
