"""Drop-folder discovery, quarantine, and the governed approval pipeline.

A manifest in ``capabilities/inbox`` is data, never code.  Discovery parses
and validates it against the full v0.4 capability-manifest contract plus
semantic safety rules, registers the component as DISCOVERED, and moves it
to QUARANTINED.  Inspection, contract testing, approval, and enablement are
separate, ordered gates.  Nothing here imports, executes, installs, or
auto-enables an incoming component; approval requires an identity different
from the submitter, and enablement is a further separate step.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from urllib.parse import urlsplit

from .canonical import digest
from .errors import LifecycleError, RegistryError, ValidationError
from .models import Component, ComponentKind, LifecycleState, Operation, SideEffect
from .registry import CapabilityRegistry
from .schema_validation import check_schema_document, load_contract_schemas, schema_errors

MAX_MANIFEST_BYTES = 256 * 1024
_SIDE_EFFECT_MAP = {
    "read_only": SideEffect.READ_ONLY,
    "write_reversible": SideEffect.REVERSIBLE_WRITE,
    "write_irreversible": SideEffect.IRREVERSIBLE,
    "external_send": SideEffect.EXTERNAL_WRITE,
    "financial": SideEffect.IRREVERSIBLE,
    "destructive": SideEffect.IRREVERSIBLE,
    "administrative": SideEffect.EXTERNAL_WRITE,
}
_DANGEROUS_SIDE_EFFECTS = {
    "write_irreversible",
    "external_send",
    "financial",
    "destructive",
    "administrative",
}
_SENSITIVE_PATH_PREFIXES = (
    "/",
    "/etc",
    "/root",
    "/home",
    "/proc",
    "/sys",
    "/dev",
    "/var/run",
    "/run/secrets",
)
_SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "powershell", "pwsh"}
_DANGEROUS_COMMANDS = {"rm", "mkfs", "dd", "shutdown", "reboot", "curl", "wget", "nc", "ncat"}
_STATE_AR = {
    "DISCOVERED": "مكتشفة",
    "QUARANTINED": "في الحجر",
    "INSPECTED": "تم فحصها",
    "TESTED": "اجتازت اختبار العقد",
    "APPROVED": "معتمدة",
    "ENABLED": "مفعّلة",
    "REJECTED": "مرفوضة",
    "DISABLED": "معطّلة",
    "DEPRECATED": "مهملة",
    "REVOKED": "ملغاة",
    "ARCHIVED": "مؤرشفة",
}
_NEXT_STEP_AR = {
    "DISCOVERED": "الخطوة التالية: الحجر.",
    "QUARANTINED": "الخطوة التالية: الفحص الكامل للعقد والقواعد الأمنية.",
    "INSPECTED": "الخطوة التالية: اختبار العقد دون تنفيذ أي كود وارد.",
    "TESTED": "الخطوة التالية: اعتماد من شخص مختلف عن مقدّم القدرة.",
    "APPROVED": "الخطوة التالية: التفعيل كخطوة منفصلة عن الاعتماد.",
    "ENABLED": "القدرة مفعّلة؛ أي تشغيل فعلي ما يزال يمر عبر بوابة الأدوات.",
    "REJECTED": "القدرة مرفوضة ولا يمكن تفعيلها بهذا الإصدار.",
}


@dataclass(frozen=True)
class ManifestReport:
    path: str
    valid: bool
    errors: tuple[str, ...]
    component_id: str | None = None
    manifest_digest: str | None = None
    state: str | None = None


def _parse_scalar(text: str) -> Any:
    text = text.strip()
    if text in {"", "~", "null", "None"}:
        return None
    if text in {"true", "True"}:
        return True
    if text in {"false", "False"}:
        return False
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [] if not inner else [_parse_scalar(part) for part in inner.split(",")]
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the small YAML subset used by UAO example manifests.

    Supports nested mappings, lists of mappings/scalars, comments, and plain
    scalars.  Anchors, tags, block scalars, and tabs are rejected rather
    than interpreted.
    """
    if "\t" in text:
        raise ValidationError("YAML tabs are not accepted in manifests")
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(("---", "...")):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, stripped))
    if not lines:
        raise ValidationError("empty manifest")

    pos = 0

    def parse_block(indent: int) -> Any:
        nonlocal pos
        if pos >= len(lines):
            return None
        if lines[pos][1].startswith("- "):
            items: list[Any] = []
            while pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("- "):
                first = lines[pos][1][2:].strip()
                pos += 1
                if ":" in first and not first.startswith(("http:", "https:")):
                    key, _, value = first.partition(":")
                    item: dict[str, Any] = {}
                    if value.strip():
                        item[key.strip()] = _parse_scalar(value)
                    elif pos < len(lines) and lines[pos][0] > indent:
                        item[key.strip()] = parse_block(lines[pos][0])
                    else:
                        item[key.strip()] = None
                    # Remaining keys of this list item are indented deeper.
                    while pos < len(lines) and lines[pos][0] > indent:
                        sub = parse_block(lines[pos][0])
                        if isinstance(sub, dict):
                            item.update(sub)
                        else:
                            raise ValidationError("unsupported YAML list structure")
                    items.append(item)
                else:
                    items.append(_parse_scalar(first))
            return items
        mapping: dict[str, Any] = {}
        while pos < len(lines) and lines[pos][0] == indent and not lines[pos][1].startswith("- "):
            content = lines[pos][1]
            if ":" not in content:
                raise ValidationError(f"unsupported YAML line: {content}")
            key, _, value = content.partition(":")
            key = key.strip().strip('"').strip("'")
            value = value.strip()
            pos += 1
            if value:
                if value[0] in "&*!|>":
                    raise ValidationError("YAML anchors/tags/block scalars are not accepted")
                mapping[key] = _parse_scalar(value)
            elif pos < len(lines) and lines[pos][0] > indent:
                mapping[key] = parse_block(lines[pos][0])
            else:
                mapping[key] = None
        return mapping

    result = parse_block(lines[0][0])
    if not isinstance(result, dict):
        raise ValidationError("manifest root must be a mapping")
    return result


def load_manifest(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ValidationError("symlinked manifests are rejected")
    if not path.is_file():
        raise ValidationError("manifest is not a regular file")
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValidationError("manifest exceeds size limit")
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = json.loads(text)
    elif suffix in {".yaml", ".yml"}:
        data = parse_simple_yaml(text)
    else:
        raise ValidationError("only .json, .yaml, and .yml manifests are accepted")
    if not isinstance(data, dict):
        raise ValidationError("manifest root must be an object")
    return data


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _host_is_private(host: str) -> bool:
    lowered = host.strip().lower().rstrip(".")
    if lowered in {"localhost", "metadata.google.internal"} or lowered.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(lowered)
    except ValueError:
        return False
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def _path_is_sensitive(path: str) -> bool:
    if path in {"/", "/etc", "/root", "/home", "/proc", "/sys", "/dev"}:
        return True
    sensitive_fragments = ("/.ssh", "/.aws", "/.gnupg", "/etc/shadow", "/etc/passwd")
    if any(fragment in path for fragment in sensitive_fragments):
        return True
    return path.startswith(("/proc/", "/sys/", "/dev/", "/run/secrets"))


def semantic_manifest_errors(data: dict[str, Any]) -> list[str]:
    """Safety rules above JSON Schema shape.

    These encode the adversarial cases called out in the v0.4 review: a
    manifest must not be able to declare itself approved, run unisolated with
    unrestricted network, claim wildcard/admin access, carry raw secrets, or
    hide a dangerous side effect behind weak approval/idempotency.
    """

    errors: list[str] = []
    kind = str(data.get("kind") or "")
    if kind == ComponentKind.CREDENTIAL.value:
        errors.append("$.kind: credentials are references, not components")
    if kind in {ComponentKind.ADAPTER.value, ComponentKind.SERVICE.value}:
        errors.append(f"$.kind: {kind!r} is not a v0.4 capability-manifest kind")

    lifecycle = _as_dict(data.get("lifecycle"))
    lifecycle_status = lifecycle.get("status")
    if lifecycle_status not in {"candidate", "quarantined"}:
        errors.append(
            "$.lifecycle.status: an inbox submission must start as candidate or "
            f"quarantined, not {lifecycle_status!r}; approval cannot be self-declared"
        )
    if lifecycle.get("approved_at") or lifecycle.get("review_due_at"):
        errors.append(
            "$.lifecycle: approved_at/review_due_at may only be set by the approval gate"
        )

    risk = str(data.get("risk_class") or "")
    if risk == "unassessed":
        errors.append("$.risk_class: risk must be assessed before inspection can pass")

    # Raw secrets anywhere except inside operation input/output *schemas*
    # (where a field name is a declaration, not a value).
    scrubbed = copy.deepcopy(data)
    for operation in _as_list(scrubbed.get("operations")):
        if isinstance(operation, dict):
            operation.pop("input_schema", None)
            operation.pop("output_schema", None)

    def has_raw_secret(value: Any) -> bool:
        if isinstance(value, dict):
            for key, item in value.items():
                lowered = str(key).lower()
                # Structural containers and references are declarations, not
                # secret values.  Their contents are still scanned.
                if lowered not in {"secrets", "secret_refs", "env_secret_refs"} and not lowered.endswith(("_ref", "_refs")):
                    if any(
                        marker in lowered
                        for marker in (
                            "secret",
                            "password",
                            "passwd",
                            "token",
                            "api_key",
                            "apikey",
                            "credential",
                            "private_key",
                            "authorization",
                        )
                    ):
                        return True
                if has_raw_secret(item):
                    return True
        elif isinstance(value, list):
            return any(has_raw_secret(item) for item in value)
        return False

    if has_raw_secret(scrubbed):
        errors.append(
            "$: manifest contains a raw secret-looking field; use a secret:// *_ref instead"
        )

    source = _as_dict(data.get("source"))
    provenance = _as_dict(data.get("provenance"))
    if (
        source.get("digest")
        and provenance.get("artifact_digest")
        and source["digest"] != provenance["artifact_digest"]
    ):
        errors.append("$.provenance.artifact_digest: must match $.source.digest")
    if risk in {"high", "critical"}:
        if provenance.get("signed") is not True:
            errors.append("$.provenance.signed: high/critical risk requires a signed artifact")
        if provenance.get("sbom_available") is not True:
            errors.append("$.provenance.sbom_available: high/critical risk requires an SBOM")

    license_info = _as_dict(data.get("license"))
    if license_info.get("obligations_reviewed") is not True:
        errors.append("$.license.obligations_reviewed: license obligations must be reviewed")
    if license_info.get("commercial_use") in {"unknown", "prohibited"}:
        errors.append("$.license.commercial_use: unknown/prohibited use cannot be approved")
    if license_info.get("redistribution") == "unknown":
        errors.append("$.license.redistribution: unknown redistribution terms cannot be approved")

    connection = _as_dict(data.get("connection"))
    endpoint = connection.get("endpoint")
    if isinstance(endpoint, str) and endpoint:
        parts = urlsplit(endpoint)
        if parts.scheme != "https":
            errors.append("$.connection.endpoint: only https endpoints are accepted")
        if parts.username or parts.password:
            errors.append("$.connection.endpoint: credentials must not be embedded in the URL")
        if not parts.hostname or _host_is_private(parts.hostname):
            errors.append(
                "$.connection.endpoint: private, loopback, link-local, or metadata hosts are rejected (SSRF)"
            )
    entrypoint = _as_dict(connection.get("entrypoint"))
    command = [str(part) for part in _as_list(entrypoint.get("command"))]
    if command:
        executable = command[0].rsplit("/", 1)[-1].lower()
        if executable in _SHELL_COMMANDS:
            errors.append("$.connection.entrypoint.command: shell entrypoints are rejected")
        if executable in _DANGEROUS_COMMANDS:
            errors.append(
                f"$.connection.entrypoint.command: dangerous executable {executable!r} is rejected"
            )
        if any(part in {"-c", "--command"} for part in command[1:]):
            errors.append("$.connection.entrypoint.command: inline command execution is rejected")
    working_directory = entrypoint.get("working_directory")
    if isinstance(working_directory, str) and _path_is_sensitive(working_directory):
        errors.append("$.connection.entrypoint.working_directory: sensitive path is rejected")

    runtime = _as_dict(data.get("runtime"))
    isolation = str(runtime.get("isolation") or "")
    if kind == "human":
        if isolation != "human":
            errors.append("$.runtime.isolation: human capabilities require human isolation")
    elif isolation in {"", "none"}:
        errors.append("$.runtime.isolation: unisolated execution is rejected")
    if kind in {"agent", "workflow"} and isolation == "process":
        errors.append(
            "$.runtime.isolation: agents/workflows with sub-tools require container, microvm, or remote isolation"
        )

    network = _as_dict(runtime.get("network"))
    if network.get("egress") == "unrestricted":
        errors.append("$.runtime.network.egress: unrestricted egress is rejected")
    for host in _as_list(network.get("allowed_hosts")):
        if isinstance(host, str) and _host_is_private(host):
            errors.append(
                f"$.runtime.network.allowed_hosts: private/metadata host {host!r} is rejected"
            )
    if network.get("ingress") == "allowlist" and risk in {"high", "critical"}:
        errors.append("$.runtime.network.ingress: high/critical risk may not accept ingress")

    filesystem = _as_dict(runtime.get("filesystem"))
    for field_name in ("read_paths", "write_paths"):
        for path in _as_list(filesystem.get(field_name)):
            if isinstance(path, str) and _path_is_sensitive(path):
                errors.append(
                    f"$.runtime.filesystem.{field_name}: sensitive or root path {path!r} is rejected"
                )

    runtime_secrets = _as_dict(runtime.get("secrets"))
    runtime_refs = {str(ref) for ref in _as_list(runtime_secrets.get("secret_refs"))}
    if runtime_refs and runtime_secrets.get("delivery") != "broker":
        errors.append("$.runtime.secrets.delivery: secrets may only be delivered by the broker")
    auth = _as_dict(connection.get("auth"))
    auth_refs = {str(ref) for ref in _as_list(auth.get("secret_refs"))}
    if auth_refs and not auth_refs.issubset(runtime_refs):
        errors.append(
            "$.connection.auth.secret_refs: every auth secret must be declared in runtime.secrets"
        )
    env_refs = _as_dict(entrypoint.get("env_secret_refs"))
    if env_refs:
        errors.append(
            "$.connection.entrypoint.env_secret_refs: environment secret delivery is rejected; use the broker"
        )

    limits = _as_dict(data.get("limits"))
    resources = _as_dict(runtime.get("resources"))
    if (
        isinstance(limits.get("max_concurrent_calls"), int)
        and isinstance(resources.get("max_concurrency"), int)
        and limits["max_concurrent_calls"] > resources["max_concurrency"]
    ):
        errors.append("$.limits.max_concurrent_calls: exceeds runtime.resources.max_concurrency")

    operations = _as_list(data.get("operations"))
    operation_ids: list[str] = []
    for index, raw_operation in enumerate(operations):
        operation = _as_dict(raw_operation)
        operation_id = str(operation.get("operation_id") or "")
        if operation_id:
            if operation_id in operation_ids:
                errors.append(f"$.operations[{index}].operation_id: duplicate operation_id")
            operation_ids.append(operation_id)
        side_effect = str(operation.get("side_effect") or "")
        approval = str(operation.get("approval") or "")
        idempotency = str(operation.get("idempotency") or "")
        reversibility = str(operation.get("reversibility") or "")
        if side_effect in _DANGEROUS_SIDE_EFFECTS and approval not in {
            "human_required",
            "dual_human_required",
        }:
            errors.append(
                f"$.operations[{index}].approval: {side_effect} requires human or dual-human approval"
            )
        if side_effect == "write_reversible" and approval == "none":
            errors.append(
                f"$.operations[{index}].approval: a reversible write still requires policy or human approval"
            )
        if side_effect != "read_only" and idempotency == "unknown":
            errors.append(
                f"$.operations[{index}].idempotency: unknown idempotency is rejected for writes"
            )
        if side_effect in {"destructive", "financial"} and approval != "dual_human_required":
            errors.append(
                f"$.operations[{index}].approval: {side_effect} requires dual-human approval"
            )
        if reversibility == "irreversible" and side_effect == "write_reversible":
            errors.append(
                f"$.operations[{index}].reversibility: write_reversible cannot be irreversible"
            )
        if (
            isinstance(operation.get("timeout_seconds"), int)
            and isinstance(limits.get("max_timeout_seconds"), int)
            and operation["timeout_seconds"] > limits["max_timeout_seconds"]
        ):
            errors.append(
                f"$.operations[{index}].timeout_seconds: exceeds limits.max_timeout_seconds"
            )
        permissions = _as_dict(operation.get("permissions"))
        for scope in _as_list(permissions.get("scopes")):
            scope_text = str(scope).lower()
            if scope_text in {"*", "admin", "administrator", "root"} or scope_text.endswith(":admin") or scope_text.endswith("/admin"):
                errors.append(
                    f"$.operations[{index}].permissions.scopes: wildcard/admin scope {scope!r} is rejected"
                )
        for resource in _as_list(permissions.get("resources")):
            resource_map = _as_dict(resource)
            selector = str(resource_map.get("selector_pattern") or "")
            access = str(resource_map.get("access") or "")
            if selector in {"*", "**", "/", "/*"}:
                errors.append(
                    f"$.operations[{index}].permissions.resources: wildcard resource selector is rejected"
                )
            if access == "admin":
                errors.append(
                    f"$.operations[{index}].permissions.resources: admin resource access is rejected"
                )
            if access in {"write", "delete", "execute"} and side_effect == "read_only":
                errors.append(
                    f"$.operations[{index}].permissions.resources: read_only operation may not request {access} access"
                )
        data_classes = {str(item) for item in _as_list(permissions.get("data_classes"))}
        if "credentials" in data_classes and side_effect != "read_only":
            errors.append(
                f"$.operations[{index}].permissions.data_classes: credential data may not be written by a capability"
            )
        for schema_field in ("input_schema", "output_schema"):
            schema_doc = operation.get(schema_field)
            if isinstance(schema_doc, dict):
                for issue in check_schema_document(schema_doc):
                    errors.append(f"$.operations[{index}].{schema_field}: {issue}")

    operation_id_set = set(operation_ids)
    for index, raw_operation in enumerate(operations):
        operation = _as_dict(raw_operation)
        compensation = operation.get("compensation_operation_id")
        if compensation:
            if compensation == operation.get("operation_id"):
                errors.append(
                    f"$.operations[{index}].compensation_operation_id: an operation cannot compensate itself"
                )
            elif compensation not in operation_id_set:
                errors.append(
                    f"$.operations[{index}].compensation_operation_id: unknown compensation operation"
                )

    dependencies = _as_list(data.get("dependencies"))
    dependency_ids: list[str] = []
    for index, raw_dependency in enumerate(dependencies):
        dependency = _as_dict(raw_dependency)
        dependency_id = str(dependency.get("capability_id") or "")
        if dependency_id == data.get("capability_id"):
            errors.append(f"$.dependencies[{index}].capability_id: a capability cannot depend on itself")
        if dependency_id in dependency_ids:
            errors.append(f"$.dependencies[{index}].capability_id: duplicate dependency")
        dependency_ids.append(dependency_id)

    agent_profile = _as_dict(data.get("agent_profile"))
    if agent_profile:
        allowed = [str(item) for item in _as_list(agent_profile.get("allowed_capability_ids"))]
        if "*" in allowed:
            errors.append("$.agent_profile.allowed_capability_ids: wildcard sub-capabilities are rejected")
        if data.get("capability_id") in allowed:
            errors.append("$.agent_profile.allowed_capability_ids: an agent cannot delegate to itself")

    data_handling = _as_dict(data.get("data_handling"))
    if data_handling.get("trains_on_data") is True and data_handling.get("classification") in {
        "confidential",
        "restricted",
    }:
        errors.append("$.data_handling.trains_on_data: confidential/restricted data may not train models")
    if data_handling.get("stores_data") is True and data_handling.get("deletion_supported") is not True:
        errors.append("$.data_handling.deletion_supported: stored data must support deletion")

    return errors


def validate_manifest(data: dict[str, Any]) -> list[str]:
    """Full v0.4 contract validation plus semantic safety rules."""

    if not isinstance(data, dict):
        return ["$: manifest root must be an object"]
    errors: list[str] = []
    if data.get("kind") == ComponentKind.CREDENTIAL.value:
        errors.append("$.kind: credentials are references, not components")
    try:
        schema = load_contract_schemas()["capability-manifest"]
    except ValidationError as exc:
        return [str(exc)]
    errors.extend(schema_errors(data, schema))
    errors.extend(semantic_manifest_errors(data))
    # Preserve order while removing exact duplicates.
    return list(dict.fromkeys(errors))


def component_from_manifest(
    data: dict[str, Any], *, source_ref: str, submitted_by: str = "inbox"
) -> Component:
    errors = validate_manifest(data)
    if errors:
        raise ValidationError("; ".join(errors))
    operations = tuple(
        Operation(
            id=str(item["operation_id"]),
            component_id=str(data["capability_id"]),
            name=str(item.get("name") or item["operation_id"]),
            side_effect=_SIDE_EFFECT_MAP[str(item["side_effect"])],
            required_scopes=frozenset(
                str(scope)
                for scope in _as_list(_as_dict(item.get("permissions")).get("scopes"))
            ),
            approval_required=str(item.get("approval") or "none")
            in {"human_required", "dual_human_required"},
            idempotency_required=bool(item.get("idempotency_key_required", True)),
            reversible=str(item.get("reversibility") or "") in {"reversible", "compensatable"},
        )
        for item in data["operations"]
    )
    return Component(
        id=str(data["capability_id"]),
        kind=ComponentKind(str(data["kind"])),
        name=str(data["name"]),
        version=str(data["version"]),
        provider_id=str(data.get("publisher") or "inbox"),
        owner=str(data.get("owner") or "unassigned"),
        description=str(data.get("description") or ""),
        operations=operations,
        state=LifecycleState.DISCOVERED,
        source_ref=source_ref,
        manifest_digest=digest(data),
        submitted_by=submitted_by,
        manifest=copy.deepcopy(data),
    )


def discover_inbox(
    inbox: Path,
    registry: CapabilityRegistry,
    *,
    submitted_by: str = "inbox",
) -> list[ManifestReport]:
    """Discover manifests and quarantine them. Never enables anything."""

    reports: list[ManifestReport] = []
    if not inbox.exists():
        return reports
    inbox_resolved = inbox.resolve()
    for path in sorted(inbox.iterdir()):
        if path.is_dir() or path.name.startswith("."):
            continue
        if path.suffix.lower() not in {".json", ".yaml", ".yml"}:
            reports.append(
                ManifestReport(str(path), False, ("unsupported file type; ignored, not executed",))
            )
            continue
        try:
            if path.resolve().parent != inbox_resolved:
                raise ValidationError("manifest escapes the inbox directory")
            data = load_manifest(path)
            component = component_from_manifest(
                data, source_ref=f"inbox:{path.name}", submitted_by=submitted_by
            )
            existing = registry.get(component.id, component.version)
            if existing is None:
                registry.register(component)
                registry.transition(
                    component.id,
                    LifecycleState.QUARANTINED,
                    actor=submitted_by,
                    reason="discovered in inbox; awaiting inspection",
                    version=component.version,
                )
                state = component.state.value
            elif existing.manifest_digest != component.manifest_digest:
                raise ValidationError(
                    f"component {component.id}@{component.version} already exists with a "
                    "different manifest digest; refusing to overwrite it"
                )
            else:
                state = existing.state.value
            reports.append(
                ManifestReport(
                    str(path),
                    True,
                    (),
                    component_id=component.id,
                    manifest_digest=component.manifest_digest,
                    state=state,
                )
            )
        except Exception as exc:  # a bad manifest must not stop the scan
            reports.append(ManifestReport(str(path), False, (str(exc),)))
    return reports


def _require_actor(actor: str, *, role: str) -> str:
    actor = str(actor or "").strip()
    if not actor:
        raise ValidationError(f"{role} identity is required")
    return actor


class InboxPipeline:
    """Ordered inspection/test/approval/enablement gates over a registry.

    The registry may be durable (SQLite-backed) or in-memory.  Every gate
    revalidates the stored manifest, so a tampered or stale record cannot
    ride an earlier pass.  No gate executes incoming code: the test gate is
    a static contract test over schemas, limits, and cross-references.
    """

    def __init__(self, registry: CapabilityRegistry) -> None:
        self.registry = registry

    def scan(self, inbox: Path, *, submitted_by: str = "inbox") -> list[ManifestReport]:
        return discover_inbox(inbox, self.registry, submitted_by=submitted_by)

    def _component(self, component_id: str, version: str | None) -> Component:
        component = self.registry.get(component_id, version)
        if component is None:
            raise RegistryError(f"unknown component: {component_id}")
        if not component.manifest:
            raise ValidationError(
                f"component {component.id}@{component.version} has no stored inbox manifest"
            )
        return component

    def _revalidate(self, component: Component) -> None:
        errors = validate_manifest(component.manifest)
        if digest(component.manifest) != component.manifest_digest:
            errors.append("stored manifest digest does not match the registered digest")
        if errors:
            raise ValidationError(
                f"manifest for {component.id}@{component.version} failed revalidation: "
                + "; ".join(errors)
            )

    def _advance(
        self,
        component_id: str,
        *,
        expected: LifecycleState,
        target: LifecycleState,
        actor: str,
        reason: str,
        version: str | None,
    ) -> Component:
        component = self._component(component_id, version)
        if component.state is not expected:
            raise LifecycleError(
                f"{component.id}@{component.version} is {component.state.value}; "
                f"{target.value} requires {expected.value} first (no stage skipping)"
            )
        self._revalidate(component)
        return self.registry.transition(
            component.id, target, actor=actor, reason=reason, version=component.version
        )

    def inspect(
        self, component_id: str, *, actor: str, version: str | None = None
    ) -> Component:
        actor = _require_actor(actor, role="inspector")
        return self._advance(
            component_id,
            expected=LifecycleState.QUARANTINED,
            target=LifecycleState.INSPECTED,
            actor=actor,
            reason="full contract and semantic inspection passed",
            version=version,
        )

    def contract_test(
        self, component_id: str, *, actor: str, version: str | None = None
    ) -> Component:
        actor = _require_actor(actor, role="contract tester")
        component = self._component(component_id, version)
        if component.state is not LifecycleState.INSPECTED:
            raise LifecycleError(
                f"{component.id}@{component.version} is {component.state.value}; "
                "TESTED requires INSPECTED first (no stage skipping)"
            )
        self._revalidate(component)
        errors: list[str] = []
        manifest = component.manifest
        for index, raw_operation in enumerate(_as_list(manifest.get("operations"))):
            operation = _as_dict(raw_operation)
            for field_name in ("input_schema", "output_schema"):
                schema_doc = operation.get(field_name)
                if not isinstance(schema_doc, dict) or not schema_doc:
                    errors.append(
                        f"$.operations[{index}].{field_name}: a non-empty schema object is required"
                    )
                else:
                    errors.extend(
                        f"$.operations[{index}].{field_name}: {issue}"
                        for issue in check_schema_document(schema_doc)
                    )
            if operation.get("side_effect") == "read_only" and operation.get(
                "idempotency"
            ) == "unknown":
                errors.append(
                    f"$.operations[{index}].idempotency: unknown idempotency is not testable"
                )
        healthcheck = _as_dict(manifest.get("healthcheck"))
        if healthcheck.get("type") == "http":
            endpoint = str(healthcheck.get("endpoint") or "")
            parts = urlsplit(endpoint)
            if parts.scheme != "https" or not parts.hostname or _host_is_private(parts.hostname):
                errors.append("$.healthcheck.endpoint: must be a public https endpoint")
        if errors:
            raise ValidationError(
                f"contract test failed for {component.id}@{component.version}: "
                + "; ".join(errors)
            )
        return self.registry.transition(
            component.id,
            LifecycleState.TESTED,
            actor=actor,
            reason="static contract test passed; no incoming code executed",
            version=component.version,
        )

    # Friendly alias; ``test`` reads naturally at call sites.
    test = contract_test

    def approve(
        self, component_id: str, *, approver: str, version: str | None = None
    ) -> Component:
        approver = _require_actor(approver, role="approver")
        component = self._component(component_id, version)
        if approver == component.submitted_by:
            raise ValidationError(
                "self-approval is forbidden: approver must differ from the submitter "
                f"({component.submitted_by!r})"
            )
        if approver in {component.id, component.owner}:
            raise ValidationError(
                "self-approval is forbidden: approver must differ from the capability and its owner"
            )
        return self._advance(
            component_id,
            expected=LifecycleState.TESTED,
            target=LifecycleState.APPROVED,
            actor=approver,
            reason="approved after inspection and contract test",
            version=version,
        )

    def enable(
        self, component_id: str, *, actor: str, version: str | None = None
    ) -> Component:
        actor = _require_actor(actor, role="enabler")
        component = self._component(component_id, version)
        if actor == component.submitted_by:
            raise ValidationError(
                "enablement is a separate gate: enabler must differ from the submitter "
                f"({component.submitted_by!r})"
            )
        return self._advance(
            component_id,
            expected=LifecycleState.APPROVED,
            target=LifecycleState.ENABLED,
            actor=actor,
            reason="enabled as a separate step after approval",
            version=version,
        )

    def reject(
        self,
        component_id: str,
        *,
        actor: str,
        reason: str,
        version: str | None = None,
    ) -> Component:
        actor = _require_actor(actor, role="rejecter")
        if not str(reason or "").strip():
            raise ValidationError("a rejection reason is required")
        component = self._component(component_id, version)
        return self.registry.transition(
            component.id,
            LifecycleState.REJECTED,
            actor=actor,
            reason=reason.strip(),
            version=component.version,
        )

    def status(self, component_id: str | None = None, version: str | None = None) -> dict[str, Any]:
        if component_id is not None:
            components = [self._component(component_id, version)]
        else:
            components = [
                component
                for component in self.registry.components.values()
                if component.manifest
            ]
            components.sort(key=lambda item: (item.id, item.version))
        items = []
        for component in components:
            items.append(
                {
                    "id": component.id,
                    "version": component.version,
                    "kind": component.kind.value,
                    "name": component.name,
                    "state": component.state.value,
                    "state_ar": _STATE_AR.get(component.state.value, component.state.value),
                    "submitted_by": component.submitted_by,
                    "owner": component.owner,
                    "source_ref": component.source_ref,
                    "manifest_digest": component.manifest_digest,
                    "allowed_next_states": [
                        state.value for state in component.allowed_next_states
                    ],
                    "next_step_ar": _NEXT_STEP_AR.get(
                        component.state.value, "لا خطوة تالية متاحة من هذه الحالة."
                    ),
                    "lifecycle_events": list(component.lifecycle_events),
                }
            )
        return {"components": items, "count": len(items)}
