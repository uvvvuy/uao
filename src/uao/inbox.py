"""Drop-folder discovery and quarantine.

A manifest in ``capabilities/inbox`` is data, never code.  Discovery parses
and validates it, registers the component as DISCOVERED, and immediately
moves it to QUARANTINED.  Nothing here imports, executes, installs, or
enables an incoming component.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .canonical import contains_secret_field, digest
from .errors import ValidationError
from .models import Component, ComponentKind, LifecycleState, Operation, SideEffect
from .registry import CapabilityRegistry

MAX_MANIFEST_BYTES = 256 * 1024
_REQUIRED = ("capability_id", "name", "kind", "version", "operations")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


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


def validate_manifest(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for field_name in _REQUIRED:
        if field_name not in data or data[field_name] in (None, "", []):
            errors.append(f"missing required field: {field_name}")
    component_id = data.get("capability_id")
    if isinstance(component_id, str) and not _ID_RE.match(component_id):
        errors.append("capability_id has an invalid format")
    kind = data.get("kind")
    if kind is not None and kind not in {item.value for item in ComponentKind}:
        errors.append(f"unknown kind: {kind}")
    if kind in {ComponentKind.CREDENTIAL.value}:
        errors.append("credentials are references, not components")
    operations = data.get("operations")
    if operations is not None:
        if not isinstance(operations, list) or not operations:
            errors.append("operations must be a non-empty list")
        else:
            seen: set[str] = set()
            for operation in operations:
                if not isinstance(operation, dict) or not operation.get("operation_id"):
                    errors.append("each operation needs operation_id")
                    continue
                operation_id = str(operation["operation_id"])
                if operation_id in seen:
                    errors.append(f"duplicate operation_id: {operation_id}")
                seen.add(operation_id)
                side_effect = operation.get("side_effect", "read_only")
                if side_effect not in {item.value for item in SideEffect}:
                    errors.append(f"unknown side_effect: {side_effect}")
    if contains_secret_field(data):
        errors.append("manifest contains a raw secret-looking field; use a *_ref instead")
    return errors


def component_from_manifest(data: dict[str, Any], *, source_ref: str) -> Component:
    errors = validate_manifest(data)
    if errors:
        raise ValidationError("; ".join(errors))
    operations = tuple(
        Operation(
            id=str(item["operation_id"]),
            component_id=str(data["capability_id"]),
            name=str(item.get("name") or item["operation_id"]),
            side_effect=SideEffect(str(item.get("side_effect", "read_only"))),
            approval_required=bool(item.get("approval_required", False))
            or str(item.get("approval", "none")) not in {"none", "false", "False"},
            reversible=bool(item.get("reversible", False)),
        )
        for item in data["operations"]
    )
    return Component(
        id=str(data["capability_id"]),
        kind=ComponentKind(str(data["kind"])),
        name=str(data["name"]),
        version=str(data["version"]),
        provider_id=str(data.get("publisher") or data.get("provider") or "inbox"),
        owner=str(data.get("owner") or "unassigned"),
        description=str(data.get("description") or ""),
        operations=operations,
        state=LifecycleState.DISCOVERED,
        source_ref=source_ref,
        manifest_digest=digest(data),
    )


def discover_inbox(inbox: Path, registry: CapabilityRegistry) -> list[ManifestReport]:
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
            component = component_from_manifest(data, source_ref=f"inbox:{path.name}")
            existing = registry.get(component.id, component.version)
            if existing is None:
                registry.register(component)
                component.transition(
                    LifecycleState.QUARANTINED, actor="inbox", reason="discovered; awaiting inspection"
                )
                state = component.state.value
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
