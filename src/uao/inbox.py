"""Drop-folder discovery, quarantine, and the governed approval pipeline.

A manifest in ``capabilities/inbox`` is data, never code.  Discovery parses
and validates it against the full v0.4 capability-manifest contract plus
semantic safety rules, registers the component as DISCOVERED, and moves it
to QUARANTINED.  Inspection, contract testing, approval, and enablement are
separate, ordered gates.  Nothing here imports, executes, installs, or
auto-enables an incoming component; approval requires an identity different
from the submitter, and enablement is a further separate step.

Separation of duties (P7): every gate transition -- inspect, test,
approve, enable, reject -- requires a signed envelope
(``IdentityKeyring`` in ``vault.py``) whose payload binds
``component_id``/``version``/``manifest_digest``/``stage``, verified
against the key registry and stored in full in the lifecycle record.
The matrix in ``data/policy/sod.json`` is read at pipeline
construction and may only tighten the floor enforced in code: bare
names / self-asserted ``Identity`` objects without an envelope are
refused, so one operator inventing five names fails at ``inspect``.
The submitter name from ``scan`` remains an unauthenticated label;
gate actors must differ from it, which fails closed on name squatting.
"""

from __future__ import annotations

import copy
import ipaddress
import socket
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from urllib.parse import urlsplit

from .canonical import (
    StrictJSONError, canonical_json, digest, is_secret_field_name,
    scrub_text, strict_json_loads)
from .isolation import _host_is_private
from .errors import IdentityError, LifecycleError, RegistryError, ValidationError
from .models import Component, ComponentKind, Identity, LifecycleState, Operation, SideEffect, utcnow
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
    if text.startswith("{"):
        # A flow mapping is a mapping another YAML reader would
        # interpret (duplicate keys included); this subset does
        # not, so refuse it instead of carrying opaque text.
        raise ValidationError(
            "YAML flow mappings are not accepted in manifests")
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
    except ValueError:  # silent-ok: parse probe; caller handles the None path
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _split_yaml_key(content: str) -> tuple[str, str] | None:
    """Split ``key: value`` honouring a quoted key.

    One key reader for mapping lines and list-item first keys
    alike: ``"actor"``, ``'actor'`` and ``actor`` are the same
    key, so a quoted spelling cannot hide a duplicate from the
    comparison (the YAML sibling of duplicate JSON keys), and a
    colon inside quotes belongs to the key.  Returns None when
    the line carries no mapping key.
    """
    text = content.strip()
    if text[:1] in ("\"", "'"):
        quote = text[0]
        chars: list[str] = []
        i = 1
        while i < len(text):
            ch = text[i]
            if quote == "\"" and ch == "\\" and i + 1 < len(text):
                chars.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                if quote == "'" and text[i + 1:i + 2] == "'":
                    chars.append("'")
                    i += 2
                    continue
                rest = text[i + 1:].strip()
                if rest.startswith(":"):
                    return "".join(chars).strip(), rest[1:]
                return None
            chars.append(ch)
            i += 1
        return None
    if ":" not in text:
        return None
    key, _, value = text.partition(":")
    key = key.strip().strip("\"").strip("'")
    if key == "<<":
        raise ValidationError(
            "YAML merge keys are not accepted in manifests")
    return key, value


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
                split = None if first.startswith(
                    ("http:", "https:")) else _split_yaml_key(first)
                if split is not None:
                    key, value = split
                    if not key:
                        raise ValidationError(
                            "YAML mapping key must not be empty")
                    item: dict[str, Any] = {}
                    if value.strip():
                        if value.strip()[0] in "&*!|>":
                            raise ValidationError(
                                "YAML anchors/tags/block scalars "
                                "are not accepted")
                        item[key] = _parse_scalar(value)
                    elif pos < len(lines) and lines[pos][0] > indent:
                        item[key] = parse_block(lines[pos][0])
                    else:
                        item[key] = None
                    # Remaining keys of this list item are indented deeper.
                    while pos < len(lines) and lines[pos][0] > indent:
                        sub = parse_block(lines[pos][0])
                        if isinstance(sub, dict):
                            duplicates = set(item) & set(sub)
                            if duplicates:
                                raise ValidationError(
                                    f"duplicate YAML key(s): {sorted(duplicates)}"
                                )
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
            split = _split_yaml_key(content)
            if split is None:
                raise ValidationError(f"unsupported YAML line: {content}")
            key, value = split
            if not key:
                raise ValidationError("YAML mapping key must not be empty")
            if key in mapping:
                raise ValidationError(f"duplicate YAML key: {key}")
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

    if lines[0][0] != 0:
        raise ValidationError("YAML manifest root must start at column 0")
    result = parse_block(lines[0][0])
    if pos != len(lines):
        # Trailing content or a dedent to an indent that matches no
        # enclosing block: never silently drop manifest lines.
        raise ValidationError(
            f"unsupported YAML structure near: {lines[pos][1]!r} "
            "(trailing content or inconsistent dedent)"
        )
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
        try:
            data = strict_json_loads(text)
        except StrictJSONError as exc:
            raise ValidationError(str(exc)) from exc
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


def _allowed_host_error(host: Any) -> str | None:
    if not isinstance(host, str) or not host.strip():
        return "allowed host must be a non-empty string"
    text = host.strip()
    if text in {"*", "**", "*.*"} or text.startswith("*.") and text.count(".") < 2:
        return f"wildcard allowed host {host!r} is rejected"
    if any(ch in text for ch in "/\\@?# \t") or "://" in text:
        return f"allowed host {host!r} must be a bare host, not a URL/path"
    name = text[2:] if text.startswith("*.") else text
    if ":" in name and not name.startswith("["):
        name, _, port = name.rpartition(":")
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            return f"allowed host {host!r} has an invalid port"
    if _host_is_private(name):
        return f"private/metadata host {host!r} is rejected"
    if "*" in name:
        return f"wildcard allowed host {host!r} is rejected"
    return None


def _path_is_sensitive(path: str) -> bool:
    if not isinstance(path, str) or not path.strip():
        return True
    text = path.strip().replace("\\", "/")
    if text.startswith("~") or "/../" in f"/{text}/" or text in {"..", "."}:
        return True
    segments = [seg for seg in text.split("/") if seg not in {"", "."}]
    lowered = [seg.lower() for seg in segments]
    if any(
        seg == ".env" or seg.startswith(".env.")
        or seg in {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".git"}
        or seg in {"id_rsa", "id_ed25519", "credentials", "docker.sock"}
        or seg.endswith((".pem", ".key", ".p12", ".pfx"))
        or seg == "cron" or seg.startswith("cron.") or seg.startswith("crontab")
        for seg in lowered
    ):
        return True
    normalised = "/" + "/".join(lowered)
    if normalised in {"/", "/etc", "/root", "/home", "/proc", "/sys", "/dev"}:
        return True
    return normalised.startswith((
        "/etc/", "/root/", "/home/", "/proc/", "/sys/", "/dev/",
        "/run/secrets", "/run/docker.sock", "/var/run/", "/var/spool/cron",
    ))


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
                # Structural containers (connection.auth, runtime.secrets)
                # are declarations; only scalar secret-named values are
                # raw secrets.  Container contents are still scanned.
                if (
                    lowered not in {"secrets", "secret_refs", "env_secret_refs", "auth"}
                    and not isinstance(item, (dict, list))
                    and item not in {None, "", False}
                    and is_secret_field_name(key)
                ):
                    return True
                if has_raw_secret(item):
                    return True
        elif isinstance(value, list):
            return any(has_raw_secret(item) for item in value)
        elif isinstance(value, str):
            lowered = value.lower()
            return (
                "-----begin" in lowered and "private key-----" in lowered
                or lowered.startswith(("bearer ", "basic "))
                or value.startswith(("sk-", "ghp_", "github_pat_", "xoxb-", "AKIA"))
                or scrub_text(value) != value
            )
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
    # provenance.signed is a self-declaration: it is only meaningful
    # with external evidence references a human gate can verify.
    if provenance.get("signed") is True:
        if not str(provenance.get("signature_ref") or "").strip():
            errors.append("$.provenance.signature_ref: signed=true requires a signature reference")
        if not str(provenance.get("attestation_uri") or "").strip():
            errors.append("$.provenance.attestation_uri: signed=true requires an attestation URI")
        verified_at = str(provenance.get("verified_at") or "")
        try:
            from datetime import datetime as _dt
            parsed_verified = _dt.fromisoformat(verified_at.replace("Z", "+00:00"))
            if parsed_verified.tzinfo is None or parsed_verified > utcnow():
                raise ValueError
        except ValueError:
            errors.append("$.provenance.verified_at: must be a past timezone-aware timestamp")
    if provenance.get("sbom_available") is True and not str(
        provenance.get("sbom_uri") or ""
    ).strip():
        errors.append("$.provenance.sbom_uri: sbom_available=true requires an SBOM URI")
    if risk in {"high", "critical"}:
        if provenance.get("signed") is not True:
            errors.append("$.provenance.signed: high/critical risk requires a signed artifact")
        if provenance.get("sbom_available") is not True:
            errors.append("$.provenance.sbom_available: high/critical risk requires an SBOM")
        if not source.get("digest") or source.get("digest") != provenance.get("artifact_digest"):
            errors.append("$.provenance.artifact_digest: high/critical risk must pin the source digest")
        builder = str(provenance.get("builder") or "").strip()
        if not builder or builder in {
            str(data.get("publisher") or ""), str(data.get("owner") or "")
        }:
            errors.append(
                "$.provenance.builder: high/critical risk requires a builder "
                "distinct from publisher/owner (self-attestation is rejected)"
            )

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
        interpreters = {
            "python", "python3", "node", "nodejs", "ruby", "perl", "php",
            "lua", "deno", "bun", "osascript", "groovy", "julia", "rscript",
        }
        base_executable = re.sub(r"\d+(\.\d+)?$", "", executable)
        inline_flags = {"-c", "--command", "-e", "--eval", "-r", "--execute", "-m"}
        if base_executable in interpreters and any(
            part in inline_flags or part.startswith(("--eval=", "-c"))
            for part in command[1:]
        ):
            errors.append(
                "$.connection.entrypoint.command: interpreter inline execution is rejected"
            )
        if any(part in {"-c", "--command"} for part in command[1:]):
            errors.append("$.connection.entrypoint.command: inline command execution is rejected")
        if executable in {"env", "xargs", "sudo", "doas", "busybox", "nohup", "setsid"}:
            errors.append(
                f"$.connection.entrypoint.command: launcher {executable!r} is rejected"
            )
        if _path_is_sensitive(command[0]):
            errors.append("$.connection.entrypoint.command: sensitive executable path is rejected")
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
        host_error = _allowed_host_error(host)
        if host_error:
            errors.append(f"$.runtime.network.allowed_hosts: {host_error}")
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
    if any(not ref.startswith("secret://") for ref in runtime_refs | auth_refs):
        errors.append("$.runtime.secrets.secret_refs: refs must use secret://")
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
        # Resource binding (R7/R18/T10): every operation, reads
        # included, must declare resource_template -- the concrete
        # template the kernel derives its resource from, or explicit
        # "none" for a read with no resource (caller then sends no
        # resource).  validate-manifest refuses its absence.
        # effect_class must agree with side_effect.
        resource_template = str(operation.get("resource_template") or "")
        effect_class = str(operation.get("effect_class") or "")
        if not resource_template.strip():
            errors.append(
                f"$.operations[{index}].resource_template: every "
                "operation requires a resource_template (concrete, "
                "or explicit 'none' for a read with no resource)")
        if resource_template.strip() == "none" \
                and side_effect and side_effect != "read_only":
            errors.append(
                f"$.operations[{index}].resource_template: 'none' "
                "is only for read_only operations; writes require "
                "a concrete resource_template")
        if resource_template and ("*" in resource_template
                                  or "\\" in resource_template
                                  or ".." in resource_template.split("/")):
            errors.append(
                f"$.operations[{index}].resource_template: must derive "
                "a concrete resource (no *, .. or backslash)")
        if effect_class:
            if effect_class not in {
                    "read", "idempotent_keyed", "non_idempotent",
                    "compensable", "irreversible", "physical"}:
                errors.append(
                    f"$.operations[{index}].effect_class: unknown "
                    f"effect_class {effect_class!r}")
            elif (effect_class == "read") != (side_effect == "read_only"):
                errors.append(
                    f"$.operations[{index}].effect_class: "
                    f"effect_class={effect_class!r} contradicts "
                    f"side_effect={side_effect!r}")
            elif effect_class == "physical" \
                    and not operation.get("safety_envelope"):
                errors.append(
                    f"$.operations[{index}].safety_envelope: physical "
                    "operations require a safety_envelope")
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
            scope_text = str(scope).strip().lower()
            scope_parts = re.split(r"[:/._-]+", scope_text)
            if (
                not scope_text
                or "*" in scope_text
                or scope_text in {"all", "full", "full_access", "owner", "superuser", "god"}
                or any(part in {"admin", "administrator", "root", "superuser", "wildcard", "owner"}
                       for part in scope_parts)
            ):
                errors.append(
                    f"$.operations[{index}].permissions.scopes: wildcard/admin scope {scope!r} is rejected"
                )
        for resource in _as_list(permissions.get("resources")):
            resource_map = _as_dict(resource)
            selector = str(resource_map.get("selector_pattern") or "")
            access = str(resource_map.get("access") or "")
            if selector in {"*", "**", "/", "/*", "/**", ""} or selector.endswith("/**") and selector.count("/") <= 1:
                errors.append(
                    f"$.operations[{index}].permissions.resources: wildcard resource selector is rejected"
                )
            if selector and _path_is_sensitive(selector.rstrip("*").rstrip("/") or "/"):
                errors.append(
                    f"$.operations[{index}].permissions.resources: sensitive resource selector {selector!r} is rejected"
                )
            if access in {"admin", "superuser", "full", "owner", "*"}:
                errors.append(
                    f"$.operations[{index}].permissions.resources: admin resource access is rejected"
                )
            if access in {"write", "delete", "execute"} and side_effect == "read_only":
                errors.append(
                    f"$.operations[{index}].permissions.resources: read_only operation may not request {access} access"
                )
        data_classes = {str(item).strip().lower() for item in _as_list(permissions.get("data_classes"))}
        if data_classes & {"credentials", "credential", "secrets", "secret",
                           "passwords", "tokens", "private_keys", "api_keys"}:
            errors.append(
                f"$.operations[{index}].permissions.data_classes: credential/secret data is rejected for every side effect, including read_only"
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
            # Preserve every manifest security constraint; see
            # PolicyEngine for enforcement (policy_based writes and
            # dual-human operations must not degrade to no approval).
            approval_mode=str(item.get("approval") or "none"),
            dual_approval_required=(
                str(item.get("approval") or "") == "dual_human_required"
                or str(item.get("side_effect") or "") in {"destructive", "financial"}
            ),
            manifest_side_effect=str(item.get("side_effect") or ""),
            resource_patterns=tuple(
                str(resource.get("selector_pattern"))
                for resource in _as_list(_as_dict(item.get("permissions")).get("resources"))
                if isinstance(resource, dict) and resource.get("selector_pattern")
            ),
            data_classes=tuple(
                str(value)
                for value in _as_list(_as_dict(item.get("permissions")).get("data_classes"))
            ),
            resource_template=str(item.get("resource_template") or ""),
            effect_class=str(item.get("effect_class") or ""),
            outcome_probe=str(item.get("outcome_probe") or ""),
            input_schema=item.get("input_schema")
            if isinstance(item.get("input_schema"), dict) else None,
            output_schema=item.get("output_schema")
            if isinstance(item.get("output_schema"), dict) else None,
            safety_envelope=item.get("safety_envelope")
            if isinstance(item.get("safety_envelope"), dict) else {},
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
                    _via_inbox_gate=True,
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


def _manifest_requires_dual(manifest: dict[str, Any]) -> bool:
    return any(
        str(_as_dict(op).get("approval") or "") == "dual_human_required"
        or str(_as_dict(op).get("side_effect") or "") in {"destructive", "financial"}
        for op in _as_list(manifest.get("operations"))
    )


# -- separation of duties (P7) -------------------------------------------
_SOD_PATH = Path(__file__).resolve().parent / "data" / "policy" / "sod.json"
_SOD_STAGES = ("inspect", "test", "approve", "enable", "reject")
# Floor enforced in code: sod.json may tighten, never weaken, these.
_SOD_FLOOR: dict[str, dict[str, Any]] = {
    "inspect": {"must_differ_from": {"submitter", "owner", "component"}},
    "test": {"must_differ_from": {"submitter", "owner", "component"}},
    "approve": {
        "must_differ_from": {"submitter", "owner", "component", "inspector"},
        "allowed_kinds": {"human", "user"},
    },
    "enable": {"must_differ_from": {"submitter"}},
    "reject": {"must_differ_from": {"component"}},
}
_SOD_HIGH_RISK_CLASSES = frozenset({"high", "critical"})


def load_sod_policy(path: Path | None = None) -> dict[str, Any]:
    """Load and validate the SoD matrix; fail closed on any weakening.

    The matrix is data an operator may tighten (fewer kinds, more
    separations).  It cannot switch off signed envelopes, human
    approval, or the floor separations in ``_SOD_FLOOR``.
    """
    source = path or _SOD_PATH
    try:
        policy = strict_json_loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValidationError(
            f"separation-of-duties policy unreadable ({source}): {exc}"
        ) from exc
    return _validate_sod_policy(policy)


def _validate_sod_policy(policy: Any) -> dict[str, Any]:
    if not isinstance(policy, dict) or policy.get("kind") != (
        "uao-separation-of-duties"
    ) or policy.get("version") != 1:
        raise ValidationError("separation-of-duties policy kind/version invalid")
    stages = policy.get("stages")
    if not isinstance(stages, dict) or set(stages) != set(_SOD_STAGES):
        raise ValidationError(
            "separation-of-duties policy must define exactly the stages "
            + ", ".join(_SOD_STAGES)
        )
    for stage in _SOD_STAGES:
        rule = stages[stage]
        if not isinstance(rule, dict):
            raise ValidationError(f"sod stage {stage}: rule must be an object")
        if rule.get("signed_envelope") is not True:
            raise ValidationError(
                f"sod stage {stage}: signed_envelope cannot be disabled"
            )
        if rule.get("purpose") != f"inbox_{stage}":
            raise ValidationError(
                f"sod stage {stage}: purpose must be inbox_{stage}"
            )
        kinds = rule.get("allowed_kinds")
        if not isinstance(kinds, list) or not kinds or not all(
            isinstance(k, str) for k in kinds
        ):
            raise ValidationError(f"sod stage {stage}: allowed_kinds invalid")
        floor_kinds = _SOD_FLOOR[stage].get("allowed_kinds")
        if floor_kinds is not None and not set(kinds) <= floor_kinds:
            raise ValidationError(
                f"sod stage {stage}: allowed_kinds may not widen beyond "
                f"{sorted(floor_kinds)}"
            )
        differ = rule.get("must_differ_from")
        if not isinstance(differ, list) or not _SOD_FLOOR[stage][
            "must_differ_from"
        ] <= set(differ):
            raise ValidationError(
                f"sod stage {stage}: must_differ_from may not drop the "
                f"floor {sorted(_SOD_FLOOR[stage]['must_differ_from'])}"
            )
    approve_high = _as_dict(stages["approve"].get("high_risk"))
    if (
        stages["approve"].get("human_required") is not True
        or approve_high.get("approvers_required") != 2
        or approve_high.get("distinct_approvers") is not True
        or not _SOD_HIGH_RISK_CLASSES <= set(
            approve_high.get("risk_classes") or []
        )
    ):
        raise ValidationError(
            "sod approve: human_required and two distinct approvers for "
            "high/critical risk cannot be weakened"
        )
    return policy


def sign_inbox_envelope(
    keyring: Any, signer: Identity, component: Component, stage: str,
    *, ttl_seconds: int = 300,
) -> dict[str, Any]:
    """Sign a gate envelope binding component/version/digest/stage."""
    if stage not in _SOD_STAGES:
        raise ValidationError(f"unknown inbox stage: {stage}")
    return keyring.sign(
        signer=signer,
        purpose=f"inbox_{stage}",
        payload={
            "component_id": component.id,
            "version": component.version,
            "manifest_digest": component.manifest_digest,
            "stage": stage,
        },
        ttl_seconds=ttl_seconds,
    )


@dataclass(frozen=True)
class _SignedActor:
    identity_id: str
    kind: str
    envelope: dict[str, Any]
    controller: str = ""


def _stage_actor_ids(component: Component, target: str) -> list[str]:
    return [
        person
        for event in component.lifecycle_events
        if event.get("to") == target
        for person in str(event.get("actor", "")).split(",")
        if person
    ]


class InboxPipeline:
    """Ordered inspection/test/approval/enablement gates over a registry.

    The registry may be durable (SQLite-backed) or in-memory.  Every gate
    revalidates the stored manifest, so a tampered or stale record cannot
    ride an earlier pass.  No gate executes incoming code: the test gate is
    a static contract test over schemas, limits, and cross-references.
    """

    def __init__(
        self,
        registry: CapabilityRegistry,
        keyring: Any | None = None,
        *,
        sod_policy: dict[str, Any] | None = None,
    ) -> None:
        self.registry = registry
        # IdentityKeyring (vault.py): verifies gate envelopes against
        # the key registry.  Without it every gate fails closed --
        # scan/status still work, transitions do not.
        self.keyring = keyring
        # A caller-supplied matrix gets the same floor checks as the
        # packaged sod.json; neither may weaken the code floor.
        self.sod = (
            _validate_sod_policy(sod_policy)
            if sod_policy is not None else load_sod_policy()
        )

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

    # -- signed gate actors (P7) ----------------------------------------
    def _resolve_signed_actor(
        self,
        component: Component,
        stage: str,
        actor: str | Identity | dict[str, Any] | None,
        envelope: dict[str, Any] | None,
    ) -> _SignedActor:
        """Verify (without consuming the nonce yet) a gate envelope.

        Bare names and self-asserted Identity objects are refused:
        the signer is whoever the key registry says signed, of the
        kind the registry recorded -- never a typed string.
        """
        rule = self.sod["stages"][stage]
        role = str(rule.get("role") or stage)
        if envelope is None and isinstance(actor, dict):
            envelope, actor = actor, None
        if envelope is None:
            raise ValidationError(
                f"{role} requires a signed envelope (inbox_{stage}); "
                "a bare name or self-asserted identity is not accepted "
                "-- وقّع الظرف بمفتاحك المسجّل"
            )
        if self.keyring is None:
            raise ValidationError(
                f"{role} envelope cannot be verified: this pipeline has "
                "no identity keyring configured; refusing the gate"
            )
        if not isinstance(envelope, dict):
            raise ValidationError(f"{role} envelope must be an object")
        try:
            verified = self.keyring.verify(
                envelope, purpose=str(rule["purpose"]), consume_nonce=False
            ) if not hasattr(self.keyring, "records") else None
            if verified is None:
                # PrincipalRegistry: unknown signer is refused before
                # the nonce is touched (R9).
                record, payload = self.keyring.verify(
                    envelope, purpose=str(rule["purpose"]),
                    consume_nonce=False)
                controller = record.controller
            else:
                payload = verified
                controller = ""
        except IdentityError as exc:
            raise ValidationError(
                f"{role} signed envelope rejected: {exc}"
            ) from exc
        expected = {
            "component_id": component.id,
            "version": component.version,
            "manifest_digest": component.manifest_digest,
            "stage": stage,
        }
        for field_name, value in expected.items():
            if payload.get(field_name) != value:
                raise ValidationError(
                    f"{role} envelope does not bind this transition: "
                    f"payload {field_name}={payload.get(field_name)!r} "
                    f"!= {value!r}"
                )
        signer_id = str(envelope.get("signer_id") or "")
        signer_kind = str(envelope.get("signer_kind") or "")
        if signer_kind not in set(rule.get("allowed_kinds") or []):
            raise ValidationError(
                f"{role} must be one of "
                f"{sorted(rule.get('allowed_kinds') or [])}, not "
                f"{signer_kind!r} (kind comes from the key registry)"
            )
        # T8: when the signer is a registered principal, the stage
        # role must be a role they were enrolled with (quorum- or
        # single-operator-enrolled).  Enrolling without the
        # sensitive role and then acting in it is refused; a plain
        # keyring (simulated/dev seam) has no registry to check.
        if hasattr(self.keyring, "records"):
            record = self.keyring.records.get(signer_id)
            if record is not None:
                allowed_roles = (
                    {"approver", "admin", "owner"}
                    if stage == "reject" else {role})
                if not (allowed_roles & set(record.roles)):
                    raise ValidationError(
                        f"{role} signer {signer_id!r} does not hold "
                        f"the {role} role (enrolled roles: "
                        f"{sorted(record.roles)}); sensitive roles "
                        "are enrolled by quorum or declared "
                        "single_operator only")
        if actor is not None:
            claimed = actor.id if isinstance(actor, Identity) else str(actor)
            if claimed.strip() != signer_id:
                raise ValidationError(
                    f"{role} actor {claimed!r} does not match envelope "
                    f"signer {signer_id!r}"
                )
            if isinstance(actor, Identity) and actor.kind != signer_kind:
                raise ValidationError(
                    f"{role} identity kind {actor.kind!r} does not match "
                    f"the registered signer kind {signer_kind!r}"
                )
        return _SignedActor(signer_id, signer_kind, envelope, controller)

    def _check_sod(
        self, component: Component, stage: str, signed: _SignedActor,
        *, high_risk: bool = False,
    ) -> None:
        rule = self.sod["stages"][stage]
        differ = set(rule.get("must_differ_from") or [])
        if high_risk:
            differ |= set(
                _as_dict(rule.get("high_risk")).get("must_differ_from") or []
            )
        parties = {
            "submitter": {component.submitted_by},
            "owner": {component.owner},
            "component": {component.id},
            "inspector": set(_stage_actor_ids(component, "INSPECTED")),
            "tester": set(_stage_actor_ids(component, "TESTED")),
            "approvers": set(_stage_actor_ids(component, "APPROVED")),
        }
        for party in sorted(differ):
            if signed.identity_id in parties.get(party, set()):
                raise ValidationError(
                    f"separation of duties: {stage} signer "
                    f"{signed.identity_id!r} must differ from the {party}"
                )
            # Enrollment roots, not controller names (T8): a signer
            # one sole admin enrolled is not independent of another
            # person that same sole admin enrolled, whatever
            # controller names were written.  In a declared
            # single_operator deployment the approval is labelled
            # instead (see status()); independence is never faked.
            if self._independence() in {
                    "quorum_declared", "quorum_os_separated"} \
                    and hasattr(self.keyring, "roots_independent"):
                for other_id in parties.get(party, set()):
                    if other_id in self.keyring.records and \
                            not self.keyring.roots_independent(
                                signed.identity_id, other_id):
                        raise ValidationError(
                            f"separation of duties: {stage} signer "
                            f"{signed.identity_id!r} shares an "
                            f"enrollment root with the {party}; "
                            "independent (quorum-enrolled or "
                            "founding) principals required")

    def _is_high_risk(self, component: Component) -> bool:
        risk = str(component.manifest.get("risk_class") or "")
        return risk in _SOD_HIGH_RISK_CLASSES or _manifest_requires_dual(
            component.manifest
        )

    def _consume_envelopes(
        self, stage: str, signed_actors: list[_SignedActor]
    ) -> None:
        """Consume nonces only after every gate check has passed, so a
        refused transition does not burn a signer's envelope."""
        purpose = str(self.sod["stages"][stage]["purpose"])
        for signed in signed_actors:
            try:
                self.keyring.verify(
                    signed.envelope, purpose=purpose, consume_nonce=True
                )
            except IdentityError as exc:
                raise ValidationError(
                    f"{stage} signed envelope rejected: {exc}"
                ) from exc

    def _record_envelopes(
        self, component: Component, stage: str,
        signed_actors: list[_SignedActor],
    ) -> Component:
        """Store the full envelope(s) in the lifecycle record.

        Lifecycle event values are strings (storage contract), so the
        envelope is kept as canonical JSON text -- byte-for-byte
        re-verifiable later with the keyring.
        """
        if not component.lifecycle_events:
            return component
        event = component.lifecycle_events[-1]
        event["stage"] = stage
        event["approval_independence"] = self._independence()
        event["signer_id"] = ",".join(
            signed.identity_id for signed in signed_actors
        )
        event["envelope_json"] = canonical_json(signed_actors[0].envelope)
        if len(signed_actors) > 1:
            event["second_envelope_json"] = canonical_json(
                signed_actors[1].envelope
            )
        store = getattr(self.registry, "_store", None)
        if store is not None:
            # The transition already persisted once; persist again so
            # the envelope record is durable, not memory-only.
            store.save_component(component)
        return component

    def _revalidate(self, component: Component) -> None:
        errors = validate_manifest(component.manifest)
        if digest(component.manifest) != component.manifest_digest:
            errors.append("stored manifest digest does not match the registered digest")
        # Bind the stored component/operations to the manifest at every
        # gate: weakening an operation in the registry (side effect,
        # approval mode, dual flag, scopes, resources) must not ride
        # an earlier manifest pass.
        manifest = component.manifest
        expected_identity = {
            "id": str(manifest.get("capability_id") or ""),
            "kind": str(manifest.get("kind") or ""),
            "name": str(manifest.get("name") or ""),
            "version": str(manifest.get("version") or ""),
            "provider_id": str(manifest.get("publisher") or "inbox"),
            "owner": str(manifest.get("owner") or "unassigned"),
        }
        actual_identity = {
            "id": component.id, "kind": component.kind.value,
            "name": component.name, "version": component.version,
            "provider_id": component.provider_id, "owner": component.owner,
        }
        if actual_identity != expected_identity:
            errors.append("stored component identity does not match its manifest")
        manifest_ops = {
            str(_as_dict(op).get("operation_id") or ""): _as_dict(op)
            for op in _as_list(manifest.get("operations"))
        }
        if set(manifest_ops) != {op.id for op in component.operations}:
            errors.append("stored operations do not match manifest operations")
        for operation in component.operations:
            raw = manifest_ops.get(operation.id)
            if raw is None:
                continue
            permissions = _as_dict(raw.get("permissions"))
            expected = {
                "side_effect": _SIDE_EFFECT_MAP.get(str(raw.get("side_effect") or "")),
                "approval_mode": str(raw.get("approval") or "none"),
                "dual": (
                    str(raw.get("approval") or "") == "dual_human_required"
                    or str(raw.get("side_effect") or "") in {"destructive", "financial"}
                ),
                "manifest_side_effect": str(raw.get("side_effect") or ""),
                "scopes": frozenset(str(x) for x in _as_list(permissions.get("scopes"))),
                "resources": tuple(
                    str(r.get("selector_pattern"))
                    for r in _as_list(permissions.get("resources"))
                    if isinstance(r, dict) and r.get("selector_pattern")
                ),
                "data_classes": tuple(str(x) for x in _as_list(permissions.get("data_classes"))),
                "resource_template": str(raw.get("resource_template") or ""),
            }
            actual = {
                "side_effect": operation.side_effect,
                "approval_mode": operation.approval_mode,
                "dual": operation.dual_approval_required,
                "manifest_side_effect": operation.manifest_side_effect,
                "scopes": operation.required_scopes,
                "resources": operation.resource_patterns,
                "data_classes": operation.data_classes,
                "resource_template": operation.resource_template,
            }
            if actual != expected:
                errors.append(
                    f"stored operation {operation.id} security fields "
                    "do not match its manifest"
                )
        if errors:
            raise ValidationError(
                f"manifest for {component.id}@{component.version} failed revalidation: "
                + "; ".join(errors)
            )

    def _advance(
        self,
        component: Component,
        *,
        expected: LifecycleState,
        target: LifecycleState,
        reason: str,
        stage: str,
        signed_actors: list[_SignedActor],
    ) -> Component:
        if component.state is not expected:
            raise LifecycleError(
                f"{component.id}@{component.version} is {component.state.value}; "
                f"{target.value} requires {expected.value} first (no stage skipping)"
            )
        self._revalidate(component)
        # All checks passed: only now burn the envelope nonce(s).
        self._consume_envelopes(stage, signed_actors)
        advanced = self.registry.transition(
            component.id, target,
            actor=",".join(s.identity_id for s in signed_actors),
            reason=reason,
            version=component.version, _via_inbox_gate=True,
        )
        return self._record_envelopes(advanced, stage, signed_actors)

    def inspect(
        self, component_id: str, *,
        actor: str | Identity | dict[str, Any] | None = None,
        envelope: dict[str, Any] | None = None,
        version: str | None = None,
    ) -> Component:
        component = self._component(component_id, version)
        signed = self._resolve_signed_actor(
            component, "inspect", actor, envelope
        )
        self._check_sod(component, "inspect", signed)
        return self._advance(
            component,
            expected=LifecycleState.QUARANTINED,
            target=LifecycleState.INSPECTED,
            reason="full contract and semantic inspection passed",
            stage="inspect",
            signed_actors=[signed],
        )

    def contract_test(
        self, component_id: str, *,
        actor: str | Identity | dict[str, Any] | None = None,
        envelope: dict[str, Any] | None = None,
        version: str | None = None,
    ) -> Component:
        component = self._component(component_id, version)
        signed = self._resolve_signed_actor(
            component, "test", actor, envelope
        )
        self._check_sod(component, "test", signed)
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
        return self._advance(
            component,
            expected=LifecycleState.INSPECTED,
            target=LifecycleState.TESTED,
            reason="static contract test passed; no incoming code executed",
            stage="test",
            signed_actors=[signed],
        )

    # Friendly alias; ``test`` reads naturally at call sites.
    test = contract_test

    def approve(
        self, component_id: str, *,
        approver: str | Identity | dict[str, Any] | None = None,
        envelope: dict[str, Any] | None = None,
        second_approver: str | Identity | dict[str, Any] | None = None,
        second_envelope: dict[str, Any] | None = None,
        version: str | None = None,
    ) -> Component:
        component = self._component(component_id, version)
        high_risk = self._is_high_risk(component)
        first = self._resolve_signed_actor(
            component, "approve", approver, envelope
        )
        signed_actors = [first]
        if second_approver is not None or second_envelope is not None:
            second = self._resolve_signed_actor(
                component, "approve", second_approver, second_envelope
            )
            if second.identity_id == first.identity_id:
                raise ValidationError(
                    "second approver must be a different signer than "
                    "the approver"
                )
            signed_actors.append(second)
        elif high_risk:
            raise ValidationError(
                "high-risk/dual-human approval requires two distinct "
                "signed human approvers"
            )
        for signed in signed_actors:
            # Human kind is enforced by the sod allowed_kinds; the
            # separation floor covers submitter/owner/component and
            # the inspector.
            self._check_sod(component, "approve", signed, high_risk=high_risk)
        return self._advance(
            component,
            expected=LifecycleState.TESTED,
            target=LifecycleState.APPROVED,
            reason=(
                "dual-human approved after inspection and contract test"
                if high_risk else
                "approved after inspection and contract test"
            ),
            stage="approve",
            signed_actors=signed_actors,
        )

    def enable(
        self, component_id: str, *,
        actor: str | Identity | dict[str, Any] | None = None,
        envelope: dict[str, Any] | None = None,
        version: str | None = None,
    ) -> Component:
        component = self._component(component_id, version)
        signed = self._resolve_signed_actor(
            component, "enable", actor, envelope
        )
        # Normal risk: the enabler may be the approver, never the
        # submitter.  High risk/dual: also not an approver, owner, or
        # the capability itself (sod.json enable.high_risk).
        self._check_sod(
            component, "enable", signed,
            high_risk=self._is_high_risk(component),
        )
        return self._advance(
            component,
            expected=LifecycleState.APPROVED,
            target=LifecycleState.ENABLED,
            reason="enabled as a separate step after approval",
            stage="enable",
            signed_actors=[signed],
        )

    def reject(
        self,
        component_id: str,
        *,
        actor: str | Identity | dict[str, Any] | None = None,
        envelope: dict[str, Any] | None = None,
        reason: str,
        version: str | None = None,
    ) -> Component:
        if not str(reason or "").strip():
            raise ValidationError("a rejection reason is required")
        component = self._component(component_id, version)
        signed = self._resolve_signed_actor(
            component, "reject", actor, envelope
        )
        self._check_sod(component, "reject", signed)
        self._revalidate(component)
        self._consume_envelopes("reject", [signed])
        rejected = self.registry.transition(
            component.id,
            LifecycleState.REJECTED,
            actor=signed.identity_id,
            reason=reason.strip(),
            version=component.version,
            _via_inbox_gate=True,
        )
        return self._record_envelopes(rejected, "reject", [signed])

    def _independence(self) -> str:
        # U4 grade at gate/status time.  A plain keyring (or
        # none) is the labelled simulated/dev seam; the kernel
        # pipeline always carries the principal registry.
        if hasattr(self.keyring, "approval_independence"):
            return str(self.keyring.approval_independence())
        return "simulated"

    def _sod_warning_ar(self) -> str | None:
        if hasattr(self.keyring, "sod_warning_ar"):
            return self.keyring.sod_warning_ar()
        return None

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
                    "approval_independence": self._independence(),
                }
            )
        return {
            "components": items, "count": len(items),
            "approval_independence": self._independence(),
            "sod_warning_ar": self._sod_warning_ar(),
        }
