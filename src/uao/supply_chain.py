"""Local supply-chain evidence: SBOM, license policy, file manifests,
offline vulnerability matching, and a quarantine decision.

Everything here is standard-library only and performs **no network access**:
vulnerability data is supplied by the caller as local JSON, licenses are
evaluated against a local policy, and file integrity is SHA-256 plus a local
HMAC-SHA256 manifest signature (symmetric key -- not a public-key signature,
not KMS/HSM, not Sigstore).  Inputs are plain dicts as produced by
``uao.discovery`` (``sbom_components``) or capability manifests, so this
module integrates without importing discovery internals.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

from .audit_anchor import key_fingerprint, load_hmac_key
from .canonical import canonical_json, digest, scrub_text, strict_json_loads
from .errors import UAOError

MANIFEST_KIND = "uao-file-manifest"
MAX_VULN_FILE_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "node_modules",
    ".mypy_cache", ".pytest_cache", ".tox", "dist", "build", ".next", "target",
}
_SEVERITY_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_ECOSYSTEM_ALIASES = {
    "python": "pypi", "pip": "pypi", "pypi": "pypi",
    "node": "npm", "nodejs": "npm", "npm": "npm", "javascript": "npm",
    "go": "golang", "golang": "golang", "rust": "cargo", "cargo": "cargo",
    "java": "maven", "maven": "maven", "ruby": "gem", "gem": "gem",
}
_LICENSE_ALIASES = {
    "mit": "MIT", "apache-2.0": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0", "bsd": "BSD",
    "bsd-2-clause": "BSD-2-Clause", "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC", "mpl-2.0": "MPL-2.0", "gpl-2.0": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only", "gplv2": "GPL-2.0-only", "gplv3": "GPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only", "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only", "unlicense": "Unlicense",
    "cc0-1.0": "CC0-1.0", "epl-2.0": "EPL-2.0", "zlib": "Zlib",
    "python-2.0": "Python-2.0", "0bsd": "0BSD",
}
_UNKNOWN_LICENSES = {
    "", "unknown", "noassertion", "none", "proprietary", "unlicensed",
    "see license", "see-license", "custom", "other",
}
_COPYLEFT_PREFIXES = ("GPL-", "AGPL-", "LGPL-", "EUPL-", "CC-BY-SA", "OSL-")


class SupplyChainError(UAOError):
    """Supply-chain input was invalid or refused (fail closed)."""


def _now_iso(now: datetime | None = None) -> str:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_file(path: str | Path) -> str:
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return "sha256:" + hasher.hexdigest()


def _clean_text(value: Any, limit: int = 200) -> str:
    text = scrub_text(str(value or "").strip())
    text = re.sub(r"(?i)(https?://)[^/@\s]+@", r"\1", text)
    text = re.sub(
        r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|token|cookie|session)\b\s*[:=]\s*[^\s'\",;]{4,}",
        r"\1=[redacted]", text,
    )
    return text[:limit]

_KNOWN_SPDX = frozenset(_LICENSE_ALIASES.values()) | {
    "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "LGPL-2.1-only",
    "LGPL-3.0-only", "MPL-2.0", "EPL-1.0", "EPL-2.0", "CC0-1.0",
    "Unlicense", "Zlib", "Python-2.0", "0BSD", "BSD", "MIT", "Apache-2.0",
    "BSD-2-Clause", "BSD-3-Clause", "ISC", "EUPL-1.2", "OSL-3.0",
    "CC-BY-4.0", "CC-BY-SA-4.0", "Artistic-2.0", "BSL-1.0",
}


def _sbom_license(expression: str) -> str:
    """License safe to emit as SPDX id/expression; invented ids -> NOASSERTION."""
    if expression == "NOASSERTION":
        return expression
    tokens = [t for t in re.findall(r"[A-Za-z0-9.+-]+", expression)
              if t not in {"AND", "OR", "WITH"}]
    if not tokens or any(t not in _KNOWN_SPDX for t in tokens):
        return "NOASSERTION"
    return expression


def _normalise_ecosystem(value: Any) -> str:
    eco = str(value or "").strip().lower()
    return _ECOSYSTEM_ALIASES.get(eco, eco or "generic")


def _normalise_name_key(name: str, ecosystem: str) -> str:
    lowered = name.strip().lower()
    if ecosystem == "pypi":
        lowered = re.sub(r"[-_.]+", "-", lowered)
    return lowered


def normalise_license(value: Any) -> str:
    """Normalise a license value to an SPDX id/expression or NOASSERTION."""
    if isinstance(value, dict):
        value = (
            value.get("spdx_id") or value.get("id") or value.get("expression")
            or value.get("text") or value.get("name") or ""
        )
    if isinstance(value, (list, tuple)):
        parts = [normalise_license(item) for item in value]
        parts = [p for p in parts if p != "NOASSERTION"]
        return " AND ".join(parts) if parts else "NOASSERTION"
    text = str(value or "").strip()
    if text.lower() in _UNKNOWN_LICENSES:
        return "NOASSERTION"
    alias = _LICENSE_ALIASES.get(text.lower())
    if alias:
        return alias
    if re.search(r"\b(AND|OR|WITH)\b", text) or "(" in text:
        # Normalise each license token inside an expression, keep operators.
        def _sub(match: re.Match[str]) -> str:
            token = match.group(0)
            if token in {"AND", "OR", "WITH"}:
                return token
            return _LICENSE_ALIASES.get(token.lower(), token)
        return re.sub(r"[A-Za-z0-9.+-]+", _sub, text)
    return text


def _valid_sha256(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:"):]
    return text if re.fullmatch(r"[0-9a-f]{64}", text) else None


def _component_files(
    raw: dict[str, Any], base_dir: Path | None
) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    raw_files = raw.get("files") or raw.get("artifacts") or []
    if isinstance(raw_files, (str, Path)):
        raw_files = [raw_files]
    if len(raw_files) > 1000:
        raise SupplyChainError("component file count exceeds limit 1000")
    for entry in raw_files:
        if isinstance(entry, dict):
            rel = _clean_text(entry.get("path") or entry.get("name"), 500)
            declared = _valid_sha256(entry.get("sha256") or entry.get("hash"))
            size = entry.get("size") or entry.get("bytes")
        else:
            rel, declared, size = _clean_text(entry, 500), None, None
        if not rel:
            continue
        record: dict[str, Any] = {"path": rel}
        if base_dir is not None and not Path(rel).is_absolute():
            candidate = (base_dir / rel)
            # Refuse to hash through symlinks or outside the base directory.
            try:
                resolved = candidate.resolve()
                resolved.relative_to(base_dir.resolve())
            except (OSError, ValueError) as exc:
                raise SupplyChainError(f"component file escapes base_dir: {rel}") from exc
            if candidate.is_symlink():
                raise SupplyChainError(f"component file is a symlink; refusing: {rel}")
            if candidate.is_file():
                actual = sha256_file(candidate).split(":", 1)[1]
                if declared and declared != actual:
                    raise SupplyChainError(
                        f"declared sha256 mismatch for {rel}: declared={declared} actual={actual}"
                    )
                declared = actual
                size = candidate.stat().st_size
        if declared:
            record["sha256"] = declared
        if isinstance(size, int) and size >= 0:
            record["size"] = size
        files.append(record)
    # A bare component-level hash applies to the component artifact itself.
    hashes_map = raw.get("hashes") if isinstance(raw.get("hashes"), dict) else {}
    top = _valid_sha256(
        raw.get("sha256") or raw.get("artifact_digest") or raw.get("digest")
        or hashes_map.get("sha256")
    )
    if top and not any(f.get("sha256") == top for f in files):
        files.append({"path": "", "sha256": top})
    return sorted(files, key=lambda f: (f["path"], f.get("sha256", "")))


def normalise_component(
    raw: dict[str, Any], *, base_dir: str | Path | None = None
) -> dict[str, Any]:
    """Normalise a discovery/capability component dict into one shape."""
    if not isinstance(raw, dict):
        raise SupplyChainError("component must be a dict")
    name = _clean_text(
        raw.get("name") or raw.get("id") or raw.get("component_id"), 200
    )
    if not name:
        raise SupplyChainError("component is missing a name/id")
    ecosystem = _normalise_ecosystem(
        raw.get("ecosystem") or raw.get("type") or raw.get("kind")
    )
    version = _clean_text(raw.get("version"), 80)
    if not version:
        spec = _clean_text(raw.get("spec"), 80)
        exact = re.fullmatch(r"[=~^<>]*\s*v?(\d+\.\d+\.\d+)", spec)
        version = exact.group(1) if exact else ""
    license_expr = normalise_license(
        raw.get("license") if raw.get("license") is not None
        else raw.get("spdx_id") or raw.get("license_spdx")
    )
    purl = _clean_text(raw.get("purl"), 500)
    if not purl:
        purl = f"pkg:{ecosystem}/{quote(name.lower(), safe='@/-._')}"
        if version:
            purl += f"@{quote(version, safe='.-_')}"
    scope = _clean_text(raw.get("scope"), 40).lower()
    scope = {"runtime": "required", "required": "required"}.get(scope, "optional" if scope else "required")
    comp_type = _clean_text(raw.get("component_type") or raw.get("bom_type"), 40).lower()
    if comp_type not in {"library", "application", "framework", "operating-system",
                         "device", "firmware", "file", "archive", "container", "platform"}:
        comp_type = "library"
    return {
        "name": name,
        "version": version,
        "spec": _clean_text(raw.get("spec"), 80),
        "ecosystem": ecosystem,
        "type": comp_type,
        "license": license_expr,
        "purl": purl,
        "scope": scope,
        "source": _clean_text(raw.get("source"), 300),
        "supplier": _clean_text(raw.get("supplier") or raw.get("publisher") or raw.get("author"), 200),
        "description": _clean_text(raw.get("description"), 500),
        "copyright": _clean_text(raw.get("copyright"), 300),
        "files": _component_files(
            raw, Path(base_dir).expanduser() if base_dir else None
        ),
    }


def normalise_components(
    components: Iterable[dict[str, Any]],
    *,
    base_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Normalise, de-duplicate (merging files/licenses), and sort components."""
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    materialised = list(components)
    if len(materialised) > 10000:
        raise SupplyChainError("component count exceeds limit 10000")
    for raw in materialised:
        comp = normalise_component(raw, base_dir=base_dir)
        key = (comp["ecosystem"], _normalise_name_key(comp["name"], comp["ecosystem"]), comp["version"])
        existing = merged.get(key)
        if existing is None:
            merged[key] = comp
            continue
        if (
            existing["license"] != "NOASSERTION"
            and comp["license"] != "NOASSERTION"
            and existing["license"] != comp["license"]
        ):
            raise SupplyChainError(
                f"conflicting licenses for {comp['name']}: "
                f"{existing['license']} vs {comp['license']}"
            )
        if existing["license"] == "NOASSERTION":
            existing["license"] = comp["license"]
        known = {(f["path"], f.get("sha256")) for f in existing["files"]}
        for entry in comp["files"]:
            if (entry["path"], entry.get("sha256")) not in known:
                existing["files"].append(entry)
        existing["files"].sort(key=lambda f: (f["path"], f.get("sha256", "")))
    return sorted(
        merged.values(),
        key=lambda c: (c["ecosystem"], c["name"].lower(), c["version"]),
    )


# ---------------------------------------------------------------------------
# SBOM generation (CycloneDX 1.5 + SPDX 2.3 JSON)
# ---------------------------------------------------------------------------

def _license_tokens(expression: str) -> list[str]:
    tokens = re.findall(r"[A-Za-z0-9.+-]+", expression)
    return [t for t in tokens if t not in {"AND", "OR", "WITH"}]


def _is_expression(license_expr: str) -> bool:
    return bool(re.search(r"\b(AND|OR|WITH)\b", license_expr)) or "(" in license_expr


def _bom_ref(comp: dict[str, Any]) -> str:
    return comp["purl"]


def generate_cyclonedx(
    components: Iterable[dict[str, Any]],
    *,
    root_name: str = "uao",
    root_version: str = "0.1.0",
    root_license: str | None = None,
    base_dir: str | Path | None = None,
    serial_number: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """CycloneDX 1.5 JSON SBOM.  Unknown licenses are omitted from the
    ``licenses`` array (an invalid SPDX id would corrupt the document) and
    recorded as a ``uao:license=NOASSERTION`` property instead."""
    comps = normalise_components(components, base_dir=base_dir)
    root_license_norm = _sbom_license(normalise_license(root_license)) if root_license else "NOASSERTION"
    root: dict[str, Any] = {
        "type": "application",
        "bom-ref": f"pkg:generic/{quote(root_name.lower(), safe='-._')}@{root_version}",
        "name": _clean_text(root_name, 200),
        "version": _clean_text(root_version, 80),
    }
    if root_license_norm != "NOASSERTION":
        root["licenses"] = (
            [{"expression": root_license_norm}]
            if _is_expression(root_license_norm)
            else [{"license": {"id": root_license_norm}}]
        )
    entries: list[dict[str, Any]] = []
    for comp in comps:
        entry: dict[str, Any] = {
            "type": comp["type"],
            "bom-ref": _bom_ref(comp),
            "name": comp["name"],
            "scope": comp["scope"],
            "purl": comp["purl"],
        }
        if comp["version"]:
            entry["version"] = comp["version"]
        if comp["description"]:
            entry["description"] = comp["description"]
        if comp["supplier"]:
            entry["supplier"] = {"name": comp["supplier"]}
        if comp["copyright"]:
            entry["copyright"] = comp["copyright"]
        sbom_license = _sbom_license(comp["license"])
        if sbom_license != "NOASSERTION":
            entry["licenses"] = (
                [{"expression": sbom_license}]
                if _is_expression(sbom_license)
                else [{"license": {"id": sbom_license}}]
            )
        hashes = [
            {"alg": "SHA-256", "content": f["sha256"]}
            for f in comp["files"] if f.get("sha256")
        ]
        if hashes:
            entry["hashes"] = hashes
        properties = [
            {"name": "uao:ecosystem", "value": comp["ecosystem"]},
            {"name": "uao:license", "value": comp["license"]},
        ]
        if comp["spec"]:
            properties.append({"name": "uao:spec", "value": comp["spec"]})
        if comp["source"]:
            properties.append({"name": "uao:source", "value": comp["source"]})
        for file_entry in comp["files"]:
            if file_entry["path"]:
                properties.append({
                    "name": "uao:file",
                    "value": file_entry["path"]
                    + (f" sha256:{file_entry['sha256']}" if file_entry.get("sha256") else ""),
                })
        entry["properties"] = properties
        entries.append(entry)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _now_iso(now),
            "tools": [{
                "vendor": "UAO",
                "name": "uao-supply-chain",
                "version": "1",
            }],
            "component": root,
            "properties": [{
                "name": "uao:note_ar",
                "value": "SBOM محلي من مكونات مقدَّمة؛ لا فحص شبكي ولا ادعاء اكتمال تبعيات غير معلنة",
            }],
        },
        "components": entries,
        "dependencies": [
            {"ref": root["bom-ref"], "dependsOn": [e["bom-ref"] for e in entries]}
        ] + [{"ref": e["bom-ref"]} for e in entries],
    }


def _spdx_id(name: str, index: int) -> str:
    slug = re.sub(r"[^A-Za-z0-9.-]+", "-", name).strip("-.") or "component"
    return f"SPDXRef-Package-{slug}-{index}"


def generate_spdx(
    components: Iterable[dict[str, Any]],
    *,
    document_name: str = "uao-sbom",
    root_name: str = "uao",
    root_version: str = "0.1.0",
    root_license: str | None = None,
    namespace: str | None = None,
    base_dir: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """SPDX 2.3 JSON SBOM (tag-value fields in JSON form)."""
    comps = normalise_components(components, base_dir=base_dir)
    root_license_norm = _sbom_license(normalise_license(root_license)) if root_license else "NOASSERTION"
    doc_digest = digest({
        "name": document_name, "root": root_name, "version": root_version,
        "components": [(c["purl"], c["license"]) for c in comps],
    }).split(":", 1)[1][:16]
    packages: list[dict[str, Any]] = [{
        "name": _clean_text(root_name, 200),
        "SPDXID": "SPDXRef-Package-root",
        "versionInfo": _clean_text(root_version, 80),
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": root_license_norm,
        "licenseDeclared": root_license_norm,
        "supplier": "NOASSERTION",
    }]
    relationships = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-Package-root",
    }]
    for index, comp in enumerate(comps, start=1):
        spdx_id = _spdx_id(comp["name"], index)
        package: dict[str, Any] = {
            "name": comp["name"],
            "SPDXID": spdx_id,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": _sbom_license(comp["license"]),
            "licenseDeclared": _sbom_license(comp["license"]),
            "supplier": (
                f"Organization: {comp['supplier']}" if comp["supplier"] else "NOASSERTION"
            ),
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": comp["purl"],
            }],
            "sourceInfo": (
                f"ecosystem={comp['ecosystem']}"
                + (f"; spec={comp['spec']}" if comp["spec"] else "")
                + (f"; source={comp['source']}" if comp["source"] else "")
            ),
        }
        if comp["version"]:
            package["versionInfo"] = comp["version"]
        if comp["description"]:
            package["description"] = comp["description"]
        if comp["copyright"]:
            package["copyrightText"] = comp["copyright"]
        checksums = [
            {"algorithm": "SHA256", "checksumValue": f["sha256"]}
            for f in comp["files"] if f.get("sha256")
        ]
        if checksums:
            package["checksums"] = checksums
        packages.append(package)
        relationships.append({
            "spdxElementId": "SPDXRef-Package-root",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        })
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": _clean_text(document_name, 200),
        "documentNamespace": namespace
        or f"https://uao.local/spdx/{quote(document_name, safe='-._')}-{doc_digest}",
        "creationInfo": {
            "created": _now_iso(now),
            "creators": ["Tool: UAO-supply-chain-1"],
            "comment": "Local SBOM from supplied components; no network lookup.",
        },
        "packages": packages,
        "relationships": relationships,
        "documentDescribes": ["SPDXRef-Package-root"],
    }


def build_sbom_bundle(
    components: Iterable[dict[str, Any]],
    *,
    root_name: str = "uao",
    root_version: str = "0.1.0",
    root_license: str | None = None,
    base_dir: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Both SBOM formats plus normalised components and document digests."""
    materialised = list(components)
    cyclonedx = generate_cyclonedx(
        materialised, root_name=root_name, root_version=root_version,
        root_license=root_license, base_dir=base_dir, now=now,
    )
    spdx = generate_spdx(
        materialised, root_name=root_name, root_version=root_version,
        root_license=root_license, base_dir=base_dir, now=now,
    )
    return {
        "kind": "uao-sbom-bundle",
        "generated_at": _now_iso(now),
        "components": normalise_components(materialised, base_dir=base_dir),
        "cyclonedx": cyclonedx,
        "spdx": spdx,
        "digests": {"cyclonedx": digest(cyclonedx), "spdx": digest(spdx)},
        "note_ar": "SBOM بصيغتين من نفس المكونات؛ البصمات للملفات المعلنة فقط، ولا فحص شبكي",
    }


def write_json_document(
    document: dict[str, Any], path: str | Path, *, overwrite: bool = False
) -> dict[str, Any]:
    """Write a JSON evidence document 0600; refuse overwrite by default."""
    target = Path(path).expanduser()
    if target.is_symlink():
        raise SupplyChainError(f"refusing to write through symlink: {target}")
    if target.parent.is_symlink():
        raise SupplyChainError("refusing to write through symlinked parent")
    target.parent.mkdir(parents=True, exist_ok=True)
    content = (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(target, flags, 0o600)
    except FileExistsError as exc:
        raise SupplyChainError(f"refusing to overwrite existing file: {target}") from exc
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(content)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"path": str(target), "bytes": len(content),
            "sha256": "sha256:" + hashlib.sha256(content).hexdigest()}


# ---------------------------------------------------------------------------
# License policy
# ---------------------------------------------------------------------------

_DECISION_RANK = {"allow": 0, "review": 1, "deny": 2, "quarantine": 3}


@dataclass
class LicensePolicy:
    """Conservative local license policy.

    Defaults: MIT/Apache-2.0/BSD/ISC allowed; copyleft (GPL/AGPL/LGPL/MPL/
    EPL/...) requires review; unknown/NOASSERTION is quarantined.  Set
    ``copyleft_action="deny"`` to block copyleft outright, or name licenses
    explicitly in ``allow``/``deny``/``review`` (explicit lists win over the
    copyleft default).  An unrecognised license is never silently allowed:
    it goes to review, and unknown/NOASSERTION to quarantine.
    """

    allow: frozenset[str] = frozenset({
        "MIT", "Apache-2.0", "BSD", "BSD-2-Clause", "BSD-3-Clause", "ISC",
    })
    deny: frozenset[str] = frozenset()
    # Copyleft families (GPL/AGPL/LGPL/EUPL/CC-BY-SA) are governed by
    # copyleft_action below, not listed here, so deny-mode covers them all.
    review: frozenset[str] = frozenset({"MPL-2.0", "EPL-2.0", "EPL-1.0"})
    copyleft_action: str = "review"  # review | deny | allow
    unknown_action: str = "quarantine"  # quarantine | review | deny
    unrecognised_action: str = "review"  # review | quarantine | deny

    def __post_init__(self) -> None:
        self.allow = frozenset(normalise_license(x) for x in self.allow)
        self.deny = frozenset(normalise_license(x) for x in self.deny)
        self.review = frozenset(normalise_license(x) for x in self.review)
        for field_name, allowed in (
            ("copyleft_action", {"review", "deny", "allow"}),
            ("unknown_action", {"quarantine", "review", "deny"}),
            ("unrecognised_action", {"review", "quarantine", "deny"}),
        ):
            if getattr(self, field_name) not in allowed:
                raise SupplyChainError(
                    f"{field_name} must be one of {sorted(allowed)}"
                )
        overlap = (self.allow & self.deny) | (self.allow & self.review) | (self.deny & self.review)
        if overlap:
            raise SupplyChainError(
                f"license policy lists overlap: {sorted(overlap)}"
            )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LicensePolicy":
        if not isinstance(data, dict):
            raise SupplyChainError("license policy must be a dict")
        kwargs: dict[str, Any] = {}
        for key in ("allow", "deny", "review"):
            if key in data:
                value = data[key]
                if not isinstance(value, (list, tuple, set, frozenset)):
                    raise SupplyChainError(f"license policy {key} must be a list")
                kwargs[key] = frozenset(str(v) for v in value)
        for key in ("copyleft_action", "unknown_action", "unrecognised_action"):
            if key in data:
                kwargs[key] = str(data[key])
        unknown_keys = set(data) - set(kwargs)
        if unknown_keys:
            raise SupplyChainError(
                f"unknown license policy keys: {sorted(unknown_keys)}"
            )
        return cls(**kwargs)

    def decide_token(self, token: str) -> tuple[str, str]:
        """(decision, reason_ar) for one SPDX license id."""
        normalised = normalise_license(token)
        if normalised == "NOASSERTION":
            return self.unknown_action, "ترخيص مجهول/NOASSERTION؛ حجر حتى يُثبت الترخيص"
        if normalised in self.deny:
            return "deny", f"الترخيص {normalised} محظور صراحة في السياسة"
        if normalised in self.allow:
            return "allow", f"الترخيص {normalised} مسموح في السياسة"
        if normalised in self.review:
            return "review", f"الترخيص {normalised} يتطلب مراجعة بشرية"
        if normalised.startswith(_COPYLEFT_PREFIXES) or normalised in {
            "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only",
            "GPL-2.0-or-later", "GPL-3.0-or-later", "AGPL-3.0-or-later",
        }:
            return self.copyleft_action, (
                f"ترخيص copyleft ({normalised})؛ الإجراء المضبوط: {self.copyleft_action}"
            )
        return self.unrecognised_action, (
            f"ترخيص غير معروف للسياسة ({normalised})؛ لا يُسمح صامتًا"
        )


class _ExpressionParser:
    """Tiny SPDX expression evaluator: AND = worst, OR = best, WITH = base."""

    def __init__(self, expression: str, policy: LicensePolicy) -> None:
        self.tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+", expression)
        self.policy = policy
        self.pos = 0
        self.reasons: list[str] = []

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str | None:
        token = self._peek()
        self.pos += 1
        return token

    def parse(self) -> str:
        if not self.tokens:
            decision, reason = self.policy.decide_token("NOASSERTION")
            self.reasons.append(reason)
            return decision
        decision = self._parse_or()
        if self.pos != len(self.tokens):
            raise SupplyChainError("malformed SPDX license expression")
        return decision

    def _parse_or(self) -> str:
        decision = self._parse_and()
        while self._peek() == "OR":
            self._next()
            other = self._parse_and()
            decision = min(decision, other, key=lambda d: _DECISION_RANK[d])
        return decision

    def _parse_and(self) -> str:
        decision = self._parse_atom()
        while self._peek() == "AND":
            self._next()
            other = self._parse_atom()
            decision = max(decision, other, key=lambda d: _DECISION_RANK[d])
        return decision

    def _parse_atom(self) -> str:
        token = self._next()
        if token is None:
            raise SupplyChainError("malformed SPDX license expression")
        if token == "(":
            decision = self._parse_or()
            if self._next() != ")":
                raise SupplyChainError("unbalanced SPDX license expression")
            return decision
        if token in {"AND", "OR", "WITH", ")"}:
            raise SupplyChainError("malformed SPDX license expression")
        if self._peek() == "WITH":
            self._next()
            exception = self._next()
            if not exception or exception in {"AND", "OR", "WITH", "(", ")"}:
                raise SupplyChainError("malformed SPDX WITH exception")
            self.reasons.append(f"استثناء {exception} على {token}؛ يُقيَّم الترخيص الأساس")
        decision, reason = self.policy.decide_token(token)
        self.reasons.append(reason)
        return decision


def evaluate_license(
    license_value: Any, policy: LicensePolicy | dict[str, Any] | None = None
) -> dict[str, Any]:
    """Evaluate a license id/expression against the policy."""
    resolved = (
        policy if isinstance(policy, LicensePolicy)
        else LicensePolicy.from_dict(policy) if isinstance(policy, dict)
        else LicensePolicy()
    )
    expression = normalise_license(license_value)
    parser = _ExpressionParser(expression, resolved)
    try:
        decision = parser.parse()
        reasons = parser.reasons
    except SupplyChainError:
        decision = resolved.unknown_action
        reasons = [f"تعبير ترخيص غير قابل للتحليل ({expression})؛ حجر احترازي"]
    return {
        "license": expression,
        "decision": decision,
        "licenses": _license_tokens(expression),
        "reasons_ar": reasons,
    }


# ---------------------------------------------------------------------------
# Signed file-hash manifest
# ---------------------------------------------------------------------------

def _walk_files(
    root: Path,
    *,
    exclude_dirs: set[str],
    max_files: int,
    on_symlink: str,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    total_bytes = 0

    def _onerror(exc: OSError) -> None:
        raise SupplyChainError(f"cannot walk tree: {exc}") from exc

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_onerror):
        current = Path(dirpath)
        kept_dirs = []
        for dirname in sorted(dirnames):
            candidate = current / dirname
            if dirname in exclude_dirs:
                continue
            if candidate.is_symlink():
                if on_symlink == "error":
                    raise SupplyChainError(
                        f"symlinked directory refused: {candidate.relative_to(root)}"
                    )
                entries.append({
                    "path": candidate.relative_to(root).as_posix(),
                    "type": "symlink",
                    "target": os.readlink(candidate),
                })
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs
        for filename in sorted(filenames):
            candidate = current / filename
            rel = candidate.relative_to(root).as_posix()
            if candidate.is_symlink():
                if on_symlink == "error":
                    raise SupplyChainError(f"symlinked file refused: {rel}")
                entries.append({
                    "path": rel, "type": "symlink",
                    "target": os.readlink(candidate),
                })
                continue
            if not candidate.is_file():
                raise SupplyChainError(f"non-regular file refused: {rel}")
            info = candidate.stat()
            total_bytes += info.st_size
            if total_bytes > 4 * 1024 * 1024 * 1024:
                raise SupplyChainError("tree total bytes exceed limit")
            entries.append({
                "path": rel,
                "type": "file",
                "sha256": sha256_file(candidate).split(":", 1)[1],
                "size": info.st_size,
                "executable": bool(info.st_mode & 0o111),
            })
            if len(entries) > max_files:
                raise SupplyChainError(f"file count exceeds limit {max_files}")
    return sorted(entries, key=lambda e: e["path"])


def build_file_manifest(
    root: str | Path,
    *,
    key: bytes | None = None,
    key_file: str | Path | None = None,
    exclude_dirs: Iterable[str] | None = None,
    max_files: int = 10000,
    on_symlink: str = "error",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Hash every file under ``root`` and HMAC-sign the manifest.

    Symlinks are refused by default (``on_symlink="record"`` records the
    link target instead of following it).  Only the root's base name is
    stored, not its absolute path.
    """
    if on_symlink not in {"error", "record"}:
        raise SupplyChainError("on_symlink must be 'error' or 'record'")
    material = load_hmac_key(key, key_file=key_file)
    root_path = Path(root).expanduser()
    if root_path.is_symlink() or not root_path.is_dir():
        raise SupplyChainError(f"manifest root is not a real directory: {root_path}")
    excluded = set(exclude_dirs) if exclude_dirs is not None else set(_DEFAULT_EXCLUDE_DIRS)
    files = _walk_files(
        root_path, exclude_dirs=excluded, max_files=max_files, on_symlink=on_symlink
    )
    manifest: dict[str, Any] = {
        "kind": MANIFEST_KIND,
        "version": 1,
        "algorithm": "HMAC-SHA256",
        "created_at": _now_iso(now),
        "root_name": root_path.name,
        "exclude_dirs": sorted(excluded),
        "on_symlink": on_symlink,
        "files": files,
        "file_count": len(files),
        "total_bytes": sum(int(f.get("size") or 0) for f in files),
        "key_fingerprint": key_fingerprint(material),
        "note_ar": "بيان بصمات موقّع HMAC محلي؛ ليس توقيعًا بمفتاح عام ولا KMS",
    }
    manifest["manifest_digest"] = digest(manifest)
    manifest["signature"] = hmac.new(
        material, canonical_json(manifest).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return manifest


def load_file_manifest(
    source: dict[str, Any] | str | Path,
) -> dict[str, Any]:
    if isinstance(source, dict):
        manifest = source
    else:
        path = Path(source).expanduser()
        if path.is_symlink() or not path.is_file():
            raise SupplyChainError(f"manifest file missing or symlink: {path}")
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            raise SupplyChainError("manifest file is implausibly large; refusing")
        try:
            manifest = strict_json_loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SupplyChainError(f"manifest is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("kind") != MANIFEST_KIND:
        raise SupplyChainError("unsupported file manifest kind")
    if not isinstance(manifest.get("files"), list):
        raise SupplyChainError("file manifest has no files list")
    seen: set[str] = set()
    for entry in manifest["files"]:
        if not isinstance(entry, dict):
            raise SupplyChainError("manifest file entry is not an object")
        rel = str(entry.get("path") or "")
        parts = Path(rel).parts
        if not rel or Path(rel).is_absolute() or ".." in parts or rel in seen:
            raise SupplyChainError(f"unsafe or duplicate manifest path: {rel!r}")
        seen.add(rel)
        if entry.get("type", "file") == "file" and not _valid_sha256(entry.get("sha256")):
            raise SupplyChainError(f"manifest entry lacks a valid sha256: {rel}")
    return manifest


def verify_file_manifest(
    manifest: dict[str, Any] | str | Path,
    root: str | Path,
    *,
    key: bytes | None = None,
    key_file: str | Path | None = None,
    allow_extra: bool = False,
    max_files: int = 10000,
) -> dict[str, Any]:
    """Verify signature + every file; report modified/missing/extra.

    Adversarial manifest/tree input yields ``ok=False`` with findings; only
    caller configuration errors (missing/short key) raise.
    """
    material = load_hmac_key(key, key_file=key_file)
    findings: list[dict[str, Any]] = []

    def finding(code: str, message_ar: str, detail: str = "") -> None:
        findings.append({
            "code": code, "severity": "critical",
            "message_ar": message_ar, "detail": detail,
        })

    try:
        loaded = load_file_manifest(manifest)
    except SupplyChainError as exc:
        finding("manifest_malformed", "بيان البصمات مشوّه أو غير آمن", str(exc))
        return _manifest_report(False, findings, [], [], [], False)

    unsigned = {k: v for k, v in loaded.items() if k != "signature"}
    expected_sig = hmac.new(
        material, canonical_json(unsigned).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    signature_valid = isinstance(loaded.get("signature"), str) and hmac.compare_digest(
        expected_sig, str(loaded["signature"])
    )
    if loaded.get("key_fingerprint") != key_fingerprint(material):
        finding("manifest_key_mismatch",
                "بصمة مفتاح البيان لا تطابق المفتاح المقدَّم")
    if not signature_valid:
        finding("manifest_signature_invalid",
                "توقيع بيان البصمات غير صالح؛ بيان مزوّر أو معدّل أو بمفتاح خاطئ")
        return _manifest_report(False, findings, [], [], [], False)
    digest_unsigned = {k: v for k, v in unsigned.items() if k != "manifest_digest"}
    if loaded.get("manifest_digest") != digest(digest_unsigned):
        finding("manifest_digest_mismatch", "بصمة محتوى البيان لا تطابق محتواه")
        return _manifest_report(False, findings, [], [], [], True)

    root_path = Path(root).expanduser()
    if root_path.is_symlink() or not root_path.is_dir():
        finding("manifest_root_missing", "مجلد التحقق غير موجود أو رابط رمزي",
                str(root_path))
        return _manifest_report(False, findings, [], [], [], True)

    excluded = set(loaded.get("exclude_dirs") or _DEFAULT_EXCLUDE_DIRS)
    on_symlink = str(loaded.get("on_symlink") or "error")
    try:
        current = _walk_files(
            root_path, exclude_dirs=excluded, max_files=max_files,
            on_symlink=on_symlink if on_symlink in {"error", "record"} else "error",
        )
    except SupplyChainError as exc:
        finding("manifest_tree_refused", "رفض فحص الشجرة الحالية", str(exc))
        return _manifest_report(False, findings, [], [], [], True)

    expected_by_path = {str(e["path"]): e for e in loaded["files"]}
    current_by_path = {str(e["path"]): e for e in current}
    modified: list[str] = []
    missing: list[str] = []
    extra: list[str] = []
    for rel, expected in sorted(expected_by_path.items()):
        actual = current_by_path.get(rel)
        if actual is None:
            missing.append(rel)
        elif (
            actual.get("type", "file") != expected.get("type", "file")
            or actual.get("sha256") != expected.get("sha256")
            or actual.get("target") != expected.get("target")
            or actual.get("size") != expected.get("size")
            or bool(actual.get("executable")) != bool(expected.get("executable"))
        ):
            modified.append(rel)
    for rel in sorted(current_by_path):
        if rel not in expected_by_path:
            extra.append(rel)
    if modified:
        finding("files_modified", "ملفات معدّلة عن بيان البصمات", ", ".join(modified))
    if missing:
        finding("files_missing", "ملفات مفقودة من بيان البصمات", ", ".join(missing))
    if extra and not allow_extra:
        finding("files_extra", "ملفات زائدة غير موجودة في بيان البصمات", ", ".join(extra))
    ok = not findings
    return _manifest_report(ok, findings, modified, missing, extra, True)


def _manifest_report(
    ok: bool,
    findings: list[dict[str, Any]],
    modified: list[str],
    missing: list[str],
    extra: list[str],
    signature_valid: bool,
) -> dict[str, Any]:
    return {
        "kind": "uao-file-manifest-verification",
        "ok": ok,
        "status": "verified" if ok else "failed",
        "signature_valid": signature_valid,
        "modified": modified,
        "missing": missing,
        "extra": extra,
        "findings": findings,
        "message_ar": (
            "كل الملفات تطابق بيان البصمات الموقّع"
            if ok else "فشل تحقق بيان البصمات؛ حجر حتى التحقيق"
        ),
        "limits_ar": "HMAC محلي متماثل؛ ليس توقيعًا عامًا ولا KMS/HSM",
    }


# ---------------------------------------------------------------------------
# Offline vulnerability matching (caller-supplied local data, no network)
# ---------------------------------------------------------------------------

def _version_key(version: str) -> tuple[tuple[int, ...], int, str] | None:
    text = str(version or "").strip().lstrip("vV")
    if not text:
        return None
    core, _, prerelease = text.partition("-")
    core = core.split("+", 1)[0]
    parts = core.split(".")
    if not all(part.isdigit() for part in parts):
        return None
    numbers = tuple(int(part) for part in parts)
    numbers = numbers + (0,) * max(0, 4 - len(numbers))
    # A prerelease sorts before the release itself.
    return numbers, 0 if prerelease else 1, prerelease


def _compare_versions(left: str, right: str) -> int | None:
    a, b = _version_key(left), _version_key(right)
    if a is None or b is None:
        return None
    return (a > b) - (a < b)


def _version_in_spec(version: str, spec: str) -> bool | None:
    """Evaluate a simple comparator spec like ``>=1.0,<1.2.3``.

    Returns None when the version/spec cannot be evaluated numerically.
    """
    spec = str(spec or "").strip()
    if not spec or spec == "*":
        return True
    for clause in spec.split(","):
        clause = clause.strip()
        if not clause:
            continue
        match = re.fullmatch(r"(<=|>=|==|!=|<|>|=)?\s*v?([0-9][0-9A-Za-z.+-]*)", clause)
        if not match:
            return None
        operator = match.group(1) or "=="
        cmp_result = _compare_versions(version, match.group(2))
        if cmp_result is None:
            return None
        satisfied = {
            "<": cmp_result < 0, "<=": cmp_result <= 0,
            ">": cmp_result > 0, ">=": cmp_result >= 0,
            "==": cmp_result == 0, "=": cmp_result == 0,
            "!=": cmp_result != 0,
        }[operator]
        if not satisfied:
            return False
    return True


def _normalise_severity(entry: dict[str, Any]) -> str:
    raw = str(entry.get("severity") or "").strip().lower()
    aliases = {"moderate": "medium", "med": "medium", "crit": "critical"}
    raw = aliases.get(raw, raw)
    if raw in _SEVERITY_RANK:
        return raw
    score = entry.get("cvss_score", entry.get("score"))
    if isinstance(score, (int, float)):
        if score >= 9:
            return "critical"
        if score >= 7:
            return "high"
        if score >= 4:
            return "medium"
        if score > 0:
            return "low"
    return "unknown"


def load_vulnerabilities(
    source: Iterable[dict[str, Any]] | dict[str, Any] | str | Path,
) -> list[dict[str, Any]]:
    """Load/validate a local vulnerability list.  Never touches the network.

    Accepted shapes: a list of entries, ``{"vulnerabilities": [...]}``, or a
    path to a JSON file with either shape.  Each entry needs ``id`` and
    ``package`` (or ``name``); ``ecosystem``, ``severity``/``cvss_score``,
    and ``affected`` (``{"versions": [...]}``, ``{"ranges": [{"introduced":
    ..., "fixed": ...}]}``, or a comparator string like ``"<1.2.3"``) are
    optional but an entry without ``affected`` matches every version.
    """
    if isinstance(source, (str, Path)):
        path = Path(source).expanduser()
        if path.is_symlink() or not path.is_file():
            raise SupplyChainError(f"vulnerability file missing or symlink: {path}")
        if path.stat().st_size > MAX_VULN_FILE_BYTES:
            raise SupplyChainError("vulnerability file is implausibly large; refusing")
        try:
            source = strict_json_loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SupplyChainError(f"vulnerability file is not valid JSON: {exc}") from exc
    if isinstance(source, dict):
        if "vulnerabilities" not in source and "vulns" not in source:
            raise SupplyChainError(
                "vulnerability object must contain 'vulnerabilities' list"
            )
        entries = source.get("vulnerabilities", source.get("vulns"))
    else:
        entries = list(source)
    if isinstance(entries, list) and len(entries) > 100000:
        raise SupplyChainError("vulnerability count exceeds limit")
    if not isinstance(entries, list):
        raise SupplyChainError("vulnerabilities must be a list")
    normalised: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise SupplyChainError("vulnerability entry must be an object")
        vuln_id = _clean_text(entry.get("id") or entry.get("vuln_id"), 120)
        package = _clean_text(entry.get("package") or entry.get("name"), 200)
        if not vuln_id or not package:
            raise SupplyChainError("vulnerability entry needs id and package")
        affected = entry.get("affected", entry.get("versions", entry.get("range")))
        if affected is not None:
            if isinstance(affected, (list, tuple)):
                if not affected or not all(isinstance(v, str) and v for v in affected):
                    raise SupplyChainError(f"vulnerability {vuln_id}: malformed affected list")
            elif isinstance(affected, dict):
                if not affected:
                    raise SupplyChainError(f"vulnerability {vuln_id}: empty affected object is malformed")
                unknown = set(affected) - {"versions", "ranges", "spec", "range"}
                if unknown:
                    raise SupplyChainError(f"vulnerability {vuln_id}: unknown affected keys {sorted(unknown)}")
                ranges = affected.get("ranges")
                if ranges is not None and (
                    not isinstance(ranges, list) or not ranges
                    or not all(isinstance(r, dict) and r for r in ranges)
                ):
                    raise SupplyChainError(f"vulnerability {vuln_id}: malformed affected ranges")
                versions = affected.get("versions")
                if versions is not None and (
                    not isinstance(versions, list) or not versions
                    or not all(isinstance(v, str) and v for v in versions)
                ):
                    raise SupplyChainError(f"vulnerability {vuln_id}: malformed affected versions")
            elif not isinstance(affected, str) or not affected.strip():
                raise SupplyChainError(f"vulnerability {vuln_id}: malformed affected")
        normalised.append({
            "id": vuln_id,
            "package": package,
            "ecosystem": _normalise_ecosystem(entry.get("ecosystem"))
            if entry.get("ecosystem") else "",
            "severity": _normalise_severity(entry),
            "affected": affected,
            "fixed_version": _clean_text(
                entry.get("fixed_version") or entry.get("fixed"), 80
            ),
            "summary": _clean_text(entry.get("summary") or entry.get("description"), 500),
        })
    return normalised


def _affected_match(version: str, affected: Any) -> bool | None:
    """True/False/None(unevaluable) for one component version."""
    if affected is None:
        return True
    if isinstance(affected, str):
        return _version_in_spec(version, affected)
    if isinstance(affected, (list, tuple)):
        if not affected:
            return None
        # A bare list is a list of exact affected versions.
        return any(
            _compare_versions(version, str(v)) == 0 or version == str(v)
            for v in affected
        )
    if isinstance(affected, dict):
        versions = affected.get("versions") or []
        if versions and any(
            _compare_versions(version, str(v)) == 0 or version == str(v)
            for v in versions
        ):
            return True
        spec = affected.get("spec") or affected.get("range")
        if isinstance(spec, str):
            result = _version_in_spec(version, spec)
            if result:
                return True
            if result is None and not versions:
                return None
        ranges = affected.get("ranges") or []
        unevaluable = False
        for item in ranges:
            if not isinstance(item, dict) or not item:
                return None
            introduced = str(item.get("introduced") or "0")
            fixed = item.get("fixed")
            last_affected = item.get("last_affected")
            low = _compare_versions(version, introduced)
            if low is None:
                unevaluable = True
                continue
            if low < 0:
                continue
            if fixed is not None:
                high = _compare_versions(version, str(fixed))
                if high is None:
                    unevaluable = True
                elif high < 0:
                    return True
            elif last_affected is not None:
                high = _compare_versions(version, str(last_affected))
                if high is None:
                    unevaluable = True
                elif high <= 0:
                    return True
            else:
                return True
        if versions or ranges or spec:
            return None if unevaluable else False
        return None  # empty affected object: malformed, never "all versions"
    return None


def match_vulnerabilities(
    components: Iterable[dict[str, Any]],
    vulnerabilities: Iterable[dict[str, Any]] | dict[str, Any] | str | Path,
    *,
    base_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Match components against local vulnerability data.

    A package match whose version is missing/unparseable is reported with
    ``matched=None`` (unevaluable) rather than silently passed.
    """
    comps = normalise_components(components, base_dir=base_dir)
    vulns = load_vulnerabilities(vulnerabilities)
    findings: list[dict[str, Any]] = []
    for comp in comps:
        for vuln in vulns:
            if vuln["ecosystem"] and vuln["ecosystem"] != comp["ecosystem"]:
                continue
            if _normalise_name_key(vuln["package"], comp["ecosystem"]) != _normalise_name_key(
                comp["name"], comp["ecosystem"]
            ):
                continue
            if not comp["version"]:
                matched: bool | None = None
            else:
                matched = _affected_match(comp["version"], vuln["affected"])
            if matched is False:
                continue
            findings.append({
                "vuln_id": vuln["id"],
                "component": comp["name"],
                "version": comp["version"],
                "ecosystem": comp["ecosystem"],
                "severity": vuln["severity"],
                "matched": matched,
                "fixed_version": vuln["fixed_version"],
                "summary": vuln["summary"],
                "message_ar": (
                    f"ثغرة {vuln['id']} ({vuln['severity']}) تطابق {comp['name']} {comp['version'] or 'بلا إصدار'}"
                    if matched else
                    f"ثغرة {vuln['id']} قد تطابق {comp['name']} لكن الإصدار غير قابل للتقييم؛ مراجعة لازمة"
                ),
            })
    return sorted(
        findings,
        key=lambda f: (-_SEVERITY_RANK[f["severity"]], f["component"].lower(), f["vuln_id"]),
    )


# ---------------------------------------------------------------------------
# Quarantine assessment + Arabic report
# ---------------------------------------------------------------------------

def assess_supply_chain(
    components: Iterable[dict[str, Any]],
    *,
    license_policy: LicensePolicy | dict[str, Any] | None = None,
    vulnerabilities: Iterable[dict[str, Any]] | dict[str, Any] | str | Path | None = None,
    file_manifest: dict[str, Any] | str | Path | None = None,
    manifest_root: str | Path | None = None,
    key: bytes | None = None,
    key_file: str | Path | None = None,
    base_dir: str | Path | None = None,
    vuln_quarantine_severity: str = "high",
    quarantine_on_unknown_severity: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Decide allow / review / quarantine for a component set.

    Quarantine triggers: license deny or unknown/NOASSERTION, a matched
    vulnerability at/above ``vuln_quarantine_severity`` (unknown severity
    quarantines by default), or a failed file-manifest verification
    (bad signature, modified/missing/extra files).  License review and
    lower-severity/unevaluable vulnerabilities yield ``review``.
    """
    if vuln_quarantine_severity not in _SEVERITY_RANK:
        raise SupplyChainError("vuln_quarantine_severity is invalid")
    policy = (
        license_policy if isinstance(license_policy, LicensePolicy)
        else LicensePolicy.from_dict(license_policy) if isinstance(license_policy, dict)
        else LicensePolicy()
    )
    materialised = list(components)
    comps = normalise_components(materialised, base_dir=base_dir)
    vuln_findings = (
        match_vulnerabilities(materialised, vulnerabilities, base_dir=base_dir)
        if vulnerabilities is not None else []
    )
    vulns_by_component: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for item in vuln_findings:
        key = (item["ecosystem"], item["component"].lower(), item["version"])
        vulns_by_component.setdefault(key, []).append(item)

    findings: list[dict[str, Any]] = []
    component_reports: list[dict[str, Any]] = []
    decision = "allow"

    def escalate(new_decision: str) -> None:
        nonlocal decision
        rank = {"allow": 0, "review": 1, "quarantine": 2}
        if rank[new_decision] > rank[decision]:
            decision = new_decision

    if not comps:
        # Empty evidence is not approval.
        escalate("quarantine")
        findings.append({
            "code": "no_components",
            "severity": "critical",
            "component": "",
            "message_ar": "لا مكونات مقدَّمة؛ الفراغ ليس دليل سلامة — حجر",
            "detail": "components list is empty",
        })
    for comp in comps:
        license_result = evaluate_license(comp["license"], policy)
        comp_vulns = vulns_by_component.get((comp["ecosystem"], comp["name"].lower(), comp["version"]), [])
        comp_decision = "allow"
        if license_result["decision"] in {"deny", "quarantine"}:
            comp_decision = "quarantine"
            findings.append({
                "code": f"license_{license_result['decision']}",
                "severity": "critical",
                "component": comp["name"],
                "message_ar": f"{comp['name']}: ترخيص {comp['license']} => حجر",
                "detail": "; ".join(license_result["reasons_ar"]),
            })
        elif license_result["decision"] == "review":
            comp_decision = "review"
            findings.append({
                "code": "license_review",
                "severity": "warning",
                "component": comp["name"],
                "message_ar": f"{comp['name']}: ترخيص {comp['license']} يحتاج مراجعة",
                "detail": "; ".join(license_result["reasons_ar"]),
            })
        for vuln in comp_vulns:
            if vuln["matched"] is None:
                if comp_decision == "allow":
                    comp_decision = "review"
                findings.append({
                    "code": "vulnerability_unevaluable",
                    "severity": "warning",
                    "component": comp["name"],
                    "message_ar": vuln["message_ar"],
                    "detail": vuln["vuln_id"],
                })
                continue
            severity = vuln["severity"]
            quarantine = (
                _SEVERITY_RANK[severity] >= _SEVERITY_RANK[vuln_quarantine_severity]
                and severity != "unknown"
            ) or (severity == "unknown" and quarantine_on_unknown_severity)
            if quarantine:
                comp_decision = "quarantine"
                findings.append({
                    "code": "vulnerability_quarantine",
                    "severity": "critical",
                    "component": comp["name"],
                    "message_ar": vuln["message_ar"] + "؛ حجر",
                    "detail": vuln["summary"],
                })
            else:
                if comp_decision == "allow":
                    comp_decision = "review"
                findings.append({
                    "code": "vulnerability_review",
                    "severity": "warning",
                    "component": comp["name"],
                    "message_ar": vuln["message_ar"] + "؛ مراجعة/ترقية",
                    "detail": vuln["summary"],
                })
        escalate(comp_decision)
        component_reports.append({
            "name": comp["name"],
            "version": comp["version"],
            "ecosystem": comp["ecosystem"],
            "license": comp["license"],
            "license_decision": license_result["decision"],
            "purl": comp["purl"],
            "vulnerabilities": [v["vuln_id"] for v in comp_vulns],
            "decision": comp_decision,
        })

    manifest_verification: dict[str, Any] | None = None
    if file_manifest is not None:
        if manifest_root is None:
            raise SupplyChainError("manifest_root is required with file_manifest")
        manifest_verification = verify_file_manifest(
            file_manifest, manifest_root, key=key, key_file=key_file
        )
        if not manifest_verification["ok"]:
            escalate("quarantine")
            findings.append({
                "code": "file_manifest_failed",
                "severity": "critical",
                "component": "",
                "message_ar": "فشل تحقق بيان بصمات الملفات؛ حجر",
                "detail": "; ".join(
                    f["code"] for f in manifest_verification["findings"]
                ),
            })

    report: dict[str, Any] = {
        "kind": "uao-supply-chain-assessment",
        "generated_at": _now_iso(now),
        "decision": decision,
        "quarantined": decision == "quarantine",
        "components": component_reports,
        "findings": findings,
        "summary": {
            "components": len(component_reports),
            "allow": sum(1 for c in component_reports if c["decision"] == "allow"),
            "review": sum(1 for c in component_reports if c["decision"] == "review"),
            "quarantine": sum(1 for c in component_reports if c["decision"] == "quarantine"),
            "vulnerability_matches": sum(
                1 for v in vuln_findings if v["matched"] is True
            ),
            "vulnerability_unevaluable": sum(
                1 for v in vuln_findings if v["matched"] is None
            ),
        },
        "manifest_verification": manifest_verification,
        "message_ar": {
            "allow": "لا مخالفات ترخيص/ثغرات/بصمات ضمن البيانات المحلية المقدَّمة",
            "review": "مراجعة بشرية لازمة قبل الاعتماد (ترخيص أو ثغرة منخفضة/غير قابلة للتقييم)",
            "quarantine": "حجر: مخالفة ترخيص أو ثغرة عالية أو بصمة ملف؛ لا اعتماد ولا تفعيل",
        }[decision],
        "limits_ar": (
            "فحص محلي بلا شبكة: جودة القرار من جودة قائمة الثغرات والتراخيص المقدَّمة؛ "
            "HMAC محلي ليس توقيعًا عامًا ولا KMS، ولا يثبت غياب ثغرات غير مدرجة"
        ),
    }
    report["report_digest"] = digest(report)
    return report


def render_report_ar(report: dict[str, Any]) -> str:
    """Human-readable Arabic rendering of an assessment report."""
    decision_ar = {
        "allow": "سماح", "review": "مراجعة", "quarantine": "حجر",
    }.get(str(report.get("decision")), str(report.get("decision")))
    summary = report.get("summary") or {}
    lines = [
        f"قرار سلسلة الإمداد: {decision_ar}",
        str(report.get("message_ar") or ""),
        (
            f"المكونات: {summary.get('components', 0)} "
            f"(سماح {summary.get('allow', 0)}، مراجعة {summary.get('review', 0)}، "
            f"حجر {summary.get('quarantine', 0)})؛ "
            f"ثغرات مطابقة: {summary.get('vulnerability_matches', 0)}"
        ),
    ]
    for finding in report.get("findings") or []:
        lines.append(f"- [{finding.get('code')}] {finding.get('message_ar')}")
    lines.append(str(report.get("limits_ar") or ""))
    return "\n".join(line for line in lines if line)


__all__ = [
    "LicensePolicy",
    "SupplyChainError",
    "assess_supply_chain",
    "build_file_manifest",
    "build_sbom_bundle",
    "evaluate_license",
    "generate_cyclonedx",
    "generate_spdx",
    "load_file_manifest",
    "load_vulnerabilities",
    "match_vulnerabilities",
    "normalise_component",
    "normalise_components",
    "normalise_license",
    "render_report_ar",
    "sha256_file",
    "verify_file_manifest",
    "write_json_document",
]
