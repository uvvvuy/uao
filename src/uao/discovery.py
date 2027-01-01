"""Static, safe discovery of an unknown project directory.

``discover_project`` inspects a directory *as data only*: it never imports,
executes, installs, or shells out to anything inside the project, never
follows symlinks, and reads bounded amounts of text.  The result is a
quarantined draft -- a candidate v0.4 capability manifest, a preliminary
SBOM component list, a risk report, and a non-executable adapter draft --
for human review.  Nothing here approves or enables a capability.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from .canonical import strict_json_loads

try:  # Python 3.11+; fall back to a tiny textual scan if unavailable.
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

# --- Bounds (referenced dynamically so tests/callers can tighten them) ---
MAX_FILES = 2000
MAX_DEPTH = 8
MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_READ_BYTES = 16 * 1024 * 1024
MAX_OPERATIONS = 20
MAX_RISKS = 200

_IGNORED_DIRS = {
    ".git", ".hg", ".svn", "venv", ".venv", "env", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", "dist", "build",
    ".next", "target",
}
_TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".toml",
    ".yaml", ".yml", ".txt", ".md", ".cfg", ".ini", ".sh", ".bash", ".zsh",
    ".env", ".lock", "",
}
_TEXT_NAMES = {
    "license", "licence", "copying", "notice", "dockerfile", "makefile",
    "requirements.txt", "setup.py", "pyproject.toml", "package.json",
    "go.mod",
    ".env", ".mcp.json", "mcp.json",
}

# Risk patterns: matched text is NEVER copied into any output.
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
    re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)\bauthorization\s*[:=]\s*['\"]?bearer\s+\S+"),
)
_REDACT_PATTERNS = _SECRET_PATTERNS + (
    re.compile(r"(?i)(https?://)[^/@\s]+@"),
    # Unquoted assignments: token=abc..., api_key: abc..., password abc
    re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key|token|cookie|session)\b\s*[:=]\s*[^\s'\",;]{4,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
)

_SHELL_PATTERNS = (
    re.compile(r"\bshell\s*=\s*True\b"),
    re.compile(r"\bos\.system\s*\("),
    re.compile(r"\bchild_process\b"),
    re.compile(r"\bexecSync\s*\(|\bspawnSync\s*\("),
    re.compile(r"(?m)^\s*(?:curl|wget)\b.*\|\s*(?:sh|bash)\b"),
)
_SUBPROCESS_PATTERNS = (
    re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\b"),
    re.compile(r"\bfrom\s+subprocess\s+import\b"),
    re.compile(r"\bexecFile\s*\("),
)
_EVAL_PATTERNS = (
    re.compile(r"(?<![\w.])eval\s*\("),
    re.compile(r"(?<![\w.])exec\s*\("),
    re.compile(r"\bnew\s+Function\s*\("),
    re.compile(r"\bvm\.runIn\w*\s*\("),
    re.compile(r"\bpickle\.loads?\s*\("),
)
_NETWORK_PATTERNS = (
    re.compile(r"\b(?:requests|httpx|aiohttp)\.(?:get|post|put|patch|delete|request|Client|Session)\b"),
    re.compile(r"\burllib\.request\b|\burlopen\s*\("),
    re.compile(r"(?<![\w.])fetch\s*\("),
    re.compile(r"\baxios\b"),
    re.compile(r"\bsocket\.socket\s*\("),
    re.compile(r"\bhttp\.client\b"),
)
_CLI_PATTERNS = {
    "argparse": re.compile(r"\bargparse\b|ArgumentParser\s*\("),
    "click": re.compile(r"(?m)^\s*(?:import\s+click|from\s+click\s+import)|@click\."),
    "typer": re.compile(r"\btyper\b|Typer\s*\("),
    "fire": re.compile(r"(?m)^\s*import\s+fire\b"),
    "sys.argv": re.compile(r"\bsys\.argv\b"),
    "commander": re.compile(r"\bcommander\b"),
    "yargs": re.compile(r"\byargs\b"),
}
_HTTP_PATTERNS = {
    "fastapi": re.compile(r"\bFastAPI\s*\("),
    "flask": re.compile(r"\bFlask\s*\("),
    "django": re.compile(r"\bdjango\b", re.I),
    "express": re.compile(r"\bexpress\s*\(\s*\)|require\(['\"]express['\"]\)"),
    "http.server": re.compile(r"\bhttp\.server\b|BaseHTTPRequestHandler"),
}
_MCP_PATTERNS = (
    re.compile(r"\bmcpServers\b"),
    re.compile(r"@modelcontextprotocol/"),
    re.compile(r"\bFastMCP\b"),
    re.compile(r"\bmcp\.server\b|from\s+mcp\s+import|import\s+mcp\b"),
    re.compile(r"(?i)\bmodel\s+context\s+protocol\b"),
)
_WRITE_HINTS = re.compile(
    r"(?i)\b(create|update|delete|remove|write|upload|send|post|put|patch|"
    r"publish|deploy|install|push|insert|edit|modify|destroy|drop|pay|"
    r"transfer|execute|run|start|stop|restart|migrate|seed|import|export)\b"
)
_LICENSE_TEXT = (
    ("Apache-2.0", re.compile(r"Apache License\s*\n?\s*Version 2\.0", re.I)),
    ("MIT", re.compile(r"\bMIT License\b|Permission is hereby granted, free of charge", re.I)),
    ("GPL-3.0-only", re.compile(r"GNU GENERAL PUBLIC LICENSE\s*\n?\s*Version 3", re.I)),
    ("GPL-2.0-only", re.compile(r"GNU GENERAL PUBLIC LICENSE\s*\n?\s*Version 2", re.I)),
    ("LGPL-3.0-only", re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE\s*\n?\s*Version 3", re.I)),
    ("BSD-3-Clause", re.compile(r"Redistribution and use in source and binary forms", re.I)),
    ("MPL-2.0", re.compile(r"Mozilla Public License Version 2\.0", re.I)),
    ("ISC", re.compile(r"\bISC License\b", re.I)),
)
_KNOWN_SPDX = {
    "mit": "MIT", "apache-2.0": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause", "bsd-2-clause": "BSD-2-Clause",
    "isc": "ISC", "mpl-2.0": "MPL-2.0", "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only", "gpl-2.0": "GPL-2.0-only",
    "lgpl-3.0": "LGPL-3.0-only", "unlicense": "Unlicense",
    "cc0-1.0": "CC0-1.0", "epl-2.0": "EPL-2.0",
}
_COPYLEFT = {"GPL-3.0-only", "GPL-2.0-only", "LGPL-3.0-only", "MPL-2.0", "EPL-2.0"}
_INSTALL_SCRIPT_NAMES = {"preinstall", "install", "postinstall", "prepare", "prepublish"}


def _redact(text: Any, limit: int = 200) -> str:
    from .canonical import scrub_text

    out = scrub_text(str(text or "").strip())
    for pattern in _REDACT_PATTERNS:
        out = pattern.sub("[redacted]", out)
    return out[:limit]


def _slug(text: str, fallback: str = "project") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    slug = slug[:48].strip("-") or fallback
    if slug[0].isdigit():
        slug = "p-" + slug
    return slug


def _semver(raw: Any) -> str:
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(raw or ""))
    if not match:
        return "0.0.0"
    return f"{match.group(1)}.{match.group(2)}.{match.group(3) or '0'}"


def _spdx(raw: Any) -> str | None:
    if isinstance(raw, dict):
        raw = raw.get("text") or raw.get("spdx_id") or ""
    key = str(raw or "").strip().lower()
    if not key or key in {"unknown", "proprietary", "unlicensed", "see license"}:
        return None
    if key in _KNOWN_SPDX:
        return _KNOWN_SPDX[key]
    # An invented/unknown identifier is not a recognised license; never
    # let it become obligations_reviewed/commercial allowed downstream.
    return None


class _Scanner:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.files: list[tuple[str, Path, int, bool]] = []  # rel, path, size, executable
        self.texts: dict[str, str] = {}
        self.risks: list[dict[str, str]] = []
        self._risk_keys: set[tuple[str, str]] = set()
        self.truncated = False
        self.total_read = 0
        self.digest = hashlib.sha256()
        self.risks_dropped = 0
        self.ignored_dirs: list[str] = []

    def risk(self, code: str, severity: str, path: str, detail_ar: str) -> None:
        key = (code, path)
        if key in self._risk_keys:
            return
        if len(self.risks) >= MAX_RISKS:
            # Never silently drop: count it; caller escalates risk class.
            self.risks_dropped += 1
            self.truncated = True
            return
        self._risk_keys.add(key)
        self.risks.append(
            {"code": code, "severity": severity, "path": path, "detail_ar": detail_ar}
        )

    def walk(self) -> None:
        stack: list[tuple[Path, int]] = [(self.root, 0)]
        while stack:
            directory, depth = stack.pop()
            try:
                entries = sorted(os.scandir(directory), key=lambda e: e.name)
            except OSError:
                self.truncated = True
                self.risk("walk_error", "medium", str(directory.relative_to(self.root)) if directory != self.root else ".",
                          "تعذر قراءة مجلد؛ الفحص جزئي.")
                continue
            for entry in entries:
                rel = str(Path(entry.path).relative_to(self.root))
                if entry.is_symlink():
                    self.risk("symlink_skipped", "medium", rel,
                              "رابط رمزي لم يُتبع ولم يُقرأ هدفه.")
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in _IGNORED_DIRS or entry.name.startswith(".git"):
                        self.ignored_dirs.append(rel)
                        self.digest.update(f"ignored-dir\0{rel}\0".encode())
                        continue
                    if depth + 1 > MAX_DEPTH:
                        self.truncated = True
                        self.risk("depth_limit", "low", rel,
                                  "تجاوز عمق الفحص الحد؛ لم يُفحص ما هو أعمق.")
                        continue
                    stack.append((Path(entry.path), depth + 1))
                elif entry.is_file(follow_symlinks=False):
                    if len(self.files) >= MAX_FILES:
                        self.truncated = True
                        self.risk("file_limit", "low", ".",
                                  "تجاوز عدد الملفات الحد؛ الفحص جزئي.")
                        return
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:  # silent-ok: unreadable entry skipped in a data-only scan
                        continue
                    executable = bool(info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
                    self.files.append((rel, Path(entry.path), info.st_size, executable))
        self.files.sort(key=lambda item: item[0])

    def read_texts(self) -> None:
        for rel, path, size, executable in self.files:
            # Digest represents content of every scanned file (binary and
            # large included), streamed with a hard total cap.  Beyond the
            # cap the scan is explicitly truncated, never silently equal.
            self.digest.update(
                f"{rel}\0{size}\0{int(executable)}\0".encode()
            )
            hashed = 0
            try:
                with path.open("rb") as handle:
                    while True:
                        chunk = handle.read(1024 * 1024)
                        if not chunk:
                            break
                        if self.total_read + len(chunk) > MAX_TOTAL_READ_BYTES * 4:
                            self.truncated = True
                            self.risk("hash_limit", "medium", rel,
                                      "تجاوز تجزئة المحتوى الحد؛ البصمة جزئية ومعلنة.")
                            break
                        self.digest.update(chunk)
                        hashed += len(chunk)
                        self.total_read += len(chunk)
            except OSError:
                self.truncated = True
                self.risk("read_error", "medium", rel, "تعذر قراءة ملف؛ الفحص جزئي.")
                continue
            name = path.name.lower()
            if name not in _TEXT_NAMES and path.suffix.lower() not in _TEXT_SUFFIXES:
                continue
            if size > MAX_FILE_BYTES:
                self.truncated = True
                self.risk("file_too_large", "low", rel,
                          "ملف أكبر من حد القراءة النصية؛ لم يُحلَّل نصيًا كاملًا.")
                continue
            try:
                raw = path.read_bytes()  # data only; never imported/executed
            except OSError:  # silent-ok: non-blocking retry; loop re-attempts
                continue
            if b"\x00" in raw[:4096]:
                continue  # binary; not decoded
            self.texts[rel] = raw.decode("utf-8", errors="replace")

def _parse_requirement(line: str) -> tuple[str, str] | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # Inline comment (a '#' preceded by whitespace); URLs keep theirs.
    line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
    if line.startswith("-"):
        # Editable / VCS installs declare the name via #egg=; option
        # lines (-r/-c/--index-url/--hash) name no component.  The
        # included requirements file is scanned in its own right.
        egg = re.search(r"#egg=([A-Za-z0-9_.-]+)", line)
        if egg:
            return egg.group(1), "editable"
        return None
    line = line.split(";", 1)[0].strip()  # environment marker
    if "://" in line or " @ " in line:
        # Direct reference: keep only the declared name, never the URL
        # (it may carry credentials).
        name = line.split("@", 1)[0].strip()
        return (name, "direct-reference") if re.fullmatch(
            r"[A-Za-z0-9_.-]+", name
        ) else None
    match = re.match(r"([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*(.*)$", line)
    if not match:
        return None
    return match.group(1), _redact(match.group(3).strip(), 80)


def _requirement_lines(text: str) -> list[str]:
    """Join backslash continuations (pip --hash blocks) into lines."""
    lines: list[str] = []
    pending = ""
    for raw in text.splitlines():
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        lines.append(pending + stripped)
        pending = ""
    if pending:
        lines.append(pending)
    return lines


def _parse_go_mod(text: str) -> tuple[str, list[tuple[str, str, str]]]:
    """Return (module, [(module_path, version, scope), ...]) from go.mod.

    Textual only: ``require`` single lines and blocks; ``// indirect``
    marks the indirect scope.  ``replace``/``exclude``/``retract`` name
    no additional component and are ignored.
    """
    module = ""
    requires: list[tuple[str, str, str]] = []
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if in_block:
            if line.startswith(")"):
                in_block = False
                continue
            entry = line
        elif line.startswith("module "):
            module = _redact(line.split(None, 1)[1].strip(), 200)
            continue
        elif line == "require (":
            in_block = True
            continue
        elif line.startswith("require "):
            entry = line[len("require "):].strip()
        else:
            continue
        scope = "indirect" if "// indirect" in entry else "runtime"
        entry = entry.split("//", 1)[0].strip()
        parts = entry.split()
        if len(parts) >= 2 and re.fullmatch(
            r"[A-Za-z0-9_.\-/]+", parts[0]
        ):
            requires.append((parts[0], _redact(parts[1], 80), scope))
    return module, requires


def _dep_component(name: str, spec: str, ecosystem: str, source: str, scope: str) -> dict[str, Any]:
    clean_name = _redact(name, 200)
    version = ""
    # First declared version in the spec (exact pin, floor, caret,
    # Go v-prefixed); the full spec is preserved alongside, so a
    # floor is never silently presented as the resolved version.
    exact = re.search(
        r"(?:^|[=~^<>\s])v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)",
        spec.strip(),
    )
    if exact:
        version = exact.group(1)
    return {
        "name": clean_name,
        "version": version,
        "spec": _redact(spec, 80),
        "ecosystem": ecosystem,
        "scope": scope,
        "source": source,
        "purl": f"pkg:{ecosystem}/{clean_name.lower()}" + (f"@{version}" if version else ""),
    }


def _operation(op_id: str, name: str, *, write: bool) -> dict[str, Any]:
    base: dict[str, Any] = {
        "operation_id": op_id,
        "name": _redact(name, 120) or op_id,
        "description": "عملية مقترحة من الاكتشاف الثابت؛ تحتاج مراجعة بشرية قبل أي اعتماد.",
        "input_schema": {
            "type": "object", "additionalProperties": False,
            "properties": {"input": {"type": "string", "maxLength": 10000}},
        },
        "output_schema": {
            "type": "object", "additionalProperties": False,
            "properties": {"result": {"type": "string"}},
        },
        "permissions": {"scopes": [], "resources": [], "data_classes": ["internal"]},
        "timeout_seconds": 15,
        "max_retries": 0 if write else 2,
    }
    if write:
        base.update({
            "side_effect": "write_reversible",
            "idempotency": "idempotent_with_key",
            "idempotency_key_required": True,
            "reversibility": "reversible",
            "approval": "human_required",
            # Draft template: a human reviewer must bind the real
            # resource argument before approval (R7).
            "resource_template": "resources/{resource_id}",
        })
    else:
        base.update({
            "side_effect": "read_only",
            "idempotency": "idempotent",
            "idempotency_key_required": False,
            "reversibility": "not_applicable",
            "approval": "policy_based",
            # T10: explicit no-resource read; a reviewer binds a
            # concrete template instead if the read touches one.
            "resource_template": "none",
        })
    return base


def _adapter_draft(name: str, operations: list[dict[str, Any]]) -> str:
    # Project name is emitted only as a JSON string literal assignment,
    # never interpolated into a docstring/comment: a name containing
    # triple quotes or newlines cannot inject code into the draft.
    lines = [
        "# مسودة محول مولّدة من الاكتشاف الثابت — غير منفذة وغير معتمدة.",
        "# لا تستورد هذه المسودة كود المشروع ولا تنفذه ولا تتصل بالشبكة.",
        "# كل عملية ترفع NotImplementedError حتى يكتبها إنسان ويراجعها",
        "# ويختبرها داخل عزل وبشبكة ممنوعة افتراضيًا.",
        "",
        "from __future__ import annotations",
        "",
        f"PROJECT_NAME = {json.dumps(_redact(name, 80), ensure_ascii=False)}",
        "",
        "",
        "class DiscoveredAdapterDraft:",
        '    """Draft only: candidate, quarantined, not enabled."""',
        "",
    ]
    for operation in operations:
        op_id = operation["operation_id"]
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,127}", op_id):
            continue
        lines += [
            f"    def {op_id}(self, input: str = '') -> dict:",
            f"        # side_effect={operation['side_effect']} approval={operation['approval']}",
            "        raise NotImplementedError('draft: human implementation and review required')",
            "",
        ]
    return "\n".join(lines)

def _write_restricted(path: Path, content: str) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing to write through symlink: {path.name}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)


def discover_project(
    path: str | Path,
    *,
    quarantine_dir: str | Path | None = None,
    submitted_by: str = "discovery",
) -> dict[str, Any]:
    """Statically discover a project; return a quarantined draft report.

    Raises ``ValueError`` for a symlinked/missing/non-directory root or a
    quarantine directory inside the scanned project.  Never executes,
    imports, installs, or follows symlinks inside the project.
    """
    root = Path(path)
    if root.is_symlink():
        raise ValueError("project root is a symlink; refusing to follow it")
    if not root.is_dir():
        raise ValueError("project path is not an existing directory")
    root = root.resolve()

    quarantine: Path | None = None
    if quarantine_dir is not None:
        quarantine = Path(quarantine_dir)
        if quarantine.is_symlink():
            raise ValueError("quarantine_dir is a symlink; refusing to follow it")
        resolved_q = quarantine.resolve()
        if resolved_q == root or root in resolved_q.parents:
            raise ValueError("quarantine_dir must be outside the scanned project")
        quarantine = resolved_q

    scanner = _Scanner(root)
    scanner.walk()
    scanner.read_texts()
    texts = scanner.texts
    rels = [rel for rel, _p, _s, _e in scanner.files]
    by_name: dict[str, list[str]] = {}
    for rel in rels:
        by_name.setdefault(Path(rel).name.lower(), []).append(rel)

    name = root.name
    version = ""
    description = ""
    license_spdx: str | None = None
    license_source = ""
    sbom: list[dict[str, Any]] = []
    seen_deps: set[tuple[str, str, str]] = set()

    def add_dep(comp: dict[str, Any]) -> None:
        key = (comp["ecosystem"], comp["name"].lower(), comp["scope"])
        if comp["name"] and key not in seen_deps:
            seen_deps.add(key)
            sbom.append(comp)

    # ---- Python: pyproject / setup.py / requirements (text only) ----
    python_info: dict[str, Any] = {
        "detected": False, "pyproject": None, "setup_py": None,
        "requirements": [], "entry_points": {}, "scripts": {},
    }
    # SBOM from reality: dependencies are collected from every
    # pyproject.toml in the tree (bounded), metadata from the first.
    for index, rel in enumerate(sorted(
        by_name.get("pyproject.toml", []),
        key=lambda r: (r.count("/"), r),
    )[:20]):
        primary = index == 0
        if primary:
            python_info["pyproject"] = rel
        data: dict[str, Any] = {}
        if tomllib is not None and rel in texts:
            try:
                data = tomllib.loads(texts[rel])
            except Exception:
                scanner.risk("unparseable_config", "low", rel, "تعذر تحليل pyproject.toml نصيًا.")
        project = data.get("project") if isinstance(data.get("project"), dict) else {}
        poetry = ((data.get("tool") or {}).get("poetry") or {}) if isinstance(data.get("tool"), dict) else {}
        meta = project or poetry
        if primary and meta.get("name"):
            name = _redact(meta["name"], 120)
        if primary and meta.get("version"):
            version = _redact(meta["version"], 40)
        if primary and meta.get("description"):
            description = _redact(meta["description"], 300)
        license_spdx = license_spdx or _spdx(meta.get("license"))
        if license_spdx and not license_source:
            license_source = rel
        scripts = project.get("scripts") if isinstance(project.get("scripts"), dict) else {}
        if not scripts and isinstance(poetry.get("scripts"), dict):
            scripts = poetry["scripts"]
        if primary:
            python_info["scripts"] = {_redact(k, 120): _redact(v, 160) for k, v in list(scripts.items())[:100]}
        entry_points = project.get("entry-points") if primary else None
        if isinstance(entry_points, dict):
            python_info["entry_points"] = {
                _redact(group, 120): sorted(_redact(k, 120) for k in list(members)[:100])
                for group, members in entry_points.items() if isinstance(members, dict)
            }
        for dep in project.get("dependencies") or []:
            parsed = _parse_requirement(str(dep))
            if parsed:
                add_dep(_dep_component(parsed[0], parsed[1], "pypi", rel, "runtime"))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group in optional.values():
                for dep in group or []:
                    parsed = _parse_requirement(str(dep))
                    if parsed:
                        add_dep(_dep_component(parsed[0], parsed[1], "pypi", rel, "optional"))
        poetry_deps = poetry.get("dependencies")
        if isinstance(poetry_deps, dict):
            for dep_name, spec in poetry_deps.items():
                if str(dep_name).lower() != "python":
                    add_dep(_dep_component(str(dep_name), str(spec) if isinstance(spec, str) else "", "pypi", rel, "runtime"))
        # Build-time requirements are real components too (this is
        # what makes a stdlib-only project like UAO itself report a
        # non-empty SBOM: setuptools is a build component).
        build_system = data.get("build-system") if isinstance(
            data.get("build-system"), dict
        ) else {}
        for dep in build_system.get("requires") or []:
            parsed = _parse_requirement(str(dep))
            if parsed:
                add_dep(_dep_component(parsed[0], parsed[1], "pypi", rel, "build"))
        # PEP 735 dependency-groups (dev/test tooling).
        groups = data.get("dependency-groups")
        if isinstance(groups, dict):
            for group in groups.values():
                for dep in group or []:
                    if isinstance(dep, str):
                        parsed = _parse_requirement(dep)
                        if parsed:
                            add_dep(_dep_component(
                                parsed[0], parsed[1], "pypi", rel, "dev"
                            ))
        tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
        uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
        for dep in uv.get("dev-dependencies") or []:
            parsed = _parse_requirement(str(dep))
            if parsed:
                add_dep(_dep_component(parsed[0], parsed[1], "pypi", rel, "dev"))
        poetry_groups = poetry.get("group")
        if isinstance(poetry_groups, dict):
            for group in poetry_groups.values():
                group_deps = (
                    group.get("dependencies")
                    if isinstance(group, dict) else None
                )
                if isinstance(group_deps, dict):
                    for dep_name, spec in group_deps.items():
                        if str(dep_name).lower() != "python":
                            add_dep(_dep_component(
                                str(dep_name),
                                str(spec) if isinstance(spec, str) else "",
                                "pypi", rel, "dev",
                            ))
    for rel in sorted(by_name.get("setup.py", []), key=lambda r: (r.count("/"), r))[:1]:
        python_info["setup_py"] = rel
        scanner.risk("install_script", "high", rel,
                     "setup.py كود يُنفذ عند التثبيت عادة؛ لم يُنفذ هنا.")
        text = texts.get(rel, "")
        for field, pattern in (
            ("name", r"name\s*=\s*['\"]([^'\"]+)['\"]"),
            ("version", r"version\s*=\s*['\"]([^'\"]+)['\"]"),
        ):
            match = re.search(pattern, text)
            if match and field == "name" and name == root.name:
                name = _redact(match.group(1), 120)
            if match and field == "version" and not version:
                version = _redact(match.group(1), 40)
        for console in re.findall(r"['\"]([A-Za-z0-9_.-]+)\s*=\s*([A-Za-z0-9_.]+:[A-Za-z0-9_.]+)['\"]", text):
            python_info["scripts"].setdefault(console[0], console[1])
        for dep in re.findall(r"install_requires\s*=\s*\[([^\]]*)\]", text, re.S):
            for item in re.findall(r"['\"]([^'\"]+)['\"]", dep):
                parsed = _parse_requirement(item)
                if parsed:
                    add_dep(_dep_component(parsed[0], parsed[1], "pypi", rel, "runtime"))
    for rel in rels:
        base = Path(rel).name.lower()
        if re.fullmatch(r"requirements.*\.txt", base) or base == "requirements.txt":
            python_info["requirements"].append(rel)
            for line in _requirement_lines(texts.get(rel, "")):
                parsed = _parse_requirement(line)
                if parsed:
                    add_dep(_dep_component(parsed[0], parsed[1], "pypi", rel, "runtime"))
    python_info["detected"] = bool(
        python_info["pyproject"] or python_info["setup_py"] or python_info["requirements"]
        or any(rel.endswith(".py") for rel in rels)
    )

    # ---- Node: package.json (JSON data only) ----
    node_info: dict[str, Any] = {
        "detected": False, "package_json": None, "scripts": [], "bin": [],
        "main": None,
    }
    for index, rel in enumerate(sorted(
        by_name.get("package.json", []),
        key=lambda r: (r.count("/"), r),
    )[:20]):
        primary = index == 0
        if primary:
            node_info["package_json"] = rel
        try:
            package = strict_json_loads(texts.get(rel, "{}"))
            if not isinstance(package, dict):
                raise ValueError("not an object")
        except Exception:
            package = {}
            scanner.risk("unparseable_config", "low", rel, "تعذر تحليل package.json.")
        if package.get("name") and name == root.name:
            name = _redact(str(package["name"]).rsplit("/", 1)[-1], 120)
        if package.get("version") and not version:
            version = _redact(package["version"], 40)
        if package.get("description") and not description:
            description = _redact(package["description"], 300)
        found_license = _spdx(package.get("license"))
        if found_license and not license_spdx:
            license_spdx, license_source = found_license, rel
        scripts = package.get("scripts") if isinstance(package.get("scripts"), dict) else {}
        if primary:
            node_info["scripts"] = sorted(_redact(k, 120) for k in list(scripts)[:200])
        for script_name in sorted(_redact(k, 120) for k in list(scripts)[:200]):
            if script_name.lower() in _INSTALL_SCRIPT_NAMES:
                scanner.risk("install_script", "high", rel,
                             f"سكربت تثبيت في package.json: {script_name} (لم يُنفذ).")
        bin_field = package.get("bin") if primary else None
        if isinstance(bin_field, dict):
            node_info["bin"] = sorted(_redact(k, 120) for k in list(bin_field)[:100])
        elif isinstance(bin_field, str):
            node_info["bin"] = [_slug(name)]
        if primary and isinstance(package.get("main"), str):
            node_info["main"] = _redact(package["main"], 200)
        for field, scope in (("dependencies", "runtime"), ("devDependencies", "dev"),
                             ("peerDependencies", "peer"), ("optionalDependencies", "optional")):
            deps = package.get(field)
            if isinstance(deps, dict):
                for dep_name, spec in deps.items():
                    add_dep(_dep_component(str(dep_name), str(spec), "npm", rel, scope))
    node_info["detected"] = bool(node_info["package_json"]) or any(
        rel.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx")) for rel in rels
    )

    # ---- Go: go.mod (text only) ----
    go_info: dict[str, Any] = {
        "detected": False, "go_mod": None, "module": None,
    }
    for index, rel in enumerate(sorted(
        by_name.get("go.mod", []), key=lambda r: (r.count("/"), r)
    )[:20]):
        module, requires = _parse_go_mod(texts.get(rel, ""))
        if index == 0:
            go_info["go_mod"] = rel
            go_info["module"] = module or None
            if module and name == root.name:
                name = _redact(module.rsplit("/", 1)[-1], 120)
        for dep_name, spec, scope in requires:
            add_dep(_dep_component(dep_name, spec, "golang", rel, scope))
    go_info["detected"] = bool(go_info["go_mod"]) or any(
        rel.endswith(".go") for rel in rels
    )

    # ---- License file ----
    for rel in rels:
        if re.fullmatch(r"(?i)(license|licence|copying)(\..*)?", Path(rel).name):
            text = texts.get(rel, "")
            for spdx, pattern in _LICENSE_TEXT:
                if pattern.search(text):
                    license_spdx, license_source = spdx, rel
                    break
            if license_spdx:
                break
            if text.strip() and not license_source:
                license_source = rel  # present but unrecognized

    # ---- CLI / HTTP / MCP / OpenAPI indicators (textual) ----
    cli_indicators: dict[str, list[str]] = {}
    http_frameworks: dict[str, list[str]] = {}
    mcp_indicators: list[str] = []
    executables = [rel for rel, _p, _s, exe in scanner.files if exe]
    shebangs: list[str] = []
    has_tests = any(
        re.search(r"(^|/)(tests?|__tests__|spec)/", rel)
        or re.search(r"(^|/)(test_[^/]+|[^/]+_test|[^/]+\.(test|spec)\.[jt]sx?)$", rel)
        for rel in rels
    ) or "test" in node_info["scripts"]

    for rel, text in texts.items():
        if text.startswith("#!"):
            shebangs.append(rel)
        for label, pattern in _CLI_PATTERNS.items():
            if pattern.search(text):
                cli_indicators.setdefault(label, []).append(rel)
        for label, pattern in _HTTP_PATTERNS.items():
            if pattern.search(text):
                http_frameworks.setdefault(label, []).append(rel)
        if Path(rel).name.lower() in {".mcp.json", "mcp.json"} or any(
            pattern.search(text) for pattern in _MCP_PATTERNS
        ):
            mcp_indicators.append(rel)
        # Risks (locations only; matched values never leave this function).
        if Path(rel).name.lower() == ".env":
            scanner.risk("secret_pattern", "high", rel,
                         "ملف .env قد يحوي أسرارًا؛ لم تُخرج أي قيمة منه.")
        elif any(pattern.search(text) for pattern in _SECRET_PATTERNS):
            scanner.risk("secret_pattern", "high", rel,
                         "نمط يشبه سرًا في النص؛ القيمة محجوبة ولم تُخرج.")
        if any(pattern.search(text) for pattern in _SHELL_PATTERNS) or rel.endswith((".sh", ".bash", ".zsh")):
            scanner.risk("shell_execution", "medium", rel, "مؤشر تنفيذ shell نصيًا.")
        if any(pattern.search(text) for pattern in _SUBPROCESS_PATTERNS):
            scanner.risk("subprocess", "medium", rel, "مؤشر تشغيل عمليات فرعية نصيًا.")
        if any(pattern.search(text) for pattern in _EVAL_PATTERNS):
            scanner.risk("eval_exec", "high", rel, "مؤشر eval/exec أو فك تسلسل خطر نصيًا.")
        if any(pattern.search(text) for pattern in _NETWORK_PATTERNS):
            scanner.risk("network_access", "medium", rel, "مؤشر وصول شبكي نصيًا.")

    openapi_info: dict[str, Any] = {"detected": False, "files": [], "paths": []}
    for rel in rels:
        base = Path(rel).name.lower()
        if base not in {"openapi.json", "openapi.yaml", "openapi.yml",
                        "swagger.json", "swagger.yaml", "swagger.yml"}:
            continue
        openapi_info["files"].append(rel)
        text = texts.get(rel, "")
        paths: dict[str, list[str]] = {}
        if base.endswith(".json"):
            try:
                doc = strict_json_loads(text)
            except Exception:
                doc = {}
            if isinstance(doc, dict):
                info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
                if info.get("title") and name == root.name:
                    name = _redact(info["title"], 120)
                if info.get("version") and not version:
                    version = _redact(info["version"], 40)
                raw_paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
                for route, methods in raw_paths.items():
                    verbs = sorted(
                        str(m).upper() for m in methods
                        if isinstance(methods, dict)
                        and str(m).lower() in {"get", "post", "put", "patch", "delete", "head", "options"}
                    ) if isinstance(methods, dict) else []
                    paths[_redact(route, 200)] = verbs or ["GET"]
        else:  # YAML: textual route/method scan, no YAML execution of any kind
            current: str | None = None
            in_paths = False
            for line in text.splitlines():
                if re.match(r"^paths\s*:", line):
                    in_paths = True
                    continue
                if in_paths and re.match(r"^\S", line):
                    in_paths = False
                if not in_paths:
                    continue
                route_match = re.match(r"^\s{2}(/\S*)\s*:", line)
                if route_match:
                    current = _redact(route_match.group(1), 200)
                    paths.setdefault(current, [])
                    continue
                verb_match = re.match(r"^\s{4}(get|post|put|patch|delete|head|options)\s*:", line, re.I)
                if verb_match and current:
                    paths[current].append(verb_match.group(1).upper())
            for route in paths:
                paths[route] = sorted(set(paths[route])) or ["GET"]
        for route, verbs in sorted(paths.items()):
            openapi_info["paths"].append({"path": route, "methods": verbs})
    openapi_info["detected"] = bool(openapi_info["files"])

    if not license_spdx:
        scanner.risk("missing_license", "medium", ".",
                     "لم يُتعرف على ترخيص واضح؛ الاستخدام التجاري وإعادة التوزيع مجهولان.")
    if not has_tests:
        scanner.risk("missing_tests", "low", ".", "لم تُرصد اختبارات في المشروع.")

    detected = {
        "name": _redact(name, 120),
        "version": version,
        "description": description,
        "python": python_info,
        "node": node_info,
        "go": go_info,
        "cli": {
            "detected": bool(cli_indicators or executables or shebangs
                             or python_info["scripts"] or node_info["bin"]),
            "indicators": {k: sorted(set(v)) for k, v in sorted(cli_indicators.items())},
            "executables": executables,
            "shebang_files": shebangs,
        },
        "http_openapi": {
            "detected": bool(openapi_info["detected"] or http_frameworks),
            "openapi": openapi_info,
            "frameworks": {k: sorted(set(v)) for k, v in sorted(http_frameworks.items())},
        },
        "mcp": {"detected": bool(mcp_indicators), "indicators": sorted(set(mcp_indicators))},
        "has_tests": has_tests,
        "files_scanned": len(scanner.files),
        "bytes_read": scanner.total_read,
        "truncated": scanner.truncated,
        "risks_dropped": scanner.risks_dropped,
        "ignored_dirs": sorted(scanner.ignored_dirs)[:100],
        "limits": {
            "max_files": MAX_FILES, "max_depth": MAX_DEPTH,
            "max_file_bytes": MAX_FILE_BYTES,
            "max_total_read_bytes": MAX_TOTAL_READ_BYTES,
        },
    }

    # ---- Proposed operations: read_only by default; writes need a human ----
    proposed: list[tuple[str, str, bool]] = []
    for route in openapi_info["paths"]:
        for verb in route["methods"]:
            label = f"{verb} {route['path']}"
            op_id = _slug(f"{verb}-{route['path']}", "route").replace("-", "_")
            proposed.append((op_id, label, verb not in {"GET", "HEAD", "OPTIONS"}))
    for script_name in sorted(python_info["scripts"]):
        proposed.append((_slug(script_name, "cli").replace("-", "_"),
                         f"CLI: {script_name}", bool(_WRITE_HINTS.search(script_name))))
    for bin_name in node_info["bin"]:
        proposed.append((_slug(bin_name, "cli").replace("-", "_"),
                         f"CLI: {bin_name}", bool(_WRITE_HINTS.search(bin_name))))
    for script_name in node_info["scripts"]:
        if script_name.lower() in _INSTALL_SCRIPT_NAMES:
            continue  # install scripts are a risk, never a proposed operation
        proposed.append((_slug(f"npm-{script_name}", "script").replace("-", "_"),
                         f"npm script: {script_name}",
                         bool(_WRITE_HINTS.search(script_name))))
    if mcp_indicators:
        proposed.append(("mcp_tools_list", "MCP: list tools (draft)", False))
    if not proposed:
        proposed.append(("inspect_project", "Inspect discovered project", False))

    operations: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    operations_truncated = max(0, len(proposed) - MAX_OPERATIONS)
    if operations_truncated:
        scanner.risk("operations_truncated", "medium", ".",
                     "عمليات مقترحة إضافية لم تُعرض بسبب الحد؛ المراجعة ناقصة.")
    for op_id, label, write in proposed[:MAX_OPERATIONS]:
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,127}", op_id):
            op_id = "op_" + op_id
        unique, suffix = op_id, 2
        while unique in used_ids:
            unique = f"{op_id}_{suffix}"
            suffix += 1
        used_ids.add(unique)
        operations.append(_operation(unique, label, write=write))

    severities = {risk["severity"] for risk in scanner.risks}
    # Dropped risks have unknown severity: fail closed to high.
    risk_class = "high" if ("high" in severities or scanner.risks_dropped) else "medium" if "medium" in severities else "low"
    digest_hex = scanner.digest.hexdigest()
    slug = _slug(name)
    owner = _slug(submitted_by, "discovery").replace("-", "_")
    if len(owner) < 3:
        owner = "discovery"
    known_license = license_spdx is not None
    manifest: dict[str, Any] = {
        "manifest_version": "3.0",
        "capability_id": f"discovery.{slug}",
        "name": _redact(name, 120) or slug,
        "description": description or "قدرة مكتشفة ثابتًا؛ مسودة حجر بانتظار مراجعة بشرية.",
        "kind": "tool",
        "tags": sorted({
            tag for tag, present in (
                ("python", python_info["detected"]), ("node", node_info["detected"]),
                ("go", go_info["detected"]),
                ("cli", detected["cli"]["detected"]),
                ("openapi", openapi_info["detected"]),
                ("mcp", bool(mcp_indicators)), ("discovery", True),
            ) if present
        }),
        "version": _semver(version),
        "publisher": _redact(submitted_by, 120) or "discovery",
        "owner": owner,
        "source": {
            "type": "internal",
            "openness": "open_source" if known_license else "internal",
            "revision": digest_hex[:40],
            "digest": f"sha256:{digest_hex}",
        },
        "license": {
            "spdx_id": license_spdx or "NOASSERTION",
            # Static SPDX identification only; approval remains a human gate.
            "obligations_reviewed": False,  # static detection is not legal review
            "commercial_use": ("restricted" if license_spdx in _COPYLEFT else "allowed")
            if known_license else "unknown",
            "redistribution": ("restricted" if license_spdx in _COPYLEFT else "allowed")
            if known_license else "unknown",
        },
        "provenance": {
            "artifact_digest": f"sha256:{digest_hex}",
            "signed": False,
            "sbom_available": False,
        },
        "connection": {
            "transport": "mcp_stdio" if mcp_indicators else "stdio",
            "entrypoint": {"command": [f"/app/bin/{slug}"]},
            "auth": {"type": "none", "secret_refs": []},
        },
        "operations": operations,
        "runtime": {
            "isolation": "container",
            "network": {"egress": "deny", "allowed_hosts": [], "ingress": "deny"},
            "filesystem": {"read_paths": ["/workspace/input"], "write_paths": []},
            "secrets": {"secret_refs": [], "delivery": "none"},
            "resources": {
                "cpu_millicores": 500, "memory_mb": 256, "disk_mb": 128,
                "gpu_count": 0, "max_concurrency": 4,
            },
        },
        "data_handling": {
            "classification": "internal", "stores_data": False,
            "retention_days": None, "trains_on_data": False,
            "deletion_supported": True, "regions": [], "subprocessors": [],
        },
        "cost": {
            "model": "internal", "currency": None,
            "estimated_cost_per_call_microunits": 0,
            "monthly_budget_cap_microunits": None,
        },
        "limits": {
            "max_input_bytes": 1048576, "max_output_bytes": 1048576,
            "max_calls_per_minute": 60, "max_concurrent_calls": 4,
            "max_timeout_seconds": 15,
        },
        "dependencies": [],
        "risk_class": risk_class,
        "lifecycle": {"status": "candidate"},
        "healthcheck": {"type": "none", "interval_seconds": 60},
    }

    try:
        from .inbox import validate_manifest

        manifest_errors = validate_manifest(manifest)
    except Exception as exc:  # validator unavailable: report, never hide
        manifest_errors = [f"validate_manifest unavailable: {exc}"]

    sbom_sorted = sorted(sbom, key=lambda c: (c["ecosystem"], c["name"].lower(), c["scope"]))
    adapter_draft = _adapter_draft(name, operations)
    report: dict[str, Any] = {
        "status": "quarantined_draft",
        "summary_ar": (
            "اكتشاف ثابت فقط: لم يُنفذ أي كود ولم يُستورد المشروع ولم تُتبع روابط رمزية. "
            "الناتج مسودة مرشحة في الحجر بانتظار مراجعة بشرية؛ لا اعتماد ولا تفعيل."
        ),
        "project_path": str(root),
        "submitted_by": _redact(submitted_by, 120),
        "detected": detected,
        "risks": scanner.risks,
        "license": {
            "spdx_id": license_spdx or "NOASSERTION",
            "detected": known_license,
            "source": license_source or None,
            "review": "static_spdx_detection_only" if known_license else "unresolved",
        },
        "sbom_components": sbom_sorted,
        "manifest": manifest,
        "manifest_errors": manifest_errors,
        "adapter_draft": adapter_draft,
        "files_written": [],
    }

    if quarantine is not None:
        if quarantine.is_symlink() or quarantine.parent.is_symlink():
            raise ValueError("quarantine_dir is a symlink; refusing to follow it")
        existed = quarantine.exists()
        quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not existed:
            os.chmod(quarantine, 0o700)
        # Never overwrite existing quarantine evidence.
        for filename in ("manifest.json", "adapter_draft.py", "discovery_report.json", "sbom.json"):
            target = quarantine / filename
            if target.exists() or target.is_symlink():
                raise ValueError(f"quarantine file already exists; refusing overwrite: {filename}")
        sbom_doc = {
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {
                "component": {
                    "type": "application", "name": _redact(name, 120),
                    "version": _semver(version),
                    "licenses": [{"license": {"id": license_spdx}}] if known_license else [],
                },
                "note_ar": "SBOM أولي من الاكتشاف الثابت دون تثبيت أي تبعية.",
            },
            "components": [
                {
                    "type": "library", "name": comp["name"],
                    "version": comp["version"], "purl": comp["purl"],
                    "scope": "required" if comp["scope"] == "runtime" else "optional",
                    "properties": [
                        {"name": "uao:ecosystem", "value": comp["ecosystem"]},
                        {"name": "uao:spec", "value": comp["spec"]},
                        {"name": "uao:source", "value": comp["source"]},
                    ],
                }
                for comp in sbom_sorted
            ],
        }
        planned = ["manifest.json", "adapter_draft.py", "discovery_report.json", "sbom.json"]
        report["files_written"] = [str(quarantine / filename) for filename in planned]
        _write_restricted(quarantine / "manifest.json",
                          json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
        _write_restricted(quarantine / "adapter_draft.py", adapter_draft)
        _write_restricted(quarantine / "sbom.json",
                          json.dumps(sbom_doc, ensure_ascii=False, indent=2) + "\n")
        _write_restricted(quarantine / "discovery_report.json",
                          json.dumps(report, ensure_ascii=False, indent=2) + "\n")

    return report


__all__ = ["discover_project", "MAX_FILES", "MAX_DEPTH", "MAX_FILE_BYTES",
           "MAX_TOTAL_READ_BYTES"]
