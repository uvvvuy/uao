#!/usr/bin/env python3
"""Generate the factual section of STATUS.md (P0/P11): numbers, not prose.

Reads release.json when present (scalar verdict fields only) and otherwise
falls back to light local checks: package version (single source in
src/uao/__init__.py), test count by AST, git HEAD if available, and an
environment fingerprint.  The generated block lives between
<!-- GENERATED:BEGIN --> and <!-- GENERATED:END --> markers.

    python3 scripts/gen-status.py --write [--status PATH] [--release PATH]
    python3 scripts/gen-status.py --check [--status PATH] [--release PATH]

--check exits 1 when the block is missing or stale (the date is day-granular
so a same-day check is stable).  --write replaces the block, or appends it
when the markers are absent.  Standard library only.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import platform
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEGIN = "<!-- GENERATED:BEGIN -->"
END = "<!-- GENERATED:END -->"


def package_version(root: Path) -> str:
    text = (root / "src" / "uao" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, flags=re.MULTILINE)
    if not match:
        raise SystemExit("__version__ not found in src/uao/__init__.py")
    return match.group(1)


def count_tests(root: Path) -> int:
    total = 0
    for path in sorted((root / "tests").glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                total += 1
    return total


def git_head(root: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root,
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    sha = result.stdout.strip()
    return sha if result.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", sha) else None


def release_summary(release_path: Path) -> dict | None:
    if not release_path.is_file():
        return None
    try:
        data = json.loads(release_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"error": "release.json unreadable"}
    if not isinstance(data, dict):
        return {"error": "release.json is not an object"}
    # Scalars only: never echo nested report bodies into STATUS.
    return {
        key: data[key]
        for key in ("ok", "passed", "verdict", "kind", "generated_at", "version")
        if isinstance(data.get(key), (bool, int, float, str))
    } or {"present": True}


def generated_block(root: Path, release_path: Path) -> str:
    release = release_summary(release_path)
    lines = [
        BEGIN,
        "## أرقام فعلية (مولّدة آليًا — لا تُحرَّر يدويًا)",
        "",
        f"- التاريخ: {date.today().isoformat()}",
        f"- إصدار الحزمة (`__version__`): {package_version(root)}",
        f"- عدد اختبارات `tests/test_*.py` (عدّ AST، لا تشغيل): {count_tests(root)}",
        f"- git HEAD: {git_head(root) or 'غير متاح'}",
        f"- البيئة: Python {platform.python_version()}، "
        f"{platform.platform()}، cpu_count={os.cpu_count()}",
    ]
    if release is None:
        lines.append("- release.json: غير موجود؛ الأرقام أعلاه من فحوصات خفيفة محلية فقط، "
                     "وليست نتيجة release-check.")
    else:
        lines.append(f"- release.json: `{json.dumps(release, ensure_ascii=False, sort_keys=True)}`")
    lines.append(END)
    return "\n".join(lines)


def splice(text: str, block: str) -> str:
    pattern = re.compile(re.escape(BEGIN) + r".*?" + re.escape(END), flags=re.DOTALL)
    if pattern.search(text):
        return pattern.sub(lambda _m: block, text, count=1)
    return text.rstrip("\n") + "\n\n" + block + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true",
                      help="exit 1 if the generated block is missing/stale")
    mode.add_argument("--write", action="store_true",
                      help="write/refresh the generated block")
    parser.add_argument("--status", default=str(ROOT / "STATUS.md"))
    parser.add_argument("--release", default=str(ROOT / "release.json"))
    parser.add_argument("--root", default=str(ROOT),
                        help="project root for version/test counting")
    args = parser.parse_args(argv)

    status_path = Path(args.status)
    block = generated_block(Path(args.root), Path(args.release))
    current = status_path.read_text(encoding="utf-8") if status_path.is_file() else ""
    updated = splice(current, block)
    if args.check:
        if updated == current:
            print("STATUS generated block is current")
            return 0
        print("STATUS generated block is missing or stale; run gen-status.py --write",
              file=sys.stderr)
        return 1
    status_path.write_text(updated, encoding="utf-8")
    print(f"wrote generated block to {status_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
