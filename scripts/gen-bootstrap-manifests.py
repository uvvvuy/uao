#!/usr/bin/env python3
"""Regenerate payload.manifests in bootstrap.signed.json.

Self-audit 0.10.1 extended the signed operation-manifest
terms (approval_mode, resource_patterns, data_classes,
reversible, idempotency_required, outcome_probe, ...), so
the component manifest digests changed.  The shipped
document is deliberately unsigned (signatures: []); the
owner signs the payload with `uao bootstrap sign`.  This
script recomputes the digests from the embedded demo +
universal-reference components exactly as audit export
rows them, and rewrites only payload.manifests.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from uao.audit import export_audit  # noqa: E402
from uao.canonical import strict_json_loads  # noqa: E402
from uao.demo import build_demo_system  # noqa: E402
from uao.models import component_manifest_digest  # noqa: E402
from uao.scenarios import build_universal_system  # noqa: E402


def manifest_rows() -> list[dict]:
    rows: list[dict] = []
    for builder, name in ((build_universal_system, "u.db"),
                          (build_demo_system, "d.db")):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / name
            builder(state)
            out = Path(tmp) / "audit.jsonl"
            export_audit(str(state), str(out))
            rows.extend(
                strict_json_loads(line)
                for line in out.read_text(
                    encoding="utf-8").splitlines()
                if line.strip())
    return [r for r in rows if r.get("row") == "operation_manifest"]


def main() -> int:
    by_component: dict[str, list[dict]] = {}
    for row in manifest_rows():
        by_component.setdefault(
            str(row["component_id"]), []).append(row)
    manifests = {
        component_id: component_manifest_digest(
            component_id, str(rows[0]["version"]), rows)
        for component_id, rows in sorted(by_component.items())
    }
    path = ROOT / "src" / "uao" / "data" / "bootstrap.signed.json"
    document = strict_json_loads(path.read_text(encoding="utf-8"))
    document["payload"]["manifests"] = manifests
    document["payload"]["components"] = sorted(manifests)
    path.write_text(
        json.dumps(document, ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8")
    print(f"bootstrap manifests regenerated: {len(manifests)} "
          "components")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
