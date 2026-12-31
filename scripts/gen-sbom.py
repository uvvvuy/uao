#!/usr/bin/env python3
"""Generate the committed deterministic SBOM (sbom.cdx.json).

UAO has no third-party dependencies (pyproject ``dependencies =
[]``, standard library only), so the honest SBOM is the root
component alone with zero external components and license
NOASSERTION: the licence is an owner decision that has not been
made, and this script does not invent one (F-06).  Output is
deterministic for a given package version (fixed serial derived
from name+version, fixed timestamp of the release date below), so
``--check`` can prove the committed file matches regeneration.

    python3 scripts/gen-sbom.py [--write|--check]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.supply_chain import generate_cyclonedx  # noqa: E402

def release_date(version: str) -> datetime:
    """Date of *version* from its CHANGELOG entry.

    Derived, not a fixed constant: a hardcoded date went stale
    (0.10.34 audit INFO-04: SBOM dated 2026-12-27 for a release
    dated 2026-12-31).
    """
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(
        rf"^## {re.escape(version)} — .* \((\d{{4}}-\d{{2}}-\d{{2}})\)",
        text, re.M)
    if not match:
        raise SystemExit(f"no dated CHANGELOG entry for {version}")
    return datetime.strptime(
        match.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)


def package_version() -> str:
    text = (ROOT / "src" / "uao" / "__init__.py").read_text(
        encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.M)
    if not match:
        raise SystemExit("cannot read __version__")
    return match.group(1)


def render() -> str:
    version = package_version()
    serial = uuid.uuid5(
        uuid.NAMESPACE_URL, f"https://example.invalid/uao-sbom/{version}")
    document = generate_cyclonedx(
        [],
        root_name="uao",
        root_version=version,
        root_license=None,  # NOASSERTION: owner decision, not invented
        serial_number=f"urn:uuid:{serial}",
        now=release_date(version),
    )
    document["metadata"]["properties"].append({
        "name": "uao:dependencies",
        "value": "none: standard library only "
                 "(pyproject dependencies = [])",
    })
    document["metadata"]["properties"].append({
        "name": "uao:license_note",
        "value": "NOASSERTION: licence is an owner decision that "
                 "has not been made; no LICENSE is invented here",
    })
    return json.dumps(document, ensure_ascii=False, indent=2,
                      sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    target = ROOT / "sbom.cdx.json"
    rendered = render()
    if args.check:
        if not target.is_file() or \
                target.read_text(encoding="utf-8") != rendered:
            print("sbom.cdx.json does not match regeneration; "
                  "run python3 scripts/gen-sbom.py --write", file=sys.stderr)
            return 1
        print("sbom.cdx.json matches deterministic regeneration")
        return 0
    target.write_text(rendered, encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
