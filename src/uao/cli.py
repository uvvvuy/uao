"""Command line interface for the UAO walking skeleton."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .demo import build_demo_system, run_demo
from .inbox import discover_inbox, load_manifest, validate_manifest
from .errors import StorageError
from .registry import CapabilityRegistry
from .storage import SQLiteStore

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _print(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="uao", description="UAO walking skeleton")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run the end-to-end local demo")
    demo.add_argument(
        "--state",
        help="SQLite state path; repeated runs replay recorded effects instead of repeating them",
    )
    status = sub.add_parser("status", help="show durable state without opening a writer")
    status.add_argument("--state", required=True, help="SQLite state path")
    sub.add_parser("list-capabilities", help="list demo components and quarantined inbox items")

    validate = sub.add_parser("validate-manifest", help="validate one manifest without executing it")
    validate.add_argument("path")

    scan = sub.add_parser("scan-inbox", help="discover inbox manifests and quarantine them")
    scan.add_argument("--inbox", default=str(PROJECT_ROOT / "capabilities" / "inbox"))

    args = parser.parse_args(argv)

    if args.command == "demo":
        try:
            _print(run_demo(args.state))
        except StorageError as exc:
            _print({"valid": False, "errors": [str(exc)]})
            return 1
        return 0

    if args.command == "status":
        try:
            with SQLiteStore(args.state, read_only=True) as store:
                summary = store.summary()
        except StorageError as exc:
            _print({"valid": False, "errors": [str(exc)]})
            return 1
        _print(summary)
        return 0 if summary["audit_chain_valid"] else 1

    if args.command == "validate-manifest":
        path = Path(args.path)
        try:
            data = load_manifest(path)
            errors = validate_manifest(data)
        except Exception as exc:
            _print({"path": str(path), "valid": False, "errors": [str(exc)]})
            return 1
        _print({"path": str(path), "valid": not errors, "errors": errors})
        return 0 if not errors else 1

    if args.command == "scan-inbox":
        registry = CapabilityRegistry()
        reports = discover_inbox(Path(args.inbox), registry)
        _print(
            {
                "reports": [report.__dict__ for report in reports],
                "counts": registry.counts(),
                "components": registry.list_components(),
                "note": "Discovered items are quarantined only; nothing was executed or enabled.",
            }
        )
        return 0

    if args.command == "list-capabilities":
        system = build_demo_system()
        reports = discover_inbox(PROJECT_ROOT / "capabilities" / "inbox", system.registry)
        _print(
            {
                "counts": system.registry.counts(),
                "components": system.registry.list_components(),
                "inbox_reports": [report.__dict__ for report in reports],
            }
        )
        return 0

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
