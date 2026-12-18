"""Command line interface for the UAO walking skeleton."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .benchmark import DEFAULT_ITERATIONS, format_benchmark_ar, run_benchmark
from .demo import build_demo_system, run_demo
from .errors import StorageError, UAOError
from .inbox import InboxPipeline, discover_inbox, load_manifest, validate_manifest
from .registry import CapabilityRegistry
from .schema_validation import load_contract_schemas, validate_contract
from .storage import SQLiteStore

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INBOX = PROJECT_ROOT / "capabilities" / "inbox"


def _print(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


def _load_json_or_manifest(path: Path) -> Any:
    if path.suffix.lower() == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    return load_manifest(path)


def _component_payload(component: Any, pipeline: InboxPipeline) -> dict[str, Any]:
    status = pipeline.status(component.id, component.version)["components"][0]
    return {
        "valid": True,
        "message_ar": f"تم الانتقال إلى حالة: {status['state_ar']}. {status['next_step_ar']}",
        "component": status,
    }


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
    sub.add_parser("list-contracts", help="list the 13 UAO contract schemas")

    benchmark = sub.add_parser(
        "benchmark",
        help="قياس محلي أولي لمهام مرجعية عبر البوابة؛ لا يثبت حجمًا ولا يغلق S0-013",
    )
    benchmark.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"عدد تكرارات كل مهمة مرجعية (الافتراضي {DEFAULT_ITERATIONS})",
    )
    benchmark.add_argument(
        "--json",
        action="store_true",
        help="طباعة تقرير JSON الكامل بدل الملخص العربي",
    )
    benchmark.add_argument(
        "--report",
        help="حفظ تقرير JSON في هذا المسار أيضًا",
    )
    benchmark.add_argument(
        "--state",
        help="مسار SQLite للاحتفاظ بحالة القياس؛ الافتراضي حالة مؤقتة تُحذف بعد القياس",
    )

    validate = sub.add_parser(
        "validate-manifest",
        help="validate one capability manifest against the full v0.4 contract and safety rules",
    )
    validate.add_argument("path")

    validate_contract_parser = sub.add_parser(
        "validate-contract", help="validate a JSON/YAML file against one named UAO contract"
    )
    validate_contract_parser.add_argument("contract", help="contract name, e.g. approval")
    validate_contract_parser.add_argument("path")

    scan = sub.add_parser("scan-inbox", help="discover inbox manifests and quarantine them")
    scan.add_argument("--inbox", default=str(DEFAULT_INBOX))
    scan.add_argument("--state", help="optional SQLite state path for durable quarantine")
    scan.add_argument("--submitted-by", default="inbox", help="identity submitting the manifests")

    inbox = sub.add_parser(
        "inbox",
        help="governed inbox pipeline: scan, status, inspect, test, approve, enable, reject",
    )
    inbox_sub = inbox.add_subparsers(dest="inbox_command", required=True)

    inbox_scan = inbox_sub.add_parser("scan", help="اكتشاف القدرات وحجرها دون تنفيذها")
    inbox_scan.add_argument("--inbox", default=str(DEFAULT_INBOX))
    inbox_scan.add_argument("--state", required=True, help="SQLite state path")
    inbox_scan.add_argument("--submitted-by", required=True, help="هوية مقدّم القدرة")

    inbox_status = inbox_sub.add_parser("status", help="عرض حالة قدرات inbox والخطوة التالية")
    inbox_status.add_argument("--state", required=True, help="SQLite state path")
    inbox_status.add_argument("--id", dest="component_id")
    inbox_status.add_argument("--version")

    for action, help_text in (
        ("inspect", "فحص قدرة محجورة فحصًا كاملًا"),
        ("test", "اختبار عقد القدرة دون تنفيذ كودها"),
        ("approve", "اعتماد قدرة مختبرة؛ يجب أن يختلف المعتمِد عن المقدّم"),
        ("enable", "تفعيل قدرة معتمدة كخطوة منفصلة"),
        ("reject", "رفض قدرة مع ذكر السبب"),
    ):
        action_parser = inbox_sub.add_parser(action, help=help_text)
        action_parser.add_argument("--state", required=True, help="SQLite state path")
        action_parser.add_argument("--id", dest="component_id", required=True)
        action_parser.add_argument("--version")
        action_parser.add_argument("--actor", required=True, help="هوية منفّذ هذه الخطوة")
        if action == "reject":
            action_parser.add_argument("--reason", required=True)

    args = parser.parse_args(argv)

    try:
        if args.command == "demo":
            _print(run_demo(args.state))
            return 0

        if args.command == "benchmark":
            report = run_benchmark(args.iterations, state_path=args.state)
            if args.report:
                report_path = Path(args.report).expanduser()
                report_path.parent.mkdir(parents=True, exist_ok=True)
                report_path.write_text(
                    json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                report = {**report, "report_path": str(report_path)}
            if args.json:
                _print(report)
            else:
                print(format_benchmark_ar(report))
                if args.report:
                    print(f"حُفظ تقرير JSON الكامل في: {report['report_path']}")
            return 0 if report["totals"]["failures"] == 0 else 1

        if args.command == "status":
            with SQLiteStore(args.state, read_only=True) as store:
                summary = store.summary()
            _print(summary)
            return 0 if summary["audit_chain_valid"] else 1

        if args.command == "list-contracts":
            schemas = load_contract_schemas()
            _print(
                {
                    "contracts": [
                        {"name": name, "title": schema.get("title", name)}
                        for name, schema in sorted(schemas.items())
                    ],
                    "count": len(schemas),
                    "message_ar": "هذه هي عقود UAO الثلاثة عشر التي يتحقق منها المدقق المحلي.",
                }
            )
            return 0

        if args.command == "validate-manifest":
            path = Path(args.path)
            data = load_manifest(path)
            errors = validate_manifest(data)
            _print(
                {
                    "path": str(path),
                    "valid": not errors,
                    "errors": errors,
                    "message_ar": (
                        "البيان صالح عقديًا وأمنيًا، لكنه لا يُفعَّل تلقائيًا؛ يدخل الحجر أولًا."
                        if not errors
                        else "البيان غير صالح؛ راجع الأخطاء ومسارات الحقول قبل إعادة تقديمه."
                    ),
                }
            )
            return 0 if not errors else 1

        if args.command == "validate-contract":
            path = Path(args.path)
            data = _load_json_or_manifest(path)
            errors = validate_contract(args.contract, data)
            _print(
                {
                    "contract": args.contract,
                    "path": str(path),
                    "valid": not errors,
                    "errors": errors,
                    "message_ar": (
                        "الملف مطابق للعقد المطلوب."
                        if not errors
                        else "الملف غير مطابق للعقد؛ راجع مسارات الحقول في الأخطاء."
                    ),
                }
            )
            return 0 if not errors else 1

        if args.command == "scan-inbox":
            if args.state:
                with SQLiteStore(args.state) as store:
                    registry = CapabilityRegistry(store)
                    pipeline = InboxPipeline(registry)
                    reports = pipeline.scan(Path(args.inbox), submitted_by=args.submitted_by)
                    payload = {
                        "reports": [report.__dict__ for report in reports],
                        "counts": registry.counts(),
                        "inbox": pipeline.status(),
                        "message_ar": "تم اكتشاف القدرات الصالحة وحجرها فقط؛ لم يُنفَّذ أو يُفعَّل أي شيء.",
                    }
            else:
                registry = CapabilityRegistry()
                reports = discover_inbox(
                    Path(args.inbox), registry, submitted_by=args.submitted_by
                )
                payload = {
                    "reports": [report.__dict__ for report in reports],
                    "counts": registry.counts(),
                    "components": registry.list_components(),
                    "message_ar": "تم اكتشاف القدرات الصالحة وحجرها فقط؛ لم يُنفَّذ أو يُفعَّل أي شيء.",
                }
            _print(payload)
            return 0

        if args.command == "list-capabilities":
            system = build_demo_system()
            reports = discover_inbox(DEFAULT_INBOX, system.registry)
            _print(
                {
                    "counts": system.registry.counts(),
                    "components": system.registry.list_components(),
                    "inbox_reports": [report.__dict__ for report in reports],
                }
            )
            return 0

        if args.command == "inbox":
            if args.inbox_command == "status":
                with SQLiteStore(args.state, read_only=True) as store:
                    pipeline = InboxPipeline(CapabilityRegistry(store))
                    payload = pipeline.status(args.component_id, args.version)
                _print(
                    {
                        "valid": True,
                        "message_ar": "هذه حالة قدرات inbox والانتقالات المسموحة والخطوة التالية لكل قدرة.",
                        **payload,
                    }
                )
                return 0

            with SQLiteStore(args.state) as store:
                registry = CapabilityRegistry(store)
                pipeline = InboxPipeline(registry)
                if args.inbox_command == "scan":
                    reports = pipeline.scan(Path(args.inbox), submitted_by=args.submitted_by)
                    _print(
                        {
                            "valid": all(report.valid for report in reports),
                            "reports": [report.__dict__ for report in reports],
                            "inbox": pipeline.status(),
                            "message_ar": "تم الاكتشاف والحجر فقط؛ الخطوة التالية هي الفحص، لا التفعيل.",
                        }
                    )
                    return 0 if all(report.valid for report in reports) else 1
                if args.inbox_command == "inspect":
                    component = pipeline.inspect(
                        args.component_id, actor=args.actor, version=args.version
                    )
                elif args.inbox_command == "test":
                    component = pipeline.contract_test(
                        args.component_id, actor=args.actor, version=args.version
                    )
                elif args.inbox_command == "approve":
                    component = pipeline.approve(
                        args.component_id, approver=args.actor, version=args.version
                    )
                elif args.inbox_command == "enable":
                    component = pipeline.enable(
                        args.component_id, actor=args.actor, version=args.version
                    )
                elif args.inbox_command == "reject":
                    component = pipeline.reject(
                        args.component_id,
                        actor=args.actor,
                        reason=args.reason,
                        version=args.version,
                    )
                else:  # pragma: no cover - argparse constrains this
                    parser.error(f"unknown inbox command {args.inbox_command}")
                    return 2
                _print(_component_payload(component, pipeline))
                return 0
    except (UAOError, OSError, ValueError) as exc:
        _print(
            {
                "valid": False,
                "errors": [str(exc)],
                "message_ar": "توقفت الخطوة بأمان ولم تُغيَّر الحالة؛ راجع سبب الرفض.",
            }
        )
        return 1

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
