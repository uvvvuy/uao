"""Command line interface for the UAO walking skeleton."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

from .benchmark import DEFAULT_ITERATIONS, format_benchmark_ar, run_benchmark
from .canonical import scrub_text, scrub_value
from .chaos import write_report_json
from .models import Identity
from .demo import build_demo_system, run_demo
from .errors import StorageError, UAOError
from .inbox import InboxPipeline, discover_inbox, load_manifest, sign_inbox_envelope, validate_manifest
from .registry import CapabilityRegistry
from .scale import format_scale_ar, run_scale_test
from .scenarios import format_acceptance_ar, run_acceptance
from .schema_validation import load_contract_schemas, validate_contract
from .storage import SQLiteStore
from .ops import backup_state, gate_report, health_report, restore_state
from .planner import GoalPlanner, GoalSpec
from .vault import IdentityKeyring, SecretBroker, load_key_material

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INBOX = PROJECT_ROOT / "capabilities" / "inbox"


def _print(payload: object) -> None:
    # Final scrub guard: no command prints a secret-shaped value or a
    # secret-named field verbatim, whatever a subsystem returned.
    print(json.dumps(scrub_value(payload), ensure_ascii=False, indent=2,
                     sort_keys=True, default=str))


def _write_report(path: str, report: dict[str, Any]) -> str:
    """Atomic 0600 report write refusing symlinks (see chaos helper)."""
    return str(write_report_json(path, report))


def _checks_all_pass(report: Any) -> bool:
    if not isinstance(report, dict):
        return False
    checks = report.get("checks")
    return bool(
        isinstance(checks, list) and checks
        and all(isinstance(c, dict) and c.get("status") == "pass"
                for c in checks)
    )


def _load_json_or_manifest(path: Path) -> Any:
    if path.suffix.lower() == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    return load_manifest(path)


def _read_identity_key_file(path: str) -> bytes:
    """0600 key file, at least 32 bytes; never printed or logged."""
    info = os.stat(path)
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise UAOError(f"key file {path} must have 0600 permissions")
    key = Path(path).read_bytes().rstrip(b"\r\n")
    if len(key) < 32:
        raise UAOError("identity key file must contain at least 32 bytes")
    return key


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

    bench = sub.add_parser(
        "bench",
        help="قياس قابل للإعادة: تكرار benchmark ووسيط ومدى وبصمة بيئة JSON",
    )
    bench.add_argument("--runs", type=int, default=5,
                       help="عدد مرات تكرار القياس (1..20، الافتراضي 5)")
    bench.add_argument("--iterations", type=int, default=5,
                       help="تكرارات كل مهمة داخل كل تشغيل (الافتراضي 5)")

    capabilities = sub.add_parser(
        "capabilities", help="عرض القدرات المرتبطة وأنواعها وحالتها بالعربية"
    )
    capabilities.add_argument("--state", help="مسار SQLite اختياري")
    capabilities.add_argument("--json", action="store_true", help="إخراج JSON")

    plan_demo = sub.add_parser(
        "plan-demo",
        help="سيناريو شامل: شركة وأداة برمجة ووكيل ونموذج وHTTP وخوارزمية وworkflow",
    )
    plan_demo.add_argument("--state", help="مسار SQLite اختياري لحفظ الخطة والحالة")
    plan_demo.add_argument("--json", action="store_true", help="إخراج JSON")

    plan_status = sub.add_parser("plan-status", help="عرض حالة خطة محفوظة")
    plan_status.add_argument("--state", required=True, help="مسار SQLite")
    plan_status.add_argument("--id", dest="plan_id", required=True, help="معرف الخطة")

    scale = sub.add_parser(
        "scale-test",
        help="إثبات حجم محلي: 1000 وكيل و1000 أداة واكتشاف صغير وتنفيذ متزامن",
    )
    scale.add_argument("--agents", type=int, default=1000)
    scale.add_argument("--tools", type=int, default=1000)
    scale.add_argument("--tasks", type=int, default=500)
    scale.add_argument("--concurrency", type=int, default=32)
    scale.add_argument("--json", action="store_true", help="إخراج JSON")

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
        action_parser.add_argument(
            "--key-file", required=True,
            help="ملف مفتاح هوية المنفّذ (0600)؛ الانتقال يوقّع ظرفًا ولا يقبل اسمًا حرًا")
        action_parser.add_argument(
            "--actor-kind", default="human",
            choices=("user", "human", "system"),
            help="نوع هوية المنفّذ الصريحة")
        if action == "approve":
            action_parser.add_argument(
                "--second-approver",
                help="هوية موافِق ثانٍ مختلفة؛ إلزامية للقدرات dual-human")
            action_parser.add_argument(
                "--second-approver-kind", default="human",
                choices=("user", "human"),
                help="نوع هوية الموافِق الثاني")
            action_parser.add_argument(
                "--second-key-file",
                help="ملف مفتاح الموافِق الثاني (0600)؛ إلزامي مع --second-approver")
        if action == "reject":
            action_parser.add_argument("--reason", required=True)

    goal_review = sub.add_parser("goal-review", help="مراجعة هدف منظم وتحويله إلى DAG قبل التنفيذ")
    goal_review.add_argument("path", help="ملف JSON للهدف المنظم")
    goal_review.add_argument("--state", help="مسار SQLite اختياري لكتالوج القدرات المحلي")

    conformance = sub.add_parser(
        "conformance",
        help="حزم المجالات: عرض المدمجة أو التحقق من حزمة JSON (P8)")
    conformance.add_argument("--pack", help="مسار حزمة مجال JSON للتحقق منها")

    backup = sub.add_parser("backup", help="نسخ احتياطي متسق لحالة SQLite مع بصمة")
    backup.add_argument("--state", required=True)
    backup.add_argument("--out", required=True)
    restore = sub.add_parser("restore", help="استعادة نسخة بعد التحقق من البصمة والتدقيق")
    restore.add_argument("--backup", required=True)
    restore.add_argument("--state", required=True)
    restore.add_argument("--overwrite", action="store_true")
    health = sub.add_parser("health", help="صحة ومقاييس وتنبيهات محلية")
    health.add_argument("--state", required=True)
    gate = sub.add_parser("gate-report", help="تقرير بوابة محلي قابل للقراءة آليًا")
    gate.add_argument("--state")
    gate.add_argument("--tests", type=int,
                      help="عدد اختبارات مُدّعى؛ لا يُحتسب دليلًا ولا يخضّر البوابة")
    gate.add_argument("--out")

    serve = sub.add_parser(
        "serve", help="خدمة API محلية موقعة + واجهة ويب عربية لغير التقني"
    )
    serve.add_argument("--state", default=os.environ.get("UAO_STATE", "uao-state.db"))
    serve.add_argument("--queue", default=os.environ.get("UAO_QUEUE"),
                       help="مسار طابور العمال؛ بدونه التنفيذ sync فقط")
    serve.add_argument("--host", default=os.environ.get("UAO_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int,
                       default=int(os.environ.get("UAO_PORT", "8765")))
    serve.add_argument("--identities-file",
                       help="ملف JSON هويات بصلاحيات 0600؛ أو متغير UAO_API_IDENTITIES")
    serve.add_argument("--tls-cert", help="شهادة TLS محلية؛ إلزامية لأي ربط غير محلي")
    serve.add_argument("--tls-key", help="مفتاح TLS بصلاحيات 0600")
    serve.add_argument("--tls-client-ca", help="CA اختياري لشهادات العملاء mTLS")
    serve.add_argument("--cors-origins",
                       help="أصول CORS مسموحة مفصولة بفواصل؛ الافتراضي مغلق")

    worker = sub.add_parser(
        "worker", help="عامل متعدد العمليات على مضيف واحد بطابور دائم وlease/fencing"
    )
    worker.add_argument("--queue", required=True, help="مسار طابور SQLite")
    worker.add_argument("--worker-id")
    worker.add_argument("--lease", type=float, default=30.0, help="ثواني عقد الإيجار")
    worker.add_argument("--max-jobs", type=int)
    worker.add_argument("--idle-timeout", type=float,
                        help="إيقاف بعد ثواني خمول؛ بدونه يعمل حتى الإيقاف اليدوي")

    queue_cmd = sub.add_parser("queue", help="حالة طابور العمال والمهام")
    queue_cmd.add_argument("--queue", required=True)

    discover = sub.add_parser(
        "discover",
        help="اكتشاف ثابت آمن لمشروع/مجلد مجهول: manifest وadapter مسودة في الحجر",
    )
    discover.add_argument("path")
    discover.add_argument("--quarantine", help="مجلد حجر لكتابة المسودات")
    discover.add_argument("--submitted-by", default="discovery")

    evaluate = sub.add_parser(
        "evaluate", help="تقييم جودة: مهام ذهبية/عدائية ورفض صحيح وهلوسة تشغيلية"
    )
    evaluate.add_argument("--state", help="مسار SQLite اختياري")
    evaluate.add_argument("--json", action="store_true")
    evaluate.add_argument("--out", help="حفظ تقرير JSON")

    anchor = sub.add_parser(
        "anchor", help="مرساة تدقيق خارجية موقعة: إنشاء/تحقق/تدوير")
    anchor_sub = anchor.add_subparsers(dest="anchor_command", required=True)
    for name, help_text in (
        ("keygen", "إنشاء ملف مفتاح مرساة 0600 (احفظه خارج الجهاز)"),
        ("create", "تثبيت بصمة رأس التدقيق في مرساة موقعة"),
        ("verify", "تحقق مستقل يكشف العبث والحذف والتراجع"),
        ("rotate", "أرشفة المراسي القديمة ببيان موقّع"),
    ):
        item = anchor_sub.add_parser(name, help=help_text)
        item.add_argument("--key-file", required=True, help="ملف مفتاح 0600")
        if name in {"create", "verify"}:
            item.add_argument("--state", required=True, help="قاعدة SQLite")
            item.add_argument("--dir", required=True, help="مجلد المراسي 0700")
        if name == "create":
            item.add_argument("--max-keep", type=int, default=30)
        if name == "rotate":
            item.add_argument("--dir", required=True)
            item.add_argument("--max-keep", type=int, default=30)

    supply = sub.add_parser(
        "supply-chain",
        help="SBOM وسياسة تراخيص وثغرات محلية وقرار حجر دون شبكة")
    supply.add_argument("--components", required=True,
                        help="ملف JSON قائمة مكونات مكتشفة/قدرات")
    supply.add_argument("--vulnerabilities",
                        help="ملف JSON ثغرات محلي (دون شبكة)")
    supply.add_argument("--sbom-dir", help="كتابة CycloneDX وSPDX هنا")
    supply.add_argument("--json", action="store_true")

    chaos = sub.add_parser(
        "chaos", help="فوضى وحمل محلي: قتل عامل وقفل وامتلاء وحقن وSSRF")
    chaos.add_argument("--jobs", type=int, default=240)
    chaos.add_argument("--workers", type=int, default=8)
    chaos.add_argument("--json", action="store_true")
    chaos.add_argument("--out", help="حفظ تقرير JSON")

    release = sub.add_parser(
        "release-check",
        help="فحص إصدار واحد: اختبارات وتقييم وحجم وقياس وفوضى وبوابة")
    release.add_argument("--json", action="store_true")
    release.add_argument("--out", help="حفظ تقرير JSON")
    release.add_argument("--skip-tests", action="store_true",
                         help="تخطي الاختبارات؛ النتيجة لن تكون ناجحة أبدًا")

    cluster = sub.add_parser(
        "cluster",
        help="بروتوكول توزيع متعدد العقد: منسق وعمال بعيدون وحصص وعزل أقسام")
    cluster_sub = cluster.add_subparsers(dest="cluster_command", required=True)
    c_serve = cluster_sub.add_parser("serve", help="تشغيل منسق العنقود الموقّع")
    c_serve.add_argument("--state", required=True, help="مسار قاعدة حالة العنقود")
    c_serve.add_argument("--host", default="127.0.0.1")
    c_serve.add_argument("--port", type=int, default=8765)
    c_serve.add_argument("--nodes-env", default="UAO_CLUSTER_NODES",
                         help="متغير بيئة بصيغة node-id:key,node2:key2")
    c_serve.add_argument("--operator-env", default="UAO_CLUSTER_OPERATOR_KEY",
                         help="متغير بيئة مفتاح المشغّل")
    c_serve.add_argument("--partitions", type=int, default=6)
    c_serve.add_argument("--tls-cert", help="شهادة TLS محلية")
    c_serve.add_argument("--tls-key", help="مفتاح TLS محلي 0600")
    c_worker = cluster_sub.add_parser("worker", help="تشغيل عامل بعيد موقّع")
    c_worker.add_argument("--url", required=True, help="رابط المنسق")
    c_worker.add_argument("--node", required=True, help="معرف العقدة المهيأة")
    c_worker.add_argument("--key-env", default="UAO_NODE_KEY",
                          help="متغير بيئة مفتاح العقدة")
    c_worker.add_argument(
        "--capabilities", default="compute,gateway-read",
        help="قدرات مفصولة بفواصل؛ الافتراضي قراءة/حساب فقط، وقدرات "
             "الأثر effect-* تتطلب طلبًا صريحًا و--effect-file صريحًا")
    c_worker.add_argument("--effect-file",
                          help="ملف أثر صريح؛ إلزامي مع قدرات effect-*")
    c_worker.add_argument("--lease-seconds", type=float, default=15.0)
    c_worker.add_argument("--duration", type=float, help="مدة التشغيل بالثواني")
    c_worker.add_argument("--max-tasks", type=int, help="أقصى مهام ثم توقف")
    c_status = cluster_sub.add_parser("status", help="حالة العنقود والعقد والأقسام")
    c_status.add_argument("--url", required=True)
    c_status.add_argument("--key-env", default="UAO_CLUSTER_OPERATOR_KEY")
    c_submit = cluster_sub.add_parser("submit", help="إرسال مهمة إلى العنقود")
    c_submit.add_argument("--url", required=True)
    c_submit.add_argument("--key-env", default="UAO_CLUSTER_OPERATOR_KEY")
    c_submit.add_argument("--tenant", required=True)
    c_submit.add_argument("--deployment", default="dep-1")
    c_submit.add_argument("--capability", default="compute")
    c_submit.add_argument("--operation", default="sum")
    c_submit.add_argument(
        "--payload-json",
        help="حمولة JSON في argv (تحذير: تظهر في shell history وps؛ "
             "فضّل --payload-stdin أو --payload-file)")
    c_submit.add_argument("--payload-file",
                          help="ملف JSON بصلاحيات 0600 ودون symlink")
    c_submit.add_argument("--payload-stdin", action="store_true",
                          help="قراءة حمولة JSON من stdin")
    c_submit.add_argument("--idempotency-key", required=True)
    c_submit.add_argument("--provider", default="local")
    c_test = cluster_sub.add_parser(
        "test", help="اختبار عنقود محلي: 3 عقد وقتل وعزل وحصص وحمل")
    c_test.add_argument("--tasks", type=int, default=60)
    c_test.add_argument("--nodes", type=int, default=3)
    c_test.add_argument("--json", action="store_true")
    c_test.add_argument("--out", help="حفظ تقرير JSON")
    cluster_sub.add_parser(
        "container-check", help="فحص بيئة حاويات اختيارية دون اعتماد عليها")

    vault = sub.add_parser("vault", help="خزنة أسرار محلية مشفرة؛ المراجع فقط تظهر")
    vault_sub = vault.add_subparsers(dest="vault_command", required=True)
    for name, help_text in (
        ("list", "عرض مراجع الأسرار دون قيم"),
        ("put", "حفظ سر من متغير بيئة أو stdin"),
        ("rotate", "تدوير سر من متغير بيئة أو stdin"),
        ("revoke", "إبطال سر وكل منحه"),
        ("grant", "منح مقيد بقدرة وعملية"),
        ("revoke-grant", "إبطال منح"),
    ):
        item = vault_sub.add_parser(name, help=help_text)
        item.add_argument("--vault", required=True, help="مسار ملف الخزنة")
        item.add_argument("--password-env", help="اسم متغير بيئة كلمة المرور")
        item.add_argument("--key-file", help="ملف مفتاح بصلاحيات 0600")
        if name in {"put", "rotate", "revoke", "grant"}:
            item.add_argument("--ref", required=True, help="secret://name")
        if name in {"put", "rotate"}:
            item.add_argument("--secret-env", help="اسم متغير بيئة يحمل القيمة؛ وإلا stdin")
        if name == "grant":
            item.add_argument("--component", required=True)
            item.add_argument("--operation", required=True)
            item.add_argument("--actor", required=True,
                              help="هوية محددة واحدة؛ لا يُقبل *")
            item.add_argument("--ttl", type=int, default=900)
            item.add_argument("--max-uses", type=int, default=1)
        if name == "revoke-grant":
            item.add_argument("--grant-id", required=True)

    args = parser.parse_args(argv)

    try:
        if args.command == "demo":
            report = run_demo(args.state)
            _print(report)
            return 0 if report.get("ok") is True and report.get("audit_chain_valid") is True else 1

        if args.command == "capabilities":
            from .scenarios import build_universal_system

            system = build_universal_system(args.state, mode="service")
            try:
                payload = {
                    "counts": system.registry.counts(),
                    "catalog": system.catalog.counts(),
                    "components": system.registry.list_components(),
                    "message_ar": (
                        "هذه القدرات المرتبطة محليًا. أي قدرة جديدة تحتاج واجهة "
                        "وصول وصلاحية وبيانات واعتمادًا قبل تفعيلها؛ لا شيء يعمل "
                        "بلا ربط حقيقي."
                    ),
                }
            finally:
                system.close()
            if args.json:
                _print(payload)
            else:
                counts = payload["counts"]
                print("قدرات UAO المرتبطة محليًا")
                print(f"- المكونات: {counts['components']}، العمليات: {counts['operations']}")
                for kind, number in counts["components_by_kind"].items():
                    print(f"  - {kind}: {number}")
                print(f"- {payload['message_ar']}")
            return 0

        if args.command == "plan-demo":
            report = run_acceptance(args.state)
            if args.json:
                _print(report)
            else:
                print(format_acceptance_ar(report))
            return 0 if report["final_status"] == "succeeded" else 1

        if args.command == "plan-status":
            with SQLiteStore(args.state, read_only=True) as store:
                record = store.load_record("orchestration_plans", args.plan_id)
                tasks = [
                    item for item in store.load_records("orchestration_tasks")
                    if item["plan_id"] == args.plan_id
                ]
            if record is None:
                _print({"valid": False, "errors": [f"unknown plan: {args.plan_id}"],
                        "message_ar": "لا توجد خطة بهذا المعرف في الحالة المحفوظة."})
                return 1
            _print({
                "plan_id": record["id"],
                "goal": record["goal"],
                "status": record["status"],
                "tasks": tasks,
                "message_ar": "هذه حالة الخطة ومهامها كما حُفظت في SQLite.",
            })
            return 0

        if args.command == "scale-test":
            report = run_scale_test(
                agents=args.agents, tools=args.tools,
                tasks=args.tasks, concurrency=args.concurrency,
            )
            if args.json:
                _print(report)
            else:
                print(format_scale_ar(report))
            from .release import _report_ok

            return 0 if _report_ok(
                "scale", report, agents=args.agents,
                tools=args.tools, tasks=args.tasks,
            ) else 1

        if args.command == "benchmark":
            report = run_benchmark(args.iterations, state_path=args.state)
            if args.report:
                report_path = _write_report(args.report, report)
                report = {**report, "report_path": report_path}
            if args.json:
                _print(report)
            else:
                print(format_benchmark_ar(report))
                if args.report:
                    print(f"حُفظ تقرير JSON الكامل في: {report['report_path']}")
            return 0 if report.get("ok") is True else 1

        if args.command == "bench":
            from .bench import run_bench

            report = run_bench(args.runs, iterations=args.iterations)
            _print(report)
            return 0 if report.get("ok") is True else 1

        if args.command == "status":
            with SQLiteStore(args.state, read_only=True) as store:
                summary = store.summary()
            _print(summary)
            return 0 if summary.get("audit_chain_valid") is True else 1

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
            return 0 if len(schemas) == 13 else 1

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
            return 0 if reports and all(r.valid for r in reports) else 1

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
            return 0 if all(report.valid for report in reports) else 1

        if args.command == "goal-review":
            from .scenarios import build_universal_system

            data = json.loads(Path(args.path).read_text(encoding="utf-8"))
            system = build_universal_system(args.state, mode="service")
            try:
                compiled = GoalPlanner(system.catalog).compile(GoalSpec.from_record(data))
                _print(compiled.review)
                return 0 if compiled.review["executable"] else 1
            finally:
                system.close()

        if args.command == "conformance":
            from .domain_packs import builtin_packs, load_pack, validate_pack
            if args.pack:
                data = json.loads(Path(args.pack).read_text(encoding="utf-8"))
                errors = validate_pack(data)
                if errors:
                    _print({"valid": False, "errors": errors})
                    return 1
                pack = load_pack(data)
                _print({"valid": True, "pack": pack.name, "digest": pack.digest,
                        "operations": [op.key for op in pack.operations],
                        "message_ar": "حزمة مجال صالحة ببصمة مطابقة؛ التفعيل يمر عبر inbox والحجر"})
                return 0
            packs = builtin_packs()
            _print({"valid": True,
                    "packs": {name: {"digest": pack.digest,
                                     "operations": len(pack.operations)}
                              for name, pack in sorted(packs.items())},
                    "message_ar": "حزم مجالات بيانات؛ إضافة مجال لا تغيّر النواة (INV-12)"})
            return 0

        if args.command == "backup":
            result = backup_state(args.state, args.out)
            _print({**result,
                    "message_ar": "تم النسخ الاحتياطي والتحقق من سلسلة التدقيق"})
            return 0 if result.get("audit_chain_valid") is True else 1
        if args.command == "restore":
            result = restore_state(args.backup, args.state, overwrite=args.overwrite)
            _print(result)
            return 0 if result.get("audit_chain_valid") is True else 1
        if args.command == "health":
            report = health_report(args.state)
            _print(report)
            return 0 if report.get("healthy") is True else 1
        if args.command == "gate-report":
            # --tests is an unverified claim typed on a command line: it
            # is never passed to the gate as evidence (999999 must not
            # green anything), and an absurd claim is refused outright.
            if args.tests is not None:
                if args.tests <= 0 or args.tests > 100_000:
                    raise ValueError("--tests claim is out of range")
                tests_dir = PROJECT_ROOT / "tests"
                if tests_dir.is_dir():
                    import unittest as _unittest

                    discovered = _unittest.TestLoader().discover(
                        str(tests_dir)).countTestCases()
                    if args.tests > discovered:
                        raise ValueError(
                            f"--tests {args.tests} exceeds the "
                            f"{discovered} discoverable tests; refusing "
                            "an unverifiable claim"
                        )
            report = gate_report(state_path=args.state, test_count=None)
            if args.tests is not None:
                report = {
                    **report,
                    "unverified_test_count_claim": args.tests,
                    "test_count_claim_note_ar": (
                        "عدد مُدّعى من سطر الأوامر؛ لم يُحتسب دليلًا "
                        "وبقي فحص unit_tests غير منفذ"
                    ),
                }
            if args.out:
                report = {**report, "report_path": _write_report(args.out, report)}
            _print(report)
            # fail and not_run both exit non-zero: an incomplete gate
            # is not a passing gate.
            return 0 if _checks_all_pass(report) else 1
        if args.command == "serve":
            from .service import config_from_env, serve as serve_api

            config = config_from_env(
                state_path=args.state, queue_path=args.queue,
                host=args.host, port=args.port,
                identities_file=args.identities_file,
                tls_certfile=args.tls_cert, tls_keyfile=args.tls_key,
                tls_client_cafile=args.tls_client_ca,
                cors_origins=tuple(
                    o.strip() for o in args.cors_origins.split(",") if o.strip()
                ) if args.cors_origins else None,
            )
            serve_api(config)
            return 0
        if args.command == "worker":
            from .workers import JobQueue, Worker

            with JobQueue(args.queue) as queue:
                result = Worker(
                    queue, worker_id=args.worker_id, lease_seconds=args.lease
                ).serve(max_jobs=args.max_jobs,
                        idle_timeout_seconds=args.idle_timeout)
            _print({**result,
                    "message_ar": "عامل مضيف واحد؛ ليس توزيعًا عبر أجهزة"})
            return 0 if result.get("failed", 1) == 0 else 1
        if args.command == "queue":
            from .workers import JobQueue

            with JobQueue(args.queue) as queue:
                _print({
                    "stats": queue.stats(),
                    "jobs": [job.to_record() for job in queue.list_jobs()],
                })
            return 0
        if args.command == "discover":
            from .discovery import discover_project

            report = discover_project(
                args.path, quarantine_dir=args.quarantine,
                submitted_by=args.submitted_by,
            )
            _print(report)
            return 0 if not report.get("manifest_errors") else 1
        if args.command == "evaluate":
            from .evaluation import format_evaluation_ar, run_evaluation

            report = run_evaluation(state_path=args.state)
            if args.out:
                report = {**report, "report_path": _write_report(args.out, report)}
            if args.json:
                _print(report)
            else:
                print(format_evaluation_ar(report))
            summary = report.get("summary") or {}
            total = summary.get("total_cases")
            passed = summary.get("passed_cases")
            ok = bool(
                report.get("passed") is True
                and isinstance(total, int) and not isinstance(total, bool)
                and total > 0 and passed == total
                and summary.get("audit_chain_valid") is True
                and summary.get("undetected_hallucinations") == 0
            )
            return 0 if ok else 1
        if args.command == "anchor":
            from .audit_anchor import AnchorStore, generate_key_file

            if args.anchor_command == "keygen":
                _print(generate_key_file(args.key_file))
                return 0
            store = AnchorStore(args.dir, key_file=args.key_file)
            if args.anchor_command == "create":
                _print(store.create_and_store(
                    args.state, max_keep=args.max_keep))
                return 0
            if args.anchor_command == "verify":
                chain = store.verify_anchor_chain()
                latest = store.verify_latest(args.state)
                _print({"chain": chain, "latest": latest})
                return 0 if chain.get("ok") and latest.get("ok") else 1
            if args.anchor_command == "rotate":
                _print(store.rotate(args.max_keep))
                return 0
        if args.command == "supply-chain":
            from .supply_chain import (
                assess_supply_chain, build_sbom_bundle, render_report_ar,
                write_json_document,
            )

            components = json.loads(
                Path(args.components).expanduser().read_text(encoding="utf-8"))
            if isinstance(components, dict):
                components = components.get("components", [])
            report = assess_supply_chain(
                components, vulnerabilities=args.vulnerabilities)
            if args.sbom_dir:
                bundle = build_sbom_bundle(components)
                out_dir = Path(args.sbom_dir).expanduser()
                if out_dir.is_symlink():
                    raise ValueError("refusing SBOM directory symlink")
                out_dir.mkdir(parents=True, exist_ok=True)
                if out_dir.is_symlink():
                    raise ValueError("refusing SBOM directory symlink")
                write_json_document(
                    bundle["cyclonedx"], out_dir / "sbom.cyclonedx.json")
                write_json_document(
                    bundle["spdx"], out_dir / "sbom.spdx.json")
                report = {**report, "sbom_dir": str(out_dir)}
            if args.json:
                _print(report)
            else:
                print(render_report_ar(report))
            return 0 if report.get("decision") == "allow" else 1
        if args.command == "chaos":
            from .chaos import format_chaos_ar, run_chaos_suite

            report = run_chaos_suite(jobs=args.jobs, workers=args.workers)
            if args.out:
                _write_report(args.out, report)
            print(json.dumps(report, ensure_ascii=False, indent=2)
                  if args.json else format_chaos_ar(report))
            return 0 if report.get("ok") else 1
        if args.command == "release-check":
            from .release import format_release_ar, run_release_check

            report = run_release_check(run_tests=not args.skip_tests)
            if args.out:
                _write_report(args.out, report)
            print(json.dumps(report, ensure_ascii=False, indent=2)
                  if args.json else format_release_ar(report))
            return 0 if report.get("ok") else 1
        if args.command == "cluster":
            from .cluster import (
                OPERATOR_ID, ClusterClient, ClusterCoordinator, RemoteWorker,
                compute_handler, effect_file_handler, format_cluster_ar,
                gateway_read_handler, make_cluster_server, run_cluster_test,
            )

            def _env_key(name: str) -> bytes:
                value = os.environ.get(name, "")
                if len(value) < 16:
                    raise ValueError(
                        f"متغير البيئة {name} مفقود أو مفتاحه قصير")
                return value.encode("utf-8")

            if args.cluster_command == "test":
                report = run_cluster_test(tasks=args.tasks, nodes=args.nodes)
                if args.out:
                    _write_report(args.out, report)
                print(json.dumps(report, ensure_ascii=False, indent=2)
                      if args.json else format_cluster_ar(report))
                return 0 if report.get("ok") else 1
            if args.cluster_command == "container-check":
                from .container import ContainerRuntime

                status = ContainerRuntime().status()
                _print(status)
                return 0 if status.get("available") is True else 1
            if args.cluster_command == "serve":
                raw_nodes = os.environ.get(args.nodes_env, "")
                node_keys: dict[str, bytes] = {}
                for entry in raw_nodes.split(","):
                    entry = entry.strip()
                    if not entry:
                        continue
                    node_id, sep, key = entry.partition(":")
                    if not sep or len(key) < 16:
                        raise ValueError(
                            f"صيغة {args.nodes_env} يجب أن تكون node-id:key")
                    node_keys[node_id] = key.encode("utf-8")
                if not node_keys:
                    raise ValueError(f"متغير البيئة {args.nodes_env} فارغ")
                coordinator = ClusterCoordinator(
                    args.state, node_keys=node_keys,
                    operator_key=_env_key(args.operator_env),
                    num_partitions=args.partitions,
                )
                server = make_cluster_server(
                    coordinator, host=args.host, port=args.port,
                    tls_certfile=args.tls_cert, tls_keyfile=args.tls_key,
                )
                print(json.dumps({
                    "message_ar": "منسق العنقود يعمل؛ العقد المهيأة فقط "
                                  "تستطيع التسجيل والمطالبة بالمهام",
                    "host": args.host, "port": server.server_address[1],
                    "nodes": sorted(node_keys),
                    "partitions": args.partitions,
                }, ensure_ascii=False), flush=True)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
                finally:
                    server.server_close()
                    coordinator.close()
                return 0
            if args.cluster_command == "worker":
                capabilities = [
                    item.strip() for item in args.capabilities.split(",")
                    if item.strip()
                ]
                if not capabilities:
                    raise ValueError("cluster worker needs at least one capability")
                unknown_caps = set(capabilities) - {
                    "compute", "gateway-read", "effect-file", "effect-slow"}
                if unknown_caps:
                    raise ValueError(
                        f"unknown cluster worker capabilities: {sorted(unknown_caps)}")
                if {"effect-file", "effect-slow"} & set(capabilities):
                    # Write-effect capabilities are opt-in and need an
                    # explicit, non-symlink effect file -- never a
                    # predictable default path.
                    if not args.effect_file:
                        raise ValueError(
                            "effect-* capabilities require explicit --effect-file")
                    if Path(args.effect_file).expanduser().is_symlink():
                        raise ValueError("refusing effect-file symlink")
                handlers: dict[str, Any] = {}
                if "compute" in capabilities:
                    handlers["compute"] = compute_handler
                if "gateway-read" in capabilities:
                    handlers["gateway-read"] = gateway_read_handler()
                if "effect-file" in capabilities:
                    handlers["effect-file"] = effect_file_handler(
                        args.effect_file)
                if "effect-slow" in capabilities:
                    import time as _time

                    base = effect_file_handler(args.effect_file)

                    def _slow(task: dict[str, Any], _base: Any = base) -> Any:
                        _time.sleep(float(
                            (task.get("payload") or {}).get("sleep_seconds", 3)
                        ))
                        return _base(task)

                    handlers["effect-slow"] = _slow
                worker = RemoteWorker(
                    ClusterClient(args.url, args.node, _env_key(args.key_env)),
                    capabilities=capabilities, handlers=handlers,
                    resources={"host": "local", "worker": "cli"},
                    lease_seconds=args.lease_seconds,
                )
                _print(worker.serve(
                    max_tasks=args.max_tasks,
                    duration_seconds=args.duration,
                ))
                return 0
            if args.cluster_command == "status":
                client = ClusterClient(
                    args.url, OPERATOR_ID, _env_key(args.key_env))
                _print(client.call("/cluster/status", {}))
                return 0
            if args.cluster_command == "submit":
                sources = [bool(args.payload_json), bool(args.payload_file),
                           bool(args.payload_stdin)]
                if sum(sources) > 1:
                    raise ValueError(
                        "choose one payload source: --payload-json, "
                        "--payload-file, or --payload-stdin")
                if args.payload_stdin:
                    payload = json.loads(sys.stdin.read())
                elif args.payload_file:
                    payload_path = Path(args.payload_file).expanduser()
                    if payload_path.is_symlink() or not payload_path.is_file():
                        raise ValueError("payload file must be a regular file, not a symlink")
                    if stat.S_IMODE(payload_path.stat().st_mode) & 0o077:
                        raise ValueError(
                            "payload file must have 0600 permissions")
                    payload = json.loads(payload_path.read_text(encoding="utf-8"))
                elif args.payload_json:
                    print(
                        "تحذير: --payload-json يظهر في shell history وقائمة "
                        "العمليات؛ فضّل --payload-stdin أو --payload-file "
                        "بصلاحيات 0600 لأي حمولة حساسة",
                        file=sys.stderr,
                    )
                    payload = json.loads(args.payload_json)
                else:
                    payload = {"numbers": [40, 2]}
                if not isinstance(payload, dict):
                    raise ValueError("cluster payload must be a JSON object")
                client = ClusterClient(
                    args.url, OPERATOR_ID, _env_key(args.key_env))
                _print(client.call("/cluster/submit", {
                    "tenant_id": args.tenant,
                    "deployment_id": args.deployment,
                    "capability": args.capability,
                    "operation": args.operation,
                    "payload": payload,
                    "idempotency_key": args.idempotency_key,
                    "provider": args.provider,
                }))
                return 0
            parser.error(f"unknown cluster command {args.cluster_command}")
            return 2

        if args.command == "vault":
            if args.vault_command == "grant" and (
                not args.actor.strip() or args.actor.strip() == "*"
            ):
                raise ValueError(
                    "vault grant requires one explicit --actor (not '*')")
            broker = SecretBroker(
                load_key_material(password_env=args.password_env, key_file=args.key_file),
                path=args.vault,
            )
            if args.vault_command == "list":
                _print({"secrets": broker.list_refs(),
                        "message_ar": "مراجع وإصدارات فقط؛ لا قيم خام"})
            elif args.vault_command in {"put", "rotate"}:
                value = os.environ.get(args.secret_env, "") if args.secret_env else sys.stdin.read().strip()
                if not value:
                    raise ValueError("secret value is empty")
                action = broker.put if args.vault_command == "put" else broker.rotate
                _print({**action(args.ref, value),
                        "message_ar": "حُفظ السر مشفرًا؛ لن يظهر في السجل أو التدقيق"})
            elif args.vault_command == "revoke":
                broker.revoke_secret(args.ref)
                _print({"secret_ref": args.ref, "status": "revoked",
                        "message_ar": "أُبطل السر وكل منحه"})
            elif args.vault_command == "grant":
                grant = broker.grant(
                    args.ref, component_id=args.component, operation_id=args.operation,
                    actor_id=args.actor, ttl_seconds=args.ttl, max_uses=args.max_uses,
                )
                _print({**grant.to_record(),
                        "message_ar": "منح مقيد بقدرة وعملية ومدة وعدد استخدامات"})
            elif args.vault_command == "revoke-grant":
                broker.revoke_grant(args.grant_id)
                _print({"grant_id": args.grant_id, "status": "revoked"})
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
                if args.inbox_command == "scan":
                    pipeline = InboxPipeline(registry)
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
                # P7: transitions are signed envelopes from a 0600 key
                # file; a bare --actor name is never authority.
                actor = Identity(id=args.actor.strip(), kind=args.actor_kind)
                keyring = IdentityKeyring(store)
                keyring.import_key(actor, _read_identity_key_file(args.key_file))
                second = None
                if getattr(args, "second_approver", None):
                    if not getattr(args, "second_key_file", None):
                        raise UAOError("--second-approver requires --second-key-file")
                    second = Identity(id=args.second_approver.strip(),
                                      kind=args.second_approver_kind)
                    keyring.import_key(
                        second, _read_identity_key_file(args.second_key_file))
                pipeline = InboxPipeline(registry, keyring)
                target = registry.get(args.component_id, args.version)
                if target is None:
                    raise UAOError(f"unknown component: {args.component_id}")
                stage = args.inbox_command
                envelope = sign_inbox_envelope(keyring, actor, target, stage)
                if stage == "inspect":
                    component = pipeline.inspect(
                        args.component_id, actor=actor, envelope=envelope,
                        version=args.version)
                elif stage == "test":
                    component = pipeline.contract_test(
                        args.component_id, actor=actor, envelope=envelope,
                        version=args.version)
                elif stage == "approve":
                    second_envelope = (
                        sign_inbox_envelope(keyring, second, target, stage)
                        if second is not None else None)
                    component = pipeline.approve(
                        args.component_id, approver=actor, envelope=envelope,
                        second_approver=second, second_envelope=second_envelope,
                        version=args.version)
                elif stage == "enable":
                    component = pipeline.enable(
                        args.component_id, actor=actor, envelope=envelope,
                        version=args.version)
                elif stage == "reject":
                    component = pipeline.reject(
                        args.component_id, actor=actor, envelope=envelope,
                        reason=args.reason, version=args.version)
                else:  # pragma: no cover - argparse constrains this
                    parser.error(f"unknown inbox command {args.inbox_command}")
                    return 2
                _print(_component_payload(component, pipeline))
                return 0
    except Exception as exc:  # scrubbed, honest about partial effects
        _print(
            {
                "valid": False,
                "ok": False,
                "errors": [scrub_text(f"{type(exc).__name__}: {exc}")[:1000]],
                "state_may_have_changed": True,
                "message_ar": (
                    "توقفت الخطوة عند هذا الخطأ؛ قد تكون الحالة تغيرت "
                    "جزئيًا قبل الفشل، فتحقق من الحالة قبل إعادة المحاولة "
                    "ولا تفترض أن شيئًا لم يتغير."
                ),
            }
        )
        return 1

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
