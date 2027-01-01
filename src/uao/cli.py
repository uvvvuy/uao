"""Command line interface for UAO.

Writer commands (demo, plan-demo, inbox, approve, reconcile,
capabilities, goal-review, principal enroll) are signed KernelClient
calls to a kernel subprocess (Q5); this module imports no
gateway/security/kernel core and never builds a kernel in-process
except the warned UAO_IN_PROCESS_KERNEL=1 development fallback in
demo/plan-demo/service/worker paths.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

from .benchmark import DEFAULT_ITERATIONS, format_benchmark_ar, run_benchmark
from .canonical import scrub_text, scrub_value, strict_json_loads
from .chaos import write_report_json
from .models import Identity
from .demo import run_demo
from .errors import StorageError, UAOError
from .inbox import discover_inbox, load_manifest, validate_manifest
from .registry import CapabilityRegistry
from .scale import format_scale_ar, run_scale_test
from .scenarios import format_acceptance_ar, run_acceptance
from .schema_validation import load_contract_schemas, validate_contract
from .storage import (
    SQLiteStore, migration_signing_manifest,
    migration_signing_rows)
from .ops import backup_state, gate_report, health_report, restore_state
from .planner import GoalPlanner, GoalSpec
from .vault import (
    SecretBroker, key_file_bytes, load_key_material)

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
        return strict_json_loads(path.read_text(encoding="utf-8"))
    return load_manifest(path)


def _read_identity_key_file(path: str) -> bytes:
    """0600 key file, at least 32 bytes; never printed or logged."""
    info = os.stat(path)
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise UAOError(f"key file {path} must have 0600 permissions")
    key = key_file_bytes(Path(path).read_bytes())
    if len(key) < 32:
        raise UAOError("identity key file must contain at least 32 bytes")
    return key


def _kernel_for(state: str, profile: str = "bare", *,
                principal_id: str | None = None,
                principal_kind: str = "system",
                key_file: str | None = None,
                kernel_key_file: str | None = None) -> Any:
    """Connect to the kernel owning this state, or launch one (Q5).

    T1: the CLI speaks as its own enrolled principal -- the human
    whose key file the command carries, or cli:local by default.
    A missing key file on a non-simulated profile fails with
    enrollment instructions; nothing is auto-created.
    """
    from .kernel.client import (
        KernelProcess, connect_kernel, kernel_socket_path, launch_kernel,
    )
    existing = connect_kernel(
        state, principal_id=principal_id,
        principal_kind=principal_kind, key_file=key_file,
        simulated=profile in {"demo", "universal-reference"})
    if existing is not None:
        return KernelProcess(existing, None, existing.socket_path)
    if kernel_socket_path(state).exists():
        raise UAOError(
            "a kernel already owns this state but principal "
            f"{principal_id or 'cli:local'!r} could not authenticate "
            "to it; enroll that wrapper principal with an admin "
            "envelope or pass the enrolled principal's key file")
    return launch_kernel(
        state, profile=profile, principal_id=principal_id,
        principal_kind=principal_kind, key_file=key_file,
        kernel_key_file=kernel_key_file or os.environ.get(
            "UAO_KERNEL_KEY_FILE") or None)


def _human_envelope(state: str | None, signer: Identity,
                    key_file: str, purpose: str,
                    payload: dict[str, Any],
                    ttl_seconds: int = 300) -> dict[str, Any]:
    """Every human envelope in this CLI (Q3).

    Delegates to uao.human_signer: the backend follows the
    signer's registered key_alg in the state registry (SSHSIG
    for an Ed25519 human, HMAC only for a human still
    registered hmac-sha256), and a key file that does not
    match the registered algorithm refuses explicitly.  No
    direct HMAC human signing remains in this module.
    """
    from .human_signer import sign_for_state
    return sign_for_state(
        purpose, payload, signer=signer, key_file=key_file,
        state_path=state, ttl_seconds=ttl_seconds)


def _format_plan_show_ar(document: dict[str, Any]) -> str:
    """Arabic signing summary: every signed field, before signing.

    P5: if signing is hard, people put the key back in the
    service.  This prints the plan tasks/operations/resources,
    actors, context, grant template and every bound, in Arabic,
    for an approval document or a bare plan.json.
    """
    plan = document.get("plan") if isinstance(
        document.get("plan"), dict) else document
    lines = ["وثيقة اعتماد خطة — ما سيوقّعه المالك بالضبط", ""]
    lines.append(f"الخطة: {plan.get('id', document.get('plan_id', ''))}")
    lines.append(f"الهدف: {plan.get('goal', '')}")
    if document.get("plan_definition_digest"):
        lines.append(
            "بصمة تعريف الخطة plan_definition_digest: "
            f"{document['plan_definition_digest']}")
    if document.get("plan_approval_digest"):
        lines.append(
            "بصمة وثيقة الاعتماد plan_approval_digest: "
            f"{document['plan_approval_digest']}")
    lines.append("")
    lines.append("المهام:")
    for task in plan.get("tasks", []):
        if not isinstance(task, dict):
            continue
        operation = (
            f"{task.get('component_id')}:{task.get('operation_id')}"
            if task.get("component_id") else task.get("capability"))
        lines.append(
            f"- {task.get('id')}: العملية {operation}، "
            f"المورد {task.get('resource')}، "
            f"يعتمد على {task.get('depends_on') or []}، "
            f"المعاملات {json.dumps(task.get('arguments') or {}, ensure_ascii=False)}")
        if task.get("compensation"):
            lines.append(
                "  التعويض: " + json.dumps(
                    task["compensation"], ensure_ascii=False))
    lines.append("")
    lines.append(
        f"حدود الخطة: max_parallel={plan.get('max_parallel')}، "
        f"max_calls={plan.get('max_calls')}، "
        f"max_cost_units={plan.get('max_cost_units')}، "
        f"max_seconds={plan.get('max_seconds')}")
    if document.get("actors") is not None:
        lines.append("")
        lines.append("الفاعلون المسموحون:")
        for actor in document.get("actors", []):
            lines.append(
                f"- {actor.get('actor_id')} عبر الغلاف "
                f"{actor.get('bound_runtime_principal')}")
        lines.append(f"السياق context_id: {document.get('context_id')}")
        template = document.get("grant_template") or {}
        lines.append("قالب المنحة grant_template:")
        lines.append(f"- الموضوع subject: {template.get('subject')}")
        lines.append(
            "- العمليات operations: "
            + ", ".join(template.get("operations", [])))
        lines.append(
            "- الموارد resources: "
            + ", ".join(template.get("resources", [])))
        lines.append(
            "- النطاقات scopes: "
            + ", ".join(template.get("scopes", [])))
        lines.append(
            f"- ttl_seconds={template.get('ttl_seconds')}، "
            f"max_calls={template.get('max_calls')}، "
            f"depth_remaining={template.get('depth_remaining')}، "
            f"budget_units={template.get('budget_units')}، "
            f"allow_wildcard={template.get('allow_wildcard')}")
        lines.append("")
        lines.append(f"الانتهاء expires_at: {document.get('expires_at')}")
        lines.append(
            "عمر طويل صريح long_approval: "
            f"{bool(document.get('long_approval'))} "
            "(الافتراضي 7 أيام؛ الأقصى 31 يومًا بخيار "
            "--allow-long-approval الصريح)")
        lines.append(
            f"max_sessions={document.get('max_sessions')}، "
            f"max_calls={document.get('max_calls')}، "
            f"budget_units={document.get('budget_units')}")
        lines.append(f"المالك الموقّع: {document.get('owner_id', '')}")
    lines.append("")
    lines.append(
        "التوقيع يتم محليًا بأمر uao plan approve؛ المفتاح لا "
        "يُرسَل إلى أي خادم أبدًا.")
    return "\n".join(lines)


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
    status.add_argument("--profile",
                        help="ask the kernel process for this profile "
                             "(e.g. universal-service) instead of the "
                             "read-only store summary; a non-simulated "
                             "profile without an enrolled owner fails "
                             "NoOwnerEnrolled")
    status.add_argument("--principal", default="cli:local")
    status.add_argument("--principal-key")
    status.add_argument("--kernel-key-file",
                        help="kernel key file outside the state "
                             "directory (T7)")

    init = sub.add_parser(
        "init", help="initialise state + kernel key + first admin (once)")
    init.add_argument("--state", required=True, help="SQLite state path")
    init.add_argument("--admin", required=True, help="first admin principal id")
    init.add_argument("--controller", required=True,
                      help="controller (human/org) of the first admin")
    init.add_argument("--key-file", required=True,
                      help="admin identity key file (0600, >=32 bytes)")
    init.add_argument("--admin-kind", default="human",
                      choices=("human", "user"))
    init.add_argument(
        "--single-operator", action="store_true",
        help="declare single_operator deployment (T8): one operator "
             "may enroll sensitive roles, labelled everywhere; "
             "default is quorum k=2")
    init.add_argument("--quorum-k", type=int, default=2,
                      help="independent admins required for "
                           "sensitive-role enrollment (default 2)")
    init.add_argument("--founding-admin",
                      help="second founding admin id (quorum init)")
    init.add_argument("--founding-controller")
    init.add_argument("--founding-key-file",
                      help="second founding admin key file (0600)")
    init.add_argument("--founding-kind", default="human",
                      choices=("human", "user"))
    init.add_argument("--kernel-key-file",
                      help="where the kernel key lives, outside the "
                           "state directory (T7/A13); or set "
                           "UAO_KERNEL_KEY_FILE. The default "
                           "<state>.kernel.key is refused")
    init.add_argument("--os-uid", type=int,
                      help="registered OS uid for the first admin "
                           "(SO_PEERCRED second layer, T7)")

    principal = sub.add_parser(
        "principal", help="enroll principals with a signed admin envelope")
    principal_sub = principal.add_subparsers(
        dest="principal_command", required=True)
    enroll = principal_sub.add_parser("enroll", help="تسجيل فاعل بظرف مدير")
    enroll.add_argument("--state", required=True)
    enroll.add_argument("--id", dest="principal_id", required=True)
    enroll.add_argument("--kind", default="human",
                        choices=("human", "user", "agent", "system",
                                 "team", "company"))
    enroll.add_argument("--controller", required=True,
                        help="controller set by the admin, not the principal")
    enroll.add_argument("--key-file", required=True,
                        help="new principal key file (0600, >=32 bytes)")
    enroll.add_argument("--roles", default="",
                        help="comma-separated roles, e.g. approver,inspector")
    enroll.add_argument("--by", required=True, help="enrolled admin id")
    enroll.add_argument("--by-key", required=True,
                        help="admin key file (0600) signing the enrollment")
    enroll.add_argument("--by-kind", default="human",
                        choices=("human", "user"))
    enroll.add_argument(
        "--also-by", action="append", default=[],
        help="additional independent admin signing the same "
             "enrollment (quorum, T8); repeatable")
    enroll.add_argument(
        "--also-by-key", action="append", default=[],
        help="key file for each --also-by admin, in order")
    enroll.add_argument("--also-by-kind", default="human",
                        choices=("human", "user"))
    enroll.add_argument("--os-uid", type=int,
                        help="registered OS uid for this principal "
                             "(SO_PEERCRED check, T7); bound by the "
                             "enrollment envelope. Required for "
                             "runtime:*/cli:* wrappers on "
                             "non-simulated profiles (U5)")
    enroll.add_argument(
        "--no-peercred", action="store_true",
        help="declared exception (U5): enroll a runtime:*/cli:* "
             "wrapper without a registered os_uid; bound by the "
             "enrollment envelope, named in "
             "status.wrappers_without_peercred, gate yellow")
    revoke = principal_sub.add_parser(
        "revoke", help="إبطال فاعل بظرف مدير موقّع")
    revoke.add_argument("--state", required=True)
    revoke.add_argument("--id", dest="principal_id", required=True)
    revoke.add_argument("--by", required=True, help="enrolled admin id")
    revoke.add_argument("--by-key", required=True,
                        help="admin key file (0600) signing the revocation")
    revoke.add_argument("--by-kind", default="human",
                        choices=("human", "user"))

    admin_cmd = sub.add_parser(
        "admin", help="founding admin rituals (U4)")
    admin_sub = admin_cmd.add_subparsers(
        dest="admin_command", required=True)
    admin_join = admin_sub.add_parser(
        "join",
        help="second founder joins by their own ritual over the "
             "kernel socket; no --by, os_uid from SO_PEERCRED")
    admin_join.add_argument("--state", required=True)
    admin_join.add_argument("--id", dest="principal_id", required=True)
    admin_join.add_argument("--controller", required=True)
    admin_join.add_argument(
        "--key-file", required=True,
        help="joining founder's own generated key file (0600)")
    admin_join.add_argument(
        "--kernel-key-file", required=True,
        help="kernel key file outside the state directory")
    admin_join.add_argument("--kind", default="human",
                            choices=("human", "user"))

    migrate = sub.add_parser(
        "migrate", help="migrate state schema with explicit signed consent")
    migrate.add_argument("--state", required=True)
    migrate.add_argument("--sign-existing", action="store_true",
                         help="sign existing authority rows (Q3)")
    migrate.add_argument("--by", required=True, help="admin id consenting")
    migrate.add_argument("--by-key", required=True,
                         help="admin key file (0600) signing the migration")
    migrate.add_argument("--by-kind", default="human",
                         choices=("human", "user"))
    migrate.add_argument(
        "--expect-digest", default=None,
        help="signed_rows_digest of exactly the rows being "
             "signed, copied after inspecting their content; "
             "without it migrate prints content+digest and "
             "signs nothing (audit P-01)")
    migrate.add_argument(
        "--from-version", type=int, default=None,
        help="schema version being migrated from; default: read "
             "from the state itself (4 = legacy unsigned MAC rows "
             "from before 0.10.12, audit N-02)")
    sub.add_parser("list-capabilities", help="list demo components and quarantined inbox items")
    sub.add_parser("list-contracts", help="list the 14 UAO contract schemas")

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
    capabilities.add_argument("--principal", default="cli:local",
                              help="مبدأ CLI المسجّل المتكلم باسمك")
    capabilities.add_argument("--principal-key",
                              help="ملف مفتاح مبدأ CLI (0600)")

    plan_demo = sub.add_parser(
        "plan-demo",
        help="سيناريو شامل: شركة وأداة برمجة ووكيل ونموذج وHTTP وخوارزمية وworkflow",
    )
    plan_demo.add_argument("--state", help="مسار SQLite اختياري لحفظ الخطة والحالة")
    plan_demo.add_argument("--json", action="store_true", help="إخراج JSON")

    plan_status = sub.add_parser("plan-status", help="عرض حالة خطة محفوظة")
    plan_status.add_argument("--state", required=True, help="مسار SQLite")
    plan_status.add_argument("--id", dest="plan_id", required=True, help="معرف الخطة")
    plan_status.add_argument(
        "--kernel-key-file",
        help="مفتاح النواة للتحقق من MAC سجلات الخطة والمهام (U3)؛ "
             "بدونه يُستعمل UAO_KERNEL_KEY_FILE ويفشل التحميل مغلقًا إن غاب")

    # Round 5 P7: human Ed25519 identity + external audit verify.
    identity_cmd = sub.add_parser(
        "identity", help="هوية بشرية Ed25519 عبر SSHSIG")
    identity_sub = identity_cmd.add_subparsers(
        dest="identity_command", required=True)
    identity_enroll = identity_sub.add_parser(
        "enroll", help="تسجيل إنسان بمفتاحه العام وحده")
    identity_enroll.add_argument("--state", required=True)
    identity_enroll.add_argument("--id", dest="principal_id",
                                 required=True)
    identity_enroll.add_argument("--kind", default="human",
                                 choices=("human", "user"))
    identity_enroll.add_argument("--controller", required=True)
    identity_enroll.add_argument("--ssh-pubkey", required=True,
                                 help="ملف مفتاح SSH العام")
    identity_enroll.add_argument("--roles", default="")
    identity_enroll.add_argument("--by", required=True)
    identity_enroll.add_argument("--by-key", required=True)
    identity_enroll.add_argument("--by-kind", default="human",
                                 choices=("human", "user"))
    identity_rotate = identity_sub.add_parser(
        "rotate", help="تدوير إنسان من HMAC إلى Ed25519")
    identity_rotate.add_argument("--state", required=True)
    identity_rotate.add_argument("--id", dest="principal_id",
                                 required=True)
    identity_rotate.add_argument("--to-ssh-pubkey", required=True)
    identity_rotate.add_argument("--key-file", required=True,
                                 help="مفتاح HMAC الحالي للإنسان")
    identity_rotate.add_argument("--kind", default="human",
                                 choices=("human", "user"))
    identity_rotate.add_argument(
        "--ssh-key-file",
        help="المفتاح الخاص الجديد لتوقيع قائمة الاستبدال "
             "(P4)؛ بدونه تبقى العناصر القديمة غير مستبدلة")
    audit_cmd = sub.add_parser(
        "audit", help="تصدير التدقيق والتحقق الخارجي")
    audit_sub = audit_cmd.add_subparsers(
        dest="audit_command", required=True)
    audit_export = audit_sub.add_parser(
        "export", help="تصدير أحداث التدقيق ووثائق الاعتماد")
    audit_export.add_argument("--state", required=True)
    audit_export.add_argument("--out", required=True)
    audit_verify = audit_sub.add_parser(
        "verify-external",
        help="تحقق خارجي من الآثار البشرية دون مفتاح النواة")
    audit_verify.add_argument("--allowed-signers", required=True)
    audit_verify.add_argument("--export", required=True)
    audit_verify.add_argument(
        "--anchor", action="append", default=[],
        help="مرساة مالك موقعة (قابلة للتكرار)؛ التصدير خلفها يفشل")
    audit_verify.add_argument(
        "--allow-hmac-humans", action="store_true",
        help="إعلان قبول آثار بشرية HMAC: النتيجة "
             "ok_with_declared_hmac لا ok")
    audit_anchor = audit_sub.add_parser(
        "anchor", help="مرساة رأس سلسلة التدقيق بتوقيع المالك")
    audit_anchor_sub = audit_anchor.add_subparsers(
        dest="audit_anchor_command", required=True)
    audit_anchor_sign = audit_anchor_sub.add_parser(
        "sign", help="توقيع رأس السلسلة وعدد الأحداث "
                     "(uao-audit-anchor)")
    audit_anchor_sign.add_argument("--state", required=True)
    audit_anchor_sign.add_argument("--signer", required=True)
    audit_anchor_sign.add_argument("--key-file", required=True)
    audit_anchor_sign.add_argument("--out", required=True)
    audit_anchor_sign.add_argument(
        "--anchor-alg", default="ed25519-sshsig",
        choices=("ed25519-sshsig", "hmac_local"),
        help="hmac_local خيار معلن موسوم، ليس مرساة مالك")

    # Round 6 Q3: generic human signer, any purpose.
    sign_cmd = sub.add_parser(
        "sign", help="توقيع ظرف بشري لأي غرض (uao-<purpose>)")
    sign_cmd.add_argument("--purpose", required=True)
    sign_cmd.add_argument("--payload", required=True,
                          help="ملف JSON لحمولة الظرف")
    sign_cmd.add_argument("--signer", required=True,
                          help="مبدأ الإنسان الموقّع")
    sign_cmd.add_argument("--signer-kind", default="human",
                          choices=("human", "user"))
    sign_cmd.add_argument("--key-file", required=True,
                          help="ملف مفتاح الإنسان (0600)")
    sign_cmd.add_argument("--out", required=True,
                          help="ملف الظرف الموقّع envelope.json")
    sign_cmd.add_argument(
        "--state",
        help="حالة لقراءة key_alg المسجل للموقّع؛ عدم التطابق "
             "مع ملف المفتاح رفض صريح")
    sign_cmd.add_argument(
        "--key-alg", choices=("ed25519-sshsig", "hmac-sha256"),
        help="خوارزمية معلنة عند التوقيع دون حالة؛ الافتراضي "
             "ed25519-sshsig كما في عقد الأمر")

    # Round 5 P1/P5: owner signing helper, outside the machine.
    plan_cmd = sub.add_parser(
        "plan", help="اعتماد خطة بوثيقة موقعة خارج الآلة")
    plan_sub = plan_cmd.add_subparsers(
        dest="plan_command", required=True)
    plan_approve = plan_sub.add_parser(
        "approve", help="توقيع وثيقة اعتماد خطة بمفتاح المالك محليًا")
    plan_approve.add_argument("--plan", required=True,
                              help="ملف plan.json")
    plan_approve.add_argument("--key-file", required=True,
                              help="ملف مفتاح المالك (0600)؛ لا يغادر هذا الجهاز")
    plan_approve.add_argument("--owner", required=True,
                              help="مبدأ المالك البشري الموقّع")
    plan_approve.add_argument("--owner-kind", default="human")
    plan_approve.add_argument("--out", required=True,
                              help="ملف وثيقة الاعتماد approval.json")
    plan_approve.add_argument("--actor", required=True,
                              help="الفاعل الآلي المسموح")
    plan_approve.add_argument("--bound-runtime",
                              default="runtime:service")
    plan_approve.add_argument("--context-id", required=True)
    plan_approve.add_argument(
        "--operations", required=True,
        help="عمليات قالب المنحة مفصولة بفواصل")
    plan_approve.add_argument(
        "--resources", default="none",
        help="موارد قالب المنحة مفصولة بفواصل")
    plan_approve.add_argument("--scopes", default="")
    plan_approve.add_argument("--ttl-seconds", type=int, default=86400)
    plan_approve.add_argument("--max-sessions", type=int, default=100)
    plan_approve.add_argument("--max-calls", type=int, default=1000)
    plan_approve.add_argument("--budget-units", type=int, default=1000)
    plan_approve.add_argument(
        "--expires-days", type=float, default=7,
        help="عمر الوثيقة بالأيام؛ الافتراضي 7 (Q6)")
    plan_approve.add_argument("--expires-at",
                              help="انتهاء ISO-8601 صريح بدل الأيام")
    plan_approve.add_argument(
        "--allow-long-approval", action="store_true",
        help="خيار صريح (Q6): عمر أطول من 7 أيام حتى 31 كحد "
             "أقصى؛ يظهر في الوثيقة وفي plan show")
    plan_approve.add_argument("--allow-wildcard",
                              action="store_true")
    plan_approve.add_argument(
        "--state",
        help="حالة لقراءة key_alg المسجل للمالك؛ عدم التطابق "
             "مع ملف المفتاح رفض صريح")
    plan_approve.add_argument(
        "--key-alg", choices=("ed25519-sshsig", "hmac-sha256"),
        help="خوارزمية معلنة عند التوقيع دون حالة")
    plan_show = plan_sub.add_parser(
        "show", help="عرض كل ما سيوقّعه المالك بالعربية")
    plan_show.add_argument("path", help="approval.json أو plan.json")

    scale = sub.add_parser(
        "scale-test",
        help="إثبات حجم محلي: 1000 وكيل و1000 أداة واكتشاف صغير وتنفيذ متزامن",
    )
    scale.add_argument("--agents", type=int, default=1000)
    scale.add_argument("--tools", type=int, default=1000)
    scale.add_argument("--tasks", type=int, default=500)
    scale.add_argument("--concurrency", type=int, default=32)
    scale.add_argument("--json", action="store_true", help="إخراج JSON")

    scale1m = sub.add_parser(
        "scale-1m",
        help="مرحلة توجيه الحجم: وكلاء مختلفون × أدوات مختلفة، "
             "كل خلية مهمة مختلفة، تقرير JSON بالمسبار المستقل")
    scale1m.add_argument("--tasks", type=int, default=1000,
                         help="إجمالي المهام (وكلاء × مهام لكل وكيل)")
    scale1m.add_argument("--tools-per-task", type=int, default=1,
                         help="أدوات لكل مهمة؛ 1 في نموذج المصفوفة")
    scale1m.add_argument("--agents", type=int, default=1000)
    scale1m.add_argument("--tools", type=int, default=1000)
    scale1m.add_argument("--hold-seconds", type=float, default=8.0)
    scale1m.add_argument("--nodes", type=int, default=1)
    scale1m.add_argument("--failure-every", type=int, default=10)
    scale1m.add_argument("--state-dir")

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
    scan.add_argument("--submitted-by", help="must equal the signing CLI principal")
    scan.add_argument("--principal", default="cli:local")
    scan.add_argument("--principal-key")

    inbox = sub.add_parser(
        "inbox",
        help="governed inbox pipeline: scan, status, inspect, test, approve, enable, reject",
    )
    inbox_sub = inbox.add_subparsers(dest="inbox_command", required=True)

    inbox_scan = inbox_sub.add_parser("scan", help="اكتشاف القدرات وحجرها دون تنفيذها")
    inbox_scan.add_argument("--inbox", default=str(DEFAULT_INBOX))
    inbox_scan.add_argument("--state", required=True, help="SQLite state path")
    inbox_scan.add_argument("--submitted-by",
                            help="يجب أن يساوي مبدأ CLI الموقّع")
    inbox_scan.add_argument("--principal", default="cli:local")
    inbox_scan.add_argument("--principal-key")

    inbox_status = inbox_sub.add_parser("status", help="عرض حالة قدرات inbox والخطوة التالية")
    inbox_status.add_argument("--state", required=True, help="SQLite state path")
    inbox_status.add_argument("--id", dest="component_id")
    inbox_status.add_argument("--version")
    inbox_status.add_argument("--principal", default="cli:local")
    inbox_status.add_argument("--principal-key")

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
    goal_review.add_argument("--principal", default="cli:local")
    goal_review.add_argument("--principal-key")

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
    serve.add_argument("--owner", help="مبدأ المالك البشري مُصدِر المنح الجذرية")
    serve.add_argument("--owner-key-file",
                       help="ملف مفتاح المالك (0600)؛ يتطلب --owner-key-delegation")
    serve.add_argument(
        "--owner-key-delegation", action="store_true",
        help="إعلان علني أن عملية الخدمة تحمل مفتاح المالك")
    serve.add_argument(
        "--plan-approval-file",
        help="وثيقة اعتماد خطة موقعة مسبقًا؛ بلا مفتاح مالك في الخدمة")
    serve.add_argument("--cors-origins",
                       help="أصول CORS مسموحة مفصولة بفواصل؛ الافتراضي مغلق")
    serve.add_argument(
        "--audience", action="append", default=None,
        help="جمهور توقيع مهيأ من الخادم host:port (يكرر)؛ "
             "الافتراضي يُشتق من عنوان الربط، وخلف وكيل أو على "
             "ربط wildcard يجب تسمية المضيف العام هنا")

    serve_kernel = sub.add_parser(
        "serve-kernel",
        help="تشغيل عملية النواة وحدها (T7: مستخدم نظام مستقل "
             "ومفتاح نواة خارج مجلد الحالة)")
    serve_kernel.add_argument("--state", required=True)
    serve_kernel.add_argument("--profile", default="universal-service",
                              choices=("bare", "demo",
                                       "universal-service",
                                       "universal-reference"))
    serve_kernel.add_argument("--socket",
                              help="Unix socket path (default "
                                   "<state>.kernel.sock)")
    serve_kernel.add_argument("--run-as",
                              help="OS user this kernel must run as; "
                                   "refuses to start as anyone else")
    serve_kernel.add_argument("--kernel-key-file",
                              help="kernel key file outside the state "
                                   "directory (or UAO_KERNEL_KEY_FILE)")
    serve_kernel.add_argument("--socket-group",
                              help="group granted socket access (0660)")
    serve_kernel.add_argument("--principal", default="runtime:service",
                              help="launching wrapper principal")
    serve_kernel.add_argument("--principal-kind", default="system")
    serve_kernel.add_argument("--principal-key",
                              help="wrapper principal key file (0600)")

    worker = sub.add_parser(
        "worker", help="عامل متعدد العمليات على مضيف واحد بطابور دائم وlease/fencing"
    )
    worker.add_argument("--queue", required=True, help="مسار طابور SQLite")
    worker.add_argument("--worker-id")
    worker.add_argument("--lease", type=float, default=30.0, help="ثواني عقد الإيجار")
    worker.add_argument("--max-jobs", type=int)
    worker.add_argument("--idle-timeout", type=float,
                        help="إيقاف بعد ثواني خمول؛ بدونه يعمل حتى الإيقاف اليدوي")
    worker.add_argument(
        "--owner-key-delegation", action="store_true",
        help="إعلان علني أن عملية العامل تحمل مفتاح المالك")
    worker.add_argument(
        "--plan-approval-file",
        help="وثيقة اعتماد خطة موقعة مسبقًا؛ بلا مفتاح مالك في العامل")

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

    actor_cmd = sub.add_parser(
        "actor",
        help="ربط فاعل بمبدأ تشغيل: الآلة بظرف المالك، والإنسان "
             "بظرفه هو فقط مع انتهاء إلزامي (T2/U1/U2)")
    actor_sub = actor_cmd.add_subparsers(
        dest="actor_command", required=True)
    actor_bind = actor_sub.add_parser("bind")
    actor_bind.add_argument("--state", required=True)
    actor_bind.add_argument("--actor-id", required=True)
    actor_bind.add_argument("--kind", default="agent",
                            choices=("user", "human", "team", "company",
                                     "agent", "system"))
    actor_bind.add_argument("--runtime", required=True,
                            help="مبدأ التشغيل المربوط، مثل runtime:service")
    actor_bind.add_argument("--org", default="")
    actor_bind.add_argument(
        "--expires-at",
        help="إلزامي لربط إنسان/مستخدم (حد أقصى 24 ساعة افتراضيًا)")
    actor_bind.add_argument(
        "--human-binding-max-hours", type=float,
        help="ضبط حد ربط الإنسان بتوقيع الإنسان نفسه (حتى 720 ساعة)")
    actor_bind.add_argument(
        "--by", required=True,
        help="الموقّع: المالك للآلة، والإنسان نفسه لربط إنسان")
    actor_bind.add_argument("--by-key", required=True)
    actor_bind.add_argument("--by-kind", default="human",
                            choices=("human", "user"))
    actor_revoke = actor_sub.add_parser("revoke")
    actor_revoke.add_argument("--state", required=True)
    actor_revoke.add_argument("--actor-id", required=True)
    actor_revoke.add_argument("--runtime", required=True)
    actor_revoke.add_argument(
        "--by", required=True,
        help="الموقّع: الإنسان نفسه لربط إنسان، والمالك للآلة")
    actor_revoke.add_argument("--by-key", required=True)
    actor_revoke.add_argument("--by-kind", default="human",
                              choices=("human", "user"))
    actor_resolve = actor_sub.add_parser("resolve-conflict")
    actor_resolve.add_argument("--state", required=True)
    actor_resolve.add_argument("--identity-id", required=True)
    actor_resolve.add_argument(
        "--kind", required=True,
        choices=("user", "human", "team", "company", "agent", "system"),
        help="النوع الذي يستقر عليه الاسم")
    actor_resolve.add_argument("--by", required=True, help="المالك الموقّع")
    actor_resolve.add_argument("--by-key", required=True)
    actor_resolve.add_argument("--by-kind", default="human",
                               choices=("human", "user"))
    actor_resolve.add_argument(
        "--human-key",
        help="مفتاح الإنسان المعني (إلزامي إذا كان أحد النوعين "
             "المتصادمين إنسانًا/مستخدمًا)")
    actor_resolve.add_argument("--human-kind", default="human",
                               choices=("human", "user"))

    context_cmd = sub.add_parser(
        "context", help="تسجيل حزمة سياق في النواة بظرف مالك (T3)")
    context_sub = context_cmd.add_subparsers(
        dest="context_command", required=True)
    context_register = context_sub.add_parser("register")
    context_register.add_argument("--state", required=True)
    context_register.add_argument("--id", dest="context_id",
                                  required=True)
    context_register.add_argument("--goal", default="")
    context_register.add_argument(
        "--operations", required=True,
        help="عمليات مسموحة مفصولة بفواصل")
    context_register.add_argument("--resources", default="*")
    context_register.add_argument(
        "--policy-profile", default="read_only",
        choices=("read_only", "approved_write"))
    context_register.add_argument("--risk-level", default="low")
    context_register.add_argument("--version", default="1")
    context_register.add_argument("--expires-at")
    context_register.add_argument("--by", required=True,
                                  help="المالك الموقّع")
    context_register.add_argument("--by-key", required=True)
    context_register.add_argument("--by-kind", default="human",
                                  choices=("human", "user"))

    grant_cmd = sub.add_parser(
        "grant", help="إصدار منحة جذرية بظرف مالك بشري (T4)")
    grant_sub = grant_cmd.add_subparsers(
        dest="grant_command", required=True)
    grant_root = grant_sub.add_parser("issue-root")
    grant_root.add_argument("--state", required=True)
    grant_root.add_argument("--subject", required=True)
    grant_root.add_argument("--operations", required=True,
                            help="عمليات مفصولة بفواصل")
    grant_root.add_argument("--resources", default="*")
    grant_root.add_argument("--scopes", default="")
    grant_root.add_argument("--ttl-seconds", type=int, default=3600)
    grant_root.add_argument("--max-calls", type=int, default=100)
    grant_root.add_argument("--depth", type=int, default=3)
    grant_root.add_argument("--context-pack-id", default="")
    grant_root.add_argument("--budget-units", type=int, default=100)
    grant_root.add_argument("--allow-wildcard", action="store_true",
                            help="موافقة صريحة على * داخل بصمة المنحة")
    grant_root.add_argument("--by", required=True, help="المالك المُصدِر")
    grant_root.add_argument("--by-key", required=True)
    grant_root.add_argument("--by-kind", default="human",
                            choices=("human", "user"))

    approve_cmd = sub.add_parser(
        "approve", help="اعتماد طلب موافقة بظرف بشري موقّع عبر النواة")
    approve_cmd.add_argument("--state", required=True)
    approve_cmd.add_argument("--approval-id", required=True)
    approve_cmd.add_argument("--actor", required=True)
    approve_cmd.add_argument("--actor-kind", default="human",
                             choices=("user", "human"))
    approve_cmd.add_argument("--key-file", required=True)

    reconcile_cmd = sub.add_parser(
        "reconcile", help="مصالحة حالة نتيجة مجهولة بشهادة بشرية موقّعة")
    reconcile_cmd.add_argument("--state", required=True)
    reconcile_cmd.add_argument("--case-id", required=True)
    reconcile_cmd.add_argument("--resolution", required=True,
                               choices=("succeeded", "failed"))
    reconcile_cmd.add_argument("--actor", required=True)
    reconcile_cmd.add_argument("--actor-kind", default="human",
                               choices=("user", "human"))
    reconcile_cmd.add_argument("--key-file", required=True)
    reconcile_cmd.add_argument("--result-json",
                               help="نتيجة مؤكدة JSON؛ تُربط بصمتها في الظرف")

    bootstrap_cmd = sub.add_parser(
        "bootstrap", help="توقيع مستند bootstrap بمالك ومعتمِد مسجلين")
    bootstrap_sub = bootstrap_cmd.add_subparsers(
        dest="bootstrap_command", required=True)
    bootstrap_sign = bootstrap_sub.add_parser("sign")
    # Two humans in one invocation (legacy convenience), or one
    # human signing with their own key file (T6):
    #   uao bootstrap sign --signer ID --role owner|approver \
    #       --key-file KEY --out DOC [--in DOC]
    bootstrap_sign.add_argument("--owner")
    bootstrap_sign.add_argument("--owner-key")
    bootstrap_sign.add_argument("--owner-kind", default="human",
                                choices=("human", "user"))
    bootstrap_sign.add_argument("--approver")
    bootstrap_sign.add_argument("--approver-key")
    bootstrap_sign.add_argument("--approver-kind", default="human",
                                choices=("human", "user"))
    bootstrap_sign.add_argument("--signer",
                                help="one human signer id (with --key-file)")
    bootstrap_sign.add_argument("--role", choices=("owner", "approver"),
                                help="signer role (with --key-file)")
    bootstrap_sign.add_argument("--key-file",
                                help="the human signer's own key file (0600)")
    bootstrap_sign.add_argument("--signer-kind", default="human",
                                choices=("human", "user"))
    bootstrap_sign.add_argument("--in", dest="in_path",
                                help="existing document to add/replace "
                                     "one signature in")
    bootstrap_sign.add_argument(
        "--state",
        help="حالة لقراءة key_alg المسجل للموقّعين؛ عدم "
             "التطابق مع ملف المفتاح رفض صريح")
    bootstrap_sign.add_argument("--out", required=True,
                                help="مسار المستند الموقّع (بجانب الحالة عادة)")

    args = parser.parse_args(argv)

    try:
        if args.command == "identity":
            from .canonical import digest as _digest
            from .kernel.ed25519_verify import parse_ssh_public_key

            public_key = parse_ssh_public_key(
                Path(args.ssh_pubkey if args.identity_command
                     == "enroll" else args.to_ssh_pubkey)
                .read_text(encoding="utf-8")).hex()
            if args.identity_command == "enroll":
                roles = [role.strip() for role in
                         args.roles.split(",") if role.strip()]
                payload = {
                    "principal_id": args.principal_id,
                    "kind": args.kind,
                    "controller": args.controller,
                    "key_fingerprint": _digest(
                        {"key": public_key}),
                    "roles": sorted(roles), "os_uid": None,
                    "no_peercred": False,
                    # Q5: envelope binds algorithm + key material.
                    "key_alg": "ed25519-sshsig",
                    "public_key": public_key}
                envelope = _human_envelope(
                    args.state,
                    Identity(id=args.by, kind=args.by_kind),
                    args.by_key, "principal_enroll", payload)
                kernel_process = _kernel_for(
                    args.state, "bare", principal_id=args.by,
                    principal_kind=args.by_kind,
                    key_file=args.by_key)
                try:
                    record = kernel_process.client.call("enroll", {
                        "envelope": envelope, "envelopes": [],
                        "principal_id": args.principal_id,
                        "kind": args.kind,
                        "controller": args.controller,
                        "key_hex": "", "roles": roles,
                        "os_uid": None, "no_peercred": False,
                        "key_alg": "ed25519-sshsig",
                        "public_key": public_key})
                finally:
                    kernel_process.close()
                _print({
                    "valid": True, **record,
                    "key_alg": "ed25519-sshsig",
                    "public_key": public_key,
                    "message_ar": (
                        "سُجّل الإنسان بمفتاحه العام وحده؛ النواة "
                        "لا تملك أي سر له")})
                return 0
            envelope = _human_envelope(
                args.state,
                Identity(id=args.principal_id, kind=args.kind),
                args.key_file, "identity_rotate",
                {"principal_id": args.principal_id,
                 "public_key": public_key})
            kernel_process = _kernel_for(
                args.state, "bare",
                principal_id=args.principal_id,
                principal_kind=args.kind, key_file=args.key_file)
            try:
                record = kernel_process.client.call(
                    "identity_rotate", {
                        "envelope": envelope,
                        "principal_id": args.principal_id,
                        "public_key": public_key})
                if args.ssh_key_file:
                    # The rotation just landed; sign with the
                    # new backend explicitly (the registry row
                    # may not be visible to a second reader
                    # while this kernel owns the state).
                    from .human_signer import ED25519_ALG, sign
                    attest_envelope = sign(
                        "identity_rotate_attest",
                        {"principal_id": args.principal_id,
                         "public_key": public_key,
                         "superseded_artifacts": record.get(
                             "superseded_artifacts") or []},
                        signer=Identity(id=args.principal_id,
                                        kind=args.kind),
                        key_file=args.ssh_key_file,
                        registered_alg=ED25519_ALG)
                    # Transport as cli:local: the rotated
                    # human's old HMAC transport key no longer
                    # speaks for them; the envelope is authority.
                    kernel_process.close()
                    kernel_process = _kernel_for(args.state, "bare")
                    record = {**record, **kernel_process.client.call(
                        "identity_rotate_attest", {
                            "envelope": attest_envelope,
                            "principal_id": args.principal_id})}
            finally:
                kernel_process.close()
            _print({
                "valid": True, **record,
                "message_ar": (
                    "دُوّر الإنسان إلى Ed25519 ومُحي سر HMAC "
                    "من المخزن")})
            return 0

        if args.command == "audit":
            from .audit import export_audit, sign_anchor, verify_external

            if args.audit_command == "export":
                _print(export_audit(args.state, args.out))
                return 0
            if args.audit_command == "anchor":
                _print(sign_anchor(
                    args.state, signer_id=args.signer,
                    key_file=args.key_file, out_path=args.out,
                    anchor_alg=args.anchor_alg))
                return 0
            report = verify_external(
                args.allowed_signers, args.export,
                anchor_paths=args.anchor,
                allow_hmac_humans=args.allow_hmac_humans)
            _print(report)
            return 0 if report["ok"] or (
                args.allow_hmac_humans
                and report["ok_with_declared_hmac"]) else 1

        if args.command == "sign":
            # Q3 generic signer: any purpose, one envelope.
            # Backend from the registered key_alg when --state
            # is given (mismatch refuses); otherwise the
            # declared --key-alg, defaulting to ed25519-sshsig
            # per the command contract -- never silently from
            # the file type when a registry/declared alg exists.
            from .human_signer import (
                ED25519_ALG, registered_key_alg, sign as _hsign)
            payload = strict_json_loads(Path(args.payload).read_text(
                encoding="utf-8"))
            if not isinstance(payload, dict):
                raise UAOError(
                    "sign --payload must contain a JSON object")
            envelope = _hsign(
                args.purpose, payload,
                signer=Identity(id=args.signer,
                                kind=args.signer_kind),
                key_file=args.key_file,
                registered_alg=registered_key_alg(
                    args.state, args.signer),
                declared_alg=args.key_alg or ED25519_ALG)
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(out, os.O_CREAT | os.O_TRUNC | os.O_WRONLY,
                         0o600)
            try:
                os.write(fd, json.dumps(
                    envelope, ensure_ascii=False, indent=2,
                    sort_keys=True).encode("utf-8"))
            finally:
                os.close(fd)
            _print({
                "valid": True, "purpose": envelope["purpose"],
                "algorithm": envelope["algorithm"],
                "signer_id": envelope["signer_id"],
                "namespace": f"uao-{args.purpose}",
                "out": str(out),
                "message_ar": (
                    "وُقّع الظرف محليًا بمفتاح الإنسان؛ سلّم "
                    "الظرف وحده، فالمفتاح لا يغادر جهازك")})
            return 0

        if args.command == "plan":
            # Round 5 P1/P5: signing happens here, in the owner's
            # own process; the document travels without the key.
            from datetime import datetime, timedelta, timezone

            from .models import (
                plan_approval_fields, plan_approval_fields_digest,
                plan_definition_digest)

            if args.plan_command == "show":
                document = strict_json_loads(Path(args.path).read_text(
                    encoding="utf-8"))
                print(_format_plan_show_ar(document))
                return 0
            plan = strict_json_loads(Path(args.plan).read_text(
                encoding="utf-8"))
            if isinstance(plan, dict) and isinstance(
                    plan.get("plan"), dict):
                plan = plan["plan"]
            if not isinstance(plan, dict) or not plan.get("id"):
                raise UAOError("plan file must contain a plan object")
            now = datetime.now(timezone.utc)
            expires_at = args.expires_at or (
                now + timedelta(days=args.expires_days)).isoformat()
            # Q6 lifetime caps: default 7 days; longer only
            # with the explicit --allow-long-approval option
            # (signed into the document, shown by plan show);
            # 31 days is the hard maximum either way.
            try:
                expires_dt = datetime.fromisoformat(
                    expires_at.replace("Z", "+00:00"))
            except ValueError:
                raise UAOError(
                    "plan approve --expires-at must be ISO-8601"
                ) from None
            if expires_dt.tzinfo is None:
                raise UAOError(
                    "plan approve --expires-at must carry a "
                    "timezone")
            lifetime_days = (expires_dt - now).total_seconds() / 86400
            if lifetime_days > 31:
                raise UAOError(
                    "plan approval lifetime exceeds the 31-day "
                    f"maximum ({lifetime_days:.1f} days); sign a "
                    "shorter approval document")
            if lifetime_days > 7 and not args.allow_long_approval:
                raise UAOError(
                    "plan approval lifetime exceeds the 7-day "
                    "default cap; pass --allow-long-approval "
                    "explicitly for a longer document (31 days "
                    "maximum, shown in plan show)")
            fields = plan_approval_fields(
                plan_id=str(plan["id"]),
                plan_definition_digest_value=plan_definition_digest(
                    plan),
                actors=[{
                    "actor_id": args.actor,
                    "bound_runtime_principal": args.bound_runtime}],
                context_id=args.context_id,
                grant_template={
                    "subject": args.actor,
                    "operations": [
                        item.strip() for item in
                        args.operations.split(",") if item.strip()],
                    "resources": [
                        item.strip() for item in
                        args.resources.split(",") if item.strip()],
                    "scopes": [
                        item.strip() for item in
                        args.scopes.split(",") if item.strip()],
                    "ttl_seconds": args.ttl_seconds,
                    "max_calls": args.max_calls,
                    "depth_remaining": 2,
                    "budget_units": args.budget_units,
                    "allow_wildcard": args.allow_wildcard},
                expires_at=expires_at,
                max_sessions=args.max_sessions,
                max_calls=args.max_calls,
                budget_units=args.budget_units,
                long_approval=bool(args.allow_long_approval))
            owner = Identity(id=args.owner, kind=args.owner_kind)
            # Q3: through human_signer; backend from the
            # owner's registered key_alg when --state is given
            # (mismatch refuses), else the declared --key-alg,
            # else offline file-type inference with the kernel
            # as the mismatch check at registration.
            from .human_signer import (
                registered_key_alg, sign as _hsign)
            envelope_ttl = max(60, min(
                int((expires_dt - now).total_seconds()),
                31 * 24 * 3600))
            envelope = _hsign(
                "plan_approve",
                {"plan_approval_digest":
                 plan_approval_fields_digest(fields)},
                signer=owner, key_file=args.key_file,
                registered_alg=registered_key_alg(
                    args.state, args.owner),
                declared_alg=args.key_alg,
                ttl_seconds=envelope_ttl)
            document = {
                **fields,
                "plan": plan,
                "plan_approval_digest":
                    plan_approval_fields_digest(fields),
                "owner_id": args.owner,
                "envelope": envelope,
            }
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(out, os.O_CREAT | os.O_TRUNC | os.O_WRONLY,
                         0o600)
            try:
                os.write(fd, json.dumps(
                    document, ensure_ascii=False, indent=2,
                    sort_keys=True).encode("utf-8"))
            finally:
                os.close(fd)
            _print({
                "plan_id": fields["plan_id"],
                "plan_definition_digest":
                    fields["plan_definition_digest"],
                "plan_approval_digest":
                    document["plan_approval_digest"],
                "expires_at": expires_at,
                "out": str(out),
                "message_ar": (
                    "وُقّعت وثيقة اعتماد الخطة محليًا؛ سلّم "
                    "الوثيقة للخدمة، فالمفتاح لا يغادر جهازك")})
            return 0

        if args.command == "init":
            # First-admin creation runs in a kernel subprocess; the
            # CLI never builds a Kernel in its own process (Q5).
            import subprocess as _subprocess
            _read_identity_key_file(args.key_file)
            kernel_key_file = args.kernel_key_file or os.environ.get(
                "UAO_KERNEL_KEY_FILE")
            if not kernel_key_file:
                raise UAOError(
                    "kernel key custody (T7/A13): pass "
                    "--kernel-key-file <path outside the state "
                    "directory> or set UAO_KERNEL_KEY_FILE; the "
                    "default <state>.kernel.key inside the state "
                    "directory is refused on non-simulated "
                    "profiles (docs/DEPLOYMENT_KERNEL.md)")
            _state_dir = Path(args.state).expanduser().resolve().parent
            _key_dir = Path(kernel_key_file).expanduser().resolve().parent
            if _key_dir == _state_dir or _state_dir in _key_dir.parents:
                raise UAOError(
                    f"kernel key {kernel_key_file} is inside the "
                    f"state directory {_state_dir}; it must live "
                    "outside the state directory (T7/A13)")
            init_argv = [
                sys.executable, "-m", "uao.kernel.server",
                "--state", args.state, "--profile", "bare",
                "--socket", args.state + ".kernel.sock",
                "--init-admin", args.admin,
                "--init-controller", args.controller,
                "--init-key-file", args.key_file,
                "--init-kind", args.admin_kind,
                "--init-quorum-k", str(args.quorum_k),
                "--kernel-key-file", kernel_key_file]
            if args.os_uid is not None:
                init_argv += ["--init-os-uid", str(args.os_uid)]
            if args.single_operator:
                init_argv.append("--init-single-operator")
            if args.founding_admin:
                if not (args.founding_controller
                        and args.founding_key_file):
                    raise UAOError(
                        "--founding-admin requires "
                        "--founding-controller and "
                        "--founding-key-file")
                _read_identity_key_file(args.founding_key_file)
                init_argv += [
                    "--init-founding-admin", args.founding_admin,
                    "--init-founding-controller",
                    args.founding_controller,
                    "--init-founding-key-file",
                    args.founding_key_file,
                    "--init-founding-kind", args.founding_kind]
            proc = _subprocess.run(
                init_argv, capture_output=True, text=True, timeout=120)
            if proc.returncode != 0:
                raise UAOError(
                    f"kernel init failed: {(proc.stderr or proc.stdout)[-1000:]}")
            report = strict_json_loads(proc.stdout.strip().splitlines()[-1])
            report["message_ar"] = (
                "أُنشئ أول مدير مرة واحدة؛ احفظ بصمته وبصمة مفتاح "
                "النواة خارج الجهاز للتحقق لاحقًا"
                + ("؛ هذا التثبيت يديره شخص واحد؛ فصل الواجبات غير "
                   "محقق (single_operator معلن)"
                   if report.get("deployment_mode")
                   == "single_operator" else
                   "؛ تسجيل الأدوار الحساسة يتطلب نصاب مديرين "
                   "مستقلين؛ درجة الاستقلال "
                   + str(report.get("approval_independence"))
                   + ("؛ النِصاب مُعلَن من طقس واحد؛ الاستقلال "
                      "غير مُثبت"
                      if report.get("approval_independence")
                      == "quorum_declared" else "")
                   + ("" if report.get("quorum_ready") else
                      "؛ تنبيه: لا يوجد نصاب مؤسس بعد، فلن يُسجَّل "
                      "أي دور حساس حتى ينضم مؤسس ثانٍ بطقسه "
                      "المنفصل (uao admin join) أو يُعلن "
                      "single_operator")))
            _print(report)
            return 0

        if args.command == "admin":
            # U4: the second founder's own ritual.  No --by and
            # no admin envelope: the joiner signs with the key
            # they generated, over the kernel socket, and the
            # kernel records os_uid from SO_PEERCRED.  If no
            # kernel is serving this state yet, a bare kernel is
            # launched for the join and stopped afterwards; the
            # joiner never needs the kernel key bytes, only its
            # path outside the state directory.
            import subprocess as _subprocess
            import time as _time
            from .canonical import digest as _digest
            from .kernel.client import KernelClient, kernel_socket_path
            key_bytes = _read_identity_key_file(args.key_file)
            _state_dir = Path(args.state).expanduser().resolve().parent
            _key_path = Path(
                args.kernel_key_file).expanduser().resolve()
            if _key_path.parent == _state_dir \
                    or _state_dir in _key_path.parents:
                raise UAOError(
                    f"kernel key {args.kernel_key_file} is inside "
                    f"the state directory {_state_dir}; it must "
                    "live outside the state directory (T7/A13)")
            socket_path = kernel_socket_path(args.state)
            client = KernelClient(
                socket_path=socket_path,
                principal_id=args.principal_id,
                principal_kind=args.kind, key_bytes=key_bytes)

            def _attempt_join() -> dict[str, Any]:
                from .human_signer import HMAC_ALG, sign as _hsign
                envelope = _hsign(
                    "admin_join",
                    {"principal_id": args.principal_id,
                     "kind": args.kind,
                     "controller": args.controller,
                     "key_fingerprint":
                         _digest({"key": key_bytes.hex()})},
                    signer=Identity(id=args.principal_id,
                                    kind=args.kind),
                    key_bytes=key_bytes, declared_alg=HMAC_ALG)
                return client.call("admin_join", {
                    "envelope": envelope,
                    "principal_id": args.principal_id,
                    "kind": args.kind,
                    "controller": args.controller,
                    "key_hex": key_bytes.hex()})

            record = None
            if socket_path.exists():
                try:
                    record = _attempt_join()
                except OSError:
                    record = None  # stale socket; launch below
            if record is None:
                env = dict(os.environ)
                env.pop("UAO_IN_PROCESS_KERNEL", None)
                src = Path(__file__).resolve().parent.parent
                env["PYTHONPATH"] = (
                    str(src) + os.pathsep
                    + env.get("PYTHONPATH", ""))
                proc = _subprocess.Popen(
                    [sys.executable, "-m", "uao.kernel.server",
                     "--state", args.state, "--profile", "bare",
                     "--socket", str(socket_path),
                     "--client-id", args.principal_id,
                     "--client-kind", args.kind,
                     "--kernel-key-file", args.kernel_key_file],
                    stdout=_subprocess.PIPE,
                    stderr=_subprocess.STDOUT, env=env, text=True)
                try:
                    deadline = _time.time() + 60
                    while record is None:
                        if proc.poll() is not None:
                            output = (
                                proc.stdout.read()
                                if proc.stdout else "")
                            raise UAOError(
                                "kernel process exited during "
                                f"admin join ({proc.returncode}): "
                                f"{(output or '')[-2000:]}")
                        try:
                            record = _attempt_join()
                        except OSError:
                            if _time.time() >= deadline:
                                raise UAOError(
                                    "kernel did not become ready "
                                    "for admin join") from None
                            _time.sleep(0.05)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except _subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)
                    if proc.stdout is not None:
                        proc.stdout.close()
            _print({
                "valid": True, **record, "kernel_mode": "process",
                "message_ar": (
                    "انضم المؤسس الثاني بطقسه المنفصل عبر مقبس "
                    "النواة؛ سجّلت النواة os_uid من SO_PEERCRED. "
                    "درجة الاستقلال: "
                    + str(record.get("approval_independence"))
                    + ("؛ النِصاب مُعلَن من طقس واحد؛ الاستقلال "
                       "غير مُثبت"
                       if record.get("approval_independence")
                       == "quorum_declared" else "")),
            })
            return 0

        if args.command == "principal" and \
                args.principal_command == "revoke":
            envelope = _human_envelope(
                args.state,
                Identity(id=args.by, kind=args.by_kind),
                args.by_key, "principal_revoke",
                {"principal_id": args.principal_id})
            kernel_process = _kernel_for(args.state, "bare", principal_id=args.by, principal_kind=args.by_kind, key_file=args.by_key)
            try:
                record = kernel_process.client.call("principal_revoke", {
                    "envelope": envelope,
                    "principal_id": args.principal_id})
            finally:
                kernel_process.close()
            _print({
                "valid": True, "principal": record["principal"],
                "status": record["status"], "trust": record["trust"],
                "kernel_mode": "process",
                "message_ar": "أُبطل الفاعل بظرف مدير موقّع عبر النواة",
            })
            return 0

        if args.command == "principal":
            from .canonical import digest as _digest
            key_bytes = _read_identity_key_file(args.key_file)
            roles = [role.strip() for role in args.roles.split(",")
                     if role.strip()]
            enroll_payload = {
                "principal_id": args.principal_id, "kind": args.kind,
                "controller": args.controller,
                "key_fingerprint": _digest({"key": key_bytes.hex()}),
                "roles": sorted(roles), "os_uid": args.os_uid,
                "no_peercred": bool(args.no_peercred),
                # Q5: envelope binds algorithm + key material.
                "key_alg": "hmac-sha256", "public_key": ""}
            envelope = _human_envelope(
                args.state,
                Identity(id=args.by, kind=args.by_kind),
                args.by_key, "principal_enroll", enroll_payload)
            if len(args.also_by) != len(args.also_by_key):
                raise UAOError(
                    "each --also-by admin requires one --also-by-key")
            envelopes = [
                _human_envelope(
                    args.state,
                    Identity(id=also_id, kind=args.also_by_kind),
                    also_key, "principal_enroll", enroll_payload)
                for also_id, also_key in zip(
                    args.also_by, args.also_by_key)]
            kernel_process = _kernel_for(args.state, "bare", principal_id=args.by, principal_kind=args.by_kind, key_file=args.by_key)
            try:
                record = kernel_process.client.call("enroll", {
                    "envelope": envelope, "envelopes": envelopes,
                    "principal_id": args.principal_id, "kind": args.kind,
                    "controller": args.controller,
                    "key_hex": key_bytes.hex(),
                    "roles": roles, "os_uid": args.os_uid,
                    "no_peercred": bool(args.no_peercred)})
            finally:
                kernel_process.close()
            _print({
                "valid": True, "principal": record["principal"],
                "kind": record["kind"], "controller": record["controller"],
                "roles": record["roles"], "kernel_mode": "process",
                "enrollment_root": record.get("enrollment_root"),
                "deployment_mode": record.get("deployment_mode"),
                "approval_independence":
                    record.get("approval_independence"),
                "os_uid": record.get("os_uid"),
                "no_peercred": record.get("no_peercred"),
                "message_ar": (
                    "سُجّل الغلاف باستثناء --no-peercred معلَن؛ "
                    "سيظهر في status.wrappers_without_peercred "
                    "وبند gate أصفر"
                    if record.get("no_peercred") else
                    "سُجّل الفاعل بظرف مدير موقّع عبر النواة"),
            })
            return 0

        if args.command == "actor" and args.actor_command == "bind":
            from .kernel.actor_bindings import actor_bind_payload
            signer = Identity(id=args.by, kind=args.by_kind)
            envelope = _human_envelope(
                args.state, signer, args.by_key, "actor_bind",
                actor_bind_payload(
                    actor_id=args.actor_id, kind=args.kind,
                    bound_runtime_principal=args.runtime,
                    org_id=args.org, expires_at=args.expires_at,
                    human_binding_max_hours=
                    args.human_binding_max_hours))
            kernel_process = _kernel_for(
                args.state, "bare", principal_id=args.by,
                principal_kind=args.by_kind, key_file=args.by_key)
            try:
                result = kernel_process.client.call("actor_bind", {
                    "envelope": envelope, "actor_id": args.actor_id,
                    "kind": args.kind,
                    "bound_runtime_principal": args.runtime,
                    "org_id": args.org, "expires_at": args.expires_at,
                    "human_binding_max_hours":
                        args.human_binding_max_hours})
            finally:
                kernel_process.close()
            _print({"valid": True, **result, "kernel_mode": "process",
                    "message_ar": (
                        "رُبط الإنسان بمبدأ التشغيل بظرفه هو وبانتهاء "
                        "إلزامي؛ لا يُمثَّل إنسان إلا بإذنه"
                        if args.kind in {"human", "user"} else
                        "رُبط الفاعل الآلي بمبدأ التشغيل بظرف مالك موقّع")})
            return 0

        if args.command == "actor" and args.actor_command == "revoke":
            from .kernel.actor_bindings import (
                actor_binding_revoke_payload)
            signer = Identity(id=args.by, kind=args.by_kind)
            envelope = _human_envelope(
                args.state, signer, args.by_key,
                "actor_binding_revoke",
                actor_binding_revoke_payload(
                    actor_id=args.actor_id,
                    bound_runtime_principal=args.runtime))
            kernel_process = _kernel_for(
                args.state, "bare", principal_id=args.by,
                principal_kind=args.by_kind, key_file=args.by_key)
            try:
                result = kernel_process.client.call(
                    "actor_binding_revoke", {
                        "envelope": envelope,
                        "actor_id": args.actor_id,
                        "bound_runtime_principal": args.runtime})
            finally:
                kernel_process.close()
            _print({"valid": True, **result, "kernel_mode": "process",
                    "message_ar": "أُبطل ربط الفاعل بظرف موقّع"})
            return 0

        if args.command == "actor" \
                and args.actor_command == "resolve-conflict":
            _resolve_payload = {
                "identity_id": args.identity_id, "kind": args.kind}
            owner_envelope = _human_envelope(
                args.state,
                Identity(id=args.by, kind=args.by_kind),
                args.by_key, "identity_conflict_resolve",
                _resolve_payload)
            human_envelope = None
            if args.human_key:
                human_envelope = _human_envelope(
                    args.state,
                    Identity(id=args.identity_id,
                             kind=args.human_kind),
                    args.human_key, "identity_conflict_resolve",
                    _resolve_payload)
            kernel_process = _kernel_for(
                args.state, "bare", principal_id=args.by,
                principal_kind=args.by_kind, key_file=args.by_key)
            try:
                result = kernel_process.client.call(
                    "identity_conflict_resolve", {
                        "identity_id": args.identity_id,
                        "kind": args.kind,
                        "owner_envelope": owner_envelope,
                        "human_envelope": human_envelope})
            finally:
                kernel_process.close()
            _print({"valid": True, **result, "kernel_mode": "process",
                    "message_ar": "حُلّ تصادم الهوية بظرف المالك "
                                  "وظرف الإنسان المعني"})
            return 0

        if args.command == "context":
            from .models import (
                context_pack_fields, context_pack_fields_digest)
            fields = context_pack_fields(
                context_id=args.context_id, goal=args.goal,
                allowed_operations=[
                    item.strip() for item in args.operations.split(",")
                    if item.strip()],
                allowed_resources=[
                    item.strip() for item in args.resources.split(",")
                    if item.strip()],
                policy_profile=args.policy_profile,
                risk_level=args.risk_level, version=args.version,
                expires_at=args.expires_at)
            owner = Identity(id=args.by, kind=args.by_kind)
            envelope = _human_envelope(
                args.state, owner, args.by_key, "context_register",
                {"context_digest":
                 context_pack_fields_digest(fields)})
            kernel_process = _kernel_for(
                args.state, "bare", principal_id=args.by,
                principal_kind=args.by_kind, key_file=args.by_key)
            try:
                result = kernel_process.client.call("context_register", {
                    "fields": fields, "envelope": envelope})
            finally:
                kernel_process.close()
            _print({"valid": True, **result, "kernel_mode": "process",
                    "message_ar": "سُجّلت حزمة السياق في النواة بظرف "
                                  "مالك على بصمتها؛ التنفيذ يحمل "
                                  "context_id فقط"})
            return 0

        if args.command == "grant":
            from .models import (
                root_grant_fields, root_grant_fields_digest)
            fields = root_grant_fields(
                subject=args.subject,
                operations=[item.strip() for item in
                            args.operations.split(",") if item.strip()],
                resources=[item.strip() for item in
                           args.resources.split(",") if item.strip()],
                scopes=[item.strip() for item in
                        args.scopes.split(",") if item.strip()],
                ttl_seconds=args.ttl_seconds, max_calls=args.max_calls,
                depth_remaining=args.depth,
                context_pack_id=args.context_pack_id,
                budget_units=args.budget_units,
                allow_wildcard=args.allow_wildcard)
            issuer = Identity(id=args.by, kind=args.by_kind)
            envelope = _human_envelope(
                args.state, issuer, args.by_key, "grant_issue_root",
                {"grant_fields_digest":
                 root_grant_fields_digest(fields)})
            kernel_process = _kernel_for(
                args.state, "bare", principal_id=args.by,
                principal_kind=args.by_kind, key_file=args.by_key)
            try:
                result = kernel_process.client.call("grant_issue_root", {
                    **fields, "issuer_envelope": envelope})
            finally:
                kernel_process.close()
            _print({"valid": True, **result, "kernel_mode": "process",
                    "message_ar": "صدرت المنحة الجذرية بظرف مالك بشري على بصمة كل الحقول"})
            return 0

        if args.command == "approve":
            kernel_process = _kernel_for(args.state, "bare", principal_id=args.actor, principal_kind=args.actor_kind, key_file=args.key_file)
            try:
                client = kernel_process.client
                approval = next(
                    (a for a in client.call("approvals", {})["approvals"]
                     if a["id"] == args.approval_id), None)
                if approval is None:
                    raise UAOError(f"unknown approval: {args.approval_id}")
                actor = Identity(id=args.actor, kind=args.actor_kind)
                envelope = _human_envelope(
                    args.state, actor, args.key_file, "approval",
                    {"approval_id": args.approval_id,
                     "action_digest": approval["action_digest"],
                     "summary": approval.get("summary"),
                     "requested_by": approval.get("requested_by"),
                     "expires_at": approval.get("expires_at"),
                     "required_approvals":
                         approval.get("required_approvals") or 1})
                updated = client.approve(
                    args.approval_id, envelope=envelope)["approval"]
            finally:
                kernel_process.close()
            _print({"valid": True, "approval": updated,
                    "kernel_mode": "process",
                    "message_ar": "اعتُمد بظرف بشري موقّع عبر النواة"})
            return 0

        if args.command == "reconcile":
            from .canonical import digest as _digest
            kernel_process = _kernel_for(args.state, "bare", principal_id=args.actor, principal_kind=args.actor_kind, key_file=args.key_file)
            try:
                client = kernel_process.client
                actor = Identity(id=args.actor, kind=args.actor_kind)
                payload: dict[str, Any] = {
                    "case_id": args.case_id,
                    "resolution": args.resolution}
                confirmed = None
                if args.result_json:
                    confirmed = strict_json_loads(args.result_json)
                    payload["result_digest"] = _digest(confirmed)
                envelope = _human_envelope(
                    args.state, actor, args.key_file,
                    "reconcile", payload)
                result = client.reconcile(args.case_id, {
                    "resolution": args.resolution,
                    "evidence": {"kind": "human_attestation",
                                 "envelope": envelope},
                    "confirmed_result": confirmed})
            finally:
                kernel_process.close()
            _print({"valid": True, **result, "kernel_mode": "process",
                    "message_ar": "صُولحت الحالة بشهادة بشرية موقّعة"})
            return 0

        if args.command == "bootstrap":
            from .human_signer import (
                registered_key_alg, sign_bootstrap)
            from .kernel.bootstrap import load_bootstrap_document
            if args.key_file or args.signer or args.role:
                # One human, their own key file (T6): the kernel
                # verifies at startup and never signs for anyone.
                if not (args.signer and args.role and args.key_file):
                    raise UAOError(
                        "bootstrap sign with --key-file requires "
                        "--signer, --role owner|approver, and --key-file")
                document = load_bootstrap_document(
                    args.in_path if args.in_path else None)
                payload = document["payload"]
                # Q3: backend from the registered key_alg
                # when --state is given; mismatch refuses.
                signature = sign_bootstrap(
                    payload, signer_id=args.signer,
                    signer_kind=args.signer_kind, role=args.role,
                    key_file=args.key_file,
                    registered_alg=registered_key_alg(
                        args.state, args.signer))
                signatures = [
                    item for item in document.get("signatures", [])
                    if not (isinstance(item, dict)
                            and item.get("role") == args.role)]
                signatures.append(signature)
                signed = {"payload": payload, "signatures": signatures}
                report = {"signer": args.signer, "role": args.role,
                          "signatures": len(signatures)}
            else:
                if not (args.owner and args.owner_key
                        and args.approver and args.approver_key):
                    raise UAOError(
                        "bootstrap sign requires either --signer/--role/"
                        "--key-file or --owner/--owner-key/--approver/"
                        "--approver-key")
                document = load_bootstrap_document(
                    args.in_path if args.in_path else None)
                payload = document["payload"]
                signed = {"payload": payload, "signatures": [
                    sign_bootstrap(
                        payload, signer_id=args.owner,
                        signer_kind=args.owner_kind, role="owner",
                        key_file=args.owner_key,
                        registered_alg=registered_key_alg(
                            args.state, args.owner)),
                    sign_bootstrap(
                        payload, signer_id=args.approver,
                        signer_kind=args.approver_kind,
                        role="approver",
                        key_file=args.approver_key,
                        registered_alg=registered_key_alg(
                            args.state, args.approver))]}
                report = {"owner": args.owner, "approver": args.approver}
            out_path = Path(args.out)
            if out_path.is_symlink():
                raise UAOError("refusing symlinked bootstrap output")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(out_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
            try:
                os.write(fd, json.dumps(signed, ensure_ascii=False).encode())
            finally:
                os.close(fd)
            _print({"valid": True, "out": str(out_path), **report,
                    "components": payload["components"],
                    "message_ar": "وُقّع bootstrap بمفتاح الإنسان نفسه؛ النواة ستتحقق منه ضد الفاعلين المسجلين عند البدء وترفض المزوّر ولا توقّع نيابة عن أحد"})
            return 0

        if args.command == "migrate":
            if not args.sign_existing:
                raise UAOError(
                    "migration requires --sign-existing (explicit consent "
                    "to sign existing authority rows)")
            # N-02: detect the state's actual schema version so
            # the consent envelope binds the real migration: a v4
            # state with unsigned legacy MAC rows (pre-0.10.12)
            # migrates 4 -> 4 by signing those rows; v1-v3 states
            # migrate to v4 as before.
            import sqlite3 as _sqlite3
            try:
                _conn = _sqlite3.connect(
                    f"file:{args.state}?mode=ro", uri=True)
                try:
                    _rows = _conn.execute(
                        "SELECT value FROM metadata "
                        "WHERE key='schema_version'").fetchall()
                finally:
                    _conn.close()
                # T-01: duplicate schema_version rows are
                # ambiguous authority, never first/last.
                actual_version = (
                    int(_rows[0][0]) if len(_rows) == 1 else None)
            except Exception:  # silent-ok: unreadable version is reported below as an explicit error, never guessed
                actual_version = None
            from_version = (
                args.from_version if args.from_version is not None
                else actual_version)
            if from_version is None:
                raise UAOError(
                    "cannot read the state schema version; pass "
                    "--from-version explicitly")
            if actual_version is not None \
                    and from_version != actual_version:
                raise UAOError(
                    f"--from-version {from_version} does not match "
                    f"the state schema version {actual_version}")
            # Q3: backend from the admin's registered key_alg;
            # an Ed25519 admin signs SSHSIG and storage verifies
            # it against the registered public key.
            # Blind-consent fix: name exactly the rows about to
            # be signed (same manifest health prints) and bind
            # its digest into the signed envelope, so a row
            # planted after inspection invalidates consent.
            manifest = migration_signing_manifest(args.state)
            rows = migration_signing_rows(args.state)
            print(
                "صفوف سيوقّعها الترحيل بمحتواها الكامل "
                "(افحصها قبل الموافقة): "
                + json.dumps(
                    {"manifest": manifest, "rows": rows},
                    ensure_ascii=False, sort_keys=True),
                file=sys.stderr)
            if not args.expect_digest:
                raise UAOError(
                    "migration signs nothing without explicit "
                    "consent to the inspected rows: re-run with "
                    "--expect-digest "
                    + manifest["signed_rows_digest"]
                    + " after inspecting the row content above")
            if args.expect_digest != manifest["signed_rows_digest"]:
                raise UAOError(
                    "--expect-digest does not match the current "
                    "signed_rows_digest "
                    + manifest["signed_rows_digest"]
                    + "; inspect the row content again")
            envelope = _human_envelope(
                args.state,
                Identity(id=args.by, kind=args.by_kind),
                args.by_key, "migrate_sign_existing",
                {"from_version": from_version, "to_version": 4,
                 "signed_rows": {
                     table: info["count"] for table, info
                     in manifest["tables"].items()},
                 "signed_rows_digest":
                     manifest["signed_rows_digest"],
                 "expect_digest": args.expect_digest,
                 **({"migration": "legacy_mac_rows"}
                    if from_version == 4 else {})})
            admin_key = (
                _read_identity_key_file(args.by_key)
                if envelope.get("algorithm") == "HMAC-SHA256"
                else None)
            with SQLiteStore(
                    args.state, migrate_sign_existing_by=args.by,
                    migration_envelope=envelope,
                    migration_admin_key=admin_key) as store:
                _print({
                    "valid": True, "schema_version": 4,
                    "from_version": from_version,
                    "migration": store.last_migration_report,
                    "signed_by": args.by,
                    "kernel_key_fingerprint": store.kernel_key_fingerprint,
                    "message_ar": (
                        "رُحّلت الحالة ووُقّعت صفوف السلطة القائمة "
                        "بموافقة المدير الصريحة وسُجّل ذلك في التدقيق"),
                })
            return 0

        if args.command == "demo":
            report = run_demo(args.state)
            _print(report)
            return 0 if report.get("ok") is True and report.get("audit_chain_valid") is True else 1

        if args.command == "capabilities":
            # F-02: no --state used to crash with a bare TypeError
            # deep in _kernel_for; fail early and say what to do.
            if not args.state:
                raise UAOError(
                    "capabilities requires --state <path> of an "
                    "initialised state (uao init ... first); for the "
                    "built-in demo/inbox catalog without a state use "
                    "list-capabilities")
            try:
                kernel_process = _kernel_for(args.state, "universal-service", principal_id=args.principal, key_file=args.principal_key)
            except Exception as exc:
                if "bootstrap document is unsigned" in str(exc):
                    raise UAOError(
                        "capabilities: the bootstrap document beside "
                        "the state is unsigned; sign it with an "
                        "enrolled owner and approver first (uao "
                        "bootstrap sign --owner ... --owner-key ... "
                        "--approver ... --approver-key ... --out "
                        f"<state>.bootstrap.json) ({exc})") from exc
                if "NoOwnerEnrolled" in str(exc):
                    raise UAOError(
                        "capabilities: this state has no enrolled "
                        "owner (a demo/simulated state cannot serve "
                        "the universal-service profile); initialise "
                        "a real state with uao init and enroll the "
                        "wrapper principals, or use list-capabilities "
                        f"for the demo catalog ({exc})") from exc
                raise
            try:
                catalog = kernel_process.client.call("catalog", {})
                payload = {
                    "counts": catalog["counts"],
                    "catalog": catalog["catalog_counts"],
                    "components": catalog["component_list"],
                    "kernel_mode": "process",
                    "bootstrap_mode": catalog["bootstrap_mode"],
                    "message_ar": (
                        "هذه القدرات المرتبطة محليًا. أي قدرة جديدة تحتاج واجهة "
                        "وصول وصلاحية وبيانات واعتمادًا قبل تفعيلها؛ لا شيء يعمل "
                        "بلا ربط حقيقي."),
                }
            finally:
                kernel_process.close()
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
            # U3: orchestration records are kernel-MAC'd; loading
            # verifies and fails closed without the kernel key.
            with SQLiteStore(
                    args.state, read_only=True,
                    kernel_key_file=args.kernel_key_file) as store:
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

        if args.command == "scale-1m":
            from .scale1m import run_stage
            if args.nodes != 1:
                _print({"ok": False, "error_ar":
                        "العقد المتعددة غير منفذة؛ nodes=1 فقط، "
                        "ولا يُسمى المضيف الواحد إنتاجًا موزعًا"})
                return 1
            if args.tools_per_task != 1:
                _print({"ok": False, "error_ar":
                        "نموذج المصفوفة: أداة واحدة لكل مهمة؛ "
                        "الانتشار داخل المهمة ألغاه توضيح المالك"})
                return 1
            if args.tasks % args.agents:
                _print({"ok": False, "error_ar":
                        "tasks يجب أن يقبل القسمة على agents"})
                return 1
            state_path = None
            if args.state_dir:
                Path(args.state_dir).mkdir(parents=True, exist_ok=True)
                state_path = str(Path(args.state_dir) / "scale1m.db")
            report = run_stage(
                agents=args.agents, tools=args.tools,
                tasks_per_agent=args.tasks // args.agents,
                hold_seconds=args.hold_seconds,
                failure_every=args.failure_every, negative_calls=1,
                state_path=state_path)
            _print(report)
            return 0 if (
                report["probe"]["peak_overlapping"] >= args.tasks
                and report["audit_chain_valid"]) else 1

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
            if args.profile:
                # Kernel-process status: NoOwnerEnrolled on a fresh
                # non-simulated profile; with an owner it shows
                # trust_model, approval_independence, kernel_mode.
                kernel_process = _kernel_for(
                    args.state, args.profile,
                    principal_id=args.principal,
                    key_file=args.principal_key,
                    kernel_key_file=args.kernel_key_file)
                try:
                    _print(kernel_process.client.status())
                finally:
                    kernel_process.close()
                return 0
            with SQLiteStore(args.state, read_only=True) as store:
                summary = store.summary()
            _print(summary)
            # F-04: tampered authority rows are not a healthy status
            # even when the audit chain hashes still verify.
            return 0 if (
                summary.get("audit_chain_valid") is True
                and summary.get("authority_mac_verified") is not False
            ) else 1

        if args.command == "list-contracts":
            schemas = load_contract_schemas()
            _print(
                {
                    "contracts": [
                        {"name": name, "title": schema.get("title", name)}
                        for name, schema in sorted(schemas.items())
                    ],
                    "count": len(schemas),
                    "message_ar": "هذه هي عقود UAO الأربعة عشر التي يتحقق منها المدقق المحلي.",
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
                kernel_process = _kernel_for(args.state, "bare", principal_id=args.principal, key_file=args.principal_key)
                try:
                    result = kernel_process.client.call("inbox_scan", {
                        "inbox": str(Path(args.inbox)),
                        "submitted_by": args.submitted_by})
                finally:
                    kernel_process.close()
                reports = result["reports"]
                payload = {
                    "reports": reports,
                    "counts": result["counts"],
                    "inbox": result["inbox"],
                    "kernel_mode": "process",
                    "message_ar": "تم اكتشاف القدرات الصالحة وحجرها فقط؛ لم يُنفَّذ أو يُفعَّل أي شيء.",
                }
                _print(payload)
                return 0 if reports and all(r["valid"] for r in reports) else 1
            registry = CapabilityRegistry()
            reports = discover_inbox(
                Path(args.inbox), registry,
                submitted_by=args.submitted_by or "inbox")
            payload = {
                "reports": [report.__dict__ for report in reports],
                "counts": registry.counts(),
                "components": registry.list_components(),
                "message_ar": "تم اكتشاف القدرات الصالحة وحجرها فقط؛ لم يُنفَّذ أو يُفعَّل أي شيء.",
            }
            _print(payload)
            return 0 if reports and all(r.valid for r in reports) else 1

        if args.command == "list-capabilities":
            import tempfile
            with tempfile.TemporaryDirectory(prefix="uao-list-") as tmp:
                kernel_process = _kernel_for(
                    str(Path(tmp) / "state.db"), "demo")
                try:
                    client = kernel_process.client
                    scan = client.call("inbox_scan", {
                        "inbox": str(DEFAULT_INBOX)})
                    catalog = client.call("catalog", {})
                finally:
                    kernel_process.close()
            _print({
                "counts": catalog["counts"],
                "components": catalog["component_list"],
                "inbox_reports": scan["reports"],
                "kernel_mode": "process",
            })
            return 0 if all(r["valid"] for r in scan["reports"]) else 1

        if args.command == "goal-review":
            if not args.state:
                raise UAOError(
                    "goal-review requires --state <path> of an "
                    "initialised state (uao init ... first); the "
                    "catalog it reviews against lives in that "
                    "state, there is no stateless catalog")
            from .catalog import catalog_view, registry_replica
            data = strict_json_loads(Path(args.path).read_text(encoding="utf-8"))
            kernel_process = _kernel_for(args.state, "universal-service", principal_id=args.principal, key_file=args.principal_key)
            try:
                client = kernel_process.client
                catalog_payload = client.call("catalog", {})
                registry = registry_replica(catalog_payload)
                catalog = catalog_view(client, catalog_payload, registry)
                compiled = GoalPlanner(catalog).compile(
                    GoalSpec.from_record(data))
                _print({**compiled.review, "kernel_mode": "process"})
                return 0 if compiled.review["executable"] else 1
            finally:
                kernel_process.close()

        if args.command == "conformance":
            from .domain_packs import builtin_packs, load_pack, validate_pack
            if args.pack:
                data = strict_json_loads(Path(args.pack).read_text(encoding="utf-8"))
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
        if args.command == "serve-kernel":
            # The kernel process is a subprocess (server.py sets the
            # kernel-process marker); this CLI only launches it and
            # stays as its parent.  --run-as is enforced inside the
            # kernel process against its own euid.
            import subprocess as _subprocess
            from .kernel.client import principal_key_file
            socket_path = args.socket or (args.state + ".kernel.sock")
            principal_key = args.principal_key or str(
                principal_key_file(args.state, args.principal))
            kernel_argv = [
                sys.executable, "-m", "uao.kernel.server",
                "--state", args.state, "--profile", args.profile,
                "--socket", socket_path,
                "--client-id", args.principal,
                "--client-kind", args.principal_kind,
                "--client-key-file", principal_key]
            kernel_key_file = args.kernel_key_file or os.environ.get(
                "UAO_KERNEL_KEY_FILE")
            if kernel_key_file:
                kernel_argv += ["--kernel-key-file", kernel_key_file]
            if args.run_as:
                kernel_argv += ["--run-as", args.run_as]
            if args.socket_group:
                kernel_argv += ["--socket-group", args.socket_group]
            proc = _subprocess.Popen(kernel_argv)
            try:
                return proc.wait()
            except KeyboardInterrupt:
                proc.terminate()
                return proc.wait(timeout=30)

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
                audiences=tuple(args.audience) if args.audience else None,
            )
            if args.owner or args.owner_key_file \
                    or args.owner_key_delegation \
                    or args.plan_approval_file:
                from .service import validate_service_config
                if args.owner:
                    config.owner_principal_id = args.owner
                if args.owner_key_file:
                    config.owner_key_file = args.owner_key_file
                config.owner_key_delegation = bool(
                    args.owner_key_delegation)
                if args.plan_approval_file:
                    config.plan_approval_file = \
                        args.plan_approval_file
                validate_service_config(config)
            serve_api(config)
            return 0
        if args.command == "worker":
            from .workers import JobQueue, Worker

            if args.owner_key_delegation:
                os.environ["UAO_OWNER_KEY_DELEGATION"] = "1"
            if args.plan_approval_file:
                os.environ["UAO_PLAN_APPROVAL_FILE"] = \
                    args.plan_approval_file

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

            components = strict_json_loads(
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
                except KeyboardInterrupt:  # silent-ok: operator stop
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
                    payload = strict_json_loads(sys.stdin.read())
                elif args.payload_file:
                    payload_path = Path(args.payload_file).expanduser()
                    if payload_path.is_symlink() or not payload_path.is_file():
                        raise ValueError("payload file must be a regular file, not a symlink")
                    if stat.S_IMODE(payload_path.stat().st_mode) & 0o077:
                        raise ValueError(
                            "payload file must have 0600 permissions")
                    payload = strict_json_loads(payload_path.read_text(encoding="utf-8"))
                elif args.payload_json:
                    print(
                        "تحذير: --payload-json يظهر في shell history وقائمة "
                        "العمليات؛ فضّل --payload-stdin أو --payload-file "
                        "بصلاحيات 0600 لأي حمولة حساسة",
                        file=sys.stderr,
                    )
                    payload = strict_json_loads(args.payload_json)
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
                # T-06: only put creates; list/rotate/revoke/grant
                # on a missing path error instead of minting an
                # empty vault at a mistyped path.
                create=args.vault_command == "put",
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
            # Writer CLI is a signed kernel client (Q5/R9): the CLI
            # only signs with the actor's key file; the kernel process
            # verifies against enrolled principals.  A self-made key
            # or unregistered name is refused as "unknown principal".
            kernel_process = _kernel_for(args.state, "bare", principal_id=getattr(args, "principal", "cli:local"), key_file=getattr(args, "principal_key", None))
            try:
                client = kernel_process.client
                if args.inbox_command == "status":
                    result = client.call("inbox_status", {
                        "component_id": args.component_id,
                        "version": args.version})
                    _print({
                        "valid": True, "kernel_mode": "process",
                        "message_ar": "هذه حالة قدرات inbox والانتقالات المسموحة والخطوة التالية لكل قدرة.",
                        **result["inbox"],
                    })
                    return 0
                if args.inbox_command == "scan":
                    result = client.call("inbox_scan", {
                        "inbox": str(Path(args.inbox)),
                        "submitted_by": args.submitted_by})
                    reports = result["reports"]
                    _print({
                        "valid": all(r["valid"] for r in reports),
                        "reports": reports,
                        "inbox": result["inbox"],
                        "kernel_mode": "process",
                        "message_ar": "تم الاكتشاف والحجر فقط؛ الخطوة التالية هي الفحص، لا التفعيل.",
                    })
                    return 0 if reports and all(
                        r["valid"] for r in reports) else 1
                stage = args.inbox_command
                status = client.call("inbox_status", {
                    "component_id": args.component_id,
                    "version": args.version})["inbox"]
                if not status["components"]:
                    raise UAOError(
                        f"unknown component: {args.component_id}")
                target = status["components"][0]
                actor = Identity(id=args.actor.strip(), kind=args.actor_kind)
                gate_payload = {
                    "component_id": target["id"],
                    "version": target["version"],
                    "manifest_digest": target["manifest_digest"],
                    "stage": stage,
                }
                envelope = _human_envelope(
                    args.state, actor, args.key_file,
                    f"inbox_{stage}", gate_payload)
                second = None
                second_envelope = None
                if getattr(args, "second_approver", None):
                    if not getattr(args, "second_key_file", None):
                        raise UAOError(
                            "--second-approver requires --second-key-file")
                    second = Identity(
                        id=args.second_approver.strip(),
                        kind=args.second_approver_kind)
                    second_envelope = _human_envelope(
                        args.state, second, args.second_key_file,
                        f"inbox_{stage}", gate_payload)
                result = client.call("inbox_stage", {
                    "stage": stage,
                    "component_id": args.component_id,
                    "version": args.version,
                    "actor_identity": {"id": actor.id, "kind": actor.kind},
                    "envelope": envelope,
                    "second_actor": (
                        {"id": second.id, "kind": second.kind}
                        if second is not None else None),
                    "second_envelope": second_envelope,
                    "reason": getattr(args, "reason", ""),
                })
                component_status = result["inbox"]["components"][0]
                _print({
                    "valid": True, "kernel_mode": "process",
                    "message_ar": (
                        f"تم الانتقال إلى حالة: "
                        f"{component_status['state_ar']}. "
                        f"{component_status['next_step_ar']}"),
                    "component": component_status,
                })
                return 0
            finally:
                kernel_process.close()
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
