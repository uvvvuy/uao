#!/usr/bin/env python3
"""Generate the factual section of STATUS.md from release.json only (Q9).

STATUS numbers come from exactly one source: the ``release.json``
report written by ``python3 -m uao release-check --out release.json``.
There is no AST test counting, no light local fallback, and no
hand-written number: if release.json is missing, unreadable, not a
passing release-check report, or its version disagrees with the
package version, this script fails and writes nothing.

H-01 (0.10.2): the generated block states version and scope
only -- never a HEAD fingerprint or any self-referential
publication-state claim, whose truth would flip when the tree
is pushed.  Generation also refuses (writes nothing) if the
resulting STATUS.md, manual section included, carries such a
claim, using the same scanner as check-status-truth.py.

L-04 (0.10.22): the report's self-digest (``digest`` over the
canonical content excluding ``digest``/``generated_at``) is
verified before anything is generated; a hand-edited
release.json fails by name and writes nothing.  The generated
mutations line also states its scope (M-02): a selected list,
one named killer test per mutation.

    python3 scripts/gen-status.py --write [--status PATH] [--release PATH]
    python3 scripts/gen-status.py --check [--status PATH] [--release PATH]

Standard library only.
"""

from __future__ import annotations

import argparse
import re
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEGIN = "<!-- GENERATED:BEGIN -->"
END = "<!-- GENERATED:END -->"


def _checker_module():
    """check-status-truth.py as a module (shared L-04/H-01 code)."""
    spec = importlib.util.spec_from_file_location(
        "check_status_truth",
        Path(__file__).with_name("check-status-truth.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def package_version(root: Path) -> str:
    text = (root / "src" / "uao" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, flags=re.MULTILINE)
    if not match:
        raise SystemExit("__version__ not found in src/uao/__init__.py")
    return match.group(1)


def load_release(release_path: Path, root: Path) -> dict:
    """The release report, or exit without writing anything."""
    if not release_path.is_file():
        raise SystemExit(
            f"gen-status: {release_path} is missing; STATUS is "
            "generated only from a release-check report "
            "(python3 -m uao release-check --out release.json). "
            "Nothing written.")
    try:
        data = _checker_module()._strict_json_loads(
            release_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(
            f"gen-status: release.json unreadable ({exc}); "
            "nothing written.") from None
    if not isinstance(data, dict) or data.get("kind") != "uao_release_check":
        raise SystemExit(
            "gen-status: release.json is not a uao_release_check "
            "report; nothing written.")
    # L-04: verify the self-digest before trusting any field;
    # a hand edit fails by name and nothing is written.
    digest_problem = _checker_module(
    ).release_report_digest_problem(data)
    if digest_problem:
        raise SystemExit(
            f"gen-status: {digest_problem}. Nothing written.")
    if data.get("ok") is not True or data.get("verdict") != "pass":
        raise SystemExit(
            "gen-status: release-check did not pass; STATUS is not "
            "generated from a failing report. Nothing written.")
    version = package_version(root)
    if data.get("version") != version:
        raise SystemExit(
            f"gen-status: release.json version {data.get('version')!r} "
            f"!= package version {version!r}; rerun release-check. "
            "Nothing written.")
    return data


def _stage(report: dict, name: str) -> dict:
    for stage in report.get("stages", []):
        if isinstance(stage, dict) and stage.get("name") == name:
            return stage.get("report") or {}
    return {}


def generated_block(root: Path, release_path: Path) -> str:
    report = load_release(release_path, root)
    unit = _stage(report, "unit_tests")
    hardening = _stage(report, "hardening_gates")
    tests_run = unit.get("tests_run")
    mutations = hardening.get("mutations")
    survived = hardening.get("mutations_survived")
    # T10: trust_model + approval_independence are generated from
    # the release report, never hand-written; a report without
    # them cannot generate STATUS.
    for field_name in ("trust_model", "approval_independence",
                       "wrappers_without_peercred",
                       "owner_key_in_process",
                       "plan_approvals_active",
                       # Round 6 Q8: computed trust facts and
                       # declared STOPs, generated not written.
                       "plan_approvals_revoked",
                       "human_key_algs",
                       "hmac_only_purposes",
                       "authority_fields_unattacked",
                       # M-05/L-09: simulated-gate declaration and
                       # tree fingerprint, generated not written.
                       "gate_state_classification",
                       "human_path_proven",
                       # LOW-02 (0.10.30): the verdict is scoped
                       # to its producing runtime, in STATUS too.
                       "runtime",
                       "tree_fingerprint"):
        if report.get(field_name) is None:
            raise SystemExit(
                f"gen-status: release.json has no {field_name}; "
                "rerun release-check. Nothing written.")
    lines = [
        BEGIN,
        "## أرقام فعلية (مولّدة من release.json فقط — لا تُحرَّر يدويًا)",
        "",
        f"- إصدار الحزمة: {report['version']}",
        f"- نتيجة release-check: {report['verdict']} "
        f"(ok={str(report['ok']).lower()})",
        "- runtime: "
        + f"{report['runtime'].get('python_implementation')} "
          f"{report['runtime'].get('python_version')} / "
          f"{report['runtime'].get('platform')}"
        + " (الحكم مقيد ببيئة إنتاجه؛ لا يُعمَّم على مفسّر أو "
          "منصة أخرى دون إعادة تشغيل)",
        "- توليد التقرير: "
        + str(report.get("generated_at") or "غير مسجل في release.json"),
        "- عدد الاختبارات (من تشغيل فعلي Ran N في release-check): "
        + (str(tests_run) if isinstance(tests_run, int)
           else "غير مسجل في release.json"),
        "- بوابة الطفرات: "
        + (f"mutations={mutations}, survived={survived} "
           "(قائمة طفرات مختارة؛ كل طفرة ضد اختبارها القاتل "
           "المسمّى فقط، لا الحزمة كاملة ولا طفرات خارج القائمة)"
           if isinstance(mutations, int) and isinstance(survived, int)
           else "غير مسجلة في release.json"),
        f"- نطاق الفحص: {report.get('scope', 'غير مسجل')}",
        f"- trust_model: {report['trust_model']}",
        f"- approval_independence: {report['approval_independence']}",
        "- wrappers_without_peercred: "
        + (", ".join(report["wrappers_without_peercred"])
           if report["wrappers_without_peercred"] else "none"),
        "- owner_key_in_process: "
        + str(report["owner_key_in_process"]).lower()
        + (" — أصفر: مفتاح المالك داخل عملية آلية؛ كل ما تصدره "
           "هذه العملية يعادل توقيع المالك"
           if report["owner_key_in_process"] else ""),
        "- plan_approvals_active: "
        + str(report["plan_approvals_active"]),
        "- plan_approvals_revoked: "
        + str(report["plan_approvals_revoked"]),
        "- human_key_algs: "
        + (", ".join(
            f"{alg}={count}" for alg, count in sorted(
                report["human_key_algs"].items()))
           if report["human_key_algs"] else "none"),
        "- hmac_only_purposes: "
        + (", ".join(report["hmac_only_purposes"])
           if report["hmac_only_purposes"] else "none")
        + (" — STOP معلن (Q3): غرض بشري بقي HMAC بتصميمه"
           if report["hmac_only_purposes"] else ""),
        "- authority_fields_unattacked: "
        + str(report["authority_fields_unattacked"]),
        "- gate_state_classification: "
        + str(report["gate_state_classification"])
        + " — بوابة release-check على حالة محاكاة موسومة؛ لا تثبت "
          "مسار الموافقات البشرية الحقيقي",
        "- human_path_proven: "
        + str(report["human_path_proven"]).lower(),
        "- tree_fingerprint: "
        + str((report["tree_fingerprint"] or {}).get("sha256"))
        + f" ({(report['tree_fingerprint'] or {}).get('files')} "
          "ملفًا؛ باستثناء release.json وكتلة STATUS المولدة)",
        "- release_digest: "
        + str(report["digest"])
        + " (بصمة ذاتية على محتوى release.json القانوني "
          "باستثناء digest وgenerated_at وحقول القياس المتقلبة؛ يتحقق منها "
          "gen-status وcheck-status-truth، والعبث اليدوي "
          "يفشل بالاسم؛ ليست توقيعًا)",
    ]
    lines.append(END)
    return "\n".join(lines)


def _publication_claims(text: str) -> list[str]:
    """H-01 scanner shared with check-status-truth.py."""
    return _checker_module().scan_publication_claims_text(
        text, "STATUS.md")


def splice(text: str, block: str) -> str:
    pattern = re.compile(
        re.escape(BEGIN) + r".*?" + re.escape(END), flags=re.DOTALL)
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
                        help="project root for version checking")
    args = parser.parse_args(argv)

    status_path = Path(args.status)
    try:
        block = generated_block(Path(args.root), Path(args.release))
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1
    current = (status_path.read_text(encoding="utf-8")
               if status_path.is_file() else "")
    updated = splice(current, block)
    claims = _publication_claims(updated)
    if claims:
        for claim in claims:
            print(f"gen-status: {claim}", file=sys.stderr)
        print("gen-status: refusing to generate STATUS with a "
              "self-referential publication-state claim (H-01); "
              "nothing written.", file=sys.stderr)
        return 1
    if args.check:
        if updated == current:
            print("STATUS generated block is current")
            return 0
        print("STATUS generated block is missing or stale; "
              "run gen-status.py --write", file=sys.stderr)
        return 1
    status_path.write_text(updated, encoding="utf-8")
    print(f"wrote generated block to {status_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
