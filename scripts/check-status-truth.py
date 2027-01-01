#!/usr/bin/env python3
"""Fail if STATUS.md disagrees with the actual outputs (T10).

H-01 (0.10.2): also fail if any official document carries a
self-referential publication-state claim -- prose asserting that
this project/release is or is not pushed/published, that pushing
is a pending owner decision, or a claimed HEAD fingerprint.
Such text freezes at commit time and turns false on push (it did
twice, in both directions), so the class is banned, not updated.
Official docs state version and scope only, whose truth does not
change when the tree is pushed.

Technical uses are NOT banned and the patterns below are shaped
to exclude them: deployment prose (نشر عملية النواة، تُنشر النواة
بمستخدم مستقل، النشر عقدة), component-version prose (النسخ
المنشورة لا تضخّم العدد), kernel_config deployment mode (وضع
النشر), and payment senses of دفع.  A bare نشر/دفع never matches;
only publication-state collocations about this project do.

Allowlist (narrow, documented): (1) the frozen per-round records
docs/HARDENING_DIRECTIVE*.md, only while each carries the
HISTORICAL_MARKER line stating its publication-state phrases
describe that round's time/instructions, not a current claim;
(2) a single line carrying both an ISO date and an explicit
historical marker (سرد تاريخي / historical).  Everything else in
README.md, STATUS.md, CHANGELOG.md, docs/*.md and
docs/claims.json must be clean.

STATUS.md's generated block must match ``release.json`` (the
release-check report) field for field: package version, verdict,
test count, mutation counts, scope, ``trust_model`` and
``approval_independence``.  The package version must also match
``src/uao/__init__.py``.  Any disagreement -- a hand-edited number,
a stale report, a missing trust line -- exits 1 with the mismatch.

L-04 (0.10.22): release.json carries a self-digest (``digest``:
sha256 over the canonical report content excluding ``digest``
and ``generated_at``, stamped by uao.release).  This checker and
gen-status recompute it, so a hand edit to release.json fails by
name instead of silently generating STATUS from edited numbers.
It is tamper evidence, not a signature.

    python3 scripts/check-status-truth.py [--status PATH]
                                          [--release PATH]
                                          [--root PATH]

Standard library only.  Reads only; writes nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def _strict_json_loads(text):
    """canonical.strict_json_loads, loaded by path (no package import)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "uao_canonical", ROOT / "src" / "uao" / "canonical.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.strict_json_loads(text)

BEGIN = "<!-- GENERATED:BEGIN -->"
END = "<!-- GENERATED:END -->"

HISTORICAL_MARKER = "سجل تاريخي مؤرخ بجولته"
HISTORICAL_RECORD_FILES = {
    "docs/HARDENING_DIRECTIVE.md",
    "docs/HARDENING_DIRECTIVE_2.md",
    "docs/HARDENING_DIRECTIVE_3.md",
    "docs/HARDENING_DIRECTIVE_4.md",
    "docs/HARDENING_DIRECTIVE_5.md",
    "docs/HARDENING_DIRECTIVE_6.md",
    "docs/HARDENING_DIRECTIVE_7.md",
}
# (name, regex) -- Arabic and English publication-state claims
# about this project/release.  See module docstring for the
# technical uses deliberately excluded.
PUBLICATION_CLAIM_PATTERNS = [
    ("ar-not-pushed", r"لم\s+[يت]ُ?دفع|لم\s+يدفعها?"),
    ("ar-not-committed", r"لم\s+يلتزم"),
    ("ar-pushed", r"مدفوع|دُفع|دُفعت"),
    ("ar-push-decision",
     r"الدفع\s+(?:حينها\s+)?قرار|دفعها\s+قرار|دفعه\s+قرار"
     r"|دفع\s+[\d.]+\s+إلى\s+GitHub|تجاوزه\s+دفع"
     r"|دفع\s+دفعة\s+واحدة"),
    ("ar-unpublished", r"غير\s+منشور"),
    ("ar-published",
     r"(?:المشروع|المستودع|الإصدار|النسخة)\s+(?:\S+\s+)?منشور"
     r"|منشورًا|منشورة\s+على|commit\s+منشور|آخر\s+commit"),
    ("ar-no-commits", r"بلا\s+commits|لا\s+commit"),
    ("head-claim", r"\bHEAD\b"),
    ("en-unpushed", r"\bunpushed\b|\bnot\s+(?:yet\s+)?pushed\b"),
    ("en-pushed", r"\bpushed\b|\bpushing\b[^.\n]*owner decision"),
    ("en-unpublished", r"\bunpublished\b"),
    ("en-published",
     r"\b(?:is|was|not)\s+published\b|\bpublished\s+commit\b"),
    ("en-not-committed",
     r"\bnot\s+(?:been\s+)?committed\b|\bno\s+commits?\b"),
    ("commit-push-state", r"commit/push"),
]
_COMPILED_PATTERNS = [
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in PUBLICATION_CLAIM_PATTERNS
]
_DATED_HISTORICAL = re.compile(
    r"\d{4}-\d{2}-\d{2}.*(?:سرد تاريخي|historical)"
    r"|(?:سرد تاريخي|historical).*\d{4}-\d{2}-\d{2}",
    re.IGNORECASE)


def scan_publication_claims_text(text: str, label: str) -> list[str]:
    """Publication-state claims in one document's text (H-01)."""
    scan_problems: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if _DATED_HISTORICAL.search(line):
            continue
        for name, pattern in _COMPILED_PATTERNS:
            match = pattern.search(line)
            if match:
                scan_problems.append(
                    f"{label}:{lineno}: self-referential "
                    f"publication-state claim [{name}] "
                    f"{match.group(0)!r}; state version/scope "
                    "only (H-01)")
    return scan_problems  # H-01 gate


def scan_publication_claims(root: Path) -> list[str]:
    """Scan every official document under root (H-01)."""
    docs = [root / "README.md", root / "STATUS.md",
            root / "CHANGELOG.md", root / "docs" / "claims.json"]
    docs += sorted((root / "docs").glob("*.md"))
    problems: list[str] = []
    for path in docs:
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        if rel in HISTORICAL_RECORD_FILES:
            if HISTORICAL_MARKER in text:
                continue
            problems.append(
                f"{rel}: frozen round record lacks the "
                "historical marker; its publication-state "
                "phrases are not exempt (H-01)")
            continue
        problems.extend(scan_publication_claims_text(text, rel))
    return problems


_VOLATILE_KEY = re.compile(r"_ms(?:_|$)|_per_sec$|_mb$|_observed$")
_VOLATILE_KEYS = {
    "generated_at", "run_id", "report_digest", "evidence_digests",
    "saturation_signal_ar", "active_components", "epoch",
    "used_seconds", "killed_node"}


def _digest_canonical(value, key="", parent=""):
    if key in _VOLATILE_KEYS or (key == "events"
                                 and parent == "audit"):
        return None
    if _VOLATILE_KEY.search(key) and isinstance(
            value, (int, float, dict)):
        return None
    if isinstance(value, str) and value.startswith("/tmp/"):
        return None
    if isinstance(value, dict):
        return {k: _digest_canonical(v, k, key)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_digest_canonical(item, "", key) for item in value]
    return value


def release_report_digest(report: dict) -> str:
    """Same algorithm as uao.release.release_report_digest (L-04).

    Volatile measurement fields are canonicalised to null so two
    runs on the same tree produce the same digest (0.10.35 audit
    INFO-04); verdicts, counts, and fingerprints stay inside.
    """
    content = _digest_canonical({
        key: value for key, value in report.items()
        if key not in {"digest", "generated_at"}
    })
    canonical = json.dumps(
        content, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"))
    return "sha256:" + hashlib.sha256(
        canonical.encode("utf-8")).hexdigest()


def release_report_digest_problem(report) -> str | None:
    """Named problem if the self-digest is missing/wrong (L-04)."""
    if not isinstance(report, dict):
        return "release.json is not an object; no digest to verify"
    stored = report.get("digest")
    if not isinstance(stored, str) or not stored:
        return ("release.json has no self-digest (digest field); "
                "rerun release-check")
    computed = release_report_digest(report)
    if stored != computed:
        return (
            "release.json digest mismatch: stored "
            f"{stored} != computed {computed} over the canonical "
            "report content (excluding digest, generated_at, and "
            "volatile measurements); "
            "the report was hand-edited or is stale, rerun "
            "release-check")
    return None


def _field(block: str, label: str) -> str | None:
    match = re.search(
        r"^- " + re.escape(label) + r":\s*(.+)$", block, re.MULTILINE)
    return match.group(1).strip() if match else None


def tree_fingerprint(root: Path) -> dict:
    """Same algorithm as uao.release.tree_fingerprint (L-09)."""
    import hashlib

    excluded_dirs = {".git", "__pycache__", ".pytest_cache"}
    excluded_suffixes = (".pyc", ".db", ".db-wal", ".db-shm",
                         ".db-journal", ".db.lock")
    entries = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        if any(part in excluded_dirs for part in rel.parts):
            continue
        if rel.as_posix() == "release.json":
            continue
        if path.name.endswith(excluded_suffixes):
            continue
        data = path.read_bytes()
        if rel.as_posix() == "STATUS.md":
            text = data.decode("utf-8", "replace")
            text = re.sub(
                r"<!-- GENERATED:BEGIN -->.*?<!-- GENERATED:END -->",
                "<!-- GENERATED -->", text, flags=re.DOTALL)
            data = text.encode("utf-8")
        entries.append(
            (rel.as_posix(), hashlib.sha256(data).hexdigest()))
    hasher = hashlib.sha256()
    for rel, file_hash in entries:
        hasher.update(f"{rel}\0{file_hash}\n".encode("utf-8"))
    return {"files": len(entries),
            "sha256": "sha256:" + hasher.hexdigest()}


def check(status_path: Path, release_path: Path, root: Path) -> list[str]:
    problems: list[str] = []
    if not status_path.is_file():
        return [f"STATUS.md missing: {status_path}"]
    if not release_path.is_file():
        return [f"release.json missing: {release_path}; run "
                "release-check first"]
    try:
        report = _strict_json_loads(release_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"release.json unreadable: {exc}"]
    if not isinstance(report, dict) \
            or report.get("kind") != "uao_release_check":
        return ["release.json is not a uao_release_check report"]
    # L-04: the self-digest is verified before any field is
    # trusted; a hand edit fails here by name.
    digest_problem = release_report_digest_problem(report)
    if digest_problem:
        return [digest_problem]
    text = status_path.read_text(encoding="utf-8")
    match = re.search(
        re.escape(BEGIN) + r"(.*?)" + re.escape(END), text, re.DOTALL)
    if not match:
        return ["STATUS.md has no generated block; run "
                "python3 scripts/gen-status.py --write"]
    block = match.group(1)
    problems.extend(scan_publication_claims(root))

    init_text = (root / "src" / "uao" / "__init__.py").read_text(
        encoding="utf-8")
    version_match = re.search(
        r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
    package_version = version_match.group(1) if version_match else None
    if report.get("version") != package_version:
        problems.append(
            f"release.json version {report.get('version')!r} != "
            f"package version {package_version!r}; rerun "
            "release-check")
    if _field(block, "إصدار الحزمة") != str(report.get("version")):
        problems.append(
            f"STATUS version {_field(block, 'إصدار الحزمة')!r} != "
            f"release.json version {report.get('version')!r}")
    verdict = _field(block, "نتيجة release-check") or ""
    expected_verdict = (
        f"{report.get('verdict')} "
        f"(ok={str(report.get('ok')).lower()})")
    if verdict != expected_verdict:
        problems.append(
            f"STATUS release-check {verdict!r} != release.json "
            f"{expected_verdict!r}")
    # LOW-02 (0.10.30): STATUS must scope the verdict to the
    # runtime that produced it, matching release.json exactly.
    runtime = report.get("runtime")
    if not isinstance(runtime, dict) or not runtime.get(
            "python_version"):
        problems.append(
            "release.json has no runtime; rerun release-check")
    else:
        expected_runtime = (
            f"{runtime.get('python_implementation')} "
            f"{runtime.get('python_version')} / "
            f"{runtime.get('platform')}")
        status_runtime = _field(block, "runtime") or ""
        if not status_runtime.startswith(expected_runtime):
            problems.append(
                f"STATUS runtime {status_runtime!r} != "
                f"release.json {expected_runtime!r}")
    stages = {stage.get("name"): stage.get("report") or {}
              for stage in report.get("stages", [])
              if isinstance(stage, dict)}
    tests_run = stages.get("unit_tests", {}).get("tests_run")
    status_tests = _field(
        block, "عدد الاختبارات (من تشغيل فعلي Ran N في release-check)")
    if not isinstance(tests_run, int) \
            or status_tests != str(tests_run):
        problems.append(
            f"STATUS test count {status_tests!r} != release.json "
            f"tests_run {tests_run!r}")
    hardening = stages.get("hardening_gates", {})
    mutations = hardening.get("mutations")
    survived = hardening.get("mutations_survived")
    status_mutations = _field(block, "بوابة الطفرات")
    # M-02: the generated wording states what survived=0
    # measures -- a selected list, one named killer per
    # mutation -- never suite strength against unlisted mutants.
    expected_mutations = (
        f"mutations={mutations}, survived={survived} "
        "(قائمة طفرات مختارة؛ كل طفرة ضد اختبارها القاتل "
        "المسمّى فقط، لا الحزمة كاملة ولا طفرات خارج القائمة)")
    if not isinstance(mutations, int) \
            or status_mutations != expected_mutations:
        problems.append(
            f"STATUS mutations {status_mutations!r} != release.json "
            f"{expected_mutations!r}")
    if _field(block, "نطاق الفحص") != str(report.get("scope")):
        problems.append(
            f"STATUS scope {_field(block, 'نطاق الفحص')!r} != "
            f"release.json scope {report.get('scope')!r}")
    for field_name in ("trust_model", "approval_independence"):
        if not report.get(field_name):
            problems.append(
                f"release.json has no {field_name}; rerun "
                "release-check")
        elif _field(block, field_name) != str(report[field_name]):
            problems.append(
                f"STATUS {field_name} "
                f"{_field(block, field_name)!r} != release.json "
                f"{report[field_name]!r}")
    # Round 6 Q8 fields: generated STATUS lines must match
    # release.json (computed trust facts + declared STOPs).
    for field_name in ("plan_approvals_active",
                       "plan_approvals_revoked",
                       "authority_fields_unattacked"):
        if report.get(field_name) is None:
            problems.append(
                f"release.json has no {field_name}; rerun "
                "release-check")
        elif _field(block, field_name) != str(report[field_name]):
            problems.append(
                f"STATUS {field_name} "
                f"{_field(block, field_name)!r} != release.json "
                f"{report[field_name]!r}")
    human_algs = report.get("human_key_algs")
    if human_algs is None:
        problems.append("release.json has no human_key_algs; "
                        "rerun release-check")
    else:
        expected_algs = (
            ", ".join(f"{alg}={count}" for alg, count in
                      sorted(human_algs.items()))
            if human_algs else "none")
        if _field(block, "human_key_algs") != expected_algs:
            problems.append(
                "STATUS human_key_algs "
                f"{_field(block, 'human_key_algs')!r} != "
                f"release.json {expected_algs!r}")
    hmac_only = report.get("hmac_only_purposes")
    if hmac_only is None:
        problems.append("release.json has no "
                        "hmac_only_purposes; rerun release-check")
    else:
        expected_hmac = ", ".join(hmac_only) if hmac_only \
            else "none"
        status_hmac = _field(block, "hmac_only_purposes") or ""
        if not status_hmac.startswith(expected_hmac):
            problems.append(
                "STATUS hmac_only_purposes "
                f"{status_hmac!r} != release.json "
                f"{expected_hmac!r}")
    # L-09: release.json must carry the fingerprint of this tree.
    fingerprint = report.get("tree_fingerprint")
    if not isinstance(fingerprint, dict) or not fingerprint.get("sha256"):
        problems.append(
            "release.json has no tree_fingerprint; rerun release-check")
    else:
        actual = tree_fingerprint(root)
        if fingerprint.get("sha256") != actual["sha256"] or \
                fingerprint.get("files") != actual["files"]:
            problems.append(
                "release.json tree_fingerprint "
                f"{fingerprint.get('sha256')} ({fingerprint.get('files')} "
                f"files) != this tree {actual['sha256']} "
                f"({actual['files']} files); the report describes "
                "another tree, rerun release-check")
        status_fingerprint = _field(block, "tree_fingerprint") or ""
        if not status_fingerprint.startswith(
                str(fingerprint.get("sha256"))):
            problems.append(
                "STATUS tree_fingerprint "
                f"{status_fingerprint!r} != release.json "
                f"{fingerprint.get('sha256')!r}")
    # L-04: STATUS carries the verified self-digest, so the
    # generated block names the exact report it came from.
    status_digest = _field(block, "release_digest") or ""
    if not status_digest.startswith(str(report.get("digest"))):
        problems.append(
            "STATUS release_digest "
            f"{status_digest!r} != release.json digest "
            f"{report.get('digest')!r}")
    for field_name in ("gate_state_classification", "human_path_proven"):
        if report.get(field_name) is None:
            problems.append(
                f"release.json has no {field_name}; rerun release-check")
    wrappers = report.get("wrappers_without_peercred")
    if wrappers is None:
        problems.append("release.json has no wrappers_without_peercred; "
                        "rerun release-check")
    else:
        expected_wrappers = ", ".join(wrappers) if wrappers else "none"
        if _field(block, "wrappers_without_peercred") != expected_wrappers:
            problems.append(
                "STATUS wrappers_without_peercred "
                f"{_field(block, 'wrappers_without_peercred')!r} != "
                f"release.json {expected_wrappers!r}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status", default=str(ROOT / "STATUS.md"))
    parser.add_argument("--release", default=str(ROOT / "release.json"))
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument(
        "--scan-doc", default=None,
        help="scan one document for self-referential "
             "publication-state claims (H-01) and exit")
    args = parser.parse_args(argv)
    if args.scan_doc:
        doc = Path(args.scan_doc)
        found = scan_publication_claims_text(
            doc.read_text(encoding="utf-8"), str(doc))
        for problem in found:
            print(f"check-status-truth: {problem}",
                  file=sys.stderr)
        if found:
            return 1
        print(f"{doc}: no publication-state claim (H-01)")
        return 0
    problems = check(
        Path(args.status), Path(args.release), Path(args.root))
    if problems:
        for problem in problems:
            print(f"check-status-truth: {problem}", file=sys.stderr)
        return 1
    print("STATUS.md matches release.json "
          "(version, verdict, tests, mutations, scope, "
          "trust_model, approval_independence, "
          "wrappers_without_peercred, plan_approvals_active, "
          "plan_approvals_revoked, human_key_algs, "
          "hmac_only_purposes, authority_fields_unattacked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
