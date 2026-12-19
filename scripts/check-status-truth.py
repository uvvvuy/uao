#!/usr/bin/env python3
"""Fail if STATUS.md disagrees with the actual outputs (T10).

STATUS.md's generated block must match ``release.json`` (the
release-check report) field for field: package version, verdict,
test count, mutation counts, scope, ``trust_model`` and
``approval_independence``.  The package version must also match
``src/uao/__init__.py``.  Any disagreement -- a hand-edited number,
a stale report, a missing trust line -- exits 1 with the mismatch.

    python3 scripts/check-status-truth.py [--status PATH]
                                          [--release PATH]
                                          [--root PATH]

Standard library only.  Reads only; writes nothing.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEGIN = "<!-- GENERATED:BEGIN -->"
END = "<!-- GENERATED:END -->"


def _field(block: str, label: str) -> str | None:
    match = re.search(
        r"^- " + re.escape(label) + r":\s*(.+)$", block, re.MULTILINE)
    return match.group(1).strip() if match else None


def check(status_path: Path, release_path: Path, root: Path) -> list[str]:
    problems: list[str] = []
    if not status_path.is_file():
        return [f"STATUS.md missing: {status_path}"]
    if not release_path.is_file():
        return [f"release.json missing: {release_path}; run "
                "release-check first"]
    try:
        report = json.loads(release_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"release.json unreadable: {exc}"]
    if not isinstance(report, dict) \
            or report.get("kind") != "uao_release_check":
        return ["release.json is not a uao_release_check report"]
    text = status_path.read_text(encoding="utf-8")
    match = re.search(
        re.escape(BEGIN) + r"(.*?)" + re.escape(END), text, re.DOTALL)
    if not match:
        return ["STATUS.md has no generated block; run "
                "scripts/gen-status.py --write"]
    block = match.group(1)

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
    expected_mutations = f"mutations={mutations}, survived={survived}"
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
    args = parser.parse_args(argv)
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
