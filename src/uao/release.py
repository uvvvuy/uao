"""One-command local release check for UAO (standard library only).

Runs the full unit suite, the golden/adversarial evaluation, the
local scale proof, the reference benchmark, the chaos/load suite,
and the gate report, then emits one Arabic summary + JSON report.
Everything is local and temporary-state only: no network, no real
provider, no distributed-production claim.  A failing stage fails
the whole check (exit non-zero via the CLI/script wrapper).
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .benchmark import run_benchmark
from .canonical import scrub_text, strict_json_loads
from .chaos import write_report_json
from .evaluation import run_evaluation
from .ops import gate_report
from .scale import run_scale_test

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _run_unit_tests() -> dict[str, Any]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT / "src")
    started = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
        cwd=PROJECT_ROOT, env=env, capture_output=True, text=True,
        timeout=3600,
    )
    elapsed = round((time.perf_counter() - started) * 1000, 1)
    output = (proc.stderr or "") + "\n" + (proc.stdout or "")
    tail = [scrub_text(line) for line in output.strip().splitlines()[-3:]]
    failures = [scrub_text(line) for line in output.splitlines()
                if line.startswith(("FAIL: ", "ERROR: "))][:50]
    count = None
    for line in (proc.stderr or "").splitlines():
        if line.startswith("Ran ") and " test" in line:
            try:
                count = int(line.split()[1])
            except (IndexError, ValueError):
                count = None
    return {
        "ok": proc.returncode == 0,
        "tests_run": count,
        "elapsed_ms": elapsed,
        "tail": tail,
        "failures": failures,
    }


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _audit_ok(value: Any, _depth: int = 0) -> bool:
    """Any audit_chain_valid present anywhere must be exactly True."""
    if _depth > 12:
        return False
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "audit_chain_valid" and item is not True:
                return False
            if not _audit_ok(item, _depth + 1):
                return False
    elif isinstance(value, (list, tuple)):
        return all(_audit_ok(item, _depth + 1) for item in value)
    return True


def _benchmark_ok(report: Any) -> bool:
    if not isinstance(report, dict) or report.get("ok") is not True:
        return False
    totals = report.get("totals")
    if not isinstance(totals, dict):
        return False
    runs, successes, failures = (
        totals.get("task_runs"), totals.get("successes"), totals.get("failures"))
    return bool(
        _is_count(runs) and _is_count(successes) and _is_count(failures)
        and runs > 0 and successes == runs and failures == 0
        and totals.get("audit_chain_valid") is True
    )


def _scale_ok(report: Any, *, agents: int | None = None,
              tools: int | None = None, tasks: int | None = None) -> bool:
    if not isinstance(report, dict):
        return False
    total = report.get("tasks")
    succeeded = report.get("tasks_succeeded")
    injected = report.get("injected_failures")
    failed = report.get("tasks_failed")
    if not all(_is_count(v) for v in (total, succeeded, injected, failed)):
        return False
    if total <= 0 or succeeded + injected != total or failed != injected:
        return False
    if tasks is not None and total != tasks:
        return False
    if agents is not None and not (
        _is_count(report.get("registered_agents"))
        and report["registered_agents"] >= agents
    ):
        return False
    if tools is not None and not (
        _is_count(report.get("registered_tools"))
        and report["registered_tools"] >= tools
    ):
        return False
    return report.get("audit_chain_valid") is True


def _gate_ok(report: Any, *, test_count: Any = None,
             benchmark: Any = None, scale: Any = None) -> bool:
    """Gate stage: every check must be an explicit pass.

    ``not_run``/``fail``/unknown statuses, a non-dict report, an empty
    check list, an unverified/absurd test count, or benchmark/scale
    evidence that does not itself validate (e.g. 0/0 benchmark, 0/500
    scale) all fail the stage -- ops.gate_report's own check statuses
    are not trusted blindly.
    """
    if not isinstance(report, dict):
        return False
    checks = report.get("checks")
    if not isinstance(checks, list) or not checks:
        return False
    for check in checks:
        if not isinstance(check, dict):
            return False
        # T8: sod_independence may be yellow (warn) in a declared
        # single_operator deployment; it is surfaced, never a
        # silent pass, and no other check may warn.
        if check.get("status") == "warn" and \
                check.get("name") == "sod_independence":
            continue
        # M-05 (0.10.12): vacuous checks on the labelled simulated
        # acceptance state are not_applicable, never pass; the
        # release stage accepts exactly those named checks in
        # that state (human_path_proven=false is declared), and
        # no other check may be not_applicable.
        if check.get("status") == "not_applicable" and \
                check.get("name") in {
                    "simulated_contamination", "wrapper_peercred",
                    "human_key_algs"}:
            continue
        if check.get("status") != "pass":
            return False
    names = {check.get("name") for check in checks}
    if "audit_chain" not in names:
        return False
    if not (_is_count(test_count) and test_count > 0):
        return False
    if benchmark is not None and not _benchmark_ok(benchmark):
        return False
    if scale is not None and not _scale_ok(scale):
        return False
    return _audit_ok(report)


def _report_ok(name: str, report: Any, **expected: Any) -> bool:
    """Fail-closed stage verdict.  Unknown stage / non-dict / missing or
    inconsistent evidence is a failure, never a pass."""
    if not isinstance(report, dict):
        return False
    if not _audit_ok(report):
        return False
    if name == "unit_tests":
        return bool(
            report.get("ok") is True
            and _is_count(report.get("tests_run"))
            and report["tests_run"] > 0
        )
    if name == "evaluation":
        summary = report.get("summary")
        if report.get("ok") is not True or not isinstance(summary, dict):
            return False
        total, passed = summary.get("total_cases"), summary.get("passed_cases")
        return bool(
            _is_count(total) and _is_count(passed) and total > 0
            and passed == total
            and summary.get("audit_chain_valid") is True
            and summary.get("undetected_hallucinations") == 0
        )
    if name == "scale":
        return _scale_ok(
            report, agents=expected.get("agents"),
            tools=expected.get("tools"), tasks=expected.get("tasks"),
        )
    if name == "benchmark":
        return _benchmark_ok(report)
    if name == "chaos_load":
        total, passed = report.get("total"), report.get("passed")
        scenarios = report.get("scenarios")
        return bool(
            report.get("ok") is True
            and _is_count(total) and _is_count(passed)
            and total > 0 and passed == total
            and isinstance(scenarios, list) and len(scenarios) == total
            and all(isinstance(sc, dict) and sc.get("passed") is True
                    and not sc.get("error") for sc in scenarios)
        )
    if name == "cluster":
        checks = report.get("checks")
        load_tasks, load_done = report.get("load_tasks"), report.get("load_completed")
        return bool(
            report.get("ok") is True
            and isinstance(checks, dict) and checks
            and all(value is True for value in checks.values())
            and _is_count(load_tasks) and _is_count(load_done)
            and load_tasks > 0 and load_done == load_tasks
        )
    if name == "gate_report":
        return _gate_ok(
            report, test_count=expected.get("test_count"),
            benchmark=expected.get("benchmark"), scale=expected.get("scale"),
        )
    if name == "hardening_gates":
        return bool(
            report.get("ok") is True
            and report.get("problems") == []
            and report.get("mutation_gate_ok") is True
        )
    return False  # unknown stage: never green by default


def _stage(name: str, fn: Any, **expected: Any) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        report = fn()
        ok = _report_ok(name, report, **expected)
        return {
            "name": name, "ok": ok,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
            "report": report,
        }
    except Exception as exc:  # a crashed stage is a failed release
        return {
            "name": name, "ok": False,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
            "error": scrub_text(f"{type(exc).__name__}: {exc}")[:500],
        }


# Volatile measurement fields (0.10.35 audit INFO-04): timings,
# latencies, throughput, memory, and observed maxima legitimately
# differ between two runs on the same tree, so they are
# canonicalised to null inside the digest.  Every verdict, count,
# fingerprint, and configuration field stays inside it.
_VOLATILE_KEY = re.compile(
    r"_ms(?:_|$)|_per_sec$|_mb$|_observed$")
# Per-run identifiers and digests of volatile sub-reports, nested
# timestamps, measurement-bearing prose, and snapshot counts that
# legitimately differ between runs on the same tree.
_VOLATILE_KEYS = {
    "generated_at", "run_id", "report_digest", "evidence_digests",
    "saturation_signal_ar", "active_components", "epoch",
    "used_seconds", "killed_node"}


def _digest_canonical(value: Any, key: str = "",
                      parent: str = "") -> Any:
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


def release_report_digest(report: dict[str, Any]) -> str:
    """Self-digest of a release report (L-04, 0.10.22).

    sha256 over the canonical JSON of the whole report except
    the ``digest`` field itself, ``generated_at``, and volatile
    measurement fields (timings/latencies/throughput/memory/
    observed maxima, canonicalised to null), so two runs on the
    same tree produce the same digest (0.10.35 audit INFO-04).
    release.json sits outside the tree fingerprint by
    construction, so before this a hand edit to any verdict or
    count in it was undetectable; now gen-status and
    check-status-truth recompute this digest and refuse a
    mismatch by name.  It is a tamper-evidence checksum, not a
    signature: whoever can rewrite the file can recompute it,
    which is why the tree fingerprint and the numbers are still
    cross-checked against the tree.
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


def release_report_digest_problem(
        report: Any) -> str | None:
    """Named problem if the self-digest is missing/wrong."""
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


def _version() -> str:
    # Single source of truth: uao.__version__ (pyproject is dynamic).
    from . import __version__

    return __version__


def tree_fingerprint(root: Path = PROJECT_ROOT) -> dict[str, Any]:
    """L-09: fingerprint of the tree this report describes.

    Hashes every file in the tree (the tracked set once pushed)
    except release.json itself and the generated block of
    STATUS.md, which is derived from release.json -- including
    either would make the fingerprint self-referential and flip
    on generation.  Ephemeral artefacts (.git, __pycache__, state
    databases and their sidecars) are excluded by name.  The same
    algorithm in scripts/check-status-truth.py verifies it, so a
    release.json from another tree fails the check instead of
    silently describing this one.
    """
    import hashlib
    import re as _re

    excluded_dirs = {".git", "__pycache__", ".pytest_cache"}
    excluded_suffixes = (".pyc", ".db", ".db-wal", ".db-shm",
                         ".db-journal", ".db.lock")
    entries: list[tuple[str, str]] = []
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
            text = _re.sub(
                r"<!-- GENERATED:BEGIN -->.*?<!-- GENERATED:END -->",
                "<!-- GENERATED -->", text, flags=_re.DOTALL)
            data = text.encode("utf-8")
        entries.append(
            (rel.as_posix(), hashlib.sha256(data).hexdigest()))
    hasher = hashlib.sha256()
    for rel, file_hash in entries:
        hasher.update(f"{rel}\0{file_hash}\n".encode("utf-8"))
    return {
        "algorithm": "sha256 over sorted (path, sha256(file)) "
                     "excluding release.json and the STATUS.md "
                     "generated block",
        "files": len(entries),
        "sha256": "sha256:" + hasher.hexdigest(),
    }


def run_release_check(
    *,
    scale_agents: int = 1000,
    scale_tools: int = 1000,
    scale_tasks: int = 500,
    benchmark_iterations: int = 20,
    run_tests: bool = True,
) -> dict[str, Any]:
    """Run every local release gate; return the combined report."""
    __version__ = _version()

    for label, value in (("scale_agents", scale_agents),
                         ("scale_tools", scale_tools),
                         ("scale_tasks", scale_tasks),
                         ("benchmark_iterations", benchmark_iterations)):
        if not _is_count(value) or value <= 0:
            raise ValueError(f"{label} must be a positive integer")

    stages: list[dict[str, Any]] = []
    if run_tests:
        stages.append(_stage("unit_tests", _run_unit_tests))
    else:
        # Skipping tests can never produce a green release: the stage is
        # present, explicitly not_run, and fails the whole check.
        stages.append({
            "name": "unit_tests", "ok": False, "status": "not_run",
            "elapsed_ms": 0.0,
            "report": {"ok": False, "tests_run": None,
                       "skipped": True},
            "error": "unit tests skipped (--skip-tests); release cannot pass",
        })

    evaluation = _stage("evaluation", lambda: _evaluation_summary())
    stages.append(evaluation)
    scale = _stage(
        "scale",
        lambda: run_scale_test(
            agents=scale_agents, tools=scale_tools, tasks=scale_tasks),
        agents=scale_agents, tools=scale_tools, tasks=scale_tasks,
    )
    stages.append(scale)
    benchmark = _stage(
        "benchmark", lambda: run_benchmark(benchmark_iterations))
    stages.append(benchmark)

    def _chaos() -> dict[str, Any]:
        from .chaos import run_chaos_suite

        return run_chaos_suite()

    stages.append(_stage("chaos_load", _chaos))

    def _cluster() -> dict[str, Any]:
        from .cluster import run_cluster_test

        return run_cluster_test(tasks=24, nodes=3)

    stages.append(_stage("cluster", _cluster))

    test_count = None
    if stages and stages[0]["name"] == "unit_tests":
        test_count = (stages[0].get("report") or {}).get("tests_run")

    def _gate() -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="uao-release-") as tmp:
            state = str(Path(tmp) / "state.db")
            from .scenarios import run_acceptance

            acceptance = run_acceptance(state)
            return gate_report(
                state_path=state, test_count=test_count,
                benchmark=benchmark.get("report"),
                scale=scale.get("report"), acceptance=acceptance,
            )

    stages.append(_stage(
        "gate_report", _gate, test_count=test_count,
        benchmark=benchmark.get("report"), scale=scale.get("report"),
    ))
    stages.append(_stage("hardening_gates", _hardening_gates))

    ok = bool(stages) and all(stage["ok"] is True for stage in stages)
    sod_independence = None
    for stage in stages:
        if stage.get("name") == "gate_report":
            sod_independence = (
                stage.get("report") or {}).get("sod_independence")
    # T7/T10/U4 declared trust facts (generated into STATUS.md):
    # humans Ed25519 outside the machine; kernel trusted for
    # execution.  Approval independence is
    # graded per installation (simulated | single_operator |
    # quorum_declared | quorum_os_separated; never a bare quorum
    # label).  The value below is the actual grade of the
    # acceptance state this check ran, read from the gate
    # report's state summary -- not a claim about any real
    # installation, whose grade its own status/gate report.
    gate_state = {}
    for stage in stages:
        if stage.get("name") == "gate_report":
            gate_state = (
                (stage.get("report") or {}).get("health") or {}
            ).get("state") or {}
    approval_independence = (
        gate_state.get("approval_independence") or "not_run")
    wrappers_without_peercred = list(
        gate_state.get("wrappers_without_peercred") or [])
    # Round 5 P6: owner-key custody and live approval documents
    # of the acceptance state, generated into STATUS.
    owner_key_in_process = bool(
        gate_state.get("owner_key_in_process"))
    plan_approvals_active = gate_state.get("plan_approvals_active")
    # Round 6 Q8: declared STOPs and revoked documents of the
    # acceptance state, generated into STATUS -- never silent.
    plan_approvals_revoked = gate_state.get(
        "plan_approvals_revoked")
    hmac_only_purposes = list(
        gate_state.get("hmac_only_purposes") or [])
    authority_fields_unattacked = gate_state.get(
        "authority_fields_unattacked")
    authority_fields_unattacked_names = list(
        gate_state.get("authority_fields_unattacked_names")
        or [])
    # Q4: trust_model computed from the gate state's effective
    # humans, never a constant; green only all-Ed25519.
    from .trust_model import compute_trust_model
    _trust = compute_trust_model(
        gate_state.get("human_key_algs") or {})
    from datetime import datetime, timezone

    report = {
        "kind": "uao_release_check",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "version": __version__,
        # N-01 (0.10.22): a green verdict is only reproducible
        # with the interpreter that produced it -- CPython
        # patch releases changed ipaddress classification and
        # turned this check red elsewhere.  Recorded inside
        # the self-digest, so it cannot be edited silently.
        "runtime": {
            "python_implementation": platform.python_implementation(),
            "python_version": platform.python_version(),
            "python_version_info": list(sys.version_info[:3]),
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "ok": ok,
        "passed": ok,
        "verdict": "pass" if ok else "fail",
        "tests_skipped": not run_tests,
        "sod_independence": sod_independence,
        "trust_model": _trust["trust_model"],
        "trust_model_detail": _trust["trust_model_detail"]
        + " Computed from the acceptance state's effective "
          "humans; each installation's own status/gate report "
          "its computed value.",
        "trust_model_color": _trust["trust_model_color"],
        "hmac_humans": _trust["hmac_humans"],
        "ed25519_humans": _trust["ed25519_humans"],
        "human_key_algs": gate_state.get("human_key_algs") or {},
        "approval_independence": approval_independence,
        "approval_independence_detail": (
            "actual grade of the acceptance state in this check; "
            "per installation the grade is simulated, "
            "single_operator, quorum_declared (one-ritual quorum, "
            "yellow sod_independence), or quorum_os_separated "
            "(founding OS uids proven distinct)"),
        "wrappers_without_peercred": wrappers_without_peercred,
        "owner_key_in_process": owner_key_in_process,
        "plan_approvals_active": plan_approvals_active,
        "plan_approvals_revoked": plan_approvals_revoked,
        "hmac_only_purposes": hmac_only_purposes,
        "authority_fields_unattacked":
            authority_fields_unattacked,
        "authority_fields_unattacked_names":
            authority_fields_unattacked_names,
        "scope": "local-single-host",
        "scope_ar": (
            "فحص إصدار محلي على مضيف واحد: اختبارات وتقييم وحجم وفوضى وعنقود "
            "وبوابة. ليس إنتاجًا موزعًا ولا يغلق S0-013 ولا بوابات "
            "الإنتاج؛ المزود الحقيقي وKMS/HSM وIdP وعزل الحاويات "
            "والتوزيع عبر أجهزة ما تزال خارج هذا الإصدار. "
            "بوابة هذا الفحص تعمل على حالة قبول محاكاة موسومة "
            "(gate_state_classification=simulated) ولا تثبت مسار "
            "الموافقات البشرية الحقيقي (human_path_proven=false)؛ "
            "ذلك يثبته gate-report على حالة غير محاكاة ببشر "
            "Ed25519 في التثبيت نفسه."
        ),
        # M-05: declared, not implied -- the gate state here is
        # simulated with zero effective humans, so trust_model
        # above is the computed yellow value for that state, and
        # no human approval path is proven by this check.
        "gate_state_classification": gate_state.get(
            "state_classification"),
        "human_path_proven": False,
        "tree_fingerprint": tree_fingerprint(),
        "stages": stages,
    }
    # L-04: stamp the self-digest last, over everything above
    # except generated_at (see release_report_digest).
    report["digest"] = release_report_digest(report)
    return report


def _hardening_gates() -> dict[str, Any]:
    """P12 release gates: no expectedFailure left, mutation gate green,
    kernel.lock intact, claims have evidence, no in-process kernel."""
    import hashlib

    problems: list[str] = []
    # Q6/R10: no bypass keys in production, in env or in source text.
    # Name assembled so the bypass variable itself never appears in
    # src text (rg-clean gate, Q6); the check is over the environment.
    for var in ("UAO_TEST_" + "ONLY", "UAO_IN_PROCESS_KERNEL"):
        if var in os.environ:
            problems.append(f"{var} is refused in release-check")
    for path in sorted((PROJECT_ROOT / "src").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        _pat = "os.environ.get(" + chr(34) + "UAO_TEST"
        _pat2 = "os.environ.get(" + chr(39) + "UAO_TEST"
        if _pat in text or _pat2 in text:
            problems.append(
                f"bypass env read in {path.relative_to(PROJECT_ROOT)}")
    adversarial = PROJECT_ROOT / "tests" / "adversarial"
    for path in sorted(adversarial.glob("test_*.py")):
        if "expectedFailure" in path.read_text():
            problems.append(f"expectedFailure remains in {path.name}")
    lock_path = PROJECT_ROOT / "src" / "uao" / "kernel" / "kernel.lock"
    try:
        lock = strict_json_loads(lock_path.read_text())
        for rel, expected in lock.get("files", {}).items():
            actual = hashlib.sha256((PROJECT_ROOT / rel).read_bytes()).hexdigest()
            if actual != expected:
                problems.append(f"kernel file changed without ABI bump: {rel}")
    except Exception as exc:
        problems.append(f"kernel.lock unreadable: {type(exc).__name__}")
    claims_path = PROJECT_ROOT / "docs" / "claims.json"
    try:
        claims = strict_json_loads(claims_path.read_text())
        items = claims.get("claims", claims) if isinstance(claims, dict) else claims
        for claim in items:
            if not claim.get("evidence_tests"):
                problems.append(f"claim without evidence: {claim.get('id')}")
    except Exception as exc:
        problems.append(f"claims.json unreadable: {type(exc).__name__}")
    mutation_ok = False
    mutations_count = None
    mutations_survived = None
    mutation_survivors: list[str] = []
    # Q7 permanent rule: at least 23 mutations, and every security
    # raise site is accounted for.  A new security raise above the
    # recorded baseline fails release-check until a mutation guards
    # the new check (and the baseline is raised in the same change)
    # or a justified exception {file, max_raises, reason_ar} is
    # recorded.  M-04 (audit on 0.10.11): the counted types now
    # include SecretError/AuthorizationError/IsolationError/
    # SignatureError -- the vault MAC check raised SecretError,
    # which the old four-type count never saw, so it had neither
    # a guarding test nor a mutation while the docs claimed every
    # new security check was refused without one.  The baseline is
    # exact: a stale (too-high) baseline also fails, so it cannot
    # silently absorb a future unguarded raise.  Scope limit,
    # declared: this counts raise sites of the named types in
    # src/uao; it does not prove every security check has a
    # mutation, only that a new named-type raise cannot land
    # unaccounted.
    try:
        mutation_data = strict_json_loads(
            (PROJECT_ROOT / "tests" / "mutations.json").read_text(
                encoding="utf-8"))
        entries = mutation_data.get("mutations", [])
        if len(entries) < 23:
            problems.append(
                f"mutation gate has {len(entries)} mutations; Q7 "
                "requires at least 23")
        baseline = mutation_data.get("security_raise_baseline", {})
        exceptions = {
            str(item.get("file")): item
            for item in mutation_data.get("security_raise_exceptions", [])
            if isinstance(item, dict) and item.get("reason_ar")
        }
        import re as _re

        raise_re = _re.compile(
            r"raise (?:PolicyDenied|ApprovalError|IdentityError|"
            r"StorageError|SecretError|AuthorizationError|"
            r"IsolationError|SignatureError)\b")
        for path in sorted((PROJECT_ROOT / "src" / "uao").rglob("*.py")):
            rel = str(path.relative_to(PROJECT_ROOT))
            count = len(raise_re.findall(path.read_text(encoding="utf-8")))
            allowed = baseline.get(rel, 0)
            exception = exceptions.get(rel)
            if exception is not None and isinstance(
                    exception.get("max_raises"), int):
                allowed = max(allowed, exception["max_raises"])
            if count > allowed:
                problems.append(
                    f"new security raise(s) in {rel}: {count} > "
                    f"baseline {allowed}; add a guarding mutation in "
                    "tests/mutations.json (and raise the baseline in "
                    "the same change) or a justified exception")
            elif count < baseline.get(rel, 0) and exception is None:
                problems.append(
                    f"stale security-raise baseline in {rel}: "
                    f"{count} < baseline {baseline.get(rel, 0)}; "
                    "lower the baseline in tests/mutations.json so "
                    "it cannot absorb a future unguarded raise")
    except Exception as exc:
        problems.append(f"mutations.json unreadable: {type(exc).__name__}")
    gate = PROJECT_ROOT / "scripts" / "mutation-gate.py"
    if gate.exists():
        proc = subprocess.run(
            [sys.executable, str(gate)], cwd=PROJECT_ROOT,
            capture_output=True, text=True, timeout=3600,
        )
        mutation_ok = proc.returncode == 0
        for line in (getattr(proc, "stdout", None) or "").splitlines():
            if line.startswith(("SURVIVED", "ERROR", "CLEAN-CHECK")):
                mutation_survivors.append(scrub_text(line)[:300])
            if line.startswith("mutations:"):
                # "mutations: N, survived: M"
                try:
                    mutations_count = int(
                        line.split("mutations:")[1].split(",")[0])
                    mutations_survived = int(
                        line.split("survived:")[1].split()[0].strip("()"))
                except (IndexError, ValueError):  # silent-ok: named best-effort path; failure is judged elsewhere
                    pass
        if not mutation_ok:
            problems.append(
                "mutation gate failed or a mutant survived: "
                + "; ".join(mutation_survivors[:20]))
    else:
        problems.append("mutation gate script missing")
    return {"ok": not problems, "problems": problems,
            "mutation_gate_ok": mutation_ok,
            "mutations": mutations_count,
            "mutations_survived": mutations_survived,
            "mutation_survivors": mutation_survivors}


def _evaluation_summary() -> dict[str, Any]:
    report = run_evaluation()
    summary = report.get("summary") if isinstance(report, dict) else None
    if not isinstance(summary, dict):
        return {"ok": False, "summary": {}}
    total, passed = summary.get("total_cases"), summary.get("passed_cases")
    return {
        "ok": bool(
            isinstance(report, dict) and report.get("passed") is True
            and _is_count(total) and _is_count(passed)
            and total > 0 and passed == total
            and summary.get("audit_chain_valid") is True
            and summary.get("undetected_hallucinations") == 0
        ),
        "summary": summary,
    }


def format_release_ar(report: dict[str, Any]) -> str:
    lines = [
        f"فحص إصدار UAO {report['version']} المحلي: "
        + ("ناجح ✓" if report["ok"] else "فاشل ✗"),
        report["scope_ar"],
    ]
    names_ar = {
        "unit_tests": "الاختبارات الآلية",
        "evaluation": "التقييم الذهبي/العدائي",
        "scale": "إثبات الحجم المحلي",
        "benchmark": "القياس المرجعي",
        "chaos_load": "الفوضى والحمل",
        "cluster": "عنقود متعدد العقد محلي",
        "gate_report": "تقرير البوابة",
        "hardening_gates": "بوابات التصليب (طفرات/نواة/ادعاءات)",
    }
    for stage in report["stages"]:
        mark = "✓" if stage["ok"] else "✗"
        detail = ""
        rep = stage.get("report") or {}
        if stage["name"] == "unit_tests":
            detail = f" ({rep.get('tests_run')} اختبارًا)"
        elif stage["name"] == "evaluation":
            s = rep.get("summary", {})
            detail = f" ({s.get('passed_cases')}/{s.get('total_cases')} حالة)"
        elif stage["name"] == "scale":
            detail = (
                f" ({rep.get('registered_components')} مكوّنًا، "
                f"{rep.get('tasks_succeeded')}/{rep.get('tasks')} مهمة)"
            )
        elif stage["name"] == "cluster":
            detail = (
                f" ({rep.get('load_completed')}/{rep.get('load_tasks')} مهمة، "
                f"p95={rep.get('latency_ms', {}).get('p95')}ms)"
            )
        elif stage["name"] == "hardening_gates":
            detail = (
                f" (mutations={rep.get('mutations')}, "
                f"survived={rep.get('mutations_survived')} — على "
                "قائمة طفرات مختارة، كل طفرة ضد اختبارها القاتل "
                "المسمّى فقط؛ لا يقيس طفرات خارج القائمة)"
            )
        elif stage["name"] == "chaos_load":
            detail = (
                f" ({rep.get('passed')}/{rep.get('total')} سيناريو)"
                if rep.get("total") is not None else ""
            )
        elif "error" in stage:
            detail = f" ({stage['error']})"
        lines.append(
            f"- {mark} {names_ar.get(stage['name'], stage['name'])}{detail}"
            f" — {stage['elapsed_ms']}ms"
        )
    if report.get("trust_model"):
        _color = report.get("trust_model_color")
        lines.append(
            f"- {'أصفر ' if _color == 'yellow' else ''}"
            f"trust_model: {report['trust_model']} "
            f"(hmac_humans={report.get('hmac_humans')}, "
            f"ed25519_humans={report.get('ed25519_humans')}; "
            "محسوب من البشر الفعّالين، أخضر فقط إن كانوا "
            "كلهم Ed25519)")
    if report.get("approval_independence"):
        lines.append(
            "- approval_independence: "
            f"{report['approval_independence']} "
            "(درجة حالة القبول في هذا الفحص؛ لكل تثبيت درجته: "
            "simulated أو single_operator أو quorum_declared أو "
            "quorum_os_separated)")
    if report.get("wrappers_without_peercred"):
        lines.append(
            "- أصفر wrappers_without_peercred: "
            + ", ".join(report["wrappers_without_peercred"])
            + " (بلا طبقة SO_PEERCRED)")
    if report.get("owner_key_in_process"):
        lines.append(
            "- أصفر owner_key_in_process: true — مفتاح المالك "
            "داخل عملية آلية؛ كل ما تصدره هذه العملية يعادل "
            "توقيع المالك")
    else:
        lines.append("- owner_key_in_process: false")
    lines.append(
        "- plan_approvals_active: "
        + str(report.get("plan_approvals_active")))
    lines.append(
        "- plan_approvals_revoked: "
        + str(report.get("plan_approvals_revoked")))
    lines.append(
        "- human_key_algs: "
        + str(report.get("human_key_algs") or {}))
    if report.get("hmac_only_purposes"):
        lines.append(
            "- أصفر STOP hmac_only_purposes: "
            + ", ".join(report["hmac_only_purposes"])
            + " (غرض بشري بقي HMAC بتصميمه ومعلن، لا استثناء "
              "صامت)")
    else:
        lines.append("- hmac_only_purposes: none")
    lines.append(
        "- authority_fields_unattacked: "
        + str(report.get("authority_fields_unattacked")))
    runtime = report.get("runtime") or {}
    if runtime.get("python_version"):
        lines.append(
            "- runtime: "
            + str(runtime.get("python_implementation", "Python"))
            + " " + str(runtime["python_version"])
            + " على " + str(runtime.get("platform", ""))
            + " (المفسّر والمنصة اللذان أنتجا هذا الحكم؛ "
              "الأخضر يُعاد إنتاجه عليهما)")
    if report.get("digest"):
        lines.append(
            "- release_digest: " + str(report["digest"])
            + " (بصمة ذاتية على محتوى التقرير القانوني باستثناء "
              "digest وgenerated_at وحقول القياس المتقلبة؛ عبث يدوي بـrelease.json "
              "يفشل التحقق بالاسم، وليست توقيعًا)")
    sod = report.get("sod_independence") or {}
    if sod.get("status") == "warn":
        lines.append(
            "- أصفر sod_independence: "
            + str(sod.get("detail", "")))
    elif sod:
        lines.append(
            f"- sod_independence: {sod.get('status')} "
            f"({sod.get('detail', '')})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="uao-release-check")
    parser.add_argument("--json", action="store_true", help="إخراج JSON كامل")
    parser.add_argument("--out", help="حفظ تقرير JSON في هذا المسار")
    parser.add_argument("--skip-tests", action="store_true",
                        help="تخطي الاختبارات (للتطوير فقط؛ النتيجة لن تكون ناجحة أبدًا)")
    args = parser.parse_args(argv)
    try:
        report = run_release_check(run_tests=not args.skip_tests)
        if args.out:
            write_report_json(args.out, report)
    except Exception as exc:
        print(json.dumps(
            {"ok": False,
             "error": scrub_text(f"{type(exc).__name__}: {exc}")[:500],
             "message_ar": "فشل فحص الإصدار؛ لا نتيجة خضراء"},
            ensure_ascii=False))
        return 1
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_release_ar(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
