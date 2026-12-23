"""Local reference-task benchmark for the UAO walking skeleton.

This harness measures a small, fixed set of representative tasks through the
existing demo system, tool gateway, contract validator, and (by default) a
temporary durable SQLite state.  It is a preliminary local measurement only:

* it is not an independent S0-013 gate report and does not close S0-013;
* it proves nothing about scale (100 / 500 / 1000+ agents or tools);
* "cost" here means local resource indicators only (time, gateway attempts,
  audit events, database bytes).  No money and no provider cost is measured
  or claimed.

Standard library only.  Nothing here reaches the network, executes inbox
code, or bypasses the gateway: every tool effect goes through
``ToolGateway.execute`` exactly as in the demo.
"""

from __future__ import annotations

import math
import platform
import statistics
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .canonical import redact, scrub_text
from .demo import DemoAgent, DemoSystem, build_demo_system
from .errors import PolicyDenied, ValidationError
from .inbox import load_manifest, validate_manifest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DATA = Path(__file__).resolve().parent / "data"
EXAMPLE_MANIFEST = (
    PROJECT_ROOT / "capabilities" / "inbox" / "example-text-normalizer.yaml"
    if (PROJECT_ROOT / "capabilities").is_dir()
    else _DATA / "inbox" / "example-text-normalizer.yaml"
)
VALID_CONTRACT_EXAMPLES = (
    PROJECT_ROOT / "examples" / "contracts" / "valid.json"
    if (PROJECT_ROOT / "examples").is_dir()
    else _DATA / "examples" / "valid.json"
)

# The demo grants allow 200 read calls and 200 write calls.  One benchmark
# iteration uses 1 read + 2 writes (write + rollback), so 50 iterations stay
# comfortably inside a fresh grant budget without widening any permission.
MAX_ITERATIONS = 50
DEFAULT_ITERATIONS = 20


@dataclass(frozen=True)
class ReferenceTask:
    id: str
    title_ar: str
    description_ar: str
    expected: str


REFERENCE_TASKS: tuple[ReferenceTask, ...] = (
    ReferenceTask(
        id="gateway_read",
        title_ar="قراءة عبر البوابة",
        description_ar="قراءة ملاحظة موجودة عبر بوابة الأدوات بتفويض قراءة فقط.",
        expected="succeeded",
    ),
    ReferenceTask(
        id="approved_reversible_write",
        title_ar="كتابة قابلة للتراجع بموافقة",
        description_ar="كتابة ملاحظة بعد موافقة محاكاة محلية (simulated approver داخل demo، ليست موافقة بشرية) مرتبطة بالطلب، ثم التراجع عنها عبر البوابة.",
        expected="succeeded_and_rolled_back",
    ),
    ReferenceTask(
        id="replay_no_duplicate_effect",
        title_ar="إعادة الطلب نفسه دون أثر مكرر",
        description_ar="إعادة طلب الكتابة نفسه بمفتاح منع التكرار نفسه؛ يجب أن تعود النتيجة المسجلة دون إنشاء ملاحظة جديدة.",
        expected="replayed_without_duplicate_effect",
    ),
    ReferenceTask(
        id="policy_denial",
        title_ar="رفض سياسة وتفويض",
        description_ar="محاولة كتابة بسياق وتفويض قراءة فقط؛ يجب أن ترفضها السياسة دون أي أثر.",
        expected="denied_by_policy",
    ),
    ReferenceTask(
        id="contract_and_inbox_validation",
        title_ar="تحقق عقد وبيان inbox ثابت",
        description_ar="التحقق من أمثلة العقود الثلاثة عشر ومن بيان قدرة inbox دون تنفيذ أي كود وارد.",
        expected="all_contracts_valid",
    ),
)


def percentile(values: list[float], percent: float) -> float:
    """Nearest-rank percentile; deterministic and easy to audit by hand."""

    if not values:
        raise ValidationError("percentile requires at least one value")
    if not 0 < percent <= 100:
        raise ValidationError("percent must be in (0, 100]")
    ordered = sorted(values)
    rank = max(1, math.ceil(percent / 100 * len(ordered)))
    return ordered[rank - 1]


def _duration_summary(values: list[float]) -> dict[str, float]:
    return {
        "mean": round(statistics.fmean(values), 4),
        "p50": round(percentile(values, 50), 4),
        "p95": round(percentile(values, 95), 4),
        "max": round(max(values), 4),
        "min": round(min(values), 4),
    }


@dataclass
class _TaskAccumulator:
    task: ReferenceTask
    durations_ms: list[float] = field(default_factory=list)
    successes: int = 0
    failures: int = 0
    attempts: int = 0
    audit_events: int = 0
    errors: list[str] = field(default_factory=list)

    def record(
        self,
        *,
        duration_ms: float,
        success: bool,
        attempts_delta: int,
        audit_delta: int,
        error: str | None = None,
    ) -> None:
        self.durations_ms.append(duration_ms)
        self.attempts += attempts_delta
        self.audit_events += audit_delta
        if success:
            self.successes += 1
        else:
            self.failures += 1
            if error and len(self.errors) < 5:
                # Errors may embed handler/provider text; never store raw.
                self.errors.append(scrub_text(str(error))[:500])

    def summary(self) -> dict[str, Any]:
        runs = self.successes + self.failures
        return {
            "title_ar": self.task.title_ar,
            "description_ar": self.task.description_ar,
            "expected": self.task.expected,
            "runs": runs,
            "successes": self.successes,
            "failures": self.failures,
            "success_rate": round(self.successes / runs, 6) if runs else 0.0,
            "duration_ms": _duration_summary(self.durations_ms),
            "gateway_attempts": {
                "total": self.attempts,
                "mean_per_run": round(self.attempts / runs, 6) if runs else 0.0,
            },
            "audit_events": {
                "total": self.audit_events,
                "mean_per_run": round(self.audit_events / runs, 6) if runs else 0.0,
            },
            "errors": list(self.errors),
        }


class _ReferenceRunner:
    """Runs the fixed tasks against one demo system, iteration by iteration."""

    def __init__(self, system: DemoSystem, run_id: str) -> None:
        self.system = system
        self.agent = DemoAgent(system)
        self.run_id = run_id
        self._write_key = ""
        self._write_text = ""
        self._write_attempt_id = ""
        self._write_note_id = ""
        # Contract fixtures are loaded once during setup so the timed task
        # measures validation, not fixture file reads.  The manifest itself
        # is re-read and fully revalidated on every iteration.
        import json

        from .schema_validation import load_contract_schemas

        self._schemas = load_contract_schemas()
        self._valid_examples: dict[str, Any] = json.loads(
            VALID_CONTRACT_EXAMPLES.read_text(encoding="utf-8")
        )

    # -- individual tasks; each returns (success, error) -----------------
    def gateway_read(self, iteration: int) -> tuple[bool, str | None]:
        s = self.system
        result = s.gateway.execute(
            actor=s.agent,
            context=s.read_shell.context,
            grant=s.read_grant,
            component_id="uao.notes-reader",
            operation_id="read_note",
            arguments={"note_id": "welcome"},
            resource="notes/welcome",
            idempotency_key=f"bench-{self.run_id}-read-{iteration}",
        )
        ok = (
            result.status == "succeeded"
            and not result.replayed
            and result.result.get("note_id") == "welcome"
        )
        return ok, None if ok else scrub_text(f"unexpected read result: {result!r}")[:500]

    def approved_reversible_write(self, iteration: int) -> tuple[bool, str | None]:
        s = self.system
        self._write_key = f"bench-{self.run_id}-write-{iteration}"
        self._write_text = f"Benchmark note {iteration} (rolled back immediately)."
        written = self.agent.write_note(self._write_text, idempotency_key=self._write_key)
        self._write_attempt_id = written.attempt_id
        self._write_note_id = str(written.result.get("note_id", ""))
        if written.status != "succeeded" or written.replayed or not self._write_note_id:
            return False, scrub_text(f"unexpected write result: {written!r}")[:500]
        if self._write_note_id not in s.store.notes:
            return False, "written note is missing from the note store"

        # Roll the write back through the gateway, with its own approval.
        arguments = {"note_id": self._write_note_id}
        resource = f"notes/{self._write_note_id}"
        component = s.registry.get("uao.notes-writer")
        assert component is not None
        rollback_key = f"bench-{self.run_id}-rollback-{iteration}"
        action_digest = s.gateway.action_digest_for(
            actor=s.agent,
            context=s.write_shell.context,
            component_id="uao.notes-writer",
            operation_id="rollback_note",
            resource=resource,
            arguments=arguments,
            idempotency_key=rollback_key,
        )
        approval = s.approvals.request(
            action_digest=action_digest,
            requested_by=s.agent.id,
            summary=f"[simulated approval] Roll back benchmark note {self._write_note_id}",
        )
        s.approvals.approve(approval.id, approver=s.approver)
        rolled = s.gateway.execute(
            actor=s.agent,
            context=s.write_shell.context,
            grant=s.write_grant,
            component_id="uao.notes-writer",
            operation_id="rollback_note",
            arguments=arguments,
            resource=resource,
            idempotency_key=rollback_key,
            approval_id=approval.id,
        )
        ok = (
            rolled.status == "succeeded"
            and rolled.result.get("rolled_back") is True
            and self._write_note_id not in s.store.notes
        )
        return ok, None if ok else scrub_text(f"rollback did not remove the note: {rolled!r}")[:500]

    def replay_no_duplicate_effect(self, iteration: int) -> tuple[bool, str | None]:
        s = self.system
        notes_before = dict(s.store.notes)
        replay = self.agent.write_note(self._write_text, idempotency_key=self._write_key)
        ok = (
            replay.replayed
            and replay.attempt_id == self._write_attempt_id
            and replay.result.get("note_id") == self._write_note_id
            and s.store.notes == notes_before
            and self._write_note_id not in s.store.notes
        )
        return ok, None if ok else scrub_text(f"replay duplicated or changed the effect: {replay!r}")[:500]

    def policy_denial(self, iteration: int) -> tuple[bool, str | None]:
        s = self.system
        notes_before = dict(s.store.notes)
        key = f"bench-{self.run_id}-denied-{iteration}"
        try:
            s.gateway.execute(
                actor=s.agent,
                context=s.read_shell.context,
                grant=s.read_grant,
                component_id="uao.notes-writer",
                operation_id="write_note",
                arguments={"text": "must never be written"},
                resource="notes/new",
                idempotency_key=key,
            )
        except PolicyDenied:
            attempt_created = s.gateway.has_attempt(
                actor_id=s.agent.id,
                operation_key="uao.notes-writer:write_note",
                idempotency_key=key,
            )
            ok = not attempt_created and s.store.notes == notes_before
            return ok, None if ok else "denied request still created an attempt or a note"
        return False, "write under a read-only context/grant was not denied"

    def contract_and_inbox_validation(self, iteration: int) -> tuple[bool, str | None]:
        from .schema_validation import schema_errors

        problems: list[str] = []
        if set(self._valid_examples) != set(self._schemas):
            problems.append("valid examples do not cover exactly the loaded contracts")
        for name, schema in sorted(self._schemas.items()):
            errors = schema_errors(self._valid_examples.get(name), schema)
            if errors:
                problems.append(f"{name}: {'; '.join(errors)}")
        manifest_errors = validate_manifest(load_manifest(EXAMPLE_MANIFEST))
        if manifest_errors:
            problems.append(f"example manifest: {'; '.join(manifest_errors)}")
        return not problems, "; ".join(problems) if problems else None


def _database_size_bytes(state_path: Path) -> int:
    """Durable bytes: main file + WAL.  The -shm index is not durable data."""

    total = 0
    for suffix in ("", "-wal"):
        candidate = Path(str(state_path) + suffix)
        if candidate.is_file():
            total += candidate.stat().st_size
    return total


def run_benchmark(
    iterations: int = DEFAULT_ITERATIONS,
    *,
    state_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run the reference tasks and return a machine-readable report dict.

    By default the durable state is a temporary SQLite database that is
    deleted afterwards; pass ``state_path`` to keep the state at a chosen
    path (an existing database is reused, and totals are reported as deltas
    from the state found after setup).
    """

    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise ValidationError("عدد التكرارات iterations يجب أن يكون عددًا صحيحًا")
    if not 1 <= iterations <= MAX_ITERATIONS:
        raise ValidationError(
            f"عدد التكرارات iterations يجب أن يكون بين 1 و{MAX_ITERATIONS} "
            "حتى يبقى القياس داخل ميزانية التفويض التجريبية دون توسيع أي صلاحية"
        )

    run_id = uuid.uuid4().hex[:12]
    temporary: tempfile.TemporaryDirectory[str] | None = None
    if state_path is None:
        temporary = tempfile.TemporaryDirectory(prefix="uao-benchmark-")
        effective_state = Path(temporary.name) / "state.db"
        state_mode = "temporary_sqlite"
    else:
        effective_state = Path(state_path).expanduser()
        state_mode = "explicit_sqlite"

    accumulators = {task.id: _TaskAccumulator(task) for task in REFERENCE_TASKS}
    system: DemoSystem | None = None
    try:
        setup_started = time.perf_counter()
        system = build_demo_system(effective_state)
        runner = _ReferenceRunner(system, run_id)
        setup_ms = (time.perf_counter() - setup_started) * 1000

        baseline_attempts = len(system.gateway.attempts)
        baseline_audit = len(system.audit.events)
        # Measure both ends the same way: WAL folded into the main file,
        # otherwise open-WAL bytes would fake a negative "growth".
        assert system.state_store is not None
        system.state_store.checkpoint()
        baseline_db_bytes = _database_size_bytes(effective_state)

        task_methods: dict[str, Callable[[int], tuple[bool, str | None]]] = {
            "gateway_read": runner.gateway_read,
            "approved_reversible_write": runner.approved_reversible_write,
            "replay_no_duplicate_effect": runner.replay_no_duplicate_effect,
            "policy_denial": runner.policy_denial,
            "contract_and_inbox_validation": runner.contract_and_inbox_validation,
        }

        wall_started = time.perf_counter()
        for iteration in range(1, iterations + 1):
            for task in REFERENCE_TASKS:
                attempts_before = len(system.gateway.attempts)
                audit_before = len(system.audit.events)
                started = time.perf_counter()
                try:
                    success, error = task_methods[task.id](iteration)
                except Exception as exc:  # a failed task is data, not a crash
                    success, error = False, scrub_text(f"{type(exc).__name__}: {exc}")[:500]
                duration_ms = (time.perf_counter() - started) * 1000
                accumulators[task.id].record(
                    duration_ms=duration_ms,
                    success=success,
                    attempts_delta=len(system.gateway.attempts) - attempts_before,
                    audit_delta=len(system.audit.events) - audit_before,
                    error=error,
                )
        wall_ms = (time.perf_counter() - wall_started) * 1000

        audit_chain_valid = system.audit.verify()
        total_attempts = len(system.gateway.attempts) - baseline_attempts
        total_audit = len(system.audit.events) - baseline_audit
        notes_remaining = len(system.store.notes)
        system.state_store.checkpoint()
        system.close()
        system = None
        final_db_bytes = _database_size_bytes(effective_state)
    finally:
        if system is not None:
            system.close()
        if temporary is not None:
            temporary.cleanup()

    task_summaries = {task_id: acc.summary() for task_id, acc in accumulators.items()}
    total_runs = sum(item["runs"] for item in task_summaries.values())
    total_successes = sum(item["successes"] for item in task_summaries.values())
    db_growth = final_db_bytes - baseline_db_bytes
    # Fail closed: a corrupt audit chain fails the benchmark even if
    # every task "succeeded", as does an empty/partial run.
    ok = bool(
        audit_chain_valid
        and total_runs == iterations * len(REFERENCE_TASKS)
        and total_runs > 0
        and total_successes == total_runs
    )

    return redact({
        "schema_version": 1,
        "kind": "uao_reference_benchmark",
        "ok": ok,
        "passed": ok,
        "verdict": "pass" if ok else "fail",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "message_ar": (
            "قياس محلي أولي لمهام مرجعية ثابتة عبر بوابة UAO. الأرقام تصف هذا الجهاز "
            "وهذه الحالة المؤقتة فقط، ولا تثبت حجمًا كبيرًا ولا تغلق بوابة S0-013."
        ),
        "limitations_ar": [
            "ليس تقرير بوابة مستقلًا ولا يغلق معيار S0-013.",
            "لا يثبت أي حجم 100 أو 500 أو 1000+ وكيل/أداة؛ المهام على وكيل تجريبي واحد وأداتين.",
            "«التكلفة» مؤشرات موارد محلية فقط (زمن ومحاولات وأحداث تدقيق وبايتات قاعدة البيانات)؛ لا مال ولا تكلفة مزود.",
            "لا شبكة ولا موصلات حقيقية ولا عزل؛ اختبار العقد ثابت دون تنفيذ كود وارد.",
            "موافقة الكتابة والتراجع محاكاة محلية (simulated approver داخل demo)؛ ليست موافقة بشرية حقيقية.",
            "زمن الإعداد منفصل عن زمن المهام، ولا توجد جولة إحماء مستبعدة من القياس.",
        ],
        "claims": {
            "s0_013_closed": False,
            "independent_gate_report": False,
            "scale_proof_100_500_1000_plus": False,
            "monetary_cost_measured": False,
            "provider_cost_claimed": False,
        },
        "config": {
            "iterations": iterations,
            "state_mode": state_mode,
            "state_path": str(effective_state) if state_mode == "explicit_sqlite" else None,
            "task_ids": [task.id for task in REFERENCE_TASKS],
            "percentile_method": "nearest-rank",
            "warmup_iterations_excluded": 0,
            "approval_mode": "simulated_local_auto_approval",
            "real_human_approval": False,
        },
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "executable": Path(sys.executable).name,
        },
        "setup": {"duration_ms": round(setup_ms, 4)},
        "totals": {
            "task_runs": total_runs,
            "successes": total_successes,
            "failures": total_runs - total_successes,
            "success_rate": round(total_successes / total_runs, 6) if total_runs else 0.0,
            "wall_duration_ms": round(wall_ms, 4),
            "gateway_attempts": total_attempts,
            "audit_events": total_audit,
            "audit_chain_valid": audit_chain_valid,
            "notes_remaining": notes_remaining,
            "database_size_bytes": final_db_bytes,
            "database_growth_bytes": db_growth,
        },
        "resource_indicators": {
            "basis_ar": "مؤشرات موارد محلية فقط؛ ليست تكلفة مالية ولا تكلفة مزود.",
            "monetary_cost": None,
            "wall_ms_per_successful_task": (
                round(wall_ms / total_successes, 4) if total_successes else None
            ),
            "gateway_attempts_per_successful_task": (
                round(total_attempts / total_successes, 6) if total_successes else None
            ),
            "audit_events_per_successful_task": (
                round(total_audit / total_successes, 6) if total_successes else None
            ),
            "database_growth_bytes_per_successful_task": (
                round(db_growth / total_successes, 4) if total_successes else None
            ),
        },
        "tasks": task_summaries,
    })


def format_benchmark_ar(report: dict[str, Any]) -> str:
    """Short Arabic summary for a non-technical reader; JSON stays canonical."""

    totals = report["totals"]
    lines = [
        "قياس UAO المرجعي المحلي (أولي، وليس إثبات حجم ولا إغلاق S0-013)",
        f"التكرارات: {report['config']['iterations']} لكل مهمة",
        (
            f"النتيجة: نجحت {totals['successes']} من {totals['task_runs']} مهمة "
            f"({totals['success_rate'] * 100:.1f}٪) في {totals['wall_duration_ms']:.1f} مللي ثانية"
        ),
    ]
    for task_id in report["config"]["task_ids"]:
        task = report["tasks"][task_id]
        duration = task["duration_ms"]
        lines.append(
            f"- {task['title_ar']}: نجاح {task['successes']}/{task['runs']}، "
            f"الزمن الوسيط p50 ‏{duration['p50']:.2f}ms، "
            f"p95 ‏{duration['p95']:.2f}ms، الأقصى {duration['max']:.2f}ms، "
            f"محاولات البوابة {task['gateway_attempts']['total']}، "
            f"أحداث التدقيق {task['audit_events']['total']}"
        )
    lines.append(
        f"قاعدة SQLite: {totals['database_size_bytes']} بايت "
        f"(نمو {totals['database_growth_bytes']} بايت أثناء القياس)، "
        f"سلسلة التدقيق سليمة: {'نعم' if totals['audit_chain_valid'] else 'لا'}"
    )
    lines.append(
        "«التكلفة» هنا موارد محلية فقط (زمن ومحاولات وتدقيق وحجم قاعدة)، لا مال ولا تكلفة مزود."
    )
    lines.append("هذا لا يثبت 100/500/1000+ ولا يغلق S0-013؛ يلزم تقرير بوابة مستقل لاحقًا.")
    return "\n".join(lines)


def run_kernel_benchmark(iterations: int = 50) -> dict[str, Any]:
    """Gateway read latency: kernel subprocess vs in-process (Q5).

    Same demo read operation, same durable state shape.  Reports
    median/p95 for both and the ratio; >x3 must be documented with
    numbers before any optimisation that could weaken security.
    """
    if isinstance(iterations, bool) or not 1 <= iterations <= 1000:
        raise ValidationError("iterations must be in 1..1000")
    from .kernel.client import (
        launch_kernel, open_actor_session, with_actor_session)

    def _measure(fn: Any) -> list[float]:
        durations = []
        for index in range(iterations):
            started = time.perf_counter()
            fn(index)
            durations.append((time.perf_counter() - started) * 1000)
        return durations

    with tempfile.TemporaryDirectory(prefix="uao-kernel-bench-") as tmp:
        # In-process baseline (simulated demo system).
        system = build_demo_system(Path(tmp) / "in-process.db")
        try:
            def in_process(index: int) -> None:
                system.gateway.execute(
                    actor=system.agent, context=system.read_shell.context,
                    grant=system.read_grant,
                    component_id="uao.notes-reader",
                    operation_id="read_note",
                    arguments={"note_id": "welcome"},
                    resource="notes/welcome",
                    idempotency_key=f"kernel-bench-in-{index}")
            in_durations = _measure(in_process)
        finally:
            system.close()
        # Kernel subprocess via signed KernelClient envelopes.
        with launch_kernel(Path(tmp) / "kernel.db",
                           profile="demo",
                           principal_id="runtime:benchmark") as kernel_process:
            client = kernel_process.client
            info = client.call("demo_info", {})
            # U6: one labelled simulated actor session, reused
            # across the measured reads (its MAC is part of the
            # measured kernel path, not optimised away).
            session = open_actor_session(
                client, actor_id=info["agent"]["id"],
                bound_runtime_principal=client.principal_id,
                context_id=info["read_context"]["id"],
                grant_id=info["read_grant_id"], simulated=True)

            def via_kernel(index: int) -> None:
                client.execute(with_actor_session({
                    "actor_id": info["agent"]["id"],
                    "context_id": info["read_context"]["id"],
                    "grant_id": info["read_grant_id"],
                    "component_id": "uao.notes-reader",
                    "operation_id": "read_note",
                    "arguments": {"note_id": "welcome"},
                    "resource": "notes/welcome",
                    "idempotency_key": f"kernel-bench-proc-{index}"},
                    session))
            proc_durations = _measure(via_kernel)
    in_summary = _duration_summary(in_durations)
    proc_summary = _duration_summary(proc_durations)
    ratio = (proc_summary["p50"] / in_summary["p50"]
             if in_summary["p50"] > 0 else None)
    return {
        "kind": "uao_kernel_benchmark",
        "iterations": iterations,
        "in_process": in_summary,
        "kernel_process": proc_summary,
        "median_ratio_process_over_in_process": (
            round(ratio, 3) if ratio is not None else None),
        "over_x3": bool(ratio is not None and ratio > 3),
        "note_ar": (
            "قياس محلي لقراءة demo عبر نواة فرعية موقّعة مقابل داخل "
            "العملية؛ النسبة فوق ×3 تُوثّق بالأرقام ولا تُخفى."),
    }
