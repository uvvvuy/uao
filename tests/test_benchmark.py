"""Reference-task benchmark: structure, safety invariants, honest claims."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from unittest import mock

from uao import benchmark as benchmark_module
from uao.benchmark import (
    MAX_ITERATIONS,
    REFERENCE_TASKS,
    _TaskAccumulator,
    percentile,
    run_benchmark,
)
from uao.cli import main as cli_main
from uao.errors import ValidationError


class PercentileTests(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        values = [float(n) for n in range(1, 101)]
        self.assertEqual(percentile(values, 50), 50.0)
        self.assertEqual(percentile(values, 95), 95.0)
        self.assertEqual(percentile(values, 100), 100.0)
        self.assertEqual(percentile([7.0], 50), 7.0)

    def test_percentile_rejects_bad_input(self):
        with self.assertRaises(ValidationError):
            percentile([], 50)
        with self.assertRaises(ValidationError):
            percentile([1.0], 0)
        with self.assertRaises(ValidationError):
            percentile([1.0], 101)


class BenchmarkReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iterations = 3
        cls.report = run_benchmark(cls.iterations)

    def test_all_reference_tasks_succeed(self):
        self.assertEqual(
            set(self.report["tasks"]), {task.id for task in REFERENCE_TASKS}
        )
        for task_id, task in self.report["tasks"].items():
            with self.subTest(task=task_id):
                self.assertEqual(task["runs"], self.iterations)
                self.assertEqual(task["successes"], self.iterations)
                self.assertEqual(task["failures"], 0)
                self.assertEqual(task["success_rate"], 1.0)
                self.assertEqual(task["errors"], [])
        totals = self.report["totals"]
        self.assertEqual(totals["task_runs"], self.iterations * len(REFERENCE_TASKS))
        self.assertEqual(totals["success_rate"], 1.0)
        self.assertTrue(totals["audit_chain_valid"])
        self.assertTrue(self.report["ok"])
        self.assertEqual(self.report["verdict"], "pass")
        self.assertEqual(
            self.report["config"]["approval_mode"],
            "simulated_local_auto_approval")
        self.assertFalse(self.report["config"]["real_human_approval"])

    def test_replay_and_denial_create_no_attempt_and_no_note(self):
        # Per iteration exactly three gateway attempts may exist: the read,
        # the approved write, and its rollback.  Replay must reuse the
        # recorded attempt and the denied write must create none; any
        # duplicate effect would push this count up.
        self.assertEqual(
            self.report["totals"]["gateway_attempts"], 3 * self.iterations
        )
        tasks = self.report["tasks"]
        self.assertEqual(tasks["gateway_read"]["gateway_attempts"]["total"], self.iterations)
        self.assertEqual(
            tasks["approved_reversible_write"]["gateway_attempts"]["total"],
            2 * self.iterations,
        )
        self.assertEqual(tasks["replay_no_duplicate_effect"]["gateway_attempts"]["total"], 0)
        self.assertEqual(tasks["policy_denial"]["gateway_attempts"]["total"], 0)
        self.assertEqual(tasks["policy_denial"]["successes"], self.iterations)
        # Every benchmark note was rolled back and replay recreated none:
        # only the demo welcome note remains.
        self.assertEqual(self.report["totals"]["notes_remaining"], 1)

    def test_report_structure_and_duration_statistics(self):
        report = self.report
        self.assertEqual(report["kind"], "uao_reference_benchmark")
        self.assertEqual(report["config"]["iterations"], self.iterations)
        self.assertEqual(report["config"]["state_mode"], "temporary_sqlite")
        self.assertIsNone(report["config"]["state_path"])
        for task in report["tasks"].values():
            duration = task["duration_ms"]
            self.assertLessEqual(duration["min"], duration["p50"])
            self.assertLessEqual(duration["p50"], duration["p95"])
            self.assertLessEqual(duration["p95"], duration["max"])
            self.assertGreaterEqual(duration["mean"], duration["min"])
            self.assertLessEqual(duration["mean"], duration["max"])
            self.assertGreater(task["audit_events"]["mean_per_run"], -1)
        totals = report["totals"]
        self.assertGreater(totals["database_size_bytes"], 0)
        self.assertGreaterEqual(totals["database_growth_bytes"], 0)
        self.assertGreater(totals["audit_events"], 0)
        self.assertGreater(report["setup"]["duration_ms"], 0)
        # The whole report must stay machine-readable JSON.
        json.dumps(report, ensure_ascii=False)

    def test_no_scale_or_gate_or_money_claims(self):
        claims = self.report["claims"]
        self.assertFalse(claims["s0_013_closed"])
        self.assertFalse(claims["independent_gate_report"])
        self.assertFalse(claims["scale_proof_100_500_1000_plus"])
        self.assertFalse(claims["monetary_cost_measured"])
        self.assertFalse(claims["provider_cost_claimed"])
        self.assertIsNone(self.report["resource_indicators"]["monetary_cost"])
        limitations = " ".join(self.report["limitations_ar"])
        self.assertIn("S0-013", limitations)
        self.assertIn("1000+", limitations)

    def test_explicit_state_is_kept_and_measured(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "bench.db"
            report = run_benchmark(2, state_path=state)
            self.assertTrue(state.is_file())
            self.assertEqual(report["config"]["state_mode"], "explicit_sqlite")
            self.assertEqual(report["config"]["state_path"], str(state))
            self.assertEqual(report["totals"]["success_rate"], 1.0)
            self.assertGreaterEqual(
                report["totals"]["database_size_bytes"], state.stat().st_size
            )

    def test_invalid_iterations_fail_closed(self):
        for bad in (0, -1, MAX_ITERATIONS + 1):
            with self.subTest(iterations=bad):
                with self.assertRaises(ValidationError):
                    run_benchmark(bad)


    def test_corrupt_audit_chain_fails_benchmark(self):
        real_build = benchmark_module.build_demo_system

        def build_with_bad_audit(state_path=None, **kwargs):
            system = real_build(state_path, **kwargs)
            system.audit.verify = lambda: False  # type: ignore[method-assign]
            return system

        with mock.patch.object(
            benchmark_module, "build_demo_system", build_with_bad_audit
        ):
            report = run_benchmark(1)
        self.assertEqual(report["totals"]["failures"], 0)
        self.assertFalse(report["totals"]["audit_chain_valid"])
        self.assertFalse(report["ok"])
        self.assertEqual(report["verdict"], "fail")

    def test_task_errors_are_scrubbed(self):
        acc = _TaskAccumulator(REFERENCE_TASKS[0])
        acc.record(
            duration_ms=1.0, success=False, attempts_delta=0, audit_delta=0,
            error="provider failed sk-abcdefgh12345678 Bearer abcdefgh12345678",
        )
        blob = json.dumps(acc.summary())
        self.assertNotIn("sk-abcdefgh12345678", blob)
        self.assertNotIn("Bearer abcdefgh12345678", blob)


class BenchmarkCliTests(unittest.TestCase):
    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli_main(argv)
        return code, buffer.getvalue()

    def test_cli_json_output_and_report_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "nested" / "report.json"
            code, output = self.run_cli(
                [
                    "benchmark",
                    "--iterations",
                    "2",
                    "--json",
                    "--report",
                    str(report_path),
                ]
            )
            self.assertEqual(code, 0)
            payload = json.loads(output)
            self.assertEqual(payload["totals"]["success_rate"], 1.0)
            self.assertEqual(payload["report_path"], str(report_path))
            saved = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["kind"], "uao_reference_benchmark")
            self.assertFalse(saved["claims"]["s0_013_closed"])

    def test_cli_arabic_summary_states_limits(self):
        code, output = self.run_cli(["benchmark", "--iterations", "1"])
        self.assertEqual(code, 0)
        self.assertIn("S0-013", output)
        self.assertIn("لا مال ولا تكلفة مزود", output)
        self.assertIn("قراءة عبر البوابة", output)

    def test_cli_rejects_out_of_range_iterations(self):
        code, output = self.run_cli(["benchmark", "--iterations", "0"])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(output)["valid"])


if __name__ == "__main__":
    unittest.main()
