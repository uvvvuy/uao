"""Chaos + extended-load suite: mini run, report shape, honest limits."""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from unittest import mock

from uao import chaos as chaos_module  # noqa: E402
from uao.chaos import (  # noqa: E402
    SCENARIO_IDS,
    ChaosConfig,
    format_chaos_ar,
    latency_summary,
    percentile,
    run_chaos_suite,
)


class ChaosSuiteTest(unittest.TestCase):
    """One shared mini run (fast) checked from several angles."""

    @classmethod
    def setUpClass(cls):
        cls.report = run_chaos_suite(jobs=60, workers=4, producers=2)
        cls.by_id = {s["id"]: s for s in cls.report["scenarios"]}

    def test_all_scenarios_pass_with_counts_for_release_check(self):
        report = self.report
        # release.py reads passed/total as numbers, not a boolean.
        self.assertEqual(report["total"], len(SCENARIO_IDS))
        self.assertEqual(report["passed"], len(SCENARIO_IDS))
        self.assertTrue(report["ok"])
        self.assertEqual(report["verdict"], "pass")
        self.assertEqual(
            [s["id"] for s in report["scenarios"]], list(SCENARIO_IDS)
        )
        for scenario in report["scenarios"]:
            self.assertTrue(scenario["passed"], scenario)
            self.assertIsNone(scenario["error"])
            self.assertGreater(scenario["duration_ms"], 0)

    def test_report_is_json_and_secret_free(self):
        text = json.dumps(self.report, ensure_ascii=False)
        self.assertNotIn("chaos-fake-secret", text)
        self.assertTrue(self.report["report_digest"].startswith("sha256:"))
        summary = self.report["summary"]
        self.assertEqual(summary["failed_scenarios"], 0)
        self.assertEqual(summary["pass_rate"], 1.0)
        self.assertGreaterEqual(summary["p99_latency_ms"],
                                summary["p95_latency_ms"])
        self.assertGreaterEqual(summary["p95_latency_ms"],
                                summary["p50_latency_ms"])

    def test_honest_limits_and_claims(self):
        report = self.report
        self.assertFalse(report["claims"]["production_ready"])
        self.assertFalse(report["claims"]["distributed"])
        self.assertFalse(report["claims"]["s0_013_closed"])
        self.assertFalse(report["claims"]["external_network_used"])
        limitations = " ".join(report["limitations_ar"])
        self.assertIn("مضيف واحد", limitations)
        self.assertIn("SQLite", limitations)
        self.assertIn("لا توزيع", limitations)
        # Every scenario names a breaking point / saturation signal.
        self.assertEqual(len(report["breaking_points"]), len(SCENARIO_IDS))
        for point in report["breaking_points"]:
            self.assertIn("saturation_signal_ar", point)
            self.assertTrue(point["saturation_signal_ar"])

    def test_queue_load_detail(self):
        detail = self.by_id["queue_load_long"]["detail"]
        self.assertEqual(detail["jobs"], 60)
        self.assertEqual(detail["workers_threads"], 4)
        self.assertEqual(detail["succeeded"], 60)
        self.assertEqual(detail["effects_recorded"], 60)
        self.assertEqual(detail["errors"], [])
        for key in ("enqueue_latency_ms", "completion_latency_ms"):
            latency = detail[key]
            self.assertEqual(latency["count"], 60)
            self.assertGreaterEqual(latency["p99"], latency["p95"])
            self.assertGreaterEqual(latency["p95"], latency["p50"])
        self.assertFalse(detail["breaking_point"]["reached"])
        self.assertIsNone(detail["breaking_point"]["first_error"])

    def test_kill_locked_full_details(self):
        kill = self.by_id["worker_kill_recovery"]["detail"]
        self.assertEqual(kill["effects_recorded"], 1)
        self.assertGreaterEqual(kill["attempts"], 2)
        self.assertFalse(kill["recovery_effect_created"])
        self.assertTrue(kill["stale_worker_fenced_out"])

        locked = self.by_id["db_locked"]["detail"]
        self.assertIn("locked", locked["locked_error"].lower())
        self.assertLess(locked["wait_before_error_ms"], 2000)
        self.assertEqual(locked["integrity_check"], "ok")
        self.assertTrue(locked["breaking_point"]["reached"])

        full = self.by_id["db_full_simulated"]["detail"]
        self.assertIn("full", full["full_error"].lower())
        self.assertEqual(full["integrity_check_after_full"], "ok")
        self.assertEqual(full["original_untouched_jobs"], 1)

    def test_security_scenario_details(self):
        leak = self.by_id["secret_leakage"]["detail"]
        self.assertTrue(all(leak["surfaces_clean"].values()))
        self.assertTrue(leak["audit_chain_valid"])
        # Non-circular: not pre-registered, exception surface checked.
        self.assertFalse(leak["pre_registered_for_scrub"])
        self.assertTrue(leak["surfaces_clean"]["gateway_exception"])
        self.assertFalse(leak["gateway_exception_leaked_value"])

        injection = self.by_id["injection_as_data"]["detail"]
        self.assertTrue(injection["allowed_call_treated_injection_as_data"])
        self.assertIsNotNone(injection["forbidden_operation_denied"])
        self.assertEqual(len(injection["delegation_widening_refusals"]), 2)
        self.assertTrue(injection["grant_and_context_unchanged"])

        ssrf = self.by_id["ssrf_guard"]["detail"]
        self.assertTrue(all(ssrf["all_refused"].values()))
        self.assertTrue(ssrf["positive_control_local_ok"])
        self.assertEqual(ssrf["hits_before_redirect_case"], 0)

        replay = self.by_id["replay_idempotency_nonce"]["detail"]
        self.assertEqual(replay["gateway_handler_calls"], 1)
        self.assertTrue(replay["gateway_second_replayed"])
        self.assertIsNotNone(replay["nonce_replay_refused"])
        self.assertEqual(replay["queue"]["effect_count"], 1)
        self.assertTrue(replay["queue"]["same_job_id"])
        self.assertIn("different job",
                      replay["queue"]["conflicting_payload_refused"])

        contention = self.by_id["resource_contention"]["detail"]
        self.assertEqual(contention["max_concurrent_writers_on_resource"], 1)
        self.assertEqual(contention["lost_updates"], 0)
        self.assertEqual(
            contention["final_counter"], contention["writers"]
        )

    def test_arabic_format(self):
        text = format_chaos_ar(self.report)
        self.assertIn("فوضى وحمل UAO", text)
        self.assertIn(f"{len(SCENARIO_IDS)}/{len(SCENARIO_IDS)}", text)
        self.assertIn("p95", text)
        self.assertIn("p99", text)
        self.assertIn("حدود الانهيار", text)
        self.assertIn("لا يغلق S0-013", text)


class ChaosConfigTest(unittest.TestCase):
    def test_validation_rejects_out_of_bounds(self):
        for overrides in (
            {"jobs": 1},
            {"jobs": 100_000},
            {"workers": 0},
            {"producers": 0},
            {"scenarios": ("nope",)},
            {"scenarios": ()},
            {"scenario_timeout_seconds": 0},
        ):
            with self.assertRaises(ValueError, msg=str(overrides)):
                run_chaos_suite(**overrides)

    def test_percentile_nearest_rank(self):
        values = [float(n) for n in range(1, 101)]
        self.assertEqual(percentile(values, 50), 50.0)
        self.assertEqual(percentile(values, 95), 95.0)
        self.assertEqual(percentile(values, 99), 99.0)
        self.assertEqual(percentile([], 95), 0.0)
        summary = latency_summary(values)
        self.assertEqual(summary["count"], 100)
        self.assertEqual(summary["max"], 100.0)

    def test_subset_run(self):
        report = run_chaos_suite(
            ChaosConfig(scenarios=("ssrf_guard", "replay_idempotency_nonce"))
        )
        self.assertEqual(report["total"], 2)
        self.assertEqual(report["passed"], 2)
        self.assertTrue(report["ok"])
        self.assertEqual(
            report["config"]["scenarios"],
            ["ssrf_guard", "replay_idempotency_nonce"],
        )

    def test_workdir_reuse_does_not_leak_previous_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = ChaosConfig(
                scenarios=("replay_idempotency_nonce",), workdir=tmp)
            first = run_chaos_suite(cfg)
            second = run_chaos_suite(cfg)
            self.assertTrue(first["ok"], first["scenarios"])
            self.assertTrue(second["ok"], second["scenarios"])
            run_dirs = [d for d in Path(tmp).iterdir() if d.is_dir()]
            self.assertEqual(len(run_dirs), 2)

    def test_scenario_timeout_fails_instead_of_hanging(self):
        def hang(root, cfg):
            time.sleep(5)
            return True, {}

        with mock.patch.dict(chaos_module._SCENARIOS, {"ssrf_guard": hang}):
            report = run_chaos_suite(ChaosConfig(
                scenarios=("ssrf_guard",), load_timeout_seconds=1.0,
                scenario_timeout_seconds=1.0))
        self.assertFalse(report["ok"])
        self.assertEqual(report["passed"], 0)
        self.assertTrue(report["scenarios"][0]["detail"]["timed_out"])


if __name__ == "__main__":
    unittest.main()
