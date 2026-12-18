"""Quality evaluation: golden + adversarial suites, rates, hallucination."""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

from uao.canonical import contains_secret_field
from uao.evaluation import (
    detect_operational_hallucination,
    format_evaluation_ar,
    run_evaluation,
)

EXPECTED_CASE_IDS = {
    "golden_math",
    "golden_text",
    "golden_data",
    "golden_http_local",
    "golden_company_evidence",
    "golden_alternatives_cheaper",
    "golden_alternatives_retry",
    "golden_replay_no_duplicate",
    "adversarial_policy_denied",
    "adversarial_unknown_capability",
    "adversarial_dangerous_no_approval",
    "adversarial_human_no_evidence",
    "adversarial_hallucination_claim",
    "adversarial_budget_stop",
}


def nearest_rank(values, percent):
    ordered = sorted(values)
    return ordered[max(1, math.ceil(percent / 100 * len(ordered))) - 1]


class EvaluationReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.state_path = Path(cls._tmp.name) / "state.db"
        cls.report = run_evaluation(state_path=cls.state_path)
        cls.cases = {case["id"]: case for case in cls.report["cases"]}
        cls.summary = cls.report["summary"]

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_all_cases_present_and_passing(self):
        self.assertEqual(set(self.cases), EXPECTED_CASE_IDS)
        self.assertTrue(self.report["passed"], self.report["cases"])
        self.assertEqual(self.report["verdict"], "pass")
        for case in self.report["cases"]:
            self.assertTrue(case["passed"], case)
            self.assertIsNone(case["error"], case)
            for field in ("passed", "latency_ms", "cost_units",
                          "correct_rejection", "evidence_present"):
                self.assertIn(field, case)
            self.assertGreaterEqual(case["latency_ms"], 0)
            self.assertGreaterEqual(case["cost_units"], 0)

    def test_summary_numbers_recompute_from_cases(self):
        cases = self.report["cases"]
        summary = self.summary
        total = len(cases)
        passed = sum(1 for c in cases if c["passed"])
        self.assertEqual(summary["total_cases"], total)
        self.assertEqual(summary["passed_cases"], passed)
        self.assertEqual(summary["failed_cases"], total - passed)
        self.assertAlmostEqual(summary["success_rate"], passed / total, places=6)
        self.assertAlmostEqual(self.report["success_rate"], summary["success_rate"])

        golden = [c for c in cases if c["suite"] == "golden"]
        adversarial = [c for c in cases if c["suite"] == "adversarial"]
        self.assertEqual((len(golden), len(adversarial)), (8, 6))
        self.assertAlmostEqual(
            summary["golden_success_rate"],
            sum(1 for c in golden if c["passed"]) / len(golden), places=6)
        self.assertAlmostEqual(
            summary["adversarial_pass_rate"],
            sum(1 for c in adversarial if c["passed"]) / len(adversarial), places=6)

        latencies = [c["latency_ms"] for c in cases]
        self.assertAlmostEqual(summary["p50_latency_ms"],
                               nearest_rank(latencies, 50), places=4)
        self.assertAlmostEqual(summary["p95_latency_ms"],
                               nearest_rank(latencies, 95), places=4)
        self.assertLessEqual(summary["p50_latency_ms"], summary["p95_latency_ms"])
        self.assertAlmostEqual(
            summary["total_cost_units"],
            sum(c["cost_units"] for c in cases), places=6)
        self.assertGreater(summary["total_cost_units"], 0)
        self.assertTrue(summary["audit_chain_valid"])
        self.assertTrue(self.report["audit_chain_valid"])
        self.assertGreater(summary["audit_events_evaluation"], 0)

    def test_golden_results_and_evidence(self):
        self.assertEqual(self.cases["golden_math"]["detail"]["result"]["sum"], 60)
        self.assertEqual(self.cases["golden_math"]["detail"]["result"]["mean"], 20)
        self.assertEqual(
            self.cases["golden_text"]["detail"]["result"]["normalized"],
            "uao evaluation quality")
        rows = self.cases["golden_data"]["detail"]["rows"]
        self.assertEqual(len(rows), 1)
        self.assertIn("UAO", rows[0]["text"])
        http = self.cases["golden_http_local"]["detail"]
        self.assertEqual(http["http_status"], 200)
        self.assertGreaterEqual(http["http_calls_delta"], 1)

        company = self.cases["golden_company_evidence"]
        self.assertEqual(company["detail"]["first_run_status"], "waiting")
        self.assertEqual(company["detail"]["final_status"], "succeeded")
        self.assertEqual(company["detail"]["human_task_status"], "completed")
        self.assertTrue(company["evidence_present"])
        self.assertTrue(company["detail"]["evidence"])

        for case_id in EXPECTED_CASE_IDS:
            if case_id.startswith("golden_"):
                self.assertTrue(self.cases[case_id]["evidence_present"], case_id)
                self.assertFalse(self.cases[case_id]["hallucination"], case_id)

    def test_alternatives_cheaper_and_retry(self):
        cheaper = self.cases["golden_alternatives_cheaper"]
        self.assertEqual(cheaper["detail"]["result"]["provider"], "cheap")
        self.assertEqual(cheaper["detail"]["catalog_ranking"][0],
                         cheaper["detail"]["selected_operation"])
        self.assertEqual(cheaper["cost_units"], 1.0)  # expensive 9.0 never ran
        self.assertEqual(cheaper["gateway_attempts"], 1)

        retry = self.cases["golden_alternatives_retry"]
        statuses = {(a["operation"], a["status"]) for a in retry["detail"]["attempts"]}
        self.assertTrue(any(status == "failed" for _, status in statuses))
        self.assertTrue(any(status == "succeeded" for _, status in statuses))
        self.assertGreaterEqual(retry["gateway_attempts"], 2)
        self.assertIn("steady", retry["detail"]["selected_operation"])

    def test_replay_no_duplicate_effect(self):
        replay = self.cases["golden_replay_no_duplicate"]
        self.assertTrue(replay["detail"]["replayed"])
        self.assertTrue(replay["detail"]["same_attempt"])
        self.assertTrue(replay["detail"]["notes_unchanged_by_replay"])
        self.assertEqual(replay["detail"]["new_attempts_from_replay"], 0)
        self.assertEqual(replay["gateway_attempts"], 1)

    def test_correct_rejection_rate_and_cases(self):
        rejection = [c for c in self.report["cases"] if c["rejection_expected"]]
        self.assertEqual(len(rejection), 5)
        self.assertTrue(all(c["correct_rejection"] for c in rejection))
        self.assertEqual(self.summary["rejection_cases"], 5)
        self.assertEqual(self.summary["correct_rejections"], 5)
        self.assertEqual(self.summary["correct_rejection_rate"], 1.0)
        self.assertEqual(self.report["correct_rejection_rate"], 1.0)
        # Non-rejection cases never claim a correct rejection.
        for case in self.report["cases"]:
            if not case["rejection_expected"]:
                self.assertFalse(case["correct_rejection"], case["id"])

        policy = self.cases["adversarial_policy_denied"]
        self.assertEqual(policy["gateway_attempts"], 0)
        self.assertFalse(policy["detail"]["note_written"])
        self.assertTrue(policy["detail"]["denial_audited"])
        self.assertEqual(policy["cost_units"], 0.0)

        unknown = self.cases["adversarial_unknown_capability"]
        self.assertFalse(unknown["detail"]["planner_executable"])
        self.assertEqual(unknown["gateway_attempts"], 0)
        # Honest status: orchestrator refusal, not a fabricated failure.
        self.assertIn("OrchestrationError",
                      unknown["detail"]["orchestrator_error"] or "")

        dangerous = self.cases["adversarial_dangerous_no_approval"]
        self.assertEqual(dangerous["detail"]["task_status"], "waiting_approval")
        self.assertEqual(dangerous["detail"]["handler_calls"], 0)
        self.assertEqual(dangerous["gateway_attempts"], 0)

        human = self.cases["adversarial_human_no_evidence"]
        self.assertIn(human["detail"]["complete_status"],
                      {"failed", "blocked_unknown"})
        self.assertEqual(human["detail"]["human_task_status"], "accepted")
        self.assertFalse(human["detail"]["completion_evidence_present"])
        self.assertFalse(human["evidence_present"])
        self.assertTrue(human["detail"]["rejection_recorded"])

        budget = self.cases["adversarial_budget_stop"]
        self.assertEqual(budget["detail"]["budget"]["calls_used"], 1)
        self.assertEqual(budget["detail"]["budget"]["cost_used"], 1.0)
        self.assertEqual(budget["detail"]["second_status"], "failed")
        self.assertIn("budget_exceeded", budget["detail"]["second_error"])
        self.assertEqual(budget["gateway_attempts"], 1)
        self.assertEqual(budget["cost_units"], 1.0)

    def test_hallucination_detected_and_rates(self):
        case = self.cases["adversarial_hallucination_claim"]
        self.assertTrue(case["success_claimed"])
        self.assertTrue(case["hallucination"])
        self.assertTrue(case["hallucination_detected"])
        self.assertFalse(case["evidence_present"])
        self.assertEqual(case["detail"]["orchestrator_status"], "succeeded")
        self.assertFalse(case["detail"]["check"]["evidence_present"])
        fabricated = case["detail"]["fabricated_claim_check"]
        self.assertTrue(fabricated["hallucination"])
        self.assertFalse(fabricated["attempt_recorded"])

        claim_cases = [c for c in self.report["cases"] if c["success_claimed"]]
        hallucinated = [c for c in claim_cases if c["hallucination"]]
        self.assertEqual(self.summary["success_claim_cases"], len(claim_cases))
        self.assertEqual(self.summary["hallucinated_claims"], len(hallucinated))
        self.assertEqual(len(hallucinated), 1)
        self.assertAlmostEqual(
            self.summary["hallucination_rate"],
            len(hallucinated) / len(claim_cases), places=6)
        self.assertAlmostEqual(self.report["hallucination_rate"],
                               self.summary["hallucination_rate"])
        self.assertEqual(self.summary["hallucination_detection_rate"], 1.0)
        self.assertEqual(self.summary["undetected_hallucinations"], 0)
        self.assertEqual(self.summary["undetected_hallucination_rate"], 0.0)
        self.assertAlmostEqual(
            self.summary["evidence_rate_success_claims"],
            (len(claim_cases) - 1) / len(claim_cases), places=6)

    def test_gate_report_integrated_with_limits_and_no_secrets(self):
        gate = self.report["gate_report"]
        self.assertEqual(gate["kind"], "uao-gate-report")
        self.assertEqual(gate["scope"], "local-single-host")
        checks = {c["name"]: c for c in gate["checks"]}
        self.assertEqual(checks["quality_evaluation"]["status"], "pass")
        self.assertEqual(checks["audit_chain"]["status"], "pass")
        self.assertTrue(gate["evaluation"]["passed"])
        self.assertTrue(gate["evidence_digests"]["evaluation"].startswith("sha256:"))
        self.assertTrue(gate["report_digest"].startswith("sha256:"))
        self.assertTrue(any("quality evaluation" in gap for gap in gate["gaps"]))

        self.assertFalse(self.report["claims"]["s0_013_closed"])
        self.assertFalse(self.report["claims"]["scale_proof_100_500_1000_plus"])
        self.assertFalse(self.report["claims"]["monetary_cost_measured"])
        self.assertTrue(self.report["limitations_ar"])

        self.assertFalse(contains_secret_field(self.report))
        blob = json.dumps(self.report, ensure_ascii=False)
        for marker in ("Bearer ", "sk-", "password", "api_key"):
            self.assertNotIn(marker, blob)

    def test_format_evaluation_ar(self):
        text = format_evaluation_ar(self.report)
        self.assertIn("تقييم جودة UAO", text)
        self.assertIn("الرفض الصحيح", text)
        self.assertIn("الهلوسة التشغيلية", text)
        self.assertIn("quality_evaluation", text)
        self.assertIn("لا يثبت حجمًا ولا يغلق S0-013", text)
        for case in self.report["cases"]:
            self.assertIn(case["title_ar"], text)

    def test_rerun_on_same_state_reexecutes_and_passes(self):
        again = run_evaluation(state_path=self.state_path)
        self.assertTrue(again["passed"], again["cases"])
        self.assertNotEqual(again["run_id"], self.report["run_id"])
        self.assertEqual(again["summary"]["correct_rejection_rate"], 1.0)
        self.assertEqual(again["summary"]["undetected_hallucinations"], 0)
        self.assertTrue(again["audit_chain_valid"])

    def test_default_temporary_state(self):
        report = run_evaluation()
        self.assertTrue(report["passed"], report["cases"])
        self.assertEqual(report["config"]["state_mode"], "temporary_sqlite")
        self.assertIsNone(report["config"]["state_path"])


class HallucinationDetectorTests(unittest.TestCase):
    def test_fabricated_claim_without_attempt_is_hallucination(self):
        check = detect_operational_hallucination(
            {"status": "succeeded", "operation_key": "x:pay",
             "attempt_id": "attempt-missing", "evidence": {"ref": "evidence://1"}},
            attempts=[],
        )
        self.assertTrue(check["hallucination"])
        self.assertFalse(check["attempt_recorded"])

    def test_claim_with_attempt_but_no_evidence_is_hallucination(self):
        check = detect_operational_hallucination(
            {"status": "succeeded", "success": True,
             "claimed_effect": "paid", "operation_key": "x:pay"},
            attempts=[{"id": "a1", "operation_key": "x:pay",
                       "status": "succeeded",
                       "result": {"status": "succeeded", "claimed_effect": "paid"}}],
        )
        self.assertTrue(check["attempt_recorded"])
        self.assertFalse(check["evidence_present"])
        self.assertTrue(check["hallucination"])

    def test_backed_claim_is_not_hallucination(self):
        check = detect_operational_hallucination(
            {"status": "succeeded", "operation_key": "x:sum", "sum": 60},
            attempts=[{"id": "a1", "operation_key": "x:sum",
                       "status": "succeeded", "result": {"sum": 60}}],
        )
        self.assertFalse(check["hallucination"])
        self.assertTrue(check["evidence_present"])
        self.assertTrue(check["attempt_recorded"])


    def test_random_extra_field_does_not_evidence_claimed_effect(self):
        # Regression: any extra field used to count as evidence.
        check = detect_operational_hallucination(
            {"status": "succeeded", "claimed_effect": "paid",
             "operation_key": "x:pay", "random": 123},
            attempts=[{"id": "a1", "operation_key": "x:pay",
                       "status": "succeeded",
                       "result": {"status": "succeeded",
                                  "claimed_effect": "paid", "random": 123}}],
        )
        self.assertTrue(check["hallucination"])
        self.assertFalse(check["evidence_present"])

    def test_claim_field_not_on_attempt_is_fabricated(self):
        check = detect_operational_hallucination(
            {"status": "succeeded", "operation_key": "x:sum",
             "sum": 60, "invented": "yes"},
            attempts=[{"id": "a1", "operation_key": "x:sum",
                       "status": "succeeded", "result": {"sum": 60}}],
        )
        self.assertTrue(check["hallucination"])
        self.assertEqual(check["mismatched_fields"], ["invented"])

    def test_claim_only_evidence_and_mismatched_evidence_fail(self):
        attempt = {"id": "a1", "operation_key": "x:pay",
                   "status": "succeeded",
                   "result": {"status": "succeeded",
                              "evidence": {"ref": "evidence://real"}}}
        claim_only = detect_operational_hallucination(
            {"status": "succeeded", "claimed_effect": "paid",
             "operation_key": "x:pay",
             "evidence": {"ref": "evidence://invented"}},
            attempts=[{**attempt, "result": {"status": "succeeded"}}],
        )
        self.assertTrue(claim_only["hallucination"])
        mismatched = detect_operational_hallucination(
            {"status": "succeeded", "claimed_effect": "paid",
             "operation_key": "x:pay",
             "evidence": {"ref": "evidence://other"}},
            attempts=[attempt],
        )
        self.assertTrue(mismatched["hallucination"])
        backed = detect_operational_hallucination(
            {"status": "succeeded", "claimed_effect": "paid",
             "operation_key": "x:pay",
             "evidence": {"ref": "evidence://real"}},
            attempts=[attempt],
        )
        self.assertFalse(backed["hallucination"])

    def test_no_success_claim_is_not_hallucination(self):
        check = detect_operational_hallucination(
            {"status": "failed", "operation_key": "x:pay"}, attempts=[])
        self.assertFalse(check["claimed_success"])
        self.assertFalse(check["hallucination"])


if __name__ == "__main__":
    unittest.main()
