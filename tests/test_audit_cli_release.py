"""Regression tests: false-green gates, CLI exit codes, report writing.

Each test pins a defect from the critical review: evaluation/CLI key
mismatch (None == None), release ignoring audit/non-dict/unknown
stages, --skip-tests greening a release, gate-report trusting a typed
test count, benchmark/scale 0-of-N evidence, vault ``*`` actor, inbox
dual approval without a second approver, cluster worker write
capabilities by default, payload in argv, symlink report writes, and
demo simulated approval presented as real.
"""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao import cli as cli_module  # noqa: E402
from uao import release as release_module  # noqa: E402
from uao.chaos import write_report_json  # noqa: E402
from uao.cli import main as cli_main  # noqa: E402
from uao.demo import build_demo_system, run_demo  # noqa: E402
from uao.errors import ValidationError  # noqa: E402
from uao.models import Component, ComponentKind, Operation  # noqa: E402
from uao.registry import CapabilityRegistry  # noqa: E402
from uao.release import _gate_ok, _report_ok, run_release_check  # noqa: E402
from uao.storage import SQLiteStore  # noqa: E402


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    stdin = io.StringIO(stdin_text) if stdin_text is not None else sys.stdin
    with redirect_stdout(out), redirect_stderr(err), mock.patch.object(
        sys, "stdin", stdin
    ):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


GOOD_BENCHMARK = {
    "ok": True,
    "totals": {"task_runs": 10, "successes": 10, "failures": 0,
               "audit_chain_valid": True},
}
GOOD_SCALE = {
    "tasks": 500, "tasks_succeeded": 450, "injected_failures": 50,
    "tasks_failed": 50, "registered_agents": 1000,
    "registered_tools": 1000, "audit_chain_valid": True,
}
GOOD_GATE = {
    "checks": [
        {"name": "audit_chain", "status": "pass"},
        {"name": "unit_tests", "status": "pass"},
        {"name": "benchmark", "status": "pass"},
        {"name": "scale_local", "status": "pass"},
        {"name": "acceptance", "status": "pass"},
    ]
}


class ReleaseGateTests(unittest.TestCase):
    def test_non_dict_and_unknown_stage_never_pass(self):
        self.assertFalse(_report_ok("evaluation", None))
        self.assertFalse(_report_ok("evaluation", "pass"))
        self.assertFalse(_report_ok("mystery_stage", {"ok": True}))
        self.assertFalse(_report_ok("unit_tests", {"ok": True, "tests_run": 0}))
        self.assertFalse(_report_ok("unit_tests", {"ok": True, "tests_run": None}))

    def test_audit_chain_valid_false_fails_every_stage(self):
        self.assertFalse(_report_ok("benchmark", {
            **GOOD_BENCHMARK,
            "totals": {**GOOD_BENCHMARK["totals"], "audit_chain_valid": False},
        }))
        self.assertFalse(_report_ok("evaluation", {
            "ok": True,
            "summary": {"total_cases": 14, "passed_cases": 14,
                        "audit_chain_valid": False,
                        "undetected_hallucinations": 0},
        }))
        self.assertFalse(_report_ok("scale", {
            **GOOD_SCALE, "audit_chain_valid": False}))

    def test_empty_benchmark_and_scale_evidence_fail(self):
        self.assertFalse(_report_ok("benchmark", {
            "ok": True,
            "totals": {"task_runs": 0, "successes": 0, "failures": 0,
                       "audit_chain_valid": True},
        }))
        self.assertFalse(_report_ok("scale", {
            **GOOD_SCALE, "tasks_succeeded": 0, "injected_failures": 0,
            "tasks_failed": 0,
        }))
        self.assertTrue(_report_ok("benchmark", GOOD_BENCHMARK))
        self.assertTrue(_report_ok(
            "scale", GOOD_SCALE, agents=1000, tools=1000, tasks=500))

    def test_gate_requires_all_pass_and_valid_evidence(self):
        self.assertTrue(_gate_ok(
            GOOD_GATE, test_count=300, benchmark=GOOD_BENCHMARK,
            scale=GOOD_SCALE))
        for status in ("fail", "not_run", "unknown"):
            gate = {"checks": [
                {"name": "audit_chain", "status": "pass"},
                {"name": "benchmark", "status": status},
            ]}
            self.assertFalse(
                _gate_ok(gate, test_count=300,
                         benchmark=GOOD_BENCHMARK, scale=GOOD_SCALE), status)
        self.assertFalse(_gate_ok(
            GOOD_GATE, test_count=None, benchmark=GOOD_BENCHMARK,
            scale=GOOD_SCALE))
        self.assertFalse(_gate_ok(
            GOOD_GATE, test_count=300,
            benchmark={"ok": True, "totals": {
                "task_runs": 0, "successes": 0, "failures": 0,
                "audit_chain_valid": True}},
            scale=GOOD_SCALE))
        self.assertFalse(_gate_ok("not-a-dict", test_count=300))
        self.assertFalse(_gate_ok({"checks": []}, test_count=300))

    def test_skip_tests_can_never_green_release(self):
        fake_evaluation = {
            "passed": True,
            "summary": {"total_cases": 14, "passed_cases": 14,
                        "audit_chain_valid": True,
                        "undetected_hallucinations": 0},
        }
        fake_chaos = {
            "ok": True, "total": 1, "passed": 1,
            "scenarios": [{"id": "x", "passed": True, "error": None}],
        }
        fake_cluster = {
            "ok": True, "checks": {"audit_chain_valid": True},
            "load_tasks": 24, "load_completed": 24,
        }
        with mock.patch.object(
            release_module, "run_evaluation", return_value=fake_evaluation
        ), mock.patch.object(
            release_module, "run_scale_test", return_value=GOOD_SCALE
        ), mock.patch.object(
            release_module, "run_benchmark", return_value=GOOD_BENCHMARK
        ), mock.patch(
            "uao.chaos.run_chaos_suite", return_value=fake_chaos
        ), mock.patch(
            "uao.cluster.run_cluster_test", return_value=fake_cluster
        ), mock.patch.object(
            release_module, "gate_report", return_value=GOOD_GATE
        ), mock.patch(
            "uao.scenarios.run_acceptance",
            return_value={"final_status": "succeeded"},
        ), mock.patch.object(
            # The hardening stage runs the whole mutation gate;
            # a unit test must not re-run it inside the suite
            # (it added ~20 minutes and pushed the test stage
            # against its hour cap).  The gate itself runs as
            # its own release stage.
            release_module, "_hardening_gates",
            return_value={"ok": True, "problems": [],
                          "mutation_gate_ok": True,
                          "mutations": 1, "mutations_survived": 0,
                          "mutation_survivors": []},
        ):
            report = run_release_check(run_tests=False)
        self.assertFalse(report["ok"])
        self.assertTrue(report["tests_skipped"])
        unit = report["stages"][0]
        self.assertEqual(unit["name"], "unit_tests")
        self.assertEqual(unit["status"], "not_run")
        self.assertFalse(unit["ok"])


class CliGateTests(unittest.TestCase):
    def test_gate_report_absurd_test_claim_refused(self):
        code, out, _ = run_cli(["gate-report", "--tests", "999999"])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["valid"])

    def test_gate_report_not_run_exits_nonzero(self):
        code, out, _ = run_cli(["gate-report"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        statuses = {c["name"]: c["status"] for c in report["checks"]}
        self.assertIn("not_run", statuses.values())

    def test_gate_report_typed_tests_not_counted_as_evidence(self):
        code, out, _ = run_cli(["gate-report", "--tests", "10"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["unverified_test_count_claim"], 10)
        statuses = {c["name"]: c["status"] for c in report["checks"]}
        self.assertEqual(statuses["unit_tests"], "not_run")

    def test_evaluate_cli_exit_matches_real_summary(self):
        code, out, _ = run_cli(["evaluate", "--json"])
        self.assertEqual(code, 0, out)
        report = json.loads(out)
        self.assertEqual(
            report["summary"]["passed_cases"],
            report["summary"]["total_cases"],
        )
        self.assertGreater(report["summary"]["total_cases"], 0)

    def test_error_is_scrubbed_and_admits_partial_state(self):
        code, out, _ = run_cli([
            "vault", "grant", "--vault", "/nonexistent/vault.json",
            "--ref", "secret://x", "--component", "c", "--operation", "o",
            "--actor", "*",
        ])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertTrue(payload["state_may_have_changed"])
        self.assertNotIn("لم تُغيَّر الحالة", payload["message_ar"])


class CliSecurityTests(unittest.TestCase):
    def test_vault_grant_requires_explicit_actor(self):
        with self.assertRaises(SystemExit) as caught:
            with redirect_stderr(io.StringIO()):
                cli_main([
                    "vault", "grant", "--vault", "v.json",
                    "--ref", "secret://x", "--component", "c",
                    "--operation", "o",
                ])
        self.assertEqual(caught.exception.code, 2)

    def test_report_write_refuses_symlink_and_is_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "victim.json"
            target.write_text("original", encoding="utf-8")
            link = Path(tmp) / "report.json"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                write_report_json(link, {"ok": True})
            self.assertEqual(target.read_text(encoding="utf-8"), "original")

            out = Path(tmp) / "nested" / "report.json"
            write_report_json(out, {"ok": True})
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertEqual(json.loads(out.read_text())["ok"], True)

    def test_benchmark_report_symlink_refused_via_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "victim.json"
            victim.write_text("original", encoding="utf-8")
            link = Path(tmp) / "report.json"
            link.symlink_to(victim)
            code, out, _ = run_cli([
                "benchmark", "--iterations", "1", "--report", str(link)])
            self.assertEqual(code, 1)
            self.assertEqual(victim.read_text(encoding="utf-8"), "original")

    def test_cluster_worker_default_is_read_only(self):
        captured = {}

        class FakeWorker:
            def __init__(self, client, *, capabilities, handlers, **kwargs):
                captured["capabilities"] = capabilities
                captured["handlers"] = sorted(handlers)

            def serve(self, **kwargs):
                return {"node_id": "n1", "tasks_processed": 0}

        with mock.patch("uao.cluster.RemoteWorker", FakeWorker), mock.patch(
            "uao.cluster.ClusterClient", return_value=object()
        ), mock.patch.dict(os.environ, {"UAO_NODE_KEY": "x" * 32}):
            code, _, _ = run_cli([
                "cluster", "worker", "--url", "http://127.0.0.1:9",
                "--node", "n1", "--max-tasks", "0",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(captured["capabilities"], ["compute", "gateway-read"])
        self.assertNotIn("effect-file", captured["handlers"])

    def test_cluster_worker_effect_requires_explicit_file(self):
        code, out, _ = run_cli([
            "cluster", "worker", "--url", "http://127.0.0.1:9",
            "--node", "n1", "--capabilities", "effect-file",
        ])
        self.assertEqual(code, 1)
        self.assertIn("effect-file", out)

    def test_cluster_submit_payload_stdin_and_argv_warning(self):
        calls = []

        class FakeClient:
            def __init__(self, *args):
                pass

            def call(self, path, payload):
                calls.append(payload)
                return {"task_id": "t1"}

        with mock.patch("uao.cluster.ClusterClient", FakeClient), mock.patch.dict(
            os.environ, {"UAO_CLUSTER_OPERATOR_KEY": "x" * 32}
        ):
            code, _, err = run_cli(
                ["cluster", "submit", "--url", "http://127.0.0.1:9",
                 "--tenant", "t", "--idempotency-key", "k1",
                 "--payload-stdin"],
                stdin_text='{"numbers": [1, 2]}',
            )
            self.assertEqual(code, 0)
            self.assertEqual(calls[-1]["payload"], {"numbers": [1, 2]})
            self.assertEqual(err, "")

            code, _, err = run_cli([
                "cluster", "submit", "--url", "http://127.0.0.1:9",
                "--tenant", "t", "--idempotency-key", "k2",
                "--payload-json", '{"numbers": [3]}',
            ])
            self.assertEqual(code, 0)
            self.assertIn("shell history", err)

    def test_cluster_submit_payload_file_must_be_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload = Path(tmp) / "payload.json"
            payload.write_text('{"numbers": [1]}', encoding="utf-8")
            os.chmod(payload, 0o644)
            code, _, _ = run_cli([
                "cluster", "submit", "--url", "http://127.0.0.1:9",
                "--tenant", "t", "--idempotency-key", "k",
                "--payload-file", str(payload),
            ])
            self.assertEqual(code, 1)

    def test_inbox_approve_passes_second_approver_identity(self):
        # Q5: CLI inbox is a signed kernel client; capture the
        # inbox_stage message instead of an in-process pipeline.
        captured = {}

        class FakeClient:
            def call(self, message, payload):
                if message == "inbox_status":
                    return {"inbox": {"components": [{
                        "id": "cap-1", "version": "1.0.0",
                        "manifest_digest": "sha256:" + "0" * 64,
                        "state_ar": "معتمدة", "next_step_ar": "فعّل"}],
                        "count": 1}}
                captured.update(payload)
                return {"component": {"id": "cap-1"},
                        "inbox": {"components": [{
                            "id": "cap-1", "state_ar": "معتمدة",
                            "next_step_ar": "فعّل"}], "count": 1}}

        class FakeKernelProcess:
            client = FakeClient()

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            alice_key = Path(tmp) / "alice.key"
            bob_key = Path(tmp) / "bob.key"
            alice_key.write_bytes(b"a" * 40)
            bob_key.write_bytes(b"b" * 40)
            os.chmod(alice_key, 0o600)
            os.chmod(bob_key, 0o600)
            with mock.patch.object(
                    cli_module, "_kernel_for",
                    lambda state, profile="bare", **kwargs: FakeKernelProcess()):
                code, _, _ = run_cli([
                    "inbox", "approve", "--state", "s.db", "--id", "cap-1",
                    "--actor", "alice", "--actor-kind", "human",
                    "--key-file", str(alice_key),
                    "--second-approver", "bob",
                    "--second-key-file", str(bob_key),
                ])
        self.assertEqual(code, 0)
        self.assertEqual(captured["actor_identity"]["id"], "alice")
        self.assertEqual(captured["actor_identity"]["kind"], "human")
        self.assertEqual(captured["second_actor"]["id"], "bob")
        # Signed envelopes, not bare names (P7).
        self.assertEqual(captured["envelope"]["signer_id"], "alice")
        self.assertEqual(captured["second_envelope"]["signer_id"], "bob")


class DemoSimulationTests(unittest.TestCase):
    def test_demo_labels_simulated_approval_and_seeding(self):
        result = run_demo()
        simulation = result["simulation"]
        self.assertEqual(
            simulation["approval_mode"], "simulated_local_auto_approval")
        self.assertFalse(simulation["real_human_approval"])
        self.assertFalse(simulation["independent_review"])
        self.assertIn("uao.notes-writer", simulation["seeded_components"])
        self.assertTrue(result["ok"])

    def test_demo_reuse_is_labelled_on_same_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            run_demo(state)
            second = run_demo(state)
            self.assertIn(
                "uao.notes-writer", second["simulation"]["reused_components"])
            self.assertEqual(
                sorted(second["simulation"]["reused_grants"]),
                ["read", "write"],
            )

    def test_planted_weaker_component_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            with SQLiteStore(state) as store:
                registry = CapabilityRegistry(store)
                registry.register(Component(
                    id="uao.notes-writer", kind=ComponentKind.TOOL,
                    name="Notes Writer", version="0.1.0",
                    operations=(
                        Operation(id="write_note",
                                  component_id="uao.notes-writer",
                                  name="Write note"),  # approval dropped
                    ),
                ))
            with self.assertRaises(ValidationError):
                build_demo_system(state)


if __name__ == "__main__":
    unittest.main()
