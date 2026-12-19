"""Adapter SDK, DAG orchestrator, human tasks, and local scale proof."""

from __future__ import annotations

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests._support import simulated_kernel_client
from uao.adapters import (
    AdapterCatalog,
    AdapterSpec,
    CallableAdapter,
    HttpAdapter,
    HumanTaskService,
    SubprocessAdapter,
)
from uao.errors import AdapterError, OrchestrationError, UnknownOutcomeError, ValidationError
from uao.gateway import ToolGateway
from uao.models import Identity, SideEffect
from uao.orchestrator import Orchestrator, Plan, PlanTask
from uao.registry import CapabilityRegistry
from uao.scale import run_scale_test
from uao.scenarios import build_universal_system, run_acceptance
from uao.security import ApprovalStore, AuditLog, DelegationAuthority
from uao.storage import SQLiteStore


def make_system(store=None):
    registry = CapabilityRegistry(store)
    approvals = ApprovalStore(store, simulated=True)
    audit = AuditLog(store)
    authority = DelegationAuthority(store)
    gateway = ToolGateway(registry, approvals=approvals, audit=audit,
                          store=store, authority=authority)
    catalog = AdapterCatalog(registry, gateway, store=store, simulated=True)
    orchestrator = Orchestrator(
        kernel_client=simulated_kernel_client(registry=registry, gateway=gateway, catalog=catalog, authority=authority, approvals=approvals, audit=audit, store=store), registry=registry, catalog=catalog, owner=Identity(id="owner", kind="user"),
        actor=Identity(id="orchestrator", kind="agent"),
        approver=Identity(id="approver", kind="human"),
        # Explicit external-approval simulation: approver identity alone
        # never self-approves.
        approval_provider=lambda _op, _digest: Identity(id="approver", kind="human"), approval_mode="simulated",
        store=store,
    )
    return registry, gateway, catalog, orchestrator, audit


def spec(cid, capability, **kwargs):
    return AdapterSpec(
        component_id=cid,
        kind=kwargs.pop("kind", "tool"),
        name=cid,
        operation_id=kwargs.pop("operation_id", "execute"),
        capability=capability,
        **kwargs,
    )



def _attest(gateway, case_id, resolution, result=None):
    """Register the operator in the *kernel* registry and sign.

    A caller-built registry is never trusted (R3a); the envelope must
    verify against gateway.principals, and a confirmed result must be
    bound by its signed digest (R4).
    """
    from uao.canonical import digest, scrub_value
    from uao.gateway import Evidence
    principals = gateway.principals
    if principals.get("operator") is None:
        principals.register(Identity(id="operator", kind="human"),
                            controller="operator", key_bytes=b"o" * 40)
    payload = {"case_id": case_id, "resolution": resolution}
    if result is not None:
        payload["result_digest"] = digest(scrub_value(result))
    envelope = principals.sign("operator", purpose="reconcile",
                               payload=payload)
    return Evidence(kind="human_attestation", ref="signed", envelope=envelope)

class AdapterTests(unittest.TestCase):
    def test_subprocess_allowlist_no_shell_and_json(self):
        adapter = SubprocessAdapter(
            spec("tool.code", "code.check"),
            [sys.executable, "-c",
             "import json,sys; d=json.load(sys.stdin); print(json.dumps({'echo': d['x']}))"],
            allowed_executables=frozenset({sys.executable}),
        )
        self.assertEqual(adapter.execute({"x": "a; rm -rf /"}), {"echo": "a; rm -rf /"})
        with self.assertRaises(ValidationError):
            SubprocessAdapter(
                spec("tool.bad", "bad"),
                ["/bin/sh", "-c", "echo hi"],
                allowed_executables=frozenset({sys.executable}),
            )

    def test_http_ssrf_guards(self):
        with self.assertRaises(ValidationError):
            HttpAdapter(
                spec("svc.x", "svc.call", kind="service"),
                "http://169.254.169.254",
                allowed_origins=frozenset({"http://169.254.169.254"}),
            )
        with self.assertRaises(ValidationError):
            HttpAdapter(
                spec("svc.y", "svc.call", kind="service"),
                "https://example.com",
                allowed_origins=frozenset({"https://other.example"}),
            )

    def test_human_task_evidence_and_actor(self):
        service = HumanTaskService()
        task = service.assign(title="Review", assignee="company-1", assignee_kind="company")
        with self.assertRaises(AdapterError):
            service.complete(task.id, actor="someone-else", evidence={"ref": "x"})
        with self.assertRaises(AdapterError):
            service.complete(task.id, actor="company-1", evidence={})
        service.accept(task.id, actor="company-1")
        done = service.complete(task.id, actor="company-1", evidence={"report": "evidence://1"})
        self.assertEqual(done.status, "completed")
        self.assertEqual(len(done.history), 3)


class OrchestratorTests(unittest.TestCase):
    def test_dag_parallel_templates_and_selection(self):
        _, _, catalog, orchestrator, audit = make_system()
        catalog.register(CallableAdapter(
            spec("tool.a", "work", quality=0.9), lambda a: {"value": a["value"] + 1}))
        catalog.register(CallableAdapter(
            spec("tool.b", "work", quality=0.5), lambda a: {"value": -1}))
        plan = Plan(id="p1", goal="g", max_parallel=2, tasks=(
            PlanTask(id="one", capability="work", arguments={"value": 1}, resource="tasks/1"),
            PlanTask(id="two", capability="work", arguments={"value": "$one.value"},
                     depends_on=("one",), resource="tasks/2"),
        ))
        orchestrator.submit(plan)
        status = orchestrator.run("p1")
        self.assertEqual(status["status"], "succeeded")
        self.assertEqual(status["tasks"][1]["result"]["value"], 3)
        self.assertEqual(status["tasks"][0]["selected_operation"], "tool.a:execute")
        self.assertTrue(audit.verify())

    def test_cycle_rejected(self):
        _, _, catalog, orchestrator, _ = make_system()
        catalog.register(CallableAdapter(spec("tool.a", "work"), lambda a: {}))
        plan = Plan(id="cyc", goal="g", tasks=(
            PlanTask(id="a", capability="work", depends_on=("b",)),
            PlanTask(id="b", capability="work", depends_on=("a",)),
        ))
        with self.assertRaises(OrchestrationError):
            orchestrator.submit(plan)

    def test_retry_feedback_switches_capability(self):
        _, _, catalog, orchestrator, _ = make_system()
        catalog.register(CallableAdapter(
            spec("tool.flaky", "work", quality=0.99),
            lambda a: (_ for _ in ()).throw(RuntimeError("boom"))))
        catalog.register(CallableAdapter(
            spec("tool.steady", "work", quality=0.6), lambda a: {"ok": True}))
        plan = Plan(id="p2", goal="g", tasks=(
            PlanTask(id="t", capability="work", retries=1, resource="tasks/t"),))
        orchestrator.submit(plan)
        status = orchestrator.run("p2")
        self.assertEqual(status["status"], "succeeded")
        self.assertEqual(status["tasks"][0]["selected_operation"], "tool.steady:execute")
        self.assertTrue(status["feedback"])
        health = catalog.health["tool.flaky:execute"]
        self.assertEqual(health.failures, 1)

    def test_failure_compensates_reversible_write(self):
        _, _, catalog, orchestrator, _ = make_system()
        shared = {}
        catalog.register(CallableAdapter(
            spec("tool.writer", "notes.write", operation_id="write",
                 side_effect=SideEffect.REVERSIBLE_WRITE, approval_required=True,
                 resource_template="notes/{id}"),
            lambda a: shared.update({a["id"]: a["text"]}) or {"id": a["id"]}))
        catalog.register(CallableAdapter(
            spec("tool.writer", "notes.rollback", operation_id="rollback",
                 side_effect=SideEffect.REVERSIBLE_WRITE, approval_required=True,
                 resource_template="notes/{id}"),
            lambda a: {"rolled_back": shared.pop(a["id"], None) is not None}))
        catalog.register(CallableAdapter(
            spec("tool.fail", "fail"),
            lambda a: (_ for _ in ()).throw(RuntimeError("later failure"))))
        plan = Plan(id="p3", goal="g", tasks=(
            PlanTask(id="write", capability="notes.write",
                     arguments={"id": "n1", "text": "x"}, resource="notes/n1",
                     compensation={"component_id": "tool.writer",
                                   "operation_id": "rollback",
                                   "arguments": {"id": "n1"},
                                   "resource": "notes/n1"}),
            PlanTask(id="boom", capability="fail", depends_on=("write",),
                     resource="tasks/boom"),
        ))
        orchestrator.submit(plan)
        status = orchestrator.run("p3")
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["tasks"][0]["status"], "compensated")
        self.assertEqual(shared, {})

    def test_policy_denial_not_retried(self):
        _, _, catalog, orchestrator, _ = make_system()
        calls = []
        catalog.register(CallableAdapter(
            spec("tool.writer", "notes.write",
                 side_effect=SideEffect.REVERSIBLE_WRITE, approval_required=True,
                     resource_template="notes/w"),
            lambda a: calls.append(1) or {}))
        # No approver/provider configured -> waiting_approval, never a bypass.
        orchestrator.approver = None
        orchestrator.approval_provider = None
        plan = Plan(id="p4", goal="g", tasks=(
            PlanTask(id="w", capability="notes.write", resource="notes/w", retries=3),))
        orchestrator.submit(plan)
        status = orchestrator.run("p4")
        self.assertEqual(status["status"], "waiting")
        self.assertEqual(status["tasks"][0]["status"], "waiting_approval")
        self.assertEqual(calls, [])

    def test_unknown_outcome_blocks_and_reconciles(self):
        _, gateway, catalog, orchestrator, _ = make_system()

        def unknown(arguments):
            raise UnknownOutcomeError("effect may have happened")

        catalog.register(CallableAdapter(spec("tool.unknown", "unknown"), unknown))
        plan = Plan(id="p5", goal="g", tasks=(
            PlanTask(id="u", capability="unknown", resource="tasks/u", retries=3),))
        orchestrator.submit(plan)
        status = orchestrator.run("p5")
        self.assertEqual(status["tasks"][0]["status"], "blocked_unknown")
        self.assertEqual(len(gateway.reconciliation_cases), 1)
        case = next(iter(gateway.reconciliation_cases.values()))
        evidence = _attest(gateway, case.id, "failed")
        gateway.reconcile(
            case.id, resolution="failed", evidence=evidence,
        )
        self.assertEqual(case.status, "resolved_failed")

    def test_resource_write_conflict_serialized(self):
        _, _, catalog, orchestrator, _ = make_system()
        active = {"now": 0, "max": 0}
        lock = threading.Lock()

        def writer(arguments):
            with lock:
                active["now"] += 1
                active["max"] = max(active["max"], active["now"])
            time.sleep(0.05)
            with lock:
                active["now"] -= 1
            return {"ok": True}

        catalog.register(CallableAdapter(
            spec("tool.writer", "notes.write",
                 side_effect=SideEffect.REVERSIBLE_WRITE, approval_required=True,
                     resource_template="notes/shared"),
            writer))
        plan = Plan(id="p6", goal="g", max_parallel=4, tasks=tuple(
            PlanTask(id=f"w{i}", capability="notes.write",
                     resource="notes/shared", arguments={"i": i})
            for i in range(4)
        ))
        orchestrator.submit(plan)
        status = orchestrator.run("p6")
        self.assertEqual(status["status"], "succeeded")
        self.assertEqual(active["max"], 1)

    def test_timeout_is_unknown_not_clean_failure(self):
        _, _, catalog, orchestrator, _ = make_system()
        catalog.register(CallableAdapter(
            spec("tool.slow", "slow"),
            lambda a: time.sleep(0.4) or {"ok": True}))
        plan = Plan(id="p7", goal="g", tasks=(
            PlanTask(id="s", capability="slow", resource="tasks/s",
                     timeout_seconds=0.05, retries=2),))
        orchestrator.submit(plan)
        status = orchestrator.run("p7")
        self.assertEqual(status["tasks"][0]["status"], "blocked_unknown")

    def test_cancel(self):
        _, _, catalog, orchestrator, _ = make_system()
        catalog.register(CallableAdapter(spec("tool.a", "work"), lambda a: {"ok": True}))
        plan = Plan(id="p8", goal="g", tasks=(
            PlanTask(id="t", capability="work", resource="tasks/t"),))
        orchestrator.submit(plan)
        orchestrator.cancel("p8")
        status = orchestrator.run("p8")
        self.assertEqual(status["status"], "cancelled")

    def test_resume_after_reopen_no_duplicate_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            effects = []
            store = SQLiteStore(path)
            _, _, catalog, orchestrator, _ = make_system(store)
            catalog.register(CallableAdapter(
                spec("tool.writer", "notes.write",
                     side_effect=SideEffect.REVERSIBLE_WRITE, approval_required=True,
                     resource_template="notes/{id}"),
                lambda a: effects.append(a["id"]) or {"id": a["id"]}))
            plan = Plan(id="p9", goal="g", tasks=(
                PlanTask(id="w", capability="notes.write",
                         arguments={"id": "n1"}, resource="notes/n1"),))
            orchestrator.submit(plan)
            self.assertEqual(orchestrator.run("p9")["status"], "succeeded")
            store.close()

            # Reopen: plan/task state and gateway attempts are durable;
            # re-running replays instead of repeating the effect.
            store2 = SQLiteStore(path)
            _, _, catalog2, orchestrator2, audit2 = make_system(store2)
            catalog2.register(CallableAdapter(
                spec("tool.writer", "notes.write",
                     side_effect=SideEffect.REVERSIBLE_WRITE, approval_required=True,
                     resource_template="notes/{id}"),
                lambda a: effects.append("duplicate") or {"id": a["id"]}))
            self.assertEqual(orchestrator2.run("p9")["status"], "succeeded")
            self.assertEqual(effects, ["n1"])
            self.assertTrue(audit2.verify())
            store2.close()


class AcceptanceAndScaleTests(unittest.TestCase):
    def test_universal_acceptance_scenario(self):
        report = run_acceptance()
        self.assertEqual(report["first_run_status"], "waiting")
        self.assertEqual(report["company_status"], "succeeded")
        self.assertEqual(report["final_status"], "succeeded")
        self.assertTrue(report["audit_chain_valid"])
        kinds = report["counts"]["components_by_kind"]
        for kind in ("agent", "model", "tool", "library", "algorithm",
                     "workflow", "data_source", "service", "company"):
            self.assertIn(kind, kinds)
        self.assertGreaterEqual(report["http_calls"], 1)

    def test_universal_system_persistent_plan_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            report = run_acceptance(path)
            self.assertEqual(report["final_status"], "succeeded")
            with SQLiteStore(path, read_only=True) as store:
                summary = store.summary()
            self.assertEqual(summary["schema_version"], 4)
            self.assertGreaterEqual(summary["orchestration_plans"], 2)
            self.assertGreaterEqual(summary["human_tasks"], 1)

    def test_scale_proof_1000_agents_1000_tools(self):
        report = run_scale_test(tasks=200, concurrency=16)
        self.assertEqual(report["registered_agents"], 1000)
        self.assertEqual(report["registered_tools"], 1000)
        self.assertEqual(report["approved_components"], report["registered_components"])
        self.assertEqual(report["enabled_components"], report["registered_components"])
        self.assertEqual(report["discovery_shortlist_size"], 5)
        self.assertGreater(report["active_components"], 5)
        self.assertGreater(report["max_concurrent_observed"], 1)
        self.assertEqual(report["tasks_succeeded"] + report["tasks_failed"], 200)
        self.assertTrue(report["audit_chain_valid"])


if __name__ == "__main__":
    unittest.main()
