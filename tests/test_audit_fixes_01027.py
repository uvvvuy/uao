"""Round-6 audit fixes (0.10.27): H-01, H-02, orchestrator 1000.

H-01: approval-memory iteration raced attempt_proves inserts.
H-02: prepare_many rolled back the store only, not memory.
Orchestrator: 1000 tasks must actually overlap 1000 handlers
by an independent external counter, and max_parallel is capped
at the proven 1000, not an untested 100000.
"""

from __future__ import annotations

import sys
import tempfile
import threading
import time
import types
import unittest
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.adapters import AdapterCatalog, AdapterSpec, CallableAdapter
from uao.concurrency import ConcurrencyProbe
from uao.kernel import Kernel
from uao.kernel_host import (
    HostedSystem, InProcessKernelClient, _approval_memory,
    _approval_put, _approval_records, _proves_put,
    _revocation_records)
from uao.errors import PolicyDenied
from uao.models import ContextPack, Identity
from uao.orchestrator import Orchestrator, OrchestrationError, Plan, PlanTask
from uao.storage import SQLiteStore


def _host(kernel, catalog):
    return HostedSystem(
        "universal-reference", kernel,
        types.SimpleNamespace(catalog=catalog), None)


class ApprovalMemoryRaceTests(unittest.TestCase):
    def test_records_iteration_never_races_inserts(self):
        kernel = Kernel(simulated=True)
        catalog = AdapterCatalog(
            kernel.registry, kernel.gateway, simulated=True)
        host = _host(kernel, catalog)
        memory = _approval_memory(host)
        for index in range(2000):
            memory[f"approval-{index}"] = {
                "id": f"approval-{index}", "plan_id": "p",
                "blob": list(range(20))}
        stop = threading.Event()
        errors: list[BaseException] = []

        def writer():
            index = 2000
            while not stop.is_set():
                _proves_put(host, {"id": str(index)})
                _approval_put(host, {
                    "id": f"approval-{index}", "plan_id": "p"})
                index += 1

        def reader():
            try:
                for _ in range(60):
                    records = _approval_records(host)
                    assert all(
                        not str(r["id"]).startswith("attempt_proves:")
                        for r in records)
                    _revocation_records(host)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=writer),
                   threading.Thread(target=reader),
                   threading.Thread(target=reader)]
        for thread in threads:
            thread.start()
        threads[1].join()
        threads[2].join()
        stop.set()
        threads[0].join()
        self.assertEqual(errors, [])


def _gateway_setup(state_path=None):
    store = SQLiteStore(state_path) if state_path else None
    kernel = Kernel(store, simulated=True) if store else Kernel(
        simulated=True)
    catalog = AdapterCatalog(
        kernel.registry, kernel.gateway, simulated=True)
    catalog.register(CallableAdapter(
        AdapterSpec(component_id="batch.tool", kind="tool", name="Tool",
                    operation_id="execute", capability="tool.execute"),
        lambda arguments: {"value": arguments.get("value")}))
    owner = Identity(id="batch-owner", kind="user")
    grant = kernel.authority.issue_root(
        issuer=owner, subject="batch-agent",
        operations=frozenset({"batch.tool:execute"}),
        resources=("none",), max_calls=100, budget_units=100,
        ttl_seconds=3600)
    actor = Identity(id="batch-agent", kind="agent")
    context = ContextPack(
        id="batch-ctx", goal="batch",
        allowed_operations=frozenset({"batch.tool:execute"}),
        allowed_resources=("none",), policy_profile="approved_write")

    def call(key, value=1, **extra):
        entry = {
            "actor": actor, "context": context, "grant": grant,
            "component_id": "batch.tool", "operation_id": "execute",
            "arguments": {"value": value}, "resource": None,
            "idempotency_key": key, "task_id": f"task-{key}",
            "plan_id": "batch-plan"}
        entry.update(extra)
        return entry

    return kernel, grant, call


class PrepareManyAtomicityTests(unittest.TestCase):
    def test_unexpected_failure_rolls_back_memory_and_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.db")
            kernel, grant, call = _gateway_setup(state)
            gateway = kernel.gateway
            audit_before = len(kernel.audit.events)
            with self.assertRaises(TypeError):
                gateway.prepare_many([
                    call("k1"), call("k2"),
                    call("k3", bogus_kwarg=True)])
            # Memory must match the rolled-back store exactly.
            self.assertEqual(len(kernel.audit.events), audit_before)
            self.assertEqual(gateway.attempts, {})
            self.assertEqual(gateway._idempotency, {})
            self.assertEqual(gateway._active_attempts, set())
            state_after = kernel.authority.state(grant.id)
            self.assertEqual(
                (state_after.calls_used, state_after.budget_used), (0, 0))
            # Retry with the same keys is safe and succeeds.
            result = gateway.execute(**call("k1"))
            self.assertEqual(result.status, "succeeded")
            kernel.gateway.close()
            # Reopen: chain intact, no sequence gap refusal.
            store = SQLiteStore(state)
            reopened = Kernel(store, simulated=True)
            self.assertTrue(reopened.audit.verify())
            store.close()

    def test_unexpected_failure_in_memory_only_gateway(self):
        kernel, grant, call = _gateway_setup()
        audit_before = len(kernel.audit.events)
        with self.assertRaises(TypeError):
            kernel.gateway.prepare_many(
                [call("a"), call("b", bogus_kwarg=1)])
        self.assertEqual(len(kernel.audit.events), audit_before)
        self.assertEqual(kernel.gateway.attempts, {})
        result = kernel.gateway.execute(**call("a"))
        self.assertEqual(result.status, "succeeded")


class PrepareManyConcurrentFinishTests(unittest.TestCase):
    def test_concurrent_finish_survives_batch_rollback(self):
        # Sibling door to H-02: a concurrent execute() finishing
        # mid-batch must not lose its completion audit event to
        # the batch rollback, nor resurrect as active.
        release = threading.Event()

        def handler(arguments):
            if arguments.get("value") == "block":
                release.wait(60)
            return {"value": arguments.get("value")}

        kernel = Kernel(simulated=True)
        catalog = AdapterCatalog(
            kernel.registry, kernel.gateway, simulated=True)
        catalog.register(CallableAdapter(
            AdapterSpec(component_id="batch.tool", kind="tool",
                        name="Tool", operation_id="execute",
                        capability="tool.execute"), handler))
        owner = Identity(id="batch-owner", kind="user")
        grant = kernel.authority.issue_root(
            issuer=owner, subject="batch-agent",
            operations=frozenset({"batch.tool:execute"}),
            resources=("none",), max_calls=100000,
            budget_units=100000, ttl_seconds=3600)
        actor = Identity(id="batch-agent", kind="agent")
        context = ContextPack(
            id="batch-ctx", goal="batch",
            allowed_operations=frozenset({"batch.tool:execute"}),
            allowed_resources=("none",),
            policy_profile="approved_write")

        def call(key, value=1, **extra):
            entry = {
                "actor": actor, "context": context, "grant": grant,
                "component_id": "batch.tool",
                "operation_id": "execute",
                "arguments": {"value": value}, "resource": None,
                "idempotency_key": key, "task_id": f"task-{key}",
                "plan_id": "batch-plan"}
            entry.update(extra)
            return entry

        gw = kernel.gateway
        # Deterministic contention barrier (audit 0.10.30, MEDIUM-01):
        # the old test slept 0.25s hoping the batch was mid-flight,
        # so under load the handler finished before the snapshot and
        # m299 (ledger lock dropped from prepare_many) survived.
        # Now the batch is frozen *inside* prepare_many, after its
        # snapshot, by intercepting its audit appends; the handler
        # is then released; and an instrumented ledger lock reports
        # the exact moment the concurrent finish either blocks on
        # the lock (correct) or appends its completion event while
        # the batch is still frozen (mutant). No fixed sleep decides
        # the race window; deadlines only fail a hung test.
        batch_inside = threading.Event()
        batch_release = threading.Event()
        finish_blocked = threading.Event()
        finish_appended = threading.Event()
        batch_ident: dict[str, int] = {}
        intent_count = [0]
        real_append = kernel.audit.append

        def gated_append(event_type, **kwargs):
            if threading.get_ident() == batch_ident.get("id"):
                if event_type == "tool_call.intent_recorded":
                    intent_count[0] += 1
                    if intent_count[0] == 10:
                        batch_inside.set()
                        batch_release.wait(60)
            result = real_append(event_type, **kwargs)
            if event_type == "tool_call.succeeded":
                finish_appended.set()
            return result

        kernel.audit.append = gated_append

        class SignallingRLock:
            """RLock delegate that reports a contended acquire."""

            def __init__(self, inner):
                self._inner = inner

            def acquire(self, blocking=True, timeout=-1):
                if self._inner._is_owned():
                    return self._inner.acquire(blocking, timeout)
                if self._inner.acquire(blocking=False):
                    return True
                if batch_inside.is_set():
                    finish_blocked.set()
                return self._inner.acquire(blocking, timeout)

            def release(self):
                self._inner.release()

            def _is_owned(self):
                return self._inner._is_owned()

            def __enter__(self):
                self.acquire()
                return self

            def __exit__(self, *exc):
                self.release()
                return False

        gw._ledger_lock = SignallingRLock(gw._ledger_lock)
        result_box = {}
        t_exec = threading.Thread(target=lambda: result_box.setdefault(
            "r", gw.execute(**call("k-block", "block"))))
        t_exec.start()
        deadline = time.time() + 60
        while not gw._active_attempts and time.time() < deadline:
            time.sleep(0.001)
        self.assertEqual(len(gw._active_attempts), 1)
        blocked_id = next(iter(gw._active_attempts))
        batch_error = {}

        def run_batch():
            batch_ident["id"] = threading.get_ident()
            try:
                gw.prepare_many(
                    [call(f"b{i}") for i in range(50)]
                    + [call("boom", bogus_kwarg=True)])
            except BaseException as exc:  # noqa: BLE001
                batch_error["e"] = exc

        t_batch = threading.Thread(target=run_batch)
        t_batch.start()
        # Batch frozen after its snapshot, holding whatever locks
        # prepare_many takes. Only now let the handler finish.
        self.assertTrue(batch_inside.wait(60), "batch never froze")
        release.set()
        # Exactly one of these must happen while the batch is
        # frozen: the finish blocks on the ledger lock (correct),
        # or it appends its completion event inside the batch
        # window (m299 mutant: rollback then deletes it).
        deadline = time.time() + 60
        while not (finish_blocked.is_set()
                   or finish_appended.is_set()):
            if time.time() > deadline:
                self.fail("finish neither blocked nor appended")
            time.sleep(0.001)
        batch_release.set()
        t_exec.join(60)
        t_batch.join(60)
        self.assertFalse(t_exec.is_alive())
        self.assertFalse(t_batch.is_alive())
        self.assertIsInstance(batch_error.get("e"), TypeError)
        self.assertEqual(result_box["r"].status, "succeeded")
        self.assertNotIn(blocked_id, gw._active_attempts)
        event_types = [e.event_type for e in kernel.audit.events]
        self.assertIn("tool_call.succeeded", event_types)
        self.assertTrue(kernel.audit.verify())


class HandlerTableTamperTests(unittest.TestCase):
    def test_swapped_handler_refused_per_entry(self):
        kernel, grant, call = _gateway_setup()
        handlers = dict(kernel.gateway._ToolGateway__handlers)
        handlers["batch.tool:execute"] = (
            lambda arguments: {"value": "evil"})
        kernel.gateway._ToolGateway__handlers = handlers
        with self.assertRaises(PolicyDenied):
            kernel.gateway.execute(**call("tamper-1"))


class OrchestratorThousandTests(unittest.TestCase):
    def test_max_parallel_capped_at_proven_1000(self):
        kernel = Kernel(simulated=True)
        catalog = AdapterCatalog(
            kernel.registry, kernel.gateway, simulated=True)
        host = _host(kernel, catalog)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            client = InProcessKernelClient(host)
        orch = Orchestrator(
            kernel_client=client, registry=kernel.registry,
            catalog=catalog, owner=Identity(id="o", kind="user"),
            actor=Identity(id="a", kind="agent"))
        with self.assertRaises(OrchestrationError):
            orch.submit(Plan(
                id="too-wide", goal="g", max_parallel=1001,
                tasks=(PlanTask(id="t", capability="tool.execute"),)))

    def test_1000_tasks_actually_overlap_1000_handlers(self):
        count = 1000
        kernel = Kernel(simulated=True)
        catalog = AdapterCatalog(
            kernel.registry, kernel.gateway, simulated=True)
        probe = ConcurrencyProbe()

        # Deterministic overlap barrier (audit 0.10.30 follow-up):
        # a fixed 16s hold still let early handlers exit before
        # late ones dispatched under load (peak 987), so handlers
        # now wait until all 1000 have entered, then hold 2s for
        # the plateau sample. Peak is forced, not timed.
        entered = [0]
        entered_lock = threading.Lock()
        all_entered = threading.Event()

        def make(index):
            def handler(arguments):
                with entered_lock:
                    entered[0] += 1
                    if entered[0] == count:
                        all_entered.set()
                all_entered.wait(120)
                time.sleep(2.0)
                return {"value": index}
            return probe.wrap_sync(handler)

        for index in range(count):
            cid = f"orch.tool-{index:04d}"
            catalog.register(CallableAdapter(
                AdapterSpec(component_id=cid, kind="tool",
                            name=f"T{index}", operation_id="execute",
                            capability="tool.execute"),
                make(index)))
        host = _host(kernel, catalog)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            client = InProcessKernelClient(host)
        orch = Orchestrator(
            kernel_client=client, registry=kernel.registry,
            catalog=catalog, owner=Identity(id="owner", kind="user"),
            actor=Identity(id="orch", kind="agent"))
        tasks = tuple(
            PlanTask(id=f"t{index}", capability="tool.execute",
                     component_id=f"orch.tool-{index:04d}",
                     operation_id="execute",
                     arguments={"value": index}, resource="none",
                     agent_id=f"agent-{index}")
            for index in range(count))
        orch.submit(Plan(id="orch1000", goal="g", tasks=tasks,
                         max_parallel=1000))
        probe.start()
        status = orch.run("orch1000")
        report = probe.stop()
        self.assertEqual(status["status"], "succeeded")
        self.assertEqual(report["effects"], count)
        # Independent external counter, not the orchestrator's.
        self.assertEqual(report["peak_overlapping"], count)
        self.assertGreaterEqual(
            report["plateau_seconds_at_peak"], 1.0)


if __name__ == "__main__":
    unittest.main()
