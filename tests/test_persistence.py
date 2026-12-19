import json
import os
import sqlite3
import subprocess
import time
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tests._support import promote_to_enabled
from uao.demo import DemoAgent, build_demo_system, run_demo
from uao.errors import (
    ApprovalError,
    IdempotencyConflict,
    StorageError,
    UnknownOutcomeBlocked,
    UnknownOutcomeError,
)
from uao.gateway import ToolGateway
from uao.models import (
    Component,
    ComponentKind,
    ContextPack,
    Identity,
    LifecycleState,
    Operation,
    SideEffect,
)
from uao.registry import CapabilityRegistry
from uao.security import ApprovalStore, AuditLog, DelegationAuthority
from uao.storage import SQLiteStore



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

class PersistentDemoTests(unittest.TestCase):
    def test_demo_replays_after_restart_without_duplicate_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            first = run_demo(path)
            second = run_demo(path)
            self.assertFalse(first["write_replayed"])
            self.assertTrue(second["read_replayed"])
            self.assertTrue(second["write_replayed"])
            self.assertEqual(second["write"]["note_id"], first["write"]["note_id"])
            self.assertEqual(second["demo_notes"], 2)
            self.assertEqual(second["persistent_state"]["attempts"], 2)
            self.assertEqual(
                second["persistent_state"]["approvals_by_status"], {"consumed": 1}
            )
            self.assertTrue(second["audit_chain_valid"])

    def test_idempotency_conflict_survives_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            system = build_demo_system(path)
            try:
                DemoAgent(system).write_note("hello", idempotency_key="same")
            finally:
                system.close()
            system = build_demo_system(path)
            try:
                with self.assertRaises(IdempotencyConflict):
                    DemoAgent(system).write_note("different", idempotency_key="same")
                self.assertEqual(len(system.store.notes), 2)
            finally:
                system.close()

    def test_lifecycle_state_and_history_survive_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            store = SQLiteStore(path)
            registry = CapabilityRegistry(store)
            component = Component(
                id="tool.x",
                kind=ComponentKind.TOOL,
                name="X",
                version="1.0.0",
                operations=(Operation(id="run", component_id="tool.x", name="Run"),),
            )
            registry.register(component)
            registry.transition("tool.x", LifecycleState.QUARANTINED, actor="simulated-test")
            store.close()

            store = SQLiteStore(path)
            try:
                registry = CapabilityRegistry(store)
                loaded = registry.get("tool.x")
                self.assertIs(loaded.state, LifecycleState.QUARANTINED)
                self.assertEqual(len(loaded.history), 1)
                promote_to_enabled(registry, "tool.x", actor="simulated-test")
            finally:
                store.close()

            with SQLiteStore(path, read_only=True) as store:
                self.assertEqual(
                    store.summary()["components_by_state"], {"ENABLED": 1}
                )

    def test_consumed_approval_cannot_be_reused_after_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            store = SQLiteStore(path)
            approvals = ApprovalStore(store, simulated=True)
            approval = approvals.request(
                action_digest="sha256:abc", requested_by="agent", summary="x"
            )
            approvals.approve(approval.id, approver=Identity("human", "human"))
            approvals.consume(approval.id, action_digest="sha256:abc")
            store.close()

            store = SQLiteStore(path)
            try:
                approvals = ApprovalStore(store, simulated=True)
                self.assertEqual(approvals.approvals[approval.id].status, "consumed")
                with self.assertRaises(ApprovalError):
                    approvals.consume(approval.id, action_digest="sha256:abc")
            finally:
                store.close()

    def test_second_writer_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            store = SQLiteStore(path)
            try:
                with self.assertRaises(StorageError):
                    SQLiteStore(path)
                # A read-only status view is still allowed.
                with SQLiteStore(path, read_only=True) as reader:
                    self.assertTrue(reader.summary()["audit_chain_valid"])
            finally:
                store.close()


class PersistentGatewayTests(unittest.TestCase):
    def _open_system(self, path, handler):
        store = SQLiteStore(path)
        registry = CapabilityRegistry(store)
        if registry.get("tool.flaky") is None:
            tool = Component(
                id="tool.flaky",
                kind=ComponentKind.TOOL,
                name="Flaky",
                version="1.0.0",
                operations=(
                    Operation(
                        id="send",
                        component_id="tool.flaky",
                        name="Send",
                        side_effect=SideEffect.EXTERNAL_WRITE,
                        approval_required=True,
                        resource_template="external/message",
                    ),
                ),
            )
            registry.register(tool)
            promote_to_enabled(registry, "tool.flaky", actor="simulated-test")
        approvals = ApprovalStore(store, simulated=True)
        audit = AuditLog(store)
        authority = DelegationAuthority(store)
        gateway = ToolGateway(registry, approvals=approvals, audit=audit,
                              store=store, authority=authority)
        gateway.register_handler("tool.flaky:send", handler)
        agent = Identity("agent", "agent")
        context = ContextPack(
            id="ctx",
            goal="send",
            allowed_operations=frozenset({"tool.flaky:send"}),
            allowed_resources=("external/*",),
            policy_profile="approved_write",
        )
        grant = next(
            (g for g in authority.grants.values() if g.subject == agent.id), None
        )
        if grant is None:
            grant = authority.issue_root(
                issuer=Identity("owner", "user"),
                subject=agent.id,
                operations=frozenset({"tool.flaky:send"}),
                resources=("external/*",),
                max_calls=200,
            )
        return store, gateway, agent, context, grant

    def _execute(self, gateway, agent, context, grant, key="k-send", body="hi"):
        if gateway.has_attempt(
            actor_id=agent.id, operation_key="tool.flaky:send", idempotency_key=key
        ):
            return gateway.execute(
                actor=agent,
                context=context,
                grant=grant,
                component_id="tool.flaky",
                operation_id="send",
                arguments={"body": body},
                resource="external/message",
                idempotency_key=key,
            )
        action_digest = gateway.action_digest_for(
            actor=agent,
            context=context,
            component_id="tool.flaky",
            operation_id="send",
            resource="external/message",
            arguments={"body": body},
            idempotency_key=key,
        )
        approval = gateway.approvals.request(
            action_digest=action_digest, requested_by=agent.id, summary="send"
        )
        gateway.approvals.approve(approval.id, approver=Identity("human", "human"))
        return gateway.execute(
            actor=agent,
            context=context,
            grant=grant,
            component_id="tool.flaky",
            operation_id="send",
            arguments={"body": body},
            resource="external/message",
            idempotency_key=key,
            approval_id=approval.id,
        )

    def test_unknown_outcome_blocks_after_restart_until_reconciled(self):
        calls = {"count": 0}

        def handler(arguments):
            calls["count"] += 1
            raise UnknownOutcomeError("connection dropped after dispatch")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            store, gateway, agent, context, grant = self._open_system(path, handler)
            with self.assertRaises(UnknownOutcomeBlocked):
                self._execute(gateway, agent, context, grant)
            store.close()

            store, gateway, agent, context, grant = self._open_system(path, handler)
            try:
                self.assertEqual(calls["count"], 1)
                with self.assertRaises(UnknownOutcomeBlocked):
                    self._execute(gateway, agent, context, grant)
                self.assertEqual(calls["count"], 1)
                case = next(iter(gateway.reconciliation_cases.values()))
                self.assertEqual(case.status, "open")
                evidence = _attest(gateway, case.id, "succeeded",
                                   result={"delivered": True})
                gateway.reconcile(
                    case.id, resolution="succeeded", evidence=evidence,
                    confirmed_result={"delivered": True},
                )
                replay = self._execute(gateway, agent, context, grant)
                self.assertTrue(replay.replayed)
                self.assertEqual(replay.result, {"delivered": True})
                self.assertEqual(calls["count"], 1)
                self.assertTrue(gateway.audit.verify())
            finally:
                store.close()

    def test_interrupted_running_attempt_recovers_as_unknown_not_redispatch(self):
        calls = {"count": 0}

        def handler(arguments):
            calls["count"] += 1
            # BaseException simulates process death after intent was
            # committed but before an outcome could be recorded.
            raise SystemExit("simulated process death")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            store, gateway, agent, context, grant = self._open_system(path, handler)
            with self.assertRaises(SystemExit):
                self._execute(gateway, agent, context, grant)
            store.close()

            store, gateway, agent, context, grant = self._open_system(path, handler)
            try:
                attempt = next(iter(gateway.attempts.values()))
                self.assertEqual(attempt.status, "unknown_outcome")
                self.assertEqual(len(gateway.reconciliation_cases), 1)
                with self.assertRaises(UnknownOutcomeBlocked):
                    self._execute(gateway, agent, context, grant)
                self.assertEqual(calls["count"], 1)
                self.assertTrue(gateway.audit.verify())
            finally:
                store.close()


    def test_killed_process_recovers_unknown_without_redispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            path = tmp_path / "uao.db"
            marker = tmp_path / "handler-started"
            src = Path(__file__).resolve().parents[1] / "src"
            script = f"""
import sys, time
from pathlib import Path
sys.path.insert(0, {str(src)!r})
from uao.gateway import ToolGateway
from uao.models import Component, ComponentKind, ContextPack, Identity, Operation, SideEffect
from uao.registry import CapabilityRegistry
from uao.security import ApprovalStore, AuditLog, DelegationAuthority
from uao.storage import SQLiteStore

store = SQLiteStore({str(path)!r})
registry = CapabilityRegistry(store)
tool = Component(id="tool.flaky", kind=ComponentKind.TOOL, name="Flaky", version="1.0.0",
    operations=(Operation(id="send", component_id="tool.flaky", name="Send",
        side_effect=SideEffect.EXTERNAL_WRITE, approval_required=True,
        resource_template="external/message"),))
registry.register(tool)
from uao.kernel.bootstrap import activate_components
activate_components(registry, "tool.flaky", actor="simulated-test")
authority = DelegationAuthority(store)
gateway = ToolGateway(registry, approvals=ApprovalStore(store, simulated=True), audit=AuditLog(store), store=store, authority=authority)
def handler(arguments):
    Path({str(marker)!r}).write_text("started", encoding="utf-8")
    time.sleep(60)
    return {{"delivered": True}}
gateway.register_handler("tool.flaky:send", handler)
agent = Identity("agent", "agent")
context = ContextPack(id="ctx", goal="send", allowed_operations=frozenset({{"tool.flaky:send"}}),
    allowed_resources=("external/*",), policy_profile="approved_write")
grant = authority.issue_root(issuer=Identity("owner", "user"), subject=agent.id,
    operations=frozenset({{"tool.flaky:send"}}), resources=("external/*",), max_calls=200)
digest = gateway.action_digest_for(actor=agent, context=context, component_id="tool.flaky", operation_id="send", resource="external/message",
    arguments={{"body": "hi"}}, idempotency_key="k-send")
approval = gateway.approvals.request(action_digest=digest, requested_by=agent.id, summary="send")
gateway.approvals.approve(approval.id, approver=Identity("human", "human"))
gateway.execute(actor=agent, context=context, grant=grant, component_id="tool.flaky",
    operation_id="send", arguments={{"body": "hi"}}, resource="external/message",
    idempotency_key="k-send", approval_id=approval.id)
"""
            process = subprocess.Popen(
                [sys.executable, "-c", script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.time() + 10
                while not marker.exists() and time.time() < deadline:
                    if process.poll() is not None:
                        break
                    time.sleep(0.02)
                self.assertTrue(marker.exists(), "handler never started")
                process.kill()
                process.communicate(timeout=10)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=10)

            calls = {"count": 0}
            def handler(arguments):
                calls["count"] += 1
                return {"delivered": True}

            store, gateway, agent, context, grant = self._open_system(path, handler)
            try:
                attempt = next(iter(gateway.attempts.values()))
                self.assertEqual(attempt.status, "unknown_outcome")
                with self.assertRaises(UnknownOutcomeBlocked):
                    self._execute(gateway, agent, context, grant)
                self.assertEqual(calls["count"], 0)
                self.assertTrue(gateway.audit.verify())
            finally:
                store.close()

    def test_approval_digest_mismatch_reserves_nothing(self):
        calls = {"count": 0}

        def handler(arguments):
            calls["count"] += 1
            return {"delivered": True}

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            store, gateway, agent, context, grant = self._open_system(path, handler)
            try:
                approval = gateway.approvals.request(
                    action_digest="sha256:wrong",
                    requested_by=agent.id,
                    summary="wrong action",
                )
                gateway.approvals.approve(
                    approval.id, approver=Identity("human", "human")
                )
                with self.assertRaises(ApprovalError):
                    gateway.execute(
                        actor=agent,
                        context=context,
                        grant=grant,
                        component_id="tool.flaky",
                        operation_id="send",
                        arguments={"body": "hi"},
                        resource="external/message",
                        idempotency_key="k-send",
                        approval_id=approval.id,
                    )
                self.assertEqual(calls["count"], 0)
                self.assertEqual(gateway.attempts, {})
                self.assertEqual(
                    gateway.approvals.approvals[approval.id].status, "approved"
                )
                result = self._execute(gateway, agent, context, grant)
                self.assertEqual(result.status, "succeeded")
                self.assertEqual(calls["count"], 1)
            finally:
                store.close()

    def test_100_tasks_across_20_restarts_without_duplicate_effects(self):
        calls = {"count": 0}

        def handler(arguments):
            calls["count"] += 1
            return {"delivered": True, "body": arguments["body"]}

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            completed = 0
            for restart in range(20):
                store, gateway, agent, context, grant = self._open_system(path, handler)
                try:
                    for offset in range(5):
                        index = restart * 5 + offset
                        result = self._execute(
                            gateway,
                            agent,
                            context,
                            grant,
                            key=f"task-{index}",
                            body=f"message-{index}",
                        )
                        self.assertFalse(result.replayed)
                        completed += 1
                    # Replay the last task of this batch after every
                    # restart boundary; the handler must not run again.
                    before = calls["count"]
                    replay = self._execute(
                        gateway,
                        agent,
                        context,
                        grant,
                        key=f"task-{restart * 5 + 4}",
                        body=f"message-{restart * 5 + 4}",
                    )
                    self.assertTrue(replay.replayed)
                    self.assertEqual(calls["count"], before)
                    self.assertTrue(gateway.audit.verify())
                finally:
                    store.close()
            self.assertEqual(completed, 100)
            self.assertEqual(calls["count"], 100)
            with SQLiteStore(path, read_only=True) as store:
                summary = store.summary()
            self.assertEqual(summary["attempts"], 100)
            self.assertEqual(summary["attempts_by_status"], {"succeeded": 100})
            self.assertEqual(summary["approvals_by_status"], {"consumed": 100})
            self.assertTrue(summary["audit_chain_valid"])


class CorruptStoreTests(unittest.TestCase):
    def test_non_sqlite_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            path.write_text("this is not sqlite", encoding="utf-8")
            with self.assertRaises(StorageError):
                SQLiteStore(path)

    def test_unsupported_schema_version_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            with SQLiteStore(path):
                pass
            conn = sqlite3.connect(path)
            conn.execute("UPDATE metadata SET value='999' WHERE key='schema_version'")
            conn.execute("PRAGMA user_version = 999")
            conn.commit()
            conn.close()
            with self.assertRaises(StorageError):
                SQLiteStore(path)
            with self.assertRaises(StorageError):
                SQLiteStore(path, read_only=True)

    def test_tampered_audit_chain_fails_closed_on_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uao.db"
            run_demo(path)
            conn = sqlite3.connect(path)
            row = conn.execute(
                "SELECT payload_json FROM audit_events WHERE sequence=1"
            ).fetchone()
            payload = json.loads(row[0])
            payload["payload"] = {"tampered": True}
            conn.execute(
                "UPDATE audit_events SET payload_json=? WHERE sequence=1",
                (json.dumps(payload),),
            )
            conn.commit()
            conn.close()

            with SQLiteStore(path, read_only=True) as store:
                self.assertFalse(store.verify_audit_chain())
                self.assertFalse(store.summary()["audit_chain_valid"])
            store = SQLiteStore(path)
            try:
                with self.assertRaises(StorageError):
                    AuditLog(store)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
