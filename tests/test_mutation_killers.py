"""Killer tests for the three historically-surviving mutations (P0/P11/P12).

Each test pins a security behaviour that a mutation in
``tests/mutations.json`` removes; ``scripts/mutation-gate.py`` proves the
test actually fails when the mutation is applied.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.schema_validation import check_schema_document, schema_errors
from uao.service import UI_HTML, ApiIdentity, ServiceConfig, UaoService, signed_headers

KEY = b"MutK!ller#9f8e7d6c5b4a3f2e1d0c9b8a"


def make_service(tmp: str, **overrides) -> tuple[UaoService, ApiIdentity]:
    identity = ApiIdentity("operator-1", KEY, frozenset({"operator"}))
    config = ServiceConfig(
        state_path=str(Path(tmp) / "state.db"),
        identities={"operator-1": identity},
        **overrides,
    )
    return UaoService(config), identity


class MutationKillerTests(unittest.TestCase):
    def test_innerhtml_interpolations_all_escaped(self):
        # Every ${...} interpolation inside an innerHTML assignment in the
        # embedded UI script must go through esc(.  Interpolations elsewhere
        # (signing message, fetch URLs) are not HTML sinks and are excluded
        # by only scanning innerHTML statements.
        statements = re.findall(r"\.innerHTML\s*=.*?;", UI_HTML, flags=re.DOTALL)
        self.assertGreaterEqual(len(statements), 4, "expected innerHTML sinks")
        unescaped = []
        total = 0
        for statement in statements:
            for match in re.finditer(r"\$\{", statement):
                total += 1
                if not statement[match.end():].startswith("esc("):
                    unescaped.append(statement[max(0, match.start() - 40):match.start() + 40])
        self.assertGreater(total, 0)
        self.assertEqual(unescaped, [], f"unescaped innerHTML interpolations: {unescaped}")
        # esc itself must neutralise the HTML metacharacters.
        self.assertIn("function esc(", UI_HTML)
        for entity in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;"):
            self.assertIn(entity, UI_HTML)

    def test_unevaluated_properties_is_unsupported_error(self):
        errors = schema_errors(
            {"a": 1, "b": 2},
            {"type": "object", "unevaluatedProperties": False},
        )
        self.assertTrue(errors, "unevaluatedProperties must not be silently ignored")
        self.assertTrue(
            any("unsupported" in error for error in errors), errors
        )

    def test_check_schema_document_rejects_unevaluated_properties(self):
        errors = check_schema_document(
            {"type": "object", "unevaluatedProperties": False}
        )
        self.assertTrue(any("unsupported" in error for error in errors), errors)

    def test_nonce_quota_exceeded_returns_429(self):
        # Per-identity quota (M4): filling one identity's live-nonce quota
        # rejects that identity with 429 and leaves others unaffected.
        with tempfile.TemporaryDirectory() as tmp:
            service, _identity = make_service(tmp, rate_per_minute=1)
            try:
                quota = service.nonce_quota_per_identity
                state = Path(tmp) / "state.db"
                nonce_path = Path(str(state) + ".nonces.json")
                future = time.time() + 3600
                nonce_path.write_text(
                    json.dumps({f"operator-1:filler-{i}": future
                                for i in range(quota)}),
                    encoding="utf-8",
                )
                with self.assertRaises(Exception) as caught:
                    service._consume_nonce_durable(
                        "operator-1", "new-nonce-123", future)
                self.assertEqual(getattr(caught.exception, "status", None), 429)
                self.assertTrue(service._consume_nonce_durable(
                    "other-identity", "new-nonce-123", future))
            finally:
                service.close()

    def test_rate_limit_returns_429(self):
        with tempfile.TemporaryDirectory() as tmp:
            service, identity = make_service(tmp, rate_per_minute=1)
            try:
                for attempt in range(2):
                    headers = signed_headers(
                        identity.id, identity.key, method="GET",
                        path="/api/capabilities", audience="127.0.0.1:8765",
                    )
                    if attempt == 0:
                        service.authenticate(
                            method="GET", path="/api/capabilities",
                            headers=headers, body=b"",
                        )
                    else:
                        with self.assertRaises(Exception) as caught:
                            service.authenticate(
                                method="GET", path="/api/capabilities",
                                headers=headers, body=b"",
                            )
                        self.assertEqual(
                            getattr(caught.exception, "status", None), 429
                        )
            finally:
                service.close()


class Q7MutationKillerTests(unittest.TestCase):
    """Killers for the Q7 mutations (directive 2, R12).

    Each test pins one security check; python3 scripts/mutation-gate.py
    proves the named mutation makes exactly this test fail.
    """

    def _flaky_system(self, handler, *, probe_result=None,
                      input_schema=None):
        from tests._support import promote_to_enabled
        from uao.gateway import ToolGateway
        from uao.models import (
            Component, ComponentKind, ContextPack, Identity, Operation,
            SideEffect,
        )
        from uao.registry import CapabilityRegistry
        from uao.security import ApprovalStore, DelegationAuthority

        operations = [
            Operation(
                id="send", component_id="tool.flaky", name="Send",
                side_effect=SideEffect.EXTERNAL_WRITE,
                approval_required=True,
                resource_template="external/message",
                outcome_probe="probe_send" if probe_result is not None else "",
                input_schema=input_schema,
            )
        ]
        if probe_result is not None:
            operations.append(Operation(
                id="probe_send", component_id="tool.flaky", name="Probe",
                side_effect=SideEffect.READ_ONLY,
                resource_template="external/message",
            ))
        registry = CapabilityRegistry()
        registry.register(Component(
            id="tool.flaky", kind=ComponentKind.TOOL, name="Flaky",
            version="1.0.0", operations=tuple(operations)))
        promote_to_enabled(registry, "tool.flaky", actor="simulated-test")
        authority = DelegationAuthority()
        gateway = ToolGateway(
            registry, approvals=ApprovalStore(simulated=True),
            authority=authority)
        gateway.register_handler("tool.flaky:send", handler)
        if probe_result is not None:
            gateway.register_handler(
                "tool.flaky:probe_send", lambda args: dict(probe_result))
        owner = Identity("owner", "user")
        agent = Identity("agent", "agent")
        context = ContextPack(
            id="ctx", goal="send",
            allowed_operations=frozenset({"tool.flaky:send"}),
            allowed_resources=("external/*",),
            policy_profile="approved_write")
        grant = authority.issue_root(
            issuer=owner, subject=agent.id,
            operations=frozenset({"tool.flaky:send"}),
            resources=("external/*",))
        return gateway, agent, context, grant

    def _execute(self, gateway, agent, context, grant, *, key="k-send",
                 arguments=None):
        from uao.models import Identity

        arguments = {"body": "hi"} if arguments is None else arguments
        action_digest = gateway.action_digest_for(
            actor=agent, context=context, component_id="tool.flaky",
            operation_id="send", resource="external/message",
            arguments=arguments, idempotency_key=key)
        approval = gateway.approvals.request(
            action_digest=action_digest, requested_by=agent.id,
            summary="send")
        gateway.approvals.approve(
            approval.id, approver=Identity("human", "human"))
        return gateway.execute(
            actor=agent, context=context, grant=grant,
            component_id="tool.flaky", operation_id="send",
            arguments=arguments, resource="external/message",
            idempotency_key=key, approval_id=approval.id)

    def test_orchestrator_provider_guard_refuses_human_mode(self):
        # orchestrator-provider-guard-off: an automatic approval
        # provider in human mode is a ValueError, never honoured.
        from uao.models import Identity
        from uao.orchestrator import Orchestrator

        with self.assertRaises(ValueError):
            Orchestrator(
                kernel_client=None, registry=None, catalog=None,
                owner=Identity("owner", "user"),
                actor=Identity("agent", "agent"),
                approval_provider=lambda _op, _digest: Identity(
                    "auto", "human"),
                approval_mode="human")

    def test_probe_contradiction_refused(self):
        # probe-contradiction-off: probe says it did not happen, so
        # resolving as succeeded must be refused.
        from uao.errors import UnknownOutcomeBlocked, ValidationError
        from uao.gateway import Evidence

        def handler(_args):
            from uao.errors import UnknownOutcomeError
            raise UnknownOutcomeError("dropped after dispatch")

        gateway, agent, context, grant = self._flaky_system(
            handler, probe_result={"happened": False})
        with self.assertRaises(UnknownOutcomeBlocked):
            self._execute(gateway, agent, context, grant)
        case = next(iter(gateway.reconciliation_cases.values()))
        with self.assertRaises(ValidationError):
            gateway.reconcile(
                case.id, resolution="succeeded",
                evidence=Evidence(kind="probe", ref="auto"))
        self.assertEqual(case.status, "open")

    def test_fingerprint_block_stops_key_rotation(self):
        # fingerprint-block-off: same action, fresh idempotency key,
        # open unknown outcome -> blocked without re-dispatch.
        from uao.errors import UnknownOutcomeBlocked, UnknownOutcomeError

        calls = {"count": 0}

        def handler(_args):
            calls["count"] += 1
            raise UnknownOutcomeError("dropped after dispatch")

        gateway, agent, context, grant = self._flaky_system(handler)
        with self.assertRaises(UnknownOutcomeBlocked):
            self._execute(gateway, agent, context, grant, key="k-1")
        with self.assertRaises(UnknownOutcomeBlocked):
            self._execute(gateway, agent, context, grant, key="k-2")
        self.assertEqual(calls["count"], 1)

    def test_result_digest_mismatch_refuses_replay(self):
        # result-digest-off: tampered recorded result must not replay.
        from uao.errors import PolicyDenied

        gateway, agent, context, grant = self._flaky_system(
            lambda _args: {"delivered": True})
        result = self._execute(gateway, agent, context, grant)
        self.assertEqual(result.result, {"delivered": True})
        attempt = gateway.attempts[result.attempt_id]
        attempt.result = {"delivered": "FORGED"}
        with self.assertRaises(PolicyDenied):
            self._execute(gateway, agent, context, grant)

    def test_anchor_check_refuses_truncated_audit_on_open(self):
        # anchor-check-off: deleting the audit tail and reopening
        # writable is refused by the default anchor.
        import sqlite3
        import warnings

        from uao.demo import run_demo
        from uao.errors import StorageError
        from uao.storage import SQLiteStore

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "state.db")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                run_demo(db)
                conn = sqlite3.connect(db)
                conn.execute(
                    "DELETE FROM audit_events WHERE sequence > 1")
                conn.commit()
                conn.close()
                with self.assertRaises(StorageError):
                    SQLiteStore(db)

    def test_input_schema_enforced_at_execution(self):
        # input-schema-off: arguments violating the declared schema
        # are denied before the handler runs.
        from uao.errors import PolicyDenied

        calls = {"count": 0}

        def handler(_args):
            calls["count"] += 1
            return {"delivered": True}

        gateway, agent, context, grant = self._flaky_system(
            handler,
            input_schema={
                "type": "object", "required": ["body"],
                "properties": {"body": {"type": "string"}},
                "additionalProperties": False})
        with self.assertRaises(PolicyDenied):
            self._execute(gateway, agent, context, grant,
                          arguments={"body": 123})
        self.assertEqual(calls["count"], 0)

    def test_unknown_failure_is_not_known_by_default(self):
        # known-failure-default: a generic handler exception on a
        # non-read operation is an unknown outcome, not a clean
        # failure that invites blind retry.
        from uao.errors import UnknownOutcomeBlocked

        def handler(_args):
            raise RuntimeError("connection reset mid-send")

        gateway, agent, context, grant = self._flaky_system(handler)
        with self.assertRaises(UnknownOutcomeBlocked):
            self._execute(gateway, agent, context, grant)
        self.assertEqual(len(gateway.reconciliation_cases), 1)
        case = next(iter(gateway.reconciliation_cases.values()))
        self.assertEqual(case.status, "open")


if __name__ == "__main__":
    unittest.main()
