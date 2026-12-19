import json
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tests._support import promote_to_enabled
from uao.canonical import digest, redact
from uao.demo import DemoAgent, build_demo_system, run_demo
from uao.errors import (
    ApprovalError,
    AuthorizationError,
    IdempotencyConflict,
    LifecycleError,
    PolicyDenied,
    UnknownOutcomeBlocked,
    UnknownOutcomeError,
)
from uao.gateway import ToolGateway
from uao.inbox import discover_inbox, load_manifest, parse_simple_yaml, validate_manifest
from uao.models import (
    CapabilityClaim,
    Component,
    ComponentKind,
    ContextPack,
    CredentialRef,
    Deployment,
    Endpoint,
    Identity,
    LifecycleState,
    Operation,
    Provider,
    SideEffect,
    utcnow,
)
from uao.registry import CapabilityRegistry
from uao.security import ApprovalStore, AuditLog, DelegationAuthority


def make_component(cid="tool.x", kind=ComponentKind.TOOL, version="1.0.0"):
    return Component(
        id=cid,
        kind=kind,
        name=cid,
        version=version,
        operations=(Operation(id="run", component_id=cid, name="Run"),),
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

class LifecycleAndCountingTests(unittest.TestCase):
    def test_lifecycle_chain_and_no_jumps(self):
        component = make_component()
        with self.assertRaises(LifecycleError):
            component.transition(LifecycleState.ENABLED, actor="simulated-test")
        with self.assertRaises(LifecycleError):
            component.transition(LifecycleState.INSPECTED, actor="simulated-test")
        for state in (
            LifecycleState.QUARANTINED,
            LifecycleState.INSPECTED,
            LifecycleState.TESTED,
            LifecycleState.APPROVED,
            LifecycleState.ENABLED,
        ):
            component.transition(state, actor="simulated-test")
        self.assertIs(component.state, LifecycleState.ENABLED)
        self.assertEqual(len(component.history), 5)

    def test_counting_separates_components_from_everything_else(self):
        registry = CapabilityRegistry()
        registry.add_provider(Provider("p1", "Provider"))
        agent = make_component("agent.a", ComponentKind.AGENT)
        tool = make_component("tool.t", ComponentKind.TOOL)
        adapter = make_component("adapter.a", ComponentKind.ADAPTER)
        for component in (agent, tool, adapter):
            registry.register(component)
        registry.add_deployment(Deployment("dep-1", "tool.t", "1.0.0"))
        registry.add_deployment(Deployment("dep-2", "tool.t", "1.0.0"))
        registry.add_endpoint(Endpoint("ep-1", "dep-1", "local", "ref://ep1"))
        registry.add_claim(CapabilityClaim("claim-1", "tool.t", "1.0.0", "run"))
        registry.add_credential_ref(CredentialRef("cred-1", "vault://x"))
        counts = registry.counts()
        self.assertEqual(counts["agents"], 1)
        self.assertEqual(counts["tools"], 1)
        self.assertEqual(counts["deployments"], 2)
        self.assertEqual(counts["endpoints"], 1)
        self.assertEqual(counts["operations"], 3)
        self.assertEqual(counts["credential_refs"], 1)
        self.assertEqual(counts["adapters"], 1)

    def test_same_component_new_version_counts_as_new_component_version(self):
        registry = CapabilityRegistry()
        registry.register(make_component("tool.t", version="1.0.0"))
        registry.register(make_component("tool.t", version="2.0.0"))
        self.assertEqual(registry.counts()["tools"], 2)


class ContextAndDelegationTests(unittest.TestCase):
    def test_context_shell_changes_allowed_operations_without_new_core(self):
        system = build_demo_system()
        self.assertEqual(
            system.read_shell.allowed_operations, frozenset({"uao.notes-reader:read_note"})
        )
        self.assertIn("uao.notes-writer:write_note", system.write_shell.allowed_operations)
        self.assertIsNot(system.read_shell.context, system.write_shell.context)

    def test_child_grant_cannot_widen_anything(self):
        authority = DelegationAuthority()
        owner = Identity("owner", "user")
        parent = authority.issue_root(
            issuer=owner,
            subject="agent",
            operations=frozenset({"tool:read"}),
            resources=("notes/*",),
            scopes=frozenset({"read"}),
            ttl_seconds=600,
            max_calls=5,
            depth_remaining=1,
        )
        with self.assertRaises(AuthorizationError):
            authority.issue_child(
                parent, subject="x", operations=frozenset({"tool:write"}), resources=("notes/*",)
            )
        with self.assertRaises(AuthorizationError):
            authority.issue_child(
                parent, subject="x", operations=frozenset({"tool:read"}), resources=("*",)
            )
        with self.assertRaises(AuthorizationError):
            authority.issue_child(
                parent,
                subject="x",
                operations=frozenset({"tool:read"}),
                resources=("notes/*",),
                scopes=frozenset({"admin"}),
            )
        with self.assertRaises(AuthorizationError):
            authority.issue_child(
                parent,
                subject="x",
                operations=frozenset({"tool:read"}),
                resources=("notes/*",),
                ttl_seconds=99999,
            )
        child = authority.issue_child(
            parent,
            subject="agent",
            operations=frozenset({"tool:read"}),
            resources=("notes/public/*",),
            scopes=frozenset({"read"}),
            ttl_seconds=60,
            max_calls=2,
        )
        self.assertEqual(child.depth_remaining, 0)
        with self.assertRaises(AuthorizationError):
            authority.issue_child(
                child, subject="y", operations=frozenset({"tool:read"}), resources=("notes/*",)
            )

    def test_expired_grant_is_denied_by_policy(self):
        # Grants are frozen ledger objects now (Q3): expiry is tested
        # by advancing the clock the policy consults, not by mutating
        # the grant.
        from unittest import mock
        import uao.security as security_module
        system = build_demo_system()
        future = utcnow() + timedelta(hours=2)
        with mock.patch.object(security_module, "utcnow", lambda: future):
            with self.assertRaises(PolicyDenied):
                DemoAgent(system).read_welcome()


class ApprovalAndAuditTests(unittest.TestCase):
    def test_approval_digest_bound_one_time_no_self_approval(self):
        store = ApprovalStore(simulated=True)
        approval = store.request(action_digest="sha256:abc", requested_by="agent-1", summary="x")
        with self.assertRaises(ApprovalError):
            store.approve(approval.id, approver=Identity("agent-1", "human"))
        with self.assertRaises(ApprovalError):
            store.approve(approval.id, approver=Identity("agent-2", "agent"))
        store.approve(approval.id, approver=Identity("human-1", "human"))
        with self.assertRaises(ApprovalError):
            store.consume(approval.id, action_digest="sha256:different")
        store.consume(approval.id, action_digest="sha256:abc")
        with self.assertRaises(ApprovalError):
            store.consume(approval.id, action_digest="sha256:abc")

    def test_audit_chain_redacts_secrets_and_detects_tampering(self):
        audit = AuditLog()
        audit.append(
            "test",
            actor="a",
            subject="s",
            payload={"api_key": "super-secret-value", "nested": {"password": "hunter2"}},
        )
        audit.append("test2", actor="a", subject="s", payload={"ok": True})
        self.assertTrue(audit.verify())
        rendered = json.dumps([event.payload for event in audit.events])
        self.assertNotIn("super-secret-value", rendered)
        self.assertNotIn("hunter2", rendered)
        object.__setattr__(audit.events[0], "payload", {"ok": "tampered"})
        self.assertFalse(audit.verify())

    def test_canonical_digest_is_order_independent_and_redaction_works(self):
        self.assertEqual(digest({"b": 1, "a": [2, 3]}), digest({"a": [2, 3], "b": 1}))
        self.assertEqual(redact({"token": "x"})["token"], "[REDACTED]")


class GatewayTests(unittest.TestCase):
    def test_demo_read_write_replay_and_audit(self):
        result = run_demo()
        self.assertEqual(result["counts"]["agents"], 1)
        self.assertEqual(result["counts"]["tools"], 2)
        self.assertTrue(result["read_replayed_without_duplicate_effect"])
        self.assertTrue(result["audit_chain_valid"])

    def test_read_only_context_cannot_write(self):
        system = build_demo_system()
        with self.assertRaises(PolicyDenied):
            system.gateway.execute(
                actor=system.agent,
                context=system.read_shell.context,
                grant=system.write_grant,
                component_id="uao.notes-writer",
                operation_id="write_note",
                arguments={"text": "nope"},
                resource="notes/new",
                idempotency_key="k-readonly",
            )

    def test_write_without_approval_is_blocked(self):
        system = build_demo_system()
        with self.assertRaises(ApprovalError):
            system.gateway.execute(
                actor=system.agent,
                context=system.write_shell.context,
                grant=system.write_grant,
                component_id="uao.notes-writer",
                operation_id="write_note",
                arguments={"text": "nope", "note_id": "new"},
                resource="notes/new",
                idempotency_key="k-no-approval",
            )
        self.assertEqual(len(system.store.notes), 1)

    def test_approval_for_other_arguments_cannot_be_reused(self):
        system = build_demo_system()
        agent = DemoAgent(system)
        # First write succeeds and consumes its approval.
        agent.write_note("first", idempotency_key="k1")
        # A different action with a fresh key needs its own approval; the
        # gateway must not silently reuse the consumed one.
        with self.assertRaises(ApprovalError):
            system.gateway.execute(
                actor=system.agent,
                context=system.write_shell.context,
                grant=system.write_grant,
                component_id="uao.notes-writer",
                operation_id="write_note",
                arguments={"text": "second", "note_id": "new"},
                resource="notes/new",
                idempotency_key="k2",
                approval_id="approval-does-not-exist",
            )

    def test_idempotency_replay_and_conflict(self):
        system = build_demo_system()
        agent = DemoAgent(system)
        first = agent.write_note("hello", idempotency_key="same-key")
        notes_after_first = len(system.store.notes)
        replay = agent.write_note("hello", idempotency_key="same-key")
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.result["note_id"], first.result["note_id"])
        self.assertEqual(len(system.store.notes), notes_after_first)
        with self.assertRaises(IdempotencyConflict):
            agent.write_note("different text", idempotency_key="same-key")

    def test_unknown_component_and_disabled_component_fail_closed(self):
        system = build_demo_system()
        with self.assertRaises(PolicyDenied):
            system.gateway.execute(
                actor=system.agent,
                context=system.read_shell.context,
                grant=system.read_grant,
                component_id="tool.unknown",
                operation_id="read_note",
                arguments={},
                resource="notes/welcome",
                idempotency_key="k-unknown",
            )
        reader = system.registry.get("uao.notes-reader")
        reader.transition(LifecycleState.DISABLED, actor="simulated-test")
        with self.assertRaises(PolicyDenied):
            DemoAgent(system).read_welcome()

    def test_wrong_actor_cannot_use_grant(self):
        system = build_demo_system()
        impostor = Identity("other-agent", "agent")
        with self.assertRaises(PolicyDenied):
            system.gateway.execute(
                actor=impostor,
                context=system.read_shell.context,
                grant=system.read_grant,
                component_id="uao.notes-reader",
                operation_id="read_note",
                arguments={"note_id": "welcome"},
                resource="notes/welcome",
                idempotency_key="k-impostor",
            )

    def test_rollback_of_reversible_write_through_gateway(self):
        system = build_demo_system()
        agent = DemoAgent(system)
        written = agent.write_note("temporary", idempotency_key="k-temp")
        note_id = written.result["note_id"]
        arguments = {"note_id": note_id}
        resource = f"notes/{note_id}"
        component = system.registry.get("uao.notes-writer")
        action_digest = system.gateway.action_digest_for(
            actor=system.agent,
            context=system.write_shell.context,
            component_id="uao.notes-writer",
            operation_id="rollback_note",
            resource=resource,
            arguments=arguments,
            idempotency_key="k-rollback",
        )
        approval = system.approvals.request(
            action_digest=action_digest, requested_by=system.agent.id, summary="rollback"
        )
        system.approvals.approve(approval.id, approver=system.approver)
        result = system.gateway.execute(
            actor=system.agent,
            context=system.write_shell.context,
            grant=system.write_grant,
            component_id="uao.notes-writer",
            operation_id="rollback_note",
            arguments=arguments,
            resource=resource,
            idempotency_key="k-rollback",
            approval_id=approval.id,
        )
        self.assertTrue(result.result["rolled_back"])
        self.assertNotIn(note_id, system.store.notes)


class UnknownOutcomeTests(unittest.TestCase):
    def _system_with_flaky_tool(self):
        registry = CapabilityRegistry()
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
        authority = DelegationAuthority()
        gateway = ToolGateway(registry, approvals=ApprovalStore(simulated=True),
                              authority=authority)
        calls = {"count": 0}

        def handler(arguments):
            calls["count"] += 1
            raise UnknownOutcomeError("connection dropped after dispatch")

        gateway.register_handler("tool.flaky:send", handler)
        owner = Identity("owner", "user")
        agent = Identity("agent", "agent")
        context = ContextPack(
            id="ctx",
            goal="send",
            allowed_operations=frozenset({"tool.flaky:send"}),
            allowed_resources=("external/*",),
            policy_profile="approved_write",
        )
        grant = authority.issue_root(
            issuer=owner,
            subject=agent.id,
            operations=frozenset({"tool.flaky:send"}),
            resources=("external/*",),
        )
        return registry, gateway, owner, agent, context, grant, calls

    def _approved_execute(self, gateway, agent, context, grant, key="k-send"):
        action_digest = gateway.action_digest_for(
            actor=agent,
            context=context,
            component_id="tool.flaky",
            operation_id="send",
            resource="external/message",
            arguments={"body": "hi"},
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
            arguments={"body": "hi"},
            resource="external/message",
            idempotency_key=key,
            approval_id=approval.id,
        )

    def test_unknown_outcome_blocks_blind_retry_until_reconciled(self):
        _, gateway, _, agent, context, grant, calls = self._system_with_flaky_tool()
        with self.assertRaises(UnknownOutcomeBlocked):
            self._approved_execute(gateway, agent, context, grant)
        self.assertEqual(calls["count"], 1)
        self.assertEqual(len(gateway.reconciliation_cases), 1)
        # Blind retry with the same key is blocked and does not re-dispatch.
        with self.assertRaises(UnknownOutcomeBlocked):
            self._approved_execute(gateway, agent, context, grant)
        self.assertEqual(calls["count"], 1)
        case = next(iter(gateway.reconciliation_cases.values()))
        with self.assertRaises(Exception):
            gateway.reconcile(
                case.id, resolution="succeeded", evidence_ref="", resolver=Identity("op", "human")
            )
        evidence = _attest(gateway, case.id, "succeeded",
                           result={"delivered": True})
        gateway.reconcile(
            case.id, resolution="succeeded", evidence=evidence,
            confirmed_result={"delivered": True},
        )
        replay = self._approved_execute(gateway, agent, context, grant)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.result, {"delivered": True})
        self.assertEqual(calls["count"], 1)
        self.assertTrue(gateway.audit.verify())


class InboxTests(unittest.TestCase):
    def test_yaml_subset_parser(self):
        data = parse_simple_yaml(
            'capability_id: "x.y"\nkind: "tool"\noperations:\n  - operation_id: "run"\n    side_effect: "read_only"\n'
        )
        self.assertEqual(data["capability_id"], "x.y")
        self.assertEqual(data["operations"][0]["operation_id"], "run")

    def test_discovery_quarantines_and_never_enables(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp)
            root = Path(__file__).resolve().parents[1]
            (inbox / "good.yaml").write_text(
                (root / "capabilities" / "inbox" / "example-text-normalizer.yaml").read_text(
                    encoding="utf-8"
                ),
                encoding="utf-8",
            )
            (inbox / "evil.py").write_text("raise SystemExit('must not run')", encoding="utf-8")
            (inbox / "bad.json").write_text(
                json.dumps(
                    {
                        "capability_id": "org.example.bad",
                        "name": "Bad",
                        "kind": "tool",
                        "version": "1.0.0",
                        "api_key": "raw-secret",
                        "operations": [{"operation_id": "run"}],
                    }
                ),
                encoding="utf-8",
            )
            registry = CapabilityRegistry()
            reports = discover_inbox(inbox, registry)
            by_name = {Path(r.path).name: r for r in reports}
            self.assertTrue(by_name["good.yaml"].valid)
            self.assertEqual(by_name["good.yaml"].state, "QUARANTINED")
            self.assertFalse(by_name["evil.py"].valid)
            self.assertFalse(by_name["bad.json"].valid)
            component = registry.get("org.example.text-normalizer")
            self.assertIs(component.state, LifecycleState.QUARANTINED)
            self.assertEqual(registry.counts()["tools"], 1)

    def test_validate_manifest_rejects_credential_component_and_missing_fields(self):
        errors = validate_manifest({"kind": "credential"})
        self.assertTrue(any("is required" in e for e in errors))
        self.assertTrue(any("credentials are references" in e for e in errors))

    def test_project_example_manifests_are_valid(self):
        root = Path(__file__).resolve().parents[1]
        for path in (
            root / "capabilities" / "inbox" / "example-text-normalizer.yaml",
            root / "examples" / "agent-manifest.json",
        ):
            data = load_manifest(path)
            self.assertEqual(validate_manifest(data), [], str(path))


if __name__ == "__main__":
    unittest.main()
