"""Regression tests for the confirmed audit-core defects.

Each test names the defect it pins: digest secret-swap, vault grant
tampering / double-spend, inbox dual approval and semantic bypasses,
child-grant ancestry/budget, resource matching, service nonce/CSP/
smuggling, envelope identity assertion, audit-anchor state pinning,
replay re-checking, registry/gateway/storage/schema fail-closed
behaviour, and preserved manifest approval constraints.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tests._support import promote_to_enabled
from uao import audit_anchor as aa
from uao.canonical import digest, redact
from uao.errors import (
    ApprovalError,
    AuthorizationError,
    IdempotencyConflict,
    PolicyDenied,
    RegistryError,
    SecretError,
    StorageError,
    UnknownOutcomeBlocked,
    ValidationError,
)
from uao.gateway import ToolGateway
from uao.inbox import (
    InboxPipeline,
    component_from_manifest,
    parse_simple_yaml,
    semantic_manifest_errors,
    validate_manifest,
)
from uao.models import (
    Component,
    ComponentKind,
    ContextPack,
    Identity,
    LifecycleState,
    Operation,
    SideEffect,
    resource_pattern_matches,
    utcnow,
)
from uao.registry import CapabilityRegistry
from uao.schema_validation import check_schema_document, schema_errors
from uao.security import ApprovalStore, AuditLog, DelegationAuthority
from uao.service import (
    CONTENT_SECURITY_POLICY,
    UI_HTML,
    ApiIdentity,
    ServiceConfig,
    UaoService,
    signed_headers,
)
from uao.storage import SQLiteStore
from uao.vault import IdentityKeyring, SecretBroker

KEY = b"audit-anchor-test-key-0123456789abcdef"


def make_gateway(operation=None, handler=None, budget_units=10):
    registry = CapabilityRegistry()
    operation = operation or Operation(
        id="run", component_id="tool.x", name="Run",
        side_effect=SideEffect.EXTERNAL_WRITE, approval_required=True,
        resource_template="notes/a",
    )
    component = Component(
        id="tool.x", kind=ComponentKind.TOOL, name="X", version="1.0.0",
        operations=(operation,),
    )
    registry.register(component)
    promote_to_enabled(registry, "tool.x", actor="simulated-test")
    from uao.security import ApprovalStore as _AS
    authority = DelegationAuthority()
    gateway = ToolGateway(registry, approvals=_AS(simulated=True),
                          authority=authority)
    gateway.register_handler("tool.x:run", handler or (lambda args: {"ok": True}))
    agent = Identity("agent-1", "agent")
    grant = authority.issue_root(
        issuer=Identity("owner", "user"), subject="agent-1",
        operations=frozenset({"tool.x:run"}), resources=("notes/*",),
        max_calls=10, budget_units=budget_units,
    )
    context = ContextPack(
        id="ctx", goal="g", allowed_operations=frozenset({"tool.x:run"}),
        allowed_resources=("notes/*",), policy_profile="approved_write",
    )
    return registry, gateway, authority, agent, grant, context


def execute(gateway, agent, context, grant, **overrides):
    kwargs = dict(
        actor=agent, context=context, grant=grant, component_id="tool.x",
        operation_id="run", arguments={"password": "first-secret"},
        resource="notes/a", idempotency_key="k1",
    )
    kwargs.update(overrides)
    return gateway.execute(**kwargs)


class DigestTests(unittest.TestCase):
    def test_password_swap_changes_action_digest(self):
        _, gateway, _, agent, _, context = make_gateway()
        base = dict(
            actor=agent, context=context, component_id="tool.x",
            component_version="1.0.0", operation_id="run",
            resource="notes/a", idempotency_key="k1",
        )
        first = gateway.compute_action_digest(
            arguments={"password": "first", "api-key": "a"}, **base
        )
        swapped = gateway.compute_action_digest(
            arguments={"password": "second", "api-key": "a"}, **base
        )
        self.assertNotEqual(first, swapped)

    def test_redaction_covers_camel_and_header_forms(self):
        redacted = redact({
            "api-key": "v1", "apiKey": "v2", "privateKey": "v3",
            "Cookie": "v4", "sessionId": "v5", "auth": "v6",
            "clientSecret": "v7", "author": "kept",
            "secret_ref": "secret://x",
        })
        for key in ("api-key", "apiKey", "privateKey", "Cookie",
                    "sessionId", "auth", "clientSecret"):
            self.assertEqual(redacted[key], "[REDACTED]", key)
        self.assertEqual(redacted["author"], "kept")
        self.assertEqual(redacted["secret_ref"], "secret://x")

    def test_approval_for_one_password_cannot_execute_another(self):
        _, gateway, _, agent, grant, context = make_gateway()
        action = gateway.action_digest_for(
            actor=agent, context=context, component_id="tool.x",
            operation_id="run",
            resource="notes/a", arguments={"password": "first-secret"},
            idempotency_key="k1",
        )
        approval = gateway.approvals.request(
            action_digest=action, requested_by=agent.id, summary="run"
        )
        gateway.approvals.approve(
            approval.id, approver=Identity("human-1", "human")
        )
        with self.assertRaises(ApprovalError):
            execute(
                gateway, agent, context, grant,
                arguments={"password": "swapped-secret"},
                approval_id=approval.id,
            )


class ResourceMatchingTests(unittest.TestCase):
    def test_segment_boundaries_and_traversal(self):
        cases = [
            ("notes", "notes-evil", False),
            ("notes", "notes/x", False),
            ("notes/*", "notes/x", True),
            ("notes/*", "notes", False),
            ("notes/**", "notes", True),
            ("notes/**", "notes/x/y", True),
            ("notes/*", "notes/../admin", False),
            ("notes/*", "notes/%2e%2e/admin", False),
            ("", "notes/x", False),
            ("*", "", False),
            ("**", "", False),
            ("/etc/**", "etc/passwd", False),
            ("/etc/**", "/etc/passwd", True),
            ("notes/*", "", False),
        ]
        for pattern, resource, expected in cases:
            self.assertEqual(
                resource_pattern_matches(pattern, resource), expected,
                (pattern, resource),
            )


class ChildGrantTests(unittest.TestCase):
    def setUp(self):
        self.authority = DelegationAuthority()
        self.parent = self.authority.issue_root(
            issuer=Identity("owner", "user"), subject="agent",
            operations=frozenset({"tool:run"}), resources=("notes/*",),
            max_calls=5, budget_units=5, depth_remaining=2,
        )

    def child(self, max_calls=3, budget_units=3, subject="child"):
        return self.authority.issue_child(
            self.parent, subject=subject,
            operations=frozenset({"tool:run"}), resources=("notes/*",),
            max_calls=max_calls, budget_units=budget_units,
        )

    def test_sibling_totals_cannot_exceed_parent(self):
        self.child()
        with self.assertRaises(AuthorizationError):
            self.child(subject="child-2")

    def test_ancestor_revocation_cascades(self):
        child = self.child()
        self.authority.revoke(self.parent.id)
        self.assertEqual(self.authority.state(child.id).status, "revoked")

    def test_budget_units_enforced_by_policy(self):
        operation = Operation(
            id="run", component_id="tool.x", name="Run",
            resource_template="notes/a")
        _, gateway, _, agent, grant, context = make_gateway(operation, budget_units=1)
        execute(gateway, agent, context, grant, arguments={})
        with self.assertRaises(PolicyDenied):
            execute(
                gateway, agent, context, grant, arguments={},
                idempotency_key="k2",
            )


class VaultTests(unittest.TestCase):
    def test_grants_encrypted_and_double_spend_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            broker = SecretBroker(b"vault-password-123", path=path)
            broker.put("secret://provider/key", "top-secret-value")
            grant = broker.grant(
                "secret://provider/key", component_id="tool.x",
                operation_id="run", actor_id="agent-1", max_uses=1,
            )
            raw = path.read_text()
            self.assertNotIn("top-secret-value", raw)
            self.assertNotIn(grant.id, raw)  # grants are not plaintext
            self.assertNotIn("agent-1", raw)
            other = SecretBroker(b"vault-password-123", path=path)
            lease = broker.lease(
                grant.id, component_id="tool.x", operation_id="run",
                actor_id="agent-1",
            )
            self.assertEqual(lease.reveal(), "top-secret-value")
            with self.assertRaises(SecretError):
                other.lease(
                    grant.id, component_id="tool.x", operation_id="run",
                    actor_id="agent-1",
                )

    def test_revoke_seen_by_other_instance_and_tamper_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            broker = SecretBroker(b"vault-password-123", path=path)
            broker.put("secret://k", "value-12345")
            grant = broker.grant(
                "secret://k", component_id="tool.x", operation_id="run",
                actor_id="agent-1", max_uses=5,
            )
            other = SecretBroker(b"vault-password-123", path=path)
            broker.revoke_grant(grant.id)
            with self.assertRaises(SecretError):
                other.lease(
                    grant.id, component_id="tool.x", operation_id="run",
                    actor_id="agent-1",
                )
            data = json.loads(path.read_text())
            data["state"]["ciphertext"] = data["state"]["ciphertext"][:-4] + "AAAA"
            path.write_text(json.dumps(data))
            os.chmod(path, 0o600)
            with self.assertRaises(SecretError):
                SecretBroker(b"vault-password-123", path=path)

    def test_wildcard_actor_rejected_and_context_binding(self):
        broker = SecretBroker(b"vault-password-123")
        broker.put("secret://k", "value-12345")
        with self.assertRaises(SecretError):
            broker.grant(
                "secret://k", component_id="tool.x", operation_id="run",
                actor_id="*",
            )
        grant = broker.grant(
            "secret://k", component_id="tool.x", operation_id="run",
            actor_id="agent-1", tenant_id="tenant-a",
            action_digest="sha256:abc",
        )
        with self.assertRaises(SecretError):
            broker.lease(
                grant.id, component_id="tool.x", operation_id="run",
                actor_id="agent-1", tenant_id="tenant-b",
                action_digest="sha256:abc",
            )
        lease = broker.lease(
            grant.id, component_id="tool.x", operation_id="run",
            actor_id="agent-1", tenant_id="tenant-a",
            action_digest="sha256:abc",
        )
        self.assertEqual(lease.reveal(), "value-12345")
        self.assertNotIn("vault-password", repr(broker))


class EnvelopeTests(unittest.TestCase):
    def test_agent_key_cannot_mint_human_envelope(self):
        keyring = IdentityKeyring()
        agent = Identity("agent-1", "agent")
        keyring.create(agent)
        envelope = keyring.sign(
            signer=agent, purpose="approval", payload={"x": 1}
        )
        # Re-sign a forged kind with the agent's own key via a second
        # keyring where the same id is registered as human: verification
        # against the agent registry must still fail.
        forged_ring = IdentityKeyring()
        forged_ring.import_key(
            Identity("agent-1", "human"),
            keyring.keys["agent-1"]._key,
        )
        forged = forged_ring.sign(
            signer=Identity("agent-1", "human"), purpose="approval",
            payload={"x": 1},
        )
        with self.assertRaises(Exception):
            keyring.verify(forged, purpose="approval")
        self.assertEqual(
            keyring.verify(envelope, purpose="approval"), {"x": 1}
        )
        self.assertNotIn("key", repr(keyring.keys["agent-1"]).lower().split("=")[-1])


class InboxSemanticTests(unittest.TestCase):
    def errors_for(self, mutate):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from test_contracts_inbox import valid_manifest

        manifest = valid_manifest()
        mutate(manifest)
        return semantic_manifest_errors(manifest)

    def test_numeric_loopback_and_wildcard_hosts_rejected(self):
        for host in ("2130706433", "0x7f000001", "127.1", "*", "*.com",
                     "169.254.169.254", "metadata.google.internal"):
            errors = self.errors_for(
                lambda m, h=host: m["runtime"]["network"].update(
                    egress="allowlist", allowed_hosts=[h]
                )
            )
            self.assertTrue(
                any("allowed_hosts" in e for e in errors), (host, errors)
            )

    def test_sensitive_paths_interpreter_scopes_resources(self):
        errors = self.errors_for(
            lambda m: m["runtime"]["filesystem"].update(
                read_paths=["/workspace/.env", "/var/spool/cron/root",
                            "/run/docker.sock"]
            )
        )
        self.assertTrue(any("filesystem" in e for e in errors), errors)

        errors = self.errors_for(
            lambda m: m["connection"]["entrypoint"].update(
                command=["/usr/bin/python3", "-c", "print(1)"]
            )
        )
        self.assertTrue(any("interpreter" in e for e in errors), errors)

        def widen(m):
            op = m["operations"][0]
            op["permissions"]["scopes"] = ["superuser", "notes:*"]
            op["permissions"]["resources"] = [
                {"type": "file", "access": "read",
                 "selector_pattern": "/etc/**"}
            ]
            op["permissions"]["data_classes"] = ["credentials"]
            op["side_effect"] = "read_only"

        errors = self.errors_for(widen)
        self.assertTrue(any("scopes" in e for e in errors), errors)
        self.assertTrue(any("resources" in e for e in errors), errors)
        self.assertTrue(any("data_classes" in e for e in errors), errors)

    def test_yaml_duplicate_trailing_dedent_rejected(self):
        with self.assertRaises(ValidationError):
            parse_simple_yaml("a: 1\na: 2\n")
        with self.assertRaises(ValidationError):
            parse_simple_yaml("a:\n  b: 1\n c: 2\n")
        with self.assertRaises(ValidationError):
            parse_simple_yaml("a: 1\n- stray\n")


class DualApprovalTests(unittest.TestCase):
    def test_approval_store_requires_two_distinct_humans(self):
        store = ApprovalStore(simulated=True)
        approval = store.request(
            action_digest="sha256:abc", requested_by="agent-1",
            summary="destroy", required_approvals=2,
        )
        store.approve(approval.id, approver=Identity("human-1", "human"))
        self.assertEqual(approval.status, "pending")
        with self.assertRaises(ApprovalError):
            store.approve(approval.id, approver=Identity("human-1", "human"))
        store.approve(approval.id, approver=Identity("human-2", "human"))
        self.assertEqual(approval.status, "approved")
        store.consume(approval.id, action_digest="sha256:abc")

    def test_policy_based_reversible_write_requires_approval(self):
        operation = Operation(
            id="run", component_id="tool.x", name="Run",
            side_effect=SideEffect.REVERSIBLE_WRITE, reversible=True,
            approval_mode="policy_based",
            manifest_side_effect="write_reversible",
            resource_template="notes/a",
        )
        _, gateway, _, agent, grant, context = make_gateway(operation)
        with self.assertRaises(ApprovalError):
            execute(gateway, agent, context, grant, arguments={})


class GatewayReplayAndResultTests(unittest.TestCase):
    def test_replay_rechecks_revoked_grant(self):
        operation = Operation(
            id="run", component_id="tool.x", name="Run",
            resource_template="notes/a")
        _, gateway, authority, agent, grant, context = make_gateway(operation)
        execute(gateway, agent, context, grant, arguments={})
        authority.revoke(grant.id)
        with self.assertRaises(PolicyDenied):
            execute(gateway, agent, context, grant, arguments={})

    def test_non_dict_handler_result_is_unknown_outcome(self):
        operation = Operation(
            id="run", component_id="tool.x", name="Run",
            resource_template="notes/a")
        _, gateway, _, agent, grant, context = make_gateway(
            operation, handler=lambda args: ["not", "a", "dict"]
        )
        with self.assertRaises(UnknownOutcomeBlocked):
            execute(gateway, agent, context, grant, arguments={})
        attempt = next(iter(gateway.attempts.values()))
        self.assertEqual(attempt.status, "unknown_outcome")
        self.assertTrue(gateway.reconciliation_cases)


class RegistryStorageSchemaTests(unittest.TestCase):
    def test_registry_insert_only_and_promote_guard(self):
        registry = CapabilityRegistry()
        component = Component(
            id="tool.x", kind=ComponentKind.TOOL, name="X", version="1",
            operations=(Operation(id="run", component_id="tool.x", name="Run"),),
            manifest={"capability_id": "tool.x"},
        )
        registry.register(component)
        with self.assertRaises(RegistryError):
            registry.register(component)
        with self.assertRaises(RegistryError):
            promote_to_enabled(registry, "tool.x", actor="simulated-test")
        with self.assertRaises(RegistryError):
            registry.transition(
                "tool.x", LifecycleState.QUARANTINED, actor="simulated-test"
            )

    def test_storage_type_confusion_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            with SQLiteStore(path) as store:
                audit = AuditLog(store)
                audit.append("test", actor="a", subject="s", payload={})
            for suffix in ("", "-wal", "-shm", ".lock"):
                candidate = Path(str(path) + suffix)
                if candidate.exists():
                    self.assertEqual(
                        stat.S_IMODE(candidate.stat().st_mode), 0o600, suffix
                    )
            conn = sqlite3.connect(str(path))
            conn.execute(
                "INSERT INTO grants(id, payload_json) VALUES(?, ?)",
                ("g1", json.dumps({
                    "id": "g1", "issuer": "i", "subject": "s",
                    "operations": "tool:run", "resources": ["*"],
                    "expires_at": "2999-01-01T00:00:00+00:00",
                    "max_calls": True, "depth_remaining": 1,
                    "issued_at": "2026-01-01T00:00:00+00:00",
                })),
            )
            conn.commit()
            conn.close()
            with SQLiteStore(path, read_only=True) as store:
                with self.assertRaises(StorageError):
                    store.load_grants()

    def test_schema_validator_fail_closed_without_crash(self):
        self.assertTrue(schema_errors("x", {"type": "string", "minLength": "3"}))
        self.assertTrue(schema_errors({}, {"dependentRequired": ["a"]}))
        self.assertTrue(schema_errors("aaa", {"pattern": "(a+)+$"}))
        self.assertTrue(check_schema_document({"pattern": "(a|aa)+$"}))
        deep: dict = {}
        node = deep
        for _ in range(200):
            node["properties"] = {"a": {}}
            node = node["properties"]["a"]
        self.assertTrue(check_schema_document(deep))


class ServiceTests(unittest.TestCase):
    def make_service(self, tmp):
        identity = ApiIdentity(
            "operator-1", b"Xk9Qw8Er7Ty6Ui5Op4As3DfGh",
            frozenset({"operator"}),
        )
        config = ServiceConfig(
            state_path=str(Path(tmp) / "state.db"),
            identities={"operator-1": identity},
            # Direct authenticate() calls never bind, so the
            # configured port is the derived audience (N-01); no
            # socket is opened here to collide.
            port=8765,
        )
        return UaoService(config), identity

    def test_nonce_durable_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            service, identity = self.make_service(tmp)
            headers = signed_headers(
                identity.id, identity.key, method="GET",
                path="/api/capabilities", audience="127.0.0.1:8765",
            )
            service.authenticate(
                method="GET", path="/api/capabilities",
                headers=headers, body=b"",
            )
            restarted, _ = self.make_service(tmp)
            with self.assertRaises(Exception):
                restarted.authenticate(
                    method="GET", path="/api/capabilities",
                    headers=headers, body=b"",
                )
            self.assertNotIn("Xk9Qw8", repr(identity))

    def test_query_tamper_breaks_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            service, identity = self.make_service(tmp)
            headers = signed_headers(
                identity.id, identity.key, method="GET",
                path="/api/plans", query="a=1", audience="127.0.0.1:8765",
            )
            with self.assertRaises(Exception):
                service.authenticate(
                    method="GET", path="/api/plans", headers=headers,
                    body=b"", query="a=2",
                )

    def test_get_body_smuggling_rejected_and_csp_nonce(self):
        import socket
        import threading

        from uao.service import make_server

        with tempfile.TemporaryDirectory() as tmp:
            service, _ = self.make_service(tmp)
            server = make_server(service)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.sendall(
                        b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Content-Length: 4\r\nConnection: close\r\n\r\n"
                        b"junkGET / HTTP/1.1\r\n\r\n"
                    )
                    # Conditional wait (not one recv): under parallel load a
                    # single recv may return a partial response.
                    import time as _time

                    chunks = []
                    deadline = _time.monotonic() + 10
                    sock.settimeout(1)
                    while _time.monotonic() < deadline:
                        try:
                            chunk = sock.recv(65536)
                        except TimeoutError:
                            if b"\r\n\r\n" in b"".join(chunks):
                                break
                            continue
                        if not chunk:
                            break
                        chunks.append(chunk)
                        if b"\r\n\r\n" in b"".join(chunks):
                            break
                    response = b"".join(chunks).decode("latin1")
                self.assertTrue(response, "empty response to smuggled GET body")
                self.assertIn("400", response.splitlines()[0])
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.sendall(
                        b"GET /ui HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    chunks = []
                    while True:
                        chunk = sock.recv(65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    response = b"".join(chunks).decode("utf-8", "replace")
                self.assertIn("script-src 'nonce-", response)
                self.assertNotIn("unsafe-inline", response)
                self.assertNotIn("onclick", response)
                self.assertNotIn("__CSP_NONCE__", response)
            finally:
                server.shutdown()
                server.server_close()
                service.close()

    def test_ui_has_no_inline_handlers_or_unsafe_inline(self):
        self.assertNotIn("onclick", UI_HTML)
        self.assertNotIn("unsafe-inline", CONTENT_SECURITY_POLICY)
        self.assertIn("__CSP_NONCE__", UI_HTML)


class AnchorTests(unittest.TestCase):
    def make_db(self, path: Path, events: int = 1) -> Path:
        with SQLiteStore(path) as store:
            audit = AuditLog(store)
            for index in range(events):
                audit.append(
                    "test", actor="a", subject="s", payload={"i": index}
                )
        return path

    def test_empty_chain_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = self.make_db(Path(tmp) / "empty.db", events=0)
            with self.assertRaises(aa.AnchorError):
                aa.create_anchor(db, key=KEY)
            store = aa.AnchorStore(Path(tmp) / "anchors", key=KEY)
            self.assertFalse(store.verify_anchor_chain()["ok"])

    def test_security_state_and_tenant_tamper_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = self.make_db(Path(tmp) / "state.db")
            anchor = aa.create_anchor(db, key=KEY, tenant_id="tenant-1")
            self.assertTrue(aa.verify_anchor(anchor, db, key=KEY)["ok"])
            conn = sqlite3.connect(str(db))
            conn.execute(
                "INSERT INTO metadata(key, value) VALUES('tenant_id', 'tenant-2') "
                "ON CONFLICT(key) DO UPDATE SET value='tenant-2'"
            )
            conn.commit()
            conn.close()
            report = aa.verify_anchor(anchor, db, key=KEY)
            self.assertFalse(report["ok"], report)

    def test_create_cannot_override_snapshot_tenant(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = self.make_db(Path(tmp) / "state.db")
            conn = sqlite3.connect(str(db))
            conn.execute(
                "INSERT INTO metadata(key, value) VALUES('tenant_id', 'tenant-1')"
            )
            conn.commit()
            conn.close()
            with self.assertRaises(aa.AnchorError):
                aa.create_anchor(db, key=KEY, tenant_id="tenant-2")


if __name__ == "__main__":
    unittest.main()
