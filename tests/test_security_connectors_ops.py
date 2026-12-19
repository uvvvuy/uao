"""Secret broker, identity, isolation, connectors, planner, and ops."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tests._support import simulated_kernel_client
from uao.adapters import (
    AdapterCatalog,
    AdapterSpec,
    CallableAdapter,
    HumanTaskService,
    SubprocessAdapter,
)
from uao.connectors import (
    HumanCompanyHttpAdapter,
    McpHttpAdapter,
    McpSubprocessAdapter,
    OpenAICompatibleAdapter,
    WebhookReceiver,
    WebhookSenderAdapter,
    make_human_task_http_server,
    webhook_signature,
)
from uao.errors import (
    AdapterError,
    IdentityError,
    IsolationError,
    SecretError,
    StorageError,
    ValidationError,
)
from uao.gateway import ToolGateway
from uao.inbox import semantic_manifest_errors
from uao.isolation import FilePolicy, NetworkPolicy, ResourceLimits, SafeHttpClient
from uao.models import ContextPack, Identity, SideEffect
from uao.ops import backup_state, gate_report, health_report, restore_state
from uao.orchestrator import Orchestrator, Plan, PlanTask
from uao.planner import GoalPlanner, GoalSpec
from uao.registry import CapabilityRegistry
from uao.scenarios import build_universal_system
from uao.security import ApprovalStore, AuditLog, DelegationAuthority
from uao.storage import SQLiteStore
from uao.vault import IdentityKeyring, SecretBroker, load_key_material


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
    return registry, gateway, catalog, orchestrator, audit, approvals


def spec(cid, capability, **kwargs):
    return AdapterSpec(
        component_id=cid,
        kind=kwargs.pop("kind", "tool"),
        name=cid,
        operation_id=kwargs.pop("operation_id", "execute"),
        capability=capability,
        **kwargs,
    )


class LocalServer:
    def __init__(self, handler):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def json_handler(routes, seen):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
            status, payload, extra = routes(self.path, body, dict(self.headers))
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for name, value in extra.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):  # noqa: N802
            self.do_POST()

    return Handler


class VaultTests(unittest.TestCase):
    def test_encrypted_at_rest_grant_lease_rotate_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            broker = SecretBroker(b"correct horse battery", path=path)
            broker.put("secret://provider/key", "sk-live-very-secret-value")
            raw = path.read_text()
            self.assertNotIn("sk-live-very-secret-value", raw)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(SecretError):
                SecretBroker(b"wrong password here", path=path)
            grant = broker.grant(
                "secret://provider/key",
                component_id="model.x",
                operation_id="generate",
                actor_id="orchestrator",
                max_uses=1,
            )
            with self.assertRaises(SecretError):  # wrong operation scope
                broker.lease(
                    grant.id, component_id="model.x",
                    operation_id="other", actor_id="orchestrator",
                )
            lease = broker.lease(
                grant.id, component_id="model.x",
                operation_id="generate", actor_id="orchestrator",
            )
            self.assertEqual(lease.bearer_header()["Authorization"],
                             "Bearer sk-live-very-secret-value")
            self.assertNotIn("sk-live", repr(lease))
            with self.assertRaises(SecretError):  # exhausted
                broker.lease(
                    grant.id, component_id="model.x",
                    operation_id="generate", actor_id="orchestrator",
                )
            broker.rotate("secret://provider/key", "sk-live-rotated-value")
            grant2 = broker.grant(
                "secret://provider/key", component_id="model.x",
                operation_id="generate", actor_id="orchestrator",
            )
            lease2 = broker.lease(
                grant2.id, component_id="model.x",
                operation_id="generate", actor_id="orchestrator",
            )
            self.assertEqual(lease2.version, 2)
            self.assertEqual(lease2.reveal(), "sk-live-rotated-value")
            broker.revoke_secret("secret://provider/key")
            self.assertEqual(broker.list_refs()[0]["status"], "revoked")
            self.assertNotIn("sk-live-rotated-value", path.read_text())

    def test_key_file_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "key"
            key.write_text("0123456789abcdef0123456789abcdef")
            os.chmod(key, 0o644)
            with self.assertRaises(SecretError):
                load_key_material(key_file=key)
            os.chmod(key, 0o600)
            self.assertEqual(len(load_key_material(key_file=key)), 32)

    def test_manifest_raw_secret_value_rejected(self):
        errors = semantic_manifest_errors(
            {"kind": "tool", "description": "Bearer abcdefghijklmnop"}
        )
        self.assertTrue(any("raw secret" in e for e in errors), errors)


class IdentityTests(unittest.TestCase):
    def test_signed_approval_separation_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "state.db")
            try:
                keyring = IdentityKeyring(store)
                requester = Identity(id="agent-1", kind="agent")
                approver = Identity(id="human-1", kind="human")
                keyring.create(requester)
                keyring.create(approver)
                # Q1/Q2: production approval is an envelope verified
                # against the kernel's enrolled principals only; a
                # caller-supplied keyring is never the trust root.
                from uao.canonical import digest
                from uao.errors import ApprovalError
                from uao.kernel import Kernel
                from uao.kernel.principals import PrincipalRegistry
                kernel = Kernel(store)
                admin_key = b"admin-key-fixture-0123456789abcdef0123"
                human_key = b"human-key-fixture-0123456789abcdef0123"
                kernel.enroll_first_admin(
                    "admin-1", controller="admin-1", key_bytes=admin_key)
                signer = PrincipalRegistry()
                signer.register(Identity(id="admin-1", kind="human"),
                                controller="admin-1", key_bytes=admin_key)
                kernel.enroll_principal(
                    envelope=signer.sign(
                        "admin-1", purpose="principal_enroll",
                        payload={"principal_id": "human-1", "kind": "human",
                                 "controller": "human-1",
                                 "key_fingerprint": digest(
                                     {"key": human_key.hex()})}),
                    principal_id="human-1", kind="human",
                    controller="human-1", key_bytes=human_key)
                approvals = kernel.approvals
                approval = approvals.request(
                    action_digest="sha256:abc", requested_by="agent-1", summary="write"
                )
                envelope = kernel.principals.sign(
                    "human-1", purpose="approval",
                    payload={"approval_id": approval.id, "action_digest": "sha256:abc"},
                )
                approved = approvals.approve(approval.id, envelope=envelope)
                self.assertEqual(approved.approver, "human-1")
                # Replay of the same envelope is refused (nonce).
                approval2 = approvals.request(
                    action_digest="sha256:abc", requested_by="agent-1",
                    summary="write again")
                with self.assertRaises(ApprovalError):
                    approvals.approve(approval2.id, envelope=envelope)
                with self.assertRaises(IdentityError):  # replay nonce
                    keyring.verify(envelope, purpose="approval")
                self_env = keyring.sign(
                    signer=requester, purpose="approval",
                    payload={"approval_id": "x", "action_digest": "y"},
                )
                with self.assertRaises(IdentityError):  # separation of duties
                    keyring.verify_separation(
                        requester_id="agent-1", approval_envelope=self_env
                    )
                tampered = dict(envelope)
                tampered["payload"] = {"approval_id": approval.id, "action_digest": "evil"}
                with self.assertRaises(IdentityError):
                    keyring.verify(tampered, purpose="approval", consume_nonce=False)
            finally:
                store.close()

    def test_signed_human_completion(self):
        service = HumanTaskService()
        task = service.assign(title="Review", assignee="company-1", assignee_kind="company")
        keyring = IdentityKeyring()
        company = Identity(id="company-1", kind="human")
        other = Identity(id="company-2", kind="human")
        keyring.create(company)
        keyring.create(other)
        bad = keyring.sign(
            signer=other, purpose="human_task_complete",
            payload={"human_task_id": task.id, "evidence": {"report": "x"}},
        )
        with self.assertRaises(IdentityError):
            service.complete_signed(task.id, keyring=keyring, envelope=bad)
        good = keyring.sign(
            signer=company, purpose="human_task_complete",
            payload={"human_task_id": task.id, "evidence": {"report": "evidence://1"}},
        )
        done = service.complete_signed(task.id, keyring=keyring, envelope=good)
        self.assertEqual(done.status, "completed")


class IsolationTests(unittest.TestCase):
    def test_subprocess_secret_env_scrubbed_and_limits(self):
        broker = SecretBroker(b"vault-password-123")
        broker.put("secret://tool/key", "topsecret-value-999")
        grant = broker.grant(
            "secret://tool/key", component_id="tool.x", operation_id="execute",
            actor_id="orchestrator",
        )

        def secret_env():
            lease = broker.lease(
                grant.id, component_id="tool.x", operation_id="execute",
                actor_id="orchestrator",
            )
            return lease.env("TOOL_KEY")

        adapter = SubprocessAdapter(
            spec("tool.x", "tool.run"),
            [sys.executable, "-c",
             "import json,os,sys; json.load(sys.stdin); "
             "print(json.dumps({'leak': os.environ.get('TOOL_KEY',''), 'ok': True}))"],
            allowed_executables=frozenset({sys.executable}),
            secret_env_provider=secret_env,
        )
        result = adapter.execute({})
        # The child saw the secret, but the returned value is scrubbed by
        # the gateway in real flow; direct adapter output proves injection.
        self.assertEqual(result["leak"], "topsecret-value-999")
        self.assertEqual(broker.scrub(result["leak"]), "[REDACTED]")

    def test_subprocess_output_cap_timeout_and_cwd_jail(self):
        noisy = SubprocessAdapter(
            spec("tool.noisy", "tool.noisy"),
            [sys.executable, "-c",
             "import json,sys; json.load(sys.stdin); print(json.dumps({'x':'y'*5000}))"],
            allowed_executables=frozenset({sys.executable}),
            limits=ResourceLimits(timeout_seconds=5, max_output_bytes=200),
        )
        with self.assertRaises(IsolationError):
            noisy.execute({})
        slow = SubprocessAdapter(
            spec("tool.slow", "tool.slow"),
            [sys.executable, "-c",
             "import json,sys,time; json.load(sys.stdin); time.sleep(5); print('{}')"],
            allowed_executables=frozenset({sys.executable}),
            limits=ResourceLimits(timeout_seconds=0.3, cpu_seconds=5),
        )
        with self.assertRaises(IsolationError):
            slow.execute({})
        with tempfile.TemporaryDirectory() as tmp:
            policy = FilePolicy(work_root=Path(tmp) / "jail")
            with self.assertRaises(IsolationError):
                policy.resolve_workdir(Path(tmp) / "outside")
            with self.assertRaises(IsolationError):
                policy.check_path("/etc/passwd")

    def test_http_redirect_private_and_dns_guard(self):
        seen = []
        server = LocalServer(json_handler(
            lambda path, body, headers: (302, {}, {"Location": "http://127.0.0.1/evil"}),
            seen,
        ))
        try:
            client = SafeHttpClient(NetworkPolicy(
                allowed_origins=frozenset({server.base}), allow_private=True))
            with self.assertRaises(IsolationError):
                client.request_json("POST", server.base + "/x", body={})
            strict = SafeHttpClient(NetworkPolicy(
                allowed_origins=frozenset({server.base}), allow_private=False))
            with self.assertRaises(IsolationError):
                strict.request_json("POST", server.base + "/x", body={})
        finally:
            server.close()


class ConnectorTests(unittest.TestCase):
    def test_openai_compatible_via_gateway_with_broker_header(self):
        seen = []

        def routes(path, body, headers):
            return 200, {
                "model": body["model"],
                "choices": [{"message": {"content": "hello from model"},
                             "finish_reason": "stop"}],
                "usage": {"total_tokens": 7},
            }, {}

        server = LocalServer(json_handler(routes, seen))
        try:
            broker = SecretBroker(b"vault-password-123")
            broker.put("secret://model/key", "sk-local-test-key")
            grant = broker.grant(
                "secret://model/key", component_id="model.provider",
                operation_id="generate", actor_id="orchestrator", max_uses=5,
            )

            def headers():
                lease = broker.lease(
                    grant.id, component_id="model.provider",
                    operation_id="generate", actor_id="orchestrator",
                )
                return lease.bearer_header()

            _, _, catalog, orchestrator, audit, _ = make_system()
            catalog.register(OpenAICompatibleAdapter(
                spec("model.provider", "model.generate", kind="model",
                     operation_id="generate"),
                server.base,
                model="local-model",
                allowed_origins=frozenset({server.base}),
                allow_private=True,
                header_provider=headers,
            ))
            plan = Plan(id="model-plan", goal="ask", tasks=(
                PlanTask(id="ask", capability="model.generate",
                         arguments={"prompt": "hi"}, resource="tasks/model"),
            ))
            orchestrator.submit(plan)
            status = orchestrator.run("model-plan")
            self.assertEqual(status["status"], "succeeded")
            self.assertEqual(status["tasks"][0]["result"]["text"], "hello from model")
            self.assertEqual(seen[0]["headers"].get("Authorization"),
                             "Bearer sk-local-test-key")
            audit_text = json.dumps([e.payload for e in audit.events])
            self.assertNotIn("sk-local-test-key", audit_text)
        finally:
            server.close()

    def test_mcp_http_initialize_and_call(self):
        seen = []

        def routes(path, body, headers):
            if body.get("method") == "initialize":
                return 200, {"jsonrpc": "2.0", "id": body["id"], "result": {
                    "serverInfo": {"name": "local-mcp", "version": "1"}}}, {
                    "Mcp-Session-Id": "sess-1"}
            return 200, {"jsonrpc": "2.0", "id": body["id"], "result": {
                "content": [{"type": "text", "text": "tool ok"}],
                "echo_tool": body["params"]["name"],
                "session": headers.get("Mcp-Session-Id"),
            }}, {}

        server = LocalServer(json_handler(routes, seen))
        try:
            adapter = McpHttpAdapter(
                spec("mcp.local", "mcp.echo", kind="service", operation_id="call_tool"),
                server.base + "/mcp",
                allowed_origins=frozenset({server.base}),
                tool_name="echo",
                allow_private=True,
            )
            result = adapter.execute({"arguments": {"x": 1}})
            self.assertEqual(result["echo_tool"], "echo")
            self.assertEqual(result["session"], "[REDACTED]")  # session id is a credential-like value; never echoed
            self.assertEqual(result["mcp_server"]["name"], "local-mcp")
        finally:
            server.close()

    def test_mcp_subprocess_jsonrpc_lines(self):
        script = (
            "import json,sys\n"
            "for line in sys.stdin:\n"
            "    req=json.loads(line)\n"
            "    if 'id' not in req: continue\n"
            "    if req['method']=='initialize':\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'serverInfo':{'name':'sub-mcp'}}}), flush=True)\n"
            "    else:\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'tool':req['params']['name'],'args':req['params']['arguments']}}), flush=True)\n"
        )
        adapter = McpSubprocessAdapter(
            spec("mcp.sub", "mcp.echo", kind="service", operation_id="call_tool"),
            [sys.executable, "-c", script],
            allowed_executables=frozenset({sys.executable}),
            tool_name="echo",
        )
        result = adapter.execute({"arguments": {"x": 2}})
        self.assertEqual(result["tool"], "echo")
        self.assertEqual(result["args"], {"x": 2})

    def test_webhook_signed_sender_receiver_replay(self):
        secret = "webhook-signing-secret"
        handled = []
        receiver = WebhookReceiver(
            secret_provider=lambda: secret,
            on_event=lambda event: handled.append(event) or {"ok": True},
        )
        seen = []

        def routes(path, body, headers):
            raw = json.dumps(body, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode()
            result = receiver.receive(
                body=raw,
                signature=headers.get("X-UAO-Signature", ""),
                timestamp=headers.get("X-UAO-Timestamp", ""),
                event_id=headers.get("X-UAO-Event-Id", ""),
            )
            return 200, result, {}

        server = LocalServer(json_handler(routes, seen))
        try:
            sender = WebhookSenderAdapter(
                spec("webhook.out", "webhook.send", kind="service",
                     operation_id="send",
                     side_effect=SideEffect.EXTERNAL_WRITE,
                     approval_required=True,
                     resource_template="webhooks/{event_id}"),
                server.base + "/hook",
                allowed_origins=frozenset({server.base}),
                secret_provider=lambda: secret,
                allow_private=True,
            )
            first = sender.execute({"event_id": "evt-1", "event_type": "uao.test",
                                    "data": {"x": 1}})
            second = sender.execute({"event_id": "evt-1", "event_type": "uao.test",
                                     "data": {"x": 1}})
            self.assertEqual(first["response"]["status"], "accepted")
            self.assertEqual(second["response"]["status"], "duplicate")
            self.assertEqual(len(handled), 1)
            body = b'{"id":"evt-2"}'
            with self.assertRaises(IdentityError):
                receiver.receive(body=body, signature="sha256=bad",
                                 timestamp=str(int(time.time())), event_id="evt-2")
            good_sig = webhook_signature(secret, str(int(time.time())), body)
            self.assertEqual(
                receiver.receive(body=body, signature=good_sig,
                                 timestamp=str(int(time.time())), event_id="evt-2")["status"],
                "accepted",
            )
        finally:
            server.close()

    def test_human_company_http_channel(self):
        service = HumanTaskService()
        channel_secret = "test-channel-secret-0123456789"
        server = make_human_task_http_server(
            service,
            principal_secrets={"company.http": channel_secret},
            assigners=frozenset({"company.http"}),
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            _, _, catalog, orchestrator, _, _ = make_system()
            for operation_id in ("assign_task", "check_task", "complete_task"):
                catalog.register(HumanCompanyHttpAdapter(
                    spec("company.http", f"human.{operation_id}", kind="company",
                         operation_id=operation_id,
                         side_effect=(SideEffect.READ_ONLY if operation_id == "check_task"
                                      else SideEffect.EXTERNAL_WRITE),
                         approval_required=operation_id != "check_task",
                         resource_template=(
                             "human/{actor}"
                             if operation_id == "complete_task"
                             else "human/{assignee}")),
                    base,
                    allowed_origins=frozenset({base}),
                    allow_private=True,
                    auth_secret_provider=lambda: channel_secret,
                ))
            plan = Plan(id="company-http", goal="company task", tasks=(
                PlanTask(id="assign", capability="human.assign_task",
                         arguments={"title": "Deliver report",
                                    "assignee": "company.http",
                                    "task_id": "htask-http-1"},
                         resource="human/company"),
            ))
            orchestrator.submit(plan)
            first = orchestrator.run("company-http")
            self.assertEqual(first["status"], "waiting")
            service.accept("htask-http-1", actor="company.http")
            service.complete("htask-http-1", actor="company.http",
                             evidence={"report": "evidence://done"})
            final = orchestrator.run("company-http")
            self.assertEqual(final["status"], "succeeded")
        finally:
            server.shutdown()
            server.server_close()


class PlannerOpsTests(unittest.TestCase):
    def test_goal_compile_review_budget_and_execute(self):
        system = build_universal_system()
        try:
            goal = GoalSpec.from_record({
                "goal": "احسب ولخّص",
                "plan_id": "goal-test",
                "budget": {"max_calls": 5, "max_cost_units": 10, "max_seconds": 60},
                "steps": [
                    {"id": "stats", "capability": "math.stats",
                     "arguments": {"values": [1, 2, 3]}, "resource": "tasks/stats"},
                    {"id": "summary", "capability": "model.generate",
                     "arguments": {"prompt": "sum is $stats.sum"},
                     "depends_on": ["stats"], "resource": "tasks/summary"},
                ],
            })
            compiled = GoalPlanner(system.catalog).compile_and_submit(
                goal, system.orchestrator
            )
            self.assertTrue(compiled.review["executable"])
            self.assertEqual(compiled.review["estimated_calls"], 2)
            self.assertTrue(compiled.review["steps"][0]["alternatives"])
            status = system.orchestrator.run("goal-test")
            self.assertEqual(status["status"], "succeeded")
            self.assertEqual(status["budget"]["calls_used"], 2)
        finally:
            system.close()

    def test_goal_budget_exceeded_stops_execution(self):
        _, _, catalog, orchestrator, _, _ = make_system()
        catalog.register(CallableAdapter(
            spec("tool.a", "work", cost_units=5), lambda a: {"ok": True}))
        goal = GoalSpec.from_record({
            "goal": "too expensive",
            "plan_id": "goal-budget",
            "budget": {"max_calls": 10, "max_cost_units": 1},
            "steps": [{"id": "one", "capability": "work", "resource": "tasks/1"}],
        })
        compiled = GoalPlanner(catalog).compile(goal)
        self.assertFalse(compiled.review["executable"])
        orchestrator.submit(compiled.plan)
        status = orchestrator.run("goal-budget")
        self.assertEqual(status["status"], "failed")
        self.assertIn("budget_exceeded", status["tasks"][0]["error"])

    def test_backup_restore_health_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            system = build_universal_system(state)
            try:
                from uao.scenarios import acceptance_plan

                system.orchestrator.submit(acceptance_plan("ops-plan"))
                first = system.orchestrator.run("ops-plan")
                self.assertEqual(first["status"], "waiting")
            finally:
                system.close()
            backup = Path(tmp) / "backup.db"
            manifest = backup_state(state, backup)
            self.assertTrue(manifest["audit_chain_valid"])
            self.assertTrue(Path(manifest["manifest_path"]).is_file())
            restored = Path(tmp) / "restored.db"
            result = restore_state(backup, restored)
            self.assertTrue(result["audit_chain_valid"])
            with self.assertRaises(StorageError):  # no silent overwrite
                restore_state(backup, restored)
            health = health_report(restored)
            self.assertTrue(health["healthy"])
            self.assertEqual(health["schema_version"], 4)
            report = gate_report(
                state_path=restored, test_count=100,
                benchmark={"totals": {"failures": 0, "successes": 5, "tasks": 5}},
            )
            self.assertEqual(report["scope"], "local-single-host")
            self.assertTrue(report["report_digest"].startswith("sha256:"))
            self.assertTrue(any("distributed" in gap for gap in report["gaps"]))
            # Tampered backup is refused.
            backup.write_bytes(backup.read_bytes() + b"tamper")
            with self.assertRaises(StorageError):
                restore_state(backup, Path(tmp) / "other.db")


if __name__ == "__main__":
    unittest.main()
