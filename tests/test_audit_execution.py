"""Regression tests for the execution/cluster audit fixes."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import math
import os
import sqlite3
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
    AdapterCatalog, AdapterSpec, CallableAdapter, HumanTaskAdapter,
    HumanTaskService, ModelAdapter, SQLiteDataSourceAdapter,
)
from uao.cluster import (
    ClusterCoordinator, ClusterError, QuotaExceeded, _effect_scope,
    effect_file_handler, make_cluster_server, ClusterClient,
)
from uao.connectors import (
    HumanCompanyHttpAdapter, McpSubprocessAdapter, OpenAICompatibleAdapter,
    WebhookReceiver, WebhookSenderAdapter, make_human_task_http_server,
    webhook_signature,
)
from uao.container import ContainerMount, ContainerPolicy, ContainerRuntime
from uao.errors import AdapterError, OrchestrationError, ValidationError
from uao.gateway import ToolGateway
from uao.isolation import (
    IsolationError, NetworkPolicy, ResourceLimits, SafeHttpClient,
    SubprocessPolicy, resolve_host_checked, run_restricted_subprocess,
)
from uao.models import Identity, LifecycleState, SideEffect
from uao.orchestrator import Orchestrator, Plan, PlanTask
from uao.planner import GoalPlanner, GoalSpec, GoalStep
from uao.registry import CapabilityRegistry
from uao.scale import run_scale_test
from uao.security import ApprovalStore, AuditLog, DelegationAuthority
from uao.workers import FencingError, JobQueue, QueueError


def spec(cid="tool.a", capability="work", **kwargs):
    return AdapterSpec(
        component_id=cid, kind=kwargs.pop("kind", "tool"), name=cid,
        operation_id=kwargs.pop("operation_id", "execute"),
        capability=capability, **kwargs,
    )


def make_system(*, approval_provider=None):
    registry = CapabilityRegistry()
    approvals = ApprovalStore(simulated=True)
    audit = AuditLog()
    authority = DelegationAuthority()
    gateway = ToolGateway(registry, approvals=approvals, audit=audit,
                          authority=authority)
    catalog = AdapterCatalog(registry, gateway, simulated=True)
    orchestrator = Orchestrator(
        kernel_client=simulated_kernel_client(registry=registry, gateway=gateway, catalog=catalog, authority=authority, approvals=approvals, audit=audit), registry=registry, catalog=catalog, owner=Identity(id="owner", kind="user"),
        actor=Identity(id="orchestrator", kind="agent"),
        approver=Identity(id="approver", kind="human"),
        approval_provider=approval_provider, approval_mode="simulated" if approval_provider else "human",
    )
    return registry, gateway, catalog, orchestrator, approvals


class AuthorityFromArgumentsTests(unittest.TestCase):
    def test_mcp_and_model_overrides_refused(self):
        mcp = McpSubprocessAdapter(
            spec("mcp.x", "mcp.echo", kind="service", operation_id="call_tool"),
            [sys.executable, "-c", "pass"],
            allowed_executables=frozenset({sys.executable}), tool_name="echo",
        )
        with self.assertRaises(AdapterError):
            mcp.execute({"tool": "delete_everything", "arguments": {}})

        seen = []
        model = ModelAdapter(
            spec("model.x", "model.generate", kind="model", operation_id="generate"),
            lambda args: seen.append(args) or {"text": "ok"},
            fixed_options={"model": "fixed", "max_tokens": 10},
        )
        with self.assertRaises(AdapterError):
            model.execute({"prompt": "hi", "model": "expensive"})
        with self.assertRaises(AdapterError):
            model.execute({"prompt": "hi", "options": {"max_tokens": 999999}})
        model.execute({"prompt": "hi"})
        self.assertEqual(seen[0]["options"]["max_tokens"], 10)

        with self.assertRaises(ValidationError):
            OpenAICompatibleAdapter(
                spec("model.y", "model.generate", kind="model"),
                "https://example.com", model="",
                allowed_origins=frozenset({"https://example.com"}),
            )

    def test_human_actor_fixed_by_adapter(self):
        service = HumanTaskService()
        assign = HumanTaskAdapter(
            spec("company.a", "human.assign_task", kind="company",
                 operation_id="assign_task"), service)
        # Assignee is assignment data, not authority: naming company.b
        # grants it nothing, and only company.b (authenticated) may act.
        other_id = assign.execute(
            {"title": "x", "assignee": "company.b"})["human_task_id"]
        self.assertEqual(service.tasks[other_id].assignee, "company.b")
        task_id = assign.execute({"title": "x"})["human_task_id"]
        complete = HumanTaskAdapter(
            spec("company.a", "human.complete_task", kind="company",
                 operation_id="complete_task"), service)
        with self.assertRaises(AdapterError):
            complete.execute({
                "human_task_id": task_id, "actor": "company.b",
                "evidence": {"ref": "e"},
            })
        done = complete.execute({
            "human_task_id": task_id, "evidence": {"ref": "e"}})
        self.assertEqual(done["task_status"], "completed")

    def test_company_http_requires_hmac_and_bounds_body(self):
        service = HumanTaskService()
        secret = "company-secret-123456"
        with self.assertRaises(ValidationError):
            make_human_task_http_server(service)
        server = make_human_task_http_server(
            service, principal_secrets={"company.http": secret},
            max_body_bytes=1024,
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            conn.request("POST", "/tasks", body=b"{}",
                         headers={"Content-Type": "application/json"})
            self.assertEqual(conn.getresponse().status, 401)
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            conn.putrequest("POST", "/tasks")
            conn.putheader("Content-Length", "999999")
            conn.endheaders()
            self.assertEqual(conn.getresponse().status, 413)
            conn.close()

            adapter = HumanCompanyHttpAdapter(
                spec("company.http", "human.assign_task", kind="company",
                     operation_id="assign_task"),
                base, allowed_origins=frozenset({base}), allow_private=True,
                auth_secret_provider=lambda: secret,
            )
            with self.assertRaises(AdapterError):
                adapter.execute({"title": "x", "assignee": "other"})
            result = adapter.execute({"title": "x", "task_id": "a/b/../c"})
            self.assertEqual(result["human_task_id"], "a/b/../c")
            check = HumanCompanyHttpAdapter(
                spec("company.http", "human.check_task", kind="company",
                     operation_id="check_task"),
                base, allowed_origins=frozenset({base}), allow_private=True,
                auth_secret_provider=lambda: secret,
            )
            # The slash/dot id travels as one quoted segment.
            self.assertEqual(
                check.execute({"human_task_id": "a/b/../c"})["human_task_id"],
                "a/b/../c",
            )
        finally:
            server.shutdown(); server.server_close()


class ClusterScopeAndSplitBrainTests(unittest.TestCase):
    def coordinator(self, tmp, **kwargs):
        return ClusterCoordinator(
            Path(tmp) / "cluster.db",
            node_keys={"node-1": b"N1xK9Qw8Er7Ty6Ui5Op4As3DfG", "node-2": b"N2xK9Qw8Er7Ty6Ui5Op4As3DfG"},
            operator_key=b"Zx9Qw8Er7Ty6Ui5Op4As3DfGhJ",
            heartbeat_ttl_seconds=0.2, lease_seconds=30, **kwargs,
        )

    def test_scope_encoding_has_no_separator_collisions(self):
        self.assertNotEqual(
            _effect_scope("a|b", "c", "k"), _effect_scope("a", "b|c", "k"))
        self.assertNotEqual(
            ClusterCoordinator._quota_scopes("a|b", "p", "c"),
            ClusterCoordinator._quota_scopes("a", "b|p", "c"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValidationError):
                ClusterCoordinator(
                    Path(tmp) / "x.db", node_keys={"operator": b"N0xK9Qw8Er7Ty6Ui5Op4As3DfG"},
                    operator_key=b"Zx9Qw8Er7Ty6Ui5Op4As3DfGhJ")
            with self.assertRaises(ValidationError):
                ClusterCoordinator(
                    Path(tmp) / "y.db", node_keys={"node-1": b"Sm9Qw8Er7Ty6Ui5Op4As3DfGhJ"},
                    operator_key=b"Sm9Qw8Er7Ty6Ui5Op4As3DfGhJ")

    def test_heartbeat_loss_does_not_reap_or_reassign_before_lease_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            coord = self.coordinator(tmp)
            try:
                coord.register_node("node-1", capabilities=["compute"])
                coord.register_node("node-2", capabilities=["compute"])
                task = coord.submit_task(
                    tenant_id="t", deployment_id="d", capability="compute",
                    operation="run", payload={}, idempotency_key="k1")
                claimed = []
                for node in ("node-1", "node-2"):
                    claimed += coord.claim_tasks(node, lease_seconds=30)["tasks"]
                self.assertEqual(len(claimed), 1)
                owner = claimed[0]["node_id"]
                # Simulate heartbeat loss only; lease remains valid.
                coord._conn.execute(
                    "UPDATE nodes SET last_heartbeat=? WHERE node_id=?",
                    (time.time() - 100, owner))
                report = coord.reap()
                self.assertEqual(report["requeued"], 0)
                self.assertEqual(coord.task_status(task["task_id"])["status"], "leased")
                part = coord.partition_status(task["partition_id"])
                self.assertEqual(part["owner_node"], owner)
                with self.assertRaises(ValidationError):
                    coord.task_heartbeat(
                        owner, task["task_id"],
                        fencing=claimed[0]["fencing_generation"],
                        epoch=claimed[0]["epoch"], lease_seconds=math.inf)
            finally:
                coord.close()

    def test_quota_price_actual_floor_and_replay_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            coord = self.coordinator(tmp)
            try:
                coord.register_node("node-1", capabilities=["compute"])
                coord.set_quota("tenant:t", max_cost_micro=1000)
                with self.assertRaises(QuotaExceeded):
                    coord.submit_task(
                        tenant_id="t", deployment_id="d", capability="compute",
                        operation="run", payload={}, idempotency_key="unpriced")
                coord.set_price("local", "compute", cost_micro_per_call=100)
                with self.assertRaises(ValidationError):
                    coord.submit_task(
                        tenant_id="t", deployment_id="d", capability="compute",
                        operation="run", payload={}, idempotency_key="bad-est",
                        est_seconds=math.nan)
                task = coord.submit_task(
                    tenant_id="t", deployment_id="d", capability="compute",
                    operation="run", payload={}, idempotency_key="k1")
                claimed = coord.claim_tasks("node-1")["tasks"][0]
                coord.complete_task(
                    "node-1", task["task_id"],
                    fencing=claimed["fencing_generation"], epoch=claimed["epoch"],
                    result={"ok": True}, actual_cost_micro=0, actual_seconds=0)
                usage = coord.quota_status("tenant:t")["tenant:t"]
                self.assertEqual(usage["used_cost_micro"], 100)
                with self.assertRaises(ClusterError):
                    coord.complete_task(
                        "node-2", task["task_id"],
                        fencing=claimed["fencing_generation"],
                        epoch=claimed["epoch"], result={"ok": True})
                with self.assertRaises(ClusterError):
                    coord.complete_task(
                        "node-1", task["task_id"],
                        fencing=claimed["fencing_generation"] + 1,
                        epoch=claimed["epoch"], result={"ok": True})
            finally:
                coord.close()

    def test_effect_file_newline_injection_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            handler = effect_file_handler(Path(tmp) / "effects.log")
            with self.assertRaises(ClusterError):
                handler({"idempotency_key": "a\nb"})
            handler({"idempotency_key": "a"})
            handler({"idempotency_key": "a"})
            lines = (Path(tmp) / "effects.log").read_text().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["key"], "a")

    def test_cluster_client_does_not_follow_redirect(self):
        class Redirect(BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()
            def log_message(self, *args): pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = ClusterClient(
                f"http://127.0.0.1:{server.server_address[1]}",
                "operator", b"Zx9Qw8Er7Ty6Ui5Op4As3DfGhJ")
            with self.assertRaises(ClusterError):
                client.call("/cluster/status", {})
        finally:
            server.shutdown(); server.server_close()


class WorkerTests(unittest.TestCase):
    def test_fencing_lease_conflict_effect_binding_and_claim_kinds(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = JobQueue(Path(tmp) / "q.db")
            try:
                for suffix in ("", "-wal", "-shm"):
                    mode = stat.S_IMODE(os.stat(str(queue.path) + suffix).st_mode)
                    self.assertEqual(mode, 0o600)
                queue.enqueue("echo", {"a": 1}, idempotency_key="k1")
                with self.assertRaises(QueueError):
                    queue.enqueue("echo", {"a": 2}, idempotency_key="k1")
                with self.assertRaises(QueueError):
                    queue.claim("w1", lease_seconds=math.nan)
                with self.assertRaises(QueueError):
                    queue.claim("w1", lease_seconds=10**9)
                job = queue.claim("w1", lease_seconds=30)
                self.assertTrue(queue.record_effect(
                    "eff", job_id=job.id, worker_id="w1",
                    fencing_token=job.fencing_token))
                queue._conn.execute(
                    "UPDATE jobs SET lease_expires_at=? WHERE id=?",
                    (time.time() - 1, job.id))
                with self.assertRaises(FencingError):
                    queue.complete(job.id, worker_id="w1",
                                   fencing_token=job.fencing_token, result={})
                # Claim kinds are filtered in SQL, not after LIMIT 50.
                for i in range(60):
                    queue.enqueue("other", {}, idempotency_key=f"other-{i}")
                queue.enqueue("wanted", {}, idempotency_key="wanted")
                claimed = queue.claim("w2", kinds=frozenset({"wanted"}))
                self.assertEqual(claimed.kind, "wanted")
                with self.assertRaises(QueueError):
                    queue.record_effect(
                        "eff", job_id=claimed.id, worker_id="w2",
                        fencing_token=claimed.fencing_token)
            finally:
                queue.close()


class OrchestratorTests(unittest.TestCase):
    def test_root_grant_narrow_and_approval_not_self_approved(self):
        _, _, catalog, orchestrator, approvals = make_system()
        calls = []
        catalog.register(CallableAdapter(
            spec("tool.writer", "notes.write", operation_id="write",
                 side_effect=SideEffect.REVERSIBLE_WRITE, approval_required=True,
                 resource_template="notes/one"),
            lambda a: calls.append(a) or {"ok": True}))
        catalog.register(CallableAdapter(
            spec("tool.other", "other"), lambda a: {"ok": True}))
        plan = Plan(id="p", goal="g", max_calls=3, max_cost_units=3, tasks=(
            PlanTask(id="w", capability="notes.write", resource="notes/one"),))
        orchestrator.submit(plan)
        status = orchestrator.run("p")
        self.assertEqual(status["status"], "waiting")
        self.assertEqual(calls, [])
        # Q5: orchestrator is a kernel client; grant terms come back
        # as a kernel record, not a reachable authority object.
        root = orchestrator.kernel.call(
            "grant_status", {"grant_id": plan.root_grant_id})["grant"]
        self.assertEqual(set(root["operations"]), {"tool.writer:write"})
        self.assertEqual(tuple(root["resources"]), ("notes/one",))
        self.assertLessEqual(root["max_calls"], 3)
        self.assertEqual(len(approvals.approvals), 1)
        approval = next(iter(approvals.approvals.values()))
        self.assertEqual(approval.status, "pending")
        # External approval, then resume.
        approvals.approve(approval.id, approver=Identity(id="human", kind="human"))
        self.assertEqual(orchestrator.run("p")["status"], "succeeded")
        self.assertEqual(len(calls), 1)

    def test_write_retry_blocked_timeout_fast_and_template_scope(self):
        _, _, catalog, orchestrator, _ = make_system()
        calls = []
        def fail(args):
            calls.append(1)
            raise RuntimeError("Bearer abcdefghijklmnop failed")
        catalog.register(CallableAdapter(
            spec("tool.writer", "write", side_effect=SideEffect.REVERSIBLE_WRITE,
                 resource_template="notes/one"),
            fail))
        plan = Plan(id="p", goal="g", tasks=(
            PlanTask(id="w", capability="write", resource="notes/one", retries=3),))
        orchestrator.submit(plan)
        status = orchestrator.run("p")
        self.assertEqual(status["tasks"][0]["status"], "blocked_unknown")
        self.assertEqual(len(calls), 1)
        self.assertNotIn("abcdefghijklmnop", status["tasks"][0]["error"])

        _, _, catalog, orchestrator, _ = make_system()
        catalog.register(CallableAdapter(
            spec("tool.slow", "slow"),
            lambda a: time.sleep(2) or {"ok": True}))
        plan = Plan(id="slow", goal="g", tasks=(
            PlanTask(id="s", capability="slow", timeout_seconds=0.05),))
        orchestrator.submit(plan)
        started = time.monotonic()
        status = orchestrator.run("slow")
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(status["tasks"][0]["status"], "blocked_unknown")

        with self.assertRaises(OrchestrationError):
            orchestrator.submit(Plan(id="bad", goal="g", max_parallel=100001, tasks=(
                PlanTask(id="a", capability="slow"),)))
        with self.assertRaises(OrchestrationError):
            orchestrator.submit(Plan(id="bad2", goal="g", tasks=(
                PlanTask(id="a", capability="slow"),
                PlanTask(id="b", capability="slow", arguments={"x": "$a.value"}),
            )))


class IsolationTests(unittest.TestCase):
    def test_executable_full_path_and_stdin_timeout(self):
        with self.assertRaises(ValidationError):
            SubprocessPolicy(allowed_executables=frozenset({"python3"})).validate_argv(
                ["python3", "-c", "pass"])
        policy = SubprocessPolicy(
            allowed_executables=frozenset({sys.executable}),
            limits=ResourceLimits(timeout_seconds=0.2, max_input_bytes=1_000_000),
        )
        started = time.monotonic()
        with self.assertRaises(IsolationError):
            run_restricted_subprocess(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                policy=policy, input_json={"blob": "x" * 500_000})
        self.assertLess(time.monotonic() - started, 2.0)

    def test_ssrf_encoded_path_and_cgnat(self):
        with self.assertRaises(IsolationError):
            resolve_host_checked("100.64.0.1", 80, allow_private=False)
        client = SafeHttpClient(NetworkPolicy(
            allowed_origins=frozenset({"https://example.com"}),
            allowed_path_prefixes=("/tasks",)))
        # T-02/X5: assert the refusal *reason*, not just the
        # type -- the old assertRaises passed on the mutant
        # because the request really went to example.com and
        # its 404 raised a different IsolationError.  Every
        # refusal below happens before any connection.
        for url, reason in (
            ("https://example.com/tasks/%2e%2e/admin",
             "path traversal refused"),
            ("https://example.com/tasks/%252e%252e/admin",
             "path traversal refused"),
            ("https://example.com/tasks/../admin",
             "path traversal refused"),
            ("https://example.com/tasks-evil",
             "path not allowed"),
            ("https://example.com/tasks%2fadmin",
             "encoded separators"),
        ):
            with self.assertRaises(IsolationError) as caught:
                client.request_json("GET", url)
            self.assertIn(reason, str(caught.exception), url)


class ContainerTests(unittest.TestCase):
    def test_mount_comma_image_pull_and_user(self):
        policy = ContainerPolicy(
            mounts=(ContainerMount("/tmp/a,readonly=false", "/data"),),
            allowed_mount_roots=("/tmp",),
            allowed_images=frozenset({"python:3.12-slim"}),
        )
        with self.assertRaises(ValidationError):
            ContainerRuntime(binary="docker", policy=policy).build_command(
                "python:3.12-slim", ["true"], runtime="/usr/bin/docker")
        runtime = ContainerRuntime(
            binary="docker",
            policy=ContainerPolicy(allowed_images=frozenset({"python:3.12-slim"})))
        command = runtime.build_command(
            "python:3.12-slim", ["true"], runtime="/usr/bin/docker")
        self.assertIn("--pull=never", command)
        self.assertIn("65534:65534", command)
        with self.assertRaises(ValidationError):
            runtime.build_command("alpine:latest", ["true"], runtime="/usr/bin/docker")
        with self.assertRaises(ValidationError):
            ContainerRuntime(policy=ContainerPolicy(user="0:0")).build_command(
                "python@sha256:" + "a" * 64, ["true"], runtime="/usr/bin/docker")

    def test_streaming_cap_and_timeout_kills_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log"
            fake = Path(tmp) / "docker"
            fake.write_text(
                "#!/bin/sh\n"
                f"echo \"$@\" >> {log}\n"
                "if [ \"$1\" = kill ]; then exit 0; fi\n"
                "case \"$*\" in *sleep*) sleep 5;; *) head -c 100000 /dev/zero;; esac\n")
            fake.chmod(0o755)
            image = "python@sha256:" + "b" * 64
            runtime = ContainerRuntime(
                binary=str(fake),
                policy=ContainerPolicy(timeout_seconds=0.2, max_output_bytes=1024))
            started = time.monotonic()
            with self.assertRaises(Exception):
                runtime.run(image, ["sleep"])
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertIn("kill", log.read_text())
            with self.assertRaises(Exception):
                runtime.run(image, ["flood"])


class WebhookAndHumanTests(unittest.TestCase):
    def test_webhook_exact_bytes_and_retry_after_handler_failure(self):
        secret = "webhook-secret-123456"
        attempts = []
        def on_event(event):
            attempts.append(event["id"])
            if len(attempts) == 1:
                raise RuntimeError("handler down")
            return {"ok": True}
        receiver = WebhookReceiver(secret_provider=lambda: secret, on_event=on_event)
        body = b'{ "id" : "evt-1", "type":"x" }'
        ts = str(int(time.time()))
        sig = webhook_signature(secret, ts, body)
        with self.assertRaises(RuntimeError):
            receiver.receive(body=body, signature=sig, timestamp=ts, event_id="evt-1")
        result = receiver.receive(body=body, signature=sig, timestamp=ts, event_id="evt-1")
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(
            receiver.receive(body=body, signature=sig, timestamp=ts,
                             event_id="evt-1")["status"], "duplicate")

    def test_human_escalate_expired_and_assign_conflict(self):
        service = HumanTaskService(escalators=frozenset({"ops-lead"}))
        task = service.assign(title="x", assignee="company.a",
                              assignee_kind="company", task_id="t1")
        with self.assertRaises(AdapterError):
            service.assign(title="different", assignee="company.a",
                           assignee_kind="company", task_id="t1")
        with self.assertRaises(AdapterError):
            service.escalate("t1", actor="stranger", reason="help")
        service.escalate("t1", actor="ops-lead", reason="help")
        with self.assertRaises(AdapterError):
            service.escalate("t1", actor="ops-lead", reason="again")
        expiring = service.assign(title="y", assignee="company.a",
                                  due_in_seconds=0.01)
        time.sleep(0.02)
        with self.assertRaises(AdapterError):
            service.complete(expiring.id, actor="company.a",
                             evidence={"ref": "e"})
        self.assertEqual(service.check(expiring.id).status, "expired")

    def test_adapter_reregister_no_downgrade_or_quarantine_promotion(self):
        registry, _, catalog, _, _ = make_system()
        catalog.register(CallableAdapter(
            spec("tool.a", "work", side_effect=SideEffect.REVERSIBLE_WRITE,
                 approval_required=True,
                 resource_template="notes/one"), lambda a: {}))
        with self.assertRaises(ValidationError):
            catalog.register(CallableAdapter(spec("tool.a", "work"), lambda a: {}))

        registry2, _, catalog2, _, _ = make_system()
        catalog2.register(CallableAdapter(spec("tool.b", "work"), lambda a: {}))
        component = registry2.get("tool.b")
        component.state = LifecycleState.QUARANTINED
        # A fresh catalog (reopen) must not promote the quarantined component.
        catalog3 = AdapterCatalog(registry2, catalog2.gateway, simulated=True)
        with self.assertRaises(ValidationError):
            catalog3.register(CallableAdapter(spec("tool.b", "work"), lambda a: {}))
        self.assertEqual(component.state, LifecycleState.QUARANTINED)


class PlannerScaleDataTests(unittest.TestCase):
    def test_planner_review_binds_arguments_and_plan_conflict(self):
        _, _, catalog, orchestrator, _ = make_system()
        catalog.register(CallableAdapter(spec("tool.a", "work"), lambda a: {"ok": True}))
        goal = GoalSpec(
            goal="g", plan_id="plan-1", success_criteria=("done",),
            steps=(GoalStep(
                id="a", capability="work", arguments={"x": 1},
                compensation={"component_id": "tool.a", "operation_id": "execute",
                              "arguments": {"x": 0}}),))
        compiled = GoalPlanner(catalog).compile(goal)
        step = compiled.review["steps"][0]
        self.assertEqual(step["arguments"], {"x": 1})
        self.assertTrue(step["arguments_digest"])
        self.assertTrue(step["compensation_digest"])
        self.assertEqual(compiled.review["success_criteria"], ["done"])
        self.assertTrue(compiled.review["executable"])
        orchestrator.submit(compiled.plan)
        changed = GoalSpec(
            goal="g", plan_id="plan-1", success_criteria=("done",),
            steps=(GoalStep(id="a", capability="work", arguments={"x": 2}),))
        with self.assertRaises(OrchestrationError):
            GoalPlanner(catalog).compile_and_submit(changed, orchestrator)

    def test_scale_caps_cost_nan_and_sqlite_uri_quote(self):
        with self.assertRaises(ValueError):
            run_scale_test(agents=10**9)
        with self.assertRaises(ValidationError):
            spec("tool.nan", "work", cost_units=math.nan)
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "data?mode=rwc.db"
            conn = sqlite3.connect(str(db))
            conn.execute("CREATE TABLE facts(id INTEGER, text TEXT)")
            conn.execute("INSERT INTO facts VALUES(1, 'ok')")
            conn.commit(); conn.close()
            adapter = SQLiteDataSourceAdapter(
                spec("data.x", "data.query", kind="data_source", operation_id="query"),
                db, queries={"fact": "SELECT id, text FROM facts WHERE id=?"},
                max_rows=1, timeout_seconds=2)
            self.assertEqual(
                adapter.execute({"query": "fact", "params": [1]})["rows"][0]["text"],
                "ok")
            with self.assertRaises(ValidationError):
                SQLiteDataSourceAdapter(
                    spec("data.y", "data.query", kind="data_source"),
                    db, queries={"x": "SELECT 1"}, max_rows=10**9)


if __name__ == "__main__":
    unittest.main()
