"""Signed local API/UI + multi-process worker queue with fencing."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.service import ApiIdentity, ServiceConfig, UaoService, make_server, signed_headers
from uao.workers import QueueError, FencingError, JobQueue, Worker

ROOT = Path(__file__).resolve().parents[1]


def call(base, method, path, identity=None, key=None, payload=None, headers=None):
    body = json.dumps(payload).encode() if payload is not None else b""
    hdrs = dict(headers or {})
    if identity:
        hdrs.update(signed_headers(identity, key, method=method, path=path, body=body, audience=base.split("://",1)[1]))
    req = urllib.request.Request(
        base + path, data=body if method == "POST" else None,
        headers=hdrs, method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")



APPROVER_PRINCIPAL_KEY = b"approver-principal-key-distinct-from-api-key-0123"
ADMIN_PRINCIPAL_KEY = b"admin-principal-key-fixture-0123456789abcdef"


def enroll_approver(state_path: str) -> None:
    """Enroll admin + approver-1 in the kernel registry (Q2/R11).

    The approver's principal key is distinct from its API identity
    key; the service verifies envelopes against this enrollment and
    never derives a principal from the API key.
    """
    from uao.canonical import digest
    from uao.kernel import Kernel
    from uao.kernel.principals import PrincipalRegistry
    from uao.models import Identity
    from uao.storage import SQLiteStore

    from tests._support import honest_kernel_key_file
    store = SQLiteStore(
        state_path,
        kernel_key_file=honest_kernel_key_file(state_path))
    try:
        kernel = Kernel(store)
        if kernel.principals.get("approver-1") is not None:
            return
        kernel.enroll_first_admin(
            "admin-1", controller="admin-1", key_bytes=ADMIN_PRINCIPAL_KEY,
            single_operator=True)  # T8 declared single operator
        signer = PrincipalRegistry()
        signer.register(Identity(id="admin-1", kind="human"),
                        controller="admin-1", key_bytes=ADMIN_PRINCIPAL_KEY)
        envelope = signer.sign(
            "admin-1", purpose="principal_enroll",
            payload={"principal_id": "approver-1", "kind": "human",
                     "controller": "approver-1",
                     "key_fingerprint": digest(
                         {"key": APPROVER_PRINCIPAL_KEY.hex()})})
        kernel.enroll_principal(
            envelope=envelope, principal_id="approver-1", kind="human",
            controller="approver-1", key_bytes=APPROVER_PRINCIPAL_KEY,
            roles=frozenset({"approver"}))
        # T1/T2/T4 honest setup: wrapper principals enrolled by the
        # admin envelope, actors bound to them by owner envelope,
        # owner key file for root-grant issuance.
        import os as _os
        from uao.kernel.client import (
            principal_key_file, sign_actor_bind_envelope)
        for _pid in ['runtime:service', 'runtime:worker-worker-a']:
            _key = f"{_pid}-fixture-key-0123456789abcdef".encode()
            _env = signer.sign(
                "admin-1", purpose="principal_enroll",
                payload={"principal_id": _pid, "kind": "system",
                         "controller": "wrapper",
                         "key_fingerprint": digest(
                             {"key": _key.hex()}),
                         # U5: wrapper os_uid for SO_PEERCRED.
                         "os_uid": _os.getuid()})
            kernel.enroll_principal(
                envelope=_env, principal_id=_pid, kind="system",
                controller="wrapper", key_bytes=_key,
                roles=frozenset({"runtime"}), os_uid=_os.getuid())
            _target = principal_key_file(state_path, _pid)
            _target.parent.mkdir(parents=True, exist_ok=True)
            _fd = _os.open(_target, _os.O_CREAT | _os.O_EXCL
                           | _os.O_WRONLY, 0o600)
            try:
                _os.write(_fd, _key)
            finally:
                _os.close(_fd)
        # U1: machine actors are bound by the owner envelope; a
        # human actor is enrolled as a principal and binds
        # themselves with their own envelope + mandatory expiry --
        # the owner cannot represent a human.
        from datetime import datetime, timedelta, timezone
        _human_expires = (
            datetime.now(timezone.utc) + timedelta(hours=23)).isoformat()
        for _actor, _kind, _runtime in [('uao.orchestrator', 'agent', 'runtime:service'), ('uao.orchestrator', 'agent', 'runtime:worker-worker-a'), ('company.example-ops', 'company', 'runtime:service'), ('company.example-ops', 'company', 'runtime:worker-worker-a'), ('operator-1', 'human', 'runtime:service')]:
            if _kind == "human":
                _human_key = f"{_actor}-principal-key-0123456789abcdef".encode()
                if kernel.principals.get(_actor) is None:
                    _env = signer.sign(
                        "admin-1", purpose="principal_enroll",
                        payload={"principal_id": _actor, "kind": "human",
                                 "controller": _actor,
                                 "key_fingerprint": digest(
                                     {"key": _human_key.hex()})})
                    kernel.enroll_principal(
                        envelope=_env, principal_id=_actor, kind="human",
                        controller=_actor, key_bytes=_human_key,
                        roles=frozenset())
                kernel.bind_actor(
                    envelope=sign_actor_bind_envelope(
                        signer=Identity(id=_actor, kind="human"),
                        signer_key_bytes=_human_key,
                        actor_id=_actor, kind=_kind,
                        bound_runtime_principal=_runtime,
                        expires_at=_human_expires),
                    actor_id=_actor, kind=_kind,
                    bound_runtime_principal=_runtime,
                    expires_at=_human_expires)
            else:
                kernel.bind_actor(
                    envelope=sign_actor_bind_envelope(
                        signer=Identity(id="admin-1", kind="human"),
                        signer_key_bytes=ADMIN_PRINCIPAL_KEY,
                        actor_id=_actor, kind=_kind,
                        bound_runtime_principal=_runtime),
                    actor_id=_actor, kind=_kind,
                    bound_runtime_principal=_runtime)
        _owner_key_path = str(state_path) + ".owner.key"
        _fd = _os.open(_owner_key_path, _os.O_CREAT | _os.O_EXCL
                       | _os.O_WRONLY, 0o600)
        try:
            _os.write(_fd, ADMIN_PRINCIPAL_KEY)
        finally:
            _os.close(_fd)
        # Q6: embedded components activate only from a bootstrap
        # document signed by the enrolled owner+approver (distinct
        # controllers); sign it beside the state like `uao bootstrap sign`.
        import json as _json
        from pathlib import Path as _Path
        from uao.kernel.bootstrap import (
            load_bootstrap_document, sign_bootstrap_payload)
        _doc = load_bootstrap_document()
        _payload = _doc["payload"]
        _signed = {"payload": _payload, "signatures": [
            sign_bootstrap_payload(
                _payload, signer_id="admin-1", signer_kind="human",
                key_bytes=ADMIN_PRINCIPAL_KEY, role="owner"),
            sign_bootstrap_payload(
                _payload, signer_id="approver-1", signer_kind="human",
                key_bytes=APPROVER_PRINCIPAL_KEY, role="approver")]}
        _Path(str(state_path) + ".bootstrap.json").write_text(
            _json.dumps(_signed), encoding="utf-8")
    finally:
        store.close()


class ServiceWorkersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.state = str(root / "state.db")
        self.queue_path = str(root / "queue.db")
        self.keys = {
            "operator-1": b"Xk9Qw8Er7Ty6Ui5Op4As3DfGh",
            "viewer-1": b"Vw8Er7Ty6Ui5Op4As3DfGhJkL",
            "company.example-ops": b"Cm7Ty6Ui5Op4As3DfGhJkLzXc",
            "approver-1": b"Ap6Ui5Op4As3DfGhJkLzXcVbN",
        }
        enroll_approver(self.state)
        from tests._support import honest_kernel_key_file
        config = ServiceConfig(
            state_path=self.state,
            kernel_key_file=honest_kernel_key_file(self.state),
            queue_path=self.queue_path,
            host="127.0.0.1",
            port=0,
            rate_per_minute=500,
            identities={
                "operator-1": ApiIdentity("operator-1", self.keys["operator-1"], frozenset({"operator"})),
                "viewer-1": ApiIdentity("viewer-1", self.keys["viewer-1"], frozenset({"viewer"})),
                "company.example-ops": ApiIdentity(
                    "company.example-ops", self.keys["company.example-ops"],
                    frozenset({"company"}),
                ),
                "approver-1": ApiIdentity(
                    "approver-1", self.keys["approver-1"],
                    frozenset({"approver"}),
                ),
            },
            owner_principal_id="admin-1",
            owner_key_file=self.state + ".owner.key",
            # P4: declared owner-key delegation in this fixture.
            owner_key_delegation=True,
        )
        self.service = UaoService(config)
        self.server = make_server(self.service)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.service.close()
        self.tmp.cleanup()

    def op(self, method, path, payload=None):
        return call(self.base, method, path, "operator-1",
                    self.keys["operator-1"], payload)

    def test_ui_health_and_auth(self):
        status, body = call(self.base, "GET", "/ui")
        self.assertEqual(status, 200)
        self.assertIn("لوحة التنسيق", body)
        self.assertIn('dir="rtl"', body)
        status, body = call(self.base, "GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["ok"])
        # Unauthenticated + bad signature + replay are refused.
        status, _ = call(self.base, "GET", "/api/capabilities")
        self.assertEqual(status, 401)
        status, _ = call(self.base, "GET", "/api/capabilities",
                         "operator-1", b"wrong-key")
        self.assertEqual(status, 401)
        headers = signed_headers("operator-1", self.keys["operator-1"],
                                 method="GET", path="/api/metrics",
                                 audience=self.base.split("://", 1)[1])
        status, _ = call(self.base, "GET", "/api/metrics", headers=headers)
        self.assertEqual(status, 200)
        status, body = call(self.base, "GET", "/api/metrics", headers=headers)
        self.assertEqual(status, 401)
        self.assertIn("replay", body)
        # Viewer cannot create goals.
        status, _ = call(self.base, "POST", "/api/goals", "viewer-1",
                         self.keys["viewer-1"], {"goal": "x", "steps": []})
        self.assertEqual(status, 403)
        # Oversized body refused before auth work.
        big = {"goal": "x" * 300000, "steps": []}
        status, _ = self.op("POST", "/api/goals/review", big)
        self.assertEqual(status, 413)

    def test_goal_plan_queue_worker_and_human_task(self):
        goal = {
            "goal": "coordinate via API",
            "plan_id": "api-plan-1",
            "steps": [
                {"id": "calc", "capability": "math.stats",
                 "arguments": {"values": [2, 4, 6]}},
                {"id": "company", "capability": "human.assign_task",
                 "depends_on": ["calc"],
                 "arguments": {"title": "Review API result",
                               "assignee": "company.example-ops",
                               "instructions": "Confirm with evidence",
                               "due_in_seconds": 3600}},
            ],
            "budget": {"max_calls": 50, "max_cost_units": 50},
        }
        status, body = self.op("POST", "/api/goals/review", goal)
        self.assertEqual(status, 200, body)
        review = json.loads(body)
        self.assertTrue(review["executable"])
        self.assertEqual(review["human_steps"], ["company"])

        status, body = self.op("POST", "/api/goals", goal)
        self.assertEqual(status, 201, body)
        self.assertEqual(json.loads(body)["plan_id"], "api-plan-1")

        status, body = self.op("POST", "/api/plans/api-plan-1/run",
                               {"mode": "queue", "idempotency_key": "run-api-1"})
        self.assertEqual(status, 202, body)
        job = json.loads(body)["job"]
        self.assertEqual(job["status"], "queued")
        # Idempotent enqueue: same key returns same job.
        status, body = self.op("POST", "/api/plans/api-plan-1/run",
                               {"mode": "queue", "idempotency_key": "run-api-1"})
        self.assertEqual(json.loads(body)["job"]["id"], job["id"])

        # A worker (separate object, same queue file) runs the plan.
        queue = JobQueue(self.queue_path)
        try:
            result = Worker(queue, worker_id="worker-a").serve(
                max_jobs=1, idle_timeout_seconds=5)
            self.assertEqual(result["succeeded"], 1)
        finally:
            queue.close()

        # C1: no auto-approver in service mode.  The worker run waits
        # for a signed human approval; approve, then resume sync.
        from uao.kernel.principals import PrincipalRegistry
        from uao.models import Identity
        for _round in range(5):
            status, body = call(self.base, "GET", "/api/approvals",
                                "approver-1", self.keys["approver-1"])
            pending = [a for a in json.loads(body)["approvals"]
                       if a["status"] == "pending"]
            if not pending:
                break
            registry = PrincipalRegistry()
            registry.register(
                Identity(id="approver-1", kind="human"),
                controller="approver-1",
                key_bytes=APPROVER_PRINCIPAL_KEY)
            for approval in pending:
                envelope = registry.sign(
                    "approver-1", purpose="approval",
                    payload={"approval_id": approval["id"],
                             "action_digest": approval["action_digest"]})
                status, body = call(
                    self.base, "POST",
                    f"/api/approvals/{approval['id']}/approve",
                    "approver-1", self.keys["approver-1"],
                    {"envelope": envelope})
                self.assertEqual(status, 200, body)
            status, body = self.op("POST", "/api/plans/api-plan-1/run",
                                   {"mode": "sync"})
            self.assertEqual(status, 202, body)

        status, body = self.op("GET", "/api/plans/api-plan-1")
        plan = json.loads(body)
        self.assertEqual(plan["status"], "waiting")  # company task pending
        human_id = next(t["human_task_id"] for t in plan["tasks"]
                        if t["task_id"] == "company")
        self.assertTrue(human_id)

        # Operator cannot impersonate the company; evidence is required.
        status, _ = self.op("POST", f"/api/human-tasks/{human_id}/complete",
                            {"evidence": {"report_ref": "evidence://x"}})
        self.assertEqual(status, 403)
        company = lambda action, payload=None: call(  # noqa: E731
            self.base, "POST", f"/api/human-tasks/{human_id}/{action}",
            "company.example-ops", self.keys["company.example-ops"], payload or {})
        status, body = company("complete", {"evidence": {}})
        self.assertEqual(status, 422, body)
        status, body = company("accept")
        self.assertEqual(status, 200, body)
        status, body = company("complete",
                               {"evidence": {"report_ref": "evidence://api-1"}})
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["human_task"]["status"], "completed")

        # Resume plan synchronously; now it succeeds end to end.
        status, body = self.op("POST", "/api/plans/api-plan-1/run",
                               {"mode": "sync"})
        self.assertEqual(status, 202, body)
        self.assertEqual(json.loads(body)["status"]["status"], "succeeded")

        status, body = self.op("GET", "/api/metrics")
        metrics = json.loads(body)
        self.assertTrue(metrics["health"]["state"]["audit_chain_valid"])
        self.assertNotIn("operator-key", body)
        status, body = self.op("GET", "/api/capabilities")
        self.assertGreater(json.loads(body)["counts"]["components"], 5)
        status, body = self.op("GET", "/api/approvals")
        self.assertEqual(status, 200)

    def test_cancel_plan(self):
        goal = {"goal": "cancel me", "plan_id": "api-cancel",
                "steps": [{"id": "calc", "capability": "math.stats",
                           "arguments": {"values": [1]}}]}
        status, _ = self.op("POST", "/api/goals", goal)
        self.assertEqual(status, 201)
        status, body = self.op("POST", "/api/plans/api-cancel/cancel", {})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["cancel_requested"])


class WorkerQueueTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.queue_path = str(Path(self.tmp.name) / "queue.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_lease_fencing_and_idempotent_enqueue(self):
        queue = JobQueue(self.queue_path)
        try:
            job = queue.enqueue("echo", {"a": 1}, idempotency_key="k1")
            again = queue.enqueue("echo", {"a": 1}, idempotency_key="k1")
            self.assertEqual(job.id, again.id)
            with self.assertRaises(QueueError):
                queue.enqueue("echo", {"a": 2}, idempotency_key="k1")
            claimed = queue.claim("w1", lease_seconds=0.2)
            self.assertEqual(claimed.fencing_token, 1)
            time.sleep(0.3)  # lease expires
            reclaimed = queue.claim("w2", lease_seconds=5)
            self.assertEqual(reclaimed.fencing_token, 2)
            with self.assertRaises(FencingError):
                queue.complete(job.id, worker_id="w1", fencing_token=1,
                               result={"stale": True})
            with self.assertRaises(FencingError):
                queue.record_effect("eff", job_id=job.id, worker_id="w1",
                                    fencing_token=1)
            self.assertTrue(queue.record_effect(
                "eff", job_id=job.id, worker_id="w2", fencing_token=2))
            self.assertFalse(queue.record_effect(
                "eff", job_id=job.id, worker_id="w2", fencing_token=2))
            done = queue.complete(job.id, worker_id="w2", fencing_token=2,
                                  result={"ok": True})
            self.assertEqual(done.status, "succeeded")
            self.assertEqual(queue.effect_count("eff"), 1)
        finally:
            queue.close()

    def test_killed_worker_recovers_without_duplicate_effect(self):
        queue = JobQueue(self.queue_path)
        job = queue.enqueue(
            "effect_once",
            {"effect_key": "kill-effect", "value": 42, "sleep_seconds": 30},
            idempotency_key="kill-job", max_attempts=3,
        )
        queue.close()
        code = (
            "import sys; sys.path.insert(0, %r);"
            "from uao.workers import JobQueue, Worker;"
            "q=JobQueue(%r);"
            "Worker(q, worker_id='doomed', lease_seconds=1.0).serve(max_jobs=1)"
        ) % (str(ROOT / "src"), self.queue_path)
        proc = subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        )
        try:
            deadline = time.time() + 20
            seen = 0
            while time.time() < deadline:
                q = JobQueue(self.queue_path)
                seen = q.effect_count("kill-effect")
                q.close()
                if seen == 1:
                    break
                time.sleep(0.1)
            self.assertEqual(seen, 1, "worker never recorded the effect")
            proc.kill()
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
        time.sleep(1.2)  # lease expiry
        queue = JobQueue(self.queue_path)
        try:
            result = Worker(queue, worker_id="recovery",
                            lease_seconds=5).serve(max_jobs=1,
                                                   idle_timeout_seconds=5)
            self.assertEqual(result["succeeded"], 1)
            recovered = queue.get(job.id)
            self.assertEqual(recovered.status, "succeeded")
            self.assertGreaterEqual(recovered.attempts, 2)
            self.assertFalse(recovered.result["effect_created"])
            self.assertEqual(queue.effect_count("kill-effect"), 1)
        finally:
            queue.close()


if __name__ == "__main__":
    unittest.main()
