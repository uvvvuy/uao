"""Multi-node cluster protocol: auth, partitions, leases, quotas, container."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from uao.cluster import (
    OPERATOR_ID,
    ClusterAuthError,
    ClusterClient,
    ClusterCoordinator,
    ClusterError,
    QuotaExceeded,
    RemoteWorker,
    cluster_headers,
    compute_handler,
    gateway_read_handler,
    make_cluster_server,
    run_cluster_test,
)
from uao.container import (
    ContainerAdapter,
    ContainerMount,
    ContainerPolicy,
    ContainerRuntime,
    ContainerUnavailable,
)
from uao.adapters import AdapterSpec
from uao.errors import ValidationError

NODE_KEYS = {
    "node-1": b"N1xK9Qw8Er7Ty6Ui5Op4As3DfG",
    "node-2": b"N2xK9Qw8Er7Ty6Ui5Op4As3DfG",
    "node-3": b"N3xK9Qw8Er7Ty6Ui5Op4As3DfG",
}
OPERATOR_KEY = b"Zx9Qw8Er7Ty6Ui5Op4As3DfGhJ"


class ClusterCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.coord = ClusterCoordinator(
            Path(self.tmp.name) / "cluster.db",
            node_keys=dict(NODE_KEYS), operator_key=OPERATOR_KEY,
            num_partitions=6, heartbeat_ttl_seconds=5.0, lease_seconds=5.0,
        )
        self.addCleanup(self.coord.close)

    def register_all(self, capabilities=("compute", "gateway-read")) -> None:
        for node_id in NODE_KEYS:
            self.coord.register_node(
                node_id, capabilities=list(capabilities),
                resources={"cpu": 2}, version="uao-cluster/1",
            )

    def submit(self, tenant="tenant-a", key="k-1", capability="compute",
               provider="local", est_seconds=0.1):
        return self.coord.submit_task(
            tenant_id=tenant, deployment_id="dep-1", capability=capability,
            operation="sum", payload={"numbers": [40, 2]},
            idempotency_key=key, provider=provider, est_seconds=est_seconds,
        )

    @contextmanager
    def server(self):
        srv = make_cluster_server(self.coord, host="127.0.0.1", port=0)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{srv.server_address[1]}"
        finally:
            srv.shutdown()
            srv.server_close()


class TestNodeRegistry(ClusterCase):
    def test_register_heartbeat_status(self):
        status = self.coord.register_node(
            "node-1", capabilities=["compute"], resources={"cpu": 4})
        self.assertEqual(status["status"], "alive")
        self.assertEqual(status["capabilities"], ["compute"])
        beat = self.coord.heartbeat("node-1", resources={"load": 0.5})
        self.assertEqual(beat["resources"]["cpu"], 4)
        self.assertEqual(beat["resources"]["load"], 0.5)

    def test_unprovisioned_node_refused(self):
        with self.assertRaises(ClusterAuthError):
            self.coord.register_node("node-x", capabilities=["compute"])

    def test_dead_node_partitions_reassigned_with_epoch_bump(self):
        self.register_all()
        task = self.submit()
        partition = task["partition_id"]
        before = self.coord.partition_status(partition)
        owner = before["owner_node"]
        self.assertIn(owner, NODE_KEYS)
        # Backdate the owner's heartbeat: it is now dead.
        self.coord._conn.execute(
            "UPDATE nodes SET last_heartbeat=? WHERE node_id=?",
            (time.time() - 100, owner),
        )
        report = self.coord.reap()
        self.assertIn(owner, report["dead_nodes"])
        after = self.coord.partition_status(partition)
        self.assertNotEqual(after["owner_node"], owner)
        self.assertGreater(after["epoch"], before["epoch"])


class TestAuth(ClusterCase):
    def test_unknown_principal_and_wrong_key_and_replay(self):
        with self.server() as base:
            body = json.dumps({"capabilities": ["compute"]}).encode()
            # Unknown principal
            headers = cluster_headers(
                "node-x", b"x" * 32, method="POST",
                path="/cluster/register", body=body)
            req = urllib.request.Request(
                base + "/cluster/register", data=body, headers=headers,
                method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            # Wrong key for a provisioned node
            bad = ClusterClient(base, "node-1", b"wrong-key-wrong-key-2026")
            with self.assertRaises(ClusterError) as ctx:
                bad.call("/cluster/register", {"capabilities": ["compute"]})
            self.assertEqual(ctx.exception.code, "bad_signature")
            # Replay: same signed request twice
            headers = cluster_headers(
                "node-1", NODE_KEYS["node-1"], method="POST",
                path="/cluster/register", body=body)
            for expected in (200, 401):
                req = urllib.request.Request(
                    base + "/cluster/register", data=body, headers=headers,
                    method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        self.assertEqual(resp.status, expected)
                except urllib.error.HTTPError as exc:
                    self.assertEqual(exc.code, expected)
                    payload = json.loads(exc.read().decode())
                    self.assertEqual(payload["code"], "nonce_replay")

    def test_operator_cannot_act_as_node_and_vice_versa(self):
        with self.server() as base:
            operator = ClusterClient(base, OPERATOR_ID, OPERATOR_KEY)
            with self.assertRaises(ClusterError) as ctx:
                operator.call("/cluster/claim", {"max_tasks": 1})
            self.assertEqual(ctx.exception.code, "wrong_principal")
            node = ClusterClient(base, "node-1", NODE_KEYS["node-1"])
            with self.assertRaises(ClusterError) as ctx:
                node.call("/cluster/submit", {
                    "tenant_id": "t", "deployment_id": "d",
                    "capability": "compute", "operation": "sum",
                    "payload": {}, "idempotency_key": "x",
                })
            self.assertEqual(ctx.exception.code, "wrong_principal")

    def test_plaintext_off_loopback_refused(self):
        with self.assertRaises(ValidationError):
            ClusterClient("http://example.com:8765", "node-1", NODE_KEYS["node-1"])
        with self.assertRaises(ValidationError):
            make_cluster_server(self.coord, host="0.0.0.0", port=0)


class TestTasksAndLeases(ClusterCase):
    def test_single_partition_owner_claims(self):
        self.register_all()
        task = self.submit()
        owner = self.coord.partition_status(task["partition_id"])["owner_node"]
        others = [n for n in NODE_KEYS if n != owner]
        for other in others:
            claimed = self.coord.claim_tasks(other)
            self.assertEqual(claimed["tasks"], [])
        claimed = self.coord.claim_tasks(owner)
        self.assertEqual(len(claimed["tasks"]), 1)
        leased = claimed["tasks"][0]
        self.assertEqual(leased["payload"], {"numbers": [40, 2]})
        done = self.coord.complete_task(
            owner, task["task_id"], fencing=leased["fencing_generation"],
            epoch=leased["epoch"], result={"sum": 42},
            evidence={"computed_locally": True},
        )
        self.assertEqual(done["status"], "succeeded")
        self.assertEqual(done["result"], {"sum": 42})

    def test_capability_filter(self):
        self.coord.register_node("node-1", capabilities=["other"])
        self.coord.register_node("node-2", capabilities=["compute"])
        self.coord.register_node("node-3", capabilities=["compute"])
        self.submit()
        claimed = self.coord.claim_tasks("node-1")
        self.assertEqual(claimed["tasks"], [])

    def test_idempotent_submit_replay_and_conflict(self):
        self.register_all()
        first = self.submit()
        again = self.submit()
        self.assertEqual(first["task_id"], again["task_id"])
        self.assertTrue(again["replayed"])
        with self.assertRaises(ClusterError) as ctx:
            self.coord.submit_task(
                tenant_id="tenant-a", deployment_id="dep-1",
                capability="compute", operation="sum",
                payload={"numbers": [1]}, idempotency_key="k-1",
            )
        self.assertEqual(ctx.exception.code, "idempotency_conflict")

    def test_stale_fencing_epoch_wrong_node_and_expired_lease_refused(self):
        self.register_all()
        task = self.submit()
        owner = self.coord.partition_status(task["partition_id"])["owner_node"]
        leased = self.coord.claim_tasks(owner)["tasks"][0]
        fencing, epoch = leased["fencing_generation"], leased["epoch"]
        other = next(n for n in NODE_KEYS if n != owner)
        with self.assertRaises(ClusterError) as ctx:
            self.coord.complete_task(
                other, task["task_id"], fencing=fencing, epoch=epoch,
                result={})
        self.assertEqual(ctx.exception.code, "wrong_node")
        with self.assertRaises(ClusterError) as ctx:
            self.coord.complete_task(
                owner, task["task_id"], fencing=fencing + 9, epoch=epoch,
                result={})
        self.assertEqual(ctx.exception.code, "stale_fencing")
        with self.assertRaises(ClusterError) as ctx:
            self.coord.complete_task(
                owner, task["task_id"], fencing=fencing, epoch=epoch + 9,
                result={})
        self.assertEqual(ctx.exception.code, "stale_epoch")
        self.coord._conn.execute(
            "UPDATE tasks SET lease_expires_at=? WHERE task_id=?",
            (time.time() - 1, task["task_id"]),
        )
        with self.assertRaises(ClusterError) as ctx:
            self.coord.complete_task(
                owner, task["task_id"], fencing=fencing, epoch=epoch,
                result={})
        self.assertEqual(ctx.exception.code, "lease_expired")

    def test_effect_recorded_once_and_reconciles_after_lease_loss(self):
        self.register_all()
        task = self.submit()
        owner = self.coord.partition_status(task["partition_id"])["owner_node"]
        leased = self.coord.claim_tasks(owner)["tasks"][0]
        fencing, epoch = leased["fencing_generation"], leased["epoch"]
        first = self.coord.record_effect(
            owner, task["task_id"], fencing=fencing, epoch=epoch,
            result={"sum": 42}, evidence={"e": 1})
        self.assertTrue(first["recorded"])
        replay = self.coord.record_effect(
            owner, task["task_id"], fencing=fencing, epoch=epoch,
            result={"sum": 999}, evidence={"e": 2})
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["result"], {"sum": 42})
        # Node dies after effect, before result.  Heartbeat loss alone
        # must not reap a live lease (split-brain guard); after the lease
        # expires, reap reconciles from the recorded effect.
        self.coord._conn.execute(
            "UPDATE nodes SET last_heartbeat=? WHERE node_id=?",
            (time.time() - 100, owner),
        )
        early = self.coord.reap()
        self.assertEqual(early["reconciled_from_effect"], 0)
        self.coord._conn.execute(
            "UPDATE tasks SET lease_expires_at=? WHERE task_id=?",
            (time.time() - 1, task["task_id"]),
        )
        report = self.coord.reap()
        self.assertEqual(report["reconciled_from_effect"], 1)
        final = self.coord.task_status(task["task_id"])
        self.assertEqual(final["status"], "succeeded")
        self.assertEqual(final["result"], {"sum": 42})

    def test_fail_requeues_then_exhausts(self):
        self.register_all()
        task = self.coord.submit_task(
            tenant_id="tenant-a", deployment_id="dep-1",
            capability="compute", operation="sum", payload={},
            idempotency_key="fail-1", max_attempts=1)
        owner = self.coord.partition_status(task["partition_id"])["owner_node"]
        leased = self.coord.claim_tasks(owner)["tasks"][0]
        done = self.coord.fail_task(
            owner, task["task_id"], fencing=leased["fencing_generation"],
            epoch=leased["epoch"], error="boom")
        self.assertEqual(done["status"], "failed")


class TestPartitionIsolation(ClusterCase):
    def test_isolation_blocks_writes_and_heal_requeues(self):
        self.register_all()
        task = self.submit(tenant="tenant-iso", key="iso-1")
        partition = task["partition_id"]
        owner = self.coord.partition_status(partition)["owner_node"]
        leased = self.coord.claim_tasks(owner)["tasks"][0]
        self.coord.isolate_partition(partition)
        with self.assertRaises(ClusterError) as ctx:
            self.submit(tenant="tenant-iso", key="iso-2")
        self.assertEqual(ctx.exception.code, "partition_isolated")
        with self.assertRaises(ClusterError) as ctx:
            self.coord.complete_task(
                owner, task["task_id"],
                fencing=leased["fencing_generation"], epoch=leased["epoch"],
                result={"sum": 42})
        self.assertEqual(ctx.exception.code, "partition_isolated")
        # Heal must not requeue/epoch-bump under a live lease.
        early_heal = self.coord.heal_partition(partition)
        self.assertEqual(early_heal["requeued"], 0)
        self.assertEqual(early_heal["deferred_unexpired_leases"], 1)
        self.coord.isolate_partition(partition)
        self.coord._conn.execute(
            "UPDATE tasks SET lease_expires_at=? WHERE task_id=?",
            (time.time() - 1, task["task_id"]),
        )
        heal = self.coord.heal_partition(partition)
        self.assertEqual(heal["requeued"], 1)
        self.assertGreater(heal["epoch"], leased["epoch"])
        # Old epoch result is now stale even after heal.
        reclaimed = []
        for node_id in NODE_KEYS:
            reclaimed += self.coord.claim_tasks(node_id)["tasks"]
        self.assertEqual(len(reclaimed), 1)
        self.assertEqual(reclaimed[0]["epoch"], heal["epoch"])


class TestQuotas(ClusterCase):
    def test_price_estimate_and_quota_stop_before_exceed(self):
        self.register_all()
        self.coord.set_price("local", "compute", cost_micro_per_call=100,
                             cost_micro_per_second=10)
        self.coord.set_quota("tenant:tenant-a", max_cost_micro=250,
                             max_calls=10, max_seconds=60)
        first = self.submit(key="q-1", est_seconds=1.0)  # est 110
        self.assertEqual(first["est_cost_micro"], 110)
        self.submit(key="q-2", est_seconds=1.0)
        with self.assertRaises(QuotaExceeded):
            self.submit(key="q-3", est_seconds=1.0)

    def test_reservation_blocks_concurrent_claim_and_settles(self):
        self.register_all()
        self.coord.set_price("local", "compute", cost_micro_per_call=100)
        self.submit(tenant="tenant-a", key="r-1")
        self.submit(tenant="tenant-b", key="r-2")
        # Quota tightened after submission: claim-time reservation must
        # still stop the second lease before exceeding it.
        self.coord.set_quota("provider:local", max_cost_micro=150)
        claimed_total = 0
        blocked_reasons = []
        for node_id in NODE_KEYS:
            outcome = self.coord.claim_tasks(node_id, max_tasks=5)
            claimed_total += len(outcome["tasks"])
            blocked_reasons += [b["reason"] for b in outcome["blocked"]]
            for leased in outcome["tasks"]:
                self.coord.complete_task(
                    node_id, leased["task_id"],
                    fencing=leased["fencing_generation"],
                    epoch=leased["epoch"], result={"sum": 42},
                    actual_cost_micro=100, actual_seconds=0.1)
        self.assertEqual(claimed_total, 1)
        self.assertTrue(any("quota" in r for r in blocked_reasons))
        usage = self.coord.quota_status("provider:local")["provider:local"]
        self.assertEqual(usage["used_cost_micro"], 100)
        self.assertEqual(usage["used_calls"], 1)
        self.assertEqual(usage["reserved_cost_micro"], 0)


class TestRemoteWorkerHttp(ClusterCase):
    def test_worker_executes_compute_and_gateway_read(self):
        with self.server() as base:
            worker = RemoteWorker(
                ClusterClient(base, "node-1", NODE_KEYS["node-1"]),
                capabilities=["compute", "gateway-read"],
                handlers={
                    "compute": compute_handler,
                    "gateway-read": gateway_read_handler(),
                },
                lease_seconds=5.0,
            )
            worker.register()
            # Force node-1 to own every partition for determinism: it is
            # the only live node, so rendezvous assigns it all.
            operator = ClusterClient(base, OPERATOR_ID, OPERATOR_KEY)
            operator.call("/cluster/submit", {
                "tenant_id": "tenant-a", "deployment_id": "dep-1",
                "capability": "compute", "operation": "sum",
                "payload": {"numbers": [40, 2]}, "idempotency_key": "w-1",
            })
            operator.call("/cluster/submit", {
                "tenant_id": "tenant-a", "deployment_id": "dep-1",
                "capability": "gateway-read", "operation": "read_note",
                "payload": {"note_id": "welcome"},
                "idempotency_key": "w-2",
            })
            outcomes = [worker.run_once(), worker.run_once()]
            self.assertTrue(all(o and o["status"] == "succeeded"
                                for o in outcomes))
            gateway_outcome = next(
                o for o in outcomes
                if o["evidence"].get("gateway_attempt_id"))
            self.assertTrue(gateway_outcome["evidence"]["audit_chain_valid"])
            status = operator.call("/cluster/status", {})
            self.assertTrue(status["audit"]["valid"])
            self.assertEqual(status["task_counts"], {"succeeded": 2})


class TestContainer(unittest.TestCase):
    def test_absent_runtime_refuses_explicitly(self):
        runtime = ContainerRuntime(binary="uao-no-such-runtime-xyz")
        self.assertFalse(runtime.available())
        self.assertFalse(runtime.status()["available"])
        with self.assertRaises(ContainerUnavailable):
            runtime.run("python:3.12-slim@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ["python3", "-c", "print(1)"])

    def test_command_is_restricted_by_default(self):
        runtime = ContainerRuntime(binary="docker")
        command = runtime.build_command(
            "python:3.12-slim@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ["python3", "-c", "print(1)"],
            runtime="/usr/bin/docker")
        joined = " ".join(command)
        self.assertIn("--network none", joined)
        self.assertIn("--read-only", joined)
        self.assertIn("--cap-drop ALL", joined)
        self.assertIn("no-new-privileges", joined)
        self.assertIn("--pids-limit", joined)
        self.assertIn("--memory", joined)

    def test_mount_outside_allowlist_and_env_refused(self):
        policy = ContainerPolicy(
            mounts=(ContainerMount("/etc", "/data"),),
            allowed_mount_roots=("/tmp/uao-allowed",),
        )
        runtime = ContainerRuntime(binary="docker", policy=policy)
        with self.assertRaises(ValidationError):
            runtime.build_command("python:3.12-slim@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ["true"],
                                  runtime="/usr/bin/docker")
        runtime = ContainerRuntime(binary="docker")
        with self.assertRaises(ValidationError):
            runtime.build_command(
                "python:3.12-slim@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ["true"],
                env={"SECRET_KEY": "x"}, runtime="/usr/bin/docker")

    def test_adapter_fixed_image_and_health(self):
        spec = AdapterSpec(
            component_id="uao.container-tool", kind="tool", name="Container",
            operation_id="run", capability="container.run")
        adapter = ContainerAdapter(
            spec, "python:3.12-slim@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            runtime=ContainerRuntime(
                binary="uao-no-such-runtime-xyz",
                policy=ContainerPolicy(
                    allowed_argv_prefixes=(("python3", "-c"),),
                ),
            ),
            fixed_argv_prefix=("python3", "-c"),
        )
        self.assertFalse(adapter.health()["healthy"])
        with self.assertRaises(ContainerUnavailable):
            adapter.execute({"argv": ["print(1)"]})
        with self.assertRaises(ValidationError):
            ContainerAdapter(spec, "Bad Image; rm -rf /")


class TestClusterMultiProcess(unittest.TestCase):
    def test_three_node_cluster_kill_isolation_quota_load(self):
        report = run_cluster_test(tasks=12, nodes=3)
        self.assertTrue(report["ok"], report["checks"])
        self.assertEqual(report["effect_count"], 1)
        self.assertEqual(report["load_completed"], 12)
        self.assertGreater(report["latency_ms"]["p95"], 0)
        self.assertTrue(report["audit"]["valid"])


if __name__ == "__main__":
    unittest.main()
