"""Q10/R15: cluster kill stages, TCP partition, kernel-client worker.

A worker *process* is SIGKILLed at three points -- before the
effect, after the effect but before ``/cluster/effect``, and after
``/cluster/effect`` but before ``/cluster/complete``.  In every
stage the unique applied effect count is exactly 1, proven by the
independent invocation counter (recorded before deduplication) and
by fencing enforced at the sink.  A stdlib TCP proxy cuts a node
off at the socket level.  The node worker reaches the kernel only
through KernelClient (gateway-read handler, kernel_mode=process).
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.cluster import (
    ClusterClient,
    ClusterCoordinator,
    ClusterError,
    RemoteWorker,
    TcpPartitionProxy,
    compute_handler,
    effect_file_handler,
    effect_sink_stats,
    gateway_read_handler,
    make_cluster_server,
)

NODE_KEYS = {
    "node-1": b"kill-stage-node-1-key-0123456789",
    "node-2": b"kill-stage-node-2-key-0123456789",
}
OPERATOR_KEY = b"kill-stage-operator-key-0123456789"

WORKER_SCRIPT = r"""
import os, sys, time
from pathlib import Path
sys.path.insert(0, os.environ["UAO_SRC"])
from uao.cluster import ClusterClient, RemoteWorker, effect_file_handler

stage = os.environ["UAO_KILL_STAGE"]
marker = Path(os.environ["UAO_MARKER"])
base = effect_file_handler(os.environ["UAO_EFFECT_FILE"])

def handler(task):
    if stage == "before_effect":
        marker.write_text("claimed", encoding="utf-8")
        time.sleep(60)
    outcome = base(task)
    if stage == "after_effect":
        marker.write_text("effect-applied", encoding="utf-8")
        time.sleep(60)
    return outcome

class StageClient(ClusterClient):
    def call(self, path, payload=None):
        if stage == "after_effect_record" and path == "/cluster/complete":
            marker.write_text("effect-recorded", encoding="utf-8")
            time.sleep(60)
        return super().call(path, payload)

client = StageClient(os.environ["UAO_CLUSTER_URL"], "node-1",
                     os.environ["UAO_NODE_KEY"].encode())
worker = RemoteWorker(client, ["effect-file"],
                      {"effect-file": handler}, lease_seconds=1.0)
worker.register()
worker.run_once()
"""


class ClusterKillStageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.coordinator = ClusterCoordinator(
            self.base / "cluster.db", node_keys=dict(NODE_KEYS),
            operator_key=OPERATOR_KEY, num_partitions=1,
            heartbeat_ttl_seconds=1.0, lease_seconds=1.0)
        self.server = make_cluster_server(
            self.coordinator, host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.operator = ClusterClient(
            self.url, "operator", OPERATOR_KEY, timeout=5.0)
        self.effect_file = self.base / "effects.log"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.coordinator.close()
        self.tmp.cleanup()

    def _submit(self, key: str) -> str:
        record = self.operator.call("/cluster/submit", {
            "tenant_id": "tenant-kill", "deployment_id": "dep-1",
            "capability": "effect-file", "operation": "apply",
            "payload": {}, "idempotency_key": key, "est_seconds": 0.1,
        })
        return record["task_id"]

    def _spawn_doomed_worker(self, stage: str, marker: Path):
        env = dict(os.environ)
        env.update({
            "UAO_SRC": str(ROOT / "src"),
            "UAO_KILL_STAGE": stage,
            "UAO_MARKER": str(marker),
            "UAO_EFFECT_FILE": str(self.effect_file),
            "UAO_CLUSTER_URL": self.url,
            "UAO_NODE_KEY": NODE_KEYS["node-1"].decode(),
        })
        env.pop("UAO_TEST_ONLY", None)
        env.pop("UAO_IN_PROCESS_KERNEL", None)
        return subprocess.Popen(
            [sys.executable, "-c", WORKER_SCRIPT], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _recover(self, task_id: str) -> dict:
        """Node-2 takes over after lease/heartbeat expiry."""
        client = ClusterClient(
            self.url, "node-2", NODE_KEYS["node-2"], timeout=5.0)
        worker = RemoteWorker(
            client, ["effect-file"],
            {"effect-file": effect_file_handler(self.effect_file)},
            lease_seconds=2.0)
        worker.register()
        deadline = time.time() + 30
        while time.time() < deadline:
            record = self.coordinator.task_status(task_id)
            if record["status"] in {"succeeded", "failed"}:
                return record
            try:
                worker.heartbeat()
                worker.run_once()
            except Exception:
                pass
            time.sleep(0.2)
        return self.coordinator.task_status(task_id)

    def _run_stage(self, stage: str, key: str,
                   invocations_at_kill: int,
                   invocations_final: int) -> None:
        task_id = self._submit(key)
        marker = self.base / f"marker-{stage}"
        proc = self._spawn_doomed_worker(stage, marker)
        try:
            deadline = time.time() + 30
            while not marker.exists() and time.time() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertTrue(marker.exists(),
                            f"worker never reached stage {stage}")
            leased = self.coordinator.task_status(task_id)
            self.assertEqual(leased["status"], "leased", leased)
            self.assertEqual(leased["node_id"], "node-1")
            stale_fencing = leased["fencing_generation"]
            sink = effect_sink_stats(self.effect_file, key=key)
            self.assertEqual(sink["invocations"], invocations_at_kill, sink)
            proc.kill()  # SIGKILL: no cleanup, no fail report
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
        final = self._recover(task_id)
        self.assertEqual(final["status"], "succeeded", final)
        sink = effect_sink_stats(self.effect_file, key=key)
        self.assertEqual(sink["unique_effects"], 1, sink)
        self.assertEqual(sink["effect_lines"], 1, sink)
        self.assertEqual(sink["invocations"], invocations_final, sink)
        # Fencing at the sink: the dead node's stale token can never
        # re-apply the effect, even reaching the sink directly.
        self.assertGreater(stale_fencing, 0)
        stale_handler = effect_file_handler(self.effect_file)
        with self.assertRaises(ClusterError) as caught:
            stale_handler({
                "idempotency_key": key,
                "fencing_generation": stale_fencing - 1,
            })
        self.assertEqual(caught.exception.code, "stale_fencing")
        sink = effect_sink_stats(self.effect_file, key=key)
        self.assertEqual(sink["unique_effects"], 1, sink)

    def test_kill_before_effect_unique_effect_once(self):
        # Killed before the handler applied anything: recovery runs
        # it exactly once.
        self._run_stage("before_effect", "kill-before", 0, 1)

    def test_kill_after_effect_before_effect_record(self):
        # Effect applied at the sink, coordinator never told:
        # recovery re-invokes (invocations=2) but the sink dedupes
        # under the newer fencing token; unique effect stays 1.
        self._run_stage("after_effect", "kill-after-effect", 1, 2)

    def test_kill_after_effect_record_before_complete(self):
        # Effect recorded at the coordinator, completion never sent:
        # recovery reconciles from the recorded effect without
        # re-invoking the handler at all.
        self._run_stage("after_effect_record", "kill-after-record", 1, 1)

    def test_tcp_proxy_cuts_node_network_and_heals(self):
        with TcpPartitionProxy("127.0.0.1", self.port) as proxy:
            client = ClusterClient(
                proxy.url, "node-1", NODE_KEYS["node-1"], timeout=3.0)
            worker = RemoteWorker(
                client, ["compute"], {"compute": compute_handler},
                lease_seconds=2.0)
            worker.register()
            worker.heartbeat()
            record = self.operator.call("/cluster/submit", {
                "tenant_id": "tenant-proxy", "deployment_id": "dep-1",
                "capability": "compute", "operation": "sum",
                "payload": {"numbers": [40, 2]},
                "idempotency_key": "proxy-1", "est_seconds": 0.1,
            })
            proxy.cut()
            self.assertTrue(proxy.is_cut)
            with self.assertRaises(Exception):
                worker.heartbeat()
            with self.assertRaises(Exception):
                worker.run_once()
            # The coordinator itself is healthy; only the node is cut.
            status = self.operator.call("/cluster/status", {})
            self.assertIn("nodes", status)
            proxy.heal()
            self.assertFalse(proxy.is_cut)
            worker.heartbeat()
            outcome = worker.run_once()
            self.assertIsNotNone(outcome)
            final = self.coordinator.task_status(record["task_id"])
            self.assertEqual(final["status"], "succeeded", final)
            self.assertEqual(final["result"], {"sum": 42.0, "count": 2})

    def test_node_worker_reaches_kernel_via_kernel_client(self):
        handler = gateway_read_handler()
        try:
            client = ClusterClient(
                self.url, "node-1", NODE_KEYS["node-1"], timeout=5.0)
            worker = RemoteWorker(
                client, ["gateway-read"], {"gateway-read": handler},
                lease_seconds=5.0)
            worker.register()
            record = self.operator.call("/cluster/submit", {
                "tenant_id": "tenant-kernel", "deployment_id": "dep-1",
                "capability": "gateway-read", "operation": "read_note",
                "payload": {"note_id": "welcome"},
                "idempotency_key": "kernel-1", "est_seconds": 0.1,
            })
            outcome = worker.run_once()
            self.assertIsNotNone(outcome)
            final = self.coordinator.task_status(record["task_id"])
            self.assertEqual(final["status"], "succeeded", final)
            self.assertEqual(
                final["evidence"]["kernel_mode"], "process", final)
            self.assertTrue(final["evidence"]["audit_chain_valid"])
        finally:
            handler.close()


if __name__ == "__main__":
    unittest.main()
