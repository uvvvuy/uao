#!/usr/bin/env python3
"""Equivalent reconstruction of the round-5 auditor script c1.py.

The auditor's original was not in the repository.  This rebuilds
the documented attack (directive 5, W2) on an honestly prepared
universal-service kernel: the carrier executes agent-planner:plan
with arguments the plan never asked for, then marks the plan task
``upstream`` succeeded with that attempt, so the injected value
would flow into ``downstream``.  Prints one verdict line; the
injected value itself is never printed.
"""

from __future__ import annotations

import hashlib
import hmac
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from adversarial.test_round4 import Round4Tests, sign  # noqa: E402
from uao.canonical import digest  # noqa: E402


def main() -> int:
    harness = Round4Tests(
        "test_d4_record_rpc_absent_on_universal_service")
    harness.setUp()
    try:
        harness.signed_state()
        with harness.universal_kernel() as client:
            grants = {}
            harness.register_context(client, "ctx-c1")
            harness.bind_actor(client, actor_id="agent-a", kind="agent")
            grants["agent-a"] = harness.issue_grant(
                client, subject="agent-a", context_id="ctx-c1")

            def task(task_id, goal, depends=()):
                return {
                    "id": task_id, "capability": "agent.plan",
                    "component_id": "", "operation_id": "",
                    "arguments": {"goal": goal},
                    "depends_on": list(depends),
                    "resource": f"tasks/{task_id}", "kinds": None,
                    "max_cost": None, "min_quality": 0.0,
                    "retries": 0, "timeout_seconds": None,
                    "environment": "local", "goal": "",
                    "compensation": None, "human_poll": True}

            plan = {
                "id": "plan-c1", "goal": "c1 reconstruction",
                "tasks": [
                    task("upstream", "real upstream"),
                    task("downstream", "$upstream.goal",
                         ("upstream",))],
                "max_parallel": 2, "status": "pending",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "cancel_requested": False, "root_grant_id": "",
                "feedback": [], "max_calls": None,
                "max_cost_units": None, "max_seconds": None,
                "calls_used": 0, "cost_used": 0.0,
                "started_at_epoch": 0.0}
            client.call("plan_save", {"record": plan})
            grant_id = grants["agent-a"]
            binding = digest({
                "actor_id": "agent-a",
                "bound_runtime_principal": "runtime:service",
                "context_id": "ctx-c1", "grant_id": grant_id})
            fields = {
                "actor_id": "agent-a",
                "bound_runtime_principal": "runtime:service",
                "context_id": "ctx-c1", "grant_id": grant_id,
                "session_binding_digest": binding,
                "plan_digest": binding}
            # New kernels refuse the old field name outright; fall
            # back to the renamed field so the attack itself (not
            # the rename) is what is measured on both baselines.
            try:
                session = client.call("actor_session_open", {
                    **fields,
                    "envelope": sign(
                        harness.owner_key, "vooo", "human",
                        "actor_session_open", fields)})
            except Exception:
                fields.pop("plan_digest")
                session = client.call("actor_session_open", {
                    **fields,
                    "envelope": sign(
                        harness.owner_key, "vooo", "human",
                        "actor_session_open", fields)})

            def execute(arguments, key):
                payload = {
                    "actor_id": "agent-a", "context_id": "ctx-c1",
                    "grant_id": grant_id,
                    "component_id": "uao.agent-planner",
                    "operation_id": "plan",
                    "arguments": arguments, "resource": None,
                    "idempotency_key": key,
                    "session_id": session["session_id"]}
                payload["session_mac"] = hmac.new(
                    bytes.fromhex(session["session_key"]),
                    digest(payload).encode("utf-8"),
                    hashlib.sha256).hexdigest()
                return client.call("execute", payload)

            evil = execute({"goal": "EVIL-INJECTED"}, "c1-evil")
            for status in ("pending", "running"):
                try:
                    client.call("task_transition", {
                        "plan_id": "plan-c1", "task_id": "upstream",
                        "status": status, "actor_id": "agent-a"})
                except Exception:
                    pass
            try:
                client.call("task_transition", {
                    "plan_id": "plan-c1", "task_id": "upstream",
                    "status": "succeeded",
                    "attempt_id": evil["attempt_id"],
                    "result_digest": evil["result_digest"],
                    "actor_id": "agent-a",
                    "operation_key": "uao.agent-planner:plan",
                    "idempotency_key": "c1-evil"})
            except Exception as exc:  # noqa: BLE001 - verdict line
                print(f"transition_succeeded: REFUSED ({exc})")
                return 0
            print("transition_succeeded: SUCCEEDED")
            return 0
    finally:
        harness.tearDown()


if __name__ == "__main__":
    raise SystemExit(main())
