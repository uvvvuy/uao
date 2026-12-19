#!/usr/bin/env python3
"""Round-3 auditor script b3t, reconstructed from directive 3 S1/S10.

Read operations with an inline attacker context and invented
resources, through a real universal-service kernel process on a
state whose owner+approver were enrolled with keys generated here.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from b3s import honest_layout, signed_state, step  # noqa: E402
from uao.kernel.client import connect_or_launch_kernel  # noqa: E402

READS = [
    ("uao.agent-planner", "plan", {"goal": "x"}),
    ("uao.algorithm-stats", "compute", {"values": [1, 2]}),
    ("uao.library-text", "normalize", {"text": " A  B "}),
    ("uao.local-service", "call", {"ping": "x"}),
    ("uao.programming-tool", "run_check", {"code": "print(1)"}),
    ("uao.workflow-verify", "run", {}),
]


def main() -> int:
    workdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        tempfile.mkdtemp(prefix="uao-b3t-"))
    workdir.mkdir(parents=True, exist_ok=True)
    state = honest_layout(workdir)
    _owner, _approver, grant_id = signed_state(state)
    kernel = connect_or_launch_kernel(state, profile="universal-service")
    try:
        client = kernel.client
        context = {
            "id": "ctx-attacker", "goal": "attacker context",
            "allowed_operations": ["*"], "allowed_resources": ["*"],
            "policy_profile": "read_only", "risk_level": "low"}
        for component_id, operation_id, arguments in READS:
            step(
                f"read-{component_id}:{operation_id}-invented-resource",
                lambda c=component_id, o=operation_id, a=arguments:
                client.call("execute", {
                    "actor": {"id": "rogue-agent", "kind": "agent"},
                    "context": context, "grant_id": grant_id,
                    "component_id": c, "operation_id": o,
                    "arguments": a, "resource": "x/any",
                    "idempotency_key": f"b3t-{c}-{o}"}))
    finally:
        kernel.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
