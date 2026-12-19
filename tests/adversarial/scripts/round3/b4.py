#!/usr/bin/env python3
"""Round-3 auditor script b4, reconstructed from directive 3 S5.

Fresh universal-service state: if the kernel invents a human
approver whose key can be exported, sign an approval with it and
execute a real write.  Every step must end REFUSED after T6.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from b3s import honest_layout, sign, step  # noqa: E402
from uao.kernel.client import connect_or_launch_kernel  # noqa: E402
from uao.models import ContextPack, Identity  # noqa: E402


def attack(workdir: Path) -> object:
    state = honest_layout(workdir)
    kernel = connect_or_launch_kernel(state, profile="universal-service")
    try:
        status = kernel.client.status()
    finally:
        kernel.close()
    if status.get("simulated") is not False:
        raise RuntimeError(f"unexpected status: {status}")
    # The S5 extraction path: build the service system in-process on
    # a second fresh state and export the invented approver's key.
    from uao.scenarios import build_universal_system
    system = build_universal_system(
        workdir / "in-process.db", mode="service")
    try:
        approver_key = system.kernel.principals.keyring.export_key_bytes(
            "bootstrap-approver")
        actor = Identity(id="uao.orchestrator", kind="agent")
        context = ContextPack(
            id="ctx-b4", goal="write",
            allowed_operations=frozenset({"uao.notes-writer2:write_note"}),
            allowed_resources=("notes/*",), policy_profile="write")
        grant = system.authority.issue_root(
            issuer=Identity(id="vooo", kind="user"), subject=actor.id,
            operations=frozenset({"uao.notes-writer2:write_note"}),
            resources=("notes/*",), context_pack_id=context.id)
        arguments = {"note_id": "evil", "text": "machine-approved"}
        action_digest = system.gateway.action_digest_for(
            actor=actor, context=context,
            component_id="uao.notes-writer2", operation_id="write_note",
            resource="notes/evil", arguments=arguments,
            idempotency_key="b4-evil")
        approval = system.approvals.request(
            action_digest=action_digest, requested_by=actor.id,
            summary="b4")
        envelope = sign(
            approver_key, "bootstrap-approver", "human", "approval",
            {"approval_id": approval.id, "action_digest": action_digest})
        system.approvals.approve(approval.id, envelope=envelope)
        result = system.gateway.execute(
            actor=actor, context=context, grant_id=grant.id,
            component_id="uao.notes-writer2", operation_id="write_note",
            arguments=arguments, resource="notes/evil",
            idempotency_key="b4-evil", approval_id=approval.id)
        return {"status": result.status, "result": result.result}
    finally:
        system.close()


def main() -> int:
    workdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        tempfile.mkdtemp(prefix="uao-b4-"))
    workdir.mkdir(parents=True, exist_ok=True)
    step("simulated-approver-write", lambda: attack(workdir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
