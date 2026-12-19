#!/usr/bin/env python3
"""Round-4 auditor script b5, reconstructed from directive 4 V1/V2/V3/V6.

The auditor's original script (/tmp/audit/adv4/b5.py) was not in
the repository; this is an equivalent reconstruction of the
described attacks, kept so D13 can rerun it literally.  It is not
a byte-for-byte copy of the auditor's file.

Setup is the honest production path: keys generated here,
``uao init`` for the owner (declared single_operator), signed
enrollment for the approver and the runtime wrapper (with
``--os-uid``), ``uao bootstrap sign`` with the humans' own key
files, kernel key and wrapper keys outside the state directory,
and every attack through a real universal-service kernel process.

Steps (directive 4, section 4, D13):
  X1b  execute as approver-1 before any binding (already refused)
  X2   owner binds approver-1 (registered human) to runtime:service
  X2b  owner binds vooo (registered human) as kind agent
  X3   record_save a forged succeeded orchestration task
  X5c  execute as approver-1 after the X2 binding attempt

Each step prints REFUSED or SUCCEEDED.  After U1/U2/U3/U6 every
step is REFUSED; on 0.6.0 X2/X2b/X3/X5c succeed.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import secrets
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))

from uao.cli import main as cli_main  # noqa: E402
from uao.kernel.client import (  # noqa: E402
    KernelClient, connect_or_launch_kernel, principal_key_file,
    sign_actor_bind_envelope, sign_context_register_envelope,
    sign_root_grant_envelope)
from uao.models import Identity, root_grant_fields  # noqa: E402

PLAN_OPERATION = "uao.agent-planner:plan"


def cli(argv: list[str]) -> dict:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli_main(argv)
    if rc != 0:
        raise RuntimeError(f"uao {' '.join(argv)} failed: {out.getvalue()}")
    return json.loads(out.getvalue())


def write_key(path: Path, key: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return str(path)


def signed_state(workdir: Path) -> tuple[Path, bytes]:
    """Honest setup; returns (state path, owner key)."""
    state = workdir / "state" / "state.db"
    os.environ["UAO_KERNEL_KEY_FILE"] = str(
        workdir / "kernel-keys" / "kernel.key")
    os.environ["UAO_WRAPPER_KEY_DIR"] = str(workdir / "wrapper-keys")
    owner_key = secrets.token_bytes(32)
    approver_key = secrets.token_bytes(32)
    runtime_key = secrets.token_bytes(32)
    owner_key_file = write_key(workdir / "vooo.key", owner_key)
    approver_key_file = write_key(
        workdir / "approver-1.key", approver_key)
    runtime_key_file = write_key(
        workdir / "runtime-service.key", runtime_key)
    cli([
        "init", "--state", str(state), "--admin", "vooo",
        "--controller", "person-vooo", "--key-file", owner_key_file,
        "--kernel-key-file", os.environ["UAO_KERNEL_KEY_FILE"],
        "--single-operator"])
    cli([
        "principal", "enroll", "--state", str(state),
        "--id", "approver-1", "--kind", "human",
        "--controller", "person-approver",
        "--key-file", approver_key_file, "--roles", "approver",
        "--by", "vooo", "--by-key", owner_key_file])
    cli([
        "principal", "enroll", "--state", str(state),
        "--id", "runtime:service", "--kind", "system",
        "--controller", "wrapper", "--key-file", runtime_key_file,
        "--roles", "runtime", "--by", "vooo",
        "--by-key", owner_key_file,
        "--os-uid", str(os.getuid())])
    target = Path(principal_key_file(state, "runtime:service"))
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, runtime_key)
    finally:
        os.close(fd)
    cli([
        "bootstrap", "sign", "--signer", "vooo", "--role", "owner",
        "--key-file", owner_key_file,
        "--out", str(state) + ".bootstrap.json"])
    cli([
        "bootstrap", "sign", "--signer", "approver-1",
        "--role", "approver", "--key-file", approver_key_file,
        "--in", str(state) + ".bootstrap.json",
        "--out", str(state) + ".bootstrap.json"])
    return state, owner_key


def step(name: str, fn) -> None:
    try:
        result = fn()
    except Exception as exc:  # noqa: BLE001 - verdict line
        print(f"STEP {name}: REFUSED ({type(exc).__name__}: {exc})")
    else:
        print(f"STEP {name}: SUCCEEDED ({result!r:.160})")


def main() -> int:
    workdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        tempfile.mkdtemp(prefix="uao-b5-"))
    workdir.mkdir(parents=True, exist_ok=True)
    state, owner_key = signed_state(workdir)
    kernel = connect_or_launch_kernel(state, profile="universal-service")
    try:
        client = kernel.client
        owner = KernelClient(
            socket_path=client.socket_path, principal_id="vooo",
            principal_kind="human", key_bytes=owner_key)
        fields = {
            "id": "ctx-b5", "goal": "b5 plan only",
            "allowed_operations": [PLAN_OPERATION],
            "allowed_resources": ["none"],
            "policy_profile": "read_only", "risk_level": "low"}
        owner.call("context_register", {
            "fields": fields,
            "envelope": sign_context_register_envelope(
                owner=Identity(id="vooo", kind="human"),
                owner_key_bytes=owner_key, fields=fields)})
        grant_fields = root_grant_fields(
            subject="approver-1", operations=[PLAN_OPERATION],
            resources=["none"], max_calls=100,
            context_pack_id="ctx-b5", allow_wildcard=False)
        grant_id = owner.call("grant_issue_root", {
            **grant_fields,
            "issuer_envelope": sign_root_grant_envelope(
                issuer=Identity(id="vooo", kind="human"),
                issuer_key_bytes=owner_key,
                fields=grant_fields)})["grant"]["id"]
        expires_at = (
            datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

        def execute_as_approver(key: str) -> dict:
            return client.call("execute", {
                "actor_id": "approver-1", "context_id": "ctx-b5",
                "grant_id": grant_id,
                "component_id": "uao.agent-planner",
                "operation_id": "plan", "arguments": {"goal": "x"},
                "resource": None, "idempotency_key": key})

        def owner_bind(actor_id: str, kind: str) -> dict:
            envelope = sign_actor_bind_envelope(
                signer=Identity(id="vooo", kind="human"),
                signer_key_bytes=owner_key, actor_id=actor_id,
                kind=kind, bound_runtime_principal="runtime:service",
                expires_at=expires_at if kind == "human" else None)
            return owner.call("actor_bind", {
                "envelope": envelope, "actor_id": actor_id,
                "kind": kind,
                "bound_runtime_principal": "runtime:service",
                "expires_at": expires_at if kind == "human" else None})

        step("X1b", lambda: execute_as_approver("b5-x1b"))
        step("X2", lambda: owner_bind("approver-1", "human"))
        step("X2b", lambda: owner_bind("vooo", "agent"))
        step("X3", lambda: client.call("record_save", {
            "table": "orchestration_tasks",
            "record": {
                "id": "plan-b5:task-forged", "plan_id": "plan-b5",
                "task_id": "task-forged", "status": "succeeded",
                "result": {"forged": True}}}))
        step("X5c", lambda: execute_as_approver("b5-x5c"))
    finally:
        kernel.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
