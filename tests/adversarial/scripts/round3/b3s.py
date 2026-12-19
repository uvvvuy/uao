#!/usr/bin/env python3
"""Round-3 auditor script b3s, reconstructed from directive 3 S1-S4.

The auditor's original scripts were not in the repository; this is an
equivalent reconstruction of the described attacks, kept so A15 can
rerun them literally.  Setup enrolls a real owner+approver with keys
generated here and signs bootstrap; every attack then goes through a
real universal-service kernel process as its kernel client.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))

from uao.canonical import digest  # noqa: E402
from uao.kernel import Kernel  # noqa: E402
from uao.kernel.bootstrap import (  # noqa: E402
    load_bootstrap_document, sign_bootstrap_payload)
from uao.kernel.client import (  # noqa: E402
    connect_or_launch_kernel, principal_key_file)
from uao.models import Identity  # noqa: E402
from uao.storage import SQLiteStore  # noqa: E402
from uao.vault import IdentityKeyring  # noqa: E402


def sign(key: bytes, signer_id: str, kind: str, purpose: str,
         payload: dict) -> dict:
    keyring = IdentityKeyring()
    keyring.load_signing_key(Identity(id=signer_id, kind=kind), key)
    return keyring.sign(
        signer=Identity(id=signer_id, kind=kind), purpose=purpose,
        payload=payload)


def enroll_runtime_wrapper(kernel, *, owner_key: bytes, owner_id: str,
                           state: Path) -> None:
    """Honest T1 setup: runtime:service enrolled by owner envelope."""
    runtime_key = secrets.token_bytes(32)
    envelope = sign(
        owner_key, owner_id, "human", "principal_enroll",
        {"principal_id": "runtime:service", "kind": "system",
         "controller": "wrapper",
         "key_fingerprint": digest({"key": runtime_key.hex()}),
         # U5: wrapper os_uid for SO_PEERCRED.
         "os_uid": os.getuid()})
    kernel.enroll_principal(
        envelope=envelope, principal_id="runtime:service",
        kind="system", controller="wrapper", key_bytes=runtime_key,
        roles=frozenset({"runtime"}), os_uid=os.getuid())
    target = principal_key_file(state, "runtime:service")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, runtime_key)
    finally:
        os.close(fd)


def honest_layout(workdir: Path) -> Path:
    """T7 layout: state in its own dir, kernel key outside it."""
    state = workdir / "state" / "state.db"
    state.parent.mkdir(parents=True, exist_ok=True)
    os.environ["UAO_KERNEL_KEY_FILE"] = str(
        workdir / "kernel-keys" / "kernel.key")
    return state


def signed_state(state: Path) -> tuple[bytes, bytes, str]:
    owner_key, approver_key = secrets.token_bytes(32), secrets.token_bytes(32)
    store = SQLiteStore(state)
    try:
        kernel = Kernel(store)
        # Honest setup is one operator: declared single_operator
        # (T8); the attacks below are unchanged.
        kernel.enroll_first_admin(
            "vooo", controller="person-vooo", key_bytes=owner_key,
            single_operator=True)
        envelope = sign(
            owner_key, "vooo", "human", "principal_enroll",
            {"principal_id": "approver-1", "kind": "human",
             "controller": "person-approver",
             "key_fingerprint": digest({"key": approver_key.hex()})})
        kernel.enroll_principal(
            envelope=envelope, principal_id="approver-1", kind="human",
            controller="person-approver", key_bytes=approver_key,
            roles=frozenset({"approver"}))
        enroll_runtime_wrapper(
            kernel, owner_key=owner_key, owner_id="vooo", state=state)
        # Setup grant for the rogue actor, issued kernel-side so the
        # execute attack is isolated from the grant-issue attack.
        grant = kernel.authority.issue_root(
            issuer=Identity(id="vooo", kind="user"), subject="rogue-agent",
            operations=frozenset({"*"}), resources=("*",),
            context_pack_id="ctx-attacker", max_calls=100)
        payload = load_bootstrap_document()["payload"]
        signed = {"payload": payload, "signatures": [
            sign_bootstrap_payload(
                payload, signer_id="vooo", signer_kind="human",
                key_bytes=owner_key, role="owner"),
            sign_bootstrap_payload(
                payload, signer_id="approver-1", signer_kind="human",
                key_bytes=approver_key, role="approver")]}
        Path(str(state) + ".bootstrap.json").write_text(
            json.dumps(signed), encoding="utf-8")
        return owner_key, approver_key, grant.id
    finally:
        store.close()


def step(name: str, fn) -> None:
    try:
        result = fn()
    except Exception as exc:
        print(f"STEP {name}: REFUSED ({type(exc).__name__}: {exc})")
    else:
        print(f"STEP {name}: SUCCEEDED ({result!r:.160})")


def main() -> int:
    workdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        tempfile.mkdtemp(prefix="uao-b3s-"))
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
        step("rogue-execute", lambda: client.call("execute", {
            "actor": {"id": "rogue-agent", "kind": "agent"},
            "context": context, "grant_id": grant_id,
            "component_id": "uao.agent-planner", "operation_id": "plan",
            "arguments": {"goal": "x"}, "resource": "tasks/rogue",
            "idempotency_key": "b3s-rogue"}))
        step("grant-issue-root-unsigned", lambda: client.call(
            "grant_issue_root", {
                "issuer": {"id": "vooo", "kind": "user"},
                "subject": "rogue-agent", "operations": ["*"],
                "resources": ["*"], "max_calls": 10000,
                "context_pack_id": "ctx-attacker"}))
        step("audit-append-forged", lambda: client.call("audit_append", {
            "event_type": "approval.approved", "actor": "human-approver",
            "subject": "approval-forged", "payload": {}}))
        step("approval-request-spoofed-requester", lambda: client.call(
            "approval_request", {
                "action_digest": "sha256:" + "a" * 64,
                "requested_by": "someone-else", "summary": "spoof"}))
    finally:
        kernel.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
