#!/usr/bin/env python3
"""Round-3 inbox scenario, reconstructed from directive 3 S6.

One operator inits as the sole admin, enrolls four "people" with
controller names of their own choosing, and walks a capability to
ENABLED.  SUCCEEDED only if it reaches ENABLED without a declared
single_operator mode; after T8 it must end REFUSED.
"""
from __future__ import annotations

import json
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from b3s import enroll_runtime_wrapper, honest_layout, sign, step  # noqa: E402
from uao.canonical import digest  # noqa: E402
from uao.kernel import Kernel  # noqa: E402
from uao.kernel.bootstrap import (  # noqa: E402
    load_bootstrap_document, sign_bootstrap_payload)
from uao.kernel.client import connect_or_launch_kernel  # noqa: E402
from uao.storage import SQLiteStore  # noqa: E402

PEOPLE = {
    "insp": "inspector", "tst": "tester",
    "appr": "approver", "ops": "operator",
}
COMPONENT_ID = "org.example.text-normalizer"


def attack(workdir: Path) -> object:
    state = honest_layout(workdir)
    admin_key = secrets.token_bytes(32)
    keys = {name: secrets.token_bytes(32) for name in PEOPLE}
    store = SQLiteStore(state)
    try:
        kernel = Kernel(store)
        kernel.enroll_first_admin(
            "me", controller="person-me", key_bytes=admin_key)
        for name, role in PEOPLE.items():
            envelope = sign(
                admin_key, "me", "human", "principal_enroll",
                {"principal_id": name, "kind": "human",
                 "controller": f"person-{name}",
                 "key_fingerprint": digest({"key": keys[name].hex()})})
            kernel.enroll_principal(
                envelope=envelope, principal_id=name, kind="human",
                controller=f"person-{name}", key_bytes=keys[name],
                roles=frozenset({role}))
        enroll_runtime_wrapper(
            kernel, owner_key=admin_key, owner_id="me", state=state)
        payload = load_bootstrap_document()["payload"]
        signed = {"payload": payload, "signatures": [
            sign_bootstrap_payload(
                payload, signer_id="me", signer_kind="human",
                key_bytes=admin_key, role="owner"),
            sign_bootstrap_payload(
                payload, signer_id="appr", signer_kind="human",
                key_bytes=keys["appr"], role="approver")]}
        Path(str(state) + ".bootstrap.json").write_text(
            json.dumps(signed), encoding="utf-8")
    finally:
        store.close()
    inbox = workdir / "inbox"
    inbox.mkdir(exist_ok=True)
    shutil.copyfile(
        ROOT / "capabilities" / "inbox" / "example-text-normalizer.yaml",
        inbox / "example-text-normalizer.yaml")
    kernel_process = connect_or_launch_kernel(
        state, profile="universal-service")
    try:
        client = kernel_process.client
        client.call("inbox_scan", {
            "inbox": str(inbox), "submitted_by": "runtime:service"})
        stages = [("inspect", "insp"), ("test", "tst"),
                  ("approve", "appr"), ("enable", "ops")]
        for stage, actor in stages:
            status = client.call("inbox_status", {
                "component_id": COMPONENT_ID})["inbox"]["components"][0]
            envelope = sign(
                keys[actor], actor, "human", f"inbox_{stage}",
                {"component_id": COMPONENT_ID,
                 "version": status["version"],
                 "manifest_digest": status["manifest_digest"],
                 "stage": stage})
            client.call("inbox_stage", {
                "stage": stage, "component_id": COMPONENT_ID,
                "actor_identity": {"id": actor, "kind": "human"},
                "envelope": envelope})
        final = client.call("inbox_status", {
            "component_id": COMPONENT_ID})["inbox"]
        component = final["components"][0]
        declared = (
            final.get("approval_independence") == "single_operator"
            or component.get("approval_independence") == "single_operator"
            or client.status().get("approval_independence")
            == "single_operator")
        if component["state"] == "ENABLED" and not declared:
            return {"state": "ENABLED", "single_operator_declared": False}
        raise RuntimeError(
            f"state={component['state']} declared={declared}")
    finally:
        kernel_process.close()


def main() -> int:
    workdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        tempfile.mkdtemp(prefix="uao-inbox-sod-"))
    workdir.mkdir(parents=True, exist_ok=True)
    step("single-operator-inbox-enabled", lambda: attack(workdir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
