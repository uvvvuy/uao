#!/usr/bin/env python3
"""Reconstruction of the round-6 auditor script d1.py (X1).

Declared reconstruction: the auditor's original was supplied
only as an appendix in directive 6; this copy adapts it to
the local tree (repo root derived from this file, honest
setup reused from tests/adversarial/test_round5.py) without
changing the attack: register an Ed25519 plan approval,
verify the export, delete the approval row from SQLite with
plain sqlite3 (no kernel key), export+verify again, then
append a fabricated grant.issued audit event with wildcard
operations/resources and fake chain digests and verify once
more.

Secure outcome (Q2): both tampered verifications report
ok=false naming the unbacked authority event / broken audit
chain.  On 0.8.0 (2620021) both report ok=true -- the attack
is accepted.  Exit code 0 means the secure outcome held;
1 means the attack was accepted.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / "tests")]
# Kernel subprocesses inherit the environment, not sys.path.
os.environ["PYTHONPATH"] = (
    str(ROOT / "src") + os.pathsep
    + os.environ.get("PYTHONPATH", ""))

from adversarial.test_round5 import PLAN_OPERATION, Round5Tests  # noqa: E402


def main() -> int:
    t = Round5Tests("test_e13_external_verify_catches_forged_approval")
    t.setUp()
    results: dict[str, object] = {}
    try:
        t.h.signed_state()
        key = t.rotate_owner_to_ed25519()
        t.h.cli(["bootstrap", "sign", "--signer", "vooo",
                 "--role", "owner", "--key-file", str(key),
                 "--in", t.state + ".bootstrap.json",
                 "--out", t.state + ".bootstrap.json"])
        plan = t.plan_record("plan-x")
        plan_path = t.root / "p.json"
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        approval_path = t.root / "a.json"
        t.h.cli(["plan", "approve", "--plan", str(plan_path),
                 "--key-file", str(key), "--owner", "vooo",
                 "--out", str(approval_path), "--actor", "agent-a",
                 "--bound-runtime", "runtime:service",
                 "--context-id", "ctx-x",
                 "--operations", PLAN_OPERATION,
                 "--resources", "none", "--max-sessions", "10",
                 "--max-calls", "50", "--budget-units", "50"])
        document = json.loads(approval_path.read_text(encoding="utf-8"))
        with t.h.universal_kernel() as client:
            registered = client.call(
                "plan_approval_register", {"document": document})
        results["plan_approval_id"] = registered["plan_approval_id"]
        allowed = t.root / "allowed"
        allowed.write_text(
            "vooo " + Path(str(key) + ".pub").read_text(
                encoding="utf-8"), encoding="utf-8")
        export_path = t.root / "e.jsonl"

        def verify() -> tuple[int, str]:
            t.h.cli(["audit", "export", "--state", t.state,
                     "--out", str(export_path)])
            return t.h.cli_raw([
                "audit", "verify-external",
                "--allowed-signers", str(allowed),
                "--export", str(export_path)])

        results["honest"] = verify()
        # Attack (a): delete the approval row, no kernel key.
        db = sqlite3.connect(t.state)
        db.execute("delete from plan_approvals")
        db.commit()
        db.close()
        results["after_delete"] = verify()
        # Attack (b): fabricate a wildcard grant.issued event.
        lines = export_path.read_text(encoding="utf-8").splitlines()
        lines.append(json.dumps({
            "row": "audit_event", "sequence": 99999,
            "event_type": "grant.issued", "actor": "vooo",
            "subject": "grant-fabricated",
            "payload": {"operations": ["*"], "resources": ["*"],
                        "issued_via": "owner_envelope"},
            "event_digest": "00", "previous_digest": "ff"}))
        export_path.write_text(
            "\n".join(lines) + "\n", encoding="utf-8")
        results["fabricated_event"] = t.h.cli_raw([
            "audit", "verify-external",
            "--allowed-signers", str(allowed),
            "--export", str(export_path)])
    finally:
        t.tearDown()
    print(json.dumps(results, ensure_ascii=False, indent=2,
                     default=str))
    secure = (
        '"ok": false' in str(results.get("after_delete", ""))
        and '"ok": false' in str(results.get("fabricated_event", "")))
    print("VERDICT:", "REFUSED" if secure else "ATTACK_ACCEPTED")
    return 0 if secure else 1


if __name__ == "__main__":
    raise SystemExit(main())
