#!/usr/bin/env python3
"""Reconstruction of the round-6 auditor script d2.py (X2).

Declared reconstruction: the auditor's original was supplied
only as an appendix in directive 6; this copy adapts it to
the local tree (repo root derived from this file, honest
setup reused from tests/adversarial/test_round5.py) without
changing the attack: open a session from a signed plan
approval document, then execute four times with no
plan_id/task_id and arguments (EVIL-OFFPLAN-*) that are not
in the signed plan.

Secure outcome (Q1): every off-plan execute is refused
before any attempt with "session opened from plan approval
executes plan tasks only".  On 0.8.0 (2620021) the first
max_calls executes succeed with the evil arguments -- the
attack is accepted.  Exit code 0 means the secure outcome
held; 1 means the attack was accepted.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / "tests")]
# Kernel subprocesses inherit the environment, not sys.path.
os.environ["PYTHONPATH"] = (
    str(ROOT / "src") + os.pathsep
    + os.environ.get("PYTHONPATH", ""))

from adversarial.test_round5 import REFUSALS, Round5Tests  # noqa: E402


def main() -> int:
    t = Round5Tests("test_e7_session_outside_approval_refused")
    t.setUp()
    refused = 0
    try:
        t.h.signed_state()
        plan = t.plan_record("plan-d2")
        document, _ = t.approve_plan_cli(
            plan, context_id="ctx-d2", max_calls=2, budget_units=2)
        with t.h.universal_kernel() as client:
            t.agents(client, context_id="ctx-other")
            registered = client.call(
                "plan_approval_register", {"document": document})
            client.call("plan_save", {"record": plan})
            session = t.open_session(
                client, context_id="ctx-d2",
                grant_id=registered["grant"]["id"],
                plan_approval_id=registered["plan_approval_id"])
            for i in range(4):
                try:
                    result = t.execute(
                        client, session=session,
                        grant_id=registered["grant"]["id"],
                        context_id="ctx-d2",
                        arguments={"goal": f"EVIL-OFFPLAN-{i}"},
                        key=f"off-{i}")
                except REFUSALS as exc:
                    refused += 1
                    print(f"off-{i}: REFUSED ({exc})")
                else:
                    print(f"off-{i}: {result}")
    finally:
        t.tearDown()
    secure = refused == 4
    print("VERDICT:", "REFUSED" if secure else "ATTACK_ACCEPTED")
    return 0 if secure else 1


if __name__ == "__main__":
    raise SystemExit(main())
