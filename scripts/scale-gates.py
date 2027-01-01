#!/usr/bin/env python3
"""Kill + budget acceptance gates for every scale stage.

Round-6 audit: the kill gate ran only at S1 and the budget gate
only at S2; the directive requires both at every stage.  This
runs, for one stage (or all of S1..S3):

- budget: each agent's budget is half its tasks; exactly half
  the calls are prepared and succeed, the rest are refused at
  reservation -- never over budget by one.
- kill: python3 scripts/scale-kill-check.py at the stage's full size;
  kill -9 mid-batch, reopen, every interrupted attempt is
  unknown_outcome, audit chain valid, zero duplicate effects
  by the external effect log.

Prints one JSON object per stage.  S3 is slow (100k calls)
and its state database is ~0.5GB: point TMPDIR at a disk
with room (a 512MB tmpfs fills and the gate fails closed).
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.canonical import strict_json_loads
from uao.concurrency import environment_spec
from uao.scale1m import STAGES, run_stage


def budget_gate(stage: str) -> dict:
    spec = STAGES[stage]
    # S1 has one task per agent; a budget below one call is
    # not issuable, so its budget shape is 2 tasks, budget 1
    # (declared in the report), still 1000 agents/tools.
    per_agent = max(2, spec["tasks_per_agent"])
    budget = max(1, per_agent // 2)
    report = run_stage(
        agents=spec["agents"], tools=spec["tools"],
        tasks_per_agent=per_agent, hold_seconds=0.05,
        failure_every=0, budget_per_agent=budget)
    expected = spec["agents"] * budget
    ok = (
        report["calls_prepared"] == expected
        and report["prepare_refused"] == report["tasks"] - expected
        and report["succeeded"] == expected
        and report["effects"] == expected
        and report["audit_chain_valid"])
    return {
        "gate": "budget", "stage": stage, "ok": ok,
        "agents": spec["agents"], "tasks_per_agent": per_agent,
        "budget_per_agent": budget, "tasks": report["tasks"],
        "calls_prepared": report["calls_prepared"],
        "prepare_refused": report["prepare_refused"],
        "succeeded": report["succeeded"],
        "effects": report["effects"],
        "audit_chain_valid": report["audit_chain_valid"],
        "prepare_seconds": report["prepare_seconds"],
        "batch_seconds": report["batch_seconds"],
    }


def kill_gate(stage: str) -> dict:
    spec = STAGES[stage]
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "scale-kill-check.py"),
         str(spec["agents"]), str(spec["tasks_per_agent"])],
        capture_output=True, text=True, timeout=3600)
    report = strict_json_loads(proc.stdout.strip().splitlines()[-1])
    return {
        "gate": "kill", "stage": stage,
        "ok": proc.returncode == 0,
        "agents": spec["agents"],
        "tasks_per_agent": spec["tasks_per_agent"],
        **report,
    }


def main() -> int:
    stages = sys.argv[1:] or ["S1", "S2", "S3"]
    ok = True
    for stage in stages:
        if stage not in STAGES or stage == "S4":
            print(json.dumps(
                {"stage": stage, "ok": False,
                 "error": "stage must be S1, S2 or S3"}))
            ok = False
            continue
        for gate in (budget_gate, kill_gate):
            result = gate(stage)
            result["environment"] = environment_spec()
            print(json.dumps(result, ensure_ascii=False), flush=True)
            ok = ok and result["ok"]
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
