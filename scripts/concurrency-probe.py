#!/usr/bin/env python3
"""Independent concurrency probe / scale-stage runner.

Usage:
  python3 scripts/concurrency-probe.py --stage S1 [--runs 2]
      [--hold-seconds 8] [--failure-every 10] [--out report.json]
  python3 scripts/concurrency-probe.py --agents 1000 --tools 1000
      --tasks-per-agent 10 --hold-seconds 8

Every concurrency number comes from ConcurrencyProbe wrapping
the handlers from outside the gateway (10ms sampling: active
tasks, in-flight, actual overlapping execution, RSS, open
files, threads, processes), never from an orchestrator counter.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.scale1m import STAGES, run_stage  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=sorted(STAGES))
    parser.add_argument("--agents", type=int)
    parser.add_argument("--tools", type=int)
    parser.add_argument("--tasks-per-agent", type=int)
    parser.add_argument("--hold-seconds", type=float, default=8.0)
    parser.add_argument("--failure-every", type=int, default=10)
    parser.add_argument("--negative-calls", type=int, default=1)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--state-dir")
    parser.add_argument("--out")
    args = parser.parse_args()
    spec = dict(STAGES[args.stage]) if args.stage else {}
    agents = args.agents or spec.get("agents", 1000)
    tools = args.tools or spec.get("tools", 1000)
    per_agent = args.tasks_per_agent or spec.get("tasks_per_agent", 1)
    reports = []
    for run in range(args.runs):
        state_path = None
        if args.state_dir:
            Path(args.state_dir).mkdir(parents=True, exist_ok=True)
            state_path = str(
                Path(args.state_dir) / f"stage-run{run}.db")
        report = run_stage(
            agents=agents, tools=tools, tasks_per_agent=per_agent,
            hold_seconds=args.hold_seconds,
            failure_every=args.failure_every,
            negative_calls=args.negative_calls,
            state_path=state_path)
        report["stage"] = args.stage or "custom"
        report["run"] = run
        reports.append(report)
        print(json.dumps(report, ensure_ascii=False))
    if args.out:
        Path(args.out).write_text(
            json.dumps(reports, ensure_ascii=False, indent=1),
            encoding="utf-8")
    target = agents * per_agent
    ok = all(
        r["probe"]["peak_overlapping"] >= target
        and r["probe"]["plateau_seconds_at_peak"] >= 5
        and r["audit_chain_valid"]
        and r["audit_delta"] == r["audit_expected_delta"]
        for r in reports)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
