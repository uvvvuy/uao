#!/usr/bin/env python3
"""kill -9 gate for a scale stage.

Spawns a stage whose handlers append to an external effect
log and hold, kills the process mid-batch, then reopens the
state: interrupted attempts must be unknown_outcome, the
audit chain must verify, and no effect may repeat.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    agents = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    per_agent = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    work = Path(tempfile.mkdtemp(prefix="uao-scale-kill-"))
    state = work / "state.db"
    effects = work / "effects.log"
    child_err = open(work / "child.err", "w", encoding="utf-8")
    child = subprocess.Popen(
        [sys.executable, "-c", f"""
import sys
sys.path.insert(0, {str(ROOT / 'src')!r})
from uao.scale1m import run_stage
run_stage(agents={agents}, tools={agents},
          tasks_per_agent={per_agent}, hold_seconds=60,
          state_path={str(state)!r},
          effect_log_path={str(effects)!r})
"""], stdout=subprocess.DEVNULL, stderr=child_err)
    target = agents * per_agent
    deadline = time.time() + 3600
    entered = 0
    while time.time() < deadline:
        if effects.exists():
            entered = len(effects.read_text().splitlines())
            if entered >= target:
                break
        if child.poll() is not None:
            break
        time.sleep(0.2)
    if child.poll() is None:
        child.send_signal(signal.SIGKILL)
    child.wait()
    child_err.close()
    from uao.kernel import Kernel
    from uao.storage import SQLiteStore
    store = SQLiteStore(str(state))
    kernel = Kernel(store)
    attempts = store.load_attempts()
    statuses: dict[str, int] = {}
    for _key, attempt in attempts:
        statuses[attempt.status] = statuses.get(attempt.status, 0) + 1
    report = {
        "agents": agents, "tasks_per_agent": per_agent,
        "effects_entered_before_kill": entered,
        "attempts": len(attempts), "statuses_after_reopen": statuses,
        "audit_events": len(kernel.audit.events),
        "audit_chain_valid": kernel.audit.verify(),
        "duplicate_effects": (
            entered - len(set(effects.read_text().splitlines()))
            if effects.exists() else None),
        "child_stderr_tail": (
            (work / "child.err").read_text(
                encoding="utf-8", errors="replace")[-500:]
            if entered < target else ""),
        "note_ar": "المنقطع unknown_outcome ولا يُعاد دون مصالحة؛ "
                   "الآثار بعدّاد خارجي",
    }
    print(json.dumps(report, ensure_ascii=False))
    ok = (entered >= target
          and statuses.get("unknown_outcome", 0) == target
          and report["duplicate_effects"] == 0
          and report["audit_chain_valid"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
