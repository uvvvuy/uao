"""Reproducible local bench (P11): repeat the reference benchmark.

``run_bench(runs=N)`` executes the existing reference benchmark N times and
reports, per metric, the median and the range (min/max/span) across runs
plus an environment fingerprint (CPU count, Python, platform, load average
at start/end).  A single number without variance or environment is not a
measurement; this wrapper exists so STATUS numbers can cite median+range
next to the machine that produced them.

Local only, standard library only; inherits every limitation of
``uao.benchmark`` (no scale proof, no S0-013 closure, no monetary cost).
"""

from __future__ import annotations

import os
import platform
import statistics
import sys
from datetime import datetime, timezone
from typing import Any

from .benchmark import run_benchmark
from .errors import ValidationError

MAX_RUNS = 20
DEFAULT_RUNS = 5
DEFAULT_BENCH_ITERATIONS = 5


def _loadavg() -> list[float] | None:
    try:
        return [round(value, 3) for value in os.getloadavg()]
    except (AttributeError, OSError):
        return None


def environment_fingerprint() -> dict[str, Any]:
    return {
        "cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "executable": os.path.basename(sys.executable),
        "loadavg": _loadavg(),
    }


def _summarise(values: list[float]) -> dict[str, float]:
    return {
        "median": round(statistics.median(values), 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
        "range": round(max(values) - min(values), 4),
        "values": [round(value, 4) for value in values],
    }


def run_bench(
    runs: int = DEFAULT_RUNS,
    *,
    iterations: int = DEFAULT_BENCH_ITERATIONS,
) -> dict[str, Any]:
    """Run the reference benchmark ``runs`` times; median+range per metric."""
    if isinstance(runs, bool) or not isinstance(runs, int) or not 1 <= runs <= MAX_RUNS:
        raise ValidationError(f"runs must be an integer in 1..{MAX_RUNS}")
    environment = environment_fingerprint()
    reports = [run_benchmark(iterations) for _ in range(runs)]
    task_ids = list(reports[0]["tasks"])
    return {
        "schema_version": 1,
        "kind": "uao_bench_repeated",
        "ok": all(report.get("ok") is True for report in reports),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config": {"runs": runs, "iterations_per_run": iterations,
                   "task_ids": task_ids},
        "environment": environment,
        "loadavg_at_end": _loadavg(),
        "metrics": {
            "wall_duration_ms": _summarise(
                [r["totals"]["wall_duration_ms"] for r in reports]),
            "setup_duration_ms": _summarise(
                [r["setup"]["duration_ms"] for r in reports]),
            "success_rate": _summarise(
                [r["totals"]["success_rate"] for r in reports]),
        },
        "tasks_p50_ms": {
            task_id: _summarise(
                [r["tasks"][task_id]["duration_ms"]["p50"] for r in reports])
            for task_id in task_ids
        },
        "limitations_ar": [
            "قياس محلي على هذا الجهاز فقط؛ الوسيط والمدى يصفان التباين هنا لا أداءً عامًا.",
            "لا يثبت حجمًا ولا يغلق S0-013 ولا يقيس تكلفة مالية (حدود benchmark نفسها).",
        ],
    }
