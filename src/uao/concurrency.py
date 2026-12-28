"""Independent concurrency measurement (owner scale directive).

The probe wraps handlers from outside the gateway and samples
every 10ms: active tasks, in-flight calls, actual overlapping
handler execution, RSS, open files, threads and processes.
Every concurrency number claimed for the scale stages comes
from this probe, never from the orchestrator counter alone.
Definitions are the directive's: "concurrent" means actual
overlapping handler execution, reported as peak plus the
plateau duration at that peak.
"""

from __future__ import annotations

import os
import platform
import resource
import sys
import threading
import time
from typing import Any, Callable


def environment_spec() -> dict[str, Any]:
    def limit(name: str) -> int | None:
        try:
            import resource as _r
            return int(_r.getrlimit(getattr(_r, name))[0])
        except Exception:
            return None

    mem_total_kb = None
    try:
        for line in open("/proc/meminfo", encoding="utf-8"):
            if line.startswith("MemTotal:"):
                mem_total_kb = int(line.split()[1])
                break
    except OSError:  # silent-ok: meminfo unreadable -> None in spec
        pass
    return {
        "cpu_count": os.cpu_count(),
        "memory_total_kb": mem_total_kb,
        "ulimit_nofile": limit("RLIMIT_NOFILE"),
        "ulimit_nproc": limit("RLIMIT_NPROC"),
        "python": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "os": platform.platform(),
        "nodes": 1,
    }


def _rss_kb() -> int:
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def _open_files() -> int | None:
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return None


class ConcurrencyProbe:
    """External overlap counter + 10ms sampler."""

    def __init__(self, sample_seconds: float = 0.010) -> None:
        self.sample_seconds = sample_seconds
        self._lock = threading.Lock()
        self.active_tasks = 0
        self.in_flight = 0
        self.overlapping = 0
        self.peak_overlapping = 0
        self.peak_in_flight = 0
        self.peak_active_tasks = 0
        self.effects = 0
        self.samples: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._sampler: threading.Thread | None = None
        self._started = 0.0

    # -- counters (called from handler wrappers) -------------------
    def task_started(self) -> None:
        with self._lock:
            self.active_tasks += 1
            self.peak_active_tasks = max(
                self.peak_active_tasks, self.active_tasks)

    def task_finished(self) -> None:
        with self._lock:
            self.active_tasks -= 1

    def call_started(self) -> None:
        with self._lock:
            self.in_flight += 1
            self.peak_in_flight = max(self.peak_in_flight, self.in_flight)

    def call_finished(self) -> None:
        with self._lock:
            self.in_flight -= 1

    def handler_entered(self) -> None:
        with self._lock:
            self.overlapping += 1
            self.effects += 1
            self.peak_overlapping = max(
                self.peak_overlapping, self.overlapping)

    def handler_exited(self) -> None:
        with self._lock:
            self.overlapping -= 1

    def wrap_sync(self, handler: Callable[..., Any]) -> Callable[..., Any]:
        def wrapped(arguments: dict[str, Any]) -> Any:
            self.handler_entered()
            try:
                return handler(arguments)
            finally:
                self.handler_exited()
        return wrapped

    def wrap_async(self, handler: Callable[..., Any]) -> Callable[..., Any]:
        async def wrapped(arguments: dict[str, Any]) -> Any:
            self.handler_entered()
            try:
                return await handler(arguments)
            finally:
                self.handler_exited()
        return wrapped

    # -- sampling ---------------------------------------------------
    def start(self) -> None:
        self._started = time.perf_counter()
        self._sampler = threading.Thread(
            target=self._sample_loop, daemon=True,
            name="concurrency-probe")
        self._sampler.start()

    def _sample_loop(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                snap = (self.active_tasks, self.in_flight,
                        self.overlapping)
            self.samples.append({
                "t": round(time.perf_counter() - self._started, 3),
                "active_tasks": snap[0],
                "in_flight": snap[1],
                "overlapping": snap[2],
                "rss_kb": _rss_kb(),
                "open_files": _open_files(),
                "threads": threading.active_count(),
                "processes": 1,
            })
            self._stop.wait(self.sample_seconds)

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._sampler is not None:
            self._sampler.join(timeout=5)
        return self.report()

    def plateau_seconds(self, threshold: int | None = None) -> float:
        """Longest run of samples at/above threshold overlap."""
        level = self.peak_overlapping if threshold is None else threshold
        best = run = 0.0
        previous_t: float | None = None
        for sample in self.samples:
            if sample["overlapping"] >= level:
                if previous_t is not None:
                    run += sample["t"] - previous_t
                best = max(best, run)
            else:
                run = 0.0
            previous_t = sample["t"]
        return round(best, 3)

    def report(self) -> dict[str, Any]:
        return {
            "peak_overlapping": self.peak_overlapping,
            "peak_in_flight": self.peak_in_flight,
            "peak_active_tasks": self.peak_active_tasks,
            "plateau_seconds_at_peak": self.plateau_seconds(),
            "plateau_seconds_at_99pct_peak": self.plateau_seconds(
                int(self.peak_overlapping * 0.99)),
            "effects": self.effects,
            "samples": len(self.samples),
            "peak_rss_kb": max(
                (s["rss_kb"] for s in self.samples), default=_rss_kb()),
            "peak_open_files": max(
                (s["open_files"] or 0 for s in self.samples), default=0),
            "peak_threads": max(
                (s["threads"] for s in self.samples), default=0),
            "environment": environment_spec(),
        }
