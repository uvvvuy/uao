"""Multi-process workers on one host: durable queue, leases, fencing.

The queue is its own SQLite database (WAL) so several worker *processes*
on the same host can claim jobs concurrently while the UAO state store
keeps its single-writer guarantee.  Every claim takes a lease with a
heartbeat and a monotonically increasing fencing token; only the current
fencing token may heartbeat, record an effect, or complete the job, so a
stale worker that wakes up after losing its lease cannot overwrite the
recovery worker's result.  Effects are recorded once per idempotency key.

This is deliberately *not* distributed execution: one host, one queue
file, no cross-machine consensus.  Plan jobs still execute through the
orchestrator and tool gateway inside the worker process.
"""

from __future__ import annotations

import json
import math
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .canonical import canonical_json, digest, redact, scrub_text, strict_json_loads
from .errors import UAOError


class QueueError(UAOError):
    """Queue operation refused (unknown job, bad state, ...)."""


class FencingError(QueueError):
    """A stale worker tried to act after losing its lease."""



def _checked_lease(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0.05 <= float(value) <= 3600:
        raise QueueError("lease_seconds must be finite and between 0.05 and 3600")
    return float(value)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    lease_owner TEXT,
    lease_expires_at REAL,
    heartbeat_at REAL,
    fencing_token INTEGER NOT NULL DEFAULT 0,
    result_json TEXT,
    error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS effects (
    idempotency_key TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jobs_claim ON jobs(status, lease_expires_at, created_at);
"""


@dataclass
class Job:
    id: str
    kind: str
    payload: dict[str, Any]
    idempotency_key: str
    status: str
    attempts: int
    max_attempts: int
    lease_owner: str | None
    lease_expires_at: float | None
    heartbeat_at: float | None
    fencing_token: int
    result: dict[str, Any] | None
    error: str | None
    created_at: float
    updated_at: float

    def to_record(self) -> dict[str, Any]:
        return redact(
            {
                "id": self.id,
                "kind": self.kind,
                "payload": self.payload,
                "idempotency_key": self.idempotency_key,
                "status": self.status,
                "attempts": self.attempts,
                "max_attempts": self.max_attempts,
                "lease_owner": self.lease_owner,
                "lease_expires_at": self.lease_expires_at,
                "heartbeat_at": self.heartbeat_at,
                # Not a secret; named to avoid generic secret redaction.
                "fencing_generation": self.fencing_token,
                "result": self.result,
                "error": self.error,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
            }
        )


def _row_job(row: sqlite3.Row) -> Job:
    return Job(
        id=row["id"],
        kind=row["kind"],
        payload=strict_json_loads(row["payload_json"]),
        idempotency_key=row["idempotency_key"],
        status=row["status"],
        attempts=int(row["attempts"]),
        max_attempts=int(row["max_attempts"]),
        lease_owner=row["lease_owner"],
        lease_expires_at=row["lease_expires_at"],
        heartbeat_at=row["heartbeat_at"],
        fencing_token=int(row["fencing_token"]),
        result=strict_json_loads(row["result_json"]) if row["result_json"] else None,
        error=row["error"],
        created_at=float(row["created_at"]),
        updated_at=float(row["updated_at"]),
    )


class JobQueue:
    """Durable single-host queue safe for concurrent worker processes."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        parent_existed = self.path.parent.exists()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not parent_existed:
            try: os.chmod(self.path.parent, 0o700)
            except OSError: pass  # silent-ok: best-effort permission tightening; mode is re-checked at open/use
        # Pre-create DB/WAL/SHM owner-only so SQLite never creates them
        # with a permissive umask on first write.
        for suffix in ("", "-wal", "-shm"):
            target = Path(str(self.path) + suffix)
            fd = os.open(target, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
            try: os.chmod(target, 0o600)
            except OSError: pass  # silent-ok: best-effort permission tightening; mode is re-checked at open/use
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path), timeout=10.0, isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.execute("PRAGMA busy_timeout = 10000")
        with self._lock:
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    self._conn.execute(statement)
        for suffix in ("", "-wal", "-shm"):
            try: os.chmod(Path(str(self.path) + suffix), 0o600)
            except OSError: pass  # silent-ok: best-effort permission tightening; mode is re-checked at open/use

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "JobQueue":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- enqueue ---------------------------------------------------------
    def enqueue(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str,
        max_attempts: int = 3,
    ) -> Job:
        if not kind.strip() or not idempotency_key.strip():
            raise QueueError("job kind and idempotency_key are required")
        if isinstance(max_attempts, bool) or not 1 <= max_attempts <= 20:
            raise QueueError("max_attempts must be between 1 and 20")
        if len(kind) > 200 or len(idempotency_key) > 500 or not isinstance(payload, dict):
            raise QueueError("invalid job kind/idempotency_key/payload")
        clean_payload = redact(payload)
        if len(canonical_json(clean_payload).encode()) > 1_000_000:
            raise QueueError("job payload too large")
        payload_digest = digest({"kind": kind, "payload": clean_payload, "max_attempts": max_attempts})
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if row is not None:
                    existing_digest = digest({
                        "kind": row["kind"],
                        "payload": strict_json_loads(row["payload_json"]),
                        "max_attempts": int(row["max_attempts"]),
                    })
                    if existing_digest != payload_digest:
                        raise QueueError("idempotency_key reused with a different job")
                    self._conn.execute("COMMIT")
                    return _row_job(row)
                job_id = f"job-{uuid.uuid4().hex[:16]}"
                self._conn.execute(
                    "INSERT INTO jobs(id, kind, payload_json, idempotency_key,"
                    " status, max_attempts, created_at, updated_at)"
                    " VALUES(?, ?, ?, ?, 'queued', ?, ?, ?)",
                    (
                        job_id, kind,
                        json.dumps(clean_payload, ensure_ascii=False),
                        idempotency_key, max_attempts, now, now,
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE id = ?", (job_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_job(row)
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM jobs WHERE id = ?", (job_id,)
            ).fetchone()
        return _row_job(row) if row else None

    def list_jobs(self, *, status: str | None = None, limit: int = 100) -> list[Job]:
        limit = max(1, min(limit, 500))
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM jobs WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [_row_job(row) for row in rows]

    # -- claim / lease -----------------------------------------------------
    def claim(
        self,
        worker_id: str,
        *,
        lease_seconds: float = 30.0,
        kinds: frozenset[str] | None = None,
    ) -> Job | None:
        lease_seconds = _checked_lease(lease_seconds)
        if not worker_id or len(worker_id) > 200:
            raise QueueError("worker_id is required")
        if kinds is not None and (not kinds or len(kinds) > 100 or any(not k or len(k) > 200 for k in kinds)):
            raise QueueError("invalid claim kinds")
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                # Expired jobs that exhausted attempts fail closed.
                self._conn.execute(
                    "UPDATE jobs SET status='failed',"
                    " error='lease expired and attempts exhausted', updated_at=?"
                    " WHERE status='running' AND lease_expires_at < ?"
                    " AND attempts >= max_attempts",
                    (now, now),
                )
                kind_clause = ""
                params: list[Any] = [now]
                if kinds is not None:
                    placeholders = ",".join("?" for _ in kinds)
                    kind_clause = f" AND kind IN ({placeholders})"
                    params.extend(sorted(kinds))
                # Filter kinds/attempts in SQL: a head of 50 jobs of other
                # kinds must not starve a claimable job behind them.
                chosen = self._conn.execute(
                    "SELECT * FROM jobs WHERE (status='queued'"
                    " OR (status='running' AND lease_expires_at < ?))"
                    " AND attempts < max_attempts" + kind_clause +
                    " ORDER BY created_at ASC LIMIT 1", params,
                ).fetchone()
                if chosen is None:
                    self._conn.execute("COMMIT")
                    return None
                self._conn.execute(
                    "UPDATE jobs SET status='running', attempts=attempts+1,"
                    " lease_owner=?, lease_expires_at=?, heartbeat_at=?,"
                    " fencing_token=fencing_token+1, updated_at=?"
                    " WHERE id=?",
                    (worker_id, now + lease_seconds, now, now, chosen["id"]),
                )
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE id = ?", (chosen["id"],)
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_job(row)
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def _check_fencing(self, job_id: str, worker_id: str, fencing_token: int) -> sqlite3.Row:
        row = self._conn.execute(
            "SELECT * FROM jobs WHERE id = ?", (job_id,)
        ).fetchone()
        if row is None:
            raise QueueError(f"unknown job: {job_id}")
        if (
            row["status"] != "running"
            or row["lease_owner"] != worker_id
            or int(row["fencing_token"]) != fencing_token
            or row["lease_expires_at"] is None
            or float(row["lease_expires_at"]) <= time.time()
        ):
            raise FencingError(
                f"stale worker {worker_id} fenced out of job {job_id} "
                f"(token {fencing_token} != {row['fencing_token']}, "
                f"status {row['status']})"
            )
        return row

    def heartbeat(
        self, job_id: str, *, worker_id: str, fencing_token: int,
        lease_seconds: float = 30.0,
    ) -> Job:
        lease_seconds = _checked_lease(lease_seconds)
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._check_fencing(job_id, worker_id, fencing_token)
                self._conn.execute(
                    "UPDATE jobs SET heartbeat_at=?, lease_expires_at=?, updated_at=?"
                    " WHERE id=?",
                    (now, now + lease_seconds, now, job_id),
                )
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE id = ?", (job_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_job(row)
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def record_effect(
        self,
        idempotency_key: str,
        *,
        job_id: str,
        worker_id: str,
        fencing_token: int,
        payload: dict[str, Any] | None = None,
    ) -> bool:
        """Record an effect once. Returns True only for the first writer."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                job = self._check_fencing(job_id, worker_id, fencing_token)
                if not idempotency_key or len(idempotency_key) > 1000:
                    raise QueueError("effect idempotency_key is required")
                existing = self._conn.execute(
                    "SELECT job_id FROM effects WHERE idempotency_key=?",
                    (idempotency_key,),
                ).fetchone()
                if existing is not None and existing["job_id"] != job_id:
                    raise QueueError("effect key is bound to a different job")
                _ = job
                cursor = self._conn.execute(
                    "INSERT OR IGNORE INTO effects(idempotency_key, job_id,"
                    " fencing_token, payload_json, created_at) VALUES(?, ?, ?, ?, ?)",
                    (
                        idempotency_key, job_id, fencing_token,
                        json.dumps(redact(payload or {}), ensure_ascii=False),
                        time.time(),
                    ),
                )
                created = cursor.rowcount == 1
                self._conn.execute("COMMIT")
                return created
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def effect_count(self, idempotency_key: str | None = None) -> int:
        with self._lock:
            if idempotency_key:
                row = self._conn.execute(
                    "SELECT COUNT(*) FROM effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
            else:
                row = self._conn.execute("SELECT COUNT(*) FROM effects").fetchone()
        return int(row[0])

    def complete(
        self, job_id: str, *, worker_id: str, fencing_token: int,
        result: dict[str, Any],
    ) -> Job:
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._check_fencing(job_id, worker_id, fencing_token)
                self._conn.execute(
                    "UPDATE jobs SET status='succeeded', result_json=?, error=NULL,"
                    " lease_owner=NULL, lease_expires_at=NULL, updated_at=?"
                    " WHERE id=?",
                    (json.dumps(redact(result), ensure_ascii=False), now, job_id),
                )
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE id = ?", (job_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_job(row)
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def fail(
        self, job_id: str, *, worker_id: str, fencing_token: int, error: str,
        retryable: bool = True,
    ) -> Job:
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._check_fencing(job_id, worker_id, fencing_token)
                exhausted = int(row["attempts"]) >= int(row["max_attempts"])
                status = "failed" if (exhausted or not retryable) else "queued"
                self._conn.execute(
                    "UPDATE jobs SET status=?, error=?, lease_owner=NULL,"
                    " lease_expires_at=NULL, updated_at=? WHERE id=?",
                    (status, scrub_text(str(error))[:1000], now, job_id),
                )
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE id = ?", (job_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_job(row)
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def cancel(self, job_id: str) -> Job:
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE id = ?", (job_id,)
                ).fetchone()
                if row is None:
                    raise QueueError(f"unknown job: {job_id}")
                if row["status"] in {"succeeded", "failed", "cancelled"}:
                    self._conn.execute("COMMIT")
                    return _row_job(row)
                # Bumping the fencing token fences out any running worker.
                self._conn.execute(
                    "UPDATE jobs SET status='cancelled', fencing_token=fencing_token+1,"
                    " lease_owner=NULL, lease_expires_at=NULL, updated_at=? WHERE id=?",
                    (now, job_id),
                )
                row = self._conn.execute(
                    "SELECT * FROM jobs WHERE id = ?", (job_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_job(row)
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def stats(self) -> dict[str, Any]:
        with self._lock:
            by_status = {
                row[0]: int(row[1])
                for row in self._conn.execute(
                    "SELECT status, COUNT(*) FROM jobs GROUP BY status"
                ).fetchall()
            }
            effects = int(self._conn.execute("SELECT COUNT(*) FROM effects").fetchone()[0])
        return {
            "queue_path": str(self.path),
            "jobs_by_status": by_status,
            "jobs_total": sum(by_status.values()),
            "effects_recorded": effects,
            "scope_ar": "طابور مضيف واحد متعدد العمليات؛ ليس توزيعًا عبر أجهزة",
        }


@dataclass
class JobContext:
    queue: JobQueue
    job: Job
    worker_id: str

    @property
    def fencing_token(self) -> int:
        return self.job.fencing_token

    def heartbeat(self, lease_seconds: float = 30.0) -> None:
        self.queue.heartbeat(
            self.job.id, worker_id=self.worker_id,
            fencing_token=self.fencing_token, lease_seconds=lease_seconds,
        )

    def record_effect(
        self, idempotency_key: str, payload: dict[str, Any] | None = None
    ) -> bool:
        return self.queue.record_effect(
            idempotency_key, job_id=self.job.id, worker_id=self.worker_id,
            fencing_token=self.fencing_token, payload=payload,
        )


Handler = Callable[[dict[str, Any], JobContext], dict[str, Any]]


def plan_run_handler(payload: dict[str, Any], ctx: JobContext) -> dict[str, Any]:
    """Run a persisted plan as a kernel client (Q5).

    Connects to the kernel subprocess owning the state (launched by
    the service) or launches one; handlers stay in the kernel
    process.  UAO_IN_PROCESS_KERNEL=1 is the warned dev fallback.
    """
    state_path = payload.get("state_path")
    plan_id = str(payload.get("plan_id", ""))
    if not plan_id:
        raise QueueError("plan_run job requires plan_id")
    if not state_path:
        raise QueueError("plan_run job requires state_path")
    from .kernel.client import (
        connect_or_launch_kernel, in_process_kernel_requested)
    if in_process_kernel_requested():
        from .scenarios import build_universal_system
        system = build_universal_system(state_path, mode="service")
        try:
            status = system.orchestrator.run(plan_id)
            return {
                "plan_id": plan_id,
                "plan_status": status["status"],
                "tasks": [{"task_id": t["task_id"], "status": t["status"]}
                          for t in status["tasks"]],
                "audit_chain_valid": system.audit.verify(),
                "kernel_mode": "in_process (dev)",
            }
        finally:
            system.close()
    from .orchestrator import client_orchestrator
    # T1: each worker is its own enrolled runtime principal; the
    # actor must be bound to it by an owner envelope.
    kernel_process = connect_or_launch_kernel(
        state_path, profile="universal-service",
        principal_id=f"runtime:worker-{ctx.worker_id}",
        kernel_key_file=payload.get("kernel_key_file")
        or os.environ.get("UAO_KERNEL_KEY_FILE") or None)
    try:
        owner_client = None
        owner = None
        owner_key = None
        owner_id = payload.get("owner_principal_id") or \
            os.environ.get("UAO_OWNER_PRINCIPAL")
        owner_key_file = payload.get("owner_key_file") or \
            os.environ.get("UAO_OWNER_KEY_FILE")
        # Round 5 P4 (W1): an owner key in this automated worker
        # process is a declared delegation or the job refuses;
        # UAO_OWNER_KEY_FILE alone never delegates silently.  The
        # preferred path is a pre-signed plan approval document.
        delegated = bool(payload.get("owner_key_delegation")) or \
            os.environ.get("UAO_OWNER_KEY_DELEGATION", "").strip() \
            in {"1", "true", "yes"}
        if owner_key_file and not delegated:
            raise QueueError(
                "W1: owner key file in an automated worker "
                "process without declared delegation is refused; "
                "pass --owner-key-delegation to declare it, or "
                "run from a pre-signed plan approval document")
        if owner_id and owner_key_file and delegated:
            kernel_process.client.call("audit_note", {
                "event_type": "external.owner_key_delegation",
                "subject": str(owner_id),
                "payload": {
                    "process": "worker",
                    "warning_ar": (
                        "مفتاح المالك داخل عملية آلية؛ كل ما "
                        "تصدره هذه العملية يعادل توقيع المالك")}})
        if owner_id and owner_key_file:
            from .kernel.client import KernelClient
            from .models import Identity as _Identity
            from .vault import key_file_bytes
            owner_key = key_file_bytes(
                Path(owner_key_file).read_bytes())
            owner = _Identity(
                id=str(owner_id),
                kind=str(payload.get("owner_kind") or "human"))
            owner_client = KernelClient(
                socket_path=kernel_process.client.socket_path,
                principal_id=owner.id, principal_kind=owner.kind,
                key_bytes=owner_key)
        plan_approval = None
        approval_file = payload.get("plan_approval_file") or \
            os.environ.get("UAO_PLAN_APPROVAL_FILE")
        if approval_file:
            import json as _json
            plan_approval = strict_json_loads(
                Path(approval_file).read_text(encoding="utf-8"))
        orchestrator = client_orchestrator(
            kernel_process.client, simulated=False,
            owner_client=owner_client, owner=owner,
            owner_key_bytes=owner_key,
            plan_approval=plan_approval)
        status = orchestrator.run(plan_id)
        return {
            "plan_id": plan_id,
            "plan_status": status["status"],
            "tasks": [{"task_id": t["task_id"], "status": t["status"]}
                      for t in status["tasks"]],
            "audit_chain_valid": kernel_process.client.status()[
                "audit_chain_valid"],
            "kernel_mode": "process",
        }
    finally:
        kernel_process.close()


def effect_once_handler(payload: dict[str, Any], ctx: JobContext) -> dict[str, Any]:
    """Reference idempotent effect: record once, then optionally sleep.

    Used to prove kill/recovery: the effect row is committed before the
    sleep, so a recovery worker observes it and does not repeat it.
    """
    # The queue binds this key to ctx.job and refuses its use by any
    # other job; the label alone never grants cross-job suppression.
    key = str(payload.get("effect_key") or ctx.job.idempotency_key)
    created = ctx.record_effect(key, {"value": payload.get("value")})
    sleep_seconds = float(payload.get("sleep_seconds", 0))
    if not math.isfinite(sleep_seconds) or sleep_seconds < 0:
        raise QueueError("sleep_seconds out of range")
    if sleep_seconds > 0:
        time.sleep(min(sleep_seconds, 120.0))
    return {"effect_created": created, "effect_key": key, "value": payload.get("value")}


def echo_handler(payload: dict[str, Any], ctx: JobContext) -> dict[str, Any]:
    return {"echo": redact(payload)}


DEFAULT_HANDLERS: dict[str, Handler] = {
    "plan_run": plan_run_handler,
    "effect_once": effect_once_handler,
    "echo": echo_handler,
}


class Worker:
    """One worker process loop: claim -> heartbeat -> execute -> complete."""

    def __init__(
        self,
        queue: JobQueue,
        *,
        worker_id: str | None = None,
        handlers: dict[str, Handler] | None = None,
        lease_seconds: float = 30.0,
    ) -> None:
        self.queue = queue
        self.worker_id = worker_id or f"worker-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.handlers = dict(DEFAULT_HANDLERS)
        if handlers:
            self.handlers.update(handlers)
        self.lease_seconds = _checked_lease(lease_seconds)

    def run_once(self) -> Job | None:
        job = self.queue.claim(
            self.worker_id,
            lease_seconds=self.lease_seconds,
            kinds=frozenset(self.handlers),
        )
        if job is None:
            return None
        ctx = JobContext(queue=self.queue, job=job, worker_id=self.worker_id)
        stop = threading.Event()

        def beat() -> None:
            interval = max(0.05, self.lease_seconds / 3)
            while not stop.wait(interval):
                try:
                    ctx.heartbeat(self.lease_seconds)
                except Exception:
                    return  # fenced out; completion will be refused too

        thread = threading.Thread(target=beat, daemon=True)
        thread.start()
        try:
            result = self.handlers[job.kind](dict(job.payload), ctx)
        except Exception as exc:  # handler failure -> retry or fail closed
            stop.set()
            thread.join(timeout=2)
            try:
                return self.queue.fail(
                    job.id, worker_id=self.worker_id,
                    fencing_token=job.fencing_token,
                    error=f"{type(exc).__name__}: {exc}",
                )
            except FencingError:
                return self.queue.get(job.id)
        stop.set()
        thread.join(timeout=2)
        try:
            return self.queue.complete(
                job.id, worker_id=self.worker_id,
                fencing_token=job.fencing_token, result=dict(result),
            )
        except FencingError:
            return self.queue.get(job.id)

    def serve(
        self,
        *,
        max_jobs: int | None = None,
        poll_seconds: float = 0.25,
        idle_timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        if max_jobs is not None and not 0 <= max_jobs <= 1_000_000:
            raise QueueError("max_jobs out of range")
        if not math.isfinite(poll_seconds) or not 0.01 <= poll_seconds <= 60:
            raise QueueError("poll_seconds out of range")
        if idle_timeout_seconds is not None and (not math.isfinite(idle_timeout_seconds) or not 0 <= idle_timeout_seconds <= 86400):
            raise QueueError("idle_timeout_seconds out of range")
        done = 0
        succeeded = 0
        failed = 0
        idle_since = time.time()
        while max_jobs is None or done < max_jobs:
            job = self.run_once()
            if job is None:
                if idle_timeout_seconds is not None and (
                    time.time() - idle_since >= idle_timeout_seconds
                ):
                    break
                time.sleep(poll_seconds)
                continue
            idle_since = time.time()
            done += 1
            if job.status == "succeeded":
                succeeded += 1
            elif job.status == "failed":
                failed += 1
        return {
            "worker_id": self.worker_id,
            "jobs_processed": done,
            "succeeded": succeeded,
            "failed": failed,
            "queue": self.queue.stats(),
        }
