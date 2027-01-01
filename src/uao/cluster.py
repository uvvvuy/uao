"""Multi-node distribution protocol, testable on one host.

A coordinator owns the cluster state (nodes, partitions, tasks,
leases, quotas, effects, audit) in its own SQLite WAL database.
Remote workers are separate processes — on this host for testing,
potentially on other machines later — that register with a
pre-provisioned signed identity, heartbeat, claim tasks under a
lease + fencing token + partition epoch, execute them through their
*local* tool gateway (never around it), record effects once per
idempotency key, and submit signed results with evidence.

Safety rules enforced here, fail-closed:

- Node and operator identities are pre-provisioned HMAC keys; every
  request is signed (method/path/timestamp/nonce/body digest) with a
  single-use nonce and a freshness window.  Unknown nodes, wrong
  keys, replays, and stale timestamps are refused.
- State is sharded by ``(tenant_id, deployment_id)`` into partitions
  with exactly one owner node at a time (rendezvous hashing among
  live nodes).  Only the owner claims a partition's tasks.
- A dead node's partitions are reassigned with a higher epoch; a
  stale node's results (old fencing token or old epoch) are refused,
  so a partitioned or revived node cannot overwrite recovery work.
- An isolated partition (simulated network partition) refuses all
  writes — submit/claim/effect/result — until healed; healing bumps
  the epoch, requeues leased work, reconciles recorded effects, and
  reports exactly what happened.  No split-brain writes.
- Provider quotas (money in micro-units, calls, seconds) per
  tenant/provider/capability are reserved atomically at claim time
  and settled on result; work that would exceed a quota is not
  leased.  Prices are operator-configured; no real provider keys.
- Effects are recorded once per idempotency key before the result;
  a node killed after the effect but before the result reconciles
  from the recorded effect instead of re-executing.

Honest scope: this is a *protocol* proven with separate processes
and ports on one host.  It is not distributed production: the
coordinator is a single writer, there is no consensus, no
cross-machine deployment, no KMS/HSM/IdP, and no real provider.
"""

from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import math
import os
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from .canonical import (
    strict_json_loads,
    canonical_json, digest, human_phrase_key, redact, scrub_text,
    scrub_value, weak_key_marker,
)
from .errors import AuthorizationError, BudgetExceeded, UAOError, ValidationError

PROTOCOL_VERSION = "uao-cluster/1"
OPERATOR_ID = "operator"
# Audit L-01 on 0.10.11: cluster keys floor rises 16 -> 24 bytes
# (1111222233334444 was accepted at 16).  Declared break: rotate
# shorter operator/node keys; no grandfather path.
MIN_CLUSTER_KEY_BYTES = 24

def _refuse_placeholder_key(what: str, key: bytes) -> None:
    """F-03 class: public sample/placeholder keys never authenticate.

    Normalised matching (separators/case/repetition) via the one
    shared list in canonical.weak_key_marker.
    """
    if weak_key_marker(key) is not None or human_phrase_key(key):
        raise ValidationError(
            f"{what} key is a placeholder/sample or human-phrase "
            "value; generate a long random key (shipped example "
            "values are public, and a phrase built from "
            "names/words/a year is guessable however long)")


_MAX_BODY = 1_000_000
_TS_WINDOW = 300



def _scope_key(parts: list[str]) -> str:
    """Unambiguous scope encoding (JSON array, never '|' joining)."""
    return "v2:" + canonical_json(parts)

def _effect_scope(tenant: str, deployment: str, key: str) -> str:
    return _scope_key(["effect", tenant, deployment, key])

def _finite_range(value: float, low: float, high: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not low <= float(value) <= high:
        raise ValidationError(f"{label} out of range")
    return float(value)

class ClusterError(UAOError):
    """Cluster operation refused; ``code`` is machine-readable."""

    def __init__(self, message: str, *, code: str = "cluster_error") -> None:
        super().__init__(message)
        self.code = code


class ClusterAuthError(ClusterError, AuthorizationError):
    def __init__(self, message: str, *, code: str = "unauthorized") -> None:
        ClusterError.__init__(self, message, code=code)


class QuotaExceeded(ClusterError, BudgetExceeded):
    def __init__(self, message: str) -> None:
        ClusterError.__init__(self, message, code="quota_exceeded")


def sign_cluster_request(
    key: bytes, *, method: str, path: str, timestamp: str, nonce: str, body: bytes
) -> str:
    body_digest = hashlib.sha256(body).hexdigest()
    message = canonical_json([method, path, timestamp, nonce, body_digest]).encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def cluster_headers(
    principal: str, key: bytes, *, method: str, path: str, body: bytes = b""
) -> dict[str, str]:
    timestamp = str(int(time.time()))
    nonce = uuid.uuid4().hex
    return {
        "X-UAO-Principal": principal,
        "X-UAO-Timestamp": timestamp,
        "X-UAO-Nonce": nonce,
        "X-UAO-Signature": sign_cluster_request(
            key, method=method, path=path, timestamp=timestamp,
            nonce=nonce, body=body,
        ),
        "Content-Type": "application/json",
    }


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, int(round(pct / 100 * len(ordered))) - 1))
    return ordered[rank]


_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    capabilities_json TEXT NOT NULL,
    resources_json TEXT NOT NULL,
    version TEXT NOT NULL,
    status TEXT NOT NULL,
    registered_at REAL NOT NULL,
    last_heartbeat REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS partitions (
    partition_id INTEGER PRIMARY KEY,
    owner_node TEXT,
    epoch INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'active',
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    partition_id INTEGER NOT NULL,
    capability TEXT NOT NULL,
    operation TEXT NOT NULL,
    provider TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL,
    node_id TEXT,
    lease_expires_at REAL,
    fencing INTEGER NOT NULL DEFAULT 0,
    epoch INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    est_cost_micro INTEGER NOT NULL DEFAULT 0,
    est_calls INTEGER NOT NULL DEFAULT 1,
    est_seconds_milli INTEGER NOT NULL DEFAULT 0,
    reserved_cost_micro INTEGER NOT NULL DEFAULT 0,
    reserved_calls INTEGER NOT NULL DEFAULT 0,
    reserved_seconds_milli INTEGER NOT NULL DEFAULT 0,
    quota_scopes_json TEXT NOT NULL DEFAULT '[]',
    result_json TEXT,
    evidence_json TEXT,
    error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(tenant_id, deployment_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_cluster_claim
    ON tasks(status, partition_id, created_at);
CREATE TABLE IF NOT EXISTS effects (
    idempotency_scope TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    fencing INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    result_digest TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS quotas (
    scope TEXT PRIMARY KEY,
    max_cost_micro INTEGER,
    max_calls INTEGER,
    max_seconds_milli INTEGER
);
CREATE TABLE IF NOT EXISTS usage (
    scope TEXT PRIMARY KEY,
    used_cost_micro INTEGER NOT NULL DEFAULT 0,
    used_calls INTEGER NOT NULL DEFAULT 0,
    used_seconds_milli INTEGER NOT NULL DEFAULT 0,
    reserved_cost_micro INTEGER NOT NULL DEFAULT 0,
    reserved_calls INTEGER NOT NULL DEFAULT 0,
    reserved_seconds_milli INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS prices (
    provider TEXT NOT NULL,
    capability TEXT NOT NULL,
    cost_micro_per_call INTEGER NOT NULL,
    cost_micro_per_second INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(provider, capability)
);
CREATE TABLE IF NOT EXISTS nonces (
    principal TEXT NOT NULL,
    nonce TEXT NOT NULL,
    seen_at REAL NOT NULL,
    PRIMARY KEY(principal, nonce)
);
CREATE TABLE IF NOT EXISTS cluster_audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    event TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
"""


@dataclass
class ClusterCoordinator:
    """Single-writer coordinator for the multi-node protocol."""

    path: str | Path
    node_keys: dict[str, bytes] = field(default_factory=dict)
    operator_key: bytes = b""
    num_partitions: int = 6
    heartbeat_ttl_seconds: float = 10.0
    lease_seconds: float = 15.0

    def __post_init__(self) -> None:
        _refuse_placeholder_key("cluster operator", self.operator_key)
        if not self.operator_key or len(self.operator_key) < MIN_CLUSTER_KEY_BYTES:
            raise ValidationError(
                f"cluster operator key must be at least "
                f"{MIN_CLUSTER_KEY_BYTES} bytes")
        seen_keys = {self.operator_key}
        for node_id, key in self.node_keys.items():
            if node_id == OPERATOR_ID or not node_id or len(node_id) > 200:
                raise ValidationError("invalid node_id (operator is reserved)")
            _refuse_placeholder_key(f"node {node_id!r}", key)
            if len(key) < MIN_CLUSTER_KEY_BYTES:
                raise ValidationError(f"node key for {node_id!r} is too short")
            if key in seen_keys:
                raise ValidationError("node/operator keys must be distinct")
            seen_keys.add(key)
        _finite_range(self.heartbeat_ttl_seconds, 0.2, 3600, "heartbeat_ttl_seconds")
        _finite_range(self.lease_seconds, 0.2, 3600, "lease_seconds")
        if not 1 <= self.num_partitions <= 1024:
            raise ValidationError("num_partitions out of range")
        self.path = Path(self.path).expanduser()
        parent_existed = self.path.parent.exists()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not parent_existed:
            try: os.chmod(self.path.parent, 0o700)
            except OSError: pass  # silent-ok: best-effort permission tightening; mode is re-checked at open/use
        for suffix in ("", "-wal", "-shm"):
            target = Path(str(self.path) + suffix)
            fd = os.open(target, os.O_CREAT | os.O_RDWR, 0o600); os.close(fd)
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
            now = time.time()
            for partition_id in range(self.num_partitions):
                self._conn.execute(
                    "INSERT OR IGNORE INTO partitions"
                    "(partition_id, owner_node, epoch, state, updated_at)"
                    " VALUES(?, NULL, 1, 'active', ?)",
                    (partition_id, now),
                )
        for suffix in ("", "-wal", "-shm"):
            try: os.chmod(Path(str(self.path) + suffix), 0o600)
            except OSError: pass  # silent-ok: best-effort permission tightening; mode is re-checked at open/use

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "ClusterCoordinator":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- provisioning & authentication ------------------------------------
    def provision_node(self, node_id: str, key: bytes) -> None:
        if node_id == OPERATOR_ID or not node_id or len(node_id) > 200:
            raise ValidationError("invalid node_id (operator is reserved)")
        _refuse_placeholder_key(f"node {node_id!r}", key)
        if len(key) < MIN_CLUSTER_KEY_BYTES:
            raise ValidationError(
                f"node key must be at least {MIN_CLUSTER_KEY_BYTES} bytes")
        if key == self.operator_key or any(key == other for nid, other in self.node_keys.items() if nid != node_id):
            raise ValidationError("node/operator keys must be distinct")
        self.node_keys[node_id] = key

    def _key_for(self, principal: str) -> bytes | None:
        if principal == OPERATOR_ID:
            return self.operator_key
        return self.node_keys.get(principal)

    def authenticate(
        self, *, principal: str, method: str, path: str, timestamp: str,
        nonce: str, signature: str, body: bytes,
    ) -> str:
        key = self._key_for(principal)
        if key is None:
            raise ClusterAuthError(
                f"unknown principal {principal!r}", code="unknown_principal"
            )
        try:
            ts = int(timestamp)
        except (TypeError, ValueError):
            raise ClusterAuthError("bad timestamp", code="bad_timestamp") from None
        if abs(time.time() - ts) > _TS_WINDOW:
            raise ClusterAuthError("stale timestamp", code="stale_timestamp")
        expected = sign_cluster_request(
            key, method=method, path=path, timestamp=timestamp,
            nonce=nonce, body=body,
        )
        if not nonce or not hmac.compare_digest(expected, signature or ""):
            raise ClusterAuthError("bad signature", code="bad_signature")
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO nonces(principal, nonce, seen_at) VALUES(?,?,?)",
                    (principal, nonce, time.time()),
                )
            except sqlite3.IntegrityError:
                raise ClusterAuthError(
                    "nonce replay refused", code="nonce_replay"
                ) from None
            self._conn.execute(
                "DELETE FROM nonces WHERE seen_at < ?",
                (time.time() - _TS_WINDOW * 2,),
            )
        return principal

    # -- audit --------------------------------------------------------------
    def _audit(self, event: str, actor: str, payload: dict[str, Any]) -> None:
        row = self._conn.execute(
            "SELECT hash FROM cluster_audit ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev = row["hash"] if row else "genesis"
        body = {
            "event": event, "actor": actor,
            "payload": redact(payload), "prev": prev,
        }
        entry_hash = digest(body)
        self._conn.execute(
            "INSERT INTO cluster_audit(ts, event, actor, payload_json,"
            " prev_hash, hash) VALUES(?,?,?,?,?,?)",
            (time.time(), event, actor,
             json.dumps(redact(payload), ensure_ascii=False), prev, entry_hash),
        )

    def audit_verify(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM cluster_audit ORDER BY seq"
            ).fetchall()
        prev = "genesis"
        for row in rows:
            body = {
                "event": row["event"], "actor": row["actor"],
                "payload": strict_json_loads(row["payload_json"]), "prev": prev,
            }
            if row["prev_hash"] != prev or digest(body) != row["hash"]:
                return {"valid": False, "events": len(rows), "broken_at": row["seq"]}
            prev = row["hash"]
        return {"valid": True, "events": len(rows)}

    # -- nodes --------------------------------------------------------------
    def register_node(
        self, node_id: str, *, capabilities: list[str],
        resources: dict[str, Any] | None = None, version: str = PROTOCOL_VERSION,
    ) -> dict[str, Any]:
        if node_id not in self.node_keys:
            raise ClusterAuthError(
                f"node {node_id!r} is not provisioned", code="unprovisioned_node"
            )
        if not isinstance(capabilities, list) or len(capabilities) > 100:
            raise ValidationError("capabilities out of range")
        caps = sorted({str(c) for c in capabilities if str(c).strip() and len(str(c)) <= 200})
        if len(caps) != len({str(c) for c in capabilities}):
            raise ValidationError("invalid capability")
        if resources is not None and (not isinstance(resources, dict) or len(canonical_json(redact(resources)).encode()) > 100_000):
            raise ValidationError("resources too large")
        if not caps:
            raise ValidationError("node must advertise at least one capability")
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO nodes(node_id, capabilities_json, resources_json,"
                    " version, status, registered_at, last_heartbeat)"
                    " VALUES(?,?,?,?, 'alive', ?, ?)"
                    " ON CONFLICT(node_id) DO UPDATE SET"
                    " capabilities_json=excluded.capabilities_json,"
                    " resources_json=excluded.resources_json,"
                    " version=excluded.version, status='alive',"
                    " last_heartbeat=excluded.last_heartbeat",
                    (node_id, json.dumps(caps),
                     json.dumps(redact(resources or {}), ensure_ascii=False),
                     str(version), now, now),
                )
                self._audit("node.registered", node_id,
                            {"capabilities": caps, "version": str(version)})
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return self.node_status(node_id)

    def heartbeat(
        self, node_id: str, *, resources: dict[str, Any] | None = None,
        health: str = "ok",
    ) -> dict[str, Any]:
        if len(str(health)) > 100 or (resources is not None and (not isinstance(resources, dict) or len(canonical_json(redact(resources)).encode()) > 100_000)):
            raise ValidationError("heartbeat payload too large")
        now = time.time()
        with self._lock:
            row = self._node_row(node_id)
            if row is None:
                raise ClusterError(f"unknown node {node_id!r}", code="unknown_node")
            merged = {**strict_json_loads(row["resources_json"]), **(resources or {})}
            merged["health"] = health
            self._conn.execute(
                "UPDATE nodes SET status='alive', last_heartbeat=?,"
                " resources_json=? WHERE node_id=?",
                (now, json.dumps(redact(merged), ensure_ascii=False), node_id),
            )
        return self.node_status(node_id)

    def _node_row(self, node_id: str) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT * FROM nodes WHERE node_id = ?", (node_id,)
        ).fetchone()

    def _live_nodes(self, now: float) -> list[sqlite3.Row]:
        return self._conn.execute(
            "SELECT * FROM nodes WHERE status='alive' AND last_heartbeat >= ?"
            " ORDER BY node_id",
            (now - self.heartbeat_ttl_seconds,),
        ).fetchall()

    def node_status(self, node_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._node_row(node_id)
            if row is None:
                raise ClusterError(f"unknown node {node_id!r}", code="unknown_node")
            owned = [
                r["partition_id"] for r in self._conn.execute(
                    "SELECT partition_id FROM partitions WHERE owner_node = ?"
                    " ORDER BY partition_id", (node_id,)
                ).fetchall()
            ]
            return {
                "node_id": node_id,
                "status": row["status"],
                "capabilities": strict_json_loads(row["capabilities_json"]),
                "resources": strict_json_loads(row["resources_json"]),
                "version": row["version"],
                "last_heartbeat_age_seconds": round(
                    time.time() - row["last_heartbeat"], 3
                ),
                "owned_partitions": owned,
            }

    # -- partitions -----------------------------------------------------------
    def partition_for(self, tenant_id: str, deployment_id: str) -> int:
        raw = hashlib.sha256(canonical_json(["partition", tenant_id, deployment_id]).encode()).digest()
        return int.from_bytes(raw[:8], "big") % self.num_partitions

    def _rendezvous_owner(
        self, partition_id: int, live: list[sqlite3.Row]
    ) -> str | None:
        if not live:
            return None
        return max(
            (row["node_id"] for row in live),
            key=lambda nid: hashlib.sha256(
                canonical_json(["owner", partition_id, nid]).encode()
            ).hexdigest(),
        )

    def _ensure_owners_locked(self, now: float) -> list[dict[str, Any]]:
        """Assign/reassign partition owners among live nodes (epoch++)."""
        live = self._live_nodes(now)
        live_ids = {row["node_id"] for row in live}
        changes: list[dict[str, Any]] = []
        for part in self._conn.execute(
            "SELECT * FROM partitions ORDER BY partition_id"
        ).fetchall():
            if part["state"] != "active":
                continue
            owner = part["owner_node"]
            if owner is not None and owner in live_ids:
                continue
            # Heartbeat loss is not lease expiry.  Reassigning ownership
            # (epoch++) while a lease is still valid would split-brain
            # the holder; wait until every lease in the partition expires.
            active_lease = self._conn.execute(
                "SELECT 1 FROM tasks WHERE partition_id=? AND status='leased'"
                " AND lease_expires_at > ? LIMIT 1",
                (part["partition_id"], now),
            ).fetchone()
            if active_lease is not None:
                continue
            new_owner = self._rendezvous_owner(part["partition_id"], live)
            if new_owner == owner:
                continue
            self._conn.execute(
                "UPDATE partitions SET owner_node=?, epoch=epoch+1,"
                " updated_at=? WHERE partition_id=?",
                (new_owner, now, part["partition_id"]),
            )
            changes.append({
                "partition_id": part["partition_id"],
                "from": owner, "to": new_owner,
                "epoch": part["epoch"] + 1,
            })
            self._audit("partition.owner_changed", OPERATOR_ID, changes[-1])
        return changes

    def isolate_partition(self, partition_id: int) -> dict[str, Any]:
        """Simulate a network partition: writes fail closed."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                part = self._partition_row(partition_id)
                self._conn.execute(
                    "UPDATE partitions SET state='isolated', updated_at=?"
                    " WHERE partition_id=?",
                    (time.time(), partition_id),
                )
                self._audit("partition.isolated", OPERATOR_ID,
                            {"partition_id": partition_id, "epoch": part["epoch"]})
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return self.partition_status(partition_id)

    def heal_partition(self, partition_id: int) -> dict[str, Any]:
        """Heal an isolated partition and reconcile its leased work."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                part = self._partition_row(partition_id)
                if part["state"] != "isolated":
                    raise ClusterError(
                        f"partition {partition_id} is not isolated",
                        code="not_isolated",
                    )
                requeued = 0
                reconciled = 0
                deferred = 0
                for task in self._conn.execute(
                    "SELECT * FROM tasks WHERE partition_id=? AND status='leased'",
                    (partition_id,),
                ).fetchall():
                    if task["lease_expires_at"] is not None and task["lease_expires_at"] > now:
                        deferred += 1
                        continue
                    if self._reconcile_effect_locked(task, now):
                        reconciled += 1
                    else:
                        self._release_reservation_locked(task)
                        self._conn.execute(
                            "UPDATE tasks SET status='queued', node_id=NULL,"
                            " lease_expires_at=NULL, updated_at=?"
                            " WHERE task_id=?",
                            (now, task["task_id"]),
                        )
                        requeued += 1
                new_epoch = part["epoch"] if deferred else part["epoch"] + 1
                self._conn.execute(
                    "UPDATE partitions SET state='active', epoch=?,"
                    " updated_at=? WHERE partition_id=?",
                    (new_epoch, now, partition_id),
                )
                report = {
                    "partition_id": partition_id, "epoch": new_epoch,
                    "requeued": requeued,
                    "reconciled_from_effect": reconciled,
                    "deferred_unexpired_leases": deferred,
                }
                self._audit("partition.healed", OPERATOR_ID, report)
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return report

    def _partition_row(self, partition_id: int) -> sqlite3.Row:
        row = self._conn.execute(
            "SELECT * FROM partitions WHERE partition_id = ?", (partition_id,)
        ).fetchone()
        if row is None:
            raise ClusterError(
                f"unknown partition {partition_id}", code="unknown_partition"
            )
        return row

    def partition_status(self, partition_id: int) -> dict[str, Any]:
        with self._lock:
            row = self._partition_row(partition_id)
            counts = {
                r["status"]: r["n"] for r in self._conn.execute(
                    "SELECT status, COUNT(*) AS n FROM tasks"
                    " WHERE partition_id=? GROUP BY status", (partition_id,)
                ).fetchall()
            }
            return {
                "partition_id": partition_id,
                "owner_node": row["owner_node"],
                "epoch": row["epoch"],
                "state": row["state"],
                "task_counts": counts,
            }

    # -- quotas & prices ------------------------------------------------------
    def set_price(
        self, provider: str, capability: str, *,
        cost_micro_per_call: int, cost_micro_per_second: int = 0,
    ) -> dict[str, Any]:
        if not provider or not capability or len(provider) > 200 or len(capability) > 200:
            raise ValidationError("provider/capability required")
        for value in (cost_micro_per_call, cost_micro_per_second):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10**15:
                raise ValidationError("prices must be bounded non-negative integers")
        with self._lock:
            self._conn.execute(
                "INSERT INTO prices(provider, capability, cost_micro_per_call,"
                " cost_micro_per_second) VALUES(?,?,?,?)"
                " ON CONFLICT(provider, capability) DO UPDATE SET"
                " cost_micro_per_call=excluded.cost_micro_per_call,"
                " cost_micro_per_second=excluded.cost_micro_per_second",
                (provider, capability, int(cost_micro_per_call),
                 int(cost_micro_per_second)),
            )
        return {"provider": provider, "capability": capability,
                "cost_micro_per_call": int(cost_micro_per_call),
                "cost_micro_per_second": int(cost_micro_per_second)}

    def set_quota(
        self, scope: str, *, max_cost_micro: int | None = None,
        max_calls: int | None = None, max_seconds: float | None = None,
    ) -> dict[str, Any]:
        requested_scope = scope
        scope = self._canonical_quota_scope(scope)
        for value in (max_cost_micro, max_calls):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10**15):
                raise ValidationError("quota limits must be bounded non-negative integers")
        if max_seconds is not None:
            _finite_range(max_seconds, 0, 366*86400, "max_seconds")
        with self._lock:
            self._conn.execute(
                "INSERT INTO quotas(scope, max_cost_micro, max_calls,"
                " max_seconds_milli) VALUES(?,?,?,?)"
                " ON CONFLICT(scope) DO UPDATE SET"
                " max_cost_micro=excluded.max_cost_micro,"
                " max_calls=excluded.max_calls,"
                " max_seconds_milli=excluded.max_seconds_milli",
                (scope, max_cost_micro, max_calls,
                 int(max_seconds * 1000) if max_seconds is not None else None),
            )
            self._audit("quota.set", OPERATOR_ID, {"scope": scope})
        return self.quota_status(requested_scope)

    @staticmethod
    def _canonical_quota_scope(scope: str) -> str:
        if not isinstance(scope, str) or not scope.strip() or len(scope) > 1000:
            raise ValidationError("quota scope is required")
        if scope.startswith("v2:"):
            try:
                parts = strict_json_loads(scope[3:])
            except ValueError as exc:
                raise ValidationError("invalid quota scope") from exc
            if not isinstance(parts, list) or not all(isinstance(x, str) for x in parts):
                raise ValidationError("invalid quota scope")
            return _scope_key(parts)
        # Legacy operator spellings are translated once, at the boundary;
        # internal scopes are always unambiguous JSON arrays.
        for prefix, label in (("tenant:", "tenant"), ("provider:", "provider"), ("capability:", "capability")):
            if scope.startswith(prefix):
                return _scope_key([label, scope[len(prefix):]])
        if scope.startswith("tenant-provider:"):
            tenant, sep, provider = scope[len("tenant-provider:"):].partition("|")
            if not sep:
                raise ValidationError("invalid tenant-provider scope")
            return _scope_key(["tenant-provider", tenant, provider])
        raise ValidationError("unknown quota scope kind")

    @staticmethod
    def _quota_scopes(tenant_id: str, provider: str, capability: str) -> list[str]:
        return [
            _scope_key(["tenant", tenant_id]),
            _scope_key(["provider", provider]),
            _scope_key(["capability", capability]),
            _scope_key(["tenant-provider", tenant_id, provider]),
        ]

    def _estimate_locked(
        self, provider: str, capability: str, est_seconds: float
    ) -> int | None:
        row = self._conn.execute(
            "SELECT * FROM prices WHERE provider=? AND capability=?",
            (provider, capability),
        ).fetchone()
        if row is None:
            row = self._conn.execute(
                "SELECT * FROM prices WHERE provider=? AND capability='*'",
                (provider,),
            ).fetchone()
        if row is None:
            return None
        return int(math.ceil(
            row["cost_micro_per_call"]
            + row["cost_micro_per_second"] * max(0.0, est_seconds)
        ))

    def _pending_locked(self, scope: str) -> tuple[int, int, int]:
        """Estimated commitments of queued (not yet reserved) tasks."""
        try:
            parts = strict_json_loads(scope[3:]) if scope.startswith("v2:") else []
        except ValueError:
            parts = []
        if parts[:1] == ["tenant-provider"] and len(parts) == 3:
            where, params = "tenant_id=? AND provider=?", (parts[1], parts[2])
        elif parts[:1] == ["tenant"] and len(parts) == 2:
            where, params = "tenant_id=?", (parts[1],)
        elif parts[:1] == ["provider"] and len(parts) == 2:
            where, params = "provider=?", (parts[1],)
        elif parts[:1] == ["capability"] and len(parts) == 2:
            where, params = "capability=?", (parts[1],)
        else:
            return (0, 0, 0)
        row = self._conn.execute(
            "SELECT COALESCE(SUM(est_cost_micro),0) AS c,"
            " COALESCE(SUM(est_calls),0) AS n,"
            " COALESCE(SUM(est_seconds_milli),0) AS s"
            f" FROM tasks WHERE status='queued' AND {where}", params,
        ).fetchone()
        return (int(row["c"]), int(row["n"]), int(row["s"]))

    def _quota_check_locked(
        self, scopes: list[str], *, cost_micro: int, calls: int,
        seconds_milli: int, include_pending: bool = False,
    ) -> str | None:
        for scope in scopes:
            quota = self._conn.execute(
                "SELECT * FROM quotas WHERE scope=?", (scope,)
            ).fetchone()
            if quota is None:
                continue
            usage = self._conn.execute(
                "SELECT * FROM usage WHERE scope=?", (scope,)
            ).fetchone()
            used_cost = (usage["used_cost_micro"] + usage["reserved_cost_micro"]) if usage else 0
            used_calls = (usage["used_calls"] + usage["reserved_calls"]) if usage else 0
            used_secs = (
                usage["used_seconds_milli"] + usage["reserved_seconds_milli"]
            ) if usage else 0
            if include_pending:
                pending_cost, pending_calls, pending_secs = \
                    self._pending_locked(scope)
                used_cost += pending_cost
                used_calls += pending_calls
                used_secs += pending_secs
            if quota["max_cost_micro"] is not None and \
                    used_cost + cost_micro > quota["max_cost_micro"]:
                return f"quota {scope}: cost {used_cost}+{cost_micro} > {quota['max_cost_micro']} micro"
            if quota["max_calls"] is not None and \
                    used_calls + calls > quota["max_calls"]:
                return f"quota {scope}: calls {used_calls}+{calls} > {quota['max_calls']}"
            if quota["max_seconds_milli"] is not None and \
                    used_secs + seconds_milli > quota["max_seconds_milli"]:
                return f"quota {scope}: seconds would exceed limit"
        return None

    def _reserve_locked(
        self, scopes: list[str], *, cost_micro: int, calls: int,
        seconds_milli: int,
    ) -> None:
        for scope in scopes:
            self._conn.execute(
                "INSERT INTO usage(scope, reserved_cost_micro, reserved_calls,"
                " reserved_seconds_milli) VALUES(?,?,?,?)"
                " ON CONFLICT(scope) DO UPDATE SET"
                " reserved_cost_micro=reserved_cost_micro+excluded.reserved_cost_micro,"
                " reserved_calls=reserved_calls+excluded.reserved_calls,"
                " reserved_seconds_milli=reserved_seconds_milli+excluded.reserved_seconds_milli",
                (scope, cost_micro, calls, seconds_milli),
            )

    def _settle_locked(
        self, task: sqlite3.Row, *, actual_cost_micro: int,
        actual_calls: int, actual_seconds_milli: int,
    ) -> None:
        for scope in strict_json_loads(task["quota_scopes_json"]):
            self._conn.execute(
                "UPDATE usage SET"
                " reserved_cost_micro=MAX(0, reserved_cost_micro-?),"
                " reserved_calls=MAX(0, reserved_calls-?),"
                " reserved_seconds_milli=MAX(0, reserved_seconds_milli-?),"
                " used_cost_micro=used_cost_micro+?,"
                " used_calls=used_calls+?,"
                " used_seconds_milli=used_seconds_milli+?"
                " WHERE scope=?",
                (task["reserved_cost_micro"], task["reserved_calls"],
                 task["reserved_seconds_milli"], actual_cost_micro,
                 actual_calls, actual_seconds_milli, scope),
            )

    def _release_reservation_locked(self, task: sqlite3.Row) -> None:
        self._settle_locked(
            task, actual_cost_micro=0, actual_calls=0, actual_seconds_milli=0
        )

    def quota_status(self, scope: str | None = None) -> dict[str, Any]:
        with self._lock:
            if scope is not None:
                scopes = [self._canonical_quota_scope(scope)]
            else:
                scopes = [r["scope"] for r in self._conn.execute(
                    "SELECT scope FROM quotas UNION SELECT scope FROM usage"
                    " ORDER BY scope"
                ).fetchall()]
            out: dict[str, Any] = {}
            for item in scopes:
                quota = self._conn.execute(
                    "SELECT * FROM quotas WHERE scope=?", (item,)
                ).fetchone()
                usage = self._conn.execute(
                    "SELECT * FROM usage WHERE scope=?", (item,)
                ).fetchone()
                out[scope if scope is not None else item] = {
                    "max_cost_micro": quota["max_cost_micro"] if quota else None,
                    "max_calls": quota["max_calls"] if quota else None,
                    "max_seconds": (
                        quota["max_seconds_milli"] / 1000
                        if quota and quota["max_seconds_milli"] is not None else None
                    ),
                    "used_cost_micro": usage["used_cost_micro"] if usage else 0,
                    "used_calls": usage["used_calls"] if usage else 0,
                    "used_seconds": (usage["used_seconds_milli"] / 1000) if usage else 0.0,
                    "reserved_cost_micro": usage["reserved_cost_micro"] if usage else 0,
                    "reserved_calls": usage["reserved_calls"] if usage else 0,
                }
            return out

    # -- tasks ----------------------------------------------------------------
    @staticmethod
    def _task_record(row: sqlite3.Row, *, include_payload: bool = False) -> dict[str, Any]:
        record: dict[str, Any] = {
            "task_id": row["task_id"],
            "tenant_id": row["tenant_id"],
            "deployment_id": row["deployment_id"],
            "partition_id": row["partition_id"],
            "capability": row["capability"],
            "operation": row["operation"],
            "provider": row["provider"],
            "idempotency_key": row["idempotency_key"],
            "status": row["status"],
            "node_id": row["node_id"],
            "lease_expires_at": row["lease_expires_at"],
            "fencing_generation": row["fencing"],
            "epoch": row["epoch"],
            "attempts": row["attempts"],
            "max_attempts": row["max_attempts"],
            "est_cost_micro": row["est_cost_micro"],
            "result": strict_json_loads(row["result_json"]) if row["result_json"] else None,
            "evidence": strict_json_loads(row["evidence_json"]) if row["evidence_json"] else None,
            "error": row["error"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_payload:
            record["payload"] = strict_json_loads(row["payload_json"])
        return redact(record)

    def _task_row(self, task_id: str) -> sqlite3.Row:
        row = self._conn.execute(
            "SELECT * FROM tasks WHERE task_id = ?", (task_id,)
        ).fetchone()
        if row is None:
            raise ClusterError(f"unknown task {task_id!r}", code="unknown_task")
        return row

    def submit_task(
        self, *, tenant_id: str, deployment_id: str, capability: str,
        operation: str, payload: dict[str, Any], idempotency_key: str,
        provider: str = "local", est_seconds: float = 1.0,
        max_attempts: int = 3,
    ) -> dict[str, Any]:
        for label, value in (
            ("tenant_id", tenant_id), ("deployment_id", deployment_id),
            ("capability", capability), ("operation", operation),
            ("idempotency_key", idempotency_key),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > 500:
                raise ValidationError(f"{label} is required and bounded")
        if not isinstance(provider, str) or not provider.strip() or len(provider) > 200:
            raise ValidationError("provider is required")
        if not isinstance(payload, dict) or len(canonical_json(redact(payload)).encode()) > 1_000_000:
            raise ValidationError("payload must be a bounded object")
        est_seconds = _finite_range(est_seconds, 0, 86400, "est_seconds")
        if isinstance(max_attempts, bool) or not 1 <= max_attempts <= 20:
            raise ValidationError("max_attempts must be between 1 and 20")
        partition_id = self.partition_for(tenant_id, deployment_id)
        payload_digest = digest({
            "capability": capability, "operation": operation,
            "provider": provider, "payload": redact(payload),
        })
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT * FROM tasks WHERE tenant_id=? AND deployment_id=?"
                    " AND idempotency_key=?",
                    (tenant_id, deployment_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    if existing["payload_digest"] != payload_digest:
                        raise ClusterError(
                            "idempotency key reused with a different payload",
                            code="idempotency_conflict",
                        )
                    record = self._task_record(existing)
                    record["replayed"] = True
                    self._conn.execute("COMMIT")
                    return record
                part = self._partition_row(partition_id)
                if part["state"] != "active":
                    raise ClusterError(
                        f"partition {partition_id} is isolated; writes fail closed",
                        code="partition_isolated",
                    )
                estimated = self._estimate_locked(provider, capability, est_seconds)
                scopes = self._quota_scopes(tenant_id, provider, capability)
                if estimated is None:
                    cost_quota = any(
                        (row := self._conn.execute("SELECT max_cost_micro FROM quotas WHERE scope=?", (scope,)).fetchone()) is not None and row["max_cost_micro"] is not None
                        for scope in scopes
                    )
                    if cost_quota:
                        raise QuotaExceeded("cost quota requires an operator-configured price; refusing unpriced work")
                    est_cost = 0
                else:
                    est_cost = estimated
                blocked = self._quota_check_locked(
                    scopes, cost_micro=est_cost, calls=1,
                    seconds_milli=int(math.ceil(est_seconds * 1000)),
                    include_pending=True,
                )
                if blocked:
                    raise QuotaExceeded(blocked)
                task_id = f"ctask-{uuid.uuid4().hex[:16]}"
                self._conn.execute(
                    "INSERT INTO tasks(task_id, tenant_id, deployment_id,"
                    " partition_id, capability, operation, provider,"
                    " payload_json, payload_digest, idempotency_key, status,"
                    " max_attempts, est_cost_micro, est_calls,"
                    " est_seconds_milli, quota_scopes_json, created_at,"
                    " updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,'queued',?,?,?,?,?,?,?)",
                    (task_id, tenant_id, deployment_id, partition_id,
                     capability, operation, provider,
                     json.dumps(redact(payload), ensure_ascii=False),
                     payload_digest, idempotency_key, max_attempts,
                     est_cost, 1, int(math.ceil(est_seconds * 1000)),
                     json.dumps(scopes), now, now),
                )
                self._ensure_owners_locked(now)
                self._audit("task.submitted", OPERATOR_ID, {
                    "task_id": task_id, "partition_id": partition_id,
                    "capability": capability, "tenant_id": tenant_id,
                })
                record = self._task_record(self._task_row(task_id))
                self._conn.execute("COMMIT")
                return record
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def _reconcile_effect_locked(self, task: sqlite3.Row, now: float) -> bool:
        scope = _effect_scope(task["tenant_id"], task["deployment_id"], task["idempotency_key"])
        effect = self._conn.execute(
            "SELECT * FROM effects WHERE idempotency_scope=?", (scope,)
        ).fetchone()
        if effect is None:
            return False
        self._settle_locked(
            task, actual_cost_micro=task["est_cost_micro"], actual_calls=1,
            actual_seconds_milli=task["est_seconds_milli"],
        )
        self._conn.execute(
            "UPDATE tasks SET status='succeeded', result_json=?,"
            " evidence_json=?, error=NULL, updated_at=? WHERE task_id=?",
            (effect["result_json"], effect["evidence_json"], now,
             task["task_id"]),
        )
        self._audit("task.reconciled_from_effect", OPERATOR_ID,
                    {"task_id": task["task_id"]})
        return True

    def _reap_locked(self, now: float) -> dict[str, Any]:
        dead: list[str] = []
        for node in self._conn.execute(
            "SELECT * FROM nodes WHERE status='alive' AND last_heartbeat < ?",
            (now - self.heartbeat_ttl_seconds,),
        ).fetchall():
            self._conn.execute(
                "UPDATE nodes SET status='dead' WHERE node_id=?",
                (node["node_id"],),
            )
            dead.append(node["node_id"])
            self._audit("node.dead", OPERATOR_ID, {"node_id": node["node_id"]})
        owner_changes = self._ensure_owners_locked(now)
        requeued = 0
        reconciled = 0
        failed = 0
        leased = self._conn.execute(
            "SELECT t.*, p.state AS partition_state FROM tasks t"
            " JOIN partitions p ON p.partition_id=t.partition_id"
            " WHERE t.status='leased'"
        ).fetchall()
        for task in leased:
            if task["partition_state"] != "active":
                continue  # frozen while isolated; heal reconciles
            node = self._node_row(task["node_id"]) if task["node_id"] else None
            lease_dead = (
                task["lease_expires_at"] is None
                or task["lease_expires_at"] <= now
            )
            node_dead = node is None or node["status"] != "alive"
            # A missed heartbeat marks the node dead for new ownership,
            # but its existing work is not requeued before lease expiry.
            if not lease_dead:
                continue
            if self._reconcile_effect_locked(task, now):
                reconciled += 1
                continue
            self._release_reservation_locked(task)
            if task["attempts"] >= task["max_attempts"]:
                self._conn.execute(
                    "UPDATE tasks SET status='failed', node_id=NULL,"
                    " lease_expires_at=NULL, error=?, updated_at=?"
                    " WHERE task_id=?",
                    ("lease expired and attempts exhausted", now,
                     task["task_id"]),
                )
                failed += 1
            else:
                self._conn.execute(
                    "UPDATE tasks SET status='queued', node_id=NULL,"
                    " lease_expires_at=NULL, updated_at=? WHERE task_id=?",
                    (now, task["task_id"]),
                )
                requeued += 1
            self._audit("task.reaped", OPERATOR_ID, {
                "task_id": task["task_id"], "from_node": task["node_id"],
                "reason": "lease_expired", "node_dead": node_dead,
            })
        return {
            "dead_nodes": dead,
            "owner_changes": owner_changes,
            "requeued": requeued,
            "reconciled_from_effect": reconciled,
            "failed": failed,
        }

    def reap(self) -> dict[str, Any]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                report = self._reap_locked(time.time())
                self._conn.execute("COMMIT")
                return report
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def claim_tasks(
        self, node_id: str, *, max_tasks: int = 1,
        lease_seconds: float | None = None,
    ) -> dict[str, Any]:
        if isinstance(max_tasks, bool) or not isinstance(max_tasks, int) or not 1 <= max_tasks <= 100:
            raise ValidationError("max_tasks out of range")
        lease = _finite_range(lease_seconds if lease_seconds is not None else self.lease_seconds, 0.2, 3600, "lease_seconds")
        now = time.time()
        claimed: list[dict[str, Any]] = []
        blocked: list[dict[str, Any]] = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._reap_locked(now)
                node = self._node_row(node_id)
                if node is None or node["status"] != "alive":
                    raise ClusterError(
                        f"node {node_id!r} is not alive; register/heartbeat first",
                        code="node_not_alive",
                    )
                capabilities = sorted(set(strict_json_loads(node["capabilities_json"])))
                placeholders = ",".join("?" for _ in capabilities)
                rows = self._conn.execute(
                    "SELECT t.*, p.owner_node, p.epoch AS partition_epoch,"
                    " p.state AS partition_state FROM tasks t"
                    " JOIN partitions p ON p.partition_id=t.partition_id"
                    " WHERE t.status='queued' AND p.owner_node=? AND p.state='active'"
                    f" AND t.capability IN ({placeholders})"
                    " AND t.attempts < t.max_attempts"
                    " ORDER BY t.created_at LIMIT ?",
                    (node_id, *capabilities, min(1000, max(100, max_tasks * 20))),
                ).fetchall()
                for task in rows:
                    if len(claimed) >= max_tasks:
                        break
                    if task["capability"] not in capabilities:
                        continue
                    if task["partition_state"] != "active":
                        blocked.append({
                            "task_id": task["task_id"],
                            "reason": "partition_isolated",
                        })
                        continue
                    if task["owner_node"] != node_id:
                        continue  # single state owner per partition
                    scopes = strict_json_loads(task["quota_scopes_json"])
                    reason = self._quota_check_locked(
                        scopes, cost_micro=task["est_cost_micro"], calls=1,
                        seconds_milli=task["est_seconds_milli"],
                    )
                    if reason:
                        blocked.append(
                            {"task_id": task["task_id"], "reason": reason}
                        )
                        continue
                    self._reserve_locked(
                        scopes, cost_micro=task["est_cost_micro"], calls=1,
                        seconds_milli=task["est_seconds_milli"],
                    )
                    self._conn.execute(
                        "UPDATE tasks SET status='leased', node_id=?,"
                        " lease_expires_at=?, fencing=fencing+1,"
                        " epoch=?, attempts=attempts+1,"
                        " reserved_cost_micro=?, reserved_calls=1,"
                        " reserved_seconds_milli=?, updated_at=?"
                        " WHERE task_id=?",
                        (node_id, now + lease, task["partition_epoch"],
                         task["est_cost_micro"], task["est_seconds_milli"],
                         now, task["task_id"]),
                    )
                    self._audit("task.claimed", node_id, {
                        "task_id": task["task_id"],
                        "partition_id": task["partition_id"],
                        "epoch": task["partition_epoch"],
                    })
                    claimed.append(self._task_record(
                        self._task_row(task["task_id"]), include_payload=True
                    ))
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return {"tasks": claimed, "blocked": blocked}

    def _validate_lease_locked(
        self, node_id: str, task_id: str, fencing: int, epoch: int,
        now: float,
    ) -> sqlite3.Row:
        if isinstance(fencing, bool) or not isinstance(fencing, int) or fencing < 0:
            raise ClusterError("invalid fencing generation", code="stale_fencing")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ClusterError("invalid partition epoch", code="stale_epoch")
        task = self._task_row(task_id)
        part = self._partition_row(task["partition_id"])
        if part["state"] != "active":
            raise ClusterError(
                f"partition {task['partition_id']} is isolated; writes fail closed",
                code="partition_isolated",
            )
        # Replay of a succeeded task is checked too: another node, stale
        # fencing, or stale epoch cannot obtain/confirm the result.
        if task["node_id"] != node_id:
            raise ClusterError("task is leased to another node", code="wrong_node")
        if fencing != task["fencing"]:
            raise ClusterError("stale fencing generation refused", code="stale_fencing")
        if epoch != task["epoch"]:
            raise ClusterError("stale partition epoch refused", code="stale_epoch")
        if task["status"] == "succeeded":
            return task
        if task["status"] != "leased":
            raise ClusterError(
                f"task {task_id} is {task['status']}, not leased",
                code="task_not_leased",
            )
        if epoch != part["epoch"]:
            raise ClusterError("stale partition epoch refused", code="stale_epoch")
        if task["lease_expires_at"] is None or task["lease_expires_at"] <= now:
            raise ClusterError("lease expired", code="lease_expired")
        return task

    def _actuals_locked(
        self, task: sqlite3.Row, actual_cost_micro: int | None,
        actual_seconds: float | None, *, default_seconds: float,
    ) -> tuple[int, int]:
        seconds = default_seconds if actual_seconds is None else _finite_range(
            actual_seconds, 0, 86400, "actual_seconds"
        )
        if actual_cost_micro is not None and (
            isinstance(actual_cost_micro, bool)
            or not isinstance(actual_cost_micro, int)
            or not 0 <= actual_cost_micro <= 10**15
        ):
            raise ValidationError("actual_cost_micro out of range")
        priced = self._estimate_locked(task["provider"], task["capability"], seconds)
        floor = max(int(task["est_cost_micro"]), priced or 0)
        # Self-reported actuals may exceed the estimate, never undercut it
        # or the operator price.
        cost = floor if actual_cost_micro is None else max(floor, actual_cost_micro)
        return cost, int(math.ceil(seconds * 1000))

    def task_heartbeat(
        self, node_id: str, task_id: str, *, fencing: int, epoch: int,
        lease_seconds: float | None = None,
    ) -> dict[str, Any]:
        lease = _finite_range(lease_seconds if lease_seconds is not None else self.lease_seconds, 0.2, 3600, "lease_seconds")
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                task = self._validate_lease_locked(
                    node_id, task_id, fencing, epoch, now
                )
                if task["status"] != "leased":
                    raise ClusterError("task already finished", code="task_finished")
                self._conn.execute(
                    "UPDATE tasks SET lease_expires_at=?, updated_at=?"
                    " WHERE task_id=?",
                    (now + lease, now, task_id),
                )
                self._conn.execute(
                    "UPDATE nodes SET last_heartbeat=? WHERE node_id=?",
                    (now, node_id),
                )
                record = self._task_record(self._task_row(task_id))
                self._conn.execute("COMMIT")
                return record
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def record_effect(
        self, node_id: str, task_id: str, *, fencing: int, epoch: int,
        result: dict[str, Any], evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record the effect once; first writer wins, replays return it."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                task = self._validate_lease_locked(
                    node_id, task_id, fencing, epoch, now
                )
                scope = _effect_scope(task["tenant_id"], task["deployment_id"], task["idempotency_key"])
                existing = self._conn.execute(
                    "SELECT * FROM effects WHERE idempotency_scope=?", (scope,)
                ).fetchone()
                if existing is not None:
                    out = {
                        "task_id": task_id, "recorded": False, "replayed": True,
                        "result": strict_json_loads(existing["result_json"]),
                        "evidence": strict_json_loads(existing["evidence_json"]),
                    }
                    self._conn.execute("COMMIT")
                    return out
                if task["status"] != "leased":
                    raise ClusterError("task already finished", code="task_finished")
                self._conn.execute(
                    "INSERT INTO effects(idempotency_scope, task_id, node_id,"
                    " fencing, result_json, evidence_json, result_digest,"
                    " created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (scope, task_id, node_id, int(fencing),
                     json.dumps(redact(result), ensure_ascii=False),
                     json.dumps(redact(evidence or {}), ensure_ascii=False),
                     digest(redact(result)), now),
                )
                self._audit("task.effect_recorded", node_id,
                            {"task_id": task_id})
                self._conn.execute("COMMIT")
                return {"task_id": task_id, "recorded": True, "replayed": False,
                        "result": redact(result), "evidence": redact(evidence or {})}
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def complete_task(
        self, node_id: str, task_id: str, *, fencing: int, epoch: int,
        result: dict[str, Any], evidence: dict[str, Any] | None = None,
        actual_cost_micro: int | None = None,
        actual_seconds: float | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                task = self._validate_lease_locked(
                    node_id, task_id, fencing, epoch, now
                )
                if task["status"] == "succeeded":
                    record = self._task_record(task)
                    record["replayed"] = True
                    self._conn.execute("COMMIT")
                    return record
                scope = _effect_scope(task["tenant_id"], task["deployment_id"], task["idempotency_key"])
                effect = self._conn.execute(
                    "SELECT * FROM effects WHERE idempotency_scope=?", (scope,)
                ).fetchone()
                if effect is None:
                    self._conn.execute(
                        "INSERT INTO effects(idempotency_scope, task_id,"
                        " node_id, fencing, result_json, evidence_json,"
                        " result_digest, created_at) VALUES(?,?,?,?,?,?,?,?)",
                        (scope, task_id, node_id, int(fencing),
                         json.dumps(redact(result), ensure_ascii=False),
                         json.dumps(redact(evidence or {}), ensure_ascii=False),
                         digest(redact(result)), now),
                    )
                    final_result, final_evidence = result, evidence or {}
                else:
                    # The recorded effect is the truth; a divergent late
                    # result cannot overwrite it.
                    final_result = strict_json_loads(effect["result_json"])
                    final_evidence = strict_json_loads(effect["evidence_json"])
                cost, seconds_milli = self._actuals_locked(
                    task, actual_cost_micro, actual_seconds,
                    default_seconds=task["est_seconds_milli"] / 1000,
                )
                self._settle_locked(task, actual_cost_micro=cost, actual_calls=1, actual_seconds_milli=seconds_milli)
                self._conn.execute(
                    "UPDATE tasks SET status='succeeded', result_json=?,"
                    " evidence_json=?, error=NULL, reserved_cost_micro=0,"
                    " reserved_calls=0, reserved_seconds_milli=0,"
                    " updated_at=? WHERE task_id=?",
                    (json.dumps(redact(final_result), ensure_ascii=False),
                     json.dumps(redact(final_evidence), ensure_ascii=False),
                     now, task_id),
                )
                self._audit("task.succeeded", node_id, {"task_id": task_id})
                record = self._task_record(self._task_row(task_id))
                self._conn.execute("COMMIT")
                return record
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def fail_task(
        self, node_id: str, task_id: str, *, fencing: int, epoch: int,
        error: str, retryable: bool = True,
        actual_cost_micro: int | None = None,
        actual_seconds: float | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                task = self._validate_lease_locked(
                    node_id, task_id, fencing, epoch, now
                )
                if task["status"] == "succeeded":
                    record = self._task_record(task)
                    record["replayed"] = True
                    self._conn.execute("COMMIT")
                    return record
                if self._reconcile_effect_locked(task, now):
                    record = self._task_record(self._task_row(task_id))
                    self._conn.execute("COMMIT")
                    return record
                cost, seconds_milli = self._actuals_locked(
                    task, actual_cost_micro, actual_seconds, default_seconds=0.0,
                )
                self._settle_locked(task, actual_cost_micro=cost, actual_calls=1, actual_seconds_milli=seconds_milli)
                requeue = retryable and task["attempts"] < task["max_attempts"]
                self._conn.execute(
                    "UPDATE tasks SET status=?, node_id=NULL,"
                    " lease_expires_at=NULL, error=?, reserved_cost_micro=0,"
                    " reserved_calls=0, reserved_seconds_milli=0,"
                    " updated_at=? WHERE task_id=?",
                    ("queued" if requeue else "failed",
                     scrub_text(str(error))[:2000], now, task_id),
                )
                self._audit("task.failed", node_id, {
                    "task_id": task_id, "requeued": requeue,
                })
                record = self._task_record(self._task_row(task_id))
                self._conn.execute("COMMIT")
                return record
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def task_status(self, task_id: str) -> dict[str, Any]:
        with self._lock:
            return self._task_record(self._task_row(task_id))

    def status(self) -> dict[str, Any]:
        with self._lock:
            nodes = [
                self.node_status(r["node_id"]) for r in self._conn.execute(
                    "SELECT node_id FROM nodes ORDER BY node_id"
                ).fetchall()
            ]
            partitions = [
                self.partition_status(pid)
                for pid in range(self.num_partitions)
            ]
            counts = {
                r["status"]: r["n"] for r in self._conn.execute(
                    "SELECT status, COUNT(*) AS n FROM tasks GROUP BY status"
                ).fetchall()
            }
            effects = self._conn.execute(
                "SELECT COUNT(*) AS n FROM effects"
            ).fetchone()["n"]
            return {
                "kind": "uao_cluster_status",
                "protocol": PROTOCOL_VERSION,
                "scope": "multi-node-protocol-single-host-test",
                "scope_ar": (
                    "بروتوكول متعدد العقد مختبر بعمليات ومنافذ منفصلة على "
                    "مضيف واحد؛ ليس إنتاجًا موزعًا عبر أجهزة ولا إجماعًا "
                    "ولا قاعدة موزعة."
                ),
                "nodes": nodes,
                "partitions": partitions,
                "task_counts": counts,
                "effects_recorded": effects,
                "quotas": self.quota_status(),
                "audit": self.audit_verify(),
            }


# ---------------------------------------------------------------------------
# HTTP transport (signed; TLS optional, required off-loopback)
# ---------------------------------------------------------------------------

_NODE_PATHS = {
    "/cluster/register", "/cluster/heartbeat", "/cluster/claim",
    "/cluster/task-heartbeat", "/cluster/effect", "/cluster/complete",
    "/cluster/fail",
}
_OPERATOR_PATHS = {
    "/cluster/submit", "/cluster/quota", "/cluster/price",
    "/cluster/isolate", "/cluster/heal", "/cluster/reap",
    "/cluster/status", "/cluster/task",
}


def _is_loopback(host: str) -> bool:
    return host in {"127.0.0.1", "localhost", "::1"}


def make_cluster_server(
    coordinator: ClusterCoordinator, *, host: str = "127.0.0.1", port: int = 0,
    tls_certfile: str | None = None, tls_keyfile: str | None = None,
    tls_client_cafile: str | None = None,
    max_threads: int = 32, request_timeout_seconds: float = 10.0,
    max_body_bytes: int = _MAX_BODY,
) -> ThreadingHTTPServer:
    if not 1 <= max_threads <= 256 or not 1024 <= max_body_bytes <= 16_000_000:
        raise ValidationError("cluster server limits out of range")
    _finite_range(request_timeout_seconds, 0.1, 60, "request_timeout_seconds")
    semaphore = threading.BoundedSemaphore(max_threads)
    if not _is_loopback(host) and not (tls_certfile and tls_keyfile):
        raise ValidationError(
            "refusing non-loopback cluster bind without TLS certificate/key"
        )

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 64
        def process_request(self, request: Any, client_address: Any) -> None:
            # Bound threads before reading/authenticating any body.
            if not semaphore.acquire(blocking=False):
                try: request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError: pass  # silent-ok: best-effort cleanup of an already-dead resource
                self.shutdown_request(request); return
            try: super().process_request(request, client_address)
            except BaseException:
                semaphore.release(); raise
        def process_request_thread(self, request: Any, client_address: Any) -> None:
            try: super().process_request_thread(request, client_address)
            finally: semaphore.release()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def setup(self) -> None:
            super().setup(); self.connection.settimeout(request_timeout_seconds)

        def log_message(self, *args: Any) -> None:  # keep tests quiet
            pass

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(
                scrub_value(payload), ensure_ascii=False
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def _handle(self, method: str) -> None:
            path = urlparse(self.path).path
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) > 1 or self.headers.get("Transfer-Encoding"):
                self._send(400, {"ok": False, "error": "bad content length", "code": "bad_request"}); return
            try:
                length = int(lengths[0]) if lengths else 0
            except ValueError:
                length = -1
            if length < 0 or length > max_body_bytes:
                self._send(413, {"ok": False, "error": "body too large",
                                 "code": "body_too_large"})
                return
            try:
                body = self.rfile.read(length) if length else b""
            except OSError:
                return
            if len(body) != length:
                self._send(400, {"ok": False, "error": "truncated body", "code": "bad_request"}); return
            principal = self.headers.get("X-UAO-Principal", "")
            try:
                coordinator.authenticate(
                    principal=principal, method=method, path=path,
                    timestamp=self.headers.get("X-UAO-Timestamp", ""),
                    nonce=self.headers.get("X-UAO-Nonce", ""),
                    signature=self.headers.get("X-UAO-Signature", ""),
                    body=body,
                )
                if path in _NODE_PATHS and principal == OPERATOR_ID:
                    raise ClusterAuthError(
                        "operator cannot act as a node", code="wrong_principal"
                    )
                if path in _OPERATOR_PATHS and principal != OPERATOR_ID:
                    raise ClusterAuthError(
                        "operator identity required", code="wrong_principal"
                    )
                payload = strict_json_loads(body.decode("utf-8")) if body else {}
                if not isinstance(payload, dict):
                    raise ValidationError("JSON object body required")
                result = self._dispatch(path, principal, payload)
                self._send(200, {"ok": True, "result": result})
            except ClusterAuthError as exc:
                self._send(401, {"ok": False, "error": scrub_text(str(exc)),
                                 "code": exc.code})
            except QuotaExceeded as exc:
                self._send(429, {"ok": False, "error": scrub_text(str(exc)),
                                 "code": exc.code})
            except ClusterError as exc:
                self._send(409, {"ok": False, "error": scrub_text(str(exc)),
                                 "code": exc.code})
            except (ValidationError, ValueError, KeyError, TypeError) as exc:
                self._send(400, {"ok": False, "error": scrub_text(str(exc)),
                                 "code": "invalid_request"})
            except Exception as exc:  # never leak internals
                self._send(500, {"ok": False,
                                 "error": scrub_text(type(exc).__name__),
                                 "code": "internal"})

        def _dispatch(
            self, path: str, principal: str, payload: dict[str, Any]
        ) -> dict[str, Any]:
            c = coordinator
            if path == "/cluster/register":
                return c.register_node(
                    principal,
                    capabilities=list(payload.get("capabilities") or []),
                    resources=payload.get("resources") or {},
                    version=str(payload.get("version") or PROTOCOL_VERSION),
                )
            if path == "/cluster/heartbeat":
                return c.heartbeat(
                    principal, resources=payload.get("resources") or {},
                    health=str(payload.get("health") or "ok"),
                )
            if path == "/cluster/claim":
                return c.claim_tasks(
                    principal,
                    max_tasks=int(payload.get("max_tasks") or 1),
                    lease_seconds=payload.get("lease_seconds"),
                )
            if path == "/cluster/task-heartbeat":
                return c.task_heartbeat(
                    principal, str(payload["task_id"]),
                    fencing=int(payload["fencing_generation"]),
                    epoch=int(payload["epoch"]),
                    lease_seconds=payload.get("lease_seconds"),
                )
            if path == "/cluster/effect":
                return c.record_effect(
                    principal, str(payload["task_id"]),
                    fencing=int(payload["fencing_generation"]),
                    epoch=int(payload["epoch"]),
                    result=payload.get("result") or {},
                    evidence=payload.get("evidence") or {},
                )
            if path == "/cluster/complete":
                return c.complete_task(
                    principal, str(payload["task_id"]),
                    fencing=int(payload["fencing_generation"]),
                    epoch=int(payload["epoch"]),
                    result=payload.get("result") or {},
                    evidence=payload.get("evidence") or {},
                    actual_cost_micro=payload.get("actual_cost_micro"),
                    actual_seconds=payload.get("actual_seconds"),
                )
            if path == "/cluster/fail":
                return c.fail_task(
                    principal, str(payload["task_id"]),
                    fencing=int(payload["fencing_generation"]),
                    epoch=int(payload["epoch"]),
                    error=str(payload.get("error") or "worker failure"),
                    retryable=bool(payload.get("retryable", True)),
                    actual_cost_micro=payload.get("actual_cost_micro"),
                    actual_seconds=payload.get("actual_seconds"),
                )
            if path == "/cluster/submit":
                return c.submit_task(
                    tenant_id=str(payload["tenant_id"]),
                    deployment_id=str(payload["deployment_id"]),
                    capability=str(payload["capability"]),
                    operation=str(payload["operation"]),
                    payload=payload.get("payload") or {},
                    idempotency_key=str(payload["idempotency_key"]),
                    provider=str(payload.get("provider") or "local"),
                    est_seconds=float(payload["est_seconds"]) if payload.get("est_seconds") is not None else 1.0,
                    max_attempts=int(payload.get("max_attempts") or 3),
                )
            if path == "/cluster/quota":
                return c.set_quota(
                    str(payload["scope"]),
                    max_cost_micro=payload.get("max_cost_micro"),
                    max_calls=payload.get("max_calls"),
                    max_seconds=payload.get("max_seconds"),
                )
            if path == "/cluster/price":
                return c.set_price(
                    str(payload["provider"]), str(payload["capability"]),
                    cost_micro_per_call=int(payload["cost_micro_per_call"]),
                    cost_micro_per_second=int(
                        payload.get("cost_micro_per_second") or 0
                    ),
                )
            if path == "/cluster/isolate":
                return c.isolate_partition(int(payload["partition_id"]))
            if path == "/cluster/heal":
                return c.heal_partition(int(payload["partition_id"]))
            if path == "/cluster/reap":
                return c.reap()
            if path == "/cluster/status":
                return c.status()
            if path == "/cluster/task":
                return c.task_status(str(payload["task_id"]))
            raise ClusterError(f"unknown path {path}", code="unknown_path")

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

    server = Server((host, port), Handler)
    if tls_certfile and tls_keyfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=tls_certfile, keyfile=tls_keyfile)
        if tls_client_cafile:
            context.load_verify_locations(cafile=tls_client_cafile)
            context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


class ClusterClient:
    """Signed HTTP client for one principal (node or operator)."""

    def __init__(
        self, base_url: str, principal: str, key: bytes, *,
        timeout: float = 10.0, tls_cafile: str | None = None,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValidationError("cluster base_url must be http(s)://host:port")
        if parsed.scheme == "http" and not _is_loopback(parsed.hostname):
            raise ValidationError(
                "refusing plaintext cluster traffic off-loopback; use HTTPS"
            )
        if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
            raise ValidationError("cluster base_url must be a bare origin")
        if not principal or len(principal) > 200 or len(key) < MIN_CLUSTER_KEY_BYTES:
            raise ValidationError("cluster principal/key invalid")
        self.base_url = base_url.rstrip("/")
        self.principal = principal
        self.key = key
        self.timeout = _finite_range(timeout, 0.1, 300, "timeout")
        self._ssl_context = (
            ssl.create_default_context(cafile=tls_cafile)
            if parsed.scheme == "https" else None
        )

    def call(self, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if path not in _NODE_PATHS | _OPERATOR_PATHS:
            raise ValidationError("unknown cluster path")
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        if len(body) > _MAX_BODY:
            raise ValidationError("cluster request too large")
        headers = cluster_headers(
            self.principal, self.key, method="POST", path=path, body=body
        )
        request = urllib.request.Request(
            self.base_url + path, data=body, headers=headers, method="POST"
        )
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args: Any, **kwargs: Any) -> None:
                return None
        opener = urllib.request.build_opener(
            NoRedirect(),
            urllib.request.HTTPSHandler(context=self._ssl_context) if self._ssl_context else urllib.request.HTTPHandler(),
        )
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw_response = response.read(2_000_001)
                if len(raw_response) > 2_000_000:
                    raise ClusterError("cluster response too large", code="response_too_large")
                data = strict_json_loads(raw_response.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read(2_000_001).decode("utf-8", errors="replace")
            try:
                data = strict_json_loads(raw)
            except json.JSONDecodeError:
                data = {"ok": False, "error": scrub_text(raw[:500])}
            raise ClusterError(
                str(data.get("error") or f"HTTP {exc.code}"),
                code=str(data.get("code") or f"http_{exc.code}"),
            ) from None
        if not data.get("ok"):
            raise ClusterError(
                str(data.get("error") or "cluster call failed"),
                code=str(data.get("code") or "cluster_error"),
            )
        return data["result"]


# ---------------------------------------------------------------------------
# TCP partition proxy (Q10): a real network cut, not a flag
# ---------------------------------------------------------------------------

class TcpPartitionProxy:
    """Stdlib TCP proxy that can cut a node off the network (Q10).

    The node talks to the coordinator only through this proxy.
    ``cut()`` drops every live connection and refuses new ones at
    the socket level -- the node's requests fail as network errors,
    exactly as in a real partition on one host -- and ``heal()``
    forwards again.  This is stronger evidence than the simulated
    partition-isolation flag: bytes actually stop flowing.
    """

    def __init__(self, target_host: str, target_port: int, *,
                 host: str = "127.0.0.1", port: int = 0) -> None:
        import socket as _socket

        self.target = (target_host, int(target_port))
        self._cut = threading.Event()
        self._lock = threading.Lock()
        self._active: set[Any] = set()
        self._server = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        self._server.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        self._server.bind((host, int(port)))
        self._server.listen(64)
        self._server.settimeout(0.2)
        self.host, self.port = self._server.getsockname()[:2]
        self._stopped = threading.Event()
        self._thread = threading.Thread(
            target=self._accept_loop, daemon=True,
            name="uao-tcp-partition-proxy")

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def is_cut(self) -> bool:
        return self._cut.is_set()

    def start(self) -> "TcpPartitionProxy":
        self._thread.start()
        return self

    def cut(self) -> None:
        """Sever the node: drop live sockets, refuse new ones."""
        self._cut.set()
        with self._lock:
            active = list(self._active)
        for sock in active:
            try:
                sock.shutdown(2)
            except OSError:  # silent-ok: best-effort cleanup of an already-dead resource
                pass  # best-effort teardown; close below is final
            try:
                sock.close()
            except OSError:  # silent-ok: best-effort cleanup of an already-dead resource
                pass  # already closed by peer; nothing to record

    def heal(self) -> None:
        self._cut.clear()

    def close(self) -> None:
        self._stopped.set()
        self.cut()
        try:
            self._server.close()
        except OSError:  # silent-ok: best-effort cleanup of an already-dead resource
            pass

    def __enter__(self) -> "TcpPartitionProxy":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _accept_loop(self) -> None:
        import socket as _socket

        while not self._stopped.is_set():
            try:
                client, _addr = self._server.accept()
            except _socket.timeout:  # silent-ok: accept timeout; loop re-checks the stop flag
                continue
            except OSError:
                return
            if self._cut.is_set():
                try:
                    client.close()
                except OSError:  # silent-ok: best-effort cleanup of an already-dead resource
                    pass
                continue
            threading.Thread(
                target=self._forward, args=(client,), daemon=True).start()

    def _forward(self, client: Any) -> None:
        import select as _select
        import socket as _socket

        upstream = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        upstream.settimeout(10.0)
        try:
            upstream.connect(self.target)
        except OSError:
            client.close()
            upstream.close()
            return
        with self._lock:
            self._active.add(client)
            self._active.add(upstream)
        try:
            while not self._stopped.is_set() and not self._cut.is_set():
                readable, _, _ = _select.select(
                    [client, upstream], [], [], 0.2)
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return
                    peer = upstream if sock is client else client
                    peer.sendall(data)
        except OSError:  # silent-ok: peer already gone; the error response is undeliverable
            pass
        finally:
            with self._lock:
                self._active.discard(client)
                self._active.discard(upstream)
            for sock in (client, upstream):
                try:
                    sock.close()
                except OSError:  # silent-ok: best-effort cleanup of an already-dead resource
                    pass


# ---------------------------------------------------------------------------
# Remote worker
# ---------------------------------------------------------------------------

TaskHandler = Callable[[dict[str, Any]], dict[str, Any]]


def gateway_read_handler(state_path: str | Path | None = None,
                         *, node_id: str = "local") -> TaskHandler:
    """Handler that executes through the kernel process (Q5).

    The cluster worker is a signed KernelClient; handlers and
    authority stay in the kernel subprocess (demo profile).  The
    claimed task becomes a kernel execute message with context +
    grant reference + idempotency key.
    """
    import tempfile
    from .kernel.client import (
        connect_or_launch_kernel, open_actor_session,
        with_actor_session)

    tmp: tempfile.TemporaryDirectory | None = None
    if state_path is None:
        tmp = tempfile.TemporaryDirectory(prefix="uao-cluster-kernel-")
        state_path = str(Path(tmp.name) / "state.db")
    kernel_process = connect_or_launch_kernel(
        state_path, profile="demo",
        principal_id=f"runtime:cluster-{node_id}")
    client = kernel_process.client
    info = client.call("demo_info", {})
    # U6: labelled simulated actor session for the demo agent,
    # reused within its short life and reopened after expiry.
    session_box: dict[str, Any] = {}

    def handle(task: dict[str, Any]) -> dict[str, Any]:
        payload = task.get("payload") or {}
        note_id = str(payload.get("note_id", "welcome"))
        if "session" not in session_box:
            session_box["session"] = open_actor_session(
                client, actor_id=info["agent"]["id"],
                bound_runtime_principal=client.principal_id,
                context_id=info["read_context"]["id"],
                grant_id=info["read_grant_id"], simulated=True)
        try:
            result = client.execute(with_actor_session({
                "actor_id": info["agent"]["id"],
                "context_id": info["read_context"]["id"],
                "grant_id": info["read_grant_id"],
                "component_id": "uao.notes-reader",
                "operation_id": "read_note",
                "arguments": {"note_id": note_id},
                "resource": f"notes/{note_id}",
                "idempotency_key": "cluster:" + digest(
                    [task.get("tenant_id"), task.get("deployment_id"),
                     task["idempotency_key"]]),
            }, session_box["session"]))
        except Exception:
            session_box.pop("session", None)
            raise
        return {
            "result": result["result"],
            "evidence": {
                "gateway_attempt_id": result["attempt_id"],
                "gateway_status": result["status"],
                "replayed": result["replayed"],
                "audit_chain_valid": client.status()["audit_chain_valid"],
                "kernel_mode": "process",
            },
        }

    def close() -> None:
        kernel_process.close()
        if tmp is not None:
            tmp.cleanup()

    handle._kernel_process = kernel_process  # type: ignore[attr-defined]
    handle._tmp = tmp  # type: ignore[attr-defined]
    handle.close = close  # type: ignore[attr-defined]
    atexit.register(close)
    return handle


def compute_handler(task: dict[str, Any]) -> dict[str, Any]:
    payload = task.get("payload") or {}
    numbers = payload.get("numbers") or []
    if not isinstance(numbers, list) or len(numbers) > 10000 or any(isinstance(n, bool) or not isinstance(n, (int, float)) or not math.isfinite(n) for n in numbers):
        raise ClusterError("numbers must be bounded finite values", code="invalid_payload")
    total = sum(float(n) for n in numbers)
    return {
        "result": {"sum": total, "count": len(numbers)},
        "evidence": {"computed_locally": True},
    }


def _append_json_line(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        os.write(fd, (json.dumps(record, ensure_ascii=False) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_json_lines(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.exists():
        return records
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            value = strict_json_loads(line)
        except ValueError:
            records.append({"key": line})
            continue
        records.append(value if isinstance(value, dict) else {"key": line})
    return records


def effect_sink_stats(
    effect_file: str | Path,
    invocations_file: str | Path | None = None,
    *,
    key: str | None = None,
) -> dict[str, Any]:
    """Independent evidence about a file effect sink (P10.1).

    ``unique_effects`` counts distinct effect keys actually applied;
    ``invocations`` counts handler entries recorded *before* any
    deduplication.  Keeping the two apart is what makes an
    exactly-once check able to fail: a handler that silently dedupes
    repeated calls shows unique_effects=1 with invocations>1 instead of
    hiding the repetition.
    """
    effect_path = Path(effect_file)
    invocations_path = (
        Path(invocations_file) if invocations_file is not None
        else effect_path.parent / "invocations.log"
    )
    effects = _read_json_lines(effect_path)
    invocations = _read_json_lines(invocations_path)
    if key is not None:
        effects = [r for r in effects if str(r.get("key")) == key]
        invocations = [r for r in invocations if str(r.get("key")) == key]
    return {
        "unique_effects": len({str(r.get("key")) for r in effects}),
        "effect_lines": len(effects),
        "invocations": len(invocations),
        "max_fencing_token": max(
            (int(r["fencing_token"]) for r in effects
             if isinstance(r.get("fencing_token"), int)),
            default=None,
        ),
    }


def effect_file_handler(
    effect_file: str | Path,
    *,
    sleep_seconds: float = 0.0,
    invocations_file: str | Path | None = None,
) -> TaskHandler:
    """Idempotent file effect with independent invocation evidence (P10).

    Every handler entry is appended to ``invocations.log`` (sibling of
    the effect file unless overridden) *before* deduplication, so the
    invocation count cannot be hidden by the dedupe it is meant to
    audit.  The sink itself enforces fencing: an effect carries the
    claim's fencing token, and the sink refuses a token older than the
    newest token it has applied for the same key -- a revived stale
    worker therefore cannot re-apply an effect its replacement already
    applied, even if it reaches the sink directly.  A newer-or-equal
    token for an already-applied key deduplicates without a second
    effect.

    Honest limits: this is a single-host file sink.  The check-and-append
    is serialised with an advisory file lock where available, but the
    fencing guarantee is only as strong as the sink -- a real external
    system must enforce the token itself (or expose an outcome probe)
    for exactly-once to be a system property rather than a handler
    property.  The coordinator remains a single writer with no
    consensus; nothing here claims distributed production.
    """
    path = Path(effect_file)
    invocations_path = (
        Path(invocations_file) if invocations_file is not None
        else path.parent / "invocations.log"
    )
    _finite_range(sleep_seconds, 0, 3600, "sleep_seconds")
    lock = threading.Lock()

    def handle(task: dict[str, Any]) -> dict[str, Any]:
        if sleep_seconds:
            time.sleep(sleep_seconds)
        key = str(task["idempotency_key"])
        if not key or len(key) > 1000 or any(ord(c) < 32 or ord(c) == 127 for c in key):
            raise ClusterError("effect key contains control characters", code="invalid_effect_key")
        raw_token = task.get("fencing_token", task.get("fencing_generation"))
        if raw_token is not None and (
            isinstance(raw_token, bool) or not isinstance(raw_token, int) or raw_token < 0
        ):
            raise ClusterError("invalid fencing token", code="stale_fencing")
        fencing_token = int(raw_token) if raw_token is not None else None
        with lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            # Independent invocation counter: recorded before dedupe and
            # before the fencing decision, so rejected and deduplicated
            # calls are visible in the evidence too.
            _append_json_line(invocations_path, {
                "key": key, "fencing_token": fencing_token, "pid": os.getpid(),
            })
            lock_fd = None
            try:
                try:
                    import fcntl

                    lock_fd = os.open(
                        str(path) + ".lock", os.O_CREAT | os.O_RDWR, 0o600
                    )
                    fcntl.flock(lock_fd, fcntl.LOCK_EX)
                except (ImportError, OSError):
                    lock_fd = None  # advisory only; in-process lock still held
                existing = _read_json_lines(path)
                applied_tokens = [
                    int(r["fencing_token"]) for r in existing
                    if str(r.get("key")) == key
                    and isinstance(r.get("fencing_token"), int)
                ]
                already_applied = any(str(r.get("key")) == key for r in existing)
                if (
                    fencing_token is not None and applied_tokens
                    and fencing_token < max(applied_tokens)
                ):
                    raise ClusterError(
                        f"stale fencing token {fencing_token} refused at "
                        f"effect sink; newest applied for this key is "
                        f"{max(applied_tokens)}",
                        code="stale_fencing",
                    )
                applied = False
                if not already_applied:
                    _append_json_line(path, {
                        "key": key, "fencing_token": fencing_token,
                    })
                    applied = True
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)
        stats = effect_sink_stats(path, invocations_path, key=key)
        return {
            "result": {
                "effect_key": key,
                "applied": applied,
                "deduplicated": not applied,
                "fencing_token": fencing_token,
            },
            "evidence": {
                "effect_file": str(path),
                "invocations_file": str(invocations_path),
                "invocations_for_key": stats["invocations"],
                "unique_effects_for_key": stats["unique_effects"],
            },
        }
    return handle

@dataclass
class RemoteWorker:
    """A worker process identity: register, heartbeat, claim, execute."""

    client: ClusterClient
    capabilities: list[str]
    handlers: dict[str, TaskHandler]
    resources: dict[str, Any] = field(default_factory=dict)
    version: str = PROTOCOL_VERSION
    lease_seconds: float = 15.0
    poll_seconds: float = 0.2
    # L-07: heartbeat failures counted, reported by serve().
    heartbeat_failures: int = 0

    @property
    def node_id(self) -> str:
        return self.client.principal

    def register(self) -> dict[str, Any]:
        return self.client.call("/cluster/register", {
            "capabilities": self.capabilities,
            "resources": self.resources,
            "version": self.version,
        })

    def heartbeat(self) -> dict[str, Any]:
        return self.client.call("/cluster/heartbeat", {
            "resources": self.resources, "health": "ok",
        })

    def run_once(self) -> dict[str, Any] | None:
        claimed = self.client.call("/cluster/claim", {
            "max_tasks": 1, "lease_seconds": self.lease_seconds,
        })
        tasks = claimed.get("tasks") or []
        if not tasks:
            return None
        task = tasks[0]
        return self.execute_claimed(task)

    def execute_claimed(self, task: dict[str, Any]) -> dict[str, Any]:
        handler = self.handlers.get(task["capability"])
        fencing = int(task["fencing_generation"])
        epoch = int(task["epoch"])
        stop = threading.Event()

        def beat() -> None:
            while not stop.wait(max(0.2, self.lease_seconds / 3)):
                try:
                    self.client.call("/cluster/task-heartbeat", {
                        "task_id": task["task_id"],
                        "fencing_generation": fencing, "epoch": epoch,
                        "lease_seconds": self.lease_seconds,
                    })
                    self.heartbeat()
                except Exception:
                    return

        thread = threading.Thread(target=beat, daemon=True)
        thread.start()
        started = time.perf_counter()
        try:
            if handler is None:
                raise ClusterError(
                    f"no local handler for capability {task['capability']!r}",
                    code="no_handler",
                )
            outcome = handler(task)
            if not isinstance(outcome, dict) or "result" not in outcome:
                outcome = {"result": outcome, "evidence": {}}
            result = outcome.get("result") or {}
            evidence = {
                **(outcome.get("evidence") or {}),
                "node_id": self.node_id,
                "executed_via": "remote-worker-local-handler",
            }
            # Record the effect before the result: a kill between the
            # two reconciles from the effect, never re-executes.
            recorded = self.client.call("/cluster/effect", {
                "task_id": task["task_id"],
                "fencing_generation": fencing, "epoch": epoch,
                "result": result, "evidence": evidence,
            })
            if recorded.get("replayed"):
                result = recorded["result"]
                evidence = recorded["evidence"]
            return self.client.call("/cluster/complete", {
                "task_id": task["task_id"],
                "fencing_generation": fencing, "epoch": epoch,
                "result": result, "evidence": evidence,
                "actual_seconds": round(time.perf_counter() - started, 6),
            })
        except Exception as exc:
            try:
                return self.client.call("/cluster/fail", {
                    "task_id": task["task_id"],
                    "fencing_generation": fencing, "epoch": epoch,
                    "error": scrub_text(f"{type(exc).__name__}: {exc}"),
                    "retryable": True,
                    "actual_seconds": round(time.perf_counter() - started, 6),
                })
            except Exception:
                raise exc from None
        finally:
            stop.set()

    def serve(
        self, *, max_tasks: int | None = None,
        duration_seconds: float | None = None,
    ) -> dict[str, Any]:
        self.register()
        deadline = (
            time.time() + duration_seconds if duration_seconds else None
        )
        done = 0
        last_beat = 0.0
        while True:
            if max_tasks is not None and done >= max_tasks:
                break
            if deadline is not None and time.time() >= deadline:
                break
            if time.time() - last_beat > max(0.5, self.lease_seconds / 3):
                try:
                    self.heartbeat()
                except Exception:
                    # L-07: counted, not silent; lease expiry at
                    # the coordinator is the fail-closed backstop.
                    self.heartbeat_failures += 1
                last_beat = time.time()
            try:
                outcome = self.run_once()
            except ClusterError:
                outcome = None
            if outcome is None:
                time.sleep(self.poll_seconds)
            else:
                done += 1
        return {"node_id": self.node_id, "tasks_processed": done,
                "heartbeat_failures": self.heartbeat_failures}


# ---------------------------------------------------------------------------
# Local multi-process cluster test (separate processes/ports, one host)
# ---------------------------------------------------------------------------

def run_cluster_test(
    *, tasks: int = 60, nodes: int = 3,
) -> dict[str, Any]:
    """Prove the protocol with real worker processes on this host.

    Phases: (1) kill the node executing a slow effect task and verify
    rescheduling with exactly one recorded effect; (2) load of
    compute tasks across tenants with p95/p99 completion latency;
    (3) simulated partition isolation (writes fail closed) and heal
    reconciliation; (4) provider quota stop-before-exceed.
    """
    import subprocess
    import sys
    import tempfile

    tasks = max(6, min(int(tasks), 2000))
    nodes = max(2, min(int(nodes), 8))
    project_root = Path(__file__).resolve().parents[2]
    started = time.perf_counter()
    checks: dict[str, bool] = {}
    latencies_ms: list[float] = []
    killed_node: str | None = None
    effect_count = 0
    invocation_count = 0
    isolation: dict[str, Any] = {}
    quota: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="uao-cluster-") as tmp:
        tmp_path = Path(tmp)
        node_ids = [f"node-{i + 1}" for i in range(nodes)]
        import secrets as _secrets
        node_keys = {
            nid: _secrets.token_hex(24).encode() for nid in node_ids
        }
        operator_key = _secrets.token_hex(24).encode()
        coordinator = ClusterCoordinator(
            tmp_path / "cluster.db",
            node_keys=node_keys, operator_key=operator_key,
            num_partitions=6, heartbeat_ttl_seconds=2.5, lease_seconds=2.0,
        )
        coordinator.set_price(
            "local", "compute", cost_micro_per_call=100,
            cost_micro_per_second=10,
        )
        server = make_cluster_server(coordinator, host="127.0.0.1", port=0)
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        operator = ClusterClient(base_url, OPERATOR_ID, operator_key)
        effect_file = tmp_path / "effects.log"
        processes: dict[str, Any] = {}

        def spawn_worker(node_id: str) -> Any:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(project_root / "src")
            env["UAO_NODE_KEY"] = node_keys[node_id].decode()
            return subprocess.Popen(
                [sys.executable, "-m", "uao", "cluster", "worker",
                 "--url", base_url, "--node", node_id,
                 "--key-env", "UAO_NODE_KEY",
                 "--capabilities", "compute,gateway-read,effect-slow,effect-file",
                 "--effect-file", str(effect_file),
                 "--lease-seconds", "2", "--duration", "180"],
                cwd=project_root, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

        def wait_status(task_id: str, wanted: set[str], timeout: float) -> dict[str, Any]:
            deadline = time.time() + timeout
            record = coordinator.task_status(task_id)
            while record["status"] not in wanted and time.time() < deadline:
                time.sleep(0.05)
                record = coordinator.task_status(task_id)
            return record

        try:
            for nid in node_ids:
                processes[nid] = spawn_worker(nid)
            deadline = time.time() + 20
            alive = 0
            while time.time() < deadline:
                alive = sum(
                    1 for n in coordinator.status()["nodes"]
                    if n["status"] == "alive"
                )
                if alive >= nodes:
                    break
                time.sleep(0.1)
            checks["all_nodes_registered_alive"] = alive >= nodes

            # Phase 1: kill the executing node mid-plan.
            slow = operator.call("/cluster/submit", {
                "tenant_id": "tenant-kill", "deployment_id": "dep-1",
                "capability": "effect-slow", "operation": "apply",
                "payload": {"sleep_seconds": 3},
                "idempotency_key": "kill-effect-1", "est_seconds": 3,
            })
            leased = wait_status(slow["task_id"], {"leased", "succeeded"}, 20)
            killed_node = leased.get("node_id")
            if killed_node and killed_node in processes:
                processes[killed_node].kill()
                processes[killed_node].wait(timeout=10)
            final = wait_status(slow["task_id"], {"succeeded", "failed"}, 60)
            # Independent evidence (P10.1): unique applied effects and raw
            # handler invocations are counted from separate logs, so the
            # exactly-once check can actually fail if deduplication ever
            # hides a repeated call.  The kill lands during the slow
            # handler's sleep, before the effect handler is entered, so
            # exactly one invocation is expected in this phase; a kill
            # after the effect would legitimately show invocations > 1
            # with unique_effects still 1.
            sink = effect_sink_stats(effect_file, key="kill-effect-1")
            effect_count = sink["unique_effects"]
            invocation_count = sink["invocations"]
            checks["killed_node_task_rescheduled_succeeded"] = (
                final["status"] == "succeeded"
                and final.get("node_id") != killed_node
            )
            checks["effect_exactly_once"] = effect_count == 1
            checks["effect_unique_once"] = sink["unique_effects"] == 1 \
                and sink["effect_lines"] == 1
            checks["effect_invocations_exactly_once_no_kill_after_effect"] = (
                invocation_count == 1
            )

            # Phase 2: load across tenants/partitions.
            submitted: dict[str, float] = {}
            for index in range(tasks):
                record = operator.call("/cluster/submit", {
                    "tenant_id": f"tenant-{index % 3}",
                    "deployment_id": "dep-1",
                    "capability": "compute", "operation": "sum",
                    "payload": {"numbers": [index, 1, 2]},
                    "idempotency_key": f"load-{index}",
                    "provider": "local", "est_seconds": 0.1,
                })
                submitted[record["task_id"]] = time.perf_counter()
            deadline = time.time() + 120
            pending = dict(submitted)
            while pending and time.time() < deadline:
                for task_id, sent_at in list(pending.items()):
                    record = coordinator.task_status(task_id)
                    if record["status"] in {"succeeded", "failed"}:
                        latencies_ms.append(
                            (time.perf_counter() - sent_at) * 1000
                        )
                        del pending[task_id]
                if pending:
                    time.sleep(0.05)
            load_ok = len(latencies_ms) == tasks and all(
                coordinator.task_status(tid)["status"] == "succeeded"
                for tid in submitted
            )
            checks["load_all_succeeded"] = load_ok

            # Phase 3: simulated partition isolation, fail-closed writes.
            partition_id = coordinator.partition_for("tenant-iso", "dep-1")
            operator.call("/cluster/isolate", {"partition_id": partition_id})
            blocked = False
            try:
                operator.call("/cluster/submit", {
                    "tenant_id": "tenant-iso", "deployment_id": "dep-1",
                    "capability": "compute", "operation": "sum",
                    "payload": {"numbers": [1]},
                    "idempotency_key": "iso-1", "provider": "local",
                })
            except ClusterError as exc:
                blocked = exc.code == "partition_isolated"
            heal = operator.call("/cluster/heal", {"partition_id": partition_id})
            after = operator.call("/cluster/submit", {
                "tenant_id": "tenant-iso", "deployment_id": "dep-1",
                "capability": "compute", "operation": "sum",
                "payload": {"numbers": [40, 2]},
                "idempotency_key": "iso-2", "provider": "local",
                "est_seconds": 0.1,
            })
            iso_final = wait_status(after["task_id"], {"succeeded", "failed"}, 30)
            isolation = {
                "partition_id": partition_id, "write_blocked": blocked,
                "heal": heal, "after_heal_status": iso_final["status"],
            }
            checks["partition_isolation_fail_closed"] = blocked
            checks["partition_heal_reconciles"] = (
                iso_final["status"] == "succeeded"
            )

            # Phase 4: quota stops before exceeding.
            operator.call("/cluster/quota", {
                "scope": "tenant:tenant-quota", "max_cost_micro": 250,
                "max_calls": 10,
            })
            quota_ids = []
            for index in range(2):
                record = operator.call("/cluster/submit", {
                    "tenant_id": "tenant-quota", "deployment_id": "dep-1",
                    "capability": "compute", "operation": "sum",
                    "payload": {"numbers": [index]},
                    "idempotency_key": f"quota-{index}",
                    "provider": "local", "est_seconds": 0.1,
                })
                quota_ids.append(record["task_id"])
            for task_id in quota_ids:
                wait_status(task_id, {"succeeded", "failed"}, 30)
            quota_blocked = False
            try:
                operator.call("/cluster/submit", {
                    "tenant_id": "tenant-quota", "deployment_id": "dep-1",
                    "capability": "compute", "operation": "sum",
                    "payload": {"numbers": [9]},
                    "idempotency_key": "quota-3",
                    "provider": "local", "est_seconds": 0.1,
                })
            except ClusterError as exc:
                quota_blocked = exc.code == "quota_exceeded"
            quota = {
                "blocked_third": quota_blocked,
                "usage": coordinator.quota_status("tenant:tenant-quota"),
            }
            checks["quota_stops_before_exceed"] = quota_blocked

            status = coordinator.status()
            checks["audit_chain_valid"] = bool(status["audit"]["valid"])
            report = {
                "kind": "uao_cluster_test",
                "ok": all(checks.values()),
                "scope": "multi-node-protocol-single-host",
                "scope_ar": (
                    "عنقود محلي بعمليات ومنافذ منفصلة على مضيف واحد: "
                    "بروتوكول توزيع مختبر، ليس إنتاجًا عبر أجهزة ولا "
                    "إجماعًا ولا قاعدة موزعة ولا مزودًا حقيقيًا."
                ),
                "protocol": PROTOCOL_VERSION,
                "nodes": nodes,
                "killed_node": killed_node,
                "effect_count": effect_count,
                "unique_effect_count": effect_count,
                "invocation_count": invocation_count,
                "load_tasks": tasks,
                "load_completed": len(latencies_ms),
                "latency_ms": {
                    "p50": round(percentile(latencies_ms, 50), 3),
                    "p95": round(percentile(latencies_ms, 95), 3),
                    "p99": round(percentile(latencies_ms, 99), 3),
                    "max": round(max(latencies_ms), 3) if latencies_ms else 0.0,
                    # L-08: nearest-rank p99 on a small sample is
                    # the sample maximum, not a tail estimate;
                    # label it with its sample size.
                    "samples": len(latencies_ms),
                    "percentile_method": "nearest-rank",
                    "p99_note_ar": (
                        f"p99 على {len(latencies_ms)} عينة بطريقة "
                        "nearest-rank يساوي max العينة نفسه؛ ليس "
                        "تقدير ذيل إحصائيًا"
                        if len(latencies_ms) < 100 else
                        f"p99 على {len(latencies_ms)} عينة "
                        "nearest-rank"),
                },
                "isolation": isolation,
                "quota": quota,
                "checks": checks,
                "task_counts": status["task_counts"],
                "effects_recorded": status["effects_recorded"],
                "audit": status["audit"],
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
                "limits_ar": [
                    "المنسق كاتب واحد؛ لا إجماع ولا قاعدة موزعة",
                    "العقد على مضيف واحد؛ الشبكة والأجهزة الحقيقية غير مختبرة",
                    "الهوية HMAC محلية؛ لا KMS/HSM/IdP",
                    "الحصص بأسعار مُعدّة محليًا؛ لا مزود حقيقي بمفاتيح",
                    "مصب الأثر ملف محلي: سياج fencing بقوة المصب نفسه؛ "
                    "النظام الخارجي الحقيقي يجب أن يفرض الرمز أو يوفّر probe",
                ],
            }
            return report
        finally:
            for proc in processes.values():
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        proc.kill()
            server.shutdown()
            server.server_close()
            coordinator.close()


def format_cluster_ar(report: dict[str, Any]) -> str:
    lines = [
        "اختبار عنقود UAO المحلي متعدد العقد: "
        + ("ناجح ✓" if report.get("ok") else "فاشل ✗"),
        report.get("scope_ar", ""),
        f"- العقد: {report.get('nodes')}، العقدة المقتولة: "
        f"{report.get('killed_node')}، الأثر المسجل: "
        f"{report.get('effect_count')} مرة واحدة",
        f"- الحمل: {report.get('load_completed')}/{report.get('load_tasks')} "
        f"مهمة، p95={report.get('latency_ms', {}).get('p95')}ms، "
        f"p99={report.get('latency_ms', {}).get('p99')}ms "
        f"({report.get('latency_ms', {}).get('p99_note_ar', '')})",
        f"- التدقيق: {report.get('audit')}",
    ]
    for name, ok in (report.get("checks") or {}).items():
        lines.append(f"  - {name}: {'✓' if ok else '✗'}")
    for limit in report.get("limits_ar") or []:
        lines.append(f"- حد صريح: {limit}")
    return "\n".join(lines)
