"""Durable local state for UAO, backed by SQLite (standard library only).

The store is deliberately single-writer: opening a writable store takes an
exclusive advisory lock for the lifetime of the object.  That makes restart
recovery sound -- any attempt still ``prepared`` or ``running`` when a new
writable store opens cannot belong to a live process, so the gateway can
fail closed by treating it as an unknown outcome instead of re-dispatching.

Schema version 1 is the first durable schema.  Unknown versions, failed
integrity checks, malformed JSON payloads, and broken audit chains all
fail closed with :class:`StorageError`.
"""

from __future__ import annotations

import fcntl
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from .canonical import canonical_json, digest, jsonable
from .errors import StorageError
from .models import (
    CapabilityClaim,
    Component,
    ComponentKind,
    CredentialRef,
    Deployment,
    Endpoint,
    LifecycleState,
    Operation,
    Provider,
    SideEffect,
)

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS providers (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS components (
    id TEXT NOT NULL,
    version TEXT NOT NULL,
    state TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (id, version)
);
CREATE TABLE IF NOT EXISTS deployments (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS capability_claims (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credential_refs (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    id TEXT PRIMARY KEY,
    scoped_idempotency_key TEXT NOT NULL UNIQUE,
    action_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reconciliation_cases (
    id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    sequence INTEGER PRIMARY KEY,
    event_digest TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS demo_notes (
    note_id TEXT PRIMARY KEY,
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_status ON attempts(status);
CREATE INDEX IF NOT EXISTS idx_cases_attempt ON reconciliation_cases(attempt_id, status);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
"""

_TABLES = {
    "providers",
    "components",
    "deployments",
    "endpoints",
    "capability_claims",
    "credential_refs",
    "grants",
    "approvals",
    "attempts",
    "reconciliation_cases",
    "audit_events",
    "demo_notes",
    "metadata",
}


def _parse_datetime(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _loads(payload_json: str, *, what: str) -> dict[str, Any]:
    try:
        value = json.loads(payload_json)
    except (TypeError, ValueError) as exc:
        raise StorageError(f"corrupt {what} payload in state store") from exc
    if not isinstance(value, dict):
        raise StorageError(f"corrupt {what} payload in state store: expected object")
    return value


def _dumps(value: Any) -> str:
    return canonical_json(jsonable(value))


class SQLiteStore:
    """Single-writer SQLite state store with explicit schema versioning."""

    def __init__(self, path: str | Path, *, read_only: bool = False) -> None:
        self.path = Path(path).expanduser()
        self.read_only = read_only
        self._lock_handle: Any | None = None
        self._transaction_depth = 0
        self._closed = False

        if read_only:
            if not self.path.is_file():
                raise StorageError(f"state store does not exist: {self.path}")
            uri = f"file:{self.path.resolve()}?mode=ro"
            try:
                self._conn = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None)
            except sqlite3.Error as exc:
                raise StorageError(f"cannot open state store {self.path}: {exc}") from exc
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._acquire_lock()
            try:
                self._conn = sqlite3.connect(
                    str(self.path), timeout=5.0, isolation_level=None
                )
            except sqlite3.Error as exc:
                self._release_lock()
                raise StorageError(f"cannot open state store {self.path}: {exc}") from exc

        try:
            self._conn.row_factory = sqlite3.Row
            try:
                self._conn.execute("PRAGMA foreign_keys = ON")
                self._conn.execute("PRAGMA busy_timeout = 5000")
                if not read_only:
                    self._conn.execute("PRAGMA journal_mode = WAL")
                    self._conn.execute("PRAGMA synchronous = FULL")
            except sqlite3.Error as exc:
                raise StorageError(
                    f"state store is corrupt or not SQLite: {exc}"
                ) from exc
            self._initialise_or_validate()
            if not read_only:
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
        except Exception:
            self._conn.close()
            self._release_lock()
            raise

    # -- lifecycle -----------------------------------------------------
    def _acquire_lock(self) -> None:
        lock_path = self.path.with_name(self.path.name + ".lock")
        handle = open(lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise StorageError(
                f"state store {self.path} is already open by a live writer; "
                "refusing a second writer"
            ) from exc
        self._lock_handle = handle

    def _release_lock(self) -> None:
        if self._lock_handle is not None:
            try:
                fcntl.flock(self._lock_handle.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_handle.close()
                self._lock_handle = None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._conn.close()
        finally:
            self._release_lock()

    def checkpoint(self) -> None:
        """Fold the WAL back into the main file and truncate it.

        Additive helper for callers that need a stable on-disk size (for
        example the local benchmark); it changes no logical state.
        """

        self._ensure_open()
        if self.read_only:
            raise StorageError("state store is read-only")
        try:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error as exc:
            raise StorageError(f"state store checkpoint failed: {exc}") from exc

    def __enter__(self) -> "SQLiteStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if self._closed:
            raise StorageError("state store is closed")

    # -- schema --------------------------------------------------------
    def _initialise_or_validate(self) -> None:
        try:
            integrity = self._conn.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.Error as exc:
            raise StorageError(f"state store is corrupt or not SQLite: {exc}") from exc
        if integrity != "ok":
            raise StorageError(f"state store integrity check failed: {integrity}")

        try:
            tables = {
                row[0]
                for row in self._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            user_version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error as exc:
            raise StorageError(f"state store is corrupt or not SQLite: {exc}") from exc

        if not tables:
            if self.read_only:
                raise StorageError("state store is empty and uninitialised")
            if user_version not in (0, SCHEMA_VERSION):
                raise StorageError(f"unsupported state schema version: {user_version}")
            with self.transaction():
                # executescript() would implicitly commit, so run the DDL
                # statements inside this transaction explicitly.
                for statement in _SCHEMA.split(";"):
                    if statement.strip():
                        self._conn.execute(statement)
                self._conn.execute(
                    "INSERT INTO metadata(key, value) VALUES('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
                self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            return

        missing = _TABLES - tables
        if missing:
            raise StorageError(
                "state store schema is incomplete; missing tables: "
                + ", ".join(sorted(missing))
            )
        try:
            row = self._conn.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()
        except sqlite3.Error as exc:
            raise StorageError(f"state store metadata is corrupt: {exc}") from exc
        if row is None:
            raise StorageError("state store has no schema version; refusing to guess")
        try:
            version = int(row[0])
        except (TypeError, ValueError) as exc:
            raise StorageError("state store schema version is corrupt") from exc
        if version != SCHEMA_VERSION or user_version != SCHEMA_VERSION:
            raise StorageError(
                f"unsupported state schema version: metadata={version}, "
                f"user_version={user_version}, supported={SCHEMA_VERSION}"
            )

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Re-entrant immediate transaction; nested blocks join the outer one."""
        self._ensure_open()
        if self.read_only:
            raise StorageError("state store is read-only")
        if self._transaction_depth:
            self._transaction_depth += 1
            try:
                yield
            finally:
                self._transaction_depth -= 1
            return
        try:
            self._conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            raise StorageError(f"cannot begin state transaction: {exc}") from exc
        self._transaction_depth = 1
        try:
            yield
        except BaseException:
            self._transaction_depth = 0
            self._conn.execute("ROLLBACK")
            raise
        else:
            self._transaction_depth = 0
            try:
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                raise StorageError(f"cannot commit state transaction: {exc}") from exc

    def _execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        self._ensure_open()
        try:
            return self._conn.execute(sql, params)
        except sqlite3.IntegrityError:
            raise
        except sqlite3.Error as exc:
            raise StorageError(f"state store operation failed: {exc}") from exc

    def _save_simple(self, table: str, entity_id: str, value: Any) -> None:
        with self.transaction():
            self._execute(
                f"INSERT INTO {table}(id, payload_json) VALUES(?, ?) "
                "ON CONFLICT(id) DO UPDATE SET payload_json=excluded.payload_json",
                (entity_id, _dumps(value)),
            )

    def _load_simple(self, table: str, what: str) -> list[dict[str, Any]]:
        rows = self._execute(f"SELECT payload_json FROM {table} ORDER BY id").fetchall()
        return [_loads(row[0], what=what) for row in rows]

    # -- registry entities ---------------------------------------------
    def save_provider(self, provider: Provider) -> None:
        self._save_simple("providers", provider.id, provider)

    def load_providers(self) -> list[Provider]:
        return [Provider(**data) for data in self._load_simple("providers", "provider")]

    def save_component(self, component: Component) -> None:
        with self.transaction():
            self._execute(
                "INSERT INTO components(id, version, state, payload_json) VALUES(?, ?, ?, ?) "
                "ON CONFLICT(id, version) DO UPDATE SET state=excluded.state, "
                "payload_json=excluded.payload_json",
                (
                    component.id,
                    component.version,
                    component.state.value,
                    _dumps(component),
                ),
            )

    def load_components(self) -> list[Component]:
        rows = self._execute(
            "SELECT payload_json FROM components ORDER BY id, version"
        ).fetchall()
        components: list[Component] = []
        for row in rows:
            data = _loads(row[0], what="component")
            try:
                operations = tuple(
                    Operation(
                        id=op["id"],
                        component_id=op["component_id"],
                        name=op["name"],
                        side_effect=SideEffect(op["side_effect"]),
                        required_scopes=frozenset(op.get("required_scopes", [])),
                        approval_required=bool(op.get("approval_required", False)),
                        idempotency_required=bool(op.get("idempotency_required", True)),
                        reversible=bool(op.get("reversible", False)),
                    )
                    for op in data.get("operations", [])
                )
                components.append(
                    Component(
                        id=data["id"],
                        kind=ComponentKind(data["kind"]),
                        name=data["name"],
                        version=data["version"],
                        provider_id=data.get("provider_id", "local"),
                        owner=data.get("owner", "local"),
                        description=data.get("description", ""),
                        operations=operations,
                        state=LifecycleState(data["state"]),
                        source_ref=data.get("source_ref", "local"),
                        manifest_digest=data.get("manifest_digest", ""),
                        submitted_by=data.get("submitted_by", ""),
                        manifest=data.get("manifest", {}) or {},
                        history=[tuple(item) for item in data.get("history", [])],
                        lifecycle_events=list(data.get("lifecycle_events", [])),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageError(f"corrupt component payload in state store: {exc}") from exc
        return components

    def save_deployment(self, deployment: Deployment) -> None:
        self._save_simple("deployments", deployment.id, deployment)

    def load_deployments(self) -> list[Deployment]:
        out = []
        for data in self._load_simple("deployments", "deployment"):
            data = dict(data)
            data["state"] = LifecycleState(data["state"])
            out.append(Deployment(**data))
        return out

    def save_endpoint(self, endpoint: Endpoint) -> None:
        self._save_simple("endpoints", endpoint.id, endpoint)

    def load_endpoints(self) -> list[Endpoint]:
        return [Endpoint(**data) for data in self._load_simple("endpoints", "endpoint")]

    def save_claim(self, claim: CapabilityClaim) -> None:
        self._save_simple("capability_claims", claim.id, claim)

    def load_claims(self) -> list[CapabilityClaim]:
        out = []
        for data in self._load_simple("capability_claims", "capability claim"):
            data = dict(data)
            data["evidence_refs"] = tuple(data.get("evidence_refs", []))
            out.append(CapabilityClaim(**data))
        return out

    def save_credential_ref(self, credential: CredentialRef) -> None:
        self._save_simple("credential_refs", credential.id, credential)

    def load_credential_refs(self) -> list[CredentialRef]:
        out = []
        for data in self._load_simple("credential_refs", "credential ref"):
            data = dict(data)
            data["scopes"] = frozenset(data.get("scopes", []))
            out.append(CredentialRef(**data))
        return out

    # -- grants / approvals --------------------------------------------
    def save_grant(self, grant: Any) -> None:
        self._save_simple("grants", grant.id, grant)

    def load_grants(self) -> list[Any]:
        from .security import DelegationGrant

        grants = []
        for data in self._load_simple("grants", "grant"):
            try:
                grants.append(
                    DelegationGrant(
                        id=data["id"],
                        issuer=data["issuer"],
                        subject=data["subject"],
                        operations=frozenset(data["operations"]),
                        resources=tuple(data["resources"]),
                        scopes=frozenset(data.get("scopes", [])),
                        expires_at=_parse_datetime(data["expires_at"]),
                        max_calls=int(data["max_calls"]),
                        depth_remaining=int(data["depth_remaining"]),
                        tenant_id=data.get("tenant_id", "tenant-local"),
                        deployment_id=data.get("deployment_id", "deployment-local"),
                        context_pack_id=data.get("context_pack_id", ""),
                        parent_grant_id=data.get("parent_grant_id"),
                        budget_units=int(data.get("budget_units", 100)),
                        status=data.get("status", "active"),
                        issued_at=_parse_datetime(data.get("issued_at")),
                        calls_used=int(data.get("calls_used", 0)),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageError(f"corrupt grant payload in state store: {exc}") from exc
        return grants

    def save_approval(self, approval: Any) -> None:
        with self.transaction():
            self._execute(
                "INSERT INTO approvals(id, status, action_digest, payload_json) "
                "VALUES(?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "status=excluded.status, action_digest=excluded.action_digest, "
                "payload_json=excluded.payload_json",
                (approval.id, approval.status, approval.action_digest, _dumps(approval)),
            )

    def consume_approval_row(self, approval: Any) -> None:
        """Conditional one-time consumption; fails if already consumed."""
        with self.transaction():
            cursor = self._execute(
                "UPDATE approvals SET status='consumed', payload_json=? "
                "WHERE id=? AND status='approved' AND action_digest=?",
                (_dumps(approval), approval.id, approval.action_digest),
            )
            if cursor.rowcount != 1:
                raise StorageError("approval consumption lost a race or was already consumed")

    def load_approvals(self) -> list[Any]:
        from .security import Approval

        approvals = []
        rows = self._execute(
            "SELECT payload_json FROM approvals ORDER BY id"
        ).fetchall()
        for row in rows:
            data = _loads(row[0], what="approval")
            try:
                approvals.append(
                    Approval(
                        id=data["id"],
                        action_digest=data["action_digest"],
                        requested_by=data["requested_by"],
                        summary=data.get("summary", ""),
                        expires_at=_parse_datetime(data["expires_at"]),
                        approver=data.get("approver"),
                        status=data.get("status", "pending"),
                        created_at=_parse_datetime(data.get("created_at")),
                        consumed_at=_parse_datetime(data.get("consumed_at")),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageError(f"corrupt approval payload in state store: {exc}") from exc
        return approvals

    # -- attempts / reconciliation -------------------------------------
    def insert_attempt(self, attempt: Any, scoped_key: str) -> None:
        with self.transaction():
            self._execute(
                "INSERT INTO attempts(id, scoped_idempotency_key, action_digest, status, payload_json) "
                "VALUES(?, ?, ?, ?, ?)",
                (
                    attempt.id,
                    scoped_key,
                    attempt.action_digest,
                    attempt.status,
                    _dumps(attempt),
                ),
            )

    def save_attempt(self, attempt: Any, scoped_key: str) -> None:
        with self.transaction():
            self._execute(
                "INSERT INTO attempts(id, scoped_idempotency_key, action_digest, status, payload_json) "
                "VALUES(?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "status=excluded.status, payload_json=excluded.payload_json",
                (
                    attempt.id,
                    scoped_key,
                    attempt.action_digest,
                    attempt.status,
                    _dumps(attempt),
                ),
            )

    def load_attempts(self) -> list[tuple[str, Any]]:
        from .gateway import ToolCallAttempt

        out: list[tuple[str, Any]] = []
        rows = self._execute(
            "SELECT scoped_idempotency_key, payload_json FROM attempts ORDER BY id"
        ).fetchall()
        for scoped_key, payload_json in rows:
            data = _loads(payload_json, what="attempt")
            try:
                attempt = ToolCallAttempt(
                    id=data["id"],
                    actor=data["actor"],
                    operation_key=data["operation_key"],
                    resource=data["resource"],
                    action_digest=data["action_digest"],
                    idempotency_key=data["idempotency_key"],
                    status=data.get("status", "prepared"),
                    result=data.get("result"),
                    error=data.get("error"),
                    policy_decision_id=data.get("policy_decision_id"),
                    approval_id=data.get("approval_id"),
                    created_at=_parse_datetime(data.get("created_at")),
                    updated_at=_parse_datetime(data.get("updated_at")),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageError(f"corrupt attempt payload in state store: {exc}") from exc
            out.append((scoped_key, attempt))
        return out

    def save_case(self, case: Any) -> None:
        with self.transaction():
            self._execute(
                "INSERT INTO reconciliation_cases(id, attempt_id, status, payload_json) "
                "VALUES(?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "status=excluded.status, payload_json=excluded.payload_json",
                (case.id, case.attempt_id, case.status, _dumps(case)),
            )

    def load_cases(self) -> list[Any]:
        from .gateway import ReconciliationCase

        cases = []
        rows = self._execute(
            "SELECT payload_json FROM reconciliation_cases ORDER BY id"
        ).fetchall()
        for row in rows:
            data = _loads(row[0], what="reconciliation case")
            try:
                cases.append(
                    ReconciliationCase(
                        id=data["id"],
                        attempt_id=data["attempt_id"],
                        status=data.get("status", "open"),
                        owner=data.get("owner", "operator"),
                        evidence_refs=tuple(data.get("evidence_refs", [])),
                        resolution=data.get("resolution"),
                        opened_at=_parse_datetime(data.get("opened_at")),
                        due_at=_parse_datetime(data.get("due_at")),
                        resolved_at=_parse_datetime(data.get("resolved_at")),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageError(
                    f"corrupt reconciliation payload in state store: {exc}"
                ) from exc
        return cases

    # -- audit ----------------------------------------------------------
    def append_audit_event(self, event: Any) -> None:
        with self.transaction():
            self._execute(
                "INSERT INTO audit_events(sequence, event_digest, payload_json) VALUES(?, ?, ?)",
                (event.sequence, event.event_digest, _dumps(event)),
            )

    def load_audit_events(self) -> list[Any]:
        from .security import AuditEvent

        events = []
        rows = self._execute(
            "SELECT payload_json FROM audit_events ORDER BY sequence"
        ).fetchall()
        for row in rows:
            data = _loads(row[0], what="audit event")
            try:
                events.append(
                    AuditEvent(
                        sequence=int(data["sequence"]),
                        event_type=data["event_type"],
                        actor=data["actor"],
                        subject=data["subject"],
                        payload=data.get("payload", {}),
                        previous_digest=data["previous_digest"],
                        event_digest=data["event_digest"],
                        occurred_at=_parse_datetime(data.get("occurred_at")),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageError(f"corrupt audit payload in state store: {exc}") from exc
        return events

    def verify_audit_chain(self) -> bool:
        previous = "sha256:" + "0" * 64
        for expected, event in enumerate(self.load_audit_events(), start=1):
            if event.sequence != expected or event.previous_digest != previous:
                return False
            recomputed = digest(
                {
                    "sequence": event.sequence,
                    "event_type": event.event_type,
                    "actor": event.actor,
                    "subject": event.subject,
                    "payload": event.payload,
                    "previous_digest": event.previous_digest,
                    "occurred_at": event.occurred_at,
                }
            )
            if recomputed != event.event_digest:
                return False
            previous = event.event_digest
        return True

    # -- demo notes -----------------------------------------------------
    def load_demo_notes(self) -> tuple[dict[str, str], int]:
        notes = {
            row[0]: row[1]
            for row in self._execute("SELECT note_id, text FROM demo_notes").fetchall()
        }
        row = self._execute(
            "SELECT value FROM metadata WHERE key='demo_note_counter'"
        ).fetchone()
        counter = int(row[0]) if row else 0
        return notes, counter

    def save_demo_note(self, note_id: str, text: str, counter: int) -> None:
        with self.transaction():
            self._execute(
                "INSERT INTO demo_notes(note_id, text) VALUES(?, ?) "
                "ON CONFLICT(note_id) DO UPDATE SET text=excluded.text",
                (note_id, text),
            )
            self._execute(
                "INSERT INTO metadata(key, value) VALUES('demo_note_counter', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(counter),),
            )

    def delete_demo_note(self, note_id: str) -> bool:
        with self.transaction():
            cursor = self._execute("DELETE FROM demo_notes WHERE note_id=?", (note_id,))
            return cursor.rowcount == 1

    # -- summary --------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        def count(table: str) -> int:
            return int(self._execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

        def by_status(table: str) -> dict[str, int]:
            return {
                row[0]: int(row[1])
                for row in self._execute(
                    f"SELECT status, COUNT(*) FROM {table} GROUP BY status ORDER BY status"
                ).fetchall()
            }

        components_by_state = {
            row[0]: int(row[1])
            for row in self._execute(
                "SELECT state, COUNT(*) FROM components GROUP BY state ORDER BY state"
            ).fetchall()
        }
        return {
            "path": str(self.path),
            "schema_version": SCHEMA_VERSION,
            "read_only": self.read_only,
            "components": count("components"),
            "components_by_state": components_by_state,
            "grants": count("grants"),
            "approvals": count("approvals"),
            "approvals_by_status": by_status("approvals"),
            "attempts": count("attempts"),
            "attempts_by_status": by_status("attempts"),
            "reconciliation_cases": count("reconciliation_cases"),
            "reconciliation_by_status": by_status("reconciliation_cases"),
            "audit_events": count("audit_events"),
            "audit_chain_valid": self.verify_audit_chain(),
            "demo_notes": count("demo_notes"),
        }
