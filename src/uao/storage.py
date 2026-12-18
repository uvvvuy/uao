"""Durable local state for UAO, backed by SQLite (standard library only).

The store is deliberately single-writer: opening a writable store takes an
exclusive advisory lock for the lifetime of the object.  That makes restart
recovery sound -- any attempt still ``prepared`` or ``running`` when a new
writable store opens cannot belong to a live process, so the gateway can
fail closed by treating it as an unknown outcome instead of re-dispatching.

Schema version 3 adds signed-envelope nonce, webhook-event, and ops
records; version 1/2 stores are migrated in place by a writable open.  Unknown versions, failed
integrity checks, malformed JSON payloads, and broken audit chains all
fail closed with :class:`StorageError`.
"""

from __future__ import annotations

import fcntl
import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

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

SCHEMA_VERSION = 3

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
CREATE TABLE IF NOT EXISTS orchestration_plans (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS orchestration_tasks (
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS human_tasks (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    assignee TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS capability_health (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS signed_nonces (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_events (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ops_events (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_status ON attempts(status);
CREATE INDEX IF NOT EXISTS idx_cases_attempt ON reconciliation_cases(attempt_id, status);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE INDEX IF NOT EXISTS idx_orch_tasks_plan ON orchestration_tasks(plan_id, status);
CREATE INDEX IF NOT EXISTS idx_human_tasks_assignee ON human_tasks(assignee, status);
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
    "orchestration_plans",
    "orchestration_tasks",
    "human_tasks",
    "capability_health",
    "signed_nonces",
    "webhook_events",
    "ops_events",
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


def _bad(what: str, field: str) -> StorageError:
    return StorageError(f"corrupt {what} payload in state store: invalid {field}")


def _req_str(data: dict[str, Any], field: str, what: str) -> str:
    value = data.get(field)
    if not isinstance(value, str):
        raise _bad(what, field)
    return value


def _opt_str(data: dict[str, Any], field: str, what: str, default: str = "") -> str:
    value = data.get(field, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise _bad(what, field)
    return value


def _req_bool(data: dict[str, Any], field: str, what: str, default: bool = False) -> bool:
    value = data.get(field, default)
    if not isinstance(value, bool):
        raise _bad(what, field)
    return value


def _req_int(data: dict[str, Any], field: str, what: str, default: int | None = None) -> int:
    value = data.get(field, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise _bad(what, field)
    return value


def _str_list(data: dict[str, Any], field: str, what: str) -> list[str]:
    value = data.get(field, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _bad(what, field)
    return list(value)


def _parse_datetime_strict(value: Any, what: str, field: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise _bad(what, field)
    try:
        parsed = _parse_datetime(value)
    except ValueError as exc:
        raise _bad(what, field) from exc
    if parsed is None or parsed.tzinfo is None:
        raise _bad(what, field)
    return parsed


class SQLiteStore:
    """Single-writer SQLite state store with explicit schema versioning."""

    def __init__(self, path: str | Path, *, read_only: bool = False) -> None:
        self.path = Path(path).expanduser()
        self.read_only = read_only
        self._lock_handle: Any | None = None
        self._transaction_depth = 0
        self._transaction_owner: int | None = None
        self._lock = threading.RLock()
        self._closed = False

        if read_only:
            if not self.path.is_file():
                raise StorageError(f"state store does not exist: {self.path}")
            uri = f"file:{quote(str(self.path.resolve()))}?mode=ro"
            try:
                self._conn = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
            except sqlite3.Error as exc:
                raise StorageError(f"cannot open state store {self.path}: {exc}") from exc
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._acquire_lock()
            if not self.path.exists():
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
            self._secure_files()
            try:
                self._conn = sqlite3.connect(
                    str(self.path), timeout=5.0, isolation_level=None,
                    check_same_thread=False,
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
            self._secure_files()
        except Exception:
            self._conn.close()
            self._release_lock()
            raise

    # -- lifecycle -----------------------------------------------------
    def _secure_files(self) -> None:
        """DB/WAL/SHM/lock are owner-only whenever they exist."""
        for suffix in ("", "-wal", "-shm", ".lock"):
            candidate = Path(str(self.path) + suffix)
            try:
                if candidate.is_file() and not candidate.is_symlink():
                    os.chmod(candidate, 0o600)
            except OSError:
                pass

    def _acquire_lock(self) -> None:
        lock_path = self.path.with_name(self.path.name + ".lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        handle = os.fdopen(fd, "a+", encoding="utf-8")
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
            self._secure_files()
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
        if version in (1, 2) and user_version == version and not self.read_only:
            # v1/v2 -> v3: additive tables only; existing rows are untouched.
            with self.transaction():
                for statement in _SCHEMA.split(";"):
                    if statement.strip():
                        self._conn.execute(statement)
                self._conn.execute(
                    "UPDATE metadata SET value=? WHERE key='schema_version'",
                    (str(SCHEMA_VERSION),),
                )
                self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            version = SCHEMA_VERSION
            user_version = SCHEMA_VERSION
            tables = {
                row[0]
                for row in self._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        missing = _TABLES - tables
        if missing:
            raise StorageError(
                "state store schema is incomplete; missing tables: "
                + ", ".join(sorted(missing))
            )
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
        ident = threading.get_ident()
        if self._transaction_depth and self._transaction_owner == ident:
            self._transaction_depth += 1
            try:
                yield
            finally:
                self._transaction_depth -= 1
            return
        # One in-process writer at a time; the RLock is held for the whole
        # transaction so concurrent gateway threads cannot interleave rows.
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise StorageError(f"cannot begin state transaction: {exc}") from exc
            self._transaction_depth = 1
            self._transaction_owner = ident
            try:
                yield
            except BaseException:
                self._transaction_depth = 0
                self._transaction_owner = None
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._transaction_depth = 0
                self._transaction_owner = None
                try:
                    self._conn.execute("COMMIT")
                except sqlite3.Error as exc:
                    raise StorageError(f"cannot commit state transaction: {exc}") from exc
                self._secure_files()

    def _execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        self._ensure_open()
        try:
            with self._lock:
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

    def _insert_simple(self, table: str, entity_id: str, value: Any) -> None:
        with self.transaction():
            try:
                self._execute(
                    f"INSERT INTO {table}(id, payload_json) VALUES(?, ?)",
                    (entity_id, _dumps(value)),
                )
            except sqlite3.IntegrityError as exc:
                raise StorageError(
                    f"{table} record already exists: {entity_id}"
                ) from exc

    def _load_simple(self, table: str, what: str) -> list[dict[str, Any]]:
        rows = self._execute(
            f"SELECT id, payload_json FROM {table} ORDER BY id"
        ).fetchall()
        out = []
        for row_id, payload_json in rows:
            data = _loads(payload_json, what=what)
            if data.get("id") != row_id:
                raise StorageError(
                    f"corrupt {what} payload in state store: id column mismatch"
                )
            out.append(data)
        return out

    def _load_simple_legacy(self, table: str, what: str) -> list[dict[str, Any]]:
        rows = self._execute(f"SELECT payload_json FROM {table} ORDER BY id").fetchall()
        return [_loads(row[0], what=what) for row in rows]

    # -- registry entities ---------------------------------------------
    def save_provider(self, provider: Provider) -> None:
        self._save_simple("providers", provider.id, provider)

    def insert_provider(self, provider: Provider) -> None:
        self._insert_simple("providers", provider.id, provider)

    def load_providers(self) -> list[Provider]:
        return [
            Provider(id=_req_str(d, "id", "provider"),
                     name=_req_str(d, "name", "provider"))
            for d in self._load_simple("providers", "provider")
        ]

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

    def insert_component(self, component: Component) -> None:
        with self.transaction():
            try:
                self._execute(
                    "INSERT INTO components(id, version, state, payload_json) "
                    "VALUES(?, ?, ?, ?)",
                    (component.id, component.version,
                     component.state.value, _dumps(component)),
                )
            except sqlite3.IntegrityError as exc:
                raise StorageError(
                    f"component already exists: {component.id}@{component.version}"
                ) from exc

    def load_components(self) -> list[Component]:
        rows = self._execute(
            "SELECT id, version, state, payload_json FROM components ORDER BY id, version"
        ).fetchall()
        components: list[Component] = []
        for row_id, row_version, row_state, payload_json in rows:
            data = _loads(payload_json, what="component")
            try:
                if (data.get("id"), data.get("version"), data.get("state")) != (
                    row_id, row_version, row_state
                ):
                    raise _bad("component", "id/version/state columns")
                raw_ops = data.get("operations", [])
                if not isinstance(raw_ops, list) or not all(
                    isinstance(op, dict) for op in raw_ops
                ):
                    raise _bad("component", "operations")
                operations = tuple(
                    Operation(
                        id=_req_str(op, "id", "operation"),
                        component_id=_req_str(op, "component_id", "operation"),
                        name=_req_str(op, "name", "operation"),
                        side_effect=SideEffect(_req_str(op, "side_effect", "operation")),
                        required_scopes=frozenset(_str_list(op, "required_scopes", "operation")),
                        approval_required=_req_bool(op, "approval_required", "operation"),
                        idempotency_required=_req_bool(op, "idempotency_required", "operation", True),
                        reversible=_req_bool(op, "reversible", "operation"),
                        approval_mode=_opt_str(op, "approval_mode", "operation"),
                        dual_approval_required=_req_bool(op, "dual_approval_required", "operation"),
                        manifest_side_effect=_opt_str(op, "manifest_side_effect", "operation"),
                        resource_patterns=tuple(_str_list(op, "resource_patterns", "operation")),
                        data_classes=tuple(_str_list(op, "data_classes", "operation")),
                    )
                    for op in raw_ops
                )
                manifest = data.get("manifest", {})
                if not isinstance(manifest, dict):
                    raise _bad("component", "manifest")
                history_raw = data.get("history", [])
                if not isinstance(history_raw, list) or not all(
                    isinstance(item, list) and len(item) == 3
                    and all(isinstance(x, str) for x in item)
                    for item in history_raw
                ):
                    raise _bad("component", "history")
                events_raw = data.get("lifecycle_events", [])
                if not isinstance(events_raw, list) or not all(
                    isinstance(item, dict) for item in events_raw
                ):
                    raise _bad("component", "lifecycle_events")
                components.append(
                    Component(
                        id=_req_str(data, "id", "component"),
                        kind=ComponentKind(_req_str(data, "kind", "component")),
                        name=_req_str(data, "name", "component"),
                        version=_req_str(data, "version", "component"),
                        provider_id=_opt_str(data, "provider_id", "component", "local"),
                        owner=_opt_str(data, "owner", "component", "local"),
                        description=_opt_str(data, "description", "component"),
                        operations=operations,
                        state=LifecycleState(_req_str(data, "state", "component")),
                        source_ref=_opt_str(data, "source_ref", "component", "local"),
                        manifest_digest=_opt_str(data, "manifest_digest", "component"),
                        submitted_by=_opt_str(data, "submitted_by", "component"),
                        manifest=manifest,
                        history=[tuple(item) for item in history_raw],
                        lifecycle_events=list(events_raw),
                    )
                )
            except StorageError:
                raise
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageError(f"corrupt component payload in state store: {exc}") from exc
        return components

    def save_deployment(self, deployment: Deployment) -> None:
        self._save_simple("deployments", deployment.id, deployment)

    def insert_deployment(self, deployment: Deployment) -> None:
        self._insert_simple("deployments", deployment.id, deployment)

    def load_deployments(self) -> list[Deployment]:
        out = []
        for data in self._load_simple("deployments", "deployment"):
            try:
                out.append(Deployment(
                    id=_req_str(data, "id", "deployment"),
                    component_id=_req_str(data, "component_id", "deployment"),
                    component_version=_req_str(data, "component_version", "deployment"),
                    environment=_opt_str(data, "environment", "deployment", "local"),
                    state=LifecycleState(_opt_str(data, "state", "deployment", "DISCOVERED")),
                ))
            except (TypeError, ValueError) as exc:
                raise StorageError(f"corrupt deployment payload: {exc}") from exc
        return out

    def save_endpoint(self, endpoint: Endpoint) -> None:
        self._save_simple("endpoints", endpoint.id, endpoint)

    def insert_endpoint(self, endpoint: Endpoint) -> None:
        self._insert_simple("endpoints", endpoint.id, endpoint)

    def load_endpoints(self) -> list[Endpoint]:
        return [
            Endpoint(
                id=_req_str(d, "id", "endpoint"),
                deployment_id=_req_str(d, "deployment_id", "endpoint"),
                protocol=_req_str(d, "protocol", "endpoint"),
                address_ref=_req_str(d, "address_ref", "endpoint"),
            )
            for d in self._load_simple("endpoints", "endpoint")
        ]

    def save_claim(self, claim: CapabilityClaim) -> None:
        self._save_simple("capability_claims", claim.id, claim)

    def insert_claim(self, claim: CapabilityClaim) -> None:
        self._insert_simple("capability_claims", claim.id, claim)

    def load_claims(self) -> list[CapabilityClaim]:
        return [
            CapabilityClaim(
                id=_req_str(d, "id", "claim"),
                component_id=_req_str(d, "component_id", "claim"),
                component_version=_req_str(d, "component_version", "claim"),
                operation_id=_req_str(d, "operation_id", "claim"),
                compatibility_level=_opt_str(d, "compatibility_level", "claim", "L1"),
                evidence_refs=tuple(_str_list(d, "evidence_refs", "claim")),
            )
            for d in self._load_simple("capability_claims", "capability claim")
        ]

    def save_credential_ref(self, credential: CredentialRef) -> None:
        self._save_simple("credential_refs", credential.id, credential)

    def insert_credential_ref(self, credential: CredentialRef) -> None:
        self._insert_simple("credential_refs", credential.id, credential)

    def load_credential_refs(self) -> list[CredentialRef]:
        return [
            CredentialRef(
                id=_req_str(d, "id", "credential ref"),
                vault_ref=_req_str(d, "vault_ref", "credential ref"),
                scopes=frozenset(_str_list(d, "scopes", "credential ref")),
            )
            for d in self._load_simple("credential_refs", "credential ref")
        ]

    # -- grants / approvals --------------------------------------------
    def save_grant(self, grant: Any) -> None:
        record = jsonable(grant)
        if isinstance(record, dict):
            record.pop("parent_grant", None)  # ancestry is by id only
        self._save_simple("grants", grant.id, record)

    def load_grants(self) -> list[Any]:
        from .security import DelegationGrant

        grants = []
        for data in self._load_simple("grants", "grant"):
            try:
                status = _opt_str(data, "status", "grant", "active")
                if status not in {"active", "revoked", "exhausted"}:
                    raise _bad("grant", "status")
                parent_id = data.get("parent_grant_id")
                if parent_id is not None and not isinstance(parent_id, str):
                    raise _bad("grant", "parent_grant_id")
                expires = _parse_datetime_strict(data.get("expires_at"), "grant", "expires_at")
                issued = _parse_datetime_strict(data.get("issued_at"), "grant", "issued_at")
                if expires is None or issued is None:
                    raise _bad("grant", "timestamps")
                grant = DelegationGrant(
                    id=_req_str(data, "id", "grant"),
                    issuer=_req_str(data, "issuer", "grant"),
                    subject=_req_str(data, "subject", "grant"),
                    operations=frozenset(_str_list(data, "operations", "grant")),
                    resources=tuple(_str_list(data, "resources", "grant")),
                    scopes=frozenset(_str_list(data, "scopes", "grant")),
                    expires_at=expires,
                    max_calls=_req_int(data, "max_calls", "grant"),
                    depth_remaining=_req_int(data, "depth_remaining", "grant"),
                    tenant_id=_opt_str(data, "tenant_id", "grant", "tenant-local"),
                    deployment_id=_opt_str(data, "deployment_id", "grant", "deployment-local"),
                    context_pack_id=_opt_str(data, "context_pack_id", "grant"),
                    parent_grant_id=parent_id,
                    budget_units=_req_int(data, "budget_units", "grant", 100),
                    status=status,
                    issued_at=issued,
                    calls_used=_req_int(data, "calls_used", "grant", 0),
                    budget_used=_req_int(data, "budget_used", "grant", 0),
                )
                if (
                    grant.max_calls <= 0 or grant.budget_units <= 0
                    or grant.calls_used < 0 or grant.budget_used < 0
                    or grant.depth_remaining < 0 or not grant.operations
                    or not grant.resources
                ):
                    raise _bad("grant", "limits")
                grants.append(grant)
            except StorageError:
                raise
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
            "SELECT id, status, action_digest, payload_json FROM approvals ORDER BY id"
        ).fetchall()
        for row_id, row_status, row_digest, payload_json in rows:
            data = _loads(payload_json, what="approval")
            try:
                if (data.get("id"), data.get("status"), data.get("action_digest")) != (
                    row_id, row_status, row_digest
                ):
                    raise _bad("approval", "id/status/action_digest columns")
                status = _opt_str(data, "status", "approval", "pending")
                if status not in {"pending", "approved", "consumed", "rejected"}:
                    raise _bad("approval", "status")
                approver = data.get("approver")
                if approver is not None and not isinstance(approver, str):
                    raise _bad("approval", "approver")
                expires = _parse_datetime_strict(data.get("expires_at"), "approval", "expires_at")
                created = _parse_datetime_strict(data.get("created_at"), "approval", "created_at")
                if expires is None or created is None:
                    raise _bad("approval", "timestamps")
                required = _req_int(data, "required_approvals", "approval", 1)
                if required not in {1, 2}:
                    raise _bad("approval", "required_approvals")
                approvals.append(Approval(
                    id=_req_str(data, "id", "approval"),
                    action_digest=_req_str(data, "action_digest", "approval"),
                    requested_by=_req_str(data, "requested_by", "approval"),
                    summary=_opt_str(data, "summary", "approval"),
                    expires_at=expires,
                    approver=approver,
                    approvers=tuple(_str_list(data, "approvers", "approval")),
                    required_approvals=required,
                    status=status,
                    created_at=created,
                    consumed_at=_parse_datetime_strict(
                        data.get("consumed_at"), "approval", "consumed_at"
                    ),
                ))
            except StorageError:
                raise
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
            "SELECT id, scoped_idempotency_key, action_digest, status, payload_json "
            "FROM attempts ORDER BY id"
        ).fetchall()
        for row_id, scoped_key, row_digest, row_status, payload_json in rows:
            data = _loads(payload_json, what="attempt")
            try:
                if (data.get("id"), data.get("action_digest"), data.get("status")) != (
                    row_id, row_digest, row_status
                ):
                    raise _bad("attempt", "id/action_digest/status columns")
                status = _opt_str(data, "status", "attempt", "prepared")
                if status not in {"prepared", "running", "succeeded", "failed",
                                  "unknown_outcome", "reconciled"}:
                    raise _bad("attempt", "status")
                result = data.get("result")
                if result is not None and not isinstance(result, dict):
                    raise _bad("attempt", "result")
                for field_name in ("error", "policy_decision_id", "approval_id"):
                    if data.get(field_name) is not None and not isinstance(
                        data.get(field_name), str
                    ):
                        raise _bad("attempt", field_name)
                created = _parse_datetime_strict(data.get("created_at"), "attempt", "created_at")
                updated = _parse_datetime_strict(data.get("updated_at"), "attempt", "updated_at")
                if created is None or updated is None:
                    raise _bad("attempt", "timestamps")
                attempt = ToolCallAttempt(
                    id=_req_str(data, "id", "attempt"),
                    actor=_req_str(data, "actor", "attempt"),
                    operation_key=_req_str(data, "operation_key", "attempt"),
                    resource=_req_str(data, "resource", "attempt"),
                    action_digest=_req_str(data, "action_digest", "attempt"),
                    idempotency_key=_req_str(data, "idempotency_key", "attempt"),
                    status=status,
                    result=result,
                    error=data.get("error"),
                    policy_decision_id=data.get("policy_decision_id"),
                    approval_id=data.get("approval_id"),
                    created_at=created,
                    updated_at=updated,
                )
                expected_scoped = (
                    f"{attempt.actor}|{attempt.operation_key}|{attempt.idempotency_key}"
                )
                if scoped_key != expected_scoped:
                    raise _bad("attempt", "scoped_idempotency_key column")
            except StorageError:
                raise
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
            "SELECT id, attempt_id, status, payload_json "
            "FROM reconciliation_cases ORDER BY id"
        ).fetchall()
        for row_id, row_attempt, row_status, payload_json in rows:
            data = _loads(payload_json, what="reconciliation case")
            try:
                if (data.get("id"), data.get("attempt_id"), data.get("status")) != (
                    row_id, row_attempt, row_status
                ):
                    raise _bad("reconciliation case", "id/attempt_id/status columns")
                status = _opt_str(data, "status", "case", "open")
                if status not in {"open", "resolved_succeeded", "resolved_failed"}:
                    raise _bad("case", "status")
                resolution = data.get("resolution")
                if resolution is not None and resolution not in {"succeeded", "failed"}:
                    raise _bad("case", "resolution")
                opened = _parse_datetime_strict(data.get("opened_at"), "case", "opened_at")
                due = _parse_datetime_strict(data.get("due_at"), "case", "due_at")
                if opened is None or due is None:
                    raise _bad("case", "timestamps")
                cases.append(ReconciliationCase(
                    id=_req_str(data, "id", "case"),
                    attempt_id=_req_str(data, "attempt_id", "case"),
                    status=status,
                    owner=_opt_str(data, "owner", "case", "operator"),
                    evidence_refs=tuple(_str_list(data, "evidence_refs", "case")),
                    resolution=resolution,
                    opened_at=opened,
                    due_at=due,
                    resolved_at=_parse_datetime_strict(
                        data.get("resolved_at"), "case", "resolved_at"
                    ),
                ))
            except StorageError:
                raise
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
            "SELECT sequence, event_digest, payload_json FROM audit_events ORDER BY sequence"
        ).fetchall()
        for row_sequence, row_digest, payload_json in rows:
            data = _loads(payload_json, what="audit event")
            try:
                sequence = _req_int(data, "sequence", "audit event")
                if sequence != row_sequence or data.get("event_digest") != row_digest:
                    raise _bad("audit event", "sequence/event_digest columns")
                payload = data.get("payload", {})
                if not isinstance(payload, dict):
                    raise _bad("audit event", "payload")
                occurred = _parse_datetime_strict(
                    data.get("occurred_at"), "audit event", "occurred_at"
                )
                if occurred is None:
                    raise _bad("audit event", "occurred_at")
                events.append(AuditEvent(
                    sequence=sequence,
                    event_type=_req_str(data, "event_type", "audit event"),
                    actor=_req_str(data, "actor", "audit event"),
                    subject=_req_str(data, "subject", "audit event"),
                    payload=payload,
                    previous_digest=_req_str(data, "previous_digest", "audit event"),
                    event_digest=_req_str(data, "event_digest", "audit event"),
                    occurred_at=occurred,
                ))
            except StorageError:
                raise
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
        try:
            counter = int(row[0]) if row else 0
        except (TypeError, ValueError) as exc:
            raise StorageError("corrupt demo note counter") from exc
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in notes.items()):
            raise StorageError("corrupt demo notes payload")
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

    # -- orchestration / human tasks / health (schema v2) ----------------
    def save_record(self, table: str, record: dict[str, Any]) -> None:
        """Persist a JSON record in one of the v2 record tables."""
        if table not in {
            "orchestration_plans", "orchestration_tasks",
            "human_tasks", "capability_health",
            "signed_nonces", "webhook_events", "ops_events",
        }:
            raise StorageError(f"unknown record table: {table}")
        if not isinstance(record, dict) or not isinstance(record.get("id"), str) \
                or not record["id"]:
            raise StorageError("record id must be a non-empty string")
        record_id = record["id"]
        with self.transaction():
            if table == "orchestration_tasks":
                self._execute(
                    "INSERT INTO orchestration_tasks(id, plan_id, status, payload_json) "
                    "VALUES(?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                    "plan_id=excluded.plan_id, status=excluded.status, "
                    "payload_json=excluded.payload_json",
                    (record_id, _req_str(record, "plan_id", table), _req_str(record, "status", table), _dumps(record)),
                )
            elif table == "human_tasks":
                self._execute(
                    "INSERT INTO human_tasks(id, status, assignee, payload_json) "
                    "VALUES(?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                    "status=excluded.status, assignee=excluded.assignee, "
                    "payload_json=excluded.payload_json",
                    (record_id, _req_str(record, "status", table), _req_str(record, "assignee", table), _dumps(record)),
                )
            elif table == "orchestration_plans":
                self._execute(
                    "INSERT INTO orchestration_plans(id, status, payload_json) "
                    "VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                    "status=excluded.status, payload_json=excluded.payload_json",
                    (record_id, _req_str(record, "status", table), _dumps(record)),
                )
            else:
                # signed_nonces/webhook_events/ops_events/capability_health
                # share the (id, payload_json) shape; write to the named
                # table (previously nonces landed in capability_health
                # and replay protection vanished across restarts).
                self._execute(
                    f"INSERT INTO {table}(id, payload_json) VALUES(?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET payload_json=excluded.payload_json",
                    (record_id, _dumps(record)),
                )

    def insert_record(self, table: str, record: dict[str, Any]) -> None:
        """Insert-only variant (e.g. signed nonces must never overwrite)."""
        if table not in {
            "orchestration_plans", "orchestration_tasks",
            "human_tasks", "capability_health",
            "signed_nonces", "webhook_events", "ops_events",
        }:
            raise StorageError(f"unknown record table: {table}")
        if not isinstance(record, dict) or not isinstance(record.get("id"), str):
            raise StorageError("record id must be a string")
        columns = {
            "orchestration_tasks": ("id", "plan_id", "status", "payload_json"),
            "human_tasks": ("id", "status", "assignee", "payload_json"),
            "orchestration_plans": ("id", "status", "payload_json"),
        }.get(table, ("id", "payload_json"))
        values: list[Any] = [record["id"]]
        for column in columns[1:-1]:
            values.append(_req_str(record, column, table))
        values.append(_dumps(record))
        placeholders = ", ".join("?" for _ in columns)
        with self.transaction():
            try:
                self._execute(
                    f"INSERT INTO {table}({', '.join(columns)}) VALUES({placeholders})",
                    tuple(values),
                )
            except sqlite3.IntegrityError as exc:
                raise StorageError(f"{table} record already exists: {record['id']}") from exc

    def load_records(self, table: str) -> list[dict[str, Any]]:
        if table not in {
            "orchestration_plans", "orchestration_tasks",
            "human_tasks", "capability_health",
            "signed_nonces", "webhook_events", "ops_events",
        }:
            raise StorageError(f"unknown record table: {table}")
        extra = {
            "orchestration_tasks": ("plan_id", "status"),
            "human_tasks": ("status", "assignee"),
            "orchestration_plans": ("status",),
        }.get(table, ())
        columns = ("id", *extra, "payload_json")
        rows = self._execute(
            f"SELECT {', '.join(columns)} FROM {table} ORDER BY id"
        ).fetchall()
        out = []
        for row in rows:
            data = _loads(row[-1], what=table)
            if data.get("id") != row[0] or any(
                data.get(column) != row[1 + i] for i, column in enumerate(extra)
            ):
                raise StorageError(
                    f"corrupt {table} payload in state store: column mismatch"
                )
            out.append(data)
        return out

    def load_record(self, table: str, record_id: str) -> dict[str, Any] | None:
        records = [r for r in self.load_records(table) if r.get("id") == record_id]
        return records[0] if records else None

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
            "orchestration_plans": count("orchestration_plans"),
            "orchestration_plans_by_status": by_status("orchestration_plans"),
            "orchestration_tasks": count("orchestration_tasks"),
            "human_tasks": count("human_tasks"),
            "human_tasks_by_status": by_status("human_tasks"),
            "capability_health_records": count("capability_health"),
            "signed_nonces": count("signed_nonces"),
            "webhook_events": count("webhook_events"),
            "ops_events": count("ops_events"),
        }
