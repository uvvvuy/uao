"""Durable local state for UAO, backed by SQLite (standard library only).

The store is deliberately single-writer: opening a writable store takes an
exclusive advisory lock for the lifetime of the object.  That makes restart
recovery sound -- any attempt still ``prepared`` or ``running`` when a new
writable store opens cannot belong to a live process, so the gateway can
fail closed by treating it as an unknown outcome instead of re-dispatching.

Schema version 4 (Q3) MACs every authority row (grants, grant_state,
principals, approvals, component lifecycle, reconciliation cases, and
-- T2/T3/T8, additive on v4 -- actor_bindings, context_packs,
kernel_config; -- U2, additive on v4 -- identities (one id, one
fixed kind; pre-U2 collisions are marked identity_conflict by the
kernel index, never silently resolved); -- U3, additive on v4 --
orchestration_plans,
orchestration_tasks, attempts, human_tasks: task state is kernel
evidence only under the kernel MAC, and pre-U3 unsigned rows in those
tables fail closed on load/open rather than being silently signed) with
a kernel key held outside the database (``UAO_KERNEL_KEY_FILE`` or
an explicit key/key-file argument; the sibling
``<state>.kernel.key`` default is refused when a non-simulated
kernel serves -- T7/A13, the key must live outside the state
directory, ideally owned by a dedicated OS user).  Version 1-3 stores migrate only with explicit signed
consent (``uao migrate --sign-existing --by <admin>``); a writable open
refuses tampered authority rows.  Unknown versions, failed
integrity checks, malformed JSON payloads, and broken audit chains all
fail closed with :class:`StorageError`.

Default audit anchor (M3): opening a *writable* store also maintains a
signed anchor outside the database -- by default in a sibling
``<state>.anchors/`` directory with its HMAC key in
``<state>.anchor.key`` (0600); ``UAO_ANCHOR_DIR`` (and optionally
``UAO_ANCHOR_KEY_FILE``) relocate them.  The anchor pins the audit
event count and head digest, is refreshed every
``UAO_ANCHOR_EVERY_N_EVENTS`` appended events (default 50) and on
close, and a writable open refuses to proceed when the anchored
prefix is no longer present (tail deletion / rollback).  A local
anchor does not protect against an attacker who owns the device --
they can delete or re-sign it; it makes silent truncation of the
database alone detectable by default.  Read-only opens never create
anchors, so a truncated store can still be inspected -- but
``summary()`` (and therefore ``uao status``) verifies the anchor
read-only and reports ``anchor_mismatch: true`` with
``audit_chain_valid: false`` after tail deletion (Q9/R16); status
never calls a truncated chain valid.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import uuid
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .canonical import canonical_json, digest, jsonable, strict_json_loads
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

SCHEMA_VERSION = 4

_SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS providers (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS components (
    id TEXT NOT NULL,
    version TEXT NOT NULL,
    state TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (id, version)
);
CREATE TABLE IF NOT EXISTS deployments (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS capability_claims (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS credential_refs (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS grant_state (
    grant_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    calls_used INTEGER NOT NULL,
    budget_used INTEGER NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS principals (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    wrapped_key_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS actor_bindings (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS identities (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS context_packs (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS kernel_config (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS attempts (
    id TEXT PRIMARY KEY,
    scoped_idempotency_key TEXT NOT NULL UNIQUE,
    action_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS reconciliation_cases (
    id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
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
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS orchestration_tasks (
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS plan_approvals (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS attempt_proves (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS human_tasks (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    assignee TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS capability_health (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS signed_nonces (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS webhook_events (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ops_events (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS authority_artifacts (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS plan_approval_revocations (
    id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_attempts_status ON attempts(status);
CREATE INDEX IF NOT EXISTS idx_cases_attempt ON reconciliation_cases(attempt_id, status);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE INDEX IF NOT EXISTS idx_orch_tasks_plan ON orchestration_tasks(plan_id, status);
CREATE INDEX IF NOT EXISTS idx_human_tasks_assignee ON human_tasks(assignee, status);
"""

_ADDITIVE_TABLES = {
    "actor_bindings", "identities", "context_packs",
    "kernel_config", "authority_artifacts", "plan_approvals",
    "attempt_proves", "plan_approval_revocations",
}
_EXPECTED_INDEXES = {
    "idx_attempts_status", "idx_cases_attempt",
    "idx_approvals_status", "idx_orch_tasks_plan",
    "idx_human_tasks_assignee",
}

_TABLES = {
    "providers",
    "components",
    "deployments",
    "endpoints",
    "capability_claims",
    "credential_refs",
    "grants",
    "grant_state",
    "principals",
    "approvals",
    "attempts",
    "reconciliation_cases",
    "audit_events",
    "demo_notes",
    "metadata",
    "orchestration_plans",
    "orchestration_tasks",
    "plan_approvals",
    "attempt_proves",
    "human_tasks",
    "capability_health",
    "signed_nonces",
    "webhook_events",
    "ops_events",
}


# U3: record tables whose rows are kernel evidence and therefore
# MAC-signed with the kernel key.  Loading one of these tables
# verifies every row and fails closed on SQLite tampering (or on a
# pre-U3 unsigned row: empty MAC is never laundered into trust).
_MAC_RECORD_TABLES = frozenset({
    "orchestration_plans", "orchestration_tasks", "human_tasks",
    # Round 5: plan approval documents and the attempt_proves
    # index are kernel evidence; MAC-signed like task state.
    "plan_approvals", "attempt_proves",
    "plan_approval_revocations",
    # Audit L-05 on 0.10.11: these record tables carried no MAC,
    # so inserting a credential_ref / deleting signed_nonces left
    # health green.  Every record table is MAC-signed now; a
    # pre-0.10.12 unsigned row fails closed, never laundered.
    "capability_health", "signed_nonces", "webhook_events",
    "ops_events"})

# Audit L-05: the simple (id, payload_json) registry tables are
# MAC-signed too (providers/deployments/endpoints/credential_refs
# named by the auditor, capability_claims the same class).
_SIMPLE_MAC_TABLES = frozenset({
    "providers", "deployments", "endpoints", "capability_claims",
    "credential_refs"})

# Audit N-02 on 0.10.12: adding MAC columns to the L-05 tables
# without a working migration bricked every pre-0.10.12 state --
# the kernel refused to open and migrate --sign-existing failed
# the same verification, leaving raw SQL deletion of signed_nonces
# as the only exit.  Every MAC table's row shape and primary key,
# so the signed-consent migration can sign exactly the unsigned
# (empty-MAC) legacy rows and nothing else: a row with a wrong
# non-empty MAC is tamper evidence and is never re-signed.
# Audit P-01 on 0.10.13: only these tables were actually
# unsigned before 0.10.12 (L-05).  An empty MAC anywhere else
# (principals/grants/approvals/kernel_config/identities/
# authority_artifacts/...) is tamper evidence, never a legacy
# row migration may sign: a DB writer who edits a principal's
# roles and blanks its MAC must not be able to summon an
# admin migration that launders the edit into a signed row.
_LEGACY_UNSIGNED_MAC_TABLES = frozenset({
    "providers", "deployments", "endpoints", "capability_claims",
    "credential_refs", "capability_health", "signed_nonces",
    "webhook_events", "ops_events"})

_MAC_TABLE_SHAPES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "components": (("id", "version", "state", "payload_json"),
                   ("id", "version")),
    "grants": (("id", "payload_json"), ("id",)),
    "grant_state": (("grant_id", "status", "calls_used",
                     "budget_used"), ("grant_id",)),
    "principals": (("id", "payload_json", "wrapped_key_json"),
                   ("id",)),
    "approvals": (("id", "status", "action_digest", "payload_json"),
                  ("id",)),
    "reconciliation_cases": (("id", "attempt_id", "status",
                              "payload_json"), ("id",)),
    "actor_bindings": (("id", "payload_json"), ("id",)),
    "orchestration_plans": (("id", "status", "payload_json"),
                            ("id",)),
    "orchestration_tasks": (("id", "plan_id", "status",
                             "payload_json"), ("id",)),
    "attempts": (("id", "scoped_idempotency_key", "action_digest",
                  "status", "payload_json"), ("id",)),
    "human_tasks": (("id", "status", "assignee", "payload_json"),
                    ("id",)),
    **{table: (("id", "payload_json"), ("id",)) for table in (
        "context_packs", "kernel_config", "identities",
        "authority_artifacts", "providers", "deployments",
        "endpoints", "capability_claims", "credential_refs",
        "capability_health", "signed_nonces", "webhook_events",
        "ops_events", "plan_approvals",
        "plan_approval_revocations", "attempt_proves")},
}

# Tables whose MAC column a genuine older v4 state may lack:
# the pre-0.10.12 unsigned legacy tables and the pre-U3 record
# tables.  Structure comparison allows exactly that one absent
# column there and nothing else.
_MAC_ABSENT_ALLOWED_TABLES = _LEGACY_UNSIGNED_MAC_TABLES | frozenset({
    "orchestration_plans", "orchestration_tasks", "attempts",
    "human_tasks"})

_EXPECTED_STRUCTURE: dict[str, Any] | None = None


def _schema_rows(conn, execute, sql):
    # Materialize rows before iterating: on a live store the
    # caller passes _execute so fetching happens under the
    # store lock (M-01); a live cursor iterated outside it
    # corrupts concurrent readers.
    if execute is not None:
        return [tuple(row) for row in execute(sql)]
    return [tuple(row) for row in conn.execute(sql).fetchall()]


def _table_structure(conn, execute, table):
    """Full structure of one table: columns, PK, indexes, FKs."""
    # table_xinfo, not table_info (S-01): table_info hides
    # generated columns entirely, so a rebuilt table carrying a
    # conditional STORED generated column compared equal while
    # it selectively failed nonce inserts.  xinfo surfaces them
    # with hidden=2 (virtual) / 3 (stored); the flag is part of
    # the compared tuple so even a generated column shadowing
    # an expected name mismatches.
    columns = tuple(
        (str(name), str(decl_type or "").upper(), int(notnull),
         None if default is None else str(default), int(pk),
         int(hidden))
        for _cid, name, decl_type, notnull, default, pk, hidden in
        _schema_rows(conn, execute, f"PRAGMA table_xinfo({table})"))
    indexes = []
    for _seq, name, unique, origin, partial in _schema_rows(
            conn, execute, f"PRAGMA index_list({table})"):
        cols = tuple(
            (None if col_name is None else str(col_name),
             int(desc), str(coll or "BINARY").upper())
            for _seqno, _cid, col_name, desc, coll, key in
            _schema_rows(conn, execute, f"PRAGMA index_xinfo({name})")
            if key)
        indexes.append((
            None if str(name).startswith("sqlite_autoindex")
            else str(name),
            int(unique), str(origin), int(partial), cols))
    foreign_keys = tuple(sorted(
        tuple(str(part) for part in row[2:8])
        for row in _schema_rows(
            conn, execute, f"PRAGMA foreign_key_list({table})")))
    return {"columns": columns, "indexes": tuple(sorted(
        indexes, key=repr)), "foreign_keys": foreign_keys}


def _expected_schema_structure() -> dict[str, Any]:
    """Structure _SCHEMA creates, derived from the DDL itself."""
    global _EXPECTED_STRUCTURE
    if _EXPECTED_STRUCTURE is None:
        reference = sqlite3.connect(":memory:")
        try:
            reference.executescript(_SCHEMA)
            _EXPECTED_STRUCTURE = {
                table: _table_structure(reference, None, table)
                for table in sorted(_TABLES | _ADDITIVE_TABLES)}
        finally:
            reference.close()
    return _EXPECTED_STRUCTURE


def _structure_matches(table, actual, expected) -> bool:
    if actual["foreign_keys"] != expected["foreign_keys"]:
        return False
    if actual["indexes"] != expected["indexes"]:
        return False
    if actual["columns"] == expected["columns"]:
        return True
    # The one historical allowance: a genuine older v4 table
    # without its MAC column yet (added by the refused writable
    # open / migration).  Every other column must match exactly,
    # in order, with type, NOT NULL, default and PK position.
    if table in _MAC_ABSENT_ALLOWED_TABLES:
        without_mac = tuple(
            col for col in expected["columns"] if col[0] != "mac")
        return actual["columns"] == without_mac
    return False


def _normalize_ddl(sql) -> str:
    """Canonical form of DDL text for construct matching.

    Literal substring matching on the raw ``sqlite_master.sql``
    is evaded by any whitespace/comment variant SQLite itself
    accepts (``ON<TAB>CONFLICT``, ``ON/**/CONFLICT``,
    ``,CHECK(...)`` with no leading space), so the class fix is
    to normalize before matching: strip block/line comments,
    blank string literals and quoted identifiers (their content
    is data, not syntax), fold case, collapse every whitespace
    run to one space, and pad punctuation so word boundaries
    are explicit.
    """
    text = str(sql or "")
    out: list[str] = []
    i = 0
    while i < len(text):
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            out.append(" ")
        elif text.startswith("--", i):
            end = text.find("\n", i + 2)
            i = len(text) if end < 0 else end
            out.append(" ")
        elif text[i] == "'":
            i += 1
            while i < len(text):
                if text[i] == "'":
                    if text[i + 1:i + 2] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" '' ")
        elif text[i] in ('"', "`"):
            quote_char = text[i]
            i += 1
            while i < len(text):
                if text[i] == quote_char:
                    if text[i + 1:i + 2] == quote_char:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" X ")
        elif text[i] == "[":
            end = text.find("]", i + 1)
            i = len(text) if end < 0 else end + 1
            out.append(" X ")
        else:
            out.append(text[i])
            i += 1
    folded = " ".join("".join(out).upper().split())
    for punct in "(),;":
        folded = folded.replace(punct, f" {punct} ")
    return f" {' '.join(folded.split())} "


def _schema_version_values_conn(conn, execute=None):
    """Every ``schema_version`` value in metadata, in row order.

    T-01: this is the ONE reader every caller uses.  The foreign
    schema check used to take the last row (a planted legacy label
    switched off structure comparison) while initialise took the
    first (the real v4 label), so a duplicate row made the two
    disagree and a rebuilt table passed with green health.  A
    version is only a version when exactly one row carries it;
    zero or several rows is ambiguity/tamper, never first/last.
    """
    return [row[0] for row in _schema_rows(
        conn, execute,
        "SELECT value FROM metadata WHERE key='schema_version'")]


def _unique_schema_version_conn(conn, execute=None):
    """The schema version iff exactly one row states it, else None."""
    values = _schema_version_values_conn(conn, execute)
    if len(values) != 1:
        return None
    try:
        return int(values[0])
    except (TypeError, ValueError):  # silent-ok: corrupt version judged by initialise; structure stays checked
        return None


def _foreign_schema_objects_conn(conn, execute=None):
    """Schema objects/structure this store never creates.

    A planted trigger fires inside the migration signing UPDATE
    and can delete nonce/principal rows before the anchors are
    refreshed, laundering the deletion into green health; a view
    can shadow a table.  Only the tables/indexes the schema
    itself creates are expected; every trigger/view and every
    other table/index is foreign, whatever its name -- the
    reserved sqlite_ prefix is no exemption (R-01), only the
    autoindexes backing _SCHEMA's UNIQUE constraints pass, and
    their shape is structure-checked below.

    Q-02: names alone are not enough.  A table rebuilt under the
    expected name without its PRIMARY KEY or UNIQUE constraint
    (``CREATE TABLE signed_nonces AS SELECT ...``) disables a
    replay defence while health stayed green, so on a v4 state
    each present expected table's full structure -- columns in
    order with type/NOT NULL/default/PK, indexes with uniqueness
    and collation, foreign keys -- must equal what _SCHEMA
    creates, with the single historical allowance of a missing
    MAC column on tables that genuinely lacked one.  A v1-v3
    state keeps the name check only; its shapes are the schema
    migration's business, guarded by the downgrade checks.
    """
    expected_tables = _TABLES | _ADDITIVE_TABLES
    foreign = []
    _rows = _schema_rows(
        conn, execute,
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "ORDER BY type, name")
    present_tables = set()
    for obj_type, name, tbl_name, sql in _rows:
        name = str(name)
        if name == "sqlite_sequence":
            foreign.append({"type": "table", "name": name,
                            "table": str(tbl_name)})
            continue
        # No blanket sqlite_ skip (R-01): the reserved prefix
        # only blocks CREATE; a DB writer using
        # PRAGMA writable_schema can plant a trigger named
        # sqlite_t directly in sqlite_master, and skipping it
        # let that trigger delete every nonce on insert --
        # replay protection off, health green, no consent.
        # The only expected sqlite_-named objects are the
        # autoindexes backing _SCHEMA's UNIQUE constraints
        # (sql IS NULL, on an expected table); their exact
        # shape is verified by the structure comparison below,
        # so a planted extra autoindex still mismatches.  Any
        # other sqlite_-named trigger/view/table/index is
        # foreign like any unexpected object.
        if (obj_type == "index"
                and name.startswith("sqlite_autoindex")
                and str(tbl_name) in expected_tables
                and sql is None):
            continue
        if obj_type == "table" and name in expected_tables:
            present_tables.add(name)
            # Constructs _SCHEMA never uses: CHECK/GENERATED
            # columns, explicit collations, WITHOUT ROWID /
            # STRICT tables, and ON CONFLICT clauses.  GENERATED
            # ALWAYS is optional in SQLite -- the short form
            # ``name TYPE AS (expr) [STORED|VIRTUAL]`` is the
            # same generated column (S-01) -- so " AS ( " is
            # forbidden too; _SCHEMA contains no AS clause.
            # Match on normalized DDL so tab/newline/comment/
            # double-space variants and a CHECK with no leading
            # space cannot evade the class.
            text = _normalize_ddl(sql)
            if any(token in text for token in (
                    " CHECK ", " GENERATED ", " AS ( ",
                    " COLLATE ", " WITHOUT ROWID ", " STRICT ",
                    " AUTOINCREMENT ", " ON CONFLICT ")):
                foreign.append({"type": "table_structure",
                                "name": name, "table": name})
            continue
        if obj_type == "index" and name in _EXPECTED_INDEXES:
            continue
        foreign.append({"type": str(obj_type), "name": name,
                        "table": str(tbl_name)})
    version = None
    if "metadata" in present_tables:
        meta_columns = {row[1] for row in _schema_rows(
            conn, execute, "PRAGMA table_info(metadata)")}
        if {"key", "value"} <= meta_columns:
            values = _schema_version_values_conn(conn, execute)
            if len(values) > 1:
                # T-01: duplicate schema_version rows are tamper
                # evidence in themselves and never earn the
                # legacy names-only exemption below.
                foreign.append({"type": "table_structure",
                                "name": "metadata",
                                "table": "metadata"})
            elif len(values) == 1:
                try:
                    version = int(values[0])
                except (TypeError, ValueError):  # silent-ok: corrupt version judged by initialise; structure stays checked
                    version = None
    if version in (1, 2, 3):
        return list({(item["type"], item["name"]): item
                     for item in foreign}.values())
    expected = _expected_schema_structure()
    for table in sorted(present_tables):
        actual = _table_structure(conn, execute, table)
        if not _structure_matches(table, actual, expected[table]):
            foreign.append({"type": "table_structure",
                            "name": table, "table": table})
    return list({(item["type"], item["name"]): item
                 for item in foreign}.values())


def _refuse_foreign_schema_objects_conn(conn, execute=None):
    foreign = _foreign_schema_objects_conn(conn, execute)
    if foreign:
        named = ", ".join(
            f"{item['type']}:{item['name']}" for item in foreign)
        raise StorageError(
            f"foreign SQLite schema objects ({named}) are not "
            "created by UAO and are refused before any writable "
            "open or migration signing: a planted trigger/view "
            "can delete or shadow authority rows inside the "
            "signing transaction. Restore the state from a "
            "verified backup and investigate the DB writer")


def _unsigned_rows_conn(conn, tables_wanted):
    tables = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    out = {}
    for table in sorted(tables_wanted):
        if table not in tables or table not in _MAC_TABLE_SHAPES:
            continue
        fields, _pk = _MAC_TABLE_SHAPES[table]
        columns = {r[1] for r in conn.execute(
            f"PRAGMA table_info({table})")}
        if not set(fields) <= columns:
            continue
        sql = f"SELECT {', '.join(fields)} FROM {table}"
        if "mac" in columns:
            sql += " WHERE mac = '' OR mac IS NULL"
        rows = [tuple(row) for row in conn.execute(sql)]
        if rows:
            out[table] = rows
    return out


def _marker_tables_conn(conn):
    """Marker-named legacy tables whose row set still matches.

    The kernel-written provenance marker binds the exact
    unsigned row set present when a refused writable open added
    the MAC columns; a row planted afterwards changes the set
    digest and borrows no eligibility.  Read-only callers cannot
    verify the marker MAC (no kernel key), so this only shapes
    the inspection manifest -- the writable store re-verifies
    the marker MAC before signing anything.
    """
    tables = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "kernel_config" not in tables:
        return set()
    columns = {r[1] for r in conn.execute(
        "PRAGMA table_info(kernel_config)")}
    if "payload_json" not in columns:
        return set()
    for (payload_json,) in conn.execute(
            "SELECT payload_json FROM kernel_config "
            "WHERE id='legacy_mac_migration_pending'"):
        try:
            marker = strict_json_loads(payload_json)
        except (ValueError, TypeError):  # silent-ok: unparseable marker grants no eligibility
            continue
        if not isinstance(marker, dict):
            continue
        named = {str(t) for t in marker.get("tables") or ()
                 if str(t) in _LEGACY_UNSIGNED_MAC_TABLES}
        if not named or not marker.get("rows_digest"):
            continue
        current = _migration_rows_manifest(
            _unsigned_rows_conn(conn, named))["signed_rows_digest"]
        if current == marker.get("rows_digest"):
            return named
    return set()


def _principals_anchor_candidate_conn(conn, execute=None):
    _exec = execute or (lambda sql: conn.execute(sql).fetchall())
    tables = {row[0] for row in _exec(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    ids = []
    if "principals" in tables:
        ids = [str(row[0]) for row in _exec(
            "SELECT id FROM principals ORDER BY id")]
    return {"count": len(ids), "ids": ids[:20],
            "ids_truncated": len(ids) > 20,
            "ids_digest": digest({"principal_ids": ids})}


def _principals_anchor_absent_conn(conn, execute=None):
    _exec = execute or (lambda sql: conn.execute(sql).fetchall())
    tables = {row[0] for row in _exec(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "audit_events" not in tables:
        return False
    if "kernel_config" in tables and _exec(
            "SELECT 1 FROM kernel_config "
            "WHERE id='principals_anchor' LIMIT 1"):
        return False
    if int(_exec(
            "SELECT COUNT(*) FROM audit_events")[0][0]) == 0:
        return False
    if "principals" in tables:
        for (payload_json,) in _exec(
                "SELECT payload_json FROM principals"):
            try:
                record = strict_json_loads(payload_json)
            except (ValueError, TypeError):  # silent-ok: unparseable row judged by MAC verification
                continue
            if isinstance(record, dict) \
                    and record.get("kind") in {"human", "user"} \
                    and record.get("trust", "enrolled") == "enrolled" \
                    and record.get("status", "active") == "active":
                return True
    if "kernel_config" in tables:
        for (payload_json,) in _exec(
                "SELECT payload_json FROM kernel_config "
                "WHERE id='state_classification'"):
            try:
                pin = strict_json_loads(payload_json)
            except (ValueError, TypeError):  # silent-ok: unparseable pin judged by MAC verification
                continue
            if isinstance(pin, dict) and pin.get(
                    "classification") == "non_simulated":
                return True
    return False


# kernel_config rows only a release that MAC-signs the legacy
# tables writes: the nonce anchor (0.10.12+), the classification
# pin (0.10.12+), the principals anchor (0.10.14+).  Their
# presence attests the state was opened by such a release, so a
# legacy table without its MAC column in their company was
# stripped by a DB writer, not inherited unsigned (Q-01).
_CURRENT_ERA_CONFIG_IDS = (
    "signed_nonces_anchor", "principals_anchor",
    "state_classification")


def _current_era_evidence_conn(conn, execute=None) -> set[str]:
    """Evidence this state was already MAC-signed (Q-01).

    Absent MAC column alone is a shape the attacker controls:
    dropping ``signed_nonces.mac`` manufactured legacy
    provenance and migration re-signed the remainder after a
    deletion the manifest content could not show.  Provenance
    therefore also requires the absence of contrary evidence:
    a nonce/principals anchor or classification pin row, or any
    signed row in any legacy table.  A genuine pre-0.10.12 state
    carries none of these; the kernel provenance marker is not
    evidence, since a refused writable open writes it precisely
    for the genuine shape.
    """
    evidence: set[str] = set()
    tables = {row[0] for row in _schema_rows(
        conn, execute,
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "kernel_config" in tables:
        columns = {r[1] for r in _schema_rows(
            conn, execute, "PRAGMA table_info(kernel_config)")}
        if "id" in columns:
            present = {str(row[0]) for row in _schema_rows(
                conn, execute, "SELECT id FROM kernel_config")}
            evidence |= present & set(_CURRENT_ERA_CONFIG_IDS)
    for table in _LEGACY_UNSIGNED_MAC_TABLES:
        if table not in tables:
            continue
        columns = {r[1] for r in _schema_rows(
            conn, execute, f"PRAGMA table_info({table})")}
        if "mac" in columns and _schema_rows(
                conn, execute,
                f"SELECT 1 FROM {table} WHERE mac != '' "
                "AND mac IS NOT NULL LIMIT 1"):
            evidence.add(f"signed_rows:{table}")
    return evidence


def _nonce_anchor_conflict_conn(conn, execute=None):
    """Anchored vs present nonce set, when they disagree (Q-01).

    The manifest must name the contradiction the old manifest
    hid: the signed anchor said 39 while 38 rows were shown for
    signing, and a deletion is invisible in present-row content.
    Read-only callers cannot verify the anchor MAC, so the count
    is the anchor row's claim; presence alone already contradicts
    manufactured legacy provenance.
    """
    tables = {row[0] for row in _schema_rows(
        conn, execute,
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "signed_nonces" not in tables or "kernel_config" not in tables:
        return None
    anchor_rows = _schema_rows(
        conn, execute,
        "SELECT payload_json FROM kernel_config "
        "WHERE id='signed_nonces_anchor'")
    if not anchor_rows:
        return None
    anchored_count = None
    anchored_digest = None
    try:
        anchor = strict_json_loads(anchor_rows[0][0])
        if isinstance(anchor, dict):
            if isinstance(anchor.get("count"), int):
                anchored_count = anchor["count"]
            anchored_digest = anchor.get("ids_digest")
    except (ValueError, TypeError):  # silent-ok: unparseable anchor is itself the conflict, named below
        pass
    ids = [str(row[0]) for row in _schema_rows(
        conn, execute, "SELECT id FROM signed_nonces ORDER BY id")]
    columns = {r[1] for r in _schema_rows(
        conn, execute, "PRAGMA table_info(signed_nonces)")}
    unsigned = "mac" not in columns or bool(_schema_rows(
        conn, execute,
        "SELECT 1 FROM signed_nonces "
        "WHERE mac = '' OR mac IS NULL LIMIT 1"))
    if not unsigned and anchored_count == len(ids) \
            and anchored_digest == digest(
                {"signed_nonce_ids": ids}):
        return None
    return {"anchored_count": anchored_count,
            "present_count": len(ids),
            "mac_column_absent": "mac" not in columns,
            "unsigned_rows_present": unsigned}


def _migration_rows_manifest(
        rows_by_table: dict[str, list[tuple[Any, ...]]],
        nonce_anchor_absent_with_history: bool = False,
        principals_anchor_absent_with_history: bool = False,
        principals_anchor_candidate: dict[str, Any] | None = None,
        nonce_anchor_conflict: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
    """Named manifest of exactly the rows a migration will sign.

    Health, the signed consent payload, the migration report and
    the audit event all carry this same manifest (per-table count,
    primary-key ids, and a digest over full row content), so a
    planted unsigned row is named before consent and any change
    to the set after consent invalidates the envelope digest.
    Ids are sampled at 20 per table in the manifest itself; the
    digest always covers every row.
    """
    tables: dict[str, Any] = {}
    total = 0
    for table in sorted(rows_by_table):
        fields, pk = _MAC_TABLE_SHAPES[table]
        records = [dict(zip(fields, row))
                   for row in rows_by_table[table]]
        records.sort(key=lambda r: canonical_json(
            [r.get(col) for col in pk]))
        ids = [[record.get(col) for col in pk]
               for record in records]
        tables[table] = {
            "count": len(records),
            "ids": ids[:20],
            "ids_truncated": len(ids) > 20,
            "rows_digest": digest(
                {"table": table, "rows": records}),
        }
        total += len(records)
    manifest: dict[str, Any] = {
        "kind": "uao-migration-signing-manifest",
        "tables": tables,
        "total_rows": total,
        # P-01: consent binds whether the nonce anchor is
        # absent beside envelope history, so approving rows
        # can never silently also approve re-founding the
        # replay anchor over whatever rows happen to remain.
        "nonce_anchor_absent_with_history": bool(
            nonce_anchor_absent_with_history),
        # Q-01: anchored vs present nonce count when they
        # disagree, bound into consent so a deletion cannot hide
        # behind the content of the rows that remain.
        "nonce_anchor_conflict": nonce_anchor_conflict,
        # Adjacent attack: establishing the principals anchor
        # over the present set is part of what consent approves,
        # named with the candidate ids, never silent.
        "principals_anchor_absent_with_history": bool(
            principals_anchor_absent_with_history),
        "principals_anchor_candidate":
            principals_anchor_candidate,
    }
    manifest["signed_rows_digest"] = digest(manifest)
    return manifest


def _legacy_provenance_tables_conn(conn: Any) -> set[str]:
    """Legacy tables whose unsigned rows may be migration-signed.

    Provenance, not just table name (P-01): a table qualifies
    only when its MAC column is absent (the genuine pre-0.10.12
    shape), or when no legacy table carries any signed row and
    no nonce anchor exists (a genuine legacy state whose MAC
    columns an earlier refused writable open already added).
    A planted empty-MAC row in a current state -- signed rows
    and an anchor present -- qualifies under neither.

    Q-01: absent column is a shape a DB writer manufactures by
    dropping it, so neither it nor a marker naming the table
    qualifies beside current-era evidence (nonce/principals
    anchor, classification pin, signed legacy rows) attesting
    the table was already MAC-signed in this state.
    """
    tables = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    absent: set[str] = set()
    any_signed = False
    for table in _LEGACY_UNSIGNED_MAC_TABLES:
        if table not in tables:
            continue
        columns = {r[1] for r in conn.execute(
            f"PRAGMA table_info({table})")}
        if "mac" not in columns:
            absent.add(table)
        elif conn.execute(
                f"SELECT 1 FROM {table} "
                "WHERE mac != '' AND mac IS NOT NULL LIMIT 1"
        ).fetchone() is not None:
            any_signed = True
    anchor_present = False
    if "kernel_config" in tables:
        anchor_present = conn.execute(
            "SELECT 1 FROM kernel_config "
            "WHERE id='signed_nonces_anchor' LIMIT 1"
        ).fetchone() is not None
    if _current_era_evidence_conn(conn):
        return set()
    eligible = absent | _marker_tables_conn(conn)
    # Adjacent attack: deleting every signed legacy row and the
    # nonce anchor must not manufacture legacy provenance for a
    # planted row (the fallback flipped the verdict and the same
    # approval re-founded the anchor over zero).  The fallback
    # never applies beside a missing nonce anchor with history;
    # genuine legacy tables qualify by absent MAC column or by
    # the kernel marker binding their exact row set.
    if not any_signed and not anchor_present \
            and not _nonce_anchor_absent_conn(conn):
        return set(_LEGACY_UNSIGNED_MAC_TABLES)
    return eligible


def _nonce_anchor_absent_conn(conn: Any) -> bool:
    tables = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "signed_nonces" not in tables or "audit_events" not in tables:
        return False
    if "kernel_config" in tables and conn.execute(
            "SELECT 1 FROM kernel_config "
            "WHERE id='signed_nonces_anchor' LIMIT 1"
    ).fetchone() is not None:
        return False
    if "kernel_config" in tables:
        for (payload_json,) in conn.execute(
                "SELECT payload_json FROM kernel_config "
                "WHERE id='state_classification'"):
            try:
                pin = strict_json_loads(payload_json)
            except (ValueError, TypeError):  # silent-ok: unparseable pin judged by MAC verification
                continue
            if isinstance(pin, dict) and pin.get(
                    "classification") == "non_simulated":
                return int(conn.execute(
                    "SELECT COUNT(*) FROM audit_events"
                ).fetchone()[0]) > 0
    # Enrolled-human content means non-simulated (H-01 rule).
    if "principals" in tables:
        for (payload_json,) in conn.execute(
                "SELECT payload_json FROM principals"):
            try:
                record = strict_json_loads(payload_json)
            except (ValueError, TypeError):  # silent-ok: unparseable row judged by MAC verification, not here
                continue
            if isinstance(record, dict) \
                    and record.get("kind") in {"human", "user"} \
                    and record.get("trust", "enrolled") == "enrolled" \
                    and record.get("status", "active") == "active":
                return int(conn.execute(
                    "SELECT COUNT(*) FROM audit_events"
                ).fetchone()[0]) > 0
    return False


def migration_signing_manifest(
        state_path: str | Path) -> dict[str, Any]:
    """Rows ``migrate --sign-existing`` would sign, read-only.

    P-01: only provenance-eligible legacy tables (unsigned
    before 0.10.12) appear here.  Empty-MAC rows in
    historically signed authority tables are tamper evidence
    and are never in this manifest, so no consent envelope
    can bind or sign them.
    """
    path = Path(state_path).expanduser()
    conn = sqlite3.connect(
        f"file:{quote(str(path.resolve()))}?mode=ro", uri=True)
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        version = None
        if "metadata" in tables:
            # T-01: exactly one schema_version row or none is
            # trusted; duplicates read as unknown and the foreign
            # check below refuses them by name.
            version = _unique_schema_version_conn(conn)
        _refuse_foreign_schema_objects_conn(conn)
        rows_by_table: dict[str, list[tuple[Any, ...]]] = {}
        anchor_absent = _nonce_anchor_absent_conn(conn)
        principals_absent = _principals_anchor_absent_conn(conn)
        principals_candidate = (
            _principals_anchor_candidate_conn(conn)
            if principals_absent else None)
        if version == SCHEMA_VERSION:
            eligible = _legacy_provenance_tables_conn(conn)
            wanted = [(table, _MAC_TABLE_SHAPES[table])
                      for table in sorted(eligible)]
            unsigned_only = True
        elif version in (1, 2, 3):
            wanted = [(table, _MAC_TABLE_SHAPES[table]) for table in (
                "components", "grants", "approvals",
                "reconciliation_cases")]
            unsigned_only = False
        else:
            return _migration_rows_manifest(
                {}, nonce_anchor_absent_with_history=anchor_absent,
                principals_anchor_absent_with_history=principals_absent,
                principals_anchor_candidate=principals_candidate,
                nonce_anchor_conflict=_nonce_anchor_conflict_conn(conn))
        for table, (fields, _pk) in wanted:
            if table not in tables:
                continue
            columns = {r[1] for r in conn.execute(
                f"PRAGMA table_info({table})")}
            if not set(fields) <= columns:
                continue
            sql = f"SELECT {', '.join(fields)} FROM {table}"
            if unsigned_only and "mac" in columns:
                sql += " WHERE mac = '' OR mac IS NULL"
            rows = [tuple(row) for row in conn.execute(sql)]
            if rows:
                rows_by_table[table] = rows
        return _migration_rows_manifest(
            rows_by_table,
            nonce_anchor_absent_with_history=anchor_absent,
            principals_anchor_absent_with_history=principals_absent,
            principals_anchor_candidate=principals_candidate,
            nonce_anchor_conflict=_nonce_anchor_conflict_conn(conn))
    finally:
        conn.close()


def migration_signing_rows(
        state_path: str | Path) -> dict[str, list[dict[str, Any]]]:
    """Full content of the rows migration would sign (P-01).

    The CLI prints this before consent so the admin inspects
    content, not just ids, then passes the manifest digest
    back explicitly with --expect-digest.  Read-only; the
    same provenance eligibility as the manifest applies, so
    tampered authority rows never appear as signable.
    """
    path = Path(state_path).expanduser()
    conn = sqlite3.connect(
        f"file:{quote(str(path.resolve()))}?mode=ro", uri=True)
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        version = None
        if "metadata" in tables:
            # T-01: exactly one schema_version row or none is
            # trusted; duplicates read as unknown and the foreign
            # check below refuses them by name.
            version = _unique_schema_version_conn(conn)
        _refuse_foreign_schema_objects_conn(conn)
        if version == SCHEMA_VERSION:
            eligible = _legacy_provenance_tables_conn(conn)
            wanted = [(table, _MAC_TABLE_SHAPES[table])
                      for table in sorted(eligible)]
            unsigned_only = True
        elif version in (1, 2, 3):
            wanted = [(table, _MAC_TABLE_SHAPES[table]) for table in (
                "components", "grants", "approvals",
                "reconciliation_cases")]
            unsigned_only = False
        else:
            return {}
        out: dict[str, list[dict[str, Any]]] = {}
        for table, (fields, pk) in wanted:
            if table not in tables:
                continue
            columns = {r[1] for r in conn.execute(
                f"PRAGMA table_info({table})")}
            if not set(fields) <= columns:
                continue
            sql = f"SELECT {', '.join(fields)} FROM {table}"
            if unsigned_only and "mac" in columns:
                sql += " WHERE mac = '' OR mac IS NULL"
            records = [dict(zip(fields, row))
                       for row in conn.execute(sql)]
            if records:
                records.sort(key=lambda r: canonical_json(
                    [r.get(col) for col in pk]))
                out[table] = records
        return out
    finally:
        conn.close()


# -- default audit anchor (M3) ------------------------------------------
ANCHOR_KIND = "uao-default-audit-anchor"
ANCHOR_VERSION = 1
ANCHOR_EVERY_N_EVENTS_DEFAULT = 50
_GENESIS_DIGEST = "sha256:" + "0" * 64
# Warn once per process that the default anchor is local; opening many
# temporary stores (tests, per-request service systems) stays quiet.
_DEFAULT_ANCHOR_WARNED = False


def _anchor_sign(unsigned: dict[str, Any], key: bytes) -> str:
    return hmac.new(
        key, canonical_json(unsigned).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _anchor_signature_valid(anchor: dict[str, Any], key: bytes) -> bool:
    signature = anchor.get("signature")
    if not isinstance(signature, str) or len(signature) != 64:
        return False
    unsigned = {k: v for k, v in anchor.items() if k != "signature"}
    return hmac.compare_digest(_anchor_sign(unsigned, key), signature)


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:  # silent-ok: best-effort durability flush on this filesystem
        pass
    finally:
        os.close(fd)


def _parse_datetime(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _loads(payload_json: str, *, what: str) -> dict[str, Any]:
    try:
        value = strict_json_loads(payload_json)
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

    def __init__(self, path: str | Path, *, read_only: bool = False,
                 kernel_key: bytes | None = None,
                 kernel_key_file: str | Path | None = None,
                 migrate_sign_existing_by: str | None = None,
                 migration_envelope: dict[str, Any] | None = None,
                 migration_admin_key: bytes | None = None) -> None:
        self.path = Path(path).expanduser()
        self.read_only = read_only
        # Kernel key (Q2/Q3): held outside the database.  Explicit key
        # or key file wins, then UAO_KERNEL_KEY_FILE, then the sibling
        # <state>.kernel.key (0600, created on first writable open).
        self._kernel_key: bytes | None = None
        self._kernel_key_file: Path | None = None
        self._migrate_sign_existing_by = migrate_sign_existing_by
        self.last_migration_report: dict[str, Any] | None = None
        self._migration_envelope = migration_envelope
        self._migration_admin_key = migration_admin_key
        self._legacy_mac_absent_at_open: set[str] = set()
        self._resolve_kernel_key(kernel_key, kernel_key_file)
        self._lock_handle: Any | None = None
        self._transaction_depth = 0
        self._transaction_owner: int | None = None
        self._lock = threading.RLock()
        self._closed = False
        # Default-anchor state (writable opens only; see module docstring).
        self._anchor_dir: Path | None = None
        self._anchor_key: bytes | None = None
        self._anchor_file: Path | None = None
        self._anchor_sequence = 0
        self._anchored_event_count = 0
        self._anchored_head = _GENESIS_DIGEST
        self._anchor_prev_hash = _GENESIS_DIGEST
        self._anchor_every_n = ANCHOR_EVERY_N_EVENTS_DEFAULT
        self._events_since_anchor = 0
        self._anchor_pending = False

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
                self._execute("PRAGMA foreign_keys = ON")
                self._execute("PRAGMA busy_timeout = 5000")
                if not read_only:
                    self._execute("PRAGMA journal_mode = WAL")
                    self._execute("PRAGMA synchronous = FULL")
            except (sqlite3.Error, StorageError) as exc:
                raise StorageError(
                    f"state store is corrupt or not SQLite: {exc}"
                ) from exc
            if not read_only:
                # Adjacent attack: a planted trigger/view must be
                # refused before schema migration, additive DDL,
                # the provenance marker, or any signing UPDATE
                # can fire it.  Read-only opens stay inspectable;
                # summary/health name the objects as critical.
                _refuse_foreign_schema_objects_conn(self._conn, self._execute)
            self._initialise_or_validate()
            if not read_only:
                # T2 additive table on schema v4: existing states gain
                # an empty actor_bindings table (actors stay unbound
                # until an owner binds them -- fail closed, no
                # authority row is signed or laundered by this).
                self._execute(
                    "CREATE TABLE IF NOT EXISTS actor_bindings ("
                    "id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, "
                    "mac TEXT NOT NULL DEFAULT '')")
                # T3/T8 additive tables on schema v4: existing states
                # gain empty context_packs/kernel_config tables.
                # Empty means no registered context (execute fails
                # closed until an owner registers one) and the
                # default quorum deployment mode (never a silent
                # single-operator downgrade).
                # U2 additive table on schema v4: existing states
                # gain an empty identities index; the kernel index
                # then observes existing principals/bindings into it
                # (MAC rows) and marks any pre-U2 kind collision
                # identity_conflict instead of resolving it silently.
                # Q2 (round 6): authority artifacts -- the signed
                # human envelope behind each authority act, kept
                # so external verification can demand a backing
                # for every authority event.  Additive: a pre-Q2
                # state gains an empty table, and its authority
                # events then verify as unbacked (named), never
                # silently backed.
                self._execute(
                    "CREATE TABLE IF NOT EXISTS authority_artifacts ("
                    "id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, "
                    "mac TEXT NOT NULL DEFAULT '')")
                # Q6 (round 6): plan-approval revocation list,
                # keyed by the revoked document's envelope_digest
                # and MAC-signed like other authority rows, so a
                # revoked document cannot be re-registered even
                # if its approval row is deleted.  Additive: a
                # pre-Q6 state gains an empty list.
                self._execute(
                    "CREATE TABLE IF NOT EXISTS "
                    "plan_approval_revocations ("
                    "id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, "
                    "mac TEXT NOT NULL DEFAULT '')")
                for _table in ("context_packs", "kernel_config",
                               "identities"):
                    self._execute(
                        f"CREATE TABLE IF NOT EXISTS {_table} ("
                        "id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, "
                        "mac TEXT NOT NULL DEFAULT '')")
                # U3 additive MAC columns on schema v4: existing
                # states gain the column empty; unsigned pre-U3
                # orchestration/attempt/human rows then fail MAC
                # verification below (fail closed, never silently
                # signed -- signing rows nobody vouched for would
                # launder a forged task state into kernel evidence).
                # P-01 provenance: remember which legacy tables
                # lacked a MAC column when this open began (the
                # genuine pre-0.10.12 shape) before the ALTERs
                # below erase that evidence, and pin it in a
                # MAC-signed marker so a later migrate open --
                # after this open refused without consent --
                # still knows the columns were kernel-added,
                # not stripped by a DB writer.
                _existing = {row[0] for row in self._execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table'")}
                # Q-01: beside current-era evidence a missing MAC
                # column was dropped, not inherited, so it earns
                # no provenance and no kernel marker is written
                # for it; the rows are tamper evidence below.
                self._legacy_mac_absent_at_open = set() \
                    if _current_era_evidence_conn(
                        self._conn, self._execute) else {
                    _t for _t in _LEGACY_UNSIGNED_MAC_TABLES
                    if _t in _existing and "mac" not in {
                        r[1] for r in self._execute(
                            f"PRAGMA table_info({_t})")}}
                for _table in ("orchestration_plans",
                               "orchestration_tasks", "attempts",
                               "human_tasks",
                               # L-05 additive MAC columns; existing
                               # unsigned rows then fail verification
                               # below (fail closed, as U3).
                               "providers", "deployments", "endpoints",
                               "capability_claims", "credential_refs",
                               "capability_health", "signed_nonces",
                               "webhook_events", "ops_events"):
                    _columns = {row[1] for row in self._execute(
                        f"PRAGMA table_info({_table})")}
                    if _columns and "mac" not in _columns:
                        self._execute(
                            f"ALTER TABLE {_table} ADD COLUMN mac TEXT "
                            "NOT NULL DEFAULT ''")
                if self._legacy_mac_absent_at_open \
                        and self._kernel_key is not None:
                    _marker_rows = {
                        _t: _rows for _t, _rows in
                        self._all_unsigned_mac_rows().items()
                        if _t in self._legacy_mac_absent_at_open}
                    _marker = {
                        "id": "legacy_mac_migration_pending",
                        "tables": sorted(
                            self._legacy_mac_absent_at_open),
                        # Bind the exact row set: a row planted
                        # after this refused open changes the
                        # digest and borrows no eligibility.
                        "rows_digest": _migration_rows_manifest(
                            _marker_rows)["signed_rows_digest"]}
                    _payload = canonical_json(_marker)
                    self._execute(
                        "INSERT INTO kernel_config"
                        "(id, payload_json, mac) VALUES(?, ?, ?) "
                        "ON CONFLICT(id) DO UPDATE SET "
                        "payload_json=excluded.payload_json, "
                        "mac=excluded.mac",
                        (_marker["id"], _payload, self._mac(
                            "kernel_config",
                            {"id": _marker["id"],
                             "payload_json": _payload})))
                # N-02: unsigned legacy MAC rows (or a missing
                # nonce anchor beside envelope history) migrate
                # only under signed admin consent; without it the
                # open refuses and names the migrate command
                # instead of bricking the state silently.
                self._migrate_legacy_mac_rows_if_consented()
                # Authority rows are MAC-verified on writable open:
                # tampering with grants/approvals/principals/lifecycle
                # refuses the open, not just the next load (R6).
                self._verify_authority_macs()
                # N-05: establish the nonce anchor on first
                # writable open of a state with no envelope
                # history, so its later absence is unambiguous.
                # Q-01: never beside history -- that absence is
                # deletion or a pre-anchor state migration must
                # name, not a silent re-founding over zero.
                if self._signed_nonces_anchor_row() is None \
                        and not self._nonce_anchor_absent_with_history():
                    with self.transaction():
                        self._refresh_signed_nonces_anchor()
                # Refuses the open when an existing anchor's prefix is
                # gone (audit tail deletion / rollback); creates the
                # default anchor on first writable open.
                self._setup_default_anchor()
            self._secure_files()
        except Exception:
            self._conn.close()
            self._release_lock()
            raise

    # -- kernel key + authority MACs (Q2/Q3) ---------------------------
    def _resolve_kernel_key(self, kernel_key: bytes | None,
                            kernel_key_file: str | Path | None) -> None:
        if kernel_key is not None:
            if len(kernel_key) < 32:
                raise StorageError("kernel key must be at least 32 bytes")
            self._kernel_key = bytes(kernel_key)
            return
        env_file = os.environ.get("UAO_KERNEL_KEY_FILE", "").strip()
        key_path = Path(kernel_key_file or env_file).expanduser() \
            if (kernel_key_file or env_file) else Path(
                str(self.path) + ".kernel.key")
        self._kernel_key_file = key_path
        if key_path.is_file():
            if key_path.is_symlink():
                raise StorageError("refusing symlinked kernel key file")
            mode = key_path.stat().st_mode & 0o777
            if mode & 0o077:
                raise StorageError(
                    f"kernel key file {key_path} must have 0600 permissions")
            raw = key_path.read_bytes().strip()
            # Generated keys are stored hex-encoded: raw random bytes
            # could begin/end with whitespace that strip() would eat.
            try:
                key = bytes.fromhex(raw.decode("ascii")) \
                    if len(raw) >= 64 and len(raw) % 2 == 0 else raw
            except (UnicodeDecodeError, ValueError):
                key = raw
            if len(key) < 32:
                raise StorageError("kernel key file must contain >= 32 bytes")
            self._kernel_key = key
            return
        if self.read_only:
            # Inspection without the kernel key stays possible, but
            # authority rows cannot be verified or loaded (fail closed
            # at load time, see _verify_mac).
            self._kernel_key = None
            return
        if self.path.is_file() and self.path.stat().st_size > 0 \
                and not self._migrate_sign_existing_by:
            raise StorageError(
                f"kernel key file missing: {key_path}; authority rows "
                "cannot be verified. Restore the key file or set "
                "UAO_KERNEL_KEY_FILE (a new key cannot sign old rows)")
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key.hex().encode("ascii") + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(key_path, 0o600)
        self._kernel_key = key

    @property
    def kernel_key_file(self) -> Path | None:
        """Resolved kernel key path (None for explicit key bytes).

        T7: the kernel server refuses a non-simulated profile when
        this path sits inside the state directory.
        """
        return self._kernel_key_file

    @property
    def kernel_key_fingerprint(self) -> str:
        if self._kernel_key is None:
            return ""
        return digest({"kernel_key": self._kernel_key.hex()})[:24]

    def _mac(self, table: str, row: dict[str, Any]) -> str:
        if self._kernel_key is None:
            raise StorageError(
                "kernel key unavailable; authority rows cannot be signed")
        return hmac.new(
            self._kernel_key,
            canonical_json({"table": table, "row": row}).encode("utf-8"),
            hashlib.sha256).hexdigest()

    def _verify_mac(self, table: str, row: dict[str, Any],
                    mac: str | None) -> None:
        if self._kernel_key is None:
            raise StorageError(
                "kernel key unavailable; MAC verification impossible "
                f"for authority row ({table}); failing closed")
        expected = self._mac(table, row)
        if not hmac.compare_digest(expected, mac or ""):
            raise StorageError(
                f"authority row MAC verification failed (tampered "
                f"or unsigned): {table}")

    def _verify_authority_macs(self) -> None:
        queries = {
            "components": (
                "SELECT id, version, state, payload_json, mac FROM components",
                lambda r: {"id": r[0], "version": r[1], "state": r[2],
                           "payload_json": r[3]}),
            "grants": (
                "SELECT id, payload_json, mac FROM grants",
                lambda r: {"id": r[0], "payload_json": r[1]}),
            "grant_state": (
                "SELECT grant_id, status, calls_used, budget_used, mac "
                "FROM grant_state",
                lambda r: {"grant_id": r[0], "status": r[1],
                           "calls_used": r[2], "budget_used": r[3]}),
            "principals": (
                "SELECT id, payload_json, wrapped_key_json, mac FROM principals",
                lambda r: {"id": r[0], "payload_json": r[1],
                           "wrapped_key_json": r[2]}),
            "approvals": (
                "SELECT id, status, action_digest, payload_json, mac "
                "FROM approvals",
                lambda r: {"id": r[0], "status": r[1],
                           "action_digest": r[2], "payload_json": r[3]}),
            "reconciliation_cases": (
                "SELECT id, attempt_id, status, payload_json, mac "
                "FROM reconciliation_cases",
                lambda r: {"id": r[0], "attempt_id": r[1], "status": r[2],
                           "payload_json": r[3]}),
        }
        for table, (sql, row_of) in queries.items():
            for row in self._execute(sql):
                self._verify_mac(table, row_of(row), row[-1])
        # T2: actor_bindings rows are authority rows too (MAC).
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "actor_bindings" in tables:
            for row in self._execute(
                    "SELECT id, payload_json, mac FROM actor_bindings"
            ):
                self._verify_mac(
                    "actor_bindings",
                    {"id": row[0], "payload_json": row[1]}, row[2])
        # U3: orchestration plans/tasks, the attempt ledger, and
        # human tasks are kernel evidence (task_transition and
        # resume trust them only under MAC); tampering -- or a
        # pre-U3 unsigned row -- refuses the writable open.
        _u3_queries = {
            "orchestration_plans": (
                "SELECT id, status, payload_json, mac "
                "FROM orchestration_plans",
                ("id", "status", "payload_json")),
            "orchestration_tasks": (
                "SELECT id, plan_id, status, payload_json, mac "
                "FROM orchestration_tasks",
                ("id", "plan_id", "status", "payload_json")),
            "attempts": (
                "SELECT id, scoped_idempotency_key, action_digest, "
                "status, payload_json, mac FROM attempts",
                ("id", "scoped_idempotency_key", "action_digest",
                 "status", "payload_json")),
            "human_tasks": (
                "SELECT id, status, assignee, payload_json, mac "
                "FROM human_tasks",
                ("id", "status", "assignee", "payload_json")),
        }
        for _table, (_sql, _fields) in _u3_queries.items():
            for _row in self._execute(_sql):
                self._verify_mac(
                    _table, dict(zip(_fields, _row)), _row[-1])
        # T3/T8/U2: context packs, deployment config, and the
        # identity namespace index are authority rows too (MAC);
        # tampering refuses the writable open.
        for _table in ("context_packs", "kernel_config", "identities",
                       "authority_artifacts",
                       # L-05: formerly un-MACed tables verify here
                       # too, so health/status name tampering or
                       # insertion instead of staying green.
                       "providers", "deployments", "endpoints",
                       "capability_claims", "credential_refs",
                       "capability_health", "signed_nonces",
                       "webhook_events", "ops_events",
                       # F-04: plan approvals/revocations and the
                       # attempt_proves index are MAC authority rows
                       # too; a status/health read must not call a
                       # tampered one healthy.
                       "plan_approvals", "plan_approval_revocations",
                       "attempt_proves"):
            if _table in tables:
                _columns = {r[1] for r in self._execute(
                    f"PRAGMA table_info({_table})")}
                if "mac" not in _columns:
                    _rows = int(self._execute_one(
                        f"SELECT COUNT(*) FROM {_table}")[0])
                    if _rows:
                        raise StorageError(
                            f"{_table} has no MAC column (pre-0.10.12 "
                            "state) and carries rows; unsigned rows "
                            "cannot be verified, failing closed")
                    continue
                for row in self._execute(
                        f"SELECT id, payload_json, mac FROM {_table}"
                ):
                    self._verify_mac(
                        _table,
                        {"id": row[0], "payload_json": row[1]}, row[2])
        self._verify_signed_nonces_anchor(tables)
        self._verify_principals_anchor()
        _refuse_foreign_schema_objects_conn(self._conn, self._execute)

    # -- signed_nonces deletion anchor (L-05) -------------------------
    def _signed_nonces_anchor_row(self) -> dict[str, Any] | None:
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "kernel_config" not in tables:
            return None
        for payload_json, mac in self._execute(
                "SELECT payload_json, mac FROM kernel_config "
                "WHERE id='signed_nonces_anchor'"):
            self._verify_mac(
                "kernel_config",
                {"id": "signed_nonces_anchor",
                 "payload_json": payload_json}, mac)
            return _loads(payload_json, what="signed_nonces_anchor")
        return None

    def _refresh_signed_nonces_anchor(self) -> None:
        """Pin nonce count+ids digest in a MAC kernel_config row.

        Called inside the same transaction as every signed_nonces
        write, so deleting nonce rows afterwards (the replay hole
        in audit L-05) mismatches the anchor at verify/health.
        Deleting the anchor row together with the nonces is
        named by summary/health when envelope history exists
        (N-05: signed_nonces_anchor_absent_with_history is a
        critical alert, and a writable open refuses without
        signed migration consent); with no envelope history the
        anchor is established empty on first writable open.
        """
        ids = [str(row[0]) for row in self._execute(
            "SELECT id FROM signed_nonces ORDER BY id")]
        record = {
            "id": "signed_nonces_anchor",
            "count": len(ids),
            "ids_digest": digest({"signed_nonce_ids": ids}),
        }
        payload = canonical_json(record)
        row = {"id": record["id"], "payload_json": payload}
        self._execute(
            "INSERT INTO kernel_config(id, payload_json, mac) "
            "VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
            "payload_json=excluded.payload_json, mac=excluded.mac",
            (record["id"], payload, self._mac("kernel_config", row)))

    def _verify_signed_nonces_anchor(
            self, tables: set | None = None) -> None:
        if tables is None:
            tables = {row[0] for row in self._execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        if "signed_nonces" not in tables:
            return
        anchor = self._signed_nonces_anchor_row()
        ids = [str(row[0]) for row in self._execute(
            "SELECT id FROM signed_nonces ORDER BY id")]
        if anchor is None:
            if ids:
                raise StorageError(
                    "signed_nonces rows exist without their count "
                    "anchor (pre-0.10.12 or anchor deleted); "
                    "replay state cannot be verified, failing closed")
            return
        if (anchor.get("count") != len(ids)
                or anchor.get("ids_digest")
                != digest({"signed_nonce_ids": ids})):
            raise StorageError(
                "signed_nonces anchor mismatch: nonce rows were "
                "deleted or inserted outside the kernel "
                f"(anchored count={anchor.get('count')}, "
                f"present={len(ids)})")

    # -- principals deletion anchor (adjacent attack) -----------------
    def _principals_anchor_row(self):
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "kernel_config" not in tables:
            return None
        columns = {r[1] for r in self._execute(
            "PRAGMA table_info(kernel_config)")}
        if "mac" not in columns:
            return None
        for payload_json, mac in self._execute(
                "SELECT payload_json, mac FROM kernel_config "
                "WHERE id='principals_anchor'"):
            self._verify_mac(
                "kernel_config",
                {"id": "principals_anchor",
                 "payload_json": payload_json}, mac)
            return _loads(payload_json, what="principals_anchor")
        return None

    def _refresh_principals_anchor(self) -> None:
        """Pin principal count+ids digest in a MAC config row.

        Refreshed in the same transaction as every save_principal,
        so deleting a principal row afterwards (health stayed
        green on 0.10.14, and deleting all of them let a new
        first admin be founded over the audit history) mismatches
        the anchor at verify/health/open.
        """
        ids = [str(row[0]) for row in self._execute(
            "SELECT id FROM principals ORDER BY id")]
        record = {
            "id": "principals_anchor",
            "count": len(ids),
            "ids_digest": digest({"principal_ids": ids}),
        }
        payload = canonical_json(record)
        row = {"id": record["id"], "payload_json": payload}
        self._execute(
            "INSERT INTO kernel_config(id, payload_json, mac) "
            "VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
            "payload_json=excluded.payload_json, mac=excluded.mac",
            (record["id"], payload, self._mac("kernel_config", row)))

    def _principals_anchor_absent_with_history(self) -> bool:
        # Same rule as the read-only manifest: absence is
        # deletion/pre-anchor only beside an enrolled human or
        # a non-simulated classification pin.  Established
        # simulated content (audit/grants, no principals, no
        # pin) classifies non-simulated by content alone and
        # must not be bricked demanding migration consent for
        # an anchor that never existed.
        return _principals_anchor_absent_conn(self._conn, self._execute)

    def _verify_principals_anchor(self) -> None:
        anchor = self._principals_anchor_row()
        if anchor is None:
            return
        ids = [str(row[0]) for row in self._execute(
            "SELECT id FROM principals ORDER BY id")]
        if (anchor.get("count") != len(ids)
                or anchor.get("ids_digest")
                != digest({"principal_ids": ids})):
            raise StorageError(
                "principals anchor mismatch: principal rows were "
                "deleted or inserted outside the kernel "
                f"(anchored count={anchor.get('count')}, "
                f"present={len(ids)})")


    # -- state classification: simulated vs non-simulated (H-01) ------
    def state_classification(self) -> dict[str, Any]:
        """Pinned simulated/non-simulated classification of this state.

        Audit H-01 on 0.10.11: plan-demo (simulated) executed on a
        production state with enrolled humans.  The classification
        is therefore a property of the state file, never of the
        caller's say-so: a MAC-signed kernel_config pin written when
        the state is established (simulated kernel first opens it,
        or the first enrolled human is founded), checked against
        the content on every read.  Legacy states without a pin are
        classified from content: an active enrolled human means
        non-simulated whatever else is present; simulated markers
        without an enrolled human mean simulated; established
        non-simulated content (audit/principals/grants with no
        simulated marker) means non-simulated; an empty file is
        unclassified and may become either.  The pin ratchets one
        way only: simulated -> non-simulated when a real human
        enrolls (the T6 migration), never back.
        """
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        pinned: str | None = None
        pin_mac_invalid = False
        if "kernel_config" in tables:
            columns = {r[1] for r in self._execute(
                "PRAGMA table_info(kernel_config)")}
            if "mac" in columns:
                for payload_json, mac in self._execute(
                        "SELECT payload_json, mac FROM kernel_config "
                        "WHERE id='state_classification'"):
                    try:
                        self._verify_mac(
                            "kernel_config",
                            {"id": "state_classification",
                             "payload_json": payload_json}, mac)
                        value = _loads(
                            payload_json,
                            what="state_classification").get(
                                "classification")
                        if value in {"simulated", "non_simulated"}:
                            pinned = str(value)
                        else:
                            pin_mac_invalid = True
                    except StorageError:
                        pin_mac_invalid = True
        enrolled_humans: list[str] = []
        simulated_principals: list[str] = []
        simulated_wrappers: list[str] = []
        enrolled_wrappers: list[str] = []
        principal_count = 0
        if "principals" in tables:
            for (payload_json,) in self._execute(
                    "SELECT payload_json FROM principals"):
                principal_count += 1
                try:
                    row = strict_json_loads(payload_json)
                except (ValueError, TypeError):  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                    continue
                if not isinstance(row, dict) or row.get(
                        "status", "active") != "active":
                    continue
                trust = str(row.get("trust", "enrolled"))
                if (row.get("kind") in {"human", "user"}
                        and trust == "enrolled"):
                    enrolled_humans.append(str(row.get("id")))
                if trust in {"simulated", "simulated_legacy"}:
                    simulated_principals.append(str(row.get("id")))
                if str(row.get("id", "")).startswith(
                        ("runtime:", "cli:")):
                    if trust == "simulated":
                        simulated_wrappers.append(str(row.get("id")))
                    elif trust == "enrolled":
                        enrolled_wrappers.append(str(row.get("id")))
        simulated_event_types: dict[str, int] = {}
        audit_events = 0
        if "audit_events" in tables:
            for (payload_json,) in self._execute(
                    "SELECT payload_json FROM audit_events"):
                audit_events += 1
                try:
                    event_type = str(strict_json_loads(payload_json).get(
                        "event_type", ""))
                except (ValueError, TypeError, AttributeError):  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                    continue
                if "simulated" in event_type:
                    simulated_event_types[event_type] = (
                        simulated_event_types.get(event_type, 0) + 1)
        simulated_events = sum(simulated_event_types.values())
        grants = 0
        if "grants" in tables:
            grants = int(self._execute_one(
                "SELECT COUNT(*) FROM grants")[0])
        if enrolled_humans:
            classification = "non_simulated"
        elif pinned is not None:
            classification = pinned
        elif simulated_events or simulated_principals:
            classification = "simulated"
        elif audit_events or principal_count or grants:
            classification = "non_simulated"
        else:
            classification = "unclassified"
        contaminated = classification == "non_simulated" and bool(
            simulated_events or simulated_wrappers)
        return {
            "classification": classification,
            "pinned": pinned,
            "pin_mac_invalid": pin_mac_invalid,
            "enrolled_humans": sorted(enrolled_humans),
            "simulated_principals": sorted(simulated_principals),
            "simulated_wrappers": sorted(simulated_wrappers),
            "enrolled_wrappers": sorted(enrolled_wrappers),
            "simulated_event_count": simulated_events,
            "simulated_event_types": simulated_event_types,
            "contaminated": contaminated,
        }

    def assert_simulated_open_allowed(self) -> dict[str, Any]:
        """Refuse a simulated profile on a non-simulated state (H-01).

        Called before any simulated write; the refusal itself
        writes nothing, so the audit event count is unchanged.
        """
        info = self.state_classification()
        if info["classification"] == "non_simulated":
            raise StorageError(
                "simulated profile refused: state "
                f"{self.path} is classified non_simulated "
                f"(enrolled_humans={info['enrolled_humans']}, "
                f"pinned={info['pinned']}); plan-demo/demo/"
                "benchmark/evaluate run a simulated approver and "
                "must use a new or documented simulated state -- "
                "no events were written")
        return info

    def pin_state_classification(self, classification: str) -> None:
        """Write/ratchet the classification pin (MAC kernel_config)."""
        if classification not in {"simulated", "non_simulated"}:
            raise StorageError(
                f"unknown state classification: {classification!r}")
        if self.read_only:
            return
        info = self.state_classification()
        if info["classification"] == "non_simulated" \
                and classification == "simulated":
            raise StorageError(
                "state classification ratchet refused: a "
                "non_simulated state can never be re-pinned "
                "simulated")
        if info["pinned"] == classification:
            return
        record = {"id": "state_classification",
                  "classification": classification}
        payload = canonical_json(record)
        row = {"id": record["id"], "payload_json": payload}
        with self.transaction():
            self._execute(
                "INSERT INTO kernel_config(id, payload_json, mac) "
                "VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (record["id"], payload,
                 self._mac("kernel_config", row)))

    def _wrap_principal_key(self, principal_id: str, key: bytes) -> str:
        if self._kernel_key is None:
            raise StorageError("kernel key unavailable; cannot wrap key")
        nonce = secrets.token_bytes(16)
        stream = b""
        counter = 0
        while len(stream) < len(key):
            stream += hmac.new(
                self._kernel_key,
                b"uao-wrap:" + nonce + counter.to_bytes(8, "big"),
                hashlib.sha256).digest()
            counter += 1
        ciphertext = bytes(a ^ b for a, b in zip(key, stream))
        tag = hmac.new(
            self._kernel_key,
            b"uao-wrap-tag:" + principal_id.encode() + nonce + ciphertext,
            hashlib.sha256).hexdigest()
        return canonical_json({
            "nonce": nonce.hex(), "ciphertext": ciphertext.hex(),
            "tag": tag})

    def _unwrap_principal_key(self, principal_id: str, wrapped: str) -> bytes:
        if self._kernel_key is None:
            raise StorageError(
                "kernel key unavailable; principal keys cannot be loaded")
        try:
            data = strict_json_loads(wrapped)
            nonce = bytes.fromhex(str(data["nonce"]))
            ciphertext = bytes.fromhex(str(data["ciphertext"]))
            tag = str(data["tag"])
        except Exception as exc:
            raise StorageError("wrapped principal key is malformed") from exc
        expected = hmac.new(
            self._kernel_key,
            b"uao-wrap-tag:" + principal_id.encode() + nonce + ciphertext,
            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, tag):
            raise StorageError(
                "authority row tampered: principals wrapped key")
        stream = b""
        counter = 0
        while len(stream) < len(ciphertext):
            stream += hmac.new(
                self._kernel_key,
                b"uao-wrap:" + nonce + counter.to_bytes(8, "big"),
                hashlib.sha256).digest()
            counter += 1
        return bytes(a ^ b for a, b in zip(ciphertext, stream))

    # -- lifecycle -----------------------------------------------------
    def _secure_files(self) -> None:
        """DB/WAL/SHM/lock are owner-only whenever they exist."""
        for suffix in ("", "-wal", "-shm", ".lock"):
            candidate = Path(str(self.path) + suffix)
            try:
                if candidate.is_file() and not candidate.is_symlink():
                    os.chmod(candidate, 0o600)
            except OSError:  # silent-ok: best-effort permission tightening; mode is re-checked at open/use
                pass

    def _acquire_lock(self) -> None:
        lock_path = self.path.with_name(self.path.name + ".lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:  # silent-ok: best-effort permission tightening; mode is re-checked at open/use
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

    # -- default audit anchor (M3) -------------------------------------
    def _audit_head(self) -> tuple[int, str]:
        row = self._execute_one(
            "SELECT COUNT(*), COALESCE(MAX(sequence), 0) FROM audit_events"
        )
        count, max_sequence = int(row[0]), int(row[1])
        if count != max_sequence:
            raise StorageError(
                "audit chain has a sequence gap; refusing to anchor or "
                f"open writable (events={count}, max_sequence={max_sequence})"
            )
        if count == 0:
            return 0, _GENESIS_DIGEST
        head = self._execute_one(
            "SELECT event_digest FROM audit_events WHERE sequence = ?",
            (count,),
        )
        return count, str(head[0])

    def _load_or_create_anchor_key(self, key_path: Path) -> bytes:
        if key_path.is_symlink():
            raise StorageError(f"anchor key is a symlink; refusing: {key_path}")
        if key_path.is_file():
            mode = key_path.stat().st_mode & 0o777
            if mode & 0o077:
                raise StorageError(
                    f"anchor key {key_path} must be owner-only (0600); "
                    f"current mode {mode:04o}"
                )
            raw = key_path.read_bytes().strip()
            try:
                material = bytes.fromhex(raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                material = raw
            if len(material) < 32:
                raise StorageError("anchor key is shorter than 32 bytes")
            return material
        material = secrets.token_bytes(32)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            # Another store sharing this key path created it first.
            return self._load_or_create_anchor_key(key_path)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (material.hex() + "\n").encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(key_path.parent)
        return material

    def _setup_default_anchor(self) -> None:
        global _DEFAULT_ANCHOR_WARNED
        env_dir = os.environ.get("UAO_ANCHOR_DIR", "").strip()
        env_key = os.environ.get("UAO_ANCHOR_KEY_FILE", "").strip()
        every_raw = os.environ.get("UAO_ANCHOR_EVERY_N_EVENTS", "").strip()
        if every_raw:
            try:
                every = int(every_raw)
            except ValueError:
                raise StorageError(
                    "UAO_ANCHOR_EVERY_N_EVENTS must be a positive integer"
                ) from None
            if every < 1:
                raise StorageError(
                    "UAO_ANCHOR_EVERY_N_EVENTS must be a positive integer"
                )
            self._anchor_every_n = every
        default_location = not env_dir
        anchor_dir = (
            Path(env_dir).expanduser()
            if env_dir else Path(str(self.path) + ".anchors")
        )
        key_path = (
            Path(env_key).expanduser()
            if env_key else Path(str(self.path) + ".anchor.key")
        )
        if anchor_dir.is_symlink():
            raise StorageError(
                f"anchor directory is a symlink; refusing: {anchor_dir}"
            )
        created_dir = not anchor_dir.exists()
        anchor_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not anchor_dir.is_dir():
            raise StorageError(f"anchor path is not a directory: {anchor_dir}")
        if created_dir or default_location:
            # The default sibling directory is ours to tighten; an
            # operator-supplied UAO_ANCHOR_DIR keeps its own mode.
            try:
                os.chmod(anchor_dir, 0o700)
            except OSError:  # silent-ok: best-effort permission tightening; mode is re-checked at open/use
                pass
        self._anchor_dir = anchor_dir
        self._anchor_file = anchor_dir / f"{self.path.name}.anchor.json"
        self._anchor_key = self._load_or_create_anchor_key(key_path)
        if default_location and not _DEFAULT_ANCHOR_WARNED:
            _DEFAULT_ANCHOR_WARNED = True
            warnings.warn(
                "UAO default audit anchor is local "
                f"({anchor_dir}); it detects audit-tail deletion from "
                "the database alone but does not protect against an "
                "attacker who owns this device. Set UAO_ANCHOR_DIR / "
                "UAO_ANCHOR_KEY_FILE to keep anchors elsewhere.",
                UserWarning, stacklevel=3,
            )
        count, head = self._audit_head()
        if self._anchor_file.is_symlink():
            raise StorageError("anchor file is a symlink; refusing to open")
        if self._anchor_file.is_file():
            anchor = self._read_anchor_file()
            anchored_count = int(anchor["audit"]["event_count"])
            anchored_head = str(anchor["audit"]["head_digest"])
            if anchored_count > count:
                raise StorageError(
                    "audit tail missing: anchor pins "
                    f"{anchored_count} events but the store holds "
                    f"{count}; refusing writable open (truncation or "
                    "rollback). Inspect read-only and restore the "
                    "anchored state or consciously retire the anchor."
                )
            if anchored_count == 0:
                prefix_head = _GENESIS_DIGEST
            else:
                row = self._execute_one(
                    "SELECT event_digest FROM audit_events WHERE sequence = ?",
                    (anchored_count,),
                )
                prefix_head = str(row[0]) if row else ""
            if prefix_head != anchored_head:
                raise StorageError(
                    "anchored audit prefix is not preserved: digest at "
                    f"sequence {anchored_count} differs from the anchor; "
                    "refusing writable open"
                )
            self._anchor_sequence = int(anchor["sequence"])
            self._anchored_event_count = anchored_count
            self._anchored_head = anchored_head
            self._anchor_prev_hash = digest(anchor)
            self._events_since_anchor = count - anchored_count
        else:
            # First writable open (including pre-anchor stores): pin
            # the current head.  This is trust-on-first-use for stores
            # created before default anchoring existed.
            self._write_anchor(count, head)

    def _read_anchor_file(self) -> dict[str, Any]:
        assert self._anchor_file is not None and self._anchor_key is not None
        try:
            raw = self._anchor_file.read_bytes()
            if len(raw) > 1024 * 1024:
                raise ValueError("anchor file implausibly large")
            anchor = strict_json_loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise StorageError(
                f"default audit anchor is corrupt; refusing writable "
                f"open: {exc}"
            ) from exc
        audit = anchor.get("audit") if isinstance(anchor, dict) else None
        if (
            not isinstance(anchor, dict)
            or anchor.get("kind") != ANCHOR_KIND
            or anchor.get("version") != ANCHOR_VERSION
            or anchor.get("algorithm") != "HMAC-SHA256"
            or not isinstance(anchor.get("sequence"), int)
            or anchor["sequence"] < 1
            or not isinstance(audit, dict)
            or not isinstance(audit.get("event_count"), int)
            or audit["event_count"] < 0
            or not isinstance(audit.get("head_digest"), str)
            or anchor.get("database_file") != self.path.name
        ):
            raise StorageError(
                "default audit anchor has an unexpected shape; "
                "refusing writable open"
            )
        if not _anchor_signature_valid(anchor, self._anchor_key):
            raise StorageError(
                "default audit anchor signature is invalid; refusing "
                "writable open"
            )
        return anchor

    def _write_anchor(self, count: int, head: str) -> None:
        assert self._anchor_file is not None and self._anchor_key is not None
        assert self._anchor_dir is not None
        sequence = self._anchor_sequence + 1
        anchor: dict[str, Any] = {
            "kind": ANCHOR_KIND,
            "version": ANCHOR_VERSION,
            "algorithm": "HMAC-SHA256",
            "anchor_alg": "hmac_local",
            "sequence": sequence,
            "created_at": datetime.now(timezone.utc).isoformat().replace(
                "+00:00", "Z"
            ),
            "database_file": self.path.name,
            "audit": {
                "event_count": count,
                "head_digest": head,
                "last_sequence": count,
            },
            "prev_anchor_hash": self._anchor_prev_hash,
            "note_ar": (
                "مرساة تدقيق افتراضية محلية موقّعة HMAC؛ تكشف حذف ذيل "
                "التدقيق من القاعدة وحدها ولا تحمي ممن يملك الجهاز"
            ),
        }
        anchor["signature"] = _anchor_sign(anchor, self._anchor_key)
        content = (
            json.dumps(anchor, ensure_ascii=False, indent=2, sort_keys=True)
            + "\n"
        ).encode("utf-8")
        tmp = self._anchor_dir / (
            f".{self._anchor_file.name}.tmp-{uuid.uuid4().hex}"
        )
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(content)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._anchor_file)
        os.chmod(self._anchor_file, 0o600)
        _fsync_dir(self._anchor_dir)
        self._anchor_sequence = sequence
        self._anchored_event_count = count
        self._anchored_head = head
        self._anchor_prev_hash = digest(anchor)
        self._events_since_anchor = 0
        self._anchor_pending = False

    def _refresh_anchor(self, *, force: bool = False) -> None:
        """Update the anchor if the head moved; never raise into a
        caller whose audit append already committed -- warn and retry
        on the next append/close instead."""
        if self.read_only or self._anchor_file is None:
            return
        with self._lock:
            self._refresh_anchor_locked(force=force)

    def _refresh_anchor_locked(self, *, force: bool = False) -> None:
        try:
            count, head = self._audit_head()
            if not force and count == self._anchored_event_count \
                    and head == self._anchored_head:
                self._anchor_pending = False
                self._events_since_anchor = 0
                return
            if count < self._anchored_event_count:
                raise StorageError(
                    "audit count shrank below the anchor while open"
                )
            self._write_anchor(count, head)
        except Exception as exc:  # anchor lag must not corrupt the store
            self._anchor_pending = True
            warnings.warn(
                f"default audit anchor update failed ({exc}); the "
                "anchor lags the audit head and will retry on the "
                "next append/close",
                UserWarning, stacklevel=3,
            )

    @property
    def anchor_info(self) -> dict[str, Any]:
        """Non-secret default-anchor status for reports/diagnostics."""
        return {
            "enabled": self._anchor_file is not None,
            "directory": str(self._anchor_dir) if self._anchor_dir else None,
            "file": str(self._anchor_file) if self._anchor_file else None,
            "sequence": self._anchor_sequence,
            "anchored_event_count": self._anchored_event_count,
            "anchored_head_digest": self._anchored_head,
            "pending": self._anchor_pending,
        }

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                # Refresh before flipping _closed: the anchor read
                # goes through _execute, which refuses a closed store.
                if not self.read_only and not self._transaction_depth:
                    self._refresh_anchor()
            finally:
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
            with self._lock:
                self._conn.execute(
                    "PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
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
            integrity = self._execute_one("PRAGMA integrity_check")[0]
        except (sqlite3.Error, StorageError) as exc:
            raise StorageError(f"state store is corrupt or not SQLite: {exc}") from exc
        if integrity != "ok":
            raise StorageError(f"state store integrity check failed: {integrity}")

        try:
            tables = {
                row[0]
                for row in self._execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            user_version = int(self._execute_one("PRAGMA user_version")[0])
        except (sqlite3.Error, StorageError) as exc:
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
                        self._execute(statement)
                self._execute(
                    "INSERT INTO metadata(key, value) VALUES('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
                self._execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            return

        try:
            version_values = _schema_version_values_conn(
                self._conn, self._execute)
        except (sqlite3.Error, StorageError) as exc:
            raise StorageError(f"state store metadata is corrupt: {exc}") from exc
        if not version_values:
            raise StorageError("state store has no schema version; refusing to guess")
        if len(version_values) > 1:
            raise StorageError(
                "state store has duplicate schema_version rows "
                f"({len(version_values)}); refusing ambiguous "
                "schema authority (tamper evidence)")
        try:
            version = int(version_values[0])
        except (TypeError, ValueError) as exc:
            raise StorageError("state store schema version is corrupt") from exc
        if version in (1, 2, 3) and user_version == version:
            # P-01 adjacent door: a current v4 state relabelled
            # v1-v3 by a DB writer must not enter the schema
            # migration that signs authority rows wholesale.
            if "principals" in tables:
                _cols = {r[1] for r in self._execute(
                    "PRAGMA table_info(principals)")}
                if "mac" in _cols and self._execute_one(
                        "SELECT 1 FROM principals WHERE mac != '' "
                        "AND mac IS NOT NULL LIMIT 1") is not None:
                    raise StorageError(
                        "state schema version downgrade refused: "
                        "signed v4 principal rows exist under a "
                        f"v{version} label (tamper evidence)")
            if "kernel_config" in tables and self._execute_one(
                    "SELECT 1 FROM kernel_config WHERE "
                    "id='signed_nonces_anchor' LIMIT 1") is not None:
                raise StorageError(
                    "state schema version downgrade refused: "
                    "signed_nonces anchor exists under a "
                    f"v{version} label (tamper evidence)")
            # v1-v3 -> v4 signs existing authority rows with the kernel
            # key.  Signing rows nobody vouched for would launder
            # tampering, so it requires explicit signed consent (Q3):
            # uao migrate --sign-existing --by <admin> --by-key <file>.
            if self.read_only or not self._migrate_sign_existing_by:
                raise StorageError(
                    f"state schema v{version} requires explicit migration: "
                    "uao migrate --sign-existing --by <admin> "
                    "--by-key <0600 key file> --state <path>")
            self._migrate_sign_existing(version)
            version = SCHEMA_VERSION
            user_version = SCHEMA_VERSION
            tables = {
                row[0]
                for row in self._execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")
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

    def _registered_migration_admin(
            self, admin: str) -> tuple[dict[str, Any], str]:
        """MAC-verified active admin/owner row, or StorageError.

        Both consent backends (SSHSIG and HMAC) resolve the signer
        through this one door: the principals row must carry a
        valid kernel MAC, its payload id must match the column,
        and the principal must be active with an admin/owner role.
        Reading the row raw (the pre-fix SSHSIG path) let a DB
        writer swap the owner's public_key for their own, plant
        an unsigned nonce row, and have migration launder both.
        """
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "principals" not in tables:
            raise StorageError(
                "migration consent signer is not a registered "
                "principal in this state")
        columns = {r[1] for r in self._execute(
            "PRAGMA table_info(principals)")}
        if "mac" not in columns:
            raise StorageError(
                "migration consent signer row has no MAC column; "
                "the registered admin cannot be authenticated, "
                "failing closed")
        row = self._execute_one(
            "SELECT id, payload_json, wrapped_key_json, mac "
            "FROM principals WHERE id = ?", (admin,))
        if row is None:
            raise StorageError(
                "migration consent signer is not a registered "
                "principal in this state")
        try:
            self._verify_mac("principals", {
                "id": row[0], "payload_json": row[1],
                "wrapped_key_json": row[2]}, row[3])
        except StorageError as exc:
            raise StorageError(
                "migration consent signer row MAC verification "
                f"failed; refusing to trust the registry row: {exc}"
            ) from exc
        record = _loads(row[1], what="principal")
        if record.get("id") != admin:
            raise StorageError(
                "migration consent signer row id mismatch")
        if record.get("status", "active") != "active" or not (
                {"admin", "owner"} & set(record.get("roles") or ())):
            raise StorageError(
                "migration consent requires an active registered "
                "admin/owner")
        return record, str(row[2])

    def _verify_migration_sshsig(
            self, admin: str, envelope: dict[str, Any],
            ) -> dict[str, Any]:
        """Ed25519 migration consent vs the registered public key."""
        from .canonical import canonical_json as _canonical
        from .canonical import digest as _digest
        from .kernel.ed25519_verify import (
            SignatureError, verify_sshsig)
        record, _wrapped = self._registered_migration_admin(admin)
        public_key = str(record.get("public_key") or "")
        if record.get("key_alg") != "ed25519-sshsig" \
                or len(public_key) != 64:
            raise StorageError(
                "migration SSHSIG envelope signer is not a "
                "registered Ed25519 admin")
        try:
            public_bytes = bytes.fromhex(public_key)
        except ValueError as exc:
            raise StorageError(
                "migration SSHSIG envelope signer is not a "
                "registered Ed25519 admin") from exc
        if envelope.get("purpose") != "migrate_sign_existing" \
                or envelope.get("signer_kind") != record.get("kind"):
            raise StorageError(
                "migration envelope purpose/kind mismatch")
        payload = envelope.get("payload")
        if not isinstance(payload, dict) \
                or _digest(payload) != envelope.get("payload_digest"):
            raise StorageError(
                "migration envelope payload digest mismatch")
        try:
            expires = datetime.fromisoformat(
                str(envelope["expires_at"]).replace("Z", "+00:00"))
        except Exception as exc:
            raise StorageError(
                "migration envelope is malformed") from exc
        if expires.tzinfo is None or datetime.now(
                timezone.utc) >= expires:
            raise StorageError("migration envelope expired")
        unsigned = {k: v for k, v in envelope.items()
                    if k != "signature"}
        try:
            verify_sshsig(
                public_bytes,
                namespace="uao-migrate_sign_existing",
                message=_canonical(unsigned).encode("utf-8"),
                armored=str(envelope.get("signature", "")))
        except (SignatureError, ValueError) as exc:
            raise StorageError(
                f"migration envelope signature invalid: {exc}"
            ) from exc
        return dict(payload)

    def _verify_migration_consent(
            self, from_version: int, to_version: int,
            manifest: dict[str, Any]) -> dict[str, Any]:
        """Signed admin consent for a migration, or StorageError.

        A fabricated envelope dict without the key signs nothing.
        Q3: an Ed25519 admin signs SSHSIG and is verified against
        the registered public key in the principals row; an HMAC
        admin is verified with the supplied admin key.  Both
        resolve the signer through the MAC-verified registry row
        (active admin/owner), and the envelope payload must bind
        exactly this migration and the digest of exactly the rows
        being signed -- consent is never blind, and a row planted
        after consent invalidates the envelope.
        """
        admin = str(self._migrate_sign_existing_by or "").strip()
        envelope = self._migration_envelope or {}
        if not admin or envelope.get("signer_id") != admin:
            raise StorageError(
                "migration requires a signed envelope from the named admin")
        if envelope.get("algorithm") == "ed25519-sshsig":
            payload = self._verify_migration_sshsig(admin, envelope)
        else:
            if not self._migration_admin_key:
                raise StorageError(
                    "migration requires the admin key to verify consent")
            # The supplied key must BE the registered admin key:
            # verifying the envelope with the same supplied key
            # that signed it would let any key consent (found by
            # the 0.10.13 acceptance test with a wrong key).
            record, wrapped = self._registered_migration_admin(admin)
            if record.get("kind") != envelope.get("signer_kind"):
                raise StorageError(
                    "migration envelope signer kind does not match "
                    "the registry")
            registered_key = self._unwrap_principal_key(admin, wrapped)
            if not hmac.compare_digest(
                    bytes(registered_key),
                    bytes(self._migration_admin_key)):
                raise StorageError(
                    "migration admin key does not match the "
                    "registered admin key")
            from .models import Identity as _Identity
            from .vault import IdentityKeyring as _Keyring
            keyring = _Keyring()
            keyring.import_key(
                _Identity(id=admin,
                          kind=str(envelope.get("signer_kind", "human"))),
                self._migration_admin_key)
            try:
                payload = keyring.verify(
                    envelope, purpose="migrate_sign_existing")
            except Exception as exc:
                raise StorageError(
                    f"migration envelope signature invalid: {exc}"
                ) from exc
        if payload.get("from_version") != from_version \
                or payload.get("to_version") != to_version:
            raise StorageError("migration envelope does not bind this migration")
        expected_counts = {
            table: info["count"]
            for table, info in manifest["tables"].items()}
        if payload.get("expect_digest") != \
                manifest["signed_rows_digest"]:
            raise StorageError(
                "migration consent does not carry the admin's "
                "explicit --expect-digest for the exact rows "
                "being signed (signed_rows_digest mismatch); "
                "inspect the row content first, then pass the "
                "digest explicitly")
        if payload.get("signed_rows_digest") != \
                manifest["signed_rows_digest"] \
                or payload.get("signed_rows") != expected_counts:
            raise StorageError(
                "migration envelope does not bind the exact rows "
                "being signed (signed_rows_digest mismatch); "
                "inspect them with uao health --state <path> and "
                "re-run migrate so consent names the current set")
        return payload

    def _migration_manifest_for(
            self, from_version: int,
            unsigned: dict[str, list[tuple[Any, ...]]] | None = None,
            ) -> dict[str, Any]:
        if from_version == SCHEMA_VERSION:
            _p_absent = \
                self._principals_anchor_absent_with_history()
            return _migration_rows_manifest(
                unsigned if unsigned is not None
                else self._unsigned_mac_rows(),
                nonce_anchor_absent_with_history=(
                    self._nonce_anchor_absent_with_history()),
                principals_anchor_absent_with_history=_p_absent,
                principals_anchor_candidate=(
                    _principals_anchor_candidate_conn(self._conn, self._execute)
                    if _p_absent else None),
                nonce_anchor_conflict=_nonce_anchor_conflict_conn(
                    self._conn, self._execute))
        rows_by_table: dict[str, list[tuple[Any, ...]]] = {}
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ("components", "grants", "approvals",
                      "reconciliation_cases"):
            if table not in tables:
                continue
            fields, _pk = _MAC_TABLE_SHAPES[table]
            rows = self._execute(
                f"SELECT {', '.join(fields)} FROM {table}")
            if rows:
                rows_by_table[table] = rows
        _p_absent = self._principals_anchor_absent_with_history()
        return _migration_rows_manifest(
            rows_by_table,
            nonce_anchor_absent_with_history=(
                self._nonce_anchor_absent_with_history()),
            principals_anchor_absent_with_history=_p_absent,
            principals_anchor_candidate=(
                _principals_anchor_candidate_conn(self._conn, self._execute)
                if _p_absent else None),
            nonce_anchor_conflict=_nonce_anchor_conflict_conn(
                self._conn, self._execute))

    def _verified_marker_tables(self) -> set[str]:
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "kernel_config" not in tables \
                or self._kernel_key is None:
            return set()
        columns = {r[1] for r in self._execute(
            "PRAGMA table_info(kernel_config)")}
        if "mac" not in columns:
            return set()
        for payload_json, mac in self._execute(
                "SELECT payload_json, mac FROM kernel_config "
                "WHERE id='legacy_mac_migration_pending'"):
            try:
                self._verify_mac(
                    "kernel_config",
                    {"id": "legacy_mac_migration_pending",
                     "payload_json": payload_json}, mac)
                marker = _loads(
                    payload_json,
                    what="legacy_mac_migration_pending")
            except StorageError:  # silent-ok: invalid marker grants no eligibility; MAC verification names it
                continue
            named = {str(t) for t in marker.get("tables") or ()
                     if str(t) in _LEGACY_UNSIGNED_MAC_TABLES}
            current = _migration_rows_manifest({
                _t: _rows for _t, _rows in
                self._all_unsigned_mac_rows().items()
                if _t in named})["signed_rows_digest"]
            if marker.get("rows_digest") == current:
                return named
        return set()

    def _legacy_eligible_tables(self) -> set[str]:
        """Legacy tables whose unsigned rows migration may sign.

        Q-01: no table qualifies beside current-era evidence
        (anchor/pin rows, signed legacy rows) -- a dropped MAC
        column there is manufactured provenance, and a marker
        written for such a shape by an earlier release does not
        revive it.
        """
        if _current_era_evidence_conn(self._conn, self._execute):
            return set()
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        eligible = set(self._legacy_mac_absent_at_open)
        for table in _LEGACY_UNSIGNED_MAC_TABLES:
            if table not in tables:
                continue
            columns = {r[1] for r in self._execute(
                f"PRAGMA table_info({table})")}
            if "mac" not in columns:
                eligible.add(table)
        # Kernel-written provenance marker (MAC-verified and
        # bound to the exact unsigned row set; a forged, stale,
        # or row-set-mismatched marker proves nothing).
        eligible |= self._verified_marker_tables()
        # Genuine legacy shape after an earlier refused open
        # added the columns (pre-marker releases): no legacy
        # row is signed and no nonce anchor exists.  A planted
        # row in a current state fails both halves.
        any_signed = False
        for table in _LEGACY_UNSIGNED_MAC_TABLES:
            if table not in tables:
                continue
            columns = {r[1] for r in self._execute(
                f"PRAGMA table_info({table})")}
            if "mac" in columns and self._execute_one(
                    f"SELECT 1 FROM {table} WHERE mac != '' "
                    "AND mac IS NOT NULL LIMIT 1") is not None:
                any_signed = True
                break
        anchor_present = False
        try:
            anchor_present = (
                self._signed_nonces_anchor_row() is not None)
        except StorageError:  # silent-ok: tampered anchor grants no fallback; verification names it
            anchor_present = True
        if not any_signed and not anchor_present \
                and not self._nonce_anchor_absent_with_history():
            eligible |= set(_LEGACY_UNSIGNED_MAC_TABLES)
        return eligible & set(_LEGACY_UNSIGNED_MAC_TABLES)

    def _unsigned_mac_rows(self) -> dict[str, list[tuple[Any, ...]]]:
        """Eligible legacy unsigned rows migration may sign (P-01)."""
        eligible = self._legacy_eligible_tables()
        return {table: rows for table, rows
                in self._all_unsigned_mac_rows().items()
                if table in eligible}

    def _tampered_unsigned_rows(
            self) -> dict[str, list[tuple[Any, ...]]]:
        """Empty-MAC rows migration must never sign (P-01)."""
        eligible = self._legacy_eligible_tables()
        return {table: rows for table, rows
                in self._all_unsigned_mac_rows().items()
                if table not in eligible}

    def _all_unsigned_mac_rows(
            self) -> dict[str, list[tuple[Any, ...]]]:
        """Empty-MAC rows per MAC table."""
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        unsigned: dict[str, list[tuple[Any, ...]]] = {}
        for table, (fields, _pk) in _MAC_TABLE_SHAPES.items():
            if table not in tables:
                continue
            columns = {r[1] for r in self._execute(
                f"PRAGMA table_info({table})")}
            if "mac" not in columns:
                rows = self._execute(
                    f"SELECT {', '.join(fields)} FROM {table}")
                if rows:
                    unsigned[table] = rows
                continue
            rows = self._execute(
                f"SELECT {', '.join(fields)} FROM {table} "
                "WHERE mac = '' OR mac IS NULL")
            if rows:
                unsigned[table] = rows
        return unsigned

    def _nonce_anchor_absent_with_history(self) -> bool:
        """Anchor missing while envelope acts are on record (N-05).

        Deleting every signed_nonces row together with its anchor
        used to leave health green.  Since 0.10.13 the anchor is
        established on first writable open, so its absence beside
        a non-simulated state with audit history is deletion (or
        a pre-anchor legacy state), never a fresh state.  A
        simulated state's nonces carry no authority, so absence
        there is established empty on open instead.
        """
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "signed_nonces" not in tables:
            return False
        if self._signed_nonces_anchor_row() is not None:
            return False
        if self.state_classification()["classification"] \
                != "non_simulated":
            return False
        if "audit_events" not in tables:
            return False
        return int(self._execute_one(
            "SELECT COUNT(*) FROM audit_events")[0]) > 0

    def _migrate_legacy_mac_rows_if_consented(self) -> None:
        """Sign eligible legacy rows under admin consent (P-01).

        Only tables that were actually unsigned before 0.10.12,
        with provenance (MAC column absent at open, a
        kernel-written MAC marker, or the genuine legacy
        shape), may be signed -- and only under a consent
        envelope carrying the admin's explicit --expect-digest
        of exactly those rows' content manifest.  Empty-MAC
        rows anywhere else are tamper evidence: migration
        refuses them outright, with or without consent, and
        the open message never directs the admin to migrate
        them.  A missing nonce anchor beside envelope history
        with no eligible legacy rows to sign is likewise
        refused: re-founding the anchor over the present
        count would launder deleted replay evidence into a
        green health report.
        """
        _refuse_foreign_schema_objects_conn(self._conn, self._execute)
        self._verify_principals_anchor()
        unsigned = self._unsigned_mac_rows()
        tampered = self._tampered_unsigned_rows()
        anchor_absent = self._nonce_anchor_absent_with_history()
        principals_absent = \
            self._principals_anchor_absent_with_history()
        # Re-founding the nonce anchor is migration only when
        # signed_nonces itself carries legacy provenance (MAC
        # column absent at open, or the kernel marker binding
        # its exact row set).  A planted legacy-looking row in
        # another table -- or a planted nonce row -- after the
        # nonces and anchor were deleted proves nothing.
        nonce_provenanced = (
            "signed_nonces" in self._legacy_mac_absent_at_open
            or "signed_nonces" in self._verified_marker_tables()) \
            and not _current_era_evidence_conn(
                self._conn, self._execute)
        present_nonces = int(self._execute_one(
            "SELECT COUNT(*) FROM signed_nonces")[0]) \
            if "signed_nonces" in {row[0] for row in self._execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table'")} else 0
        if tampered:
            named = ", ".join(
                f"{table} x{len(rows)}"
                for table, rows in sorted(tampered.items()))
            raise StorageError(
                f"unsigned authority rows ({named}) are tamper "
                "evidence, not legacy rows: those tables were "
                "MAC-signed before 0.10.12 or carry no legacy "
                "provenance in this state, so migration will "
                "never sign them.  Restore the state from a "
                "verified backup and investigate the DB writer; "
                "do not delete rows by SQL")
        if not unsigned and not anchor_absent \
                and not principals_absent:
            # Clear a stale provenance marker so a row planted
            # later cannot borrow eligibility from it.
            tables = {row[0] for row in self._execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table'")}
            if "kernel_config" in tables:
                self._execute(
                    "DELETE FROM kernel_config WHERE "
                    "id='legacy_mac_migration_pending'")
            return
        if anchor_absent and present_nonces == 0:
            # Q-01: approving an empty set must never re-found
            # the replay anchor over zero beside history, even
            # with manufactured or genuine legacy provenance --
            # deleted-all and never-any are indistinguishable,
            # and the manifest flag already names the absence.
            raise StorageError(
                "signed_nonces anchor is absent beside envelope "
                "history and no nonce rows remain: refusing to "
                "re-found the replay anchor over zero, which "
                "would launder deleted signed_nonces into green "
                "health.  Restore the state (or its nonce "
                "anchor) from a verified backup; migration "
                "cannot sign this away")
        if anchor_absent and not nonce_provenanced:
            raise StorageError(
                "signed_nonces anchor is absent beside envelope "
                "history and signed_nonces carries no legacy "
                "provenance: refusing to re-found the replay "
                "anchor over the present nonce count, which "
                "would launder deleted signed_nonces into "
                "green health, whatever legacy-looking row was "
                "planted beside the deletion.  Restore the "
                "state (or its nonce anchor) from a verified "
                "backup; migration cannot sign this away")
        if not self._migrate_sign_existing_by:
            if not unsigned and principals_absent:
                raise StorageError(
                    "principals anchor is absent beside "
                    "non-simulated history: principal deletion "
                    "cannot be distinguished from a pre-anchor "
                    "state, so a writable open will not "
                    "establish the anchor silently.  Inspect "
                    "the candidate principal ids in the "
                    "migration manifest: uao migrate "
                    "--sign-existing --by <admin> --by-key "
                    "<0600 key file> --state <path> prints it "
                    "and signs nothing; then re-run with "
                    "--expect-digest <signed_rows_digest> to "
                    "consent to exactly that principal set")
            named = ", ".join(sorted(unsigned))
            raise StorageError(
                f"unsigned legacy rows ({named}) cannot be "
                "verified; this state predates MAC signing of "
                "those tables (pre-0.10.12).  Inspect the row "
                "content and manifest digest first: uao "
                "migrate --sign-existing --by <admin> --by-key "
                "<0600 key file> --state <path> prints both "
                "and signs nothing; then re-run with "
                "--expect-digest <signed_rows_digest> to "
                "consent to exactly those rows.  Do not delete "
                "rows by SQL: that destroys replay evidence")
        admin = str(self._migrate_sign_existing_by).strip()
        manifest = self._migration_manifest_for(
            SCHEMA_VERSION, unsigned)
        self._verify_migration_consent(
            SCHEMA_VERSION, SCHEMA_VERSION, manifest)
        counts: dict[str, int] = {}
        _nonce_ids_before = [str(r[0]) for r in self._execute(
            "SELECT id FROM signed_nonces ORDER BY id")]
        _principal_ids_before = [str(r[0]) for r in self._execute(
            "SELECT id FROM principals ORDER BY id")]
        with self.transaction():
            for table, rows in unsigned.items():
                fields, pk = _MAC_TABLE_SHAPES[table]
                columns = {r[1] for r in self._execute(
                    f"PRAGMA table_info({table})")}
                if "mac" not in columns:
                    self._execute(
                        f"ALTER TABLE {table} ADD COLUMN mac TEXT "
                        "NOT NULL DEFAULT ''")
                where = " AND ".join(f"{col} = ?" for col in pk)
                for row in rows:
                    record = dict(zip(fields, row))
                    self._execute(
                        f"UPDATE {table} SET mac = ? WHERE {where}",
                        (self._mac(table, record),
                         *(record[col] for col in pk)))
                counts[table] = len(rows)
            self._execute(
                "DELETE FROM kernel_config WHERE "
                "id='legacy_mac_migration_pending'")
            # Defence in depth: the signed set and the anchored
            # id sets must be exactly what consent named; any
            # drift (a schema object firing mid-signing, a row
            # deleted under the transaction) rolls everything
            # back instead of sealing the remainder.
            _refuse_foreign_schema_objects_conn(self._conn, self._execute)
            if self._all_unsigned_mac_rows():
                raise StorageError(
                    "migration signing left unsigned rows; "
                    "refusing to seal a partial set")
            if [str(r[0]) for r in self._execute(
                    "SELECT id FROM signed_nonces ORDER BY id")] \
                    != _nonce_ids_before:
                raise StorageError(
                    "signed_nonces set changed during migration "
                    "signing; refusing to anchor the remainder")
            if [str(r[0]) for r in self._execute(
                    "SELECT id FROM principals ORDER BY id")] \
                    != _principal_ids_before:
                raise StorageError(
                    "principals set changed during migration "
                    "signing; refusing to anchor the remainder")
            self._refresh_signed_nonces_anchor()
            if principals_absent:
                self._refresh_principals_anchor()
        self.last_migration_report = {
            "kind": "legacy_mac_rows",
            "signed_by": admin,
            "signed_rows": counts,
            "signed_row_ids": {
                table: info["ids"]
                for table, info in manifest["tables"].items()},
            "signed_rows_manifest": manifest,
            "signed_rows_digest": manifest["signed_rows_digest"],
            "nonce_anchor_absent_with_history": anchor_absent,
            "nonce_anchor_established": True,
            "principals_anchor_absent_with_history":
                principals_absent,
            "principals_anchor_established": principals_absent,
        }
        from .security import AuditLog
        AuditLog(self).append(
            "state.migrated_sign_existing", actor=admin,
            subject="state",
            payload={"from_version": SCHEMA_VERSION,
                     "to_version": SCHEMA_VERSION,
                     "migration": "legacy_mac_rows",
                     "signed_rows": counts,
                     "signed_rows_manifest": manifest,
                     "signed_rows_digest":
                         manifest["signed_rows_digest"],
                     "envelope_digest": digest(
                         self._migration_envelope or {})})

    def _migrate_sign_existing(self, from_version: int) -> None:
        """Sign existing authority rows once, with admin consent (Q3)."""
        admin = str(self._migrate_sign_existing_by or "").strip()
        envelope = self._migration_envelope or {}
        manifest = self._migration_manifest_for(from_version)
        payload = self._verify_migration_consent(
            from_version, SCHEMA_VERSION, manifest)
        counts = {table: info["count"] for table, info
                  in manifest["tables"].items()}
        with self.transaction():
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    self._execute(statement)
            for table in ("components", "grants", "approvals",
                          "reconciliation_cases"):
                columns = {row[1] for row in self._execute(
                    f"PRAGMA table_info({table})")}
                if "mac" not in columns:
                    self._execute(
                        f"ALTER TABLE {table} ADD COLUMN mac TEXT "
                        "NOT NULL DEFAULT ''")
            # Grants: live state moves out of the payload into
            # grant_state; the payload keeps immutable terms only.
            for grant_id, payload_json in self._execute(
                    "SELECT id, payload_json FROM grants"):
                data = _loads(payload_json, what="grant")
                state = {
                    "grant_id": grant_id,
                    "status": str(data.pop("status", "active")),
                    "calls_used": int(data.pop("calls_used", 0)),
                    "budget_used": int(data.pop("budget_used", 0)),
                }
                data.pop("parent_grant", None)
                new_payload = canonical_json(data)
                self._execute(
                    "UPDATE grants SET payload_json=?, mac=? WHERE id=?",
                    (new_payload,
                     self._mac("grants", {"id": grant_id,
                                          "payload_json": new_payload}),
                     grant_id))
                self._execute(
                    "INSERT INTO grant_state(grant_id, status, calls_used, "
                    "budget_used, mac) VALUES(?, ?, ?, ?, ?) "
                    "ON CONFLICT(grant_id) DO UPDATE SET "
                    "status=excluded.status, calls_used=excluded.calls_used, "
                    "budget_used=excluded.budget_used, mac=excluded.mac",
                    (grant_id, state["status"], state["calls_used"],
                     state["budget_used"], self._mac("grant_state", state)))
            for row in self._execute(
                    "SELECT id, version, state, payload_json "
                    "FROM components"):
                self._execute(
                    "UPDATE components SET mac=? WHERE id=? AND version=?",
                    (self._mac("components", {
                        "id": row[0], "version": row[1], "state": row[2],
                        "payload_json": row[3]}), row[0], row[1]))
            for row in self._execute(
                    "SELECT id, status, action_digest, payload_json "
                    "FROM approvals"):
                self._execute(
                    "UPDATE approvals SET mac=? WHERE id=?",
                    (self._mac("approvals", {
                        "id": row[0], "status": row[1],
                        "action_digest": row[2], "payload_json": row[3]}),
                     row[0]))
            for row in self._execute(
                    "SELECT id, attempt_id, status, payload_json "
                    "FROM reconciliation_cases"):
                self._execute(
                    "UPDATE reconciliation_cases SET mac=? WHERE id=?",
                    (self._mac("reconciliation_cases", {
                        "id": row[0], "attempt_id": row[1],
                        "status": row[2], "payload_json": row[3]}), row[0]))
            self._execute(
                "UPDATE metadata SET value=? WHERE key='schema_version'",
                (str(SCHEMA_VERSION),))
            self._execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._execute(
                "INSERT INTO metadata(key, value) VALUES('migration', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (canonical_json({
                    "from_version": from_version,
                    "to_version": SCHEMA_VERSION,
                    "signed_by": admin,
                    "signed_rows": counts,
                    "signed_rows_digest":
                        manifest["signed_rows_digest"],
                    "envelope_digest": digest(envelope),
                    "kernel_key_fingerprint": self.kernel_key_fingerprint,
                }),))
        self.last_migration_report = {
            "kind": "schema_migration",
            "signed_by": admin,
            "signed_rows": counts,
            "signed_row_ids": {
                table: info["ids"]
                for table, info in manifest["tables"].items()},
            "signed_rows_manifest": manifest,
            "signed_rows_digest": manifest["signed_rows_digest"],
        }
        # Audit event after the migration commit; the chain is the
        # durable record that existing rows were signed, and by whom.
        from .security import AuditLog
        AuditLog(self).append(
            "state.migrated_sign_existing", actor=admin, subject="state",
            payload={"from_version": from_version,
                     "to_version": SCHEMA_VERSION,
                     "signed_rows": counts,
                     "signed_rows_manifest": manifest,
                     "signed_rows_digest":
                         manifest["signed_rows_digest"],
                     "envelope_digest": digest(envelope)})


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
                # Anchor only after COMMIT: pinning an event that then
                # rolls back would make the next open refuse a healthy
                # store.  _refresh_anchor warns instead of raising.
                if self._anchor_pending or (
                    self._events_since_anchor >= self._anchor_every_n
                ):
                    self._refresh_anchor()

    def _execute(self, sql: str,
                 params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        """Run one statement and return its rows as plain tuples.

        M-01: the shared connection (check_same_thread=False) must
        never hand a live cursor to a caller.  Rows are fetched
        while ``self._lock`` is held, so no other thread's statement
        can interleave between execute and fetch and corrupt the
        result (empty PRAGMA table_info, truncated rows, IndexError).
        Callers receive data, never a cursor.
        """
        try:
            with self._lock:
                self._ensure_open()
                cursor = self._conn.execute(sql, params)
                return [tuple(row) for row in cursor.fetchall()]
        except sqlite3.IntegrityError:
            raise
        except sqlite3.Error as exc:
            raise StorageError(f"state store operation failed: {exc}") from exc

    def _execute_one(self, sql: str,
                     params: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
        """First row of one statement (fetched under the lock), or None."""
        rows = self._execute(sql, params)
        return rows[0] if rows else None

    def _execute_write(self, sql: str,
                       params: tuple[Any, ...] = ()) -> int:
        """Run one write statement; return rowcount read under the lock."""
        try:
            with self._lock:
                self._ensure_open()
                cursor = self._conn.execute(sql, params)
                cursor.fetchall()
                return int(cursor.rowcount)
        except sqlite3.IntegrityError:
            raise
        except sqlite3.Error as exc:
            raise StorageError(f"state store operation failed: {exc}") from exc

    def _save_simple(self, table: str, entity_id: str, value: Any) -> None:
        payload = _dumps(value)
        row = {"id": entity_id, "payload_json": payload}
        with self.transaction():
            self._execute(
                f"INSERT INTO {table}(id, payload_json, mac) VALUES(?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (entity_id, payload, self._mac(table, row)),
            )

    def _insert_simple(self, table: str, entity_id: str, value: Any) -> None:
        payload = _dumps(value)
        row = {"id": entity_id, "payload_json": payload}
        with self.transaction():
            try:
                self._execute(
                    f"INSERT INTO {table}(id, payload_json, mac) "
                    "VALUES(?, ?, ?)",
                    (entity_id, payload, self._mac(table, row)),
                )
            except sqlite3.IntegrityError as exc:
                raise StorageError(
                    f"{table} record already exists: {entity_id}"
                ) from exc

    def _load_simple(self, table: str, what: str) -> list[dict[str, Any]]:
        columns = {row[1] for row in self._execute(
            f"PRAGMA table_info({table})")}
        if "mac" not in columns:
            raise StorageError(
                f"{table} has no MAC column (pre-0.10.12 state); "
                "rows cannot be verified, failing closed")
        rows = self._execute(
            f"SELECT id, payload_json, mac FROM {table} ORDER BY id"
        )
        out = []
        for row_id, payload_json, mac in rows:
            # L-05: verify before trusting the payload.
            self._verify_mac(
                table, {"id": row_id, "payload_json": payload_json}, mac)
            data = _loads(payload_json, what=what)
            if data.get("id") != row_id:
                raise StorageError(
                    f"corrupt {what} payload in state store: id column mismatch"
                )
            out.append(data)
        return out

    def _load_simple_legacy(self, table: str, what: str) -> list[dict[str, Any]]:
        rows = self._execute(f"SELECT payload_json FROM {table} ORDER BY id")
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
        payload = _dumps(component)
        row = {"id": component.id, "version": component.version,
               "state": component.state.value, "payload_json": payload}
        with self.transaction():
            self._execute(
                "INSERT INTO components(id, version, state, payload_json, mac) "
                "VALUES(?, ?, ?, ?, ?) "
                "ON CONFLICT(id, version) DO UPDATE SET state=excluded.state, "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (component.id, component.version, component.state.value,
                 payload, self._mac("components", row)),
            )

    def insert_component(self, component: Component) -> None:
        with self.transaction():
            try:
                payload = _dumps(component)
                self._execute(
                    "INSERT INTO components(id, version, state, payload_json, mac) "
                    "VALUES(?, ?, ?, ?, ?)",
                    (component.id, component.version,
                     component.state.value, payload,
                     self._mac("components", {
                         "id": component.id, "version": component.version,
                         "state": component.state.value,
                         "payload_json": payload})),
                )
            except sqlite3.IntegrityError as exc:
                raise StorageError(
                    f"component already exists: {component.id}@{component.version}"
                ) from exc

    def load_components(self) -> list[Component]:
        rows = self._execute(
            "SELECT id, version, state, payload_json, mac FROM components "
            "ORDER BY id, version"
        )
        components: list[Component] = []
        for row_id, row_version, row_state, payload_json, mac in rows:
            self._verify_mac("components", {
                "id": row_id, "version": row_version, "state": row_state,
                "payload_json": payload_json}, mac)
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
                        # Legacy read row without a template loads
                        # as explicit "none" (T10 narrowing: caller
                        # resource refused); a legacy write row
                        # without one refuses in Operation.
                        resource_template=_opt_str(
                            op, "resource_template", "operation") or "none",
                        effect_class=_opt_str(op, "effect_class", "operation"),
                        outcome_probe=_opt_str(op, "outcome_probe", "operation"),
                        input_schema=op.get("input_schema") if isinstance(op.get("input_schema"), dict) else None,
                        output_schema=op.get("output_schema") if isinstance(op.get("output_schema"), dict) else None,
                        compensation_operation=_opt_str(op, "compensation_operation", "operation"),
                        latency_class=_opt_str(op, "latency_class", "operation", "interactive"),
                        evidence_type=_opt_str(op, "evidence_type", "operation"),
                        cost_model=op.get("cost_model") if isinstance(op.get("cost_model"), dict) else {},
                        safety_envelope=op.get("safety_envelope") if isinstance(op.get("safety_envelope"), dict) else {},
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
    def save_grant(self, grant: Any, state: Any) -> None:
        record = jsonable(grant)
        if isinstance(record, dict):
            for field_name in ("parent_grant", "status", "calls_used",
                               "budget_used"):
                record.pop(field_name, None)
        payload = canonical_json(record)
        with self.transaction():
            self._execute(
                "INSERT INTO grants(id, payload_json, mac) VALUES(?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (grant.id, payload,
                 self._mac("grants", {"id": grant.id,
                                      "payload_json": payload})))
            self.save_grant_state(grant.id, state)

    def save_grant_state(self, grant_id: str, state: Any) -> None:
        row = {
            "grant_id": grant_id,
            "status": str(getattr(state, "status", None)
                          or (state.get("status") if isinstance(state, dict)
                              else "active")),
            "calls_used": int(getattr(state, "calls_used", None)
                              if not isinstance(state, dict)
                              else state.get("calls_used", 0)),
            "budget_used": int(getattr(state, "budget_used", None)
                               if not isinstance(state, dict)
                               else state.get("budget_used", 0)),
        }
        with self.transaction():
            self._execute(
                "INSERT INTO grant_state(grant_id, status, calls_used, "
                "budget_used, mac) VALUES(?, ?, ?, ?, ?) "
                "ON CONFLICT(grant_id) DO UPDATE SET status=excluded.status, "
                "calls_used=excluded.calls_used, "
                "budget_used=excluded.budget_used, mac=excluded.mac",
                (row["grant_id"], row["status"], row["calls_used"],
                 row["budget_used"], self._mac("grant_state", row)))

    def load_grants(self) -> list[tuple[Any, dict[str, Any]]]:
        from .security import DelegationGrant

        states: dict[str, dict[str, Any]] = {}
        for grant_id, status, calls_used, budget_used, mac in self._execute(
                "SELECT grant_id, status, calls_used, budget_used, mac "
                "FROM grant_state"):
            row = {"grant_id": grant_id, "status": status,
                   "calls_used": calls_used, "budget_used": budget_used}
            self._verify_mac("grant_state", row, mac)
            if status not in {"active", "revoked", "exhausted"} \
                    or calls_used < 0 or budget_used < 0:
                raise _bad("grant_state", "status/counters")
            states[grant_id] = row
        grants = []
        rows = self._execute(
            "SELECT id, payload_json, mac FROM grants ORDER BY id")
        for grant_id, payload_json, mac in rows:
            self._verify_mac(
                "grants", {"id": grant_id, "payload_json": payload_json}, mac)
            data = _loads(payload_json, what="grant")
            if data.get("id") != grant_id:
                raise StorageError(
                    "corrupt grant payload in state store: id column mismatch")
            state = states.get(grant_id)
            if state is None:
                raise StorageError(
                    "authority row tampered: grant without grant_state")
            try:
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
                    # Q1: absent on pre-round-6 rows = unbound
                    # (the approval-record lookup in kernel_host
                    # still binds legacy approval grants).
                    plan_bound=_opt_str(data, "plan_bound", "grant"),
                    # Round 7: absent on pre-round-7 rows; the
                    # approval-record lookup in kernel_host
                    # still binds legacy approval grants to
                    # their document.
                    plan_approval_bound=_opt_str(
                        data, "plan_approval_bound", "grant"),
                    parent_terms_digest=_opt_str(
                        data, "parent_terms_digest", "grant"),
                    issued_at=issued,
                )
                if (
                    grant.max_calls <= 0 or grant.budget_units <= 0
                    or grant.depth_remaining < 0 or not grant.operations
                    or not grant.resources
                ):
                    raise _bad("grant", "limits")
                grants.append((grant, state))
            except StorageError:
                raise
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageError(f"corrupt grant payload in state store: {exc}") from exc
        return grants

    # -- principals ------------------------------------------------------
    def save_principal(self, record: dict[str, Any], key_bytes: bytes) -> None:
        payload = canonical_json(record)
        wrapped = self._wrap_principal_key(str(record["id"]), key_bytes)
        row = {"id": str(record["id"]), "payload_json": payload,
               "wrapped_key_json": wrapped}
        with self.transaction():
            self._execute(
                "INSERT INTO principals(id, payload_json, wrapped_key_json, mac) "
                "VALUES(?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "payload_json=excluded.payload_json, "
                "wrapped_key_json=excluded.wrapped_key_json, mac=excluded.mac",
                (row["id"], payload, wrapped, self._mac("principals", row)))
            self._refresh_principals_anchor()

    def load_principals(self) -> list[tuple[dict[str, Any], bytes]]:
        out = []
        for principal_id, payload_json, wrapped, mac in self._execute(
                "SELECT id, payload_json, wrapped_key_json, mac "
                "FROM principals ORDER BY id"):
            self._verify_mac("principals", {
                "id": principal_id, "payload_json": payload_json,
                "wrapped_key_json": wrapped}, mac)
            data = _loads(payload_json, what="principal")
            if data.get("id") != principal_id:
                raise StorageError(
                    "corrupt principal payload: id column mismatch")
            out.append((data, self._unwrap_principal_key(principal_id, wrapped)))
        return out

    # -- actor bindings (T2: signer -> actor, MAC rows) ------------------
    def save_actor_binding(self, record: dict[str, Any]) -> None:
        payload = canonical_json(record)
        row = {"id": str(record["id"]), "payload_json": payload}
        with self.transaction():
            self._execute(
                "INSERT INTO actor_bindings(id, payload_json, mac) "
                "VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (row["id"], payload, self._mac("actor_bindings", row)))

    def load_actor_bindings(self) -> list[dict[str, Any]]:
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "actor_bindings" not in tables:
            # Pre-T2 state opened read-only: no bindings exist, so
            # every actor is unbound (fail closed).
            return []
        out = []
        for binding_id, payload_json, mac in self._execute(
                "SELECT id, payload_json, mac FROM actor_bindings "
                "ORDER BY id"):
            self._verify_mac("actor_bindings", {
                "id": binding_id, "payload_json": payload_json}, mac)
            data = _loads(payload_json, what="actor_binding")
            if data.get("id") != binding_id:
                raise StorageError(
                    "corrupt actor_binding payload: id column mismatch")
            out.append(data)
        return out

    def delete_actor_binding(self, binding_id: str) -> None:
        """Remove a binding row (human revocation / principal revoke /
        identity-conflict resolution).  The identity index row stays:
        the name's kind is claimed forever."""
        with self.transaction():
            self._execute(
                "DELETE FROM actor_bindings WHERE id = ?", (binding_id,))

    # -- identity namespace index (U2: one id, one kind, MAC rows) -----
    def save_identity(self, record: dict[str, Any]) -> None:
        payload = canonical_json(record)
        row = {"id": str(record["id"]), "payload_json": payload}
        with self.transaction():
            self._execute(
                "INSERT INTO identities(id, payload_json, mac) "
                "VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (row["id"], payload, self._mac("identities", row)))

    def load_identities(self) -> list[dict[str, Any]]:
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "identities" not in tables:
            # Pre-U2 state opened read-only: the kernel index
            # observes principals/bindings in memory instead, so
            # collisions still surface as identity_conflict.
            return []
        out = []
        for identity_id, payload_json, mac in self._execute(
                "SELECT id, payload_json, mac FROM identities "
                "ORDER BY id"):
            self._verify_mac("identities", {
                "id": identity_id, "payload_json": payload_json}, mac)
            data = _loads(payload_json, what="identity")
            if data.get("id") != identity_id:
                raise StorageError(
                    "corrupt identity payload: id column mismatch")
            out.append(data)
        return out

    # -- context packs (T3) + deployment config (T8): MAC rows ---------
    def _save_mac_row(self, table: str, record: dict[str, Any]) -> None:
        payload = canonical_json(record)
        row = {"id": str(record["id"]), "payload_json": payload}
        with self.transaction():
            self._execute(
                f"INSERT INTO {table}(id, payload_json, mac) "
                "VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (row["id"], payload, self._mac(table, row)))

    def _load_mac_rows(self, table: str, what: str) -> list[dict[str, Any]]:
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if table not in tables:
            # Pre-T3/T8 state opened read-only: nothing registered,
            # so execute/quorum fail closed, never open.
            return []
        out = []
        for row_id, payload_json, mac in self._execute(
                f"SELECT id, payload_json, mac FROM {table} "
                "ORDER BY id"):
            self._verify_mac(table, {
                "id": row_id, "payload_json": payload_json}, mac)
            data = _loads(payload_json, what=what)
            if data.get("id") != row_id:
                raise StorageError(
                    f"corrupt {what} payload: id column mismatch")
            out.append(data)
        return out

    def save_context_pack(self, record: dict[str, Any]) -> None:
        self._save_mac_row("context_packs", record)

    def load_context_packs(self) -> list[dict[str, Any]]:
        return self._load_mac_rows("context_packs", "context_pack")

    def save_kernel_config(self, record: dict[str, Any]) -> None:
        self._save_mac_row("kernel_config", record)

    def load_kernel_config(self) -> dict[str, Any] | None:
        rows = self._load_mac_rows("kernel_config", "kernel_config")
        for row in rows:
            if row.get("id") == "deployment":
                return row
        return None

    # -- authority artifacts (Q2 round 6: envelope per act) -----------
    def save_authority_artifact(self, *, kind: str, subject_id: str,
                                envelope: Any) -> None:
        """Persist the signed human envelope behind an authority act.

        Called by the kernel only after the act succeeded and its
        envelope verified against the kernel registry.  The row is
        MAC-signed like other authority rows; external verification
        does not trust the MAC (it has no kernel key) -- it trusts
        only an Ed25519 envelope from an allowed signer, and names
        an HMAC envelope as hmac-backed, never as ok.
        """
        if not isinstance(envelope, dict) or not envelope:
            return
        record = {
            "id": f"{kind}:{subject_id}:{digest(envelope)[:24]}",
            "kind": kind,
            "subject_id": subject_id,
            "purpose": str(envelope.get("purpose", "")),
            "signer_id": str(envelope.get("signer_id", "")),
            "algorithm": str(envelope.get("algorithm", "")),
            "envelope": envelope,
        }
        payload = canonical_json(record)
        row = {"id": record["id"], "payload_json": payload}
        with self.transaction():
            self._execute(
                "INSERT INTO authority_artifacts(id, payload_json, mac) "
                "VALUES(?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (record["id"], payload,
                 self._mac("authority_artifacts", row)))

    def load_authority_artifacts(self) -> list[dict[str, Any]]:
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "authority_artifacts" not in tables:
            return []
        out = []
        for row_id, payload_json, mac in self._execute(
                "SELECT id, payload_json, mac FROM authority_artifacts "
                "ORDER BY id"):
            self._verify_mac("authority_artifacts", {
                "id": row_id, "payload_json": payload_json}, mac)
            data = _loads(payload_json, what="authority_artifact")
            if data.get("id") != row_id:
                raise StorageError(
                    "corrupt authority_artifact payload: id mismatch")
            out.append(data)
        return out

    def save_approval(self, approval: Any) -> None:
        payload = _dumps(approval)
        row = {"id": approval.id, "status": approval.status,
               "action_digest": approval.action_digest,
               "payload_json": payload}
        with self.transaction():
            self._execute(
                "INSERT INTO approvals(id, status, action_digest, payload_json, mac) "
                "VALUES(?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "status=excluded.status, action_digest=excluded.action_digest, "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (approval.id, approval.status, approval.action_digest,
                 payload, self._mac("approvals", row)),
            )

    def consume_approval_row(self, approval: Any) -> None:
        """Conditional one-time consumption; fails if already consumed."""
        payload = _dumps(approval)
        row = {"id": approval.id, "status": "consumed",
               "action_digest": approval.action_digest,
               "payload_json": payload}
        with self.transaction():
            rowcount = self._execute_write(
                "UPDATE approvals SET status='consumed', payload_json=?, mac=? "
                "WHERE id=? AND status='approved' AND action_digest=?",
                (payload, self._mac("approvals", row),
                 approval.id, approval.action_digest),
            )
            if rowcount != 1:
                raise StorageError("approval consumption lost a race or was already consumed")

    def load_approvals(self) -> list[Any]:
        from .security import Approval

        approvals = []
        rows = self._execute(
            "SELECT id, status, action_digest, payload_json, mac "
            "FROM approvals ORDER BY id"
        )
        for row_id, row_status, row_digest, payload_json, mac in rows:
            self._verify_mac("approvals", {
                "id": row_id, "status": row_status,
                "action_digest": row_digest,
                "payload_json": payload_json}, mac)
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
                    # U4: a pre-U4 stored bare-quorum label loads
                    # as quorum_declared (the unproven grade),
                    # never as proven separation.
                    approval_independence=(
                        "quorum_declared"
                        if _opt_str(
                            data, "approval_independence",
                            "approval", "quorum_declared")
                        not in {"simulated", "single_operator",
                                "quorum_declared",
                                "quorum_os_separated"}
                        else _opt_str(
                            data, "approval_independence",
                            "approval", "quorum_declared")),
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
    def _attempt_row(self, attempt: Any, scoped_key: str) -> dict[str, Any]:
        # U3: the attempt ledger is kernel evidence for
        # task_transition/resume, so every row is MAC-signed.
        return {
            "id": attempt.id,
            "scoped_idempotency_key": scoped_key,
            "action_digest": attempt.action_digest,
            "status": attempt.status,
            "payload_json": _dumps(attempt),
        }

    def insert_attempt(self, attempt: Any, scoped_key: str) -> None:
        row = self._attempt_row(attempt, scoped_key)
        with self.transaction():
            self._execute(
                "INSERT INTO attempts(id, scoped_idempotency_key, "
                "action_digest, status, payload_json, mac) "
                "VALUES(?, ?, ?, ?, ?, ?)",
                (*row.values(), self._mac("attempts", row)),
            )

    def save_attempt(self, attempt: Any, scoped_key: str) -> None:
        row = self._attempt_row(attempt, scoped_key)
        with self.transaction():
            self._execute(
                "INSERT INTO attempts(id, scoped_idempotency_key, "
                "action_digest, status, payload_json, mac) "
                "VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "status=excluded.status, payload_json=excluded.payload_json, "
                "mac=excluded.mac",
                (*row.values(), self._mac("attempts", row)),
            )

    def load_attempts(self) -> list[tuple[str, Any]]:
        from .gateway import ToolCallAttempt

        out: list[tuple[str, Any]] = []
        columns = {row[1] for row in self._execute(
            "PRAGMA table_info(attempts)")}
        if "mac" not in columns:
            raise StorageError(
                "attempts table has no MAC column (pre-U3 state); "
                "the attempt ledger cannot be verified, failing closed")
        rows = self._execute(
            "SELECT id, scoped_idempotency_key, action_digest, status, "
            "payload_json, mac FROM attempts ORDER BY id"
        )
        for (row_id, scoped_key, row_digest, row_status,
             payload_json, row_mac) in rows:
            self._verify_mac("attempts", {
                "id": row_id, "scoped_idempotency_key": scoped_key,
                "action_digest": row_digest, "status": row_status,
                "payload_json": payload_json}, row_mac)
            data = _loads(payload_json, what="attempt")
            try:
                if (data.get("id"), data.get("action_digest"), data.get("status")) != (
                    row_id, row_digest, row_status
                ):
                    raise _bad("attempt", "id/action_digest/status columns")
                status = _opt_str(data, "status", "attempt", "prepared")
                if status not in {"prepared", "running", "succeeded", "failed",
                                  "unknown_outcome", "reconciled",
                                  "reconciled_succeeded", "reconciled_failed"}:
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
                    action_fingerprint=str(data.get("action_fingerprint") or ""),
                    plan_id=str(data.get("plan_id") or ""),
                    task_id=str(data.get("task_id") or ""),
                    task_phase=str(data.get("task_phase") or ""),
                    arguments_digest=str(
                        data.get("arguments_digest") or ""),
                    grant_id=str(data.get("grant_id") or ""),
                    session_id=str(data.get("session_id") or ""),
                    budget_cost=int(data.get("budget_cost") or 1),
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
        payload = _dumps(case)
        row = {"id": case.id, "attempt_id": case.attempt_id,
               "status": case.status, "payload_json": payload}
        with self.transaction():
            self._execute(
                "INSERT INTO reconciliation_cases(id, attempt_id, status, "
                "payload_json, mac) VALUES(?, ?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, "
                "payload_json=excluded.payload_json, mac=excluded.mac",
                (case.id, case.attempt_id, case.status, payload,
                 self._mac("reconciliation_cases", row)),
            )

    def load_cases(self) -> list[Any]:
        from .gateway import ReconciliationCase

        cases = []
        rows = self._execute(
            "SELECT id, attempt_id, status, payload_json, mac "
            "FROM reconciliation_cases ORDER BY id"
        )
        for row_id, row_attempt, row_status, payload_json, mac in rows:
            self._verify_mac("reconciliation_cases", {
                "id": row_id, "attempt_id": row_attempt,
                "status": row_status, "payload_json": payload_json}, mac)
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
            # Counted inside the transaction; the anchor refresh itself
            # runs after COMMIT (see transaction()) or on close.
            self._events_since_anchor += 1

    def load_audit_events(self) -> list[Any]:
        from .security import AuditEvent

        events = []
        rows = self._execute(
            "SELECT sequence, event_digest, payload_json FROM audit_events ORDER BY sequence"
        )
        for row_sequence, row_digest, payload_json in rows:
            data = _loads(payload_json, what="audit event")
            # LOW-01 (0.10.38): unknown top-level keys fail
            # closed; chain validity covers the whole stored
            # object, not only the signed fields.
            if set(data) != {"sequence", "event_type", "actor",
                             "subject", "payload", "previous_digest",
                             "event_digest", "occurred_at"}:
                raise _bad("audit event", "unknown/missing keys")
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
            for row in self._execute("SELECT note_id, text FROM demo_notes")
        }
        row = self._execute_one(
            "SELECT value FROM metadata WHERE key='demo_note_counter'"
        )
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
            return self._execute_write(
                "DELETE FROM demo_notes WHERE note_id=?", (note_id,)) == 1

    # -- orchestration / human tasks / health (schema v2) ----------------
    _RECORD_TABLES = frozenset({
        "orchestration_plans", "orchestration_tasks",
        "plan_approvals", "attempt_proves",
        "plan_approval_revocations",
        "human_tasks", "capability_health",
        "signed_nonces", "webhook_events", "ops_events",
    })
    _RECORD_EXTRA_COLUMNS = {
        "orchestration_tasks": ("plan_id", "status"),
        "human_tasks": ("status", "assignee"),
        "orchestration_plans": ("status",),
    }

    def _record_row(self, table: str,
                    record: dict[str, Any]) -> dict[str, Any]:
        """Column row for one record; MAC tables sign exactly this."""
        row: dict[str, Any] = {"id": record["id"]}
        for column in self._RECORD_EXTRA_COLUMNS.get(table, ()):
            row[column] = _req_str(record, column, table)
        row["payload_json"] = _dumps(record)
        return row

    def save_record(self, table: str, record: dict[str, Any]) -> None:
        """Persist a JSON record in one of the v2 record tables.

        U3: orchestration/human rows are written with the kernel
        MAC; a writer without the kernel key cannot sign them, so
        a client process opening the state file directly cannot
        forge a task state that load will accept.
        """
        if table not in self._RECORD_TABLES:
            raise StorageError(f"unknown record table: {table}")
        if not isinstance(record, dict) or not isinstance(record.get("id"), str) \
                or not record["id"]:
            raise StorageError("record id must be a non-empty string")
        row = self._record_row(table, record)
        columns = tuple(row)
        if table in _MAC_RECORD_TABLES:
            values = (*row.values(), self._mac(table, row))
            assignments = ", ".join(
                f"{column}=excluded.{column}"
                for column in (*columns[1:], "mac"))
            sql = (f"INSERT INTO {table}({', '.join(columns)}, mac) "
                   f"VALUES({', '.join('?' for _ in values)}) "
                   f"ON CONFLICT(id) DO UPDATE SET {assignments}")
        else:
            # signed_nonces/webhook_events/ops_events/capability_health
            # share the (id, payload_json) shape; write to the named
            # table (previously nonces landed in capability_health
            # and replay protection vanished across restarts).
            values = tuple(row.values())
            sql = (f"INSERT INTO {table}({', '.join(columns)}) "
                   f"VALUES({', '.join('?' for _ in values)}) "
                   "ON CONFLICT(id) DO UPDATE SET "
                   "payload_json=excluded.payload_json")
        with self.transaction():
            self._execute(sql, values)
            if table == "signed_nonces":
                self._refresh_signed_nonces_anchor()

    def insert_record(self, table: str, record: dict[str, Any]) -> None:
        """Insert-only variant (e.g. signed nonces must never overwrite)."""
        if table not in self._RECORD_TABLES:
            raise StorageError(f"unknown record table: {table}")
        if not isinstance(record, dict) or not isinstance(record.get("id"), str):
            raise StorageError("record id must be a string")
        row = self._record_row(table, record)
        columns = tuple(row)
        values: tuple[Any, ...] = tuple(row.values())
        if table in _MAC_RECORD_TABLES:
            columns = (*columns, "mac")
            values = (*values, self._mac(table, row))
        placeholders = ", ".join("?" for _ in columns)
        with self.transaction():
            try:
                self._execute(
                    f"INSERT INTO {table}({', '.join(columns)}) VALUES({placeholders})",
                    values,
                )
            except sqlite3.IntegrityError as exc:
                # Only a uniqueness violation is a duplicate.
                # Any other integrity failure (a planted CHECK /
                # generated column, S-01) is a storage fault and
                # must not be reported upstream as a replay.
                duplicate = "UNIQUE constraint failed" in str(exc)
                raise StorageError(
                    f"{table} record already exists: {record['id']}"
                    if duplicate else
                    f"{table} record insert failed (integrity): "
                    f"{exc}") from exc
            if table == "signed_nonces":
                self._refresh_signed_nonces_anchor()

    def _load_record_rows(self, table: str,
                          record_id: str | None = None,
                          ) -> list[dict[str, Any]]:
        if table not in self._RECORD_TABLES:
            raise StorageError(f"unknown record table: {table}")
        extra = self._RECORD_EXTRA_COLUMNS.get(table, ())
        mac_table = table in _MAC_RECORD_TABLES
        if mac_table:
            columns_present = {row[1] for row in self._execute(
                f"PRAGMA table_info({table})")}
            if "mac" not in columns_present:
                raise StorageError(
                    f"{table} has no MAC column (pre-U3 state); "
                    "kernel evidence cannot be verified, failing closed")
        columns = ("id", *extra, "payload_json",
                   *(("mac",) if mac_table else ()))
        sql = f"SELECT {', '.join(columns)} FROM {table}"
        params: tuple[Any, ...] = ()
        if record_id is not None:
            sql += " WHERE id = ?"
            params = (record_id,)
        sql += " ORDER BY id"
        rows = self._execute(sql, params)
        out = []
        for row in rows:
            if mac_table:
                # U3: verify before parsing/trusting the payload;
                # SQLite tampering (or an unsigned pre-U3 row)
                # fails closed here, at load.
                mac_row = dict(zip(columns[:-1], row[:-1]))
                if table in _MAC_RECORD_TABLES:
                    self._verify_mac(table, mac_row, row[-1])
            data = _loads(row[len(extra) + 1], what=table)
            if data.get("id") != row[0] or any(
                data.get(column) != row[1 + i] for i, column in enumerate(extra)
            ):
                raise StorageError(
                    f"corrupt {table} payload in state store: column mismatch"
                )
            out.append(data)
        return out

    def load_records(self, table: str) -> list[dict[str, Any]]:
        return self._load_record_rows(table)

    def load_record(self, table: str, record_id: str) -> dict[str, Any] | None:
        records = self._load_record_rows(table, record_id)
        return records[0] if records else None

    # -- summary --------------------------------------------------------
    def _anchor_status(self) -> dict[str, Any]:
        """Read-only anchor verification for status (Q9/R16).

        Never creates the anchor or its key.  A missing anchor is
        reported as absent (not a mismatch); a present anchor whose
        signature is invalid or whose pinned prefix is gone (tail
        deletion / rollback) is a mismatch.
        """
        env_dir = os.environ.get("UAO_ANCHOR_DIR", "").strip()
        env_key = os.environ.get("UAO_ANCHOR_KEY_FILE", "").strip()
        anchor_dir = (Path(env_dir).expanduser() if env_dir
                      else Path(str(self.path) + ".anchors"))
        key_path = (Path(env_key).expanduser() if env_key
                    else Path(str(self.path) + ".anchor.key"))
        anchor_file = anchor_dir / f"{self.path.name}.anchor.json"
        if not anchor_file.is_file() or anchor_file.is_symlink():
            return {"anchor_present": False, "anchor_mismatch": False,
                    "anchored_event_count": None}
        mismatch = {"anchor_present": True, "anchor_mismatch": True,
                    "anchored_event_count": None}
        try:
            if not key_path.is_file() or key_path.is_symlink():
                return mismatch
            raw_key = key_path.read_bytes().strip()
            try:
                key = bytes.fromhex(raw_key.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                key = raw_key
            if len(key) < 32:
                return mismatch
            anchor = strict_json_loads(anchor_file.read_bytes().decode("utf-8"))
            audit = anchor.get("audit") if isinstance(anchor, dict) else None
            if (not isinstance(anchor, dict)
                    or anchor.get("kind") != ANCHOR_KIND
                    or anchor.get("version") != ANCHOR_VERSION
                    or anchor.get("algorithm") != "HMAC-SHA256"
                    or not isinstance(audit, dict)
                    or not isinstance(audit.get("event_count"), int)
                    or audit["event_count"] < 0
                    or not isinstance(audit.get("head_digest"), str)
                    or anchor.get("database_file") != self.path.name
                    or not _anchor_signature_valid(anchor, key)):
                return mismatch
            anchored_count = int(audit["event_count"])
            count = int(self._execute_one(
                "SELECT COUNT(*) FROM audit_events")[0])
            if anchored_count > count:
                return {**mismatch,
                        "anchored_event_count": anchored_count}
            if anchored_count == 0:
                prefix_head = _GENESIS_DIGEST
            else:
                row = self._execute_one(
                    "SELECT event_digest FROM audit_events "
                    "WHERE sequence = ?", (anchored_count,))
                prefix_head = str(row[0]) if row else ""
            return {
                "anchor_present": True,
                "anchor_mismatch": prefix_head != audit["head_digest"],
                "anchored_event_count": anchored_count,
            }
        except Exception:
            return mismatch

    def _human_key_algs(self, tables: set) -> dict[str, int]:
        if "principals" not in tables:
            return {}
        counts: dict[str, int] = {}
        for (payload_json,) in self._execute(
                "SELECT payload_json FROM principals"):
            try:
                record = strict_json_loads(payload_json)
            except ValueError:  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                continue
            if (record.get("status", "active") == "active"
                    and record.get("kind") in {"human", "user"}
                    and record.get("trust", "enrolled")
                    == "enrolled"):
                alg = str(record.get("key_alg", "hmac-sha256"))
                counts[alg] = counts.get(alg, 0) + 1
        return counts

    def _active_plan_approvals(self) -> int:
        """Registered approval documents not yet expired (P6)."""
        now = datetime.now(timezone.utc)
        active = 0
        for (payload_json,) in self._execute(
                "SELECT payload_json FROM plan_approvals"):
            try:
                record = strict_json_loads(payload_json)
                expires = datetime.fromisoformat(
                    str(record["expires_at"]).replace("Z", "+00:00"))
            except (ValueError, KeyError, TypeError):  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                continue
            if record.get("status") == "revoked":
                continue
            if expires.tzinfo is not None and expires > now:
                active += 1
        return active

    def summary(self) -> dict[str, Any]:
        def count(table: str) -> int:
            return int(self._execute_one(f"SELECT COUNT(*) FROM {table}")[0])

        def by_status(table: str) -> dict[str, int]:
            return {
                row[0]: int(row[1])
                for row in self._execute(
                    f"SELECT status, COUNT(*) FROM {table} GROUP BY status ORDER BY status"
                )
            }

        components_by_state = {
            row[0]: int(row[1])
            for row in self._execute(
                "SELECT state, COUNT(*) FROM components GROUP BY state ORDER BY state"
            )
        }
        anchor = self._anchor_status()
        chain_valid = self.verify_audit_chain()
        # F-04/F-05: never report silent health.  Authority MACs are
        # verified here when the kernel key is available (read-only
        # opens included); without the key the result is explicitly
        # unverified (None), not True.  Likewise the anchor state is
        # named: chain hashes alone cannot detect tail deletion.
        if self._kernel_key is None:
            authority_mac_verified: bool | None = None
            authority_mac_error: str | None = (
                "kernel key unavailable; authority row MACs were "
                "NOT verified by this read")
        else:
            try:
                self._verify_authority_macs()
                authority_mac_verified = True
                authority_mac_error = None
            except StorageError as exc:
                authority_mac_verified = False
                authority_mac_error = str(exc)
        if anchor["anchor_mismatch"]:
            audit_verification = "anchor_mismatch"
        elif anchor["anchor_present"]:
            audit_verification = "anchored"
        else:
            audit_verification = "chain_only_no_anchor"
        # T5: kernel-written events vs external.* notes, counted
        # separately; the total stays in audit_events.
        external_events = 0
        for (payload_json,) in self._execute(
                "SELECT payload_json FROM audit_events"):
            try:
                event_type = str(strict_json_loads(payload_json).get(
                    "event_type", ""))
            except (ValueError, TypeError, AttributeError):  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                continue
            if event_type.startswith("external."):
                external_events += 1
        tables = {row[0] for row in self._execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        # Trust label (T6): derived from principal rows; a simulated
        # bootstrap pair on any state is legacy until revoked.
        legacy_principals = []
        principal_rows = []
        for (payload_json,) in self._execute(
                "SELECT payload_json FROM principals"):
            try:
                row = strict_json_loads(payload_json)
            except (ValueError, TypeError):  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                continue
            if isinstance(row, dict):
                principal_rows.append(row)
            simulated_pair = (
                (row.get("id"), row.get("controller")) in {
                    ("bootstrap-owner", "simulated-bootstrap-owner"),
                    ("bootstrap-approver", "simulated-bootstrap-approver")})
            if row.get("status", "active") == "active" and (
                    row.get("trust") == "simulated_legacy"
                    or (simulated_pair and "trust" not in row)):
                legacy_principals.append(str(row.get("id")))
        # M-02: the output label is multi_admin, never the bare
        # "quorum" the docs ban from outputs; a legacy stored
        # mode="quorum" maps to it on read.
        deployment_mode = "multi_admin"
        quorum_k = 2
        if "kernel_config" in tables:
            for (payload_json,) in self._execute(
                    "SELECT payload_json FROM kernel_config "
                    "WHERE id='deployment'"):
                try:
                    row = strict_json_loads(payload_json)
                except (ValueError, TypeError):  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                    continue
                if row.get("mode") in {"quorum", "multi_admin"}:
                    deployment_mode = "multi_admin"
                elif row.get("mode") == "single_operator":
                    deployment_mode = "single_operator"
                if isinstance(row.get("quorum_k"), int) \
                        and not isinstance(row.get("quorum_k"), bool) \
                        and row["quorum_k"] >= 2:
                    quorum_k = int(row["quorum_k"])
        # U4/U5 summary mirror of the kernel registry grades
        # (read-only status/gate path): independence is graded,
        # never a bare quorum label, and wrappers without a
        # registered os_uid are named.  A state whose only
        # humans are the simulated bootstrap pair is simulated.
        active_rows = [
            row for row in principal_rows
            if row.get("status", "active") == "active"]
        has_enrolled_owner = any(
            row.get("kind") in {"human", "user"}
            and row.get("trust", "enrolled") == "enrolled"
            and {"admin", "owner"} & set(row.get("roles") or ())
            for row in active_rows)
        simulated_state = not has_enrolled_owner and any(
            row.get("trust") == "simulated" for row in active_rows)
        founding_rows = [
            row for row in active_rows
            if row.get("kind") in {"human", "user"}
            and row.get("trust", "enrolled") == "enrolled"
            and "admin" in set(row.get("roles") or ())
            and list(row.get("enrollment_root") or ())
            == [row.get("id")]]
        proven_uids = set()
        os_separated = len(founding_rows) >= quorum_k
        for row in founding_rows:
            if row.get("founding_via") not in {"init", "admin_join"} \
                    or not isinstance(row.get("os_uid"), int) \
                    or isinstance(row.get("os_uid"), bool) \
                    or row.get("os_uid_source") not in {
                        "peercred", "init_process"}:
                os_separated = False
            else:
                proven_uids.add(int(row["os_uid"]))
        os_separated = os_separated and len(proven_uids) >= quorum_k
        if simulated_state:
            approval_independence = "simulated"
        elif deployment_mode == "single_operator":
            approval_independence = "single_operator"
        elif os_separated:
            approval_independence = "quorum_os_separated"
        else:
            approval_independence = "quorum_declared"
        wrappers_without_peercred = sorted(
            str(row.get("id")) for row in active_rows
            if str(row.get("id", "")).startswith(("runtime:", "cli:"))
            and row.get("trust", "enrolled") == "enrolled"
            and row.get("os_uid") is None)
        identity_conflicts: list[str] = []
        if "identities" in tables:
            for (payload_json,) in self._execute(
                    "SELECT payload_json FROM identities"):
                try:
                    row = strict_json_loads(payload_json)
                except (ValueError, TypeError):  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                    continue
                if isinstance(row, dict) \
                        and row.get("status") == "identity_conflict":
                    identity_conflicts.append(str(row.get("id", "")))
        _classification = self.state_classification()
        _nonce_anchor_present = False
        _nonce_anchor_mismatch = False
        if "signed_nonces" in tables:
            try:
                _anchor_row = self._signed_nonces_anchor_row()
                _nonce_anchor_present = _anchor_row is not None
                if _anchor_row is not None:
                    _ids = [str(r[0]) for r in self._execute(
                        "SELECT id FROM signed_nonces ORDER BY id")]
                    _nonce_anchor_mismatch = (
                        _anchor_row.get("count") != len(_ids)
                        or _anchor_row.get("ids_digest") != digest(
                            {"signed_nonce_ids": _ids}))
                elif count("signed_nonces"):
                    _nonce_anchor_mismatch = True
            except StorageError:
                _nonce_anchor_mismatch = True
        _principals_anchor_present = False
        _principals_anchor_mismatch = False
        try:
            _p_anchor = self._principals_anchor_row()
            _principals_anchor_present = _p_anchor is not None
            if _p_anchor is not None:
                _p_ids = [str(r[0]) for r in self._execute(
                    "SELECT id FROM principals ORDER BY id")]
                _principals_anchor_mismatch = (
                    _p_anchor.get("count") != len(_p_ids)
                    or _p_anchor.get("ids_digest") != digest(
                        {"principal_ids": _p_ids}))
        except StorageError:
            _principals_anchor_mismatch = True
        _foreign_objects = _foreign_schema_objects_conn(
            self._conn, self._execute)
        _p_absent_summary = _principals_anchor_absent_conn(
            self._conn, self._execute)
        from .human_signer import HMAC_ONLY_PURPOSES
        from .kernel.authority_table import (
            AUTHORITY_FIELDS_UNATTACKED)
        from .trust_model import compute_trust_model
        _human_algs = self._human_key_algs(tables)
        _trust = compute_trust_model(_human_algs)
        _unattacked = list(AUTHORITY_FIELDS_UNATTACKED)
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
            "kernel_events": count("audit_events") - external_events,
            "external_events": external_events,
            "actor_bindings": (
                count("actor_bindings")
                if "actor_bindings" in tables else 0),
            "context_packs": (
                count("context_packs")
                if "context_packs" in tables else 0),
            # U2: identity namespace size + unresolved collisions,
            # named rather than hidden (execution under a conflicted
            # name refuses until owner+human resolution).
            "identities": (
                count("identities") if "identities" in tables else 0),
            "identity_conflicts": sorted(identity_conflicts),
            # T8/U4: deployment mode + graded independence,
            # never silent and never a bare quorum label.
            "deployment_mode": deployment_mode,
            "quorum_k": quorum_k,
            "approval_independence": approval_independence,
            # U5: wrappers lacking SO_PEERCRED, named.
            "wrappers_without_peercred": wrappers_without_peercred,
            # Round 5 (W1/P4): a declared owner-key delegation in
            # an automated process is named, never silent; the
            # declaration is an audit event, so it survives the
            # process that declared it.
            "owner_key_in_process": any(
                str(strict_json_loads(payload_json).get("event_type", ""))
                == "external.owner_key_delegation"
                for (payload_json,) in self._execute(
                    "SELECT payload_json FROM audit_events")
                if payload_json),
            "plan_approvals_active": (
                self._active_plan_approvals()
                if "plan_approvals" in tables else 0),
            "plan_approvals_revoked": (
                count("plan_approval_revocations")
                if "plan_approval_revocations" in tables else 0),
            "human_key_algs": _human_algs,
            # Q4: computed from effective humans, never a
            # constant claim (X3).
            "trust_model": _trust["trust_model"],
            "trust_model_detail": _trust["trust_model_detail"],
            "trust_model_color": _trust["trust_model_color"],
            "hmac_humans": _trust["hmac_humans"],
            "ed25519_humans": _trust["ed25519_humans"],
            "hmac_only_purposes": list(HMAC_ONLY_PURPOSES),
            # Q5/Q8 STOP accounting in the state summary too
            # (kernel status already carries it): authority
            # fields with no generated attack, named+counted.
            "authority_fields_unattacked": len(_unattacked),
            "authority_fields_unattacked_names": _unattacked,
            "kernel_key_location": (
                "explicit_key_bytes" if self._kernel_key_file is None
                else "state_directory" if (
                    Path(self._kernel_key_file).expanduser()
                    .resolve().parent
                    == self.path.expanduser().resolve().parent)
                else "outside_state_directory"),
            "sod_warning_ar": (
                "هذا التثبيت يديره شخص واحد؛ فصل الواجبات غير محقق"
                if approval_independence == "single_operator" else
                "النِصاب مُعلَن من طقس واحد؛ الاستقلال غير مُثبت"
                if approval_independence == "quorum_declared"
                else None),
            # R16: a truncated tail is not a valid chain, even though
            # the remaining prefix hashes correctly.
            "audit_chain_valid": bool(
                chain_valid and not anchor["anchor_mismatch"]),
            "anchor_present": anchor["anchor_present"],
            "anchor_mismatch": anchor["anchor_mismatch"],
            "audit_verification": audit_verification,
            "audit_tail_protected": bool(
                anchor["anchor_present"]
                and not anchor["anchor_mismatch"]),
            "authority_mac_verified": authority_mac_verified,
            "authority_mac_error": authority_mac_error,
            "anchored_event_count": anchor["anchored_event_count"],
            "demo_notes": count("demo_notes"),
            "orchestration_plans": count("orchestration_plans"),
            "orchestration_plans_by_status": by_status("orchestration_plans"),
            "orchestration_tasks": count("orchestration_tasks"),
            "human_tasks": count("human_tasks"),
            "human_tasks_by_status": by_status("human_tasks"),
            "capability_health_records": count("capability_health"),
            "principals": count("principals"),
            "trust": ("simulated_legacy" if legacy_principals
                      else "enrolled"),
            "simulated_legacy_principals": sorted(legacy_principals),
            "authority_artifacts": (
                count("authority_artifacts")
                if "authority_artifacts" in tables else 0),
            "signed_nonces": count("signed_nonces"),
            "signed_nonces_anchor_present": _nonce_anchor_present,
            "principals_anchor_present":
                _principals_anchor_present,
            "principals_anchor_mismatch":
                _principals_anchor_mismatch,
            "principals_anchor_absent_with_history":
                _p_absent_summary,
            "foreign_schema_objects": _foreign_objects,
            "signed_nonces_anchor_mismatch": _nonce_anchor_mismatch,
            # Q-01: anchored vs present nonce count when they
            # disagree, so health names the deletion instead of
            # presenting the remainder as a legacy set.
            "signed_nonces_anchor_conflict":
                _nonce_anchor_conflict_conn(
                    self._conn, self._execute),
            # N-05: anchor absent beside envelope history is
            # deletion (or pre-anchor legacy), never green.
            "signed_nonces_anchor_absent_with_history": bool(
                not _nonce_anchor_present
                and _classification["classification"]
                == "non_simulated"
                and count("audit_events") > 0),
            # Blind-consent fix: unsigned legacy rows are named
            # (table, count, ids, content digest) in health, and
            # the same manifest digest is bound into the signed
            # migration consent.
            "unsigned_legacy_rows": _migration_rows_manifest(
                self._unsigned_mac_rows(),
                nonce_anchor_absent_with_history=bool(
                    not _nonce_anchor_present
                    and _classification["classification"]
                    == "non_simulated"
                    and count("audit_events") > 0),
                principals_anchor_absent_with_history=
                    _p_absent_summary,
                principals_anchor_candidate=(
                    _principals_anchor_candidate_conn(
                        self._conn, self._execute)
                    if _p_absent_summary else None),
                nonce_anchor_conflict=_nonce_anchor_conflict_conn(
                    self._conn, self._execute)),
            # P-01: empty-MAC rows migration must never sign,
            # named separately so health never calls them
            # legacy or directs the admin to migrate them.
            "unsigned_authority_rows": _migration_rows_manifest(
                self._tampered_unsigned_rows()),
            # H-01: pinned classification + contamination, named.
            "state_classification": _classification["classification"],
            "state_classification_pinned": _classification["pinned"],
            "state_classification_pin_mac_invalid":
                _classification["pin_mac_invalid"],
            "simulated_event_count":
                _classification["simulated_event_count"],
            # List form: event-type names as dict keys would be
            # read as secret field names (actor_session.*).
            "simulated_event_types": [
                {"event_type": name, "count": count}
                for name, count in sorted(
                    _classification["simulated_event_types"].items())],
            "simulated_wrapper_principals":
                _classification["simulated_wrappers"],
            "enrolled_wrapper_principals":
                _classification["enrolled_wrappers"],
            "enrolled_humans": _classification["enrolled_humans"],
            "simulated_contamination": _classification["contaminated"],
            "webhook_events": count("webhook_events"),
            "ops_events": count("ops_events"),
        }


def assert_simulated_state_path(state_path: str | Path) -> None:
    """H-01 pre-flight: refuse a simulated profile on an existing
    non-simulated state file before a writable open (and therefore
    before any write, anchor refresh, or kernel launch).  A missing
    or empty file is a new state and may become simulated."""
    path = Path(state_path).expanduser()
    if not path.is_file() or path.stat().st_size == 0:
        return
    with SQLiteStore(path, read_only=True) as store:
        store.assert_simulated_open_allowed()
