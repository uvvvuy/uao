"""External local audit anchoring for the UAO SQLite state store.

The audit hash chain inside the database (``uao.security.AuditLog`` /
``uao.storage.SQLiteStore``) detects tampering *inside* the chain, but on its
own it cannot detect deletion of the whole database or replacement with an
older, internally-consistent copy.  An *anchor* is a small signed JSON
document, kept outside the database, that pins:

* the audit chain head digest and event count,
* the database file SHA-256 and size (plus the WAL sidecar when present),
* the schema version, creation time, and deployment/tenant when known,
* the hash of the previous anchor (``prev_anchor_hash``), forming an
  append-only anchor chain.

Anchors are signed with HMAC-SHA256.  This is a *local symmetric* key: whoever
holds the key can both sign and verify.  It is not a public-key signature, not
KMS/HSM, and not a transparency log; its value comes from storing anchors (and
the key) somewhere the database writer cannot silently rewrite -- another
directory with tight permissions at minimum, ideally another host.

The database is only ever opened read-only (``mode=ro``); anchoring never
takes the single-writer lock and never writes to the state store.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .canonical import canonical_json, digest, strict_json_loads
from .errors import UAOError
from .storage import _foreign_schema_objects_conn

ANCHOR_KIND = "uao-audit-anchor"
ANCHOR_VERSION = 1
ALGORITHM = "HMAC-SHA256"
GENESIS_DIGEST = "sha256:" + "0" * 64
MIN_KEY_BYTES = 32
MAX_ANCHOR_BYTES = 1024 * 1024
_ANCHOR_NAME_RE = re.compile(r"^anchor-(\d{6,})\.json$")
_ARCHIVE_NAME = "anchors-archive.jsonl.gz"
_ARCHIVE_MANIFEST_NAME = "anchors-archive.manifest.json"


class AnchorError(UAOError):
    """Anchor creation/storage was refused (fail closed)."""


# ---------------------------------------------------------------------------
# Key handling
# ---------------------------------------------------------------------------

def load_hmac_key(
    key: bytes | None = None, *, key_file: str | Path | None = None
) -> bytes:
    """Resolve an HMAC key from raw bytes or a 0600 key file.

    Exactly one source must be given.  A key file must be a regular file, not
    a symlink, with no group/world permissions.  Its content may be raw bytes
    or hex text (as written by :func:`generate_key_file`); surrounding
    whitespace is ignored.  Keys shorter than 32 bytes are refused.
    """
    if (key is None) == (key_file is None):
        raise AnchorError("exactly one of key= or key_file= is required")
    if key is not None:
        if not isinstance(key, (bytes, bytearray)):
            raise AnchorError("key must be bytes")
        material = bytes(key)
    else:
        path = Path(key_file).expanduser()  # type: ignore[arg-type]
        if path.is_symlink() or not path.is_file():
            raise AnchorError(f"key file does not exist or is a symlink: {path}")
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise AnchorError(
                f"key file permissions {oct(mode)} are too open; use 0600"
            )
        raw = path.read_bytes().strip()
        text = raw.decode("ascii", errors="ignore").strip()
        if len(text) >= 64 and len(text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", text):
            material = bytes.fromhex(text)
        else:
            material = raw
    if len(material) < MIN_KEY_BYTES:
        raise AnchorError(f"HMAC key must be at least {MIN_KEY_BYTES} bytes")
    return material


# Backwards-friendly alias: the anchor key loader is also the generic local
# HMAC key loader used by ``uao.supply_chain`` file manifests.
load_anchor_key = load_hmac_key


def key_fingerprint(key: bytes) -> str:
    """Non-secret identifier for a key (HMAC of a fixed label, truncated)."""
    mac = hmac.new(key, b"uao-local-hmac-key-fingerprint-v1", hashlib.sha256)
    return "hmac-sha256:" + mac.hexdigest()[:32]


def generate_key_file(path: str | Path) -> dict[str, Any]:
    """Create a fresh 32-byte key file (hex text, 0600, never overwriting)."""
    target = Path(path).expanduser()
    if target.is_symlink() or target.exists():
        raise AnchorError(f"refusing to overwrite existing key file: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    material = secrets.token_bytes(MIN_KEY_BYTES)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (material.hex() + "\n").encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    return {
        "path": str(target),
        "key_fingerprint": key_fingerprint(material),
        "note_ar": "احفظ ملف المفتاح بعيدًا عن قاعدة البيانات والمراسي؛ من يملكه يستطيع التوقيع والتحقق معًا (HMAC محلي، ليس KMS)",
    }


def _sign(unsigned: dict[str, Any], key: bytes) -> str:
    return hmac.new(
        key, canonical_json(unsigned).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _signature_valid(signed: dict[str, Any], key: bytes) -> bool:
    signature = signed.get("signature")
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        return False
    unsigned = {k: v for k, v in signed.items() if k != "signature"}
    return hmac.compare_digest(_sign(unsigned, key), signature)


def anchor_hash(anchor: dict[str, Any]) -> str:
    """Digest of the whole signed anchor; this is what the next anchor pins."""
    return digest(anchor)


# ---------------------------------------------------------------------------
# Read-only database inspection
# ---------------------------------------------------------------------------

def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return "sha256:" + hasher.hexdigest()


def _file_state(path: Path, *, empty_is_none: bool = False) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    size = path.stat().st_size
    if empty_is_none and size == 0:
        # A read-only SQLite connection may create an empty -wal sidecar for
        # a WAL-mode database; that is not a state change.
        return None
    return {"sha256": _sha256_file(path), "bytes": size}


def _parse_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


class _DatabaseProblem(Exception):
    def __init__(self, code: str, message_ar: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code
        self.message_ar = message_ar
        self.detail = detail


def _inspect_database(db_path: Path) -> dict[str, Any]:
    """Snapshot audit/schema/file facts, opening SQLite strictly read-only.

    Raises :class:`_DatabaseProblem` with a stable code for a missing,
    unreadable, non-SQLite, or audit-less database.  A tampered chain is
    reported in the snapshot (``chain_valid=False``), not raised, so callers
    can distinguish "cannot read" from "read but untrustworthy".
    """
    if db_path.is_symlink():
        raise _DatabaseProblem(
            "database_is_symlink", "مسار القاعدة رابط رمزي؛ مرفوض", str(db_path)
        )
    if not db_path.is_file():
        raise _DatabaseProblem(
            "database_missing", "ملف قاعدة البيانات غير موجود (حذف أو استبدال؟)",
            str(db_path),
        )
    wal_path = Path(str(db_path) + "-wal")
    before = {"db": _file_state(db_path), "wal": _file_state(wal_path, empty_is_none=True)}

    uri = f"file:{quote(str(db_path.resolve()))}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    except sqlite3.Error as exc:
        raise _DatabaseProblem(
            "database_unreadable", "تعذّر فتح القاعدة للقراءة فقط", str(exc)
        ) from exc
    try:
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error as exc:
            raise _DatabaseProblem(
                "database_not_sqlite", "الملف ليس قاعدة SQLite سليمة", str(exc)
            ) from exc
        # X-01 (round 4): one reader for "sound state".  The
        # anchor used to compare metadata column NAMES only and
        # never looked at sqlite_master, so it signed six
        # schema-tamper shapes the kernel refuses to open, and
        # verify stayed ok=True after trigger/index/view
        # planting.  Reuse the kernel's own foreign-schema
        # check (full structure comparison, forbidden
        # constructs, every trigger/view/index) and pin the
        # whole schema definition into the security digest
        # below, so post-anchor schema tamper both invalidates
        # the chain reading and changes the fingerprint.
        schema_objects = [
            [str(row[0]), str(row[1]), str(row[2]),
             None if row[3] is None else str(row[3])]
            for row in conn.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master "
                "ORDER BY type, name, tbl_name")]
        foreign_schema = _foreign_schema_objects_conn(conn)
        if "audit_events" not in tables:
            raise _DatabaseProblem(
                "audit_table_missing",
                "جدول audit_events غير موجود؛ هذه ليست قاعدة UAO أو استُبدلت",
                ",".join(sorted(tables)[:20]),
            )
        metadata: dict[str, str] = {}
        duplicate_metadata_keys: list[str] = []
        metadata_problems: list[str] = []
        metadata_rows: list[list[Any]] = []
        schema_version_rows = 0
        if foreign_schema:
            metadata_problems.append(
                "foreign SQLite schema objects: "
                + ", ".join(
                    f"{item['type']}:{item['name']}"
                    for item in foreign_schema))
        if "metadata" not in tables:
            # 0.10.20: absence is tamper, not an empty dict.  The
            # kernel refuses to open a state store with no schema
            # version, so an anchor must never sign one as valid.
            metadata_problems.append(
                "metadata table missing: no schema_version authority")
        else:
            columns = [
                row[1]
                for row in conn.execute("PRAGMA table_xinfo(metadata)")
            ]
            if columns != ["key", "value"]:
                metadata_problems.append(
                    "metadata table structure is not (key, value): "
                    + ",".join(columns))
            try:
                raw_rows = conn.execute(
                    "SELECT key, typeof(key), value, typeof(value) "
                    "FROM metadata").fetchall()
            except sqlite3.Error as exc:
                raise _DatabaseProblem(
                    "database_unreadable",
                    "تعذّرت قراءة جدول metadata", str(exc),
                ) from exc
            seen_normalised: set[str] = set()
            for raw_key, key_type, raw_value, value_type in raw_rows:
                # demo_note_counter is the one legitimately
                # volatile, non-authority row (first demo write
                # creates it): excluded from the pin in its exact
                # canonical TEXT form only, so benign demo writes
                # stay a file-change warning.  Shadow forms of it
                # still fail the type/canonical checks below, and
                # every other row is pinned exactly.
                if not (
                    raw_key == "demo_note_counter"
                    and key_type == "text" and value_type == "text"
                ):
                    metadata_rows.append([
                        key_type,
                        raw_key.hex() if isinstance(raw_key, bytes)
                        else raw_key,
                        value_type,
                        raw_value.hex()
                        if isinstance(raw_value, bytes) else raw_value,
                    ])
                if key_type != "text" or not isinstance(raw_key, str):
                    metadata_problems.append(
                        f"metadata key is not TEXT ({key_type}): "
                        f"{raw_key!r}")
                    continue
                if not re.fullmatch(r"[a-z][a-z0-9_]*", raw_key):
                    # Case/space/fullwidth/zero-width variants of a
                    # real key are a second, shadow authority the
                    # kernel reader ignores; refuse the form, not
                    # just the exact duplicate.
                    metadata_problems.append(
                        f"metadata key is not canonical: {raw_key!r}")
                if value_type != "text" or not isinstance(raw_value, str):
                    metadata_problems.append(
                        f"metadata value is not TEXT ({value_type}) "
                        f"for key {raw_key!r}")
                    continue
                normalised = raw_key.strip().casefold()
                if normalised in seen_normalised:
                    duplicate_metadata_keys.append(raw_key)
                seen_normalised.add(normalised)
                metadata[raw_key] = raw_value
                if raw_key == "schema_version":
                    schema_version_rows += 1
        try:
            rows = conn.execute(
                "SELECT sequence, event_digest, payload_json "
                "FROM audit_events ORDER BY sequence"
            ).fetchall()
        except sqlite3.Error as exc:
            raise _DatabaseProblem(
                "database_unreadable", "تعذّرت قراءة أحداث التدقيق", str(exc)
            ) from exc
        # Pin security-relevant state, not just the audit prefix:
        # silently editing grants/approvals/components/attempts or
        # tenant/deployment metadata without audit growth must fail.
        security_tables = (
            "components", "grants", "approvals", "attempts",
            "reconciliation_cases", "credential_refs", "providers",
            "deployments", "endpoints", "capability_claims",
            "signed_nonces",
        )
        security_state: dict[str, Any] = {}
        for table in security_tables:
            if table not in tables:
                security_state[table] = None
                continue
            try:
                columns = [
                    row[1] for row in conn.execute(f"PRAGMA table_info({table})")
                ]
                order = ", ".join(columns[:2]) if columns else "rowid"
                security_state[table] = [
                    list(row)
                    for row in conn.execute(
                        f"SELECT * FROM {table} ORDER BY {order}"
                    )
                ]
            except sqlite3.Error as exc:
                raise _DatabaseProblem(
                    "database_unreadable",
                    "تعذّرت قراءة الحالة الأمنية", str(exc),
                ) from exc
        security_state["metadata_security"] = {
            key: metadata.get(key)
            for key in ("schema_version", "tenant_id", "deployment_id")
        }
        # Pin every metadata row with its storage types: adding a
        # shadow key (BLOB/case/space variant or a new canonical
        # key) after anchoring must change the digest, not pass
        # as a mere file-change warning.
        security_state["metadata_rows"] = sorted(
            metadata_rows, key=lambda row: json.dumps(row, default=str))
        # X-01: pin every schema definition (type/name/table/SQL)
        # so planting a trigger/index/view or rebuilding a table
        # after anchoring changes the fingerprint even where the
        # row content is untouched.
        security_state["schema_objects"] = schema_objects
        security_digest = digest(security_state)
    finally:
        conn.close()

    after = {"db": _file_state(db_path), "wal": _file_state(wal_path, empty_is_none=True)}
    changed_during_read = before != after

    chain_errors: list[str] = []
    if integrity != "ok":
        chain_errors.append(f"integrity_check={integrity}")
    previous = GENESIS_DIGEST
    head = GENESIS_DIGEST
    digests_by_sequence: dict[int, str] = {}
    for expected, (row_sequence, row_digest, payload_json) in enumerate(rows, start=1):
        try:
            data = strict_json_loads(payload_json)
            if not isinstance(data, dict):
                raise ValueError("payload is not an object")
            sequence = int(data["sequence"])
            event_digest = str(data["event_digest"])
            previous_digest = str(data["previous_digest"])
            recomputed = digest(
                {
                    "sequence": sequence,
                    "event_type": data["event_type"],
                    "actor": data["actor"],
                    "subject": data["subject"],
                    "payload": data.get("payload", {}),
                    "previous_digest": previous_digest,
                    "occurred_at": _parse_datetime(data.get("occurred_at")),
                }
            )
        except Exception as exc:  # malformed payload == tampering/corruption
            chain_errors.append(f"sequence {expected}: malformed payload ({exc})")
            break
        if row_sequence != expected or sequence != expected:
            chain_errors.append(
                f"sequence gap/reorder: expected {expected}, row={row_sequence}, payload={sequence}"
            )
            break
        if row_digest != event_digest:
            chain_errors.append(f"sequence {expected}: column/payload digest mismatch")
            break
        if previous_digest != previous:
            chain_errors.append(f"sequence {expected}: previous_digest link broken")
            break
        if recomputed != event_digest:
            chain_errors.append(f"sequence {expected}: event digest mismatch (tampered)")
            break
        digests_by_sequence[sequence] = event_digest
        previous = event_digest
        head = event_digest

    chain_errors.extend(metadata_problems)
    if duplicate_metadata_keys:
        # T-01: a duplicated metadata key (schema_version above
        # all) is ambiguous authority; the dict above would
        # silently keep the last row.
        chain_errors.append(
            "duplicate metadata keys: "
            + ",".join(sorted(set(duplicate_metadata_keys))))
    if "metadata" in tables and schema_version_rows != 1:
        chain_errors.append(
            f"metadata schema_version row count is "
            f"{schema_version_rows}, expected exactly 1")
    schema_raw = metadata.get("schema_version")
    if schema_raw is not None and not re.fullmatch(r"[0-9]+", schema_raw):
        schema_version = None
        chain_errors.append(
            "metadata schema_version is not a canonical integer: "
            f"{schema_raw!r}")
    else:
        schema_version = int(schema_raw) if schema_raw is not None else None
    if schema_version is not None and user_version != schema_version:
        chain_errors.append(
            f"metadata schema_version {schema_version} does not match "
            f"PRAGMA user_version {user_version}")

    return {
        "path": str(db_path),
        "file_name": db_path.name,
        "file": after["db"],
        "wal_file": after["wal"],
        "schema_version": schema_version,
        "user_version": user_version,
        "deployment_id": metadata.get("deployment_id") or None,
        "tenant_id": metadata.get("tenant_id") or None,
        "event_count": len(rows),
        "head_digest": head if not chain_errors else head,
        "last_sequence": len(rows),
        "chain_valid": not chain_errors,
        "chain_errors": chain_errors,
        "digests_by_sequence": digests_by_sequence,
        "changed_during_read": changed_during_read,
        "security_state_digest": security_digest,
    }


# ---------------------------------------------------------------------------
# Anchor creation / verification
# ---------------------------------------------------------------------------

def _iso(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def create_anchor(
    db_path: str | Path,
    *,
    key: bytes | None = None,
    key_file: str | Path | None = None,
    deployment_id: str | None = None,
    tenant_id: str | None = None,
    prev_anchor: dict[str, Any] | str | Path | None = None,
    sequence: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create (but do not store) a signed anchor for the current database.

    Refuses to anchor a database whose audit chain is already broken or that
    changed while being read -- anchoring either would launder bad state.
    When ``prev_anchor`` is given its signature must verify under the same
    key, and the new sequence must follow it.
    """
    material = load_hmac_key(key, key_file=key_file)
    path = Path(db_path).expanduser()
    try:
        snapshot = _inspect_database(path)
    except _DatabaseProblem as exc:
        raise AnchorError(f"{exc.code}: {exc.detail or exc.message_ar}") from exc
    if not snapshot["chain_valid"]:
        raise AnchorError(
            "refusing to anchor a broken audit chain: "
            + "; ".join(snapshot["chain_errors"])
        )
    if snapshot["changed_during_read"]:
        raise AnchorError(
            "database changed while anchoring; retry when quiescent/checkpointed"
        )
    if snapshot["event_count"] == 0:
        raise AnchorError(
            "refusing to anchor an empty audit chain; an empty chain "
            "proves nothing and must fail verification"
        )
    # Caller assertions may not override the snapshot.
    for label, asserted, actual in (
        ("deployment_id", deployment_id, snapshot["deployment_id"]),
        ("tenant_id", tenant_id, snapshot["tenant_id"]),
    ):
        if asserted is not None and actual is not None and asserted != actual:
            raise AnchorError(
                f"{label} {asserted!r} does not match database snapshot {actual!r}"
            )

    prev_hash = GENESIS_DIGEST
    prev_sequence = 0
    if prev_anchor is not None:
        prev = load_anchor(prev_anchor) if not isinstance(prev_anchor, dict) else prev_anchor
        _validate_anchor_shape(prev)
        if not _signature_valid(prev, material):
            raise AnchorError("prev_anchor signature invalid; refusing to chain onto it")
        prev_hash = anchor_hash(prev)
        prev_sequence = int(prev.get("sequence") or 0)
        if prev_sequence < 1:
            raise AnchorError("prev_anchor has no valid sequence; refusing to chain")
    if prev_anchor is not None:
        for label in ("deployment_id", "tenant_id"):
            prev_value = prev.get(label)
            new_value = (
                deployment_id or snapshot["deployment_id"]
                if label == "deployment_id"
                else tenant_id or snapshot["tenant_id"]
            )
            if prev_value is not None and new_value is not None and prev_value != new_value:
                raise AnchorError(f"prev_anchor {label} does not match this database")
        if int(prev.get("audit", {}).get("event_count") or 0) > snapshot["event_count"]:
            raise AnchorError("database audit chain is shorter than prev_anchor (rollback)")
    if sequence is None:
        sequence = prev_sequence + 1
    if sequence != prev_sequence + 1:
        raise AnchorError(
            f"anchor sequence {sequence} does not follow previous {prev_sequence}"
        )

    anchor: dict[str, Any] = {
        "kind": ANCHOR_KIND,
        "version": ANCHOR_VERSION,
        "algorithm": ALGORITHM,
        "anchor_alg": "hmac_local",
        "anchor_id": uuid.uuid4().hex,
        "sequence": sequence,
        "created_at": _iso(now or datetime.now(timezone.utc)),
        "deployment_id": deployment_id or snapshot["deployment_id"],
        "tenant_id": tenant_id or snapshot["tenant_id"],
        "database": {
            "file_name": snapshot["file_name"],
            "sha256": snapshot["file"]["sha256"],
            "bytes": snapshot["file"]["bytes"],
            "wal_sha256": snapshot["wal_file"]["sha256"] if snapshot["wal_file"] else None,
            "wal_bytes": snapshot["wal_file"]["bytes"] if snapshot["wal_file"] else None,
            "schema_version": snapshot["schema_version"],
            "user_version": snapshot["user_version"],
            "security_state_digest": snapshot["security_state_digest"],
        },
        "audit": {
            "event_count": snapshot["event_count"],
            "head_digest": snapshot["head_digest"],
            "last_sequence": snapshot["last_sequence"],
            "chain_valid_at_anchor": True,
        },
        "prev_anchor_hash": prev_hash,
        "key_fingerprint": key_fingerprint(material),
        "note_ar": (
            "مرساة تدقيق محلية موقّعة HMAC؛ احفظها خارج القاعدة. "
            "ليست توقيعًا بمفتاح عام ولا KMS/HSM ولا سجل شفافية خارجيًا"
        ),
    }
    anchor["signature"] = _sign(anchor, material)
    return anchor


def _validate_anchor_shape(anchor: Any) -> None:
    if not isinstance(anchor, dict):
        raise AnchorError("anchor is not a JSON object")
    if anchor.get("kind") != ANCHOR_KIND or anchor.get("version") != ANCHOR_VERSION:
        raise AnchorError("unsupported anchor kind/version")
    if anchor.get("algorithm") != ALGORITHM:
        raise AnchorError("unsupported anchor algorithm")
    if anchor.get("anchor_alg") not in (None, "hmac_local"):
        raise AnchorError(
            "HMAC anchor must be labelled anchor_alg: hmac_local")
    audit = anchor.get("audit")
    database = anchor.get("database")
    if not isinstance(audit, dict) or not isinstance(database, dict):
        raise AnchorError("anchor is missing audit/database sections")
    count = audit.get("event_count")
    head = audit.get("head_digest")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise AnchorError("anchor audit.event_count is invalid")
    if not isinstance(head, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", head):
        raise AnchorError("anchor audit.head_digest is invalid")
    if count == 0 and head != GENESIS_DIGEST:
        raise AnchorError("empty-chain anchor must pin the genesis digest")
    prev = anchor.get("prev_anchor_hash")
    if not isinstance(prev, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", prev):
        raise AnchorError("anchor prev_anchor_hash is invalid")


def load_anchor(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    """Load an anchor dict or JSON file (size-capped, shape-checked)."""
    if isinstance(source, dict):
        anchor = source
    else:
        path = Path(source).expanduser()
        if path.is_symlink() or not path.is_file():
            raise AnchorError(f"anchor file does not exist or is a symlink: {path}")
        if path.stat().st_size > MAX_ANCHOR_BYTES:
            raise AnchorError("anchor file is implausibly large; refusing")
        try:
            anchor = strict_json_loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise AnchorError(f"anchor file is not valid JSON: {exc}") from exc
    _validate_anchor_shape(anchor)
    return anchor


def _write_exclusive(path: Path, content: bytes) -> None:
    if path.is_symlink():
        raise AnchorError(f"refusing to write through symlink: {path}")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise AnchorError(f"refusing to overwrite existing file: {path}") from exc
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(content)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def export_anchor(anchor: dict[str, Any], path: str | Path) -> dict[str, Any]:
    """Write an anchor JSON file 0600, refusing to overwrite anything."""
    _validate_anchor_shape(anchor)
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    content = (
        json.dumps(anchor, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    _write_exclusive(target, content)
    return {
        "path": str(target),
        "anchor_hash": anchor_hash(anchor),
        "sequence": anchor.get("sequence"),
        "bytes": len(content),
    }


def _finding(code: str, severity: str, message_ar: str, detail: str = "") -> dict[str, Any]:
    return {"code": code, "severity": severity, "message_ar": message_ar, "detail": detail}


def verify_anchor(
    anchor: dict[str, Any] | str | Path,
    db_path: str | Path,
    *,
    key: bytes | None = None,
    key_file: str | Path | None = None,
    require_exact_file: bool = False,
    expected_deployment_id: str | None = None,
    expected_tenant_id: str | None = None,
) -> dict[str, Any]:
    """Independently verify an anchor against the current database.

    Logical rule: the current chain must be internally valid and must
    *extend* the anchored prefix -- the event at the anchored sequence must
    still have the anchored head digest, and the count must not have shrunk.
    That detects chain tampering, database deletion/replacement, and rollback
    to an older copy, while allowing legitimate growth after anchoring.

    The anchored file hash is reported for comparison.  It only fails
    verification with ``require_exact_file=True`` (exact-release checks),
    because a WAL checkpoint or non-audit write legitimately changes file
    bytes without changing the audit prefix; otherwise a same-count file
    change is a warning worth investigating.

    Adversarial anchor/database input yields ``ok=False`` with findings;
    only caller configuration errors (missing/short key) raise.
    """
    material = load_hmac_key(key, key_file=key_file)
    findings: list[dict[str, Any]] = []
    checks: dict[str, Any] = {
        "signature_valid": False,
        "chain_valid": None,
        "prefix_preserved": None,
        "rollback": None,
        "file_exact_match": None,
        "database_advanced": None,
        "security_state_preserved": None,
    }
    anchor_summary: dict[str, Any] = {}
    try:
        loaded = load_anchor(anchor)
    except AnchorError as exc:
        findings.append(_finding("anchor_malformed", "critical",
                                 "المرساة مشوّهة أو غير مدعومة", str(exc)))
        return _verify_report(False, findings, checks, anchor_summary, None)

    anchor_summary = {
        "anchor_id": loaded.get("anchor_id"),
        "sequence": loaded.get("sequence"),
        "created_at": loaded.get("created_at"),
        "deployment_id": loaded.get("deployment_id"),
        "tenant_id": loaded.get("tenant_id"),
        "event_count": loaded["audit"]["event_count"],
        "head_digest": loaded["audit"]["head_digest"],
        "anchor_hash": anchor_hash(loaded),
        "prev_anchor_hash": loaded.get("prev_anchor_hash"),
    }
    if loaded.get("key_fingerprint") != key_fingerprint(material):
        findings.append(_finding(
            "anchor_key_mismatch", "critical",
            "بصمة مفتاح المرساة لا تطابق المفتاح المقدَّم (مفتاح مختلف أو مرساة مزوّرة)",
        ))
    checks["signature_valid"] = _signature_valid(loaded, material)
    if not checks["signature_valid"]:
        findings.append(_finding(
            "anchor_signature_invalid", "critical",
            "توقيع المرساة غير صالح؛ مرساة مزوّرة أو معدّلة أو بمفتاح خاطئ",
        ))
        return _verify_report(False, findings, checks, anchor_summary, None)

    for field, expected in (
        ("deployment_id", expected_deployment_id),
        ("tenant_id", expected_tenant_id),
    ):
        if expected is not None and loaded.get(field) != expected:
            findings.append(_finding(
                f"{field}_mismatch", "critical",
                f"المرساة تخص {field} مختلفًا عن المتوقع",
                f"anchor={loaded.get(field)!r} expected={expected!r}",
            ))

    path = Path(db_path).expanduser()
    try:
        snapshot = _inspect_database(path)
    except _DatabaseProblem as exc:
        findings.append(_finding(exc.code, "critical", exc.message_ar, exc.detail))
        return _verify_report(False, findings, checks, anchor_summary, None)

    current = {
        "path": snapshot["path"],
        "event_count": snapshot["event_count"],
        "head_digest": snapshot["head_digest"],
        "chain_valid": snapshot["chain_valid"],
        "schema_version": snapshot["schema_version"],
        "file": snapshot["file"],
        "wal_file": snapshot["wal_file"],
    }
    if snapshot["changed_during_read"]:
        findings.append(_finding(
            "database_changed_during_verify", "critical",
            "تغيّرت القاعدة أثناء التحقق؛ أعد التحقق عند الهدوء",
        ))
    checks["chain_valid"] = snapshot["chain_valid"]
    if not snapshot["chain_valid"]:
        findings.append(_finding(
            "audit_chain_tampered", "critical",
            "سلسلة التدقيق الحالية مكسورة/معبث بها",
            "; ".join(snapshot["chain_errors"]),
        ))

    # Tenant/deployment in the database must match the anchor; a
    # metadata edit re-homing the database fails even with a valid
    # audit prefix.
    for label in ("deployment_id", "tenant_id"):
        anchored_value = loaded.get(label)
        current_value = snapshot[label]
        if (
            anchored_value is not None and current_value is not None
            and anchored_value != current_value
        ):
            findings.append(_finding(
                f"{label}_database_mismatch", "critical",
                f"قيمة {label} في القاعدة لا تطابق المرساة؛ عُدّلت حالة المستأجر/النشر",
                f"anchor={anchored_value!r} database={current_value!r}",
            ))
    anchored_count = int(loaded["audit"]["event_count"])
    if anchored_count == 0:
        findings.append(_finding(
            "empty_audit_chain_anchor", "critical",
            "مرساة سلسلة تدقيق فارغة لا تثبت شيئًا؛ التحقق يفشل",
        ))
        checks["prefix_preserved"] = False
    anchored_head = str(loaded["audit"]["head_digest"])
    current_count = int(snapshot["event_count"])
    checks["rollback"] = current_count < anchored_count
    checks["database_advanced"] = current_count > anchored_count
    if checks["rollback"]:
        findings.append(_finding(
            "audit_rollback", "critical",
            "عدد أحداث التدقيق أقل من المرساة؛ تراجع لنسخة أقدم أو حذف أحداث",
            f"anchored={anchored_count} current={current_count}",
        ))
        checks["prefix_preserved"] = False
    elif anchored_count == 0:
        checks["prefix_preserved"] = anchored_head == GENESIS_DIGEST
    else:
        digest_at_anchor = snapshot["digests_by_sequence"].get(anchored_count)
        checks["prefix_preserved"] = digest_at_anchor == anchored_head
        if not checks["prefix_preserved"]:
            findings.append(_finding(
                "audit_head_mismatch_at_anchor", "critical",
                "بصمة الحدث عند موضع المرساة مختلفة؛ استُبدلت القاعدة أو تفرّعت السلسلة أو عُبث بها",
                f"anchored_head={anchored_head} current_at_anchor={digest_at_anchor}",
            ))
    if checks["database_advanced"] and checks["prefix_preserved"]:
        findings.append(_finding(
            "database_advanced_since_anchor", "info",
            "القاعدة تقدّمت بعد المرساة مع حفظ البادئة المثبّتة؛ طبيعي",
            f"anchored={anchored_count} current={current_count}",
        ))

    anchored_security = loaded["database"].get("security_state_digest")
    if anchored_security is not None and current_count == anchored_count:
        checks["security_state_preserved"] = (
            anchored_security == snapshot["security_state_digest"]
        )
        if not checks["security_state_preserved"]:
            findings.append(_finding(
                "security_state_changed_without_audit_growth", "critical",
                "تغيّرت الحالة الأمنية (منح/موافقات/مكونات/مستأجر) دون نمو التدقيق؛ عبث محتمل",
            ))
    elif anchored_security is None and current_count == anchored_count:
        findings.append(_finding(
            "anchor_missing_security_state_digest", "critical",
            "مرساة قديمة بلا بصمة حالة أمنية؛ أنشئ مرساة جديدة ولا تثق بهذه",
        ))

    anchored_schema = loaded["database"].get("schema_version")
    current_schema = snapshot["schema_version"]
    if isinstance(anchored_schema, int) and isinstance(current_schema, int):
        if current_schema < anchored_schema:
            findings.append(_finding(
                "schema_downgrade", "critical",
                "إصدار مخطط القاعدة أقدم من المرساة؛ تراجع محتمل",
                f"anchored={anchored_schema} current={current_schema}",
            ))
        elif current_schema > anchored_schema:
            findings.append(_finding(
                "schema_upgraded_since_anchor", "warning",
                "رُقّي مخطط القاعدة بعد المرساة؛ أنشئ مرساة جديدة بعد الترحيل",
                f"anchored={anchored_schema} current={current_schema}",
            ))

    current_wal_sha = snapshot["wal_file"]["sha256"] if snapshot["wal_file"] else None
    current_wal_bytes = snapshot["wal_file"]["bytes"] if snapshot["wal_file"] else None
    file_exact = (
        snapshot["file"] is not None
        and snapshot["file"]["sha256"] == loaded["database"].get("sha256")
        and snapshot["file"]["bytes"] == loaded["database"].get("bytes")
        and current_wal_sha == loaded["database"].get("wal_sha256")
        and current_wal_bytes == loaded["database"].get("wal_bytes")
    )
    checks["file_exact_match"] = file_exact
    if not file_exact:
        if require_exact_file:
            findings.append(_finding(
                "database_file_mismatch", "critical",
                "بصمة/حجم ملف القاعدة لا يطابقان المرساة (وضع المطابقة الدقيقة)",
                f"anchored={loaded['database'].get('sha256')} current={snapshot['file']['sha256'] if snapshot['file'] else None}",
            ))
        elif current_count == anchored_count and checks["prefix_preserved"]:
            findings.append(_finding(
                "database_file_changed_without_audit_growth", "warning",
                "تغيّر ملف القاعدة دون نمو التدقيق؛ قد يكون checkpoint أو كتابة غير مدققة — حقّق",
            ))

    ok = not any(f["severity"] == "critical" for f in findings)
    return _verify_report(ok, findings, checks, anchor_summary, current)


def _verify_report(
    ok: bool,
    findings: list[dict[str, Any]],
    checks: dict[str, Any],
    anchor_summary: dict[str, Any],
    current: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "kind": "uao-audit-anchor-verification",
        "ok": ok,
        "status": "verified" if ok else "failed",
        "checks": checks,
        "findings": findings,
        "anchor": anchor_summary,
        "database": current,
        "message_ar": (
            "المرساة صالحة والقاعدة تحفظ البادئة المثبّتة"
            if ok else "فشل التحقق من المرساة؛ لا تثق بحالة القاعدة حتى التحقيق"
        ),
        "limits_ar": (
            "HMAC محلي متماثل: من يملك المفتاح يوقّع ويتحقق؛ ليست توقيعًا عامًا "
            "ولا KMS/HSM. الحماية تتحقق فقط إذا حُفظت المراسي والمفتاح خارج متناول كاتب القاعدة"
        ),
    }


# ---------------------------------------------------------------------------
# Sequential anchor store with rotation + compressed archive
# ---------------------------------------------------------------------------

class AnchorStore:
    """Directory of sequentially named anchors: ``anchor-000001.json`` ...

    The directory is forced to 0700 and files to 0600.  Existing anchors are
    never overwritten (``O_EXCL``).  Rotation keeps at most ``max_keep`` live
    anchors; older ones are appended to a gzip archive whose SHA-256 and
    contents are pinned by an HMAC-signed archive manifest before the live
    files are removed.  Sequence numbers are never reused, including after
    rotation.
    """

    def __init__(
        self,
        directory: str | Path,
        *,
        key: bytes | None = None,
        key_file: str | Path | None = None,
    ) -> None:
        self.directory = Path(directory).expanduser()
        self._key = load_hmac_key(key, key_file=key_file)
        if self.directory.is_symlink():
            raise AnchorError("anchor directory is a symlink; refusing")
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.directory.is_symlink() or not self.directory.is_dir():
            raise AnchorError("anchor directory is not a real directory")
        os.chmod(self.directory, 0o700)

    # -- inventory ------------------------------------------------------
    def _live_files(self) -> list[tuple[int, Path]]:
        found: list[tuple[int, Path]] = []
        for entry in self.directory.iterdir():
            match = _ANCHOR_NAME_RE.match(entry.name)
            if match:
                if entry.is_symlink() or not entry.is_file():
                    raise AnchorError(f"anchor entry is not a regular file: {entry.name}")
                found.append((int(match.group(1)), entry))
        return sorted(found)

    def _archive_manifest(self) -> dict[str, Any] | None:
        path = self.directory / _ARCHIVE_MANIFEST_NAME
        if not path.exists():
            return None
        if path.is_symlink() or not path.is_file():
            raise AnchorError("archive manifest is not a regular file")
        try:
            manifest = strict_json_loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise AnchorError(f"archive manifest is corrupt: {exc}") from exc
        if not isinstance(manifest, dict) or not _signature_valid(manifest, self._key):
            raise AnchorError("archive manifest signature invalid; refusing")
        return manifest

    def _archived_anchors(self) -> list[dict[str, Any]]:
        manifest = self._archive_manifest()
        archive = self.directory / _ARCHIVE_NAME
        if manifest is None:
            if archive.exists():
                raise AnchorError("anchor archive exists without its signed manifest")
            return []
        if archive.is_symlink() or not archive.is_file():
            raise AnchorError("anchor archive missing or is a symlink")
        if _sha256_file(archive) != manifest.get("archive_sha256"):
            raise AnchorError("anchor archive digest mismatch with signed manifest")
        anchors: list[dict[str, Any]] = []
        try:
            with gzip.open(archive, "rt", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        anchors.append(load_anchor(strict_json_loads(line)))
        except (OSError, ValueError, AnchorError) as exc:
            raise AnchorError(f"anchor archive is corrupt: {exc}") from exc
        if len(anchors) != int(manifest.get("archived_count") or -1):
            raise AnchorError("anchor archive count mismatch with signed manifest")
        return anchors

    def list_anchors(self, *, include_archived: bool = False) -> list[dict[str, Any]]:
        summaries = []
        if include_archived:
            for anchor in self._archived_anchors():
                summaries.append(self._summary(anchor, archived=True))
        for sequence, path in self._live_files():
            anchor = load_anchor(path)
            if int(anchor.get("sequence") or -1) != sequence:
                raise AnchorError(
                    f"anchor file {path.name} sequence does not match its name"
                )
            summaries.append(self._summary(anchor, archived=False, path=path))
        return sorted(summaries, key=lambda item: item["sequence"])

    @staticmethod
    def _summary(
        anchor: dict[str, Any], *, archived: bool, path: Path | None = None
    ) -> dict[str, Any]:
        return {
            "sequence": int(anchor.get("sequence") or 0),
            "anchor_id": anchor.get("anchor_id"),
            "created_at": anchor.get("created_at"),
            "event_count": anchor["audit"]["event_count"],
            "head_digest": anchor["audit"]["head_digest"],
            "anchor_hash": anchor_hash(anchor),
            "prev_anchor_hash": anchor.get("prev_anchor_hash"),
            "archived": archived,
            "path": str(path) if path else None,
        }

    def _all_anchors(self) -> list[dict[str, Any]]:
        anchors = list(self._archived_anchors())
        for sequence, path in self._live_files():
            anchor = load_anchor(path)
            if int(anchor.get("sequence") or -1) != sequence:
                raise AnchorError(
                    f"anchor file {path.name} sequence does not match its name"
                )
            anchors.append(anchor)
        anchors.sort(key=lambda a: int(a.get("sequence") or 0))
        return anchors

    def latest(self) -> dict[str, Any] | None:
        anchors = self._all_anchors()
        return anchors[-1] if anchors else None

    # -- creation -------------------------------------------------------
    def create_and_store(
        self,
        db_path: str | Path,
        *,
        deployment_id: str | None = None,
        tenant_id: str | None = None,
        max_keep: int | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Anchor the database, chaining onto the verified latest anchor."""
        previous = self.latest()
        if previous is not None and not _signature_valid(previous, self._key):
            raise AnchorError("latest stored anchor signature invalid; refusing to chain")
        anchor = create_anchor(
            db_path,
            key=self._key,
            deployment_id=deployment_id,
            tenant_id=tenant_id,
            prev_anchor=previous,
            now=now,
        )
        sequence = int(anchor["sequence"])
        target = self.directory / f"anchor-{sequence:06d}.json"
        exported = export_anchor(anchor, target)
        result: dict[str, Any] = {
            "anchor": anchor,
            "path": exported["path"],
            "anchor_hash": exported["anchor_hash"],
            "rotation": None,
        }
        if max_keep is not None:
            result["rotation"] = self.rotate(max_keep)
        return result

    # -- rotation / archive ---------------------------------------------
    def rotate(self, max_keep: int) -> dict[str, Any]:
        """Archive oldest live anchors beyond ``max_keep`` (gzip + manifest)."""
        if max_keep < 1:
            raise AnchorError("max_keep must be at least 1")
        live = self._live_files()
        excess = live[: max(0, len(live) - max_keep)]
        if not excess:
            return {
                "archived_sequences": [],
                "live_anchors": len(live),
                "archive_path": str(self.directory / _ARCHIVE_NAME)
                if (self.directory / _ARCHIVE_NAME).exists() else None,
                "archive_sha256": None,
            }
        moving = [load_anchor(path) for _, path in excess]
        for anchor in moving:
            if not _signature_valid(anchor, self._key):
                raise AnchorError("refusing to archive an anchor with invalid signature")
        combined = self._archived_anchors() + moving
        combined.sort(key=lambda a: int(a.get("sequence") or 0))

        payload = io.BytesIO()
        with gzip.GzipFile(fileobj=payload, mode="wb", mtime=0) as gz:
            for anchor in combined:
                gz.write(
                    (canonical_json(anchor) + "\n").encode("utf-8")
                )
        archive_bytes = payload.getvalue()
        archive_sha = "sha256:" + hashlib.sha256(archive_bytes).hexdigest()

        archive_path = self.directory / _ARCHIVE_NAME
        tmp_archive = self.directory / f".{_ARCHIVE_NAME}.tmp-{uuid.uuid4().hex}"
        _write_exclusive(tmp_archive, archive_bytes)
        os.replace(tmp_archive, archive_path)
        os.chmod(archive_path, 0o600)

        manifest: dict[str, Any] = {
            "kind": "uao-audit-anchor-archive",
            "version": 1,
            "algorithm": ALGORITHM,
            "anchor_alg": "hmac_local",
            "updated_at": _iso(datetime.now(timezone.utc)),
            "archive_file": _ARCHIVE_NAME,
            "archive_sha256": archive_sha,
            "archive_bytes": len(archive_bytes),
            "archived_count": len(combined),
            "first_sequence": int(combined[0]["sequence"]),
            "last_sequence": int(combined[-1]["sequence"]),
            "anchor_hashes": [anchor_hash(a) for a in combined],
            "key_fingerprint": key_fingerprint(self._key),
        }
        manifest["signature"] = _sign(manifest, self._key)
        manifest_path = self.directory / _ARCHIVE_MANIFEST_NAME
        tmp_manifest = self.directory / f".{_ARCHIVE_MANIFEST_NAME}.tmp-{uuid.uuid4().hex}"
        _write_exclusive(
            tmp_manifest,
            (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )
        os.replace(tmp_manifest, manifest_path)
        os.chmod(manifest_path, 0o600)

        # Only now, with archive + signed manifest durable, drop live copies.
        for _, path in excess:
            path.unlink()
        return {
            "archived_sequences": [int(a["sequence"]) for a in moving],
            "live_anchors": len(live) - len(excess),
            "archive_path": str(archive_path),
            "archive_sha256": archive_sha,
            "archive_bytes": len(archive_bytes),
            "manifest_path": str(manifest_path),
        }

    # -- verification ---------------------------------------------------
    def verify_anchor_chain(self) -> dict[str, Any]:
        """Verify signatures, sequence contiguity, and prev-hash linkage."""
        findings: list[dict[str, Any]] = []
        try:
            anchors = self._all_anchors()
        except AnchorError as exc:
            findings.append(_finding("anchor_store_corrupt", "critical",
                                     "مخزن المراسي/الأرشيف تالف أو معبث به", str(exc)))
            anchors = []
        previous_hash = GENESIS_DIGEST
        for expected, anchor in enumerate(anchors, start=1):
            sequence = int(anchor.get("sequence") or 0)
            if sequence != expected:
                findings.append(_finding(
                    "anchor_sequence_gap", "critical",
                    "فجوة أو تكرار في تسلسل المراسي (حذف مرساة؟)",
                    f"expected={expected} found={sequence}",
                ))
            if not _signature_valid(anchor, self._key):
                findings.append(_finding(
                    "anchor_signature_invalid", "critical",
                    "توقيع مرساة مخزنة غير صالح", f"sequence={sequence}",
                ))
            if anchor.get("prev_anchor_hash") != previous_hash:
                findings.append(_finding(
                    "anchor_chain_link_broken", "critical",
                    "رابط prev_anchor_hash مكسور؛ حُذفت/استُبدلت مرساة سابقة",
                    f"sequence={sequence}",
                ))
            previous_hash = anchor_hash(anchor)
        if not anchors and not findings:
            findings.append(_finding(
                "anchor_chain_empty", "critical",
                "لا مراسي مخزنة؛ سلسلة فارغة لا تثبت شيئًا",
            ))
        ok = not findings
        return {
            "kind": "uao-audit-anchor-chain-verification",
            "ok": ok,
            "status": "verified" if ok else "failed",
            "anchor_count": len(anchors),
            "latest_sequence": int(anchors[-1]["sequence"]) if anchors else 0,
            "findings": findings,
            "message_ar": (
                "سلسلة المراسي سليمة بتوقيعاتها وروابطها"
                if ok else "سلسلة المراسي مكسورة؛ حقّق قبل الثقة بأي مرساة"
            ),
        }

    def verify_latest(
        self, db_path: str | Path, *, require_exact_file: bool = False
    ) -> dict[str, Any]:
        latest = self.latest()
        if latest is None:
            raise AnchorError("no anchors stored yet")
        return verify_anchor(
            latest, db_path, key=self._key, require_exact_file=require_exact_file
        )


__all__ = [
    "ANCHOR_KIND",
    "ANCHOR_VERSION",
    "GENESIS_DIGEST",
    "AnchorError",
    "AnchorStore",
    "anchor_hash",
    "create_anchor",
    "export_anchor",
    "generate_key_file",
    "key_fingerprint",
    "load_anchor",
    "load_anchor_key",
    "load_hmac_key",
    "verify_anchor",
]
