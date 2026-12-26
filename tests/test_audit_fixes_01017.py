"""Acceptance tests for the round-6 audit of 0.10.16 (S-01).

S-01 (MEDIUM): a generated column in the short form
``name TYPE AS (expr) [STORED|VIRTUAL]`` -- GENERATED ALWAYS is
optional in SQLite -- passed the forbidden-construct list, and
``PRAGMA table_info`` hides generated columns so the structure
comparison matched too.  A conditional STORED column on
signed_nonces selectively failed principal_revoke nonce inserts;
the real revoke failed with a misleading "replay detected"
(vault converted every insert exception to replay) and health
stayed green before and after.

Fix class: " AS ( " joins the forbidden constructs on normalized
DDL, structure comparison uses table_xinfo with the hidden flag,
and only a duplicate nonce row is named replay -- any other
insert failure is a storage fault.  Mutations m243-m245 guard
the three checks, each isolated so a sibling defence cannot
mask its loss.
"""

from __future__ import annotations

import secrets
import sqlite3
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.errors import IdentityError, StorageError
from uao.kernel import Kernel
from uao.models import Identity
from uao.ops import health_report
from uao.storage import (
    SQLiteStore, _expected_schema_structure, _structure_matches,
    _table_structure, migration_signing_manifest)
from uao.vault import IdentityKeyring


def _production_state(root: Path) -> str:
    state = str(root / "state.db")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        store = SQLiteStore(state)
        try:
            kernel = Kernel(store, simulated=False)
            kernel.enroll_first_admin(
                "admin-1", controller="person-admin",
                key_bytes=secrets.token_bytes(32),
                single_operator=True)
            store.save_record(
                "signed_nonces", {"id": "nonce-1", "v": 1})
        finally:
            store.close()
    return state


def _codes(state: str) -> list[str]:
    return [a["code"] for a in health_report(state)["alerts"]]


def _rebuild_nonces(state: str, columns: str) -> None:
    conn = sqlite3.connect(state)
    try:
        conn.executescript(
            "ALTER TABLE signed_nonces RENAME TO signed_nonces_old;"
            f"CREATE TABLE signed_nonces ({columns});"
            "INSERT INTO signed_nonces (id, payload_json, mac) "
            "SELECT id, payload_json, mac FROM signed_nonces_old;"
            "DROP TABLE signed_nonces_old;")
        conn.commit()
    finally:
        conn.close()


_BASE = ("id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, "
         "mac TEXT NOT NULL DEFAULT ''")


class S01GeneratedColumnTests(unittest.TestCase):
    def test_short_form_generated_column_refused(self):
        # Auditor v_gen + dos_gen shapes: VIRTUAL and conditional
        # STORED, both without the word GENERATED.
        variants = {
            "virtual": f"{_BASE}, g TEXT AS (id) VIRTUAL",
            "stored": f"{_BASE}, g TEXT AS (id) STORED",
            "conditional_stored": (
                f"{_BASE}, g INTEGER AS (CASE WHEN id LIKE "
                "'admin-1:principal_revoke:%' THEN "
                "abs(-9223372036854775807-1) ELSE 0 END) STORED"),
            "tab_variant": f"{_BASE}, g TEXT AS\t(id) VIRTUAL",
            "comment_variant": f"{_BASE}, g TEXT AS/**/(id) VIRTUAL",
        }
        for kind, columns in variants.items():
            with self.subTest(kind=kind):
                with tempfile.TemporaryDirectory() as tmp:
                    state = _production_state(Path(tmp))
                    self.assertTrue(health_report(state)["healthy"])
                    _rebuild_nonces(state, columns)
                    health = health_report(state)
                    self.assertFalse(health["healthy"],
                                     health["alerts"])
                    self.assertIn("foreign_schema_objects",
                                  _codes(state))
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        with self.assertRaises(StorageError):
                            SQLiteStore(state)
                    with self.assertRaises(StorageError):
                        migration_signing_manifest(state)

    def test_as_construct_isolated_on_legacy_version(self):
        # Isolation for m243: on a v1-v3 state the structure
        # comparison is skipped, so only the " AS ( " construct
        # token can name the generated column foreign.
        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            _rebuild_nonces(state, f"{_BASE}, g TEXT AS (id) VIRTUAL")
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "UPDATE metadata SET value='3' "
                    "WHERE key='schema_version'")
                conn.commit()
            finally:
                conn.close()
            self.assertIn("foreign_schema_objects", _codes(state))

    def test_table_xinfo_surfaces_generated_column(self):
        # Isolation for m244: _table_structure itself must see
        # the generated column (table_info hides it), with its
        # hidden flag, so it cannot match the expected shape.
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute(
                "CREATE TABLE signed_nonces (id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '', "
                "g TEXT AS (id) VIRTUAL)")
            actual = _table_structure(conn, None, "signed_nonces")
        finally:
            conn.close()
        names = [col[0] for col in actual["columns"]]
        self.assertIn("g", names)
        hidden = {col[0]: col[5] for col in actual["columns"]}
        self.assertEqual(hidden["g"], 2)
        expected = _expected_schema_structure()["signed_nonces"]
        self.assertFalse(
            _structure_matches("signed_nonces", actual, expected))


class _FaultyStore:
    """Store whose nonce insert fails for a non-duplicate reason."""

    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def load_records(self, table):
        return []

    def insert_record(self, table, record):
        raise self._exc


class S01NonceErrorMessageTests(unittest.TestCase):
    def _envelope(self):
        ident = Identity(id="operator-1", kind="human")
        signer = IdentityKeyring()
        signer.import_key(ident, secrets.token_bytes(32))
        envelope = signer.sign(
            signer=ident, purpose="inbox_enable",
            payload={"component": "x"})
        return ident, signer, envelope

    def test_storage_fault_not_named_replay(self):
        # Isolation for m245: a non-duplicate insert failure is
        # a storage fault, never "replay detected".
        ident, signer, envelope = self._envelope()
        keyring = IdentityKeyring(
            store=_FaultyStore(RuntimeError("integer overflow")))
        keyring.import_key(ident, signer._get(ident.id)._key)
        with self.assertRaises(IdentityError) as caught:
            keyring.verify(envelope, purpose="inbox_enable")
        message = str(caught.exception)
        self.assertNotIn("replay", message)
        self.assertIn("storage fault", message)

    def test_duplicate_nonce_still_named_replay(self):
        ident, signer, envelope = self._envelope()
        keyring = IdentityKeyring(store=_FaultyStore(StorageError(
            "signed_nonces record already exists: x")))
        keyring.import_key(ident, signer._get(ident.id)._key)
        with self.assertRaises(IdentityError) as caught:
            keyring.verify(envelope, purpose="inbox_enable")
        self.assertIn("replay detected", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
