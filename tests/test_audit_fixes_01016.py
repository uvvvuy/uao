"""Acceptance tests for the round-5 audit of 0.10.15 (R-01/R-02).

R-01 (HIGH): the foreign-schema check skipped every object whose
name starts with ``sqlite_``.  That prefix is reserved at CREATE
time, but a DB writer with ``PRAGMA writable_schema`` can plant
a trigger named ``sqlite_t`` directly in ``sqlite_master``; it
deleted every nonce on insert, so a signed envelope replayed
from a fresh process with health green and no consent anywhere.
R-02 (LOW): ``PRIMARY KEY ON CONFLICT IGNORE`` appears in no
PRAGMA and was absent from the forbidden-construct tokens, so a
rebuilt table silently swallowed duplicate inserts.

Mutations m240/m241 guard the two checks.

Pre-push sibling attack on R-02: the construct check matched
raw DDL text literally, so ``ON<TAB>CONFLICT``,
``ON/**/CONFLICT``, double spaces, newlines, REPLACE, and
``,CHECK(...)`` with no leading space all passed with green
health.  The class fix normalizes DDL (comments, literals,
quoted identifiers, case, whitespace) before matching;
m242 guards the normalization.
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

from uao.errors import StorageError
from uao.kernel import Kernel
from uao.ops import health_report
from uao.storage import SQLiteStore, migration_signing_manifest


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


class R01SqlitePrefixedTriggerTests(unittest.TestCase):
    def test_sqlite_t_trigger_named_foreign_and_open_refused(self):
        # Auditor R-01 verbatim: writable_schema-planted trigger
        # under the reserved prefix deleting nonces on insert.
        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            self.assertTrue(health_report(state)["healthy"])
            conn = sqlite3.connect(state)
            try:
                conn.execute("PRAGMA writable_schema=ON")
                conn.execute(
                    "INSERT INTO sqlite_master"
                    "(type, name, tbl_name, rootpage, sql) VALUES"
                    "('trigger', 'sqlite_t', 'signed_nonces', 0, "
                    "'CREATE TRIGGER sqlite_t AFTER INSERT ON "
                    "signed_nonces BEGIN DELETE FROM signed_nonces "
                    "WHERE id=NEW.id; END')")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"], health["alerts"])
            self.assertIn("foreign_schema_objects", _codes(state))
            messages = " ".join(
                a["message_ar"] for a in health["alerts"])
            self.assertIn("trigger:sqlite_t", messages)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)
            with self.assertRaises(StorageError):
                migration_signing_manifest(state)

    def test_sqlite_prefixed_view_and_table_also_foreign(self):
        # The class, not the example: any unexpected object is
        # foreign whatever its name.
        plants = {
            "view": (
                "INSERT INTO sqlite_master"
                "(type, name, tbl_name, rootpage, sql) VALUES"
                "('view', 'sqlite_v', 'sqlite_v', 0, "
                "'CREATE VIEW sqlite_v AS SELECT id FROM "
                "signed_nonces')"),
            "table": (
                "INSERT INTO sqlite_master"
                "(type, name, tbl_name, rootpage, sql) VALUES"
                "('table', 'sqlite_x', 'sqlite_x', 0, "
                "'CREATE TABLE sqlite_x (id TEXT)')"),
        }
        for kind, statement in plants.items():
            with self.subTest(kind=kind):
                with tempfile.TemporaryDirectory() as tmp:
                    state = _production_state(Path(tmp))
                    conn = sqlite3.connect(state)
                    try:
                        conn.execute("PRAGMA writable_schema=ON")
                        conn.execute(statement)
                        conn.commit()
                    finally:
                        conn.close()
                    self.assertIn(
                        "foreign_schema_objects", _codes(state))
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        with self.assertRaises(StorageError):
                            SQLiteStore(state)


class R02OnConflictIgnoreTests(unittest.TestCase):
    def test_primary_key_on_conflict_ignore_refused(self):
        # Auditor R-02: rebuilt signed_nonces whose PK silently
        # ignores duplicate inserts; PRAGMA shape is identical,
        # only the DDL text carries the construct.
        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            conn = sqlite3.connect(state)
            try:
                conn.executescript(
                    "ALTER TABLE signed_nonces "
                    "RENAME TO signed_nonces_old;"
                    "CREATE TABLE signed_nonces ("
                    "id TEXT PRIMARY KEY ON CONFLICT IGNORE, "
                    "payload_json TEXT NOT NULL, "
                    "mac TEXT NOT NULL DEFAULT '');"
                    "INSERT INTO signed_nonces "
                    "SELECT * FROM signed_nonces_old;"
                    "DROP TABLE signed_nonces_old;")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"], health["alerts"])
            self.assertIn("foreign_schema_objects", _codes(state))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)
            with self.assertRaises(StorageError):
                migration_signing_manifest(state)

    def test_construct_whitespace_comment_variants_refused(self):
        # Sibling forms of R-02 from the pre-push attack: every
        # separator SQLite accepts between the construct's words,
        # plus CHECK glued to the preceding comma.  Each rebuilt
        # table must be named foreign, health red, open refused.
        variants = {
            "tab": "id TEXT PRIMARY KEY ON\tCONFLICT IGNORE",
            "newline": "id TEXT PRIMARY KEY ON\nCONFLICT IGNORE",
            "comment": "id TEXT PRIMARY KEY ON/**/CONFLICT IGNORE",
            "line_comment": (
                "id TEXT PRIMARY KEY ON--x\nCONFLICT IGNORE"),
            "double_space": (
                "id TEXT PRIMARY KEY ON  CONFLICT IGNORE"),
            "replace_tab": (
                "id TEXT PRIMARY KEY ON\tCONFLICT REPLACE"),
            "check_comma": (
                "id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '',CHECK(id<>'nonce-2')"),
            "check_tab": (
                "id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '',\tCHECK(id<>'nonce-2')"),
            "check_comment": (
                "id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '',/**/CHECK(id<>'nonce-2')"),
            "generated_tab": (
                "id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '', "
                "extra TEXT GENERATED\tALWAYS AS (id)"),
        }
        for kind, id_column in variants.items():
            with self.subTest(kind=kind):
                with tempfile.TemporaryDirectory() as tmp:
                    state = _production_state(Path(tmp))
                    columns = id_column
                    if "payload_json" not in columns:
                        columns += (
                            ", payload_json TEXT NOT NULL, "
                            "mac TEXT NOT NULL DEFAULT ''")
                    conn = sqlite3.connect(state)
                    try:
                        conn.executescript(
                            "ALTER TABLE signed_nonces "
                            "RENAME TO signed_nonces_old;"
                            f"CREATE TABLE signed_nonces ({columns});"
                            "INSERT INTO signed_nonces "
                            "(id, payload_json, mac) "
                            "SELECT id, payload_json, mac "
                            "FROM signed_nonces_old;"
                            "DROP TABLE signed_nonces_old;")
                        conn.commit()
                    finally:
                        conn.close()
                    health = health_report(state)
                    self.assertFalse(
                        health["healthy"], health["alerts"])
                    self.assertIn(
                        "foreign_schema_objects", _codes(state))
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        with self.assertRaises(StorageError):
                            SQLiteStore(state)
                    with self.assertRaises(StorageError):
                        migration_signing_manifest(state)


if __name__ == "__main__":
    unittest.main()
