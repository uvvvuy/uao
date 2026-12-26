"""0.10.20: anchor metadata authority forms (sibling of V-02 Y7).

The 0.10.19 duplicate check refused only the literal text form.
BLOB/case/space key variants were signed, a deleted
schema_version row or a dropped metadata table was signed as
chain-valid, and shadow keys added after anchoring verified ok
because the security digest pinned three named values only.
Each branch below asserts the named refusal reason so a mutation
deleting that branch dies even when a sibling defence also
refuses.
"""
from __future__ import annotations

import secrets
import sqlite3
import tempfile
import unittest
import warnings
from pathlib import Path

from uao.audit_anchor import AnchorError, create_anchor, verify_anchor
from uao.kernel import Kernel
from uao.storage import SQLiteStore

KEY = secrets.token_bytes(32)


def _fresh_db(tmp: str) -> str:
    state = str(Path(tmp) / "state.db")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        store = SQLiteStore(state)
        try:
            Kernel(store, simulated=False).enroll_first_admin(
                "admin-1", controller="person-admin",
                key_bytes=secrets.token_bytes(32),
                single_operator=True)
        finally:
            store.close()
    return state


def _sql(state: str, query: str) -> None:
    conn = sqlite3.connect(state)
    try:
        conn.execute(query)
        conn.commit()
    finally:
        conn.close()


class AnchorMetadataFormTests(unittest.TestCase):
    def _refused(self, query: str, needle: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = _fresh_db(tmp)
            _sql(state, query)
            with self.assertRaises(AnchorError) as caught:
                create_anchor(state, key=KEY)
            self.assertIn(needle, str(caught.exception))

    def test_blob_duplicate_key_refused(self):
        self._refused(
            "INSERT INTO metadata VALUES"
            "(CAST('schema_version' AS BLOB),'3')",
            "metadata key is not TEXT")

    def test_trailing_space_key_refused(self):
        self._refused(
            "INSERT INTO metadata VALUES('schema_version ','3')",
            "metadata key is not canonical")

    def test_case_variant_key_refused(self):
        self._refused(
            "INSERT INTO metadata VALUES('Schema_Version','3')",
            "metadata key is not canonical")

    def test_fullwidth_key_refused(self):
        self._refused(
            "INSERT INTO metadata VALUES"
            "('ｓｃｈｅｍａ＿ｖｅｒｓｉｏｎ','3')",
            "metadata key is not canonical")

    def test_blob_value_refused(self):
        self._refused(
            "INSERT INTO metadata VALUES"
            "('migration',CAST('x' AS BLOB))",
            "metadata value is not TEXT")

    def test_schema_row_deleted_refused(self):
        self._refused(
            "DELETE FROM metadata WHERE key='schema_version'",
            "schema_version row count is 0")

    def test_metadata_table_dropped_refused(self):
        self._refused(
            "DROP TABLE metadata",
            "metadata table missing")

    def test_metadata_extra_column_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = _fresh_db(tmp)
            conn = sqlite3.connect(state)
            try:
                conn.executescript(
                    "ALTER TABLE metadata RENAME TO metadata_old;"
                    "CREATE TABLE metadata "
                    "(key TEXT PRIMARY KEY, value TEXT NOT NULL,"
                    " extra TEXT);"
                    "INSERT INTO metadata(key, value) "
                    "SELECT key, value FROM metadata_old;"
                    "DROP TABLE metadata_old;")
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(AnchorError) as caught:
                create_anchor(state, key=KEY)
            self.assertIn("metadata table structure",
                          str(caught.exception))

    def test_noncanonical_schema_value_refused(self):
        self._refused(
            "UPDATE metadata SET value=' 4 ' "
            "WHERE key='schema_version'",
            "not a canonical integer")

    def test_user_version_mismatch_refused(self):
        self._refused(
            "PRAGMA user_version = 3",
            "does not match PRAGMA user_version")


class AnchorMetadataPinTests(unittest.TestCase):
    def _verify_after(self, query: str | None) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            state = _fresh_db(tmp)
            anchor = create_anchor(state, key=KEY)
            if query:
                _sql(state, query)
            return verify_anchor(anchor, state, key=KEY)

    def test_clean_still_verifies(self):
        self.assertTrue(self._verify_after(None)["ok"])

    def test_shadow_blob_key_after_anchor_fails(self):
        result = self._verify_after(
            "INSERT INTO metadata VALUES"
            "(CAST('schema_version' AS BLOB),'3')")
        self.assertFalse(result["ok"])

    def test_canonical_extra_key_after_anchor_fails(self):
        # Only the all-rows pin catches this: the key form is
        # canonical and no named value changed.
        result = self._verify_after(
            "INSERT INTO metadata VALUES('evil_key','x')")
        self.assertFalse(result["ok"])
        codes = [f["code"] for f in result["findings"]]
        self.assertIn(
            "security_state_changed_without_audit_growth", codes)

    def test_metadata_value_edit_after_anchor_fails(self):
        result = self._verify_after(
            "INSERT INTO metadata VALUES('migration','forged')")
        self.assertFalse(result["ok"])

    def test_demo_counter_value_change_stays_warning(self):
        # The one volatile non-authority row, excluded from the
        # pin in its exact canonical TEXT form only.
        with tempfile.TemporaryDirectory() as tmp:
            state = _fresh_db(tmp)
            _sql(state, "INSERT INTO metadata VALUES"
                        "('demo_note_counter','7')")
            anchor = create_anchor(state, key=KEY)
            _sql(state, "UPDATE metadata SET value='8' "
                        "WHERE key='demo_note_counter'")
            self.assertTrue(
                verify_anchor(anchor, state, key=KEY)["ok"])

    def test_metadata_dropped_after_anchor_fails(self):
        result = self._verify_after("DROP TABLE metadata")
        self.assertFalse(result["ok"])
        details = " ".join(
            f.get("detail", "") for f in result["findings"])
        self.assertIn("metadata table missing", details)


if __name__ == "__main__":
    unittest.main()
