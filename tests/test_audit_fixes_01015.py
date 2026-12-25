"""Acceptance tests for the round-4 audit of 0.10.14 (Q-01/Q-02).

Q-01: dropping ``signed_nonces.mac`` manufactured legacy
provenance, so a DB writer who deleted nonce rows (one, or all
of them with their anchor) could summon an admin migration that
re-signed the remainder and re-founded the replay anchor over
the reduced count; a previously refused signed envelope then
replayed.  Showing present-row content cannot expose a deletion.
Q-02: the foreign-schema check compared names only, so a table
rebuilt without its PRIMARY KEY (or UNIQUE constraint) under the
expected name stayed green.

These tests replay the auditor's scenarios and adjacent doors:
anchor present vs deleted, zero remaining nonces, genuine
pre-0.10.12 upgrade still migrating, and rebuilt-table structure
variants.  Mutations m234+ guard each new check.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.errors import StorageError
from uao.kernel import Kernel
from uao.ops import health_report
from uao.storage import (
    SQLiteStore, migration_signing_manifest, migration_signing_rows)

ROOT = Path(__file__).resolve().parents[1]
LEGACY_TABLES = (
    "signed_nonces", "credential_refs", "capability_health",
    "webhook_events", "ops_events", "providers", "deployments",
    "endpoints", "capability_claims")


def _production_state(root: Path, nonces: int = 3):
    state = str(root / "state.db")
    admin_key = secrets.token_bytes(32)
    operator_key = secrets.token_bytes(32)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        store = SQLiteStore(state)
        try:
            kernel = Kernel(store, simulated=False)
            kernel.enroll_first_admin(
                "admin-1", controller="person-admin",
                key_bytes=admin_key, single_operator=True)
            store.save_principal(
                {"id": "operator-1", "kind": "human",
                 "controller": "person-operator",
                 "roles": ["operator"], "status": "active",
                 "trust": "enrolled"}, operator_key)
            for index in range(1, nonces + 1):
                store.save_record(
                    "signed_nonces",
                    {"id": f"nonce-{index}", "v": index})
        finally:
            store.close()
    return state, admin_key, operator_key


def _sql(state: str, *statements: str) -> None:
    conn = sqlite3.connect(state)
    try:
        for statement in statements:
            conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


def _key_file(root: Path, name: str, key: bytes) -> Path:
    path = root / name
    path.write_bytes(key)
    os.chmod(path, 0o600)
    return path


def _migrate(state: str, key: Path, *extra: str):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    return subprocess.run(
        [sys.executable, "-m", "uao", "migrate",
         "--state", state, "--sign-existing", "--by", "admin-1",
         "--by-key", str(key), *extra],
        capture_output=True, text=True, env=env, timeout=120)


def _digest(state: str) -> str:
    return migration_signing_manifest(state)["signed_rows_digest"]


def _codes(state: str) -> list[str]:
    return [a["code"] for a in health_report(state)["alerts"]]


class Q01DroppedMacColumnTests(unittest.TestCase):
    def test_drop_mac_delete_one_anchor_present_refused(self):
        # Auditor dropcol_del1: anchor still says 3, present 2.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            _sql(state,
                 "ALTER TABLE signed_nonces DROP COLUMN mac",
                 "DELETE FROM signed_nonces WHERE id='nonce-1'")
            manifest = migration_signing_manifest(state)
            self.assertNotIn("signed_nonces", manifest["tables"])
            conflict = manifest.get("nonce_anchor_conflict") or {}
            self.assertEqual(conflict.get("anchored_count"), 3)
            self.assertEqual(conflict.get("present_count"), 2)
            self.assertNotIn(
                "signed_nonces", migration_signing_rows(state))
            # Isolation: the store's own eligibility gate, not
            # the read-only manifest, must classify these rows
            # as tamper in summary/health.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(state, read_only=True) as store:
                    summary = store.summary()
            self.assertNotIn(
                "signed_nonces",
                summary["unsigned_legacy_rows"]["tables"])
            self.assertIn(
                "signed_nonces",
                summary["unsigned_authority_rows"]["tables"])
            self.assertEqual(
                summary["signed_nonces_anchor_conflict"]
                ["anchored_count"], 3)
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn("unsigned_authority_tamper", _codes(state))
            self.assertIn(
                "signed_nonces_anchor_mismatch", _codes(state))
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertFalse(health_report(state)["healthy"])
            conn = sqlite3.connect(state)
            try:
                ids = [r[0] for r in conn.execute(
                    "SELECT id FROM signed_nonces ORDER BY id")]
                anchor = conn.execute(
                    "SELECT payload_json FROM kernel_config "
                    "WHERE id='signed_nonces_anchor'").fetchone()
            finally:
                conn.close()
            self.assertEqual(ids, ["nonce-2", "nonce-3"])
            self.assertEqual(json.loads(anchor[0])["count"], 3)

    def test_drop_mac_delete_one_anchor_deleted_refused(self):
        # dropcol_del1_noanchor: principals anchor + classification
        # pin still attest this state was opened by a release that
        # MAC-signed signed_nonces, so absent mac is manufactured.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            _sql(state,
                 "ALTER TABLE signed_nonces DROP COLUMN mac",
                 "DELETE FROM signed_nonces WHERE id='nonce-1'",
                 "DELETE FROM kernel_config "
                 "WHERE id='signed_nonces_anchor'")
            manifest = migration_signing_manifest(state)
            self.assertNotIn("signed_nonces", manifest["tables"])
            self.assertTrue(
                manifest["nonce_anchor_absent_with_history"])
            self.assertIn("unsigned_authority_tamper", _codes(state))
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertFalse(health_report(state)["healthy"])
            conn = sqlite3.connect(state)
            try:
                anchor = conn.execute(
                    "SELECT 1 FROM kernel_config WHERE "
                    "id='signed_nonces_anchor'").fetchone()
            finally:
                conn.close()
            self.assertIsNone(anchor)

    def test_drop_mac_delete_all_and_anchor_not_refounded(self):
        # dropcol_delall_noanchor: manifest itself said absent
        # with history and total 0, yet the anchor re-founded.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            _sql(state,
                 "ALTER TABLE signed_nonces DROP COLUMN mac",
                 "DELETE FROM signed_nonces",
                 "DELETE FROM kernel_config "
                 "WHERE id='signed_nonces_anchor'")
            manifest = migration_signing_manifest(state)
            self.assertTrue(
                manifest["nonce_anchor_absent_with_history"])
            self.assertEqual(manifest["total_rows"], 0)
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertIn("re-found",
                          refused.stdout + refused.stderr)
            self.assertFalse(health_report(state)["healthy"])
            conn = sqlite3.connect(state)
            try:
                anchor = conn.execute(
                    "SELECT 1 FROM kernel_config WHERE "
                    "id='signed_nonces_anchor'").fetchone()
            finally:
                conn.close()
            self.assertIsNone(anchor)

    def test_replay_after_dropped_mac_migration_still_refused(self):
        # Auditor replay: inbox_enable envelope refused, then the
        # nonce is deleted behind a dropped mac column; migration
        # must not make the envelope acceptable again.
        from uao.models import Identity
        from uao.vault import IdentityKeyring
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, operator_key = _production_state(root)
            ident = Identity(id="operator-1", kind="human")
            signer = IdentityKeyring()
            signer.import_key(ident, operator_key)
            envelope = signer.sign(
                signer=ident, purpose="inbox_enable",
                payload={"component": "x"})

            def verify() -> None:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    with SQLiteStore(state) as store:
                        keyring = IdentityKeyring(store=store)
                        keyring.import_key(ident, operator_key)
                        keyring.verify(
                            envelope, purpose="inbox_enable")

            verify()  # first use consumes the nonce
            with self.assertRaises(Exception):
                verify()  # replay refused
            conn = sqlite3.connect(state)
            try:
                nonce_ids = [r[0] for r in conn.execute(
                    "SELECT id FROM signed_nonces ORDER BY id")]
            finally:
                conn.close()
            consumed = [i for i in nonce_ids
                        if not i.startswith("nonce-")]
            self.assertEqual(len(consumed), 1, nonce_ids)
            _sql(state,
                 "ALTER TABLE signed_nonces DROP COLUMN mac",
                 f"DELETE FROM signed_nonces WHERE id='{consumed[0]}'",
                 "DELETE FROM kernel_config "
                 "WHERE id='signed_nonces_anchor'")
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            with self.assertRaises(Exception):
                verify()
            self.assertFalse(health_report(state)["healthy"])

    def test_store_refuses_dropped_mac_despite_consent(self):
        # Isolation: consent, at storage level, to the manifest as
        # if the remaining nonces were eligible; only the store
        # guard itself can refuse (manifest cannot mask it).
        from uao.human_signer import sign as human_sign
        from uao.models import Identity
        from uao.storage import _migration_rows_manifest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            _sql(state,
                 "ALTER TABLE signed_nonces DROP COLUMN mac",
                 "DELETE FROM signed_nonces WHERE id='nonce-1'")
            rows = [(f"nonce-{i}", json.dumps(
                {"id": f"nonce-{i}", "v": i}, sort_keys=True))
                for i in (2, 3)]
            conn = sqlite3.connect(state)
            try:
                rows = [tuple(r) for r in conn.execute(
                    "SELECT id, payload_json FROM signed_nonces "
                    "ORDER BY id")]
            finally:
                conn.close()
            manifest = _migration_rows_manifest(
                {"signed_nonces": rows})
            key = _key_file(root, "admin.key", admin_key)
            envelope = human_sign(
                "migrate_sign_existing",
                {"from_version": 4, "to_version": 4,
                 "migration": "legacy_mac_rows",
                 "signed_rows": {"signed_nonces": 2},
                 "signed_rows_digest":
                     manifest["signed_rows_digest"],
                 "expect_digest": manifest["signed_rows_digest"]},
                signer=Identity(id="admin-1", kind="human"),
                key_file=str(key), registered_alg="hmac-sha256")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(
                        state, migrate_sign_existing_by="admin-1",
                        migration_envelope=envelope,
                        migration_admin_key=admin_key)
            self.assertIn("tamper", str(caught.exception))
            self.assertFalse(health_report(state)["healthy"])

    def test_genuine_shape_zero_nonces_not_refounded(self):
        # Isolation for the zero guard: genuine legacy shape and
        # a signable credential row, but every nonce is gone
        # beside history.  Approving the empty nonce set must
        # not re-found the anchor over zero (Q-01), and nothing
        # else signs either.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                for table in LEGACY_TABLES:
                    conn.execute(
                        f"ALTER TABLE {table} DROP COLUMN mac")
                conn.execute("DELETE FROM signed_nonces")
                conn.execute(
                    "INSERT INTO credential_refs(id, payload_json) "
                    "VALUES('cred-1', ?)",
                    (json.dumps({"id": "cred-1"}),))
                conn.execute(
                    "DELETE FROM kernel_config WHERE id IN "
                    "('signed_nonces_anchor', 'principals_anchor', "
                    "'state_classification')")
                conn.commit()
            finally:
                conn.close()
            manifest = migration_signing_manifest(state)
            self.assertTrue(
                manifest["nonce_anchor_absent_with_history"])
            self.assertIn("credential_refs", manifest["tables"])
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertIn("re-found the replay anchor over zero",
                          refused.stdout + refused.stderr)
            conn = sqlite3.connect(state)
            try:
                anchor = conn.execute(
                    "SELECT 1 FROM kernel_config WHERE "
                    "id='signed_nonces_anchor'").fetchone()
                cred_mac = conn.execute(
                    "SELECT mac FROM credential_refs "
                    "WHERE id='cred-1'").fetchone()
            finally:
                conn.close()
            self.assertIsNone(anchor)
            self.assertTrue(cred_mac is None or cred_mac[0] == "")
            self.assertFalse(health_report(state)["healthy"])

    def test_dropped_mac_current_state_writes_no_marker(self):
        # A refused writable open must not pin manufactured
        # provenance in a kernel marker for a later migrate.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "INSERT INTO credential_refs"
                    "(id, payload_json, mac) VALUES('cred-1', ?, 'x')",
                    (json.dumps({"id": "cred-1"}),))
                conn.execute(
                    "ALTER TABLE credential_refs DROP COLUMN mac")
                conn.commit()
            finally:
                conn.close()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)
            conn = sqlite3.connect(state)
            try:
                marker = conn.execute(
                    "SELECT 1 FROM kernel_config WHERE "
                    "id='legacy_mac_migration_pending'").fetchone()
            finally:
                conn.close()
            self.assertIsNone(marker)
            self.assertIn("unsigned_authority_tamper", _codes(state))
            self.assertNotIn(
                "credential_refs",
                migration_signing_manifest(state)["tables"])

    def test_genuine_pre_01012_upgrade_still_migrates(self):
        # No nonce anchor, no principals anchor, no classification
        # pin, mac columns genuinely absent: the supported legacy
        # upgrade must keep working and sign exactly those rows.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                for table in LEGACY_TABLES:
                    conn.execute(
                        f"ALTER TABLE {table} DROP COLUMN mac")
                conn.execute(
                    "INSERT INTO credential_refs(id, payload_json) "
                    "VALUES('cred-1', ?)",
                    (json.dumps(
                        {"id": "cred-1", "ref": "vault://cred-1"}),))
                conn.execute(
                    "DELETE FROM kernel_config WHERE id IN "
                    "('signed_nonces_anchor', 'principals_anchor', "
                    "'state_classification')")
                conn.commit()
            finally:
                conn.close()
            self.assertNotIn(
                "foreign_schema_objects", _codes(state))
            manifest = migration_signing_manifest(state)
            self.assertEqual(
                manifest["tables"]["signed_nonces"]["count"], 3)
            key = _key_file(root, "admin.key", admin_key)
            migrated = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertEqual(migrated.returncode, 0,
                             migrated.stdout + migrated.stderr)
            report = json.loads(migrated.stdout)
            self.assertEqual(
                report["migration"]["signed_rows"],
                {"credential_refs": 1, "signed_nonces": 3})
            self.assertTrue(health_report(state)["healthy"],
                            health_report(state)["alerts"])


class AdjacentMaskedMutationIsolationTests(unittest.TestCase):
    """Killers for m223/m226/m229, masked by the Q-01 guards.

    Each case removes the new evidence/zero defences from the
    path so only the original guard can refuse.
    """

    def _no_evidence(self, state: str) -> None:
        _sql(state,
             "DELETE FROM kernel_config WHERE id IN "
             "('signed_nonces_anchor', 'principals_anchor', "
             "'state_classification')")

    def test_anchor_absent_signed_nonces_not_refounded(self):
        # m223: signed nonces remain, anchor+evidence deleted,
        # nothing unsigned/tampered; only the not-provenanced
        # guard refuses re-founding over the present set.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            self._no_evidence(state)
            manifest = migration_signing_manifest(state)
            self.assertTrue(
                manifest["nonce_anchor_absent_with_history"])
            self.assertEqual(manifest["total_rows"], 0)
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertIn("re-found",
                          refused.stdout + refused.stderr)
            conn = sqlite3.connect(state)
            try:
                anchor = conn.execute(
                    "SELECT 1 FROM kernel_config WHERE "
                    "id='signed_nonces_anchor'").fetchone()
            finally:
                conn.close()
            self.assertIsNone(anchor)

    def test_store_fallback_blocked_beside_absent_anchor(self):
        # m226: no evidence, anchor absent with history, planted
        # empty-MAC credential row; store summary must classify
        # it tamper, never legacy-eligible by fallback.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin, _op = _production_state(root)
            self._no_evidence(state)
            conn = sqlite3.connect(state)
            try:
                conn.execute("DELETE FROM signed_nonces")
                conn.execute(
                    "INSERT INTO credential_refs"
                    "(id, payload_json, mac) VALUES('cred-evil', ?, '')",
                    (json.dumps({"id": "cred-evil"}),))
                conn.commit()
            finally:
                conn.close()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(state, read_only=True) as store:
                    summary = store.summary()
            self.assertNotIn(
                "credential_refs",
                summary["unsigned_legacy_rows"]["tables"])
            self.assertIn(
                "credential_refs",
                summary["unsigned_authority_rows"]["tables"])

    def test_manifest_fallback_blocked_beside_absent_anchor(self):
        # m229: same shape through the read-only manifest.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin, _op = _production_state(root)
            self._no_evidence(state)
            conn = sqlite3.connect(state)
            try:
                conn.execute("DELETE FROM signed_nonces")
                conn.execute(
                    "INSERT INTO credential_refs"
                    "(id, payload_json, mac) VALUES('cred-evil', ?, '')",
                    (json.dumps({"id": "cred-evil"}),))
                conn.commit()
            finally:
                conn.close()
            manifest = migration_signing_manifest(state)
            self.assertTrue(
                manifest["nonce_anchor_absent_with_history"])
            self.assertNotIn("credential_refs", manifest["tables"])


class Q02SchemaStructureTests(unittest.TestCase):
    def _assert_foreign(self, state: str) -> None:
        health = health_report(state)
        self.assertFalse(health["healthy"], health["alerts"])
        self.assertIn("foreign_schema_objects", _codes(state))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with self.assertRaises(StorageError):
                SQLiteStore(state)
        with self.assertRaises(StorageError):
            migration_signing_manifest(state)

    def test_signed_nonces_rebuilt_without_primary_key(self):
        # Auditor Q-02 verbatim shape: CREATE TABLE AS loses PK.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.executescript(
                    "CREATE TABLE t AS SELECT * FROM signed_nonces;"
                    "DROP TABLE signed_nonces;"
                    "CREATE TABLE signed_nonces AS SELECT * FROM t;"
                    "DROP TABLE t;")
                conn.commit()
            finally:
                conn.close()
            self._assert_foreign(state)

    def test_rebuilt_table_structure_variants_refused(self):
        variants = {
            # PK removed, columns/types otherwise identical.
            "principals_no_pk": (
                "ALTER TABLE principals RENAME TO principals_old;"
                "CREATE TABLE principals (id TEXT, "
                "payload_json TEXT NOT NULL, "
                "wrapped_key_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '');"
                "INSERT INTO principals SELECT * FROM principals_old;"
                "DROP TABLE principals_old;"),
            # UNIQUE constraint removed (idempotency key).
            "attempts_no_unique": (
                "ALTER TABLE attempts RENAME TO attempts_old;"
                "CREATE TABLE attempts (id TEXT PRIMARY KEY, "
                "scoped_idempotency_key TEXT NOT NULL, "
                "action_digest TEXT NOT NULL, status TEXT NOT NULL, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '');"
                "INSERT INTO attempts SELECT * FROM attempts_old;"
                "DROP TABLE attempts_old;"
                "CREATE INDEX idx_attempts_status "
                "ON attempts(status);"),
            # Extra column appended.
            "credential_refs_extra_column": (
                "ALTER TABLE credential_refs "
                "ADD COLUMN extra TEXT;"),
            # mac made nullable / default dropped.
            "signed_nonces_mac_nullable": (
                "ALTER TABLE signed_nonces "
                "RENAME TO signed_nonces_old;"
                "CREATE TABLE signed_nonces (id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL, mac TEXT);"
                "INSERT INTO signed_nonces "
                "SELECT * FROM signed_nonces_old;"
                "DROP TABLE signed_nonces_old;"),
            # Column type changed.
            "grants_payload_blob": (
                "ALTER TABLE grants RENAME TO grants_old;"
                "CREATE TABLE grants (id TEXT PRIMARY KEY, "
                "payload_json BLOB NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '');"
                "INSERT INTO grants SELECT * FROM grants_old;"
                "DROP TABLE grants_old;"),
            # Expected index dropped.
            "index_dropped": "DROP INDEX idx_attempts_status;",
            # CHECK constraint _SCHEMA never creates.
            "check_constraint": (
                "ALTER TABLE credential_refs RENAME TO cr_old;"
                "CREATE TABLE credential_refs (id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '', CHECK(id<>'x'));"
                "INSERT INTO credential_refs SELECT * FROM cr_old;"
                "DROP TABLE cr_old;"),
            # PK collation changed (id comparison semantics).
            "collate_pk": (
                "ALTER TABLE credential_refs RENAME TO cr_old;"
                "CREATE TABLE credential_refs ("
                "id TEXT PRIMARY KEY COLLATE NOCASE, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '');"
                "INSERT INTO credential_refs SELECT * FROM cr_old;"
                "DROP TABLE cr_old;"),
            "without_rowid": (
                "ALTER TABLE credential_refs RENAME TO cr_old;"
                "CREATE TABLE credential_refs (id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL, "
                "mac TEXT NOT NULL DEFAULT '') WITHOUT ROWID;"
                "INSERT INTO credential_refs SELECT * FROM cr_old;"
                "DROP TABLE cr_old;"),
            # Extra UNIQUE constraint (autoindex) added.
            "extra_unique": (
                "ALTER TABLE credential_refs RENAME TO cr_old;"
                "CREATE TABLE credential_refs (id TEXT PRIMARY KEY, "
                "payload_json TEXT NOT NULL UNIQUE, "
                "mac TEXT NOT NULL DEFAULT '');"
                "INSERT INTO credential_refs SELECT * FROM cr_old;"
                "DROP TABLE cr_old;"),
            # Expected index rebuilt over other columns.
            "index_rebuilt_wrong_columns": (
                "DROP INDEX idx_attempts_status;"
                "CREATE INDEX idx_attempts_status "
                "ON attempts(action_digest);"),
        }
        for name, script in variants.items():
            with self.subTest(variant=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    state, _admin, _op = _production_state(root)
                    conn = sqlite3.connect(state)
                    try:
                        conn.executescript(script)
                        conn.commit()
                    finally:
                        conn.close()
                    self._assert_foreign(state)


if __name__ == "__main__":
    unittest.main()
