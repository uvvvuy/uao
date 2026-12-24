"""Acceptance tests for the adversarial audit of 0.10.13 (P-01).

The signed migration laundered tampered authority rows: a DB
writer blanked a principal row's MAC after editing its roles,
the system directed the admin to ``migrate --sign-existing``,
and the command signed the row in the same invocation that
named only its id.  The same path re-founded the nonce anchor
over zero rows after every signed_nonce was deleted.  These
tests replay the auditor's scenarios and the adjacent doors:
planted rows in legacy tables of a current state, mixed
legacy+tamper, schema downgrade, and missing/wrong
--expect-digest.  Mutations m221+ guard each new check.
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


def _production_state(root: Path) -> tuple[str, bytes, bytes]:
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
            store.save_record("signed_nonces", {"id": "nonce-1", "v": 1})
        finally:
            store.close()
    return state, admin_key, operator_key


def _strip_to_pre_01012(state: str) -> None:
    conn = sqlite3.connect(state)
    try:
        for table in ("signed_nonces", "credential_refs",
                      "capability_health", "webhook_events",
                      "ops_events", "providers", "deployments",
                      "endpoints", "capability_claims"):
            columns = [r[1] for r in conn.execute(
                f"PRAGMA table_info({table})")]
            if "mac" in columns:
                conn.execute(f"ALTER TABLE {table} DROP COLUMN mac")
        conn.execute(
            "INSERT INTO credential_refs(id, payload_json) "
            "VALUES('cred-1', ?)",
            (json.dumps({"id": "cred-1", "ref": "vault://cred-1"}),))
        conn.execute(
            "DELETE FROM kernel_config "
            "WHERE id='signed_nonces_anchor'")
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


class P01TamperedAuthorityRowTests(unittest.TestCase):
    def test_role_escalation_blanked_mac_never_migrates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            # Auditor P-01: DB writer only.
            conn = sqlite3.connect(state)
            try:
                payload = json.loads(conn.execute(
                    "SELECT payload_json FROM principals "
                    "WHERE id='operator-1'").fetchone()[0])
                payload["roles"] = ["admin", "approver",
                                    "operator", "owner"]
                conn.execute(
                    "UPDATE principals SET payload_json=?, mac='' "
                    "WHERE id='operator-1'",
                    (json.dumps(payload, sort_keys=True),))
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            codes = [a["code"] for a in health["alerts"]]
            self.assertIn("unsigned_authority_tamper", codes)
            self.assertNotIn("unsigned_legacy_rows", codes)
            # The tampered row is not in the signable manifest.
            manifest = migration_signing_manifest(state)
            self.assertNotIn("principals", manifest["tables"])
            self.assertEqual(migration_signing_rows(state), {})
            key = _key_file(root, "admin.key", admin_key)
            # Even with the exact digest of the (empty) signable
            # set, migration refuses and signs nothing.
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertIn("tamper",
                          refused.stdout + refused.stderr)
            health = health_report(state)
            self.assertFalse(health["healthy"])
            conn = sqlite3.connect(state)
            try:
                mac = conn.execute(
                    "SELECT mac FROM principals "
                    "WHERE id='operator-1'").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(mac, "")

    def test_every_historically_signed_table_refused(self):
        # Adjacent doors: grants/approvals/kernel_config/
        # identities/authority_artifacts blanked the same way.
        for table in ("grants", "approvals", "kernel_config",
                      "identities", "authority_artifacts",
                      "actor_bindings", "context_packs"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                state, admin_key, _op = _production_state(root)
                conn = sqlite3.connect(state)
                try:
                    if table == "approvals":
                        conn.execute(
                            "INSERT INTO approvals(id, status, "
                            "action_digest, payload_json, mac) "
                            "VALUES('planted-1', 'approved', 'x', "
                            "?, '')",
                            (json.dumps({"id": "planted-1"}),))
                    else:
                        conn.execute(
                            f"INSERT INTO {table}"
                            "(id, payload_json, mac) "
                            "VALUES('planted-1', ?, '')",
                            (json.dumps({"id": "planted-1"}),))
                    conn.commit()
                finally:
                    conn.close()
                manifest = migration_signing_manifest(state)
                self.assertNotIn(table, manifest["tables"], table)
                key = _key_file(root, "admin.key", admin_key)
                refused = _migrate(
                    state, key, "--expect-digest", _digest(state))
                self.assertNotEqual(
                    refused.returncode, 0,
                    table + refused.stdout + refused.stderr)
                self.assertFalse(health_report(state)["healthy"],
                                 table)


class P01NonceDeletionTests(unittest.TestCase):
    def test_deleted_nonces_anchor_not_refounded_over_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute("DELETE FROM signed_nonces")
                conn.execute(
                    "DELETE FROM kernel_config "
                    "WHERE id='signed_nonces_anchor'")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "signed_nonces_anchor_absent",
                [a["code"] for a in health["alerts"]])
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
            # Still red; the anchor was not re-established.
            self.assertFalse(health_report(state)["healthy"])
            conn = sqlite3.connect(state)
            try:
                anchor = conn.execute(
                    "SELECT 1 FROM kernel_config WHERE "
                    "id='signed_nonces_anchor'").fetchone()
            finally:
                conn.close()
            self.assertIsNone(anchor)


class P01ProvenanceTests(unittest.TestCase):
    def test_planted_legacy_table_row_in_current_state_refused(self):
        # credential_refs was unsigned pre-0.10.12, but a row
        # planted into a current state (signed rows + anchor
        # present) has no legacy provenance.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "INSERT INTO credential_refs"
                    "(id, payload_json, mac) VALUES('cred-evil', ?, '')",
                    (json.dumps({"id": "cred-evil"}),))
                conn.commit()
            finally:
                conn.close()
            manifest = migration_signing_manifest(state)
            self.assertNotIn("credential_refs", manifest["tables"])
            health = health_report(state)
            self.assertIn(
                "unsigned_authority_tamper",
                [a["code"] for a in health["alerts"]])
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertFalse(health_report(state)["healthy"])

    def test_mixed_legacy_and_tamper_signs_nothing(self):
        # Genuine legacy rows plus one tampered authority row:
        # the whole migration refuses; legacy rows stay unsigned.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            _strip_to_pre_01012(state)
            conn = sqlite3.connect(state)
            try:
                payload = json.loads(conn.execute(
                    "SELECT payload_json FROM principals "
                    "WHERE id='operator-1'").fetchone()[0])
                payload["roles"] = ["admin", "owner"]
                conn.execute(
                    "UPDATE principals SET payload_json=?, mac='' "
                    "WHERE id='operator-1'",
                    (json.dumps(payload, sort_keys=True),))
                conn.commit()
            finally:
                conn.close()
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            # Isolate the tamper refusal itself: the partial-set
            # defence after signing must not mask its removal.
            self.assertIn("tamper evidence",
                          refused.stdout + refused.stderr)
            health = health_report(state)
            self.assertFalse(health["healthy"])
            codes = [a["code"] for a in health["alerts"]]
            self.assertIn("unsigned_authority_tamper", codes)
            self.assertIn("unsigned_legacy_rows", codes)

    def test_schema_downgrade_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "UPDATE metadata SET value='3' "
                    "WHERE key='schema_version'")
                conn.execute("PRAGMA user_version = 3")
                # Isolate the signed-principals guard: no anchor
                # row left for the second downgrade check.
                conn.execute(
                    "DELETE FROM kernel_config "
                    "WHERE id='signed_nonces_anchor'")
                conn.commit()
            finally:
                conn.close()
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertIn("downgrade",
                          refused.stdout + refused.stderr)


class P01ExpectDigestTests(unittest.TestCase):
    def test_inspection_shows_content_and_signs_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            _strip_to_pre_01012(state)
            key = _key_file(root, "admin.key", admin_key)
            inspect = _migrate(state, key)
            self.assertNotEqual(inspect.returncode, 0)
            # Full row content, not just ids, plus the digest
            # the admin must pass back explicitly.
            self.assertIn("vault://cred-1", inspect.stderr)
            self.assertIn("signs nothing without explicit",
                          inspect.stdout + inspect.stderr)
            self.assertIn(_digest(state), inspect.stderr)
            self.assertFalse(health_report(state)["healthy"])
            # Wrong digest signs nothing either.
            wrong = _migrate(
                state, key, "--expect-digest", "sha256:" + "0" * 64)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertFalse(health_report(state)["healthy"])
            # Exact digest after inspection migrates the legacy
            # rows and only those.
            migrated = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertEqual(migrated.returncode, 0,
                             migrated.stdout + migrated.stderr)
            report = json.loads(migrated.stdout)
            self.assertEqual(
                report["migration"]["signed_rows"],
                {"credential_refs": 1, "signed_nonces": 1})
            self.assertTrue(health_report(state)["healthy"],
                            health_report(state)["alerts"])

    def test_envelope_without_expect_digest_refused(self):
        # Storage-level: a signed envelope that does not carry
        # the admin's explicit digest signs nothing, even when
        # its signed_rows_digest matches.
        from uao.human_signer import sign as human_sign
        from uao.models import Identity
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            _strip_to_pre_01012(state)
            manifest = migration_signing_manifest(state)
            key = _key_file(root, "admin.key", admin_key)
            envelope = human_sign(
                "migrate_sign_existing",
                {"from_version": 4, "to_version": 4,
                 "migration": "legacy_mac_rows",
                 "signed_rows": {
                     table: info["count"] for table, info
                     in manifest["tables"].items()},
                 "signed_rows_digest":
                     manifest["signed_rows_digest"]},
                signer=Identity(id="admin-1", kind="human"),
                key_file=str(key), registered_alg="hmac-sha256")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(
                        state, migrate_sign_existing_by="admin-1",
                        migration_envelope=envelope,
                        migration_admin_key=admin_key)
            self.assertIn("expect-digest", str(caught.exception))


if __name__ == "__main__":
    unittest.main()


class AdjacentForeignSchemaTests(unittest.TestCase):
    """Planted trigger/view must never fire inside migration."""

    def test_trigger_deleting_nonce_refused_before_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            _strip_to_pre_01012(state)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "INSERT INTO signed_nonces(id, payload_json) "
                    "VALUES('nonce-2', ?)",
                    (json.dumps({"id": "nonce-2", "v": 2}),))
                conn.execute(
                    "CREATE TRIGGER evil AFTER UPDATE ON "
                    "credential_refs BEGIN DELETE FROM "
                    "signed_nonces WHERE id='nonce-1'; END")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "foreign_schema_objects",
                [a["code"] for a in health["alerts"]])
            with self.assertRaises(StorageError):
                migration_signing_manifest(state)
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(state, key)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("foreign",
                          refused.stdout + refused.stderr)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)
            conn = sqlite3.connect(state)
            try:
                ids = [r[0] for r in conn.execute(
                    "SELECT id FROM signed_nonces ORDER BY id")]
            finally:
                conn.close()
            self.assertEqual(ids, ["nonce-1", "nonce-2"])

    def test_view_shadowing_table_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "ALTER TABLE credential_refs "
                    "RENAME TO credential_refs_hidden")
                conn.execute(
                    "CREATE VIEW credential_refs AS SELECT id, "
                    "payload_json, mac FROM credential_refs_hidden")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "foreign_schema_objects",
                [a["code"] for a in health["alerts"]])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)


class AdjacentNonceRefoundTests(unittest.TestCase):
    """Deleting nonces+anchor plus a planted row flips nothing."""

    def _deleted_nonces(self, state, plant_sql, plant_params=()):
        conn = sqlite3.connect(state)
        try:
            conn.execute("DELETE FROM signed_nonces")
            conn.execute(
                "DELETE FROM credential_refs")
            conn.execute(
                "DELETE FROM kernel_config "
                "WHERE id='signed_nonces_anchor'")
            conn.execute(plant_sql, plant_params)
            conn.commit()
        finally:
            conn.close()

    def test_planted_cred_row_does_not_refound_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            self._deleted_nonces(
                state,
                "INSERT INTO credential_refs"
                "(id, payload_json, mac) VALUES('cred-evil', ?, '')",
                (json.dumps({"id": "cred-evil"}),))
            manifest = migration_signing_manifest(state)
            self.assertNotIn("credential_refs", manifest["tables"])
            self.assertTrue(
                manifest["nonce_anchor_absent_with_history"])
            health = health_report(state)
            self.assertFalse(health["healthy"])
            codes = [a["code"] for a in health["alerts"]]
            self.assertIn("signed_nonces_anchor_absent", codes)
            self.assertIn("unsigned_authority_tamper", codes)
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

    def test_planted_nonce_row_does_not_refound_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            self._deleted_nonces(
                state,
                "INSERT INTO signed_nonces"
                "(id, payload_json, mac) VALUES('nonce-evil', ?, '')",
                (json.dumps({"id": "nonce-evil"}),))
            manifest = migration_signing_manifest(state)
            self.assertNotIn("signed_nonces", manifest["tables"])
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertFalse(health_report(state)["healthy"])


class AdjacentMarkerRecoveryTests(unittest.TestCase):
    """Refused writable open must not brick CLI migration."""

    def _drop_cred_mac(self, state):
        conn = sqlite3.connect(state)
        try:
            conn.execute(
                "INSERT INTO credential_refs"
                "(id, payload_json, mac) VALUES('cred-1', ?, 'x')",
                (json.dumps({"id": "cred-1",
                             "ref": "vault://cred-1"}),))
            conn.execute(
                "ALTER TABLE credential_refs DROP COLUMN mac")
            conn.commit()
        finally:
            conn.close()

    def test_marker_after_refused_open_cli_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            self._drop_cred_mac(state)
            preview_digest = _digest(state)
            # One refused writable open (kernel start) writes the
            # provenance marker and re-adds the MAC column.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)
            # The inspection manifest still names the same rows
            # with the same digest.
            self.assertEqual(_digest(state), preview_digest)
            manifest = migration_signing_manifest(state)
            self.assertIn("credential_refs", manifest["tables"])
            key = _key_file(root, "admin.key", admin_key)
            migrated = _migrate(
                state, key, "--expect-digest", preview_digest)
            self.assertEqual(migrated.returncode, 0,
                             migrated.stdout + migrated.stderr)
            self.assertTrue(health_report(state)["healthy"],
                            health_report(state)["alerts"])

    def test_row_planted_after_marker_borrows_no_eligibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            self._drop_cred_mac(state)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "INSERT INTO credential_refs"
                    "(id, payload_json, mac) "
                    "VALUES('cred-evil', ?, '')",
                    (json.dumps({"id": "cred-evil"}),))
                conn.commit()
            finally:
                conn.close()
            manifest = migration_signing_manifest(state)
            self.assertNotIn("credential_refs", manifest["tables"])
            health = health_report(state)
            self.assertIn(
                "unsigned_authority_tamper",
                [a["code"] for a in health["alerts"]])
            key = _key_file(root, "admin.key", admin_key)
            refused = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)


class AdjacentPrincipalsAnchorTests(unittest.TestCase):
    def test_deleted_operator_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "DELETE FROM principals WHERE id='operator-1'")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "principals_anchor_mismatch",
                [a["code"] for a in health["alerts"]])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)

    def test_deleted_all_principals_and_anchor_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute("DELETE FROM principals")
                conn.execute(
                    "DELETE FROM kernel_config "
                    "WHERE id='principals_anchor'")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "principals_anchor_absent",
                [a["code"] for a in health["alerts"]])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)

    def test_renamed_principals_empty_table_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "ALTER TABLE principals "
                    "RENAME TO principals_hidden")
                conn.execute(
                    "CREATE TABLE principals ("
                    "id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, "
                    "wrapped_key_json TEXT NOT NULL, "
                    "mac TEXT NOT NULL DEFAULT '')")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            codes = [a["code"] for a in health["alerts"]]
            self.assertIn("foreign_schema_objects", codes)
            self.assertIn("principals_anchor_mismatch", codes)

    def test_anchor_absent_established_only_by_consent(self):
        # Pre-anchor state: anchor row gone, principals intact.
        # Writable open refuses; migration inspection names the
        # candidate ids and explicit digest consent establishes.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "DELETE FROM kernel_config "
                    "WHERE id='principals_anchor'")
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "principals_anchor_absent",
                [a["code"] for a in health["alerts"]])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(state)
            # Isolate the principals-anchor refusal itself: a
            # generic unsigned-rows refusal must not mask it.
            self.assertIn("principals anchor is absent",
                          str(caught.exception))
            manifest = migration_signing_manifest(state)
            self.assertTrue(
                manifest["principals_anchor_absent_with_history"])
            self.assertEqual(
                manifest["principals_anchor_candidate"]["ids"],
                ["admin-1", "operator-1"])
            key = _key_file(root, "admin.key", admin_key)
            inspect = _migrate(state, key)
            self.assertNotEqual(inspect.returncode, 0)
            self.assertIn("admin-1", inspect.stderr)
            migrated = _migrate(
                state, key, "--expect-digest", _digest(state))
            self.assertEqual(migrated.returncode, 0,
                             migrated.stdout + migrated.stderr)
            report = json.loads(migrated.stdout)
            self.assertTrue(
                report["migration"]
                ["principals_anchor_established"])
            self.assertTrue(health_report(state)["healthy"],
                            health_report(state)["alerts"])


def _consent_envelope(key: Path, manifest: dict):
    """Admin consent envelope binding exactly ``manifest``."""
    from uao.human_signer import sign as human_sign
    from uao.models import Identity
    return human_sign(
        "migrate_sign_existing",
        {"from_version": 4, "to_version": 4,
         "migration": "legacy_mac_rows",
         "signed_rows": {
             table: info["count"] for table, info
             in manifest["tables"].items()},
         "signed_rows_digest": manifest["signed_rows_digest"],
         "expect_digest": manifest["signed_rows_digest"]},
        signer=Identity(id="admin-1", kind="human"),
        key_file=str(key), registered_alg="hmac-sha256")


class AdjacentIsolationTests(unittest.TestCase):
    """Isolation: store guards the read-only manifest cannot mask.

    The CLI path computes the manifest read-only, so a widened
    store-side eligibility guard can hide behind a digest
    mismatch.  These tests consent, at storage level, to the
    manifest *as if* the planted row were eligible; only the
    store guard itself can then refuse.  Mutations m226 (legacy
    fallback widened) and m233 (store marker digest ignored)
    are killed here and nowhere else.
    """

    def test_store_fallback_refuses_planted_row_despite_consent(self):
        from uao.storage import _migration_rows_manifest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            payload = json.dumps({"id": "cred-evil"})
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "INSERT INTO credential_refs"
                    "(id, payload_json, mac) "
                    "VALUES('cred-evil', ?, '')", (payload,))
                conn.commit()
            finally:
                conn.close()
            manifest = _migration_rows_manifest(
                {"credential_refs": [("cred-evil", payload)]})
            key = _key_file(root, "admin.key", admin_key)
            envelope = _consent_envelope(key, manifest)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(
                        state, migrate_sign_existing_by="admin-1",
                        migration_envelope=envelope,
                        migration_admin_key=admin_key)
            self.assertIn("tamper", str(caught.exception))
            self.assertFalse(health_report(state)["healthy"])

    def test_store_marker_digest_refuses_row_planted_after(self):
        from uao.storage import _migration_rows_manifest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key, _op = _production_state(root)
            cred_payload = json.dumps(
                {"id": "cred-1", "ref": "vault://cred-1"})
            evil_payload = json.dumps({"id": "cred-evil"})
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "INSERT INTO credential_refs"
                    "(id, payload_json, mac) VALUES('cred-1', ?, 'x')",
                    (cred_payload,))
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
                conn.execute(
                    "INSERT INTO credential_refs"
                    "(id, payload_json, mac) "
                    "VALUES('cred-evil', ?, '')", (evil_payload,))
                conn.commit()
            finally:
                conn.close()
            manifest = _migration_rows_manifest(
                {"credential_refs": [("cred-1", cred_payload),
                                     ("cred-evil", evil_payload)]})
            key = _key_file(root, "admin.key", admin_key)
            envelope = _consent_envelope(key, manifest)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(
                        state, migrate_sign_existing_by="admin-1",
                        migration_envelope=envelope,
                        migration_admin_key=admin_key)
            self.assertIn("tamper", str(caught.exception))
            self.assertFalse(health_report(state)["healthy"])


class AdjacentPrincipalsAnchorRegressionTests(unittest.TestCase):
    def test_established_content_without_principals_reopens(self):
        # Audit history with no principals and no classification
        # pin is established simulated content, not a deleted
        # principals anchor: writable reopen must not demand
        # migration consent for an anchor that never existed.
        from uao.security import AuditLog
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.db")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(state) as store:
                    AuditLog(store).append(
                        "more", actor="a", subject="s", payload={})
                with SQLiteStore(state) as store:
                    self.assertFalse(
                        store.summary()
                        ["principals_anchor_absent_with_history"])
