"""Acceptance tests for the adversarial audit of 0.10.12.

Each class names the finding it guards (N-01..N-09, plus the
auditor's surviving independent mutations X1/X5).  Mutations for
the new/changed security checks are registered in
tests/mutations.json with these tests as killers.
"""

from __future__ import annotations

import ast
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.canonical import human_phrase_key
from uao.chaos import latency_summary
from uao.cluster import ClusterCoordinator
from uao.errors import StorageError, ValidationError
from uao.isolation import IsolationError, resolve_host_checked
from uao.kernel import Kernel
from uao.ops import health_report
from uao.security import AuditLog
from uao.service import (
    ApiIdentity,
    ServiceConfig,
    UaoService,
    make_server,
    signed_headers,
)
from uao.human_signer import sign as human_sign
from uao.kernel.ed25519_verify import parse_ssh_public_key
from uao.models import Identity
from uao.storage import SQLiteStore, migration_signing_manifest

KEY = b"Xk9Qw8Er7Ty6Ui5Op4As3DfGhJkLzXcVbN"
ROOT = Path(__file__).resolve().parents[1]


def _production_state(root: Path) -> tuple[str, bytes]:
    state = str(root / "state.db")
    admin_key = secrets.token_bytes(32)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        store = SQLiteStore(state)
        try:
            kernel = Kernel(store, simulated=False)
            kernel.enroll_first_admin(
                "vooo", controller="person-vooo",
                key_bytes=admin_key, single_operator=True)
            store.save_record("signed_nonces", {"id": "nonce-1", "v": 1})
        finally:
            store.close()
    return state, admin_key


def _strip_to_pre_01012(state: str) -> None:
    """Rebuild the auditor's 0.10.11 state shape on a fresh state."""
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
            (json.dumps({"id": "cred-1"}),))
        # Genuine pre-0.10.12 shape: no nonce anchor, no
        # classification pin (0.10.12+), no principals anchor
        # (0.10.14+); leaving them would be current-era evidence
        # contradicting legacy provenance (Q-01).
        conn.execute(
            "DELETE FROM kernel_config WHERE id IN "
            "('signed_nonces_anchor', 'principals_anchor', "
            "'state_classification')")
        conn.commit()
    finally:
        conn.close()


class N01AudienceTests(unittest.TestCase):
    def _service(self, root: Path, port: int, **kw) -> UaoService:
        return UaoService(ServiceConfig(
            state_path=str(root / f"s{port}.db"),
            identities={"op-1": ApiIdentity(
                "op-1", KEY, frozenset({"operator"}))},
            host="127.0.0.1", port=port, **kw))

    def test_cross_service_replay_refused_every_host_variant(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service_b = self._service(root, 18766)
            # Signed for A; replayed on B with Host=A, Host=B, and
            # no Host at all: the server-configured/derived
            # audience refuses all three (auditor N-01 / X6).
            for mutate in (
                    lambda h: h.update(Host="127.0.0.1:18765"),
                    lambda h: h.update(Host="127.0.0.1:18766"),
                    lambda h: h.pop("Host")):
                headers = signed_headers(
                    "op-1", KEY, method="GET",
                    path="/api/capabilities",
                    audience="127.0.0.1:18765")
                mutate(headers)
                with self.assertRaises(Exception) as caught:
                    service_b.authenticate(
                        method="GET", path="/api/capabilities",
                        headers=headers, body=b"")
                self.assertIn("audience mismatch",
                              str(caught.exception))
            # Honest B signature passes; missing Host alone refuses.
            headers = signed_headers(
                "op-1", KEY, method="GET", path="/api/capabilities",
                audience="127.0.0.1:18766")
            identity = service_b.authenticate(
                method="GET", path="/api/capabilities",
                headers=headers, body=b"")
            self.assertEqual(identity.id, "op-1")
            headers = signed_headers(
                "op-1", KEY, method="GET", path="/api/capabilities",
                audience="127.0.0.1:18766")
            del headers["Host"]
            with self.assertRaises(Exception) as caught:
                service_b.authenticate(
                    method="GET", path="/api/capabilities",
                    headers=headers, body=b"")
            self.assertIn("host required", str(caught.exception))
            # Loopback alias of the same service is the same
            # audience; a sibling port is not.
            headers = signed_headers(
                "op-1", KEY, method="GET", path="/api/capabilities",
                audience="localhost:18766")
            self.assertEqual(
                service_b.authenticate(
                    method="GET", path="/api/capabilities",
                    headers=headers, body=b"").id, "op-1")

    def test_loopback_v6_sibling_replay_refused(self):
        # Evening attack LOW: v4 and v6 loopback services on
        # the same port derived the same audience set, so a
        # signature for 127.0.0.1 replayed onto [::1].
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service_v6 = UaoService(ServiceConfig(
                state_path=str(root / "v6.db"),
                identities={"op-1": ApiIdentity(
                    "op-1", KEY, frozenset({"operator"}))},
                host="::1", port=18765))
            self.assertEqual(service_v6.expected_audiences(),
                             frozenset({"[::1]:18765"}))
            for audience in ("127.0.0.1:18765",
                             "localhost:18765"):
                headers = signed_headers(
                    "op-1", KEY, method="GET",
                    path="/api/capabilities", audience=audience)
                with self.assertRaises(Exception) as caught:
                    service_v6.authenticate(
                        method="GET", path="/api/capabilities",
                        headers=headers, body=b"")
                self.assertIn("audience mismatch",
                              str(caught.exception))
            headers = signed_headers(
                "op-1", KEY, method="GET",
                path="/api/capabilities",
                audience="[::1]:18765")
            self.assertEqual(
                service_v6.authenticate(
                    method="GET", path="/api/capabilities",
                    headers=headers, body=b"").id, "op-1")

    def test_configured_audience_and_ephemeral_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Behind a proxy: only the configured public audience.
            proxied = self._service(
                root, 18767, audiences=("api.example.com:443",))
            headers = signed_headers(
                "op-1", KEY, method="GET", path="/api/capabilities",
                audience="api.example.com:443")
            headers["Host"] = "api.example.com"
            self.assertEqual(
                proxied.authenticate(
                    method="GET", path="/api/capabilities",
                    headers=headers, body=b"").id, "op-1")
            headers = signed_headers(
                "op-1", KEY, method="GET", path="/api/capabilities",
                audience="127.0.0.1:18767")
            with self.assertRaises(Exception):
                proxied.authenticate(
                    method="GET", path="/api/capabilities",
                    headers=headers, body=b"")
            # Port-less or malformed audiences are config errors.
            for bad in ("api.example.com", "https://api.example.com:443",
                        "api.example.com:0", "api.example.com:99999",
                        # Adjacent: wildcard/unspecified and
                        # non-canonical numeric audiences.
                        "*:8765", "0.0.0.0:8765", "[::]:8765",
                        "127.000.0.1:8765", "0x7f000001:8765",
                        "2130706433:8765", "host_name:8765",
                        "-bad-.example:8765"):
                with self.assertRaises(ValidationError):
                    self._service(root, 18768, audiences=(bad,))
            # Ephemeral bind: derived audience uses the bound port.
            ephemeral = self._service(root, 0)
            server = make_server(ephemeral)
            try:
                bound = server.server_address[1]
                headers = signed_headers(
                    "op-1", KEY, method="GET",
                    path="/api/capabilities",
                    audience=f"127.0.0.1:{bound}")
                self.assertEqual(
                    ephemeral.authenticate(
                        method="GET", path="/api/capabilities",
                        headers=headers, body=b"").id, "op-1")
                headers = signed_headers(
                    "op-1", KEY, method="GET",
                    path="/api/capabilities",
                    audience=f"127.0.0.1:{bound + 1}")
                with self.assertRaises(Exception):
                    ephemeral.authenticate(
                        method="GET", path="/api/capabilities",
                        headers=headers, body=b"")
            finally:
                server.server_close()


class N02MigrationTests(unittest.TestCase):
    def test_pre_01012_state_migrates_with_signed_consent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key = _production_state(root)
            _strip_to_pre_01012(state)
            # Health names it; writable open refuses and names the
            # supported migration instead of bricking silently.
            health = health_report(state)
            self.assertFalse(health["healthy"])
            # Blind-consent fix: health names exactly the rows
            # migration would sign, before any consent.
            unsigned_alerts = [
                a for a in health["alerts"]
                if a["code"] == "unsigned_legacy_rows"]
            self.assertEqual(len(unsigned_alerts), 1, health)
            self.assertIn("cred-1", unsigned_alerts[0]["message_ar"])
            self.assertIn("nonce-1", unsigned_alerts[0]["message_ar"])
            manifest = migration_signing_manifest(state)
            self.assertIn(manifest["signed_rows_digest"],
                          unsigned_alerts[0]["message_ar"])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(state)
            self.assertIn("migrate --sign-existing",
                          str(caught.exception))
            key_file = root / "admin.key"
            key_file.write_bytes(admin_key)
            os.chmod(key_file, 0o600)
            env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
            # Wrong admin key signs nothing.
            wrong = root / "wrong.key"
            wrong.write_bytes(secrets.token_bytes(32))
            os.chmod(wrong, 0o600)
            refused = subprocess.run(
                [sys.executable, "-m", "uao", "migrate",
                 "--state", state, "--sign-existing", "--by", "vooo",
                 "--by-key", str(wrong),
                 "--expect-digest", manifest["signed_rows_digest"]],
                capture_output=True, text=True, env=env, timeout=120)
            self.assertNotEqual(refused.returncode, 0)
            migrated = subprocess.run(
                [sys.executable, "-m", "uao", "migrate",
                 "--state", state, "--sign-existing", "--by", "vooo",
                 "--by-key", str(key_file),
                 "--expect-digest", manifest["signed_rows_digest"]],
                capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(migrated.returncode, 0, migrated.stderr)
            report = json.loads(migrated.stdout)
            self.assertEqual(report["from_version"], 4)
            self.assertEqual(
                report["migration"]["signed_rows"],
                {"credential_refs": 1, "signed_nonces": 1})
            self.assertEqual(
                report["migration"]["signed_row_ids"],
                {"credential_refs": [["cred-1"]],
                 "signed_nonces": [["nonce-1"]]})
            self.assertEqual(
                report["migration"]["signed_rows_digest"],
                manifest["signed_rows_digest"])
            self.assertIn("cred-1", migrated.stderr)
            # Rows preserved (never deleted), health green, kernel
            # state opens writable again.
            health = health_report(state)
            self.assertTrue(health["healthy"], health["alerts"])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(state) as store:
                    self.assertEqual(
                        store.load_records("signed_nonces"),
                        [{"id": "nonce-1", "v": 1}])
                    summary = store.summary()
            self.assertTrue(summary["signed_nonces_anchor_present"])


class MigrationSshsigTests(unittest.TestCase):
    """Evening attack HIGH + blind-consent LOW on 0.10.13."""

    def _ssh_keypair(self, root: Path, name: str) -> Path:
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen absent (declared skip)")
        key = root / name
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "",
             "-f", str(key)], check=True, capture_output=True)
        return key

    def _cli_migrate(self, state: str, key: Path):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        return subprocess.run(
            [sys.executable, "-m", "uao", "migrate",
             "--state", state, "--sign-existing", "--by", "vooo",
             "--by-key", str(key), "--expect-digest",
             migration_signing_manifest(state)["signed_rows_digest"]],
            capture_output=True, text=True, env=env, timeout=120)

    def test_db_writer_cannot_swap_owner_key_and_launder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin_key = _production_state(root)
            attacker = self._ssh_keypair(root, "attacker")
            attacker_pub = parse_ssh_public_key(
                Path(str(attacker) + ".pub").read_text(
                    encoding="utf-8")).hex()
            _strip_to_pre_01012(state)
            # DB writer only: swap the owner's registered key to
            # the attacker's (MAC now stale) and plant a nonce.
            conn = sqlite3.connect(state)
            try:
                payload = json.loads(conn.execute(
                    "SELECT payload_json FROM principals "
                    "WHERE id='vooo'").fetchone()[0])
                payload["key_alg"] = "ed25519-sshsig"
                payload["public_key"] = attacker_pub
                conn.execute(
                    "UPDATE principals SET payload_json=? "
                    "WHERE id='vooo'",
                    (json.dumps(payload, sort_keys=True),))
                conn.execute(
                    "INSERT INTO signed_nonces(id, payload_json) "
                    "VALUES('nonce-planted', ?)",
                    (json.dumps({"id": "nonce-planted"}),))
                conn.commit()
            finally:
                conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "nonce-planted",
                json.dumps(health["alerts"], ensure_ascii=False))
            refused = self._cli_migrate(state, attacker)
            self.assertNotEqual(refused.returncode, 0,
                                refused.stdout + refused.stderr)
            self.assertIn("MAC", refused.stdout + refused.stderr)
            # Nothing was laundered: health stays red and the
            # planted row is still unsigned/named.
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "nonce-planted",
                json.dumps(health["alerts"], ensure_ascii=False))

    def test_legit_ed25519_admin_migrates_named_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key = _production_state(root)
            owner = self._ssh_keypair(root, "owner")
            owner_pub = parse_ssh_public_key(
                Path(str(owner) + ".pub").read_text(
                    encoding="utf-8")).hex()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                store = SQLiteStore(state)
                try:
                    record = dict(store.load_principals()[0][0])
                    record["key_alg"] = "ed25519-sshsig"
                    record["public_key"] = owner_pub
                    store.save_principal(record, admin_key)
                finally:
                    store.close()
            _strip_to_pre_01012(state)
            migrated = self._cli_migrate(state, owner)
            self.assertEqual(migrated.returncode, 0,
                             migrated.stdout + migrated.stderr)
            report = json.loads(migrated.stdout)
            self.assertEqual(
                report["migration"]["signed_row_ids"],
                {"credential_refs": [["cred-1"]],
                 "signed_nonces": [["nonce-1"]]})
            self.assertTrue(health_report(state)["healthy"])

    def test_revoked_or_non_admin_signer_refused(self):
        # Valid MAC row, valid SSHSIG: role/status still gate
        # consent exactly as on the HMAC path.
        for mutate in (
                lambda r: r.update(status="revoked"),
                lambda r: r.update(roles=["approver"])):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                state, admin_key = _production_state(root)
                owner = self._ssh_keypair(root, "owner")
                owner_pub = parse_ssh_public_key(
                    Path(str(owner) + ".pub").read_text(
                        encoding="utf-8")).hex()
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    store = SQLiteStore(state)
                    try:
                        record = dict(store.load_principals()[0][0])
                        record["key_alg"] = "ed25519-sshsig"
                        record["public_key"] = owner_pub
                        mutate(record)
                        store.save_principal(record, admin_key)
                    finally:
                        store.close()
                _strip_to_pre_01012(state)
                refused = self._cli_migrate(state, owner)
                self.assertNotEqual(
                    refused.returncode, 0,
                    refused.stdout + refused.stderr)
                self.assertIn(
                    "active registered admin/owner",
                    refused.stdout + refused.stderr)

    def test_consent_digest_binds_exact_row_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, admin_key = _production_state(root)
            _strip_to_pre_01012(state)
            manifest = migration_signing_manifest(state)
            key_file = root / "admin.key"
            key_file.write_bytes(admin_key)
            os.chmod(key_file, 0o600)
            # A row planted after consent changes the set.
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "INSERT INTO credential_refs(id, payload_json) "
                    "VALUES('cred-planted', ?)",
                    (json.dumps({"id": "cred-planted"}),))
                conn.commit()
            finally:
                conn.close()
            # Isolation (P-01): expect_digest carries the NEW
            # set's digest, so only the signed_rows_digest /
            # counts binding (m216) can refuse this envelope;
            # the expect-digest check alone cannot mask it.
            planted = migration_signing_manifest(state)
            envelope = human_sign(
                "migrate_sign_existing",
                {"from_version": 4, "to_version": 4,
                 "migration": "legacy_mac_rows",
                 "signed_rows": {
                     table: info["count"] for table, info
                     in manifest["tables"].items()},
                 "signed_rows_digest":
                     manifest["signed_rows_digest"],
                 "expect_digest": planted["signed_rows_digest"]},
                signer=Identity(id="vooo", kind="human"),
                key_file=str(key_file),
                registered_alg="hmac-sha256")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(
                        state, migrate_sign_existing_by="vooo",
                        migration_envelope=envelope,
                        migration_admin_key=admin_key)
            self.assertIn("signed_rows_digest",
                          str(caught.exception))


class N03SsrfTests(unittest.TestCase):
    def test_siit_and_site_local_refused_public_still_allowed(self):
        for host in ("::ffff:0:7f00:1", "::ffff:0:a9fe:a9fe",
                     "::ffff:0:808:808", "fec0::1", "feff::1",
                     "64:ff9b::7f00:1", "::ffff:127.0.0.1"):
            with self.assertRaises(IsolationError, msg=host):
                resolve_host_checked(host, 80, allow_private=False)
        # Adjacent sweep: special-purpose ranges is_global
        # calls global (multicast/ORCHID/SRv6/documentation and
        # v4 anycast/protocol assignments) are refused too.
        for host in ("ff02::1", "2001:20::1", "5f00::1",
                     "3fff::1", "192.31.196.1", "192.52.193.1",
                     "192.175.48.1", "192.88.99.1", "2001:3::1"):
            with self.assertRaises(IsolationError, msg=host):
                resolve_host_checked(host, 80, allow_private=False)
        for host in ("2606:4700:4700::1111", "2001:4860:4860::8888"):
            self.assertEqual(
                resolve_host_checked(host, 80, allow_private=False),
                [host])


class N04PhraseKeyTests(unittest.TestCase):
    PHRASES = (
        b"Vooo-UAO-Kernel-Key-2026-01",
        b"acme-corp-production-key-2026",
        b"correct-horse-battery-staple",
        b"service-key-for-node-one-01",
        b"MyCompanyApiKeyForProd2026",
        b"riyadh-office-api-token-01",
    )

    def test_human_phrase_keys_refused_service_and_cluster(self):
        for key in self.PHRASES:
            self.assertTrue(human_phrase_key(key), key)
            with self.assertRaises(ValidationError, msg=key):
                ApiIdentity("op-1", key, frozenset({"operator"}))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValidationError):
                ClusterCoordinator(
                    Path(tmp) / "c.db",
                    operator_key=b"acme-corp-production-key-2026")
        # Generated keys still pass both doors.
        ApiIdentity("op-1", KEY, frozenset({"operator"}))
        self.assertFalse(human_phrase_key(KEY))

    def test_one_feature_evasions_still_phrases(self):
        # Adjacent-door attack: each evasion adds one feature
        # that exempted the whole phrase under conjunctive rules.
        evasions = (
            b"acme-corp-production-key-20261223",
            b"a-acme-corp-production-key-2026",
            b"acme-corp-prd-key-2026-prod",
            b"acme-corp-strengths-key-2026",
            b"my-api-key-for-prod-use-2026",
            b"correcthorsebattery-staple2026",
            b"productionkernelkey2026!!x",
            b"acme-c0rp-producti0n-key-2026",
            "مفتاح-الانتاج-الرئيسي-للشركة-2026".encode(),
            b"acme-corp-production-key-2026-01-02-03",
        )
        for key in evasions:
            self.assertTrue(human_phrase_key(key), key)
            with self.assertRaises(ValidationError, msg=key):
                ApiIdentity("op-1", key, frozenset({"operator"}))

    def test_evening_attack_phrase_forms_refused(self):
        # 10/40 adjacent forms were accepted as identity keys:
        # case and separator choice exempted the same phrase.
        forms = (
            b"CORRECT-HORSE-BATTERY-STAPLE",
            b"correct_horse_battery_staple",
            b"correct_horse_battery_staple_2026",
            b"CORRECTHORSEBATTERYSTAPLE2026x",
            b"CoRrEcThOrSeBaTtErYsTaPlE2026",
            b"c0rr3ct-h0rs3-b4tt3ry-st4pl3",
            b"correct1horse2battery3staple",
            b"crrct-hrs-bttry-stpl-krnl-2026",
            b"prd-srv-api-key-prod-eu-2026-x",
            b"correct-horse-x7k9q2w8e5r4t6y1",
        )
        for key in forms:
            self.assertTrue(human_phrase_key(key), key)
            with self.assertRaises(ValidationError, msg=key):
                ApiIdentity("op-1", key, frozenset({"operator"}))
        ApiIdentity("op-1", KEY, frozenset({"operator"}))


class N05AnchorAbsentTests(unittest.TestCase):
    def test_deleting_nonces_and_anchor_is_critical(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin_key = _production_state(root)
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
            # A writable open must not launder the deletion by
            # re-establishing an empty anchor.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)

    def test_nonce_substitution_same_count_detected_x5(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin_key = _production_state(root)
            # Substitute the id and re-sign the row MAC (kernel
            # key holder), so only the anchor ids_digest can catch
            # the same-count substitution (X5 isolation).
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                store = SQLiteStore(state)
                try:
                    payload = store._execute_one(
                        "SELECT payload_json FROM signed_nonces "
                        "WHERE id='nonce-1'")[0]
                    row = {"id": "nonce-forged",
                           "payload_json": payload}
                    with store.transaction():
                        store._execute(
                            "UPDATE signed_nonces SET id=?, mac=? "
                            "WHERE id='nonce-1'",
                            ("nonce-forged",
                             store._mac("signed_nonces", row)))
                finally:
                    store.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "signed_nonces_anchor_mismatch",
                [a["code"] for a in health["alerts"]])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(state)
            self.assertIn("anchor mismatch", str(caught.exception))


class X1ClassificationTests(unittest.TestCase):
    def test_enrolled_human_beats_simulated_markers_and_no_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, _admin_key = _production_state(root)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                store = SQLiteStore(state)
                try:
                    AuditLog(store).append(
                        "grant.issued_simulated", actor="vooo",
                        subject="grant-x", payload={})
                finally:
                    store.close()
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "DELETE FROM kernel_config "
                    "WHERE id='state_classification'")
                conn.commit()
            finally:
                conn.close()
            with SQLiteStore(state, read_only=True) as store:
                info = store.state_classification()
                self.assertEqual(info["classification"],
                                 "non_simulated")
                self.assertIsNone(info["pinned"])
                with self.assertRaises(StorageError):
                    store.assert_simulated_open_allowed()


class N06SilentExceptionTests(unittest.TestCase):
    def test_every_silent_handler_is_justified(self):
        offenders = []
        for path in sorted((ROOT / "src").rglob("*.py")):
            lines = path.read_text(encoding="utf-8").splitlines()
            tree = ast.parse("\n".join(lines))
            for node in ast.walk(tree):
                if not isinstance(node, ast.ExceptHandler):
                    continue
                if len(node.body) != 1 or not isinstance(
                        node.body[0], (ast.Pass, ast.Continue)):
                    continue
                window = "\n".join(
                    lines[node.lineno - 1:node.body[0].lineno])
                if "silent-ok:" not in window:
                    offenders.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual(offenders, [])


class N07ChaosP99Tests(unittest.TestCase):
    def test_small_sample_p99_labelled(self):
        summary = latency_summary([float(i) for i in range(9)])
        self.assertEqual(summary["count"], 9)
        self.assertEqual(summary["p99"], summary["max"])
        self.assertIn("9 عينة", summary["p99_note_ar"])
        self.assertIn("max", summary["p99_note_ar"])
        big = latency_summary([float(i) for i in range(240)])
        self.assertIn("240 عينة", big["p99_note_ar"])


if __name__ == "__main__":
    unittest.main()
