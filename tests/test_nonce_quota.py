"""P6 partial: M4 per-identity nonce quota + M3 default audit anchor.

M4: a viewer identity that fills its own live-nonce quota is rejected
(429) alone; an operator identity keeps authenticating.  The global
live count is an alarm threshold only, never a rejection.

M3: a writable store maintains a default signed anchor next to the
state file; deleting the audit tail and reopening writable is refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

from uao.errors import StorageError
from uao.security import AuditLog
from uao.service import (
    GLOBAL_NONCE_ALARM_THRESHOLD,
    SIGNATURE_WINDOW_SECONDS,
    ApiIdentity,
    ServiceConfig,
    UaoService,
    _ApiError,
    max_live_nonces_per_identity,
    signed_headers,
)
from uao.storage import SQLiteStore


def key_for(identity_id: str) -> bytes:
    # Digest-derived: embedding the id verbatim put weak words
    # (company.example-ops -> "example") into the fixture key,
    # which the normalised weak-key check rightly refuses.
    digest = hashlib.sha256(identity_id.encode()).hexdigest()[:24]
    return f"fixture-{digest}-Zx9Qw8Er7Ty6".encode()


def make_service(tmp: str, rate: int = 2) -> UaoService:
    identities = {
        "viewer-1": ApiIdentity("viewer-1", key_for("viewer-1"),
                                frozenset({"viewer"})),
        "operator-1": ApiIdentity("operator-1", key_for("operator-1"),
                                  frozenset({"operator"})),
    }
    return UaoService(ServiceConfig(
        state_path=str(Path(tmp) / "state.db"),
        identities=identities,
        rate_per_minute=rate,
    ))


def authenticate(service: UaoService, identity_id: str) -> ApiIdentity:
    headers = signed_headers(
        identity_id, key_for(identity_id),
        method="GET", path="/api/capabilities",
        audience="127.0.0.1:8765",
    )
    return service.authenticate(
        method="GET", path="/api/capabilities", headers=headers, body=b"",
    )


class NonceQuotaFormulaTests(unittest.TestCase):
    def test_quota_derived_from_rate_and_window(self):
        # rate * (2 * window / 60); default window 300s => rate * 10.
        self.assertEqual(max_live_nonces_per_identity(240), 2400)
        self.assertEqual(max_live_nonces_per_identity(2), 20)
        self.assertEqual(
            max_live_nonces_per_identity(60, SIGNATURE_WINDOW_SECONDS), 600
        )
        self.assertGreaterEqual(max_live_nonces_per_identity(1), 1)

    def test_global_threshold_is_alarm_sized_not_old_cap(self):
        self.assertGreater(GLOBAL_NONCE_ALARM_THRESHOLD, 10_000)


class NonceQuotaIsolationTests(unittest.TestCase):
    def test_viewer_fills_own_quota_operator_unaffected(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = make_service(tmp, rate=2)
            quota = service.nonce_quota_per_identity
            self.assertEqual(quota, 20)
            # Simulate minutes passing for the rate window while the
            # consumed nonces (TTL = 2x signature window) stay live:
            # the viewer accumulates a full quota of live nonces.
            for _ in range(quota):
                service._rate.pop("viewer-1", None)
                authenticate(service, "viewer-1")
            service._rate.pop("viewer-1", None)
            with self.assertRaises(_ApiError) as caught:
                authenticate(service, "viewer-1")
            self.assertEqual(caught.exception.status, 429)
            self.assertIn("nonce quota", caught.exception.message)
            # The operator identity is completely unaffected.
            identity = authenticate(service, "operator-1")
            self.assertEqual(identity.id, "operator-1")
            # And the quota is durable: a fresh instance over the same
            # state still rejects the viewer, still admits operator.
            restarted = make_service(tmp, rate=2)
            with self.assertRaises(_ApiError) as caught:
                authenticate(restarted, "viewer-1")
            self.assertEqual(caught.exception.status, 429)
            self.assertEqual(
                authenticate(restarted, "operator-1").id, "operator-1"
            )

    def test_global_alarm_never_rejects(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = make_service(tmp, rate=240)
            # Shrink the alarm threshold so the test crosses it; the
            # request must still succeed, with a warning logged.
            service._global_nonce_alarm_threshold = 1
            authenticate(service, "viewer-1")
            with self.assertLogs("uao.service", level="WARNING") as logs:
                identity = authenticate(service, "operator-1")
            self.assertEqual(identity.id, "operator-1")
            self.assertTrue(any("alarm" in line for line in logs.output))

    def test_colon_identity_cannot_pollute_another_quota(self):
        # Identity "a" minting nonce "b:xyz..." must not count against
        # identity "a:b" (length-prefixed nonce keys).
        with tempfile.TemporaryDirectory() as tmp:
            identities = {
                "a": ApiIdentity("a", key_for("a"), frozenset({"viewer"})),
                "a:b": ApiIdentity("a:b", key_for("a:b"),
                                   frozenset({"operator"})),
            }
            service = UaoService(ServiceConfig(
                state_path=str(Path(tmp) / "state.db"),
                identities=identities, rate_per_minute=2,
            ))
            from uao.service import sign_request
            import time as _time
            for index in range(service.nonce_quota_per_identity):
                service._rate.pop("a", None)
                nonce = f"b:crafted-{index:04d}"
                timestamp = str(int(_time.time()))
                headers = {
                    "X-UAO-Identity": "a",
                    "X-UAO-Timestamp": timestamp,
                    "X-UAO-Nonce": nonce,
                    "X-UAO-Signature": sign_request(
                        key_for("a"), method="GET", path="/api/capabilities",
                        timestamp=timestamp, nonce=nonce, body=b"",
                        content_type="application/json",
                        audience="127.0.0.1:8765",
                    ),
                    "X-UAO-Audience": "127.0.0.1:8765",
                    "Host": "127.0.0.1:8765",
                    "Content-Type": "application/json",
                }
                service.authenticate(
                    method="GET", path="/api/capabilities",
                    headers=headers, body=b"",
                )
            identity = authenticate(service, "a:b")
            self.assertEqual(identity.id, "a:b")


class DefaultAnchorTests(unittest.TestCase):
    def make_db(self, path: Path, events: int = 3) -> Path:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with SQLiteStore(path) as store:
                log = AuditLog(store)
                for index in range(events):
                    log.append("test", actor="a", subject="s",
                               payload={"i": index})
        return path

    def test_default_anchor_created_with_0600_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            self.make_db(state, events=3)
            anchors = Path(str(state) + ".anchors")
            key = Path(str(state) + ".anchor.key")
            self.assertTrue(anchors.is_dir())
            self.assertEqual(stat.S_IMODE(anchors.stat().st_mode), 0o700)
            self.assertTrue(key.is_file())
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
            files = list(anchors.glob("*.anchor.json"))
            self.assertEqual(len(files), 1)
            self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
            anchor = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertEqual(anchor["audit"]["event_count"], 3)
            self.assertRegex(
                anchor["audit"]["head_digest"], r"^sha256:[0-9a-f]{64}$"
            )
            # Reopen + grow: legitimate growth preserves the prefix.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(state) as store:
                    self.assertTrue(store.anchor_info["enabled"])
                    self.assertEqual(
                        store.anchor_info["anchored_event_count"], 3
                    )
                    AuditLog(store).append(
                        "more", actor="a", subject="s", payload={}
                    )
            anchor = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertEqual(anchor["audit"]["event_count"], 4)

    def test_deleted_audit_tail_refuses_writable_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            self.make_db(state, events=5)
            # Attacker with DB-only access truncates the tail; the
            # remaining chain is internally consistent.
            conn = sqlite3.connect(str(state))
            conn.execute("DELETE FROM audit_events WHERE sequence > 3")
            conn.commit()
            conn.close()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                # Read-only inspection still works (diagnosis path),
                # but status tells the truth about the anchor (R16):
                # the truncated chain is not reported valid.
                with SQLiteStore(state, read_only=True) as store:
                    self.assertEqual(store.summary()["audit_events"], 3)
                    self.assertFalse(store.summary()["audit_chain_valid"])
                    self.assertTrue(store.summary()["anchor_mismatch"])
                # ...but a writable open refuses.
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(state)
            self.assertIn("anchor", str(caught.exception))

    def test_replaced_head_refuses_writable_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            self.make_db(state, events=2)
            other = Path(tmp) / "other.db"
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(other) as store:
                    log = AuditLog(store)
                    for index in range(2):
                        log.append("other", actor="x", subject="s",
                                   payload={"i": index})
            # Same event count, different history: prefix mismatch.
            state.write_bytes(other.read_bytes())
            for suffix in ("-wal", "-shm"):
                Path(str(state) + suffix).unlink(missing_ok=True)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)

    def test_anchor_refreshes_every_n_events_before_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            anchor_file = (
                Path(str(state) + ".anchors") / "state.db.anchor.json"
            )
            with mock.patch.dict(
                os.environ, {"UAO_ANCHOR_EVERY_N_EVENTS": "5"}
            ):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    store = SQLiteStore(state)
                    try:
                        log = AuditLog(store)
                        for index in range(5):
                            log.append("t", actor="a", subject="s",
                                       payload={"i": index})
                        # Refreshed at N=5 while still open (crash window
                        # is bounded by N, not by close).
                        anchor = json.loads(
                            anchor_file.read_text(encoding="utf-8")
                        )
                        self.assertEqual(anchor["audit"]["event_count"], 5)
                    finally:
                        store.close()

    def test_env_anchor_dir_is_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            anchor_dir = Path(tmp) / "elsewhere"
            with mock.patch.dict(
                os.environ, {"UAO_ANCHOR_DIR": str(anchor_dir)}
            ):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    with SQLiteStore(state) as store:
                        AuditLog(store).append(
                            "t", actor="a", subject="s", payload={}
                        )
                        self.assertEqual(
                            store.anchor_info["directory"], str(anchor_dir)
                        )
            self.assertTrue(
                (anchor_dir / "state.db.anchor.json").is_file()
            )
            self.assertFalse(Path(str(state) + ".anchors").exists())


if __name__ == "__main__":
    unittest.main()
