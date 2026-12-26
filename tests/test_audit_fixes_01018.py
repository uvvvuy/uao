"""Acceptance tests for the audit of 0.10.17 (T-01/T-02, LOWs).

T-01 (MEDIUM): a duplicate ``schema_version`` metadata row bypassed
the table-structure comparison entirely -- the foreign-schema check
took the LAST row (legacy v1-v3 => names only) while initialise
took the FIRST (v4 => current), so a ``signed_nonces`` table
rebuilt without its primary key was accepted with green health and
duplicate nonce inserts succeeded.

T-02 (MEDIUM): six auditor mutations outside the developer list
survived every related test -- API signature time window (X2),
in-memory nonce replay check (X3), honest nonce-error
classification in storage (X4), HTTP path traversal refusal (X5,
whose dedicated test passed for the wrong reason via a real
network request), chunked response size cap (X8), and metadata
table structure (X9).  Each now has a test that asserts the
refusal *reason* and needs no external network, plus a mutation.

LOWs: README non-technical path and goal-review example did not
run from scratch, KERNEL_ABI lagged kernel.lock, and the read-only
``vault list`` created a vault file on a missing path.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.cli import main as cli_main
from uao.errors import IdentityError, IsolationError, StorageError
from uao.isolation import NetworkPolicy, SafeHttpClient
from uao.kernel import Kernel
from uao.models import Identity
from uao.ops import health_report
from uao.service import ApiIdentity, ServiceConfig, UaoService, sign_request
from uao.storage import SQLiteStore, migration_signing_manifest
from uao.vault import IdentityKeyring

ROOT = Path(__file__).resolve().parents[1]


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


def _rebuild(state: str, table: str, columns: str,
             copy: str) -> None:
    conn = sqlite3.connect(state)
    try:
        conn.executescript(
            f"ALTER TABLE {table} RENAME TO {table}_old;"
            f"CREATE TABLE {table} ({columns});"
            f"INSERT INTO {table} ({copy}) "
            f"SELECT {copy} FROM {table}_old;"
            f"DROP TABLE {table}_old;")
        conn.commit()
    finally:
        conn.close()


def _drop_nonce_pk(state: str) -> None:
    _rebuild(
        state, "signed_nonces",
        "id TEXT, payload_json TEXT NOT NULL, "
        "mac TEXT NOT NULL DEFAULT ''",
        "id, payload_json, mac")


def _duplicate_schema_version(state: str, extra: str) -> None:
    _rebuild(state, "metadata", "key TEXT, value TEXT", "key, value")
    conn = sqlite3.connect(state)
    try:
        conn.execute(
            "INSERT INTO metadata(key, value) "
            "VALUES('schema_version', ?)", (extra,))
        conn.commit()
    finally:
        conn.close()


class T01DuplicateSchemaVersionTests(unittest.TestCase):
    def test_duplicate_schema_version_refused(self):
        # Auditor shape plus neighbours: any second schema_version
        # row (legacy label, same label, future label) is tamper,
        # whatever order the rows sit in, and must not switch off
        # the structure comparison for other tables.
        for extra in ("3", "1", "4", "99"):
            with self.subTest(extra=extra):
                with tempfile.TemporaryDirectory() as tmp:
                    state = _production_state(Path(tmp))
                    self.assertTrue(health_report(state)["healthy"])
                    _drop_nonce_pk(state)
                    _duplicate_schema_version(state, extra)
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

    def test_duplicate_legacy_first_row_refused(self):
        # Isolation for m246: legacy label FIRST, current second.
        # Taking either row as the version (first => legacy
        # names-only exemption, last => current) must not pass;
        # only the duplicate check names this foreign, because
        # the legacy exemption would skip structure comparison.
        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            _drop_nonce_pk(state)
            _rebuild(state, "metadata", "key TEXT, value TEXT",
                     "key, value")
            conn = sqlite3.connect(state)
            try:
                conn.execute(
                    "UPDATE metadata SET value='3' "
                    "WHERE key='schema_version'")
                conn.execute(
                    "INSERT INTO metadata(key, value) "
                    "VALUES('schema_version', '4')")
                conn.commit()
            finally:
                conn.close()
            self.assertIn("foreign_schema_objects", _codes(state))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)

    def test_duplicate_schema_version_alone_refused(self):
        # Even with every other table intact, two schema_version
        # rows are ambiguous authority: refused, not first/last.
        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            _duplicate_schema_version(state, "4")
            self.assertFalse(health_report(state)["healthy"])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)

    def test_metadata_without_pk_refused(self):
        # X9 isolation: metadata rebuilt without its primary key
        # (single schema_version row, everything else intact) is
        # named by the structure comparison itself.
        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            _rebuild(state, "metadata", "key TEXT, value TEXT",
                     "key, value")
            health = health_report(state)
            self.assertFalse(health["healthy"], health["alerts"])
            self.assertIn("foreign_schema_objects", _codes(state))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError) as caught:
                    SQLiteStore(state)
            self.assertIn("table_structure:metadata",
                          str(caught.exception))


class T02AuditorMutationTests(unittest.TestCase):
    def test_api_signature_time_window_refused(self):
        # X2: a correctly signed request an hour old (and one an
        # hour in the future) is refused by name; a fresh one is
        # accepted, so the window itself is what refuses.
        key = secrets.token_bytes(32)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = ServiceConfig(
            state_path=str(Path(tmp.name) / "state.db"),
            identities={"operator-1": ApiIdentity(
                "operator-1", key, frozenset({"operator"}))},
            host="127.0.0.1", port=8765)
        service = UaoService.__new__(UaoService)
        service.config = config
        service._bound_port = 8765
        service._lock = threading.RLock()
        service._rate = {}
        service._nonces = {}
        service._global_nonce_alarm_threshold = 100000
        service._nonce_alarm_active = False
        service.requests_total = 0

        def headers_at(ts: int, nonce: str) -> dict[str, str]:
            stamp = str(ts)
            return {
                "X-UAO-Identity": "operator-1",
                "X-UAO-Timestamp": stamp,
                "X-UAO-Nonce": nonce,
                "X-UAO-Signature": sign_request(
                    key, method="GET", path="/api/status",
                    timestamp=stamp, nonce=nonce, body=b"",
                    audience="127.0.0.1:8765"),
                "X-UAO-Audience": "127.0.0.1:8765",
                "Host": "127.0.0.1:8765",
            }

        now = int(time.time())
        fresh = service.authenticate(
            method="GET", path="/api/status",
            headers=headers_at(now, "nonce-fresh-1"), body=b"")
        self.assertEqual(fresh.id, "operator-1")
        for label, ts in (("old", now - 3600),
                          ("future", now + 3600)):
            with self.subTest(label=label):
                with self.assertRaises(Exception) as caught:
                    service.authenticate(
                        method="GET", path="/api/status",
                        headers=headers_at(ts, f"nonce-{label}-1"),
                        body=b"")
                self.assertIn("timestamp outside window",
                              str(caught.exception))

    def test_inmemory_nonce_replay_refused(self):
        # X3: a store-less keyring still consumes each nonce once.
        ident = Identity(id="operator-1", kind="human")
        keyring = IdentityKeyring()
        keyring.import_key(ident, secrets.token_bytes(32))
        envelope = keyring.sign(
            signer=ident, purpose="inbox_enable",
            payload={"component": "x"})
        self.assertEqual(
            keyring.verify(envelope, purpose="inbox_enable"),
            {"component": "x"})
        with self.assertRaises(IdentityError) as caught:
            keyring.verify(envelope, purpose="inbox_enable")
        self.assertIn("replay detected", str(caught.exception))

    def test_storage_integrity_error_not_named_duplicate(self):
        # X4: through the real store, a non-uniqueness integrity
        # failure is a storage fault; only a duplicate id is
        # "already exists".
        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                store = SQLiteStore(state)
                try:
                    with self.assertRaises(StorageError) as dup:
                        store.insert_record(
                            "signed_nonces",
                            {"id": "nonce-1", "v": 2})
                    self.assertIn("already exists",
                                  str(dup.exception))
                    # Plant a CHECK after open (structure check
                    # already ran); the insert must be named an
                    # integrity fault, never a duplicate/replay.
                    conn = sqlite3.connect(state)
                    try:
                        conn.executescript(
                            "ALTER TABLE signed_nonces RENAME TO "
                            "signed_nonces_old;"
                            "CREATE TABLE signed_nonces ("
                            "id TEXT PRIMARY KEY, "
                            "payload_json TEXT NOT NULL, "
                            "mac TEXT NOT NULL DEFAULT '', "
                            "CHECK (id <> 'bad-nonce'));"
                            "INSERT INTO signed_nonces "
                            "(id, payload_json, mac) SELECT id, "
                            "payload_json, mac FROM "
                            "signed_nonces_old;"
                            "DROP TABLE signed_nonces_old;")
                        conn.commit()
                    finally:
                        conn.close()
                    with self.assertRaises(StorageError) as fault:
                        store.insert_record(
                            "signed_nonces",
                            {"id": "bad-nonce", "v": 3})
                    self.assertIn("insert failed (integrity)",
                                  str(fault.exception))
                    self.assertNotIn("already exists",
                                     str(fault.exception))
                finally:
                    store.close()

    def test_http_path_traversal_refused_by_name_no_network(self):
        # X5: traversal is refused before any connection, by
        # name, against a local origin that must see nothing.
        seen: list[bytes] = []
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        server.settimeout(0.3)
        port = server.getsockname()[1]

        def accept_loop() -> None:
            try:
                while True:
                    conn, _ = server.accept()
                    seen.append(conn.recv(4096))
                    conn.close()
            except OSError:
                return

        thread = threading.Thread(target=accept_loop, daemon=True)
        thread.start()
        try:
            client = SafeHttpClient(NetworkPolicy(
                allowed_origins=frozenset(
                    {f"http://127.0.0.1:{port}"}),
                allow_private=True,
                allowed_path_prefixes=("/tasks",)))
            for path in ("/tasks/../admin",
                         "/tasks/%2e%2e/admin",
                         "/tasks/%252e%252e/admin",
                         "/tasks/./admin"):
                with self.subTest(path=path):
                    with self.assertRaises(IsolationError) as caught:
                        client.request_json(
                            "GET",
                            f"http://127.0.0.1:{port}{path}")
                    self.assertIn("path traversal refused",
                                  str(caught.exception))
            time.sleep(0.4)
            self.assertEqual(seen, [])
        finally:
            server.close()

    def test_chunked_response_cap_refused(self):
        # X8: a chunked body over the cap is refused by name;
        # the same server under the cap succeeds, so the cap is
        # what refuses.  Raw socket: no external network.
        def serve_once(body: bytes) -> int:
            server = socket.socket()
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port = server.getsockname()[1]

            def handle() -> None:
                conn, _ = server.accept()
                try:
                    conn.recv(65536)
                    head = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Connection: close\r\n\r\n")
                    chunk = (
                        f"{len(body):x}\r\n".encode()
                        + body + b"\r\n0\r\n\r\n")
                    conn.sendall(head + chunk)
                except OSError:
                    pass
                finally:
                    conn.close()
                    server.close()

            threading.Thread(target=handle, daemon=True).start()
            return port

        big = json.dumps({"blob": "x" * 3000}).encode()
        port = serve_once(big)
        client = SafeHttpClient(NetworkPolicy(
            allowed_origins=frozenset({f"http://127.0.0.1:{port}"}),
            allow_private=True, max_response_bytes=1000))
        with self.assertRaises(IsolationError) as caught:
            client.request_json(
                "GET", f"http://127.0.0.1:{port}/x")
        self.assertIn("exceeded cap", str(caught.exception))

        small = json.dumps({"ok": True}).encode()
        port = serve_once(small)
        client = SafeHttpClient(NetworkPolicy(
            allowed_origins=frozenset({f"http://127.0.0.1:{port}"}),
            allow_private=True, max_response_bytes=1000))
        status, payload, _ = client.request_json(
            "GET", f"http://127.0.0.1:{port}/x")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True})


class LowFixTests(unittest.TestCase):
    def test_kernel_abi_file_matches_lock(self):
        lock = json.loads(
            (ROOT / "src/uao/kernel/kernel.lock").read_text(
                encoding="utf-8"))
        abi_file = (ROOT / "src/uao/kernel/KERNEL_ABI").read_text(
            encoding="utf-8").strip()
        self.assertEqual(abi_file, str(lock["abi"]))

    def test_vault_list_missing_path_creates_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "new.json"
            os.environ["UAO_TEST_VAULT_PW"] = (
                "vault-password-123456")
            try:
                rc = cli_main([
                    "vault", "list", "--vault", str(vault),
                    "--password-env", "UAO_TEST_VAULT_PW"])
                self.assertNotEqual(rc, 0)
            finally:
                del os.environ["UAO_TEST_VAULT_PW"]
            self.assertFalse(vault.exists())

    def test_readme_non_technical_path_names_init(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        section = readme.split(
            "### خطة تشغيل حقيقية لغير التقني", 1)[1]
        section = section.split("\n## ", 1)[0]
        # The documented path must create the owner before it
        # tells the reader to serve: init + enroll precede
        # run-local.sh in the steps.
        self.assertIn("uao init", section)
        self.assertIn("principal enroll", section)
        self.assertLess(section.index("uao init"),
                        section.index("run-local.sh"))

    def test_readme_goal_review_names_prerequisite(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for line in readme.splitlines():
            if "goal-review" in line and "--state" in line:
                self.assertNotIn("/tmp/uao-state.db", line)
        self.assertIn("goal-review", readme)


if __name__ == "__main__":
    unittest.main()
