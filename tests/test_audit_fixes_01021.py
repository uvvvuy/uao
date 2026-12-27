"""Acceptance tests for audit round 4 on 0.10.20 (X-01/X-02)
plus the still-open round-3 W items.

X-01 (MEDIUM): the anchor compared metadata column names only
and never saw sqlite_master, so it signed six schema-tamper
shapes the kernel refuses, and verify stayed ok=True after
trigger/index/view planting.  The anchor now reuses the
kernel foreign-schema check and pins schema definitions.
X-02 (LOW): A11 generated column, A7 user_version greater,
A6 '4 ' -- behaviour tests, not text checks.
W-01/W-02: response-cap branches and header cap guarded in
both directions; strict chunk/CL/status forms.
"""

from __future__ import annotations

import json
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

from uao.audit_anchor import AnchorError, create_anchor, verify_anchor
from uao.errors import IsolationError
from uao.isolation import NetworkPolicy, SafeHttpClient
from uao.kernel import Kernel
from uao.storage import SQLiteStore


def _make_state(tmp: str) -> str:
    state = str(Path(tmp) / "state.db")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        store = SQLiteStore(state)
        try:
            kernel = Kernel(store, simulated=False)
            kernel.enroll_first_admin(
                "admin-1", controller="person-admin",
                key_bytes=secrets.token_bytes(32),
                single_operator=True)
        finally:
            store.close()
    return state


def _sql(state: str, script: str) -> None:
    conn = sqlite3.connect(state)
    try:
        conn.executescript(script)
        conn.commit()
    finally:
        conn.close()


REBUILD = (
    "ALTER TABLE metadata RENAME TO metadata_old;"
    "CREATE TABLE metadata {decl};"
    "INSERT INTO metadata (key, value) "
    "SELECT key, value FROM metadata_old;"
    "DROP TABLE metadata_old;")


class AnchorSchemaTests(unittest.TestCase):
    def _refused_before(self, script: str, needle: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = _make_state(tmp)
            key = secrets.token_bytes(32)
            self.assertTrue(create_anchor(state, key=key))
            _sql(state, script)
            with self.assertRaises(AnchorError) as caught:
                create_anchor(state, key=key)
            self.assertIn(needle, str(caught.exception))

    def test_metadata_without_pk_refused(self):
        self._refused_before(
            REBUILD.format(decl="(key TEXT, value TEXT)"),
            "foreign SQLite schema objects")

    def test_metadata_blob_columns_refused(self):
        self._refused_before(
            REBUILD.format(
                decl="(key BLOB PRIMARY KEY, value BLOB)"),
            "foreign SQLite schema objects")

    def test_metadata_nocase_refused(self):
        self._refused_before(
            REBUILD.format(
                decl="(key TEXT PRIMARY KEY COLLATE NOCASE, "
                     "value TEXT)"),
            "foreign SQLite schema objects")

    def test_metadata_without_rowid_refused(self):
        self._refused_before(
            REBUILD.format(
                decl="(key TEXT PRIMARY KEY, value TEXT) "
                     "WITHOUT ROWID"),
            "foreign SQLite schema objects")

    def test_metadata_check_refused(self):
        self._refused_before(
            REBUILD.format(
                decl="(key TEXT PRIMARY KEY, value TEXT, "
                     "CHECK(length(value) > 0))"),
            "foreign SQLite schema objects")

    def test_trigger_before_anchor_refused(self):
        self._refused_before(
            "CREATE TRIGGER t_meta AFTER UPDATE ON metadata "
            "BEGIN SELECT 1; END;",
            "trigger:t_meta")

    def test_generated_column_refused(self):
        # X-02 A11: table_info hid it; xinfo + kernel check see it.
        self._refused_before(
            "ALTER TABLE metadata ADD COLUMN g TEXT "
            "GENERATED ALWAYS AS (value) VIRTUAL;",
            "foreign SQLite schema objects")

    def test_user_version_greater_refused(self):
        # X-02 A7: mismatch in the greater direction too.
        with tempfile.TemporaryDirectory() as tmp:
            state = _make_state(tmp)
            _sql(state, "PRAGMA user_version = 5;")
            with self.assertRaises(AnchorError) as caught:
                create_anchor(state, key=secrets.token_bytes(32))
            self.assertIn("does not match PRAGMA user_version 5",
                          str(caught.exception))

    def test_schema_value_trailing_space_refused_no_crash(self):
        # X-02 A6: '4 ' refused by name; '4x' must not crash.
        for value in ("4 ", "4x"):
            with self.subTest(value=value):
                with tempfile.TemporaryDirectory() as tmp:
                    state = _make_state(tmp)
                    conn = sqlite3.connect(state)
                    try:
                        conn.execute(
                            "UPDATE metadata SET value = ? "
                            "WHERE key = 'schema_version'", (value,))
                        conn.commit()
                    finally:
                        conn.close()
                    with self.assertRaises(AnchorError) as caught:
                        create_anchor(
                            state, key=secrets.token_bytes(32))
                    self.assertIn("not a canonical integer",
                                  str(caught.exception))

    def _verify_fails_after(self, script: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = _make_state(tmp)
            key = secrets.token_bytes(32)
            anchor = create_anchor(state, key=key)
            clean = verify_anchor(anchor, state, key=key)
            self.assertTrue(clean["ok"], clean)
            _sql(state, script)
            result = verify_anchor(anchor, state, key=key)
            self.assertFalse(result["ok"], result)

    def test_trigger_after_anchor_fails_verify(self):
        self._verify_fails_after(
            "CREATE TRIGGER t_p AFTER INSERT ON audit_events "
            "BEGIN SELECT 1; END;")

    def test_index_after_anchor_fails_verify(self):
        self._verify_fails_after(
            "CREATE INDEX ix_meta ON metadata(value);")

    def test_view_after_anchor_fails_verify(self):
        self._verify_fails_after(
            "CREATE VIEW v_evil AS SELECT key FROM metadata;")

    def test_schema_sql_text_change_after_anchor_fails_verify(self):
        # Pin isolation: a whitespace-only DDL rewrite passes
        # the kernel structure check, so only the schema pin
        # in the fingerprint can catch it.
        with tempfile.TemporaryDirectory() as tmp:
            state = _make_state(tmp)
            key = secrets.token_bytes(32)
            anchor = create_anchor(state, key=key)
            conn = sqlite3.connect(state)
            try:
                conn.execute("PRAGMA writable_schema = ON")
                conn.execute(
                    "UPDATE sqlite_master SET sql = "
                    "replace(sql, 'CREATE TABLE', 'CREATE  TABLE') "
                    "WHERE type = 'table' AND name = 'metadata'")
                conn.commit()
            finally:
                conn.close()
            result = verify_anchor(anchor, state, key=key)
            self.assertFalse(result["ok"], result)

    def test_rebuild_without_pk_after_anchor_fails_verify(self):
        self._verify_fails_after(
            REBUILD.format(decl="(key TEXT, value TEXT)"))


def _serve(raw: bytes, pieces: bool = False) -> int:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def handle() -> None:
        conn, _ = server.accept()
        try:
            conn.recv(65536)
            if pieces:
                for i in range(0, len(raw), 8192):
                    conn.sendall(raw[i:i + 8192])
                    time.sleep(0.01)
            else:
                conn.sendall(raw)
        except OSError:
            pass
        finally:
            conn.close()
            server.close()

    threading.Thread(target=handle, daemon=True).start()
    return port


def _serve_split(raw: bytes, split: int) -> int:
    """Serve raw in two pieces split at ``split`` bytes.

    The pause after the first piece guarantees the client
    receives it alone: bytes not yet sent cannot coalesce
    into the first recv, so chunk boundaries are exact.
    """
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def handle() -> None:
        conn, _ = server.accept()
        try:
            conn.recv(65536)
            conn.sendall(raw[:split])
            time.sleep(0.5)
            conn.sendall(raw[split:])
        except OSError:
            pass
        finally:
            conn.close()
            server.close()

    threading.Thread(target=handle, daemon=True).start()
    return port


def _client(port: int, cap: int = 1000) -> SafeHttpClient:
    return SafeHttpClient(NetworkPolicy(
        allowed_origins=frozenset({f"http://127.0.0.1:{port}"}),
        allow_private=True, max_response_bytes=cap))


def _get(raw: bytes, cap: int = 1000, pieces: bool = False):
    port = _serve(raw, pieces=pieces)
    return _client(port, cap).request_json(
        "GET", f"http://127.0.0.1:{port}/x")


HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"


class HttpCapAndFormTests(unittest.TestCase):
    def test_header_over_64k_refused_one_piece(self):
        # W-02: 100,000-byte header whose head arrives whole.
        # Split at exactly 65536 bytes: the first recv fills
        # the buffer to the cap without the terminator (the
        # pre-recv loop check is len > 65536, so it does not
        # fire), then the rest arrives with the terminator.
        # Only the head-itself check can refuse -- with plain
        # sendall the refusal depended on TCP segmentation and
        # mutation m268 survived intermittently (0.10.22
        # release-check), because a small second segment let
        # the loop check fire instead.
        raw = (HEAD + b"X-A: " + b"a" * 100000
               + b"\r\nContent-Length: 2\r\n\r\n{}")
        port = _serve_split(raw, 65536)
        with self.assertRaises(IsolationError) as caught:
            _client(port, cap=1_000_000).request_json(
                "GET", f"http://127.0.0.1:{port}/x")
        self.assertIn("headers too large", str(caught.exception))

    def test_cumulative_chunked_cap_refused(self):
        # Each chunk under the cap; the sum over it.
        body = json.dumps({"blob": "x" * 900}).encode()
        half = len(body) // 2
        raw = (HEAD + b"Transfer-Encoding: chunked\r\n\r\n"
               + f"{half:x}\r\n".encode() + body[:half] + b"\r\n"
               + f"{len(body) - half:x}\r\n".encode()
               + body[half:] + b"\r\n0\r\n\r\n")
        self.assertGreater(len(body), 900)
        with self.assertRaises(IsolationError) as caught:
            _get(raw, cap=900)
        self.assertIn("exceeded cap", str(caught.exception))

    def test_exact_cap_accepted_and_cap_plus_one_refused(self):
        body = json.dumps({"blob": "x" * 100}).encode()
        raw = (HEAD
               + f"Content-Length: {len(body)}\r\n\r\n".encode()
               + body)
        status, payload, _ = _get(raw, cap=len(body))
        self.assertEqual(status, 200)
        with self.assertRaises(IsolationError) as caught:
            _get(raw, cap=len(body) - 1)
        self.assertIn("exceeded cap", str(caught.exception))

    def test_chunk_size_forms_refused(self):
        for size in (b"+c", b"0xc", b"-1", b"1_0", b"c c"):
            with self.subTest(size=size):
                raw = (HEAD + b"Transfer-Encoding: chunked\r\n\r\n"
                       + size + b"\r\n{\"ok\": true}\r\n0\r\n\r\n")
                with self.assertRaises(IsolationError) as caught:
                    _get(raw)
                self.assertIn("invalid HTTP chunk size",
                              str(caught.exception))

    def test_content_length_forms_refused(self):
        for length in (b"1_2", b"+2", b"-2", b"2x"):
            with self.subTest(length=length):
                raw = (HEAD + b"Content-Length: " + length
                       + b"\r\n\r\n{}")
                with self.assertRaises(IsolationError) as caught:
                    _get(raw)
                self.assertIn("invalid HTTP content length",
                              str(caught.exception))

    def test_duplicate_transfer_encoding_refused(self):
        raw = (HEAD + b"Transfer-Encoding: chunked\r\n"
               b"Transfer-Encoding: chunked\r\n\r\n"
               b"2\r\n{}\r\n0\r\n\r\n")
        with self.assertRaises(IsolationError) as caught:
            _get(raw)
        self.assertIn("conflicting HTTP transfer encoding",
                      str(caught.exception))

    def test_transfer_encoding_with_content_length_refused(self):
        raw = (HEAD + b"Transfer-Encoding: chunked\r\n"
               b"Content-Length: 2\r\n\r\n2\r\n{}\r\n0\r\n\r\n")
        with self.assertRaises(IsolationError) as caught:
            _get(raw)
        self.assertIn("conflicting HTTP transfer encoding",
                      str(caught.exception))

    def test_informational_status_refused(self):
        raw = (b"HTTP/1.1 100 Continue\r\n"
               b"Content-Length: 2\r\n\r\n{}")
        with self.assertRaises(IsolationError) as caught:
            _get(raw)
        self.assertIn("invalid HTTP response status",
                      str(caught.exception))

    def test_huge_request_header_refused_before_connect(self):
        port = _serve(HEAD + b"Content-Length: 2\r\n\r\n{}")
        client = SafeHttpClient(NetworkPolicy(
            allowed_origins=frozenset({f"http://127.0.0.1:{port}"}),
            allow_private=True, max_request_bytes=1000))
        with self.assertRaises(IsolationError) as caught:
            client.request_json(
                "GET", f"http://127.0.0.1:{port}/x",
                headers={"X-A": "a" * 200000})
        self.assertIn("request exceeded cap", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
