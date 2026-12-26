"""Acceptance tests for audit round 2 on 0.10.18 (V-01..V-03).

V-01 (LOW): a close-delimited HTTP response (no Content-Length, no
chunked) arriving in more than one recv duplicated its prefix and
was refused "not JSON".
V-02 (LOW): three sibling mutations survived -- Content-Length cap,
close-delimited cap, anchor duplicate-metadata-keys check.  Each
branch of the response cap and the anchor check now has a test
asserting the refusal reason, plus a mutation.
V-03 (LOW): README step 4 (run-local.sh) failed from scratch
because runtime:service was never enrolled; the inbox sequence now
enrolls it and the documented-commands test actually serves.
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

from uao.audit_anchor import AnchorError, create_anchor
from uao.errors import IsolationError
from uao.isolation import NetworkPolicy, SafeHttpClient
from uao.kernel import Kernel
from uao.storage import SQLiteStore

ROOT = Path(__file__).resolve().parents[1]


def _serve_pieces(pieces: list[bytes], delay: float = 0.05) -> int:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def handle() -> None:
        conn, _ = server.accept()
        try:
            conn.recv(65536)
            for piece in pieces:
                conn.sendall(piece)
                time.sleep(delay)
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


class CloseDelimitedTests(unittest.TestCase):
    def test_close_delimited_split_body_parses(self):
        # V-01: headers + first body bytes in one piece, rest in
        # later pieces; the prefix must appear exactly once.
        body = json.dumps({"blob": "x" * 200}).encode()
        head = (b"HTTP/1.0 200 OK\r\n"
                b"Content-Type: application/json\r\n\r\n")
        port = _serve_pieces(
            [head + body[:10], body[10:100], body[100:]])
        status, payload, _ = _client(port).request_json(
            "GET", f"http://127.0.0.1:{port}/x")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"blob": "x" * 200})

    def test_content_length_cap_refused(self):
        # V-02 Y4: Content-Length branch of the cap.
        body = json.dumps({"blob": "x" * 1040}).encode()
        self.assertGreater(len(body), 1000)
        head = (b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n".encode()
                + b"Connection: close\r\n\r\n")
        port = _serve_pieces([head + body], delay=0)
        with self.assertRaises(IsolationError) as caught:
            _client(port).request_json(
                "GET", f"http://127.0.0.1:{port}/x")
        self.assertIn("exceeded cap", str(caught.exception))

    def test_close_delimited_cap_refused(self):
        # V-02 Y5: close-delimited branch; the over-cap bytes
        # arrive after the first piece so the loop cap (not the
        # header-piece cap, not JSON parsing) is what refuses.
        head = (b"HTTP/1.0 200 OK\r\n"
                b"Content-Type: application/json\r\n\r\n")
        port = _serve_pieces(
            [head + b'{"blob": "', b"x" * 3000 + b'"}'])
        with self.assertRaises(IsolationError) as caught:
            _client(port).request_json(
                "GET", f"http://127.0.0.1:{port}/x")
        self.assertIn("exceeded cap", str(caught.exception))


class AnchorDuplicateKeysTests(unittest.TestCase):
    def test_anchor_refuses_duplicate_metadata_keys(self):
        # V-02 Y7: create_anchor must not sign over a database
        # whose metadata has a duplicated key.
        with tempfile.TemporaryDirectory() as tmp:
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
            key = secrets.token_bytes(32)
            anchor = create_anchor(state, key=key)
            self.assertTrue(anchor)
            conn = sqlite3.connect(state)
            try:
                conn.executescript(
                    "ALTER TABLE metadata RENAME TO metadata_old;"
                    "CREATE TABLE metadata (key TEXT, value TEXT);"
                    "INSERT INTO metadata (key, value) "
                    "SELECT key, value FROM metadata_old;"
                    "DROP TABLE metadata_old;"
                    "INSERT INTO metadata(key, value) "
                    "VALUES('schema_version', '3');")
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(AnchorError) as caught:
                create_anchor(state, key=key)
            self.assertIn("duplicate metadata keys",
                          str(caught.exception))


if __name__ == "__main__":
    unittest.main()
