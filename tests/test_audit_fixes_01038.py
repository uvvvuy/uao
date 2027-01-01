"""Audit 0.10.37 fixes: HIGH-01, MEDIUM-01/02, LOW-01..03, INFO-01..05."""

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.demo import DemoAgent, build_demo_system
from uao.errors import PolicyDenied, StorageError
from uao.isolation import _host_is_private
from uao.storage import SQLiteStore


class Audit01038(unittest.TestCase):
    def test_high01_direct_handler_any_call_shape_refused_and_audited(self):
        s = build_demo_system()
        handlers = s.gateway._ToolGateway__handlers  # noqa: SLF001
        write = handlers["uao.notes-writer:write_note"]
        shapes = [
            lambda: write(text="kwargs"),
            lambda: write(note_id="x", text="kwargs"),
            lambda: write(),
            lambda: write({"note_id": "x"}, {"extra": 1}),
            lambda: write({"note_id": "x"}, resource="r", bogus=1),
            lambda: write("not-a-dict"),
            lambda: write(arguments={"note_id": "x"}),
        ]
        for call in shapes:
            before = len(s.audit.events)
            with self.assertRaises(PolicyDenied):
                call()
            new = s.audit.events[before:]
            self.assertEqual(
                [e.event_type for e in new],
                ["tool_call.direct_handler_call_refused"])
        self.assertNotIn("x", s.store.notes)
        # Gateway dispatch still works.
        self.assertEqual(DemoAgent(s).read_welcome().status, "succeeded")

    def test_low01_unknown_top_level_audit_key_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "state.db")
            store = SQLiteStore(path)
            from uao.security import AuditLog
            log = AuditLog(store)
            log.append("tool_call.denied", actor="a", subject="s",
                       payload={"x": 1})
            store.close()
            conn = sqlite3.connect(path)
            row = conn.execute(
                "SELECT payload_json FROM audit_events").fetchone()[0]
            data = json.loads(row)
            data["tampered"] = "yes"
            conn.execute("UPDATE audit_events SET payload_json=?",
                         (json.dumps(data),))
            conn.commit(); conn.close()
            with self.assertRaises(StorageError):
                from uao.security import AuditLog as _AL
                _AL(SQLiteStore(path))

    def test_low02_embedded_ip_dns_names_classified_private(self):
        for host in ("127.0.0.1.nip.io", "127-0-0-1.sslip.io",
                     "10.0.0.5.example.com", "app.192.168.1.1.nip.io",
                     "2130706433.example.com", "0x7f000001.example.com"):
            self.assertTrue(_host_is_private(host), host)
        for host in ("example.com", "8.8.8.8.nip.io",
                     "app.example.com"):
            self.assertFalse(_host_is_private(host), host)

    def test_docs_eval_license_redaction_mutation_scope(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        # MEDIUM-01: eval number carries self-authored context where shown
        for line in readme.splitlines():
            if "تقييم 14/14" in line and "0.10.3" not in line:
                self.assertTrue(
                    "ذاتي" in line or "تحصيل حاصل" in line, line)
        # MEDIUM-02: license owner decision, no invented LICENSE
        self.assertFalse((ROOT / "LICENSE").exists())
        self.assertIn("الترخيص قرار", readme)
        # INFO-03: redaction touches result text, stated
        self.assertIn("النتيجة", readme)
        self.assertTrue("حجب" in readme and "نتيجة" in readme)


if __name__ == "__main__":
    unittest.main()
