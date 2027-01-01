"""Proactive attack on 0.10.38: embedded-IP name layer and
duplicate JSON keys outside the audit row."""

import ast
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.errors import StorageError
from uao.isolation import _host_is_private
from uao.storage import SQLiteStore


class Audit01039(unittest.TestCase):
    def test_numeric_subdomain_is_not_an_embedded_address(self):
        for host in (
                "123.example.com", "2027.example.com",
                "8.example.com", "42.app.example.com",
                "0x10.example.com", "0.example.com",
                "example.com", "app.example.com",
                "2027-01-01.example.com", "v1-2.example.com",
                "8.8.8.8.nip.io", "134744072.example.com",
                "0x8080808.example.com", "8-8-8-8.nip.io",
                "2001-4860-4860--8888.sslip.io", "8.8.example.com",
                "16777215.example.com", "4294967296.example.com",
                "0xffffff.example.com", "a--b.example.com",
                "abc--def.example.com", "dead--beef.example.com",
                "xn--nxasmq6b.example.com"):
            self.assertFalse(_host_is_private(host), host)
        # A bare numeric host (no parent domain) is an inet_aton
        # address, not a subdomain: 127 is 0.0.0.127.
        for host in ("127", "0", "10", "0x7f", "0177", "123"):
            self.assertTrue(_host_is_private(host), host)

    def test_embedded_private_every_spelling_and_any_position(self):
        for host in (
                "127.0.0.1.nip.io", "127.1.nip.io",
                "127-1.nip.io", "0x7f-0-0-1.nip.io",
                "0177-0-0-1.nip.io", "127_0_0_1.nip.io",
                "ip-10-0-0-5.example.com",
                "app.192.168.1.1.nip.io",
                "2130706433.example.com",
                "0x7f000001.example.com",
                "017700000001.example.com",
                "0-0-0-0-0-0-0-1.sslip.io",
                "fd00--1.sslip.io", "fe80--1.sslip.io",
                "fd00__1.sslip.io",
                "١٢٧.٠.٠.١.nip.io",
                "１２７.０.０.１.nip.io",
                "127。0。0。1.nip.io",
                "8.8.8.8.127.0.0.1.nip.io",
                "127.0.0.1.8.8.8.8.nip.io",
                "8-8-8-8.127-0-0-1.nip.io",
                "134744072.127.0.0.1.nip.io",
                "0x7f.1.example.com", "0177.1.example.com",
                "10.1.example.com", "172.16.1.example.com",
                "fd00---1.sslip.io", "fd00-_1.sslip.io",
                "2001-db8--1.sslip.io",
                "--ffff-8-8-8-8.sslip.io",
                "64-ff9b--8-8-8-8.sslip.io",
                "%31%32%37.0.0.1.nip.io",
                "０ｘ７ｆ０００００１.example.com",
                "xn--9hbcp.xn--8hb.xn--8hb.xn--9hb.nip.io"):
            self.assertTrue(_host_is_private(host), host)

    def test_duplicate_json_keys_rejected_in_stored_audit_row(self):
        from uao.security import AuditLog
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "state.db")
            store = SQLiteStore(path)
            log = AuditLog(store)
            log.append("tool_call.denied", actor="a", subject="s",
                       payload={"x": 1})
            store.close()
            conn = sqlite3.connect(path)
            row = conn.execute(
                "SELECT payload_json FROM audit_events").fetchone()[0]
            variants = [
                '{"actor": "EVIL", ' + row[1:],
                row.replace('"x":1', '"x":2,"x":1'),
                row.replace('"actor":"a"',
                            '"actor":"EVIL","\\u0061ctor":"a"'),
            ]
            for dup in variants:
                conn.execute(
                    "UPDATE audit_events SET payload_json=?", (dup,))
                conn.commit()
                with self.assertRaises(StorageError, msg=dup):
                    AuditLog(SQLiteStore(path))
            conn.close()

    def test_duplicate_json_keys_rejected_by_external_verifier(self):
        from uao.audit import verify_external
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key = root / "owner"
            subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "",
                 "-f", str(key)],
                check=True, capture_output=True)
            allowed = root / "allowed"
            allowed.write_text(
                "vooo " + Path(str(key) + ".pub").read_text(),
                encoding="utf-8")
            export = root / "e.jsonl"
            export.write_text(
                '{"row":"audit_event","actor":"EVIL",'
                '"actor":"vooo"}\n', encoding="utf-8")
            report = verify_external(str(allowed), str(export))
            self.assertFalse(report["ok"])
            self.assertTrue(any(
                "duplicate" in failure.lower()
                for failure in report["failures"]), report)

    def test_no_bare_json_loads_in_src_or_scripts(self):
        offenders = []
        for base in (ROOT / "src", ROOT / "scripts"):
            for path in sorted(base.rglob("*.py")):
                if path.name == "canonical.py":
                    continue
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Constant) and \
                            isinstance(node.value, str) and \
                            ("json.loads" in node.value or
                             "json.load(" in node.value):
                        # Embedded subprocess snippets cannot import
                        # the strict parser; they must carry both
                        # duplicate-key and non-standard-constant
                        # rejection inline.
                        if "object_pairs_hook" not in node.value or \
                                "parse_constant" not in node.value:
                            offenders.append(
                                f"{path.relative_to(ROOT)}:"
                                f"{node.lineno}:embedded")
                    if not isinstance(node, ast.Call):
                        continue
                    func = node.func
                    if isinstance(func, ast.Attribute) and \
                            func.attr in ("loads", "load") and \
                            isinstance(func.value, ast.Name) and \
                            func.value.id in ("json", "_json"):
                        offenders.append(
                            f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual(offenders, [])

    def test_strict_parser_rejects_duplicates_and_constants(self):
        from uao.canonical import strict_json_loads
        for text in ('{"a":1,"a":2}', '{"a":{"b":1,"b":2}}',
                     '[{"a":1,"a":1}]', '{"a":NaN}',
                     '{"a":Infinity}', '{"a":-Infinity}'):
            with self.assertRaises(ValueError, msg=text):
                strict_json_loads(text)
        self.assertEqual(strict_json_loads('{"a":[1,2]}'),
                         {"a": [1, 2]})
        for path in sorted(ROOT.rglob("*.json")):
            if ".git" in path.parts:
                continue
            strict_json_loads(path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
