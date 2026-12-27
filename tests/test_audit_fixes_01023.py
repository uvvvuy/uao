"""Acceptance tests for the audit on 0.10.22 (N-01/N-02).

N-01: release-check was red on current CPython patch releases
because the SSRF guard's verdict for ::ffff:8.8.8.8 depended
on ipaddress classification flags, whose values changed in
security patch releases (CVE-2024-4032).  The guard now
applies an explicit prefix policy and consults no
classification flag; adapters and inbox reuse the same
policy instead of their own weaker readers.  release.json
records the interpreter and platform that produced it.

N-02: DemoSystem exposed the NoteStore itself, so the naive
s.store.write(...) wrote with no audit event.  It now
exposes a read-only notes view with no tool methods.
"""

from __future__ import annotations

import platform
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.adapters import _host_is_private as adapter_host_is_private
from uao.demo import DemoAgent, build_demo_system
from uao.inbox import _host_is_private as inbox_host_is_private
from uao.isolation import _ip_is_private
from uao.release import format_release_ar


class SsrfExplicitPolicyTests(unittest.TestCase):
    # Translation forms: refused outright, public embedded
    # address included, on every interpreter -- the verdict
    # is prefix arithmetic, not ipaddress classification.
    TRANSLATION_REFUSED = (
        "::ffff:8.8.8.8",        # mapped, public embedded
        "::ffff:127.0.0.1",      # mapped, private embedded
        "2002:808:808::",        # 6to4, public embedded
        "2001:0:808:808::f7f7:f7f7",  # Teredo, both public
        "::808:808",             # compatible, public embedded
        "64:ff9b::808:808",      # NAT64, public embedded
        "::ffff:0:808:808",      # SIIT, public embedded
    )
    NON_GLOBAL_REFUSED = (
        "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
        "169.254.169.254", "100.64.0.1", "0.0.0.0", "192.0.2.1",
        "198.51.100.1", "203.0.113.1", "198.18.0.1",
        "224.0.0.1", "240.0.0.1", "255.255.255.255",
        "::1", "fe80::1", "fd00::1", "ff02::1", "2001:db8::1",
        "2600::5efe:7f00:1",     # ISATAP, private endpoint
        "2600::5efe:6440:1",     # ISATAP, CGNAT endpoint
    )
    GLOBAL_ACCEPTED = (
        "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111",
        "2600::5efe:808:808",    # ISATAP, public endpoint
    )

    def test_translation_forms_refused_outright(self):
        for address in self.TRANSLATION_REFUSED:
            with self.subTest(address=address):
                self.assertTrue(_ip_is_private(address))

    def test_non_global_refused_global_accepted(self):
        for address in self.NON_GLOBAL_REFUSED:
            with self.subTest(address=address):
                self.assertTrue(_ip_is_private(address))
        for address in self.GLOBAL_ACCEPTED:
            with self.subTest(address=address):
                self.assertFalse(_ip_is_private(address))

    def test_adapters_and_inbox_share_the_same_policy(self):
        # No second weaker reader: both entry points refuse
        # the mapped-public form the auditor found accepted.
        for host in ("::ffff:8.8.8.8", "127.0.0.1", "100.64.0.1"):
            with self.subTest(host=host):
                self.assertTrue(adapter_host_is_private(host))
                self.assertTrue(inbox_host_is_private(host))
        for host in ("8.8.8.8", "example.com"):
            with self.subTest(host=host):
                self.assertFalse(adapter_host_is_private(host))
                self.assertFalse(inbox_host_is_private(host))


class ReleaseRuntimeRecordTests(unittest.TestCase):
    def test_format_names_the_interpreter(self):
        report = {
            "version": "0.10.23", "ok": True, "scope_ar": "x",
            "stages": [],
            "runtime": {
                "python_implementation":
                    platform.python_implementation(),
                "python_version": platform.python_version(),
                "python_version_info": list(sys.version_info[:3]),
                "platform": platform.platform(),
                "machine": platform.machine(),
            },
        }
        text = format_release_ar(report)
        self.assertIn(platform.python_version(), text)
        self.assertIn("runtime:", text)


class DemoStoreViewTests(unittest.TestCase):
    def test_public_store_has_no_tool_methods(self):
        s = build_demo_system()
        audit_before = len(s.audit.events)
        for method in ("write", "read", "rollback"):
            self.assertFalse(
                hasattr(s.store, method),
                f"s.store.{method} must not exist (N-02)")
        with self.assertRaises(AttributeError):
            s.store.write({"note_id": "pwnE", "text": "x"})
        self.assertNotIn("pwnE", s.store.notes)
        self.assertEqual(len(s.audit.events), audit_before)
        # The notes view is read-only and live.
        with self.assertRaises(TypeError):
            s.store.notes["pwnE"] = "x"
        result = DemoAgent(s).read_welcome()
        self.assertEqual(result.status, "succeeded")
        self.assertEqual(s.store.notes["welcome"],
                         "UAO walking skeleton is alive.")


if __name__ == "__main__":
    unittest.main()


class DemoStateStorePrivateTests(unittest.TestCase):
    # Sibling of N-02 found by our own pre-push attack: with a
    # state_path, DemoSystem.state_store was the raw SQLiteStore,
    # so s.state_store.save_demo_note(...) wrote with no audit
    # event.  No public store attribute remains; only read-only
    # summaries leave the system.
    def test_no_public_state_store_write_path(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            s = build_demo_system(Path(td) / "simulated-state.db")
            try:
                audit_before = len(s.audit.events)
                self.assertFalse(hasattr(s, "state_store"))
                with self.assertRaises(AttributeError):
                    s.state_store.save_demo_note("pwned", "x", 999)
                self.assertNotIn("pwned", s.store.notes)
                self.assertEqual(len(s.audit.events), audit_before)
                # Read-only summaries still work.
                self.assertIsNotNone(s.state_summary())
                self.assertGreaterEqual(s.demo_note_count(), 1)
            finally:
                s.close()


class LooseNumericHostTests(unittest.TestCase):
    # Sibling found pre-push: the adapters reader tried only
    # ipaddress, so inet_aton-loose spellings of private and
    # metadata addresses built an HttpAdapter successfully and
    # were refused only at execution.  One shared parser now.
    LOOSE_PRIVATE = (
        "2130706433",      # 127.0.0.1
        "0x7f000001",
        "017700000001",
        "127.1",
        "0x7f.1",
        "0177.0.0.1",
        "2852039166",      # 169.254.169.254 metadata
        "0xa9fea9fe",
        "3232235521",      # 192.168.0.1
    )

    def test_loose_forms_private_in_both_readers(self):
        for host in self.LOOSE_PRIVATE:
            with self.subTest(host=host):
                self.assertTrue(adapter_host_is_private(host))
                self.assertTrue(inbox_host_is_private(host))

    def test_http_adapter_refuses_loose_metadata_at_construction(self):
        from uao.adapters import AdapterSpec, HttpAdapter
        from uao.errors import ValidationError
        spec = AdapterSpec(
            component_id="svc.x", kind="service", name="svc.x",
            operation_id="execute", capability="svc.call")
        for origin in ("http://2852039166", "http://2130706433",
                       "http://0x7f000001"):
            with self.subTest(origin=origin):
                with self.assertRaises(ValidationError):
                    HttpAdapter(
                        spec, origin,
                        allowed_origins=frozenset({origin}))

    def test_loose_public_and_names_not_private(self):
        for host in ("134744072", "8.8.8.8", "example.com"):
            with self.subTest(host=host):
                self.assertFalse(adapter_host_is_private(host))
                self.assertFalse(inbox_host_is_private(host))
