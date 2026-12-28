"""Acceptance tests for audit round 5 on 0.10.25 (G-01).

G-01 (LOW): the wildcard-audience refusal read
``IPv6Address.is_unspecified``, which CPython changed for
IPv4-mapped addresses in gh-122792 -- False on 3.12.3-3.12.6,
True from 3.12.8 -- so ``[::ffff:0.0.0.0]:8765`` was accepted
and authenticated on the recorded build interpreter itself.
INFO-20: ``is_loopback`` for ``::ffff:127.0.0.1`` likewise
flipped between 3.12.3 and 3.12.4, and it decides the TLS
requirement.  INFO-21: the anti-textual-comparison scanner
caught 1 of 6 forms.  Class fix: unspecified and loopback
are judged by integer value, and the scanner is AST-based.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tests.test_audit_fixes_01025 import textual_network_comparisons
from uao.errors import ValidationError
from uao.service import _is_loopback_host, normalize_audience


class WildcardAudienceByValueTests(unittest.TestCase):
    def test_mapped_wildcard_refused_every_spelling(self):
        for audience in ("[::ffff:0.0.0.0]:8765",
                         "[::ffff:0:0]:8765",
                         "[::]:8765", "[::0.0.0.0]:8765",
                         "0.0.0.0:8765"):
            with self.subTest(audience=audience):
                with self.assertRaises(ValidationError):
                    normalize_audience(audience)

    def test_real_mapped_audience_still_accepted(self):
        self.assertEqual(
            normalize_audience("[::ffff:127.0.0.1]:8765"),
            "[::ffff:7f00:1]:8765")
        self.assertEqual(
            normalize_audience("[::ffff:8.8.8.8]:8765"),
            "[::ffff:808:808]:8765")


class LoopbackByValueTests(unittest.TestCase):
    def test_loopback_forms(self):
        for host in ("127.0.0.1", "127.5.0.9", "::1",
                     "::ffff:127.0.0.1", "::ffff:7f00:1",
                     "localhost"):
            with self.subTest(host=host):
                self.assertTrue(_is_loopback_host(host))

    def test_non_loopback_forms_fail_closed(self):
        for host in ("128.0.0.1", "::ffff:128.0.0.1",
                     "::127.0.0.1", "0.0.0.0", "::",
                     "::ffff:0.0.0.0", "example.com"):
            with self.subTest(host=host):
                self.assertFalse(_is_loopback_host(host))


class ScannerCatchesAuditorFormsTests(unittest.TestCase):
    def test_all_six_auditor_forms_caught(self):
        forms = [
            "self.assertEqual(tuple(str(n) for n in networks), x)",
            "self.assertEqual("
            "tuple(str(n) for n in isolation._TRANSLATION_NETWORKS), x)",
            "self.assertEqual(list(map(str, networks)), x)",
            "self.assertEqual([n.compressed for n in networks], x)",
            "self.assertEqual(tuple(f'{n}' for n in networks), x)",
            "self.assertEqual(str(ip_address(a)), '127.0.0.1')",
        ]
        for form in forms:
            with self.subTest(form=form):
                self.assertTrue(
                    textual_network_comparisons(
                        "class T:\n    def t(self):\n        "
                        + form + "\n"))

    def test_labels_and_value_comparisons_pass(self):
        benign = (
            "class T:\n"
            "    def t(self):\n"
            "        with self.subTest(network=str(network)):\n"
            "            self.assertTrue(_ip_is_private(str(sample)))\n"
            "        self.assertEqual(tuple(networks), expected)\n")
        self.assertEqual(textual_network_comparisons(benign), [])


if __name__ == "__main__":
    unittest.main()
