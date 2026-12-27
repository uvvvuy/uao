"""Acceptance tests for audit round 4 on 0.10.24 (F-01).

The explicit-list pinning test compared str() of networks;
CPython gh-87799 changed the IPv4-mapped text form
(::ffff:0:0/96 -> ::ffff:0.0.0.0/96) from 3.12.11 and in
3.13/3.14, so release-check was red on every current
interpreter while the security behaviour held.  The class
fix: pinning compares network objects, and no test may
compare a network/address through its text representation.
"""

from __future__ import annotations

import ipaddress
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao import isolation
from uao.service import normalize_audience


class NetworkComparisonNotTextualTests(unittest.TestCase):
    def test_both_mapped_spellings_are_the_same_network(self):
        # Whichever spelling this interpreter prints, the
        # pinned entry must equal the parsed network.
        self.assertIn(
            ipaddress.ip_network("::ffff:0:0/96"),
            isolation._TRANSLATION_NETWORKS)
        self.assertEqual(
            ipaddress.ip_network("::ffff:0:0/96"),
            ipaddress.ip_network("::ffff:0.0.0.0/96"))

    def test_mapped_audience_canonical_by_value(self):
        self.assertEqual(
            normalize_audience("[::ffff:127.0.0.1]:8765"),
            "[::ffff:7f00:1]:8765")
        self.assertEqual(
            normalize_audience("[::ffff:7f00:1]:8765"),
            "[::ffff:7f00:1]:8765")

    def test_no_test_compares_networks_by_text(self):
        # Scan the suite for the regression class: building
        # tuples/lists of str(network) for comparison.
        pattern = re.compile(
            r"str\(\s*\w+\s*\)\s+for\s+\w+\s+in\s+"
            r"\w*(?:networks|NETWORKS)")
        offenders = []
        for path in sorted((ROOT / "tests").rglob("*.py")):
            if path.name == Path(__file__).name:
                continue
            if pattern.search(path.read_text(encoding="utf-8")):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
