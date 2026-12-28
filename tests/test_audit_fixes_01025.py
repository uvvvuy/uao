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

import ast
import ipaddress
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
        # Scan the suite for the regression class.  Round 5
        # (INFO-21) showed the regex scanner caught 1 of 6
        # textual forms; the AST scanner below catches all
        # six (self-tested in test_audit_fixes_01026).
        offenders = []
        for path in sorted((ROOT / "tests").rglob("*.py")):
            if path.name in {Path(__file__).name,
                             "test_audit_fixes_01026.py"}:
                continue
            if textual_network_comparisons(
                    path.read_text(encoding="utf-8")):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])


def _is_networks_expr(node):
    if isinstance(node, ast.Name):
        return "network" in node.id.lower()
    if isinstance(node, ast.Attribute):
        return "network" in node.attr.lower()
    return False


def _textual_of(node, var):
    """str(var) / var.compressed / var.exploded / f'{var}'."""
    if (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "str" and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id == var):
        return True
    if (isinstance(node, ast.Attribute)
            and node.attr in {"compressed", "exploded"}
            and isinstance(node.value, ast.Name)
            and node.value.id == var):
        return True
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(part, ast.FormattedValue)
            and isinstance(part.value, ast.Name)
            and part.value.id == var
            for part in node.values)
    return False


def textual_network_comparisons(source):
    """Textual network/address comparisons in test source.

    Catches, inside assertions and comparisons: comprehensions
    over a *networks* collection rendering each element as
    text (str/compressed/exploded/f-string), map(str, ...)
    over such a collection, and str(ip_address(...)) /
    str(ip_network(...)) compared against a literal.  Labels
    (subTest names, messages) are not comparisons and pass.
    """
    hits = []

    def check(node):
        for sub in ast.walk(node):
            if isinstance(sub, (ast.ListComp, ast.GeneratorExp,
                                ast.SetComp)):
                for gen in sub.generators:
                    if (_is_networks_expr(gen.iter)
                            and isinstance(gen.target, ast.Name)
                            and _textual_of(sub.elt, gen.target.id)):
                        hits.append("comprehension")
            if (isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "map"
                    and len(sub.args) == 2
                    and isinstance(sub.args[0], ast.Name)
                    and sub.args[0].id == "str"
                    and _is_networks_expr(sub.args[1])):
                hits.append("map(str, networks)")
            if (isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "str"
                    and len(sub.args) == 1
                    and isinstance(sub.args[0], ast.Call)
                    and isinstance(sub.args[0].func,
                                   (ast.Name, ast.Attribute))
                    and getattr(sub.args[0].func, "id",
                                getattr(sub.args[0].func,
                                        "attr", ""))
                    in {"ip_address", "ip_network",
                        "IPv4Address", "IPv6Address",
                        "IPv4Network", "IPv6Network"}):
                hits.append("str(ip_address(...))")

    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Compare):
            check(node)
        elif (isinstance(node, ast.Call)
              and isinstance(node.func, ast.Attribute)
              and node.func.attr.startswith("assert")):
            check(node)
    return hits


if __name__ == "__main__":
    unittest.main()
