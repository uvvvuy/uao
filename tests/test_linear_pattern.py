"""Q8/R13: linear-time schema pattern matcher.

Catastrophic patterns are refused fail-closed at schema-check time;
every pattern in the thirteen contracts (and the example strings) is
accepted and agrees with ``re`` -- ``re`` appears here only as the
comparison oracle, never in the execution path.
"""

from __future__ import annotations

import json
import re
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.linear_pattern import (
    PatternError,
    compile_linear_pattern,
    linear_search,
    pattern_is_supported,
)
from uao.schema_validation import check_schema_document, schema_errors

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "src" / "uao" / "data" / "contracts"


def contract_patterns() -> set[str]:
    patterns: set[str] = set()

    def walk(node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "pattern" and isinstance(value, str):
                    patterns.add(value)
                if key == "patternProperties" and isinstance(value, dict):
                    patterns.update(value)
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    files = sorted(CONTRACTS.glob("*.schema.json"))
    assert len(files) == 13, files
    for path in files:
        walk(json.loads(path.read_text(encoding="utf-8")))
    return patterns


def example_strings() -> set[str]:
    strings: set[str] = set()

    def walk(node) -> None:
        if isinstance(node, str):
            strings.add(node)
        elif isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for path in (ROOT / "examples" / "contracts" / "valid.json",
                 ROOT / "src" / "uao" / "data" / "examples" / "valid.json"):
        if path.is_file():
            walk(json.loads(path.read_text(encoding="utf-8")))
    return strings


CANDIDATES = [
    "", "a", "aaa", "1.2.3", "1.2.3-alpha.1+build.5", "0.0.4",
    "example.com", "a.b.example.co", "not a host", "Apache-2.0",
    "LicenseRef-Proprietary", "NOASSERTION", "2026-01-01T00:00:00Z",
    "xT12:00:00+03:00", "../etc", "a/../b", "a/..", "notes/welcome",
    "sha256:" + "a" * 64, "sha256:xyz", "approval.created",
    "tool_call.succeeded", "https://example.invalid/x", "http://x",
    "P01", "UAO-P01-001", "abc123", "A" * 40, "memory://abc/def",
    "sig://x/y", "secret://a/b", "tool-1", "a.b.c", "x" * 300,
    "line\n", "abc\n", "/abs/path", "USD", "usd",
]


class LinearPatternTests(unittest.TestCase):
    def test_catastrophic_patterns_refused_fail_closed(self):
        for pattern in (r"^((a+)?)+$", r"^(a|a?){1,25}$",
                        r"^(a{1,10}){1,10}$", r"(a+)+$", r"(a|aa)+$",
                        r"(a)\1", r"(?=a)b", r"\bword\b"):
            self.assertFalse(pattern_is_supported(pattern), pattern)
            errors = check_schema_document({"pattern": pattern})
            self.assertTrue(
                any("linear matcher" in e for e in errors),
                (pattern, errors))
            with self.assertRaises(PatternError):
                linear_search(pattern, "a" * 31)
            # Validation also fails closed instead of hanging.
            self.assertTrue(schema_errors("a" * 31, {"pattern": pattern}))

    def test_all_contract_patterns_accepted_and_agree_with_re(self):
        patterns = contract_patterns()
        self.assertGreaterEqual(len(patterns), 25)
        candidates = sorted(set(CANDIDATES) | example_strings())
        self.assertGreater(len(candidates), 40)
        for pattern in sorted(patterns):
            self.assertEqual(
                check_schema_document({"pattern": pattern}), [], pattern)
            for candidate in candidates:
                self.assertEqual(
                    linear_search(pattern, candidate),
                    re.search(pattern, candidate) is not None,
                    (pattern, candidate))

    def test_matching_is_linear_on_hostile_input(self):
        pattern = compile_linear_pattern(r"^[a-z]+$")
        started = time.perf_counter()
        self.assertFalse(pattern.search("a" * 9999 + "!"))
        self.assertLess(time.perf_counter() - started, 2.0)
        # A supported but ambiguous-looking pattern stays linear too.
        self.assertFalse(linear_search(r"^([a-z0-9-]+\.)*[a-z]{2,}$",
                                       "a." * 4000 + "!"))

    def test_schema_execution_never_uses_re_for_patterns(self):
        source = (ROOT / "src" / "uao" / "schema_validation.py").read_text(
            encoding="utf-8")
        self.assertNotIn("re.search(schema", source)
        self.assertNotIn("re.compile(pattern)", source)
        self.assertIn("linear_search(schema[\"pattern\"]", source)
        matcher = (ROOT / "src" / "uao" / "linear_pattern.py").read_text(
            encoding="utf-8")
        self.assertNotIn("import re", matcher)


if __name__ == "__main__":
    unittest.main()
