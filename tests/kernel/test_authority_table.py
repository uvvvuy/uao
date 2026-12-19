"""Authority table tests (round 5, P8/E18): I-BIND + I-PROV.

Enumerates KERNEL_ABI (the per-profile dispatch tables) and
fails if a message has no authority row, a field has no
provenance classification, or a ``compared`` field names a
check test that does not exist.  A new kernel message cannot
be born outside the two invariants.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from uao.kernel.authority_table import AUTHORITY_TABLE  # noqa: E402
from uao.kernel_host import (  # noqa: E402
    _SIMULATED_RPC_ROLES, DISPATCH_TABLES, RPC_ROLES)

SOURCES = {"ledger", "recomputed", "compared"}


def kernel_abi() -> dict[str, set[str]]:
    abi: dict[str, set[str]] = {}
    for table in DISPATCH_TABLES.values():
        for message, fields in table.items():
            abi.setdefault(message, set()).update(fields)
    return abi


def existing_test_names() -> set[str]:
    names: set[str] = set()
    for path in (ROOT / "tests").rglob("test_*.py"):
        names.update(re.findall(
            r"def (test_[a-z0-9_]+)",
            path.read_text(encoding="utf-8", errors="ignore")))
    return names


class AuthorityTableTests(unittest.TestCase):
    def _assert_complete(self, table, abi) -> None:
        self.assertEqual(
            set(table), set(abi),
            "every KERNEL_ABI message needs an authority row; "
            f"missing={sorted(set(abi) - set(table))} "
            f"extra={sorted(set(table) - set(abi))}")
        for message, fields in abi.items():
            row = table[message]
            self.assertEqual(
                set(row), fields,
                f"{message}: every field needs a classification; "
                f"missing={sorted(fields - set(row))} "
                f"extra={sorted(set(row) - fields)}")
            self.assertIn(message, {**RPC_ROLES, **_SIMULATED_RPC_ROLES}, message)
            for field, entry in row.items():
                self.assertIn(entry.get("source"), SOURCES,
                              f"{message}.{field}")
                self.assertTrue(entry.get("binds"),
                                f"{message}.{field} binds")

    def test_e18_authority_table_covers_kernel_abi(self) -> None:
        abi = kernel_abi()
        self._assert_complete(AUTHORITY_TABLE, abi)
        # A message without a row must fail (E18 synthetic).
        incomplete = dict(AUTHORITY_TABLE)
        incomplete.pop(next(iter(incomplete)))
        with self.assertRaises(AssertionError):
            self._assert_complete(incomplete, abi)

    def test_e18_compared_fields_name_existing_checks(self) -> None:
        names = existing_test_names()
        for message, row in AUTHORITY_TABLE.items():
            for field, entry in row.items():
                if entry["source"] == "compared":
                    self.assertIn(
                        entry.get("check"), names,
                        f"{message}.{field}: compared field must "
                        "name an existing refusal test")


if __name__ == "__main__":
    unittest.main()
