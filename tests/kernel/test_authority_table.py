"""Authority table tests (round 5 P8/E18, round 6 Q5/X4).

Enumerates KERNEL_ABI (the per-profile dispatch tables) and
fails if a message has no authority row, a field has no
provenance classification, a conditional comparison
(``when != "always"``) has no ``otherwise`` guard, an
authority compared field has no ``mutate`` recipe, or the
named killer test's body does not contain both the message
name and the field name.

The body check is a declared textual check, weaker than
generation: authority messages are additionally covered by
generated kernel attacks (test_authority_attacks.py, one
per mutate recipe plus one per conditional when), and the
remaining messages by named killer tests
(test_authority_named_checks.py).  The plan_approval_revoke
row (Q6) is live in the dispatch tables with active mutate
recipes; status.authority_fields_unattacked is 0.
"""

from __future__ import annotations

import ast
import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from uao.kernel.authority_table import (  # noqa: E402
    AUTHORITY_FIELDS_UNATTACKED, AUTHORITY_MESSAGES,
    AUTHORITY_TABLE, PENDING_AUTHORITY_MESSAGES)
from uao.kernel_host import (  # noqa: E402
    _SIMULATED_RPC_ROLES, DISPATCH_TABLES, RPC_ROLES)

SOURCES = {"ledger", "recomputed", "compared"}


def kernel_abi() -> dict[str, set[str]]:
    abi: dict[str, set[str]] = {}
    for table in DISPATCH_TABLES.values():
        for message, fields in table.items():
            abi.setdefault(message, set()).update(fields)
    return abi


def function_bodies() -> dict[str, list[str]]:
    """Function name -> source bodies across the test tree."""
    bodies: dict[str, list[str]] = {}
    for path in (ROOT / "tests").rglob("test_*.py"):
        source = path.read_text(encoding="utf-8", errors="ignore")
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef,
                                 ast.AsyncFunctionDef)):
                segment = ast.get_source_segment(source, node)
                if segment:
                    bodies.setdefault(node.name, []).append(segment)
    return bodies


class AuthorityTableTests(unittest.TestCase):
    def _assert_complete(self, table, abi) -> None:
        live = {name: row for name, row in table.items()
                if name not in PENDING_AUTHORITY_MESSAGES}
        self.assertEqual(
            set(live), set(abi),
            "every KERNEL_ABI message needs an authority row; "
            f"missing={sorted(set(abi) - set(live))} "
            f"extra={sorted(set(live) - set(abi))}")
        for message in PENDING_AUTHORITY_MESSAGES:
            self.assertIn(message, table,
                          f"pending row {message} must be written")
            self.assertNotIn(
                message, abi,
                f"{message} landed in the dispatch tables; "
                "remove it from PENDING_AUTHORITY_MESSAGES and "
                "activate its generated attacks (Q6)")
        for message, fields in abi.items():
            row = table[message]
            self.assertEqual(
                set(row), fields,
                f"{message}: every field needs a classification; "
                f"missing={sorted(fields - set(row))} "
                f"extra={sorted(set(row) - fields)}")
            self.assertIn(message, {**RPC_ROLES, **_SIMULATED_RPC_ROLES}, message)
        for message, row in table.items():
            for field, entry in row.items():
                self.assertIn(entry.get("source"), SOURCES,
                              f"{message}.{field}")
                self.assertTrue(entry.get("binds"),
                                f"{message}.{field} binds")

    def _assert_when_otherwise(self, table) -> None:
        for message, row in table.items():
            for field, entry in row.items():
                if entry.get("source") != "compared":
                    continue
                when = entry.get("when")
                otherwise = entry.get("otherwise")
                self.assertTrue(
                    when,
                    f"{message}.{field}: compared field needs "
                    "a when condition")
                self.assertTrue(
                    otherwise,
                    f"{message}.{field}: compared field needs "
                    "an otherwise guard")
                if when != "always":
                    self.assertNotEqual(
                        otherwise, "n/a",
                        f"{message}.{field}: conditional "
                        f"comparison when={when!r} without an "
                        "otherwise guard is not a comparison (X4)")

    def test_e18_authority_table_covers_kernel_abi(self) -> None:
        abi = kernel_abi()
        self._assert_complete(AUTHORITY_TABLE, abi)
        # A message without a row must fail (E18 synthetic).
        incomplete = dict(AUTHORITY_TABLE)
        incomplete.pop("execute")
        with self.assertRaises(AssertionError):
            self._assert_complete(incomplete, abi)

    def test_q5_when_without_otherwise_fails(self) -> None:
        self._assert_when_otherwise(AUTHORITY_TABLE)
        # Synthetic X4 row: conditional comparison, no guard.
        broken = copy.deepcopy(AUTHORITY_TABLE)
        broken["execute"]["arguments"]["otherwise"] = ""
        with self.assertRaises(AssertionError):
            self._assert_when_otherwise(broken)
        broken = copy.deepcopy(AUTHORITY_TABLE)
        broken["execute"]["arguments"]["otherwise"] = "n/a"
        with self.assertRaises(AssertionError):
            self._assert_when_otherwise(broken)

    def test_q5_authority_fields_have_mutate_recipes(self) -> None:
        for concept, row_name in AUTHORITY_MESSAGES.items():
            self.assertIn(row_name, AUTHORITY_TABLE, concept)
            for field, entry in AUTHORITY_TABLE[row_name].items():
                if entry.get("source") == "compared":
                    self.assertTrue(
                        entry.get("mutate"),
                        f"{concept}.{field}: authority compared "
                        "field needs a mutate recipe")
        # Q6 row live: recipes active, nothing unattacked.
        for field, entry in AUTHORITY_TABLE[
                "plan_approval_revoke"].items():
            self.assertTrue(entry.get("mutate"),
                            f"plan_approval_revoke.{field}")
            self.assertNotIn("pending Q6", entry["mutate"])
        self.assertEqual(AUTHORITY_FIELDS_UNATTACKED, [])
        self.assertEqual(PENDING_AUTHORITY_MESSAGES, frozenset())

    def test_e18_compared_fields_name_existing_checks(self) -> None:
        # Named killer test body must contain the message name
        # and the field name (declared textual check, weaker
        # than the generated attacks for authority messages).
        bodies = function_bodies()
        authority_rows = set(AUTHORITY_MESSAGES.values())
        for message, row in AUTHORITY_TABLE.items():
            for field, entry in row.items():
                if entry.get("source") != "compared":
                    continue
                check = entry.get("check") or ""
                if message in authority_rows:
                    # Generated attack: handler body carries the
                    # message + field; test name is generated
                    # from the table in test_authority_attacks.
                    self.assertEqual(
                        check, f"test_attack_{message}_{field}",
                        f"{message}.{field} check")
                    handler = f"attack_{message}_{field}"
                    candidates = bodies.get(handler, [])
                else:
                    candidates = bodies.get(check, [])
                self.assertTrue(
                    candidates,
                    f"{message}.{field}: killer test {check!r} "
                    "does not exist")
                self.assertTrue(
                    any(message in body and field in body
                        for body in candidates),
                    f"{message}.{field}: killer test {check!r} "
                    "body must contain the message name and "
                    "the field name (a wrong relation like "
                    "actor_bind.expires_at -> grant-expiry test "
                    "fails here)")
        # The corrected relation, explicitly: actor_bind
        # expires_at is killed by its own generated attack,
        # whose body names actor_bind and expires_at.
        entry = AUTHORITY_TABLE["actor_bind"]["expires_at"]
        self.assertEqual(entry["check"],
                         "test_attack_actor_bind_expires_at")
        self.assertTrue(any(
            "actor_bind" in body and "expires_at" in body
            for body in bodies["attack_actor_bind_expires_at"]))


if __name__ == "__main__":
    unittest.main()
