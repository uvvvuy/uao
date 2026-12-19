"""Killer tests for the three historically-surviving mutations (P0/P11/P12).

Each test pins a security behaviour that a mutation in
``tests/mutations.json`` removes; ``scripts/mutation-gate.py`` proves the
test actually fails when the mutation is applied.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.schema_validation import check_schema_document, schema_errors
from uao.service import UI_HTML, ApiIdentity, ServiceConfig, UaoService, signed_headers

KEY = b"MutK!ller#9f8e7d6c5b4a3f2e1d0c9b8a"


def make_service(tmp: str, **overrides) -> tuple[UaoService, ApiIdentity]:
    identity = ApiIdentity("operator-1", KEY, frozenset({"operator"}))
    config = ServiceConfig(
        state_path=str(Path(tmp) / "state.db"),
        identities={"operator-1": identity},
        **overrides,
    )
    return UaoService(config), identity


class MutationKillerTests(unittest.TestCase):
    def test_innerhtml_interpolations_all_escaped(self):
        # Every ${...} interpolation inside an innerHTML assignment in the
        # embedded UI script must go through esc(.  Interpolations elsewhere
        # (signing message, fetch URLs) are not HTML sinks and are excluded
        # by only scanning innerHTML statements.
        statements = re.findall(r"\.innerHTML\s*=.*?;", UI_HTML, flags=re.DOTALL)
        self.assertGreaterEqual(len(statements), 4, "expected innerHTML sinks")
        unescaped = []
        total = 0
        for statement in statements:
            for match in re.finditer(r"\$\{", statement):
                total += 1
                if not statement[match.end():].startswith("esc("):
                    unescaped.append(statement[max(0, match.start() - 40):match.start() + 40])
        self.assertGreater(total, 0)
        self.assertEqual(unescaped, [], f"unescaped innerHTML interpolations: {unescaped}")
        # esc itself must neutralise the HTML metacharacters.
        self.assertIn("function esc(", UI_HTML)
        for entity in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;"):
            self.assertIn(entity, UI_HTML)

    def test_unevaluated_properties_is_unsupported_error(self):
        errors = schema_errors(
            {"a": 1, "b": 2},
            {"type": "object", "unevaluatedProperties": False},
        )
        self.assertTrue(errors, "unevaluatedProperties must not be silently ignored")
        self.assertTrue(
            any("unsupported" in error for error in errors), errors
        )

    def test_check_schema_document_rejects_unevaluated_properties(self):
        errors = check_schema_document(
            {"type": "object", "unevaluatedProperties": False}
        )
        self.assertTrue(any("unsupported" in error for error in errors), errors)

    def test_nonce_quota_exceeded_returns_429(self):
        # Per-identity quota (M4): filling one identity's live-nonce quota
        # rejects that identity with 429 and leaves others unaffected.
        with tempfile.TemporaryDirectory() as tmp:
            service, _identity = make_service(tmp, rate_per_minute=1)
            try:
                quota = service.nonce_quota_per_identity
                state = Path(tmp) / "state.db"
                nonce_path = Path(str(state) + ".nonces.json")
                future = time.time() + 3600
                nonce_path.write_text(
                    json.dumps({f"operator-1:filler-{i}": future
                                for i in range(quota)}),
                    encoding="utf-8",
                )
                with self.assertRaises(Exception) as caught:
                    service._consume_nonce_durable(
                        "operator-1", "new-nonce-123", future)
                self.assertEqual(getattr(caught.exception, "status", None), 429)
                self.assertTrue(service._consume_nonce_durable(
                    "other-identity", "new-nonce-123", future))
            finally:
                service.close()

    def test_rate_limit_returns_429(self):
        with tempfile.TemporaryDirectory() as tmp:
            service, identity = make_service(tmp, rate_per_minute=1)
            try:
                for attempt in range(2):
                    headers = signed_headers(
                        identity.id, identity.key, method="GET",
                        path="/api/capabilities",
                    )
                    if attempt == 0:
                        service.authenticate(
                            method="GET", path="/api/capabilities",
                            headers=headers, body=b"",
                        )
                    else:
                        with self.assertRaises(Exception) as caught:
                            service.authenticate(
                                method="GET", path="/api/capabilities",
                                headers=headers, body=b"",
                            )
                        self.assertEqual(
                            getattr(caught.exception, "status", None), 429
                        )
            finally:
                service.close()


if __name__ == "__main__":
    unittest.main()
