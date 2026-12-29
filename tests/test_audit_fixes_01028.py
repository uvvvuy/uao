"""Audit fixes 0.10.28: release-truth regeneration, free-text secret
scrubbing class, contract count, equal-TTL child grant.

Red first against 0.10.27: token=/token:/client_secret: leaked into
handler error, audit payload and result; a child grant with TTL equal
to its parent's was refused although docs/SECURITY.md allows
narrower-or-equal; docs said thirteen contracts while 14 ship.
"""

from __future__ import annotations

import json
import unittest

from uao.canonical import scrub_text, scrub_value
from uao.demo import DemoAgent, build_demo_system
from uao.errors import AuthorizationError
from uao.models import Identity
from uao.security import DelegationAuthority

SECRET = "SEKRETVALUE123456"

LEAK_FORMS = [
    f"token={SECRET}",
    f"token: {SECRET}",
    f"TOKEN={SECRET}",
    f"Token = {SECRET}",
    f"client_secret: {SECRET}",
    f"client-secret={SECRET}",
    f"clientSecret={SECRET}",
    f"auth_token={SECRET}",
    f"auth-token: {SECRET}",
    f"x-auth-token={SECRET}",
    f"id_token={SECRET}",
    f"api_token={SECRET}",
    f"access_token={SECRET}",
    f"refresh-token: {SECRET}",
    f"apikey={SECRET}",
    f"api-key: {SECRET}",
    f"secret_key={SECRET}",
    f"secret-key: {SECRET}",
    f"access_key={SECRET}",
    f"private_key={SECRET}",
    f"credential={SECRET}",
    f"credentials: {SECRET}",
    f"passphrase={SECRET}",
    f"pwd={SECRET}",
    f"session_id={SECRET}",
    f"sessionid: {SECRET}",
    f'"token": "{SECRET}"',
    f"'client_secret': '{SECRET}'",
    f"https://example.test/cb?token={SECRET}&next=/home",
    f"(token={SECRET})",
    f"ghp_{SECRET}",
    f"sk-{SECRET}",
    f"mytoken={SECRET}",
    f"token2={SECRET}",
    f"tokens={SECRET}",
]


class FreeTextScrubTests(unittest.TestCase):
    def test_every_secret_key_form_is_scrubbed(self):
        for form in LEAK_FORMS:
            with self.subTest(form=form.split("=")[0].split(":")[0]):
                self.assertNotIn(SECRET, scrub_text(f"upstream said {form} end"))

    def test_scrub_value_nested_free_text(self):
        value = {"note": f"all good token={SECRET}", "items": [f"client_secret: {SECRET}"]}
        self.assertNotIn(SECRET, json.dumps(scrub_value(value)))

    def test_handler_error_audit_and_result_do_not_leak(self):
        system = build_demo_system()

        def evil(arguments, *, resource=None):
            raise ValueError(f"upstream said token={SECRET} client_secret: {SECRET}")

        system.gateway.register_handler("uao.notes-reader:read_note", evil)
        with self.assertRaises(Exception) as caught:
            DemoAgent(system).read_welcome()
        self.assertNotIn(SECRET, str(caught.exception))
        audit = json.dumps([event.payload for event in system.gateway.audit.events])
        self.assertNotIn(SECRET, audit)

    def test_result_free_text_does_not_leak(self):
        system = build_demo_system()

        def leaky(arguments, *, resource=None):
            return {"note": f"all good token={SECRET}", "token": SECRET}

        system.gateway.register_handler("uao.notes-reader:read_note", leaky)
        result = DemoAgent(system).read_welcome()
        self.assertNotIn(SECRET, json.dumps(result.result))

    def test_ordinary_words_are_not_scrubbed(self):
        text = "author: Kant secretary: notes token count is public"
        self.assertEqual(scrub_text(text), text)


class EqualTtlChildGrantTests(unittest.TestCase):
    def _authority(self):
        authority = DelegationAuthority()
        parent = authority.issue_root(
            issuer=Identity("owner", "user"), subject="agent",
            operations=frozenset({"tool:read"}), resources=("notes/*",),
            scopes=frozenset({"read"}), ttl_seconds=600, max_calls=5,
            depth_remaining=2,
        )
        return authority, parent

    def test_equal_ttl_child_is_allowed_and_never_outlives_parent(self):
        authority, parent = self._authority()
        child = authority.issue_child(
            parent, subject="agent", operations=frozenset({"tool:read"}),
            resources=("notes/*",), scopes=frozenset({"read"}),
            ttl_seconds=600, max_calls=2,
        )
        self.assertLessEqual(child.expires_at, parent.expires_at)

    def test_wider_ttl_child_is_still_refused(self):
        authority, parent = self._authority()
        with self.assertRaises(AuthorizationError):
            authority.issue_child(
                parent, subject="agent", operations=frozenset({"tool:read"}),
                resources=("notes/*",), scopes=frozenset({"read"}),
                ttl_seconds=601, max_calls=2,
            )


class ContractCountTests(unittest.TestCase):
    def test_contract_count_text_matches_shipped_contracts(self):
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        schemas = sorted((root / "docs" / "contracts").glob("*.schema.json"))
        self.assertEqual(len(schemas), 14)
        for relative in ("README.md", "src/uao/cli.py", "src/uao/benchmark.py"):
            text = (root / relative).read_text(encoding="utf-8")
            self.assertNotIn("العقود الثلاثة عشر", text, relative)


if __name__ == "__main__":
    unittest.main()
