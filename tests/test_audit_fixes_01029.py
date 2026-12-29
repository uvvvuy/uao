"""Audit fix 0.10.29: scrubbing is idempotent and never mangles its
own placeholder (LOW-03, verification round on 0.10.28).

Red first against 0.10.28: ``Authorization: Bearer ...`` scrubbed to
``[REDACTED]]`` because the Bearer pass left ``Authorization:
[REDACTED]`` and the key=value pass then matched ``[REDACTED``
(value class allowed ``[`` but not ``]``) and replaced it, keeping
the original closing bracket. The same class mangled every
``key=[REDACTED]`` form, and a PEM block after a secret key name
(``api_key: -----BEGIN ...``) leaked its body because the key pass
consumed ``-----BEGIN`` before the PEM pattern could match.
"""

from __future__ import annotations

import json
import unittest

from uao.canonical import scrub_text
from uao.demo import DemoAgent, build_demo_system

SECRET = "SEKRETVALUE123456"
PEM = (
    "-----BEGIN PRIVATE KEY-----\n"
    f"{SECRET}\n"
    "-----END PRIVATE KEY-----"
)

# (input, exact expected output)
EXACT_FORMS = [
    (f"Authorization: Bearer {SECRET}", "[REDACTED]"),
    (f"Authorization: Basic {SECRET}", "[REDACTED]"),
    (f"authorization=Bearer {SECRET}", "[REDACTED]"),
    ("Authorization: [REDACTED]", "[REDACTED]"),
    ("token=[REDACTED]", "[REDACTED]"),
    ("client_secret: [REDACTED]", "[REDACTED]"),
    ("token=[REDACTED:bytes]", "[REDACTED]"),
    ("token=[REDACTED:too-deep]", "[REDACTED]"),
    ('token="[REDACTED]"', "[REDACTED]"),
    (f"token=[{SECRET}]", "[REDACTED]"),
    (f"token=({SECRET})", "[REDACTED]"),
    (f"token=<{SECRET}>", "[REDACTED]"),
    (f"api_key: {PEM}", "[REDACTED]"),
    (f"private_key={PEM} end", "[REDACTED] end"),
    (PEM, "[REDACTED]"),
    (
        f"upstream said Authorization: Bearer {SECRET} and token={SECRET}",
        "upstream said [REDACTED] and [REDACTED]",
    ),
]

IDEMPOTENT_FORMS = [form for form, _ in EXACT_FORMS] + [
    f"token={SECRET}",
    f"client_secret: {SECRET}",
    f"Bearer {SECRET}",
    f"ghp_{SECRET}",
    f"sk-{SECRET}",
    "author: Kant secretary: notes token count is public",
    "[REDACTED]",
    "nothing secret here",
]


class IdempotentScrubTests(unittest.TestCase):
    def test_authorization_and_placeholder_forms_scrub_cleanly(self):
        for form, expected in EXACT_FORMS:
            with self.subTest(form=form.split("=")[0].split(":")[0]):
                out = scrub_text(form)
                self.assertEqual(out, expected)
                self.assertNotIn(SECRET, out)
                self.assertNotIn("[REDACTED]]", out)

    def test_scrub_is_idempotent(self):
        for form in IDEMPOTENT_FORMS:
            with self.subTest(form=form[:40]):
                once = scrub_text(form)
                self.assertEqual(scrub_text(once), once)

    def test_handler_error_and_audit_have_no_mangled_placeholder(self):
        system = build_demo_system()

        def evil(arguments, *, resource=None):
            raise ValueError(
                f"upstream said Authorization: Bearer {SECRET} "
                f"and token={SECRET}")

        system.gateway.register_handler("uao.notes-reader:read_note", evil)
        with self.assertRaises(Exception) as caught:
            DemoAgent(system).read_welcome()
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertNotIn("[REDACTED]]", str(caught.exception))
        audit = json.dumps(
            [event.payload for event in system.gateway.audit.events])
        self.assertNotIn(SECRET, audit)
        self.assertNotIn("[REDACTED]]", audit)


if __name__ == "__main__":
    unittest.main()
