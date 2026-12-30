"""Audit fix 0.10.30: sibling doors in free-text secret scrubbing.

Red first against 0.10.29 (proactive attack, 2026-12-29 afternoon,
40 forms against ``scrub_text``): a password in a connection URL, a
second cookie after ``;``, the generic ``*_key`` suffix, an XML
element, PGP/truncated/lowercase PEM, and the Digest ``response=``
all leaked an unregistered secret through the same function that
scrubs the handler error, the audit payload and the result. The
class is wider than the named examples: sibling separators
(``=>``/``:=``/``->``/fullwidth/percent-encoded/``is``), bracketed
key names, comma/semicolon-continued values, bracketed values with
spaces, multi-word passphrases, more secret key names
(otp/pin/salt/signature/jwt/bearer/private/verification_code) and
known provider token prefixes.
"""

from __future__ import annotations

import json
import unittest

from uao.canonical import is_secret_field_name, scrub_text, scrub_value
from uao.demo import DemoAgent, build_demo_system

SECRET = "S3CR3TVALUE12345"

LEAK_FORMS = [
    f"<token>{SECRET}</token>",
    f"<api_key>{SECRET}</api_key>",
    f"<signing-key>{SECRET}</signing-key>",
    f"postgres://user:{SECRET}@db.example:5432/app",
    f"https://admin:{SECRET}@example.com/x",
    f"amqp://guest:{SECRET}@rabbit:5672/vhost",
    f"redis://:{SECRET}@cache:6379/0",
    f"passcode={SECRET}",
    f"token => {SECRET}",
    f"token := {SECRET}",
    f"token -> {SECRET}",
    f"[token]={SECRET}",
    f"the token is {SECRET}",
    f"token {SECRET}",
    f"token：{SECRET}",
    f"token＝{SECRET}",
    f"password: correct horse {SECRET} staple",
    f'Authorization: Digest username="u", response="{SECRET}"',
    # Bare Digest / Cookie= forms: no colon-family secret name
    # ahead of them, so only their own patterns can catch them
    # (keeps m305/m309 killable after the 0.10.31 EOL widening).
    f'Digest username="u", response="{SECRET}"',
    f"Cookie=a=1; sid2={SECRET}",
    f"Cookie: a=1; sid2={SECRET}",
    f"Set-Cookie: pref=dark; remember={SECRET}; Path=/",
    f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n{SECRET}\n"
    "-----END PGP PRIVATE KEY BLOCK-----",
    f"-----BEGIN PRIVATE KEY-----\n{SECRET}",
    f"-----begin private key-----\n{SECRET}\n-----end private key-----",
    f"-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRET}\n"
    "-----END OPENSSH PRIVATE KEY-----",
    f"key={SECRET}",
    f"signing_key={SECRET}",
    f"encryption_key={SECRET}",
    f"master_key={SECRET}",
    f"signingKey={SECRET}",
    f"api key: {SECRET}",
    f"otp={SECRET}",
    f"verification_code={SECRET}",
    f"pin={SECRET}",
    f"private={SECRET}",
    f"bearer={SECRET}",
    f"jwt={SECRET}",
    f"salt={SECRET}",
    f"signature={SECRET}",
    "sk_live_51H7exampleSECRETvalue",
    "sk_test_51H7exampleSECRETvalue",
    "glpat-EXAMPLEsecretvalue123",
    "AIzaSyEXAMPLEsecretvalue123456",
    "npm_EXAMPLEsecretvalue1234567890",
    "SG.EXAMPLEsecretvalue1234567890abc",
    "hf_EXAMPLEsecretvalue123456",
    f"token=[abc {SECRET}]",
    f"token=abc,{SECRET}",
    f"token=abc;{SECRET}",
    f"token%3D{SECRET}",
    f"token={SECRET}",
    f"Authorization: Bearer {SECRET}",
]

# Ordinary text that must survive untouched.
CLEAN_FORMS = [
    "author: Kant secretary: notes token count is public",
    "monkey=banana turnkey=hockey",
    "https://example.com:8080/path?next=/home",
    "response=200 status=ok",
    "the meeting is at noon",
    "[REDACTED]",
    "nothing secret here",
]


class SiblingScrubTests(unittest.TestCase):
    def test_no_sibling_form_leaks(self):
        for form in LEAK_FORMS:
            with self.subTest(form=form[:40]):
                out = scrub_text(form)
                self.assertNotIn(SECRET, out)
                self.assertNotIn("EXAMPLEsecret", out)
                self.assertNotIn("51H7example", out)
                self.assertNotIn("[REDACTED]]", out)

    def test_scrub_is_idempotent_on_sibling_forms(self):
        for form in LEAK_FORMS + CLEAN_FORMS:
            with self.subTest(form=form[:40]):
                once = scrub_text(form)
                self.assertEqual(scrub_text(once), once)

    def test_ordinary_text_survives(self):
        for form in CLEAN_FORMS:
            with self.subTest(form=form[:40]):
                self.assertEqual(scrub_text(form), form)

    def test_structured_secret_field_names(self):
        for name in ("signing_key", "encryptionKey", "otp", "pin",
                     "salt", "jwt", "verification_code"):
            with self.subTest(name=name):
                self.assertTrue(is_secret_field_name(name))
                self.assertEqual(
                    scrub_value({name: SECRET}), {name: "[REDACTED]"})
        self.assertFalse(is_secret_field_name("monkey"))
        self.assertFalse(is_secret_field_name("author"))

    def test_handler_error_and_audit_have_no_sibling_leak(self):
        system = build_demo_system()

        def evil(arguments, *, resource=None):
            raise ValueError(
                f"connect postgres://user:{SECRET}@db/app failed; "
                f"Cookie: a=1; sid2={SECRET}")

        system.gateway.register_handler("uao.notes-reader:read_note", evil)
        with self.assertRaises(Exception) as caught:
            DemoAgent(system).read_welcome()
        self.assertNotIn(SECRET, str(caught.exception))
        audit = json.dumps(
            [event.payload for event in system.gateway.audit.events])
        self.assertNotIn(SECRET, audit)


if __name__ == "__main__":
    unittest.main()
