"""Q3 human_signer: one signing layer, backend from registry.

The textual guard is the directive's: no direct human HMAC
signing remains in cli.py (``sign_envelope|hmac.new`` absent);
every human envelope producer goes through
``uao.human_signer.sign`` and the backend is chosen by the
signer's registered ``key_alg``, never by sniffing the key
file.  A mismatch between the registered algorithm and the
key file refuses explicitly, naming both.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.errors import UAOError  # noqa: E402
from uao.human_signer import (  # noqa: E402
    ED25519_ALG, HMAC_ALG, HMAC_ONLY_PURPOSES, sign)
from uao.models import Identity  # noqa: E402


def _write_key(path: Path, data: bytes) -> str:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return str(path)


class HumanSignerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.hmac_key = _write_key(
            self.root / "human.key", secrets.token_bytes(32))
        self.ssh_key = str(self.root / "human-ssh")
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "",
             "-f", self.ssh_key],
            check=True, capture_output=True)
        self.owner = Identity(id="vooo", kind="human")

    def tearDown(self):
        self.tmp.cleanup()

    def test_cli_has_no_direct_human_hmac_signing(self):
        # Q3 textual guard, exactly as the directive states it.
        source = (ROOT / "src" / "uao" / "cli.py").read_text(
            encoding="utf-8")
        self.assertNotIn("sign_envelope", source)
        self.assertNotIn("hmac.new", source)

    def test_registered_ed25519_with_hmac_file_refuses(self):
        with self.assertRaises(UAOError) as caught:
            sign("approval", {"approval_id": "a1"},
                 signer=self.owner, key_file=self.hmac_key,
                 registered_alg=ED25519_ALG)
        self.assertIn("mismatch", str(caught.exception))
        self.assertIn("vooo", str(caught.exception))

    def test_registered_hmac_with_ssh_file_refuses(self):
        with self.assertRaises(UAOError) as caught:
            sign("approval", {"approval_id": "a1"},
                 signer=self.owner, key_file=self.ssh_key,
                 registered_alg=HMAC_ALG)
        self.assertIn("mismatch", str(caught.exception))

    def test_registered_ed25519_signs_sshsig_namespace(self):
        envelope = sign(
            "plan_approval_revoke",
            {"plan_approval_id": "plan-approval-x",
             "plan_approval_digest": "sha256:abc"},
            signer=self.owner, key_file=self.ssh_key,
            registered_alg=ED25519_ALG)
        self.assertEqual(envelope["algorithm"], ED25519_ALG)
        self.assertEqual(envelope["purpose"],
                         "plan_approval_revoke")
        self.assertIn("BEGIN SSH SIGNATURE",
                      envelope["signature"])

    def test_registered_hmac_signs_hmac_envelope(self):
        envelope = sign(
            "approval", {"approval_id": "a1"},
            signer=self.owner, key_file=self.hmac_key,
            registered_alg=HMAC_ALG)
        self.assertEqual(envelope["algorithm"], "HMAC-SHA256")

    def test_hmac_only_purposes_declared(self):
        # STOP list is declared, and an Ed25519 human cannot be
        # silently downgraded for an HMAC-only purpose.
        self.assertEqual(HMAC_ONLY_PURPOSES, ("admin_join",))
        with self.assertRaises(UAOError):
            sign("admin_join", {"principal_id": "vooo"},
                 signer=self.owner, key_file=self.ssh_key,
                 registered_alg=ED25519_ALG)

    def test_generic_sign_command_writes_envelope(self):
        payload = self.root / "payload.json"
        payload.write_text(json.dumps(
            {"plan_approval_id": "plan-approval-x",
             "plan_approval_digest": "sha256:abc"}),
            encoding="utf-8")
        out = self.root / "envelope.json"
        result = subprocess.run(
            [sys.executable, "-m", "uao", "sign",
             "--purpose", "plan_approval_revoke",
             "--payload", str(payload), "--signer", "vooo",
             "--key-file", self.ssh_key, "--out", str(out)],
            cwd=ROOT, capture_output=True, text=True,
            env={**os.environ,
                 "PYTHONPATH": str(ROOT / "src")})
        self.assertEqual(result.returncode, 0, result.stderr)
        envelope = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(envelope["purpose"],
                         "plan_approval_revoke")
        self.assertEqual(envelope["algorithm"], ED25519_ALG)
        report = json.loads(result.stdout)
        self.assertEqual(report["namespace"],
                         "uao-plan_approval_revoke")


if __name__ == "__main__":
    unittest.main()
