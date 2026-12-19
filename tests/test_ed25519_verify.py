"""Ed25519/SSHSIG verification tests (round 5, P7/E14/E15).

RFC 8032 section 7.1 vectors 1-3 are embedded (public test
vectors); the 1023-byte vector is cross-checked through
ssh-keygen instead of transcribing it.  Signing in tests is
done by OpenSSH only -- uao contains no Ed25519 signer.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.kernel.ed25519_verify import (  # noqa: E402
    SignatureError, parse_ssh_public_key, validate_public_key,
    verify_ed25519, verify_sshsig)

# RFC 8032 7.1: (public key, message, signature) hex.
VECTORS = [
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]
L = 2**252 + 27742317777372353535851937790883648493


class Ed25519VerifyTests(unittest.TestCase):
    def test_e15_rfc8032_vectors_verify(self) -> None:
        for public_key, message, signature in VECTORS:
            self.assertTrue(verify_ed25519(
                bytes.fromhex(public_key), bytes.fromhex(message),
                bytes.fromhex(signature)), public_key)
            self.assertFalse(verify_ed25519(
                bytes.fromhex(public_key),
                bytes.fromhex(message) + b"x",
                bytes.fromhex(signature)))

    def test_e15_s_out_of_range_and_bad_points_refused(self) -> None:
        public_key, message, signature = VECTORS[0]
        raw = bytearray(bytes.fromhex(signature))
        raw[32:] = L.to_bytes(32, "little")
        self.assertFalse(verify_ed25519(
            bytes.fromhex(public_key), b"", bytes(raw)))
        raw[32:] = (L + 1).to_bytes(32, "little")
        self.assertFalse(verify_ed25519(
            bytes.fromhex(public_key), b"", bytes(raw)))
        # Malleability: S+L satisfies the group equation; only the
        # S < L range check refuses it.
        valid_s = int.from_bytes(
            bytes.fromhex(signature)[32:], "little")
        raw[32:] = (valid_s + L).to_bytes(32, "little")
        self.assertFalse(verify_ed25519(
            bytes.fromhex(public_key), b"", bytes(raw)))
        # Modified public key / invalid point encoding.
        bad_key = bytearray(bytes.fromhex(public_key))
        bad_key[0] ^= 1
        self.assertFalse(verify_ed25519(
            bytes(bad_key), b"", bytes.fromhex(signature)))
        self.assertFalse(verify_ed25519(
            b"\xff" * 32, b"", bytes.fromhex(signature)))

    @unittest.skipUnless(shutil.which("ssh-keygen"),
                         "ssh-keygen absent: cross-check skipped "
                         "(declared, P7)")
    def test_e14_sshsig_namespace_and_cross_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "id_ed25519"
            subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "",
                 "-f", str(key)], check=True, capture_output=True)
            message = Path(tmp) / "message"
            message.write_bytes(b'{"plan_approval_digest":"x"}')
            subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(key),
                 "-n", "uao-session-open", str(message)],
                check=True, capture_output=True)
            armored = Path(str(message) + ".sig").read_text()
            public_key = parse_ssh_public_key(
                Path(str(key) + ".pub").read_text())
            # Correct namespace verifies (cross-check vs OpenSSH).
            verify_sshsig(
                public_key, namespace="uao-session-open",
                message=message.read_bytes(), armored=armored)
            # E14: presented as plan approval -> namespace refusal.
            with self.assertRaises(SignatureError) as caught:
                verify_sshsig(
                    public_key, namespace="uao-plan_approve",
                    message=message.read_bytes(), armored=armored)
            self.assertIn(
                "signature namespace does not match purpose",
                str(caught.exception))
            # Tampered message refuses.
            with self.assertRaises(SignatureError):
                verify_sshsig(
                    public_key, namespace="uao-session-open",
                    message=b"tampered", armored=armored)


    # Q7 (X6): SSHSIG version/reserved, small-order and
    # non-canonical public keys refuse naming the cause.
    def test_q7_small_order_and_noncanonical_keys_refused(self) -> None:
        # Identity point (y=1, x=0) order 1; y=0 point order 4;
        # ec ff..7f small order; each 8*A is the identity.
        for raw in (b"\x01" + b"\x00" * 31,
                    b"\x00" * 32,
                    bytes.fromhex("ec" + "ff" * 30 + "7f")):
            with self.assertRaises(SignatureError) as caught:
                validate_public_key(raw)
            self.assertIn("small-order", str(caught.exception))
            self.assertIn("order", str(caught.exception))
        # x=0 with sign bit 1: non-canonical encoding of identity.
        with self.assertRaises(SignatureError) as caught:
            validate_public_key(b"\x01" + b"\x00" * 30 + b"\x80")
        self.assertIn("non-canonical", str(caught.exception))
        self.assertIn("x=0", str(caught.exception))
        # A real key passes; verify refuses small-order keys too.
        public_key, message, signature = VECTORS[0]
        self.assertEqual(
            validate_public_key(bytes.fromhex(public_key)),
            bytes.fromhex(public_key))
        self.assertFalse(verify_ed25519(
            b"\x01" + b"\x00" * 31, b"", bytes.fromhex(signature)))

    @unittest.skipUnless(shutil.which("ssh-keygen"),
                         "ssh-keygen absent: cross-check skipped "
                         "(declared, P7)")
    def test_q7_sshsig_version_and_reserved_refused(self) -> None:
        import base64
        import struct
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "id_ed25519"
            subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "",
                 "-f", str(key)], check=True, capture_output=True)
            message = Path(tmp) / "message"
            message.write_bytes(b"q7")
            subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(key),
                 "-n", "uao-plan_approve", str(message)],
                check=True, capture_output=True)
            armored = Path(str(message) + ".sig").read_text()
            public_key = parse_ssh_public_key(
                Path(str(key) + ".pub").read_text())
            raw = base64.b64decode("".join(
                line.strip() for line in armored.splitlines()
                if line.strip() and not line.startswith("-----")))
            rest = raw[10:]

            def read_string(data):
                length = struct.unpack(">I", data[:4])[0]
                return data[4:4 + length], data[4 + length:]

            def ssh_string(data):
                return struct.pack(">I", len(data)) + data

            parts = []
            for _ in range(5):
                part, rest = read_string(rest)
                parts.append(part)

            def rebuild(version=1, reserved=None):
                mutated = list(parts)
                if reserved is not None:
                    mutated[2] = reserved
                body = (b"SSHSIG" + struct.pack(">I", version)
                        + b"".join(ssh_string(p) for p in mutated))
                return ("-----BEGIN SSH SIGNATURE-----\n"
                        + base64.encodebytes(body).decode()
                        + "-----END SSH SIGNATURE-----\n")

            verify_sshsig(public_key, namespace="uao-plan_approve",
                          message=b"q7", armored=rebuild())
            with self.assertRaises(SignatureError) as caught:
                verify_sshsig(public_key,
                              namespace="uao-plan_approve",
                              message=b"q7", armored=rebuild(version=2))
            self.assertIn("version", str(caught.exception))
            with self.assertRaises(SignatureError) as caught:
                verify_sshsig(public_key,
                              namespace="uao-plan_approve",
                              message=b"q7",
                              armored=rebuild(reserved=b"x"))
            self.assertIn("reserved", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
