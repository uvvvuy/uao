"""Ed25519 verification only (round 5, P7): RFC 8032 + SSHSIG.

Humans sign outside the machine with OpenSSH
(``ssh-keygen -Y sign -n uao-<purpose>``); the kernel holds only
the public key and verifies.  There is deliberately no signing
code here and no secret material: verification touches public
data, so constant-time behaviour is not required.  Standard
library only.

Strictness (E14/E15): S must be < L, public-key and R points
must decode to valid curve points, the SSHSIG namespace must
equal the expected ``uao-<purpose>`` exactly, and the hash
algorithm must be sha512 or sha256.

Round 6 Q7 (X6): the SSHSIG version must be exactly 1 and its
reserved field empty; a public key whose point has small order
(8*A is the identity) is refused at registration, as is the
non-canonical encoding x=0 with the sign bit set.  None of
these forged another signer's signature before; they weakened
non-repudiation, so they now refuse naming the cause.
"""

from __future__ import annotations

import base64
import hashlib
import struct

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


class SignatureError(ValueError):
    """An Ed25519/SSHSIG signature or key failed verification."""


def _xrecover(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P:
        x = x * _I % _P
    if (x * x - xx) % _P:
        return None
    if x == 0:
        return 0
    if x & 1 != sign:
        x = _P - x
    return x


def _decode_point(data: bytes):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y, sign)
    if x is None:
        return None
    if x == 0 and sign == 1:
        # Q7: non-canonical encoding (x=0 has no sign); the same
        # point must not have two accepted encodings.
        return None
    return (x, y, 1, x * y % _P)


def _add(point, other):
    x1, y1, z1, t1 = point
    x2, y2, z2, t2 = other
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * _D * t1 * t2 % _P
    d = 2 * z1 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(scalar: int, point):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


_BASE_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE_X = _xrecover(_BASE_Y, 0)
_BASE = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % _P)


def _points_equal(left, right) -> bool:
    return ((left[0] * right[2] - right[0] * left[2]) % _P == 0
            and (left[1] * right[2] - right[1] * left[2]) % _P == 0)


_IDENTITY = (0, 1, 1, 0)


def validate_public_key(public_key: bytes) -> bytes:
    """Q7 registration strictness for an Ed25519 public key.

    Refuses (naming the cause) a non-canonical encoding
    (x=0 with sign bit 1), a point not on the curve, and a
    small-order point (8*A is the identity: orders 1/2/4/8,
    whose signatures anyone can produce).  Returns the key.
    """
    if len(public_key) != 32:
        raise SignatureError(
            "ed25519 public key must be 32 bytes")
    y = int.from_bytes(public_key, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y, sign) if y < _P else None
    if x is not None and x == 0 and sign == 1:
        raise SignatureError(
            "non-canonical ed25519 public key encoding: "
            "x=0 with sign bit 1")
    point = _decode_point(public_key)
    if point is None:
        raise SignatureError("public key point is not on the curve")
    if _points_equal(_mul(8, point), _IDENTITY):
        raise SignatureError(
            "small-order ed25519 public key refused: 8*A is "
            "the identity point (small order)")
    return public_key


def verify_ed25519(public_key: bytes, message: bytes,
                   signature: bytes) -> bool:
    """RFC 8032 verification; False on any malformed input."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        validate_public_key(public_key)
    except SignatureError:
        return False
    point_a = _decode_point(public_key)
    point_r = _decode_point(signature[:32])
    scalar_s = int.from_bytes(signature[32:], "little")
    if point_a is None or point_r is None or scalar_s >= _L:
        return False
    digest = hashlib.sha512(
        signature[:32] + public_key + message).digest()
    challenge = int.from_bytes(digest, "little") % _L
    return _points_equal(
        _mul(scalar_s, _BASE),
        _add(point_r, _mul(challenge, point_a)))


def _read_string(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < 4:
        raise SignatureError("truncated SSH string")
    length = struct.unpack(">I", data[:4])[0]
    if length > len(data) - 4:
        raise SignatureError("truncated SSH string")
    return data[4:4 + length], data[4 + length:]


def _ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def parse_ssh_public_key(text: str) -> bytes:
    """Raw 32-byte Ed25519 key from an OpenSSH .pub line/blob."""
    parts = text.strip().split()
    blob = None
    for part in parts:
        try:
            candidate = base64.b64decode(part, validate=True)
        except ValueError:  # binascii.Error is a ValueError silent-ok: named best-effort path; failure is judged elsewhere
            continue
        if candidate.startswith(b"\x00\x00\x00\x0bssh-ed25519"):
            blob = candidate
            break
    if blob is None:
        raise SignatureError(
            "not an ssh-ed25519 public key")
    algorithm, rest = _read_string(blob)
    if algorithm != b"ssh-ed25519":
        raise SignatureError("public key algorithm is not ssh-ed25519")
    key, rest = _read_string(rest)
    if len(key) != 32 or rest:
        raise SignatureError("malformed ssh-ed25519 public key")
    # Q7: small-order / non-canonical keys refuse at parse, so
    # every enrollment path that parses a .pub file refuses.
    return validate_public_key(key)


def parse_sshsig(armored: str) -> dict:
    """Parse an armored SSHSIG; fields are claims until verified."""
    lines = [line.strip() for line in armored.strip().splitlines()
             if line.strip() and not line.startswith("-----")]
    try:
        raw = base64.b64decode("".join(lines), validate=True)
    except Exception as exc:
        raise SignatureError("SSHSIG is not valid base64") from exc
    if raw[:6] != b"SSHSIG" or len(raw) < 10:
        raise SignatureError("missing SSHSIG magic")
    version = struct.unpack(">I", raw[6:10])[0]
    if version != 1:
        raise SignatureError(
            f"SSHSIG version must be 1, got version {version}")
    rest = raw[10:]  # magic + version (uint32)
    public_blob, rest = _read_string(rest)
    namespace, rest = _read_string(rest)
    reserved, rest = _read_string(rest)
    if reserved:
        raise SignatureError(
            "SSHSIG reserved field must be empty, got "
            f"{len(reserved)} reserved byte(s)")
    hash_algorithm, rest = _read_string(rest)
    signature_blob, rest = _read_string(rest)
    if rest:
        raise SignatureError("trailing bytes in SSHSIG")
    algorithm, key_rest = _read_string(public_blob)
    if algorithm != b"ssh-ed25519":
        raise SignatureError("SSHSIG key algorithm is not ssh-ed25519")
    public_key, key_rest = _read_string(key_rest)
    sig_algorithm, sig_rest = _read_string(signature_blob)
    if sig_algorithm != b"ssh-ed25519":
        raise SignatureError(
            "SSHSIG signature algorithm is not ssh-ed25519")
    signature, sig_rest = _read_string(sig_rest)
    if key_rest or sig_rest:
        raise SignatureError("trailing bytes in SSHSIG key/signature")
    return {
        "public_key": public_key,
        "namespace": namespace.decode("utf-8", "strict"),
        "hash_algorithm": hash_algorithm.decode("ascii", "strict"),
        "signature": signature,
    }


def verify_sshsig(public_key: bytes, *, namespace: str,
                  message: bytes, armored: str) -> None:
    """Verify an SSHSIG for exactly this key/namespace/message.

    Raises SignatureError naming the failure; the namespace
    message is the E14 contract text.
    """
    parsed = parse_sshsig(armored)
    if parsed["namespace"] != namespace:
        raise SignatureError(
            "signature namespace does not match purpose: "
            f"{parsed['namespace']!r} != {namespace!r}")
    if parsed["hash_algorithm"] not in {"sha512", "sha256"}:
        raise SignatureError(
            "SSHSIG hash algorithm must be sha512 or sha256: "
            f"{parsed['hash_algorithm']!r}")
    if parsed["public_key"] != public_key:
        raise SignatureError(
            "SSHSIG public key does not match the enrolled key")
    signed = (
        b"SSHSIG" + _ssh_string(namespace.encode("utf-8"))
        + _ssh_string(b"")
        + _ssh_string(parsed["hash_algorithm"].encode("ascii"))
        + _ssh_string(hashlib.new(
            parsed["hash_algorithm"], message).digest()))
    if not verify_ed25519(public_key, signed, parsed["signature"]):
        raise SignatureError("Ed25519 signature verification failed")
