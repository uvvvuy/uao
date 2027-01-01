"""One signing layer for every human envelope (round 6 Q3, X3).

Before this module the CLI produced most human envelopes with
direct HMAC signing even for humans registered Ed25519, so a
rotated owner/approver could not actually operate from the CLI
and the kernel could still mint their acts.  Now every human
envelope producer goes through :func:`sign` (or
:func:`sign_bootstrap` for the bootstrap document shape), which
has exactly two backends:

- ``sshsig``: ``ssh-keygen -Y sign -n uao-<purpose>`` in the
  human's own process.  uao contains no Ed25519 signing code
  and never reads the private key bytes.
- ``hmac``: the legacy symmetric envelope, confined to humans
  still registered ``hmac-sha256`` (declared migration), to
  simulated principals, and to the declared HMAC-only purposes
  below.

The backend is chosen from the signer's *registered*
``key_alg`` -- looked up in the state registry by
:func:`sign_for_state` -- never from the key file's type.  A
key file that does not match the registered algorithm refuses
explicitly, naming both, instead of silently downgrading an
Ed25519 human to an HMAC envelope the kernel could have made.
Only when no registry is available at all (offline document
signing without ``--state``: plan approval, bootstrap, the
generic ``uao sign``) is the file type consulted, and even
then the kernel verifies the envelope against the registered
algorithm when the document is used, so a mismatch refuses
there; passing ``--state`` makes the CLI refuse up front.

STOP (declared, counted in ``status.hmac_only_purposes``):
``admin_join`` remains HMAC-only.  The joining founder is by
definition unenrolled and the credential being enrolled is
the HMAC key itself; they rotate to Ed25519 immediately after
joining, and the join artifact is then superseded by that
rotation in external verification.  Every other human purpose
-- request approval first, then actor binding, enrollment,
reconciliation, and the rest -- signs SSHSIG for an Ed25519
human.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .canonical import canonical_json, digest, strict_json_loads
from .errors import IdentityError, UAOError
from .models import Identity
from .vault import IdentityKeyring, key_file_bytes

ED25519_ALG = "ed25519-sshsig"
HMAC_ALG = "hmac-sha256"

# Purposes that cannot move to SSHSIG yet (Q3 STOP): named in
# status.hmac_only_purposes and STATUS.md, and their artifacts
# count as hmac_backed in verify-external until superseded by
# the signer's rotation.  No silent exceptions.
HMAC_ONLY_PURPOSES: tuple[str, ...] = ("admin_join",)

_PURPOSE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
# Envelope lifetimes: one hour, except documents that are
# signed once and carried (plan approval, audit anchor).
_LONG_TTL_PURPOSES = frozenset({"plan_approve", "audit-anchor"})
_MAX_TTL_SECONDS = 3600
_MAX_LONG_TTL_SECONDS = 31 * 24 * 3600


def _check_purpose(purpose: str) -> str:
    if not isinstance(purpose, str) or not _PURPOSE_RE.match(purpose):
        raise UAOError(f"invalid signing purpose: {purpose!r}")
    return purpose


def _check_ttl(purpose: str, ttl_seconds: int) -> int:
    cap = (_MAX_LONG_TTL_SECONDS if purpose in _LONG_TTL_PURPOSES
           else _MAX_TTL_SECONDS)
    if isinstance(ttl_seconds, bool) \
            or not isinstance(ttl_seconds, (int, float)) \
            or not 0 < ttl_seconds <= cap:
        raise UAOError(
            f"envelope ttl_seconds must be 1..{cap} for purpose "
            f"{purpose!r}")
    return int(ttl_seconds)


def registered_principal(
        state_path: str | Path | None,
        principal_id: str) -> dict[str, Any] | None:
    """Registry row for one principal, read raw from the state.

    Read-only and MAC-free by design: this only decides which
    signing backend the human's own CLI uses.  Authority is
    still decided by the kernel, which verifies the envelope
    against its MAC-signed registry; a forged row here can at
    most make the CLI pick a backend the kernel then refuses.
    """
    if not state_path:
        return None
    path = Path(state_path).expanduser()
    if not path.is_file():
        return None
    uri = f"file:{quote(str(path.resolve()))}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    except sqlite3.Error:
        return None
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "principals" not in tables:
            return None
        for (payload_json,) in conn.execute(
                "SELECT payload_json FROM principals"):
            try:
                record = strict_json_loads(payload_json)
            except ValueError:  # silent-ok: unparseable row skipped here; MAC/chain verification judges it
                continue
            if isinstance(record, dict) \
                    and record.get("id") == principal_id:
                return record
        return None
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def registered_key_alg(
        state_path: str | Path | None,
        principal_id: str) -> str | None:
    record = registered_principal(state_path, principal_id)
    if record is None:
        return None
    return str(record.get("key_alg") or HMAC_ALG)


def _key_file_kind(key_file: str | Path) -> str:
    """``ssh`` for an OpenSSH private key file, else ``hmac``."""
    path = Path(key_file).expanduser()
    if path.is_symlink():
        raise UAOError(f"refusing symlinked key file: {path}")
    try:
        info = path.stat()
    except OSError as exc:
        raise UAOError(f"key file unreadable: {path}: {exc}") from None
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise UAOError(f"key file {path} must have 0600 permissions")
    head = path.read_bytes()[:4096]
    return "ssh" if b"PRIVATE KEY" in head else "hmac"


def _resolve_alg(*, purpose: str, signer_id: str,
                 key_file: str | Path | None,
                 key_bytes: bytes | None,
                 registered_alg: str | None,
                 declared_alg: str | None) -> str:
    """Backend from the registered algorithm, never the file.

    The file type is consulted only to *check* it against the
    registered/declared algorithm (mismatch = explicit
    refusal), or -- offline, with no registry and no declared
    algorithm -- to infer what the human handed us, in which
    case the kernel remains the mismatch check at use time.
    """
    if registered_alg and declared_alg \
            and registered_alg != declared_alg:
        raise UAOError(
            f"key_alg mismatch: signer {signer_id!r} is "
            f"registered {registered_alg} but {declared_alg} was "
            "declared for this signing; refusing")
    alg = registered_alg or declared_alg
    if alg is not None and alg not in {ED25519_ALG, HMAC_ALG}:
        raise UAOError(
            f"signer {signer_id!r} has unknown registered "
            f"key_alg {alg!r}; refusing to sign")
    if purpose in HMAC_ONLY_PURPOSES and alg == ED25519_ALG:
        raise UAOError(
            f"purpose {purpose!r} is declared HMAC-only "
            "(status.hmac_only_purposes): the joining founder "
            "enrolls an HMAC key and rotates to Ed25519 after "
            "joining; an SSHSIG envelope cannot be verified for "
            "an unenrolled signer")
    if key_bytes is not None:
        if alg == ED25519_ALG:
            raise UAOError(
                f"key material mismatch: signer {signer_id!r} is "
                f"registered {ED25519_ALG} but raw HMAC key bytes "
                "were supplied; refusing to downgrade an Ed25519 "
                "human to an HMAC envelope")
        return alg or HMAC_ALG
    if key_file is None:
        raise UAOError("signing requires a key file")
    file_kind = _key_file_kind(key_file)
    if alg is None:
        # Offline signing with no registry to consult (plan
        # approval / bootstrap / generic sign without --state).
        return ED25519_ALG if file_kind == "ssh" else HMAC_ALG
    expected_kind = "ssh" if alg == ED25519_ALG else "hmac"
    if file_kind != expected_kind:
        source = ("registered" if registered_alg else "declared")
        raise UAOError(
            f"key file type mismatch: signer {signer_id!r} is "
            f"{source} key_alg={alg} but key file {key_file} is "
            f"a{'n SSH private key' if file_kind == 'ssh' else ' raw HMAC key'}; "
            "the signing backend comes from the registered "
            "key_alg, not the file type -- pass the key file "
            "matching the registered algorithm")
    return alg


def _unsigned_envelope(*, signer: Identity, purpose: str,
                       payload: dict[str, Any], algorithm: str,
                       ttl_seconds: int) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "kind": "uao-signed-envelope",
        "algorithm": algorithm,
        "signer_id": signer.id,
        "signer_kind": signer.kind,
        "tenant_id": signer.tenant_id,
        "deployment_id": signer.deployment_id,
        "purpose": purpose,
        "payload": payload,
        "payload_digest": digest(payload),
        "nonce": uuid.uuid4().hex,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(
            seconds=ttl_seconds)).isoformat(),
        "key_version": 1,
    }


def _sshsig_sign(unsigned: dict[str, Any], *, purpose: str,
                 key_file: str | Path) -> dict[str, Any]:
    """OpenSSH signs the canonical unsigned envelope (P7)."""
    message = canonical_json(unsigned).encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="uao-sshsig-") as tmp:
        message_path = Path(tmp) / "message"
        message_path.write_bytes(message)
        proc = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(key_file),
             "-n", f"uao-{purpose}", str(message_path)],
            capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise IdentityError(
                "ssh-keygen -Y sign failed: "
                + (proc.stderr or proc.stdout)[-500:])
        envelope = dict(unsigned)
        envelope["signature"] = Path(
            str(message_path) + ".sig").read_text(encoding="utf-8")
    return envelope


def _hmac_key_bytes(key_file: str | Path | None,
                    key_bytes: bytes | None) -> bytes:
    if key_bytes is not None:
        key = bytes(key_bytes)
    else:
        key = key_file_bytes(Path(key_file).read_bytes())
    if len(key) < 32:
        raise UAOError(
            "identity key file must contain at least 32 bytes")
    return key


def sign(purpose: str, payload: dict[str, Any], *,
         signer: Identity,
         key_file: str | Path | None = None,
         key_bytes: bytes | None = None,
         registered_alg: str | None = None,
         declared_alg: str | None = None,
         ttl_seconds: int = 300) -> dict[str, Any]:
    """One human envelope: ``sign(purpose, payload) -> envelope``.

    The backend follows the signer's registered ``key_alg``
    (see module docstring); ``key_bytes`` is the declared
    in-process HMAC form for simulated/orchestrator callers
    who already hold the key material under a declared
    delegation, never for an Ed25519 human.
    """
    _check_purpose(purpose)
    if not isinstance(payload, dict):
        raise UAOError("envelope payload must be an object")
    ttl = _check_ttl(purpose, ttl_seconds)
    alg = _resolve_alg(
        purpose=purpose, signer_id=signer.id, key_file=key_file,
        key_bytes=key_bytes, registered_alg=registered_alg,
        declared_alg=declared_alg)
    if alg == ED25519_ALG:
        return _sshsig_sign(
            _unsigned_envelope(
                signer=signer, purpose=purpose, payload=payload,
                algorithm=ED25519_ALG, ttl_seconds=ttl),
            purpose=purpose, key_file=key_file)
    keyring = IdentityKeyring()
    keyring.load_signing_key(
        signer, _hmac_key_bytes(key_file, key_bytes))
    return keyring.sign(
        signer=signer, purpose=purpose, payload=payload,
        ttl_seconds=ttl)


def sign_for_state(purpose: str, payload: dict[str, Any], *,
                   signer: Identity,
                   key_file: str | Path,
                   state_path: str | Path | None,
                   ttl_seconds: int = 300) -> dict[str, Any]:
    """Sign with the backend the state registry says is theirs."""
    return sign(
        purpose, payload, signer=signer, key_file=key_file,
        registered_alg=registered_key_alg(state_path, signer.id),
        ttl_seconds=ttl_seconds)


def sign_bootstrap(payload: dict[str, Any], *,
                   signer_id: str, signer_kind: str, role: str,
                   key_file: str | Path | None = None,
                   key_bytes: bytes | None = None,
                   registered_alg: str | None = None,
                   declared_alg: str | None = None,
                   ) -> dict[str, Any]:
    """Bootstrap signature envelope (its own document shape).

    Same backend rule as :func:`sign`: registered ``key_alg``
    decides, file type only checks.  Namespace
    ``uao-bootstrap`` for SSHSIG.
    """
    if role not in {"owner", "approver"}:
        raise UAOError(f"bootstrap role invalid: {role!r}")
    alg = _resolve_alg(
        purpose="bootstrap", signer_id=signer_id,
        key_file=key_file, key_bytes=key_bytes,
        registered_alg=registered_alg, declared_alg=declared_alg)
    envelope: dict[str, Any] = {
        "kind": "uao-bootstrap-signature",
        "algorithm": ("HMAC-SHA256" if alg == HMAC_ALG
                      else ED25519_ALG),
        "signer_id": signer_id,
        "signer_kind": signer_kind,
        "role": role,
        "purpose": "bootstrap",
        "payload_digest": digest({"bootstrap_payload": payload}),
    }
    if alg == ED25519_ALG:
        return _sshsig_sign(
            envelope, purpose="bootstrap", key_file=key_file)
    envelope["signature"] = hmac.new(
        _hmac_key_bytes(key_file, key_bytes),
        canonical_json(envelope).encode("utf-8"),
        hashlib.sha256).hexdigest()
    return envelope


def ssh_public_key(key_file: str | Path) -> bytes:
    """Raw Ed25519 public key for an SSH private key file.

    Derived by OpenSSH (``ssh-keygen -y``); uao never reads the
    private bytes.  Used to check a launching human's key
    against the registered public key before a kernel starts.
    """
    from .kernel.ed25519_verify import (
        SignatureError, parse_ssh_public_key)
    proc = subprocess.run(
        ["ssh-keygen", "-y", "-f", str(key_file)],
        capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise IdentityError(
            "ssh-keygen -y failed (not an SSH private key?): "
            + (proc.stderr or proc.stdout)[-500:])
    try:
        return parse_ssh_public_key(proc.stdout)
    except SignatureError as exc:
        raise IdentityError(str(exc)) from exc


def is_ssh_key_file(key_file: str | Path) -> bool:
    try:
        return _key_file_kind(key_file) == "ssh"
    except UAOError:
        return False
