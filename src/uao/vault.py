"""Local secret broker and HMAC identity envelopes (standard library only).

Honest scope: this is a local, single-host vault, not a KMS/HSM.  Secret
values are encrypted at rest with a password/key-file derived key using
PBKDF2-HMAC-SHA256 and an encrypt-then-MAC construction (HMAC-SHA256
counter-mode keystream + HMAC tag, verified before decryption).  It
protects a stolen vault file when the password/key file is elsewhere; it
does not protect against a compromised live process or host.  Production
should replace this module with a managed KMS/HSM behind the same broker
contract.

Only references (``secret://name``) and scoped grants travel through the
registry, context packs, manifests, and audit payloads.  Raw values exist
only inside a short-lived lease, are registered for process-local
scrubbing, and are injected at the last moment into an HTTP header or a
subprocess environment variable chosen by trusted adapter code.
"""

from __future__ import annotations

import base64
import copy
import fcntl
import hashlib
import hmac
import json
import os
import secrets as _secrets
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterator

from .canonical import canonical_json, digest, register_secret_value, scrub_text, strict_json_loads
from .errors import IdentityError, SecretError, ValidationError
from .models import Identity, utcnow


def key_file_bytes(raw: bytes) -> bytes:
    """Bytes of a raw key file, tolerating one trailing newline.

    A raw 32-byte key may itself end in CR/LF; stripping blindly
    would shorten and change it.  Only strip a trailing CRLF/LF
    when what remains is still at least 32 bytes (the text-file
    convention), otherwise keep the file bytes exactly.
    """
    stripped = raw.rstrip(b"\r\n")
    return stripped if len(stripped) >= 32 else raw

# L-02 (0.10.22): new writes use the current OWASP Password
# Storage Cheat Sheet recommendation for PBKDF2-HMAC-SHA256
# (600,000).  The previous value (240,000) is accepted at
# decryption time only, via this explicit allowlist, so vaults
# written before 0.10.22 still open; it is never written again.
# Any other iteration count is refused as tampered metadata --
# the count is not attacker-negotiable.  A legacy state blob is
# re-encrypted at 600,000 on the next save; a legacy per-secret
# blob stays at 240,000 until that secret is rotated/re-put.
_PBKDF2_ITERATIONS = 600_000
_PBKDF2_LEGACY_ITERATIONS = 240_000
_PBKDF2_ACCEPTED_ITERATIONS = frozenset(
    {_PBKDF2_ITERATIONS, _PBKDF2_LEGACY_ITERATIONS})
_REF_PREFIX = "secret://"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data.encode("ascii"))


def _derive_keys(password: bytes, salt: bytes,
                 iterations: int) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac(
        "sha256", password, salt, iterations, dklen=64
    )
    return material[:32], material[32:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(
            hmac.new(
                enc_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256
            ).digest()
        )
        counter += 1
    return bytes(out[:length])


def encrypt_blob(password: bytes, plaintext: bytes, *, aad: bytes = b"") -> dict[str, str]:
    salt = _secrets.token_bytes(16)
    nonce = _secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(
        password, salt, _PBKDF2_ITERATIONS)
    stream = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(
        mac_key, aad + salt + nonce + ciphertext, hashlib.sha256
    ).digest()
    return {
        "v": "1",
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": str(_PBKDF2_ITERATIONS),
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
        "tag": _b64(tag),
    }


def decrypt_blob(password: bytes, blob: dict[str, Any], *, aad: bytes = b"") -> bytes:
    # Explicit allowlist (L-02): the current count and the one
    # legacy count, in their exact canonical string forms only.
    # Anything else -- a downgrade to 1, an invented count, a
    # non-canonical spelling -- is tampered metadata, refused
    # before any key derivation.  Relabelling a legacy blob as
    # current (or the reverse) derives different keys and fails
    # the MAC below.
    accepted = {str(count) for count in _PBKDF2_ACCEPTED_ITERATIONS}
    if (
        not isinstance(blob, dict)
        or blob.get("v") != "1"
        or blob.get("kdf") != "pbkdf2-hmac-sha256"
        or blob.get("iterations") not in accepted
    ):
        raise SecretError("vault blob metadata is unsupported or tampered")
    iterations = int(blob["iterations"])
    try:
        salt = _unb64(str(blob["salt"]))
        nonce = _unb64(str(blob["nonce"]))
        ciphertext = _unb64(str(blob["ciphertext"]))
        tag = _unb64(str(blob["tag"]))
    except Exception as exc:
        raise SecretError("vault blob is malformed") from exc
    enc_key, mac_key = _derive_keys(password, salt, iterations)
    expected = hmac.new(
        mac_key, aad + salt + nonce + ciphertext, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(expected, tag):
        raise SecretError("vault unlock failed: wrong password/key or tampered data")
    stream = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def load_key_material(
    *,
    password: str | None = None,
    password_env: str | None = None,
    key_file: str | Path | None = None,
) -> bytes:
    """Resolve vault password from an explicit value, env var, or key file.

    Key files must not be group/world readable.  Raw passwords should not
    be passed on a command line; the CLI only accepts env/file sources.
    """
    if password:
        return password.encode("utf-8")
    if password_env:
        value = os.environ.get(password_env, "")
        if not value:
            raise SecretError(f"vault password env var is empty: {password_env}")
        return value.encode("utf-8")
    if key_file:
        path = Path(key_file).expanduser()
        if not path.is_file():
            raise SecretError(f"vault key file does not exist: {path}")
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise SecretError(
                f"vault key file permissions {oct(mode)} are too open; use 0600"
            )
        data = path.read_bytes().strip()
        if len(data) < 16:
            raise SecretError("vault key file must contain at least 16 bytes")
        return data
    raise SecretError("vault password, password_env, or key_file is required")


@dataclass
class SecretGrant:
    id: str
    secret_ref: str
    component_id: str
    operation_id: str
    actor_id: str = ""
    purpose: str = ""
    # Optional stronger context binding (empty = unbound legacy grant).
    tenant_id: str = ""
    deployment_id: str = ""
    component_version: str = ""
    manifest_digest: str = ""
    action_digest: str = ""
    expires_at: datetime = field(default_factory=lambda: utcnow() + timedelta(minutes=15))
    max_uses: int = 1
    uses: int = 0
    status: str = "active"  # active | revoked | exhausted
    created_at: datetime = field(default_factory=utcnow)

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "secret_ref": self.secret_ref,
            "component_id": self.component_id,
            "operation_id": self.operation_id,
            "actor_id": self.actor_id,
            "purpose": self.purpose,
            "tenant_id": self.tenant_id,
            "deployment_id": self.deployment_id,
            "component_version": self.component_version,
            "manifest_digest": self.manifest_digest,
            "action_digest": self.action_digest,
            "expires_at": self.expires_at.isoformat(),
            "max_uses": self.max_uses,
            "uses": self.uses,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
        }

    @classmethod
    def from_record(cls, data: dict[str, Any]) -> "SecretGrant":
        return cls(
            id=data["id"],
            secret_ref=data["secret_ref"],
            component_id=data["component_id"],
            operation_id=data["operation_id"],
            actor_id=data.get("actor_id", ""),
            purpose=data.get("purpose", ""),
            tenant_id=data.get("tenant_id", ""),
            deployment_id=data.get("deployment_id", ""),
            component_version=data.get("component_version", ""),
            manifest_digest=data.get("manifest_digest", ""),
            action_digest=data.get("action_digest", ""),
            expires_at=datetime.fromisoformat(str(data["expires_at"]).replace("Z", "+00:00")),
            max_uses=int(data.get("max_uses", 1)),
            uses=int(data.get("uses", 0)),
            status=data.get("status", "active"),
            created_at=datetime.fromisoformat(
                str(data.get("created_at", utcnow().isoformat())).replace("Z", "+00:00")
            ),
        )


@dataclass
class SecretLease:
    """Short-lived raw value.  Never log, persist, or put in arguments."""

    secret_ref: str
    version: int
    grant_id: str
    _value: str
    expires_at: float = field(default_factory=lambda: time.time() + 60)

    def reveal(self) -> str:
        if time.time() > self.expires_at:
            raise SecretError("secret lease expired")
        return self._value

    def bearer_header(self, name: str = "Authorization") -> dict[str, str]:
        return {name: f"Bearer {self.reveal()}"}

    def header(self, name: str) -> dict[str, str]:
        return {name: self.reveal()}

    def env(self, name: str) -> dict[str, str]:
        if not name.replace("_", "").isalnum() or name[:1].isdigit():
            raise ValidationError(f"invalid environment variable name: {name}")
        return {name: self.reveal()}

    def __repr__(self) -> str:  # never leak through logs/reprs
        return f"SecretLease(ref={self.secret_ref!r}, version={self.version}, value=[REDACTED])"


class SecretBroker:
    """Encrypted local vault + scoped, revocable, rotatable grants.

    ``path=None`` keeps an in-memory vault (tests/demo).  With a path,
    the *entire* state (secrets and grants) is one authenticated
    encrypted blob (v2): grant metadata is no longer plaintext that
    can be edited to revive a revoked/exhausted grant.  Every
    operation takes an inter-process file lock and reloads state
    first, so two broker instances cannot both spend ``max_uses`` or
    resurrect a revocation.  Writes are atomic + fsynced, 0600.
    Legacy v1 files are verified, loaded, and migrated to v2 on open.
    """

    def __init__(
        self,
        password: bytes,
        *,
        path: str | Path | None = None,
        audit: Callable[[str, dict[str, Any]], None] | None = None,
        create: bool = True,
    ) -> None:
        if len(password) < 8:
            raise SecretError("vault password/key must be at least 8 bytes")
        self._password = bytes(password)
        self.path = Path(path).expanduser() if path else None
        self.audit = audit
        self._lock = threading.RLock()
        self._txn_depth = 0
        self._secrets: dict[str, dict[str, Any]] = {}
        self._grants: dict[str, SecretGrant] = {}
        if self.path is not None:
            if not create and not self.path.is_file():
                # T-06: a read command on a mistyped path must
                # not silently mint an empty vault.
                raise SecretError(
                    f"vault file does not exist: {self.path} "
                    "(read commands never create a vault; "
                    "use vault put to create one)")
            with self._transaction():
                if self.path.is_file():
                    migrated = self._load()
                    if migrated:
                        self._save()
                elif create:
                    self._save()

    def __repr__(self) -> str:
        return f"SecretBroker(path={str(self.path)!r}, password=[REDACTED])"

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        """File lock + reload-before-use (CAS by serialisation)."""
        with self._lock:
            if self._txn_depth > 0 or self.path is None:
                self._txn_depth += 1
                try:
                    yield
                finally:
                    self._txn_depth -= 1
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            lock_path = self.path.with_name(self.path.name + ".lock")
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                if self.path.is_file():
                    self._load()
                self._txn_depth = 1
                try:
                    yield
                finally:
                    self._txn_depth = 0
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    # -- persistence ---------------------------------------------------
    def _load(self) -> bool:
        """Load state; return True if a legacy v1 file needs migration."""
        assert self.path is not None
        if self.path.is_symlink():
            raise SecretError("vault file is a symlink; refusing")
        mode = self.path.stat().st_mode & 0o777
        if mode & 0o077:
            raise SecretError(f"vault file permissions {oct(mode)} are too open; use 0600")
        try:
            data = strict_json_loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SecretError("vault file is unreadable or corrupt") from exc
        if not isinstance(data, dict) or data.get("kind") != "uao-local-vault":
            raise SecretError("unsupported vault file")
        if data.get("version") == 2:
            plaintext = decrypt_blob(
                self._password, data.get("state", {}), aad=b"uao-vault-state-v2"
            )
            try:
                state = strict_json_loads(plaintext.decode("utf-8"))
                secrets = state["secrets"]
                grants = state["grants"]
                if not isinstance(secrets, dict) or not isinstance(grants, dict):
                    raise ValueError
                parsed_grants = {
                    gid: SecretGrant.from_record(record)
                    for gid, record in grants.items()
                }
                if any(gid != grant.id for gid, grant in parsed_grants.items()):
                    raise ValueError
            except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
                raise SecretError("vault state is corrupt") from exc
            self._secrets = secrets
            self._grants = parsed_grants
            return False
        if data.get("version") == 1:
            decrypt_blob(self._password, data.get("check", {}), aad=b"uao-vault-check")
            try:
                self._secrets = dict(data.get("secrets", {}))
                self._grants = {
                    gid: SecretGrant.from_record(record)
                    for gid, record in dict(data.get("grants", {})).items()
                }
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise SecretError("vault state is corrupt") from exc
            return True
        raise SecretError("unsupported vault file version")

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        state = {
            "secrets": self._secrets,
            "grants": {gid: g.to_record() for gid, g in self._grants.items()},
        }
        payload = {
            "kind": "uao-local-vault",
            "version": 2,
            "state": encrypt_blob(
                self._password,
                json.dumps(state, ensure_ascii=False, sort_keys=True).encode("utf-8"),
                aad=b"uao-vault-state-v2",
            ),
            "limits_ar": "خزنة محلية مشفرة، ليست KMS/HSM إنتاجيًا",
        }
        tmp = self.path.with_name(self.path.name + f".tmp-{uuid.uuid4().hex}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(fd, 0o600)
            content = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            view = memoryview(content)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)
        dir_fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _audit(self, event: str, payload: dict[str, Any]) -> None:
        if self.audit is not None:
            self.audit(event, payload)

    @staticmethod
    def normalize_ref(ref: str) -> str:
        ref = ref.strip()
        name = ref[len(_REF_PREFIX):] if ref.startswith(_REF_PREFIX) else ref
        if not name or any(ch in name for ch in " \t\n\r\x00") or ".." in name:
            raise SecretError(f"invalid secret reference: {ref!r}")
        return _REF_PREFIX + name

    # -- secret lifecycle ------------------------------------------------
    def put(self, ref: str, value: str, *, actor: str = "operator") -> dict[str, Any]:
        ref = self.normalize_ref(ref)
        if not value:
            raise SecretError("secret value must not be empty")
        register_secret_value(value)
        with self._transaction():
            existing = self._secrets.get(ref)
            version = int(existing["version"]) + 1 if existing else 1
            self._secrets[ref] = {
                "version": version,
                "status": "active",
                "blob": encrypt_blob(
                    self._password, value.encode("utf-8"), aad=ref.encode()
                ),
                "updated_at": utcnow().isoformat(),
                "updated_by": actor,
            }
            self._save()
        self._audit("secret.stored", {"secret_ref": ref, "version": version, "actor": actor})
        return {"secret_ref": ref, "version": version, "status": "active"}

    def rotate(self, ref: str, new_value: str, *, actor: str = "operator") -> dict[str, Any]:
        ref = self.normalize_ref(ref)
        with self._transaction():
            if ref not in self._secrets:
                raise SecretError(f"unknown secret reference: {ref}")
        result = self.put(ref, new_value, actor=actor)
        self._audit("secret.rotated", {"secret_ref": ref, "version": result["version"]})
        return result

    def revoke_secret(self, ref: str, *, actor: str = "operator") -> None:
        ref = self.normalize_ref(ref)
        with self._transaction():
            entry = self._secrets.get(ref)
            if entry is None:
                raise SecretError(f"unknown secret reference: {ref}")
            entry["status"] = "revoked"
            entry["blob"] = encrypt_blob(self._password, b"", aad=ref.encode())
            for grant in self._grants.values():
                if grant.secret_ref == ref and grant.status == "active":
                    grant.status = "revoked"
            self._save()
        self._audit("secret.revoked", {"secret_ref": ref, "actor": actor})

    def list_refs(self) -> list[dict[str, Any]]:
        with self._transaction():
            return [
                {
                    "secret_ref": ref,
                    "version": int(entry["version"]),
                    "status": entry["status"],
                    "updated_at": entry.get("updated_at", ""),
                }
                for ref, entry in sorted(self._secrets.items())
            ]

    # -- grants & leases ---------------------------------------------------
    def grant(
        self,
        ref: str,
        *,
        component_id: str,
        operation_id: str,
        actor_id: str = "",
        purpose: str = "",
        ttl_seconds: int = 900,
        max_uses: int = 1,
        tenant_id: str = "",
        deployment_id: str = "",
        component_version: str = "",
        manifest_digest: str = "",
        action_digest: str = "",
    ) -> SecretGrant:
        ref = self.normalize_ref(ref)
        if ttl_seconds <= 0 or ttl_seconds > 86400 or max_uses <= 0:
            raise SecretError("grant ttl must be 1..86400s and max_uses positive")
        if not component_id.strip() or not operation_id.strip():
            raise SecretError("secret grant must name one component and operation")
        if not actor_id.strip() or actor_id.strip() == "*":
            raise SecretError("secret grant must name one specific actor (not '*')")
        with self._transaction():
            entry = self._secrets.get(ref)
            if entry is None or entry["status"] != "active":
                raise SecretError(f"secret is not active: {ref}")
            grant = SecretGrant(
                id=f"sgrant-{uuid.uuid4().hex[:16]}",
                secret_ref=ref,
                component_id=component_id,
                operation_id=operation_id,
                actor_id=actor_id.strip(),
                purpose=purpose,
                tenant_id=tenant_id,
                deployment_id=deployment_id,
                component_version=component_version,
                manifest_digest=manifest_digest,
                action_digest=action_digest,
                expires_at=utcnow() + timedelta(seconds=ttl_seconds),
                max_uses=max_uses,
            )
            self._grants[grant.id] = grant
            self._save()
        self._audit(
            "secret.granted",
            {
                "secret_ref": ref,
                "grant_id": grant.id,
                "component_id": component_id,
                "operation_id": operation_id,
                "actor_id": actor_id,
                "max_uses": max_uses,
            },
        )
        return grant

    def revoke_grant(self, grant_id: str) -> None:
        with self._transaction():
            grant = self._grants.get(grant_id)
            if grant is None:
                raise SecretError("unknown secret grant")
            grant.status = "revoked"
            self._save()
        self._audit("secret.grant_revoked", {"grant_id": grant_id})

    def lease(
        self,
        grant_id: str,
        *,
        component_id: str,
        operation_id: str,
        actor_id: str,
        tenant_id: str | None = None,
        deployment_id: str | None = None,
        component_version: str | None = None,
        manifest_digest: str | None = None,
        action_digest: str | None = None,
    ) -> SecretLease:
        with self._transaction():
            grant = self._grants.get(grant_id)
            if grant is None:
                raise SecretError("unknown secret grant")
            if grant.status != "active":
                raise SecretError(f"secret grant is {grant.status}")
            if utcnow() >= grant.expires_at:
                grant.status = "revoked"
                self._save()
                raise SecretError("secret grant expired")
            if grant.component_id != component_id or grant.operation_id != operation_id:
                raise SecretError("secret grant is scoped to a different capability/operation")
            if not grant.actor_id or grant.actor_id == "*" or grant.actor_id != actor_id:
                raise SecretError("secret grant is scoped to a different actor")
            for bound, presented, label in (
                (grant.tenant_id, tenant_id, "tenant"),
                (grant.deployment_id, deployment_id, "deployment"),
                (grant.component_version, component_version, "component version"),
                (grant.manifest_digest, manifest_digest, "manifest digest"),
                (grant.action_digest, action_digest, "action digest"),
            ):
                if bound and presented != bound:
                    raise SecretError(f"secret grant is bound to a different {label}")
            if grant.uses >= grant.max_uses:
                grant.status = "exhausted"
                self._save()
                raise SecretError("secret grant uses exhausted")
            entry = self._secrets.get(grant.secret_ref)
            if entry is None or entry["status"] != "active":
                raise SecretError("secret was revoked")
            value = decrypt_blob(
                self._password, entry["blob"], aad=grant.secret_ref.encode()
            ).decode("utf-8")
            grant.uses += 1
            if grant.uses >= grant.max_uses:
                grant.status = "exhausted"
            self._save()
            register_secret_value(value)
            lease = SecretLease(
                secret_ref=grant.secret_ref,
                version=int(entry["version"]),
                grant_id=grant.id,
                _value=value,
            )
        self._audit(
            "secret.leased",
            {
                "secret_ref": grant.secret_ref,
                "grant_id": grant.id,
                "component_id": component_id,
                "operation_id": operation_id,
                "actor_id": actor_id,
                "version": lease.version,
            },
        )
        return lease

    @contextmanager
    def leased(
        self, grant_id: str, *, component_id: str, operation_id: str,
        actor_id: str, **context: Any,
    ) -> Iterator[SecretLease]:
        yield self.lease(
            grant_id,
            component_id=component_id,
            operation_id=operation_id,
            actor_id=actor_id,
            **context,
        )

    def scrub(self, text: str) -> str:
        return scrub_text(text)


# ---------------------------------------------------------------------------
# HMAC identity envelopes
# ---------------------------------------------------------------------------


@dataclass
class IdentityKey:
    identity_id: str
    kind: str
    _key: bytes = field(repr=False)
    version: int = 1
    status: str = "active"
    tenant_id: str = "tenant-local"
    deployment_id: str = "deployment-local"

    def public_record(self) -> dict[str, Any]:
        """Fingerprint only; HMAC has no public key to publish."""
        return {
            "identity_id": self.identity_id,
            "kind": self.kind,
            "tenant_id": self.tenant_id,
            "deployment_id": self.deployment_id,
            "algorithm": "HMAC-SHA256",
            "version": self.version,
            "status": self.status,
            "key_fingerprint": digest({"key": _b64(self._key)})[:24],
            "note_ar": "مفتاح متماثل محلي؛ ليس توقيعًا بمفتاح عام ولا بديلًا عن IdP/HSM",
        }


class IdentityKeyring:
    """Local HMAC identity keys with signed, expiring, replay-proof envelopes.

    Separation of duties is cryptographic locally: an approval/task
    completion envelope must verify under a *different* identity key than
    the requester, and each nonce can be consumed once (durably when a
    store with schema v3 is supplied).
    """

    def __init__(self, store: Any | None = None) -> None:
        self._store = store
        self._lock = threading.RLock()
        self.keys: dict[str, IdentityKey] = {}
        self._seen_nonces: set[str] = set()
        if store is not None:
            for record in store.load_records("signed_nonces"):
                self._seen_nonces.add(str(record["id"]))

    def create(self, identity: Identity) -> IdentityKey:
        with self._lock:
            if identity.id in self.keys and self.keys[identity.id].status == "active":
                raise IdentityError(f"identity key already exists: {identity.id}")
            key = IdentityKey(
                identity.id, identity.kind, _secrets.token_bytes(32),
                tenant_id=identity.tenant_id,
                deployment_id=identity.deployment_id,
            )
            self.keys[identity.id] = key
            return key

    def import_key(self, identity: Identity, key_bytes: bytes, *, version: int = 1) -> IdentityKey:
        if len(key_bytes) < 32:
            raise IdentityError("identity HMAC key must be at least 32 bytes")
        key = IdentityKey(
            identity.id, identity.kind, bytes(key_bytes), version=version,
            tenant_id=identity.tenant_id, deployment_id=identity.deployment_id,
        )
        with self._lock:
            existing = self.keys.get(identity.id)
            if existing is not None and existing.status == "active":
                raise IdentityError(
                    f"identity key already exists: {identity.id}; revoke before re-import"
                )
            self.keys[identity.id] = key
        return key

    def load_signing_key(self, identity: Identity, key_bytes: bytes) -> IdentityKey:
        """Signing-side only: load a key to *produce* envelopes.

        Loading a signing key registers nothing anywhere and grants
        no authority; verification always happens against the
        kernel's enrolled principals (Q2/R9).
        """
        return self.import_key(identity, key_bytes)

    # There is deliberately no public key-export method (T6/A8):
    # a human principal's key never leaves the kernel through this
    # API.  Persistence and verification happen without returning
    # raw key bytes to any caller.
    def key_matches(self, identity_id: str, candidate: bytes) -> bool:
        """Constant-time check that ``candidate`` is the enrolled key."""
        key = self.keys.get(identity_id)
        if key is None:
            return False
        return hmac.compare_digest(key._key, bytes(candidate))

    def verify_hmac(self, identity_id: str, message: bytes,
                    signature_hex: str) -> bool:
        """Verify an HMAC signature without exposing the key."""
        key = self.keys.get(identity_id)
        if key is None or key.status != "active":
            return False
        expected = hmac.new(
            key._key, bytes(message), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, str(signature_hex))

    def _sign_hmac(self, identity_id: str, message: bytes) -> str:
        """Kernel-internal signing for simulated bootstrap principals.

        Callers must gate this on a simulated principal in a
        simulated kernel (see PrincipalRegistry); it is not a
        general sign-on-behalf-of-a-human API.
        """
        key = self._get(identity_id)
        if key.status != "active":
            raise IdentityError("signer key revoked")
        return hmac.new(
            key._key, bytes(message), hashlib.sha256).hexdigest()

    def _persist_principal(self, store: Any,
                           record: dict[str, Any]) -> None:
        """Wrapped persistence of one principal row; key stays inside."""
        store.save_principal(record, bytes(self._get(str(record["id"]))._key))

    def revoke(self, identity_id: str) -> None:
        with self._lock:
            self._get(identity_id).status = "revoked"

    def _get(self, identity_id: str) -> IdentityKey:
        key = self.keys.get(identity_id)
        if key is None:
            raise IdentityError(f"unknown principal: {identity_id}")
        return key

    def sign(
        self,
        *,
        signer: Identity,
        purpose: str,
        payload: dict[str, Any],
        ttl_seconds: int = 300,
        nonce: str | None = None,
    ) -> dict[str, Any]:
        key = self._get(signer.id)
        if (
            key.status != "active" or key.kind != signer.kind
            or key.tenant_id != signer.tenant_id
            or key.deployment_id != signer.deployment_id
        ):
            raise IdentityError("signer key is revoked or identity-mismatched")
        if not isinstance(payload, dict):
            raise IdentityError("envelope payload must be an object")
        if ttl_seconds <= 0 or ttl_seconds > (
                31 * 24 * 3600 if purpose == "plan_approve" else 3600):
            raise IdentityError(
                "envelope ttl must be 1..3600 seconds "
                "(plan_approve documents: up to 31 days)")
        envelope = {
            "kind": "uao-signed-envelope",
            "algorithm": "HMAC-SHA256",
            # Identity attributes come from the key registry record,
            # never from caller/envelope assertion.
            "signer_id": key.identity_id,
            "signer_kind": key.kind,
            "tenant_id": key.tenant_id,
            "deployment_id": key.deployment_id,
            "purpose": purpose,
            "payload": payload,
            "payload_digest": digest(payload),
            "nonce": nonce or uuid.uuid4().hex,
            "issued_at": utcnow().isoformat(),
            "expires_at": (utcnow() + timedelta(seconds=ttl_seconds)).isoformat(),
            "key_version": key.version,
        }
        envelope["signature"] = hmac.new(
            key._key, canonical_json(envelope).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return envelope

    def verify(
        self,
        envelope: dict[str, Any],
        *,
        purpose: str,
        expected_signer_id: str | None = None,
        different_from: str | None = None,
        consume_nonce: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(envelope, dict) or not isinstance(
            envelope.get("payload"), dict
        ):
            raise IdentityError("signed envelope is malformed")
        try:
            signer_id = envelope["signer_id"]
            signature = envelope["signature"]
            nonce = envelope["nonce"]
            if not all(isinstance(v, str) and v for v in (signer_id, signature, nonce)):
                raise ValueError
            if len(nonce) < 8 or len(nonce) > 256:
                raise ValueError
            issued_at = datetime.fromisoformat(
                str(envelope["issued_at"]).replace("Z", "+00:00")
            )
            expires_at = datetime.fromisoformat(
                str(envelope["expires_at"]).replace("Z", "+00:00")
            )
            if issued_at.tzinfo is None or expires_at.tzinfo is None:
                raise ValueError
        except Exception as exc:
            raise IdentityError("signed envelope is malformed") from exc
        if envelope.get("kind") != "uao-signed-envelope" or envelope.get("algorithm") != "HMAC-SHA256":
            raise IdentityError("unsupported signed envelope")
        if envelope.get("purpose") != purpose:
            raise IdentityError("signed envelope purpose mismatch")
        if expected_signer_id and signer_id != expected_signer_id:
            raise IdentityError("signed envelope signer mismatch")
        if different_from and signer_id == different_from:
            raise IdentityError("separation of duties: signer must differ from requester")
        now = utcnow()
        duration = (expires_at - issued_at).total_seconds()
        if (
            duration <= 0 or duration > (
                    31 * 24 * 3600 if purpose == "plan_approve"
                    else 3600)
            or issued_at > now + timedelta(seconds=60)
            or now >= expires_at
        ):
            raise IdentityError("signed envelope expired or has an invalid lifetime")
        if digest(envelope["payload"]) != envelope.get("payload_digest"):
            raise IdentityError("signed envelope payload digest mismatch")
        key = self._get(signer_id)
        if key.status != "active":
            raise IdentityError("signer key revoked")
        # Kind/tenant/deployment/key_version are taken from the key
        # registry: an agent key cannot mint a "human" envelope by
        # writing signer_kind=human and signing it itself.
        if (
            envelope.get("signer_kind") != key.kind
            or envelope.get("tenant_id") != key.tenant_id
            or envelope.get("deployment_id") != key.deployment_id
            or envelope.get("key_version") != key.version
        ):
            raise IdentityError("signed envelope identity does not match key registry")
        unsigned = {k: v for k, v in envelope.items() if k != "signature"}
        expected = hmac.new(
            key._key, canonical_json(unsigned).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise IdentityError("signed envelope signature invalid")
        nonce_id = f"{signer_id}:{purpose}:{nonce}"
        if consume_nonce:
            with self._lock:
                if nonce_id in self._seen_nonces:
                    raise IdentityError("signed envelope replay detected")
                if self._store is not None:
                    record = {
                        "id": nonce_id,
                        "signer_id": signer_id,
                        "purpose": purpose,
                        "expires_at": envelope["expires_at"],
                        "consumed_at": utcnow().isoformat(),
                    }
                    insert = getattr(self._store, "insert_record", None)
                    try:
                        if insert is not None:
                            insert("signed_nonces", record)
                        else:
                            self._store.save_record("signed_nonces", record)
                    except Exception as exc:
                        # Only a duplicate nonce row is a replay.
                        # Any other insert failure (planted
                        # generated column / CHECK, disk fault)
                        # is a storage fault: naming it replay
                        # hid S-01's selective DoS behind a
                        # misleading message with green health.
                        raise IdentityError(
                            "signed envelope replay detected"
                            if "record already exists" in str(exc)
                            else "signed envelope nonce could not "
                            "be recorded (storage fault or tamper): "
                            f"{exc}") from exc
                self._seen_nonces.add(nonce_id)
        return dict(envelope["payload"])

    def verify_separation(
        self,
        *,
        requester_id: str,
        approval_envelope: dict[str, Any],
        purpose: str = "approval",
    ) -> dict[str, Any]:
        return self.verify(
            approval_envelope, purpose=purpose, different_from=requester_id
        )
