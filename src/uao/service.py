"""Local signed API + Arabic web UI for UAO (standard library only).

Authentication is a local HMAC identity: every API request (except the
minimal health probe, the UI shell, and CORS preflight) carries
identity, timestamp, nonce, and an HMAC-SHA256 signature over
method/path/timestamp/nonce/body-digest.  Nonces are single-use,
timestamps are windowed, bodies are size-capped, and each identity is
rate limited and has its own live-nonce quota (derived from its rate
and the signature window), so one identity filling its quota rejects
only itself (429) and can never lock the others out (M4).  Every execution still goes through the orchestrator and
kernel client to a kernel subprocess (Q5) — the API is a door, not a bypass.

Role matrix (roles are additive when combined on one identity):

==============  =====================================================
viewer          read capabilities/plans only; no metrics, jobs,
                approvals, human tasks, goals, or execution
operator        viewer reads + goals/plans execution + approvals +
                metrics/jobs + all human tasks (read); may *not*
                accept/reject/complete human/company tasks
approver        approvals list only (plus public health/UI shell);
                no plans, goals, metrics, jobs, or human tasks
admin           operator surface + metrics/jobs; still may *not*
                perform human/company task actions without also
                holding the exact human/company role and being the
                assignee (no impersonation, even for admin)
human/company   own assigned human tasks only (list is filtered to
                the assignee) + accept/reject/complete own tasks
==============  =====================================================

The service binds to loopback by default and refuses any non-loopback
bind without TLS.  Optional TLS (cert+key, optional client CA for
mTLS) uses TLS >= 1.2; the private key file must be owner-only
(0600 or stricter).  CORS is closed by default: only explicitly
allowlisted origins receive ``Access-Control-Allow-Origin``, never
with credentials.  Every response carries strict security headers;
HSTS is sent only over TLS.  HMAC keys remain local shared secrets —
TLS protects them in transit, it does not turn this into an IdP.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import socket
import ssl
import threading
import time
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .canonical import (
    strict_json_loads,
    human_phrase_key, redact, scrub_text, weak_key_marker,
)
from .errors import UAOError, ValidationError
from .models import Identity
from .ops import health_report
from .kernel.client import connect_or_launch_kernel, in_process_kernel_requested
from .orchestrator import Plan, PlanTask, client_orchestrator
from .planner import GoalPlanner, GoalSpec
from .workers import JobQueue

MAX_BODY_BYTES = 256 * 1024
SIGNATURE_WINDOW_SECONDS = 300
# A consumed nonce stays live for twice the signature window, so a
# replay is caught even for a request signed at the window's edge.
NONCE_TTL_SECONDS = SIGNATURE_WINDOW_SECONDS * 2
# M4: there is no global nonce cap that one identity can fill to lock
# out the others.  Each identity gets its own live-nonce quota derived
# from its rate limit (see max_live_nonces_per_identity); the global
# figure below is an alarm threshold only -- crossing it logs a
# warning, it never rejects a request.  Total live nonces are still
# bounded, by (configured identities x per-identity quota), because
# only configured identities can authenticate at all.
GLOBAL_NONCE_ALARM_THRESHOLD = 100_000

logger = logging.getLogger(__name__)


def max_live_nonces_per_identity(
    rate_per_minute: int,
    signature_window_seconds: int = SIGNATURE_WINDOW_SECONDS,
) -> int:
    """Live-nonce quota for one identity.

    An identity authenticating at its full rate for the whole nonce
    lifetime (``2 * signature_window``) accumulates
    ``rate_per_minute * (2 * signature_window / 60)`` live nonces;
    that is its quota.  Filling it rejects only that identity (429),
    never anyone else.
    """
    return max(
        1,
        math.ceil(rate_per_minute * (2 * signature_window_seconds / 60)),
    )


def _nonce_key(identity_id: str, nonce: str) -> str:
    """Length-prefixed nonce-store key.

    Identity ids may contain ``:``, so a plain ``id:nonce`` key would
    let identity ``a`` mint nonces that count against ``a:b``'s quota
    (cross-identity quota pollution).  The length prefix makes the
    owner unambiguous.
    """
    return f"v2:{len(identity_id)}:{identity_id}:{nonce}"


def _legacy_nonce_key(identity_id: str, nonce: str) -> str:
    """Pre-quota ``id:nonce`` key; still honoured for replay checks
    until those records expire (<= NONCE_TTL_SECONDS after upgrade)."""
    return f"{identity_id}:{nonce}"


def _nonce_owner_prefix(identity_id: str) -> str:
    return f"v2:{len(identity_id)}:{identity_id}:"

KNOWN_ROLES = frozenset(
    {"viewer", "operator", "approver", "admin", "human", "company"}
)
# Audit L-01 on 0.10.11: the loopback floor rises 12 -> 24 bytes
# (a 12-byte human-chosen key is guessable however it is spelled);
# any non-loopback (TLS) exposure requires 32+ byte identity keys.
# Declared break: existing service identities with 12-23 byte keys
# must rotate to a generated 24+ byte key; there is no grandfather
# path, because the short key is the weakness.
MIN_IDENTITY_KEY_BYTES = 24
NON_LOOPBACK_MIN_KEY_BYTES = 32
# F-03 + audit LOW on 0.10.4: public sample/placeholder values
# shipped in the repo are known to everyone; copying them must
# refuse startup, not authenticate.  Matching is normalised
# (separators/case/repetition) in canonical.weak_key_marker, the
# one list shared with the cluster.
# Sane hard bounds: configuration outside them is refused, not clamped.
MIN_BODY_BYTES, MAX_BODY_BYTES_LIMIT = 1024, 1024 * 1024
MIN_RATE_PER_MINUTE, MAX_RATE_PER_MINUTE = 1, 5000
MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS = 1.0, 120.0

# The UI is one self-contained page.  Inline event handlers are not
# used; the inline <script nonce="__CSP_NONCE__">/<style nonce="__CSP_NONCE__"> carry a per-response nonce, so
# CSP needs no 'unsafe-inline' at all.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; "
    "style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)


def _csp_with_nonce(nonce: str) -> str:
    return (
        f"default-src 'none'; script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; connect-src 'self'; "
        "img-src 'self' data:; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'"
    )
PERMISSIONS_POLICY = (
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "
    "interest-cohort=()"
)
CORS_ALLOW_METHODS = "GET, POST, OPTIONS"
CORS_ALLOW_HEADERS = (
    "X-UAO-Identity, X-UAO-Timestamp, X-UAO-Nonce, X-UAO-Signature, "
    "X-UAO-Audience, Content-Type"
)


def _validate_identity_key(identity_id: str, key: bytes, *, minimum: int) -> None:
    if len(key) < minimum:
        raise ValidationError(
            f"identity {identity_id!r} key is too short "
            f"({len(key)} bytes; minimum {minimum})"
        )
    lowered = key.decode("utf-8", "ignore").lower()
    if lowered == identity_id.lower() or weak_key_marker(key) is not None \
            or human_phrase_key(key):
        raise ValidationError(
            f"identity {identity_id!r} key is a known weak, "
            "placeholder/sample, or human-phrase value; generate "
            "a long random key per identity (the shipped example "
            "values are public and refused, and a phrase built "
            "from names/words/a year is guessable however long)")
    if len(set(key)) < 6:
        raise ValidationError(f"identity {identity_id!r} key has too little variety")
    classes = sum((
        any(97 <= b <= 122 for b in key),
        any(65 <= b <= 90 for b in key),
        any(48 <= b <= 57 for b in key),
        any(not (48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122) for b in key),
    ))
    if classes < 2 and not (len(key) >= 32 and len(set(key)) >= 10):
        raise ValidationError(
            f"identity {identity_id!r} key must mix character classes"
        )


@dataclass
class ApiIdentity:
    id: str
    key: bytes = field(repr=False)
    roles: frozenset[str] = frozenset({"viewer"})

    def __repr__(self) -> str:
        return (
            f"ApiIdentity(id={self.id!r}, key=[REDACTED], "
            f"roles={sorted(self.roles)!r})"
        )

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Fail closed on unknown roles and short/weak keys.

        Called at construction and again by config validation, so
        mutating fields after construction cannot smuggle bad values
        into a running service.
        """
        if not isinstance(self.id, str) or not self.id.strip() or any(
            ch.isspace() or ord(ch) < 32 for ch in self.id
        ) or len(self.id) > 128:
            raise ValidationError("identity id must be a short token without spaces")
        if isinstance(self.key, str):
            self.key = self.key.encode("utf-8")
        if not isinstance(self.key, (bytes, bytearray)):
            raise ValidationError(f"identity {self.id!r} key must be bytes")
        self.key = bytes(self.key)
        _validate_identity_key(self.id, self.key, minimum=MIN_IDENTITY_KEY_BYTES)
        if isinstance(self.roles, str) or not hasattr(self.roles, "__iter__"):
            raise ValidationError(f"identity {self.id!r} roles must be a collection")
        roles = frozenset(str(role).strip().lower() for role in self.roles)
        if not roles:
            raise ValidationError(f"identity {self.id!r} must hold at least one role")
        unknown = roles - KNOWN_ROLES
        if unknown:
            raise ValidationError(
                f"identity {self.id!r} has unknown role(s): "
                + ", ".join(sorted(unknown))
            )
        self.roles = roles

    def has(self, *roles: str) -> bool:
        return "admin" in self.roles or bool(self.roles & set(roles))

    def has_exact(self, *roles: str) -> bool:
        """Role check with no admin wildcard (human/company actions)."""
        return bool(self.roles & set(roles))


def _address_is_unspecified(address: Any) -> bool:
    """Unspecified/wildcard by integer value, never by flag.

    Audit G-01 (round 5): ``is_unspecified`` for the IPv4-mapped
    ``::ffff:0.0.0.0`` was False on CPython 3.12.3-3.12.6 and
    True from 3.12.8 (gh-122792), so the wildcard-audience
    refusal depended on the patch release and the mapped
    wildcard authenticated on the recorded build interpreter.
    Value judgement: all-zero, or the mapped form of 0.0.0.0.
    """
    value = int(address)
    return value == 0 or value == 0xFFFF_0000_0000


def _address_is_loopback(address: Any) -> bool:
    """Loopback by integer value, never by flag (INFO-20).

    ``is_loopback`` for ``::ffff:127.0.0.1`` was False on
    3.12.3 and True from 3.12.4; this decides whether TLS is
    required for a non-loopback bind, so it must not follow
    the patch release.  Loopback is 127.0.0.0/8, ``::1``, or
    the IPv4-mapped form of 127.0.0.0/8 -- nothing else.
    """
    value = int(address)
    if isinstance(address, ipaddress.IPv4Address):
        return value >> 24 == 127
    if value == 1:
        return True
    return value >> 32 == 0xFFFF and (value >> 24) & 0xFF == 127


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return _address_is_loopback(ipaddress.ip_address(host))
    except ValueError:
        # Any other hostname is treated as non-loopback: DNS answers
        # can change, so they never prove a local-only bind.
        return False


def _normalize_cors_origin(origin: Any) -> str:
    if not isinstance(origin, str):
        raise ValidationError("CORS origins must be strings")
    value = origin.strip()
    parsed = urlparse(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or "*" in value
        or any(ch.isspace() for ch in value)
    ):
        raise ValidationError(
            f"invalid CORS origin {origin!r}: expected exact "
            "scheme://host[:port] with no wildcard, path, or credentials"
        )
    try:
        port = parsed.port
    except ValueError:
        raise ValidationError(f"invalid CORS origin {origin!r}: bad port") from None
    host = parsed.hostname.lower()
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    return f"{parsed.scheme}://{host}" + (f":{port}" if port else "")


def _check_tls_file(path: str, *, label: str, private: bool = False) -> Path:
    candidate = Path(path).expanduser()
    try:
        info = candidate.stat()
    except OSError:
        raise ValidationError(f"TLS {label} file does not exist: {candidate}") from None
    if not candidate.is_file():
        raise ValidationError(f"TLS {label} path is not a file: {candidate}")
    if private and info.st_mode & 0o077:
        raise ValidationError(
            f"TLS private key {candidate} must be owner-only "
            f"(chmod 600); current mode {info.st_mode & 0o777:04o}"
        )
    return candidate



def normalize_audience(value: str) -> str:
    """Canonical ``host:port`` audience, or ValidationError.

    Audit N-01 on 0.10.12: the audience was compared with the
    client-supplied ``Host`` header, so a signature captured for
    service A replayed on service B by keeping ``Host: A`` (or
    dropping Host).  The expected audience is now server-configured
    (``ServiceConfig.audiences`` / ``UAO_AUDIENCES`` / ``--audience``)
    or derived from the bind address; the client's Host header is
    never the authority.  A port is mandatory: two services on one
    host differ only by port, and a port-less audience would be a
    cross-service replay token again.  Wildcard/unspecified hosts
    (``*``, ``0.0.0.0``, ``[::]``, ``[::ffff:0.0.0.0]``,
    judged by value not by ipaddress flags) are not audiences -- configuring
    one would accept signatures for any service -- and numeric or
    IPv6 hosts canonicalise through ipaddress so alternate
    spellings cannot split one audience into two.
    """
    import ipaddress as _ipaddress

    text = str(value or "").strip().lower()
    if (not text or any(ch.isspace() or ord(ch) < 32 for ch in text)
            or "://" in text or "/" in text or "@" in text
            or "?" in text or "#" in text
            or "_" in text):
        raise ValidationError(
            f"audience {value!r} must be a bare host:port")
    if text.startswith("["):
        host, sep, port_text = text[1:].partition("]:")
        if not sep or not host:
            raise ValidationError(
                f"audience {value!r} must be [ipv6]:port")
        try:
            address = _ipaddress.IPv6Address(host)
        except ValueError:
            raise ValidationError(
                f"audience {value!r} has a bad IPv6 host") from None
        if _address_is_unspecified(address):
            raise ValidationError(
                f"audience {value!r} is a wildcard, not a service")
        # Canonicalise by value, not compressed text: CPython
        # gh-87799 changed mapped-address text across patch
        # releases, which would split one audience in two.
        if address.ipv4_mapped is not None:
            v = int(address)
            host = f"[::ffff:{(v >> 16) & 0xFFFF:x}:{v & 0xFFFF:x}]"
        else:
            host = f"[{address.compressed}]"
    else:
        host, sep, port_text = text.rpartition(":")
        if not sep or not host or ":" in host:
            raise ValidationError(
                f"audience {value!r} must be host:port with an "
                "explicit port")
        host = host.rstrip(".")
        if not host or host.startswith(".") or ".." in host:
            raise ValidationError(f"audience {value!r} has a bad host")
        if all(ch in "0123456789.xabcdef" for ch in host) and (
                host[0].isdigit()):
            # Numeric host: only canonical dotted-quad IPv4.
            # 127.000.0.1 / 0x7f000001 / 2130706433 spellings are
            # refused, never canonicalised into a second audience.
            try:
                address = _ipaddress.IPv4Address(host)
            except ValueError:
                raise ValidationError(
                    f"audience {value!r} numeric host must be "
                    "canonical dotted-quad IPv4") from None
            if str(address) != host or _address_is_unspecified(address):
                raise ValidationError(
                    f"audience {value!r} numeric host must be "
                    "canonical dotted-quad IPv4, not a wildcard")
            host = str(address)
        else:
            try:
                host = host.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                raise ValidationError(
                    f"audience {value!r} has a bad host") from None
            labels = host.split(".")
            if len(host) > 253 or any(
                    not label or len(label) > 63
                    or label.startswith("-") or label.endswith("-")
                    or not all(ch.isalnum() or ch == "-"
                               for ch in label)
                    for label in labels):
                raise ValidationError(
                    f"audience {value!r} has a bad host")
    try:
        port = int(port_text)
    except ValueError:
        raise ValidationError(
            f"audience {value!r} port must be an integer") from None
    if str(port) != port_text or not (1 <= port <= 65535):
        raise ValidationError(
            f"audience {value!r} port must be in 1..65535")
    return f"{host}:{port}"


@dataclass
class ServiceConfig:
    state_path: str
    identities: dict[str, ApiIdentity]
    queue_path: str | None = None
    host: str = "127.0.0.1"
    port: int = 8765
    max_body_bytes: int = MAX_BODY_BYTES
    rate_per_minute: int = 240
    request_timeout_seconds: float = 30.0
    # Optional TLS: cert and key must be supplied together; the
    # client CA additionally requires mTLS client certificates.
    tls_certfile: str | None = None
    tls_keyfile: str | None = None
    tls_client_cafile: str | None = None
    # Exact allowlisted CORS origins; empty = CORS fully closed.
    cors_origins: tuple[str, ...] = ()
    # Server-configured signature audiences (host:port), audit
    # N-01: empty = derive from the bind host:port (plus loopback
    # aliases).  Behind a proxy or on a wildcard bind, configure the
    # public host:port clients sign for; the client Host header is
    # never trusted to name this service.
    audiences: tuple[str, ...] = ()
    # Round 5 P4 (W1): an owner key inside this automated
    # process is a declared delegation or it refuses startup.
    # The preferred production path holds no owner key at all:
    # a pre-signed plan approval document (plan_approval_file)
    # the owner signed offline with `uao plan approve`.
    owner_principal_id: str | None = None
    owner_key_file: str | None = None
    owner_kind: str = "human"
    owner_key_delegation: bool = False
    plan_approval_file: str | None = None
    # T7 kernel key custody: file outside the state directory
    # (or UAO_KERNEL_KEY_FILE).  The kernel refuses the default
    # sibling key on the non-simulated service profile.
    kernel_key_file: str | None = None

    def __post_init__(self) -> None:
        validate_service_config(self)

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_certfile and self.tls_keyfile)

    @property
    def is_loopback(self) -> bool:
        return _is_loopback_host(self.host)


def validate_service_config(config: ServiceConfig) -> None:
    """Reject unsafe configuration instead of serving with it.

    Runs at construction and again in UaoService/make_server so
    post-construction mutation cannot weaken a live config.
    """
    if not isinstance(config.state_path, str) or not config.state_path.strip():
        raise ValidationError("state_path must be a non-empty path")
    # W1 refusal first: silent owner-key custody is named before
    # any other configuration complaint.
    if config.owner_key_file and not config.owner_key_delegation:
        raise ValidationError(
            "W1: owner key file in an automated service process "
            "without declared delegation is refused; pass "
            "--owner-key-delegation to declare that this process "
            "holds the owner's key (status/gate/audit will name "
            "it), or run without the key from a pre-signed plan "
            "approval document (--plan-approval-file)")
    if config.queue_path is not None and (
        not isinstance(config.queue_path, str) or not config.queue_path.strip()
    ):
        raise ValidationError("queue_path must be a non-empty path or None")
    if not isinstance(config.host, str) or not config.host.strip() or any(
        ch.isspace() or ord(ch) < 32 for ch in config.host
    ):
        raise ValidationError("host must be a single hostname or IP address")
    config.host = config.host.strip()
    if isinstance(config.port, bool) or not isinstance(config.port, int) or not (
        0 <= config.port <= 65535
    ):
        raise ValidationError("port must be an integer in 0..65535")
    if isinstance(config.max_body_bytes, bool) or not isinstance(
        config.max_body_bytes, int
    ) or not (MIN_BODY_BYTES <= config.max_body_bytes <= MAX_BODY_BYTES_LIMIT):
        raise ValidationError(
            f"max_body_bytes must be in {MIN_BODY_BYTES}..{MAX_BODY_BYTES_LIMIT}"
        )
    if isinstance(config.rate_per_minute, bool) or not isinstance(
        config.rate_per_minute, int
    ) or not (MIN_RATE_PER_MINUTE <= config.rate_per_minute <= MAX_RATE_PER_MINUTE):
        raise ValidationError(
            f"rate_per_minute must be in "
            f"{MIN_RATE_PER_MINUTE}..{MAX_RATE_PER_MINUTE}"
        )
    timeout = config.request_timeout_seconds
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (
        math.isfinite(timeout) and MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS
    ):
        raise ValidationError(
            f"request_timeout_seconds must be in "
            f"{MIN_TIMEOUT_SECONDS}..{MAX_TIMEOUT_SECONDS}"
        )
    if not isinstance(config.identities, dict) or not config.identities:
        raise ValidationError(
            "API service requires at least one local identity; "
            "refusing to serve unauthenticated"
        )
    seen_keys: set[bytes] = set()
    for identity_id, identity in config.identities.items():
        if not isinstance(identity, ApiIdentity):
            raise ValidationError(f"identity {identity_id!r} is not an ApiIdentity")
        identity.validate()
        if identity.id != identity_id:
            raise ValidationError(
                f"identity key {identity_id!r} does not match id {identity.id!r}"
            )
        fingerprint = hashlib.sha256(identity.key).digest()
        if fingerprint in seen_keys:
            raise ValidationError(
                "identities must not share an HMAC key; shared keys "
                "destroy separation between roles"
            )
        seen_keys.add(fingerprint)
    # CORS: exact origins only, deduplicated, order preserved.
    if isinstance(config.cors_origins, str):
        raw_origins: Any = (config.cors_origins,)
    else:
        raw_origins = config.cors_origins
    try:
        normalized = [_normalize_cors_origin(o) for o in raw_origins]
    except TypeError:
        raise ValidationError("cors_origins must be a collection of origins") from None
    config.cors_origins = tuple(dict.fromkeys(normalized))
    if isinstance(config.audiences, str):
        raw_audiences: Any = (config.audiences,)
    else:
        raw_audiences = config.audiences
    try:
        config.audiences = tuple(dict.fromkeys(
            normalize_audience(a) for a in raw_audiences))
    except TypeError:
        raise ValidationError(
            "audiences must be a collection of host:port values") from None
    # TLS pairing and files.
    for attr in ("tls_certfile", "tls_keyfile", "tls_client_cafile"):
        value = getattr(config, attr)
        if value is not None:
            if isinstance(value, Path):
                value = str(value)
            if not isinstance(value, str) or not value.strip():
                raise ValidationError(f"{attr} must be a non-empty path or None")
            setattr(config, attr, value.strip())
    if bool(config.tls_certfile) != bool(config.tls_keyfile):
        raise ValidationError(
            "TLS certificate and key must be supplied together "
            "(tls_certfile + tls_keyfile)"
        )
    if config.tls_client_cafile and not config.tls_enabled:
        raise ValidationError("tls_client_cafile requires TLS cert/key (mTLS)")
    if bool(config.owner_principal_id) != bool(config.owner_key_file):
        raise ValidationError(
            "owner_principal_id and owner_key_file must be supplied "
            "together (declared owner-key delegation, P4)")
    if config.plan_approval_file:
        approval_path = Path(config.plan_approval_file)
        if not approval_path.is_file() or approval_path.is_symlink():
            raise ValidationError(
                "plan_approval_file must be an existing regular "
                "file (the owner-signed approval document)")
    if config.owner_kind not in {"human", "user"}:
        raise ValidationError("owner_kind must be human or user")
    if config.owner_key_file:
        _check_tls_file(
            config.owner_key_file, label="owner key", private=True)
    if config.tls_enabled:
        _check_tls_file(config.tls_certfile or "", label="certificate")
        _check_tls_file(config.tls_keyfile or "", label="private key", private=True)
        if config.tls_client_cafile:
            _check_tls_file(config.tls_client_cafile, label="client CA")
    if not config.is_loopback:
        if not config.tls_enabled:
            raise ValidationError(
                f"refusing non-loopback bind {config.host!r} without TLS; "
                "supply tls_certfile/tls_keyfile or bind to loopback"
            )
        for identity in config.identities.values():
            _validate_identity_key(
                identity.id, identity.key,
                minimum=NON_LOOPBACK_MIN_KEY_BYTES,
            )
        for origin in config.cors_origins:
            if not origin.startswith("https://"):
                raise ValidationError(
                    "CORS origins must be https:// on a non-loopback bind"
                )


def build_tls_context(config: ServiceConfig) -> ssl.SSLContext | None:
    """Build the server TLS context (TLS >= 1.2), or None if disabled."""
    validate_service_config(config)
    if not config.tls_enabled:
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_COMPRESSION
    context.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
    try:
        context.set_ciphers(
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384"
        )
    except ssl.SSLError:  # silent-ok: platform TLS defaults remain in force
        pass  # platform defaults still enforce TLS >= 1.2 above
    try:
        context.load_cert_chain(
            certfile=config.tls_certfile, keyfile=config.tls_keyfile
        )
        if config.tls_client_cafile:
            context.load_verify_locations(cafile=config.tls_client_cafile)
            context.verify_mode = ssl.CERT_REQUIRED
        else:
            context.verify_mode = ssl.CERT_NONE
    except (ssl.SSLError, OSError) as exc:
        raise ValidationError(
            f"cannot load TLS certificate/key pair: {type(exc).__name__}"
        ) from None
    return context


def sign_request(
    key: bytes, *, method: str, path: str, timestamp: str, nonce: str,
    body: bytes, query: str = "", content_type: str = "",
    audience: str = "",
) -> str:
    """HMAC over method/path/query/content-type/audience/ts/nonce/body.

    The v2 message binds the query string, content type, and audience
    (host) so a captured signature cannot be replayed against a
    different query, media type, or service.  Audit L-02 on
    0.10.11: legacy v1 signatures are no longer accepted at all and
    ``audience`` is mandatory in ``authenticate`` and must equal a
    server-configured/derived audience of that service (audit
    N-01 on 0.10.12: comparing it with the client Host header made
    it a cross-service replay token again).
    """
    body_digest = hashlib.sha256(body).hexdigest()
    message = (
        f"uao-api-v2\n{method}\n{path}\n{query}\n{content_type}\n"
        f"{audience}\n{timestamp}\n{nonce}\n{body_digest}"
    ).encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()



def signed_headers(
    identity_id: str, key: bytes, *, method: str, path: str,
    audience: str,
    body: bytes = b"", query: str = "",
    content_type: str = "application/json",
) -> dict[str, str]:
    if not audience or not audience.strip():
        raise ValidationError(
            "audience is required: sign for the exact host:port "
            "of the service (audit L-02)")
    timestamp = str(int(time.time()))
    nonce = uuid.uuid4().hex
    headers = {
        "X-UAO-Identity": identity_id,
        "X-UAO-Timestamp": timestamp,
        "X-UAO-Nonce": nonce,
        "X-UAO-Signature": sign_request(
            key, method=method, path=path, timestamp=timestamp,
            nonce=nonce, body=body, query=query,
            content_type=content_type, audience=audience,
        ),
        "Content-Type": content_type,
    }
    headers["X-UAO-Audience"] = audience
    # Host is required by authenticate (its absence is refused);
    # it must name the same service the signature is bound to.
    headers["Host"] = audience
    return headers


def load_identities_from_env(env_var: str = "UAO_API_IDENTITIES") -> dict[str, ApiIdentity]:
    """Parse ``id:key:role1+role2,id2:key2:viewer`` from an env var.

    Keys never come from the repository or the command line; the operator
    supplies them through the environment or a 0600 file (see CLI).
    """
    raw = os.environ.get(env_var, "").strip()
    identities: dict[str, ApiIdentity] = {}
    if not raw:
        return identities
    for entry in raw.split(","):
        parts = entry.strip().split(":")
        if len(parts) < 2 or not parts[0]:
            raise ValidationError(f"invalid identity entry in {env_var}")
        if parts[0] in identities:
            raise ValidationError(f"duplicate identity {parts[0]!r} in {env_var}")
        # Last field is roles when present; the key itself may contain
        # ':' and is rejoined.  Unknown roles are rejected by
        # ApiIdentity validation, never silently dropped.
        if len(parts) > 2:
            key, role_field = ":".join(parts[1:-1]), parts[-1]
            roles = frozenset(role_field.split("+")) if role_field else frozenset({"viewer"})
        else:
            key, roles = parts[1], frozenset({"viewer"})
        identities[parts[0]] = ApiIdentity(
            id=parts[0], key=key.encode("utf-8"), roles=roles
        )
    return identities


class _ApiError(Exception):
    def __init__(self, status: int, message: str, message_ar: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.message_ar = message_ar or message


@dataclass
class _ClientSystem:
    client: Any
    registry: Any
    catalog: Any
    catalog_payload: dict[str, Any]
    orchestrator: Any


class _InProcessServiceKernel:
    """UAO_IN_PROCESS_KERNEL=1 fallback (warned, dev/test only)."""

    def __init__(self, state_path: str) -> None:
        from .scenarios import in_process_service_client
        self._holder = in_process_service_client(state_path)
        self.client = self._holder.client

    def close(self) -> None:
        self._holder.close()


class UaoService:
    """Owns config, auth state, rate limits, and a kernel subprocess.

    Execution/authority live in the kernel process; this service is
    a signed KernelClient (Q5).  UAO_IN_PROCESS_KERNEL=1 is the
    warned development fallback and fails release-check.
    """

    def __init__(self, config: ServiceConfig) -> None:
        validate_service_config(config)
        self.config = config
        self.started_at = time.time()
        self.requests_total = 0
        self._lock = threading.RLock()
        self._system_lock = threading.RLock()  # state store is single-writer
        self._nonces: dict[str, float] = {}
        self._rate: dict[str, list[float]] = {}
        # Alarm only (never a rejection): see GLOBAL_NONCE_ALARM_THRESHOLD.
        self._global_nonce_alarm_threshold = GLOBAL_NONCE_ALARM_THRESHOLD
        self._nonce_alarm_active = False
        self.queue = JobQueue(config.queue_path) if config.queue_path else None
        self._kernel_process: Any = None
        self.kernel_mode = "process"
        # Actual bound port once make_server binds (config.port may
        # be 0 = ephemeral); the derived audience uses it.
        self._bound_port: int | None = None

    def expected_audiences(self) -> frozenset[str]:
        """Audiences this service accepts signatures for (N-01).

        Server-side only: configured audiences win; otherwise the
        bind host:port, with loopback aliases kept inside one
        address family (a service bound to 127.0.0.1 is the same
        service reached as localhost; a service bound to ::1
        accepts only [::1], so a signature for the v4 sibling on
        the same port does not replay onto the v6 service, and
        localhost -- which resolves to either family -- is not
        derived for v6).  A
        wildcard bind derives no usable audience, so signatures
        fail closed until audiences are configured.
        """
        if self.config.audiences:
            return frozenset(self.config.audiences)
        port = self._bound_port or self.config.port
        if not port:
            return frozenset()
        host = self.config.host.strip().lower()
        if host in {"0.0.0.0", "::", "[::]"}:
            return frozenset()
        hosts = {host}
        if host in {"127.0.0.1", "localhost"}:
            hosts |= {"127.0.0.1", "localhost"}
        elif host in {"::1", "[::1]"}:
            hosts = {"[::1]"}
        out = set()
        for item in hosts:
            try:
                out.add(normalize_audience(f"{item}:{port}"))
            except ValidationError:  # silent-ok: named best-effort path; failure is judged elsewhere
                continue
        return frozenset(out)

    @property
    def nonce_quota_per_identity(self) -> int:
        return max_live_nonces_per_identity(self.config.rate_per_minute)

    def close(self) -> None:
        if self._kernel_process is not None:
            self._kernel_process.close()
            self._kernel_process = None
        if self.queue is not None:
            self.queue.close()

    # -- auth --------------------------------------------------------------
    def _consume_nonce_durable(
        self, identity_id: str, nonce: str, expires_at: float
    ) -> bool:
        """Persist nonce consumption across restarts and instances.

        Sidecar JSON next to the state file, guarded by an inter-process
        file lock, written atomically with fsync at 0600.  Returns False
        on replay; raises _ApiError(429) when *this identity* has filled
        its own live-nonce quota (other identities are unaffected), and
        _ApiError(503) if durability cannot be guaranteed (fail closed
        rather than accept a replayable nonce).  The global live count
        only ever raises an alarm log line, never a rejection (M4).
        """
        nonce_key = _nonce_key(identity_id, nonce)
        legacy_key = _legacy_nonce_key(identity_id, nonce)
        state = Path(self.config.state_path).expanduser()
        nonce_path = Path(str(state) + ".nonces.json")
        lock_path = Path(str(state) + ".nonces.lock")
        try:
            nonce_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise _ApiError(503, "nonce store unavailable",
                            "تعذّر حفظ منع إعادة التشغيل؛ رُفض الطلب بأمان") from exc
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            now = time.time()
            records: dict[str, float] = {}
            if nonce_path.is_file():
                if nonce_path.is_symlink():
                    raise _ApiError(503, "nonce store is a symlink",
                                    "مخزن منع الإعادة غير آمن؛ رُفض الطلب")
                try:
                    raw = strict_json_loads(nonce_path.read_text(encoding="utf-8"))
                    if not isinstance(raw, dict):
                        raise ValueError
                    records = {
                        str(k): float(v) for k, v in raw.items()
                        if isinstance(v, (int, float)) and float(v) > now
                    }
                except (OSError, ValueError) as exc:
                    raise _ApiError(503, "nonce store corrupt",
                                    "مخزن منع الإعادة تالف؛ رُفض الطلب بأمان") from exc
            if nonce_key in records or legacy_key in records:
                return False
            # Per-identity quota (M4): count only this identity's live
            # nonces.  Legacy ``id:nonce`` records are attributed by
            # prefix for at most one TTL after upgrade; new records use
            # the length-prefixed key and cannot pollute another quota.
            prefix = _nonce_owner_prefix(identity_id)
            legacy_prefix = f"{identity_id}:"
            live_for_identity = sum(
                1 for key in records
                if key.startswith(prefix) or (
                    not key.startswith("v2:")
                    and key.startswith(legacy_prefix)
                )
            )
            if live_for_identity >= self.nonce_quota_per_identity:
                raise _ApiError(
                    429, "nonce quota exceeded for identity",
                    "امتلأت حصة منع الإعادة لهذه الهوية؛ انتظر انتهاء "
                    "الطلبات السابقة ثم وقّع طلبًا جديدًا",
                )
            if len(records) >= self._global_nonce_alarm_threshold:
                if not self._nonce_alarm_active:
                    self._nonce_alarm_active = True
                    logger.warning(
                        "live nonce count %d crossed alarm threshold %d; "
                        "per-identity quotas still apply, no request is "
                        "rejected for this alone",
                        len(records), self._global_nonce_alarm_threshold,
                    )
            else:
                self._nonce_alarm_active = False
            records[nonce_key] = expires_at
            tmp = nonce_path.with_name(
                nonce_path.name + f".tmp-{uuid.uuid4().hex}"
            )
            tmp_fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.fchmod(tmp_fd, 0o600)
                content = json.dumps(records, sort_keys=True).encode("utf-8")
                view = memoryview(content)
                while view:
                    view = view[os.write(tmp_fd, view):]
                os.fsync(tmp_fd)
            finally:
                os.close(tmp_fd)
            os.replace(tmp, nonce_path)
            os.chmod(nonce_path, 0o600)
            dir_fd = os.open(nonce_path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            return True
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def authenticate(
        self, *, method: str, path: str, headers: Any, body: bytes,
        query: str = "",
    ) -> ApiIdentity:
        def header(name: str) -> str:
            value = headers.get(name, "")
            if not value and hasattr(headers, "items"):
                lowered = name.lower()
                for key, item in headers.items():
                    if str(key).lower() == lowered:
                        value = item
                        break
            return str(value or "")

        identity_id = header("X-UAO-Identity")
        timestamp = header("X-UAO-Timestamp")
        nonce = header("X-UAO-Nonce")
        signature = header("X-UAO-Signature")
        audience = header("X-UAO-Audience").strip()
        host = header("Host").strip()
        content_type = header("Content-Type").split(";", 1)[0].strip().lower()
        identity = self.config.identities.get(identity_id)
        if (
            identity is None or not timestamp or not signature
            or not (8 <= len(nonce) <= 128)
            or len(signature) != 64
            or any(ch not in "0123456789abcdef" for ch in signature.lower())
        ):
            raise _ApiError(401, "missing or unknown identity",
                            "هوية مفقودة أو غير معروفة؛ وقّع الطلب بمفتاحك المحلي")
        if not audience:
            raise _ApiError(
                401, "audience required",
                "التوقيع بلا audience مرفوض؛ وقّع لمضيف هذه الخدمة تحديدًا")
        # N-01: the audience must name THIS service as configured
        # or derived server-side; the client Host header cannot
        # vouch for it (keeping Host: A replayed A's signature on
        # B, and dropping Host skipped the old check entirely).
        try:
            audience = normalize_audience(audience)
        except ValidationError:
            raise _ApiError(401, "audience mismatch",
                            "التوقيع لخدمة أخرى") from None
        if audience not in self.expected_audiences():
            raise _ApiError(401, "audience mismatch", "التوقيع لخدمة أخرى")
        if not host:
            raise _ApiError(
                401, "host required",
                "ترويسة Host مفقودة؛ الطلب بلا مضيف مرفوض")
        host_norm = host.strip().lower().rstrip(".")
        audience_host = audience.rpartition(":")[0]
        audience_port = audience.rpartition(":")[2]
        if host_norm != audience and not (
                audience_port in {"80", "443"}
                and host_norm == audience_host):
            raise _ApiError(401, "audience mismatch", "التوقيع لخدمة أخرى")
        if method.upper() == "POST" and body and content_type != "application/json":
            raise _ApiError(415, "content type must be application/json",
                            "نوع المحتوى يجب أن يكون JSON")
        try:
            ts = int(timestamp)
            if str(ts) != timestamp.strip():
                raise ValueError
        except ValueError:
            raise _ApiError(401, "invalid timestamp", "طابع زمني غير صالح")
        if abs(time.time() - ts) > SIGNATURE_WINDOW_SECONDS:
            raise _ApiError(401, "timestamp outside window",
                            "الطلب قديم أو من المستقبل؛ أعد التوقيع")
        expected_v2 = sign_request(
            identity.key, method=method, path=path, timestamp=timestamp,
            nonce=nonce, body=body, query=query,
            content_type=content_type, audience=audience,
        )
        valid = hmac.compare_digest(expected_v2, signature.lower())
        if not valid:
            raise _ApiError(401, "bad signature", "توقيع غير صحيح")
        with self._lock:
            now = time.time()
            window = [t for t in self._rate.get(identity_id, []) if now - t < 60]
            if len(window) >= self.config.rate_per_minute:
                raise _ApiError(429, "rate limit exceeded",
                                "تجاوزت حد الطلبات؛ انتظر قليلًا")
            nonce_key = _nonce_key(identity_id, nonce)
            self._nonces = {
                n: exp for n, exp in self._nonces.items() if exp > now
            }
            if nonce_key in self._nonces or _legacy_nonce_key(
                identity_id, nonce
            ) in self._nonces:
                raise _ApiError(401, "nonce replay", "أُعيد استخدام الطلب نفسه؛ وقّع طلبًا جديدًا")
            # Fast in-memory quota check for this identity only; the
            # durable store re-checks authoritatively under its lock
            # (another instance may have consumed nonces meanwhile).
            prefix = _nonce_owner_prefix(identity_id)
            if sum(
                1 for key in self._nonces if key.startswith(prefix)
            ) >= self.nonce_quota_per_identity:
                raise _ApiError(
                    429, "nonce quota exceeded for identity",
                    "امتلأت حصة منع الإعادة لهذه الهوية؛ انتظر انتهاء "
                    "الطلبات السابقة ثم وقّع طلبًا جديدًا",
                )
            if not self._consume_nonce_durable(
                identity_id, nonce, now + NONCE_TTL_SECONDS
            ):
                raise _ApiError(401, "nonce replay", "أُعيد استخدام الطلب نفسه؛ وقّع طلبًا جديدًا")
            self._nonces[nonce_key] = now + NONCE_TTL_SECONDS
            window.append(now)
            self._rate[identity_id] = window
            self.requests_total += 1
        return identity

    @staticmethod
    def require(identity: ApiIdentity, *roles: str) -> None:
        if not identity.has(*roles):
            raise _ApiError(
                403, f"identity {identity.id} lacks role {'/'.join(roles)}",
                "هويتك لا تملك الصلاحية لهذا الإجراء",
            )

    @staticmethod
    def require_exact(identity: ApiIdentity, *roles: str) -> None:
        """Like require(), but admin does not wildcard through.

        Used for human/company task actions: being admin/operator is
        never a substitute for being the assigned human/company.
        """
        if not identity.has_exact(*roles):
            raise _ApiError(
                403, f"identity {identity.id} lacks role {'/'.join(roles)}",
                "هويتك لا تملك الصلاحية لهذا الإجراء؛ لا انتحال للمسند إليه",
            )

    # -- kernel access -----------------------------------------------------
    def _client(self) -> Any:
        if self._kernel_process is None:
            if in_process_kernel_requested():
                self.kernel_mode = "in_process (dev)"
                self._kernel_process = _InProcessServiceKernel(
                    self.config.state_path)
            else:
                self._kernel_process = connect_or_launch_kernel(
                    self.config.state_path, profile="universal-service",
                    kernel_key_file=self.config.kernel_key_file
                    or os.environ.get("UAO_KERNEL_KEY_FILE") or None)
        return self._kernel_process.client

    def _declare_owner_key_delegation(self, client: Any) -> None:
        """Announce declared owner-key custody to the kernel (P4).

        Once per service instance; the audit event makes status,
        gate and issued_via labelling name it from then on.
        """
        if not self.config.owner_key_delegation:
            return
        if getattr(self, "_delegation_declared", False):
            return
        client.call("audit_note", {
            "event_type": "external.owner_key_delegation",
            "subject": self.config.owner_principal_id or "",
            "payload": {
                "process": "service",
                "warning_ar": (
                    "مفتاح المالك داخل عملية آلية؛ كل ما تصدره "
                    "هذه العملية يعادل توقيع المالك")}})
        self._delegation_declared = True

    def _plan_approval_document(self) -> dict[str, Any] | None:
        if not self.config.plan_approval_file:
            return None
        return strict_json_loads(Path(
            self.config.plan_approval_file).read_text(
                encoding="utf-8"))

    def health(self) -> dict[str, Any]:
        """Service health incl. declared owner-key custody (P4)."""
        delegated = bool(
            self.config.owner_key_file
            and self.config.owner_key_delegation)
        if delegated:
            self._declare_owner_key_delegation(self._client())
        return {
            "ok": True, "service": "uao-local",
            "owner_key_in_process": delegated,
            "owner_key_warning_ar": (
                "مفتاح المالك داخل عملية آلية؛ كل ما تصدره هذه "
                "العملية يعادل توقيع المالك" if delegated else None),
            "plan_approval_file": self.config.plan_approval_file,
            "message_ar": "الخدمة المحلية تعمل",
        }

    def ui_html(self) -> str:
        return UI_HTML

    def export_plan(self, plan_id: str) -> dict[str, Any]:
        """Export plan.json for offline owner signing (P5).

        The key never comes to the server: the owner signs the
        exported plan with `uao plan approve` locally and the
        service later loads only the signed approval document.
        """
        def run(system: Any) -> dict[str, Any]:
            plan = system.orchestrator.plans.get(plan_id)
            if plan is None:
                raise _ApiError(
                    404, f"unknown plan {plan_id}",
                    "لا توجد خطة بهذا المعرف")
            return {
                "plan": plan.to_record(),
                "message_ar": (
                    "تصدير للتوقيع: وقّع هذه الخطة محليًا بأمر "
                    "uao plan approve؛ المفتاح لا يُرسَل إلى "
                    "الخادم أبدًا"),
            }
        return self._with_system(run)

    def _with_system(self, fn: Any) -> Any:
        """Run fn against a client-side system view (kernel subprocess)."""
        with self._system_lock:
            client = self._client()
            self._declare_owner_key_delegation(client)
            catalog_payload = client.call("catalog", {})
            from .catalog import catalog_view, registry_replica
            registry = registry_replica(catalog_payload)
            owner_client = None
            owner = None
            owner_key = None
            if self.config.owner_principal_id and \
                    self.config.owner_key_file:
                from .kernel.client import KernelClient
                from .vault import key_file_bytes
                owner_key = key_file_bytes(Path(
                    self.config.owner_key_file).read_bytes())
                owner = Identity(
                    id=self.config.owner_principal_id,
                    kind=self.config.owner_kind)
                owner_client = KernelClient(
                    socket_path=client.socket_path,
                    principal_id=owner.id, principal_kind=owner.kind,
                    key_bytes=owner_key)
            system = _ClientSystem(
                client=client, registry=registry,
                catalog=catalog_view(client, catalog_payload, registry),
                catalog_payload=catalog_payload,
                orchestrator=client_orchestrator(
                    client, simulated=False, owner_client=owner_client,
                    owner=owner, owner_key_bytes=owner_key,
                    plan_approval=self._plan_approval_document()))
            return fn(system)

    # -- endpoints -----------------------------------------------------------
    def capabilities(self) -> dict[str, Any]:
        def run(system: Any) -> dict[str, Any]:
            return {
                "counts": system.catalog_payload["counts"],
                "catalog": system.catalog_payload["catalog_counts"],
                "components": system.catalog_payload["component_list"],
                "kernel_mode": self.kernel_mode,
                "bootstrap_mode": system.catalog_payload["bootstrap_mode"],
                "message_ar": (
                    "القدرات المرتبطة محليًا وحالتها. أي قدرة جديدة تحتاج "
                    "واجهة وصلاحية وبيانات واعتمادًا قبل تفعيلها."
                ),
            }

        return self._with_system(run)

    def review_goal(self, payload: dict[str, Any]) -> dict[str, Any]:
        spec = GoalSpec.from_record(payload)

        def run(system: Any) -> dict[str, Any]:
            return GoalPlanner(system.catalog).compile(spec).review

        return self._with_system(run)

    def create_goal(self, payload: dict[str, Any]) -> dict[str, Any]:
        spec = GoalSpec.from_record(payload)

        def run(system: Any) -> dict[str, Any]:
            compiled = GoalPlanner(system.catalog).compile_and_submit(
                spec, system.orchestrator
            )
            return {
                "plan_id": compiled.plan.id,
                "review": compiled.review,
                "status": system.orchestrator.status(compiled.plan.id),
                "message_ar": "أُنشئت الخطة بعد المراجعة؛ لم تُنفذ بعد",
            }

        return self._with_system(run)

    def list_plans(self) -> dict[str, Any]:
        def run(system: Any) -> dict[str, Any]:
            return {
                "plans": [
                    system.orchestrator.status(plan_id)
                    for plan_id in sorted(system.orchestrator.plans)
                ]
            }

        return self._with_system(run)

    def plan_status(self, plan_id: str) -> dict[str, Any]:
        return self._with_system(lambda s: s.orchestrator.status(plan_id))

    def run_plan(self, plan_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        mode = str(payload.get("mode", "queue" if self.queue else "sync"))
        if mode == "queue":
            if self.queue is None:
                raise _ApiError(409, "no worker queue configured",
                                "لا طابور عمال مضبوط؛ شغّل الخدمة مع --queue أو استخدم mode=sync")
            # Validate the plan exists before enqueueing.
            self.plan_status(plan_id)
            key = str(payload.get("idempotency_key") or f"plan-run:{plan_id}:{uuid.uuid4().hex}")
            job = self.queue.enqueue(
                "plan_run",
                {"state_path": self.config.state_path, "plan_id": plan_id,
                 "owner_principal_id": self.config.owner_principal_id,
                 "owner_key_file": self.config.owner_key_file,
                 "owner_kind": self.config.owner_kind,
                 "owner_key_delegation":
                     self.config.owner_key_delegation,
                 "plan_approval_file":
                     self.config.plan_approval_file,
                 "kernel_key_file": self.config.kernel_key_file},
                idempotency_key=key,
            )
            return {
                "plan_id": plan_id,
                "mode": "queue",
                "job": job.to_record(),
                "message_ar": "أُدرجت الخطة في طابور العمال؛ تابع حالة الخطة",
            }
        if mode != "sync":
            raise _ApiError(400, "mode must be sync or queue", "الوضع يجب أن يكون sync أو queue")
        return self._with_system(
            lambda s: {"plan_id": plan_id, "mode": "sync",
                       "status": s.orchestrator.run(plan_id)}
        )

    def cancel_plan(self, plan_id: str) -> dict[str, Any]:
        def run(system: Any) -> dict[str, Any]:
            system.orchestrator.cancel(plan_id)
            return system.orchestrator.status(plan_id)

        return self._with_system(run)

    def list_human_tasks(self, identity: ApiIdentity) -> dict[str, Any]:
        """Operator/admin see all tasks; human/company only their own.

        Viewer/approver have no human-task visibility at all unless
        they also hold human/company (then filtered to themselves).
        """
        see_all = identity.has_exact("operator", "admin")
        if not see_all:
            self.require_exact(identity, "human", "company")

        def run(system: Any) -> dict[str, Any]:
            tasks = system.client.call("human_tasks", {})["human_tasks"]
            if not see_all:
                tasks = [t for t in tasks if t["assignee"] == identity.id]
            return {
                "human_tasks": tasks,
                "message_ar": "مهام البشر والفرق والشركات: إسناد ودليل ومهلة، لا تحكم",
            }

        return self._with_system(run)

    def human_task_action(
        self, task_id: str, action: str, identity: ApiIdentity,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        # Exact role, no admin/operator wildcard: only the assigned
        # human/company may act, checked again against the assignee
        # below.  Enforced here as well as in the route.
        self.require_exact(identity, "human", "company")
        operation = {
            "accept": "human.accept_task",
            "reject": "human.reject_task",
            "complete": "human.complete_task",
        }.get(action)
        if operation is None:
            raise _ApiError(404, "unknown human task action", "إجراء غير معروف")

        def run(system: Any) -> dict[str, Any]:
            task = next(
                (t for t in system.client.call("human_tasks", {})["human_tasks"]
                 if t["id"] == task_id), None)
            if task is None:
                raise _ApiError(404, f"unknown human task {task_id}",
                                "لا توجد مهمة بشرية بهذا المعرف")
            if identity.id != task["assignee"]:
                raise _ApiError(
                    403,
                    f"only assignee {task['assignee']} may {action} this task",
                    "المسند إليه فقط يستطيع تنفيذ هذا الإجراء؛ لا انتحال",
                )
            arguments: dict[str, Any] = {
                "human_task_id": task_id, "actor": identity.id,
            }
            if action == "reject":
                arguments["reason"] = str(payload.get("reason", ""))
            if action == "complete":
                evidence = payload.get("evidence")
                if not isinstance(evidence, dict) or not evidence:
                    raise _ApiError(422, "completion requires evidence",
                                    "الإكمال يحتاج دليلًا؛ لا نجاح بلا دليل")
                arguments["evidence"] = evidence
            plan = Plan(
                id=f"api-human-{action}-{uuid.uuid4().hex[:10]}",
                goal=f"{action} human task {task_id}",
                max_parallel=1,
                tasks=(PlanTask(
                    id=action, capability=operation, arguments=arguments,
                    resource="human/company-review",
                ),),
            )
            system.orchestrator.submit(plan)
            # The gateway actor for this run is the signed-in assignee
            # themselves (verified above), never the orchestrator agent
            # impersonating them.  Restored afterwards; _with_system
            # serialises kernel access.
            previous_actor = system.orchestrator.actor
            kind = "company" if identity.has_exact("company") else "human"
            system.orchestrator.actor = Identity(id=identity.id, kind=kind)
            try:
                status = system.orchestrator.run(plan.id)
            finally:
                system.orchestrator.actor = previous_actor
            updated = next(
                t for t in system.client.call("human_tasks", {})["human_tasks"]
                if t["id"] == task_id)
            return {
                "human_task": updated,
                "plan_status": status["status"],
                "message_ar": "نُفذ الإجراء عبر البوابة وسُجل في التدقيق",
            }

        return self._with_system(run)

    def approvals(self) -> dict[str, Any]:
        def run(system: Any) -> dict[str, Any]:
            items = [{
                "id": approval["id"],
                "status": approval["status"],
                "requested_by": approval["requested_by"],
                "approver": approval["approver"],
                "summary": approval["summary"],
                "action_digest": approval["action_digest"],
                "expires_at": approval["expires_at"],
            } for approval in system.client.call("approvals", {})["approvals"]]
            return {
                "approvals": items,
                "message_ar": "الموافقات مرتبطة ببصمة فعل دقيقة وتُستهلك مرة واحدة",
            }

        return self._with_system(run)

    def approval_action(self, approval_id: str, action: str,
                        identity: ApiIdentity, payload: dict[str, Any]) -> dict[str, Any]:
        """Signed human approval/rejection (C1/P4, Q2/R11).

        API identity (who connects, role approver) is separate from
        the enrolled human principal (who signs): the envelope is
        verified against the kernel's durable principal registry, with
        a key different from the API key and a durable nonce.  No
        temporary registry is minted from the API key.
        """
        envelope = payload.get("envelope")
        if not isinstance(envelope, dict):
            raise _ApiError(400, "signed approval envelope is required",
                            "يلزم ظرف موافقة موقّع من المعتمِد")
        if envelope.get("signer_id") != identity.id:
            raise _ApiError(403, "envelope signer is not the authenticated approver",
                            "الموقّع ليس المعتمِد المصادَق")
        def run(system: Any) -> dict[str, Any]:
            approval = next(
                (a for a in system.client.call("approvals", {})["approvals"]
                 if a["id"] == approval_id), None)
            if approval is None:
                raise _ApiError(404, "unknown approval", "موافقة غير معروفة")
            try:
                if action == "approve":
                    updated = system.client.approve(
                        approval_id, envelope=envelope)["approval"]
                    return {"approval": {"id": updated["id"], "status": updated["status"],
                                         "approvers": list(updated["approvers"])},
                            "message_ar": "اعتُمدت بظرف موقّع؛ أعد تشغيل الخطة للاستئناف"}
                if action == "reject":
                    if approval["status"] != "pending":
                        raise _ApiError(409, f"approval is {approval['status']}",
                                        "الموافقة ليست معلّقة")
                    system.client.reject(approval_id, envelope=envelope)
                    return {"approval": {"id": approval.id, "status": "rejected"},
                            "message_ar": "رُفضت بظرف موقّع"}
            except _ApiError:
                raise
            except Exception as exc:
                raise _ApiError(
                    403, f"signed approval refused: {exc}",
                    "رُفض الظرف الموقّع؛ تحقق من تسجيل المعتمِد ومفتاحه") from None
            raise _ApiError(404, "unknown approval action", "إجراء غير معروف")
        return self._with_system(run)

    def metrics(self) -> dict[str, Any]:
        state_exists = Path(self.config.state_path).is_file()
        health = health_report(self.config.state_path) if state_exists else {
            "healthy": True, "state": {}, "alerts": [],
            "message_ar": "الحالة لم تُهيأ بعد",
        }
        return {
            "uptime_seconds": round(time.time() - self.started_at, 3),
            "requests_total": self.requests_total,
            "health": health,
            "queue": self.queue.stats() if self.queue else None,
            "scope_ar": "خدمة محلية على مضيف واحد؛ ليست نشرًا على الإنترنت",
        }


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(
        redact(payload), ensure_ascii=False, sort_keys=True
    ).encode("utf-8")


def make_server(service: UaoService) -> ThreadingHTTPServer:
    config = service.config
    validate_service_config(config)
    tls_context = build_tls_context(config)
    tls_enabled = tls_context is not None
    cors_origins = frozenset(config.cors_origins)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = config.request_timeout_seconds
        server_version = "UAO"
        sys_version = ""

        def log_message(self, *args: Any) -> None:
            pass

        def version_string(self) -> str:
            return "UAO"

        # -- response plumbing: security headers on *every* response --
        def _allowed_origin(self) -> str | None:
            origin = self.headers.get("Origin", "").strip()
            if not origin:
                return None
            try:
                normalized = _normalize_cors_origin(origin)
            except ValidationError:
                return None
            return normalized if normalized in cors_origins else None

        def _send(
            self,
            status: int,
            body: bytes,
            content_type: str | None,
            extra_headers: dict[str, str] | None = None,
            csp: str | None = None,
        ) -> None:
            try:
                self.send_response(status)
                if content_type:
                    self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header(
                    "Content-Security-Policy", csp or CONTENT_SECURITY_POLICY
                )
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Permissions-Policy", PERMISSIONS_POLICY)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Cross-Origin-Opener-Policy", "same-origin")
                if tls_enabled:
                    self.send_header(
                        "Strict-Transport-Security",
                        "max-age=31536000; includeSubDomains",
                    )
                # CORS closed by default: only an exact allowlisted
                # Origin is echoed, never "*", never with credentials.
                if self.headers.get("Origin"):
                    self.send_header("Vary", "Origin")
                    allowed = self._allowed_origin()
                    if allowed:
                        self.send_header("Access-Control-Allow-Origin", allowed)
                for name, value in (extra_headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def _send_json(
            self,
            status: int,
            payload: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self._send(
                status, _json_bytes(payload),
                "application/json; charset=utf-8", extra_headers,
            )

        def send_error(self, code: int, message: str | None = None,
                       explain: str | None = None) -> None:
            # Malformed requests / unsupported methods still get the
            # security headers and a JSON body, never the default
            # HTML error page.
            self._send_json(code, {
                "ok": False, "error": "request refused",
                "message_ar": "رُفض الطلب بأمان",
            })

        def _content_lengths(self) -> list[str]:
            get_all = getattr(self.headers, "get_all", None)
            values = get_all("Content-Length") if get_all else None
            if values is None:
                single = self.headers.get("Content-Length")
                return [] if single is None else [single]
            return list(values)

        def _reject_smuggling(self, message: str) -> None:
            self.close_connection = True
            raise _ApiError(400, message, "طلب مشوّه؛ أُغلق الاتصال بأمان")

        def _read_body(self, method: str = "POST") -> bytes:
            transfer = self.headers.get_all("Transfer-Encoding") \
                if hasattr(self.headers, "get_all") else (
                    [self.headers["Transfer-Encoding"]]
                    if self.headers.get("Transfer-Encoding") else []
                )
            lengths = self._content_lengths()
            if transfer:
                self._reject_smuggling("chunked/transfer-encoded bodies are not accepted")
            if len(lengths) > 1 or (lengths and "," in lengths[0]):
                self._reject_smuggling("duplicate Content-Length")
            if not lengths:
                return b""
            raw_length = lengths[0].strip()
            if not raw_length.isdigit():
                self._reject_smuggling("invalid Content-Length")
            size = int(raw_length)
            if method != "POST" and size > 0:
                # GET/HEAD/OPTIONS with a body is a smuggling vector:
                # the body would be parsed as the next request.
                self._reject_smuggling(f"{method} requests must not carry a body")
            if size > config.max_body_bytes:
                self.close_connection = True
                raise _ApiError(413, "body too large",
                                f"المحتوى أكبر من الحد {config.max_body_bytes} بايت")
            body = self.rfile.read(size)
            if len(body) != size:
                self._reject_smuggling("truncated body")
            return body

        def _payload(self, body: bytes) -> dict[str, Any]:
            if not body:
                return {}
            try:
                data = strict_json_loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise _ApiError(400, "body must be JSON", "المحتوى يجب أن يكون JSON")
            if not isinstance(data, dict):
                raise _ApiError(400, "body must be a JSON object",
                                "المحتوى يجب أن يكون كائن JSON")
            return data

        def _preflight(self) -> None:
            """CORS preflight: allowlisted origins only, no credentials."""
            requested = self.headers.get("Access-Control-Request-Method", "")
            if not requested:
                raise _ApiError(405, "method not allowed", "طريقة غير مسموحة")
            allowed = self._allowed_origin()
            if allowed is None or requested.upper() not in {"GET", "POST"}:
                # No Access-Control-Allow-Origin: the browser blocks it.
                raise _ApiError(403, "origin not allowed for CORS",
                                "هذا الأصل غير مسموح له بالوصول من المتصفح")
            self._send(204, b"", None, {
                "Access-Control-Allow-Methods": CORS_ALLOW_METHODS,
                "Access-Control-Allow-Headers": CORS_ALLOW_HEADERS,
                "Access-Control-Max-Age": "600",
                "Vary": "Origin, Access-Control-Request-Method, "
                        "Access-Control-Request-Headers",
            })

        def _dispatch(self, method: str) -> None:
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            try:
                if (
                    not self.path.startswith("/")
                    or "\\" in self.path
                    or any(ord(ch) < 32 for ch in self.path)
                    or parsed.fragment
                ):
                    self._reject_smuggling("invalid request target")
                # Validate framing for every method, including public
                # routes, before any handler runs.
                body = self._read_body(method)
                if method == "OPTIONS":
                    self._preflight()
                    return
                if method not in {"GET", "POST"}:
                    self._send_json(405, {
                        "ok": False, "error": "method not allowed",
                        "message_ar": "طريقة غير مسموحة",
                    }, {"Allow": CORS_ALLOW_METHODS})
                    return
                if method == "GET" and path in {"/", "/ui"}:
                    nonce = uuid.uuid4().hex
                    html = UI_HTML.replace("__CSP_NONCE__", nonce)
                    self._send(
                        200, html.encode("utf-8"),
                        "text/html; charset=utf-8",
                        csp=_csp_with_nonce(nonce),
                    )
                    return
                if method == "GET" and path == "/api/health":
                    self._send_json(200, service.health())
                    return
                identity = service.authenticate(
                    method=method, path=path, headers=self.headers,
                    body=body, query=parsed.query,
                )
                payload = self._payload(body)
                parts = [unquote(p) for p in path.split("/") if p]

                # Role matrix: see module docstring.  Approver sees
                # approvals only; viewer is read-only without metrics/
                # jobs/approvals/human tasks; metrics+jobs are
                # operator/admin (operator kept for the existing UI
                # and tests — admin-only would break both without a
                # security gain, since operator already executes).
                if method == "GET" and path == "/api/capabilities":
                    service.require(identity, "viewer", "operator")
                    self._send_json(200, service.capabilities())
                elif method == "GET" and path == "/api/metrics":
                    service.require(identity, "operator")
                    self._send_json(200, service.metrics())
                elif method == "GET" and path == "/api/approvals":
                    service.require(identity, "approver", "operator")
                    self._send_json(200, service.approvals())
                elif method == "POST" and len(parts) == 4 and parts[:2] == ["api", "approvals"] and parts[3] in {"approve", "reject"}:
                    # Exact approver role; admin/operator cannot approve.
                    service.require_exact(identity, "approver")
                    self._send_json(200, service.approval_action(parts[2], parts[3], identity, payload))
                elif method == "POST" and path == "/api/goals/review":
                    service.require(identity, "operator")
                    self._send_json(200, service.review_goal(payload))
                elif method == "POST" and path == "/api/goals":
                    service.require(identity, "operator")
                    self._send_json(201, service.create_goal(payload))
                elif method == "GET" and path == "/api/plans":
                    service.require(identity, "viewer", "operator")
                    self._send_json(200, service.list_plans())
                elif method == "GET" and len(parts) == 4 and parts[:2] == ["api", "plans"] and parts[3] == "export":
                    # P5: export plan.json for offline signing;
                    # no key field is ever accepted here.
                    service.require(identity, "viewer", "operator")
                    self._send_json(200, service.export_plan(parts[2]))
                elif method == "GET" and len(parts) == 3 and parts[:2] == ["api", "plans"]:
                    service.require(identity, "viewer", "operator")
                    self._send_json(200, service.plan_status(parts[2]))
                elif method == "POST" and len(parts) == 4 and parts[:2] == ["api", "plans"] and parts[3] == "run":
                    service.require(identity, "operator")
                    self._send_json(202, service.run_plan(parts[2], payload))
                elif method == "POST" and len(parts) == 4 and parts[:2] == ["api", "plans"] and parts[3] == "cancel":
                    service.require(identity, "operator")
                    self._send_json(200, service.cancel_plan(parts[2]))
                elif method == "GET" and path == "/api/human-tasks":
                    # Exact roles: viewer/approver alone get nothing;
                    # human/company are filtered to their own tasks
                    # inside list_human_tasks.
                    service.require_exact(
                        identity, "operator", "admin", "human", "company"
                    )
                    self._send_json(200, service.list_human_tasks(identity))
                elif method == "POST" and len(parts) == 4 and parts[:2] == ["api", "human-tasks"]:
                    # No operator, no admin wildcard: the assignee only.
                    service.require_exact(identity, "human", "company")
                    self._send_json(
                        200,
                        service.human_task_action(parts[2], parts[3], identity, payload),
                    )
                elif method == "GET" and path == "/api/jobs":
                    service.require(identity, "operator")
                    if service.queue is None:
                        raise _ApiError(409, "no worker queue configured",
                                        "لا طابور عمال مضبوط")
                    self._send_json(200, {
                        "jobs": [j.to_record() for j in service.queue.list_jobs()],
                        "stats": service.queue.stats(),
                    })
                else:
                    raise _ApiError(404, f"unknown route {method} {path}",
                                    "مسار غير معروف")
            except _ApiError as exc:
                extra = (
                    {"Allow": CORS_ALLOW_METHODS} if exc.status == 405 else None
                )
                self._send_json(exc.status, {
                    "ok": False, "error": exc.message, "message_ar": exc.message_ar,
                }, extra)
            except UAOError as exc:
                self._send_json(422, {
                    "ok": False, "error": scrub_text(str(exc)),
                    "message_ar": "رُفض الطلب بأمان؛ راجع السبب",
                })
            except Exception as exc:  # never leak internals/secrets
                self._send_json(500, {
                    "ok": False, "error": type(exc).__name__,
                    "message_ar": "خطأ داخلي؛ لم يُنفذ شيء خارج البوابة",
                })

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._dispatch("OPTIONS")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch("PUT")

        def do_PATCH(self) -> None:  # noqa: N802
            self._dispatch("PATCH")

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch("DELETE")

        def do_HEAD(self) -> None:  # noqa: N802
            self._dispatch("HEAD")

    class _Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 64
        _slots = threading.BoundedSemaphore(32)

        def process_request(self, request: Any, client_address: Any) -> None:
            if not self._slots.acquire(blocking=False):
                try:
                    request.sendall(
                        b"HTTP/1.1 503 Service Unavailable\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                except OSError:  # silent-ok: best-effort cleanup of an already-dead resource
                    pass
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self._slots.release()
                raise

        def process_request_thread(self, request: Any, client_address: Any) -> None:
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._slots.release()
        address_family = (
            socket.AF_INET6 if ":" in config.host else socket.AF_INET
        )

        def handle_error(self, request: Any, client_address: Any) -> None:
            # TLS handshake failures etc. must not dump tracebacks
            # (or request data) to stderr.
            pass

    server = _Server((config.host, config.port), Handler)
    if tls_context is not None:
        try:
            server.socket = tls_context.wrap_socket(
                server.socket, server_side=True
            )
        except (ssl.SSLError, OSError) as exc:
            server.server_close()
            raise ValidationError(
                f"cannot start TLS listener: {type(exc).__name__}"
            ) from None
    server.tls_enabled = tls_enabled  # type: ignore[attr-defined]
    # N-01: the derived audience binds the actual bound port, so
    # an ephemeral-port service still refuses sibling signatures.
    service._bound_port = int(server.server_address[1])
    return server


def _env_int(name: str, default: str) -> int:
    raw = os.environ.get(name, default)
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ValidationError(f"{name} must be an integer") from None


def config_from_env(
    *,
    state_path: str | None = None,
    queue_path: str | None = None,
    host: str | None = None,
    port: int | None = None,
    identities_file: str | None = None,
    tls_certfile: str | None = None,
    tls_keyfile: str | None = None,
    tls_client_cafile: str | None = None,
    cors_origins: tuple[str, ...] | None = None,
    audiences: tuple[str, ...] | None = None,
) -> ServiceConfig:
    """Build config from safe environment settings.

    Identities come from ``UAO_API_IDENTITIES`` or a JSON file that must
    be owner-only (0600): ``{"operator-1": {"key": "...", "roles":
    ["operator"]}}``.  Keys are never accepted on the command line.
    TLS comes from ``UAO_TLS_CERT``/``UAO_TLS_KEY`` (and optional
    ``UAO_TLS_CLIENT_CA`` for mTLS); CORS allowlist origins from
    comma-separated ``UAO_CORS_ORIGINS``.  All values pass the same
    fail-closed validation as programmatic config — e.g. a
    non-loopback ``UAO_HOST`` without TLS is refused here.
    """
    # W1 first: UAO_OWNER_KEY_FILE without the declared
    # delegation variable refuses before anything else parses.
    if os.environ.get("UAO_OWNER_KEY_FILE") and \
            os.environ.get("UAO_OWNER_KEY_DELEGATION", "").strip() \
            not in {"1", "true", "yes"}:
        raise ValidationError(
            "W1: UAO_OWNER_KEY_FILE in an automated service "
            "process without declared delegation is refused; "
            "pass --owner-key-delegation (or set "
            "UAO_OWNER_KEY_DELEGATION=1) to declare that this "
            "process holds the owner's key, or run without the "
            "key from a pre-signed plan approval document "
            "(--plan-approval-file)")
    identities = load_identities_from_env()
    file_path = identities_file or os.environ.get("UAO_API_IDENTITIES_FILE", "")
    if file_path:
        path = Path(file_path).expanduser()
        try:
            mode = path.stat().st_mode & 0o777
        except OSError:
            raise ValidationError(f"identities file does not exist: {path}") from None
        if mode & 0o077:
            raise ValidationError(
                f"identities file {path} must be owner-only (chmod 600)"
            )
        try:
            raw = strict_json_loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ValidationError(f"identities file {path} is not valid JSON") from None
        if not isinstance(raw, dict):
            raise ValidationError("identities file must contain a JSON object")
        for identity_id, entry in raw.items():
            if str(identity_id) in identities:
                raise ValidationError(f"duplicate identity {identity_id!r}")
            if not isinstance(entry, dict) or not isinstance(entry.get("key"), str):
                raise ValidationError(
                    f"identity {identity_id!r} entry needs a string key"
                )
            roles = entry.get("roles", ["viewer"])
            if not isinstance(roles, list) or not all(
                isinstance(role, str) for role in roles
            ):
                raise ValidationError(
                    f"identity {identity_id!r} roles must be a list of strings"
                )
            identities[str(identity_id)] = ApiIdentity(
                id=str(identity_id),
                key=entry["key"].encode("utf-8"),
                roles=frozenset(roles),
            )
    if audiences is None:
        raw_audiences = os.environ.get("UAO_AUDIENCES", "").strip()
        audiences = tuple(
            part.strip() for part in raw_audiences.split(",")
            if part.strip())
    if cors_origins is None:
        raw_cors = os.environ.get("UAO_CORS_ORIGINS", "").strip()
        cors_origins = tuple(
            part.strip() for part in raw_cors.split(",") if part.strip()
        )
    return ServiceConfig(
        state_path=state_path or os.environ.get("UAO_STATE", "uao-state.db"),
        queue_path=queue_path or os.environ.get("UAO_QUEUE") or None,
        host=host or os.environ.get("UAO_HOST", "127.0.0.1"),
        port=port if port is not None else _env_int("UAO_PORT", "8765"),
        identities=identities,
        rate_per_minute=_env_int("UAO_RATE_PER_MINUTE", "240"),
        tls_certfile=tls_certfile or os.environ.get("UAO_TLS_CERT") or None,
        tls_keyfile=tls_keyfile or os.environ.get("UAO_TLS_KEY") or None,
        tls_client_cafile=(
            tls_client_cafile or os.environ.get("UAO_TLS_CLIENT_CA") or None
        ),
        cors_origins=cors_origins,
        audiences=audiences,
        owner_principal_id=os.environ.get("UAO_OWNER_PRINCIPAL") or None,
        owner_key_file=os.environ.get("UAO_OWNER_KEY_FILE") or None,
        # P4: UAO_OWNER_KEY_FILE alone never delegates silently;
        # the declaration is its own explicit variable.
        owner_key_delegation=os.environ.get(
            "UAO_OWNER_KEY_DELEGATION", "").strip() in {
                "1", "true", "yes"},
        plan_approval_file=os.environ.get(
            "UAO_PLAN_APPROVAL_FILE") or None,
        kernel_key_file=os.environ.get("UAO_KERNEL_KEY_FILE") or None,
    )


def main() -> int:
    """``uao-serve`` entrypoint: local API + Arabic UI from env config."""
    serve(config_from_env())
    return 0


def serve(config: ServiceConfig) -> dict[str, Any]:
    service = UaoService(config)
    # F-11: fail early, before binding, when the state cannot serve
    # (e.g. a demo/simulated state with no enrolled owner): the
    # kernel launch is probed now instead of at the first request.
    try:
        service._client().status()
    except Exception as exc:
        service.close()
        raise ValidationError(
            "refusing to serve: the kernel for this state did not "
            f"start ({type(exc).__name__}: {exc}); a demo/simulated "
            "state has no enrolled owner -- initialise a real state "
            "first (uao init --state ... --admin ... --key-file ...) "
            "and enroll the wrapper principals, then serve") from exc
    server = make_server(service)
    host, port = server.server_address[:2]
    scheme = "https" if config.tls_enabled else "http"
    print(f"UAO local service: {scheme}://{host}:{port}/ui (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:  # silent-ok: operator stop
        pass
    finally:
        server.shutdown()
        server.server_close()
        service.close()
    return {"host": host, "port": port, "tls": config.tls_enabled, "stopped": True}

UI_HTML = """<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UAO — لوحة التنسيق المحلية</title>
<style nonce="__CSP_NONCE__">
body{font-family:system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
header{padding:20px 24px;background:#111c33;border-bottom:1px solid #24365e}
main{padding:20px 24px;max-width:1100px;margin:auto}
.card{background:#16233f;border:1px solid #24365e;border-radius:14px;padding:16px;margin:14px 0}
label{display:block;margin:8px 0 4px;color:#a5b4fc}
input,textarea,select{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #334155;background:#0b1220;color:#e2e8f0}
button{background:#2563eb;color:white;border:0;border-radius:9px;padding:10px 16px;margin:8px 4px 0;cursor:pointer}
button.secondary{background:#334155}
pre{white-space:pre-wrap;word-break:break-word;background:#0b1220;border-radius:10px;padding:12px;max-height:420px;overflow:auto}
.warn{color:#fbbf24}.muted{color:#94a3b8}table{width:100%;border-collapse:collapse}
td,th{border-bottom:1px solid #24365e;padding:8px;text-align:right}
</style>
</head>
<body>
<header><h1>UAO — لوحة التنسيق المحلية</h1>
<p class="muted">واجهة لغير التقني: قدرات وخطط ومهام بشرية/شركات وموافقات وصحة.
التعقيد مخفي، لكن الصلاحيات والمخاطر ظاهرة: كل تنفيذ عبر البوابة، ولا نجاح بلا دليل.</p></header>
<main>
<section class="card"><h2>هويتك المحلية</h2>
<label>معرف الهوية</label><input id="identity" autocomplete="off" placeholder="operator-1">
<label>مفتاح التوقيع المحلي (يبقى في متصفحك ولا يُرسل)</label>
<input id="key" type="password" autocomplete="off">
<button data-action="refresh">تحديث اللوحة</button>
<span id="authState" class="warn"></span></section>

<section class="card"><h2>الصحة والمقاييس</h2><pre id="metrics">—</pre></section>
<section class="card"><h2>القدرات المرتبطة</h2><div id="capabilities">—</div></section>
<section class="card"><h2>الخطط</h2><div id="plans">—</div></section>
<section class="card"><h2>مهام البشر والشركات</h2><div id="humans">—</div>
<p class="muted">القبول/الرفض/الإكمال من المسند إليه فقط، والإكمال بدليل.</p></section>
<section class="card"><h2>الموافقات</h2><div id="approvals">—</div></section>

<section class="card"><h2>هدف جديد (منظم وقابل للمراجعة)</h2>
<textarea id="goal" rows="10">{
  "goal": "حساب وتلخيص",
  "steps": [
    {"id": "calc", "capability": "math.stats", "arguments": {"values": [2, 4, 6]}},
    {"id": "note", "capability": "notes.write", "depends_on": ["calc"],
     "arguments": {"note_id": "ui-note", "text": "من الواجهة"}}
  ],
  "budget": {"max_calls": 10, "max_cost_units": 10}
}</textarea>
<button class="secondary" data-action="review-goal">مراجعة قبل التنفيذ</button>
<button data-action="create-goal">إنشاء الخطة</button>
<pre id="goalOut">راجع أولًا: الاختيار والبدائل والتكلفة والموافقات تظهر قبل أي تنفيذ.</pre>
</section>
</main>
<script nonce="__CSP_NONCE__">
const enc = new TextEncoder();
async function sign(method, path, bodyText){
  const id=document.getElementById('identity').value.trim();
  const keyText=document.getElementById('key').value;
  if(!id||!keyText) throw new Error('أدخل الهوية والمفتاح المحلي أولًا');
  const ts=String(Math.floor(Date.now()/1000));
  const nonce=[...crypto.getRandomValues(new Uint8Array(16))].map(b=>b.toString(16).padStart(2,'0')).join('');
  const digestBuf=await crypto.subtle.digest('SHA-256', enc.encode(bodyText||''));
  const digest=[...new Uint8Array(digestBuf)].map(b=>b.toString(16).padStart(2,'0')).join('');
  const audience=location.host;
  const msg=`uao-api-v2\\n${method}\\n${path}\\n\\napplication/json\\n${audience}\\n${ts}\\n${nonce}\\n${digest}`;
  const key=await crypto.subtle.importKey('raw', enc.encode(keyText), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
  const sigBuf=await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  const sig=[...new Uint8Array(sigBuf)].map(b=>b.toString(16).padStart(2,'0')).join('');
  return {'X-UAO-Identity':id,'X-UAO-Timestamp':ts,'X-UAO-Nonce':nonce,'X-UAO-Signature':sig,'X-UAO-Audience':audience,'Content-Type':'application/json'};
}
async function api(method, path, payload){
  const bodyText=payload===undefined?'':JSON.stringify(payload);
  const headers=await sign(method,path,bodyText);
  const res=await fetch(path,{method,headers,body:payload===undefined?undefined:bodyText});
  const data=await res.json();
  if(!res.ok) throw new Error(data.message_ar||data.error||res.status);
  return data;
}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function refreshAll(){
  const state=document.getElementById('authState');
  // Each section is fetched independently: a viewer/approver/human
  // sees only what their role allows instead of the whole board
  // failing on the first 403.
  const [metrics,caps,plans,humans,approvals]=await Promise.allSettled([
    api('GET','/api/metrics'),api('GET','/api/capabilities'),
    api('GET','/api/plans'),api('GET','/api/human-tasks'),api('GET','/api/approvals')]);
  const denied='غير متاح لدور هويتك';
  const ok=[metrics,caps,plans,humans,approvals].some(r=>r.status==='fulfilled');
  state.textContent=ok?'مصادق ✓ (تظهر الأقسام المسموحة لدورك فقط)':'خطأ: تحقق من الهوية والمفتاح';
  document.getElementById('metrics').textContent=metrics.status==='fulfilled'?JSON.stringify(metrics.value,null,2):denied;
  document.getElementById('capabilities').innerHTML=caps.status==='fulfilled'?'<table><tr><th>القدرة</th><th>النوع</th><th>الحالة</th><th>العمليات</th></tr>'+
    caps.value.components.map(c=>`<tr><td>${esc(c.name)}<br><small>${esc(c.id)}</small></td><td>${esc(c.kind)}</td><td>${esc(c.state)}</td><td>${esc(c.operations.join(', '))}</td></tr>`).join('')+'</table>':denied;
  document.getElementById('plans').innerHTML=plans.status==='fulfilled'?(plans.value.plans.length?plans.value.plans.map(p=>
    `<p><b>${esc(p.plan_id)}</b> — ${esc(p.status)} — ${esc(p.goal)}
     <button class="secondary" data-action="run-plan" data-id="${esc(p.plan_id)}">تنفيذ</button>
     <button class="secondary" data-action="export-plan" data-id="${esc(p.plan_id)}">تصدير للتوقيع</button>
     <button class="secondary" data-action="cancel-plan" data-id="${esc(p.plan_id)}">إلغاء</button></p>`).join(''):'لا خطط بعد'):denied;
  document.getElementById('humans').innerHTML=humans.status==='fulfilled'?(humans.value.human_tasks.length?humans.value.human_tasks.map(t=>
    `<p><b>${esc(t.title)}</b> — ${esc(t.status)} — المسند إليه: ${esc(t.assignee)}
     <button class="secondary" data-action="human-accept" data-id="${esc(t.id)}">قبول</button>
     <button class="secondary" data-action="human-complete" data-id="${esc(t.id)}">إكمال بدليل</button></p>`).join(''):'لا مهام بشرية'):denied;
  document.getElementById('approvals').innerHTML=approvals.status==='fulfilled'?(approvals.value.approvals.length?approvals.value.approvals.map(a=>
    `<p>${esc(a.id)} — ${esc(a.status)} — ${esc(a.summary)}</p>`).join(''):'لا موافقات مسجلة'):denied;
}
async function reviewGoal(){try{
  const data=await api('POST','/api/goals/review',JSON.parse(document.getElementById('goal').value));
  document.getElementById('goalOut').textContent=JSON.stringify(data,null,2);
}catch(e){document.getElementById('goalOut').textContent='خطأ: '+e.message}}
async function createGoal(){try{
  const data=await api('POST','/api/goals',JSON.parse(document.getElementById('goal').value));
  document.getElementById('goalOut').textContent=JSON.stringify(data,null,2);refreshAll();
}catch(e){document.getElementById('goalOut').textContent='خطأ: '+e.message}}
async function runPlan(id){try{await api('POST',`/api/plans/${id}/run`,{mode:'queue'});refreshAll()}catch(e){alert(e.message)}}
async function cancelPlan(id){try{await api('POST',`/api/plans/${id}/cancel`,{});refreshAll()}catch(e){alert(e.message)}}
async function exportPlan(id){try{const data=await api('GET',`/api/plans/${id}/export`);
  const blob=new Blob([JSON.stringify(data.plan,null,2)],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download=id+'.json';a.click();URL.revokeObjectURL(a.href);
  alert(data.message_ar)}catch(e){alert(e.message)}}
async function humanAction(id,action){try{await api('POST',`/api/human-tasks/${id}/${action}`,{});refreshAll()}catch(e){alert(e.message)}}
async function humanComplete(id){
  const ref=prompt('مرجع الدليل (مثال evidence://report-1)');
  if(!ref)return;
  try{await api('POST',`/api/human-tasks/${id}/complete`,{evidence:{report_ref:ref}});refreshAll()}
  catch(e){alert(e.message)}
}
document.addEventListener('click', event => {
  const button = event.target.closest('[data-action]');
  if (!button) return;
  const id = button.dataset.id || '';
  const actions = {
    'refresh': () => refreshAll(),
    'review-goal': () => reviewGoal(),
    'create-goal': () => createGoal(),
    'run-plan': () => runPlan(id),
    'cancel-plan': () => cancelPlan(id),
    'export-plan': () => exportPlan(id),
    'human-accept': () => humanAction(id, 'accept'),
    'human-complete': () => humanComplete(id),
  };
  if (actions[button.dataset.action]) actions[button.dataset.action]();
});
</script>
</body>
</html>
"""
