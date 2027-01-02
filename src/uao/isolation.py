"""Stronger local execution isolation (standard library only).

This is policy enforcement around subprocesses and HTTP, not a container
or VM sandbox.  It cannot stop trusted local code from using the host;
it does make adapter-declared execution fail closed on executable,
working-directory, environment, resource, output, origin, DNS/SSRF, and
redirect escapes.  Untrusted code still needs a real sandbox/microVM.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import re
import resource
import selectors
import signal
import socket
import ssl
import subprocess
import threading
import unicodedata
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canonical import scrub_text, strict_json_loads
from .errors import UnknownOutcomeError, IsolationError, ValidationError


@dataclass(frozen=True)
class ResourceLimits:
    timeout_seconds: float = 10.0
    cpu_seconds: int = 10
    memory_bytes: int = 512 * 1024 * 1024
    max_output_bytes: int = 1_000_000
    max_input_bytes: int = 1_000_000
    max_file_bytes: int = 16 * 1024 * 1024
    max_open_files: int = 64
    max_processes: int = 32

    def validate(self) -> None:
        values = (
            self.timeout_seconds, self.cpu_seconds, self.memory_bytes,
            self.max_output_bytes, self.max_input_bytes, self.max_file_bytes,
            self.max_open_files, self.max_processes,
        )
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in values):
            raise ValidationError("resource limits must be finite numbers")
        if not 0 < self.timeout_seconds <= 3600 or not 0 < self.cpu_seconds <= 3600:
            raise ValidationError("resource time limits out of range")
        caps = {
            "memory_bytes": 64 * 1024**3, "max_output_bytes": 64_000_000,
            "max_input_bytes": 64_000_000, "max_file_bytes": 1024**3,
            "max_open_files": 4096, "max_processes": 1024,
        }
        for name, cap in caps.items():
            if not 0 < getattr(self, name) <= cap:
                raise ValidationError(f"resource limit {name} out of range")


@dataclass(frozen=True)
class FilePolicy:
    """Working-directory jail and readable/writable roots for an adapter."""

    work_root: str | Path
    readable_roots: tuple[str | Path, ...] = ()
    writable_roots: tuple[str | Path, ...] = ()

    def resolve_workdir(self, cwd: str | Path | None = None) -> Path:
        root = Path(self.work_root).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True)
        target = Path(cwd).expanduser() if cwd else root
        if not target.is_absolute():
            target = root / target
        target = target.resolve()
        if target != root and root not in target.parents:
            raise IsolationError("subprocess working directory escapes its jail")
        target.mkdir(parents=True, exist_ok=True)
        return target

    def check_path(self, path: str | Path, *, write: bool = False) -> Path:
        target = Path(path).expanduser()
        if not target.is_absolute():
            target = Path(self.work_root).expanduser() / target
        target = target.resolve()
        roots = self.writable_roots if write else (self.readable_roots or (self.work_root,))
        for root_value in roots:
            root = Path(root_value).expanduser().resolve()
            if target == root or root in target.parents:
                return target
        raise IsolationError(
            f"path escapes {'writable' if write else 'readable'} roots: {target}"
        )


@dataclass(frozen=True)
class NetworkPolicy:
    allowed_origins: frozenset[str]
    allow_private: bool = False
    timeout_seconds: float = 10.0
    max_response_bytes: int = 1_000_000
    max_request_bytes: int = 1_000_000
    allowed_methods: frozenset[str] = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
    allowed_path_prefixes: tuple[str, ...] = ("/",)

    def validate(self) -> None:
        if not self.allowed_origins:
            raise ValidationError("network policy requires an origin allowlist")
        for origin in self.allowed_origins:
            _canonical_origin(origin)  # raises on malformed/credentialed origins
        if isinstance(self.timeout_seconds, bool) or not math.isfinite(self.timeout_seconds) or not 0 < self.timeout_seconds <= 300:
            raise ValidationError("network timeout out of range")
        if not 0 < self.max_response_bytes <= 64_000_000 or not 0 < self.max_request_bytes <= 64_000_000:
            raise ValidationError("network byte limits out of range")
        if not self.allowed_methods or not self.allowed_methods.issubset({"GET", "POST", "PUT", "PATCH", "DELETE"}):
            raise ValidationError("network methods out of range")
        if not self.allowed_path_prefixes:
            raise ValidationError("network path allowlist is required")
        for prefix in self.allowed_path_prefixes:
            _checked_path(prefix)



def _canonical_origin(value: str) -> str:
    if not isinstance(value, str) or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValidationError("invalid network origin")
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValidationError("invalid network origin")
    if parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValidationError("network origin must contain only scheme and authority")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("invalid network origin port") from exc
    host = parsed.hostname.rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError("invalid network origin host") from exc
    if ":" in host:
        host = f"[{host}]"
    default = 443 if parsed.scheme.lower() == "https" else 80
    suffix = f":{port}" if port and port != default else ""
    return f"{parsed.scheme.lower()}://{host}{suffix}"


def _checked_path(path: str) -> str:
    """Reject traversal in raw or repeatedly percent-encoded form."""
    if not isinstance(path, str) or not path.startswith("/") or "\\" in path:
        raise IsolationError("HTTP path must be a clean absolute path")
    if any(ord(c) <= 32 or ord(c) == 127 for c in path):
        raise IsolationError("HTTP path contains control characters")
    decoded = path
    for _ in range(4):
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if "\\" in decoded or "\x00" in decoded:
        raise IsolationError("HTTP path contains encoded separators")
    segments = decoded.split("/")
    if any(segment in {".", ".."} for segment in segments):
        raise IsolationError("HTTP path traversal refused")
    # Encoded slash/backslash changes segment structure at many origins.
    lowered = path.lower()
    if "%2f" in lowered or "%5c" in lowered or "%00" in lowered:
        raise IsolationError("HTTP path contains encoded separators")
    return path


def _path_allowed(path: str, prefixes: tuple[str, ...]) -> bool:
    for prefix in prefixes:
        clean = prefix.rstrip("/") or "/"
        if clean == "/" or path == clean or path.startswith(clean + "/"):
            return True
    return False

# SSRF address policy (audit N-01 on 0.10.22): the verdict must
# not depend on ipaddress classification flags (is_global /
# is_private / is_reserved), whose values changed in CPython
# security patch releases (CVE-2024-4032): on 3.11.17/3.12.15/
# 3.14.8 ::ffff:8.8.8.8 became "global" and the declared policy
# (translation forms refused outright, public embedded address
# included) silently stopped applying, turning release-check
# red.  The policy below is explicit prefix arithmetic only:
#
# * Translation/embedding forms -- IPv4-mapped, 6to4, Teredo,
#   IPv4-compatible, NAT64 (RFC 6052/8215), SIIT -- are refused
#   outright, whatever IPv4 they embed.  This client never
#   needs translation to reach a public origin (fail-closed).
# * ISATAP is the one exception: its wrapper is ordinary global
#   unicast, so it is judged by the embedded endpoint, checked
#   against the explicit IPv4 list below.
# * IPv4 is accepted only outside every IANA special-purpose /
#   non-global range listed here.
# * IPv6 is accepted only inside global unicast 2000::/3 and
#   outside the special-purpose ranges listed here.
_TRANSLATION_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "::ffff:0:0/96",      # IPv4-mapped
    "2002::/16",          # 6to4
    "2001::/32",          # Teredo
    "::/96",              # IPv4-compatible (incl. :: and ::1)
    "64:ff9b::/96",       # NAT64 well-known (RFC 6052)
    "64:ff9b:1::/48",     # NAT64 local-use (RFC 8215)
    "0:0:0:0:ffff::/96",  # SIIT IPv4-translated
))
_NON_GLOBAL_V4_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "0.0.0.0/8",          # "this host on this network"
    "10.0.0.0/8",         # private
    "100.64.0.0/10",      # CGNAT shared address space
    "127.0.0.0/8",        # loopback
    "169.254.0.0/16",     # link-local (incl. cloud metadata)
    "172.16.0.0/12",      # private
    "192.0.0.0/24",       # IETF protocol assignments
    "192.0.2.0/24",       # TEST-NET-1 documentation
    "192.31.196.0/24",    # AS112 anycast
    "192.52.193.0/24",    # AMT anycast
    "192.88.99.0/24",     # 6to4 relay anycast (deprecated)
    "192.168.0.0/16",     # private
    "192.175.48.0/24",    # direct delegation AS112
    "198.18.0.0/15",      # benchmarking
    "198.51.100.0/24",    # TEST-NET-2 documentation
    "203.0.113.0/24",     # TEST-NET-3 documentation
    "224.0.0.0/4",        # multicast
    "240.0.0.0/4",        # reserved (incl. 255.255.255.255)
))
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")
_SPECIAL_V6_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "2001::/23",          # protocol assignments (ORCHID, AMT, AS112...)
    "2001:db8::/32",      # documentation
    "2620:4f:8000::/48",  # Direct Delegation AS112 (RFC 7534)
    "3fff::/20",          # documentation
    "5f00::/16",          # SRv6 SIDs
    # Outside 2000::/3, so already refused; listed so the
    # refusal reason survives any future widening of the
    # global-unicast test: discard-only, unique-local,
    # link-local, deprecated site-local, multicast.
    "100::/64", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
))


def _ipv4_is_non_global(ip: Any) -> bool:
    return any(ip in network for network in _NON_GLOBAL_V4_NETWORKS)


def _embedded_ipv4s(ip: Any) -> list[Any]:
    """IPv4 addresses embedded in IPv6 translation forms.

    Covers IPv4-mapped, 6to4, Teredo (server and client), the
    deprecated IPv4-compatible form, and ISATAP; NAT64 and SIIT
    are refused by prefix above and embed nothing here.
    Extraction is bit arithmetic, never classification flags.
    """
    out: list[Any] = []
    if not isinstance(ip, ipaddress.IPv6Address):
        return out
    if ip.ipv4_mapped is not None:
        out.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        out.append(ip.sixtofour)
    if ip.teredo is not None:
        out.extend(ip.teredo)
    if int(ip) >> 32 == 0 and int(ip) > 1:
        # ::a.b.c.d IPv4-compatible (excluding :: and ::1).
        out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if (int(ip) >> 32) & 0xFFFFFFFF in (0x00005EFE, 0x02005EFE):
        # ISATAP interface identifiers ::0:5efe:a.b.c.d and
        # ::200:5efe:a.b.c.d (RFC 5214 section 6.1: the second
        # form marks a globally unique IPv4) embed the IPv4
        # endpoint in the low 32 bits under any prefix.  Judging
        # only the first form accepted loopback/metadata in the
        # second (audit P-01 on 0.10.23).
        out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return out


def _ip_is_private(ip_text: str) -> bool:
    """True unless ip_text is ordinary global unicast.

    Explicit prefix policy only (see the table above); no
    ipaddress classification flag is consulted, so a CPython
    patch release cannot change the verdict silently.
    """
    ip = ipaddress.ip_address(ip_text)
    if isinstance(ip, ipaddress.IPv4Address):
        return _ipv4_is_non_global(ip)
    if any(ip in network for network in _TRANSLATION_NETWORKS):
        return True
    if ip not in _GLOBAL_UNICAST_V6:
        return True
    if any(ip in network for network in _SPECIAL_V6_NETWORKS):
        return True
    # ISATAP under a global wrapper: only as public as the IPv4
    # endpoint it embeds, judged by the explicit IPv4 list.
    if any(_ipv4_is_non_global(embedded)
           for embedded in _embedded_ipv4s(ip)):
        return True
    return False


def _parse_ip_loose(host: str) -> Any:
    """Parse standard and inet_aton-style numeric IP forms.

    ``2130706433``, ``0x7f000001``, ``017700000001``, ``127.1``
    and ``0x7f.1`` are all loopback even though ``ipaddress``
    rejects them; a reader that only tries ``ipaddress`` is
    blind to the loose spelling of a private address (the
    adapters reader was, while inbox knew these forms).
    One parser for every entry point, here beside the policy.
    """
    text = host.strip().strip("[]").split("%", 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:  # silent-ok: parse probe; caller handles None
        pass
    if re.fullmatch(r"[0-9a-fA-FxX.]+", text) and any(
            ch.isdigit() for ch in text):
        try:
            return ipaddress.ip_address(
                socket.inet_ntoa(socket.inet_aton(text)))
        except (OSError, ValueError):
            return None
    return None


_METADATA_HOSTS = {
    "metadata", "metadata.google.internal", "metadata.google",
    "instance-data", "instance-data-compute",
    "metadata.azure.internal",
}


def _normalize_host_name(host: str) -> str:
    """Fold digit/dot spellings another reader may honour.

    Arabic-Indic and full-width digits, and ideographic/full-width
    label dots, name the same embedded address as ASCII digits
    and dots to some resolver or provider; classification must
    not depend on which spelling the caller chose.
    """
    text = host.strip().lower()
    for _ in range(3):
        decoded = urllib.parse.unquote(text)
        if decoded == text:
            break
        text = decoded
    folded = unicodedata.normalize("NFKC", text)
    labels = []
    for label in folded.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):  # silent-ok: probe
                pass
        labels.append(label)
    folded = unicodedata.normalize("NFKC", ".".join(labels))
    out = []
    for ch in folded:
        decimal = unicodedata.decimal(ch, None)
        if decimal is not None:
            out.append(str(decimal))
        elif ch in {"\u3002", "\uff61", "\u2024"}:
            out.append(".")
        else:
            out.append(ch)
    return "".join(out).rstrip(".").strip("[]")


def _numeric_token_value(token: str) -> int | None:
    """One inet_aton component: decimal, octal or hex, else None."""
    if not token or len(token) > 20:
        return None
    try:
        if token.startswith("0x"):
            return int(token, 16) if len(token) > 2 else None
        if len(token) > 1 and token.startswith("0") and token.isdigit():
            if any(ch in "89" for ch in token):
                return None
            return int(token, 8)
        return int(token, 10) if token.isdigit() else None
    except ValueError:  # silent-ok: parse probe; caller handles None
        return None


def _embedded_ipv4(values: list[int]) -> Any:
    """inet_aton shorthand: 127.1 and 127.0.1 are 127.0.0.1/127.0.0.1
    forms; the last component fills the remaining bytes."""
    if not 2 <= len(values) <= 4:
        return None
    if any(value > 255 for value in values[:-1]):
        return None
    tail_bytes = 5 - len(values)
    if values[-1] >= 256 ** tail_bytes:
        return None
    raw = bytes(values[:-1]) + values[-1].to_bytes(tail_bytes, "big")
    return ipaddress.IPv4Address(raw)


def _numeric_run_candidates(values: list[int]) -> list[Any]:
    """Embedded IPv4 candidates from one maximal numeric run.

    A single small number is an ordinary numeric subdomain
    (123.example.com), not an address: only a full 32-bit
    integer/hex/octal label with a non-zero first octet counts.
    Every window of a run of 2+ is scanned, so a public or
    non-octet head cannot hide a private shorthand after it
    (2027.127.0.1, 8.127.0.1).  The one explicit exception is
    a date-like year-month-day run (2027-01-01, 2027.10.01):
    it is a date, not re-read as a shorter shorthand, and the
    promise in _host_is_private names that exception instead
    of claiming every embedded form without qualification.
    """
    if len(values) == 1:
        value = values[0]
        if 0x01000000 <= value <= 0xFFFFFFFF:
            return [ipaddress.IPv4Address(value)]
        return []
    if len(values) == 3 and 1900 <= values[0] <= 2999 \
            and 1 <= values[1] <= 12 and 1 <= values[2] <= 31:
        return []
    out = []
    for size in (4, 3, 2):
        for i in range(len(values) - size + 1):
            candidate = _embedded_ipv4(values[i:i + size])
            if candidate is not None:
                out.append(candidate)
    return out


def _dashed_ipv6_candidate(label: str) -> Any:
    """sslip-style IPv6 in one label: fd00--1, 0-0-...-1, fd00__1.

    A run of two or more separators (``--``, ``__``, ``-_``,
    ``---``) is the ``::`` compression; a dashed IPv4 tail
    (``--ffff-8-8-8-8``) is rebuilt as the dotted tail it names.
    """
    segments = re.split(r"[-_]+", label)
    separators = re.findall(r"[-_]+", label)
    if not separators:
        return None
    if not any(len(sep) >= 2 for sep in separators) and \
            sum(len(sep) for sep in separators) < 7:
        return None

    def join(parts: list[str], seps: list[str]) -> str:
        text = parts[0]
        for sep, part in zip(seps, parts[1:]):
            text += ("::" if len(sep) >= 2 else ":") + part
        return text

    texts = [join(segments, separators)]
    if len(segments) >= 5:
        tail = [_numeric_token_value(part) for part in segments[-4:]]
        if all(value is not None and value <= 255 for value in tail):
            head = segments[:-4]
            boundary = separators[len(head) - 1] if head else "--"
            texts.append(
                join(head, separators[:len(head) - 1])
                + ("::" if len(boundary) >= 2 else ":")
                + ".".join(str(value) for value in tail))
    for text in texts:
        try:
            candidate = ipaddress.IPv6Address(text)
        except ValueError:  # silent-ok: parse probe
            continue
        # An ordinary double-hyphen name (a--b, dead--beef)
        # also parses as an address outside every allocated
        # range; only a global, translation or special-purpose
        # prefix is an embedded address worth judging.
        if candidate in _GLOBAL_UNICAST_V6 or any(
                candidate in network
                for network in _TRANSLATION_NETWORKS
                + _SPECIAL_V6_NETWORKS):
            return candidate
    return None

def _embedded_candidates(labels: list[str]) -> list[Any]:
    candidates: list[Any] = []
    # Dotted numeric runs across labels.
    run: list[int] = []
    for label in labels + [""]:
        value = _numeric_token_value(label)
        if value is None:
            candidates.extend(_numeric_run_candidates(run))
            run = []
        else:
            run.append(value)
    for label in labels:
        # A literal IPv6 label, or the dashed sslip spelling.
        for candidate in (_dashed_ipv6_candidate(label),):
            if candidate is not None:
                candidates.append(candidate)
        if ":" in label:
            try:
                candidates.append(ipaddress.ip_address(label))
            except ValueError:  # silent-ok: parse probe
                pass
        # Dashed/underscored numeric runs inside one label:
        # 127-0-0-1, 127-1, 0x7f-0-0-1, ip-10-0-0-5.
        run = []
        for token in re.split(r"[-_]", label) + [""]:
            value = _numeric_token_value(token)
            if value is None:
                candidates.extend(_numeric_run_candidates(run))
                run = []
            else:
                run.append(value)
    return candidates


def _host_is_private(host: str) -> bool:
    """One host reader for adapters, inbox and the resolver.

    Metadata/local names are private by name; numeric forms --
    standard or inet_aton-loose -- are judged by the explicit
    prefix policy above, translation forms refused outright,
    never unwrapped to the embedded IPv4.  A DNS name embedding
    an IP literal in its labels is judged by every embedded
    address it carries, in dotted, dashed, underscored, integer,
    hex, octal, shorthand, IPv6-dashed and non-ASCII-digit
    spellings: any private embedded address makes the name
    private, so a public or non-octet head cannot hide it,
    while an ordinary small numeric subdomain
    (123.example.com) is not an embedded address at all and
    a date-like year-month-day run is a date, not a shorthand.
    This name layer is advisory
    defense-in-depth; the final word is resolve_host_checked,
    which resolves once and pins the checked address for the
    connection (no DNS-rebinding gap between check and connect).
    """
    lowered = _normalize_host_name(host)
    if (
        lowered in _METADATA_HOSTS
        or lowered == "localhost"
        or lowered.endswith(
            (".localhost", ".local", ".internal", ".home.arpa"))
    ):
        return True
    address = _parse_ip_loose(lowered)
    if address is not None:
        return _ip_is_private(str(address))
    return any(
        _ip_is_private(str(candidate))
        for candidate in _embedded_candidates(lowered.split(".")))

def resolve_host_checked(
    host: str, port: int, *, allow_private: bool, timeout_seconds: float = 5.0
) -> list[str]:
    """Resolve once, within a deadline, and reject non-global answers.

    The HTTP client connects to a checked address (not a second DNS
    lookup), closing the usual DNS-rebinding/TOCTOU gap for this call.
    ``getaddrinfo`` has no timeout parameter, so it runs in a daemon
    thread; a late answer is discarded and never connected to.
    """
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise IsolationError("DNS deadline exceeded")
    if not isinstance(host, str) or not host or any(ord(c) <= 32 or ord(c) == 127 for c in host):
        raise IsolationError("invalid host")
    normalized = host.rstrip(".").lower()
    if normalized in {"localhost"} or normalized.endswith(".localhost") or normalized.endswith(".local"):
        if not allow_private:
            raise IsolationError("private/local host requires explicit allow_private")
        return ["127.0.0.1"]
    loose = _parse_ip_loose(normalized)
    if loose is not None:
        addresses = [str(loose)]
    else:
        try:
            normalized = normalized.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise IsolationError("invalid DNS host") from exc
        result: dict[str, Any] = {}
        def lookup() -> None:
            try:
                result["infos"] = socket.getaddrinfo(
                    normalized, port, type=socket.SOCK_STREAM
                )
            except BaseException as exc:  # surfaced below, bounded by deadline
                result["error"] = exc
        thread = threading.Thread(target=lookup, daemon=True)
        thread.start()
        thread.join(timeout_seconds)
        if thread.is_alive():
            raise IsolationError("DNS resolution deadline exceeded")
        if "error" in result:
            raise IsolationError(
                f"DNS resolution failed for {host}: {result['error']}"
            ) from result["error"]
        addresses = sorted({str(info[4][0]) for info in result.get("infos", [])})
    if not addresses:
        raise IsolationError(f"DNS returned no addresses for {host}")
    if not allow_private and any(_ip_is_private(address) for address in addresses):
        raise IsolationError("DNS answer contains a non-global address (SSRF guard)")
    return addresses

class SafeHttpClient:
    """Allowlisted HTTP(S) with checked DNS, no redirects, capped bodies."""

    def __init__(self, policy: NetworkPolicy) -> None:
        policy.validate()
        self.policy = policy

    def request_json(
        self,
        method: str,
        url: str,
        *,
        body: dict[str, Any] | None = None,
        body_bytes: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """One total deadline covers DNS, connect, TLS, send and read."""
        deadline = time.monotonic() + self.policy.timeout_seconds
        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise IsolationError("HTTP total deadline exceeded")
            return left
        method = method.upper()
        if method not in self.policy.allowed_methods:
            raise IsolationError(f"HTTP method not allowed by policy: {method}")
        if body is not None and body_bytes is not None:
            raise IsolationError("HTTP body and body_bytes are mutually exclusive")
        if not isinstance(url, str) or any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
            raise IsolationError("invalid HTTP URL")
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise IsolationError(f"invalid HTTP URL: {url}")
        if parsed.username or parsed.password or parsed.fragment:
            raise IsolationError("credentials/fragment in URL are forbidden")
        try:
            parsed_port = parsed.port
        except ValueError as exc:
            raise IsolationError("invalid HTTP URL port") from exc
        origin = _canonical_origin(
            f"{parsed.scheme.lower()}://{parsed.netloc}"
        )
        allowed = {_canonical_origin(item) for item in self.policy.allowed_origins}
        if origin not in allowed:
            raise IsolationError(f"origin not allowlisted: {origin}")
        path = _checked_path(parsed.path or "/")
        if not _path_allowed(path, self.policy.allowed_path_prefixes):
            raise IsolationError(f"path not allowed by network policy: {path}")
        if parsed.query:
            if any(ord(c) <= 32 or ord(c) == 127 for c in parsed.query):
                raise IsolationError("HTTP query contains control characters")
            path += "?" + parsed.query
        port = parsed_port or (443 if parsed.scheme.lower() == "https" else 80)
        addresses = resolve_host_checked(
            parsed.hostname, port, allow_private=self.policy.allow_private,
            timeout_seconds=remaining(),
        )
        payload = b""
        request_headers = {"Accept": "application/json"}  # conn closed explicitly below
        if body is not None or body_bytes is not None:
            payload = body_bytes if body_bytes is not None else json.dumps(
                body, ensure_ascii=False, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
            if len(payload) > self.policy.max_request_bytes:
                raise IsolationError("HTTP request exceeded cap")
            request_headers["Content-Type"] = "application/json"
            request_headers["Content-Length"] = str(len(payload))
        forbidden = {"host", "content-length", "connection", "transfer-encoding", "te", "trailer"}
        for name, value in (headers or {}).items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise IsolationError("HTTP headers must be strings")
            if name.lower() in forbidden:
                raise IsolationError(f"HTTP header may not be overridden: {name}")
            if not name or any(not (c.isalnum() or c in "!#$%&'*+-.^_`|~") for c in name):
                raise IsolationError("invalid HTTP header name")
            if any(ord(c) < 32 or ord(c) == 127 for c in value):
                raise IsolationError("HTTP header contains control characters")
            request_headers[name] = value
        host_header = parsed.hostname.rstrip(".").lower()
        if ":" in host_header:
            host_header = f"[{host_header}]"
        if parsed_port:
            host_header = f"{host_header}:{parsed_port}"
        request_headers["Host"] = host_header

        request_headers["Connection"] = "close"
        request_line = f"{method} {path} HTTP/1.1\r\n"
        header_blob = "".join(
            f"{name}: {value}\r\n" for name, value in request_headers.items()
        )
        request_bytes = (request_line + header_blob + "\r\n").encode("utf-8") + payload
        if len(request_bytes) > self.policy.max_request_bytes + 65536:
            raise IsolationError("HTTP request exceeded cap")
        last_error: Exception | None = None
        for address in addresses:
            raw_sock: socket.socket | None = None
            sock: socket.socket | None = None
            sent = False
            try:
                raw_sock = socket.create_connection((address, port), timeout=remaining())
                sock = raw_sock
                if parsed.scheme.lower() == "https":
                    sock.settimeout(remaining())
                    sock = ssl.create_default_context().wrap_socket(
                        raw_sock, server_hostname=parsed.hostname
                    )
                sock.settimeout(remaining())
                sent = True  # first byte may leave from here (H4)
                sock.sendall(request_bytes)
                buffer = bytearray()
                def recv_more() -> bool:
                    assert sock is not None
                    sock.settimeout(remaining())
                    chunk = sock.recv(65536)
                    if not chunk:
                        return False
                    buffer.extend(chunk)
                    if len(buffer) > self.policy.max_response_bytes + 65536:
                        raise IsolationError("HTTP response exceeded cap")
                    return True
                while b"\r\n\r\n" not in buffer:
                    if len(buffer) > 65536:
                        raise IsolationError("HTTP response headers too large")
                    if not recv_more():
                        raise IsolationError("HTTP response truncated")
                head, _, rest = bytes(buffer).partition(b"\r\n\r\n")
                # W-02: the pre-recv check alone let a head that
                # arrived in one piece exceed the 64K header cap
                # (a 100,000-byte header was accepted).  The cap
                # binds the head itself, however it arrived.
                if len(head) > 65536:
                    raise IsolationError("HTTP response headers too large")
                buffer = bytearray(rest)
                lines = head.decode("iso-8859-1").split("\r\n")
                if len(lines) > 201:
                    raise IsolationError("HTTP response headers too large")
                status_match = re.fullmatch(
                    r"HTTP/1\.[01] ([0-9]{3})(?: .*)?", lines[0])
                if status_match is None:
                    raise IsolationError("invalid HTTP response")
                status = int(status_match.group(1))
                if status < 200 or status > 599:
                    raise IsolationError("invalid HTTP response status")
                response_headers: dict[str, str] = {}
                lengths: list[str] = []
                transfers: list[str] = []
                for line in lines[1:]:
                    if ":" not in line or line[:1] in (" ", "\t"):
                        raise IsolationError("invalid HTTP response header")
                    name, value = line.split(":", 1)
                    name, value = name.strip().lower(), value.strip()
                    if not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9a-z]+", name):
                        raise IsolationError("invalid HTTP response header")
                    if name == "content-length":
                        lengths.append(value)
                    if name == "transfer-encoding":
                        transfers.append(value)
                    response_headers[name] = value
                if len(transfers) > 1 or (transfers and lengths):
                    raise IsolationError(
                        "conflicting HTTP transfer encoding")
                if 300 <= status < 400:
                    raise IsolationError(
                        f"HTTP redirect refused ({status} to {response_headers.get('location', '')})"
                    )
                body_bytes_out = bytearray()
                transfer = response_headers.get("transfer-encoding", "").lower()
                if transfer:
                    if transfer != "chunked":
                        raise IsolationError("unsupported HTTP transfer encoding")
                    while True:
                        while b"\r\n" not in buffer:
                            if not recv_more():
                                raise IsolationError("HTTP chunked response truncated")
                        line, _, rest = bytes(buffer).partition(b"\r\n")
                        buffer = bytearray(rest)
                        size_text = line.split(b";", 1)[0].strip()
                        if not re.fullmatch(rb"[0-9a-fA-F]+", size_text):
                            raise IsolationError("invalid HTTP chunk size")
                        size = int(size_text, 16)
                        if size == 0:
                            break
                        if len(body_bytes_out) + size > self.policy.max_response_bytes:
                            raise IsolationError("HTTP response exceeded cap")
                        while len(buffer) < size + 2:
                            if not recv_more():
                                raise IsolationError("HTTP chunked response truncated")
                        body_bytes_out.extend(buffer[:size])
                        if bytes(buffer[size:size + 2]) != b"\r\n":
                            raise IsolationError("invalid HTTP chunk terminator")
                        buffer = bytearray(buffer[size + 2:])
                elif lengths:
                    if len(set(lengths)) != 1:
                        raise IsolationError("conflicting HTTP content lengths")
                    if not re.fullmatch(r"[0-9]+", lengths[0]):
                        raise IsolationError("invalid HTTP content length")
                    length = int(lengths[0])
                    if length > self.policy.max_response_bytes:
                        raise IsolationError("HTTP response exceeded cap")
                    while len(buffer) < length:
                        if not recv_more():
                            raise IsolationError("HTTP response truncated")
                    body_bytes_out.extend(buffer[:length])
                else:
                    # Close-delimited body (V-01): buffer holds the
                    # bytes that arrived with the headers; consume
                    # and clear it before recv_more appends, or the
                    # prefix is duplicated into the body.
                    body_bytes_out.extend(buffer)
                    buffer.clear()
                    if len(body_bytes_out) > self.policy.max_response_bytes:
                        raise IsolationError("HTTP response exceeded cap")
                    while recv_more():
                        body_bytes_out.extend(buffer)
                        buffer.clear()
                        if len(body_bytes_out) > self.policy.max_response_bytes:
                            raise IsolationError("HTTP response exceeded cap")
                raw = bytes(body_bytes_out)
                if status >= 400:
                    raise IsolationError(scrub_text(
                        f"HTTP {status} from {origin}{parsed.path}: "
                        + raw.decode("utf-8", "replace")[:300]
                    ))
                try:
                    result = strict_json_loads(raw.decode("utf-8") or "{}")
                except ValueError as exc:
                    raise IsolationError("HTTP response is not JSON") from exc
                if not isinstance(result, dict):
                    result = {"value": result}
                return status, result, response_headers
            except IsolationError as exc:
                if sent and ("deadline" in str(exc) or "truncated" in str(exc)):
                    raise UnknownOutcomeError(
                        "HTTP outcome unknown after request was sent: " + str(exc)
                    ) from None
                raise
            except (OSError, ssl.SSLError, ValueError) as exc:
                if sent:
                    raise UnknownOutcomeError(
                        "HTTP outcome unknown after request was sent"
                    ) from None
                if time.monotonic() >= deadline:
                    raise IsolationError("HTTP total deadline exceeded") from exc
                last_error = exc
                continue
            finally:
                for item in (sock, raw_sock):
                    if item is not None:
                        try: item.close()
                        except OSError: pass  # silent-ok: best-effort cleanup of an already-dead resource
        raise IsolationError(scrub_text(f"HTTP call failed: {last_error}"))

@dataclass
class SubprocessPolicy:
    allowed_executables: frozenset[str]
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    file_policy: FilePolicy | None = None
    env_allowlist: frozenset[str] = frozenset({"PATH", "LANG", "LC_ALL", "TZ"})
    fixed_env: dict[str, str] = field(default_factory=dict)

    def validate_argv(self, argv: list[str]) -> list[str]:
        if not argv or not all(isinstance(part, str) for part in argv):
            raise ValidationError("subprocess argv is required")
        if any("\x00" in part for part in argv):
            raise ValidationError("argv contains NUL")
        # Full canonical paths only.  A basename allowlist would let PATH or
        # a same-named file in another directory supply the executable.
        allowed: set[str] = set()
        for item in self.allowed_executables:
            candidate = Path(item).expanduser()
            if not candidate.is_absolute():
                raise ValidationError(
                    "allowed_executables must contain full absolute paths, not names"
                )
            allowed.add(str(candidate.resolve()))
        executable = Path(argv[0]).expanduser()
        if not executable.is_absolute():
            raise ValidationError("subprocess executable must be a full absolute path")
        target = executable.resolve()
        if str(target) not in allowed:
            raise ValidationError(f"executable not allowlisted: {argv[0]}")
        if not target.is_file() or not os.access(target, os.X_OK):
            raise IsolationError(f"executable is not an executable file: {argv[0]}")
        return [str(target), *argv[1:]]


def _apply_limits(limits: ResourceLimits) -> Callable[[], None]:
    def apply() -> None:
        os.setsid()
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 1))
        resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits.max_file_bytes, limits.max_file_bytes))
        resource.setrlimit(resource.RLIMIT_NOFILE, (limits.max_open_files, limits.max_open_files))
        try:
            resource.setrlimit(
                resource.RLIMIT_NPROC, (limits.max_processes, limits.max_processes)
            )
        except (ValueError, OSError):  # silent-ok: named best-effort path; failure is judged elsewhere
            pass
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return apply


def _prepare_subprocess(
    argv: list[str], *, policy: SubprocessPolicy,
    secret_env: dict[str, str] | None, cwd: str | Path | None,
) -> tuple[list[str], str | None, dict[str, str]]:
    policy.limits.validate()
    checked = policy.validate_argv(argv)
    if policy.file_policy is not None:
        workdir: str | None = str(policy.file_policy.resolve_workdir(cwd))
    elif cwd is not None:
        raise IsolationError("subprocess cwd requires a FilePolicy jail")
    else:
        workdir = None
    env: dict[str, str] = {}
    for name in policy.env_allowlist:
        if name in os.environ:
            env[name] = os.environ[name]
    env.setdefault("PATH", "/usr/bin:/bin")
    env.setdefault("LANG", "C.UTF-8")
    for source in (policy.fixed_env, secret_env or {}):
        for name, value in source.items():
            if not isinstance(name, str) or not name.replace("_", "").isalnum() or name[:1].isdigit():
                raise IsolationError(f"invalid env name: {name}")
            if not isinstance(value, str) or "\x00" in value:
                raise IsolationError(f"invalid env value for {name}")
            env[name] = value
    return checked, workdir, env


def _run_process_bytes(
    argv: list[str], *, policy: SubprocessPolicy, payload: bytes,
    secret_env: dict[str, str] | None = None, cwd: str | Path | None = None,
) -> tuple[int, bytes, bytes]:
    """Interleave stdin/stdout/stderr under one deadline and output caps.

    Writing all stdin before reading (or communicate() without a streaming
    cap) lets a child that never reads stdin, or floods stdout, defeat the
    timeout/memory bound.  Every descriptor here is non-blocking.
    """
    if len(payload) > policy.limits.max_input_bytes:
        raise IsolationError("subprocess input exceeded cap")
    checked, workdir, env = _prepare_subprocess(
        argv, policy=policy, secret_env=secret_env, cwd=cwd
    )
    try:
        proc = subprocess.Popen(
            checked, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, shell=False, env=env, cwd=workdir,
            preexec_fn=_apply_limits(policy.limits),
        )
    except OSError as exc:
        raise IsolationError(scrub_text(f"subprocess failed to start: {exc}")) from exc
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    deadline = time.monotonic() + policy.limits.timeout_seconds
    stdout, stderr = bytearray(), bytearray()
    selector = selectors.DefaultSelector()
    for stream, label in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ, label)
    pending = memoryview(payload)
    stdin_open = True
    if pending:
        os.set_blocking(proc.stdin.fileno(), False)
        selector.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
    else:
        proc.stdin.close(); stdin_open = False
    def kill() -> None:
        try: os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try: proc.kill()
            except ProcessLookupError: pass  # silent-ok: process already dead
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: pass  # silent-ok: still running after grace; kill follows
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                kill()
                raise IsolationError(
                    f"subprocess timed out after {policy.limits.timeout_seconds}s"
                )
            for key, _mask in selector.select(timeout=min(remaining, 0.05)):
                stream = key.fileobj
                if key.data == "stdin":
                    try:
                        written = os.write(stream.fileno(), pending[:65536])
                        pending = pending[written:]
                    except (BlockingIOError, InterruptedError):  # silent-ok: non-blocking retry; loop re-attempts
                        continue
                    except (BrokenPipeError, OSError):
                        pending = memoryview(b"")
                    if not pending:
                        selector.unregister(stream); stream.close(); stdin_open = False
                    continue
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except (BlockingIOError, InterruptedError):  # silent-ok: non-blocking retry; loop re-attempts
                    continue
                if not chunk:
                    selector.unregister(stream); continue
                target = stdout if key.data == "stdout" else stderr
                target.extend(chunk)
                if len(target) > policy.limits.max_output_bytes:
                    kill()
                    raise IsolationError("subprocess output exceeded cap")
            if proc.poll() is not None and not selector.get_map():
                break
    finally:
        selector.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try: stream.close()
            except OSError: pass  # silent-ok: best-effort cleanup of an already-dead resource
    remaining = deadline - time.monotonic()
    try:
        returncode = proc.wait(timeout=max(0.0, remaining))
    except subprocess.TimeoutExpired:
        kill()
        raise IsolationError(
            f"subprocess timed out after {policy.limits.timeout_seconds}s"
        ) from None
    return returncode, bytes(stdout), bytes(stderr)


def run_restricted_subprocess(
    argv: list[str], *, policy: SubprocessPolicy,
    input_json: dict[str, Any], secret_env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    payload = json.dumps(input_json, allow_nan=False).encode("utf-8")
    returncode, stdout, stderr = _run_process_bytes(
        argv, policy=policy, payload=payload, secret_env=secret_env, cwd=cwd
    )
    if returncode != 0:
        raise IsolationError(scrub_text(
            f"subprocess exited {returncode}: " + stderr.decode("utf-8", "replace")[:500]
        ))
    try:
        result = strict_json_loads(stdout.decode("utf-8") or "{}")
    except ValueError as exc:
        raise IsolationError("subprocess stdout is not JSON") from exc
    if not isinstance(result, dict):
        raise IsolationError("subprocess must return a JSON object")
    return result


def run_jsonrpc_subprocess(
    argv: list[str], *, policy: SubprocessPolicy,
    requests: list[dict[str, Any]], secret_env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
) -> list[dict[str, Any]]:
    payload = b"".join(
        json.dumps(request, allow_nan=False).encode("utf-8") + b"\n"
        for request in requests
    )
    returncode, stdout, stderr = _run_process_bytes(
        argv, policy=policy, payload=payload, secret_env=secret_env, cwd=cwd
    )
    if returncode != 0:
        raise IsolationError(scrub_text(
            f"subprocess exited {returncode}: " + stderr.decode("utf-8", "replace")[:500]
        ))
    responses: list[dict[str, Any]] = []
    for line in stdout.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        try:
            value = strict_json_loads(line)
        except ValueError as exc:
            raise IsolationError("JSON-RPC subprocess stdout is not JSON lines") from exc
        if not isinstance(value, dict):
            raise IsolationError("JSON-RPC response must be an object")
        responses.append(value)
    return responses
