"""Canonical JSON, digests, and secret redaction helpers."""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

_SECRET_WORDS = {
    "secret", "password", "passwd", "pwd", "token", "credential", "credentials",
    "authorization", "auth", "cookie", "cookies", "session", "bearer",
    "passphrase", "private", "apikey", "accesskey", "secretkey", "clientsecret",
}
_SECRET_JOINED = ("apikey", "privatekey", "clientsecret", "accesskey", "secretkey", "sessionid", "cookie")


def _key_words(key: Any) -> list[str]:
    text = str(key)
    # Split camelCase / PascalCase / acronym boundaries before punctuation.
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text)
    text = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", text)
    return [w for w in re.split(r"[^A-Za-z0-9]+", text.lower()) if w]


def is_secret_field_name(key: Any) -> bool:
    """True for api-key, apiKey, privateKey, session_id, Cookie, auth, ..."""
    words = _key_words(key)
    if not words:
        return False
    # A *_ref / *Ref is a vault pointer, not a raw value.
    if words[-1] in {"ref", "refs", "reference", "references"}:
        return False
    if any(word in _SECRET_WORDS for word in words):
        return True
    joined = "".join(words)
    return any(marker in joined for marker in _SECRET_JOINED)


# Weak/placeholder key words, matched only after normalisation so
# separator, case, letter-run, leetspeak and phrase-repetition
# variants of the same public value cannot slip past
# (CHANGE_ME_CHANGE_ME_..._1234 evaded a literal "change-me" list,
# audit LOW on 0.10.4; ch4nge-m3 / Pa55word / secretsecretsecret1
# evaded the separator-only normalisation, audit N-02 on 0.10.5).
# One shared list for the service and the cluster: two hand-kept
# lists drift, and the drift is exactly where the hole was.
_WEAK_KEY_WORDS = (
    "password", "passwd", "changeme", "replace", "placeholder",
    "example", "sample", "default", "letmein", "qwerty",
    "12345678", "localkey", "yourkey", "insert", "testkey",
    "demokey", "dummykey", "xxxx",
    # Common dictionary passwords (N-02): repeated or suffixed
    # forms of these are public values, not secrets.
    "secret", "admin", "hunter", "welcome", "login", "master",
    "dragon", "monkey", "sunshine", "iloveyou", "princess",
    "superman", "starwars", "freedom", "whatever", "shadow",
    "computer", "internet", "qwertyuiop", "zxcvbnm", "trustno",
)

# Common leetspeak substitutions, folded before matching so
# ch4nge-m3 / Pa55word / P@55w0rd are the words they spell.
# "1" and "|" spell both i and l, so l folds to i on both sides.
_LEET_FOLD = str.maketrans({
    "0": "o", "1": "i", "2": "z", "3": "e", "4": "a", "5": "s",
    "6": "g", "7": "t", "8": "b", "9": "g",
    "@": "a", "$": "s", "!": "i", "|": "i", "+": "t",
})


def _collapse_runs(text: str) -> str:
    return re.sub(r"(.)\1+", r"\1", text)


def _leet_form(text: str) -> str:
    folded = re.sub(r"[^a-z]+", "", text.translate(_LEET_FOLD))
    return folded.replace("l", "i")


def _repeated_unit(form: str) -> bool:
    """One unit repeated 3+ times, optionally with a short suffix.

    ``secretsecretsecret1`` and ``hunter2hunter2hunter21234`` are
    the repeated unit plus a digit/symbol suffix (symbols are
    already dropped from ``form``); the suffix must not rescue
    the pattern.  A short letter suffix (<=3) is likewise no
    rescue.  Unit length >=2 for the suffixed case so a random
    key merely starting with a tripled letter is not refused.
    """
    if len(form) < 12:
        return False
    for unit_len in range(1, len(form) // 3 + 1):
        unit, rest = form[:unit_len], form[unit_len:]
        if rest == unit * (len(rest) // unit_len):
            return True
        if unit_len < 2 or form[: 3 * unit_len] != unit * 3:
            continue
        suffix = form[3 * unit_len:]
        if suffix and (len(suffix) <= 3
                       or (suffix.isdigit() and len(suffix) <= 8)):
            return True
    return False


def weak_key_marker(key: bytes) -> str | None:
    """Name of the weak/placeholder word in ``key``, else None.

    Normalisation before matching: lower-case, drop every
    non-alphanumeric separator (``change_me``/``change.me``/
    ``change-me``/``changeme`` are one value), fold common
    leetspeak substitutions (``ch4nge-m3``, ``Pa55word``,
    ``P@55w0rd``), and collapse runs of a repeated letter
    (``passsword``).  Phrase repetition needs no special case:
    a repeated phrase contains the phrase.  A key that is one
    unit repeated three or more times, with or without a short
    digit/symbol suffix, is weak whatever the unit.  This is a
    denylist of known public values, not an entropy proof: a
    random key that happens to contain one of these words is
    refused too, by design, and a word outside the list is not
    claimed to be caught.
    """
    text = bytes(key or b"").decode("utf-8", "ignore").lower()
    alnum = re.sub(r"[^a-z0-9]+", "", text)
    leet = _leet_form(text)
    collapsed = (_collapse_runs(alnum), _collapse_runs(leet))
    for marker in _WEAK_KEY_WORDS:
        if marker in alnum:
            return marker
        folded_marker = marker.replace("l", "i")
        # Leet matching anywhere only for markers of 6+ letters:
        # folding digits to letters makes short markers
        # (admin/login) collide with random keys far more often.
        # Short markers still match in leet form when repeated
        # or anchored at either end (4dm1n-..., ...-l0g1n),
        # which is how they are actually used as weak keys.
        if folded_marker in leet and (
                len(marker) >= 6
                or leet.count(folded_marker) >= 2
                or leet.startswith(folded_marker)
                or leet.endswith(folded_marker)):
            return marker
        folded = _collapse_runs(folded_marker)
        # Letter-run matching only where the marker itself has a
        # doubled letter to run (password->pasword); folding
        # every marker would refuse random keys whose collapsed
        # form merely contains e.g. "login".  Guard: "xxxx"
        # folds to "x", which is in almost any key.
        if folded != folded_marker and len(folded) >= 4 and any(
                folded in form for form in collapsed):
            return marker
    if _repeated_unit(alnum) or _repeated_unit(leet):
        return "repeated-unit"
    return None


def _normalise(value: Any, _depth: int = 0) -> Any:
    if _depth > 100:
        raise ValueError("value nesting is too deep to canonicalise safely")
    if is_dataclass(value) and not isinstance(value, type):
        return _normalise(asdict(value), _depth + 1)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            # Preserve the distinction between e.g. 1 and "1" so two
            # different argument maps can never share an action digest.
            key = k if isinstance(k, str) else json.dumps(
                [type(k).__name__, _normalise(k, _depth + 1)], sort_keys=True
            )
            if key in out:
                raise ValueError("duplicate canonical mapping key")
            out[key] = _normalise(v, _depth + 1)
        return out
    if isinstance(value, (set, frozenset)):
        return sorted(
            (_normalise(v, _depth + 1) for v in value),
            key=lambda v: json.dumps(v, sort_keys=True),
        )
    if isinstance(value, (bytes, bytearray)):
        # Bind the exact bytes by digest; never embed them in a digest input
        # that might be logged.
        return {"$bytes_sha256": hashlib.sha256(bytes(value)).hexdigest(),
                "$bytes_len": len(value)}
    if isinstance(value, float) and not math.isfinite(value):
        return {"$nonfinite": repr(value)}
    if isinstance(value, Sequence) and not isinstance(value, str):
        return [_normalise(v, _depth + 1) for v in value]
    return value


def jsonable(value: Any) -> Any:
    """Return a deterministic JSON-compatible copy of a value."""
    return _normalise(value)


def canonical_json(value: Any) -> str:
    """Return deterministic JSON suitable for digesting."""
    return json.dumps(
        _normalise(value),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def redact(value: Any, _depth: int = 0) -> Any:
    """Deep-copy a value while replacing secret-looking fields."""
    if _depth > 100:
        return "[REDACTED:too-deep]"
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            out[key_text] = "[REDACTED]" if is_secret_field_name(key) else redact(item, _depth + 1)
        return out
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [redact(item, _depth + 1) for item in value]
    if isinstance(value, (set, frozenset)):
        return [redact(item, _depth + 1) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return "[REDACTED:bytes]"
    if is_dataclass(value) and not isinstance(value, type):
        return redact(asdict(value), _depth + 1)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return _normalise(value)
    if isinstance(value, str):
        return scrub_text(value)
    return value


def contains_secret_field(value: Any, _depth: int = 0) -> bool:
    if _depth > 100:
        return True  # fail closed on uninspectable nesting
    if isinstance(value, Mapping):
        return any(
            is_secret_field_name(key) or contains_secret_field(item, _depth + 1)
            for key, item in value.items()
        )
    if isinstance(value, (Sequence, set, frozenset)) and not isinstance(
        value, (str, bytes, bytearray)
    ):
        return any(contains_secret_field(item, _depth + 1) for item in value)
    return False


_SECRET_VALUES: set[str] = set()
_SECRET_VALUES_LOCK = threading.RLock()
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(?:authorization|cookie|set-cookie|x-api-key|api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|session(?:id)?|password|passwd|secret|private[-_ ]?key)\s*[:=](?!//)\s*[^\s,;]+"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
)


def register_secret_value(value: str) -> None:
    """Register a leased value for process-local scrubbing. Never persisted."""
    if value and len(value) >= 4:
        with _SECRET_VALUES_LOCK:
            _SECRET_VALUES.add(value)


def scrub_text(value: str) -> str:
    out = str(value)
    with _SECRET_VALUES_LOCK:
        values = sorted(_SECRET_VALUES, key=len, reverse=True)
    for secret in values:
        out = out.replace(secret, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        out = pattern.sub("[REDACTED]", out)
    return out


def scrub_value(value: Any) -> Any:
    value = redact(value)
    if isinstance(value, Mapping):
        return {str(k): scrub_value(v) for k, v in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [scrub_value(v) for v in value]
    if isinstance(value, str):
        return scrub_text(value)
    return value
