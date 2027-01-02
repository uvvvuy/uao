"""Canonical JSON, digests, and secret redaction helpers."""

from __future__ import annotations

import hashlib
from functools import lru_cache
import json
import math
import re
import threading
import unicodedata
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


@lru_cache(maxsize=65536)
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
    # A signing/encryption/master *_key field is a secret name
    # (signing_key, encryptionKey). The generic *_key suffix is
    # claimed only in free text (see _SECRET_PATTERNS): in structured
    # data this codebase's *_key fields are mostly identifiers
    # (operation_key, idempotency_key), and redacting those in audit
    # payloads broke external verification. A bare "key" field is
    # likewise too common to claim, and "monkey" is one word.
    if len(words) > 1 and words[-1] == "key" and any(
        word in {"signing", "encryption", "master"} for word in words[:-1]
    ):
        return True
    # otp/pin/salt/jwt/passcode only as an edge segment: a middle
    # segment is usually prose in an identifier
    # (state_classification_pin_mac_invalid is a pinned class).
    if words[0] in {"otp", "pin", "salt", "jwt", "passcode"} or \
            words[-1] in {"otp", "pin", "salt", "jwt", "passcode"}:
        return True
    joined = "".join(words)
    if joined == "verificationcode":
        return True
    return any(marker in joined for marker in _SECRET_JOINED)


# Weak/placeholder key words, matched only after normalisation so
# separator, case, letter-run, leetspeak and phrase-repetition
# variants of the same public value cannot slip past
# (CHANGE_ME_CHANGE_ME_..._1234 evaded a literal "change-me" list,
# audit LOW on 0.10.4; ch4nge-m3 / Pa55word / secretsecretsecret1
# evaded the separator-only normalisation, audit N-02 on 0.10.5;
# qazwsxedcrfv-1234 / 1q2w3e4r5t6y7u8i keyboard walks and
# root-root-root-root-1 evaded the word list, audit N-03 on
# 0.10.6, so structural pattern detectors sit below the list;
# hello-world-hello-world-1 / 1234abcd1234abcd (a long unit
# repeated only twice), aabbccddeeffgghhii (doubled-letter
# sequence) and asdfghjkl;'-asdfghjkl (walk through the
# symbol keys) evaded those, audit N-04 on 0.10.7;
# qqwweerrttyyuuii, a keyboard walk with every letter
# doubled, evaded the walk detector, audit N-05 on 0.10.8;
# numpad traversals 7894561230 / 741852963 / 147258369,
# the interleaved walk q1w2e3r4t5y6u7 (its reverse was
# caught), the diagonal-doubled zzaaxxsswwddeeff and the
# reversed dictionary word nimdanimda evaded all of those,
# proactive attack on 0.10.9; reversed row segments
# separated by punctuation, mnbvcxz-lkjhgfdsa-poiuy,
# evaded the plain walk, audit N-06 on 0.10.9; a short
# walk plus a digit sequence qwert12345, reversed
# alphabet segments dcba-hgfe-lkji, the offset weave
# 2q3w4e5r6t, numpad diagonals 159357456, a unit with an
# incrementing counter abc1abc2abc3, dictionary words in
# Cyrillic-lookalike / full-width letters, and QWERTZ /
# Dvorak row walks evaded those, proactive attack on
# 0.10.10; very short row segments yuiop-hjkl-nm-1234
# evaded those, and a legitimate passphrase
# dragonfly-2026-marmalade was refused for the dragon
# inside dragonfly, audit N-07 INFO on 0.10.10).
# One shared list for the service and the cluster: two hand-kept
# lists drift, and the drift is exactly where the hole was.
# Every word here is 5+ letters: a 4-letter substring ("xxxx",
# "root") occurs in case-folded random base64 keys often enough
# to refuse good keys (16 of the auditor's 400,000 random keys
# contained "xxxx"), so short markers match only when repeated,
# anchored, or dominating the key -- see _SHORT_WEAK_WORDS and
# _x_dominated.
_WEAK_KEY_WORDS = (
    "password", "passwd", "changeme", "replace", "placeholder",
    "example", "sample", "default", "letmein", "qwerty",
    "12345678", "localkey", "yourkey", "insert", "testkey",
    "demokey", "dummykey",
    # Common dictionary passwords (N-02): repeated or suffixed
    # forms of these are public values, not secrets.
    "secret", "admin", "hunter", "welcome", "login", "master",
    "dragon", "monkey", "sunshine", "iloveyou", "princess",
    "superman", "starwars", "freedom", "whatever", "shadow",
    "computer", "internet", "qwertyuiop", "zxcvbnm", "trustno",
    "guest",
    # Greeting/phrase words (N-04): hello-world repeated is a
    # public phrase, not a secret, however it is separated.
    # ("coffee" is deliberately absent: c0ffee occurs in
    # random hex keys often enough to refuse good keys.)
    "hello", "world", "please", "thanks", "football",
    "baseball", "charlie", "jordan", "michael", "michelle",
    "jessica", "pepper", "george", "summer",
    "winter", "spring", "autumn", "orange", "purple",
    "banana", "chocolate",
    # Audit L-01 on 0.10.11: role/company/example values that
    # passed as keys (administrator2026!!, mustang1969mustang,
    # Tr0ub4dor&3 repeated, companyname-api-key-2026,
    # uao-operator-key-0001).  All 7+ letters, so substring
    # matching refuses a random key containing one only at the
    # measured per-class rate; a real passphrase of unrelated
    # words (correcthorsebatterystaple) carries none of them
    # and still passes -- the denylist names known public
    # values, it does not ban passphrases.
    "administrator", "mustang", "troubador", "troubadour",
    "companyname", "apikey", "operator",
)

# 4-letter dictionary words: refused only repeated or anchored
# at either end (root-root-root-root-1, root123456, r00t-r00t),
# never as a bare substring of a longer random key.
_SHORT_WEAK_WORDS = ("root", "user")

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


# Per-marker leet-folded and run-collapsed forms, computed
# once: recomputing them per key dominated the check's cost.
_WEAK_KEY_MARKERS = tuple(
    (marker, marker.replace("l", "i"),
     _collapse_runs(marker.replace("l", "i")))
    for marker in _WEAK_KEY_WORDS)


def _leet_form(text: str) -> str:
    folded = re.sub(r"[^a-z]+", "", text.translate(_LEET_FOLD))
    return folded.replace("l", "i")


# Unicode lookalikes fold to the Latin letters they spell
# (proactive attack on 0.10.10): a Cyrillic a in
# "p\u0430ssword1234" and full-width letters are the
# dictionary word they render as.  NFKC folds full-width
# and compatibility forms, combining marks are dropped
# (p\u00e1ssword), and Cyrillic/Greek homoglyphs map to
# their Latin lookalikes before any matching.
_CONFUSABLE_FOLD = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0458": "j",
    "\u0455": "s", "\u04bb": "h", "\u0434": "d",
    "\u043a": "k", "\u043c": "m", "\u043d": "h",
    "\u0442": "t", "\u0432": "b", "\u0454": "e",
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e",
    "\u03b7": "n", "\u03b9": "i", "\u03ba": "k",
    "\u03bc": "u", "\u03bd": "v", "\u03bf": "o",
    "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u03c7": "x", "\u03c9": "w", "\u03b3": "y",
    "\u0578": "o", "\u0585": "o",
})


def _unicode_fold(text: str) -> str:
    folded = unicodedata.normalize("NFKC", text)
    folded = folded.translate(_CONFUSABLE_FOLD)
    decomposed = unicodedata.normalize("NFKD", folded)
    return "".join(ch for ch in decomposed
                   if not unicodedata.combining(ch))

def _repeated_unit(form: str) -> bool:
    """One unit repeated, optionally with a short suffix.

    ``secretsecretsecret1``, ``hunter2hunter2hunter21234``,
    ``rootrootrootroot1`` and ``abcabcabcabcabcabcabc9`` are a
    periodic prefix plus a short suffix (symbols are already
    dropped from ``form``); the suffix must not rescue the
    pattern, however many repetitions precede it and whatever
    the unit length.  The periodic part must cover at least
    three units, at least 9 characters, and at least 3/4 of
    the key, so a random key merely starting with a short
    period is not refused.  A long unit needs only two
    repetitions (N-04: ``1234abcd1234abcd``,
    ``helloworldhelloworld1``): an 8+ character unit occurring
    twice verbatim is not a chance event in a random key.
    """
    if len(form) < 12:
        return False
    for unit_len in range(1, len(form) // 2 + 1):
        unit = form[:unit_len]
        matched = 0
        while form[matched:matched + unit_len] == unit:
            matched += unit_len
        while (matched < len(form)
               and form[matched] == unit[matched % unit_len]):
            matched += 1
        if matched == len(form):
            if matched >= 3 * unit_len or unit_len >= 6:
                return True
            continue
        suffix = form[matched:]
        if (matched >= 9
                and matched * 4 >= len(form) * 3
                and (len(suffix) <= 4
                     or (suffix.isdigit() and len(suffix) <= 8))
                and (matched >= 3 * unit_len
                     or (unit_len >= 6
                         and matched >= 2 * unit_len))):
            return True
    return False


def _repeated_phrase(text: str) -> bool:
    """A separated phrase repeated, digits inside tokens aside.

    ``zebra1-mango-zebra2-mango`` and
    ``hello-1-world-hello-2-world`` are one phrase twice; the
    digit that changes between repetitions breaks the plain
    periodic form, so tokens are compared with digits stripped.
    The repeated phrase must be at least two tokens and at
    least 12 letters, covering the key apart from a short
    trailing token, so an ordinary passphrase whose words
    merely recur once is not refused.
    """
    tokens = [re.sub(r"[0-9]+", "", token)
              for token in re.findall(r"[a-z0-9]+", text)]
    tokens = [token for token in tokens if token]
    if len(tokens) < 4:
        return False
    for period in range(2, len(tokens) // 2 + 1):
        phrase = tokens[:period]
        if sum(len(token) for token in phrase) < 10:
            continue
        matched = 0
        while (matched < len(tokens)
               and tokens[matched] == phrase[matched % period]):
            matched += 1
        rest = tokens[matched:]
        if (matched >= 2 * period
                and (not rest
                     or (len(rest) == 1 and len(rest[0]) <= 4))):
            return True
    return False


# QWERTY geometry for keyboard-walk detection (N-03):
# qazwsxedcrfv-1234 (columns) and 1q2w3e4r5t6y7u8i (diagonals)
# are public patterns no word list contains.  Rows with their
# approximate physical stagger; a step is a move to a
# neighbouring key, or the wrap from the bottom of one column
# to the top of the next (z->w in qaz|wsx, z->2 in 1qaz|2wsx)
# and its reverse.
_KEYBOARD_ROWS = ("`1234567890-=", "qwertyuiop[]\\",
                  "asdfghjkl;'", "zxcvbnm,./")
_KEYBOARD_OFFSETS = (0.0, 1.5, 1.75, 2.25)
_KEYBOARD_POS = {
    ch: (col + _KEYBOARD_OFFSETS[row], row)
    for row, line in enumerate(_KEYBOARD_ROWS)
    for col, ch in enumerate(line)
}


def _keyboard_step(a: str, b: str) -> bool:
    if a == b or a not in _KEYBOARD_POS or b not in _KEYBOARD_POS:
        return False
    (x1, y1), (x2, y2) = _KEYBOARD_POS[a], _KEYBOARD_POS[b]
    dx, dy = x2 - x1, y2 - y1
    if abs(dy) <= 1 and abs(dx) <= 1.01:
        return True
    # Column wrap, either direction and either reading order:
    # qaz|wsx (down columns, left to right), zaq1|xsw2 (up
    # columns), and their right-to-left mirrors.
    if abs(dy) in (2, 3) and abs(dx) <= 2.51:
        return True
    return False


_KEYBOARD_NEIGHBORS = {
    a: frozenset(b for b in _KEYBOARD_POS if _keyboard_step(a, b))
    for a in _KEYBOARD_POS
}


def _longest_keyboard_walk(form: str) -> int:
    best = current = 1
    for a, b in zip(form, form[1:]):
        current = (current + 1
                   if b in _KEYBOARD_NEIGHBORS.get(a, ()) else 1)
        best = max(best, current)
    return best


def _keyboard_walk(form: str) -> bool:
    """A keyboard walk dominating the key.

    Coverage thresholds keep random keys out: a chance walk
    inside a long random key never covers 3/5 of it.  The
    measured false-refusal rate per key class is recorded
    with the acceptance test.
    """
    walk = _longest_keyboard_walk(form)
    return ((walk >= 7 and walk * 5 >= len(form) * 3)
            or (walk >= 10 and walk * 2 >= len(form)))


# Shifted symbol keys spell their unshifted key, so a walk
# through ;' or :" or []{} is one walk (N-04:
# asdfghjkl;'-asdfghjkl passed when symbols were dropped
# before the walk was measured).
_SHIFTED_KEYS = str.maketrans({
    "~": "`", "!": "1", "@": "2", "#": "3", "$": "4", "%": "5",
    "^": "6", "&": "7", "*": "8", "(": "9", ")": "0", "_": "-",
    "+": "=", "{": "[", "}": "]", "|": "\\", ":": ";", '"': "'",
    "<": ",", ">": ".", "?": "/",
})


def _keyboard_form(text: str) -> str:
    """The key as keyboard keys only, shifted symbols folded."""
    return "".join(ch for ch in text.translate(_SHIFTED_KEYS)
                   if ch in _KEYBOARD_POS)


def _char_runs(form: str) -> list[tuple[str, int]]:
    runs: list[tuple[str, int]] = []
    append = runs.append
    for ch in form:
        if runs and runs[-1][0] == ch:
            runs[-1] = (ch, runs[-1][1] + 1)
        else:
            append((ch, 1))
    return runs


def _doubled_walk(form: str) -> bool:
    """A keyboard walk with its letters systematically doubled.

    ``qqwweerrttyyuuii`` and ``aassddffgghhjjkk`` are walks
    whose every step is hidden behind a repeated letter
    (N-05): collapsing each run to one letter spells the
    walk.  Naive collapsing is not enough -- it refused
    166 of 100,000 random 12-char alphanumeric keys against
    91 for the plain walk, because one chance double in a
    7-key walk then covers a short key.  So the doubling
    must be systematic: at least 6 distinct keys in the
    walk, at least 2/3 of its runs doubled (or more), and
    the walk's characters covering at least 3/5 of the key
    (10+ distinct keys: half).  On the measured sample that
    adds no false refusals over the plain walk.
    """
    runs = _char_runs(form)
    for start in range(len(runs)):
        distinct = weighted = doubled = 0
        for index in range(start, len(runs)):
            if index > start and not _keyboard_step(
                    runs[index - 1][0], runs[index][0]):
                break
            distinct += 1
            weighted += runs[index][1]
            doubled += 1 if runs[index][1] >= 2 else 0
            if doubled * 3 < distinct * 2:
                continue
            if ((distinct >= 6 and weighted * 5 >= len(form) * 3)
                    or (distinct >= 10
                        and weighted * 2 >= len(form))):
                return True
    return False


# Numpad geometry (proactive attack on 0.10.9): the digit
# block is read in traversals no QWERTY walk contains --
# 7894561230 (rows), 741852963 / 147258369 (columns),
# snake rows/columns, perimeter and diagonal orders.
# Any-adjacency on the 3x3 block is not the detector: a
# chance adjacency run of 10 in a random 16-digit key is
# ~2.9% (measured), so only canonical reading orders of
# the block count, as substrings dominating the key.
def _numpad_orders() -> tuple[str, ...]:
    rows = ("789", "456", "123")
    cols = tuple("".join(row[col] for row in rows)
                 for col in range(3))
    orders = set()
    for lines in (rows, cols):
        for line_order in (lines, lines[::-1]):
            for flip in (False, True):
                oriented = [line[::-1] if flip else line
                            for line in line_order]
                orders.add("".join(oriented))
                orders.add("".join(
                    line if index % 2 == 0 else line[::-1]
                    for index, line in enumerate(oriented)))
    # Diagonals and the perimeter cycle, every rotation.
    orders.update(("1597530", "7531590", "9513570", "3579510"))
    cycle = "78963214"
    for start in range(len(cycle)):
        rotated = cycle[start:] + cycle[:start]
        orders.add(rotated)
        orders.add(rotated[::-1])
        orders.add(rotated + "5")
        orders.add("5" + rotated)
    with_zero = set()
    for order in orders:
        with_zero.add(order + "0")
        with_zero.add("0" + order)
        # The wide 0 key sits under 1/2, so a column order
        # can pass through it between columns: 7410852963.
        for at in (3, 6):
            if len(order) > at:
                with_zero.add(order[:at] + "0" + order[at:])
    orders |= with_zero
    orders |= {order[::-1] for order in list(orders)}
    return tuple(sorted(orders))


_NUMPAD_ORDERS = _numpad_orders()
# Every 6+ substring of every order, for O(1) match probes.
_NUMPAD_SUBSTRINGS = {
    _order[start:end]
    for _order in _NUMPAD_ORDERS
    for start in range(len(_order))
    for end in range(start + 6, len(_order) + 1)
}


def _numpad_match(form: str) -> int:
    """Longest canonical numpad traversal inside ``form``."""
    best = 0
    for index in range(len(form) - 5):
        if form[index:index + 6] not in _NUMPAD_SUBSTRINGS:
            continue
        matched = 6
        while (index + matched < len(form)
               and form[index:index + matched + 1]
               in _NUMPAD_SUBSTRINGS):
            matched += 1
        best = max(best, matched)
    return best


def _numpad_walk(form: str) -> bool:
    """A numpad traversal dominating the key.

    ``7894561230``, ``741852963`` and ``147258369`` with a
    short prefix/suffix, and the same traversal with its
    digits systematically doubled.  The traversal must
    cover at least half the key, and digits at least
    half, so a chance
    digit run inside a long random key is not refused.
    """
    digits = sum(ch.isdigit() for ch in form)
    if digits < 7 or digits * 2 < len(form):
        return False
    match = _numpad_match(form)
    if match >= 7 and match * 2 >= len(form):
        return True
    runs = _char_runs(form)
    doubled = sum(1 for _, count in runs if count >= 2)
    if len(runs) >= 7 and doubled * 3 >= len(runs) * 2:
        collapsed = "".join(ch for ch, _ in runs)
        match = _numpad_match(collapsed)
        return match >= 7 and match * 2 >= len(collapsed)
    return False


def _keyboard_step_broad(a: str, b: str) -> bool:
    """Physical adjacency including the stagger diagonal.

    ``a`` sits above the z/x boundary and ``w`` above s/d,
    so a->x and w->d are neighbour steps the plain walk's
    tighter bound misses.  Broadening the plain walk to
    this bound triples the measured false-refusal rate on
    short keys (alnum12: 91 -> 313 per 100,000), so it is
    used only inside the interleaved-stream detector,
    where every stream must pattern at once.
    """
    if a == b or a not in _KEYBOARD_POS or b not in _KEYBOARD_POS:
        return False
    (x1, y1), (x2, y2) = _KEYBOARD_POS[a], _KEYBOARD_POS[b]
    dx, dy = x2 - x1, y2 - y1
    if abs(dy) <= 1 and abs(dx) <= 1.51:
        return True
    return abs(dy) in (2, 3) and abs(dx) <= 2.51


_KEYBOARD_NEIGHBORS_BROAD = {
    a: frozenset(b for b in _KEYBOARD_POS
                 if _keyboard_step_broad(a, b))
    for a in _KEYBOARD_POS
}


def _pattern_run(form: str) -> int:
    """Longest walk/sequence/numpad run inside ``form``."""
    best = current = 1
    neighbors = _KEYBOARD_NEIGHBORS_BROAD
    for a, b in zip(form, form[1:]):
        current = current + 1 if b in neighbors.get(a, ()) else 1
        if current > best:
            best = current
    digits = sum(ch.isdigit() for ch in form)
    numpad = (_numpad_match(form)
              if digits >= 6 and digits * 2 >= len(form) else 0)
    return max(best, _longest_sequence(form),
               numpad if numpad >= 6 else 0)


def _stream_pattern(stream: str, minimum: int) -> bool:
    """One interleaved stream is itself a walk/sequence."""
    run = _pattern_run(stream)
    # Dominance is tight: at 3/5 coverage alone, chance
    # streams in short random keys combined into an 18x
    # false-refusal rate on short16 (47 -> 869 per
    # 100,000, measured); 4/5 coverage, or a 7+ run at
    # 3/5, keeps the woven forms and drops the chance ones.
    return (run >= minimum
            and (run * 5 >= len(stream) * 4
                 or (run >= 7 and run * 5 >= len(stream) * 3)))


def _interleaved_walk(form: str) -> bool:
    """Two or three patterned streams interleaved.

    ``q1w2e3r4t5y6u7`` is the qwerty row and the digit
    sequence woven together; its reverse was caught by
    the plain walk and it was not, because the stagger
    makes 1->w a longer step than q->2, and
    ``q1aw2se3dr4f`` weaves three streams.  Every stream
    must pattern and dominate itself, so chance streams
    in a random key do not combine into a refusal.  A
    split-half variant (two patterns concatenated) was
    measured and rejected: it tripled the short-key
    false-refusal rate (short16 47 -> 143 per 100,000
    with the woven detector, most of it the split scan).
    """
    if len(form) < 12:
        return False
    for period, minimum in ((2, 6), (3, 4)):
        streams = [form[index::period] for index in range(period)]
        if all(_stream_pattern(stream, minimum)
               for stream in streams):
            return True
    return False


def _collapsed_interleaved_walk(form: str) -> bool:
    """A diagonal walk with every letter doubled.

    ``zzaaxxsswwddeeff`` doubles each key of two interleaved
    diagonal streams (z-x-w-e and a-s-d-f); collapsing the
    runs spells ``zaxswdef``, whose parity streams are the
    two walks.  As in ``_doubled_walk`` the doubling must
    be systematic (at least 2/3 of runs doubled), and both
    streams must pattern, so chance doubles in a random
    key are not refused.
    """
    runs = _char_runs(form)
    if len(runs) < 8:
        return False
    doubled = sum(1 for _, count in runs if count >= 2)
    if doubled * 3 < len(runs) * 2:
        return False
    collapsed = "".join(ch for ch, _ in runs)
    return all(_stream_pattern(collapsed[index::2], 4)
               for index in range(2))


def _reversed_weak_word(marker: str, folded_marker: str,
                        folded_collapsed: str,
                        reversed_alnum: str, reversed_leet: str,
                        reversed_collapsed: tuple[str, str],
                        short: bool = False) -> bool:
    """A dictionary word spelled backwards.

    ``nimdanimda`` (admin reversed, repeated), ``terces``
    anchored, ``drowssap`` and leet ``nimd4-nimd4`` are the
    same public values read right to left; matching the
    forward word against the reversed key forms is the
    same test.  Short words (root/user) match reversed
    only repeated or anchored, as forwards; longer words
    match as substrings, whose chance occurrence in a
    random key is negligible at 5+ letters and is counted
    in the published rate.
    """
    if short:
        return any(form.count(marker) >= 2
                   or form.startswith(marker)
                   or form.endswith(marker)
                   for form in (reversed_alnum, reversed_leet))
    if marker in reversed_alnum:
        return True
    if folded_marker in reversed_leet and (
            len(marker) >= 6
            or reversed_leet.count(folded_marker) >= 2
            or reversed_leet.startswith(folded_marker)
            or reversed_leet.endswith(folded_marker)):
        return True
    return (folded_collapsed != folded_marker
            and len(folded_collapsed) >= 5
            and any(folded_collapsed in form
                    for form in reversed_collapsed))


# Keyboard row segments (audit N-06 on 0.10.9):
# mnbvcxz-lkjhgfdsa-poiuy is three reversed row segments;
# each segment alone is a walk, but the separators break
# the plain walk's steps between segments, and partial
# segments (nbvcxz-lkjhgf-poiuyt) are in no word list.
_ROW_SEGMENTS = {
    text[start:end]
    for row in ("1234567890", "qwertyuiop", "asdfghjkl",
                "zxcvbnm")
    for text in (row, row[::-1])
    for start in range(len(text))
    for end in range(start + 3, len(text) + 1)
}


def _row_segment_walk(form: str) -> bool:
    """Row segments, separated or not, dominating the key.

    A contiguous partition of at least 12 characters and
    at least 4/5 of the key into at least two keyboard
    row segments (forward or reversed, 3+ keys each; at
    least three segments when they are short), separators
    already dropped from ``form``.  Chance partitions of
    a random key into row substrings are counted in the
    published false-refusal rate.
    """
    if len(form) < 12:
        return False
    needed = max(12, (len(form) * 4 + 4) // 5)
    for start in range(len(form) - 11):
        if form[start:start + 3] not in _ROW_SEGMENTS:
            continue
        stack = [(start, 0)]
        seen = set()
        while stack:
            pos, segments = stack.pop()
            if (pos, segments) in seen:
                continue
            seen.add((pos, segments))
            covered = pos - start
            if covered >= needed and segments >= 2:
                return True
            for end in range(pos + 3, min(len(form), pos + 10) + 1):
                if form[pos:end] in _ROW_SEGMENTS:
                    stack.append((end, min(segments + 1, 3)))
    return False


# Alternate keyboard layouts (proactive attack on
# 0.10.10): QWERTZ qwertzuiop / yxcvbnm, AZERTY
# azertyuiop / qsdfghjklm / wxcvbn and Dvorak
# aoeuidhtns / pyfgcrl / qjkxbmwvz are row walks on
# their own layouts.  Full alternate geometry was
# measured and rejected: three more neighbour graphs
# triple the chance-walk false refusals on short keys
# (alnum12 alt-geometry walk alone: 205 per 100,000
# against 111 for every current detector).  Row
# traversals are the canonical weak form on every
# layout, and a specific row substring is rare in a
# random key, so only rows count.
_ALT_LAYOUT_ROWS = (
    # QWERTZ (y/z swapped against QWERTY)
    "qwertzuiop", "asdfghjkl", "yxcvbnm",
    # AZERTY
    "azertyuiop", "qsdfghjklm", "wxcvbn",
    # Dvorak
    "pyfgcrl", "aoeuidhtns", "qjkxbmwvz",
)
_ALT_ROW_SEGMENTS = {
    text[start:end]
    for row in _ALT_LAYOUT_ROWS
    for text in (row, row[::-1])
    for start in range(len(text))
    for end in range(start + 4, len(text) + 1)
}


_ALT_ROW_SUBSTRINGS = {
    length: {
        text[start:start + length]
        for row in _ALT_LAYOUT_ROWS
        for text in (row, row[::-1])
        for start in range(len(text) - length + 1)
    }
    for length in range(6, 11)
}


def _longest_alt_row(form: str) -> tuple[int, int]:
    """Longest alternate-layout row substring and its start."""
    for length in range(min(len(form), 10), 5, -1):
        substrings = _ALT_ROW_SUBSTRINGS[length]
        for start in range(len(form) - length + 1):
            if form[start:start + length] in substrings:
                return length, start
    return 0, 0


def _alt_row_walk(form: str) -> bool:
    """An alternate-layout row walk dominating the key.

    ``aoeuidhtns`` / ``qwertzuiop`` with a short suffix,
    and the same row with its letters systematically
    doubled (``qqwweerrttzz``, ``aaooeeuuiiddhht``).
    Same dominance thresholds as the QWERTY walk; a
    specific row substring of 8+ is rare enough in a
    random key that this adds no measured false
    refusals on the published sample.
    """
    walk, _ = _longest_alt_row(form)
    if ((walk >= 8 and walk * 5 >= len(form) * 3)
            or (walk >= 10 and walk * 2 >= len(form))):
        return True
    runs = _char_runs(form)
    if len(runs) < 6:
        return False
    doubled = sum(1 for _, count in runs if count >= 2)
    if doubled * 3 < len(runs) * 2:
        return False
    collapsed = "".join(ch for ch, _ in runs)
    walk, start = _longest_alt_row(collapsed)
    if walk < 6:
        return False
    weighted = sum(count for _, count in runs[start:start + walk])
    return ((weighted * 5 >= len(form) * 3)
            or (walk >= 8 and weighted * 2 >= len(form)))


# Segmented composite patterns (proactive attack on
# 0.10.10): qwert12345 / asdfg12345 (a short walk plus a
# digit sequence; qwerty1234 was caught by the word
# list), dcba-hgfe-lkji (reversed alphabet segments),
# 159357456 (numpad diagonal/row lines) and
# aoeui12345 / pyfgcrl123 / wxcvbn1234 (alternate-layout
# row plus digits) are two or more patterned segments
# concatenated, each too short for its own detector.
_ROW_PAIRS = {
    text[index:index + 2]
    for row in ("1234567890", "qwertyuiop", "asdfghjkl",
                "zxcvbnm", *_ALT_LAYOUT_ROWS)
    for text in (row, row[::-1])
    for index in range(len(text) - 1)
}
_NUMPAD_LINES = {
    text
    for line in ("789", "456", "123", "741", "852", "963",
                 "159", "357")
    for text in (line, line[::-1])
}
_SEQUENCE_WRAPS = {
    ("9", "0"): 1, ("z", "a"): 1, ("0", "9"): -1,
    ("a", "z"): -1, ("8", "0"): 2, ("9", "1"): 2,
    ("y", "a"): 2, ("z", "b"): 2, ("0", "8"): -2,
    ("1", "9"): -2, ("a", "y"): -2, ("b", "z"): -2,
}


def _segmented_pattern(form: str) -> bool:
    """Patterned segments concatenated, dominating the key.

    A contiguous partition of at least 9 characters and
    at least 9/10 of the key into at least two segments,
    each a QWERTY keyboard walk, an ascending/descending
    sequence, or an alternate-layout row segment of 4+
    characters -- or a 3-character numpad line / sequence
    beside a 6+ segment or two more segments
    (``159|357|456``, ``pyfgcrl|123``).  Broader
    partitions were measured and rejected: segments of
    3+ at 4/5 coverage refused 1,080 of 100,000 random
    alnum12 keys and 660 of 100,000 short16, and a walk
    segment in any of four layout geometries refused
    5,503 of 100,000 alnum12; this form refuses 18 and
    5 per 100,000 in those classes (total, before
    overlap with the other detectors).
    """
    n = len(form)
    if n < 9 or n > 40:
        # Longer keys: a 9/10-dominating partition is a
        # row-segment / walk / sequence form the other
        # detectors already name; the DP is not run.
        return False
    walk_mask = 0
    for index, (a, b) in enumerate(zip(form, form[1:])):
        if b in _KEYBOARD_NEIGHBORS.get(a, ()):
            walk_mask |= 1 << index
    sequence_masks = {value: 0 for value in (1, -1, 2, -2)}
    for index, (a, b) in enumerate(zip(form, form[1:])):
        step = ord(b) - ord(a)
        if step not in sequence_masks:
            step = _SEQUENCE_WRAPS.get((a, b), 0)
        if step in sequence_masks:
            sequence_masks[step] |= 1 << index
    masks = [walk_mask, *sequence_masks.values()]

    def segment_kind(start: int, end: int) -> int:
        # 0: not a segment; 1: short segment (numpad line
        # / sequence triple, or one 2-key row pair beside
        # longer segments: yuiop-hjkl-nm-1234, audit N-07);
        # 2: a full 4+ segment.
        if end - start == 2:
            return 1 if form[start:end] in _ROW_PAIRS else 0
        if end - start == 3:
            if form[start:end] in _NUMPAD_LINES:
                return 1
            return (1 if any((mask >> start) & 3 == 3
                             for mask in sequence_masks.values())
                    else 0)
        need = (1 << (end - start - 1)) - 1
        if any((mask >> start) & need == need for mask in masks):
            return 2
        return 2 if form[start:end] in _ALT_ROW_SEGMENTS else 0

    # Gate: a partition needs two disjoint segments (a
    # 4+ segment beside another 4+ segment or a triple,
    # or a run of contiguous triples); most random keys
    # have neither, and the DP below is the hot path.
    seg4 = [at for at in range(n - 3)
            if segment_kind(at, at + 4) == 2]
    gated = any(b >= a + 4 for a in seg4 for b in seg4)
    if not gated and seg4:
        gated = any(
            segment_kind(at, at + 3)
            and any(at >= start + 4 or at + 3 <= start
                    for start in seg4)
            for at in range(n - 2))
    if not gated:
        run = at = 0
        while at + 3 <= n:
            if segment_kind(at, at + 3):
                run += 1
                at += 3
                if run >= 3:
                    gated = True
                    break
            else:
                run = 0
                at += 1
    if not gated:
        return False
    needed = max(9, (n * 9 + 9) // 10)
    if needed > n:
        return False
    for start in range(min(n - needed + 1, n // 5 + 2)):
        # State per position: (segments capped at 3, has a
        # 6+ segment, triple count).
        states: list[set[tuple[int, bool, int, int]] | None] = (
            [None] * (n + 1))
        states[start] = {(0, False, 0, 0)}
        for pos in range(start, n):
            state = states[pos]
            if not state:
                continue
            for end in range(pos + 2, min(n, pos + 12) + 1):
                kind = segment_kind(pos, end)
                if not kind:
                    continue
                nxt = states[end]
                if nxt is None:
                    nxt = states[end] = set()
                for segments, has_long, triples, shorts in state:
                    nxt.add((min(segments + 1, 3),
                             has_long or end - pos >= 6,
                             triples + (1 if kind == 1 else 0),
                             shorts + (1 if end - pos == 2 else 0)))
        for pos in range(start + needed, n + 1):
            state = states[pos]
            if state and any(
                    segments >= 2
                    and shorts <= 1
                    and (shorts == 0
                         or (segments >= 3 and pos - start >= 12))
                    and (triples == 0 or has_long or segments >= 3)
                    for segments, has_long, triples, shorts
                    in state):
                return True
    return False


def _offset_interleaved_walk(form: str) -> bool:
    """Two patterned streams woven with a one-step offset.

    ``2q3w4e5r6t`` weaves the digit sequence with the
    qwerty row starting one key later than
    ``1q2w3e4r5t``; each stream is only 5 long, under the
    interleaved detector's minimum of 6.  At this length
    chance streams combine too easily (any two 5-runs at
    4/5 coverage: 97 of 100,000 random alnum12 keys), so
    the short form must be canonical: both streams
    patterned from their first character covering at
    least 4/5 of the stream, and either both streams
    fully patterned (``0246813579``) or one digit stream
    woven with one letter stream (``9o8i7u6y5t``,
    ``a1s2d3f4g5``, suffix included:
    ``2q3w4e5r6tx9``).  Measured total on alnum12: 6
    full-stream plus 0 digit/letter per 100,000.
    """
    if not 10 <= len(form) <= 14:
        return False
    streams = [form[0::2], form[1::2]]

    def prefix_run(stream: str) -> int:
        best = 0
        for end in range(5, len(stream) + 1):
            if _pattern_run(stream[:end]) == end:
                best = end
        return best

    runs = [prefix_run(stream) for stream in streams]
    if not all(run >= 5 and run * 5 >= len(stream) * 4
               for run, stream in zip(runs, streams)):
        return False
    if all(run == len(stream)
           for run, stream in zip(runs, streams)):
        return True
    kinds = {
        "d" if stream[:5].isdigit()
        else "l" if stream[:5].isalpha() else "?"
        for stream in streams
    }
    return kinds == {"d", "l"}


def _counter_unit(form: str) -> bool:
    """One unit repeated with an incrementing counter.

    ``abc1abc2abc3``, ``xyz1xyz2xyz3xyz4``,
    ``ab12ab13ab14``, ``1abc2abc3abc`` and the letter
    counter ``abcxabcyabcz`` are a repeated unit whose
    only variation is a counter stepping by one each
    repetition, which breaks the plain periodic form.
    At least three repetitions covering at least 9
    characters and 3/4 of the key; measured false
    refusals on the published sample: 0 in every class.
    """
    n = len(form)
    for unit_len in range(1, 7):
        for counter_len in (1, 2):
            for counter_first in (False, True):
                for start in range(3):
                    pos = start
                    unit = None
                    counters: list[int] = []
                    blocks = 0
                    while pos + unit_len + counter_len <= n:
                        block = form[pos:pos + unit_len + counter_len]
                        if counter_first:
                            counter = block[:counter_len]
                            this_unit = block[counter_len:]
                        else:
                            this_unit = block[:unit_len]
                            counter = block[unit_len:]
                        if not this_unit.isalpha():
                            break
                        if counter.isdigit():
                            value = int(counter)
                            modulus = 10 ** counter_len
                        elif counter_len == 1 and counter.isalpha():
                            value = ord(counter) - ord("a")
                            modulus = 26
                        else:
                            break
                        if unit is None:
                            unit = this_unit
                        elif this_unit != unit:
                            break
                        counters.append(value)
                        blocks += 1
                        pos += unit_len + counter_len
                    if not (blocks >= 3 and pos - start >= 9
                            and (pos - start) * 4 >= n * 3):
                        continue
                    diffs = [(b - a) % modulus
                             for a, b in zip(counters,
                                             counters[1:])]
                    if (all(diff == 1 for diff in diffs)
                            or all(diff == modulus - 1
                                   for diff in diffs)):
                        return True
    return False


def _longest_sequence(form: str) -> int:
    """Longest ascending/descending alphanumeric run.

    ``abcdefghij``, ``zyxwvutsrq``, ``789012345`` (digit wrap),
    ``xyzabc`` (letter wrap) and step-2 runs (``13579``,
    ``acegikmo``) are one pattern each.
    """
    best = current = 1
    direction = 0
    for a, b in zip(form, form[1:]):
        diff = ord(b) - ord(a)
        step = diff if diff in (1, -1, 2, -2) else 0
        if (a, b) in (("9", "0"), ("z", "a")):
            step = 1
        elif (a, b) in (("0", "9"), ("a", "z")):
            step = -1
        elif (a, b) in (("8", "0"), ("9", "1"), ("y", "a"), ("z", "b")):
            step = 2
        elif (a, b) in (("0", "8"), ("1", "9"), ("a", "y"), ("b", "z")):
            step = -2
        if step and step == direction:
            current += 1
        elif step:
            current, direction = 2, step
        else:
            current, direction = 1, 0
        if current > best:
            best = current
    return best


def _sequence(form: str) -> bool:
    """An ascending/descending sequence dominating the key."""
    run = _longest_sequence(form)
    return ((run >= 6 and run * 5 >= len(form) * 3)
            or (run >= 8 and run * 2 >= len(form)))


def _doubled_sequence(form: str) -> bool:
    """A sequence with every character doubled (or more).

    ``aabbccddeeffgghhii``, ``aaabbbcccdddeee`` and
    ``112233445566`` are one ascending/descending sequence
    whose runs break the plain sequence detector (N-04).
    Runs of 2+ whose characters step by one (with digit /
    letter wrap) must cover at least 10 characters and 5
    distinct values, dominating the key, so a random key
    with a chance double or two is not refused.
    """
    runs = _char_runs(form)
    best = 0
    for start in range(len(runs)):
        if runs[start][1] < 2:
            continue
        total = runs[start][1]
        distinct = 1
        direction = 0
        for (a, _), (b, count) in zip(runs[start:], runs[start + 1:]):
            if count < 2:
                break
            diff = ord(b) - ord(a)
            step = diff if diff in (1, -1) else 0
            if (a, b) in (("9", "0"), ("z", "a")):
                step = 1
            elif (a, b) in (("0", "9"), ("a", "z")):
                step = -1
            if not step or (direction and step != direction):
                break
            direction = step
            total += count
            distinct += 1
            if distinct >= 5:
                best = max(best, total)
    return ((best >= 10 and best * 5 >= len(form) * 3)
            or (best >= 12 and best * 2 >= len(form)))


def _collapsed_sequence(form: str) -> bool:
    """A sequence with its characters systematically doubled.

    ``aacceeggiikk`` (step 2, every letter doubled) and
    ``aabbccddeefg`` hide an ascending/descending sequence
    behind repeated letters (N-05, the sequence twin of
    ``_doubled_walk``): collapsing each run to one character
    spells it.  As there, the doubling must be systematic --
    at least 6 distinct values stepping consistently by 1
    or 2 (with digit/letter wrap), at least 2/3 of the runs
    doubled, covering at least 3/5 of the key (10+ distinct
    values: half) -- so collapsing alone does not turn
    chance doubles in random keys into refusals.
    """
    runs = _char_runs(form)
    wraps = {("9", "0"): 1, ("z", "a"): 1, ("0", "9"): -1,
             ("a", "z"): -1, ("8", "0"): 2, ("9", "1"): 2,
             ("y", "a"): 2, ("z", "b"): 2, ("0", "8"): -2,
             ("1", "9"): -2, ("a", "y"): -2, ("b", "z"): -2}
    for start in range(len(runs)):
        distinct = weighted = doubled = 0
        direction = 0
        for index in range(start, len(runs)):
            if index > start:
                a, b = runs[index - 1][0], runs[index][0]
                diff = ord(b) - ord(a)
                step = diff if diff in (1, -1, 2, -2) else wraps.get((a, b), 0)
                if not step or (direction and step != direction):
                    break
                direction = step
            distinct += 1
            weighted += runs[index][1]
            doubled += 1 if runs[index][1] >= 2 else 0
            if doubled * 3 < distinct * 2:
                continue
            if ((distinct >= 6 and weighted * 5 >= len(form) * 3)
                    or (distinct >= 10
                        and weighted * 2 >= len(form))):
                return True
    return False


def _x_dominated(form: str) -> bool:
    """Placeholder x's dominating the key, not merely present.

    ``xxxx-xxxx-xxxx-xxxx`` and ``key-xxxxxxxxxxxxxxxx`` are
    placeholders; a random key containing ``xxxx`` once is
    not (that bare substring refused 16 of the auditor's
    400,000 random keys on 0.10.6).
    """
    total = form.count("x")
    run = longest = 0
    for ch in form:
        run = run + 1 if ch == "x" else 0
        longest = max(longest, run)
    return (total >= 8 and total * 2 >= len(form)) or longest >= 12


# Short dictionary words (6 letters or fewer, root/user
# included) match only at a word boundary (audit N-07
# INFO on 0.10.10): dragonfly-2026-marmalade was refused
# for the dragon inside dragonfly, and guesthouse /
# loginpage / rootbeer are legitimate compounds, while
# dragon123, dragon-2026, mydragon, helloworld and
# dragondragon are the public value itself.  An
# occurrence counts when it is repeated, or when what
# surrounds it in its token is empty, digits/symbols, at
# most two letters, or another dictionary word -- never
# when 3+ letters of a longer word flank it.  Longer
# markers (7+) still match as substrings anywhere:
# passwordless is not a passphrase word.
def _bounded_occurrence(marker: str, form: str,
                        digit_origin: tuple[bool, ...],
                        strict: bool = False) -> bool:
    start = 0
    while True:
        index = form.find(marker, start)
        if index < 0:
            return False
        before = form[:index]
        after = form[index + len(marker):]
        before_origin = digit_origin[:index]
        after_origin = digit_origin[index + len(marker):]

        def flank_ok(flank: str, origin: tuple[bool, ...],
                     after_side: bool,
                     other_empty: bool) -> bool:
            if len(flank) <= 2 or all(origin):
                return True
            if any(flank.startswith(word) if after_side
                   else flank.endswith(word)
                   for word in _WEAK_KEY_WORDS):
                return True
            if not any(origin):
                return False
            if strict:
                # Whole-form (symbol-split leet) occurrences:
                # only an adjacent digit run is a boundary,
                # so dragonfly-2026-... in leet form, where
                # the year folds to letters inside the flank,
                # is not one.
                if after_side:
                    run = 0
                    while run < len(flank) and origin[run]:
                        run += 1
                    return run >= 2 and len(flank) - run <= 2
                run = 0
                while run < len(flank) and origin[-1 - run]:
                    run += 1
                return run >= 2 and len(flank) - run <= 2
            # A digit run beside the marker is a boundary
            # even with a short tail beyond it
            # (summer2026x9), and a mixed alphanumeric flank
            # is a boundary (rootXq7vR2..., x9nimdax7k2m);
            # a word-plus-year flank is not (dragonfly2026
            # is the compound dragonfly with a year).
            if after_side:
                letters = 0
                while (letters < len(flank)
                       and not origin[letters]):
                    letters += 1
                if letters >= 3 and all(origin[letters:]):
                    return False
                digit_run = 0
                while (digit_run < len(flank)
                       and origin[digit_run]):
                    digit_run += 1
                return (digit_run >= 2
                        and len(flank) - digit_run <= 2) or True
            letters = 0
            while (letters < len(flank)
                   and not origin[letters]):
                letters += 1
            if letters >= 3 and all(origin[letters:]):
                return False
            # A long mixed flank inside one random token is
            # not a boundary (root/login inside a long
            # random key); a short mixed flank, or any
            # mixed flank beside a marker anchored at the
            # token edge (rootXq7vR2...), is.
            return len(flank) <= 6 or other_empty

        before_ok = flank_ok(before, before_origin, False,
                             not after)
        after_ok = flank_ok(after, after_origin, True,
                            not before)
        if before_ok and after_ok:
            return True
        start = index + 1


def _bounded_marker_match(
        marker: str, folded_marker: str, folded_collapsed: str,
        forms: list[tuple[str, tuple[bool, ...], bool]],
        leet_forms: list[tuple[str, tuple[bool, ...], bool]],
        collapsed_forms: list[tuple[str, tuple[bool, ...], bool]],
        reversed_forms: list[tuple[str, tuple[bool, ...], bool]],
        reversed_leet_forms: list[
            tuple[str, tuple[bool, ...], bool]],
        reversed_collapsed_forms: list[
            tuple[str, tuple[bool, ...], bool]]) -> bool:
    """A short dictionary word at a word boundary, any form.

    Plain, leet, run-collapsed and reversed spellings,
    per token and (for symbol-split leet such as
    ``dr@g0n123``) whole-form.  Repetition anywhere is
    the public value however it is flanked
    (``dragonflydragonfly``).
    """
    for form, origin, strict in forms + reversed_forms:
        if form.count(marker) >= 2 or _bounded_occurrence(
                marker, form, origin, strict):
            return True
    for form, origin, strict in leet_forms + reversed_leet_forms:
        if form.count(folded_marker) >= 2 or _bounded_occurrence(
                folded_marker, form, origin, strict):
            return True
    if folded_collapsed != folded_marker and (
            len(folded_collapsed) >= 5):
        for form, origin, strict in (collapsed_forms
                                     + reversed_collapsed_forms):
            if _bounded_occurrence(folded_collapsed, form,
                                   origin, strict):
                return True
    return False


def _digit_run_sequence(form: str) -> bool:
    """Runs of one digit stepping in order: 1111222233334444.

    Audit L-01 on 0.10.11: the cluster accepted that at its old
    16-byte floor.  All-digit form, at least four runs of length
    >= 2, run values stepping consistently by 1 (9->0 wrap
    allowed).  A random digit key essentially never spells this.
    """
    if len(form) < 12 or not form.isdigit():
        return False
    runs = _char_runs(form)
    if len(runs) < 4 or any(length < 2 for _ch, length in runs):
        return False
    values = [int(ch) for ch, _length in runs]
    steps = {(b - a) % 10 for a, b in zip(values, values[1:])}
    return steps in ({1}, {9})


def weak_key_marker(key: bytes) -> str | None:
    """Name of the weak/placeholder word in ``key``, else None.

    Normalisation before matching: Unicode folding
    (NFKC, combining marks dropped, Cyrillic/Greek
    homoglyphs to Latin: a Cyrillic a in "password" and
    full-width letters are the word they render as),
    lower-case, drop every
    non-alphanumeric separator (``change_me``/``change.me``/
    ``change-me``/``changeme`` are one value), fold common
    leetspeak substitutions (``ch4nge-m3``, ``Pa55word``,
    ``P@55w0rd``), and collapse runs of a repeated letter
    (``passsword``).  A key that is one unit repeated three
    or more times -- or a long unit repeated twice
    (``1234abcd1234abcd``) -- with or without a short
    digit/symbol suffix, is weak whatever the unit, and so
    is a separated phrase repeated with digits changing
    inside its tokens (``zebra1-mango-zebra2-mango``).
    Structural patterns are weak however they are spelled:
    a keyboard walk (rows, columns, diagonals, and through
    the symbol keys: ``qazwsxedcrfv-1234``,
    ``1q2w3e4r5t6y7u8i``, ``asdfghjkl;'-asdfghjkl``), the
    same walk or sequence with its letters systematically
    doubled (``qqwweerrttyyuuii``, ``aacceeggiikk``), a
    numpad traversal (``7894561230``, ``741852963``), two
    or three patterned streams interleaved
    (``q1w2e3r4t5y6u7``, ``0246813579``), a diagonal walk
    with every letter doubled (``zzaaxxsswwddeeff``), a
    dictionary word spelled backwards (``nimdanimda``),
    reversed row segments separated by punctuation
    (``mnbvcxz-lkjhgfdsa-poiuy``), alternate-layout
    (QWERTZ/AZERTY/Dvorak) row walks (``aoeuidhtns``,
    ``qwertzuiop``), patterned segments concatenated
    (``qwert12345``, ``dcba-hgfe-lkji``, ``159357456``,
    ``pyfgcrl123``), an offset weave of two 5-long
    streams (``2q3w4e5r6t``), a unit repeated with an
    incrementing counter (``abc1abc2abc3``), an
    ascending/descending sequence (``abcdefghij``,
    ``0987654321``) or a doubled-character sequence
    (``aabbccddeeffgghhii``) dominating the key, and
    placeholder x's dominating it (``xxxx-xxxx-xxxx``) -- but
    a bare ``xxxx`` inside a longer random key is not.  This
    is pattern detection plus a denylist of known public
    values, not an entropy proof: a random key that happens
    to contain one of these words is refused too, by design,
    and a word or pattern outside these detectors is not
    claimed to be caught.
    """
    text = _unicode_fold(
        bytes(key or b"").decode("utf-8", "ignore").lower())
    alnum = re.sub(r"[^a-z0-9]+", "", text)
    leet = _leet_form(text)
    collapsed = (_collapse_runs(alnum), _collapse_runs(leet))
    reversed_alnum = alnum[::-1]
    reversed_leet = leet[::-1]
    reversed_collapsed = (collapsed[0][::-1], collapsed[1][::-1])
    # Token forms for bounded short-marker matching, each
    # with per-character digit origin so a digit suffix
    # (dragon2026, dr4g0n123) is a boundary and a letter
    # suffix (dragonfly) is not.
    # Bounded forms are built only when a short marker
    # occurs in some form at all; most random keys carry
    # none and skip the token-form construction entirely.
    short_present = any(
        marker in alnum or folded_marker in leet
        or marker in reversed_alnum
        or folded_marker in reversed_leet
        or (len(folded) >= 5
            and (folded in collapsed[0]
                 or folded in reversed_collapsed[0]))
        for marker, folded_marker, folded in _WEAK_KEY_MARKERS
        if len(marker) <= 6) or any(
        marker in alnum or marker in leet
        or marker in reversed_alnum or marker in reversed_leet
        for marker in _SHORT_WEAK_WORDS)
    tokens = re.findall(r"[a-z0-9]+", text) if short_present else []

    def _forms(transform):
        forms = []
        for token in tokens:
            form, origin = transform(token)
            forms.append((form, origin, False))
        return forms

    def _plain(token: str):
        return token, tuple(ch.isdigit() for ch in token)

    def _leet_token(token: str):
        return (token.translate(_LEET_FOLD).replace("l", "i"),
                tuple(ch.isdigit() for ch in token))

    def _collapsed_token(token: str):
        runs = _char_runs(token)
        return ("".join(ch for ch, _ in runs),
                tuple(ch.isdigit() for ch, _ in runs))

    def _whole(form: str, origin: tuple[bool, ...]):
        return [(form, origin, True)]

    alnum_origin = tuple(ch.isdigit() for ch in alnum)
    leet_chars = []
    leet_origin = []
    for ch in text:
        if "a" <= ch <= "z":
            leet_chars.append("i" if ch == "l" else ch)
            leet_origin.append(False)
        elif ch in "0123456789@ $!|+".replace(" ", ""):
            leet_chars.append(ch.translate(_LEET_FOLD))
            leet_origin.append(True)
    whole_leet = ("".join(leet_chars), tuple(leet_origin))
    collapsed_runs = _char_runs(alnum)
    whole_collapsed = (
        "".join(ch for ch, _ in collapsed_runs),
        tuple(ch.isdigit() for ch, _ in collapsed_runs))
    plain_forms = _forms(_plain)
    leet_forms = _forms(_leet_token) + _whole(*whole_leet)
    collapsed_forms = _forms(_collapsed_token) + _whole(
        *whole_collapsed)
    reversed_forms = [(form[::-1], origin[::-1], strict)
                      for form, origin, strict in plain_forms]
    reversed_leet_forms = [(form[::-1], origin[::-1], strict)
                           for form, origin, strict in leet_forms]
    reversed_collapsed_forms = [
        (form[::-1], origin[::-1], strict)
        for form, origin, strict in collapsed_forms]
    for marker, folded_marker, folded in _WEAK_KEY_MARKERS:
        if len(marker) <= 6:
            if short_present and _bounded_marker_match(
                    marker, folded_marker, folded, plain_forms,
                    leet_forms, collapsed_forms, reversed_forms,
                    reversed_leet_forms,
                    reversed_collapsed_forms):
                return marker
            continue
        if marker in alnum:
            return marker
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
        # Letter-run matching only where the marker itself has a
        # doubled letter to run (password->pasword) and the
        # collapsed form stays 5+ letters; folding every marker
        # would refuse random keys whose collapsed form merely
        # contains e.g. "login", and hello->heio (4 letters)
        # alone refused ~10 of 100,000 random long keys.
        if folded != folded_marker and len(folded) >= 5 and any(
                folded in form for form in collapsed):
            return marker
        reversed_hit = _reversed_weak_word(
            marker, folded_marker, folded, reversed_alnum,
            reversed_leet, reversed_collapsed)
        if reversed_hit:
            return marker
    for marker in _SHORT_WEAK_WORDS:
        if short_present and _bounded_marker_match(
                marker, marker, marker, plain_forms, leet_forms,
                collapsed_forms, reversed_forms,
                reversed_leet_forms, reversed_collapsed_forms):
            return marker
    if _x_dominated(alnum):
        return "xxxx"
    if _keyboard_walk(alnum) or _keyboard_walk(_keyboard_form(text)):
        return "keyboard-walk"
    if _doubled_walk(alnum) or _doubled_walk(_keyboard_form(text)):
        return "keyboard-walk"
    if _numpad_walk(alnum):
        return "numpad-walk"
    if _interleaved_walk(alnum) or _interleaved_walk(
            _keyboard_form(text)):
        return "keyboard-walk"
    if _collapsed_interleaved_walk(alnum) or (
            _collapsed_interleaved_walk(_keyboard_form(text))):
        return "keyboard-walk"
    if _offset_interleaved_walk(alnum):
        return "keyboard-walk"
    if _row_segment_walk(alnum):
        return "keyboard-walk"
    if _alt_row_walk(alnum):
        return "keyboard-walk"
    if _segmented_pattern(alnum):
        return "segmented-pattern"
    if _sequence(alnum):
        return "sequence"
    if _collapsed_sequence(alnum):
        return "sequence"
    if _doubled_sequence(alnum):
        return "doubled-sequence"
    if _digit_run_sequence(alnum):
        return "sequence"
    if _repeated_unit(alnum) or _repeated_unit(leet):
        return "repeated-unit"
    if _counter_unit(alnum):
        return "repeated-unit"
    if _repeated_phrase(text):
        return "repeated-phrase"
    return None


def human_phrase_key(key: bytes) -> bool:
    """True when ``key`` reads as a human-chosen phrase (N-04).

    Audit N-04 on 0.10.12: 24+ byte keys built from product/company
    words and a year passed the pattern denylist.  Identity/cluster
    keys must be generated, not composed.  Detection is by
    dominance, not conjunctive exemptions (adjacent-door attack on
    the first version: one exempting feature -- a full date, a
    single-letter token, a vowel-less abbreviation, a consonant
    cluster word, short words, two tokens, leet digits, a non-Latin
    phrase -- exempted the whole phrase): explicit separator
    segments (or a pure-alpha camelCase segment, or one long word
    with a digit suffix) whose word-like tokens dominate the
    alphabetic content are a phrase however long it is.  Leet
    digits inside a mostly-letter segment fold back to letters.
    This reverses the 0.10.12 declared trade-off that let
    ``correct-horse-battery-staple`` pass as an identity key.
    Case and separator choice are folded (all-caps, underscore,
    alternating-case concatenation, double leet, digit
    separators, vowel-dropped skeletons, half-phrase/half-pad:
    evening attack, 10/40 forms accepted before this fold).
    Measured false-reject per generated class (100k each, seed
    20261223, uniform alphabet per class): hex32/hex64/lower24
    zero, base64url43 0.068%, alnum32 0.001%, alnum24 0.011%.
    Scope: service identity and cluster
    keys, not human principal keys or passphrases elsewhere.
    """
    raw = bytes(key or b"").decode("utf-8", "ignore")
    # Underscore is a separator like hyphen/dot/slash: case and
    # separator choice never exempt a phrase (evening attack:
    # CORRECT-HORSE-... and correct_horse_... passed while the
    # hyphenated lower-case form was refused).
    segments = [seg for seg in re.split(r"[^\w]+|_+", raw,
                                         flags=re.UNICODE) if seg]
    if not segments:
        return False
    vowels = set("aeiouy")
    leet = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
            "7": "t"}

    def wordlike(token: str) -> bool:
        if len(token) < 2:
            return False
        if not token.isascii():
            return len(token) >= 3
        if not (set(token) & vowels):
            return False
        if sum(ch in vowels for ch in token) / len(token) < 0.1:
            return False
        run = longest = 0
        for ch in token:
            run = run + 1 if ch not in vowels else 0
            longest = max(longest, run)
        return longest <= 5

    def phraselike(token: str) -> bool:
        """Word-like, or a vowel-dropped/abbreviated skeleton.

        ``crrct-hrs-bttry-stpl`` and ``prd-srv-api-key-prod``
        are composed phrases with the vowels removed; a short
        mostly-consonant alphabetic token in a separated
        sequence counts toward phrase dominance.
        """
        if wordlike(token):
            return True
        return bool(
            token.isascii() and token.isalpha()
            and 2 <= len(token) <= 8
            and sum(ch in vowels for ch in token) / len(token)
            <= 0.2)

    seg_words: list[list[str]] = []
    seg_raw: list[list[str]] = []
    seg_ok: list[bool] = []
    alpha_chars = 0
    digit_chars = 0
    for seg in segments:
        digit_chars += sum(ch.isdigit() for ch in seg)
        core = seg.strip("0123456789")
        if not core:
            seg_words.append([])
            seg_raw.append([])
            seg_ok.append(False)
            continue
        if any(ch.isdigit() for ch in core):
            letters = sum(ch.isalpha() for ch in core)
            digs = sum(ch.isdigit() for ch in core)
            alpha_tokens = re.findall(r"[^\W\d_]+", core,
                                       flags=re.UNICODE)
            if len(alpha_tokens) >= 3 and digs <= len(alpha_tokens) \
                    and sum(map(len, alpha_tokens)) >= 20 \
                    and all(len(t) >= 4 for t in alpha_tokens) \
                    and all(t.islower() or t.isupper()
                            or (t[:1].isupper() and t[1:].islower())
                            for t in alpha_tokens) \
                    and all(wordlike(_unicode_fold(t.lower()))
                            for t in alpha_tokens):
                # Digits as separators (correct1horse2battery3):
                # each alpha token is its own phrase segment.
                for token in alpha_tokens:
                    folded = _unicode_fold(token.lower())
                    alpha_chars += len(folded)
                    seg_words.append([folded])
                    seg_raw.append([token])
                    seg_ok.append(True)
                continue
            seg_letters = [ch for ch in core if ch.isalpha()]
            leet_case_ok = bool(seg_letters) and (
                all(ch.islower() for ch in seg_letters)
                or all(ch.isupper() for ch in seg_letters)
                or (seg_letters[0].isupper()
                    and all(ch.islower()
                            for ch in seg_letters[1:])))
            if letters >= 3 and digs <= 2 and leet_case_ok \
                    and letters >= len(core) * 0.6:
                core = "".join(leet.get(ch, ch) for ch in core)
            else:
                # Random-looking mixed segment: its letters count
                # toward the total but are not word candidates.
                alpha_chars += sum(ch.isalpha() for ch in seg)
                seg_words.append([])
                seg_raw.append([])
                seg_ok.append(False)
                continue
        spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", core)
        spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", spaced)
        raw_words = [w for w in spaced.split() if w.isalpha()]
        words = [_unicode_fold(w.lower()) for w in raw_words]
        alpha_chars += sum(map(len, words))
        seg_words.append(words)
        seg_raw.append(raw_words)
        # Case is folded, never an exemption: all-caps,
        # alternating-case, lower, title and camelCase segments
        # are the same words.  A random mixed-case fragment
        # (generated base64url/alnum) is not phrase-eligible.
        letters = [ch for ch in seg if ch.isalpha()]
        upper = sum(ch.isupper() for ch in letters)
        alternating = sum(
            1 for a, b in zip(letters, letters[1:])
            if a.isupper() != b.isupper())
        seg_ok.append(
            not core.isascii() or not letters
            or upper == 0 or upper == len(letters)
            or upper <= 0.35 * max(len(core), 1)
            or (len(letters) > 1
                and alternating >= 0.9 * (len(letters) - 1)))
    # One concatenated phrase in a human case pattern
    # (CORRECTHORSEBATTERYSTAPLE2026x, CoRrEcThOrSe...2026):
    # a long alpha prefix with word-like vowel ratio, spelled
    # all-upper or alternating-case.  A generated key is
    # essentially never 20+ alpha chars in one such pattern.
    if len(segments) == 1:
        match = re.match(r"[A-Za-z]+", segments[0])
        if match:
            prefix = match.group(0)
            suffix = segments[0][len(prefix):]
            folded = prefix.lower()
            vowel_ratio = (
                sum(ch in vowels for ch in folded) / len(folded)
                if folded else 0)
            alternating = sum(
                1 for a, b in zip(prefix, prefix[1:])
                if a.isupper() != b.isupper())
            if len(prefix) >= 20 and len(suffix) <= 6 \
                    and 0.28 <= vowel_ratio <= 0.55 \
                    and (prefix.isupper()
                         or alternating >= 0.9 * (len(prefix) - 1)):
                return True
    wl = [w for words in seg_words for w in words if phraselike(w)]
    wl_chars = sum(map(len, wl))
    wl_ok_chars = sum(
        len(w) for words, ok in zip(seg_words, seg_ok) if ok
        for w in words if phraselike(w))
    if wl_ok_chars < 12 or not alpha_chars:
        return False
    if wl_ok_chars / alpha_chars < 0.4:
        return False
    if alpha_chars / (alpha_chars + digit_chars) < 0.5:
        return False
    seg_with_wl = sum(
        1 for words, ok in zip(seg_words, seg_ok)
        if ok and any(phraselike(w) for w in words))
    if seg_with_wl >= 3 and wl_ok_chars >= 0.7 * wl_chars \
            and wl_ok_chars / alpha_chars >= 0.7:
        return True
    if seg_with_wl == 2 and wl_chars >= 16 \
            and wl_ok_chars >= 0.7 * wl_chars \
            and wl_ok_chars / alpha_chars >= 0.7:
        return True
    # Half phrase, half random pad (correct-horse-<random>):
    # two word segments totalling 12+ chars beside one pad
    # segment is still a composed key, not a generated one.
    if seg_with_wl == 2 and wl_ok_chars >= 12 \
            and len(segments) == 3 \
            and wl_ok_chars / alpha_chars >= 0.4:
        return True
    # camelCase single segment, pure-alpha core (digits only as
    # suffix), titlecase words with human vowel ratio: random
    # alphanumeric fragments fail the case/vowel shape.
    if len(segments) == 1 and len(wl) >= 3 \
            and wl_chars / len(wl) >= 3.5 \
            and segments[0].strip("0123456789").isalpha():
        raw_words = seg_raw[0]
        title_chars = sum(
            len(w) for w in raw_words
            if w.islower()
            or (w[:1].isupper() and w[1:].islower()))
        vowel_ratio = (
            sum(ch in vowels for w in wl for ch in w) / wl_chars)
        if title_chars >= 0.7 * alpha_chars \
                and vowel_ratio >= 0.35:
            return True
    # One long word with a digit suffix (productionkernelkey2026).
    longest = max((len(w) for w in wl), default=0)
    if longest >= 16 and wl_chars / alpha_chars >= 0.85 \
            and digit_chars > 0:
        token = max(wl, key=len)
        vowel_ratio = (
            sum(ch in vowels for ch in token) / len(token)
            if token.isascii() else 0.4)
        if 0.28 <= vowel_ratio <= 0.55:
            return True
    return False


def _normalise(value: Any, _depth: int = 0) -> Any:
    if _depth > 100:
        raise ValueError("value nesting is too deep to canonicalise safely")
    # Fast path (scale directive): exact plain JSON scalars and
    # containers keep identical semantics without ABC/dataclass
    # probing on every node of every digest.
    _type = type(value)
    if _type in (str, int, bool, type(None)):
        return value
    if _type is dict:
        out_fast: dict[str, Any] = {}
        for k, v in value.items():
            key = k if type(k) is str else json.dumps(
                [type(k).__name__, _normalise(k, _depth + 1)],
                sort_keys=True)
            if key in out_fast:
                raise ValueError("duplicate canonical mapping key")
            out_fast[key] = _normalise(v, _depth + 1)
        return out_fast
    if _type is list or _type is tuple:
        return [_normalise(v, _depth + 1) for v in value]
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


class StrictJSONError(json.JSONDecodeError):
    """Non-standard JSON refused instead of silently reinterpreted.

    A JSONDecodeError (hence ValueError) so existing fail-closed
    handlers for malformed JSON keep catching it by name.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message, "", 0)


def strict_json_loads(value: Any) -> Any:
    """Parse JSON with no duplicate keys and no NaN/Infinity.

    Plain ``json.loads`` is last-value-wins: a stored or exported
    row could carry a first ``"actor": "EVIL"`` that no reader
    here sees while another reader sees exactly that, so chain
    validity did not cover the stored text itself (proactive
    attack on 0.10.38).  Duplicate keys at any depth, including
    spellings that decode to the same key, and the non-standard
    constants Python otherwise accepts, are refused -- including
    exponent overflow (1e999), which Python's parser turns into
    Infinity without ever calling parse_constant.  Every JSON
    reader in src/ and scripts/ goes through here; a scanner
    test keeps it that way in every spelling (aliased and
    from-imports, JSONDecoder, getattr, embedded code strings).
    """
    def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, item in pairs:
            if key in obj:
                raise StrictJSONError(f"duplicate JSON key: {key}")
            obj[key] = item
        return obj

    def _no_constant(name: str) -> Any:
        raise StrictJSONError(f"non-standard JSON constant: {name}")

    def _finite_float(text: str) -> float:
        number = float(text)
        if not math.isfinite(number):
            raise StrictJSONError(
                f"non-finite JSON number: {text}")
        return number

    return json.loads(
        value, object_pairs_hook=_no_duplicates,
        parse_constant=_no_constant, parse_float=_finite_float)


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
# A bracketed value is matched whole, closing bracket included, and
# may contain spaces: scrubbing must be idempotent and never mangle
# its own placeholder -- ``Authorization: Bearer ...`` first becomes
# ``Authorization: [REDACTED]``, and a value class allowing ``[`` but
# not ``]`` turned that into ``[REDACTED]]`` (LOW-03 on 0.10.28).
# Quoted values are escape-aware so an escaped quote cannot end them
# early. An unquoted value continues across a comma/semicolon only
# when the next chunk is not another ``name=`` field, so
# ``token=abc,<secret>`` cannot leak its tail.
# Python string prefixes (f/r/b/u, doubled) belong to the value:
# ``api_key=f"<secret>"`` read the value as bare ``f`` and leaked the
# quoted tail whole (LOW-01 on 0.10.30). Triple-quoted forms first.
_SCRUB_VALUE = (
    r"(?:[fFrRbBuU]{0,2}(?:\"\"\"(?:\\.|[^\"\\]|\"(?!\"\"))*\"\"\""
    r"|'''(?:\\.|[^'\\]|'(?!''))*'''"
    r"|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    r"|\[[^\]\n]*?\]|\{[^}\n]*?\}|\([^)\n]*?\)|<[^>\n]*?>"
    r"|[^\s,;&)\]}>\"']+(?:[,;](?![a-z0-9_-]+=)[^\s,;&=)\]}>\"']+)*)"
)
# Separators between a secret name and its value, sibling forms
# included: =>, :=, ->, fullwidth colon/equals, percent-encoded
# =/ :. The prose form "the token is ..." is its own
# pattern below, without a segment suffix.
_SCRUB_SEP = r"\s*(?:=>|:=|->|[:=：＝]|%3[da])(?!//)\s*"
_SECRET_PATTERNS = (
    # PEM first: a key=value pass ahead of it would consume
    # ``api_key: -----BEGIN`` and leave the key body behind
    # (sibling of LOW-03 on 0.10.28). The class covers PGP and
    # OPENSSH blocks, any case, and a truncated block with no END
    # (which redacts to end of text: a cut-off private key has no
    # safe tail to preserve).
    (re.compile(
        r"(?is)-----BEGIN [A-Z0-9 ]*?PRIVATE KEY(?: BLOCK)?-----"
        r".*?(?:-----END [A-Z0-9 ]*?PRIVATE KEY(?: BLOCK)?-----|\Z)"),
     "[REDACTED]"),
    # Credentials embedded in a connection URL have no key name:
    # postgres://user:<secret>@db leaked whole (0.10.29 attack).
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@:]*:[^\s/]*@"),
     r"\1[REDACTED]@"),
    # A Cookie/Set-Cookie header carries every pair on the line, not
    # just the first: "Cookie: a=1; sid2=<secret>" leaked sid2.
    (re.compile(r"(?i)\b(?:set-)?cookie\s*[:=]\s*[^\r\n]+"), "[REDACTED]"),
    # Digest parameters: response= is the credential proof; the
    # generic pass alone redacted only the word "Digest".
    (re.compile(
        r"(?i)\bdigest\s+(?:[a-z][a-z0-9_-]*="
        r"(?:\"(?:\\.|[^\"\\])*\"|[^\s,]+)(?:\s*,\s*)?)+"),
     "[REDACTED]"),
    (re.compile(r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
     "[REDACTED]"),
    # XML element / secret-named tag with attributes: no = or :
    # separator exists for the generic pass to anchor on.
    (re.compile(
        r"(?is)<([a-z0-9_-]*?(?:token|secret|password|passwd|passphrase"
        r"|credentials?|api[-_]?key|private[-_]?key|client[-_]?secret"
        r"|session|cookie|authorization|otp|pin|salt|signature|jwt"
        r"|bearer|private|(?:[a-z0-9]+[-_])?key))>(?:.*?)</\1\s*>"),
     "[REDACTED]"),
    (re.compile(
        r"(?i)<[a-z0-9_-]*?(?:token|secret|password|passwd|passphrase"
        r"|credentials?|api[-_]?key|private[-_]?key|client[-_]?secret"
        r"|session|cookie|authorization|otp|pin|salt|signature|jwt"
        r"|bearer|private|(?:[a-z0-9]+[-_])?key)\s[^>]*>"),
     "[REDACTED]"),
    # A secret value after a colon-family separator is multi-word
    # by nature: "password: correct horse <secret> staple" leaked
    # every word after the first, and the same held for every other
    # secret name ("api_key: <secret> PART2" leaked PART2, LOW-01
    # on 0.10.30), so the value runs to end of line for the whole
    # class, *_key included. A quoted/bracketed value is left to
    # the generic pass below, which matches it whole, so structured
    # text after it survives. Plain "=" keeps single-token values:
    # env-style chains carry the next assignment after a space.
    (re.compile(
        r"(?i)[\[\"']?\b(?:[a-z0-9_-]*?"
        r"(?:token|secret|password|passwd|passphrase|pwd|credentials?"
        r"|api[-_ ]?key|access[-_]?key|secret[-_]?key|private[-_]?key"
        r"|client[-_]?secret|session(?:[-_]?id)?|cookie|authorization"
        r"|auth(?:[-_]?(?:token|key|secret))?"
        r"|verification[-_ ]?code|otp|pin|salt|signature|jwt|bearer"
        r"|passcode|private)"
        r"|(?:[a-z0-9]+[-_ ])?key"
        r"|(?-i:[a-z0-9]+Keys?[0-9]*))s?[0-9]*"
        r"(?:[-_][a-z0-9]+){0,3}[\"'\]]?"
        r"\s*(?:=>|:=|->|[:：])(?!//)\s*"
        r"(?![\"'\[\{(<]|[fFrRbBuU]{1,2}[\"'])"
        # First value char is never whitespace/quote/bracket, so
        # backtracking the separator spaces cannot turn a quoted
        # value (JSON) into an end-of-line match.
        r"[^\s\"'\[\{(<]"
        # ...but stop before a following secret field on the same
        # line ("Authorization: Bearer x and token=y" keeps both
        # redactions separate); that field is matched by this same
        # pass as scanning continues, or by the generic pass.
        r"(?:(?![\s,;]+(?:and\s+)?[a-z0-9_-]*?"
        r"(?:token|secret|password|passwd|passphrase|pwd|credentials?"
        r"|api[-_ ]?key|client[-_]?secret|authorization|cookie"
        r"|session|otp|pin|salt|signature|jwt|bearer|passcode"
        r"|private|key)s?[0-9]*(?:[-_][a-z0-9]+){0,3}"
        r"\s*(?:=>|:=|->|[:=]))[^\r\n])*"),
     "[REDACTED]"),
    # Prose form "the token is <secret>", with no segment suffix:
    # a suffixed name plus "is" ate identifiers in prose
    # ("session-forged is unbacked").
    (re.compile(
        r"(?i)\b[a-z0-9_-]*?(?:token|secret|password|passphrase"
        r"|api[-_ ]?key|client[-_]?secret|authorization|cookie"
        r"|session|credentials?)s?\s+is\s+" + _SCRUB_VALUE),
     "[REDACTED]"),
    # Free-text key=value / key: value for every common secret key
    # name, bare or segmented (token, client_secret, auth-token,
    # apiKey, ...), quoted or not. Segment boundaries keep ordinary
    # words (author, secretary) intact. Audit MEDIUM on 0.10.27:
    # token= and client_secret: leaked an unregistered secret into
    # the handler error, the audit payload and the result.
    (re.compile(
        r"(?i)[\[\"']?\b[a-z0-9_-]*?"
        r"(?:token|secret|password|passwd|passphrase|pwd|credentials?"
        r"|api[-_ ]?key|access[-_]?key|secret[-_]?key|private[-_]?key"
        r"|client[-_]?secret|session(?:[-_]?id)?|cookie|authorization"
        r"|auth(?:[-_]?(?:token|key|secret))?"
        r"|verification[-_ ]?code|otp|pin|salt|signature|jwt|bearer|passcode"
        r"|private)s?[0-9]*"
        r"(?:[-_][a-z0-9]+){0,3}"
        r"[\"'\]]?" + _SCRUB_SEP + _SCRUB_VALUE),
     "[REDACTED]"),
    # The generic *_key suffix (signing_key, encryption-key,
    # "api key", signingKey, bare key=), anchored at a word boundary
    # with a separator or camel hump so "monkey=" survives.
    (re.compile(
        r"(?i)[\[\"']?\b(?:[a-z0-9]+[-_ ])?keys?[0-9]*"
        r"(?:[-_][a-z0-9]+){0,3}[\"'\]]?" + _SCRUB_SEP + _SCRUB_VALUE),
     "[REDACTED]"),
    (re.compile(
        r"(?-i:\b[a-z0-9]+Keys?[0-9]*)" + r"(?i:[\"'\]]?" + _SCRUB_SEP
        + _SCRUB_VALUE + r")"),
     "[REDACTED]"),
    # Bare space separator, only before a long mixed alphanumeric
    # value so prose ("token count is public", "secret ingredient")
    # survives: "token <secret>" leaked.
    (re.compile(
        r"(?i)\b[a-z0-9_-]*?(?:token|secret|password|passphrase"
        r"|api[-_ ]?key|client[-_]?secret|authorization)\s+"
        r"(?=[A-Za-z0-9._~+/=-]*\d)(?=[A-Za-z0-9._~+/=-]*[A-Za-z])"
        r"[A-Za-z0-9._~+/=-]{12,}"),
     "[REDACTED]"),
    # Known provider token prefixes, bare in free text.
    (re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{8,}|sk_(?:live|test)_[A-Za-z0-9]{8,}"
        r"|ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}"
        r"|glpat-[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}"
        r"|AKIA[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{10,}"
        r"|npm_[A-Za-z0-9]{8,}|SG\.[A-Za-z0-9_-]{8,}"
        r"(?:\.[A-Za-z0-9_-]{8,})?|hf_[A-Za-z0-9]{8,}"
        r"|pypi-[A-Za-z0-9_-]{8,}|xai-[A-Za-z0-9]{8,}"
        r"|gsk_[A-Za-z0-9]{8,})\b"),
     "[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
     "[REDACTED]"),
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
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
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
