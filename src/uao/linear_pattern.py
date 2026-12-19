"""Linear-time pattern matcher for JSON Schema ``pattern`` (Q8/R13).

Python ``re`` backtracks and has no timeout, so a schema pattern such
as ``^((a+)?)+$`` is a denial-of-service against whoever validates
untrusted input.  This module replaces ``re`` for schema patterns
with a Thompson NFA simulation: matching is O(len(text) x states),
with no backtracking, ever.

Only a deliberately safe subset is supported; anything outside it is
refused fail-closed at schema-check time (``check_schema_document``)
with "unsupported pattern in linear matcher", never silently
approximated:

- literal characters and escaped punctuation, ``.`` (any but newline)
- character classes ``[...]`` / ``[^...]`` with ranges and the
  escapes ``\\d \\w \\s \\D \\W \\S`` (also outside classes)
- anchors ``^`` and ``$`` (``$`` also matches before a final newline,
  like ``re``)
- alternation ``|`` and groups ``(...)`` / ``(?:...)``
- simple quantifiers ``* + ? {m} {m,} {m,n}`` (lazy suffix accepted;
  it does not change whether a match exists) on a single atom
- a quantifier on a *group* only when the group body cannot match
  the empty string, contains a literal separator character, contains
  no nested quantified group, is not a single quantified atom, and
  (for alternation bodies) has branches with disjoint first
  characters.  This accepts the contract patterns such as
  ``([a-z0-9-]+\\.)*`` and ``(-[0-9A-Za-z.-]+)?`` while refusing
  ``((a+)?)+``, ``(a|a?){1,25}``, ``(a{1,10}){1,10}``, ``(a+)+``
  and ``(a|aa)+``.

Refused outright: backreferences, lookarounds and every other
``(?...)`` construct, word-boundary assertions, possessive
quantifiers, POSIX classes, and quantifier bounds above 1000 or
expansions above the state cap.  Standard library only; this module
does not import ``re``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Callable

MAX_PATTERN_LENGTH = 512
MAX_QUANTIFIER_BOUND = 1000
MAX_STATES = 20000


class PatternError(ValueError):
    """Pattern outside the supported linear subset (fail closed)."""


Predicate = Callable[[str], bool]


def _is_digit(ch: str) -> bool:
    return ch.isdecimal()


def _is_word(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def _is_space(ch: str) -> bool:
    return ch.isspace()


_ESCAPE_CLASSES: dict[str, Predicate] = {
    "d": _is_digit,
    "w": _is_word,
    "s": _is_space,
    "D": lambda ch: not _is_digit(ch),
    "W": lambda ch: not _is_word(ch),
    "S": lambda ch: not _is_space(ch),
}
_ESCAPE_CHARS = {
    "n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v", "a": "\a",
    "0": "\0",
}


@dataclass
class _Node:
    kind: str  # empty|atom|anchor|concat|alt|group|repeat
    pred: Predicate | None = None
    literal: str | None = None  # set when atom matches exactly this char
    anchor: str = ""  # ^ or $
    children: list["_Node"] = field(default_factory=list)
    lo: int = 0
    hi: int | None = None  # None = unbounded


def _atom(pred: Predicate, literal: str | None = None) -> _Node:
    return _Node("atom", pred=pred, literal=literal)


def _literal_atom(ch: str) -> _Node:
    return _atom(lambda c, _ch=ch: c == _ch, literal=ch)


class _Parser:
    def __init__(self, pattern: str) -> None:
        self.pattern = pattern
        self.pos = 0

    def _peek(self) -> str:
        return self.pattern[self.pos] if self.pos < len(self.pattern) else ""

    def _next(self) -> str:
        ch = self._peek()
        self.pos += 1
        return ch

    def _fail(self, message: str) -> PatternError:
        return PatternError(
            f"unsupported pattern in linear matcher at {self.pos}: {message}")

    def parse(self) -> _Node:
        node = self._alternation()
        if self.pos != len(self.pattern):
            raise self._fail(f"unexpected {self._peek()!r}")
        return node

    def _alternation(self) -> _Node:
        branches = [self._concat()]
        while self._peek() == "|":
            self.pos += 1
            branches.append(self._concat())
        if len(branches) == 1:
            return branches[0]
        return _Node("alt", children=branches)

    def _concat(self) -> _Node:
        items: list[_Node] = []
        while self.pos < len(self.pattern) and self._peek() not in "|)":
            items.append(self._quantified())
        if not items:
            return _Node("empty")
        if len(items) == 1:
            return items[0]
        return _Node("concat", children=items)

    def _quantified(self) -> _Node:
        atom = self._atom()
        ch = self._peek()
        if not ch or ch not in "*+?{":
            return atom
        if atom.kind == "anchor":
            raise self._fail("quantifier on an anchor is not supported")
        if ch == "*":
            lo, hi = 0, None
            self.pos += 1
        elif ch == "+":
            lo, hi = 1, None
            self.pos += 1
        elif ch == "?":
            lo, hi = 0, 1
            self.pos += 1
        else:
            lo, hi = self._brace_quantifier()
        if lo > MAX_QUANTIFIER_BOUND or (
                hi is not None and hi > MAX_QUANTIFIER_BOUND):
            raise self._fail("quantifier bound above 1000")
        if hi is not None and hi < lo:
            raise self._fail("quantifier range is inverted")
        # Lazy suffix: existence of a match is unchanged.
        if self._peek() == "?":
            self.pos += 1
        elif self._peek() == "+":
            raise self._fail("possessive quantifiers are not supported")
        if self._peek() and self._peek() in "*+{":
            raise self._fail("double quantifier is not supported")
        node = _Node("repeat", children=[atom], lo=lo, hi=hi)
        if atom.kind == "group":
            _check_quantified_group(atom)
        return node

    def _brace_quantifier(self) -> tuple[int, int | None]:
        start = self.pos
        self.pos += 1  # {
        digits = ""
        while self._peek().isdigit():
            digits += self._next()
        if not digits:
            raise self._fail("'{' does not start a quantifier; escape it")
        lo = int(digits)
        if self._peek() == "}":
            self.pos += 1
            return lo, lo
        if self._peek() != ",":
            self.pos = start
            raise self._fail("malformed {m,n} quantifier")
        self.pos += 1
        digits = ""
        while self._peek().isdigit():
            digits += self._next()
        if self._peek() != "}":
            raise self._fail("malformed {m,n} quantifier")
        self.pos += 1
        return lo, (int(digits) if digits else None)

    def _atom(self) -> _Node:
        ch = self._next()
        if ch == "(":
            if self.pattern.startswith("?:", self.pos):
                self.pos += 2
            elif self._peek() == "?":
                raise self._fail(
                    "lookarounds/named groups/flags are not supported")
            inner = self._alternation()
            if self._next() != ")":
                raise self._fail("unclosed group")
            return _Node("group", children=[inner])
        if ch == "[":
            return self._class()
        if ch == ".":
            return _atom(lambda c: c != "\n")
        if ch and ch in "^$":
            return _Node("anchor", anchor=ch)
        if ch == "\\":
            return self._escape()
        if ch and ch in "*+?":
            raise self._fail(f"quantifier {ch!r} has nothing to repeat")
        if ch == "":
            raise self._fail("unexpected end of pattern")
        return _literal_atom(ch)

    def _escape(self) -> _Node:
        ch = self._next()
        if not ch:
            raise self._fail("trailing backslash")
        if ch in _ESCAPE_CLASSES:
            return _atom(_ESCAPE_CLASSES[ch])
        if ch in _ESCAPE_CHARS:
            return _literal_atom(_ESCAPE_CHARS[ch])
        if ch == "x":
            return _literal_atom(self._hex(2))
        if ch == "u":
            return _literal_atom(self._hex(4))
        if ch.isalnum():
            # Backreferences (\1), \b, \A, \Z, \p, ... : outside subset.
            raise self._fail(f"escape \\{ch} is not supported")
        return _literal_atom(ch)

    def _hex(self, count: int) -> str:
        text = self.pattern[self.pos:self.pos + count]
        if len(text) != count or any(
                c not in "0123456789abcdefABCDEF" for c in text):
            raise self._fail("malformed hex escape")
        self.pos += count
        return chr(int(text, 16))

    def _class(self) -> _Node:
        negated = False
        if self._peek() == "^":
            negated = True
            self.pos += 1
        ranges: list[tuple[str, str]] = []
        preds: list[Predicate] = []
        first = True
        while True:
            ch = self._peek()
            if not ch:
                raise self._fail("unclosed character class")
            if ch == "]" and not first:
                self.pos += 1
                break
            if self.pattern.startswith("[:", self.pos):
                raise self._fail("POSIX classes are not supported")
            first = False
            lo_char, lo_pred = self._class_item()
            if lo_pred is not None:
                preds.append(lo_pred)
                continue
            assert lo_char is not None
            if self._peek() == "-" and self.pattern[
                    self.pos + 1:self.pos + 2] not in ("", "]"):
                self.pos += 1
                hi_char, hi_pred = self._class_item()
                if hi_pred is not None or hi_char is None:
                    raise self._fail("class range endpoint must be a character")
                if ord(hi_char) < ord(lo_char):
                    raise self._fail("class range is inverted")
                ranges.append((lo_char, hi_char))
            else:
                ranges.append((lo_char, lo_char))
        if not ranges and not preds:
            raise self._fail("empty character class")

        def matches(c: str, _ranges=tuple(ranges), _preds=tuple(preds),
                    _negated=negated) -> bool:
            hit = any(lo <= c <= hi for lo, hi in _ranges) or any(
                p(c) for p in _preds)
            return (not hit) if _negated else hit

        return _atom(matches)

    def _class_item(self) -> tuple[str | None, Predicate | None]:
        ch = self._next()
        if ch != "\\":
            return ch, None
        esc = self._next()
        if not esc:
            raise self._fail("trailing backslash in character class")
        if esc in _ESCAPE_CLASSES:
            return None, _ESCAPE_CLASSES[esc]
        if esc in _ESCAPE_CHARS:
            return _ESCAPE_CHARS[esc], None
        if esc == "x":
            return self._hex(2), None
        if esc == "u":
            return self._hex(4), None
        if esc.isalnum():
            raise self._fail(f"escape \\{esc} is not supported")
        return esc, None


def _nullable(node: _Node) -> bool:
    if node.kind == "empty":
        return True
    if node.kind == "anchor":
        return True
    if node.kind == "atom":
        return False
    if node.kind == "group":
        return _nullable(node.children[0])
    if node.kind == "concat":
        return all(_nullable(child) for child in node.children)
    if node.kind == "alt":
        return any(_nullable(child) for child in node.children)
    if node.kind == "repeat":
        return node.lo == 0 or _nullable(node.children[0])
    return False


def _contains(node: _Node, predicate: Callable[[_Node], bool]) -> bool:
    if predicate(node):
        return True
    return any(_contains(child, predicate) for child in node.children)


def _first_predicates(node: _Node) -> list[Predicate]:
    """Predicates that can match the first consumed character."""
    if node.kind == "atom":
        return [node.pred] if node.pred else []
    if node.kind in ("empty", "anchor"):
        return []
    if node.kind == "group":
        return _first_predicates(node.children[0])
    if node.kind == "alt":
        out: list[Predicate] = []
        for child in node.children:
            out.extend(_first_predicates(child))
        return out
    if node.kind == "repeat":
        return _first_predicates(node.children[0])
    if node.kind == "concat":
        out = []
        for child in node.children:
            out.extend(_first_predicates(child))
            if not _nullable(child):
                break
        return out
    return []


def _predicates_overlap(a: Predicate, b: Predicate) -> bool:
    # Probe a representative alphabet: ASCII printable + whitespace +
    # a few unicode letters/digits.  Contract classes are ASCII; a
    # missed exotic overlap only widens the accepted subset, and the
    # NFA stays linear regardless -- this check is about refusing
    # ambiguous alternation under a quantifier, not about safety of
    # the simulation itself.
    probes = [chr(i) for i in range(0x20, 0x7F)]
    probes += ["\t", "\n", "\r", "é", "ß", "٣", "Ж", "中", "_"]
    return any(a(c) and b(c) for c in probes)


def _check_quantified_group(group: _Node) -> None:
    body = group.children[0]
    if _nullable(body):
        raise PatternError(
            "unsupported pattern in linear matcher: quantified group "
            "can match the empty string (nested quantification)")
    if _contains(body, lambda n: n.kind == "repeat"
                 and n.children[0].kind == "group"):
        raise PatternError(
            "unsupported pattern in linear matcher: nested quantified "
            "group")
    if _contains(body, lambda n: n.kind == "anchor"):
        raise PatternError(
            "unsupported pattern in linear matcher: anchor inside a "
            "quantified group")
    single = body
    while single.kind == "group":
        single = single.children[0]
    if single.kind == "repeat":
        raise PatternError(
            "unsupported pattern in linear matcher: quantifier over a "
            "single quantified atom")
    if not _contains(body, lambda n: n.kind == "atom"
                     and n.literal is not None):
        raise PatternError(
            "unsupported pattern in linear matcher: quantified group "
            "without a literal separator")
    if body.kind == "alt":
        branch_firsts = [_first_predicates(branch)
                         for branch in body.children]
        for i, left in enumerate(branch_firsts):
            for right in branch_firsts[i + 1:]:
                if any(_predicates_overlap(a, b)
                       for a in left for b in right):
                    raise PatternError(
                        "unsupported pattern in linear matcher: "
                        "overlapping alternation branches under a "
                        "quantifier")


@dataclass
class _State:
    pred: Predicate | None = None
    anchor: str = ""
    outs: list[int] = field(default_factory=list)


class _Compiler:
    def __init__(self) -> None:
        self.states: list[_State] = []

    def _new(self, pred: Predicate | None = None, anchor: str = "") -> int:
        if len(self.states) >= MAX_STATES:
            raise PatternError(
                "unsupported pattern in linear matcher: expansion "
                "exceeds the state cap")
        self.states.append(_State(pred=pred, anchor=anchor))
        return len(self.states) - 1

    def compile(self, node: _Node) -> tuple[int, int]:
        """Return (start, accept) state ids for the fragment."""
        if node.kind == "empty":
            start = self._new()
            accept = self._new()
            self.states[start].outs.append(accept)
            return start, accept
        if node.kind == "atom":
            start = self._new(pred=node.pred)
            accept = self._new()
            self.states[start].outs.append(accept)
            return start, accept
        if node.kind == "anchor":
            start = self._new(anchor=node.anchor)
            accept = self._new()
            self.states[start].outs.append(accept)
            return start, accept
        if node.kind == "group":
            return self.compile(node.children[0])
        if node.kind == "concat":
            start, accept = self.compile(node.children[0])
            for child in node.children[1:]:
                child_start, child_accept = self.compile(child)
                self.states[accept].outs.append(child_start)
                accept = child_accept
            return start, accept
        if node.kind == "alt":
            start = self._new()
            accept = self._new()
            for child in node.children:
                child_start, child_accept = self.compile(child)
                self.states[start].outs.append(child_start)
                self.states[child_accept].outs.append(accept)
            return start, accept
        if node.kind == "repeat":
            return self._repeat(node)
        raise PatternError(f"unknown pattern node {node.kind!r}")

    def _repeat(self, node: _Node) -> tuple[int, int]:
        child = node.children[0]
        start = self._new()
        accept = self._new()
        current = start
        for _ in range(node.lo):
            child_start, child_accept = self.compile(child)
            self.states[current].outs.append(child_start)
            current = child_accept
        if node.hi is None:
            if node.lo == 0:
                # Star: skip, or loop.
                child_start, child_accept = self.compile(child)
                self.states[current].outs.extend([child_start, accept])
                self.states[child_accept].outs.extend([child_start, accept])
            else:
                # One-or-more tail after the required copies: loop
                # back through one more copy, or finish.
                child_start, child_accept = self.compile(child)
                self.states[current].outs.extend([child_start, accept])
                self.states[child_accept].outs.extend([child_start, accept])
            return start, accept
        for _ in range(node.hi - node.lo):
            child_start, child_accept = self.compile(child)
            self.states[current].outs.extend([child_start, accept])
            current = child_accept
        self.states[current].outs.append(accept)
        return start, accept


class LinearPattern:
    """Compiled Thompson NFA; ``search`` is linear in the text length."""

    def __init__(self, pattern: str) -> None:
        if not isinstance(pattern, str) or len(pattern) > MAX_PATTERN_LENGTH:
            raise PatternError(
                "unsupported pattern in linear matcher: pattern must be "
                f"a string of at most {MAX_PATTERN_LENGTH} characters")
        self.pattern = pattern
        tree = _Parser(pattern).parse()
        compiler = _Compiler()
        self._start, self._accept = compiler.compile(tree)
        self._states = compiler.states

    @property
    def state_count(self) -> int:
        return len(self._states)

    def _closure(self, seeds: set[int], text: str, pos: int) -> set[int]:
        """Epsilon closure honouring ^/$ assertions at ``pos``."""
        result: set[int] = set()
        stack = list(seeds)
        while stack:
            state_id = stack.pop()
            if state_id in result:
                continue
            state = self._states[state_id]
            if state.pred is not None:
                result.add(state_id)
                continue
            if state.anchor == "^" and pos != 0:
                continue
            if state.anchor == "$" and not (
                    pos == len(text)
                    or (pos == len(text) - 1 and text.endswith("\n"))):
                continue
            result.add(state_id)
            stack.extend(state.outs)
        return result

    def search(self, text: str) -> bool:
        if not isinstance(text, str):
            raise PatternError("pattern input must be a string")
        current: set[int] = set()
        for pos in range(len(text) + 1):
            # Unanchored search: a new match may start at every pos.
            current = self._closure(current | {self._start}, text, pos)
            if self._accept in current:
                return True
            if pos == len(text):
                break
            ch = text[pos]
            nxt: set[int] = set()
            for state_id in current:
                state = self._states[state_id]
                if state.pred is not None and state.pred(ch):
                    nxt.update(state.outs)
            current = nxt
        return False


@lru_cache(maxsize=512)
def compile_linear_pattern(pattern: str) -> LinearPattern:
    return LinearPattern(pattern)


def linear_search(pattern: Any, text: str) -> bool:
    """True when ``text`` matches schema ``pattern`` (search semantics).

    Raises PatternError for patterns outside the safe subset; callers
    in schema validation turn that into a fail-closed issue.
    """
    if not isinstance(pattern, str):
        raise PatternError("pattern must be a string")
    return compile_linear_pattern(pattern).search(text)


def pattern_is_supported(pattern: Any) -> bool:
    if not isinstance(pattern, str):
        return False
    try:
        compile_linear_pattern(pattern)
    except PatternError:
        return False
    return True
