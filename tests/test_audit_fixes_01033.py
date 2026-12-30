"""Acceptance tests for the exec-bit sibling doors (0.10.32 audit LOW-01
plus the proactive attack on the 0.10.32 fix surface).

The 0.10.32 guard only scanned README and the Arabic user guide, and
treated a bare backticked script path mid-line as a noun mention, so
the exact shape that broke 0.10.31 passed it, and current instructions
inside the scripts themselves (usage comments, printed usage, error
messages) still invoked scripts directly with no interpreter, which
fails literally on a fresh clone (all scripts are 100644 in git).

The widened guard scans the whole current tree.  The only exclusions
are explicitly dated historical records, whose rewriting would falsify
the record: docs/HARDENING_DIRECTIVE*.md, docs/evidence/**, and the
dated CHANGELOG log.  A bare path mention (noun) stays allowed; a path
in command position does not: line start (after comment/bullet/label/
env-assignment stripping), a backticked span with arguments, a bare
backticked path on a line carrying an imperative verb, and
``run scripts/...`` in prose or error strings (including string
literals split across lines).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Dated historical records: excluded explicitly, by name.
HISTORICAL = re.compile(
    r"^(?:docs/HARDENING_DIRECTIVE(?:_\d+)?\.md|docs/evidence/.*|"
    r"CHANGELOG\.md)$")
# The guard tests themselves carry the forbidden phrases as literals.
SELF = {"tests/test_audit_fixes_01032.py",
        "tests/test_audit_fixes_01033.py"}

SCRIPT = r"(?:\./)?scripts/[\w.-]+\.(?:sh|py)\b"
# Standalone imperative tokens only: descriptive يشغّل/ينفّذ (third
# person, "it runs") is a noun mention, not an instruction.
IMPERATIVE = re.compile(
    r"(?<![\u0621-\u064A])(?:شغّل|شغل|استدعِ|نفّذ)(?![\u0621-\u064A])"
    r"|\b(?:run|execute|invoke)\b", re.IGNORECASE)
# Adjacent string-literal joins: "run " <newline> "scripts/x.py --write"
STRING_JOIN = re.compile(r"""(["'])\s*\n\s*\1""")


def _join_split_strings(text):
    return STRING_JOIN.sub("", text)


def _command_position(line):
    """Strip decorations that can precede a command on a line."""
    s = line.strip()
    s = re.sub(r"^(?:#+\s*|[-*>]\s+|\d+[.)]\s+)+", "", s)
    s = re.sub(r"""^echo\s+["']""", "", s)
    s = re.sub(r"^(?:usage|command|run|kill|budget|and run)\s*:\s*",
               "", s, flags=re.IGNORECASE)
    s = re.sub(r"^(?:\w+=\S+\s+)+", "", s)  # env assignments
    return s.strip("`\"' ")


def direct_invocations(text):
    """Lines in *text* invoking a script with no interpreter."""
    hits = []
    for lineno, raw in enumerate(
            _join_split_strings(text).splitlines(), 1):
        line = raw.strip()
        # Backticked spans: with arguments it is a command; bare path
        # on an imperative line is the 0.10.31 shape.
        for span in re.findall(r"`([^`]+)`", line):
            stripped = span.strip()
            m = re.match(rf"(?:\w+=\S+\s+)*({SCRIPT})", stripped)
            if not m:
                continue
            rest = stripped[m.end():].strip()
            if rest or IMPERATIVE.search(line):
                hits.append((lineno, raw.strip()))
        # Command position at line start (comments, usage, docstrings).
        # A bare backticked path opening a line is a noun mention
        # (sentence continuation); the backtick rule above decides it
        # by arguments/imperative.
        pos = _command_position(line)
        bare_backtick = re.match(rf"`{SCRIPT}`(?P<rest>\s+\S.*)?$", line)
        prose_continuation = bare_backtick and not re.match(
            r"\s+(?:--|\[|\d)", bare_backtick.group("rest") or "")
        if re.match(rf"{SCRIPT}", pos) and not prose_continuation:
            hits.append((lineno, raw.strip()))
        # Imperative prose / error strings: "run scripts/x.py --write"
        # (but not "run via scripts/..." noun, nor after an interpreter).
        for m in re.finditer(rf"\b(?:run|execute|invoke)\s+({SCRIPT})",
                             line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(rf"(?<![\u0621-\u064A])(?:شغّل|شغل)\s+`?{SCRIPT}",
                     line):
            hits.append((lineno, raw.strip()))
    # De-duplicate, keep order.
    seen, out = set(), []
    for hit in hits:
        if hit not in seen:
            seen.add(hit)
            out.append(hit)
    return out


def current_tree_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if HISTORICAL.match(rel) or rel in SELF:
            continue
        yield rel, path


class GuardShapeTests(unittest.TestCase):
    """The scanner itself: shapes that must flag and must not."""

    def test_old_step_one_shape_flags(self):
        line = ("1. ثبّت Python 3.11+ … شغّل `scripts/release-check.sh` "
                "وتأكد أنه أخضر")
        self.assertTrue(direct_invocations(line))

    def test_interpreter_shapes_pass(self):
        for line in (
                "1. شغّل `sh scripts/release-check.sh` وتأكد أنه أخضر",
                "`python3 scripts/gen-sbom.py --write`",
                "UAO_STATE=<state.db> sh scripts/run-local.sh",
                "# Usage: sh scripts/red-proof.sh [7|6|5]",
                'print("run python3 scripts/gen-sbom.py --write")'):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])

    def test_sibling_shapes_flag(self):
        for line in (
                "# and run: UAO_API_IDENTITIES_FILE=~/.uao/identities.json"
                " scripts/run-local.sh",
                "# Usage: scripts/red-proof.sh [7|6|5]",
                "#   scripts/red-proof.sh --classify OUTPUT_FILE STATUS",
                'echo "usage: scripts/red-proof.sh [7|6|5]" >&2',
                'echo "command: scripts/red-proof.sh $ARG"',
                '"run scripts/gen-sbom.py --write"',
                '["STATUS.md has no generated block; run "\n'
                ' "scripts/gen-status.py --write"]',
                "- kill: scripts/scale-kill-check.py at full size;",
                "scripts/red-proof.sh 2620021 reproduces the red run",
                "`UAO_STATE=<state.db> scripts/run-local.sh`",
                "`scripts/release-check.sh --help`"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_noun_mentions_pass(self):
        for line in (
                "بوابة طفرات (`scripts/mutation-gate.py`) تحرس فحوصًا",
                "يرفض `scripts/check-status-truth.py` أي عبارة ممنوعة",
                "وفحص واحد `scripts/release-check.sh`.",
                "Full stages run via scripts/concurrency-probe.py; these",
                "algorithm in scripts/check-status-truth.py verifies it",
                '["sh", "scripts/red-proof.sh", "2620021"]',
                '[sys.executable, "scripts/gen-sbom.py", "--check"]'):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class WholeTreeGuardTests(unittest.TestCase):
    def test_no_direct_script_invocation_in_current_tree(self):
        offenders = []
        for rel, path in current_tree_files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in direct_invocations(text):
                offenders.append(f"{rel}:{lineno}: {line[:160]}")
        self.assertEqual(offenders, [])

    def test_no_executable_claim_in_current_tree(self):
        claims = ["كلها قابلة " + "للتنفيذ",
                  "scripts/ قابلة " + "للتنفيذ",
                  "وسكربتات قابلة " + "للتنفيذ",
                  "scripts are " + "executable",
                  "executable " + "scripts/"]
        offenders = []
        for rel, path in current_tree_files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            for claim in claims:
                if claim in text:
                    offenders.append(f"{rel}: {claim!r}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
