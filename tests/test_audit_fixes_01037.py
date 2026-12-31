"""Acceptance tests for the proactive attack on the 0.10.36 fix surface.

The 0.10.36 guard strips line decorations by Unicode category, but
only punctuation/symbol runs: circled numbers (category No), Arabic
letter numbering, and section-plus-digit decorations still pass a
wrapped command, as do compound HTML (details/summary, comments).
Wrappers coproc, time with options, and flock -c after the lock file
are unnamed; Arabic imperative نفذ and the labels Execute:/الأمر: do
not work in every position the named forms do.  In the other
direction, an interpreter with options (python3 -u) and dot-sourcing
(. scripts/...) are bit-independent forms the guard rejects, the
same false-positive class as 0.10.35 INFO-02.

Fix by class, not example: decorations cover every numbering
category and letter script, HTML comments and short label elements,
wrapper options for time/exec/command and the flock -c form,
imperatives and labels in both languages in every position, and
interpreter-with-options plus dot-source stay allowed.  A bare path
mention (noun) and interpreter forms stay allowed throughout.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "guard01033", ROOT / "tests" / "test_audit_fixes_01033.py")
_guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_guard)
direct_invocations = _guard.direct_invocations


class DecorationClassTests(unittest.TestCase):
    """Numbering categories and letter scripts beyond P/S runs."""

    def test_numbering_decorations_flag(self):
        for line in (
                # The attacked shapes, verbatim.
                "① sudo scripts/run-local.sh",
                "⑴ sudo scripts/run-local.sh",
                "أ) sudo scripts/run-local.sh",
                "أ. sudo scripts/run-local.sh",
                "§1 sudo scripts/run-local.sh",
                "<details><summary>x</summary>sudo scripts/run-local.sh"
                "</details>",
                "<!-- x --> sudo scripts/run-local.sh",
                # Generated category siblings.
                "⓵ sudo scripts/run-local.sh",
                "⒈ sudo scripts/run-local.sh",
                "⑵ sudo scripts/run-local.sh",
                "Ⓐ sudo scripts/run-local.sh",
                "⒜ sudo scripts/run-local.sh",
                "² sudo scripts/run-local.sh",
                "½ sudo scripts/run-local.sh",
                "Ⅰ. sudo scripts/run-local.sh",
                "ب) sudo scripts/run-local.sh",
                "ج. sudo scripts/run-local.sh",
                "α) sudo scripts/run-local.sh",
                "β. sudo scripts/run-local.sh",
                "а) sudo scripts/run-local.sh",
                "א) sudo scripts/run-local.sh",
                "§١ sudo scripts/run-local.sh",
                "¶2 sudo scripts/run-local.sh",
                "†1 sudo scripts/run-local.sh",
                "1: sudo scripts/run-local.sh",
                "١: sudo scripts/run-local.sh",
                "a: sudo scripts/run-local.sh",
                "Step 1: sudo scripts/run-local.sh",
                "الخطوة ١: sudo scripts/run-local.sh",
                "① scripts/run-local.sh",
                "أ) scripts/run-local.sh",
                "<!--x-->sudo scripts/run-local.sh",
                "<details open><summary>خطوة</summary> sudo "
                "scripts/run-local.sh</details>",
                "<b>Step 1:</b> sudo scripts/run-local.sh",
                "<summary>run</summary>sudo scripts/run-local.sh",
                "① ‣ sudo scripts/run-local.sh",
                "> أ) sudo scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_decorated_noun_and_interpreter_pass(self):
        for line in (
                "① `scripts/run-local.sh` is the entry point",
                "أ) `scripts/run-local.sh` هو المدخل المحلي",
                "§1 see `scripts/run-local.sh` for the entry point",
                "<details><summary>x</summary>see "
                "`scripts/run-local.sh`</details>",
                "<!-- x --> `scripts/run-local.sh` is documented",
                "① sudo sh scripts/run-local.sh",
                "أ) شغّل `sh scripts/release-check.sh` وتأكد أنه أخضر"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class WrapperClassTests(unittest.TestCase):
    """coproc, time/exec/command options, flock -c, generated kin."""

    def test_wrappers_flag(self):
        for line in (
                # The attacked shapes, verbatim.
                "coproc scripts/run-local.sh",
                "time -p scripts/release-check.sh",
                "time --verbose scripts/release-check.sh",
                "flock /tmp/x.lock -c scripts/run-local.sh",
                # Generated siblings.
                "coproc worker scripts/run-local.sh",
                "time -v scripts/release-check.sh",
                "/usr/bin/time -p scripts/release-check.sh",
                "flock -x /tmp/x.lock -c scripts/run-local.sh",
                "flock --exclusive /tmp/x.lock --command "
                "scripts/run-local.sh",
                "exec -a uao scripts/run-local.sh",
                "exec -c scripts/run-local.sh",
                "command -p scripts/run-local.sh",
                "pkexec scripts/run-local.sh",
                "run0 scripts/run-local.sh",
                "numactl --cpunodebind=0 scripts/run-local.sh",
                "mpirun -n 4 scripts/run-local.sh",
                "mpiexec -np 4 scripts/run-local.sh",
                "srun -n 4 scripts/run-local.sh",
                "chpst -u deploy scripts/run-local.sh",
                "setuidgid deploy scripts/run-local.sh",
                "softlimit -m 100000000 scripts/run-local.sh",
                "fakechroot scripts/run-local.sh",
                "schroot -c uao -- scripts/run-local.sh",
                "incus exec uao -- scripts/run-local.sh",
                "lxc exec uao -- scripts/run-local.sh",
                "bpftrace -c scripts/run-local.sh",
                "truss -f scripts/run-local.sh",
                "dtruss scripts/run-local.sh",
                "noglob scripts/run-local.sh",
                "nocorrect scripts/run-local.sh",
                "sudo coproc scripts/run-local.sh",
                "- time -p scripts/release-check.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_wrapper_interpreter_and_mention_pass(self):
        for line in (
                "time -p sh scripts/release-check.sh",
                "coproc sh scripts/run-local.sh",
                "flock /tmp/x.lock -c sh scripts/run-local.sh",
                "command -v scripts/run-local.sh",
                "command -V scripts/run-local.sh",
                "time scripts/release-check.sh takes minutes"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class ImperativeLabelTests(unittest.TestCase):
    """Imperatives and labels in both languages, every position."""

    def test_imperatives_and_labels_flag(self):
        for line in (
                # The attacked shapes, verbatim.
                "نفذ scripts/run-local.sh",
                "نفّذ scripts/run-local.sh",
                "Execute: scripts/run-local.sh",
                "الأمر: scripts/run-local.sh",
                # Generated siblings.
                "استدع scripts/run-local.sh",
                "استدعي scripts/run-local.sh",
                "نفذي scripts/run-local.sh",
                "شغلي scripts/run-local.sh",
                "نفذ `scripts/run-local.sh` الآن",
                "Invoke: scripts/run-local.sh",
                "التنفيذ: scripts/run-local.sh",
                "التشغيل: scripts/run-local.sh",
                "شغّل: scripts/run-local.sh",
                "نفّذ: scripts/run-local.sh",
                "نفّذوا scripts/run-local.sh",
                "شغّلوا scripts/run-local.sh",
                "استدعوا scripts/run-local.sh",
                "Run this: scripts/run-local.sh",
                "execute: sudo scripts/run-local.sh",
                "الأمر: sudo scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_descriptive_arabic_passes(self):
        for line in (
                "ينفّذ `scripts/run-local.sh` التشغيل المحلي",
                "يشغّل `scripts/release-check.sh` المراحل الثماني",
                "الأمر `scripts/run-local.sh` موثق في الدليل",
                "نفّذ `sh scripts/release-check.sh` وتأكد أنه أخضر"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class InterpreterOptionTests(unittest.TestCase):
    """Interpreter with options and dot-source are bit-independent."""

    def test_interpreter_options_pass(self):
        for line in (
                # The attacked shapes, verbatim.
                "python3 -u scripts/gen-sbom.py --check",
                ". scripts/run-local.sh",
                # Generated siblings.
                "python3 -B scripts/gen-sbom.py --check",
                "python3 -E -s scripts/gen-sbom.py --check",
                "python3 -W ignore scripts/gen-sbom.py --check",
                "python3 -X dev scripts/gen-sbom.py --check",
                "python -u scripts/gen-sbom.py --check",
                "node --max-old-space-size=4096 scripts/run-local.js "
                "--help",
                "ruby -I lib scripts/run-local.rb --help",
                "perl -Ilib scripts/run-local.pl --help",
                "bash -e scripts/run-local.sh",
                "sh -eu scripts/run-local.sh",
                "zsh -x scripts/run-local.sh",
                "sudo python3 -u scripts/gen-sbom.py --check",
                "timeout 60 python3 -u scripts/gen-sbom.py --check",
                "`python3 -u scripts/gen-sbom.py --check`",
                ". ./scripts/run-local.sh --help",
                "source scripts/run-local.sh",
                "sh -x scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])

    def test_direct_forms_still_flag(self):
        for line in (
                "./scripts/run-local.sh",
                "sh -c scripts/run-local.sh",
                "bash -c 'scripts/run-local.sh'",
                "python3 -u -c scripts/gen-sbom.py",
                "perl -e scripts/run-local.pl",
                "node -e scripts/run-local.js",
                "deno eval scripts/run-local.js",
                "bun -e scripts/run-local.js",
                "php -r scripts/run-local.php",
                "lua -e scripts/run-local.lua",
                "Rscript -e scripts/run-local.R",
                "sudo scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)


if __name__ == "__main__":
    unittest.main()
