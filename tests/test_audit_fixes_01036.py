"""Acceptance tests for the 0.10.35 audit LOW-01 and INFO-01..07.

LOW-01: line-position decorations were a closed symbol list, so
typographic bullets, HTML list tags, and parenthesised numbering
passed a wrapped command.  Decorations are now stripped by category
(Unicode punctuation/symbol runs, HTML tags/entities, bracketed and
lettered labels), not by enumerating symbols.

INFO-01: ``timeout -s KILL 30 scripts/...`` passed because the
timeout option pattern only allowed numeric option values.  Wrapper
options with values are the class, for every wrapper.

INFO-02: ``open``/``make``/bare terminal names as wrappers rejected
descriptive prose.  Only forms that actually execute the script
flag: ``open -a Terminal``, terminal ``-e``/``--`` forms, and
positional-command terminals (kitty/foot).  Task runners naming a
recipe/target (make/just/task/fab/cap) do not execute a script path.

INFO-03: the package-runner ``run`` exception (uv/deno/poetry/...)
applied only without arguments; with ``--check`` the bare-argument
rule flagged it.  The exception is consistent with arguments.

INFO-04: ``release_digest`` differed between two runs on the same
tree because stage timings are inside the digest.  Volatile
measurement fields are canonicalised out of the digest; every
verdict/count/fingerprint field stays inside it.

INFO-05/06/07 (security ceiling, exec bit, runtime scope) cannot be
closed from inside the tree and stay declared in the documents.
"""
import copy
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "guard01033", ROOT / "tests" / "test_audit_fixes_01033.py")
_guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_guard)
direct_invocations = _guard.direct_invocations


class DecorationCategoryTests(unittest.TestCase):
    """LOW-01: decorations by category, not a closed symbol list."""

    def test_typographic_bullets_flag(self):
        for line in (
                # The audited shapes, verbatim.
                "‣ sudo scripts/run-local.sh",
                "⁃ sudo scripts/run-local.sh",
                "◦ sudo scripts/run-local.sh",
                "▪ sudo scripts/run-local.sh",
                "· sudo scripts/run-local.sh",
                "→ sudo scripts/run-local.sh",
                "<li>sudo scripts/run-local.sh</li>",
                "<code>sudo scripts/run-local.sh</code>",
                "(١) sudo scripts/run-local.sh",
                # Generated category siblings.
                "▸ sudo scripts/run-local.sh",
                "▹ sudo scripts/run-local.sh",
                "◆ sudo scripts/run-local.sh",
                "◇ sudo scripts/run-local.sh",
                "■ sudo scripts/run-local.sh",
                "□ sudo scripts/run-local.sh",
                "● sudo scripts/run-local.sh",
                "○ sudo scripts/run-local.sh",
                "★ sudo scripts/run-local.sh",
                "☆ sudo scripts/run-local.sh",
                "✓ sudo scripts/run-local.sh",
                "✔ sudo scripts/run-local.sh",
                "➜ sudo scripts/run-local.sh",
                "❯ sudo scripts/run-local.sh",
                "» sudo scripts/run-local.sh",
                "› sudo scripts/run-local.sh",
                "⟶ sudo scripts/run-local.sh",
                "⇒ sudo scripts/run-local.sh",
                "∴ sudo scripts/run-local.sh",
                "§ sudo scripts/run-local.sh",
                "¶ sudo scripts/run-local.sh",
                "† sudo scripts/run-local.sh",
                "‡ sudo scripts/run-local.sh",
                "※ sudo scripts/run-local.sh",
                "‼ sudo scripts/run-local.sh",
                "⁂ sudo scripts/run-local.sh",
                "◉ sudo scripts/run-local.sh",
                "◎ sudo scripts/run-local.sh",
                "⬢ sudo scripts/run-local.sh",
                "⬣ sudo scripts/run-local.sh",
                "⮕ sudo scripts/run-local.sh",
                "•‣ sudo scripts/run-local.sh",
                "‣ - sudo scripts/run-local.sh",
                "> ‣ sudo scripts/run-local.sh",
                "<li>‣ sudo scripts/run-local.sh</li>",
                "<ul><li>sudo scripts/run-local.sh</li></ul>",
                "<p>sudo scripts/run-local.sh</p>",
                "<td>sudo scripts/run-local.sh</td>",
                "<span class=\"cmd\">sudo scripts/run-local.sh</span>",
                "&bull; sudo scripts/run-local.sh",
                "&#8226; sudo scripts/run-local.sh",
                "&#x2023; sudo scripts/run-local.sh",
                "(1) sudo scripts/run-local.sh",
                "[1] sudo scripts/run-local.sh",
                "{1} sudo scripts/run-local.sh",
                "(١٢) sudo scripts/run-local.sh",
                "[٢] sudo scripts/run-local.sh",
                "a) sudo scripts/run-local.sh",
                "b. sudo scripts/run-local.sh",
                "iv. sudo scripts/run-local.sh",
                "IV) sudo scripts/run-local.sh",
                "١- sudo scripts/run-local.sh",
                "1- sudo scripts/run-local.sh",
                "١٢. sudo scripts/run-local.sh",
                "۱۲. sudo scripts/run-local.sh",
                "१. sudo scripts/run-local.sh",
                "‣ scripts/run-local.sh",
                "‣ timeout -s KILL 30 scripts/release-check.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_decorated_noun_and_interpreter_pass(self):
        for line in (
                "‣ `scripts/run-local.sh` is the local entry point",
                "‣ التشغيل المحلي عبر `scripts/run-local.sh` يحتاج هويات",
                "<li>see `scripts/run-local.sh` for the entry point</li>",
                "(١) شغّل `sh scripts/release-check.sh` وتأكد أنه أخضر",
                "▸ sudo sh scripts/run-local.sh",
                "→ timeout 60 sh scripts/release-check.sh",
                "· time scripts/release-check.sh takes minutes",
                "[1] `scripts/run-local.sh` | local entry |"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class WrapperOptionValueTests(unittest.TestCase):
    """INFO-01: wrapper options carrying values, every wrapper."""

    def test_option_values_flag(self):
        for line in (
                # The audited shape, verbatim.
                "timeout -s KILL 30 scripts/release-check.sh",
                "timeout --signal KILL 30 scripts/release-check.sh",
                "timeout --signal=KILL 30 scripts/release-check.sh",
                "timeout -sKILL 30 scripts/release-check.sh",
                "timeout -k 5 60 scripts/run-local.sh",
                "timeout --kill-after 5 60 scripts/run-local.sh",
                "timeout --kill-after=5s 60 scripts/run-local.sh",
                "timeout --foreground 60 scripts/run-local.sh",
                "timeout -v 60 scripts/run-local.sh",
                "timeout -s TERM -k 5 60 scripts/run-local.sh",
                "timeout -s KILL -- 30 scripts/release-check.sh",
                "timeout --preserve-status -s KILL 30 "
                "scripts/release-check.sh",
                # Generated siblings across wrappers.
                "nice -n 10 scripts/run-local.sh",
                "nice --adjustment 10 scripts/run-local.sh",
                "ionice -c 2 -n 7 scripts/run-local.sh",
                "ionice --class 2 scripts/run-local.sh",
                "stdbuf -o L scripts/run-local.sh",
                "stdbuf --output=L scripts/run-local.sh",
                "flock -w 5 /tmp/uao.lock scripts/run-local.sh",
                "flock --timeout 5 /tmp/uao.lock scripts/run-local.sh",
                "xargs -I {} scripts/run-local.sh",
                "xargs -n 1 scripts/run-local.sh",
                "watch -n 2 scripts/release-check.sh",
                "watch --interval 2 scripts/release-check.sh",
                "env -u FOO scripts/run-local.sh",
                "env --unset FOO scripts/run-local.sh",
                "sudo -u deploy scripts/run-local.sh",
                "sudo --user deploy scripts/run-local.sh",
                "doas -u deploy scripts/run-local.sh",
                "chrt -f 50 scripts/release-check.sh",
                "chrt --fifo 50 scripts/release-check.sh",
                "taskset -c 0-3 scripts/release-check.sh",
                "strace -e trace=execve scripts/run-local.sh",
                "strace -o /tmp/t.log -f scripts/run-local.sh",
                "screen -S uao -dm scripts/run-local.sh",
                "systemd-run --unit uao scripts/run-local.sh",
                "systemd-run --property=User=deploy scripts/run-local.sh",
                "ssh -p 2222 host scripts/run-local.sh",
                "ssh -i ~/.ssh/id host scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_option_values_with_interpreter_pass(self):
        for line in (
                "timeout -s KILL 30 sh scripts/release-check.sh",
                "timeout --signal KILL 30 python3 scripts/gen-sbom.py",
                "nice -n 10 sh scripts/run-local.sh",
                "env -u FOO sh scripts/run-local.sh",
                "sudo -u deploy sh scripts/run-local.sh",
                "watch -n 2 'sh scripts/release-check.sh'"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class FalsePositiveTests(unittest.TestCase):
    """INFO-02: descriptive prose with open/make/terminals passes."""

    def test_descriptive_prose_passes(self):
        for line in (
                # The audited shapes, verbatim.
                "open scripts/report.sh to read the log",
                "make scripts/x.py a phony target name",
                "xterm scripts/run-local.sh title",
                # Generated siblings.
                "just scripts/run-local.sh is a recipe name",
                "task scripts/run-local.sh is the ticket title",
                "fab scripts/run-local.sh names a task",
                "cap scripts/run-local.sh names a task",
                "konsole scripts/run-local.sh title",
                "alacritty scripts/run-local.sh title",
                "gnome-terminal scripts/run-local.sh title",
                "st scripts/run-local.sh title",
                "open the file scripts/run-local.sh in an editor",
                "make sure scripts/run-local.sh is documented"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])

    def test_executing_forms_still_flag(self):
        for line in (
                "open -a Terminal scripts/run-local.sh",
                "open --application Terminal scripts/run-local.sh",
                "xterm -e scripts/run-local.sh",
                "konsole -e scripts/run-local.sh",
                "alacritty --command scripts/run-local.sh",
                "gnome-terminal -- scripts/run-local.sh",
                "st -e scripts/run-local.sh",
                "kitty scripts/run-local.sh",
                "foot scripts/run-local.sh",
                "wezterm start -- scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)


class PackageRunnerTests(unittest.TestCase):
    """INFO-03: runner ``run`` exception is consistent with args."""

    def test_runner_run_with_arguments_passes(self):
        for line in (
                "uv run scripts/gen-sbom.py",
                "uv run scripts/gen-sbom.py --check",
                "poetry run scripts/gen-sbom.py --check",
                "deno run scripts/run-local.js --help",
                "bun run scripts/run-local.js --help",
                "pipenv run scripts/gen-sbom.py --check",
                "hatch run scripts/gen-sbom.py --check",
                "pdm run scripts/gen-sbom.py --check",
                "rye run scripts/gen-sbom.py --check",
                "go run scripts/gen-sbom.py --check",
                "npm run scripts/gen-sbom.py --check",
                "yarn run scripts/gen-sbom.py --check",
                "pnpm run scripts/gen-sbom.py --check",
                "uv run --with requests scripts/gen-sbom.py --check",
                "- uv run scripts/gen-sbom.py --check"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])

    def test_bare_run_still_flags(self):
        for line in (
                "run scripts/gen-sbom.py --check",
                "please run scripts/gen-sbom.py --check",
                "sudo run scripts/gen-sbom.py --check"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)


class ReleaseDigestTests(unittest.TestCase):
    """INFO-04: digest reproducible across runs on the same tree."""

    def _report(self):
        return {
            "kind": "release-check", "version": "0.10.36",
            "generated_at": "2026-12-31T00:00:00+00:00",
            "ok": True, "verdict": "pass",
            "tree_fingerprint": {"files": 274, "sha256": "sha256:abc"},
            "stages": [{
                "name": "tests", "ok": True, "elapsed_ms": 1000.0,
                "report": {"tests_run": 1070, "elapsed_ms": 999.0,
                           "latency_ms": {"p50": 1.0, "p95": 2.0},
                           "peak_rss_mb": 100.0,
                           "throughput_jobs_per_sec": 3.0}}]}

    def test_volatile_measurements_do_not_change_digest(self):
        from uao.release import release_report_digest
        first = self._report()
        second = copy.deepcopy(first)
        second["generated_at"] = "2026-12-31T01:00:00+00:00"
        second["stages"][0]["elapsed_ms"] = 2000.0
        second["stages"][0]["report"]["elapsed_ms"] = 1999.0
        second["stages"][0]["report"]["latency_ms"]["p95"] = 9.0
        second["stages"][0]["report"]["peak_rss_mb"] = 250.0
        second["stages"][0]["report"]["throughput_jobs_per_sec"] = 7.0
        # Nested per-run identifiers/digests/timestamps, snapshot
        # counts, measurement prose, and temp paths (found by
        # diffing two real runs on the same tree).
        for report, tag in ((first, "a"), (second, "b")):
            report["stages"][0]["report"].update(
                generated_at=f"2026-12-31T0{tag}:00:00+00:00",
                run_id=tag * 12,
                report_digest=f"sha256:{tag}",
                evidence_digests={"scale": f"sha256:{tag}"},
                saturation_signal_ar=f"queue {tag}",
                active_components=90 if tag == "a" else 80,
                audit={"events": 129 if tag == "a" else 131},
                heal={"epoch": 3 if tag == "a" else 4},
                state={"path": f"/tmp/uao-release-{tag}/state.db"},
                wall_ms_per_successful_task=1.0 if tag == "a" else 2.0,
                killed_node=f"node-{tag}",
                quota={"usage": {"t": {"used_seconds":
                                        0.058 if tag == "a" else 0.06}}})
        self.assertEqual(release_report_digest(first),
                         release_report_digest(second))

    def test_verdict_fields_still_change_digest(self):
        from uao.release import release_report_digest
        base = release_report_digest(self._report())
        for mutate in (
                lambda r: r.update(ok=False),
                lambda r: r.update(verdict="fail"),
                lambda r: r["stages"][0]["report"].update(tests_run=1),
                lambda r: r["tree_fingerprint"].update(files=1),
                lambda r: r.update(version="9.9.9")):
            changed = self._report()
            mutate(changed)
            self.assertNotEqual(release_report_digest(changed), base)


if __name__ == "__main__":
    unittest.main()
