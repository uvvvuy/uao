"""Acceptance tests for the 0.10.34 audit LOW-01 and INFO-01.

LOW-01: a command wrapper (sudo/time/env/timeout/nohup) inside a
Markdown list item (``- ``, ``* ``, ``1. ``, ``> ``) escaped the
wrapper rule, so ``- sudo scripts/run-local.sh`` passed the guard
while the same line at line start flagged.  The class is every
line-position decoration a document puts before a command -- bullets,
numbering (Latin and Arabic-Indic), blockquotes, checkboxes,
headings, table cells, comment markers -- not just the four named.

INFO-01: fourteen direct-execution shapes the guard missed (watch
with a quoted command, screen/tmux, su/runuser, chrt/taskset,
strace/valgrind, eval with a quoted string, parallel :::, and
docker-compose run).  Owner direction 2026-12-31: close the
information-class forms and generated siblings before they appear,
even though none is in the current tree.  Mentioning a path as a
noun and interpreter-explicit forms stay allowed in every position.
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


class MarkdownPositionTests(unittest.TestCase):
    """LOW-01: wrappers and direct calls behind list decorations."""

    def test_wrapper_in_markdown_item_flags(self):
        for line in (
                # The audited shapes, verbatim.
                "- sudo scripts/run-local.sh",
                "* sudo scripts/run-local.sh",
                "1. sudo scripts/run-local.sh",
                "> sudo scripts/run-local.sh",
                "- time scripts/release-check.sh",
                "- env UAO_STATE=x scripts/run-local.sh",
                "- timeout 60 scripts/release-check.sh",
                "- nohup scripts/run-local.sh",
                # Generated line-position siblings.
                "+ sudo scripts/run-local.sh",
                "• sudo scripts/run-local.sh",
                "١. sudo scripts/run-local.sh",
                "2) sudo scripts/run-local.sh",
                "- [ ] sudo scripts/run-local.sh",
                "* [x] sudo scripts/run-local.sh",
                "> - sudo scripts/run-local.sh",
                "  - sudo scripts/run-local.sh",
                "## sudo scripts/run-local.sh",
                "| sudo scripts/run-local.sh |",
                "- `sudo scripts/run-local.sh`",
                "1. `sudo scripts/run-local.sh`",
                "- env UAO_STATE=x.db timeout 60 scripts/run-local.sh",
                "> > sudo scripts/run-local.sh",
                "- - sudo scripts/run-local.sh",
                "– sudo scripts/run-local.sh",
                "- watch 'scripts/release-check.sh'",
                "1. screen -dm scripts/run-local.sh",
                "> strace -f scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_interpreter_and_noun_in_markdown_item_pass(self):
        for line in (
                "- sudo sh scripts/run-local.sh",
                "1. شغّل `sh scripts/release-check.sh` وتأكد أنه أخضر",
                "- التشغيل المحلي عبر `scripts/run-local.sh` يحتاج هويات",
                "> see `scripts/run-local.sh` for the local entry point",
                "- time scripts/release-check.sh takes minutes",
                "* env UAO_STATE=x.db sh scripts/run-local.sh",
                "- [ ] timeout 60 sh scripts/release-check.sh",
                "| `scripts/run-local.sh` | local entry |"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class DirectExecutionSiblingTests(unittest.TestCase):
    """INFO-01 fourteen shapes, plus generated siblings."""

    def test_info01_shapes_flag(self):
        for line in (
                "watch 'scripts/release-check.sh'",
                'watch -n 5 "scripts/release-check.sh"',
                "nohup 'scripts/run-local.sh' &",
                "screen -dm scripts/run-local.sh",
                "tmux new -d 'scripts/run-local.sh'",
                "su -c 'scripts/run-local.sh' deploy",
                "runuser -u deploy -- scripts/run-local.sh",
                "chrt -f 50 scripts/release-check.sh",
                "taskset -c 0 scripts/release-check.sh",
                "strace -f scripts/run-local.sh",
                "valgrind scripts/run-local.sh",
                'eval "scripts/run-local.sh"',
                "parallel --jobs 2 '{}' ::: scripts/run-local.sh",
                "docker-compose run --rm app scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_generated_sibling_shapes_flag(self):
        for line in (
                "ltrace scripts/run-local.sh",
                "strace -o /tmp/t.log scripts/run-local.sh",
                "valgrind --leak-check=full scripts/run-local.sh",
                "screen -S uao -dm scripts/run-local.sh",
                "tmux new-session -d scripts/run-local.sh",
                "tmux split-window scripts/run-local.sh",
                "su deploy -c 'scripts/run-local.sh'",
                "runuser -u deploy -c 'scripts/run-local.sh'",
                "chrt --fifo 50 scripts/release-check.sh",
                "taskset 0x1 scripts/release-check.sh",
                "taskset -c 0,1 scripts/release-check.sh",
                "docker compose run app scripts/run-local.sh",
                "podman-compose run app scripts/run-local.sh",
                "parallel '{}' ::: scripts/run-local.sh",
                "parallel scripts/run-local.sh ::: arg",
                "gdb --args scripts/run-local.sh",
                "perf record scripts/release-check.sh",
                "perf stat -r 3 scripts/release-check.sh",
                "nsenter -t 1 -m scripts/run-local.sh",
                "prlimit --nofile=1024 scripts/run-local.sh",
                "setarch x86_64 scripts/run-local.sh",
                "fakeroot scripts/run-local.sh",
                "eatmydata scripts/run-local.sh",
                "proxychains scripts/run-local.sh",
                "unbuffer scripts/run-local.sh",
                "firejail scripts/run-local.sh",
                "bwrap --ro-bind / / scripts/run-local.sh",
                "cgexec -g cpu:uao scripts/run-local.sh",
                "rr record scripts/run-local.sh",
                "hyperfine 'scripts/release-check.sh'",
                "watchexec scripts/release-check.sh",
                "forever start scripts/run-local.sh",
                "watch --interval=5 'scripts/release-check.sh'",
                "eval 'scripts/run-local.sh --help'",
                "nohup \"scripts/run-local.sh\" &",
                "setsid 'scripts/run-local.sh'",
                "find . -execdir scripts/run-local.sh \\;",
                "run: sudo scripts/release-check.sh",
                "- run: sudo scripts/release-check.sh",
                "ExecStart=/usr/bin/sudo scripts/run-local.sh",
                "RUN sudo scripts/release-check.sh",
                "@reboot sudo scripts/run-local.sh",
                "*/5 * * * * sudo scripts/run-local.sh",
                "ansible host -a 'scripts/run-local.sh'"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_second_attack_sibling_shapes_flag(self):
        for line in (
                "`- sudo scripts/run-local.sh`",
                "at now <<< 'scripts/run-local.sh'",
                "echo scripts/run-local.sh | at now",
                "kubectl run x --image=alpine -- scripts/run-local.sh",
                "docker run --rm alpine scripts/run-local.sh",
                "podman run alpine scripts/run-local.sh",
                "nerdctl run alpine scripts/run-local.sh",
                "singularity exec img.sif scripts/run-local.sh",
                "apptainer exec img.sif scripts/run-local.sh",
                "flatpak run org.x scripts/run-local.sh",
                "snap run x scripts/run-local.sh",
                "nix run .#x -- scripts/run-local.sh",
                "guix shell -- scripts/run-local.sh",
                "mise exec -- scripts/run-local.sh",
                "asdf exec scripts/run-local.sh",
                "volta run scripts/run-local.sh",
                "npx scripts/run-local.sh",
                "cargo run -- scripts/run-local.sh",
                "make -C . scripts/run-local.sh",
                "just scripts/run-local.sh",
                "task scripts/run-local.sh",
                "fab scripts/run-local.sh",
                "salt '*' cmd.run 'scripts/run-local.sh'",
                "vagrant ssh -c 'scripts/run-local.sh'",
                "multipass exec vm -- scripts/run-local.sh",
                "limactl shell vm scripts/run-local.sh",
                "colima ssh -- scripts/run-local.sh",
                "orbctl run scripts/run-local.sh",
                "wsl scripts/run-local.sh",
                "wsl -e scripts/run-local.sh",
                "gnome-terminal -- scripts/run-local.sh",
                "xterm -e scripts/run-local.sh",
                "konsole -e scripts/run-local.sh",
                "alacritty -e scripts/run-local.sh",
                "kitty scripts/run-local.sh",
                "wezterm start -- scripts/run-local.sh",
                "foot scripts/run-local.sh",
                "dbus-run-session scripts/run-local.sh",
                "xvfb-run scripts/run-local.sh",
                "xpra start --start=scripts/run-local.sh",
                "vncserver -xstartup scripts/run-local.sh",
                "open -a Terminal scripts/run-local.sh",
                "sudo screen -dm scripts/run-local.sh",
                "timeout 60 watch 'scripts/release-check.sh'",
                "cd repo && sudo scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_interpreter_and_noun_shapes_pass(self):
        for line in (
                "- `scripts/run-local.sh` is the local entry point",
                "docker run --rm alpine sh scripts/run-local.sh",
                "powershell -File scripts/run-local.ps1",
                "deno run scripts/run-local.js",
                "watch 'sh scripts/release-check.sh'",
                "screen -dm sh scripts/run-local.sh",
                "tmux new -d 'sh scripts/run-local.sh'",
                "su -c 'sh scripts/run-local.sh' deploy",
                "strace -f sh scripts/run-local.sh",
                "valgrind sh scripts/run-local.sh",
                "docker-compose run --rm app sh scripts/run-local.sh",
                "parallel '{}' ::: sh scripts/run-local.sh",
                'eval "sh scripts/run-local.sh"',
                "the screen shows `scripts/run-local.sh` in the tree",
                "see `scripts/release-check.sh` for the gate stages",
                "cat scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class InfoClosureTests(unittest.TestCase):
    """0.10.34 audit INFO-03/INFO-04, owner direction LOW=0 INFO=0."""

    def test_guard_exclusions_account_for_every_file(self):
        # INFO-03: scanned + named exclusions == whole tree, so no
        # hidden exclusion can widen beyond the declared list.
        total = scanned = excluded = 0
        for path in sorted(_guard.ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(_guard.ROOT).as_posix()
            if ".git" in path.parts or "__pycache__" in path.parts:
                continue
            total += 1
            if _guard.HISTORICAL.match(rel) or rel in _guard.SELF:
                excluded += 1
        scanned = sum(1 for _ in _guard.current_tree_files())
        self.assertEqual(scanned + excluded, total)
        self.assertGreater(scanned, 0)

    def test_sbom_timestamp_is_current_release_date(self):
        # INFO-04: the SBOM timestamp was a fixed 2026-12-27 while
        # the release it described was dated 2026-12-31.  It must
        # equal the latest CHANGELOG entry date for this version.
        import json
        import re
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        match = re.search(
            r"^## (\d+\.\d+\.\d+) — .* \((\d{4}-\d{2}-\d{2})\)",
            changelog, re.M)
        self.assertIsNotNone(match)
        version, date = match.groups()
        sbom = json.loads(
            (ROOT / "sbom.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual(sbom["metadata"]["component"]["version"],
                         version)
        self.assertTrue(
            sbom["metadata"]["timestamp"].startswith(date),
            sbom["metadata"]["timestamp"])


if __name__ == "__main__":
    unittest.main()
