"""Acceptance tests for the 0.10.33 audit LOW-01.

The whole-tree guard searched the whole line for an imperative verb,
so the verb inside a script filename itself (``scripts/run-local.sh``)
counted as an imperative and a descriptive noun mention of the path
was rejected, contrary to the documented rule that mentioning a path
as a noun stays allowed.  The class is every imperative verb embedded
in a filename -- hyphen, underscore, dot, or path joins, English and
Arabic -- not just ``run-local``.  A standalone imperative next to a
bare backticked path (the 0.10.31 shape) must still flag.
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


class DirectInvocationSiblingTests(unittest.TestCase):
    """0.10.33 audit INFO-01 five forms, plus generated siblings.

    Owner direction 2026-12-31: close the door before it appears,
    even though none of these forms is in the current tree.
    """

    def test_wrapper_and_separator_shapes_flag(self):
        for line in (
                # The five INFO-01 forms, verbatim shapes.
                "sudo scripts/run-local.sh",
                "cd repo && scripts/run-local.sh",
                "time scripts/release-check.sh",
                "chmod +x scripts/release-check.sh && "
                "scripts/release-check.sh",
                'subprocess.run(["scripts/run-local.sh"], check=True)',
                # Wrapper prefixes.
                "doas scripts/run-local.sh",
                "env UAO_STATE=x.db scripts/run-local.sh",
                "timeout 60 scripts/release-check.sh",
                "timeout --signal=TERM 60 scripts/release-check.sh",
                "nice -n 10 scripts/release-check.sh",
                "stdbuf -oL scripts/release-check.sh",
                "xargs scripts/run-local.sh",
                "nohup scripts/run-local.sh &",
                "exec scripts/run-local.sh",
                "eval scripts/run-local.sh",
                "command scripts/run-local.sh",
                "sudo timeout 60 scripts/release-check.sh",
                "sudo env UAO_STATE=x.db scripts/run-local.sh",
                "flock /tmp/uao.lock scripts/run-local.sh",
                "systemd-run --scope scripts/run-local.sh",
                "watch -n 5 scripts/release-check.sh",
                "find . -exec scripts/run-local.sh \;",
                "ssh host scripts/run-local.sh",
                "docker exec box scripts/run-local.sh",
                "kubectl exec pod -- scripts/run-local.sh",
                # Shell chaining and grouping.
                "true; scripts/release-check.sh",
                "false || scripts/release-check.sh",
                "echo hi | scripts/release-check.sh",
                "echo $(scripts/release-check.sh)",
                "if scripts/release-check.sh; then echo ok; fi",
                "while scripts/run-local.sh; do sleep 1; done",
                "! scripts/release-check.sh",
                "(scripts/release-check.sh --help)",
                "{ scripts/release-check.sh; }",
                "2>/dev/null scripts/release-check.sh",
                "`sudo scripts/run-local.sh`",
                "`cd repo && scripts/run-local.sh`",
                # Shell -c strings.
                "bash -c 'scripts/run-local.sh'",
                'sh -c "scripts/release-check.sh --help"',
                "sudo bash -c 'scripts/run-local.sh'"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_exec_api_and_quoted_shapes_flag(self):
        for line in (
                'subprocess.Popen(["scripts/run-local.sh"])',
                'subprocess.check_output(["./scripts/release-check.sh"])',
                'subprocess.run("scripts/release-check.sh --help", '
                'shell=True)',
                'os.system("scripts/run-local.sh")',
                'os.execv("scripts/run-local.sh", ["run-local"])',
                'asyncio.create_subprocess_exec("scripts/run-local.sh")',
                'execSync("scripts/release-check.sh")',
                'spawnSync("scripts/run-local.sh", [])',
                'execFile("scripts/run-local.sh")',
                'exec.Command("scripts/run-local.sh")',
                'system("scripts/run-local.sh")',
                "'scripts/release-check.sh --help'",
                'print("scripts/gen-sbom.py --write")',
                "then scripts/release-check.sh --help for options",
                "see scripts/red-proof.sh 2620021 for the red run"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_config_and_path_variant_shapes_flag(self):
        for line in (
                "run: scripts/release-check.sh",
                "- run: scripts/release-check.sh",
                "command: scripts/run-local.sh",
                'entrypoint: ["scripts/run-local.sh"]',
                "RUN scripts/release-check.sh",
                'CMD ["scripts/run-local.sh"]',
                "ENTRYPOINT scripts/run-local.sh",
                "ExecStart=/srv/uao/scripts/run-local.sh",
                "*/5 * * * * scripts/run-local.sh",
                "run `/srv/uao/scripts/release-check.sh` now",
                "`../scripts/release-check.sh --help`",
                "`$PWD/scripts/release-check.sh --help`",
                "sudo scripts/run-local.ps1",
                r"sudo scripts\run-local.ps1",
                r".\scripts\run-local.bat --help",
                "`scripts/run-local.bat --help`"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_wrapper_option_and_more_sibling_shapes_flag(self):
        for line in (
                "sudo -u deploy scripts/run-local.sh",
                "sudo -E -- scripts/run-local.sh",
                "doas -u root scripts/run-local.sh",
                "env -i scripts/run-local.sh",
                "env -u FOO scripts/run-local.sh",
                "timeout -k 5 60 scripts/release-check.sh",
                "nice --adjustment=10 scripts/release-check.sh",
                "ionice -c 2 -n 0 scripts/release-check.sh",
                "xargs -0 scripts/run-local.sh",
                "xargs -I{} scripts/run-local.sh {}",
                "setsid --wait scripts/run-local.sh",
                "watch --interval 5 scripts/release-check.sh",
                "flock -x /tmp/uao.lock scripts/run-local.sh",
                "ssh -p 22 host scripts/run-local.sh",
                "docker exec -it box scripts/run-local.sh",
                "kubectl exec -it pod -- scripts/run-local.sh",
                "FOO=bar sudo scripts/run-local.sh",
                "cd repo;scripts/run-local.sh",
                "true&&scripts/release-check.sh",
                "echo x|scripts/release-check.sh",
                "bash -lc 'scripts/run-local.sh'",
                "sh -e -c 'scripts/release-check.sh'",
                'os.posix_spawn("scripts/run-local.sh", [], {})',
                "execSync(`scripts/release-check.sh`)",
                "%x(scripts/run-local.sh --help)",
                'system "scripts/run-local.sh"',
                "alias go='scripts/run-local.sh'",
                "@daily scripts/run-local.sh",
                "@reboot scripts/run-local.sh",
                "command=scripts/run-local.sh",
                "echo scripts/run-local.sh | sh",
                "entr scripts/run-local.sh",
                "pm2 start scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_interpreter_and_noun_shapes_pass(self):
        for line in (
                "sudo sh scripts/run-local.sh",
                "env UAO_STATE=x.db sh scripts/run-local.sh",
                "timeout 60 sh scripts/release-check.sh",
                "cd repo && sh scripts/run-local.sh",
                "bash -c 'sh scripts/run-local.sh'",
                'subprocess.run(["sh", "scripts/run-local.sh"])',
                'subprocess.run([sys.executable, "scripts/gen-sbom.py"])',
                'os.system("sh scripts/run-local.sh")',
                "cat scripts/run-local.sh",
                "grep -n usage scripts/run-local.sh",
                "chmod +x scripts/release-check.sh",
                "the gate is `scripts/release-check.sh` in the tree",
                "scripts/release-check.sh takes minutes on two cores",
                "see `scripts/run-local.sh` for the local entry point",
                "sudo -u deploy sh scripts/run-local.sh",
                "time scripts/release-check.sh takes minutes",
                "source scripts/run-local.sh",
                "sh < scripts/run-local.sh"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class VerbInFilenameTests(unittest.TestCase):
    def test_verb_inside_script_filename_is_noun_mention(self):
        for line in (
                # The audited shape itself.
                "التشغيل المحلي عبر `scripts/run-local.sh` يحتاج ملف هويات",
                # Every imperative verb, every filename join.
                "التشغيل المحلي عبر `scripts/run_local.sh` يحتاج ملف هويات",
                "التشغيل المحلي عبر `scripts/execute-check.py` يحتاج ملف",
                "التشغيل المحلي عبر `scripts/execute_check.py` يحتاج ملف",
                "التشغيل المحلي عبر `scripts/invoke.task.py` يحتاج ملف",
                "التشغيل المحلي عبر `scripts/local-run.sh` يحتاج ملف هويات",
                "التشغيل المحلي عبر `scripts/شغل-محلي.sh` يحتاج ملف هويات",
                "التشغيل المحلي عبر `scripts/نفّذ-فحص.py` يحتاج ملف هويات",
                # Verb inside some other filename on the same line.
                "run-local.sh is documented in `scripts/release-check.sh`",
                "see execute-check.py and `scripts/release-check.sh`",
                # Descriptive standalone noun, not an imperative.
                "the run finished; see `scripts/release-check.sh` stages",
                "last run output is in `scripts/release-check.sh` notes",
                "بوابة (`scripts/run-local.sh`) محلية",
                "the execute-check helper wraps `scripts/release-check.sh`",
                "invoke_helper is documented beside `scripts/release-check.sh`",
                "a run of `scripts/release-check.sh` takes minutes",
                "current run status: see `scripts/release-check.sh`",
                "طابق `run` داخل اسم الملف `scripts/run-local.sh` ورفضه"):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])

    def test_standalone_imperative_still_flags(self):
        for line in (
                "run `scripts/release-check.sh` now",
                "please execute `scripts/gen-sbom.py` now",
                "invoke `scripts/run-local.sh` now",
                "Run: `scripts/run-local.sh`",
                "شغّل `scripts/run-local.sh` الآن",
                "1. شغّل `scripts/release-check.sh` وتأكد أنه أخضر",
                "`scripts/run-local.sh --help`",
                "`UAO_STATE=<state.db> scripts/run-local.sh`",
                "run scripts/run-local.sh",
                "execute scripts/execute-check.py --write",
                "run the script `scripts/release-check.sh`",
                "then run `scripts/run-local.sh`",
                "RUN `scripts/run-local.sh`",
                "execute: `scripts/execute-check.py`",
                "شغل `scripts/شغل-محلي.sh` الآن",
                "نفّذ `scripts/release-check.sh`"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)


if __name__ == "__main__":
    unittest.main()
