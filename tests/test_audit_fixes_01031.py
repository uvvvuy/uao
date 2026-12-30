"""Audit fix 0.10.31: deterministic m299 killer, executable scripts,
multi-word / f-string scrub, STATUS runtime line.

Red first against 0.10.30 (independent audit, clean clone):
release-check failed with survived=1 because the m299 killer test
relied on ``time.sleep(0.25)`` and the race window vanished under
load; every ``scripts/`` file was 100644 so the documented
non-technical step 1 died with Permission denied (126);
``api_key: S3CRET PART2`` leaked PART2 and ``api_key=f"S3CRET"``
leaked the whole value; the generated STATUS block said pass with
no runtime line scoping the verdict to its producing environment.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.canonical import scrub_text

SECRET = "S3CRETvalue123"

LEAK_FORMS = [
    f"api_key: {SECRET} PART2",
    f"token: {SECRET} PART2",
    f"client_secret: {SECRET} PART2",
    f"auth_token: {SECRET} PART2",
    f"signing_key: {SECRET} PART2",
    f"key: {SECRET} PART2",
    f"otp: {SECRET} PART2",
    f"token => {SECRET} PART2",
    f"token := {SECRET} PART2",
    f"token -> {SECRET} PART2",
    f'api_key=f"{SECRET}"',
    f"api_key=f'{SECRET}'",
    f'api_key=fr"{SECRET}"',
    f'api_key=rb"{SECRET}"',
    f'api_key=b"{SECRET}"',
    f'api_key=r"{SECRET}"',
    f'api_key=F"{SECRET} PART2"',
    f'api_key: f"{SECRET}"',
    f'token=f"{SECRET} PART2"',
    f'api_key=f"""{SECRET} PART2"""',
    f"signingKey: {SECRET} PART2",
    f'{{"token": "{SECRET} PART2", "user": "bob"}}',
]

CLEAN_FORMS = [
    "author: Kant secretary: notes token count is public",
    "monkey=banana turnkey=hockey",
    "the meeting is at noon",
    "[REDACTED]",
    "nothing secret here",
    'name = f"hello {user}"',
]


class MultiWordScrubTests(unittest.TestCase):
    def test_no_multiword_or_fstring_form_leaks(self):
        for form in LEAK_FORMS:
            with self.subTest(form=form[:40]):
                out = scrub_text(form)
                self.assertNotIn(SECRET, out)
                self.assertNotIn("PART2", out)
                self.assertNotIn("[REDACTED]]", out)

    def test_scrub_is_idempotent(self):
        for form in LEAK_FORMS + CLEAN_FORMS:
            with self.subTest(form=form[:40]):
                once = scrub_text(form)
                self.assertEqual(scrub_text(once), once)

    def test_ordinary_text_survives(self):
        for form in CLEAN_FORMS:
            with self.subTest(form=form[:40]):
                self.assertEqual(scrub_text(form), form)

    def test_quoted_value_does_not_eat_structured_tail(self):
        out = scrub_text(
            f'{{"token": "{SECRET} PART2", "user": "bob"}}')
        self.assertNotIn(SECRET, out)
        self.assertIn('"user": "bob"', out)


class ExecutableScriptsTests(unittest.TestCase):
    def test_every_script_is_executable(self):
        scripts = sorted(
            p for p in (ROOT / "scripts").iterdir()
            if p.is_file() and p.suffix in {".sh", ".py"})
        self.assertGreaterEqual(len(scripts), 12)
        for script in scripts:
            with self.subTest(script=script.name):
                self.assertTrue(
                    os.access(script, os.X_OK),
                    f"{script.name} lacks the executable bit")

    def test_readme_non_technical_step_one_runs_literally(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        section = readme.split("خطة تشغيل حقيقية لغير التقني", 1)[1]
        step_one = section.splitlines()[1]
        match = re.search(r"`([^`]+)`", step_one)
        self.assertIsNotNone(match, step_one)
        command = match.group(1)
        # The documented command must not depend on the executable
        # bit surviving a fresh clone: either it invokes sh/python3
        # explicitly, or the script it names is executable here.
        if not command.startswith(("sh ", "python3 ")):
            script = ROOT / command.split()[0]
            self.assertTrue(os.access(script, os.X_OK), command)
        proc = subprocess.run(
            command + " --help", shell=True, cwd=ROOT,
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr[-500:])


class StatusRuntimeLineTests(unittest.TestCase):
    def test_generated_block_scopes_verdict_to_runtime(self):
        # Synthetic passing report: STATUS.md in the tree is
        # generated after release-check, so reading it here would
        # be a chicken-and-egg failure inside the suite itself.
        import json
        import tempfile

        import uao
        from uao.release import release_report_digest

        report = {
            "kind": "uao_release_check", "ok": True,
            "verdict": "pass", "version": uao.__version__,
            "generated_at": "2026-12-30T00:00:00+00:00",
            "scope": "local-single-host",
            "trust_model": "kernel_fully_trusted_hmac",
            "owner_key_in_process": False,
            "plan_approvals_active": 0, "plan_approvals_revoked": 0,
            "human_key_algs": {}, "hmac_only_purposes": ["admin_join"],
            "authority_fields_unattacked": 0,
            "gate_state_classification": "simulated",
            "human_path_proven": False,
            "runtime": {"python_implementation": "CPython",
                        "python_version": "3.12.3",
                        "platform": "Linux-test"},
            "tree_fingerprint": {"files": 1,
                                 "sha256": "sha256:" + "0" * 64},
            "approval_independence": "simulated",
            "wrappers_without_peercred": [],
            "stages": [
                {"name": "unit_tests", "ok": True,
                 "report": {"ok": True, "tests_run": 4242}},
                {"name": "hardening_gates", "ok": True,
                 "report": {"ok": True, "mutations": 25,
                            "mutations_survived": 0}},
            ],
        }
        report["digest"] = release_report_digest(report)
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "STATUS.md"
            status.write_text("# حالة\n", encoding="utf-8")
            release = Path(tmp) / "release.json"
            release.write_text(json.dumps(report), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "gen-status.py"),
                 "--write", "--status", str(status),
                 "--release", str(release)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            block = re.search(
                r"<!-- GENERATED:BEGIN -->(.*?)<!-- GENERATED:END -->",
                status.read_text(encoding="utf-8"), re.DOTALL).group(1)
        self.assertIn("- runtime: CPython 3.12.3 / Linux-test", block)


if __name__ == "__main__":
    unittest.main()
