"""Acceptance tests for the 0.10.31 audit (HIGH-01).

The executable bit on scripts/ is not stored in git (all 100644), so no
document may claim the scripts are executable and no test may require
the bit: a fresh clone must pass. Documented invocations go through
``sh scripts/...`` / ``python3 scripts/...`` explicitly.
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", ROOT / "CHANGELOG.md",
        ROOT / "docs" / "USER_GUIDE_AR.md"]


class NoExecutableBitClaimTests(unittest.TestCase):
    def test_docs_do_not_claim_scripts_are_executable(self):
        for doc in DOCS:
            text = doc.read_text(encoding="utf-8")
            with self.subTest(doc=doc.name):
                self.assertNotIn("كلها قابلة للتنفيذ", text)
                self.assertNotIn("scripts/ قابلة للتنفيذ", text)
                self.assertNotIn("وسكربتات قابلة للتنفيذ", text)

    def test_no_test_requires_the_executable_bit(self):
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            if path.name == Path(__file__).name:
                continue
            text = path.read_text(encoding="utf-8")
            with self.subTest(test=path.name):
                self.assertNotIn("test_every_script_is_executable", text)
                self.assertNotIn("lacks the executable bit", text)

    def test_documented_script_invocations_use_interpreter(self):
        # A command span/line that invokes a script directly (relying on
        # the exec bit) fails; `sh scripts/x` / `python3 scripts/x` pass.
        direct = re.compile(
            r"(?:^|[\s`(;&|])(?:\./)?scripts/[\w.-]+\.(?:sh|py)\b")
        for doc in [ROOT / "README.md", ROOT / "docs" / "USER_GUIDE_AR.md"]:
            for lineno, line in enumerate(
                    doc.read_text(encoding="utf-8").splitlines(), 1):
                for span in re.findall(r"`([^`]+)`", line) or [line]:
                    for match in direct.finditer(span):
                        prefix = span[:match.start()].rstrip()
                        if prefix.endswith(("sh", "python3")):
                            continue
                        # A bare mention (path as noun) is not a command:
                        # only flag spans that look like commands, i.e.
                        # start with the script or an env assignment.
                        stripped = span.strip()
                        # Bare path with no arguments is a noun mention.
                        if re.fullmatch(r"(?:\./)?scripts/[\w.-]+", stripped):
                            continue
                        if re.match(r"(?:\w+=\S+\s+)*(?:\./)?scripts/",
                                    stripped):
                            self.fail(
                                f"{doc.name}:{lineno} direct script "
                                f"invocation relies on exec bit: {span!r}")

    def test_readme_non_technical_step_one_runs_literally(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        section = readme.split("خطة تشغيل حقيقية لغير التقني", 1)[1]
        step_one = section.splitlines()[1]
        match = re.search(r"`([^`]+)`", step_one)
        self.assertIsNotNone(match, step_one)
        command = match.group(1)
        self.assertTrue(
            command.startswith(("sh ", "python3 ")),
            f"documented step must not rely on exec bit: {command!r}")
        proc = subprocess.run(
            command + " --help", shell=True, cwd=ROOT,
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
