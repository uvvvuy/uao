"""P12/P11/P0 evidence tests: claims, single version source, gen-status, bench.

Note on version scope: this compares src/uao/__init__.py against
pyproject.toml only.  CHANGELOG.md is edited separately and is NOT compared
here yet; add it once its version line is settled.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def existing_tests() -> set[str]:
    found: set[str] = set()
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.FunctionDef) and item.name.startswith("test_"):
                        found.add(f"tests.{path.stem}.{node.name}.{item.name}")
    return found


class ClaimsHaveEvidenceTests(unittest.TestCase):
    def test_every_claim_has_existing_evidence_tests(self):
        data = json.loads((ROOT / "docs" / "claims.json").read_text(encoding="utf-8"))
        claims = data["claims"]
        self.assertGreaterEqual(len(claims), 10)
        ids = [claim["id"] for claim in claims]
        self.assertEqual(len(ids), len(set(ids)), "duplicate claim ids")
        known = existing_tests()
        for claim in claims:
            self.assertTrue(claim["text_ar"].strip(), claim["id"])
            self.assertTrue((ROOT / claim["source_file"]).is_file(), claim["id"])
            self.assertTrue(claim["evidence_tests"], f"claim without evidence: {claim['id']}")
            for evidence in claim["evidence_tests"]:
                self.assertIn(
                    evidence, known,
                    f"claim {claim['id']} cites missing test {evidence}",
                )


class SingleVersionSourceTests(unittest.TestCase):
    def test_pyproject_reads_version_from_package(self):
        import uao

        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        self.assertNotIn("version", project, "static version duplicates __version__")
        self.assertIn("version", project.get("dynamic", []))
        attr = pyproject["tool"]["setuptools"]["dynamic"]["version"]["attr"]
        self.assertEqual(attr, "uao.__version__")
        init_text = (ROOT / "src" / "uao" / "__init__.py").read_text(encoding="utf-8")
        assignments = re.findall(r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
        self.assertEqual(assignments, [uao.__version__], "exactly one __version__ literal")
        self.assertRegex(uao.__version__, r"^\d+\.\d+\.\d+$")


class GenStatusTests(unittest.TestCase):
    def run_gen(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "gen-status.py"), *args],
            capture_output=True, text=True, timeout=60,
        )

    def test_write_then_check_on_temp_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "STATUS.md"
            status.write_text("# حالة\n\nنص يدوي يبقى.\n", encoding="utf-8")
            missing_release = str(Path(tmp) / "release.json")
            stale = self.run_gen("--check", "--status", str(status),
                                 "--release", missing_release)
            self.assertEqual(stale.returncode, 1, stale.stdout + stale.stderr)
            written = self.run_gen("--write", "--status", str(status),
                                   "--release", missing_release)
            self.assertEqual(written.returncode, 0, written.stdout + written.stderr)
            text = status.read_text(encoding="utf-8")
            self.assertIn("نص يدوي يبقى.", text)
            self.assertIn("<!-- GENERATED:BEGIN -->", text)
            self.assertIn("release.json: غير موجود", text)
            current = self.run_gen("--check", "--status", str(status),
                                   "--release", missing_release)
            self.assertEqual(current.returncode, 0, current.stdout + current.stderr)
            # Idempotent: a second write changes nothing.
            self.run_gen("--write", "--status", str(status),
                         "--release", missing_release)
            self.assertEqual(status.read_text(encoding="utf-8"), text)

    def test_release_json_scalars_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "STATUS.md"
            release = Path(tmp) / "release.json"
            release.write_text(json.dumps(
                {"ok": True, "verdict": "pass", "nested": {"secret": "x"}}),
                encoding="utf-8")
            result = self.run_gen("--write", "--status", str(status),
                                  "--release", str(release))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            text = status.read_text(encoding="utf-8")
            self.assertIn('"verdict": "pass"', text)
            self.assertNotIn("secret", text)


class BenchTests(unittest.TestCase):
    def test_bench_median_range_and_fingerprint(self):
        from uao.bench import run_bench

        report = run_bench(2, iterations=1)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["config"]["runs"], 2)
        wall = report["metrics"]["wall_duration_ms"]
        self.assertEqual(len(wall["values"]), 2)
        self.assertLessEqual(wall["min"], wall["median"])
        self.assertLessEqual(wall["median"], wall["max"])
        self.assertAlmostEqual(wall["range"], wall["max"] - wall["min"], places=3)
        env = report["environment"]
        self.assertIn("cpu_count", env)
        self.assertIn("python_version", env)
        self.assertIn("loadavg", env)
        self.assertTrue(report["tasks_p50_ms"])

    def test_bench_rejects_bad_runs(self):
        from uao.bench import run_bench
        from uao.errors import ValidationError

        for bad in (0, -1, 21, True, "3"):
            with self.assertRaises(ValidationError):
                run_bench(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
