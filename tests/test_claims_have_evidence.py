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
    # Top-level plus adversarial/invariants suites: round-3 claims
    # cite adversarial tests by their full module path.
    paths = sorted((ROOT / "tests").rglob("test_*.py"))
    for path in paths:
        module = ".".join(
            path.relative_to(ROOT).with_suffix("").parts)
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.FunctionDef) and item.name.startswith("test_"):
                        found.add(f"{module}.{node.name}.{item.name}")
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

    def test_claim_source_anchor_matches_source_line(self):
        """L-01 (independent audit of ed1c149): no placeholder
        source_line=1; the textual anchor must sit exactly on
        source_line, so doc edits cannot drift attribution."""
        data = json.loads((ROOT / "docs" / "claims.json").read_text(encoding="utf-8"))
        for claim in data["claims"]:
            anchor = claim.get("source_anchor") or ""
            self.assertTrue(anchor.strip(), claim["id"])
            lines = (ROOT / claim["source_file"]).read_text(
                encoding="utf-8").splitlines()
            hits = [i + 1 for i, line in enumerate(lines)
                    if anchor in line]
            self.assertEqual(
                hits, [claim["source_line"]],
                f"claim {claim['id']} anchor drifted: {hits} "
                f"!= source_line {claim['source_line']}")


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
    """Q9: STATUS is generated only from a passing release.json."""

    def run_gen(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "gen-status.py"), *args],
            capture_output=True, text=True, timeout=60,
        )

    def _release(self, tmp: str, **overrides) -> Path:
        import uao

        report = {
            "kind": "uao_release_check", "ok": True, "verdict": "pass",
            "version": uao.__version__,
            "generated_at": "2026-12-19T00:00:00+00:00",
            "scope": "local-single-host",
            "trust_model": "kernel_trusted_for_execution_humans_ed25519",
            "owner_key_in_process": False,
            "plan_approvals_active": 0,
            # Round 6 Q8 generated fields.
            "plan_approvals_revoked": 0,
            "human_key_algs": {"ed25519-sshsig": 2},
            "hmac_only_purposes": ["admin_join"],
            "authority_fields_unattacked": 0,
            "gate_state_classification": "simulated",
            "human_path_proven": False,
            "runtime": {"python_implementation": "CPython",
                        "python_version": "3.12.3",
                        "platform": "Linux-test"},
            "tree_fingerprint": {"files": 1,
                                 "sha256": "sha256:" + "0" * 64},
            "approval_independence": "quorum_declared",
            "wrappers_without_peercred": [],
            "stages": [
                {"name": "unit_tests", "ok": True,
                 "report": {"ok": True, "tests_run": 4242}},
                {"name": "hardening_gates", "ok": True,
                 "report": {"ok": True, "mutations": 25,
                            "mutations_survived": 0}},
            ],
        }
        report.update(overrides)
        # L-04: stamp the self-digest exactly as release-check
        # does, so gen-status's digest verification passes and
        # each override fails for its own named reason.
        from uao.release import release_report_digest

        report["digest"] = release_report_digest(report)
        path = Path(tmp) / "release.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def test_missing_release_fails_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "STATUS.md"
            status.write_text("# حالة\n\nنص يدوي يبقى.\n", encoding="utf-8")
            before = status.read_text(encoding="utf-8")
            missing = str(Path(tmp) / "release.json")
            for mode in ("--write", "--check"):
                result = self.run_gen(mode, "--status", str(status),
                                      "--release", missing)
                self.assertEqual(result.returncode, 1,
                                 result.stdout + result.stderr)
                self.assertEqual(status.read_text(encoding="utf-8"), before)

    def test_failing_or_mismatched_release_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "STATUS.md"
            status.write_text("# حالة\n", encoding="utf-8")
            for overrides in ({"ok": False, "verdict": "fail"},
                              {"version": "9.9.9"},
                              {"kind": "something-else"}):
                release = self._release(tmp, **overrides)
                result = self.run_gen("--write", "--status", str(status),
                                      "--release", str(release))
                self.assertEqual(result.returncode, 1, overrides)
                self.assertEqual(status.read_text(encoding="utf-8"),
                                 "# حالة\n")

    def test_write_then_check_from_release_json_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "STATUS.md"
            status.write_text("# حالة\n\nنص يدوي يبقى.\n", encoding="utf-8")
            release = self._release(tmp)
            written = self.run_gen("--write", "--status", str(status),
                                   "--release", str(release))
            self.assertEqual(written.returncode, 0,
                             written.stdout + written.stderr)
            text = status.read_text(encoding="utf-8")
            self.assertIn("نص يدوي يبقى.", text)
            self.assertIn("4242", text)  # Ran N from the report, not AST
            self.assertIn("mutations=25, survived=0", text)
            self.assertIn(
                "trust_model: kernel_trusted_for_execution_humans_ed25519", text)
            self.assertIn(
                "approval_independence: quorum_declared", text)
            self.assertIn("wrappers_without_peercred: none", text)
            self.assertIn("plan_approvals_revoked: 0", text)
            self.assertIn("human_key_algs: ed25519-sshsig=2", text)
            self.assertIn("hmac_only_purposes: admin_join", text)
            self.assertIn("authority_fields_unattacked: 0", text)
            current = self.run_gen("--check", "--status", str(status),
                                   "--release", str(release))
            self.assertEqual(current.returncode, 0,
                             current.stdout + current.stderr)
            self.run_gen("--write", "--status", str(status),
                         "--release", str(release))
            self.assertEqual(status.read_text(encoding="utf-8"), text)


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
