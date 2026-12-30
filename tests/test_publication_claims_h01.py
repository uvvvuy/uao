"""H-01 (0.10.2): no self-referential publication-state claim.

Re-audit of 0.10.1 found the official docs denying that the
release was pushed while it was pushed -- the same root as the
0.10.0 round with the sign flipped: prose about the tree's own
publication state freezes at commit time and turns false on
push.  The fix bans the class textually in every official
document (Arabic and English patterns), with a narrow documented
allowlist for dated historical narrative only, and makes both
check-status-truth.py and the STATUS generator refuse it.
Technical deployment prose must keep passing.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def _load_checker():
    spec = importlib.util.spec_from_file_location(
        "check_status_truth",
        ROOT / "scripts" / "check-status-truth.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PublicationClaimTests(unittest.TestCase):
    def test_official_docs_have_no_publication_state_claim(self):
        checker = _load_checker()
        self.assertEqual(
            checker.scan_publication_claims(ROOT), [])

    def test_planted_arabic_claim_fails_scan_doc(self):
        # Killer for m132 (weakening the ar-not-pushed pattern):
        # a planted forbidden phrase in a temporary document must
        # fail the check by name.
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "planted.md"
            doc.write_text(
                "# حالة\n\nالإصدار الحالي عمل محلي لم يُدفع بعد.\n",
                encoding="utf-8")
            result = subprocess.run(
                [sys.executable,
                 str(ROOT / "scripts" / "check-status-truth.py"),
                 "--scan-doc", str(doc)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertIn("ar-not-pushed", result.stderr)

    def test_scan_gate_not_disabled(self):
        # Killer for m133 (scan returning []): a planted claim of
        # the opposite sign must still be reported.
        checker = _load_checker()
        problems = checker.scan_publication_claims_text(
            "الإصدار الحالي 0.10.2 مدفوعة.\n", "planted.md")
        self.assertTrue(problems)
        self.assertIn("ar-pushed", problems[0])

    def test_english_and_head_claims_fail(self):
        checker = _load_checker()
        for phrase in (
                "This release is not pushed yet.",
                "Local work, unpushed.",
                "The project is unpublished.",
                "The repository is published.",
                "git HEAD: abc123",
                "It has not been committed.",
                "Pushing it is a later owner decision.",
                "المستودع منشور على GitHub.",
                "غير منشور بعد.",
                "دفعها قرار مالك لاحق.",
                "الشجرة بلا commits."):
            problems = checker.scan_publication_claims_text(
                phrase + "\n", "planted.md")
            self.assertTrue(problems, phrase)

    def test_technical_deployment_prose_passes(self):
        checker = _load_checker()
        text = (
            "# نشر عملية النواة\n"
            "تُنشر النواة بمستخدم نظام تشغيل مستقل.\n"
            "النسخ المنشورة ونقاط الاتصال لا تضخّم العدد.\n"
            "وضع النشر صف kernel_config.\n"
            "المستأجر والنشر ويمتلك كل قسم عقدة واحدة.\n"
            "دفعة 500 مهمة متزامنة.\n")
        self.assertEqual(
            checker.scan_publication_claims_text(text, "tech.md"),
            [])

    def test_historical_allowlist_is_narrow(self):
        checker = _load_checker()
        dated = ("سرد تاريخي (2026-12-19): كان الإصدار حينها "
                 "لم يُدفع.\n")
        self.assertEqual(
            checker.scan_publication_claims_text(dated, "h.md"),
            [])
        undated = "سرد تاريخي: كان الإصدار حينها لم يُدفع.\n"
        self.assertTrue(
            checker.scan_publication_claims_text(undated, "h.md"))
        # A frozen round record without the marker is not exempt.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "HARDENING_DIRECTIVE.md").write_text(
                "# جولة\n\nالإصدار لم يُدفع.\n", encoding="utf-8")
            problems = checker.scan_publication_claims(root)
            self.assertTrue(
                any("historical marker" in p for p in problems),
                problems)

    def _release(self, tmp: str) -> Path:
        import uao

        report = {
            "kind": "uao_release_check", "ok": True,
            "verdict": "pass", "version": uao.__version__,
            "generated_at": "2026-12-20T00:00:00+00:00",
            "scope": "local-single-host",
            "trust_model": "kernel_trusted_for_execution_humans_ed25519",
            "owner_key_in_process": False,
            "plan_approvals_active": 0,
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
        # L-04: stamp the self-digest as release-check does.
        from uao.release import release_report_digest

        report["digest"] = release_report_digest(report)
        path = Path(tmp) / "release.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def test_gen_status_refuses_claim_and_writes_no_head(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = self._release(tmp)
            status = Path(tmp) / "STATUS.md"
            planted = "# حالة\n\nالإصدار الحالي لم يُدفع.\n"
            status.write_text(planted, encoding="utf-8")
            result = subprocess.run(
                [sys.executable,
                 str(ROOT / "scripts" / "gen-status.py"),
                 "--write", "--status", str(status),
                 "--release", str(release)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 1,
                             result.stdout + result.stderr)
            self.assertEqual(
                status.read_text(encoding="utf-8"), planted)
            # Clean manual section: generation succeeds and the
            # block carries version/scope only, no HEAD line.
            status.write_text("# حالة\n\nنص يدوي.\n",
                              encoding="utf-8")
            result = subprocess.run(
                [sys.executable,
                 str(ROOT / "scripts" / "gen-status.py"),
                 "--write", "--status", str(status),
                 "--release", str(release)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            generated = status.read_text(encoding="utf-8")
            self.assertNotIn("HEAD", generated)
            checker = _load_checker()
            self.assertEqual(
                checker.scan_publication_claims_text(
                    generated, "STATUS.md"), [])


if __name__ == "__main__":
    unittest.main()
