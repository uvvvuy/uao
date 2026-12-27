"""Acceptance tests for the audit on 0.10.21 (M-01/M-02, L-01..L-04).

M-01 (direct handler call) is covered in
tests/adversarial/test_h2_direct_handler.py.  Here:
M-02: every IPv4-embedding IPv6 form in the SSRF guard --
mapped, 6to4, Teredo (server and client), IPv4-compatible,
ISATAP, NAT64, SIIT -- with a private embedded address refused
and the public-embedded verdict stated per form (only ISATAP
under a global prefix is accepted; the translation forms are
refused outright, public embedded address included, a declared
fail-closed trade-off).  Deleting the ISATAP branch or the
whole embedded check must fail these tests (mutations
m275/m276); on 0.10.21 both deletions survived the suite.
L-01: the consume-time ``requested_by in approvers`` check,
isolated from the earlier self-approval defences (m277).
L-02: PBKDF2 600,000 for new writes, 240,000 legacy accepted
at decryption only, every other count refused.
L-04: release.json self-digest; a hand edit fails by name in
both gen-status and check-status-truth.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.errors import ApprovalError, IsolationError, SecretError
from uao.isolation import _embedded_ipv4s, _ip_is_private, resolve_host_checked
from uao.models import Identity
from uao.release import release_report_digest, release_report_digest_problem
from uao.security import ApprovalStore
import uao.vault as vault
from uao.vault import decrypt_blob, encrypt_blob


class SsrfEmbeddedIpv4Tests(unittest.TestCase):
    # (form, address, refused?, embedded IPv4s the guard extracts)
    CASES = (
        ("mapped-private", "::ffff:127.0.0.1", True, ["127.0.0.1"]),
        ("mapped-metadata", "::ffff:169.254.169.254", True,
         ["169.254.169.254"]),
        ("mapped-public", "::ffff:8.8.8.8", True, ["8.8.8.8"]),
        ("6to4-private", "2002:7f00:1::", True, ["127.0.0.1"]),
        ("6to4-metadata", "2002:a9fe:a9fe::", True,
         ["169.254.169.254"]),
        ("6to4-public", "2002:808:808::", True, ["8.8.8.8"]),
        ("teredo-both-private", "2001:0:7f00:1::80ff:fffe", True,
         ["127.0.0.1", "127.0.0.1"]),
        ("teredo-client-private", "2001:0:808:808::80ff:fffe",
         True, ["8.8.8.8", "127.0.0.1"]),
        ("teredo-server-private", "2001:0:7f00:1::f7f7:f7f7",
         True, ["127.0.0.1", "8.8.8.8"]),
        ("teredo-both-public", "2001:0:808:808::f7f7:f7f7", True,
         ["8.8.8.8", "8.8.8.8"]),
        ("compatible-private", "::7f00:1", True, ["127.0.0.1"]),
        ("compatible-metadata", "::a9fe:a9fe", True,
         ["169.254.169.254"]),
        ("compatible-public", "::808:808", True, ["8.8.8.8"]),
        # ISATAP: the one form whose wrapper is ordinary global
        # unicast, so the embedded check is the only thing
        # refusing a private endpoint; public is accepted.
        ("isatap-private", "2600::5efe:7f00:1", True, ["127.0.0.1"]),
        ("isatap-metadata", "2600::5efe:a9fe:a9fe", True,
         ["169.254.169.254"]),
        ("isatap-cgnat", "2600::5efe:6440:1", True, ["100.64.0.1"]),
        ("isatap-public", "2600::5efe:808:808", False, ["8.8.8.8"]),
        ("nat64-private", "64:ff9b::7f00:1", True, []),
        ("nat64-public", "64:ff9b::808:808", True, []),
        ("nat64-local-private", "64:ff9b:1::7f00:1", True, []),
        ("nat64-local-public", "64:ff9b:1::808:808", True, []),
        ("siit-private", "::ffff:0:7f00:1", True, []),
        ("siit-metadata", "::ffff:0:a9fe:a9fe", True, []),
        ("siit-public", "::ffff:0:808:808", True, []),
    )

    def test_every_embedded_form_private_refused_public_stated(self):
        for form, address, refused, embedded in self.CASES:
            with self.subTest(form=form, address=address):
                self.assertEqual(
                    [str(ip) for ip in _embedded_ipv4s(
                        ipaddress.ip_address(address))],
                    embedded)
                self.assertEqual(_ip_is_private(address), refused)

    def test_isatap_private_refused_at_resolver_entry(self):
        # The guard's public entry, not only the helper.
        # Deleting the ISATAP branch (m275) or the whole
        # embedded check (m276) turns the refusals into
        # acceptances and fails here.
        for address in ("2600::5efe:7f00:1",
                        "2600::5efe:a9fe:a9fe"):
            with self.subTest(address=address):
                with self.assertRaises(IsolationError):
                    resolve_host_checked(
                        address, 443, allow_private=False)
        self.assertEqual(
            resolve_host_checked(
                "2600::5efe:808:808", 443, allow_private=False),
            ["2600::5efe:808:808"])


class ConsumeSelfApprovalTests(unittest.TestCase):
    """L-01: isolate security.py's consume-time check.

    The approval record is made to look exactly like a legacy /
    tampered row that already passed (or bypassed) the earlier
    defences: status approved, unexpired, digest matching, and
    enough approvers -- with the requester among them.  Only
    ``requested_by in approvers`` at consume time can refuse;
    deleting that clause (m277) lets the consume succeed.
    """

    def _approved(self, store: ApprovalStore, *,
                  required: int = 1):
        approval = store.request(
            action_digest="sha256:" + "a" * 64,
            requested_by="requester-1",
            summary="isolated consume check",
            required_approvals=required)
        store.approve(
            approval.id,
            approver=Identity(id="approver-1", kind="human"))
        if required == 2:
            store.approve(
                approval.id,
                approver=Identity(id="approver-2", kind="human"))
        self.assertEqual(approval.status, "approved")
        return approval

    def test_consume_refuses_requester_among_approvers(self):
        store = ApprovalStore(simulated=True)
        approval = self._approved(store)
        approval.approvers = ("requester-1",)
        approval.approver = "requester-1"
        with self.assertRaises(ApprovalError) as caught:
            store.consume(approval.id,
                          action_digest=approval.action_digest)
        self.assertIn("distinct human approver",
                      str(caught.exception))
        self.assertEqual(approval.status, "approved")
        approval = self._approved(store)
        approval.approvers = ()
        approval.approver = "requester-1"
        with self.assertRaises(ApprovalError):
            store.consume(approval.id,
                          action_digest=approval.action_digest)
        approval = self._approved(store, required=2)
        approval.approvers = ("requester-1", "approver-2")
        approval.approver = "approver-2"
        with self.assertRaises(ApprovalError):
            store.consume(approval.id,
                          action_digest=approval.action_digest,
                          required_approvals=2)
        self.assertEqual(approval.status, "approved")
        approval = self._approved(store)
        consumed = store.consume(
            approval.id, action_digest=approval.action_digest)
        self.assertEqual(consumed.status, "consumed")


class Pbkdf2IterationsTests(unittest.TestCase):
    PASSWORD = b"correct horse battery staple 42"

    def test_new_writes_use_600k_and_round_trip(self):
        blob = encrypt_blob(self.PASSWORD, b"secret-value",
                            aad=b"ref")
        self.assertEqual(blob["iterations"], "600000")
        self.assertEqual(
            decrypt_blob(self.PASSWORD, blob, aad=b"ref"),
            b"secret-value")

    def test_legacy_240k_blob_still_decrypts(self):
        original = vault._PBKDF2_ITERATIONS
        vault._PBKDF2_ITERATIONS = 240_000
        try:
            legacy = encrypt_blob(self.PASSWORD, b"old-secret",
                                  aad=b"ref")
        finally:
            vault._PBKDF2_ITERATIONS = original
        self.assertEqual(legacy["iterations"], "240000")
        self.assertEqual(
            decrypt_blob(self.PASSWORD, legacy, aad=b"ref"),
            b"old-secret")
        tampered = dict(legacy, iterations="600000")
        with self.assertRaises(SecretError):
            decrypt_blob(self.PASSWORD, tampered, aad=b"ref")

    def test_other_iteration_counts_refused(self):
        blob = encrypt_blob(self.PASSWORD, b"secret-value",
                            aad=b"ref")
        for count in ("1", "239999", "240001", "599999",
                      "600001", "0600000", "600000 ", "", 600000,
                      None):
            with self.subTest(iterations=count):
                tampered = dict(blob, iterations=count)
                with self.assertRaises(SecretError) as caught:
                    decrypt_blob(self.PASSWORD, tampered,
                                 aad=b"ref")
                self.assertIn("unsupported or tampered",
                              str(caught.exception))


class ReleaseDigestTests(unittest.TestCase):
    def _report(self) -> dict:
        report = {
            "kind": "uao_release_check",
            "generated_at": "2026-12-27T00:00:00+00:00",
            "version": "0.10.22",
            "ok": True,
            "verdict": "pass",
            "stages": [{"name": "unit_tests", "ok": True,
                        "report": {"tests_run": 4242}}],
        }
        report["digest"] = release_report_digest(report)
        return report

    def test_digest_ignores_generated_at_and_names_tamper(self):
        report = self._report()
        self.assertIsNone(release_report_digest_problem(report))
        restamped = dict(report,
                         generated_at="2026-12-28T00:00:00+00:00")
        self.assertIsNone(
            release_report_digest_problem(restamped))
        edited = json.loads(json.dumps(report))
        edited["stages"][0]["report"]["tests_run"] = 9999
        problem = release_report_digest_problem(edited)
        self.assertIn("release.json digest mismatch", problem)
        unsigned = {k: v for k, v in report.items()
                    if k != "digest"}
        self.assertIn("no self-digest",
                      release_report_digest_problem(unsigned))

    def test_gen_status_and_checker_refuse_hand_edited_release(self):
        import uao

        report = {
            "kind": "uao_release_check", "ok": True,
            "verdict": "pass", "version": uao.__version__,
            "generated_at": "2026-12-27T00:00:00+00:00",
            "scope": "local-single-host",
            "trust_model":
                "kernel_trusted_for_execution_humans_ed25519",
            "owner_key_in_process": False,
            "plan_approvals_active": 0,
            "plan_approvals_revoked": 0,
            "human_key_algs": {"ed25519-sshsig": 2},
            "hmac_only_purposes": ["admin_join"],
            "authority_fields_unattacked": 0,
            "gate_state_classification": "simulated",
            "human_path_proven": False,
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
        report["digest"] = release_report_digest(report)
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "STATUS.md"
            status.write_text("# حالة\n\nنص يدوي.\n",
                              encoding="utf-8")
            release = Path(tmp) / "release.json"
            edited = json.loads(json.dumps(report))
            edited["stages"][0]["report"]["tests_run"] = 99999
            release.write_text(json.dumps(edited),
                               encoding="utf-8")
            gen = subprocess.run(
                [sys.executable,
                 str(ROOT / "scripts" / "gen-status.py"),
                 "--write", "--status", str(status),
                 "--release", str(release)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(gen.returncode, 1,
                             gen.stdout + gen.stderr)
            self.assertIn("digest mismatch", gen.stderr)
            self.assertEqual(status.read_text(encoding="utf-8"),
                             "# حالة\n\nنص يدوي.\n")
            check = subprocess.run(
                [sys.executable,
                 str(ROOT / "scripts" / "check-status-truth.py"),
                 "--status", str(status),
                 "--release", str(release),
                 "--root", str(ROOT)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(check.returncode, 1,
                             check.stdout + check.stderr)
            self.assertIn("digest mismatch",
                          check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
