"""Acceptance tests for the full adversarial audit of 0.10.11.

Each class names the finding it guards (H-01, M-01..M-05,
L-01..L-09).  Mutations for the new/changed security checks are
registered in tests/mutations.json with these tests as killers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import sys
import tempfile
import time
import unittest
import warnings
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tests._support import promote_to_enabled
from uao.canonical import weak_key_marker
from uao.errors import (
    SecretError,
    StorageError,
    UnknownOutcomeBlocked,
    UnknownOutcomeError,
    ValidationError,
)
from uao.gateway import ToolGateway
from uao.isolation import IsolationError, resolve_host_checked
from uao.kernel import Kernel
from uao.models import (
    Component,
    ComponentKind,
    ContextPack,
    CredentialRef,
    Identity,
    Operation,
    Provider,
    SideEffect,
)
from uao.ops import gate_report, health_report
from uao.registry import CapabilityRegistry
from uao.security import ApprovalStore, AuditLog, DelegationAuthority
from uao.storage import SQLiteStore


def _production_state(root: Path) -> str:
    """A non-simulated state with an enrolled human owner."""
    state = str(root / "state.db")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        store = SQLiteStore(state)
        try:
            kernel = Kernel(store, simulated=False)
            kernel.enroll_first_admin(
                "vooo", controller="person-vooo",
                key_bytes=secrets.token_bytes(32),
                single_operator=True)
        finally:
            store.close()
    return state


def _event_count(state: str) -> int:
    conn = sqlite3.connect(state)
    try:
        return int(conn.execute(
            "SELECT COUNT(*) FROM audit_events").fetchone()[0])
    finally:
        conn.close()


class H01SimulatedOnProductionTests(unittest.TestCase):
    def test_plan_demo_refuses_production_state_no_events_written(self):
        from uao.scenarios import build_universal_system, run_acceptance

        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            before = _event_count(state)
            self.assertGreater(before, 0)
            with self.assertRaises(StorageError) as caught:
                run_acceptance(state)
            self.assertIn("simulated profile refused",
                          str(caught.exception))
            self.assertIn("non_simulated", str(caught.exception))
            self.assertEqual(_event_count(state), before)
            # The class, not the command: every simulated builder.
            with self.assertRaises(StorageError):
                build_universal_system(state)
            from uao.demo import build_demo_system
            with self.assertRaises(StorageError):
                build_demo_system(state)
            self.assertEqual(_event_count(state), before)
            with SQLiteStore(state, read_only=True) as store:
                summary = store.summary()
            self.assertEqual(summary["state_classification"],
                             "non_simulated")
            self.assertEqual(
                summary["state_classification_pinned"],
                "non_simulated")
            self.assertFalse(summary["simulated_contamination"])

    def test_plan_demo_on_new_simulated_state_still_works(self):
        from uao.scenarios import run_acceptance

        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "demo.db")
            report = run_acceptance(state)
            self.assertEqual(report["final_status"], "succeeded")
            with SQLiteStore(state, read_only=True) as store:
                summary = store.summary()
            self.assertEqual(summary["state_classification"],
                             "simulated")
            self.assertEqual(
                summary["state_classification_pinned"], "simulated")

    def test_contaminated_state_red_alert_and_gate_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = _production_state(Path(tmp))
            # Simulate the 0.10.11 contamination directly in the
            # audit chain: simulated artefacts in a production file.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                store = SQLiteStore(state)
                try:
                    log = AuditLog(store)
                    log.append(
                        "grant.issued_simulated", actor="vooo",
                        subject="grant-x", payload={})
                    log.append(
                        "principal.enrolled_simulated_wrapper",
                        actor="kernel", subject="runtime:reference",
                        payload={})
                finally:
                    store.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "simulated_contamination",
                [a["code"] for a in health["alerts"]
                 if a["level"] == "critical"])
            gate = gate_report(state_path=state)
            checks = {c["name"]: c for c in gate["checks"]}
            self.assertEqual(
                checks["simulated_contamination"]["status"], "fail")
            self.assertFalse(gate["ok"])


class M01Nat64SsrfTests(unittest.TestCase):
    def test_nat64_and_embedded_forms_refused(self):
        for host in (
                "64:ff9b::7f00:1",          # NAT64 -> 127.0.0.1
                "64:ff9b::a9fe:a9fe",       # NAT64 -> metadata
                "64:ff9b::808:808",         # NAT64 -> public: still
                                            # refused by prefix
                "64:ff9b:1::7f00:1",        # local-use NAT64
                "64:ff9b:1:0:0:0:7f00:1",
                "::ffff:127.0.0.1",         # mapped
                "2002:7f00:1::",            # 6to4 loopback
                "2002:a9fe:a9fe::",         # 6to4 metadata
                "::7f00:1",                 # compatible
                # Isolation (0.10.13): site-local fec0::/10 is
                # refused only by the _REFUSED_NETWORKS prefix
                # check; NAT64/SIIT are also is_reserved, which
                # masked mutation m190 (disabling the prefix
                # check survived on the NAT64 forms alone).
                "fec0::1",
        ):
            with self.subTest(host=host):
                with self.assertRaises(IsolationError):
                    resolve_host_checked(
                        host, 80, allow_private=False)


class _GateStateMixin:
    def gate_with(self, state: dict) -> dict:
        health = {"state": state, "alerts": [], "healthy": True}
        with mock.patch("uao.ops.health_report", return_value=health):
            return gate_report(state_path="/nonexistent/state.db")

    @staticmethod
    def base_state(**overrides) -> dict:
        state = {
            "audit_chain_valid": True,
            "audit_events": 10,
            "state_classification": "non_simulated",
            "simulated_contamination": False,
            "simulated_event_count": 0,
            "simulated_event_types": {},
            "simulated_wrapper_principals": [],
            "enrolled_wrapper_principals": ["runtime:service"],
            "wrappers_without_peercred": [],
            "owner_key_in_process": False,
            "deployment_mode": "multi_admin",
            "approval_independence": "quorum_os_separated",
            "human_key_algs": {"ed25519-sshsig": 2},
        }
        state.update(overrides)
        return state


class M02SodAllowlistTests(_GateStateMixin, unittest.TestCase):
    def test_allowlist_fail_closed(self):
        cases = {
            "quorum_os_separated": "pass",
            "single_operator": "warn",
            "quorum_declared": "warn",
            "simulated": "fail",   # on a non-simulated state
            "quorum": "fail",
            "bogus": "fail",
            None: "fail",
            "": "fail",
        }
        for grade, expected in cases.items():
            with self.subTest(grade=grade):
                gate = self.gate_with(self.base_state(
                    approval_independence=grade))
                check = next(c for c in gate["checks"]
                             if c["name"] == "sod_independence")
                self.assertEqual(check["status"], expected)
                self.assertNotIn("deployment_mode=quorum",
                                 check["detail"])
        # Labelled simulated state passes, labelled as such.
        gate = self.gate_with(self.base_state(
            approval_independence="simulated",
            state_classification="simulated"))
        check = next(c for c in gate["checks"]
                     if c["name"] == "sod_independence")
        self.assertEqual(check["status"], "pass")
        self.assertIn("simulated", check["detail"])


class M05VacuousGateTests(_GateStateMixin, unittest.TestCase):
    def test_zero_counts_are_not_applicable_not_pass(self):
        gate = self.gate_with(self.base_state(
            audit_events=0,
            human_key_algs={},
            enrolled_wrapper_principals=[],
            approval_independence="simulated",
            state_classification="simulated"))
        checks = {c["name"]: c["status"] for c in gate["checks"]}
        self.assertEqual(checks["human_key_algs"], "not_applicable")
        self.assertEqual(checks["wrapper_peercred"], "not_applicable")
        self.assertEqual(checks["audit_chain"], "not_applicable")
        self.assertEqual(
            checks["owner_key_delegation"], "not_applicable")
        self.assertEqual(
            checks["simulated_contamination"], "not_applicable")

    def test_release_gate_accepts_only_named_not_applicable(self):
        from uao.release import _gate_ok
        base = {"checks": [
            {"name": "audit_chain", "status": "pass"},
            {"name": "simulated_contamination",
             "status": "not_applicable"},
            {"name": "wrapper_peercred", "status": "not_applicable"},
            {"name": "human_key_algs", "status": "not_applicable"},
        ]}
        self.assertTrue(_gate_ok(base, test_count=1))
        for name in ("audit_chain", "unit_tests", "acceptance"):
            bad = {"checks": [
                {"name": "audit_chain", "status": "pass"},
                {"name": name, "status": "not_applicable"}]}
            self.assertFalse(_gate_ok(bad, test_count=1), name)

    def test_simulated_wrapper_in_production_fails_peercred(self):
        gate = self.gate_with(self.base_state(
            simulated_wrapper_principals=["runtime:reference"],
            simulated_contamination=True,
            simulated_event_count=3))
        checks = {c["name"]: c["status"] for c in gate["checks"]}
        self.assertEqual(checks["wrapper_peercred"], "fail")
        self.assertEqual(checks["simulated_contamination"], "fail")
        self.assertFalse(gate["ok"])


class M03UnknownOutcomeResourceTests(unittest.TestCase):
    def test_argument_edit_blocked_until_reconciliation(self):
        registry = CapabilityRegistry()
        registry.register(Component(
            id="tool.flaky", kind=ComponentKind.TOOL, name="Flaky",
            version="1.0.0",
            operations=(Operation(
                id="send", component_id="tool.flaky", name="Send",
                side_effect=SideEffect.EXTERNAL_WRITE,
                approval_required=True,
                resource_template="external/message"),)))
        promote_to_enabled(registry, "tool.flaky",
                           actor="simulated-test")
        authority = DelegationAuthority()
        gateway = ToolGateway(
            registry, approvals=ApprovalStore(simulated=True),
            authority=authority)
        calls = {"count": 0}

        def handler(arguments):
            calls["count"] += 1
            raise UnknownOutcomeError("dropped after dispatch")

        gateway.register_handler("tool.flaky:send", handler)
        owner = Identity("owner", "user")
        agent = Identity("agent", "agent")
        context = ContextPack(
            id="ctx", goal="send",
            allowed_operations=frozenset({"tool.flaky:send"}),
            allowed_resources=("external/*",),
            policy_profile="approved_write")
        grant = authority.issue_root(
            issuer=owner, subject=agent.id,
            operations=frozenset({"tool.flaky:send"}),
            resources=("external/*",))

        def execute(body: str, key: str):
            digest = gateway.action_digest_for(
                actor=agent, context=context,
                component_id="tool.flaky", operation_id="send",
                resource="external/message",
                arguments={"body": body}, idempotency_key=key)
            approval = gateway.approvals.request(
                action_digest=digest, requested_by=agent.id,
                summary="send")
            gateway.approvals.approve(
                approval.id, approver=Identity("human", "human"))
            return gateway.execute(
                actor=agent, context=context, grant=grant,
                component_id="tool.flaky", operation_id="send",
                arguments={"body": body},
                resource="external/message",
                idempotency_key=key, approval_id=approval.id)

        with self.assertRaises(UnknownOutcomeBlocked):
            execute("hi", "k1")
        self.assertEqual(calls["count"], 1)
        # The auditor's edits: trailing space and case change, new
        # keys -- both blocked at resource+operation level.
        for body, key in (("hi ", "k2"), ("HI", "k3"),
                          ("something else", "k4")):
            with self.subTest(body=body):
                with self.assertRaises(UnknownOutcomeBlocked):
                    execute(body, key)
        self.assertEqual(calls["count"], 1)


class M04VaultMacTests(unittest.TestCase):
    def test_tampered_ciphertext_fails_mac_specifically(self):
        from uao.vault import decrypt_blob, encrypt_blob

        blob = encrypt_blob(b"correct horse battery staple 42",
                            b"SECRET-VALUE")
        raw = bytearray(base64.urlsafe_b64decode(blob["ciphertext"]))
        raw[0] ^= 1
        tampered = dict(blob)
        tampered["ciphertext"] = base64.urlsafe_b64encode(
            bytes(raw)).decode("ascii")
        with self.assertRaises(SecretError) as caught:
            decrypt_blob(b"correct horse battery staple 42", tampered)
        # The MAC message specifically, not corrupt-JSON fallout:
        # without the MAC check this returns b"RECRET-VALUE".
        self.assertIn("vault unlock failed", str(caught.exception))
        with self.assertRaises(SecretError) as caught:
            decrypt_blob(b"wrong password entirely 42", blob)
        self.assertIn("vault unlock failed", str(caught.exception))


class L01WeakKeyTests(unittest.TestCase):
    def test_auditor_values_refused_passphrase_passes(self):
        for key in (b"administrator2026!!", b"mustang1969mustang",
                    b"Tr0ub4dor&3Tr0ub4dor",
                    b"companyname-api-key-2026",
                    b"uao-operator-key-0001",
                    b"1111222233334444"):
            with self.subTest(key=key):
                self.assertIsNotNone(weak_key_marker(key), key)
        # A real passphrase of unrelated words is not refused.
        self.assertIsNone(
            weak_key_marker(b"correcthorsebatterystaple"))

    def test_minimum_lengths_raised(self):
        from uao.cluster import ClusterCoordinator
        from uao.service import ApiIdentity

        with self.assertRaises(ValidationError):
            ApiIdentity("operator-1", b"Xk9Qw8Er7Ty6Ui5Op4As3Df",
                        frozenset({"operator"}))  # 23 bytes
        ApiIdentity("operator-1", b"Xk9Qw8Er7Ty6Ui5Op4As3DfG",
                    frozenset({"operator"}))      # 24 bytes
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValidationError):
                ClusterCoordinator(
                    Path(tmp) / "c.db",
                    operator_key=b"Xk9Qw8Er7Ty6Ui5Op4As3Df")  # 23


class L02ServiceSignatureTests(unittest.TestCase):
    def _service(self, tmp: str):
        from uao.service import ApiIdentity, ServiceConfig, UaoService

        key = b"Xk9Qw8Er7Ty6Ui5Op4As3DfGhJkLzXcVbN"
        service = UaoService(ServiceConfig(
            state_path=str(Path(tmp) / "state.db"),
            identities={"operator-1": ApiIdentity(
                "operator-1", key, frozenset({"operator"}))}))
        return service, key

    def test_v1_and_missing_audience_refused(self):
        from uao.service import signed_headers

        with tempfile.TemporaryDirectory() as tmp:
            service, key = self._service(tmp)
            # Legacy v1 signature, no audience: refused.
            ts = str(int(time.time()))
            nonce = "nonce-v1-123456"
            body = b""
            v1 = hmac.new(
                key,
                f"GET\n/api/capabilities\n{ts}\n{nonce}\n"
                f"{hashlib.sha256(body).hexdigest()}".encode(),
                hashlib.sha256).hexdigest()
            with self.assertRaises(Exception):
                service.authenticate(
                    method="GET", path="/api/capabilities",
                    headers={
                        "X-UAO-Identity": "operator-1",
                        "X-UAO-Timestamp": ts,
                        "X-UAO-Nonce": nonce,
                        "X-UAO-Signature": v1,
                        "Content-Type": "application/json",
                    }, body=body)
            # v2 without audience: refused even correctly signed.
            headers = signed_headers(
                "operator-1", key, method="GET",
                path="/api/capabilities", audience="127.0.0.1:8765")
            del headers["X-UAO-Audience"]
            with self.assertRaises(Exception):
                service.authenticate(
                    method="GET", path="/api/capabilities",
                    headers=headers, body=b"")
            # Correctly v2-signed over an EMPTY audience, header
            # absent: refused for the missing audience itself,
            # not merely a signature mismatch (kills m196).
            from uao.service import sign_request
            ts = str(int(time.time()))
            nonce = "nonce-empty-audience-1"
            sig = sign_request(
                key, method="GET", path="/api/capabilities",
                timestamp=ts, nonce=nonce, body=b"",
                content_type="application/json", audience="")
            with self.assertRaises(Exception) as ctx:
                service.authenticate(
                    method="GET", path="/api/capabilities",
                    headers={
                        "X-UAO-Identity": "operator-1",
                        "X-UAO-Timestamp": ts,
                        "X-UAO-Nonce": nonce,
                        "X-UAO-Signature": sig,
                        "Content-Type": "application/json",
                    }, body=b"")
            self.assertIn("audience required", str(ctx.exception))
            # signed_headers itself requires an audience.
            with self.assertRaises(ValidationError):
                signed_headers(
                    "operator-1", key, method="GET",
                    path="/api/capabilities", audience="")
            # Correct audience passes.
            headers = signed_headers(
                "operator-1", key, method="GET",
                path="/api/capabilities", audience="127.0.0.1:8765")
            identity = service.authenticate(
                method="GET", path="/api/capabilities",
                headers={**headers, "Host": "127.0.0.1:8765"},
                body=b"")
            self.assertEqual(identity.id, "operator-1")


class L04GoalReviewTests(unittest.TestCase):
    def test_goal_review_without_state_clear_error(self):
        from uao.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            goal = Path(tmp) / "goal.json"
            goal.write_text("{}", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(["goal-review", str(goal)])
            self.assertEqual(rc, 1)
            self.assertIn("goal-review requires --state",
                          out.getvalue())
            self.assertNotIn("TypeError", out.getvalue())


class L05TableMacTests(unittest.TestCase):
    def test_tamper_and_insert_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.db")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(state) as store:
                    store.save_provider(Provider(
                        id="provider-1", name="P"))
                    store.save_credential_ref(CredentialRef(
                        id="cred-1", vault_ref="secret://k"))
                    store.insert_record("signed_nonces", {
                        "id": "signer:approval:nonce-1",
                        "signer_id": "signer"})
            conn = sqlite3.connect(state)
            conn.execute(
                "INSERT INTO credential_refs(id, payload_json, mac) "
                "VALUES('cred-forged', ?, '')",
                (json.dumps({"id": "cred-forged",
                             "vault_ref": "secret://evil",
                             "scopes": []}),))
            conn.commit()
            conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "authority_mac_invalid",
                [a["code"] for a in health["alerts"]])

    def test_signed_nonces_deletion_detected_by_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.db")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(state) as store:
                    store.insert_record("signed_nonces", {
                        "id": "signer:approval:nonce-1",
                        "signer_id": "signer"})
            conn = sqlite3.connect(state)
            conn.execute("DELETE FROM signed_nonces")
            conn.commit()
            conn.close()
            health = health_report(state)
            self.assertFalse(health["healthy"])
            self.assertIn(
                "signed_nonces_anchor_mismatch",
                [a["code"] for a in health["alerts"]])
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaises(StorageError):
                    SQLiteStore(state)


class L08L09ReportingTests(unittest.TestCase):
    def test_benchmark_description_says_simulated(self):
        from uao.benchmark import REFERENCE_TASKS

        task = next(t for t in REFERENCE_TASKS
                    if t.id == "approved_reversible_write")
        self.assertIn("موافقة محاكاة", task.description_ar)
        self.assertIn("ليست موافقة بشرية", task.description_ar)

    def test_cluster_p99_labelled_as_sample_max(self):
        from uao.cluster import format_cluster_ar

        text = format_cluster_ar({
            "ok": True, "scope_ar": "", "nodes": 3,
            "killed_node": "node-1", "effect_count": 1,
            "load_completed": 24, "load_tasks": 24,
            "latency_ms": {
                "p95": 10.0, "p99": 12.0, "samples": 24,
                "p99_note_ar": "p99 على 24 عينة بطريقة "
                               "nearest-rank يساوي max العينة نفسه"},
            "audit": {}, "checks": {}, "limits_ar": []})
        self.assertIn("max العينة", text)

    def test_tree_fingerprint_excludes_release_and_status_block(self):
        from uao.release import tree_fingerprint

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("one", encoding="utf-8")
            (root / "STATUS.md").write_text(
                "manual\n<!-- GENERATED:BEGIN -->\nold\n"
                "<!-- GENERATED:END -->\n", encoding="utf-8")
            first = tree_fingerprint(root)
            (root / "release.json").write_text(
                "{}", encoding="utf-8")
            (root / "STATUS.md").write_text(
                "manual\n<!-- GENERATED:BEGIN -->\nnew numbers\n"
                "<!-- GENERATED:END -->\n", encoding="utf-8")
            self.assertEqual(tree_fingerprint(root), first)
            (root / "a.txt").write_text("two", encoding="utf-8")
            self.assertNotEqual(tree_fingerprint(root), first)


if __name__ == "__main__":
    unittest.main()
