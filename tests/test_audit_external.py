"""Round-6 Q2 unit tests: backing table completeness, chain,
unbacked/HMAC naming, anchors, superseded-by-rotation export.

The kernel-level acceptance is F3-F6/F10 in
tests/adversarial/test_round6.py; these pin the table and the
verifier semantics directly.
"""

from __future__ import annotations

import ast
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.audit import (  # noqa: E402
    AUTHORITY_EVENT_BACKING, NON_AUTHORITY_EVENT_TYPES,
    export_audit, sign_anchor, verify_external)
from uao.canonical import digest  # noqa: E402

GENESIS = "sha256:" + "0" * 64


def _event(sequence, event_type, *, actor="vooo", subject="x",
           payload=None, previous=GENESIS):
    payload = payload or {}
    occurred = "2026-12-19T00:00:00Z"
    return {
        "row": "audit_event", "sequence": sequence,
        "event_type": event_type, "actor": actor,
        "subject": subject, "payload": payload,
        "previous_digest": previous, "occurred_at": occurred,
        "event_digest": digest({
            "sequence": sequence, "event_type": event_type,
            "actor": actor, "subject": subject, "payload": payload,
            "previous_digest": previous, "occurred_at": occurred}),
    }


class BackingTableTests(unittest.TestCase):
    def test_directive_authority_events_have_backing_rows(self):
        for event_type in (
                "grant.issued", "context.registered", "actor.bound",
                "actor_session.opened", "tool_call.intent_recorded",
                "reconciliation.resolved", "principal.enrolled"):
            self.assertIn(event_type, AUTHORITY_EVENT_BACKING)

    def test_every_audit_append_literal_is_classified(self):
        """A new authority event without a backing row fails."""
        found = set()
        for path in (ROOT / "src" / "uao").rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                is_append = isinstance(func, ast.Attribute) \
                    and func.attr == "append" \
                    and isinstance(func.value, ast.Attribute) \
                    and func.value.attr == "audit"
                candidates = []
                if is_append and node.args:
                    candidates.append(node.args[0])
                for keyword in node.keywords:
                    if keyword.arg in ("audit_event", "event_type"):
                        candidates.append(keyword.value)
                for candidate in candidates:
                    for sub in ast.walk(candidate):
                        if isinstance(sub, ast.Constant) \
                                and isinstance(sub.value, str) \
                                and "." in sub.value:
                            found.add(sub.value)
        classified = set(AUTHORITY_EVENT_BACKING) \
            | set(NON_AUTHORITY_EVENT_TYPES)
        unclassified = {
            name for name in found
            if name not in classified
            and not name.startswith("external.")}
        self.assertEqual(unclassified, set(),
                         "unclassified audit event types: "
                         f"{sorted(unclassified)}")


class VerifyExternalUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        # Allowed signers must parse; use a real generated key
        # only where a signature is checked.  For chain/unbacked
        # cases any valid Ed25519 pubkey line suffices.
        import subprocess
        key = self.root / "owner"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key)],
            check=True, capture_output=True)
        self.key = key
        self.allowed = self.root / "allowed"
        self.allowed.write_text(
            "vooo " + Path(str(key) + ".pub").read_text(),
            encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def verify(self, rows, *args, **kwargs):
        export = self.root / "e.jsonl"
        export.write_text(
            "".join(json.dumps(r) + "\n" for r in rows),
            encoding="utf-8")
        return verify_external(
            str(self.allowed), str(export), *args, **kwargs)

    def test_fabricated_event_breaks_chain_named(self):
        report = self.verify([{
            "row": "audit_event", "sequence": 99999,
            "event_type": "grant.issued", "actor": "vooo",
            "subject": "grant-fabricated",
            "payload": {"operations": ["*"],
                        "issued_via": "owner_envelope"},
            "event_digest": "00", "previous_digest": "ff",
            "occurred_at": "2026-12-19T00:00:00Z"}])
        self.assertFalse(report["ok"])
        self.assertFalse(report["chain_ok"])
        self.assertTrue(any(
            "audit chain broken at sequence 99999" in f
            for f in report["failures"]), report)

    def test_unbacked_grant_event_named(self):
        event = _event(
            1, "grant.issued", subject="grant-1",
            payload={"issued_via": "plan_approval:plan-approval-x"})
        report = self.verify([event])
        self.assertFalse(report["ok"])
        self.assertGreaterEqual(report["unbacked"], 1)
        self.assertTrue(any(
            "unbacked authority event grant.issued" in f
            and "issued_via plan_approval:plan-approval-x not found"
            in f for f in report["failures"]), report)

    def test_hmac_artifact_named_never_ok(self):
        approval = {"row": "approval", "id": "approval-1",
                    "status": "consumed", "action_digest": "sha256:x"}
        artifact = {
            "row": "authority_artifact", "kind": "approval",
            "subject_id": "approval-1", "purpose": "approval",
            "signer_id": "approver-1",
            "envelope": {"algorithm": "HMAC-SHA256",
                         "signer_id": "approver-1",
                         "purpose": "approval",
                         "payload": {"approval_id": "approval-1"},
                         "signature": "00" * 32}}
        event = _event(
            1, "tool_call.intent_recorded", actor="agent-a",
            subject="op", payload={"approval_id": "approval-1",
                                   "action_digest": "sha256:x"})
        report = self.verify([event, approval, artifact])
        self.assertFalse(report["ok"])
        self.assertEqual(report["hmac_backed_human_artifacts"], 1)
        self.assertEqual(report["unbacked"], 0, report)
        declared = self.verify(
            [event, approval, artifact], allow_hmac_humans=True)
        self.assertFalse(declared["ok"])
        self.assertTrue(declared["ok_with_declared_hmac"])

    def test_anchor_behind_and_hmac_anchor_labelled(self):
        state = self.root / "state.db"
        db = sqlite3.connect(state)
        db.execute(
            "CREATE TABLE audit_events (sequence INTEGER PRIMARY "
            "KEY, event_digest TEXT, payload_json TEXT)")
        events = []
        previous = GENESIS
        for seq in (1, 2, 3):
            event = _event(seq, "tool_call.succeeded",
                           previous=previous)
            events.append(event)
            previous = event["event_digest"]
            db.execute(
                "INSERT INTO audit_events VALUES (?, ?, ?)",
                (seq, event["event_digest"], json.dumps(event)))
        db.commit()
        db.close()
        anchor = self.root / "anchor.json"
        result = sign_anchor(
            str(state), signer_id="vooo", key_file=str(self.key),
            out_path=str(anchor))
        self.assertEqual(result["event_count"], 3)
        text = anchor.read_text(encoding="utf-8")
        self.assertIn("uao-audit-anchor", text)
        self.assertIn("ed25519", text.lower())
        honest = self.verify(events, anchor_paths=[str(anchor)])
        self.assertTrue(honest["ok"], honest)
        truncated = self.verify(
            events[:2], anchor_paths=[str(anchor)])
        self.assertFalse(truncated["ok"])
        self.assertTrue(any(
            "export head is behind owner anchor" in f
            for f in truncated["failures"]), truncated)
        # Declared HMAC anchor: labelled, never an owner anchor.
        hmac_key = self.root / "hmac.key"
        hmac_key.write_text("ab" * 32 + "\n", encoding="utf-8")
        hmac_key.chmod(0o600)
        hmac_anchor = self.root / "anchor-hmac.json"
        sign_anchor(
            str(state), signer_id="vooo", key_file=str(hmac_key),
            out_path=str(hmac_anchor), anchor_alg="hmac_local")
        self.assertIn('"anchor_alg": "hmac_local"',
                      hmac_anchor.read_text(encoding="utf-8"))
        report = self.verify(events, anchor_paths=[str(hmac_anchor)])
        self.assertFalse(report["ok"])
        self.assertTrue(any(
            "anchor_alg: hmac_local" in f
            for f in report["failures"]), report)
        declared = self.verify(
            events, anchor_paths=[str(hmac_anchor)],
            allow_hmac_humans=True)
        self.assertFalse(declared["ok"])
        self.assertTrue(declared["ok_with_declared_hmac"], declared)

    def test_superseded_enrollment_not_exported_as_live_hmac(self):
        state = self.root / "state2.db"
        db = sqlite3.connect(state)
        db.execute(
            "CREATE TABLE principals (id TEXT PRIMARY KEY, "
            "payload_json TEXT, wrapped_key_json TEXT, mac TEXT)")
        db.execute(
            "CREATE TABLE authority_artifacts (id TEXT PRIMARY "
            "KEY, payload_json TEXT, mac TEXT)")
        db.execute(
            "CREATE TABLE audit_events (sequence INTEGER PRIMARY "
            "KEY, event_digest TEXT, payload_json TEXT)")
        principal = {"id": "vooo", "kind": "human",
                     "key_alg": "ed25519-sshsig",
                     "public_key": "11" * 32, "roles": ["owner"],
                     "status": "active", "trust": "enrolled"}
        db.execute("INSERT INTO principals VALUES (?, ?, '', '')",
                   ("vooo", json.dumps(principal)))
        artifact = {
            "id": "a1", "kind": "principal_enrollment",
            "subject_id": "approver-1", "purpose": "principal_enroll",
            "signer_id": "vooo", "algorithm": "HMAC-SHA256",
            "envelope": {"algorithm": "HMAC-SHA256",
                         "signer_id": "vooo",
                         "purpose": "principal_enroll",
                         "payload": {"principal_id": "approver-1"},
                         "signature": "00" * 32}}
        db.execute(
            "INSERT INTO authority_artifacts VALUES (?, ?, '')",
            ("a1", json.dumps(artifact)))
        db.commit()
        db.close()
        out = self.root / "export.jsonl"
        export_audit(str(state), str(out))
        text = out.read_text(encoding="utf-8")
        self.assertNotIn('"HMAC-SHA256"', text)
        self.assertIn("superseded_by_rotation", text)


if __name__ == "__main__":
    unittest.main()
