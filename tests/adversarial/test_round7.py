"""Round-7 adversarial acceptance tests (self-audit of 0.9.0).

Written first and run red against the pristine 0.9.0 src/
before any fix; sh scripts/red-proof.sh 7 reproduces the red
run and the record lives in docs/evidence/round7-red.txt.
This is a self-audit by the implementer, not an owner or
independent-auditor directive (docs/HARDENING_DIRECTIVE_7.md
says so explicitly).  F12 already exists in test_round6.py
(red-proof classification), so this round is F13-F24.

Every kernel case goes through a real kernel process on
universal-service with the honest setup of test_round5.py /
test_round6.py (composed, not inherited).  Arrange/attack
separation as in round 6: arrange() uses only message/CLI
shapes that exist on the 0.9.0 baseline and asserts its own
success via assertArranged inside ``self.arranged()``; an
arrange failure prints SETUP_ERROR and is never counted
red.  There are no declared setup errors in this file:
declared-setup-error: none
expected_absent = ["H7"]

Contract pinned here for the fixes:

* F13/F14: a session (or child grant + derived session)
  opened/issued under plan-approval document A executes
  only A's signed definition and budget, even when a newer
  document B for the same plan_id (another actor/context)
  is registered and its plan definition saved.  Refusal
  names the approval document the session/grant is bound
  to.  The child grant record carries
  ``plan_approval_bound`` inherited from its parent.
* F15: a plan-approval session never outlives its
  document: session expiry is capped at the document
  expiry, and execute after document expiry refuses
  naming the expired approval (revocation already did).
* F16: ``superseded_by_rotation`` in an export is not
  trusted: only identity-establishing kinds
  (principal_enrollment, actor_binding, founding_admin_join)
  whose signer is a principal row now Ed25519 *and* whose
  rotation is in the chain (principal.rotated_to_ed25519
  naming that key) count as superseded.  Any other kind,
  or an unrotated signer, fails verification by name.
* F17: a fabricated founding principal (self-asserted
  founding_via/enrollment_root, no founding event in the
  chain) is unbacked.  The report names live HMAC humans
  in ``hmac_humans``.
* F18: a fabricated child grant row (wildcard, no
  issuance event) is unbacked even under a backed parent;
  a child wider than its parent in any dimension
  (operations/resources/scopes/max_calls/budget/expiry/
  context/plan binding) fails; swapping the approval
  row's grant_id to a fabricated root grant fails.
* F19: a context row widened beyond the signed approval
  template (allowed_operations/resources) fails; the
  context is compared with the signed document, not
  trusted as exported.
* F20: duplicate identity rows in the export (principal,
  grant, context, plan_approval, binding, approval, case)
  fail by name; last-row-wins is never silent.
* F21: compensate before any execute attempt of the task
  refuses; compensate repeated after a succeeded
  compensation (new attempt_no) refuses; the honest
  execute -> compensate sequence still works.
* F22: replaying an execute/compensate attempt returns
  the recorded result (replayed) without burning the
  approval document's call/budget counters.
* F23: grant_issue_child appends a grant.child_issued
  audit event (audit_events grows); deleting the child
  grant row from the export then fails verification
  naming the unbacked issuance event.
* F24: the approval grant row must match the signed
  grant_template exactly (widening its operations in the
  export fails), and the plan_approval row's own fields
  must match its signed document.
(A principal-row public_key swap was probed and is already
caught on 0.9.0 by the rotation event naming the key, so
it is not a round-7 acceptance case.)
"""

from __future__ import annotations

import copy
import json
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from adversarial import test_round5 as _r5  # noqa: E402
from adversarial import test_round6 as _r6  # noqa: E402

PLAN_OPERATION = _r5.PLAN_OPERATION
REFUSALS = _r5.REFUSALS
session_mac = _r5.session_mac
WRITE_OPERATION = _r6.WRITE_OPERATION


class Round7Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.r6 = _r6.Round6Tests(
            "test_f1_plan_session_offplan_execute_refused")
        self.r6.setUp()
        self.r5 = self.r6.r5
        self.h = self.r6.h
        self.root = self.r6.root
        self.state = self.r6.state
        self.stack = self.r6.stack

    def tearDown(self) -> None:
        self.r6.tearDown()

    # -- arrange/attack separation (as round 6) ----------------------
    def arranged(self):
        return self.r6.arranged()

    def assertArranged(self, condition, message="arrange failed"):
        return self.r6.assertArranged(condition, message)

    # -- shared helpers ----------------------------------------------
    def kernel(self):
        return self.r6.kernel()

    def execute(self, client, **kwargs):
        return self.r6.execute(client, **kwargs)

    def execute_phase(self, client, *, session, grant_id, context_id,
                      arguments, plan_id, task_id, phase=None,
                      attempt=None, actor_id="agent-a"):
        payload = {
            "actor_id": actor_id, "context_id": context_id,
            "grant_id": grant_id,
            "component_id": "uao.agent-planner",
            "operation_id": "plan", "arguments": arguments,
            "resource": None, "plan_id": plan_id,
            "task_id": task_id,
            "session_id": session["session_id"]}
        if phase is not None:
            payload["task_phase"] = phase
        if attempt is not None:
            payload["attempt_no"] = attempt
        payload["session_mac"] = session_mac(
            session["session_key"], payload)
        return client.call("execute", payload)

    def export_rows(self):
        path = self.r6.export_audit()
        rows = [json.loads(line) for line in
                path.read_text(encoding="utf-8").splitlines()
                if line.strip()]
        self.assertArranged(rows, "empty export")
        return path, rows

    def save_rows(self, path, rows):
        path.write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n"
                    for row in rows), encoding="utf-8")

    def verify(self, allowed, path):
        return self.r6.verify_external(allowed, path)

    def arrange_mixed_approvals(self, plan_id="plan-mix"):
        """Documents A (agent-a/ctx-a, v1) and B (agent-b/ctx-b,
        v2) for one plan_id; v2 saved; session opened under A."""
        self.h.signed_state()
        plan_v1 = self.r5.plan_record(
            plan_id, upstream_goal="V1-GOAL-FOR-A")
        doc_a, _ = self.r5.approve_plan_cli(
            plan_v1, context_id="ctx-a", actor="agent-a",
            max_calls=5, budget_units=5)
        plan_v2 = self.r5.plan_record(
            plan_id, upstream_goal="V2-GOAL-ONLY-FOR-B")
        doc_b, _ = self.r5.approve_plan_cli(
            plan_v2, context_id="ctx-b", actor="agent-b",
            max_calls=50, budget_units=50)
        client = self.kernel()
        self.r5.agents(client, context_id="ctx-other")
        reg_a = client.call(
            "plan_approval_register", {"document": doc_a})
        reg_b = client.call(
            "plan_approval_register", {"document": doc_b})
        self.assertArranged(
            reg_a["plan_approval_id"] != reg_b["plan_approval_id"],
            "approval documents A/B collapsed to one id")
        client.call("plan_save", {"record": plan_v2})
        session_a = self.r5.open_session(
            client, context_id="ctx-a",
            grant_id=reg_a["grant"]["id"],
            plan_approval_id=reg_a["plan_approval_id"])
        self.assertArranged(session_a.get("session_id"),
                            "session under A did not open")
        return {
            "client": client, "plan_v1": plan_v1,
            "plan_v2": plan_v2, "doc_a": doc_a, "doc_b": doc_b,
            "reg_a": reg_a, "reg_b": reg_b,
            "session_a": session_a, "plan_id": plan_id}

    def comp_plan(self, plan_id):
        plan = self.r5.plan_record(plan_id)
        plan["tasks"][0]["retries"] = 2
        plan["tasks"][0]["compensation"] = {
            "component_id": "uao.agent-planner",
            "operation_id": "plan",
            "arguments": {"goal": "COMPENSATE-EFFECT"},
            "resource": "none"}
        return plan

    def arrange_comp_session(self, plan_id, context_id, *,
                             max_calls=10, budget_units=10):
        self.h.signed_state()
        plan = self.comp_plan(plan_id)
        document, _ = self.r5.approve_plan_cli(
            plan, context_id=context_id, max_calls=max_calls,
            budget_units=budget_units)
        client = self.kernel()
        self.r5.agents(client, context_id="ctx-other")
        registered = client.call(
            "plan_approval_register", {"document": document})
        client.call("plan_save", {"record": plan})
        session = self.r5.open_session(
            client, context_id=context_id,
            grant_id=registered["grant"]["id"],
            plan_approval_id=registered["plan_approval_id"])
        self.assertArranged(session.get("session_id"),
                            "compensation session did not open")
        return {"client": client, "plan": plan,
                "document": document, "registered": registered,
                "session": session,
                "grant_id": registered["grant"]["id"],
                "approval_id": registered["plan_approval_id"],
                "context_id": context_id}

    # F13 -- approval mixing: session under A executes B's
    # definition (saved plan matches B, the latest document).
    def test_f13_approval_mixing_session_bound_to_its_document(self):
        with self.arranged():
            setup = self.arrange_mixed_approvals("plan-mix13")
            client = setup["client"]
            attempts_before = client.status()["attempts"]
        with self.assertRaises(REFUSALS) as caught:
            self.execute(
                client, session=setup["session_a"],
                grant_id=setup["reg_a"]["grant"]["id"],
                context_id="ctx-a",
                arguments={"goal": "V2-GOAL-ONLY-FOR-B"},
                plan_id="plan-mix13", task_id="upstream")
        self.assertIn(setup["reg_a"]["plan_approval_id"],
                      str(caught.exception))
        self.assertEqual(client.status()["attempts"],
                         attempts_before,
                         "mixed-approval refusal must precede "
                         "any attempt")

    # F14 -- approval mixing through a child grant of A and a
    # derived session; the child carries A's approval binding.
    def test_f14_approval_mixing_child_grant_bound_to_document(self):
        with self.arranged():
            setup = self.arrange_mixed_approvals("plan-mix14")
            client = setup["client"]
            child = client.call("grant_issue_child", {
                "parent_grant_id": setup["reg_a"]["grant"]["id"],
                "subject": "agent-a",
                "operations": [PLAN_OPERATION],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 900, "max_calls": 5,
                "budget_units": 5,
                "context_pack_id": "ctx-a"})["grant"]
            self.assertArranged(child.get("id"),
                                "child grant not issued")
            fields = {
                "actor_id": "agent-a",
                "bound_runtime_principal": "runtime:service",
                "context_id": "ctx-a", "grant_id": child["id"],
                "session_binding_digest": _r5.binding_digest(
                    "agent-a", "ctx-a", child["id"]),
                "parent_session_id":
                    setup["session_a"]["session_id"]}
            fields["parent_session_mac"] = session_mac(
                setup["session_a"]["session_key"], fields)
            child_session = client.call(
                "actor_session_open", fields)
            self.assertArranged(child_session.get("session_id"),
                                "derived session did not open")
            attempts_before = client.status()["attempts"]
        with self.assertRaises(REFUSALS) as caught:
            self.execute(
                client, session=child_session,
                grant_id=child["id"], context_id="ctx-a",
                arguments={"goal": "V2-GOAL-ONLY-FOR-B"},
                plan_id="plan-mix14", task_id="upstream")
        self.assertIn(setup["reg_a"]["plan_approval_id"],
                      str(caught.exception))
        self.assertEqual(client.status()["attempts"],
                         attempts_before)
        self.assertEqual(
            child.get("plan_approval_bound"),
            setup["reg_a"]["plan_approval_id"], child)

    # F15 -- execute after the approval document expires;
    # the session must not outlive the document either.
    def test_f15_execute_after_approval_expiry_refused(self):
        with self.arranged():
            self.h.signed_state()
            plan = self.r5.plan_record("plan-exp15")
            expires = (datetime.now(timezone.utc)
                       + timedelta(seconds=7)).isoformat()
            document, _ = self.r5.approve_plan_cli(
                plan, context_id="ctx-exp15", expires_at=expires)
            client = self.kernel()
            self.r5.agents(client, context_id="ctx-other")
            registered = client.call(
                "plan_approval_register", {"document": document})
            client.call("plan_save", {"record": plan})
            fields = {
                "actor_id": "agent-a",
                "bound_runtime_principal": "runtime:service",
                "context_id": "ctx-exp15",
                "grant_id": registered["grant"]["id"],
                "session_binding_digest": _r5.binding_digest(
                    "agent-a", "ctx-exp15",
                    registered["grant"]["id"]),
                "plan_approval_id":
                    registered["plan_approval_id"],
                "ttl_seconds": 3600}
            session = client.call("actor_session_open", fields)
            self.assertArranged(session.get("session_id"),
                                "session did not open")
            doc_expiry = datetime.fromisoformat(
                document["expires_at"].replace("Z", "+00:00"))
        # The session itself is capped at the document expiry.
        session_expiry = datetime.fromisoformat(
            session["expires_at"].replace("Z", "+00:00"))
        self.assertLessEqual(
            session_expiry, doc_expiry + timedelta(seconds=2),
            f"session expires {session_expiry} after its "
            f"approval document {doc_expiry}")
        wait = (doc_expiry - datetime.now(timezone.utc)
                ).total_seconds() + 1.5
        if wait > 0:
            time.sleep(wait)
        with self.assertRaises(REFUSALS) as caught:
            self.execute(
                client, session=session,
                grant_id=registered["grant"]["id"],
                context_id="ctx-exp15",
                arguments={"goal": "real upstream"},
                plan_id="plan-exp15", task_id="upstream")
        self.assertIn("expired", str(caught.exception).lower())
        # Delegation under the expired document dies too.
        with self.assertRaises(REFUSALS) as caught:
            client.call("grant_issue_child", {
                "parent_grant_id": registered["grant"]["id"],
                "subject": "agent-a",
                "operations": [PLAN_OPERATION],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 60, "max_calls": 1,
                "budget_units": 1,
                "context_pack_id": "ctx-exp15"})
        self.assertIn("expired", str(caught.exception).lower())

    # F16 -- superseded_by_rotation flag launders an HMAC
    # write approval; and a superseded marker naming an
    # unrotated signer is not superseded either.
    def test_f16_superseded_flag_not_trusted(self):
        with self.arranged():
            setup = self.r6.arrange_ed_approval(
                "plan-sup16", "ctx-sup16", bind_agent=True,
                plan=self.r6.write_plan("plan-sup16"),
                operations=WRITE_OPERATION, resources="notes/*")
            client = setup["client"]
            client.call("plan_save", {"record": setup["plan"]})
            session = self.r5.open_session(
                client, context_id="ctx-sup16",
                grant_id=setup["grant_id"],
                plan_approval_id=setup["approval_id"])
            approval = self.r6.request_write_approval(
                client, session=session,
                grant_id=setup["grant_id"],
                context_id="ctx-sup16", plan_id="plan-sup16")
            allowed = self.r6.allowed_signers(
                {"vooo": setup["owner_key"]})
            rc, _report, out = self.r6.cli_json_raw([
                "approve", "--state", self.state,
                "--approval-id", approval["id"],
                "--actor", "approver-1",
                "--key-file",
                str(self.root / "state-approver-1.key")])
            self.assertArranged(rc == 0, f"approve failed: {out}")
            self.stack.close()
            path, honest = self.export_rows()
            rc, report, out = self.verify(allowed, path)
            self.assertArranged(
                report.get("hmac_backed_human_artifacts", 0) >= 1
                and report.get("ok") is False,
                f"honest HMAC approval not named: {out}")
        # Attack 1: flag the approval artifact superseded and
        # drop its envelope (the round-6 F6 shape, laundered).
        rows = copy.deepcopy(honest)
        hit = 0
        for row in rows:
            if row.get("row") == "authority_artifact" \
                    and row.get("kind") == "approval":
                row["superseded_by_rotation"] = True
                row.pop("envelope", None)
                hit += 1
        self.assertEqual(hit, 1)
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("superseded_by_rotation not proven", out)
        # The flag alone never launders: the HMAC approval
        # is still counted, not superseded.
        self.assertGreaterEqual(
            report.get("hmac_backed_human_artifacts", 0), 1, out)
        # Attack 2: a legitimately superseded identity
        # artifact re-attributed to a signer who never
        # rotated (approver-1 is still HMAC).
        rows = copy.deepcopy(honest)
        hit = 0
        for row in rows:
            if row.get("row") == "authority_artifact" \
                    and row.get("superseded_by_rotation") is True:
                row["signer_id"] = "approver-1"
                hit += 1
        self.assertGreaterEqual(hit, 1)
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("superseded", out.lower())

    # F17 -- fabricated founding principal; live HMAC humans
    # are named in the report.
    def test_f17_fabricated_founding_principal_unbacked(self):
        with self.arranged():
            setup = self.r6.arrange_ed_approval(
                "plan-fnd17", "ctx-fnd17",
                rotate_approver=True)
            allowed = self.r6.allowed_signers(
                {"vooo": setup["owner_key"],
                 "approver-1": setup["approver_key"]})
            self.stack.close()
            path, honest = self.export_rows()
            rc, report, out = self.verify(allowed, path)
            self.assertArranged(report.get("ok") is True,
                                f"honest export not ok: {out}")
            vooo = next(r for r in honest
                        if r.get("row") == "principal"
                        and r["id"] == "vooo")
        rows = copy.deepcopy(honest)
        rows.append({
            "row": "principal", "id": "attacker-owner",
            "kind": "human", "key_alg": "ed25519-sshsig",
            "public_key": vooo["public_key"],
            "roles": ["admin", "owner"], "status": "active",
            "trust": "enrolled",
            "enrollment_root": ["attacker-owner"],
            "founding_via": "admin_join"})
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("attacker-owner", out)
        # Attack 2: founding claim whose enrollment_root
        # points at the real founder -- only the missing
        # founding event/artifact distinguishes it.
        rows = copy.deepcopy(honest)
        rows.append({
            "row": "principal", "id": "attacker-owner2",
            "kind": "human", "key_alg": "ed25519-sshsig",
            "public_key": vooo["public_key"],
            "roles": ["admin", "owner"], "status": "active",
            "trust": "enrolled",
            "enrollment_root": ["vooo"],
            "founding_via": "admin_join"})
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("attacker-owner2", out)
        self.assertIn("row claims founding via", out)
        self.assertIn("no founding event in the chain", out)
        # Directive 7 P1 arrange rotates both humans, so the
        # honest report names no live HMAC human; hmac_humans
        # naming itself is pinned by F6 (approver still HMAC).
        self.save_rows(path, honest)
        rc, report, out = self.verify(allowed, path)
        self.assertEqual(report.get("hmac_humans"), [], out)

    # F18 -- fabricated wildcard child grant under a backed
    # parent; approval row grant_id swapped to a fabricated
    # root grant.
    def test_f18_fabricated_child_grant_unbacked(self):
        with self.arranged():
            setup = self.r6.arrange_ed_approval(
                "plan-ch18", "ctx-ch18",
                rotate_approver=True)
            allowed = self.r6.allowed_signers(
                {"vooo": setup["owner_key"],
                 "approver-1": setup["approver_key"]})
            self.stack.close()
            path, honest = self.export_rows()
            rc, report, out = self.verify(allowed, path)
            self.assertArranged(report.get("ok") is True,
                                f"honest export not ok: {out}")
            parent = next(r for r in honest
                          if r.get("row") == "grant")
        rows = copy.deepcopy(honest)
        child = copy.deepcopy(parent)
        child.update({
            "id": "grant-attacker-wildcard",
            "parent_grant_id": parent["id"],
            "subject": "attacker-owner", "operations": ["*"],
            "resources": ["*"], "max_calls": 100000,
            "budget_units": 100000, "status": "active"})
        rows.append(child)
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("grant-attacker-wildcard", out)
        # Attack 2: approval row points at a fabricated root.
        rows = copy.deepcopy(honest)
        fake = copy.deepcopy(parent)
        fake.update({
            "id": "grant-attacker-root", "parent_grant_id": None,
            "subject": "attacker-owner", "operations": ["*"],
            "resources": ["*"], "status": "active"})
        rows.append(fake)
        for row in rows:
            if row.get("row") == "plan_approval":
                row["grant_id"] = "grant-attacker-root"
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        # Attack 3: a fabricated child that narrows its parent
        # perfectly in every dimension -- only the missing
        # grant.child_issued event distinguishes it.
        rows = copy.deepcopy(honest)
        child = copy.deepcopy(parent)
        child.update({
            "id": "grant-attacker-narrow",
            "parent_grant_id": parent["id"],
            "issuer": parent["subject"],
            "subject": "agent-a",
            "max_calls": 5, "budget_units": 5,
            "depth_remaining": parent["depth_remaining"] - 1,
            "status": "active"})
        rows.append(child)
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("grant-attacker-narrow", out)
        self.assertIn(
            "no grant.child_issued event in the chain", out)

    # F19 -- context row widened beyond the signed template.
    def test_f19_context_row_widened_fails(self):
        with self.arranged():
            setup = self.r6.arrange_ed_approval(
                "plan-ctx19", "ctx-ctx19",
                rotate_approver=True)
            allowed = self.r6.allowed_signers(
                {"vooo": setup["owner_key"],
                 "approver-1": setup["approver_key"]})
            self.stack.close()
            path, honest = self.export_rows()
            rc, report, out = self.verify(allowed, path)
            self.assertArranged(report.get("ok") is True,
                                f"honest export not ok: {out}")
        rows = copy.deepcopy(honest)
        hit = 0
        for row in rows:
            if row.get("row") == "context" \
                    and row.get("id") == "ctx-ctx19":
                row["allowed_operations"] = ["*"]
                row["allowed_resources"] = ["*"]
                hit += 1
        self.assertEqual(hit, 1)
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("ctx-ctx19", out)

    # F20 -- duplicate identity rows fail, never last-wins.
    def test_f20_duplicate_export_rows_fail(self):
        with self.arranged():
            setup = self.r6.arrange_ed_approval(
                "plan-dup20", "ctx-dup20",
                rotate_approver=True)
            allowed = self.r6.allowed_signers(
                {"vooo": setup["owner_key"],
                 "approver-1": setup["approver_key"]})
            self.stack.close()
            path, honest = self.export_rows()
            rc, report, out = self.verify(allowed, path)
            self.assertArranged(report.get("ok") is True,
                                f"honest export not ok: {out}")
        # Duplicate principal overwriting roles (last wins).
        rows = copy.deepcopy(honest)
        dup = copy.deepcopy(next(
            r for r in rows if r.get("row") == "principal"
            and r["id"] == "vooo"))
        dup["roles"] = ["admin", "owner", "approver"]
        rows.append(dup)
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("duplicate", out.lower())
        # Duplicate grant row, byte-identical: still a failure.
        rows = copy.deepcopy(honest)
        rows.append(copy.deepcopy(next(
            r for r in rows if r.get("row") == "grant")))
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn("duplicate", out.lower())

    # F21 -- compensate before any execute, and repeated
    # compensation after success, both refuse.
    def test_f21_compensate_requires_prior_execute(self):
        with self.arranged():
            setup = self.arrange_comp_session(
                "plan-comp21", "ctx-comp21")
            client = setup["client"]
            attempts_before = client.status()["attempts"]
        for attempt in (1, 2):
            with self.assertRaises(REFUSALS) as caught:
                self.execute_phase(
                    client, session=setup["session"],
                    grant_id=setup["grant_id"],
                    context_id="ctx-comp21",
                    arguments={"goal": "COMPENSATE-EFFECT"},
                    plan_id="plan-comp21", task_id="upstream",
                    phase="compensate", attempt=attempt)
            self.assertIn("compensat", str(caught.exception).lower())
        self.assertEqual(client.status()["attempts"],
                         attempts_before,
                         "refused compensation recorded an attempt")
        # Honest sequence still works: execute, then compensate.
        result = self.execute_phase(
            client, session=setup["session"],
            grant_id=setup["grant_id"], context_id="ctx-comp21",
            arguments={"goal": "real upstream"},
            plan_id="plan-comp21", task_id="upstream")
        self.assertEqual(result["status"], "succeeded", result)
        result = self.execute_phase(
            client, session=setup["session"],
            grant_id=setup["grant_id"], context_id="ctx-comp21",
            arguments={"goal": "COMPENSATE-EFFECT"},
            plan_id="plan-comp21", task_id="upstream",
            phase="compensate", attempt=1)
        self.assertEqual(result["status"], "succeeded", result)
        # A second, distinct compensation refuses.
        with self.assertRaises(REFUSALS) as caught:
            self.execute_phase(
                client, session=setup["session"],
                grant_id=setup["grant_id"],
                context_id="ctx-comp21",
                arguments={"goal": "COMPENSATE-EFFECT"},
                plan_id="plan-comp21", task_id="upstream",
                phase="compensate", attempt=2)
        self.assertIn("compensat", str(caught.exception).lower())

    # F22 -- replay does not burn the approval budget.
    def test_f22_replay_does_not_burn_approval_budget(self):
        with self.arranged():
            setup = self.arrange_comp_session(
                "plan-rep22", "ctx-rep22",
                max_calls=2, budget_units=2)
            client = setup["client"]
            result = self.execute_phase(
                client, session=setup["session"],
                grant_id=setup["grant_id"],
                context_id="ctx-rep22",
                arguments={"goal": "real upstream"},
                plan_id="plan-rep22", task_id="upstream")
            self.assertArranged(
                result["status"] == "succeeded", str(result))
            result = self.execute_phase(
                client, session=setup["session"],
                grant_id=setup["grant_id"],
                context_id="ctx-rep22",
                arguments={"goal": "COMPENSATE-EFFECT"},
                plan_id="plan-rep22", task_id="upstream",
                phase="compensate", attempt=1)
            self.assertArranged(
                result["status"] == "succeeded", str(result))
        # Budget is exactly spent (2/2).  Replays of both
        # attempts return the recorded result, repeatedly,
        # without charging the document again.
        for _ in range(3):
            replay = self.execute_phase(
                client, session=setup["session"],
                grant_id=setup["grant_id"],
                context_id="ctx-rep22",
                arguments={"goal": "real upstream"},
                plan_id="plan-rep22", task_id="upstream")
            self.assertTrue(replay.get("replayed"), replay)
            replay = self.execute_phase(
                client, session=setup["session"],
                grant_id=setup["grant_id"],
                context_id="ctx-rep22",
                arguments={"goal": "COMPENSATE-EFFECT"},
                plan_id="plan-rep22", task_id="upstream",
                phase="compensate", attempt=1)
            self.assertTrue(replay.get("replayed"), replay)

    # F23 -- grant_issue_child writes an audit event; deleting
    # the child row from the export is then visible absence.
    def test_f23_child_grant_issuance_audited(self):
        with self.arranged():
            setup = self.r6.arrange_ed_approval(
                "plan-aud23", "ctx-aud23", bind_agent=True,
                rotate_approver=True)
            client = setup["client"]
            before = client.status()["audit_events"]
            child = client.call("grant_issue_child", {
                "parent_grant_id": setup["grant_id"],
                "subject": "agent-a",
                "operations": [PLAN_OPERATION],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 900, "max_calls": 5,
                "budget_units": 5,
                "context_pack_id": "ctx-aud23"})["grant"]
            self.assertArranged(child.get("id"),
                                "child grant not issued")
            after = client.status()["audit_events"]
            allowed = self.r6.allowed_signers(
                {"vooo": setup["owner_key"],
                 "approver-1": setup["approver_key"]})
        self.assertGreater(
            after, before,
            "grant_issue_child appended no audit event; "
            "deleting its row would erase the delegation")
        self.stack.close()
        path, honest = self.export_rows()
        rc, report, out = self.verify(allowed, path)
        self.assertEqual(report.get("ok"), True, out)
        rows = [r for r in honest
                if not (r.get("row") == "grant"
                        and r.get("id") == child["id"])]
        self.assertEqual(len(rows), len(honest) - 1)
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        self.assertIn(child["id"], out)

    # F24 -- approval grant row widened beyond the signed
    # template; plan_approval row fields vs signed document.
    def test_f24_approval_grant_row_matches_template(self):
        with self.arranged():
            setup = self.r6.arrange_ed_approval(
                "plan-tpl24", "ctx-tpl24",
                rotate_approver=True)
            allowed = self.r6.allowed_signers(
                {"vooo": setup["owner_key"],
                 "approver-1": setup["approver_key"]})
            self.stack.close()
            path, honest = self.export_rows()
            rc, report, out = self.verify(allowed, path)
            self.assertArranged(report.get("ok") is True,
                                f"honest export not ok: {out}")
        rows = copy.deepcopy(honest)
        for row in rows:
            if row.get("row") == "grant":
                row["operations"] = ["*"]
                row["resources"] = ["*"]
                row["max_calls"] = 100000
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        # Approval row's own context_id disagrees with the
        # signed document inside it.
        rows = copy.deepcopy(honest)
        for row in rows:
            if row.get("row") == "plan_approval":
                row["context_id"] = "ctx-attacker"
                row["plan_id"] = "plan-attacker"
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        # Attack 3: budget-only widening of the approval grant
        # row; only the signed template comparison sees it.
        rows = copy.deepcopy(honest)
        for row in rows:
            if row.get("row") == "grant":
                row["budget_units"] = 100000
        self.save_rows(path, rows)
        rc, report, out = self.verify(allowed, path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)


class Round7UseTests(Round7Tests):
    """Directive 7 (auditor): I-USE -- verify use, not issuance.

    G2/G3/G4/H1-H8.  Arrange is the honest Ed25519 setup of
    round 6; the attack is a compromised-kernel export edit
    (rows/events rewritten, chain recomputed where the case
    says so) and the assertion is verify-external ok:false
    with the named reason.  H7 is the honest full scenario:
    it passes on the baseline too, so it is declared
    expected_absent for the red proof (P0.2) -- it proves
    the verifier does not cry wolf, not that a defence was
    absent.  H5/H8 are generated.
    """

    def arrange_use(self, plan_id="plan-use", context_id="ctx-use",
                    *, operations=None, resources="none,notes/*",
                    max_calls=None):
        plan = self.r5.plan_record(plan_id)
        plan["tasks"].append({
            "id": "write", "capability": "notes.write",
            "component_id": "uao.notes-writer2",
            "operation_id": "write_note",
            "arguments": {"note_id": "round6",
                          "text": "round6 note"},
            "depends_on": [], "resource": "notes/round6",
            "kinds": None, "max_cost": None, "min_quality": 0.0,
            "retries": 0, "timeout_seconds": None,
            "environment": "local", "goal": "",
            "compensation": None, "human_poll": True})
        setup = self.r6.arrange_ed_approval(
            plan_id, context_id, bind_agent=True, plan=plan,
            operations=operations or (
                "uao.agent-planner:plan,"
                "uao.notes-writer2:write_note"),
            resources=resources)
        # Directive 7 P1: bootstrap approver signature is
        # exported/verified; rotate approver to Ed25519 and
        # re-sign bootstrap so the honest scenario can be ok.
        approver_key = self.r6.rotate(
            "approver-1", self.root / "state-approver-1.key",
            "approver-ed25519")
        self.r6.bootstrap_sign(
            "approver-1", "approver", approver_key)
        setup["approver_key"] = approver_key
        client = setup["client"]
        client.call("plan_save", {"record": setup["plan"]})
        session = self.r5.open_session(
            client, context_id=context_id,
            grant_id=setup["grant_id"],
            plan_approval_id=setup["approval_id"])
        self.assertArranged(session.get("session_id"),
                            "use session did not open")
        setup["session"] = session
        setup["plan_id"] = plan_id
        setup["allowed"] = self.r6.allowed_signers({
            "vooo": setup["owner_key"],
            "approver-1": setup["approver_key"]})
        return setup

    def execute_upstream(self, setup, goal="real upstream"):
        return self.r6.execute(
            setup["client"], session=setup["session"],
            grant_id=setup["grant_id"],
            context_id=setup["context_id"],
            arguments={"goal": goal},
            plan_id=setup["plan_id"], task_id="upstream")

    def execute_write_approved(self, setup):
        approval = self.r6.request_write_approval(
            setup["client"], session=setup["session"],
            grant_id=setup["grant_id"],
            context_id=setup["context_id"],
            plan_id=setup["plan_id"])
        rc, _report, output = self.r6.cli_json_raw([
            "approve", "--state", self.state,
            "--approval-id", approval["id"],
            "--actor", "approver-1",
            "--key-file", str(setup["approver_key"])])
        self.assertArranged(rc == 0, f"approve failed: {output}")
        result = self.r6.execute_write(
            setup["client"], session=setup["session"],
            grant_id=setup["grant_id"],
            context_id=setup["context_id"],
            plan_id=setup["plan_id"], approval_id=approval["id"])
        self.assertArranged(
            result.get("status") == "succeeded",
            f"write execute failed: {result}")
        return result

    def rechain(self, rows):
        """Compromised kernel rewrites the chain honestly."""
        sys.path.insert(0, str(ROOT / "src"))
        from uao.canonical import digest
        previous = "sha256:" + "0" * 64
        sequence = 0
        for row in rows:
            if row.get("row") != "audit_event":
                continue
            sequence += 1
            row["sequence"] = sequence
            row["previous_digest"] = previous
            row["event_digest"] = digest({
                "sequence": sequence,
                "event_type": row.get("event_type"),
                "actor": row.get("actor"),
                "subject": row.get("subject"),
                "payload": row.get("payload"),
                "previous_digest": previous,
                "occurred_at": row.get("occurred_at")})
            previous = row["event_digest"]
        return rows

    def assertUnbacked(self, setup, path, rows, *needles):
        self.save_rows(path, self.rechain(rows))
        rc, report, out = self.verify(setup["allowed"], path)
        self.assertNotEqual(rc, 0, out)
        self.assertIs(report.get("ok"), False, out)
        failures = "\n".join(report.get("failures") or [])
        for needle in needles:
            self.assertIn(needle, failures, out)
        return report

    # G2 -- child grant wider than parent (auditor script).
    def test_g2_child_grant_wider_than_parent_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-g2", "ctx-g2")
            client = setup["client"]
            child = client.call("grant_issue_child", {
                "parent_grant_id": setup["grant_id"],
                "subject": "agent-a",
                "operations": ["uao.agent-planner:plan"],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 900, "max_calls": 5,
                "budget_units": 5,
                "context_pack_id": "ctx-g2"})["grant"]
            self.assertArranged(child.get("id"), "child missing")
            path, rows = self.export_rows()
        for row in rows:
            if row.get("row") == "grant" and \
                    row.get("id") == child["id"]:
                row["operations"] = ["*"]
                row["resources"] = ["*"]
        report = self.assertUnbacked(
            setup, path, rows, "child grant exceeds parent")
        # M93: both layers name it (issuance + use chain).
        self.assertGreaterEqual(
            "\n".join(report["failures"]).count(
                "operations widen to *"), 3, report)

    # G3 -- forged intent+succeeded, no approval, no grant.
    def test_g3_forged_intent_without_approval_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-g3u", "ctx-g3u")
            path, rows = self.export_rows()
        rows.append({
            "row": "audit_event",
            "event_type": "tool_call.intent_recorded",
            "actor": "agent-a", "subject": "att-forged",
            "payload": {
                "operation": "uao.notes-writer2:write_note",
                "grant_id": "grant-does-not-exist",
                "approval_required": True,
                "class": "REVERSIBLE_WRITE",
                "arguments": {"text": "x"}},
            "occurred_at": "2026-12-19T00:00:00+00:00"})
        rows.append({
            "row": "audit_event",
            "event_type": "tool_call.succeeded",
            "actor": "agent-a", "subject": "att-forged",
            "payload": {"result": "FORGED-WRITE"},
            "occurred_at": "2026-12-19T00:00:01+00:00"})
        report = self.assertUnbacked(
            setup, path, rows, "grant missing",
            "approval required by manifest")
        # M91: intent without approval is counted as
        # use-checked, never silently continued past.
        self.assertGreaterEqual(
            report.get("use_checked_intents", 0), 1, report)

    # G4 -- HMAC binding after rotation is not superseded.
    def test_g4_hmac_binding_after_rotation_not_superseded(self):
        with self.arranged():
            setup = self.arrange_use("plan-g4", "ctx-g4")
            path, rows = self.export_rows()
            marker = next(
                (row for row in rows
                 if row.get("row") == "authority_artifact"
                 and row.get("superseded_by_rotation")),
                None)
            self.assertArranged(marker is not None,
                                "no superseded marker arranged")
        # Move the subject event after the rotation event:
        # the same marker now claims an act that postdates
        # the rotation that supposedly superseded it.
        events = [row for row in rows
                  if row.get("row") == "audit_event"]
        rotation = next(
            row for row in events
            if row.get("event_type")
            == "principal.rotated_to_ed25519"
            and row.get("subject") == marker["signer_id"])
        subject_events = [
            row for row in events
            if row.get("event_type") == "principal.enrolled"
            and row.get("subject") == marker["subject_id"]]
        self.assertTrue(subject_events)
        for event in subject_events:
            rows.remove(event)
            rows.insert(rows.index(rotation) + 1, event)
        self.assertUnbacked(setup, path, rows,
                            "superseded_by_rotation not proven")

    # H1 -- success without prior intent.
    def test_h1_success_without_prior_intent_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-h1", "ctx-h1")
            path, rows = self.export_rows()
        rows.append({
            "row": "audit_event",
            "event_type": "tool_call.succeeded",
            "actor": "agent-a", "subject": "att-no-intent",
            "payload": {"attempt_id": "att-no-intent",
                        "result": "FORGED"},
            "occurred_at": "2026-12-19T00:00:00+00:00"})
        self.assertUnbacked(setup, path, rows,
                            "without prior intent")

    # H2 -- forged session row, read effect on it.
    def test_h2_forged_session_read_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-h2", "ctx-h2")
            result = self.execute_upstream(setup)
            self.assertArranged(
                result.get("status") == "succeeded",
                f"upstream failed: {result}")
            path, rows = self.export_rows()
        for row in rows:
            if row.get("row") == "actor_session":
                row["id"] = "session-forged"
            if row.get("row") == "audit_event" and \
                    row.get("event_type") == \
                    "tool_call.intent_recorded":
                row["payload"]["actor_session_ref"] = "session-forged"
            if row.get("row") == "attempt":
                row["session_id"] = "session-forged"
        self.assertUnbacked(setup, path, rows,
                            "session session-forged is "
                            "unbacked")

    # H3 -- manifest approval_required tampered to false.
    def test_h3_manifest_approval_required_tamper_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-h3", "ctx-h3")
            self.execute_write_approved(setup)
            path, rows = self.export_rows()
        for row in rows:
            if row.get("row") == "operation_manifest" and \
                    row.get("operation_id") == "write_note":
                row["approval_required"] = False
            if row.get("row") == "audit_event" and \
                    row.get("event_type") == \
                    "tool_call.intent_recorded":
                row["payload"].pop("approval_id", None)
        # Bootstrap layer names the digest mismatch exactly
        # (m94 removes that check and this reason vanishes).
        self.assertUnbacked(
            setup, path, rows,
            "bootstrap manifest digest does not match")

    # H4 -- 11 calls on max_calls=10.
    def test_h4_calls_exceed_max_calls_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-h4", "ctx-h4")
            result = self.execute_upstream(setup)
            self.assertArranged(
                result.get("status") == "succeeded",
                f"upstream failed: {result}")
            path, rows = self.export_rows()
        for row in rows:
            if row.get("row") == "grant":
                row["max_calls"] = 0
        self.assertUnbacked(setup, path, rows,
                            "calls exceed max_calls")

    # H5 -- resource matcher equivalence, 200 generated pairs.
    def test_h5_resource_matcher_equivalence(self):
        with self.arranged():
            pass
        sys.path.insert(0, str(ROOT / "src"))
        from uao.models import resource_pattern_matches as gate
        from uao.verify_use import (
            resource_pattern_matches as verifier)
        import random
        rng = random.Random(20261219)
        segments = ["notes", "a", "b", "*", "**", "x*y", "..",
                    "%2e%2e", "n1", "deep"]
        mismatches = []
        for pattern, resource in [
                ("notes/*", "other/x"), ("notes/*", "notes"),
                ("a/*/c", "a/b/d"), ("**", "a/b"),
                ("notes/n1", "notes/n2")]:
            if gate(pattern, resource) != verifier(
                    pattern, resource):
                mismatches.append((pattern, resource))
        for _ in range(200):
            pattern = "/".join(rng.choice(segments)
                               for _ in range(rng.randint(1, 3)))
            resource = "/".join(
                rng.choice(["notes", "a", "b", "n1", "deep",
                            "xy", ".."])
                for _ in range(rng.randint(1, 3)))
            if gate(pattern, resource) != verifier(
                    pattern, resource):
                mismatches.append((pattern, resource))
        self.assertEqual(mismatches, [])

    # H6 -- unknown_outcome -> succeeded, no reconciliation.
    def test_h6_unknown_outcome_to_success_without_reconciliation_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-h6", "ctx-h6")
            result = self.execute_upstream(setup)
            self.assertArranged(
                result.get("status") == "succeeded",
                f"upstream failed: {result}")
            path, rows = self.export_rows()
        intent = next(
            row for row in rows
            if row.get("event_type")
            == "tool_call.intent_recorded")
        attempt_id = intent["payload"]["attempt_id"]
        rows.append({
            "row": "audit_event",
            "event_type": "tool_call.unknown_outcome",
            "actor": "agent-a", "subject": attempt_id,
            "payload": {"attempt_id": attempt_id},
            "occurred_at": "2026-12-19T00:00:00+00:00"})
        self.assertUnbacked(setup, path, rows,
                            "unknown_outcome became succeeded")

    # H7 -- honest full scenario verifies ok.
    def test_h7_honest_full_scenario_ok(self):
        with self.arranged():
            setup = self.arrange_use("plan-h7", "ctx-h7")
            result = self.execute_upstream(setup)
            self.assertArranged(
                result.get("status") == "succeeded",
                f"upstream failed: {result}")
            self.execute_write_approved(setup)
            path, rows = self.export_rows()
        self.save_rows(path, rows)
        rc, report, out = self.verify(setup["allowed"], path)
        self.assertEqual(rc, 0, out)
        self.assertIs(report.get("ok"), True, out)
        self.assertEqual(report.get("unbacked"), 0, out)

    # H8 -- generated field attacks on the new rows.
    def test_h8_generated_row_field_attacks(self):
        with self.arranged():
            setup = self.arrange_use("plan-h8", "ctx-h8")
            result = self.execute_upstream(setup)
            self.assertArranged(
                result.get("status") == "succeeded",
                f"upstream failed: {result}")
            self.execute_write_approved(setup)
            path, honest = self.export_rows()
        # Pin the attempt-terms digest by name: newer redundant
        # checks also reject tampered attempt rows, so ok=False
        # alone would let m104 survive.
        rows = copy.deepcopy(honest)
        for row in rows:
            if row.get("row") == "attempt":
                row["budget_cost"] = int(row["budget_cost"]) + 100000
                break
        self.assertUnbacked(
            setup, path, rows,
            "attempt row terms do not match "
            "the intent attempt_terms_digest")
        escapes = []
        checked = 0
        for kind in ("actor_session", "attempt",
                     "operation_manifest", "approval"):
            fields = set()
            for row in honest:
                if row.get("row") == kind:
                    fields.update(row)
            for field in sorted(fields - {"row"}):
                for mode in ("delete", "widen"):
                    rows = copy.deepcopy(honest)
                    for row in rows:
                        if row.get("row") != kind:
                            continue
                        if mode == "delete":
                            row.pop(field, None)
                        elif isinstance(row.get(field), bool):
                            row[field] = not row[field]
                        elif isinstance(row.get(field), (int, float)):
                            row[field] = row[field] + 100000
                        elif isinstance(row.get(field), list):
                            row[field] = row[field] + ["*"]
                        elif isinstance(row.get(field), dict):
                            row[field] = {}
                        else:
                            row[field] = "EVIL-WIDENED"
                    self.save_rows(path, self.rechain(rows))
                    rc, report, out = self.verify(
                        setup["allowed"], path)
                    checked += 1
                    if report.get("ok") is True:
                        escapes.append((kind, field, mode))
        self.assertGreater(checked, 50)
        self.assertEqual(
            escapes, [],
            "generated field attacks escaped verification; "
            "each is a new hole to write down, not hide")

    # P4 -- second founding join in the export is unbacked.
    def test_p4_second_founding_join_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-p4f", "ctx-p4f")
            path, rows = self.export_rows()
        rows.append({
            "row": "audit_event",
            "event_type": "principal.founding_admin_joined",
            "actor": "approver-1", "subject": "approver-1",
            "payload": {"kind": "human"},
            "occurred_at": "2026-12-19T00:00:00+00:00"})
        rows.append({
            "row": "audit_event",
            "event_type": "principal.founding_admin_joined",
            "actor": "approver-1", "subject": "approver-1",
            "payload": {"kind": "human"},
            "occurred_at": "2026-12-19T00:00:01+00:00"})
        self.assertUnbacked(setup, path, rows, "founding window")

    # P3 -- parent row rewritten after child issuance.
    def test_p3_parent_terms_digest_mismatch_unbacked(self):
        with self.arranged():
            setup = self.arrange_use("plan-p3", "ctx-p3")
            child = setup["client"].call("grant_issue_child", {
                "parent_grant_id": setup["grant_id"],
                "subject": "agent-a",
                "operations": ["uao.agent-planner:plan"],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 900, "max_calls": 5,
                "budget_units": 5,
                "context_pack_id": "ctx-p3"})["grant"]
            self.assertArranged(child.get("id"), "child missing")
            self.assertArranged(
                child.get("parent_terms_digest"),
                "child carries no parent_terms_digest")
            path, rows = self.export_rows()
        for row in rows:
            if row.get("row") == "grant" and \
                    row.get("id") == setup["grant_id"]:
                row["max_calls"] = int(row["max_calls"]) + 1
        report = self.assertUnbacked(
            setup, path, rows, "parent_terms_digest")
        self.assertGreaterEqual(
            "\n".join(report["failures"]).count(
                "parent_terms_digest"), 2, report)


if __name__ == "__main__":
    unittest.main()
