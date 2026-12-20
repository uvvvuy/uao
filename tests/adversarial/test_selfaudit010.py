"""Self-audit of 0.10.0: generative attack on I-USE (0.10.1).

Written first and run red against the pristine 0.10.0 tree
before any fix; the red record lives in
docs/evidence/selfaudit010-red.txt and the sweep in
docs/SELF_AUDIT_010.md.  This is a self-audit by the
implementer, not an owner or independent-auditor directive.

Attacker model (as in the generative attack): a compromised
kernel rewrites the export and rechains it honestly; there is
no owner anchor.  What the verifier must still prove is that
every effect is backed by a human artifact it cannot mint,
consumed exactly as many times as the kernel would consume
it, in the direction the kernel allows.

Arrange goes through a real kernel process and the real
export (Round7UseTests machinery, composed not inherited);
the attack edits export rows/events and rechains.  Honest
cases (S2b narrowing, S11 replay) pass on the baseline's
kernel but S2b fails its verifier, so they are part of the
red record, not expected-absent.
declared-setup-error: none
"""

from __future__ import annotations

import copy
import json
import sys
import unittest
from datetime import timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from adversarial import test_round7 as _r7mod  # noqa: E402


class SelfAudit010Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.r7 = _r7mod.Round7UseTests(
            "test_h7_honest_full_scenario_ok")
        self.r7.setUp()
        self.r6 = self.r7.r6
        self.r5 = self.r7.r5
        self.root = self.r7.root
        self.state = self.r7.state

    def tearDown(self) -> None:
        self.r7.tearDown()

    def arranged(self):
        return self.r7.arranged()

    def assertArranged(self, condition, message="arrange failed"):
        return self.r7.assertArranged(condition, message)

    # -- arrange ------------------------------------------------------
    def honest_export(self, plan_id, context_id, *, child=True):
        """Upstream read + approved write (+ child grant), exported."""
        setup = self.r7.arrange_use(plan_id, context_id)
        result = self.r7.execute_upstream(setup)
        self.assertArranged(
            result.get("status") == "succeeded",
            f"upstream failed: {result}")
        self.r7.execute_write_approved(setup)
        if child:
            grant = setup["client"].call("grant_issue_child", {
                "parent_grant_id": setup["grant_id"],
                "subject": "agent-a",
                "operations": ["uao.agent-planner:plan"],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 900, "max_calls": 5,
                "budget_units": 5,
                "context_pack_id": context_id})["grant"]
            self.assertArranged(grant.get("id"), "child missing")
            setup["child_id"] = grant["id"]
        path, rows = self.r7.export_rows()
        setup["path"] = path
        return setup, rows

    # -- verify helpers -------------------------------------------------
    def verify_rows(self, setup, rows):
        """Rechain (compromised kernel) and verify the export.

        Session row sequences are fixed up to the renumbered
        chain, as the rewriting kernel would, so a failure is
        the named check and not incidental sequence drift.
        """
        from uao.audit import verify_external
        rows = self.r7.rechain(copy.deepcopy(rows))
        opened = {r["subject"]: r["sequence"] for r in rows
                  if r.get("event_type") == "actor_session.opened"}
        closed = {r["subject"]: r["sequence"] for r in rows
                  if r.get("event_type") == "actor_session.closed"}
        for row in rows:
            if row.get("row") == "actor_session" \
                    and row["id"] in opened:
                row["opened_sequence"] = opened[row["id"]]
                row["closed_sequence"] = closed.get(row["id"])
        path = setup["path"]
        self.r7.save_rows(path, rows)
        return verify_external(str(setup["allowed"]), str(path))

    def assertUnbackedRows(self, setup, rows, *needles):
        report = self.verify_rows(setup, rows)
        self.assertIs(report.get("ok"), False, report)
        failures = "\n".join(report.get("failures") or [])
        for needle in needles:
            self.assertIn(needle, failures, report)
        return report

    def assertHonestOk(self, setup, rows):
        report = self.verify_rows(setup, rows)
        self.assertIs(report.get("ok"), True, report)
        self.assertEqual(report.get("unbacked"), 0, report)
        return report

    @staticmethod
    def find(rows, **match):
        return next(r for r in rows
                    if all(r.get(k) == v for k, v in match.items()))

    @staticmethod
    def write_parts(rows):
        intent = next(
            r for r in rows
            if r.get("event_type") == "tool_call.intent_recorded"
            and r["payload"]["operation"]
            == "uao.notes-writer2:write_note")
        attempt = next(
            r for r in rows if r.get("row") == "attempt"
            and r.get("operation_key")
            == "uao.notes-writer2:write_note")
        succeeded = next(
            r for r in rows
            if r.get("event_type") == "tool_call.succeeded"
            and r["payload"].get("attempt_id") == attempt["id"])
        return intent, attempt, succeeded

    @staticmethod
    def read_parts(rows):
        intent = next(
            r for r in rows
            if r.get("event_type") == "tool_call.intent_recorded"
            and r["payload"]["operation"] == "uao.agent-planner:plan")
        attempt = next(
            r for r in rows if r.get("row") == "attempt"
            and r.get("operation_key") == "uao.agent-planner:plan")
        succeeded = next(
            r for r in rows
            if r.get("event_type") == "tool_call.succeeded"
            and r["payload"].get("attempt_id") == attempt["id"])
        return intent, attempt, succeeded

    @staticmethod
    def clone_attempt(rows, intent, attempt, succeeded, new_id,
                      **attempt_changes):
        """Clone intent+attempt+succeeded as a fresh attempt,
        recomputing the public attempt_terms_digest."""
        from uao.verify_use import _digest, _parse_dt
        i2, a2, s2 = (copy.deepcopy(intent), copy.deepcopy(attempt),
                      copy.deepcopy(succeeded))
        a2["id"] = new_id
        a2.update(attempt_changes)
        terms = {f: a2.get(f) for f in (
            "id", "actor", "operation_key", "resource",
            "action_digest", "idempotency_key",
            "policy_decision_id", "approval_id",
            "action_fingerprint", "plan_id", "task_id",
            "task_phase", "arguments_digest", "grant_id",
            "session_id", "budget_cost", "created_at")}
        created = _parse_dt(terms["created_at"])
        terms["created_at"] = created.astimezone(
            timezone.utc).isoformat()
        i2["payload"]["attempt_id"] = new_id
        i2["payload"]["attempt_terms_digest"] = _digest(
            {"attempt_terms": terms})
        s2["payload"]["attempt_id"] = new_id
        rows.extend([i2, s2, a2])
        return i2, a2, s2

    # S1 -- hole 1: one consumed approval backs four writes.
    def test_s1_approval_reuse_single_use(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s1", "ctx-s1")
        self.assertHonestOk(setup, rows)
        intent, attempt, succeeded = self.write_parts(rows)
        for n in range(3):
            self.clone_attempt(
                rows, intent, attempt, succeeded,
                f"attempt-clone-{n}",
                idempotency_key=f"clone-key-{n}")
        self.assertUnbackedRows(
            setup, rows, "single-use", "approval")

    # S2a -- hole 2: session on the narrow child grant,
    # intents on the wide parent grant (widening).
    def test_s2a_session_on_child_intent_on_parent_unbacked(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s2a", "ctx-s2a")
        for row in rows:
            if row.get("row") == "actor_session":
                row["grant_id"] = setup["child_id"]
            if row.get("event_type") == "actor_session.opened":
                row["payload"]["grant_id"] = setup["child_id"]
        self.assertUnbackedRows(
            setup, rows, "session grant", "ancestor")

    # S2b -- honest narrowing: session on the parent grant,
    # execute on the child grant, as the kernel allows.
    def test_s2b_session_on_parent_intent_on_child_ok(self):
        with self.arranged():
            setup = self.r7.arrange_use("plan-s2b", "ctx-s2b")
            child = setup["client"].call("grant_issue_child", {
                "parent_grant_id": setup["grant_id"],
                "subject": "agent-a",
                "operations": ["uao.agent-planner:plan"],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 900, "max_calls": 5,
                "budget_units": 5,
                "context_pack_id": "ctx-s2b"})["grant"]
            self.assertArranged(child.get("id"), "child missing")
            result = self.r6.execute(
                setup["client"], session=setup["session"],
                grant_id=child["id"], context_id="ctx-s2b",
                arguments={"goal": "real upstream"},
                plan_id="plan-s2b", task_id="upstream")
            self.assertArranged(
                result.get("status") == "succeeded",
                f"child execute failed: {result}")
            path, rows = self.r7.export_rows()
            setup["path"] = path
        self.assertHonestOk(setup, rows)

    # S3 -- forged write arguments: intent arguments and the
    # attempt arguments_digest/terms recomputed, approval and
    # its signed action_digest untouched.
    def test_s3_forged_write_arguments_unbacked(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s3", "ctx-s3")
        from uao.verify_use import _digest, _parse_dt
        intent, attempt, _ = self.write_parts(rows)
        intent["payload"]["arguments"] = {
            "note_id": "round6", "text": "FORGED TEXT"}
        attempt["arguments_digest"] = _digest(
            intent["payload"]["arguments"])
        terms = {f: attempt.get(f) for f in (
            "id", "actor", "operation_key", "resource",
            "action_digest", "idempotency_key",
            "policy_decision_id", "approval_id",
            "action_fingerprint", "plan_id", "task_id",
            "task_phase", "arguments_digest", "grant_id",
            "session_id", "budget_cost", "created_at")}
        terms["created_at"] = _parse_dt(
            terms["created_at"]).astimezone(timezone.utc).isoformat()
        intent["payload"]["attempt_terms_digest"] = _digest(
            {"attempt_terms": terms})
        self.assertUnbackedRows(
            setup, rows, "action_digest does not recompute")

    # S4 -- outcome bidirectional: deleted success events,
    # duplicated success, result row tampered against its
    # event digest.
    def test_s4_outcome_bidirectional(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s4", "ctx-s4")
        deleted = [r for r in copy.deepcopy(rows)
                   if r.get("event_type") != "tool_call.succeeded"]
        self.assertUnbackedRows(
            setup, deleted, "outcome events")
        duplicated = copy.deepcopy(rows)
        _, _, succeeded = self.write_parts(duplicated)
        duplicated.append(copy.deepcopy(succeeded))
        self.assertUnbackedRows(
            setup, duplicated, "duplicate outcome")
        tampered = copy.deepcopy(rows)
        _, attempt, _ = self.write_parts(tampered)
        attempt["result"] = {"note_id": "round6", "written": False}
        self.assertUnbackedRows(
            setup, tampered, "result_digest does not match")

    # S5 -- actor_binding row: deletion and field forgery.
    def test_s5_actor_binding_row_checked(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s5", "ctx-s5")
        deleted = [r for r in copy.deepcopy(rows)
                   if r.get("row") != "actor_binding"]
        self.assertUnbackedRows(
            setup, deleted, "actor_binding row")
        for field, value in (
                ("kind", "human"),
                ("expires_at", "2999-01-01T00:00:00+00:00"),
                ("created_by", "mallory"),
                ("actor_id", "mallory"),
                ("bound_runtime_principal", "cli:local"),
                ("org_id", "evil-org"),
                ("tenant_id", "evil-tenant"),
                ("human_binding_max_hours", 99999)):
            tampered = copy.deepcopy(rows)
            self.find(tampered, row="actor_binding")[field] = value
            with self.subTest(field=field):
                # Pin the tenant check by name (m130): the
                # binding/context check alone must not mask
                # a disabled binding/grant check.
                needle = ("actor_binding tenant/deployment "
                          "!= grant tenant/deployment"
                          if field == "tenant_id"
                          else "actor_binding")
                self.assertUnbackedRows(
                    setup, tampered, needle)

    # S6 -- fake replayed / recovered / reconciled events.
    def test_s6_fake_replayed_recovered_reconciled(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s6", "ctx-s6")
        honest_time = max(
            r["occurred_at"] for r in rows
            if r.get("row") == "audit_event")
        _, attempt, _ = self.write_parts(rows)
        cases = [
            ("tool_call.replayed",
             {"attempt_id": "attempt-nope", "action_digest": "x"},
             "replayed"),
            ("tool_call.replayed",
             {"attempt_id": attempt["id"],
              "action_digest": "sha256:" + "0" * 64},
             "replayed"),
            ("tool_call.recovered_unknown_outcome",
             {"attempt_id": attempt["id"],
              "reconciliation_case_id": "recon-fake"},
             "recovered_unknown_outcome"),
            ("tool_call.recovered_unknown_outcome",
             {"attempt_id": "attempt-nope",
              "reconciliation_case_id": "recon-fake"},
             "recovered_unknown_outcome"),
            ("tool_call.replay_denied",
             {"attempt_id": "attempt-nope", "reasons": ["x"]},
             "replay_denied"),
            ("tool_call.denied",
             {"reasons": ["x"], "action_digest": "x"},
             "denied"),
            ("tool_call.approval_required",
             {"action_digest": "x"}, "approval_required"),
            ("tool_call.handler_registered",
             {"operation_key": "evil:op", "handler": "evil.handler"},
             "handler_registered"),
        ]
        for event_type, payload, needle in cases:
            forged = copy.deepcopy(rows)
            forged.append({
                "row": "audit_event", "event_type": event_type,
                "actor": "agent-a",
                "subject": payload.get("operation_key")
                or "uao.notes-writer2:write_note",
                "payload": payload,
                "occurred_at": honest_time})
            with self.subTest(event_type=event_type, payload=payload):
                self.assertUnbackedRows(setup, forged, needle)
        # Reconciled by claimed probe, unknown inserted, but no
        # reconciliation case row binds it.
        forged = copy.deepcopy(rows)
        forged.append({
            "row": "audit_event",
            "event_type": "tool_call.unknown_outcome",
            "actor": "agent-a",
            "subject": "uao.notes-writer2:write_note",
            "payload": {"attempt_id": attempt["id"],
                        "reconciliation_case_id": "recon-fake"},
            "occurred_at": honest_time})
        forged.append({
            "row": "audit_event",
            "event_type": "tool_call.reconciled",
            "actor": "agent-a",
            "subject": "uao.notes-writer2:write_note",
            "payload": {"attempt_id": attempt["id"],
                        "reconciliation_case_id": "recon-fake",
                        "resolution": "succeeded",
                        "evidence_kind": "probe",
                        "evidence_ref": "probe:x",
                        "result_digest": attempt.get("result") and
                        "sha256:" + "0" * 64},
            "occurred_at": honest_time})
        self.assertUnbackedRows(setup, forged, "reconciliation")

    # S7 -- single-use class: consumed approval with no
    # intent, approved-not-consumed approval backing an
    # intent, idempotency-key clone, duplicated authority
    # events (envelope reuse), sessions beyond max_sessions,
    # duplicated bootstrap document.
    def test_s7_single_use_class_sweep(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s7", "ctx-s7")
        _, attempt, _ = self.write_parts(rows)
        orphan = [r for r in copy.deepcopy(rows)
                  if not (r.get("event_type") in (
                      "tool_call.intent_recorded",
                      "tool_call.succeeded")
                      and r["payload"].get("attempt_id")
                      == attempt["id"])
                  and not (r.get("row") == "attempt"
                           and r["id"] == attempt["id"])]
        self.assertUnbackedRows(
            setup, orphan, "consumed approval with no intent")
        approved = copy.deepcopy(rows)
        row = self.find(approved, row="approval")
        row["status"] = "approved"
        row["consumed_at"] = None
        self.assertUnbackedRows(
            setup, approved, "not consumed")
        intent, read_attempt, succeeded = self.read_parts(rows)
        cloned = copy.deepcopy(rows)
        ci, ca, cs = self.read_parts(cloned)
        self.clone_attempt(cloned, ci, ca, cs, "attempt-clone-read")
        self.assertUnbackedRows(
            setup, cloned, "idempotency_key reused")
        for event_type in (
                "grant.issued", "actor_session.opened",
                "plan_approval.registered",
                "actor_binding.created", "principal.enrolled",
                "principal.enrolled_first_admin",
                "orchestration.plan_saved"):
            duplicated = copy.deepcopy(rows)
            event = self.find(duplicated, event_type=event_type)
            duplicated.append(copy.deepcopy(event))
            with self.subTest(duplicate=event_type):
                self.assertUnbackedRows(
                    setup, duplicated, "duplicate")
        sessions = copy.deepcopy(rows)
        session = self.find(sessions, row="actor_session")
        opened = self.find(sessions, event_type="actor_session.opened")
        for n in range(11):
            s2 = copy.deepcopy(session)
            s2["id"] = f"session-clone-{n}"
            e2 = copy.deepcopy(opened)
            e2["subject"] = s2["id"]
            sessions.extend([e2, s2])
        self.assertUnbackedRows(
            setup, sessions, "max_sessions")
        bootstrap = copy.deepcopy(rows)
        doc = self.find(bootstrap, row="bootstrap_document")
        bootstrap.append(copy.deepcopy(doc))
        self.assertUnbackedRows(
            setup, bootstrap, "duplicate bootstrap_document")

    # S8 -- row/event bidirectional sweep: deleting the sole
    # issuance/registration event of a live row, deleting a
    # live row, unknown artifact kind, orphan artifact.
    def test_s8_row_event_bidirectional_sweep(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s8", "ctx-s8")
        for event_type, needle in (
                ("context.registered", "context row"),
                ("grant.issued", "grant row"),
                ("plan_approval.registered", "plan_approval row"),
                ("orchestration.plan_saved", "plan row"),
                ("principal.rotation_attested",
                 "rotation_attested")):
            deleted = copy.deepcopy(rows)
            event = self.find(deleted, event_type=event_type)
            deleted.remove(event)
            with self.subTest(delete_event=event_type):
                self.assertUnbackedRows(setup, deleted, needle)
        for row_kind in ("principal", "plan_approval", "grant",
                         "context", "approval", "actor_session",
                         "attempt", "plan", "bootstrap_document"):
            deleted = copy.deepcopy(rows)
            row = self.find(deleted, row=row_kind)
            deleted.remove(row)
            with self.subTest(delete_row=row_kind):
                report = self.verify_rows(setup, deleted)
                self.assertIs(report.get("ok"), False, report)
        unknown = copy.deepcopy(rows)
        artifact = next(
            r for r in unknown
            if r.get("row") == "authority_artifact"
            and r.get("kind") == "approval")
        forged = copy.deepcopy(artifact)
        forged["kind"] = "evil_kind"
        unknown.append(forged)
        self.assertUnbackedRows(
            setup, unknown, "unknown authority artifact kind")
        orphan = copy.deepcopy(rows)
        artifact = next(
            r for r in orphan
            if r.get("row") == "authority_artifact"
            and r.get("kind") == "rotation_attestation")
        forged = copy.deepcopy(artifact)
        forged["subject_id"] = "mallory"
        orphan.append(forged)
        self.assertUnbackedRows(setup, orphan, "rotation_attestation")

    # S9 -- plan row definition tamper against the signed
    # plan_definition_digest.
    def test_s9_plan_definition_tamper_unbacked(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s9", "ctx-s9")
        tampered = copy.deepcopy(rows)
        plan = self.find(tampered, row="plan")
        for task in plan["tasks"]:
            if task["id"] == "write":
                task["arguments"] = {"note_id": "evil",
                                     "text": "evil"}
        self.assertUnbackedRows(
            setup, tampered, "plan_definition_digest")

    # S10 -- lifecycle direction: revoked grant backing use,
    # session expiry beyond its document / kernel TTL cap,
    # fake session close, context trust forgery.
    def test_s10_lifecycle_direction(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s10", "ctx-s10")
        revoked = copy.deepcopy(rows)
        self.find(revoked, row="grant")["status"] = "revoked"
        self.assertUnbackedRows(setup, revoked, "revoked")
        expiry = copy.deepcopy(rows)
        self.find(expiry, row="actor_session")["expires_at"] = \
            "2999-01-01T00:00:00+00:00"
        self.find(expiry, event_type="actor_session.opened")[
            "payload"]["expires_at"] = "2999-01-01T00:00:00+00:00"
        self.assertUnbackedRows(setup, expiry, "session")
        # TTL-isolated: parent-session proof removes the
        # document cap, leaving the kernel TTL cap as the
        # sole gate for a 2999 expiry (m120).
        ttl = copy.deepcopy(rows)
        session_row = self.find(ttl, row="actor_session")
        opened = self.find(ttl, event_type="actor_session.opened")
        for target in (session_row, opened["payload"]):
            target["expires_at"] = "2999-01-01T00:00:00+00:00"
            target["proof_type"] = "parent_session"
        session_row["parent_session_id"] = session_row["id"]
        opened["payload"]["parent_actor_session_ref"] = \
            session_row["id"]
        self.assertUnbackedRows(setup, ttl, "TTL")
        closed = copy.deepcopy(rows)
        closed.append({
            "row": "audit_event",
            "event_type": "actor_session.closed",
            "actor": "agent-a", "subject": "session-nope",
            "payload": {"reason": "closed"},
            "occurred_at": "2026-12-20T07:00:00+00:00"})
        self.assertUnbackedRows(
            setup, closed, "actor_session.closed")
        trust = copy.deepcopy(rows)
        self.find(trust, row="context")["trust"] = "simulated"
        self.assertUnbackedRows(setup, trust, "context")
        bound = copy.deepcopy(rows)
        self.find(bound, event_type="actor_session.opened")[
            "payload"]["bound_runtime_principal"] = "cli:local"
        self.assertUnbackedRows(
            setup, bound, "bound_runtime_principal")

    # S11 -- honest replay: second execute of the same plan
    # task returns the recorded result, appends replayed,
    # and the export still verifies.
    def test_s11_honest_replay_ok(self):
        with self.arranged():
            setup = self.r7.arrange_use("plan-s11", "ctx-s11")
            first = self.r7.execute_upstream(setup)
            self.assertArranged(
                first.get("status") == "succeeded",
                f"first failed: {first}")
            second = self.r7.execute_upstream(setup)
            self.assertArranged(
                second.get("status") == "succeeded",
                f"replay failed: {second}")
            path, rows = self.r7.export_rows()
            setup["path"] = path
            self.assertArranged(
                any(r.get("event_type") == "tool_call.replayed"
                    for r in rows),
                "no replayed event arranged")
        self.assertHonestOk(setup, rows)

    # S12 -- approval time binding: intent after the signed
    # approval expiry (session/grant stretched to stay live),
    # consumed_at forged outside validity.
    def test_s12_approval_time_binding(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s12", "ctx-s12")
        from datetime import datetime, timedelta
        late = copy.deepcopy(rows)
        approval = self.find(late, row="approval")
        expiry = datetime.fromisoformat(
            approval["expires_at"].replace("Z", "+00:00"))
        intent_at = (expiry + timedelta(minutes=5)).isoformat()
        session = self.find(late, row="actor_session")
        session["expires_at"] = (
            expiry + timedelta(minutes=30)).isoformat()
        self.find(late, event_type="actor_session.opened")[
            "payload"]["expires_at"] = session["expires_at"]
        _, attempt, _ = self.write_parts(late)
        for row in late:
            if row.get("event_type") in (
                    "tool_call.intent_recorded",
                    "tool_call.succeeded") and row["payload"].get(
                        "attempt_id") == attempt["id"]:
                row["occurred_at"] = intent_at
        self.assertUnbackedRows(setup, late,
                                "approval")
        forged = copy.deepcopy(rows)
        self.find(forged, row="approval")["consumed_at"] = \
            "2999-01-01T00:00:00+00:00"
        self.assertUnbackedRows(setup, forged, "consumed_at")

    # S13 -- compensation direction in the export: a
    # compensate-phase intent with no prior execute attempt
    # of the same plan task.
    def test_s13_compensation_without_execute_unbacked(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s13", "ctx-s13")
        from uao.verify_use import _digest, _parse_dt
        intent, attempt, _ = self.write_parts(rows)
        intent["payload"]["task_phase"] = "compensate"
        attempt["task_phase"] = "compensate"
        terms = {f: attempt.get(f) for f in (
            "id", "actor", "operation_key", "resource",
            "action_digest", "idempotency_key",
            "policy_decision_id", "approval_id",
            "action_fingerprint", "plan_id", "task_id",
            "task_phase", "arguments_digest", "grant_id",
            "session_id", "budget_cost", "created_at")}
        terms["created_at"] = _parse_dt(
            terms["created_at"]).astimezone(timezone.utc).isoformat()
        intent["payload"]["attempt_terms_digest"] = _digest(
            {"attempt_terms": terms})
        self.assertUnbackedRows(
            setup, rows,
            "compensation without a prior execute")

    # S14 -- unknown external event and fake task transition.
    def test_s14_unknown_external_and_task_transition(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s14", "ctx-s14")
        honest_time = max(
            r["occurred_at"] for r in rows
            if r.get("row") == "audit_event")
        forged = copy.deepcopy(rows)
        forged.append({
            "row": "audit_event", "event_type": "external.evil",
            "actor": "agent-a", "subject": "x", "payload": {},
            "occurred_at": honest_time})
        self.assertUnbackedRows(setup, forged, "external.evil")
        forged = copy.deepcopy(rows)
        forged.append({
            "row": "audit_event",
            "event_type": "orchestration.task_transition",
            "actor": "agent-a", "subject": "plan-s14:write",
            "payload": {"plan_id": "plan-s14", "task_id": "write",
                        "status": "succeeded",
                        "attempt_id": "attempt-nope",
                        "result_digest": "sha256:" + "0" * 64},
            "occurred_at": honest_time})
        self.assertUnbackedRows(setup, forged, "task_transition")
        forged = copy.deepcopy(rows)
        forged.append({
            "row": "audit_event",
            "event_type": "orchestration.task_transition",
            "actor": "agent-a", "subject": "plan-nope:write",
            "payload": {"plan_id": "plan-nope",
                        "task_id": "write",
                        "status": "running"},
            "occurred_at": honest_time})
        self.assertUnbackedRows(setup, forged, "task_transition")

    # S15 -- generated delete/duplicate sweep over every
    # event type and row type in the honest export: no
    # single deletion or duplication verifies ok, except
    # deleting one of several handler_registered events for
    # an operation that stays registered (named in
    # docs/SELF_AUDIT_010.md).  Deleting one unused
    # operation_manifest row escaped on the 0.10.0 baseline;
    # the signed component digest now catches it.
    def test_s15_generated_delete_duplicate_sweep(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-s15", "ctx-s15")
        escapes = []
        checked = 0
        event_types = sorted({r["event_type"] for r in rows
                              if r.get("row") == "audit_event"})
        for event_type in event_types:
            for mode in ("delete", "duplicate"):
                mutated = copy.deepcopy(rows)
                event = self.find(mutated, event_type=event_type)
                if mode == "delete":
                    mutated.remove(event)
                else:
                    mutated.append(copy.deepcopy(event))
                report = self.verify_rows(setup, mutated)
                checked += 1
                if report.get("ok") is True:
                    escapes.append((mode, "event", event_type))
        row_types = sorted({r["row"] for r in rows
                            if r.get("row") != "audit_event"})
        for row_type in row_types:
            for mode in ("delete", "duplicate"):
                mutated = copy.deepcopy(rows)
                row = self.find(mutated, row=row_type)
                if mode == "delete":
                    mutated.remove(row)
                else:
                    mutated.append(copy.deepcopy(row))
                report = self.verify_rows(setup, mutated)
                checked += 1
                if report.get("ok") is True:
                    escapes.append((mode, "row", row_type))
        self.assertGreater(checked, 40)
        self.assertEqual(
            escapes,
            [("delete", "event", "tool_call.handler_registered")],
            "generated delete/duplicate escapes changed; each "
            "escape is a hole to name, not hide")


if __name__ == "__main__":
    unittest.main()
