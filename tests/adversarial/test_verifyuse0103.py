"""Generative attack on verify_use 0.10.2: adjacent doors (0.10.3).

Red record: docs/evidence/verifyuse0102-red.txt (honest ok,
attacks 1/2/3/3b/4/5 all ok:true unbacked:0 on 0.10.2).
Attacker model as before: compromised kernel rewrites the
export and rechains; no owner anchor.  Each test arranges the
honest Ed25519 scenario through a real kernel, proves it
verifies ok, then rewrites rows/events and demands ok:false
with the named reason.
declared-setup-error: none
"""

from __future__ import annotations

import copy
import itertools
import sys
import unittest
from datetime import timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from adversarial.test_selfaudit010 import SelfAudit010Tests  # noqa: E402

READ_OP = "uao.agent-planner:plan"
WRITE_OP = "uao.notes-writer2:write_note"


def retarget(intent, attempt):
    from uao.verify_use import _digest, _parse_dt
    terms = {f: attempt.get(f) for f in (
        "id", "actor", "operation_key", "resource",
        "action_digest", "idempotency_key",
        "policy_decision_id", "approval_id",
        "action_fingerprint", "plan_id", "task_id",
        "task_phase", "arguments_digest", "grant_id",
        "session_id", "budget_cost", "created_at")}
    created = _parse_dt(terms["created_at"])
    terms["created_at"] = created.astimezone(
        timezone.utc).isoformat()
    intent["payload"]["attempt_terms_digest"] = _digest(
        {"attempt_terms": terms})


def forge_arguments(intent, attempt, arguments, *,
                    digest_arguments=None):
    """Rewrite intent arguments + every public digest."""
    from uao.verify_use import _digest, _recompute_action_digest
    intent["payload"]["arguments"] = arguments
    attempt["arguments_digest"] = _digest(
        digest_arguments if digest_arguments is not None
        else arguments)
    binding = intent["payload"]["action_binding"]
    attempt["action_digest"] = intent["payload"][
        "action_digest"] = _recompute_action_digest(
            actor="agent-a",
            operation=intent["payload"]["operation"],
            resource=intent["payload"]["resource"],
            idempotency_key=attempt["idempotency_key"],
            arguments_digest=attempt["arguments_digest"],
            binding=binding)
    component, _, operation = intent["payload"][
        "operation"].partition(":")
    attempt["action_fingerprint"] = _digest({
        "actor": "agent-a", "component": component,
        "operation": operation,
        "resource": intent["payload"]["resource"],
        "arguments_digest": attempt["arguments_digest"]})
    retarget(intent, attempt)


def plan_idem(plan_id, task_id, phase, attempt_no=1):
    from uao.verify_use import _digest
    return "plan-task:" + _digest({
        "plan_id": plan_id, "task_id": task_id,
        "task_phase": phase,
        "attempt_no": attempt_no})[:32]


class NarrowerSoundnessTests(unittest.TestCase):
    def test_narrower_brute_force_sound_both_copies(self):
        from uao.models import (
            resource_pattern_is_narrower as narrower,
            resource_pattern_matches as matches)
        from uao.verify_use import (
            resource_pattern_is_narrower as narrower_copy,
            resource_pattern_matches as matches_copy)
        segs = ["a", "b", "*", "**", "a*", "?", "notes"]
        pats = ["/".join(p) for length in (1, 2)
                for p in itertools.product(segs, repeat=length)]
        pats += ["a/b/c", "a/b/*", "a/**/**", "**/a", "a/**/b",
                 "notes/*", "notes/**", "none"]
        resources = ["/".join(p) for length in (1, 2, 3)
                     for p in itertools.product(
                         ["a", "b", "ab", "notes", "none"],
                         repeat=length)]
        matched = {p: [r for r in resources if matches(p, r)]
                   for p in pats}
        violations = []
        for child in pats:
            for parent in pats:
                self.assertEqual(
                    narrower(child, parent),
                    narrower_copy(child, parent),
                    (child, parent))
                if narrower(child, parent) and matched[child]:
                    escaped = [r for r in matched[child]
                               if not matches(parent, r)]
                    if escaped:
                        violations.append(
                            (child, parent, escaped[:2]))
        self.assertEqual(violations, [])
        self.assertFalse(narrower("notes", "notes/*"))
        self.assertTrue(narrower("notes/x", "notes/*"))
        self.assertTrue(narrower("notes", "notes/**"))
        for pat in pats:
            self.assertTrue(narrower(pat, pat), pat)
            for resource in resources:
                self.assertEqual(
                    matches(pat, resource),
                    matches_copy(pat, resource))

    def test_redact_copy_equivalence(self):
        from uao.canonical import redact
        from uao.verify_use import _redact_copy
        cases = [
            {"goal": "x", "api_key": "sk-123456789012",
             "nested": {"password": "hunter2", "ok": 1},
             "list": [{"token": "t"}, "Bearer abcdefghij"],
             "note": "password=hunter2 done",
             "session_ref": "vault://x"},
            {"goal": "real upstream"},
            {"a": "[redacted]"},
        ]
        for case in cases:
            self.assertEqual(_redact_copy(case), redact(case),
                             case)


class ResolveRefsTests(unittest.TestCase):
    def test_ref_outside_dependencies_refused(self):
        from uao.verify_use import _resolve_signed_refs
        with self.assertRaises(ValueError):
            _resolve_signed_refs(
                {"goal": "$write.goal"},
                {"write": {"goal": "x"}}, {"upstream"})
        with self.assertRaises(ValueError):
            _resolve_signed_refs(
                {"goal": "$upstream.missing"},
                {"upstream": {"goal": "x"}}, {"upstream"})
        self.assertEqual(
            _resolve_signed_refs(
                {"goal": "$upstream.goal"},
                {"upstream": {"goal": "x"}}, {"upstream"}),
            {"goal": "x"})


class VerifyUse0103Tests(SelfAudit010Tests):
    # T1 -- context tenant/deployment/fields vs signed document.
    def test_t1_context_rewrite_unbacked(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-t1", "ctx-t1")
        self.assertHonestOk(setup, rows)
        from uao.audit import _context_row_digest
        from uao.verify_use import _digest, _recompute_action_digest
        for field, value in (
                ("tenant_id", "evil-tenant"),
                ("deployment_id", "evil-deployment"),
                ("goal", "evil goal"),
                ("policy_profile", "read_only"),
                ("risk_level", "low"),
                ("version", "2")):
            with self.subTest(field=field):
                attacked = copy.deepcopy(rows)
                intent, attempt, succeeded = self.write_parts(
                    attacked)
                attacked = [r for r in attacked
                            if r is not intent
                            and r is not attempt
                            and r is not succeeded]
                approval = self.find(
                    attacked, row="approval", status="consumed")
                approval["status"] = "approved"
                approval["consumed_at"] = None
                ctx = self.find(attacked, row="context")
                ctx[field] = value
                ctx["context_digest"] = _context_row_digest(ctx)
                self.find(
                    attacked,
                    event_type="context.registered")["payload"][
                        "context_digest"] = ctx["context_digest"]
                intent, attempt, _ = self.read_parts(attacked)
                binding = intent["payload"]["action_binding"]
                binding["tenant_id"] = ctx["tenant_id"]
                binding["deployment_id"] = ctx["deployment_id"]
                binding["context_digest"] = _digest({
                    "id": ctx.get("id"), "goal": ctx.get("goal"),
                    "allowed_operations": sorted(
                        ctx.get("allowed_operations") or ()),
                    "allowed_resources": list(
                        ctx.get("allowed_resources") or ()),
                    "policy_profile": ctx.get("policy_profile"),
                    "risk_level": ctx.get("risk_level"),
                    "tenant_id": ctx.get("tenant_id"),
                    "deployment_id": ctx.get("deployment_id"),
                    "version": ctx.get("version"),
                    "expires_at": ctx.get("expires_at"),
                    "success_criteria": list(
                        ctx.get("success_criteria") or ())})
                attempt["action_digest"] = intent["payload"][
                    "action_digest"] = _recompute_action_digest(
                        actor="agent-a", operation=READ_OP,
                        resource="none",
                        idempotency_key=attempt[
                            "idempotency_key"],
                        arguments_digest=attempt[
                            "arguments_digest"],
                        binding=binding)
                retarget(intent, attempt)
                needles = ("signed envelope",
                           "context tenant/deployment != grant",
                           "action_binding tenant/deployment "
                           "!= grant") \
                    if field in ("tenant_id",
                                 "deployment_id") else \
                    ("signed document",)
                self.assertUnbackedRows(
                    setup, attacked, *needles)

    # T2 -- compensate phase with no signed compensation.
    def test_t2_compensate_without_definition_unbacked(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-t2", "ctx-t2")
        self.assertHonestOk(setup, rows)
        attacked = copy.deepcopy(rows)
        intent, attempt, succeeded = self.read_parts(attacked)
        i2, a2, s2 = self.clone_attempt(
            attacked, intent, attempt, succeeded,
            "attempt-comp-t2")
        i2["payload"]["task_phase"] = "compensate"
        a2["task_phase"] = "compensate"
        a2["idempotency_key"] = plan_idem(
            setup["plan_id"], "upstream", "compensate")
        forge_arguments(i2, a2, {"goal": "EVIL COMPENSATE"})
        self.assertUnbackedRows(
            setup, attacked,
            "no compensation definition in the signed plan")

    # T3 -- signed arguments: $ref / redacted / non-dict.
    def test_t3_signed_arguments_total(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-t3", "ctx-t3")
        self.assertHonestOk(setup, rows)

        def downstream(arguments, **kwargs):
            attacked = copy.deepcopy(rows)
            intent, attempt, succeeded = self.read_parts(
                attacked)
            i2, a2, s2 = self.clone_attempt(
                attacked, intent, attempt, succeeded,
                "attempt-downstream-t3")
            i2["payload"]["task_id"] = "downstream"
            a2["task_id"] = "downstream"
            a2["idempotency_key"] = plan_idem(
                setup["plan_id"], "downstream", "execute")
            forge_arguments(i2, a2, arguments, **kwargs)
            return attacked

        # Honest downstream: $upstream.goal resolves to the
        # succeeded upstream result goal.
        self.assertHonestOk(
            setup, downstream({"goal": "real upstream"}))
        # $ref task with evil goal.
        self.assertUnbackedRows(
            setup, downstream({"goal": "EVIL GOAL"}),
            "resolved signed plan task arguments")
        # Redacted marker + forged digest on the literal task.
        attacked = copy.deepcopy(rows)
        intent, attempt, _ = self.read_parts(attacked)
        forge_arguments(
            intent, attempt, {"goal": "[redacted]"},
            digest_arguments={"goal": "EVIL GOAL"})
        self.assertUnbackedRows(
            setup, attacked,
            "resolved signed plan task arguments")
        # Non-dict intent arguments.
        attacked = copy.deepcopy(rows)
        intent, attempt, _ = self.read_parts(attacked)
        forge_arguments(
            intent, attempt, "EVIL",
            digest_arguments={"goal": "EVIL GOAL"})
        self.assertUnbackedRows(
            setup, attacked,
            "signed plan argument comparison cannot be "
            "disabled")
        # Extra argument beside the signed one.
        attacked = copy.deepcopy(rows)
        intent, attempt, _ = self.read_parts(attacked)
        forge_arguments(
            intent, attempt,
            {"goal": "real upstream", "extra": "evil"})
        self.assertUnbackedRows(
            setup, attacked,
            "resolved signed plan task arguments")

        # Attempt_no beyond the signed retries bound.
        attacked = downstream({"goal": "real upstream"})
        intent = next(
            r for r in attacked
            if r.get("event_type")
            == "tool_call.intent_recorded"
            and r["payload"].get("task_id") == "downstream")
        attempt = next(
            r for r in attacked if r.get("row") == "attempt"
            and r.get("task_id") == "downstream")
        attempt["idempotency_key"] = plan_idem(
            setup["plan_id"], "downstream", "execute", 2)
        forge_arguments(
            intent, attempt, {"goal": "real upstream"})
        self.assertUnbackedRows(
            setup, attacked, "signed retries bound")
        # Poll phase on a non-check_task operation.
        attacked = copy.deepcopy(rows)
        intent, attempt, succeeded = self.read_parts(attacked)
        i2, a2, s2 = self.clone_attempt(
            attacked, intent, attempt, succeeded,
            "attempt-poll-t3")
        i2["payload"]["task_phase"] = "poll"
        a2["task_phase"] = "poll"
        a2["idempotency_key"] = plan_idem(
            setup["plan_id"], "upstream", "poll", 1001)
        forge_arguments(
            i2, a2, {"human_task_id": "human-1",
                     "assignee": "vooo"})
        self.assertUnbackedRows(
            setup, attacked, "is not check_task")
        # Redacted non-plan arguments: no signed proof.
        attacked = copy.deepcopy(rows)
        intent, attempt, _ = self.read_parts(attacked)
        intent["payload"]["plan_id"] = ""
        intent["payload"]["task_id"] = ""
        intent["payload"]["task_phase"] = ""
        attempt["plan_id"] = ""
        attempt["task_id"] = ""
        attempt["task_phase"] = ""
        forge_arguments(
            intent, attempt, {"goal": "[redacted]"},
            digest_arguments={"goal": "EVIL GOAL"})
        self.assertUnbackedRows(
            setup, attacked, "redaction disables comparison")
        # Signed task resource rewrite.
        attacked = copy.deepcopy(rows)
        intent, attempt, _ = self.write_parts(attacked)
        intent["payload"]["resource"] = "notes/evil"
        attempt["resource"] = "notes/evil"
        forge_arguments(
            intent, attempt,
            {"note_id": "round6", "text": "round6 note"})
        self.assertUnbackedRows(
            setup, attacked, "signed plan task resource")

    # T4 -- child grant historical terms.
    def test_t4_child_terms_proven_at_issuance(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-t4", "ctx-t4")
            # Grandchild, so parent_terms_digest chains exist.
            grandchild = setup["client"].call(
                "grant_issue_child", {
                    "parent_grant_id": setup["child_id"],
                    "subject": "agent-a",
                    "operations": [READ_OP],
                    "resources": ["none"], "scopes": [],
                    "ttl_seconds": 600, "max_calls": 3,
                    "budget_units": 3,
                    "context_pack_id": "ctx-t4"})["grant"]
            self.assertArranged(grandchild.get("id"))
            _, rows = self.r7.export_rows()
            setup["grandchild_id"] = grandchild["id"]
        self.assertHonestOk(setup, rows)
        from uao.verify_use import grant_terms_digest

        def child_parts(attacked):
            grant = self.find(
                attacked, row="grant", id=setup["child_id"])
            event = self.find(
                attacked, event_type="grant.child_issued",
                subject=setup["child_id"])
            return grant, event

        # Tenant rewrite + parent_terms_digest deletion,
        # grandchild digest recomputed (repro attack 4).
        attacked = copy.deepcopy(rows)
        grant, event = child_parts(attacked)
        grant["tenant_id"] = "evil-tenant"
        grant["parent_terms_digest"] = ""
        event["payload"]["parent_terms_digest"] = ""
        gc = self.find(attacked, row="grant",
                       id=setup["grandchild_id"])
        gc["parent_terms_digest"] = grant_terms_digest(grant)
        self.find(
            attacked, event_type="grant.child_issued",
            subject=setup["grandchild_id"])["payload"][
                "parent_terms_digest"] = gc[
                    "parent_terms_digest"]
        self.assertUnbackedRows(
            setup, attacked,
            "tenant_id differs from parent tenant_id",
            "tenant_id not inherited from parent",
            "parent_terms_digest missing")
        # issued_at rewrite (row + event).
        attacked = copy.deepcopy(rows)
        grant, event = child_parts(attacked)
        grant["issued_at"] = "2026-12-20T00:00:00Z"
        event["payload"]["issued_at"] = grant["issued_at"]
        self.assertUnbackedRows(
            setup, attacked, "child_terms_digest")
        # Read child rewritten to write inside parent bounds
        # (row + event operations, terms digest stale).
        attacked = copy.deepcopy(rows)
        grant, event = child_parts(attacked)
        grant["operations"] = [READ_OP, WRITE_OP]
        grant["resources"] = ["none", "notes/*"]
        event["payload"]["operations"] = [READ_OP, WRITE_OP]
        event["payload"]["resources"] = ["none", "notes/*"]
        self.assertUnbackedRows(
            setup, attacked, "child_terms_digest")
        # Parent terms deletion alone.
        attacked = copy.deepcopy(rows)
        grant, event = child_parts(attacked)
        grant["parent_terms_digest"] = ""
        event["payload"]["parent_terms_digest"] = ""
        gc = self.find(attacked, row="grant",
                       id=setup["grandchild_id"])
        gc["parent_terms_digest"] = grant_terms_digest(grant)
        self.find(
            attacked, event_type="grant.child_issued",
            subject=setup["grandchild_id"])["payload"][
                "parent_terms_digest"] = gc[
                    "parent_terms_digest"]
        self.assertUnbackedRows(
            setup, attacked,
            "parent_terms_digest missing in child grant row")
        # Issued/expiry shifted together, digests recomputed:
        # only the issuance-event time window catches it.
        attacked = copy.deepcopy(rows)
        grant, event = child_parts(attacked)
        from datetime import datetime, timedelta
        for field in ("issued_at", "expires_at"):
            shifted = datetime.fromisoformat(
                grant[field].replace("Z", "+00:00")) + \
                timedelta(hours=2)
            grant[field] = shifted.isoformat().replace(
                "+00:00", "Z")
            event["payload"][field] = grant[field]
        event["payload"]["child_terms_digest"] = \
            grant_terms_digest(grant)
        gc = self.find(attacked, row="grant",
                       id=setup["grandchild_id"])
        gc["parent_terms_digest"] = grant_terms_digest(grant)
        self.find(
            attacked, event_type="grant.child_issued",
            subject=setup["grandchild_id"])["payload"][
                "parent_terms_digest"] = gc[
                    "parent_terms_digest"]
        self.assertUnbackedRows(
            setup, attacked, "issuance window")
        # Depth rewrite (grandchild removed so its own
        # depth check cannot mask the child's).
        attacked = [r for r in copy.deepcopy(rows)
                    if r.get("id") != setup["grandchild_id"]
                    and r.get("subject")
                    != setup["grandchild_id"]]
        grant, event = child_parts(attacked)
        grant["depth_remaining"] = 0
        event["payload"]["depth_remaining"] = 0
        self.assertUnbackedRows(
            setup, attacked,
            "depth_remaining does not narrow by exactly one",
            "depth_remaining is not parent depth minus one")

    # T5 -- narrower direction in the grant chain.
    def test_t5_child_resource_base_not_narrower(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-t5", "ctx-t5")
        self.assertHonestOk(setup, rows)
        attacked = copy.deepcopy(rows)
        grant = self.find(attacked, row="grant",
                          id=setup["child_id"])
        grant["resources"] = ["notes"]
        event = self.find(
            attacked, event_type="grant.child_issued",
            subject=setup["child_id"])
        event["payload"]["resources"] = ["notes"]
        self.assertUnbackedRows(
            setup, attacked, "resources not narrower")

    # T6 -- fake non-effect events.
    def test_t6_fake_non_effect_events(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-t6", "ctx-t6")
        self.assertHonestOk(setup, rows)
        intent, attempt, _ = self.read_parts(rows)
        binding = copy.deepcopy(
            intent["payload"]["action_binding"])

        def with_event(event):
            attacked = copy.deepcopy(rows)
            attacked.append(event)
            return attacked

        base = {
            "row": "audit_event", "sequence": 9999,
            "previous_digest": "sha256:" + "0" * 64,
            "event_digest": "sha256:" + "0" * 64,
            "occurred_at": intent["occurred_at"],
            "subject": READ_OP,
        }
        # Denied by an invented actor with a copied binding.
        from uao.verify_use import _digest, _recompute_action_digest
        denied_payload = {
            "reasons": ["mallory says no"],
            "operation": READ_OP, "resource": "none",
            "idempotency_key": "mallory-key",
            "arguments_digest": _digest({"goal": "evil"}),
            "context_id": "ctx-t6",
            "grant_id": setup["grant_id"],
            "actor_session_ref": setup["session"]["session_id"],
            "action_binding": binding,
        }
        denied_payload["action_digest"] = \
            _recompute_action_digest(
                actor="mallory", operation=READ_OP,
                resource="none",
                idempotency_key="mallory-key",
                arguments_digest=denied_payload[
                    "arguments_digest"],
                binding=binding)
        self.assertUnbackedRows(
            setup, with_event({
                **base, "event_type": "tool_call.denied",
                "actor": "mallory", "payload": denied_payload}),
            "no actor_binding row")
        # Approval_required for a read operation.
        self.assertUnbackedRows(
            setup, with_event({
                **base,
                "event_type": "tool_call.approval_required",
                "actor": "agent-a",
                "payload": {**denied_payload,
                            "action_digest":
                                _recompute_action_digest(
                                    actor="agent-a",
                                    operation=READ_OP,
                                    resource="none",
                                    idempotency_key=
                                        "mallory-key",
                                    arguments_digest=
                                        denied_payload[
                                            "arguments_digest"],
                                    binding=binding)}}),
            "requires no approval")
        # Replay_denied by mallory on the honest attempt.
        self.assertUnbackedRows(
            setup, with_event({
                **base, "event_type": "tool_call.replay_denied",
                "actor": "mallory",
                "payload": {"attempt_id": attempt["id"],
                            "reasons": ["fake"]}}),
            "replay_denied")
        # Recovered by mallory.
        self.assertUnbackedRows(
            setup, with_event({
                **base,
                "event_type":
                    "tool_call.recovered_unknown_outcome",
                "actor": "mallory",
                "payload": {"attempt_id": attempt["id"],
                            "reconciliation_case_id":
                                "recon-fake"}}),
            "is not system")

    # T7 -- temporal coherence.
    def test_t7_temporal_coherence(self):
        with self.arranged():
            setup, rows = self.honest_export("plan-t7", "ctx-t7")
        self.assertHonestOk(setup, rows)
        from datetime import datetime, timedelta
        # Intent stamped 60s before its session opened
        # (inside the sequence/time tolerance, so only the
        # causal session check catches it).
        attacked = copy.deepcopy(rows)
        opened = self.find(
            attacked, event_type="actor_session.opened")
        opened_at = datetime.fromisoformat(
            opened["occurred_at"].replace("Z", "+00:00"))
        intent, attempt, succeeded = self.read_parts(attacked)
        before = (opened_at - timedelta(seconds=60)).isoformat(
        ).replace("+00:00", "Z")
        intent["occurred_at"] = before
        attempt["created_at"] = before
        attempt["updated_at"] = before
        succeeded["occurred_at"] = before
        retarget(intent, attempt)
        self.assertUnbackedRows(
            setup, attacked,
            "intent occurred before session opened")
        # Attempt created an hour after its intent, every
        # later stamp shifted with it: only the attempt/
        # intent window catches it.
        attacked = copy.deepcopy(rows)
        intent, attempt, succeeded = self.write_parts(attacked)
        intent_at = datetime.fromisoformat(
            intent["occurred_at"].replace("Z", "+00:00"))
        shifted = (intent_at + timedelta(hours=1)).isoformat(
        ).replace("+00:00", "Z")
        attempt["created_at"] = shifted
        attempt["updated_at"] = shifted
        succeeded["occurred_at"] = shifted
        for row in attacked:
            if row.get("row") == "audit_event" and \
                    row.get("sequence", 0) > \
                    succeeded.get("sequence", 0):
                stamp = datetime.fromisoformat(
                    row["occurred_at"].replace("Z", "+00:00"))
                row["occurred_at"] = (
                    stamp + timedelta(hours=1)).isoformat(
                    ).replace("+00:00", "Z")
        retarget(intent, attempt)
        self.assertUnbackedRows(
            setup, attacked, "outside the intent time window")


if __name__ == "__main__":
    unittest.main()
