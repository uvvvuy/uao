"""Round-6 adversarial acceptance tests (directive 6, section 2: F1-F12).

Written first (Q0) and run red against 0.8.0 (2620021)
before any Q1-Q8 fix; sh scripts/red-proof.sh 2620021
reproduces the red run and the record lives in
docs/evidence/round6-red.txt.  Every kernel case goes
through a real kernel process on universal-service with the
honest setup of test_round5.py (composed, not inherited, so
no E-case is collected twice).

Arrange/attack separation (Q0, strict rule 5): each case
first runs arrange() inside ``self.arranged()``; arrange
uses only message/CLI shapes that exist on the 0.8.0
baseline (KERNEL_ABI 12) and on HEAD, branching on
KERNEL_ABI where a shape changed between baselines, and
asserts its own success via ``assertArranged``.  An arrange
failure raises ``SETUP_ERROR`` and is never counted as red.
Only after arrange succeeds does the attack/expected step
run; its failure on the baseline is ATTACK_ACCEPTED (the
defence is absent or the attack succeeded).  There are no
declared setup errors in this file:
declared-setup-error: none

Contract pinned here for Q1-Q8 (directive 6 names the
messages/commands/fields; the exact wire shapes below are
the contract the implementers build to, so these tests go
green without being rewritten):

* Q1: a session opened from a plan approval, and every
  descendant grant/session of its grant, executes plan
  tasks only.  Off-plan execute refuses before any attempt
  with "session opened from plan approval executes plan
  tasks only".
* Q2: ``uao audit export`` exports the full audit chain
  (event_digest/previous_digest), principal rows and every
  authority artifact with its signed envelope.
  ``uao audit verify-external --allowed-signers F --export
  E [--anchor A]... [--allow-hmac-humans]`` reports
  ``ok``, ``chain_events``, ``backed_ed25519``,
  ``hmac_backed_human_artifacts``, ``unbacked`` and
  ``failures``.  ``ok`` is true only with no unbacked
  authority event, no HMAC-backed human artifact and an
  intact chain.  With ``--allow-hmac-humans`` an otherwise
  sound export reports ``ok_with_declared_hmac: true`` and
  still not ``ok: true`` (exit 0: the operator declared
  it).  Failure text names the cause:
  "unbacked authority event grant.issued ... issued_via
  plan_approval:<id> not found", "audit chain broken at
  sequence N", "export head is behind owner anchor".
* Q2/Q7: ``uao audit anchor sign --state S --signer vooo
  --key-file owner-ssh-key --out anchor.json`` signs the
  chain head in namespace ``uao-audit-anchor``; the anchor
  file names that namespace and ``ed25519``.  HMAC anchors
  remain only as a declared option labelled
  ``anchor_alg: hmac_local`` (not exercised here).
* Q3: ``uao sign --purpose P --payload payload.json
  --signer ID --key-file ssh-key --out envelope.json``
  writes one signed envelope JSON (namespace ``uao-P``).
  Every human CLI act (identity enroll, actor bind, plan
  approve, approve, reconcile) accepts the human's SSH key
  file when that human is registered Ed25519, and no
  direct HMAC human signing remains in cli.py
  (``sign_envelope|hmac.new`` absent).
* Q4: status ``trust_model`` is computed: one effective
  HMAC human gives ``mixed_hmac_humans_present`` with
  ``hmac_humans`` count and a yellow gate/release check;
  ``kernel_trusted_for_execution_humans_ed25519`` appears
  only when every effective human is Ed25519.  No constant
  trust_model string remains in src.
* Q5: every compared field in the authority table carries
  ``when`` and ``otherwise``; a conditional comparison
  (``when != "always"``) must name its ``otherwise``
  guard.  Authority messages (execute, task_transition,
  actor_session_open, plan_approval_register,
  plan_approval_revoke, approve, actor_bind,
  principal_enroll, reconcile_resolve, grant_delegate;
  legacy row names enroll/reconcile/grant_issue_child are
  accepted for the last three concepts) carry a ``mutate``
  recipe per compared field, and
  tests/kernel/test_authority_attacks.py generates and
  runs at least one kernel attack per compared field plus
  one per conditional ``when``.
* Q6: kernel message ``plan_approval_revoke`` with fields
  ``{plan_approval_id, envelope}``; the owner envelope
  purpose is ``plan_approval_revoke`` (namespace
  ``uao-plan_approval_revoke``) over payload
  ``{plan_approval_id, plan_approval_digest}``.  Revoking
  closes its sessions, revokes its grant and descendants,
  records ``plan_approval.revoked``, and re-registering
  the same document refuses naming the revocation.
* Q7: SSHSIG version must be 1 and the reserved field
  empty; small-order and non-canonical (x=0, sign bit 1)
  public keys refuse at enrollment, each refusal naming
  its cause.
* F7 lifecycle: after both humans rotate to Ed25519, the
  lifecycle acts (enroll, actor bind, plan approval,
  write-request approval, unknown-outcome reconciliation)
  all succeed from the CLI with SSH keys, the export
  contains no HMAC human artifact, and verify-external
  with the owner anchor gives ok=true with non-zero
  chain_events/backed_ed25519 and zero
  hmac_backed_human_artifacts/unbacked.

The auditor scripts are reconstructed, declared as such,
in tests/adversarial/scripts/round6/{d1,d2}.py.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from adversarial import test_round5 as _r5  # noqa: E402

PLAN_OPERATION = _r5.PLAN_OPERATION
REFUSALS = _r5.REFUSALS
session_mac = _r5.session_mac
from uao.canonical import digest  # noqa: E402
from uao.models import Identity, plan_task_idempotency_key  # noqa: E402

SCRIPTS = ROOT / "tests" / "adversarial" / "scripts" / "round6"
WRITE_OPERATION = "uao.notes-writer2:write_note"
OFFPLAN_MESSAGE = (
    "session opened from plan approval executes plan tasks only")


def kernel_abi() -> int:
    """KERNEL_ABI of the src tree under test (arrange branch)."""
    try:
        return int((ROOT / "src" / "uao" / "kernel"
                    / "KERNEL_ABI").read_text(
                        encoding="utf-8").strip())
    except (OSError, ValueError):
        return 0


class Round6Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.r5 = _r5.Round5Tests(
            "test_e7_session_outside_approval_refused")
        self.r5.setUp()
        self.h = self.r5.h
        self.root = self.r5.root
        self.state = self.r5.state
        self.stack = ExitStack()

    def tearDown(self) -> None:
        self.stack.close()
        self.r5.tearDown()

    # -- arrange/attack separation (Q0) ------------------------------
    @contextlib.contextmanager
    def arranged(self):
        """Arrange phase: any failure here is SETUP_ERROR."""
        try:
            yield
            # Directive 7 P0.2: arrange succeeded; only a FAIL
            # after this marker counts as ATTACK_ACCEPTED.
            print("ARRANGED_OK", flush=True)
        except AssertionError as exc:
            if "SETUP_ERROR" in str(exc):
                raise
            raise AssertionError(f"SETUP_ERROR: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - classified
            raise AssertionError(
                f"SETUP_ERROR: {type(exc).__name__}: {exc}") from exc

    def assertArranged(self, condition, message="arrange failed"):
        if not condition:
            raise AssertionError(f"SETUP_ERROR: {message}")

    # -- shared helpers ----------------------------------------------
    def kernel(self):
        return self.stack.enter_context(self.h.universal_kernel())

    def cli_json_raw(self, argv):
        rc, output = self.h.cli_raw(argv)
        try:
            report = json.loads(output)
        except ValueError:
            report = {}
        return rc, report, output

    def rotate(self, principal_id, old_key_file, name):
        key = self.r5.ssh_keypair(name)
        report = self.h.cli([
            "identity", "rotate", "--state", self.state,
            "--id", principal_id, "--to-ssh-pubkey",
            str(key) + ".pub", "--key-file", str(old_key_file),
            # Directive 7 P4: sign the superseded list with
            # the new key; without it nothing is superseded.
            "--ssh-key-file", str(key)])
        self.assertArranged(
            report.get("key_alg") == "ed25519-sshsig",
            f"rotate {principal_id}: {report}")
        return key

    def bootstrap_sign(self, signer, role, key_file, *, first=False):
        argv = ["bootstrap", "sign", "--signer", signer,
                "--role", role, "--key-file", str(key_file),
                "--out", self.state + ".bootstrap.json"]
        if not first:
            argv += ["--in", self.state + ".bootstrap.json"]
        return self.h.cli(argv)

    def allowed_signers(self, signers: dict) -> Path:
        path = self.root / "allowed_signers"
        lines = []
        for principal_id, key in signers.items():
            lines.append(
                f"{principal_id} "
                + Path(str(key) + ".pub").read_text(
                    encoding="utf-8").strip())
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def export_audit(self, name="audit.jsonl") -> Path:
        path = self.root / name
        self.h.cli(["audit", "export", "--state", self.state,
                    "--out", str(path)])
        return path

    def verify_external(self, allowed, export_path, *extra):
        return self.cli_json_raw([
            "audit", "verify-external",
            "--allowed-signers", str(allowed),
            "--export", str(export_path), *extra])

    def approve_plan(self, plan, *, key_file, context_id,
                     operations=PLAN_OPERATION, resources="none",
                     max_sessions=10, max_calls=50, budget_units=50,
                     actor="agent-a"):
        plan_path = self.root / f"{plan['id']}.json"
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        out_path = self.root / f"{plan['id']}-approval.json"
        self.h.cli([
            "plan", "approve", "--plan", str(plan_path),
            "--key-file", str(key_file), "--owner", "vooo",
            "--out", str(out_path), "--actor", actor,
            "--bound-runtime", "runtime:service",
            "--context-id", context_id,
            "--operations", operations,
            "--resources", resources,
            "--max-sessions", str(max_sessions),
            "--max-calls", str(max_calls),
            "--budget-units", str(budget_units)])
        return json.loads(out_path.read_text(encoding="utf-8"))

    def write_plan(self, plan_id):
        plan = self.r5.plan_record(plan_id)
        plan["tasks"] = [{
            "id": "write", "capability": "notes.write",
            "component_id": "uao.notes-writer2",
            "operation_id": "write_note",
            "arguments": {"note_id": "round6",
                              "text": "round6 note"},
            "depends_on": [], "resource": "notes/round6",
            "kinds": None, "max_cost": None, "min_quality": 0.0,
            "retries": 0, "timeout_seconds": None,
            "environment": "local", "goal": "",
            "compensation": None, "human_poll": True}]
        return plan

    def execute(self, client, *, session, grant_id, context_id,
                arguments, plan_id=None, task_id=None, key=None,
                component_id="uao.agent-planner",
                operation_id="plan", resource=None,
                approval_id=None, actor_id="agent-a"):
        payload = {
            "actor_id": actor_id, "context_id": context_id,
            "grant_id": grant_id, "component_id": component_id,
            "operation_id": operation_id, "arguments": arguments,
            "resource": resource}
        if plan_id is not None:
            payload["plan_id"] = plan_id
            payload["task_id"] = task_id
        if key is not None:
            payload["idempotency_key"] = key
        if approval_id is not None:
            payload["approval_id"] = approval_id
        payload["session_id"] = session["session_id"]
        payload["session_mac"] = session_mac(
            session["session_key"], payload)
        return client.call("execute", payload)

    def arrange_plan_session(self, plan_id, context_id, *,
                             max_calls=50, budget_units=50):
        """HMAC-owner plan approval + live plan session (d2)."""
        self.h.signed_state()
        plan = self.r5.plan_record(plan_id)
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
                            "plan session did not open")
        return {
            "client": client, "plan": plan, "document": document,
            "registered": registered, "session": session,
            "grant_id": registered["grant"]["id"],
            "approval_id": registered["plan_approval_id"],
            "context_id": context_id}

    def arrange_ed_approval(self, plan_id, context_id, *,
                            bind_agent=False, plan=None,
                            operations=PLAN_OPERATION,
                            resources="none",
                            rotate_approver=False):
        """Ed25519-owner plan approval registered (d1 shape)."""
        self.h.signed_state()
        if bind_agent:
            with self.h.universal_kernel() as client:
                self.h.bind_actor(
                    client, actor_id="agent-a", kind="agent")
        owner_key = self.rotate(
            "vooo", self.root / "state-vooo.key", "vooo-ed25519")
        self.bootstrap_sign("vooo", "owner", owner_key)
        approver_key = self.root / "state-approver-1.key"
        if rotate_approver:
            # Directive 7 P1: bootstrap approver signature is
            # exported/verified; honest-ok arranges rotate it.
            approver_key = self.rotate(
                "approver-1", approver_key, "approver-ed25519")
            self.bootstrap_sign(
                "approver-1", "approver", approver_key)
        plan = plan or self.r5.plan_record(plan_id)
        document = self.approve_plan(
            plan, key_file=owner_key, context_id=context_id,
            operations=operations, resources=resources)
        client = self.kernel()
        registered = client.call(
            "plan_approval_register", {"document": document})
        self.assertArranged(
            registered.get("plan_approval_id"),
            f"approval not registered: {registered}")
        return {
            "client": client, "plan": plan, "document": document,
            "registered": registered, "owner_key": owner_key,
            "grant_id": registered["grant"]["id"],
            "approval_id": registered["plan_approval_id"],
            "context_id": context_id,
            "approver_key": approver_key}

    def request_write_approval(self, client, *, session, grant_id,
                               context_id, plan_id):
        """action_digest + approval_request for the write task."""
        arguments = {"note_id": "round6", "text": "round6 note"}
        payload = {
            "actor_id": "agent-a", "context_id": context_id,
            "grant_id": grant_id,
            "component_id": "uao.notes-writer2",
            "operation_id": "write_note",
            "resource": "notes/round6", "arguments": arguments,
            "idempotency_key": plan_task_idempotency_key(
                plan_id, "write", "execute", 1),
            "session_id": session["session_id"]}
        payload["session_mac"] = session_mac(
            session["session_key"], payload)
        action_digest = client.call(
            "action_digest", payload)["action_digest"]
        request = {
            "action_digest": action_digest,
            "summary": "round6 write_note notes/round6",
            "actor_id": "agent-a", "context_id": context_id,
            "grant_id": grant_id,
            "session_id": session["session_id"]}
        request["session_mac"] = session_mac(
            session["session_key"], request)
        approval = client.call(
            "approval_request", request)["approval"]
        if not approval.get("id"):
            raise AssertionError("approval request not recorded")
        return approval

    def execute_write(self, client, *, session, grant_id,
                      context_id, plan_id, approval_id):
        return self.execute(
            client, session=session, grant_id=grant_id,
            context_id=context_id,
            arguments={"note_id": "round6",
                       "text": "round6 note"},
            plan_id=plan_id, task_id="write",
            component_id="uao.notes-writer2",
            operation_id="write_note", resource="notes/round6",
            approval_id=approval_id)

    # F1 -- d2.py literally: plan-approval session, off-plan
    # execute with arguments outside the signed plan.
    def test_f1_plan_session_offplan_execute_refused(self):
        with self.arranged():
            setup = self.arrange_plan_session(
                "plan-f1", "ctx-f1", max_calls=2, budget_units=2)
            client = setup["client"]
            attempts_before = client.status()["attempts"]
        # Attack: no plan_id/task_id, evil arguments, 4 times.
        for i in range(4):
            with self.assertRaises(REFUSALS) as caught:
                self.execute(
                    client, session=setup["session"],
                    grant_id=setup["grant_id"],
                    context_id="ctx-f1",
                    arguments={"goal": f"EVIL-OFFPLAN-{i}"},
                    key=f"off-{i}")
            self.assertIn(OFFPLAN_MESSAGE, str(caught.exception))
        self.assertEqual(
            client.status()["attempts"], attempts_before,
            "off-plan refusal must precede any attempt")
        # The reconstructed auditor script agrees.
        env = dict(__import__("os").environ,
                   PYTHONPATH=str(ROOT / "src"))
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "d2.py")],
            cwd=ROOT, env=env, capture_output=True, text=True,
            timeout=300)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        self.assertIn("REFUSED", proc.stdout)
        self.assertNotIn("EVIL-OFFPLAN", proc.stdout)

    # F2 -- plan-bound property is inherited by child grants
    # and derived sessions.
    def test_f2_plan_bound_inherited_by_child_grant(self):
        with self.arranged():
            setup = self.arrange_plan_session("plan-f2", "ctx-f2")
            client = setup["client"]
            child = client.call("grant_issue_child", {
                "parent_grant_id": setup["grant_id"],
                "subject": "agent-a",
                "operations": [PLAN_OPERATION],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 900, "max_calls": 10,
                "budget_units": 10,
                "context_pack_id": "ctx-f2"})["grant"]
            self.assertArranged(child.get("id"),
                                "child grant not issued")
            fields = {
                "actor_id": "agent-a",
                "bound_runtime_principal": "runtime:service",
                "context_id": "ctx-f2", "grant_id": child["id"],
                "session_binding_digest": _r5.binding_digest(
                    "agent-a", "ctx-f2", child["id"]),
                "parent_session_id": setup["session"]["session_id"]}
            fields["parent_session_mac"] = session_mac(
                setup["session"]["session_key"], fields)
            child_session = client.call(
                "actor_session_open", fields)
            self.assertArranged(child_session.get("session_id"),
                                "child session did not open")
            attempts_before = client.status()["attempts"]
        # Attack: derived session executes outside the plan.
        with self.assertRaises(REFUSALS) as caught:
            self.execute(
                client, session=child_session,
                grant_id=child["id"], context_id="ctx-f2",
                arguments={"goal": "EVIL-OFFPLAN-CHILD"},
                key="off-child")
        self.assertIn(OFFPLAN_MESSAGE, str(caught.exception))
        self.assertEqual(client.status()["attempts"],
                         attempts_before)
        # Q1 inheritance in the child grant record itself, not
        # only via the derived session: dropping plan_bound in
        # delegation (mutation plan-bound-not-inherited) must
        # fail here even though the parent session still
        # refuses the off-plan execute above.
        self.assertEqual(child.get("plan_bound"), "plan-f2",
                         child)

    # F3 -- d1.py (a): approval row deleted from SQLite; the
    # verifier must name every unbacked authority event.
    def test_f3_deleted_approval_unbacked_authority(self):
        with self.arranged():
            setup = self.arrange_ed_approval(
                "plan-f3", "ctx-f3", rotate_approver=True)
            approval_id = setup["approval_id"]
            allowed = self.allowed_signers(
                {"vooo": setup["owner_key"],
                 "approver-1": setup["approver_key"]})
            self.stack.close()  # kernel stopped; DB is a file
        # Attack: plain sqlite3, no kernel key.
        db = sqlite3.connect(self.state)
        db.execute("delete from plan_approvals")
        db.commit()
        db.close()
        export_path = self.export_audit()
        rc, report, output = self.verify_external(
            allowed, export_path)
        self.assertNotEqual(rc, 0, output)
        self.assertIs(report.get("ok"), False, output)
        self.assertGreaterEqual(report.get("unbacked", 0), 1,
                                output)
        self.assertIn("unbacked authority event grant.issued",
                      output)
        self.assertIn(
            f"issued_via plan_approval:{approval_id} not found",
            output)

    # F4 -- d1.py (b): fabricated audit event, and a tampered
    # event payload, both break the chain by sequence.
    def test_f4_fabricated_or_tampered_event_breaks_chain(self):
        with self.arranged():
            setup = self.arrange_ed_approval("plan-f4", "ctx-f4")
            allowed = self.allowed_signers(
                {"vooo": setup["owner_key"]})
            self.stack.close()
            export_path = self.export_audit()
            honest_lines = export_path.read_text(
                encoding="utf-8").splitlines()
            self.assertArranged(honest_lines, "empty export")
        # Attack 1: append a fabricated wildcard grant event.
        lines = list(honest_lines)
        lines.append(json.dumps({
            "row": "audit_event", "sequence": 99999,
            "event_type": "grant.issued", "actor": "vooo",
            "subject": "grant-fabricated",
            "payload": {"operations": ["*"], "resources": ["*"],
                        "issued_via": "owner_envelope"},
            "event_digest": "00", "previous_digest": "ff"}))
        export_path.write_text("\n".join(lines) + "\n",
                               encoding="utf-8")
        rc, report, output = self.verify_external(
            allowed, export_path)
        self.assertNotEqual(rc, 0, output)
        self.assertIs(report.get("ok"), False, output)
        self.assertIn("audit chain broken at sequence 99999",
                      output)
        # Attack 2: tamper one honest event's payload in place.
        rows = [json.loads(line) for line in honest_lines]
        target = next(
            row for row in rows
            if row.get("row") == "audit_event"
            and row.get("event_type") == "grant.issued")
        target["payload"] = {
            **(target.get("payload") or {}),
            "operations": ["*"], "resources": ["*"]}
        export_path.write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n"
                    for row in rows), encoding="utf-8")
        rc, report, output = self.verify_external(
            allowed, export_path)
        self.assertNotEqual(rc, 0, output)
        self.assertIs(report.get("ok"), False, output)
        self.assertIn(
            f"audit chain broken at sequence {target['sequence']}",
            output)

    # F5 -- tail truncation after an owner-signed anchor.
    def test_f5_truncated_export_behind_owner_anchor(self):
        with self.arranged():
            setup = self.arrange_ed_approval("plan-f5", "ctx-f5")
            allowed = self.allowed_signers(
                {"vooo": setup["owner_key"]})
            owner_key = setup["owner_key"]
            self.stack.close()
        # Expected defence: owner anchors the chain head.
        anchor_path = self.root / "anchor.json"
        rc, report, output = self.cli_json_raw([
            "audit", "anchor", "sign", "--state", self.state,
            "--signer", "vooo", "--key-file", str(owner_key),
            "--out", str(anchor_path)])
        self.assertEqual(rc, 0, output)
        self.assertTrue(anchor_path.is_file(), output)
        anchor_text = anchor_path.read_text(encoding="utf-8")
        self.assertIn("uao-audit-anchor", anchor_text)
        self.assertIn("ed25519", anchor_text.lower())
        # Attack: drop the last 3 audit events from the export.
        export_path = self.export_audit()
        rows = [json.loads(line) for line in
                export_path.read_text(encoding="utf-8").splitlines()
                if line.strip()]
        event_indexes = [
            i for i, row in enumerate(rows)
            if row.get("row") == "audit_event"]
        self.assertGreaterEqual(len(event_indexes), 3)
        drop = set(event_indexes[-3:])
        truncated = [row for i, row in enumerate(rows)
                     if i not in drop]
        export_path.write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n"
                    for row in truncated), encoding="utf-8")
        rc, report, output = self.verify_external(
            allowed, export_path, "--anchor", str(anchor_path))
        self.assertNotEqual(rc, 0, output)
        self.assertIs(report.get("ok"), False, output)
        self.assertIn("export head is behind owner anchor",
                      output)

    # F6 -- write-request approval by HMAC human envelope is
    # named by the external verifier, never silently ok.
    def test_f6_hmac_write_approval_named_not_ok(self):
        with self.arranged():
            setup = self.arrange_ed_approval(
                "plan-f6", "ctx-f6", bind_agent=True,
                plan=self.write_plan("plan-f6"),
                operations=WRITE_OPERATION, resources="notes/*")
            client = setup["client"]
            client.call("plan_save", {"record": setup["plan"]})
            session = self.r5.open_session(
                client, context_id="ctx-f6",
                grant_id=setup["grant_id"],
                plan_approval_id=setup["approval_id"])
            approval = self.request_write_approval(
                client, session=session,
                grant_id=setup["grant_id"], context_id="ctx-f6",
                plan_id="plan-f6")
            allowed = self.allowed_signers(
                {"vooo": setup["owner_key"]})
        # Attack/act: approver-1 is still an HMAC human; the
        # CLI approves the exact write request with that key.
        rc, _report, output = self.cli_json_raw([
            "approve", "--state", self.state,
            "--approval-id", approval["id"],
            "--actor", "approver-1",
            "--key-file", str(self.root / "state-approver-1.key")])
        self.assertEqual(rc, 0, output)
        result = self.execute_write(
            client, session=session, grant_id=setup["grant_id"],
            context_id="ctx-f6", plan_id="plan-f6",
            approval_id=approval["id"])
        self.assertEqual(result["status"], "succeeded", result)
        self.stack.close()
        export_path = self.export_audit()
        rc, report, output = self.verify_external(
            allowed, export_path)
        self.assertNotEqual(rc, 0, output)
        self.assertIs(report.get("ok"), False, output)
        # Directive 7 P1: bootstrap document is exported, so
        # the approver's HMAC bootstrap signature is named
        # too: write approval + bootstrap = 2, not 1.
        self.assertEqual(
            report.get("hmac_backed_human_artifacts"), 2, output)
        self.assertIn("approver-1",
                      report.get("hmac_humans") or [], output)
        # Declared allowance is labelled, never plain ok.
        rc, report, output = self.verify_external(
            allowed, export_path, "--allow-hmac-humans")
        self.assertEqual(rc, 0, output)
        self.assertIs(report.get("ok_with_declared_hmac"), True,
                      output)
        self.assertIsNot(report.get("ok"), True, output)
        self.assertEqual(
            report.get("hmac_backed_human_artifacts"), 2, output)

    # F7 -- full Ed25519 lifecycle from the CLI only.
    def test_f7_ed25519_lifecycle_cli_only(self):
        with self.arranged():
            self.h.signed_state()
            owner_key = self.rotate(
                "vooo", self.root / "state-vooo.key",
                "vooo-ed25519")
            approver_key = self.rotate(
                "approver-1",
                self.root / "state-approver-1.key",
                "approver-ed25519")
            self.bootstrap_sign("vooo", "owner", owner_key)
            self.bootstrap_sign(
                "approver-1", "approver", approver_key)
            approver2_key = self.r5.ssh_keypair("approver2-ed25519")
            with self.h.universal_kernel() as client:
                status = client.status()
            self.assertArranged(
                status.get("human_key_algs", {}).get(
                    "ed25519-sshsig") == 2,
                f"humans not both Ed25519: {status}")
        # Lifecycle: registration of a third Ed25519 human.
        rc, _report, output = self.cli_json_raw([
            "identity", "enroll", "--state", self.state,
            "--id", "approver-2", "--kind", "human",
            "--controller", "person-approver-2",
            "--ssh-pubkey", str(approver2_key) + ".pub",
            "--roles", "approver", "--by", "vooo",
            "--by-key", str(owner_key)])
        self.assertEqual(rc, 0, output)
        # Actor binding by the owner's SSH key, via the CLI.
        rc, _report, output = self.cli_json_raw([
            "actor", "bind", "--state", self.state,
            "--actor-id", "agent-a", "--kind", "agent",
            "--runtime", "runtime:service",
            "--by", "vooo", "--by-key", str(owner_key)])
        self.assertEqual(rc, 0, output)
        # Plan approval (write task) by the owner's SSH key.
        plan = self.write_plan("plan-f7")
        document = self.approve_plan(
            plan, key_file=owner_key, context_id="ctx-f7",
            operations=WRITE_OPERATION, resources="notes/*")
        client = self.kernel()
        registered = client.call(
            "plan_approval_register", {"document": document})
        client.call("plan_save", {"record": plan})
        session = self.r5.open_session(
            client, context_id="ctx-f7",
            grant_id=registered["grant"]["id"],
            plan_approval_id=registered["plan_approval_id"])
        approval = self.request_write_approval(
            client, session=session,
            grant_id=registered["grant"]["id"],
            context_id="ctx-f7", plan_id="plan-f7")
        # Write-request approval by the approver's SSH key.
        rc, _report, output = self.cli_json_raw([
            "approve", "--state", self.state,
            "--approval-id", approval["id"],
            "--actor", "approver-1",
            "--key-file", str(approver_key)])
        self.assertEqual(rc, 0, output)
        result = self.execute_write(
            client, session=session,
            grant_id=registered["grant"]["id"],
            context_id="ctx-f7", plan_id="plan-f7",
            approval_id=approval["id"])
        self.assertEqual(result["status"], "succeeded", result)
        attempt_id = result["attempt_id"]
        self.stack.close()
        # Crash simulation (declared): the recorded attempt is
        # rewound to running with the kernel key the test owns,
        # so kernel recovery must open an unknown_outcome case
        # instead of re-dispatching.
        from uao.storage import SQLiteStore
        with SQLiteStore(
                self.state,
                kernel_key_file=self.h.kernel_key_file) as store:
            scoped, attempt = next(
                (key, item) for key, item in store.load_attempts()
                if item.id == attempt_id)
            attempt.status = "running"
            store.save_attempt(attempt, scoped)
        with self.h.universal_kernel() as client:
            client.status()
        db = sqlite3.connect(self.state)
        try:
            row = db.execute(
                "SELECT id FROM reconciliation_cases "
                "WHERE attempt_id=? AND status='open'",
                (attempt_id,)).fetchone()
        finally:
            db.close()
        self.assertIsNotNone(row, "no unknown_outcome case opened")
        case_id = row[0]
        # Reconciliation by the approver's SSH key, via the CLI.
        rc, _report, output = self.cli_json_raw([
            "reconcile", "--state", self.state,
            "--case-id", case_id, "--resolution", "succeeded",
            "--actor", "approver-1",
            "--key-file", str(approver_key),
            "--result-json",
            json.dumps({"note_id": "round6", "written": True})])
        self.assertEqual(rc, 0, output)
        # Owner anchor + external verification of everything.
        anchor_path = self.root / "anchor-f7.json"
        rc, _report, output = self.cli_json_raw([
            "audit", "anchor", "sign", "--state", self.state,
            "--signer", "vooo", "--key-file", str(owner_key),
            "--out", str(anchor_path)])
        self.assertEqual(rc, 0, output)
        allowed = self.allowed_signers({
            "vooo": owner_key, "approver-1": approver_key,
            "approver-2": approver2_key})
        export_path = self.export_audit()
        export_text = export_path.read_text(encoding="utf-8")
        self.assertNotIn('"HMAC-SHA256"', export_text)
        rc, report, output = self.verify_external(
            allowed, export_path, "--anchor", str(anchor_path))
        self.assertEqual(rc, 0, output)
        self.assertIs(report.get("ok"), True, output)
        self.assertGreater(report.get("chain_events", 0), 0,
                           output)
        self.assertGreater(report.get("backed_ed25519", 0), 0,
                           output)
        self.assertEqual(
            report.get("hmac_backed_human_artifacts"), 0, output)
        self.assertEqual(report.get("unbacked"), 0, output)
        # Q3 static guard: no direct HMAC human signing in CLI.
        cli_text = (ROOT / "src" / "uao" / "cli.py").read_text(
            encoding="utf-8")
        self.assertNotIn("sign_envelope", cli_text)
        self.assertNotIn("hmac.new", cli_text)

    # F8 -- trust_model is computed from effective humans.
    def test_f8_trust_model_computed_mixed_hmac(self):
        with self.arranged():
            self.h.signed_state()
            owner_key = self.rotate(
                "vooo", self.root / "state-vooo.key",
                "vooo-ed25519")
            self.bootstrap_sign("vooo", "owner", owner_key)
            client = self.kernel()
            status = client.status()
            self.assertArranged(
                status.get("human_key_algs", {}).get(
                    "hmac-sha256") == 1,
                f"expected one HMAC human: {status}")
        # approver-1 remains HMAC: the model must say so.
        self.assertEqual(status.get("trust_model"),
                         "mixed_hmac_humans_present", status)
        self.assertEqual(status.get("hmac_humans"), 1, status)
        self.stack.close()
        rc, summary, output = self.cli_json_raw(
            ["status", "--state", self.state])
        self.assertEqual(rc, 0, output)
        self.assertEqual(summary.get("trust_model"),
                         "mixed_hmac_humans_present", output)
        self.assertEqual(summary.get("hmac_humans"), 1, output)
        from uao.ops import gate_report
        gate = gate_report(state_path=self.state)
        self.assertEqual(gate.get("trust_model"),
                         "mixed_hmac_humans_present", gate)
        check = gate.get("human_key_algs") or {}
        self.assertEqual(check.get("status"), "warn", gate)
        self.assertEqual(check.get("color"), "yellow", gate)
        # Q4 static guard: no constant trust_model in src.
        for path in (ROOT / "src" / "uao").rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("TRUST_MODEL = ", text, str(path))
            self.assertNotIn('"trust_model": "kernel_', text,
                             str(path))

    # F9 -- owner revokes a live plan approval document.
    def test_f9_plan_approval_revoke_closes_everything(self):
        with self.arranged():
            setup = self.arrange_ed_approval(
                "plan-f9", "ctx-f9", bind_agent=True)
            client = setup["client"]
            client.call("plan_save", {"record": setup["plan"]})
            session = self.r5.open_session(
                client, context_id="ctx-f9",
                grant_id=setup["grant_id"],
                plan_approval_id=setup["approval_id"])
            child = client.call("grant_issue_child", {
                "parent_grant_id": setup["grant_id"],
                "subject": "agent-a",
                "operations": [PLAN_OPERATION],
                "resources": ["none"], "scopes": [],
                "ttl_seconds": 900, "max_calls": 10,
                "budget_units": 10,
                "context_pack_id": "ctx-f9"})["grant"]
            honest = self.execute(
                client, session=session,
                grant_id=setup["grant_id"], context_id="ctx-f9",
                arguments={"goal": "real upstream"},
                plan_id="plan-f9", task_id="upstream")
            self.assertArranged(
                honest.get("status") == "succeeded",
                f"honest plan execute failed: {honest}")
        # Expected defence: owner signs the revocation with
        # the generic signer, any wrapper carries it.
        payload_path = self.root / "revoke-payload.json"
        payload_path.write_text(json.dumps({
            "plan_approval_id": setup["approval_id"],
            "plan_approval_digest":
                setup["document"]["plan_approval_digest"]}),
            encoding="utf-8")
        envelope_path = self.root / "revoke-envelope.json"
        rc, _report, output = self.cli_json_raw([
            "sign", "--purpose", "plan_approval_revoke",
            "--payload", str(payload_path),
            "--signer", "vooo",
            "--key-file", str(setup["owner_key"]),
            "--out", str(envelope_path)])
        self.assertEqual(rc, 0, output)
        envelope = json.loads(
            envelope_path.read_text(encoding="utf-8"))
        self.assertEqual(envelope.get("purpose"),
                         "plan_approval_revoke", envelope)
        self.assertEqual(envelope.get("algorithm"),
                         "ed25519-sshsig", envelope)
        revoked = client.call("plan_approval_revoke", {
            "plan_approval_id": setup["approval_id"],
            "envelope": envelope})
        self.assertTrue(
            revoked.get("revoked") is True
            or revoked.get("status") == "revoked", revoked)
        # Q6 session closing is counted, not implied by the
        # grant revocation below: a revoke that leaves sessions
        # open (mutation revoke-leaves-sessions) reports 0.
        self.assertGreaterEqual(
            revoked.get("sessions_closed") or 0, 1, revoked)
        # Session closed, grant + descendant revoked.
        with self.assertRaises(REFUSALS):
            self.execute(
                client, session=session,
                grant_id=setup["grant_id"], context_id="ctx-f9",
                arguments={"goal": "real upstream"},
                plan_id="plan-f9", task_id="downstream")
        with self.assertRaises(REFUSALS):
            self.r5.open_session(
                client, context_id="ctx-f9",
                grant_id=setup["grant_id"],
                plan_approval_id=setup["approval_id"])
        grant_state = client.call(
            "grant_status", {"grant_id": setup["grant_id"]})
        self.assertIs(grant_state.get("active"), False,
                      grant_state)
        child_state = client.call(
            "grant_status", {"grant_id": child["id"]})
        self.assertIs(child_state.get("active"), False,
                      child_state)
        # The same document cannot be re-registered.
        with self.assertRaises(REFUSALS) as caught:
            client.call("plan_approval_register",
                        {"document": setup["document"]})
        self.assertIn("revok", str(caught.exception).lower())
        self.stack.close()
        export_text = self.export_audit().read_text(
            encoding="utf-8")
        self.assertIn("plan_approval.revoked", export_text)

    # F10 -- SSHSIG version/reserved, small-order and
    # non-canonical public keys refuse, naming the cause.
    def test_f10_sshsig_and_key_strictness(self):
        with self.arranged():
            # Two unregistered documents, one per mutation, so
            # nonce replay can never mask the strictness cause.
            self.h.signed_state()
            owner_key = self.rotate(
                "vooo", self.root / "state-vooo.key",
                "vooo-ed25519")
            self.bootstrap_sign("vooo", "owner", owner_key)
            documents = [
                self.approve_plan(
                    self.r5.plan_record(f"plan-f10-{suffix}"),
                    key_file=owner_key,
                    context_id=f"ctx-f10-{suffix}")
                for suffix in ("version", "reserved")]
            client = self.kernel()
            setup = {"owner_key": owner_key}
            for document in documents:
                self.assertArranged(
                    document["envelope"].get("algorithm")
                    == "ed25519-sshsig",
                    "approval not SSHSIG-signed")

        def mutated_document(document, version=None,
                             reserved=None):
            armored = document["envelope"]["signature"]
            raw = base64.b64decode("".join(
                line.strip() for line in armored.splitlines()
                if line.strip()
                and not line.startswith("-----")))
            self.assertEqual(raw[:6], b"SSHSIG")
            rest = raw[10:]

            def read_string(data):
                length = struct.unpack(">I", data[:4])[0]
                return data[4:4 + length], data[4 + length:]

            def ssh_string(data):
                return struct.pack(">I", len(data)) + data

            parts = []
            for _ in range(5):
                part, rest = read_string(rest)
                parts.append(part)
            if reserved is not None:
                parts[2] = reserved
            rebuilt = (
                b"SSHSIG"
                + struct.pack(
                    ">I", 1 if version is None else version)
                + b"".join(ssh_string(part) for part in parts))
            encoded = base64.encodebytes(rebuilt).decode()
            forged = json.loads(json.dumps(document))
            forged["envelope"]["signature"] = (
                "-----BEGIN SSH SIGNATURE-----\n" + encoded
                + "-----END SSH SIGNATURE-----\n")
            return forged

        # Attack 1: SSHSIG version 2.
        with self.assertRaises(REFUSALS) as caught:
            client.call("plan_approval_register", {
                "document": mutated_document(
                    documents[0], version=2)})
        self.assertIn("version", str(caught.exception).lower())
        # Attack 2: non-empty reserved field.
        with self.assertRaises(REFUSALS) as caught:
            client.call("plan_approval_register", {
                "document": mutated_document(
                    documents[1], reserved=b"x")})
        self.assertIn("reserved", str(caught.exception).lower())
        self.stack.close()

        def ssh_pubkey_file(name, raw_key):
            blob = (
                struct.pack(">I", 11) + b"ssh-ed25519"
                + struct.pack(">I", 32) + raw_key)
            path = self.root / name
            path.write_text(
                "ssh-ed25519 "
                + base64.b64encode(blob).decode() + " f10\n",
                encoding="utf-8")
            return path

        def enroll_with_pubkey(principal_id, pubkey_path):
            return self.cli_json_raw([
                "identity", "enroll", "--state", self.state,
                "--id", principal_id, "--kind", "human",
                "--controller", f"person-{principal_id}",
                "--ssh-pubkey", str(pubkey_path),
                "--roles", "approver", "--by", "vooo",
                "--by-key", str(setup["owner_key"])])

        # Attack 3: identity point (y=1, x=0), order 1.
        small_order = ssh_pubkey_file(
            "small-order.pub", b"\x01" + b"\x00" * 31)
        rc, _report, output = enroll_with_pubkey(
            "small-order-human", small_order)
        self.assertNotEqual(rc, 0, output)
        self.assertIn("small", output.lower())
        self.assertIn("order", output.lower())
        # Attack 4: x=0 with sign bit 1 (non-canonical).
        noncanonical = ssh_pubkey_file(
            "noncanonical.pub",
            b"\x01" + b"\x00" * 30 + b"\x80")
        rc, _report, output = enroll_with_pubkey(
            "noncanonical-human", noncanonical)
        self.assertNotEqual(rc, 0, output)
        lowered = output.lower()
        self.assertTrue(
            "non-canonical" in lowered
            or "noncanonical" in lowered
            or "x=0" in lowered, output)

    # F11 -- authority table: conditional comparisons carry
    # guards, and generated kernel attacks cover every
    # compared field of every authority message.
    def test_f11_authority_table_generated_attacks(self):
        with self.arranged():
            self.h.signed_state()
            with self.h.universal_kernel() as client:
                self.assertArranged(
                    client.status().get("ok") is True,
                    "kernel did not start for F11")
            try:
                from uao.kernel.authority_table import (
                    AUTHORITY_TABLE)
            except ImportError as exc:
                raise AssertionError(
                    f"SETUP_ERROR: authority table missing: {exc}"
                ) from exc
        # Attack surface: the table itself must not contain a
        # conditional comparison without its guard, nor an
        # authority field without a generated-attack recipe.
        authority_messages = {
            "execute": ("execute",),
            "task_transition": ("task_transition",),
            "actor_session_open": ("actor_session_open",),
            "plan_approval_register": ("plan_approval_register",),
            "plan_approval_revoke": ("plan_approval_revoke",),
            "approve": ("approve",),
            "actor_bind": ("actor_bind",),
            "principal_enroll": ("principal_enroll", "enroll"),
            "reconcile_resolve": ("reconcile_resolve", "reconcile"),
            "grant_delegate": ("grant_delegate",
                               "grant_issue_child"),
        }
        compared = 0
        conditional = 0
        problems = []
        for concept, row_names in authority_messages.items():
            row = next(
                (AUTHORITY_TABLE[name] for name in row_names
                 if name in AUTHORITY_TABLE), None)
            if row is None:
                problems.append(f"{concept}: no authority row")
                continue
            for field_name, spec in sorted(row.items()):
                if not isinstance(spec, dict):
                    problems.append(
                        f"{concept}.{field_name}: spec not a dict")
                    continue
                if spec.get("source") != "compared":
                    continue
                compared += 1
                when = spec.get("when")
                otherwise = spec.get("otherwise")
                if not when:
                    problems.append(
                        f"{concept}.{field_name}: compared "
                        "without when")
                elif when != "always":
                    conditional += 1
                    if not otherwise:
                        problems.append(
                            f"{concept}.{field_name}: when="
                            f"{when!r} without otherwise guard")
                if not spec.get("mutate"):
                    problems.append(
                        f"{concept}.{field_name}: compared "
                        "without mutate recipe")
        self.assertEqual(problems, [],
                         "authority table gaps:\n"
                         + "\n".join(problems))
        self.assertGreater(compared, 0)
        # Generated attacks exist, cover the count, and pass
        # through the real kernel.
        attacks_path = (ROOT / "tests" / "kernel"
                        / "test_authority_attacks.py")
        self.assertTrue(
            attacks_path.is_file(),
            "tests/kernel/test_authority_attacks.py missing: "
            "generated authority attacks not implemented (Q5)")
        import os
        env = dict(os.environ,
                   PYTHONPATH=str(ROOT / "src") + ":"
                   + str(ROOT / "tests") + ":" + str(ROOT))
        proc = subprocess.run(
            [sys.executable, "-m", "unittest",
             "tests.kernel.test_authority_attacks", "-v"],
            cwd=ROOT, env=env, capture_output=True, text=True,
            timeout=1800)
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, output[-4000:])
        ran = 0
        for line in output.splitlines():
            if line.startswith("Ran ") and " test" in line:
                ran = int(line.split()[1])
        self.assertGreaterEqual(
            ran, compared + conditional,
            f"generated attacks ran {ran}, need at least "
            f"{compared} compared-field attacks + "
            f"{conditional} conditional-when attacks")

    # F12 -- red proof classification (Q0): SETUP_ERROR is
    # never counted as red.  Run the real red-proof.sh in a
    # temporary tree against an empty baseline src (an empty
    # uao package: every case dies in setup/import), and
    # require the script to fail the proof, naming every
    # case SETUP_ERROR and none ATTACK_ACCEPTED.  Counting
    # SETUP_ERROR as red (mutation
    # red-proof-counts-setup-error) makes the script exit 0
    # with a success verdict and fails this test.
    def test_f12_red_proof_setup_error_not_counted_red(self):
        tree = self.root / "f12-tree"
        (tree / "scripts").mkdir(parents=True)
        shutil.copy2(ROOT / "scripts" / "red-proof.sh",
                     tree / "scripts" / "red-proof.sh")
        acceptance = tree / "tests" / "adversarial"
        acceptance.mkdir(parents=True)
        shutil.copy2(
            ROOT / "tests" / "adversarial" / "test_round6.py",
            acceptance / "test_round6.py")
        base_src = self.root / "f12-empty-base-src"
        (base_src / "uao").mkdir(parents=True)
        (base_src / "uao" / "__init__.py").write_text(
            "", encoding="utf-8")
        env = dict(os.environ,
                   UAO_RED_PROOF_BASE_SRC=str(base_src))
        proc = subprocess.run(
            ["sh", "scripts/red-proof.sh", "2620021"],
            cwd=tree, env=env, capture_output=True, text=True,
            timeout=600)
        evidence_path = (tree / "docs" / "evidence"
                         / "round6-red.txt")
        self.assertTrue(evidence_path.is_file(),
                        proc.stdout + proc.stderr)
        evidence = evidence_path.read_text(encoding="utf-8")
        self.assertNotEqual(
            proc.returncode, 0,
            "red-proof counted SETUP_ERROR as red:\n"
            + evidence[-3000:])
        setup_cases = re.findall(
            r"^F\d+ SETUP_ERROR$", evidence, re.MULTILINE)
        self.assertEqual(
            len(setup_cases), 11,
            "every F1-F11 case must be SETUP_ERROR against "
            "the empty baseline:\n" + evidence[-3000:])
        self.assertEqual(
            re.findall(r"^F\d+ ATTACK_ACCEPTED$", evidence,
                       re.MULTILINE), [],
            "no case may be ATTACK_ACCEPTED when setup "
            "failed:\n" + evidence[-3000:])
        self.assertIn("PROOF FAILED", evidence)
        self.assertNotIn("RED FOR THE RIGHT REASON", evidence)


if __name__ == "__main__":
    unittest.main()
