"""Named killer checks for non-authority messages (Q5).

Authority messages get generated attacks
(test_authority_attacks.py); every other compared field keeps
a named killer test here whose body contains both the
message name and the field name -- the declared textual
check in test_authority_table.py, weaker than generation
and labelled as such.  Each test still sends the mutated
message through the real kernel process (shared fixture)
and requires a refusal.
"""

from __future__ import annotations

import secrets
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))

from tests.kernel import test_authority_attacks as _atk  # noqa: E402

PLAN_OPERATION = _atk.PLAN_OPERATION
session_mac = _atk.session_mac
sign = _atk.sign
from uao.canonical import digest  # noqa: E402
from uao.kernel.client import (  # noqa: E402
    KernelClient, connect_or_launch_kernel,
    sign_actor_binding_revoke_envelope, sign_root_grant_envelope)
from uao.models import Identity, root_grant_fields  # noqa: E402


class NamedChecksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _atk.FX = _atk.AuthorityFixture()
        cls.f = _atk.FX
        cls._join_stack = None

    @classmethod
    def tearDownClass(cls):
        proc = getattr(cls, "_join_proc", None)
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
            if proc.stdout is not None:
                proc.stdout.close()
        if cls._join_stack is not None:
            cls._join_stack.close()
        if _atk.FX is not None:
            _atk.FX.close()
            _atk.FX = None

    # -- action_digest -------------------------------------------
    def _action_digest(self, **overrides):
        f = self.f
        payload = {
            "actor_id": "agent-a", "context_id": "ctx-auth",
            "grant_id": f.grants["agent-a"],
            "component_id": "uao.agent-planner",
            "operation_id": "plan", "resource": None,
            "arguments": {"goal": "x"},
            "idempotency_key": "named-digest",
            "session_id": f.session["session_id"]}
        payload.update(overrides)
        payload["session_mac"] = session_mac(
            f.session["session_key"], payload)
        return f.client.call("action_digest", payload)

    def test_named_action_digest_actor(self):
        # action_digest actor kind must match the binding
        self.f.refuse(lambda: self._action_digest(
            actor={"id": "agent-a", "kind": "human"}), "actor")

    def test_named_action_digest_actor_id(self):
        # action_digest actor_id under another actor's session
        self.f.refuse(lambda: self._action_digest(
            actor_id="agent-b"), "actor session does not match")

    def test_named_action_digest_context(self):
        # action_digest context inline is never authority
        self.f.refuse(lambda: self._action_digest(
            context={"id": "ctx-auth",
                     "allowed_operations": ["*"]}), "context")

    def test_named_action_digest_resource(self):
        # action_digest resource for a 'none' template operation
        self.f.refuse(lambda: self._action_digest(
            resource="notes/evil"), "resource")

    # -- actor_binding_revoke ------------------------------------
    def _revoke_attack(self, field, mutate):
        f = self.f
        envelope = sign_actor_binding_revoke_envelope(
            signer=Identity(id="vooo", kind="human"),
            signer_key_bytes=f.h.owner_key,
            actor_id="agent-revoke",
            bound_runtime_principal="runtime:service")
        payload = {
            "envelope": envelope, "actor_id": "agent-revoke",
            "bound_runtime_principal": "runtime:service"}
        mutate(payload)
        f.refuse(lambda: f.owner_client().call(
            "actor_binding_revoke", payload),
            "actor_binding_revoke", field)

    def test_named_actor_binding_revoke_actor_id(self):
        # actor_binding_revoke actor_id changed after signing
        self._revoke_attack("actor_id", lambda p: p.update(
            actor_id="agent-a"))

    def test_named_actor_binding_revoke_bound_runtime_principal(self):
        # actor_binding_revoke bound_runtime_principal changed
        self._revoke_attack(
            "bound_runtime_principal", lambda p: p.update(
                bound_runtime_principal="runtime:evil"))

    # -- admin_join ----------------------------------------------
    def _join_client(self):
        # admin_join founding window on a second, quorum-mode
        # state; server launched as the CLI launches it (the
        # joiner is unenrolled, so no wrapper key file exists).
        if type(self)._join_stack is None:
            import os
            import subprocess
            import time
            from contextlib import ExitStack
            from uao.kernel.client import kernel_socket_path
            f = self.f
            state2 = str(f.root / "join-state" / "state.db")
            f.h.init_owner(state2)  # quorum mode, founding open
            type(self)._join_state = state2
            type(self)._join_key = secrets.token_bytes(32)
            type(self)._join_stack = ExitStack()
            socket_path = kernel_socket_path(state2)
            env = dict(os.environ)
            env.pop("UAO_IN_PROCESS_KERNEL", None)
            env["PYTHONPATH"] = (
                str(ROOT / "src") + os.pathsep
                + env.get("PYTHONPATH", ""))
            proc = subprocess.Popen(
                [sys.executable, "-m", "uao.kernel.server",
                 "--state", state2, "--profile", "bare",
                 "--socket", str(socket_path),
                 "--client-id", "founder-2",
                 "--client-kind", "human",
                 "--kernel-key-file", f.h.kernel_key_file],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, env=env, text=True)
            type(self)._join_proc = proc
            deadline = time.time() + 60
            while not socket_path.exists():
                if proc.poll() is not None:
                    raise AssertionError(
                        "admin_join kernel exited: "
                        + (proc.stdout.read() or "")[-2000:])
                if time.time() >= deadline:
                    raise AssertionError("admin_join kernel timeout")
                time.sleep(0.05)
            type(self)._join_socket = socket_path
        return KernelClient(
            socket_path=type(self)._join_socket,
            principal_id="founder-2", principal_kind="human",
            key_bytes=type(self)._join_key)

    def _join_attack(self, field, mutate):
        client = self._join_client()
        envelope = sign(
            type(self)._join_key, "founder-2", "human", "admin_join", {
                "principal_id": "founder-2", "kind": "human",
                "controller": "person-founder-2",
                "key_fingerprint": digest(
                    {"key": type(self)._join_key.hex()})})
        payload = {
            "envelope": envelope, "principal_id": "founder-2",
            "kind": "human", "controller": "person-founder-2",
            "key_hex": type(self)._join_key.hex()}
        mutate(payload)
        self.f.refuse(
            lambda: client.call("admin_join", payload))

    def test_named_admin_join_controller(self):
        # admin_join controller changed after self-signing
        self._join_attack("controller", lambda p: p.update(
            controller="person-evil"))

    def test_named_admin_join_key_hex(self):
        # admin_join key_hex changed after fingerprint signing
        self._join_attack("key_hex", lambda p: p.update(
            key_hex=secrets.token_bytes(32).hex()))

    def test_named_admin_join_kind(self):
        # admin_join kind changed after self-signing
        self._join_attack("kind", lambda p: p.update(kind="user"))

    # -- approval_request ----------------------------------------
    def _approval_request(self, **overrides):
        f = self.f
        payload = {
            "action_digest": "sha256:named",
            "summary": "named approval",
            "actor_id": "agent-a", "context_id": "ctx-auth",
            "grant_id": f.grants["agent-a"],
            "session_id": f.session["session_id"]}
        payload.update(overrides)
        payload["session_mac"] = session_mac(
            f.session["session_key"], payload)
        return f.client.call("approval_request", payload)

    def test_named_approval_request_actor(self):
        # approval_request actor kind must match the binding
        self.f.refuse(lambda: self._approval_request(
            actor={"id": "agent-a", "kind": "human"}), "actor")

    def test_named_approval_request_actor_id(self):
        # approval_request actor_id under another session
        self.f.refuse(lambda: self._approval_request(
            actor_id="agent-b"), "actor session does not match")

    def test_named_approval_request_summary(self):
        # approval_request summary oversized display text
        self.f.refuse(lambda: self._approval_request(
            summary="x" * 5000), "summary")

    # -- attempt_result ------------------------------------------
    def test_named_attempt_result_actor_id(self):
        # attempt_result actor_id not the attempt actor
        f = self.f
        f.refuse(lambda: f.client.call("attempt_result", {
            "attempt_id": f.upstream["attempt_id"],
            "actor_id": "agent-b",
            "operation_key": PLAN_OPERATION,
            "idempotency_key": f.upstream["idempotency_key"]}),
            "actor_id")

    def test_named_attempt_result_idempotency_key(self):
        # attempt_result idempotency_key mismatch with ledger
        f = self.f
        f.refuse(lambda: f.client.call("attempt_result", {
            "attempt_id": f.upstream["attempt_id"],
            "actor_id": "agent-a",
            "operation_key": PLAN_OPERATION,
            "idempotency_key": "evil-key"}), "idempotency_key")

    def test_named_attempt_result_operation_key(self):
        # attempt_result operation_key mismatch with ledger
        f = self.f
        f.refuse(lambda: f.client.call("attempt_result", {
            "attempt_id": f.upstream["attempt_id"],
            "actor_id": "agent-a",
            "operation_key": "evil:op",
            "idempotency_key": f.upstream["idempotency_key"]}),
            "operation_key")

    # -- audit_note ----------------------------------------------
    def test_named_audit_note_event_type(self):
        # audit_note event_type outside external.* namespace
        self.f.refuse(lambda: self.f.client.call("audit_note", {
            "event_type": "grant.issued", "subject": "x",
            "payload": {}}), "event_type")

    def test_named_audit_note_payload(self):
        # audit_note payload oversized carrier write
        self.f.refuse(lambda: self.f.client.call("audit_note", {
            "event_type": "external.note", "subject": "x",
            "payload": {"blob": "x" * 20000}}), "payload")

    def test_named_audit_note_subject(self):
        # audit_note subject oversized
        self.f.refuse(lambda: self.f.client.call("audit_note", {
            "event_type": "external.note",
            "subject": "x" * 500, "payload": {}}), "subject")

    # -- grant_issue_root ----------------------------------------
    def _root_attack(self, field, mutate):
        f = self.f
        fields = root_grant_fields(
            subject="agent-a", operations=[PLAN_OPERATION],
            resources=["none"], scopes=[], ttl_seconds=3600,
            max_calls=10, depth_remaining=1,
            context_pack_id="ctx-auth", budget_units=10,
            allow_wildcard=False)
        envelope = sign_root_grant_envelope(
            issuer=Identity(id="vooo", kind="human"),
            issuer_key_bytes=f.h.owner_key, fields=fields)
        payload = {**fields, "issuer_envelope": envelope}
        mutate(payload)
        f.refuse(lambda: f.owner_client().call(
            "grant_issue_root", payload))

    def test_named_grant_issue_root_allow_wildcard(self):
        # grant_issue_root allow_wildcard flipped after signing
        self._root_attack("allow_wildcard", lambda p: p.update(
            allow_wildcard=True, operations=["*"],
            resources=["*"]))

    def test_named_grant_issue_root_budget_units(self):
        # grant_issue_root budget_units widened after signing
        self._root_attack("budget_units", lambda p: p.update(
            budget_units=100000))

    def test_named_grant_issue_root_depth_remaining(self):
        # grant_issue_root depth_remaining widened after signing
        self._root_attack("depth_remaining", lambda p: p.update(
            depth_remaining=99))

    def test_named_grant_issue_root_max_calls(self):
        # grant_issue_root max_calls widened after signing
        self._root_attack("max_calls", lambda p: p.update(
            max_calls=100000))

    def test_named_grant_issue_root_operations(self):
        # grant_issue_root operations widened after signing
        self._root_attack("operations", lambda p: p.update(
            operations=["*"]))

    def test_named_grant_issue_root_resources(self):
        # grant_issue_root resources widened after signing
        self._root_attack("resources", lambda p: p.update(
            resources=["*"]))

    def test_named_grant_issue_root_scopes(self):
        # grant_issue_root scopes widened after signing
        self._root_attack("scopes", lambda p: p.update(
            scopes=["evil-scope"]))

    def test_named_grant_issue_root_simulated_issuer(self):
        # grant_issue_root simulated_issuer on universal-service
        self._root_attack("simulated_issuer", lambda p: p.update(
            simulated_issuer={"id": "vooo", "kind": "human"}))

    def test_named_grant_issue_root_subject(self):
        # grant_issue_root subject changed after signing
        self._root_attack("subject", lambda p: p.update(
            subject="agent-b"))

    def test_named_grant_issue_root_ttl_seconds(self):
        # grant_issue_root ttl_seconds widened after signing
        self._root_attack("ttl_seconds", lambda p: p.update(
            ttl_seconds=10 * 365 * 24 * 3600))

    # -- has_attempt ---------------------------------------------
    def test_named_has_attempt_actor(self):
        # has_attempt actor kind must match the binding
        self.f.refuse(lambda: self.f.client.call("has_attempt", {
            "actor": {"id": "agent-a", "kind": "human"},
            "operation_key": PLAN_OPERATION,
            "idempotency_key": "x"}), "actor")

    def test_named_has_attempt_actor_id(self):
        # has_attempt actor_id not bound to signer
        self.f.refuse(lambda: self.f.client.call("has_attempt", {
            "actor_id": "agent-unbound",
            "operation_key": PLAN_OPERATION,
            "idempotency_key": "x"}), "actor")

    # -- identity_conflict_resolve / identity_rotate -------------
    def test_named_identity_conflict_resolve_kind(self):
        # identity_conflict_resolve kind with no such conflict
        f = self.f
        envelope = sign(
            f.h.owner_key, "vooo", "human",
            "identity_conflict_resolve",
            {"identity_id": "agent-a", "kind": "human"})
        f.refuse(lambda: f.owner_client().call(
            "identity_conflict_resolve", {
                "identity_id": "agent-a", "kind": "human",
                "owner_envelope": envelope}),
            "identity_conflict")

    def test_named_identity_rotate_public_key(self):
        # identity_rotate public_key changed after signing
        f = self.f
        envelope = sign(
            f.h.approver_key, "approver-1", "human",
            "identity_rotate", {
                "principal_id": "approver-1",
                "public_key": "ab" * 32})
        f.refuse(lambda: f.client.call("identity_rotate", {
            "envelope": envelope, "principal_id": "approver-1",
            "public_key": "cd" * 32}), "public key")

    # -- inbox ----------------------------------------------------
    def test_named_inbox_scan_inbox(self):
        # inbox_scan inbox path that is not a directory
        self.f.refuse(lambda: self.f.client.call("inbox_scan", {
            "inbox": self.f.state,
            "submitted_by": "runtime:service"}))

    def test_named_inbox_scan_submitted_by(self):
        # inbox_scan submitted_by not the signing principal
        self.f.refuse(lambda: self.f.client.call("inbox_scan", {
            "inbox": str(self.f.root),
            "submitted_by": "vooo"}), "submitted_by")

    def test_named_inbox_stage_actor_identity(self):
        # inbox_stage actor_identity without signed envelope
        self.f.refuse(lambda: self.f.owner_client().call(
            "inbox_stage", {
                "stage": "inspect",
                "component_id": "uao.agent-planner",
                "actor_identity": {"id": "vooo",
                                   "kind": "human"}}))

    def test_named_inbox_stage_component_id(self):
        # inbox_stage component_id unknown component
        self.f.refuse(lambda: self.f.owner_client().call(
            "inbox_stage", {
                "stage": "inspect",
                "component_id": "uao.evil-component"}),
            "component")

    def test_named_inbox_stage_reason(self):
        # inbox_stage reason on a non-reject stage
        self.f.refuse(lambda: self.f.owner_client().call(
            "inbox_stage", {
                "stage": "inspect",
                "component_id": "uao.agent-planner",
                "reason": "evil reason"}), "reason")

    def test_named_inbox_stage_second_actor(self):
        # inbox_stage second_actor on a non-approve stage
        self.f.refuse(lambda: self.f.owner_client().call(
            "inbox_stage", {
                "stage": "inspect",
                "component_id": "uao.agent-planner",
                "second_actor": {"id": "approver-1",
                                 "kind": "human"}}),
            "second_actor")

    def test_named_inbox_stage_stage(self):
        # inbox_stage stage unknown lifecycle stage
        self.f.refuse(lambda: self.f.owner_client().call(
            "inbox_stage", {
                "stage": "enable-evil",
                "component_id": "uao.agent-planner"}), "stage")

    def test_named_inbox_status_component_id(self):
        # inbox_status component_id unknown component
        self.f.refuse(lambda: self.f.client.call("inbox_status", {
            "component_id": "uao.evil-component"}), "component")

    # -- outcome_record ------------------------------------------
    def test_named_outcome_record_error(self):
        # outcome_record error oversized
        self.f.refuse(lambda: self.f.client.call(
            "outcome_record", {
                "operation_key": PLAN_OPERATION,
                "success": False, "latency_ms": 1,
                "error": "x" * 5000}), "error")

    def test_named_outcome_record_latency_ms(self):
        # outcome_record latency_ms negative
        self.f.refuse(lambda: self.f.client.call(
            "outcome_record", {
                "operation_key": PLAN_OPERATION,
                "success": True, "latency_ms": -5,
                "error": ""}), "latency_ms")

    def test_named_outcome_record_operation_key(self):
        # outcome_record operation_key invented operation
        self.f.refuse(lambda: self.f.client.call(
            "outcome_record", {
                "operation_key": "evil:op", "success": True,
                "latency_ms": 1, "error": ""}), "operation_key")

    def test_named_outcome_record_success(self):
        # outcome_record success non-boolean
        self.f.refuse(lambda: self.f.client.call(
            "outcome_record", {
                "operation_key": PLAN_OPERATION,
                "success": "yes", "latency_ms": 1,
                "error": ""}), "success")

    # -- plan_save / records --------------------------------------
    def test_named_plan_save_record(self):
        # plan_save record edited after owner approval
        import copy
        record = copy.deepcopy(self.f.plan)
        record["goal"] = "edited goal"
        record["tasks"][0]["arguments"] = {"goal": "EVIL"}
        self.f.refuse(lambda: self.f.client.call(
            "plan_save", {"record": record}), "plan")

    def test_named_record_save_record(self):
        # record_save record on universal-service: no such RPC
        self.f.refuse(lambda: self.f.client.call("record_save", {
            "table": "orchestration_tasks",
            "record": {"id": "x", "status": "succeeded"}}),
            "record_save")

    def test_named_record_save_table(self):
        # record_save table on universal-service: no such RPC
        self.f.refuse(lambda: self.f.client.call("record_save", {
            "table": "orchestration_tasks",
            "record": {"id": "x"}}), "record_save")

    def test_named_records_load_table(self):
        # records_load table on universal-service: no such RPC
        self.f.refuse(lambda: self.f.client.call("records_load", {
            "table": "orchestration_tasks"}), "records_load")


if __name__ == "__main__":
    unittest.main()
