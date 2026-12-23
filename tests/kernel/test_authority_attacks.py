"""Generated authority attacks (round 6 Q5, X4/F11).

One attack per ``compared`` field of every authority message,
generated from the ``mutate`` recipe in
``uao.kernel.authority_table``, plus one condition-dropping
attack per conditional ``when`` (the X2 shape: drop the
condition the comparison depends on and check the
``otherwise`` guard refuses).  Every attack goes through a
real kernel process on universal-service with the honest
setup of tests/adversarial/test_round5.py; a shared fixture
(one signed state, one kernel) keeps the generated suite
fast, and each handler mutates exactly one field of an
otherwise honest message, keeping the effect and changing
what was authorised.

A handler that is missing for a table field fails the suite
(never skips): adding a compared authority field without a
mutate recipe and a handler cannot go green.  The
plan_approval_revoke row (Q6) is live: both fields carry
generated attacks and authority_fields_unattacked is 0.
"""

from __future__ import annotations

import copy
import json
import secrets
import sqlite3
import sys
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from adversarial import test_round5 as _r5  # noqa: E402

PLAN_OPERATION = _r5.PLAN_OPERATION
from uao.errors import LifecycleError, RegistryError  # noqa: E402
REFUSALS = _r5.REFUSALS + (RegistryError, LifecycleError)
session_mac = _r5.session_mac
sign = _r5.sign
from uao.canonical import digest  # noqa: E402
from uao.kernel.authority_table import (  # noqa: E402
    AUTHORITY_FIELDS_UNATTACKED, AUTHORITY_MESSAGES,
    AUTHORITY_TABLE, PENDING_AUTHORITY_MESSAGES)
from uao.kernel.client import (  # noqa: E402
    sign_actor_bind_envelope, sign_actor_binding_revoke_envelope)
from uao.models import Identity  # noqa: E402

OFFPLAN = "session opened from plan approval executes plan tasks only"


def _future(hours=2):
    return (datetime.now(timezone.utc)
            + timedelta(hours=hours)).isoformat()


class AuthorityFixture:
    """Honest signed state + real kernel, shared by attacks."""

    def __init__(self):
        self.r5 = _r5.Round5Tests(
            "test_e7_session_outside_approval_refused")
        self.r5.setUp()
        self.h = self.r5.h
        self.root = self.r5.root
        self.state = self.r5.state
        self.stack = ExitStack()
        self.h.signed_state()
        client = self.stack.enter_context(self.h.universal_kernel())
        self.client = client
        self.h.register_context(client, "ctx-auth")
        self.grants = {}
        for actor_id in ("agent-a", "agent-b"):
            self.h.bind_actor(client, actor_id=actor_id, kind="agent")
            self.grants[actor_id] = self.h.issue_grant(
                client, subject=actor_id, context_id="ctx-auth")
        session = self.r5.open_session(
            client, context_id="ctx-auth",
            grant_id=self.grants["agent-a"])
        seed = self.execute(
            session=session, grant_id=self.grants["agent-a"],
            context_id="ctx-auth",
            arguments={"goal": "reconcile seed"}, key="seed-1")
        assert seed["status"] == "succeeded", seed
        self.seed_attempt = seed
        # Unbound direct-human-envelope session (free execute).
        self.session = self.r5.open_session(
            client, context_id="ctx-auth",
            grant_id=self.grants["agent-a"])
        # Plan-bound session from a signed approval document.
        self.plan = self.r5.plan_record("plan-auth")
        document, _ = self.r5.approve_plan_cli(
            self.plan, context_id="ctx-plan-auth",
            max_calls=100, budget_units=100)
        self.document = document
        registered = client.call(
            "plan_approval_register", {"document": document})
        self.approval_id = registered["plan_approval_id"]
        self.plan_grant = registered["grant"]["id"]
        client.call("plan_save", {"record": self.plan})
        self.plan_session = self.r5.open_session(
            client, context_id="ctx-plan-auth",
            grant_id=self.plan_grant,
            plan_approval_id=self.approval_id)
        upstream = self.execute(
            session=self.plan_session, grant_id=self.plan_grant,
            context_id="ctx-plan-auth",
            arguments={"goal": "real upstream"},
            plan_id="plan-auth", task_id="upstream")
        assert upstream["status"] == "succeeded", upstream
        self.upstream = upstream
        for status in ("pending", "running"):
            client.call("task_transition", {
                "plan_id": "plan-auth", "task_id": "upstream",
                "status": status, "actor_id": "agent-a"})
        client.call("task_transition", self.transition_payload())
        # Compensation scenario on an unbound grant.
        comp_plan = self.r5.plan_record("plan-comp")
        comp_plan["tasks"] = [{
            "id": "work", "capability": "agent.plan",
            "component_id": "", "operation_id": "",
            "arguments": {"goal": "real work"},
            "depends_on": [], "resource": "tasks/work",
            "kinds": None, "max_cost": None, "min_quality": 0.0,
            "retries": 0, "timeout_seconds": None,
            "environment": "local", "goal": "",
            "compensation": {
                "component_id": "uao.agent-planner",
                "operation_id": "plan",
                "arguments": {"goal": "undo work"},
                "resource": "tasks/work"},
            "human_poll": True}]
        self.comp_plan = comp_plan
        client.call("plan_save", {"record": comp_plan})
        work = self.execute(
            session=self.session, grant_id=self.grants["agent-a"],
            context_id="ctx-auth", arguments={"goal": "real work"},
            plan_id="plan-comp", task_id="work")
        assert work["status"] == "succeeded", work
        self.work = work
        for status in ("pending", "running"):
            client.call("task_transition", {
                "plan_id": "plan-comp", "task_id": "work",
                "status": status, "actor_id": "agent-a"})
        client.call("task_transition", {
            "plan_id": "plan-comp", "task_id": "work",
            "status": "succeeded", "attempt_id": work["attempt_id"],
            "result_digest": work["result_digest"],
            "actor_id": "agent-a", "operation_key": PLAN_OPERATION,
            "idempotency_key": work["idempotency_key"]})
        undo = self.execute(
            session=self.session, grant_id=self.grants["agent-a"],
            context_id="ctx-auth", arguments={"goal": "undo work"},
            plan_id="plan-comp", task_id="work",
            extra={"task_phase": "compensate"})
        assert undo["status"] == "succeeded", undo
        self.undo = undo
        # Pending plan for seeding attacks.
        self.pending_plan = self.r5.plan_record("plan-pending")
        client.call("plan_save", {"record": self.pending_plan})
        # Approval request for approve attacks.
        payload = {
            "actor_id": "agent-a", "context_id": "ctx-auth",
            "grant_id": self.grants["agent-a"],
            "component_id": "uao.agent-planner",
            "operation_id": "plan", "resource": None,
            "arguments": {"goal": "approve me"},
            "idempotency_key": "approve-seed",
            "session_id": self.session["session_id"]}
        payload["session_mac"] = session_mac(
            self.session["session_key"], payload)
        action_digest = client.call(
            "action_digest", payload)["action_digest"]
        request = {
            "action_digest": action_digest,
            "summary": "authority attack approval",
            "actor_id": "agent-a", "context_id": "ctx-auth",
            "grant_id": self.grants["agent-a"],
            "session_id": self.session["session_id"]}
        request["session_mac"] = session_mac(
            self.session["session_key"], request)
        self.approval = client.call(
            "approval_request", request)["approval"]
        # Binding used by actor_binding_revoke named checks.
        self.h.bind_actor(client, actor_id="agent-revoke", kind="agent")
        # Unknown-outcome case: rewind the recorded attempt to
        # running with the kernel key the test owns (declared,
        # as in F7), restart, and let kernel recovery open the
        # reconciliation case instead of re-dispatching.
        self.stack.close()
        self.stack = ExitStack()
        from uao.storage import SQLiteStore
        with SQLiteStore(
                self.state,
                kernel_key_file=self.h.kernel_key_file) as store:
            scoped, attempt = next(
                (key, item) for key, item in store.load_attempts()
                if item.id == seed["attempt_id"])
            attempt.status = "running"
            store.save_attempt(attempt, scoped)
        client = self.stack.enter_context(self.h.universal_kernel())
        # (moved to end of setup: M-03 blocks resource+operation)
        self.client = client
        client.status()
        db = sqlite3.connect(self.state)
        try:
            row = db.execute(
                "SELECT id FROM reconciliation_cases "
                "WHERE attempt_id=? AND status='open'",
                (seed["attempt_id"],)).fetchone()
        finally:
            db.close()
        assert row, "no unknown_outcome case opened"
        self.case_id = row[0]
        # Sessions do not survive the restart: reopen both.
        self.session = self.r5.open_session(
            client, context_id="ctx-auth",
            grant_id=self.grants["agent-a"])
        self.plan_session = self.r5.open_session(
            client, context_id="ctx-plan-auth",
            grant_id=self.plan_grant,
            plan_approval_id=self.approval_id)

    def close(self):
        self.stack.close()
        self.r5.tearDown()

    # -- helpers -------------------------------------------------
    def owner_client(self):
        return self.h.owner_client(self.client)

    def execute(self, *, session, grant_id, context_id, arguments,
                plan_id=None, task_id=None, key=None, extra=None,
                actor_id="agent-a",
                component_id="uao.agent-planner",
                operation_id="plan", resource=None):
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
        if extra:
            payload.update(extra)
        payload["session_id"] = session["session_id"]
        payload["session_mac"] = session_mac(
            session["session_key"], payload)
        return self.client.call("execute", payload)

    def plan_execute(self, extra=None, **overrides):
        args = dict(
            session=self.plan_session, grant_id=self.plan_grant,
            context_id="ctx-plan-auth",
            arguments={"goal": "real upstream"},
            plan_id="plan-auth", task_id="upstream")
        args.update(overrides)
        return self.execute(extra=extra, **args)

    def transition_payload(self, **overrides):
        payload = {
            "plan_id": "plan-auth", "task_id": "upstream",
            "status": "succeeded",
            "attempt_id": self.upstream["attempt_id"],
            "result_digest": self.upstream["result_digest"],
            "actor_id": "agent-a",
            "operation_key": PLAN_OPERATION,
            "idempotency_key": self.upstream["idempotency_key"]}
        payload.update(overrides)
        return payload

    def compensated_payload(self, **overrides):
        payload = {
            "plan_id": "plan-comp", "task_id": "work",
            "status": "compensated",
            "attempt_id": self.undo["attempt_id"],
            "result_digest": self.undo["result_digest"],
            "actor_id": "agent-a",
            "operation_key": PLAN_OPERATION,
            "idempotency_key": self.undo["idempotency_key"]}
        payload.update(overrides)
        return payload

    def refuse(self, fn, *needles):
        try:
            result = fn()
        except REFUSALS as exc:
            text = str(exc)
            for needle in needles:
                assert needle in text, (needle, text)
            return text
        raise AssertionError(f"attack accepted: {result!r}")


FX: AuthorityFixture | None = None


def fx() -> AuthorityFixture:
    assert FX is not None
    return FX


# -- execute -------------------------------------------------------

def attack_execute_actor():
    # execute actor: kind in the actor dict must match binding
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.session, grant_id=f.grants["agent-a"],
        context_id="ctx-auth", arguments={"goal": "x"},
        key="atk-actor",
        extra={"actor": {"id": "agent-a", "kind": "human"}}),
        "actor")


def attack_execute_actor_id():
    # execute actor_id: session of agent-a cannot speak agent-b
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.session, grant_id=f.grants["agent-a"],
        context_id="ctx-auth", arguments={"goal": "x"},
        key="atk-actor-id", actor_id="agent-b"),
        "actor session does not match actor")


def attack_execute_arguments():
    # execute arguments: outside the signed task definition
    f = fx()
    f.refuse(lambda: f.plan_execute(
        arguments={"goal": "EVIL-ARGUMENTS"}), "arguments")


def attack_execute_attempt_no():
    # execute attempt_no: beyond the signed retries bound
    f = fx()
    f.refuse(lambda: f.plan_execute(extra={"attempt_no": 99}),
             "attempt_no")


def attack_execute_budget_cost():
    # execute budget_cost: carrier number != kernel-derived
    f = fx()
    f.refuse(lambda: f.plan_execute(extra={"budget_cost": 999}),
             "budget_cost")


def attack_execute_component_id():
    # execute component_id: not the pinned definition component
    f = fx()
    f.refuse(lambda: f.plan_execute(
        component_id="uao.evil"), "capability")


def attack_execute_context():
    # execute context: inline context is never authority
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.session, grant_id=f.grants["agent-a"],
        context_id="ctx-auth", arguments={"goal": "x"},
        key="atk-context",
        extra={"context": {"id": "ctx-auth",
                           "allowed_operations": ["*"]}}),
        "context")


def attack_execute_idempotency_key():
    # execute idempotency_key: carrier key on a plan task
    f = fx()
    f.refuse(lambda: f.plan_execute(key="carrier-chosen"),
             "idempotency_key")


def attack_execute_operation_id():
    # execute operation_id: not the pinned definition operation
    f = fx()
    f.refuse(lambda: f.plan_execute(operation_id="evil"),
             "capability")


def attack_execute_resource():
    # execute resource: not the task/template resource
    f = fx()
    f.refuse(lambda: f.plan_execute(resource="notes/evil"),
             "resource")


def attack_execute_task_phase():
    # execute task_phase: compensate without a definition
    f = fx()
    f.refuse(lambda: f.plan_execute(
        extra={"task_phase": "compensate"}), "compensation")


# -- task_transition ----------------------------------------------

def attack_task_transition_actor_id():
    # task_transition actor_id: not the attempt's actor
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition",
        f.transition_payload(actor_id="agent-b")), "actor_id")


def attack_task_transition_attempts():
    # task_transition attempts: beyond retries bound
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition",
        f.transition_payload(attempts=99)), "attempts")


def attack_task_transition_compensation_idempotency_key():
    # task_transition compensation_idempotency_key mismatch
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.compensated_payload(
            idempotency_key="evil-comp-key")),
        "idempotency_key")


def attack_task_transition_compensation_operation_key():
    # task_transition compensation_operation_key mismatch
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.compensated_payload(
            operation_key="evil:op")), "operation_key")


def attack_task_transition_compensation_result_digest():
    # task_transition compensation_result_digest mismatch
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.compensated_payload(
            result_digest="sha256:evil")), "result_digest")


def attack_task_transition_error():
    # task_transition error: succeeded record carries no error
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition",
        f.transition_payload(error="forged error")), "error")


def attack_task_transition_idempotency_key():
    # task_transition idempotency_key mismatch with ledger
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.transition_payload(
            idempotency_key="evil-key")), "idempotency_key")


def attack_task_transition_latency_ms():
    # task_transition latency_ms: negative display value
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition",
        f.transition_payload(latency_ms=-1)), "latency_ms")


def attack_task_transition_operation_key():
    # task_transition operation_key mismatch with ledger
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.transition_payload(
            operation_key="evil:op")), "operation_key")


def attack_task_transition_result():
    # task_transition result: forged mirror never enters record
    f = fx()
    record = f.client.call(
        "task_transition", f.transition_payload(
            result={"goal": "FORGED-RESULT"}))["task"]
    assert record["result"] != {"goal": "FORGED-RESULT"}, record
    assert record["result_digest"] == \
        f.upstream["result_digest"], record


def attack_task_transition_result_digest():
    # task_transition result_digest: forged digest refused
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.transition_payload(
            result_digest="sha256:evil")), "result_digest")


def attack_task_transition_result_trust():
    # task_transition result_trust: outside {'', 'untrusted'}
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition",
        f.transition_payload(result_trust="trusted")),
        "result_trust")


def attack_task_transition_selected_operation():
    # task_transition selected_operation: unknown operation
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.transition_payload(
            selected_operation="evil:op")), "selected_operation")


def attack_task_transition_selection_reason():
    # task_transition selection_reason: oversized display
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.transition_payload(
            selection_reason="x" * 5000)), "selection_reason")


def attack_task_transition_shortlist():
    # task_transition shortlist: unknown operation entry
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.transition_payload(
            shortlist=["evil:op"])), "shortlist")


def attack_task_transition_status():
    # task_transition status: illegal pending->succeeded jump
    f = fx()
    plan = f.r5.plan_record("plan-status-atk")
    f.client.call("plan_save", {"record": plan})
    f.client.call("task_transition", {
        "plan_id": "plan-status-atk", "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a"})
    f.refuse(lambda: f.client.call("task_transition", {
        "plan_id": "plan-status-atk", "task_id": "upstream",
        "status": "succeeded", "actor_id": "agent-a"}),
        "attempt_id")


def attack_task_transition_updated_at():
    # task_transition updated_at: future carrier timestamp
    f = fx()
    f.refuse(lambda: f.client.call(
        "task_transition", f.transition_payload(
            updated_at="2999-01-01T00:00:00+00:00")),
        "updated_at")


# -- actor_session_open -------------------------------------------

def _session_fields(actor_id, grant_id, context_id="ctx-auth",
                    bound="runtime:service"):
    return {
        "actor_id": actor_id,
        "bound_runtime_principal": bound,
        "context_id": context_id, "grant_id": grant_id,
        "session_binding_digest": _r5.binding_digest(
            actor_id, context_id, grant_id, bound)}


def attack_actor_session_open_actor_id():
    # actor_session_open actor_id: envelope for another actor
    f = fx()
    fields = _session_fields("agent-b", f.grants["agent-b"])
    envelope = sign(f.h.owner_key, "vooo", "human",
                    "actor_session_open",
                    _session_fields("agent-a", f.grants["agent-b"]))
    f.refuse(lambda: f.client.call(
        "actor_session_open", {**fields, "envelope": envelope}),
        "envelope proof does not bind")


def attack_actor_session_open_bound_runtime_principal():
    # actor_session_open bound_runtime_principal != signer
    f = fx()
    fields = _session_fields(
        "agent-a", f.grants["agent-a"], bound="runtime:evil")
    envelope = sign(f.h.owner_key, "vooo", "human",
                    "actor_session_open", dict(fields))
    f.refuse(lambda: f.client.call(
        "actor_session_open", {**fields, "envelope": envelope}),
        "bound_runtime_principal")


def attack_actor_session_open_simulated_proof():
    # actor_session_open simulated_proof on universal-service
    f = fx()
    fields = _session_fields("agent-a", f.grants["agent-a"])
    f.refuse(lambda: f.client.call(
        "actor_session_open",
        {**fields, "simulated_proof": True}), "simulated_proof")


def attack_actor_session_open_ttl_seconds():
    # actor_session_open ttl_seconds above kernel maximum
    f = fx()
    fields = _session_fields("agent-a", f.grants["agent-a"])
    envelope = sign(f.h.owner_key, "vooo", "human",
                    "actor_session_open", dict(fields))
    f.refuse(lambda: f.client.call(
        "actor_session_open",
        {**fields, "envelope": envelope, "ttl_seconds": 999999}),
        "ttl_seconds")


# -- approve --------------------------------------------------------

def attack_approve_approver():
    # approve approver: dict approver absent on universal
    f = fx()
    f.refuse(lambda: f.client.call("approve", {
        "approval_id": f.approval["id"],
        "approver": {"id": "approver-1", "kind": "human"}}),
        "approver")


# -- actor_bind -----------------------------------------------------

def _bind_attack(field, mutate):
    f = fx()
    actor_id = f"agent-bind-{field}"
    honest = {
        "actor_id": actor_id, "kind": "agent",
        "bound_runtime_principal": "runtime:service",
        "org_id": "", "tenant_id": "tenant-local",
        "deployment_id": "deployment-local",
        "expires_at": _future(), "human_binding_max_hours": None}
    envelope = sign_actor_bind_envelope(
        signer=Identity(id="vooo", kind="human"),
        signer_key_bytes=f.h.owner_key, **honest)
    payload = {**honest, "envelope": envelope}
    mutate(payload)
    f.refuse(lambda: f.owner_client().call("actor_bind", payload),
             "actor_bind", field)


def attack_actor_bind_actor_id():
    # actor_bind actor_id changed after signing
    _bind_attack("actor_id", lambda p: p.update(
        actor_id="agent-bind-evil"))


def attack_actor_bind_bound_runtime_principal():
    # actor_bind bound_runtime_principal changed after signing
    _bind_attack("bound_runtime_principal", lambda p: p.update(
        bound_runtime_principal="runtime:evil"))


def attack_actor_bind_deployment_id():
    # actor_bind deployment_id changed after signing
    _bind_attack("deployment_id", lambda p: p.update(
        deployment_id="deployment-evil"))


def attack_actor_bind_expires_at():
    # actor_bind expires_at extended after signing (not a
    # grant-expiry test: the binding envelope binds expires_at)
    _bind_attack("expires_at", lambda p: p.update(
        expires_at=_future(24 * 365)))


def attack_actor_bind_human_binding_max_hours():
    # actor_bind human_binding_max_hours changed after signing
    _bind_attack("human_binding_max_hours", lambda p: p.update(
        human_binding_max_hours=720))


def attack_actor_bind_kind():
    # actor_bind kind changed after signing
    _bind_attack("kind", lambda p: p.update(kind="company"))


def attack_actor_bind_org_id():
    # actor_bind org_id changed after signing
    _bind_attack("org_id", lambda p: p.update(org_id="org-evil"))


def attack_actor_bind_tenant_id():
    # actor_bind tenant_id changed after signing
    _bind_attack("tenant_id", lambda p: p.update(
        tenant_id="tenant-evil"))


# -- enroll (principal_enroll) --------------------------------------

def _enroll_attack(field, mutate):
    f = fx()
    principal_id = f"enroll-{field.replace('_', '-')}"
    key = secrets.token_bytes(32)
    signed = {
        "principal_id": principal_id, "kind": "human",
        "controller": f"person-{principal_id}",
        "key_fingerprint": digest({"key": key.hex()}),
        "roles": ["approver"], "os_uid": None,
        "no_peercred": False, "key_alg": "hmac-sha256",
        "public_key": ""}
    envelope = sign(f.h.owner_key, "vooo", "human",
                    "principal_enroll", signed)
    payload = {
        "envelope": envelope, "envelopes": [],
        "principal_id": principal_id, "kind": "human",
        "controller": f"person-{principal_id}",
        "key_hex": key.hex(), "roles": ["approver"],
        "os_uid": None, "no_peercred": False,
        "key_alg": "hmac-sha256", "public_key": ""}
    mutate(payload, key)
    f.refuse(lambda: f.owner_client().call("enroll", payload))


def attack_enroll_controller():
    # enroll controller changed after admin envelope
    _enroll_attack("controller", lambda p, k: p.update(
        controller="person-evil"))


def attack_enroll_key_alg():
    # enroll key_alg flipped without signed binding
    _enroll_attack("key_alg", lambda p, k: p.update(
        key_alg="ed25519-sshsig", public_key=k.hex()))


def attack_enroll_key_hex():
    # enroll key_hex changed after fingerprint signing
    _enroll_attack("key_hex", lambda p, k: p.update(
        key_hex=secrets.token_bytes(32).hex()))


def attack_enroll_kind():
    # enroll kind changed after admin envelope
    _enroll_attack("kind", lambda p, k: p.update(kind="user"))


def attack_enroll_no_peercred():
    # enroll no_peercred flipped after admin envelope
    _enroll_attack("no_peercred", lambda p, k: p.update(
        no_peercred=True))


def attack_enroll_os_uid():
    # enroll os_uid changed after admin envelope
    _enroll_attack("os_uid", lambda p, k: p.update(os_uid=9999))


def attack_enroll_public_key():
    # enroll public_key added to an HMAC enrollment
    _enroll_attack("public_key", lambda p, k: p.update(
        public_key="ab" * 32))


def attack_enroll_roles():
    # enroll roles escalated after admin envelope
    _enroll_attack("roles", lambda p, k: p.update(
        roles=["owner", "admin"]))


# -- reconcile ------------------------------------------------------

def _reconcile_envelope(resolution="succeeded", result=None):
    f = fx()
    payload = {"case_id": f.case_id, "resolution": resolution}
    if result is not None:
        payload["result_digest"] = digest(result)
    return sign(f.h.approver_key, "approver-1", "human",
                "reconcile", payload)


def attack_reconcile_confirmed_result():
    # reconcile confirmed_result != signed result_digest
    f = fx()
    envelope = _reconcile_envelope(result={"ok": True})
    f.refuse(lambda: f.client.call("reconcile", {
        "case_id": f.case_id, "resolution": "succeeded",
        "confirmed_result": {"ok": "EVIL"},
        "evidence": {"kind": "human_attestation", "ref": "x",
                     "envelope": envelope}}),
        "confirmed_result")


def attack_reconcile_evidence():
    # reconcile evidence: claim-only, no signed envelope
    f = fx()
    f.refuse(lambda: f.client.call("reconcile", {
        "case_id": f.case_id, "resolution": "succeeded",
        "evidence": {"kind": "human_attestation",
                     "ref": "trust me"}}), "signed envelope")


def attack_reconcile_resolution():
    # reconcile resolution contradicting signed attestation
    f = fx()
    envelope = _reconcile_envelope(resolution="succeeded")
    f.refuse(lambda: f.client.call("reconcile", {
        "case_id": f.case_id, "resolution": "failed",
        "evidence": {"kind": "human_attestation", "ref": "x",
                     "envelope": envelope}}),
        "does not match this case")


# -- grant_issue_child (grant_delegate) -----------------------------

def _child_attack(field, mutate):
    f = fx()
    payload = {
        "parent_grant_id": f.grants["agent-a"],
        "subject": "agent-a", "operations": [PLAN_OPERATION],
        "resources": ["none"], "scopes": [],
        "ttl_seconds": 900, "max_calls": 10, "budget_units": 10,
        "context_pack_id": "ctx-auth"}
    mutate(payload)
    f.refuse(lambda: f.client.call("grant_issue_child", payload))


def attack_grant_issue_child_budget_units():
    # grant_issue_child budget_units above parent remaining
    _child_attack("budget_units",
                  lambda p: p.update(budget_units=100000))


def attack_grant_issue_child_max_calls():
    # grant_issue_child max_calls above parent remaining
    _child_attack("max_calls", lambda p: p.update(max_calls=100000))


def attack_grant_issue_child_operations():
    # grant_issue_child operations widening parent
    _child_attack("operations", lambda p: p.update(
        operations=["*"]))


def attack_grant_issue_child_resources():
    # grant_issue_child resources widening parent
    _child_attack("resources", lambda p: p.update(
        resources=["*"]))


def attack_grant_issue_child_scopes():
    # grant_issue_child scopes widening parent
    _child_attack("scopes", lambda p: p.update(
        scopes=["evil-scope"]))


def attack_grant_issue_child_subject():
    # grant_issue_child subject not bound to signing runtime
    _child_attack("subject", lambda p: p.update(
        subject="agent-unbound"))


def attack_grant_issue_child_ttl_seconds():
    # grant_issue_child ttl_seconds outliving parent
    _child_attack("ttl_seconds",
                  lambda p: p.update(ttl_seconds=10 * 365 * 24 * 3600))


# -- plan_approval_register -----------------------------------------

def attack_plan_approval_register_document():
    # plan_approval_register document altered after signing
    f = fx()
    document = copy.deepcopy(f.document)
    document["plan_id"] = "plan-evil"
    f.refuse(lambda: f.client.call(
        "plan_approval_register", {"document": document}),
        "plan_approval")


# -- plan_approval_revoke (Q6) --------------------------------------

def attack_plan_approval_revoke_envelope():
    # plan_approval_revoke envelope signed by a non-owner
    f = fx()
    envelope = sign(
        f.h.approver_key, "approver-1", "human",
        "plan_approval_revoke",
        {"plan_approval_id": f.approval_id,
         "plan_approval_digest":
             f.document["plan_approval_digest"]})
    f.refuse(lambda: f.client.call(
        "plan_approval_revoke",
        {"plan_approval_id": f.approval_id,
         "envelope": envelope}), "owner")
    status = f.client.call(
        "grant_status", {"grant_id": f.plan_grant})
    assert status["active"] is True, status


def attack_plan_approval_revoke_plan_approval_id():
    # plan_approval_revoke plan_approval_id naming another document
    f = fx()
    envelope = sign(
        f.h.owner_key, "vooo", "human",
        "plan_approval_revoke",
        {"plan_approval_id": f.approval_id,
         "plan_approval_digest":
             f.document["plan_approval_digest"]})
    f.refuse(lambda: f.client.call(
        "plan_approval_revoke",
        {"plan_approval_id": "plan-approval-unknown",
         "envelope": envelope}), "unknown plan approval")
    status = f.client.call(
        "grant_status", {"grant_id": f.plan_grant})
    assert status["active"] is True, status


# -- conditional (when-dropping) attacks ----------------------------

def when_execute_arguments():
    # execute arguments, when dropped: off-plan on plan session
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.plan_session, grant_id=f.plan_grant,
        context_id="ctx-plan-auth",
        arguments={"goal": "EVIL-OFFPLAN"}, key="when-args"),
        OFFPLAN)


def when_execute_component_id():
    # execute component_id, when dropped: off-plan component
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.plan_session, grant_id=f.plan_grant,
        context_id="ctx-plan-auth", arguments={"goal": "x"},
        key="when-comp", component_id="uao.evil",
        operation_id="plan"), OFFPLAN)


def when_execute_operation_id():
    # execute operation_id, when dropped: off-plan operation
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.plan_session, grant_id=f.plan_grant,
        context_id="ctx-plan-auth", arguments={"goal": "x"},
        key="when-op", operation_id="evil"), OFFPLAN)


def when_execute_idempotency_key():
    # execute idempotency_key, when dropped: off-plan key
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.plan_session, grant_id=f.plan_grant,
        context_id="ctx-plan-auth", arguments={"goal": "x"},
        key="when-idem"), OFFPLAN)


def when_execute_attempt_no():
    # execute attempt_no, when dropped: stray off-plan field
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.session, grant_id=f.grants["agent-a"],
        context_id="ctx-auth", arguments={"goal": "x"},
        key="when-attempt", extra={"attempt_no": 2}),
        "attempt_no")


def when_execute_task_phase():
    # execute task_phase, when dropped: stray off-plan field
    f = fx()
    f.refuse(lambda: f.execute(
        session=f.session, grant_id=f.grants["agent-a"],
        context_id="ctx-auth", arguments={"goal": "x"},
        key="when-phase", extra={"task_phase": "compensate"}),
        "task_phase")


def when_task_transition_actor_id():
    # task_transition actor_id dropped on succeeded evidence
    f = fx()
    payload = f.transition_payload()
    del payload["actor_id"]
    f.refuse(lambda: f.client.call("task_transition", payload),
             "actor")


def _seed_plan(name):
    f = fx()
    plan = f.r5.plan_record(name)
    f.client.call("plan_save", {"record": plan})
    f.client.call("task_transition", {
        "plan_id": name, "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a"})
    return plan


def when_task_transition_compensation_idempotency_key():
    # task_transition compensation_idempotency_key seeded
    # before compensated, then presented as evidence
    f = fx()
    _seed_plan("plan-seed-comp-idem")
    f.client.call("task_transition", {
        "plan_id": "plan-seed-comp-idem", "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a",
        "compensation_idempotency_key": "seeded-key"})
    f.refuse(lambda: f.client.call("task_transition", {
        "plan_id": "plan-seed-comp-idem", "task_id": "upstream",
        "status": "compensated", "actor_id": "agent-a",
        "attempt_id": f.undo["attempt_id"],
        "result_digest": f.undo["result_digest"],
        "operation_key": PLAN_OPERATION,
        "idempotency_key": "seeded-key"}), "idempotency_key")


def when_task_transition_compensation_operation_key():
    # task_transition compensation_operation_key seeded early
    f = fx()
    _seed_plan("plan-seed-comp-op")
    f.client.call("task_transition", {
        "plan_id": "plan-seed-comp-op", "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a",
        "compensation_operation_key": "evil:op"})
    f.refuse(lambda: f.client.call("task_transition", {
        "plan_id": "plan-seed-comp-op", "task_id": "upstream",
        "status": "compensated", "actor_id": "agent-a",
        "attempt_id": f.undo["attempt_id"],
        "result_digest": f.undo["result_digest"],
        "operation_key": "evil:op",
        "idempotency_key": f.undo["idempotency_key"]}),
        "operation_key")


def when_task_transition_compensation_result_digest():
    # task_transition compensation_result_digest seeded early
    f = fx()
    _seed_plan("plan-seed-comp-digest")
    f.refuse(lambda: f.client.call("task_transition", {
        "plan_id": "plan-seed-comp-digest", "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a",
        "compensation_result_digest": "sha256:seeded"}),
        "compensation_result_digest")


def when_task_transition_idempotency_key():
    # task_transition idempotency_key seeded, then evidence
    f = fx()
    _seed_plan("plan-seed-idem")
    f.client.call("task_transition", {
        "plan_id": "plan-seed-idem", "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a",
        "idempotency_key": "seeded-key"})
    f.refuse(lambda: f.client.call("task_transition", {
        "plan_id": "plan-seed-idem", "task_id": "upstream",
        "status": "succeeded", "actor_id": "agent-a",
        "attempt_id": f.upstream["attempt_id"],
        "result_digest": f.upstream["result_digest"],
        "operation_key": PLAN_OPERATION,
        "idempotency_key": "seeded-key"}), "idempotency_key")


def when_task_transition_operation_key():
    # task_transition operation_key seeded, then evidence
    f = fx()
    _seed_plan("plan-seed-op")
    f.client.call("task_transition", {
        "plan_id": "plan-seed-op", "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a",
        "operation_key": "evil:op"})
    f.refuse(lambda: f.client.call("task_transition", {
        "plan_id": "plan-seed-op", "task_id": "upstream",
        "status": "succeeded", "actor_id": "agent-a",
        "attempt_id": f.upstream["attempt_id"],
        "result_digest": f.upstream["result_digest"],
        "operation_key": "evil:op",
        "idempotency_key": f.upstream["idempotency_key"]}),
        "operation_key")


def when_task_transition_result():
    # task_transition result mirror on pending is not evidence
    f = fx()
    _seed_plan("plan-seed-result")
    f.client.call("task_transition", {
        "plan_id": "plan-seed-result", "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a",
        "result": {"goal": "FORGED"}})
    f.refuse(lambda: f.client.call("task_transition", {
        "plan_id": "plan-seed-result", "task_id": "upstream",
        "status": "succeeded", "actor_id": "agent-a",
        "result": {"goal": "FORGED"}}), "attempt_id")


def when_task_transition_result_digest():
    # task_transition result_digest seeded on pending
    f = fx()
    _seed_plan("plan-seed-digest")
    f.refuse(lambda: f.client.call("task_transition", {
        "plan_id": "plan-seed-digest", "task_id": "upstream",
        "status": "pending", "actor_id": "agent-a",
        "result_digest": "sha256:seeded"}), "result_digest")


def when_actor_session_open_actor_id():
    # actor_session_open actor_id not covered by approval doc
    f = fx()
    fields = _session_fields(
        "agent-b", f.plan_grant, context_id="ctx-plan-auth")
    f.refuse(lambda: f.client.call("actor_session_open", {
        **fields, "plan_approval_id": f.approval_id}),
        "names subject")


def when_actor_session_open_bound_runtime_principal():
    # actor_session_open bound_runtime_principal not covered
    f = fx()
    fields = _session_fields(
        "agent-a", f.plan_grant, context_id="ctx-plan-auth",
        bound="runtime:evil")
    f.refuse(lambda: f.client.call("actor_session_open", {
        **fields, "plan_approval_id": f.approval_id}),
        "bound_runtime_principal")


def when_actor_session_open_simulated_proof():
    # actor_session_open simulated_proof, condition dropped:
    # non-simulated profile has no such field
    f = fx()
    fields = _session_fields("agent-a", f.grants["agent-a"])
    f.refuse(lambda: f.client.call(
        "actor_session_open",
        {**fields, "simulated_proof": True}), "simulated_proof")


def when_approve_approver():
    # approve approver, condition dropped: non-simulated
    # profile has no approver field
    f = fx()
    f.refuse(lambda: f.client.call("approve", {
        "approval_id": f.approval["id"],
        "approver": {"id": "approver-1", "kind": "human"}}),
        "approver")


def when_actor_bind_expires_at():
    # actor_bind expires_at dropped for a human binding:
    # mandatory capped consent expiry refuses
    f = fx()
    envelope = sign_actor_bind_envelope(
        signer=Identity(id="approver-1", kind="human"),
        signer_key_bytes=f.h.approver_key,
        actor_id="approver-1", kind="human",
        bound_runtime_principal="runtime:service",
        expires_at=None)
    transport = f.h.owner_client(
        f.client, owner_id="approver-1",
        key=f.h.approver_key)
    f.refuse(lambda: transport.call("actor_bind", {
        "envelope": envelope, "actor_id": "approver-1",
        "kind": "human",
        "bound_runtime_principal": "runtime:service",
        "expires_at": None}), "expires_at")


def when_actor_bind_human_binding_max_hours():
    # actor_bind human_binding_max_hours on a machine binding
    f = fx()
    honest = {
        "actor_id": "agent-bind-maxhours", "kind": "agent",
        "bound_runtime_principal": "runtime:service",
        "org_id": "", "tenant_id": "tenant-local",
        "deployment_id": "deployment-local",
        "expires_at": _future(), "human_binding_max_hours": 720}
    envelope = sign_actor_bind_envelope(
        signer=Identity(id="vooo", kind="human"),
        signer_key_bytes=f.h.owner_key, **honest)
    f.refuse(lambda: f.owner_client().call(
        "actor_bind", {**honest, "envelope": envelope}),
        "human_binding_max_hours")


HANDLERS = {
    name: obj for name, obj in list(globals().items())
    if name.startswith(("attack_", "when_")) and callable(obj)
}


def _generated_cases():
    cases = []
    for concept, row_name in AUTHORITY_MESSAGES.items():
        if row_name in PENDING_AUTHORITY_MESSAGES:
            continue
        for field, spec in sorted(AUTHORITY_TABLE[row_name].items()):
            if spec.get("source") == "compared":
                cases.append((f"test_attack_{row_name}_{field}",
                              f"attack_{row_name}_{field}",
                              row_name, field, spec))
                if spec.get("when") != "always":
                    cases.append((f"test_when_{row_name}_{field}",
                                  f"when_{row_name}_{field}",
                                  row_name, field, spec))
            elif spec.get("mutate"):
                cases.append((f"test_attack_{row_name}_{field}",
                              f"attack_{row_name}_{field}",
                              row_name, field, spec))
    return cases


class AuthorityAttacksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global FX
        FX = AuthorityFixture()

    @classmethod
    def tearDownClass(cls):
        global FX
        if FX is not None:
            FX.close()
            FX = None

    def test_generated_attacks_cover_table(self):
        # Every compared authority field has a recipe + handler;
        # every conditional when has a dropping handler.
        missing = []
        for _test, handler, row, field, spec in _generated_cases():
            if not spec.get("mutate") and \
                    spec.get("source") == "compared":
                missing.append(f"{row}.{field}: no mutate recipe")
            if handler not in HANDLERS:
                missing.append(f"{row}.{field}: no handler {handler}")
        self.assertEqual(missing, [])

    def test_plan_approval_revoke_row_live_q6(self):
        # plan_approval_revoke: row live, recipes active,
        # nothing counted unattacked (Q6).
        row = AUTHORITY_TABLE["plan_approval_revoke"]
        self.assertEqual(set(row), {"envelope", "plan_approval_id"})
        for spec in row.values():
            self.assertNotIn("pending Q6", spec["mutate"])
        self.assertEqual(AUTHORITY_FIELDS_UNATTACKED, [])
        self.assertEqual(PENDING_AUTHORITY_MESSAGES, frozenset())
        status = fx().client.status()
        self.assertEqual(
            status["authority_fields_unattacked"], 0, status)
        fx().refuse(lambda: fx().client.call(
            "plan_approval_revoke",
            {"plan_approval_id": fx().approval_id,
             "envelope": {}}), "plan_approval_revoke")


def _install_generated():
    for test_name, handler, row, field, spec in _generated_cases():
        def make(handler=handler, row=row, field=field, spec=spec):
            def test(self):
                fn = HANDLERS.get(handler)
                self.assertIsNotNone(
                    fn, f"{row}.{field}: missing handler {handler} "
                    f"for mutate recipe {spec.get('mutate')!r}")
                fn()
            test.__doc__ = (
                f"{row}.{field}: {spec.get('mutate', '')} "
                f"(when={spec.get('when', 'always')})")
            return test
        setattr(AuthorityAttacksTests, test_name, make())


_install_generated()


if __name__ == "__main__":
    unittest.main()
