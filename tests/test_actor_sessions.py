"""U6 (directive 4): actor sessions -- carrier carries, actor proves.

D10-D12 in tests/adversarial/test_round4.py pin the acceptance
refusals through a real kernel process; these tests pin the rest of
the slice at dispatch level: explicit close, expiry, grant/context
mismatch, approval_request/action_digest session gates, human
self-proof vs owner plan proof, narrowing derivation from a parent
session (and no child session without a parent proof), audit
events with the proof digest, and no raw session key at rest in
the kernel registry.
"""

from __future__ import annotations

import os
import secrets
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.canonical import digest  # noqa: E402
from uao.errors import AuthorizationError  # noqa: E402
from uao.kernel import Kernel  # noqa: E402
from uao.kernel.client import (  # noqa: E402
    actor_session_fields, close_actor_session, open_actor_session,
    sign_actor_bind_envelope, sign_context_register_envelope,
    with_actor_session)
from uao.kernel_host import HostedSystem, dispatch  # noqa: E402
from uao.models import (  # noqa: E402
    Component, ComponentKind, Identity, LifecycleState, Operation,
    SideEffect)
from uao.vault import IdentityKeyring  # noqa: E402

OP = "tool.x:run"


def sign(key: bytes, signer_id: str, kind: str, purpose: str,
         payload: dict) -> dict:
    keyring = IdentityKeyring()
    keyring.load_signing_key(Identity(id=signer_id, kind=kind), key)
    return keyring.sign(
        signer=Identity(id=signer_id, kind=kind), purpose=purpose,
        payload=payload)


class _Client:
    """Dispatch-level runtime client (transport = runtime:service)."""

    principal_id = "runtime:service"

    def __init__(self, host: HostedSystem) -> None:
        self.host = host

    def call(self, message: str, payload: dict) -> dict:
        return dispatch(self.host, self.principal_id, message, payload)


class ActorSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.keys = {
            name: secrets.token_bytes(32) for name in
            ("vooo", "approver-1", "runtime:service")}
        self.kernel = Kernel(simulated=False)
        self.kernel.enroll_first_admin(
            "vooo", controller="person-vooo",
            key_bytes=self.keys["vooo"], single_operator=True)
        for principal_id, kind, controller, roles in (
                ("approver-1", "human", "person-approver",
                 frozenset({"approver"})),
                ("runtime:service", "system", "wrapper",
                 frozenset({"runtime"}))):
            # U5: the wrapper carries this process's os_uid.
            os_uid = (os.getuid() if principal_id.startswith(
                ("runtime:", "cli:")) else None)
            envelope = sign(
                self.keys["vooo"], "vooo", "human", "principal_enroll", {
                    "principal_id": principal_id, "kind": kind,
                    "controller": controller,
                    "key_fingerprint": digest(
                        {"key": self.keys[principal_id].hex()}),
                    "os_uid": os_uid})
            self.kernel.enroll_principal(
                envelope=envelope, principal_id=principal_id, kind=kind,
                controller=controller,
                key_bytes=self.keys[principal_id], roles=roles,
                os_uid=os_uid)
        self.host = HostedSystem(
            "universal-service", self.kernel, None, None)
        self.client = _Client(self.host)
        # One enabled read operation behind the gateway.
        self.kernel.registry.register(Component(
            id="tool.x", kind=ComponentKind.TOOL, name="X",
            version="1.0.0", state=LifecycleState.ENABLED,
            operations=(Operation(
                id="run", component_id="tool.x", name="Run",
                side_effect=SideEffect.READ_ONLY,
                resource_template="none"),)))
        self.kernel.gateway.register_handler(
            OP, lambda arguments: {"ok": True})
        for context_id in ("ctx-a", "ctx-b"):
            fields = {
                "id": context_id, "goal": "session tests",
                "allowed_operations": [OP],
                "allowed_resources": ["none"],
                "policy_profile": "read_only", "risk_level": "low"}
            self.kernel.register_context(
                envelope=sign_context_register_envelope(
                    owner=Identity(id="vooo", kind="human"),
                    owner_key_bytes=self.keys["vooo"], fields=fields),
                fields=fields)
        self.bind("agent-a", "agent", "vooo")
        self.bind("agent-b", "agent", "vooo")
        expires = (datetime.now(timezone.utc)
                   + timedelta(hours=1)).isoformat()
        self.bind("approver-1", "human", "approver-1",
                  expires_at=expires)
        self.grants = {
            actor: self.issue_root(actor, "ctx-a")
            for actor in ("agent-a", "agent-b", "approver-1")}

    def bind(self, actor_id: str, kind: str, signer_id: str,
             expires_at: str | None = None) -> None:
        self.kernel.bind_actor(
            envelope=sign_actor_bind_envelope(
                signer=Identity(id=signer_id, kind="human"),
                signer_key_bytes=self.keys[signer_id],
                actor_id=actor_id, kind=kind,
                bound_runtime_principal="runtime:service",
                expires_at=expires_at),
            actor_id=actor_id, kind=kind,
            bound_runtime_principal="runtime:service",
            expires_at=expires_at)

    def issue_root(self, subject: str, context_id: str) -> str:
        grant = self.kernel.authority.issue_root(
            issuer=Identity(id="vooo", kind="human"), subject=subject,
            operations=frozenset({OP}), resources=("none",),
            max_calls=100, budget_units=100,
            context_pack_id=context_id)
        return grant.id

    def open(self, actor_id: str = "agent-a", *,
             context_id: str = "ctx-a", grant_id: str | None = None,
             signer_id: str = "vooo") -> dict:
        return open_actor_session(
            self.client, actor_id=actor_id,
            bound_runtime_principal="runtime:service",
            context_id=context_id,
            grant_id=grant_id or self.grants[actor_id],
            signer=Identity(id=signer_id, kind="human"),
            signer_key_bytes=self.keys[signer_id])

    def execute(self, session: dict | None, *,
                actor_id: str = "agent-a", context_id: str = "ctx-a",
                grant_id: str | None = None, key: str = "k1") -> dict:
        payload = {
            "actor_id": actor_id, "context_id": context_id,
            "grant_id": grant_id or self.grants[actor_id],
            "component_id": "tool.x", "operation_id": "run",
            "arguments": {}, "resource": None,
            "idempotency_key": key}
        if session is not None:
            payload = with_actor_session(payload, session)
        return self.client.call("execute", payload)

    # -- open / proof ---------------------------------------------------
    def test_open_returns_key_once_and_audits_proof_digest(self) -> None:
        session = self.open()
        self.assertEqual(len(session["session_key"]), 64)
        int(session["session_key"], 16)
        self.assertEqual(session["proof_type"], "owner_plan_envelope")
        events = [e for e in self.kernel.audit.events
                  if e.event_type == "actor_session.opened"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].actor, "agent-a")
        self.assertTrue(events[0].payload["proof_digest"])
        # The raw key is nowhere in the kernel registry record or
        # the audit payload: wrapped key + record MAC only.
        registry = self.kernel.actor_sessions
        record = registry.get(session["session_id"])
        self.assertNotIn(
            session["session_key"], str(record.record_fields()))
        self.assertNotIn(session["session_key"], str(events[0].payload))
        # Reusable within its life.
        self.assertEqual(
            self.execute(session, key="reuse-1")["status"],
            "succeeded")
        self.assertEqual(
            self.execute(session, key="reuse-2")["status"],
            "succeeded")

    def test_runtime_and_approver_cannot_mint_machine_session(
            self) -> None:
        fields = actor_session_fields(
            actor_id="agent-a",
            bound_runtime_principal="runtime:service",
            context_id="ctx-a", grant_id=self.grants["agent-a"])
        with self.assertRaises(AuthorizationError) as caught:
            self.client.call("actor_session_open", dict(fields))
        self.assertIn("envelope proof", str(caught.exception))
        runtime_envelope = sign(
            self.keys["runtime:service"], "runtime:service", "system",
            "actor_session_open", fields)
        with self.assertRaises(AuthorizationError) as caught:
            self.client.call("actor_session_open", {
                **fields, "envelope": runtime_envelope})
        self.assertIn("owner", str(caught.exception))
        # A non-owner human cannot prove a machine plan either.
        with self.assertRaises(AuthorizationError):
            self.open(signer_id="approver-1")

    def test_human_session_requires_the_human_themselves(self) -> None:
        with self.assertRaises(AuthorizationError) as caught:
            self.open("approver-1", signer_id="vooo")
        self.assertIn("human's own envelope", str(caught.exception))
        session = self.open("approver-1", signer_id="approver-1")
        self.assertEqual(session["proof_type"], "human_envelope")
        self.assertEqual(
            self.execute(session, actor_id="approver-1")["status"],
            "succeeded")

    def test_open_validates_binding_context_and_grant(self) -> None:
        # Grant naming another actor.
        with self.assertRaises(AuthorizationError) as caught:
            self.open(grant_id=self.grants["agent-b"])
        self.assertIn("subject", str(caught.exception))
        # Grant naming another context.
        with self.assertRaises(AuthorizationError) as caught:
            self.open(context_id="ctx-b")
        self.assertIn("context", str(caught.exception))
        # Unregistered context.
        with self.assertRaises(Exception):
            self.open(context_id="ctx-never")
        # Unknown grant.
        with self.assertRaises(AuthorizationError):
            self.open(grant_id="grant-never")

    # -- use gates --------------------------------------------------------
    def test_no_session_and_forged_session_refused(self) -> None:
        with self.assertRaises(AuthorizationError) as caught:
            self.execute(None)
        self.assertIn("actor session required", str(caught.exception))
        forged = {"session_id": "session-forged",
                  "session_key": "00" * 32}
        with self.assertRaises(AuthorizationError) as caught:
            self.execute(forged)
        self.assertIn("actor session", str(caught.exception))
        self.assertEqual(len(self.kernel.gateway.attempts), 0)

    def test_mismatch_actor_context_grant_refused_before_attempt(
            self) -> None:
        session_a = self.open()
        with self.assertRaises(AuthorizationError) as caught:
            self.execute(session_a, actor_id="agent-b")
        self.assertIn(
            "actor session does not match actor",
            str(caught.exception))
        grant_b_ctx = self.issue_root("agent-a", "ctx-b")
        with self.assertRaises(AuthorizationError) as caught:
            self.execute(session_a, context_id="ctx-b",
                         grant_id=grant_b_ctx)
        self.assertIn(
            "actor session does not match actor",
            str(caught.exception))
        other_grant = self.issue_root("agent-a", "ctx-a")
        with self.assertRaises(AuthorizationError) as caught:
            self.execute(session_a, grant_id=other_grant)
        self.assertIn(
            "actor session does not match actor",
            str(caught.exception))
        self.assertEqual(len(self.kernel.gateway.attempts), 0)

    def test_bad_mac_refused(self) -> None:
        session = self.open()
        payload = with_actor_session({
            "actor_id": "agent-a", "context_id": "ctx-a",
            "grant_id": self.grants["agent-a"],
            "component_id": "tool.x", "operation_id": "run",
            "arguments": {}, "resource": None,
            "idempotency_key": "bad-mac"}, session)
        payload["arguments"] = {"tampered": True}
        with self.assertRaises(AuthorizationError) as caught:
            self.client.call("execute", payload)
        self.assertIn("MAC", str(caught.exception))
        self.assertEqual(len(self.kernel.gateway.attempts), 0)

    def test_approval_and_action_digest_require_session(self) -> None:
        with self.assertRaises(AuthorizationError) as caught:
            self.client.call("action_digest", {
                "actor_id": "agent-a", "context_id": "ctx-a",
                "grant_id": self.grants["agent-a"],
                "component_id": "tool.x", "operation_id": "run",
                "resource": None, "arguments": {},
                "idempotency_key": "ad-1"})
        self.assertIn("actor session required", str(caught.exception))
        with self.assertRaises(AuthorizationError) as caught:
            self.client.call("approval_request", {
                "action_digest": "sha256:" + "a" * 64,
                "actor_id": "agent-a", "context_id": "ctx-a",
                "grant_id": self.grants["agent-a"],
                "summary": "as actor"})
        self.assertIn("actor session required", str(caught.exception))
        session = self.open()
        action = self.client.call("action_digest", with_actor_session({
            "actor_id": "agent-a", "context_id": "ctx-a",
            "grant_id": self.grants["agent-a"],
            "component_id": "tool.x", "operation_id": "run",
            "resource": None, "arguments": {},
            "idempotency_key": "ad-1"}, session))
        approval = self.client.call(
            "approval_request", with_actor_session({
                "action_digest": action["action_digest"],
                "actor_id": "agent-a", "context_id": "ctx-a",
                "grant_id": self.grants["agent-a"],
                "summary": "as actor"}, session))["approval"]
        self.assertEqual(approval["requested_by"], "agent-a")
        # A wrapper requesting as itself (no actor) speaks only
        # for itself: requested_by is the signer, no session.
        own = self.client.call("approval_request", {
            "action_digest": "sha256:" + "b" * 64,
            "summary": "as wrapper"})["approval"]
        self.assertEqual(own["requested_by"], "runtime:service")

    # -- close / expiry ---------------------------------------------------
    def test_explicit_close_then_refused_and_audited(self) -> None:
        session = self.open()
        closed = close_actor_session(self.client, session)
        self.assertTrue(closed["closed"])
        with self.assertRaises(AuthorizationError) as caught:
            self.execute(session)
        self.assertIn("closed", str(caught.exception))
        events = [e for e in self.kernel.audit.events
                  if e.event_type == "actor_session.closed"]
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0].payload["proof_digest"])
        with self.assertRaises(AuthorizationError):
            close_actor_session(self.client, session)

    def test_expired_session_refused_and_audited(self) -> None:
        session = self.open()
        record = self.kernel.actor_sessions.get(session["session_id"])
        record.expires_at = datetime.now(timezone.utc) - timedelta(
            seconds=1)
        record.record_mac = self.kernel.actor_sessions.record_mac(
            record)
        with self.assertRaises(AuthorizationError) as caught:
            self.execute(session)
        self.assertIn("expired", str(caught.exception))
        events = [e for e in self.kernel.audit.events
                  if e.event_type == "actor_session.closed"
                  and e.payload.get("reason") == "expired"]
        self.assertEqual(len(events), 1)

    # -- derivation ---------------------------------------------------------
    def test_derivation_narrows_to_descendant_grant_only(self) -> None:
        parent = self.open()
        root = self.kernel.authority.verify(self.grants["agent-a"])
        child = self.kernel.authority.issue_child(
            root, subject="agent-a", operations=frozenset({OP}),
            resources=("none",), max_calls=5, budget_units=5,
            context_pack_id="ctx-a")
        derived = open_actor_session(
            self.client, actor_id="agent-a",
            bound_runtime_principal="runtime:service",
            context_id="ctx-a", grant_id=child.id,
            parent_session=parent)
        self.assertEqual(derived["proof_type"], "parent_session")
        self.assertEqual(
            self.execute(derived, grant_id=child.id)["status"],
            "succeeded")
        # No widening back to the parent grant, no same-grant
        # derivation, no unrelated grant, no other actor.
        for grant_id, actor_id in (
                (self.grants["agent-a"], "agent-a"),
                (self.issue_root("agent-a", "ctx-a"), "agent-a"),
                (self.grants["agent-b"], "agent-b")):
            with self.assertRaises(AuthorizationError):
                open_actor_session(
                    self.client, actor_id=actor_id,
                    bound_runtime_principal="runtime:service",
                    context_id="ctx-a", grant_id=grant_id,
                    parent_session=parent)
        # A derived session cannot outlive its parent.
        self.assertLessEqual(
            derived["expires_at"], parent["expires_at"])

    def test_descendant_grant_execute_under_parent_session(
            self) -> None:
        # The orchestrator shape: session on the plan root grant,
        # execute under a narrowed child grant.
        root_id = self.issue_root("agent-a", "")
        session = self.open(grant_id=root_id)
        root = self.kernel.authority.verify(root_id)
        child = self.kernel.authority.issue_child(
            root, subject="agent-a", operations=frozenset({OP}),
            resources=("none",), max_calls=1, budget_units=1,
            context_pack_id="ctx-a")
        self.assertEqual(
            self.execute(session, grant_id=child.id)["status"],
            "succeeded")


if __name__ == "__main__":
    unittest.main()
