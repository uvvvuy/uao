"""U1/U2 (directive 4): human consent bindings + one identity namespace.

D1-D3 in tests/adversarial/test_round4.py pin the acceptance
refusals through a real kernel process; these tests pin the rest
of the slice at the kernel-object level: mandatory capped expiry
(adjustable only by the human's own signed cap), revocation by
the human alone or by principal revocation, expired-consent
execution refusal, the human_consented audit event, namespace
collisions in both directions, and pre-U2 migration conflicts
(marked identity_conflict, execution refused, resolved only with
owner + concerned-human envelopes -- or not at all when no
registered human can consent).
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.canonical import digest  # noqa: E402
from uao.errors import IdentityError, StorageError  # noqa: E402
from uao.kernel import Kernel  # noqa: E402
from uao.kernel.client import (  # noqa: E402
    sign_actor_bind_envelope, sign_actor_binding_revoke_envelope,
    sign_identity_conflict_resolve_envelope)
from uao.models import Identity  # noqa: E402
from uao.storage import SQLiteStore  # noqa: E402
from uao.vault import IdentityKeyring  # noqa: E402


def sign(key: bytes, signer_id: str, kind: str, purpose: str,
         payload: dict) -> dict:
    keyring = IdentityKeyring()
    keyring.load_signing_key(Identity(id=signer_id, kind=kind), key)
    return keyring.sign(
        signer=Identity(id=signer_id, kind=kind), purpose=purpose,
        payload=payload)


def in_hours(hours: float) -> str:
    return (datetime.now(timezone.utc)
            + timedelta(hours=hours)).isoformat()


class IdentityNamespaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = str(self.root / "state" / "state.db")
        self.kernel_key = str(self.root / "kernel-keys" / "kernel.key")
        self.keys = {
            name: secrets.token_bytes(32)
            for name in ("vooo", "approver-1", "runtime:service")}
        self.store = SQLiteStore(
            self.state, kernel_key_file=self.kernel_key)
        self.kernel = Kernel(self.store)
        self.kernel.enroll_first_admin(
            "vooo", controller="person-vooo",
            key_bytes=self.keys["vooo"], single_operator=True)
        self.enroll("approver-1", "human", "person-approver",
                    roles=frozenset({"approver"}))
        self.enroll("runtime:service", "system", "wrapper",
                    roles=frozenset({"runtime"}))

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def enroll(self, principal_id: str, kind: str, controller: str,
               roles: frozenset = frozenset(),
               key: bytes | None = None) -> None:
        key = key or self.keys[principal_id]
        # U5: wrapper principals carry this process's os_uid.
        os_uid = (os.getuid() if principal_id.startswith(
            ("runtime:", "cli:")) else None)
        envelope = sign(
            self.keys["vooo"], "vooo", "human", "principal_enroll", {
                "principal_id": principal_id, "kind": kind,
                "controller": controller,
                "key_fingerprint": digest({"key": key.hex()}),
                "os_uid": os_uid})
        self.kernel.enroll_principal(
            envelope=envelope, principal_id=principal_id, kind=kind,
            controller=controller, key_bytes=key, roles=roles,
            os_uid=os_uid)

    def bind(self, actor_id: str, kind: str, signer_id: str = "vooo",
             signer_kind: str = "human", expires_at: str | None = None,
             max_hours: float | None = None):
        envelope = sign_actor_bind_envelope(
            signer=Identity(id=signer_id, kind=signer_kind),
            signer_key_bytes=self.keys[signer_id],
            actor_id=actor_id, kind=kind,
            bound_runtime_principal="runtime:service",
            expires_at=expires_at, human_binding_max_hours=max_hours)
        binding = self.kernel.bind_actor(
            envelope=envelope, actor_id=actor_id, kind=kind,
            bound_runtime_principal="runtime:service",
            expires_at=expires_at, human_binding_max_hours=max_hours)
        return binding, envelope

    def bind_approver(self, expires_at: str | None = None, **kw):
        return self.bind(
            "approver-1", "human", signer_id="approver-1",
            expires_at=expires_at or in_hours(1), **kw)

    # -- U1 consent ------------------------------------------------------
    def test_owner_cannot_bind_human_self_bind_audited(self) -> None:
        with self.assertRaises(IdentityError) as caught:
            self.bind("approver-1", "human", expires_at=in_hours(1))
        self.assertEqual(
            str(caught.exception),
            "human actor binding requires the human's own envelope")
        binding, envelope = self.bind_approver()
        self.assertEqual(binding.created_by, "approver-1")
        self.assertTrue(binding.expires_at)
        events = [e for e in self.kernel.audit.events
                  if e.event_type == "actor_binding.human_consented"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].actor, "approver-1")
        self.assertEqual(
            events[0].payload["envelope_digest"], digest(envelope))
        self.assertEqual(
            events[0].payload["expires_at"], binding.expires_at)

    def test_unregistered_human_refused_naming_registration(self) -> None:
        with self.assertRaises(IdentityError) as caught:
            self.bind("ghost-human", "human", expires_at=in_hours(1))
        message = str(caught.exception).lower()
        self.assertIn("human", message)
        self.assertIn("registered", message)

    def test_human_expiry_mandatory_and_capped(self) -> None:
        with self.assertRaises(IdentityError) as caught:
            self.bind("approver-1", "human", signer_id="approver-1")
        self.assertIn("expires_at", str(caught.exception))
        with self.assertRaises(IdentityError) as caught:
            self.bind_approver(expires_at=in_hours(25))
        self.assertIn("24", str(caught.exception))
        with self.assertRaises(IdentityError):
            self.bind_approver(expires_at=in_hours(-1))
        # The human's own signed cap adjusts the default...
        binding, _ = self.bind_approver(
            expires_at=in_hours(30), max_hours=48)
        self.assertEqual(binding.human_binding_max_hours, 48)
        # ...but never past the absolute ceiling.
        with self.assertRaises(IdentityError):
            self.bind_approver(expires_at=in_hours(30), max_hours=721)

    def test_machine_binding_owner_only(self) -> None:
        binding, _ = self.bind("agent-a", "agent")
        self.assertEqual(binding.created_by, "vooo")
        with self.assertRaises(IdentityError):
            self.bind("agent-b", "agent", signer_id="approver-1")
        for kind in ("system", "company", "team"):
            self.bind(f"machine-{kind}", kind)

    def test_expired_human_binding_refuses_execution(self) -> None:
        binding, _ = self.bind_approver()
        identity = self.kernel.actor_bindings.resolve(
            "approver-1", "runtime:service")
        self.assertEqual(identity.kind, "human")
        expired = replace(binding, expires_at=in_hours(-1))
        self.kernel.actor_bindings.bindings[binding.id] = expired
        with self.assertRaises(IdentityError) as caught:
            self.kernel.actor_bindings.resolve(
                "approver-1", "runtime:service")
        self.assertIn("expired", str(caught.exception))

    def test_human_binding_revoked_by_human_alone(self) -> None:
        self.bind_approver()
        owner_envelope = sign_actor_binding_revoke_envelope(
            signer=Identity(id="vooo", kind="human"),
            signer_key_bytes=self.keys["vooo"],
            actor_id="approver-1",
            bound_runtime_principal="runtime:service")
        with self.assertRaises(IdentityError) as caught:
            self.kernel.revoke_actor_binding(
                envelope=owner_envelope, actor_id="approver-1",
                bound_runtime_principal="runtime:service")
        self.assertIn("human's own envelope", str(caught.exception))
        human_envelope = sign_actor_binding_revoke_envelope(
            signer=Identity(id="approver-1", kind="human"),
            signer_key_bytes=self.keys["approver-1"],
            actor_id="approver-1",
            bound_runtime_principal="runtime:service")
        self.kernel.revoke_actor_binding(
            envelope=human_envelope, actor_id="approver-1",
            bound_runtime_principal="runtime:service")
        with self.assertRaises(IdentityError):
            self.kernel.actor_bindings.resolve(
                "approver-1", "runtime:service")

    def test_principal_revocation_revokes_human_binding(self) -> None:
        self.bind_approver()
        envelope = sign(
            self.keys["vooo"], "vooo", "human", "principal_revoke",
            {"principal_id": "approver-1"})
        self.kernel.revoke_principal(
            envelope=envelope, principal_id="approver-1")
        self.assertIsNone(self.kernel.actor_bindings.get(
            "approver-1", "runtime:service"))
        with self.assertRaises(IdentityError):
            self.kernel.actor_bindings.resolve(
                "approver-1", "runtime:service")

    # -- U2 namespace ------------------------------------------------------
    def test_namespace_collision_both_directions(self) -> None:
        with self.assertRaises(IdentityError) as caught:
            self.bind("vooo", "agent")
        self.assertIn("identity id already exists with kind human",
                      str(caught.exception))
        with self.assertRaises(IdentityError) as caught:
            self.enroll("vooo", "agent", "wrapper",
                        key=secrets.token_bytes(32))
        self.assertIn("identity id already exists with kind human",
                      str(caught.exception))
        # A machine name claimed by binding cannot become a human.
        self.bind("agent-a", "agent")
        with self.assertRaises(IdentityError) as caught:
            self.enroll("agent-a", "human", "person-agent-a",
                        key=secrets.token_bytes(32))
        self.assertIn("identity id already exists with kind agent",
                      str(caught.exception))
        # Nor can an enrolled machine be bound as a human.
        self.keys["agent-principal"] = secrets.token_bytes(32)
        self.enroll("agent-principal", "agent", "wrapper")
        with self.assertRaises(IdentityError) as caught:
            self.bind("agent-principal", "human",
                      expires_at=in_hours(1))
        self.assertIn("identity id already exists with kind agent",
                      str(caught.exception))

    def test_identity_index_mac_tamper_refused(self) -> None:
        self.store.close()
        conn = sqlite3.connect(self.state)
        conn.execute(
            "UPDATE identities SET payload_json = "
            "replace(payload_json, '\"human\"', '\"agent\"') "
            "WHERE id = 'vooo'")
        conn.commit()
        conn.close()
        with self.assertRaises(StorageError) as caught:
            SQLiteStore(self.state, kernel_key_file=self.kernel_key)
        self.assertIn("MAC", str(caught.exception))
        # tearDown closes again; reopen a clean handle is impossible
        # (tampered), so swap in a no-op close target.
        self.store = _ClosedStore()

    # -- U2 migration conflicts -------------------------------------------
    def _plant_pre_u2_binding(self, actor_id: str, kind: str,
                              runtime: str = "runtime:service") -> None:
        """A binding row as pre-U1/U2 code could have written it."""
        self.store.save_actor_binding({
            "id": f"{actor_id}|{runtime}", "actor_id": actor_id,
            "kind": kind, "bound_runtime_principal": runtime,
            "org_id": "", "created_by": "vooo", "expires_at": None,
            "tenant_id": "tenant-local",
            "deployment_id": "deployment-local"})

    def _reopen(self) -> None:
        self.store.close()
        self.store = SQLiteStore(
            self.state, kernel_key_file=self.kernel_key)
        self.kernel = Kernel(self.store)

    def test_migration_conflict_marked_and_resolved_human(self) -> None:
        self._plant_pre_u2_binding("vooo", "agent")
        self._reopen()
        conflicts = self.kernel.identities.conflicts()
        self.assertEqual([c["id"] for c in conflicts], ["vooo"])
        self.assertEqual(conflicts[0]["status"], "identity_conflict")
        self.assertEqual(
            conflicts[0]["conflict_kinds"], ["agent", "human"])
        with self.assertRaises(IdentityError) as caught:
            self.kernel.actor_bindings.resolve(
                "vooo", "runtime:service")
        self.assertIn("identity_conflict", str(caught.exception))
        with self.assertRaises(IdentityError) as caught:
            self.bind("vooo", "agent")
        self.assertIn("identity_conflict", str(caught.exception))
        # Owner envelope alone is not enough: the human must sign.
        owner_envelope = sign_identity_conflict_resolve_envelope(
            signer=Identity(id="vooo", kind="human"),
            signer_key_bytes=self.keys["vooo"],
            identity_id="vooo", kind="human")
        with self.assertRaises(IdentityError) as caught:
            self.kernel.resolve_identity_conflict(
                identity_id="vooo", kind="human",
                owner_envelope=owner_envelope)
        self.assertIn("human", str(caught.exception))
        human_envelope = sign_identity_conflict_resolve_envelope(
            signer=Identity(id="vooo", kind="human"),
            signer_key_bytes=self.keys["vooo"],
            identity_id="vooo", kind="human")
        resolved = self.kernel.resolve_identity_conflict(
            identity_id="vooo", kind="human",
            owner_envelope=owner_envelope,
            human_envelope=human_envelope)
        self.assertEqual(resolved["status"], "active")
        self.assertEqual(resolved["kind"], "human")
        self.assertIsNone(self.kernel.actor_bindings.get(
            "vooo", "runtime:service"))
        events = [e for e in self.kernel.audit.events
                  if e.event_type == "identity_conflict.resolved"]
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0].payload["human_envelope_digest"])

    def test_migration_conflict_resolved_to_machine(self) -> None:
        self._plant_pre_u2_binding("approver-1", "agent")
        self._reopen()
        self.assertEqual(
            [c["id"] for c in self.kernel.identities.conflicts()],
            ["approver-1"])
        owner_envelope = sign_identity_conflict_resolve_envelope(
            signer=Identity(id="vooo", kind="human"),
            signer_key_bytes=self.keys["vooo"],
            identity_id="approver-1", kind="agent")
        human_envelope = sign_identity_conflict_resolve_envelope(
            signer=Identity(id="approver-1", kind="human"),
            signer_key_bytes=self.keys["approver-1"],
            identity_id="approver-1", kind="agent")
        resolved = self.kernel.resolve_identity_conflict(
            identity_id="approver-1", kind="agent",
            owner_envelope=owner_envelope,
            human_envelope=human_envelope)
        self.assertEqual(resolved["kind"], "agent")
        # The human principal was revoked by the resolution; the
        # agent binding remains and resolves as a machine.
        self.assertEqual(
            self.kernel.principals.get("approver-1").status, "revoked")
        identity = self.kernel.actor_bindings.resolve(
            "approver-1", "runtime:service")
        self.assertEqual(identity.kind, "agent")
        # And a restart does not resurrect the conflict.
        self._reopen()
        self.assertEqual(self.kernel.identities.conflicts(), [])

    def test_ghost_conflict_cannot_be_resolved(self) -> None:
        # Pre-U1 owner-made human binding + agent binding, no
        # registered human: nobody can consent, so resolution is
        # refused and execution stays refused (STOP, fail closed).
        self._plant_pre_u2_binding("ghost", "human")
        self._plant_pre_u2_binding(
            "ghost", "agent", runtime="runtime:other")
        self._reopen()
        self.assertEqual(
            [c["id"] for c in self.kernel.identities.conflicts()],
            ["ghost"])
        owner_envelope = sign_identity_conflict_resolve_envelope(
            signer=Identity(id="vooo", kind="human"),
            signer_key_bytes=self.keys["vooo"],
            identity_id="ghost", kind="agent")
        with self.assertRaises(IdentityError) as caught:
            self.kernel.resolve_identity_conflict(
                identity_id="ghost", kind="agent",
                owner_envelope=owner_envelope)
        self.assertIn("cannot be resolved", str(caught.exception))
        with self.assertRaises(IdentityError):
            self.kernel.actor_bindings.resolve(
                "ghost", "runtime:service")


class _ClosedStore:
    def close(self) -> None:
        pass


if __name__ == "__main__":
    unittest.main()
