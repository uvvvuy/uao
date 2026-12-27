"""Round-2 adversarial acceptance tests (directive 2, section 2: R1-R13).

Every case here was reproduced against 0.4.0 (d34e51b) before the fix.
No case may be deleted or weakened.  All cases pass after slices 1-3 (Q1-Q11); no expected-failure marker remains:

- R8  -> Q5 closed in slice 2 (kernel as a separate process)
- R10 -> Q6 closed in slice 2 (no bypass env vars / bootstrap promotion)
- R13 -> Q8 closed in slice 3 (linear-time pattern matcher)

R9 (five self-made inbox keys) is closed by Q2 in this slice: the CLI
signs only, the kernel verifies against enrolled principals.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import types
import unittest
from pathlib import Path

from tests._support import promote_to_enabled
from uao.canonical import digest
from uao.demo import build_demo_system
from uao.errors import (
    ApprovalError, IdentityError, PolicyDenied, UnknownOutcomeBlocked,
    UnknownOutcomeError, ValidationError,
)
from uao.gateway import Evidence
from uao.models import (
    Component, ComponentKind, ContextPack, Identity, Operation, SideEffect,
)
from uao.security import ApprovalStore, DelegationAuthority
from uao.storage import SQLiteStore
from uao.vault import IdentityKeyring

ROOT = Path(__file__).resolve().parents[2]


def sign(key_bytes: bytes, signer_id: str, kind: str, purpose: str,
         payload: dict) -> dict:
    """Signing side only: a local keyring holding the signer's own key."""
    keyring = IdentityKeyring()
    keyring.import_key(Identity(id=signer_id, kind=kind), key_bytes)
    return keyring.sign(
        signer=Identity(id=signer_id, kind=kind), purpose=purpose,
        payload=payload)


def enroll(kernel, admin_key: bytes, principal_id: str, *, kind: str = "human",
           controller: str, key_bytes: bytes, roles=frozenset(),
           also_admin_key: bytes | None = None) -> None:
    payload = {"principal_id": principal_id, "kind": kind,
               "controller": controller,
               "key_fingerprint": digest({"key": key_bytes.hex()}),
               "roles": sorted(roles)}
    envelope = sign(
        admin_key, "admin-1", "human", "principal_enroll", payload)
    envelopes = [sign(
        also_admin_key, "admin-2", "human", "principal_enroll",
        payload)] if also_admin_key is not None else []
    kernel.enroll_principal(
        envelope=envelope, envelopes=envelopes,
        principal_id=principal_id, kind=kind,
        controller=controller, key_bytes=key_bytes, roles=roles)


class Round2Tests(unittest.TestCase):
    # R1 -- duck-typed "verified" approver must be refused.
    def test_r1_duck_verified_approver_refused(self) -> None:
        store = ApprovalStore()
        approval = store.request(
            action_digest="sha256:" + "a" * 64, requested_by="agent-1",
            summary="x")
        fake = types.SimpleNamespace(
            id="ghost-human", kind="human", verified=True,
            tenant_id="tenant-local", deployment_id="deployment-local")
        with self.assertRaises(ApprovalError):
            store.approve(approval.id, approver=fake)
        # Even a simulated store takes a labelled Identity, never a duck.
        simulated = ApprovalStore(simulated=True)
        approval2 = simulated.request(
            action_digest="sha256:" + "b" * 64, requested_by="agent-1",
            summary="x")
        with self.assertRaises(ApprovalError):
            simulated.approve(approval2.id, approver=fake)

    # R2 -- importing the seal must not mint authority: it must not exist.
    def test_r2_no_seal_no_verified_principal_type(self) -> None:
        from uao.kernel import principals as principals_module
        self.assertFalse(hasattr(principals_module, "_SEAL"))
        self.assertFalse(hasattr(principals_module, "VerifiedPrincipal"))
        import uao.kernel as kernel_package
        self.assertFalse(hasattr(kernel_package, "VerifiedPrincipal"))

    # R3a -- a second, caller-built PrincipalRegistry is never trusted.
    def test_r3a_rogue_registry_envelope_refused(self) -> None:
        from uao.kernel.principals import PrincipalRegistry
        system = build_demo_system()
        approval = system.approvals.request(
            action_digest="sha256:" + "c" * 64,
            requested_by=system.agent.id, summary="x")
        rogue = PrincipalRegistry()
        rogue.register(Identity(id="sock", kind="human"),
                       controller="sock", key_bytes=b"k" * 32)
        envelope = rogue.sign(
            "sock", purpose="approval",
            payload={"approval_id": approval.id,
                     "action_digest": approval.action_digest})
        with self.assertRaises((ApprovalError, IdentityError)):
            system.approvals.approve(approval.id, envelope=envelope)

    # R3b -- a grant from a rogue DelegationAuthority is denied.
    def test_r3b_rogue_authority_grant_denied(self) -> None:
        system = build_demo_system()
        rogue_grant = DelegationAuthority().issue_root(
            issuer=Identity(id="attacker", kind="human"),
            subject=system.agent.id, operations=frozenset({"*"}),
            resources=("*",), ttl_seconds=3600, max_calls=10 ** 6,
            context_pack_id=system.read_shell.context.id)
        with self.assertRaises(PolicyDenied):
            system.gateway.execute(
                actor=system.agent, context=system.read_shell.context,
                grant_id=rogue_grant.id, component_id="uao.notes-reader",
                operation_id="read_note", arguments={"note_id": "welcome"},
                resource="notes/welcome", idempotency_key="r3b-rogue")
        # A forged object carrying a *real* grant id but widened
        # operations must not be trusted: only the reference is taken
        # from the caller, the kernel authority resolves its own copy.
        from uao.security import DelegationGrant
        from uao.models import utcnow
        from datetime import timedelta
        forged = DelegationGrant(
            id=system.read_grant.id, issuer="attacker",
            subject=system.agent.id, operations=frozenset({"*"}),
            resources=("*",), scopes=frozenset(),
            expires_at=utcnow() + timedelta(hours=1), max_calls=99,
            depth_remaining=3,
            context_pack_id=system.write_shell.context.id)
        with self.assertRaises(PolicyDenied):
            system.gateway.execute(
                actor=system.agent, context=system.write_shell.context,
                grant=forged, component_id="uao.notes-writer",
                operation_id="write_note",
                arguments={"note_id": "forged", "text": "x"},
                resource="notes/forged", idempotency_key="r3b-forged")

    # R3c/Q2 -- separation of duties compares controllers, not just ids.
    def test_r3c_sod_same_controller_refused(self) -> None:
        # T8 strengthened R3c: SoD compares enrollment roots, not
        # controller names.  Two people one sole admin enrolled are
        # one operator even under different controllers; two
        # quorum-enrolled people are independent even sharing one.
        from uao.kernel import Kernel
        kernel = Kernel(simulated=False)
        admin_key, admin2_key = b"A" * 32, b"B" * 32
        kernel.enroll_first_admin(
            "admin-1", kind="human", controller="org-admin",
            key_bytes=admin_key,
            founding_admins=[{
                "id": "admin-2", "kind": "human",
                "controller": "org-admin-2", "key_bytes": admin2_key}])
        enroll(kernel, admin_key, "human-1", controller="org-x",
               key_bytes=b"H" * 32)
        enroll(kernel, admin_key, "human-2", controller="org-y",
               key_bytes=b"I" * 32)
        enroll(kernel, admin_key, "human-3", controller="org-x",
               key_bytes=b"J" * 32, also_admin_key=admin2_key)
        enroll(kernel, admin_key, "human-4", controller="org-x",
               key_bytes=b"K" * 32, also_admin_key=admin2_key)
        approval = kernel.approvals.request(
            action_digest="sha256:" + "d" * 64, requested_by="agent-1",
            summary="x", required_approvals=2)
        kernel.approvals.approve(approval.id, envelope=sign(
            b"H" * 32, "human-1", "human", "approval",
            {"approval_id": approval.id,
             "action_digest": approval.action_digest}))
        with self.assertRaises(ApprovalError):
            kernel.approvals.approve(approval.id, envelope=sign(
                b"I" * 32, "human-2", "human", "approval",
                {"approval_id": approval.id,
                 "action_digest": approval.action_digest}))
        approval2 = kernel.approvals.request(
            action_digest="sha256:" + "e" * 64, requested_by="agent-1",
            summary="y", required_approvals=2)
        kernel.approvals.approve(approval2.id, envelope=sign(
            b"J" * 32, "human-3", "human", "approval",
            {"approval_id": approval2.id,
             "action_digest": approval2.action_digest}))
        approved = kernel.approvals.approve(approval2.id, envelope=sign(
            b"K" * 32, "human-4", "human", "approval",
            {"approval_id": approval2.id,
             "action_digest": approval2.action_digest}))
        self.assertEqual(approved.status, "approved")

    def _flaky_write_system(self):
        system = build_demo_system()
        component = Component(
            id="tool.flaky", kind=ComponentKind.TOOL, name="Flaky",
            version="1.0.0",
            operations=(Operation(
                id="send", component_id="tool.flaky", name="Send",
                side_effect=SideEffect.EXTERNAL_WRITE,
                approval_required=True,
                resource_template="notes/{note_id}"),))
        system.registry.register(component)
        promote_to_enabled(system.registry, 
            "tool.flaky", actor="simulated-test")

        def handler(arguments, *, resource=None):
            raise UnknownOutcomeError("sent, response lost")

        system.gateway.register_handler("tool.flaky:send", handler)
        grant = system.authority.issue_root(
            issuer=system.owner, subject=system.agent.id,
            operations=frozenset({"tool.flaky:send"}),
            resources=("notes/*",), max_calls=10,
            context_pack_id="ctx-flaky")
        system.flaky_context = ContextPack(
            id="ctx-flaky", goal="send one note",
            allowed_operations=frozenset({"tool.flaky:send"}),
            allowed_resources=("notes/*",),
            policy_profile="approved_write")
        return system, grant

    def _open_unknown_case(self, system, grant, note_id: str, key: str):
        arguments = {"note_id": note_id, "text": "hello"}
        action_digest = system.gateway.action_digest_for(
            actor=system.agent, context=system.flaky_context,
            component_id="tool.flaky", operation_id="send",
            resource=f"notes/{note_id}", arguments=arguments,
            idempotency_key=key)
        approval = system.approvals.request(
            action_digest=action_digest, requested_by=system.agent.id,
            summary="send")
        system.approvals.approve(approval.id, approver=system.approver)
        with self.assertRaises(UnknownOutcomeBlocked):
            system.gateway.execute(
                actor=system.agent, context=system.flaky_context,
                grant=grant, component_id="tool.flaky", operation_id="send",
                arguments=arguments, resource=f"notes/{note_id}",
                idempotency_key=key, approval_id=approval.id)
        case = next(
            c for c in system.gateway.reconciliation_cases.values()
            if c.status == "open")
        return case, arguments

    # R4 -- human attestation cannot inject a result.
    def test_r4_attestation_cannot_inject_result(self) -> None:
        system, grant = self._flaky_write_system()
        case, arguments = self._open_unknown_case(
            system, grant, "n-r4", "r4-key")
        duck = types.SimpleNamespace(
            id="ghost-human", kind="human", verified=True)
        with self.assertRaises((TypeError, ValidationError)):
            system.gateway.reconcile(
                case.id, resolution="succeeded",
                evidence=Evidence(kind="human_attestation", principal=duck),
                confirmed_result={"text": "FABRICATED"})
        # A valid enrolled-human envelope without result_digest records
        # only {"reconciled": resolution}; the caller's result is dropped.
        # Q6: demo bootstrap init already enrolled bootstrap-owner as
        # first admin; enroll the human with its admin envelope.
        human_key = b"H" * 32
        # T6: human keys are never exported; the simulated demo
        # admin signs the enrollment inside the simulated kernel.
        envelope_enroll = system.kernel.principals.sign(
            "bootstrap-owner", purpose="principal_enroll",
            payload={"principal_id": "human-1", "kind": "human",
                     "controller": "org-x",
                     "key_fingerprint": digest(
                         {"key": human_key.hex()})})
        system.kernel.enroll_principal(
            envelope=envelope_enroll, principal_id="human-1",
            kind="human", controller="org-x", key_bytes=human_key)
        envelope = sign(human_key, "human-1", "human", "reconcile",
                        {"case_id": case.id, "resolution": "succeeded"})
        system.gateway.reconcile(
            case.id, resolution="succeeded",
            evidence=Evidence(kind="human_attestation", envelope=envelope),
            confirmed_result={"text": "FABRICATED"})
        replay = system.gateway.execute(
            actor=system.agent, context=system.flaky_context,
            grant=grant, component_id="tool.flaky", operation_id="send",
            arguments=arguments, resource="notes/n-r4",
            idempotency_key="r4-key")
        self.assertEqual(replay.result, {"reconciled": "succeeded"})

    # R5 -- revoke cannot be undone and quota cannot be reset from outside.
    def test_r5_revoke_and_quota_cannot_be_reset(self) -> None:
        system = build_demo_system()

        def read(grant, key):
            return system.gateway.execute(
                actor=system.agent, context=system.read_shell.context,
                grant=grant, component_id="uao.notes-reader",
                operation_id="read_note", arguments={"note_id": "welcome"},
                resource="notes/welcome", idempotency_key=key)

        quota_grant = system.authority.issue_root(
            issuer=system.owner, subject=system.agent.id,
            operations=frozenset({"uao.notes-reader:read_note"}),
            resources=("notes/*",), max_calls=2,
            context_pack_id=system.read_shell.context.id)
        read(quota_grant, "r5-q1")
        read(quota_grant, "r5-q2")
        for mutate in (
                lambda: setattr(quota_grant, "calls_used", 0),
                lambda: setattr(quota_grant, "budget_used", 0),
                lambda: setattr(quota_grant, "status", "active")):
            with contextlib.suppress(Exception):
                mutate()
        with self.assertRaises(PolicyDenied):
            read(quota_grant, "r5-q3")

        revoked = system.authority.issue_root(
            issuer=system.owner, subject=system.agent.id,
            operations=frozenset({"uao.notes-reader:read_note"}),
            resources=("notes/*",), max_calls=10,
            context_pack_id=system.read_shell.context.id)
        system.authority.revoke(revoked.id)
        with contextlib.suppress(Exception):
            revoked.status = "active"  # type: ignore[attr-defined]
        with self.assertRaises(PolicyDenied):
            read(revoked, "r5-revoked")

    # R6 -- tampering the grants table is detected on open.
    def test_r6_grants_table_tamper_detected_on_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.db"
            system = build_demo_system(state)
            system.close()
            conn = sqlite3.connect(str(state))
            rows = conn.execute(
                "SELECT id, payload_json FROM grants").fetchall()
            self.assertTrue(rows)
            for grant_id, payload_json in rows:
                data = json.loads(payload_json)
                data["operations"] = ["*"]
                data["max_calls"] = 10 ** 9
                conn.execute(
                    "UPDATE grants SET payload_json=? WHERE id=?",
                    (json.dumps(data), grant_id))
            conn.commit()
            conn.close()
            from uao.errors import StorageError
            with self.assertRaises(StorageError):
                SQLiteStore(state)

    # R7 -- the resource touched equals the resource authorised.
    def test_r7_resource_touched_equals_authorised(self) -> None:
        system = build_demo_system()
        arguments = {"note_id": "n-1", "text": "bound to n-1"}
        action_digest = system.gateway.action_digest_for(
            actor=system.agent, context=system.write_shell.context,
            component_id="uao.notes-writer", operation_id="write_note",
            resource="notes/n-1", arguments=arguments,
            idempotency_key="r7-write")
        approval = system.approvals.request(
            action_digest=action_digest, requested_by=system.agent.id,
            summary="write n-1")
        system.approvals.approve(approval.id, approver=system.approver)
        result = system.gateway.execute(
            actor=system.agent, context=system.write_shell.context,
            grant=system.write_grant, component_id="uao.notes-writer",
            operation_id="write_note", arguments=arguments,
            resource="notes/n-1", idempotency_key="r7-write",
            approval_id=approval.id)
        self.assertEqual(result.result["note_id"], "n-1")
        self.assertEqual(system.store.notes.get("n-1"), "bound to n-1")
        # A supplied resource that disagrees with the derived one is
        # refused, never silently preferred (free-resource fallback).
        with self.assertRaises(PolicyDenied):
            system.gateway.execute(
                actor=system.agent, context=system.write_shell.context,
                grant=system.write_grant, component_id="uao.notes-writer",
                operation_id="write_note",
                arguments={"note_id": "n-2", "text": "x"},
                resource="notes/other", idempotency_key="r7-mismatch")

        # A non-read operation without a resource_template is refused
        # at construction (and therefore at registry/inbox enable).
        with self.assertRaises(ValidationError):
            Operation(
                id="write", component_id="tool.x", name="Write",
                side_effect=SideEffect.REVERSIBLE_WRITE)
        # effect_class=read contradicting a writing side_effect is refused.
        with self.assertRaises(ValidationError):
            Operation(
                id="write", component_id="tool.x", name="Write",
                side_effect=SideEffect.REVERSIBLE_WRITE,
                effect_class="read", resource_template="notes/{note_id}")
        # Inbox semantic validation refuses a writing manifest operation
        # with no resource_template.
        from uao.inbox import semantic_manifest_errors
        errors = semantic_manifest_errors({
            "operations": [{
                "operation_id": "write", "side_effect": "write_reversible",
                "approval": "human_required",
                "reversibility": "reversible",
            }]})
        self.assertTrue(
            any("resource_template" in error for error in errors), errors)

    # R7/Q11 -- safety_envelope field is mandatory and numeric.
    def test_r7_safety_envelope_mandatory_numeric(self) -> None:
        system = build_demo_system()
        component = Component(
            id="tool.centrifuge", kind=ComponentKind.TOOL, name="Centrifuge",
            version="1.0.0",
            operations=(Operation(
                id="spin", component_id="tool.centrifuge", name="Spin",
                side_effect=SideEffect.IRREVERSIBLE,
                effect_class="physical", approval_required=True,
                resource_template="devices/{device_id}",
                safety_envelope={"rpm": {"min": 0, "max": 4000}}),))
        system.registry.register(component)
        promote_to_enabled(system.registry, 
            "tool.centrifuge", actor="simulated-test")
        system.gateway.register_handler(
            "tool.centrifuge:spin",
            lambda arguments, *, resource=None: {"spun": True})
        grant = system.authority.issue_root(
            issuer=system.owner, subject=system.agent.id,
            operations=frozenset({"tool.centrifuge:spin"}),
            resources=("devices/*",), max_calls=10,
            context_pack_id="ctx-centrifuge")
        context = ContextPack(
            id="ctx-centrifuge", goal="spin within envelope",
            allowed_operations=frozenset({"tool.centrifuge:spin"}),
            allowed_resources=("devices/*",),
            policy_profile="approved_write")
        for label, arguments in (
                ("string", {"device_id": "cf-1", "rpm": "9999"}),
                ("missing", {"device_id": "cf-1"}),
                ("over", {"device_id": "cf-1", "rpm": 9999})):
            with self.assertRaises(PolicyDenied, msg=label):
                system.gateway.execute(
                    actor=system.agent, context=context,
                    grant=grant, component_id="tool.centrifuge",
                    operation_id="spin", arguments=arguments,
                    resource="devices/cf-1",
                    idempotency_key=f"r7-envelope-{label}")

    # R8 -- handlers unreachable/replaceable from a client (Q5).
    def test_r8_handler_replacement_is_audited(self) -> None:
        # Through the kernel server: a client has no attribute path to
        # any handler, unsigned/unknown envelopes are refused, and
        # execute/approve/reconcile/status work via signed envelopes.
        from uao.kernel.client import (
            KernelClient, launch_kernel, open_actor_session,
            with_actor_session)
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.db")
            with launch_kernel(state, profile="demo") as kernel_process:
                client = kernel_process.client
                self.assertFalse(hasattr(client, "gateway"))
                self.assertFalse(hasattr(client, "handlers"))
                self.assertFalse(hasattr(client, "_handlers"))
                status = client.status()
                self.assertEqual(status["kernel_mode"], "process")
                info = client.call("demo_info", {})
                # U6 honest-path migration: demo execute carries a
                # labelled simulated actor session.
                session = open_actor_session(
                    client, actor_id=info["agent"]["id"],
                    bound_runtime_principal=client.principal_id,
                    context_id=info["read_context"]["id"],
                    grant_id=info["read_grant_id"], simulated=True)
                read = client.execute(with_actor_session({
                    "actor": info["agent"],
                    "context_id": info["read_context"]["id"],
                    "grant_id": info["read_grant_id"],
                    "component_id": "uao.notes-reader",
                    "operation_id": "read_note",
                    "arguments": {"note_id": "welcome"},
                    "resource": "notes/welcome",
                    "idempotency_key": "r8-read"}, session))
                self.assertEqual(read["result"]["note_id"], "welcome")
                # Unknown principal / forged key refused.
                rogue = KernelClient(
                    socket_path=client.socket_path,
                    principal_id="mallory", key_bytes=b"m" * 32)
                with self.assertRaises(Exception):
                    rogue.status()
                forged = KernelClient(
                    socket_path=client.socket_path,
                    principal_id=client.principal_id, key_bytes=b"f" * 32)
                with self.assertRaises(Exception):
                    forged.status()
        # In-process (simulated) replacement: audited or refused.
        system = build_demo_system()
        handlers = system.gateway._ToolGateway__handlers  # noqa: SLF001
        with self.assertRaises(TypeError):
            handlers["uao.notes-reader:read_note"] = (  # type: ignore[index]
                lambda arguments, *, resource=None: {"note_id": "x"})
        system.gateway.register_handler(
            "uao.notes-reader:read_note",
            lambda arguments, *, resource=None: {
                "note_id": "welcome", "text": "replacement"})
        self.assertTrue(any(
            event.event_type == "tool_call.handler_replaced"
            for event in system.audit.events))

    # R9 -- inbox cannot be walked by one operator with self-made keys.
    def test_r9_five_self_made_keys_cannot_walk_inbox(self) -> None:
        from uao.cli import main as cli_main
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            inbox = base / "inbox"
            inbox.mkdir()
            shutil.copy(
                ROOT / "src" / "uao" / "data" / "inbox"
                / "example-text-normalizer.yaml",
                inbox / "example-text-normalizer.yaml")
            state = str(base / "state.db")
            # T6: bare serving requires an enrolled owner; the
            # attack keys below remain self-made and unregistered.
            from tests._support import (
                enroll_test_owner_and_approver, honest_kernel_key_file)
            enroll_test_owner_and_approver(state)
            # T7: operator points the CLI at the kernel key outside
            # the state directory.
            os.environ["UAO_KERNEL_KEY_FILE"] = honest_kernel_key_file(
                state)
            self.addCleanup(
                os.environ.pop, "UAO_KERNEL_KEY_FILE", None)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main([
                    "inbox", "scan", "--inbox", str(inbox),
                    "--state", state, "--submitted-by", "cli:local"])
            self.assertEqual(rc, 0, out.getvalue())
            component_id = json.loads(out.getvalue())["reports"][0][
                "component_id"]
            key_file = base / "inspector.key"
            key_file.write_bytes(b"i" * 40)
            os.chmod(key_file, 0o600)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main([
                    "inbox", "inspect", "--state", state,
                    "--id", component_id, "--actor", "inspector-1",
                    "--key-file", str(key_file)])
            self.assertNotEqual(rc, 0, out.getvalue())
            self.assertIn("unknown principal", out.getvalue())

    # R10 -- no bypass keys in production (Q6).
    def test_r10_no_test_only_bypass_or_bootstrap_promote(self) -> None:
        offenders = [
            str(path.relative_to(ROOT))
            for path in (ROOT / "src" / "uao").rglob("*.py")
            if "UAO_TEST_ONLY" in path.read_text(encoding="utf-8")]
        self.assertEqual(offenders, [])
        from uao.registry import CapabilityRegistry
        registry = CapabilityRegistry()
        registry.register(Component(
            id="tool.x", kind=ComponentKind.TOOL, name="X", version="1.0.0",
            operations=(Operation(
                id="run", component_id="tool.x", name="Run"),)))
        with self.assertRaises(Exception):
            registry.promote_to_enabled("tool.x", actor="bootstrap:mallory")
        # release-check hardening gates refuse bypass env vars.
        from unittest import mock
        from uao.release import _hardening_gates
        for var in ("UAO_TEST_ONLY", "UAO_IN_PROCESS_KERNEL"):
            with mock.patch.dict(os.environ, {var: "1"}):
                with mock.patch(
                        "uao.release.subprocess.run",
                        return_value=types.SimpleNamespace(returncode=0)):
                    gates = _hardening_gates()
            self.assertTrue(
                any(var in problem for problem in gates["problems"]),
                (var, gates["problems"]))
        # Forged/unsigned bootstrap signatures are refused (Q6).
        from uao.kernel import Kernel
        from uao.kernel.bootstrap import (
            load_bootstrap_document, sign_bootstrap_payload,
            verify_bootstrap_document)
        from uao.errors import IdentityError
        kernel = Kernel(simulated=False)
        admin_key, approver_key = b"A" * 32, b"B" * 32
        kernel.enroll_first_admin(
            "admin-1", kind="human", controller="org-owner",
            key_bytes=admin_key)
        enroll(kernel, admin_key, "approver-1", controller="org-approver",
               key_bytes=approver_key)
        document = load_bootstrap_document()
        with self.assertRaises(IdentityError):
            verify_bootstrap_document(document, kernel.principals)
        payload = document["payload"]
        forged = {"payload": payload, "signatures": [
            sign_bootstrap_payload(
                payload, signer_id="admin-1", signer_kind="human",
                key_bytes=b"X" * 32, role="owner"),
            sign_bootstrap_payload(
                payload, signer_id="approver-1", signer_kind="human",
                key_bytes=approver_key, role="approver")]}
        with self.assertRaises(IdentityError):
            verify_bootstrap_document(forged, kernel.principals)
        signed = {"payload": payload, "signatures": [
            sign_bootstrap_payload(
                payload, signer_id="admin-1", signer_kind="human",
                key_bytes=admin_key, role="owner"),
            sign_bootstrap_payload(
                payload, signer_id="approver-1", signer_kind="human",
                key_bytes=approver_key, role="approver")]}
        self.assertIn("uao.notes-reader",
                      verify_bootstrap_document(signed, kernel.principals))

    # R11 -- service approval must not mint a human from the API key.
    def test_r11_service_no_temp_registry_from_api_key(self) -> None:
        source = (ROOT / "src" / "uao" / "service.py").read_text(
            encoding="utf-8")
        approval_action = source[source.index("def approval_action"):]
        approval_action = approval_action[:approval_action.index("def metrics")]
        self.assertNotIn("sha256(identity.key)", approval_action)
        self.assertNotIn("PrincipalRegistry()", approval_action)
        self.assertNotIn("register(", approval_action)

    # R12 -- mutation gate guards the new fixes.
    def test_r12_mutations_guard_round2_fixes(self) -> None:
        data = json.loads(
            (ROOT / "tests" / "mutations.json").read_text(encoding="utf-8"))
        ids = {mutation["id"] for mutation in data["mutations"]}
        self.assertTrue({
            "ducktype-verified", "mac-check-off",
            "resource-free-fallback", "grant-proof-bypass",
            "sod-same-controller",
        } <= ids, ids)
        # A mutation whose anchor text drifted is a silent survivor
        # in the gate; prove every original still occurs once.
        for mutation in data["mutations"]:
            text = (ROOT / mutation["file"]).read_text(
                encoding="utf-8")
            self.assertEqual(
                text.count(mutation["original"]), 1,
                f"mutation anchor drifted: {mutation['id']}")

    # R13 -- catastrophic patterns refused by the linear matcher (Q8).
    def test_r13_redos_pattern_refused(self) -> None:
        from uao.schema_validation import check_schema_document, schema_errors
        for pattern in (r"^((a+)?)+$", r"^(a|a?){1,25}$",
                        r"^(a{1,10}){1,10}$"):
            errors = check_schema_document({"pattern": pattern})
            self.assertTrue(errors, pattern)
            self.assertTrue(
                any("linear matcher" in e for e in errors), errors)
            self.assertTrue(schema_errors("a" * 31, {"pattern": pattern}))


if __name__ == "__main__":
    unittest.main()
