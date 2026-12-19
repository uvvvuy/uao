"""Q11: the universal shell, proven rather than asserted.

Twenty randomly generated domain packs (fixed seed) are signed by
an enrolled principal, pass the governed inbox pipeline with
registered actors, and execute a plan -- while kernel file
fingerprints and in-memory kernel policy tables stay byte-identical
and the invariants hold on every pack.  Unsigned/forged packs are
refused, and safety_envelope cannot be overridden by approval, by a
string value, or by deleting the field.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tests._support import simulated_kernel_client
from uao.adapters import AdapterCatalog
from uao.canonical import digest
from uao.domain_packs import (
    generate_domain_pack,
    load_pack,
    pack_to_inbox_manifest,
    register_pack,
    sign_pack,
    verify_signed_pack,
    with_digest,
)
from uao.errors import PolicyDenied, ValidationError
from uao.gateway import ToolGateway
from uao.inbox import InboxPipeline, sign_inbox_envelope
from uao.kernel.principals import PrincipalRegistry
from uao.models import Identity, LifecycleState
from uao.orchestrator import Orchestrator, Plan, PlanTask
from uao.registry import CapabilityRegistry
from uao.security import ApprovalStore, AuditLog, DelegationAuthority
from uao.vault import IdentityKeyring

MANIFEST_KWARGS = dict(
    publisher="Fixture Publisher", owner="fixture-owner",
    license_spdx="Apache-2.0",
    source_repository="https://example.invalid/domain-pack.git",
    source_revision="0" * 40,
    connection_endpoint="https://example.invalid/domain-pack",
)
ACTORS = ("pack-signer", "submitter-1", "inspector-1", "tester-1",
          "approver-1", "approver-2", "operator-1")


def make_principals() -> tuple[PrincipalRegistry, IdentityKeyring]:
    keyring = IdentityKeyring()
    principals = PrincipalRegistry(keyring)
    for actor in ACTORS:
        principals.register(
            Identity(actor, "human"), controller=f"ctrl-{actor}",
            key_bytes=f"{actor}-fixture-signing-key-0123456789".encode())
    return principals, keyring


def kernel_file_fingerprints() -> dict[str, str]:
    lock = json.loads(
        (ROOT / "src" / "uao" / "kernel" / "kernel.lock").read_text())
    return {
        rel: hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
        for rel in lock["files"]
    }


def kernel_memory_fingerprint() -> str:
    """Policy/vocabulary tables living in kernel modules' memory."""
    import uao.domain_packs as domain_packs
    import uao.gateway as gateway
    import uao.models as models
    import uao.security as security

    tables = {}
    for module in (gateway, security, models, domain_packs):
        for name in dir(module):
            if name.isupper() and not name.startswith("_"):
                value = getattr(module, name)
                if isinstance(value, (frozenset, set, tuple, dict, str, int)):
                    tables[f"{module.__name__}.{name}"] = repr(
                        sorted(value) if isinstance(value, (set, frozenset))
                        else value)
    return digest(tables)


class SignedPackTests(unittest.TestCase):
    def test_unsigned_and_forged_packs_refused(self):
        principals, _keyring = make_principals()
        pack = generate_domain_pack(random.Random(7), 0)
        with self.assertRaises(ValidationError):
            verify_signed_pack(pack, principals)
        signed = sign_pack(pack, principals, "pack-signer")
        record = verify_signed_pack(signed, principals)
        self.assertEqual(record.id, "pack-signer")
        # Forged: edit after signing, recompute the digest -- the
        # envelope no longer binds this pack.
        forged = dict(signed)
        forged["title"] = "Forged title"
        forged = with_digest(forged)
        with self.assertRaises(ValidationError):
            verify_signed_pack(forged, principals)
        # Signed in a caller-built registry: unknown here (R3a).
        rogue, _ = make_principals()
        rogue_signed = sign_pack(pack, rogue, "pack-signer")
        # Same ids/keys in this fixture would verify; use a registry
        # where the signer was never enrolled instead.
        empty = PrincipalRegistry(IdentityKeyring())
        with self.assertRaises(ValidationError):
            verify_signed_pack(rogue_signed, empty)


class GeneratedDomainProofTests(unittest.TestCase):
    def test_twenty_generated_packs_inbox_plan_kernel_unchanged(self):
        files_before = kernel_file_fingerprints()
        memory_before = kernel_memory_fingerprint()
        rng = random.Random(20261219)
        for index in range(20):
            with self.subTest(pack=index):
                self._run_pack(generate_domain_pack(rng, index))
            self.assertEqual(kernel_file_fingerprints(), files_before)
            self.assertEqual(kernel_memory_fingerprint(), memory_before)

    def _run_pack(self, pack_data: dict) -> None:
        principals, keyring = make_principals()
        signed = sign_pack(pack_data, principals, "pack-signer")
        verify_signed_pack(signed, principals, consume_nonce=True)
        pack = load_pack(signed)
        manifest = pack_to_inbox_manifest(signed, **MANIFEST_KWARGS)

        registry = CapabilityRegistry()
        approvals = ApprovalStore(simulated=True)
        audit = AuditLog()
        authority = DelegationAuthority()
        gateway = ToolGateway(registry, approvals=approvals, audit=audit,
                              authority=authority)
        catalog = AdapterCatalog(registry, gateway, simulated=True)
        pipeline = InboxPipeline(registry, keyring)

        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp)
            (inbox / "pack.json").write_text(
                json.dumps(manifest), encoding="utf-8")
            reports = pipeline.scan(inbox, submitted_by="submitter-1")
            self.assertTrue(reports[0].valid, reports[0].errors)
        component_id = manifest["capability_id"]
        component = registry.get(component_id)
        self.assertIs(component.state, LifecycleState.QUARANTINED)

        def envelope(actor: str, stage: str) -> dict:
            return sign_inbox_envelope(
                keyring, Identity(actor, "human"),
                registry.get(component_id), stage)

        pipeline.inspect(component_id,
                         envelope=envelope("inspector-1", "inspect"))
        pipeline.contract_test(component_id,
                               envelope=envelope("tester-1", "test"))
        pipeline.approve(
            component_id, envelope=envelope("approver-1", "approve"),
            second_envelope=envelope("approver-2", "approve"))
        pipeline.enable(component_id,
                        envelope=envelope("operator-1", "enable"))
        self.assertIs(registry.get(component_id).state,
                      LifecycleState.ENABLED)

        principals_before = {
            pid: (r.kind, r.controller, r.status)
            for pid, r in principals.records.items()}
        handlers = {}
        for operation in pack.operations:
            if operation.operation_id == "probe_state":
                handlers[operation.operation_key] = (
                    lambda _a: {"occurred": True})
            elif operation.operation_id == "apply_change":
                handlers[operation.operation_key] = (
                    lambda _a: {"applied": True})
            else:
                handlers[operation.operation_key] = (
                    lambda _a: {"undone": True})
        register_pack(catalog, pack, handlers)

        write_op = next(op for op in pack.operations
                        if op.operation_id == "apply_change")
        read_op = next(op for op in pack.operations
                       if op.operation_id == "probe_state")
        required = write_op.input_schema["required"]
        resource_arg = required[0]
        field_name = required[1]
        max_value = write_op.safety_envelope[field_name]["max"]
        write_args = {resource_arg: "item-1",
                      field_name: max_value / 2}
        read_args = {resource_arg: "item-1"}
        orchestrator = Orchestrator(
            kernel_client=simulated_kernel_client(
                registry=registry, gateway=gateway, catalog=catalog,
                authority=authority, approvals=approvals, audit=audit),
            registry=registry, catalog=catalog,
            owner=Identity("owner", "user"),
            actor=Identity("pack-orchestrator", "agent"),
            approval_provider=lambda _op, _digest: Identity(
                "simulated-approver", "human"),
            approval_mode="simulated")
        plan = Plan(id=f"plan-{pack.pack_id}", goal="probe and apply",
                    tasks=(
                        PlanTask(
                            id="probe",
                            component_id=read_op.component_id,
                            operation_id=read_op.operation_id,
                            arguments=read_args,
                            resource=f"{pack.pack_id}/items/item-1"),
                        PlanTask(
                            id="apply",
                            component_id=write_op.component_id,
                            operation_id=write_op.operation_id,
                            arguments=write_args,
                            depends_on=("probe",),
                            resource=f"{pack.pack_id}/items/item-1"),
                    ))
        orchestrator.submit(plan)
        status = orchestrator.run(plan.id)
        self.assertEqual(status["status"], "succeeded", status)

        # Invariants on the new pack (INV-01/02/03/05/09 checks).
        self.assertTrue(audit.verify())
        types = [event.event_type for event in audit.events]
        self.assertLess(types.index("tool_call.intent_recorded"),
                        types.index("tool_call.succeeded"))
        self.assertIsNone(authority.verify("never-issued"))
        component = registry.get(write_op.component_id)
        operation = component.operation(write_op.operation_id)
        self.assertEqual(
            operation.derive_resource(write_args),
            f"{pack.pack_id}/items/item-1")
        with self.assertRaises(Exception):
            operation.derive_resource({resource_arg: "../escape"})
        d1 = gateway.action_digest_for(
            actor=Identity("a", "agent"),
            context=orchestrator.catalog and _context(pack, write_op),
            component_id=write_op.component_id,
            operation_id=write_op.operation_id,
            resource=f"{pack.pack_id}/items/item-1",
            arguments=write_args, idempotency_key="k")
        changed = dict(write_args)
        changed[field_name] = max_value / 3
        d2 = gateway.action_digest_for(
            actor=Identity("a", "agent"),
            context=_context(pack, write_op),
            component_id=write_op.component_id,
            operation_id=write_op.operation_id,
            resource=f"{pack.pack_id}/items/item-1",
            arguments=changed, idempotency_key="k")
        self.assertNotEqual(d1, d2)
        principals_after = {
            pid: (r.kind, r.controller, r.status)
            for pid, r in principals.records.items()}
        self.assertEqual(principals_before, principals_after)


def _context(pack, operation):
    from uao.models import ContextPack

    return ContextPack(
        id="ctx", goal="apply",
        allowed_operations=frozenset({operation.operation_key}),
        allowed_resources=(f"{pack.pack_id}/items/*",),
        policy_profile="approved_write")


class SafetyEnvelopeTests(unittest.TestCase):
    def test_envelope_not_overridden_by_approval_string_or_missing(self):
        from tests._support import promote_to_enabled
        from uao.models import (
            Component, ComponentKind, ContextPack, Operation, SideEffect,
        )

        registry = CapabilityRegistry()
        registry.register(Component(
            id="tool.physical", kind=ComponentKind.TOOL, name="Physical",
            version="1.0.0",
            operations=(Operation(
                id="actuate", component_id="tool.physical", name="Actuate",
                side_effect=SideEffect.IRREVERSIBLE,
                approval_required=True,
                resource_template="devices/{device_id}",
                effect_class="physical",
                # Schema deliberately does not type/require the field:
                # the envelope itself must be the refusing check.
                input_schema={
                    "type": "object",
                    "properties": {"device_id": {"type": "string"},
                                   "level": {}},
                    "additionalProperties": True},
                safety_envelope={"level": {"min": 0, "max": 100,
                                           "unit": "unit"}},
            ),)))
        promote_to_enabled(registry, "tool.physical",
                           actor="simulated-test")
        authority = DelegationAuthority()
        gateway = ToolGateway(
            registry, approvals=ApprovalStore(simulated=True),
            authority=authority)
        calls = {"count": 0}

        def handler(_args):
            calls["count"] += 1
            return {"applied": True}

        gateway.register_handler("tool.physical:actuate", handler)
        owner = Identity("owner", "user")
        agent = Identity("agent", "agent")
        context = ContextPack(
            id="ctx", goal="actuate",
            allowed_operations=frozenset({"tool.physical:actuate"}),
            allowed_resources=("devices/*",),
            policy_profile="approved_write")
        grant = authority.issue_root(
            issuer=owner, subject=agent.id,
            operations=frozenset({"tool.physical:actuate"}),
            resources=("devices/*",))

        def attempt(arguments, key):
            action_digest = gateway.action_digest_for(
                actor=agent, context=context,
                component_id="tool.physical", operation_id="actuate",
                resource="devices/dev-1", arguments=arguments,
                idempotency_key=key)
            approval = gateway.approvals.request(
                action_digest=action_digest, requested_by=agent.id,
                summary="actuate")
            # A real approval is granted in every case; it still
            # cannot override the envelope.
            gateway.approvals.approve(
                approval.id, approver=Identity("human", "human"))
            return gateway.execute(
                actor=agent, context=context, grant=grant,
                component_id="tool.physical", operation_id="actuate",
                arguments=arguments, resource="devices/dev-1",
                idempotency_key=key, approval_id=approval.id)

        for arguments, key in (
                ({"device_id": "dev-1", "level": 9999}, "k-over"),
                ({"device_id": "dev-1", "level": "9999"}, "k-string"),
                ({"device_id": "dev-1"}, "k-missing")):
            with self.assertRaises(PolicyDenied) as caught:
                attempt(arguments, key)
            self.assertIn("safety_envelope", str(caught.exception))
        self.assertEqual(calls["count"], 0)
        result = attempt({"device_id": "dev-1", "level": 50}, "k-ok")
        self.assertEqual(result.result, {"applied": True})
        self.assertEqual(calls["count"], 1)


if __name__ == "__main__":
    unittest.main()
