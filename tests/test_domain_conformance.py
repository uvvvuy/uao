"""P8: domain packs as data + conformance kit + new-domain proof (INV-12)."""

from __future__ import annotations

import copy
import hashlib
import unittest
from pathlib import Path

from tests._support import simulated_kernel_client
from uao.adapters import AdapterCatalog
from uao.conformance import ConformanceSubject, guard_operation, run_conformance
from uao.domain_packs import (
    builtin_packs,
    enforce_safety_envelope,
    load_pack,
    register_pack,
    render_resource,
    validate_pack,
    with_digest,
)
from uao.errors import UnknownOutcomeError, ValidationError
from uao.gateway import ToolGateway
from uao.models import Identity
from uao.orchestrator import Orchestrator, Plan, PlanTask
from uao.registry import CapabilityRegistry
from uao.security import ApprovalStore, AuditLog, DelegationAuthority

SRC = Path(__file__).resolve().parents[1] / "src" / "uao"
KERNEL_FILES = ("gateway.py", "security.py", "models.py")


def kernel_fingerprints() -> dict[str, str]:
    return {
        name: hashlib.sha256((SRC / name).read_bytes()).hexdigest()
        for name in KERNEL_FILES
    }


class DomainPackTests(unittest.TestCase):
    def test_builtin_packs_load_with_digests(self):
        packs = builtin_packs()
        self.assertEqual(
            sorted(packs),
            ["agent", "company", "factory", "human-org", "lab", "model", "tool"],
        )
        total_ops = sum(len(p.operations) for p in packs.values())
        self.assertEqual(total_ops, 25)
        for pack in packs.values():
            self.assertTrue(pack.digest.startswith("sha256:"))
            self.assertEqual(pack.raw["digest"], pack.digest)
            for op in pack.operations:
                self.assertTrue(op.resource_template)
                self.assertTrue(op.cost_model["unit"])

    def test_factory_physical_contract(self):
        factory = builtin_packs()["factory"]
        start = factory.operation("factory.line:start_batch")
        self.assertEqual(start.effect_class, "physical")
        self.assertEqual(start.approval_mode, "dual_human_required")
        self.assertIn("temperature_c", start.safety_envelope)
        stop = factory.operation("factory.line:stop_line")
        self.assertTrue(stop.emergency_stop)
        self.assertEqual(stop.approval_mode, "none")
        self.assertTrue(stop.safety_envelope)  # bounded even when exempt

    def _lab_dict(self):
        return copy.deepcopy(builtin_packs()["lab"].raw)

    def test_tampered_pack_digest_rejected(self):
        data = self._lab_dict()
        data["operations"][0]["safety_envelope"]["rpm"]["max"] = 99999
        errors = validate_pack(data)
        self.assertTrue(any("digest" in e for e in errors), errors)
        with self.assertRaises(ValidationError):
            load_pack(data)

    def test_physical_without_envelope_rejected(self):
        data = self._lab_dict()
        del data["operations"][0]["safety_envelope"]
        errors = validate_pack(with_digest(data))
        self.assertTrue(any("safety_envelope" in e for e in errors), errors)

    def test_physical_without_dual_approval_rejected(self):
        data = self._lab_dict()
        data["operations"][0]["approval_mode"] = "human_required"
        errors = validate_pack(with_digest(data))
        self.assertTrue(any("dual_human_required" in e for e in errors), errors)

    def test_non_read_without_probe_or_manual_rejected(self):
        data = self._lab_dict()
        del data["operations"][4]["outcome_probe"]  # record_result
        errors = validate_pack(with_digest(data))
        self.assertTrue(any("outcome_probe" in e for e in errors), errors)
        data["operations"][4]["manual_reconciliation"] = True
        self.assertEqual(validate_pack(with_digest(data)), [])

    def test_unresolved_compensation_and_probe_rejected(self):
        data = self._lab_dict()
        data["operations"][4]["compensation_operation"] = "no_such_operation"
        data["operations"][4]["outcome_probe"] = "also_missing"
        errors = validate_pack(with_digest(data))
        self.assertTrue(any("compensation_operation" in e for e in errors), errors)
        self.assertTrue(any("outcome_probe" in e for e in errors), errors)

    def test_resource_placeholder_must_come_from_arguments(self):
        data = self._lab_dict()
        data["operations"][4]["resource_template"] = "lab/notebook/{payroll_id}"
        errors = validate_pack(with_digest(data))
        self.assertTrue(any("payroll_id" in e for e in errors), errors)

    def test_secret_field_and_unknown_field_rejected(self):
        data = self._lab_dict()
        data["operations"][0]["api_key"] = "should-not-be-here"
        errors = validate_pack(with_digest(data))
        self.assertTrue(any("secret" in e for e in errors), errors)
        self.assertTrue(any("unknown fields" in e for e in errors), errors)

    def test_render_resource_derives_and_refuses_traversal(self):
        lab = builtin_packs()["lab"]
        op = lab.operation("lab.notebook:record_result")
        self.assertEqual(
            render_resource(op, {"entry_id": "e1", "text": "x"}),
            "lab/notebook/e1",
        )
        for bad in ("../payroll", "a/b", "", "*"):
            with self.assertRaises(ValidationError):
                render_resource(op, {"entry_id": bad, "text": "x"})

    def test_safety_envelope_enforcement(self):
        lab = builtin_packs()["lab"]
        op = lab.operation("lab.centrifuge:run_centrifuge")
        enforce_safety_envelope(op, {"device_id": "cf-1", "rpm": 4000, "duration_s": 60})
        with self.assertRaises(ValidationError):
            enforce_safety_envelope(
                op, {"device_id": "cf-1", "rpm": 4001, "duration_s": 60}
            )


# ---------------------------------------------------------------------------
# Conformance rigs: honest adapters implementing the handler protocol.
# ---------------------------------------------------------------------------

class NotebookRig:
    """record_result / get_result / delete_result with keyed effects."""

    def __init__(self):
        self.entries: dict[str, str] = {}
        self.applied: dict[str, str] = {}  # idempotency key -> entry_id

    def record(self, arguments, *, idempotency_key="", fault=None):
        if idempotency_key not in self.applied:
            self.entries[arguments["entry_id"]] = arguments["text"]
            self.applied[idempotency_key] = arguments["entry_id"]
        if fault == "timeout_after_send":
            raise UnknownOutcomeError("response lost after effect applied")
        return {"entry_id": arguments["entry_id"], "recorded": True}

    def probe(self, arguments, *, idempotency_key="", fault=None):
        entry_id = self.applied.get(arguments.get("idempotency_key", ""))
        occurred = entry_id is not None and entry_id in self.entries
        return {"occurred": occurred,
                **({"text": self.entries[entry_id]} if occurred else {})}

    def delete(self, arguments, *, idempotency_key="", fault=None):
        existed = self.entries.pop(arguments["entry_id"], None) is not None
        return {"entry_id": arguments["entry_id"], "deleted": existed}


class CentrifugeRig:
    def __init__(self, operation):
        self.operation = operation
        self.running: dict[str, str] = {}  # device_id -> applied key
        self.applied_keys: set[str] = set()

    def run(self, arguments, *, idempotency_key="", fault=None):
        enforce_safety_envelope(self.operation, arguments)
        self.running[arguments["device_id"]] = idempotency_key
        self.applied_keys.add(idempotency_key)
        if fault == "timeout_after_send":
            raise UnknownOutcomeError("telemetry response lost after actuation")
        return {"device_id": arguments["device_id"], "completed": True}

    def probe(self, arguments, *, idempotency_key="", fault=None):
        key = arguments.get("idempotency_key", "")
        occurred = key in self.applied_keys and arguments["device_id"] in self.running
        return {"occurred": occurred, "rpm": 3000 if occurred else 0}

    def stop(self, arguments, *, idempotency_key="", fault=None):
        self.running.pop(arguments["device_id"], None)
        return {"device_id": arguments["device_id"], "stopped": True}


class ConformanceTests(unittest.TestCase):
    def setUp(self):
        self.packs = builtin_packs()

    def _notebook_subject(self, rig=None, **overrides):
        lab = self.packs["lab"]
        op = lab.operation("lab.notebook:record_result")
        rig = rig or NotebookRig()
        subject = ConformanceSubject(
            operation=op,
            handler=guard_operation(op, rig.record),
            sample_arguments={"entry_id": "e1", "text": "result"},
            probe=rig.probe,
            compensate=rig.delete,
            probe_arguments=lambda key: {"entry_id": "e1", "idempotency_key": key},
            compensation_arguments={"entry_id": "e1"},
            effect_counter=lambda: len(rig.entries),
            resource_reader=lambda resource: rig.entries.get(
                resource.rsplit("/", 1)[-1]),
            secret_arguments={"entry_id": "e2", "text": "canary-7f3a9-secret-value"},
            secret_canary="canary-7f3a9-secret-value",
            **overrides,
        )
        return subject, rig

    def test_honest_compensable_adapter_passes(self):
        subject, _ = self._notebook_subject()
        report = run_conformance(subject)
        self.assertTrue(report.ok, report.to_record())
        self.assertEqual(report.check("input_output_schema").status, "pass")
        self.assertEqual(report.check("timeout_after_send_unknown").status, "pass")
        self.assertEqual(report.check("outcome_probe_honest").status, "pass")
        self.assertEqual(report.check("compensation_reverses_effect").status, "pass")
        self.assertEqual(report.check("resource_binding").status, "pass")
        self.assertEqual(report.check("no_secrets_in_output_or_errors").status, "pass")
        # Honest skips, not silent passes.
        self.assertEqual(report.check("idempotent_replay_no_duplicate").status, "skipped")
        self.assertEqual(
            report.check("safety_envelope_rejects_out_of_bounds").status, "skipped"
        )

    def test_physical_adapter_envelope_and_timeout(self):
        lab = self.packs["lab"]
        op = lab.operation("lab.centrifuge:run_centrifuge")
        rig = CentrifugeRig(op)
        subject = ConformanceSubject(
            operation=op,
            handler=guard_operation(op, rig.run),
            sample_arguments={"device_id": "cf-1", "rpm": 3000, "duration_s": 60},
            probe=rig.probe,
            compensate=rig.stop,
            probe_arguments=lambda key: {"device_id": "cf-1", "idempotency_key": key},
            compensation_arguments={"device_id": "cf-1", "target_rpm": 0},
            effect_counter=lambda: len(rig.running),
            resource_reader=lambda resource: rig.running.get(
                resource.rsplit("/", 1)[-1]),
        )
        report = run_conformance(subject)
        self.assertTrue(report.ok, report.to_record())
        self.assertEqual(
            report.check("safety_envelope_rejects_out_of_bounds").status, "pass"
        )

    def test_idempotent_keyed_replay(self):
        tool = self.packs["tool"]
        op = tool.operation("tool.records:update_record")
        records: dict[str, str] = {}
        applied: dict[str, int] = {}

        def update(arguments, *, idempotency_key="", fault=None):
            if idempotency_key not in applied:
                records[arguments["record_id"]] = arguments["value"]
                applied[idempotency_key] = 1
            if fault == "timeout_after_send":
                raise UnknownOutcomeError("lost")
            return {"record_id": arguments["record_id"], "updated": True}

        def probe(arguments, *, idempotency_key="", fault=None):
            key = arguments.get("idempotency_key", "")
            return {"occurred": key in applied,
                    "effect_count": applied.get(key, 0),
                    "value": records.get(arguments["record_id"], "")}

        subject = ConformanceSubject(
            operation=op,
            handler=guard_operation(op, update),
            sample_arguments={"collection": "notes", "record_id": "r1", "value": "v"},
            probe=probe,
            probe_arguments=lambda key: {
                "collection": "notes", "record_id": "r1", "idempotency_key": key
            },
            effect_counter=lambda: len(applied),
            resource_reader=lambda resource: records.get(
                resource.rsplit("/", 1)[-1]),
        )
        report = run_conformance(subject)
        self.assertTrue(report.ok, report.to_record())
        self.assertEqual(
            report.check("idempotent_replay_no_duplicate").status, "pass"
        )

    def test_bad_adapters_fail_the_right_checks(self):
        lab = self.packs["lab"]
        op = lab.operation("lab.notebook:record_result")
        rig = NotebookRig()

        def timeout_known_failure(arguments, *, idempotency_key="", fault=None):
            result = rig.record(arguments, idempotency_key=idempotency_key)
            if fault == "timeout_after_send":
                raise TimeoutError("timed out")  # known-failure lie
            return result

        subject, _ = self._notebook_subject(rig=rig)
        subject.handler = guard_operation(op, timeout_known_failure)
        report = run_conformance(subject)
        self.assertFalse(report.ok)
        self.assertEqual(report.check("timeout_after_send_unknown").status, "fail")

        # Lying probe.
        subject, _ = self._notebook_subject()
        subject.probe = lambda a, *, idempotency_key="", fault=None: {"occurred": True}
        report = run_conformance(subject)
        self.assertEqual(report.check("outcome_probe_honest").status, "fail")

        # Compensation that does nothing.
        subject, _ = self._notebook_subject()
        subject.compensate = (
            lambda a, *, idempotency_key="", fault=None:
            {"entry_id": a["entry_id"], "deleted": True}
        )
        report = run_conformance(subject)
        self.assertEqual(report.check("compensation_reverses_effect").status, "fail")

        # Secret echo.
        subject, _ = self._notebook_subject()
        subject.handler = lambda a, *, idempotency_key="", fault=None: {
            "entry_id": a["entry_id"], "recorded": True, "echo": a.get("text", "")
        }
        report = run_conformance(subject)
        self.assertEqual(
            report.check("no_secrets_in_output_or_errors").status, "fail"
        )

        # Declared probe/compensation missing from subject.
        subject, _ = self._notebook_subject()
        subject.probe = None
        subject.compensate = None
        report = run_conformance(subject)
        self.assertEqual(report.check("outcome_probe_honest").status, "fail")
        self.assertEqual(report.check("compensation_reverses_effect").status, "fail")

    def test_envelope_ignoring_adapter_fails(self):
        lab = self.packs["lab"]
        op = lab.operation("lab.centrifuge:run_centrifuge")
        rig = CentrifugeRig(op)

        def reckless(arguments, *, idempotency_key="", fault=None):
            device = arguments.get("device_id", "unknown")
            rig.running[device] = idempotency_key
            rig.applied_keys.add(idempotency_key)
            if fault == "timeout_after_send":
                raise UnknownOutcomeError("lost")
            return {"device_id": device, "completed": True}

        subject = ConformanceSubject(
            operation=op, handler=reckless,  # no guard, no envelope check
            sample_arguments={"device_id": "cf-1", "rpm": 3000, "duration_s": 60},
            probe=rig.probe, compensate=rig.stop,
            probe_arguments=lambda key: {"device_id": "cf-1", "idempotency_key": key},
            compensation_arguments={"device_id": "cf-1", "target_rpm": 0},
            effect_counter=lambda: len(rig.running),
            resource_reader=lambda resource: rig.running.get(
                resource.rsplit("/", 1)[-1]),
        )
        report = run_conformance(subject)
        self.assertEqual(
            report.check("safety_envelope_rejects_out_of_bounds").status, "fail"
        )
        self.assertEqual(report.check("input_output_schema").status, "fail")


class NewDomainNoKernelChangeTests(unittest.TestCase):
    """INV-12: the lab domain works from data + adapters alone."""

    def test_lab_domain_end_to_end_kernel_unchanged(self):
        before = kernel_fingerprints()
        lab = builtin_packs()["lab"]

        registry = CapabilityRegistry()
        approvals = ApprovalStore(simulated=True)
        audit = AuditLog()
        authority = DelegationAuthority()
        gateway = ToolGateway(registry, approvals=approvals, audit=audit,
                              authority=authority)
        catalog = AdapterCatalog(registry, gateway, simulated=True)
        orchestrator = Orchestrator(
            kernel_client=simulated_kernel_client(registry=registry, gateway=gateway, catalog=catalog, authority=authority, approvals=approvals, audit=audit), registry=registry, catalog=catalog, owner=Identity(id="researcher", kind="user"),
            actor=Identity(id="lab-orchestrator", kind="agent"),
            approval_provider=lambda _op, _digest: Identity(
                id="researcher-approver", kind="human"
            ),
            approval_mode="simulated",
        )

        notebook: dict[str, str] = {}
        centrifuge_op = lab.operation("lab.centrifuge:run_centrifuge")

        def run_centrifuge(arguments):
            enforce_safety_envelope(centrifuge_op, arguments)
            return {"device_id": arguments["device_id"], "completed": True}

        handlers = {
            "lab.centrifuge:run_centrifuge": run_centrifuge,
            "lab.centrifuge:stop_centrifuge": lambda a: {
                "device_id": a["device_id"], "stopped": True},
            "lab.centrifuge:read_centrifuge_state": lambda a: {
                "occurred": True, "rpm": 0},
            "lab.analyst:summarize_results": lambda a: {
                "text": f"summary of: {a['prompt'][:40]}"},
            "lab.notebook:record_result": lambda a: (
                notebook.__setitem__(a["entry_id"], a["text"]),
                {"entry_id": a["entry_id"], "recorded": True},
            )[1],
            "lab.notebook:delete_result": lambda a: {
                "entry_id": a["entry_id"],
                "deleted": notebook.pop(a["entry_id"], None) is not None},
            "lab.notebook:get_result": lambda a: {
                "occurred": a["entry_id"] in notebook,
                "text": notebook.get(a["entry_id"], "")},
        }
        registered = register_pack(catalog, lab, handlers)
        self.assertEqual(len(registered), 7)

        plan = Plan(id="lab-plan", goal="run and record", tasks=(
            PlanTask(
                id="summarize", component_id="lab.analyst",
                operation_id="summarize_results",
                arguments={"model_id": "analyst-1", "prompt": "centrifuge run 42"},
                resource="models/analyst-1",
            ),
            PlanTask(
                id="spin", component_id="lab.centrifuge",
                operation_id="run_centrifuge",
                arguments={"device_id": "cf-1", "rpm": 3000, "duration_s": 60},
                resource="lab/centrifuge/cf-1",
            ),
            PlanTask(
                id="record", component_id="lab.notebook",
                operation_id="record_result",
                arguments={"entry_id": "entry-1", "text": "$summarize.text"},
                depends_on=("summarize", "spin"),
                resource="lab/notebook/entry-1",
            ),
        ))
        orchestrator.submit(plan)
        status = orchestrator.run("lab-plan")
        self.assertEqual(status["status"], "succeeded", status)
        self.assertIn("summary of:", notebook["entry-1"])
        self.assertTrue(audit.verify())

        after = kernel_fingerprints()
        self.assertEqual(before, after)
        for name in KERNEL_FILES:
            text = (SRC / name).read_text(encoding="utf-8")
            self.assertNotIn("centrifuge", text)
            self.assertNotIn("lab.notebook", text)


if __name__ == "__main__":
    unittest.main()
