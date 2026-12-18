from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from uao.cli import main as cli_main
from uao.errors import LifecycleError, ValidationError
from uao.inbox import InboxPipeline, load_manifest, validate_manifest
from uao.models import LifecycleState
from uao.registry import CapabilityRegistry
from uao.schema_validation import (
    check_schema_document,
    load_contract_schemas,
    schema_errors,
    validate_against_schema,
    validate_contract,
)
from uao.storage import SQLiteStore

ROOT = Path(__file__).resolve().parents[1]


def valid_manifest() -> dict:
    return load_manifest(ROOT / "capabilities" / "inbox" / "example-text-normalizer.yaml")


class JsonSchemaValidatorTests(unittest.TestCase):
    def test_all_thirteen_contracts_load_and_meta_check(self):
        schemas = load_contract_schemas()
        self.assertEqual(len(schemas), 13)
        for name, schema in schemas.items():
            with self.subTest(contract=name):
                self.assertEqual(check_schema_document(schema), [])

    def test_valid_examples_for_every_contract(self):
        schemas = load_contract_schemas()
        examples = json.loads(
            (ROOT / "examples" / "contracts" / "valid.json").read_text(encoding="utf-8")
        )
        self.assertEqual(set(examples), set(schemas))
        for name, instance in examples.items():
            with self.subTest(contract=name):
                self.assertEqual(schema_errors(instance, schemas[name]), [])
                self.assertEqual(validate_contract(name, instance), [])

    def test_invalid_examples_are_rejected_with_field_paths(self):
        schemas = load_contract_schemas()
        cases = json.loads(
            (ROOT / "examples" / "contracts" / "invalid.json").read_text(encoding="utf-8")
        )
        self.assertGreaterEqual(len(cases), 13)
        for case in cases:
            with self.subTest(contract=case["contract"], why=case["why"]):
                errors = schema_errors(case["instance"], schemas[case["contract"]])
                if case["contract"] == "capability-manifest":
                    errors = validate_manifest(case["instance"])
                self.assertTrue(errors, case["why"])
                self.assertTrue(all(error.startswith("$") for error in errors))

    def test_validator_keywords(self):
        schema = {
            "$defs": {"positive": {"type": "integer", "exclusiveMinimum": 0}},
            "type": "object",
            "additionalProperties": False,
            "required": ["count", "mode", "when", "site"],
            "properties": {
                "count": {"$ref": "#/$defs/positive"},
                "mode": {"enum": ["read", "write"]},
                "when": {"type": "string", "format": "date-time"},
                "site": {"type": "string", "format": "uri", "pattern": "^https://"},
                "tags": {
                    "type": "array",
                    "uniqueItems": True,
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 2},
                },
            },
            "allOf": [
                {
                    "if": {"properties": {"mode": {"const": "write"}}, "required": ["mode"]},
                    "then": {"required": ["tags"]},
                }
            ],
        }
        good = {
            "count": 2,
            "mode": "write",
            "when": "2026-12-18T20:00:00Z",
            "site": "https://example.com/tool",
            "tags": ["safe"],
        }
        self.assertEqual(validate_against_schema(good, schema), [])
        bad = dict(good, count=0, when="tomorrow", site="http://x", extra=True)
        paths = {issue.path for issue in validate_against_schema(bad, schema)}
        self.assertTrue({"$.count", "$.when", "$.site", "$.extra"}.issubset(paths))

    def test_unknown_keyword_and_external_ref_fail_closed(self):
        self.assertTrue(schema_errors({}, {"type": "object", "madeUpKeyword": True}))
        self.assertTrue(schema_errors({}, {"$ref": "https://example.com/schema.json"}))
        self.assertTrue(check_schema_document({"type": "object", "madeUpKeyword": True}))


class SemanticManifestTests(unittest.TestCase):
    def assert_rejected(self, mutate, fragment: str):
        manifest = valid_manifest()
        mutate(manifest)
        errors = validate_manifest(manifest)
        self.assertTrue(any(fragment in error for error in errors), errors)

    def test_project_examples_are_valid(self):
        for path in (
            ROOT / "capabilities" / "inbox" / "example-text-normalizer.yaml",
            ROOT / "examples" / "agent-manifest.json",
            ROOT / "docs" / "contracts" / "capability-manifest.example.yaml",
        ):
            with self.subTest(path=str(path)):
                self.assertEqual(validate_manifest(load_manifest(path)), [])

    def test_self_declared_approval_rejected(self):
        self.assert_rejected(
            lambda m: m["lifecycle"].update(
                status="approved",
                approved_at="2026-12-18T20:00:00Z",
                review_due_at="2027-12-18T20:00:00Z",
            ),
            "self-declared",
        )

    def test_dangerous_runtime_rejected(self):
        def mutate(manifest):
            manifest["runtime"]["isolation"] = "none"
            manifest["runtime"]["network"]["egress"] = "unrestricted"
            manifest["runtime"]["filesystem"]["write_paths"] = ["/"]

        manifest = valid_manifest()
        mutate(manifest)
        errors = validate_manifest(manifest)
        self.assertTrue(any("unisolated" in error for error in errors), errors)
        self.assertTrue(any("unrestricted egress" in error for error in errors), errors)
        self.assertTrue(any("sensitive or root path" in error for error in errors), errors)

    def test_wildcard_admin_and_credentials_rejected(self):
        def mutate(manifest):
            operation = manifest["operations"][0]
            operation["permissions"]["scopes"] = ["admin"]
            operation["permissions"]["resources"] = [
                {"type": "file", "access": "admin", "selector_pattern": "*"}
            ]
            operation["permissions"]["data_classes"] = ["credentials"]

        manifest = valid_manifest()
        mutate(manifest)
        errors = validate_manifest(manifest)
        self.assertTrue(any("wildcard/admin scope" in error for error in errors), errors)
        self.assertTrue(any("wildcard resource" in error for error in errors), errors)
        self.assertTrue(any("admin resource" in error for error in errors), errors)

    def test_raw_secret_and_env_secret_delivery_rejected(self):
        self.assert_rejected(lambda m: m.update(api_key="raw-value"), "raw secret")
        self.assert_rejected(
            lambda m: m["connection"]["entrypoint"].update(
                env_secret_refs={"TOKEN": "secret://example/token"}
            ),
            "environment secret delivery",
        )

    def test_ssrf_endpoint_rejected(self):
        def mutate(manifest):
            manifest["connection"] = {
                "transport": "https",
                "endpoint": "https://169.254.169.254/latest/meta-data",
                "auth": {"type": "none", "secret_refs": []},
            }

        self.assert_rejected(mutate, "SSRF")

    def test_dangerous_side_effect_needs_dual_approval_and_known_idempotency(self):
        def mutate(manifest):
            operation = manifest["operations"][0]
            operation.update(
                side_effect="destructive",
                approval="human_required",
                idempotency="unknown",
                reversibility="irreversible",
            )

        manifest = valid_manifest()
        mutate(manifest)
        errors = validate_manifest(manifest)
        self.assertTrue(any("dual-human" in error for error in errors), errors)
        self.assertTrue(any("unknown idempotency" in error for error in errors), errors)

    def test_high_risk_requires_signature_and_sbom(self):
        self.assert_rejected(lambda m: m.update(risk_class="critical"), "signed artifact")

    def test_shell_entrypoint_rejected(self):
        self.assert_rejected(
            lambda m: m["connection"]["entrypoint"].update(command=["/bin/sh", "-c", "run"]),
            "shell entrypoints",
        )


class InboxPipelineTests(unittest.TestCase):
    def _write_manifest(self, inbox: Path, manifest: dict | None = None) -> None:
        (inbox / "tool.json").write_text(
            json.dumps(manifest or valid_manifest()), encoding="utf-8"
        )

    def test_full_pipeline_no_skipping_and_no_self_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp)
            self._write_manifest(inbox)
            registry = CapabilityRegistry()
            pipeline = InboxPipeline(registry)
            reports = pipeline.scan(inbox, submitted_by="submitter-1")
            self.assertTrue(reports[0].valid)
            component_id = "org.example.text-normalizer"

            with self.assertRaises(LifecycleError):
                pipeline.approve(component_id, approver="approver-1")
            with self.assertRaises(LifecycleError):
                pipeline.enable(component_id, actor="operator-1")

            pipeline.inspect(component_id, actor="inspector-1")
            with self.assertRaises(LifecycleError):
                pipeline.approve(component_id, approver="approver-1")
            pipeline.contract_test(component_id, actor="tester-1")
            with self.assertRaises(ValidationError):
                pipeline.approve(component_id, approver="submitter-1")
            approved = pipeline.approve(component_id, approver="approver-1")
            self.assertIs(approved.state, LifecycleState.APPROVED)
            with self.assertRaises(ValidationError):
                pipeline.enable(component_id, actor="submitter-1")
            enabled = pipeline.enable(component_id, actor="operator-1")
            self.assertIs(enabled.state, LifecycleState.ENABLED)
            states = [event["to"] for event in enabled.lifecycle_events]
            self.assertEqual(
                states, ["QUARANTINED", "INSPECTED", "TESTED", "APPROVED", "ENABLED"]
            )

    def test_pipeline_persists_across_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp) / "inbox"
            inbox.mkdir()
            self._write_manifest(inbox)
            state = Path(tmp) / "state.db"
            component_id = "org.example.text-normalizer"

            with SQLiteStore(state) as store:
                pipeline = InboxPipeline(CapabilityRegistry(store))
                pipeline.scan(inbox, submitted_by="submitter-1")
                pipeline.inspect(component_id, actor="inspector-1")

            with SQLiteStore(state) as store:
                pipeline = InboxPipeline(CapabilityRegistry(store))
                status = pipeline.status(component_id)["components"][0]
                self.assertEqual(status["state"], "INSPECTED")
                self.assertEqual(status["submitted_by"], "submitter-1")
                self.assertEqual(len(status["lifecycle_events"]), 2)
                pipeline.contract_test(component_id, actor="tester-1")
                pipeline.approve(component_id, approver="approver-1")

            with SQLiteStore(state, read_only=True) as store:
                pipeline = InboxPipeline(CapabilityRegistry(store))
                status = pipeline.status(component_id)["components"][0]
                self.assertEqual(status["state"], "APPROVED")
                self.assertEqual(status["allowed_next_states"], ["ENABLED", "REVOKED"])
                self.assertIn("التفعيل", status["next_step_ar"])

    def test_changed_manifest_same_version_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp)
            self._write_manifest(inbox)
            registry = CapabilityRegistry()
            pipeline = InboxPipeline(registry)
            self.assertTrue(pipeline.scan(inbox, submitted_by="submitter-1")[0].valid)
            changed = valid_manifest()
            changed["description"] = "A different description for the same version."
            self._write_manifest(inbox, changed)
            report = pipeline.scan(inbox, submitted_by="submitter-1")[0]
            self.assertFalse(report.valid)
            self.assertIn("different manifest digest", report.errors[0])

    def test_invalid_manifest_never_registers(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp)
            manifest = valid_manifest()
            manifest["runtime"]["isolation"] = "none"
            self._write_manifest(inbox, manifest)
            registry = CapabilityRegistry()
            report = InboxPipeline(registry).scan(inbox, submitted_by="submitter-1")[0]
            self.assertFalse(report.valid)
            self.assertEqual(registry.counts()["components"], 0)

    def test_cli_pipeline_and_arabic_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp) / "inbox"
            inbox.mkdir()
            self._write_manifest(inbox)
            state = str(Path(tmp) / "state.db")
            component_id = "org.example.text-normalizer"

            def run(*argv: str) -> tuple[int, dict]:
                buffer = io.StringIO()
                with redirect_stdout(buffer):
                    code = cli_main(list(argv))
                return code, json.loads(buffer.getvalue())

            code, payload = run(
                "inbox", "scan", "--state", state, "--inbox", str(inbox),
                "--submitted-by", "submitter-1",
            )
            self.assertEqual(code, 0, payload)
            self.assertIn("الحجر", payload["message_ar"])
            for action, actor in (
                ("inspect", "inspector-1"),
                ("test", "tester-1"),
                ("approve", "approver-1"),
                ("enable", "operator-1"),
            ):
                code, payload = run(
                    "inbox", action, "--state", state, "--id", component_id,
                    "--actor", actor,
                )
                self.assertEqual(code, 0, payload)
            code, payload = run("inbox", "status", "--state", state, "--id", component_id)
            self.assertEqual(code, 0, payload)
            self.assertEqual(payload["components"][0]["state"], "ENABLED")
            self.assertEqual(payload["components"][0]["state_ar"], "مفعّلة")

    def test_cli_validate_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "approval.json"
            examples = json.loads(
                (ROOT / "examples" / "contracts" / "valid.json").read_text(encoding="utf-8")
            )
            path.write_text(json.dumps(examples["approval"]), encoding="utf-8")
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = cli_main(["validate-contract", "approval", str(path)])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(buffer.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
