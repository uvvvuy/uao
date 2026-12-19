"""P7: inbox signed actors + separation of duties, and SBOM from reality.

The audit script that approved a component with five invented names
from one operator must now fail at ``inspect``: every gate transition
requires a signed envelope from a registered key, the approver is a
human different from submitter and inspector, and high-risk approval
needs two distinct signed human approvers.  The full envelope is
stored in the lifecycle record.

SBOM: discovery extracts components from pyproject.toml (including
build-system and dependency-groups), requirements*.txt, package.json,
and go.mod instead of returning an empty list on a real project.
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
import warnings
from pathlib import Path

from uao.discovery import discover_project
from uao.errors import LifecycleError, ValidationError
from uao.inbox import InboxPipeline, load_manifest, load_sod_policy, sign_inbox_envelope
from uao.models import Identity, LifecycleState
from uao.registry import CapabilityRegistry
from uao.storage import SQLiteStore
from uao.vault import IdentityKeyring

ROOT = Path(__file__).resolve().parents[1]
COMPONENT_ID = "org.example.text-normalizer"

# id -> kind.  Keys are imported from fixed fixture bytes so a keyring
# can be rebuilt across store reopens, like loading key files.
ACTORS = {
    "submitter-1": "human",
    "inspector-1": "human",
    "tester-1": "human",
    "approver-1": "human",
    "approver-2": "human",
    "operator-1": "human",
    "agent-1": "agent",
}


def make_keyring(store=None) -> IdentityKeyring:
    keyring = IdentityKeyring(store)
    for identity_id, kind in ACTORS.items():
        keyring.import_key(
            Identity(identity_id, kind),
            f"{identity_id}-fixture-signing-key-0123456789abcdef".encode(),
        )
    return keyring


def valid_manifest() -> dict:
    return load_manifest(
        ROOT / "capabilities" / "inbox" / "example-text-normalizer.yaml"
    )


def high_risk_manifest() -> dict:
    manifest = valid_manifest()
    manifest["risk_class"] = "high"
    manifest["provenance"].update(
        signed=True,
        signature_ref="sig://example/1",
        attestation_uri="https://example.invalid/attest/1",
        verified_at="2026-01-01T00:00:00Z",
        sbom_available=True,
        sbom_uri="https://example.invalid/sbom/1",
        builder="independent-builder",
    )
    return manifest


class InboxSodTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.inbox = self.base / "inbox"
        self.inbox.mkdir()
        self.keyring = make_keyring()
        self.registry = CapabilityRegistry()
        self.pipeline = InboxPipeline(self.registry, self.keyring)

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, manifest=None, submitted_by="submitter-1"):
        (self.inbox / "tool.json").write_text(
            json.dumps(manifest or valid_manifest()), encoding="utf-8"
        )
        reports = self.pipeline.scan(self.inbox, submitted_by=submitted_by)
        self.assertTrue(reports[0].valid, reports[0].errors)
        return self.registry.get(COMPONENT_ID)

    def envelope(self, actor_id, stage, component=None):
        component = component or self.registry.get(COMPONENT_ID)
        return sign_inbox_envelope(
            self.keyring,
            Identity(actor_id, ACTORS[actor_id]),
            component,
            stage,
        )

    def to_tested(self, manifest=None):
        component = self.scan(manifest)
        self.pipeline.inspect(
            COMPONENT_ID, envelope=self.envelope("inspector-1", "inspect")
        )
        self.pipeline.contract_test(
            COMPONENT_ID, envelope=self.envelope("tester-1", "test")
        )
        return component


class FiveNamesScriptTests(InboxSodTestBase):
    def test_five_invented_names_fail_at_inspect(self):
        self.scan()
        # The audit script: one operator, five free-text names.
        with self.assertRaises(ValidationError) as caught:
            self.pipeline.inspect(COMPONENT_ID, actor="inspector-1")
        self.assertIn("signed envelope", str(caught.exception))
        # A self-asserted Identity object is no better.
        with self.assertRaises(ValidationError):
            self.pipeline.inspect(
                COMPONENT_ID, actor=Identity("inspector-1", "human")
            )
        # No keyring configured: gates fail closed even with an envelope.
        bare = InboxPipeline(self.registry)
        with self.assertRaises(ValidationError):
            bare.inspect(
                COMPONENT_ID,
                envelope=self.envelope("inspector-1", "inspect"),
            )
        component = self.registry.get(COMPONENT_ID)
        self.assertIs(component.state, LifecycleState.QUARANTINED)

    def test_full_signed_pipeline_and_envelope_recorded(self):
        component = self.to_tested()
        approved = self.pipeline.approve(
            COMPONENT_ID, envelope=self.envelope("approver-1", "approve")
        )
        self.assertIs(approved.state, LifecycleState.APPROVED)
        enabled = self.pipeline.enable(
            COMPONENT_ID, envelope=self.envelope("operator-1", "enable")
        )
        self.assertIs(enabled.state, LifecycleState.ENABLED)
        states = [e["to"] for e in enabled.lifecycle_events]
        self.assertEqual(
            states,
            ["QUARANTINED", "INSPECTED", "TESTED", "APPROVED", "ENABLED"],
        )
        # Every gate event stores the full signed envelope, bound to
        # component/version/digest/stage, re-verifiable afterwards.
        for event in enabled.lifecycle_events[1:]:
            envelope = json.loads(event["envelope_json"])
            self.assertEqual(envelope["payload"]["component_id"], COMPONENT_ID)
            self.assertEqual(
                envelope["payload"]["manifest_digest"],
                component.manifest_digest,
            )
            self.assertEqual(envelope["payload"]["stage"], event["stage"])
            payload = self.keyring.verify(
                envelope,
                purpose=f"inbox_{event['stage']}",
                consume_nonce=False,
            )
            self.assertEqual(payload["version"], component.version)

    def test_envelope_replay_and_wrong_binding_rejected(self):
        self.scan()
        envelope = self.envelope("inspector-1", "inspect")
        self.pipeline.inspect(COMPONENT_ID, envelope=envelope)
        # Replay of the same envelope (nonce consumed) is refused...
        self.pipeline.contract_test(
            COMPONENT_ID, envelope=self.envelope("tester-1", "test")
        )
        with self.assertRaises(ValidationError):
            self.pipeline.approve(COMPONENT_ID, envelope=envelope)
        # ...and an envelope signed for another stage/digest binds not.
        component = self.registry.get(COMPONENT_ID)
        forged = sign_inbox_envelope(
            self.keyring, Identity("approver-1", "human"), component,
            "approve",
        )
        forged["payload"]["manifest_digest"] = "sha256:" + "0" * 64
        with self.assertRaises(ValidationError):
            self.pipeline.approve(COMPONENT_ID, envelope=forged)


class SeparationOfDutiesTests(InboxSodTestBase):
    def test_inspect_and_test_must_differ_from_submitter(self):
        self.scan()
        with self.assertRaises(ValidationError) as caught:
            self.pipeline.inspect(
                COMPONENT_ID,
                envelope=self.envelope("submitter-1", "inspect"),
            )
        self.assertIn("submitter", str(caught.exception))
        self.pipeline.inspect(
            COMPONENT_ID, envelope=self.envelope("inspector-1", "inspect")
        )
        with self.assertRaises(ValidationError):
            self.pipeline.contract_test(
                COMPONENT_ID,
                envelope=self.envelope("submitter-1", "test"),
            )

    def test_approver_human_differs_from_submitter_and_inspector(self):
        self.to_tested()
        with self.assertRaises(ValidationError) as caught:
            self.pipeline.approve(
                COMPONENT_ID,
                envelope=self.envelope("inspector-1", "approve"),
            )
        self.assertIn("inspector", str(caught.exception))
        with self.assertRaises(ValidationError):
            self.pipeline.approve(
                COMPONENT_ID,
                envelope=self.envelope("submitter-1", "approve"),
            )
        # An agent key cannot approve: kind comes from the registry,
        # not from anything the caller asserts.
        with self.assertRaises(ValidationError):
            self.pipeline.approve(
                COMPONENT_ID, envelope=self.envelope("agent-1", "approve")
            )
        approved = self.pipeline.approve(
            COMPONENT_ID, envelope=self.envelope("approver-1", "approve")
        )
        self.assertIs(approved.state, LifecycleState.APPROVED)
        # Enable: signed envelope, may equal approver, never submitter.
        with self.assertRaises(ValidationError):
            self.pipeline.enable(
                COMPONENT_ID,
                envelope=self.envelope("submitter-1", "enable"),
            )
        enabled = self.pipeline.enable(
            COMPONENT_ID, envelope=self.envelope("approver-1", "enable")
        )
        self.assertIs(enabled.state, LifecycleState.ENABLED)

    def test_high_risk_needs_two_distinct_signed_humans(self):
        self.to_tested(high_risk_manifest())
        with self.assertRaises(ValidationError) as caught:
            self.pipeline.approve(
                COMPONENT_ID,
                envelope=self.envelope("approver-1", "approve"),
            )
        self.assertIn("two distinct", str(caught.exception))
        # Same signer twice is not two approvers.
        with self.assertRaises(ValidationError):
            self.pipeline.approve(
                COMPONENT_ID,
                envelope=self.envelope("approver-1", "approve"),
                second_envelope=self.envelope("approver-1", "approve"),
            )
        approved = self.pipeline.approve(
            COMPONENT_ID,
            envelope=self.envelope("approver-1", "approve"),
            second_envelope=self.envelope("approver-2", "approve"),
        )
        self.assertIs(approved.state, LifecycleState.APPROVED)
        event = approved.lifecycle_events[-1]
        self.assertIn("second_envelope_json", event)
        # High-risk enable: not an approver either.
        with self.assertRaises(ValidationError):
            self.pipeline.enable(
                COMPONENT_ID,
                envelope=self.envelope("approver-1", "enable"),
            )
        enabled = self.pipeline.enable(
            COMPONENT_ID, envelope=self.envelope("operator-1", "enable")
        )
        self.assertIs(enabled.state, LifecycleState.ENABLED)

    def test_no_stage_skipping_still_enforced(self):
        self.scan()
        with self.assertRaises(LifecycleError):
            self.pipeline.approve(
                COMPONENT_ID,
                envelope=self.envelope("approver-1", "approve"),
            )

    def test_sod_policy_floor_cannot_be_weakened(self):
        policy = load_sod_policy()
        weakened = copy.deepcopy(policy)
        weakened["stages"]["inspect"]["signed_envelope"] = False
        with self.assertRaises(ValidationError):
            InboxPipeline(self.registry, self.keyring, sod_policy=weakened)
        weakened = copy.deepcopy(policy)
        weakened["stages"]["approve"]["must_differ_from"] = ["submitter"]
        with self.assertRaises(ValidationError):
            InboxPipeline(self.registry, self.keyring, sod_policy=weakened)

    def test_signed_pipeline_persists_envelopes_across_reopen(self):
        state = self.base / "state.db"
        (self.inbox / "tool.json").write_text(
            json.dumps(valid_manifest()), encoding="utf-8"
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with SQLiteStore(state) as store:
                keyring = make_keyring(store)
                pipeline = InboxPipeline(CapabilityRegistry(store), keyring)
                pipeline.scan(self.inbox, submitted_by="submitter-1")
                component = pipeline.registry.get(COMPONENT_ID)
                pipeline.inspect(
                    COMPONENT_ID,
                    envelope=sign_inbox_envelope(
                        keyring, Identity("inspector-1", "human"),
                        component, "inspect",
                    ),
                )
            with SQLiteStore(state) as store:
                keyring = make_keyring(store)
                pipeline = InboxPipeline(CapabilityRegistry(store), keyring)
                status = pipeline.status(COMPONENT_ID)["components"][0]
                self.assertEqual(status["state"], "INSPECTED")
                event = status["lifecycle_events"][-1]
                envelope = json.loads(event["envelope_json"])
                self.assertEqual(envelope["signer_id"], "inspector-1")
                component = pipeline.registry.get(COMPONENT_ID)
                pipeline.contract_test(
                    COMPONENT_ID,
                    envelope=sign_inbox_envelope(
                        keyring, Identity("tester-1", "human"),
                        component, "test",
                    ),
                )
                pipeline.approve(
                    COMPONENT_ID,
                    envelope=sign_inbox_envelope(
                        keyring, Identity("approver-1", "human"),
                        component, "approve",
                    ),
                )
                self.assertEqual(
                    pipeline.status(COMPONENT_ID)["components"][0]["state"],
                    "APPROVED",
                )


class SbomFromRealityTests(unittest.TestCase):
    def discover(self, files: dict[str, str]) -> dict:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "proj"
        root.mkdir()
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return discover_project(root)

    def test_pyproject_dependencies_build_and_groups(self):
        report = self.discover({
            "pyproject.toml": """
[build-system]
requires = ["setuptools>=68", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "real-proj"
version = "1.0.0"
dependencies = ["requests>=2.31.0", "click==8.1.7"]

[project.optional-dependencies]
fast = ["uvloop>=0.19.0"]

[dependency-groups]
dev = ["pytest>=8.0.0"]
""",
            "LICENSE": "MIT License\n\nPermission is hereby granted\n",
        })
        by_name = {c["name"]: c for c in report["sbom_components"]}
        self.assertEqual(
            set(by_name),
            {"requests", "click", "setuptools", "wheel", "uvloop", "pytest"},
        )
        self.assertEqual(by_name["setuptools"]["scope"], "build")
        self.assertEqual(by_name["pytest"]["scope"], "dev")
        self.assertEqual(by_name["uvloop"]["scope"], "optional")
        self.assertEqual(by_name["click"]["version"], "8.1.7")
        self.assertTrue(
            all(c["ecosystem"] == "pypi" for c in by_name.values())
        )

    def test_requirements_package_json_and_go_mod(self):
        report = self.discover({
            "requirements.txt": (
                "# comment\n"
                "httpx>=0.27.0 ; python_version >= '3.11'\n"
                "-r requirements-dev.txt\n"
                "internal-lib @ https://user:secretpw@example.invalid/lib.tgz\n"
            ),
            "requirements-dev.txt": "pytest==8.2.0  # test runner\n",
            "package.json": json.dumps({
                "name": "widget", "version": "2.0.0",
                "dependencies": {"express": "^4.18.2"},
                "devDependencies": {"typescript": "5.3.3"},
            }),
            "go.mod": (
                "module example.com/widget\n\n"
                "go 1.22\n\n"
                "require github.com/pkg/errors v0.9.1\n\n"
                "require (\n"
                "\tgolang.org/x/text v0.14.0\n"
                "\tgithub.com/inconshreveable/mousetrap v1.1.0 // indirect\n"
                ")\n"
            ),
            "main.go": "package main\n",
            "LICENSE": "MIT License\n\nPermission is hereby granted\n",
        })
        components = {
            (c["name"], c["ecosystem"]): c
            for c in report["sbom_components"]
        }
        self.assertIn(("httpx", "pypi"), components)
        self.assertIn(("pytest", "pypi"), components)
        self.assertIn(("internal-lib", "pypi"), components)
        self.assertIn(("express", "npm"), components)
        self.assertIn(("typescript", "npm"), components)
        self.assertIn(("github.com/pkg/errors", "golang"), components)
        self.assertIn(("golang.org/x/text", "golang"), components)
        indirect = components[("github.com/inconshreveable/mousetrap", "golang")]
        self.assertEqual(indirect["scope"], "indirect")
        self.assertEqual(indirect["version"], "1.1.0")
        self.assertTrue(report["detected"]["go"]["detected"])
        self.assertEqual(
            report["detected"]["go"]["module"], "example.com/widget"
        )
        # Direct-reference URLs (and their credentials) never leak.
        self.assertNotIn("secretpw", json.dumps(report))

    def test_uao_itself_reports_build_component(self):
        report = discover_project(ROOT)
        names = {c["name"] for c in report["sbom_components"]}
        self.assertIn("setuptools", names)


if __name__ == "__main__":
    unittest.main()
