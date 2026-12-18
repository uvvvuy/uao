"""Regression tests for discovery / supply-chain / ops audit fixes."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from uao.discovery import discover_project
from uao.errors import StorageError
from uao.ops import backup_state, gate_report, restore_state
from uao.storage import SQLiteStore
from uao.supply_chain import (
    SupplyChainError,
    assess_supply_chain,
    build_file_manifest,
    generate_cyclonedx,
    load_vulnerabilities,
    verify_file_manifest,
)

ROOT = Path(__file__).resolve().parents[1]
KEY = b"test-manifest-key-0123456789abcdef"


class DiscoveryAuditTests(unittest.TestCase):
    def make_project(self, base: Path, name: str = "proj") -> Path:
        proj = base / name
        proj.mkdir(parents=True)
        (proj / "pyproject.toml").write_text(
            '[project]\nname = "proj"\nversion = "1.0.0"\n'
            'description = "token=supersecretvalue123 demo"\n'
            'license = {text = "TotallyMadeUp-1.0"}\n',
            encoding="utf-8",
        )
        return proj

    def test_adapter_draft_name_cannot_inject_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = self.make_project(base)
            # Hostile project name via pyproject.
            (proj / "pyproject.toml").write_text(
                '[project]\nname = \'x"""\nimport os; os.system("id") #\'\n'
                'version = "1.0.0"\n',
                encoding="utf-8",
            )
            report = discover_project(proj)
            draft = report["adapter_draft"]
            compile(draft, "adapter_draft.py", "exec")  # must parse
            self.assertNotIn("os.system", draft.split("PROJECT_NAME")[0])
            # The hostile text may only appear inside the JSON literal.
            for line in draft.splitlines():
                if "os.system" in line:
                    self.assertIn("PROJECT_NAME", line)

    def test_unquoted_secret_and_invented_license(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = self.make_project(Path(tmp))
            report = discover_project(proj)
            blob = json.dumps(report, ensure_ascii=False)
            self.assertNotIn("supersecretvalue123", blob)
            self.assertEqual(report["license"]["spdx_id"], "NOASSERTION")
            self.assertFalse(report["manifest"]["license"]["obligations_reviewed"])
            self.assertEqual(
                report["manifest"]["license"]["commercial_use"], "unknown"
            )

    def test_binary_content_changes_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = self.make_project(base)
            blob = proj / "blob.bin"
            blob.write_bytes(b"A" * 100)
            first = discover_project(proj)["manifest"]["source"]["digest"]
            blob.write_bytes(b"B" * 100)  # same size, different content
            second = discover_project(proj)["manifest"]["source"]["digest"]
            self.assertNotEqual(first, second)

    def test_root_config_preferred_over_nested_example(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = self.make_project(base)
            nested = proj / "examples" / "demo"
            nested.mkdir(parents=True)
            (nested / "pyproject.toml").write_text(
                '[project]\nname = "nested-example"\nversion = "9.9.9"\n',
                encoding="utf-8",
            )
            report = discover_project(proj)
            self.assertEqual(report["detected"]["name"], "proj")
            self.assertEqual(
                report["detected"]["python"]["pyproject"], "pyproject.toml"
            )

    def test_quarantine_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = self.make_project(base)
            quarantine = base / "quarantine"
            discover_project(proj, quarantine_dir=quarantine)
            with self.assertRaises(ValueError):
                discover_project(proj, quarantine_dir=quarantine)


class SupplyChainAuditTests(unittest.TestCase):
    def test_empty_components_quarantine_not_allow(self):
        report = assess_supply_chain([])
        self.assertEqual(report["decision"], "quarantine")
        self.assertTrue(report["quarantined"])

    def test_vuln_object_without_key_refused(self):
        with self.assertRaises(SupplyChainError):
            load_vulnerabilities({"unexpected": []})

    def test_malformed_ranges_refused_not_skipped(self):
        with self.assertRaises(SupplyChainError):
            load_vulnerabilities([{
                "id": "V1", "package": "x", "severity": "high",
                "affected": {"ranges": [123]},
            }])
        with self.assertRaises(SupplyChainError):
            load_vulnerabilities([{
                "id": "V1", "package": "x", "affected": [],
            }])
        with self.assertRaises(SupplyChainError):
            load_vulnerabilities([{
                "id": "V1", "package": "x", "affected": {},
            }])

    def test_invented_license_not_emitted_as_spdx(self):
        doc = generate_cyclonedx([{
            "name": "x", "version": "1.0.0", "ecosystem": "pypi",
            "license": "TotallyMadeUp-1.0",
            "description": "api_key=supersecretvalue123",
        }])
        entry = doc["components"][0]
        self.assertNotIn("licenses", entry)
        self.assertNotIn("supersecretvalue123", json.dumps(doc))
        report = assess_supply_chain([{
            "name": "x", "version": "1.0.0", "ecosystem": "pypi",
            "license": "TotallyMadeUp-1.0",
        }])
        self.assertNotEqual(report["decision"], "allow")

    def test_executable_change_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "run.sh"
            script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            manifest = build_file_manifest(root, key=KEY)
            os.chmod(script, 0o755)
            report = verify_file_manifest(manifest, root, key=KEY)
            self.assertFalse(report["ok"])
            self.assertIn("run.sh", report["modified"])


class OpsAuditTests(unittest.TestCase):
    def make_state(self, base: Path) -> Path:
        state = base / "state.db"
        with SQLiteStore(state):
            pass
        return state

    def test_restore_without_manifest_refused_unless_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            state = self.make_state(base)
            backup = base / "backup.db"
            backup_state(state, backup)
            Path(str(backup) + ".manifest.json").unlink()
            with self.assertRaises(StorageError):
                restore_state(backup, base / "restored.db")
            result = restore_state(
                backup, base / "restored.db", allow_unverified=True
            )
            self.assertFalse(result["digest_verified"])

    def test_backup_manifest_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            state = self.make_state(base)
            backup = base / "backup.db"
            outside = base / "outside.json"
            outside.write_text("original", encoding="utf-8")
            Path(str(backup) + ".manifest.json").symlink_to(outside)
            with self.assertRaises(StorageError):
                backup_state(state, backup)
            self.assertEqual(outside.read_text(encoding="utf-8"), "original")

    def test_gate_report_fail_closed(self):
        report = gate_report(
            test_count=999999,
            benchmark={"totals": {"tasks": 0, "successes": 0, "failures": 0},
                       "audit_chain_valid": True},
            scale={"registered": 2100, "tasks_total": 500,
                   "tasks_succeeded": 0, "tasks_failed_injected": 0,
                   "audit_chain_valid": True},
            acceptance={"final_status": "succeeded",
                        "audit_chain_valid": False},
        )
        self.assertFalse(report["ok"])
        statuses = {c["name"]: c["status"] for c in report["checks"]}
        self.assertEqual(statuses["benchmark"], "fail")
        self.assertEqual(statuses["scale_local"], "fail")
        self.assertEqual(statuses["acceptance"], "fail")


class PackagedDataTests(unittest.TestCase):
    def test_packaged_contracts_match_source(self):
        source = ROOT / "docs" / "contracts"
        packaged = ROOT / "src" / "uao" / "data" / "contracts"
        self.assertEqual(
            sorted(p.name for p in source.iterdir()),
            sorted(p.name for p in packaged.iterdir()),
        )
        for path in source.iterdir():
            self.assertEqual(
                path.read_bytes(), (packaged / path.name).read_bytes(), path.name
            )


if __name__ == "__main__":
    unittest.main()
