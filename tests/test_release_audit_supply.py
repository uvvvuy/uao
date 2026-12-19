"""Tests for uao.audit_anchor and uao.supply_chain (local, no network)."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path

from uao import audit_anchor as aa
from uao import supply_chain as sc
from uao.security import AuditLog
from uao.storage import SQLiteStore

KEY = b"anchor-test-key-" + b"x" * 32
OTHER_KEY = b"other-test-key--" + b"y" * 32


def make_db(path: Path, events: int = 2, actor: str = "actor-1") -> Path:
    with SQLiteStore(path) as store:
        log = AuditLog(store)
        for index in range(events):
            log.append(
                f"event-{index}", actor=actor, subject="subject",
                payload={"index": index},
            )
    return path


def append_events(path: Path, events: int = 1) -> None:
    with SQLiteStore(path) as store:
        log = AuditLog(store)
        for index in range(events):
            log.append("later", actor="actor-1", subject="s", payload={"i": index})


def codes(report: dict) -> set[str]:
    return {finding["code"] for finding in report["findings"]}


class AnchorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.db = make_db(self.base / "state.db", events=2)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_create_and_verify_exact(self) -> None:
        anchor = aa.create_anchor(
            self.db, key=KEY, deployment_id="dep-1", tenant_id="tenant-1"
        )
        self.assertEqual(anchor["kind"], "uao-audit-anchor")
        # Q2/Q7: an HMAC anchor is always labelled as such,
        # never silently presented as an owner anchor
        # (mutation anchor-hmac-silent).
        self.assertEqual(anchor["anchor_alg"], "hmac_local")
        self.assertEqual(anchor["audit"]["event_count"], 2)
        self.assertRegex(anchor["audit"]["head_digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(anchor["database"]["schema_version"], 4)
        self.assertEqual(anchor["database"]["bytes"], self.db.stat().st_size)
        self.assertEqual(anchor["prev_anchor_hash"], aa.GENESIS_DIGEST)
        self.assertEqual(anchor["deployment_id"], "dep-1")
        report = aa.verify_anchor(anchor, self.db, key=KEY, require_exact_file=True)
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["checks"]["file_exact_match"])

    def test_empty_chain_anchor(self) -> None:
        empty = make_db(self.base / "empty.db", events=0)
        # An empty chain proves nothing: anchoring it is refused.
        with self.assertRaises(aa.AnchorError):
            aa.create_anchor(empty, key=KEY)

    def test_legitimate_growth_preserves_prefix(self) -> None:
        anchor = aa.create_anchor(self.db, key=KEY)
        append_events(self.db, 2)
        report = aa.verify_anchor(anchor, self.db, key=KEY)
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["checks"]["database_advanced"])
        self.assertIn("database_advanced_since_anchor", codes(report))
        strict = aa.verify_anchor(anchor, self.db, key=KEY, require_exact_file=True)
        self.assertFalse(strict["ok"])
        self.assertIn("database_file_mismatch", codes(strict))

    def test_anchor_while_writer_open_reads_wal(self) -> None:
        store = SQLiteStore(self.db)
        try:
            anchor = aa.create_anchor(self.db, key=KEY)
            self.assertEqual(anchor["audit"]["event_count"], 2)
            self.assertTrue(aa.verify_anchor(anchor, self.db, key=KEY)["ok"])
        finally:
            store.close()

    def test_tampered_chain_detected_and_anchor_refused(self) -> None:
        anchor = aa.create_anchor(self.db, key=KEY)
        conn = sqlite3.connect(str(self.db))
        row = conn.execute(
            "SELECT payload_json FROM audit_events WHERE sequence=1"
        ).fetchone()
        payload = json.loads(row[0])
        payload["payload"]["index"] = 999
        conn.execute(
            "UPDATE audit_events SET payload_json=? WHERE sequence=1",
            (json.dumps(payload),),
        )
        conn.commit()
        conn.close()
        report = aa.verify_anchor(anchor, self.db, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("audit_chain_tampered", codes(report))
        with self.assertRaises(aa.AnchorError):
            aa.create_anchor(self.db, key=KEY)

    def test_deleted_event_and_rollback_detected(self) -> None:
        older = self.base / "older.db"
        shutil.copyfile(self.db, older)
        append_events(self.db, 2)
        anchor = aa.create_anchor(self.db, key=KEY)
        self.assertEqual(anchor["audit"]["event_count"], 4)
        # Roll the database back to the older, internally valid copy.
        shutil.copyfile(older, self.db)
        report = aa.verify_anchor(anchor, self.db, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("audit_rollback", codes(report))
        self.assertTrue(report["checks"]["rollback"])

    def test_replaced_database_same_count_detected(self) -> None:
        anchor = aa.create_anchor(self.db, key=KEY)
        other = make_db(self.base / "other.db", events=2, actor="someone-else")
        shutil.copyfile(other, self.db)
        report = aa.verify_anchor(anchor, self.db, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("audit_head_mismatch_at_anchor", codes(report))

    def test_missing_database_detected(self) -> None:
        anchor = aa.create_anchor(self.db, key=KEY)
        self.db.unlink()
        report = aa.verify_anchor(anchor, self.db, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("database_missing", codes(report))

    def test_forged_anchor_and_wrong_key_detected(self) -> None:
        anchor = aa.create_anchor(self.db, key=KEY)
        forged = dict(anchor)
        forged["audit"] = dict(anchor["audit"], event_count=999)
        report = aa.verify_anchor(forged, self.db, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("anchor_signature_invalid", codes(report))
        wrong = aa.verify_anchor(anchor, self.db, key=OTHER_KEY)
        self.assertFalse(wrong["ok"])
        self.assertIn("anchor_signature_invalid", codes(wrong))
        self.assertIn("anchor_key_mismatch", codes(wrong))

    def test_malformed_anchor_reported_not_raised(self) -> None:
        report = aa.verify_anchor({"kind": "nope"}, self.db, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("anchor_malformed", codes(report))

    def test_non_sqlite_and_missing_audit_table(self) -> None:
        anchor = aa.create_anchor(self.db, key=KEY)
        junk = self.base / "junk.db"
        junk.write_bytes(b"not sqlite at all" * 10)
        report = aa.verify_anchor(anchor, junk, key=KEY)
        self.assertFalse(report["ok"])
        bare = self.base / "bare.db"
        conn = sqlite3.connect(str(bare))
        conn.execute("CREATE TABLE t (x INTEGER)")
        conn.commit()
        conn.close()
        report = aa.verify_anchor(anchor, bare, key=KEY)
        self.assertIn("audit_table_missing", codes(report))

    def test_schema_downgrade_and_file_change_warning(self) -> None:
        anchor = aa.create_anchor(self.db, key=KEY)
        conn = sqlite3.connect(str(self.db))
        conn.execute(
            "INSERT INTO metadata(key, value) VALUES('demo_note_counter', '7') "
            "ON CONFLICT(key) DO UPDATE SET value='7'"
        )
        conn.commit()
        conn.close()
        report = aa.verify_anchor(anchor, self.db, key=KEY)
        self.assertTrue(report["ok"], report)  # warning, not failure
        self.assertIn(
            "database_file_changed_without_audit_growth", codes(report)
        )
        conn = sqlite3.connect(str(self.db))
        conn.execute("UPDATE metadata SET value='2' WHERE key='schema_version'")
        conn.commit()
        conn.close()
        report = aa.verify_anchor(anchor, self.db, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("schema_downgrade", codes(report))

    def test_deployment_tenant_mismatch(self) -> None:
        anchor = aa.create_anchor(
            self.db, key=KEY, deployment_id="dep-1", tenant_id="ten-1"
        )
        report = aa.verify_anchor(
            anchor, self.db, key=KEY, expected_deployment_id="dep-2"
        )
        self.assertFalse(report["ok"])
        self.assertIn("deployment_id_mismatch", codes(report))

    def test_key_file_rules(self) -> None:
        key_path = self.base / "anchor.key"
        info = aa.generate_key_file(key_path)
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        anchor = aa.create_anchor(self.db, key_file=key_path)
        self.assertEqual(anchor["key_fingerprint"], info["key_fingerprint"])
        self.assertTrue(aa.verify_anchor(anchor, self.db, key_file=key_path)["ok"])
        with self.assertRaises(aa.AnchorError):
            aa.generate_key_file(key_path)  # never overwrite
        os.chmod(key_path, 0o644)
        with self.assertRaises(aa.AnchorError):
            aa.create_anchor(self.db, key_file=key_path)
        with self.assertRaises(aa.AnchorError):
            aa.create_anchor(self.db, key=b"short")
        with self.assertRaises(aa.AnchorError):
            aa.create_anchor(self.db)  # no key source
        with self.assertRaises(aa.AnchorError):
            aa.create_anchor(self.db, key=KEY, key_file=key_path)

    def test_export_refuses_overwrite_and_symlink(self) -> None:
        anchor = aa.create_anchor(self.db, key=KEY)
        target = self.base / "anchor.json"
        aa.export_anchor(anchor, target)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertTrue(aa.verify_anchor(target, self.db, key=KEY)["ok"])
        with self.assertRaises(aa.AnchorError):
            aa.export_anchor(anchor, target)
        link = self.base / "link.json"
        link.symlink_to(target)
        with self.assertRaises(aa.AnchorError):
            aa.export_anchor(anchor, link)
        with self.assertRaises(aa.AnchorError):
            aa.load_anchor(link)

    def test_prev_anchor_chain(self) -> None:
        first = aa.create_anchor(self.db, key=KEY)
        append_events(self.db, 1)
        second = aa.create_anchor(self.db, key=KEY, prev_anchor=first)
        self.assertEqual(second["sequence"], 2)
        self.assertEqual(second["prev_anchor_hash"], aa.anchor_hash(first))
        forged_prev = dict(first, signature="0" * 64)
        with self.assertRaises(aa.AnchorError):
            aa.create_anchor(self.db, key=KEY, prev_anchor=forged_prev)
        with self.assertRaises(aa.AnchorError):
            aa.create_anchor(self.db, key=KEY, prev_anchor=first, sequence=9)


class AnchorStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.db = make_db(self.base / "state.db", events=1)
        self.store = aa.AnchorStore(self.base / "anchors", key=KEY)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_store_permissions_and_sequence(self) -> None:
        self.assertEqual(
            stat.S_IMODE((self.base / "anchors").stat().st_mode), 0o700
        )
        result = self.store.create_and_store(self.db)
        path = Path(result["path"])
        self.assertEqual(path.name, "anchor-000001.json")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        append_events(self.db, 1)
        self.store.create_and_store(self.db)
        self.assertTrue(self.store.verify_anchor_chain()["ok"])
        self.assertTrue(self.store.verify_latest(self.db)["ok"])
        self.assertEqual(
            [a["sequence"] for a in self.store.list_anchors()], [1, 2]
        )

    def test_rotation_archives_with_signed_manifest(self) -> None:
        for _ in range(5):
            self.store.create_and_store(self.db, max_keep=2)
            append_events(self.db, 1)
        live = self.store.list_anchors()
        self.assertEqual([a["sequence"] for a in live], [4, 5])
        all_anchors = self.store.list_anchors(include_archived=True)
        self.assertEqual([a["sequence"] for a in all_anchors], [1, 2, 3, 4, 5])
        self.assertTrue(all_anchors[0]["archived"])
        archive = self.base / "anchors" / "anchors-archive.jsonl.gz"
        manifest = json.loads(
            (self.base / "anchors" / "anchors-archive.manifest.json")
            .read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["archived_count"], 3)
        self.assertRegex(manifest["archive_sha256"], r"^sha256:[0-9a-f]{64}$")
        with gzip.open(archive, "rt", encoding="utf-8") as handle:
            lines = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual([a["sequence"] for a in lines], [1, 2, 3])
        self.assertTrue(self.store.verify_anchor_chain()["ok"])
        # Sequence numbers are never reused after rotation.
        result = self.store.create_and_store(self.db, max_keep=2)
        self.assertEqual(result["anchor"]["sequence"], 6)
        self.assertTrue(self.store.verify_anchor_chain()["ok"])

    def test_deleted_anchor_breaks_chain(self) -> None:
        for _ in range(3):
            self.store.create_and_store(self.db)
        (self.base / "anchors" / "anchor-000002.json").unlink()
        report = self.store.verify_anchor_chain()
        self.assertFalse(report["ok"])
        self.assertIn("anchor_sequence_gap", codes(report))

    def test_tampered_archive_detected(self) -> None:
        for _ in range(3):
            self.store.create_and_store(self.db, max_keep=1)
        archive = self.base / "anchors" / "anchors-archive.jsonl.gz"
        archive.write_bytes(archive.read_bytes() + b"tamper")
        report = self.store.verify_anchor_chain()
        self.assertFalse(report["ok"])
        self.assertIn("anchor_store_corrupt", codes(report))

    def test_symlink_store_dir_refused(self) -> None:
        real = self.base / "real"
        real.mkdir()
        link = self.base / "linkdir"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(aa.AnchorError):
            aa.AnchorStore(link, key=KEY)

    def test_rotate_requires_positive_keep(self) -> None:
        with self.assertRaises(aa.AnchorError):
            self.store.rotate(0)


COMPONENTS = [
    {"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
     "license": "Apache-2.0", "scope": "runtime", "source": "pyproject.toml"},
    {"name": "click", "spec": "==8.1.7", "ecosystem": "pypi",
     "license": "BSD-3-Clause", "scope": "runtime"},
    {"name": "@scope/pkg", "version": "1.0.0", "ecosystem": "npm",
     "license": "MIT"},
    {"name": "mystery", "version": "0.1.0", "ecosystem": "pypi",
     "license": "NOASSERTION"},
]


class SbomTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_cyclonedx_shape(self) -> None:
        doc = sc.generate_cyclonedx(COMPONENTS, root_name="demo", root_version="1.2.3")
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.5")
        self.assertEqual(doc["metadata"]["component"]["name"], "demo")
        by_name = {c["name"]: c for c in doc["components"]}
        self.assertEqual(by_name["requests"]["purl"], "pkg:pypi/requests@2.31.0")
        self.assertEqual(
            by_name["requests"]["licenses"], [{"license": {"id": "Apache-2.0"}}]
        )
        self.assertEqual(by_name["click"]["version"], "8.1.7")
        # NOASSERTION must not be emitted as an SPDX license id.
        self.assertNotIn("licenses", by_name["mystery"])
        props = {p["name"]: p["value"] for p in by_name["mystery"]["properties"]}
        self.assertEqual(props["uao:license"], "NOASSERTION")
        refs = doc["dependencies"][0]["dependsOn"]
        self.assertEqual(len(refs), len(COMPONENTS))

    def test_spdx_shape(self) -> None:
        doc = sc.generate_spdx(COMPONENTS, root_name="demo", root_version="1.2.3")
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(doc["dataLicense"], "CC0-1.0")
        self.assertEqual(doc["SPDXID"], "SPDXRef-DOCUMENT")
        packages = {p["name"]: p for p in doc["packages"]}
        self.assertEqual(packages["requests"]["versionInfo"], "2.31.0")
        self.assertEqual(packages["requests"]["licenseConcluded"], "Apache-2.0")
        self.assertEqual(packages["mystery"]["licenseConcluded"], "NOASSERTION")
        purl_ref = packages["requests"]["externalRefs"][0]
        self.assertEqual(purl_ref["referenceType"], "purl")
        depends = [r for r in doc["relationships"]
                   if r["relationshipType"] == "DEPENDS_ON"]
        self.assertEqual(len(depends), len(COMPONENTS))
        ids = [p["SPDXID"] for p in doc["packages"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_file_hashes_in_both_sboms(self) -> None:
        artifact = self.base / "lib.py"
        artifact.write_text("print('hi')\n", encoding="utf-8")
        expected = sc.sha256_file(artifact).split(":", 1)[1]
        comps = [{
            "name": "lib", "version": "1.0.0", "license": "MIT",
            "files": [{"path": "lib.py"}],
        }]
        cdx = sc.generate_cyclonedx(comps, base_dir=self.base)
        self.assertEqual(
            cdx["components"][0]["hashes"],
            [{"alg": "SHA-256", "content": expected}],
        )
        spdx = sc.generate_spdx(comps, base_dir=self.base)
        pkg = [p for p in spdx["packages"] if p["name"] == "lib"][0]
        self.assertEqual(
            pkg["checksums"],
            [{"algorithm": "SHA256", "checksumValue": expected}],
        )

    def test_declared_hash_mismatch_refused(self) -> None:
        (self.base / "lib.py").write_text("x", encoding="utf-8")
        comps = [{
            "name": "lib", "license": "MIT",
            "files": [{"path": "lib.py", "sha256": "0" * 64}],
        }]
        with self.assertRaises(sc.SupplyChainError):
            sc.generate_cyclonedx(comps, base_dir=self.base)

    def test_file_escaping_base_dir_refused(self) -> None:
        comps = [{"name": "x", "license": "MIT",
                  "files": [{"path": "../outside.py"}]}]
        with self.assertRaises(sc.SupplyChainError):
            sc.normalise_components(comps, base_dir=self.base)

    def test_dedupe_and_conflicting_license(self) -> None:
        comps = sc.normalise_components([
            {"name": "Foo_Bar", "version": "1.0.0", "ecosystem": "pypi",
             "license": "MIT"},
            {"name": "foo-bar", "version": "1.0.0", "ecosystem": "pypi",
             "license": "MIT"},
        ])
        self.assertEqual(len(comps), 1)
        with self.assertRaises(sc.SupplyChainError):
            sc.normalise_components([
                {"name": "a", "version": "1", "license": "MIT"},
                {"name": "a", "version": "1", "license": "GPL-3.0-only"},
            ])

    def test_bundle_and_write(self) -> None:
        bundle = sc.build_sbom_bundle(COMPONENTS)
        self.assertIn("cyclonedx", bundle)
        self.assertIn("spdx", bundle)
        self.assertRegex(bundle["digests"]["cyclonedx"], r"^sha256:[0-9a-f]{64}$")
        target = self.base / "sbom.json"
        sc.write_json_document(bundle["cyclonedx"], target)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        with self.assertRaises(sc.SupplyChainError):
            sc.write_json_document(bundle["cyclonedx"], target)

    def test_discovery_shaped_components(self) -> None:
        # Shape emitted by uao.discovery._dep_component (no license field).
        comps = [{
            "name": "requests", "version": "", "spec": ">=2.31",
            "ecosystem": "pypi", "scope": "runtime", "source": "pyproject.toml",
            "purl": "pkg:pypi/requests",
        }]
        normalised = sc.normalise_components(comps)
        self.assertEqual(normalised[0]["license"], "NOASSERTION")
        self.assertEqual(normalised[0]["scope"], "required")


class LicensePolicyTests(unittest.TestCase):
    def test_defaults(self) -> None:
        for allowed in ("MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC"):
            self.assertEqual(
                sc.evaluate_license(allowed)["decision"], "allow", allowed
            )
        for review in ("GPL-3.0-only", "AGPL-3.0-only", "LGPL-3.0-only", "MPL-2.0"):
            self.assertEqual(
                sc.evaluate_license(review)["decision"], "review", review
            )
        for quarantine in ("NOASSERTION", "unknown", "", "proprietary", None):
            self.assertEqual(
                sc.evaluate_license(quarantine)["decision"], "quarantine",
                repr(quarantine),
            )
        self.assertEqual(
            sc.evaluate_license("SomeInventedLicense-1.0")["decision"], "review"
        )

    def test_copyleft_can_be_denied(self) -> None:
        policy = sc.LicensePolicy(copyleft_action="deny")
        for denied in ("GPL-2.0-only", "AGPL-3.0-only", "LGPL-2.1-only"):
            self.assertEqual(
                sc.evaluate_license(denied, policy)["decision"], "deny", denied
            )
        self.assertEqual(sc.evaluate_license("MIT", policy)["decision"], "allow")

    def test_explicit_allow_deny(self) -> None:
        policy = sc.LicensePolicy.from_dict({
            "allow": ["MIT", "GPL-3.0-only"],
            "deny": ["Apache-2.0"],
        })
        self.assertEqual(
            sc.evaluate_license("GPL-3.0-only", policy)["decision"], "allow"
        )
        self.assertEqual(
            sc.evaluate_license("Apache-2.0", policy)["decision"], "deny"
        )
        with self.assertRaises(sc.SupplyChainError):
            sc.LicensePolicy(allow=frozenset({"MIT"}), deny=frozenset({"MIT"}))
        with self.assertRaises(sc.SupplyChainError):
            sc.LicensePolicy.from_dict({"bogus": []})

    def test_expressions(self) -> None:
        self.assertEqual(
            sc.evaluate_license("MIT AND Apache-2.0")["decision"], "allow"
        )
        self.assertEqual(
            sc.evaluate_license("MIT AND GPL-3.0-only")["decision"], "review"
        )
        self.assertEqual(
            sc.evaluate_license("GPL-3.0-only OR MIT")["decision"], "allow"
        )
        self.assertEqual(
            sc.evaluate_license("(MIT OR GPL-3.0-only) AND NOASSERTION")["decision"],
            "quarantine",
        )
        self.assertEqual(
            sc.evaluate_license("Apache-2.0 WITH LLVM-exception")["decision"],
            "allow",
        )
        self.assertEqual(
            sc.evaluate_license("MIT AND (")["decision"], "quarantine"
        )

    def test_aliases(self) -> None:
        self.assertEqual(sc.normalise_license("apache 2.0"), "Apache-2.0")
        self.assertEqual(sc.normalise_license({"spdx_id": "mit"}), "MIT")
        self.assertEqual(sc.normalise_license(["MIT", "ISC"]), "MIT AND ISC")


class FileManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "pkg"
        (self.root / "src").mkdir(parents=True)
        (self.root / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
        (self.root / "README.md").write_text("hi\n", encoding="utf-8")
        (self.root / "__pycache__").mkdir()
        (self.root / "__pycache__" / "a.pyc").write_bytes(b"junk")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_build_and_verify(self) -> None:
        manifest = sc.build_file_manifest(self.root, key=KEY)
        paths = {f["path"] for f in manifest["files"]}
        self.assertEqual(paths, {"src/a.py", "README.md"})  # pycache excluded
        self.assertEqual(manifest["root_name"], "pkg")
        report = sc.verify_file_manifest(manifest, self.root, key=KEY)
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["signature_valid"])

    def test_modified_missing_extra(self) -> None:
        manifest = sc.build_file_manifest(self.root, key=KEY)
        (self.root / "src" / "a.py").write_text("a = 2\n", encoding="utf-8")
        report = sc.verify_file_manifest(manifest, self.root, key=KEY)
        self.assertFalse(report["ok"])
        self.assertEqual(report["modified"], ["src/a.py"])
        (self.root / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
        (self.root / "README.md").unlink()
        (self.root / "evil.py").write_text("x", encoding="utf-8")
        report = sc.verify_file_manifest(manifest, self.root, key=KEY)
        self.assertEqual(report["missing"], ["README.md"])
        self.assertEqual(report["extra"], ["evil.py"])
        self.assertIn("files_extra", codes(report))
        allowed = sc.verify_file_manifest(
            manifest, self.root, key=KEY, allow_extra=True
        )
        self.assertNotIn("files_extra", codes(allowed))
        self.assertFalse(allowed["ok"])  # still missing README

    def test_forged_manifest_and_wrong_key(self) -> None:
        manifest = sc.build_file_manifest(self.root, key=KEY)
        forged = json.loads(json.dumps(manifest))
        forged["files"][0]["sha256"] = "0" * 64
        report = sc.verify_file_manifest(forged, self.root, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("manifest_signature_invalid", codes(report))
        wrong = sc.verify_file_manifest(manifest, self.root, key=OTHER_KEY)
        self.assertFalse(wrong["ok"])

    def test_traversal_entry_refused(self) -> None:
        manifest = sc.build_file_manifest(self.root, key=KEY)
        evil = json.loads(json.dumps(manifest))
        evil["files"].append(
            {"path": "../escape.py", "type": "file", "sha256": "0" * 64, "size": 1}
        )
        report = sc.verify_file_manifest(evil, self.root, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("manifest_malformed", codes(report))

    def test_symlink_refused_or_recorded(self) -> None:
        (self.root / "link.py").symlink_to(self.root / "src" / "a.py")
        with self.assertRaises(sc.SupplyChainError):
            sc.build_file_manifest(self.root, key=KEY)
        manifest = sc.build_file_manifest(self.root, key=KEY, on_symlink="record")
        self.assertTrue(
            sc.verify_file_manifest(manifest, self.root, key=KEY)["ok"]
        )
        (self.root / "link.py").unlink()
        (self.root / "link.py").symlink_to(self.root / "README.md")
        report = sc.verify_file_manifest(manifest, self.root, key=KEY)
        self.assertFalse(report["ok"])
        self.assertIn("link.py", report["modified"])


VULNS = [
    {"id": "CVE-2024-0001", "package": "requests", "ecosystem": "pypi",
     "severity": "high", "affected": {"ranges": [{"introduced": "0", "fixed": "2.32.0"}]},
     "fixed_version": "2.32.0", "summary": "example"},
    {"id": "CVE-2024-0002", "package": "click", "ecosystem": "pypi",
     "severity": "low", "affected": "<8.1.0"},
    {"id": "CVE-2024-0003", "package": "left-pad", "ecosystem": "npm",
     "severity": "critical", "affected": {"versions": ["1.0.0"]}},
]


class VulnerabilityTests(unittest.TestCase):
    def test_range_match_and_fixed_excluded(self) -> None:
        findings = sc.match_vulnerabilities(COMPONENTS, VULNS)
        matched = {(f["vuln_id"], f["matched"]) for f in findings}
        self.assertIn(("CVE-2024-0001", True), matched)
        self.assertNotIn(("CVE-2024-0002", True), matched)  # click 8.1.7 fixed
        fixed = sc.match_vulnerabilities(
            [{"name": "requests", "version": "2.32.0", "ecosystem": "pypi",
              "license": "Apache-2.0"}], VULNS,
        )
        self.assertEqual(fixed, [])

    def test_exact_version_and_ecosystem_isolation(self) -> None:
        findings = sc.match_vulnerabilities(
            [{"name": "left-pad", "version": "1.0.0", "ecosystem": "npm",
              "license": "MIT"},
             {"name": "left-pad", "version": "1.0.0", "ecosystem": "pypi",
              "license": "MIT"}],
            VULNS,
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["ecosystem"], "npm")

    def test_name_normalisation_and_spec_ranges(self) -> None:
        findings = sc.match_vulnerabilities(
            [{"name": "My_Pkg", "version": "1.5.0", "ecosystem": "python",
              "license": "MIT"}],
            [{"id": "V-1", "package": "my-pkg", "ecosystem": "pip",
              "severity": "medium", "affected": ">=1.0,<2.0"}],
        )
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["matched"])

    def test_missing_version_is_unevaluable_not_passed(self) -> None:
        findings = sc.match_vulnerabilities(
            [{"name": "requests", "spec": ">=2.31", "ecosystem": "pypi",
              "license": "Apache-2.0"}], VULNS,
        )
        self.assertEqual(len(findings), 1)
        self.assertIsNone(findings[0]["matched"])

    def test_load_from_file_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vulns.json"
            path.write_text(json.dumps({"vulnerabilities": VULNS}), encoding="utf-8")
            loaded = sc.load_vulnerabilities(path)
            self.assertEqual(len(loaded), 3)
        with self.assertRaises(sc.SupplyChainError):
            sc.load_vulnerabilities([{"id": "X"}])  # no package
        with self.assertRaises(sc.SupplyChainError):
            sc.load_vulnerabilities("/nonexistent/vulns.json")

    def test_cvss_score_severity(self) -> None:
        loaded = sc.load_vulnerabilities(
            [{"id": "V", "package": "p", "cvss_score": 9.8}]
        )
        self.assertEqual(loaded[0]["severity"], "critical")


class AssessmentTests(unittest.TestCase):
    def test_clean_set_allowed(self) -> None:
        report = sc.assess_supply_chain([
            {"name": "requests", "version": "2.32.0", "ecosystem": "pypi",
             "license": "Apache-2.0"},
            {"name": "click", "version": "8.1.7", "ecosystem": "pypi",
             "license": "BSD-3-Clause"},
        ], vulnerabilities=VULNS)
        self.assertEqual(report["decision"], "allow")
        self.assertFalse(report["quarantined"])
        self.assertIn("سماح", sc.render_report_ar(report))

    def test_unknown_license_quarantines(self) -> None:
        report = sc.assess_supply_chain(COMPONENTS)
        self.assertEqual(report["decision"], "quarantine")
        self.assertIn("license_quarantine", codes(report))
        self.assertIn("حجر", sc.render_report_ar(report))

    def test_high_vulnerability_quarantines(self) -> None:
        report = sc.assess_supply_chain(
            [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
              "license": "Apache-2.0"}],
            vulnerabilities=VULNS,
        )
        self.assertEqual(report["decision"], "quarantine")
        self.assertIn("vulnerability_quarantine", codes(report))

    def test_low_vulnerability_and_gpl_review(self) -> None:
        report = sc.assess_supply_chain(
            [{"name": "click", "version": "8.0.0", "ecosystem": "pypi",
              "license": "GPL-3.0-only"}],
            vulnerabilities=VULNS,
        )
        self.assertEqual(report["decision"], "review")
        self.assertIn("license_review", codes(report))
        self.assertIn("vulnerability_review", codes(report))

    def test_manifest_failure_quarantines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            (root / "a.py").write_text("a=1\n", encoding="utf-8")
            manifest = sc.build_file_manifest(root, key=KEY)
            (root / "a.py").write_text("a=2\n", encoding="utf-8")
            report = sc.assess_supply_chain(
                [{"name": "x", "version": "1.0.0", "license": "MIT"}],
                file_manifest=manifest, manifest_root=root, key=KEY,
            )
            self.assertEqual(report["decision"], "quarantine")
            self.assertIn("file_manifest_failed", codes(report))

    def test_report_digest_and_arabic(self) -> None:
        report = sc.assess_supply_chain(COMPONENTS, vulnerabilities=VULNS)
        self.assertRegex(report["report_digest"], r"^sha256:[0-9a-f]{64}$")
        text = sc.render_report_ar(report)
        self.assertIn("قرار سلسلة الإمداد", text)
        self.assertIn("HMAC", text)


if __name__ == "__main__":
    unittest.main()
