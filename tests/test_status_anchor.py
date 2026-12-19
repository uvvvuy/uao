"""Q9/R16: ``uao status`` verifies the anchor; it never lies.

After audit-tail deletion the remaining prefix still hashes
correctly, so a chain-only check reports valid.  Status must
report audit_chain_valid=false and anchor_mismatch=true.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao.demo import run_demo
from uao.storage import SQLiteStore


class StatusAnchorTests(unittest.TestCase):
    def test_status_reports_anchor_mismatch_after_tail_deletion(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "state.db")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                run_demo(db)
            with SQLiteStore(db, read_only=True) as store:
                summary = store.summary()
            self.assertTrue(summary["audit_chain_valid"], summary)
            self.assertTrue(summary["anchor_present"])
            self.assertFalse(summary["anchor_mismatch"])

            conn = sqlite3.connect(db)
            conn.execute("DELETE FROM audit_events WHERE sequence > 1")
            conn.commit()
            conn.close()

            with SQLiteStore(db, read_only=True) as store:
                summary = store.summary()
            self.assertEqual(summary["audit_events"], 1)
            self.assertFalse(summary["audit_chain_valid"], summary)
            self.assertTrue(summary["anchor_mismatch"], summary)
            self.assertGreater(summary["anchored_event_count"], 1)

            # The CLI surface reports the same truth and exits 1.
            proc = subprocess.run(
                [sys.executable, "-m", "uao", "status", "--state", db],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
                env={"PYTHONPATH": str(ROOT / "src"),
                     "PATH": "/usr/bin:/bin:/usr/local/bin"})
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["audit_chain_valid"])
            self.assertTrue(payload["anchor_mismatch"])


if __name__ == "__main__":
    unittest.main()
