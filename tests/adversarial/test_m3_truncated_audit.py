import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import tempfile, sqlite3
from pathlib import Path
from uao.demo import run_demo
from uao.storage import SQLiteStore
class M3(unittest.TestCase):
    def test_truncated_audit_refused_by_default(self):
        # FIXED-IN: P6
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp)/"s.db")
            run_demo(db)
            conn = sqlite3.connect(db)
            conn.execute("delete from audit_events where sequence > 1")
            conn.commit(); conn.close()
            with self.assertRaises(Exception):
                SQLiteStore(db)
