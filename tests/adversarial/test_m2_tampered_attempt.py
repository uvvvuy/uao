import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import tempfile
from pathlib import Path
from uao.demo import build_demo_system, run_demo
class M2(unittest.TestCase):
    def test_tampered_result_detected_on_replay(self):
        # FIXED-IN: P6
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp)/"s.db")
            run_demo(db)
            import sqlite3, json
            conn = sqlite3.connect(db)
            rows = conn.execute("select id, payload_json from attempts").fetchall()
            for rid, payload in rows:
                data = json.loads(payload)
                if data.get("result"):
                    data["result"] = {"note_id": "FORGED"}
                    conn.execute("update attempts set payload_json=? where id=?", (json.dumps(data), rid))
            conn.commit(); conn.close()
            with self.assertRaises(Exception):
                run_demo(db)
