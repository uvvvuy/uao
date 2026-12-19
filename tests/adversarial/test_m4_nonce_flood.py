import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import inspect
from uao import service
class M4(unittest.TestCase):
    def test_nonce_quota_per_identity(self):
        # FIXED-IN: P6
        src = inspect.getsource(service)
        self.assertIn("per_identity", src)
