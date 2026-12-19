import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from uao.demo import build_demo_system
class H2(unittest.TestCase):
    def test_handlers_not_directly_reachable(self):
        # FIXED-IN: P3
        s = build_demo_system()
        self.assertFalse(hasattr(s.gateway, "_handlers"))
