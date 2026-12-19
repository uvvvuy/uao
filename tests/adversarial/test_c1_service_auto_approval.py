import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from uao.scenarios import build_universal_system
class C1(unittest.TestCase):
    def test_service_mode_has_no_auto_approval(self):
        # FIXED-IN: P4
        system = build_universal_system(mode="service")
        self.assertIsNone(system.orchestrator.approval_provider)
