import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests._support import (
    enroll_test_owner_and_approver, honest_kernel_key_file)
from uao.scenarios import build_universal_system
class C1(unittest.TestCase):
    def test_service_mode_has_no_auto_approval(self):
        # FIXED-IN: P4; T6: service mode needs a real enrolled
        # owner+approver, never a simulated local init.
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.db")
            enroll_test_owner_and_approver(state)
            system = build_universal_system(
                state, mode="service",
                kernel_key_file=honest_kernel_key_file(state))
            try:
                self.assertIsNone(system.orchestrator.approval_provider)
                self.assertEqual(system.bootstrap_mode, "signed")
            finally:
                system.close()
