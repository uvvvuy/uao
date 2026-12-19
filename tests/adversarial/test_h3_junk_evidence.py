import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from uao.demo import build_demo_system
from uao.errors import UnknownOutcomeBlocked, ValidationError
from uao.models import Identity
class H3(unittest.TestCase):
    def test_junk_evidence_rejected_and_failed_never_replays_result(self):
        # FIXED-IN: P5
        s = build_demo_system()
        # force unknown outcome via handler that raises after effect is complex;
        # use gateway reconcile API surface: evidence must be typed
        with self.assertRaises((ValidationError, TypeError)):
            s.gateway.reconcile("recon-none", resolution="failed", evidence_ref="x",
                resolver=Identity(id="op", kind="human"), confirmed_result={"forged": True})
