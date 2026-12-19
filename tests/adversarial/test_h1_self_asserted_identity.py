import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from uao.errors import ApprovalError
from uao.models import Identity
from uao.security import ApprovalStore
class H1(unittest.TestCase):
    def test_self_asserted_human_cannot_approve(self):
        # FIXED-IN: P1 (unsigned approve() requires verified principal or test-only mode)
        store = ApprovalStore()
        approval = store.request(action_digest="sha256:"+"0"*64, requested_by="agent-1", summary="x")
        with self.assertRaises(ApprovalError):
            store.approve(approval.id, approver=Identity(id="x", kind="human"))
