import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from uao.demo import build_demo_system
from uao.errors import PolicyDenied
class C3(unittest.TestCase):
    def test_resource_must_match_arguments(self):
        # FIXED-IN: P2
        s = build_demo_system()
        with self.assertRaises(PolicyDenied):
            s.gateway.execute(actor=s.agent, context=s.read_shell.context, grant=s.read_grant,
                component_id="uao.notes-reader", operation_id="read_note",
                arguments={"note_id": "payroll-secret"}, resource="notes/welcome",
                idempotency_key="c3")
