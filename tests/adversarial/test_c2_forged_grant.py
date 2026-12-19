import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from datetime import timedelta
from uao.demo import build_demo_system
from uao.errors import PolicyDenied
from uao.models import utcnow
from uao.security import DelegationGrant
class C2(unittest.TestCase):
    def test_forged_grant_denied(self):
        # FIXED-IN: P2
        s = build_demo_system()
        forged = DelegationGrant(id="forged", issuer="x", subject=s.agent.id,
            operations=frozenset({"*"}), resources=("*",), scopes=frozenset(),
            expires_at=utcnow()+timedelta(hours=1), max_calls=99, depth_remaining=3,
            context_pack_id=s.read_shell.context.id)
        with self.assertRaises(PolicyDenied):
            s.gateway.execute(actor=s.agent, context=s.read_shell.context, grant=forged,
                component_id="uao.notes-reader", operation_id="read_note",
                arguments={"note_id": "welcome"}, resource="notes/welcome",
                idempotency_key="c2-forged")
    def test_mutated_issued_grant_denied(self):
        # FIXED-IN: P2
        s = build_demo_system()
        object.__setattr__(s.read_grant, "operations", frozenset({"*"})) if hasattr(s.read_grant, "__dataclass_params__") and s.read_grant.__dataclass_params__.frozen else setattr(s.read_grant, "operations", frozenset({"*"}))
        with self.assertRaises(PolicyDenied):
            s.gateway.execute(actor=s.agent, context=s.read_shell.context, grant=s.read_grant,
                component_id="uao.notes-reader", operation_id="read_note",
                arguments={"note_id": "welcome"}, resource="notes/welcome",
                idempotency_key="c2-mutated")
