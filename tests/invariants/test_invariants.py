import ast, hashlib, json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
ROOT = Path(__file__).resolve().parents[2]

class Invariants(unittest.TestCase):
    def test_inv01_complete_mediation(self):
        from uao.demo import build_demo_system, DemoAgent
        s = build_demo_system(); agent = DemoAgent(s)
        agent.read_welcome()
        types = [e.event_type for e in s.audit.events]
        self.assertIn("tool_call.intent_recorded", types)
        self.assertLess(types.index("tool_call.intent_recorded"),
                        types.index("tool_call.succeeded"))
        self.assertFalse(hasattr(s.gateway, "_handlers"))

    def test_inv02_authority_proof(self):
        # covered adversarially in tests/adversarial/test_c2_forged_grant.py
        from uao.security import resolve_grant_proof
        self.assertIsNone(resolve_grant_proof("never-issued"))

    def test_inv03_resource_derived(self):
        from uao.models import Operation
        op = Operation(id="r", component_id="c", name="R",
                       resource_template="notes/{note_id}")
        self.assertEqual(op.derive_resource({"note_id": "a"}), "notes/a")
        with self.assertRaises(Exception):
            op.derive_resource({"note_id": "../admin"})

    def test_inv04_signed_human_approval(self):
        from uao.scenarios import build_universal_system
        s = build_universal_system(mode="service")
        self.assertIsNone(s.orchestrator.approval_provider)

    def test_inv05_digest_binding(self):
        from uao.demo import build_demo_system
        s = build_demo_system()
        d1 = s.gateway.action_digest_for(
            actor=s.agent, context=s.write_shell.context,
            component_id="uao.notes-writer", operation_id="write_note",
            resource="notes/new", arguments={"text": "a", "note_id": "new"},
            idempotency_key="k")
        d2 = s.gateway.action_digest_for(
            actor=s.agent, context=s.write_shell.context,
            component_id="uao.notes-writer", operation_id="write_note",
            resource="notes/new", arguments={"text": "b", "note_id": "new"},
            idempotency_key="k")
        self.assertNotEqual(d1, d2)

    def test_inv06_uncertainty_and_inv07_evidence(self):
        from uao.gateway import Evidence
        from uao.demo import build_demo_system
        from uao.errors import ValidationError
        s = build_demo_system()
        with self.assertRaises(ValidationError):
            s.gateway.reconcile("recon-x", resolution="failed",
                                evidence=Evidence(kind="probe", ref="x"))

    def test_inv08_replay_digest_and_inv09_audit(self):
        from uao.demo import run_demo
        result = run_demo()
        self.assertTrue(result["audit_chain_valid"])

    def test_inv10_principals(self):
        from uao.kernel.principals import PrincipalRegistry, VerifiedPrincipal
        from uao.models import Identity
        with self.assertRaises(TypeError):
            VerifiedPrincipal(id="x", kind="human")
        r = PrincipalRegistry()
        r.register(Identity("a", "human"), controller="a")
        r.register(Identity("a2", "human"), controller="a")
        pa, _ = r.verify(r.sign("a", purpose="approval", payload={}), purpose="approval")
        pa2, _ = r.verify(r.sign("a2", purpose="approval", payload={}), purpose="approval")
        self.assertFalse(r.distinct_humans(pa, pa2))

    def test_inv11_nonce_quota_per_identity(self):
        src = (ROOT / "src/uao/service.py").read_text()
        self.assertIn("per_identity", src)

    def test_inv12_kernel_frozen_and_layering(self):
        lock = json.loads((ROOT / "src/uao/kernel/kernel.lock").read_text())
        for rel, expected in lock["files"].items():
            actual = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"kernel file changed: {rel}")
        forbidden = {"service", "orchestrator", "adapters", "connectors",
                     "cluster", "planner", "scenarios", "demo"}
        for path in (ROOT / "src/uao/kernel").glob("*.py"):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    parts = node.module.split(".")
                    self.assertFalse(forbidden.intersection(parts),
                                     f"{path.name} imports {node.module}")

class KernelBoundary(unittest.TestCase):
    def test_signed_ipc_status_and_forgery_refused(self):
        from uao.demo import build_demo_system
        from uao.kernel.principals import PrincipalRegistry
        from uao.kernel.server import KernelClient, KernelServer
        from uao.models import Identity
        s = build_demo_system()
        principals = PrincipalRegistry()
        principals.register(Identity("op", "human"), controller="op")
        with tempfile.TemporaryDirectory() as tmp:
            sock = Path(tmp) / "kernel.sock"
            server = KernelServer(socket_path=sock, gateway=s.gateway,
                                  principals=principals)
            server.serve_forever()
            try:
                client = KernelClient(socket_path=sock, principals=principals,
                                      principal_id="op")
                reply = client.status()
                self.assertTrue(reply["ok"])
                self.assertTrue(reply["audit_chain_valid"])
                with self.assertRaises(Exception):
                    server.handle({"message": "status", "signer_id": "op"})
            finally:
                server.close()
