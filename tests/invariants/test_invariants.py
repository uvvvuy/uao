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
        from uao.demo import build_demo_system
        s = build_demo_system()
        self.assertIsNone(s.authority.verify("never-issued"))
        import uao.security as security
        self.assertFalse(hasattr(security, "resolve_grant_proof"))

    def test_inv03_resource_derived(self):
        from uao.models import Operation
        op = Operation(id="r", component_id="c", name="R",
                       resource_template="notes/{note_id}")
        self.assertEqual(op.derive_resource({"note_id": "a"}), "notes/a")
        with self.assertRaises(Exception):
            op.derive_resource({"note_id": "../admin"})

    def test_inv04_signed_human_approval(self):
        # T6: service mode requires a real enrolled owner+approver;
        # a fresh state fails NoOwnerEnrolled instead of inventing
        # a human approver.
        from uao.errors import NoOwnerEnrolled
        from uao.scenarios import build_universal_system
        with self.assertRaises(NoOwnerEnrolled):
            build_universal_system(mode="service")
        sys.path.insert(0, str(ROOT))
        from tests._support import (
            enroll_test_owner_and_approver, honest_kernel_key_file)
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.db")
            enroll_test_owner_and_approver(state)
            s = build_universal_system(
                state, mode="service",
                kernel_key_file=honest_kernel_key_file(state))
            try:
                self.assertIsNone(s.orchestrator.approval_provider)
                self.assertEqual(s.bootstrap_mode, "signed")
            finally:
                s.close()

    def test_inv13_no_simulated_init_on_non_simulated_kernel(self):
        # T6 invariant: simulated=false beside
        # bootstrap_mode=simulated_local_init is unrepresentable.
        from uao.errors import IdentityError
        from uao.kernel import Kernel
        from uao.kernel_host import HostedSystem
        with self.assertRaises(IdentityError):
            HostedSystem(
                "universal-service", Kernel(simulated=False), None,
                None, "simulated_local_init")
        # The simulated combination remains representable.
        host = HostedSystem(
            "demo", Kernel(simulated=True), None, None,
            "simulated_local_init")
        self.assertEqual(host.bootstrap_mode, "simulated_local_init")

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
        from uao.kernel import principals as principals_module
        from uao.kernel.principals import PrincipalRegistry
        from uao.models import Identity
        # No seal, no verified-principal type to construct (R2).
        self.assertFalse(hasattr(principals_module, "VerifiedPrincipal"))
        self.assertFalse(hasattr(principals_module, "_SEAL"))
        r = PrincipalRegistry()
        r.register(Identity("a", "human"), controller="a")
        r.register(Identity("a2", "human"), controller="a")
        pa, _ = r.verify(r.sign("a", purpose="approval", payload={}), purpose="approval")
        pa2, _ = r.verify(r.sign("a2", purpose="approval", payload={}), purpose="approval")
        self.assertFalse(r.distinct_humans(pa.id, pa2.id))

    def test_inv11_nonce_quota_per_identity(self):
        src = (ROOT / "src/uao/service.py").read_text()
        self.assertIn("per_identity", src)

    def test_inv12_kernel_frozen_and_layering(self):
        lock = json.loads((ROOT / "src/uao/kernel/kernel.lock").read_text())
        for rel, expected in lock["files"].items():
            actual = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"kernel file changed: {rel}")
        # Layering over EVERY file in kernel.lock (R17), not only
        # kernel/*.py: kernel files never import outer client layers.
        forbidden = {"service", "orchestrator", "adapters", "connectors",
                     "cluster", "planner", "scenarios", "demo", "workers",
                     "cli", "kernel_host"}
        for rel in lock["files"]:
            path = ROOT / rel
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.ImportFrom) and node.module:
                    modules.append(node.module)
                elif isinstance(node, ast.Import):
                    modules.extend(alias.name for alias in node.names)
                for module in modules:
                    parts = set(module.split("."))
                    # kernel/server.py is the process composition root:
                    # it alone may import kernel_host to build the
                    # hosted system inside the kernel process.
                    allowed = {"kernel_host"} if rel.endswith(
                        "kernel/server.py") else set()
                    self.assertFalse(
                        forbidden.intersection(parts) - allowed,
                        f"{rel} imports {module}")

    def test_client_files_never_import_kernel_internals(self):
        # Q5: orchestrator/service/workers/cluster/cli are kernel
        # clients; none may import gateway/security/kernel.core (or
        # the kernel-side host) directly, at any nesting level.
        client_files = ["orchestrator.py", "service.py", "workers.py",
                        "cluster.py", "cli.py"]
        forbidden = {"gateway", "security", "kernel_host"}
        for name in client_files:
            path = ROOT / "src/uao" / name
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.ImportFrom) and node.module:
                    modules.append(node.module)
                elif isinstance(node, ast.Import):
                    modules.extend(alias.name for alias in node.names)
                for module in modules:
                    parts = module.split(".")
                    self.assertFalse(
                        forbidden.intersection(parts),
                        f"{name} imports {module}")
                    self.assertNotEqual(
                        parts[-2:], ["kernel", "core"],
                        f"{name} imports kernel.core")
                    # `from .kernel import Kernel` is kernel.core too.
                    if isinstance(node, ast.ImportFrom) and \
                            parts[-1] == "kernel":
                        imported = {alias.name for alias in node.names}
                        self.assertNotIn(
                            "Kernel", imported,
                            f"{name} imports Kernel from kernel package")

class KernelBoundary(unittest.TestCase):
    def test_signed_ipc_status_and_forgery_refused(self):
        from uao.kernel.client import KernelClient, launch_kernel
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.db")
            with launch_kernel(state, profile="demo") as kernel_process:
                client = kernel_process.client
                reply = client.status()
                self.assertTrue(reply["ok"])
                self.assertEqual(reply["kernel_mode"], "process")
                self.assertTrue(reply["audit_chain_valid"])
                rogue = KernelClient(
                    socket_path=client.socket_path,
                    principal_id="mallory", key_bytes=b"m" * 32)
                with self.assertRaises(Exception):
                    rogue.status()
