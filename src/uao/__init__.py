"""UAO — Universal Adaptive Orchestrator (walking skeleton).

A fixed orchestration core, context packs / functional shells that change
behaviour around it, a capability registry with lifecycle gates, narrowed
delegation, fail-closed policy, digest-bound one-time approvals, and a tool
gateway that is the only path to a tool effect.
"""

from .demo import DemoAgent, build_demo_system, run_demo
from .gateway import ToolGateway
from .models import Component, ComponentKind, ContextPack, FunctionalShell, Identity, LifecycleState
from .registry import CapabilityRegistry
from .errors import StorageError
from .security import ApprovalStore, AuditLog, DelegationAuthority, PolicyEngine
from .storage import SQLiteStore

__version__ = "0.1.0"

__all__ = [
    "ApprovalStore",
    "AuditLog",
    "CapabilityRegistry",
    "Component",
    "ComponentKind",
    "ContextPack",
    "DelegationAuthority",
    "DemoAgent",
    "FunctionalShell",
    "Identity",
    "LifecycleState",
    "PolicyEngine",
    "SQLiteStore",
    "StorageError",
    "ToolGateway",
    "build_demo_system",
    "run_demo",
]
