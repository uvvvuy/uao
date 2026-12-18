"""UAO — Universal Adaptive Orchestrator (walking skeleton).

A fixed orchestration core, context packs / functional shells that change
behaviour around it, a capability registry with lifecycle gates, narrowed
delegation, fail-closed policy, digest-bound one-time approvals, and a tool
gateway that is the only path to a tool effect.
"""

from .benchmark import format_benchmark_ar, run_benchmark
from .demo import DemoAgent, build_demo_system, run_demo
from .gateway import ToolGateway
from .inbox import InboxPipeline, semantic_manifest_errors, validate_manifest
from .models import Component, ComponentKind, ContextPack, FunctionalShell, Identity, LifecycleState
from .registry import CapabilityRegistry
from .errors import StorageError
from .schema_validation import load_contract_schemas, validate_against_schema, validate_contract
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
    "InboxPipeline",
    "LifecycleState",
    "PolicyEngine",
    "SQLiteStore",
    "StorageError",
    "ToolGateway",
    "build_demo_system",
    "format_benchmark_ar",
    "load_contract_schemas",
    "run_benchmark",
    "run_demo",
    "semantic_manifest_errors",
    "validate_against_schema",
    "validate_contract",
    "validate_manifest",
]
