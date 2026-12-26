"""UAO — Universal Adaptive Orchestrator (walking skeleton).

A fixed orchestration core, context packs / functional shells that change
behaviour around it, a capability registry with lifecycle gates, narrowed
delegation, fail-closed policy, digest-bound one-time approvals, and a tool
gateway that is the only path to a tool effect.
"""

# Single source of truth for the package version; pyproject.toml reads
# this via setuptools dynamic attr (see tests/test_claims_have_evidence.py).
__version__ = "0.10.18"

from .adapters import (
    AdapterCatalog,
    AdapterSpec,
    CallableAdapter,
    HttpAdapter,
    HumanTaskAdapter,
    HumanTaskService,
    ModelAdapter,
    SQLiteDataSourceAdapter,
    SubprocessAdapter,
)
from .benchmark import format_benchmark_ar, run_benchmark, run_kernel_benchmark
from .orchestrator import Orchestrator, Plan, PlanTask
from .scale import format_scale_ar, run_scale_test
from .scenarios import build_universal_system, run_acceptance
from .demo import DemoAgent, build_demo_system, run_demo
from .gateway import ToolGateway
from .kernel import Kernel
from .kernel.client import KernelClient
from .catalog import CatalogView
from .inbox import InboxPipeline, semantic_manifest_errors, validate_manifest
from .models import Component, ComponentKind, ContextPack, FunctionalShell, Identity, LifecycleState
from .registry import CapabilityRegistry
from .errors import StorageError
from .schema_validation import load_contract_schemas, validate_against_schema, validate_contract
from .security import ApprovalStore, AuditLog, DelegationAuthority, PolicyEngine
from .storage import SQLiteStore
from .connectors import (
    HumanCompanyHttpAdapter,
    McpHttpAdapter,
    McpSubprocessAdapter,
    OpenAICompatibleAdapter,
    WebhookReceiver,
    WebhookSenderAdapter,
    make_human_task_http_server,
)
from .isolation import FilePolicy, NetworkPolicy, ResourceLimits, SafeHttpClient, SubprocessPolicy
from .ops import backup_state, gate_report, health_report, restore_state
from .planner import ContextTemplate, GoalPlanner, GoalSpec, GoalStep
from .vault import IdentityKeyring, SecretBroker, SecretGrant, SecretLease, load_key_material
from .discovery import discover_project
from .service import ApiIdentity, ServiceConfig, UaoService, config_from_env, signed_headers
from .workers import FencingError, Job, JobQueue, QueueError, Worker
from .audit_anchor import AnchorError, AnchorStore, create_anchor, verify_anchor
from .chaos import ChaosConfig, format_chaos_ar, run_chaos_suite
from .release import format_release_ar, run_release_check
from .supply_chain import (
    LicensePolicy,
    assess_supply_chain,
    build_sbom_bundle,
    generate_cyclonedx,
    generate_spdx,
)
from .evaluation import (
    detect_operational_hallucination,
    format_evaluation_ar,
    run_evaluation,
)
from .cluster import (
    ClusterClient,
    ClusterCoordinator,
    ClusterError,
    QuotaExceeded,
    RemoteWorker,
    TcpPartitionProxy,
    format_cluster_ar,
    make_cluster_server,
    run_cluster_test,
)
from .container import (
    ContainerAdapter,
    ContainerPolicy,
    ContainerRuntime,
    ContainerUnavailable,
)


__all__ = [
    "ClusterClient",
    "ClusterCoordinator",
    "ClusterError",
    "ContainerAdapter",
    "ContainerPolicy",
    "ContainerRuntime",
    "ContainerUnavailable",
    "QuotaExceeded",
    "RemoteWorker",
    "TcpPartitionProxy",
    "format_cluster_ar",
    "make_cluster_server",
    "run_cluster_test",
    "verify_anchor",
    "run_release_check",
    "run_chaos_suite",
    "generate_spdx",
    "generate_cyclonedx",
    "format_release_ar",
    "format_chaos_ar",
    "create_anchor",
    "build_sbom_bundle",
    "assess_supply_chain",
    "LicensePolicy",
    "ChaosConfig",
    "AnchorStore",
    "AnchorError",
    "ApiIdentity",
    "FencingError",
    "Job",
    "JobQueue",
    "QueueError",
    "ServiceConfig",
    "UaoService",
    "Worker",
    "config_from_env",
    "detect_operational_hallucination",
    "discover_project",
    "format_evaluation_ar",
    "run_evaluation",
    "signed_headers",
    "ContextTemplate",
    "FilePolicy",
    "GoalPlanner",
    "GoalSpec",
    "GoalStep",
    "HumanCompanyHttpAdapter",
    "IdentityKeyring",
    "McpHttpAdapter",
    "McpSubprocessAdapter",
    "NetworkPolicy",
    "OpenAICompatibleAdapter",
    "ResourceLimits",
    "SafeHttpClient",
    "SecretBroker",
    "SecretGrant",
    "SecretLease",
    "SubprocessPolicy",
    "WebhookReceiver",
    "WebhookSenderAdapter",
    "backup_state",
    "gate_report",
    "health_report",
    "load_key_material",
    "make_human_task_http_server",
    "restore_state",
    "AdapterCatalog",
    "AdapterSpec",
    "ApprovalStore",
    "CallableAdapter",
    "HttpAdapter",
    "HumanTaskAdapter",
    "HumanTaskService",
    "ModelAdapter",
    "Orchestrator",
    "Plan",
    "PlanTask",
    "SQLiteDataSourceAdapter",
    "SubprocessAdapter",
    "build_universal_system",
    "format_scale_ar",
    "run_acceptance",
    "run_scale_test",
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
    "run_kernel_benchmark",
    "run_demo",
    "semantic_manifest_errors",
    "validate_against_schema",
    "validate_contract",
    "validate_manifest",
]
