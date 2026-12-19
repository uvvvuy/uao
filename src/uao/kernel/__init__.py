"""UAO kernel package: principals, evidence, and the frozen ABI.

The kernel proper (gateway/security/models/canonical/errors) is listed
in kernel.lock; this package holds the trust-root additions and must
never import service/orchestrator/adapters/connectors/cluster/planner/
scenarios/demo (enforced by tests/invariants/test_layering.py).
"""

from .principals import PrincipalRecord, PrincipalRegistry, VerifiedPrincipal

__all__ = ["PrincipalRecord", "PrincipalRegistry", "VerifiedPrincipal"]
