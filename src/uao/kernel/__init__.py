"""UAO kernel package: trust root, principals, and the frozen ABI.

The kernel proper (gateway/security/models/canonical/errors) is listed
in kernel.lock; this package holds the trust-root additions and must
never import service/orchestrator/adapters/connectors/cluster/planner/
scenarios/demo (enforced by tests/invariants/test_invariants.py).
"""

from .core import Kernel
from .principals import PrincipalRecord, PrincipalRegistry, key_fingerprint

__all__ = ["Kernel", "PrincipalRecord", "PrincipalRegistry", "key_fingerprint"]
