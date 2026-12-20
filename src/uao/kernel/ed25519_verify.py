"""Compatibility re-export: the verifier lives at top level.

Directive 7 rule 4: the external verifier imports nothing
from ``uao.kernel``; the Ed25519 verifier therefore lives in
``uao.ed25519_verify`` and this module only re-exports it
for existing kernel-internal callers.
"""

from ..ed25519_verify import *  # noqa: F401,F403
from ..ed25519_verify import (  # noqa: F401
    SignatureError, parse_ssh_public_key, validate_public_key,
    verify_sshsig)
