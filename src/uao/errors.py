"""Typed errors raised by the UAO walking skeleton."""


class UAOError(Exception):
    """Base class for expected, fail-closed UAO errors."""


class ValidationError(UAOError):
    pass


class LifecycleError(UAOError):
    pass


class RegistryError(UAOError):
    pass


class AuthorizationError(UAOError):
    pass


class ApprovalError(AuthorizationError):
    pass


class PolicyDenied(AuthorizationError):
    pass


class IdempotencyConflict(UAOError):
    pass


class UnknownOutcomeBlocked(UAOError):
    """Raised when a blind retry is attempted after an unknown outcome."""


class UnknownOutcomeError(UAOError):
    """Handlers raise this when an effect may or may not have happened."""


class StorageError(UAOError):
    """Durable state is corrupt, unsupported, locked, or cannot be written."""


class AdapterError(UAOError):
    """Adapter configuration or execution failed in a known way."""


class OrchestrationError(UAOError):
    """Plan definition or orchestration state is invalid."""


class SecretError(AuthorizationError):
    """Secret reference, grant, lease, or vault operation was refused."""


class IdentityError(AuthorizationError):
    """Signed identity envelope was invalid, expired, or replayed."""


class IsolationError(AdapterError):
    """Execution would escape its network/file/resource policy."""


class BudgetExceeded(OrchestrationError):
    """Plan call/cost/time budget would be exceeded."""


class HandlerError(UAOError):
    """A handler failed in a known way; message is secret-scrubbed."""
