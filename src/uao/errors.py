"""Typed errors raised by the UAO walking skeleton."""


class UAOError(Exception):
    """Base class for expected, fail-closed UAO errors."""


class ValidationError(UAOError):
    # Validation happens before any effect is dispatched.
    before_send = True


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
    """Adapter failed in a known, pre-effect way.

    Post-send uncertainty must raise UnknownOutcomeError instead;
    adapters may not use AdapterError after dispatching an effect.
    """

    before_send = True


class OrchestrationError(UAOError):
    """Plan definition or orchestration state is invalid."""


class SecretError(AuthorizationError):
    """Secret reference, grant, lease, or vault operation was refused."""


class IdentityError(AuthorizationError):
    """Signed identity envelope was invalid, expired, or replayed."""


class NoOwnerEnrolled(IdentityError):
    """A non-simulated profile has no enrolled human owner (T6).

    The kernel never invents one: startup fails closed until a human
    runs ``uao init`` with a key they generated themselves.
    """


class IsolationError(AdapterError):
    """Execution would escape its network/file/resource policy."""


class BudgetExceeded(OrchestrationError):
    """Plan call/cost/time budget would be exceeded."""


class KnownFailure(UAOError):
    """Adapter asserts the effect definitely did NOT happen.

    Only ``before_send=True`` is honoured by the gateway for non-read
    operations; anything else after dispatch is unknown outcome (H4).
    """

    def __init__(self, message: str = "", *, before_send: bool = False) -> None:
        super().__init__(message)
        self.before_send = before_send


class HandlerError(UAOError):
    """A handler failed in a known way; message is secret-scrubbed."""
